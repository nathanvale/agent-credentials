import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { linkSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import {
  createDarwinProvisionerWorkspace,
  type DarwinProvisionerWorkspace,
  destroyDarwinProvisionerWorkspace,
  runProvisionerCommand,
} from "../support/keychain-provisioner-fixtures.ts";
import {
  createSystemKeychainFixture,
  destroySystemKeychainFixture,
  setSystemKeychainLock,
  type SystemKeychainFixture,
  systemKeychainPriorItem,
  systemKeychainSeamMark,
} from "../support/keychain-provisioner-system-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const provisionerSourcePath = join(
  repoRoot,
  "native",
  "keychain-provisioner.c",
);
const rootChainSourcePath = join(repoRoot, "native", "root-chain.c");

const systemKeychainPath = join("/", "Library", "Keychains", "System.keychain");
const systemKeychainLockedRefusal =
  "credentials-provisioner: the System keychain stayed locked after the system key unlock. Repair: run sudo /usr/sbin/systemkeychain -t to test the system key, repair the System keychain it reports, then rerun credentials-provisioner.\n";

describe.if(process.platform === "darwin" && process.getuid?.() !== 0)(
  "macOS keychain provisioner and the System keychain",
  () => {
    let ws: DarwinProvisionerWorkspace | undefined;
    let system: SystemKeychainFixture | undefined;

    function requireFixture(): {
      readonly env: DarwinProvisionerWorkspace;
      readonly stand: SystemKeychainFixture;
    } {
      if (ws === undefined || system === undefined)
        throw new Error("System keychain fixture not initialized");
      return { env: ws, stand: system };
    }

    function readPriorItem(
      env: DarwinProvisionerWorkspace,
      keychainPath: string,
    ): string {
      return runProvisionerCommand(
        [
          env.launcherReaderBin,
          "read-value",
          keychainPath,
          systemKeychainPriorItem.service,
          systemKeychainPriorItem.account,
          "unused",
        ],
        env.root,
      ).stdout;
    }

    beforeAll(() => {
      ws = createDarwinProvisionerWorkspace({
        root: testFolder("ac-102-"),
        rootChainSourcePath,
        provisionerSourcePath,
      });
      system = createSystemKeychainFixture(ws, {
        rootChainSourcePath,
        provisionerSourcePath,
      });
    });

    afterAll(() => {
      try {
        destroySystemKeychainFixture(ws, system);
      } finally {
        destroyDarwinProvisionerWorkspace(ws);
      }
    });

    test("a non-root caller naming the System keychain is refused with its cause and Repair, and the secret on stdin stays unread", () => {
      const { env } = requireFixture();
      const stdinFile = join(env.root, "stdin-left-unread.txt");
      writeFileSync(stdinFile, "STDIN_LEFT_UNREAD");
      const res = runProvisionerCommand(
        [
          "/bin/sh",
          "-c",
          `{ "$0" --service ac102.system.gate --account "$(printf '\\377')" --launcher "$1" --keychain "$2"; code=$?; cat; exit "$code"; } < "$3"`,
          env.provisionerBin,
          env.launcherReaderBin,
          systemKeychainPath,
          stdinFile,
        ],
        env.root,
      );
      expect(res).toEqual({
        exitCode: 3,
        stdout: "STDIN_LEFT_UNREAD",
        stderr: `credentials-provisioner: the System keychain is provisioned only by root. Repair: rerun as root with sudo /usr/local/libexec/agent-credentials/credentials-provisioner --service <svc> --account <acct> --keychain ${systemKeychainPath} and pipe the secret on stdin.\n`,
      });
    });

    test("with the test seam, an unlocked System keychain stand-in is provisioned and the launcher reads the item back", () => {
      const { env, stand } = requireFixture();
      const args = [
        "--service",
        "ac102.system.unlocked",
        "--account",
        "provisioned",
        "--launcher",
        env.launcherReaderBin,
        "--keychain",
        stand.unlockedKeychainPath,
      ];
      expect(
        runProvisionerCommand(
          [stand.unlockedProvisionerBin, ...args],
          env.root,
          "SYSTEM_STAND_IN_SECRET",
        ),
      ).toEqual({ exitCode: 0, stdout: "", stderr: "" });
      expect(
        runProvisionerCommand(
          [
            env.launcherReaderBin,
            "read-value",
            stand.unlockedKeychainPath,
            "ac102.system.unlocked",
            "provisioned",
            "unused",
          ],
          env.root,
        ),
      ).toMatchObject({ exitCode: 0, stdout: "SYSTEM_STAND_IN_SECRET\n" });
    });

    test("with the test seam, a locked System keychain stand-in that the system key cannot unlock is refused with its cause and Repair, and the prior item survives", () => {
      const { env, stand } = requireFixture();
      try {
        expect(
          runProvisionerCommand(
            [
              stand.lockedProvisionerBin,
              "--service",
              systemKeychainPriorItem.service,
              "--account",
              systemKeychainPriorItem.account,
              "--launcher",
              env.launcherReaderBin,
              "--keychain",
              stand.lockedKeychainPath,
            ],
            env.root,
            "REPLACEMENT_SECRET_NEVER_STORED",
          ),
        ).toEqual({
          exitCode: 3,
          stdout: "",
          stderr: systemKeychainLockedRefusal,
        });
        setSystemKeychainLock(env, stand.lockedKeychainPath, "unlocked");
        expect(readPriorItem(env, stand.lockedKeychainPath)).toBe(
          `${systemKeychainPriorItem.secret}\n`,
        );
      } finally {
        setSystemKeychainLock(env, stand.lockedKeychainPath, "locked");
      }
    });

    test("a second name for the System keychain file is still treated as the System keychain", () => {
      const { env, stand } = requireFixture();
      const secondName = join(env.root, "second-name.keychain-db");
      linkSync(stand.lockedKeychainPath, secondName);
      try {
        expect(
          runProvisionerCommand(
            [
              stand.lockedProvisionerBin,
              "--service",
              "ac102.system.second-name",
              "--account",
              "second-name",
              "--launcher",
              env.launcherReaderBin,
              "--keychain",
              secondName,
            ],
            env.root,
            "SECOND_NAME_SECRET_NEVER_STORED",
          ),
        ).toEqual({
          exitCode: 3,
          stdout: "",
          stderr: systemKeychainLockedRefusal,
        });
      } finally {
        rmSync(secondName, { force: true });
      }
    });

    test("a release-shaped provisioner names the real System keychain and carries no test seam, and the seam build carries its own", async () => {
      const { env, stand } = requireFixture();
      const outDir = join(env.root, "release-shaped");
      const built = await runBuildRelease(
        [
          "--out-dir",
          outDir,
          "--expect-uid",
          String(env.uid),
          "--allow-non-root-for-tests",
        ],
        repoRoot,
      );
      expect(built).toMatchObject({ ok: true });
      const release = readFileSync(join(outDir, "credentials-provisioner"));
      const seam = readFileSync(stand.unlockedProvisionerBin);
      expect({
        releaseNamesSystemKeychain: release.includes(systemKeychainPath),
        releaseCarriesSeam: release.includes(systemKeychainSeamMark),
        seamNamesSystemKeychain: seam.includes(systemKeychainPath),
        seamCarriesSeam: seam.includes(systemKeychainSeamMark),
      }).toEqual({
        releaseNamesSystemKeychain: true,
        releaseCarriesSeam: false,
        seamNamesSystemKeychain: false,
        seamCarriesSeam: true,
      });
    }, 120_000);
  },
);
