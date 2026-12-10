import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  createRawTarGz,
  currentUidString,
  runHostInstaller,
  sha256Hex,
  testCheckArgs,
  testInstallArgs,
  withInstallerTemp,
  writeStubId,
} from "../support/host-installer-fixtures.ts";
import {
  assertRefused,
  type BrokerUnit,
  brokerUnits,
  createLinuxFixtureReleaseDir,
  linuxArchName,
  stageOffline,
  withPath,
  writeStubSystemctl,
  writeStubUname,
} from "../support/host-installer-linux-fixtures.ts";

function installedPaths(prefix: string) {
  const libexecDir = join(prefix, "libexec", "agent-credentials");
  return {
    libexecDir,
    shim: join(prefix, "bin", "credentials"),
    bin: join(libexecDir, "credentials"),
    broker: join(libexecDir, "credential-broker"),
    installer: join(libexecDir, "host-installer.sh"),
  };
}

function expectCheckPasses(prefix: string, uid: string, label: string): void {
  const res = runHostInstaller(testCheckArgs(prefix, uid));
  expect(res.exitCode, `${label}: ${res.stderr}`).toBe(0);
  expect(res.stdout, label).toContain(`under ${prefix}`);
}

function restartNotices(stdout: string): readonly string[] {
  return stdout
    .split("\n")
    .filter((line) => line.startsWith("Restart notice:"));
}

describe.if(process.platform === "linux")(
  "Linux host-installer contract",
  () => {
    test("maps supported Linux architectures to their Release archive", () => {
      withInstallerTemp("ac-73-uname-", (root) => {
        const prefix = join(root, "pfx");
        for (const [machine, arch] of [
          ["x86_64", "linux-x64"],
          ["amd64", "linux-x64"],
          ["aarch64", "linux-arm64"],
          ["arm64", "linux-arm64"],
        ] as const) {
          const binDir = join(root, `bin-${machine}`);
          const srcDir = join(root, `src-${machine}`);
          writeStubUname(binDir, "Linux", machine);
          const release = createLinuxFixtureReleaseDir(
            srcDir,
            "1.0.0",
            prefix,
            {
              arch,
            },
          );
          const staged = runHostInstaller(
            stageOffline(
              "v1.0.0",
              srcDir,
              join(root, `out-${machine}`),
              release.sha256,
            ),
            withPath(binDir),
          );
          expect(staged.exitCode, `${machine}: ${staged.stderr}`).toBe(0);
          expect(staged.stdout, machine).toContain(release.archiveName);
        }
      });
    }, 30_000);

    test("refuses an unsupported OS or architecture on a prefix that check accepts under the real uname", () => {
      withInstallerTemp("ac-73-bad-platform-", (root) => {
        const uid = currentUidString();
        const prefix = join(root, "prefix");
        const srcDir = join(root, "src");
        const release = createLinuxFixtureReleaseDir(srcDir, "1.0.0", prefix);
        const installed = runHostInstaller(
          testInstallArgs("1.0.0", release.sha256, srcDir, prefix, uid),
        );
        expect(installed.exitCode, installed.stderr).toBe(0);
        expectCheckPasses(prefix, uid, "real-uname");
        for (const [sysname, machine, cause] of [
          [
            "Linux",
            "riscv64",
            "Bad arch: riscv64. Repair: use x86_64 or arm64.",
          ],
          ["Linux", "i386", "Bad arch: i386. Repair: use x86_64 or arm64."],
          ["FreeBSD", "x86_64", "Bad OS: FreeBSD. Repair: use macOS or Linux."],
        ] as const) {
          const binDir = join(root, `bad-${sysname}-${machine}`);
          writeStubUname(binDir, sysname, machine);
          assertRefused(
            runHostInstaller(testCheckArgs(prefix, uid), withPath(binDir)),
            `${sysname}-${machine}`,
            cause,
          );
        }
      });
    }, 30_000);

    test("round-trips stage, install, and check into the docs/credential-broker.md layout with exact contents", () => {
      withInstallerTemp("ac-73-roundtrip-", (root) => {
        const uid = currentUidString();
        const srcDir = join(root, "src");
        const stageDir = join(root, "stage");
        const prefix = join(root, "prefix");
        const release = createLinuxFixtureReleaseDir(srcDir, "1.2.3", prefix);
        const staged = runHostInstaller(
          stageOffline("v1.2.3", srcDir, stageDir, release.sha256),
        );
        expect(staged.exitCode, staged.stderr).toBe(0);
        expect(staged.stdout).toContain(release.sha256);

        const installed = runHostInstaller(
          testInstallArgs("1.2.3", release.sha256, stageDir, prefix, uid),
        );
        expect(installed.exitCode, installed.stderr).toBe(0);
        const paths = installedPaths(prefix);
        expect(readdirSync(join(prefix, "bin"))).toEqual(["credentials"]);
        expect(readdirSync(paths.libexecDir).sort()).toEqual([
          "credential-broker",
          "credentials",
          "host-installer.sh",
        ]);
        const { contents } = release;
        for (const [path, bytes] of [
          [paths.shim, contents.shimContent],
          [paths.bin, contents.binContent],
          [paths.broker, contents.brokerContent],
          [paths.installer, contents.installerContent],
        ] as const) {
          expect(readFileSync(path).equals(bytes), path).toBe(true);
          expect(statSync(path).mode & 0o777, path).toBe(0o755);
        }
        for (const extra of [
          ["--version", "1.2.3"],
          ["--min-version", "1.2.0"],
        ]) {
          const res = runHostInstaller(testCheckArgs(prefix, uid, extra));
          expect(res.exitCode, `${extra.join(" ")}: ${res.stderr}`).toBe(0);
        }
        assertRefused(
          runHostInstaller(
            testCheckArgs(prefix, uid, ["--min-version", "1.3.0"]),
          ),
          "min-version-too-high",
          "1.2.3 < 1.3.0.",
        );
      });
    }, 30_000);

    test("prints a restart notice for each active broker unit and none when neither is active", () => {
      withInstallerTemp("ac-73-restart-", (root) => {
        const uid = currentUidString();
        const prefix = join(root, "prefix");
        const cases: readonly (readonly BrokerUnit[])[] = [
          [],
          ["agent-credentials-broker.service"],
          ["credential-broker.service"],
          [...brokerUnits],
        ];
        cases.forEach((active, index) => {
          const version = `1.${String(index)}.0`;
          const srcDir = join(root, `src-${version}`);
          const binDir = join(root, `systemctl-${version}`);
          writeStubSystemctl(binDir, active);
          const release = createLinuxFixtureReleaseDir(srcDir, version, prefix);
          const res = runHostInstaller(
            testInstallArgs(version, release.sha256, srcDir, prefix, uid),
            withPath(binDir),
          );
          expect(res.exitCode, res.stderr).toBe(0);
          expect(restartNotices(res.stdout), active.join(",")).toEqual(
            active.map(
              (unit) =>
                `Restart notice: ${unit} is active; run sudo systemctl restart ${unit}`,
            ),
          );
        });
      });
    }, 30_000);

    test("refuses a missing broker, each malicious tar entry, a TOCTOU swap, and an env-leaking shim with its cause", () => {
      withInstallerTemp("ac-73-negative-", (root) => {
        const uid = currentUidString();
        const prefix = join(root, "prefix");
        const archiveName = `agent-credentials-v1.0.0-${linuxArchName()}.tar.gz`;

        const noBrokerDir = join(root, "no-broker");
        const noBroker = createLinuxFixtureReleaseDir(
          noBrokerDir,
          "1.0.0",
          prefix,
          {
            omitBroker: true,
          },
        );
        assertRefused(
          runHostInstaller(
            stageOffline(
              "v1.0.0",
              noBrokerDir,
              join(root, "out-no-broker"),
              noBroker.sha256,
            ),
          ),
          "missing-credentials-broker",
          "Missing entry: credentials-broker.",
        );

        const validBin = Buffer.from("#!/bin/sh\necho bin\n");
        const entry = (name: string) => ({
          name,
          typeflag: "0" as const,
          content: validBin,
        });
        const base = [
          entry("credentials"),
          entry("credentials-bin"),
          entry("credentials-broker"),
          entry("host-installer.sh"),
        ];
        const maliciousCases = [
          { label: "good", entries: base, cause: undefined },
          {
            label: "traversal",
            entries: [...base, entry("../escape")],
            cause: "Bad entry: ../escape.",
          },
          {
            label: "symlink",
            entries: [
              ...base.slice(0, 3),
              {
                name: "host-installer.sh",
                typeflag: "2" as const,
                linkname: join("/", "etc", "passwd"),
              },
            ],
            cause: "Non-regular entry:",
          },
          {
            label: "hardlink",
            entries: [
              ...base.slice(0, 3),
              {
                name: "host-installer.sh",
                typeflag: "1" as const,
                linkname: "credentials",
              },
            ],
            cause: "Non-regular entry:",
          },
          {
            label: "extra",
            entries: [...base, entry("extra-file")],
            cause: "Bad entry: extra-file.",
          },
          {
            label: "duplicate",
            entries: [...base, entry("credentials-bin")],
            cause: "Duplicate entry: credentials-bin.",
          },
          {
            label: "joined",
            entries: [
              entry("credentials"),
              entry("credentials credentials-bin"),
              entry("credentials-broker"),
              entry("host-installer.sh"),
            ],
            cause: "Bad entry: credentials credentials-bin.",
          },
        ];
        for (const item of maliciousCases) {
          const dir = join(root, item.label);
          mkdirSync(dir, { recursive: true });
          const bytes = createRawTarGz(item.entries);
          const digest = sha256Hex(bytes);
          writeFileSync(join(dir, archiveName), bytes);
          writeFileSync(
            join(dir, "SHA256SUMS.txt"),
            `${digest}  ${archiveName}\n`,
          );
          writeFileSync(join(dir, "host-installer.sh"), "#!/bin/sh\n");
          const res = runHostInstaller(
            stageOffline(
              "v1.0.0",
              dir,
              join(root, `out-${item.label}`),
              digest,
            ),
          );
          if (item.cause === undefined) {
            expect(res.exitCode, `${item.label}: ${res.stderr}`).toBe(0);
          } else {
            assertRefused(res, item.label, item.cause);
          }
        }

        const goodSrc = join(root, "good-src");
        const stageDir = join(root, "stage");
        const good = createLinuxFixtureReleaseDir(goodSrc, "1.0.0", prefix);
        const staged = runHostInstaller(
          stageOffline("v1.0.0", goodSrc, stageDir, good.sha256),
        );
        expect(staged.exitCode, staged.stderr).toBe(0);
        const swapped = createLinuxFixtureReleaseDir(
          join(root, "swapped"),
          "1.0.0",
          prefix,
          {
            brokerMarker: "tampered",
          },
        );
        writeFileSync(
          join(stageDir, good.archiveName),
          readFileSync(swapped.archivePath),
        );
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.0.0", good.sha256, stageDir, prefix, uid),
          ),
          "toctou-swap",
          "TOCTOU mismatch.",
        );

        const leakSrc = join(root, "leak-shim");
        const leak = createLinuxFixtureReleaseDir(leakSrc, "1.0.0", prefix, {
          leakEnvShim: true,
        });
        const leaked = runHostInstaller(
          testInstallArgs("1.0.0", leak.sha256, leakSrc, prefix, uid),
        );
        assertRefused(leaked, "env-leaking-shim", "BUN_BE_BUN leaked.");
        expect(leaked.stderr).toContain("Install failed; rolled back.");
        expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);
      });
    }, 30_000);

    test("rolls back first-install and upgrade failures and enforces check custody controls", () => {
      withInstallerTemp("ac-73-rollback-check-", (root) => {
        const uid = currentUidString();
        const prefix = join(root, "prefix");
        const v1Dir = join(root, "v1");
        const v2Dir = join(root, "v2");
        const badVerDir = join(root, "bad-ver");
        const v1 = createLinuxFixtureReleaseDir(v1Dir, "1.0.0", prefix, {
          brokerMarker: "broker-v1",
        });
        const v2 = createLinuxFixtureReleaseDir(v2Dir, "1.1.0", prefix, {
          brokerMarker: "broker-v2",
        });
        const badVer = createLinuxFixtureReleaseDir(
          badVerDir,
          "1.1.0",
          prefix,
          {
            reportedVersion: "0.9.9",
          },
        );
        const paths = installedPaths(prefix);

        assertRefused(
          runHostInstaller(
            testInstallArgs("1.1.0", badVer.sha256, badVerDir, prefix, uid),
          ),
          "first-install-bad-version",
          "Install failed; rolled back.",
        );
        expect(readdirSync(join(prefix, "bin"))).toEqual([]);
        expect(readdirSync(paths.libexecDir)).toEqual([]);

        const first = runHostInstaller(
          testInstallArgs("1.0.0", v1.sha256, v1Dir, prefix, uid),
        );
        expect(first.exitCode, first.stderr).toBe(0);
        const snapshot = () =>
          [paths.shim, paths.bin, paths.broker, paths.installer].map((path) =>
            readFileSync(path, "utf8"),
          );
        const original = snapshot();
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.1.0", badVer.sha256, badVerDir, prefix, uid),
          ),
          "upgrade-bad-version-rollback",
          "Install failed; rolled back.",
        );
        expect(snapshot()).toEqual(original);
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.1.0", v2.sha256, v2Dir, prefix, uid),
            {
              env: { AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1" },
            },
          ),
          "upgrade-fault-after-libexec-rollback",
          "Install failed; rolled back.",
        );
        expect(snapshot()).toEqual(original);

        for (const badMode of [0o775, 0o757]) {
          expectCheckPasses(prefix, uid, `before-${badMode.toString(8)}`);
          chmodSync(paths.broker, badMode);
          assertRefused(
            runHostInstaller(testCheckArgs(prefix, uid)),
            `mode-${badMode.toString(8)}`,
            `Custody failed: ${paths.broker}.`,
          );
          chmodSync(paths.broker, 0o755);
        }
        expectCheckPasses(prefix, uid, "before-wrong-uid");
        assertRefused(
          runHostInstaller(testCheckArgs(prefix, uid === "0" ? "1" : "0")),
          "wrong-uid",
          `Custody failed: ${prefix}.`,
        );
        const rootBin = join(root, "root-bin");
        writeStubId(rootBin, "0");
        assertRefused(
          runHostInstaller(["check", "--prefix", prefix], withPath(rootBin)),
          "root-check",
          "check must run unprivileged.",
        );
        expectCheckPasses(prefix, uid, "before-symlink");
        rmSync(paths.broker);
        symlinkSync(paths.shim, paths.broker);
        assertRefused(
          runHostInstaller(testCheckArgs(prefix, uid)),
          "symlinked-broker",
          `Custody failed: ${paths.broker}.`,
        );
      });
    }, 30_000);
  },
);
