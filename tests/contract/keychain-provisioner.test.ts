import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runNativeCheck } from "../../scripts/check-native.ts";
import { checkSecretZeroization } from "../../scripts/native-source-scan.ts";
import {
  assertSecretAbsent,
  createDarwinProvisionerWorkspace,
  type DarwinProvisionerWorkspace,
  destroyDarwinProvisionerWorkspace,
  runProvisionerCommand,
  stripAsanSymbolizerWarnings,
} from "../support/keychain-provisioner-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const provisionerSourcePath = join(
  repoRoot,
  "native",
  "keychain-provisioner.c",
);
const launcherSourcePath = join(repoRoot, "native", "native-launcher.c");
const rootChainSourcePath = join(repoRoot, "native", "root-chain.c");

describe("keychain provisioner static gates and helpers (cross-platform)", () => {
  test("real native/keychain-provisioner.c and native/native-launcher.c satisfy checkSecretZeroization", () => {
    expect(
      checkSecretZeroization(readFileSync(provisionerSourcePath, "utf8")),
    ).toBe(true);
    expect(
      checkSecretZeroization(readFileSync(launcherSourcePath, "utf8")),
    ).toBe(true);
    const repoCheck = runNativeCheck(repoRoot, { skipCompile: true });
    expect(repoCheck.code).toBe(0);
    expect(repoCheck.stderr).toBe("");
  });

  test("native C sources guard keychain file, unlock status, default keychain pin, and safe_argc", () => {
    const provSrc = readFileSync(provisionerSourcePath, "utf8");
    const launcherSrc = readFileSync(launcherSourcePath, "utf8");
    expect(provSrc).toContain("O_NOFOLLOW");
    expect(provSrc).toContain("S_ISREG");
    expect(provSrc).toContain("SecKeychainGetStatus");
    expect(provSrc).toContain("kSecUnlockStateStatus");
    expect(provSrc).toContain("SecKeychainCopyDefault");
    expect(provSrc).toContain("parse_options(safe_argc, safe_argv, &opts)");
    expect(launcherSrc).toContain(
      "keychain_pipe_command_limit(safe_argc, (const char *const *)safe_argv)",
    );
  });

  test("calibrated leak detector throws on synthetic leak and ASan filter strips only symbolizer warnings", () => {
    const secret = "SYNTHETIC_SECRET_VALUE_42";
    expect(() =>
      assertSecretAbsent(`leaked: ${secret}\n`, secret, "calibrated-leak"),
    ).toThrow(/Secret leaked in calibrated-leak/);
    expect(() =>
      assertSecretAbsent("clean stderr without value", secret, "clean-output"),
    ).not.toThrow();

    const asanStderr =
      "==12345==WARN: No external symbolizers found\n==12345==HINT: Is PATH set? Does sandbox allow file-read of /usr/bin/atos?\nWARN: No external symbolizers found\n";
    expect(stripAsanSymbolizerWarnings(asanStderr)).toBe("");
    expect(stripAsanSymbolizerWarnings(`${asanStderr}real error line\n`)).toBe(
      "real error line",
    );
  });

  test("planted-fault class: rejects missing memset_s, missing Annex K macro, and comment/string decoys", () => {
    const realSource = readFileSync(provisionerSourcePath, "utf8");
    const withoutMemset = realSource.replaceAll("memset_s(", "memset(");
    expect(withoutMemset).not.toBe(realSource);
    expect(checkSecretZeroization(withoutMemset)).toBe(false);

    const withoutAnnexK = realSource.replace(
      "#define __STDC_WANT_LIB_EXT1__ 1",
      "",
    );
    expect(withoutAnnexK).not.toBe(realSource);
    expect(checkSecretZeroization(withoutAnnexK)).toBe(false);

    const decoyVariants: readonly {
      readonly label: string;
      readonly source: string;
    }[] = [
      {
        label: "line-comment-decoy",
        source: `${withoutMemset}\n// Platform: memset_s(buf, 1, 0, 1);\n`,
      },
      {
        label: "block-comment-decoy",
        source: `${withoutMemset}\n/* Platform: memset_s(buf, 1, 0, 1); */\n`,
      },
      {
        label: "string-literal-decoy",
        source: `${withoutMemset}\nconst char *d = "memset_s(buf, 1, 0, 1)";\n`,
      },
      {
        label: "define-in-string-decoy",
        source: `${withoutAnnexK}\nconst char *d = "#define __STDC_WANT_LIB_EXT1__ 1";\n`,
      },
      {
        label: "define-in-comment-decoy",
        source: `${withoutAnnexK}\n/* Platform: #define __STDC_WANT_LIB_EXT1__ 1 */\n`,
      },
    ];
    for (const variant of decoyVariants) {
      expect(checkSecretZeroization(variant.source), variant.label).toBe(false);
    }

    const fixtureRoot = testFolder("ac-74-memset-gate-");
    try {
      mkdirSync(join(fixtureRoot, "native"), { recursive: true });
      writeFileSync(join(fixtureRoot, "GLOSSARY.md"), "# Fixture\n");
      writeFileSync(
        join(fixtureRoot, "names-plain-words.json"),
        JSON.stringify({ words: [] }),
      );
      writeFileSync(
        join(fixtureRoot, "native", "keychain-provisioner.c"),
        withoutMemset,
      );
      const result = runNativeCheck(fixtureRoot, { skipCompile: true });
      expect(result.code).toBe(1);
      expect(result.stderr).toContain("memset_s");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });
});

describe.if(process.platform === "darwin")(
  "macOS shipped keychain provisioner contract",
  () => {
    let ws: DarwinProvisionerWorkspace | undefined;

    function requireWs(): DarwinProvisionerWorkspace {
      if (ws === undefined) throw new Error("darwin workspace not initialized");
      return ws;
    }

    beforeAll(() => {
      ws = createDarwinProvisionerWorkspace({
        root: testFolder("ac-74-"),
        rootChainSourcePath,
        provisionerSourcePath,
      });
    });

    afterAll(() => {
      destroyDarwinProvisionerWorkspace(ws);
    });

    test("links only /usr/lib/libSystem.B.dylib (post-scrub dlopen for Security and CoreFoundation)", () => {
      const env = requireWs();
      const otool = runProvisionerCommand(
        ["otool", "-L", env.provisionerBin],
        env.root,
      );
      expect(otool.exitCode).toBe(0);
      const libs = otool.stdout
        .split("\n")
        .slice(1)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      expect(libs).toHaveLength(1);
      expect(libs[0]).toContain(join("/", "usr", "lib", "libSystem.B.dylib"));
      expect(libs.join("\n")).not.toMatch(/CoreFoundation|Security/);
    });

    test("replaces hijacked rogue item and rotates multi-line PEM secret byte-for-byte on release and ASan binaries", () => {
      const env = requireWs();
      const service = "ac74.contract.provisioner";
      const account = "hijack-rotate";
      const readItem = (bin: string, mode: "read" | "read-value") =>
        runProvisionerCommand(
          [bin, mode, env.keychainPath, service, account, "unused"],
          env.root,
        );
      const runProv = (bin: string, secret: string) =>
        runProvisionerCommand(
          [
            bin,
            "--service",
            service,
            "--account",
            account,
            "--launcher",
            env.launcherReaderBin,
            "--keychain",
            env.keychainPath,
          ],
          env.root,
          secret,
        );

      const plant = runProvisionerCommand(
        [
          env.rogueReaderBin,
          "delete-create",
          env.keychainPath,
          service,
          account,
          "ROGUE_SECRET",
          env.rogueReaderBin,
        ],
        env.root,
      );
      expect(plant.exitCode).toBe(0);
      expect(readItem(env.rogueReaderBin, "read-value")).toMatchObject({
        exitCode: 0,
        stdout: "ROGUE_SECRET\n",
      });

      const firstSecret = "FIRST_LAUNCHER_SECRET_98765";
      const releaseRes = runProv(env.provisionerBin, firstSecret);
      expect(releaseRes).toEqual({
        exitCode: 0,
        stdout: "",
        stderr: "",
      });
      assertSecretAbsent(
        `${releaseRes.stdout}${releaseRes.stderr}`,
        firstSecret,
        "release-first-secret",
      );
      const rogueAfter = readItem(env.rogueReaderBin, "read");
      expect(rogueAfter.exitCode).toBe(1);
      expect(rogueAfter.stdout.trim()).toBe("-25293");
      expect(readItem(env.launcherReaderBin, "read-value")).toMatchObject({
        exitCode: 0,
        stdout: `${firstSecret}\n`,
      });

      const pemSecret =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nLINE1\nLINE2==\n-----END OPENSSH PRIVATE KEY-----\n";
      const asanRes = runProv(env.asanProvisionerBin, pemSecret);
      expect(asanRes.exitCode).toBe(0);
      expect(asanRes.stdout).toBe("");
      expect(stripAsanSymbolizerWarnings(asanRes.stderr)).toBe("");
      assertSecretAbsent(
        `${asanRes.stdout}${asanRes.stderr}`,
        pemSecret,
        "asan-pem-secret",
      );
      expect(readItem(env.launcherReaderBin, "read-value")).toMatchObject({
        exitCode: 0,
        stdout: `${pemSecret}\n`,
      });
    });

    test("refuses TTY stdin, empty stdin, 65537-byte stdin, bad CLI flags, symlink/wrong-UID launcher, missing/locked keychain, and never leaks secret bytes", () => {
      const env = requireWs();
      const baseArgs = [
        "--service",
        "ac74.contract.nc",
        "--account",
        "nc-account",
        "--launcher",
        env.launcherReaderBin,
        "--keychain",
        env.keychainPath,
      ];

      const usageCases: readonly {
        readonly label: string;
        readonly args: readonly string[];
      }[] = [
        { label: "no-args", args: [] },
        { label: "positional-secret", args: [...baseArgs, "SECRET_ARG"] },
        { label: "unknown-flag", args: [...baseArgs, "--secret", "nope"] },
        {
          label: "duplicate-service",
          args: [...baseArgs, "--service", "dup"],
        },
        { label: "empty-account", args: ["--service", "s", "--account", ""] },
        {
          label: "relative-launcher",
          args: [
            "--service",
            "s",
            "--account",
            "a",
            "--launcher",
            "relative/bin",
          ],
        },
      ];
      for (const item of usageCases) {
        const res = runProvisionerCommand(
          [env.provisionerBin, ...item.args],
          env.root,
          "DO_NOT_LEAK_SECRET",
        );
        expect(res.exitCode, item.label).toBe(2);
        expect(res.stderr, item.label).toContain("Repair:");
        assertSecretAbsent(
          `${res.stdout}${res.stderr}`,
          "DO_NOT_LEAK_SECRET",
          item.label,
        );
      }

      const emptyStdin = runProvisionerCommand(
        [env.provisionerBin, ...baseArgs],
        env.root,
        "",
      );
      expect(emptyStdin.exitCode).toBe(3);
      expect(emptyStdin.stderr).toContain("Repair:");

      const maxExact = Buffer.alloc(65536, 0x41);
      const maxOk = runProvisionerCommand(
        [env.provisionerBin, ...baseArgs],
        env.root,
        maxExact,
      );
      expect(maxOk.exitCode).toBe(0);
      expect(maxOk.stderr).toBe("");
      assertSecretAbsent(`${maxOk.stdout}${maxOk.stderr}`, "AAAAAAAA", "max");

      const oversized = Buffer.alloc(65537, 0x42);
      const oversizedRes = runProvisionerCommand(
        [env.provisionerBin, ...baseArgs],
        env.root,
        oversized,
      );
      expect(oversizedRes.exitCode).toBe(3);
      expect(oversizedRes.stderr).toContain("Repair:");
      assertSecretAbsent(
        `${oversizedRes.stdout}${oversizedRes.stderr}`,
        "BBBBBBBB",
        "oversized",
      );

      const ttyRes = runProvisionerCommand(
        ["script", "-q", "/dev/null", env.provisionerBin, ...baseArgs],
        env.root,
      );
      expect(ttyRes.exitCode).not.toBe(0);
      expect(`${ttyRes.stdout}${ttyRes.stderr}`).toContain("Repair:");
      expect(`${ttyRes.stdout}${ttyRes.stderr}`).toMatch(/terminal|TTY/i);

      const symlinkLauncher = join(env.root, "symlink-launcher");
      symlinkSync(env.launcherReaderBin, symlinkLauncher);
      const symlinkRes = runProvisionerCommand(
        [
          env.provisionerBin,
          "--service",
          "ac74.contract.nc",
          "--account",
          "sym",
          "--launcher",
          symlinkLauncher,
          "--keychain",
          env.keychainPath,
        ],
        env.root,
        "SYMLINK_SECRET_NEVER_LEAK",
      );
      expect(symlinkRes.exitCode).toBe(3);
      expect(symlinkRes.stderr).toContain(
        "launcher binary failed root-chain check.",
      );
      expect(symlinkRes.stderr).toContain("Repair:");
      assertSecretAbsent(
        `${symlinkRes.stdout}${symlinkRes.stderr}`,
        "SYMLINK_SECRET_NEVER_LEAK",
        "symlink-launcher",
      );

      const wrongUidRes = runProvisionerCommand(
        [env.rootUidProvisionerBin, ...baseArgs],
        env.root,
        "WRONG_UID_SECRET_NEVER_LEAK",
      );
      expect(wrongUidRes.exitCode).toBe(3);
      expect(wrongUidRes.stderr).toContain(
        "launcher binary failed root-chain check.",
      );
      expect(wrongUidRes.stderr).toContain("Repair:");
      assertSecretAbsent(
        `${wrongUidRes.stdout}${wrongUidRes.stderr}`,
        "WRONG_UID_SECRET_NEVER_LEAK",
        "wrong-uid-launcher",
      );

      const badKeychainRes = runProvisionerCommand(
        [
          env.provisionerBin,
          "--service",
          "ac74.contract.nc",
          "--account",
          "bad-kc",
          "--launcher",
          env.launcherReaderBin,
          "--keychain",
          join(env.root, "missing.keychain-db"),
        ],
        env.root,
        "BAD_KC_SECRET_NEVER_LEAK",
      );
      expect(badKeychainRes.exitCode).toBe(3);
      expect(badKeychainRes.stderr).toContain("regular file");
      expect(badKeychainRes.stderr).toContain("Repair:");
      assertSecretAbsent(
        `${badKeychainRes.stdout}${badKeychainRes.stderr}`,
        "BAD_KC_SECRET_NEVER_LEAK",
        "missing-keychain",
      );

      const lockedKeychainRes = runProvisionerCommand(
        [
          env.provisionerBin,
          "--service",
          "ac74.contract.nc",
          "--account",
          "locked-kc",
          "--launcher",
          env.launcherReaderBin,
          "--keychain",
          env.lockedKeychainPath,
        ],
        env.root,
        "LOCKED_KC_SECRET_NEVER_LEAK",
      );
      expect(lockedKeychainRes.exitCode).toBe(3);
      expect(lockedKeychainRes.stderr).toContain("locked");
      expect(lockedKeychainRes.stderr).toContain("Repair:");
      assertSecretAbsent(
        `${lockedKeychainRes.stdout}${lockedKeychainRes.stderr}`,
        "LOCKED_KC_SECRET_NEVER_LEAK",
        "locked-keychain",
      );
    });
  },
);

function thrownMessage(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  return "";
}

function userKeychainSearchList(): string {
  const listed = Bun.spawnSync(["security", "list-keychains", "-d", "user"], {
    env: { ...process.env },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
  return listed.stdout.toString();
}

describe.if(process.platform === "darwin")(
  "macOS keychain provisioner workspace cleans up its keychains",
  () => {
    test("a failed workspace setup leaves no keychain, keychain search-list entry or folder behind", () => {
      const root = realpathSync(testFolder("ac-74-setup-fail-"));
      try {
        const failure = thrownMessage(() =>
          createDarwinProvisionerWorkspace({
            root,
            rootChainSourcePath,
            provisionerSourcePath: join(root, "missing-provisioner.c"),
          }),
        );
        expect(failure).toContain("clang failed");
        expect(existsSync(root)).toBe(false);
        expect(userKeychainSearchList()).not.toContain(root);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    test("a failed keychain deletion is reported with its path and a Repair after the folder is removed", () => {
      const root = testFolder("ac-74-teardown-fail-");
      try {
        const notAKeychain = join(root, "folder.keychain-db");
        mkdirSync(notAKeychain);
        const unused = join(root, "unused");
        const failure = thrownMessage(() =>
          destroyDarwinProvisionerWorkspace({
            root,
            keychainPath: notAKeychain,
            lockedKeychainPath: join(root, "absent.keychain-db"),
            provisionerBin: unused,
            asanProvisionerBin: unused,
            rootUidProvisionerBin: unused,
            launcherReaderBin: unused,
            rogueReaderBin: unused,
            uid: 0,
          }),
        );
        expect(failure).toContain(
          `security delete-keychain ${notAKeychain} failed`,
        );
        expect(failure).toContain(
          `Repair: run security delete-keychain ${notAKeychain}`,
        );
        expect(existsSync(root)).toBe(false);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  },
);
