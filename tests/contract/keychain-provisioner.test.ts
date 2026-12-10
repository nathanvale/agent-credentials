import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { openSsfC17Flags, runNativeCheck } from "../../scripts/check-native.ts";
import { checkSecretZeroization } from "../../scripts/native-source-scan.ts";
import { keychainProvisionerSource } from "../support/native-launcher-sources.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const provisionerSourcePath = join(
  repoRoot,
  "native",
  "keychain-provisioner.c",
);
const launcherSourcePath = join(repoRoot, "native", "native-launcher.c");
const rootChainSourcePath = join(repoRoot, "native", "root-chain.c");

function runCmd(
  command: readonly string[],
  cwd: string,
  stdin?: Uint8Array | string,
): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const ran = Bun.spawnSync([...command], {
    cwd,
    env: { ...process.env },
    ...(stdin === undefined
      ? {}
      : { stdin: typeof stdin === "string" ? Buffer.from(stdin) : stdin }),
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
    killSignal: "SIGKILL",
  });
  return {
    exitCode: ran.exitCode ?? 128,
    stdout: ran.stdout.toString(),
    stderr: ran.stderr.toString(),
  };
}

describe("keychain provisioner static memset_s gate (cross-platform)", () => {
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

type DarwinProvisionerWorkspace = {
  readonly root: string;
  readonly keychainPath: string;
  readonly provisionerBin: string;
  readonly asanProvisionerBin: string;
  readonly rootUidProvisionerBin: string;
  readonly launcherReaderBin: string;
  readonly rogueReaderBin: string;
  readonly uid: number;
};

function mustCompile(command: readonly string[], cwd: string): void {
  const res = runCmd(command, cwd);
  if (res.exitCode !== 0) {
    throw new Error(
      `${command[0]} failed (${String(res.exitCode)}): ${res.stderr}`,
    );
  }
}

function compileProvisioner(
  cwd: string,
  outfile: string,
  expectUid: number,
  extraFlags: readonly string[] = [],
): void {
  mustCompile(
    [
      "clang",
      ...openSsfC17Flags,
      ...extraFlags,
      "-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
      `-DCRED_EXPECT_UID=${String(expectUid)}U`,
      rootChainSourcePath,
      provisionerSourcePath,
      "-o",
      outfile,
    ],
    cwd,
  );
  chmodSync(outfile, 0o755);
  mustCompile(
    ["codesign", "--force", "--options", "runtime", "--sign", "-", outfile],
    cwd,
  );
}

describe.if(process.platform === "darwin")(
  "macOS shipped keychain provisioner contract",
  () => {
    let ws: DarwinProvisionerWorkspace | undefined;

    function requireWs(): DarwinProvisionerWorkspace {
      if (ws === undefined) throw new Error("darwin workspace not initialized");
      return ws;
    }

    beforeAll(() => {
      const root = realpathSync(testFolder("ac-74-"));
      chmodSync(root, 0o700);
      const uid = process.getuid ? process.getuid() : 0;
      const keychainPath = join(root, "isolated.keychain-db");
      const kcPass = "ac-74-throwaway-pass";
      mustCompile(
        ["security", "create-keychain", "-p", kcPass, keychainPath],
        root,
      );
      mustCompile(
        ["security", "unlock-keychain", "-p", kcPass, keychainPath],
        root,
      );

      const provisionerBin = join(root, "credentials-provisioner");
      compileProvisioner(root, provisionerBin, uid);

      const asanProvisionerBin = join(root, "credentials-provisioner-asan");
      compileProvisioner(root, asanProvisionerBin, uid, [
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
      ]);

      const rootUidProvisionerBin = join(
        root,
        "credentials-provisioner-root-uid",
      );
      compileProvisioner(root, rootUidProvisionerBin, uid === 0 ? 1 : 0);

      const readerSrc = join(root, "reader.c");
      writeFileSync(readerSrc, keychainProvisionerSource);
      const launcherReaderBin = join(root, "launcher-reader");
      const rogueReaderBin = join(root, "rogue-reader");
      for (const target of [launcherReaderBin, rogueReaderBin]) {
        mustCompile(
          [
            "clang",
            "-O2",
            readerSrc,
            "-framework",
            "Security",
            "-framework",
            "CoreFoundation",
            "-o",
            target,
          ],
          root,
        );
        chmodSync(target, 0o755);
        mustCompile(
          [
            "codesign",
            "--force",
            "--options",
            "runtime",
            "--sign",
            "-",
            target,
          ],
          root,
        );
      }

      ws = {
        root,
        keychainPath,
        provisionerBin,
        asanProvisionerBin,
        rootUidProvisionerBin,
        launcherReaderBin,
        rogueReaderBin,
        uid,
      };
    });

    afterAll(() => {
      if (ws === undefined) return;
      if (existsSync(ws.keychainPath)) {
        runCmd(["security", "delete-keychain", ws.keychainPath], ws.root);
      }
      if (existsSync(ws.root)) {
        rmSync(ws.root, { recursive: true, force: true });
      }
    });

    test("links only /usr/lib/libSystem.B.dylib (post-scrub dlopen for Security and CoreFoundation)", () => {
      const env = requireWs();
      const otool = runCmd(["otool", "-L", env.provisionerBin], env.root);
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

    test("replaces hijacked rogue item and rotates multi-line PEM secret byte-for-byte under ASan/UBSan", () => {
      const env = requireWs();
      const service = "ac74.contract.provisioner";
      const account = "hijack-rotate";
      const readItem = (bin: string, mode: "read" | "read-value") =>
        runCmd(
          [bin, mode, env.keychainPath, service, account, "unused"],
          env.root,
        );
      const runProv = (secret: string) =>
        runCmd(
          [
            env.asanProvisionerBin,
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

      const plant = runCmd(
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
      expect(runProv(firstSecret)).toEqual({
        exitCode: 0,
        stdout: "",
        stderr: "",
      });
      const rogueAfter = readItem(env.rogueReaderBin, "read");
      expect(rogueAfter.exitCode).toBe(1);
      expect(rogueAfter.stdout.trim()).toBe("-25293");
      expect(readItem(env.launcherReaderBin, "read-value")).toMatchObject({
        exitCode: 0,
        stdout: `${firstSecret}\n`,
      });

      const pemSecret =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nLINE1\nLINE2==\n-----END OPENSSH PRIVATE KEY-----\n";
      expect(runProv(pemSecret)).toEqual({
        exitCode: 0,
        stdout: "",
        stderr: "",
      });
      expect(readItem(env.launcherReaderBin, "read-value")).toMatchObject({
        exitCode: 0,
        stdout: `${pemSecret}\n`,
      });
    });

    test("refuses TTY stdin, empty stdin, 65537-byte stdin, bad CLI flags, symlink/wrong-UID launcher, and never leaks secret bytes", () => {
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
        const res = runCmd(
          [env.provisionerBin, ...item.args],
          env.root,
          "DO_NOT_LEAK_SECRET",
        );
        expect(res.exitCode, item.label).toBe(2);
        expect(res.stderr, item.label).toContain("Repair:");
        expect(`${res.stdout}${res.stderr}`, item.label).not.toContain(
          "DO_NOT_LEAK_SECRET",
        );
      }

      const emptyStdin = runCmd(
        [env.provisionerBin, ...baseArgs],
        env.root,
        "",
      );
      expect(emptyStdin.exitCode).toBe(3);
      expect(emptyStdin.stderr).toContain("Repair:");

      const maxExact = Buffer.alloc(65536, 0x41);
      const maxOk = runCmd(
        [env.provisionerBin, ...baseArgs],
        env.root,
        maxExact,
      );
      expect(maxOk.exitCode).toBe(0);

      const oversized = Buffer.alloc(65537, 0x42);
      const oversizedRes = runCmd(
        [env.provisionerBin, ...baseArgs],
        env.root,
        oversized,
      );
      expect(oversizedRes.exitCode).toBe(3);
      expect(oversizedRes.stderr).toContain("Repair:");
      expect(`${oversizedRes.stdout}${oversizedRes.stderr}`).not.toContain(
        "BBBBBBBB",
      );

      const ttyRes = runCmd(
        ["script", "-q", "/dev/null", env.provisionerBin, ...baseArgs],
        env.root,
      );
      expect(ttyRes.exitCode).not.toBe(0);
      expect(`${ttyRes.stdout}${ttyRes.stderr}`).toContain("Repair:");

      const symlinkLauncher = join(env.root, "symlink-launcher");
      symlinkSync(env.launcherReaderBin, symlinkLauncher);
      const symlinkRes = runCmd(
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
      expect(symlinkRes.stderr).toContain("Repair:");
      expect(`${symlinkRes.stdout}${symlinkRes.stderr}`).not.toContain(
        "SYMLINK_SECRET_NEVER_LEAK",
      );

      const wrongUidRes = runCmd(
        [env.rootUidProvisionerBin, ...baseArgs],
        env.root,
        "WRONG_UID_SECRET_NEVER_LEAK",
      );
      expect(wrongUidRes.exitCode).toBe(3);
      expect(wrongUidRes.stderr).toContain("Repair:");
      expect(`${wrongUidRes.stdout}${wrongUidRes.stderr}`).not.toContain(
        "WRONG_UID_SECRET_NEVER_LEAK",
      );

      const badKeychainRes = runCmd(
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
      expect(badKeychainRes.stderr).toContain("Repair:");
      expect(`${badKeychainRes.stdout}${badKeychainRes.stderr}`).not.toContain(
        "BAD_KC_SECRET_NEVER_LEAK",
      );
    });
  },
);
