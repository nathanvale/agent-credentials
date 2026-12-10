import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  parseBuildReleaseArgs,
  runBuildRelease,
} from "../../scripts/build-release.ts";
import { openSsfC17Flags, runNativeCheck } from "../../scripts/check-native.ts";
import {
  compileMacOsLauncher,
  type MacOsNativeWorkspace,
  setupMacOsNativeWorkspace,
  teardownMacOsNativeWorkspace,
  writeNativeCheckFixture,
} from "../support/native-launcher-fixtures.ts";
import { frameHarnessSource } from "../support/native-launcher-sources.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const cCompiler = Bun.which("clang") ?? Bun.which("gcc") ?? Bun.which("cc");

describe("native keychain pipe frame and gates (cross-platform)", () => {
  test.skipIf(cCompiler === null)(
    "C frame parser passes ASan and UBSan unit harness",
    () => {
      const root = testFolder("ac6-frame-asan-");
      try {
        const harnessPath = join(root, "harness.c");
        const binPath = join(root, "harness");
        writeFileSync(harnessPath, frameHarnessSource);
        const compiled = Bun.spawnSync(
          [
            cCompiler ?? "cc",
            ...openSsfC17Flags,
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            `-I${join(repoRoot, "native")}`,
            join(repoRoot, "native", "keychain-pipe-frame.c"),
            harnessPath,
            "-o",
            binPath,
          ],
          { cwd: root, stdout: "pipe", stderr: "pipe", timeout: 30_000 },
        );
        expect(compiled.exitCode).toBe(0);
        const ran = Bun.spawnSync([binPath], {
          cwd: root,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        });
        expect(ran.exitCode).toBe(0);
        expect(ran.stderr.toString()).toBe("");
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );

  test("check:native passes on repository and catches planted comments and non-glossary C headers", () => {
    const repoResult = runNativeCheck(repoRoot);
    expect(repoResult.code).toBe(0);
    expect(repoResult.stderr).toBe("");

    const root = testFolder("ac6-check-native-");
    try {
      const cleanHeader = "void keychain_pipe(void);\n";
      const platformCommentSource =
        '// Platform: Darwin header note\n/* Interface: pipe frame */\nconst char *s = "// not a comment /* here */";\n';
      writeNativeCheckFixture(root, cleanHeader, platformCommentSource);
      expect(runNativeCheck(root, { skipCompile: true }).code).toBe(0);

      writeNativeCheckFixture(
        root,
        cleanHeader,
        "// ordinary comment\nvoid f(void) {}\n",
      );
      const badComment = runNativeCheck(root, { skipCompile: true });
      expect(badComment.code).toBe(1);
      expect(badComment.stderr).toContain("disallowed C comment");
      expect(badComment.stderr).toContain("Repair:");

      writeNativeCheckFixture(
        root,
        "void keychain_pipe_bogus_widget(void);\n",
        "void f(void) {}\n",
      );
      const badSymbol = runNativeCheck(root, { skipCompile: true });
      expect(badSymbol.code).toBe(1);
      expect(badSymbol.stderr).toContain("bogus");

      writeNativeCheckFixture(
        root,
        "void keychain_pipe_budget(void);\n",
        "void f(void) {}\n",
      );
      const avoidSymbol = runNativeCheck(root, { skipCompile: true });
      expect(avoidSymbol.code).toBe(1);
      expect(avoidSymbol.stderr).toContain("budget");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("build:release validates usage errors and refuses broker target on darwin", async () => {
    expect(parseBuildReleaseArgs([]).ok).toBe(false);
    expect(parseBuildReleaseArgs(["--unknown", "1"]).ok).toBe(false);
    expect(
      parseBuildReleaseArgs(["--out-dir", "out", "--target", "bogus"]).ok,
    ).toBe(false);
    expect(
      parseBuildReleaseArgs([
        "--out-dir",
        "out",
        "--credentials-bin-path",
        "relative/bin",
      ]).ok,
    ).toBe(false);
    expect(
      parseBuildReleaseArgs(["--out-dir", "out", "--expect-uid", "-1"]).ok,
    ).toBe(false);

    const parsed = parseBuildReleaseArgs([
      "--out-dir",
      "dist",
      "--target",
      "release",
      "--expect-uid",
      "501",
    ]);
    expect(parsed.ok).toBe(true);

    const darwinBroker = await runBuildRelease(
      ["--out-dir", join(repoRoot, ".unused-out"), "--target", "broker"],
      repoRoot,
      "darwin",
    );
    expect(darwinBroker.ok).toBe(false);
    if (!darwinBroker.ok) {
      expect(darwinBroker.code).toBe("usage");
    }
  });
});

describe.if(process.platform === "darwin")(
  "macOS native launcher, hardened runtime, and keychain pipe isolation",
  () => {
    let ws: MacOsNativeWorkspace | undefined;
    const testService = "ac6.native.launcher.test";
    const testAccount = "secret-account";
    const testSecret = "TOP_SECRET_NATIVE_PIPE_VALUE";

    function requireWs(): MacOsNativeWorkspace {
      if (ws === undefined) throw new Error("macOS workspace not initialized.");
      return ws;
    }

    beforeAll(async () => {
      ws = await setupMacOsNativeWorkspace(repoRoot);
    });

    afterAll(() => {
      teardownMacOsNativeWorkspace(ws);
    });

    test("blocks all 8 direct-exec BUN_* / empty-name / DYLD_INSERT_LIBRARIES exploits", () => {
      const env = requireWs();
      const preloadMarker = join(env.root, "preload-marker");
      const orderOut = join(env.root, "order.out");
      const digestOut = join(env.root, "digest.out");
      const profDir = join(env.root, "prof-dir");
      const injectMarker = join(env.root, "inject-marker");
      mkdirSync(profDir, { recursive: true });

      const attack = Bun.spawnSync(
        [env.launcherBin, "-e", 'console.log("PWN_BE_BUN")'],
        {
          cwd: env.root,
          env: {
            BUN_BE_BUN: "1",
            BUN_OPTIONS: `--preload ${env.preloadScript}`,
            PRELOAD_MARKER: preloadMarker,
            BUN_INSPECT: "1",
            BUN_BYTECODE_ORDER_OUT: orderOut,
            BUN_BYTECODE_DIGEST_OUT: digestOut,
            BUN_JSC_useSamplingProfiler: "1",
            BUN_JSC_samplingProfilerPath: profDir,
            DYLD_INSERT_LIBRARIES: env.dylibPath,
            INJECT_MARKER: injectMarker,
          },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        },
      );
      expect(attack.exitCode).toBe(0);
      expect(JSON.parse(attack.stdout.toString())).toMatchObject({
        envCount: 0,
        argv: ["-e", 'console.log("PWN_BE_BUN")'],
      });
      expect(existsSync(preloadMarker)).toBe(false);
      expect(existsSync(orderOut)).toBe(false);
      expect(existsSync(digestOut)).toBe(false);
      expect(existsSync(injectMarker)).toBe(false);
      expect(readdirSync(profDir)).toEqual([]);

      const emptyName = Bun.spawnSync(
        ["perl", "-e", '$ENV{""}="1"; exec @ARGV', env.launcherBin, "ok"],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(emptyName.exitCode).toBe(0);
      expect(JSON.parse(emptyName.stdout.toString())).toMatchObject({
        envCount: 0,
        argv: ["ok"],
      });
    });

    test("handles argc == 0 safely, refuses closed FD 0, and enforces symlink and owner custody", () => {
      const env = requireWs();
      const argc0 = Bun.spawnSync([env.argcZeroBin, env.launcherBin], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
      });
      expect(argc0.exitCode).toBe(0);
      expect(JSON.parse(argc0.stdout.toString())).toMatchObject({
        envCount: 0,
      });

      const closedFd0 = Bun.spawnSync(
        ["/bin/sh", "-c", `'${env.launcherBin}' ok 0<&-`],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(closedFd0.exitCode).toBe(3);

      const linkTarget = join(env.root, "symlink-target");
      symlinkSync(env.probeBin, linkTarget);
      const symlinkLauncher = join(env.root, "launcher-symlink");
      compileMacOsLauncher(
        repoRoot,
        env.root,
        env.keychainPath,
        symlinkLauncher,
        linkTarget,
        env.uid,
      );
      const symRun = Bun.spawnSync([symlinkLauncher, "ok"], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(symRun.exitCode).toBe(3);
      expect(symRun.stderr.toString()).toContain("custody");

      const wrongOwnerLauncher = join(env.root, "launcher-wrong-uid");
      compileMacOsLauncher(
        repoRoot,
        env.root,
        env.keychainPath,
        wrongOwnerLauncher,
        env.probeBin,
        env.uid === 0 ? 1 : 0,
      );
      const ownerRun = Bun.spawnSync([wrongOwnerLauncher, "ok"], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(ownerRun.exitCode).toBe(3);
      expect(ownerRun.stderr.toString()).toContain("custody");
    });

    test("preserves raw stdout/stderr, exit code 42, and SIGTERM forwarding", async () => {
      const env = requireWs();
      const stdioRun = Bun.spawnSync([env.launcherBin, "stdio-exit"], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(stdioRun.exitCode).toBe(42);
      expect(stdioRun.stdout.toString()).toBe("RAW_STDOUT_OK\n");
      expect(stdioRun.stderr.toString()).toBe("RAW_STDERR_OK\n");

      const proc = Bun.spawn([env.launcherBin, "sleep-sigterm"], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
      });
      const reader = proc.stdout.getReader();
      await reader.read();
      reader.releaseLock();
      proc.kill("SIGTERM");
      const exitCode = await proc.exited;
      const stderrText = await new Response(proc.stderr).text();
      expect(exitCode).toBe(143);
      expect(stderrText).toContain("CHILD_GOT_SIGTERM");
    });

    test("serves Keychain pipe read/probe/cap under ASan and beats pre-created rogue item via delete-then-create", () => {
      const env = requireWs();
      const rogueCreate = Bun.spawnSync(
        [
          env.provisionerBin,
          "create",
          env.keychainPath,
          testService,
          testAccount,
          "ROGUE_VALUE",
          env.rogueBin,
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe" },
      );
      expect(rogueCreate.exitCode).toBe(0);

      const deleteCreate = Bun.spawnSync(
        [
          env.provisionerBin,
          "delete-create",
          env.keychainPath,
          testService,
          testAccount,
          testSecret,
          env.asanLauncherBin,
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe" },
      );
      expect(deleteCreate.exitCode).toBe(0);

      const rogueRead = Bun.spawnSync(
        [
          env.rogueBin,
          "read",
          env.keychainPath,
          testService,
          testAccount,
          "unused",
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe" },
      );
      expect(rogueRead.exitCode).toBe(1);
      expect(rogueRead.stdout.toString().trim()).toBe("-25293");

      const probeRun = Bun.spawnSync(
        [env.asanLauncherBin, "check", "pipe-probe", testService, testAccount],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(probeRun.exitCode).toBe(0);
      expect(JSON.parse(probeRun.stdout.toString())).toEqual({
        greeting: "ACLP0001",
        tag: 0,
        len: 0,
      });

      const readRun = Bun.spawnSync(
        [env.asanLauncherBin, "exec", "pipe-read", testService, testAccount],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(readRun.exitCode).toBe(0);
      expect(JSON.parse(readRun.stdout.toString())).toEqual({
        greeting: "ACLP0001",
        tag: 0,
        body: testSecret,
        secondClosed: true,
        envCount: 0,
      });
    });

    test("calibrated negative controls: unhardened child and forbidden entitlement re-open exploits", () => {
      const env = requireWs();
      const negBeBun = Bun.spawnSync(
        [env.unhardenedProbeBin, "-e", 'console.log("NEG_BE_BUN")'],
        {
          cwd: env.root,
          env: { BUN_BE_BUN: "1" },
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      expect(negBeBun.stdout.toString().trim()).toBe("NEG_BE_BUN");

      const negPreloadMarker = join(env.root, "neg-preload-marker");
      const negDigestOut = join(env.root, "neg-digest.out");
      const negInjectMarker = join(env.root, "neg-inject-marker");
      const negDir = join(env.root, "neg-autoload");
      mkdirSync(negDir, { recursive: true });
      writeFileSync(join(negDir, ".env"), "NEG_DOTENV=from_dotenv\n");
      const negRun = Bun.spawnSync([env.unhardenedProbeBin, "ok"], {
        cwd: negDir,
        env: {
          BUN_OPTIONS: `--preload ${env.preloadScript}`,
          PRELOAD_MARKER: negPreloadMarker,
          BUN_BYTECODE_DIGEST_OUT: negDigestOut,
          DYLD_INSERT_LIBRARIES: env.dylibPath,
          INJECT_MARKER: negInjectMarker,
        },
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(negRun.exitCode).toBe(0);
      expect(existsSync(negPreloadMarker)).toBe(true);
      expect(existsSync(negDigestOut)).toBe(true);
      expect(existsSync(negInjectMarker)).toBe(true);
      expect(negRun.stdout.toString()).toContain("NEG_DOTENV");

      const entitledBin = join(env.root, "entitled-probe");
      const entPlist = join(env.root, "allow-dyld.plist");
      writeFileSync(
        entPlist,
        `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>com.apple.security.cs.allow-dyld-environment-variables</key><true/><key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>\n`,
      );
      Bun.spawnSync(["cp", env.probeBin, entitledBin], { cwd: env.root });
      expect(
        Bun.spawnSync(
          [
            "codesign",
            "--force",
            "--options",
            "runtime",
            "--entitlements",
            entPlist,
            "--sign",
            "-",
            entitledBin,
          ],
          { cwd: env.root, stdout: "pipe", stderr: "pipe" },
        ).exitCode,
      ).toBe(0);
      const entMarker = join(env.root, "entitled-dyld-marker");
      Bun.spawnSync([entitledBin, "ok"], {
        cwd: env.root,
        env: {
          DYLD_INSERT_LIBRARIES: env.dylibPath,
          INJECT_MARKER: entMarker,
        },
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(existsSync(entMarker)).toBe(true);
    });

    test("build:release builds and signs hardened credentials and credentials-bin with zero entitlements", async () => {
      const env = requireWs();
      const outDir = join(env.root, "release-out");
      const built = await runBuildRelease(
        [
          "--out-dir",
          outDir,
          "--credentials-bin-path",
          join(outDir, "credentials-bin"),
          "--expect-uid",
          String(env.uid),
        ],
        repoRoot,
        "darwin",
      );
      expect(built.ok).toBe(true);
      expect(existsSync(join(outDir, "credentials"))).toBe(true);
      expect(existsSync(join(outDir, "credentials-bin"))).toBe(true);
      const helpRun = Bun.spawnSync([join(outDir, "credentials"), "--help"], {
        cwd: env.root,
        env: { BUN_BE_BUN: "1" },
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
      });
      expect(helpRun.exitCode).toBe(0);
      expect(helpRun.stdout.toString()).toContain("exec");
    });
  },
);
