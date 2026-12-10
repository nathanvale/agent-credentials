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

  test("check:native passes on repository and catches planted comments, line continuations, and non-glossary C headers", () => {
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
        cleanHeader,
        "/\\\n/ smuggled line comment\nvoid f(void) {}\n",
      );
      const smuggledSlash = runNativeCheck(root, { skipCompile: true });
      expect(smuggledSlash.code).toBe(1);
      expect(smuggledSlash.stderr).toContain("disallowed C comment");

      writeNativeCheckFixture(
        root,
        "// Platform: header note \\\nvoid keychain_pipe_bogus_widget(void);\n",
        "void f(void) {}\n",
      );
      expect(runNativeCheck(root, { skipCompile: true }).code).toBe(0);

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
        "static inline uint32_t\nkeychain_pipe_bogus_widget(void);\n",
        "void f(void) {}\n",
      );
      const multilineBadSymbol = runNativeCheck(root, { skipCompile: true });
      expect(multilineBadSymbol.code).toBe(1);
      expect(multilineBadSymbol.stderr).toContain("bogus");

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
  }, 30_000);

  test("build:release validates usage, non-root guard, signing options, and cleans up failed builds", async () => {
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

    const nonRootWithoutFlag = parseBuildReleaseArgs([
      "--out-dir",
      "dist",
      "--expect-uid",
      "501",
    ]);
    expect(nonRootWithoutFlag.ok).toBe(false);

    const nonRootWithSigned = parseBuildReleaseArgs([
      "--out-dir",
      "dist",
      "--expect-uid",
      "501",
      "--allow-non-root-for-tests",
      "--sign",
      "Developer ID Application: Example",
    ]);
    expect(nonRootWithSigned.ok).toBe(false);

    const parsedTestBuild = parseBuildReleaseArgs([
      "--out-dir",
      "dist",
      "--target",
      "release",
      "--expect-uid",
      "501",
      "--allow-non-root-for-tests",
      "--identifier",
      "com.example.credentials",
    ]);
    expect(parsedTestBuild.ok).toBe(true);
    if (parsedTestBuild.ok) {
      expect(parsedTestBuild.options.identifier).toBe(
        "com.example.credentials",
      );
      expect(parsedTestBuild.options.timestamp).toBe(false);
      expect(parsedTestBuild.options.allowNonRootForTests).toBe(true);
    }

    const parsedSignedDefault = parseBuildReleaseArgs([
      "--out-dir",
      "dist",
      "--sign",
      "Developer ID Application: Example",
    ]);
    expect(parsedSignedDefault.ok).toBe(true);
    if (parsedSignedDefault.ok) {
      expect(parsedSignedDefault.options.timestamp).toBe(true);
    }

    const parsedNoTimestamp = parseBuildReleaseArgs([
      "--out-dir",
      "dist",
      "--sign",
      "Developer ID Application: Example",
      "--no-timestamp",
    ]);
    expect(parsedNoTimestamp.ok).toBe(true);
    if (parsedNoTimestamp.ok) {
      expect(parsedNoTimestamp.options.timestamp).toBe(false);
    }

    const darwinBroker = await runBuildRelease(
      ["--out-dir", join(repoRoot, ".unused-out"), "--target", "broker"],
      repoRoot,
      "darwin",
    );
    expect(darwinBroker.ok).toBe(false);
    if (!darwinBroker.ok) {
      expect(darwinBroker.code).toBe("usage");
    }

    const brokenRoot = testFolder("ac6-broken-build-");
    try {
      const brokenSrc = join(brokenRoot, "src", "builds");
      const outDir = join(brokenRoot, "out");
      mkdirSync(brokenSrc, { recursive: true });
      mkdirSync(outDir, { recursive: true });
      writeFileSync(
        join(brokenSrc, "release.ts"),
        'import { missing } from "./does-not-exist.ts";\nconsole.log(missing);\n',
      );
      writeFileSync(join(outDir, "credentials-bin"), "partial-artifact");
      const failed = await runBuildRelease(
        ["--out-dir", outDir],
        brokenRoot,
        "linux",
      );
      expect(failed.ok).toBe(false);
      if (!failed.ok) {
        expect(failed.code).toBe("build-failed");
      }
      expect(existsSync(join(outDir, "credentials-bin"))).toBe(false);
    } finally {
      rmSync(brokenRoot, { recursive: true, force: true });
    }
  });

  test("build:release fails closed when out-dir parent is a regular file", async () => {
    const root = testFolder("ac6-out-dir-file-");
    try {
      const blockingFile = join(root, "not-a-folder");
      writeFileSync(blockingFile, "occupied");
      const failed = await runBuildRelease(
        ["--out-dir", join(blockingFile, "out")],
        repoRoot,
        "linux",
      );
      expect(failed.ok).toBe(false);
      if (!failed.ok) {
        expect(failed.code).toBe("build-failed");
        expect(failed.message).toContain("Repair:");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
  test.skipIf(process.platform !== "darwin")(
    "build:release keeps the build failure and the folder when an output path is a folder",
    async () => {
      const root = testFolder("ac-74-out-folder-");
      try {
        mkdirSync(join(root, "src", "builds"), { recursive: true });
        writeFileSync(
          join(root, "src", "builds", "release.ts"),
          'console.log("release");\n',
        );
        symlinkSync(join(repoRoot, "native"), join(root, "native"));
        const outputNames = [
          "credentials-bin",
          "credentials",
          "credentials-provisioner",
        ];
        for (const outputName of outputNames) {
          const outDir = join(root, `out-${outputName}`);
          const blockingFolder = join(outDir, outputName);
          mkdirSync(blockingFolder, { recursive: true });
          const failed = await runBuildRelease(
            ["--out-dir", outDir],
            root,
            "darwin",
          );
          expect(failed.ok, outputName).toBe(false);
          if (!failed.ok) {
            expect(failed.code, outputName).toBe("build-failed");
            expect(failed.message, outputName).toContain("Repair:");
          }
          expect(readdirSync(outDir), outputName).toEqual([outputName]);
          expect(readdirSync(blockingFolder), outputName).toEqual([]);
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
    60_000,
  );
});

describe.if(process.platform === "darwin")(
  "macOS native launcher process, signal, and environment isolation",
  () => {
    let ws: MacOsNativeWorkspace | undefined;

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

    test("links only libSystem statically (no CoreFoundation or Security framework linkage)", () => {
      const env = requireWs();
      const otool = Bun.spawnSync(["otool", "-L", env.launcherBin], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
      });
      expect(otool.exitCode).toBe(0);
      const linkedLibraries = otool.stdout
        .toString()
        .split("\n")
        .slice(1)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      expect(linkedLibraries.length).toBe(1);
      expect(linkedLibraries[0]).toContain(
        join("/", "usr", "lib", "libSystem.B.dylib"),
      );
      expect(linkedLibraries.join("\n")).not.toMatch(/CoreFoundation|Security/);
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

    test("handles argc == 0 with empty and dirty env, refuses closed FD 0/1/2, and enforces custody", () => {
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

      const argc0Dirty = Bun.spawnSync(
        [env.argcZeroBin, env.launcherBin, "env"],
        {
          cwd: env.root,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        },
      );
      expect(argc0Dirty.exitCode).toBe(0);
      expect(JSON.parse(argc0Dirty.stdout.toString())).toMatchObject({
        envCount: 0,
      });

      for (const redirect of ["0<&-", "1>&-", "2>&-"]) {
        const closedFd = Bun.spawnSync(
          ["/bin/sh", "-c", `'${env.launcherBin}' ok ${redirect}`],
          { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
        );
        expect(closedFd.exitCode).toBe(3);
      }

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

    test("preserves raw stdout/stderr, exit code 42, SIGTERM forwarding, and SIGINT process-group handoff", async () => {
      const env = requireWs();
      const stdioRun = Bun.spawnSync([env.launcherBin, "stdio-exit"], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(stdioRun.exitCode).toBe(42);
      expect(stdioRun.stdout.toString()).toBe("RAW_STDOUT_OK\n");
      expect(stdioRun.stderr.toString()).toBe("RAW_STDERR_OK\n");

      const termProc = Bun.spawn([env.launcherBin, "sleep-sigterm"], {
        cwd: env.root,
        stdout: "pipe",
        stderr: "pipe",
      });
      const termReader = termProc.stdout.getReader();
      await termReader.read();
      termReader.releaseLock();
      termProc.kill("SIGTERM");
      const termExit = await termProc.exited;
      const termStderr = await new Response(termProc.stderr).text();
      expect(termExit).toBe(143);
      expect(termStderr).toContain("CHILD_GOT_SIGTERM");

      const intProc = Bun.spawn(
        [
          "perl",
          "-MPOSIX",
          "-e",
          "POSIX::setsid(); exec @ARGV",
          env.launcherBin,
          "sleep-sigint",
        ],
        {
          cwd: env.root,
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      const intReader = intProc.stdout.getReader();
      await intReader.read();
      intReader.releaseLock();
      process.kill(-intProc.pid, "SIGINT");
      const intExit = await intProc.exited;
      const intStderr = await new Response(intProc.stderr).text();
      expect(intExit).toBe(17);
      expect(intStderr).toContain("CHILD_GOT_SIGINT");
    });
  },
);
