import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import {
  type MacOsNativeWorkspace,
  setupMacOsNativeWorkspace,
  teardownMacOsNativeWorkspace,
} from "../support/native-launcher-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");

describe.if(process.platform === "darwin")(
  "macOS native launcher Keychain pipe, negative controls, and release build",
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

    test("serves Keychain pipe read/probe/missing/malformed under ASan and beats rogue item via delete-then-create", () => {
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

      const rogueReadBefore = Bun.spawnSync(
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
      expect(rogueReadBefore.exitCode).toBe(0);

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

      const rogueReadAfter = Bun.spawnSync(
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
      expect(rogueReadAfter.exitCode).toBe(1);
      expect(rogueReadAfter.stdout.toString().trim()).toBe("-25293");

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

      const missingProbe = Bun.spawnSync(
        [
          env.asanLauncherBin,
          "check",
          "pipe-probe",
          testService,
          "nonexistent-account",
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(missingProbe.exitCode).toBe(0);
      expect(JSON.parse(missingProbe.stdout.toString())).toEqual({
        greeting: "ACLP0001",
        tag: 1,
        len: 0,
      });

      const missingRead = Bun.spawnSync(
        [
          env.asanLauncherBin,
          "exec",
          "pipe-read",
          testService,
          "nonexistent-account",
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(missingRead.exitCode).toBe(0);
      expect(JSON.parse(missingRead.stdout.toString())).toEqual({
        greeting: "ACLP0001",
        tag: 1,
        body: "",
        secondClosed: true,
        envCount: 0,
      });

      for (const malformedMode of [
        "pipe-malformed-oversized",
        "pipe-malformed-utf8",
      ]) {
        const malformed = Bun.spawnSync(
          [env.asanLauncherBin, "exec", malformedMode],
          { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
        );
        expect(malformed.exitCode).toBe(0);
        expect(malformed.stderr.toString()).not.toMatch(
          /AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|ERROR:|SUMMARY:/i,
        );
        expect(JSON.parse(malformed.stdout.toString())).toEqual({
          greeting: "ACLP0001",
          closed: true,
        });
      }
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
          "--allow-non-root-for-tests",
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
