import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import {
  compileMacOsLauncher,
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
        readsSucceeded: 8,
        ninthClosed: true,
        envCount: 0,
      });

      const serviceReadRun = Bun.spawnSync(
        [
          env.asanLauncherBin,
          "service",
          "launch",
          "pipe-read",
          testService,
          testAccount,
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(serviceReadRun.exitCode).toBe(0);
      expect(JSON.parse(serviceReadRun.stdout.toString())).toEqual({
        greeting: "ACLP0001",
        tag: 0,
        body: testSecret,
        readsSucceeded: 8,
        ninthClosed: true,
        envCount: 0,
      });

      for (const readinessRoute of [
        ["check"],
        ["service", "plan"],
        ["service", "status"],
        ["service", "install"],
      ] as const) {
        const refusedRead = Bun.spawnSync(
          [
            env.asanLauncherBin,
            ...readinessRoute,
            "pipe-read-refused",
            testService,
            testAccount,
          ],
          { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
        );
        expect(refusedRead.exitCode).toBe(0);
        expect(JSON.parse(refusedRead.stdout.toString())).toEqual({
          greeting: "ACLP0001",
          probeTag: 0,
          probeLen: 0,
          readClosed: true,
        });
      }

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
        readsSucceeded: 8,
        ninthClosed: true,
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

    test("end-to-end: real compiled Native launcher serves real Keychain item to keychain-pipe.ts child over FD 3", async () => {
      const env = requireWs();
      const e2eService = "ac6.native.e2e.pipe";
      const e2eAccount = "e2e-account";
      const e2eSecret = "REAL_KEYCHAIN_PIPE_E2E_VALUE";
      const pipeModulePath = join(repoRoot, "src/adapters/keychain-pipe.ts");
      const childSourcePath = join(env.root, "e2e-pipe-child.ts");
      writeFileSync(
        childSourcePath,
        `import { fstatSync } from "node:fs";
import { buildKeychainPipe } from ${JSON.stringify(pipeModulePath)};
const args = process.argv.slice(2);
const mode = args[0] ?? "";
const service = args[1] ?? "";
const account = args[2] ?? "";
const pipe = buildKeychainPipe();
const outcome = mode === "check"
  ? await pipe.probeSecret({ service, account, timeoutMilliseconds: 5_000 })
  : await pipe.readSecret({ service, account, timeoutMilliseconds: 5_000, maxBytes: 16_384 });
pipe.close();
let fdClosed = false;
try { fstatSync(3); } catch { fdClosed = true; }
console.log(JSON.stringify({ outcome, fdClosed }));
`,
      );
      const childBin = join(env.root, "e2e-pipe-child-bin");
      const built = await Bun.build({
        entrypoints: [childSourcePath],
        compile: {
          outfile: childBin,
          autoloadDotenv: false,
          autoloadBunfig: false,
          autoloadTsconfig: false,
          autoloadPackageJson: false,
        },
      });
      expect(built.success).toBe(true);
      chmodSync(childBin, 0o755);
      expect(
        Bun.spawnSync(
          [
            "codesign",
            "--force",
            "--options",
            "runtime",
            "--sign",
            "-",
            childBin,
          ],
          { cwd: env.root, stdout: "pipe", stderr: "pipe" },
        ).exitCode,
      ).toBe(0);

      const e2eLauncher = join(env.root, "credentials-e2e");
      compileMacOsLauncher(
        repoRoot,
        env.root,
        env.keychainPath,
        e2eLauncher,
        childBin,
        env.uid,
      );
      const provisioned = Bun.spawnSync(
        [
          env.provisionerBin,
          "delete-create",
          env.keychainPath,
          e2eService,
          e2eAccount,
          e2eSecret,
          e2eLauncher,
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe" },
      );
      expect(provisioned.exitCode).toBe(0);

      const probed = Bun.spawnSync(
        [e2eLauncher, "check", e2eService, e2eAccount],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(probed.exitCode).toBe(0);
      expect(JSON.parse(probed.stdout.toString())).toEqual({
        outcome: { kind: "ready" },
        fdClosed: true,
      });

      const read = Bun.spawnSync(
        [e2eLauncher, "exec", e2eService, e2eAccount],
        {
          cwd: env.root,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        },
      );
      expect(read.exitCode).toBe(0);
      expect(JSON.parse(read.stdout.toString())).toEqual({
        outcome: { kind: "secret", value: e2eSecret },
        fdClosed: true,
      });
    });

    test("idle gap longer than CRED_LOOKUP_TIMEOUT_MS between probes does not close the Keychain pipe", () => {
      const env = requireWs();
      const idleService = "ac6.native.idle.timeout";
      const idleAccount = "idle-account";
      const idleLauncher = join(env.root, "credentials-idle-timeout");
      compileMacOsLauncher(
        repoRoot,
        env.root,
        env.keychainPath,
        idleLauncher,
        env.probeBin,
        env.uid,
        ["-DCRED_LOOKUP_TIMEOUT_MS=200LL"],
      );
      const provisioned = Bun.spawnSync(
        [
          env.provisionerBin,
          "delete-create",
          env.keychainPath,
          idleService,
          idleAccount,
          "IDLE_SECRET_VALUE",
          idleLauncher,
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe" },
      );
      expect(provisioned.exitCode).toBe(0);

      const ran = Bun.spawnSync(
        [
          idleLauncher,
          "check",
          "pipe-probe-idle",
          idleService,
          idleAccount,
          "350",
        ],
        { cwd: env.root, stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(ran.exitCode).toBe(0);
      expect(JSON.parse(ran.stdout.toString())).toEqual({
        greeting: "ACLP0001",
        first: { tag: 0, len: 0 },
        second: { tag: 0, len: 0 },
      });
    });
  },
);
