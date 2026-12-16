import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join, relative, resolve } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { liveBuild, liveTrustAnchorBuild } from "../../src/builds/live.ts";
import { releaseBuild } from "../../src/builds/release.ts";
import { releaseTrustAnchorPath } from "../../src/policy/trust-anchor.ts";
import { buildHostSeam, type HostSeam } from "../../src/shared/host-seam.ts";
import {
  readAbsolutePath,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  rootChainHostForPolicy,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  makeFixtureKeychainReference,
  makeRandomFixtureKeychainAccount,
  makeRandomFixtureService,
} from "../support/keychain-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";
import { collectReachableFiles } from "../support/trust-anchor-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");

describe("release build isolation and compiled binary guards", () => {
  test("src/builds/release.ts and src/builds/live.ts cannot statically reach in-memory-test-adapter.ts", () => {
    const releaseFiles = collectReachableFiles(
      join(repoRoot, "src/builds/release.ts"),
    );
    const liveFiles = collectReachableFiles(
      join(repoRoot, "src/builds/live.ts"),
    );
    const forbidden = resolve(
      repoRoot,
      "src/adapters/in-memory-test-adapter.ts",
    );
    expect(releaseFiles.has(forbidden)).toBe(false);
    expect(liveFiles.has(forbidden)).toBe(false);
  });

  test("positive control: Bun.Transpiler import scan catches planted static, bare, and dynamic imports of in-memory-test-adapter.ts", () => {
    const root = testFolder("ac5-transpiler-scan-");
    try {
      const forbidden = resolve(
        repoRoot,
        "src/adapters/in-memory-test-adapter.ts",
      );
      const rawRelative = relative(root, forbidden);
      const relativeSpecifier = rawRelative.startsWith(".")
        ? rawRelative
        : `./${rawRelative}`;
      const plantedStatic = join(root, "planted-static.ts");
      const plantedDynamic = join(root, "planted-dynamic.ts");
      const plantedBare = join(root, "planted-bare.ts");
      writeFileSync(
        plantedStatic,
        `import { buildInMemoryTestAdapter } from ${JSON.stringify(relativeSpecifier)};\nexport const x = buildInMemoryTestAdapter;\n`,
      );
      writeFileSync(
        plantedDynamic,
        `export async function load() { return await import(${JSON.stringify(relativeSpecifier)}); }\n`,
      );
      writeFileSync(
        plantedBare,
        `import ${JSON.stringify(relativeSpecifier)};\n`,
      );

      expect(collectReachableFiles(plantedStatic).has(forbidden)).toBe(true);
      expect(collectReachableFiles(plantedDynamic).has(forbidden)).toBe(true);
      expect(collectReachableFiles(plantedBare).has(forbidden)).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative control: Bun.Transpiler import scan catches planted extensionless import of in-memory-test-adapter", () => {
    const root = testFolder("ac5-transpiler-extensionless-");
    try {
      const forbidden = resolve(
        repoRoot,
        "src/adapters/in-memory-test-adapter.ts",
      );
      const rawRelative = relative(root, forbidden).replace(/\.ts$/, "");
      const extensionlessSpecifier = rawRelative.startsWith(".")
        ? rawRelative
        : `./${rawRelative}`;
      const plantedExtensionless = join(root, "planted-extensionless.ts");
      writeFileSync(
        plantedExtensionless,
        `import { buildInMemoryTestAdapter } from ${JSON.stringify(extensionlessSpecifier)};\nexport const x = buildInMemoryTestAdapter;\n`,
      );
      expect(collectReachableFiles(plantedExtensionless).has(forbidden)).toBe(
        true,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("importing src/cli.ts has zero import side effects", () => {
    const cliPath = join(repoRoot, "src/cli.ts");
    const ran = Bun.spawnSync(
      [process.execPath, "-e", `await import(${JSON.stringify(cliPath)});`],
      {
        cwd: repoRoot,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
        killSignal: "SIGKILL",
      },
    );
    expect({
      exitCode: ran.exitCode,
      stdout: ran.stdout.toString(),
      stderr: ran.stderr.toString(),
    }).toEqual({ exitCode: 0, stdout: "", stderr: "" });
  });

  test("importing src/builds/release.ts and src/builds/live.ts has zero import side effects and pins release build constants", async () => {
    const previousExitCode = process.exitCode;
    const releaseMod = await import("../../src/builds/release.ts");
    const liveMod = await import("../../src/builds/live.ts");
    expect(typeof releaseMod.releaseBuild).toBe("function");
    expect(typeof releaseMod.runReleaseCli).toBe("function");
    expect(typeof liveMod.liveBuild).toBe("function");
    expect(typeof liveMod.liveTrustAnchorBuild).toBe("function");
    const root = testFolder("ac3-live-");
    try {
      expect(releaseTrustAnchorPath().value).toBe(
        join("/", "private", "etc", "agent-credentials", "trust-anchor.json"),
      );
      const releaseSource = readFileSync(
        join(repoRoot, "src/builds/release.ts"),
        "utf8",
      );
      expect(releaseSource).toContain("releaseTrustAnchorPath()");
      expect(releaseSource).toContain("buildCodesignVerifier()");
      expect(releaseSource).toContain("buildServiceAccountAdapter");
      expect(releaseSource).toContain("buildDesktopAppAdapter");
      expect(releaseSource).toContain("buildKeychainAdapter");
      expect(releaseSource).not.toContain("in-memory-test");
      const liveSource = readFileSync(
        join(repoRoot, "src/builds/live.ts"),
        "utf8",
      );
      expect(liveSource).toContain("buildReleaseAdapters");
      expect(liveSource).toContain("buildTrustAnchorReleaseCli");
      expect(liveSource).not.toContain("in-memory-test");
      const live = liveMod.liveBuild({
        policyPath: join(root, "policy.json"),
        stateRoot: join(root, "state"),
      });
      expect(live.contract).toBeDefined();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
    expect(process.exitCode).toBe(previousExitCode);
  });

  test("runtime registration: liveTrustAnchorBuild and liveBuild register keychain and releaseBuild refuses when unconfigured", async () => {
    const root = testFolder("ac10-release-keychain-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const chainTop = join(root, "chain-top");
      const policyFolder = join(chainTop, "policy-dir");
      const anchorFolder = join(chainTop, "anchor-dir");
      const anchorStateRoot = join(root, "anchor-state");
      const liveStateRoot = join(root, "live-state");
      for (const folder of [userHome, workingFolder, callerFolder]) {
        mkdirSync(folder, { recursive: true, mode: 0o700 });
        chmodSync(folder, 0o700);
      }
      for (const folder of [chainTop, policyFolder, anchorFolder]) {
        mkdirSync(folder, { recursive: true, mode: 0o755 });
        chmodSync(folder, 0o755);
      }
      const userHomePath = readAbsolutePath(userHome);
      expect(userHomePath).toBeDefined();
      if (userHomePath === undefined) return;

      const service = makeRandomFixtureService();
      const account = makeRandomFixtureKeychainAccount();
      const childPath = join(root, "fixture-child.ts");
      writeFileSync(childPath, `#!${process.execPath}\nprocess.exit(0);\n`, {
        mode: 0o700,
      });
      chmodSync(childPath, 0o700);
      const policyPath = writePolicyFile(
        policyFolder,
        "policy.json",
        {
          scopes: {
            "keychain-scope": {
              adapter: "keychain",
              service,
            },
          },
          rules: [
            {
              label: "keychain-registered",
              name: "Keychain registration check",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                {
                  scope: "keychain-scope",
                  reference: makeFixtureKeychainReference(service, account),
                },
              ],
            },
          ],
        },
        { folderMode: 0o700 },
      );
      const anchorPath = join(anchorFolder, "trust-anchor.json");
      writeFileSync(
        anchorPath,
        JSON.stringify({
          kind: "local-macos",
          policyPath,
          stateRoot: anchorStateRoot,
        }),
        { mode: 0o644 },
      );
      chmodSync(anchorPath, 0o644);

      const baseHost = buildHostSeam();
      const policyChain = rootChainHostForPolicy(policyPath, { chainTop });
      const anchorChain = rootChainHostForPolicy(anchorPath, { chainTop });
      const releaseHost: HostSeam = {
        userHome: userHomePath,
        callerFolder: () => callerFolder,
        environment: {},
        epochSeconds: baseHost.epochSeconds,
        uid: baseHost.uid,
        ownerUidForPath: (path, statUid) =>
          policyChain.ownerUidForPath(path, statUid) === 0 ||
          anchorChain.ownerUidForPath(path, statUid) === 0
            ? 0
            : statUid,
        chainTop: requireAbsolutePath(chainTop, "chainTop"),
        platform: "darwin",
      };
      const liveHost: HostSeam = {
        userHome: userHomePath,
        callerFolder: () => callerFolder,
        environment: {},
        epochSeconds: baseHost.epochSeconds,
        uid: baseHost.uid,
        ownerUidForPath: baseHost.ownerUidForPath,
        chainTop: baseHost.chainTop,
        platform: baseHost.platform,
      };

      const unconfiguredRelease = releaseBuild(releaseHost);
      expect(unconfiguredRelease.ok).toBe(false);

      const anchoredLive = liveTrustAnchorBuild(anchorPath, releaseHost);
      expect(anchoredLive.ok).toBe(true);
      if (!anchoredLive.ok) return;
      const anchoredResult = await runInProcess(
        anchoredLive.cli.contract,
        anchoredLive.cli.setup,
      )(["check", "--json"]);
      expect(anchoredResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              scopes: [
                {
                  scope: "keychain-scope",
                  adapter: "keychain",
                },
              ],
            },
          },
        },
      });

      const live = liveBuild({
        policyPath,
        stateRoot: liveStateRoot,
        host: liveHost,
      });
      const liveResult = await runInProcess(
        live.contract,
        live.setup,
      )(["check", "--json"]);
      expect(liveResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              scopes: [
                {
                  scope: "keychain-scope",
                  adapter: "keychain",
                },
              ],
            },
          },
        },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("buildLaunchShim produces #!/usr/bin/dash with /usr/bin/env -i", () => {
    const binaryPath = readAbsolutePath(join("/", "bin", "credentials-bin"));
    expect(binaryPath).toBeDefined();
    if (binaryPath === undefined) return;
    const shim = buildLaunchShim(binaryPath);
    expect(shim.startsWith("#!/usr/bin/dash\n")).toBe(true);
    expect(shim).toContain("env -i");
    expect(shim).toContain(binaryPath.value);
  });

  test("pinned Bun 1.4.5 compiled test build enforces empty-env guard and disables bunfig/dotenv autoload", () => {
    const root = testFolder("ac3-compile-");
    const bunBuildFilesBefore = readdirSync(repoRoot).filter((entry) =>
      entry.endsWith(".bun-build"),
    );
    try {
      const binaryPath = join(root, "credentials-test");
      const compile = Bun.spawnSync(
        [
          process.execPath,
          "build",
          "--compile",
          "--no-compile-autoload-bunfig",
          "--no-compile-autoload-dotenv",
          join(repoRoot, "src/builds/test.ts"),
          "--outfile",
          binaryPath,
        ],
        { cwd: root, stdout: "pipe", stderr: "pipe", timeout: 30_000 },
      );
      expect(compile.exitCode).toBe(0);
      const bunBuildFilesAfter = readdirSync(repoRoot).filter((entry) =>
        entry.endsWith(".bun-build"),
      );
      expect(bunBuildFilesAfter).toEqual(bunBuildFilesBefore);

      writeFileSync(
        join(root, "bunfig.toml"),
        'preload = ["./nonexistent-preload.ts"]\n',
      );
      writeFileSync(join(root, ".env"), "PLANTED_ENV_VAR=from-dotenv\n");

      const directNonEmpty = Bun.spawnSync([binaryPath, "pending", "--json"], {
        cwd: root,
        env: { PLANTED: "1" },
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
      });
      expect(directNonEmpty.exitCode).toBe(3);
      expect(directNonEmpty.stdout.toString()).toContain(
        "DOMAIN_CREDENTIALS_UNAVAILABLE",
      );

      const cleanEnv = Bun.spawnSync([binaryPath, "--help"], {
        cwd: root,
        env: {},
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
      });
      expect(cleanEnv.exitCode).toBe(0);
      expect(cleanEnv.stdout.toString()).toContain("check");
      expect(cleanEnv.stdout.toString()).toContain("exec");
      expect(cleanEnv.stdout.toString()).toContain("pending");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test.skipIf(!existsSync(join("/", "usr", "bin", "dash")))(
    "Linux: launch shim executed via /usr/bin/dash runs compiled test binary cleanly with planted PATH, HOME, SHELLOPTS, and PS4",
    () => {
      const root = testFolder("ac3-shim-linux-");
      try {
        const binaryPath = join(root, "credentials-test");
        const compile = Bun.spawnSync(
          [
            process.execPath,
            "build",
            "--compile",
            "--no-compile-autoload-bunfig",
            "--no-compile-autoload-dotenv",
            join(repoRoot, "src/builds/test.ts"),
            "--outfile",
            binaryPath,
          ],
          { cwd: root, stdout: "pipe", stderr: "pipe", timeout: 30_000 },
        );
        expect(compile.exitCode).toBe(0);

        const absoluteBinary = readAbsolutePath(binaryPath);
        expect(absoluteBinary).toBeDefined();
        if (absoluteBinary === undefined) return;

        const shimPath = join(root, "credentials");
        writeFileSync(shimPath, buildLaunchShim(absoluteBinary, "linux"), {
          mode: 0o700,
        });
        chmodSync(shimPath, 0o700);

        const markerFile = join(root, "ps4-marker");
        const fakeBin = join(root, "fake-bin");
        const touchPath = join("/", "usr", "bin", "touch");
        const plantedEnv: Record<string, string> = {
          PATH: fakeBin,
          HOME: join(root, "planted-home"),
          SHELLOPTS: "xtrace",
          PS4: `$(${touchPath} '${markerFile}')`,
        };
        const dashPath = join("/", "usr", "bin", "dash");

        const viaDash = Bun.spawnSync([dashPath, shimPath, "--help"], {
          cwd: root,
          env: plantedEnv,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        });
        expect(viaDash.exitCode).toBe(0);
        expect(viaDash.stdout.toString()).toContain("exec");
        expect(viaDash.stdout.toString()).toContain("pending");
        expect(existsSync(markerFile)).toBe(false);

        const directShim = Bun.spawnSync([shimPath, "--help"], {
          cwd: root,
          env: plantedEnv,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        });
        expect(directShim.exitCode).toBe(0);
        expect(directShim.stdout.toString()).toContain("exec");
        expect(directShim.stdout.toString()).toContain("pending");
        expect(existsSync(markerFile)).toBe(false);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );
});
