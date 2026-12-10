import { chmodSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { openSsfC17Flags } from "./check-native.ts";

export type BuildReleaseTarget = "release" | "broker";

export type BuildReleaseErrorCode =
  | "usage"
  | "toolchain-unavailable"
  | "build-failed"
  | "codesign-failed";

export type BuildReleaseOptions = {
  readonly outDir: string;
  readonly target: BuildReleaseTarget;
  readonly sign: string;
  readonly identifier?: string;
  readonly credentialsBinPath: string;
  readonly expectUid: number;
};

export type BuildReleaseResult =
  | {
      readonly ok: true;
      readonly artifacts: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code: BuildReleaseErrorCode;
      readonly message: string;
    };

const defaultCredentialsBinPath = join(
  "/",
  "usr",
  "local",
  "libexec",
  "agent-credentials",
  "credentials-bin",
);

const forbiddenEntitlements: readonly string[] = [
  "allow-dyld-environment-variables",
  "disable-library-validation",
  "allow-unsigned-executable-memory",
];

const usageLine =
  "Usage: bun run build:release --out-dir <dir> [--target release|broker] [--sign <identity>] [--identifier <id>] [--credentials-bin-path <abs-path>] [--expect-uid <n>]";

function fail(
  code: BuildReleaseErrorCode,
  message: string,
): BuildReleaseResult {
  return { ok: false, code, message };
}

function readOptionValue(
  argv: readonly string[],
  index: number,
  flag: string,
):
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly message: string } {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith("--")) {
    return {
      ok: false,
      message: `${flag} requires a value. Repair: ${usageLine}`,
    };
  }
  return { ok: true, value };
}

function parseExpectUid(raw: string): number | undefined {
  if (!/^\d+$/.test(raw)) return undefined;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

type MutableArgs = {
  outDir?: string;
  target: BuildReleaseTarget;
  sign: string;
  identifier?: string;
  credentialsBinPath: string;
  expectUid: number;
};

function applyArgFlag(
  state: MutableArgs,
  flag: string,
  value: string,
): string | undefined {
  switch (flag) {
    case "--out-dir": {
      state.outDir = value;
      return undefined;
    }
    case "--target": {
      if (value !== "release" && value !== "broker") {
        return `Invalid --target "${value}". Repair: pass --target release or --target broker.`;
      }
      state.target = value;
      return undefined;
    }
    case "--sign": {
      state.sign = value;
      return undefined;
    }
    case "--identifier": {
      state.identifier = value;
      return undefined;
    }
    case "--credentials-bin-path": {
      if (!isAbsolute(value) || value.includes('"') || value.includes("\0")) {
        return `--credentials-bin-path must be a clean absolute path. Repair: pass an absolute path such as ${defaultCredentialsBinPath}.`;
      }
      state.credentialsBinPath = value;
      return undefined;
    }
    case "--expect-uid": {
      const parsed = parseExpectUid(value);
      if (parsed === undefined) {
        return `Invalid --expect-uid "${value}". Repair: pass a non-negative integer UID.`;
      }
      state.expectUid = parsed;
      return undefined;
    }
    default: {
      return `Unknown option "${flag}". Repair: ${usageLine}`;
    }
  }
}

export function parseBuildReleaseArgs(
  argv: readonly string[],
  cwd: string = process.cwd(),
):
  | { readonly ok: true; readonly options: BuildReleaseOptions }
  | { readonly ok: false; readonly code: "usage"; readonly message: string } {
  const state: MutableArgs = {
    target: "release",
    sign: "-",
    credentialsBinPath: defaultCredentialsBinPath,
    expectUid: 0,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === undefined) continue;
    if (!token.startsWith("--")) {
      return {
        ok: false,
        code: "usage",
        message: `Unexpected positional argument "${token}". Repair: ${usageLine}`,
      };
    }
    const read = readOptionValue(argv, index, token);
    if (!read.ok) {
      return { ok: false, code: "usage", message: read.message };
    }
    const error = applyArgFlag(state, token, read.value);
    if (error !== undefined) {
      return { ok: false, code: "usage", message: error };
    }
    index += 1;
  }
  if (state.outDir === undefined || state.outDir.trim() === "") {
    return {
      ok: false,
      code: "usage",
      message: `Missing required --out-dir. Repair: ${usageLine}`,
    };
  }
  return {
    ok: true,
    options: {
      outDir: resolve(cwd, state.outDir),
      target: state.target,
      sign: state.sign,
      ...(state.identifier === undefined
        ? {}
        : { identifier: state.identifier }),
      credentialsBinPath: state.credentialsBinPath,
      expectUid: state.expectUid,
    },
  };
}

function cleanupPaths(paths: readonly string[]): void {
  for (const filePath of paths) {
    if (existsSync(filePath)) {
      rmSync(filePath, { force: true });
    }
  }
}

function runTool(
  command: readonly string[],
  cwd: string,
  timeoutMs = 60_000,
): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const ran = Bun.spawnSync([...command], {
    cwd,
    stdout: "pipe",
    stderr: "pipe",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
  });
  return {
    exitCode: ran.exitedDueToTimeout ? 124 : ran.exitCode,
    stdout: ran.stdout.toString(),
    stderr: ran.stderr.toString(),
  };
}

function signAndVerifyBinary(
  codesignPath: string,
  binaryPath: string,
  options: BuildReleaseOptions,
  repoRoot: string,
): BuildReleaseResult | undefined {
  const signArgs = [
    codesignPath,
    "--force",
    "--options",
    "runtime",
    "--sign",
    options.sign,
  ];
  if (options.sign !== "-") {
    signArgs.push("--timestamp");
    if (options.identifier !== undefined) {
      signArgs.push("--identifier", options.identifier);
    }
  }
  signArgs.push(binaryPath);
  const signed = runTool(signArgs, repoRoot);
  if (signed.exitCode !== 0) {
    return fail(
      "codesign-failed",
      `codesign failed for ${binaryPath}: ${signed.stderr.trim()}. Repair: verify signing identity "${options.sign}" and rerun bun run build:release.`,
    );
  }
  const verified = runTool(
    [codesignPath, "--verify", "--deep", "--strict", binaryPath],
    repoRoot,
  );
  if (verified.exitCode !== 0) {
    return fail(
      "codesign-failed",
      `codesign --verify failed for ${binaryPath}: ${verified.stderr.trim()}. Repair: rebuild and re-sign with bun run build:release.`,
    );
  }
  const entitlements = runTool(
    [codesignPath, "-d", "--entitlements", "-", binaryPath],
    repoRoot,
  );
  const combined = `${entitlements.stdout}\n${entitlements.stderr}`;
  const forbidden = forbiddenEntitlements.find((entry) =>
    combined.includes(entry),
  );
  if (forbidden !== undefined) {
    return fail(
      "codesign-failed",
      `${binaryPath} carries forbidden entitlement "${forbidden}". Repair: sign with zero entitlements using bun run build:release.`,
    );
  }
  return undefined;
}

async function compileBunBinary(
  entrypoint: string,
  outfile: string,
): Promise<BuildReleaseResult | undefined> {
  const built = await Bun.build({
    entrypoints: [entrypoint],
    compile: {
      outfile,
      autoloadDotenv: false,
      autoloadBunfig: false,
      autoloadTsconfig: false,
      autoloadPackageJson: false,
    },
  });
  if (!built.success) {
    const logs = built.logs.map((entry) => entry.message).join("; ");
    return fail(
      "build-failed",
      `Bun.build failed for ${entrypoint}: ${logs}. Repair: fix the build error and rerun bun run build:release.`,
    );
  }
  chmodSync(outfile, 0o755);
  return undefined;
}

function buildMacOsLauncher(
  repoRoot: string,
  options: BuildReleaseOptions,
  launcherOutfile: string,
  clangPath: string,
): BuildReleaseResult | undefined {
  const frameSource = join(repoRoot, "native", "keychain-pipe-frame.c");
  const launcherSource = join(repoRoot, "native", "native-launcher.c");
  const compiled = runTool(
    [
      clangPath,
      ...openSsfC17Flags,
      `-DCRED_TARGET_BIN="${options.credentialsBinPath}"`,
      `-DCRED_EXPECT_UID=${String(options.expectUid)}U`,
      frameSource,
      launcherSource,
      "-framework",
      "Security",
      "-framework",
      "CoreFoundation",
      "-o",
      launcherOutfile,
    ],
    repoRoot,
  );
  if (compiled.exitCode !== 0) {
    return fail(
      "build-failed",
      `clang failed building native launcher: ${compiled.stderr.trim()}. Repair: fix the C build error and rerun bun run build:release.`,
    );
  }
  chmodSync(launcherOutfile, 0o755);
  return undefined;
}

export async function runBuildRelease(
  argv: readonly string[],
  repoRoot: string = join(import.meta.dir, ".."),
  platform: NodeJS.Platform = process.platform,
): Promise<BuildReleaseResult> {
  const parsed = parseBuildReleaseArgs(argv);
  if (!parsed.ok) return parsed;
  const { options } = parsed;
  if (options.target === "broker" && platform === "darwin") {
    return fail(
      "usage",
      "Target broker is Linux-only. Repair: pass --target release on macOS.",
    );
  }
  mkdirSync(options.outDir, { recursive: true });
  const created: string[] = [];
  const entrypoint = join(
    repoRoot,
    "src",
    "builds",
    options.target === "broker" ? "broker.ts" : "release.ts",
  );
  const compiledOutfile = join(
    options.outDir,
    options.target === "broker" ? "credentials-broker" : "credentials-bin",
  );
  created.push(compiledOutfile);
  const bunFailure = await compileBunBinary(entrypoint, compiledOutfile);
  if (bunFailure !== undefined) {
    cleanupPaths(created);
    return bunFailure;
  }
  if (platform !== "darwin") {
    return { ok: true, artifacts: created };
  }
  const clangPath = Bun.which("clang");
  const codesignPath = Bun.which("codesign");
  if (clangPath === null || codesignPath === null) {
    cleanupPaths(created);
    return fail(
      "toolchain-unavailable",
      "macOS release builds require clang and codesign. Repair: install Xcode Command Line Tools with xcode-select --install, then rerun bun run build:release.",
    );
  }
  const launcherOutfile = join(options.outDir, "credentials");
  created.push(launcherOutfile);
  const launcherFailure = buildMacOsLauncher(
    repoRoot,
    options,
    launcherOutfile,
    clangPath,
  );
  if (launcherFailure !== undefined) {
    cleanupPaths(created);
    return launcherFailure;
  }
  for (const artifact of [compiledOutfile, launcherOutfile]) {
    const signFailure = signAndVerifyBinary(
      codesignPath,
      artifact,
      options,
      repoRoot,
    );
    if (signFailure !== undefined) {
      cleanupPaths(created);
      return signFailure;
    }
  }
  return { ok: true, artifacts: created };
}

if (import.meta.main) {
  const result = await runBuildRelease(process.argv.slice(2));
  if (!result.ok) {
    process.stderr.write(`build:release [${result.code}]: ${result.message}\n`);
    process.exitCode = result.code === "usage" ? 2 : 1;
  }
}
