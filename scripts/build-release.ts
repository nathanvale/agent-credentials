import { mkdirSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import {
  cleanupPaths,
  compileMacOsProvisioner,
  compileNativeLauncher,
  findLinuxCompiler,
  formatBuildError,
  refuseUnusableOutput,
  resolveReleaseArtifacts,
  setExecutableModeMessage,
} from "./build-release-output.ts";
import {
  releaseSigningIdentifier,
  type SignedReleaseBinary,
  signAndVerifyReleaseBinary,
} from "./release-signing.ts";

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
  readonly timestamp: boolean;
  readonly credentialsBinPath: string;
  readonly expectUid: number;
  readonly allowNonRootForTests: boolean;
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

const usageLine =
  "Usage: bun run build:release --out-dir <dir> [--target release|broker] [--sign <identity>] [--identifier <id>] [--no-timestamp] [--credentials-bin-path <abs-path>] [--expect-uid <n>] [--allow-non-root-for-tests]";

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
  timestampOverride?: boolean;
  credentialsBinPath: string;
  expectUid: number;
  allowNonRootForTests: boolean;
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

function applyBooleanFlag(state: MutableArgs, flag: string): boolean {
  if (flag === "--allow-non-root-for-tests") {
    state.allowNonRootForTests = true;
    return true;
  }
  if (flag === "--no-timestamp") {
    state.timestampOverride = false;
    return true;
  }
  if (flag === "--timestamp") {
    state.timestampOverride = true;
    return true;
  }
  return false;
}

function validateSignedReleaseInvariants(
  state: MutableArgs,
): string | undefined {
  if (state.sign === "-") return undefined;
  if (state.credentialsBinPath !== defaultCredentialsBinPath) {
    return `Non-ad-hoc --sign "${state.sign}" refuses non-default --credentials-bin-path "${state.credentialsBinPath}". Repair: omit --credentials-bin-path for signed release builds or use --sign - for local test builds.`;
  }
  if (state.expectUid !== 0) {
    return `Non-ad-hoc --sign "${state.sign}" refuses non-zero --expect-uid (${String(state.expectUid)}). Repair: use --expect-uid 0 for signed release builds or use --sign - for local test builds.`;
  }
  if (state.identifier !== undefined) {
    return `Non-ad-hoc --sign "${state.sign}" refuses custom --identifier "${state.identifier}". Repair: omit --identifier so signed release binaries use their pinned per-binary identifiers.`;
  }
  if (state.allowNonRootForTests) {
    return `--allow-non-root-for-tests cannot be combined with non-ad-hoc --sign "${state.sign}". Repair: use --expect-uid 0 for signed release builds or --sign - for local test builds.`;
  }
  return undefined;
}

function validateBuildReleaseState(state: MutableArgs): string | undefined {
  if (state.outDir === undefined || state.outDir.trim() === "") {
    return `Missing required --out-dir. Repair: ${usageLine}`;
  }
  if (state.expectUid !== 0 && !state.allowNonRootForTests) {
    return `Non-zero --expect-uid (${String(state.expectUid)}) requires --allow-non-root-for-tests. Repair: omit --expect-uid for root-owned release builds or pass --allow-non-root-for-tests for local test builds.`;
  }
  return validateSignedReleaseInvariants(state);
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
    allowNonRootForTests: false,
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
    if (applyBooleanFlag(state, token)) continue;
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
  const validationError = validateBuildReleaseState(state);
  if (validationError !== undefined) {
    return { ok: false, code: "usage", message: validationError };
  }
  return {
    ok: true,
    options: {
      outDir: resolve(cwd, state.outDir ?? ""),
      target: state.target,
      sign: state.sign,
      ...(state.identifier === undefined
        ? {}
        : { identifier: state.identifier }),
      timestamp: state.timestampOverride ?? state.sign !== "-",
      credentialsBinPath: state.credentialsBinPath,
      expectUid: state.expectUid,
      allowNonRootForTests: state.allowNonRootForTests,
    },
  };
}

function resolveSigningIdentifier(
  binary: SignedReleaseBinary,
  options: BuildReleaseOptions,
): string {
  if (options.sign === "-" && options.identifier !== undefined) {
    return options.identifier;
  }
  return releaseSigningIdentifier(binary);
}

function setExecutableMode(filePath: string): BuildReleaseResult | undefined {
  const message = setExecutableModeMessage(filePath);
  return message === undefined ? undefined : fail("build-failed", message);
}

async function compileBunBinary(
  entrypoint: string,
  outfile: string,
): Promise<BuildReleaseResult | undefined> {
  let built: Awaited<ReturnType<typeof Bun.build>>;
  try {
    built = await Bun.build({
      entrypoints: [entrypoint],
      compile: {
        outfile,
        autoloadDotenv: false,
        autoloadBunfig: false,
        autoloadTsconfig: false,
        autoloadPackageJson: false,
      },
    });
  } catch (error) {
    return fail(
      "build-failed",
      `Bun.build failed for ${entrypoint}: ${formatBuildError(error)}. Repair: fix the build error and rerun bun run build:release.`,
    );
  }
  if (!built.success) {
    const logs = built.logs.map((entry) => entry.message).join("; ");
    return fail(
      "build-failed",
      `Bun.build failed for ${entrypoint}: ${logs}. Repair: fix the build error and rerun bun run build:release.`,
    );
  }
  return setExecutableMode(outfile);
}

function buildFailed(
  message: string | undefined,
): BuildReleaseResult | undefined {
  return message === undefined ? undefined : fail("build-failed", message);
}

type ReleaseArtifactOutputs = {
  readonly compiledOutfile: string;
  readonly launcherOutfile: string;
  readonly provisionerOutfile: string;
};

type AttemptedBuildFailure = {
  readonly failure: BuildReleaseResult;
  readonly attempted: readonly string[];
};

function buildAndSignMacOsArtifacts(
  repoRoot: string,
  options: BuildReleaseOptions,
  outputs: ReleaseArtifactOutputs,
): AttemptedBuildFailure | undefined {
  const clangPath = Bun.which("clang");
  const codesignPath = Bun.which("codesign");
  if (clangPath === null || codesignPath === null) {
    return {
      failure: fail(
        "toolchain-unavailable",
        "macOS release builds require clang and codesign. Repair: install Xcode Command Line Tools with xcode-select --install, then rerun bun run build:release.",
      ),
      attempted: [],
    };
  }
  const launcherFailure = buildFailed(
    compileNativeLauncher({
      repoRoot,
      credentialsBinPath: options.credentialsBinPath,
      expectUid: options.expectUid,
      launcherOutfile: outputs.launcherOutfile,
      compilerPath: clangPath,
      platform: "darwin",
    }),
  );
  if (launcherFailure !== undefined) {
    return { failure: launcherFailure, attempted: [outputs.launcherOutfile] };
  }
  const nativeOutputs = [outputs.launcherOutfile, outputs.provisionerOutfile];
  const provisionerFailure = buildFailed(
    compileMacOsProvisioner({
      repoRoot,
      expectUid: options.expectUid,
      provisionerOutfile: outputs.provisionerOutfile,
      clangPath,
    }),
  );
  if (provisionerFailure !== undefined) {
    return { failure: provisionerFailure, attempted: nativeOutputs };
  }
  const signedTargets: readonly {
    readonly binary: SignedReleaseBinary;
    readonly path: string;
  }[] = [
    { binary: "credentials-bin", path: outputs.compiledOutfile },
    { binary: "credentials", path: outputs.launcherOutfile },
    { binary: "credentials-provisioner", path: outputs.provisionerOutfile },
  ];
  for (const target of signedTargets) {
    const signResult = signAndVerifyReleaseBinary({
      codesignPath,
      binaryPath: target.path,
      sign: options.sign,
      identifier: resolveSigningIdentifier(target.binary, options),
      timestamp: options.timestamp,
      cwd: repoRoot,
    });
    if (!signResult.ok)
      return { failure: signResult, attempted: nativeOutputs };
  }
  return undefined;
}

function resolveLinuxReleaseCompiler(
  platform: NodeJS.Platform,
  target: BuildReleaseTarget,
): string | null | BuildReleaseResult {
  if (platform !== "linux" || target !== "release") return null;
  return (
    findLinuxCompiler() ??
    fail(
      "toolchain-unavailable",
      "No C compiler (clang, cc, or gcc) is available on Linux to build the credentials Service front. Repair: install clang or gcc, then rerun bun run build:release.",
    )
  );
}

function finishPlatformArtifacts(input: {
  readonly repoRoot: string;
  readonly options: BuildReleaseOptions;
  readonly platform: NodeJS.Platform;
  readonly linuxCcPath: string | null;
  readonly outputs: ReleaseArtifactOutputs;
}): BuildReleaseResult | undefined {
  if (input.linuxCcPath !== null) {
    const linuxFailure = buildFailed(
      compileNativeLauncher({
        repoRoot: input.repoRoot,
        credentialsBinPath: input.options.credentialsBinPath,
        expectUid: input.options.expectUid,
        launcherOutfile: input.outputs.launcherOutfile,
        compilerPath: input.linuxCcPath,
        platform: "linux",
      }),
    );
    if (linuxFailure !== undefined) {
      cleanupPaths([
        input.outputs.compiledOutfile,
        input.outputs.launcherOutfile,
      ]);
      return linuxFailure;
    }
    return undefined;
  }
  if (input.platform !== "darwin") return undefined;
  const macOsFailure = buildAndSignMacOsArtifacts(
    input.repoRoot,
    input.options,
    input.outputs,
  );
  if (macOsFailure === undefined) return undefined;
  cleanupPaths([input.outputs.compiledOutfile, ...macOsFailure.attempted]);
  return macOsFailure.failure;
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
  try {
    mkdirSync(options.outDir, { recursive: true });
  } catch (error) {
    return fail(
      "build-failed",
      `mkdir failed for ${options.outDir}: ${formatBuildError(error)}. Repair: pass a writable folder to --out-dir and rerun bun run build:release.`,
    );
  }
  const isBroker = options.target === "broker";
  const entrypoint = join(
    repoRoot,
    "src",
    "builds",
    isBroker ? "broker.ts" : "release.ts",
  );
  const outputs: ReleaseArtifactOutputs = {
    compiledOutfile: join(
      options.outDir,
      isBroker ? "credentials-broker" : "credentials-bin",
    ),
    launcherOutfile: join(options.outDir, "credentials"),
    provisionerOutfile: join(options.outDir, "credentials-provisioner"),
  };
  const linuxCompiler = resolveLinuxReleaseCompiler(platform, options.target);
  if (linuxCompiler !== null && typeof linuxCompiler !== "string")
    return linuxCompiler;
  const artifacts = resolveReleaseArtifacts(platform, linuxCompiler, outputs);
  for (const filePath of artifacts) {
    const outputRefusal = refuseUnusableOutput(filePath);
    if (outputRefusal !== undefined) return fail("build-failed", outputRefusal);
  }
  const compileFailure = await compileBunBinary(
    entrypoint,
    outputs.compiledOutfile,
  );
  if (compileFailure !== undefined) {
    cleanupPaths([outputs.compiledOutfile]);
    return compileFailure;
  }
  const platformFailure = finishPlatformArtifacts({
    repoRoot,
    options,
    platform,
    linuxCcPath: linuxCompiler,
    outputs,
  });
  return platformFailure ?? { ok: true, artifacts };
}

if (import.meta.main) {
  const result = await runBuildRelease(process.argv.slice(2));
  if (!result.ok) {
    process.stderr.write(`build:release [${result.code}]: ${result.message}\n`);
    process.exitCode = result.code === "usage" ? 2 : 1;
  }
}
