import { chmodSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import {
  readAbsolutePath,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { minimalPath } from "./live-playground-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");

type LiveTrustAnchorPaths = {
  readonly trustAnchorPath: string;
  readonly defaultCanaryPath: string;
  readonly defaultNegativeControlTrustAnchorPath: string;
  readonly launchShimPath: string;
  readonly compiledBinaryPath: string;
  readonly legacyShimPath: string;
  readonly defaultNegativeControlCredentialPolicyPath: string;
};

export function liveTrustAnchorPaths(userHome: string): LiveTrustAnchorPaths {
  const trustAnchorFolder = join("/", "private", "etc", "agent-credentials");
  return {
    trustAnchorPath: join(trustAnchorFolder, "trust-anchor.json"),
    defaultCanaryPath: join(trustAnchorFolder, "canary.txt"),
    defaultNegativeControlTrustAnchorPath: join(
      trustAnchorFolder,
      "nc-user-policy-anchor.json",
    ),
    launchShimPath: join("/", "usr", "local", "bin", "credentials"),
    compiledBinaryPath: join(
      "/",
      "usr",
      "local",
      "libexec",
      "agent-credentials",
      "credentials-bin",
    ),
    legacyShimPath: join(userHome, ".local", "bin", "credentials"),
    defaultNegativeControlCredentialPolicyPath: join(
      userHome,
      ".config",
      "agent-credentials",
      "nc-live-policy.json",
    ),
  };
}

const apfsAclLinePattern =
  /^\s*\d+:\s+user:([^\s]+)\s+(?:inherited\s+)?allow\s+([^\s]+)\s*$/;

function readObjectField(value: unknown, field: string): unknown {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }
  return Object.entries(value).find(([key]) => key === field)?.[1];
}

export function hasApfsUserReadAcl(
  lsOutput: string,
  username: string,
): boolean {
  if (username.length === 0) return false;
  for (const line of lsOutput.split(/\r?\n/)) {
    const matched = apfsAclLinePattern.exec(line);
    if (matched === null) continue;
    const entryUser = matched[1];
    const permissionList = matched[2];
    if (
      entryUser === username &&
      permissionList !== undefined &&
      permissionList.split(",").includes("read")
    ) {
      return true;
    }
  }
  return false;
}

export function isValidCredentialsCheckEnvelope(rawJson: string): boolean {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return false;
  }
  const result = readObjectField(parsed, "result");
  if (readObjectField(result, "commandIdentity") !== "credentials.check") {
    return false;
  }
  if (readObjectField(result, "causeCode") !== "SUCCESS_UNCHANGED") {
    return false;
  }
  const data = readObjectField(result, "data");
  return Array.isArray(readObjectField(data, "scopes"));
}

export function isValidLaunchShimScript(
  scriptContent: string,
  expectedBinaryPath: string,
): boolean {
  return (
    scriptContent ===
    buildLaunchShim(requireAbsolutePath(expectedBinaryPath, "binaryPath"))
  );
}

export function isPathInsideUserConfig(
  filePath: string,
  userHome: string,
): boolean {
  const configRoot = resolve(join(userHome, ".config"));
  const resolvedTarget = resolve(filePath);
  const relativePath = relative(configRoot, resolvedTarget);
  return (
    relativePath.length > 0 &&
    !relativePath.startsWith("..") &&
    !isAbsolute(relativePath)
  );
}

export function captureErrorCode(action: () => void): string | undefined {
  try {
    action();
    return undefined;
  } catch (error) {
    if (typeof error !== "object" || error === null) return undefined;
    const code: unknown = Reflect.get(error, "code");
    return typeof code === "string" ? code : undefined;
  }
}

export function compileLiveTrustAnchorBuildWithShim(
  root: string,
  trustAnchorPath: string,
): string {
  const binaryPath = join(root, "credentials-live-trust-anchor");
  const compile = Bun.spawnSync(
    [
      process.execPath,
      "build",
      "--compile",
      "--no-compile-autoload-bunfig",
      "--no-compile-autoload-dotenv",
      "--define",
      `BUILD_TRUST_ANCHOR_PATH=${JSON.stringify(trustAnchorPath)}`,
      join(repoRoot, "src/builds/live.ts"),
      "--outfile",
      binaryPath,
    ],
    {
      cwd: root,
      env: { ...process.env },
      stdout: "pipe",
      stderr: "pipe",
      timeout: 60_000,
    },
  );
  if (compile.exitedDueToTimeout) {
    throw new Error("Timed out compiling live trust-anchor build.");
  }
  if (compile.exitCode !== 0) {
    throw new Error(
      `Failed to compile live trust-anchor build (exit ${String(compile.exitCode)}): ${compile.stderr.toString()}`,
    );
  }
  const absoluteBinary = readAbsolutePath(binaryPath);
  if (absoluteBinary === undefined) {
    throw new Error("Compiled live trust-anchor binary path was not absolute.");
  }
  const shimPath = join(root, "credentials");
  writeFileSync(shimPath, buildLaunchShim(absoluteBinary), { mode: 0o700 });
  chmodSync(shimPath, 0o700);
  return shimPath;
}

export function runLiveCredentialsCheck(shimPath: string): {
  readonly exitCode: number;
  readonly stdout: string;
} {
  const checked = Bun.spawnSync([shimPath, "check", "--json"], {
    cwd: "/",
    env: { PATH: minimalPath, LANG: "C" },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  if (checked.exitedDueToTimeout) {
    throw new Error(`Timed out running ${shimPath} check --json.`);
  }
  return {
    exitCode: checked.exitCode,
    stdout: checked.stdout.toString(),
  };
}
