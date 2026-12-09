import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  realpathSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { buildReleaseAdapters } from "../../src/builds/release.ts";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import { validateRootChain } from "../../src/policy/root-chain.ts";
import { readTrustAnchor } from "../../src/policy/trust-anchor.ts";
import { buildHostSeam, type HostSeam } from "../../src/shared/host-seam.ts";
import {
  readAbsolutePath,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { minimalPath } from "./live-playground-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const lsExecutable = join("/", "bin", "ls");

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

type FileInodeIdentity = {
  readonly dev: number;
  readonly ino: number;
};

export function isSameFileInode(
  first: FileInodeIdentity,
  second: FileInodeIdentity,
): boolean {
  return first.dev === second.dev && first.ino === second.ino;
}

export function attemptRefusedRenameWithRollback(
  sourcePath: string,
  targetPath: string,
): string | undefined {
  try {
    return captureErrorCode(() => renameSync(sourcePath, targetPath));
  } finally {
    if (existsSync(targetPath) && !existsSync(sourcePath)) {
      renameSync(targetPath, sourcePath);
    }
  }
}

export function assertValidUserOwnedDirectPolicyFixture(
  policyPath: string,
  host: HostSeam = buildHostSeam(),
): void {
  const stat = lstatSync(policyPath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error(
      `Negative-control credential policy at ${policyPath} must be a regular non-symlink file. Repair: replace it with a regular 0600 file owned by the current user.`,
    );
  }
  const expectedUid = process.getuid?.();
  if (expectedUid === undefined || stat.uid !== expectedUid) {
    throw new Error(
      `Negative-control credential policy at ${policyPath} must be owned by uid ${String(expectedUid)} (found ${String(stat.uid)}). Repair: chown it to the current user.`,
    );
  }
  const mode = stat.mode & 0o777;
  if (mode !== 0o600) {
    throw new Error(
      `Negative-control credential policy at ${policyPath} must have mode 0600 (found ${mode.toString(8).padStart(4, "0")}). Repair: chmod 0600 ${policyPath}.`,
    );
  }
  const opPath = requireAbsolutePath(
    join("/", "opt", "homebrew", "bin", "op"),
    "opPath",
  );
  const adapters = buildReleaseAdapters(opPath, host);
  const parsed = readCredentialPolicy(
    requireAbsolutePath(policyPath, "policyPath"),
    adapters,
    host,
    { policyMode: "direct-live-fixture" },
  );
  if (!parsed.ok) {
    throw new Error(
      `Negative-control credential policy at ${policyPath} failed direct-live-fixture validation (${parsed.reason}). Repair: write a valid JSON credential policy in a 0700 user-owned folder.`,
    );
  }
}

export function assertRootOwnedFileWithMode(
  filePath: string,
  allowedModes: ReadonlySet<number>,
): void {
  const host = buildHostSeam();
  const absolute = requireAbsolutePath(filePath, "custodyPath");
  if (!validateRootChain(absolute, host)) {
    throw new Error(`Root chain validation failed for ${filePath}.`);
  }
  if (realpathSync.native(filePath) !== filePath) {
    throw new Error(`Expected canonical path for ${filePath}.`);
  }
  const stat = lstatSync(filePath);
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    stat.uid !== 0 ||
    stat.gid !== 0 ||
    !allowedModes.has(stat.mode & 0o777)
  ) {
    throw new Error(
      `Root-owned custody check failed for ${filePath} (uid=${String(stat.uid)}, gid=${String(stat.gid)}, mode=${(stat.mode & 0o777).toString(8)}).`,
    );
  }
}

type LiveTrustAnchor = Extract<
  ReturnType<typeof readTrustAnchor>,
  { readonly ok: true }
>["anchor"];

export function readLiveTrustAnchor(trustAnchorPath: string): LiveTrustAnchor {
  if (!existsSync(trustAnchorPath)) {
    throw new Error(
      `Missing trust anchor at ${trustAnchorPath}. Create it before running AGENT_CREDENTIALS_LIVE=trust-anchor.`,
    );
  }
  const host = buildHostSeam();
  const trustAnchorRead = readTrustAnchor(
    requireAbsolutePath(trustAnchorPath, "trustAnchorPath"),
    host,
  );
  if (!trustAnchorRead.ok) {
    throw new Error(
      `Invalid or unreadable trust anchor at ${trustAnchorPath} (${trustAnchorRead.reason}).`,
    );
  }
  return trustAnchorRead.anchor;
}

export function readApfsAclListing(filePath: string): string {
  const lsResult = Bun.spawnSync([lsExecutable, "-lde", filePath], {
    cwd: "/",
    env: { PATH: minimalPath, LANG: "C" },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 10_000,
  });
  if (lsResult.exitedDueToTimeout || lsResult.exitCode !== 0) {
    throw new Error(
      `Failed to read APFS ACL listing for ${filePath} (exit ${String(lsResult.exitCode)}).`,
    );
  }
  return lsResult.stdout.toString();
}

export function ensureDefaultNegativeControlCredentialPolicy(
  policyPath: string,
  defaultPolicyPath: string,
): boolean {
  if (existsSync(policyPath) || policyPath !== defaultPolicyPath) {
    return false;
  }
  mkdirSync(dirname(policyPath), { recursive: true, mode: 0o700 });
  writeFileSync(policyPath, JSON.stringify({ scopes: {}, rules: [] }), {
    mode: 0o600,
  });
  chmodSync(policyPath, 0o600);
  return true;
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
