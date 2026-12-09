import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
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
  /^\s*\d+:\s+(?:user:([^\s]+)|group:(everyone)|(everyone))\s+(?:inherited\s+)?allow\s+([^\s]+)\s*$/;

const apfsModifyPermissions = new Set([
  "write",
  "append",
  "delete",
  "writeattr",
  "writeextattr",
  "writesecurity",
  "chown",
]);

export function readObjectField(value: unknown, field: string): unknown {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }
  return Object.entries(value).find(([key]) => key === field)?.[1];
}

function parseJsonResult(rawJson: string): unknown {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    return readObjectField(parsed, "result");
  } catch {
    return undefined;
  }
}

type ApfsAllowEntry = {
  readonly user: string | undefined;
  readonly isEveryone: boolean;
  readonly permissions: readonly string[];
};

function parseApfsAllowLine(line: string): ApfsAllowEntry | undefined {
  const matched = apfsAclLinePattern.exec(line);
  const permissionList = matched?.[4];
  if (matched === null || permissionList === undefined) return undefined;
  return {
    user: matched[1],
    isEveryone: matched[2] !== undefined || matched[3] !== undefined,
    permissions: permissionList.split(","),
  };
}

export function hasApfsUserReadAcl(
  lsOutput: string,
  username: string,
): boolean {
  if (username.length === 0) return false;
  let hasUserRead = false;
  for (const line of lsOutput.split(/\r?\n/)) {
    const entry = parseApfsAllowLine(line);
    if (entry === undefined) continue;
    const appliesToUser = entry.user === username;
    if (
      (appliesToUser || entry.isEveryone) &&
      entry.permissions.some((permission) =>
        apfsModifyPermissions.has(permission),
      )
    ) {
      return false;
    }
    if (appliesToUser && entry.permissions.includes("read")) {
      hasUserRead = true;
    }
  }
  return hasUserRead;
}

export function isValidCredentialsCheckEnvelope(rawJson: string): boolean {
  const result = parseJsonResult(rawJson);
  if (readObjectField(result, "commandIdentity") !== "credentials.check") {
    return false;
  }
  if (readObjectField(result, "causeCode") !== "SUCCESS_UNCHANGED") {
    return false;
  }
  const data = readObjectField(result, "data");
  return Array.isArray(readObjectField(data, "scopes"));
}

export function isValidPolicyInvalidEnvelope(rawJson: string): boolean {
  const result = parseJsonResult(rawJson);
  return (
    readObjectField(result, "commandIdentity") === "credentials.check" &&
    readObjectField(result, "causeCode") === "DOMAIN_CREDENTIALS_POLICY_INVALID"
  );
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
  if (captureErrorCode(() => lstatSync(targetPath)) !== "ENOENT") {
    throw new Error(
      `Refusing canary rename test because destination ${targetPath} already exists. Repair: remove the stale destination path or choose a fresh canary destination.`,
    );
  }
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
  expectedSha256?: string,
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
  if (expectedSha256 !== undefined) {
    const actualSha256 = createHash("sha256")
      .update(readFileSync(policyPath))
      .digest("hex");
    if (actualSha256 !== expectedSha256) {
      throw new Error(
        `Negative-control credential policy at ${policyPath} digest ${actualSha256} did not match pinned policySha256 ${expectedSha256}. Repair: update the negative-control trust anchor policySha256 or policy file bytes.`,
      );
    }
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

export function assertRootOwnedCanaryFile(
  canaryPath: string,
  trustAnchorPath: string,
  credentialPolicyPath: string,
): void {
  if (!existsSync(canaryPath)) {
    throw new Error(
      `Missing root-owned canary file at ${canaryPath}. Repair: create it or set AGENT_CREDENTIALS_LIVE_CANARY_PATH before running AGENT_CREDENTIALS_LIVE=trust-anchor.`,
    );
  }
  if (dirname(canaryPath) !== dirname(trustAnchorPath)) {
    throw new Error(
      `Canary ${canaryPath} must share folder with ${trustAnchorPath}. Repair: place the canary inside ${dirname(trustAnchorPath)}.`,
    );
  }
  const canaryReal = realpathSync.native(canaryPath);
  const canaryStat = lstatSync(canaryPath);
  for (const liveFile of [trustAnchorPath, credentialPolicyPath]) {
    if (
      canaryPath === liveFile ||
      canaryReal === realpathSync.native(liveFile) ||
      isSameFileInode(canaryStat, lstatSync(liveFile))
    ) {
      throw new Error(
        `Canary ${canaryPath} must be distinct from live custody file ${liveFile}. Repair: point AGENT_CREDENTIALS_LIVE_CANARY_PATH at a separate root-owned canary file.`,
      );
    }
  }
  if (
    !canaryStat.isFile() ||
    canaryStat.isSymbolicLink() ||
    canaryStat.uid !== 0 ||
    canaryStat.gid !== 0
  ) {
    throw new Error(
      `Canary ${canaryPath} must be a regular root-owned file. Repair: recreate it as root with chown 0:0.`,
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
  Extract<ReturnType<typeof readTrustAnchor>, { readonly ok: true }>["anchor"],
  { readonly kind: "local-macos" }
>;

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
  if (!trustAnchorRead.ok || trustAnchorRead.anchor.kind !== "local-macos") {
    throw new Error(
      `Invalid or unreadable trust anchor at ${trustAnchorPath} (${trustAnchorRead.ok ? trustAnchorRead.anchor.kind : trustAnchorRead.reason}).`,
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
  if (
    policyPath !== defaultPolicyPath ||
    captureErrorCode(() => lstatSync(policyPath)) !== "ENOENT"
  ) {
    return false;
  }
  mkdirSync(dirname(policyPath), { recursive: true, mode: 0o700 });
  writeFileSync(policyPath, JSON.stringify({ scopes: {}, rules: [] }), {
    mode: 0o600,
    flag: "wx",
  });
  chmodSync(policyPath, 0o600);
  return true;
}

function compileLiveTrustAnchorBuildWithShim(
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

export function compileAndRunLiveCredentialsCheck(
  parentDir: string,
  folderName: string,
  trustAnchorPath: string,
): {
  readonly exitCode: number;
  readonly stdout: string;
} {
  const buildDir = join(parentDir, folderName);
  mkdirSync(buildDir, { mode: 0o700 });
  const shimPath = compileLiveTrustAnchorBuildWithShim(
    buildDir,
    trustAnchorPath,
  );
  return runLiveCredentialsCheck(shimPath);
}
