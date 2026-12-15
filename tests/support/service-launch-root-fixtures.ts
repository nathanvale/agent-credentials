import { randomBytes } from "node:crypto";
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { releaseTrustAnchorPath } from "../../src/policy/trust-anchor.ts";
import { writePolicyFile } from "./credentials-fixtures.ts";
import { waitForFileContent } from "./execution-timeout-fixtures.ts";
import {
  generateCanary,
  mustRun,
  serviceRuleOf,
} from "./service-front-fixtures.ts";
import { serverProbeSource } from "./service-front-sources.ts";

export const launchdLabel = {
  starts: "actest-launchd",
  noUser: "actest-no-user",
} as const;

const eventTimeoutMilliseconds = 60_000;
const freeIdentityRange = { first: 450, last: 499 } as const;
const base = join("/", "private", "var", "db", "agent-credentials-test");
const daemonFolder = join("/", "Library", "LaunchDaemons");
const serviceLogFolder = join(
  "/",
  "private",
  "var",
  "log",
  "agent-credentials",
);
const serviceRunFolder = join(
  "/",
  "private",
  "var",
  "lib",
  "agent-credentials",
  "run",
);
const directoryTool = join("/", "usr", "bin", "dscl");
const launchTool = join("/", "bin", "launchctl");
const securityTool = join("/", "usr", "bin", "security");
const keychainPath = join(base, "keychain", "actest.keychain-db");
const keychainService = "actest.service";
const keychainAccount = "server-key";
const serviceUserName = `_ac-${launchdLabel.starts}`;
const extraGroupName = "_actest-extra";
const userRecord = join("/", "Users", serviceUserName);
const groupRecord = join("/", "Groups", serviceUserName);
const extraGroupRecord = join("/", "Groups", extraGroupName);

export type LaunchdWorkspace = {
  readonly secretValue: string;
  readonly stateRoot: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly workingFolder: string;
  readonly serverBin: string;
  readonly frontBin: string;
  readonly releaseBin: string;
  readonly serviceUid: number;
  readonly serviceGid: number;
  readonly extraGid: number;
  readonly reportPath: (label: string) => string;
  readonly launchdError: (label: string) => string;
  readonly launchdOutput: (label: string) => string;
};

function jobName(label: string): string {
  return `com.nathanvale.agent-credentials.service.${label}`;
}

function jobFile(label: string): string {
  return join(daemonFolder, `${jobName(label)}.plist`);
}

function runQuietly(command: readonly string[]): string {
  const ran = Bun.spawnSync([...command], {
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  return `${ran.stdout.toString()}${ran.stderr.toString()}`;
}

function listSystemKeychains(): string[] {
  const listed = Bun.spawnSync(
    [securityTool, "list-keychains", "-d", "system"],
    {
      stdout: "pipe",
      stderr: "pipe",
      timeout: 30_000,
    },
  );
  if (listed.exitCode !== 0) return [];
  return listed.stdout
    .toString()
    .split("\n")
    .map((line) => line.trim().replace(/^"/, "").replace(/"$/, ""))
    .filter((entry) => entry.length > 0);
}

function removeTestTrustAnchor(): void {
  const anchorPath = releaseTrustAnchorPath().value;
  if (!existsSync(anchorPath)) return;
  try {
    const parsed: unknown = JSON.parse(readFileSync(anchorPath, "utf8"));
    const policyPath: unknown =
      typeof parsed === "object" && parsed !== null
        ? Object.entries(parsed).find(([key]) => key === "policyPath")?.[1]
        : undefined;
    if (typeof policyPath === "string" && policyPath.startsWith(`${base}/`)) {
      rmSync(anchorPath, { force: true });
    }
  } catch {
    return;
  }
}

function removeTestKeychains(): void {
  const current = listSystemKeychains();
  const kept = current.filter((entry) => !entry.startsWith(`${base}/`));
  if (kept.length !== current.length && kept.length > 0) {
    runQuietly([securityTool, "list-keychains", "-d", "system", "-s", ...kept]);
  }
  if (existsSync(keychainPath)) {
    runQuietly([securityTool, "delete-keychain", keychainPath]);
  }
}

function takenIdentities(kind: "Users" | "Groups"): Set<number> {
  const key = kind === "Users" ? "UniqueID" : "PrimaryGroupID";
  const listed = Bun.spawnSync([directoryTool, ".", "-list", `/${kind}`, key], {
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  if (listed.exitCode !== 0 || listed.stdout.length === 0) {
    throw new Error(
      `dscl could not list ${kind} (exit ${String(listed.exitCode)}), so no free identity can be chosen safely. Repair: run dscl . -list /${kind} ${key} by hand, then rerun.`,
    );
  }
  return new Set(
    listed.stdout
      .toString()
      .split("\n")
      .map((line) => Number(line.trim().split(/\s+/).at(-1)))
      .filter((identity) => Number.isInteger(identity)),
  );
}

function freeIdentities(count: number): number[] {
  const taken = new Set([
    ...takenIdentities("Users"),
    ...takenIdentities("Groups"),
  ]);
  const free: number[] = [];
  for (
    let identity = freeIdentityRange.first;
    identity <= freeIdentityRange.last && free.length < count;
    identity += 1
  ) {
    if (!taken.has(identity)) free.push(identity);
  }
  if (free.length < count) {
    throw new Error(
      `No ${String(count)} free user and group identities between ${String(freeIdentityRange.first)} and ${String(freeIdentityRange.last)}. Repair: delete leftover _ac-actest accounts with dscl, then rerun.`,
    );
  }
  return free;
}

function directoryRecord(
  record: string,
  fields: Readonly<Record<string, string>>,
): void {
  mustRun([directoryTool, ".", "-create", record], base);
  for (const [key, value] of Object.entries(fields)) {
    mustRun([directoryTool, ".", "-create", record, key, value], base);
  }
}

function makeFolder(path: string, mode: number, owner = 0): void {
  mkdirSync(path, { recursive: true });
  chownSync(path, owner, owner);
  chmodSync(path, mode);
}

function releaseServicePolicyOf(
  serviceRules: readonly Readonly<Record<string, unknown>>[],
): unknown {
  return {
    scopes: {
      "actest-scope": { adapter: "keychain", service: keychainService },
    },
    rules: [],
    serviceRules,
  };
}

function installReleaseTrustAnchor(
  policyPath: string,
  stateRoot: string,
): void {
  const anchorPath = releaseTrustAnchorPath().value;
  if (existsSync(anchorPath)) {
    throw new Error(
      `Refusing to overwrite existing host trust anchor at ${anchorPath}. Repair: run this root test only on a host without a production trust anchor.`,
    );
  }
  makeFolder(dirname(anchorPath), 0o755, 0);
  writeFileSync(
    anchorPath,
    JSON.stringify({
      kind: "local-macos",
      policyPath,
      stateRoot,
      opPath: join("/", "bin", "false"),
    }),
    { mode: 0o644 },
  );
  chownSync(anchorPath, 0, 0);
  chmodSync(anchorPath, 0o644);
}

async function buildReleaseLaunchdBinaries(
  repoRoot: string,
  binFolder: string,
): Promise<{
  readonly frontBin: string;
  readonly releaseBin: string;
  readonly provisionerBin: string;
}> {
  const releaseBin = join(binFolder, "credentials-bin");
  const frontBin = join(binFolder, "credentials");
  const provisionerBin = join(binFolder, "credentials-provisioner");
  const built = await runBuildRelease(
    [
      "--out-dir",
      binFolder,
      "--credentials-bin-path",
      releaseBin,
      "--expect-uid",
      "0",
    ],
    repoRoot,
  );
  if (!built.ok) {
    throw new Error(`build:release failed [${built.code}]: ${built.message}`);
  }
  for (const binaryPath of [releaseBin, frontBin, provisionerBin]) {
    chownSync(binaryPath, 0, 0);
    chmodSync(binaryPath, 0o755);
  }
  return { frontBin, releaseBin, provisionerBin };
}

function provisionIsolatedKeychain(options: {
  readonly provisionerBin: string;
  readonly frontBin: string;
  readonly secretValue: string;
}): void {
  const password = randomBytes(24).toString("base64");
  mustRun(
    [securityTool, "create-keychain", "-p", password, keychainPath],
    base,
  );
  mustRun(
    [securityTool, "set-keychain-settings", "-lut", "3600", keychainPath],
    base,
  );
  mustRun(
    [securityTool, "unlock-keychain", "-p", password, keychainPath],
    base,
  );
  const existing = listSystemKeychains().filter(
    (entry) => !entry.startsWith(`${base}/`),
  );
  mustRun(
    [
      securityTool,
      "list-keychains",
      "-d",
      "system",
      "-s",
      keychainPath,
      ...existing,
    ],
    base,
  );
  const provisioned = Bun.spawnSync(
    [
      options.provisionerBin,
      "--service",
      keychainService,
      "--account",
      keychainAccount,
      "--launcher",
      options.frontBin,
      "--keychain",
      keychainPath,
    ],
    {
      cwd: base,
      stdin: Buffer.from(options.secretValue, "utf8"),
      stdout: "pipe",
      stderr: "pipe",
      timeout: 30_000,
    },
  );
  if (provisioned.exitedDueToTimeout || provisioned.exitCode !== 0) {
    const detail = provisioned.exitedDueToTimeout
      ? "timed out"
      : `exit ${String(provisioned.exitCode)}`;
    throw new Error(
      `credentials-provisioner failed (${detail}): ${provisioned.stderr.toString()}`,
    );
  }
}

export function sweepLaunchdWorkspace(): void {
  for (const label of Object.values(launchdLabel)) {
    runQuietly([launchTool, "bootout", `system/${jobName(label)}`]);
    rmSync(jobFile(label), { force: true });
    rmSync(join(serviceLogFolder, `${label}.log`), { force: true });
    rmSync(join(serviceRunFolder, `${label}.pid`), { force: true });
  }
  removeTestTrustAnchor();
  removeTestKeychains();
  runQuietly([directoryTool, ".", "-delete", userRecord]);
  runQuietly([directoryTool, ".", "-delete", groupRecord]);
  runQuietly([directoryTool, ".", "-delete", extraGroupRecord]);
  rmSync(base, { recursive: true, force: true });
}

export async function setupLaunchdWorkspace(
  repoRoot: string,
): Promise<LaunchdWorkspace> {
  sweepLaunchdWorkspace();
  makeFolder(base, 0o755);
  const [serviceUid, extraGid] = freeIdentities(2);
  if (serviceUid === undefined || extraGid === undefined) {
    throw new Error("freeIdentities returned fewer identities than asked.");
  }
  const serviceGid = serviceUid;
  directoryRecord(groupRecord, {
    PrimaryGroupID: String(serviceGid),
  });
  directoryRecord(extraGroupRecord, {
    PrimaryGroupID: String(extraGid),
    GroupMembership: serviceUserName,
  });
  directoryRecord(userRecord, {
    UniqueID: String(serviceUid),
    PrimaryGroupID: String(serviceGid),
    UserShell: join("/", "usr", "bin", "false"),
    NFSHomeDirectory: join("/", "var", "empty"),
    IsHidden: "1",
  });
  runQuietly([join("/", "usr", "bin", "dscacheutil"), "-flushcache"]);

  const folders = {
    stateRoot: join(base, "state"),
    logFolder: serviceLogFolder,
    runFolder: serviceRunFolder,
    workingFolder: join(base, "work"),
  };
  const binFolder = join(base, "bin");
  const launchdLogsFolder = join(base, "launchd-logs");
  makeFolder(binFolder, 0o755);
  makeFolder(join(base, "server"), 0o755);
  makeFolder(join(base, "keychain"), 0o755);
  makeFolder(launchdLogsFolder, 0o755);
  makeFolder(folders.logFolder, 0o755);
  makeFolder(folders.runFolder, 0o700);
  makeFolder(folders.workingFolder, 0o750, serviceUid);
  makeFolder(join(base, "reports"), 0o755, serviceUid);

  const serverSource = join(base, "server-probe.c");
  const serverBin = join(base, "server", "server");
  writeFileSync(serverSource, serverProbeSource);
  mustRun(["clang", "-O2", serverSource, "-o", serverBin], base);
  chownSync(serverBin, 0, 0);
  chmodSync(serverBin, 0o755);

  const reportPath = (label: string): string =>
    join(base, "reports", `${label}.json`);
  const placement = {
    serverBin,
    reportPath,
    workingFolder: folders.workingFolder,
  };
  const policyFolder = join(base, "policy");
  const policyPath = writePolicyFile(
    policyFolder,
    "policy.json",
    releaseServicePolicyOf(
      Object.values(launchdLabel).map((label) =>
        serviceRuleOf(placement, label),
      ),
    ),
  );
  chownSync(policyFolder, 0, 0);
  chownSync(policyPath, 0, 0);
  installReleaseTrustAnchor(policyPath, folders.stateRoot);

  const binaries = await buildReleaseLaunchdBinaries(repoRoot, binFolder);
  const secretValue = generateCanary();
  provisionIsolatedKeychain({
    provisionerBin: binaries.provisionerBin,
    frontBin: binaries.frontBin,
    secretValue,
  });

  return {
    ...folders,
    secretValue,
    serverBin,
    frontBin: binaries.frontBin,
    releaseBin: binaries.releaseBin,
    serviceUid,
    serviceGid,
    extraGid,
    reportPath,
    launchdError: (label) => join(launchdLogsFolder, `${label}.launchd-err`),
    launchdOutput: (label) => join(launchdLogsFolder, `${label}.launchd-out`),
  };
}

export function startLaunchdJob(
  workspace: LaunchdWorkspace,
  label: string,
): void {
  const text = (value: string): string => `<string>${value}</string>`;
  const programArguments = [
    workspace.frontBin,
    "service",
    "launch",
    "--label",
    label,
    "--json",
  ];
  writeFileSync(
    jobFile(label),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0"><dict>',
      `<key>Label</key>${text(jobName(label))}`,
      `<key>ProgramArguments</key><array>${programArguments.map(text).join("")}</array>`,
      "<key>RunAtLoad</key><true/>",
      `<key>StandardOutPath</key>${text(workspace.launchdOutput(label))}`,
      `<key>StandardErrorPath</key>${text(workspace.launchdError(label))}`,
      "</dict></plist>",
      "",
    ].join("\n"),
    { mode: 0o644 },
  );
  chownSync(jobFile(label), 0, 0);
  mustRun([launchTool, "bootstrap", "system", jobFile(label)], base);
}

export async function waitForLaunchdFile(
  workspace: LaunchdWorkspace,
  label: string,
  path: string,
  what: string,
): Promise<string> {
  try {
    return await waitForFileContent(path, eventTimeoutMilliseconds);
  } catch {
    const errorFile = workspace.launchdError(label);
    throw new Error(
      [
        `${what} did not appear within ${String(eventTimeoutMilliseconds)} ms at ${path}.`,
        `launchd standard error: ${existsSync(errorFile) ? readFileSync(errorFile, "utf8") : "(none)"}`,
        `launchctl print: ${runQuietly([launchTool, "print", `system/${jobName(label)}`]).slice(0, 2_000)}`,
        "Rerun: sudo bun run test tests/contract/service-launch-root.test.ts",
      ].join("\n"),
    );
  }
}
