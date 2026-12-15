import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { writePolicyFile } from "./credentials-fixtures.ts";
import { waitForFileContent } from "./execution-timeout-fixtures.ts";
import {
  compileReleaseShapedBin,
  compileServiceFront,
  generateCanary,
  mustRun,
  serviceRuleOf,
  servicePolicyOf,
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
const directoryTool = join("/", "usr", "bin", "dscl");
const launchTool = join("/", "bin", "launchctl");
const serviceUserName = `_ac-${launchdLabel.starts}`;
const extraGroupName = "_actest-extra";
const userRecord = join("/", "Users", serviceUserName);
const groupRecord = join("/", "Groups", serviceUserName);
const extraGroupRecord = join("/", "Groups", extraGroupName);

export type LaunchdWorkspace = {
  readonly secretValue: string;
  readonly stateRoot: string;
  readonly diagnosticsHome: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly workingFolder: string;
  readonly pauseFolder: string;
  readonly serverBin: string;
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

function makeFolder(path: string, mode: number, owner?: number): void {
  mkdirSync(path, { recursive: true });
  if (owner !== undefined) chownSync(path, owner, owner);
  chmodSync(path, mode);
}

export function sweepLaunchdWorkspace(): void {
  for (const label of Object.values(launchdLabel)) {
    runQuietly([launchTool, "bootout", `system/${jobName(label)}`]);
    rmSync(jobFile(label), { force: true });
  }
  runQuietly([directoryTool, ".", "-delete", userRecord]);
  runQuietly([directoryTool, ".", "-delete", groupRecord]);
  runQuietly([directoryTool, ".", "-delete", extraGroupRecord]);
  rmSync(base, { recursive: true, force: true });
}

export function setupLaunchdWorkspace(repoRoot: string): LaunchdWorkspace {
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
    diagnosticsHome: join(base, "diagnostics"),
    logFolder: join(base, "log"),
    runFolder: join(base, "run"),
    workingFolder: join(base, "work"),
    pauseFolder: join(base, "pause"),
  };
  makeFolder(join(base, "bin"), 0o755);
  makeFolder(join(base, "server"), 0o755);
  makeFolder(folders.logFolder, 0o755);
  makeFolder(folders.runFolder, 0o700);
  makeFolder(folders.workingFolder, 0o750, serviceUid);
  makeFolder(join(base, "reports"), 0o755, serviceUid);
  makeFolder(folders.pauseFolder, 0o1777);

  const serverSource = join(base, "server-probe.c");
  const serverBin = join(base, "server", "server");
  writeFileSync(serverSource, serverProbeSource);
  mustRun(["clang", "-O2", serverSource, "-o", serverBin], base);
  chmodSync(serverBin, 0o755);

  const reportPath = (label: string): string =>
    join(base, "reports", `${label}.json`);
  const placement = {
    serverBin,
    reportPath,
    workingFolder: folders.workingFolder,
  };
  const policyPath = writePolicyFile(
    join(base, "policy"),
    "policy.json",
    servicePolicyOf(
      Object.values(launchdLabel).map((label) =>
        serviceRuleOf(placement, label),
      ),
    ),
  );
  const releaseBin = join(base, "bin", "credentials-bin");
  const secretValue = generateCanary();
  compileReleaseShapedBin({
    root: base,
    outfile: releaseBin,
    policyPath,
    secretValue,
    workspace: folders,
  });
  compileServiceFront({
    repoRoot,
    cwd: base,
    outfile: join(base, "bin", "credentials"),
    targetBin: releaseBin,
    expectUid: 0,
    testDefines: [`-DCRED_TEST_PAUSE_FOLDER="${folders.pauseFolder}"`],
  });

  return {
    ...folders,
    secretValue,
    serverBin,
    serviceUid,
    serviceGid,
    extraGid,
    reportPath,
    launchdError: (label) => join(folders.logFolder, `${label}.launchd-err`),
    launchdOutput: (label) => join(folders.logFolder, `${label}.launchd-out`),
  };
}

export function startLaunchdJob(
  workspace: LaunchdWorkspace,
  label: string,
): void {
  const text = (value: string): string => `<string>${value}</string>`;
  const programArguments = [
    join(base, "bin", "credentials"),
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
