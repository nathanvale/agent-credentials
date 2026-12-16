import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  watch,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { releaseTrustAnchorPath } from "../../src/policy/trust-anchor.ts";
import { formatRestartPolicy } from "../../src/service/restart-policy.ts";
import { readServiceFolders } from "../../src/service/service-state.ts";
import { writePolicyFile } from "./credentials-fixtures.ts";
import { waitForFileContent } from "./execution-timeout-fixtures.ts";
import {
  generateCanary,
  mustRun,
  serviceRuleOf,
} from "./service-front-fixtures.ts";
import { serverProbeSource } from "./service-front-sources.ts";
import {
  createServiceAccounts,
  createServiceUser,
  extraGroupName,
  removeServiceAccounts,
} from "./service-launch-root-accounts.ts";

export const launchdLabel = {
  starts: "actest-launchd",
  noUser: "actest-no-user",
  crashLoop: "actest-crash-loop",
  missingKey: "actest-missing-key",
} as const;

const eventTimeoutMilliseconds = 60_000;
const base = join("/", "private", "var", "db", "agent-credentials-test");
const daemonFolder = join("/", "Library", "LaunchDaemons");
const serviceFolders = readServiceFolders("darwin");
const launchTool = join("/", "bin", "launchctl");
const securityTool = join("/", "usr", "bin", "security");
const systemKeychainPath = join("/", "Library", "Keychains", "System.keychain");
const keychainService = "actest.service";
const keychainAccount = "server-key";
const serviceUserName = `_ac-${launchdLabel.starts}`;
const crashLoopUserName = `_ac-${launchdLabel.crashLoop}`;
const missingKeyUserName = `_ac-${launchdLabel.missingKey}`;
const managedServiceUsers = [
  serviceUserName,
  crashLoopUserName,
  missingKeyUserName,
] as const;
const stateOwnedMark = ".actest-created";

export type LaunchdWorkspace = {
  readonly secretValue: string;
  readonly serviceState: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly workingFolder: string;
  readonly serverBin: string;
  readonly frontBin: string;
  readonly releaseBin: string;
  readonly serviceUid: number;
  readonly serviceGid: number;
  readonly extraGid: number;
  readonly extraGroupName: string;
  readonly reportPath: (label: string) => string;
  readonly launchdError: (label: string) => string;
  readonly launchdOutput: (label: string) => string;
};

type LaunchdJobEdit = {
  readonly userName?: string;
  readonly groupName?: string;
  readonly environment?: Readonly<Record<string, string>>;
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

function removeTestKeychainItem(): void {
  runQuietly([
    securityTool,
    "delete-generic-password",
    "-s",
    keychainService,
    "-a",
    keychainAccount,
    systemKeychainPath,
  ]);
}

function makeFolder(path: string, mode: number, owner = 0): void {
  mkdirSync(path, { recursive: true });
  chownSync(path, owner, owner);
  chmodSync(path, mode);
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

function provisionSystemKeychain(options: {
  readonly provisionerBin: string;
  readonly frontBin: string;
  readonly secretValue: string;
}): void {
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
      systemKeychainPath,
    ],
    {
      cwd: base,
      stdin: Buffer.from(options.secretValue, "utf8"),
      stdout: "pipe",
      stderr: "pipe",
      timeout: 30_000,
    },
  );
  if (provisioned.exitedDueToTimeout === true || provisioned.exitCode !== 0) {
    const detail =
      provisioned.exitedDueToTimeout === true
        ? "timed out"
        : `exit ${String(provisioned.exitCode)}`;
    throw new Error(
      `credentials-provisioner could not provision the System keychain (${detail}): ${provisioned.stderr.toString()}`,
    );
  }
}

function removeLabelState(label: string): void {
  for (const shelf of ["ledger", "refused"]) {
    rmSync(join(serviceFolders.state.value, shelf, label), { force: true });
  }
}

export function stopLaunchdJobs(): void {
  for (const label of Object.values(launchdLabel)) {
    runQuietly([launchTool, "bootout", `system/${jobName(label)}`]);
    rmSync(jobFile(label), { force: true });
    rmSync(join(serviceFolders.log.value, `${label}.log`), { force: true });
    rmSync(join(serviceFolders.run.value, `${label}.pid`), { force: true });
    rmSync(join(base, "reports", `${label}.json`), { force: true });
    rmSync(join(base, "launchd-logs", `${label}.launchd-err`), { force: true });
    rmSync(join(base, "launchd-logs", `${label}.launchd-out`), { force: true });
    removeLabelState(label);
  }
}

export function sweepLaunchdWorkspace(): void {
  stopLaunchdJobs();
  removeTestTrustAnchor();
  removeTestKeychainItem();
  removeServiceAccounts(managedServiceUsers);
  if (existsSync(join(serviceFolders.state.value, stateOwnedMark))) {
    rmSync(serviceFolders.state.value, { recursive: true, force: true });
  }
  rmSync(base, { recursive: true, force: true });
}

function prepareServiceStateParent(): void {
  const state = serviceFolders.state.value;
  makeFolder(dirname(state), 0o755);
  if (!existsSync(state)) {
    makeFolder(state, 0o700);
    writeFileSync(join(state, stateOwnedMark), "", { mode: 0o600 });
  }
  makeFolder(join(state, "ledger"), 0o700);
  makeFolder(join(state, "refused"), 0o700);
}

export async function setupLaunchdWorkspace(
  repoRoot: string,
): Promise<LaunchdWorkspace> {
  sweepLaunchdWorkspace();
  makeFolder(base, 0o755);
  const accounts = createServiceAccounts(base, serviceUserName);
  const crashLoopAccount = createServiceUser(base, crashLoopUserName);
  const missingKeyAccount = createServiceUser(base, missingKeyUserName);

  const workingFolder = join(base, "work");
  const crashLoopWorkingFolder = join(base, "work-crash-loop");
  const missingKeyWorkingFolder = join(base, "work-missing-key");
  const binFolder = join(base, "bin");
  const launchdLogsFolder = join(base, "launchd-logs");
  makeFolder(binFolder, 0o755);
  makeFolder(join(base, "server"), 0o755);
  makeFolder(launchdLogsFolder, 0o1777);
  makeFolder(serviceFolders.log.value, 0o755);
  makeFolder(serviceFolders.run.value, 0o700);
  prepareServiceStateParent();
  makeFolder(workingFolder, 0o750, accounts.serviceUid);
  makeFolder(crashLoopWorkingFolder, 0o750, crashLoopAccount.uid);
  makeFolder(missingKeyWorkingFolder, 0o750, missingKeyAccount.uid);
  makeFolder(join(base, "reports"), 0o755, accounts.serviceUid);

  const serverSource = join(base, "server-probe.c");
  const serverBin = join(base, "server", "server");
  writeFileSync(serverSource, serverProbeSource);
  mustRun(["clang", "-O2", serverSource, "-o", serverBin], base);
  chownSync(serverBin, 0, 0);
  chmodSync(serverBin, 0o755);

  const reportPath = (label: string): string =>
    join(base, "reports", `${label}.json`);
  const placement = { serverBin, reportPath, workingFolder };
  const policyFolder = join(base, "policy");
  const policyPath = writePolicyFile(policyFolder, "policy.json", {
    scopes: {
      "actest-scope": { adapter: "keychain", service: keychainService },
    },
    rules: [],
    serviceRules: [
      serviceRuleOf(placement, launchdLabel.starts),
      serviceRuleOf(placement, launchdLabel.noUser),
      serviceRuleOf(
        {
          serverBin: join("/", "usr", "bin", "false"),
          reportPath,
          workingFolder: crashLoopWorkingFolder,
        },
        launchdLabel.crashLoop,
        { args: [] },
      ),
      serviceRuleOf(
        {
          serverBin,
          reportPath,
          workingFolder: missingKeyWorkingFolder,
        },
        launchdLabel.missingKey,
        {
          secrets: [
            {
              scope: "actest-scope",
              reference: `keychain://${keychainService}/absent-key`,
              delivery: { kind: "env", variable: "ACTEST_ABSENT_KEY" },
            },
          ],
        },
      ),
    ],
  });
  chownSync(policyFolder, 0, 0);
  chownSync(policyPath, 0, 0);
  installReleaseTrustAnchor(policyPath, join(base, "state"));

  const binaries = await buildReleaseLaunchdBinaries(repoRoot, binFolder);
  const secretValue = generateCanary();
  provisionSystemKeychain({
    provisionerBin: binaries.provisionerBin,
    frontBin: binaries.frontBin,
    secretValue,
  });

  return {
    secretValue,
    serviceState: serviceFolders.state.value,
    logFolder: serviceFolders.log.value,
    runFolder: serviceFolders.run.value,
    workingFolder,
    serverBin,
    frontBin: binaries.frontBin,
    releaseBin: binaries.releaseBin,
    ...accounts,
    extraGroupName,
    reportPath,
    launchdError: (label) => join(launchdLogsFolder, `${label}.launchd-err`),
    launchdOutput: (label) => join(launchdLogsFolder, `${label}.launchd-out`),
  };
}

export function startLaunchdJob(
  workspace: LaunchdWorkspace,
  label: string,
  edit: LaunchdJobEdit = {},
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
  const environment = Object.entries(edit.environment ?? {})
    .map(([name, value]) => `<key>${name}</key>${text(value)}`)
    .join("");
  writeFileSync(
    jobFile(label),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0"><dict>',
      `<key>Label</key>${text(jobName(label))}`,
      `<key>ProgramArguments</key><array>${programArguments.map(text).join("")}</array>`,
      "<key>RunAtLoad</key><true/>",
      formatRestartPolicy(),
      ...(edit.userName === undefined
        ? []
        : [`<key>UserName</key>${text(edit.userName)}`]),
      ...(edit.groupName === undefined
        ? []
        : [`<key>GroupName</key>${text(edit.groupName)}`]),
      ...(environment.length === 0
        ? []
        : [`<key>EnvironmentVariables</key><dict>${environment}</dict>`]),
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

function describeLaunchdJob(
  workspace: LaunchdWorkspace,
  label: string,
): string {
  const errorFile = workspace.launchdError(label);
  return [
    `launchd standard error: ${existsSync(errorFile) ? readFileSync(errorFile, "utf8") : "(none)"}`,
    `launchctl print: ${runQuietly([launchTool, "print", `system/${jobName(label)}`]).slice(0, 2_000)}`,
    "Rerun: sudo bun run test tests/contract/service-launch-root.test.ts",
  ].join("\n");
}

export async function waitForLaunchdFile(
  workspace: LaunchdWorkspace,
  label: string,
  path: string,
  what: string,
  timeoutMilliseconds: number = eventTimeoutMilliseconds,
): Promise<string> {
  try {
    return await waitForFileContent(path, timeoutMilliseconds);
  } catch {
    throw new Error(
      `${what} did not appear within ${String(timeoutMilliseconds)} ms at ${path}.\n${describeLaunchdJob(workspace, label)}`,
    );
  }
}

function countLines(path: string, needle: string): number {
  if (!existsSync(path)) return 0;
  return readFileSync(path, "utf8").split(needle).length - 1;
}

export async function waitForLaunchdLines(options: {
  readonly workspace: LaunchdWorkspace;
  readonly label: string;
  readonly path: string;
  readonly needle: string;
  readonly atLeast: number;
  readonly timeoutMilliseconds: number;
}): Promise<number> {
  const { path, needle, atLeast } = options;
  if (countLines(path, needle) >= atLeast) return countLines(path, needle);
  return await new Promise<number>((resolve, reject) => {
    const watcher = watch(dirname(path), () => {
      const seen = countLines(path, needle);
      if (seen < atLeast) return;
      clearTimeout(timer);
      watcher.close();
      resolve(seen);
    });
    const timer = setTimeout(() => {
      watcher.close();
      reject(
        new Error(
          `${path} held ${String(countLines(path, needle))} of the ${String(atLeast)} awaited "${needle}" lines within ${String(options.timeoutMilliseconds)} ms.\n${describeLaunchdJob(options.workspace, options.label)}`,
        ),
      );
    }, options.timeoutMilliseconds);
    if (countLines(path, needle) >= atLeast) {
      clearTimeout(timer);
      watcher.close();
      resolve(countLines(path, needle));
    }
  });
}
