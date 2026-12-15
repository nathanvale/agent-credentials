import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  nativeLauncherSources,
  openSsfC17Flags,
} from "../../scripts/check-native.ts";
import { writePolicyFile } from "./credentials-fixtures.ts";
import {
  waitForFileContent,
  waitForSettlementOrDeadline,
} from "./execution-timeout-fixtures.ts";
import { compileTestBinary } from "./launch-shim-fixtures.ts";
import { serverProbeSource } from "./service-front-sources.ts";
import { testFolder } from "./test-folder.ts";

export const frontLabel = {
  starts: "actest-starts",
  noExecutable: "actest-no-executable",
  noWorkingFolder: "actest-no-working-folder",
  linkedLog: "actest-linked-log",
  blockedPid: "actest-blocked-pid",
} as const;

export const frontDeliveryVariable = "ACTEST_SERVER_KEY";
export const frontSecretValue = "actest-canary-secret-4be19d7c02a6";
export const frontServerArguments = ["--mode", "two words"] as const;
export const pausePointNames = [
  "plan-read",
  "before-ready",
  "before-exec",
] as const;

const eventTimeoutMilliseconds = 30_000;

export type ServiceFrontWorkspace = {
  readonly root: string;
  readonly uid: number;
  readonly gid: number;
  readonly stateRoot: string;
  readonly diagnosticsHome: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly workingFolder: string;
  readonly pauseFolder: string;
  readonly serverBin: string;
  readonly frontBin: string;
  readonly pausingFrontBin: string;
  readonly agentFrontBin: string;
  readonly reportPath: (label: string) => string;
};

type ServerReport = {
  readonly pid: number;
  readonly uid: number;
  readonly euid: number;
  readonly gid: number;
  readonly egid: number;
  readonly groups: readonly number[];
  readonly workingFolder: string;
  readonly argv: readonly string[];
  readonly environmentNames: readonly string[];
  readonly path: string;
  readonly secretPresent: boolean;
  readonly secretLength: number;
  readonly secretHash: string;
  readonly openDescriptors: readonly number[];
  readonly standardOutputAppends: boolean;
  readonly blockedSignals: readonly number[];
  readonly ignoredSignals: readonly number[];
  readonly parentPid: number;
};

export function mustRun(command: readonly string[], cwd: string): void {
  const ran = Bun.spawnSync([...command], {
    cwd,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 60_000,
  });
  if (ran.exitCode !== 0) {
    throw new Error(
      `${command[0] ?? "command"} failed (exit ${String(ran.exitCode)}): ${ran.stderr.toString()}`,
    );
  }
}

export function compileServiceFront(options: {
  readonly repoRoot: string;
  readonly cwd: string;
  readonly outfile: string;
  readonly targetBin: string;
  readonly expectUid: number;
  readonly testDefines: readonly string[];
}): void {
  mustRun(
    [
      "clang",
      ...openSsfC17Flags,
      "-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
      `-DCRED_TARGET_BIN="${options.targetBin}"`,
      `-DCRED_EXPECT_UID=${String(options.expectUid)}U`,
      ...options.testDefines,
      ...nativeLauncherSources(options.repoRoot),
      "-o",
      options.outfile,
    ],
    options.cwd,
  );
  chmodSync(options.outfile, 0o755);
  mustRun(
    [
      "codesign",
      "--force",
      "--options",
      "runtime",
      "--sign",
      "-",
      options.outfile,
    ],
    options.cwd,
  );
}

export function compileReleaseShapedBin(options: {
  readonly root: string;
  readonly outfile: string;
  readonly policyPath: string;
  readonly workspace: Pick<
    ServiceFrontWorkspace,
    "stateRoot" | "diagnosticsHome" | "logFolder" | "runFolder"
  >;
  readonly hostUid?: number;
}): void {
  const compiled = compileTestBinary({
    cwd: options.root,
    outfile: options.outfile,
    policyPath: options.policyPath,
    stateRoot: options.workspace.stateRoot,
    opPath: join("/", "bin", "false"),
    opSha256: "0".repeat(64),
    keychainSecretValue: frontSecretValue,
    extraDefines: {
      BUILD_DIAGNOSTICS_HOME: options.workspace.diagnosticsHome,
      BUILD_SERVICE_LOG_FOLDER: options.workspace.logFolder,
      BUILD_SERVICE_RUN_FOLDER: options.workspace.runFolder,
      ...(options.hostUid === undefined
        ? {}
        : { BUILD_HOST_UID: String(options.hostUid) }),
    },
  });
  if (compiled.exitCode !== 0) {
    throw new Error(`Test build failed to compile: ${compiled.stderr}`);
  }
  chmodSync(options.outfile, 0o755);
  mustRun(
    [
      "codesign",
      "--force",
      "--options",
      "runtime",
      "--sign",
      "-",
      options.outfile,
    ],
    options.root,
  );
}

type ServerPlacement = {
  readonly serverBin: string;
  readonly workingFolder: string;
  readonly reportPath: (label: string) => string;
};

export function serviceRuleOf(
  placement: ServerPlacement,
  label: string,
  change: Readonly<Record<string, unknown>> = {},
): Readonly<Record<string, unknown>> {
  return {
    label,
    name: `Test server ${label}`,
    scope: "actest-scope",
    reference: "keychain://actest.service/server-key",
    executable: placement.serverBin,
    args: [
      placement.reportPath(label),
      frontDeliveryVariable,
      ...frontServerArguments,
    ],
    cwd: placement.workingFolder,
    delivery: { kind: "env", variable: frontDeliveryVariable },
    ...change,
  };
}

export function servicePolicyOf(
  serviceRules: readonly Readonly<Record<string, unknown>>[],
): unknown {
  return {
    scopes: {
      "actest-scope": { adapter: "keychain", service: "actest.service" },
    },
    rules: [],
    serviceRules,
  };
}

export function setupServiceFrontWorkspace(
  repoRoot: string,
): ServiceFrontWorkspace {
  const root = realpathSync(testFolder("ac8-service-front-"));
  chmodSync(root, 0o700);
  const uid = process.getuid?.() ?? 0;
  const gid = process.getgid?.() ?? 0;
  const folders = {
    stateRoot: join(root, "state"),
    diagnosticsHome: join(root, "diagnostics-home"),
    logFolder: join(root, "log"),
    runFolder: join(root, "run"),
    workingFolder: join(root, "work"),
    pauseFolder: join(root, "pause"),
  };
  for (const folder of [
    folders.logFolder,
    folders.runFolder,
    folders.workingFolder,
    folders.pauseFolder,
    join(root, "bin"),
    join(root, "reports"),
  ]) {
    mkdirSync(folder, { recursive: true, mode: 0o700 });
  }
  const reportPath = (label: string): string =>
    join(root, "reports", `${label}.json`);

  const serverSource = join(root, "server-probe.c");
  const serverBin = join(root, "bin", "server");
  writeFileSync(serverSource, serverProbeSource);
  mustRun(["clang", "-O2", serverSource, "-o", serverBin], root);
  chmodSync(serverBin, 0o755);

  const placement = {
    serverBin,
    reportPath,
    workingFolder: folders.workingFolder,
  };
  const policyPath = writePolicyFile(
    join(root, "policy"),
    "policy.json",
    servicePolicyOf([
      serviceRuleOf(placement, frontLabel.starts),
      serviceRuleOf(placement, frontLabel.noExecutable, {
        executable: join(root, "bin", "absent-server"),
      }),
      serviceRuleOf(placement, frontLabel.noWorkingFolder, {
        cwd: join(root, "absent-folder"),
      }),
      serviceRuleOf(placement, frontLabel.linkedLog),
      serviceRuleOf(placement, frontLabel.blockedPid),
    ]),
  );

  const rootBin = join(root, "credentials-bin");
  const agentBin = join(root, "credentials-agent-bin");
  compileReleaseShapedBin({
    root,
    outfile: rootBin,
    policyPath,
    workspace: folders,
    hostUid: 0,
  });
  compileReleaseShapedBin({
    root,
    outfile: agentBin,
    policyPath,
    workspace: folders,
  });

  const selfSwitch = "-DCRED_TEST_SERVICE_USER_SELF=1";
  const frontBin = join(root, "credentials");
  const pausingFrontBin = join(root, "credentials-pausing");
  const agentFrontBin = join(root, "credentials-agent");
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: frontBin,
    targetBin: rootBin,
    expectUid: uid,
    testDefines: [selfSwitch],
  });
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: pausingFrontBin,
    targetBin: rootBin,
    expectUid: uid,
    testDefines: [
      selfSwitch,
      `-DCRED_TEST_PAUSE_FOLDER="${folders.pauseFolder}"`,
    ],
  });
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: agentFrontBin,
    targetBin: agentBin,
    expectUid: uid,
    testDefines: [selfSwitch],
  });

  return {
    root,
    uid,
    gid,
    ...folders,
    serverBin,
    frontBin,
    pausingFrontBin,
    agentFrontBin,
    reportPath,
  };
}

export type FrontRun = {
  readonly pid: number;
  readonly exited: Promise<number>;
  readonly standardOutput: Promise<string>;
  readonly standardError: Promise<string>;
  readonly hasExited: () => boolean;
};

export function startServiceFront(
  workspace: Pick<ServiceFrontWorkspace, "root">,
  frontBin: string,
  label: string,
): FrontRun {
  const child = Bun.spawn(
    [
      join("/", "usr", "bin", "perl"),
      "-MPOSIX",
      "-e",
      "POSIX::setsid(); exec @ARGV",
      frontBin,
      "service",
      "launch",
      "--label",
      label,
      "--json",
    ],
    {
      cwd: workspace.root,
      env: {},
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  let exited = false;
  const exitCode = child.exited.then((code) => {
    exited = true;
    return code;
  });
  return {
    pid: child.pid,
    exited: exitCode,
    standardOutput: new Response(child.stdout).text(),
    standardError: new Response(child.stderr).text(),
    hasExited: () => exited,
  };
}

export async function stopServiceFront(run: FrontRun): Promise<number> {
  for (const signal of ["SIGTERM", "SIGKILL"] as const) {
    if (run.hasExited()) break;
    try {
      process.kill(-run.pid, signal);
    } catch {
      break;
    }
    const waited = await waitForSettlementOrDeadline(run.exited, 5_000);
    if (waited.kind === "settled") break;
  }
  return await run.exited;
}

export async function waitForPath(
  path: string,
  run: FrontRun,
  what: string,
): Promise<void> {
  const appeared = waitForFileContent(path, eventTimeoutMilliseconds).then(
    () => "appeared" as const,
    () => "timed-out" as const,
  );
  const first = await Promise.race([appeared, run.exited]);
  if (first === "appeared" || existsSync(path)) return;
  const rerun = "Rerun: bun run test tests/contract/service-front.test.ts";
  if (first === "timed-out") {
    throw new Error(
      `${what} did not appear within ${String(eventTimeoutMilliseconds)} ms at ${path}. ${rerun}`,
    );
  }
  throw new Error(
    `The Service front exited ${String(first)} before ${what} appeared at ${path}. stderr: ${await run.standardError} ${rerun}`,
  );
}

function readReport(value: unknown, path: string): ServerReport {
  const fields = new Map<string, unknown>(
    typeof value === "object" && value !== null ? Object.entries(value) : [],
  );
  const lacking = (key: string): Error =>
    new Error(`The server's report at ${path} lacks a usable ${key}.`);
  const numberOf = (key: string): number => {
    const field = fields.get(key);
    if (typeof field !== "number") throw lacking(key);
    return field;
  };
  const textOf = (key: string): string => {
    const field = fields.get(key);
    if (typeof field !== "string") throw lacking(key);
    return field;
  };
  const listOf = (key: string): readonly unknown[] => {
    const field: unknown = fields.get(key);
    if (!Array.isArray(field)) throw lacking(key);
    return field;
  };
  return {
    pid: numberOf("pid"),
    uid: numberOf("uid"),
    euid: numberOf("euid"),
    gid: numberOf("gid"),
    egid: numberOf("egid"),
    groups: listOf("groups").map(Number),
    workingFolder: textOf("workingFolder"),
    argv: listOf("argv").map(String),
    environmentNames: listOf("environmentNames").map(String),
    path: textOf("path"),
    secretPresent: fields.get("secretPresent") === true,
    secretLength: numberOf("secretLength"),
    secretHash: textOf("secretHash"),
    openDescriptors: listOf("openDescriptors").map(Number),
    standardOutputAppends: fields.get("standardOutputAppends") === true,
    blockedSignals: listOf("blockedSignals").map(Number),
    ignoredSignals: listOf("ignoredSignals").map(Number),
    parentPid: numberOf("parentPid"),
  };
}

export function readServerReportAt(path: string): ServerReport {
  return readReport(JSON.parse(readFileSync(path, "utf8")), path);
}

export async function readServerReport(
  workspace: ServiceFrontWorkspace,
  label: string,
  run: FrontRun,
): Promise<ServerReport> {
  const path = workspace.reportPath(label);
  await waitForPath(path, run, "the server's report");
  return readServerReportAt(path);
}

export function fnv1a64(text: string): string {
  let hash = 14695981039346656037n;
  for (const byte of Buffer.from(text, "utf8")) {
    hash = ((hash ^ BigInt(byte)) * 1099511628211n) & 0xffffffffffffffffn;
  }
  return hash.toString(16).padStart(16, "0");
}

export function removeServiceFrontWorkspace(
  workspace: ServiceFrontWorkspace | undefined,
): void {
  if (workspace !== undefined && existsSync(workspace.root)) {
    rmSync(workspace.root, { recursive: true, force: true });
  }
}
