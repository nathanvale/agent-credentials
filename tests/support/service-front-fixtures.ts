import {
  chmodSync,
  existsSync,
  mkdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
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
  linkedPid: "actest-linked-pid",
  twiceLinkedLog: "actest-twice-linked-log",
  pipeLog: "actest-pipe-log",
  missingSecret: "actest-missing-secret",
} as const;

export const frontDeliveryVariable = "ACTEST_SERVER_KEY";
export const frontServerArguments = ["--mode", "two words"] as const;
export const pausePointNames = [
  "plan-read",
  "before-ready",
  "before-exec",
] as const;

export const frontClockSeconds = 1_765_843_200;

const eventTimeoutMilliseconds = 30_000;

export type ServiceFrontWorkspace = {
  readonly root: string;
  readonly secretValue: string;
  readonly uid: number;
  readonly gid: number;
  readonly stateRoot: string;
  readonly serviceState: string;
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

export function frontStateDefines(
  serviceState: string,
  clockSeconds: number = frontClockSeconds,
): readonly string[] {
  return [
    `-DCRED_TEST_SERVICE_STATE_FOLDER="${serviceState}"`,
    `-DCRED_TEST_CLOCK_SECONDS=${String(clockSeconds)}LL`,
  ];
}

export function findCCompiler(): string | null {
  return Bun.which("clang") ?? Bun.which("cc") ?? Bun.which("gcc");
}

function codesignIfDarwin(binaryPath: string, cwd: string): void {
  if (process.platform !== "darwin") return;
  mustRun(
    ["codesign", "--force", "--options", "runtime", "--sign", "-", binaryPath],
    cwd,
  );
}

export function compileServiceFront(options: {
  readonly repoRoot: string;
  readonly cwd: string;
  readonly outfile: string;
  readonly targetBin: string;
  readonly expectUid: number;
  readonly testDefines: readonly string[];
}): void {
  const compiler =
    process.platform === "darwin" ? "clang" : (findCCompiler() ?? "cc");
  const platformFlags =
    process.platform === "darwin"
      ? ["-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null"]
      : [];
  const chainTopDefines =
    options.expectUid === 0 ? [] : [`-DCRED_TEST_CHAIN_TOP="${options.cwd}"`];
  mustRun(
    [
      compiler,
      ...openSsfC17Flags,
      ...platformFlags,
      `-DCRED_TARGET_BIN="${options.targetBin}"`,
      `-DCRED_EXPECT_UID=${String(options.expectUid)}U`,
      ...chainTopDefines,
      ...options.testDefines,
      ...nativeLauncherSources(options.repoRoot),
      "-o",
      options.outfile,
    ],
    options.cwd,
  );
  chmodSync(options.outfile, 0o755);
  codesignIfDarwin(options.outfile, options.cwd);
}

export function compileServiceFrontTestBin(options: {
  readonly root: string;
  readonly outfile: string;
  readonly policyPath: string;
  readonly secretValue: string;
  readonly workspace: Pick<
    ServiceFrontWorkspace,
    "stateRoot" | "serviceState" | "diagnosticsHome" | "logFolder" | "runFolder"
  >;
  readonly hostUid?: number;
  readonly keychainRecordFile?: string;
  readonly opPath?: string;
}): void {
  const compiled = compileTestBinary({
    cwd: options.root,
    outfile: options.outfile,
    policyPath: options.policyPath,
    stateRoot: options.workspace.stateRoot,
    opPath: options.opPath ?? join("/", "bin", "false"),
    opSha256: "0".repeat(64),
    keychainSecretValue: options.secretValue,
    ...(options.keychainRecordFile === undefined
      ? {}
      : { keychainRecordFile: options.keychainRecordFile }),
    extraDefines: {
      BUILD_SECURITY_PATH: join("/", "usr", "bin", "true"),
      BUILD_DIAGNOSTICS_HOME: options.workspace.diagnosticsHome,
      BUILD_SERVICE_LOG_FOLDER: options.workspace.logFolder,
      BUILD_SERVICE_RUN_FOLDER: options.workspace.runFolder,
      BUILD_SERVICE_STATE_FOLDER: options.workspace.serviceState,
      BUILD_ROOT_OWNED_FOLDER: options.root,
      BUILD_EPOCH_SECONDS: String(frontClockSeconds),
      ...(options.hostUid === undefined
        ? {}
        : { BUILD_HOST_UID: String(options.hostUid) }),
    },
  });
  if (compiled.exitCode !== 0)
    throw new Error(`Test build failed to compile: ${compiled.stderr}`);
  chmodSync(options.outfile, 0o755);
  codesignIfDarwin(options.outfile, options.root);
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
    executable: placement.serverBin,
    args: [
      placement.reportPath(label),
      frontDeliveryVariable,
      ...frontServerArguments,
    ],
    cwd: placement.workingFolder,
    secrets: [
      {
        scope: "actest-scope",
        reference: "keychain://actest.service/server-key",
        delivery: { kind: "env", variable: frontDeliveryVariable },
      },
    ],
    ...change,
  };
}

function servicePolicyOf(
  serviceRules: readonly Readonly<Record<string, unknown>>[],
): unknown {
  return {
    scopes: {
      "actest-scope": { adapter: "keychain", service: "actest.service" },
      "actest-memory": { adapter: "in-memory-test" },
    },
    rules: [],
    serviceRules,
  };
}

export function frontFolders(root: string): {
  readonly stateRoot: string;
  readonly serviceState: string;
  readonly diagnosticsHome: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly workingFolder: string;
} {
  return {
    stateRoot: join(root, "state"),
    serviceState: join(root, "service-state"),
    diagnosticsHome: join(root, "diagnostics-home"),
    logFolder: join(root, "log"),
    runFolder: join(root, "run"),
    workingFolder: join(root, "work"),
  };
}

export function makeFrontRoot(prefix: string): {
  readonly root: string;
  readonly uid: number;
  readonly gid: number;
} {
  const root = realpathSync(testFolder(prefix));
  chmodSync(root, 0o700);
  const uid = process.getuid?.();
  const gid = process.getgid?.();
  if (uid === undefined || gid === undefined) {
    throw new Error("The Service front tests need a POSIX user and group.");
  }
  return { root, uid, gid };
}

export function setupServiceFrontWorkspace(
  repoRoot: string,
): ServiceFrontWorkspace {
  const { root, uid, gid } = makeFrontRoot("ac8-service-front-");
  const secretValue = generateCanary();
  const folders = {
    ...frontFolders(root),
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
  mustRun(
    [
      process.platform === "darwin" ? "clang" : (findCCompiler() ?? "cc"),
      "-O2",
      serverSource,
      "-o",
      serverBin,
    ],
    root,
  );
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
      serviceRuleOf(placement, frontLabel.linkedPid),
      serviceRuleOf(placement, frontLabel.twiceLinkedLog),
      serviceRuleOf(placement, frontLabel.pipeLog),
      serviceRuleOf(placement, frontLabel.missingSecret, {
        secrets: [
          {
            scope: "actest-memory",
            reference: "memory://actest-memory/absent-key",
            delivery: { kind: "env", variable: frontDeliveryVariable },
          },
        ],
      }),
    ]),
  );

  const rootBin = join(root, "credentials-bin");
  const agentBin = join(root, "credentials-agent-bin");
  compileServiceFrontTestBin({
    root,
    outfile: rootBin,
    policyPath,
    secretValue,
    workspace: folders,
    hostUid: 0,
  });
  compileServiceFrontTestBin({
    root,
    outfile: agentBin,
    policyPath,
    secretValue,
    workspace: folders,
  });

  const selfSwitch = "-DCRED_TEST_SERVICE_USER_SELF=1";
  const stateAndClock = frontStateDefines(folders.serviceState);
  const frontBin = join(root, "credentials");
  const pausingFrontBin = join(root, "credentials-pausing");
  const agentFrontBin = join(root, "credentials-agent");
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: frontBin,
    targetBin: rootBin,
    expectUid: uid,
    testDefines: [selfSwitch, ...stateAndClock],
  });
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: pausingFrontBin,
    targetBin: rootBin,
    expectUid: uid,
    testDefines: [
      selfSwitch,
      ...stateAndClock,
      `-DCRED_TEST_PAUSE_FOLDER="${folders.pauseFolder}"`,
    ],
  });
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: agentFrontBin,
    targetBin: agentBin,
    expectUid: uid,
    testDefines: [selfSwitch, ...stateAndClock],
  });

  return {
    root,
    secretValue,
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

export function wrapFrontChild(
  child: ReturnType<typeof Bun.spawn<"ignore", "pipe", "pipe">>,
): FrontRun {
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

export function startServiceFront(
  workspace: Pick<ServiceFrontWorkspace, "root">,
  frontBin: string,
  label: string,
  moreArguments: readonly string[] = [],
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
      ...moreArguments,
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
  return wrapFrontChild(child);
}

export async function stopServiceFront(run: FrontRun): Promise<number> {
  for (const signal of ["SIGTERM", "SIGKILL"] as const) {
    if (run.hasExited()) return await run.exited;
    for (const target of [-run.pid, run.pid]) {
      try {
        process.kill(target, signal);
        break;
      } catch {
        continue;
      }
    }
    const waited = await waitForSettlementOrDeadline(run.exited, 5_000);
    if (waited.kind === "settled") return waited.value;
  }
  throw new Error(
    `Service front ${String(run.pid)} outlived SIGTERM and SIGKILL. Repair: stop process group ${String(run.pid)} by hand, then rerun the test.`,
  );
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
  const rerun = "Rerun this test file with bun run test <file>.";
  if (first === "timed-out")
    throw new Error(
      `${what} did not appear within ${String(eventTimeoutMilliseconds)} ms at ${path}. ${rerun}`,
    );
  throw new Error(
    `The Service front exited ${String(first)} before ${what} appeared at ${path}. stderr: ${await run.standardError} ${rerun}`,
  );
}

export function generateCanary(): string {
  return `actest-canary-${randomBytes(12).toString("hex")}`;
}
export function removeServiceFrontWorkspace(
  workspace: ServiceFrontWorkspace | undefined,
): void {
  if (workspace !== undefined && existsSync(workspace.root))
    rmSync(workspace.root, { recursive: true, force: true });
}
