import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { LinuxBrokerHardeningResult } from "agent-cli-kernel/linux-broker";
import { runReleaseCli } from "../../src/builds/release.ts";
import { ruleDigest } from "../../src/policy/rules.ts";
import { buildHostSeam, type HostSeam } from "../../src/shared/host-seam.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
} from "./credentials-fixtures.ts";
import { testFolder } from "./test-folder.ts";
import { makeCombinedRootOwnership } from "./trust-anchor-fixtures.ts";

type BrokerTestFixture = {
  readonly root: string;
  readonly chainTop: string;
  readonly etcDir: string;
  readonly runDir: string;
  readonly workDir: string;
  readonly binDir: string;
  readonly stateRoot: string;
  readonly userHome: string;
  readonly trustAnchorPath: string;
  readonly manifestPath: string;
  readonly policyPath: string;
  readonly socketPath: string;
  readonly tokenPath: string;
  readonly tokenValue: string;
  readonly secretValue: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly opRecordFile: string;
  readonly childPath: string;
  readonly expectedRuleDigest: string;
  readonly host: HostSeam;
  readonly myUid: number;
  readonly myGid: number;
  readonly brokerUid: number;
  readonly runnerUid: number;
  readonly runnerGid: number;
};

export const hardenedLinuxStub = (
  uid: number = (process.getuid?.() ?? 1_000) + 100,
  gid: number = process.getgid?.() ?? 1_000,
): LinuxBrokerHardeningResult => ({
  kind: "hardened",
  uid,
  gid,
  dumpable: 0,
  capAmbient: 0n,
  capInheritable: 0n,
});

function makeDirs(paths: readonly string[], mode: number): void {
  for (const dir of paths) {
    mkdirSync(dir, { recursive: true, mode });
    chmodSync(dir, mode);
  }
}

function writeBrokerChild(
  binDir: string,
  secretValue: string,
  workingFolder: string,
  userHome: string,
  childBody?: string,
): string {
  if (childBody === undefined) {
    const path = writeFixtureChild(binDir, {
      secretSha256: sha256Hex(secretValue),
      args: [],
      workingFolder,
      home: userHome,
    });
    chmodSync(path, 0o755);
    return path;
  }
  const path = join(binDir, "custom-child");
  writeFileSync(path, childBody, { mode: 0o755 });
  chmodSync(path, 0o755);
  return path;
}

function writeModeFile(path: string, content: string, mode: number): void {
  writeFileSync(path, content, { mode });
  chmodSync(path, mode);
}

type BrokerFixtureOptions = {
  readonly childBody?: string;
  readonly ruleTimeoutMs?: number;
  readonly opSha256Override?: string;
  readonly allowedPeerUids?: readonly number[];
  readonly brokerUid?: number;
  readonly runnerUid?: number;
  readonly runnerGid?: number;
  readonly workingFolderOverride?: string;
  readonly policyRootOwnerOverride?: number;
  readonly stateRootOverride?: string;
};

function resolveBrokerIds(options: BrokerFixtureOptions | undefined): {
  readonly myUid: number;
  readonly myGid: number;
  readonly brokerUid: number;
  readonly runnerUid: number;
  readonly runnerGid: number;
  readonly allowedPeerUids: readonly number[];
} {
  const myUid = process.getuid?.() ?? 1_000;
  const myGid = process.getgid?.() ?? 1_000;
  return {
    myUid,
    myGid,
    brokerUid: options?.brokerUid ?? myUid + 100,
    runnerUid: options?.runnerUid ?? myUid + 200,
    runnerGid: options?.runnerGid ?? myGid + 200,
    allowedPeerUids: options?.allowedPeerUids ?? [myUid],
  };
}

export function createBrokerTestFixture(
  prefix: string,
  options?: BrokerFixtureOptions,
): BrokerTestFixture {
  const root = testFolder(prefix);
  const chainTop = join(root, "ct");
  const etcDir = join(chainTop, "etc");
  const runDir = join(chainTop, "run");
  const workDir = join(chainTop, "work");
  const binDir = join(chainTop, "bin");
  const stateRoot = options?.stateRootOverride ?? join(root, "st");
  const userHome = join(root, "hm");

  makeDirs([chainTop, etcDir, runDir, workDir, binDir], 0o755);
  makeDirs([userHome], 0o700);
  if (options?.stateRootOverride === undefined) {
    makeDirs([stateRoot], 0o700);
  }

  const secretValue = `broker-secret-${prefix}value`;
  const tokenValue = `broker-token-${prefix}value`;
  const vaultId = makeFixtureId("a");
  const reference = makeFixtureOpReference("a", "b", "secret");
  const workingFolder = options?.workingFolderOverride ?? workDir;
  const timeoutMs = options?.ruleTimeoutMs ?? 60_000;

  const opRecordFile = join(root, "op-records.jsonl");
  const opScript = writeOpDouble(binDir, {
    secretValue,
    recordFile: opRecordFile,
  });
  chmodSync(opScript.path, 0o755);

  const childPath = writeBrokerChild(
    binDir,
    secretValue,
    workingFolder,
    userHome,
    options?.childBody,
  );
  const expectedRuleDigest = ruleDigest({
    label: "broker-rule",
    name: "Broker test rule",
    scope: "sa-scope",
    reference,
    program: childPath,
    args: [],
    cwd: workingFolder,
    delivery: { kind: "stdin" },
    timeoutMs,
  });

  const tokenPath = join(root, "sa-token");
  writeModeFile(tokenPath, `${tokenValue}\n`, 0o400);

  const policyPath = join(etcDir, "policy.json");
  const policyText = JSON.stringify({
    scopes: {
      "sa-scope": {
        adapter: "service-account",
        vaultId,
        tokenSource: { kind: "host-secret-file", path: tokenPath },
      },
    },
    rules: [
      {
        label: "broker-rule",
        name: "Broker test rule",
        scope: "sa-scope",
        reference,
        program: childPath,
        args: [],
        cwd: workingFolder,
        timeoutMs,
      },
    ],
  });
  writeModeFile(policyPath, policyText, 0o440);

  const socketPath = join(runDir, "b.sock");
  const ids = resolveBrokerIds(options);

  const manifestPath = join(etcDir, "broker-manifest.json");
  writeModeFile(
    manifestPath,
    JSON.stringify({
      policyPath,
      policySha256: sha256Hex(policyText),
      stateRoot,
      socketPath,
      socketMode: 0o600,
      brokerUid: ids.brokerUid,
      runnerUid: ids.runnerUid,
      runnerGid: ids.runnerGid,
      allowedPeerUids: ids.allowedPeerUids,
      opPath: opScript.path,
      opSha256: options?.opSha256Override ?? opScript.sha256,
    }),
    0o440,
  );

  const trustAnchorPath = join(etcDir, "trust-anchor.json");
  writeModeFile(
    trustAnchorPath,
    JSON.stringify({
      kind: "broker-client",
      socketPath,
      timeoutMs: 15_000,
    }),
    0o644,
  );

  const overrides =
    options?.policyRootOwnerOverride === undefined
      ? undefined
      : new Map<string, number>([
          [policyPath, options.policyRootOwnerOverride],
        ]);
  const ownerUidForPath = makeCombinedRootOwnership(
    chainTop,
    [
      trustAnchorPath,
      manifestPath,
      policyPath,
      opScript.path,
      childPath,
      workDir,
      runDir,
    ],
    overrides,
  );

  const host: HostSeam = {
    ...buildHostSeam(),
    userHome: requireAbsolutePath(userHome, "userHome"),
    chainTop: requireAbsolutePath(chainTop, "chainTop"),
    ownerUidForPath,
    platform: "linux",
    environment: {},
  };

  return {
    root,
    chainTop,
    etcDir,
    runDir,
    workDir,
    binDir,
    stateRoot,
    userHome,
    trustAnchorPath,
    manifestPath,
    policyPath,
    socketPath,
    tokenPath,
    tokenValue,
    secretValue,
    opPath: opScript.path,
    opSha256: opScript.sha256,
    opRecordFile,
    childPath,
    expectedRuleDigest,
    host,
    myUid: ids.myUid,
    myGid: ids.myGid,
    brokerUid: ids.brokerUid,
    runnerUid: ids.runnerUid,
    runnerGid: ids.runnerGid,
  };
}

export async function captureReleaseCli(
  argv: readonly string[],
  host: HostSeam,
  options?: Omit<
    Parameters<typeof runReleaseCli>[2],
    "writeStdout" | "writeStderr"
  >,
): Promise<{
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}> {
  let stdout = "";
  let stderr = "";
  const exitCode = await runReleaseCli(argv, host, {
    ...options,
    writeStdout: (chunk) => {
      stdout += chunk;
    },
    writeStderr: (chunk) => {
      stderr += chunk;
    },
  });
  return { exitCode, stdout, stderr };
}

export async function raceWithTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
): Promise<
  { readonly timedOut: false; readonly value: T } | { readonly timedOut: true }
> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise.then((value) => ({ timedOut: false as const, value })),
      new Promise<{ readonly timedOut: true }>((resolve) => {
        timer = setTimeout(() => resolve({ timedOut: true }), timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export async function waitForProcessGone(
  pid: number,
  timeoutMs: number,
): Promise<boolean> {
  const isGone = (): boolean => {
    try {
      process.kill(pid, 0);
      return false;
    } catch {
      return true;
    }
  };
  if (isGone()) return true;
  return await new Promise<boolean>((resolve) => {
    let settled = false;
    const finish = (gone: boolean): void => {
      if (settled) return;
      settled = true;
      clearInterval(interval);
      clearTimeout(timer);
      resolve(gone);
    };
    const interval = setInterval(() => {
      if (isGone()) finish(true);
    }, 25);
    const timer = setTimeout(() => finish(isGone()), timeoutMs);
  });
}
