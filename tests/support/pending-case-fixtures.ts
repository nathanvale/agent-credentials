import { expect } from "bun:test";
import { randomUUID } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  rmSync,
  statfsSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  changing,
  contractFor,
  emptyInput,
  runInProcess,
  station,
  stationDefaults,
} from "agent-cli-kernel";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { buildPendingCommand } from "../../src/execution/pending.ts";
import {
  credentialCauses,
  credentialsCliName,
  execCommandName,
  pendingCommandName,
} from "../../src/shared/credential-causes.ts";
import {
  independentRuleDigestOracle,
  makeFixtureId,
  makeReleaseScopeSettings,
  makeReleaseSecretReference,
  type ReleaseAdapterName,
  writeOpDouble,
  writePolicyFile,
} from "./credentials-fixtures.ts";
import { writeSecurityDouble } from "./keychain-fixtures.ts";
import {
  isProcessAlive,
  killPidBestEffort,
  waitForSettlementOrDeadline,
} from "./execution-timeout-fixtures.ts";

const linuxOverlayMagic = 0x794c7630;
const linuxShmPath = join("/", "dev", "shm");

export function createQualifiedStateRoot(root: string): {
  readonly stateRoot: string;
  readonly cleanup: () => void;
} {
  if (
    process.platform === "linux" &&
    existsSync(linuxShmPath) &&
    statfsSync(root).type === linuxOverlayMagic
  ) {
    const shmRoot = join(
      linuxShmPath,
      `ac7-state-${String(process.pid)}-${randomUUID()}`,
    );
    mkdirSync(shmRoot, { recursive: true, mode: 0o700 });
    return {
      stateRoot: join(shmRoot, "state"),
      cleanup: () => {
        rmSync(shmRoot, { recursive: true, force: true });
      },
    };
  }
  return { stateRoot: join(root, "state"), cleanup: () => {} };
}

function writeWaitingChild(
  root: string,
  fileName: string,
  readyFile: string,
  stopFile: string,
): string {
  const scriptPath = join(root, fileName);
  const code = `#!${process.execPath}
import { existsSync, watch, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";
const stopFile = ${JSON.stringify(stopFile)};
const stopName = basename(stopFile);
writeFileSync(${JSON.stringify(readyFile)}, String(process.pid));
if (existsSync(stopFile)) process.exit(0);
await new Promise<void>((resolve) => {
  const w = watch(dirname(stopFile), (_e, name) => {
    if ((name === null || name === stopName) && existsSync(stopFile)) { w.close(); resolve(); }
  });
  if (existsSync(stopFile)) { w.close(); resolve(); }
});
process.exit(0);
`;
  writeFileSync(scriptPath, code, { mode: 0o700 });
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

type WorkspaceFolders = {
  readonly userHome: string;
  readonly workingFolder: string;
  readonly callerFolder: string;
};

function createWorkspaceFolders(root: string): WorkspaceFolders {
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const callerFolder = join(root, "caller");
  for (const folder of [userHome, workingFolder, callerFolder]) {
    mkdirSync(folder, { recursive: true });
  }
  return { userHome, workingFolder, callerFolder };
}

export function createWaitingServiceAccountWorkspace(
  root: string,
  options: {
    readonly label: string;
    readonly name: string;
    readonly vaultChar: string;
    readonly itemChar: string;
    readonly secretValue: string;
    readonly adapter?: ReleaseAdapterName;
  },
): WorkspaceFolders & {
  readonly readyFile: string;
  readonly stopFile: string;
  readonly childPath: string;
  readonly recordFile: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly securityPath: string;
  readonly secretValue: string;
  readonly policyPath: string;
  readonly expectedDigest: string;
} {
  const folders = createWorkspaceFolders(root);
  const readyFile = join(root, `${options.label}.ready`);
  const stopFile = join(root, `${options.label}.stop`);
  const childPath = writeWaitingChild(
    root,
    `${options.label}-child.ts`,
    readyFile,
    stopFile,
  );
  const tokenPath = join(root, "sa-token");
  writeFileSync(tokenPath, `tok-${options.label}\n`, { mode: 0o600 });
  const recordFile = join(root, "op-record.jsonl");
  const opDouble = writeOpDouble(root, {
    recordFile,
    secretValue: options.secretValue,
  });
  const securityDouble = writeSecurityDouble(root, {
    recordFile: join(root, "security-record.jsonl"),
  });
  const adapter = options.adapter ?? "service-account";
  const keychainService = `fixture.keychain.check8.${options.label}`;
  const reference = makeReleaseSecretReference(adapter, {
    vaultChar: options.vaultChar,
    itemChar: options.itemChar,
    field: "credential",
    service: keychainService,
    keychainAccount: `acct-${options.label}`,
  });
  const policyPath = writePolicyFile(join(root, "policy-dir"), "policy.json", {
    scopes: {
      "fixture-scope": makeReleaseScopeSettings(adapter, {
        vaultId: makeFixtureId(options.vaultChar),
        tokenPath,
        account: `acct-check8-${options.label}`,
        service: keychainService,
      }),
    },
    rules: [
      {
        label: options.label,
        name: options.name,
        program: childPath,
        args: [],
        cwd: folders.workingFolder,
        secrets: [{ scope: "fixture-scope", reference }],
      },
    ],
  });
  const expectedDigest = independentRuleDigestOracle({
    label: options.label,
    name: options.name,
    program: childPath,
    args: [],
    cwd: folders.workingFolder,
    timeoutMs: 60_000,
    secrets: [
      { scope: "fixture-scope", reference, delivery: { kind: "stdin" } },
    ],
  });
  return {
    ...folders,
    readyFile,
    stopFile,
    childPath,
    recordFile,
    opPath: opDouble.path,
    opSha256: opDouble.sha256,
    securityPath: securityDouble.path,
    secretValue: options.secretValue,
    policyPath,
    expectedDigest,
  };
}

function toPlainRecord(
  value: unknown,
): Readonly<Record<string, unknown>> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return undefined;
  const record: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    record[key] = Reflect.get(value, key);
  }
  return record;
}

export function readPendingCases(
  data: unknown,
): readonly Readonly<Record<string, unknown>>[] {
  const container = toPlainRecord(data);
  if (container === undefined) {
    throw new Error("Expected pending result data to be a plain object.");
  }
  const rawCases: unknown = container.cases;
  if (!Array.isArray(rawCases)) {
    throw new Error("Expected pending result data.cases to be an array.");
  }
  const rows: Readonly<Record<string, unknown>>[] = [];
  for (const item of rawCases) {
    const record = toPlainRecord(item);
    if (record === undefined) {
      throw new Error("Expected each pending case entry to be a plain object.");
    }
    rows.push(record);
  }
  return rows;
}

export function readPendingCasesFromEnvelopeJson(
  stdout: string,
): readonly Readonly<Record<string, unknown>>[] {
  const parsed = toPlainRecord(JSON.parse(stdout));
  if (parsed === undefined) {
    throw new Error("Expected pending envelope JSON to be a plain object.");
  }
  const resultField = toPlainRecord(parsed.result);
  if (resultField === undefined) {
    throw new Error("Expected pending envelope result to be a plain object.");
  }
  return readPendingCases(resultField.data);
}

export async function seedWiderScopeUnresolvedCase(
  stateRoot: string,
  ruleDigestValue: string,
): Promise<void> {
  const state = stateAddon({ root: stateRoot, report: pendingCommandName });
  const pending = buildPendingCommand(state);
  const handoff = (reason: string) =>
    ({
      handoff: {
        owner: "operator" as const,
        reason,
        inspect: [
          {
            kind: "command" as const,
            command: pendingCommandName,
            args: [] as const,
          },
        ] as const,
      },
    }) as const;
  const widerExec = changing({
    identity: execCommandName,
    route: ["exec"],
    summary: "Seed wider unresolved case.",
    input: emptyInput,
    capabilities: { diagnostics: true },
    effectClass: "external",
    effects: ["program.exec"],
    ifNoResult: state.descriptor.ifNoResult,
    heldLockCause: "DOMAIN_CREDENTIALS_HELD",
    unresolvedCaseCause: "DOMAIN_CREDENTIALS_UNRESOLVED",
    stations: [
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_HELD",
        trigger: "Held.",
        guidance: handoff("Held."),
        repairAction:
          "wait-for-lock: wait for the active run to finish or run credentials pending to inspect it.",
        independentObservable: `${execCommandName}:seed-held`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
        trigger: "Unresolved.",
        guidance: handoff("Unresolved."),
        repairAction: "repair-custody",
        independentObservable: `${execCommandName}:seed-unresolved`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
        trigger: "Unconfirmed.",
        guidance: handoff("Unconfirmed."),
        repairAction:
          "repair-custody: run credentials pending to inspect the timed-out run.",
        independentObservable: `${execCommandName}:seed-unknown`,
      }),
    ],
    run: async (_input, context) => {
      const outcome = await state.transaction(
        context.state,
        {
          command: execCommandName,
          scope: {
            resources: [
              { resource: "access-rule", key: ruleDigestValue },
              { resource: "access-rule", key: "ffffffffffff" },
            ],
          },
          facts: {
            adapter: "in-memory-test",
            scope: "mem-scope",
            rule: ruleDigestValue,
          },
        },
        async (transaction) => {
          await transaction.record(
            "program.exec",
            () => Promise.resolve(),
            () => Promise.resolve(false),
          );
        },
      );
      return context.result(
        {
          commandIdentity: execCommandName,
          causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
        },
        { message: "Unconfirmed.", data: null, transaction: outcome.proof },
      );
    },
  });
  const contract = contractFor({
    cli: credentialsCliName,
    commands: [widerExec, pending],
    causes: credentialCauses,
    state: state.descriptor,
    installedAddons: ["state", "diagnostics"],
  });
  const result = await runInProcess(contract, {
    emergencyRecord: state.emergencyRecord,
    addons: {
      diagnostics: diagnosticsAddon({
        cli: credentialsCliName,
        environment: {},
      }),
    },
  })(["exec", "--json"]);
  expect(result).toMatchObject({ kind: "envelope", exitCode: 3 });
}

export function createNoopInMemoryWorkspace(
  root: string,
  options: {
    readonly label: string;
    readonly name: string;
    readonly key: string;
  },
): WorkspaceFolders & {
  readonly childPath: string;
  readonly policyPath: string;
  readonly reference: string;
  readonly expectedDigest: string;
} {
  const folders = createWorkspaceFolders(root);
  const childPath = join(root, `${options.label}-child.ts`);
  writeFileSync(childPath, `#!${process.execPath}\nprocess.exit(0);\n`, {
    mode: 0o700,
  });
  chmodSync(childPath, 0o700);
  const reference = `memory://mem-scope/${options.key}`;
  const policyPath = writePolicyFile(join(root, "policy-dir"), "policy.json", {
    scopes: { "mem-scope": { adapter: "in-memory-test" } },
    rules: [
      {
        label: options.label,
        name: options.name,
        program: childPath,
        args: [],
        cwd: folders.workingFolder,
        secrets: [{ scope: "mem-scope", reference }],
      },
    ],
  });
  const expectedDigest = independentRuleDigestOracle({
    label: options.label,
    name: options.name,
    program: childPath,
    args: [],
    cwd: folders.workingFolder,
    timeoutMs: 60_000,
    secrets: [{ scope: "mem-scope", reference, delivery: { kind: "stdin" } }],
  });
  return { ...folders, childPath, policyPath, reference, expectedDigest };
}

export function writeStopFileBestEffort(stopFile: string): void {
  try {
    writeFileSync(stopFile, "stop");
  } catch {
    return;
  }
}

export async function settleHeldRunBestEffort(options: {
  readonly settled: boolean;
  readonly stopFile: string | undefined;
  readonly firstRun: Promise<unknown> | undefined;
  readonly liveChildPid: number | undefined;
}): Promise<void> {
  if (options.settled) return;
  if (options.stopFile !== undefined) {
    writeStopFileBestEffort(options.stopFile);
  }
  let finished = false;
  if (options.firstRun !== undefined) {
    const outcome = await waitForSettlementOrDeadline(
      options.firstRun,
      5_000,
    ).catch(() => ({ kind: "deadline-exceeded" as const }));
    finished = outcome.kind === "settled";
  }
  if (
    !finished &&
    options.liveChildPid !== undefined &&
    isProcessAlive(options.liveChildPid)
  ) {
    killPidBestEffort(options.liveChildPid);
    if (options.firstRun !== undefined) {
      await waitForSettlementOrDeadline(options.firstRun, 2_000).catch(
        () => undefined,
      );
    }
  }
}
