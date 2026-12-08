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
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { buildExecCommand } from "../../src/execution/exec.ts";
import { buildPendingCommand } from "../../src/execution/pending.ts";
import {
  checkCallerFolderTripwire,
  matchAccessRule,
  readCredentialPolicy,
} from "../../src/policy/credential-policy.ts";
import {
  credentialCauses,
  credentialsCliName,
  execCommandName,
  pendingCommandName,
} from "../../src/shared/credential-causes.ts";
import type { CredentialPolicySeam } from "../../src/shared/credential-policy.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  independentRuleDigestOracle,
  makeFixtureId,
  makeFixtureOpReference,
  writeOpDouble,
  writePolicyFile,
} from "./credentials-fixtures.ts";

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
  },
): WorkspaceFolders & {
  readonly readyFile: string;
  readonly stopFile: string;
  readonly childPath: string;
  readonly recordFile: string;
  readonly opPath: string;
  readonly opSha256: string;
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
  const reference = makeFixtureOpReference(
    options.vaultChar,
    options.itemChar,
    "credential",
  );
  const policyPath = writePolicyFile(join(root, "policy-dir"), "policy.json", {
    scopes: {
      "fixture-scope": {
        adapter: "service-account",
        vaultId: makeFixtureId(options.vaultChar),
        tokenSource: { kind: "host-secret-file", path: tokenPath },
      },
    },
    rules: [
      {
        label: options.label,
        name: options.name,
        scope: "fixture-scope",
        reference,
        program: childPath,
        args: [],
        cwd: folders.workingFolder,
      },
    ],
  });
  const expectedDigest = independentRuleDigestOracle({
    label: options.label,
    name: options.name,
    scope: "fixture-scope",
    reference,
    program: childPath,
    args: [],
    cwd: folders.workingFolder,
    delivery: { kind: "stdin" },
    timeoutMs: 60_000,
  });
  return {
    ...folders,
    readyFile,
    stopFile,
    childPath,
    recordFile,
    opPath: opDouble.path,
    opSha256: opDouble.sha256,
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
  if (container === undefined) return [];
  const rawCases: unknown = container.cases;
  if (!Array.isArray(rawCases)) return [];
  const rows: Readonly<Record<string, unknown>>[] = [];
  for (const item of rawCases) {
    const record = toPlainRecord(item);
    if (record !== undefined) rows.push(record);
  }
  return rows;
}

export function readPendingCasesFromEnvelopeJson(
  stdout: string,
): readonly Readonly<Record<string, unknown>>[] {
  const parsed = toPlainRecord(JSON.parse(stdout));
  const resultField =
    parsed === undefined ? undefined : toPlainRecord(parsed.result);
  return resultField === undefined ? [] : readPendingCases(resultField.data);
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
        repairAction: "none",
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
        repairAction: "none",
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
        scope: "mem-scope",
        reference,
        program: childPath,
        args: [],
        cwd: folders.workingFolder,
      },
    ],
  });
  const expectedDigest = independentRuleDigestOracle({
    label: options.label,
    name: options.name,
    scope: "mem-scope",
    reference,
    program: childPath,
    args: [],
    cwd: folders.workingFolder,
    delivery: { kind: "stdin" },
    timeoutMs: 60_000,
  });
  return { ...folders, childPath, policyPath, reference, expectedDigest };
}

export function createBusyExecRunner(options: {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly userHome: string;
  readonly callerFolder: string;
  readonly onRead: () => void;
}): ReturnType<typeof runInProcess> {
  const inMemory = buildInMemoryTestAdapter(
    new Map([["memory://mem-scope/busy", "secret"]]),
    options.onRead,
  );
  const baseHost = buildHostSeam();
  const host = {
    ...baseHost,
    userHome: requireAbsolutePath(options.userHome, "userHome"),
    callerFolder: () => options.callerFolder,
    environment: {},
  };
  const adapters = new Map([[inMemory.name, inMemory]]);
  const policySeam: CredentialPolicySeam = {
    read: (path) => readCredentialPolicy(path, adapters, host),
    match: matchAccessRule,
    checkTripwire: checkCallerFolderTripwire,
  };
  const realState = stateAddon({
    root: options.stateRoot,
    report: pendingCommandName,
  });
  const busyState: ReturnType<typeof stateAddon> = {
    ...realState,
    transaction: async (capability, declaration) => {
      const real = await realState.transaction(capability, declaration, () =>
        Promise.resolve(),
      );
      return { kind: "busy", proof: real.proof };
    },
  };
  const contract = contractFor({
    cli: credentialsCliName,
    commands: [
      buildExecCommand(
        {
          policyPath: requireAbsolutePath(options.policyPath, "policyPath"),
          stateRoot: requireAbsolutePath(options.stateRoot, "stateRoot"),
          adapters,
          host,
        },
        policySeam,
        busyState,
      ),
      buildPendingCommand(busyState),
    ],
    causes: credentialCauses,
    state: busyState.descriptor,
    installedAddons: ["state", "programs", "diagnostics"],
  });
  return runInProcess(contract, {
    emergencyRecord: busyState.emergencyRecord,
    addons: {
      programs: programsAddon(),
      diagnostics: diagnosticsAddon({
        cli: credentialsCliName,
        environment: {},
      }),
    },
  });
}

export function stubUnresolvedHistory(
  operationId: string,
): Awaited<ReturnType<ReturnType<typeof stateAddon>["history"]>> {
  return {
    ok: true,
    history: {
      operationId,
      commandIdentity: execCommandName,
      runId: "run",
      effects: ["program.exec"],
      status: "unresolved",
      scope: { resources: [], invariants: [], unknown: false },
      revisions: {},
      facts: {
        adapter: "in-memory-test",
        scope: "mem-scope",
        rule: "0123456789ab",
      },
      approvalReference: null,
      closes: null,
      journal: { revision: "1", events: [], tornTail: false },
      observed: {},
      closure: null,
      closureDamaged: false,
    },
  };
}
