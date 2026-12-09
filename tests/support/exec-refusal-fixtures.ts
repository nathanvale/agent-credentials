import { contractFor, runInProcess } from "agent-cli-kernel";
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
import { rootChainHostForPolicy } from "./credentials-fixtures.ts";

type TransactionRefusalFixture =
  | { readonly kind: "busy" }
  | { readonly kind: "denied" }
  | { readonly kind: "approval-lost" }
  | { readonly kind: "approval-unavailable" }
  | { readonly kind: "unavailable"; readonly reason: string };

type InMemoryExecOptions = {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly userHome: string;
  readonly callerFolder: string;
  readonly reference: string;
  readonly onRead?: () => void;
};

function createInMemoryExecWiring(options: InMemoryExecOptions) {
  const inMemory = buildInMemoryTestAdapter(
    new Map([[options.reference, "secret"]]),
    options.onRead,
  );
  const baseHost = buildHostSeam();
  const rootChain = rootChainHostForPolicy(options.policyPath);
  const host = {
    ...baseHost,
    userHome: requireAbsolutePath(options.userHome, "userHome"),
    callerFolder: () => options.callerFolder,
    environment: {},
    chainTop: requireAbsolutePath(rootChain.chainTop, "chainTop"),
    ownerUidForPath: rootChain.ownerUidForPath,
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
  const settings = {
    policyPath: requireAbsolutePath(options.policyPath, "policyPath"),
    stateRoot: requireAbsolutePath(options.stateRoot, "stateRoot"),
    adapters,
    host,
  };
  return { settings, policySeam, realState };
}

function buildRunner(
  settings: ReturnType<typeof createInMemoryExecWiring>["settings"],
  policySeam: CredentialPolicySeam,
  execState: ReturnType<typeof stateAddon>,
  pendingState: ReturnType<typeof stateAddon>,
): ReturnType<typeof runInProcess> {
  const contract = contractFor({
    cli: credentialsCliName,
    commands: [
      buildExecCommand(settings, policySeam, execState),
      buildPendingCommand(pendingState),
    ],
    causes: credentialCauses,
    state: execState.descriptor,
    installedAddons: ["state", "programs", "diagnostics"],
  });
  return runInProcess(contract, {
    emergencyRecord: pendingState.emergencyRecord,
    addons: {
      programs: programsAddon(),
      diagnostics: diagnosticsAddon({
        cli: credentialsCliName,
        environment: {},
      }),
    },
  });
}

export function createTransactionRefusalExecRunner(
  options: InMemoryExecOptions & {
    readonly refusal: TransactionRefusalFixture;
    readonly onRead: () => void;
  },
): ReturnType<typeof runInProcess> {
  const { settings, policySeam, realState } = createInMemoryExecWiring(options);
  const refusalState: ReturnType<typeof stateAddon> = {
    ...realState,
    transaction: async (capability, declaration) => {
      const real = await realState.transaction(capability, declaration, () =>
        Promise.resolve(),
      );
      return { ...options.refusal, proof: real.proof };
    },
  };
  return buildRunner(settings, policySeam, refusalState, refusalState);
}

export function createSkippedJournalExecRunner(
  options: InMemoryExecOptions & { readonly discardedStateRoot: string },
): ReturnType<typeof runInProcess> {
  const { settings, policySeam, realState } = createInMemoryExecWiring(options);
  const discardedState = stateAddon({
    root: options.discardedStateRoot,
    report: pendingCommandName,
  });
  const skippedState: ReturnType<typeof stateAddon> = {
    ...realState,
    descriptor: discardedState.descriptor,
    transaction: (capability, declaration, work) =>
      discardedState.transaction(capability, declaration, work),
  };
  return buildRunner(settings, policySeam, skippedState, realState);
}

function stubUnresolvedHistory(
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
      scopeTargetMissing: false,
    },
  };
}

export async function runPendingWithBacklog(options: {
  readonly stateRoot: string;
  readonly backlogSize: number;
  readonly failAtIndex: number | null;
}): Promise<{
  readonly result: Awaited<ReturnType<ReturnType<typeof runInProcess>>>;
  readonly maxInFlight: number;
}> {
  const realState = stateAddon({
    root: options.stateRoot,
    report: pendingCommandName,
  });
  let inFlight = 0;
  let maxInFlight = 0;
  const unfinished = Array.from(
    { length: options.backlogSize },
    (_item, idx) => ({
      operationId: `op-case-${String(idx)}`,
      commandIdentity: execCommandName,
      runId: `run-${String(idx)}`,
      effects: ["program.exec"],
      notNeeded: [],
    }),
  );
  const boundedState: ReturnType<typeof stateAddon> = {
    ...realState,
    report: () => ({ ok: true, unfinished }),
    history: async (operationId) => {
      inFlight += 1;
      if (inFlight > maxInFlight) maxInFlight = inFlight;
      await Promise.resolve();
      inFlight -= 1;
      if (
        options.failAtIndex !== null &&
        operationId === `op-case-${String(options.failAtIndex)}`
      ) {
        return { ok: false, reason: "corrupt" };
      }
      return stubUnresolvedHistory(operationId);
    },
  };
  const contract = contractFor({
    cli: credentialsCliName,
    causes: credentialCauses,
    installedAddons: ["state", "diagnostics"],
    state: boundedState.descriptor,
    commands: [buildPendingCommand(boundedState)],
  });
  const result = await runInProcess(contract, {
    emergencyRecord: boundedState.emergencyRecord,
    addons: {
      diagnostics: diagnosticsAddon({
        cli: credentialsCliName,
        environment: {},
      }),
    },
  })(["pending", "--json"]);
  return { result, maxInFlight };
}
