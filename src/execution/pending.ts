import type { commonCauses } from "agent-cli-kernel";
import {
  command,
  emptyInput,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  type CredentialCommand,
  credentialStation,
  pendingCommandName,
  serviceLaunchCommandName,
} from "../shared/credential-causes.ts";

const unchangedCause = "SUCCESS_UNCHANGED" satisfies keyof typeof commonCauses;
const historyReadConcurrencyLimit = 8;

type StateAddonInstance = ReturnType<typeof stateAddon>;

type PendingCaseRow = {
  readonly operationId: string;
  readonly commandIdentity: string;
  readonly rule: string | null;
  readonly adapter: string | null;
};

type UnfinishedOperation = {
  readonly operationId: string;
  readonly commandIdentity: string;
};

type JournalEntry =
  | ({ readonly kind: "execution-case" } & UnfinishedOperation)
  | ({ readonly kind: "service-launch" } & UnfinishedOperation);

function readJournalEntry(unfinished: UnfinishedOperation): JournalEntry {
  const operation = {
    operationId: unfinished.operationId,
    commandIdentity: unfinished.commandIdentity,
  };
  return unfinished.commandIdentity === serviceLaunchCommandName
    ? { kind: "service-launch", ...operation }
    : { kind: "execution-case", ...operation };
}

function readExecutionCases(
  unfinished: readonly UnfinishedOperation[],
): UnfinishedOperation[] {
  const cases: UnfinishedOperation[] = [];
  for (const entry of unfinished.map(readJournalEntry)) {
    switch (entry.kind) {
      case "execution-case":
        cases.push(entry);
        break;
      case "service-launch":
        break;
      default: {
        const unhandled: never = entry;
        throw new Error(`Unhandled journal entry: ${String(unhandled)}`);
      }
    }
  }
  return cases;
}

type LoadedPendingCases =
  | { readonly ok: true; readonly cases: readonly PendingCaseRow[] }
  | { readonly ok: false };

function stringField(value: unknown, key: string): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return null;
  const found: unknown = Object.entries(value).find(
    ([entryKey]) => entryKey === key,
  )?.[1];
  return typeof found === "string" ? found : null;
}

async function loadPendingCases(
  state: StateAddonInstance,
  unfinished: readonly UnfinishedOperation[],
): Promise<LoadedPendingCases> {
  if (unfinished.length === 0) return { ok: true, cases: [] };
  const rows: (PendingCaseRow | undefined)[] = Array.from(
    { length: unfinished.length },
    () => undefined,
  );
  let nextIndex = 0;
  let failed = false;
  const workerCount = Math.min(historyReadConcurrencyLimit, unfinished.length);

  async function runWorker(): Promise<void> {
    while (!failed && nextIndex < unfinished.length) {
      const currentIndex = nextIndex;
      nextIndex += 1;
      const item = unfinished[currentIndex];
      if (item === undefined) continue;
      const history = await state.history(item.operationId);
      if (!history.ok) {
        failed = true;
        return;
      }
      const facts = history.history.facts;
      rows[currentIndex] = {
        operationId: item.operationId,
        commandIdentity: item.commandIdentity,
        rule: stringField(facts, "rule"),
        adapter: stringField(facts, "adapter"),
      };
    }
  }

  const workers: Promise<void>[] = [];
  for (let index = 0; index < workerCount; index += 1) {
    workers.push(runWorker());
  }
  await Promise.all(workers);
  if (failed) return { ok: false };

  const cases: PendingCaseRow[] = [];
  for (const row of rows) {
    if (row === undefined) return { ok: false };
    cases.push(row);
  }
  return { ok: true, cases };
}

export function buildPendingCommand(
  state: StateAddonInstance,
): CredentialCommand<typeof pendingCommandName> {
  return command({
    identity: pendingCommandName,
    route: ["pending"],
    group: "Inspect (read-only)",
    summary: "List held and unresolved credential execution cases.",
    input: emptyInput,
    capabilities: { diagnostics: true },
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: pendingCommandName,
        causeCode: unchangedCause,
        trigger: "Listed pending credential execution cases.",
        guidance: {
          next: {
            kind: "instruction",
            text: "Review each pending case before rerunning its access rule.",
          },
        },
        repairAction: null,
        independentObservable: `${pendingCommandName}:listed`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: pendingCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger: "The state journal could not be read.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: check the state folder permissions and integrity.",
          },
        },
        repairAction:
          "repair-custody: check the state folder permissions and integrity, then rerun.",
        independentObservable: `${pendingCommandName}:unavailable`,
      }),
    ],
    run: async (_input, context) => {
      const report = state.report();
      if (!report.ok) {
        if (report.reason === "missing") {
          return context.result(
            {
              commandIdentity: pendingCommandName,
              causeCode: unchangedCause,
            },
            {
              message: "No pending credential execution cases.",
              data: { cases: [] },
              effects: unchangedEffects,
            },
          );
        }
        return context.result(
          {
            commandIdentity: pendingCommandName,
            causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          },
          {
            message: "The state journal is unreadable or corrupt.",
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const loaded = await loadPendingCases(
        state,
        readExecutionCases(report.unfinished),
      );
      if (!loaded.ok) {
        return context.result(
          {
            commandIdentity: pendingCommandName,
            causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          },
          {
            message:
              "The state journal history is unreadable or corrupt. Repair: check the state folder permissions and integrity, then rerun.",
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const { cases } = loaded;

      return context.result(
        {
          commandIdentity: pendingCommandName,
          causeCode: unchangedCause,
        },
        {
          message:
            cases.length === 0
              ? "No pending credential execution cases."
              : `${String(cases.length)} pending credential execution case(s).`,
          data: { cases },
          effects: unchangedEffects,
        },
      );
    },
  });
}
