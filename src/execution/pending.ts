import type { commonCauses } from "agent-cli-kernel";
import {
  command,
  emptyInput,
  station,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  type CredentialCommand,
  credentialCauses,
  pendingCommandName,
} from "../shared/credential-causes.ts";

const unchangedCause = "SUCCESS_UNCHANGED" satisfies keyof typeof commonCauses;

type StateAddonInstance = ReturnType<typeof stateAddon>;

type PendingCaseRow = {
  readonly operationId: string;
  readonly commandIdentity: string;
  readonly rule: string | null;
  readonly adapter: string | null;
};

function stringField(value: unknown, key: string): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return null;
  const found: unknown = Object.entries(value).find(
    ([entryKey]) => entryKey === key,
  )?.[1];
  return typeof found === "string" ? found : null;
}

export function buildPendingCommand(
  state: StateAddonInstance,
): CredentialCommand<typeof pendingCommandName> {
  return command({
    identity: pendingCommandName,
    route: ["pending"],
    summary: "List held and unresolved credential execution cases.",
    input: emptyInput,
    capabilities: { diagnostics: true },
    stations: [
      station(credentialCauses, {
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
      station(credentialCauses, {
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

      const loadedCases = await Promise.all(
        report.unfinished.map(async (item) => {
          const history = await state.history(item.operationId);
          if (!history.ok) return { ok: false as const };
          const facts = history.history.facts;
          return {
            ok: true as const,
            row: {
              operationId: item.operationId,
              commandIdentity: item.commandIdentity,
              rule: stringField(facts, "rule"),
              adapter: stringField(facts, "adapter"),
            },
          };
        }),
      );

      const cases: PendingCaseRow[] = [];
      for (const loaded of loadedCases) {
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
        cases.push(loaded.row);
      }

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
