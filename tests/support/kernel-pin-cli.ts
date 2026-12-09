import { writeFileSync } from "node:fs";
import type { CauseTable } from "agent-cli-kernel";
import {
  boundary,
  changing,
  command,
  commonCauses,
  contractFor,
  emptyInput,
  runProcess,
  station,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import {
  programDetails,
  programsAddon,
} from "agent-cli-kernel/addons/programs";
import { stateAddon } from "agent-cli-kernel/addons/state";

export const kernelPinCliPath = import.meta.path;

const cliName = "pin-passthrough";
const runCommandName = "pin-passthrough.run";
const pendingCommandName = "pin-passthrough.pending";
const completedCause = "SUCCESS_COMPLETED" satisfies keyof typeof commonCauses;
const unchangedCause = "SUCCESS_UNCHANGED" satisfies keyof typeof commonCauses;

const refusedRow = {
  outcome: "refused",
  transactionState: "unchanged",
  failureClass: "domain",
  exitCode: 3,
  retryable: false,
  guidance: "next",
} as const;

const refusedHandoffRow = {
  outcome: "refused",
  transactionState: "unchanged",
  failureClass: "domain",
  exitCode: 3,
  retryable: false,
  guidance: "handoff",
} as const;

const pinCauses = {
  ...commonCauses,
  DOMAIN_PIN_REFUSED: refusedRow,
  DOMAIN_PIN_HELD: refusedHandoffRow,
  DOMAIN_PIN_UNRESOLVED: refusedHandoffRow,
} as const satisfies CauseTable;

const pendingHandoff = (reason: string) =>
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

function stringOption(
  value: unknown,
  fallback: string | undefined = undefined,
): string | undefined {
  return typeof value === "string" ? value : fallback;
}

function stringListOption(value: unknown): readonly string[] {
  if (typeof value === "string") return [value];
  if (!Array.isArray(value)) return [];
  const result: string[] = [];
  for (const entry of value) {
    if (typeof entry === "string") result.push(entry);
  }
  return result;
}

function integerOption(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isSafeInteger(value)
    ? value
    : fallback;
}

function buildContract(stateRoot: string) {
  const state = stateAddon({
    root: stateRoot,
    report: pendingCommandName,
  });

  const runCommand = changing({
    identity: runCommandName,
    route: ["run"],
    summary: "Run a child program with raw passthrough stdio.",
    stdio: "raw-passthrough",
    capabilities: { programs: true },
    effectClass: "external",
    effects: ["program.exec"],
    ifNoResult: state.descriptor.ifNoResult,
    heldLockCause: "DOMAIN_PIN_HELD",
    unresolvedCaseCause: "DOMAIN_PIN_UNRESOLVED",
    input: {
      ...emptyInput,
      options: [
        {
          name: "--refuse",
          aliases: [],
          summary: "Trigger a domain refusal before launching a child.",
          required: false,
          repeatable: false,
          value: null,
        },
        {
          name: "--program",
          aliases: [],
          summary: "Absolute path to the child program.",
          required: true,
          repeatable: false,
          value: {
            kind: "string",
            minLength: 1,
            maxLength: 4096,
            choices: null,
            pattern: null,
          },
        },
        {
          name: "--arg",
          aliases: [],
          summary: "Argument passed to the child program.",
          required: false,
          repeatable: true,
          value: {
            kind: "string",
            minLength: 0,
            maxLength: 4096,
            choices: null,
            pattern: null,
          },
        },
        {
          name: "--timeout-ms",
          aliases: [],
          summary: "Timeout in milliseconds.",
          required: false,
          repeatable: false,
          value: { kind: "integer", minimum: 1, maximum: 60_000 },
        },
        {
          name: "--shutdown-ms",
          aliases: [],
          summary: "Shutdown budget in milliseconds.",
          required: false,
          repeatable: false,
          value: { kind: "integer", minimum: 1, maximum: 60_000 },
        },
        {
          name: "--details-file",
          aliases: [],
          summary: "File path to record programDetails JSON.",
          required: false,
          repeatable: false,
          value: {
            kind: "string",
            minLength: 1,
            maxLength: 4096,
            choices: null,
            pattern: null,
          },
        },
        {
          name: "--working-folder",
          aliases: [],
          summary: "Working folder passed to the child program.",
          required: false,
          repeatable: false,
          value: {
            kind: "string",
            minLength: 1,
            maxLength: 4096,
            choices: null,
            pattern: null,
          },
        },
        {
          name: "--env-value",
          aliases: [],
          summary: "Fixed PIN_TEST_ENV value passed to the child program.",
          required: false,
          repeatable: false,
          value: {
            kind: "string",
            minLength: 1,
            maxLength: 4096,
            choices: null,
            pattern: null,
          },
        },
      ],
    },
    stations: [
      station(pinCauses, {
        ...stationDefaults,
        commandIdentity: runCommandName,
        causeCode: completedCause,
        trigger: "The child program ran with inherited stdio.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${runCommandName}:completed`,
      }),
      station(pinCauses, {
        ...stationDefaults,
        commandIdentity: runCommandName,
        causeCode: "DOMAIN_PIN_REFUSED",
        trigger: "The caller passed --refuse.",
        guidance: {
          next: { kind: "instruction", text: "Omit --refuse and rerun." },
        },
        repairAction: "Omit --refuse and rerun.",
        independentObservable: `${runCommandName}:refused`,
      }),
      station(pinCauses, {
        ...stationDefaults,
        commandIdentity: runCommandName,
        causeCode: "DOMAIN_PIN_HELD",
        trigger: "Another run holds the lock.",
        guidance: pendingHandoff("Wait for the active run."),
        repairAction: "Wait for the active run.",
        independentObservable: `${runCommandName}:held`,
      }),
      station(pinCauses, {
        ...stationDefaults,
        commandIdentity: runCommandName,
        causeCode: "DOMAIN_PIN_UNRESOLVED",
        trigger: "An unresolved case blocks the run.",
        guidance: pendingHandoff("Inspect pending cases."),
        repairAction: "Inspect pending cases.",
        independentObservable: `${runCommandName}:unresolved`,
      }),
    ],
    run: async (input, context) => {
      if (input["--refuse"] === true) {
        return context.result(
          { commandIdentity: runCommandName, causeCode: "DOMAIN_PIN_REFUSED" },
          {
            message:
              "Refused by raw passthrough pin contract test. Repair: omit --refuse and rerun.",
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const program = stringOption(input["--program"]) ?? "";
      const args = stringListOption(input["--arg"]);
      const timeoutMilliseconds = integerOption(input["--timeout-ms"], 5_000);
      const shutdownMilliseconds = integerOption(input["--shutdown-ms"], 1_000);
      const detailsFile = stringOption(input["--details-file"]);
      const workingFolder = stringOption(input["--working-folder"]);
      const envValue = stringOption(input["--env-value"]);
      const environment =
        envValue === undefined
          ? undefined
          : {
              PIN_TEST_ENV: envValue,
              PATH: process.env.PATH ?? "",
            };

      const outcome = await state.transaction(
        context.state,
        {
          command: runCommandName,
          scope: { resources: [{ resource: "pin-run", key: "default" }] },
          facts: {},
          supersedeUnresolved: true,
        },
        async (transaction) => {
          await transaction.record(
            "program.exec",
            (recorded) =>
              context.programs.domain(recorded).start({
                executable: boundary.path(program),
                args,
                timeoutMilliseconds,
                outputLimitBytes: 4_096,
                shutdownMilliseconds,
                stdio: "inherit",
                ...(workingFolder === undefined
                  ? {}
                  : { workingFolder: boundary.path(workingFolder) }),
                ...(environment === undefined ? {} : { environment }),
              }),
            (result) => {
              if (detailsFile !== undefined) {
                writeFileSync(
                  detailsFile,
                  JSON.stringify(programDetails(result) ?? null),
                );
              }
              return Promise.resolve(result.terminationConfirmed);
            },
          );
        },
      );

      if (outcome.kind !== "ran") {
        return context.result(
          { commandIdentity: runCommandName, causeCode: "DOMAIN_PIN_HELD" },
          {
            message: "Lock held during pin contract test.",
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      return context.result(
        { commandIdentity: runCommandName, causeCode: completedCause },
        {
          message: "Raw passthrough program completed.",
          data: { ok: true },
          transaction: outcome.proof,
        },
      );
    },
  });

  const pendingCommand = command({
    identity: pendingCommandName,
    route: ["pending"],
    summary: "Report pending pin passthrough cases.",
    capabilities: {},
    input: emptyInput,
    stations: [
      station(pinCauses, {
        ...stationDefaults,
        commandIdentity: pendingCommandName,
        causeCode: unchangedCause,
        trigger: "Reported pending cases.",
        guidance: {
          next: { kind: "instruction", text: "Inspect any pending cases." },
        },
        repairAction: null,
        independentObservable: `${pendingCommandName}:unchanged`,
      }),
    ],
    run: (_input, context) =>
      context.result(
        { commandIdentity: pendingCommandName, causeCode: unchangedCause },
        {
          message: "No pending cases.",
          data: { cases: [] },
          effects: unchangedEffects,
        },
      ),
  });

  const contract = contractFor({
    cli: cliName,
    commands: [runCommand, pendingCommand],
    causes: pinCauses,
    state: state.descriptor,
    installedAddons: ["state", "programs"],
  });

  return {
    contract,
    setup: {
      addons: {
        programs: programsAddon(),
      },
      emergencyRecord: state.emergencyRecord,
    },
  };
}

if (import.meta.main) {
  const stateRoot = process.env.PIN_PASSTHROUGH_STATE_ROOT;
  if (!stateRoot) {
    throw new Error("PIN_PASSTHROUGH_STATE_ROOT is required.");
  }
  const built = buildContract(stateRoot);
  await runProcess(built.contract, built.setup)(process.argv.slice(2));
}
