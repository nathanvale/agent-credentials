import { join } from "node:path";
import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import { serviceLaunchCommandName } from "../shared/credential-causes.ts";
import {
  buildLaunchPlanFrames,
  buildRefusalFrames,
  type LaunchAcknowledgement,
  type LaunchPlanRefusal,
  type LaunchRefusal,
} from "../shared/launch-plan.ts";
import {
  formatSecretBindingFailure,
  readSecretBindings,
} from "../shared/read-secret-bindings.ts";
import {
  readMilliseconds,
  requireAbsolutePath,
  type SafeEnvVarName,
} from "../shared/secret-references.ts";
import {
  type LaunchLedgerOutcome,
  recordLaunch,
  recordLaunchOutcome,
} from "./launch-ledger.ts";
import type { matchServiceLaunch } from "./launch-match.ts";

const serviceSecretReadBudgetMilliseconds = 30_000;

type StateAddonInstance = ReturnType<typeof stateAddon>;

type MatchedServiceLaunch = Extract<
  Awaited<ReturnType<typeof matchServiceLaunch>>,
  { readonly ok: true }
>;

type TransactionRefusal = Exclude<
  Awaited<ReturnType<StateAddonInstance["transaction"]>>,
  { readonly kind: "ran" }
>["kind"];

type UnchangedCause =
  | "DOMAIN_CREDENTIALS_HELD"
  | "DOMAIN_CREDENTIALS_UNRESOLVED"
  | "DOMAIN_CREDENTIALS_MISSING"
  | "DOMAIN_CREDENTIALS_UNAVAILABLE";

type ServiceLaunchOutcome =
  | {
      readonly kind: "unchanged";
      readonly causeCode: UnchangedCause;
      readonly message: string;
    }
  | {
      readonly kind: "started";
      readonly operationId: string;
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "launch-failed";
      readonly message: string;
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "handoff-failed";
      readonly message: string;
      readonly proof: TransactionProof;
    };

type LaunchStep =
  | { readonly kind: "not-reached" }
  | {
      readonly kind: "refused";
      readonly refusal: LaunchRefusal;
      readonly message: string;
    }
  | { readonly kind: "plan-refused"; readonly reason: LaunchPlanRefusal }
  | {
      readonly kind: "acknowledged";
      readonly operationId: string;
      readonly acknowledgement: LaunchAcknowledgement;
    };

const startAgain = "then let launchd or systemd start the Service rule again.";

const transactionRefusals = {
  "held-lock": {
    causeCode: "DOMAIN_CREDENTIALS_HELD",
    message:
      "Another launch holds the lock for this Service rule. Repair: wait for it to finish; launchd or systemd starts the Service rule again.",
  },
  busy: {
    causeCode: "DOMAIN_CREDENTIALS_HELD",
    message:
      "The state admission lock is busy for this Service rule. Repair: let launchd or systemd start it again.",
  },
  "unresolved-case": {
    causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
    message:
      "An unresolved launch blocks this Service rule. Repair: as root, check that no earlier launch of it is still running and that the Service state folder's journal is intact, then let launchd or systemd start it again.",
  },
  unavailable: {
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message:
      "The Service state folder's journal could not be opened. Repair: as root, verify the Service state folder's permissions and integrity, then start the Service rule again.",
  },
  denied: {
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message:
      "Approval for this Service launch was denied. Repair: obtain a valid approval grant, then start the Service rule again.",
  },
  "approval-lost": {
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message:
      "Approval for this Service launch was lost before recording. Repair: obtain a fresh approval grant, then start the Service rule again.",
  },
  "approval-unavailable": {
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message:
      "The approval add-on is unavailable for this Service launch. Repair: verify the approval add-on state, then start the Service rule again.",
  },
} as const satisfies Record<
  TransactionRefusal,
  { readonly causeCode: UnchangedCause; readonly message: string }
>;

function describeLaunchStep(
  step: LaunchStep,
  proof: TransactionProof,
): ServiceLaunchOutcome {
  switch (step.kind) {
    case "not-reached":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: `The Service launch stopped before its hand-off. Repair: let launchd or systemd start the Service rule again.`,
      };
    case "refused":
      return {
        kind: "unchanged",
        causeCode:
          step.refusal.cause === "secret-missing"
            ? "DOMAIN_CREDENTIALS_MISSING"
            : "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: step.message,
      };
    case "plan-refused":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: `The launch plan does not fit its frame limits (${step.reason}). Repair: store a secret of 1 byte to 48 KiB with no NUL byte, remove the refusal marker and launch ledger for this Service rule as root, ${startAgain}`,
      };
    case "acknowledged":
      break;
    default: {
      const unhandled: never = step;
      return unhandled;
    }
  }
  const { acknowledgement } = step;
  switch (acknowledgement.kind) {
    case "ready":
      return proof.transactionState === "completed"
        ? { kind: "started", operationId: step.operationId, proof }
        : {
            kind: "handoff-failed",
            message:
              "The Service front answered ready but the hand-off was not confirmed. Repair: let launchd or systemd start the Service rule again.",
            proof,
          };
    case "failed":
      return {
        kind:
          proof.transactionState === "completed"
            ? "launch-failed"
            : "handoff-failed",
        message: `The Service front could not start the program (${acknowledgement.cause}). Repair: fix what the cause names, ${startAgain}`,
        proof,
      };
    case "unavailable":
      return {
        kind: "handoff-failed",
        message: `The Service front did not acknowledge the launch plan (${acknowledgement.reason}). Repair: read the Service front's standard error, ${startAgain}`,
        proof,
      };
    default: {
      const unhandled: never = acknowledgement;
      return unhandled;
    }
  }
}

function ledgerOutcomeOf(
  outcome: ServiceLaunchOutcome,
  step: LaunchStep,
): LaunchLedgerOutcome {
  switch (outcome.kind) {
    case "started":
      return "started";
    case "launch-failed":
      return "failed";
    case "handoff-failed":
      return "unavailable";
    case "unchanged":
      return step.kind === "plan-refused" ||
        (step.kind === "refused" && step.refusal.kind === "permanent")
        ? "refused"
        : "unavailable";
    default: {
      const unhandled: never = outcome;
      return unhandled;
    }
  }
}

export async function runServiceLaunch(
  state: StateAddonInstance,
  prepared: MatchedServiceLaunch,
  context: {
    readonly state: StateCapability<"service.handoff">;
    readonly programs: ProgramsCapability;
  },
): Promise<ServiceLaunchOutcome> {
  const { rule, serviceFront, folders } = prepared;
  let step: LaunchStep = { kind: "not-reached" };
  let launchRecorded = false;
  let secretsReadCount = 0;
  const budgetMilliseconds = readMilliseconds(
    serviceSecretReadBudgetMilliseconds,
  );
  const refuse = async (
    refusal: LaunchRefusal,
    message: string,
  ): Promise<void> => {
    await serviceFront.handOff(buildRefusalFrames(refusal));
    step = { kind: "refused", refusal, message };
  };

  const ran = await state.transaction(
    context.state,
    {
      command: serviceLaunchCommandName,
      scope: {
        resources: [{ resource: "service-rule", key: rule.digest.value }],
      },
      facts: {
        adapter: prepared.adapterNames.join(","),
        scope: prepared.scopeNames.join(","),
        rule: rule.digest.value,
        serviceUser: rule.serviceUser.value,
      },
      supersedeUnresolved: true,
    },
    async (transaction, published) => {
      launchRecorded = recordLaunch({
        state: folders.state,
        label: rule.label,
        atSeconds: prepared.epochSeconds(),
      });
      if (!launchRecorded) {
        await refuse(
          { kind: "temporary", cause: "state-unavailable" },
          `The launch ledger for this Service rule could not be written, so no secret was read. Repair: as root, remove ledger/${rule.label.value} under ${folders.state.value} if it is damaged and check the folder is writable, ${startAgain}`,
        );
        return;
      }
      const secretsRead = await readSecretBindings({
        bindings: rule.secrets,
        policy: prepared.policy,
        adapters: prepared.adapters,
        programs: context.programs,
        ...(budgetMilliseconds === undefined ? {} : { budgetMilliseconds }),
        ...(prepared.now === undefined ? {} : { now: prepared.now }),
      });

      secretsReadCount =
        secretsRead.kind === "all-read"
          ? secretsRead.secrets.entries.length
          : secretsRead.secretsRead;
      switch (secretsRead.kind) {
        case "missing":
          await refuse(
            { kind: "permanent", cause: "secret-missing" },
            formatSecretBindingFailure(
              secretsRead,
              `create the secret in its secret scope, as root remove refused/${rule.label.value} and ledger/${rule.label.value} under ${folders.state.value}, ${startAgain}`,
            ),
          );
          return;
        case "unavailable":
          await refuse(
            { kind: "temporary", cause: "secret-unavailable" },
            formatSecretBindingFailure(
              secretsRead,
              `verify the credential adapter and its token source, ${startAgain}`,
            ),
          );
          return;
        case "all-read": {
          try {
            const deliveries: {
              readonly variable: SafeEnvVarName;
              readonly value: string;
            }[] = [];
            for (const entry of secretsRead.secrets.entries) {
              if (entry.binding.delivery.kind === "env") {
                deliveries.push({
                  variable: entry.binding.delivery.variable,
                  value: entry.secret.consume(),
                });
              }
            }
            const [firstDelivery, ...restDeliveries] = deliveries;
            if (firstDelivery === undefined) {
              await refuse(
                { kind: "permanent", cause: "policy-invalid" },
                "No environment deliveries were produced for this Service rule. Repair: check the Service rule secrets in the credential policy.",
              );
              return;
            }
            const built = buildLaunchPlanFrames({
              serviceUser: rule.serviceUser,
              logFile: requireAbsolutePath(
                join(folders.log.value, `${rule.label.value}.log`),
                "serviceLogFile",
              ),
              pidFile: requireAbsolutePath(
                join(folders.run.value, `${rule.label.value}.pid`),
                "servicePidFile",
              ),
              workingFolder: rule.workingFolder,
              executable: rule.executable,
              args: rule.args,
              deliveries: [firstDelivery, ...restDeliveries],
            });
            if (!built.ok) {
              await serviceFront.handOff(
                buildRefusalFrames({
                  kind: "permanent",
                  cause: "plan-over-limit",
                }),
              );
              step = { kind: "plan-refused", reason: built.reason };
              return;
            }
            secretsRead.secrets.registerBuffer(built.frames.bytes);
            try {
              const acknowledgement = await transaction.record(
                "service.handoff",
                () => serviceFront.handOff(built.frames),
                (answered) => Promise.resolve(answered.kind !== "unavailable"),
              );
              step = {
                kind: "acknowledged",
                operationId: published.operationId,
                acknowledgement,
              };
            } finally {
              built.frames.bytes.fill(0);
            }
          } finally {
            secretsRead.secrets.discard();
          }
          return;
        }
        default: {
          const unhandled: never = secretsRead;
          throw new Error(`Unhandled secret read: ${String(unhandled)}`);
        }
      }
    },
  );

  if (ran.kind !== "ran") {
    return { kind: "unchanged", ...transactionRefusals[ran.kind] };
  }
  const outcome = describeLaunchStep(step, ran.proof);
  if (launchRecorded) {
    recordLaunchOutcome({
      state: folders.state,
      label: rule.label,
      outcome: ledgerOutcomeOf(outcome, step),
      secretsRead: secretsReadCount,
      atSeconds: prepared.epochSeconds(),
    });
  }
  return outcome;
}
