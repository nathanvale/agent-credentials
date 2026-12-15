import { join } from "node:path";
import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import type {
  AdapterRegistry,
  CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import { serviceLaunchCommandName } from "../shared/credential-causes.ts";
import {
  checkRuleAdapters,
  type CredentialPolicy,
  type CredentialPolicySeam,
  findRuleByLabel,
  readPolicyForLabel,
  type ServiceRule,
} from "../shared/credential-policy.ts";
import type { BuildSettings, ServiceFolders } from "../shared/host-seam.ts";
import {
  buildLaunchPlanFrames,
  buildRefusalFrames,
  type LaunchAcknowledgement,
  type LaunchPlanRefusal,
  type LaunchRefusalCause,
  type ServiceFrontSeam,
} from "../shared/launch-plan.ts";
import {
  formatSecretBindingFailure,
  readSecretBindings,
} from "../shared/secret-bindings-reader.ts";
import {
  readMilliseconds,
  requireAbsolutePath,
  type SafeEnvVarName,
} from "../shared/secret-references.ts";

const serviceSecretReadBudgetMilliseconds = 30_000;

type StateAddonInstance = ReturnType<typeof stateAddon>;

type TransactionRefusal = Exclude<
  Awaited<ReturnType<StateAddonInstance["transaction"]>>,
  { readonly kind: "ran" }
>["kind"];

type UnchangedCause =
  | "DOMAIN_CREDENTIALS_HELD"
  | "DOMAIN_CREDENTIALS_UNRESOLVED"
  | "DOMAIN_CREDENTIALS_MISSING"
  | "DOMAIN_CREDENTIALS_UNAVAILABLE";

type PreparedServiceLaunch =
  | {
      readonly ok: true;
      readonly policy: CredentialPolicy;
      readonly rule: ServiceRule;
      readonly adapters: AdapterRegistry;
      readonly adapterNames: readonly CredentialAdapterName[];
      readonly scopeNames: readonly string[];
      readonly serviceFront: ServiceFrontSeam;
      readonly folders: ServiceFolders;
      readonly now?: () => number;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT"
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    };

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
      readonly kind: "handoff-failed";
      readonly message: string;
      readonly proof: TransactionProof;
    };

type LaunchStep =
  | { readonly kind: "not-reached" }
  | {
      readonly kind: "refused";
      readonly cause: Exclude<LaunchRefusalCause, "plan-over-limit">;
      readonly message: string;
    }
  | { readonly kind: "plan-refused"; readonly reason: LaunchPlanRefusal }
  | {
      readonly kind: "acknowledged";
      readonly operationId: string;
      readonly acknowledgement: LaunchAcknowledgement;
    };

const transactionRefusals = {
  "held-lock": {
    causeCode: "DOMAIN_CREDENTIALS_HELD",
    message:
      "Another launch holds the lock for this Service rule. Repair: wait for it to finish, or run credentials pending to inspect it.",
  },
  busy: {
    causeCode: "DOMAIN_CREDENTIALS_HELD",
    message:
      "The state admission lock is busy for this Service rule. Repair: let launchd or systemd start it again, or run credentials pending to inspect it.",
  },
  "unresolved-case": {
    causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
    message:
      "An unresolved case blocks this Service rule. Repair: run credentials pending to inspect the unresolved case before the next start.",
  },
  unavailable: {
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message:
      "The state journal could not be opened. Repair: verify the state folder permissions and integrity, then start the Service rule again.",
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

function defaultServiceFolders(platform: NodeJS.Platform): ServiceFolders {
  const base =
    platform === "darwin" ? join("/", "private", "var") : join("/", "var");
  return {
    log: requireAbsolutePath(
      join(base, "log", "agent-credentials"),
      "serviceLogFolder",
    ),
    run: requireAbsolutePath(
      join(base, "lib", "agent-credentials", "run"),
      "serviceRunFolder",
    ),
  };
}

export async function matchServiceLaunch(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  input: { readonly "--label": string },
  programs: ProgramsCapability,
): Promise<PreparedServiceLaunch> {
  if (settings.host.uid !== 0)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
      message:
        "credentials service launch runs only as root. Repair: ask the host owner to start this Service rule through its root-owned launchd or systemd service.",
    };

  const policyRead = readPolicyForLabel(
    policySeam,
    settings.policyPath,
    input["--label"],
  );
  if (!policyRead.ok) return policyRead;

  const found = findRuleByLabel(policyRead.policy, policyRead.label);
  let rule: ServiceRule;
  switch (found.kind) {
    case "service":
      rule = found.rule;
      break;
    case "access":
    case "ssh-access":
    case "not-found":
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "No Service rule holds this label. Repair: ask the host owner to add a Service rule for this label to the credential policy.",
      };
    default: {
      const unhandled: never = found;
      return unhandled;
    }
  }

  if (settings.serviceFront === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message:
        "No Service front is waiting on the Keychain pipe. Repair: start this Service rule through its launchd or systemd service, which runs the Service front.",
    };

  const checked = await checkRuleAdapters(
    policyRead.policy,
    rule.secrets,
    settings.adapters,
    programs,
    "Service rule",
  );
  if (!checked.ok) return checked;

  return {
    ok: true,
    policy: policyRead.policy,
    rule,
    adapters: settings.adapters,
    adapterNames: checked.adapterNames,
    scopeNames: checked.scopeNames,
    serviceFront: settings.serviceFront,
    folders:
      settings.serviceFolders ?? defaultServiceFolders(settings.host.platform),
    ...(settings.host.now === undefined ? {} : { now: settings.host.now }),
  };
}

function describeFailedHandoff(acknowledgement: LaunchAcknowledgement): string {
  switch (acknowledgement.kind) {
    case "failed":
      return `The Service front could not start the program (${acknowledgement.cause}). Repair: fix what the cause names, then let launchd or systemd start the Service rule again.`;
    case "unavailable":
      return `The Service front did not acknowledge the launch plan (${acknowledgement.reason}). Repair: read the Service front's standard error, then let launchd or systemd start the Service rule again.`;
    case "ready":
      return "The Service front answered ready but the hand-off was not confirmed. Repair: run credentials pending to inspect the case.";
    default: {
      const unhandled: never = acknowledgement;
      return unhandled;
    }
  }
}

function describeLaunchStep(
  step: LaunchStep,
  proof: TransactionProof,
): ServiceLaunchOutcome {
  switch (step.kind) {
    case "not-reached":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The Service launch stopped before its hand-off. Repair: let launchd or systemd start the Service rule again.",
      };
    case "refused":
      return step.cause === "secret-missing"
        ? {
            kind: "unchanged",
            causeCode: "DOMAIN_CREDENTIALS_MISSING",
            message: step.message,
          }
        : {
            kind: "unchanged",
            causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
            message: step.message,
          };
    case "plan-refused":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: `The launch plan does not fit its frame limits (${step.reason}). Repair: store a secret of 1 byte to 48 KiB with no NUL byte, then let launchd or systemd start the Service rule again.`,
      };
    case "acknowledged":
      return proof.transactionState === "completed"
        ? { kind: "started", operationId: step.operationId, proof }
        : {
            kind: "handoff-failed",
            message: describeFailedHandoff(step.acknowledgement),
            proof,
          };
    default: {
      const unhandled: never = step;
      return unhandled;
    }
  }
}

export async function runServiceLaunch(
  state: StateAddonInstance,
  prepared: Extract<PreparedServiceLaunch, { readonly ok: true }>,
  context: {
    readonly state: StateCapability<"service.handoff">;
    readonly programs: ProgramsCapability;
  },
): Promise<ServiceLaunchOutcome> {
  const { rule, serviceFront, folders } = prepared;
  let step: LaunchStep = { kind: "not-reached" };
  const budgetMilliseconds = readMilliseconds(
    serviceSecretReadBudgetMilliseconds,
  );

  const outcome = await state.transaction(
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
      const secretsRead = await readSecretBindings({
        bindings: rule.secrets,
        policy: prepared.policy,
        adapters: prepared.adapters,
        programs: context.programs,
        ...(budgetMilliseconds === undefined ? {} : { budgetMilliseconds }),
        ...(prepared.now === undefined ? {} : { now: prepared.now }),
      });

      switch (secretsRead.kind) {
        case "missing": {
          await serviceFront.handOff(buildRefusalFrames("secret-missing"));
          step = {
            kind: "refused",
            cause: "secret-missing",
            message: formatSecretBindingFailure(
              secretsRead,
              "create the secret in its secret scope, then let launchd or systemd start the Service rule again.",
            ),
          };
          return;
        }
        case "unavailable": {
          await serviceFront.handOff(buildRefusalFrames("secret-unavailable"));
          step = {
            kind: "refused",
            cause: "secret-unavailable",
            message: formatSecretBindingFailure(
              secretsRead,
              "verify the credential adapter and its token source, then let launchd or systemd start the Service rule again.",
            ),
          };
          return;
        }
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
              await serviceFront.handOff(
                buildRefusalFrames("secret-unavailable"),
              );
              step = {
                kind: "refused",
                cause: "secret-unavailable",
                message:
                  "No environment deliveries were produced for this Service rule. Repair: check the Service rule secrets in the credential policy.",
              };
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
              await serviceFront.handOff(buildRefusalFrames("plan-over-limit"));
              step = { kind: "plan-refused", reason: built.reason };
              return;
            }
            secretsRead.secrets.registerBuffer(built.frames.bytes);
            try {
              const acknowledgement = await transaction.record(
                "service.handoff",
                () => serviceFront.handOff(built.frames),
                (answered) => Promise.resolve(answered.kind === "ready"),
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

  if (outcome.kind !== "ran") {
    return { kind: "unchanged", ...transactionRefusals[outcome.kind] };
  }
  return describeLaunchStep(step, outcome.proof);
}
