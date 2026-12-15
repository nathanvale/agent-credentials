import { join } from "node:path";
import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import type {
  CredentialAdapter,
  SecretRead,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import { serviceLaunchCommandName } from "../shared/credential-causes.ts";
import {
  checkScopeAdapter,
  type CredentialPolicySeam,
  matchServiceRule,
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
import { requireAbsolutePath } from "../shared/secret-references.ts";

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
      readonly rule: ServiceRule;
      readonly scopeSettings: SecretScopeSettings;
      readonly adapter: CredentialAdapter;
      readonly serviceFront: ServiceFrontSeam;
      readonly folders: ServiceFolders;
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

  const rule = matchServiceRule(policyRead.policy, policyRead.label);
  if (rule === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message:
        "No Service rule holds this label. Repair: ask the host owner to add a Service rule for this label to the credential policy.",
    };

  if (settings.serviceFront === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message:
        "No Service front is waiting on the Keychain pipe. Repair: start this Service rule through its launchd or systemd service, which runs the Service front.",
    };

  const checked = await checkScopeAdapter(
    policyRead.policy,
    rule.scope,
    settings.adapters,
    programs,
    "Service rule",
  );
  if (!checked.ok) return checked;

  return {
    ok: true,
    rule,
    scopeSettings: checked.scopeSettings,
    adapter: checked.adapter,
    serviceFront: settings.serviceFront,
    folders:
      settings.serviceFolders ?? defaultServiceFolders(settings.host.platform),
  };
}

function refusalOf(
  secretRead: SecretRead,
): Exclude<LaunchRefusalCause, "plan-over-limit"> | undefined {
  switch (secretRead.kind) {
    case "secret":
      return undefined;
    case "missing":
      return "secret-missing";
    case "unavailable":
      return "secret-unavailable";
    default: {
      const unhandled: never = secretRead;
      return unhandled;
    }
  }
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
            message:
              "The referenced secret item is missing. Repair: create the secret in its secret scope, then let launchd or systemd start the Service rule again.",
          }
        : {
            kind: "unchanged",
            causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
            message:
              "The credential adapter could not read the secret. Repair: verify the credential adapter and its token source, then let launchd or systemd start the Service rule again.",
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

  const outcome = await state.transaction(
    context.state,
    {
      command: serviceLaunchCommandName,
      scope: {
        resources: [{ resource: "service-rule", key: rule.digest.value }],
      },
      facts: {
        adapter: prepared.adapter.name,
        scope: rule.scope.value,
        rule: rule.digest.value,
        serviceUser: rule.serviceUser.value,
      },
      supersedeUnresolved: true,
    },
    async (transaction, published) => {
      const secretRead = await prepared.adapter.readSecret(
        rule.reference,
        prepared.scopeSettings,
        context.programs,
      );
      const refusal = refusalOf(secretRead);
      if (refusal !== undefined) {
        await serviceFront.handOff(buildRefusalFrames(refusal));
        step = { kind: "refused", cause: refusal };
        return;
      }
      if (secretRead.kind !== "secret") return;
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
        deliveries: [
          {
            variable: rule.delivery.variable,
            value: secretRead.secret.consume(),
          },
        ],
      });
      if (!built.ok) {
        await serviceFront.handOff(buildRefusalFrames("plan-over-limit"));
        step = { kind: "plan-refused", reason: built.reason };
        return;
      }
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
    },
  );

  if (outcome.kind !== "ran") {
    return { kind: "unchanged", ...transactionRefusals[outcome.kind] };
  }
  return describeLaunchStep(step, outcome.proof);
}
