import { accessSync, constants, statSync } from "node:fs";
import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import { boundary } from "agent-cli-kernel";
import { programDetails } from "agent-cli-kernel/addons/programs";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import type {
  CredentialAdapter,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import { execCommandName } from "../shared/credential-causes.ts";
import type {
  AccessRule,
  CredentialPolicySeam,
} from "../shared/credential-policy.ts";
import {
  type BuildSettings,
  buildChildEnvironment,
} from "../shared/host-seam.ts";
import { readSecretLabel } from "../shared/secret-references.ts";

const childOutputLimitBytes = 4_096;
const childShutdownMilliseconds = 2_000;

type StateAddonInstance = ReturnType<typeof stateAddon>;

type ReadFailure =
  | { readonly kind: "none" }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable" }
  | { readonly kind: "launch-unavailable" };

function canLaunchTarget(
  executablePath: string,
  workingFolderPath: string,
): boolean {
  try {
    if (!statSync(executablePath).isFile()) return false;
    accessSync(executablePath, constants.X_OK);
    if (!statSync(workingFolderPath).isDirectory()) return false;
    accessSync(workingFolderPath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

type PreparedExec =
  | {
      readonly ok: true;
      readonly rule: AccessRule;
      readonly scopeSettings: SecretScopeSettings;
      readonly adapter: CredentialAdapter;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    };

type ExecRunOutcome =
  | {
      readonly kind: "unchanged";
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_HELD"
        | "DOMAIN_CREDENTIALS_UNRESOLVED"
        | "DOMAIN_CREDENTIALS_MISSING"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    }
  | {
      readonly kind: "completed-ok";
      readonly operationId: string;
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "child-failed";
      readonly exitCode: number | null;
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "timed-out";
      readonly proof: TransactionProof;
    };

export async function matchExecRule(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  input: {
    readonly "--label": string;
    readonly "--program": string;
    readonly "--arg"?: readonly string[];
  },
  programs: ProgramsCapability,
): Promise<PreparedExec> {
  const label = readSecretLabel(input["--label"]);
  if (label === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message: "The secret label is not valid.",
    };

  const loaded = policySeam.read(settings.policyPath);
  if (!loaded.ok)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: "The host credential policy is invalid.",
    };

  const rule = policySeam.match(
    loaded.policy,
    label,
    input["--program"],
    input["--arg"] ?? [],
  );
  if (rule === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message: "No access rule approves this invocation.",
    };

  if (settings.policyMode !== "linux-broker") {
    let callerFolder: string;
    try {
      callerFolder = settings.host.callerFolder();
    } catch {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "The caller folder could not be resolved. Repair: run credentials from an existing folder outside the access rule's working folder.",
      };
    }

    const tripwire = policySeam.checkTripwire(
      callerFolder,
      rule.workingFolder,
      settings.host.userHome,
    );
    if (!tripwire.ok)
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "The caller folder conflicts with the access rule working folder.",
      };
  }

  const scopeSettings = loaded.policy.scopes.get(rule.scope.value);
  const adapter =
    scopeSettings === undefined
      ? undefined
      : settings.adapters.get(scopeSettings.adapter);
  if (scopeSettings === undefined || adapter === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: "The access rule's credential adapter is not registered.",
    };

  const verified = await adapter.verify(programs);
  if (!verified.ok)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The op binary failed verification.",
    };

  return { ok: true, rule, scopeSettings, adapter };
}

function prepareSecretDelivery(
  delivery: AccessRule["delivery"],
  userHome: BuildSettings["host"]["userHome"],
  secretValue: string,
): {
  readonly stdinBytes: Uint8Array | undefined;
  readonly childEnvironment: Readonly<Record<string, string>>;
} {
  switch (delivery.kind) {
    case "stdin":
      return {
        stdinBytes: new TextEncoder().encode(secretValue),
        childEnvironment: buildChildEnvironment(userHome),
      };
    case "env":
      return {
        stdinBytes: undefined,
        childEnvironment: buildChildEnvironment(userHome, {
          variable: delivery.variable,
          value: secretValue,
        }),
      };
    default: {
      const unhandled: never = delivery;
      throw new Error(`Unhandled secret delivery: ${String(unhandled)}`);
    }
  }
}

export async function runExecRule(
  settings: BuildSettings,
  state: StateAddonInstance,
  prepared: Extract<PreparedExec, { readonly ok: true }>,
  context: {
    readonly state: StateCapability<"program.exec">;
    readonly programs: ProgramsCapability;
    readonly signal: AbortSignal;
  },
): Promise<ExecRunOutcome> {
  const runState: {
    failure: ReadFailure;
    childExitCode: number | null;
    operationId: string;
    timedOut: boolean;
  } = {
    failure: { kind: "none" },
    childExitCode: null,
    operationId: "",
    timedOut: false,
  };

  const outcome = await state.transaction(
    context.state,
    {
      command: execCommandName,
      scope: {
        resources: [
          { resource: "access-rule", key: prepared.rule.digest.value },
        ],
      },
      facts: {
        adapter: prepared.adapter.name,
        scope: prepared.rule.scope.value,
        rule: prepared.rule.digest.value,
      },
      supersedeUnresolved: true,
    },
    async (transaction, published) => {
      runState.operationId = published.operationId;
      if (
        !canLaunchTarget(
          prepared.rule.program.value,
          prepared.rule.workingFolder.value,
        )
      ) {
        runState.failure = { kind: "launch-unavailable" };
        return;
      }
      const secretRead = await prepared.adapter.readSecret(
        prepared.rule.reference,
        prepared.scopeSettings,
        context.programs,
      );
      switch (secretRead.kind) {
        case "missing":
          runState.failure = { kind: "missing" };
          return;
        case "unavailable":
          runState.failure = { kind: "unavailable" };
          return;
        case "secret": {
          const secretValue = secretRead.secret.consume();
          const { stdinBytes, childEnvironment } = prepareSecretDelivery(
            prepared.rule.delivery,
            settings.host.userHome,
            secretValue,
          );
          const launched = await transaction.record(
            "program.exec",
            (recorded) =>
              context.programs.domain(recorded).start({
                executable: boundary.path(prepared.rule.program.value),
                args: prepared.rule.args,
                workingFolder: boundary.path(prepared.rule.workingFolder.value),
                environment: childEnvironment,
                ...(stdinBytes === undefined ? {} : { input: stdinBytes }),
                ...(settings.runnerUser === undefined
                  ? {}
                  : {
                      uid: settings.runnerUser.uid,
                      gid: settings.runnerUser.gid,
                    }),
                timeoutMilliseconds: prepared.rule.timeoutMs.value,
                outputLimitBytes: childOutputLimitBytes,
                shutdownMilliseconds: childShutdownMilliseconds,
              }),
            (result) => {
              const details = programDetails(result);
              const confirmed =
                !context.signal.aborted &&
                result.exitCode !== null &&
                result.terminationConfirmed &&
                details !== undefined &&
                !details.timedOut;
              if (!confirmed) {
                runState.timedOut = true;
              }
              return Promise.resolve(confirmed);
            },
          );
          runState.childExitCode = launched.exitCode;
          return;
        }
        default: {
          const unhandled: never = secretRead;
          throw new Error(`Unhandled secret read: ${String(unhandled)}`);
        }
      }
    },
  );

  if (outcome.kind !== "ran") {
    switch (outcome.kind) {
      case "held-lock":
        return {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_HELD",
          message:
            "Another run holds the lock for this access rule. Repair: wait for the active run to finish or run credentials pending to inspect it.",
        };
      case "busy":
        return {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_HELD",
          message:
            "The state admission lock is busy for this access rule. Repair: retry after the active transaction admission finishes or run credentials pending to inspect it.",
        };
      case "unresolved-case":
        return {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
          message:
            "An unresolved case blocks this access rule. Repair: run credentials pending to inspect the unresolved case before retrying.",
        };
      case "unavailable":
        return {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          message:
            "The state journal could not be opened. Repair: verify the state folder permissions and integrity, then rerun.",
        };
      case "denied":
        return {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          message:
            "Approval for this credential execution was denied. Repair: obtain a valid approval grant and rerun.",
        };
      case "approval-lost":
        return {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          message:
            "Approval for this credential execution was lost before recording. Repair: obtain a fresh approval grant and rerun.",
        };
      case "approval-unavailable":
        return {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          message:
            "The approval add-on is unavailable for this credential execution. Repair: verify the approval add-on state and rerun.",
        };
      default: {
        const unhandled: never = outcome;
        throw new Error(`Unhandled transaction refusal: ${String(unhandled)}`);
      }
    }
  }

  if (outcome.proof.transactionState === "unchanged") {
    if (runState.failure.kind === "missing") {
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        message: "The referenced secret item is missing.",
      };
    }
    if (runState.failure.kind === "launch-unavailable") {
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: "The approved program could not be launched.",
      };
    }
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The credential adapter could not read the secret.",
    };
  }

  if (outcome.proof.transactionState === "completed") {
    return runState.childExitCode === 0
      ? {
          kind: "completed-ok",
          operationId: runState.operationId,
          proof: outcome.proof,
        }
      : {
          kind: "child-failed",
          exitCode: runState.childExitCode,
          proof: outcome.proof,
        };
  }

  if (runState.timedOut) {
    return { kind: "timed-out", proof: outcome.proof };
  }

  return {
    kind: "unchanged",
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message: "The approved program could not be launched.",
  };
}
