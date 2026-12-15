import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import { boundary } from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  closeKeychainPipe,
  type CredentialAdapter,
  type SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import {
  execCommandName,
  formatAdapterVerificationRefusal,
} from "../shared/credential-causes.ts";
import {
  type AccessRule,
  type CredentialPolicySeam,
  matchScopeAdapter,
} from "../shared/credential-policy.ts";
import {
  type BuildSettings,
  buildChildEnvironment,
  checkLaunchTarget,
  readProgramOutcome,
} from "../shared/host-seam.ts";
import { readSecretLabel } from "../shared/secret-references.ts";

const childOutputLimitBytes = 4_096;
const childShutdownMilliseconds = 2_000;

type StateAddonInstance = ReturnType<typeof stateAddon>;

type PreSpawnFailureReason = "launch-unavailable" | "missing" | "unavailable";

type ExecRunState =
  | { readonly kind: "not-started" }
  | {
      readonly kind: "pre-spawn-failed";
      readonly reason: PreSpawnFailureReason;
    }
  | {
      readonly kind: "exited";
      readonly operationId: string;
      readonly exitCode: number;
    }
  | {
      readonly kind: "signaled";
      readonly operationId: string;
      readonly signal: NodeJS.Signals | number;
    }
  | { readonly kind: "timed-out" }
  | { readonly kind: "launch-unavailable" };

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
        | "USAGE_CREDENTIALS_INVALID_LABEL"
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
        | "DOMAIN_CREDENTIALS_UNAVAILABLE"
        | "DOMAIN_CREDENTIALS_APPROVAL_DENIED";
      readonly message: string;
    }
  | {
      readonly kind: "completed-ok";
      readonly operationId: string;
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "child-exited";
      readonly exitCode: number;
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "child-signaled";
      readonly signal: NodeJS.Signals | number;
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
      causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
      message:
        "The --label value is not a valid secret label. Repair: pass a 1 to 64 character lowercase label of letters, digits, and hyphens starting with a letter or digit, then rerun.",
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

  const resolvedAdapter = matchScopeAdapter(
    loaded.policy,
    rule.scope,
    settings.adapters,
  );
  if (resolvedAdapter === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: "The access rule's credential adapter is not registered.",
    };
  const { scopeSettings, adapter } = resolvedAdapter;

  const verified = await adapter.verify(programs);
  if (!verified.ok)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: formatAdapterVerificationRefusal(adapter.name),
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

function mapTransactionRefusal(
  outcome: Exclude<
    Awaited<ReturnType<StateAddonInstance["transaction"]>>,
    { readonly kind: "ran" }
  >,
): Extract<ExecRunOutcome, { readonly kind: "unchanged" }> {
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
        causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
        message:
          "Approval for this credential execution was denied. Repair: obtain a valid approval grant and rerun.",
      };
    case "approval-lost":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
        message:
          "Approval for this credential execution was lost before recording. Repair: obtain a fresh approval grant and rerun.",
      };
    case "approval-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
        message:
          "The approval add-on is unavailable for this credential execution. Repair: verify the approval add-on state and rerun.",
      };
    default: {
      const unhandled: never = outcome;
      throw new Error(`Unhandled transaction refusal: ${String(unhandled)}`);
    }
  }
}

function mapPreSpawnFailure(
  reason: PreSpawnFailureReason,
): Extract<ExecRunOutcome, { readonly kind: "unchanged" }> {
  switch (reason) {
    case "missing":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        message: "The referenced secret item is missing.",
      };
    case "launch-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: "The approved program could not be launched.",
      };
    case "unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: "The credential adapter could not read the secret.",
      };
    default: {
      const unhandled: never = reason;
      throw new Error(`Unhandled pre-spawn failure: ${String(unhandled)}`);
    }
  }
}

function resolveExecRunOutcome(
  runState: ExecRunState,
  proof: TransactionProof,
): ExecRunOutcome {
  switch (runState.kind) {
    case "pre-spawn-failed":
      return mapPreSpawnFailure(runState.reason);
    case "exited":
      if (proof.transactionState !== "completed") {
        return { kind: "timed-out", proof };
      }
      return runState.exitCode === 0
        ? {
            kind: "completed-ok",
            operationId: runState.operationId,
            proof,
          }
        : {
            kind: "child-exited",
            exitCode: runState.exitCode,
            proof,
          };
    case "signaled":
      if (proof.transactionState !== "completed") {
        return { kind: "timed-out", proof };
      }
      return {
        kind: "child-signaled",
        signal: runState.signal,
        proof,
      };
    case "timed-out":
      return { kind: "timed-out", proof };
    case "launch-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: "The approved program could not be launched.",
      };
    case "not-started":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: "The credential adapter could not read the secret.",
      };
    default: {
      const unhandled: never = runState;
      throw new Error(`Unhandled exec run state: ${String(unhandled)}`);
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
  let runState: ExecRunState = { kind: "not-started" };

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
      if (
        !checkLaunchTarget(
          prepared.rule.program.value,
          prepared.rule.workingFolder.value,
        )
      ) {
        runState = {
          kind: "pre-spawn-failed",
          reason: "launch-unavailable",
        };
        return;
      }
      const secretRead = await prepared.adapter.readSecret(
        prepared.rule.reference,
        prepared.scopeSettings,
        context.programs,
      );
      switch (secretRead.kind) {
        case "missing":
          runState = { kind: "pre-spawn-failed", reason: "missing" };
          return;
        case "unavailable":
          runState = { kind: "pre-spawn-failed", reason: "unavailable" };
          return;
        case "secret": {
          const secretValue = secretRead.secret.consume();
          const { stdinBytes, childEnvironment } = prepareSecretDelivery(
            prepared.rule.delivery,
            settings.host.userHome,
            secretValue,
          );
          closeKeychainPipe();
          await transaction.record(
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
              const programOutcome = readProgramOutcome(result, context.signal);
              switch (programOutcome.kind) {
                case "exited":
                  runState = {
                    kind: "exited",
                    operationId: published.operationId,
                    exitCode: programOutcome.exitCode,
                  };
                  return Promise.resolve(true);
                case "signaled":
                  runState = {
                    kind: "signaled",
                    operationId: published.operationId,
                    signal: programOutcome.signal,
                  };
                  return Promise.resolve(true);
                case "timed-out":
                  runState = { kind: "timed-out" };
                  return Promise.resolve(false);
                case "launch-unavailable":
                  runState = { kind: "launch-unavailable" };
                  return Promise.resolve(false);
                default: {
                  const unhandled: never = programOutcome;
                  throw new Error(
                    `Unhandled program outcome: ${String(unhandled)}`,
                  );
                }
              }
            },
          );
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
    return mapTransactionRefusal(outcome);
  }

  return resolveExecRunOutcome(runState, outcome.proof);
}
