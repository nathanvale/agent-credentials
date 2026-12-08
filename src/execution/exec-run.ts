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
  | { readonly kind: "unavailable" };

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

  if (adapter.requiresOpVerifier) {
    const verified = await settings.opVerifier(settings.opPath, programs);
    if (!verified.ok)
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: "The op binary failed verification.",
      };
  }

  return { ok: true, rule, scopeSettings, adapter };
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
  } = {
    failure: { kind: "none" },
    childExitCode: null,
    operationId: "",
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
          const stdinBytes = new TextEncoder().encode(
            secretRead.secret.consume(),
          );
          const launched = await transaction.record(
            "program.exec",
            (recorded) =>
              context.programs.domain(recorded).start({
                executable: boundary.path(prepared.rule.program.value),
                args: prepared.rule.args,
                workingFolder: boundary.path(prepared.rule.workingFolder.value),
                environment: buildChildEnvironment(settings.host.userHome),
                input: stdinBytes,
                timeoutMilliseconds: prepared.rule.timeoutMs.value,
                outputLimitBytes: childOutputLimitBytes,
                shutdownMilliseconds: childShutdownMilliseconds,
              }),
            (result) => {
              const details = programDetails(result);
              return Promise.resolve(
                !context.signal.aborted &&
                  result.exitCode !== null &&
                  result.terminationConfirmed &&
                  details !== undefined &&
                  !details.timedOut,
              );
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
    if (outcome.kind === "held-lock")
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_HELD",
        message: "Another run holds the lock for this access rule.",
      };
    if (outcome.kind === "unresolved-case")
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
        message: "An unresolved case blocks this access rule.",
      };
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The state journal could not be opened.",
    };
  }

  if (outcome.proof.transactionState === "unchanged") {
    return runState.failure.kind === "missing"
      ? {
          kind: "unchanged",
          causeCode: "DOMAIN_CREDENTIALS_MISSING",
          message: "The referenced secret item is missing.",
        }
      : {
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

  return { kind: "timed-out", proof: outcome.proof };
}
