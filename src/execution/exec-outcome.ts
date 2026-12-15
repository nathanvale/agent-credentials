import type { TransactionProof } from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";

type StateAddonInstance = ReturnType<typeof stateAddon>;

type PreSpawnFailure =
  | { readonly kind: "missing"; readonly message: string }
  | { readonly kind: "unavailable"; readonly message: string }
  | { readonly kind: "launch-unavailable"; readonly message: string };

export type ExecRunState =
  | { readonly kind: "not-started" }
  | { readonly kind: "pre-spawn-failed"; readonly failure: PreSpawnFailure }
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

export type ExecRunOutcome =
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

export function mapStateRefusal(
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
  failure: PreSpawnFailure,
): Extract<ExecRunOutcome, { readonly kind: "unchanged" }> {
  switch (failure.kind) {
    case "missing":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        message: failure.message,
      };
    case "launch-unavailable":
    case "unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: failure.message,
      };
    default: {
      const unhandled: never = failure;
      throw new Error(`Unhandled pre-spawn failure: ${String(unhandled)}`);
    }
  }
}

export function mapExecRunOutcome(
  runState: ExecRunState,
  proof: TransactionProof,
): ExecRunOutcome {
  switch (runState.kind) {
    case "pre-spawn-failed":
      return mapPreSpawnFailure(runState.failure);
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
        message:
          "The approved program could not be launched. Repair: verify the approved executable and working folder are readable and executable, then rerun.",
      };
    case "not-started":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The credential adapter could not read the secret. Repair: verify the credential adapter, its token source, and the state folder, then rerun.",
      };
    default: {
      const unhandled: never = runState;
      throw new Error(`Unhandled exec run state: ${String(unhandled)}`);
    }
  }
}
