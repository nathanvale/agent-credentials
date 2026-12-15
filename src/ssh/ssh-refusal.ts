import type { stateAddon } from "agent-cli-kernel/addons/state";

type StateAddonInstance = ReturnType<typeof stateAddon>;

export type SshLaunchRefusal =
  | { readonly kind: "none" }
  | { readonly kind: "launch-unavailable" }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable" }
  | { readonly kind: "key-invalid" }
  | { readonly kind: "socket-unavailable" };

export type SshRunRefusal = {
  readonly kind: "unchanged";
  readonly causeCode:
    | "DOMAIN_CREDENTIALS_HELD"
    | "DOMAIN_CREDENTIALS_UNRESOLVED"
    | "DOMAIN_CREDENTIALS_MISSING"
    | "DOMAIN_CREDENTIALS_UNAVAILABLE"
    | "DOMAIN_CREDENTIALS_APPROVAL_DENIED";
  readonly message: string;
};

export function mapStateRefusal(
  outcome: Exclude<
    Awaited<ReturnType<StateAddonInstance["transaction"]>>,
    { readonly kind: "ran" }
  >,
): SshRunRefusal {
  switch (outcome.kind) {
    case "held-lock":
    case "busy":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_HELD",
        message:
          "Another run holds the lock for this SSH run. Repair: wait for the active run to finish or run credentials pending to inspect it.",
      };
    case "unresolved-case":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
        message:
          "An unresolved case blocks this SSH run. Repair: run credentials pending to inspect the unresolved case before retrying.",
      };
    case "denied":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
        message:
          "Approval for this SSH execution was denied. Repair: obtain a valid approval grant and rerun.",
      };
    case "approval-lost":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
        message:
          "Approval for this SSH execution was lost before recording. Repair: obtain a fresh approval grant and rerun.",
      };
    case "approval-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
        message:
          "The approval add-on is unavailable for this SSH execution. Repair: verify the approval add-on state and rerun.",
      };
    case "unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The state journal could not be opened. Repair: verify the state folder permissions and integrity, then rerun.",
      };
    default: {
      const unhandled: never = outcome;
      throw new Error(
        `Unhandled SSH transaction refusal: ${String(unhandled)}`,
      );
    }
  }
}

export function mapLaunchRefusal(failure: SshLaunchRefusal): SshRunRefusal {
  switch (failure.kind) {
    case "launch-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The SSH program or working folder is not launchable. Repair: verify that sshPath is executable and cwd is an accessible directory, then rerun.",
      };
    case "missing":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        message:
          "The referenced SSH key secret is missing. Repair: verify that the SSH key secret exists in the configured vault, then rerun.",
      };
    case "unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The credential adapter could not read the SSH key secret. Repair: verify the credential adapter status and vault access, then rerun.",
      };
    case "key-invalid":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The SSH private key could not be parsed as Ed25519. Repair: replace the secret with a valid unencrypted Ed25519 private key, then rerun.",
      };
    case "socket-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The signing socket could not be started. Repair: verify temporary folder permissions and available sockets, then rerun.",
      };
    case "none":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The SSH program could not be launched. Repair: verify that sshPath is executable and cwd is an accessible directory, then rerun.",
      };
    default: {
      const unhandled: never = failure;
      throw new Error(`Unhandled SSH pre-exec failure: ${String(unhandled)}`);
    }
  }
}
