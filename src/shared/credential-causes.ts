import type {
  CauseTable,
  CommandDeclaration,
  DeclaredStation,
  Handoff,
  NextStep,
} from "agent-cli-kernel";
import { commonCauses } from "agent-cli-kernel";

export type CredentialCommand<
  Identity extends string,
  Effect extends "inspect" | "external" | "repository-local" = "inspect",
  HandoffTarget extends string = never,
> = Omit<CommandDeclaration<Identity>, "effectClass" | "stations"> & {
  readonly effectClass: Effect;
  readonly stations: readonly (Omit<
    DeclaredStation,
    "commandIdentity" | "guidance"
  > & {
    readonly commandIdentity: Identity;
    readonly guidance:
      | { readonly next: NextStep<HandoffTarget> }
      | { readonly handoff: Handoff<HandoffTarget> };
  })[];
};

export const credentialsCliName = "credentials" as const;
export const checkCommandName = "credentials.check" as const;
export const execCommandName = "credentials.exec" as const;
export const pendingCommandName = "credentials.pending" as const;
export const sshCommandName = "credentials.ssh" as const;
export const serviceLaunchCommandName = "credentials.service.launch" as const;
export function formatAdapterVerificationRefusal(adapterName: string): string {
  return `The ${adapterName} credential adapter failed verification. Repair: verify that the program required by ${adapterName} is installed, executable, and properly owned, then rerun.`;
}

const refusedNextRow = {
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

export const credentialCauses = {
  ...commonCauses,
  DOMAIN_CREDENTIALS_UNAPPROVED: refusedNextRow,
  DOMAIN_CREDENTIALS_POLICY_INVALID: refusedNextRow,
  DOMAIN_CREDENTIALS_MISSING: refusedNextRow,
  DOMAIN_CREDENTIALS_UNAVAILABLE: refusedNextRow,
  DOMAIN_CREDENTIALS_CHILD_FAILED: {
    outcome: "failed",
    transactionState: "completed",
    failureClass: "domain",
    exitCode: 3,
    retryable: false,
    guidance: "handoff",
  },
  DOMAIN_CREDENTIALS_TIMED_OUT: {
    outcome: "failed",
    transactionState: "unknown",
    failureClass: "domain",
    exitCode: 3,
    retryable: false,
    guidance: "handoff",
  },
  DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT: refusedNextRow,
  DOMAIN_CREDENTIALS_SERVICE_HANDOFF_FAILED: {
    outcome: "failed",
    transactionState: "unknown",
    failureClass: "domain",
    exitCode: 3,
    retryable: false,
    guidance: "handoff",
  },
  DOMAIN_CREDENTIALS_HELD: refusedHandoffRow,
  DOMAIN_CREDENTIALS_UNRESOLVED: refusedHandoffRow,
} as const satisfies CauseTable;
