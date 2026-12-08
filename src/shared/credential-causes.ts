import type { CauseTable } from "agent-cli-kernel";
import { commonCauses } from "agent-cli-kernel";

export const credentialsCliName = "credentials" as const;
export const execCommandName = "credentials.exec" as const;
export const pendingCommandName = "credentials.pending" as const;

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
  DOMAIN_CREDENTIALS_HELD: refusedHandoffRow,
  DOMAIN_CREDENTIALS_UNRESOLVED: refusedHandoffRow,
} as const satisfies CauseTable;
