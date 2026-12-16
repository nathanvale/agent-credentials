import type {
  CauseTable,
  CommandDeclaration,
  DeclaredStation,
  Handoff,
  NextStep,
  StationInput,
} from "agent-cli-kernel";
import { commonCauses, station } from "agent-cli-kernel";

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
export const servicePlanCommandName = "credentials.service.plan" as const;
export const serviceInstallCommandName = "credentials.service.install" as const;
export const serviceReadinessCommandName =
  "credentials.service.status" as const;
export const serviceRestartCommandName = "credentials.service.restart" as const;
export const serviceUninstallCommandName =
  "credentials.service.uninstall" as const;
export function formatAdapterVerificationRefusal(adapterName: string): string {
  return `The ${adapterName} credential adapter failed verification. Repair: verify that the program required by ${adapterName} is installed, executable, and properly owned, then rerun.`;
}

const usageRefusedNextRow = {
  outcome: "refused",
  transactionState: "unchanged",
  failureClass: "usage",
  exitCode: 2,
  retryable: false,
  guidance: "next",
} as const;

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
  USAGE_CREDENTIALS_INVALID_LABEL: usageRefusedNextRow,
  DOMAIN_CREDENTIALS_APPROVAL_DENIED: refusedNextRow,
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
  DOMAIN_CREDENTIALS_SERVICE_BROKER_REFUSED: refusedNextRow,
  DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED: {
    outcome: "failed",
    transactionState: "completed",
    failureClass: "domain",
    exitCode: 3,
    retryable: false,
    guidance: "handoff",
  },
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

type Trimmed<Text extends string> = Text extends ` ${infer Rest}`
  ? Trimmed<Rest>
  : Text extends `${infer Rest} `
    ? Trimmed<Rest>
    : Text extends `\t${infer Rest}`
      ? Trimmed<Rest>
      : Text extends `${infer Rest}\t`
        ? Trimmed<Rest>
        : Text extends `\n${infer Rest}`
          ? Trimmed<Rest>
          : Text extends `${infer Rest}\n`
            ? Trimmed<Rest>
            : Text;

type CredentialStationSpec<S extends StationInput<typeof credentialCauses>> =
  S &
    (S["repairAction"] extends string
      ? Lowercase<Trimmed<S["repairAction"]>> extends "none" | ""
        ? { readonly repairAction: never }
        : unknown
      : unknown);

export function credentialStation<
  const S extends StationInput<typeof credentialCauses>,
>(
  spec: CredentialStationSpec<S>,
): Omit<DeclaredStation, "row" | "guidance"> & {
  readonly causeCode: S["causeCode"];
  readonly commandIdentity: S["commandIdentity"];
  readonly row: (typeof credentialCauses)[S["causeCode"]];
  readonly guidance: S["guidance"];
} {
  if (
    typeof spec.repairAction === "string" &&
    (spec.repairAction.trim().length === 0 ||
      spec.repairAction.trim().toLowerCase() === "none")
  ) {
    throw new Error(
      'Station repairAction must be concrete operator guidance, not "none".',
    );
  }
  return station(credentialCauses, spec);
}
