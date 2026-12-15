import type { ArgumentSchema, commonCauses } from "agent-cli-kernel";
import {
  changing,
  emptyInput,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  type CredentialCommand,
  credentialStation,
  pendingCommandName,
  sshCommandName,
} from "../shared/credential-causes.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { readSshInvocation } from "./ssh-git.ts";
import { matchSshRule, runSshRule } from "./ssh-run.ts";

const completedCause = "SUCCESS_COMPLETED" satisfies keyof typeof commonCauses;
const remoteArgNames = [
  "arg1",
  "arg2",
  "arg3",
  "arg4",
  "arg5",
  "arg6",
  "arg7",
  "arg8",
  "arg9",
  "arg10",
  "arg11",
  "arg12",
  "arg13",
  "arg14",
  "arg15",
  "arg16",
] as const;

const remoteArguments: readonly ArgumentSchema[] = remoteArgNames.map(
  (name) => ({
    name,
    summary: "Remote SSH argument passed after --.",
    required: false,
    value: {
      kind: "string",
      minLength: 0,
      maxLength: 4096,
      choices: null,
      pattern: null,
    },
  }),
);

type StateAddonInstance = ReturnType<typeof stateAddon>;

const pendingHandoff = (reason: string) =>
  ({
    handoff: {
      owner: "operator" as const,
      reason,
      inspect: [
        {
          kind: "command" as const,
          command: pendingCommandName,
          args: [] as const,
        },
      ] as const,
    },
  }) as const;

function extractRemoteArgs(input: Readonly<Record<string, unknown>>): string[] {
  const args: string[] = [];
  for (const name of remoteArgNames) {
    const value = input[name];
    if (typeof value === "string") {
      args.push(value);
    }
  }
  return args;
}

export function buildSshCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  state: StateAddonInstance,
): CredentialCommand<
  typeof sshCommandName,
  "external" | "repository-local",
  typeof pendingCommandName
> {
  return changing({
    identity: sshCommandName,
    route: ["ssh"],
    group: "Deliver secrets (external)",
    summary:
      "Authenticate an approved SSH command through an ephemeral signing socket.",
    stdio: "raw-passthrough",
    input: {
      ...emptyInput,
      arguments: remoteArguments,
      options: [
        {
          name: "--label",
          aliases: [],
          summary: "Secret label identifying the SSH access rule.",
          required: true,
          repeatable: false,
          value: {
            kind: "string",
            minLength: 1,
            maxLength: 256,
            choices: null,
            pattern: null,
          },
        },
        {
          name: "--git",
          aliases: [],
          summary:
            "Accept only the arguments git passes to ssh under GIT_SSH_VARIANT=ssh.",
          required: false,
          repeatable: false,
          value: null,
        },
      ],
    },
    capabilities: { programs: true, diagnostics: true },
    effectClass: "external",
    effects: ["program.exec"],
    ifNoResult: state.descriptor.ifNoResult,
    heldLockCause: "DOMAIN_CREDENTIALS_HELD",
    unresolvedCaseCause: "DOMAIN_CREDENTIALS_UNRESOLVED",
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: completedCause,
        trigger: "The SSH command ran with inherited stdio.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${sshCommandName}:completed`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
        trigger: "The --label value is not a valid secret label.",
        guidance: {
          next: {
            kind: "instruction",
            text: "pass-valid-label: pass a 1 to 64 character lowercase secret label of letters, digits, and hyphens starting with a letter or digit.",
          },
        },
        repairAction:
          "pass-valid-label: pass a 1 to 64 character lowercase secret label of letters, digits, and hyphens starting with a letter or digit, then rerun.",
        independentObservable: `${sshCommandName}:invalid-label`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
        trigger:
          "Approval for this SSH execution was denied, lost, or unavailable.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: obtain a valid approval grant or restore the approval add-on before rerunning.",
          },
        },
        repairAction:
          "obtain-approval: obtain a valid approval grant or verify the approval add-on state, then rerun.",
        independentObservable: `${sshCommandName}:approval-denied`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger: "No SSH access rule approves this label or caller folder.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to approve this SSH access rule in the credential policy.",
          },
        },
        repairAction:
          "obtain-approval: ask the host owner to add an SSH access rule for this label and run outside its working folder.",
        independentObservable: `${sshCommandName}:unapproved`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        trigger: "The credential policy failed validation.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: fix the host credential policy file and permissions.",
          },
        },
        repairAction:
          "repair-custody: fix the host credential policy file and rerun.",
        independentObservable: `${sshCommandName}:policy-invalid`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        trigger:
          "The SSH key secret item is absent in the configured credential adapter.",
        guidance: {
          next: {
            kind: "instruction",
            text: "provision-secret: create the referenced SSH key secret in its secret scope.",
          },
        },
        repairAction:
          "provision-secret: create the missing SSH key secret in its secret scope and rerun.",
        independentObservable: `${sshCommandName}:missing`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger:
          "The credential adapter, SSH key, signing socket, or state journal is unavailable.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: verify the SSH key format, credential adapter, and state folder.",
          },
        },
        repairAction:
          "repair-custody: verify the SSH key format, credential adapter, and state folder, then rerun.",
        independentObservable: `${sshCommandName}:unavailable`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
        trigger:
          "The SSH command outlived its timeoutMs or did not stop cleanly.",
        guidance: pendingHandoff(
          "The SSH command timed out or did not confirm termination.",
        ),
        repairAction:
          "repair-custody: run credentials pending to inspect the timed-out SSH run and confirm its remote outcome before retrying.",
        independentObservable: `${sshCommandName}:timed-out`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_HELD",
        trigger:
          "Another live run holds the coordination lock for this SSH run.",
        guidance: pendingHandoff(
          "Another run currently holds the lock for this SSH run.",
        ),
        repairAction:
          "wait-for-lock: wait for the active SSH run to finish or run credentials pending to inspect it.",
        independentObservable: `${sshCommandName}:held`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: sshCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
        trigger: "A prior unresolved case blocks this SSH run.",
        guidance: pendingHandoff("An unresolved case blocks this SSH run."),
        repairAction:
          "repair-custody: run credentials pending to inspect the unresolved case.",
        independentObservable: `${sshCommandName}:unresolved`,
      }),
    ],
    run: async (input, context) => {
      const rawLabel = input["--label"];
      const prepared = await matchSshRule(
        settings,
        policySeam,
        typeof rawLabel === "string" ? rawLabel : "",
        context.programs,
      );
      if (!prepared.ok) {
        return context.result(
          { commandIdentity: sshCommandName, causeCode: prepared.causeCode },
          {
            message: prepared.message,
            data: null,
            effects: unchangedEffects,
          },
        );
      }
      const invocationRead = readSshInvocation(
        input["--git"] === true,
        extractRemoteArgs(input),
        prepared.rule,
      );
      if (!invocationRead.ok) {
        return context.result(
          {
            commandIdentity: sshCommandName,
            causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
          },
          {
            message: invocationRead.message,
            data: null,
            effects: unchangedEffects,
          },
        );
      }
      const execution = await runSshRule(
        settings,
        state,
        prepared,
        invocationRead.invocation,
        context,
      );
      switch (execution.kind) {
        case "unchanged":
          return context.result(
            {
              commandIdentity: sshCommandName,
              causeCode: execution.causeCode,
            },
            {
              message: execution.message,
              data: null,
              effects: unchangedEffects,
            },
          );
        case "completed":
          return context.result(
            { commandIdentity: sshCommandName, causeCode: completedCause },
            {
              message: "The SSH command completed.",
              data: { ok: true },
              transaction: execution.proof,
            },
          );
        case "timed-out":
          return context.result(
            {
              commandIdentity: sshCommandName,
              causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
            },
            {
              message: "The SSH command timed out or did not stop cleanly.",
              data: null,
              transaction: execution.proof,
            },
          );
        default: {
          const unhandled: never = execution;
          throw new Error(`Unhandled SSH execution: ${String(unhandled)}`);
        }
      }
    },
  });
}
