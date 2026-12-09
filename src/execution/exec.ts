import type { commonCauses } from "agent-cli-kernel";
import {
  changing,
  emptyInput,
  station,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  type CredentialCommand,
  credentialCauses,
  execCommandName,
  pendingCommandName,
} from "../shared/credential-causes.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { matchExecRule, runExecRule } from "./exec-run.ts";

const completedCause = "SUCCESS_COMPLETED" satisfies keyof typeof commonCauses;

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

export function buildExecCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  state: StateAddonInstance,
): CredentialCommand<
  typeof execCommandName,
  "external" | "repository-local",
  typeof pendingCommandName
> {
  return changing({
    identity: execCommandName,
    route: ["exec"],
    group: "Deliver secrets (external)",
    summary:
      "Run an approved program with a secret from the credential policy.",
    input: {
      ...emptyInput,
      options: [
        {
          name: "--label",
          aliases: [],
          summary: "Secret label identifying the access rule.",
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
          name: "--program",
          aliases: [],
          summary: "Absolute path to the approved program.",
          required: true,
          repeatable: false,
          value: {
            kind: "string",
            minLength: 1,
            maxLength: 4096,
            choices: null,
            pattern: null,
          },
        },
        {
          name: "--arg",
          aliases: [],
          summary: "Exact argument passed to the approved program.",
          required: false,
          repeatable: true,
          value: {
            kind: "string",
            minLength: 0,
            maxLength: 4096,
            choices: null,
            pattern: null,
          },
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
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: completedCause,
        trigger: "The approved program received the secret and exited 0.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${execCommandName}:completed`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger: "No access rule matches the label, program, and arguments.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to approve this access rule in the credential policy.",
          },
        },
        repairAction:
          "obtain-approval: ask the host owner to add an access rule for this label, program, and arguments.",
        independentObservable: `${execCommandName}:unapproved`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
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
        independentObservable: `${execCommandName}:policy-invalid`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        trigger:
          "The secret item is absent in the configured credential adapter.",
        guidance: {
          next: {
            kind: "instruction",
            text: "provision-secret: create the referenced secret in its secret scope.",
          },
        },
        repairAction:
          "provision-secret: create the missing secret in its secret scope and rerun.",
        independentObservable: `${execCommandName}:missing`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger:
          "The credential adapter, its program check, token source, or state journal is unavailable.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: verify the credential adapter, its token source, and the state folder.",
          },
        },
        repairAction:
          "repair-custody: verify the credential adapter, its token source, and the state folder, then rerun.",
        independentObservable: `${execCommandName}:unavailable`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_CHILD_FAILED",
        trigger: "The approved program exited with a non-zero exit code.",
        guidance: pendingHandoff(
          "The approved program exited with a non-zero exit code.",
        ),
        repairAction: "none",
        independentObservable: `${execCommandName}:child-failed`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
        trigger:
          "The approved program outlived its timeoutMs or did not stop cleanly.",
        guidance: pendingHandoff(
          "The approved program timed out or did not confirm termination.",
        ),
        repairAction: "none",
        independentObservable: `${execCommandName}:timed-out`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_HELD",
        trigger:
          "Another live run holds the coordination lock for this access rule.",
        guidance: pendingHandoff(
          "Another run currently holds the lock for this access rule.",
        ),
        repairAction: "none",
        independentObservable: `${execCommandName}:held`,
      }),
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: execCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
        trigger:
          "A prior unresolved case for this access rule cannot be superseded.",
        guidance: pendingHandoff("An unresolved case blocks this access rule."),
        repairAction:
          "repair-custody: run credentials pending to inspect the unresolved case.",
        independentObservable: `${execCommandName}:unresolved`,
      }),
    ],
    run: async (input, context) => {
      const prepared = await matchExecRule(
        settings,
        policySeam,
        input,
        context.programs,
      );
      if (!prepared.ok) {
        return context.result(
          { commandIdentity: execCommandName, causeCode: prepared.causeCode },
          { message: prepared.message, data: null, effects: unchangedEffects },
        );
      }

      const execution = await runExecRule(settings, state, prepared, context);
      switch (execution.kind) {
        case "unchanged":
          return context.result(
            {
              commandIdentity: execCommandName,
              causeCode: execution.causeCode,
            },
            {
              message: execution.message,
              data: null,
              effects: unchangedEffects,
            },
          );
        case "completed-ok":
          return context.result(
            { commandIdentity: execCommandName, causeCode: completedCause },
            {
              message: "The approved program exited 0.",
              data: {
                exitCode: 0,
                label: prepared.rule.label.value,
                rule: prepared.rule.digest.value,
                operationId: execution.operationId,
              },
              transaction: execution.proof,
            },
          );
        case "child-failed":
          return context.result(
            {
              commandIdentity: execCommandName,
              causeCode: "DOMAIN_CREDENTIALS_CHILD_FAILED",
            },
            {
              message: `The approved program exited with code ${String(execution.exitCode)}.`,
              data: null,
              transaction: execution.proof,
            },
          );
        case "timed-out":
          return context.result(
            {
              commandIdentity: execCommandName,
              causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
            },
            {
              message:
                "The approved program timed out or did not stop cleanly.",
              data: null,
              transaction: execution.proof,
            },
          );
        default: {
          const unhandled: never = execution;
          throw new Error(`Unhandled execution result: ${String(unhandled)}`);
        }
      }
    },
  });
}
