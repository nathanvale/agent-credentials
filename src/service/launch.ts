import type { commonCauses } from "agent-cli-kernel";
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
  serviceLaunchCommandName,
} from "../shared/credential-causes.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { buildRefusalFrames } from "../shared/launch-plan.ts";
import { matchServiceLaunch } from "./launch-match.ts";
import { runServiceLaunch } from "./launch-run.ts";

const completedCause = "SUCCESS_COMPLETED" satisfies keyof typeof commonCauses;

type StateAddonInstance = ReturnType<typeof stateAddon>;

const startAgainRepair =
  "then let launchd or systemd start the Service rule again.";

const stateHandoff = (reason: string) =>
  ({
    handoff: {
      owner: "operator" as const,
      reason,
      inspect: [
        {
          kind: "instruction" as const,
          text: "As root, read the Service front's standard error and this label's launch ledger and Refused marker in the Service state folder; credentials pending never lists a Service launch.",
        },
      ] as const,
    },
  }) as const;

export function buildServiceLaunchCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  state: StateAddonInstance,
): CredentialCommand<
  typeof serviceLaunchCommandName,
  "external" | "repository-local"
> {
  return changing({
    identity: serviceLaunchCommandName,
    route: ["service", "launch"],
    group: "Run services (root only)",
    summary:
      "Hand a Service rule's launch plan to the Service front that launchd or systemd started. Root only.",
    input: {
      ...emptyInput,
      options: [
        {
          name: "--label",
          aliases: [],
          summary: "Secret label identifying the Service rule.",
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
      ],
    },
    capabilities: { programs: true, diagnostics: true },
    effectClass: "external",
    effects: ["service.handoff"],
    ifNoResult: state.descriptor.ifNoResult,
    heldLockCause: "DOMAIN_CREDENTIALS_HELD",
    unresolvedCaseCause: "DOMAIN_CREDENTIALS_UNRESOLVED",
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: completedCause,
        trigger:
          "The Service front answered ready and is about to become the Service rule's program.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${serviceLaunchCommandName}:started`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
        trigger: "The caller's effective user is not root.",
        guidance: {
          next: {
            kind: "instruction",
            text: "run-as-root: ask the host owner to start this Service rule through its root-owned launchd or systemd service.",
          },
        },
        repairAction:
          "run-as-root: only root starts a Service rule. Ask the host owner to start it through its root-owned launchd or systemd service; an agent never runs this command.",
        independentObservable: `${serviceLaunchCommandName}:not-root`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger: "No Service rule in the credential policy holds the label.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to add this Service rule to the credential policy.",
          },
        },
        repairAction: `obtain-approval: ask the host owner to add a Service rule for this label to the credential policy, ${startAgainRepair}`,
        independentObservable: `${serviceLaunchCommandName}:unapproved`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        trigger:
          "The credential policy failed validation, or the Service rule's executable, first argument, Working folder, op program or token file failed its custody check.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: fix the host credential policy file, or the file or folder the message names.",
          },
        },
        repairAction: `repair-custody: fix the host credential policy file, or make the file or folder the message names root-owned and not group or world writable, ${startAgainRepair}`,
        independentObservable: `${serviceLaunchCommandName}:policy-invalid`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        trigger:
          "The secret item is absent in the configured credential adapter.",
        guidance: {
          next: {
            kind: "instruction",
            text: "provision-secret: create the referenced secret in its secret scope.",
          },
        },
        repairAction: `provision-secret: create the missing secret in its secret scope, ${startAgainRepair}`,
        independentObservable: `${serviceLaunchCommandName}:missing`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger:
          "No Service front is waiting, or the credential adapter, its token source, the launch plan, the Service state folder, the launch ledger or the state journal is unavailable.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: verify the Service front, the credential adapter, its token source, and the Service state folder.",
          },
        },
        repairAction: `repair-custody: verify that the Service front started this command and that the credential adapter, its token source, and the root-owned Service state folder are usable, ${startAgainRepair}`,
        independentObservable: `${serviceLaunchCommandName}:unavailable`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
        trigger:
          "The Service front took the launch plan and answered failed with its cause; the launch is closed and counted in the launch ledger.",
        guidance: {
          handoff: {
            owner: "operator",
            reason:
              "The Service front could not start the Service rule's program.",
            inspect: [
              {
                kind: "instruction",
                text: "Read the cause in the message and in the Service front's standard error.",
              },
            ],
          },
        },
        repairAction: `repair-custody: read the cause in the message, fix the Service user, log folder, pid folder, Working folder or executable it names, ${startAgainRepair}`,
        independentObservable: `${serviceLaunchCommandName}:launch-failed`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_HANDOFF_FAILED",
        trigger:
          "The Service front did not answer the launch plan, so the hand-off is unresolved until the next launch supersedes it.",
        guidance: stateHandoff(
          "The Service front did not answer the launch plan.",
        ),
        repairAction: `repair-custody: read the Service front's standard error, ${startAgainRepair}`,
        independentObservable: `${serviceLaunchCommandName}:handoff-failed`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_HELD",
        trigger:
          "Another live launch holds the coordination lock for this Service rule.",
        guidance: stateHandoff(
          "Another launch currently holds the lock for this Service rule.",
        ),
        repairAction:
          "repair-custody: wait for the active launch to finish; launchd or systemd starts the Service rule again.",
        independentObservable: `${serviceLaunchCommandName}:held`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceLaunchCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
        trigger:
          "A prior unresolved case for this Service rule cannot be superseded.",
        guidance: stateHandoff("An unresolved case blocks this Service rule."),
        repairAction:
          "repair-custody: as root, check the Service state folder's journal is intact and that no earlier launch of this Service rule is still running; launchd or systemd starts the Service rule again.",
        independentObservable: `${serviceLaunchCommandName}:unresolved`,
      }),
    ],
    run: async (input, context) => {
      const prepared = await matchServiceLaunch(
        settings,
        policySeam,
        input,
        context.programs,
      );
      if (!prepared.ok) {
        if (prepared.told === "front" && settings.serviceFront !== undefined) {
          await settings.serviceFront.handOff(
            buildRefusalFrames(prepared.refusal),
          );
        }
        return context.result(
          {
            commandIdentity: serviceLaunchCommandName,
            causeCode: prepared.causeCode,
          },
          { message: prepared.message, data: null, effects: unchangedEffects },
        );
      }

      const launch = await runServiceLaunch(state, prepared, context);
      context.diagnostics.record("service.handoff", {
        label: prepared.rule.label.value,
        rule: prepared.rule.digest.value,
        serviceUser: prepared.rule.serviceUser.value,
        outcome: launch.kind,
      });
      switch (launch.kind) {
        case "unchanged":
          return context.result(
            {
              commandIdentity: serviceLaunchCommandName,
              causeCode: launch.causeCode,
            },
            { message: launch.message, data: null, effects: unchangedEffects },
          );
        case "started":
          return context.result(
            {
              commandIdentity: serviceLaunchCommandName,
              causeCode: completedCause,
            },
            {
              message: "The Service front answered ready.",
              data: {
                label: prepared.rule.label.value,
                rule: prepared.rule.digest.value,
                serviceUser: prepared.rule.serviceUser.value,
                operationId: launch.operationId,
              },
              transaction: launch.proof,
            },
          );
        case "launch-failed":
          return context.result(
            {
              commandIdentity: serviceLaunchCommandName,
              causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
            },
            { message: launch.message, data: null, transaction: launch.proof },
          );
        case "handoff-failed":
          return context.result(
            {
              commandIdentity: serviceLaunchCommandName,
              causeCode: "DOMAIN_CREDENTIALS_SERVICE_HANDOFF_FAILED",
            },
            { message: launch.message, data: null, transaction: launch.proof },
          );
        default: {
          const unhandled: never = launch;
          throw new Error(`Unhandled service launch: ${String(unhandled)}`);
        }
      }
    },
  });
}
