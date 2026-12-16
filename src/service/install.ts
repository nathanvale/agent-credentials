import type { commonCauses } from "agent-cli-kernel";
import { changing, stationDefaults, unchangedEffects } from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import { checkSecretLabel } from "../shared/check-readiness.ts";
import {
  type CredentialCommand,
  credentialStation,
  serviceInstallCommandName,
} from "../shared/credential-causes.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import {
  checkServiceInstall,
  installEffects,
  runServiceInstall,
} from "./install-run.ts";
import { serviceSudoArgv } from "./service-marker.ts";
import {
  readServiceLabelInput,
  readServicePlanForLabel,
  serviceLabelInput,
} from "./service-shared.ts";

const completedCause = "SUCCESS_COMPLETED" satisfies keyof typeof commonCauses;
type StateAddonInstance = ReturnType<typeof stateAddon>;

export function buildServiceInstallCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  state: StateAddonInstance,
): CredentialCommand<
  typeof serviceInstallCommandName,
  "external" | "repository-local"
> {
  return changing({
    identity: serviceInstallCommandName,
    route: ["service", "install"],
    group: "Run services (root only)",
    summary:
      "Install and start a Service rule's managed user, folders, log rotation, and unit. Root only.",
    input: serviceLabelInput(),
    capabilities: { programs: true, diagnostics: true },
    effectClass: "external",
    effects: [...installEffects],
    ifNoResult: state.descriptor.ifNoResult,
    heldLockCause: "DOMAIN_CREDENTIALS_HELD",
    unresolvedCaseCause: "DOMAIN_CREDENTIALS_UNRESOLVED",
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: completedCause,
        trigger: "Installed and activated the Service rule idempotently.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${serviceInstallCommandName}:installed`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
        trigger: "The --label value is not a valid Service rule label.",
        guidance: {
          next: {
            kind: "instruction",
            text: "pass-valid-label: pass a 1 to 28 character lowercase Service rule label.",
          },
        },
        repairAction:
          "pass-valid-label: pass a 1 to 28 character lowercase label of letters, digits, and hyphens, then rerun.",
        independentObservable: `${serviceInstallCommandName}:invalid-label`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
        trigger: "The caller's effective user is not root.",
        guidance: {
          next: {
            kind: "instruction",
            text: "run-as-root: rerun with sudo /usr/local/bin/credentials service install --label <label>.",
          },
        },
        repairAction:
          "run-as-root: run sudo /usr/local/bin/credentials service install --label <label>.",
        independentObservable: `${serviceInstallCommandName}:not-root`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger: "No Service rule holds the requested label.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to add a Service rule for this label.",
          },
        },
        repairAction:
          "obtain-approval: ask the host owner to add a Service rule for this label to the credential policy.",
        independentObservable: `${serviceInstallCommandName}:unapproved`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        trigger:
          "The credential policy is invalid, or an existing account or file lacks a management marker.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: fix the policy or remove the unmanaged account or file.",
          },
        },
        repairAction:
          "repair-custody: fix the policy or remove the unmanaged account or file named in the message, then rerun.",
        independentObservable: `${serviceInstallCommandName}:policy-invalid`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        trigger: "One or more keys required by the Service rule are missing.",
        guidance: {
          next: {
            kind: "instruction",
            text: "provision-secret: provision every missing key in its secret scope before installing.",
          },
        },
        repairAction:
          "provision-secret: provision every missing key so credentials check --label <label> reports all keys ready, then rerun.",
        independentObservable: `${serviceInstallCommandName}:missing`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger: "A secret scope is unavailable or an OS install step failed.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: verify secret readiness and supervisor health, then rerun.",
          },
        },
        repairAction:
          "repair-custody: verify secret readiness, root permissions, and supervisor health, then rerun.",
        independentObservable: `${serviceInstallCommandName}:unavailable`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
        trigger:
          "Install recorded one or more steps before a later step failed.",
        guidance: {
          handoff: {
            owner: "operator",
            reason: "Service install failed after partial progress.",
            inspect: [
              {
                kind: "instruction",
                text: "Fix the reported cause and rerun service install; supersedeUnresolved completes the install.",
              },
            ],
          },
        },
        repairAction:
          "repair-custody: fix the reported cause and rerun sudo /usr/local/bin/credentials service install --label <label>.",
        independentObservable: `${serviceInstallCommandName}:partial-failure`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_HELD",
        trigger: "Another live operation holds the lock for this Service rule.",
        guidance: {
          handoff: {
            owner: "operator",
            reason: "Another operation holds the lock for this Service rule.",
            inspect: [
              {
                kind: "instruction",
                text: "Wait for the active operation to complete, then rerun.",
              },
            ],
          },
        },
        repairAction:
          "repair-custody: wait for the active service operation to finish, then rerun.",
        independentObservable: `${serviceInstallCommandName}:held`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceInstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
        trigger:
          "A prior unresolved case for this Service rule could not be superseded.",
        guidance: {
          handoff: {
            owner: "operator",
            reason: "An unresolved case blocks this Service rule.",
            inspect: [
              {
                kind: "instruction",
                text: "Inspect the Service state folder's journal as root.",
              },
            ],
          },
        },
        repairAction:
          "repair-custody: inspect the Service state folder journal as root, then rerun.",
        independentObservable: `${serviceInstallCommandName}:unresolved`,
      }),
    ],
    run: async (input, context) => {
      const parsedLabel = readServiceLabelInput(input["--label"]);
      if (!parsedLabel.ok) {
        return context.result(
          {
            commandIdentity: serviceInstallCommandName,
            causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
          },
          {
            message: parsedLabel.message,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      if (settings.host.uid !== 0) {
        const sudoArgv = serviceSudoArgv("install", parsedLabel.label);
        return context.result(
          {
            commandIdentity: serviceInstallCommandName,
            causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
          },
          {
            message: `credentials service install runs only as root. Repair: run ${sudoArgv.join(" ")}.`,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const resolved = readServicePlanForLabel(
        settings,
        policySeam,
        parsedLabel.label,
      );
      if (!resolved.ok) {
        return context.result(
          {
            commandIdentity: serviceInstallCommandName,
            causeCode: resolved.causeCode,
          },
          { message: resolved.message, data: null, effects: unchangedEffects },
        );
      }

      const keysCheck = await checkSecretLabel({
        label: parsedLabel.label,
        policy: resolved.policy,
        settings,
        programs: context.programs,
      });
      if (!keysCheck.ok) {
        return context.result(
          {
            commandIdentity: serviceInstallCommandName,
            causeCode: keysCheck.causeCode,
          },
          { message: keysCheck.message, data: null, effects: unchangedEffects },
        );
      }
      if (keysCheck.data.readiness !== "ready") {
        const causeCode =
          keysCheck.data.readiness === "missing"
            ? "DOMAIN_CREDENTIALS_MISSING"
            : "DOMAIN_CREDENTIALS_UNAVAILABLE";
        return context.result(
          { commandIdentity: serviceInstallCommandName, causeCode },
          {
            message: `Refusing to install ${parsedLabel.label.value}: ${keysCheck.data.summary}. Repair: provision or fix all keys until credentials check --label ${parsedLabel.label.value} reports all keys ready, then rerun.`,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const precheck = await checkServiceInstall({
        plan: resolved.plan,
        programs: context.programs,
      });
      if (!precheck.ok) {
        return context.result(
          {
            commandIdentity: serviceInstallCommandName,
            causeCode: precheck.causeCode,
          },
          { message: precheck.message, data: null, effects: unchangedEffects },
        );
      }

      const outcome = await runServiceInstall({
        state,
        settings,
        rule: resolved.rule,
        plan: resolved.plan,
        context,
      });

      switch (outcome.kind) {
        case "unchanged":
          return context.result(
            {
              commandIdentity: serviceInstallCommandName,
              causeCode: outcome.causeCode,
            },
            { message: outcome.message, data: null, effects: unchangedEffects },
          );
        case "partial-failure":
          return context.result(
            {
              commandIdentity: serviceInstallCommandName,
              causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
            },
            {
              message: outcome.message,
              data: null,
              transaction: outcome.proof,
            },
          );
        case "installed": {
          const verbose = input["--verbose"] === true;
          const lines = [
            `installed: ${parsedLabel.label.value} (${resolved.plan.platform})`,
            `user: ${resolved.plan.serviceUser.value}`,
            `unit: ${resolved.plan.paths.unitFile.value}`,
            `log: ${resolved.plan.paths.logFile.value}`,
            ...(verbose
              ? [
                  `rotation: ${resolved.plan.paths.logRotationFile.value}`,
                  `statusSummary: ${resolved.plan.paths.readinessFile.value}`,
                  `workingFolder: ${resolved.plan.workingFolder.value}`,
                ]
              : []),
          ];
          return context.result(
            {
              commandIdentity: serviceInstallCommandName,
              causeCode: completedCause,
            },
            {
              message: lines.join("\n"),
              data: {
                label: parsedLabel.label.value,
                platform: resolved.plan.platform,
                serviceUser: resolved.plan.serviceUser.value,
                uid: outcome.uid,
                gid: outcome.gid,
                unitFile: resolved.plan.paths.unitFile.value,
                logRotationFile: resolved.plan.paths.logRotationFile.value,
                logFile: resolved.plan.paths.logFile.value,
                statusFile: resolved.plan.paths.readinessFile.value,
              },
              transaction: outcome.proof,
            },
          );
        }
        default: {
          const unhandled: never = outcome;
          return unhandled;
        }
      }
    },
  });
}
