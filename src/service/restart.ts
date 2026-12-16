import type { commonCauses } from "agent-cli-kernel";
import { changing, stationDefaults, unchangedEffects } from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  type CredentialCommand,
  credentialStation,
  serviceRestartCommandName,
} from "../shared/credential-causes.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { recordServiceRestart } from "./launch-ledger.ts";
import {
  readLiveServiceState,
  writeServiceReadinessSummary,
} from "./readiness-summary.ts";
import { checkMarkedFile, serviceSudoArgv } from "./service-marker.ts";
import {
  readRootServiceTarget,
  readStateRefusalCause,
  serviceLabelInput,
} from "./service-shared.ts";
import {
  readSupervisorLiveState,
  restartServiceUnit,
} from "./service-supervisor.ts";

const completedCause = "SUCCESS_COMPLETED" satisfies keyof typeof commonCauses;
type StateAddonInstance = ReturnType<typeof stateAddon>;

export function buildServiceRestartCommand(
  settings: BuildSettings,
  state: StateAddonInstance,
): CredentialCommand<
  typeof serviceRestartCommandName,
  "external" | "repository-local"
> {
  return changing({
    identity: serviceRestartCommandName,
    route: ["service", "restart"],
    group: "Run services (root only)",
    summary:
      "Clear Refused markers and crash-loop counters, reset systemd failed state, and restart a Service rule. Root only.",
    input: serviceLabelInput(),
    capabilities: { programs: true, diagnostics: true },
    effectClass: "external",
    effects: ["service.restart-state", "service.restart-unit"],
    ifNoResult: state.descriptor.ifNoResult,
    heldLockCause: "DOMAIN_CREDENTIALS_HELD",
    unresolvedCaseCause: "DOMAIN_CREDENTIALS_UNRESOLVED",
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceRestartCommandName,
        causeCode: completedCause,
        trigger: "Cleared refusal state and restarted the Service rule.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${serviceRestartCommandName}:restarted`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceRestartCommandName,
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
        independentObservable: `${serviceRestartCommandName}:invalid-label`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceRestartCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
        trigger: "The caller's effective user is not root.",
        guidance: {
          next: {
            kind: "instruction",
            text: "run-as-root: rerun with sudo /usr/local/bin/credentials service restart --label <label>.",
          },
        },
        repairAction:
          "run-as-root: run sudo /usr/local/bin/credentials service restart --label <label>.",
        independentObservable: `${serviceRestartCommandName}:not-root`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceRestartCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger: "The Service unit is not installed or could not be restarted.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: install the Service rule or inspect supervisor logs, then rerun.",
          },
        },
        repairAction:
          "repair-custody: install the Service rule with sudo /usr/local/bin/credentials service install --label <label> or inspect supervisor logs, then rerun.",
        independentObservable: `${serviceRestartCommandName}:unavailable`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceRestartCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
        trigger:
          "Refusal state was cleared but the supervisor restart command failed.",
        guidance: {
          handoff: {
            owner: "operator",
            reason: "The supervisor failed to restart the Service unit.",
            inspect: [
              {
                kind: "instruction",
                text: "Inspect launchctl or journalctl logs as root.",
              },
            ],
          },
        },
        repairAction:
          "repair-custody: inspect launchctl or journalctl logs as root and rerun service restart.",
        independentObservable: `${serviceRestartCommandName}:restart-failed`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceRestartCommandName,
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
        independentObservable: `${serviceRestartCommandName}:held`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceRestartCommandName,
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
        independentObservable: `${serviceRestartCommandName}:unresolved`,
      }),
    ],
    run: async (input, context) => {
      const resolved = readRootServiceTarget(
        settings,
        "restart",
        input["--label"],
      );
      if (!resolved.ok) {
        return context.result(
          {
            commandIdentity: serviceRestartCommandName,
            causeCode: resolved.causeCode,
          },
          { message: resolved.message, data: null, effects: unchangedEffects },
        );
      }

      const { label, target } = resolved;
      const unitCheck = checkMarkedFile(
        target.paths.unitFile,
        target.unitMarkerKind,
        label,
      );
      if (unitCheck.kind !== "managed") {
        const installSudo = serviceSudoArgv("install", label);
        return context.result(
          {
            commandIdentity: serviceRestartCommandName,
            causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          },
          {
            message: `Service ${label.value} is not installed (${unitCheck.kind} at ${target.paths.unitFile.value}). Repair: run ${installSudo.join(" ")}.`,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      let restartFailure: string | undefined;

      const ran = await state.transaction(
        context.state,
        {
          command: serviceRestartCommandName,
          scope: {
            resources: [{ resource: "service-rule", key: label.value }],
          },
          facts: { label: label.value, platform: target.platform },
          supersedeUnresolved: true,
        },
        async (transaction) => {
          const resetOk = await transaction.record(
            "service.restart-state",
            () =>
              Promise.resolve(
                recordServiceRestart({
                  state: target.paths.stateFolder,
                  label,
                  atSeconds: settings.host.epochSeconds(),
                }),
              ),
            (ok) => Promise.resolve(ok),
          );
          if (!resetOk) {
            restartFailure = `Could not clear refusal state under ${target.paths.stateFolder.value}. Repair: verify ${target.paths.stateFolder.value} is writable by root and rerun.`;
            return;
          }
          const restarted = await transaction.record(
            "service.restart-unit",
            () =>
              restartServiceUnit({
                programs: context.programs,
                platform: target.platform,
                label,
                unitName: target.paths.unitName,
                unitPath: target.paths.unitFile,
              }),
            (result) => Promise.resolve(result.ok),
          );
          if (!restarted.ok) restartFailure = restarted.message;
        },
      );

      if (ran.kind !== "ran") {
        return context.result(
          {
            commandIdentity: serviceRestartCommandName,
            causeCode: readStateRefusalCause(ran.kind),
          },
          {
            message: `Could not begin service restart (${ran.kind}). Repair: verify no other operation holds this Service rule's lock, then rerun.`,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      if (restartFailure !== undefined || ran.workFailed) {
        const failureMessage =
          restartFailure ??
          "Service restart failed before completion. Repair: inspect supervisor logs and rerun service restart.";
        return ran.proof.transactionState === "unchanged"
          ? context.result(
              {
                commandIdentity: serviceRestartCommandName,
                causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
              },
              {
                message: failureMessage,
                data: null,
                effects: unchangedEffects,
              },
            )
          : context.result(
              {
                commandIdentity: serviceRestartCommandName,
                causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
              },
              {
                message: failureMessage,
                data: null,
                transaction: ran.proof,
              },
            );
      }

      const observed = await readSupervisorLiveState({
        programs: context.programs,
        platform: target.platform,
        unitName: target.paths.unitName,
      });
      const liveState = readLiveServiceState(target.paths.stateFolder, label);
      writeServiceReadinessSummary(target.paths.readinessFile, {
        managedBy: "agent-credentials",
        version: 1,
        label: label.value,
        updatedAtSeconds: settings.host.epochSeconds(),
        refusedCause: liveState.refusedCause,
        lastStartOutcome: liveState.lastStartOutcome,
        lastStartAtSeconds: liveState.lastStartAtSeconds,
        keysReadiness: "unknown",
        installed: true,
        running: observed === "running",
      });

      const verbose = input["--verbose"] === true;
      const lines = [
        `restarted: ${label.value} (${target.platform})`,
        `unit: ${target.paths.unitName}`,
        ...(verbose
          ? [
              `clearedMarker: ${target.paths.refusedFile.value}`,
              `ledgerReset: ${target.paths.ledgerFile.value}`,
            ]
          : []),
      ];

      return context.result(
        {
          commandIdentity: serviceRestartCommandName,
          causeCode: completedCause,
        },
        {
          message: lines.join("\n"),
          data: {
            label: label.value,
            platform: target.platform,
            unitName: target.paths.unitName,
            refusedMarkerCleared: true,
          },
          transaction: ran.proof,
        },
      );
    },
  });
}
