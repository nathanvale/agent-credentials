import { existsSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import type { commonCauses, ProgramsCapability } from "agent-cli-kernel";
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
  serviceUninstallCommandName,
} from "../shared/credential-causes.ts";
import {
  type CredentialPolicySeam,
  matchRuleLabel,
} from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import type { SecretLabel } from "../shared/secret-references.ts";
import { checkMarkedFile } from "./service-marker.ts";
import type { ServiceTargetPlan } from "./service-plan.ts";
import {
  readRootServiceTarget,
  readStateRefusalCause,
} from "./service-shared.ts";
import { clearServiceUnit } from "./service-supervisor.ts";
import {
  clearMarkedServiceUser,
  readServiceUserMarker,
} from "./service-user.ts";

const completedCause = "SUCCESS_COMPLETED" satisfies keyof typeof commonCauses;
type StateAddonInstance = ReturnType<typeof stateAddon>;

async function verifyManagedUninstallTargets(input: {
  readonly target: ServiceTargetPlan;
  readonly programs: ProgramsCapability;
}): Promise<
  { readonly ok: true } | { readonly ok: false; readonly message: string }
> {
  const { target, programs } = input;
  const userState = await readServiceUserMarker(
    programs,
    target.platform,
    target.serviceUser,
    target.label,
  );
  if (userState.kind === "unmarked") {
    return {
      ok: false,
      message: `Account ${target.serviceUser.value} lacks an agent-credentials management marker, so uninstall refuses to delete it. Repair: leave the unmanaged account alone or remove it manually if intended.`,
    };
  }
  const files = [
    {
      path: target.paths.unitFile,
      kind: target.unitMarkerKind,
      name: "service unit",
    },
    {
      path: target.paths.logRotationFile,
      kind: "line" as const,
      name: "log rotation config",
    },
    {
      path: target.paths.readinessFile,
      kind: "json" as const,
      name: "status summary",
    },
  ] as const;
  for (const file of files) {
    const checked = checkMarkedFile(file.path, file.kind, target.label);
    if (checked.kind === "unmarked" || checked.kind === "unsafe") {
      return {
        ok: false,
        message: `Refusing to delete ${file.name} at ${file.path.value}: missing agent-credentials management marker (${checked.kind}). Repair: inspect the file manually and remove it only if you own it.`,
      };
    }
  }
  return { ok: true };
}

function removeLogFiles(logFolder: string, label: SecretLabel): void {
  if (!existsSync(logFolder)) return;
  const baseName = `${label.value}.log`;
  for (const entry of readdirSync(logFolder)) {
    if (entry === baseName || entry.startsWith(`${baseName}.`)) {
      rmSync(join(logFolder, entry), { force: true });
    }
  }
}

function readOptionalWorkingFolder(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  label: SecretLabel,
): string | null {
  const loaded = policySeam.read(settings.policyPath);
  if (!loaded.ok) return null;
  const found = matchRuleLabel(loaded.policy, label);
  return found.kind === "service" ? found.rule.workingFolder.value : null;
}

function formatUninstallLines(input: {
  readonly label: SecretLabel;
  readonly target: ServiceTargetPlan;
  readonly keptWorkingFolder: string | null;
  readonly removedWorkingFolder: string | null;
  readonly verbose: boolean;
}): readonly string[] {
  return [
    `uninstalled: ${input.label.value} (${input.target.platform})`,
    ...(input.keptWorkingFolder === null
      ? []
      : [`keptWorkingFolder: ${input.keptWorkingFolder}`]),
    ...(input.removedWorkingFolder === null
      ? []
      : [`removedWorkingFolder: ${input.removedWorkingFolder}`]),
    ...(input.verbose
      ? [
          `unitRemoved: ${input.target.paths.unitFile.value}`,
          `rotationRemoved: ${input.target.paths.logRotationFile.value}`,
          `userRemoved: ${input.target.serviceUser.value}`,
        ]
      : []),
  ];
}

function removeManagedFiles(
  target: ServiceTargetPlan,
  label: SecretLabel,
  removeData: boolean,
  workingFolder: string | null,
): boolean {
  rmSync(target.paths.unitFile.value, { force: true });
  rmSync(target.paths.logRotationFile.value, { force: true });
  rmSync(target.paths.readinessFile.value, { force: true });
  rmSync(target.paths.ledgerFile.value, { force: true });
  rmSync(target.paths.refusedFile.value, { force: true });
  if (target.paths.pidFile !== null) {
    rmSync(target.paths.pidFile.value, { force: true });
  }
  removeLogFiles(target.paths.logFolder.value, label);
  if (removeData && workingFolder !== null) {
    rmSync(workingFolder, { recursive: true, force: true });
    return true;
  }
  return false;
}

export function buildServiceUninstallCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  state: StateAddonInstance,
): CredentialCommand<
  typeof serviceUninstallCommandName,
  "external" | "repository-local"
> {
  return changing({
    identity: serviceUninstallCommandName,
    route: ["service", "uninstall"],
    group: "Run services (root only)",
    summary:
      "Stop and remove a Service rule's managed unit, log rotation, logs, state, and Service user. Root only.",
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
        {
          name: "--remove-data",
          aliases: [],
          summary:
            "Also delete the Service rule's Working folder on uninstall.",
          required: false,
          repeatable: false,
          value: null,
        },
        {
          name: "--verbose",
          aliases: [],
          summary: "Print full stage, file, and key breakdown.",
          required: false,
          repeatable: false,
          value: null,
        },
      ],
    },
    capabilities: { programs: true, diagnostics: true },
    effectClass: "external",
    effects: [
      "service.deactivate",
      "service.remove-files",
      "service.remove-user",
    ],
    ifNoResult: state.descriptor.ifNoResult,
    heldLockCause: "DOMAIN_CREDENTIALS_HELD",
    unresolvedCaseCause: "DOMAIN_CREDENTIALS_UNRESOLVED",
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
        causeCode: completedCause,
        trigger: "Removed all managed artifacts for the Service rule.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${serviceUninstallCommandName}:uninstalled`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
        causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
        trigger:
          "The --label value is invalid, over 28 characters, or contains path traversal.",
        guidance: {
          next: {
            kind: "instruction",
            text: "pass-valid-label: pass a 1 to 28 character lowercase Service rule label without slashes or dots.",
          },
        },
        repairAction:
          "pass-valid-label: pass a 1 to 28 character lowercase label of letters, digits, and hyphens, then rerun.",
        independentObservable: `${serviceUninstallCommandName}:invalid-label`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
        trigger: "The caller's effective user is not root.",
        guidance: {
          next: {
            kind: "instruction",
            text: "run-as-root: rerun with sudo /usr/local/bin/credentials service uninstall --label <label>.",
          },
        },
        repairAction:
          "run-as-root: run sudo /usr/local/bin/credentials service uninstall --label <label>.",
        independentObservable: `${serviceUninstallCommandName}:not-root`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        trigger:
          "An existing account or file lacks an agent-credentials management marker.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: inspect the unmarked file or account manually.",
          },
        },
        repairAction:
          "repair-custody: inspect the unmarked account or file named in the message; uninstall never deletes unmanaged resources.",
        independentObservable: `${serviceUninstallCommandName}:unmarked`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger: "The platform is unsupported or an OS removal step failed.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: verify root permissions and rerun uninstall.",
          },
        },
        repairAction:
          "repair-custody: verify root permissions and system state, then rerun uninstall.",
        independentObservable: `${serviceUninstallCommandName}:unavailable`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
        trigger:
          "Uninstall partially succeeded but could not finish removing the Service user.",
        guidance: {
          handoff: {
            owner: "operator",
            reason: "The managed Service user could not be deleted.",
            inspect: [
              {
                kind: "instruction",
                text: "Verify no processes remain for the Service user and rerun uninstall.",
              },
            ],
          },
        },
        repairAction:
          "repair-custody: stop any remaining processes owned by the Service user and rerun uninstall.",
        independentObservable: `${serviceUninstallCommandName}:remove-failed`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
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
        independentObservable: `${serviceUninstallCommandName}:held`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceUninstallCommandName,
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
        independentObservable: `${serviceUninstallCommandName}:unresolved`,
      }),
    ],
    run: async (input, context) => {
      const resolved = readRootServiceTarget(
        settings,
        "uninstall",
        input["--label"],
      );
      if (!resolved.ok) {
        return context.result(
          {
            commandIdentity: serviceUninstallCommandName,
            causeCode: resolved.causeCode,
          },
          { message: resolved.message, data: null, effects: unchangedEffects },
        );
      }

      const { label, target } = resolved;
      const verified = await verifyManagedUninstallTargets({
        target,
        programs: context.programs,
      });
      if (!verified.ok) {
        return context.result(
          {
            commandIdentity: serviceUninstallCommandName,
            causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          },
          { message: verified.message, data: null, effects: unchangedEffects },
        );
      }

      const removeData = input["--remove-data"] === true;
      const workingFolder = readOptionalWorkingFolder(
        settings,
        policySeam,
        label,
      );
      let userRemoveError: string | undefined;
      let removedData = false;

      const ran = await state.transaction(
        context.state,
        {
          command: serviceUninstallCommandName,
          scope: {
            resources: [{ resource: "service-rule", key: label.value }],
          },
          facts: {
            label: label.value,
            platform: target.platform,
            removeData: String(removeData),
          },
          supersedeUnresolved: true,
        },
        async (transaction) => {
          await transaction.record(
            "service.deactivate",
            () =>
              clearServiceUnit({
                programs: context.programs,
                platform: target.platform,
                unitName: target.paths.unitName,
              }),
            () => Promise.resolve(true),
          );
          await transaction.record(
            "service.remove-files",
            () => {
              removedData = removeManagedFiles(
                target,
                label,
                removeData,
                workingFolder,
              );
              return Promise.resolve(true);
            },
            () => Promise.resolve(true),
          );
          const removedUser = await transaction.record(
            "service.remove-user",
            () =>
              clearMarkedServiceUser(
                context.programs,
                target.platform,
                target.serviceUser,
                label,
              ),
            (result) => Promise.resolve(result.ok),
          );
          if (!removedUser.ok) userRemoveError = removedUser.message;
        },
      );

      if (ran.kind !== "ran") {
        return context.result(
          {
            commandIdentity: serviceUninstallCommandName,
            causeCode: readStateRefusalCause(ran.kind),
          },
          {
            message: `Could not begin service uninstall (${ran.kind}). Repair: verify no other operation holds this Service rule's lock, then rerun.`,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      if (userRemoveError !== undefined) {
        return context.result(
          {
            commandIdentity: serviceUninstallCommandName,
            causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
          },
          { message: userRemoveError, data: null, transaction: ran.proof },
        );
      }

      const keptWorkingFolder = !removedData ? workingFolder : null;
      const removedWorkingFolder = removedData ? workingFolder : null;
      const lines = formatUninstallLines({
        label,
        target,
        keptWorkingFolder,
        removedWorkingFolder,
        verbose: input["--verbose"] === true,
      });

      return context.result(
        {
          commandIdentity: serviceUninstallCommandName,
          causeCode: completedCause,
        },
        {
          message: lines.join("\n"),
          data: {
            label: label.value,
            platform: target.platform,
            serviceUser: target.serviceUser.value,
            removedWorkingFolder,
            keptWorkingFolder,
          },
          transaction: ran.proof,
        },
      );
    },
  });
}
