import { chmodSync, closeSync, constants, lstatSync, openSync } from "node:fs";
import { join } from "node:path";
import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import { serviceInstallCommandName } from "../shared/credential-causes.ts";
import type { ServiceRule } from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import {
  readLiveServiceState,
  writeServiceReadinessSummary,
} from "./readiness-summary.ts";
import { checkMarkedFile } from "./service-marker.ts";
import { logRotationPolicy, type ServicePlan } from "./service-plan.ts";
import {
  applyRootOwner,
  writeFolderMode,
  writeMarkedFile,
} from "./service-shared.ts";
import { startServiceUnit } from "./service-supervisor.ts";
import {
  readServiceUserMarker,
  writeMarkedServiceUser,
} from "./service-user.ts";

type StateAddonInstance = ReturnType<typeof stateAddon>;

export const installEffects = [
  "service.account",
  "service.directories",
  "service.files",
  "service.start",
] as const;

type InstallEffect = (typeof installEffects)[number];

type InstallPreconditionResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID";
      readonly message: string;
    };

type InstallRunOutcome =
  | {
      readonly kind: "installed";
      readonly uid: number;
      readonly gid: number;
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "unchanged";
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_HELD"
        | "DOMAIN_CREDENTIALS_UNRESOLVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    }
  | {
      readonly kind: "partial-failure";
      readonly message: string;
      readonly proof: TransactionProof;
    };

export async function checkServiceInstall(input: {
  readonly plan: ServicePlan;
  readonly programs: ProgramsCapability;
}): Promise<InstallPreconditionResult> {
  const { plan, programs } = input;
  const userState = await readServiceUserMarker(
    programs,
    plan.platform,
    plan.serviceUser,
    plan.label,
  );
  if (userState.kind === "unmarked") {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: `Account ${plan.serviceUser.value} already exists without an agent-credentials management marker, so install refuses to adopt it. Repair: choose a different Service rule label or remove the unmanaged account manually, then rerun.`,
    };
  }
  const unitKind = plan.platform === "darwin" ? "plist" : "line";
  const fileChecks = [
    { path: plan.paths.unitFile, kind: unitKind, name: "service unit" },
    {
      path: plan.paths.logRotationFile,
      kind: "line" as const,
      name: "log rotation config",
    },
    {
      path: plan.paths.readinessFile,
      kind: "json" as const,
      name: "status summary",
    },
  ] as const;
  for (const item of fileChecks) {
    const checked = checkMarkedFile(item.path, item.kind, plan.label);
    if (checked.kind === "unmarked" || checked.kind === "unsafe") {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        message: `Existing ${item.name} at ${item.path.value} lacks an agent-credentials management marker (${checked.kind}), so install refuses to adopt it. Repair: inspect and remove the unmanaged file manually, then rerun.`,
      };
    }
  }
  return { ok: true };
}

function ensureLogFile(path: string, gid: number): void {
  const fd = openSync(
    path,
    constants.O_WRONLY |
      constants.O_APPEND |
      constants.O_CREAT |
      constants.O_NOFOLLOW,
    logRotationPolicy.logFileMode,
  );
  closeSync(fd);
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Log path ${path} is not a regular file.`);
  }
  applyRootOwner(path, 0, gid);
  chmodSync(path, logRotationPolicy.logFileMode);
}

function applyFoldersAndFiles(
  plan: ServicePlan,
  uid: number,
  gid: number,
): void {
  for (const step of plan.steps) {
    if (step.kind === "folder") {
      const ownerUid = step.owner === "service-user" ? uid : 0;
      const ownerGid = step.owner === "service-user" ? gid : 0;
      writeFolderMode(step.path.value, step.mode, ownerUid, ownerGid);
      if (step.role === "state") {
        writeFolderMode(join(step.path.value, "ledger"), 0o700, 0, 0);
        writeFolderMode(join(step.path.value, "refused"), 0o700, 0, 0);
      }
    }
  }
  ensureLogFile(plan.paths.logFile.value, gid);
}

function writeManagedPlanFiles(plan: ServicePlan): void {
  for (const step of plan.steps) {
    if (step.kind === "log-rotation" || step.kind === "service-unit") {
      writeMarkedFile({
        path: step.path.value,
        content: step.content,
        mode: step.mode,
        uid: 0,
        gid: 0,
      });
    }
  }
}

export async function runServiceInstall(input: {
  readonly state: StateAddonInstance;
  readonly settings: BuildSettings;
  readonly rule: ServiceRule;
  readonly plan: ServicePlan;
  readonly context: {
    readonly state: StateCapability<InstallEffect>;
    readonly programs: ProgramsCapability;
  };
}): Promise<InstallRunOutcome> {
  const { state, settings, rule, plan, context } = input;
  let failure:
    | {
        readonly causeCode:
          | "DOMAIN_CREDENTIALS_POLICY_INVALID"
          | "DOMAIN_CREDENTIALS_UNAVAILABLE";
        readonly message: string;
      }
    | undefined;
  let userIds: { readonly uid: number; readonly gid: number } | undefined;

  const ran = await state.transaction(
    context.state,
    {
      command: serviceInstallCommandName,
      scope: {
        resources: [{ resource: "service-rule", key: rule.label.value }],
      },
      facts: {
        label: rule.label.value,
        serviceUser: plan.serviceUser.value,
        platform: plan.platform,
      },
      supersedeUnresolved: true,
    },
    async (transaction) => {
      const userResult = await transaction.record(
        "service.account",
        () =>
          writeMarkedServiceUser(
            context.programs,
            plan.platform,
            plan.serviceUser,
            rule.label,
          ),
        (result) => Promise.resolve(result.ok),
      );
      if (!userResult.ok) {
        failure = {
          causeCode:
            userResult.reason === "unmarked"
              ? "DOMAIN_CREDENTIALS_POLICY_INVALID"
              : "DOMAIN_CREDENTIALS_UNAVAILABLE",
          message: userResult.message,
        };
        return;
      }
      userIds = { uid: userResult.uid, gid: userResult.gid };

      await transaction.record(
        "service.directories",
        () => {
          applyFoldersAndFiles(plan, userResult.uid, userResult.gid);
          return Promise.resolve(true);
        },
        () => Promise.resolve(true),
      );
      await transaction.record(
        "service.files",
        () => {
          writeManagedPlanFiles(plan);
          return Promise.resolve(true);
        },
        () => Promise.resolve(true),
      );
      const activated = await transaction.record(
        "service.start",
        () =>
          startServiceUnit({
            programs: context.programs,
            platform: plan.platform,
            unitName: plan.paths.unitName,
            unitPath: plan.paths.unitFile,
          }),
        (result) => Promise.resolve(result.ok),
      );
      if (!activated.ok) {
        failure = {
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          message: activated.message,
        };
      }
    },
  );

  if (ran.kind !== "ran") {
    const causeCode =
      ran.kind === "held-lock" || ran.kind === "busy"
        ? "DOMAIN_CREDENTIALS_HELD"
        : ran.kind === "unresolved-case"
          ? "DOMAIN_CREDENTIALS_UNRESOLVED"
          : "DOMAIN_CREDENTIALS_UNAVAILABLE";
    return {
      kind: "unchanged",
      causeCode,
      message: `Could not begin service install (${ran.kind}). Repair: verify no other operation holds this Service rule's lock, then rerun.`,
    };
  }

  if (failure !== undefined || ran.workFailed) {
    const failedMessage =
      failure?.message ??
      "Service install failed while applying managed directories or files. Repair: verify root ownership and folder permissions, then rerun service install.";
    const failedCause = failure?.causeCode ?? "DOMAIN_CREDENTIALS_UNAVAILABLE";
    if (ran.proof.transactionState === "unchanged") {
      return {
        kind: "unchanged",
        causeCode: failedCause,
        message: failedMessage,
      };
    }
    return {
      kind: "partial-failure",
      message: failedMessage,
      proof: ran.proof,
    };
  }

  const liveState = readLiveServiceState(plan.paths.stateFolder, rule.label);
  writeServiceReadinessSummary(plan.paths.readinessFile, {
    managedBy: "agent-credentials",
    version: 1,
    label: rule.label.value,
    updatedAtSeconds: settings.host.epochSeconds(),
    refusedCause: liveState.refusedCause,
    lastStartOutcome: liveState.lastStartOutcome,
    lastStartAtSeconds: liveState.lastStartAtSeconds,
    keysReadiness: "ready",
    installed: true,
    running: true,
  });

  return {
    kind: "installed",
    uid: userIds?.uid ?? 0,
    gid: userIds?.gid ?? 0,
    proof: ran.proof,
  };
}
