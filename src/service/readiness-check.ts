import type { ProgramsCapability } from "agent-cli-kernel";
import { checkSecretLabel } from "../shared/check-readiness.ts";
import type {
  CredentialPolicy,
  ServiceRule,
} from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { serviceSudoArgv } from "./service-marker.ts";
import { planService } from "./service-plan.ts";
import {
  readLiveServiceState,
  readServiceReadinessSummary,
  type ServiceReadinessSummary,
  writeServiceReadinessSummary,
} from "./readiness-summary.ts";
import { readSupervisorLiveState } from "./service-supervisor.ts";
import { readServiceUserMarker } from "./service-user.ts";
import {
  buildAgentRuntimeStages,
  buildRootRuntimeStages,
  checkFilesStage,
  checkKeysStage,
  checkUnitStage,
  checkUserStage,
  type ServiceStageReport,
} from "./readiness-stages.ts";

export type ServiceReadinessReport = {
  readonly label: string;
  readonly platform: string;
  readonly serviceUser: string;
  readonly overall: "ready" | "needs-root" | "degraded" | "refused";
  readonly needsRoot: boolean;
  readonly sudoArgv: readonly string[];
  readonly refusedCause: string | null;
  readonly summaryAvailable: boolean;
  readonly stages: readonly ServiceStageReport[];
};

function deriveOverall(
  stages: readonly ServiceStageReport[],
  refusedCause: string | null,
  needsRoot: boolean,
): ServiceReadinessReport["overall"] {
  if (refusedCause !== null) return "refused";
  if (
    stages.some(
      (stage) =>
        stage.readiness === "failed" ||
        stage.readiness === "missing" ||
        stage.readiness === "stopped",
    )
  ) {
    return "degraded";
  }
  if (needsRoot || stages.some((stage) => stage.readiness === "needs-root")) {
    return "needs-root";
  }
  return "ready";
}

export async function readServiceReadiness(input: {
  readonly rule: ServiceRule;
  readonly policy: CredentialPolicy;
  readonly settings: BuildSettings;
  readonly programs: ProgramsCapability;
}): Promise<ServiceReadinessReport> {
  const { rule, policy, settings, programs } = input;
  const isRoot = settings.host.uid === 0;
  const sudoArgv = serviceSudoArgv("status", rule.label);
  const planned = planService({
    rule,
    host: settings.host,
    ...(settings.serviceFolders === undefined
      ? {}
      : { folders: settings.serviceFolders }),
  });
  if (!planned.ok) {
    return {
      label: rule.label.value,
      platform: settings.host.platform,
      serviceUser: rule.serviceUser.value,
      overall: "degraded",
      needsRoot: !isRoot,
      sudoArgv,
      refusedCause: null,
      summaryAvailable: false,
      stages: [
        {
          stage: "policy",
          readiness: "failed",
          detail: planned.message,
          repair: "Repair: run service status on macOS or Linux.",
        },
      ],
    };
  }
  const { plan } = planned;

  const keysCheck = await checkSecretLabel({
    label: rule.label,
    policy,
    settings,
    programs,
  });
  const keysStage = checkKeysStage(rule.label, sudoArgv, keysCheck);
  const userRead = await readServiceUserMarker(
    programs,
    plan.platform,
    plan.serviceUser,
    rule.label,
  );
  const userStage = checkUserStage(plan, userRead);
  const filesStage = checkFilesStage({
    plan,
    rule,
    policy,
    settings,
    userRead,
  });
  const installedStage = checkUnitStage(plan);

  let refusedCause: string | null;
  let runningStage: ServiceStageReport;
  let lastStartStage: ServiceStageReport;
  let summaryAvailable: boolean;

  if (isRoot) {
    const liveState = readLiveServiceState(plan.paths.stateFolder, rule.label);
    const supervisorState = await readSupervisorLiveState({
      programs,
      platform: plan.platform,
      unitName: plan.paths.unitName,
    });
    refusedCause = liveState.refusedCause;
    const rootStages = buildRootRuntimeStages({
      label: rule.label,
      unitName: plan.paths.unitName,
      refusedCause,
      lastStartOutcome: liveState.lastStartOutcome,
      supervisorState,
    });
    runningStage = rootStages.running;
    lastStartStage = rootStages.lastStart;
    const keysSummaryValue: ServiceReadinessSummary["keysReadiness"] =
      keysCheck.ok && keysCheck.data.readiness !== "needs-root"
        ? keysCheck.data.readiness
        : "unknown";
    summaryAvailable = writeServiceReadinessSummary(plan.paths.readinessFile, {
      managedBy: "agent-credentials",
      version: 1,
      label: rule.label.value,
      updatedAtSeconds: settings.host.epochSeconds(),
      refusedCause,
      lastStartOutcome: liveState.lastStartOutcome,
      lastStartAtSeconds: liveState.lastStartAtSeconds,
      keysReadiness: keysSummaryValue,
      installed: installedStage.readiness === "ready",
      running: runningStage.readiness === "ready",
    });
  } else {
    const summary = readServiceReadinessSummary(
      plan.paths.readinessFile,
      rule.label,
    );
    summaryAvailable = summary !== undefined;
    const nonRoot = buildAgentRuntimeStages(rule.label, summary);
    refusedCause = nonRoot.refusedCause;
    runningStage = nonRoot.running;
    lastStartStage = nonRoot.lastStart;
  }

  const stages: readonly ServiceStageReport[] = [
    {
      stage: "policy",
      readiness: "ready",
      detail: `Service rule ${rule.label.value} approved.`,
      repair: null,
    },
    keysStage,
    userStage,
    filesStage,
    installedStage,
    runningStage,
    lastStartStage,
  ];

  return {
    label: rule.label.value,
    platform: plan.platform,
    serviceUser: rule.serviceUser.value,
    overall: deriveOverall(stages, refusedCause, !isRoot),
    needsRoot: !isRoot,
    sudoArgv,
    refusedCause,
    summaryAvailable,
    stages,
  };
}
