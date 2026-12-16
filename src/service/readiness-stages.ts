import { lstatSync } from "node:fs";
import type { checkSecretLabel } from "../shared/check-readiness.ts";
import type {
  CredentialPolicy,
  ServiceRule,
} from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { checkServiceCustody } from "./custody.ts";
import { checkMarkedFile, serviceSudoArgv } from "./service-marker.ts";
import { logRotationPolicy, type ServicePlan } from "./service-plan.ts";
import type { ServiceReadinessSummary } from "./readiness-summary.ts";
import type { readSupervisorLiveState } from "./service-supervisor.ts";
import type { readServiceUserMarker } from "./service-user.ts";

type StageHealth =
  | "ready"
  | "missing"
  | "failed"
  | "stopped"
  | "refused"
  | "needs-root"
  | "none";

export type ServiceStageReport = {
  readonly stage:
    | "policy"
    | "keys"
    | "user"
    | "files"
    | "installed"
    | "running"
    | "lastStart";
  readonly readiness: StageHealth;
  readonly detail: string;
  readonly repair: string | null;
};

function checkLogFilePermissions(
  logFilePath: string,
  expectedGid: number | undefined,
  host: BuildSettings["host"],
): { readonly ok: true } | { readonly ok: false; readonly detail: string } {
  let stat;
  try {
    stat = lstatSync(logFilePath);
  } catch {
    return { ok: false, detail: `Log file missing at ${logFilePath}.` };
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    return { ok: false, detail: `Log file at ${logFilePath} is not a file.` };
  }
  const ownerUid = host.ownerUidForPath(logFilePath, stat.uid);
  if (ownerUid !== 0) {
    return {
      ok: false,
      detail: `Log file at ${logFilePath} is owned by uid ${String(ownerUid)}, expected root (0).`,
    };
  }
  if ((stat.mode & 0o777) !== logRotationPolicy.logFileMode) {
    return {
      ok: false,
      detail: `Log file at ${logFilePath} has mode 0${(stat.mode & 0o777).toString(8)}, expected 0640.`,
    };
  }
  if (expectedGid !== undefined && stat.gid !== expectedGid) {
    return {
      ok: false,
      detail: `Log file at ${logFilePath} has gid ${String(stat.gid)}, expected ${String(expectedGid)}.`,
    };
  }
  return { ok: true };
}

export function checkFilesStage(input: {
  readonly plan: ServicePlan;
  readonly rule: ServiceRule;
  readonly policy: CredentialPolicy;
  readonly settings: BuildSettings;
  readonly userRead: Awaited<ReturnType<typeof readServiceUserMarker>>;
}): ServiceStageReport {
  const { plan, rule, policy, settings, userRead } = input;
  const serviceUser =
    userRead.kind === "managed"
      ? ({ kind: "found", uid: userRead.uid } as const)
      : ({ kind: "absent" } as const);
  const custody = checkServiceCustody({
    host: settings.host,
    rule,
    serviceUser,
    policy,
    adapters: settings.adapters,
  });
  if (!custody.ok) {
    return {
      stage: "files",
      readiness: "failed",
      detail: custody.message,
      repair: `Repair: fix custody and rerun ${serviceSudoArgv("install", rule.label).join(" ")}.`,
    };
  }
  const expectedGid =
    userRead.kind === "managed" && process.getuid?.() === 0
      ? userRead.gid
      : undefined;
  const logCheck = checkLogFilePermissions(
    plan.paths.logFile.value,
    expectedGid,
    settings.host,
  );
  if (!logCheck.ok) {
    return {
      stage: "files",
      readiness: "failed",
      detail: logCheck.detail,
      repair: `Repair: run ${serviceSudoArgv("install", rule.label).join(" ")} to restore mode 0640 root:${rule.serviceUser.value} on ${plan.paths.logFile.value}.`,
    };
  }
  const rotationCheck = checkMarkedFile(
    plan.paths.logRotationFile,
    "line",
    rule.label,
  );
  if (rotationCheck.kind !== "managed") {
    return {
      stage: "files",
      readiness: rotationCheck.kind === "absent" ? "missing" : "failed",
      detail: `Log rotation config at ${plan.paths.logRotationFile.value} is ${rotationCheck.kind}.`,
      repair: `Repair: run ${serviceSudoArgv("install", rule.label).join(" ")}.`,
    };
  }
  return {
    stage: "files",
    readiness: "ready",
    detail: "Custody, 0640 log file, and rotation config verified.",
    repair: null,
  };
}

export function checkUnitStage(plan: ServicePlan): ServiceStageReport {
  const unitKind = plan.platform === "darwin" ? "plist" : "line";
  const unitCheck = checkMarkedFile(plan.paths.unitFile, unitKind, plan.label);
  if (unitCheck.kind === "managed") {
    return {
      stage: "installed",
      readiness: "ready",
      detail: `Managed unit present at ${plan.paths.unitFile.value}.`,
      repair: null,
    };
  }
  return {
    stage: "installed",
    readiness: unitCheck.kind === "absent" ? "missing" : "failed",
    detail: `Service unit at ${plan.paths.unitFile.value} is ${unitCheck.kind}.`,
    repair: `Repair: run ${serviceSudoArgv("install", plan.label).join(" ")}.`,
  };
}

export function checkUserStage(
  plan: ServicePlan,
  userRead: Awaited<ReturnType<typeof readServiceUserMarker>>,
): ServiceStageReport {
  switch (userRead.kind) {
    case "managed":
      return {
        stage: "user",
        readiness: "ready",
        detail: `${plan.serviceUser.value} (uid ${String(userRead.uid)}) managed.`,
        repair: null,
      };
    case "absent":
      return {
        stage: "user",
        readiness: "missing",
        detail: `Service user ${plan.serviceUser.value} does not exist.`,
        repair: `Repair: run ${serviceSudoArgv("install", plan.label).join(" ")}.`,
      };
    case "unmarked":
      return {
        stage: "user",
        readiness: "failed",
        detail: `Account ${plan.serviceUser.value} exists without management marker.`,
        repair:
          "Repair: choose a different Service rule label or remove the unmanaged account manually.",
      };
    case "unavailable":
      return {
        stage: "user",
        readiness: "failed",
        detail: userRead.detail,
        repair: `Repair: inspect system user records for ${plan.serviceUser.value}.`,
      };
    default: {
      const unhandled: never = userRead;
      return unhandled;
    }
  }
}

export function checkKeysStage(
  label: ServiceRule["label"],
  sudoArgv: readonly string[],
  keysCheck: Awaited<ReturnType<typeof checkSecretLabel>>,
): ServiceStageReport {
  if (!keysCheck.ok) {
    return {
      stage: "keys",
      readiness: "failed",
      detail: keysCheck.message,
      repair: "Repair: fix the Service rule secret scopes in policy.json.",
    };
  }
  const { readiness, summary } = keysCheck.data;
  if (readiness === "ready") {
    return {
      stage: "keys",
      readiness: "ready",
      detail: summary,
      repair: null,
    };
  }
  if (readiness === "needs-root") {
    return {
      stage: "keys",
      readiness: "needs-root",
      detail: `needs-root: ${summary}`,
      repair: `Repair: run ${sudoArgv.join(" ")}.`,
    };
  }
  return {
    stage: "keys",
    readiness: readiness === "missing" ? "missing" : "failed",
    detail: summary,
    repair: `Repair: provision missing keys and verify with sudo /usr/local/bin/credentials check --label ${label.value}.`,
  };
}

export function buildRootRuntimeStages(input: {
  readonly label: ServiceRule["label"];
  readonly unitName: string;
  readonly refusedCause: string | null;
  readonly lastStartOutcome: ServiceReadinessSummary["lastStartOutcome"];
  readonly supervisorState: Awaited<ReturnType<typeof readSupervisorLiveState>>;
}): {
  readonly running: ServiceStageReport;
  readonly lastStart: ServiceStageReport;
} {
  const { label, unitName, refusedCause, lastStartOutcome, supervisorState } =
    input;
  const restartSudo = serviceSudoArgv("restart", label).join(" ");
  const running: ServiceStageReport =
    refusedCause !== null
      ? {
          stage: "running",
          readiness: "refused",
          detail: `Refused (${refusedCause}).`,
          repair: `Repair: fix ${refusedCause}, then run ${restartSudo}.`,
        }
      : supervisorState === "running"
        ? {
            stage: "running",
            readiness: "ready",
            detail: `Running (${unitName}).`,
            repair: null,
          }
        : {
            stage: "running",
            readiness: "stopped",
            detail: `Supervisor reports ${supervisorState}.`,
            repair: `Repair: run ${restartSudo}.`,
          };
  const lastStart: ServiceStageReport =
    lastStartOutcome === null
      ? {
          stage: "lastStart",
          readiness: "none",
          detail: "No recorded launches yet.",
          repair: null,
        }
      : {
          stage: "lastStart",
          readiness:
            lastStartOutcome === "started"
              ? "ready"
              : lastStartOutcome === "refused"
                ? "refused"
                : "failed",
          detail: `Last launch: ${lastStartOutcome}.`,
          repair:
            lastStartOutcome === "started"
              ? null
              : `Repair: inspect logs and run ${restartSudo}.`,
        };
  return { running, lastStart };
}

export function buildAgentRuntimeStages(
  label: ServiceRule["label"],
  summary: ServiceReadinessSummary | undefined,
): {
  readonly running: ServiceStageReport;
  readonly lastStart: ServiceStageReport;
  readonly refusedCause: string | null;
} {
  const statusSudo = serviceSudoArgv("status", label).join(" ");
  if (summary === undefined) {
    return {
      refusedCause: null,
      running: {
        stage: "running",
        readiness: "needs-root",
        detail: "needs-root: no status summary available.",
        repair: `Repair: run ${statusSudo}.`,
      },
      lastStart: {
        stage: "lastStart",
        readiness: "needs-root",
        detail: "needs-root: launch ledger is root-only.",
        repair: `Repair: run ${statusSudo}.`,
      },
    };
  }
  const running: ServiceStageReport =
    summary.refusedCause !== null
      ? {
          stage: "running",
          readiness: "refused",
          detail: `Refused (${summary.refusedCause}).`,
          repair: `Repair: fix ${summary.refusedCause}, then run ${serviceSudoArgv("restart", label).join(" ")}.`,
        }
      : summary.running
        ? {
            stage: "running",
            readiness: "ready",
            detail: "Running (from status summary).",
            repair: null,
          }
        : {
            stage: "running",
            readiness: "stopped",
            detail: "Not running (from status summary).",
            repair: `Repair: run ${serviceSudoArgv("restart", label).join(" ")}.`,
          };
  const lastStart: ServiceStageReport =
    summary.lastStartOutcome === null
      ? {
          stage: "lastStart",
          readiness: "none",
          detail: "No recorded launches yet.",
          repair: null,
        }
      : {
          stage: "lastStart",
          readiness:
            summary.lastStartOutcome === "started"
              ? "ready"
              : summary.lastStartOutcome === "refused"
                ? "refused"
                : "failed",
          detail: `Last launch: ${summary.lastStartOutcome}.`,
          repair:
            summary.lastStartOutcome === "started"
              ? null
              : `Repair: inspect logs and run ${serviceSudoArgv("restart", label).join(" ")}.`,
        };
  return { refusedCause: summary.refusedCause, running, lastStart };
}
