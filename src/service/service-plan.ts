import { join } from "node:path";
import {
  formatSecretDelivery,
  formatSecretPosition,
  readRuleSecretBindings,
  type ServiceRule,
} from "../shared/credential-policy.ts";
import type { HostSeam, ServiceFolders } from "../shared/host-seam.ts";
import { readServiceUser, type ServiceUser } from "../shared/launch-plan.ts";
import {
  type AbsolutePath,
  requireAbsolutePath,
  type SecretLabel,
} from "../shared/secret-references.ts";
import { formatRestartPolicy } from "./restart-policy.ts";
import {
  servicePlistFileMarker,
  serviceTextFileMarker,
  serviceUserMarker,
} from "./service-marker.ts";
import {
  launchLedgerFile,
  matchServiceFolders,
  refusedMarkerFile,
  serviceReadinessSummaryFile,
} from "./service-state.ts";
import { formatSystemdServiceUnit, systemdUnitName } from "./systemd-unit.ts";

export type ServicePlatform = "darwin" | "linux";

export const logRotationPolicy = {
  maxFileSizeBytes: 10 * 1_024 * 1_024,
  maxFileSizeKilobytes: 10 * 1_024,
  maxCompressedArchives: 5,
  logFileMode: 0o640,
} as const;

type ServicePlanPaths = {
  readonly unitName: string;
  readonly unitFile: AbsolutePath;
  readonly logRotationFile: AbsolutePath;
  readonly logFile: AbsolutePath;
  readonly pidFile: AbsolutePath | null;
  readonly logFolder: AbsolutePath;
  readonly runFolder: AbsolutePath;
  readonly stateFolder: AbsolutePath;
  readonly readinessFolder: AbsolutePath;
  readonly readinessFile: AbsolutePath;
  readonly ledgerFile: AbsolutePath;
  readonly refusedFile: AbsolutePath;
  readonly frontPath: AbsolutePath;
};

type ServicePlanKeyDelivery = {
  readonly position: number;
  readonly delivery: string;
  readonly scope: string;
};

type ServicePlanStep =
  | {
      readonly kind: "service-user";
      readonly userName: ServiceUser;
      readonly marker: string;
      readonly platform: ServicePlatform;
    }
  | {
      readonly kind: "folder";
      readonly role: "log" | "run" | "state" | "status" | "working";
      readonly path: AbsolutePath;
      readonly mode: number;
      readonly owner: "root" | "service-user";
    }
  | {
      readonly kind: "log-file";
      readonly path: AbsolutePath;
      readonly mode: number;
      readonly owner: "root";
      readonly group: ServiceUser;
    }
  | {
      readonly kind: "log-rotation";
      readonly format: "newsyslog" | "logrotate";
      readonly path: AbsolutePath;
      readonly mode: number;
      readonly marker: string;
      readonly content: string;
    }
  | {
      readonly kind: "service-unit";
      readonly format: "launchd" | "systemd";
      readonly unitName: string;
      readonly path: AbsolutePath;
      readonly mode: number;
      readonly marker: string;
      readonly content: string;
    }
  | {
      readonly kind: "activate";
      readonly supervisor: "launchd" | "systemd";
      readonly unitName: string;
      readonly unitPath: AbsolutePath;
    };

export type ServicePlan = {
  readonly platform: ServicePlatform;
  readonly label: SecretLabel;
  readonly name: string;
  readonly serviceUser: ServiceUser;
  readonly workingFolder: AbsolutePath;
  readonly executable: AbsolutePath;
  readonly paths: ServicePlanPaths;
  readonly keyDeliveries: readonly [
    ServicePlanKeyDelivery,
    ...ServicePlanKeyDelivery[],
  ];
  readonly steps: readonly ServicePlanStep[];
};

type ServicePlanResult =
  | { readonly ok: true; readonly plan: ServicePlan }
  | {
      readonly ok: false;
      readonly reason: "unsupported-platform";
      readonly message: string;
    };

export type ServiceTargetPlan = {
  readonly platform: ServicePlatform;
  readonly label: SecretLabel;
  readonly serviceUser: ServiceUser;
  readonly userMarker: string;
  readonly unitMarkerKind: "plist" | "line";
  readonly paths: ServicePlanPaths;
};

type ServiceTargetPlanResult =
  | { readonly ok: true; readonly target: ServiceTargetPlan }
  | {
      readonly ok: false;
      readonly reason: "unsupported-platform" | "invalid-service-label";
      readonly message: string;
    };

function launchdServiceLabel(label: SecretLabel): string {
  return `com.nathanvale.agent-credentials.service.${label.value}`;
}

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

export function formatLaunchdServicePlist(input: {
  readonly label: SecretLabel;
  readonly frontPath: AbsolutePath;
}): string {
  const unitName = launchdServiceLabel(input.label);
  const programArgs = [
    input.frontPath.value,
    "service",
    "launch",
    "--label",
    input.label.value,
  ]
    .map((arg) => `<string>${escapeXml(arg)}</string>`)
    .join("");
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    servicePlistFileMarker(input.label),
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    `<key>Label</key><string>${escapeXml(unitName)}</string>`,
    `<key>ProgramArguments</key><array>${programArgs}</array>`,
    "<key>RunAtLoad</key><true/>",
    formatRestartPolicy(),
    "<key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>",
    "<key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>",
    "</dict></plist>",
    "",
  ].join("\n");
}

export function formatNewsyslogFile(input: {
  readonly label: SecretLabel;
  readonly serviceUser: ServiceUser;
  readonly logFile: AbsolutePath;
  readonly pidFile: AbsolutePath;
}): string {
  return [
    serviceTextFileMarker(input.label),
    `${input.logFile.value} root:${input.serviceUser.value} 640 ${String(logRotationPolicy.maxCompressedArchives)} ${String(logRotationPolicy.maxFileSizeKilobytes)} * Z ${input.pidFile.value} 15`,
    "",
  ].join("\n");
}

function formatLogrotateConfig(input: {
  readonly label: SecretLabel;
  readonly serviceUser: ServiceUser;
  readonly logFile: AbsolutePath;
  readonly unitName: string;
}): string {
  return [
    serviceTextFileMarker(input.label),
    `${input.logFile.value} {`,
    "  size 10M",
    `  rotate ${String(logRotationPolicy.maxCompressedArchives)}`,
    "  compress",
    "  missingok",
    "  notifempty",
    `  create 0640 root ${input.serviceUser.value}`,
    "  postrotate",
    `    /bin/systemctl kill --signal=SIGTERM ${input.unitName} || true`,
    "  endscript",
    "}",
    "",
  ].join("\n");
}

function readServicePlatform(
  platform: NodeJS.Platform,
): ServicePlatform | undefined {
  if (platform === "darwin" || platform === "linux") return platform;
  return undefined;
}

function buildPlanPaths(
  label: SecretLabel,
  platform: ServicePlatform,
  overrides?: ServiceFolders,
): ServicePlanPaths {
  const folders = matchServiceFolders(platform, overrides);
  const unitName =
    platform === "darwin" ? launchdServiceLabel(label) : systemdUnitName(label);
  const unitFileName = platform === "darwin" ? `${unitName}.plist` : unitName;
  const logRotationFileName =
    platform === "darwin"
      ? `agent-credentials-${label.value}.conf`
      : `agent-credentials-${label.value}`;
  return {
    unitName,
    unitFile: requireAbsolutePath(
      join(folders.units.value, unitFileName),
      "serviceUnitFile",
    ),
    logRotationFile: requireAbsolutePath(
      join(folders.logRotation.value, logRotationFileName),
      "serviceLogRotationFile",
    ),
    logFile: requireAbsolutePath(
      join(folders.log.value, `${label.value}.log`),
      "serviceLogFile",
    ),
    pidFile:
      platform === "darwin"
        ? requireAbsolutePath(
            join(folders.run.value, `${label.value}.pid`),
            "servicePidFile",
          )
        : null,
    logFolder: folders.log,
    runFolder: folders.run,
    stateFolder: folders.state,
    readinessFolder: folders.readiness,
    readinessFile: serviceReadinessSummaryFile(folders.readiness, label),
    ledgerFile: requireAbsolutePath(
      launchLedgerFile(folders.state, label),
      "serviceLedgerFile",
    ),
    refusedFile: requireAbsolutePath(
      refusedMarkerFile(folders.state, label),
      "serviceRefusedFile",
    ),
    frontPath: folders.frontPath,
  };
}

export function planServiceTargets(input: {
  readonly label: SecretLabel;
  readonly platform: NodeJS.Platform;
  readonly folders?: ServiceFolders;
}): ServiceTargetPlanResult {
  const platform = readServicePlatform(input.platform);
  if (platform === undefined) {
    return {
      ok: false,
      reason: "unsupported-platform",
      message: `Service rules are supported only on macOS and Linux, not ${input.platform}. Repair: run service commands on macOS or Linux.`,
    };
  }
  const serviceUser = readServiceUser(input.label);
  if (serviceUser === undefined) {
    return {
      ok: false,
      reason: "invalid-service-label",
      message:
        "Service rule labels may be at most 28 characters so _ac-<label> fits system user-name limits. Repair: pass a valid Service rule label of 1 to 28 characters.",
    };
  }
  return {
    ok: true,
    target: {
      platform,
      label: input.label,
      serviceUser,
      userMarker: serviceUserMarker(input.label),
      unitMarkerKind: platform === "darwin" ? "plist" : "line",
      paths: buildPlanPaths(input.label, platform, input.folders),
    },
  };
}

function buildPlanSteps(
  rule: ServiceRule,
  platform: ServicePlatform,
  paths: ServicePlanPaths,
): readonly ServicePlanStep[] {
  const folderSteps: ServicePlanStep[] = [
    {
      kind: "folder",
      role: "log",
      path: paths.logFolder,
      mode: 0o755,
      owner: "root",
    },
    ...(platform === "darwin"
      ? [
          {
            kind: "folder" as const,
            role: "run" as const,
            path: paths.runFolder,
            mode: 0o700,
            owner: "root" as const,
          },
        ]
      : []),
    {
      kind: "folder",
      role: "state",
      path: paths.stateFolder,
      mode: 0o700,
      owner: "root",
    },
    {
      kind: "folder",
      role: "status",
      path: paths.readinessFolder,
      mode: 0o755,
      owner: "root",
    },
    {
      kind: "folder",
      role: "working",
      path: rule.workingFolder,
      mode: 0o750,
      owner: "service-user",
    },
  ];

  const logRotationStep: ServicePlanStep =
    platform === "darwin" && paths.pidFile !== null
      ? {
          kind: "log-rotation",
          format: "newsyslog",
          path: paths.logRotationFile,
          mode: 0o644,
          marker: serviceTextFileMarker(rule.label),
          content: formatNewsyslogFile({
            label: rule.label,
            serviceUser: rule.serviceUser,
            logFile: paths.logFile,
            pidFile: paths.pidFile,
          }),
        }
      : {
          kind: "log-rotation",
          format: "logrotate",
          path: paths.logRotationFile,
          mode: 0o644,
          marker: serviceTextFileMarker(rule.label),
          content: formatLogrotateConfig({
            label: rule.label,
            serviceUser: rule.serviceUser,
            logFile: paths.logFile,
            unitName: paths.unitName,
          }),
        };

  const unitStep: ServicePlanStep =
    platform === "darwin"
      ? {
          kind: "service-unit",
          format: "launchd",
          unitName: paths.unitName,
          path: paths.unitFile,
          mode: 0o644,
          marker: servicePlistFileMarker(rule.label),
          content: formatLaunchdServicePlist({
            label: rule.label,
            frontPath: paths.frontPath,
          }),
        }
      : {
          kind: "service-unit",
          format: "systemd",
          unitName: paths.unitName,
          path: paths.unitFile,
          mode: 0o644,
          marker: serviceTextFileMarker(rule.label),
          content: formatSystemdServiceUnit({
            label: rule.label,
            description: rule.name,
            frontPath: paths.frontPath,
          }),
        };

  return [
    {
      kind: "service-user",
      userName: rule.serviceUser,
      marker: serviceUserMarker(rule.label),
      platform,
    },
    ...folderSteps,
    {
      kind: "log-file",
      path: paths.logFile,
      mode: logRotationPolicy.logFileMode,
      owner: "root",
      group: rule.serviceUser,
    },
    logRotationStep,
    unitStep,
    {
      kind: "activate",
      supervisor: platform === "darwin" ? "launchd" : "systemd",
      unitName: paths.unitName,
      unitPath: paths.unitFile,
    },
  ];
}

export function planService(input: {
  readonly rule: ServiceRule;
  readonly host: Pick<HostSeam, "platform">;
  readonly folders?: ServiceFolders;
}): ServicePlanResult {
  const platform = readServicePlatform(input.host.platform);
  if (platform === undefined) {
    return {
      ok: false,
      reason: "unsupported-platform",
      message: `Service rules are supported only on macOS and Linux, not ${input.host.platform}. Repair: run service commands on macOS or Linux.`,
    };
  }
  const paths = buildPlanPaths(input.rule.label, platform, input.folders);
  const bindings = readRuleSecretBindings(input.rule.secrets);
  const [firstBinding, ...restBindings] = bindings;
  const toDelivery = (
    binding: (typeof bindings)[number],
  ): ServicePlanKeyDelivery => ({
    position: Number(formatSecretPosition(binding.position)),
    delivery: formatSecretDelivery(binding.delivery),
    scope: binding.scope.value,
  });
  return {
    ok: true,
    plan: {
      platform,
      label: input.rule.label,
      name: input.rule.name,
      serviceUser: input.rule.serviceUser,
      workingFolder: input.rule.workingFolder,
      executable: input.rule.executable,
      paths,
      keyDeliveries: [
        toDelivery(firstBinding),
        ...restBindings.map(toDelivery),
      ],
      steps: buildPlanSteps(input.rule, platform, paths),
    },
  };
}
