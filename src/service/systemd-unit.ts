import { join } from "node:path";
import {
  type AbsolutePath,
  requireAbsolutePath,
  type SecretLabel,
} from "../shared/secret-references.ts";

export const systemdRestartPolicy = {
  restart: "always",
  restartSeconds: 10,
  startLimitIntervalSeconds: 0,
  limitCore: 0,
} as const;

type SystemdServiceUnitInput = {
  readonly label: SecretLabel;
  readonly description: string;
  readonly frontPath: AbsolutePath;
};

type SystemdUnitCheck =
  | { readonly ok: true }
  | { readonly ok: false; readonly problems: readonly string[] };

type SystemctlRunResult = {
  readonly exitCode: number;
  readonly stderr: string;
};

type SystemdRestartInput = {
  readonly label: SecretLabel;
  readonly runSystemctl: (
    args: readonly string[],
  ) => Promise<SystemctlRunResult>;
};

type SystemdRestartResult =
  | { readonly ok: true; readonly unitName: string }
  | {
      readonly ok: false;
      readonly stage: "reset-failed" | "restart";
      readonly unitName: string;
      readonly message: string;
    };

export function systemdUnitName(label: SecretLabel): string {
  return `agent-credentials-${label.value}.service`;
}

export function systemdUnitPath(label: SecretLabel): AbsolutePath {
  return requireAbsolutePath(
    join("/", "etc", "systemd", "system", systemdUnitName(label)),
    "systemdUnitPath",
  );
}

function sanitizeUnitValue(value: string): string {
  return value.replaceAll(/[\r\n]/gu, " ").trim();
}

export function formatSystemdServiceUnit(
  input: SystemdServiceUnitInput,
): string {
  const description = sanitizeUnitValue(input.description);
  return [
    "[Unit]",
    `Description=${description}`,
    "After=network-online.target",
    "Wants=network-online.target",
    `StartLimitIntervalSec=${String(systemdRestartPolicy.startLimitIntervalSeconds)}`,
    "",
    "[Service]",
    "Type=simple",
    `ExecStart=${input.frontPath.value} service launch --label ${input.label.value}`,
    `Restart=${systemdRestartPolicy.restart}`,
    `RestartSec=${String(systemdRestartPolicy.restartSeconds)}`,
    `LimitCORE=${String(systemdRestartPolicy.limitCore)}`,
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

function parseSystemdSections(
  content: string,
): ReadonlyMap<string, ReadonlyMap<string, string>> {
  const sections = new Map<string, Map<string, string>>();
  let current: string | undefined;
  for (const rawLine of content.split(/\r?\n/u)) {
    const trimmed = rawLine.trim();
    if (
      trimmed.length === 0 ||
      trimmed.startsWith("#") ||
      trimmed.startsWith(";")
    ) {
      continue;
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      current = trimmed.slice(1, -1).trim();
      if (!sections.has(current)) sections.set(current, new Map());
      continue;
    }
    if (current === undefined) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim();
    sections.get(current)?.set(key, value);
  }
  return sections;
}

export function verifySystemdServiceUnit(content: string): SystemdUnitCheck {
  const sections = parseSystemdSections(content);
  const unit = sections.get("Unit");
  const service = sections.get("Service");
  const problems: string[] = [];

  if (
    unit?.get("StartLimitIntervalSec") !==
    String(systemdRestartPolicy.startLimitIntervalSeconds)
  ) {
    problems.push(
      `Unit.StartLimitIntervalSec=${String(systemdRestartPolicy.startLimitIntervalSeconds)}`,
    );
  }
  if (service?.get("Restart") !== systemdRestartPolicy.restart) {
    problems.push(`Service.Restart=${systemdRestartPolicy.restart}`);
  }
  if (
    service?.get("RestartSec") !== String(systemdRestartPolicy.restartSeconds)
  ) {
    problems.push(
      `Service.RestartSec=${String(systemdRestartPolicy.restartSeconds)}`,
    );
  }
  if (service?.get("LimitCORE") !== String(systemdRestartPolicy.limitCore)) {
    problems.push(
      `Service.LimitCORE=${String(systemdRestartPolicy.limitCore)}`,
    );
  }
  if (service?.has("User") === true) {
    problems.push("Service.User-forbidden");
  }
  if (service?.has("Group") === true) {
    problems.push("Service.Group-forbidden");
  }

  return problems.length === 0 ? { ok: true } : { ok: false, problems };
}

export async function restartSystemdService(
  input: SystemdRestartInput,
): Promise<SystemdRestartResult> {
  const unitName = systemdUnitName(input.label);

  const reset = await input.runSystemctl(["reset-failed", unitName]);
  if (reset.exitCode !== 0) {
    return {
      ok: false,
      stage: "reset-failed",
      unitName,
      message: `systemctl reset-failed ${unitName} failed (${reset.stderr || `exit ${String(reset.exitCode)}`}). Repair: run sudo systemctl reset-failed ${unitName} and verify systemd unit state, then retry.`,
    };
  }

  const restarted = await input.runSystemctl(["restart", unitName]);
  if (restarted.exitCode !== 0) {
    return {
      ok: false,
      stage: "restart",
      unitName,
      message: `systemctl restart ${unitName} failed (${restarted.stderr || `exit ${String(restarted.exitCode)}`}). Repair: inspect journalctl -u ${unitName} and the Refused marker, then rerun.`,
    };
  }

  return { ok: true, unitName };
}
