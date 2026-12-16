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

function formatSystemdExecToken(path: string): string {
  const escaped = path
    .replaceAll("\\", "\\\\")
    .replaceAll('"', '\\"')
    .replaceAll("%", "%%");
  return /[\s"'\\;]/u.test(path) ? `"${escaped}"` : escaped;
}

export function formatSystemdServiceUnit(
  input: SystemdServiceUnitInput,
): string {
  const description = sanitizeUnitValue(input.description);
  const frontToken = formatSystemdExecToken(input.frontPath.value);
  return [
    `# agent-credentials-managed: service=${input.label.value}`,
    "[Unit]",
    `Description=${description}`,
    "After=network-online.target",
    "Wants=network-online.target",
    `StartLimitIntervalSec=${String(systemdRestartPolicy.startLimitIntervalSeconds)}`,
    "",
    "[Service]",
    "Type=simple",
    `ExecStart=${frontToken} service launch --label ${input.label.value}`,
    `Restart=${systemdRestartPolicy.restart}`,
    `RestartSec=${String(systemdRestartPolicy.restartSeconds)}`,
    `LimitCORE=${String(systemdRestartPolicy.limitCore)}`,
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

function isIgnoredUnitLine(trimmed: string): boolean {
  return (
    trimmed.length === 0 || trimmed.startsWith("#") || trimmed.startsWith(";")
  );
}

function parseSystemdSections(
  content: string,
): ReadonlyMap<string, ReadonlyMap<string, string>> {
  const sections = new Map<string, Map<string, string>>();
  let current: string | undefined;
  for (const rawLine of content.split(/\r?\n/u)) {
    const trimmed = rawLine.trim();
    if (isIgnoredUnitLine(trimmed)) continue;
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      current = trimmed.slice(1, -1).trim();
      if (!sections.has(current)) sections.set(current, new Map());
      continue;
    }
    const eq = current === undefined ? -1 : trimmed.indexOf("=");
    if (eq <= 0 || current === undefined) continue;
    sections
      .get(current)
      ?.set(trimmed.slice(0, eq).trim(), trimmed.slice(eq + 1).trim());
  }
  return sections;
}

export function verifySystemdServiceUnit(content: string): SystemdUnitCheck {
  const hasContinuation = content
    .split(/\r?\n/u)
    .some(
      (line) =>
        !isIgnoredUnitLine(line.trim()) && line.trimEnd().endsWith("\\"),
    );
  const sections = parseSystemdSections(content);
  const unit = sections.get("Unit");
  const service = sections.get("Service");
  const problems: string[] = [];
  if (hasContinuation) {
    problems.push(
      "Systemd unit contains a backslash line continuation, which is not permitted.",
    );
  }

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
