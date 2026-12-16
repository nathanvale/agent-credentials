import { join } from "node:path";
import { boundary, type ProgramsCapability } from "agent-cli-kernel";
import type { AbsolutePath, SecretLabel } from "../shared/secret-references.ts";
import type { ServicePlatform } from "./service-plan.ts";
import { restartSystemdService } from "./systemd-unit.ts";

const launchctlProgram = join("/", "bin", "launchctl");
const systemctlProgram = join("/", "bin", "systemctl");
const supervisorTimeoutMilliseconds = 15_000;
const supervisorShutdownMilliseconds = 2_000;
const supervisorOutputLimitBytes = 16_384;

type SupervisorActionResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly message: string };

type SupervisorRunningState =
  | "running"
  | "stopped"
  | "not-loaded"
  | "unavailable";

async function runSupervisorTool(
  programs: ProgramsCapability,
  executable: string,
  args: readonly string[],
): Promise<{
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly confirmed: boolean;
}> {
  try {
    const ran = await programs.inspect({
      executable: boundary.path(executable),
      args,
      workingFolder: boundary.path("/"),
      environment: {},
      timeoutMilliseconds: supervisorTimeoutMilliseconds,
      outputLimitBytes: supervisorOutputLimitBytes,
      shutdownMilliseconds: supervisorShutdownMilliseconds,
    });
    return {
      exitCode: ran.exitCode ?? 1,
      stdout: ran.stdout,
      stderr: ran.stderr,
      confirmed: ran.terminationConfirmed,
    };
  } catch {
    return { exitCode: 1, stdout: "", stderr: "", confirmed: false };
  }
}

export async function startServiceUnit(input: {
  readonly programs: ProgramsCapability;
  readonly platform: ServicePlatform;
  readonly unitName: string;
  readonly unitPath: AbsolutePath;
}): Promise<SupervisorActionResult> {
  if (input.platform === "darwin") {
    await runSupervisorTool(input.programs, launchctlProgram, [
      "bootout",
      `system/${input.unitName}`,
    ]);
    const loaded = await runSupervisorTool(input.programs, launchctlProgram, [
      "bootstrap",
      "system",
      input.unitPath.value,
    ]);
    if (!loaded.confirmed || loaded.exitCode !== 0) {
      return {
        ok: false,
        message: `launchctl bootstrap failed for ${input.unitName} (${loaded.stderr.trim() || `exit ${String(loaded.exitCode)}`}). Repair: inspect ${input.unitPath.value} with plutil -lint and rerun sudo /usr/local/bin/credentials service install.`,
      };
    }
    return { ok: true };
  }

  const reloaded = await runSupervisorTool(input.programs, systemctlProgram, [
    "daemon-reload",
  ]);
  if (!reloaded.confirmed || reloaded.exitCode !== 0) {
    return {
      ok: false,
      message: `systemctl daemon-reload failed (${reloaded.stderr.trim() || `exit ${String(reloaded.exitCode)}`}). Repair: verify systemd is running as PID 1 and rerun.`,
    };
  }
  const enabled = await runSupervisorTool(input.programs, systemctlProgram, [
    "enable",
    "--now",
    input.unitName,
  ]);
  if (!enabled.confirmed || enabled.exitCode !== 0) {
    return {
      ok: false,
      message: `systemctl enable --now ${input.unitName} failed (${enabled.stderr.trim() || `exit ${String(enabled.exitCode)}`}). Repair: inspect journalctl -u ${input.unitName} and rerun.`,
    };
  }
  return { ok: true };
}

export async function restartServiceUnit(input: {
  readonly programs: ProgramsCapability;
  readonly platform: ServicePlatform;
  readonly label: SecretLabel;
  readonly unitName: string;
  readonly unitPath: AbsolutePath;
}): Promise<SupervisorActionResult> {
  if (input.platform === "darwin") {
    const kicked = await runSupervisorTool(input.programs, launchctlProgram, [
      "kickstart",
      "-k",
      `system/${input.unitName}`,
    ]);
    if (kicked.confirmed && kicked.exitCode === 0) return { ok: true };
    return startServiceUnit({
      programs: input.programs,
      platform: input.platform,
      unitName: input.unitName,
      unitPath: input.unitPath,
    });
  }

  const restarted = await restartSystemdService({
    label: input.label,
    runSystemctl: async (args) => {
      const ran = await runSupervisorTool(
        input.programs,
        systemctlProgram,
        args,
      );
      return {
        exitCode: ran.confirmed ? ran.exitCode : 1,
        stderr: ran.stderr.trim(),
      };
    },
  });
  return restarted.ok
    ? { ok: true }
    : { ok: false, message: restarted.message };
}

export async function clearServiceUnit(input: {
  readonly programs: ProgramsCapability;
  readonly platform: ServicePlatform;
  readonly unitName: string;
}): Promise<SupervisorActionResult> {
  if (input.platform === "darwin") {
    const bootout = await runSupervisorTool(input.programs, launchctlProgram, [
      "bootout",
      `system/${input.unitName}`,
    ]);
    if (bootout.confirmed && bootout.exitCode === 0) return { ok: true };
    const state = await readSupervisorLiveState(input);
    return state === "not-loaded" || state === "stopped"
      ? { ok: true }
      : {
          ok: false,
          message: `launchctl bootout failed for ${input.unitName} (${bootout.stderr.trim() || state}). Repair: stop the service as root and rerun service uninstall.`,
        };
  }
  const disabled = await runSupervisorTool(input.programs, systemctlProgram, [
    "disable",
    "--now",
    input.unitName,
  ]);
  await runSupervisorTool(input.programs, systemctlProgram, ["daemon-reload"]);
  if (disabled.confirmed && disabled.exitCode === 0) return { ok: true };
  const state = await readSupervisorLiveState(input);
  return state === "not-loaded" || state === "stopped"
    ? { ok: true }
    : {
        ok: false,
        message: `systemctl disable --now failed for ${input.unitName} (${disabled.stderr.trim() || state}). Repair: stop the unit as root and rerun service uninstall.`,
      };
}

export async function readSupervisorLiveState(input: {
  readonly programs: ProgramsCapability;
  readonly platform: ServicePlatform;
  readonly unitName: string;
}): Promise<SupervisorRunningState> {
  if (input.platform === "darwin") {
    const printed = await runSupervisorTool(input.programs, launchctlProgram, [
      "print",
      `system/${input.unitName}`,
    ]);
    if (!printed.confirmed) return "unavailable";
    if (printed.exitCode !== 0) return "not-loaded";
    return printed.stdout.includes("state = running") ? "running" : "stopped";
  }
  const active = await runSupervisorTool(input.programs, systemctlProgram, [
    "is-active",
    input.unitName,
  ]);
  if (!active.confirmed) return "unavailable";
  const status = active.stdout.trim();
  if (active.exitCode === 0 && status === "active") return "running";
  if (status === "inactive" || status === "failed" || status === "activating") {
    return "stopped";
  }
  return "not-loaded";
}
