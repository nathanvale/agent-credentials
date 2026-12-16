import { join } from "node:path";
import { boundary, type ProgramsCapability } from "agent-cli-kernel";
import type { ServiceUser } from "../shared/launch-plan.ts";
import type { ServiceUserRead } from "../shared/owner-chain.ts";
import type { SecretLabel } from "../shared/secret-references.ts";
import { serviceUserMarker } from "./service-marker.ts";
import type { ServicePlatform } from "./service-plan.ts";

const userIdProgram = join("/", "usr", "bin", "id");
const dsclProgram = join("/", "usr", "bin", "dscl");
const dscacheutilProgram = join("/", "usr", "bin", "dscacheutil");
const getentProgram = join("/", "usr", "bin", "getent");
const useraddProgram = join("/", "usr", "sbin", "useradd");
const userdelProgram = join("/", "usr", "sbin", "userdel");
const groupdelProgram = join("/", "usr", "sbin", "groupdel");
const falseShellProgram = join("/", "usr", "bin", "false");
const emptyHomeFolder = join("/", "var", "empty");
const nonexistentHomeFolder = join("/", "nonexistent");

const commandTimeoutMilliseconds = 10_000;
const commandShutdownMilliseconds = 1_000;
const smallOutputLimitBytes = 4_096;
const listOutputLimitBytes = 65_536;
const userIdPattern = /^(?:0|[1-9]\d{0,9})$/;
const macosIdentityRange = { first: 400, last: 499 } as const;

type ServiceUserMarkerRead =
  | { readonly kind: "absent" }
  | {
      readonly kind: "managed";
      readonly uid: number;
      readonly gid: number;
    }
  | { readonly kind: "unmarked"; readonly uid: number }
  | { readonly kind: "unavailable"; readonly detail: string };

type ServiceUserMutationResult =
  | {
      readonly ok: true;
      readonly uid: number;
      readonly gid: number;
      readonly changed: boolean;
    }
  | {
      readonly ok: false;
      readonly reason: "unmarked" | "unavailable";
      readonly message: string;
    };

type ServiceUserRemoveResult =
  | { readonly ok: true; readonly removed: boolean }
  | {
      readonly ok: false;
      readonly reason: "unmarked" | "unavailable";
      readonly message: string;
    };

async function runTool(
  programs: ProgramsCapability,
  executable: string,
  args: readonly string[],
  outputLimitBytes: number = smallOutputLimitBytes,
): Promise<{
  readonly ok: boolean;
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
}> {
  try {
    const ran = await programs.inspect({
      executable: boundary.path(executable),
      args,
      workingFolder: boundary.path("/"),
      environment: {},
      timeoutMilliseconds: commandTimeoutMilliseconds,
      outputLimitBytes,
      shutdownMilliseconds: commandShutdownMilliseconds,
    });
    return {
      ok:
        ran.exitCode === 0 && ran.terminationConfirmed && !ran.outputTruncated,
      exitCode: ran.exitCode,
      stdout: ran.stdout,
      stderr: ran.stderr,
    };
  } catch {
    return { ok: false, exitCode: null, stdout: "", stderr: "" };
  }
}

async function readNumericId(
  programs: ProgramsCapability,
  flag: "-u" | "-g",
  serviceUser: ServiceUser,
): Promise<number | undefined> {
  const ran = await runTool(programs, userIdProgram, [flag, serviceUser.value]);
  const printed = ran.stdout.trim();
  if (!ran.ok || !userIdPattern.test(printed)) return undefined;
  return Number(printed);
}

export async function readServiceUserId(
  programs: ProgramsCapability,
  serviceUser: ServiceUser,
): Promise<ServiceUserRead> {
  const uid = await readNumericId(programs, "-u", serviceUser);
  return uid === undefined ? { kind: "absent" } : { kind: "found", uid };
}

function parseDsclRealName(stdout: string): string | undefined {
  const lines = stdout
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line === "RealName:") return lines[index + 1];
    if (line?.startsWith("RealName:") === true) {
      return line.slice("RealName:".length).trim();
    }
  }
  return undefined;
}

async function checkMacosRecordMarker(
  programs: ProgramsCapability,
  recordPath: string,
  expectedMarker: string,
): Promise<boolean> {
  const read = await runTool(programs, dsclProgram, [
    ".",
    "-read",
    recordPath,
    "RealName",
  ]);
  return read.ok && parseDsclRealName(read.stdout) === expectedMarker;
}

async function checkMacosGroupState(
  programs: ProgramsCapability,
  groupRecord: string,
  expectedMarker: string,
): Promise<"absent" | "managed" | "unmarked"> {
  const exists = await runTool(programs, dsclProgram, [
    ".",
    "-read",
    groupRecord,
    "PrimaryGroupID",
  ]);
  if (!exists.ok) return "absent";
  const marked = await checkMacosRecordMarker(
    programs,
    groupRecord,
    expectedMarker,
  );
  return marked ? "managed" : "unmarked";
}

async function checkLinuxUserMarker(
  programs: ProgramsCapability,
  serviceUser: ServiceUser,
  expectedMarker: string,
): Promise<boolean> {
  const read = await runTool(programs, getentProgram, [
    "passwd",
    serviceUser.value,
  ]);
  if (!read.ok) return false;
  const fields = read.stdout.trim().split(":");
  return fields[4] === expectedMarker;
}

export async function readServiceUserMarker(
  programs: ProgramsCapability,
  platform: ServicePlatform,
  serviceUser: ServiceUser,
  label: SecretLabel,
): Promise<ServiceUserMarkerRead> {
  const uid = await readNumericId(programs, "-u", serviceUser);
  if (uid === undefined) return { kind: "absent" };
  const expectedMarker = serviceUserMarker(label);
  const marked =
    platform === "darwin"
      ? await checkMacosRecordMarker(
          programs,
          join("/", "Users", serviceUser.value),
          expectedMarker,
        )
      : await checkLinuxUserMarker(programs, serviceUser, expectedMarker);
  if (!marked) return { kind: "unmarked", uid };
  if (platform === "darwin") {
    const groupState = await checkMacosGroupState(
      programs,
      join("/", "Groups", serviceUser.value),
      expectedMarker,
    );
    if (groupState === "unmarked") return { kind: "unmarked", uid };
  }
  const gid = await readNumericId(programs, "-g", serviceUser);
  if (gid === undefined) {
    return {
      kind: "unavailable",
      detail: `Could not read primary group ID for ${serviceUser.value}.`,
    };
  }
  return { kind: "managed", uid, gid };
}

function parseDsclIdentities(stdout: string): Set<number> | undefined {
  const taken = new Set<number>();
  for (const rawLine of stdout.split("\n")) {
    const line = rawLine.trim();
    if (line.length === 0) continue;
    const token = line.split(/\s+/u).at(-1);
    const parsed = Number(token);
    if (
      token === undefined ||
      !/^-?\d+$/u.test(token) ||
      !Number.isSafeInteger(parsed)
    ) {
      return undefined;
    }
    taken.add(parsed);
  }
  return taken;
}

async function findFreeMacosIdentity(
  programs: ProgramsCapability,
): Promise<number | undefined> {
  const users = await runTool(
    programs,
    dsclProgram,
    [".", "-list", join("/", "Users"), "UniqueID"],
    listOutputLimitBytes,
  );
  const groups = await runTool(
    programs,
    dsclProgram,
    [".", "-list", join("/", "Groups"), "PrimaryGroupID"],
    listOutputLimitBytes,
  );
  if (!users.ok || !groups.ok) return undefined;
  const takenUsers = parseDsclIdentities(users.stdout);
  const takenGroups = parseDsclIdentities(groups.stdout);
  if (takenUsers === undefined || takenGroups === undefined) return undefined;
  for (
    let id = macosIdentityRange.first;
    id <= macosIdentityRange.last;
    id += 1
  ) {
    if (!takenUsers.has(id) && !takenGroups.has(id)) return id;
  }
  return undefined;
}

async function createMacosServiceUser(
  programs: ProgramsCapability,
  serviceUser: ServiceUser,
  marker: string,
): Promise<ServiceUserMutationResult> {
  const id = await findFreeMacosIdentity(programs);
  if (id === undefined) {
    return {
      ok: false,
      reason: "unavailable",
      message: `No free UID/GID available in ${String(macosIdentityRange.first)}..${String(macosIdentityRange.last)} for ${serviceUser.value}. Repair: remove unused managed accounts or inspect dscl . -list /Users UniqueID, then rerun.`,
    };
  }
  const groupRecord = join("/", "Groups", serviceUser.value);
  const groupState = await checkMacosGroupState(programs, groupRecord, marker);
  if (groupState === "unmarked") {
    return {
      ok: false,
      reason: "unmarked",
      message: `Group ${serviceUser.value} already exists without an agent-credentials management marker. Repair: choose a different Service rule label or remove the unmanaged group manually, then rerun.`,
    };
  }
  const userRecord = join("/", "Users", serviceUser.value);
  const steps: readonly (readonly string[])[] = [
    ...(groupState === "absent"
      ? [
          [".", "-create", groupRecord],
          [".", "-create", groupRecord, "RealName", marker],
          [".", "-create", groupRecord, "PrimaryGroupID", String(id)],
        ]
      : []),
    [".", "-create", userRecord],
    [".", "-create", userRecord, "RealName", marker],
    [".", "-create", userRecord, "UniqueID", String(id)],
    [".", "-create", userRecord, "PrimaryGroupID", String(id)],
    [".", "-create", userRecord, "UserShell", falseShellProgram],
    [".", "-create", userRecord, "NFSHomeDirectory", emptyHomeFolder],
    [".", "-create", userRecord, "IsHidden", "1"],
  ];
  for (const args of steps) {
    const ran = await runTool(programs, dsclProgram, args);
    if (!ran.ok) {
      return {
        ok: false,
        reason: "unavailable",
        message: `Failed creating macOS Service user ${serviceUser.value} via dscl. Repair: verify root privileges and local directory service health, then rerun.`,
      };
    }
  }
  await runTool(programs, dscacheutilProgram, ["-flushcache"]);
  return { ok: true, uid: id, gid: id, changed: true };
}

async function createLinuxServiceUser(
  programs: ProgramsCapability,
  serviceUser: ServiceUser,
  marker: string,
): Promise<ServiceUserMutationResult> {
  const created = await runTool(programs, useraddProgram, [
    "--system",
    "--user-group",
    "--no-create-home",
    "--home-dir",
    nonexistentHomeFolder,
    "--shell",
    falseShellProgram,
    "--comment",
    marker,
    serviceUser.value,
  ]);
  if (!created.ok) {
    return {
      ok: false,
      reason: "unavailable",
      message: `Failed creating Linux Service user ${serviceUser.value} via useradd. Repair: verify root privileges and /etc/passwd availability, then rerun.`,
    };
  }
  const uid = await readNumericId(programs, "-u", serviceUser);
  const gid = await readNumericId(programs, "-g", serviceUser);
  if (uid === undefined || gid === undefined) {
    return {
      ok: false,
      reason: "unavailable",
      message: `Created Linux Service user ${serviceUser.value} but could not read its UID/GID. Repair: inspect getent passwd ${serviceUser.value}, then rerun.`,
    };
  }
  return { ok: true, uid, gid, changed: true };
}

export async function writeMarkedServiceUser(
  programs: ProgramsCapability,
  platform: ServicePlatform,
  serviceUser: ServiceUser,
  label: SecretLabel,
): Promise<ServiceUserMutationResult> {
  const inspected = await readServiceUserMarker(
    programs,
    platform,
    serviceUser,
    label,
  );
  switch (inspected.kind) {
    case "managed":
      return {
        ok: true,
        uid: inspected.uid,
        gid: inspected.gid,
        changed: false,
      };
    case "unmarked":
      return {
        ok: false,
        reason: "unmarked",
        message: `Account ${serviceUser.value} already exists without an agent-credentials management marker, so install refuses to adopt it. Repair: choose a different Service rule label or remove the unmanaged account manually, then rerun.`,
      };
    case "unavailable":
      return {
        ok: false,
        reason: "unavailable",
        message: `${inspected.detail} Repair: inspect system user records for ${serviceUser.value}, then rerun.`,
      };
    case "absent": {
      const marker = serviceUserMarker(label);
      return platform === "darwin"
        ? createMacosServiceUser(programs, serviceUser, marker)
        : createLinuxServiceUser(programs, serviceUser, marker);
    }
    default: {
      const unhandled: never = inspected;
      return unhandled;
    }
  }
}

export async function clearMarkedServiceUser(
  programs: ProgramsCapability,
  platform: ServicePlatform,
  serviceUser: ServiceUser,
  label: SecretLabel,
): Promise<ServiceUserRemoveResult> {
  const inspected = await readServiceUserMarker(
    programs,
    platform,
    serviceUser,
    label,
  );
  switch (inspected.kind) {
    case "absent":
      return { ok: true, removed: false };
    case "unmarked":
      return {
        ok: false,
        reason: "unmarked",
        message: `Account ${serviceUser.value} lacks an agent-credentials management marker, so uninstall refuses to delete it. Repair: leave the unmanaged account alone or remove it manually if intended.`,
      };
    case "unavailable":
      return {
        ok: false,
        reason: "unavailable",
        message: `${inspected.detail} Repair: inspect system user records for ${serviceUser.value}, then rerun.`,
      };
    case "managed":
      if (platform === "darwin") {
        const groupRecord = join("/", "Groups", serviceUser.value);
        const groupState = await checkMacosGroupState(
          programs,
          groupRecord,
          serviceUserMarker(label),
        );
        if (groupState === "unmarked") {
          return {
            ok: false,
            reason: "unmarked",
            message: `Group ${serviceUser.value} lacks an agent-credentials management marker, so uninstall refuses to delete it. Repair: leave the unmanaged group alone or remove it manually if intended.`,
          };
        }
        const userDeleted = await runTool(programs, dsclProgram, [
          ".",
          "-delete",
          join("/", "Users", serviceUser.value),
        ]);
        const groupDeleted =
          groupState === "managed"
            ? await runTool(programs, dsclProgram, [
                ".",
                "-delete",
                groupRecord,
              ])
            : { ok: true };
        await runTool(programs, dscacheutilProgram, ["-flushcache"]);
        if (!userDeleted.ok || !groupDeleted.ok) {
          return {
            ok: false,
            reason: "unavailable",
            message: `Failed deleting macOS Service user ${serviceUser.value}. Repair: inspect dscl records for ${serviceUser.value} as root, then rerun.`,
          };
        }
        return { ok: true, removed: true };
      }
      {
        const userDeleted = await runTool(programs, userdelProgram, [
          serviceUser.value,
        ]);
        if (!userDeleted.ok) {
          return {
            ok: false,
            reason: "unavailable",
            message: `Failed deleting Linux Service user ${serviceUser.value}. Repair: ensure no processes are running as ${serviceUser.value} and rerun.`,
          };
        }
        await runTool(programs, groupdelProgram, [serviceUser.value]);
        return { ok: true, removed: true };
      }
    default: {
      const unhandled: never = inspected;
      return unhandled;
    }
  }
}
