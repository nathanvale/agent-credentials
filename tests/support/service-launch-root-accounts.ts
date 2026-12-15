import { join } from "node:path";
import { mustRun } from "./service-front-fixtures.ts";

const directoryTool = join("/", "usr", "bin", "dscl");
const freeIdentityRange = { first: 450, last: 499 } as const;

export const extraGroupName = "_actest-extra";

function runQuietly(command: readonly string[]): void {
  Bun.spawnSync([...command], {
    stdout: "ignore",
    stderr: "ignore",
    timeout: 30_000,
  });
}

function takenIdentities(kind: "Users" | "Groups"): Set<number> {
  const key = kind === "Users" ? "UniqueID" : "PrimaryGroupID";
  const listed = Bun.spawnSync([directoryTool, ".", "-list", `/${kind}`, key], {
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  if (listed.exitCode !== 0 || listed.stdout.length === 0) {
    throw new Error(
      `dscl could not list ${kind} (exit ${String(listed.exitCode)}), so no free identity can be chosen safely. Repair: run dscl . -list /${kind} ${key} by hand, then rerun.`,
    );
  }
  const identities = new Set<number>();
  for (const rawLine of listed.stdout.toString().split("\n")) {
    const line = rawLine.trim();
    if (line.length === 0) continue;
    const token = line.split(/\s+/).at(-1);
    const identity = Number(token);
    if (
      token === undefined ||
      !/^-?\d+$/.test(token) ||
      !Number.isSafeInteger(identity)
    ) {
      throw new Error(
        `dscl returned an unreadable ${kind} row (${JSON.stringify(line)}), so no free identity can be chosen safely. Repair: inspect dscl . -list /${kind} ${key} by hand, then rerun.`,
      );
    }
    identities.add(identity);
  }
  return identities;
}

function freeIdentities(count: number): number[] {
  const taken = new Set([
    ...takenIdentities("Users"),
    ...takenIdentities("Groups"),
  ]);
  const free: number[] = [];
  for (
    let identity = freeIdentityRange.first;
    identity <= freeIdentityRange.last && free.length < count;
    identity += 1
  ) {
    if (!taken.has(identity)) free.push(identity);
  }
  if (free.length < count) {
    throw new Error(
      `No ${String(count)} free user and group identities between ${String(freeIdentityRange.first)} and ${String(freeIdentityRange.last)}. Repair: delete leftover _ac-actest accounts with dscl, then rerun.`,
    );
  }
  return free;
}

function directoryRecord(
  cwd: string,
  record: string,
  fields: Readonly<Record<string, string>>,
): void {
  mustRun([directoryTool, ".", "-create", record], cwd);
  for (const [key, value] of Object.entries(fields)) {
    mustRun([directoryTool, ".", "-create", record, key, value], cwd);
  }
}

export function removeServiceAccounts(
  serviceUserNames: readonly string[],
): void {
  for (const userName of serviceUserNames) {
    runQuietly([directoryTool, ".", "-delete", join("/", "Users", userName)]);
    runQuietly([directoryTool, ".", "-delete", join("/", "Groups", userName)]);
  }
  runQuietly([
    directoryTool,
    ".",
    "-delete",
    join("/", "Groups", extraGroupName),
  ]);
}

function writeServiceUserRecord(
  cwd: string,
  userName: string,
  uid: number,
  gid: number,
): void {
  directoryRecord(cwd, join("/", "Groups", userName), {
    PrimaryGroupID: String(gid),
  });
  directoryRecord(cwd, join("/", "Users", userName), {
    UniqueID: String(uid),
    PrimaryGroupID: String(gid),
    UserShell: join("/", "usr", "bin", "false"),
    NFSHomeDirectory: join("/", "var", "empty"),
    IsHidden: "1",
  });
}

export function createServiceUser(
  cwd: string,
  userName: string,
): { readonly uid: number; readonly gid: number } {
  const [uid] = freeIdentities(1);
  if (uid === undefined) {
    throw new Error("freeIdentities returned fewer identities than asked.");
  }
  const gid = uid;
  writeServiceUserRecord(cwd, userName, uid, gid);
  runQuietly([join("/", "usr", "bin", "dscacheutil"), "-flushcache"]);
  return { uid, gid };
}

export function createServiceAccounts(
  cwd: string,
  serviceUserName: string,
): {
  readonly serviceUid: number;
  readonly serviceGid: number;
  readonly extraGid: number;
} {
  const [serviceUid, extraGid] = freeIdentities(2);
  if (serviceUid === undefined || extraGid === undefined) {
    throw new Error("freeIdentities returned fewer identities than asked.");
  }
  const serviceGid = serviceUid;
  writeServiceUserRecord(cwd, serviceUserName, serviceUid, serviceGid);
  directoryRecord(cwd, join("/", "Groups", extraGroupName), {
    PrimaryGroupID: String(extraGid),
    GroupMembership: serviceUserName,
  });
  runQuietly([join("/", "usr", "bin", "dscacheutil"), "-flushcache"]);
  return { serviceUid, serviceGid, extraGid };
}
