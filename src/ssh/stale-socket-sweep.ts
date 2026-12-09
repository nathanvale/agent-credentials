import { randomUUID } from "node:crypto";
import {
  type Stats,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  rmSync,
} from "node:fs";
import { join } from "node:path";

export const signingSocketFolderName = "ac-ssh-";
export const signingSocketOwnerFileName = "p";
const sweptFolderNames = [
  signingSocketFolderName,
  "agent-credentials-ssh-",
] as const;
const markerLine = /^agent-credentials-ssh:([1-9]\d*)\n$/;
const maxMarkerBytes = 64;

type StaleSweepSettings = {
  readonly currentUid: number;
  readonly nowMs: number;
  readonly staleAgeMs: number;
  readonly isProcessAlive?: (pid: number) => boolean;
};

export function formatSigningSocketOwner(pid: number): string {
  return `agent-credentials-ssh:${String(pid)}\n`;
}

function checkProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code: unknown =
      error instanceof Error && Object.hasOwn(error, "code")
        ? Reflect.get(error, "code")
        : undefined;
    return code !== "ESRCH";
  }
}

function readMarkerOwnerPid(folderPath: string): number | undefined {
  const descriptor = openSync(
    join(folderPath, signingSocketOwnerFileName),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const stat = fstatSync(descriptor);
    if (!stat.isFile() || stat.size > maxMarkerBytes) return undefined;
    const bytes = Buffer.alloc(maxMarkerBytes + 1);
    const count = readSync(descriptor, bytes, 0, bytes.length, 0);
    const matched = markerLine.exec(bytes.toString("utf8", 0, count));
    const ownerPid = Number(matched?.[1]);
    return Number.isSafeInteger(ownerPid) ? ownerPid : undefined;
  } finally {
    closeSync(descriptor);
  }
}

type StaleCandidate = {
  readonly stat: Stats;
  readonly ownerPid: number;
};

function isOwnedFolder(stat: Stats, settings: StaleSweepSettings): boolean {
  return (
    !stat.isSymbolicLink() &&
    stat.isDirectory() &&
    stat.uid === settings.currentUid
  );
}

function isAlive(pid: number, settings: StaleSweepSettings): boolean {
  return (settings.isProcessAlive ?? checkProcessAlive)(pid);
}

function findStaleCandidate(
  folderPath: string,
  settings: StaleSweepSettings,
): StaleCandidate | undefined {
  const stat = lstatSync(folderPath);
  if (!isOwnedFolder(stat, settings)) return undefined;
  if (settings.nowMs - stat.mtimeMs <= settings.staleAgeMs) return undefined;
  const ownerPid = readMarkerOwnerPid(folderPath);
  if (ownerPid === undefined || isAlive(ownerPid, settings)) return undefined;
  return { stat, ownerPid };
}

function isQuarantinedCandidate(
  quarantinePath: string,
  candidate: StaleCandidate,
  settings: StaleSweepSettings,
): boolean {
  try {
    const moved = lstatSync(quarantinePath);
    if (!isOwnedFolder(moved, settings)) return false;
    if (moved.dev !== candidate.stat.dev || moved.ino !== candidate.stat.ino) {
      return false;
    }
    const movedOwnerPid = readMarkerOwnerPid(quarantinePath);
    return (
      movedOwnerPid === candidate.ownerPid && !isAlive(movedOwnerPid, settings)
    );
  } catch {
    return false;
  }
}

function restoreQuarantinedFolder(
  quarantinePath: string,
  folderPath: string,
): void {
  try {
    renameSync(quarantinePath, folderPath);
  } catch {
    return;
  }
}

function removeStaleSocketFolder(
  root: string,
  name: string,
  settings: StaleSweepSettings,
): void {
  const folderPath = join(root, name);
  try {
    const candidate = findStaleCandidate(folderPath, settings);
    if (candidate === undefined) return;
    const quarantinePath = join(
      root,
      `.sweep-${String(process.pid)}-${randomUUID()}`,
    );
    renameSync(folderPath, quarantinePath);
    if (!isQuarantinedCandidate(quarantinePath, candidate, settings)) {
      restoreQuarantinedFolder(quarantinePath, folderPath);
      return;
    }
    rmSync(quarantinePath, { recursive: true, force: true });
  } catch {
    return;
  }
}

export function sweepStaleSocketFolders(
  root: string,
  settings: StaleSweepSettings,
): void {
  let names: readonly string[];
  try {
    names = readdirSync(root);
  } catch {
    return;
  }
  for (const name of names) {
    if (sweptFolderNames.some((start) => name.startsWith(start))) {
      removeStaleSocketFolder(root, name, settings);
    }
  }
}
