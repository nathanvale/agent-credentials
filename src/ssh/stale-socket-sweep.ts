import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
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

function removeStaleSocketFolder(
  folderPath: string,
  settings: StaleSweepSettings,
): void {
  try {
    const stat = lstatSync(folderPath);
    if (stat.isSymbolicLink() || !stat.isDirectory()) return;
    if (stat.uid !== settings.currentUid) return;
    if (settings.nowMs - stat.mtimeMs <= settings.staleAgeMs) return;
    const ownerPid = readMarkerOwnerPid(folderPath);
    if (ownerPid === undefined) return;
    if ((settings.isProcessAlive ?? checkProcessAlive)(ownerPid)) return;
    rmSync(folderPath, { recursive: true, force: true });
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
      removeStaleSocketFolder(join(root, name), settings);
    }
  }
}
