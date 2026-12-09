import { lstatSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";

export const signingSocketFolderName = "ac-ssh-";
const sweptFolderNames = [
  signingSocketFolderName,
  "agent-credentials-ssh-",
] as const;

type StaleSweepSettings = {
  readonly currentUid: number;
  readonly nowMs: number;
  readonly staleAgeMs: number;
};

function removeStaleSocketFolder(
  folderPath: string,
  settings: StaleSweepSettings,
): void {
  try {
    const stat = lstatSync(folderPath);
    if (stat.isSymbolicLink() || !stat.isDirectory()) return;
    if (stat.uid !== settings.currentUid) return;
    if (settings.nowMs - stat.mtimeMs <= settings.staleAgeMs) return;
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
