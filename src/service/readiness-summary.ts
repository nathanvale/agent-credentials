import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import type { AbsolutePath, SecretLabel } from "../shared/secret-references.ts";
import { launchLedgerFile, refusedMarkerFile } from "./service-state.ts";

export type ServiceReadinessSummary = {
  readonly managedBy: "agent-credentials";
  readonly version: 1;
  readonly label: string;
  readonly updatedAtSeconds: number;
  readonly refusedCause: string | null;
  readonly lastStartOutcome:
    | "started"
    | "failed"
    | "refused"
    | "unavailable"
    | null;
  readonly lastStartAtSeconds: number | null;
  readonly keysReadiness: "ready" | "missing" | "unavailable" | "unknown";
  readonly installed: boolean;
  readonly running: boolean;
};

type LiveStateSnapshot = {
  readonly refusedCause: string | null;
  readonly lastStartOutcome: ServiceReadinessSummary["lastStartOutcome"];
  readonly lastStartAtSeconds: number | null;
};

const summaryReadLimitBytes = 8_192;
const summaryFileMode = 0o644;
const summaryFolderMode = 0o755;
const markerReadLimitBytes = 256;
const ledgerReadLimitBytes = 4_096;
const validOutcomes = new Set(["started", "failed", "refused", "unavailable"]);
const validKeysReadiness = new Set([
  "ready",
  "missing",
  "unavailable",
  "unknown",
]);

function readBoundedFile(path: string, limitBytes: number): string | undefined {
  let fd: number;
  try {
    fd = openSync(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > limitBytes) {
      return undefined;
    }
    return readFileSync(fd, "utf8");
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

function readRefusedMarkerCause(
  stateFolder: AbsolutePath,
  label: SecretLabel,
): string | null {
  const raw = readBoundedFile(
    refusedMarkerFile(stateFolder, label),
    markerReadLimitBytes,
  );
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  return trimmed.length === 0 ? null : trimmed;
}

function readLastLedgerStart(
  stateFolder: AbsolutePath,
  label: SecretLabel,
): {
  readonly outcome: ServiceReadinessSummary["lastStartOutcome"];
  readonly atSeconds: number | null;
} {
  const raw = readBoundedFile(
    launchLedgerFile(stateFolder, label),
    ledgerReadLimitBytes,
  );
  if (raw === undefined || raw.length === 0) {
    return { outcome: null, atSeconds: null };
  }
  const lines = raw.trim().split("\n");
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    const line = lines[index];
    if (line === undefined) continue;
    const [kind, seconds] = line.split(" ");
    if (
      kind !== undefined &&
      validOutcomes.has(kind) &&
      seconds !== undefined &&
      /^(?:0|[1-9]\d{0,14})$/u.test(seconds)
    ) {
      return {
        outcome:
          kind === "started" ||
          kind === "failed" ||
          kind === "refused" ||
          kind === "unavailable"
            ? kind
            : null,
        atSeconds: Number(seconds),
      };
    }
  }
  return { outcome: null, atSeconds: null };
}

export function readLiveServiceState(
  stateFolder: AbsolutePath,
  label: SecretLabel,
): LiveStateSnapshot {
  const last = readLastLedgerStart(stateFolder, label);
  return {
    refusedCause: readRefusedMarkerCause(stateFolder, label),
    lastStartOutcome: last.outcome,
    lastStartAtSeconds: last.atSeconds,
  };
}

function parseOutcome(
  raw: unknown,
): ServiceReadinessSummary["lastStartOutcome"] | undefined {
  if (raw === null) return null;
  if (
    raw === "started" ||
    raw === "failed" ||
    raw === "refused" ||
    raw === "unavailable"
  ) {
    return raw;
  }
  return undefined;
}

function parseKeysReadiness(
  raw: unknown,
): ServiceReadinessSummary["keysReadiness"] | undefined {
  if (
    raw === "ready" ||
    raw === "missing" ||
    raw === "unavailable" ||
    raw === "unknown"
  ) {
    return raw;
  }
  return undefined;
}

export function readServiceReadinessSummary(
  readinessFile: AbsolutePath,
  label: SecretLabel,
): ServiceReadinessSummary | undefined {
  const text = readBoundedFile(readinessFile.value, summaryReadLimitBytes);
  if (text === undefined) return undefined;
  try {
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== "object" || parsed === null) return undefined;
    const managedBy: unknown = Reflect.get(parsed, "managedBy");
    const version: unknown = Reflect.get(parsed, "version");
    const fileLabel: unknown = Reflect.get(parsed, "label");
    const updatedAtSeconds: unknown = Reflect.get(parsed, "updatedAtSeconds");
    const refusedCause: unknown = Reflect.get(parsed, "refusedCause");
    const lastStartOutcome = parseOutcome(
      Reflect.get(parsed, "lastStartOutcome"),
    );
    const lastStartAtSeconds: unknown = Reflect.get(
      parsed,
      "lastStartAtSeconds",
    );
    const keysReadiness = parseKeysReadiness(
      Reflect.get(parsed, "keysReadiness"),
    );
    const installed: unknown = Reflect.get(parsed, "installed");
    const running: unknown = Reflect.get(parsed, "running");
    if (
      managedBy !== "agent-credentials" ||
      version !== 1 ||
      fileLabel !== label.value ||
      typeof updatedAtSeconds !== "number" ||
      !Number.isSafeInteger(updatedAtSeconds) ||
      (refusedCause !== null && typeof refusedCause !== "string") ||
      lastStartOutcome === undefined ||
      (lastStartAtSeconds !== null &&
        (typeof lastStartAtSeconds !== "number" ||
          !Number.isSafeInteger(lastStartAtSeconds))) ||
      keysReadiness === undefined ||
      typeof installed !== "boolean" ||
      typeof running !== "boolean" ||
      !validKeysReadiness.has(keysReadiness)
    ) {
      return undefined;
    }
    return {
      managedBy: "agent-credentials",
      version: 1,
      label: fileLabel,
      updatedAtSeconds,
      refusedCause,
      lastStartOutcome,
      lastStartAtSeconds,
      keysReadiness,
      installed,
      running,
    };
  } catch {
    return undefined;
  }
}

export function writeServiceReadinessSummary(
  readinessFile: AbsolutePath,
  summary: ServiceReadinessSummary,
): boolean {
  const folder = dirname(readinessFile.value);
  const next = `${readinessFile.value}.next`;
  const payload = `${JSON.stringify(summary, null, 2)}\n`;
  try {
    mkdirSync(folder, { recursive: true, mode: summaryFolderMode });
    const folderStat = lstatSync(folder);
    if (!folderStat.isDirectory() || folderStat.isSymbolicLink()) return false;
    chmodSync(folder, summaryFolderMode);
    rmSync(next, { force: true });
    const fd = openSync(
      next,
      constants.O_WRONLY |
        constants.O_CREAT |
        constants.O_EXCL |
        constants.O_NOFOLLOW,
      summaryFileMode,
    );
    try {
      writeSync(fd, payload);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(next, summaryFileMode);
    renameSync(next, readinessFile.value);
    const dirFd = openSync(folder, constants.O_RDONLY);
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
    return true;
  } catch {
    rmSync(next, { force: true });
    return false;
  }
}
