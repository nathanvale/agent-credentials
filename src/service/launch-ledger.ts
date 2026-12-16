import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import type { AbsolutePath, SecretLabel } from "../shared/secret-references.ts";
import { launchLedgerFile, refusedMarkerFile } from "./service-state.ts";

export const crashLoopBound = {
  windowSeconds: 900,
  launchLimit: 5,
  ledgerLimitBytes: 4_096,
} as const;

const ledgerRowKinds = [
  "launch",
  "restart",
  "started",
  "failed",
  "refused",
  "unavailable",
] as const;

type LedgerRowKind = (typeof ledgerRowKinds)[number];

export type LaunchLedgerOutcome = Exclude<LedgerRowKind, "launch" | "restart">;

type LedgerRow = { readonly kind: LedgerRowKind; readonly atSeconds: number };

const rowPattern = /^([a-z]+) (0|[1-9]\d{0,14})$/;
const keptRowLimit = 128;
const privateFileMode = 0o600;

function readRowKind(text: string): LedgerRowKind | undefined {
  return ledgerRowKinds.find((kind) => kind === text);
}

function readRows(text: string): readonly LedgerRow[] | undefined {
  if (text.length === 0) return [];
  if (!text.endsWith("\n")) return undefined;
  const rows: LedgerRow[] = [];
  for (const line of text.slice(0, -1).split("\n")) {
    const matched = rowPattern.exec(line);
    const kind =
      matched?.[1] === undefined ? undefined : readRowKind(matched[1]);
    if (kind === undefined) return undefined;
    rows.push({ kind, atSeconds: Number(matched?.[2]) });
  }
  return rows;
}

function readLedgerText(file: string): string | undefined {
  let fd: number;
  try {
    fd = openSync(
      file,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
  } catch (error) {
    return Reflect.get(Object(error), "code") === "ENOENT" ? "" : undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (
      !stat.isFile() ||
      stat.nlink !== 1 ||
      stat.size > crashLoopBound.ledgerLimitBytes
    )
      return undefined;
    return readFileSync(fd, "utf8");
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

function keepRecentRows(
  rows: readonly LedgerRow[],
  atSeconds: number,
): LedgerRow[] {
  const lastRestartIndex = rows.findLastIndex((row) => row.kind === "restart");
  const lastRestart = rows[lastRestartIndex];
  const windowStart = atSeconds - crashLoopBound.windowSeconds;
  const recent = rows
    .slice(lastRestartIndex + 1)
    .filter((row) => row.atSeconds > windowStart);
  return [
    ...(lastRestart === undefined ? [] : [lastRestart]),
    ...recent.slice(-keptRowLimit),
  ];
}

function replaceLedger(file: string, rows: readonly LedgerRow[]): boolean {
  const next = `${file}.next`;
  const text = rows
    .map((row) => `${row.kind} ${String(row.atSeconds)}\n`)
    .join("");
  try {
    rmSync(next, { force: true });
    const fd = openSync(
      next,
      constants.O_WRONLY |
        constants.O_CREAT |
        constants.O_EXCL |
        constants.O_NOFOLLOW,
      privateFileMode,
    );
    try {
      writeSync(fd, text);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(next, file);
    const folder = openSync(dirname(file), constants.O_RDONLY);
    try {
      fsyncSync(folder);
    } finally {
      closeSync(folder);
    }
    return true;
  } catch {
    rmSync(next, { force: true });
    return false;
  }
}

function readLedgerRows(file: string): readonly LedgerRow[] | undefined {
  const text = readLedgerText(file);
  return text === undefined ? undefined : readRows(text);
}

function checkSeconds(atSeconds: number): boolean {
  return Number.isSafeInteger(atSeconds) && atSeconds >= 0;
}

export function recordLaunch(input: {
  readonly state: AbsolutePath;
  readonly label: SecretLabel;
  readonly atSeconds: number;
}): boolean {
  const file = launchLedgerFile(input.state, input.label);
  const rows = readLedgerRows(file);
  if (rows === undefined || !checkSeconds(input.atSeconds)) return false;
  return replaceLedger(file, [
    ...keepRecentRows(rows, input.atSeconds),
    { kind: "launch", atSeconds: input.atSeconds },
  ]);
}

export function recordLaunchOutcome(input: {
  readonly state: AbsolutePath;
  readonly label: SecretLabel;
  readonly outcome: LaunchLedgerOutcome;
  readonly secretsRead: number;
  readonly atSeconds: number;
}): boolean {
  const file = launchLedgerFile(input.state, input.label);
  const rows = readLedgerRows(file);
  if (rows === undefined || !checkSeconds(input.atSeconds)) return false;
  const kept = keepRecentRows(rows, input.atSeconds);
  const counted =
    input.secretsRead === 0 && kept.at(-1)?.kind === "launch"
      ? kept.slice(0, -1)
      : kept;
  return replaceLedger(file, [
    ...counted,
    { kind: input.outcome, atSeconds: input.atSeconds },
  ]);
}

export function recordServiceRestart(input: {
  readonly state: AbsolutePath;
  readonly label: SecretLabel;
  readonly atSeconds: number;
}): boolean {
  if (!checkSeconds(input.atSeconds)) return false;
  const restarted = replaceLedger(launchLedgerFile(input.state, input.label), [
    { kind: "restart", atSeconds: input.atSeconds },
  ]);
  if (!restarted) return false;
  try {
    rmSync(refusedMarkerFile(input.state, input.label), { force: true });
    return true;
  } catch {
    return false;
  }
}
