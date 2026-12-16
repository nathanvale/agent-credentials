import { readFileSync } from "node:fs";
import {
  type FrontRun,
  type ServiceFrontWorkspace,
  waitForPath,
} from "./service-front-fixtures.ts";

type ServerReport = {
  readonly pid: number;
  readonly uid: number;
  readonly euid: number;
  readonly gid: number;
  readonly egid: number;
  readonly groups: readonly number[];
  readonly workingFolder: string;
  readonly argv: readonly string[];
  readonly environmentNames: readonly string[];
  readonly path: string;
  readonly secretPresent: boolean;
  readonly secretLength: number;
  readonly secretHash: string;
  readonly openDescriptors: readonly number[];
  readonly standardOutputAppends: boolean;
  readonly blockedSignals: readonly number[];
  readonly ignoredSignals: readonly number[];
  readonly parentPid: number;
};

function readReport(value: unknown, path: string): ServerReport {
  const fields = new Map<string, unknown>(
    typeof value === "object" && value !== null ? Object.entries(value) : [],
  );
  const lacking = (key: string): Error =>
    new Error(`The server's report at ${path} lacks a usable ${key}.`);
  const numberOf = (key: string): number => {
    const field = fields.get(key);
    if (typeof field !== "number") throw lacking(key);
    return field;
  };
  const textOf = (key: string): string => {
    const field = fields.get(key);
    if (typeof field !== "string") throw lacking(key);
    return field;
  };
  const listOf = (key: string): readonly unknown[] => {
    const field: unknown = fields.get(key);
    if (!Array.isArray(field)) throw lacking(key);
    return field;
  };
  return {
    pid: numberOf("pid"),
    uid: numberOf("uid"),
    euid: numberOf("euid"),
    gid: numberOf("gid"),
    egid: numberOf("egid"),
    groups: listOf("groups").map(Number),
    workingFolder: textOf("workingFolder"),
    argv: listOf("argv").map(String),
    environmentNames: listOf("environmentNames").map(String),
    path: textOf("path"),
    secretPresent: fields.get("secretPresent") === true,
    secretLength: numberOf("secretLength"),
    secretHash: textOf("secretHash"),
    openDescriptors: listOf("openDescriptors").map(Number),
    standardOutputAppends: fields.get("standardOutputAppends") === true,
    blockedSignals: listOf("blockedSignals").map(Number),
    ignoredSignals: listOf("ignoredSignals").map(Number),
    parentPid: numberOf("parentPid"),
  };
}

export function readServerReportAt(path: string): ServerReport {
  return readReport(JSON.parse(readFileSync(path, "utf8")), path);
}

export function readServerCoreLimitAt(path: string): number {
  const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
  const value: unknown =
    typeof parsed === "object" && parsed !== null
      ? Reflect.get(parsed, "coreLimitHard")
      : undefined;
  if (typeof value !== "number") {
    throw new Error(`The server's report at ${path} lacks coreLimitHard.`);
  }
  return value;
}

export async function readServerReport(
  workspace: ServiceFrontWorkspace,
  label: string,
  run: FrontRun,
): Promise<ServerReport> {
  const path = workspace.reportPath(label);
  await waitForPath(path, run, "the server's report");
  return readServerReportAt(path);
}

export function fnv1a64(text: string): string {
  let hash = 14695981039346656037n;
  for (const byte of Buffer.from(text, "utf8")) {
    hash = ((hash ^ BigInt(byte)) * 1099511628211n) & 0xffffffffffffffffn;
  }
  return hash.toString(16).padStart(16, "0");
}
