import { expect } from "bun:test";
import { readObjectField } from "./live-trust-anchor-fixtures.ts";

type LiveReadiness = "ready" | "unavailable";

function parseLiveReadiness(value: unknown): LiveReadiness | undefined {
  return value === "ready" || value === "unavailable" ? value : undefined;
}

function assertLiveReadiness(
  value: unknown,
  allowedReadiness: readonly LiveReadiness[],
): void {
  expect(value).not.toBe("missing");
  const readiness = parseLiveReadiness(value);
  expect(readiness).toBeDefined();
  if (readiness !== undefined) {
    expect(allowedReadiness).toContain(readiness);
  }
}

export function runLiveCheck(
  shimPath: string,
  callerFolder: string,
  extraArgs: readonly string[],
): unknown {
  const ran = Bun.spawnSync([shimPath, "check", ...extraArgs, "--json"], {
    cwd: callerFolder,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  expect(ran.exitedDueToTimeout).toBe(false);
  expect(ran.exitCode).toBe(0);
  const parsed: unknown = JSON.parse(ran.stdout.toString());
  return parsed;
}

export function assertLiveScopeCheck(
  envelope: unknown,
  expectedScope: string,
  allowedReadiness: readonly LiveReadiness[],
): void {
  const result = readObjectField(envelope, "result");
  expect(readObjectField(result, "causeCode")).toBe("SUCCESS_UNCHANGED");
  const data = readObjectField(result, "data");
  const scopes = readObjectField(data, "scopes");
  expect(Array.isArray(scopes)).toBe(true);
  if (!Array.isArray(scopes)) return;
  const entries: readonly unknown[] = scopes;
  const matched = entries.find(
    (entry: unknown) =>
      readObjectField(entry, "scope") === expectedScope &&
      readObjectField(entry, "adapter") === "desktop-app",
  );
  expect(matched).toBeDefined();
  assertLiveReadiness(readObjectField(matched, "readiness"), allowedReadiness);
}

export function assertLiveLabelCheck(
  envelope: unknown,
  expectedLabel: string,
  expectedScope: string,
  allowedReadiness: readonly LiveReadiness[],
): void {
  const result = readObjectField(envelope, "result");
  expect(readObjectField(result, "causeCode")).toBe("SUCCESS_UNCHANGED");
  const data = readObjectField(result, "data");
  expect(readObjectField(data, "label")).toBe(expectedLabel);
  expect(readObjectField(data, "scope")).toBe(expectedScope);
  expect(readObjectField(data, "adapter")).toBe("desktop-app");
  assertLiveReadiness(readObjectField(data, "readiness"), allowedReadiness);
}
