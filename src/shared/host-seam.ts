import { accessSync, constants, statSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import type {
  ProgramResult,
  ProgramsCapability,
  RunAddon,
} from "agent-cli-kernel";
import { programDetails } from "agent-cli-kernel/addons/programs";
import type { AdapterRegistry } from "./credential-adapter.ts";
import type { ServiceFrontSeam, ServiceUser } from "./launch-plan.ts";
import type { ServiceUserRead } from "./owner-chain.ts";
import {
  type AbsolutePath,
  type PolicyDigest,
  requireAbsolutePath,
  type SafeEnvVarName,
} from "./secret-references.ts";

export type HostSeam = {
  readonly userHome: AbsolutePath;
  readonly callerFolder: () => string;
  readonly environment: Readonly<Record<string, string | undefined>>;
  readonly uid: number;
  readonly ownerUidForPath: (path: string, statUid: number) => number;
  readonly chainTop: AbsolutePath;
  readonly platform: NodeJS.Platform;
  readonly now?: () => number;
  readonly epochSeconds: () => number;
  readonly readServiceUser?: (
    serviceUser: ServiceUser,
  ) => Promise<ServiceUserRead>;
};

export type BuildSettings = {
  readonly policyPath: AbsolutePath;
  readonly stateRoot: AbsolutePath;
  readonly adapters: AdapterRegistry;
  readonly host: HostSeam;
  readonly policyMode?: "root-chain" | "direct-live-fixture" | "linux-broker";
  readonly expectedPolicyDigest?: PolicyDigest;
  readonly expectedPolicyGid?: number;
  readonly runnerUser?: { readonly uid: number; readonly gid: number };
  readonly programsAddon?: RunAddon<ProgramsCapability>;
  readonly shutdownSignal?: AbortSignal;
  readonly serviceFront?: ServiceFrontSeam;
  readonly serviceFolders?: ServiceFolders;
};

export type ServiceFolders = {
  readonly log: AbsolutePath;
  readonly run: AbsolutePath;
  readonly state: AbsolutePath;
  readonly readiness?: AbsolutePath;
  readonly units?: AbsolutePath;
  readonly logRotation?: AbsolutePath;
  readonly frontPath?: AbsolutePath;
};

export function buildChildEnvironment(
  userHome: AbsolutePath,
  delivered: readonly {
    readonly variable: SafeEnvVarName;
    readonly value: string;
  }[] = [],
): Readonly<Record<string, string>> {
  const base: Record<string, string> = {
    PATH: [join("/", "usr", "bin"), join("/", "bin")].join(":"),
    LANG: "C",
    HOME: userHome.value,
  };
  for (const entry of delivered) {
    base[entry.variable.value] = entry.value;
  }
  return Object.freeze(base);
}

export function checkLaunchTarget(
  executablePath: string,
  workingFolderPath: string,
): boolean {
  try {
    if (!statSync(executablePath).isFile()) return false;
    accessSync(executablePath, constants.X_OK);
    if (!statSync(workingFolderPath).isDirectory()) return false;
    accessSync(workingFolderPath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

type ProgramOutcome =
  | { readonly kind: "exited"; readonly exitCode: number }
  | {
      readonly kind: "signaled";
      readonly signal: NodeJS.Signals | number;
    }
  | { readonly kind: "timed-out" }
  | { readonly kind: "launch-unavailable" };

export function readProgramOutcome(
  result: ProgramResult,
  signal: AbortSignal,
): ProgramOutcome {
  const details = programDetails(result);
  if (signal.aborted || details?.timedOut === true) {
    return { kind: "timed-out" };
  }
  if (details === undefined) {
    return { kind: "launch-unavailable" };
  }
  if (!result.terminationConfirmed) {
    return { kind: "timed-out" };
  }
  if (details.signal !== null) {
    return { kind: "signaled", signal: details.signal };
  }
  if (result.exitCode !== null) {
    return { kind: "exited", exitCode: result.exitCode };
  }
  return { kind: "launch-unavailable" };
}

export function checkProgramResult(
  result: ProgramResult,
  signal: AbortSignal,
): boolean {
  const details = programDetails(result);
  return (
    !signal.aborted &&
    result.exitCode !== null &&
    result.terminationConfirmed &&
    details !== undefined &&
    !details.timedOut
  );
}

export function checkProgramTimeout(
  result: ProgramResult,
  signal: AbortSignal,
): boolean {
  const details = programDetails(result);
  if (signal.aborted || details?.timedOut === true) {
    return true;
  }
  return result.exitCode !== null && !result.terminationConfirmed;
}

export function buildHostSeam(): HostSeam {
  const info = userInfo();
  return {
    userHome: requireAbsolutePath(info.homedir, "userHome"),
    callerFolder: () => process.cwd(),
    environment: process.env,
    uid: info.uid,
    ownerUidForPath: (_path: string, statUid: number): number => statUid,
    chainTop: requireAbsolutePath("/", "chainTop"),
    platform: process.platform,
    now: () => performance.now(),
    epochSeconds: () => Math.floor(Date.now() / 1_000),
  };
}
