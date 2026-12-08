import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  boundary,
  type ProgramResult,
  type ProgramsCapability,
} from "agent-cli-kernel";
import type {
  OpVerifier,
  OpVerifierCheck,
  SecretRead,
} from "../shared/credential-adapter.ts";
import { buildChildEnvironment } from "../shared/host-seam.ts";
import { ReadOnceSecret } from "../shared/read-once-secret.ts";
import {
  type AbsolutePath,
  type Milliseconds,
  type OnePasswordId,
  readOnePasswordSecretReference,
  requireAbsolutePath,
} from "../shared/secret-references.ts";

const defaultTimeoutMilliseconds = 12_000;
const defaultShutdownMilliseconds = 2_000;
const maxStallMilliseconds = 15_000;
const opOutputLimitBytes = 65_536;
const codesignOutputLimitBytes = 16_384;

const rootAbsolutePath = requireAbsolutePath("/", "root");
const onePasswordRequirement =
  '=identifier "com.1password.op" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "2BUA8C4S2C"';
const scopeNotFoundPattern =
  /isn't a vault|\bvault\b.*(?:not found|could not be found|does not exist)|\baccount\b.*(?:not found|could not be found|does not exist)/i;
const missingItemPattern =
  /isn't an item|isn't a field|could not find item|\bitem\b.*(?:not found|could not be found|does not exist)/i;

export type OpRunCheck =
  | { readonly ok: true; readonly result: ProgramResult }
  | { readonly ok: false; readonly reason: string };

export function readOpMilliseconds(requested?: Milliseconds): {
  readonly timeoutMilliseconds: number;
  readonly shutdownMilliseconds: number;
  readonly totalMilliseconds: number;
} {
  const maxTimeoutMilliseconds =
    maxStallMilliseconds - defaultShutdownMilliseconds;
  const timeoutMilliseconds = Math.min(
    requested?.value ?? defaultTimeoutMilliseconds,
    maxTimeoutMilliseconds,
  );
  return {
    timeoutMilliseconds,
    shutdownMilliseconds: defaultShutdownMilliseconds,
    totalMilliseconds: timeoutMilliseconds + defaultShutdownMilliseconds,
  };
}

export function readOpReadiness(
  stderr: string,
):
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable"; readonly reason: string } {
  if (scopeNotFoundPattern.test(stderr)) {
    return { kind: "unavailable", reason: "op-scope-not-found" };
  }
  if (missingItemPattern.test(stderr)) {
    return { kind: "missing" };
  }
  return { kind: "unavailable", reason: "op-failed" };
}

export function buildCodesignVerifier(): OpVerifier {
  const codesignPath = join("/", "usr", "bin", "codesign");
  return async (
    opPath: AbsolutePath,
    programs: ProgramsCapability,
  ): Promise<OpVerifierCheck> => {
    try {
      const result = await programs.inspect({
        executable: boundary.path(codesignPath),
        args: [
          "--verify",
          "--strict",
          "--test-requirement",
          onePasswordRequirement,
          opPath.value,
        ],
        workingFolder: boundary.path("/"),
        environment: buildChildEnvironment(rootAbsolutePath),
        timeoutMilliseconds: defaultTimeoutMilliseconds,
        outputLimitBytes: codesignOutputLimitBytes,
        shutdownMilliseconds: defaultShutdownMilliseconds,
      });
      if (
        result.terminationConfirmed &&
        !result.outputTruncated &&
        result.exitCode === 0
      )
        return { ok: true };
      return { ok: false, reason: "codesign-failed" };
    } catch {
      return { ok: false, reason: "codesign-unavailable" };
    }
  };
}

export function buildSha256Verifier(expectedSha256: string): OpVerifier {
  return (opPath: AbsolutePath): Promise<OpVerifierCheck> => {
    try {
      const bytes = readFileSync(opPath.value);
      const actual = createHash("sha256").update(bytes).digest("hex");
      if (actual === expectedSha256) return Promise.resolve({ ok: true });
      return Promise.resolve({ ok: false, reason: "sha256-mismatch" });
    } catch {
      return Promise.resolve({ ok: false, reason: "op-unreadable" });
    }
  };
}

export async function runOp(input: {
  readonly opPath: AbsolutePath;
  readonly args: readonly string[];
  readonly environment: Readonly<Record<string, string>>;
  readonly programs: ProgramsCapability;
  readonly timeoutMilliseconds: number;
  readonly shutdownMilliseconds: number;
}): Promise<OpRunCheck> {
  try {
    const result = await input.programs.inspect({
      executable: boundary.path(input.opPath.value),
      args: input.args,
      workingFolder: boundary.path("/"),
      environment: input.environment,
      timeoutMilliseconds: input.timeoutMilliseconds,
      outputLimitBytes: opOutputLimitBytes,
      shutdownMilliseconds: input.shutdownMilliseconds,
    });
    if (result.outputTruncated)
      return { ok: false, reason: "op-output-truncated" };
    if (!result.terminationConfirmed || result.exitCode === null)
      return { ok: false, reason: "op-terminated" };
    return { ok: true, result };
  } catch {
    return { ok: false, reason: "op-launch-failed" };
  }
}

export function readOnePasswordScopeReference(
  reference: string,
  expectedVaultId: OnePasswordId,
): ReturnType<typeof readOnePasswordSecretReference> {
  const parsed = readOnePasswordSecretReference(reference);
  if (parsed === undefined || parsed.vaultId.value !== expectedVaultId.value)
    return undefined;
  return parsed;
}

export function readOpSecret(ran: OpRunCheck): SecretRead {
  if (!ran.ok) return { kind: "unavailable", reason: ran.reason };
  if (ran.result.exitCode !== 0) return readOpReadiness(ran.result.stderr);
  const secretValue = ran.result.stdout.endsWith("\n")
    ? ran.result.stdout.slice(0, -1)
    : ran.result.stdout;
  if (secretValue.length === 0)
    return { kind: "unavailable", reason: "op-empty-secret" };
  return {
    kind: "secret",
    secret: new ReadOnceSecret(secretValue),
  };
}
