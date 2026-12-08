import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { boundary, type ProgramsCapability } from "agent-cli-kernel";
import type {
  CredentialAdapter,
  OpVerifier,
  OpVerifierCheck,
  SecretRead,
  SecretScopeSettings,
  TokenSource,
} from "../shared/credential-adapter.ts";
import { buildChildEnvironment } from "../shared/host-seam.ts";
import { ReadOnceSecret } from "../shared/read-once-secret.ts";
import {
  type AbsolutePath,
  readOnePasswordSecretReference,
  type SecretReference,
} from "../shared/secret-references.ts";

const helperTimeoutMilliseconds = 15_000;
const helperShutdownMilliseconds = 1_000;
const helperOutputLimitBytes = 65_536;
const tokenOutputLimitBytes = 16_384;
const onePasswordRequirement =
  '=identifier "com.1password.op" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "2BUA8C4S2C"';
const missingItemPattern =
  /isn't an item|could not be found|not found|does not exist/i;

function opEnvironment(
  userHome: string,
  token: string,
): Readonly<Record<string, string>> {
  return Object.freeze({
    ...buildChildEnvironment(userHome),
    OP_SERVICE_ACCOUNT_TOKEN: token,
  });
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
        environment: buildChildEnvironment("/"),
        timeoutMilliseconds: helperTimeoutMilliseconds,
        outputLimitBytes: tokenOutputLimitBytes,
        shutdownMilliseconds: helperShutdownMilliseconds,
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

function readTokenFile(path: AbsolutePath): string | undefined {
  try {
    const stat = lstatSync(path.value);
    if (!stat.isFile() || stat.isSymbolicLink()) return undefined;
    if (realpathSync.native(path.value) !== path.value) return undefined;
    const raw = readFileSync(path.value, "utf8");
    const trimmed = raw.replace(/\r?\n$/, "");
    return trimmed.length > 0 ? trimmed : undefined;
  } catch {
    return undefined;
  }
}

async function readKeychainToken(
  service: string,
  account: string,
  userHome: string,
  programs: ProgramsCapability,
): Promise<string | undefined> {
  const securityPath = join("/", "usr", "bin", "security");
  try {
    const result = await programs.inspect({
      executable: boundary.path(securityPath),
      args: ["find-generic-password", "-w", "-s", service, "-a", account],
      workingFolder: boundary.path("/"),
      environment: buildChildEnvironment(userHome),
      timeoutMilliseconds: helperTimeoutMilliseconds,
      outputLimitBytes: tokenOutputLimitBytes,
      shutdownMilliseconds: helperShutdownMilliseconds,
    });
    if (
      !result.terminationConfirmed ||
      result.outputTruncated ||
      result.exitCode !== 0
    )
      return undefined;
    const trimmed = result.stdout.replace(/\r?\n$/, "");
    return trimmed.length > 0 ? trimmed : undefined;
  } catch {
    return undefined;
  }
}

async function readToken(
  tokenSource: TokenSource,
  userHome: string,
  programs: ProgramsCapability,
): Promise<string | undefined> {
  switch (tokenSource.kind) {
    case "host-secret-file":
      return readTokenFile(tokenSource.path);
    case "macos-keychain":
      return await readKeychainToken(
        tokenSource.service,
        tokenSource.account,
        userHome,
        programs,
      );
    default: {
      const unhandled: never = tokenSource;
      throw new Error(`Unhandled token source: ${String(unhandled)}`);
    }
  }
}

export function buildServiceAccountAdapter(settings: {
  readonly opPath: AbsolutePath;
  readonly userHome: string;
}): CredentialAdapter {
  return {
    name: "service-account",
    requiresOpVerifier: true,
    validateSecretReference: (reference: string): SecretReference | undefined =>
      readOnePasswordSecretReference(reference)?.reference,
    readSecret: async (
      reference: SecretReference,
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
    ): Promise<SecretRead> => {
      if (scopeSettings.tokenSource === undefined)
        return { kind: "unavailable", reason: "token-source-missing" };
      const token = await readToken(
        scopeSettings.tokenSource,
        settings.userHome,
        programs,
      );
      if (token === undefined)
        return { kind: "unavailable", reason: "token-unavailable" };

      try {
        const result = await programs.inspect({
          executable: boundary.path(settings.opPath.value),
          args: ["read", reference.value],
          workingFolder: boundary.path("/"),
          environment: opEnvironment(settings.userHome, token),
          timeoutMilliseconds: helperTimeoutMilliseconds,
          outputLimitBytes: helperOutputLimitBytes,
          shutdownMilliseconds: helperShutdownMilliseconds,
        });
        if (result.outputTruncated)
          return { kind: "unavailable", reason: "op-output-truncated" };
        if (!result.terminationConfirmed || result.exitCode === null)
          return { kind: "unavailable", reason: "op-terminated" };
        if (result.exitCode !== 0) {
          if (missingItemPattern.test(result.stderr))
            return { kind: "missing" };
          return { kind: "unavailable", reason: "op-failed" };
        }
        const secretValue = result.stdout.endsWith("\n")
          ? result.stdout.slice(0, -1)
          : result.stdout;
        if (secretValue.length === 0)
          return { kind: "unavailable", reason: "op-empty-secret" };
        return {
          kind: "secret",
          secret: new ReadOnceSecret(secretValue),
        };
      } catch {
        return { kind: "unavailable", reason: "op-launch-failed" };
      }
    },
  };
}
