import { accessSync, constants } from "node:fs";
import {
  boundary,
  type ProgramResult,
  type ProgramsCapability,
} from "agent-cli-kernel";
import { secrets } from "bun";
import type {
  CredentialAdapter,
  OpVerifier,
  OpVerifierCheck,
  ReadKeychainSecret,
  ReferenceReadiness,
  ScopeReadiness,
  SecretRead,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import { buildChildEnvironment } from "../shared/host-seam.ts";
import { ReadOnceSecret } from "../shared/read-once-secret.ts";
import {
  type AbsolutePath,
  type KeychainAccount,
  type KeychainService,
  type Milliseconds,
  readKeychainSecretReference,
  type SecretReference,
} from "../shared/secret-references.ts";

const defaultSecurityTimeoutMilliseconds = 12_000;
const defaultSecurityShutdownMilliseconds = 2_000;
const defaultKeychainReadTimeoutMilliseconds = 14_000;
const maxKeychainStallMilliseconds = 15_000;
const securityOutputLimitBytes = 65_536;
const keychainItemNotFoundExitCode = 44;

type SecurityRunCheck =
  | { readonly ok: true; readonly result: ProgramResult }
  | { readonly ok: false; readonly reason: string };

type TimedKeychainRead =
  | { readonly kind: "resolved"; readonly value: string | null }
  | { readonly kind: "timed-out" }
  | { readonly kind: "failed" };

export function readKeychainMilliseconds(requested?: Milliseconds): {
  readonly timeoutMilliseconds: number;
  readonly shutdownMilliseconds: number;
  readonly totalMilliseconds: number;
  readonly readTimeoutMilliseconds: number;
} {
  const maxSecurityTimeoutMilliseconds =
    maxKeychainStallMilliseconds - defaultSecurityShutdownMilliseconds;
  const timeoutMilliseconds = Math.min(
    requested?.value ?? defaultSecurityTimeoutMilliseconds,
    maxSecurityTimeoutMilliseconds,
  );
  const readTimeoutMilliseconds = Math.min(
    requested?.value ?? defaultKeychainReadTimeoutMilliseconds,
    maxKeychainStallMilliseconds,
  );
  return {
    timeoutMilliseconds,
    shutdownMilliseconds: defaultSecurityShutdownMilliseconds,
    totalMilliseconds:
      timeoutMilliseconds + defaultSecurityShutdownMilliseconds,
    readTimeoutMilliseconds,
  };
}

function readKeychainScopeReference(
  reference: string,
  expectedService: KeychainService,
): ReturnType<typeof readKeychainSecretReference> {
  const parsed = readKeychainSecretReference(reference);
  if (parsed === undefined || parsed.service.value !== expectedService.value)
    return undefined;
  return parsed;
}

function verifySecurityExecutable(securityPath: AbsolutePath): OpVerifierCheck {
  try {
    accessSync(securityPath.value, constants.X_OK);
    return { ok: true };
  } catch {
    return { ok: false, reason: "security-unavailable" };
  }
}

async function runSecurity(input: {
  readonly securityPath: AbsolutePath;
  readonly args: readonly string[];
  readonly environment: Readonly<Record<string, string>>;
  readonly programs: ProgramsCapability;
  readonly timeoutMilliseconds: number;
  readonly shutdownMilliseconds: number;
}): Promise<SecurityRunCheck> {
  try {
    const result = await input.programs.inspect({
      executable: boundary.path(input.securityPath.value),
      args: input.args,
      workingFolder: boundary.path("/"),
      environment: input.environment,
      timeoutMilliseconds: input.timeoutMilliseconds,
      outputLimitBytes: securityOutputLimitBytes,
      shutdownMilliseconds: input.shutdownMilliseconds,
    });
    if (result.outputTruncated)
      return { ok: false, reason: "keychain-unavailable" };
    if (!result.terminationConfirmed || result.exitCode === null)
      return { ok: false, reason: "keychain-unavailable" };
    return { ok: true, result };
  } catch {
    return { ok: false, reason: "keychain-unavailable" };
  }
}

async function readWithTimeout(
  readPromise: Promise<string | null>,
  timeoutMilliseconds: number,
): Promise<TimedKeychainRead> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<TimedKeychainRead>((resolve) => {
      let settled = false;
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        resolve({ kind: "timed-out" });
      }, timeoutMilliseconds);
      void readPromise.then(
        (value) => {
          if (settled) return;
          settled = true;
          resolve({ kind: "resolved", value });
        },
        () => {
          if (settled) return;
          settled = true;
          resolve({ kind: "failed" });
        },
      );
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function defaultReadKeychainSecret(input: {
  readonly service: KeychainService;
  readonly account: KeychainAccount;
}): Promise<string | null> {
  return secrets.get({
    service: input.service.value,
    name: input.account.value,
  });
}

export function buildKeychainAdapter(settings: {
  readonly securityPath: AbsolutePath;
  readonly userHome: AbsolutePath;
  readonly securityVerifier?: OpVerifier;
  readonly readKeychainSecret?: ReadKeychainSecret;
  readonly helperTimeoutMilliseconds?: Milliseconds;
}): Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }> {
  const timing = readKeychainMilliseconds(settings.helperTimeoutMilliseconds);
  const environment = buildChildEnvironment(settings.userHome);
  const readKeychainValue =
    settings.readKeychainSecret ?? defaultReadKeychainSecret;

  return {
    name: "keychain",
    reportsMissingOnCheck: true,
    verify: (programs: ProgramsCapability): Promise<OpVerifierCheck> =>
      settings.securityVerifier === undefined
        ? Promise.resolve(verifySecurityExecutable(settings.securityPath))
        : settings.securityVerifier(settings.securityPath, programs),
    validateSecretReference: (
      reference: string,
      scopeSettings: SecretScopeSettings,
    ): SecretReference | undefined => {
      if (scopeSettings.adapter !== "keychain") return undefined;
      return readKeychainScopeReference(reference, scopeSettings.service)
        ?.reference;
    },
    checkScope: async (
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
    ): Promise<ScopeReadiness> => {
      if (scopeSettings.adapter !== "keychain")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const ran = await runSecurity({
        securityPath: settings.securityPath,
        args: ["find-generic-password", "-s", scopeSettings.service.value],
        environment,
        programs,
        timeoutMilliseconds: timing.timeoutMilliseconds,
        shutdownMilliseconds: timing.shutdownMilliseconds,
      });
      if (!ran.ok) return { kind: "unavailable", reason: ran.reason };
      if (
        ran.result.exitCode === 0 ||
        ran.result.exitCode === keychainItemNotFoundExitCode
      )
        return { kind: "ready" };
      return { kind: "unavailable", reason: "keychain-unavailable" };
    },
    checkReference: async (
      reference: SecretReference,
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
    ): Promise<ReferenceReadiness> => {
      if (scopeSettings.adapter !== "keychain")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const parsed = readKeychainScopeReference(
        reference.value,
        scopeSettings.service,
      );
      if (parsed === undefined)
        return { kind: "unavailable", reason: "reference-invalid" };
      const ran = await runSecurity({
        securityPath: settings.securityPath,
        args: [
          "find-generic-password",
          "-s",
          parsed.service.value,
          "-a",
          parsed.account.value,
        ],
        environment,
        programs,
        timeoutMilliseconds: timing.timeoutMilliseconds,
        shutdownMilliseconds: timing.shutdownMilliseconds,
      });
      if (!ran.ok) return { kind: "unavailable", reason: ran.reason };
      if (ran.result.exitCode === 0) return { kind: "ready" };
      if (ran.result.exitCode === keychainItemNotFoundExitCode)
        return { kind: "missing" };
      return { kind: "unavailable", reason: "keychain-unavailable" };
    },
    readSecret: async (
      reference: SecretReference,
      scopeSettings: SecretScopeSettings,
    ): Promise<SecretRead> => {
      if (scopeSettings.adapter !== "keychain")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const parsed = readKeychainScopeReference(
        reference.value,
        scopeSettings.service,
      );
      if (parsed === undefined)
        return { kind: "unavailable", reason: "reference-invalid" };
      const outcome = await readWithTimeout(
        Promise.resolve().then(() =>
          readKeychainValue({
            service: parsed.service,
            account: parsed.account,
          }),
        ),
        timing.readTimeoutMilliseconds,
      );
      if (outcome.kind === "timed-out")
        return { kind: "unavailable", reason: "keychain-timeout" };
      if (outcome.kind === "failed")
        return { kind: "unavailable", reason: "keychain-unavailable" };
      if (outcome.value === null) return { kind: "missing" };
      if (outcome.value.length === 0)
        return { kind: "unavailable", reason: "keychain-empty-secret" };
      return {
        kind: "secret",
        secret: new ReadOnceSecret(outcome.value),
      };
    },
  };
}
