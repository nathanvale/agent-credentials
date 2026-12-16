import { accessSync, constants } from "node:fs";
import { join } from "node:path";
import {
  boundary,
  type ProgramResult,
  type ProgramsCapability,
} from "agent-cli-kernel";
import { secrets } from "bun";
import type {
  CheckKeychainSecret,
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
import type { KeychainPipe } from "./keychain-pipe.ts";

const defaultSecurityTimeoutMilliseconds = 12_000;
const defaultSecurityShutdownMilliseconds = 2_000;
const defaultKeychainReadTimeoutMilliseconds = 14_000;
const maxKeychainStallMilliseconds = 15_000;
const securityOutputLimitBytes = 65_536;
const keychainItemNotFoundExitCode = 44;
const defaultSecurityExecutablePath = join("/", "usr", "bin", "security");
const scopeReadinessAccount = ".scope-readiness";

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

function wrapSecretValue(value: string | null): SecretRead {
  if (value === null) return { kind: "missing" };
  if (value.length === 0) {
    return { kind: "unavailable", reason: "keychain-empty-secret" };
  }
  if (Buffer.byteLength(value, "utf8") > securityOutputLimitBytes) {
    return { kind: "unavailable", reason: "keychain-unavailable" };
  }
  return { kind: "secret", secret: new ReadOnceSecret(value) };
}

async function readSecretFromPipe(input: {
  readonly pipe: KeychainPipe;
  readonly service: KeychainService;
  readonly account: KeychainAccount;
  readonly timeoutMilliseconds: number;
  readonly platform: NodeJS.Platform;
}): Promise<SecretRead> {
  if (input.platform !== "darwin") {
    return { kind: "unavailable", reason: "keychain-unavailable" };
  }
  const piped = await input.pipe.readSecret({
    service: input.service.value,
    account: input.account.value,
    timeoutMilliseconds: input.timeoutMilliseconds,
    maxBytes: securityOutputLimitBytes,
  });
  if (piped.kind === "missing") return { kind: "missing" };
  if (piped.kind === "unavailable") return piped;
  return wrapSecretValue(piped.value);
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
  readonly checkKeychainSecret?: CheckKeychainSecret;
  readonly keychainPipe?: KeychainPipe;
  readonly platform?: NodeJS.Platform;
  readonly helperTimeoutMilliseconds?: Milliseconds;
}): Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }> {
  const timing = readKeychainMilliseconds(settings.helperTimeoutMilliseconds);
  const environment = buildChildEnvironment(settings.userHome);
  const platform = settings.platform ?? process.platform;
  const hasCustomSecretReader = settings.readKeychainSecret !== undefined;
  const readKeychainValue =
    settings.readKeychainSecret ?? defaultReadKeychainSecret;
  const usesSystemSecurity =
    settings.securityPath.value === defaultSecurityExecutablePath;

  return {
    name: "keychain",
    reportsMissingOnCheck: true,
    verify: (programs: ProgramsCapability): Promise<OpVerifierCheck> => {
      if (settings.securityVerifier !== undefined) {
        return settings.securityVerifier(settings.securityPath, programs);
      }
      if (
        settings.keychainPipe !== undefined ||
        settings.checkKeychainSecret !== undefined
      ) {
        return Promise.resolve(
          platform === "darwin" || settings.checkKeychainSecret !== undefined
            ? { ok: true }
            : { ok: false, reason: "keychain-unavailable" },
        );
      }
      if (platform !== "darwin" && usesSystemSecurity) {
        return Promise.resolve({ ok: false, reason: "security-unavailable" });
      }
      return Promise.resolve(verifySecurityExecutable(settings.securityPath));
    },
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
      if (settings.keychainPipe !== undefined) {
        if (platform !== "darwin") {
          return { kind: "unavailable", reason: "keychain-unavailable" };
        }
        const probed = await settings.keychainPipe.probeSecret({
          service: scopeSettings.service.value,
          account: scopeReadinessAccount,
          timeoutMilliseconds: timing.readTimeoutMilliseconds,
        });
        if (probed.kind === "ready" || probed.kind === "missing") {
          return { kind: "ready" };
        }
        return { kind: "unavailable", reason: probed.reason };
      }
      if (platform !== "darwin" && usesSystemSecurity) {
        return { kind: "unavailable", reason: "keychain-unavailable" };
      }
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
      if (settings.checkKeychainSecret !== undefined) {
        try {
          return await settings.checkKeychainSecret({
            service: parsed.service,
            account: parsed.account,
            timeoutMilliseconds: timing.readTimeoutMilliseconds,
          });
        } catch {
          return { kind: "unavailable", reason: "keychain-unavailable" };
        }
      }
      if (settings.keychainPipe !== undefined) {
        if (platform !== "darwin") {
          return { kind: "unavailable", reason: "keychain-unavailable" };
        }
        return await settings.keychainPipe.probeSecret({
          service: parsed.service.value,
          account: parsed.account.value,
          timeoutMilliseconds: timing.readTimeoutMilliseconds,
        });
      }
      if (platform !== "darwin" && usesSystemSecurity) {
        return { kind: "unavailable", reason: "keychain-unavailable" };
      }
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
      _programs: ProgramsCapability,
      limit?: { readonly remainingMilliseconds: number },
    ): Promise<SecretRead> => {
      if (scopeSettings.adapter !== "keychain")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const readTimeoutMilliseconds = Math.min(
        timing.readTimeoutMilliseconds,
        limit?.remainingMilliseconds ?? timing.readTimeoutMilliseconds,
      );
      const parsed = readKeychainScopeReference(
        reference.value,
        scopeSettings.service,
      );
      if (parsed === undefined)
        return { kind: "unavailable", reason: "reference-invalid" };
      if (settings.keychainPipe !== undefined && !hasCustomSecretReader) {
        return await readSecretFromPipe({
          pipe: settings.keychainPipe,
          service: parsed.service,
          account: parsed.account,
          timeoutMilliseconds: readTimeoutMilliseconds,
          platform,
        });
      }
      if (platform !== "darwin" && !hasCustomSecretReader) {
        return { kind: "unavailable", reason: "keychain-unavailable" };
      }
      const outcome = await readWithTimeout(
        Promise.resolve().then(() =>
          readKeychainValue({
            service: parsed.service,
            account: parsed.account,
            timeoutMilliseconds: readTimeoutMilliseconds,
            maxBytes: securityOutputLimitBytes,
          }),
        ),
        readTimeoutMilliseconds,
      );
      if (outcome.kind === "timed-out")
        return { kind: "unavailable", reason: "keychain-timeout" };
      if (outcome.kind === "failed")
        return { kind: "unavailable", reason: "keychain-unavailable" };
      return wrapSecretValue(outcome.value);
    },
  };
}
