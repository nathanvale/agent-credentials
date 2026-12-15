import type { ProgramsCapability } from "agent-cli-kernel";
import type {
  CredentialAdapter,
  OpVerifier,
  OpVerifierCheck,
  ReadKeychainSecret,
  ReferenceReadiness,
  ScopeReadiness,
  SecretRead,
  SecretScopeSettings,
  TokenSource,
} from "../shared/credential-adapter.ts";
import { buildChildEnvironment, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  type Milliseconds,
  type SecretReference,
} from "../shared/secret-references.ts";
import { readTokenSecretFile } from "../shared/token-secret-file.ts";
import {
  type OpRunCheck,
  readOnePasswordScopeReference,
  readOpMilliseconds,
  readOpReadiness,
  readOpSecret,
  runOp,
} from "./one-password-cli.ts";

const tokenOutputLimitBytes = 16_384;

function opEnvironment(
  userHome: AbsolutePath,
  token: string,
): Readonly<Record<string, string>> {
  return Object.freeze({
    ...buildChildEnvironment(userHome),
    OP_SERVICE_ACCOUNT_TOKEN: token,
  });
}

function readTokenFile(
  path: AbsolutePath,
  host: Pick<HostSeam, "uid" | "ownerUidForPath">,
): string | undefined {
  const result = readTokenSecretFile({
    filePath: path,
    host,
    maxBytes: tokenOutputLimitBytes,
  });
  return result.ok ? result.token : undefined;
}

async function readSecretWithTimeout(
  operation: Promise<string | null>,
  timeoutMilliseconds: number,
): Promise<string | null | undefined> {
  if (timeoutMilliseconds <= 0) return undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<string | null | undefined>((resolve) => {
      let settled = false;
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        resolve(undefined);
      }, timeoutMilliseconds);
      timer.unref();
      void operation.then(
        (value) => {
          if (settled) return;
          settled = true;
          resolve(value);
        },
        () => {
          if (settled) return;
          settled = true;
          resolve(undefined);
        },
      );
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function readKeychainToken(input: {
  readonly service: string;
  readonly account: string;
  readonly platform: NodeJS.Platform;
  readonly readKeychainSecret: ReadKeychainSecret | undefined;
  readonly timeoutMilliseconds: number;
  readonly cache: Map<string, string>;
  readonly keychain: "login" | "system";
}): Promise<string | undefined> {
  if (input.platform !== "darwin") return undefined;
  if (input.readKeychainSecret === undefined) return undefined;
  const cacheKey = JSON.stringify([
    input.keychain,
    input.service,
    input.account,
  ]);
  const cached = input.cache.get(cacheKey);
  if (cached !== undefined) {
    return cached;
  }
  if (
    input.service.length === 0 ||
    input.service.includes("\0") ||
    input.account.length === 0 ||
    input.account.includes("\0")
  ) {
    return undefined;
  }
  const rawToken = await readSecretWithTimeout(
    Promise.resolve().then(
      () =>
        input.readKeychainSecret?.({
          service: { value: input.service },
          account: { value: input.account },
          timeoutMilliseconds: input.timeoutMilliseconds,
          maxBytes: tokenOutputLimitBytes,
        }) ?? Promise.resolve(null),
    ),
    input.timeoutMilliseconds,
  );
  let resolved: string | undefined;
  if (
    typeof rawToken === "string" &&
    Buffer.byteLength(rawToken, "utf8") <= tokenOutputLimitBytes
  ) {
    const trimmed = rawToken.replace(/\r?\n$/, "");
    if (trimmed.length > 0) {
      resolved = trimmed;
    }
  }
  if (resolved !== undefined) {
    input.cache.set(cacheKey, resolved);
  }
  return resolved;
}

async function readToken(input: {
  readonly tokenSource: TokenSource;
  readonly host: Pick<HostSeam, "uid" | "ownerUidForPath">;
  readonly platform: NodeJS.Platform;
  readonly readKeychainSecret: ReadKeychainSecret | undefined;
  readonly readSystemKeychainSecret: ReadKeychainSecret | undefined;
  readonly timeoutMilliseconds: number;
  readonly cache: Map<string, string>;
}): Promise<string | undefined> {
  switch (input.tokenSource.kind) {
    case "host-secret-file":
      return readTokenFile(input.tokenSource.path, input.host);
    case "macos-keychain":
      return await readKeychainToken({
        service: input.tokenSource.service,
        account: input.tokenSource.account,
        platform: input.platform,
        readKeychainSecret: input.readKeychainSecret,
        timeoutMilliseconds: input.timeoutMilliseconds,
        cache: input.cache,
        keychain: "login",
      });
    case "macos-system-keychain":
      return await readKeychainToken({
        service: input.tokenSource.service,
        account: input.tokenSource.account,
        platform: input.platform,
        readKeychainSecret: input.readSystemKeychainSecret,
        timeoutMilliseconds: input.timeoutMilliseconds,
        cache: input.cache,
        keychain: "system",
      });
    default: {
      const unhandled: never = input.tokenSource;
      throw new Error(`Unhandled token source: ${String(unhandled)}`);
    }
  }
}

function splitRemainingMilliseconds(
  remainingMilliseconds: number,
  maxTimeoutMs: number,
  maxShutdownMs: number,
):
  | {
      readonly timeoutMilliseconds: number;
      readonly shutdownMilliseconds: number;
    }
  | undefined {
  if (remainingMilliseconds < 2) return undefined;
  if (remainingMilliseconds <= maxShutdownMs) {
    const shutdownMilliseconds = Math.floor(remainingMilliseconds / 2);
    return {
      timeoutMilliseconds: remainingMilliseconds - shutdownMilliseconds,
      shutdownMilliseconds,
    };
  }
  const shutdownMilliseconds = maxShutdownMs;
  const timeoutMilliseconds = Math.min(
    maxTimeoutMs,
    remainingMilliseconds - shutdownMilliseconds,
  );
  if (timeoutMilliseconds < 1) return undefined;
  return { timeoutMilliseconds, shutdownMilliseconds };
}

export function buildServiceAccountAdapter(settings: {
  readonly opPath: AbsolutePath;
  readonly opVerifier: OpVerifier;
  readonly userHome: AbsolutePath;
  readonly host: Pick<HostSeam, "uid" | "ownerUidForPath">;
  readonly platform?: NodeJS.Platform;
  readonly readKeychainSecret?: ReadKeychainSecret;
  readonly readSystemKeychainSecret?: ReadKeychainSecret;
  readonly helperTimeoutMilliseconds?: Milliseconds;
  readonly now?: () => number;
}): Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }> {
  const timing = readOpMilliseconds(settings.helperTimeoutMilliseconds);
  const now = settings.now ?? ((): number => performance.now());
  const platform = settings.platform ?? process.platform;
  const keychainTokenCache = new Map<string, string>();

  const runAuthorizedOp = async (
    scopeSettings: SecretScopeSettings,
    args: readonly string[],
    programs: ProgramsCapability,
    limit?: { readonly remainingMilliseconds: number },
  ): Promise<OpRunCheck> => {
    if (scopeSettings.adapter !== "service-account")
      return { ok: false, reason: "adapter-mismatch" };
    const totalMilliseconds = Math.min(
      timing.totalMilliseconds,
      limit?.remainingMilliseconds ?? timing.totalMilliseconds,
    );
    const deadlineMs = now() + totalMilliseconds;
    const token = await readToken({
      tokenSource: scopeSettings.tokenSource,
      host: settings.host,
      platform,
      readKeychainSecret: settings.readKeychainSecret,
      readSystemKeychainSecret: settings.readSystemKeychainSecret,
      timeoutMilliseconds: Math.min(
        timing.timeoutMilliseconds,
        totalMilliseconds,
      ),
      cache: keychainTokenCache,
    });
    if (token === undefined) return { ok: false, reason: "token-unavailable" };
    const remainingMilliseconds = Math.floor(deadlineMs - now());
    const opTiming = splitRemainingMilliseconds(
      remainingMilliseconds,
      timing.timeoutMilliseconds,
      timing.shutdownMilliseconds,
    );
    if (opTiming === undefined) return { ok: false, reason: "op-terminated" };
    return await runOp({
      opPath: settings.opPath,
      args,
      environment: opEnvironment(settings.userHome, token),
      programs,
      timeoutMilliseconds: opTiming.timeoutMilliseconds,
      shutdownMilliseconds: opTiming.shutdownMilliseconds,
    });
  };

  return {
    name: "service-account",
    opPath: settings.opPath,
    reportsMissingOnCheck: true,
    verify: (programs: ProgramsCapability): Promise<OpVerifierCheck> =>
      settings.opVerifier(settings.opPath, programs),
    validateSecretReference: (
      reference: string,
      scopeSettings: SecretScopeSettings,
    ): SecretReference | undefined => {
      if (scopeSettings.adapter !== "service-account") return undefined;
      return readOnePasswordScopeReference(reference, scopeSettings.vaultId)
        ?.reference;
    },
    checkScope: async (
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
    ): Promise<ScopeReadiness> => {
      if (scopeSettings.adapter !== "service-account")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const ran = await runAuthorizedOp(
        scopeSettings,
        ["vault", "get", scopeSettings.vaultId.value],
        programs,
      );
      if (!ran.ok) return { kind: "unavailable", reason: ran.reason };
      if (ran.result.exitCode !== 0)
        return { kind: "unavailable", reason: "op-vault-unavailable" };
      return { kind: "ready" };
    },
    checkReference: async (
      reference: SecretReference,
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
    ): Promise<ReferenceReadiness> => {
      if (scopeSettings.adapter !== "service-account")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const parsed = readOnePasswordScopeReference(
        reference.value,
        scopeSettings.vaultId,
      );
      if (parsed === undefined)
        return { kind: "unavailable", reason: "reference-invalid" };
      const ran = await runAuthorizedOp(
        scopeSettings,
        [
          "item",
          "get",
          parsed.itemId.value,
          "--vault",
          parsed.vaultId.value,
          "--fields",
          `label=${parsed.field}`,
        ],
        programs,
      );
      if (!ran.ok) return { kind: "unavailable", reason: ran.reason };
      if (ran.result.exitCode !== 0) return readOpReadiness(ran.result.stderr);
      return { kind: "ready" };
    },
    readSecret: async (
      reference: SecretReference,
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
      limit?: { readonly remainingMilliseconds: number },
    ): Promise<SecretRead> => {
      const ran = await runAuthorizedOp(
        scopeSettings,
        ["read", reference.value],
        programs,
        limit,
      );
      return readOpSecret(ran);
    },
    clearTokenCache: (): void => {
      keychainTokenCache.clear();
    },
  };
}
