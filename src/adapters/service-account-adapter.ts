import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { join } from "node:path";
import { boundary, type ProgramsCapability } from "agent-cli-kernel";
import type {
  CredentialAdapter,
  OpVerifier,
  OpVerifierCheck,
  ReferenceReadiness,
  ScopeReadiness,
  SecretRead,
  SecretScopeSettings,
  TokenSource,
} from "../shared/credential-adapter.ts";
import { buildChildEnvironment } from "../shared/host-seam.ts";
import type {
  AbsolutePath,
  Milliseconds,
  SecretReference,
} from "../shared/secret-references.ts";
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
  hostUid: number,
): string | undefined {
  try {
    if (realpathSync.native(path.value) !== path.value) return undefined;
    const fd = openSync(
      path.value,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.uid !== hostUid) return undefined;
      const mode = stat.mode & 0o777;
      if (mode !== 0o600 && mode !== 0o400) return undefined;
      const raw = new TextDecoder("utf-8", { fatal: true }).decode(
        readFileSync(fd),
      );
      const trimmed = raw.replace(/\r?\n$/, "");
      return trimmed.length > 0 ? trimmed : undefined;
    } finally {
      closeSync(fd);
    }
  } catch {
    return undefined;
  }
}

async function readKeychainToken(input: {
  readonly service: string;
  readonly account: string;
  readonly userHome: AbsolutePath;
  readonly programs: ProgramsCapability;
  readonly timeoutMilliseconds: number;
  readonly shutdownMilliseconds: number;
}): Promise<string | undefined> {
  const securityPath = join("/", "usr", "bin", "security");
  try {
    const result = await input.programs.inspect({
      executable: boundary.path(securityPath),
      args: [
        "find-generic-password",
        "-w",
        "-s",
        input.service,
        "-a",
        input.account,
      ],
      workingFolder: boundary.path("/"),
      environment: buildChildEnvironment(input.userHome),
      timeoutMilliseconds: input.timeoutMilliseconds,
      outputLimitBytes: tokenOutputLimitBytes,
      shutdownMilliseconds: input.shutdownMilliseconds,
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

async function readToken(input: {
  readonly tokenSource: TokenSource;
  readonly userHome: AbsolutePath;
  readonly hostUid: number;
  readonly programs: ProgramsCapability;
  readonly timeoutMilliseconds: number;
  readonly shutdownMilliseconds: number;
}): Promise<string | undefined> {
  switch (input.tokenSource.kind) {
    case "host-secret-file":
      return readTokenFile(input.tokenSource.path, input.hostUid);
    case "macos-keychain":
      return await readKeychainToken({
        service: input.tokenSource.service,
        account: input.tokenSource.account,
        userHome: input.userHome,
        programs: input.programs,
        timeoutMilliseconds: input.timeoutMilliseconds,
        shutdownMilliseconds: input.shutdownMilliseconds,
      });
    default: {
      const unhandled: never = input.tokenSource;
      throw new Error(`Unhandled token source: ${String(unhandled)}`);
    }
  }
}

function splitRemainingBudget(
  remainingBudgetMs: number,
  maxTimeoutMs: number,
  maxShutdownMs: number,
):
  | {
      readonly timeoutMilliseconds: number;
      readonly shutdownMilliseconds: number;
    }
  | undefined {
  if (remainingBudgetMs < 2) return undefined;
  if (remainingBudgetMs <= maxShutdownMs) {
    const shutdownMilliseconds = Math.floor(remainingBudgetMs / 2);
    return {
      timeoutMilliseconds: remainingBudgetMs - shutdownMilliseconds,
      shutdownMilliseconds,
    };
  }
  const shutdownMilliseconds = maxShutdownMs;
  const timeoutMilliseconds = Math.min(
    maxTimeoutMs,
    remainingBudgetMs - shutdownMilliseconds,
  );
  if (timeoutMilliseconds < 1) return undefined;
  return { timeoutMilliseconds, shutdownMilliseconds };
}

export function buildServiceAccountAdapter(settings: {
  readonly opPath: AbsolutePath;
  readonly opVerifier: OpVerifier;
  readonly userHome: AbsolutePath;
  readonly hostUid: number;
  readonly helperTimeoutMilliseconds?: Milliseconds;
  readonly now?: () => number;
}): Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }> {
  const timing = readOpMilliseconds(settings.helperTimeoutMilliseconds);
  const now = settings.now ?? ((): number => performance.now());

  const runAuthorizedOp = async (
    scopeSettings: SecretScopeSettings,
    args: readonly string[],
    programs: ProgramsCapability,
  ): Promise<OpRunCheck> => {
    if (scopeSettings.adapter !== "service-account")
      return { ok: false, reason: "adapter-mismatch" };
    const deadlineMs = now() + timing.totalMilliseconds;
    const token = await readToken({
      tokenSource: scopeSettings.tokenSource,
      userHome: settings.userHome,
      hostUid: settings.hostUid,
      programs,
      timeoutMilliseconds: timing.timeoutMilliseconds,
      shutdownMilliseconds: timing.shutdownMilliseconds,
    });
    if (token === undefined) return { ok: false, reason: "token-unavailable" };
    const remainingBudgetMs = Math.floor(deadlineMs - now());
    const opBudget = splitRemainingBudget(
      remainingBudgetMs,
      timing.timeoutMilliseconds,
      timing.shutdownMilliseconds,
    );
    if (opBudget === undefined) return { ok: false, reason: "op-terminated" };
    return await runOp({
      opPath: settings.opPath,
      args,
      environment: opEnvironment(settings.userHome, token),
      programs,
      timeoutMilliseconds: opBudget.timeoutMilliseconds,
      shutdownMilliseconds: opBudget.shutdownMilliseconds,
    });
  };

  return {
    name: "service-account",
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
    ): Promise<SecretRead> => {
      const ran = await runAuthorizedOp(
        scopeSettings,
        ["read", reference.value],
        programs,
      );
      return readOpSecret(ran);
    },
  };
}
