import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { join } from "node:path";
import {
  boundary,
  type ProgramResult,
  type ProgramsCapability,
} from "agent-cli-kernel";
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
import { ReadOnceSecret } from "../shared/read-once-secret.ts";
import {
  type AbsolutePath,
  type Milliseconds,
  readOnePasswordSecretReference,
  requireAbsolutePath,
  type SecretReference,
} from "../shared/secret-references.ts";

const defaultHelperTimeoutMilliseconds = 12_000;
const defaultHelperShutdownMilliseconds = 2_000;
const helperOutputLimitBytes = 65_536;
const tokenOutputLimitBytes = 16_384;
const rootAbsolutePath = requireAbsolutePath("/", "root");
const onePasswordRequirement =
  '=identifier "com.1password.op" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "2BUA8C4S2C"';
const scopeNotFoundPattern =
  /isn't a vault|\bvault\b.*(?:not found|could not be found|does not exist)|\baccount\b.*(?:not found|could not be found|does not exist)/i;
const missingItemPattern =
  /isn't an item|isn't a field|could not find item|\bitem\b.*(?:not found|could not be found|does not exist)/i;

function opEnvironment(
  userHome: AbsolutePath,
  token: string,
): Readonly<Record<string, string>> {
  return Object.freeze({
    ...buildChildEnvironment(userHome),
    OP_SERVICE_ACCOUNT_TOKEN: token,
  });
}

function classifyOpFailure(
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
        timeoutMilliseconds: defaultHelperTimeoutMilliseconds,
        outputLimitBytes: tokenOutputLimitBytes,
        shutdownMilliseconds: defaultHelperShutdownMilliseconds,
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

type OpInspectOutcome =
  | { readonly ok: true; readonly result: ProgramResult }
  | { readonly ok: false; readonly reason: string };

async function runOpInspect(input: {
  readonly opPath: AbsolutePath;
  readonly args: readonly string[];
  readonly userHome: AbsolutePath;
  readonly token: string;
  readonly programs: ProgramsCapability;
  readonly timeoutMilliseconds: number;
  readonly shutdownMilliseconds: number;
}): Promise<OpInspectOutcome> {
  try {
    const result = await input.programs.inspect({
      executable: boundary.path(input.opPath.value),
      args: input.args,
      workingFolder: boundary.path("/"),
      environment: opEnvironment(input.userHome, input.token),
      timeoutMilliseconds: input.timeoutMilliseconds,
      outputLimitBytes: helperOutputLimitBytes,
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
}): CredentialAdapter {
  const timeoutMilliseconds =
    settings.helperTimeoutMilliseconds?.value ??
    defaultHelperTimeoutMilliseconds;
  const now = settings.now ?? ((): number => performance.now());

  const runAuthorizedOp = async (
    scopeSettings: SecretScopeSettings,
    args: readonly string[],
    programs: ProgramsCapability,
  ): Promise<OpInspectOutcome> => {
    if (scopeSettings.adapter !== "service-account")
      return { ok: false, reason: "adapter-mismatch" };
    const totalBudgetMs =
      timeoutMilliseconds + defaultHelperShutdownMilliseconds;
    const deadlineMs = now() + totalBudgetMs;
    const token = await readToken({
      tokenSource: scopeSettings.tokenSource,
      userHome: settings.userHome,
      hostUid: settings.hostUid,
      programs,
      timeoutMilliseconds,
      shutdownMilliseconds: defaultHelperShutdownMilliseconds,
    });
    if (token === undefined) return { ok: false, reason: "token-unavailable" };
    const remainingBudgetMs = Math.floor(deadlineMs - now());
    const opBudget = splitRemainingBudget(
      remainingBudgetMs,
      timeoutMilliseconds,
      defaultHelperShutdownMilliseconds,
    );
    if (opBudget === undefined) return { ok: false, reason: "op-terminated" };
    return await runOpInspect({
      opPath: settings.opPath,
      args,
      userHome: settings.userHome,
      token,
      programs,
      timeoutMilliseconds: opBudget.timeoutMilliseconds,
      shutdownMilliseconds: opBudget.shutdownMilliseconds,
    });
  };

  return {
    name: "service-account",
    verify: (programs: ProgramsCapability): Promise<OpVerifierCheck> =>
      settings.opVerifier(settings.opPath, programs),
    validateSecretReference: (
      reference: string,
      scopeSettings: SecretScopeSettings,
    ): SecretReference | undefined => {
      if (scopeSettings.adapter !== "service-account") return undefined;
      const parsed = readOnePasswordSecretReference(reference);
      if (
        parsed === undefined ||
        parsed.vaultId.value !== scopeSettings.vaultId.value
      )
        return undefined;
      return parsed.reference;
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
      const parsed = readOnePasswordSecretReference(reference.value);
      if (
        parsed === undefined ||
        parsed.vaultId.value !== scopeSettings.vaultId.value
      )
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
      if (ran.result.exitCode !== 0)
        return classifyOpFailure(ran.result.stderr);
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
      if (!ran.ok) return { kind: "unavailable", reason: ran.reason };
      if (ran.result.exitCode !== 0)
        return classifyOpFailure(ran.result.stderr);
      const secretValue = ran.result.stdout.endsWith("\n")
        ? ran.result.stdout.slice(0, -1)
        : ran.result.stdout;
      if (secretValue.length === 0)
        return { kind: "unavailable", reason: "op-empty-secret" };
      return {
        kind: "secret",
        secret: new ReadOnceSecret(secretValue),
      };
    },
  };
}
