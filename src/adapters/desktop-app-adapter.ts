import type { ProgramsCapability } from "agent-cli-kernel";
import type {
  CredentialAdapter,
  OpVerifier,
  OpVerifierCheck,
  ScopeReadiness,
  SecretRead,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import { buildChildEnvironment } from "../shared/host-seam.ts";
import type {
  AbsolutePath,
  Milliseconds,
  OnePasswordAccount,
  SecretReference,
} from "../shared/secret-references.ts";
import {
  readOnePasswordScopeReference,
  readOpMilliseconds,
  readOpSecret,
  runOp,
} from "./one-password-cli.ts";

const accountMatchFields = new Set([
  "account_uuid",
  "user_uuid",
  "shorthand",
  "url",
  "email",
]);

function hasDesktopAccountMatch(
  stdout: string,
  expectedAccount: string,
): boolean {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return false;
  }
  if (!Array.isArray(parsed)) return false;
  return parsed.some((entry: unknown) => {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry))
      return false;
    return Object.entries(entry).some(
      ([field, value]) =>
        accountMatchFields.has(field) && value === expectedAccount,
    );
  });
}

export function buildDesktopAppAdapter(settings: {
  readonly opPath: AbsolutePath;
  readonly opVerifier: OpVerifier;
  readonly userHome: AbsolutePath;
  readonly helperTimeoutMilliseconds?: Milliseconds;
}): Extract<CredentialAdapter, { readonly reportsMissingOnCheck: false }> {
  const timing = readOpMilliseconds(settings.helperTimeoutMilliseconds);
  const environment = buildChildEnvironment(settings.userHome);

  const checkDesktopAccount = async (
    account: OnePasswordAccount,
    programs: ProgramsCapability,
  ): Promise<ScopeReadiness> => {
    const ran = await runOp({
      opPath: settings.opPath,
      args: ["account", "list", "--format", "json"],
      environment,
      programs,
      timeoutMilliseconds: timing.timeoutMilliseconds,
      shutdownMilliseconds: timing.shutdownMilliseconds,
    });
    if (!ran.ok || ran.result.exitCode !== 0)
      return { kind: "unavailable", reason: "op-desktop-unavailable" };
    if (!hasDesktopAccountMatch(ran.result.stdout, account.value))
      return { kind: "unavailable", reason: "op-desktop-unavailable" };
    return { kind: "ready" };
  };

  return {
    name: "desktop-app",
    opPath: settings.opPath,
    reportsMissingOnCheck: false,
    verify: (programs: ProgramsCapability): Promise<OpVerifierCheck> =>
      settings.opVerifier(settings.opPath, programs),
    validateSecretReference: (
      reference: string,
      scopeSettings: SecretScopeSettings,
    ): SecretReference | undefined => {
      if (scopeSettings.adapter !== "desktop-app") return undefined;
      return readOnePasswordScopeReference(reference, scopeSettings.vaultId)
        ?.reference;
    },
    checkScope: async (
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
    ): Promise<ScopeReadiness> => {
      if (scopeSettings.adapter !== "desktop-app")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      return await checkDesktopAccount(scopeSettings.account, programs);
    },
    checkReference: async (
      reference: SecretReference,
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
    ): Promise<ScopeReadiness> => {
      if (scopeSettings.adapter !== "desktop-app")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const parsed = readOnePasswordScopeReference(
        reference.value,
        scopeSettings.vaultId,
      );
      if (parsed === undefined)
        return { kind: "unavailable", reason: "reference-invalid" };
      return await checkDesktopAccount(scopeSettings.account, programs);
    },
    readSecret: async (
      reference: SecretReference,
      scopeSettings: SecretScopeSettings,
      programs: ProgramsCapability,
      limit?: { readonly remainingMilliseconds: number },
    ): Promise<SecretRead> => {
      if (scopeSettings.adapter !== "desktop-app")
        return { kind: "unavailable", reason: "adapter-mismatch" };
      const parsed = readOnePasswordScopeReference(
        reference.value,
        scopeSettings.vaultId,
      );
      if (parsed === undefined)
        return { kind: "unavailable", reason: "reference-invalid" };
      const ran = await runOp({
        opPath: settings.opPath,
        args: [
          "read",
          "--account",
          scopeSettings.account.value,
          parsed.reference.value,
        ],
        environment,
        programs,
        timeoutMilliseconds: Math.min(
          timing.timeoutMilliseconds,
          limit?.remainingMilliseconds ?? timing.timeoutMilliseconds,
        ),
        shutdownMilliseconds: timing.shutdownMilliseconds,
      });
      return readOpSecret(ran);
    },
  };
}
