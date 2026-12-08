import type {
  CredentialAdapter,
  OpVerifierCheck,
  ReferenceReadiness,
  ScopeReadiness,
  SecretRead,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import { ReadOnceSecret } from "../shared/read-once-secret.ts";
import {
  readSecretReference,
  type SecretReference,
} from "../shared/secret-references.ts";

export function buildInMemoryTestAdapter(
  secrets: ReadonlyMap<string, string>,
  onRead?: () => void,
): Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }> {
  return {
    name: "in-memory-test",
    reportsMissingOnCheck: true,
    verify: (): Promise<OpVerifierCheck> => Promise.resolve({ ok: true }),
    validateSecretReference: (
      reference: string,
      scopeSettings: SecretScopeSettings,
    ): SecretReference | undefined => {
      if (scopeSettings.adapter !== "in-memory-test") return undefined;
      const prefix = `memory://${scopeSettings.scope.value}/`;
      if (!reference.startsWith(prefix) || reference.length <= prefix.length)
        return undefined;
      return readSecretReference(reference);
    },
    checkScope: (): Promise<ScopeReadiness> =>
      Promise.resolve({ kind: "ready" }),
    checkReference: (
      reference: SecretReference,
    ): Promise<ReferenceReadiness> => {
      const present = secrets.has(reference.value);
      return Promise.resolve(present ? { kind: "ready" } : { kind: "missing" });
    },
    readSecret: (reference: SecretReference): Promise<SecretRead> => {
      onRead?.();
      const value = secrets.get(reference.value);
      if (value === undefined) return Promise.resolve({ kind: "missing" });
      return Promise.resolve({
        kind: "secret",
        secret: new ReadOnceSecret(value),
      });
    },
  };
}
