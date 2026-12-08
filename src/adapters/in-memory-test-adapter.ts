import type {
  CredentialAdapter,
  SecretRead,
} from "../shared/credential-adapter.ts";
import { ReadOnceSecret } from "../shared/read-once-secret.ts";
import {
  readSecretReference,
  type SecretReference,
  type SecretScope,
} from "../shared/secret-references.ts";

export function buildInMemoryTestAdapter(
  secrets: ReadonlyMap<string, string>,
  onRead?: () => void,
): CredentialAdapter {
  return {
    name: "in-memory-test",
    requiresOpVerifier: false,
    validateSecretReference: (
      reference: string,
      scope: SecretScope,
    ): SecretReference | undefined => {
      const prefix = `memory://${scope.value}/`;
      if (!reference.startsWith(prefix) || reference.length <= prefix.length)
        return undefined;
      return readSecretReference(reference);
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
