import type { ProgramsCapability } from "agent-cli-kernel";
import type { ReadOnceSecret } from "./read-once-secret.ts";
import type {
  AbsolutePath,
  SecretReference,
  SecretScope,
} from "./secret-references.ts";

export type CredentialAdapterName = "service-account" | "in-memory-test";

export type TokenSource =
  | {
      readonly kind: "macos-keychain";
      readonly service: string;
      readonly account: string;
    }
  | {
      readonly kind: "host-secret-file";
      readonly path: AbsolutePath;
    };

export type SecretScopeSettings = {
  readonly scope: SecretScope;
  readonly adapter: CredentialAdapterName;
  readonly tokenSource?: TokenSource;
};

export type SecretRead =
  | { readonly kind: "secret"; readonly secret: ReadOnceSecret }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable"; readonly reason: string };

export type OpVerifierCheck =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

export type OpVerifier = (
  opPath: AbsolutePath,
  programs: ProgramsCapability,
) => Promise<OpVerifierCheck>;

export type CredentialAdapter = {
  readonly name: CredentialAdapterName;
  readonly requiresOpVerifier: boolean;
  readonly validateSecretReference: (
    reference: string,
    scope: SecretScope,
  ) => SecretReference | undefined;
  readonly readSecret: (
    reference: SecretReference,
    scopeSettings: SecretScopeSettings,
    programs: ProgramsCapability,
  ) => Promise<SecretRead>;
};

export type AdapterRegistry = ReadonlyMap<
  CredentialAdapterName,
  CredentialAdapter
>;
