import type { ProgramsCapability } from "agent-cli-kernel";
import type { ReadOnceSecret } from "./read-once-secret.ts";
import type {
  AbsolutePath,
  KeychainAccount,
  KeychainService,
  OnePasswordAccount,
  OnePasswordId,
  SecretReference,
  SecretScope,
} from "./secret-references.ts";

export type CredentialAdapterName =
  | "service-account"
  | "desktop-app"
  | "keychain"
  | "in-memory-test";

export type TokenSource =
  | {
      readonly kind: "macos-keychain";
      readonly service: string;
      readonly account: string;
    }
  | {
      readonly kind: "macos-system-keychain";
      readonly service: string;
      readonly account: string;
    }
  | {
      readonly kind: "host-secret-file";
      readonly path: AbsolutePath;
    };

type ServiceAccountScopeSettings = {
  readonly scope: SecretScope;
  readonly adapter: "service-account";
  readonly vaultId: OnePasswordId;
  readonly tokenSource: TokenSource;
};

type DesktopAppScopeSettings = {
  readonly scope: SecretScope;
  readonly adapter: "desktop-app";
  readonly vaultId: OnePasswordId;
  readonly account: OnePasswordAccount;
};

type KeychainScopeSettings = {
  readonly scope: SecretScope;
  readonly adapter: "keychain";
  readonly service: KeychainService;
};

type InMemoryTestScopeSettings = {
  readonly scope: SecretScope;
  readonly adapter: "in-memory-test";
};

export type SecretScopeSettings =
  | ServiceAccountScopeSettings
  | DesktopAppScopeSettings
  | KeychainScopeSettings
  | InMemoryTestScopeSettings;

export type ScopeReadiness =
  | { readonly kind: "ready" }
  | { readonly kind: "unavailable"; readonly reason: string };

export type ReferenceReadiness =
  | { readonly kind: "ready" }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable"; readonly reason: string };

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

export type ReadKeychainSecret = (input: {
  readonly service: { readonly value: string };
  readonly account: { readonly value: string };
  readonly timeoutMilliseconds?: number;
  readonly maxBytes?: number;
}) => Promise<string | null>;

export type CheckKeychainSecret = (input: {
  readonly service: KeychainService;
  readonly account: KeychainAccount;
  readonly timeoutMilliseconds?: number;
}) => Promise<ReferenceReadiness>;

type CredentialAdapterBase = {
  readonly name: CredentialAdapterName;
  readonly verify: (programs: ProgramsCapability) => Promise<OpVerifierCheck>;
  readonly validateSecretReference: (
    reference: string,
    scopeSettings: SecretScopeSettings,
  ) => SecretReference | undefined;
  readonly checkScope: (
    scopeSettings: SecretScopeSettings,
    programs: ProgramsCapability,
  ) => Promise<ScopeReadiness>;
  readonly readSecret: (
    reference: SecretReference,
    scopeSettings: SecretScopeSettings,
    programs: ProgramsCapability,
    limit?: { readonly remainingMilliseconds: number },
  ) => Promise<SecretRead>;
  readonly clearTokenCache?: () => void;
  readonly opPath?: AbsolutePath;
};

export type CredentialAdapter =
  | (CredentialAdapterBase & {
      readonly reportsMissingOnCheck: true;
      readonly checkReference: (
        reference: SecretReference,
        scopeSettings: SecretScopeSettings,
        programs: ProgramsCapability,
      ) => Promise<ReferenceReadiness>;
    })
  | (CredentialAdapterBase & {
      readonly reportsMissingOnCheck: false;
      readonly checkReference: (
        reference: SecretReference,
        scopeSettings: SecretScopeSettings,
        programs: ProgramsCapability,
      ) => Promise<ScopeReadiness>;
    });

export type AdapterRegistry = ReadonlyMap<
  CredentialAdapterName,
  CredentialAdapter
>;

let activeKeychainPipeClose: (() => void) | undefined;

export function recordKeychainPipeClose(closePipe: () => void): void {
  activeKeychainPipeClose = closePipe;
}

export function closeKeychainPipe(): void {
  activeKeychainPipeClose?.();
}
