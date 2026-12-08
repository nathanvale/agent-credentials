import type { SecretScopeSettings } from "./credential-adapter.ts";
import type {
  AbsolutePath,
  Milliseconds,
  RuleDigest,
  SafeEnvVarName,
  SecretLabel,
  SecretReference,
  SecretScope,
} from "./secret-references.ts";

export type SecretDelivery =
  | { readonly kind: "stdin" }
  | { readonly kind: "env"; readonly variable: SafeEnvVarName };

export type AccessRule = {
  readonly label: SecretLabel;
  readonly name: string;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
  readonly program: AbsolutePath;
  readonly args: readonly string[];
  readonly workingFolder: AbsolutePath;
  readonly delivery: SecretDelivery;
  readonly timeoutMs: Milliseconds;
  readonly digest: RuleDigest;
};

export type CredentialPolicy = {
  readonly scopes: ReadonlyMap<string, SecretScopeSettings>;
  readonly rules: readonly AccessRule[];
};

export type CredentialPolicyRead =
  | { readonly ok: true; readonly policy: CredentialPolicy }
  | { readonly ok: false; readonly reason: string };

export type TripwireCheck =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

export type CredentialPolicySeam = {
  readonly read: (policyPath: AbsolutePath) => CredentialPolicyRead;
  readonly match: (
    policy: CredentialPolicy,
    label: SecretLabel,
    program: string,
    args: readonly string[],
  ) => AccessRule | undefined;
  readonly checkTripwire: (
    callerFolder: string,
    workingFolder: AbsolutePath,
    userHome: AbsolutePath,
  ) => TripwireCheck;
};
