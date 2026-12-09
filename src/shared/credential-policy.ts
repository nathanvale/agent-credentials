import type {
  AdapterRegistry,
  CredentialAdapter,
  SecretScopeSettings,
} from "./credential-adapter.ts";
import type {
  AbsolutePath,
  Milliseconds,
  RuleDigest,
  SafeEnvVarName,
  SecretLabel,
  SecretReference,
  SecretScope,
  SshHost,
  SshHostKey,
  SshHostService,
  SshUser,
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

export type SshAccessRule = {
  readonly label: SecretLabel;
  readonly name: string;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
  readonly host: SshHost;
  readonly port: SshHostService;
  readonly user: SshUser;
  readonly hostKey: SshHostKey;
  readonly sshPath: AbsolutePath;
  readonly workingFolder: AbsolutePath;
  readonly timeoutMs: Milliseconds;
};

export type CredentialPolicy = {
  readonly scopes: ReadonlyMap<string, SecretScopeSettings>;
  readonly rules: readonly AccessRule[];
  readonly sshRules: readonly SshAccessRule[];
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
  readonly matchSsh?: (
    policy: CredentialPolicy,
    label: SecretLabel,
  ) => SshAccessRule | undefined;
  readonly checkTripwire: (
    callerFolder: string,
    workingFolder: AbsolutePath,
    userHome: AbsolutePath,
  ) => TripwireCheck;
};

export function matchScopeAdapter(
  policy: CredentialPolicy,
  scope: SecretScope,
  adapters: AdapterRegistry,
):
  | {
      readonly scopeSettings: SecretScopeSettings;
      readonly adapter: CredentialAdapter;
    }
  | undefined {
  const scopeSettings = policy.scopes.get(scope.value);
  if (scopeSettings === undefined) return undefined;
  const adapter = adapters.get(scopeSettings.adapter);
  if (adapter === undefined) return undefined;
  return { scopeSettings, adapter };
}
