import type { ProgramsCapability } from "agent-cli-kernel";
import type {
  AdapterRegistry,
  CredentialAdapter,
  SecretScopeSettings,
} from "./credential-adapter.ts";
import { formatAdapterVerificationRefusal } from "./credential-causes.ts";
import type { ServiceUser } from "./launch-plan.ts";
import {
  type AbsolutePath,
  type Milliseconds,
  readSecretLabel,
  type RuleDigest,
  type SafeEnvVarName,
  type SecretLabel,
  type SecretReference,
  type SecretScope,
  type SshHost,
  type SshHostKey,
  type SshHostService,
  type SshUser,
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

export type ServiceRule = {
  readonly label: SecretLabel;
  readonly name: string;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
  readonly serviceUser: ServiceUser;
  readonly executable: AbsolutePath;
  readonly args: readonly string[];
  readonly workingFolder: AbsolutePath;
  readonly delivery: Extract<SecretDelivery, { readonly kind: "env" }>;
  readonly digest: RuleDigest;
};

export type CredentialPolicy = {
  readonly scopes: ReadonlyMap<string, SecretScopeSettings>;
  readonly rules: readonly AccessRule[];
  readonly sshRules: readonly SshAccessRule[];
  readonly serviceRules: readonly ServiceRule[];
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

export function matchServiceRule(
  policy: CredentialPolicy,
  label: SecretLabel,
): ServiceRule | undefined {
  return policy.serviceRules.find((rule) => rule.label.value === label.value);
}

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

type LabelPolicyRead =
  | {
      readonly ok: true;
      readonly label: SecretLabel;
      readonly policy: CredentialPolicy;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID";
      readonly message: string;
    };

export function readPolicyForLabel(
  policySeam: Pick<CredentialPolicySeam, "read">,
  policyPath: AbsolutePath,
  rawLabel: string,
): LabelPolicyRead {
  const label = readSecretLabel(rawLabel);
  if (label === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message: "The secret label is not valid.",
    };
  const loaded = policySeam.read(policyPath);
  if (!loaded.ok)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: "The host credential policy is invalid.",
    };
  return { ok: true, label, policy: loaded.policy };
}

type ScopeAdapterCheck =
  | {
      readonly ok: true;
      readonly scopeSettings: SecretScopeSettings;
      readonly adapter: CredentialAdapter;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    };

export async function checkScopeAdapter(
  policy: CredentialPolicy,
  scope: SecretScope,
  adapters: AdapterRegistry,
  programs: ProgramsCapability,
  ruleKind: "access rule" | "Service rule",
): Promise<ScopeAdapterCheck> {
  const resolved = matchScopeAdapter(policy, scope, adapters);
  if (resolved === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: `The ${ruleKind}'s credential adapter is not registered.`,
    };
  const verified = await resolved.adapter.verify(programs);
  if (!verified.ok)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: formatAdapterVerificationRefusal(resolved.adapter.name),
    };
  return { ok: true, ...resolved };
}
