import type { ProgramsCapability } from "agent-cli-kernel";
import type {
  AdapterRegistry,
  CredentialAdapter,
  CredentialAdapterName,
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

const secretPositionBrand: unique symbol = Symbol("SecretPosition");

export const secretBindingLimit = 8;

export type SecretPosition = {
  readonly [secretPositionBrand]: "SecretPosition";
  readonly value: number;
};

export function readSecretPosition(raw: unknown): SecretPosition | undefined {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 0 ||
    raw >= secretBindingLimit
  ) {
    return undefined;
  }
  return Object.freeze({
    [secretPositionBrand]: "SecretPosition" as const,
    value: raw,
  });
}

export function formatSecretPosition(position: SecretPosition): string {
  return String(position.value + 1);
}

type StdinSecretDelivery = { readonly kind: "stdin" };

type EnvSecretDelivery = {
  readonly kind: "env";
  readonly variable: SafeEnvVarName;
};

export type SecretDelivery = StdinSecretDelivery | EnvSecretDelivery;

export type StandardInputSecretBinding = {
  readonly position: SecretPosition;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
  readonly delivery: StdinSecretDelivery;
};

export type EnvSecretBinding = {
  readonly position: SecretPosition;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
  readonly delivery: EnvSecretDelivery;
};

export type SecretBinding = StandardInputSecretBinding | EnvSecretBinding;

export type EnvSecretBindings = {
  readonly kind: "env-only";
  readonly env: readonly [EnvSecretBinding, ...EnvSecretBinding[]];
};

type StdinAndEnvSecretBindings = {
  readonly kind: "stdin-and-env";
  readonly stdin: StandardInputSecretBinding;
  readonly env: readonly EnvSecretBinding[];
};

export type SecretBindings = EnvSecretBindings | StdinAndEnvSecretBindings;

export function readRuleSecretBindings(
  bindings: SecretBindings,
): readonly [SecretBinding, ...SecretBinding[]] {
  switch (bindings.kind) {
    case "env-only":
      return bindings.env;
    case "stdin-and-env": {
      const combined: SecretBinding[] = [bindings.stdin, ...bindings.env];
      combined.sort(
        (left, right) => left.position.value - right.position.value,
      );
      const [first, ...rest] = combined;
      if (first === undefined) {
        return [bindings.stdin];
      }
      return [first, ...rest];
    }
    default: {
      const unhandled: never = bindings;
      return unhandled;
    }
  }
}

export function formatSecretDelivery(delivery: SecretDelivery): string {
  switch (delivery.kind) {
    case "stdin":
      return "stdin";
    case "env":
      return `env ${delivery.variable.value}`;
    default: {
      const unhandled: never = delivery;
      return unhandled;
    }
  }
}

export type AccessRule = {
  readonly label: SecretLabel;
  readonly name: string;
  readonly program: AbsolutePath;
  readonly args: readonly string[];
  readonly workingFolder: AbsolutePath;
  readonly secrets: SecretBindings;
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
  readonly serviceUser: ServiceUser;
  readonly executable: AbsolutePath;
  readonly args: readonly string[];
  readonly workingFolder: AbsolutePath;
  readonly secrets: EnvSecretBindings;
  readonly digest: RuleDigest;
};

type RuleMatch =
  | { readonly kind: "access"; readonly rule: AccessRule }
  | { readonly kind: "ssh-access"; readonly rule: SshAccessRule }
  | { readonly kind: "service"; readonly rule: ServiceRule }
  | { readonly kind: "not-found" };

export type CredentialPolicy = {
  readonly scopes: ReadonlyMap<string, SecretScopeSettings>;
  readonly rules: readonly AccessRule[];
  readonly sshRules: readonly SshAccessRule[];
  readonly serviceRules: readonly ServiceRule[];
};

type CredentialPolicySection = "scopes" | "rules" | "sshRules" | "serviceRules";

export type CredentialPolicyFailure =
  | {
      readonly kind: "root";
      readonly reason:
        | "policy-unreadable"
        | "policy-json-invalid"
        | "policy-shape-invalid";
    }
  | {
      readonly kind: "section";
      readonly section: CredentialPolicySection;
      readonly reason: string;
    }
  | {
      readonly kind: "rule";
      readonly section: Exclude<CredentialPolicySection, "scopes">;
      readonly label: string | undefined;
      readonly field: string;
      readonly reason: string;
    };

export type CredentialPolicyRead =
  | { readonly ok: true; readonly policy: CredentialPolicy }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly failure: CredentialPolicyFailure;
    };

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

export function matchRuleLabel(
  policy: CredentialPolicy,
  label: SecretLabel,
): RuleMatch {
  const accessRule = policy.rules.find(
    (rule) => rule.label.value === label.value,
  );
  if (accessRule !== undefined) {
    return { kind: "access", rule: accessRule };
  }
  const sshRule = policy.sshRules.find(
    (rule) => rule.label.value === label.value,
  );
  if (sshRule !== undefined) {
    return { kind: "ssh-access", rule: sshRule };
  }
  const serviceRule = policy.serviceRules.find(
    (rule) => rule.label.value === label.value,
  );
  if (serviceRule !== undefined) {
    return { kind: "service", rule: serviceRule };
  }
  return { kind: "not-found" };
}

export function checkServiceScope(
  policy: Pick<CredentialPolicy, "scopes" | "serviceRules">,
  scope: string,
): boolean {
  const scopeSettings = policy.scopes.get(scope);
  if (
    scopeSettings?.adapter === "service-account" &&
    scopeSettings.tokenSource.kind === "macos-system-keychain"
  ) {
    return true;
  }
  return policy.serviceRules.some((rule) =>
    rule.secrets.env.some((binding) => binding.scope.value === scope),
  );
}

export function matchInvocation(
  rule: AccessRule,
  invocation: {
    readonly program: string;
    readonly args: readonly string[];
  },
): boolean {
  return (
    rule.program.value === invocation.program &&
    rule.args.length === invocation.args.length &&
    rule.args.every((expected, index) => expected === invocation.args[index])
  );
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

type RuleAdaptersCheck =
  | {
      readonly ok: true;
      readonly adapterNames: readonly CredentialAdapterName[];
      readonly scopeNames: readonly string[];
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    };

export async function checkRuleAdapters(
  policy: CredentialPolicy,
  bindings: SecretBindings,
  adapters: AdapterRegistry,
  programs: ProgramsCapability,
  ruleKind: "access rule" | "Service rule",
): Promise<RuleAdaptersCheck> {
  const verifiedAdapters = new Set<CredentialAdapterName>();
  const scopeNames: string[] = [];
  const seenScopes = new Set<string>();

  for (const binding of readRuleSecretBindings(bindings)) {
    const resolved = matchScopeAdapter(policy, binding.scope, adapters);
    if (resolved === undefined) {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        message: `The ${ruleKind}'s credential adapter is not registered. Repair: register an adapter for the scope or correct the scope in the ${ruleKind}'s secret binding, then rerun.`,
      };
    }
    if (!seenScopes.has(binding.scope.value)) {
      seenScopes.add(binding.scope.value);
      scopeNames.push(binding.scope.value);
    }
    if (!verifiedAdapters.has(resolved.adapter.name)) {
      const verified = await resolved.adapter.verify(programs);
      if (!verified.ok) {
        return {
          ok: false,
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          message: formatAdapterVerificationRefusal(resolved.adapter.name),
        };
      }
      verifiedAdapters.add(resolved.adapter.name);
    }
  }

  return {
    ok: true,
    adapterNames: [...verifiedAdapters],
    scopeNames,
  };
}
