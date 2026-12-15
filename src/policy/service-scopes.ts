import {
  checkServiceScope,
  type CredentialPolicy,
  type CredentialPolicyFailure,
  readRuleSecretBindings,
} from "../shared/credential-policy.ts";

export function checkServiceScopes(
  policy: CredentialPolicy,
): CredentialPolicyFailure | undefined {
  for (const rule of policy.rules) {
    for (const binding of readRuleSecretBindings(rule.secrets)) {
      if (checkServiceScope(policy, binding.scope.value)) {
        return {
          kind: "rule",
          section: "rules",
          label: rule.label.value,
          field: "secrets",
          reason: "service-scope-in-access-rule",
        };
      }
    }
  }
  for (const rule of policy.sshRules) {
    if (checkServiceScope(policy, rule.scope.value)) {
      return {
        kind: "rule",
        section: "sshRules",
        label: rule.label.value,
        field: "scope",
        reason: "service-scope-in-ssh-access-rule",
      };
    }
  }
  return undefined;
}
