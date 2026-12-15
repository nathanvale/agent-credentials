import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import type {
  CredentialPolicyFailure,
  ServiceRule,
} from "../shared/credential-policy.ts";
import {
  checkLaunchPlanLimits,
  readServiceUser,
} from "../shared/launch-plan.ts";
import {
  checkRecordKeys,
  readAbsolutePath,
  readRecordMap,
  readRuleDigest,
  readSecretLabel,
} from "../shared/secret-references.ts";
import { serviceRuleDigest } from "./rules.ts";
import {
  detectLegacySecretField,
  readServiceSecretBindings,
} from "./secret-bindings.ts";

const serviceRuleKeys = new Set([
  "label",
  "name",
  "executable",
  "args",
  "cwd",
  "secrets",
]);

type ServiceRuleParse =
  | { readonly ok: true; readonly rule: ServiceRule }
  | { readonly ok: false; readonly failure: CredentialPolicyFailure };

type ServiceRulesParse =
  | { readonly ok: true; readonly rules: readonly ServiceRule[] }
  | { readonly ok: false; readonly failure: CredentialPolicyFailure };

function serviceRuleFailure(
  label: string | undefined,
  field: string,
  reason: string,
): { readonly ok: false; readonly failure: CredentialPolicyFailure } {
  return {
    ok: false,
    failure: {
      kind: "rule",
      section: "serviceRules",
      label,
      field,
      reason,
    },
  };
}

function readServiceArgs(rawArgs: unknown): readonly string[] | undefined {
  if (rawArgs === undefined) return Object.freeze([]);
  if (!Array.isArray(rawArgs)) return undefined;
  const args: string[] = [];
  for (const item of rawArgs) {
    if (typeof item !== "string") return undefined;
    args.push(item);
  }
  return Object.freeze(args);
}

function readSingleServiceRule(
  rawRule: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
): ServiceRuleParse {
  const fields = readRecordMap(rawRule);
  if (fields === undefined) {
    return serviceRuleFailure(undefined, "rule", "rule-not-object");
  }
  const rawLabel = fields.get("label");
  const labelText = typeof rawLabel === "string" ? rawLabel : undefined;
  const legacyField = detectLegacySecretField(fields);
  if (legacyField !== undefined) {
    return serviceRuleFailure(
      labelText,
      legacyField,
      "legacy-single-secret-unsupported",
    );
  }
  if (!checkRecordKeys(fields, serviceRuleKeys)) {
    return serviceRuleFailure(labelText, "rule", "unexpected-field");
  }
  const label = readSecretLabel(rawLabel);
  if (label === undefined) {
    return serviceRuleFailure(labelText, "label", "label-invalid");
  }
  const serviceUser = readServiceUser(label);
  if (serviceUser === undefined) {
    return serviceRuleFailure(label.value, "label", "service-label-over-limit");
  }
  const name = fields.get("name");
  if (typeof name !== "string" || name.trim().length === 0) {
    return serviceRuleFailure(label.value, "name", "name-invalid");
  }
  const executable = readAbsolutePath(fields.get("executable"));
  if (executable === undefined) {
    return serviceRuleFailure(label.value, "executable", "executable-invalid");
  }
  const args = readServiceArgs(fields.get("args"));
  if (args === undefined) {
    return serviceRuleFailure(label.value, "args", "args-invalid");
  }
  const workingFolder = readAbsolutePath(fields.get("cwd"));
  if (workingFolder === undefined) {
    return serviceRuleFailure(label.value, "cwd", "cwd-invalid");
  }
  if (
    checkLaunchPlanLimits({ executable, workingFolder, args }) !== undefined
  ) {
    return serviceRuleFailure(
      label.value,
      "executable",
      "launch-plan-limits-exceeded",
    );
  }
  const secretsParsed = readServiceSecretBindings(
    fields.get("secrets"),
    scopes,
    adapters,
  );
  if (!secretsParsed.ok) {
    return serviceRuleFailure(
      label.value,
      secretsParsed.field,
      secretsParsed.reason,
    );
  }
  const digest = readRuleDigest(
    serviceRuleDigest({
      label: label.value,
      name,
      executable: executable.value,
      args,
      cwd: workingFolder.value,
      secrets: secretsParsed.bindings.env.map((binding) => ({
        position: binding.position.value,
        scope: binding.scope.value,
        reference: binding.reference.value,
        delivery: {
          kind: "env" as const,
          variable: binding.delivery.variable.value,
        },
      })),
    }),
  );
  if (digest === undefined) {
    return serviceRuleFailure(label.value, "rule", "digest-invalid");
  }
  return {
    ok: true,
    rule: Object.freeze({
      label,
      name,
      serviceUser,
      executable,
      args,
      workingFolder,
      secrets: secretsParsed.bindings,
      digest,
    }),
  };
}

export function readServiceRules(
  rawServiceRules: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
  seenLabels: Set<string>,
): ServiceRulesParse {
  if (rawServiceRules === undefined) {
    return { ok: true, rules: Object.freeze([]) };
  }
  if (!Array.isArray(rawServiceRules)) {
    return {
      ok: false,
      failure: {
        kind: "section",
        section: "serviceRules",
        reason: "section-not-array",
      },
    };
  }
  const serviceRules: ServiceRule[] = [];
  for (const rawRule of rawServiceRules) {
    const parsed = readSingleServiceRule(rawRule, scopes, adapters);
    if (!parsed.ok) return parsed;
    if (seenLabels.has(parsed.rule.label.value)) {
      return serviceRuleFailure(
        parsed.rule.label.value,
        "label",
        "duplicate-label",
      );
    }
    seenLabels.add(parsed.rule.label.value);
    serviceRules.push(parsed.rule);
  }
  return { ok: true, rules: Object.freeze(serviceRules) };
}
