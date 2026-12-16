import { realpathSync } from "node:fs";
import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import {
  type AccessRule,
  type CredentialPolicy,
  type CredentialPolicyFailure,
  type CredentialPolicyRead,
  readRuleSecretBindings,
  matchInvocation,
  matchRuleLabel,
  type TripwireCheck,
} from "../shared/credential-policy.ts";
import {
  type AbsolutePath,
  checkRecordKeys,
  readAbsolutePath,
  readRecordMap,
  readRuleDigest,
  readRuleMilliseconds,
  readSecretLabel,
  type SecretLabel,
} from "../shared/secret-references.ts";
import {
  type CredentialPolicyReadSettings,
  type PolicyHostOwnership,
  readPolicyText,
  validateProgramOwnership,
  validateTokenFileOwnership,
  validateWorkingFolderOwnership,
} from "./policy-ownership.ts";
import { checkCallerFolderTripwirePath, ruleDigest } from "./rules.ts";
import {
  readRuleSecretField,
  readAccessSecretBindings,
} from "./secret-bindings.ts";
import { readSecretScopes } from "./secret-scopes.ts";
import { checkServiceScopes } from "./service-scopes.ts";
import { readServiceRules } from "./service-rules.ts";
import { matchSshAccessRule, readSshAccessRules } from "./ssh-access-rules.ts";

export type { CredentialPolicyReadSettings };

const rootKeys = new Set(["scopes", "rules", "sshRules", "serviceRules"]);
const ruleKeys = new Set([
  "label",
  "name",
  "program",
  "args",
  "cwd",
  "secrets",
  "timeoutMs",
]);

type AccessRuleParse =
  | { readonly ok: true; readonly rule: AccessRule }
  | { readonly ok: false; readonly failure: CredentialPolicyFailure };

function accessRuleFailure(
  label: string | undefined,
  field: string,
  reason: string,
): { readonly ok: false; readonly failure: CredentialPolicyFailure } {
  return {
    ok: false,
    failure: {
      kind: "rule",
      section: "rules",
      label,
      field,
      reason,
    },
  };
}

function readArgsList(rawArgs: unknown): readonly string[] | undefined {
  if (rawArgs === undefined) return Object.freeze([]);
  if (!Array.isArray(rawArgs)) return undefined;
  const list: string[] = [];
  for (const item of rawArgs) {
    if (typeof item !== "string") return undefined;
    list.push(item);
  }
  return Object.freeze(list);
}

function readSingleRule(
  rawRule: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
  policyMode: CredentialPolicyReadSettings["policyMode"],
): AccessRuleParse {
  const fields = readRecordMap(rawRule);
  if (fields === undefined) {
    return accessRuleFailure(undefined, "rule", "rule-not-object");
  }
  const rawLabel = fields.get("label");
  const labelText = typeof rawLabel === "string" ? rawLabel : undefined;
  const legacyField = readRuleSecretField(fields);
  if (legacyField !== undefined) {
    return accessRuleFailure(
      labelText,
      legacyField,
      "legacy-single-secret-unsupported",
    );
  }
  if (!checkRecordKeys(fields, ruleKeys)) {
    return accessRuleFailure(labelText, "rule", "unexpected-field");
  }
  const label = readSecretLabel(rawLabel);
  if (label === undefined) {
    return accessRuleFailure(labelText, "label", "label-invalid");
  }
  const name = fields.get("name");
  if (typeof name !== "string" || name.trim().length === 0) {
    return accessRuleFailure(label.value, "name", "name-invalid");
  }
  const program = readAbsolutePath(fields.get("program"));
  if (program === undefined) {
    return accessRuleFailure(label.value, "program", "program-invalid");
  }
  const args = readArgsList(fields.get("args"));
  if (args === undefined) {
    return accessRuleFailure(label.value, "args", "args-invalid");
  }
  const workingFolder = readAbsolutePath(fields.get("cwd"));
  if (workingFolder === undefined) {
    return accessRuleFailure(label.value, "cwd", "cwd-invalid");
  }
  const timeoutMs = readRuleMilliseconds(fields.get("timeoutMs"));
  if (timeoutMs === undefined) {
    return accessRuleFailure(label.value, "timeoutMs", "timeout-invalid");
  }
  if (!validateProgramOwnership(program, host, policyMode)) {
    return accessRuleFailure(label.value, "program", "program-custody-invalid");
  }
  if (!validateWorkingFolderOwnership(workingFolder, host, policyMode)) {
    return accessRuleFailure(label.value, "cwd", "cwd-custody-invalid");
  }
  const secretsParsed = readAccessSecretBindings(
    fields.get("secrets"),
    scopes,
    adapters,
  );
  if (!secretsParsed.ok) {
    return accessRuleFailure(
      label.value,
      secretsParsed.field,
      secretsParsed.reason,
    );
  }

  const digestRaw = ruleDigest({
    label: label.value,
    name,
    program: program.value,
    args,
    cwd: workingFolder.value,
    secrets: readRuleSecretBindings(secretsParsed.bindings).map((binding) => ({
      position: binding.position.value,
      scope: binding.scope.value,
      reference: binding.reference.value,
      delivery:
        binding.delivery.kind === "stdin"
          ? { kind: "stdin" as const }
          : {
              kind: "env" as const,
              variable: binding.delivery.variable.value,
            },
    })),
    timeoutMs: timeoutMs.value,
  });
  const digest = readRuleDigest(digestRaw);
  if (digest === undefined) {
    return accessRuleFailure(label.value, "rule", "digest-invalid");
  }

  return {
    ok: true,
    rule: Object.freeze({
      label,
      name,
      program,
      args,
      workingFolder,
      secrets: secretsParsed.bindings,
      timeoutMs,
      digest,
    }),
  };
}

type AccessRulesParse =
  | { readonly ok: true; readonly rules: readonly AccessRule[] }
  | { readonly ok: false; readonly failure: CredentialPolicyFailure };

function readAccessRules(
  rawRules: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
  policyMode: CredentialPolicyReadSettings["policyMode"],
  seenLabels: Set<string>,
): AccessRulesParse {
  if (rawRules !== undefined && !Array.isArray(rawRules)) {
    return {
      ok: false,
      failure: {
        kind: "section",
        section: "rules",
        reason: "section-not-array",
      },
    };
  }
  const rules: AccessRule[] = [];
  for (const rawRule of rawRules ?? []) {
    const parsed = readSingleRule(rawRule, scopes, adapters, host, policyMode);
    if (!parsed.ok) return parsed;
    if (seenLabels.has(parsed.rule.label.value)) {
      return accessRuleFailure(
        parsed.rule.label.value,
        "label",
        "duplicate-label",
      );
    }
    seenLabels.add(parsed.rule.label.value);
    rules.push(parsed.rule);
  }
  return { ok: true, rules: Object.freeze(rules) };
}

function collectReferencedScopes(rawSection: unknown): Set<string> {
  const names = new Set<string>();
  if (!Array.isArray(rawSection)) return names;
  for (const item of rawSection) {
    const fields = readRecordMap(item);
    if (fields === undefined) continue;
    const directScope = fields.get("scope");
    if (typeof directScope === "string") names.add(directScope);
    const secrets = fields.get("secrets");
    if (!Array.isArray(secrets)) continue;
    for (const secret of secrets) {
      const secretFields = readRecordMap(secret);
      const scope = secretFields?.get("scope");
      if (typeof scope === "string") names.add(scope);
    }
  }
  return names;
}

export function readCredentialPolicy(
  policyPath: AbsolutePath,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
  settings?: CredentialPolicyReadSettings,
): CredentialPolicyRead {
  const text = readPolicyText(policyPath, host, settings);
  if (text === undefined) {
    return {
      ok: false,
      reason: "policy-unreadable",
      failure: { kind: "root", reason: "policy-unreadable" },
    };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(text);
  } catch {
    return {
      ok: false,
      reason: "policy-json-invalid",
      failure: { kind: "root", reason: "policy-json-invalid" },
    };
  }

  const root = readRecordMap(parsedJson);
  if (root === undefined || !checkRecordKeys(root, rootKeys)) {
    return {
      ok: false,
      reason: "policy-shape-invalid",
      failure: { kind: "root", reason: "policy-shape-invalid" },
    };
  }

  const serviceScopeNames = collectReferencedScopes(root.get("serviceRules"));
  const nonServiceScopeNames = new Set([
    ...collectReferencedScopes(root.get("rules")),
    ...collectReferencedScopes(root.get("sshRules")),
  ]);
  const scopes = readSecretScopes(
    root.get("scopes"),
    adapters,
    (tokenPath, scopeName) =>
      validateTokenFileOwnership(tokenPath, host, {
        allowRootPrivateForServiceScope:
          serviceScopeNames.has(scopeName) &&
          !nonServiceScopeNames.has(scopeName),
      }),
  );
  if (scopes === undefined) {
    return {
      ok: false,
      reason: "policy-sections-invalid",
      failure: {
        kind: "section",
        section: "scopes",
        reason: "scopes-invalid",
      },
    };
  }

  const seenLabels = new Set<string>();
  const rulesParsed = readAccessRules(
    root.get("rules"),
    scopes,
    adapters,
    host,
    settings?.policyMode,
    seenLabels,
  );
  if (!rulesParsed.ok) {
    return {
      ok: false,
      reason:
        rulesParsed.failure.kind === "section"
          ? "policy-sections-invalid"
          : "policy-rule-invalid",
      failure: rulesParsed.failure,
    };
  }
  const { rules } = rulesParsed;

  const sshRulesParsed = readSshAccessRules(
    root.get("sshRules"),
    scopes,
    adapters,
    host,
    seenLabels,
    (workingFolder) =>
      validateWorkingFolderOwnership(workingFolder, host, settings?.policyMode),
  );
  if (!sshRulesParsed.ok) {
    return {
      ok: false,
      reason: "policy-ssh-rule-invalid",
      failure: sshRulesParsed.failure,
    };
  }

  const serviceRulesParsed = readServiceRules(
    root.get("serviceRules"),
    scopes,
    adapters,
    seenLabels,
  );
  if (!serviceRulesParsed.ok) {
    return {
      ok: false,
      reason: "policy-service-rule-invalid",
      failure: serviceRulesParsed.failure,
    };
  }

  const policy: CredentialPolicy = Object.freeze({
    scopes,
    rules,
    sshRules: sshRulesParsed.rules,
    serviceRules: serviceRulesParsed.rules,
  });
  const scopeConflict = checkServiceScopes(policy);
  if (scopeConflict !== undefined) {
    return {
      ok: false,
      reason: "policy-service-scope-shared",
      failure: scopeConflict,
    };
  }
  return { ok: true, policy };
}

export { matchInvocation, matchRuleLabel, matchSshAccessRule };

export function matchAccessRule(
  policy: CredentialPolicy,
  label: SecretLabel,
  program: string,
  args: readonly string[],
): AccessRule | undefined {
  const found = matchRuleLabel(policy, label);
  if (found.kind !== "access") return undefined;
  return matchInvocation(found.rule, { program, args })
    ? found.rule
    : undefined;
}

function resolveNativeRealpath(pathValue: string): string | undefined {
  try {
    return realpathSync.native(pathValue);
  } catch {
    return undefined;
  }
}

export function checkCallerFolderTripwire(
  callerFolder: string,
  workingFolder: AbsolutePath,
  userHome: AbsolutePath,
): TripwireCheck {
  const resolvedCaller = resolveNativeRealpath(callerFolder);
  const resolvedWorking = resolveNativeRealpath(workingFolder.value);
  if (resolvedCaller === undefined || resolvedWorking === undefined)
    return { ok: false, reason: "caller-folder-unresolvable" };
  const resolvedHome = resolveNativeRealpath(userHome.value);
  if (
    !checkCallerFolderTripwirePath(
      resolvedCaller,
      resolvedWorking,
      resolvedHome,
    )
  )
    return { ok: false, reason: "caller-folder-conflict" };
  return { ok: true };
}
