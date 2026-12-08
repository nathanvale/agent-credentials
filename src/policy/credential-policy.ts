import { lstatSync, readFileSync, realpathSync } from "node:fs";
import type {
  AdapterRegistry,
  CredentialAdapterName,
  SecretScopeSettings,
  TokenSource,
} from "../shared/credential-adapter.ts";
import type {
  AccessRule,
  CredentialPolicy,
  CredentialPolicyRead,
  SecretDelivery,
} from "../shared/credential-policy.ts";
import {
  type AbsolutePath,
  readAbsolutePath,
  readRuleDigest,
  readRuleMilliseconds,
  readSecretLabel,
  readSecretScope,
  type SecretLabel,
} from "../shared/secret-references.ts";
import { ruleDigest } from "./rules.ts";

const rootKeys = new Set(["scopes", "rules"]);
const serviceAccountScopeKeys = new Set(["adapter", "tokenSource"]);
const inMemoryScopeKeys = new Set(["adapter"]);
const keychainTokenSourceKeys = new Set(["kind", "service", "account"]);
const hostFileTokenSourceKeys = new Set(["kind", "path"]);
const stdinDeliveryKeys = new Set(["kind"]);
const ruleKeys = new Set([
  "label",
  "name",
  "scope",
  "reference",
  "program",
  "args",
  "cwd",
  "delivery",
  "timeoutMs",
]);

function hasOnlyKeys(
  fields: ReadonlyMap<string, unknown>,
  allowed: ReadonlySet<string>,
): boolean {
  for (const key of fields.keys()) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function asRecord(value: unknown): ReadonlyMap<string, unknown> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return undefined;
  return new Map(Object.entries(value));
}

function readAdapterName(value: unknown): CredentialAdapterName | undefined {
  if (value === "service-account" || value === "in-memory-test") return value;
  return undefined;
}

function readTokenSource(value: unknown): TokenSource | undefined {
  const fields = asRecord(value);
  if (fields === undefined) return undefined;
  const kind = fields.get("kind");
  if (kind === "macos-keychain") {
    if (!hasOnlyKeys(fields, keychainTokenSourceKeys)) return undefined;
    const service = fields.get("service");
    const account = fields.get("account");
    if (
      typeof service !== "string" ||
      service.length === 0 ||
      typeof account !== "string" ||
      account.length === 0
    )
      return undefined;
    return Object.freeze({ kind: "macos-keychain", service, account });
  }
  if (kind === "host-secret-file") {
    if (!hasOnlyKeys(fields, hostFileTokenSourceKeys)) return undefined;
    const path = readAbsolutePath(fields.get("path"));
    if (path === undefined) return undefined;
    return Object.freeze({ kind: "host-secret-file", path });
  }
  return undefined;
}

function readScopeSettings(
  scopeKey: string,
  rawSettings: unknown,
  adapters: AdapterRegistry,
): SecretScopeSettings | undefined {
  const scope = readSecretScope(scopeKey);
  const settingsFields = asRecord(rawSettings);
  if (scope === undefined || settingsFields === undefined) return undefined;
  const adapterName = readAdapterName(settingsFields.get("adapter"));
  if (adapterName === undefined || !adapters.has(adapterName)) return undefined;
  if (adapterName !== "service-account") {
    if (!hasOnlyKeys(settingsFields, inMemoryScopeKeys)) return undefined;
    return Object.freeze({ scope, adapter: adapterName });
  }
  if (!hasOnlyKeys(settingsFields, serviceAccountScopeKeys)) return undefined;
  const tokenSource = readTokenSource(settingsFields.get("tokenSource"));
  if (tokenSource === undefined) return undefined;
  return Object.freeze({ scope, adapter: adapterName, tokenSource });
}

function readScopes(
  rawScopes: unknown,
  adapters: AdapterRegistry,
): ReadonlyMap<string, SecretScopeSettings> | undefined {
  const scopeEntries = asRecord(rawScopes);
  if (scopeEntries === undefined) return undefined;
  const parsed = new Map<string, SecretScopeSettings>();
  for (const [scopeKey, rawSettings] of scopeEntries) {
    const settings = readScopeSettings(scopeKey, rawSettings, adapters);
    if (settings === undefined) return undefined;
    parsed.set(settings.scope.value, settings);
  }
  return parsed;
}

function readDelivery(rawDelivery: unknown): SecretDelivery | undefined {
  if (rawDelivery === undefined) return Object.freeze({ kind: "stdin" });
  const fields = asRecord(rawDelivery);
  if (fields === undefined) return undefined;
  if (fields.get("kind") === "stdin") {
    if (!hasOnlyKeys(fields, stdinDeliveryKeys)) return undefined;
    return Object.freeze({ kind: "stdin" });
  }
  return undefined;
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
): AccessRule | undefined {
  const fields = asRecord(rawRule);
  if (fields === undefined || !hasOnlyKeys(fields, ruleKeys)) return undefined;
  const label = readSecretLabel(fields.get("label"));
  const name = fields.get("name");
  const scopeRaw = fields.get("scope");
  const referenceRaw = fields.get("reference");
  const program = readAbsolutePath(fields.get("program"));
  const args = readArgsList(fields.get("args"));
  const workingFolder = readAbsolutePath(fields.get("cwd"));
  const delivery = readDelivery(fields.get("delivery"));
  const timeoutMs = readRuleMilliseconds(fields.get("timeoutMs"));
  if (
    label === undefined ||
    typeof name !== "string" ||
    name.trim().length === 0 ||
    typeof scopeRaw !== "string" ||
    typeof referenceRaw !== "string" ||
    program === undefined ||
    args === undefined ||
    workingFolder === undefined ||
    delivery === undefined ||
    timeoutMs === undefined
  )
    return undefined;

  const scopeSettings = scopes.get(scopeRaw);
  if (scopeSettings === undefined) return undefined;
  const adapter = adapters.get(scopeSettings.adapter);
  if (adapter === undefined) return undefined;
  const reference = adapter.validateSecretReference(
    referenceRaw,
    scopeSettings.scope,
  );
  if (reference === undefined) return undefined;

  const digestRaw = ruleDigest({
    label: label.value,
    name,
    scope: scopeSettings.scope.value,
    reference: reference.value,
    program: program.value,
    args,
    cwd: workingFolder.value,
    delivery:
      delivery.kind === "stdin"
        ? { kind: "stdin" }
        : { kind: "env", variable: delivery.variable.value },
    timeoutMs: timeoutMs.value,
  });
  const digest = readRuleDigest(digestRaw);
  if (digest === undefined) return undefined;

  return Object.freeze({
    label,
    name,
    scope: scopeSettings.scope,
    reference,
    program,
    args,
    workingFolder,
    delivery,
    timeoutMs,
    digest,
  });
}

function readPolicyText(policyPath: AbsolutePath): string | undefined {
  try {
    const stat = lstatSync(policyPath.value);
    if (!stat.isFile() || stat.isSymbolicLink()) return undefined;
    if (realpathSync.native(policyPath.value) !== policyPath.value)
      return undefined;
    return readFileSync(policyPath.value, "utf8");
  } catch {
    return undefined;
  }
}

export function readCredentialPolicy(
  policyPath: AbsolutePath,
  adapters: AdapterRegistry,
): CredentialPolicyRead {
  const text = readPolicyText(policyPath);
  if (text === undefined) return { ok: false, reason: "policy-unreadable" };

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(text);
  } catch {
    return { ok: false, reason: "policy-json-invalid" };
  }

  const root = asRecord(parsedJson);
  if (root === undefined || !hasOnlyKeys(root, rootKeys))
    return { ok: false, reason: "policy-shape-invalid" };

  const scopes = readScopes(root.get("scopes"), adapters);
  const rawRules = root.get("rules");
  if (scopes === undefined || !Array.isArray(rawRules))
    return { ok: false, reason: "policy-sections-invalid" };

  const rules: AccessRule[] = [];
  const seenLabels = new Set<string>();
  for (const rawRule of rawRules) {
    const rule = readSingleRule(rawRule, scopes, adapters);
    if (rule === undefined || seenLabels.has(rule.label.value))
      return { ok: false, reason: "policy-rule-invalid" };
    seenLabels.add(rule.label.value);
    rules.push(rule);
  }

  return {
    ok: true,
    policy: Object.freeze({ scopes, rules: Object.freeze(rules) }),
  };
}

export function matchAccessRule(
  policy: CredentialPolicy,
  label: SecretLabel,
  program: string,
  args: readonly string[],
): AccessRule | undefined {
  return policy.rules.find(
    (rule) =>
      rule.label.value === label.value &&
      rule.program.value === program &&
      rule.args.length === args.length &&
      rule.args.every((expected, index) => expected === args[index]),
  );
}
