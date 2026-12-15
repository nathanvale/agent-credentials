import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import type { ServiceRule } from "../shared/credential-policy.ts";
import {
  checkLaunchPlanLimits,
  readServiceUser,
} from "../shared/launch-plan.ts";
import {
  checkRecordKeys,
  readAbsolutePath,
  readRecordMap,
  readRuleDigest,
  readSafeEnvVarName,
  readSecretLabel,
  type SafeEnvVarName,
} from "../shared/secret-references.ts";
import { serviceRuleDigest } from "./rules.ts";
import { matchSecretReference } from "./ssh-access-rules.ts";

const serviceRuleKeys = new Set([
  "label",
  "name",
  "scope",
  "reference",
  "executable",
  "args",
  "cwd",
  "delivery",
]);
const envDeliveryKeys = new Set(["kind", "variable"]);

function readEnvDelivery(rawDelivery: unknown): SafeEnvVarName | undefined {
  const fields = readRecordMap(rawDelivery);
  if (
    fields === undefined ||
    fields.get("kind") !== "env" ||
    !checkRecordKeys(fields, envDeliveryKeys)
  ) {
    return undefined;
  }
  return readSafeEnvVarName(fields.get("variable"));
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
): ServiceRule | undefined {
  const fields = readRecordMap(rawRule);
  if (fields === undefined || !checkRecordKeys(fields, serviceRuleKeys)) {
    return undefined;
  }
  const label = readSecretLabel(fields.get("label"));
  const name = fields.get("name");
  const executable = readAbsolutePath(fields.get("executable"));
  const args = readServiceArgs(fields.get("args"));
  const workingFolder = readAbsolutePath(fields.get("cwd"));
  const variable = readEnvDelivery(fields.get("delivery"));
  if (
    label === undefined ||
    typeof name !== "string" ||
    name.trim().length === 0 ||
    executable === undefined ||
    args === undefined ||
    workingFolder === undefined ||
    variable === undefined ||
    checkLaunchPlanLimits({ executable, workingFolder, args }) !== undefined
  ) {
    return undefined;
  }
  const serviceUser = readServiceUser(label);
  const resolved = matchSecretReference(
    fields.get("scope"),
    fields.get("reference"),
    scopes,
    adapters,
  );
  if (serviceUser === undefined || resolved === undefined) return undefined;
  const digest = readRuleDigest(
    serviceRuleDigest({
      label: label.value,
      name,
      scope: resolved.scope.value,
      reference: resolved.reference.value,
      executable: executable.value,
      args,
      cwd: workingFolder.value,
      variable: variable.value,
    }),
  );
  if (digest === undefined) return undefined;
  return Object.freeze({
    label,
    name,
    scope: resolved.scope,
    reference: resolved.reference,
    serviceUser,
    executable,
    args,
    workingFolder,
    delivery: Object.freeze({ kind: "env" as const, variable }),
    digest,
  });
}

export function readServiceRules(
  rawServiceRules: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
  seenLabels: Set<string>,
): readonly ServiceRule[] | undefined {
  if (rawServiceRules === undefined) return Object.freeze([]);
  if (!Array.isArray(rawServiceRules)) return undefined;
  const serviceRules: ServiceRule[] = [];
  for (const rawRule of rawServiceRules) {
    const rule = readSingleServiceRule(rawRule, scopes, adapters);
    if (rule === undefined || seenLabels.has(rule.label.value)) {
      return undefined;
    }
    seenLabels.add(rule.label.value);
    serviceRules.push(rule);
  }
  return Object.freeze(serviceRules);
}
