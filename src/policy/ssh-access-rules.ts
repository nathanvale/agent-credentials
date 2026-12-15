import { lstatSync } from "node:fs";
import { join } from "node:path";
import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import type {
  CredentialPolicy,
  CredentialPolicyFailure,
  SshAccessRule,
} from "../shared/credential-policy.ts";
import type { HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  checkRecordKeys,
  readAbsolutePath,
  readRecordMap,
  readSecretLabel,
  readSshHost,
  readSshHostKey,
  readSshHostService,
  readSshRuleMilliseconds,
  readSshUser,
  requireAbsolutePath,
  type SecretLabel,
} from "../shared/secret-references.ts";
import { checkFilePath } from "../shared/token-secret-file.ts";
import { validateRootChain } from "./root-chain.ts";

const sshRuleKeys = new Set([
  "label",
  "name",
  "scope",
  "reference",
  "host",
  "port",
  "user",
  "hostKey",
  "sshPath",
  "cwd",
  "timeoutMs",
]);

type PolicyHostOwnership = Pick<
  HostSeam,
  "uid" | "ownerUidForPath" | "chainTop"
>;

type SshRuleParse =
  | { readonly ok: true; readonly rule: SshAccessRule }
  | { readonly ok: false; readonly failure: CredentialPolicyFailure };

type SshRulesParse =
  | { readonly ok: true; readonly rules: readonly SshAccessRule[] }
  | { readonly ok: false; readonly failure: CredentialPolicyFailure };

function sshRuleFailure(
  label: string | undefined,
  field: string,
  reason: string,
): { readonly ok: false; readonly failure: CredentialPolicyFailure } {
  return {
    ok: false,
    failure: {
      kind: "rule",
      section: "sshRules",
      label,
      field,
      reason,
    },
  };
}

function defaultSshPath(): AbsolutePath {
  return requireAbsolutePath(join("/", "usr", "bin", "ssh"), "sshPath");
}

function validateSshPathCustody(
  sshPath: AbsolutePath,
  host: PolicyHostOwnership,
): boolean {
  try {
    const stat = lstatSync(sshPath.value);
    if (!stat.isFile() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(sshPath.value, stat.uid);
    if (ownerUid !== 0) return false;
    if ((stat.mode & 0o6022) !== 0) return false;
    if (!checkFilePath(sshPath.value)) return false;
    const top = host.chainTop.value;
    if (top === "/" || sshPath.value.startsWith(`${top}/`)) {
      return validateRootChain(sshPath, host);
    }
    return validateRootChain(sshPath, {
      ownerUidForPath: host.ownerUidForPath,
      chainTop: requireAbsolutePath("/", "rootChainTop"),
    });
  } catch {
    return false;
  }
}

function readSshRuleName(
  rawName: unknown,
  fallback: string,
): string | undefined {
  if (rawName === undefined) return fallback;
  if (typeof rawName !== "string" || rawName.trim().length === 0) {
    return undefined;
  }
  return rawName;
}

function readSshRulePath(rawPath: unknown): AbsolutePath | undefined {
  return rawPath === undefined ? defaultSshPath() : readAbsolutePath(rawPath);
}

export function matchSecretReference(
  scopeRaw: unknown,
  referenceRaw: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
) {
  if (typeof scopeRaw !== "string" || typeof referenceRaw !== "string") {
    return undefined;
  }
  const scopeSettings = scopes.get(scopeRaw);
  if (scopeSettings === undefined) return undefined;
  const adapter = adapters.get(scopeSettings.adapter);
  if (adapter === undefined) return undefined;
  const reference = adapter.validateSecretReference(
    referenceRaw,
    scopeSettings,
  );
  if (reference === undefined) return undefined;
  return { scope: scopeSettings.scope, reference };
}

function readSingleSshAccessRule(
  rawRule: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
  validateWorkingFolder: (workingFolder: AbsolutePath) => boolean,
): SshRuleParse {
  const fields = readRecordMap(rawRule);
  if (fields === undefined) {
    return sshRuleFailure(undefined, "rule", "rule-not-object");
  }
  const rawLabel = fields.get("label");
  const labelText = typeof rawLabel === "string" ? rawLabel : undefined;
  if (!checkRecordKeys(fields, sshRuleKeys)) {
    return sshRuleFailure(labelText, "rule", "unexpected-field");
  }
  const label = readSecretLabel(rawLabel);
  if (label === undefined) {
    return sshRuleFailure(labelText, "label", "label-invalid");
  }
  const hostValue = readSshHost(fields.get("host"));
  if (hostValue === undefined) {
    return sshRuleFailure(label.value, "host", "host-invalid");
  }
  const port = readSshHostService(fields.get("port"));
  if (port === undefined) {
    return sshRuleFailure(label.value, "port", "port-invalid");
  }
  const user = readSshUser(fields.get("user"));
  if (user === undefined) {
    return sshRuleFailure(label.value, "user", "user-invalid");
  }
  const hostKey = readSshHostKey(fields.get("hostKey"));
  if (hostKey === undefined) {
    return sshRuleFailure(label.value, "hostKey", "host-key-invalid");
  }
  const sshPath = readSshRulePath(fields.get("sshPath"));
  if (sshPath === undefined) {
    return sshRuleFailure(label.value, "sshPath", "ssh-path-invalid");
  }
  const workingFolder = readAbsolutePath(fields.get("cwd"));
  if (workingFolder === undefined) {
    return sshRuleFailure(label.value, "cwd", "cwd-invalid");
  }
  const timeoutMs = readSshRuleMilliseconds(fields.get("timeoutMs"));
  if (timeoutMs === undefined) {
    return sshRuleFailure(label.value, "timeoutMs", "timeout-invalid");
  }
  const name = readSshRuleName(fields.get("name"), label.value);
  if (name === undefined) {
    return sshRuleFailure(label.value, "name", "name-invalid");
  }
  if (!validateSshPathCustody(sshPath, host)) {
    return sshRuleFailure(label.value, "sshPath", "ssh-path-custody-invalid");
  }
  if (!validateWorkingFolder(workingFolder)) {
    return sshRuleFailure(label.value, "cwd", "cwd-custody-invalid");
  }
  const resolved = matchSecretReference(
    fields.get("scope"),
    fields.get("reference"),
    scopes,
    adapters,
  );
  if (resolved === undefined) {
    return sshRuleFailure(label.value, "reference", "secret-reference-invalid");
  }

  return {
    ok: true,
    rule: Object.freeze({
      label,
      name,
      scope: resolved.scope,
      reference: resolved.reference,
      host: hostValue,
      port,
      user,
      hostKey,
      sshPath,
      workingFolder,
      timeoutMs,
    }),
  };
}

export function readSshAccessRules(
  rawSshRules: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
  seenLabels: Set<string>,
  validateWorkingFolder: (workingFolder: AbsolutePath) => boolean,
): SshRulesParse {
  if (rawSshRules === undefined) {
    return { ok: true, rules: Object.freeze([]) };
  }
  if (!Array.isArray(rawSshRules)) {
    return {
      ok: false,
      failure: {
        kind: "section",
        section: "sshRules",
        reason: "section-not-array",
      },
    };
  }
  const sshRules: SshAccessRule[] = [];
  for (const rawRule of rawSshRules) {
    const parsed = readSingleSshAccessRule(
      rawRule,
      scopes,
      adapters,
      host,
      validateWorkingFolder,
    );
    if (!parsed.ok) return parsed;
    if (seenLabels.has(parsed.rule.label.value)) {
      return sshRuleFailure(
        parsed.rule.label.value,
        "label",
        "duplicate-label",
      );
    }
    seenLabels.add(parsed.rule.label.value);
    sshRules.push(parsed.rule);
  }
  return { ok: true, rules: Object.freeze(sshRules) };
}

export function matchSshAccessRule(
  policy: CredentialPolicy,
  label: SecretLabel,
): SshAccessRule | undefined {
  return policy.sshRules.find((rule) => rule.label.value === label.value);
}
