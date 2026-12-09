import { lstatSync } from "node:fs";
import { join } from "node:path";
import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import type {
  CredentialPolicy,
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
): SshAccessRule | undefined {
  const fields = readRecordMap(rawRule);
  if (fields === undefined || !checkRecordKeys(fields, sshRuleKeys)) {
    return undefined;
  }
  const label = readSecretLabel(fields.get("label"));
  const hostValue = readSshHost(fields.get("host"));
  const port = readSshHostService(fields.get("port"));
  const user = readSshUser(fields.get("user"));
  const hostKey = readSshHostKey(fields.get("hostKey"));
  const sshPath = readSshRulePath(fields.get("sshPath"));
  const workingFolder = readAbsolutePath(fields.get("cwd"));
  const timeoutMs = readSshRuleMilliseconds(fields.get("timeoutMs"));
  if (
    label === undefined ||
    hostValue === undefined ||
    port === undefined ||
    user === undefined ||
    hostKey === undefined ||
    sshPath === undefined ||
    workingFolder === undefined ||
    timeoutMs === undefined
  ) {
    return undefined;
  }
  const name = readSshRuleName(fields.get("name"), label.value);
  if (name === undefined) return undefined;
  if (
    !validateSshPathCustody(sshPath, host) ||
    !validateWorkingFolder(workingFolder)
  ) {
    return undefined;
  }
  const resolved = matchSecretReference(
    fields.get("scope"),
    fields.get("reference"),
    scopes,
    adapters,
  );
  if (resolved === undefined) return undefined;

  return Object.freeze({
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
  });
}

export function readSshAccessRules(
  rawSshRules: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
  seenLabels: Set<string>,
  validateWorkingFolder: (workingFolder: AbsolutePath) => boolean,
): readonly SshAccessRule[] | undefined {
  if (rawSshRules === undefined) return Object.freeze([]);
  if (!Array.isArray(rawSshRules)) return undefined;
  const sshRules: SshAccessRule[] = [];
  for (const rawRule of rawSshRules) {
    const rule = readSingleSshAccessRule(
      rawRule,
      scopes,
      adapters,
      host,
      validateWorkingFolder,
    );
    if (rule === undefined || seenLabels.has(rule.label.value)) {
      return undefined;
    }
    seenLabels.add(rule.label.value);
    sshRules.push(rule);
  }
  return Object.freeze(sshRules);
}

export function matchSshAccessRule(
  policy: CredentialPolicy,
  label: SecretLabel,
): SshAccessRule | undefined {
  return policy.sshRules.find((rule) => rule.label.value === label.value);
}
