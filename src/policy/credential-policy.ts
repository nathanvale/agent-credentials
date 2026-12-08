import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { dirname, join } from "node:path";
import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import type {
  AccessRule,
  CredentialPolicy,
  CredentialPolicyRead,
  SecretDelivery,
  TripwireCheck,
} from "../shared/credential-policy.ts";
import type { HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  readAbsolutePath,
  readRuleDigest,
  readRuleMilliseconds,
  readSafeEnvVarName,
  readSecretLabel,
  type SecretLabel,
} from "../shared/secret-references.ts";
import { checkCallerFolderTripwirePath, ruleDigest } from "./rules.ts";
import {
  checkRecordKeys,
  readRecordMap,
  readSecretScopes,
} from "./secret-scopes.ts";

const rootKeys = new Set(["scopes", "rules"]);
const stdinDeliveryKeys = new Set(["kind"]);
const envDeliveryKeys = new Set(["kind", "variable"]);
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

function isErrorCode(error: unknown, code: string): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    Reflect.get(error, "code") === code
  );
}

function isInsideGitWorkTree(folderPath: string): boolean {
  let current = folderPath;
  for (;;) {
    if (
      lstatSync(join(current, ".git"), { throwIfNoEntry: false }) !== undefined
    )
      return true;
    const parent = dirname(current);
    if (parent === current) return false;
    current = parent;
  }
}

function isExactRealpath(pathValue: string): boolean {
  try {
    return realpathSync.native(pathValue) === pathValue;
  } catch {
    return false;
  }
}

type PolicyHostOwnership = Pick<HostSeam, "uid" | "ownerUidForPath">;

function validatePolicyFolderCustody(
  policyFolder: string,
  host: PolicyHostOwnership,
): boolean {
  try {
    const stat = lstatSync(policyFolder);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(policyFolder, stat.uid);
    if (ownerUid !== host.uid || (stat.mode & 0o777) !== 0o700) return false;
    return isExactRealpath(policyFolder);
  } catch {
    return false;
  }
}

function openPrivateOwnedFile(
  filePath: AbsolutePath,
  host: PolicyHostOwnership,
  readText: boolean,
): { readonly ok: true; readonly text: string } | { readonly ok: false } {
  if (!isExactRealpath(filePath.value)) return { ok: false };
  try {
    const fd = openSync(
      filePath.value,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    try {
      const stat = fstatSync(fd);
      const mode = stat.mode & 0o777;
      const ownerUid = host.ownerUidForPath(filePath.value, stat.uid);
      if (
        !stat.isFile() ||
        ownerUid !== host.uid ||
        (mode !== 0o600 && mode !== 0o400)
      )
        return { ok: false };
      return {
        ok: true,
        text: readText
          ? new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(fd))
          : "",
      };
    } finally {
      closeSync(fd);
    }
  } catch {
    return { ok: false };
  }
}

function validateTokenFileCustody(
  tokenPath: AbsolutePath,
  host: PolicyHostOwnership,
): boolean {
  try {
    const preStat = lstatSync(tokenPath.value);
    if (!preStat.isFile() || preStat.isSymbolicLink()) return false;
  } catch (error) {
    return isErrorCode(error, "ENOENT");
  }
  if (!openPrivateOwnedFile(tokenPath, host, false).ok) return false;
  return !isInsideGitWorkTree(dirname(tokenPath.value));
}

function validateProgramCustody(
  program: AbsolutePath,
  host: PolicyHostOwnership,
): boolean {
  try {
    const stat = lstatSync(program.value);
    if (!stat.isFile() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(program.value, stat.uid);
    if (ownerUid !== host.uid && ownerUid !== 0) return false;
    if ((stat.mode & 0o022) !== 0) return false;
    if (!isExactRealpath(program.value)) return false;
    const parentStat = lstatSync(dirname(program.value));
    if (!parentStat.isDirectory() || (parentStat.mode & 0o022) !== 0)
      return false;
    return true;
  } catch {
    return false;
  }
}

function validateWorkingFolderCustody(
  workingFolder: AbsolutePath,
  host: PolicyHostOwnership,
): boolean {
  try {
    const stat = lstatSync(workingFolder.value);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(workingFolder.value, stat.uid);
    if (ownerUid !== host.uid || (stat.mode & 0o022) !== 0) return false;
    return isExactRealpath(workingFolder.value);
  } catch {
    return false;
  }
}

function readDelivery(rawDelivery: unknown): SecretDelivery | undefined {
  if (rawDelivery === undefined) return Object.freeze({ kind: "stdin" });
  const fields = readRecordMap(rawDelivery);
  if (fields === undefined) return undefined;
  const kind = fields.get("kind");
  if (kind === "stdin") {
    if (!checkRecordKeys(fields, stdinDeliveryKeys)) return undefined;
    return Object.freeze({ kind: "stdin" });
  }
  if (kind === "env") {
    if (!checkRecordKeys(fields, envDeliveryKeys)) return undefined;
    const variable = readSafeEnvVarName(fields.get("variable"));
    if (variable === undefined) return undefined;
    return Object.freeze({ kind: "env", variable });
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
  host: PolicyHostOwnership,
): AccessRule | undefined {
  const fields = readRecordMap(rawRule);
  if (fields === undefined || !checkRecordKeys(fields, ruleKeys))
    return undefined;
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

  if (
    !validateProgramCustody(program, host) ||
    !validateWorkingFolderCustody(workingFolder, host)
  )
    return undefined;

  const scopeSettings = scopes.get(scopeRaw);
  if (scopeSettings === undefined) return undefined;
  const adapter = adapters.get(scopeSettings.adapter);
  if (adapter === undefined) return undefined;
  const reference = adapter.validateSecretReference(
    referenceRaw,
    scopeSettings,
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

function readPolicyText(
  policyPath: AbsolutePath,
  host: PolicyHostOwnership,
): string | undefined {
  if (!validatePolicyFolderCustody(dirname(policyPath.value), host))
    return undefined;
  const opened = openPrivateOwnedFile(policyPath, host, true);
  return opened.ok ? opened.text : undefined;
}

export function readCredentialPolicy(
  policyPath: AbsolutePath,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
): CredentialPolicyRead {
  const text = readPolicyText(policyPath, host);
  if (text === undefined) return { ok: false, reason: "policy-unreadable" };

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(text);
  } catch {
    return { ok: false, reason: "policy-json-invalid" };
  }

  const root = readRecordMap(parsedJson);
  if (root === undefined || !checkRecordKeys(root, rootKeys))
    return { ok: false, reason: "policy-shape-invalid" };

  const scopes = readSecretScopes(root.get("scopes"), adapters, (tokenPath) =>
    validateTokenFileCustody(tokenPath, host),
  );
  const rawRules = root.get("rules");
  if (scopes === undefined || !Array.isArray(rawRules))
    return { ok: false, reason: "policy-sections-invalid" };

  const rules: AccessRule[] = [];
  const seenLabels = new Set<string>();
  for (const rawRule of rawRules) {
    const rule = readSingleRule(rawRule, scopes, adapters, host);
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
