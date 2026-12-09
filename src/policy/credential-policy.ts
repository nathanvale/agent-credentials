import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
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
  checkRecordKeys,
  type PolicyDigest,
  readAbsolutePath,
  readRecordMap,
  readRuleDigest,
  readRuleMilliseconds,
  readSafeEnvVarName,
  readSecretLabel,
  type SecretLabel,
} from "../shared/secret-references.ts";
import {
  checkFilePath,
  checkGitFolder,
  readHostFile,
  readTokenSecretFile,
} from "../shared/token-secret-file.ts";
import { readRootOwnedFile, validateRootChain } from "./root-chain.ts";
import { checkCallerFolderTripwirePath, ruleDigest } from "./rules.ts";
import { readSecretScopes } from "./secret-scopes.ts";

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

const rootChainPolicyModes = new Set([0o400, 0o600, 0o440, 0o640]);
const linuxBrokerPolicyModes = new Set([0o440]);
const policyMaxBytes = 256 * 1024;

type PolicyHostOwnership = Pick<
  HostSeam,
  "uid" | "ownerUidForPath" | "chainTop"
>;

export type CredentialPolicyReadSettings =
  | {
      readonly policyMode: "direct-live-fixture";
      readonly expectedDigest?: never;
      readonly expectedPolicyGid?: never;
    }
  | {
      readonly policyMode?: "root-chain" | "linux-broker";
      readonly expectedDigest?: PolicyDigest;
      readonly expectedPolicyGid?: number;
    };

function validateDirectLivePolicyFolder(
  policyFolder: string,
  host: Pick<HostSeam, "uid" | "ownerUidForPath">,
): boolean {
  try {
    const stat = lstatSync(policyFolder);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(policyFolder, stat.uid);
    if (ownerUid !== host.uid || (stat.mode & 0o777) !== 0o700) return false;
    return checkFilePath(policyFolder);
  } catch {
    return false;
  }
}

function readDirectLiveFixturePolicyText(
  policyPath: AbsolutePath,
  host: Pick<HostSeam, "uid" | "ownerUidForPath">,
): string | undefined {
  if (!validateDirectLivePolicyFolder(dirname(policyPath.value), host))
    return undefined;
  if (!checkFilePath(policyPath.value)) return undefined;
  if (checkGitFolder(dirname(policyPath.value))) return undefined;
  try {
    const fd = openSync(
      policyPath.value,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    try {
      const stat = fstatSync(fd);
      const mode = stat.mode & 0o777;
      const ownerUid = host.ownerUidForPath(policyPath.value, stat.uid);
      if (
        !stat.isFile() ||
        ownerUid !== host.uid ||
        (mode !== 0o600 && mode !== 0o400) ||
        stat.size > policyMaxBytes
      )
        return undefined;
      return readHostFile({ fd, maxBytes: policyMaxBytes })?.text;
    } finally {
      closeSync(fd);
    }
  } catch {
    return undefined;
  }
}

function validateTokenFileCustody(
  tokenPath: AbsolutePath,
  host: Pick<HostSeam, "uid" | "ownerUidForPath">,
): boolean {
  const result = readTokenSecretFile({ filePath: tokenPath, host });
  return (
    result.ok ||
    result.reason === "not-found" ||
    result.reason === "content-invalid"
  );
}

function isInsideTemporaryFolder(pathValue: string, chainTop: string): boolean {
  const tmpFolder = join("/", "tmp");
  if (chainTop !== "/") {
    const scopedTmp = join(chainTop, "tmp");
    if (pathValue === scopedTmp || pathValue.startsWith(`${scopedTmp}/`))
      return true;
    if (pathValue === chainTop || pathValue.startsWith(`${chainTop}/`))
      return false;
  }
  if (pathValue === tmpFolder || pathValue.startsWith(`${tmpFolder}/`))
    return true;
  const resolvedTmp = resolveNativeRealpath(tmpFolder);
  if (
    resolvedTmp !== undefined &&
    (pathValue === resolvedTmp || pathValue.startsWith(`${resolvedTmp}/`))
  )
    return true;
  return false;
}

function validateProgramCustody(
  program: AbsolutePath,
  host: PolicyHostOwnership,
  policyMode: CredentialPolicyReadSettings["policyMode"],
): boolean {
  try {
    const stat = lstatSync(program.value);
    if (!stat.isFile() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(program.value, stat.uid);
    if ((stat.mode & 0o022) !== 0) return false;
    if (!checkFilePath(program.value)) return false;
    if (policyMode === "linux-broker") {
      if (ownerUid !== 0) return false;
      return validateRootChain(program, host);
    }
    if (ownerUid !== host.uid && ownerUid !== 0) return false;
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
  policyMode: CredentialPolicyReadSettings["policyMode"],
): boolean {
  try {
    const stat = lstatSync(workingFolder.value);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(workingFolder.value, stat.uid);
    if ((stat.mode & 0o022) !== 0) return false;
    if (!checkFilePath(workingFolder.value)) return false;
    if (policyMode === "linux-broker") {
      if (isInsideTemporaryFolder(workingFolder.value, host.chainTop.value))
        return false;
      if (!validateRootChain(workingFolder, host)) return false;
      return ownerUid === 0 || ownerUid === host.uid;
    }
    return ownerUid === host.uid;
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
  policyMode: CredentialPolicyReadSettings["policyMode"],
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
    !validateProgramCustody(program, host, policyMode) ||
    !validateWorkingFolderCustody(workingFolder, host, policyMode)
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
  settings?: CredentialPolicyReadSettings,
): string | undefined {
  if (settings?.policyMode === "direct-live-fixture") {
    if (Reflect.get(settings, "expectedDigest") !== undefined) return undefined;
    return readDirectLiveFixturePolicyText(policyPath, host);
  }
  const opened = readRootOwnedFile({
    filePath: policyPath,
    host,
    allowedModes:
      settings?.policyMode === "linux-broker"
        ? linuxBrokerPolicyModes
        : rootChainPolicyModes,
    maxBytes: policyMaxBytes,
    ...(settings?.expectedDigest === undefined
      ? {}
      : { expectedDigest: settings.expectedDigest }),
    ...(settings?.policyMode === "linux-broker" &&
    settings.expectedPolicyGid !== undefined
      ? { expectedGid: settings.expectedPolicyGid }
      : {}),
  });
  return opened.ok ? opened.text : undefined;
}

export function readCredentialPolicy(
  policyPath: AbsolutePath,
  adapters: AdapterRegistry,
  host: PolicyHostOwnership,
  settings?: CredentialPolicyReadSettings,
): CredentialPolicyRead {
  const text = readPolicyText(policyPath, host, settings);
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
    const rule = readSingleRule(
      rawRule,
      scopes,
      adapters,
      host,
      settings?.policyMode,
    );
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
