const millisecondsBrand: unique symbol = Symbol("Milliseconds");
const secretLabelBrand: unique symbol = Symbol("SecretLabel");
const secretScopeBrand: unique symbol = Symbol("SecretScope");
const ruleDigestBrand: unique symbol = Symbol("RuleDigest");
const policyDigestBrand: unique symbol = Symbol("PolicyDigest");
const absolutePathBrand: unique symbol = Symbol("AbsolutePath");
const safeEnvVarNameBrand: unique symbol = Symbol("SafeEnvVarName");
const onePasswordIdBrand: unique symbol = Symbol("OnePasswordId");
const onePasswordAccountBrand: unique symbol = Symbol("OnePasswordAccount");
const keychainServiceBrand: unique symbol = Symbol("KeychainService");
const keychainAccountBrand: unique symbol = Symbol("KeychainAccount");
const secretReferenceBrand: unique symbol = Symbol("SecretReference");
const sshHostBrand: unique symbol = Symbol("SshHost");
const sshHostServiceBrand: unique symbol = Symbol("SshHostService");
const sshUserBrand: unique symbol = Symbol("SshUser");
const sshHostKeyBrand: unique symbol = Symbol("SshHostKey");

export type Milliseconds = {
  readonly [millisecondsBrand]: "Milliseconds";
  readonly value: number;
};

export type SecretLabel = {
  readonly [secretLabelBrand]: "SecretLabel";
  readonly value: string;
};

export type SecretScope = {
  readonly [secretScopeBrand]: "SecretScope";
  readonly value: string;
};

export type RuleDigest = {
  readonly [ruleDigestBrand]: "RuleDigest";
  readonly value: string;
};

export type PolicyDigest = {
  readonly [policyDigestBrand]: "PolicyDigest";
  readonly value: string;
};

export type AbsolutePath = {
  readonly [absolutePathBrand]: "AbsolutePath";
  readonly value: string;
};

export type SafeEnvVarName = {
  readonly [safeEnvVarNameBrand]: "SafeEnvVarName";
  readonly value: string;
};

export type OnePasswordId = {
  readonly [onePasswordIdBrand]: "OnePasswordId";
  readonly value: string;
};

export type OnePasswordAccount = {
  readonly [onePasswordAccountBrand]: "OnePasswordAccount";
  readonly value: string;
};

export type KeychainService = {
  readonly [keychainServiceBrand]: "KeychainService";
  readonly value: string;
};

export type KeychainAccount = {
  readonly [keychainAccountBrand]: "KeychainAccount";
  readonly value: string;
};

export type SecretReference = {
  readonly [secretReferenceBrand]: "SecretReference";
  readonly value: string;
};

export type SshHost = {
  readonly [sshHostBrand]: "SshHost";
  readonly value: string;
};

export type SshHostService = {
  readonly [sshHostServiceBrand]: "SshHostService";
  readonly value: number;
};

export type SshUser = {
  readonly [sshUserBrand]: "SshUser";
  readonly value: string;
};

export type SshHostKey = {
  readonly [sshHostKeyBrand]: "SshHostKey";
  readonly value: string;
  readonly publicKeyBlob: Uint8Array;
};

type OnePasswordReferenceParts = {
  readonly reference: SecretReference;
  readonly vaultId: OnePasswordId;
  readonly itemId: OnePasswordId;
  readonly field: string;
};

type KeychainReferenceParts = {
  readonly reference: SecretReference;
  readonly service: KeychainService;
  readonly account: KeychainAccount;
};

const secretLabelPattern = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ruleDigestPattern = /^[0-9a-f]{12}$/;
const policyDigestPattern = /^[0-9a-f]{64}$/;
const safeEnvVarPattern = /^[A-Z][A-Z0-9_]{0,63}$/;
const onePasswordIdPattern = /^[a-z2-7]{26}$/;
const controlCharacterPattern = /[\p{Cc}]/u;

const deniedEnvVarNames = new Set([
  "PATH",
  "HOME",
  "LANG",
  "SHELL",
  "IFS",
  "ENV",
  "BASH_ENV",
  "TMPDIR",
]);

const deniedEnvVarPrefixes = [
  "LC_",
  "DYLD_",
  "LD_",
  "NODE_",
  "BUN_",
  "OP_",
] as const;

const defaultRuleMilliseconds = 60_000;
const minRuleMilliseconds = 1_000;
const maxRuleMilliseconds = 600_000;
const maxSshRuleMilliseconds = 3_600_000;
const defaultSshPort = 22;
const minSshPort = 1;
const maxSshPort = 65_535;
const sshHostPattern = /^[A-Za-z0-9._:-]{1,253}$/;
const sshUserPattern = /^[A-Za-z_][A-Za-z0-9._-]{0,63}$/;
const base64Pattern = /^[A-Za-z0-9+/]+={0,2}$/;
const ed25519KeyType = "ssh-ed25519";
const ed25519KeyTypeBytes = Buffer.from(ed25519KeyType, "ascii");
const ed25519PublicKeyBlobLength = 51;
const ed25519RawPublicKeyLength = 32;

export function readMilliseconds(raw: unknown): Milliseconds | undefined {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0)
    return undefined;
  return Object.freeze({
    [millisecondsBrand]: "Milliseconds" as const,
    value: raw,
  });
}

export function readRuleMilliseconds(raw: unknown): Milliseconds | undefined {
  const value = raw === undefined ? defaultRuleMilliseconds : raw;
  const parsed = readMilliseconds(value);
  if (
    parsed === undefined ||
    parsed.value < minRuleMilliseconds ||
    parsed.value > maxRuleMilliseconds
  )
    return undefined;
  return parsed;
}

export function readSshRuleMilliseconds(
  raw: unknown,
): Milliseconds | undefined {
  const value = raw === undefined ? defaultRuleMilliseconds : raw;
  const parsed = readMilliseconds(value);
  if (
    parsed === undefined ||
    parsed.value < minRuleMilliseconds ||
    parsed.value > maxSshRuleMilliseconds
  )
    return undefined;
  return parsed;
}

export function readSshHost(raw: unknown): SshHost | undefined {
  if (
    typeof raw !== "string" ||
    raw.startsWith("-") ||
    !sshHostPattern.test(raw)
  )
    return undefined;
  return Object.freeze({
    [sshHostBrand]: "SshHost" as const,
    value: raw,
  });
}

export function readSshHostService(raw: unknown): SshHostService | undefined {
  const value = raw === undefined ? defaultSshPort : raw;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < minSshPort ||
    value > maxSshPort
  )
    return undefined;
  return Object.freeze({
    [sshHostServiceBrand]: "SshHostService" as const,
    value,
  });
}

export function readSshUser(raw: unknown): SshUser | undefined {
  if (typeof raw !== "string" || !sshUserPattern.test(raw)) return undefined;
  return Object.freeze({
    [sshUserBrand]: "SshUser" as const,
    value: raw,
  });
}

export function readSshHostKey(raw: unknown): SshHostKey | undefined {
  if (
    typeof raw !== "string" ||
    raw.trim() !== raw ||
    controlCharacterPattern.test(raw)
  )
    return undefined;
  const parts = raw.split(" ");
  if (parts.length !== 2) return undefined;
  const [algorithm, encoded] = parts;
  if (
    algorithm !== ed25519KeyType ||
    encoded === undefined ||
    encoded.length === 0 ||
    encoded.length % 4 !== 0 ||
    !base64Pattern.test(encoded)
  )
    return undefined;
  const decoded = Buffer.from(encoded, "base64");
  if (
    decoded.length !== ed25519PublicKeyBlobLength ||
    decoded.toString("base64") !== encoded
  )
    return undefined;
  const typeLength = decoded.readUInt32BE(0);
  if (typeLength !== ed25519KeyTypeBytes.length) return undefined;
  if (!decoded.subarray(4, 4 + typeLength).equals(ed25519KeyTypeBytes))
    return undefined;
  const keyLengthOffset = 4 + typeLength;
  const keyLength = decoded.readUInt32BE(keyLengthOffset);
  if (keyLength !== ed25519RawPublicKeyLength) return undefined;
  return Object.freeze({
    [sshHostKeyBrand]: "SshHostKey" as const,
    value: `${ed25519KeyType} ${encoded}`,
    publicKeyBlob: new Uint8Array(decoded),
  });
}

export function readSecretLabel(raw: unknown): SecretLabel | undefined {
  if (typeof raw !== "string" || !secretLabelPattern.test(raw))
    return undefined;
  return Object.freeze({
    [secretLabelBrand]: "SecretLabel" as const,
    value: raw,
  });
}

export function readSecretScope(raw: unknown): SecretScope | undefined {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.trim() !== raw ||
    controlCharacterPattern.test(raw)
  )
    return undefined;
  return Object.freeze({
    [secretScopeBrand]: "SecretScope" as const,
    value: raw,
  });
}

export function readRuleDigest(raw: unknown): RuleDigest | undefined {
  if (typeof raw !== "string" || !ruleDigestPattern.test(raw)) return undefined;
  return Object.freeze({
    [ruleDigestBrand]: "RuleDigest" as const,
    value: raw,
  });
}

export function readPolicyDigest(raw: unknown): PolicyDigest | undefined {
  if (typeof raw !== "string" || !policyDigestPattern.test(raw))
    return undefined;
  return Object.freeze({
    [policyDigestBrand]: "PolicyDigest" as const,
    value: raw,
  });
}

export function readAbsolutePath(raw: unknown): AbsolutePath | undefined {
  if (
    typeof raw !== "string" ||
    !raw.startsWith("/") ||
    raw.includes("\0") ||
    controlCharacterPattern.test(raw)
  )
    return undefined;
  return Object.freeze({
    [absolutePathBrand]: "AbsolutePath" as const,
    value: raw,
  });
}

export function requireAbsolutePath(
  value: string,
  label: string,
): AbsolutePath {
  const parsed = readAbsolutePath(value);
  if (parsed === undefined) {
    throw new Error(`Invalid absolute path for ${label}.`);
  }
  return parsed;
}

export function readSafeEnvVarName(raw: unknown): SafeEnvVarName | undefined {
  if (typeof raw !== "string" || !safeEnvVarPattern.test(raw)) return undefined;
  if (deniedEnvVarNames.has(raw)) return undefined;
  if (deniedEnvVarPrefixes.some((prefix) => raw.startsWith(prefix)))
    return undefined;
  return Object.freeze({
    [safeEnvVarNameBrand]: "SafeEnvVarName" as const,
    value: raw,
  });
}

export function readOnePasswordId(raw: unknown): OnePasswordId | undefined {
  if (typeof raw !== "string" || !onePasswordIdPattern.test(raw))
    return undefined;
  return Object.freeze({
    [onePasswordIdBrand]: "OnePasswordId" as const,
    value: raw,
  });
}

export function readOnePasswordAccount(
  raw: unknown,
): OnePasswordAccount | undefined {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.trim() !== raw ||
    raw.startsWith("-") ||
    controlCharacterPattern.test(raw)
  )
    return undefined;
  return Object.freeze({
    [onePasswordAccountBrand]: "OnePasswordAccount" as const,
    value: raw,
  });
}

export function readSecretReference(raw: unknown): SecretReference | undefined {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    controlCharacterPattern.test(raw)
  )
    return undefined;
  return Object.freeze({
    [secretReferenceBrand]: "SecretReference" as const,
    value: raw,
  });
}

export function readOnePasswordSecretReference(
  raw: unknown,
): OnePasswordReferenceParts | undefined {
  if (
    typeof raw !== "string" ||
    !raw.startsWith("op://") ||
    raw.includes("?") ||
    raw.includes("#") ||
    controlCharacterPattern.test(raw)
  )
    return undefined;
  const parts = raw.slice("op://".length).split("/");
  if (parts.length !== 3) return undefined;
  const [vaultRaw, itemRaw, fieldRaw] = parts;
  if (
    fieldRaw === undefined ||
    fieldRaw.length === 0 ||
    fieldRaw === "." ||
    fieldRaw.includes("..") ||
    fieldRaw.includes(",") ||
    fieldRaw.includes("=")
  )
    return undefined;
  const vaultId = readOnePasswordId(vaultRaw);
  const itemId = readOnePasswordId(itemRaw);
  const reference = readSecretReference(raw);
  if (vaultId === undefined || itemId === undefined || reference === undefined)
    return undefined;
  return Object.freeze({ reference, vaultId, itemId, field: fieldRaw });
}

function isValidKeychainPart(raw: string): boolean {
  return (
    raw.length > 0 &&
    raw.trim() === raw &&
    !raw.startsWith("-") &&
    raw !== "." &&
    !raw.includes("..") &&
    !raw.includes("/") &&
    !raw.includes("?") &&
    !raw.includes("#") &&
    !controlCharacterPattern.test(raw)
  );
}

export function readKeychainService(raw: unknown): KeychainService | undefined {
  if (typeof raw !== "string" || !isValidKeychainPart(raw)) return undefined;
  return Object.freeze({
    [keychainServiceBrand]: "KeychainService" as const,
    value: raw,
  });
}

export function readKeychainAccount(raw: unknown): KeychainAccount | undefined {
  if (typeof raw !== "string" || !isValidKeychainPart(raw)) return undefined;
  return Object.freeze({
    [keychainAccountBrand]: "KeychainAccount" as const,
    value: raw,
  });
}

export function readKeychainSecretReference(
  raw: unknown,
): KeychainReferenceParts | undefined {
  if (
    typeof raw !== "string" ||
    !raw.startsWith("keychain://") ||
    raw.includes("?") ||
    raw.includes("#") ||
    controlCharacterPattern.test(raw)
  )
    return undefined;
  const parts = raw.slice("keychain://".length).split("/");
  if (parts.length !== 2) return undefined;
  const [serviceRaw, accountRaw] = parts;
  const service = readKeychainService(serviceRaw);
  const account = readKeychainAccount(accountRaw);
  const reference = readSecretReference(raw);
  if (service === undefined || account === undefined || reference === undefined)
    return undefined;
  return Object.freeze({ reference, service, account });
}

export function checkRecordKeys(
  fields: ReadonlyMap<string, unknown>,
  allowed: ReadonlySet<string>,
): boolean {
  for (const key of fields.keys()) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

export function readRecordMap(
  value: unknown,
): ReadonlyMap<string, unknown> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return undefined;
  return new Map(Object.entries(value));
}
