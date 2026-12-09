import type {
  AdapterRegistry,
  CredentialAdapterName,
  SecretScopeSettings,
  TokenSource,
} from "../shared/credential-adapter.ts";
import {
  type AbsolutePath,
  readAbsolutePath,
  readKeychainService,
  readOnePasswordAccount,
  readOnePasswordId,
  readSecretScope,
  type SecretScope,
} from "../shared/secret-references.ts";

const serviceAccountScopeKeys = new Set(["adapter", "vaultId", "tokenSource"]);
const desktopAppScopeKeys = new Set(["adapter", "vaultId", "account"]);
const keychainScopeKeys = new Set(["adapter", "service"]);
const inMemoryScopeKeys = new Set(["adapter"]);
const keychainTokenSourceKeys = new Set(["kind", "service", "account"]);
const hostFileTokenSourceKeys = new Set(["kind", "path"]);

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

function readAdapterName(value: unknown): CredentialAdapterName | undefined {
  if (
    value === "service-account" ||
    value === "desktop-app" ||
    value === "keychain" ||
    value === "in-memory-test"
  )
    return value;
  return undefined;
}

function readTokenSource(
  value: unknown,
  validateTokenFile: (path: AbsolutePath) => boolean,
): TokenSource | undefined {
  const fields = readRecordMap(value);
  if (fields === undefined) return undefined;
  const kind = fields.get("kind");
  if (kind === "macos-keychain") {
    if (!checkRecordKeys(fields, keychainTokenSourceKeys)) return undefined;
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
    if (!checkRecordKeys(fields, hostFileTokenSourceKeys)) return undefined;
    const path = readAbsolutePath(fields.get("path"));
    if (path === undefined || !validateTokenFile(path)) return undefined;
    return Object.freeze({ kind: "host-secret-file", path });
  }
  return undefined;
}

function readDesktopAppScopeSettings(
  scope: SecretScope,
  settingsFields: ReadonlyMap<string, unknown>,
): SecretScopeSettings | undefined {
  if (!checkRecordKeys(settingsFields, desktopAppScopeKeys)) return undefined;
  const vaultId = readOnePasswordId(settingsFields.get("vaultId"));
  const account = readOnePasswordAccount(settingsFields.get("account"));
  if (vaultId === undefined || account === undefined) return undefined;
  return Object.freeze({ scope, adapter: "desktop-app", vaultId, account });
}

function readKeychainScopeSettings(
  scope: SecretScope,
  settingsFields: ReadonlyMap<string, unknown>,
): SecretScopeSettings | undefined {
  if (!checkRecordKeys(settingsFields, keychainScopeKeys)) return undefined;
  const service = readKeychainService(settingsFields.get("service"));
  if (service === undefined) return undefined;
  return Object.freeze({ scope, adapter: "keychain", service });
}

function readServiceAccountScopeSettings(
  scope: SecretScope,
  settingsFields: ReadonlyMap<string, unknown>,
  validateTokenFile: (path: AbsolutePath) => boolean,
): SecretScopeSettings | undefined {
  if (!checkRecordKeys(settingsFields, serviceAccountScopeKeys))
    return undefined;
  const vaultId = readOnePasswordId(settingsFields.get("vaultId"));
  const tokenSource = readTokenSource(
    settingsFields.get("tokenSource"),
    validateTokenFile,
  );
  if (vaultId === undefined || tokenSource === undefined) return undefined;
  return Object.freeze({
    scope,
    adapter: "service-account",
    vaultId,
    tokenSource,
  });
}

function readScopeSettings(
  scopeKey: string,
  rawSettings: unknown,
  adapters: AdapterRegistry,
  validateTokenFile: (path: AbsolutePath) => boolean,
): SecretScopeSettings | undefined {
  const scope = readSecretScope(scopeKey);
  const settingsFields = readRecordMap(rawSettings);
  if (scope === undefined || settingsFields === undefined) return undefined;
  const adapterName = readAdapterName(settingsFields.get("adapter"));
  if (adapterName === undefined || !adapters.has(adapterName)) return undefined;
  switch (adapterName) {
    case "in-memory-test":
      return checkRecordKeys(settingsFields, inMemoryScopeKeys)
        ? Object.freeze({ scope, adapter: adapterName })
        : undefined;
    case "desktop-app":
      return readDesktopAppScopeSettings(scope, settingsFields);
    case "keychain":
      return readKeychainScopeSettings(scope, settingsFields);
    case "service-account":
      return readServiceAccountScopeSettings(
        scope,
        settingsFields,
        validateTokenFile,
      );
    default: {
      const unhandled: never = adapterName;
      throw new Error(`Unhandled adapter name: ${String(unhandled)}`);
    }
  }
}

export function readSecretScopes(
  rawScopes: unknown,
  adapters: AdapterRegistry,
  validateTokenFile: (path: AbsolutePath) => boolean,
): ReadonlyMap<string, SecretScopeSettings> | undefined {
  const scopeEntries = readRecordMap(rawScopes);
  if (scopeEntries === undefined) return undefined;
  const parsed = new Map<string, SecretScopeSettings>();
  for (const [scopeKey, rawSettings] of scopeEntries) {
    const settings = readScopeSettings(
      scopeKey,
      rawSettings,
      adapters,
      validateTokenFile,
    );
    if (settings === undefined) return undefined;
    parsed.set(settings.scope.value, settings);
  }
  return parsed;
}
