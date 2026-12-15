import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import {
  type EnvSecretBinding,
  type EnvSecretBindings,
  readSecretPosition,
  type SecretBindings,
  type SecretDelivery,
  type SecretPosition,
  secretBindingLimit,
  type StandardInputSecretBinding,
} from "../shared/credential-policy.ts";
import {
  checkRecordKeys,
  readRecordMap,
  readSafeEnvVarName,
  type SecretReference,
  type SecretScope,
} from "../shared/secret-references.ts";
import { matchSecretReference } from "./ssh-access-rules.ts";

const secretBindingKeys = new Set(["scope", "reference", "delivery"]);
const stdinDeliveryKeys = new Set(["kind"]);
const envDeliveryKeys = new Set(["kind", "variable"]);

type BindingsFailure = {
  readonly ok: false;
  readonly field: string;
  readonly reason: string;
};

type AccessBindingsParse =
  | { readonly ok: true; readonly bindings: SecretBindings }
  | BindingsFailure;

type ServiceBindingsParse =
  | { readonly ok: true; readonly bindings: EnvSecretBindings }
  | BindingsFailure;

type ParsedEntry = {
  readonly position: SecretPosition;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
  readonly rawDelivery: unknown;
};

type ParsedRawEntry = ({ readonly ok: true } & ParsedEntry) | BindingsFailure;

function countFailure(): BindingsFailure {
  return {
    ok: false,
    field: "secrets",
    reason: "secret-bindings-count-invalid",
  };
}

function readAccessDelivery(rawDelivery: unknown): SecretDelivery | undefined {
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

function readServiceDelivery(
  rawDelivery: unknown,
): Extract<SecretDelivery, { readonly kind: "env" }> | undefined {
  const fields = readRecordMap(rawDelivery);
  if (
    fields === undefined ||
    fields.get("kind") !== "env" ||
    !checkRecordKeys(fields, envDeliveryKeys)
  ) {
    return undefined;
  }
  const variable = readSafeEnvVarName(fields.get("variable"));
  if (variable === undefined) return undefined;
  return Object.freeze({ kind: "env" as const, variable });
}

function parseRawBindingEntry(
  rawEntry: unknown,
  index: number,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
): ParsedRawEntry {
  const position = readSecretPosition(index);
  const fields = readRecordMap(rawEntry);
  if (
    position === undefined ||
    fields === undefined ||
    !checkRecordKeys(fields, secretBindingKeys)
  ) {
    return {
      ok: false,
      field: "secrets",
      reason: "secret-binding-shape-invalid",
    };
  }
  const resolved = matchSecretReference(
    fields.get("scope"),
    fields.get("reference"),
    scopes,
    adapters,
  );
  if (resolved === undefined) {
    return {
      ok: false,
      field: "secrets",
      reason: "secret-reference-invalid",
    };
  }
  return {
    ok: true,
    position,
    scope: resolved.scope,
    reference: resolved.reference,
    rawDelivery: fields.get("delivery"),
  };
}

function wrapEnvOnlyBindings(
  envBindings: readonly EnvSecretBinding[],
): ServiceBindingsParse {
  const [firstEnv, ...restEnv] = envBindings;
  if (firstEnv === undefined) return countFailure();
  return {
    ok: true,
    bindings: Object.freeze({
      kind: "env-only" as const,
      env: Object.freeze([firstEnv, ...restEnv] as const),
    }),
  };
}

export function readRuleSecretField(
  fields: ReadonlyMap<string, unknown>,
): string | undefined {
  if (fields.has("reference")) return "reference";
  if (fields.has("delivery")) return "delivery";
  if (fields.has("scope")) return "scope";
  return undefined;
}

function readRawBindingEntries(
  rawSecrets: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
):
  | { readonly ok: true; readonly entries: readonly ParsedEntry[] }
  | BindingsFailure {
  if (
    !Array.isArray(rawSecrets) ||
    rawSecrets.length === 0 ||
    rawSecrets.length > secretBindingLimit
  ) {
    return countFailure();
  }
  const entries: ParsedEntry[] = [];
  for (let index = 0; index < rawSecrets.length; index += 1) {
    const entry = parseRawBindingEntry(
      rawSecrets[index],
      index,
      scopes,
      adapters,
    );
    if (!entry.ok) return entry;
    entries.push(entry);
  }
  return { ok: true, entries };
}

function appendEnvBinding(
  envBindings: EnvSecretBinding[],
  seenVariables: Set<string>,
  entry: ParsedEntry,
  delivery: Extract<SecretDelivery, { readonly kind: "env" }>,
): BindingsFailure | undefined {
  if (seenVariables.has(delivery.variable.value)) {
    return { ok: false, field: "secrets", reason: "duplicate-env-variable" };
  }
  seenVariables.add(delivery.variable.value);
  envBindings.push(
    Object.freeze({
      position: entry.position,
      scope: entry.scope,
      reference: entry.reference,
      delivery,
    }),
  );
  return undefined;
}

export function readAccessSecretBindings(
  rawSecrets: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
): AccessBindingsParse {
  const parsed = readRawBindingEntries(rawSecrets, scopes, adapters);
  if (!parsed.ok) return parsed;

  let stdinBinding: StandardInputSecretBinding | undefined;
  const envBindings: EnvSecretBinding[] = [];
  const seenVariables = new Set<string>();

  for (const entry of parsed.entries) {
    const delivery = readAccessDelivery(entry.rawDelivery);
    if (delivery === undefined) {
      return { ok: false, field: "secrets", reason: "secret-delivery-invalid" };
    }
    if (delivery.kind === "stdin") {
      if (stdinBinding !== undefined) {
        return {
          ok: false,
          field: "secrets",
          reason: "duplicate-stdin-delivery",
        };
      }
      stdinBinding = Object.freeze({
        position: entry.position,
        scope: entry.scope,
        reference: entry.reference,
        delivery,
      });
      continue;
    }
    const duplicate = appendEnvBinding(
      envBindings,
      seenVariables,
      entry,
      delivery,
    );
    if (duplicate !== undefined) return duplicate;
  }

  if (stdinBinding !== undefined) {
    return {
      ok: true,
      bindings: Object.freeze({
        kind: "stdin-and-env" as const,
        stdin: stdinBinding,
        env: Object.freeze(envBindings),
      }),
    };
  }
  return wrapEnvOnlyBindings(envBindings);
}

export function readServiceSecretBindings(
  rawSecrets: unknown,
  scopes: ReadonlyMap<string, SecretScopeSettings>,
  adapters: AdapterRegistry,
): ServiceBindingsParse {
  const parsed = readRawBindingEntries(rawSecrets, scopes, adapters);
  if (!parsed.ok) return parsed;

  const envBindings: EnvSecretBinding[] = [];
  const seenVariables = new Set<string>();

  for (const entry of parsed.entries) {
    const delivery = readServiceDelivery(entry.rawDelivery);
    if (delivery === undefined) {
      return { ok: false, field: "secrets", reason: "secret-delivery-invalid" };
    }
    const duplicate = appendEnvBinding(
      envBindings,
      seenVariables,
      entry,
      delivery,
    );
    if (duplicate !== undefined) return duplicate;
  }
  return wrapEnvOnlyBindings(envBindings);
}
