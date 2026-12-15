import { createHash } from "node:crypto";

type SecretBindingDigestFields = {
  readonly position: number;
  readonly scope: string;
  readonly reference: string;
  readonly delivery:
    | { readonly kind: "stdin" }
    | { readonly kind: "env"; readonly variable: string };
};

type AccessRuleFields = {
  readonly label: string;
  readonly name: string;
  readonly program: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly secrets: readonly SecretBindingDigestFields[];
  readonly timeoutMs: number;
};

type ServiceRuleFields = {
  readonly label: string;
  readonly name: string;
  readonly executable: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly secrets: readonly SecretBindingDigestFields[];
};

type JsonPrimitive = string | number | boolean | null;
type JsonValue =
  | JsonPrimitive
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };

function compareKeys(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function canonicalize(value: JsonValue): string {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item: JsonValue) => canonicalize(item)).join(",")}]`;
  }
  const entries = Object.entries(value).sort(([left], [right]) =>
    compareKeys(left, right),
  );
  const parts = entries.map(
    ([key, entryValue]) => `${JSON.stringify(key)}:${canonicalize(entryValue)}`,
  );
  return `{${parts.join(",")}}`;
}

function canonicalSecretBindings(
  secrets: readonly SecretBindingDigestFields[],
): readonly JsonValue[] {
  return secrets.map(
    (entry): JsonValue => ({
      delivery:
        entry.delivery.kind === "stdin"
          ? { kind: "stdin" }
          : { kind: "env", variable: entry.delivery.variable },
      position: entry.position,
      reference: entry.reference,
      scope: entry.scope,
    }),
  );
}

export function ruleDigest(rule: AccessRuleFields): string {
  const canonical = canonicalize({
    args: [...rule.args],
    cwd: rule.cwd,
    formatVersion: 2,
    kind: "access",
    label: rule.label,
    name: rule.name,
    program: rule.program,
    secrets: canonicalSecretBindings(rule.secrets),
    timeoutMs: rule.timeoutMs,
  });
  return createHash("sha256")
    .update(canonical, "utf8")
    .digest("hex")
    .slice(0, 12);
}

export function serviceRuleDigest(rule: ServiceRuleFields): string {
  const canonical = canonicalize({
    args: [...rule.args],
    cwd: rule.cwd,
    executable: rule.executable,
    formatVersion: 2,
    kind: "service",
    label: rule.label,
    name: rule.name,
    secrets: canonicalSecretBindings(rule.secrets),
  });
  return createHash("sha256")
    .update(canonical, "utf8")
    .digest("hex")
    .slice(0, 12);
}

function isStrictlyInside(childPath: string, parentPath: string): boolean {
  if (childPath === parentPath) return false;
  if (parentPath === "/") return childPath.startsWith("/");
  return childPath.startsWith(`${parentPath}/`);
}

export function checkCallerFolderTripwirePath(
  resolvedCaller: string,
  resolvedWorking: string,
  resolvedUserHome: string | undefined,
): boolean {
  if (resolvedCaller === resolvedWorking) return false;
  if (isStrictlyInside(resolvedCaller, resolvedWorking)) return false;
  if (isStrictlyInside(resolvedWorking, resolvedCaller)) {
    if (resolvedCaller === "/") return true;
    if (resolvedUserHome !== undefined && resolvedCaller === resolvedUserHome)
      return true;
    return false;
  }
  return true;
}
