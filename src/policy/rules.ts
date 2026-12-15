import { createHash } from "node:crypto";

type AccessRuleFields = {
  readonly label: string;
  readonly name: string;
  readonly scope: string;
  readonly reference: string;
  readonly program: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly delivery:
    | { readonly kind: "stdin" }
    | { readonly kind: "env"; readonly variable: string };
  readonly timeoutMs: number;
};

type ServiceRuleFields = {
  readonly label: string;
  readonly name: string;
  readonly scope: string;
  readonly reference: string;
  readonly executable: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly variable: string;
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

export function ruleDigest(rule: AccessRuleFields): string {
  const delivery: JsonValue =
    rule.delivery.kind === "stdin"
      ? { kind: "stdin" }
      : { kind: "env", variable: rule.delivery.variable };
  const canonical = canonicalize({
    args: [...rule.args],
    cwd: rule.cwd,
    delivery,
    label: rule.label,
    name: rule.name,
    program: rule.program,
    reference: rule.reference,
    scope: rule.scope,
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
    delivery: { kind: "env", variable: rule.variable },
    executable: rule.executable,
    formatVersion: 1,
    kind: "service",
    label: rule.label,
    name: rule.name,
    reference: rule.reference,
    scope: rule.scope,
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
