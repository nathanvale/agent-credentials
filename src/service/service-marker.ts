import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
} from "node:fs";
import { join } from "node:path";
import type { AbsolutePath, SecretLabel } from "../shared/secret-references.ts";

type ServiceMarkerFileKind = "line" | "plist" | "json";

type ManagedFileCheck =
  | { readonly kind: "absent" }
  | { readonly kind: "managed" }
  | { readonly kind: "unmarked" }
  | { readonly kind: "unsafe"; readonly reason: string };

const markerReadLimitBytes = 65_536;
const credentialsReleaseBinaryPath = join(
  "/",
  "usr",
  "local",
  "bin",
  "credentials",
);

export function serviceUserMarker(label: SecretLabel): string {
  return `agent-credentials-managed service=${label.value}`;
}

export function serviceTextFileMarker(label: SecretLabel): string {
  return `# agent-credentials-managed: service=${label.value}`;
}

export function servicePlistFileMarker(label: SecretLabel): string {
  return `<!-- agent-credentials-managed: service=${label.value} -->`;
}

export function serviceSudoArgv(
  subcommand: "plan" | "install" | "status" | "restart" | "uninstall",
  label?: SecretLabel,
  extraArgs: readonly string[] = [],
): readonly string[] {
  return [
    "sudo",
    credentialsReleaseBinaryPath,
    "service",
    subcommand,
    ...(label === undefined ? [] : ["--label", label.value]),
    ...extraArgs,
  ];
}

function checkManagedFileContent(
  content: string,
  kind: ServiceMarkerFileKind,
  label: SecretLabel,
): boolean {
  switch (kind) {
    case "line":
      return content
        .split(/\r?\n/u)
        .some((line) => line.trim() === serviceTextFileMarker(label));
    case "plist":
      return content.includes(servicePlistFileMarker(label));
    case "json":
      try {
        const parsed: unknown = JSON.parse(content);
        if (typeof parsed !== "object" || parsed === null) return false;
        return (
          Reflect.get(parsed, "managedBy") === "agent-credentials" &&
          Reflect.get(parsed, "label") === label.value
        );
      } catch {
        return false;
      }
    default: {
      const unhandled: never = kind;
      return unhandled;
    }
  }
}

export function checkMarkedFile(
  path: AbsolutePath,
  kind: ServiceMarkerFileKind,
  label: SecretLabel,
): ManagedFileCheck {
  let stat;
  try {
    stat = lstatSync(path.value);
  } catch (error) {
    return Reflect.get(Object(error), "code") === "ENOENT"
      ? { kind: "absent" }
      : { kind: "unsafe", reason: "unreadable" };
  }
  if (stat.isSymbolicLink()) return { kind: "unsafe", reason: "symlink" };
  if (!stat.isFile()) return { kind: "unsafe", reason: "not-file" };
  if (stat.size > markerReadLimitBytes) {
    return { kind: "unsafe", reason: "over-limit" };
  }
  let fd: number;
  try {
    fd = openSync(
      path.value,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
  } catch {
    return { kind: "unsafe", reason: "unreadable" };
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size > markerReadLimitBytes) {
      return { kind: "unsafe", reason: "not-file" };
    }
    const content = readFileSync(fd, "utf8");
    return checkManagedFileContent(content, kind, label)
      ? { kind: "managed" }
      : { kind: "unmarked" };
  } catch {
    return { kind: "unsafe", reason: "unreadable" };
  } finally {
    closeSync(fd);
  }
}
