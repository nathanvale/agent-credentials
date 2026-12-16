import { lstatSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import type { HostSeam, ServiceFolders } from "../shared/host-seam.ts";
import {
  checkOwnerChain,
  checkOwnerChainFolders,
  formatOwnerChainFailure,
} from "../shared/owner-chain.ts";
import {
  type AbsolutePath,
  requireAbsolutePath,
  type SecretLabel,
} from "../shared/secret-references.ts";

const privateFolderMode = 0o700;

type ServiceStateRead =
  | { readonly ok: true }
  | { readonly ok: false; readonly detail: string };

type ServiceFoldersFull = {
  readonly log: AbsolutePath;
  readonly run: AbsolutePath;
  readonly state: AbsolutePath;
  readonly readiness: AbsolutePath;
  readonly units: AbsolutePath;
  readonly logRotation: AbsolutePath;
  readonly frontPath: AbsolutePath;
};

export function readServiceFolders(
  platform: NodeJS.Platform,
): ServiceFoldersFull {
  const base =
    platform === "darwin" ? join("/", "private", "var") : join("/", "var");
  const units =
    platform === "darwin"
      ? join("/", "Library", "LaunchDaemons")
      : join("/", "etc", "systemd", "system");
  const logRotation =
    platform === "darwin"
      ? join("/", "private", "etc", "newsyslog.d")
      : join("/", "etc", "logrotate.d");
  return {
    log: requireAbsolutePath(
      join(base, "log", "agent-credentials"),
      "serviceLogFolder",
    ),
    run: requireAbsolutePath(
      join(base, "lib", "agent-credentials", "run"),
      "serviceRunFolder",
    ),
    state: requireAbsolutePath(
      join(base, "lib", "agent-credentials", "service-state"),
      "serviceStateFolder",
    ),
    readiness: requireAbsolutePath(
      join(base, "lib", "agent-credentials", "service-status"),
      "serviceReadinessFolder",
    ),
    units: requireAbsolutePath(units, "serviceUnitsFolder"),
    logRotation: requireAbsolutePath(logRotation, "serviceLogRotationFolder"),
    frontPath: requireAbsolutePath(
      join("/", "usr", "local", "bin", "credentials"),
      "serviceFrontPath",
    ),
  };
}

export function matchServiceFolders(
  platform: NodeJS.Platform,
  overrides?: ServiceFolders,
): ServiceFoldersFull {
  const defaults = readServiceFolders(platform);
  if (overrides === undefined) return defaults;
  const sandboxParent = dirname(overrides.state.value);
  return {
    log: overrides.log,
    run: overrides.run,
    state: overrides.state,
    readiness:
      overrides.readiness ??
      requireAbsolutePath(
        join(sandboxParent, "service-status"),
        "serviceReadinessFolder",
      ),
    units:
      overrides.units ??
      requireAbsolutePath(join(sandboxParent, "units"), "serviceUnitsFolder"),
    logRotation:
      overrides.logRotation ??
      requireAbsolutePath(
        join(sandboxParent, "log-rotation"),
        "serviceLogRotationFolder",
      ),
    frontPath: overrides.frontPath ?? defaults.frontPath,
  };
}

export function serviceReadinessSummaryFile(
  readinessFolder: AbsolutePath,
  label: SecretLabel,
): AbsolutePath {
  return requireAbsolutePath(
    join(readinessFolder.value, `${label.value}.json`),
    "serviceReadinessSummaryFile",
  );
}

export function serviceLaunchStateRoot(state: AbsolutePath): AbsolutePath {
  return requireAbsolutePath(
    join(state.value, "journal"),
    "serviceLaunchStateRoot",
  );
}

export function launchLedgerFile(
  state: AbsolutePath,
  label: SecretLabel,
): string {
  return join(state.value, "ledger", label.value);
}

export function refusedMarkerFile(
  state: AbsolutePath,
  label: SecretLabel,
): string {
  return join(state.value, "refused", label.value);
}

export function readServiceState(input: {
  readonly host: Pick<HostSeam, "ownerUidForPath" | "chainTop">;
  readonly state: AbsolutePath;
}): ServiceStateRead {
  const ancestors = checkOwnerChainFolders(input.host, input.state);
  if (!ancestors.ok) {
    return { ok: false, detail: formatOwnerChainFailure(ancestors) };
  }
  const folders = [
    input.state,
    requireAbsolutePath(join(input.state.value, "ledger"), "ledgerFolder"),
    requireAbsolutePath(join(input.state.value, "refused"), "refusedFolder"),
  ];
  for (const folder of folders) {
    try {
      mkdirSync(folder.value, { mode: privateFolderMode });
    } catch (error) {
      if (Reflect.get(Object(error), "code") !== "EEXIST") {
        return { ok: false, detail: `${folder.value} (folder: missing)` };
      }
    }
    const checked = checkOwnerChain({
      host: input.host,
      path: folder,
      expected: { kind: "root-only-private" },
    });
    if (!checked.ok) {
      return { ok: false, detail: formatOwnerChainFailure(checked) };
    }
    if (!lstatSync(folder.value).isDirectory()) {
      return { ok: false, detail: `${folder.value} (leaf: not-folder)` };
    }
  }
  return { ok: true };
}
