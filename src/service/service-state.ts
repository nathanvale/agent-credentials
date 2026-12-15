import { lstatSync, mkdirSync } from "node:fs";
import { join } from "node:path";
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

export function readServiceFolders(platform: NodeJS.Platform): ServiceFolders {
  const base =
    platform === "darwin" ? join("/", "private", "var") : join("/", "var");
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
  };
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
