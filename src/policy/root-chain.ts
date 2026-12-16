import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  realpathSync,
} from "node:fs";
import { dirname, join } from "node:path";
import type { HostSeam } from "../shared/host-seam.ts";
import { checkOwnerChainFolders } from "../shared/owner-chain.ts";
import type {
  AbsolutePath,
  PolicyDigest,
} from "../shared/secret-references.ts";
import {
  checkFilePath,
  checkGitFolder,
  readHostFile,
} from "../shared/token-secret-file.ts";

type RootOwnedFileRead =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false };

function resolveNativeRealpath(pathValue: string): string | undefined {
  try {
    return realpathSync.native(pathValue);
  } catch {
    return undefined;
  }
}

function matchesFolderOrChild(pathValue: string, folder: string): boolean {
  return pathValue === folder || pathValue.startsWith(`${folder}/`);
}

export function checkHostFolderPath(
  pathValue: string,
  chainTop: string,
): boolean {
  const scopedFolders =
    chainTop === "/"
      ? []
      : [join(chainTop, "tmp"), join(chainTop, "var", "tmp")];
  for (const scoped of scopedFolders) {
    if (matchesFolderOrChild(pathValue, scoped)) return false;
  }
  if (chainTop !== "/" && matchesFolderOrChild(pathValue, chainTop)) {
    return true;
  }
  for (const rootTmp of [join("/", "tmp"), join("/", "var", "tmp")]) {
    if (matchesFolderOrChild(pathValue, rootTmp)) return false;
    const resolved = resolveNativeRealpath(rootTmp);
    if (resolved !== undefined && matchesFolderOrChild(pathValue, resolved)) {
      return false;
    }
  }
  return true;
}

export function validateRootChain(
  targetFilePath: AbsolutePath,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
): boolean {
  return checkOwnerChainFolders(host, targetFilePath).ok;
}

export function checkRootOwnedOpCustody(
  opPath: AbsolutePath,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
):
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly reason:
        | "op-custody-invalid"
        | "op-root-chain-invalid"
        | "op-unreadable";
    } {
  try {
    const stat = lstatSync(opPath.value);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      return { ok: false, reason: "op-custody-invalid" };
    }
    if (
      host.ownerUidForPath(opPath.value, stat.uid) !== 0 ||
      (stat.mode & 0o6022) !== 0 ||
      !checkFilePath(opPath.value) ||
      !validateRootChain(opPath, host)
    ) {
      return { ok: false, reason: "op-root-chain-invalid" };
    }
    return { ok: true };
  } catch {
    return { ok: false, reason: "op-unreadable" };
  }
}

export function readRootOwnedFile(input: {
  readonly filePath: AbsolutePath;
  readonly host: Pick<HostSeam, "ownerUidForPath" | "chainTop">;
  readonly allowedModes: ReadonlySet<number>;
  readonly maxBytes: number;
  readonly expectedDigest?: PolicyDigest;
  readonly expectedGid?: number;
}): RootOwnedFileRead {
  if (!validateRootChain(input.filePath, input.host)) return { ok: false };
  if (!checkFilePath(input.filePath.value)) return { ok: false };
  if (checkGitFolder(dirname(input.filePath.value))) return { ok: false };
  try {
    const fd = openSync(
      input.filePath.value,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile()) return { ok: false };
      if (input.host.ownerUidForPath(input.filePath.value, stat.uid) !== 0)
        return { ok: false };
      if (input.expectedGid !== undefined && stat.gid !== input.expectedGid)
        return { ok: false };
      if (!input.allowedModes.has(stat.mode & 0o777)) return { ok: false };
      if (stat.size > input.maxBytes) return { ok: false };
      const read = readHostFile({ fd, maxBytes: input.maxBytes });
      if (read === undefined) return { ok: false };
      if (input.expectedDigest !== undefined) {
        const digest = createHash("sha256").update(read.bytes).digest("hex");
        if (digest !== input.expectedDigest.value) return { ok: false };
      }
      return { ok: true, text: read.text };
    } finally {
      closeSync(fd);
    }
  } catch {
    return { ok: false };
  }
}
