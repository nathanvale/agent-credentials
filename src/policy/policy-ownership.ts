import { closeSync, constants, fstatSync, lstatSync, openSync } from "node:fs";
import { dirname } from "node:path";
import type { HostSeam } from "../shared/host-seam.ts";
import type {
  AbsolutePath,
  PolicyDigest,
} from "../shared/secret-references.ts";
import {
  checkFilePath,
  checkGitFolder,
  readHostFile,
  readTokenSecretFile,
} from "../shared/token-secret-file.ts";
import {
  checkHostFolderPath,
  readRootOwnedFile,
  validateRootChain,
} from "./root-chain.ts";

const rootChainPolicyModes = new Set([0o400, 0o600, 0o440, 0o640]);
const linuxBrokerPolicyModes = new Set([0o440]);
const policyMaxBytes = 256 * 1024;

export type PolicyHostOwnership = Pick<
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

function isRootPrivateFolder(
  folderPath: string,
  host: Pick<HostSeam, "ownerUidForPath">,
): boolean {
  try {
    const stat = lstatSync(folderPath);
    return (
      stat.isDirectory() &&
      !stat.isSymbolicLink() &&
      host.ownerUidForPath(folderPath, stat.uid) === 0 &&
      (stat.mode & 0o077) === 0
    );
  } catch {
    return false;
  }
}

function isRootPrivateServiceToken(
  tokenPath: AbsolutePath,
  host: Pick<HostSeam, "ownerUidForPath">,
): boolean {
  const parentFolder = dirname(tokenPath.value);
  if (checkGitFolder(parentFolder)) return false;
  try {
    if (!checkFilePath(tokenPath.value)) return false;
    const stat = lstatSync(tokenPath.value);
    return (
      stat.isFile() &&
      !stat.isSymbolicLink() &&
      host.ownerUidForPath(tokenPath.value, stat.uid) === 0 &&
      (stat.mode & 0o777) === 0o400
    );
  } catch (error) {
    return (
      error instanceof Error &&
      Object.hasOwn(error, "code") &&
      Reflect.get(error, "code") === "EACCES" &&
      isRootPrivateFolder(parentFolder, host)
    );
  }
}

export function validateTokenFileOwnership(
  tokenPath: AbsolutePath,
  host: Pick<HostSeam, "uid" | "ownerUidForPath">,
  options?: { readonly allowRootPrivateForServiceScope?: boolean },
): boolean {
  const result = readTokenSecretFile({ filePath: tokenPath, host });
  if (
    result.ok ||
    result.reason === "not-found" ||
    result.reason === "content-invalid"
  ) {
    return true;
  }
  if (
    options?.allowRootPrivateForServiceScope === true &&
    host.uid !== 0 &&
    result.reason === "file-invalid"
  ) {
    return isRootPrivateServiceToken(tokenPath, host);
  }
  return false;
}

export function validateProgramOwnership(
  program: AbsolutePath,
  host: PolicyHostOwnership,
  policyMode: CredentialPolicyReadSettings["policyMode"],
): boolean {
  try {
    const stat = lstatSync(program.value);
    if (!stat.isFile() || stat.isSymbolicLink()) return false;
    const ownerUid = host.ownerUidForPath(program.value, stat.uid);
    if ((stat.mode & 0o6022) !== 0) return false;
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

export function validateWorkingFolderOwnership(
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
      if (!checkHostFolderPath(workingFolder.value, host.chainTop.value))
        return false;
      if (!validateRootChain(workingFolder, host)) return false;
      return ownerUid === 0 || ownerUid === host.uid;
    }
    return ownerUid === host.uid;
  } catch {
    return false;
  }
}

export function readPolicyText(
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
