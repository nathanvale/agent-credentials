import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import type { HostSeam } from "./host-seam.ts";
import type { AbsolutePath } from "./secret-references.ts";

const defaultTokenMaxBytes = 16_384;

type TokenSecretFileRead =
  | { readonly ok: true; readonly token: string }
  | {
      readonly ok: false;
      readonly reason: "not-found" | "file-invalid" | "content-invalid";
    };

function isErrorCode(error: unknown, code: string): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    Reflect.get(error, "code") === code
  );
}

export function checkGitFolder(folderPath: string): boolean {
  let current = folderPath;
  for (;;) {
    try {
      if (
        lstatSync(join(current, ".git"), { throwIfNoEntry: false }) !==
        undefined
      )
        return true;
    } catch {
      return true;
    }
    const parent = dirname(current);
    if (parent === current) return false;
    current = parent;
  }
}

export function checkFilePath(pathValue: string): boolean {
  try {
    return realpathSync.native(pathValue) === pathValue;
  } catch {
    return false;
  }
}

const brokerSocketMaxPathBytes = 99;

export function checkBrokerSocketPath(
  socketPath: AbsolutePath,
  allowedParentModes?: ReadonlySet<number>,
): boolean {
  if (Buffer.byteLength(socketPath.value, "utf8") > brokerSocketMaxPathBytes)
    return false;
  const parent = dirname(socketPath.value);
  const name = basename(socketPath.value);
  if (
    name.length === 0 ||
    name === "." ||
    name === ".." ||
    join(parent, name) !== socketPath.value
  )
    return false;
  try {
    const parentStat = lstatSync(parent);
    if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) return false;
    if (!checkFilePath(parent)) return false;
    if (
      allowedParentModes !== undefined &&
      !allowedParentModes.has(parentStat.mode & 0o777)
    )
      return false;
    const existing = lstatSync(socketPath.value, { throwIfNoEntry: false });
    if (existing !== undefined) {
      if (existing.isSymbolicLink() || !existing.isSocket()) return false;
      if (!checkFilePath(socketPath.value)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function readBoundedBytes(
  fd: number,
  maxBytes: number,
): Uint8Array | undefined {
  const limit = maxBytes + 1;
  const buffer = Buffer.allocUnsafe(limit);
  let totalRead = 0;
  for (;;) {
    const remaining = limit - totalRead;
    if (remaining <= 0) return undefined;
    const bytesRead = readSync(fd, buffer, totalRead, remaining, null);
    if (bytesRead === 0) break;
    totalRead += bytesRead;
    if (totalRead > maxBytes) return undefined;
  }
  return buffer.subarray(0, totalRead);
}

function decodeUtf8(bytes: Uint8Array): string | undefined {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

export function readHostFile(input: {
  readonly fd: number;
  readonly maxBytes: number;
}): { readonly bytes: Uint8Array; readonly text: string } | undefined {
  const bytes = readBoundedBytes(input.fd, input.maxBytes);
  if (bytes === undefined) return undefined;
  const text = decodeUtf8(bytes);
  if (text === undefined) return undefined;
  return { bytes, text };
}

function readOpenTokenDescriptor(input: {
  readonly fd: number;
  readonly filePath: AbsolutePath;
  readonly host: Pick<HostSeam, "uid" | "ownerUidForPath">;
  readonly maxBytes: number;
}): TokenSecretFileRead {
  const stat = fstatSync(input.fd);
  const mode = stat.mode & 0o777;
  const ownerUid = input.host.ownerUidForPath(input.filePath.value, stat.uid);
  if (
    !stat.isFile() ||
    ownerUid !== input.host.uid ||
    (mode !== 0o400 && mode !== 0o600) ||
    stat.size > input.maxBytes
  )
    return { ok: false, reason: "file-invalid" };
  const bytes = readBoundedBytes(input.fd, input.maxBytes);
  if (bytes === undefined) return { ok: false, reason: "file-invalid" };
  const decoded = decodeUtf8(bytes);
  if (decoded === undefined) return { ok: false, reason: "content-invalid" };
  const trimmed = decoded.replace(/\r?\n$/, "");
  if (trimmed.length === 0) return { ok: false, reason: "content-invalid" };
  return { ok: true, token: trimmed };
}

function classifyTokenOpenError(error: unknown): TokenSecretFileRead {
  return isErrorCode(error, "ENOENT")
    ? { ok: false, reason: "not-found" }
    : { ok: false, reason: "file-invalid" };
}

export function readTokenSecretFile(input: {
  readonly filePath: AbsolutePath;
  readonly host: Pick<HostSeam, "uid" | "ownerUidForPath">;
  readonly maxBytes?: number;
}): TokenSecretFileRead {
  const maxBytes = input.maxBytes ?? defaultTokenMaxBytes;
  try {
    const preStat = lstatSync(input.filePath.value);
    if (!preStat.isFile() || preStat.isSymbolicLink())
      return { ok: false, reason: "file-invalid" };
  } catch (error) {
    return classifyTokenOpenError(error);
  }
  if (
    !checkFilePath(input.filePath.value) ||
    checkGitFolder(dirname(input.filePath.value))
  )
    return { ok: false, reason: "file-invalid" };
  try {
    const fd = openSync(
      input.filePath.value,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    try {
      return readOpenTokenDescriptor({
        fd,
        filePath: input.filePath,
        host: input.host,
        maxBytes,
      });
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    return classifyTokenOpenError(error);
  }
}
