import { lstatSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import {
  connectLinuxBrokerSocket,
  type LinuxBrokerAllowedUids,
  linuxBrokerDefaultMaxFrameBytes,
  linuxBrokerFrameVersion,
  type LinuxBrokerPeer,
  type LinuxBrokerSocketClient,
  type LinuxBrokerSocketClientOptions,
  type LinuxBrokerSocketServer,
  type LinuxBrokerSocketServerOptions,
  startLinuxBrokerSocketServer,
} from "agent-cli-kernel/linux-broker";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  checkRecordKeys,
  type Milliseconds,
  readAbsolutePath,
  readRecordMap,
} from "../shared/secret-references.ts";
import { checkFilePath } from "../shared/token-secret-file.ts";

const maxArgvEntries = 256;
const maxConnectTimeoutMilliseconds = 5_000;
const defaultShutdownTimeoutMilliseconds = 5_000;
const requestKeys = new Set(["version", "argv"]);
const responseKeys = new Set(["version", "exitCode", "stdout", "stderr"]);
const utf8Encoder = new TextEncoder();

export type BrokerRequest = {
  readonly version: 1;
  readonly argv: readonly string[];
};

export type BrokerSocketResult = {
  readonly version: 1;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
};

export type BrokerSocketSeam = {
  readonly startServer: (
    options: LinuxBrokerSocketServerOptions,
  ) => Promise<LinuxBrokerSocketServer>;
  readonly connect: (
    options: LinuxBrokerSocketClientOptions,
  ) => Promise<LinuxBrokerSocketClient>;
};

const builtinBrokerSocketSeam: BrokerSocketSeam = Object.freeze({
  startServer: startLinuxBrokerSocketServer,
  connect: connectLinuxBrokerSocket,
});

type BrokerSocketSettings = {
  readonly socketPath: AbsolutePath;
  readonly allowedPeerUids: LinuxBrokerAllowedUids;
  readonly onRequest: (
    request: BrokerRequest,
    peer: LinuxBrokerPeer,
  ) => Promise<BrokerSocketResult>;
  readonly socketMode?: number;
  readonly maxConnections?: number;
  readonly idleTimeoutMilliseconds?: number;
  readonly shutdownTimeoutMilliseconds?: number;
  readonly onSocketError?: (error: Error) => void;
  readonly socketSeam?: BrokerSocketSeam;
  readonly host?: Pick<HostSeam, "ownerUidForPath" | "chainTop">;
  readonly expectedOwnerUid?: number;
  readonly validateDirectoryRootChain?: (
    target: AbsolutePath,
    host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
  ) => boolean;
};

export type BrokerSocket = {
  readonly socketPath: AbsolutePath;
  readonly close: () => Promise<void>;
};

type BrokerSocketRunSettings = {
  readonly socketPath: AbsolutePath;
  readonly argv: readonly string[];
  readonly timeoutMs: Milliseconds;
  readonly allowedServerUids?: LinuxBrokerAllowedUids;
  readonly signal?: AbortSignal;
  readonly onSocketError?: (error: Error) => void;
  readonly socketSeam?: BrokerSocketSeam;
  readonly host?: Pick<HostSeam, "ownerUidForPath" | "chainTop">;
  readonly expectedOwnerUid?: number;
  readonly validateDirectoryRootChain?: (
    target: AbsolutePath,
    host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
  ) => boolean;
};

type BrokerSocketRefusalReason =
  | "socket-missing"
  | "connection-refused"
  | "timeout"
  | "disconnected"
  | "malformed-reply"
  | "socket-error";

type BrokerSocketRunResult =
  | { readonly ok: true; readonly result: BrokerSocketResult }
  | {
      readonly ok: false;
      readonly reason: BrokerSocketRefusalReason;
      readonly message: string;
    };

function readErrorCode(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null) return undefined;
  const code: unknown = Reflect.get(error, "code");
  return typeof code === "string" ? code : undefined;
}

function logSanitizedSocketError(error: Error): void {
  const code = readErrorCode(error);
  const label = code === undefined ? error.name : `${error.name} (${code})`;
  try {
    writeSync(2, `credential-broker socket error: ${label}\n`);
  } catch {
    return;
  }
}

function decodeUtf8Strict(bytes: Uint8Array): string | undefined {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

function parseVersionedFrameRecord(
  payload: Uint8Array,
  allowedKeys: ReadonlySet<string>,
): ReadonlyMap<string, unknown> | undefined {
  if (payload.byteLength > linuxBrokerDefaultMaxFrameBytes) return undefined;
  const text = decodeUtf8Strict(payload);
  if (text === undefined) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  const fields = readRecordMap(parsed);
  if (fields === undefined || !checkRecordKeys(fields, allowedKeys))
    return undefined;
  if (fields.get("version") !== linuxBrokerFrameVersion) return undefined;
  return fields;
}

function parseBrokerRequest(payload: Uint8Array): BrokerRequest | undefined {
  const fields = parseVersionedFrameRecord(payload, requestKeys);
  if (fields === undefined) return undefined;
  const rawArgv = fields.get("argv");
  if (!Array.isArray(rawArgv) || rawArgv.length > maxArgvEntries)
    return undefined;
  const argv: string[] = [];
  for (const token of rawArgv) {
    if (typeof token !== "string" || token.includes("\0")) return undefined;
    argv.push(token);
  }
  return Object.freeze({
    version: 1 as const,
    argv: Object.freeze(argv),
  });
}

function parseBrokerResult(
  payload: Uint8Array,
): BrokerSocketResult | undefined {
  const fields = parseVersionedFrameRecord(payload, responseKeys);
  if (fields === undefined) return undefined;
  const exitCode = fields.get("exitCode");
  const stdout = fields.get("stdout");
  const stderr = fields.get("stderr");
  if (
    typeof exitCode !== "number" ||
    !Number.isSafeInteger(exitCode) ||
    exitCode < 0 ||
    exitCode > 255 ||
    typeof stdout !== "string" ||
    typeof stderr !== "string"
  )
    return undefined;
  return Object.freeze({
    version: 1 as const,
    exitCode,
    stdout,
    stderr,
  });
}

function encodeBoundedJson(value: unknown): Uint8Array {
  const bytes = utf8Encoder.encode(JSON.stringify(value));
  if (bytes.byteLength > linuxBrokerDefaultMaxFrameBytes) {
    throw new Error(
      `Broker message exceeds ${String(linuxBrokerDefaultMaxFrameBytes)} bytes.`,
    );
  }
  return bytes;
}

function verifyServerSocketDirectory(
  socketPath: AbsolutePath,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
  expectedOwnerUid?: number,
  validateDirectoryRootChain?: (
    target: AbsolutePath,
    host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
  ) => boolean,
): void {
  const parent = readAbsolutePath(dirname(socketPath.value));
  if (
    parent === undefined ||
    (validateDirectoryRootChain !== undefined &&
      !validateDirectoryRootChain(parent, host))
  ) {
    throw new Error(
      `Broker socket directory ${dirname(socketPath.value)} failed root-chain custody checks.`,
    );
  }
  const parentStat = lstatSync(parent.value);
  if (
    !parentStat.isDirectory() ||
    parentStat.isSymbolicLink() ||
    !checkFilePath(parent.value) ||
    (parentStat.mode & 0o022) !== 0
  ) {
    throw new Error(
      `Broker socket directory ${parent.value} is missing, writable, or is a symbolic link.`,
    );
  }
  const ownerUid = host.ownerUidForPath(parent.value, parentStat.uid);
  if (
    ownerUid !== 0 &&
    (expectedOwnerUid === undefined || ownerUid !== expectedOwnerUid)
  ) {
    throw new Error(
      `Broker socket directory ${parent.value} is not owned by root or broker UID.`,
    );
  }
  const existing = lstatSync(socketPath.value, { throwIfNoEntry: false });
  if (
    existing !== undefined &&
    (existing.isSymbolicLink() || !existing.isSocket())
  ) {
    throw new Error(
      `Broker socket path ${socketPath.value} is not a Unix socket.`,
    );
  }
}

function brokerError(
  reason: BrokerSocketRefusalReason,
  message: string,
): {
  readonly ok: false;
  readonly reason: BrokerSocketRefusalReason;
  readonly message: string;
} {
  return { ok: false, reason, message };
}

function resolveAllowedServerUids(
  socketPath: AbsolutePath,
  override?: LinuxBrokerAllowedUids,
):
  | { readonly ok: true; readonly uids: LinuxBrokerAllowedUids }
  | {
      readonly ok: false;
      readonly reason: BrokerSocketRefusalReason;
      readonly message: string;
    } {
  if (override !== undefined) return { ok: true, uids: override };
  try {
    const stat = lstatSync(socketPath.value);
    if (stat.isSymbolicLink() || !stat.isSocket()) {
      return brokerError(
        "socket-error",
        "Broker socket path is not a Unix socket.",
      );
    }
    if (!Number.isSafeInteger(stat.uid) || stat.uid < 1) {
      return brokerError(
        "socket-error",
        "Broker socket owner UID must be a non-root user.",
      );
    }
    return { ok: true, uids: [stat.uid] };
  } catch (error: unknown) {
    return readErrorCode(error) === "ENOENT"
      ? brokerError("socket-missing", "Broker socket does not exist.")
      : brokerError("socket-error", "Broker socket could not be inspected.");
  }
}

function classifyBrokerCallError(error: unknown): {
  readonly reason: BrokerSocketRefusalReason;
  readonly message: string;
} {
  switch (readErrorCode(error) ?? "") {
    case "ENOENT":
      return {
        reason: "socket-missing",
        message: "Broker socket does not exist.",
      };
    case "ECONNREFUSED":
    case "EACCES":
    case "EPERM":
      return {
        reason: "connection-refused",
        message: "Broker socket refused the connection.",
      };
    case "ETIMEDOUT":
      return {
        reason: "timeout",
        message: "Broker socket request timed out.",
      };
    case "ECONNRESET":
    case "EPIPE":
      return {
        reason: "disconnected",
        message: "Broker socket disconnected before replying.",
      };
    default:
      return {
        reason: "socket-error",
        message: "Broker socket request failed.",
      };
  }
}

export async function startBrokerSocket(
  options: BrokerSocketSettings,
): Promise<BrokerSocket> {
  verifyServerSocketDirectory(
    options.socketPath,
    options.host ?? buildHostSeam(),
    options.expectedOwnerUid,
    options.validateDirectoryRootChain,
  );
  const seam = options.socketSeam ?? builtinBrokerSocketSeam;
  const inFlight = new Set<Promise<void>>();
  const handleError = options.onSocketError ?? logSanitizedSocketError;

  const server = await seam.startServer({
    socketPath: options.socketPath.value,
    allowedPeerUids: options.allowedPeerUids,
    maxFrameBytes: linuxBrokerDefaultMaxFrameBytes,
    ...(options.socketMode === undefined
      ? {}
      : { socketMode: options.socketMode }),
    ...(options.maxConnections === undefined
      ? {}
      : { maxConnections: options.maxConnections }),
    ...(options.idleTimeoutMilliseconds === undefined
      ? {}
      : { idleTimeoutMilliseconds: options.idleTimeoutMilliseconds }),
    ...(options.shutdownTimeoutMilliseconds === undefined
      ? {}
      : { shutdownTimeoutMilliseconds: options.shutdownTimeoutMilliseconds }),
    onSocketError: handleError,
    onRequest: async (payload, peer) => {
      const request = parseBrokerRequest(payload);
      if (request === undefined) {
        throw new Error("Invalid broker request frame.");
      }
      let replyBytes: Uint8Array | undefined;
      const task = (async () => {
        const outcome = await options.onRequest(request, peer);
        replyBytes = encodeBoundedJson(outcome);
      })();
      inFlight.add(task);
      try {
        await task;
      } finally {
        inFlight.delete(task);
      }
      if (replyBytes === undefined) {
        throw new Error("Broker request produced no response.");
      }
      return replyBytes;
    },
  });

  const shutdownTimeoutMilliseconds =
    options.shutdownTimeoutMilliseconds ?? defaultShutdownTimeoutMilliseconds;
  let closePromise: Promise<void> | undefined;
  return {
    socketPath: options.socketPath,
    close(): Promise<void> {
      if (closePromise !== undefined) return closePromise;
      closePromise = (async () => {
        try {
          await server.close();
        } finally {
          if (inFlight.size > 0) {
            let timer: ReturnType<typeof setTimeout> | undefined;
            try {
              await Promise.race([
                Promise.allSettled([...inFlight]),
                new Promise<void>((resolve) => {
                  timer = setTimeout(resolve, shutdownTimeoutMilliseconds);
                }),
              ]);
            } finally {
              if (timer !== undefined) clearTimeout(timer);
            }
          }
        }
      })();
      return closePromise;
    },
  };
}

export async function requestBrokerSocket(
  options: BrokerSocketRunSettings,
): Promise<BrokerSocketRunResult> {
  const isAborted = (): boolean => options.signal?.aborted === true;
  if (isAborted()) {
    return brokerError("timeout", "Broker socket request was aborted.");
  }

  const serverUids = resolveAllowedServerUids(
    options.socketPath,
    options.allowedServerUids,
  );
  if (!serverUids.ok) return serverUids;

  const seam = options.socketSeam ?? builtinBrokerSocketSeam;
  const activeClients = new Set<LinuxBrokerSocketClient>();
  const handleError = options.onSocketError ?? logSanitizedSocketError;

  const onAbort = (): void => {
    for (const client of activeClients) {
      client.close();
    }
  };
  options.signal?.addEventListener("abort", onAbort, { once: true });

  try {
    const requestPayload = encodeBoundedJson({
      version: linuxBrokerFrameVersion,
      argv: options.argv,
    });
    const client = await seam.connect({
      socketPath: options.socketPath.value,
      allowedServerUids: serverUids.uids,
      maxFrameBytes: linuxBrokerDefaultMaxFrameBytes,
      connectTimeoutMilliseconds: Math.min(
        maxConnectTimeoutMilliseconds,
        options.timeoutMs.value,
      ),
      requestTimeoutMilliseconds: options.timeoutMs.value,
      onSocketError: handleError,
    });
    activeClients.add(client);
    if (isAborted()) {
      client.close();
      return brokerError("timeout", "Broker socket request was aborted.");
    }
    const replyBytes = await client.request(requestPayload);
    const parsed = parseBrokerResult(replyBytes);
    if (parsed === undefined) {
      return brokerError(
        "malformed-reply",
        "Broker socket returned a malformed response.",
      );
    }
    return { ok: true, result: parsed };
  } catch (error: unknown) {
    const classified = classifyBrokerCallError(error);
    return brokerError(classified.reason, classified.message);
  } finally {
    options.signal?.removeEventListener("abort", onAbort);
    for (const client of activeClients) {
      client.close();
    }
    activeClients.clear();
  }
}
