import type { KeyObject } from "node:crypto";
import {
  chmodSync,
  chownSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  type AbsolutePath,
  requireAbsolutePath,
  type SshHost,
  type SshHostKey,
  type SshHostService,
  type SshUser,
} from "../shared/secret-references.ts";
import { runSigningSocketRequest } from "./signing-socket-binding.ts";
import { readSshHostPublicKey } from "./ssh-key.ts";
import {
  formatSigningSocketOwner,
  signingSocketFolderName,
  signingSocketOwnerFileName,
  sweepStaleSocketFolders,
} from "./stale-socket-sweep.ts";

const maxFrameBytes = 65_536;
const maxBufferBytes = 131_072;
const maxWriteBufferBytes = 131_072;
const maxConnections = 4;
const idleTimeoutMilliseconds = 5_000;
const staleAgeMilliseconds = 7_200_000;
const unixSocketHeaderBytes = 2;
const unixSocketSunLenLimit = 100;
const defaultSshPort = 22;

type SigningSocketLifecycle = "starting" | "listening" | "closing" | "closed";

type ConnectionBindState =
  | { readonly kind: "unbound" }
  | { readonly kind: "bound"; readonly sessionId: Uint8Array };

type SshSigningSocketStats = {
  readonly signCount: number;
  readonly signRejected: number;
  readonly boundOk: number;
  readonly boundRejected: number;
  readonly mutatingRejected: number;
  readonly peerErrors: number;
};

type SshSigningSocketOptions = {
  readonly privateKey: KeyObject;
  readonly publicKeyBlob: Uint8Array;
  readonly host: SshHost;
  readonly port: SshHostService;
  readonly user: SshUser;
  readonly hostKey: SshHostKey;
  readonly socketRoot?: string;
  readonly socketMode?: number;
  readonly socketDirMode?: number;
  readonly knownHostsMode?: number;
  readonly socketGid?: number;
  readonly signal?: AbortSignal;
  readonly idleTimeoutMs?: number;
  readonly boundTimeoutMs?: number;
  readonly waitForIdle?: (ms: number, signal: AbortSignal) => Promise<void>;
  readonly staleAgeMs?: number;
  readonly nowMs?: () => number;
  readonly currentUid?: number;
  readonly isProcessAlive?: (pid: number) => boolean;
};

type IdleTiming = {
  readonly idleTimeoutMs: number;
  readonly boundTimeoutMs: number;
  readonly waitForIdle: (ms: number, signal: AbortSignal) => Promise<void>;
};

type SshSigningSocket = {
  readonly socketPath: AbsolutePath;
  readonly knownHostsPath: AbsolutePath;
  readonly stats: () => SshSigningSocketStats;
  readonly close: () => Promise<void>;
  readonly cleanupSync: () => void;
};

type SocketMutableState = {
  lifecycle: SigningSocketLifecycle;
  signCount: number;
  signRejected: number;
  boundOk: number;
  boundRejected: number;
  mutatingRejected: number;
  peerErrors: number;
};

type ConnectionState = {
  buffer: Buffer;
  bind: ConnectionBindState;
  idleAbort: AbortController;
};

export function formatSshHostKey(
  host: SshHost,
  port: SshHostService,
  hostKey: SshHostKey,
): string {
  const hostEntry =
    port.value === defaultSshPort
      ? host.value
      : `[${host.value}]:${String(port.value)}`;
  return `${hostEntry} ${hostKey.value}\n`;
}

function writeReply(socket: Socket, reply: Buffer): void {
  if (socket.destroyed) return;
  if (socket.writableLength > maxWriteBufferBytes) {
    socket.destroy();
    return;
  }
  try {
    socket.write(reply);
    if (socket.writableLength > maxWriteBufferBytes) {
      socket.destroy();
    }
  } catch {
    socket.destroy();
  }
}

export function limitPeerBytes(
  buffered: Buffer,
  chunk: Buffer,
): Buffer | undefined {
  return buffered.length + chunk.length > maxBufferBytes
    ? undefined
    : Buffer.concat([buffered, chunk]);
}

function waitWithTimer(ms: number, signal: AbortSignal): Promise<void> {
  return delay(ms, undefined, { signal });
}

function readIdleTiming(options: SshSigningSocketOptions): IdleTiming {
  const idleTimeoutMs = options.idleTimeoutMs ?? idleTimeoutMilliseconds;
  return {
    idleTimeoutMs,
    boundTimeoutMs: options.boundTimeoutMs ?? idleTimeoutMs,
    waitForIdle: options.waitForIdle ?? waitWithTimer,
  };
}

function readIdleLimit(
  connection: Pick<ConnectionState, "bind" | "buffer">,
  signCount: number,
  timing: Pick<IdleTiming, "idleTimeoutMs" | "boundTimeoutMs">,
): number {
  const usesBoundTimeout =
    connection.bind.kind === "bound" &&
    connection.buffer.length === 0 &&
    signCount === 0;
  return usesBoundTimeout ? timing.boundTimeoutMs : timing.idleTimeoutMs;
}

function startIdleTimer(
  socket: Socket,
  connection: ConnectionState,
  signCount: number,
  timing: IdleTiming,
): void {
  connection.idleAbort.abort();
  if (socket.destroyed) return;
  const controller = new AbortController();
  connection.idleAbort = controller;
  const limit = readIdleLimit(connection, signCount, timing);
  void timing.waitForIdle(limit, controller.signal).then(
    () => {
      if (!controller.signal.aborted && !socket.destroyed) socket.destroy();
    },
    () => {},
  );
}

function drainConnectionFrames(
  socket: Socket,
  connection: ConnectionState,
  state: SocketMutableState,
  options: SshSigningSocketOptions,
  pinnedHostKeyObject: KeyObject,
): void {
  while (!socket.destroyed && connection.buffer.length >= 4) {
    const frameLength = connection.buffer.readUInt32BE(0);
    if (frameLength === 0 || frameLength > maxFrameBytes) {
      socket.destroy();
      return;
    }
    if (connection.buffer.length < 4 + frameLength) return;
    const frame = connection.buffer.subarray(4, 4 + frameLength);
    connection.buffer = connection.buffer.subarray(4 + frameLength);
    const reply = runSigningSocketRequest(frame, connection, state, {
      privateKey: options.privateKey,
      publicKeyBlob: options.publicKeyBlob,
      user: options.user.value,
      pinnedHostKeyBlob: options.hostKey.publicKeyBlob,
      pinnedHostKeyObject,
    });
    writeReply(socket, reply);
    if (socket.destroyed) return;
  }
}

function attachSocketConnection(
  socket: Socket,
  activeSockets: Set<Socket>,
  state: SocketMutableState,
  options: SshSigningSocketOptions,
  pinnedHostKeyObject: KeyObject,
  timing: IdleTiming,
): void {
  if (state.lifecycle !== "listening" || activeSockets.size >= maxConnections) {
    socket.destroy();
    return;
  }
  activeSockets.add(socket);
  const connection: ConnectionState = {
    buffer: Buffer.alloc(0),
    bind: { kind: "unbound" },
    idleAbort: new AbortController(),
  };
  startIdleTimer(socket, connection, state.signCount, timing);

  socket.on("error", () => {
    state.peerErrors += 1;
    connection.idleAbort.abort();
    socket.destroy();
  });
  socket.on("close", () => {
    connection.idleAbort.abort();
    activeSockets.delete(socket);
  });
  socket.on("data", (chunk: Buffer) => {
    const buffered = limitPeerBytes(connection.buffer, chunk);
    if (buffered === undefined) {
      socket.destroy();
      return;
    }
    connection.buffer = buffered;
    drainConnectionFrames(
      socket,
      connection,
      state,
      options,
      pinnedHostKeyObject,
    );
    startIdleTimer(socket, connection, state.signCount, timing);
  });
}

function closeServerQuietly(server: Server): void {
  try {
    server.close();
  } catch {
    return;
  }
}

function listenServer(server: Server, socketPath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = (): void => {
      server.off("error", onError);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(socketPath);
  });
}

function validateSigningSocketPaths(
  rawSocketPath: string,
  rawKnownHostsPath: string,
): {
  readonly socketPath: AbsolutePath;
  readonly knownHostsPath: AbsolutePath;
} {
  const socketPath = requireAbsolutePath(rawSocketPath, "socketPath");
  const knownHostsPath = requireAbsolutePath(
    rawKnownHostsPath,
    "knownHostsPath",
  );
  if (
    Buffer.byteLength(socketPath.value, "utf8") + unixSocketHeaderBytes >=
    unixSocketSunLenLimit
  ) {
    throw new Error("Signing socket path exceeds Unix socket length bound.");
  }
  if (knownHostsPath.value.includes('"')) {
    throw new Error("Signing socket knownHostsPath must not contain quotes.");
  }
  return { socketPath, knownHostsPath };
}

function grantSocketGroup(
  targetPath: string,
  mode: number,
  currentUid: number,
  socketGid: number | undefined,
): void {
  if (socketGid !== undefined) chownSync(targetPath, currentUid, socketGid);
  chmodSync(targetPath, mode);
}

export async function startSshSigningSocket(
  options: SshSigningSocketOptions,
): Promise<SshSigningSocket> {
  if (options.signal?.aborted) {
    throw new Error("Signing socket startup was aborted.");
  }
  const pinnedHostKeyObject = readSshHostPublicKey(
    options.hostKey.publicKeyBlob,
  );
  if (pinnedHostKeyObject === undefined) {
    throw new Error("Pinned Ed25519 host key is invalid.");
  }

  const root = options.socketRoot ?? tmpdir();
  const currentUid = options.currentUid ?? process.getuid?.() ?? userInfo().uid;
  sweepStaleSocketFolders(root, {
    currentUid,
    nowMs: (options.nowMs ?? Date.now)(),
    staleAgeMs: options.staleAgeMs ?? staleAgeMilliseconds,
    ...(options.isProcessAlive === undefined
      ? {}
      : { isProcessAlive: options.isProcessAlive }),
  });
  const timing = readIdleTiming(options);
  const directory = mkdtempSync(join(root, signingSocketFolderName));
  const rawSocketPath = join(directory, "s");
  const rawKnownHostsPath = join(directory, "kh");

  const state: SocketMutableState = {
    lifecycle: "starting",
    signCount: 0,
    signRejected: 0,
    boundOk: 0,
    boundRejected: 0,
    mutatingRejected: 0,
    peerErrors: 0,
  };
  const activeSockets = new Set<Socket>();
  const server = createServer((socket) => {
    attachSocketConnection(
      socket,
      activeSockets,
      state,
      options,
      pinnedHostKeyObject,
      timing,
    );
  });

  const cleanupSync = (): void => {
    state.lifecycle = "closed";
    for (const socket of [...activeSockets]) {
      socket.destroy();
    }
    activeSockets.clear();
    closeServerQuietly(server);
    rmSync(directory, { recursive: true, force: true });
  };

  let socketPath: AbsolutePath;
  let knownHostsPath: AbsolutePath;
  try {
    grantSocketGroup(
      directory,
      options.socketDirMode ?? 0o700,
      currentUid,
      options.socketGid,
    );
    ({ socketPath, knownHostsPath } = validateSigningSocketPaths(
      rawSocketPath,
      rawKnownHostsPath,
    ));
    writeFileSync(
      join(directory, signingSocketOwnerFileName),
      formatSigningSocketOwner(process.pid),
      { mode: 0o600 },
    );
    writeFileSync(
      knownHostsPath.value,
      formatSshHostKey(options.host, options.port, options.hostKey),
      { mode: 0o600 },
    );
    grantSocketGroup(
      knownHostsPath.value,
      options.knownHostsMode ?? 0o600,
      currentUid,
      options.socketGid,
    );
    await listenServer(server, socketPath.value);
    grantSocketGroup(
      socketPath.value,
      options.socketMode ?? 0o600,
      currentUid,
      options.socketGid,
    );
    if (options.signal?.aborted) {
      throw new Error("Signing socket startup was aborted.");
    }
  } catch (error) {
    cleanupSync();
    throw error;
  }

  server.on("error", () => {
    cleanupSync();
  });
  state.lifecycle = "listening";

  const onAbort = (): void => {
    cleanupSync();
  };
  if (options.signal !== undefined) {
    options.signal.addEventListener("abort", onAbort, { once: true });
  }

  const close = async (): Promise<void> => {
    if (options.signal !== undefined) {
      options.signal.removeEventListener("abort", onAbort);
    }
    if (state.lifecycle === "closed") return;
    state.lifecycle = "closing";
    for (const socket of [...activeSockets]) {
      socket.destroy();
    }
    activeSockets.clear();
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
    });
    rmSync(directory, { recursive: true, force: true });
    state.lifecycle = "closed";
  };

  return {
    socketPath,
    knownHostsPath,
    stats: () => ({
      signCount: state.signCount,
      signRejected: state.signRejected,
      boundOk: state.boundOk,
      boundRejected: state.boundRejected,
      mutatingRejected: state.mutatingRejected,
      peerErrors: state.peerErrors,
    }),
    close,
    cleanupSync,
  };
}
