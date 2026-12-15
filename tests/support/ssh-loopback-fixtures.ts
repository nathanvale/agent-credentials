import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createConnection, createServer, type Socket } from "node:net";
import { join } from "node:path";
import type { ProgramsCapability, RunAddon } from "agent-cli-kernel";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { credentialsCli } from "../../src/commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../../src/shared/credential-adapter.ts";
import type { HostSeam } from "../../src/shared/host-seam.ts";
import {
  readSshHostKey,
  requireAbsolutePath,
  type SshHostKey,
} from "../../src/shared/secret-references.ts";
import { readSshKey } from "../../src/ssh/ssh-key.ts";

type GeneratedSshKeyPair = {
  readonly privateKeyPem: string;
  readonly privateKey: KeyObject;
  readonly publicKeyBlob: Uint8Array;
  readonly publicKeyOpenSsh: string;
  readonly hostKey: SshHostKey;
};

export function generateEd25519Pair(): GeneratedSshKeyPair {
  const { privateKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" });
  if (typeof pem !== "string") {
    throw new Error("Expected PEM string from PKCS#8 export.");
  }
  const parsed = readSshKey(pem);
  if (!parsed.ok) {
    throw new Error(`Failed to parse generated Ed25519 key: ${parsed.reason}`);
  }
  const hostKey = readSshHostKey(parsed.publicKeyOpenSsh);
  if (hostKey === undefined) {
    throw new Error("Failed to parse generated Ed25519 host key.");
  }
  return {
    privateKeyPem: pem,
    privateKey: parsed.privateKey,
    publicKeyBlob: parsed.publicKeyBlob,
    publicKeyOpenSsh: parsed.publicKeyOpenSsh,
    hostKey,
  };
}

export function encodeSshString(value: Uint8Array | string): Buffer {
  const bytes = typeof value === "string" ? Buffer.from(value, "utf8") : value;
  const result = Buffer.alloc(4 + bytes.length);
  result.writeUInt32BE(bytes.length, 0);
  Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).copy(result, 4);
  return result;
}

export function frameAgentPayload(payload: Uint8Array): Buffer {
  return encodeSshString(payload);
}

export function buildSessionBindFrame(
  hostKeyBlob: Uint8Array,
  hostPrivateKey: KeyObject,
  sessionId: Uint8Array,
  isForwarding = 0,
): Buffer {
  const rawSig = sign(null, sessionId, hostPrivateKey);
  const sigBlob = Buffer.concat([
    encodeSshString("ssh-ed25519"),
    encodeSshString(rawSig),
  ]);
  const payload = Buffer.concat([
    Buffer.from([27]),
    encodeSshString("session-bind@openssh.com"),
    encodeSshString(hostKeyBlob),
    encodeSshString(sessionId),
    encodeSshString(sigBlob),
    Buffer.from([isForwarding]),
  ]);
  return frameAgentPayload(payload);
}

type UserauthOverrides = {
  readonly flags?: number;
  readonly hostboundServerKeyBlob?: Uint8Array;
  readonly messageType?: number;
  readonly service?: string;
  readonly method?: string;
  readonly hasSignature?: number;
  readonly algorithm?: string;
  readonly userauthKeyBlob?: Uint8Array;
  readonly requestKeyBlob?: Uint8Array;
  readonly trailing?: Uint8Array;
};

export function buildUserauthSignFrame(
  clientPublicKeyBlob: Uint8Array,
  sessionId: Uint8Array,
  user: string,
  options: UserauthOverrides = {},
): Buffer {
  const hostbound = options.hostboundServerKeyBlob;
  const defaultMethod =
    hostbound === undefined
      ? "publickey"
      : "publickey-hostbound-v00@openssh.com";
  const userauthData = Buffer.concat([
    encodeSshString(sessionId),
    Buffer.from([options.messageType ?? 50]),
    encodeSshString(user),
    encodeSshString(options.service ?? "ssh-connection"),
    encodeSshString(options.method ?? defaultMethod),
    Buffer.from([options.hasSignature ?? 1]),
    encodeSshString(options.algorithm ?? "ssh-ed25519"),
    encodeSshString(options.userauthKeyBlob ?? clientPublicKeyBlob),
    hostbound === undefined ? Buffer.alloc(0) : encodeSshString(hostbound),
    options.trailing ?? Buffer.alloc(0),
  ]);
  const flags = Buffer.alloc(4);
  flags.writeUInt32BE(options.flags ?? 0, 0);
  const payload = Buffer.concat([
    Buffer.from([13]),
    encodeSshString(options.requestKeyBlob ?? clientPublicKeyBlob),
    encodeSshString(userauthData),
    flags,
  ]);
  return frameAgentPayload(payload);
}

export function sendAgentFrame(socket: Socket, frame: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    const onError = (error: Error): void => {
      cleanup();
      reject(error);
    };
    const onClose = (): void => {
      cleanup();
      reject(new Error("Agent socket closed before reply."));
    };
    const onData = (chunk: Buffer): void => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length < 4) return;
      const length = buffer.readUInt32BE(0);
      if (buffer.length < 4 + length) return;
      const payload = Buffer.from(buffer.subarray(4, 4 + length));
      cleanup();
      resolve(payload);
    };
    const cleanup = (): void => {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onClose);
    };
    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("close", onClose);
    socket.write(frame);
  });
}

export function connectUnixSocket(socketPath: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    const onError = (error: Error): void => {
      socket.off("connect", onConnect);
      reject(error);
    };
    const onConnect = (): void => {
      socket.off("error", onError);
      resolve(socket);
    };
    socket.once("error", onError);
    socket.once("connect", onConnect);
  });
}

export function allocateLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") {
        server.close(() => reject(new Error("Expected TCP port.")));
        return;
      }
      const { port } = address;
      server.close((error) => {
        if (error) reject(error);
        else resolve(port);
      });
    });
  });
}

type ByteStreamReader = {
  readonly read: () => Promise<{ readonly done: boolean }>;
  readonly releaseLock: () => void;
};

async function drainStreamQuietly(reader: ByteStreamReader): Promise<void> {
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) return;
    }
  } catch {
    return;
  } finally {
    reader.releaseLock();
  }
}

const sshdReadyTimeoutMilliseconds = 10_000;

async function waitForSshdListening(
  stream: ReadableStream<Uint8Array>,
): Promise<void> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let output = "";
  let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timeoutHandle = setTimeout(() => {
      reject(
        new Error(
          `sshd did not start listening within ${String(sshdReadyTimeoutMilliseconds)}ms: ${output}`,
        ),
      );
    }, sshdReadyTimeoutMilliseconds);
  });
  try {
    for (;;) {
      const chunk = await Promise.race([reader.read(), timeoutPromise]);
      if (chunk.done) {
        throw new Error(`sshd exited before listening: ${output}`);
      }
      output += decoder.decode(chunk.value, { stream: true });
      if (output.includes("Server listening on")) {
        void drainStreamQuietly(reader);
        return;
      }
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
    throw error;
  } finally {
    if (timeoutHandle !== undefined) {
      clearTimeout(timeoutHandle);
    }
  }
}

export async function startLoopbackSshd(options: {
  readonly sshdPath: string;
  readonly sshKeygenPath: string;
  readonly baseDir: string;
  readonly name: string;
  readonly port: number;
  readonly clientPublicKeyOpenSsh: string;
  readonly gateScriptPath: string;
}): Promise<{ readonly hostKeyOpenSsh: string; readonly pid: number }> {
  const serverDir = join(options.baseDir, options.name);
  mkdirSync(serverDir, { recursive: true, mode: 0o700 });
  const hostKeyPath = join(serverDir, "host_ed25519");
  const keygen = Bun.spawnSync(
    [options.sshKeygenPath, "-t", "ed25519", "-N", "", "-f", hostKeyPath, "-q"],
    { stdout: "pipe", stderr: "pipe" },
  );
  if (keygen.exitCode !== 0) {
    throw new Error(`ssh-keygen failed: ${keygen.stderr.toString()}`);
  }
  const hostKeyParts = readFileSync(`${hostKeyPath}.pub`, "utf8")
    .trim()
    .split(/\s+/);
  const hostKeyOpenSsh = `${hostKeyParts[0] ?? ""} ${hostKeyParts[1] ?? ""}`;
  const authorizedKeysPath = join(serverDir, "authorized_keys");
  writeFileSync(
    authorizedKeysPath,
    `restrict,command="${options.gateScriptPath}" ${options.clientPublicKeyOpenSsh}\n`,
    { mode: 0o600 },
  );
  const configPath = join(serverDir, "sshd_config");
  const pidPath = join(serverDir, "sshd.pid");
  writeFileSync(
    configPath,
    `${[
      `Port ${String(options.port)}`,
      "ListenAddress 127.0.0.1",
      `HostKey ${hostKeyPath}`,
      `AuthorizedKeysFile ${authorizedKeysPath}`,
      `PidFile ${pidPath}`,
      "StrictModes no",
      "PasswordAuthentication no",
      "KbdInteractiveAuthentication no",
      "ChallengeResponseAuthentication no",
      "PubkeyAuthentication yes",
      "UsePAM no",
      "AllowAgentForwarding no",
      "AllowTcpForwarding no",
      "X11Forwarding no",
      "PermitTTY no",
    ].join("\n")}\n`,
    { mode: 0o600 },
  );
  const child = Bun.spawn([options.sshdPath, "-D", "-e", "-f", configPath], {
    stdout: "ignore",
    stderr: "pipe",
  });
  try {
    await waitForSshdListening(child.stderr);
  } catch (error) {
    child.kill("SIGKILL");
    await child.exited;
    throw error;
  }
  return { hostKeyOpenSsh, pid: child.pid };
}

export function writeSshPolicyFixture(options: {
  readonly rootDir: string;
  readonly workingFolder: string;
  readonly callerFolder: string;
  readonly sshRules: readonly Record<string, unknown>[];
  readonly rules?: readonly Record<string, unknown>[];
  readonly secrets?: Readonly<Record<string, string>>;
  readonly platform?: NodeJS.Platform;
  readonly policyMode?: "root-chain" | "linux-broker";
  readonly extraRootPaths?: readonly string[];
  readonly hostEnvironment?: Readonly<Record<string, string>>;
  readonly programsAddon?: RunAddon<ProgramsCapability>;
}): {
  readonly policyPath: ReturnType<typeof requireAbsolutePath>;
  readonly stateRoot: ReturnType<typeof requireAbsolutePath>;
  readonly host: HostSeam;
  readonly adapters: ReadonlyMap<CredentialAdapterName, CredentialAdapter>;
  readonly cli: ReturnType<typeof credentialsCli>;
  readonly readCount: () => number;
} {
  const policyDir = join(options.rootDir, "etc");
  const stateDir = join(options.rootDir, "state");
  const homeDir = join(options.rootDir, "home");
  mkdirSync(policyDir, { recursive: true, mode: 0o755 });
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  const policyPath = requireAbsolutePath(
    join(policyDir, "policy.json"),
    "policyPath",
  );
  const policyJson = {
    scopes: {
      "test-vault": {
        adapter: "in-memory-test",
      },
    },
    rules: options.rules ?? [],
    sshRules: options.sshRules,
  };
  writeFileSync(policyPath.value, `${JSON.stringify(policyJson, null, 2)}\n`, {
    mode: 0o600,
  });
  chmodSync(policyPath.value, 0o600);

  const rootPaths = new Set([
    options.rootDir,
    policyDir,
    policyPath.value,
    ...(options.extraRootPaths ?? []),
  ]);
  const uid = process.getuid?.() ?? 1_000;
  const host: HostSeam = {
    userHome: requireAbsolutePath(homeDir, "userHome"),
    callerFolder: () => options.callerFolder,
    environment: options.hostEnvironment ?? {},
    epochSeconds: () => Math.floor(Date.now() / 1_000),
    uid,
    ownerUidForPath: (targetPath: string, statUid: number): number =>
      rootPaths.has(targetPath) ? 0 : statUid,
    chainTop: requireAbsolutePath(options.rootDir, "chainTop"),
    platform: options.platform ?? process.platform,
  };
  const baseAdapter = buildInMemoryTestAdapter(
    new Map(Object.entries(options.secrets ?? {})),
  );
  let secretReads = 0;
  const adapter: CredentialAdapter = {
    ...baseAdapter,
    readSecret: (reference, scopeSettings, programs) => {
      secretReads += 1;
      return baseAdapter.readSecret(reference, scopeSettings, programs);
    },
  };
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [adapter.name, adapter],
  ]);
  const stateRoot = requireAbsolutePath(stateDir, "stateRoot");
  const cli = credentialsCli({
    policyPath,
    stateRoot,
    adapters,
    host,
    policyMode: options.policyMode ?? "root-chain",
    ...(options.programsAddon === undefined
      ? {}
      : { programsAddon: options.programsAddon }),
  });
  return {
    policyPath,
    stateRoot,
    host,
    adapters,
    cli,
    readCount: () => secretReads,
  };
}

export async function runAsyncCommand(
  cmd: readonly string[],
  options: { readonly cwd?: string; readonly env?: Record<string, string> },
): Promise<{
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}> {
  const child = Bun.spawn([...cmd], {
    ...options,
    stdout: "pipe",
    stderr: "pipe",
  });
  const [exitCode, stdout, stderr] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ]);
  return { exitCode, stdout, stderr };
}

export async function runDirectSsh(options: {
  readonly sshPath: string;
  readonly socketPath: string;
  readonly knownHostsPath: string;
  readonly port: number;
  readonly user: string;
  readonly remoteArgs: readonly string[];
  readonly extraFlags?: readonly string[];
}): Promise<{
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}> {
  const nullDevice = join("/", "dev", "null");
  const minimalPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
  return await runAsyncCommand(
    [
      options.sshPath,
      "-F",
      nullDevice,
      "-a",
      "-T",
      "-o",
      "IdentityFile=none",
      "-o",
      "IdentitiesOnly=no",
      "-o",
      "StrictHostKeyChecking=yes",
      "-o",
      "BatchMode=yes",
      "-o",
      `GlobalKnownHostsFile=${nullDevice}`,
      "-o",
      `UserKnownHostsFile=${options.knownHostsPath}`,
      ...(options.extraFlags ?? []),
      "-p",
      String(options.port),
      "--",
      `${options.user}@127.0.0.1`,
      ...options.remoteArgs,
    ],
    {
      env: {
        PATH: minimalPath,
        SSH_AUTH_SOCK: options.socketPath,
      },
    },
  );
}
