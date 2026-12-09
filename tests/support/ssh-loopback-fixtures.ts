import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createConnection, createServer, type Socket } from "node:net";
import { join } from "node:path";
import { runProcess } from "agent-cli-kernel";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { credentialsCli } from "../../src/commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../../src/shared/credential-adapter.ts";
import type { HostSeam } from "../../src/shared/host-seam.ts";
import {
  readRecordMap,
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

function encodeSshString(value: Uint8Array | string): Buffer {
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

export function buildUserauthSignFrame(
  clientPublicKeyBlob: Uint8Array,
  sessionId: Uint8Array,
  user: string,
): Buffer {
  const userauthData = Buffer.concat([
    encodeSshString(sessionId),
    Buffer.from([50]),
    encodeSshString(user),
    encodeSshString("ssh-connection"),
    encodeSshString("publickey"),
    Buffer.from([1]),
    encodeSshString("ssh-ed25519"),
    encodeSshString(clientPublicKeyBlob),
  ]);
  const flags = Buffer.alloc(4);
  const payload = Buffer.concat([
    Buffer.from([13]),
    encodeSshString(clientPublicKeyBlob),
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

async function waitForSshdListening(
  stream: ReadableStream<Uint8Array>,
): Promise<void> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let output = "";
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) {
        throw new Error(`sshd exited before listening: ${output}`);
      }
      output += decoder.decode(chunk.value, { stream: true });
      if (output.includes("Server listening on")) {
        return;
      }
    }
  } finally {
    reader.releaseLock();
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
  await waitForSshdListening(child.stderr);
  return { hostKeyOpenSsh, pid: child.pid };
}

export function writeSshPolicyFixture(options: {
  readonly rootDir: string;
  readonly workingFolder: string;
  readonly callerFolder: string;
  readonly sshRules: readonly Record<string, unknown>[];
  readonly rules?: readonly Record<string, unknown>[];
  readonly secrets?: Readonly<Record<string, string>>;
}): {
  readonly policyPath: ReturnType<typeof requireAbsolutePath>;
  readonly stateRoot: ReturnType<typeof requireAbsolutePath>;
  readonly host: HostSeam;
  readonly adapters: ReadonlyMap<CredentialAdapterName, CredentialAdapter>;
  readonly cli: ReturnType<typeof credentialsCli>;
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

  const uid = process.getuid?.() ?? 1_000;
  const host: HostSeam = {
    userHome: requireAbsolutePath(homeDir, "userHome"),
    callerFolder: () => options.callerFolder,
    environment: {},
    uid,
    ownerUidForPath: (targetPath: string, statUid: number): number => {
      if (
        targetPath === options.rootDir ||
        targetPath === policyDir ||
        targetPath === policyPath.value
      ) {
        return 0;
      }
      return statUid;
    },
    chainTop: requireAbsolutePath(options.rootDir, "chainTop"),
    platform: process.platform,
  };
  const adapter = buildInMemoryTestAdapter(
    new Map(Object.entries(options.secrets ?? {})),
  );
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [adapter.name, adapter],
  ]);
  const stateRoot = requireAbsolutePath(stateDir, "stateRoot");
  const cli = credentialsCli({
    policyPath,
    stateRoot,
    adapters,
    host,
    policyMode: "root-chain",
  });
  return { policyPath, stateRoot, host, adapters, cli };
}

const sshLoopbackRunnerPath = import.meta.path;

export function runSshFixtureSubprocess(options: {
  readonly configPath: string;
  readonly cwd: string;
  readonly fixture: {
    readonly rootDir: string;
    readonly workingFolder: string;
    readonly callerFolder: string;
    readonly sshRules: readonly Record<string, unknown>[];
    readonly secrets: Readonly<Record<string, string>>;
  };
  readonly argv: readonly string[];
}): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  writeFileSync(
    options.configPath,
    JSON.stringify({ fixture: options.fixture, argv: options.argv }),
  );
  const child = Bun.spawnSync(
    [process.execPath, "run", sshLoopbackRunnerPath, options.configPath],
    { cwd: options.cwd, stdout: "pipe", stderr: "pipe" },
  );
  return {
    exitCode: child.exitCode,
    stdout: child.stdout.toString(),
    stderr: child.stderr.toString(),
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

if (import.meta.main) {
  const configPath = process.argv[2];
  if (configPath === undefined) {
    throw new Error("Config path is required.");
  }
  const parsed: unknown = JSON.parse(readFileSync(configPath, "utf8"));
  const config = readRecordMap(parsed);
  const fields = readRecordMap(config?.get("fixture"));
  const argvRaw = config?.get("argv");
  if (fields === undefined || !Array.isArray(argvRaw)) {
    throw new Error("Invalid runner payload.");
  }
  const rootDir = fields.get("rootDir");
  const workingFolder = fields.get("workingFolder");
  const callerFolder = fields.get("callerFolder");
  const sshRules = fields.get("sshRules");
  const secretsMap = readRecordMap(fields.get("secrets"));
  if (
    typeof rootDir !== "string" ||
    typeof workingFolder !== "string" ||
    typeof callerFolder !== "string" ||
    !Array.isArray(sshRules)
  ) {
    throw new Error("Invalid fixture fields.");
  }
  const ruleList: Record<string, unknown>[] = [];
  for (const item of sshRules) {
    const entry = readRecordMap(item);
    if (entry !== undefined) {
      ruleList.push(Object.fromEntries(entry));
    }
  }
  const secretMap: Record<string, string> = {};
  if (secretsMap !== undefined) {
    for (const [key, value] of secretsMap) {
      if (typeof value === "string") secretMap[key] = value;
    }
  }
  const argList: string[] = [];
  for (const item of argvRaw) {
    if (typeof item === "string") argList.push(item);
  }
  const fixture = writeSshPolicyFixture({
    rootDir,
    workingFolder,
    callerFolder,
    sshRules: ruleList,
    secrets: secretMap,
  });
  await runProcess(fixture.cli.contract, fixture.cli.setup)(argList);
}
