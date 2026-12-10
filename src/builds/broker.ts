import { lstatSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  type ProgramsCapability,
  type RunAddon,
  runInProcess,
} from "agent-cli-kernel";
import {
  hardenLinuxBrokerProcess,
  type LinuxBrokerAllowedUids,
  linuxBrokerFrameVersion,
  type LinuxBrokerHardeningResult,
} from "agent-cli-kernel/linux-broker";
import { buildSha256Verifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import {
  type BrokerManifest,
  readBrokerManifest,
} from "../broker/broker-manifest.ts";
import {
  type BrokerRequest,
  type BrokerSocket,
  type BrokerSocketResult,
  type BrokerSocketSeam,
  startBrokerSocket,
} from "../broker/broker-socket.ts";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import {
  checkHostFolderPath,
  readRootOwnedFile,
  validateRootChain,
} from "../policy/root-chain.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifier,
} from "../shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  readAbsolutePath,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import { checkFilePath } from "../shared/token-secret-file.ts";
import { checkJsonOption, checkSshCommand } from "./launch-shim.ts";

type CredentialBrokerSettings = {
  readonly manifestPath: AbsolutePath;
  readonly maxConnections?: number;
  readonly idleTimeoutMilliseconds?: number;
  readonly shutdownTimeoutMilliseconds?: number;
  readonly onSocketError?: (error: Error) => void;
};

type CredentialBrokerSeamSettings = CredentialBrokerSettings & {
  readonly host?: HostSeam;
  readonly socketSeam?: BrokerSocketSeam;
  readonly harden?: () => LinuxBrokerHardeningResult;
  readonly dropChildPrivilege?: boolean;
  readonly programsAddon?: RunAddon<ProgramsCapability>;
};

export async function runBrokerRequest(
  cli: Pick<CredentialsCli, "contract" | "setup">,
  argv: readonly string[],
): Promise<BrokerSocketResult> {
  const ran = await runInProcess(cli.contract, cli.setup)(argv);
  const rendered = renderBrokerOutput(ran, checkJsonOption(argv));
  const refusedSshRoute =
    checkSshCommand(argv) &&
    ran.kind === "envelope" &&
    ran.envelope.result.outcome !== "success";
  if (!refusedSshRoute) return rendered;
  return Object.freeze({
    version: rendered.version,
    exitCode: rendered.exitCode,
    stdout: "",
    stderr: rendered.stdout,
  });
}

function brokerManifestPath(): AbsolutePath {
  return requireAbsolutePath(
    join("/", "etc", "agent-credentials", "broker-manifest.json"),
    "brokerManifestPath",
  );
}

function buildLinuxBrokerOpVerifier(
  expectedSha256: string,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
): OpVerifier {
  const sha256Verifier = buildSha256Verifier(expectedSha256);
  return async (opPath, programs) => {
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
    } catch {
      return { ok: false, reason: "op-unreadable" };
    }
    return await sha256Verifier(opPath, programs);
  };
}

function renderBrokerOutput(
  ran: Awaited<ReturnType<ReturnType<typeof runInProcess>>>,
  jsonMode: boolean,
): BrokerSocketResult {
  if (ran.kind !== "envelope") {
    return Object.freeze({
      version: linuxBrokerFrameVersion,
      exitCode: 1,
      stdout: "",
      stderr:
        "Credential broker command stopped before emitting an envelope.\n",
    });
  }
  if (jsonMode) {
    return Object.freeze({
      version: linuxBrokerFrameVersion,
      exitCode: ran.exitCode,
      stdout: `${JSON.stringify(ran.envelope)}\n`,
      stderr: "",
    });
  }
  const repair = ran.envelope.result.repairAction;
  const includeRepair =
    repair !== null &&
    repair !== "none" &&
    !ran.envelope.message.includes(repair);
  const plainText = includeRepair
    ? `${ran.envelope.message}\nRepair: ${repair}\n`
    : `${ran.envelope.message}\n`;
  return Object.freeze({
    version: linuxBrokerFrameVersion,
    exitCode: ran.exitCode,
    stdout: plainText,
    stderr: "",
  });
}

function buildBrokerAdapters(
  manifest: BrokerManifest,
  host: HostSeam,
): ReadonlyMap<CredentialAdapterName, CredentialAdapter> {
  const opVerifier = buildLinuxBrokerOpVerifier(manifest.opSha256.value, host);
  const serviceAccount = buildServiceAccountAdapter({
    opPath: manifest.opPath,
    opVerifier,
    userHome: host.userHome,
    host,
    platform: host.platform,
  });
  return new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
  ]);
}

function validateBrokerStateRoot(
  stateRoot: AbsolutePath,
  brokerUid: number,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
): boolean {
  try {
    const stat = lstatSync(stateRoot.value);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    if (!checkFilePath(stateRoot.value)) return false;
    if ((stat.mode & 0o7777) !== 0o700) return false;
    if (host.ownerUidForPath(stateRoot.value, stat.uid) !== brokerUid) {
      return false;
    }
    if (!validateRootChain(stateRoot, host)) return false;
    return checkHostFolderPath(stateRoot.value, host.chainTop.value);
  } catch {
    return false;
  }
}

function manifestAllowedPeerUidsTuple(
  manifest: BrokerManifest,
): LinuxBrokerAllowedUids {
  const [first, ...rest] = manifest.allowedPeerUids;
  return [first.value, ...rest.map((uid) => uid.value)];
}

export async function startBrokerSeam(
  options: CredentialBrokerSeamSettings,
): Promise<BrokerSocket> {
  const harden = options.harden ?? hardenLinuxBrokerProcess;
  const hardened = harden();
  if (hardened.kind !== "hardened") {
    throw new Error(
      `Linux credential broker hardening failed (${hardened.code}): ${hardened.message} Repair: run the credential broker as the dedicated unprivileged broker user with zero ambient or inheritable capabilities and non-dumpable process state.`,
    );
  }

  const host = options.host ?? buildHostSeam();
  const manifestRead = readBrokerManifest(
    options.manifestPath,
    host,
    readRootOwnedFile,
    hardened.gid,
  );
  if (!manifestRead.ok) {
    throw new Error(
      `Broker manifest at ${options.manifestPath.value} failed validation (${manifestRead.reason}). Repair: ensure ${options.manifestPath.value} is a root-owned mode 0440 file inside a root-owned ancestor chain with valid broker manifest JSON.`,
    );
  }

  const { manifest } = manifestRead;
  if (hardened.uid !== manifest.brokerUid.value) {
    throw new Error(
      `Broker process UID (${String(hardened.uid)}) does not match manifest brokerUid (${String(manifest.brokerUid.value)}). Repair: start the credential broker as UID ${String(manifest.brokerUid.value)} or update brokerUid in ${options.manifestPath.value}.`,
    );
  }
  if (manifest.runnerGid.value === hardened.gid) {
    throw new Error(
      `Broker manifest runnerGid (${String(manifest.runnerGid.value)}) must differ from broker process GID (${String(hardened.gid)}). Repair: assign a dedicated runnerGid distinct from broker GID ${String(hardened.gid)} in ${options.manifestPath.value}.`,
    );
  }
  if (!validateBrokerStateRoot(manifest.stateRoot, hardened.uid, host)) {
    throw new Error(
      `Broker stateRoot at ${manifest.stateRoot.value} failed custody validation. Repair: create ${manifest.stateRoot.value} outside /tmp and /var/tmp as a non-symlink directory owned by UID ${String(hardened.uid)} with mode 0700 under a root-owned ancestor chain.`,
    );
  }
  const adapters = buildBrokerAdapters(manifest, host);
  const shutdownController = new AbortController();
  const cli = credentialsCli({
    policyPath: manifest.policyPath,
    stateRoot: manifest.stateRoot,
    adapters,
    host,
    policyMode: "linux-broker",
    expectedPolicyGid: hardened.gid,
    shutdownSignal: shutdownController.signal,
    ...(options.programsAddon === undefined
      ? {}
      : { programsAddon: options.programsAddon }),
    ...(manifest.policySha256 === undefined
      ? {}
      : { expectedPolicyDigest: manifest.policySha256 }),
    ...(options.dropChildPrivilege === false
      ? {}
      : {
          runnerUser: {
            uid: manifest.runnerUid.value,
            gid: manifest.runnerGid.value,
          },
        }),
  });

  const handleRequest = (request: BrokerRequest): Promise<BrokerSocketResult> =>
    runBrokerRequest(cli, request.argv);

  const socketServer = await startBrokerSocket({
    socketPath: manifest.socketPath,
    allowedPeerUids: manifestAllowedPeerUidsTuple(manifest),
    socketMode: manifest.socketMode,
    host,
    expectedOwnerUid: hardened.uid,
    validateDirectoryRootChain: validateRootChain,
    onRequest: handleRequest,
    ...(options.maxConnections === undefined
      ? {}
      : { maxConnections: options.maxConnections }),
    ...(options.idleTimeoutMilliseconds === undefined
      ? {}
      : { idleTimeoutMilliseconds: options.idleTimeoutMilliseconds }),
    ...(options.shutdownTimeoutMilliseconds === undefined
      ? {}
      : { shutdownTimeoutMilliseconds: options.shutdownTimeoutMilliseconds }),
    ...(options.onSocketError === undefined
      ? {}
      : { onSocketError: options.onSocketError }),
    ...(options.socketSeam === undefined
      ? {}
      : { socketSeam: options.socketSeam }),
  });

  return {
    socketPath: socketServer.socketPath,
    close(): Promise<void> {
      if (!shutdownController.signal.aborted) {
        shutdownController.abort();
      }
      return socketServer.close();
    },
  };
}

export async function startCredentialBroker(
  options: CredentialBrokerSettings,
): Promise<BrokerSocket> {
  return await startBrokerSeam(options);
}

function parseManifestPathArgument(raw: string | undefined): AbsolutePath {
  if (raw === undefined || raw.length === 0) {
    throw new Error(
      "--manifest requires an absolute file path. Repair: pass --manifest /etc/agent-credentials/broker-manifest.json with an absolute path to the broker manifest.",
    );
  }
  const parsed = readAbsolutePath(raw);
  if (parsed === undefined) {
    throw new Error(
      `--manifest path "${raw}" is not a valid absolute file path. Repair: pass --manifest /etc/agent-credentials/broker-manifest.json with an absolute path to the broker manifest.`,
    );
  }
  return parsed;
}

function readManifestFlag(argv: readonly string[]): AbsolutePath {
  let manifestPath: AbsolutePath | undefined;
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === "--manifest") {
      if (manifestPath !== undefined) {
        throw new Error(
          "Duplicate --manifest startup flag. Repair: pass --manifest at most once with an absolute path to the broker manifest.",
        );
      }
      manifestPath = parseManifestPathArgument(argv[index + 1]);
      index += 1;
      continue;
    }
    if (token !== undefined && token.startsWith("--manifest=")) {
      if (manifestPath !== undefined) {
        throw new Error(
          "Duplicate --manifest startup flag. Repair: pass --manifest at most once with an absolute path to the broker manifest.",
        );
      }
      manifestPath = parseManifestPathArgument(
        token.slice("--manifest=".length),
      );
      continue;
    }
    throw new Error(
      `Unexpected broker startup argument "${token ?? ""}". Repair: start the credential broker with no arguments or a single --manifest <absolute-path> flag.`,
    );
  }
  return manifestPath ?? brokerManifestPath();
}

function unlinkSocketOnExit(socketPath: AbsolutePath): void {
  try {
    const existing = lstatSync(socketPath.value, { throwIfNoEntry: false });
    if (
      existing !== undefined &&
      !existing.isSymbolicLink() &&
      existing.isSocket()
    ) {
      rmSync(socketPath.value, { force: true });
    }
  } catch {
    return;
  }
}

async function runBrokerSignalLoop(
  server: BrokerSocket,
  onReady?: () => void,
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    let stopping = false;
    const onExit = (): void => {
      if (stopping) {
        unlinkSocketOnExit(server.socketPath);
      }
    };
    const removeListeners = (): void => {
      process.removeListener("SIGTERM", stop);
      process.removeListener("SIGINT", stop);
      process.removeListener("exit", onExit);
    };
    const stop = (): void => {
      if (stopping) return;
      stopping = true;
      void server.close().then(
        () => {
          removeListeners();
          resolve();
        },
        (error: unknown) => {
          removeListeners();
          reject(error instanceof Error ? error : new Error(String(error)));
        },
      );
    };
    process.on("SIGTERM", stop);
    process.on("SIGINT", stop);
    process.once("exit", onExit);
    onReady?.();
  });
  process.exitCode = 0;
}

export async function runBrokerSeamProcess(
  argv: readonly string[],
  options: Omit<CredentialBrokerSeamSettings, "manifestPath"> & {
    readonly onReady?: () => void;
  },
): Promise<void> {
  const manifestPath = readManifestFlag(argv);
  const server = await startBrokerSeam({
    ...options,
    manifestPath,
  });
  await runBrokerSignalLoop(server, options.onReady);
}

async function runCredentialBrokerProcess(
  argv: readonly string[] = process.argv.slice(2),
  options?: Omit<CredentialBrokerSettings, "manifestPath">,
): Promise<void> {
  const manifestPath = readManifestFlag(argv);
  const server = await startCredentialBroker({
    ...options,
    manifestPath,
  });
  await runBrokerSignalLoop(server);
}

if (import.meta.main) {
  await runCredentialBrokerProcess();
}
