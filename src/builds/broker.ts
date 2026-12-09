import { lstatSync } from "node:fs";
import { join } from "node:path";
import {
  command,
  contractFor,
  emptyInput,
  runInProcess,
  station,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import {
  hardenLinuxBrokerProcess,
  type LinuxBrokerAllowedUids,
  linuxBrokerFrameVersion,
  type LinuxBrokerHardeningResult,
  type LinuxBrokerPeer,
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
import { credentialsCli } from "../commands.ts";
import { readRootOwnedFile, validateRootChain } from "../policy/root-chain.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifier,
} from "../shared/credential-adapter.ts";
import {
  credentialCauses,
  credentialsCliName,
} from "../shared/credential-causes.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import { checkFilePath } from "../shared/token-secret-file.ts";

const peerUnapprovedCommandName = "credentials.unapproved" as const;

type CredentialBrokerSettings = {
  readonly manifestPath: AbsolutePath;
  readonly host?: HostSeam;
  readonly socketSeam?: BrokerSocketSeam;
  readonly harden?: () => LinuxBrokerHardeningResult;
  readonly socketAllowedPeerUids?: LinuxBrokerAllowedUids;
  readonly dropChildPrivilege?: boolean;
  readonly maxConnections?: number;
  readonly idleTimeoutMilliseconds?: number;
  readonly shutdownTimeoutMilliseconds?: number;
  readonly onSocketError?: (error: Error) => void;
};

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
        (stat.mode & 0o022) !== 0 ||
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

function buildPeerUnapprovedContract() {
  const repair =
    "peer-unapproved: ask the host owner to add this caller UID to allowedPeerUids in the broker manifest.";
  const refuse = command({
    identity: peerUnapprovedCommandName,
    route: ["unapproved"],
    summary:
      "Refuse broker requests when the caller peer credential is not approved.",
    input: emptyInput,
    capabilities: {},
    stations: [
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: peerUnapprovedCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger:
          "The caller peer credential UID is not listed in the broker manifest allowedPeerUids.",
        guidance: {
          next: {
            kind: "instruction",
            text: repair,
          },
        },
        repairAction: repair,
        independentObservable: `${peerUnapprovedCommandName}:peer-unapproved`,
      }),
    ],
    run: (_input, context) =>
      context.result(
        {
          commandIdentity: peerUnapprovedCommandName,
          causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        },
        {
          message: `Caller peer credential is not approved by the credential broker. ${repair}`,
          data: null,
          effects: unchangedEffects,
        },
      ),
  });

  return contractFor({
    cli: credentialsCliName,
    commands: [refuse],
    causes: credentialCauses,
    installedAddons: [],
  });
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
  });
  return new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
  ]);
}

function manifestAllowedPeerUidsTuple(
  manifest: BrokerManifest,
): LinuxBrokerAllowedUids {
  const [first, ...rest] = manifest.allowedPeerUids;
  return [first.value, ...rest.map((uid) => uid.value)];
}

export async function startCredentialBroker(
  options: CredentialBrokerSettings,
): Promise<BrokerSocket> {
  const harden = options.harden ?? hardenLinuxBrokerProcess;
  const hardened = harden();
  if (hardened.kind !== "hardened") {
    throw new Error(
      `Linux credential broker hardening failed (${hardened.code}): ${hardened.message}`,
    );
  }

  const host = options.host ?? buildHostSeam();
  const manifestRead = readBrokerManifest(
    options.manifestPath,
    host,
    readRootOwnedFile,
  );
  if (!manifestRead.ok) {
    throw new Error(
      `Broker manifest at ${options.manifestPath.value} failed validation (${manifestRead.reason}).`,
    );
  }

  const { manifest } = manifestRead;
  const allowedPeerUidSet = new Set(
    manifest.allowedPeerUids.map((entry) => entry.value),
  );
  const peerUnapprovedContract = buildPeerUnapprovedContract();
  const adapters = buildBrokerAdapters(manifest, host);
  const cli = credentialsCli({
    policyPath: manifest.policyPath,
    stateRoot: manifest.stateRoot,
    adapters,
    host,
    policyMode: "linux-broker",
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

  const handleRequest = async (
    request: BrokerRequest,
    peer: LinuxBrokerPeer,
  ): Promise<BrokerSocketResult> => {
    const jsonMode = request.argv.includes("--json");
    if (!allowedPeerUidSet.has(peer.uid)) {
      const refusalArgv = jsonMode ? ["unapproved", "--json"] : ["unapproved"];
      const refused = await runInProcess(peerUnapprovedContract)(refusalArgv);
      return renderBrokerOutput(refused, jsonMode);
    }
    const ran = await runInProcess(cli.contract, cli.setup)(request.argv);
    return renderBrokerOutput(ran, jsonMode);
  };

  return await startBrokerSocket({
    socketPath: manifest.socketPath,
    allowedPeerUids:
      options.socketAllowedPeerUids ?? manifestAllowedPeerUidsTuple(manifest),
    socketMode: manifest.socketMode,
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
}

function readManifestFlag(argv: readonly string[]): AbsolutePath {
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === "--manifest") {
      const next = argv[index + 1];
      if (next === undefined) {
        throw new Error("--manifest requires an absolute file path.");
      }
      return requireAbsolutePath(next, "brokerManifestPath");
    }
    if (token !== undefined && token.startsWith("--manifest=")) {
      return requireAbsolutePath(
        token.slice("--manifest=".length),
        "brokerManifestPath",
      );
    }
  }
  return brokerManifestPath();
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

  await new Promise<void>((resolve, reject) => {
    let stopping = false;
    const stop = (): void => {
      if (stopping) return;
      stopping = true;
      process.removeListener("SIGTERM", stop);
      process.removeListener("SIGINT", stop);
      void server.close().then(resolve, reject);
    };
    process.on("SIGTERM", stop);
    process.on("SIGINT", stop);
  });
  process.exitCode = 0;
}

if (import.meta.main) {
  await runCredentialBrokerProcess();
}
