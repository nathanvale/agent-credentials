import { writeSync } from "node:fs";
import { join } from "node:path";
import { runInProcess, runProcess } from "agent-cli-kernel";
import type { LinuxBrokerAllowedUids } from "agent-cli-kernel/linux-broker";
import { buildDesktopAppAdapter } from "../adapters/desktop-app-adapter.ts";
import { buildKeychainAdapter } from "../adapters/keychain-adapter.ts";
import {
  type KeychainPipe,
  readKeychainPipeCommand,
  sharedKeychainPipe,
} from "../adapters/keychain-pipe.ts";
import { buildCodesignVerifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import { buildPipeServiceFront } from "../adapters/service-front-pipe.ts";
import {
  type BrokerSocketSeam,
  requestBrokerSocket,
} from "../broker/broker-socket.ts";
import { credentialsCli } from "../commands.ts";
import {
  brokerTrustAnchorPath,
  readTrustAnchor,
  releaseTrustAnchorPath,
  type TrustAnchor,
} from "../policy/trust-anchor.ts";
import type {
  AdapterRegistry,
  CredentialAdapter,
  CredentialAdapterName,
  ReadKeychainSecret,
} from "../shared/credential-adapter.ts";
import {
  readServiceFolders,
  serviceLaunchStateRoot,
} from "../service/service-state.ts";
import {
  buildHostSeam,
  type HostSeam,
  type ServiceFolders,
} from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import {
  buildBrokerSocketRefusalContract,
  buildCliContract,
  buildTrustAnchorRefusalContract,
  checkCliCommand,
  checkJsonOption,
  checkSshCommand,
  formatInProcessOutput,
  runBuildProcess,
  runSshCommandRefusal,
  type TrustAnchorBuildResult,
} from "./launch-shim.ts";

type ReleaseAdapterSettings = {
  readonly keychainPipe?: KeychainPipe;
  readonly readKeychainSecret?: ReadKeychainSecret;
};

type ReleaseServiceSettings = {
  readonly argv: readonly string[];
  readonly serviceFolders?: ServiceFolders;
};

type ReleaseBuildSettings = {
  readonly trustAnchorPath?: AbsolutePath;
  readonly socketSeam?: BrokerSocketSeam;
  readonly allowedServerUids?: LinuxBrokerAllowedUids;
  readonly signal?: AbortSignal;
  readonly writeStdout?: (text: string) => void;
  readonly writeStderr?: (text: string) => void;
  readonly adapters?: AdapterRegistry;
  readonly keychainPipe?: KeychainPipe;
  readonly serviceFolders?: ServiceFolders;
};

const defaultServiceAccountPipeTimeoutMilliseconds = 12_000;
const defaultServiceAccountPipeMaxBytes = 16_384;

function buildPipeSecretReader(
  pipe: KeychainPipe,
  keychain: "login" | "system",
): ReadKeychainSecret {
  return async (input) => {
    const read = keychain === "system" ? pipe.readSystemToken : pipe.readToken;
    const result = await read({
      service: input.service.value,
      account: input.account.value,
      timeoutMilliseconds:
        input.timeoutMilliseconds ??
        defaultServiceAccountPipeTimeoutMilliseconds,
      maxBytes: input.maxBytes ?? defaultServiceAccountPipeMaxBytes,
    });
    return result.kind === "secret" ? result.value : null;
  };
}

export function buildReleaseAdapters(
  opPath: AbsolutePath,
  host: HostSeam,
  options?: ReleaseAdapterSettings,
): ReadonlyMap<CredentialAdapterName, CredentialAdapter> {
  const securityPath = requireAbsolutePath(
    join("/", "usr", "bin", "security"),
    "securityPath",
  );
  const opVerifier = buildCodesignVerifier();
  const readKeychainSecret =
    options?.keychainPipe === undefined
      ? options?.readKeychainSecret
      : buildPipeSecretReader(options.keychainPipe, "login");
  const serviceAccount = buildServiceAccountAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
    host,
    platform: host.platform,
    ...(readKeychainSecret === undefined ? {} : { readKeychainSecret }),
    ...(options?.keychainPipe === undefined
      ? {}
      : {
          readSystemKeychainSecret: buildPipeSecretReader(
            options.keychainPipe,
            "system",
          ),
        }),
  });
  const desktopApp = buildDesktopAppAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
  });
  const keychain = buildKeychainAdapter({
    securityPath,
    userHome: host.userHome,
    platform: host.platform,
    ...(options?.keychainPipe === undefined
      ? {}
      : { keychainPipe: options.keychainPipe }),
  });
  return new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
    [desktopApp.name, desktopApp],
    [keychain.name, keychain],
  ]);
}

function buildLocalMacosCli(
  anchor: Extract<TrustAnchor, { readonly kind: "local-macos" }>,
  host: HostSeam,
  adapters?: AdapterRegistry,
  adapterSettings?: ReleaseAdapterSettings,
  service?: ReleaseServiceSettings,
) {
  const serviceFolders =
    service?.serviceFolders ?? readServiceFolders(host.platform);
  const launchesService =
    service !== undefined &&
    readKeychainPipeCommand(service.argv) === "service-launch";
  return credentialsCli({
    policyPath: anchor.policyPath,
    stateRoot: launchesService
      ? serviceLaunchStateRoot(serviceFolders.state)
      : anchor.stateRoot,
    serviceFolders,
    adapters:
      adapters ?? buildReleaseAdapters(anchor.opPath, host, adapterSettings),
    host,
    policyMode: "root-chain",
    ...(anchor.policySha256 === undefined
      ? {}
      : { expectedPolicyDigest: anchor.policySha256 }),
    ...(adapterSettings?.keychainPipe?.isAdopted() === true
      ? { serviceFront: buildPipeServiceFront(adapterSettings.keychainPipe) }
      : {}),
  });
}

export function buildTrustAnchorReleaseCli(
  trustAnchorPath: AbsolutePath,
  host: HostSeam = buildHostSeam(),
  options?: ReleaseAdapterSettings,
): TrustAnchorBuildResult {
  const anchorRead = readTrustAnchor(trustAnchorPath, host);
  if (!anchorRead.ok) {
    return {
      ok: false,
      reason: anchorRead.reason,
      anchorPath: trustAnchorPath,
      platform: host.platform,
    };
  }
  const { anchor } = anchorRead;
  if (anchor.kind !== "local-macos") {
    return {
      ok: false,
      reason: "unsupported-platform",
      anchorPath: trustAnchorPath,
      platform: host.platform,
    };
  }
  return {
    ok: true,
    cli: buildLocalMacosCli(anchor, host, undefined, options),
  };
}

export function releaseBuild(
  host: HostSeam = buildHostSeam(),
): TrustAnchorBuildResult {
  return buildTrustAnchorReleaseCli(releaseTrustAnchorPath(), host);
}

async function runContractWithCapture(
  contract: Parameters<typeof runProcess>[0],
  setup: Parameters<typeof runProcess>[1],
  argv: readonly string[],
  options?: ReleaseBuildSettings,
): Promise<number> {
  if (options?.writeStdout === undefined) {
    await runProcess(contract, setup)(argv);
    return typeof process.exitCode === "number" ? process.exitCode : 0;
  }
  const ran = await runInProcess(contract, setup)(argv);
  const rendered = formatInProcessOutput(ran, checkJsonOption(argv));
  const refusedSshRoute = checkSshCommand(argv) && rendered.exitCode !== 0;
  const write = refusedSshRoute ? options.writeStderr : options.writeStdout;
  if (rendered.text.length > 0) {
    (write ?? writeStandardError)(rendered.text);
  }
  return rendered.exitCode;
}

function writeStandardError(text: string): void {
  writeSync(2, text);
}

async function runRefusalContract(
  contract: Parameters<typeof runProcess>[0],
  refusalArgv: readonly string[],
  argv: readonly string[],
  options?: ReleaseBuildSettings,
): Promise<number> {
  if (!checkSshCommand(argv)) {
    return await runContractWithCapture(
      contract,
      undefined,
      refusalArgv,
      options,
    );
  }
  const exitCode = await runSshCommandRefusal(
    contract,
    refusalArgv,
    options?.writeStderr ?? writeStandardError,
  );
  if (options?.writeStdout === undefined) process.exitCode = exitCode;
  return exitCode;
}

async function runBrokerClientAnchor(
  anchor: Extract<TrustAnchor, { readonly kind: "broker-client" }>,
  argv: readonly string[],
  options?: ReleaseBuildSettings,
): Promise<number> {
  const allowedServerUids =
    options?.allowedServerUids ??
    (anchor.brokerUid === undefined
      ? undefined
      : ([anchor.brokerUid.value] as const));
  const called = await requestBrokerSocket({
    socketPath: anchor.socketPath,
    argv,
    timeoutMs: anchor.timeoutMs,
    ...(options?.socketSeam === undefined
      ? {}
      : { socketSeam: options.socketSeam }),
    ...(allowedServerUids === undefined ? {} : { allowedServerUids }),
    ...(options?.signal === undefined ? {} : { signal: options.signal }),
  });
  if (!called.ok) {
    const refusalArgv = checkJsonOption(argv)
      ? ["unavailable", "--json"]
      : ["unavailable"];
    return await runRefusalContract(
      buildBrokerSocketRefusalContract(called.message),
      refusalArgv,
      argv,
      options,
    );
  }
  const writeStdout =
    options?.writeStdout ??
    ((text: string) => {
      writeSync(1, text);
    });
  const writeStderr = options?.writeStderr ?? writeStandardError;
  if (called.result.stdout.length > 0) writeStdout(called.result.stdout);
  if (called.result.stderr.length > 0) writeStderr(called.result.stderr);
  if (options?.writeStdout === undefined) {
    process.exitCode = called.result.exitCode;
  }
  return called.result.exitCode;
}

export async function runReleaseCli(
  argv: readonly string[] = process.argv.slice(2),
  host: HostSeam = buildHostSeam(),
  options?: ReleaseBuildSettings,
): Promise<number> {
  if (checkCliCommand(argv)) {
    const discovery = buildCliContract(host);
    return await runContractWithCapture(
      discovery.contract,
      discovery.setup,
      argv,
      options,
    );
  }

  const anchorPath =
    options?.trustAnchorPath ??
    (host.platform === "linux"
      ? brokerTrustAnchorPath()
      : releaseTrustAnchorPath());
  const anchorRead = readTrustAnchor(anchorPath, host);
  if (!anchorRead.ok) {
    const refusalArgv = checkJsonOption(argv)
      ? ["unconfigured", "--json"]
      : ["unconfigured"];
    return await runRefusalContract(
      buildTrustAnchorRefusalContract(
        anchorRead.reason,
        anchorPath,
        host.platform,
      ),
      refusalArgv,
      argv,
      options,
    );
  }

  const { anchor } = anchorRead;
  switch (anchor.kind) {
    case "local-macos": {
      const cli = buildLocalMacosCli(
        anchor,
        host,
        options?.adapters,
        options?.keychainPipe === undefined
          ? undefined
          : { keychainPipe: options.keychainPipe },
        {
          argv,
          ...(options?.serviceFolders === undefined
            ? {}
            : { serviceFolders: options.serviceFolders }),
        },
      );
      return await runContractWithCapture(
        cli.contract,
        cli.setup,
        argv,
        options,
      );
    }
    case "broker-client":
      return await runBrokerClientAnchor(anchor, argv, options);
    default: {
      const unhandled: never = anchor;
      throw new Error(`Unhandled trust anchor kind: ${String(unhandled)}`);
    }
  }
}

if (import.meta.main) {
  await runBuildProcess(async (argv) => {
    const pipe = sharedKeychainPipe(argv);
    if (!checkCliCommand(argv)) {
      await pipe.adopt();
    }
    await runReleaseCli(argv, buildHostSeam(), {
      keychainPipe: pipe,
    });
  });
  process.exit(typeof process.exitCode === "number" ? process.exitCode : 0);
}
