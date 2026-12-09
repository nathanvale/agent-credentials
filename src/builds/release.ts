import { writeSync } from "node:fs";
import { join } from "node:path";
import { runInProcess, runProcess } from "agent-cli-kernel";
import type { LinuxBrokerAllowedUids } from "agent-cli-kernel/linux-broker";
import { buildDesktopAppAdapter } from "../adapters/desktop-app-adapter.ts";
import { buildKeychainAdapter } from "../adapters/keychain-adapter.ts";
import { buildCodesignVerifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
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
} from "../shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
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
  runBuildProcess,
  type TrustAnchorBuildResult,
} from "./launch-shim.ts";

type ReleaseBuildSettings = {
  readonly trustAnchorPath?: AbsolutePath;
  readonly socketSeam?: BrokerSocketSeam;
  readonly allowedServerUids?: LinuxBrokerAllowedUids;
  readonly signal?: AbortSignal;
  readonly writeStdout?: (text: string) => void;
  readonly writeStderr?: (text: string) => void;
  readonly adapters?: AdapterRegistry;
};

export function buildReleaseAdapters(
  opPath: AbsolutePath,
  host: HostSeam,
): ReadonlyMap<CredentialAdapterName, CredentialAdapter> {
  const securityPath = requireAbsolutePath(
    join("/", "usr", "bin", "security"),
    "securityPath",
  );
  const opVerifier = buildCodesignVerifier();
  const serviceAccount = buildServiceAccountAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
    host,
  });
  const desktopApp = buildDesktopAppAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
  });
  const keychain = buildKeychainAdapter({
    securityPath,
    userHome: host.userHome,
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
) {
  return credentialsCli({
    policyPath: anchor.policyPath,
    stateRoot: anchor.stateRoot,
    adapters: adapters ?? buildReleaseAdapters(anchor.opPath, host),
    host,
    policyMode: "root-chain",
    ...(anchor.policySha256 === undefined
      ? {}
      : { expectedPolicyDigest: anchor.policySha256 }),
  });
}

export function buildTrustAnchorReleaseCli(
  trustAnchorPath: AbsolutePath,
  host: HostSeam = buildHostSeam(),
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
    cli: buildLocalMacosCli(anchor, host),
  };
}

export function releaseBuild(
  host: HostSeam = buildHostSeam(),
): TrustAnchorBuildResult {
  return buildTrustAnchorReleaseCli(releaseTrustAnchorPath(), host);
}

function renderInProcessOutput(
  ran: Awaited<ReturnType<ReturnType<typeof runInProcess>>>,
  jsonMode: boolean,
): { readonly exitCode: number; readonly stdout: string } {
  if (ran.kind !== "envelope") {
    return { exitCode: 1, stdout: "" };
  }
  if (jsonMode) {
    return {
      exitCode: ran.exitCode,
      stdout: `${JSON.stringify(ran.envelope)}\n`,
    };
  }
  const repair = ran.envelope.result.repairAction;
  const includeRepair =
    repair !== null &&
    repair !== "none" &&
    !ran.envelope.message.includes(repair);
  const text = includeRepair
    ? `${ran.envelope.message}\nRepair: ${repair}\n`
    : `${ran.envelope.message}\n`;
  return { exitCode: ran.exitCode, stdout: text };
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
  const rendered = renderInProcessOutput(ran, checkJsonOption(argv));
  if (rendered.stdout.length > 0) {
    options.writeStdout(rendered.stdout);
  }
  return rendered.exitCode;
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
    return await runContractWithCapture(
      buildBrokerSocketRefusalContract(called.message),
      undefined,
      refusalArgv,
      options,
    );
  }
  const writeStdout =
    options?.writeStdout ??
    ((text: string) => {
      writeSync(1, text);
    });
  const writeStderr =
    options?.writeStderr ??
    ((text: string) => {
      writeSync(2, text);
    });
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
    return await runContractWithCapture(
      buildTrustAnchorRefusalContract(
        anchorRead.reason,
        anchorPath,
        host.platform,
      ),
      undefined,
      refusalArgv,
      options,
    );
  }

  const { anchor } = anchorRead;
  switch (anchor.kind) {
    case "local-macos": {
      const cli = buildLocalMacosCli(anchor, host, options?.adapters);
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
    await runReleaseCli(argv);
  });
}
