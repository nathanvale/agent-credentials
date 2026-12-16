import { writeSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  command,
  contractFor,
  emptyInput,
  type RunSetup,
  runInProcess,
  runProcess,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import {
  trustAnchorPathForPlatform,
  type TrustAnchorRefusalReason,
} from "../policy/trust-anchor.ts";
import {
  credentialCauses,
  credentialStation,
  credentialsCliName,
} from "../shared/credential-causes.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  requireAbsolutePath,
} from "../shared/secret-references.ts";

const unavailableCommandName = "credentials.unavailable" as const;
const unconfiguredCommandName = "credentials.unconfigured" as const;

const discoverySwitches = new Set([
  "--help",
  "-h",
  "--version",
  "--discover",
  "--discover-all",
  "--discover-command",
]);

export type TrustAnchorBuildResult =
  | { readonly ok: true; readonly cli: CredentialsCli }
  | {
      readonly ok: false;
      readonly reason: TrustAnchorRefusalReason;
      readonly anchorPath: AbsolutePath;
      readonly platform?: NodeJS.Platform;
    };

type ResolvedBuildRun = {
  readonly contract: ReturnType<typeof contractFor>;
  readonly setup: RunSetup | undefined;
  readonly argv: readonly string[];
};

function escapeShellSingleQuoted(value: string): string {
  return value.replaceAll("'", "'\\''");
}

export function buildLaunchShim(
  binaryPath: AbsolutePath,
  platform: "linux" = "linux",
): string {
  const envBinary = join("/", "usr", "bin", "env");
  const escaped = escapeShellSingleQuoted(binaryPath.value);
  switch (platform) {
    case "linux": {
      const dashBinary = join("/", "usr", "bin", "dash");
      return `#!${dashBinary}\nexec ${envBinary} -i -- '${escaped}' "$@"\n`;
    }
    default: {
      const unhandled: never = platform;
      throw new Error(`Unsupported launch shim platform: ${String(unhandled)}`);
    }
  }
}

export function checkJsonOption(argv: readonly string[]): boolean {
  for (const token of argv) {
    if (token === "--") return false;
    if (token === "--json") return true;
  }
  return false;
}

const deadlineSwitchPrefix = "--deadline-ms=";
const unexpectedBooleanSwitchPrefixes = [
  "--json=",
  "--help=",
  "-h=",
  "--version=",
  "--discover=",
  "--discover-all=",
] as const;

function readLeadingCommand(argv: readonly string[]): string | undefined {
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === undefined || token === "--") return undefined;
    if (
      token === "--json" ||
      token.startsWith(deadlineSwitchPrefix) ||
      unexpectedBooleanSwitchPrefixes.some((prefix) => token.startsWith(prefix))
    ) {
      continue;
    }
    if (token === "--deadline-ms") {
      const operand = argv[index + 1];
      if (operand === undefined || operand === "--") return undefined;
      index += 1;
      continue;
    }
    return token;
  }
  return undefined;
}

export function checkSshCommand(argv: readonly string[]): boolean {
  return readLeadingCommand(argv) === "ssh";
}

export function checkServiceCommand(argv: readonly string[]): boolean {
  return readLeadingCommand(argv) === "service";
}

export function formatInProcessOutput(
  ran: Awaited<ReturnType<ReturnType<typeof runInProcess>>>,
  jsonMode: boolean,
): { readonly exitCode: number; readonly text: string } {
  if (ran.kind !== "envelope") {
    return { exitCode: 1, text: "" };
  }
  if (jsonMode) {
    return {
      exitCode: ran.exitCode,
      text: `${JSON.stringify(ran.envelope)}\n`,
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
  return { exitCode: ran.exitCode, text };
}

export async function runSshCommandRefusal(
  contract: Parameters<typeof runInProcess>[0],
  refusalArgv: readonly string[],
  writeStderr: (text: string) => void = (text) => {
    writeSync(2, text);
  },
): Promise<number> {
  const ran = await runInProcess(contract)(refusalArgv);
  const rendered = formatInProcessOutput(ran, checkJsonOption(refusalArgv));
  if (rendered.text.length > 0) writeStderr(rendered.text);
  return rendered.exitCode;
}

export function checkCliCommand(argv: readonly string[]): boolean {
  if (argv.length === 0) return true;
  for (const token of argv) {
    if (token === "--") return false;
    if (
      discoverySwitches.has(token) ||
      token.startsWith("--discover-command=")
    ) {
      return true;
    }
  }
  return false;
}

export function buildCliContract(host: HostSeam): CredentialsCli {
  const anchorPath = trustAnchorPathForPlatform(host.platform);
  return credentialsCli({
    policyPath: anchorPath,
    stateRoot: requireAbsolutePath(dirname(anchorPath.value), "stateRoot"),
    adapters: new Map(),
    host,
  });
}

function nonEmptyEnvironmentRefusalContract() {
  const refuse = command({
    identity: unavailableCommandName,
    route: ["unavailable"],
    summary:
      "Refuse execution when the compiled binary starts with a non-empty environment.",
    input: emptyInput,
    capabilities: {},
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: unavailableCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger:
          "The compiled credentials binary was started with a non-empty environment.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: invoke credentials through its launch shim.",
          },
        },
        repairAction:
          "repair-custody: invoke credentials through its installed launch shim.",
        independentObservable: `${unavailableCommandName}:non-empty-environment`,
      }),
    ],
    run: (_input, context) =>
      context.result(
        {
          commandIdentity: unavailableCommandName,
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        },
        {
          message:
            "The compiled credentials binary requires an empty environment from the launch shim.",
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

export function buildBrokerSocketRefusalContract(message: string) {
  const repair =
    "repair-custody: verify the Linux credential broker service, socket path, and permissions, then rerun.";
  const refuse = command({
    identity: unavailableCommandName,
    route: ["unavailable"],
    summary:
      "Refuse execution when the Linux credential broker cannot be reached or returned an invalid reply.",
    input: emptyInput,
    capabilities: {},
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: unavailableCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger:
          "The credential broker socket is unreachable, timed out, disconnected, or returned an invalid frame.",
        guidance: {
          next: {
            kind: "instruction",
            text: repair,
          },
        },
        repairAction: repair,
        independentObservable: `${unavailableCommandName}:broker-transport`,
      }),
    ],
    run: (_input, context) =>
      context.result(
        {
          commandIdentity: unavailableCommandName,
          causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        },
        {
          message: `${message} ${repair}`,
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

function unconfiguredRefusalCopy(
  reason: TrustAnchorRefusalReason,
  trustAnchorPath: AbsolutePath,
  platform: NodeJS.Platform,
): {
  readonly trigger: string;
  readonly message: string;
  readonly repair: string;
} {
  if (reason === "unsupported-platform") {
    const repair =
      "repair-custody: use kind local-macos on macOS or kind broker-client or local-linux-service on Linux.";
    return {
      trigger:
        "The release build or trust anchor kind does not match this platform.",
      message: `This trust anchor kind is unsupported on ${platform}. ${repair}`,
      repair,
    };
  }
  const anchorPath = trustAnchorPath.value;
  if (platform === "linux") {
    const repair = `repair-custody: install root-owned ${anchorPath} with kind broker-client and a valid socketPath.`;
    if (reason === "anchor-unreadable") {
      return {
        trigger:
          "The Linux trust anchor file is missing or failed root-chain custody checks.",
        message: `Trust anchor at ${anchorPath} is missing or failed root-chain custody checks. ${repair}`,
        repair,
      };
    }
    return {
      trigger: "The Linux trust anchor file contains invalid settings.",
      message: `Trust anchor at ${anchorPath} is invalid. ${repair}`,
      repair,
    };
  }
  const anchorFolder = dirname(anchorPath);
  const anchorPayload = JSON.stringify({
    kind: "local-macos",
    policyPath: join(anchorFolder, "policy.json"),
    stateRoot: join(
      "/",
      "Users",
      "<owner>",
      ".local",
      "state",
      "agent-credentials",
    ),
  });
  const escapedPayload = escapeShellSingleQuoted(anchorPayload);
  const braceFreePayload = escapedPayload
    .replaceAll("{", "\\173")
    .replaceAll("}", "\\175");
  const messageRepair = `repair-custody: create root-owned ${anchorPath} (kind "local-macos") with: sudo mkdir -p ${anchorFolder} && sudo chown root:wheel ${anchorFolder} && sudo chmod 0755 ${anchorFolder} && printf '%s\\n' '${escapedPayload}' | sudo tee ${anchorPath} >/dev/null && sudo chown root:wheel ${anchorPath} && sudo chmod 0644 ${anchorPath}`;
  const repair = `repair-custody: create root-owned ${anchorPath} (kind "local-macos") with: sudo mkdir -p ${anchorFolder} && sudo chown root:wheel ${anchorFolder} && sudo chmod 0755 ${anchorFolder} && printf '${braceFreePayload}\\n' | sudo tee ${anchorPath} >/dev/null && sudo chown root:wheel ${anchorPath} && sudo chmod 0644 ${anchorPath}`;
  if (reason === "anchor-unreadable") {
    return {
      trigger:
        "The macOS trust anchor file is missing or failed root-chain custody checks.",
      message: `Trust anchor at ${anchorPath} is missing or failed root-chain custody checks. ${messageRepair}`,
      repair,
    };
  }
  return {
    trigger: "The macOS trust anchor file contains invalid settings.",
    message: `Trust anchor at ${anchorPath} is invalid. ${messageRepair}`,
    repair,
  };
}

export function buildTrustAnchorRefusalContract(
  reason: TrustAnchorRefusalReason,
  trustAnchorPath: AbsolutePath,
  platform: NodeJS.Platform = "darwin",
) {
  const copy = unconfiguredRefusalCopy(reason, trustAnchorPath, platform);
  const refuse = command({
    identity: unconfiguredCommandName,
    route: ["unconfigured"],
    summary:
      "Refuse operational commands when the macOS trust anchor is missing, invalid, or unsupported.",
    input: emptyInput,
    capabilities: {},
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: unconfiguredCommandName,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        trigger: copy.trigger,
        guidance: {
          next: {
            kind: "instruction",
            text: copy.repair,
          },
        },
        repairAction: copy.repair,
        independentObservable: `${unconfiguredCommandName}:${reason}`,
      }),
    ],
    run: (_input, context) =>
      context.result(
        {
          commandIdentity: unconfiguredCommandName,
          causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        },
        {
          message: copy.message,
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

export function buildTrustAnchorRun(
  argv: readonly string[],
  build: () => TrustAnchorBuildResult,
  host: HostSeam = buildHostSeam(),
): ResolvedBuildRun {
  if (checkCliCommand(argv)) {
    const discovery = buildCliContract(host);
    return {
      contract: discovery.contract,
      setup: discovery.setup,
      argv,
    };
  }
  const built = build();
  if (!built.ok) {
    return {
      contract: buildTrustAnchorRefusalContract(
        built.reason,
        built.anchorPath,
        built.platform ?? host.platform,
      ),
      setup: undefined,
      argv: checkJsonOption(argv)
        ? ["unconfigured", "--json"]
        : ["unconfigured"],
    };
  }
  return {
    contract: built.cli.contract,
    setup: built.cli.setup,
    argv,
  };
}

export async function runTrustAnchorCli(
  argv: readonly string[],
  build: () => TrustAnchorBuildResult,
  host: HostSeam = buildHostSeam(),
): Promise<void> {
  const resolved = buildTrustAnchorRun(argv, build, host);
  await runProcess(resolved.contract, resolved.setup)(resolved.argv);
}

export async function runBuildProcess(
  run: (argv: readonly string[]) => Promise<void>,
): Promise<void> {
  if (Object.keys(process.env).length > 0) {
    const argv = process.argv.slice(2);
    const refusalArgv = checkJsonOption(argv)
      ? ["unavailable", "--json"]
      : ["unavailable"];
    if (checkSshCommand(argv)) {
      process.exitCode = await runSshCommandRefusal(
        nonEmptyEnvironmentRefusalContract(),
        refusalArgv,
      );
      return;
    }
    await runProcess(nonEmptyEnvironmentRefusalContract())(refusalArgv);
    return;
  }
  await run(process.argv.slice(2));
}

export async function runBuild(build: () => CredentialsCli): Promise<void> {
  await runBuildProcess(async (argv) => {
    const { contract, setup } = build();
    await runProcess(contract, setup)(argv);
  });
}
