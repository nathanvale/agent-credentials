import { join } from "node:path";
import {
  command,
  contractFor,
  emptyInput,
  runProcess,
  station,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import type { credentialsCli } from "../commands.ts";
import {
  credentialCauses,
  credentialsCliName,
} from "../shared/credential-causes.ts";
import type { AbsolutePath } from "../shared/secret-references.ts";

const unavailableCommandName = "credentials.unavailable" as const;

function escapeShellSingleQuoted(value: string): string {
  return value.replaceAll("'", "'\\''");
}

export function buildLaunchShim(binaryPath: AbsolutePath): string {
  const envBinary = join("/", "usr", "bin", "env");
  const escaped = escapeShellSingleQuoted(binaryPath.value);
  return `#!/bin/zsh -f\nexec ${envBinary} -i -- '${escaped}' "$@"\n`;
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
      station(credentialCauses, {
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

export async function runBuild(
  build: () => ReturnType<typeof credentialsCli>,
): Promise<void> {
  if (Object.keys(process.env).length > 0) {
    const argv = process.argv.includes("--json")
      ? ["unavailable", "--json"]
      : ["unavailable"];
    await runProcess(nonEmptyEnvironmentRefusalContract())(argv);
    return;
  }
  const { contract, setup } = build();
  await runProcess(contract, setup)(process.argv.slice(2));
}
