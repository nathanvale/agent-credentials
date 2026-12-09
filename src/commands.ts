import { contractFor, type RunSetup } from "agent-cli-kernel";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { buildCheckCommand } from "./execution/check.ts";
import { buildExecCommand } from "./execution/exec.ts";
import { buildPendingCommand } from "./execution/pending.ts";
import {
  checkCallerFolderTripwire,
  matchAccessRule,
  readCredentialPolicy,
} from "./policy/credential-policy.ts";
import {
  credentialCauses,
  credentialsCliName,
  pendingCommandName,
} from "./shared/credential-causes.ts";
import type { CredentialPolicySeam } from "./shared/credential-policy.ts";
import type { BuildSettings } from "./shared/host-seam.ts";

export type CredentialsCli = {
  readonly contract: ReturnType<typeof contractFor>;
  readonly setup: RunSetup;
  readonly state: ReturnType<typeof stateAddon>;
};

export function credentialsCli(
  settings: BuildSettings,
  policyOverrides?: {
    readonly match?: CredentialPolicySeam["match"];
    readonly checkTripwire?: CredentialPolicySeam["checkTripwire"];
  },
): CredentialsCli {
  const state = stateAddon({
    root: settings.stateRoot.value,
    report: pendingCommandName,
  });
  const policySeam: CredentialPolicySeam = {
    read: (policyPath) =>
      readCredentialPolicy(
        policyPath,
        settings.adapters,
        settings.host,
        settings.policyMode === "direct-live-fixture"
          ? { policyMode: "direct-live-fixture" }
          : {
              policyMode:
                settings.policyMode === "linux-broker"
                  ? "linux-broker"
                  : "root-chain",
              ...(settings.expectedPolicyDigest === undefined
                ? {}
                : { expectedDigest: settings.expectedPolicyDigest }),
            },
      ),
    match: policyOverrides?.match ?? matchAccessRule,
    checkTripwire: policyOverrides?.checkTripwire ?? checkCallerFolderTripwire,
  };
  const check = buildCheckCommand(settings, policySeam);
  const exec = buildExecCommand(settings, policySeam, state);
  const pending = buildPendingCommand(state);

  const contract = contractFor({
    cli: credentialsCliName,
    commands: [check, exec, pending],
    causes: credentialCauses,
    state: state.descriptor,
    installedAddons: ["state", "programs", "diagnostics"],
  });

  const setup: RunSetup = {
    addons: {
      programs: programsAddon(),
      diagnostics: diagnosticsAddon({
        cli: credentialsCliName,
        environment: settings.host.environment,
      }),
    },
    emergencyRecord: state.emergencyRecord,
  };

  return { contract, setup, state };
}
