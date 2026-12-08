import { contractFor } from "agent-cli-kernel";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { buildExecCommand } from "./execution/exec.ts";
import { buildPendingCommand } from "./execution/pending.ts";
import {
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

export function credentialsCli(settings: BuildSettings) {
  const state = stateAddon({
    root: settings.stateRoot.value,
    report: pendingCommandName,
  });
  const policySeam: CredentialPolicySeam = {
    read: (policyPath) => readCredentialPolicy(policyPath, settings.adapters),
    match: matchAccessRule,
  };
  const exec = buildExecCommand(settings, policySeam, state);
  const pending = buildPendingCommand(state);

  const contract = contractFor({
    cli: credentialsCliName,
    commands: [exec, pending],
    causes: credentialCauses,
    state: state.descriptor,
    installedAddons: ["state", "programs", "diagnostics"],
  });

  const setup = {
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
