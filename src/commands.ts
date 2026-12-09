import {
  type AttachedAddon,
  contractFor,
  type ProgramsCapability,
  type RunAddon,
  type RunSetup,
} from "agent-cli-kernel";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { buildCheckCommand } from "./execution/check.ts";
import { buildExecCommand } from "./execution/exec.ts";
import { buildPendingCommand } from "./execution/pending.ts";
import {
  checkCallerFolderTripwire,
  matchAccessRule,
  matchSshAccessRule,
  readCredentialPolicy,
} from "./policy/credential-policy.ts";
import { buildSshCommand } from "./ssh/ssh-command.ts";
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

const shutdownSettleMilliseconds = 500;

function wrapProgramsAddonForShutdown(
  base: RunAddon<ProgramsCapability>,
  shutdownSignal: AbortSignal,
): RunAddon<ProgramsCapability> {
  const activeAttached = new Set<AttachedAddon<ProgramsCapability>>();

  const stopAllActive = (): void => {
    for (const attached of [...activeAttached]) {
      void attached
        .settle(shutdownSettleMilliseconds)
        .then((stopped) => {
          if (!stopped) attached.killNow();
        })
        .catch(() => {
          attached.killNow();
        });
    }
  };

  if (!shutdownSignal.aborted) {
    shutdownSignal.addEventListener("abort", stopAllActive, { once: true });
  }

  return {
    attach(run) {
      const combinedSignal = AbortSignal.any([run.signal, shutdownSignal]);
      const attached = base.attach({ ...run, signal: combinedSignal });
      activeAttached.add(attached);
      if (shutdownSignal.aborted) {
        stopAllActive();
      }
      return {
        capability: attached.capability,
        async settle(limitMilliseconds?: number) {
          try {
            return await attached.settle(limitMilliseconds);
          } finally {
            activeAttached.delete(attached);
          }
        },
        killNow() {
          attached.killNow();
        },
      };
    },
  };
}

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
              ...(settings.expectedPolicyGid === undefined
                ? {}
                : { expectedPolicyGid: settings.expectedPolicyGid }),
            },
      ),
    match: policyOverrides?.match ?? matchAccessRule,
    matchSsh: matchSshAccessRule,
    checkTripwire: policyOverrides?.checkTripwire ?? checkCallerFolderTripwire,
  };
  const check = buildCheckCommand(settings, policySeam);
  const exec = buildExecCommand(settings, policySeam, state);
  const pending = buildPendingCommand(state);
  const ssh = buildSshCommand(settings, policySeam, state);

  const contract = contractFor({
    cli: credentialsCliName,
    commands: [check, exec, pending, ssh],
    causes: credentialCauses,
    state: state.descriptor,
    installedAddons: ["state", "programs", "diagnostics"],
  });

  const basePrograms = settings.programsAddon ?? programsAddon();
  const programs =
    settings.shutdownSignal === undefined
      ? basePrograms
      : wrapProgramsAddonForShutdown(basePrograms, settings.shutdownSignal);

  const setup: RunSetup = {
    addons: {
      programs,
      diagnostics: diagnosticsAddon({
        cli: credentialsCliName,
        environment: settings.host.environment,
      }),
    },
    emergencyRecord: state.emergencyRecord,
  };

  return { contract, setup, state };
}
