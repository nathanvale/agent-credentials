import {
  type AttachedAddon,
  contractFor,
  type ProgramsCapability,
  type RunAddon,
  type RunSetup,
} from "agent-cli-kernel";
import { version } from "../package.json" with { type: "json" };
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
import { buildServiceInstallCommand } from "./service/install.ts";
import { buildServiceLaunchCommand } from "./service/launch.ts";
import { buildServicePlanCommand } from "./service/plan.ts";
import { buildServiceReadinessCommand } from "./service/readiness.ts";
import { buildServiceRestartCommand } from "./service/restart.ts";
import { buildServiceUninstallCommand } from "./service/uninstall.ts";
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

const credentialsHelp = {
  summary:
    "Deliver policy-approved secrets by label. Use exec for JSON results with withheld stdout, or ssh for raw passthrough streams with stderr refusals.",
  agentStart: {
    note: "Probe readiness with check first, then run exec or ssh with an approved secret label. After a timed-out run, inspect pending before retrying. Run <command> --help for the full flag contract.",
    commands: [
      {
        command: "credentials check --json",
        summary:
          "Before first use: inspects configured secret scopes and vault readiness.",
      },
      {
        command: "credentials check --label <label> --json",
        summary:
          "Before one delivery: confirms that one approved label resolves.",
      },
      {
        command:
          "credentials exec --label <label> --program <path> [--arg <value>]... --json",
        summary:
          "When a rule approves a program: returns the exit status in JSON with stdout withheld.",
      },
      {
        command: "credentials ssh --label <label> -- <args...>",
        summary:
          "When a rule approves an SSH host: streams the remote command's output.",
      },
      {
        command:
          'GIT_SSH_VARIANT=ssh GIT_SSH_COMMAND="credentials ssh --label <label> --git --" git fetch',
        summary:
          "When fetching or pushing an approved Git repository: Git appends its SSH arguments after --.",
      },
      {
        command: "credentials pending --json",
        summary:
          "After a timeout or held lock: lists active or unresolved cases before retrying.",
      },
    ],
  },
} as const;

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

function buildDiagnosticsEnvironment(
  host: BuildSettings["host"],
): Readonly<Record<string, string | undefined>> {
  const xdgStateHome = host.environment.XDG_STATE_HOME;
  return {
    ...(xdgStateHome === undefined ? {} : { XDG_STATE_HOME: xdgStateHome }),
    HOME: host.userHome.value,
  };
}

function buildCredentialsCli(
  settings: BuildSettings,
  includeServiceCommands: boolean,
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
  const commands = includeServiceCommands
    ? [
        check,
        exec,
        pending,
        ssh,
        buildServiceLaunchCommand(settings, policySeam, state),
        buildServicePlanCommand(settings, policySeam),
        buildServiceInstallCommand(settings, policySeam, state),
        buildServiceReadinessCommand(settings, policySeam),
        buildServiceRestartCommand(settings, state),
        buildServiceUninstallCommand(settings, policySeam, state),
      ]
    : [check, exec, pending, ssh];

  const contract = contractFor({
    cli: credentialsCliName,
    version,
    help: credentialsHelp,
    commands,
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
        environment: buildDiagnosticsEnvironment(settings.host),
      }),
    },
    emergencyRecord: state.emergencyRecord,
  };

  return { contract, setup, state };
}

export function credentialsCli(
  settings: BuildSettings,
  policyOverrides?: {
    readonly match?: CredentialPolicySeam["match"];
    readonly checkTripwire?: CredentialPolicySeam["checkTripwire"];
  },
): CredentialsCli {
  return buildCredentialsCli(settings, true, policyOverrides);
}

export function brokerCredentialsCli(settings: BuildSettings): CredentialsCli {
  return buildCredentialsCli(settings, false);
}
