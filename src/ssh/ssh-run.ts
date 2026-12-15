import { randomUUID } from "node:crypto";
import { join } from "node:path";
import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import { boundary } from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  closeKeychainPipe,
  type CredentialAdapter,
  type SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import {
  formatAdapterVerificationRefusal,
  sshCommandName,
} from "../shared/credential-causes.ts";
import {
  type CredentialPolicySeam,
  matchScopeAdapter,
  type SshAccessRule,
} from "../shared/credential-policy.ts";
import {
  type BuildSettings,
  buildChildEnvironment,
  checkLaunchTarget,
  checkProgramResult,
  checkProgramTimeout,
} from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  readSecretLabel,
} from "../shared/secret-references.ts";
import { startSshSigningSocket } from "./signing-socket.ts";
import {
  buildGitEnvironment,
  buildGitSshOptions,
  type SshInvocation,
} from "./ssh-git.ts";
import { readSshKey } from "./ssh-key.ts";
import {
  mapLaunchRefusal,
  mapStateRefusal,
  type SshLaunchRefusal,
  type SshRunRefusal,
} from "./ssh-refusal.ts";

const sshOutputLimitBytes = 4_096;
const sshShutdownMilliseconds = 250;
const probeProgramPath = join("/", "usr", "bin", "true");

type StateAddonInstance = ReturnType<typeof stateAddon>;

type PreparedSsh =
  | {
      readonly ok: true;
      readonly rule: SshAccessRule;
      readonly scopeSettings: SecretScopeSettings;
      readonly adapter: CredentialAdapter;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "USAGE_CREDENTIALS_INVALID_LABEL"
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    };

type SshExecutionOutcome =
  | SshRunRefusal
  | {
      readonly kind: "completed";
      readonly proof: TransactionProof;
    }
  | {
      readonly kind: "timed-out";
      readonly proof: TransactionProof;
    };

export function buildSshCommandArgv(
  rule: Pick<SshAccessRule, "host" | "port" | "user">,
  knownHostsPath: AbsolutePath,
  remoteArgs: readonly string[],
  lockedOptions: readonly string[] = [],
): readonly string[] {
  const nullDevice = join("/", "dev", "null");
  const knownHostsOption = /\s/.test(knownHostsPath.value)
    ? `UserKnownHostsFile="${knownHostsPath.value}"`
    : `UserKnownHostsFile=${knownHostsPath.value}`;
  return [
    "-F",
    nullDevice,
    "-a",
    "-T",
    "-x",
    "-e",
    "none",
    "-o",
    "IdentityFile=none",
    "-o",
    "IdentitiesOnly=no",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "BatchMode=yes",
    "-o",
    "HostKeyAlgorithms=ssh-ed25519",
    "-o",
    `GlobalKnownHostsFile=${nullDevice}`,
    "-o",
    knownHostsOption,
    ...lockedOptions,
    "-p",
    String(rule.port.value),
    "--",
    `${rule.user.value}@${rule.host.value}`,
    ...remoteArgs,
  ];
}

export async function matchSshRule(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  rawLabel: string,
  programs: ProgramsCapability,
): Promise<PreparedSsh> {
  const label = readSecretLabel(rawLabel);
  if (label === undefined) {
    return {
      ok: false,
      causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
      message:
        "The --label value is not a valid secret label. Repair: pass a 1 to 64 character lowercase label of letters, digits, and hyphens starting with a letter or digit, then rerun.",
    };
  }
  if (settings.policyMode === "linux-broker") {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message:
        "SSH signing delivery over the Linux credential broker is not yet enabled. Repair: run credentials ssh on a host using root-chain policy mode until broker SSH support is enabled.",
    };
  }
  const loaded = policySeam.read(settings.policyPath);
  if (!loaded.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message:
        "The host credential policy is invalid. Repair: inspect the policy file syntax, permissions, and ownership, then rerun.",
    };
  }
  const rule =
    policySeam.matchSsh === undefined
      ? loaded.policy.sshRules.find(
          (entry) => entry.label.value === label.value,
        )
      : policySeam.matchSsh(loaded.policy, label);
  if (rule === undefined) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message:
        "No SSH access rule approves this label. Repair: check the --label value or add a matching entry under sshRules in the host credential policy.",
    };
  }
  let callerFolder: string;
  try {
    callerFolder = settings.host.callerFolder();
  } catch {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message:
        "The caller folder could not be resolved. Repair: run credentials from an existing folder outside the SSH access rule's working folder.",
    };
  }
  const tripwire = policySeam.checkTripwire(
    callerFolder,
    rule.workingFolder,
    settings.host.userHome,
  );
  if (!tripwire.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message:
        "The caller folder conflicts with the SSH access rule working folder. Repair: run credentials from a folder outside the SSH access rule's working folder.",
    };
  }
  const resolvedAdapter = matchScopeAdapter(
    loaded.policy,
    rule.scope,
    settings.adapters,
  );
  if (resolvedAdapter === undefined) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message:
        "The SSH access rule's credential adapter is not registered. Repair: configure a registered adapter for the rule's scope in the host credential policy.",
    };
  }
  const { scopeSettings, adapter } = resolvedAdapter;
  const verified = await adapter.verify(programs);
  if (!verified.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: formatAdapterVerificationRefusal(adapter.name),
    };
  }
  return { ok: true, rule, scopeSettings, adapter };
}

type SshLaunch = {
  readonly executable: string;
  readonly args: readonly string[];
  readonly environment: Readonly<Record<string, string>>;
  readonly close: () => Promise<void>;
};

type PreparedLaunch =
  | { readonly ok: true; readonly launch: SshLaunch }
  | { readonly ok: false; readonly failure: SshLaunchRefusal };

function buildSigningLaunch(
  settings: BuildSettings,
  rule: SshAccessRule,
  invocation: Exclude<SshInvocation, { readonly kind: "probe" }>,
  signingSocket: Awaited<ReturnType<typeof startSshSigningSocket>>,
): SshLaunch {
  const base = {
    ...buildChildEnvironment(settings.host.userHome),
    SSH_AUTH_SOCK: signingSocket.socketPath.value,
  };
  const close = (): Promise<void> => signingSocket.close();
  if (invocation.kind === "raw") {
    return {
      executable: rule.sshPath.value,
      args: buildSshCommandArgv(
        rule,
        signingSocket.knownHostsPath,
        invocation.remoteArgs,
      ),
      environment: base,
      close,
    };
  }
  return {
    executable: rule.sshPath.value,
    args: buildSshCommandArgv(
      rule,
      signingSocket.knownHostsPath,
      [invocation.remoteCommand],
      buildGitSshOptions(invocation),
    ),
    environment: {
      ...base,
      ...buildGitEnvironment(invocation, settings.host.environment),
    },
    close,
  };
}

async function prepareSshLaunch(
  settings: BuildSettings,
  prepared: Extract<PreparedSsh, { readonly ok: true }>,
  invocation: SshInvocation,
  programs: ProgramsCapability,
  signal: AbortSignal,
): Promise<PreparedLaunch> {
  const { rule } = prepared;
  const executable =
    invocation.kind === "probe" ? probeProgramPath : rule.sshPath.value;
  if (!checkLaunchTarget(executable, rule.workingFolder.value)) {
    return { ok: false, failure: { kind: "launch-unavailable" } };
  }
  if (invocation.kind === "probe") {
    return {
      ok: true,
      launch: {
        executable,
        args: [],
        environment: buildChildEnvironment(settings.host.userHome),
        close: () => Promise.resolve(),
      },
    };
  }
  const secretRead = await prepared.adapter.readSecret(
    rule.reference,
    prepared.scopeSettings,
    programs,
  );
  if (secretRead.kind === "missing") {
    return { ok: false, failure: { kind: "missing" } };
  }
  if (secretRead.kind === "unavailable") {
    return { ok: false, failure: { kind: "unavailable" } };
  }
  const parsedKey = readSshKey(secretRead.secret.consume());
  if (!parsedKey.ok) {
    return { ok: false, failure: { kind: "key-invalid" } };
  }
  let signingSocket: Awaited<ReturnType<typeof startSshSigningSocket>>;
  try {
    signingSocket = await startSshSigningSocket({
      privateKey: parsedKey.privateKey,
      publicKeyBlob: parsedKey.publicKeyBlob,
      host: rule.host,
      port: rule.port,
      user: rule.user,
      hostKey: rule.hostKey,
      boundTimeoutMs: rule.timeoutMs.value,
      signal,
    });
  } catch {
    return { ok: false, failure: { kind: "socket-unavailable" } };
  }
  return {
    ok: true,
    launch: buildSigningLaunch(settings, rule, invocation, signingSocket),
  };
}

export async function runSshRule(
  settings: BuildSettings,
  state: StateAddonInstance,
  prepared: Extract<PreparedSsh, { readonly ok: true }>,
  invocation: SshInvocation,
  context: {
    readonly state: StateCapability<"program.exec">;
    readonly programs: ProgramsCapability;
    readonly signal: AbortSignal;
  },
): Promise<SshExecutionOutcome> {
  const runState: {
    failure: SshLaunchRefusal;
    timedOut: boolean;
  } = {
    failure: { kind: "none" },
    timedOut: false,
  };

  const outcome = await state.transaction(
    context.state,
    {
      command: sshCommandName,
      scope: {
        resources: [{ resource: "ssh-run", key: randomUUID() }],
      },
      facts: {
        adapter: prepared.adapter.name,
        scope: prepared.rule.scope.value,
        label: prepared.rule.label.value,
      },
      supersedeUnresolved: true,
    },
    async (transaction) => {
      const preparedLaunch = await prepareSshLaunch(
        settings,
        prepared,
        invocation,
        context.programs,
        context.signal,
      );
      if (!preparedLaunch.ok) {
        runState.failure = preparedLaunch.failure;
        return;
      }
      const { launch } = preparedLaunch;
      closeKeychainPipe();
      try {
        await transaction.record(
          "program.exec",
          (recorded) =>
            context.programs.domain(recorded).start({
              executable: boundary.path(launch.executable),
              args: launch.args,
              workingFolder: boundary.path(prepared.rule.workingFolder.value),
              environment: launch.environment,
              stdio: "inherit",
              ...(settings.runnerUser === undefined
                ? {}
                : {
                    uid: settings.runnerUser.uid,
                    gid: settings.runnerUser.gid,
                  }),
              timeoutMilliseconds: prepared.rule.timeoutMs.value,
              outputLimitBytes: sshOutputLimitBytes,
              shutdownMilliseconds: sshShutdownMilliseconds,
            }),
          (result) => {
            const confirmed = checkProgramResult(result, context.signal);
            if (!confirmed && checkProgramTimeout(result, context.signal)) {
              runState.timedOut = true;
            }
            return Promise.resolve(confirmed);
          },
        );
      } finally {
        await launch.close();
      }
    },
  );

  if (outcome.kind !== "ran") {
    return mapStateRefusal(outcome);
  }
  if (outcome.proof.transactionState === "unchanged") {
    return mapLaunchRefusal(runState.failure);
  }
  if (outcome.proof.transactionState === "completed") {
    return { kind: "completed", proof: outcome.proof };
  }
  if (runState.timedOut) {
    return { kind: "timed-out", proof: outcome.proof };
  }
  return {
    kind: "unchanged",
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message:
      "The SSH program could not be launched. Repair: verify that sshPath is executable and cwd is an accessible directory, then rerun.",
  };
}
