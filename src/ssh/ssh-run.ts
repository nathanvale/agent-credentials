import { randomUUID } from "node:crypto";
import { join } from "node:path";
import type {
  ProgramsCapability,
  StateCapability,
  TransactionProof,
} from "agent-cli-kernel";
import { boundary } from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import type {
  CredentialAdapter,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import { sshCommandName } from "../shared/credential-causes.ts";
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
import { readSshKey } from "./ssh-key.ts";

const sshOutputLimitBytes = 4_096;
const sshShutdownMilliseconds = 300;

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
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    };

type SshPreExecFailure =
  | { readonly kind: "none" }
  | { readonly kind: "launch-unavailable" }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable" }
  | { readonly kind: "key-invalid" }
  | { readonly kind: "socket-unavailable" };

type SshExecutionOutcome =
  | {
      readonly kind: "unchanged";
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_HELD"
        | "DOMAIN_CREDENTIALS_UNRESOLVED"
        | "DOMAIN_CREDENTIALS_MISSING"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    }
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
  if (settings.policyMode === "linux-broker") {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message:
        "SSH signing delivery over the Linux credential broker is not yet enabled. Repair: run credentials ssh on a host using root-chain policy mode until broker SSH support is enabled.",
    };
  }
  const label = readSecretLabel(rawLabel);
  if (label === undefined) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message:
        "The secret label is not valid. Repair: pass a valid --label matching an approved sshRules entry in the host credential policy.",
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
      message:
        "The op binary failed verification. Repair: verify that the configured op binary is installed, executable, and properly owned, then rerun.",
    };
  }
  return { ok: true, rule, scopeSettings, adapter };
}

type SshUnchangedOutcome = Extract<
  SshExecutionOutcome,
  { readonly kind: "unchanged" }
>;

type PreparedSigningSocket =
  | {
      readonly ok: true;
      readonly signingSocket: Awaited<ReturnType<typeof startSshSigningSocket>>;
    }
  | {
      readonly ok: false;
      readonly failure: SshPreExecFailure;
    };

async function prepareSshSigningSocket(
  prepared: Extract<PreparedSsh, { readonly ok: true }>,
  programs: ProgramsCapability,
  signal: AbortSignal,
): Promise<PreparedSigningSocket> {
  if (
    !checkLaunchTarget(
      prepared.rule.sshPath.value,
      prepared.rule.workingFolder.value,
    )
  ) {
    return { ok: false, failure: { kind: "launch-unavailable" } };
  }
  const secretRead = await prepared.adapter.readSecret(
    prepared.rule.reference,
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
  try {
    const signingSocket = await startSshSigningSocket({
      privateKey: parsedKey.privateKey,
      publicKeyBlob: parsedKey.publicKeyBlob,
      host: prepared.rule.host,
      port: prepared.rule.port,
      user: prepared.rule.user,
      hostKey: prepared.rule.hostKey,
      boundTimeoutMs: prepared.rule.timeoutMs.value,
      signal,
    });
    return { ok: true, signingSocket };
  } catch {
    return { ok: false, failure: { kind: "socket-unavailable" } };
  }
}

function mapTransactionRefusal(
  outcome: Exclude<
    Awaited<ReturnType<StateAddonInstance["transaction"]>>,
    { readonly kind: "ran" }
  >,
): SshUnchangedOutcome {
  if (outcome.kind === "held-lock" || outcome.kind === "busy") {
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_HELD",
      message:
        "Another run holds the lock for this SSH run. Repair: wait for the active run to finish or run credentials pending to inspect it.",
    };
  }
  if (outcome.kind === "unresolved-case") {
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
      message:
        "An unresolved case blocks this SSH run. Repair: run credentials pending to inspect the unresolved case before retrying.",
    };
  }
  return {
    kind: "unchanged",
    causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
    message:
      "The state journal could not be opened. Repair: verify the state folder permissions and integrity, then rerun.",
  };
}

function mapPreExecFailure(failure: SshPreExecFailure): SshUnchangedOutcome {
  switch (failure.kind) {
    case "launch-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The SSH program or working folder is not launchable. Repair: verify that sshPath is executable and cwd is an accessible directory, then rerun.",
      };
    case "missing":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        message:
          "The referenced SSH key secret is missing. Repair: verify that the SSH key secret exists in the configured vault, then rerun.",
      };
    case "unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The credential adapter could not read the SSH key secret. Repair: verify the credential adapter status and vault access, then rerun.",
      };
    case "key-invalid":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The SSH private key could not be parsed as Ed25519. Repair: replace the secret with a valid unencrypted Ed25519 private key, then rerun.",
      };
    case "socket-unavailable":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The signing socket could not be started. Repair: verify temporary folder permissions and available sockets, then rerun.",
      };
    case "none":
      return {
        kind: "unchanged",
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message:
          "The SSH program could not be launched. Repair: verify that sshPath is executable and cwd is an accessible directory, then rerun.",
      };
    default: {
      const unhandled: never = failure;
      throw new Error(`Unhandled SSH pre-exec failure: ${String(unhandled)}`);
    }
  }
}

export async function runSshRule(
  settings: BuildSettings,
  state: StateAddonInstance,
  prepared: Extract<PreparedSsh, { readonly ok: true }>,
  remoteArgs: readonly string[],
  context: {
    readonly state: StateCapability<"program.exec">;
    readonly programs: ProgramsCapability;
    readonly signal: AbortSignal;
  },
): Promise<SshExecutionOutcome> {
  const runState: {
    failure: SshPreExecFailure;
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
      const preparedSocket = await prepareSshSigningSocket(
        prepared,
        context.programs,
        context.signal,
      );
      if (!preparedSocket.ok) {
        runState.failure = preparedSocket.failure;
        return;
      }
      try {
        const lockedArgv = buildSshCommandArgv(
          prepared.rule,
          preparedSocket.signingSocket.knownHostsPath,
          remoteArgs,
        );
        const environment = {
          ...buildChildEnvironment(settings.host.userHome),
          SSH_AUTH_SOCK: preparedSocket.signingSocket.socketPath.value,
        };
        await transaction.record(
          "program.exec",
          (recorded) =>
            context.programs.domain(recorded).start({
              executable: boundary.path(prepared.rule.sshPath.value),
              args: lockedArgv,
              workingFolder: boundary.path(prepared.rule.workingFolder.value),
              environment,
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
        await preparedSocket.signingSocket.close();
      }
    },
  );

  if (outcome.kind !== "ran") {
    return mapTransactionRefusal(outcome);
  }
  if (outcome.proof.transactionState === "unchanged") {
    return mapPreExecFailure(runState.failure);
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
