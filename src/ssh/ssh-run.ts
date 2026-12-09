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
    `UserKnownHostsFile=${knownHostsPath.value}`,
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
        "SSH signing delivery over the Linux credential broker is not yet enabled.",
    };
  }
  const label = readSecretLabel(rawLabel);
  if (label === undefined) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message: "The secret label is not valid.",
    };
  }
  const loaded = policySeam.read(settings.policyPath);
  if (!loaded.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: "The host credential policy is invalid.",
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
      message: "No SSH access rule approves this label.",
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
        "The caller folder conflicts with the SSH access rule working folder.",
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
      message: "The SSH access rule's credential adapter is not registered.",
    };
  }
  const { scopeSettings, adapter } = resolvedAdapter;
  const verified = await adapter.verify(programs);
  if (!verified.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The op binary failed verification.",
    };
  }
  return { ok: true, rule, scopeSettings, adapter };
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
  const secretRead = await prepared.adapter.readSecret(
    prepared.rule.reference,
    prepared.scopeSettings,
    context.programs,
  );
  if (secretRead.kind === "missing") {
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_MISSING",
      message: "The referenced SSH key secret is missing.",
    };
  }
  if (secretRead.kind === "unavailable") {
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The credential adapter could not read the SSH key secret.",
    };
  }
  const parsedKey = readSshKey(secretRead.secret.consume());
  if (!parsedKey.ok) {
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The SSH private key could not be parsed as Ed25519.",
    };
  }

  let signingSocket: Awaited<ReturnType<typeof startSshSigningSocket>>;
  try {
    signingSocket = await startSshSigningSocket({
      privateKey: parsedKey.privateKey,
      publicKeyBlob: parsedKey.publicKeyBlob,
      host: prepared.rule.host,
      port: prepared.rule.port,
      user: prepared.rule.user,
      hostKey: prepared.rule.hostKey,
      signal: context.signal,
    });
  } catch {
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The signing socket could not be started.",
    };
  }

  try {
    const lockedArgv = buildSshCommandArgv(
      prepared.rule,
      signingSocket.knownHostsPath,
      remoteArgs,
    );
    const environment = {
      ...buildChildEnvironment(settings.host.userHome),
      SSH_AUTH_SOCK: signingSocket.socketPath.value,
    };
    let timedOut = false;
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
              timedOut = true;
            }
            return Promise.resolve(confirmed);
          },
        );
      },
    );

    if (outcome.kind !== "ran") {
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

    if (outcome.proof.transactionState === "completed") {
      return { kind: "completed", proof: outcome.proof };
    }
    if (timedOut) {
      return { kind: "timed-out", proof: outcome.proof };
    }
    return {
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: "The SSH program could not be launched.",
    };
  } finally {
    await signingSocket.close();
  }
}
