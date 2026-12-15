import type { ProgramsCapability, StateCapability } from "agent-cli-kernel";
import { boundary } from "agent-cli-kernel";
import type { stateAddon } from "agent-cli-kernel/addons/state";
import {
  closeKeychainPipe,
  type CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import { execCommandName } from "../shared/credential-causes.ts";
import {
  type AccessRule,
  checkRuleAdapters,
  type CredentialPolicy,
  type CredentialPolicySeam,
  readPolicyForLabel,
} from "../shared/credential-policy.ts";
import {
  type BuildSettings,
  buildChildEnvironment,
  checkLaunchTarget,
  readProgramOutcome,
} from "../shared/host-seam.ts";
import {
  type DeliveredSecretSet,
  formatSecretBindingFailure,
  readSecretBindings,
} from "../shared/secret-bindings-reader.ts";
import {
  readSecretLabel,
  type SafeEnvVarName,
} from "../shared/secret-references.ts";
import {
  type ExecRunOutcome,
  type ExecRunState,
  mapTransactionRefusal,
  resolveExecRunOutcome,
} from "./exec-outcome.ts";

const childOutputLimitBytes = 4_096;
const childShutdownMilliseconds = 2_000;

type StateAddonInstance = ReturnType<typeof stateAddon>;

type PreparedExec =
  | {
      readonly ok: true;
      readonly policy: CredentialPolicy;
      readonly rule: AccessRule;
      readonly adapterNames: readonly CredentialAdapterName[];
      readonly scopeNames: readonly string[];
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

export async function matchExecRule(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  input: {
    readonly "--label": string;
    readonly "--program": string;
    readonly "--arg"?: readonly string[];
  },
  programs: ProgramsCapability,
): Promise<PreparedExec> {
  const label = readSecretLabel(input["--label"]);
  if (label === undefined)
    return {
      ok: false,
      causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
      message:
        "The --label value is not a valid secret label. Repair: pass a 1 to 64 character lowercase label of letters, digits, and hyphens starting with a letter or digit, then rerun.",
    };

  const policyRead = readPolicyForLabel(
    policySeam,
    settings.policyPath,
    label.value,
  );
  if (!policyRead.ok) return policyRead;

  const rule = policySeam.match(
    policyRead.policy,
    policyRead.label,
    input["--program"],
    input["--arg"] ?? [],
  );
  if (rule === undefined)
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message: "No access rule approves this invocation.",
    };

  if (settings.policyMode !== "linux-broker") {
    let callerFolder: string;
    try {
      callerFolder = settings.host.callerFolder();
    } catch {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "The caller folder could not be resolved. Repair: run credentials from an existing folder outside the access rule's working folder.",
      };
    }

    const tripwire = policySeam.checkTripwire(
      callerFolder,
      rule.workingFolder,
      settings.host.userHome,
    );
    if (!tripwire.ok)
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "The caller folder conflicts with the access rule working folder.",
      };
  }

  const checked = await checkRuleAdapters(
    policyRead.policy,
    rule.secrets,
    settings.adapters,
    programs,
    "access rule",
  );
  if (!checked.ok) return checked;
  return {
    ok: true,
    policy: policyRead.policy,
    rule,
    adapterNames: checked.adapterNames,
    scopeNames: checked.scopeNames,
  };
}

function prepareSecretDeliveries(
  secrets: DeliveredSecretSet,
  userHome: BuildSettings["host"]["userHome"],
): {
  readonly stdinBytes: Uint8Array | undefined;
  readonly childEnvironment: Readonly<Record<string, string>>;
} {
  let stdinBytes: Uint8Array | undefined;
  const envDeliveries: {
    readonly variable: SafeEnvVarName;
    readonly value: string;
  }[] = [];

  for (const entry of secrets.entries) {
    const secretValue = entry.secret.consume();
    const { delivery } = entry.binding;
    switch (delivery.kind) {
      case "stdin": {
        stdinBytes = new TextEncoder().encode(secretValue);
        secrets.registerBuffer(stdinBytes);
        break;
      }
      case "env": {
        envDeliveries.push({ variable: delivery.variable, value: secretValue });
        break;
      }
      default: {
        const unhandled: never = delivery;
        throw new Error(`Unhandled secret delivery: ${String(unhandled)}`);
      }
    }
  }

  return {
    stdinBytes,
    childEnvironment: buildChildEnvironment(userHome, envDeliveries),
  };
}

export async function runExecRule(
  settings: BuildSettings,
  state: StateAddonInstance,
  prepared: Extract<PreparedExec, { readonly ok: true }>,
  context: {
    readonly state: StateCapability<"program.exec">;
    readonly programs: ProgramsCapability;
    readonly signal: AbortSignal;
  },
): Promise<ExecRunOutcome> {
  let runState: ExecRunState = { kind: "not-started" };

  const outcome = await state.transaction(
    context.state,
    {
      command: execCommandName,
      scope: {
        resources: [
          { resource: "access-rule", key: prepared.rule.digest.value },
        ],
      },
      facts: {
        adapter: prepared.adapterNames.join(","),
        scope: prepared.scopeNames.join(","),
        rule: prepared.rule.digest.value,
      },
      supersedeUnresolved: true,
    },
    async (transaction, published) => {
      if (
        !checkLaunchTarget(
          prepared.rule.program.value,
          prepared.rule.workingFolder.value,
        )
      ) {
        runState = {
          kind: "pre-spawn-failed",
          failure: {
            kind: "launch-unavailable",
            message: "The approved program could not be launched.",
          },
        };
        return;
      }
      const secretsRead = await readSecretBindings({
        bindings: prepared.rule.secrets,
        policy: prepared.policy,
        adapters: settings.adapters,
        programs: context.programs,
        ...(settings.host.now === undefined ? {} : { now: settings.host.now }),
      });
      if (secretsRead.kind !== "all-read") {
        const repair =
          secretsRead.kind === "missing"
            ? "create the missing secret in its secret scope and rerun."
            : "verify the credential adapter and its token source, then rerun.";
        runState = {
          kind: "pre-spawn-failed",
          failure: {
            kind: secretsRead.kind,
            message: formatSecretBindingFailure(secretsRead, repair),
          },
        };
        return;
      }
      try {
        const { stdinBytes, childEnvironment } = prepareSecretDeliveries(
          secretsRead.secrets,
          settings.host.userHome,
        );
        closeKeychainPipe();
        await transaction.record(
          "program.exec",
          (recorded) =>
            context.programs.domain(recorded).start({
              executable: boundary.path(prepared.rule.program.value),
              args: prepared.rule.args,
              workingFolder: boundary.path(prepared.rule.workingFolder.value),
              environment: childEnvironment,
              ...(stdinBytes === undefined ? {} : { input: stdinBytes }),
              ...(settings.runnerUser === undefined
                ? {}
                : {
                    uid: settings.runnerUser.uid,
                    gid: settings.runnerUser.gid,
                  }),
              timeoutMilliseconds: prepared.rule.timeoutMs.value,
              outputLimitBytes: childOutputLimitBytes,
              shutdownMilliseconds: childShutdownMilliseconds,
            }),
          (result) => {
            const programOutcome = readProgramOutcome(result, context.signal);
            switch (programOutcome.kind) {
              case "exited":
                runState = {
                  kind: "exited",
                  operationId: published.operationId,
                  exitCode: programOutcome.exitCode,
                };
                return Promise.resolve(true);
              case "signaled":
                runState = {
                  kind: "signaled",
                  operationId: published.operationId,
                  signal: programOutcome.signal,
                };
                return Promise.resolve(true);
              case "timed-out":
                runState = { kind: "timed-out" };
                return Promise.resolve(false);
              case "launch-unavailable":
                runState = { kind: "launch-unavailable" };
                return Promise.resolve(false);
              default: {
                const unhandled: never = programOutcome;
                throw new Error(
                  `Unhandled program outcome: ${String(unhandled)}`,
                );
              }
            }
          },
        );
      } finally {
        secretsRead.secrets.discard();
      }
    },
  );

  if (outcome.kind !== "ran") {
    return mapTransactionRefusal(outcome);
  }

  return resolveExecRunOutcome(runState, outcome.proof);
}
