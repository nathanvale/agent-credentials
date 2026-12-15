import type { commonCauses, ProgramsCapability } from "agent-cli-kernel";
import {
  command,
  emptyInput,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import type {
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifierCheck,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import {
  checkCommandName,
  type CredentialCommand,
  credentialStation,
} from "../shared/credential-causes.ts";
import type {
  CredentialPolicy,
  CredentialPolicySeam,
} from "../shared/credential-policy.ts";
import { type BuildSettings, checkLaunchTarget } from "../shared/host-seam.ts";
import {
  readSecretLabel,
  type SecretLabel,
  type SecretReference,
  type SecretScope,
} from "../shared/secret-references.ts";

const unchangedCause = "SUCCESS_UNCHANGED" satisfies keyof typeof commonCauses;

type ScopeReadinessRow = {
  readonly scope: string;
  readonly adapter: CredentialAdapterName;
  readonly readiness: "ready" | "unavailable";
};

type LabelReadinessData = {
  readonly label: string;
  readonly scope: string;
  readonly adapter: CredentialAdapterName;
  readonly readiness: "ready" | "missing" | "unavailable";
};

function clearAdapterTokenCaches(settings: BuildSettings): void {
  for (const adapter of settings.adapters.values()) {
    adapter.clearTokenCache?.();
  }
}

async function checkAllScopes(
  policy: CredentialPolicy,
  settings: BuildSettings,
  programs: ProgramsCapability,
): Promise<readonly ScopeReadinessRow[]> {
  clearAdapterTokenCaches(settings);
  try {
    const verificationCache = new Map<CredentialAdapterName, OpVerifierCheck>();
    const rows: ScopeReadinessRow[] = [];

    for (const scopeSettings of policy.scopes.values()) {
      const adapter = settings.adapters.get(scopeSettings.adapter);
      if (adapter === undefined) {
        rows.push({
          scope: scopeSettings.scope.value,
          adapter: scopeSettings.adapter,
          readiness: "unavailable",
        });
        continue;
      }
      let verified = verificationCache.get(adapter.name);
      if (verified === undefined) {
        verified = await adapter.verify(programs);
        verificationCache.set(adapter.name, verified);
      }
      if (!verified.ok) {
        rows.push({
          scope: scopeSettings.scope.value,
          adapter: adapter.name,
          readiness: "unavailable",
        });
        continue;
      }
      const checked = await adapter.checkScope(scopeSettings, programs);
      rows.push({
        scope: scopeSettings.scope.value,
        adapter: adapter.name,
        readiness: checked.kind,
      });
    }

    return rows;
  } finally {
    clearAdapterTokenCaches(settings);
  }
}

type LabelCheckOutcome =
  | { readonly ok: true; readonly data: LabelReadinessData }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID";
      readonly message: string;
    };

type LabelTarget = {
  readonly label: SecretLabel;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
  readonly launchable: boolean;
};

function matchLabelTarget(
  policy: CredentialPolicy,
  label: SecretLabel,
): LabelTarget | undefined {
  const rule = policy.rules.find((entry) => entry.label.value === label.value);
  if (rule !== undefined) {
    return {
      label: rule.label,
      scope: rule.scope,
      reference: rule.reference,
      launchable: true,
    };
  }
  const sshRule = policy.sshRules.find(
    (entry) => entry.label.value === label.value,
  );
  if (sshRule === undefined) return undefined;
  return {
    label: sshRule.label,
    scope: sshRule.scope,
    reference: sshRule.reference,
    launchable: checkLaunchTarget(
      sshRule.sshPath.value,
      sshRule.workingFolder.value,
    ),
  };
}

async function checkSingleLabel(input: {
  readonly label: SecretLabel;
  readonly policy: CredentialPolicy;
  readonly settings: BuildSettings;
  readonly programs: ProgramsCapability;
}): Promise<LabelCheckOutcome> {
  clearAdapterTokenCaches(input.settings);
  try {
    const target = matchLabelTarget(input.policy, input.label);
    if (target === undefined) {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "No access rule or SSH access rule approves this secret label.",
      };
    }
    const scopeSettings: SecretScopeSettings | undefined =
      input.policy.scopes.get(target.scope.value);
    const adapter: CredentialAdapter | undefined =
      scopeSettings === undefined
        ? undefined
        : input.settings.adapters.get(scopeSettings.adapter);
    if (scopeSettings === undefined || adapter === undefined) {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        message: "The access rule's credential adapter is not registered.",
      };
    }
    const report = (
      readiness: LabelReadinessData["readiness"],
    ): LabelCheckOutcome => ({
      ok: true,
      data: {
        label: target.label.value,
        scope: target.scope.value,
        adapter: adapter.name,
        readiness,
      },
    });
    if (!target.launchable) return report("unavailable");
    const verified = await adapter.verify(input.programs);
    if (!verified.ok) return report("unavailable");
    const checked = await adapter.checkReference(
      target.reference,
      scopeSettings,
      input.programs,
    );
    return report(checked.kind);
  } finally {
    clearAdapterTokenCaches(input.settings);
  }
}

export function buildCheckCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
): CredentialCommand<typeof checkCommandName> {
  return command({
    identity: checkCommandName,
    route: ["check"],
    group: "Inspect (read-only)",
    summary:
      "Check secret scope readiness or one secret label's readiness without reading a secret.",
    input: {
      ...emptyInput,
      options: [
        {
          name: "--label",
          aliases: [],
          summary: "Optional secret label to check readiness for.",
          required: false,
          repeatable: false,
          value: {
            kind: "string",
            minLength: 1,
            maxLength: 256,
            choices: null,
            pattern: null,
          },
        },
      ],
    },
    capabilities: { programs: true, diagnostics: true },
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: checkCommandName,
        causeCode: unchangedCause,
        trigger:
          "Reported readiness for secret scopes or the requested secret label.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${checkCommandName}:checked`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: checkCommandName,
        causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
        trigger: "The --label value is not a valid secret label.",
        guidance: {
          next: {
            kind: "instruction",
            text: "pass-valid-label: pass a 1 to 64 character lowercase secret label of letters, digits, and hyphens starting with a letter or digit.",
          },
        },
        repairAction:
          "pass-valid-label: pass a 1 to 64 character lowercase secret label of letters, digits, and hyphens starting with a letter or digit, then rerun.",
        independentObservable: `${checkCommandName}:invalid-label`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: checkCommandName,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        trigger: "The credential policy failed validation.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: fix the host credential policy file and permissions.",
          },
        },
        repairAction:
          "repair-custody: fix the host credential policy file and rerun.",
        independentObservable: `${checkCommandName}:policy-invalid`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: checkCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger:
          "The requested secret label is not approved by any access rule or SSH access rule.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to approve this secret label in the credential policy.",
          },
        },
        repairAction:
          "obtain-approval: ask the host owner to add an access rule or SSH access rule for this secret label.",
        independentObservable: `${checkCommandName}:unapproved`,
      }),
    ],
    run: async (input, context) => {
      const rawLabel = input["--label"];
      const parsedLabel =
        rawLabel === undefined ? undefined : readSecretLabel(rawLabel);
      if (rawLabel !== undefined && parsedLabel === undefined) {
        return context.result(
          {
            commandIdentity: checkCommandName,
            causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
          },
          {
            message:
              "The --label value is not a valid secret label. Repair: pass a 1 to 64 character lowercase label of letters, digits, and hyphens starting with a letter or digit, then rerun.",
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const loaded = policySeam.read(settings.policyPath);
      if (!loaded.ok) {
        return context.result(
          {
            commandIdentity: checkCommandName,
            causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          },
          {
            message: "The host credential policy is invalid.",
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      if (parsedLabel !== undefined) {
        const checked = await checkSingleLabel({
          label: parsedLabel,
          policy: loaded.policy,
          settings,
          programs: context.programs,
        });
        if (!checked.ok) {
          return context.result(
            {
              commandIdentity: checkCommandName,
              causeCode: checked.causeCode,
            },
            {
              message: checked.message,
              data: null,
              effects: unchangedEffects,
            },
          );
        }
        return context.result(
          {
            commandIdentity: checkCommandName,
            causeCode: unchangedCause,
          },
          {
            message: `Secret label readiness is ${checked.data.readiness}.`,
            data: checked.data,
            effects: unchangedEffects,
          },
        );
      }

      const scopes = await checkAllScopes(
        loaded.policy,
        settings,
        context.programs,
      );
      return context.result(
        {
          commandIdentity: checkCommandName,
          causeCode: unchangedCause,
        },
        {
          message: `Checked readiness for ${String(scopes.length)} secret scope(s).`,
          data: { scopes },
          effects: unchangedEffects,
        },
      );
    },
  });
}
