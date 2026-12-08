import type { commonCauses, ProgramsCapability } from "agent-cli-kernel";
import {
  command,
  emptyInput,
  station,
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
  credentialCauses,
} from "../shared/credential-causes.ts";
import type {
  CredentialPolicy,
  CredentialPolicySeam,
} from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import {
  readSecretLabel,
  type SecretLabel,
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

async function checkAllScopes(
  policy: CredentialPolicy,
  settings: BuildSettings,
  programs: ProgramsCapability,
): Promise<readonly ScopeReadinessRow[]> {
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

async function checkSingleLabel(input: {
  readonly label: SecretLabel;
  readonly policy: CredentialPolicy;
  readonly settings: BuildSettings;
  readonly programs: ProgramsCapability;
}): Promise<LabelCheckOutcome> {
  const rule = input.policy.rules.find(
    (entry) => entry.label.value === input.label.value,
  );
  if (rule === undefined) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message: "No access rule approves this secret label.",
    };
  }
  const scopeSettings: SecretScopeSettings | undefined =
    input.policy.scopes.get(rule.scope.value);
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
  const verified = await adapter.verify(input.programs);
  if (!verified.ok) {
    return {
      ok: true,
      data: {
        label: rule.label.value,
        scope: rule.scope.value,
        adapter: adapter.name,
        readiness: "unavailable",
      },
    };
  }
  const checked = await adapter.checkReference(
    rule.reference,
    scopeSettings,
    input.programs,
  );
  return {
    ok: true,
    data: {
      label: rule.label.value,
      scope: rule.scope.value,
      adapter: adapter.name,
      readiness: checked.kind,
    },
  };
}

export function buildCheckCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
): CredentialCommand<typeof checkCommandName> {
  return command({
    identity: checkCommandName,
    route: ["check"],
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
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: checkCommandName,
        causeCode: unchangedCause,
        trigger:
          "Reported readiness for secret scopes or the requested secret label.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${checkCommandName}:checked`,
      }),
      station(credentialCauses, {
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
      station(credentialCauses, {
        ...stationDefaults,
        commandIdentity: checkCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger:
          "The requested secret label is malformed or not approved by any access rule.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to approve this secret label in the credential policy.",
          },
        },
        repairAction:
          "obtain-approval: ask the host owner to add an access rule for this secret label.",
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
            causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
          },
          {
            message: "The secret label is not valid.",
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
