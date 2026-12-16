import type { commonCauses } from "agent-cli-kernel";
import {
  command,
  emptyInput,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import {
  checkCommandName,
  type CredentialCommand,
  credentialStation,
} from "../shared/credential-causes.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { readSecretLabel } from "../shared/secret-references.ts";
import {
  checkPolicyScopes,
  checkSecretLabel,
} from "../shared/check-readiness.ts";

const unchangedCause = "SUCCESS_UNCHANGED" satisfies keyof typeof commonCauses;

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
          "The requested secret label is not approved by any access rule, SSH access rule, or Service rule.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to approve this secret label in the credential policy.",
          },
        },
        repairAction:
          "obtain-approval: ask the host owner to add an access rule, SSH access rule, or Service rule for this secret label.",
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
        const checked = await checkSecretLabel({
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
            message: checked.message,
            data: checked.data,
            effects: unchangedEffects,
          },
        );
      }

      const scopes = await checkPolicyScopes(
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
