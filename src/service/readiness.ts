import type { commonCauses } from "agent-cli-kernel";
import {
  command,
  emptyInput,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import {
  type CredentialCommand,
  credentialStation,
  serviceReadinessCommandName,
} from "../shared/credential-causes.ts";
import {
  type CredentialPolicySeam,
  matchRuleLabel,
} from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import {
  readServiceReadiness,
  type ServiceReadinessReport,
} from "./readiness-check.ts";
import { serviceSudoArgv } from "./service-marker.ts";
import { readServiceLabelInput } from "./service-shared.ts";

const unchangedCause = "SUCCESS_UNCHANGED" satisfies keyof typeof commonCauses;

function formatConciseReport(
  report: ServiceReadinessReport,
): readonly string[] {
  const stagePairs = report.stages
    .map((stage) => `${stage.stage}=${stage.readiness}`)
    .join(" ");
  const lines = [
    `service status: ${report.label} (${report.overall})`,
    `stages: ${stagePairs}`,
  ];
  if (report.refusedCause !== null) {
    lines.push(`refused: ${report.refusedCause}`);
  }
  const firstProblem = report.stages.find((stage) => stage.repair !== null);
  if (firstProblem !== undefined && firstProblem.repair !== null) {
    lines.push(`${firstProblem.stage}: ${firstProblem.detail}`);
    lines.push(firstProblem.repair);
  }
  if (report.needsRoot) {
    lines.push(`next: ${report.sudoArgv.join(" ")}`);
  }
  return lines;
}

function formatVerboseReport(
  report: ServiceReadinessReport,
): readonly string[] {
  const lines = [
    `service status: ${report.label} (${report.overall}, ${report.platform}, user ${report.serviceUser})`,
    ...(report.refusedCause === null
      ? []
      : [`refusedCause: ${report.refusedCause}`]),
    ...report.stages.map(
      (stage) =>
        `  ${stage.stage}: ${stage.readiness} - ${stage.detail}${stage.repair === null ? "" : ` ${stage.repair}`}`,
    ),
    ...(report.needsRoot ? [`sudo: ${report.sudoArgv.join(" ")}`] : []),
  ];
  return lines;
}

function formatReadinessMessage(
  reports: readonly ServiceReadinessReport[],
  verbose: boolean,
  needsRoot: boolean,
): string {
  if (reports.length === 0) {
    return "No Service rules configured in policy.json.";
  }
  if (reports.length === 1 && reports[0] !== undefined) {
    return (
      verbose
        ? formatVerboseReport(reports[0])
        : formatConciseReport(reports[0])
    ).join("\n");
  }
  if (verbose) {
    return reports.flatMap(formatVerboseReport).join("\n");
  }
  const summaryLines = reports
    .slice(0, 7)
    .map(
      (report) =>
        `${report.label}: ${report.overall}${report.refusedCause === null ? "" : ` (refused: ${report.refusedCause})`}`,
    );
  if (reports.length > 7) {
    summaryLines.push(`...and ${String(reports.length - 7)} more (--verbose)`);
  }
  if (needsRoot) {
    summaryLines.push(`next: ${serviceSudoArgv("status").join(" ")}`);
  }
  return summaryLines.join("\n");
}

export function buildServiceReadinessCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
): CredentialCommand<typeof serviceReadinessCommandName> {
  return command({
    identity: serviceReadinessCommandName,
    route: ["service", "status"],
    group: "Inspect (read-only)",
    summary:
      "Report health stages for one or all Service rules without exposing secrets or 1Password IDs.",
    input: {
      ...emptyInput,
      options: [
        {
          name: "--label",
          aliases: [],
          summary: "Secret label identifying the Service rule.",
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
        {
          name: "--verbose",
          aliases: [],
          summary: "Print full stage, file, and key breakdown.",
          required: false,
          repeatable: false,
          value: null,
        },
      ],
    },
    capabilities: { programs: true, diagnostics: true },
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceReadinessCommandName,
        causeCode: unchangedCause,
        trigger: "Reported stage health for the requested Service rule(s).",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${serviceReadinessCommandName}:checked`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceReadinessCommandName,
        causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
        trigger: "The --label value is not a valid Service rule label.",
        guidance: {
          next: {
            kind: "instruction",
            text: "pass-valid-label: pass a 1 to 28 character lowercase Service rule label.",
          },
        },
        repairAction:
          "pass-valid-label: pass a 1 to 28 character lowercase label of letters, digits, and hyphens, then rerun.",
        independentObservable: `${serviceReadinessCommandName}:invalid-label`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceReadinessCommandName,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        trigger: "The credential policy failed validation.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: fix the host credential policy file and permissions.",
          },
        },
        repairAction:
          "repair-custody: fix the host credential policy file and permissions, then rerun.",
        independentObservable: `${serviceReadinessCommandName}:policy-invalid`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: serviceReadinessCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        trigger: "No Service rule holds the requested label.",
        guidance: {
          next: {
            kind: "instruction",
            text: "obtain-approval: ask the host owner to add a Service rule for this label.",
          },
        },
        repairAction:
          "obtain-approval: ask the host owner to add a Service rule for this label to the credential policy.",
        independentObservable: `${serviceReadinessCommandName}:unapproved`,
      }),
    ],
    run: async (input, context) => {
      const rawLabel = input["--label"];
      const parsedLabel =
        rawLabel === undefined ? undefined : readServiceLabelInput(rawLabel);
      if (parsedLabel !== undefined && !parsedLabel.ok) {
        return context.result(
          {
            commandIdentity: serviceReadinessCommandName,
            causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
          },
          {
            message: parsedLabel.message,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const loaded = policySeam.read(settings.policyPath);
      if (!loaded.ok) {
        return context.result(
          {
            commandIdentity: serviceReadinessCommandName,
            causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          },
          {
            message:
              "The host credential policy is invalid. Repair: fix the host credential policy file and permissions, then rerun.",
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const targetRules = [];
      if (parsedLabel !== undefined) {
        const found = matchRuleLabel(loaded.policy, parsedLabel.label);
        if (found.kind !== "service") {
          return context.result(
            {
              commandIdentity: serviceReadinessCommandName,
              causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
            },
            {
              message:
                "No Service rule holds this label. Repair: ask the host owner to add a Service rule for this label to the credential policy.",
              data: null,
              effects: unchangedEffects,
            },
          );
        }
        targetRules.push(found.rule);
      } else {
        targetRules.push(...loaded.policy.serviceRules);
      }

      const reports: ServiceReadinessReport[] = [];
      for (const rule of targetRules) {
        reports.push(
          await readServiceReadiness({
            rule,
            policy: loaded.policy,
            settings,
            programs: context.programs,
          }),
        );
      }

      const needsRoot = settings.host.uid !== 0;
      const sudoArgv = serviceSudoArgv("status", parsedLabel?.label);
      const verbose = input["--verbose"] === true;

      return context.result(
        {
          commandIdentity: serviceReadinessCommandName,
          causeCode: unchangedCause,
        },
        {
          message: formatReadinessMessage(reports, verbose, needsRoot),
          data: {
            needsRoot,
            sudoArgv,
            services: reports,
          },
          effects: unchangedEffects,
        },
      );
    },
  });
}
