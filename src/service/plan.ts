import type { commonCauses } from "agent-cli-kernel";
import { command, stationDefaults, unchangedEffects } from "agent-cli-kernel";
import { checkSecretLabel } from "../shared/check-readiness.ts";
import {
  type CredentialCommand,
  credentialStation,
  servicePlanCommandName,
} from "../shared/credential-causes.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { serviceSudoArgv } from "./service-marker.ts";
import type { ServicePlan } from "./service-plan.ts";
import {
  readServiceLabelInput,
  readServicePlanForLabel,
  serviceLabelInput,
} from "./service-shared.ts";

const unchangedCause = "SUCCESS_UNCHANGED" satisfies keyof typeof commonCauses;

function formatPlanMessage(input: {
  readonly plan: ServicePlan;
  readonly needsRoot: boolean;
  readonly keysSummary: string;
  readonly sudoArgv: readonly string[];
  readonly verbose: boolean;
}): string {
  const { plan, needsRoot, keysSummary, sudoArgv, verbose } = input;
  const header = [
    `service plan: ${plan.label.value} (${plan.platform})`,
    `user: ${plan.serviceUser.value}`,
    `keys: ${keysSummary}`,
    `log: ${plan.paths.logFile.value}`,
    `unit: ${plan.paths.unitFile.value}`,
    `rotation: ${plan.paths.logRotationFile.value}`,
    ...(needsRoot
      ? [`status: needs-root`, `next: ${sudoArgv.join(" ")}`]
      : [`status: ready-to-install (${String(plan.steps.length)} steps)`]),
  ];
  if (!verbose) return header.join("\n");
  const details = [
    `workingFolder: ${plan.workingFolder.value}`,
    `executable: ${plan.executable.value}`,
    `statusSummary: ${plan.paths.readinessFile.value}`,
    ...(plan.paths.pidFile === null
      ? []
      : [`pid: ${plan.paths.pidFile.value}`]),
    "deliveries:",
    ...plan.keyDeliveries.map(
      (key) =>
        `  position ${String(key.position)} (${key.delivery}, scope ${key.scope})`,
    ),
    "steps:",
    ...plan.steps.map((step) => `  - ${step.kind}`),
  ];
  return [...header, ...details].join("\n");
}

export function buildServicePlanCommand(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
): CredentialCommand<typeof servicePlanCommandName> {
  return command({
    identity: servicePlanCommandName,
    route: ["service", "plan"],
    group: "Inspect (read-only)",
    summary:
      "Show the cross-platform install plan for a Service rule without changing the host.",
    input: serviceLabelInput(),
    capabilities: { programs: true, diagnostics: true },
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity: servicePlanCommandName,
        causeCode: unchangedCause,
        trigger: "Computed the Service plan without modifying the host.",
        guidance: { next: { kind: "done" } },
        repairAction: null,
        independentObservable: `${servicePlanCommandName}:planned`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: servicePlanCommandName,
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
        independentObservable: `${servicePlanCommandName}:invalid-label`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: servicePlanCommandName,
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
        independentObservable: `${servicePlanCommandName}:policy-invalid`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: servicePlanCommandName,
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
        independentObservable: `${servicePlanCommandName}:unapproved`,
      }),
      credentialStation({
        ...stationDefaults,
        commandIdentity: servicePlanCommandName,
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        trigger: "The current platform does not support Service rules.",
        guidance: {
          next: {
            kind: "instruction",
            text: "repair-custody: run service plan on macOS or Linux.",
          },
        },
        repairAction:
          "repair-custody: run credentials service plan on macOS or Linux.",
        independentObservable: `${servicePlanCommandName}:unavailable`,
      }),
    ],
    run: async (input, context) => {
      const parsedLabel = readServiceLabelInput(input["--label"]);
      if (!parsedLabel.ok) {
        return context.result(
          {
            commandIdentity: servicePlanCommandName,
            causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
          },
          {
            message: parsedLabel.message,
            data: null,
            effects: unchangedEffects,
          },
        );
      }

      const resolved = readServicePlanForLabel(
        settings,
        policySeam,
        parsedLabel.label,
      );
      if (!resolved.ok) {
        return context.result(
          {
            commandIdentity: servicePlanCommandName,
            causeCode: resolved.causeCode,
          },
          { message: resolved.message, data: null, effects: unchangedEffects },
        );
      }

      const keysCheck = await checkSecretLabel({
        label: parsedLabel.label,
        policy: resolved.policy,
        settings,
        programs: context.programs,
      });
      const needsRoot = settings.host.uid !== 0;
      const sudoArgv = serviceSudoArgv("install", parsedLabel.label);
      const keysReadiness = keysCheck.ok
        ? keysCheck.data.readiness
        : "unavailable";
      const keysSummary = keysCheck.ok ? keysCheck.data.summary : "unavailable";
      const verbose = input["--verbose"] === true;

      return context.result(
        {
          commandIdentity: servicePlanCommandName,
          causeCode: unchangedCause,
        },
        {
          message: formatPlanMessage({
            plan: resolved.plan,
            needsRoot,
            keysSummary,
            sudoArgv,
            verbose,
          }),
          data: {
            label: resolved.plan.label.value,
            platform: resolved.plan.platform,
            serviceUser: resolved.plan.serviceUser.value,
            needsRoot,
            readiness: needsRoot ? "needs-root" : keysReadiness,
            sudoArgv,
            keys: keysCheck.ok ? keysCheck.data.keys : [],
            paths: {
              unitName: resolved.plan.paths.unitName,
              unitFile: resolved.plan.paths.unitFile.value,
              logRotationFile: resolved.plan.paths.logRotationFile.value,
              logFile: resolved.plan.paths.logFile.value,
              pidFile: resolved.plan.paths.pidFile?.value ?? null,
              statusFile: resolved.plan.paths.readinessFile.value,
              workingFolder: resolved.plan.workingFolder.value,
            },
            steps: resolved.plan.steps.map((step) => step.kind),
          },
          effects: unchangedEffects,
        },
      );
    },
  });
}
