import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { MiseVersion } from "./mise-adapter.ts";
import {
  toolchainFinding,
  type ToolchainFinding,
} from "./toolchain-diagnostics.ts";

export type WorkflowFile = {
  readonly file: string;
  readonly content: string;
};

type WorkflowStep = Record<string, unknown>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function scalarText(value: unknown): string | undefined {
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  )
    return String(value);
  return undefined;
}

function stepLabel(step: WorkflowStep, index: number): string {
  return (
    scalarText(step.name) ?? scalarText(step.id) ?? `#${String(index + 1)}`
  );
}

function extractSteps(container: unknown): readonly WorkflowStep[] {
  if (!isRecord(container) || !Array.isArray(container.steps)) return [];
  return container.steps.filter(isRecord);
}

function workflowJobs(
  file: string,
  document: unknown,
): readonly (readonly [string, readonly WorkflowStep[]])[] {
  if (!isRecord(document)) return [];
  if (file.startsWith(".github/actions/"))
    return [["composite action", extractSteps(document.runs)]];
  if (!isRecord(document.jobs)) return [];
  return Object.entries(document.jobs).map(([jobName, body]) => [
    jobName,
    extractSteps(body),
  ]);
}

function checkMiseActionInputs(
  where: string,
  step: WorkflowStep,
  minVersion: MiseVersion,
): readonly ToolchainFinding[] {
  const findings: ToolchainFinding[] = [];
  const uses = scalarText(step.uses) ?? "";
  if (uses !== "jdx/mise-action@v5")
    findings.push(
      toolchainFinding(
        "D12",
        `${where} uses ${uses} instead of jdx/mise-action@v5.`,
      ),
    );
  const inputs = isRecord(step.with) ? step.with : {};
  const version = scalarText(inputs.version);
  if (version === undefined)
    findings.push(
      toolchainFinding("D12", `${where} leaves mise-action version unpinned.`),
    );
  else if (version !== minVersion)
    findings.push(
      toolchainFinding(
        "D12",
        `${where} sets mise-action version ${version}, expected ${minVersion}.`,
      ),
    );
  if (inputs.cache !== false)
    findings.push(
      toolchainFinding("D12", `${where} must set cache: false on mise-action.`),
    );
  return findings;
}

function isValidD15Followup(
  id: string,
  nextStep: WorkflowStep | undefined,
): boolean {
  if (nextStep === undefined) return false;
  const nextIf = scalarText(nextStep.if) ?? "";
  const nextRun = scalarText(nextStep.run) ?? "";
  return (
    nextIf.includes("failure()") &&
    nextIf.includes(`steps.${id}.outcome == 'failure'`) &&
    nextRun.includes("D15") &&
    nextRun.includes("Renovate did not refresh the lock")
  );
}

function checkD15Step(
  where: string,
  step: WorkflowStep,
  nextStep: WorkflowStep | undefined,
): readonly ToolchainFinding[] {
  const id = scalarText(step.id);
  if (id === undefined || id === "")
    return [
      toolchainFinding("D15", `${where} has no id for its D15 failure step.`),
    ];
  if (!isValidD15Followup(id, nextStep))
    return [
      toolchainFinding(
        "D15",
        `${where} is not followed by a D15 failure reporting step for steps.${id}.outcome.`,
      ),
    ];
  return [];
}

function judgeStep(
  where: string,
  step: WorkflowStep,
  nextStep: WorkflowStep | undefined,
  minVersion: MiseVersion,
): {
  readonly findings: readonly ToolchainFinding[];
  readonly isMise: boolean;
} {
  const findings: ToolchainFinding[] = [];
  const uses = scalarText(step.uses);
  const inputs = isRecord(step.with) ? step.with : {};
  if (uses?.startsWith("oven-sh/setup-bun") === true)
    findings.push(toolchainFinding("D12", `${where} uses ${uses}.`));
  if (
    Object.hasOwn(inputs, "bun-version") ||
    Object.hasOwn(inputs, "bun-version-file")
  )
    findings.push(toolchainFinding("D12", `${where} names a Bun version.`));
  const isMise = uses?.startsWith("jdx/mise-action") === true;
  if (isMise) {
    findings.push(...checkMiseActionInputs(where, step, minVersion));
    findings.push(...checkD15Step(where, step, nextStep));
  }
  return { findings, isMise };
}

function parseWorkflowYaml(content: string): unknown {
  try {
    return Bun.YAML.parse(content);
  } catch {
    return undefined;
  }
}

export function checkWorkflowFiles(
  workflows: readonly WorkflowFile[],
  minVersion: MiseVersion,
): readonly ToolchainFinding[] {
  if (workflows.length === 0) return [];
  const findings: ToolchainFinding[] = [];
  let miseStepCount = 0;
  for (const { file, content } of workflows) {
    for (const [jobName, steps] of workflowJobs(
      file,
      parseWorkflowYaml(content),
    )) {
      for (const [index, step] of steps.entries()) {
        const where = `${file} job ${jobName} step ${stepLabel(step, index)}`;
        const checked = judgeStep(where, step, steps[index + 1], minVersion);
        if (checked.isMise) miseStepCount += 1;
        findings.push(...checked.findings);
      }
    }
  }
  if (miseStepCount === 0)
    findings.push(
      toolchainFinding(
        "D12",
        "no jdx/mise-action@v5 step found under .github/.",
      ),
    );
  return findings;
}

export async function loadWorkflowFiles(
  root: string,
): Promise<readonly WorkflowFile[]> {
  const patterns = [
    ".github/workflows/*.{yml,yaml}",
    ".github/actions/**/action.{yml,yaml}",
  ];
  const loaded: WorkflowFile[] = [];
  for (const pattern of patterns) {
    const files = await Array.fromAsync(
      new Bun.Glob(pattern).scan({ cwd: root, dot: true }),
    );
    for (const file of files.toSorted())
      loaded.push({ file, content: readFileSync(join(root, file), "utf8") });
  }
  return loaded;
}
