import { listRootTests } from "../../scripts/root-test-gate.ts";
import { extractShellCommands } from "./native-launcher-policy.ts";
import {
  asString,
  extractSteps,
  parseWorkflowDocument,
  type WorkflowJob,
} from "./release-signing-policy.ts";

const rootTestCommandPattern =
  /^\s*sudo\s+(?:env\s+)?(?:"?[A-Za-z_][A-Za-z0-9_]*=[^\s"]*"?\s+)*bun\s+(?:run\s+)?test\b/;
const rootGateCommandPattern =
  /^\s*sudo\s+(?:env\s+)?(?:"?[A-Za-z_][A-Za-z0-9_]*=[^\s"]*"?\s+)*bun\s+run\s+check:root-tests\s+--ledger\b/;

function runnerPlatform(runsOn: unknown): "darwin" | "linux" | undefined {
  const label = asString(runsOn)?.toLowerCase() ?? "";
  if (label.includes("macos")) return "darwin";
  if (label.includes("ubuntu")) return "linux";
  return undefined;
}

function rootRunFiles(commands: readonly string[]): string[] {
  const files: string[] = [];
  let pending: string[] = [];
  for (const command of commands) {
    if (rootTestCommandPattern.test(command)) {
      pending.push(
        ...command
          .trim()
          .split(/\s+/)
          .map((token) => token.replace(/^["']|["']$/g, ""))
          .filter((token) => token.startsWith("tests/contract/"))
          .map((token) => token.slice("tests/contract/".length)),
      );
    } else if (rootGateCommandPattern.test(command)) {
      files.push(...pending);
      pending = [];
    }
  }
  return files;
}

function jobRootRuns(job: WorkflowJob): string[] {
  const platform = runnerPlatform(job["runs-on"]);
  if (platform === undefined) return [];
  return extractSteps(job)
    .map((step) => asString(step.run))
    .filter((run) => run !== undefined)
    .flatMap((run) => rootRunFiles(extractShellCommands(run)))
    .map((file) => `${file} (${platform})`);
}

function coveredRootRuns(workflowYamls: readonly string[]): Set<string> {
  const covered = new Set<string>();
  for (const yaml of workflowYamls) {
    const parsed = parseWorkflowDocument(yaml);
    if (!parsed.ok) {
      throw new Error(`Invalid root workflow: ${parsed.detail}`);
    }
    for (const [, job] of parsed.jobs) {
      for (const run of jobRootRuns(job)) covered.add(run);
    }
  }
  return covered;
}

export function findUncoveredRootContractTests(
  contractFiles: ReadonlyMap<string, string>,
  workflowYamls: readonly string[],
): readonly string[] {
  const covered = coveredRootRuns(workflowYamls);
  const needed = new Set<string>();
  for (const [fileName, sourceText] of contractFiles.entries()) {
    for (const entry of listRootTests(fileName, sourceText).tests) {
      for (const platform of entry.platforms) {
        needed.add(`${fileName} (${platform})`);
      }
    }
  }
  return [...needed].filter((entry) => !covered.has(entry)).toSorted();
}
