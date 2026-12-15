import ts from "typescript";
import {
  asString,
  extractSteps,
  parseWorkflowDocument,
  type WorkflowJob,
} from "./release-signing-policy.ts";

export const homebrewOpDarwinAllowlist: ReadonlySet<string> = new Set<string>([
  "launch-shim.test.ts",
  "service-account-adapter.test.ts",
]);

function isProcessPlatformExpr(node: ts.Node): boolean {
  return (
    ts.isPropertyAccessExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === "process" &&
    node.name.text === "platform"
  );
}

function darwinComparisonKind(node: ts.Node): "eq" | "neq" | undefined {
  if (!ts.isBinaryExpression(node)) return undefined;
  const op = node.operatorToken.kind;
  const isEq =
    op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
    op === ts.SyntaxKind.EqualsEqualsToken;
  const isNeq =
    op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
    op === ts.SyntaxKind.ExclamationEqualsToken;
  if (!isEq && !isNeq) return undefined;
  const matches =
    (isProcessPlatformExpr(node.left) &&
      ts.isStringLiteral(node.right) &&
      node.right.text === "darwin") ||
    (isProcessPlatformExpr(node.right) &&
      ts.isStringLiteral(node.left) &&
      node.left.text === "darwin");
  return matches ? (isEq ? "eq" : "neq") : undefined;
}

function isSkipOnDarwinCall(node: ts.Node): boolean {
  if (
    !ts.isCallExpression(node) ||
    !ts.isPropertyAccessExpression(node.expression) ||
    !ts.isIdentifier(node.expression.expression)
  ) {
    return false;
  }
  const target = node.expression.expression.text;
  const prop = node.expression.name.text;
  const firstArg = node.arguments[0];
  return (
    (target === "describe" || target === "test") &&
    prop === "skipIf" &&
    firstArg !== undefined &&
    darwinComparisonKind(firstArg) === "eq"
  );
}

export function isDarwinGatedTestSource(
  filename: string,
  sourceText: string,
): boolean {
  const sourceFile = ts.createSourceFile(
    filename,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
  );
  let found = false;
  function visit(node: ts.Node): void {
    if (found || isSkipOnDarwinCall(node)) return;
    if (darwinComparisonKind(node) !== undefined) {
      found = true;
      return;
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
  return found;
}

function isMacosRunner(runsOn: unknown): boolean {
  const single = asString(runsOn);
  if (single !== undefined) return single.toLowerCase().includes("macos");
  return (
    Array.isArray(runsOn) &&
    runsOn.some(
      (label) => asString(label)?.toLowerCase().includes("macos") === true,
    )
  );
}

export function extractShellCommands(run: string): readonly string[] {
  const commands: string[] = [];
  let current = "";
  for (const rawLine of run.split("\n")) {
    if (/^\s*#/.test(rawLine)) continue;
    const stripped = rawLine.replace(/\s+#.*$/, "").trim();
    if (stripped.length === 0) continue;
    if (stripped.endsWith("\\")) {
      current += `${stripped.slice(0, -1)} `;
    } else {
      commands.push(`${current}${stripped}`);
      current = "";
    }
  }
  if (current.length > 0) commands.push(current);
  return commands.flatMap((line) => line.split(/&&|\|\||;/));
}

const bunTestCommandPattern =
  /^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*bun\s+(?:run\s+)?test\b/;

function collectCommandContractTests(
  command: string,
  executed: Set<string>,
): void {
  if (!bunTestCommandPattern.test(command)) return;
  for (const token of command.trim().split(/\s+/)) {
    const cleaned = token.replace(/^["']|["']$/g, "");
    if (cleaned.startsWith("tests/contract/")) {
      executed.add(cleaned.slice("tests/contract/".length));
    }
  }
}

function collectMacosContractTests(
  jobs: readonly (readonly [string, WorkflowJob])[],
): ReadonlySet<string> {
  const executed = new Set<string>();
  const macosSteps = jobs
    .filter(([, job]) => isMacosRunner(job["runs-on"]))
    .flatMap(([, job]) => extractSteps(job));
  for (const step of macosSteps) {
    const run = asString(step.run);
    if (run === undefined) continue;
    for (const command of extractShellCommands(run)) {
      collectCommandContractTests(command, executed);
    }
  }
  return executed;
}

export function findUncoveredDarwinContractTests(
  contractFiles: ReadonlyMap<string, string>,
  nativeLauncherYaml: string,
): readonly string[] {
  const parsed = parseWorkflowDocument(nativeLauncherYaml);
  if (!parsed.ok) {
    throw new Error(`Invalid native-launcher.yml: ${parsed.detail}`);
  }
  const executedTests = collectMacosContractTests(parsed.jobs);
  const missing: string[] = [];
  for (const [fileName, sourceText] of contractFiles.entries()) {
    if (homebrewOpDarwinAllowlist.has(fileName)) continue;
    if (!isDarwinGatedTestSource(fileName, sourceText)) continue;
    if (!executedTests.has(fileName)) missing.push(fileName);
  }
  return missing.toSorted();
}
