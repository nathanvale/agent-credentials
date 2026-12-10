import ts from "typescript";
import {
  pinnedAppleTeamId,
  pinnedSigningIdentifierPrefix,
} from "../../scripts/release-signing.ts";

const miseActionRef = "jdx/mise-action@v5";
const shaPinnedUsesPattern = /^[^@\s]+@[0-9a-f]{40}$/;

export const appleSecretNames = [
  "APPLE_DEVELOPER_ID_P12_BASE64",
  "APPLE_DEVELOPER_ID_P12_PASSWORD",
  "APPLE_NOTARY_KEY_P8_BASE64",
  "APPLE_NOTARY_KEY_ID",
  "APPLE_NOTARY_ISSUER_ID",
] as const;

export const homebrewOpDarwinAllowlist: ReadonlySet<string> = new Set<string>([
  "launch-shim.test.ts",
  "service-account-adapter.test.ts",
]);

type WorkflowStep = Record<string, unknown>;
type WorkflowJob = Record<string, unknown>;
type WorkflowDocument = Record<string, unknown>;
type PolicyFinding = { readonly rule: string; readonly detail: string };
type ParsedWorkflowResult =
  | { readonly ok: true; readonly document: WorkflowDocument }
  | { readonly ok: false; readonly detail: string };

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }
  return Object.fromEntries(Object.entries(value));
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function finding(rule: string, detail: string): PolicyFinding {
  return { rule, detail };
}

function failedChecks(
  checks: readonly (readonly [string, boolean])[],
): readonly PolicyFinding[] {
  return checks
    .filter(([, ok]) => !ok)
    .map(([rule]) => finding(rule, `failed ${rule}`));
}

function parseWorkflowDocument(yamlText: string): ParsedWorkflowResult {
  try {
    const parsed = asRecord(Bun.YAML.parse(yamlText));
    if (parsed === undefined || asRecord(parsed.jobs) === undefined) {
      return { ok: false, detail: "missing-jobs-mapping" };
    }
    return { ok: true, document: parsed };
  } catch (error) {
    return {
      ok: false,
      detail: `invalid-yaml: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

function extractJobs(
  document: WorkflowDocument,
): readonly (readonly [string, WorkflowJob])[] {
  const jobsRecord = asRecord(document.jobs);
  if (jobsRecord === undefined) return [];
  return Object.entries(jobsRecord).flatMap(([name, value]) => {
    const job = asRecord(value);
    return job === undefined ? [] : [[name, job] as const];
  });
}

function extractSteps(job: WorkflowJob): readonly WorkflowStep[] {
  if (!Array.isArray(job.steps)) return [];
  return job.steps.flatMap((item) => {
    const step = asRecord(item);
    return step === undefined ? [] : [step];
  });
}

function jobRunScriptText(job: WorkflowJob): string {
  return extractSteps(job)
    .map((step) => asString(step.run) ?? "")
    .join("\n");
}

function hasWritePermission(permissions: unknown): boolean {
  if (typeof permissions === "string") return true;
  const record = asRecord(permissions);
  return record !== undefined && Object.values(record).includes("write");
}

function checkActionPins(
  jobs: readonly (readonly [string, WorkflowJob])[],
): readonly PolicyFinding[] {
  const findings: PolicyFinding[] = [];
  for (const [jobName, job] of jobs) {
    for (const step of extractSteps(job)) {
      const uses = asString(step.uses);
      if (uses === undefined || uses === miseActionRef) continue;
      if (!shaPinnedUsesPattern.test(uses)) {
        findings.push(finding("sha-pinned-action", `${jobName} uses ${uses}`));
      }
    }
  }
  return findings;
}

function hasTagVersionGuard(script: string): boolean {
  if (
    !script.includes("package.json") ||
    !/expected_tag="v\$\{?pkg_version\}?"/.test(script)
  ) {
    return false;
  }
  const lines = script.split("\n");
  const ifIndex = lines.findIndex((line) =>
    /^\s*if\s+\[\s*"\$GITHUB_REF_NAME"\s*!=\s*"\$expected_tag"\s*\];\s*then\s*$/.test(
      line,
    ),
  );
  if (ifIndex === -1) return false;
  const fiOffset = lines
    .slice(ifIndex + 1)
    .findIndex((line) => /^\s*fi\s*$/.test(line));
  if (fiOffset === -1) return false;
  const blockLines = lines.slice(ifIndex + 1, ifIndex + 1 + fiOffset);
  return blockLines.some((line) => /^\s*exit\s+1\s*$/.test(line));
}

function hasAggregatePkcs12Import(script: string): boolean {
  const importLines = script
    .split("\n")
    .filter((line) => /\bsecurity\s+import\b/.test(line));
  return (
    importLines.length > 0 &&
    importLines.every(
      (line) =>
        /\s-t\s+agg\b/.test(line) &&
        /\s-f\s+pkcs12\b/.test(line) &&
        !/\s-t\s+cert\b/.test(line),
    )
  );
}

function checkValidateJob(
  jobsMap: ReadonlyMap<string, WorkflowJob>,
): readonly PolicyFinding[] {
  const validateJob = jobsMap.get("validate");
  if (validateJob === undefined) {
    return [finding("validate-job", "missing validate job")];
  }
  const hasFullCheckout = extractSteps(validateJob).some(
    (step) =>
      (asString(step.uses) ?? "").startsWith("actions/checkout@") &&
      asRecord(step.with)?.["fetch-depth"] === 0,
  );
  const script = jobRunScriptText(validateJob);
  return failedChecks([
    ["validate-fetch-depth", hasFullCheckout],
    [
      "validate-ancestor",
      script.includes("git merge-base --is-ancestor") &&
        script.includes("not on origin/main. Repair:"),
    ],
    ["validate-tag-version", hasTagVersionGuard(script)],
    ["validate-dispatch-ref", script.includes("refs/heads/main")],
  ]);
}

function checkJobSecrets(
  jobName: string,
  job: WorkflowJob,
  seenInRelease: Set<string>,
): readonly PolicyFinding[] {
  const serialized = JSON.stringify(job);
  const isReleaseEnv = asString(job.environment) === "release";
  const findings: PolicyFinding[] = [];
  for (const secretName of appleSecretNames) {
    if (!serialized.includes(secretName)) continue;
    if (isReleaseEnv) seenInRelease.add(secretName);
    else findings.push(finding("secret-scope", `${secretName} in ${jobName}`));
  }
  return findings;
}

function checkSecretScoping(
  document: WorkflowDocument,
  jobs: readonly (readonly [string, WorkflowJob])[],
): readonly PolicyFinding[] {
  const workflowEnv = JSON.stringify(document.env ?? {});
  const envFindings = appleSecretNames
    .filter((secretName) => workflowEnv.includes(secretName))
    .map((secretName) =>
      finding("secret-scope", `${secretName} in workflow env`),
    );
  const seenInRelease = new Set<string>();
  const jobFindings = jobs.flatMap(([jobName, job]) =>
    checkJobSecrets(jobName, job, seenInRelease),
  );
  const missingFindings = appleSecretNames
    .filter((secretName) => !seenInRelease.has(secretName))
    .map((secretName) => finding("secret-missing", `${secretName} missing`));
  return [...envFindings, ...jobFindings, ...missingFindings];
}

function checkPublishJob(
  job: WorkflowJob,
  hasAttest: boolean,
): readonly PolicyFinding[] {
  const perms = asRecord(job.permissions) ?? {};
  const publishIf = asString(job.if) ?? "";
  return failedChecks([
    [
      "publish-permissions",
      perms.contents === "write" &&
        perms["id-token"] === "write" &&
        perms.attestations === "write",
    ],
    [
      "publish-tag-gate",
      publishIf.includes("is_tag == 'true'") &&
        publishIf.includes("github.event_name == 'push'") &&
        publishIf.includes("startsWith(github.ref, 'refs/tags/v')"),
    ],
    [
      "publish-signed-macos-only",
      publishIf.includes("needs.build-macos-signed.result == 'success'") &&
        !publishIf.includes("build-macos-adhoc"),
    ],
    ["attest-tag-only", hasAttest],
  ]);
}

function checkPermissionsAndAttestation(
  jobs: readonly (readonly [string, WorkflowJob])[],
): readonly PolicyFinding[] {
  const findings: PolicyFinding[] = [];
  let sawPublish = false;
  for (const [jobName, job] of jobs) {
    const hasAttest = extractSteps(job).some((step) =>
      (asString(step.uses) ?? "").startsWith("actions/attest@"),
    );
    if (jobName === "publish") {
      sawPublish = true;
      findings.push(...checkPublishJob(job, hasAttest));
      continue;
    }
    if (hasWritePermission(job.permissions))
      findings.push(finding("build-permissions", `write perm on ${jobName}`));
    if (hasAttest)
      findings.push(finding("attest-tag-only", `attest in ${jobName}`));
  }
  if (!sawPublish) findings.push(finding("publish-job", "missing publish job"));
  return findings;
}

function checkSignedBuildGuards(
  document: WorkflowDocument,
  jobsMap: ReadonlyMap<string, WorkflowJob>,
): readonly PolicyFinding[] {
  const env = asRecord(document.env) ?? {};
  const topPerms = asRecord(document.permissions);
  const signedJob = jobsMap.get("build-macos-signed");
  const signedScript =
    signedJob === undefined ? "" : jobRunScriptText(signedJob);
  const hasForbiddenSignedFlag =
    signedScript.includes("--identifier") ||
    signedScript.includes("--credentials-bin-path") ||
    signedScript.includes("--expect-uid");
  return failedChecks([
    [
      "top-permissions",
      topPerms !== undefined &&
        topPerms.contents === "read" &&
        !hasWritePermission(topPerms),
    ],
    ["team-id-sync", asString(env.APPLE_TEAM_ID) === pinnedAppleTeamId.value],
    [
      "prefix-sync",
      asString(env.SIGNING_IDENTIFIER_PREFIX) === pinnedSigningIdentifierPrefix,
    ],
    ["signed-job", signedJob !== undefined],
    [
      "always-cleanup",
      signedJob !== undefined &&
        extractSteps(signedJob).some((step) => {
          const run = asString(step.run) ?? "";
          return (
            (asString(step.if) ?? "").includes("always()") &&
            run.includes("delete-keychain") &&
            run.includes("$BUILD_KC") &&
            run.includes("rm -f") &&
            run.includes("$SIGNING_P12") &&
            run.includes("$NOTARY_P8")
          );
        }),
    ],
    [
      "notary-accepted",
      signedScript.includes("notarytool submit") &&
        signedScript.includes('"Accepted"') &&
        signedScript.includes("notary_rc=$?"),
    ],
    [
      "keychain-import-least-privilege",
      signedScript.includes("-T /usr/bin/codesign") &&
        !signedScript.includes(
          'security import "$SIGNING_P12" -P "$APPLE_DEVELOPER_ID_P12_PASSWORD" -A',
        ),
    ],
    ["keychain-import-aggregate", hasAggregatePkcs12Import(signedScript)],
    ["no-probe-signing", !hasForbiddenSignedFlag],
  ]);
}

export function verifyReleaseWorkflow(
  yamlText: string,
): readonly PolicyFinding[] {
  const parsed = parseWorkflowDocument(yamlText);
  if (!parsed.ok) return [finding("yaml-syntax", parsed.detail)];
  const jobs = extractJobs(parsed.document);
  const jobsMap = new Map(jobs);
  return [
    ...checkActionPins(jobs),
    ...checkValidateJob(jobsMap),
    ...checkSecretScoping(parsed.document, jobs),
    ...checkPermissionsAndAttestation(jobs),
    ...checkSignedBuildGuards(parsed.document, jobsMap),
  ];
}

export function verifyRules(yamlText: string): readonly string[] {
  return verifyReleaseWorkflow(yamlText).map((item) => item.rule);
}

export function verifyNativeLauncherWorkflow(
  yamlText: string,
): readonly PolicyFinding[] {
  const parsed = parseWorkflowDocument(yamlText);
  if (!parsed.ok) return [finding("yaml-syntax", parsed.detail)];
  const allRuns = extractJobs(parsed.document)
    .map(([, job]) => jobRunScriptText(job))
    .join("\n");
  return failedChecks([
    ["keychain-import-aggregate", hasAggregatePkcs12Import(allRuns)],
  ]);
}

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

export function findUncoveredDarwinContractTests(
  contractFiles: ReadonlyMap<string, string>,
  nativeLauncherYaml: string,
): readonly string[] {
  const parsed = parseWorkflowDocument(nativeLauncherYaml);
  if (!parsed.ok)
    throw new Error(`Invalid native-launcher.yml: ${parsed.detail}`);
  const allRuns = extractJobs(parsed.document)
    .map(([, job]) => jobRunScriptText(job))
    .join("\n");
  const missing: string[] = [];
  for (const [fileName, sourceText] of contractFiles.entries()) {
    if (homebrewOpDarwinAllowlist.has(fileName)) continue;
    if (!isDarwinGatedTestSource(fileName, sourceText)) continue;
    if (!allRuns.includes(`tests/contract/${fileName}`)) missing.push(fileName);
  }
  return missing.toSorted();
}
