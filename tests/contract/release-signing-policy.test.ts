import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import {
  pinnedAppleTeamId,
  pinnedSigningIdentifierPrefix,
} from "../../scripts/release-signing.ts";

const workflowsDir = join(import.meta.dir, "../../.github/workflows");
const releaseWorkflowPath = join(workflowsDir, "release.yml");
const nativeLauncherWorkflowPath = join(workflowsDir, "native-launcher.yml");
const contractTestsDir = join(import.meta.dir, ".");

const expectedAppleTeamId = "6428AK7884";
const expectedSigningPrefix = "com.nathanvale.agent-credentials";
const miseActionRef = "jdx/mise-action@v5";
const shaPinnedUsesPattern = /^[^@\s]+@[0-9a-f]{40}$/;

const appleSecretNames = [
  "APPLE_DEVELOPER_ID_P12_BASE64",
  "APPLE_DEVELOPER_ID_P12_PASSWORD",
  "APPLE_NOTARY_KEY_P8_BASE64",
  "APPLE_NOTARY_KEY_ID",
  "APPLE_NOTARY_ISSUER_ID",
] as const;

const homebrewOpDarwinAllowlist = new Set<string>([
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
  const checks: readonly (readonly [string, boolean])[] = [
    ["validate-fetch-depth", hasFullCheckout],
    ["validate-ancestor", script.includes("git merge-base --is-ancestor")],
    [
      "validate-tag-version",
      script.includes("package.json") && script.includes("GITHUB_REF_NAME"),
    ],
    ["validate-dispatch-ref", script.includes("refs/heads/main")],
  ];
  return failedChecks(checks);
}

function checkSecretScoping(
  jobs: readonly (readonly [string, WorkflowJob])[],
): readonly PolicyFinding[] {
  const findings: PolicyFinding[] = [];
  const seenInRelease = new Set<string>();
  for (const [jobName, job] of jobs) {
    const serialized = JSON.stringify(job);
    const isReleaseEnv = asString(job.environment) === "release";
    for (const secretName of appleSecretNames) {
      if (!serialized.includes(secretName)) continue;
      if (isReleaseEnv) seenInRelease.add(secretName);
      else
        findings.push(finding("secret-scope", `${secretName} in ${jobName}`));
    }
  }
  for (const secretName of appleSecretNames) {
    if (!seenInRelease.has(secretName))
      findings.push(finding("secret-missing", `${secretName} missing`));
  }
  return findings;
}

function hasWritePermission(permissions: unknown): boolean {
  const record = asRecord(permissions);
  return record !== undefined && Object.values(record).includes("write");
}

function failedChecks(
  checks: readonly (readonly [string, boolean])[],
): readonly PolicyFinding[] {
  return checks
    .filter(([, ok]) => !ok)
    .map(([rule]) => finding(rule, `failed ${rule}`));
}

function checkPublishJob(
  job: WorkflowJob,
  hasAttest: boolean,
): readonly PolicyFinding[] {
  const perms = asRecord(job.permissions) ?? {};
  return failedChecks([
    [
      "publish-permissions",
      perms.contents === "write" &&
        perms["id-token"] === "write" &&
        perms.attestations === "write",
    ],
    ["publish-tag-gate", (asString(job.if) ?? "").includes("is_tag == 'true'")],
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
  const checks: readonly (readonly [string, boolean])[] = [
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
        extractSteps(signedJob).some(
          (step) =>
            (asString(step.if) ?? "").includes("always()") &&
            (asString(step.run) ?? "").includes("delete-keychain"),
        ),
    ],
    [
      "notary-accepted",
      signedScript.includes("notarytool submit") &&
        signedScript.includes('"Accepted"'),
    ],
    ["no-probe-signing", !hasForbiddenSignedFlag],
  ];
  return failedChecks(checks);
}

function verifyReleaseWorkflow(yamlText: string): readonly PolicyFinding[] {
  const parsed = parseWorkflowDocument(yamlText);
  if (!parsed.ok) return [finding("yaml-syntax", parsed.detail)];
  const jobs = extractJobs(parsed.document);
  const jobsMap = new Map(jobs);
  return [
    ...checkActionPins(jobs),
    ...checkValidateJob(jobsMap),
    ...checkSecretScoping(jobs),
    ...checkPermissionsAndAttestation(jobs),
    ...checkSignedBuildGuards(parsed.document, jobsMap),
  ];
}

function verifyRules(yamlText: string): readonly string[] {
  return verifyReleaseWorkflow(yamlText).map((item) => item.rule);
}

function isDarwinGateCall(
  node: ts.Node,
  sourceFile: ts.SourceFile,
  darwinVars: ReadonlySet<string>,
): boolean {
  if (
    !ts.isCallExpression(node) ||
    !ts.isPropertyAccessExpression(node.expression) ||
    !ts.isIdentifier(node.expression.expression)
  ) {
    return false;
  }
  const target = node.expression.expression.text;
  const prop = node.expression.name.text;
  if (
    (target !== "describe" && target !== "test") ||
    (prop !== "if" && prop !== "skipIf")
  ) {
    return false;
  }
  const argText = node.arguments[0]?.getText(sourceFile) ?? "";
  return (
    argText.includes('"darwin"') ||
    argText.includes("'darwin'") ||
    [...darwinVars].some((varName) => argText.includes(varName))
  );
}

function isDarwinGatedTestSource(
  filename: string,
  sourceText: string,
): boolean {
  const sourceFile = ts.createSourceFile(
    filename,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
  );
  const darwinVars = new Set<string>();
  let found = false;
  function visit(node: ts.Node): void {
    if (found) return;
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer !== undefined
    ) {
      const initText = node.initializer.getText(sourceFile);
      if (initText.includes("darwin") && initText.includes("platform")) {
        darwinVars.add(node.name.text);
      }
    } else if (isDarwinGateCall(node, sourceFile, darwinVars)) {
      found = true;
      return;
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
  return found;
}

function findUncoveredDarwinContractTests(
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

describe("release workflow security policy and darwin CI guard", () => {
  test("real .github/workflows/release.yml satisfies all signing, scoping, and pin invariants", () => {
    const yamlText = readFileSync(releaseWorkflowPath, "utf8");
    expect(pinnedAppleTeamId.value).toBe(expectedAppleTeamId);
    expect(pinnedSigningIdentifierPrefix).toBe(expectedSigningPrefix);
    expect(verifyReleaseWorkflow(yamlText)).toEqual([]);
  });

  test("rejects malformed YAML syntax forms", () => {
    for (const badInput of [
      ":::not: [valid yaml",
      "just-a-scalar",
      "name: Release\non: push\n",
    ]) {
      expect(verifyRules(badInput)).toContain("yaml-syntax");
    }
  });

  test("planted-fault class: rejects every unpinned action reference form", () => {
    const baseYaml = readFileSync(releaseWorkflowPath, "utf8");
    const checkoutPin =
      "actions/checkout@11d5960a326750d5838078e36cf38b85af677262";
    const badRefs = [
      "actions/checkout@v4",
      "actions/checkout@main",
      "actions/checkout@11d5960",
      "actions/checkout@11D5960A326750D5838078E36CF38B85AF677262",
      "actions/checkout@v4.2.2",
    ];
    for (const badRef of badRefs) {
      const mutated = baseYaml.replace(checkoutPin, badRef);
      expect(mutated).not.toBe(baseYaml);
      expect(verifyRules(mutated)).toContain("sha-pinned-action");
    }
  });

  test("planted-fault class: rejects every Apple secret referenced outside environment: release", () => {
    const baseYaml = readFileSync(releaseWorkflowPath, "utf8");
    for (const secretName of appleSecretNames) {
      const mutated = baseYaml.replace(
        "build-macos-adhoc:\n",
        `build-macos-adhoc:\n    env:\n      LEAKED: \${{ secrets.${secretName} }}\n`,
      );
      expect(mutated).not.toBe(baseYaml);
      const findings = verifyReleaseWorkflow(mutated);
      expect(
        findings.some(
          (item) =>
            item.rule === "secret-scope" && item.detail.includes(secretName),
        ),
      ).toBe(true);
    }
  });

  test("calibrated negative controls catch each release workflow security regression individually", () => {
    const baseYaml = readFileSync(releaseWorkflowPath, "utf8");
    const mutations: readonly (readonly [string, string, string])[] = [
      ["validate-fetch-depth", "fetch-depth: 0", "fetch-depth: 1"],
      ["always-cleanup", "if: always()", "if: success()"],
      [
        "build-permissions",
        "  build-linux:\n    needs: validate\n    permissions:\n      contents: read",
        "  build-linux:\n    needs: validate\n    permissions:\n      contents: write",
      ],
      [
        "validate-ancestor",
        "git merge-base --is-ancestor",
        "echo skip-ancestor",
      ],
      ["validate-tag-version", "GITHUB_REF_NAME", "SKIP_TAG_CHECK"],
      ["validate-dispatch-ref", "refs/heads/main", "refs/heads/any"],
      [
        "attest-tag-only",
        "    needs: validate\n    if: needs.validate.outputs.use_dev_id != 'true'\n    permissions:\n      contents: read\n    steps:",
        "    needs: validate\n    if: needs.validate.outputs.use_dev_id != 'true'\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
      ],
      ["notary-accepted", '"Accepted"', '"Submitted"'],
      [
        "no-probe-signing",
        'bun run build:release --out-dir "$BUILD_OUT" --sign "$SIGN_IDENTITY"',
        'bun run build:release --out-dir "$BUILD_OUT" --sign "$SIGN_IDENTITY" --identifier com.nathanvale.agent-credentials',
      ],
      [
        "team-id-sync",
        `APPLE_TEAM_ID: "${expectedAppleTeamId}"`,
        'APPLE_TEAM_ID: "2BUA8C4S2C"',
      ],
      [
        "prefix-sync",
        `SIGNING_IDENTIFIER_PREFIX: "${expectedSigningPrefix}"`,
        'SIGNING_IDENTIFIER_PREFIX: "com.example.drifted"',
      ],
    ];
    for (const [expectedRule, target, replacement] of mutations) {
      const mutated = baseYaml.replaceAll(target, replacement);
      expect(mutated).not.toBe(baseYaml);
      expect(verifyRules(mutated)).toContain(expectedRule);
    }
  });

  test("every non-allowlisted darwin-gated contract test is executed by native-launcher.yml", () => {
    const nativeLauncherYaml = readFileSync(nativeLauncherWorkflowPath, "utf8");
    const entries = readdirSync(contractTestsDir)
      .filter((name) => name.endsWith(".test.ts"))
      .toSorted()
      .map(
        (name) =>
          [name, readFileSync(join(contractTestsDir, name), "utf8")] as const,
      );
    const contractFiles = new Map<string, string>(entries);
    const detectedDarwinFiles = [...contractFiles.entries()]
      .filter(
        ([name, src]) =>
          !homebrewOpDarwinAllowlist.has(name) &&
          isDarwinGatedTestSource(name, src),
      )
      .map(([name]) => name);
    expect(detectedDarwinFiles).toEqual([
      "credential-policy-host.test.ts",
      "keychain-pipe-release.test.ts",
      "native-launcher-pipe.test.ts",
      "native-launcher.test.ts",
      "release-signing.test.ts",
    ]);
    expect(
      findUncoveredDarwinContractTests(contractFiles, nativeLauncherYaml),
    ).toEqual([]);

    const withUnlisted = new Map(contractFiles);
    withUnlisted.set(
      "synthetic-describe-darwin.test.ts",
      'describe.if(process.platform === "darwin")("x", () => {});\n',
    );
    withUnlisted.set(
      "synthetic-skipif-darwin.test.ts",
      'test.skipIf(process.platform !== "darwin")("x", () => {});\n',
    );
    expect(
      findUncoveredDarwinContractTests(withUnlisted, nativeLauncherYaml),
    ).toEqual([
      "synthetic-describe-darwin.test.ts",
      "synthetic-skipif-darwin.test.ts",
    ]);
  });
});
