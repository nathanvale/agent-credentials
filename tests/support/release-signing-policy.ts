import {
  pinnedAppleTeamId,
  pinnedSigningIdentifierPrefix,
} from "../../scripts/release-signing.ts";

const proofScriptCall = "bash scripts/release-keychain-provisioner.sh";

const miseActionRef = "jdx/mise-action@v5";
const shaPinnedUsesPattern = /^[^@\s]+@[0-9a-f]{40}$/;

export const appleSecretNames = [
  "APPLE_DEVELOPER_ID_P12_BASE64",
  "APPLE_DEVELOPER_ID_P12_PASSWORD",
  "APPLE_NOTARY_KEY_P8_BASE64",
  "APPLE_NOTARY_KEY_ID",
  "APPLE_NOTARY_ISSUER_ID",
] as const;

type WorkflowStep = Record<string, unknown>;
export type WorkflowJob = Record<string, unknown>;
type WorkflowDocument = Record<string, unknown>;
type PolicyFinding = { readonly rule: string; readonly detail: string };
type ParsedWorkflowResult =
  | {
      readonly ok: true;
      readonly document: WorkflowDocument;
      readonly jobs: readonly (readonly [string, WorkflowJob])[];
    }
  | { readonly ok: false; readonly detail: string };

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }
  return Object.fromEntries(Object.entries(value));
}

export function asString(value: unknown): string | undefined {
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

function validateJobSteps(name: string, job: WorkflowJob): string | undefined {
  if (job.steps === undefined) return undefined;
  if (!Array.isArray(job.steps)) return `malformed-steps: ${name}`;
  const badIndex = job.steps.findIndex((item) => asRecord(item) === undefined);
  return badIndex === -1 ? undefined : `malformed-step: ${name}[${badIndex}]`;
}

function parseJobs(document: WorkflowDocument):
  | {
      readonly ok: true;
      readonly jobs: readonly (readonly [string, WorkflowJob])[];
    }
  | { readonly ok: false; readonly detail: string } {
  const jobsRecord = asRecord(document.jobs);
  if (jobsRecord === undefined) {
    return { ok: false, detail: "missing-jobs-mapping" };
  }
  const jobs: (readonly [string, WorkflowJob])[] = [];
  for (const [name, value] of Object.entries(jobsRecord)) {
    const job = asRecord(value);
    if (job === undefined) {
      return { ok: false, detail: `malformed-job: ${name}` };
    }
    const stepsError = validateJobSteps(name, job);
    if (stepsError !== undefined) return { ok: false, detail: stepsError };
    jobs.push([name, job] as const);
  }
  return { ok: true, jobs };
}

export function parseWorkflowDocument(yamlText: string): ParsedWorkflowResult {
  try {
    const parsed = asRecord(Bun.YAML.parse(yamlText));
    if (parsed === undefined) {
      return { ok: false, detail: "missing-jobs-mapping" };
    }
    const jobsResult = parseJobs(parsed);
    if (!jobsResult.ok) return jobsResult;
    return { ok: true, document: parsed, jobs: jobsResult.jobs };
  } catch (error) {
    return {
      ok: false,
      detail: `invalid-yaml: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

export function extractSteps(job: WorkflowJob): readonly WorkflowStep[] {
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

function checkUsesPin(
  jobName: string,
  uses: string | undefined,
  findings: PolicyFinding[],
): void {
  if (uses === undefined || uses === miseActionRef) return;
  if (!shaPinnedUsesPattern.test(uses)) {
    findings.push(finding("sha-pinned-action", `${jobName} uses ${uses}`));
  }
}

function checkActionPins(
  jobs: readonly (readonly [string, WorkflowJob])[],
): readonly PolicyFinding[] {
  const findings: PolicyFinding[] = [];
  for (const [jobName, job] of jobs) {
    checkUsesPin(jobName, asString(job.uses), findings);
    for (const step of extractSteps(job)) {
      checkUsesPin(jobName, asString(step.uses), findings);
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
  const gitEnvUnsetIndex = script.indexOf(
    "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT",
  );
  const mergeBaseIndex = script.indexOf("git merge-base --is-ancestor");
  return failedChecks([
    ["validate-fetch-depth", hasFullCheckout],
    [
      "validate-ancestor",
      mergeBaseIndex !== -1 && script.includes("not on origin/main. Repair:"),
    ],
    [
      "validate-git-env-hygiene",
      gitEnvUnsetIndex !== -1 &&
        mergeBaseIndex !== -1 &&
        gitEnvUnsetIndex < mergeBaseIndex,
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

function runsHostInstallerCheck(script: string, platform: string): boolean {
  const archiveAt = script.indexOf("bun run release:archive");
  const checkAt = script.indexOf(
    `sh scripts/release-host-installer-check.sh ${platform}\n`,
  );
  return archiveAt >= 0 && checkAt > archiveAt;
}

const stagedInstallSh = 'fetching-installer.sh "$STAGE_DIR/install.sh"\n';

function checkPublishJob(
  job: WorkflowJob,
  hasAttest: boolean,
): readonly PolicyFinding[] {
  const perms = asRecord(job.permissions) ?? {};
  const publishIf = asString(job.if) ?? "";
  const steps = extractSteps(job);
  const checkoutStep = steps.find((step) =>
    (asString(step.uses) ?? "").startsWith("actions/checkout@"),
  );
  const attestStep = steps.find((step) =>
    (asString(step.uses) ?? "").startsWith("actions/attest@"),
  );
  const subjectPath =
    asString(asRecord(attestStep?.with)?.["subject-path"]) ?? "";
  const releaseStep = steps.find((step) =>
    (asString(step.run) ?? "").includes("gh release create"),
  );
  const releaseRun = asString(releaseStep?.run) ?? "";
  const allRuns = steps.map((step) => asString(step.run) ?? "").join("\n");
  const persists = asRecord(checkoutStep?.with)?.["persist-credentials"];
  return failedChecks([
    [
      "publish-permissions",
      perms.contents === "write" &&
        perms["id-token"] === "write" &&
        perms.attestations === "write",
    ],
    [
      "publish-tag-gate",
      !publishIf.includes("||") &&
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
    [
      "publish-host-installer",
      checkoutStep !== undefined &&
        subjectPath.includes("host-installer.sh") &&
        releaseRun.includes("host-installer.sh"),
    ],
    [
      "publish-fetching-installer",
      subjectPath.includes("release-publish/install.sh") &&
        allRuns.includes(stagedInstallSh) &&
        releaseRun.includes('"$STAGE_DIR/install.sh" \\'),
    ],
    ["publish-checkout-credentials", persists === false],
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

function joinShellContinuations(script: string): readonly string[] {
  return script.replace(/\\\r?\n/g, " ").split(/\r?\n/);
}

const allowedSignedSiblingIdentifiers = new Set([
  `${pinnedSigningIdentifierPrefix}.bin`,
  `${pinnedSigningIdentifierPrefix}.provisioner`,
  "${SIGNING_IDENTIFIER_PREFIX}.bin",
  "${SIGNING_IDENTIFIER_PREFIX}.provisioner",
]);

function hasForbiddenBuildReleaseFlags(line: string): boolean {
  return /--(?:credentials-bin-path|expect-uid)\b/.test(line);
}

function hasForbiddenIdentifierArgument(line: string): boolean {
  const occurrences = line.split("--identifier").length - 1;
  if (occurrences === 0) return false;
  if (!/^codesign\s/.test(line)) return true;
  const allowed = [
    ...line.matchAll(/--identifier(?:=|\s+)(?:"([^"]+)"|'([^']+)'|(\S+))/g),
  ].filter((match) =>
    allowedSignedSiblingIdentifiers.has(match[1] ?? match[2] ?? match[3] ?? ""),
  );
  return allowed.length !== occurrences;
}

function hasForbiddenProbeSigning(signedScript: string): boolean {
  return joinShellContinuations(signedScript).some((rawLine) => {
    const trimmed = rawLine.trim();
    if (trimmed === "" || trimmed.startsWith("#")) return false;
    return (
      hasForbiddenBuildReleaseFlags(trimmed) ||
      hasForbiddenIdentifierArgument(trimmed)
    );
  });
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
  const linuxJob = jobsMap.get("build-linux");
  const linuxScript = linuxJob === undefined ? "" : jobRunScriptText(linuxJob);
  const hasForbiddenSignedFlag =
    hasForbiddenProbeSigning(signedScript) ||
    /--allow-(?:adhoc|non-root)-for-tests\b/.test(signedScript);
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
            run.includes('delete-keychain "$BUILD_KC"') &&
            run.includes('delete-keychain "$SIBLING_KC"') &&
            run.includes("rm -f") &&
            run.includes("$SIGNING_P12") &&
            run.includes("$NOTARY_P8")
          );
        }),
    ],
    [
      "live-sibling-proof",
      signedScript.includes(`${proofScriptCall} setup\n`) &&
        signedScript.includes(`${proofScriptCall} provision\n`) &&
        signedScript.includes(`${proofScriptCall} verify -25293`),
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
    [
      "keychain-import-repair",
      signedScript.includes("if ! security import") &&
        signedScript.includes(
          "Failed importing Developer ID PKCS#12 bundle. Repair:",
        ),
    ],
    [
      "identity-exact-one",
      !signedScript.includes("head -n 1") &&
        signedScript.includes(
          'if [ "${#matching_identities[@]}" -ne 1 ]; then',
        ) &&
        signedScript.includes("Repair: verify APPLE_DEVELOPER_ID_P12_BASE64"),
    ],
    ["no-probe-signing", !hasForbiddenSignedFlag],
    [
      "macos-installer-smoke",
      runsHostInstallerCheck(signedScript, "darwin-arm64"),
    ],
    [
      "linux-installer-smoke",
      runsHostInstallerCheck(linuxScript, '"$PLATFORM"'),
    ],
  ]);
}

export function verifyReleaseWorkflow(
  yamlText: string,
): readonly PolicyFinding[] {
  const parsed = parseWorkflowDocument(yamlText);
  if (!parsed.ok) return [finding("yaml-syntax", parsed.detail)];
  const jobsMap = new Map(parsed.jobs);
  return [
    ...checkActionPins(parsed.jobs),
    ...checkValidateJob(jobsMap),
    ...checkSecretScoping(parsed.document, parsed.jobs),
    ...checkPermissionsAndAttestation(parsed.jobs),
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
  const allRuns = parsed.jobs
    .map(([, job]) => jobRunScriptText(job))
    .join("\n");
  return failedChecks([
    ["keychain-import-aggregate", hasAggregatePkcs12Import(allRuns)],
  ]);
}
