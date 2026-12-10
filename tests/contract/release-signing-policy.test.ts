import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  pinnedAppleTeamId,
  pinnedSigningIdentifierPrefix,
} from "../../scripts/release-signing.ts";
import {
  findUncoveredDarwinContractTests,
  homebrewOpDarwinAllowlist,
  isDarwinGatedTestSource,
} from "../support/native-launcher-policy.ts";
import {
  appleSecretNames,
  verifyNativeLauncherWorkflow,
  verifyReleaseWorkflow,
  verifyRules,
} from "../support/release-signing-policy.ts";

const workflowsDir = join(import.meta.dir, "../../.github/workflows");
const releaseWorkflowPath = join(workflowsDir, "release.yml");
const nativeLauncherWorkflowPath = join(workflowsDir, "native-launcher.yml");
const contractTestsDir = join(import.meta.dir, ".");

const expectedAppleTeamId = "6428AK7884";
const expectedSigningPrefix = "com.nathanvale.agent-credentials";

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
      "name: Release\non: push\njobs:\n  broken: 1\n",
      "name: Release\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps: 1\n",
      "name: Release\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - 1\n",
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
    const unpinnedReusableJob = `${baseYaml}\n  reusable-check:\n    uses: owner/repo/.github/workflows/build.yml@main\n`;
    expect(verifyRules(unpinnedReusableJob)).toContain("sha-pinned-action");
    const pinnedReusableJob = `${baseYaml}\n  reusable-check:\n    uses: owner/repo/.github/workflows/build.yml@11d5960a326750d5838078e36cf38b85af677262\n`;
    expect(verifyRules(pinnedReusableJob)).not.toContain("sha-pinned-action");
  });

  test("planted-fault class: rejects every Apple secret referenced outside environment: release", () => {
    const baseYaml = readFileSync(releaseWorkflowPath, "utf8");
    for (const secretName of appleSecretNames) {
      for (const [needle, leak] of [
        [
          "build-macos-adhoc:\n",
          `build-macos-adhoc:\n    env:\n      LEAKED: \${{ secrets.${secretName} }}\n`,
        ],
        ["env:\n", `env:\n  LEAKED: \${{ secrets.${secretName} }}\n`],
      ] as const) {
        const mutated = baseYaml.replace(needle, leak);
        expect(mutated).not.toBe(baseYaml);
        const findings = verifyReleaseWorkflow(mutated);
        expect(
          findings.some(
            (item) =>
              item.rule === "secret-scope" && item.detail.includes(secretName),
          ),
        ).toBe(true);
      }
    }
  });

  test("calibrated negative controls catch each release workflow security regression individually", () => {
    const baseYaml = readFileSync(releaseWorkflowPath, "utf8");
    const tagVersionGuardBlock = `            if [ "$GITHUB_REF_NAME" != "$expected_tag" ]; then
              echo "Tag \${GITHUB_REF_NAME} does not match package.json version \${expected_tag}. Repair: tag a main commit whose package.json version matches the tag." >&2
              exit 1
            fi`;
    const mutations: readonly (readonly [string, string, string])[] = [
      ["validate-fetch-depth", "fetch-depth: 0", "fetch-depth: 1"],
      ["always-cleanup", "if: always()", "if: success()"],
      [
        "always-cleanup",
        'rm -f "$SIGNING_P12" "$NOTARY_P8"',
        'rm -f "$NOTARY_ZIP"',
      ],
      [
        "build-permissions",
        "  build-linux:\n    needs: validate\n    permissions:\n      contents: read",
        "  build-linux:\n    needs: validate\n    permissions:\n      contents: write",
      ],
      [
        "build-permissions",
        "  build-linux:\n    needs: validate\n    permissions:\n      contents: read",
        "  build-linux:\n    needs: validate\n    permissions: write-all",
      ],
      [
        "publish-signed-macos-only",
        "needs.build-macos-signed.result == 'success'",
        "(needs.build-macos-signed.result == 'success' || needs.build-macos-adhoc.result == 'success')",
      ],
      [
        "validate-ancestor",
        "git merge-base --is-ancestor",
        "echo skip-ancestor",
      ],
      [
        "validate-git-env-hygiene",
        "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT",
        "true",
      ],
      [
        "validate-tag-version",
        tagVersionGuardBlock,
        '            echo "$GITHUB_REF_NAME $expected_tag"',
      ],
      [
        "validate-tag-version",
        tagVersionGuardBlock,
        tagVersionGuardBlock.replace("\n              exit 1", ""),
      ],
      ["validate-dispatch-ref", "refs/heads/main", "refs/heads/any"],
      ["publish-tag-gate", " && startsWith(github.ref, 'refs/tags/v')", ""],
      ["publish-tag-gate", " && github.event_name == 'push'", ""],
      ["publish-tag-gate", " && needs.validate.outputs.is_tag == 'true'", ""],
      [
        "publish-tag-gate",
        "needs.validate.outputs.is_tag == 'true'",
        "needs.validate.outputs.is_tag == 'true' || true",
      ],
      [
        "attest-tag-only",
        "    needs: validate\n    if: needs.validate.outputs.use_dev_id != 'true'\n    permissions:\n      contents: read\n    steps:",
        "    needs: validate\n    if: needs.validate.outputs.use_dev_id != 'true'\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
      ],
      ["notary-accepted", '"Accepted"', '"Submitted"'],
      ["keychain-import-least-privilege", "-T /usr/bin/codesign", "-A"],
      ["keychain-import-aggregate", "-t agg -f pkcs12", "-t cert -f pkcs12"],
      [
        "keychain-import-repair",
        'if ! security import "$SIGNING_P12"',
        'security import "$SIGNING_P12"',
      ],
      [
        "identity-exact-one",
        'if [ "${#matching_identities[@]}" -ne 1 ]; then',
        'SIGN_IDENTITY="$(head -n 1)"\n          if [ -z "$SIGN_IDENTITY" ]; then',
      ],
      [
        "no-probe-signing",
        'bun run build:release --out-dir "$BUILD_OUT" --sign "$SIGN_IDENTITY"',
        'bun run build:release --out-dir "$BUILD_OUT" --sign "$SIGN_IDENTITY" --identifier com.nathanvale.agent-credentials',
      ],
      [
        "no-probe-signing",
        '--identifier "${SIGNING_IDENTIFIER_PREFIX}.bin"',
        '--identifier "${SIGNING_IDENTIFIER_PREFIX}"',
      ],
      [
        "no-probe-signing",
        '--identifier "${SIGNING_IDENTIFIER_PREFIX}.provisioner"',
        '--identifier "com.nathanvale.agent-credentials"',
      ],
      [
        "live-sibling-proof",
        join(
          "/",
          "usr",
          "local",
          "libexec",
          "agent-credentials",
          "credentials-provisioner",
        ),
        "unshipped-provisioner",
      ],
      [
        "always-cleanup",
        'security delete-keychain "$SIBLING_KC" || true',
        "true",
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

  test("real .github/workflows/native-launcher.yml imports PKCS#12 aggregate identity", () => {
    const nativeLauncherYaml = readFileSync(nativeLauncherWorkflowPath, "utf8");
    expect(verifyNativeLauncherWorkflow(nativeLauncherYaml)).toEqual([]);
    const mutated = nativeLauncherYaml.replaceAll(
      "-t agg -f pkcs12",
      "-t cert -f pkcs12",
    );
    expect(mutated).not.toBe(nativeLauncherYaml);
    expect(
      verifyNativeLauncherWorkflow(mutated).map((item) => item.rule),
    ).toContain("keychain-import-aggregate");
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
      "host-installer-signing.test.ts",
      "keychain-pipe-release.test.ts",
      "keychain-provisioner.test.ts",
      "launch-shim-refusal.test.ts",
      "native-launcher-pipe.test.ts",
      "native-launcher.test.ts",
      "release-signing.test.ts",
      "trust-anchor.test.ts",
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
    withUnlisted.set(
      "synthetic-inbody-darwin.test.ts",
      'test("x", () => { if (process.platform === "darwin") { expect(1).toBe(1); } });\n',
    );
    withUnlisted.set(
      "synthetic-skip-on-darwin.test.ts",
      'test.skipIf(process.platform === "darwin")("x", () => {});\n',
    );
    expect(
      findUncoveredDarwinContractTests(withUnlisted, nativeLauncherYaml),
    ).toEqual([
      "synthetic-describe-darwin.test.ts",
      "synthetic-inbody-darwin.test.ts",
      "synthetic-skipif-darwin.test.ts",
    ]);

    const commentedOutRunYaml = nativeLauncherYaml.replace(
      "bun run test tests/contract/",
      "# bun run test tests/contract/",
    );
    expect(commentedOutRunYaml).not.toBe(nativeLauncherYaml);
    expect(
      findUncoveredDarwinContractTests(contractFiles, commentedOutRunYaml),
    ).toEqual(detectedDarwinFiles);

    const withCommentAndUbuntu = new Map(contractFiles);
    withCommentAndUbuntu.set(
      "synthetic-comment-only.test.ts",
      'describe.if(process.platform === "darwin")("x", () => {});\n',
    );
    withCommentAndUbuntu.set(
      "synthetic-ubuntu-only.test.ts",
      'describe.if(process.platform === "darwin")("x", () => {});\n',
    );
    const yamlWithCommentAndUbuntu = `${nativeLauncherYaml.replace(
      'mkdir -p "$TMPDIR"',
      'mkdir -p "$TMPDIR"\n          # bun run test tests/contract/synthetic-comment-only.test.ts',
    )}\n  ubuntu-only:\n    runs-on: ubuntu-latest\n    steps:\n      - run: bun run test tests/contract/synthetic-ubuntu-only.test.ts\n`;
    expect(
      findUncoveredDarwinContractTests(
        withCommentAndUbuntu,
        yamlWithCommentAndUbuntu,
      ),
    ).toEqual([
      "synthetic-comment-only.test.ts",
      "synthetic-ubuntu-only.test.ts",
    ]);
  });
});
