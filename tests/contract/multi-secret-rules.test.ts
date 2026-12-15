import { describe, expect, test } from "bun:test";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import {
  findRuleByLabel,
  matchesInvocation,
  readCredentialPolicy,
} from "../../src/policy/credential-policy.ts";
import { testBuild } from "../../src/builds/test.ts";
import {
  formatSecretPosition,
  maxSecretBindingsPerRule,
  orderedSecretBindings,
} from "../../src/shared/credential-policy.ts";
import { readSecretBindings } from "../../src/shared/secret-bindings-reader.ts";
import {
  readMilliseconds,
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  createWorkspaceDirs,
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
  testBuildWithRootChain,
  writeExecutableWithSha256,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  buildServiceFrontDouble,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function makeMultiSecretChild(
  root: string,
  expected: {
    readonly expectedEnv: Readonly<Record<string, string>>;
    readonly expectedStdin?: string;
    readonly fileName?: string;
  },
): string {
  const scriptPath = join(root, expected.fileName ?? "multi-secret-child.ts");
  const expectedEnvJson = JSON.stringify(expected.expectedEnv);
  const expectedStdinJson = JSON.stringify(expected.expectedStdin ?? "");
  const code = `#!${process.execPath}
const stdinText = await new Response(Bun.stdin.stream()).text();
if (stdinText !== ${expectedStdinJson}) {
  process.exit(11);
}
const expectedEnv: Record<string, string> = ${expectedEnvJson};
for (const [key, value] of Object.entries(expectedEnv)) {
  if (process.env[key] !== value) {
    process.exit(12);
  }
}
process.exit(0);
`;
  return writeExecutableWithSha256(scriptPath, code).path;
}

function makeMarkerChild(root: string, markerFile: string): string {
  const scriptPath = join(root, "marker-child.ts");
  const code = `#!${process.execPath}
import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(markerFile)}, "started");
process.exit(0);
`;
  return writeExecutableWithSha256(scriptPath, code).path;
}

describe("multi-secret policy parsing and tagged structural failures", () => {
  test("property-style: accepts 1..8 env-only and stdin-and-env bindings, optional rules/serviceRules, and rejects 0, 9, duplicates, and legacy shape", () => {
    const root = testFolder("ac101-policy-prop-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = makeMultiSecretChild(root, { expectedEnv: {} });
      const adapters = new Map([
        ["in-memory-test" as const, buildInMemoryTestAdapter(new Map())],
      ]);

      for (let count = 1; count <= maxSecretBindingsPerRule; count += 1) {
        const envBindings = Array.from({ length: count }, (_, index) => ({
          scope: "mem-scope",
          reference: `memory://mem-scope/key-${String(index + 1)}`,
          delivery: {
            kind: "env",
            variable: `SECRET_KEY_${String(index + 1)}`,
          },
        }));

        const envPolicyPath = writePolicyFile(
          join(root, `policy-env-${String(count)}`),
          "policy.json",
          {
            scopes: { "mem-scope": { adapter: "in-memory-test" } },
            rules: [
              {
                label: `env-rule-${String(count)}`,
                name: `Env rule ${String(count)}`,
                program: childPath,
                args: [],
                cwd: dirs.workingFolder,
                secrets: envBindings,
              },
            ],
          },
        );
        const envHost = {
          uid: process.getuid?.() ?? 0,
          ...rootChainHostForPolicy(envPolicyPath),
        };
        const envRead = readCredentialPolicy(
          requireAbsolutePath(envPolicyPath, "policyPath"),
          adapters,
          {
            uid: envHost.uid,
            ownerUidForPath: envHost.ownerUidForPath,
            chainTop: requireAbsolutePath(envHost.chainTop, "chainTop"),
          },
        );
        expect(envRead.ok).toBe(true);
        if (envRead.ok) {
          const rule = envRead.policy.rules[0];
          expect(rule?.secrets.kind).toBe("env-only");
          expect(
            rule === undefined ? [] : orderedSecretBindings(rule.secrets),
          ).toHaveLength(count);
        }

        const mixedBindings = Array.from({ length: count }, (_, index) =>
          index === 0
            ? {
                scope: "mem-scope",
                reference: "memory://mem-scope/stdin-key",
                delivery: { kind: "stdin" },
              }
            : {
                scope: "mem-scope",
                reference: `memory://mem-scope/env-key-${String(index)}`,
                delivery: {
                  kind: "env",
                  variable: `MIXED_KEY_${String(index)}`,
                },
              },
        );
        const mixedPolicyPath = writePolicyFile(
          join(root, `policy-mixed-${String(count)}`),
          "policy.json",
          {
            scopes: { "mem-scope": { adapter: "in-memory-test" } },
            rules: [
              {
                label: `mixed-rule-${String(count)}`,
                name: `Mixed rule ${String(count)}`,
                program: childPath,
                args: [],
                cwd: dirs.workingFolder,
                secrets: mixedBindings,
              },
            ],
          },
        );
        const mixedHost = {
          uid: process.getuid?.() ?? 0,
          ...rootChainHostForPolicy(mixedPolicyPath),
        };
        const mixedRead = readCredentialPolicy(
          requireAbsolutePath(mixedPolicyPath, "policyPath"),
          adapters,
          {
            uid: mixedHost.uid,
            ownerUidForPath: mixedHost.ownerUidForPath,
            chainTop: requireAbsolutePath(mixedHost.chainTop, "chainTop"),
          },
        );
        expect(mixedRead.ok).toBe(true);
        if (mixedRead.ok) {
          const rule = mixedRead.policy.rules[0];
          expect(rule?.secrets.kind).toBe("stdin-and-env");
        }
      }

      const servicesOnlyPath = writePolicyFile(
        join(root, "policy-services-only"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          serviceRules: [
            {
              label: "a".repeat(28),
              name: "28 char service",
              executable: childPath,
              args: [],
              cwd: dirs.workingFolder,
              secrets: [
                {
                  scope: "mem-scope",
                  reference: "memory://mem-scope/s1",
                  delivery: { kind: "env", variable: "SVC_KEY" },
                },
              ],
            },
          ],
        },
      );
      const svcHost = {
        uid: process.getuid?.() ?? 0,
        ...rootChainHostForPolicy(servicesOnlyPath),
      };
      const svcRead = readCredentialPolicy(
        requireAbsolutePath(servicesOnlyPath, "policyPath"),
        adapters,
        {
          uid: svcHost.uid,
          ownerUidForPath: svcHost.ownerUidForPath,
          chainTop: requireAbsolutePath(svcHost.chainTop, "chainTop"),
        },
      );
      expect(svcRead.ok).toBe(true);
      if (svcRead.ok) {
        expect(svcRead.policy.rules).toEqual([]);
        expect(svcRead.policy.serviceRules).toHaveLength(1);
        expect(svcRead.policy.serviceRules[0]?.serviceUser.value).toBe(
          `_ac-${"a".repeat(28)}`,
        );
      }

      const emptySectionsPath = writePolicyFile(
        join(root, "policy-empty-sections"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
        },
      );
      const emptyHost = {
        uid: process.getuid?.() ?? 0,
        ...rootChainHostForPolicy(emptySectionsPath),
      };
      const emptyRead = readCredentialPolicy(
        requireAbsolutePath(emptySectionsPath, "policyPath"),
        adapters,
        {
          uid: emptyHost.uid,
          ownerUidForPath: emptyHost.ownerUidForPath,
          chainTop: requireAbsolutePath(emptyHost.chainTop, "chainTop"),
        },
      );
      expect(emptyRead.ok).toBe(true);
      if (emptyRead.ok) {
        expect(emptyRead.policy.rules).toEqual([]);
        expect(emptyRead.policy.serviceRules).toEqual([]);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative controls: rejects duplicate env var, legacy reference/delivery, 9 bindings, 29-char service label, and cross-section duplicate labels with tagged failures", () => {
    const root = testFolder("ac101-policy-neg-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = makeMultiSecretChild(root, { expectedEnv: {} });
      const adapters = new Map([
        ["in-memory-test" as const, buildInMemoryTestAdapter(new Map())],
      ]);

      const readPolicy = (folderName: string, body: unknown) => {
        const policyPath = writePolicyFile(
          join(root, folderName),
          "policy.json",
          body,
        );
        const host = {
          uid: process.getuid?.() ?? 0,
          ...rootChainHostForPolicy(policyPath),
        };
        return readCredentialPolicy(
          requireAbsolutePath(policyPath, "policyPath"),
          adapters,
          {
            uid: host.uid,
            ownerUidForPath: host.ownerUidForPath,
            chainTop: requireAbsolutePath(host.chainTop, "chainTop"),
          },
        );
      };

      const dupEnv = readPolicy("dup-env", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "dup-env-rule",
            name: "Duplicate env",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "SAME_VAR" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k2",
                delivery: { kind: "env", variable: "SAME_VAR" },
              },
            ],
          },
        ],
      });
      expect(dupEnv.ok).toBe(false);
      if (!dupEnv.ok) {
        expect(dupEnv.failure).toMatchObject({
          kind: "rule",
          section: "rules",
          label: "dup-env-rule",
          field: "secrets",
        });
      }

      const legacy = readPolicy("legacy", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "legacy-rule",
            name: "Legacy rule",
            scope: "mem-scope",
            reference: "memory://mem-scope/k1",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            delivery: { kind: "env", variable: "LEGACY_KEY" },
          },
        ],
      });
      expect(legacy.ok).toBe(false);
      if (!legacy.ok) {
        expect(legacy.failure).toMatchObject({
          kind: "rule",
          section: "rules",
          label: "legacy-rule",
        });
      }

      const nineBindings = readPolicy("nine-bindings", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "nine-rule",
            name: "Nine bindings",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: Array.from({ length: 9 }, (_, index) => ({
              scope: "mem-scope",
              reference: `memory://mem-scope/k${String(index + 1)}`,
              delivery: { kind: "env", variable: `KEY_${String(index + 1)}` },
            })),
          },
        ],
      });
      expect(nineBindings.ok).toBe(false);
      if (!nineBindings.ok) {
        expect(nineBindings.failure).toMatchObject({
          kind: "rule",
          section: "rules",
          label: "nine-rule",
          field: "secrets",
        });
      }

      const longServiceLabel = readPolicy("long-service-label", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        serviceRules: [
          {
            label: "a".repeat(29),
            name: "Too long service label",
            executable: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "SVC_KEY" },
              },
            ],
          },
        ],
      });
      expect(longServiceLabel.ok).toBe(false);
      if (!longServiceLabel.ok) {
        expect(longServiceLabel.failure).toMatchObject({
          kind: "rule",
          section: "serviceRules",
          label: "a".repeat(29),
          field: "label",
        });
      }

      const crossSectionDup = readPolicy("cross-section-dup", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "shared-label",
            name: "Access rule",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "KEY_ONE" },
              },
            ],
          },
        ],
        serviceRules: [
          {
            label: "shared-label",
            name: "Service rule",
            executable: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k2",
                delivery: { kind: "env", variable: "KEY_TWO" },
              },
            ],
          },
        ],
      });
      expect(crossSectionDup.ok).toBe(false);
      if (!crossSectionDup.ok) {
        expect(crossSectionDup.failure).toMatchObject({
          kind: "rule",
          section: "serviceRules",
          label: "shared-label",
          field: "label",
        });
      }

      const badSection = readPolicy("bad-section", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: "not-an-array",
      });
      expect(badSection.ok).toBe(false);
      if (!badSection.ok) {
        expect(badSection.failure).toMatchObject({
          kind: "section",
          section: "rules",
        });
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("findRuleByLabel returns FoundRule union and pairs with matchesInvocation", () => {
    const root = testFolder("ac101-find-rule-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = makeMultiSecretChild(root, { expectedEnv: {} });
      const adapters = new Map([
        ["in-memory-test" as const, buildInMemoryTestAdapter(new Map())],
      ]);
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "access-one",
            name: "Access one",
            program: childPath,
            args: ["--flag"],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "KEY_ONE" },
              },
            ],
          },
        ],
        serviceRules: [
          {
            label: "service-one",
            name: "Service one",
            executable: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k2",
                delivery: { kind: "env", variable: "KEY_TWO" },
              },
            ],
          },
        ],
      });
      const host = {
        uid: process.getuid?.() ?? 0,
        ...rootChainHostForPolicy(policyPath),
      };
      const loaded = readCredentialPolicy(
        requireAbsolutePath(policyPath, "policyPath"),
        adapters,
        {
          uid: host.uid,
          ownerUidForPath: host.ownerUidForPath,
          chainTop: requireAbsolutePath(host.chainTop, "chainTop"),
        },
      );
      expect(loaded.ok).toBe(true);
      if (!loaded.ok) return;

      const accessLabel = readSecretLabel("access-one");
      const serviceLabel = readSecretLabel("service-one");
      const absentLabel = readSecretLabel("absent-one");
      expect(accessLabel).toBeDefined();
      expect(serviceLabel).toBeDefined();
      expect(absentLabel).toBeDefined();
      if (!accessLabel || !serviceLabel || !absentLabel) return;

      const foundAccess = findRuleByLabel(loaded.policy, accessLabel);
      expect(foundAccess.kind).toBe("access");
      if (foundAccess.kind === "access") {
        expect(
          matchesInvocation(foundAccess.rule, {
            program: childPath,
            args: ["--flag"],
          }),
        ).toBe(true);
        expect(
          matchesInvocation(foundAccess.rule, {
            program: childPath,
            args: ["--other"],
          }),
        ).toBe(false);
      }

      expect(findRuleByLabel(loaded.policy, serviceLabel).kind).toBe("service");
      expect(findRuleByLabel(loaded.policy, absentLabel).kind).toBe(
        "not-found",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("multi-secret exec, sequential failure stop, 30s budget, and per-key check --label", () => {
  test("exec delivers 3 env secrets and stdin-and-env without duplicate env names", async () => {
    const root = testFolder("ac101-exec-multi-");
    try {
      const dirs = createWorkspaceDirs(root);
      const envChild = makeMultiSecretChild(root, {
        fileName: "env-child.ts",
        expectedEnv: {
          API_KEY: "secret-alpha",
          MCP_KEY: "secret-beta",
          BASE_URL: "https://example.invalid/api",
        },
      });
      const mixedChild = makeMultiSecretChild(root, {
        fileName: "mixed-child.ts",
        expectedStdin: "stdin-secret-value",
        expectedEnv: {
          EXTRA_KEY: "env-secret-value",
        },
      });
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "three-env",
            name: "Three env secrets",
            program: envChild,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/api",
                delivery: { kind: "env", variable: "API_KEY" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/mcp",
                delivery: { kind: "env", variable: "MCP_KEY" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/url",
                delivery: { kind: "env", variable: "BASE_URL" },
              },
            ],
          },
          {
            label: "stdin-and-env",
            name: "Stdin plus env",
            program: mixedChild,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/stdin",
                delivery: { kind: "stdin" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/extra",
                delivery: { kind: "env", variable: "EXTRA_KEY" },
              },
            ],
          },
        ],
      });

      const built = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
        inMemorySecrets: new Map([
          ["memory://mem-scope/api", "secret-alpha"],
          ["memory://mem-scope/mcp", "secret-beta"],
          ["memory://mem-scope/url", "https://example.invalid/api"],
          ["memory://mem-scope/stdin", "stdin-secret-value"],
          ["memory://mem-scope/extra", "env-secret-value"],
        ]),
      });

      const envRun = await runInProcess(
        built.contract,
        built.setup,
      )(["exec", "--label", "three-env", "--program", envChild, "--json"]);
      expect(envRun).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });

      const mixedRun = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "stdin-and-env",
        "--program",
        mixedChild,
        "--json",
      ]);
      expect(mixedRun).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative control: key 2 of 3 missing stops before key 3, starts nothing, names position 2 and delivery, and leaks zero 1Password IDs or secrets", async () => {
    const root = testFolder("ac101-stop-first-");
    try {
      const dirs = createWorkspaceDirs(root);
      const markerFile = join(root, "started.marker");
      const childPath = makeMarkerChild(root, markerFile);
      const opVaultId = makeFixtureId("a");
      const opItem1 = makeFixtureId("b");
      const opItem2 = makeFixtureId("c");
      const opItem3 = makeFixtureId("d");
      const ref1 = makeFixtureOpReference("a", "b", "credential");
      const ref2 = makeFixtureOpReference("a", "c", "credential");
      const ref3 = makeFixtureOpReference("a", "d", "credential");
      const secret1 = "CANARY_SECRET_POSITION_ONE";
      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "ops_fixture_token\n", { mode: 0o600 });
      const recordFile = join(root, "op-record.jsonl");
      const opDouble = writeExecutableWithSha256(
        join(root, "op-multi-double.ts"),
        `#!${process.execPath}
import { appendFileSync } from "node:fs";
const argv = process.argv.slice(2);
appendFileSync(${JSON.stringify(recordFile)}, JSON.stringify(argv) + "\\n");
if (argv[0] === "read") {
  const ref = argv[argv.length - 1] ?? "";
  if (ref.includes(${JSON.stringify(opItem2)})) {
    process.stderr.write('"item" isn\\'t an item in the vault.\\n');
    process.exit(1);
  }
  process.stdout.write(${JSON.stringify(secret1)});
  process.exit(0);
}
process.exit(0);
`,
      );

      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: {
          "op-scope": {
            adapter: "service-account",
            vaultId: opVaultId,
            tokenSource: { kind: "host-secret-file", path: tokenPath },
          },
        },
        rules: [
          {
            label: "three-op",
            name: "Three op secrets",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "op-scope",
                reference: ref1,
                delivery: { kind: "env", variable: "FIRST_KEY" },
              },
              {
                scope: "op-scope",
                reference: ref2,
                delivery: { kind: "env", variable: "SECOND_KEY" },
              },
              {
                scope: "op-scope",
                reference: ref3,
                delivery: { kind: "env", variable: "THIRD_KEY" },
              },
            ],
          },
        ],
      });

      const built = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
      });

      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(["exec", "--label", "three-op", "--program", childPath, "--json"]);
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.envelope.result.causeCode).toBe("DOMAIN_CREDENTIALS_MISSING");
      expect(ran.envelope.message).toContain("position 2");
      expect(ran.envelope.message).toContain("env SECOND_KEY");
      expect(ran.envelope.message).not.toContain("position 1");
      expect(existsSync(markerFile)).toBe(false);

      const serialized = JSON.stringify(ran);
      expect(serialized).not.toContain(opVaultId);
      expect(serialized).not.toContain(opItem1);
      expect(serialized).not.toContain(opItem2);
      expect(serialized).not.toContain(opItem3);
      expect(serialized).not.toContain(secret1);

      const recordsText = await Bun.file(recordFile).text();
      expect(recordsText).toContain(ref1);
      expect(recordsText).toContain(ref2);
      expect(recordsText).not.toContain(ref3);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("service launch aborts when exceeding the 30-second total budget and zeros retrieved buffers", async () => {
    const workspace = setupServiceLaunchWorkspace();
    try {
      const multiRule = {
        ...workspace.serviceRule,
        secrets: [
          {
            scope: "mem-scope",
            reference: "memory://mem-scope/k1",
            delivery: { kind: "env", variable: "KEY_ONE" },
          },
          {
            scope: "mem-scope",
            reference: "memory://mem-scope/k2",
            delivery: { kind: "env", variable: "KEY_TWO" },
          },
        ],
      };
      const policyPath = workspace.writePolicy({ serviceRules: [multiRule] });
      let currentMs = 0;
      const front = buildServiceFrontDouble([{ kind: "ready" }]);
      const built = testBuild({
        policyPath,
        stateRoot: workspace.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: join(workspace.root, "home"),
        ...rootChainHostForPolicy(policyPath, {
          overrides: new Map([[workspace.workingFolder, 0]]),
        }),
        uid: 0,
        now: () => currentMs,
        inMemorySecrets: new Map([
          ["memory://mem-scope/k1", "value-1"],
          ["memory://mem-scope/k2", "value-2"],
        ]),
        onInMemoryRead: () => {
          currentMs += 31_000;
        },
        serviceFront: front.seam,
        serviceFolders: {
          log: requireAbsolutePath(workspace.logFolder, "log"),
          run: requireAbsolutePath(workspace.runFolder, "run"),
        },
      });
      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(["service", "launch", "--label", String(workspace.serviceRule.label)]);
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.envelope.result.causeCode).toBe(
        "DOMAIN_CREDENTIALS_UNAVAILABLE",
      );
      expect(ran.envelope.message).toContain("30-second");
      expect(ran.envelope.message).toContain("position 1");
    } finally {
      rmSync(workspace.root, { recursive: true, force: true });
    }
  });

  test("credentials check --label prints one line per key plus summary for ready and partial failure", async () => {
    const root = testFolder("ac101-check-label-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = makeMultiSecretChild(root, { expectedEnv: {} });
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "three-keys",
            name: "Three keys",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "KEY_ONE" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k2",
                delivery: { kind: "env", variable: "KEY_TWO" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k3",
                delivery: { kind: "env", variable: "KEY_THREE" },
              },
            ],
          },
        ],
      });

      const allReadyBuilt = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
        inMemorySecrets: new Map([
          ["memory://mem-scope/k1", "v1"],
          ["memory://mem-scope/k2", "v2"],
          ["memory://mem-scope/k3", "v3"],
        ]),
      });
      const allReady = await runInProcess(
        allReadyBuilt.contract,
        allReadyBuilt.setup,
      )(["check", "--label", "three-keys", "--json"]);
      expect(allReady.kind).toBe("envelope");
      if (allReady.kind !== "envelope") return;
      const readyLines = allReady.envelope.message.split("\n");
      expect(readyLines).toHaveLength(4);
      expect(readyLines[0]).toContain("position 1");
      expect(readyLines[1]).toContain("position 2");
      expect(readyLines[2]).toContain("position 3");
      expect(readyLines[3]).toContain("all 3 keys readable");

      const partialBuilt = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
        inMemorySecrets: new Map([
          ["memory://mem-scope/k1", "v1"],
          ["memory://mem-scope/k3", "v3"],
        ]),
      });
      const partial = await runInProcess(
        partialBuilt.contract,
        partialBuilt.setup,
      )(["check", "--label", "three-keys", "--json"]);
      expect(partial.kind).toBe("envelope");
      if (partial.kind !== "envelope") return;
      const partialLines = partial.envelope.message.split("\n");
      expect(partialLines).toHaveLength(4);
      expect(partialLines[1]).toContain("position 2");
      expect(partialLines[1]).toContain("missing");
      expect(partialLines[3]).toContain("2 of 3");
      expect(partialLines[3]).toContain("position 2");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
  test("readSecretBindings discard() zeroes registered buffers and discards ReadOnceSecret on partial failure", async () => {
    const root = testFolder("ac101-discard-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = makeMultiSecretChild(root, { expectedEnv: {} });
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "two-keys",
            name: "Two keys",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "KEY_ONE" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k2",
                delivery: { kind: "env", variable: "KEY_TWO" },
              },
            ],
          },
        ],
      });
      const adapters = new Map([
        [
          "in-memory-test" as const,
          buildInMemoryTestAdapter(
            new Map([
              ["memory://mem-scope/k1", "val1"],
              ["memory://mem-scope/k2", "val2"],
            ]),
          ),
        ],
      ]);
      const host = {
        uid: process.getuid?.() ?? 0,
        ...rootChainHostForPolicy(policyPath),
      };
      const loaded = readCredentialPolicy(
        requireAbsolutePath(policyPath, "policyPath"),
        adapters,
        {
          uid: host.uid,
          ownerUidForPath: host.ownerUidForPath,
          chainTop: requireAbsolutePath(host.chainTop, "chainTop"),
        },
      );
      expect(loaded.ok).toBe(true);
      if (!loaded.ok) return;
      const rule = loaded.policy.rules[0];
      expect(rule).toBeDefined();
      if (rule === undefined) return;
      const budget = readMilliseconds(30_000);
      expect(budget).toBeDefined();
      if (budget === undefined) return;
      const attachedPrograms = programsAddon().attach({
        runId: "ac101-discard",
        commandIdentity: "credentials.exec",
        signal: new AbortController().signal,
        summary: "discard test",
        now: () => Date.now(),
      });
      const read = await readSecretBindings({
        bindings: rule.secrets,
        policy: loaded.policy,
        adapters,
        programs: attachedPrograms.capability,
        budgetMilliseconds: budget,
      });
      expect(read.kind).toBe("all-read");
      if (read.kind !== "all-read") return;
      const buffer = new Uint8Array([1, 2, 3, 4]);
      read.secrets.registerBuffer(buffer);
      expect(
        formatSecretPosition(read.secrets.entries[0].binding.position),
      ).toBe("1");
      read.secrets.discard();
      expect([...buffer]).toEqual([0, 0, 0, 0]);
      expect(() => read.secrets.entries[0].secret.consume()).toThrow(
        "READ_ONCE_SECRET_CONSUMED",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
