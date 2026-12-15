import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import {
  matchInvocation,
  matchRuleLabel,
  readCredentialPolicy,
} from "../../src/policy/credential-policy.ts";
import {
  readRuleSecretBindings,
  secretBindingLimit,
} from "../../src/shared/credential-policy.ts";
import {
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  createWorkspaceDirs,
  rootChainHostForPolicy,
  writeExecutableWithSha256,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function writeNoopChild(root: string): string {
  return writeExecutableWithSha256(
    join(root, "noop-child.ts"),
    `#!${process.execPath}\nprocess.exit(0);\n`,
  ).path;
}

function readPolicyFixture(
  root: string,
  folderName: string,
  body: unknown,
  adapters: Map<"in-memory-test", ReturnType<typeof buildInMemoryTestAdapter>>,
) {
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
}

describe("secret binding policy parsing and tagged structural failures", () => {
  test("property-style: accepts 1..8 env-only and stdin-and-env bindings, optional rules/serviceRules, and 28-char service label", () => {
    const root = testFolder("ac101-policy-prop-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = writeNoopChild(root);
      const adapters = new Map([
        ["in-memory-test" as const, buildInMemoryTestAdapter(new Map())],
      ]);

      for (let count = 1; count <= secretBindingLimit; count += 1) {
        const envBindings = Array.from({ length: count }, (_, index) => ({
          scope: "mem-scope",
          reference: `memory://mem-scope/key-${String(index + 1)}`,
          delivery: {
            kind: "env",
            variable: `SECRET_KEY_${String(index + 1)}`,
          },
        }));

        const envRead = readPolicyFixture(
          root,
          `policy-env-${String(count)}`,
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
          adapters,
        );
        expect(envRead.ok).toBe(true);
        if (envRead.ok) {
          const rule = envRead.policy.rules[0];
          expect(rule?.secrets.kind).toBe("env-only");
          expect(
            rule === undefined ? [] : readRuleSecretBindings(rule.secrets),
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
        const mixedRead = readPolicyFixture(
          root,
          `policy-mixed-${String(count)}`,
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
          adapters,
        );
        expect(mixedRead.ok).toBe(true);
        if (mixedRead.ok) {
          const rule = mixedRead.policy.rules[0];
          expect(rule?.secrets.kind).toBe("stdin-and-env");
        }
      }

      const svcRead = readPolicyFixture(
        root,
        "policy-services-only",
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
        adapters,
      );
      expect(svcRead.ok).toBe(true);
      if (svcRead.ok) {
        expect(svcRead.policy.rules).toEqual([]);
        expect(svcRead.policy.serviceRules).toHaveLength(1);
        expect(svcRead.policy.serviceRules[0]?.serviceUser.value).toBe(
          `_ac-${"a".repeat(28)}`,
        );
      }

      const emptyRead = readPolicyFixture(
        root,
        "policy-empty-sections",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
        },
        adapters,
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

  test("negative controls: rejects duplicate env var, retired reference/delivery, 9 bindings, 29-char service label, and cross-section duplicate labels with tagged failures", () => {
    const root = testFolder("ac101-policy-neg-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = writeNoopChild(root);
      const adapters = new Map([
        ["in-memory-test" as const, buildInMemoryTestAdapter(new Map())],
      ]);

      const readPolicy = (folderName: string, body: unknown) =>
        readPolicyFixture(root, folderName, body, adapters);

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

      const retired = readPolicy("retired", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "retired-rule",
            name: "Retired rule",
            scope: "mem-scope",
            reference: "memory://mem-scope/k1",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            delivery: { kind: "env", variable: "RETIRED_KEY" },
          },
        ],
      });
      expect(retired.ok).toBe(false);
      if (!retired.ok) {
        expect(retired.failure).toMatchObject({
          kind: "rule",
          section: "rules",
          label: "retired-rule",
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

  test("matchRuleLabel returns tagged union and pairs with matchInvocation", () => {
    const root = testFolder("ac101-find-rule-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = writeNoopChild(root);
      const adapters = new Map([
        ["in-memory-test" as const, buildInMemoryTestAdapter(new Map())],
      ]);
      const loaded = readPolicyFixture(
        root,
        "policy",
        {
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
        },
        adapters,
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

      const foundAccess = matchRuleLabel(loaded.policy, accessLabel);
      expect(foundAccess.kind).toBe("access");
      if (foundAccess.kind === "access") {
        expect(
          matchInvocation(foundAccess.rule, {
            program: childPath,
            args: ["--flag"],
          }),
        ).toBe(true);
        expect(
          matchInvocation(foundAccess.rule, {
            program: childPath,
            args: ["--other"],
          }),
        ).toBe(false);
      }

      expect(matchRuleLabel(loaded.policy, serviceLabel).kind).toBe("service");
      expect(matchRuleLabel(loaded.policy, absentLabel).kind).toBe("not-found");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
