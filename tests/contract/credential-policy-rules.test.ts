import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import { readOnePasswordSecretReference } from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  sha256Hex,
  writeFixtureChild,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

async function expectBothPolicyInvalid(
  built: ReturnType<typeof testBuild>,
  programPath: string,
): Promise<void> {
  const checkResult = await runInProcess(
    built.contract,
    built.setup,
  )(["check", "--json"]);
  expect(checkResult).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
    },
  });
  const execResult = await runInProcess(
    built.contract,
    built.setup,
  )(["exec", "--label", "strict-rule", "--program", programPath, "--json"]);
  expect(execResult).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
    },
  });
}

describe("credential policy rule and reference validation (spec check 6)", () => {
  test("credential policy rejects unknown keys, rule/reference faults, timeout bounds, and denied env names/prefixes for both check and exec", async () => {
    const root = testFolder("ac4-policy-rules-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `ops_host_${randomBytes(8).toString("hex")}\n`, {
        mode: 0o600,
      });
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
      });
      const vaultId = makeFixtureId("a");
      const otherVaultId = makeFixtureId("z");
      const itemId = makeFixtureId("b");
      const opRef = makeFixtureOpReference("a", "b", "credential");

      const baseScope = {
        adapter: "service-account",
        vaultId,
        tokenSource: { kind: "host-secret-file", path: tokenPath },
      };
      const baseRule = {
        label: "strict-rule",
        name: "Strict rule",
        scope: "fixture-scope",
        reference: opRef,
        program: childPath,
        args: [],
        cwd: workingFolder,
        delivery: { kind: "stdin" },
      };

      const validPolicyPath = writePolicyFile(
        join(root, "valid-policy-dir"),
        "policy.json",
        { scopes: { "fixture-scope": baseScope }, rules: [baseRule] },
      );
      const validBuilt = testBuild({
        policyPath: validPolicyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
      });
      const validCheck = await runInProcess(
        validBuilt.contract,
        validBuilt.setup,
      )(["check", "--json"]);
      expect(validCheck).toMatchObject({ kind: "envelope", exitCode: 0 });

      const deniedEnvVars = [
        "PATH",
        "HOME",
        "LANG",
        "SHELL",
        "IFS",
        "ENV",
        "BASH_ENV",
        "TMPDIR",
        "LC_ALL",
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "NODE_OPTIONS",
        "BUN_OPTIONS",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "lowercase_var",
      ];

      const malformedReferences = [
        `op://${otherVaultId}/${itemId}/credential`,
        `op://vault-name/${itemId}/credential`,
        `op://${vaultId}/item-name/credential`,
        `op://${vaultId}/${itemId}/credential?x=1`,
        `op://${vaultId}/${itemId}/credential#frag`,
        `op://${vaultId}/${itemId}/..`,
        `op://${vaultId}/${itemId}/a..b`,
        `op://${vaultId}/${itemId}/`,
        `op://${vaultId}//credential`,
        `op://${vaultId}/${itemId}/bad\x01field`,
      ];

      const invalidPolicies: readonly Record<string, unknown>[] = [
        {
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, timeoutMS: 1000 }],
        },
        {
          extraRoot: true,
          scopes: { "fixture-scope": baseScope },
          rules: [baseRule],
        },
        {
          scopes: { "fixture-scope": { ...baseScope, extraScope: true } },
          rules: [baseRule],
        },
        {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId,
              tokenSource: {
                kind: "host-secret-file",
                path: tokenPath,
                extraToken: true,
              },
            },
          },
          rules: [baseRule],
        },
        {
          scopes: { "fixture-scope": baseScope },
          rules: [
            {
              ...baseRule,
              delivery: { kind: "stdin", extraDelivery: true },
            },
          ],
        },
        {
          scopes: { "fixture-scope": baseScope },
          rules: [baseRule, { ...baseRule, name: "Duplicate label" }],
        },
        {
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, name: "   " }],
        },
        {
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, program: "relative/program" }],
        },
        {
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, timeoutMs: 0 }],
        },
        {
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, timeoutMs: 999 }],
        },
        {
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, timeoutMs: 600_001 }],
        },
        ...malformedReferences.map((reference) => ({
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, reference }],
        })),
        ...deniedEnvVars.map((variable) => ({
          scopes: { "fixture-scope": baseScope },
          rules: [{ ...baseRule, delivery: { kind: "env", variable } }],
        })),
      ];

      for (let index = 0; index < invalidPolicies.length; index += 1) {
        const policyPath = writePolicyFile(
          join(root, `policy-dir-${String(index)}`),
          "policy.json",
          invalidPolicies[index],
        );
        const built = testBuild({
          policyPath,
          stateRoot,
          opPath: join(root, "unused-op"),
          opSha256: "0".repeat(64),
          userHome,
        });
        await expectBothPolicyInvalid(built, childPath);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 6 NC: planted validator accepting vault or item name diverges from real readOnePasswordSecretReference guard", () => {
    const vaultId = makeFixtureId("a");
    const itemId = makeFixtureId("b");
    const vaultByName = `op://MyVault/${itemId}/credential`;
    const itemByName = `op://${vaultId}/MyItem/credential`;

    expect(readOnePasswordSecretReference(vaultByName)).toBeUndefined();
    expect(readOnePasswordSecretReference(itemByName)).toBeUndefined();

    const plantedVaultNameValidator = (raw: string): boolean =>
      /^op:\/\/[^/]+\/[a-z2-7]{26}\/[^/]+$/.test(raw);
    const plantedItemNameValidator = (raw: string): boolean =>
      /^op:\/\/[a-z2-7]{26}\/[^/]+\/[^/]+$/.test(raw);

    expect(plantedVaultNameValidator(vaultByName)).toBe(true);
    expect(plantedItemNameValidator(itemByName)).toBe(true);
  });
});
