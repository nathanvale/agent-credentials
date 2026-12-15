import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import { readSecretReference } from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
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
  if (
    checkResult.kind !== "envelope" ||
    checkResult.exitCode !== 3 ||
    checkResult.envelope.result.causeCode !==
      "DOMAIN_CREDENTIALS_POLICY_INVALID"
  ) {
    const detail =
      checkResult.kind === "envelope"
        ? `exit ${String(checkResult.exitCode)}`
        : checkResult.kind;
    throw new Error(
      `Expected check DOMAIN_CREDENTIALS_POLICY_INVALID refusal, got ${detail}.`,
    );
  }
  const execResult = await runInProcess(
    built.contract,
    built.setup,
  )(["exec", "--label", "strict-rule", "--program", programPath, "--json"]);
  if (
    execResult.kind !== "envelope" ||
    execResult.exitCode !== 3 ||
    execResult.envelope.result.causeCode !== "DOMAIN_CREDENTIALS_POLICY_INVALID"
  ) {
    const detail =
      execResult.kind === "envelope"
        ? `exit ${String(execResult.exitCode)}`
        : execResult.kind;
    throw new Error(
      `Expected exec DOMAIN_CREDENTIALS_POLICY_INVALID refusal, got ${detail}.`,
    );
  }
}

async function captureFailureMessage(
  work: () => Promise<void>,
): Promise<string | undefined> {
  try {
    await work();
    return undefined;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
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
        program: childPath,
        args: [],
        cwd: workingFolder,
        secrets: [
          {
            scope: "fixture-scope",
            reference: opRef,
            delivery: { kind: "stdin" },
          },
        ],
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
        ...rootChainHostForPolicy(validPolicyPath),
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

      const opUri = (...segments: readonly string[]): string =>
        ["op:/", ...segments].join("/");
      const malformedReferences = [
        opUri(otherVaultId, itemId, "credential"),
        opUri("vault-name", itemId, "credential"),
        opUri(vaultId, "item-name", "credential"),
        opUri(vaultId, itemId, "credential?x=1"),
        opUri(vaultId, itemId, "credential#frag"),
        opUri(vaultId, itemId, ".."),
        opUri(vaultId, itemId, "a..b"),
        opUri(vaultId, itemId, ""),
        opUri(vaultId, "", "credential"),
        opUri(vaultId, itemId, "bad\x01field"),
        opUri(vaultId, itemId, "f1,label=other"),
        opUri(vaultId, itemId, "f1,other"),
        opUri(vaultId, itemId, "f1=other"),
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
              secrets: [
                {
                  scope: "fixture-scope",
                  reference: opRef,
                  delivery: { kind: "stdin", extraDelivery: true },
                },
              ],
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
          rules: [
            {
              ...baseRule,
              secrets: [
                {
                  scope: "fixture-scope",
                  reference,
                  delivery: { kind: "stdin" },
                },
              ],
            },
          ],
        })),
        ...deniedEnvVars.map((variable) => ({
          scopes: { "fixture-scope": baseScope },
          rules: [
            {
              ...baseRule,
              secrets: [
                {
                  scope: "fixture-scope",
                  reference: opRef,
                  delivery: { kind: "env", variable },
                },
              ],
            },
          ],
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
          ...rootChainHostForPolicy(policyPath),
        });
        await expectBothPolicyInvalid(built, childPath);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 6 NC: planted adapters accepting vault-name or item-name references run through testBuild fail Check 6 policy-invalid assertions", async () => {
    const root = testFolder("ac4-check6-nc-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-check6-nc\n", { mode: 0o600 });
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
      });

      const vaultId = makeFixtureId("a");
      const itemId = makeFixtureId("b");
      const vaultByName = ["op:/", "MyVault", itemId, "credential"].join("/");
      const itemByName = ["op:/", vaultId, "MyItem", "credential"].join("/");

      const baseScope = {
        adapter: "service-account",
        vaultId,
        tokenSource: { kind: "host-secret-file", path: tokenPath },
      };
      const baseRule = {
        label: "strict-rule",
        name: "Strict rule",
        program: childPath,
        args: [],
        cwd: workingFolder,
      };

      const vaultNamePolicyPath = writePolicyFile(
        join(root, "vault-name-policy"),
        "policy.json",
        {
          scopes: { "fixture-scope": baseScope },
          rules: [
            {
              ...baseRule,
              secrets: [{ scope: "fixture-scope", reference: vaultByName }],
            },
          ],
        },
      );
      const itemNamePolicyPath = writePolicyFile(
        join(root, "item-name-policy"),
        "policy.json",
        {
          scopes: { "fixture-scope": baseScope },
          rules: [
            {
              ...baseRule,
              secrets: [{ scope: "fixture-scope", reference: itemByName }],
            },
          ],
        },
      );

      await expectBothPolicyInvalid(
        testBuild({
          policyPath: vaultNamePolicyPath,
          stateRoot,
          opPath: join(root, "unused-op"),
          opSha256: "0".repeat(64),
          userHome,
          ...rootChainHostForPolicy(vaultNamePolicyPath),
        }),
        childPath,
      );
      await expectBothPolicyInvalid(
        testBuild({
          policyPath: itemNamePolicyPath,
          stateRoot,
          opPath: join(root, "unused-op"),
          opSha256: "0".repeat(64),
          userHome,
          ...rootChainHostForPolicy(itemNamePolicyPath),
        }),
        childPath,
      );

      const plantedVaultBuilt = testBuild({
        policyPath: vaultNamePolicyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
        ...rootChainHostForPolicy(vaultNamePolicyPath),
        overrideServiceAccountAdapter: (base) => ({
          ...base,
          validateSecretReference: (reference) =>
            /^op:\/\/[^/]+\/[a-z2-7]{26}\/[^/]+$/.test(reference)
              ? readSecretReference(reference)
              : undefined,
        }),
      });
      const vaultFailure = await captureFailureMessage(() =>
        expectBothPolicyInvalid(plantedVaultBuilt, childPath),
      );
      expect(vaultFailure).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");

      const plantedItemBuilt = testBuild({
        policyPath: itemNamePolicyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
        ...rootChainHostForPolicy(itemNamePolicyPath),
        overrideServiceAccountAdapter: (base) => ({
          ...base,
          validateSecretReference: (reference) =>
            /^op:\/\/[a-z2-7]{26}\/[^/]+\/[^/]+$/.test(reference)
              ? readSecretReference(reference)
              : undefined,
        }),
      });
      const itemFailure = await captureFailureMessage(() =>
        expectBothPolicyInvalid(plantedItemBuilt, childPath),
      );
      expect(itemFailure).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
