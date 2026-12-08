import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureOpReference,
  sha256Hex,
  writeFixtureChild,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("credential policy and launch refusal contracts", () => {
  test("credential policy rejects unknown keys at root, scope, tokenSource, rule (timeoutMS), and delivery boundaries", async () => {
    const root = testFolder("ac3-unknown-keys-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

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
      const opRef = makeFixtureOpReference("a", "b", "credential");

      const baseScope = {
        adapter: "service-account",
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
          scopes: {
            "fixture-scope": { ...baseScope, extraScope: true },
          },
          rules: [baseRule],
        },
        {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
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
      ];

      for (let index = 0; index < invalidPolicies.length; index += 1) {
        const policyPath = join(root, `policy-${String(index)}.json`);
        writeFileSync(policyPath, JSON.stringify(invalidPolicies[index]), {
          mode: 0o600,
        });
        const built = testBuild({
          policyPath,
          stateRoot,
          opPath: join(root, "unused-op"),
          opSha256: "0".repeat(64),
          userHome,
        });
        const result = await runInProcess(
          built.contract,
          built.setup,
        )(["exec", "--label", "strict-rule", "--program", childPath, "--json"]);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
          },
        });
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("missing approved executable returns DOMAIN_CREDENTIALS_UNAVAILABLE rather than DOMAIN_CREDENTIALS_TIMED_OUT", async () => {
    const root = testFolder("ac3-missing-exec-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

      const missingProgram = join(root, "does-not-exist-program");
      const policyPath = join(root, "policy.json");
      writeFileSync(
        policyPath,
        JSON.stringify({
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "missing-program",
              name: "Missing program",
              scope: "mem-scope",
              reference: "memory://mem-scope/missing-exec",
              program: missingProgram,
              args: [],
              cwd: workingFolder,
            },
          ],
        }),
        { mode: 0o600 },
      );

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
        inMemorySecrets: new Map([["memory://mem-scope/missing-exec", "val"]]),
      });

      const result = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "missing-program",
        "--program",
        missingProgram,
        "--json",
      ]);
      expect(result).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
