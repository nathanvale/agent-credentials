import { describe, expect, test } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import {
  matchAccessRule,
  readCredentialPolicy,
} from "../../src/policy/credential-policy.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import {
  readAbsolutePath,
  readSecretLabel,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("credentials exec refusal contracts (spec check 2)", () => {
  test("spec check 2: unknown label, swapped rule/program, /bin/cat, mutated args, and malformed labels return DOMAIN_CREDENTIALS_UNAPPROVED with obtain-approval and zero adapter calls", async () => {
    const root = testFolder("ac4-check2-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-check2\n", { mode: 0o600 });
      const recordFile = join(root, "op-record.jsonl");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "secret-never-read",
      });

      const childA = writeFixtureChild(root, {
        secretSha256: sha256Hex("secret-never-read"),
        args: ["--one", "two"],
        workingFolder,
        home: userHome,
        fileName: "child-a.ts",
      });
      const childB = writeFixtureChild(root, {
        secretSha256: sha256Hex("secret-never-read"),
        args: ["--other"],
        workingFolder,
        home: userHome,
        fileName: "child-b.ts",
      });

      const vaultId = makeFixtureId("a");
      const opRef = makeFixtureOpReference("a", "b", "credential");
      let inMemoryReads = 0;

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "op-scope": {
              adapter: "service-account",
              vaultId,
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
            "mem-scope": { adapter: "in-memory-test" },
          },
          rules: [
            {
              label: "rule-a",
              name: "Rule A",
              scope: "op-scope",
              reference: opRef,
              program: childA,
              args: ["--one", "two"],
              cwd: workingFolder,
            },
            {
              label: "rule-b",
              name: "Rule B",
              scope: "mem-scope",
              reference: "memory://mem-scope/item-b",
              program: childB,
              args: ["--other"],
              cwd: workingFolder,
            },
          ],
        },
      );

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        inMemorySecrets: new Map([
          ["memory://mem-scope/item-b", "secret-never-read"],
        ]),
        onInMemoryRead: () => {
          inMemoryReads += 1;
        },
      });

      const refusalInvocations: readonly (readonly string[])[] = [
        ["exec", "--label", "unknown-label", "--program", childA, "--json"],
        [
          "exec",
          "--label",
          "rule-b",
          "--program",
          childA,
          "--arg",
          "--one",
          "--arg",
          "two",
          "--json",
        ],
        [
          "exec",
          "--label",
          "rule-a",
          "--program",
          join("/", "bin", "cat"),
          "--arg",
          "--one",
          "--arg",
          "two",
          "--json",
        ],
        [
          "exec",
          "--label",
          "rule-a",
          "--program",
          childA,
          "--arg",
          "--one",
          "--arg",
          "two",
          "--arg",
          "extra",
          "--json",
        ],
        [
          "exec",
          "--label",
          "rule-a",
          "--program",
          childA,
          "--arg",
          "--one",
          "--json",
        ],
        [
          "exec",
          "--label",
          "rule-a",
          "--program",
          childA,
          "--arg",
          "--one",
          "--arg",
          "changed",
          "--json",
        ],
        [
          "exec",
          "--label",
          "rule-a",
          "--program",
          childA,
          "--arg",
          "two",
          "--arg",
          "--one",
          "--json",
        ],
        ["exec", "--label", "UpperCase", "--program", childA, "--json"],
        ["exec", "--label", "bad/slash", "--program", childA, "--json"],
        ["exec", "--label", "bad\x01ctrl", "--program", childA, "--json"],
        ["exec", "--label", "a".repeat(65), "--program", childA, "--json"],
        ["exec", "--label", opRef, "--program", childA, "--json"],
      ];

      for (const argv of refusalInvocations) {
        const result = await runInProcess(built.contract, built.setup)(argv);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: {
              commandIdentity: "credentials.exec",
              causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
            },
          },
        });
        expect(JSON.stringify(result)).toContain("obtain-approval");
      }

      expect(readOpRecords(recordFile)).toEqual([]);
      expect(inMemoryReads).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 2 NC: planted label-and-program-only matcher fails the argument-order guard while real matchAccessRule refuses", () => {
    const root = testFolder("ac4-check2-nc-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("unused"),
        args: ["--one", "two"],
        workingFolder,
        home: userHome,
      });
      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "rule-a",
              name: "Rule A",
              scope: "mem-scope",
              reference: "memory://mem-scope/item-a",
              program: childPath,
              args: ["--one", "two"],
              cwd: workingFolder,
            },
          ],
        },
      );
      const absolutePolicy = readAbsolutePath(policyPath);
      const label = readSecretLabel("rule-a");
      expect(absolutePolicy).toBeDefined();
      expect(label).toBeDefined();
      if (absolutePolicy === undefined || label === undefined) return;

      const adapter = buildInMemoryTestAdapter(new Map());
      const loaded = readCredentialPolicy(
        absolutePolicy,
        new Map([[adapter.name, adapter]]),
        buildHostSeam().uid,
      );
      expect(loaded.ok).toBe(true);
      if (!loaded.ok) return;

      const plantedMatcher = (
        candidateLabel: string,
        candidateProgram: string,
      ): boolean =>
        loaded.policy.rules.some(
          (rule) =>
            rule.label.value === candidateLabel &&
            rule.program.value === candidateProgram,
        );

      expect(plantedMatcher("rule-a", childPath)).toBe(true);
      expect(
        matchAccessRule(loaded.policy, label, childPath, ["two", "--one"]),
      ).toBeUndefined();
      expect(
        matchAccessRule(loaded.policy, label, childPath, ["--one", "two"]),
      ).toBeDefined();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
