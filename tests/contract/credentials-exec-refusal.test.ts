import { describe, expect, test } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  rootChainHostForPolicy,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

async function assertExecRefusedUnapproved(
  built: ReturnType<typeof testBuild>,
  argv: readonly string[],
): Promise<void> {
  const result = await runInProcess(built.contract, built.setup)(argv);
  if (
    result.kind !== "envelope" ||
    result.exitCode !== 3 ||
    result.envelope.result.commandIdentity !== "credentials.exec" ||
    result.envelope.result.causeCode !== "DOMAIN_CREDENTIALS_UNAPPROVED"
  ) {
    const detail =
      result.kind === "envelope"
        ? `exit ${String(result.exitCode)}`
        : result.kind;
    throw new Error(
      `Expected DOMAIN_CREDENTIALS_UNAPPROVED refusal, got ${detail}.`,
    );
  }
  expect(JSON.stringify(result)).toContain("obtain-approval");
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
              program: childA,
              args: ["--one", "two"],
              cwd: workingFolder,
              secrets: [{ scope: "op-scope", reference: opRef }],
            },
            {
              label: "rule-b",
              name: "Rule B",
              program: childB,
              args: ["--other"],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/item-b" },
              ],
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
        ...rootChainHostForPolicy(policyPath),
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
      ];

      for (const argv of refusalInvocations) {
        await assertExecRefusedUnapproved(built, argv);
      }

      const malformedLabelInvocations: readonly (readonly string[])[] = [
        ["exec", "--label", "UpperCase", "--program", childA, "--json"],
        ["exec", "--label", "bad/slash", "--program", childA, "--json"],
        ["exec", "--label", "bad\x01ctrl", "--program", childA, "--json"],
        ["exec", "--label", "a".repeat(65), "--program", childA, "--json"],
        ["exec", "--label", opRef, "--program", childA, "--json"],
      ];

      for (const argv of malformedLabelInvocations) {
        const result = await runInProcess(built.contract, built.setup)(argv);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 2,
          envelope: {
            result: {
              commandIdentity: "credentials.exec",
              causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
            },
          },
        });
        expect(JSON.stringify(result)).toContain("pass-valid-label");
      }

      expect(readOpRecords(recordFile)).toEqual([]);
      expect(inMemoryReads).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 2 NC: planted label-and-program-only matcher run through credentials exec fails Check 2 refusal assertions on extra, missing, changed, and swapped args", async () => {
    const root = testFolder("ac4-check2-nc-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-check2-nc\n", { mode: 0o600 });
      const recordFile = join(root, "op-nc-record.jsonl");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "secret-nc-check2",
      });
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("secret-nc-check2"),
        args: ["--one", "two"],
        workingFolder,
        home: userHome,
      });
      const vaultId = makeFixtureId("a");
      const opRef = makeFixtureOpReference("a", "b", "credential");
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
          },
          rules: [
            {
              label: "rule-a",
              name: "Rule A",
              program: childPath,
              args: ["--one", "two"],
              cwd: workingFolder,
              secrets: [{ scope: "op-scope", reference: opRef }],
            },
          ],
        },
      );

      const mutatedArgInvocations: readonly (readonly string[])[] = [
        [
          "exec",
          "--label",
          "rule-a",
          "--program",
          childPath,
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
          childPath,
          "--arg",
          "--one",
          "--json",
        ],
        [
          "exec",
          "--label",
          "rule-a",
          "--program",
          childPath,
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
          childPath,
          "--arg",
          "two",
          "--arg",
          "--one",
          "--json",
        ],
      ];

      const realBuilt = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        ...rootChainHostForPolicy(policyPath),
      });
      for (const argv of mutatedArgInvocations) {
        await assertExecRefusedUnapproved(realBuilt, argv);
      }
      expect(readOpRecords(recordFile)).toEqual([]);

      const plantedBuilt = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        ...rootChainHostForPolicy(policyPath),
        matchAccessRule: (policy, label, program) =>
          policy.rules.find(
            (rule) =>
              rule.label.value === label.value &&
              rule.program.value === program,
          ),
      });
      for (const argv of mutatedArgInvocations) {
        const failure = await captureFailureMessage(() =>
          assertExecRefusedUnapproved(plantedBuilt, argv),
        );
        expect(failure).toContain("DOMAIN_CREDENTIALS_UNAPPROVED");
      }
      expect(readOpRecords(recordFile)).toHaveLength(
        mutatedArgInvocations.length,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
