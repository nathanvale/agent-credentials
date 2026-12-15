import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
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

describe("credential policy host launch and macOS letter-case contracts", () => {
  test("non-executable approved program returns DOMAIN_CREDENTIALS_UNAVAILABLE rather than DOMAIN_CREDENTIALS_TIMED_OUT", async () => {
    const root = testFolder("ac4-nonexec-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const nonExecProgram = join(root, "not-executable-program");
      writeFileSync(nonExecProgram, "#!/bin/sh\nexit 0\n", { mode: 0o600 });
      chmodSync(nonExecProgram, 0o600);

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "nonexec-program",
              name: "Non-executable program",
              program: nonExecProgram,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/nonexec" },
              ],
            },
          ],
        },
      );

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
        ...rootChainHostForPolicy(policyPath),
        inMemorySecrets: new Map([["memory://mem-scope/nonexec", "val"]]),
      });

      const result = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "nonexec-program",
        "--program",
        nonExecProgram,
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

  test.skipIf(process.platform !== "darwin")(
    "macOS spec check 6: letter-case variant paths fail realpath custody check individually for policy file, token file, working folder, and program",
    async () => {
      const root = testFolder("ac4-case-");
      try {
        const userHome = join(root, "home");
        const workingFolder = join(root, "work");
        const stateRoot = join(root, "state");
        mkdirSync(userHome, { recursive: true, mode: 0o700 });
        mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
        const tokenPath = join(root, "sa-token");
        writeFileSync(tokenPath, "tok-case\n", { mode: 0o600 });
        chmodSync(tokenPath, 0o600);
        const childPath = writeFixtureChild(root, {
          secretSha256: sha256Hex("unused"),
          args: [],
          workingFolder,
          home: userHome,
          fileName: "fixture-child.ts",
        });
        const vaultId = makeFixtureId("a");
        const opRef = makeFixtureOpReference("a", "b", "credential");
        const basePolicy = {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId,
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "strict-rule",
              name: "Strict rule",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [{ scope: "fixture-scope", reference: opRef }],
            },
          ],
        };

        const policyDir = join(root, "policy-dir");
        writePolicyFile(policyDir, "policy.json", basePolicy);
        const tokenCasePolicy = writePolicyFile(
          join(root, "token-case-policy"),
          "policy.json",
          {
            ...basePolicy,
            scopes: {
              "fixture-scope": {
                adapter: "service-account",
                vaultId,
                tokenSource: {
                  kind: "host-secret-file",
                  path: join(root, "SA-TOKEN"),
                },
              },
            },
          },
        );
        const workCasePolicy = writePolicyFile(
          join(root, "work-case-policy"),
          "policy.json",
          {
            ...basePolicy,
            rules: [{ ...basePolicy.rules[0], cwd: join(root, "WORK") }],
          },
        );
        const programCasePath = join(root, "FIXTURE-CHILD.ts");
        const programCasePolicy = writePolicyFile(
          join(root, "program-case-policy"),
          "policy.json",
          {
            ...basePolicy,
            rules: [{ ...basePolicy.rules[0], program: programCasePath }],
          },
        );
        for (const [policyPath, targetProgram] of [
          [join(policyDir, "POLICY.json"), childPath],
          [tokenCasePolicy, childPath],
          [workCasePolicy, childPath],
          [programCasePolicy, programCasePath],
        ] as const) {
          await expectBothPolicyInvalid(
            testBuild({
              policyPath,
              stateRoot,
              opPath: join(root, "unused-op"),
              opSha256: "0".repeat(64),
              userHome,
              ...rootChainHostForPolicy(policyPath),
            }),
            targetProgram,
          );
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );
});
