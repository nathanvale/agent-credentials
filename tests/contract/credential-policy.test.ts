import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { liveBuild } from "../../src/builds/live.ts";
import { testBuild } from "../../src/builds/test.ts";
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

describe("credential policy filesystem custody and launch refusal contracts (spec check 6)", () => {
  test("spec check 6: filesystem custody refuses symlinked, bad-mode, foreign-owned, git-tree token, and writable paths, plus live-build in-memory refusal", async () => {
    const root = testFolder("ac4-custody-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-custody\n", { mode: 0o600 });
      chmodSync(tokenPath, 0o600);

      const childDir = join(root, "bin-dir");
      mkdirSync(childDir, { recursive: true, mode: 0o700 });
      const childPath = writeFixtureChild(childDir, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
      });

      const vaultId = makeFixtureId("a");
      const opRef = makeFixtureOpReference("a", "b", "credential");
      const validPolicy = {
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
            scope: "fixture-scope",
            reference: opRef,
            program: childPath,
            args: [],
            cwd: workingFolder,
          },
        ],
      };

      const goodPolicyFolder = join(root, "good-policy-dir");
      const goodPolicyPath = writePolicyFile(
        goodPolicyFolder,
        "policy.json",
        validPolicy,
      );

      const goodBuilt = testBuild({
        policyPath: goodPolicyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
      });
      expect(
        await runInProcess(
          goodBuilt.contract,
          goodBuilt.setup,
        )(["check", "--json"]),
      ).toMatchObject({ kind: "envelope", exitCode: 0 });

      const foreignBuilt = testBuild({
        policyPath: goodPolicyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
        uid: 999_999,
      });
      await expectBothPolicyInvalid(foreignBuilt, childPath);

      const policyLinkFolder = join(root, "link-policy-dir");
      mkdirSync(policyLinkFolder, { recursive: true, mode: 0o700 });
      const symlinkedPolicy = join(policyLinkFolder, "policy.json");
      symlinkSync(goodPolicyPath, symlinkedPolicy);
      await expectBothPolicyInvalid(
        testBuild({
          policyPath: symlinkedPolicy,
          stateRoot,
          opPath: join(root, "unused-op"),
          opSha256: "0".repeat(64),
          userHome,
        }),
        childPath,
      );

      for (const badPolicyMode of [0o644, 0o640, 0o660]) {
        const modePolicyPath = writePolicyFile(
          join(root, `policy-mode-${String(badPolicyMode)}`),
          "policy.json",
          validPolicy,
        );
        chmodSync(modePolicyPath, badPolicyMode);
        await expectBothPolicyInvalid(
          testBuild({
            policyPath: modePolicyPath,
            stateRoot,
            opPath: join(root, "unused-op"),
            opSha256: "0".repeat(64),
            userHome,
          }),
          childPath,
        );
      }

      const widePolicyDir = join(root, "wide-policy-dir");
      const wideDirPolicy = writePolicyFile(
        widePolicyDir,
        "policy.json",
        validPolicy,
      );
      chmodSync(widePolicyDir, 0o755);
      await expectBothPolicyInvalid(
        testBuild({
          policyPath: wideDirPolicy,
          stateRoot,
          opPath: join(root, "unused-op"),
          opSha256: "0".repeat(64),
          userHome,
        }),
        childPath,
      );

      const symlinkToken = join(root, "token-symlink");
      symlinkSync(tokenPath, symlinkToken);
      const gitRepoDir = join(root, "git-repo");
      mkdirSync(join(gitRepoDir, ".git"), { recursive: true, mode: 0o700 });
      mkdirSync(join(gitRepoDir, "nested"), { recursive: true, mode: 0o700 });
      const tokenInGit = join(gitRepoDir, "nested", "sa-token");
      writeFileSync(tokenInGit, "tok\n", { mode: 0o600 });
      chmodSync(tokenInGit, 0o600);

      const badModeTokens: string[] = [];
      for (const mode of [0o644, 0o640, 0o660]) {
        const path = join(root, `token-mode-${String(mode)}`);
        writeFileSync(path, "tok\n", { mode });
        chmodSync(path, mode);
        badModeTokens.push(path);
      }

      for (const [index, badToken] of [
        symlinkToken,
        tokenInGit,
        ...badModeTokens,
      ].entries()) {
        const policyPath = writePolicyFile(
          join(root, `bad-token-policy-${String(index)}`),
          "policy.json",
          {
            ...validPolicy,
            scopes: {
              "fixture-scope": {
                adapter: "service-account",
                vaultId,
                tokenSource: { kind: "host-secret-file", path: badToken },
              },
            },
          },
        );
        await expectBothPolicyInvalid(
          testBuild({
            policyPath,
            stateRoot,
            opPath: join(root, "unused-op"),
            opSha256: "0".repeat(64),
            userHome,
          }),
          childPath,
        );
      }

      const absentTokenPolicy = writePolicyFile(
        join(root, "absent-token-policy"),
        "policy.json",
        {
          ...validPolicy,
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId,
              tokenSource: {
                kind: "host-secret-file",
                path: join(root, "does-not-exist-token"),
              },
            },
          },
        },
      );
      const absentTokenBuilt = testBuild({
        policyPath: absentTokenPolicy,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
      });
      const absentTokenCheck = await runInProcess(
        absentTokenBuilt.contract,
        absentTokenBuilt.setup,
      )(["check", "--json"]);
      expect(absentTokenCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [{ scope: "fixture-scope", readiness: "unavailable" }],
            },
          },
        },
      });

      const symlinkedWork = join(root, "work-link");
      symlinkSync(workingFolder, symlinkedWork);
      const badWorkDirs: string[] = [symlinkedWork];
      for (const mode of [0o775, 0o757, 0o1777]) {
        const dir = join(root, `work-mode-${String(mode)}`);
        mkdirSync(dir, { recursive: true, mode });
        chmodSync(dir, mode);
        badWorkDirs.push(dir);
      }
      for (const [index, badWork] of badWorkDirs.entries()) {
        const policyPath = writePolicyFile(
          join(root, `bad-work-policy-${String(index)}`),
          "policy.json",
          {
            ...validPolicy,
            rules: [{ ...validPolicy.rules[0], cwd: badWork }],
          },
        );
        await expectBothPolicyInvalid(
          testBuild({
            policyPath,
            stateRoot,
            opPath: join(root, "unused-op"),
            opSha256: "0".repeat(64),
            userHome,
          }),
          childPath,
        );
      }

      const symlinkedProgram = join(childDir, "child-link");
      symlinkSync(childPath, symlinkedProgram);
      const groupWritableProgram = writeFixtureChild(childDir, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
        fileName: "group-writable-child.ts",
      });
      chmodSync(groupWritableProgram, 0o770);
      const groupWritableParent = join(root, "group-writable-parent");
      mkdirSync(groupWritableParent, { recursive: true, mode: 0o770 });
      chmodSync(groupWritableParent, 0o770);
      const childInWritableParent = writeFixtureChild(groupWritableParent, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
        fileName: "parent-bad-child.ts",
      });

      for (const [index, badProgram] of [
        symlinkedProgram,
        groupWritableProgram,
        childInWritableParent,
      ].entries()) {
        const policyPath = writePolicyFile(
          join(root, `bad-prog-policy-${String(index)}`),
          "policy.json",
          {
            ...validPolicy,
            rules: [{ ...validPolicy.rules[0], program: badProgram }],
          },
        );
        await expectBothPolicyInvalid(
          testBuild({
            policyPath,
            stateRoot,
            opPath: join(root, "unused-op"),
            opSha256: "0".repeat(64),
            userHome,
          }),
          badProgram,
        );
      }

      const liveInMemoryPolicy = writePolicyFile(
        join(root, "live-inmemory-policy"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "strict-rule",
              name: "Forbidden in live build",
              scope: "mem-scope",
              reference: "memory://mem-scope/item",
              program: childPath,
              args: [],
              cwd: workingFolder,
            },
          ],
        },
      );
      const liveBuilt = liveBuild({
        policyPath: liveInMemoryPolicy,
        stateRoot,
      });
      await expectBothPolicyInvalid(liveBuilt, childPath);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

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
              scope: "mem-scope",
              reference: "memory://mem-scope/nonexec",
              program: nonExecProgram,
              args: [],
              cwd: workingFolder,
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
    "macOS spec check 6: letter-case variant path fails realpath custody check",
    async () => {
      const root = testFolder("ac4-case-");
      try {
        const userHome = join(root, "home");
        const workingFolder = join(root, "work");
        const stateRoot = join(root, "state");
        mkdirSync(userHome, { recursive: true, mode: 0o700 });
        mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
        const childPath = writeFixtureChild(root, {
          secretSha256: sha256Hex("unused"),
          args: [],
          workingFolder,
          home: userHome,
        });
        const policyDir = join(root, "policy-dir");
        writePolicyFile(policyDir, "policy.json", {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "strict-rule",
              name: "Strict rule",
              scope: "mem-scope",
              reference: "memory://mem-scope/item",
              program: childPath,
              args: [],
              cwd: workingFolder,
            },
          ],
        });
        const built = testBuild({
          policyPath: join(policyDir, "POLICY.json"),
          stateRoot,
          opPath: join(root, "unused-op"),
          opSha256: "0".repeat(64),
          userHome,
        });
        await expectBothPolicyInvalid(built, childPath);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );
});
