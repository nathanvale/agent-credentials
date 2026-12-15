import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { contractFor, runInProcess } from "agent-cli-kernel";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { testBuild } from "../../src/builds/test.ts";
import { buildPendingCommand } from "../../src/execution/pending.ts";
import { ruleDigest } from "../../src/policy/rules.ts";
import {
  credentialCauses,
  credentialsCliName,
} from "../../src/shared/credential-causes.ts";
import { ReadOnceSecret } from "../../src/shared/read-once-secret.ts";
import {
  type OnePasswordId,
  readMilliseconds,
  readOnePasswordId,
  readSafeEnvVarName,
  readSecretLabel,
} from "../../src/shared/secret-references.ts";
import {
  expectAdapterVerificationRefusal,
  independentRuleDigestOracle,
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("credentials pending, journal, discovery, and design contract", () => {
  test("spec check 8 (case 1): independent stateAddon reader observes facts { adapter, scope, rule }, and unwritable state root refuses with zero readSecret calls", async () => {
    const root = testFolder("ac3-check8-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

      const secretValue = "audit-secret";
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: [],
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
              label: "audited-rule",
              name: "Audited rule",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/audit" },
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
        inMemorySecrets: new Map([["memory://mem-scope/audit", secretValue]]),
      });

      const pendingEmpty = await runInProcess(
        built.contract,
        built.setup,
      )(["pending", "--json"]);
      expect(pendingEmpty).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            commandIdentity: "credentials.pending",
            causeCode: "SUCCESS_UNCHANGED",
            data: { cases: [] },
          },
        },
      });

      const execResult = await runInProcess(
        built.contract,
        built.setup,
      )(["exec", "--label", "audited-rule", "--program", childPath, "--json"]);
      expect(execResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });

      const expectedDigest = independentRuleDigestOracle({
        label: "audited-rule",
        name: "Audited rule",
        program: childPath,
        args: [],
        cwd: workingFolder,
        timeoutMs: 60_000,
        secrets: [
          {
            scope: "mem-scope",
            reference: "memory://mem-scope/audit",
            delivery: { kind: "stdin" },
          },
        ],
      });

      const freshReader = stateAddon({
        root: stateRoot,
        report: "credentials.pending",
      });
      const rawOperationId: unknown =
        execResult.kind === "envelope" &&
        typeof execResult.envelope.result.data === "object" &&
        execResult.envelope.result.data !== null &&
        !Array.isArray(execResult.envelope.result.data)
          ? Object.entries(execResult.envelope.result.data).find(
              ([key]) => key === "operationId",
            )?.[1]
          : undefined;
      const operationId =
        typeof rawOperationId === "string" ? rawOperationId : "";
      expect(operationId).not.toBe("");
      const history = await freshReader.history(operationId);
      expect(history.ok).toBe(true);
      if (history.ok) {
        expect(history.history.facts).toEqual({
          adapter: "in-memory-test",
          scope: "mem-scope",
          rule: expectedDigest,
        });
      }

      const blockingFile = join(root, "not-a-folder");
      writeFileSync(blockingFile, "file");
      let readCalls = 0;
      const unwritableBuilt = testBuild({
        policyPath,
        stateRoot: join(blockingFile, "state"),
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
        ...rootChainHostForPolicy(policyPath),
        inMemorySecrets: new Map([["memory://mem-scope/audit", secretValue]]),
        onInMemoryRead: () => {
          readCalls += 1;
        },
      });

      const refused = await runInProcess(
        unwritableBuilt.contract,
        unwritableBuilt.setup,
      )(["exec", "--label", "audited-rule", "--program", childPath, "--json"]);
      expect(refused).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" } },
      });
      expect(readCalls).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("help and discovery describe check, exec, pending, and every station including _HELD and _UNRESOLVED", async () => {
    const root = testFolder("ac3-discover-");
    try {
      const built = testBuild({
        policyPath: join(root, "policy.json"),
        stateRoot: join(root, "state"),
        opPath: join(root, "op"),
        opSha256: "0".repeat(64),
        userHome: root,
      });

      const run = runInProcess(built.contract, built.setup);
      expect(await run(["--help"])).toMatchObject({ exitCode: 0 });
      const discoverResult = await run(["--discover", "--json"]);
      expect(discoverResult).toMatchObject({ exitCode: 0 });
      const discoverJson = JSON.stringify(discoverResult);
      expect(discoverJson).toContain("credentials.check");
      expect(discoverJson).toContain("credentials.exec");
      expect(discoverJson).toContain("credentials.pending");

      const expectedCauses = [
        "DOMAIN_CREDENTIALS_UNAPPROVED",
        "DOMAIN_CREDENTIALS_POLICY_INVALID",
        "DOMAIN_CREDENTIALS_MISSING",
        "DOMAIN_CREDENTIALS_UNAVAILABLE",
        "DOMAIN_CREDENTIALS_CHILD_FAILED",
        "DOMAIN_CREDENTIALS_TIMED_OUT",
        "DOMAIN_CREDENTIALS_HELD",
        "DOMAIN_CREDENTIALS_UNRESOLVED",
      ];
      const discoverAllResult = await run(["--discover-all", "--json"]);
      expect(discoverAllResult).toMatchObject({ exitCode: 0 });
      const discoverAllJson = JSON.stringify(discoverAllResult);
      expect(discoverAllJson).toContain("credentials.check");
      expect(discoverAllJson).toContain("credentials.exec");
      expect(discoverAllJson).toContain("credentials.pending");
      for (const cause of expectedCauses) {
        expect(discoverAllJson).toContain(cause);
      }

      const checkHelp = await run(["check", "--help", "--json"]);
      expect(checkHelp).toMatchObject({ exitCode: 0 });
      const checkJson = JSON.stringify(checkHelp);
      expect(checkJson).toContain("credentials.check");
      expect(checkJson).toContain("--label");
      expect(checkJson).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
      expect(checkJson).toContain("DOMAIN_CREDENTIALS_UNAPPROVED");
      expect(checkJson).not.toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");

      const execDiscover = await run(["exec", "--help", "--json"]);
      expect(execDiscover).toMatchObject({ exitCode: 0 });
      const execJson = JSON.stringify(execDiscover);
      for (const cause of expectedCauses) {
        expect(execJson).toContain(cause);
      }

      expect(await run(["pending", "--help", "--json"])).toMatchObject({
        exitCode: 0,
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("ReadOnceSecret yields once, clears #value, throws on second consume, and redacts all representations", () => {
    const secret = new ReadOnceSecret("top-secret-bytes");
    expect(secret.toString()).toBe("[REDACTED]");
    expect(secret.toJSON()).toBe("[REDACTED]");
    expect(String(secret)).toBe("[REDACTED]");
    expect(JSON.stringify(secret)).toBe('"[REDACTED]"');
    expect(Bun.inspect(secret)).toBe("[REDACTED]");
    expect(secret.consume()).toBe("top-secret-bytes");
    expect(() => secret.consume()).toThrow("READ_ONCE_SECRET_CONSUMED");
  });

  test("negative controls: fixture child oracle fails with distinct exit codes on each fault and bad op verifier blocks execution", async () => {
    const root = testFolder("ac3-nc-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });
      mkdirSync(callerFolder, { recursive: true });

      const secretValue = "oracle-secret";
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: ["--one", "two"],
        workingFolder,
        home: userHome,
      });
      const baseEnv = {
        PATH: [join("/", "usr", "bin"), join("/", "bin")].join(":"),
        LANG: "C",
        HOME: userHome,
      };

      expect(
        Bun.spawnSync([childPath, "--one", "two"], {
          cwd: workingFolder,
          env: baseEnv,
          stdin: new TextEncoder().encode("wrong-secret"),
        }).exitCode,
      ).toBe(11);
      expect(
        Bun.spawnSync([childPath, "--one"], {
          cwd: workingFolder,
          env: baseEnv,
          stdin: new TextEncoder().encode(secretValue),
        }).exitCode,
      ).toBe(12);
      expect(
        Bun.spawnSync([childPath, "--one", "two"], {
          cwd: workingFolder,
          env: { ...baseEnv, EXTRA_PLANTED: "1" },
          stdin: new TextEncoder().encode(secretValue),
        }).exitCode,
      ).toBe(13);
      expect(
        Bun.spawnSync([childPath, "--one", "two"], {
          cwd: callerFolder,
          env: baseEnv,
          stdin: new TextEncoder().encode(secretValue),
        }).exitCode,
      ).toBe(14);

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-nc\n", { mode: 0o600 });
      const recordFile = join(root, "op-should-not-run.json");
      const opDouble = writeOpDouble(root, { recordFile, secretValue });
      const policyPath = writePolicyFile(
        join(root, "policy-nc-dir"),
        "policy.json",
        {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("e"),
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "verified-only",
              name: "Requires verified op",
              program: childPath,
              args: ["--one", "two"],
              cwd: workingFolder,
              secrets: [
                {
                  scope: "fixture-scope",
                  reference: makeFixtureOpReference("e", "f", "credential"),
                },
              ],
            },
          ],
        },
      );

      const badVerifierBuilt = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: "f".repeat(64),
        userHome,
        ...rootChainHostForPolicy(policyPath),
      });
      const refused = await runInProcess(
        badVerifierBuilt.contract,
        badVerifierBuilt.setup,
      )([
        "exec",
        "--label",
        "verified-only",
        "--program",
        childPath,
        "--arg",
        "--one",
        "--arg",
        "two",
        "--json",
      ]);
      expectAdapterVerificationRefusal(refused, "service-account");
      expect(existsSync(recordFile)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("pending fails closed with DOMAIN_CREDENTIALS_UNAVAILABLE when state.history fails on an unfinished case", async () => {
    const root = testFolder("ac3-pending-corrupt-");
    try {
      const stateRoot = join(root, "state");
      const realState = stateAddon({
        root: stateRoot,
        report: "credentials.pending",
      });
      const failingHistoryState: ReturnType<typeof stateAddon> = {
        ...realState,
        report: () => ({
          ok: true,
          unfinished: [
            {
              operationId: "op-corrupt-1",
              commandIdentity: "credentials.exec",
              runId: "run-corrupt-1",
              effects: ["program.exec"],
              notNeeded: [],
            },
          ],
        }),
        history: () => Promise.resolve({ ok: false, reason: "corrupt" }),
      };

      const pendingContract = contractFor({
        cli: credentialsCliName,
        causes: credentialCauses,
        installedAddons: ["state", "diagnostics"],
        state: failingHistoryState.descriptor,
        commands: [buildPendingCommand(failingHistoryState)],
      });
      const pendingResult = await runInProcess(pendingContract, {
        emergencyRecord: failingHistoryState.emergencyRecord,
        addons: {
          diagnostics: diagnosticsAddon({
            cli: credentialsCliName,
            environment: {},
          }),
        },
      })(["pending", "--json"]);

      expect(pendingResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            commandIdentity: "credentials.pending",
            causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          },
        },
      });
      if (pendingResult.kind === "envelope") {
        expect(pendingResult.envelope.message).toContain("Repair:");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("property-style: branded guards and canonical RuleDigest invariance hold across generated inputs", () => {
    for (let index = 0; index < 20; index += 1) {
      const validLabel = `label-${String(index)}`;
      expect(readSecretLabel(validLabel)?.value).toBe(validLabel);
      const validId: OnePasswordId | undefined = readOnePasswordId(
        "abcdefghijklmnopqrstuvwxyz234567".slice(index % 6, (index % 6) + 26),
      );
      expect(validId).toBeDefined();
      const validMs = 1_000 + index * 100;
      expect(readMilliseconds(validMs)?.value).toBe(validMs);
      const validEnv = `APP_SECRET_${String(index)}`;
      expect(readSafeEnvVarName(validEnv)?.value).toBe(validEnv);
    }

    for (const badLabel of [
      "",
      "Upper",
      "has/slash",
      "a".repeat(65),
      "bad\x00",
    ]) {
      expect(readSecretLabel(badLabel)).toBeUndefined();
    }
    for (const deniedEnv of [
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
    ]) {
      expect(readSafeEnvVarName(deniedEnv)).toBeUndefined();
    }

    const digestA = ruleDigest({
      label: "alpha",
      name: "Alpha",
      program: "/bin/true",
      args: ["a", "b"],
      cwd: "/work",
      secrets: [
        {
          position: 0,
          scope: "s",
          reference: "memory://s/1",
          delivery: { kind: "stdin" },
        },
      ],
      timeoutMs: 60_000,
    });
    const digestB = ruleDigest({
      timeoutMs: 60_000,
      secrets: [
        {
          delivery: { kind: "stdin" },
          reference: "memory://s/1",
          scope: "s",
          position: 0,
        },
      ],
      cwd: "/work",
      args: ["a", "b"],
      program: "/bin/true",
      name: "Alpha",
      label: "alpha",
    });
    expect(digestA).toBe(digestB);
    expect(digestA).toMatch(/^[0-9a-f]{12}$/);
  });
});
