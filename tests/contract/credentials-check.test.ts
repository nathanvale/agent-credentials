import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  sha256Hex,
  testBuildWithRootChain,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function hasPrefixedFlag(argv: readonly string[], flag: string): boolean {
  return argv.some((arg) => arg === flag || arg.startsWith(`${flag}=`));
}

function assertSingleCheckOpRecordSafe(
  rec: ReturnType<typeof readOpRecords>[number],
  callerFolder?: string,
): void {
  if (rec.argv.includes("read")) {
    throw new Error("Disallowed op read command during credentials check.");
  }
  const isAllowedGet =
    (rec.argv[0] === "vault" || rec.argv[0] === "item") &&
    rec.argv[1] === "get";
  if (!isAllowedGet) {
    throw new Error(
      `Unexpected op subcommand during credentials check: ${rec.argv.join(" ")}.`,
    );
  }
  if (rec.cwd !== "/" || rec.cwd === callerFolder) {
    throw new Error(`Unexpected op cwd during credentials check: ${rec.cwd}.`);
  }
  if (hasPrefixedFlag(rec.argv, "--reveal")) {
    throw new Error("Disallowed --reveal flag during credentials check.");
  }
  if (hasPrefixedFlag(rec.argv, "--format")) {
    throw new Error("Disallowed --format flag during credentials check.");
  }
}

function assertCheckOpRecordsSafe(
  records: ReturnType<typeof readOpRecords>,
  callerFolder?: string,
): void {
  if (records.length === 0) {
    throw new Error("Expected at least one op check record.");
  }
  for (const rec of records) {
    assertSingleCheckOpRecordSafe(rec, callerFolder);
  }
}

describe("credentials check contract (spec check 3 and round 4 carried check)", () => {
  test("spec check 3: check and check --label report readiness including ruleless scope, run op from '/' with 4 vars, never call op read or --reveal or --format json, and write no case", async () => {
    const root = testFolder("ac4-check3-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

      const tokenValue = `ops_check_${randomBytes(8).toString("hex")}`;
      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `${tokenValue}\n`, { mode: 0o600 });

      const recordFile = join(root, "op-check-record.jsonl");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "secret-must-never-be-read",
      });

      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
      });

      const vaultA = makeFixtureId("a");
      const vaultB = makeFixtureId("c");
      const itemA = makeFixtureId("b");
      const opRef = makeFixtureOpReference("a", "b", "credential");
      let inMemoryReads = 0;

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "scope-with-rule": {
              adapter: "service-account",
              vaultId: vaultA,
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
            "scope-no-rule": {
              adapter: "service-account",
              vaultId: vaultB,
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
            "mem-scope": { adapter: "in-memory-test" },
          },
          rules: [
            {
              label: "op-label",
              name: "OP label",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [{ scope: "scope-with-rule", reference: opRef }],
            },
            {
              label: "mem-present",
              name: "In-memory present",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/present" },
              ],
            },
            {
              label: "mem-missing",
              name: "In-memory missing",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/absent" },
              ],
            },
          ],
        },
      );

      const built = testBuildWithRootChain({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        callerFolder: () => callerFolder,
        inMemorySecrets: new Map([["memory://mem-scope/present", "val"]]),
        onInMemoryRead: () => {
          inMemoryReads += 1;
        },
      });

      const allScopes = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--json"]);
      expect(allScopes).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            commandIdentity: "credentials.check",
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              scopes: [
                {
                  scope: "scope-with-rule",
                  adapter: "service-account",
                  readiness: "ready",
                },
                {
                  scope: "scope-no-rule",
                  adapter: "service-account",
                  readiness: "ready",
                },
                {
                  scope: "mem-scope",
                  adapter: "in-memory-test",
                  readiness: "ready",
                },
              ],
            },
          },
        },
      });

      const scopeRecords = readOpRecords(recordFile);
      expect(scopeRecords).toHaveLength(2);
      expect(scopeRecords[0]?.argv).toEqual(["vault", "get", vaultA]);
      expect(scopeRecords[1]?.argv).toEqual(["vault", "get", vaultB]);
      assertCheckOpRecordsSafe(scopeRecords, callerFolder);
      for (const rec of scopeRecords) {
        expect(Object.keys(rec.env).sort()).toEqual([
          "HOME",
          "LANG",
          "OP_SERVICE_ACCOUNT_TOKEN",
          "PATH",
        ]);
        expect(rec.env.OP_SERVICE_ACCOUNT_TOKEN).toBe(tokenValue);
      }

      rmSync(recordFile, { force: true });
      const opLabelResult = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--label", "op-label", "--json"]);
      expect(opLabelResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            commandIdentity: "credentials.check",
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              label: "op-label",
              scope: "scope-with-rule",
              adapter: "service-account",
              readiness: "ready",
            },
          },
        },
      });
      expect(JSON.stringify(opLabelResult)).not.toContain(
        "secret-must-never-be-read",
      );

      const labelRecords = readOpRecords(recordFile);
      expect(labelRecords).toHaveLength(1);
      expect(labelRecords[0]?.argv).toEqual([
        "item",
        "get",
        itemA,
        "--vault",
        vaultA,
        "--fields",
        "label=credential",
      ]);
      assertCheckOpRecordsSafe(labelRecords, callerFolder);
      expect(Object.keys(labelRecords[0]?.env ?? {}).sort()).toEqual([
        "HOME",
        "LANG",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "PATH",
      ]);

      const memMissing = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--label", "mem-missing", "--json"]);
      expect(memMissing).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: { label: "mem-missing", readiness: "missing" },
          },
        },
      });

      rmSync(recordFile, { force: true });
      const labelRefusals: readonly (readonly [string, number, string])[] = [
        ["unknown-label", 3, "DOMAIN_CREDENTIALS_UNAPPROVED"],
        ["UpperCase", 2, "USAGE_CREDENTIALS_INVALID_LABEL"],
        ["bad/slash", 2, "USAGE_CREDENTIALS_INVALID_LABEL"],
        ["bad\x01ctrl", 2, "USAGE_CREDENTIALS_INVALID_LABEL"],
        ["a".repeat(65), 2, "USAGE_CREDENTIALS_INVALID_LABEL"],
        [opRef, 2, "USAGE_CREDENTIALS_INVALID_LABEL"],
      ];
      for (const [badLabel, exitCode, causeCode] of labelRefusals) {
        const refused = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--label", badLabel, "--json"]);
        expect(refused).toMatchObject({
          kind: "envelope",
          exitCode,
          envelope: {
            result: { commandIdentity: "credentials.check", causeCode },
          },
        });
      }
      expect(readOpRecords(recordFile)).toEqual([]);
      expect(inMemoryReads).toBe(0);
      expect(existsSync(stateRoot)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 3: changed op double fails verifier as unavailable (exit 0) with zero op calls, and truncated op check reports unavailable", async () => {
    const root = testFolder("ac4-check3-tamper-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-tamper\n", { mode: 0o600 });
      const recordFile = join(root, "op-tamper.jsonl");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "unused",
      });

      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
      });

      const vaultA = makeFixtureId("a");
      const opRef = makeFixtureOpReference("a", "b", "credential");
      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "scope-a": {
              adapter: "service-account",
              vaultId: vaultA,
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "op-label",
              name: "OP label",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [{ scope: "scope-a", reference: opRef }],
            },
          ],
        },
      );

      writeFileSync(opDouble.path, `${opDouble.path}-tampered`, {
        mode: 0o700,
      });

      const tamperedBuilt = testBuildWithRootChain({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
      });

      const scopeResult = await runInProcess(
        tamperedBuilt.contract,
        tamperedBuilt.setup,
      )(["check", "--json"]);
      expect(scopeResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: { scopes: [{ scope: "scope-a", readiness: "unavailable" }] },
          },
        },
      });

      const labelResult = await runInProcess(
        tamperedBuilt.contract,
        tamperedBuilt.setup,
      )(["check", "--label", "op-label", "--json"]);
      expect(labelResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: { data: { label: "op-label", readiness: "unavailable" } },
        },
      });
      expect(readOpRecords(recordFile)).toEqual([]);

      const oversizedOp = writeOpDouble(root, {
        recordFile: join(root, "op-oversized.jsonl"),
        secretValue: "unused",
        mode: "oversized",
        fileName: "op-oversized.ts",
      });
      const oversizedBuilt = testBuildWithRootChain({
        policyPath,
        stateRoot,
        opPath: oversizedOp.path,
        opSha256: oversizedOp.sha256,
        userHome,
      });
      const oversizedCheck = await runInProcess(
        oversizedBuilt.contract,
        oversizedBuilt.setup,
      )(["check", "--label", "op-label", "--json"]);
      expect(oversizedCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: { data: { label: "op-label", readiness: "unavailable" } },
        },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 3 NC: planted checkReference calling op read through credentials check --label fails Check 3 op-double record assertions", async () => {
    const root = testFolder("ac4-check3-nc-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-check3-nc\n", { mode: 0o600 });
      const recordFile = join(root, "nc-record.jsonl");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "nc-secret",
      });
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("unused"),
        args: [],
        workingFolder,
        home: userHome,
      });

      const vaultA = makeFixtureId("a");
      const opRef = makeFixtureOpReference("a", "b", "credential");
      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "scope-a": {
              adapter: "service-account",
              vaultId: vaultA,
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "op-label",
              name: "OP label",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [{ scope: "scope-a", reference: opRef }],
            },
          ],
        },
      );

      const plantedBuilt = testBuildWithRootChain({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        overrideServiceAccountAdapter: (base) => ({
          ...base,
          checkReference: async (reference, scopeSettings, programs) => {
            const read = await base.readSecret(
              reference,
              scopeSettings,
              programs,
            );
            return read.kind === "secret" ? { kind: "ready" } : read;
          },
        }),
      });

      const result = await runInProcess(
        plantedBuilt.contract,
        plantedBuilt.setup,
      )(["check", "--label", "op-label", "--json"]);
      expect(result).toMatchObject({ kind: "envelope", exitCode: 0 });

      const records = readOpRecords(recordFile);
      expect(records).toHaveLength(1);
      expect(records[0]?.argv).toEqual(["read", opRef]);
      expect(() => assertCheckOpRecordsSafe(records)).toThrow(
        "Disallowed op read command during credentials check.",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
