import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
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
              scope: "scope-with-rule",
              reference: opRef,
              program: childPath,
              args: [],
              cwd: workingFolder,
            },
            {
              label: "mem-present",
              name: "In-memory present",
              scope: "mem-scope",
              reference: "memory://mem-scope/present",
              program: childPath,
              args: [],
              cwd: workingFolder,
            },
            {
              label: "mem-missing",
              name: "In-memory missing",
              scope: "mem-scope",
              reference: "memory://mem-scope/absent",
              program: childPath,
              args: [],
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
      for (const rec of scopeRecords) {
        expect(rec.cwd).toBe("/");
        expect(rec.cwd).not.toBe(callerFolder);
        expect(Object.keys(rec.env).sort()).toEqual([
          "HOME",
          "LANG",
          "OP_SERVICE_ACCOUNT_TOKEN",
          "PATH",
        ]);
        expect(rec.env.OP_SERVICE_ACCOUNT_TOKEN).toBe(tokenValue);
        expect(rec.argv).not.toContain("read");
        expect(rec.argv).not.toContain("--reveal");
        expect(rec.argv).not.toContain("--format");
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
      expect(labelRecords[0]?.cwd).toBe("/");
      expect(Object.keys(labelRecords[0]?.env ?? {}).sort()).toEqual([
        "HOME",
        "LANG",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "PATH",
      ]);
      expect(labelRecords[0]?.argv).not.toContain("read");
      expect(labelRecords[0]?.argv).not.toContain("--reveal");
      expect(labelRecords[0]?.argv).not.toContain("--format");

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
      for (const badLabel of [
        "unknown-label",
        "UpperCase",
        "bad/slash",
        "bad\x01ctrl",
        "a".repeat(65),
        opRef,
      ]) {
        const refused = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--label", badLabel, "--json"]);
        expect(refused).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: {
              commandIdentity: "credentials.check",
              causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
            },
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
              scope: "scope-a",
              reference: opRef,
              program: childPath,
              args: [],
              cwd: workingFolder,
            },
          ],
        },
      );

      writeFileSync(opDouble.path, `${opDouble.path}-tampered`, {
        mode: 0o700,
      });

      const tamperedBuilt = testBuild({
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
            data: {
              scopes: [{ scope: "scope-a", readiness: "unavailable" }],
            },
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
          result: {
            data: { label: "op-label", readiness: "unavailable" },
          },
        },
      });
      expect(readOpRecords(recordFile)).toEqual([]);

      const oversizedRecord = join(root, "op-oversized.jsonl");
      const oversizedOp = writeOpDouble(root, {
        recordFile: oversizedRecord,
        secretValue: "unused",
        mode: "oversized",
        fileName: "op-oversized.ts",
      });
      const oversizedBuilt = testBuild({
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
          result: {
            data: { label: "op-label", readiness: "unavailable" },
          },
        },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 3 & round 4 NCs: planted op-read checkReference and caller-folder spawn fail the op-double record assertions", () => {
    const root = testFolder("ac4-check3-nc-");
    try {
      const callerFolder = join(root, "caller");
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });
      const recordFile = join(root, "nc-record.jsonl");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "nc-secret",
      });

      const opRef = makeFixtureOpReference("a", "b", "credential");
      Bun.spawnSync([opDouble.path, "read", opRef], {
        cwd: callerFolder,
        env: {
          PATH: [join("/", "usr", "bin"), join("/", "bin")].join(":"),
          LANG: "C",
          HOME: root,
          OP_SERVICE_ACCOUNT_TOKEN: "tok",
        },
        stdout: "pipe",
        stderr: "pipe",
      });

      const records = readOpRecords(recordFile);
      expect(records).toHaveLength(1);
      expect(records[0]?.argv[0]).toBe("read");
      expect(records[0]?.cwd).not.toBe("/");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
