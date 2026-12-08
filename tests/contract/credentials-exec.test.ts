import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureOpReference,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("credentials exec contract", () => {
  test("spec check 1: stdin rule and omitted-delivery rule pass with verified op double and exact token", async () => {
    const root = testFolder("ac3-check1-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      const policyFolder = join(root, "policy-dir");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });
      mkdirSync(policyFolder, { recursive: true, mode: 0o700 });

      const tokenValue = `ops_host_${randomBytes(8).toString("hex")}`;
      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `${tokenValue}\n`, { mode: 0o600 });

      const secretValue = "super-secret-fixture-value-123";
      const recordFile = join(root, "op-record.json");
      const opDouble = writeOpDouble(root, { recordFile, secretValue });

      const childArgs = ["--first", "alpha", "--second", "beta"];
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: childArgs,
        workingFolder,
        home: userHome,
      });

      const opRef = makeFixtureOpReference("a", "b", "credential");
      const policyPath = join(policyFolder, "policy.json");
      writeFileSync(
        policyPath,
        JSON.stringify({
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "explicit-stdin",
              name: "Explicit stdin rule",
              scope: "fixture-scope",
              reference: opRef,
              program: childPath,
              args: childArgs,
              cwd: workingFolder,
              delivery: { kind: "stdin" },
              timeoutMs: 10_000,
            },
            {
              label: "omitted-delivery",
              name: "Omitted delivery defaults to stdin",
              scope: "fixture-scope",
              reference: opRef,
              program: childPath,
              args: childArgs,
              cwd: workingFolder,
            },
          ],
        }),
        { mode: 0o600 },
      );

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
      });

      for (const label of ["explicit-stdin", "omitted-delivery"]) {
        rmSync(recordFile, { force: true });
        const result = await runInProcess(
          built.contract,
          built.setup,
        )([
          "exec",
          "--label",
          label,
          "--program",
          childPath,
          "--arg",
          "--first",
          "--arg",
          "alpha",
          "--arg",
          "--second",
          "--arg",
          "beta",
          "--json",
        ]);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              commandIdentity: "credentials.exec",
              causeCode: "SUCCESS_COMPLETED",
            },
          },
        });

        const rawRecorded: unknown = JSON.parse(
          readFileSync(recordFile, "utf8"),
        );
        expect(rawRecorded).toMatchObject({
          argv: ["read", opRef],
          cwd: "/",
          env: {
            HOME: userHome,
            LANG: "C",
            OP_SERVICE_ACCOUNT_TOKEN: tokenValue,
          },
        });
        const recordedEnv: unknown =
          typeof rawRecorded === "object" &&
          rawRecorded !== null &&
          !Array.isArray(rawRecorded)
            ? Object.entries(rawRecorded).find(([key]) => key === "env")?.[1]
            : undefined;
        const envKeys =
          typeof recordedEnv === "object" &&
          recordedEnv !== null &&
          !Array.isArray(recordedEnv)
            ? Object.keys(recordedEnv).sort()
            : [];
        expect(envKeys).toEqual([
          "HOME",
          "LANG",
          "OP_SERVICE_ACCOUNT_TOKEN",
          "PATH",
        ]);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 1: truncated op output returns DOMAIN_CREDENTIALS_UNAVAILABLE", async () => {
    const root = testFolder("ac3-truncated-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-value\n", { mode: 0o600 });
      const recordFile = join(root, "op-record.json");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "ignored",
        mode: "oversized",
      });
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex("ignored"),
        args: [],
        workingFolder,
        home: userHome,
      });

      const policyPath = join(root, "policy.json");
      writeFileSync(
        policyPath,
        JSON.stringify({
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "oversized-secret",
              name: "Oversized secret",
              scope: "fixture-scope",
              reference: makeFixtureOpReference("a", "b", "credential"),
              program: childPath,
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
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
      });

      const result = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "oversized-secret",
        "--program",
        childPath,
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

  test("store-neutral: same caller command works when label is repointed to in-memory test adapter", async () => {
    const root = testFolder("ac3-inmemory-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

      const secretValue = "in-memory-secret-value";
      const childPath = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: ["run"],
        workingFolder,
        home: userHome,
      });

      const policyPath = join(root, "policy.json");
      writeFileSync(
        policyPath,
        JSON.stringify({
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "portable-label",
              name: "Portable label",
              scope: "mem-scope",
              reference: "memory://mem-scope/item-1",
              program: childPath,
              args: ["run"],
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
        inMemorySecrets: new Map([["memory://mem-scope/item-1", secretValue]]),
      });

      const result = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "portable-label",
        "--program",
        childPath,
        "--arg",
        "run",
        "--json",
      ]);
      expect(result).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 4: child exit 7 returns DOMAIN_CREDENTIALS_CHILD_FAILED naming 7, and absent item returns DOMAIN_CREDENTIALS_MISSING", async () => {
    const root = testFolder("ac3-check4-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

      const secretValue = "secret-for-exit-7";
      const failingChild = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: [],
        workingFolder,
        home: userHome,
        exitCode: 7,
      });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-check4\n", { mode: 0o600 });
      const recordFile = join(root, "op-missing-record.json");
      const missingOp = writeOpDouble(root, {
        recordFile,
        secretValue: "unused",
        mode: "missing",
      });

      const policyPath = join(root, "policy.json");
      writeFileSync(
        policyPath,
        JSON.stringify({
          scopes: {
            "mem-scope": { adapter: "in-memory-test" },
            "op-scope": {
              adapter: "service-account",
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "exit-seven",
              name: "Child exits 7",
              scope: "mem-scope",
              reference: "memory://mem-scope/exit7",
              program: failingChild,
              args: [],
              cwd: workingFolder,
            },
            {
              label: "absent-item",
              name: "Absent item",
              scope: "op-scope",
              reference: makeFixtureOpReference("c", "d", "credential"),
              program: failingChild,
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
        opPath: missingOp.path,
        opSha256: missingOp.sha256,
        userHome,
        inMemorySecrets: new Map([["memory://mem-scope/exit7", secretValue]]),
      });

      const childFailed = await runInProcess(
        built.contract,
        built.setup,
      )(["exec", "--label", "exit-seven", "--program", failingChild, "--json"]);
      expect(childFailed).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_CHILD_FAILED" } },
      });
      if (childFailed.kind === "envelope") {
        expect(childFailed.envelope.message).toContain("7");
      }

      const missing = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "absent-item",
        "--program",
        failingChild,
        "--json",
      ]);
      expect(missing).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_MISSING" } },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
