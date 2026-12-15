import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

describe("credentials exec contract", () => {
  test("spec check 1: stdin, omitted-delivery, and env rules pass with verified op double and exact token", async () => {
    const root = testFolder("ac3-check1-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      const policyFolder = join(root, "policy-dir");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

      const tokenValue = `ops_host_${randomBytes(8).toString("hex")}`;
      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `${tokenValue}\n`, { mode: 0o600 });

      const secretValue = "super-secret-fixture-value-123";
      const recordFile = join(root, "op-record.jsonl");
      const opDouble = writeOpDouble(root, { recordFile, secretValue });

      const childArgs = ["--first", "alpha", "--second", "beta"];
      const stdinChildPath = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: childArgs,
        workingFolder,
        home: userHome,
        delivery: { kind: "stdin" },
        fileName: "stdin-child.ts",
      });
      const envChildPath = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: childArgs,
        workingFolder,
        home: userHome,
        delivery: { kind: "env", variable: "APP_API_TOKEN" },
        fileName: "env-child.ts",
      });

      const opRef = makeFixtureOpReference("a", "b", "credential");
      const policyPath = writePolicyFile(policyFolder, "policy.json", {
        scopes: {
          "fixture-scope": {
            adapter: "service-account",
            vaultId: makeFixtureId("a"),
            tokenSource: { kind: "host-secret-file", path: tokenPath },
          },
        },
        rules: [
          {
            label: "explicit-stdin",
            name: "Explicit stdin rule",
            program: stdinChildPath,
            args: childArgs,
            cwd: workingFolder,
            timeoutMs: 10_000,
            secrets: [
              {
                scope: "fixture-scope",
                reference: opRef,
                delivery: { kind: "stdin" },
              },
            ],
          },
          {
            label: "omitted-delivery",
            name: "Omitted delivery defaults to stdin",
            program: stdinChildPath,
            args: childArgs,
            cwd: workingFolder,
            secrets: [{ scope: "fixture-scope", reference: opRef }],
          },
          {
            label: "env-delivery",
            name: "Env delivery rule",
            program: envChildPath,
            args: childArgs,
            cwd: workingFolder,
            timeoutMs: 10_000,
            secrets: [
              {
                scope: "fixture-scope",
                reference: opRef,
                delivery: { kind: "env", variable: "APP_API_TOKEN" },
              },
            ],
          },
        ],
      });

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        ...rootChainHostForPolicy(policyPath),
      });

      const cases = [
        { label: "explicit-stdin", program: stdinChildPath },
        { label: "omitted-delivery", program: stdinChildPath },
        { label: "env-delivery", program: envChildPath },
      ] as const;

      for (const entry of cases) {
        rmSync(recordFile, { force: true });
        const result = await runInProcess(
          built.contract,
          built.setup,
        )([
          "exec",
          "--label",
          entry.label,
          "--program",
          entry.program,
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

        const records = readOpRecords(recordFile);
        expect(records).toHaveLength(1);
        expect(records[0]).toMatchObject({
          argv: ["read", opRef],
          cwd: "/",
          env: {
            HOME: userHome,
            LANG: "C",
            OP_SERVICE_ACCOUNT_TOKEN: tokenValue,
          },
        });
        expect(Object.keys(records[0]?.env ?? {}).sort()).toEqual([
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

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("a"),
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "oversized-secret",
              name: "Oversized secret",
              program: childPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                {
                  scope: "fixture-scope",
                  reference: makeFixtureOpReference("a", "b", "credential"),
                },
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

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "portable-label",
              name: "Portable label",
              program: childPath,
              args: ["run"],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/item-1" },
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

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "mem-scope": { adapter: "in-memory-test" },
            "op-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("c"),
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "exit-seven",
              name: "Child exits 7",
              program: failingChild,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/exit7" },
              ],
            },
            {
              label: "absent-item",
              name: "Absent item",
              program: failingChild,
              args: [],
              cwd: workingFolder,
              secrets: [
                {
                  scope: "op-scope",
                  reference: makeFixtureOpReference("c", "d", "credential"),
                },
              ],
            },
          ],
        },
      );

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: missingOp.path,
        opSha256: missingOp.sha256,
        userHome,
        ...rootChainHostForPolicy(policyPath),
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

  test("diagnosticsAddon resolves userHome under empty environment and preserves XDG_STATE_HOME override", async () => {
    const root = testFolder("ac-diag-env-");
    try {
      const userHome = join(root, "home");
      const customStateHome = join(root, "custom-xdg-state");
      const poisonedHome = join(root, "poisoned-home");
      const defaultState = join(userHome, ".local", "state");
      for (const dir of [userHome, customStateHome, poisonedHome]) {
        mkdirSync(dir, { recursive: true, mode: 0o700 });
      }
      const cases = [
        ["empty", userHome, {}, defaultState],
        ["undef-home", userHome, { HOME: undefined }, defaultState],
        ["poison-home", userHome, { HOME: poisonedHome }, defaultState],
        [
          "xdg-override",
          userHome,
          { XDG_STATE_HOME: customStateHome },
          customStateHome,
        ],
        ["default-isolated", undefined, {}, join(root, ".test-diagnostics")],
      ] as const;
      for (const [label, caseHome, environment, expectedPrefix] of cases) {
        const built = testBuild({
          policyPath: join(root, "policy.json"),
          stateRoot: join(root, "state"),
          opPath: join("/", "bin", "false"),
          opSha256: "0".repeat(64),
          ...(caseHome === undefined ? {} : { userHome: caseHome }),
          environment,
        });
        const attached = built.setup.addons?.diagnostics?.attach({
          runId: `diag-env-${label}`,
          commandIdentity: "credentials.exec",
          summary: "diagnostics empty-env check",
          signal: new AbortController().signal,
          now: () => performance.now(),
        });
        expect(attached?.freeze).toBeDefined();
        if (attached?.freeze === undefined) return;
        attached.capability.record("credentials.probe", { label }, "info");
        const frozen: unknown = await attached.freeze(5_000);
        expect(frozen).toMatchObject({
          status: "available",
          closed: true,
          sinkFailure: null,
          droppedRecords: 0,
        });
        const file =
          typeof frozen === "object" &&
          frozen !== null &&
          !Array.isArray(frozen)
            ? new Map<string, unknown>(Object.entries(frozen)).get("file")
            : undefined;
        expect(typeof file).toBe("string");
        if (typeof file !== "string") return;
        expect(file.startsWith(expectedPrefix)).toBe(true);
        const lines = readFileSync(file, "utf8").trim().split("\n");
        expect(lines).toHaveLength(1);
        expect(JSON.parse(lines[0] ?? "")).toMatchObject({
          event: "credentials.probe",
          facts: { label },
        });
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
