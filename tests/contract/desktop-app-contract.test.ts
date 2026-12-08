import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { inspect } from "node:util";
import {
  type ProgramRequest,
  type ProgramResult,
  type ProgramsCapability,
  runInProcess,
} from "agent-cli-kernel";
import { buildDesktopAppAdapter } from "../../src/adapters/desktop-app-adapter.ts";
import { readOpMilliseconds } from "../../src/adapters/one-password-cli.ts";
import { testBuild } from "../../src/builds/test.ts";
import {
  readAbsolutePath,
  readMilliseconds,
  readOnePasswordAccount,
  readOnePasswordId,
  readOnePasswordSecretReference,
  readSecretScope,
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
import {
  createDesktopAppWorkspace,
  makeRandomFixtureAccount,
} from "../support/desktop-app-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("spec 2 check 5 and carried round-4: spec 1 checks 1-9 against desktop-app adapter", () => {
  test("carried round-4: desktop-app readSecret returns ReadOnceSecret matching double SHA-256 and redacts all representations", async () => {
    const opPath = readAbsolutePath(join("/", "opt", "homebrew", "bin", "op"));
    const userHome = readAbsolutePath(join("/", "Users", "fixture-user"));
    const scope = readSecretScope("desktop-scope");
    const vaultId = readOnePasswordId(makeFixtureId("a"));
    const account = readOnePasswordAccount(makeRandomFixtureAccount());
    const parsedRef = readOnePasswordSecretReference(
      makeFixtureOpReference("a", "b", "credential"),
    );
    expect(opPath).toBeDefined();
    expect(userHome).toBeDefined();
    expect(scope).toBeDefined();
    expect(vaultId).toBeDefined();
    expect(account).toBeDefined();
    expect(parsedRef).toBeDefined();
    if (
      opPath === undefined ||
      userHome === undefined ||
      scope === undefined ||
      vaultId === undefined ||
      account === undefined ||
      parsedRef === undefined
    )
      return;

    const secretValue = `desktop-read-once-${makeRandomFixtureAccount()}`;
    const requests: ProgramRequest[] = [];
    const capability: ProgramsCapability = {
      inspect: (request: ProgramRequest): Promise<ProgramResult> => {
        requests.push(request);
        return Promise.resolve({
          stdout: `${secretValue}\n`,
          stderr: "",
          exitCode: 0,
          terminationConfirmed: true,
          outputTruncated: false,
        });
      },
      supplied: () => Promise.reject(new Error("supplied not used")),
      domain: () => {
        throw new Error("domain not used");
      },
    };

    const adapter = buildDesktopAppAdapter({
      opPath,
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome,
    });
    expect(adapter.reportsMissingOnCheck).toBe(false);

    const read = await adapter.readSecret(
      parsedRef.reference,
      { scope, adapter: "desktop-app", vaultId, account },
      capability,
    );
    expect(read.kind).toBe("secret");
    if (read.kind !== "secret") return;

    expect(String(read.secret)).not.toContain(secretValue);
    expect(JSON.stringify(read.secret)).not.toContain(secretValue);
    expect(inspect(read.secret)).not.toContain(secretValue);

    const consumed = read.secret.consume();
    expect(sha256Hex(consumed)).toBe(sha256Hex(secretValue));
    expect(() => read.secret.consume()).toThrow("READ_ONCE_SECRET_CONSUMED");
    expect(requests).toHaveLength(1);
    expect(requests[0]?.args).toEqual([
      "read",
      "--account",
      account.value,
      parsedRef.reference.value,
    ]);
  });

  test("spec 1 checks 1-9 pass against desktop-app adapter with service-account and desktop-app both registered", async () => {
    const root = testFolder("ac9-spec1-suite-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "ops_coexist_token\n", { mode: 0o600 });

      const secretValue = `desktop-suite-${makeRandomFixtureAccount()}`;
      const account = makeRandomFixtureAccount();
      const recordFile = join(root, "op-suite.jsonl");
      const opDouble = writeOpDouble(root, { recordFile, secretValue });

      const stdinChild = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: ["--mode", "stdin"],
        workingFolder,
        home: userHome,
        delivery: { kind: "stdin" },
        fileName: "stdin-child.ts",
      });
      const envChild = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: ["--mode", "env"],
        workingFolder,
        home: userHome,
        delivery: { kind: "env", variable: "DESKTOP_API_TOKEN" },
        fileName: "env-child.ts",
      });
      const failingChild = writeFixtureChild(root, {
        secretSha256: sha256Hex(secretValue),
        args: [],
        workingFolder,
        home: userHome,
        exitCode: 7,
        fileName: "failing-child.ts",
      });

      const vaultA = makeFixtureId("a");
      const vaultB = makeFixtureId("c");
      const desktopRef = makeFixtureOpReference("a", "b", "credential");
      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "sa-scope": {
              adapter: "service-account",
              vaultId: vaultB,
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
            "desktop-scope": {
              adapter: "desktop-app",
              vaultId: vaultA,
              account,
            },
          },
          rules: [
            {
              label: "desktop-stdin",
              name: "Desktop stdin rule",
              scope: "desktop-scope",
              reference: desktopRef,
              program: stdinChild,
              args: ["--mode", "stdin"],
              cwd: workingFolder,
              delivery: { kind: "stdin" },
            },
            {
              label: "desktop-env",
              name: "Desktop env rule",
              scope: "desktop-scope",
              reference: desktopRef,
              program: envChild,
              args: ["--mode", "env"],
              cwd: workingFolder,
              delivery: { kind: "env", variable: "DESKTOP_API_TOKEN" },
            },
            {
              label: "desktop-fail",
              name: "Desktop failing child rule",
              scope: "desktop-scope",
              reference: desktopRef,
              program: failingChild,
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
      });

      const checkAll = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--json"]);
      expect(checkAll).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [
                {
                  scope: "sa-scope",
                  adapter: "service-account",
                  readiness: "ready",
                },
                {
                  scope: "desktop-scope",
                  adapter: "desktop-app",
                  readiness: "ready",
                },
              ],
            },
          },
        },
      });
      expect(existsSync(stateRoot)).toBe(false);

      const stdinExec = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-stdin",
        "--program",
        stdinChild,
        "--arg",
        "--mode",
        "--arg",
        "stdin",
        "--json",
      ]);
      expect(stdinExec).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });

      const envExec = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-env",
        "--program",
        envChild,
        "--arg",
        "--mode",
        "--arg",
        "env",
        "--json",
      ]);
      expect(envExec).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });
      expect(JSON.stringify(envExec)).not.toContain(secretValue);

      rmSync(recordFile, { force: true });
      const wrongArgs = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-stdin",
        "--program",
        stdinChild,
        "--arg",
        "--mode",
        "--arg",
        "wrong",
        "--json",
      ]);
      expect(wrongArgs).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" } },
      });
      expect(readOpRecords(recordFile)).toEqual([]);

      const tripwireBuilt = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        callerFolder: () => workingFolder,
      });
      const tripwireResult = await runInProcess(
        tripwireBuilt.contract,
        tripwireBuilt.setup,
      )([
        "exec",
        "--label",
        "desktop-stdin",
        "--program",
        stdinChild,
        "--arg",
        "--mode",
        "--arg",
        "stdin",
        "--json",
      ]);
      expect(tripwireResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" } },
      });
      expect(readOpRecords(recordFile)).toEqual([]);

      const failedExec = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-fail",
        "--program",
        failingChild,
        "--json",
      ]);
      expect(failedExec).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_CHILD_FAILED" } },
      });
      expect(JSON.stringify(failedExec)).not.toContain(secretValue);

      const pendingResult = await runInProcess(
        built.contract,
        built.setup,
      )(["pending", "--json"]);
      expect(pendingResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { data: { cases: [] } } },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("stall budget clamps helper timeout so timeoutMilliseconds + shutdownMilliseconds never exceeds 15_000 ms", () => {
    const huge = readMilliseconds(60_000);
    expect(huge).toBeDefined();
    if (huge === undefined) return;
    const bounded = readOpMilliseconds(huge);
    expect(bounded.totalMilliseconds).toBeLessThanOrEqual(15_000);
    const defaultBounded = readOpMilliseconds();
    expect(defaultBounded.totalMilliseconds).toBeLessThanOrEqual(15_000);
  });

  test("desktop-app workspace positive control confirms allowed scope reaches op double once", async () => {
    const root = testFolder("ac9-desktop-pos-");
    try {
      const ws = createDesktopAppWorkspace(root);
      const built = testBuild({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opDouble.path,
        opSha256: ws.opDouble.sha256,
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
      });
      const result = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-secret",
        "--program",
        ws.childPath,
        "--json",
      ]);
      expect(result).toMatchObject({ kind: "envelope", exitCode: 0 });
      expect(readOpRecords(ws.recordFile)).toHaveLength(1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
