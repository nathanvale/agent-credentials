import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  type ProgramRequest,
  type ProgramResult,
  type ProgramsCapability,
  runInProcess,
} from "agent-cli-kernel";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import {
  readAbsolutePath,
  readMilliseconds,
  readOnePasswordId,
  readOnePasswordSecretReference,
  readSecretScope,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  assertNoSurvivors,
  isProcessAlive,
  killGroupBestEffort,
  killPidBestEffort,
  parsePidsRecord,
  waitForFileContent,
  waitForSettlementOrDeadline,
  writeSigtermIgnoringGroupProgram,
  writeStallingOpDouble,
} from "../support/execution-timeout-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("spec check 9: process-group timeouts and 15 s adapter stall bounds", () => {
  test("program ignoring SIGTERM with grandchild gets SIGTERM then SIGKILL 2 s later and leaves zero survivors", async () => {
    const root = testFolder("ac6-check9-group-");
    let childPid: number | undefined;
    let grandchildPid: number | undefined;
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

      const pidsFile = join(root, "pids.json");
      const termMarkerFile = join(root, "sigterm-received.txt");
      const programPath = writeSigtermIgnoringGroupProgram(root, {
        fileName: "ignore-sigterm-group.ts",
        pidsFile,
        termMarkerFile,
        grandchildDetached: false,
      });

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "timeout-rule",
              name: "Timeout group rule",
              scope: "mem-scope",
              reference: "memory://mem-scope/item-1",
              program: programPath,
              args: [],
              cwd: workingFolder,
              timeoutMs: 1_000,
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
        callerFolder: () => callerFolder,
        inMemorySecrets: new Map([["memory://mem-scope/item-1", "secret-val"]]),
      });

      const startedAt = performance.now();
      const result = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "timeout-rule",
        "--program",
        programPath,
        "--json",
      ]);
      const elapsedMs = performance.now() - startedAt;

      expect(result).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
            repairAction: "none",
          },
        },
      });
      expect(elapsedMs).toBeGreaterThanOrEqual(2_800);
      expect(elapsedMs).toBeLessThan(4_000);
      expect(existsSync(termMarkerFile)).toBe(true);
      expect(readFileSync(termMarkerFile, "utf8")).toBe("SIGTERM");

      expect(existsSync(pidsFile)).toBe(true);
      const pids = parsePidsRecord(readFileSync(pidsFile, "utf8"));
      childPid = pids.childPid;
      grandchildPid = pids.grandchildPid;
      expect(assertNoSurvivors([childPid, grandchildPid])).toEqual({
        allDead: true,
        survivors: [],
      });
    } finally {
      if (childPid !== undefined && isProcessAlive(childPid))
        killGroupBestEffort(childPid);
      if (grandchildPid !== undefined && isProcessAlive(grandchildPid))
        killPidBestEffort(grandchildPid);
      rmSync(root, { recursive: true, force: true });
    }
  }, 15_000);

  test("stalled op double finishes within 15 s for readSecret, checkScope, and checkReference with zero leaked processes", async () => {
    const root = testFolder("ac6-check9-stall-");
    const recordedPids: number[] = [];
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `ops_tok_${randomBytes(8).toString("hex")}\n`, {
        mode: 0o600,
      });

      const dummyChild = join(root, "dummy-child.ts");
      writeFileSync(dummyChild, `#!${process.execPath}\nprocess.exit(0);\n`, {
        mode: 0o700,
      });
      chmodSync(dummyChild, 0o700);

      const makeOperationBuild = (name: string) => {
        const subRoot = join(root, name);
        mkdirSync(subRoot, { recursive: true, mode: 0o700 });
        const pidFile = join(subRoot, "op.pid");
        const opDouble = writeStallingOpDouble(subRoot, {
          fileName: "op-stall.ts",
          pidFile,
        });
        const policyPath = writePolicyFile(
          join(subRoot, "policy-dir"),
          "policy.json",
          {
            scopes: {
              "stall-scope": {
                adapter: "service-account",
                vaultId: makeFixtureId("a"),
                tokenSource: { kind: "host-secret-file", path: tokenPath },
              },
            },
            rules: [
              {
                label: "stall-rule",
                name: "Stall rule",
                scope: "stall-scope",
                reference: makeFixtureOpReference("a", "b", "credential"),
                program: dummyChild,
                args: [],
                cwd: workingFolder,
              },
            ],
          },
        );
        const built = testBuild({
          policyPath,
          stateRoot: join(subRoot, "state"),
          opPath: opDouble.path,
          opSha256: opDouble.sha256,
          userHome,
          callerFolder: () => callerFolder,
        });
        return { built, pidFile };
      };

      const execCase = makeOperationBuild("exec-stall");
      const checkScopeCase = makeOperationBuild("check-scope-stall");
      const checkRefCase = makeOperationBuild("check-ref-stall");

      const runTimed = async (
        entry: ReturnType<typeof makeOperationBuild>,
        argv: readonly string[],
      ) => {
        const startedAt = performance.now();
        const result = await runInProcess(
          entry.built.contract,
          entry.built.setup,
        )(argv);
        const elapsedMs = performance.now() - startedAt;
        const pid = Number(readFileSync(entry.pidFile, "utf8").trim());
        recordedPids.push(pid);
        return { result, elapsedMs, pid };
      };

      const [execOutcome, scopeOutcome, refOutcome] = await Promise.all([
        runTimed(execCase, [
          "exec",
          "--label",
          "stall-rule",
          "--program",
          dummyChild,
          "--json",
        ]),
        runTimed(checkScopeCase, ["check", "--json"]),
        runTimed(checkRefCase, ["check", "--label", "stall-rule", "--json"]),
      ]);

      expect(execOutcome.result).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      if (execOutcome.result.kind === "envelope") {
        expect(execOutcome.result.envelope.result.repairAction).toContain(
          "repair-custody",
        );
      }
      expect(execOutcome.elapsedMs).toBeLessThanOrEqual(15_000);

      expect(scopeOutcome.result).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              scopes: [{ scope: "stall-scope", readiness: "unavailable" }],
            },
          },
        },
      });
      expect(scopeOutcome.elapsedMs).toBeLessThanOrEqual(15_000);

      expect(refOutcome.result).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: { label: "stall-rule", readiness: "unavailable" },
          },
        },
      });
      expect(refOutcome.elapsedMs).toBeLessThanOrEqual(15_000);

      expect(assertNoSurvivors(recordedPids)).toEqual({
        allDead: true,
        survivors: [],
      });
    } finally {
      for (const pid of recordedPids) {
        if (isProcessAlive(pid)) killGroupBestEffort(pid);
        if (isProcessAlive(pid)) killPidBestEffort(pid);
      }
      rmSync(root, { recursive: true, force: true });
    }
  }, 25_000);

  test("negative control: killing only parent PID without process-group stop leaves grandchild alive and fails survivor assertion", async () => {
    const root = testFolder("ac6-check9-nc-group-");
    let childPid: number | undefined;
    let grandchildPid: number | undefined;
    try {
      const pidsFile = join(root, "pids.json");
      const termMarkerFile = join(root, "term.txt");
      const scriptPath = writeSigtermIgnoringGroupProgram(root, {
        fileName: "nc-parent-only.ts",
        pidsFile,
        termMarkerFile,
        grandchildDetached: false,
      });

      const proc = Bun.spawn([scriptPath], {
        detached: true,
        stdin: "ignore",
        stdout: "ignore",
        stderr: "ignore",
      });

      const pids = parsePidsRecord(await waitForFileContent(pidsFile, 5_000));
      childPid = pids.childPid;
      grandchildPid = pids.grandchildPid;

      process.kill(childPid, "SIGKILL");
      await proc.exited;

      const check = assertNoSurvivors([childPid, grandchildPid]);
      expect(check.allDead).toBe(false);
      expect(check.survivors).toEqual([grandchildPid]);
    } finally {
      if (childPid !== undefined && isProcessAlive(childPid))
        killGroupBestEffort(childPid);
      if (grandchildPid !== undefined && isProcessAlive(grandchildPid))
        killPidBestEffort(grandchildPid);
      rmSync(root, { recursive: true, force: true });
    }
  }, 10_000);

  test("negative control: disabling adapter stall timer past 15 s fails the within-bound check", async () => {
    const root = testFolder("ac6-check9-nc-stall-");
    let opPid: number | undefined;
    let runPromise: Promise<unknown> | undefined;
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `ops_tok_${randomBytes(8).toString("hex")}\n`, {
        mode: 0o600,
      });

      const pidFile = join(root, "op-disabled-stall.pid");
      const opDouble = writeStallingOpDouble(root, {
        fileName: "op-disabled-stall.ts",
        pidFile,
      });

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "stall-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("a"),
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [],
        },
      );

      const extendedTimeout = readMilliseconds(60_000);
      expect(extendedTimeout).toBeDefined();
      if (extendedTimeout === undefined) return;

      const built = testBuild({
        policyPath,
        stateRoot: join(root, "state"),
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        callerFolder: () => callerFolder,
        serviceAccountHelperTimeoutMs: extendedTimeout,
      });

      const pendingRun = runInProcess(
        built.contract,
        built.setup,
      )(["check", "--json"]);
      runPromise = pendingRun;

      const [rawPid, outcome] = await Promise.all([
        waitForFileContent(pidFile, 5_000),
        waitForSettlementOrDeadline(pendingRun, 15_000),
      ]);
      opPid = Number(rawPid);
      expect(Number.isSafeInteger(opPid) && opPid > 0).toBe(true);
      expect(outcome.kind).toBe("deadline-exceeded");
      expect(isProcessAlive(opPid)).toBe(true);

      if (isProcessAlive(opPid)) killGroupBestEffort(opPid);
      if (isProcessAlive(opPid)) killPidBestEffort(opPid);
      await pendingRun;

      expect(assertNoSurvivors([opPid])).toEqual({
        allDead: true,
        survivors: [],
      });
    } finally {
      if (opPid !== undefined && isProcessAlive(opPid)) {
        killGroupBestEffort(opPid);
        if (isProcessAlive(opPid)) killPidBestEffort(opPid);
      }
      if (runPromise !== undefined) {
        await runPromise.catch(() => undefined);
      }
      rmSync(root, { recursive: true, force: true });
    }
  }, 30_000);

  test("readToken and runOpInspect share one 14 s deadline budget across macos-keychain lookup and op call", async () => {
    const securityBin = join("/", "usr", "bin", "security");
    const opPath = readAbsolutePath(join("/", "opt", "homebrew", "bin", "op"));
    const userHome = readAbsolutePath(join("/", "Users", "fixture-user"));
    const scope = readSecretScope("fixture-scope");
    const vaultId = readOnePasswordId(makeFixtureId("c"));
    const parsedRef = readOnePasswordSecretReference(
      makeFixtureOpReference("c", "d", "credential"),
    );
    if (!opPath || !userHome || !scope || !vaultId || !parsedRef) {
      throw new Error("Fixture values failed to parse.");
    }
    const scopeSettings = {
      scope,
      adapter: "service-account" as const,
      vaultId,
      tokenSource: {
        kind: "macos-keychain" as const,
        service: "svc",
        account: "acct",
      },
    };
    const ok = (stdout: string): ProgramResult => ({
      stdout,
      stderr: "",
      exitCode: 0,
      terminationConfirmed: true,
      outputTruncated: false,
    });
    const runCase = async (keychainElapsedMs: number) => {
      let currentMs = 1_000;
      const requests: ProgramRequest[] = [];
      const programs: ProgramsCapability = {
        inspect: (request) => {
          requests.push(request);
          if (request.executable === securityBin) {
            currentMs += keychainElapsedMs;
            return Promise.resolve(ok("ops_token_shared\n"));
          }
          return Promise.resolve(ok("secret-from-op\n"));
        },
        supplied: () => Promise.reject(new Error("unused")),
        domain: () => {
          throw new Error("unused");
        },
      };
      const adapter = buildServiceAccountAdapter({
        opPath,
        opVerifier: () => Promise.resolve({ ok: true }),
        userHome,
        hostUid: 501,
        now: () => currentMs,
      });
      const readResult = await adapter.readSecret(
        parsedRef.reference,
        scopeSettings,
        programs,
      );
      return { readResult, requests };
    };

    const split = await runCase(8_000);
    expect(split.readResult.kind).toBe("secret");
    expect(split.requests[1]?.timeoutMilliseconds).toBe(4_000);
    expect(split.requests[1]?.shutdownMilliseconds).toBe(2_000);

    const tight = await runCase(13_400);
    expect(tight.readResult.kind).toBe("secret");
    expect(tight.requests[1]?.timeoutMilliseconds).toBe(300);
    expect(tight.requests[1]?.shutdownMilliseconds).toBe(300);

    const exhausted = await runCase(14_000);
    expect(exhausted.readResult).toEqual({
      kind: "unavailable",
      reason: "op-terminated",
    });
    expect(exhausted.requests).toHaveLength(1);
  });
});
