import { describe, expect, test } from "bun:test";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { testBuild } from "../../src/builds/test.ts";
import { pendingCommandName } from "../../src/shared/credential-causes.ts";
import {
  readOpRecords,
  rootChainHostForPolicy,
} from "../support/credentials-fixtures.ts";
import { createSkippedJournalExecRunner } from "../support/exec-refusal-fixtures.ts";
import {
  isProcessAlive,
  killPidBestEffort,
  waitForFileContent,
} from "../support/execution-timeout-fixtures.ts";
import {
  compileTestBinary,
  repoRoot,
} from "../support/launch-shim-fixtures.ts";
import {
  createNoopInMemoryWorkspace,
  createQualifiedStateRoot,
  createWaitingServiceAccountWorkspace,
  readPendingCases,
  readPendingCasesFromEnvelopeJson,
  seedWiderScopeUnresolvedCase,
  settleHeldRunBestEffort,
  writeStopFileBestEffort,
} from "../support/pending-case-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("credentials pending recovery, _HELD, SIGKILL supersede, and _UNRESOLVED", () => {
  test("spec check 8: live exec holds lock with _HELD and zero reads, pending lists it, then clears after completion", async () => {
    const root = testFolder("ac7-held-");
    const qualified = createQualifiedStateRoot(root);
    let workspace:
      | ReturnType<typeof createWaitingServiceAccountWorkspace>
      | undefined;
    let firstRun: ReturnType<ReturnType<typeof runInProcess>> | undefined;
    let firstRunSettled = false;
    let liveChildPid: number | undefined;
    try {
      workspace = createWaitingServiceAccountWorkspace(root, {
        label: "held-rule",
        name: "Held rule",
        vaultChar: "a",
        itemChar: "b",
        secretValue: "held-secret-value",
      });

      const callerFolder = workspace.callerFolder;
      const built = testBuild({
        policyPath: workspace.policyPath,
        stateRoot: qualified.stateRoot,
        opPath: workspace.opPath,
        opSha256: workspace.opSha256,
        userHome: workspace.userHome,
        ...rootChainHostForPolicy(workspace.policyPath),
        callerFolder: () => callerFolder,
      });
      const run = runInProcess(built.contract, built.setup);
      const execArgs = [
        "exec",
        "--label",
        "held-rule",
        "--program",
        workspace.childPath,
        "--json",
      ];

      firstRun = run(execArgs);
      const pidText = await waitForFileContent(workspace.readyFile, 10_000);
      liveChildPid = Number.parseInt(pidText, 10);
      expect(readOpRecords(workspace.recordFile)).toHaveLength(1);

      const secondRun = await run(execArgs);
      expect(secondRun).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            commandIdentity: "credentials.exec",
            causeCode: "DOMAIN_CREDENTIALS_HELD",
            repairAction:
              "wait-for-lock: wait for the active run to finish or run credentials pending to inspect it.",
            handoff: {
              inspect: [{ kind: "command", command: "credentials.pending" }],
            },
          },
        },
      });
      if (secondRun.kind === "envelope") {
        expect(secondRun.envelope.message).toContain("Another run");
        expect(secondRun.envelope.message).toContain("Repair:");
      }
      expect(readOpRecords(workspace.recordFile)).toHaveLength(1);

      const pendingLive = await run(["pending", "--json"]);
      expect(pendingLive).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            commandIdentity: "credentials.pending",
            causeCode: "SUCCESS_UNCHANGED",
          },
        },
      });
      if (pendingLive.kind === "envelope") {
        const cases = readPendingCases(pendingLive.envelope.result.data);
        expect(cases).toHaveLength(1);
        expect(cases[0]).toMatchObject({
          commandIdentity: "credentials.exec",
          rule: workspace.expectedDigest,
          adapter: "service-account",
        });
        expect(typeof cases[0]?.operationId).toBe("string");
      }

      writeFileSync(workspace.stopFile, "stop");
      const firstResult = await firstRun;
      firstRunSettled = true;
      expect(firstResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });

      expect(await run(["pending", "--json"])).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { data: { cases: [] } } },
      });
    } finally {
      await settleHeldRunBestEffort({
        settled: firstRunSettled,
        stopFile: workspace?.stopFile,
        firstRun,
        liveChildPid,
      });
      qualified.cleanup();
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 8: SIGKILL mid-run leaves unresolved case listed by pending, then next exec supersedes it", async () => {
    const root = testFolder("ac7-sigkill-");
    const qualified = createQualifiedStateRoot(root);
    let workspace:
      | ReturnType<typeof createWaitingServiceAccountWorkspace>
      | undefined;
    let cliProc: ReturnType<typeof Bun.spawn> | undefined;
    let orphanedChildPid: number | undefined;
    try {
      workspace = createWaitingServiceAccountWorkspace(root, {
        label: "sigkill-rule",
        name: "Sigkill rule",
        vaultChar: "c",
        itemChar: "d",
        secretValue: "sigkill-secret-value",
      });

      const binaryPath = join(root, "credentials-test");
      const compiled = compileTestBinary({
        cwd: repoRoot,
        outfile: binaryPath,
        policyPath: workspace.policyPath,
        stateRoot: qualified.stateRoot,
        opPath: workspace.opPath,
        opSha256: workspace.opSha256,
      });
      expect(compiled.exitCode).toBe(0);

      cliProc = Bun.spawn(
        [
          binaryPath,
          "exec",
          "--label",
          "sigkill-rule",
          "--program",
          workspace.childPath,
          "--json",
        ],
        {
          cwd: workspace.callerFolder,
          env: {},
          stdout: "ignore",
          stderr: "ignore",
        },
      );

      const pidText = await waitForFileContent(workspace.readyFile, 10_000);
      orphanedChildPid = Number.parseInt(pidText, 10);

      process.kill(cliProc.pid, "SIGKILL");
      await cliProc.exited;

      const callerFolder = workspace.callerFolder;
      const runCompiled = (args: readonly string[]) =>
        Bun.spawnSync([binaryPath, ...args], {
          cwd: callerFolder,
          env: {},
          stdout: "pipe",
          stderr: "pipe",
        });

      const pendingAfterKill = runCompiled(["pending", "--json"]);
      expect(pendingAfterKill.exitCode).toBe(0);
      const pendingCases = readPendingCasesFromEnvelopeJson(
        pendingAfterKill.stdout.toString(),
      );
      expect(pendingCases).toHaveLength(1);
      expect(pendingCases[0]).toMatchObject({
        commandIdentity: "credentials.exec",
        rule: workspace.expectedDigest,
        adapter: "service-account",
      });
      const crashedOpId =
        typeof pendingCases[0]?.operationId === "string"
          ? pendingCases[0].operationId
          : "";
      expect(crashedOpId).not.toBe("");

      writeFileSync(workspace.stopFile, "stop");

      const rerun = runCompiled([
        "exec",
        "--label",
        "sigkill-rule",
        "--program",
        workspace.childPath,
        "--json",
      ]);
      expect(rerun.exitCode).toBe(0);
      expect(JSON.parse(rerun.stdout.toString())).toMatchObject({
        result: {
          commandIdentity: "credentials.exec",
          causeCode: "SUCCESS_COMPLETED",
        },
      });

      const independentReader = stateAddon({
        root: qualified.stateRoot,
        report: pendingCommandName,
      });
      const crashedHistory = await independentReader.history(crashedOpId);
      expect(crashedHistory.ok).toBe(true);
      if (crashedHistory.ok) {
        expect(crashedHistory.history.status).toBe("closed");
        expect(crashedHistory.history.closure).toMatchObject({
          disposition: "outcome-unknown",
          qualification: "superseded-owner-lease-free",
        });
      }

      const pendingAfterSupersede = runCompiled(["pending", "--json"]);
      expect(pendingAfterSupersede.exitCode).toBe(0);
      expect(
        readPendingCasesFromEnvelopeJson(
          pendingAfterSupersede.stdout.toString(),
        ),
      ).toEqual([]);
    } finally {
      if (workspace !== undefined) {
        writeStopFileBestEffort(workspace.stopFile);
      }
      if (cliProc !== undefined && cliProc.exitCode === null) {
        cliProc.kill("SIGKILL");
        await cliProc.exited;
      }
      if (orphanedChildPid !== undefined && isProcessAlive(orphanedChildPid)) {
        killPidBestEffort(orphanedChildPid);
      }
      qualified.cleanup();
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 8: unsupersedable unresolved case returns DOMAIN_CREDENTIALS_UNRESOLVED with zero reads", async () => {
    const root = testFolder("ac7-unresolved-");
    const qualified = createQualifiedStateRoot(root);
    try {
      const workspace = createNoopInMemoryWorkspace(root, {
        label: "blocked-rule",
        name: "Blocked rule",
        key: "blocked",
      });

      await seedWiderScopeUnresolvedCase(
        qualified.stateRoot,
        workspace.expectedDigest,
      );

      let readCalls = 0;
      const built = testBuild({
        policyPath: workspace.policyPath,
        stateRoot: qualified.stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome: workspace.userHome,
        ...rootChainHostForPolicy(workspace.policyPath),
        callerFolder: () => workspace.callerFolder,
        inMemorySecrets: new Map([[workspace.reference, "secret"]]),
        onInMemoryRead: () => {
          readCalls += 1;
        },
      });

      const refused = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "blocked-rule",
        "--program",
        workspace.childPath,
        "--json",
      ]);
      expect(refused).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            commandIdentity: "credentials.exec",
            causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
            handoff: {
              inspect: [{ kind: "command", command: "credentials.pending" }],
            },
          },
        },
      });
      if (refused.kind === "envelope") {
        expect(refused.envelope.result.repairAction).toContain(
          "repair-custody",
        );
        expect(refused.envelope.message).toContain("Repair:");
      }
      expect(readCalls).toBe(0);
    } finally {
      qualified.cleanup();
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 8: pending with no journal exits 0 with empty cases and leaves state root untouched", async () => {
    const root = testFolder("ac7-no-journal-");
    try {
      const stateRoot = join(root, "never-created-state");
      const built = testBuild({
        policyPath: join(root, "policy.json"),
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome: root,
      });

      expect(
        await runInProcess(built.contract, built.setup)(["pending", "--json"]),
      ).toMatchObject({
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
      expect(existsSync(stateRoot)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 8 negative control: planted skipped journal write fails independent read-back", async () => {
    const root = testFolder("ac7-skipped-journal-");
    const discarded = createQualifiedStateRoot(root);
    try {
      const stateRoot = join(root, "unwritten-state");
      const workspace = createNoopInMemoryWorkspace(root, {
        label: "planted-rule",
        name: "Planted rule",
        key: "planted",
      });
      const runPlanted = createSkippedJournalExecRunner({
        policyPath: workspace.policyPath,
        stateRoot,
        discardedStateRoot: discarded.stateRoot,
        userHome: workspace.userHome,
        callerFolder: workspace.callerFolder,
        reference: workspace.reference,
      });

      const execResult = await runPlanted([
        "exec",
        "--label",
        "planted-rule",
        "--program",
        workspace.childPath,
        "--json",
      ]);
      expect(execResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            commandIdentity: "credentials.exec",
            causeCode: "SUCCESS_COMPLETED",
          },
        },
      });
      const operationId =
        execResult.kind === "envelope" &&
        typeof execResult.envelope.result.data === "object" &&
        execResult.envelope.result.data !== null &&
        typeof Reflect.get(execResult.envelope.result.data, "operationId") ===
          "string"
          ? String(Reflect.get(execResult.envelope.result.data, "operationId"))
          : "";
      expect(operationId).not.toBe("");

      expect(existsSync(stateRoot)).toBe(false);
      const independentReader = stateAddon({
        root: stateRoot,
        report: pendingCommandName,
      });
      expect(await independentReader.history(operationId)).toEqual({
        ok: false,
        reason: "missing",
      });

      const pendingResult = await runPlanted(["pending", "--json"]);
      expect(pendingResult).toMatchObject({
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
    } finally {
      discarded.cleanup();
      rmSync(root, { recursive: true, force: true });
    }
  });
});
