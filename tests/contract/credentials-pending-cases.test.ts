import { describe, expect, test } from "bun:test";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { contractFor, runInProcess } from "agent-cli-kernel";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { testBuild } from "../../src/builds/test.ts";
import { buildPendingCommand } from "../../src/execution/pending.ts";
import {
  credentialCauses,
  credentialsCliName,
  execCommandName,
  pendingCommandName,
} from "../../src/shared/credential-causes.ts";
import { readOpRecords } from "../support/credentials-fixtures.ts";
import {
  killPidBestEffort,
  waitForFileContent,
} from "../support/execution-timeout-fixtures.ts";
import {
  compileTestBinary,
  repoRoot,
} from "../support/launch-shim-fixtures.ts";
import {
  createBusyExecRunner,
  createNoopInMemoryWorkspace,
  createQualifiedStateRoot,
  createWaitingServiceAccountWorkspace,
  readPendingCases,
  readPendingCasesFromEnvelopeJson,
  seedWiderScopeUnresolvedCase,
  stubUnresolvedHistory,
} from "../support/pending-case-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("credentials pending recovery, _HELD, SIGKILL supersede, and _UNRESOLVED", () => {
  test("spec check 8: live exec holds lock with _HELD and zero reads, pending lists it, then clears after completion", async () => {
    const root = testFolder("ac7-held-");
    const qualified = createQualifiedStateRoot(root);
    let liveChildPid: number | undefined;
    try {
      const workspace = createWaitingServiceAccountWorkspace(root, {
        label: "held-rule",
        name: "Held rule",
        vaultChar: "a",
        itemChar: "b",
        secretValue: "held-secret-value",
      });

      const built = testBuild({
        policyPath: workspace.policyPath,
        stateRoot: qualified.stateRoot,
        opPath: workspace.opPath,
        opSha256: workspace.opSha256,
        userHome: workspace.userHome,
        callerFolder: () => workspace.callerFolder,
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

      const firstRun = run(execArgs);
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
            repairAction: "none",
            handoff: {
              inspect: [{ kind: "command", command: "credentials.pending" }],
            },
          },
        },
      });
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
      expect(await firstRun).toMatchObject({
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
      if (liveChildPid !== undefined) killPidBestEffort(liveChildPid);
      qualified.cleanup();
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 8: SIGKILL mid-run leaves unresolved case listed by pending, then next exec supersedes it", async () => {
    const root = testFolder("ac7-sigkill-");
    const qualified = createQualifiedStateRoot(root);
    let orphanedChildPid: number | undefined;
    try {
      const workspace = createWaitingServiceAccountWorkspace(root, {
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

      const cliProc = Bun.spawn(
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
          stdout: "pipe",
          stderr: "pipe",
        },
      );

      const pidText = await waitForFileContent(workspace.readyFile, 10_000);
      orphanedChildPid = Number.parseInt(pidText, 10);

      process.kill(cliProc.pid, "SIGKILL");
      await cliProc.exited;

      const runCompiled = (args: readonly string[]) =>
        Bun.spawnSync([binaryPath, ...args], {
          cwd: workspace.callerFolder,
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
      if (orphanedChildPid !== undefined) killPidBestEffort(orphanedChildPid);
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
      }
      expect(readCalls).toBe(0);
    } finally {
      qualified.cleanup();
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("kernel busy refusal maps to DOMAIN_CREDENTIALS_HELD with zero reads", async () => {
    const root = testFolder("ac7-busy-");
    try {
      const workspace = createNoopInMemoryWorkspace(root, {
        label: "busy-rule",
        name: "Busy rule",
        key: "busy",
      });

      let readCalls = 0;
      const runBusy = createBusyExecRunner({
        policyPath: workspace.policyPath,
        stateRoot: join(root, "state"),
        userHome: workspace.userHome,
        callerFolder: workspace.callerFolder,
        onRead: () => {
          readCalls += 1;
        },
      });

      const result = await runBusy([
        "exec",
        "--label",
        "busy-rule",
        "--program",
        workspace.childPath,
        "--json",
      ]);
      expect(result).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            commandIdentity: "credentials.exec",
            causeCode: "DOMAIN_CREDENTIALS_HELD",
            repairAction: "none",
          },
        },
      });
      expect(readCalls).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("spec check 8: no journal leaves state root untouched, and check 8 negative control fails read-back when journal write is skipped", async () => {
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

      const independentReader = stateAddon({
        root: stateRoot,
        report: pendingCommandName,
      });
      expect(await independentReader.history("op-never-written")).toEqual({
        ok: false,
        reason: "not-found",
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("property-style: pending bounds concurrent state.history reads to 8 and fails closed on history error", async () => {
    const root = testFolder("ac7-bounded-pending-");
    try {
      const realState = stateAddon({
        root: join(root, "state"),
        report: pendingCommandName,
      });

      const runWithBacklog = async (
        backlogSize: number,
        failAtIndex: number | null,
      ) => {
        let inFlight = 0;
        let maxInFlight = 0;
        const unfinished = Array.from(
          { length: backlogSize },
          (_item, idx) => ({
            operationId: `op-case-${String(idx)}`,
            commandIdentity: execCommandName,
            runId: `run-${String(idx)}`,
            effects: ["program.exec"],
          }),
        );
        const boundedState: ReturnType<typeof stateAddon> = {
          ...realState,
          report: () => ({ ok: true, unfinished }),
          history: async (operationId) => {
            inFlight += 1;
            if (inFlight > maxInFlight) maxInFlight = inFlight;
            await Promise.resolve();
            inFlight -= 1;
            if (
              failAtIndex !== null &&
              operationId === `op-case-${String(failAtIndex)}`
            ) {
              return { ok: false, reason: "corrupt" };
            }
            return stubUnresolvedHistory(operationId);
          },
        };
        const contract = contractFor({
          cli: credentialsCliName,
          causes: credentialCauses,
          installedAddons: ["state", "diagnostics"],
          state: boundedState.descriptor,
          commands: [buildPendingCommand(boundedState)],
        });
        const result = await runInProcess(contract, {
          emergencyRecord: boundedState.emergencyRecord,
          addons: {
            diagnostics: diagnosticsAddon({
              cli: credentialsCliName,
              environment: {},
            }),
          },
        })(["pending", "--json"]);
        return { result, maxInFlight };
      };

      for (const backlogSize of [0, 1, 8, 12, 20]) {
        const { result, maxInFlight } = await runWithBacklog(backlogSize, null);
        expect(result).toMatchObject({ kind: "envelope", exitCode: 0 });
        expect(maxInFlight).toBeLessThanOrEqual(8);
        if (backlogSize > 8) expect(maxInFlight).toBe(8);
        if (result.kind === "envelope") {
          const cases = readPendingCases(result.envelope.result.data);
          expect(cases).toHaveLength(backlogSize);
          for (let idx = 0; idx < backlogSize; idx += 1) {
            expect(cases[idx]?.operationId).toBe(`op-case-${String(idx)}`);
          }
        }
      }

      const failedRun = await runWithBacklog(12, 5);
      expect(failedRun.result).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(failedRun.maxInFlight).toBeLessThanOrEqual(8);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
