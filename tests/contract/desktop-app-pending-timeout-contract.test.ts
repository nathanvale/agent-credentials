import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  readOpRecords,
  releaseAdapterNames,
  rootChainHostForPolicy,
} from "../support/credentials-fixtures.ts";
import {
  assertNoSurvivors,
  createStallOperationBuild,
  isProcessAlive,
  killGroupBestEffort,
  killPidBestEffort,
  waitForFileContent,
} from "../support/execution-timeout-fixtures.ts";
import { compileTestBinary } from "../support/launch-shim-fixtures.ts";
import {
  createQualifiedStateRoot,
  createWaitingServiceAccountWorkspace,
  readPendingCases,
  readPendingCasesFromEnvelopeJson,
  seedWiderScopeUnresolvedCase,
  settleHeldRunBestEffort,
  writeStopFileBestEffort,
} from "../support/pending-case-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe.each(releaseAdapterNames)(
  "spec 1 checks 8 and 9 for %s adapter (all release adapters registered)",
  (adapterName) => {
    test("check 8a: live _HELD contention lists case in pending and clears after completion", async () => {
      const root = testFolder(`ac9-c8-held-${adapterName}-`);
      const qualified = createQualifiedStateRoot(root);
      let heldRun: ReturnType<ReturnType<typeof runInProcess>> | undefined;
      let heldSettled = false;
      let liveChildPid: number | undefined;
      let heldWs:
        | ReturnType<typeof createWaitingServiceAccountWorkspace>
        | undefined;
      try {
        heldWs = createWaitingServiceAccountWorkspace(root, {
          label: "held-rule",
          name: "Held rule",
          vaultChar: "a",
          itemChar: "b",
          secretValue: `held-${adapterName}`,
          adapter: adapterName,
        });
        const heldCaller = heldWs.callerFolder;
        let heldKeychainCalls = 0;
        const heldSecretValue = heldWs.secretValue;
        const heldBuilt = testBuild({
          policyPath: heldWs.policyPath,
          stateRoot: qualified.stateRoot,
          opPath: heldWs.opPath,
          opSha256: heldWs.opSha256,
          securityPath: heldWs.securityPath,
          ...rootChainHostForPolicy(heldWs.policyPath),
          readKeychainSecret: () => {
            heldKeychainCalls += 1;
            return Promise.resolve(heldSecretValue);
          },
          userHome: heldWs.userHome,
          callerFolder: () => heldCaller,
        });
        const runHeld = runInProcess(heldBuilt.contract, heldBuilt.setup);
        const heldArgs = [
          "exec",
          "--label",
          "held-rule",
          "--program",
          heldWs.childPath,
          "--json",
        ];

        heldRun = runHeld(heldArgs);
        liveChildPid = Number.parseInt(
          await waitForFileContent(heldWs.readyFile, 10_000),
          10,
        );
        if (adapterName === "keychain") {
          expect(heldKeychainCalls).toBe(1);
        } else {
          expect(readOpRecords(heldWs.recordFile)).toHaveLength(1);
        }

        const contended = await runHeld(heldArgs);
        expect(contended).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: {
              causeCode: "DOMAIN_CREDENTIALS_HELD",
              repairAction:
                "wait-for-lock: wait for the active run to finish or run credentials pending to inspect it.",
            },
          },
        });
        if (adapterName === "keychain") {
          expect(heldKeychainCalls).toBe(1);
        } else {
          expect(readOpRecords(heldWs.recordFile)).toHaveLength(1);
        }

        const pendingLive = await runHeld(["pending", "--json"]);
        expect(pendingLive).toMatchObject({ kind: "envelope", exitCode: 0 });
        if (pendingLive.kind === "envelope") {
          const cases = readPendingCases(pendingLive.envelope.result.data);
          expect(cases).toHaveLength(1);
          expect(cases[0]).toMatchObject({
            commandIdentity: "credentials.exec",
            rule: heldWs.expectedDigest,
            adapter: adapterName,
          });
        }

        writeFileSync(heldWs.stopFile, "stop");
        const firstDone = await heldRun;
        heldSettled = true;
        expect(firstDone).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
        });
        expect(await runHeld(["pending", "--json"])).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: { result: { data: { cases: [] } } },
        });
      } finally {
        if (heldWs !== undefined) {
          writeStopFileBestEffort(heldWs.stopFile);
        }
        await settleHeldRunBestEffort({
          settled: heldSettled,
          stopFile: heldWs?.stopFile,
          firstRun: heldRun,
          liveChildPid,
        });
        qualified.cleanup();
        rmSync(root, { recursive: true, force: true });
      }
    }, 20_000);

    test("check 8b: SIGKILL crash leaves unresolved case in pending and next exec supersedes it", async () => {
      const root = testFolder(`ac9-c8-kill-${adapterName}-`);
      const sigkillState = createQualifiedStateRoot(root);
      let cliProc: ReturnType<typeof Bun.spawn> | undefined;
      let orphanedPid: number | undefined;
      try {
        const killWs = createWaitingServiceAccountWorkspace(root, {
          label: "sigkill-rule",
          name: "SIGKILL rule",
          vaultChar: "c",
          itemChar: "d",
          secretValue: `sigkill-${adapterName}`,
          adapter: adapterName,
        });
        const binaryPath = join(root, "credentials-sigkill");
        const compiled = compileTestBinary({
          cwd: root,
          outfile: binaryPath,
          policyPath: killWs.policyPath,
          stateRoot: sigkillState.stateRoot,
          opPath: killWs.opPath,
          opSha256: killWs.opSha256,
          securityPath: killWs.securityPath,
          keychainSecretValue: killWs.secretValue,
        });
        expect(compiled.exitCode).toBe(0);

        cliProc = Bun.spawn(
          [
            binaryPath,
            "exec",
            "--label",
            "sigkill-rule",
            "--program",
            killWs.childPath,
            "--json",
          ],
          {
            cwd: killWs.callerFolder,
            env: {},
            stdout: "ignore",
            stderr: "ignore",
          },
        );
        orphanedPid = Number.parseInt(
          await waitForFileContent(killWs.readyFile, 10_000),
          10,
        );
        cliProc.kill("SIGKILL");
        await cliProc.exited;
        cliProc = undefined;

        const runCompiled = (args: readonly string[]) =>
          Bun.spawnSync([binaryPath, ...args], {
            cwd: killWs.callerFolder,
            env: {},
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
            killSignal: "SIGKILL",
          });

        const pendingAfterKill = runCompiled(["pending", "--json"]);
        expect(pendingAfterKill.exitedDueToTimeout).toBe(false);
        expect(pendingAfterKill.exitCode).toBe(0);
        const pendingCases = readPendingCasesFromEnvelopeJson(
          pendingAfterKill.stdout.toString(),
        );
        expect(pendingCases).toHaveLength(1);
        expect(pendingCases[0]).toMatchObject({
          commandIdentity: "credentials.exec",
          rule: killWs.expectedDigest,
          adapter: adapterName,
        });

        writeFileSync(killWs.stopFile, "stop");
        const superseded = runCompiled([
          "exec",
          "--label",
          "sigkill-rule",
          "--program",
          killWs.childPath,
          "--json",
        ]);
        expect(superseded.exitedDueToTimeout).toBe(false);
        expect(superseded.exitCode).toBe(0);
        expect(superseded.stdout.toString()).toContain("SUCCESS_COMPLETED");

        const pendingCleared = runCompiled(["pending", "--json"]);
        expect(pendingCleared.exitedDueToTimeout).toBe(false);
        expect(pendingCleared.exitCode).toBe(0);
        expect(
          readPendingCasesFromEnvelopeJson(pendingCleared.stdout.toString()),
        ).toEqual([]);
      } finally {
        if (cliProc !== undefined) {
          cliProc.kill("SIGKILL");
          await cliProc.exited;
        }
        if (orphanedPid !== undefined && isProcessAlive(orphanedPid)) {
          killPidBestEffort(orphanedPid);
        }
        sigkillState.cleanup();
        rmSync(root, { recursive: true, force: true });
      }
    }, 25_000);

    test("check 8c: wider-scope unresolved case refuses exec with _UNRESOLVED and zero op reads", async () => {
      const root = testFolder(`ac9-c8-unres-${adapterName}-`);
      const unresolvedState = createQualifiedStateRoot(root);
      try {
        const unresWs = createWaitingServiceAccountWorkspace(root, {
          label: "unres-rule",
          name: "Unresolved rule",
          vaultChar: "e",
          itemChar: "f",
          secretValue: `unres-${adapterName}`,
          adapter: adapterName,
        });
        await seedWiderScopeUnresolvedCase(
          unresolvedState.stateRoot,
          unresWs.expectedDigest,
        );
        const unresCaller = unresWs.callerFolder;
        let unresKeychainCalls = 0;
        const unresBuilt = testBuild({
          policyPath: unresWs.policyPath,
          stateRoot: unresolvedState.stateRoot,
          opPath: unresWs.opPath,
          opSha256: unresWs.opSha256,
          securityPath: unresWs.securityPath,
          ...rootChainHostForPolicy(unresWs.policyPath),
          readKeychainSecret: () => {
            unresKeychainCalls += 1;
            return Promise.resolve(unresWs.secretValue);
          },
          userHome: unresWs.userHome,
          callerFolder: () => unresCaller,
        });
        const blocked = await runInProcess(
          unresBuilt.contract,
          unresBuilt.setup,
        )([
          "exec",
          "--label",
          "unres-rule",
          "--program",
          unresWs.childPath,
          "--json",
        ]);
        expect(blocked).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: { causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED" },
          },
        });
        if (blocked.kind === "envelope") {
          expect(blocked.envelope.result.repairAction).toContain(
            "repair-custody",
          );
        }
        expect(readOpRecords(unresWs.recordFile)).toEqual([]);
        expect(unresKeychainCalls).toBe(0);
      } finally {
        unresolvedState.cleanup();
        rmSync(root, { recursive: true, force: true });
      }
    });

    test("check 9b: stalled op double finishes within 15_000 ms for exec, check, and check --label with zero survivors", async () => {
      const root = testFolder(`ac9-c9-stall-${adapterName}-`);
      const trackedPids: number[] = [];
      try {
        const userHome = join(root, "home");
        const workingFolder = join(root, "work");
        const callerFolder = join(root, "caller");
        mkdirSync(userHome, { recursive: true, mode: 0o700 });
        mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
        mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

        const tokenPath = join(root, "sa-token");
        writeFileSync(tokenPath, `ops_c9s_${adapterName}\n`, { mode: 0o600 });

        const dummyChild = join(root, "dummy-child.ts");
        writeFileSync(dummyChild, `#!${process.execPath}\nprocess.exit(0);\n`, {
          mode: 0o700,
        });
        chmodSync(dummyChild, 0o700);
        const makeStall = (name: string) =>
          createStallOperationBuild({
            root,
            name,
            tokenPath,
            dummyChild,
            workingFolder,
            userHome,
            callerFolder,
            adapter: adapterName,
          });
        const runStall = async (
          entry: ReturnType<typeof makeStall>,
          argv: readonly string[],
        ) => {
          const startedAt = performance.now();
          const result = await runInProcess(
            entry.built.contract,
            entry.built.setup,
          )(argv);
          const elapsedMs = performance.now() - startedAt;
          if (existsSync(entry.pidFile)) {
            const pid = Number(readFileSync(entry.pidFile, "utf8").trim());
            trackedPids.push(pid);
          }
          return { result, elapsedMs };
        };

        const [execOut, scopeOut, refOut] = await Promise.all([
          runStall(makeStall("exec-stall"), [
            "exec",
            "--label",
            "stall-rule",
            "--program",
            dummyChild,
            "--json",
          ]),
          runStall(makeStall("scope-stall"), ["check", "--json"]),
          runStall(makeStall("ref-stall"), [
            "check",
            "--label",
            "stall-rule",
            "--json",
          ]),
        ]);
        expect(execOut.result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" } },
        });
        expect(execOut.elapsedMs).toBeLessThanOrEqual(15_000);
        expect(scopeOut.result).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              data: {
                scopes: [{ scope: "stall-scope", readiness: "unavailable" }],
              },
            },
          },
        });
        expect(scopeOut.elapsedMs).toBeLessThanOrEqual(15_000);
        expect(refOut.result).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: { data: { label: "stall-rule", readiness: "unavailable" } },
          },
        });
        expect(refOut.elapsedMs).toBeLessThanOrEqual(15_000);
        expect(assertNoSurvivors(trackedPids)).toEqual({
          allDead: true,
          survivors: [],
        });
      } finally {
        for (const pid of trackedPids) {
          if (isProcessAlive(pid)) killGroupBestEffort(pid);
          if (isProcessAlive(pid)) killPidBestEffort(pid);
        }
        rmSync(root, { recursive: true, force: true });
      }
    }, 25_000);
  },
);
