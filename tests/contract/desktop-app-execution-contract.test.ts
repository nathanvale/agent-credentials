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
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  makeReleaseScopeSettings,
  readOpRecords,
  releaseAdapterNames,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { createReleaseSuiteWorkspace } from "../support/desktop-app-fixtures.ts";
import {
  assertNoSurvivors,
  isProcessAlive,
  killGroupBestEffort,
  killPidBestEffort,
  parsePidsRecord,
  writeSigtermIgnoringGroupProgram,
} from "../support/execution-timeout-fixtures.ts";
import {
  compileTestBinary,
  createCheck5Workspace,
} from "../support/launch-shim-fixtures.ts";
import {
  createSecretScanWorkspace,
  runCredentialsSubprocess,
  scanCapturedRun,
  setupPrintingChildSuite,
  writeCliRunner,
  writeLeakyOpDouble,
} from "../support/read-once-secret-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const envBinary = join("/", "usr", "bin", "env");

describe.each(releaseAdapterNames)(
  "spec 1 checks 5, 6, 7, and 9a for %s adapter (all release adapters registered)",
  (adapterName) => {
    test("check 5: compiled binary under /usr/bin/env -i ignores planted caller files and env vars", () => {
      const ws = createCheck5Workspace(`ac9-c5-${adapterName}-`, {
        adapter: adapterName,
      });
      try {
        const binaryPath = join(ws.root, "credentials-test");
        const compiled = compileTestBinary({
          cwd: ws.root,
          outfile: binaryPath,
          policyPath: ws.policyPath,
          stateRoot: ws.stateRoot,
          opPath: ws.opPath,
          opSha256: ws.opSha256,
        });
        expect(compiled.exitCode).toBe(0);

        const ran = Bun.spawnSync(
          [
            envBinary,
            "-i",
            "--",
            binaryPath,
            "exec",
            "--label",
            "check5-rule",
            "--program",
            ws.childPath,
            "--json",
          ],
          {
            cwd: ws.callerFolder,
            env: ws.plantedEnv,
            stdout: "pipe",
            stderr: "pipe",
            timeout: 20_000,
            killSignal: "SIGKILL",
          },
        );
        expect(ran.exitedDueToTimeout).toBe(false);
        expect(ran.exitCode).toBe(0);
        expect(ran.stdout.toString()).toContain("SUCCESS_COMPLETED");
        expect(existsSync(ws.markers.bunfig)).toBe(false);
        expect(existsSync(ws.markers.ps4)).toBe(false);
        expect(existsSync(ws.markers.zdotdir)).toBe(false);
        expect(existsSync(ws.markers.bunOptions)).toBe(false);
        expect(existsSync(ws.markers.fakeOp)).toBe(false);
        expect(existsSync(ws.markers.callerHook)).toBe(false);
        expect(existsSync(ws.markers.workingHook)).toBe(true);

        const records = readOpRecords(ws.recordFile);
        expect(records).toHaveLength(1);
        if (adapterName === "desktop-app") {
          expect(records[0]?.argv.slice(0, 3)).toEqual([
            "read",
            "--account",
            ws.account,
          ]);
          expect(records[0]?.env.OP_SERVICE_ACCOUNT_TOKEN).toBeUndefined();
        } else {
          expect(records[0]?.env.OP_SERVICE_ACCOUNT_TOKEN).toBe(ws.tokenValue);
        }
      } finally {
        rmSync(ws.root, { recursive: true, force: true });
      }
    });

    test("check 7: five-sink scan finds zero leaked bytes from printing children and failing leaky op double", () => {
      const root = testFolder(`ac9-c7-${adapterName}-`);
      try {
        const ws = createSecretScanWorkspace(root);
        const secretValue = `SECRET_C7_${adapterName}_${randomBytes(8).toString("hex")}`;
        const argOne = `ARG_C7_A_${randomBytes(6).toString("hex")}`;
        const argTwo = `ARG_C7_B_${randomBytes(6).toString("hex")}`;
        const forbidden = [secretValue, argOne, argTwo];

        const suite = setupPrintingChildSuite(
          root,
          ws,
          secretValue,
          [argOne, argTwo],
          adapterName,
        );
        for (const entry of suite.cases) {
          rmSync(entry.markerFile, { force: true });
          const ran = runCredentialsSubprocess(
            suite.runnerPath,
            [
              "exec",
              "--label",
              entry.label,
              "--program",
              entry.program,
              "--arg",
              argOne,
              "--arg",
              argTwo,
              "--json",
            ],
            ws.callerFolder,
          );
          expect(ran.exitCode).toBe(entry.expectedExit);
          expect(ran.stdout).toContain(entry.expectedCause);
          expect(existsSync(entry.markerFile)).toBe(true);
          expect(scanCapturedRun(ran, ran.stdout, ws, forbidden)).toEqual({
            clean: true,
            hits: [],
          });
        }

        const leakyRoot = join(root, "leaky-op");
        mkdirSync(leakyRoot, { recursive: true, mode: 0o700 });
        const leakyWs = createSecretScanWorkspace(leakyRoot);
        const leakySecret = `LEAKY_OP_${adapterName}_${randomBytes(8).toString("hex")}`;
        const leakyOp = writeLeakyOpDouble(leakyRoot, {
          fileName: "leaky-op.ts",
          secretValue: leakySecret,
          failWithLeak: true,
        });
        const dummyChild = join(leakyRoot, "dummy-child.ts");
        writeFileSync(dummyChild, `#!${process.execPath}\nprocess.exit(0);\n`, {
          mode: 0o700,
        });
        chmodSync(dummyChild, 0o700);
        const leakyPolicy = writePolicyFile(
          join(leakyRoot, "policy-dir"),
          "policy.json",
          {
            scopes: {
              "leaky-scope": makeReleaseScopeSettings(adapterName, {
                vaultId: makeFixtureId("a"),
                tokenPath: leakyWs.tokenPath,
                account: "acct-leaky-c7",
              }),
            },
            rules: [
              {
                label: "leaky-rule",
                name: "Leaky op rule",
                scope: "leaky-scope",
                reference: makeFixtureOpReference("a", "b", "credential"),
                program: dummyChild,
                args: [],
                cwd: leakyWs.workingFolder,
              },
            ],
          },
        );
        const leakyRunner = writeCliRunner(leakyRoot, {
          policyPath: leakyPolicy,
          stateRoot: leakyWs.stateRoot,
          opPath: leakyOp.path,
          opSha256: leakyOp.sha256,
          userHome: leakyWs.userHome,
          diagnosticsStateHome: leakyWs.diagnosticsStateHome,
        });

        for (const argv of [
          ["exec", "--label", "leaky-rule", "--program", dummyChild, "--json"],
          ["check", "--json"],
          ["check", "--label", "leaky-rule", "--json"],
        ]) {
          const ran = runCredentialsSubprocess(
            leakyRunner,
            argv,
            leakyWs.callerFolder,
          );
          expect(
            scanCapturedRun(ran, ran.stdout, leakyWs, [leakySecret]),
          ).toEqual({
            clean: true,
            hits: [],
          });
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    test("check 6: caller folder equal to, inside, or containing working folder refuses with zero op calls", async () => {
      const root = testFolder(`ac9-c6-${adapterName}-`);
      try {
        const ws = createReleaseSuiteWorkspace(root, adapterName, "normal");
        const insideWorking = join(ws.workingFolder, "nested");
        mkdirSync(insideWorking, { recursive: true, mode: 0o700 });

        for (const badCaller of [ws.workingFolder, insideWorking, root]) {
          const tripwireBuilt = testBuild({
            policyPath: ws.policyPath,
            stateRoot: ws.stateRoot,
            opPath: ws.opDouble.path,
            opSha256: ws.opDouble.sha256,
            userHome: ws.userHome,
            callerFolder: () => badCaller,
          });
          const refused = await runInProcess(
            tripwireBuilt.contract,
            tripwireBuilt.setup,
          )([
            "exec",
            "--label",
            "rule-stdin",
            "--program",
            ws.stdinChild,
            "--arg",
            "--mode",
            "--arg",
            "stdin",
            "--json",
          ]);
          expect(refused).toMatchObject({
            kind: "envelope",
            exitCode: 3,
            envelope: {
              result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" },
            },
          });
        }
        expect(readOpRecords(ws.recordFile)).toEqual([]);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    test("check 9a: process-group SIGTERM-to-SIGKILL timeout leaves zero survivors", async () => {
      const root = testFolder(`ac9-c9-grp-${adapterName}-`);
      let childPid: number | undefined;
      let grandchildPid: number | undefined;
      try {
        const userHome = join(root, "home");
        const workingFolder = join(root, "work");
        const callerFolder = join(root, "caller");
        mkdirSync(userHome, { recursive: true, mode: 0o700 });
        mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
        mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

        const tokenPath = join(root, "sa-token");
        writeFileSync(tokenPath, `ops_c9_${adapterName}\n`, { mode: 0o600 });

        const opDouble = writeOpDouble(root, {
          recordFile: join(root, "op-group.jsonl"),
          secretValue: `c9-secret-${adapterName}`,
        });
        const pidsFile = join(root, "pids.json");
        const termMarkerFile = join(root, "sigterm.txt");
        const groupProgram = writeSigtermIgnoringGroupProgram(root, {
          fileName: "ignore-sigterm.ts",
          pidsFile,
          termMarkerFile,
          grandchildDetached: false,
        });
        const groupPolicy = writePolicyFile(
          join(root, "group-policy"),
          "policy.json",
          {
            scopes: {
              "group-scope": makeReleaseScopeSettings(adapterName, {
                vaultId: makeFixtureId("a"),
                tokenPath,
                account: `acct-c9-group-${adapterName}`,
              }),
            },
            rules: [
              {
                label: "group-timeout-rule",
                name: "Group timeout rule",
                scope: "group-scope",
                reference: makeFixtureOpReference("a", "b", "credential"),
                program: groupProgram,
                args: [],
                cwd: workingFolder,
                timeoutMs: 1_000,
              },
            ],
          },
        );
        const groupBuilt = testBuild({
          policyPath: groupPolicy,
          stateRoot: join(root, "group-state"),
          opPath: opDouble.path,
          opSha256: opDouble.sha256,
          userHome,
          callerFolder: () => callerFolder,
        });

        const groupStarted = performance.now();
        const groupResult = await runInProcess(
          groupBuilt.contract,
          groupBuilt.setup,
        )([
          "exec",
          "--label",
          "group-timeout-rule",
          "--program",
          groupProgram,
          "--json",
        ]);
        const groupElapsed = performance.now() - groupStarted;
        expect(groupResult).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: {
              causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT",
              repairAction: "none",
            },
          },
        });
        expect(groupElapsed).toBeGreaterThanOrEqual(2_800);
        expect(groupElapsed).toBeLessThan(5_000);
        expect(readFileSync(termMarkerFile, "utf8")).toBe("SIGTERM");
        const pids = parsePidsRecord(readFileSync(pidsFile, "utf8"));
        childPid = pids.childPid;
        grandchildPid = pids.grandchildPid;
        expect(assertNoSurvivors([childPid, grandchildPid])).toEqual({
          allDead: true,
          survivors: [],
        });
      } finally {
        if (childPid !== undefined && isProcessAlive(childPid)) {
          killGroupBestEffort(childPid);
        }
        if (grandchildPid !== undefined && isProcessAlive(grandchildPid)) {
          killPidBestEffort(grandchildPid);
        }
        rmSync(root, { recursive: true, force: true });
      }
    }, 15_000);
  },
);
