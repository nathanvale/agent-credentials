import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { checkSecretZeroization } from "../../scripts/native-source-scan.ts";
import {
  fnv1a64,
  frontDeliveryVariable,
  frontLabel,
  frontSecretValue,
  frontServerArguments,
  readServerReport,
  removeServiceFrontWorkspace,
  type ServiceFrontWorkspace,
  setupServiceFrontWorkspace,
  startServiceFront,
  stopServiceFront,
} from "../support/service-front-fixtures.ts";
import {
  readJournalEntries,
  startedServiceLaunches,
} from "../support/service-launch-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const runsAsRoot = process.getuid?.() === 0;
const fixedServicePath = [join("/", "usr", "bin"), join("/", "bin")].join(":");

function resultOf(standardOutput: string): Readonly<Record<string, unknown>> {
  const parsed: unknown = JSON.parse(standardOutput);
  const result: unknown =
    typeof parsed === "object" && parsed !== null
      ? Object.entries(parsed).find(([key]) => key === "result")?.[1]
      : undefined;
  if (typeof result !== "object" || result === null) {
    throw new Error(`No result in the command's output: ${standardOutput}`);
  }
  return Object.fromEntries(Object.entries(result));
}

describe.if(process.platform === "darwin" && !runsAsRoot)(
  "Service front hand-off with release-shaped binaries",
  () => {
    let workspace: ServiceFrontWorkspace | undefined;

    function requireWorkspace(): ServiceFrontWorkspace {
      if (workspace === undefined) throw new Error("No workspace was built.");
      return workspace;
    }

    beforeAll(() => {
      workspace = setupServiceFrontWorkspace(repoRoot);
    }, 180_000);

    afterAll(() => {
      removeServiceFrontWorkspace(workspace);
    });

    test("the front becomes the server: the secret only in its environment, no descriptor 3, a fixed PATH, default signals, an appended log, a pid file and one started launch", async () => {
      const ws = requireWorkspace();
      const label = frontLabel.starts;
      const logFile = join(ws.logFolder, `${label}.log`);
      const pidFile = join(ws.runFolder, `${label}.pid`);
      const startedBefore = startedServiceLaunches(ws.stateRoot).length;

      const run = startServiceFront(ws, ws.frontBin, label);
      try {
        const report = await readServerReport(ws, label, run);
        expect(report).toEqual({
          pid: run.pid,
          uid: ws.uid,
          euid: ws.uid,
          gid: ws.gid,
          egid: ws.gid,
          groups: report.groups,
          workingFolder: ws.workingFolder,
          argv: [
            ws.serverBin,
            ws.reportPath(label),
            frontDeliveryVariable,
            ...frontServerArguments,
          ],
          environmentNames: ["PATH", frontDeliveryVariable],
          path: fixedServicePath,
          secretPresent: true,
          secretLength: Buffer.byteLength(frontSecretValue),
          secretHash: fnv1a64(frontSecretValue),
          openDescriptors: [0, 1, 2],
          standardOutputAppends: true,
          blockedSignals: [],
          ignoredSignals: [],
          parentPid: report.parentPid,
        });
        expect(readFileSync(pidFile, "utf8")).toBe(`${String(run.pid)}\n`);
        const output = await run.standardOutput;
        expect(resultOf(output)).toMatchObject({
          causeCode: "SUCCESS_COMPLETED",
          data: { label, serviceUser: `_ac-${label}` },
        });
        expect(output).not.toContain(frontSecretValue);
        expect(await run.standardError).toBe("");
        expect(startedServiceLaunches(ws.stateRoot)).toHaveLength(
          startedBefore + 1,
        );
      } finally {
        expect(await stopServiceFront(run)).toBe(0);
      }
      expect(readFileSync(logFile, "utf8")).toBe(
        "SERVER_STANDARD_OUTPUT_LINE\nSERVER_STANDARD_ERROR_LINE\n",
      );

      rmSync(ws.reportPath(label));
      const again = startServiceFront(ws, ws.frontBin, label);
      try {
        const report = await readServerReport(ws, label, again);
        expect(report.pid).toBe(again.pid);
        expect(readFileSync(pidFile, "utf8")).toBe(`${String(again.pid)}\n`);
      } finally {
        await stopServiceFront(again);
      }
      expect(readFileSync(logFile, "utf8")).toBe(
        "SERVER_STANDARD_OUTPUT_LINE\nSERVER_STANDARD_ERROR_LINE\n".repeat(2),
      );
    }, 60_000);

    test.each([
      [frontLabel.noExecutable, "executable-missing"],
      [frontLabel.noWorkingFolder, "working-folder-unavailable"],
      [frontLabel.linkedLog, "log-unavailable"],
      [frontLabel.blockedPid, "pid-file-unavailable"],
    ] as const)(
      "a front that cannot start %s answers failed (%s), exits non-zero, and no started launch is journalled",
      async (label, cause) => {
        const ws = requireWorkspace();
        const logFile = join(ws.logFolder, `${label}.log`);
        const pidFile = join(ws.runFolder, `${label}.pid`);
        const linkTarget = join(ws.root, "link-target.log");
        if (label === frontLabel.linkedLog) {
          writeFileSync(linkTarget, "");
          symlinkSync(linkTarget, logFile);
        }
        if (label === frontLabel.blockedPid) {
          mkdirSync(pidFile, { recursive: true });
        }
        const startedBefore = startedServiceLaunches(ws.stateRoot).length;

        const run = startServiceFront(ws, ws.frontBin, label);
        const exitCode = await run.exited;
        expect(exitCode).toBe(3);
        const result = resultOf(await run.standardOutput);
        expect(result).toMatchObject({
          causeCode: "DOMAIN_CREDENTIALS_SERVICE_HANDOFF_FAILED",
          outcome: "failed",
          transactionState: "unknown",
        });
        const standardError = await run.standardError;
        expect(standardError).toContain(`(${cause})`);
        expect(standardError).toContain("Repair:");
        expect(standardError).not.toContain(frontSecretValue);
        expect(existsSync(ws.reportPath(label))).toBe(false);
        expect(startedServiceLaunches(ws.stateRoot)).toHaveLength(
          startedBefore,
        );
        if (label === frontLabel.linkedLog) {
          expect(readFileSync(linkTarget, "utf8")).toBe("");
        }
        if (label !== frontLabel.blockedPid && existsSync(pidFile)) {
          expect(readFileSync(pidFile, "utf8")).toBe("");
        }
      },
      60_000,
    );

    test("a non-root caller of the real binaries is refused with DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT and nothing is started, logged or journalled", async () => {
      const ws = requireWorkspace();
      const label = frontLabel.starts;
      rmSync(ws.reportPath(label), { force: true });
      const logFile = join(ws.logFolder, `${label}.log`);
      const logBefore = existsSync(logFile)
        ? readFileSync(logFile, "utf8")
        : "";
      const journalBefore = readJournalEntries(ws.stateRoot).length;

      const run = startServiceFront(ws, ws.agentFrontBin, label);
      expect(await run.exited).toBe(3);
      expect(resultOf(await run.standardOutput)).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
        outcome: "refused",
        exitCode: 3,
      });
      expect(String(resultOf(await run.standardOutput).repairAction)).toContain(
        "run-as-root",
      );
      expect(existsSync(ws.reportPath(label))).toBe(false);
      expect(existsSync(logFile) ? readFileSync(logFile, "utf8") : "").toBe(
        logBefore,
      );
      expect(readJournalEntries(ws.stateRoot)).toHaveLength(journalBefore);
    }, 60_000);

    test("a release-shaped launcher carries no test seam, and each test build carries its own", async () => {
      const ws = requireWorkspace();
      const outDir = testFolder("ac8-release-shaped-");
      try {
        const built = await runBuildRelease(
          [
            "--out-dir",
            outDir,
            "--expect-uid",
            String(ws.uid),
            "--allow-non-root-for-tests",
          ],
          repoRoot,
        );
        expect(built).toMatchObject({ ok: true });
        const release = readFileSync(join(outDir, "credentials"));
        const selfSwitchMark = "test-user-switch-as-root";
        const pauseMark = ".resume";
        expect(release.includes(selfSwitchMark)).toBe(false);
        expect(release.includes(pauseMark)).toBe(false);
        expect(release.includes("front-not-root")).toBe(true);
        expect(readFileSync(ws.frontBin).includes(selfSwitchMark)).toBe(true);
        expect(readFileSync(ws.frontBin).includes(pauseMark)).toBe(false);
        expect(readFileSync(ws.pausingFrontBin).includes(pauseMark)).toBe(true);
      } finally {
        rmSync(outDir, { recursive: true, force: true });
      }
    }, 120_000);
  },
);

describe("Service front source gates", () => {
  test("native/service-front.c wipes its launch plan with memset_s, and the gate notices when the wipe is gone", () => {
    const source = readFileSync(
      join(repoRoot, "native", "service-front.c"),
      "utf8",
    );
    expect(checkSecretZeroization(source, "launch_plan")).toBe(true);
    expect(checkSecretZeroization(source)).toBe(false);
    const withoutWipe = source.replaceAll(
      /memset_s\(&launch_plan,[^;]*;/g,
      ";",
    );
    expect(withoutWipe).not.toBe(source);
    expect(checkSecretZeroization(withoutWipe, "launch_plan")).toBe(false);
  });
});
