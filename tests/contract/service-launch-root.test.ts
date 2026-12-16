import { afterAll, describe, expect } from "bun:test";
import { existsSync, readFileSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { runMacosGoldenPathLifecycle } from "../support/service-launch-root-plan.ts";
import { rootTest } from "../support/root-test.ts";
import { scanForSecret } from "../support/secret-scan.ts";
import {
  frontDeliveryVariable,
  frontServerArguments,
} from "../support/service-front-fixtures.ts";
import {
  fnv1a64,
  readServerReportAt,
} from "../support/service-front-report.ts";
import {
  buildServiceFrontDouble,
  closedServiceLaunches,
  readLedgerRows,
  readRefusedMarkers,
  runServiceLaunchCommand,
  setupServiceLaunchWorkspace,
  startedServiceLaunches,
} from "../support/service-launch-fixtures.ts";
import {
  type LaunchdWorkspace,
  launchdLabel,
  setupLaunchdWorkspace,
  startLaunchdJob,
  stopLaunchdJobs,
  sweepLaunchdWorkspace,
  waitForLaunchdFile,
  waitForLaunchdLines,
} from "../support/service-launch-root-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const fixedServicePath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
const crashLoopMilliseconds = 150_000;
const markerStopsLine = "a Refused marker stops this Service rule";
const agentUserName = process.env.SUDO_USER ?? "nobody";

let sharedWorkspace: LaunchdWorkspace | undefined;

async function withLaunchdWorkspace(
  body: (workspace: LaunchdWorkspace) => Promise<void>,
): Promise<void> {
  sharedWorkspace ??= await setupLaunchdWorkspace(repoRoot);
  stopLaunchdJobs();
  try {
    await body(sharedWorkspace);
  } finally {
    stopLaunchdJobs();
  }
}

function ledgerKinds(workspace: LaunchdWorkspace, label: string): string[] {
  return readLedgerRows(workspace)
    .filter((row) => row.label === label)
    .map((row) => row.kind);
}

describe("credentials service launch as real root", () => {
  afterAll(() => {
    if (sharedWorkspace !== undefined) sweepLaunchdWorkspace();
  });

  rootTest(
    "as real root, service launch passes the root gate and hands the Service front its launch plan",
    ["linux", "darwin"],
    async () => {
      const workspace = setupServiceLaunchWorkspace();
      try {
        const front = buildServiceFrontDouble([{ kind: "ready" }]);
        const ran = await runServiceLaunchCommand({
          workspace,
          policyPath: workspace.writePolicy({
            serviceRules: [workspace.serviceRule],
          }),
          serviceFront: front.seam,
        });
        expect(process.getuid?.()).toBe(0);
        expect(ran.result).toMatchObject({
          causeCode: "SUCCESS_COMPLETED",
          exitCode: 0,
        });
        expect(ran.secretReads).toBe(1);
        expect(front.handed).toHaveLength(1);
        expect(startedServiceLaunches(workspace)).toHaveLength(1);
      } finally {
        rmSync(workspace.root, { recursive: true, force: true });
      }
    },
  );

  rootTest(
    "launchd starts the Service front, which switches to the Service user and becomes the server",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.starts;
        const frontBytes = readFileSync(ws.frontBin);
        expect(frontBytes.includes(".resume")).toBe(false);
        expect(frontBytes.includes("test-user-switch-as-root")).toBe(false);
        expect(frontBytes.includes("front-not-root")).toBe(true);
        expect(readFileSync(ws.releaseBin).includes(ws.secretValue)).toBe(
          false,
        );

        startLaunchdJob(ws, label);
        await waitForLaunchdFile(
          ws,
          label,
          ws.reportPath(label),
          "the server's report",
        );
        const pidFile = join(ws.runFolder, `${label}.pid`);
        const frontPid = Number(readFileSync(pidFile, "utf8").trim());
        expect(frontPid).toBeGreaterThan(1);
        const report = readServerReportAt(ws.reportPath(label));
        expect({ ...report, groups: [] }).toEqual({
          pid: frontPid,
          uid: ws.serviceUid,
          euid: ws.serviceUid,
          gid: ws.serviceGid,
          egid: ws.serviceGid,
          groups: [],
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
          secretLength: Buffer.byteLength(ws.secretValue),
          secretHash: fnv1a64(ws.secretValue),
          openDescriptors: [0, 1, 2],
          standardOutputAppends: true,
          blockedSignals: [],
          ignoredSignals: [],
          parentPid: 1,
        });
        expect(report.groups).toContain(ws.serviceGid);
        expect(report.groups).toContain(ws.extraGid);
        expect(report.groups).not.toContain(0);
        expect(readFileSync(join(ws.logFolder, `${label}.log`), "utf8")).toBe(
          "SERVER_STANDARD_OUTPUT_LINE\nSERVER_STANDARD_ERROR_LINE\n",
        );
        expect(ledgerKinds(ws, label)).toEqual(["launch", "started"]);
        const output = await waitForLaunchdFile(
          ws,
          label,
          ws.launchdOutput(label),
          "the launch command's result",
        );
        expect(output).toContain('"causeCode":"SUCCESS_COMPLETED"');
        expect(
          scanForSecret(ws.secretValue, [
            { kind: "argv" },
            { kind: "text", name: "status output", text: output },
            { kind: "files", name: "logs", roots: [ws.logFolder] },
            {
              kind: "files",
              name: "journal, ledger, markers and pid files",
              roots: [ws.serviceState, ws.runFolder],
            },
          ]),
        ).toEqual([]);
      });
    },
    240_000,
  );

  rootTest(
    "a Service launch is journalled under a root-only-private Service state folder that holds its ledger",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.starts;
        startLaunchdJob(ws, label);
        await waitForLaunchdFile(
          ws,
          label,
          ws.reportPath(label),
          "the server's report",
        );
        await waitForLaunchdFile(
          ws,
          label,
          ws.launchdOutput(label),
          "the launch command's result",
        );
        const owned = [
          ws.serviceState,
          join(ws.serviceState, "ledger"),
          join(ws.serviceState, "ledger", label),
        ].map((path) => {
          const stat = statSync(path);
          return { uid: stat.uid, shared: stat.mode & 0o077 };
        });
        expect(owned).toEqual([
          { uid: 0, shared: 0 },
          { uid: 0, shared: 0 },
          { uid: 0, shared: 0 },
        ]);
        expect(
          closedServiceLaunches(join(ws.serviceState, "journal")).length,
        ).toBeGreaterThanOrEqual(1);
      });
    },
    240_000,
  );

  rootTest(
    "an edited launchd job naming root's group and another user's environment still runs the server as the Service user",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.starts;
        startLaunchdJob(ws, label, {
          userName: "root",
          groupName: ws.extraGroupName,
          environment: {
            USER: "nobody",
            LOGNAME: "nobody",
            HOME: join("/", "var", "empty"),
          },
        });
        await waitForLaunchdFile(
          ws,
          label,
          ws.reportPath(label),
          "the server's report",
        );
        const report = readServerReportAt(ws.reportPath(label));
        expect({
          uid: report.uid,
          euid: report.euid,
          gid: report.gid,
          egid: report.egid,
          environmentNames: report.environmentNames,
        }).toEqual({
          uid: ws.serviceUid,
          euid: ws.serviceUid,
          gid: ws.serviceGid,
          egid: ws.serviceGid,
          environmentNames: ["PATH", frontDeliveryVariable],
        });
      });
    },
    240_000,
  );

  rootTest(
    "an edited launchd job naming another user starts a front that is not root: no server starts and no Service state is written",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.starts;
        startLaunchdJob(ws, label, { userName: agentUserName });
        await waitForLaunchdLines({
          workspace: ws,
          label,
          path: ws.launchdOutput(label),
          needle: '"causeCode":"DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT"',
          atLeast: 1,
          timeoutMilliseconds: 60_000,
        });
        expect(existsSync(ws.reportPath(label))).toBe(false);
        expect(ledgerKinds(ws, label)).toEqual([]);
        expect(readRefusedMarkers(ws)).toEqual({});
        expect(existsSync(join(ws.runFolder, `${label}.pid`))).toBe(false);
      });
    },
    240_000,
  );

  rootTest(
    "launchd starts a Service front for a rule whose Service user is absent, and it answers failed",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.noUser;
        startLaunchdJob(ws, label);
        const output = await waitForLaunchdFile(
          ws,
          label,
          ws.launchdOutput(label),
          "the launch command's result",
        );
        expect(output).toContain(
          '"causeCode":"DOMAIN_CREDENTIALS_UNAVAILABLE"',
        );
        expect(output).toContain("Service user");
        const standardError = readFileSync(ws.launchdError(label), "utf8");
        expect(standardError).toContain("(service-user-unavailable)");
        expect(standardError).toContain("Repair:");
        expect(startedServiceLaunches(ws)).toEqual([]);
        expect(existsSync(ws.reportPath(label))).toBe(false);
        expect(existsSync(join(ws.runFolder, `${label}.pid`))).toBe(false);
      });
    },
    240_000,
  );

  rootTest(
    "launchd restarts a failing Service rule until its fifth launch, then the Service front writes a crash-loop marker and later starts read nothing",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.crashLoop;
        const marker = join(ws.serviceState, "refused", label);
        startLaunchdJob(ws, label);
        expect(
          await waitForLaunchdFile(
            ws,
            label,
            marker,
            "the crash-loop Refused marker",
            crashLoopMilliseconds,
          ),
        ).toBe("crash-loop");
        await waitForLaunchdLines({
          workspace: ws,
          label,
          path: ws.launchdError(label),
          needle: markerStopsLine,
          atLeast: 2,
          timeoutMilliseconds: 90_000,
        });
        expect(ledgerKinds(ws, label)).toEqual([
          "launch",
          "started",
          "launch",
          "started",
          "launch",
          "started",
          "launch",
          "started",
          "launch",
          "started",
        ]);
      });
    },
    360_000,
  );

  rootTest(
    "a missing secret is started exactly once: the Service front leaves a secret-missing marker and launchd's restarts read nothing",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.missingKey;
        const marker = join(ws.serviceState, "refused", label);
        startLaunchdJob(ws, label);
        expect(
          await waitForLaunchdFile(
            ws,
            label,
            marker,
            "the secret-missing Refused marker",
          ),
        ).toBe("secret-missing");
        await waitForLaunchdLines({
          workspace: ws,
          label,
          path: ws.launchdError(label),
          needle: markerStopsLine,
          atLeast: 2,
          timeoutMilliseconds: 90_000,
        });
        expect(ledgerKinds(ws, label)).toEqual(["refused"]);
        expect(readFileSync(marker, "utf8")).toBe("secret-missing\n");
      });
    },
    240_000,
  );

  rootTest(
    "golden path on macOS: plan, core-dump limit 0, 0640 log rotation across two newsyslog runs, crash-loop restart, and status",
    ["darwin"],
    async () => {
      await withLaunchdWorkspace(async (ws) => {
        const label = launchdLabel.starts;
        const result = await runMacosGoldenPathLifecycle(ws, label);
        expect(result.planStdout).toContain(`"_ac-${label}"`);
        expect(result.coreLimitHard).toBe(0);
        expect(result.logUid).toBe(0);
        expect(result.logGid).toBe(ws.serviceGid);
        expect(result.logMode).toBe(0o640);
        expect(result.maxFileCount).toBeLessThanOrEqual(6);
        expect(result.maxRotatedBytes).toBeGreaterThan(0);
        expect(result.maxRotatedBytes).toBeLessThan(65 * 1_024 * 1_024);
        expect(result.markerClearedAfterRestart).toBe(true);
        expect(result.statusStdout).not.toContain(ws.secretValue);
      });
    },
    240_000,
  );
});
