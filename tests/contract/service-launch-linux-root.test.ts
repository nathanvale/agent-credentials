import { afterAll, describe, expect } from "bun:test";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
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
import { closedServiceLaunches } from "../support/service-launch-fixtures.ts";
import {
  type LinuxRootWorkspace,
  linuxRootLabel,
  resetLinuxLabelArtifacts,
  setupLinuxRootWorkspace,
  startLinuxServiceFront,
  stopServiceFront,
  sweepLinuxRootWorkspace,
  waitForPath,
} from "../support/service-launch-linux-root-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const fixedServicePath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
const markerStopsLine = "a Refused marker stops this Service rule";

let sharedLinuxWorkspace: LinuxRootWorkspace | undefined;

async function withLinuxWorkspace(
  body: (workspace: LinuxRootWorkspace) => Promise<void>,
): Promise<void> {
  sharedLinuxWorkspace ??= await setupLinuxRootWorkspace(repoRoot);
  resetLinuxLabelArtifacts();
  try {
    await body(sharedLinuxWorkspace);
  } finally {
    resetLinuxLabelArtifacts();
  }
}

function opReadCount(readLog: string): number {
  return readFileSync(readLog, "utf8").trim().split("\n").filter(Boolean)
    .length;
}

describe("credentials service launch as real root on Linux", () => {
  afterAll(() => {
    if (sharedLinuxWorkspace !== undefined) sweepLinuxRootWorkspace();
  });

  rootTest(
    "as real root on Linux, Service front reads service-anchor.json, drops to _ac-<label> with close_range FD closure, delivers 3 secrets, and journals under root-only-private Service state",
    ["linux"],
    async () => {
      await withLinuxWorkspace(async (ws) => {
        const label = linuxRootLabel.starts;
        const run = startLinuxServiceFront(ws, label);
        try {
          await waitForPath(
            ws.reportPath(label),
            run,
            "the Linux server's report",
          );
          const report = readServerReportAt(ws.reportPath(label));
          expect({ ...report, groups: [], parentPid: 0 }).toEqual({
            pid: run.pid,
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
            environmentNames: [
              "PATH",
              frontDeliveryVariable,
              "ACTEST_SECOND_KEY",
              "ACTEST_THIRD_KEY",
            ],
            path: fixedServicePath,
            secretPresent: true,
            secretLength: Buffer.byteLength(ws.secretPrimary),
            secretHash: fnv1a64(ws.secretPrimary),
            openDescriptors: [0, 1, 2],
            standardOutputAppends: true,
            blockedSignals: [],
            ignoredSignals: [],
            parentPid: 0,
          });
          expect(report.groups).toContain(ws.serviceGid);
          expect(report.groups).toContain(ws.extraGid);
          expect(report.groups).not.toContain(0);
          const output = await run.standardOutput;
          expect(output).toContain('"causeCode":"SUCCESS_COMPLETED"');
          expect(
            scanForSecret(ws.secretPrimary, [
              { kind: "argv" },
              { kind: "text", name: "status output", text: output },
              { kind: "files", name: "logs", roots: [ws.logFolder] },
              {
                kind: "files",
                name: "journal, ledger and markers",
                roots: [ws.serviceState, ws.runFolder],
              },
            ]),
          ).toEqual([]);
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
        } finally {
          await stopServiceFront(run);
        }
      });
    },
    240_000,
  );

  rootTest(
    "as real root on Linux, a non-root Service front invocation is refused with DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT and writes no Service state",
    ["linux"],
    async () => {
      await withLinuxWorkspace(async (ws) => {
        const label = linuxRootLabel.starts;
        const run = startLinuxServiceFront(ws, label, {
          asUid: ws.serviceUid,
          asGid: ws.serviceGid,
        });
        try {
          expect(await run.exited).toBe(3);
          const output = await run.standardOutput;
          expect(output).toContain(
            '"causeCode":"DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT"',
          );
          expect(existsSync(ws.reportPath(label))).toBe(false);
          expect(existsSync(join(ws.serviceState, "ledger", label))).toBe(
            false,
          );
          expect(existsSync(join(ws.serviceState, "refused", label))).toBe(
            false,
          );
        } finally {
          await stopServiceFront(run);
        }
      });
    },
    120_000,
  );

  rootTest(
    "as real root on Linux, a Service rule whose Service user is absent answers failed and starts nothing",
    ["linux"],
    async () => {
      await withLinuxWorkspace(async (ws) => {
        const label = linuxRootLabel.noUser;
        const run = startLinuxServiceFront(ws, label);
        try {
          expect(await run.exited).toBe(3);
          const output = await run.standardOutput;
          expect(output).toContain(
            '"causeCode":"DOMAIN_CREDENTIALS_UNAVAILABLE"',
          );
          expect(await run.standardError).toContain("Repair:");
          expect(existsSync(ws.reportPath(label))).toBe(false);
        } finally {
          await stopServiceFront(run);
        }
      });
    },
    120_000,
  );

  rootTest(
    "as real root on Linux, a failing Service rule hits the 5-launch crash-loop bound, writes a crash-loop Refused marker, and later starts read nothing",
    ["linux"],
    async () => {
      await withLinuxWorkspace(async (ws) => {
        const label = linuxRootLabel.crashLoop;
        for (let attempt = 0; attempt < 5; attempt += 1) {
          const run = startLinuxServiceFront(ws, label);
          try {
            const exitCode = await run.exited;
            if (exitCode !== 1) {
              throw new Error(
                `crashLoop attempt ${String(attempt)} exited ${String(exitCode)}; stdout=${await run.standardOutput} stderr=${await run.standardError}`,
              );
            }
          } finally {
            await stopServiceFront(run);
          }
        }
        expect(opReadCount(ws.opReadLog)).toBe(40);

        const sixth = startLinuxServiceFront(ws, label);
        try {
          expect(await sixth.exited).toBe(0);
          expect(await sixth.standardError).toContain(markerStopsLine);
        } finally {
          await stopServiceFront(sixth);
        }
        expect(
          readFileSync(join(ws.serviceState, "refused", label), "utf8"),
        ).toBe("crash-loop\n");
        expect(opReadCount(ws.opReadLog)).toBe(40);
      });
    },
    240_000,
  );

  rootTest(
    "as real root on Linux, a missing secret leaves a secret-missing Refused marker and later starts read nothing",
    ["linux"],
    async () => {
      await withLinuxWorkspace(async (ws) => {
        const label = linuxRootLabel.missingKey;
        const first = startLinuxServiceFront(ws, label);
        try {
          expect(await first.exited).toBe(3);
          expect(await first.standardOutput).toContain(
            '"causeCode":"DOMAIN_CREDENTIALS_MISSING"',
          );
        } finally {
          await stopServiceFront(first);
        }
        const markerPath = join(ws.serviceState, "refused", label);
        expect(readFileSync(markerPath, "utf8")).toBe("secret-missing\n");
        expect(opReadCount(ws.opReadLog)).toBe(1);

        const second = startLinuxServiceFront(ws, label);
        try {
          expect(await second.exited).toBe(0);
          expect(await second.standardError).toContain(markerStopsLine);
        } finally {
          await stopServiceFront(second);
        }
        expect(opReadCount(ws.opReadLog)).toBe(1);
      });
    },
    120_000,
  );
});
