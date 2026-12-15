import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { recordServiceRestart } from "../../src/service/launch-ledger.ts";
import {
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  type FrontRun,
  startServiceFront,
  stopServiceFront,
} from "../support/service-front-fixtures.ts";
import {
  eightKeyNames,
  type FrontLedgerWorkspace,
  ledgerLabel,
  plantLedgerRows,
  readLedgerText,
  readMarker,
  readProbeReport,
  setupFrontLedgerWorkspace,
} from "../support/service-front-ledger-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const runsAsRoot = process.getuid?.() === 0;
const windowSeconds = 15 * 60;

type FrontEnd = {
  readonly exitCode: number;
  readonly standardOutput: string;
  readonly standardError: string;
};

describe.if(process.platform === "darwin" && !runsAsRoot)(
  "the Service front's Refused marker and Crash-loop bound",
  () => {
    let workspace: FrontLedgerWorkspace | undefined;

    function requireWorkspace(): FrontLedgerWorkspace {
      if (workspace === undefined) throw new Error("No workspace was built.");
      return workspace;
    }

    async function runFront(
      label: string,
      frontBin: string = requireWorkspace().frontBin,
      moreArguments: readonly string[] = [],
    ): Promise<FrontEnd> {
      const run: FrontRun = startServiceFront(
        requireWorkspace(),
        frontBin,
        label,
        moreArguments,
      );
      try {
        return {
          exitCode: await run.exited,
          standardOutput: await run.standardOutput,
          standardError: await run.standardError,
        };
      } finally {
        await stopServiceFront(run);
      }
    }

    function launchesAt(offsets: readonly number[]): string[] {
      const now = requireWorkspace().clockSeconds;
      return offsets.map((offset) => `launch ${String(now - offset)}`);
    }

    beforeAll(() => {
      workspace = setupFrontLedgerWorkspace(repoRoot);
    }, 180_000);

    afterAll(() => {
      if (workspace !== undefined) {
        rmSync(workspace.root, { recursive: true, force: true });
      }
    });

    test.each([
      ["4 launches inside the window", [1, 2, 3, 4]],
      [
        "5 launches of which the oldest is exactly 15 minutes old",
        [1, 2, 3, 4, windowSeconds],
      ],
      [
        "5 launches each one second older than the window",
        Array.from({ length: 5 }, () => windowSeconds + 1),
      ],
    ] as const)(
      "with %s in the ledger the front launches and one secret is read",
      async (_title, offsets) => {
        const ws = requireWorkspace();
        plantLedgerRows(ws, ledgerLabel.gate, launchesAt(offsets));
        rmSync(ws.reportPath(ledgerLabel.gate), { force: true });
        const readsBefore = ws.secretReads();
        const ended = await runFront(ledgerLabel.gate);
        expect(ended.exitCode).toBe(0);
        expect(ended.standardOutput).toContain(
          '"causeCode":"SUCCESS_COMPLETED"',
        );
        expect(existsSync(ws.reportPath(ledgerLabel.gate))).toBe(true);
        expect(ws.secretReads() - readsBefore).toBe(1);
        expect(readMarker(ws, ledgerLabel.gate)).toBeUndefined();
      },
      60_000,
    );

    test("with 5 launches inside the window the front writes a crash-loop marker, exits 0, never starts credentials and reads no secret", async () => {
      const ws = requireWorkspace();
      const rows = launchesAt([1, 2, 3, 4, windowSeconds - 1]);
      plantLedgerRows(ws, ledgerLabel.gate, rows);
      rmSync(ws.reportPath(ledgerLabel.gate), { force: true });
      const readsBefore = ws.secretReads();
      const ended = await runFront(ledgerLabel.gate);
      expect(ended).toMatchObject({ exitCode: 0, standardOutput: "" });
      expect(ended.standardError).toContain("Refused marker");
      expect(ended.standardError).toContain("Repair:");
      expect(readMarker(ws, ledgerLabel.gate)).toBe("crash-loop\n");
      expect(ws.secretReads() - readsBefore).toBe(0);
      expect(existsSync(ws.reportPath(ledgerLabel.gate))).toBe(false);
      expect(readLedgerText(ws, ledgerLabel.gate)).toBe(
        rows.map((row) => `${row}\n`).join(""),
      );
    }, 60_000);

    test("5 launches followed by a later restart row count as none, so the front launches", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.gate, [
        ...launchesAt([50, 40, 30, 20, 10]),
        `restart ${String(ws.clockSeconds - 10)}`,
      ]);
      rmSync(ws.reportPath(ledgerLabel.gate), { force: true });
      const ended = await runFront(ledgerLabel.gate);
      expect(ended.exitCode).toBe(0);
      expect(existsSync(ws.reportPath(ledgerLabel.gate))).toBe(true);
      expect(readMarker(ws, ledgerLabel.gate)).toBeUndefined();
    }, 60_000);

    test("a restart row followed by 5 later launches still reaches the bound", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.gate, [
        `restart ${String(ws.clockSeconds - 60)}`,
        ...launchesAt([50, 40, 30, 20, 10]),
      ]);
      const readsBefore = ws.secretReads();
      const ended = await runFront(ledgerLabel.gate);
      expect(ended.exitCode).toBe(0);
      expect(readMarker(ws, ledgerLabel.gate)).toBe("crash-loop\n");
      expect(ws.secretReads() - readsBefore).toBe(0);
    }, 60_000);

    test("an existing Refused marker stops the front with exit 0 and no secret read, and keeps its cause", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.gate, []);
      await Bun.write(
        join(ws.serviceState, "refused", ledgerLabel.gate),
        "secret-missing\n",
      );
      const readsBefore = ws.secretReads();
      const ended = await runFront(ledgerLabel.gate);
      expect(ended).toMatchObject({ exitCode: 0, standardOutput: "" });
      expect(readMarker(ws, ledgerLabel.gate)).toBe("secret-missing\n");
      expect(ws.secretReads() - readsBefore).toBe(0);
    }, 60_000);

    test("a ledger that is not a ledger makes the front write a ledger-invalid marker and read no secret", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.gate, ["launch yesterday"]);
      const readsBefore = ws.secretReads();
      const ended = await runFront(ledgerLabel.gate);
      expect(ended).toMatchObject({ exitCode: 0, standardOutput: "" });
      expect(readMarker(ws, ledgerLabel.gate)).toBe("ledger-invalid\n");
      expect(ws.secretReads() - readsBefore).toBe(0);
    }, 60_000);

    test("a state folder its group can enter stops the front non-zero with its cause and Repair, and it writes no marker", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.gate, []);
      const readsBefore = ws.secretReads();
      chmodSync(ws.serviceState, 0o750);
      try {
        const ended = await runFront(ledgerLabel.gate);
        expect(ended).toMatchObject({ exitCode: 3, standardOutput: "" });
        expect(ended.standardError).toContain("label-or-state-unsafe");
        expect(ended.standardError).toContain("Repair:");
      } finally {
        chmodSync(ws.serviceState, 0o700);
      }
      expect(readMarker(ws, ledgerLabel.gate)).toBeUndefined();
      expect(ws.secretReads() - readsBefore).toBe(0);
    }, 60_000);

    test("two --label options stop the front non-zero before credentials starts", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.gate, []);
      const readsBefore = ws.secretReads();
      const ended = await runFront(ledgerLabel.gate, ws.frontBin, [
        "--label",
        ledgerLabel.crashLoop,
      ]);
      expect(ended).toMatchObject({ exitCode: 3, standardOutput: "" });
      expect(ended.standardError).toContain("exactly one --label");
      expect(ws.secretReads() - readsBefore).toBe(0);
    }, 60_000);

    test("a front that is not root writes no marker over a ledger at the bound, and credentials still refuses the caller as not root", async () => {
      const ws = requireWorkspace();
      const rows = launchesAt([5, 4, 3, 2, 1]);
      plantLedgerRows(ws, ledgerLabel.gate, rows);
      const ended = await runFront(ledgerLabel.gate, ws.realGateFrontBin);
      expect(ended.exitCode).toBe(3);
      expect(ended.standardOutput).toContain(
        '"causeCode":"DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT"',
      );
      expect(readMarker(ws, ledgerLabel.gate)).toBeUndefined();
      expect(readLedgerText(ws, ledgerLabel.gate)).toBe(
        rows.map((row) => `${row}\n`).join(""),
      );
    }, 60_000);

    test("a server that exits 1 at once is launched exactly 5 times and reads exactly 40 secrets; the sixth and seventh starts read nothing and leave a crash-loop marker", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.crashLoop, []);
      const readsBefore = ws.secretReads();
      const exitCodes: number[] = [];
      for (let start = 0; start < 7; start += 1) {
        exitCodes.push((await runFront(ledgerLabel.crashLoop)).exitCode);
      }
      expect(exitCodes).toEqual([1, 1, 1, 1, 1, 0, 0]);
      expect(ws.secretReads() - readsBefore).toBe(5 * eightKeyNames.length);
      expect(readMarker(ws, ledgerLabel.crashLoop)).toBe("crash-loop\n");
      expect(
        readLedgerText(ws, ledgerLabel.crashLoop)
          .split("\n")
          .filter((row) => row.startsWith("launch ")),
      ).toHaveLength(5);
    }, 120_000);

    test("after the crash-loop marker, a restart lets the next start read its 8 secrets again", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.crashLoop, launchesAt([5, 4, 3, 2, 1]));
      expect((await runFront(ledgerLabel.crashLoop)).exitCode).toBe(0);
      expect(readMarker(ws, ledgerLabel.crashLoop)).toBe("crash-loop\n");
      const label = readSecretLabel(ledgerLabel.crashLoop);
      if (label === undefined) throw new Error("The fixture label is valid.");
      expect(
        recordServiceRestart({
          state: requireAbsolutePath(ws.serviceState, "state"),
          label,
          atSeconds: ws.clockSeconds,
        }),
      ).toBe(true);
      const readsBefore = ws.secretReads();
      expect((await runFront(ledgerLabel.crashLoop)).exitCode).toBe(1);
      expect(ws.secretReads() - readsBefore).toBe(eightKeyNames.length);
    }, 60_000);

    test("launches the front answers failed are counted: 5 of them read 40 secrets, then the sixth start writes a crash-loop marker", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.failedLoop, []);
      mkdirSync(join(ws.runFolder, `${ledgerLabel.failedLoop}.pid`), {
        recursive: true,
      });
      const readsBefore = ws.secretReads();
      const ends: FrontEnd[] = [];
      for (let start = 0; start < 6; start += 1) {
        ends.push(await runFront(ledgerLabel.failedLoop));
      }
      expect(ends.map((ended) => ended.exitCode)).toEqual([3, 3, 3, 3, 3, 0]);
      expect(ends[0]?.standardOutput).toContain(
        '"causeCode":"DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED"',
      );
      expect(ends[0]?.standardOutput).toContain("(pid-file-unavailable)");
      expect(ws.secretReads() - readsBefore).toBe(5 * eightKeyNames.length);
      expect(readMarker(ws, ledgerLabel.failedLoop)).toBe("crash-loop\n");
      expect(
        readLedgerText(ws, ledgerLabel.failedLoop)
          .split("\n")
          .filter((row) => row.startsWith("failed ")),
      ).toHaveLength(5);
    }, 120_000);

    test("a missing secret is a permanent refusal: the front writes a secret-missing marker, and the next start exits 0 without starting credentials", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.missingKey, []);
      const first = await runFront(ledgerLabel.missingKey);
      expect(first.exitCode).toBe(3);
      expect(first.standardOutput).toContain(
        '"causeCode":"DOMAIN_CREDENTIALS_MISSING"',
      );
      expect(readMarker(ws, ledgerLabel.missingKey)).toBe("secret-missing\n");
      const second = await runFront(ledgerLabel.missingKey);
      expect(second).toMatchObject({ exitCode: 0, standardOutput: "" });
      expect(readLedgerText(ws, ledgerLabel.missingKey)).toBe(
        `refused ${String(ws.clockSeconds)}\n`,
      );
    }, 60_000);

    test("an unavailable credential adapter is a temporary refusal: no marker is written and the next start asks credentials again", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.unavailable, []);
      const first = await runFront(ledgerLabel.unavailable);
      const second = await runFront(ledgerLabel.unavailable);
      expect([first.exitCode, second.exitCode]).toEqual([3, 3]);
      expect(second.standardOutput).toContain(
        '"causeCode":"DOMAIN_CREDENTIALS_UNAVAILABLE"',
      );
      expect(readMarker(ws, ledgerLabel.unavailable)).toBeUndefined();
    }, 60_000);

    test("failed Service custody is a permanent refusal even before any Service state exists: the front writes a custody-failed marker and no secret is read", async () => {
      const ws = requireWorkspace();
      rmSync(ws.serviceState, { recursive: true, force: true });
      const readsBefore = ws.secretReads();
      const ended = await runFront(ledgerLabel.custody);
      expect(ended.exitCode).toBe(3);
      expect(ended.standardOutput).toContain(
        '"causeCode":"DOMAIN_CREDENTIALS_POLICY_INVALID"',
      );
      expect(ended.standardOutput).toContain("names an interpreter");
      expect(readMarker(ws, ledgerLabel.custody)).toBe("custody-failed\n");
      expect(ws.secretReads() - readsBefore).toBe(0);
    }, 60_000);

    test("the launched server inherits no alarm and no interval timer, so nothing set for an Access rule can stop it at 10 or 11 minutes", async () => {
      const ws = requireWorkspace();
      plantLedgerRows(ws, ledgerLabel.gate, []);
      rmSync(ws.reportPath(ledgerLabel.gate), { force: true });
      const run = startServiceFront(ws, ws.frontBin, ledgerLabel.gate);
      try {
        expect(await run.exited).toBe(0);
        const report = readProbeReport(ws.reportPath(ledgerLabel.gate));
        expect({
          pid: report.pid,
          alarm: report.alarm,
          timer: report.timer,
        }).toEqual({ pid: run.pid, alarm: "0", timer: "0:0:0" });
      } finally {
        await stopServiceFront(run);
      }
    }, 60_000);
  },
);
