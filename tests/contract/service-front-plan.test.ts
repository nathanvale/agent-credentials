import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  closeSync,
  constants,
  existsSync,
  linkSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  buildLaunchPlanFrames,
  type LaunchPlan,
  readServiceUser,
} from "../../src/shared/launch-plan.ts";
import {
  readSafeEnvVarName,
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  launchPlanField,
  splitWireFrames,
} from "../support/launch-plan-fixtures.ts";
import {
  mustRun,
  startServiceFront,
  stopServiceFront,
} from "../support/service-front-fixtures.ts";
import {
  type PlanSenderWorkspace,
  readProbeReport,
  setupPlanSenderWorkspace,
} from "../support/service-front-ledger-fixtures.ts";
import { fnv1a64 } from "../support/service-front-report.ts";

const repoRoot = join(import.meta.dir, "../..");
const runsAsRoot = process.getuid?.() === 0;
const planLabel = "actest-plan";
const fixedServicePath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
const readyAnswer = "1000000000";
const threeKeys = [
  ["ACTEST_API_KEY", "a".repeat(16_384)],
  ["ACTEST_MCP_KEY", "b".repeat(16_384)],
  ["ACTEST_BASE_URL", `https://example.test/${"c".repeat(16_363)}`],
] as const;

function failedAnswer(cause: string): string {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(cause.length);
  return `11${length.toString("hex")}${Buffer.from(cause).toString("hex")}`;
}

function wireOf(payloads: readonly Uint8Array[]): Uint8Array {
  return Buffer.concat(
    payloads.map((payload) => {
      const header = Buffer.alloc(5);
      header.writeUInt8(0x03, 0);
      header.writeUInt32BE(payload.length, 1);
      return Buffer.concat([header, payload]);
    }),
  );
}

describe.if(process.platform === "darwin" && !runsAsRoot)(
  "the Service front reading a launch plan sent over the Keychain pipe",
  () => {
    let workspace: PlanSenderWorkspace | undefined;

    function requireWorkspace(): PlanSenderWorkspace {
      if (workspace === undefined) throw new Error("No workspace was built.");
      return workspace;
    }

    function planWire(change: Partial<LaunchPlan> = {}): Uint8Array {
      const ws = requireWorkspace();
      const label = readSecretLabel(planLabel);
      const serviceUser =
        label === undefined ? undefined : readServiceUser(label);
      const deliveries = threeKeys.map(([name, value]) => {
        const variable = readSafeEnvVarName(name);
        if (variable === undefined) throw new Error(`${name} is not safe.`);
        return { variable, value };
      });
      const [first, ...rest] = deliveries;
      if (serviceUser === undefined || first === undefined) {
        throw new Error("The fixture plan is not valid.");
      }
      const built = buildLaunchPlanFrames({
        serviceUser,
        logFile: requireAbsolutePath(ws.logFile, "log"),
        pidFile: requireAbsolutePath(ws.pidFile, "pid"),
        workingFolder: requireAbsolutePath(ws.workingFolder, "work"),
        executable: requireAbsolutePath(ws.probeBin, "executable"),
        args: ["--report", ws.reportFile],
        deliveries: [first, ...rest],
        ...change,
      });
      if (!built.ok) throw new Error(`The plan was refused: ${built.reason}`);
      return Uint8Array.from(built.frames.bytes);
    }

    async function sendToFront(wire: Uint8Array): Promise<{
      readonly exitCode: number;
      readonly pid: number;
      readonly answer: string;
      readonly standardError: string;
    }> {
      const ws = requireWorkspace();
      ws.sendPlan(wire);
      const run = startServiceFront(ws, ws.frontBin, planLabel);
      try {
        return {
          exitCode: await run.exited,
          pid: run.pid,
          answer: ws.readAnswer().replace(/^sent=\d+ answer=/, ""),
          standardError: await run.standardError,
        };
      } finally {
        await stopServiceFront(run);
      }
    }

    beforeAll(() => {
      workspace = setupPlanSenderWorkspace(repoRoot);
    }, 120_000);

    afterAll(() => {
      if (workspace !== undefined) {
        rmSync(workspace.root, { recursive: true, force: true });
      }
    });

    test("a plan of 3 env secrets totalling exactly 48 KiB reaches the server whole, and the front answers ready", async () => {
      const ws = requireWorkspace();
      expect(threeKeys.reduce((sum, [, value]) => sum + value.length, 0)).toBe(
        48 * 1_024,
      );
      rmSync(ws.pidFile, { force: true });
      const ended = await sendToFront(planWire());
      expect({ exitCode: ended.exitCode, answer: ended.answer }).toEqual({
        exitCode: 0,
        answer: readyAnswer,
      });
      const report = readProbeReport(ws.reportFile);
      expect(report.environment).toEqual({
        PATH: `${String(fixedServicePath.length)}:${fnv1a64(fixedServicePath)}`,
        ...Object.fromEntries(
          threeKeys.map(([name, value]) => [
            name,
            `${String(value.length)}:${fnv1a64(value)}`,
          ]),
        ),
      });
      expect(report.pid).toBe(ended.pid);
    }, 60_000);

    const brokenPlans: readonly (readonly [
      string,
      (payloads: Uint8Array[]) => Uint8Array,
    ])[] = [
      [
        "with one secret dropped and its end count kept",
        (payloads) =>
          wireOf(
            payloads.filter(
              (payload, index) =>
                payload[0] !== launchPlanField.secret ||
                index !==
                  payloads.findLastIndex(
                    (candidate) => candidate[0] === launchPlanField.secret,
                  ),
            ),
          ),
      ],
      [
        "with no end count",
        (payloads) =>
          wireOf(
            payloads.filter((payload) => payload[0] !== launchPlanField.end),
          ),
      ],
      [
        "whose end count is one too high",
        (payloads) => {
          const end = payloads.at(-1);
          if (end === undefined) throw new Error("The plan has an end frame.");
          end[4] = (end[4] ?? 0) + 1;
          return wireOf(payloads);
        },
      ],
      [
        "whose end count is one too low",
        (payloads) => {
          const end = payloads.at(-1);
          if (end === undefined) throw new Error("The plan has an end frame.");
          end[4] = (end[4] ?? 0) - 1;
          return wireOf(payloads);
        },
      ],
      [
        "cut off in the middle of its last secret",
        (payloads) => wireOf(payloads).subarray(0, -9_000),
      ],
    ];

    test.each(brokenPlans)(
      "a plan %s is never answered and nothing is started",
      async (_title, breakPlan) => {
        const ws = requireWorkspace();
        rmSync(ws.pidFile, { force: true });
        const ended = await sendToFront(
          breakPlan(
            splitWireFrames(planWire()).map((payload) =>
              Uint8Array.from(payload),
            ),
          ),
        );
        expect(ended.answer).toBe("");
        expect(existsSync(ws.reportFile)).toBe(false);
        expect(existsSync(ws.pidFile)).toBe(false);
      },
      60_000,
    );

    test("a plan naming an executable that is gone is answered failed (executable-missing) and nothing is started", async () => {
      const ws = requireWorkspace();
      const ended = await sendToFront(
        planWire({
          executable: requireAbsolutePath(
            join(ws.root, "bin", "absent-server"),
            "executable",
          ),
        }),
      );
      expect({ exitCode: ended.exitCode, answer: ended.answer }).toEqual({
        exitCode: 3,
        answer: failedAnswer("executable-missing"),
      });
      expect(ended.standardError).toContain("Repair:");
      expect(existsSync(ws.reportFile)).toBe(false);
    }, 60_000);

    test("a plan naming a Working folder that is gone is answered failed (working-folder-unavailable)", async () => {
      const ws = requireWorkspace();
      const ended = await sendToFront(
        planWire({
          workingFolder: requireAbsolutePath(
            join(ws.root, "absent-folder"),
            "work",
          ),
        }),
      );
      expect(ended.answer).toBe(failedAnswer("working-folder-unavailable"));
      expect(existsSync(ws.reportFile)).toBe(false);
    }, 60_000);

    test("a pid file holding an older, longer pid is emptied and holds only the new pid", async () => {
      const ws = requireWorkspace();
      writeFileSync(ws.pidFile, "99999999999\n");
      const ended = await sendToFront(planWire());
      expect(ended.answer).toBe(readyAnswer);
      expect(readFileSync(ws.pidFile, "utf8")).toBe(`${String(ended.pid)}\n`);
    }, 60_000);

    test("a pid file with a second name is refused (pid-file-unavailable) and left untouched under both names", async () => {
      const ws = requireWorkspace();
      const secondName = join(ws.root, "second-name-for-the-pid-file");
      rmSync(ws.pidFile, { force: true });
      rmSync(secondName, { force: true });
      writeFileSync(ws.pidFile, "kept\n");
      linkSync(ws.pidFile, secondName);
      try {
        const ended = await sendToFront(planWire());
        expect(ended.answer).toBe(failedAnswer("pid-file-unavailable"));
        expect(readFileSync(secondName, "utf8")).toBe("kept\n");
        expect(existsSync(ws.reportFile)).toBe(false);
      } finally {
        rmSync(secondName, { force: true });
        rmSync(ws.pidFile, { force: true });
      }
    }, 60_000);

    test("a pid path that is a pipe with a reader is refused (pid-file-unavailable) without waiting on it", async () => {
      const ws = requireWorkspace();
      rmSync(ws.pidFile, { force: true });
      mustRun([join("/", "usr", "bin", "mkfifo"), ws.pidFile], ws.root);
      const reader = openSync(ws.pidFile, constants.O_RDWR);
      try {
        const ended = await sendToFront(planWire());
        expect(ended.answer).toBe(failedAnswer("pid-file-unavailable"));
        expect(existsSync(ws.reportFile)).toBe(false);
      } finally {
        closeSync(reader);
        rmSync(ws.pidFile, { force: true });
      }
    }, 60_000);
  },
);
