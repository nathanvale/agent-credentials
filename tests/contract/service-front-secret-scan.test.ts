import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  childPidsOf,
  filesUnder,
  scanForSecret,
  type SecretSink,
} from "../support/secret-scan.ts";
import {
  findCCompiler,
  frontLabel,
  generateCanary,
  pausePointNames,
  removeServiceFrontWorkspace,
  type ServiceFrontWorkspace,
  setupServiceFrontWorkspace,
  startServiceFront,
  stopServiceFront,
} from "../support/service-front-fixtures.ts";
import { fnv1a64, readServerReport } from "../support/service-front-report.ts";
import {
  buildPauseControl,
  compileSecretHolder,
} from "../support/service-front-pause.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const runsAsRoot = process.getuid?.() === 0;
const plantedSecret = generateCanary();

function fileSinks(workspace: ServiceFrontWorkspace): SecretSink[] {
  return [
    {
      kind: "files",
      name: "diagnostics",
      roots: [workspace.diagnosticsHome],
    },
    {
      kind: "files",
      name: "journal and service state",
      roots: [workspace.stateRoot, workspace.runFolder],
    },
    { kind: "files", name: "logs", roots: [workspace.logFolder] },
  ];
}

function holdProcess(
  argv: readonly string[],
  environment: Readonly<Record<string, string>>,
): { readonly pid: number; readonly stop: () => Promise<void> } {
  const child = Bun.spawn([...argv], {
    env: environment,
    stdin: "ignore",
    stdout: "ignore",
    stderr: "ignore",
  });
  return {
    pid: child.pid,
    stop: async () => {
      child.kill("SIGKILL");
      await child.exited;
    },
  };
}

const canRunNativeScan =
  process.platform === "darwin" ||
  (process.platform === "linux" && findCCompiler() !== null);

describe.if(canRunNativeScan)(
  "secret scanner positive controls on processes shaped like the Service front",
  () => {
    let folder: string | undefined;
    let holder = "";

    beforeAll(() => {
      folder = testFolder("ac8-scan-holder-");
      holder = compileSecretHolder(folder);
    }, 60_000);

    afterAll(() => {
      if (folder !== undefined)
        rmSync(folder, { recursive: true, force: true });
    });

    test("a secret planted on a process's argv is found, and gone once the process is", async () => {
      const held = holdProcess([holder, plantedSecret], {});
      try {
        expect(scanForSecret(plantedSecret, [{ kind: "argv" }])).toEqual([
          { sink: "argv", where: `pid ${String(held.pid)}` },
        ]);
      } finally {
        await held.stop();
      }
      expect(scanForSecret(plantedSecret, [{ kind: "argv" }])).toEqual([]);
    });

    test("a secret planted in a hardened, restricted process's environment is found, and a clean process is clean", async () => {
      const held = holdProcess([holder], { PLANTED: plantedSecret });
      const clean = holdProcess([holder], { PLANTED: "nothing-secret" });
      try {
        expect(
          scanForSecret(plantedSecret, [
            { kind: "environment", pids: [clean.pid, held.pid] },
          ]),
        ).toEqual([{ sink: "environment", where: `pid ${String(held.pid)}` }]);
      } finally {
        await held.stop();
        await clean.stop();
      }
    });
  },
);

describe("secret scanner positive controls on files and output", () => {
  test.each([
    ["as written", plantedSecret],
    ["as hex", Buffer.from(plantedSecret).toString("hex")],
    ["as base64", Buffer.from(plantedSecret).toString("base64")],
  ] as const)(
    "a secret planted in a log file %s is found, and a clean folder is clean",
    (_title, planted) => {
      const root = testFolder("ac8-scan-control-");
      try {
        const logs = join(root, "log", "nested");
        mkdirSync(logs, { recursive: true });
        writeFileSync(join(logs, "clean.log"), "nothing to see\n");
        const sink: SecretSink = { kind: "files", name: "logs", roots: [root] };
        expect(scanForSecret(plantedSecret, [sink])).toEqual([]);
        const leaked = join(logs, "server.log");
        writeFileSync(leaked, `started with key ${planted} ok\n`);
        expect(scanForSecret(plantedSecret, [sink])).toEqual([
          { sink: "logs", where: leaked },
        ]);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );

  test("a secret planted in command output is found, and clean output is clean", () => {
    const sinkOf = (text: string): SecretSink => ({
      kind: "text",
      name: "status output",
      text,
    });
    expect(
      scanForSecret(plantedSecret, [sinkOf('{"message":"started"}')]),
    ).toEqual([]);
    expect(
      scanForSecret(plantedSecret, [
        sinkOf(`{"message":"started with ${plantedSecret}"}`),
      ]),
    ).toEqual([{ sink: "status output", where: "text" }]);
  });

  test("a secret under 8 bytes is refused as too short to be telling", () => {
    expect(() => scanForSecret("short", [{ kind: "argv" }])).toThrow(
      "at least 8 bytes",
    );
  });
});

describe.if(canRunNativeScan && !runsAsRoot)(
  "secret scan of a real Service launch at compile-time pause points",
  () => {
    let workspace: ServiceFrontWorkspace | undefined;

    beforeAll(() => {
      workspace = setupServiceFrontWorkspace(repoRoot);
    }, 180_000);

    afterAll(() => {
      removeServiceFrontWorkspace(workspace);
    });

    test("no argv, front environment, diagnostics, journal, service state, command output or log holds the secret at any pause point, and the server alone receives it", async () => {
      if (workspace === undefined) throw new Error("No workspace was built.");
      const ws = workspace;
      const label = frontLabel.starts;
      const pause = buildPauseControl(ws.pauseFolder);
      for (const name of pausePointNames) pause.arm(name);
      const run = startServiceFront(ws, ws.pausingFrontBin, label);
      try {
        for (const name of pausePointNames) {
          await pause.reached(name, run);
          const watched = [run.pid, ...childPidsOf(run.pid)];
          expect(
            scanForSecret(ws.secretValue, [
              { kind: "argv" },
              { kind: "environment", pids: watched },
              ...fileSinks(ws),
            ]).map((finding) => `${name}: ${finding.sink} ${finding.where}`),
          ).toEqual([]);
          if (name === "plan-read") {
            expect(watched.length).toBeGreaterThanOrEqual(2);
          }
          pause.resume(name);
        }
        const report = await readServerReport(ws, label, run);
        expect(report.secretHash).toBe(fnv1a64(ws.secretValue));
        expect(
          scanForSecret(ws.secretValue, [
            { kind: "environment", pids: [run.pid] },
          ]),
        ).toEqual([{ sink: "environment", where: `pid ${String(run.pid)}` }]);
        const output = `${await run.standardOutput}${await run.standardError}`;
        expect(filesUnder(ws.diagnosticsHome).length).toBeGreaterThan(0);
        expect(filesUnder(ws.stateRoot).length).toBeGreaterThan(0);
        expect(filesUnder(ws.logFolder).length).toBeGreaterThan(0);
        expect(
          scanForSecret(ws.secretValue, [
            { kind: "argv" },
            { kind: "text", name: "status output", text: output },
            ...fileSinks(ws),
          ]),
        ).toEqual([]);
      } finally {
        await stopServiceFront(run);
        pause.release();
      }
    }, 90_000);
  },
);
