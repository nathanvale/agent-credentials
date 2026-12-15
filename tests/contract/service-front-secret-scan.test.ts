import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  childPidsOf,
  scanForSecret,
  type SecretSink,
} from "../support/secret-scan.ts";
import {
  fnv1a64,
  frontLabel,
  frontSecretValue,
  pausePointNames,
  readServerReport,
  removeServiceFrontWorkspace,
  type ServiceFrontWorkspace,
  setupServiceFrontWorkspace,
  startServiceFront,
  stopServiceFront,
} from "../support/service-front-fixtures.ts";
import {
  buildPauseControl,
  compileSecretHolder,
} from "../support/service-front-pause.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const runsAsRoot = process.getuid?.() === 0;

function fileSinks(workspace: ServiceFrontWorkspace): SecretSink[] {
  return [
    {
      kind: "files",
      name: "diagnostics",
      roots: [workspace.diagnosticsHome],
    },
    {
      kind: "files",
      name: "journal and refused markers",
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

describe.if(process.platform === "darwin")(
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
      const held = holdProcess([holder, frontSecretValue], {});
      try {
        expect(scanForSecret(frontSecretValue, [{ kind: "argv" }])).toEqual([
          { sink: "argv", where: `pid ${String(held.pid)}` },
        ]);
      } finally {
        await held.stop();
      }
      expect(scanForSecret(frontSecretValue, [{ kind: "argv" }])).toEqual([]);
    });

    test("a secret planted in a hardened, restricted process's environment is found, and a clean process is clean", async () => {
      const held = holdProcess([holder], { PLANTED: frontSecretValue });
      const clean = holdProcess([holder], { PLANTED: "nothing-secret" });
      try {
        expect(
          scanForSecret(frontSecretValue, [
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
    ["as written", frontSecretValue],
    ["as hex", Buffer.from(frontSecretValue).toString("hex")],
    ["as base64", Buffer.from(frontSecretValue).toString("base64")],
  ])(
    "a secret planted in a log file %s is found, and a clean folder is clean",
    (_title, planted) => {
      const root = testFolder("ac8-scan-control-");
      try {
        const logs = join(root, "log", "nested");
        mkdirSync(logs, { recursive: true });
        writeFileSync(join(logs, "clean.log"), "nothing to see\n");
        const sink: SecretSink = { kind: "files", name: "logs", roots: [root] };
        expect(scanForSecret(frontSecretValue, [sink])).toEqual([]);
        const leaked = join(logs, "server.log");
        writeFileSync(leaked, `started with key ${planted} ok\n`);
        expect(scanForSecret(frontSecretValue, [sink])).toEqual([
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
      scanForSecret(frontSecretValue, [sinkOf('{"message":"started"}')]),
    ).toEqual([]);
    expect(
      scanForSecret(frontSecretValue, [
        sinkOf(`{"message":"started with ${frontSecretValue}"}`),
      ]),
    ).toEqual([{ sink: "status output", where: "text" }]);
  });

  test("a secret under 8 bytes is refused as too short to be telling", () => {
    expect(() => scanForSecret("short", [{ kind: "argv" }])).toThrow(
      "at least 8 bytes",
    );
  });
});

describe.if(process.platform === "darwin" && !runsAsRoot)(
  "secret scan of a real Service launch at compile-time pause points",
  () => {
    let workspace: ServiceFrontWorkspace | undefined;

    beforeAll(() => {
      workspace = setupServiceFrontWorkspace(repoRoot);
    }, 180_000);

    afterAll(() => {
      removeServiceFrontWorkspace(workspace);
    });

    test("no argv, front environment, diagnostics, journal, marker, command output or log holds the secret at any pause point, and the server alone receives it", async () => {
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
            scanForSecret(frontSecretValue, [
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
        expect(report.secretHash).toBe(fnv1a64(frontSecretValue));
        expect(
          scanForSecret(frontSecretValue, [
            { kind: "environment", pids: [run.pid] },
          ]),
        ).toEqual([{ sink: "environment", where: `pid ${String(run.pid)}` }]);
        const output = `${await run.standardOutput}${await run.standardError}`;
        expect(
          scanForSecret(frontSecretValue, [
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
