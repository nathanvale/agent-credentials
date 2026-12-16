import { describe, expect, test } from "bun:test";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { waitForFileContent } from "../support/execution-timeout-fixtures.ts";
import {
  createQualifiedStateRoot,
  seedWiderScopeUnresolvedCase,
} from "../support/pending-case-fixtures.ts";
import {
  buildServiceFrontDouble,
  fixtureEpochSeconds,
  readJournalEntries,
  readLedgerRows,
  runServiceLaunchCommand,
  type ServiceLaunchWorkspace,
  serviceLaunchIdentity,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const rootUid = 0;

async function withWorkspace(
  body: (workspace: ServiceLaunchWorkspace) => Promise<void>,
): Promise<void> {
  const workspace = setupServiceLaunchWorkspace();
  try {
    await body(workspace);
  } finally {
    rmSync(workspace.root, { recursive: true, force: true });
  }
}

async function launchAt(
  workspace: ServiceLaunchWorkspace,
  atSeconds: number,
  answer: Parameters<typeof buildServiceFrontDouble>[0][number],
): Promise<Awaited<ReturnType<typeof runServiceLaunchCommand>>> {
  return await runServiceLaunchCommand({
    workspace,
    policyPath: workspace.writePolicy({
      serviceRules: [workspace.serviceRule],
    }),
    uid: rootUid,
    serviceFront: buildServiceFrontDouble([answer]).seam,
    epochSeconds: () => atSeconds,
  });
}

function pendingCases(result: Readonly<Record<string, unknown>>): unknown {
  const data: unknown = result.data;
  return typeof data === "object" && data !== null
    ? Object.entries(data).find(([key]) => key === "cases")?.[1]
    : undefined;
}

describe("Service launches in the journal", () => {
  test("an open service-launch entry is absent from pending", async () => {
    await withWorkspace(async (workspace) => {
      await launchAt(workspace, fixtureEpochSeconds, {
        kind: "unavailable",
        reason: "keychain-pipe-closed",
      });
      expect(
        readJournalEntries(workspace.stateRoot).map((entry) => [
          entry.commandIdentity,
          entry.eventKinds.at(-1),
        ]),
      ).toEqual([[serviceLaunchIdentity, "outcome"]]);
      const pending = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        argv: ["pending"],
      });
      expect(pendingCases(pending.result)).toEqual([]);
      expect(pending.message).toBe("No pending credential execution cases.");
    });
  });

  test("[positive control] an open execution case beside an open service-launch entry is the one case pending lists", async () => {
    await withWorkspace(async (workspace) => {
      await launchAt(workspace, fixtureEpochSeconds, {
        kind: "unavailable",
        reason: "keychain-pipe-closed",
      });
      await seedWiderScopeUnresolvedCase(workspace.stateRoot, "aaaaaaaaaaaa");
      const pending = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        argv: ["pending"],
      });
      expect(pendingCases(pending.result)).toMatchObject([
        { commandIdentity: "credentials.exec", rule: "aaaaaaaaaaaa" },
      ]);
    });
  });

  test("a launch killed with SIGKILL in the middle of service.handoff leaves an open entry, and the next launch supersedes it and starts", async () => {
    const workspace = setupServiceLaunchWorkspace();
    const qualified = createQualifiedStateRoot(workspace.root);
    const killed = { ...workspace, stateRoot: qualified.stateRoot };
    const handedFile = join(workspace.root, "handed");
    const driver = join(workspace.root, "hanging-launch.ts");
    const policyPath = workspace.writePolicy({
      serviceRules: [workspace.serviceRule],
    });
    writeFileSync(
      driver,
      [
        `import { writeFileSync } from "node:fs";`,
        `import { runServiceLaunchCommand } from ${JSON.stringify(join(repoRoot, "tests", "support", "service-launch-fixtures.ts"))};`,
        `const [workspaceJson, policyPath, handedFile] = process.argv.slice(2);`,
        `setInterval(() => undefined, 1_000);`,
        `await runServiceLaunchCommand({`,
        `  workspace: JSON.parse(workspaceJson),`,
        `  policyPath,`,
        `  uid: 0,`,
        `  serviceFront: { handOff: () => { writeFileSync(handedFile, "handed"); return new Promise(() => undefined); } },`,
        `});`,
        "",
      ].join("\n"),
    );
    const child = Bun.spawn(
      [
        process.execPath,
        driver,
        JSON.stringify(killed),
        policyPath,
        handedFile,
      ],
      {
        cwd: repoRoot,
        env: { ...process.env },
        stdin: "ignore",
        stdout: "ignore",
        stderr: "pipe",
      },
    );
    try {
      await waitForFileContent(handedFile, 30_000);
      child.kill("SIGKILL");
      await child.exited;
      expect(child.signalCode).toBe("SIGKILL");
      expect(
        readJournalEntries(qualified.stateRoot).map(
          (entry) => entry.eventKinds,
        ),
      ).toEqual([["effect-started"]]);

      const front = buildServiceFrontDouble([{ kind: "ready" }]);
      const relaunched = await runServiceLaunchCommand({
        workspace: killed,
        policyPath,
        uid: rootUid,
        serviceFront: front.seam,
      });
      expect(relaunched.result).toMatchObject({
        causeCode: "SUCCESS_COMPLETED",
        exitCode: 0,
      });
      expect(readLedgerRows(killed).map((row) => row.kind)).toEqual([
        "launch",
        "launch",
        "started",
      ]);
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGKILL");
        await child.exited;
      }
      qualified.cleanup();
      if (existsSync(workspace.root)) {
        rmSync(workspace.root, { recursive: true, force: true });
      }
    }
  }, 60_000);
});
