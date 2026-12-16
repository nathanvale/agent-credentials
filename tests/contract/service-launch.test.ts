import { describe, expect, test } from "bun:test";
import { existsSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import { launchPlanField } from "../support/launch-plan-fixtures.ts";
import { readServiceFolders } from "../../src/service/service-state.ts";
import {
  agentScopeName,
  buildServiceFrontDouble,
  closedServiceLaunches,
  fixtureDeliveryVariable,
  fixtureEpochSeconds,
  fixtureSecretValue,
  fixtureServiceLabel,
  readJournalEntries,
  readLedgerRows,
  runServiceLaunchCommand,
  type ServiceLaunchWorkspace,
  serviceLaunchIdentity,
  setupServiceLaunchWorkspace,
  startedServiceLaunches,
} from "../support/service-launch-fixtures.ts";

const rootUid = 0;
const agentUid = 501;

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

describe("credentials service launch", () => {
  test("a non-root caller is refused with DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT before any secret is read or anything is handed off, and root proceeds", async () => {
    await withWorkspace(async (workspace) => {
      const policyPath = workspace.writePolicy({
        serviceRules: [workspace.serviceRule],
      });
      const refusedFront = buildServiceFrontDouble([{ kind: "ready" }]);
      const refused = await runServiceLaunchCommand({
        workspace,
        policyPath,
        uid: agentUid,
        serviceFront: refusedFront.seam,
      });
      expect(refused.result).toMatchObject({
        commandIdentity: serviceLaunchIdentity,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
        outcome: "refused",
        transactionState: "unchanged",
        exitCode: 3,
        data: null,
        repairAction:
          "run-as-root: only root starts a Service rule. Ask the host owner to start it through its root-owned launchd or systemd service; an agent never runs this command.",
        next: {
          kind: "instruction",
          text: "run-as-root: ask the host owner to start this Service rule through its root-owned launchd or systemd service.",
        },
      });
      expect(refused.message).toContain("runs only as root");
      expect(refused.secretReads).toBe(0);
      expect(refusedFront.handed).toEqual([]);
      expect(readJournalEntries(workspace.stateRoot)).toEqual([]);
      expect(readLedgerRows(workspace)).toEqual([]);
      expect(existsSync(workspace.serviceState)).toBe(false);

      const rootFront = buildServiceFrontDouble([{ kind: "ready" }]);
      const proceeded = await runServiceLaunchCommand({
        workspace,
        policyPath,
        uid: rootUid,
        serviceFront: rootFront.seam,
      });
      expect(proceeded.result).toMatchObject({
        causeCode: "SUCCESS_COMPLETED",
        exitCode: 0,
      });
      expect(proceeded.secretReads).toBe(1);
      expect(rootFront.handed).toHaveLength(1);
    });
  });

  test("root hands the Service front one launch plan, and the launch is journalled as started only after ready", async () => {
    await withWorkspace(async (workspace) => {
      const policyPath = workspace.writePolicy({
        serviceRules: [workspace.serviceRule],
      });
      const front = buildServiceFrontDouble([{ kind: "ready" }]);
      const ran = await runServiceLaunchCommand({
        workspace,
        policyPath,
        uid: rootUid,
        serviceFront: front.seam,
      });
      expect(ran.result).toMatchObject({
        commandIdentity: serviceLaunchIdentity,
        causeCode: "SUCCESS_COMPLETED",
        outcome: "success",
        transactionState: "completed",
        exitCode: 0,
        effects: { completed: ["service.handoff"], uncertain: [] },
        data: {
          label: fixtureServiceLabel,
          serviceUser: `_ac-${fixtureServiceLabel}`,
        },
      });
      expect(JSON.stringify(ran)).not.toContain(fixtureSecretValue);
      expect(front.handed).toEqual([
        [
          [launchPlanField.outcome, "00"],
          [launchPlanField.serviceUser, `_ac-${fixtureServiceLabel}`],
          [
            launchPlanField.log,
            join(workspace.logFolder, `${fixtureServiceLabel}.log`),
          ],
          [
            launchPlanField.pid,
            join(workspace.runFolder, `${fixtureServiceLabel}.pid`),
          ],
          [launchPlanField.workingFolder, workspace.workingFolder],
          [launchPlanField.executable, workspace.executable],
          [launchPlanField.argument, "--port"],
          [launchPlanField.argument, "8080"],
          [launchPlanField.delivery, fixtureDeliveryVariable],
          [launchPlanField.secret, fixtureSecretValue],
          [launchPlanField.end, "0000000a"],
        ],
      ]);
      expect(
        front.givenBuffers.map((bytes) => bytes.some((b) => b !== 0)),
      ).toEqual([false]);
      expect(
        closedServiceLaunches(workspace.stateRoot).map(
          (entry) => entry.eventKinds,
        ),
      ).toEqual([["effect-started", "effect-confirmed", "completion"]]);
      expect(readLedgerRows(workspace)).toEqual([
        {
          label: fixtureServiceLabel,
          kind: "launch",
          atSeconds: fixtureEpochSeconds,
        },
        {
          label: fixtureServiceLabel,
          kind: "started",
          atSeconds: fixtureEpochSeconds,
        },
      ]);
    });
  });

  test("when the Service front answers failed, the launch is closed in the journal and counted as failed in the ledger, with no started row", async () => {
    await withWorkspace(async (workspace) => {
      const front = buildServiceFrontDouble([
        { kind: "failed", cause: "executable-missing" },
      ]);
      const failed = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: front.seam,
      });
      expect(failed.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED",
        outcome: "failed",
        transactionState: "completed",
        exitCode: 3,
        data: null,
        effects: { completed: ["service.handoff"], uncertain: [] },
      });
      expect(failed.message).toContain(
        "could not start the program (executable-missing)",
      );
      expect(String(failed.result.repairAction)).toContain("executable");
      expect(
        readJournalEntries(workspace.stateRoot).map(
          (entry) => entry.eventKinds,
        ),
      ).toEqual([["effect-started", "effect-confirmed", "completion"]]);
      expect(readLedgerRows(workspace).map((row) => row.kind)).toEqual([
        "launch",
        "failed",
      ]);
    });
  });

  test("when the Service front never answers, the hand-off stays open in the journal and the ledger counts the launch as unavailable", async () => {
    await withWorkspace(async (workspace) => {
      const front = buildServiceFrontDouble([
        { kind: "unavailable", reason: "keychain-pipe-closed" },
      ]);
      const failed = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: front.seam,
      });
      expect(failed.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_HANDOFF_FAILED",
        outcome: "failed",
        transactionState: "unknown",
        exitCode: 3,
        data: null,
        effects: { completed: [], uncertain: ["service.handoff"] },
      });
      expect(failed.message).toContain(
        "did not acknowledge the launch plan (keychain-pipe-closed)",
      );
      expect(
        readJournalEntries(workspace.stateRoot).map(
          (entry) => entry.eventKinds,
        ),
      ).toEqual([["effect-started", "effect-unconfirmed", "outcome"]]);
      expect(readLedgerRows(workspace).map((row) => row.kind)).toEqual([
        "launch",
        "unavailable",
      ]);
    });
  });

  test.each([
    ["answered failed", { kind: "failed", cause: "executable-missing" }],
    ["never answered", { kind: "unavailable", reason: "keychain-pipe-closed" }],
  ] as const)(
    "after a launch the Service front %s, the next launch still starts",
    async (_title, answer) => {
      await withWorkspace(async (workspace) => {
        const policyPath = workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        });
        const front = buildServiceFrontDouble([answer, { kind: "ready" }]);
        await runServiceLaunchCommand({
          workspace,
          policyPath,
          uid: rootUid,
          serviceFront: front.seam,
        });
        expect(startedServiceLaunches(workspace)).toEqual([]);
        const relaunched = await runServiceLaunchCommand({
          workspace,
          policyPath,
          uid: rootUid,
          serviceFront: front.seam,
        });
        expect(relaunched.result).toMatchObject({
          causeCode: "SUCCESS_COMPLETED",
          exitCode: 0,
        });
        expect(startedServiceLaunches(workspace)).toHaveLength(1);
      });
    },
  );

  test("a missing secret is refused, sent to the Service front as a refused outcome, and never journalled", async () => {
    await withWorkspace(async (workspace) => {
      const policyPath = workspace.writePolicy({
        serviceRules: [workspace.serviceRule],
      });
      const front = buildServiceFrontDouble([
        { kind: "failed", cause: "secret-missing" },
      ]);
      const ran = await runServiceLaunchCommand({
        workspace,
        policyPath,
        uid: rootUid,
        serviceFront: front.seam,
        secrets: new Map(),
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_MISSING",
        outcome: "refused",
        transactionState: "unchanged",
        exitCode: 3,
      });
      expect(String(ran.result.repairAction)).toContain("provision-secret");
      expect(front.handed).toEqual([
        [
          [
            launchPlanField.outcome,
            `01${Buffer.from("secret-missing").toString("hex")}`,
          ],
          [launchPlanField.end, "00000001"],
        ],
      ]);
      expect(startedServiceLaunches(workspace)).toEqual([]);
    });
  });

  test("a secret over 48 KiB is refused before the hand-off is recorded", async () => {
    await withWorkspace(async (workspace) => {
      const policyPath = workspace.writePolicy({
        serviceRules: [workspace.serviceRule],
      });
      const front = buildServiceFrontDouble([
        { kind: "failed", cause: "plan-over-limit" },
      ]);
      const ran = await runServiceLaunchCommand({
        workspace,
        policyPath,
        uid: rootUid,
        serviceFront: front.seam,
        secrets: new Map([[workspace.secretReference, "s".repeat(49_153)]]),
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        outcome: "refused",
        transactionState: "unchanged",
      });
      expect(ran.message).toContain("secret-over-limit");
      expect(front.handed.map((fields) => fields[0])).toEqual([
        [
          launchPlanField.outcome,
          `01${Buffer.from("plan-over-limit").toString("hex")}`,
        ],
      ]);
      expect(
        readJournalEntries(workspace.stateRoot).flatMap(
          (entry) => entry.eventKinds,
        ),
      ).toEqual(["not-applied"]);
    });
  });

  test("root is refused when no Service front waits, before any secret is read", async () => {
    await withWorkspace(async (workspace) => {
      const policyPath = workspace.writePolicy({
        serviceRules: [workspace.serviceRule],
      });
      const ran = await runServiceLaunchCommand({
        workspace,
        policyPath,
        uid: rootUid,
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        outcome: "refused",
        exitCode: 3,
      });
      expect(ran.message).toContain("No Service front is waiting");
      expect(ran.secretReads).toBe(0);
      expect(readJournalEntries(workspace.stateRoot)).toEqual([]);
    });
  });

  test("a label no Service rule holds is unapproved, even when an Access rule holds it", async () => {
    await withWorkspace(async (workspace) => {
      const policyPath = workspace.writePolicy({
        rules: [
          {
            label: "access-only",
            name: "An Access rule",
            program: realpathSync(join("/", "bin", "echo")),
            args: [],
            cwd: workspace.workingFolder,
            secrets: [
              {
                scope: agentScopeName,
                reference: `memory://${agentScopeName}/agent-key`,
              },
            ],
          },
        ],
        serviceRules: [workspace.serviceRule],
      });
      for (const label of ["access-only", "no-such-rule", "Not A Label"]) {
        const front = buildServiceFrontDouble([{ kind: "ready" }]);
        const ran = await runServiceLaunchCommand({
          workspace,
          policyPath,
          uid: rootUid,
          serviceFront: front.seam,
          argv: ["service", "launch", "--label", label],
        });
        expect(ran.result).toMatchObject({
          causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
          outcome: "refused",
        });
        expect(ran.secretReads).toBe(0);
        expect(front.handed).toEqual([
          [
            [
              launchPlanField.outcome,
              `01${Buffer.from("rule-unapproved").toString("hex")}`,
            ],
            [launchPlanField.end, "00000001"],
          ],
        ]);
        expect(readLedgerRows(workspace)).toEqual([]);
      }
    });
  });
});

describe("where a Service rule's folders sit when the build names none", () => {
  test.each([
    ["darwin", join("/", "private", "var")],
    ["linux", join("/", "var")],
  ] as const)("on %s they sit under %s", (platform, base) => {
    const folders = readServiceFolders(platform);
    expect({
      log: folders.log.value,
      run: folders.run.value,
      state: folders.state.value,
    }).toEqual({
      log: join(base, "log", "agent-credentials"),
      run: join(base, "lib", "agent-credentials", "run"),
      state: join(base, "lib", "agent-credentials", "service-state"),
    });
  });
});
