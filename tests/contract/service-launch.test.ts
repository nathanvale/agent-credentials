import { describe, expect, test } from "bun:test";
import { realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import { launchPlanField } from "../support/launch-plan-fixtures.ts";
import {
  buildServiceFrontDouble,
  fixtureDeliveryVariable,
  fixtureSecretValue,
  fixtureServiceLabel,
  readJournalEntries,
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
          [launchPlanField.executable, join(workspace.root, "bin", "server")],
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
      const started = startedServiceLaunches(workspace.stateRoot);
      expect(started).toHaveLength(1);
      expect(started[0]?.eventKinds).toEqual([
        "effect-started",
        "effect-confirmed",
        "completion",
      ]);
    });
  });

  test.each([
    [
      "the Service front answers failed",
      { kind: "failed", cause: "executable-missing" },
      "could not start the program (executable-missing)",
    ],
    [
      "the Service front never answers",
      { kind: "unavailable", reason: "keychain-pipe-closed" },
      "did not acknowledge the launch plan (keychain-pipe-closed)",
    ],
  ] as const)(
    "when %s the launch fails, no started entry is journalled, and the next launch still starts",
    async (_title, answer, messagePart) => {
      await withWorkspace(async (workspace) => {
        const policyPath = workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        });
        const front = buildServiceFrontDouble([answer, { kind: "ready" }]);
        const failed = await runServiceLaunchCommand({
          workspace,
          policyPath,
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
        expect(failed.message).toContain(messagePart);
        expect(String(failed.result.repairAction)).toContain("executable");
        expect(startedServiceLaunches(workspace.stateRoot)).toEqual([]);
        expect(
          readJournalEntries(workspace.stateRoot).map(
            (entry) => entry.eventKinds,
          ),
        ).toEqual([["effect-started", "effect-unconfirmed", "outcome"]]);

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
        expect(startedServiceLaunches(workspace.stateRoot)).toHaveLength(1);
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
      expect(startedServiceLaunches(workspace.stateRoot)).toEqual([]);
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
              { scope: "mem-scope", reference: workspace.secretReference },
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
        expect(front.handed).toEqual([]);
      }
    });
  });
});

describe("where a Service rule's log and pid file go when the build names no folders", () => {
  test.each([
    ["darwin", join("/", "private", "var")],
    ["linux", join("/", "var")],
  ] as const)("on %s they sit under %s", async (platform, base) => {
    await withWorkspace(async (workspace) => {
      const front = buildServiceFrontDouble([{ kind: "ready" }]);
      await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: front.seam,
        defaultFoldersOn: platform,
      });
      const fields = new Map(front.handed[0]);
      expect(fields.get(launchPlanField.log)).toBe(
        join(base, "log", "agent-credentials", `${fixtureServiceLabel}.log`),
      );
      expect(fields.get(launchPlanField.pid)).toBe(
        join(
          base,
          "lib",
          "agent-credentials",
          "run",
          `${fixtureServiceLabel}.pid`,
        ),
      );
    });
  });
});
