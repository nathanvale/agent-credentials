import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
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
  type ServiceRuleFixture,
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
            scope: "mem-scope",
            reference: workspace.secretReference,
            program: join("/", "bin", "echo"),
            args: [],
            cwd: workspace.workingFolder,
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

describe("serviceRules in the credential policy", () => {
  const faults: readonly (readonly [
    string,
    (rule: ServiceRuleFixture) => readonly ServiceRuleFixture[],
  ])[] = [
    [
      "a label of 29 characters",
      (rule) => [{ ...rule, label: "a".repeat(29) }],
    ],
    [
      "standard-input delivery that names a variable",
      (rule) => [
        {
          ...rule,
          delivery: { kind: "stdin", variable: "WORLD_LIBRARY_KEY" },
        },
      ],
    ],
    [
      "no delivery",
      (rule) => [
        Object.fromEntries(
          Object.entries(rule).filter(([key]) => key !== "delivery"),
        ),
      ],
    ],
    [
      "a denied delivery variable",
      (rule) => [{ ...rule, delivery: { kind: "env", variable: "PATH" } }],
    ],
    ["a timeout", (rule) => [{ ...rule, timeoutMs: 10_000 }]],
    [
      "a program field beside its executable",
      (rule) => [{ ...rule, program: rule.executable }],
    ],
    [
      "a delivery with an extra key",
      (rule) => [
        {
          ...rule,
          delivery: { kind: "env", variable: "WORLD_LIBRARY_KEY", extra: 1 },
        },
      ],
    ],
    [
      "a relative executable",
      (rule) => [{ ...rule, executable: "bin/server" }],
    ],
    ["a relative Working folder", (rule) => [{ ...rule, cwd: "work" }]],
    ["an argument that is not text", (rule) => [{ ...rule, args: [8080] }]],
    ["an empty name", (rule) => [{ ...rule, name: " " }]],
    ["an unknown scope", (rule) => [{ ...rule, scope: "other-scope" }]],
    [
      "a reference outside its scope",
      (rule) => [{ ...rule, reference: "memory://other-scope/key" }],
    ],
    ["two rules sharing a label", (rule) => [rule, rule]],
  ];

  test.each(faults)(
    "%s is refused as an invalid policy",
    async (_title, plant) => {
      await withWorkspace(async (workspace) => {
        const front = buildServiceFrontDouble([{ kind: "ready" }]);
        const ran = await runServiceLaunchCommand({
          workspace,
          policyPath: workspace.writePolicy({
            serviceRules: plant(workspace.serviceRule),
          }),
          uid: rootUid,
          serviceFront: front.seam,
        });
        expect(ran.result).toMatchObject({
          causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          outcome: "refused",
        });
        expect(front.handed).toEqual([]);
      });
    },
  );

  test("a label shared with an Access rule is refused, and a label of 28 characters with no args is accepted", async () => {
    await withWorkspace(async (workspace) => {
      const shared = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          rules: [
            {
              label: fixtureServiceLabel,
              name: "An Access rule with the same label",
              scope: "mem-scope",
              reference: workspace.secretReference,
              program: join("/", "bin", "echo"),
              args: [],
              cwd: workspace.workingFolder,
            },
          ],
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: buildServiceFrontDouble([{ kind: "ready" }]).seam,
      });
      expect(shared.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      });

      const longest = "a".repeat(28);
      const withoutArgs = Object.fromEntries(
        Object.entries(workspace.serviceRule).filter(([key]) => key !== "args"),
      );
      const accepted = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [{ ...withoutArgs, label: longest }],
        }),
        uid: rootUid,
        serviceFront: buildServiceFrontDouble([{ kind: "ready" }]).seam,
        argv: ["service", "launch", "--label", longest],
      });
      expect(accepted.result).toMatchObject({
        causeCode: "SUCCESS_COMPLETED",
        data: { label: longest, serviceUser: `_ac-${longest}` },
      });
    });
  });
});
