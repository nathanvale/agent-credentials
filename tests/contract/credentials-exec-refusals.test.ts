import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import {
  createTransactionRefusalExecRunner,
  runPendingWithBacklog,
} from "../support/exec-refusal-fixtures.ts";
import {
  createNoopInMemoryWorkspace,
  readPendingCases,
  readPendingCasesFromEnvelopeJson,
} from "../support/pending-case-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("credentials exec transaction refusals and pending fixture contracts", () => {
  test("kernel transaction refusals report distinct causes and Repair actions with zero reads", async () => {
    const root = testFolder("ac7-refusals-");
    try {
      const workspace = createNoopInMemoryWorkspace(root, {
        label: "refusal-rule",
        name: "Refusal rule",
        key: "refusal",
      });
      const execArgs = [
        "exec",
        "--label",
        "refusal-rule",
        "--program",
        workspace.childPath,
        "--json",
      ];

      let readCalls = 0;
      const runRefusal = (
        refusal: Parameters<
          typeof createTransactionRefusalExecRunner
        >[0]["refusal"],
      ) =>
        createTransactionRefusalExecRunner({
          policyPath: workspace.policyPath,
          stateRoot: join(root, `state-${refusal.kind}`),
          userHome: workspace.userHome,
          callerFolder: workspace.callerFolder,
          reference: workspace.reference,
          refusal,
          onRead: () => {
            readCalls += 1;
          },
        })(execArgs);

      const busyResult = await runRefusal({ kind: "busy" });
      expect(busyResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            commandIdentity: "credentials.exec",
            causeCode: "DOMAIN_CREDENTIALS_HELD",
            repairAction:
              "wait-for-lock: wait for the active run to finish or run credentials pending to inspect it.",
          },
        },
      });
      if (busyResult.kind === "envelope") {
        expect(busyResult.envelope.message).toContain("admission lock");
        expect(busyResult.envelope.message).toContain("Repair:");
      }

      const unavailableResult = await runRefusal({
        kind: "unavailable",
        reason: "store",
      });
      expect(unavailableResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            commandIdentity: "credentials.exec",
            causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
          },
        },
      });
      if (unavailableResult.kind === "envelope") {
        expect(unavailableResult.envelope.message).toContain("state journal");
        expect(unavailableResult.envelope.message).toContain("Repair:");
      }

      const approvalCases = [
        { refusal: { kind: "denied" as const }, expectedTerm: "denied" },
        { refusal: { kind: "approval-lost" as const }, expectedTerm: "lost" },
        {
          refusal: { kind: "approval-unavailable" as const },
          expectedTerm: "unavailable",
        },
      ];
      const approvalMessages = new Set<string>();
      for (const { refusal, expectedTerm } of approvalCases) {
        const result = await runRefusal(refusal);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: {
              commandIdentity: "credentials.exec",
              causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
            },
          },
        });
        if (result.kind === "envelope") {
          const message = result.envelope.message;
          expect(message.toLowerCase()).toContain("approval");
          expect(message.toLowerCase()).toContain(expectedTerm);
          expect(message.toLowerCase()).not.toContain("state journal");
          expect(message).toContain("Repair:");
          approvalMessages.add(message);
        }
      }
      expect(approvalMessages.size).toBe(3);
      expect(readCalls).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("pending fixture readers reject malformed envelopes and accept valid empty cases", () => {
    expect(
      readPendingCasesFromEnvelopeJson(
        JSON.stringify({ result: { data: { cases: [] } } }),
      ),
    ).toEqual([]);
    expect(readPendingCases({ cases: [] })).toEqual([]);

    for (const raw of [
      "{}",
      '{"result":{}}',
      '{"result":{"data":{"cases":"not-an-array"}}}',
      '{"result":{"data":{"cases":["not-an-object"]}}}',
    ]) {
      expect(() => readPendingCasesFromEnvelopeJson(raw)).toThrow(Error);
    }
    for (const badData of [null, { cases: null }, { cases: [42] }]) {
      expect(() => readPendingCases(badData)).toThrow(Error);
    }
  });

  test("property-style: pending bounds concurrent state.history reads to 8 and fails closed on history error", async () => {
    const root = testFolder("ac7-bounded-pending-");
    try {
      const stateRoot = join(root, "state");
      for (const backlogSize of [0, 1, 8, 12, 20]) {
        const { result, maxInFlight } = await runPendingWithBacklog({
          stateRoot,
          backlogSize,
          failAtIndex: null,
        });
        expect(result).toMatchObject({ kind: "envelope", exitCode: 0 });
        expect(maxInFlight).toBeLessThanOrEqual(8);
        if (backlogSize > 8) expect(maxInFlight).toBe(8);
        if (result.kind === "envelope") {
          const cases = readPendingCases(result.envelope.result.data);
          expect(cases).toHaveLength(backlogSize);
          for (let idx = 0; idx < backlogSize; idx += 1) {
            expect(cases[idx]?.operationId).toBe(`op-case-${String(idx)}`);
          }
        }
      }

      const failedRun = await runPendingWithBacklog({
        stateRoot,
        backlogSize: 12,
        failAtIndex: 5,
      });
      expect(failedRun.result).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(failedRun.maxInFlight).toBeLessThanOrEqual(8);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
