import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import {
  buildLedgerWindowHarness,
  expectedWindowCount,
  generateLedgerText,
  type LedgerWindowHarness,
} from "../support/launch-ledger-fixtures.ts";
import { seededRandomness } from "../support/launch-plan-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const nowSeconds = 1_765_843_200;
const windowSeconds = 15 * 60;

describe.if(process.platform === "darwin")(
  "the Service front's count of launches inside the Crash-loop window",
  () => {
    let harness: LedgerWindowHarness | undefined;

    function count(text: string): string {
      if (harness === undefined) throw new Error("The harness is not built.");
      return harness.count(Buffer.from(text, "latin1"), nowSeconds);
    }

    beforeAll(() => {
      harness = buildLedgerWindowHarness(repoRoot);
    }, 90_000);

    afterAll(() => {
      harness?.remove();
    });

    test("an empty ledger counts no launch", () => {
      expect(count("")).toBe("0");
    });

    test("a launch one second inside the window is counted", () => {
      expect(count(`launch ${String(nowSeconds - windowSeconds + 1)}\n`)).toBe(
        "1",
      );
    });

    test("a launch exactly 15 minutes old is outside the window", () => {
      expect(count(`launch ${String(nowSeconds - windowSeconds)}\n`)).toBe("0");
    });

    test("a launch dated after now still counts", () => {
      expect(count(`launch ${String(nowSeconds + 3_600)}\n`)).toBe("1");
    });

    test("only launch rows are counted, whatever each launch's outcome row says", () => {
      expect(
        count(
          ["started", "failed", "refused", "unavailable", "launch"]
            .map((kind) => `${kind} ${String(nowSeconds - 1)}\n`)
            .join(""),
        ),
      ).toBe("1");
    });

    test("a restart row drops every launch written before it, however recent", () => {
      expect(
        count(
          [
            `launch ${String(nowSeconds - 2)}`,
            `launch ${String(nowSeconds - 1)}`,
            `restart ${String(nowSeconds - 600)}`,
            `launch ${String(nowSeconds)}`,
            "",
          ].join("\n"),
        ),
      ).toBe("1");
    });

    test.each([
      ["a final row with no newline", `launch ${String(nowSeconds)}`],
      ["an unknown row kind", `launched ${String(nowSeconds)}\n`],
      ["a time with a leading zero", "launch 0123\n"],
      ["a time of 16 digits", "launch 1234567890123456\n"],
      ["a time that is not a number", "launch soon\n"],
      ["an empty row", `launch ${String(nowSeconds)}\n\n`],
      ["a NUL byte", `launch ${String(nowSeconds)}\u0000\n`],
    ])("%s is not a ledger", (_title, text) => {
      expect(count(text)).toBe("invalid");
    });

    test("a ledger of exactly 4,096 bytes is read", () => {
      const text = `${`started ${String(nowSeconds)}\n`.repeat(215)}launch 123\n`;
      expect(Buffer.byteLength(text)).toBe(4_096);
      expect(count(text)).toBe("0");
    });

    test("a ledger of 4,097 bytes is not a ledger", () => {
      const text = `${`started ${String(nowSeconds)}\n`.repeat(215)}launch 1234\n`;
      expect(Buffer.byteLength(text)).toBe(4_097);
      expect(count(text)).toBe("invalid");
    });

    test("400 generated ledgers get the count an independent model gives, and each verdict is reached", () => {
      const random = seededRandomness(0x1ed6e4);
      const verdicts = new Set<string>();
      for (let round = 0; round < 400; round += 1) {
        const text = generateLedgerText(random, nowSeconds);
        const counted = count(text);
        expect({ round, text, counted }).toEqual({
          round,
          text,
          counted: expectedWindowCount(text, nowSeconds),
        });
        verdicts.add(
          counted === "invalid" || Number(counted) < 5 ? counted : "5+",
        );
      }
      expect([...verdicts].sort()).toEqual([
        "0",
        "1",
        "2",
        "3",
        "4",
        "5+",
        "invalid",
      ]);
    }, 120_000);
  },
);
