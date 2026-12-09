import { describe, expect, test } from "bun:test";
import { normalizeSignalCode } from "../support/live-playground-fixtures.ts";
import {
  type RateLimitRequestCount,
  runWithServiceAccountRateLimitCheck,
  type ServiceAccountRateLimitResult,
} from "../support/live-playground-rate-limit.ts";
import {
  accountEntry,
  capturedStdout,
  exited,
  type FixtureRead,
  killed,
  readEntry,
  stdoutOf,
  throwing,
  writeEntry,
} from "../support/live-playground-rate-limit-fixtures.ts";

const fixtureToken = "ops_fixture_token_bytes_never_printed";
const payloadLimit = 65_536;

function requestCount(value: number): RateLimitRequestCount {
  return { kind: "request-count", value };
}

function fixtureSeam(input: {
  readonly reads: readonly FixtureRead[];
  readonly rawReserve?: string | undefined;
  readonly run?: () => Promise<string>;
  readonly writeLine?: (line: string) => void;
}) {
  const events: string[] = [];
  const lines: string[] = [];
  const pending = [...input.reads];
  return {
    events,
    lines,
    check: (): Promise<ServiceAccountRateLimitResult<string>> =>
      runWithServiceAccountRateLimitCheck(
        {
          readRateLimit: () => {
            events.push("read");
            const read = pending.shift();
            if (read === undefined) {
              throw new Error("The fixture adapter has no read left.");
            }
            return read();
          },
          writeLine: input.writeLine ?? ((line) => void lines.push(line)),
          rawReserve: input.rawReserve,
          expectedReads: requestCount(10),
          expectedWrites: requestCount(2),
        },
        () => {
          events.push("run");
          return input.run === undefined ? Promise.resolve("ran") : input.run();
        },
      ),
  };
}

function rejectionOf(settling: Promise<unknown>): Promise<unknown> {
  return settling.then(
    () => undefined,
    (error: unknown) => error,
  );
}

const readRepair =
  "Repair: run op service-account ratelimit --format json with the Playground token, correct what it reports, then run the live Playground test again.";

function lowRefusal(blocking: string) {
  return {
    ok: false,
    cause: "OP_RATE_LIMIT_LOW",
    message: `OP_RATE_LIMIT_LOW: ${blocking}. Repair: wait for the reset, then run the live Playground test again.`,
  } as const;
}

function unreadableRefusal(diagnostic: string) {
  return {
    ok: false,
    cause: "OP_RATE_LIMIT_UNAVAILABLE",
    message: `OP_RATE_LIMIT_UNAVAILABLE: could not read the Service-account rate limit before the run (${diagnostic}). ${readRepair}`,
  } as const;
}

function afterRunLine(diagnostic: string): string {
  return `OP_RATE_LIMIT_UNAVAILABLE after-run: could not read the Service-account rate limit after the run (${diagnostic}), so what the run used is not recorded. ${readRepair}`;
}

const reserveRefusal = {
  ok: false,
  cause: "OP_RATE_LIMIT_UNAVAILABLE",
  message:
    "OP_RATE_LIMIT_UNAVAILABLE: the Service-account rate limit reserve is not a whole number of requests (reserve-invalid). Repair: unset AGENT_CREDENTIALS_LIVE_RATE_LIMIT_RESERVE or set it to a whole number such as 200, then run the live Playground test again.",
} as const;

function ran(afterRun: "recorded" | "after-run-unavailable") {
  return { ok: true, value: "ran", afterRun } as const;
}

const unchangedLine =
  "Service-account rate limit: token/read +0 (used 0 to 0), token/write +0 (used 0 to 0), account/read_write observed (shared) +0 (used 100 to 100)";

const lowStdoutByBlocking: Readonly<Record<string, string>> = {
  "account/read_write remaining 211 is below required 212; resets in 1h 0m 0s":
    stdoutOf({ accountReadWrite: { remaining: 211 } }),
  "account/read_write remaining 150 is below required 212; resets in 1h 0m 0s":
    stdoutOf({ accountReadWrite: { remaining: 150 } }),
  "token/write remaining 1 is below required 2; resets in 0h 0m 59s": stdoutOf({
    tokenWrite: { remaining: 1, reset: 59 },
  }),
  "token/read remaining 9 is below required 10; resets in 0h 1m 1s": stdoutOf({
    tokenRead: { remaining: 9, reset: 61 },
  }),
};

const passingStdoutByName: Readonly<Record<string, string>> = {
  "account/read_write exactly at expected reads, writes and the default reserve":
    stdoutOf({ accountReadWrite: { remaining: 212 } }),
  "token/write exactly at expected writes": stdoutOf({
    tokenWrite: { remaining: 2 },
  }),
  "token/read exactly at expected reads": stdoutOf({
    tokenRead: { remaining: 10 },
  }),
  "a payload of exactly 65,536 bytes": stdoutOf().padEnd(payloadLimit, " "),
  "extra buckets that a checked name would refuse": stdoutOf({}, [
    { type: "account", action: "write", used: -1, remaining: 0, reset: -1 },
    { type: "token", action: "read_write", remaining: "none" },
    { type: 7 },
  ]),
};

const unreadableStdoutByDiagnostic: Readonly<Record<string, string>> = {
  "payload-too-large": stdoutOf().padEnd(payloadLimit + 1, " "),
  "json-invalid": "rate limit unavailable",
  "json-not-array": JSON.stringify(accountEntry),
  "entry-not-object": stdoutOf({}, [7]),
  "bucket-missing (account/read_write)": JSON.stringify([
    writeEntry,
    readEntry,
  ]),
  "bucket-missing (token/write)": JSON.stringify([readEntry, accountEntry]),
  "bucket-missing (token/read)": JSON.stringify([writeEntry, accountEntry]),
  "bucket-duplicate (account/read_write)": stdoutOf({}, [accountEntry]),
  "bucket-duplicate (token/write)": stdoutOf({}, [writeEntry]),
  "bucket-duplicate (token/read)": stdoutOf({}, [readEntry]),
  "count-negative (account/read_write remaining)": stdoutOf({
    accountReadWrite: { remaining: -1 },
  }),
  "count-negative (token/write used)": stdoutOf({ tokenWrite: { used: -1 } }),
  "count-not-integer (token/read remaining)": stdoutOf({
    tokenRead: { remaining: "1000" },
  }),
  "count-not-integer (token/read used)": stdoutOf({ tokenRead: { used: 1.5 } }),
  "count-not-integer (token/write remaining)": stdoutOf({
    tokenWrite: { remaining: null },
  }),
  "count-missing (account/read_write remaining)": stdoutOf({
    accountReadWrite: { remaining: undefined },
  }),
  "reset-negative (token/write)": stdoutOf({ tokenWrite: { reset: -1 } }),
  "reset-not-number (token/read)": stdoutOf({ tokenRead: { reset: "soon" } }),
  "reset-not-whole-milliseconds (account/read_write)": stdoutOf({
    accountReadWrite: { reset: 0.0005 },
  }),
};

const failedReads: readonly (readonly [string, FixtureRead, string])[] = [
  ["op killed by a signal with exit code 0", killed(0), "signal-killed"],
  ["op killed by a signal with exit code 137", killed(137), "signal-killed"],
  ["op exiting 1", exited(stdoutOf(), 1), "exit-non-zero (1)"],
  ["a read that throws", throwing("Timed out running op"), "read-threw"],
];

const windowResets: readonly (readonly [string, string, string, string])[] = [
  [
    "token/read used falls while its reset stays",
    stdoutOf({ tokenRead: { used: 50 } }),
    stdoutOf({ tokenRead: { used: 3 } }),
    "Service-account rate limit: token/read window-reset (used 3 after reset), token/write +0 (used 0 to 0), account/read_write observed (shared) +0 (used 100 to 100)",
  ],
  [
    "token/write reset rises on an already-open window while its used count grows",
    stdoutOf({ tokenWrite: { used: 10, reset: 1_200 } }),
    stdoutOf({ tokenWrite: { used: 12, reset: 3_600 } }),
    "Service-account rate limit: token/read +0 (used 0 to 0), token/write window-reset (used 12 after reset), account/read_write observed (shared) +0 (used 100 to 100)",
  ],
  [
    "account/read_write used falls while its reset stays",
    stdoutOf(),
    stdoutOf({ accountReadWrite: { used: 4 } }),
    "Service-account rate limit: token/read +0 (used 0 to 0), token/write +0 (used 0 to 0), account/read_write observed (shared) window-reset (used 4 after reset)",
  ],
];

type TokenPlacement = readonly [string, readonly FixtureRead[], string?];

const tokenPlacements: readonly TokenPlacement[] = [
  ["unreadable op output", [exited(`not JSON ${fixtureToken}`)]],
  ["a thrown read error", [throwing(fixtureToken)]],
  ["a signal name", [killed(0, fixtureToken)]],
  ["the raw reserve", [], fixtureToken],
  [
    "extra buckets and extra fields on a passing run",
    [
      exited(stdoutOf({ tokenRead: { note: fixtureToken } })),
      exited(stdoutOf({}, [{ type: fixtureToken, action: fixtureToken }])),
    ],
  ],
  [
    "a thrown after-run read error",
    [exited(stdoutOf()), throwing(fixtureToken)],
  ],
];

describe("spec check 1: Service-account rate limit check before live Playground runs", () => {
  test("the captured op output, with account/read_write at remaining 0, refuses before the run and names the reset time", async () => {
    const seam = fixtureSeam({ reads: [exited(capturedStdout)] });
    const refusal = lowRefusal(
      "account/read_write remaining 0 is below required 212; resets in 3h 2m 15s",
    );

    expect(await seam.check()).toEqual(refusal);
    expect(seam.lines).toEqual([refusal.message]);
    expect(seam.events).toEqual(["read"]);
  });

  test.each(Object.entries(lowStdoutByBlocking))(
    "refuses OP_RATE_LIMIT_LOW with no run: %s",
    async (blocking, stdout) => {
      const seam = fixtureSeam({ reads: [exited(stdout)] });

      expect(await seam.check()).toEqual(lowRefusal(blocking));
      expect(seam.lines).toEqual([lowRefusal(blocking).message]);
      expect(seam.events).toEqual(["read"]);
    },
  );

  test.each([
    [
      "absent",
      "token/write",
      { tokenWrite: { remaining: 0, reset: undefined } },
    ],
    ["null", "token/read", { tokenRead: { remaining: 0, reset: null } }],
  ] as const)(
    "reads a reset that is %s on %s as no wait",
    async (_shape, label, changes) => {
      const seam = fixtureSeam({ reads: [exited(stdoutOf(changes))] });
      const required = label === "token/write" ? "2" : "10";

      expect(await seam.check()).toEqual(
        lowRefusal(
          `${label} remaining 0 is below required ${required}; resets in 0h 0m 0s`,
        ),
      );
    },
  );

  test.each(Object.entries(passingStdoutByName))(
    "runs: %s",
    async (_name, stdout) => {
      const seam = fixtureSeam({ reads: [exited(stdout), exited(stdout)] });

      expect(await seam.check()).toEqual(ran("recorded"));
      expect(seam.events).toEqual(["read", "run", "read"]);
    },
  );

  test("a payload under 65,536 characters but over 65,536 bytes is refused as payload-too-large", async () => {
    const stdout = stdoutOf({}, [{ type: "note", action: "é".repeat(40_000) }]);
    const seam = fixtureSeam({ reads: [exited(stdout)] });

    expect(stdout.length).toBeLessThan(payloadLimit);
    expect(await seam.check()).toEqual(unreadableRefusal("payload-too-large"));
    expect(seam.events).toEqual(["read"]);
  });

  test.each(Object.entries(unreadableStdoutByDiagnostic))(
    "refuses OP_RATE_LIMIT_UNAVAILABLE with no run when op output is %s",
    async (diagnostic, stdout) => {
      const seam = fixtureSeam({ reads: [exited(stdout)] });

      expect(await seam.check()).toEqual(unreadableRefusal(diagnostic));
      expect(seam.lines).toEqual([unreadableRefusal(diagnostic).message]);
      expect(seam.events).toEqual(["read"]);
    },
  );

  test.each(failedReads)(
    "refuses OP_RATE_LIMIT_UNAVAILABLE with no run: %s",
    async (_name, read, diagnostic) => {
      const seam = fixtureSeam({ reads: [read] });

      expect(await seam.check()).toEqual(unreadableRefusal(diagnostic));
      expect(seam.lines).toEqual([unreadableRefusal(diagnostic).message]);
      expect(seam.events).toEqual(["read"]);
    },
  );

  test("a reserve of 0 runs at exactly expected reads and writes and refuses one request under", async () => {
    const atCost = stdoutOf({ accountReadWrite: { remaining: 12 } });
    const underCost = stdoutOf({ accountReadWrite: { remaining: 11 } });
    const passing = fixtureSeam({
      reads: [exited(atCost), exited(atCost)],
      rawReserve: "0",
    });
    const refusing = fixtureSeam({
      reads: [exited(underCost)],
      rawReserve: "0",
    });

    expect(await passing.check()).toEqual(ran("recorded"));
    expect(await refusing.check()).toEqual(
      lowRefusal(
        "account/read_write remaining 11 is below required 12; resets in 1h 0m 0s",
      ),
    );
    expect(refusing.events).toEqual(["read"]);
  });

  test("a reserve of 10000 refuses a healthy account/read_write bucket", async () => {
    const seam = fixtureSeam({
      reads: [exited(stdoutOf())],
      rawReserve: "10000",
    });

    expect(await seam.check()).toEqual(
      lowRefusal(
        "account/read_write remaining 900 is below required 10012; resets in 1h 0m 0s",
      ),
    );
    expect(seam.events).toEqual(["read"]);
  });

  test.each(["", "-1", "abc", "1.5", " 1", "1e3", "99999999999999999999"])(
    "a reserve of %j refuses OP_RATE_LIMIT_UNAVAILABLE before any read or run",
    async (rawReserve) => {
      const seam = fixtureSeam({ reads: [exited(stdoutOf())], rawReserve });

      expect(await seam.check()).toEqual(reserveRefusal);
      expect(seam.lines).toEqual([reserveRefusal.message]);
      expect(seam.events).toEqual([]);
    },
  );

  test("a passing run prints token/read and token/write cost and the shared account/read_write count", async () => {
    const after = stdoutOf({
      tokenRead: { used: 5, reset: 3_540 },
      tokenWrite: { used: 2, reset: 3_540 },
      accountReadWrite: { used: 107, reset: 3_540 },
    });
    const seam = fixtureSeam({ reads: [exited(stdoutOf()), exited(after)] });

    expect(await seam.check()).toEqual(ran("recorded"));
    expect(seam.lines).toEqual([
      "Service-account rate limit: token/read +5 (used 0 to 5), token/write +2 (used 0 to 2), account/read_write observed (shared) +7 (used 100 to 107)",
    ]);
    expect(seam.events).toEqual(["read", "run", "read"]);
  });

  test("token buckets that were idle before the run print their cost when the run opens their window", async () => {
    const before = stdoutOf({
      tokenRead: { used: 0, reset: 0 },
      tokenWrite: { used: 0, reset: 0 },
    });
    const after = stdoutOf({
      tokenRead: { used: 5, reset: 3_600 },
      tokenWrite: { used: 2, reset: 3_600 },
    });
    const seam = fixtureSeam({ reads: [exited(before), exited(after)] });

    expect(await seam.check()).toEqual(ran("recorded"));
    expect(seam.lines).toEqual([
      "Service-account rate limit: token/read +5 (used 0 to 5), token/write +2 (used 0 to 2), account/read_write observed (shared) +0 (used 100 to 100)",
    ]);
  });

  test.each(windowResets)(
    "prints window-reset in place of a cost: %s",
    async (_name, before, after, line) => {
      const seam = fixtureSeam({ reads: [exited(before), exited(after)] });

      expect(await seam.check()).toEqual(ran("recorded"));
      expect(seam.lines).toEqual([line]);
    },
  );

  test.each(failedReads)(
    "a passing run stays ok and prints OP_RATE_LIMIT_UNAVAILABLE after-run: %s",
    async (_name, read, diagnostic) => {
      const seam = fixtureSeam({ reads: [exited(stdoutOf()), read] });

      expect(await seam.check()).toEqual(ran("after-run-unavailable"));
      expect(seam.lines).toEqual([afterRunLine(diagnostic)]);
      expect(seam.events).toEqual(["read", "run", "read"]);
    },
  );

  test("a failing run keeps its own error and still prints what it used", async () => {
    const failure = new Error("live contract assertion failed");
    const seam = fixtureSeam({
      reads: [exited(stdoutOf()), exited(stdoutOf())],
      run: () => Promise.reject(failure),
    });

    expect(await rejectionOf(seam.check())).toBe(failure);
    expect(seam.lines).toEqual([unchangedLine]);
    expect(seam.events).toEqual(["read", "run", "read"]);
  });

  test("a failing run keeps its own error when the after-run read fails too", async () => {
    const failure = new Error("live contract assertion failed");
    const seam = fixtureSeam({
      reads: [exited(stdoutOf()), throwing("timed out")],
      run: () => Promise.reject(failure),
    });

    expect(await rejectionOf(seam.check())).toBe(failure);
    expect(seam.lines).toEqual([afterRunLine("read-threw")]);
  });

  test("a line writer that throws after the run neither masks a failing run nor fails a passing one", async () => {
    const failure = new Error("live contract assertion failed");
    const reads = [exited(stdoutOf()), exited(stdoutOf())];
    const writeLine = (): void => {
      throw new Error("standard error is closed");
    };
    const failing = fixtureSeam({
      reads,
      run: () => Promise.reject(failure),
      writeLine,
    });
    const passing = fixtureSeam({ reads, writeLine });

    expect(await rejectionOf(failing.check())).toBe(failure);
    expect(await passing.check()).toEqual(ran("after-run-unavailable"));
  });

  test("a line writer that throws on refusal still refuses OP_RATE_LIMIT_LOW with no run", async () => {
    const seam = fixtureSeam({
      reads: [exited(stdoutOf({ tokenRead: { remaining: 9, reset: 61 } }))],
      writeLine: () => {
        throw new Error("standard error is closed");
      },
    });

    expect(await seam.check()).toEqual(
      lowRefusal(
        "token/read remaining 9 is below required 10; resets in 0h 1m 1s",
      ),
    );
    expect(seam.events).toEqual(["read"]);
  });

  test.each(tokenPlacements)(
    "prints one line with no Service-account token bytes when the token sits in %s",
    async (_name, reads, rawReserve) => {
      const seam = fixtureSeam({ reads, rawReserve });

      const result = await seam.check();

      expect(seam.lines).toHaveLength(1);
      expect(JSON.stringify([result, seam.lines])).not.toContain(fixtureToken);
    },
  );
});

describe("signal code of a finished op process", () => {
  test.each([
    ["null as null", null, null],
    ["undefined as null", undefined, null],
    ["the signal name SIGKILL as the text SIGKILL", "SIGKILL", "SIGKILL"],
    ["the signal number 9 as the text 9", 9, "9"],
  ] as const)("normalizeSignalCode reads %s", (_name, signalCode, expected) => {
    expect(normalizeSignalCode(signalCode)).toBe(expected);
  });
});
