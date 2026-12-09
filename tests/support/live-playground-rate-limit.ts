import {
  type Milliseconds,
  readMilliseconds,
} from "../../src/shared/secret-references.ts";

export type ServiceAccountRateLimitCause =
  | "OP_RATE_LIMIT_LOW"
  | "OP_RATE_LIMIT_UNAVAILABLE";

export type RateLimitRequestCount = {
  readonly kind: "request-count";
  readonly value: number;
};

export type OpRateLimitReadResult = {
  readonly exitCode: number;
  readonly signalCode: string | null;
  readonly stdout: string;
};

type AfterRunStatus = "recorded" | "after-run-unavailable";

type ServiceAccountRateLimitRefusal = {
  readonly ok: false;
  readonly cause: ServiceAccountRateLimitCause;
  readonly message: string;
};

export type ServiceAccountRateLimitResult<T> =
  | {
      readonly ok: true;
      readonly value: T;
      readonly afterRun: AfterRunStatus;
    }
  | ServiceAccountRateLimitRefusal;

type ServiceAccountRateLimitOptions = {
  readonly readRateLimit: () => OpRateLimitReadResult;
  readonly writeLine: (line: string) => void;
  readonly rawReserve: string | undefined;
  readonly expectedReads: RateLimitRequestCount;
  readonly expectedWrites: RateLimitRequestCount;
};

type BucketLabel = "account/read_write" | "token/write" | "token/read";

type OpRateLimitBucket = {
  readonly used: RateLimitRequestCount;
  readonly remaining: RateLimitRequestCount;
  readonly reset: Milliseconds;
};

type OpRateLimitSnapshot = {
  readonly accountReadWrite: OpRateLimitBucket;
  readonly tokenWrite: OpRateLimitBucket;
  readonly tokenRead: OpRateLimitBucket;
};

type BucketWindowDelta =
  | { readonly kind: "measured"; readonly delta: RateLimitRequestCount }
  | {
      readonly kind: "window-reset";
      readonly afterUsed: RateLimitRequestCount;
    };

type Parsed<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly diagnostic: string };

type BucketFields = {
  readonly fields: ReadonlyMap<string, unknown>;
  readonly label: BucketLabel;
};

const payloadLimitBytes = 65_536;
const defaultReserveRequests = 200;
const wholeNumberPattern = /^\d+$/;
const readRepair =
  "Repair: run op service-account ratelimit --format json with the Playground token, correct what it reports, then run the live Playground test again.";

const wantedBuckets = [
  {
    type: "account",
    action: "read_write",
    key: "accountReadWrite",
    label: "account/read_write",
  },
  { type: "token", action: "write", key: "tokenWrite", label: "token/write" },
  { type: "token", action: "read", key: "tokenRead", label: "token/read" },
] as const;

type SnapshotKey = (typeof wantedBuckets)[number]["key"];

function requestCount(value: number): RateLimitRequestCount {
  return { kind: "request-count", value };
}

function refused(diagnostic: string): {
  readonly ok: false;
  readonly diagnostic: string;
} {
  return { ok: false, diagnostic };
}

function fieldsOf(value: unknown): ReadonlyMap<string, unknown> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }
  return new Map<string, unknown>(Object.entries(value));
}

function parseCount(
  input: BucketFields & { readonly field: "used" | "remaining" },
): Parsed<RateLimitRequestCount> {
  if (!input.fields.has(input.field)) {
    return refused(`count-missing (${input.label} ${input.field})`);
  }
  const raw = input.fields.get(input.field);
  if (typeof raw !== "number" || !Number.isSafeInteger(raw)) {
    return refused(`count-not-integer (${input.label} ${input.field})`);
  }
  if (raw < 0) {
    return refused(`count-negative (${input.label} ${input.field})`);
  }
  return { ok: true, value: requestCount(raw) };
}

function parseReset(input: BucketFields): Parsed<Milliseconds> {
  const raw = input.fields.get("reset") ?? 0;
  if (typeof raw !== "number") {
    return refused(`reset-not-number (${input.label})`);
  }
  if (raw < 0) return refused(`reset-negative (${input.label})`);
  const reset = readMilliseconds(raw * 1_000);
  return reset === undefined
    ? refused(`reset-not-whole-milliseconds (${input.label})`)
    : { ok: true, value: reset };
}

function parseBucket(input: BucketFields): Parsed<OpRateLimitBucket> {
  const used = parseCount({ ...input, field: "used" });
  if (!used.ok) return used;
  const remaining = parseCount({ ...input, field: "remaining" });
  if (!remaining.ok) return remaining;
  const reset = parseReset(input);
  if (!reset.ok) return reset;
  return {
    ok: true,
    value: {
      used: used.value,
      remaining: remaining.value,
      reset: reset.value,
    },
  };
}

function parseEntries(raw: string): Parsed<readonly unknown[]> {
  if (Buffer.byteLength(raw, "utf8") > payloadLimitBytes) {
    return refused("payload-too-large");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return refused("json-invalid");
  }
  if (!Array.isArray(parsed)) return refused("json-not-array");
  const entries: readonly unknown[] = parsed;
  return { ok: true, value: entries };
}

function snapshotOf(
  buckets: ReadonlyMap<SnapshotKey, OpRateLimitBucket>,
): Parsed<OpRateLimitSnapshot> {
  const accountReadWrite = buckets.get("accountReadWrite");
  if (accountReadWrite === undefined) {
    return refused("bucket-missing (account/read_write)");
  }
  const tokenWrite = buckets.get("tokenWrite");
  if (tokenWrite === undefined) return refused("bucket-missing (token/write)");
  const tokenRead = buckets.get("tokenRead");
  if (tokenRead === undefined) return refused("bucket-missing (token/read)");
  return { ok: true, value: { accountReadWrite, tokenWrite, tokenRead } };
}

function parseRateLimitSnapshot(raw: string): Parsed<OpRateLimitSnapshot> {
  const entries = parseEntries(raw);
  if (!entries.ok) return entries;
  const buckets = new Map<SnapshotKey, OpRateLimitBucket>();
  for (const entry of entries.value) {
    const fields = fieldsOf(entry);
    if (fields === undefined) return refused("entry-not-object");
    const wanted = wantedBuckets.find(
      (each) =>
        each.type === fields.get("type") &&
        each.action === fields.get("action"),
    );
    if (wanted === undefined) continue;
    if (buckets.has(wanted.key)) {
      return refused(`bucket-duplicate (${wanted.label})`);
    }
    const bucket = parseBucket({ fields, label: wanted.label });
    if (!bucket.ok) return bucket;
    buckets.set(wanted.key, bucket.value);
  }
  return snapshotOf(buckets);
}

function readSnapshot(
  readRateLimit: () => OpRateLimitReadResult,
): Parsed<OpRateLimitSnapshot> {
  let read: OpRateLimitReadResult;
  try {
    read = readRateLimit();
  } catch {
    return refused("read-threw");
  }
  if (read.signalCode !== null) return refused("signal-killed");
  if (read.exitCode !== 0) {
    return refused(`exit-non-zero (${String(read.exitCode)})`);
  }
  return parseRateLimitSnapshot(read.stdout);
}

function parseReserve(input: {
  readonly raw: string | undefined;
  readonly defaultReserve: RateLimitRequestCount;
}): Parsed<RateLimitRequestCount> {
  if (input.raw === undefined) return { ok: true, value: input.defaultReserve };
  const value = Number(input.raw);
  if (!wholeNumberPattern.test(input.raw) || !Number.isSafeInteger(value)) {
    return refused("reserve-invalid");
  }
  return { ok: true, value: requestCount(value) };
}

function describeDuration(duration: Milliseconds): string {
  const totalSeconds = Math.ceil(duration.value / 1_000);
  const hours = Math.floor(totalSeconds / 3_600);
  const minutes = Math.floor((totalSeconds % 3_600) / 60);
  const seconds = totalSeconds % 60;
  return `${String(hours)}h ${String(minutes)}m ${String(seconds)}s`;
}

function unavailable(message: string): ServiceAccountRateLimitRefusal {
  return {
    ok: false,
    cause: "OP_RATE_LIMIT_UNAVAILABLE",
    message: `OP_RATE_LIMIT_UNAVAILABLE: ${message}`,
  };
}

function findShortfall(input: {
  readonly snapshot: OpRateLimitSnapshot;
  readonly expectedReads: RateLimitRequestCount;
  readonly expectedWrites: RateLimitRequestCount;
  readonly reserve: RateLimitRequestCount;
}): ServiceAccountRateLimitRefusal | undefined {
  const { snapshot, expectedReads, expectedWrites, reserve } = input;
  const thresholds = [
    {
      label: "account/read_write",
      bucket: snapshot.accountReadWrite,
      required: expectedReads.value + expectedWrites.value + reserve.value,
    },
    {
      label: "token/write",
      bucket: snapshot.tokenWrite,
      required: expectedWrites.value,
    },
    {
      label: "token/read",
      bucket: snapshot.tokenRead,
      required: expectedReads.value,
    },
  ] as const;
  const short = thresholds.find(
    (each) => each.bucket.remaining.value < each.required,
  );
  if (short === undefined) return undefined;
  return {
    ok: false,
    cause: "OP_RATE_LIMIT_LOW",
    message: `OP_RATE_LIMIT_LOW: ${short.label} remaining ${String(short.bucket.remaining.value)} is below required ${String(short.required)}; resets in ${describeDuration(short.bucket.reset)}. Repair: wait for the reset, then run the live Playground test again.`,
  };
}

function checkBeforeRun(
  options: ServiceAccountRateLimitOptions,
):
  | { readonly ok: true; readonly snapshot: OpRateLimitSnapshot }
  | ServiceAccountRateLimitRefusal {
  const reserve = parseReserve({
    raw: options.rawReserve,
    defaultReserve: requestCount(defaultReserveRequests),
  });
  if (!reserve.ok) {
    return unavailable(
      `the Service-account rate limit reserve is not a whole number of requests (${reserve.diagnostic}). Repair: unset AGENT_CREDENTIALS_LIVE_RATE_LIMIT_RESERVE or set it to a whole number such as ${String(defaultReserveRequests)}, then run the live Playground test again.`,
    );
  }
  const snapshot = readSnapshot(options.readRateLimit);
  if (!snapshot.ok) {
    return unavailable(
      `could not read the Service-account rate limit before the run (${snapshot.diagnostic}). ${readRepair}`,
    );
  }
  const shortfall = findShortfall({
    snapshot: snapshot.value,
    expectedReads: options.expectedReads,
    expectedWrites: options.expectedWrites,
    reserve: reserve.value,
  });
  return shortfall ?? { ok: true, snapshot: snapshot.value };
}

function windowDelta(input: {
  readonly before: OpRateLimitBucket;
  readonly after: OpRateLimitBucket;
}): BucketWindowDelta {
  const { before, after } = input;
  if (
    after.used.value < before.used.value ||
    (before.reset.value > 0 && after.reset.value > before.reset.value)
  ) {
    return { kind: "window-reset", afterUsed: after.used };
  }
  return {
    kind: "measured",
    delta: requestCount(after.used.value - before.used.value),
  };
}

function describeBucketDelta(input: {
  readonly label: string;
  readonly before: OpRateLimitBucket;
  readonly after: OpRateLimitBucket;
}): string {
  const { label, before, after } = input;
  const delta = windowDelta({ before, after });
  switch (delta.kind) {
    case "measured":
      return `${label} +${String(delta.delta.value)} (used ${String(before.used.value)} to ${String(after.used.value)})`;
    case "window-reset":
      return `${label} window-reset (used ${String(delta.afterUsed.value)} after reset)`;
    default: {
      const unhandled: never = delta;
      return unhandled;
    }
  }
}

function describeObserved(input: {
  readonly before: OpRateLimitSnapshot;
  readonly after: OpRateLimitSnapshot;
}): string {
  const { before, after } = input;
  return `Service-account rate limit: ${[
    describeBucketDelta({
      label: "token/read",
      before: before.tokenRead,
      after: after.tokenRead,
    }),
    describeBucketDelta({
      label: "token/write",
      before: before.tokenWrite,
      after: after.tokenWrite,
    }),
    describeBucketDelta({
      label: "account/read_write observed (shared)",
      before: before.accountReadWrite,
      after: after.accountReadWrite,
    }),
  ].join(", ")}`;
}

function recordAfterRun(input: {
  readonly before: OpRateLimitSnapshot;
  readonly readRateLimit: () => OpRateLimitReadResult;
  readonly writeLine: (line: string) => void;
}): AfterRunStatus {
  try {
    const after = readSnapshot(input.readRateLimit);
    if (!after.ok) {
      input.writeLine(
        `OP_RATE_LIMIT_UNAVAILABLE after-run: could not read the Service-account rate limit after the run (${after.diagnostic}), so what the run used is not recorded. ${readRepair}`,
      );
      return "after-run-unavailable";
    }
    input.writeLine(
      describeObserved({ before: input.before, after: after.value }),
    );
    return "recorded";
  } catch {
    return "after-run-unavailable";
  }
}

function writeRefusal(input: {
  readonly refusal: ServiceAccountRateLimitRefusal;
  readonly writeLine: (line: string) => void;
}): ServiceAccountRateLimitRefusal {
  try {
    input.writeLine(input.refusal.message);
    return input.refusal;
  } catch {
    return input.refusal;
  }
}

export async function runWithServiceAccountRateLimitCheck<T>(
  options: ServiceAccountRateLimitOptions,
  run: () => Promise<T>,
): Promise<ServiceAccountRateLimitResult<T>> {
  const before = checkBeforeRun(options);
  if (!before.ok) {
    return writeRefusal({ refusal: before, writeLine: options.writeLine });
  }
  let afterRun: AfterRunStatus = "after-run-unavailable";
  const measuredRun = async (): Promise<T> => {
    try {
      return await run();
    } finally {
      afterRun = recordAfterRun({
        before: before.snapshot,
        readRateLimit: options.readRateLimit,
        writeLine: options.writeLine,
      });
    }
  };
  const value = await measuredRun();
  return { ok: true, value, afterRun };
}
