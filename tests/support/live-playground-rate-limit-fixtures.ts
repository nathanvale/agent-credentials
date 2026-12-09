import type { OpRateLimitReadResult } from "./live-playground-rate-limit.ts";

export const capturedStdout = `[
  {
    "type": "token",
    "action": "write",
    "limit": 100,
    "used": 0,
    "remaining": 100,
    "reset": 0
  },
  {
    "type": "token",
    "action": "read",
    "limit": 1000,
    "used": 0,
    "remaining": 1000,
    "reset": 0
  },
  {
    "type": "account",
    "action": "read_write",
    "limit": 1000,
    "used": 1000,
    "remaining": 0,
    "reset": 10935
  }
]
`;

export type FixtureRead = () => OpRateLimitReadResult;
type Fields = Readonly<Record<string, unknown>>;

function healthyEntry(type: string, action: string, used: number): Fields {
  return { type, action, limit: 1_000, used, remaining: 900, reset: 3_600 };
}

export const writeEntry = healthyEntry("token", "write", 0);
export const readEntry = healthyEntry("token", "read", 0);
export const accountEntry = healthyEntry("account", "read_write", 100);

export function stdoutOf(
  changes: {
    readonly accountReadWrite?: Fields;
    readonly tokenWrite?: Fields;
    readonly tokenRead?: Fields;
  } = {},
  extra: readonly unknown[] = [],
): string {
  return JSON.stringify([
    { ...writeEntry, ...changes.tokenWrite },
    { ...readEntry, ...changes.tokenRead },
    { ...accountEntry, ...changes.accountReadWrite },
    ...extra,
  ]);
}

export function exited(stdout: string, exitCode = 0): FixtureRead {
  return () => ({ exitCode, signalCode: null, stdout });
}

export function killed(exitCode: number, signalCode = "SIGKILL"): FixtureRead {
  return () => ({ exitCode, signalCode, stdout: stdoutOf() });
}

export function throwing(message: string): FixtureRead {
  return () => {
    throw new Error(message);
  };
}
