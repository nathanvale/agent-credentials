import { basename, delimiter, dirname } from "node:path";
import { withoutRepositoryLocation } from "./git-environment.ts";

// Platform: `bun run` prepends the caller's node_modules/.bin folders to PATH,
// and a git hook exports the caller's repository location.
function ownTools(
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string | undefined> {
  return {
    ...withoutRepositoryLocation(env),
    PATH: (env.PATH ?? "")
      .split(delimiter)
      .filter(
        (entry) =>
          basename(entry) !== ".bin" ||
          basename(dirname(entry)) !== "node_modules",
      )
      .join(delimiter),
  };
}

const defaultGraceMilliseconds = 2_000;
const defaultStreamCloseMilliseconds = 500;
// Platform: The child's group has no live process to signal. ESRCH: every member is
// reaped. EPERM: macOS answers it when every member left is a zombie.
const groupGone = new Set<unknown>(["ESRCH", "EPERM"]);

export type StreamName = "stdout" | "stderr";

export type Finished =
  | {
      readonly kind: "exited";
      readonly stdout: string;
      readonly stderr: string;
      readonly exitCode: number;
      readonly signalCode: NodeJS.Signals | number | null;
      readonly timedOut: boolean;
    }
  | {
      readonly kind: "stream-error";
      readonly stream: StreamName;
      readonly error: unknown;
      readonly stdout: string;
      readonly stderr: string;
    };

export type Child = {
  readonly pid: number;
  readonly signal: (signal: "SIGTERM" | "SIGINT" | "SIGHUP") => void;
  readonly stop: () => void;
  readonly finished: Promise<Finished>;
};

export function streamErrorMessage(
  finished: Extract<Finished, { readonly kind: "stream-error" }>,
): string {
  const detail =
    finished.error instanceof Error
      ? finished.error.message
      : String(finished.error);
  return `failed while reading ${finished.stream}: ${detail}. Repair: rerun; if it repeats, check what holds or closes the child's pipes.`;
}

export type ChildProcess = {
  readonly pid: number;
  readonly stdout: ReadableStream<Uint8Array>;
  readonly stderr: ReadableStream<Uint8Array>;
  readonly exited: Promise<number>;
  readonly signalCode: NodeJS.Signals | number | null;
  readonly kill: (signal?: NodeJS.Signals | number) => void;
};

export type SpawnChild = (
  argv: readonly string[],
  options: {
    readonly cwd?: string | undefined;
    readonly env: Readonly<Record<string, string | undefined>>;
    readonly stdout: "pipe";
    readonly stderr: "pipe";
    readonly detached: boolean;
  },
) => ChildProcess;

export type ChildOptions = {
  readonly cwd?: string | undefined;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly ownGroup?: boolean;
  readonly limitMilliseconds?: number | undefined;
  readonly graceMilliseconds?: number;
  readonly streamCloseMilliseconds?: number;
};

export type StartChildOptions = ChildOptions & {
  readonly spawn?: SpawnChild | undefined;
};

export function startChild(
  argv: readonly string[],
  {
    cwd,
    env = ownTools(process.env),
    ownGroup = true,
    limitMilliseconds,
    graceMilliseconds = defaultGraceMilliseconds,
    streamCloseMilliseconds = defaultStreamCloseMilliseconds,
    spawn,
  }: StartChildOptions = {},
): Child {
  const streams = {
    env: { ...env },
    stdout: "pipe",
    stderr: "pipe",
    detached: ownGroup,
  } as const;
  const spawnOptions = cwd === undefined ? streams : { ...streams, cwd };
  const child: ChildProcess =
    spawn === undefined
      ? Bun.spawn([...argv], spawnOptions)
      : spawn([...argv], spawnOptions);
  const send = (signal: "SIGTERM" | "SIGKILL") =>
    signalTarget(child.pid, ownGroup, signal, (sig) => child.kill(sig));
  let stopped = false;
  let markStopped = () => {};
  const stopRequested = new Promise<void>((resolve) => {
    markStopped = resolve;
  });
  let escalation: ReturnType<typeof setTimeout> | undefined;
  const stop = () => {
    if (stopped) return;
    stopped = true;
    markStopped();
    if (graceMilliseconds <= 0) send("SIGKILL");
    else {
      send("SIGTERM");
      escalation = setTimeout(() => send("SIGKILL"), graceMilliseconds);
    }
  };
  let timedOut = false;
  const limit =
    limitMilliseconds === undefined
      ? undefined
      : setTimeout(() => {
          timedOut = true;
          stop();
        }, limitMilliseconds);
  const out = collectStream(child.stdout);
  const err = collectStream(child.stderr);
  const finished = (async (): Promise<Finished> => {
    try {
      await Promise.race([
        Promise.all([out.closed, err.closed, child.exited]),
        stopRequested.then(() => child.exited),
      ]);
      clearTimeout(limit);
      if (stopped && ownGroup) send("SIGKILL");
      if (stopped) {
        const drained = await waitWithinBound(
          Promise.all([out.closed, err.closed]),
          streamCloseMilliseconds,
        );
        if (!drained) {
          out.cancel();
          err.cancel();
        }
      }
      return finishFromStreams(
        out,
        err,
        await child.exited,
        child.signalCode,
        timedOut,
      );
    } finally {
      out.cancel();
      err.cancel();
      clearTimeout(limit);
      clearTimeout(escalation);
    }
  })();
  return {
    pid: child.pid,
    signal: (signal) => child.kill(signal),
    stop,
    finished,
  };
}

export async function runWithOwnTools(
  argv: readonly string[],
  cwd: string,
  tracker: { stop?: () => void },
  {
    limitMilliseconds,
    without = [],
  }: {
    readonly limitMilliseconds?: number | undefined;
    readonly without?: readonly string[] | undefined;
  } = {},
) {
  const child = startChild(argv, {
    cwd,
    ...(without.length === 0
      ? {}
      : {
          env: Object.fromEntries(
            Object.entries(ownTools(process.env)).filter(
              ([name]) => !without.includes(name),
            ),
          ),
        }),
    limitMilliseconds,
  });
  tracker.stop = child.stop;
  try {
    const finished = await child.finished;
    switch (finished.kind) {
      case "exited":
        return {
          kind: "exited" as const,
          exitCode: finished.exitCode,
          signalCode: finished.signalCode,
          timedOut: finished.timedOut,
          output: finished.stdout + finished.stderr,
        };
      case "stream-error":
        return {
          kind: "stream-error" as const,
          stream: finished.stream,
          error: finished.error,
          output: finished.stdout + finished.stderr,
        };
      default: {
        const unhandled: never = finished;
        throw new Error(`Unhandled child outcome: ${String(unhandled)}`);
      }
    }
  } finally {
    delete tracker.stop;
  }
}

type StreamStatus =
  | { readonly kind: "open" }
  | { readonly kind: "closed" }
  | { readonly kind: "error"; readonly error: unknown };

type CollectedStream = {
  readonly closed: Promise<void>;
  readonly cancel: () => void;
  readonly status: () => StreamStatus;
  readonly text: () => string;
};

function collectStream(stream: ReadableStream<Uint8Array>): CollectedStream {
  const chunks: Uint8Array[] = [];
  let status: StreamStatus = { kind: "open" };
  let cancelled = false;
  const reader = stream.getReader();
  const closed = (async (): Promise<void> => {
    try {
      while (true) {
        const next = await reader.read();
        if (next.done) {
          status = { kind: "closed" };
          return;
        }
        chunks.push(next.value);
      }
    } catch (error) {
      status = cancelled ? { kind: "closed" } : { kind: "error", error };
    } finally {
      reader.releaseLock();
    }
  })();
  return {
    closed,
    cancel: () => {
      if (status.kind !== "open") return;
      cancelled = true;
      void reader.cancel().catch(() => {});
    },
    status: () => status,
    text: () => new TextDecoder().decode(Buffer.concat(chunks)),
  };
}

async function waitWithinBound(
  work: Promise<unknown>,
  boundMilliseconds: number,
): Promise<boolean> {
  if (boundMilliseconds <= 0) return false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work.then(() => true),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), boundMilliseconds);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function finishFromStreams(
  out: CollectedStream | undefined,
  err: CollectedStream,
  exitCode: number,
  signalCode: NodeJS.Signals | number | null,
  timedOut: boolean,
): Finished {
  const outStatus = out?.status();
  if (outStatus?.kind === "error")
    return {
      kind: "stream-error",
      stream: "stdout",
      error: outStatus.error,
      stdout: out?.text() ?? "",
      stderr: err.text(),
    };
  const errStatus = err.status();
  if (errStatus.kind === "error")
    return {
      kind: "stream-error",
      stream: "stderr",
      error: errStatus.error,
      stdout: out?.text() ?? "",
      stderr: err.text(),
    };
  return {
    kind: "exited",
    stdout: out?.text() ?? "",
    stderr: err.text(),
    exitCode,
    signalCode,
    timedOut,
  };
}

function ignoreStdinFailure(operation: () => unknown): void {
  try {
    void Promise.resolve(operation()).catch(() => {});
  } catch {
    return;
  }
}

export type ChildSession = {
  readonly pid: number;
  readonly stdout: ReadableStream<Uint8Array>;
  readonly write: (chunk: string | Uint8Array) => void;
  readonly endInput: () => void;
  readonly stop: () => void;
  readonly finished: Promise<Finished>;
};

function signalTarget(
  pid: number,
  ownGroup: boolean,
  signal: "SIGTERM" | "SIGKILL",
  fallback: (signal: "SIGTERM" | "SIGKILL") => void,
): void {
  if (!ownGroup) {
    fallback(signal);
    return;
  }
  try {
    process.kill(-pid, signal);
  } catch (error) {
    if (!groupGone.has(Reflect.get(Object(error), "code"))) throw error;
  }
}

export type ChildSessionOptions = ChildOptions;

export function startChildSession(
  argv: readonly string[],
  {
    cwd,
    env = ownTools(process.env),
    ownGroup = true,
    limitMilliseconds,
    graceMilliseconds = defaultGraceMilliseconds,
    streamCloseMilliseconds = defaultStreamCloseMilliseconds,
  }: ChildSessionOptions = {},
): ChildSession {
  const child = Bun.spawn([...argv], {
    ...(cwd === undefined ? {} : { cwd }),
    env: { ...env },
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
    detached: ownGroup,
  });
  const kill = (signal: "SIGTERM" | "SIGKILL") =>
    signalTarget(child.pid, ownGroup, signal, (sig) => child.kill(sig));
  const state = {
    stopped: false,
    settled: false,
    timedOut: false,
    escalation: undefined as ReturnType<typeof setTimeout> | undefined,
  };
  let release = () => {};
  const stoppedSignal = new Promise<void>((resolve) => {
    release = resolve;
  });
  const stop = () => {
    if (state.stopped || state.settled) return;
    state.stopped = true;
    release();
    if (graceMilliseconds <= 0) {
      kill("SIGKILL");
      return;
    }
    kill("SIGTERM");
    state.escalation = setTimeout(() => kill("SIGKILL"), graceMilliseconds);
  };
  const timer =
    limitMilliseconds === undefined
      ? undefined
      : setTimeout(() => {
          state.timedOut = true;
          stop();
        }, limitMilliseconds);
  const err = collectStream(child.stderr);
  const finished = (async (): Promise<Finished> => {
    try {
      const code = await Promise.race([
        Promise.all([err.closed, child.exited]).then(
          ([, exitCode]) => exitCode,
        ),
        stoppedSignal.then(() => child.exited),
      ]);
      if (state.stopped && ownGroup) kill("SIGKILL");
      if (state.stopped) {
        const drained = await waitWithinBound(
          err.closed,
          streamCloseMilliseconds,
        );
        if (!drained) err.cancel();
      }
      return finishFromStreams(
        undefined,
        err,
        code,
        child.signalCode,
        state.timedOut,
      );
    } finally {
      state.settled = true;
      err.cancel();
      clearTimeout(timer);
      clearTimeout(state.escalation);
    }
  })();
  return {
    pid: child.pid,
    stdout: child.stdout,
    write: (chunk) => {
      ignoreStdinFailure(() => child.stdin.write(chunk));
      ignoreStdinFailure(() => child.stdin.flush());
    },
    endInput: () => {
      ignoreStdinFailure(() => child.stdin.end());
    },
    stop,
    finished,
  };
}
