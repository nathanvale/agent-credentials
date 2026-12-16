import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type SecretSink =
  | { readonly kind: "argv" }
  | { readonly kind: "environment"; readonly pids: readonly number[] }
  | {
      readonly kind: "files";
      readonly name: string;
      readonly roots: readonly string[];
    }
  | { readonly kind: "text"; readonly name: string; readonly text: string };

type SecretFinding = {
  readonly sink: string;
  readonly where: string;
};

const processListTimeoutMilliseconds = 15_000;

function needlesOf(secret: string): Buffer[] {
  const raw = Buffer.from(secret, "utf8");
  if (raw.length < 8) {
    throw new Error("A scanned secret needs at least 8 bytes to be telling.");
  }
  return [
    raw,
    Buffer.from(raw.toString("hex"), "ascii"),
    Buffer.from(raw.toString("base64").replace(/=+$/, ""), "ascii"),
  ];
}

function holdsSecret(haystack: Buffer, needles: readonly Buffer[]): boolean {
  return needles.some((needle) => haystack.includes(needle));
}

function processList(args: readonly string[]): Buffer[] {
  const ran = Bun.spawnSync([join("/", "bin", "ps"), ...args], {
    stdout: "pipe",
    stderr: "pipe",
    timeout: processListTimeoutMilliseconds,
  });
  if (ran.exitedDueToTimeout === true) {
    throw new Error(
      `ps ${args.join(" ")} timed out after ${String(processListTimeoutMilliseconds)} ms, so the scan saw nothing. Rerun the test.`,
    );
  }
  const lines: Buffer[] = [];
  let start = 0;
  const output = Buffer.from(ran.stdout);
  for (let index = 0; index <= output.length; index += 1) {
    if (index === output.length || output[index] === 0x0a) {
      if (index > start) lines.push(output.subarray(start, index));
      start = index + 1;
    }
  }
  return lines;
}

function pidOfLine(line: Buffer): string {
  return /^\s*(\d+)/.exec(line.subarray(0, 16).toString("latin1"))?.[1] ?? "?";
}

function scanArgv(needles: readonly Buffer[]): SecretFinding[] {
  const lines = processList(["-axww", "-o", "pid=,args="]);
  if (lines.length === 0) {
    throw new Error("ps listed no process, so the argv scan saw nothing.");
  }
  return lines
    .filter((line) => holdsSecret(line, needles))
    .map((line) => ({ sink: "argv", where: `pid ${pidOfLine(line)}` }));
}

function scanEnvironment(
  pids: readonly number[],
  needles: readonly Buffer[],
): SecretFinding[] {
  if (process.platform === "linux") {
    return pids.flatMap((pid) => {
      let bytes: Buffer;
      try {
        bytes = readFileSync(join("/", "proc", String(pid), "environ"));
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        throw new Error(
          `Could not read /proc/${String(pid)}/environ (${detail}). Repair: ensure the target process is still alive and readable by this user, then rerun the scan.`,
          { cause: error },
        );
      }
      return holdsSecret(bytes, needles)
        ? [{ sink: "environment", where: `pid ${String(pid)}` }]
        : [];
    });
  }
  return pids.flatMap((pid) => {
    const lines = processList([
      "eww",
      "-o",
      "pid=,command=",
      "-p",
      String(pid),
    ]);
    if (lines.length === 0) {
      throw new Error(
        `Process ${String(pid)} was gone before its environment could be scanned.`,
      );
    }
    return lines
      .filter((line) => holdsSecret(line, needles))
      .map(() => ({ sink: "environment", where: `pid ${String(pid)}` }));
  });
}

export function filesUnder(root: string): string[] {
  if (!existsSync(root)) return [];
  const stat = lstatSync(root);
  if (stat.isFile()) return [root];
  if (!stat.isDirectory()) return [];
  return readdirSync(root).flatMap((entry) => filesUnder(join(root, entry)));
}

function scanFiles(
  name: string,
  roots: readonly string[],
  needles: readonly Buffer[],
): SecretFinding[] {
  return roots
    .flatMap(filesUnder)
    .filter((file) => holdsSecret(readFileSync(file), needles))
    .map((file) => ({ sink: name, where: file }));
}

export function scanForSecret(
  secret: string,
  sinks: readonly SecretSink[],
): SecretFinding[] {
  const needles = needlesOf(secret);
  return sinks.flatMap((sink): SecretFinding[] => {
    switch (sink.kind) {
      case "argv":
        return scanArgv(needles);
      case "environment":
        return scanEnvironment(sink.pids, needles);
      case "files":
        return scanFiles(sink.name, sink.roots, needles);
      case "text":
        return holdsSecret(Buffer.from(sink.text, "utf8"), needles)
          ? [{ sink: sink.name, where: "text" }]
          : [];
      default: {
        const unhandled: never = sink;
        return unhandled;
      }
    }
  });
}

export function childPidsOf(pid: number): number[] {
  return processList(["-ax", "-o", "pid=,ppid="])
    .map((line) => line.toString("latin1").trim().split(/\s+/).map(Number))
    .filter(([, parent]) => parent === pid)
    .flatMap(([child]) => (child === undefined ? [] : [child]));
}
