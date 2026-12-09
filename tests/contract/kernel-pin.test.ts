import { describe, expect, test } from "bun:test";
import {
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { boundary, type ProgramRequest } from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import {
  connectLinuxBrokerSocket,
  hardenLinuxBrokerProcess,
  type LinuxBrokerPeer,
  startLinuxBrokerSocketServer,
} from "agent-cli-kernel/linux-broker";
import { kernelPinCliPath } from "../support/kernel-pin-cli.ts";
import { testFolder } from "../support/test-folder.ts";

async function captureRejection(work: Promise<unknown>): Promise<string> {
  try {
    await work;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  return "resolved";
}

function buildProgramRequest(
  overrides: Pick<ProgramRequest, "uid" | "gid">,
): ProgramRequest {
  return {
    executable: boundary.path(process.execPath),
    args: ["--version"],
    timeoutMilliseconds: 5_000,
    outputLimitBytes: 4_096,
    shutdownMilliseconds: 1_000,
    ...overrides,
  };
}

describe("installed kernel pin", () => {
  test("exports linux-broker primitives cleanly under kernelLint", () => {
    expect(typeof hardenLinuxBrokerProcess).toBe("function");
    expect(typeof startLinuxBrokerSocketServer).toBe("function");
    expect(typeof connectLinuxBrokerSocket).toBe("function");
  });

  test("ProgramRequest accepts non-root uid/gid and programsAddon refuses uid 0 and gid 0", async () => {
    const attached = programsAddon().attach({
      runId: "kernel-pin-programs-check",
      commandIdentity: "agent-credentials.kernel-pin",
      summary: "Check non-root uid and gid validation on ProgramRequest.",
      signal: new AbortController().signal,
      now: () => Date.now(),
    });
    const nonRootRequest: ProgramRequest = buildProgramRequest({
      uid: 1_000,
      gid: 1_000,
    });
    expect(nonRootRequest.uid).toBe(1_000);
    expect(nonRootRequest.gid).toBe(1_000);

    try {
      expect(
        await captureRejection(
          attached.capability.inspect(buildProgramRequest({ uid: 0 })),
        ),
      ).toBe("A program's uid must be an integer between 1 and 2147483647.");
      expect(
        await captureRejection(
          attached.capability.inspect(buildProgramRequest({ gid: 0 })),
        ),
      ).toBe("A program's gid must be an integer between 1 and 2147483647.");
    } finally {
      await attached.settle();
    }
  });

  test.if(process.platform === "linux")(
    "round-trips a frame over the Linux socket and verifies peer credentials",
    async () => {
      const uid = process.getuid?.();
      const gid = process.getgid?.();
      if (uid === undefined || gid === undefined) {
        throw new Error("POSIX uid and gid are required on Linux.");
      }

      const folder = testFolder("kernel-pin-");
      const socketPath = join(folder, "s.sock");
      let observedPeer: LinuxBrokerPeer | undefined;
      const server = await startLinuxBrokerSocketServer({
        socketPath,
        allowedPeerUids: [uid],
        onRequest: (payload, peer) => {
          observedPeer = peer;
          return new TextEncoder().encode(
            JSON.stringify({
              echo: new TextDecoder().decode(payload),
              pid: peer.pid,
              uid: peer.uid,
              gid: peer.gid,
            }),
          );
        },
      });

      try {
        const client = await connectLinuxBrokerSocket({
          socketPath,
          allowedServerUids: [uid],
        });
        try {
          expect(client.serverPeer).toEqual({
            pid: process.pid,
            uid,
            gid,
          });
          const responseBytes = await client.request(
            new TextEncoder().encode("ping"),
          );
          const response: unknown = JSON.parse(
            new TextDecoder().decode(responseBytes),
          );
          expect(response).toEqual({
            echo: "ping",
            pid: process.pid,
            uid,
            gid,
          });
          expect(observedPeer).toEqual({
            pid: process.pid,
            uid,
            gid,
          });
        } finally {
          client.close();
        }
      } finally {
        await server.close();
        rmSync(folder, { recursive: true, force: true });
      }
    },
  );
});

type SubprocessRunResult = {
  readonly exitCode: number;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
};

async function runPassthroughCli(options: {
  readonly stateRoot: string;
  readonly args: readonly string[];
  readonly stdin?: Uint8Array;
  readonly env?: Readonly<Record<string, string>>;
}): Promise<SubprocessRunResult> {
  const child = Bun.spawn(
    [process.execPath, kernelPinCliPath, ...options.args],
    {
      stdin: options.stdin ?? "ignore",
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        ...options.env,
        PIN_PASSTHROUGH_STATE_ROOT: options.stateRoot,
      },
    },
  );
  const [stdoutBuffer, stderrBuffer, exitCode] = await Promise.all([
    new Response(child.stdout).arrayBuffer(),
    new Response(child.stderr).arrayBuffer(),
    child.exited,
  ]);
  return {
    exitCode,
    stdout: new Uint8Array(stdoutBuffer),
    stderr: new Uint8Array(stderrBuffer),
  };
}

function ownProperty(value: unknown, key: string): unknown {
  if (typeof value !== "object" || value === null) return undefined;
  return Object.hasOwn(value, key) ? Reflect.get(value, key) : undefined;
}

function isProcessMissing(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return ownProperty(error, "code") === "ESRCH";
  }
}

function readPidRecord(filePath: string): {
  readonly pid: number;
  readonly pgid: number;
} {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  const pid = ownProperty(parsed, "pid");
  const pgid = ownProperty(parsed, "pgid");
  if (typeof pid !== "number" || typeof pgid !== "number") {
    throw new Error(`Invalid pid record in ${filePath}.`);
  }
  return { pid, pgid };
}

function cleanupPidFile(filePath: string): void {
  let record: { readonly pid: number; readonly pgid: number };
  try {
    record = readPidRecord(filePath);
  } catch {
    return;
  }
  try {
    process.kill(-record.pgid, "SIGKILL");
  } catch {
    try {
      process.kill(record.pid, "SIGKILL");
    } catch (error) {
      if (ownProperty(error, "code") !== "ESRCH") throw error;
    }
  }
}

function readProgramDetailsSignals(filePath: string): {
  readonly timedOut: boolean;
  readonly signal: unknown;
  readonly groupEmpty: boolean;
  readonly attemptSignals: readonly string[];
} {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  const timedOut = ownProperty(parsed, "timedOut");
  const signal = ownProperty(parsed, "signal");
  const groupEmpty = ownProperty(parsed, "groupEmpty");
  const attempts = ownProperty(parsed, "attempts");
  const attemptSignals: string[] = [];
  if (Array.isArray(attempts)) {
    for (const attempt of attempts) {
      const attemptSignal = ownProperty(attempt, "signal");
      if (typeof attemptSignal === "string") attemptSignals.push(attemptSignal);
    }
  }
  if (typeof timedOut !== "boolean" || typeof groupEmpty !== "boolean") {
    throw new Error(`Invalid programDetails in ${filePath}.`);
  }
  return { timedOut, signal, groupEmpty, attemptSignals };
}

const readPgidSource = `
import { readFileSync } from "node:fs";
function currentPgid() {
  if (process.platform === "linux") {
    const stat = readFileSync("/proc/self/stat", "utf8");
    const afterComm = stat.slice(stat.lastIndexOf(")") + 2).trim().split(" ");
    return Number(afterComm[2]);
  }
  const out = Bun.spawnSync(["ps", "-o", "pgid=", "-p", String(process.pid)]);
  return Number(new TextDecoder().decode(out.stdout).trim());
}
`;

async function withTestFolder(
  prefix: string,
  work: (folder: string) => Promise<void>,
): Promise<void> {
  const folder = testFolder(prefix);
  try {
    await work(folder);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

function scriptRunArgs(
  script: string,
  extra: readonly string[] = [],
): readonly string[] {
  return [
    "run",
    "--program",
    process.execPath,
    ...extra,
    "--arg",
    "-e",
    "--arg",
    script,
  ];
}

describe("installed kernel pin raw passthrough and stdio inherit", () => {
  test("preserves > 64 KiB binary stdin/stdout fidelity with zero trailing bytes", async () => {
    await withTestFolder("kernel-pin-binary-", async (folder) => {
      const payload = new Uint8Array(131_072);
      for (let index = 0; index < payload.byteLength; index += 1) {
        payload[index] = index % 256;
      }
      const result = await runPassthroughCli({
        stateRoot: join(folder, "state"),
        args: scriptRunArgs(
          "await Bun.write(Bun.stdout, await Bun.stdin.bytes())",
        ),
        stdin: payload,
      });
      expect(result.exitCode).toBe(0);
      expect(result.stderr.byteLength).toBe(0);
      expect(result.stdout.byteLength).toBe(payload.byteLength);
      expect(Buffer.compare(result.stdout, payload)).toBe(0);
    });
  });

  test("emits zero stdout and stderr bytes when child writes nothing and exits 0", async () => {
    await withTestFolder("kernel-pin-empty-", async (folder) => {
      const result = await runPassthroughCli({
        stateRoot: join(folder, "state"),
        args: scriptRunArgs("process.exit(0)"),
      });
      expect(result.exitCode).toBe(0);
      expect(result.stdout.byteLength).toBe(0);
      expect(result.stderr.byteLength).toBe(0);
    });
  });

  test("passes through exact non-zero child exit code with zero stdout bytes", async () => {
    await withTestFolder("kernel-pin-exit-code-", async (folder) => {
      const result = await runPassthroughCli({
        stateRoot: join(folder, "state"),
        args: scriptRunArgs("process.exit(7)"),
      });
      expect(result.exitCode).toBe(7);
      expect(result.stdout.byteLength).toBe(0);
      expect(result.stderr.byteLength).toBe(0);
    });
  });

  test("preserves workingFolder and environment under stdio inherit", async () => {
    await withTestFolder("kernel-pin-env-", async (folder) => {
      const workingFolder = join(folder, "work");
      mkdirSync(workingFolder);
      const result = await runPassthroughCli({
        stateRoot: join(folder, "state"),
        env: { PIN_PARENT_ONLY: "leak-check" },
        args: scriptRunArgs(
          'import { realpathSync } from "node:fs"; console.log(JSON.stringify({ cwd: realpathSync(process.cwd()), envValue: process.env.PIN_TEST_ENV ?? null, leaked: Object.hasOwn(process.env, "PIN_PARENT_ONLY") }));',
          ["--working-folder", workingFolder, "--env-value", "pin-token-42"],
        ),
      });
      expect(result.exitCode).toBe(0);
      expect(result.stderr.byteLength).toBe(0);
      expect(JSON.parse(new TextDecoder().decode(result.stdout))).toEqual({
        cwd: realpathSync(workingFolder),
        envValue: "pin-token-42",
        leaked: false,
      });
    });
  });

  test("writes domain and usage refusals to stderr only with zero stdout bytes", async () => {
    await withTestFolder("kernel-pin-refusal-", async (folder) => {
      const domainRefusal = await runPassthroughCli({
        stateRoot: join(folder, "state-domain"),
        args: ["run", "--program", process.execPath, "--refuse"],
      });
      expect(domainRefusal.exitCode).toBe(3);
      expect(domainRefusal.stdout.byteLength).toBe(0);
      expect(new TextDecoder().decode(domainRefusal.stderr)).toContain(
        "Refused by raw passthrough pin contract test.",
      );

      const usageRefusal = await runPassthroughCli({
        stateRoot: join(folder, "state-usage"),
        args: ["run"],
      });
      expect(usageRefusal.exitCode).toBe(2);
      expect(usageRefusal.stdout.byteLength).toBe(0);
      expect(new TextDecoder().decode(usageRefusal.stderr)).toContain(
        "USAGE_INVALID_INVOCATION",
      );
    });
  });

  test("tears down detached process group including SIGTERM-ignoring child and grandchild", async () => {
    const folder = testFolder("kernel-pin-pgroup-");
    const childPidFile = join(folder, "child.json");
    const grandchildPidFile = join(folder, "grandchild.json");
    try {
      const detailsFile = join(folder, "details.json");
      const grandchildScript = join(folder, "grandchild.ts");
      const childScript = join(folder, "child.ts");

      writeFileSync(
        grandchildScript,
        `${readPgidSource}
import { writeFileSync } from "node:fs";
process.on("SIGTERM", () => {});
writeFileSync(${JSON.stringify(grandchildPidFile)}, JSON.stringify({ pid: process.pid, pgid: currentPgid() }));
setInterval(() => {}, 60_000);
`,
      );
      writeFileSync(
        childScript,
        `${readPgidSource}
import { writeFileSync } from "node:fs";
process.on("SIGTERM", () => {});
writeFileSync(${JSON.stringify(childPidFile)}, JSON.stringify({ pid: process.pid, pgid: currentPgid() }));
Bun.spawn([process.execPath, ${JSON.stringify(grandchildScript)}], {
  stdin: "ignore",
  stdout: "ignore",
  stderr: "ignore",
});
setInterval(() => {}, 60_000);
`,
      );

      const startedAt = performance.now();
      const result = await runPassthroughCli({
        stateRoot: join(folder, "state"),
        args: [
          "run",
          "--program",
          process.execPath,
          "--arg",
          childScript,
          "--timeout-ms",
          "1500",
          "--shutdown-ms",
          "300",
          "--details-file",
          detailsFile,
        ],
      });
      const elapsedMilliseconds = performance.now() - startedAt;

      expect(elapsedMilliseconds).toBeLessThan(5_000);
      expect(result.exitCode).not.toBe(0);
      expect(result.stdout.byteLength).toBe(0);

      const childInfo = readPidRecord(childPidFile);
      const grandchildInfo = readPidRecord(grandchildPidFile);
      expect(childInfo.pgid).toBe(childInfo.pid);
      expect(grandchildInfo.pgid).toBe(childInfo.pid);
      expect(isProcessMissing(childInfo.pid)).toBe(true);
      expect(isProcessMissing(grandchildInfo.pid)).toBe(true);

      const details = readProgramDetailsSignals(detailsFile);
      expect(details.timedOut).toBe(true);
      expect(details.signal).toBe("SIGKILL");
      expect(details.groupEmpty).toBe(true);
      expect(details.attemptSignals).toEqual(["SIGTERM", "SIGKILL"]);
    } finally {
      cleanupPidFile(childPidFile);
      cleanupPidFile(grandchildPidFile);
      rmSync(folder, { recursive: true, force: true });
    }
  });

  test("refuses stdio inherit with input while buffered stdio with input stays unchanged", async () => {
    const attached = programsAddon().attach({
      runId: "kernel-pin-stdio-inherit-check",
      commandIdentity: "agent-credentials.kernel-pin",
      summary: "Check stdio inherit and buffered input rules.",
      signal: new AbortController().signal,
      now: () => Date.now(),
      inheritStdio: () => () => undefined,
    });
    try {
      expect(
        await captureRejection(
          attached.capability.inspect({
            ...buildProgramRequest({}),
            stdio: "inherit",
            input: new Uint8Array([1, 2, 3]),
          }),
        ),
      ).toBe(
        "A program with inherited stdio takes no input; drop the input or use buffered stdio.",
      );

      const buffered = await attached.capability.inspect({
        executable: boundary.path(process.execPath),
        args: ["-e", "await Bun.write(Bun.stdout, await Bun.stdin.bytes())"],
        timeoutMilliseconds: 5_000,
        outputLimitBytes: 4_096,
        shutdownMilliseconds: 1_000,
        stdio: "buffered",
        input: new TextEncoder().encode("buffered-ok"),
      });
      expect(buffered.exitCode).toBe(0);
      expect(buffered.stdout).toBe("buffered-ok");
    } finally {
      await attached.settle();
    }
  });
});
