import { afterEach, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { startSshSigningSocket } from "../../src/ssh/signing-socket.ts";
import { sweepStaleSocketFolders } from "../../src/ssh/stale-socket-sweep.ts";
import {
  buildSessionBindFrame,
  connectUnixSocket,
  frameAgentPayload,
  generateEd25519Pair,
  sendAgentFrame,
} from "../support/ssh-loopback-fixtures.ts";
import {
  makeIdleClock,
  requireSshEndpoint,
  waitForSocketClose,
} from "../support/ssh-signing-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "..", "..");
const cleanupDirs: string[] = [];

afterEach(() => {
  for (const dir of cleanupDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeTrackedFolder(prefix: string): string {
  const dir = testFolder(prefix);
  cleanupDirs.push(dir);
  return dir;
}

function makeSocketOptions() {
  const client = generateEd25519Pair();
  const goodHost = generateEd25519Pair();
  return {
    goodHost,
    options: {
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...requireSshEndpoint("127.0.0.1", 2222, "agent"),
      hostKey: goodHost.hostKey,
    },
  };
}

function plantSocketFolder(root: string, name: string, ageMs: number): string {
  const folder = join(root, name);
  mkdirSync(folder, { mode: 0o700 });
  writeFileSync(join(folder, "kh"), "stale\n", { mode: 0o600 });
  const seconds = (Date.now() - ageMs) / 1_000;
  utimesSync(folder, seconds, seconds);
  return folder;
}

describe("signing socket idle eviction, stale sweep, and shutdown", () => {
  test("injected clock: an unbound peer is evicted at 5,000 ms, and a bound peer outlives that wait until its bound timer fires", async () => {
    const clock = makeIdleClock();
    const { goodHost, options } = makeSocketOptions();
    const socket = await startSshSigningSocket({
      ...options,
      boundTimeoutMs: 60_000,
      waitForIdle: clock.waitForIdle,
    });
    const identities = frameAgentPayload(Buffer.from([11]));
    try {
      const unbound = await connectUnixSocket(socket.socketPath.value);
      const unboundClosed = waitForSocketClose(unbound);
      await sendAgentFrame(unbound, identities);
      expect(clock.liveWaits().map((wait) => wait.ms)).toEqual([5_000]);
      clock.liveWaits()[0]?.fire();
      await unboundClosed;
      expect(clock.liveWaits()).toEqual([]);

      const bound = await connectUnixSocket(socket.socketPath.value);
      const boundClosed = waitForSocketClose(bound);
      try {
        const bindReply = await sendAgentFrame(
          bound,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            randomBytes(32),
          ),
        );
        expect(Array.from(bindReply)).toEqual([6]);
        expect(clock.liveWaits().map((wait) => wait.ms)).toEqual([60_000]);

        for (const wait of clock.allWaits()) {
          if (wait.ms === 5_000) wait.fire();
        }
        const stillServed = await sendAgentFrame(bound, identities);
        expect(stillServed[0]).toBe(12);
        expect(clock.liveWaits().map((wait) => wait.ms)).toEqual([60_000]);

        bound.write(identities.subarray(0, 3));
        await clock.whenWaiting(5_000);
        expect(clock.liveWaits().map((wait) => wait.ms)).toEqual([5_000]);
        bound.write(identities.subarray(3));
        await clock.whenWaiting(60_000);
        expect(clock.liveWaits().map((wait) => wait.ms)).toEqual([60_000]);

        clock.liveWaits()[0]?.fire();
        await boundClosed;
        expect(bound.destroyed).toBe(true);
      } finally {
        bound.destroy();
      }
    } finally {
      await socket.close();
    }
    expect(clock.liveWaits()).toEqual([]);
  });

  test("boundTimeoutMs defaults to the idle timeout, and idleTimeoutMs overrides the 5,000 ms default", async () => {
    const clock = makeIdleClock();
    const { goodHost, options } = makeSocketOptions();
    const socket = await startSshSigningSocket({
      ...options,
      idleTimeoutMs: 1_234,
      waitForIdle: clock.waitForIdle,
    });
    try {
      const conn = await connectUnixSocket(socket.socketPath.value);
      try {
        await sendAgentFrame(
          conn,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            randomBytes(32),
          ),
        );
        expect(clock.allWaits().map((wait) => wait.ms)).toEqual([1_234, 1_234]);
      } finally {
        conn.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("the sweep removes stale uid-owned socket folders and keeps fresh folders, symlinks, files, other names, and other owners", () => {
    const root = makeTrackedFolder("ssh-sweep-");
    const hour = 3_600_000;
    const currentUid = process.getuid?.() ?? 0;
    const settings = { currentUid, nowMs: Date.now(), staleAgeMs: hour };
    const staleShort = plantSocketFolder(root, "ac-ssh-stale1", 2 * hour);
    const staleLong = plantSocketFolder(
      root,
      "agent-credentials-ssh-stale2",
      2 * hour,
    );
    const fresh = plantSocketFolder(root, "ac-ssh-fresh1", hour / 2);
    plantSocketFolder(root, "other-ssh-stale", 2 * hour);
    const linkTarget = plantSocketFolder(root, "kept-target", 2 * hour);
    symlinkSync(linkTarget, join(root, "ac-ssh-link"));
    writeFileSync(join(root, "ac-ssh-file"), "file\n");
    const kept = [
      "ac-ssh-file",
      "ac-ssh-fresh1",
      "ac-ssh-link",
      "kept-target",
      "other-ssh-stale",
    ];

    sweepStaleSocketFolders(root, { ...settings, currentUid: currentUid + 1 });
    sweepStaleSocketFolders(root, { ...settings, staleAgeMs: 3 * hour });
    expect(existsSync(staleShort)).toBe(true);
    expect(existsSync(staleLong)).toBe(true);

    sweepStaleSocketFolders(root, settings);
    expect(readdirSync(root).sort()).toEqual(kept);
    expect(existsSync(join(linkTarget, "kh"))).toBe(true);

    sweepStaleSocketFolders(root, {
      ...settings,
      nowMs: settings.nowMs + hour,
    });
    expect(existsSync(fresh)).toBe(false);
    expect(readdirSync(root).sort()).toEqual(
      kept.filter((name) => name !== "ac-ssh-fresh1"),
    );
    sweepStaleSocketFolders(join(root, "absent"), settings);
  });

  test("starting a signing socket sweeps its socket root: stale folders go, fresh and other-owner folders stay, and injected time decides staleness", async () => {
    const { options } = makeSocketOptions();
    const probe = await startSshSigningSocket(options);
    const root = dirname(dirname(probe.socketPath.value));
    await probe.close();
    const hour = 3_600_000;
    const mark = randomBytes(6).toString("hex");
    const stale = plantSocketFolder(root, `ac-ssh-stale-${mark}`, 2 * hour);
    const fresh = plantSocketFolder(root, `ac-ssh-fresh-${mark}`, hour / 2);
    cleanupDirs.push(stale, fresh);

    const foreign = await startSshSigningSocket({
      ...options,
      currentUid: (process.getuid?.() ?? 0) + 1,
    });
    await foreign.close();
    const early = await startSshSigningSocket({
      ...options,
      nowMs: () => Date.now() - hour,
      staleAgeMs: 2 * hour,
    });
    await early.close();
    expect(existsSync(stale)).toBe(true);

    const socket = await startSshSigningSocket(options);
    try {
      expect(existsSync(stale)).toBe(false);
      expect(existsSync(fresh)).toBe(true);
      expect(existsSync(dirname(socket.socketPath.value))).toBe(true);
    } finally {
      await socket.close();
    }
    expect(existsSync(dirname(socket.socketPath.value))).toBe(false);
  });

  test("a socket root whose path reaches the Unix socket length bound is refused and leaves no folder behind", async () => {
    const root = join(makeTrackedFolder("ssh-sun-len-"), "x".repeat(90));
    mkdirSync(root, { mode: 0o700 });
    const { options } = makeSocketOptions();
    const refused = await startSshSigningSocket({
      ...options,
      socketRoot: root,
    }).catch((error: unknown) => error);
    expect(refused instanceof Error ? refused.message : "").toBe(
      "Signing socket path exceeds Unix socket length bound.",
    );
    expect(readdirSync(root)).toEqual([]);
  });

  test("a process that served a peer and closed the signing socket exits on its own with no live handles or timers", () => {
    const scratch = makeTrackedFolder("ssh-self-exit-");
    const scriptPath = join(scratch, "self-exit.ts");
    const importFrom = (relative: string) =>
      JSON.stringify(join(repoRoot, relative));
    writeFileSync(
      scriptPath,
      [
        `import { startSshSigningSocket } from ${importFrom("src/ssh/signing-socket.ts")};`,
        `import { connectUnixSocket, frameAgentPayload, generateEd25519Pair, sendAgentFrame } from ${importFrom("tests/support/ssh-loopback-fixtures.ts")};`,
        `import { requireSshEndpoint } from ${importFrom("tests/support/ssh-signing-fixtures.ts")};`,
        'import { dirname } from "node:path";',
        "const client = generateEd25519Pair();",
        "const socket = await startSshSigningSocket({",
        "  privateKey: client.privateKey,",
        "  publicKeyBlob: client.publicKeyBlob,",
        '  ...requireSshEndpoint("127.0.0.1", 2222, "agent"),',
        "  hostKey: generateEd25519Pair().hostKey,",
        "  boundTimeoutMs: 3_600_000,",
        "});",
        "const idle = await connectUnixSocket(socket.socketPath.value);",
        "const served = await connectUnixSocket(socket.socketPath.value);",
        "await sendAgentFrame(served, frameAgentPayload(Buffer.from([11])));",
        "await socket.close();",
        "idle.destroy();",
        "served.destroy();",
        "console.log(dirname(socket.socketPath.value));",
      ].join("\n"),
    );
    const startedAt = Date.now();
    const ran = Bun.spawnSync([process.execPath, "run", scriptPath], {
      cwd: scratch,
      stdout: "pipe",
      stderr: "pipe",
      timeout: 20_000,
      killSignal: "SIGKILL",
    });
    expect(ran.stderr.toString()).toBe("");
    expect(ran.exitCode).toBe(0);
    expect(Date.now() - startedAt).toBeLessThan(4_500);
    const socketFolder = ran.stdout.toString().trim();
    expect(basename(socketFolder).startsWith("ac-ssh-")).toBe(true);
    expect(existsSync(socketFolder)).toBe(false);
  });
});
