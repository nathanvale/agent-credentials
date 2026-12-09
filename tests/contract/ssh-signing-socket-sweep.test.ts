import { afterEach, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { startSshSigningSocket } from "../../src/ssh/signing-socket.ts";
import { sweepStaleSocketFolders } from "../../src/ssh/stale-socket-sweep.ts";
import {
  buildSessionBindFrame,
  buildUserauthSignFrame,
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

const deadPid = 4_242;
const deadMarker = `agent-credentials-ssh:${String(deadPid)}\n`;
const neverAlive = () => false;

function plantSocketFolder(
  root: string,
  name: string,
  ageMs: number,
  marker: string | false = deadMarker,
): string {
  const folder = join(root, name);
  mkdirSync(folder, { mode: 0o700 });
  writeFileSync(join(folder, "kh"), "stale\n", { mode: 0o600 });
  if (marker !== false) {
    writeFileSync(join(folder, "p"), marker, { mode: 0o600 });
  }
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
    const settings = {
      currentUid,
      nowMs: Date.now(),
      staleAgeMs: hour,
      isProcessAlive: neverAlive,
    };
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

  test("the sweep spares a folder aged exactly staleAgeMs, a folder whose marker process is alive, and every folder without a well-formed marker file", () => {
    const root = makeTrackedFolder("ssh-sweep-marker-");
    const hour = 3_600_000;
    const currentUid = process.getuid?.() ?? 0;
    const boundary = plantSocketFolder(root, "ac-ssh-boundary", 2 * hour);
    const live = plantSocketFolder(
      root,
      "ac-ssh-live",
      5 * hour,
      `agent-credentials-ssh:${String(process.pid)}\n`,
    );
    const spared = [
      plantSocketFolder(root, "ac-ssh-unmarked", 5 * hour, false),
      plantSocketFolder(root, "ac-ssh-empty", 5 * hour, ""),
      plantSocketFolder(
        root,
        "ac-ssh-zero",
        5 * hour,
        "agent-credentials-ssh:0\n",
      ),
      plantSocketFolder(root, "ac-ssh-bare", 5 * hour, `${String(deadPid)}\n`),
      plantSocketFolder(
        root,
        "ac-ssh-unended",
        5 * hour,
        `agent-credentials-ssh:${String(deadPid)}`,
      ),
      plantSocketFolder(
        root,
        "ac-ssh-trailing",
        5 * hour,
        `${deadMarker}${deadMarker}`,
      ),
    ];
    const linked = join(root, "ac-ssh-linked");
    mkdirSync(linked, { mode: 0o700 });
    writeFileSync(join(root, "marker-target"), deadMarker);
    symlinkSync(join(root, "marker-target"), join(linked, "p"));
    const nested = join(root, "ac-ssh-nested");
    mkdirSync(join(nested, "p"), { recursive: true, mode: 0o700 });
    for (const folder of [linked, nested]) {
      const seconds = (Date.now() - 5 * hour) / 1_000;
      utimesSync(folder, seconds, seconds);
    }
    const boundaryMs = statSync(boundary).mtimeMs + hour;
    const asked: number[] = [];
    const settings = {
      currentUid,
      staleAgeMs: hour,
      isProcessAlive: (pid: number) => {
        asked.push(pid);
        return pid === process.pid;
      },
    };

    sweepStaleSocketFolders(root, { ...settings, nowMs: boundaryMs });
    expect(existsSync(boundary)).toBe(true);
    for (const folder of [live, linked, nested, ...spared]) {
      expect([folder, existsSync(folder)]).toEqual([folder, true]);
    }
    expect([...new Set(asked)]).toEqual([process.pid]);

    sweepStaleSocketFolders(root, { ...settings, nowMs: boundaryMs + 1 });
    expect(existsSync(boundary)).toBe(false);
    expect(asked).toContain(deadPid);
    for (const folder of [live, linked, nested, ...spared]) {
      expect([folder, existsSync(folder)]).toEqual([folder, true]);
    }

    sweepStaleSocketFolders(root, {
      currentUid,
      staleAgeMs: hour,
      nowMs: boundaryMs + 1,
    });
    expect(existsSync(live)).toBe(true);
    sweepStaleSocketFolders(root, {
      ...settings,
      nowMs: boundaryMs + 1,
      isProcessAlive: neverAlive,
    });
    expect(existsSync(live)).toBe(false);
  });

  test("a live folder swapped in at a swept path before the quarantine rename keeps its files, and no .sweep- folder is left behind", () => {
    const root = makeTrackedFolder("ssh-sweep-swap-");
    const stale = plantSocketFolder(root, "ac-ssh-swapped", 7_200_000);
    const liveMarker = `agent-credentials-ssh:${String(process.pid)}\n`;
    sweepStaleSocketFolders(root, {
      currentUid: process.getuid?.() ?? 0,
      nowMs: Date.now(),
      staleAgeMs: 3_600_000,
      isProcessAlive: () => {
        renameSync(stale, join(root, "moved-aside"));
        plantSocketFolder(root, "ac-ssh-swapped", 7_200_000, liveMarker);
        return false;
      },
    });
    expect(readdirSync(root).sort()).toEqual(["ac-ssh-swapped", "moved-aside"]);
    expect(readdirSync(stale).sort()).toEqual(["kh", "p"]);
    expect(readFileSync(join(stale, "p"), "utf8")).toBe(liveMarker);
  });

  test("a live signing socket whose folder looks older than the stale age survives a concurrent start, stays connectable, and goes only once its marker process is dead", async () => {
    const { options } = makeSocketOptions();
    const live = await startSshSigningSocket(options);
    const liveFolder = dirname(live.socketPath.value);
    const identities = frameAgentPayload(Buffer.from([11]));
    try {
      expect(readFileSync(join(liveFolder, "p"), "utf8")).toBe(
        `agent-credentials-ssh:${String(process.pid)}\n`,
      );
      expect(statSync(join(liveFolder, "p")).mode & 0o777).toBe(0o600);
      const seconds = (Date.now() - 3 * 3_600_000) / 1_000;
      utimesSync(liveFolder, seconds, seconds);

      const concurrent = await startSshSigningSocket(options);
      await concurrent.close();
      expect(existsSync(liveFolder)).toBe(true);
      const peer = await connectUnixSocket(live.socketPath.value);
      try {
        expect((await sendAgentFrame(peer, identities))[0]).toBe(12);
      } finally {
        peer.destroy();
      }

      const afterDeath = await startSshSigningSocket({
        ...options,
        isProcessAlive: neverAlive,
      });
      await afterDeath.close();
      expect(existsSync(liveFolder)).toBe(false);
    } finally {
      await live.close();
    }
  });

  test("a bound peer falls back to the idle timeout once the single signature is spent", async () => {
    const clock = makeIdleClock();
    const { goodHost, options } = makeSocketOptions();
    const socket = await startSshSigningSocket({
      ...options,
      boundTimeoutMs: 60_000,
      waitForIdle: clock.waitForIdle,
    });
    try {
      const bound = await connectUnixSocket(socket.socketPath.value);
      const boundClosed = waitForSocketClose(bound);
      try {
        const sessionId = randomBytes(32);
        await sendAgentFrame(
          bound,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
          ),
        );
        expect(clock.liveWaits().map((wait) => wait.ms)).toEqual([60_000]);
        const signed = await sendAgentFrame(
          bound,
          buildUserauthSignFrame(options.publicKeyBlob, sessionId, "agent"),
        );
        expect(signed[0]).toBe(14);
        expect(socket.stats().signCount).toBe(1);
        expect(clock.liveWaits().map((wait) => wait.ms)).toEqual([5_000]);
        clock.liveWaits()[0]?.fire();
        await boundClosed;
        expect(bound.destroyed).toBe(true);
      } finally {
        bound.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("starting a signing socket sweeps its socket root: stale folders go, fresh and other-owner folders stay, and injected time decides staleness", async () => {
    const { options } = makeSocketOptions();
    const probe = await startSshSigningSocket(options);
    const root = dirname(dirname(probe.socketPath.value));
    await probe.close();
    const hour = 3_600_000;
    const mark = randomBytes(6).toString("hex");
    const exited = Bun.spawnSync([join("/", "usr", "bin", "true")]);
    const exitedMarker = `agent-credentials-ssh:${String(exited.pid)}\n`;
    const stale = plantSocketFolder(
      root,
      `ac-ssh-stale-${mark}`,
      3 * hour,
      exitedMarker,
    );
    const fresh = plantSocketFolder(
      root,
      `ac-ssh-fresh-${mark}`,
      hour,
      exitedMarker,
    );
    cleanupDirs.push(stale, fresh);

    const foreign = await startSshSigningSocket({
      ...options,
      currentUid: (process.getuid?.() ?? 0) + 1,
    });
    await foreign.close();
    const early = await startSshSigningSocket({
      ...options,
      nowMs: () => Date.now() - 2 * hour,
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
    const ran = Bun.spawnSync([process.execPath, "run", scriptPath], {
      cwd: scratch,
      stdout: "pipe",
      stderr: "pipe",
      timeout: 20_000,
      killSignal: "SIGKILL",
    });
    expect(ran.stderr.toString()).toBe("");
    expect(ran.exitCode).toBe(0);
    const socketFolder = ran.stdout.toString().trim();
    expect(basename(socketFolder).startsWith("ac-ssh-")).toBe(true);
    expect(existsSync(socketFolder)).toBe(false);
  });
});
