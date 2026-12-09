import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { randomBytes, verify } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import {
  readSshHostKey,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  formatSshHostKey,
  startSshSigningSocket,
} from "../../src/ssh/signing-socket.ts";
import { buildSshCommandArgv } from "../../src/ssh/ssh-run.ts";
import {
  buildSessionBindFrame,
  buildUserauthSignFrame,
  connectUnixSocket,
  frameAgentPayload,
  generateEd25519Pair,
  sendAgentFrame,
} from "../support/ssh-loopback-fixtures.ts";
import { requireSshEndpoint } from "../support/ssh-signing-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const cleanupDirs: string[] = [];

afterEach(() => {
  while (cleanupDirs.length > 0) {
    const dir = cleanupDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function makeTrackedFolder(prefix: string): string {
  const dir = testFolder(prefix);
  cleanupDirs.push(dir);
  return dir;
}

describe("credentials ssh signing socket and argv hardening", () => {
  test("locked ssh argv snapshot includes every hardening flag and remote arguments", () => {
    const scratch = makeTrackedFolder("ssh-argv-");
    const knownHostsFile = join(scratch, "kh");
    const nullDevice = join("/", "dev", "null");
    const endpoint = requireSshEndpoint("127.0.0.1", 2222, "agent");
    const knownHosts = requireAbsolutePath(knownHostsFile, "knownHosts");
    const argv = buildSshCommandArgv(endpoint, knownHosts, [
      "mini-check",
      "ac-43",
    ]);

    expect(argv).toEqual([
      "-F",
      nullDevice,
      "-a",
      "-T",
      "-x",
      "-e",
      "none",
      "-o",
      "IdentityFile=none",
      "-o",
      "IdentitiesOnly=no",
      "-o",
      "ControlMaster=no",
      "-o",
      "ControlPath=none",
      "-o",
      "ClearAllForwardings=yes",
      "-o",
      "UpdateHostKeys=no",
      "-o",
      "StrictHostKeyChecking=yes",
      "-o",
      "BatchMode=yes",
      "-o",
      "HostKeyAlgorithms=ssh-ed25519",
      "-o",
      `GlobalKnownHostsFile=${nullDevice}`,
      "-o",
      `UserKnownHostsFile=${knownHostsFile}`,
      "-p",
      "2222",
      "--",
      "agent@127.0.0.1",
      "mini-check",
      "ac-43",
    ]);
  });

  test("formatSshHostKey formats IPv4 and IPv6 hosts for port 22 and custom ports", () => {
    const hostPair = generateEd25519Pair();
    const ipv4Port22 = requireSshEndpoint("127.0.0.1", 22, "agent");
    const ipv4Custom = requireSshEndpoint("127.0.0.1", 2222, "agent");
    const ipv6Port22 = requireSshEndpoint("::1", 22, "agent");
    const ipv6Custom = requireSshEndpoint("::1", 2222, "agent");

    expect(
      formatSshHostKey(ipv4Port22.host, ipv4Port22.port, hostPair.hostKey),
    ).toBe(`127.0.0.1 ${hostPair.hostKey.value}\n`);
    expect(
      formatSshHostKey(ipv4Custom.host, ipv4Custom.port, hostPair.hostKey),
    ).toBe(`[127.0.0.1]:2222 ${hostPair.hostKey.value}\n`);
    expect(
      formatSshHostKey(ipv6Port22.host, ipv6Port22.port, hostPair.hostKey),
    ).toBe(`::1 ${hostPair.hostKey.value}\n`);
    expect(
      formatSshHostKey(ipv6Custom.host, ipv6Custom.port, hostPair.hostKey),
    ).toBe(`[::1]:2222 ${hostPair.hostKey.value}\n`);
  });

  test("signing socket enforces session-bind host key, unbound refusal, 1-sign cap, and cleanup", async () => {
    const client = generateEd25519Pair();
    const goodHost = generateEd25519Pair();
    const rogueHost = generateEd25519Pair();
    const endpoint = requireSshEndpoint("127.0.0.1", 2222, "agent");
    const socket = await startSshSigningSocket({
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...endpoint,
      hostKey: goodHost.hostKey,
    });
    const socketDir = dirname(socket.socketPath.value);

    try {
      expect(basename(socketDir).startsWith("ac-ssh-")).toBe(true);
      expect(readFileSync(socket.knownHostsPath.value, "utf8")).toBe(
        `[127.0.0.1]:2222 ${goodHost.hostKey.value}\n`,
      );
      expect(readdirSync(socketDir).sort()).toEqual(["kh", "p", "s"]);

      const conn = await connectUnixSocket(socket.socketPath.value);
      try {
        const idReply = await sendAgentFrame(
          conn,
          frameAgentPayload(Buffer.from([11])),
        );
        expect(idReply[0]).toBe(12);
        expect(idReply.readUInt32BE(1)).toBe(1);

        const sessionId = randomBytes(32);
        const unboundSignReply = await sendAgentFrame(
          conn,
          buildUserauthSignFrame(client.publicKeyBlob, sessionId, "agent"),
        );
        expect(Array.from(unboundSignReply)).toEqual([5]);
        expect(socket.stats()).toEqual({
          signCount: 0,
          signRejected: 1,
          boundOk: 0,
          boundRejected: 0,
          mutatingRejected: 0,
          peerErrors: 0,
        });

        const rogueBindReply = await sendAgentFrame(
          conn,
          buildSessionBindFrame(
            rogueHost.publicKeyBlob,
            rogueHost.privateKey,
            sessionId,
          ),
        );
        expect(Array.from(rogueBindReply)).toEqual([5]);
        expect(socket.stats().boundRejected).toBe(1);
        expect(socket.stats().boundOk).toBe(0);

        const goodBindReply = await sendAgentFrame(
          conn,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
          ),
        );
        expect(Array.from(goodBindReply)).toEqual([6]);
        expect(socket.stats().boundOk).toBe(1);

        const signFrame = buildUserauthSignFrame(
          client.publicKeyBlob,
          sessionId,
          "agent",
        );
        const firstSignReply = await sendAgentFrame(conn, signFrame);
        expect(firstSignReply[0]).toBe(14);
        const outerLen = firstSignReply.readUInt32BE(1);
        const sigBlob = firstSignReply.subarray(5, 5 + outerLen);
        const algLen = sigBlob.readUInt32BE(0);
        expect(sigBlob.subarray(4, 4 + algLen).toString("ascii")).toBe(
          "ssh-ed25519",
        );
        const rawSigLen = sigBlob.readUInt32BE(4 + algLen);
        const rawSig = sigBlob.subarray(8 + algLen, 8 + algLen + rawSigLen);
        const dataOffset = 4 + 1 + 4 + client.publicKeyBlob.length;
        const dataLen = signFrame.readUInt32BE(dataOffset);
        const signedData = signFrame.subarray(
          dataOffset + 4,
          dataOffset + 4 + dataLen,
        );
        expect(verify(null, signedData, client.privateKey, rawSig)).toBe(true);
        expect(socket.stats().signCount).toBe(1);

        const secondSignReply = await sendAgentFrame(conn, signFrame);
        expect(Array.from(secondSignReply)).toEqual([5]);
        expect(socket.stats().signCount).toBe(1);
        expect(socket.stats().signRejected).toBe(2);
      } finally {
        conn.destroy();
      }
    } finally {
      await socket.close();
    }

    expect(existsSync(socketDir)).toBe(false);
  });

  test("signing socket rejects forwarding bind, mismatched hostbound key, non-zero flags, and non-empty identities body", async () => {
    const client = generateEd25519Pair();
    const goodHost = generateEd25519Pair();
    const rogueHost = generateEd25519Pair();
    const endpoint = requireSshEndpoint("127.0.0.1", 2222, "agent");
    const socket = await startSshSigningSocket({
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...endpoint,
      hostKey: goodHost.hostKey,
    });

    try {
      const conn = await connectUnixSocket(socket.socketPath.value);
      try {
        const badIdentitiesReply = await sendAgentFrame(
          conn,
          frameAgentPayload(Buffer.from([11, 0])),
        );
        expect(Array.from(badIdentitiesReply)).toEqual([5]);

        const sessionId = randomBytes(32);
        const forwardingBindReply = await sendAgentFrame(
          conn,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
            1,
          ),
        );
        expect(Array.from(forwardingBindReply)).toEqual([5]);
        expect(socket.stats().boundRejected).toBe(1);
        expect(socket.stats().boundOk).toBe(0);

        const goodBindReply = await sendAgentFrame(
          conn,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
            0,
          ),
        );
        expect(Array.from(goodBindReply)).toEqual([6]);

        const mismatchedHostboundReply = await sendAgentFrame(
          conn,
          buildUserauthSignFrame(client.publicKeyBlob, sessionId, "agent", {
            hostboundServerKeyBlob: rogueHost.publicKeyBlob,
          }),
        );
        expect(Array.from(mismatchedHostboundReply)).toEqual([5]);
        expect(socket.stats().signRejected).toBe(1);
        expect(socket.stats().signCount).toBe(0);

        const nonZeroFlagsReply = await sendAgentFrame(
          conn,
          buildUserauthSignFrame(client.publicKeyBlob, sessionId, "agent", {
            flags: 2,
          }),
        );
        expect(Array.from(nonZeroFlagsReply)).toEqual([5]);
        expect(socket.stats().signRejected).toBe(2);
        expect(socket.stats().signCount).toBe(0);
      } finally {
        conn.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("readSshHostKey rejects non-ASCII high-bit Ed25519 key type bytes", () => {
    const hostPair = generateEd25519Pair();
    const corrupted = Buffer.from(hostPair.publicKeyBlob);
    corrupted[4] = 0xf3;
    expect(
      readSshHostKey(`ssh-ed25519 ${corrupted.toString("base64")}`),
    ).toBeUndefined();
  });

  test("startSshSigningSocket reads its default currentUid from process.getuid, so the Stale socket sweep keeps a folder another UID owns", async () => {
    const client = generateEd25519Pair();
    const host = generateEd25519Pair();
    const stale = makeTrackedFolder("ac-ssh-");
    const root = dirname(stale);
    const plantedPid = 4_242;
    writeFileSync(
      join(stale, "p"),
      `agent-credentials-ssh:${String(plantedPid)}\n`,
      { mode: 0o600 },
    );
    const twoHoursAgo = (Date.now() - 7_200_000) / 1_000;
    utimesSync(stale, twoHoursAgo, twoHoursAgo);
    const options = {
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...requireSshEndpoint("127.0.0.1", 2222, "agent"),
      hostKey: host.hostKey,
      socketRoot: root,
      staleAgeMs: 3_600_000,
      isProcessAlive: (pid: number) => pid !== plantedPid,
    };
    const ownUid = process.getuid?.() ?? 0;
    const processUid = spyOn(process, "getuid").mockReturnValue(ownUid + 1);
    try {
      await (await startSshSigningSocket(options)).close();
    } finally {
      processUid.mockRestore();
    }
    expect(existsSync(stale)).toBe(true);

    await (await startSshSigningSocket(options)).close();
    expect(existsSync(stale)).toBe(false);
  });

  test("startSshSigningSocket rejects pre-aborted signal and newline socketRoot without leaking folders", async () => {
    const client = generateEd25519Pair();
    const goodHost = generateEd25519Pair();
    const endpoint = requireSshEndpoint("127.0.0.1", 2222, "agent");

    const abortedRoot = makeTrackedFolder("ssh-aborted-");
    const abortController = new AbortController();
    abortController.abort();
    const abortedError = await startSshSigningSocket({
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...endpoint,
      hostKey: goodHost.hostKey,
      socketRoot: abortedRoot,
      signal: abortController.signal,
    }).catch((error: unknown) => error);
    expect(abortedError instanceof Error ? abortedError.message : "").toBe(
      "Signing socket startup was aborted.",
    );
    expect(readdirSync(abortedRoot)).toEqual([]);

    const newlineRoot = join(makeTrackedFolder("ssh-newline-"), "line1\nline2");
    mkdirSync(newlineRoot, { recursive: true, mode: 0o700 });
    const newlineError = await startSshSigningSocket({
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...endpoint,
      hostKey: goodHost.hostKey,
      socketRoot: newlineRoot,
    }).catch((error: unknown) => error);
    expect(newlineError instanceof Error ? newlineError.message : "").toBe(
      "Invalid absolute path for socketPath.",
    );
    expect(readdirSync(newlineRoot)).toEqual([]);
  });

  test("signing socket stops draining buffered frames after backpressure destroys socket without consuming sign cap", async () => {
    const client = generateEd25519Pair();
    const goodHost = generateEd25519Pair();
    const endpoint = requireSshEndpoint("127.0.0.1", 2222, "agent");
    const socket = await startSshSigningSocket({
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...endpoint,
      hostKey: goodHost.hostKey,
    });

    try {
      const conn = await connectUnixSocket(socket.socketPath.value);
      try {
        const sessionId = randomBytes(32);
        const bindReply = await sendAgentFrame(
          conn,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
          ),
        );
        expect(Array.from(bindReply)).toEqual([6]);

        const identitiesFrame = frameAgentPayload(Buffer.from([11]));
        const signFrame = buildUserauthSignFrame(
          client.publicKeyBlob,
          sessionId,
          "agent",
        );
        const floodChunk = Buffer.concat([
          ...Array.from({ length: 15_000 }, () => identitiesFrame),
          signFrame,
        ]);

        const closed = new Promise<void>((resolve) => {
          conn.once("close", () => {
            resolve();
          });
        });
        conn.on("error", () => {
          return;
        });
        conn.pause();
        conn.once("readable", () => {
          conn.resume();
        });
        conn.write(floodChunk);
        await closed;

        expect(socket.stats().boundOk).toBe(1);
        expect(socket.stats().signCount).toBe(0);
      } finally {
        conn.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("group options give a setgid 2710 folder, 0660 socket, and 0640 known_hosts owned by the socket group even when currentUid is another UID, the owner stays the process UID, and defaults stay 0700, 0600, 0600", async () => {
    const goodHost = generateEd25519Pair();
    const client = generateEd25519Pair();
    const endpoint = requireSshEndpoint("127.0.0.1", 2222, "agent");
    const primaryGid = process.getgid?.() ?? 0;
    const socketGid =
      process.getgroups?.().find((gid) => gid !== primaryGid) ?? primaryGid;
    const base = {
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...endpoint,
      hostKey: goodHost.hostKey,
    };
    const modesOf = (socket: { readonly socketPath: { value: string } }) =>
      ["", "s", "kh"].map((name) => {
        const stat = statSync(join(dirname(socket.socketPath.value), name));
        return { mode: (stat.mode & 0o7777).toString(8), gid: stat.gid };
      });

    const grouped = await startSshSigningSocket({
      ...base,
      socketDirMode: 0o2710,
      socketMode: 0o660,
      knownHostsMode: 0o640,
      socketGid,
      currentUid: (process.getuid?.() ?? 0) + 1,
    });
    try {
      expect(statSync(grouped.socketPath.value).uid).toBe(
        process.getuid?.() ?? 0,
      );
      expect(modesOf(grouped)).toEqual([
        { mode: "2710", gid: socketGid },
        { mode: "660", gid: socketGid },
        { mode: "640", gid: socketGid },
      ]);
    } finally {
      await grouped.close();
    }
    expect(existsSync(dirname(grouped.socketPath.value))).toBe(false);

    const defaults = await startSshSigningSocket(base);
    try {
      expect(modesOf(defaults).map((entry) => entry.mode)).toEqual([
        "700",
        "600",
        "600",
      ]);
    } finally {
      await defaults.close();
    }
  });
});
