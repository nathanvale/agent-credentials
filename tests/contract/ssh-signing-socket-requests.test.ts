import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  limitPeerBytes,
  startSshSigningSocket,
} from "../../src/ssh/signing-socket.ts";
import {
  buildSessionBindFrame,
  buildUserauthSignFrame,
  connectUnixSocket,
  frameAgentPayload,
  generateEd25519Pair,
  sendAgentFrame,
} from "../support/ssh-loopback-fixtures.ts";
import {
  requireSshEndpoint,
  waitForSocketClose,
} from "../support/ssh-signing-fixtures.ts";

const emptyStats = {
  signCount: 0,
  signRejected: 0,
  boundOk: 0,
  boundRejected: 0,
  mutatingRejected: 0,
  peerErrors: 0,
};

async function startFixtureSocket() {
  const client = generateEd25519Pair();
  const goodHost = generateEd25519Pair();
  const socket = await startSshSigningSocket({
    privateKey: client.privateKey,
    publicKeyBlob: client.publicKeyBlob,
    ...requireSshEndpoint("127.0.0.1", 2222, "agent"),
    hostKey: goodHost.hostKey,
  });
  return { client, goodHost, socket };
}

function expectIdentities(reply: Buffer): void {
  expect(reply[0]).toBe(12);
  expect(reply.readUInt32BE(1)).toBe(1);
}

describe("signing socket request hardening and bounds", () => {
  test("NC: every malformed userauth field is refused without spending the sign cap, a skipped session-bind is refused, and a second signature is refused", async () => {
    const client = generateEd25519Pair();
    const otherClient = generateEd25519Pair();
    const goodHost = generateEd25519Pair();
    const rogueHost = generateEd25519Pair();
    const endpoint = requireSshEndpoint("127.0.0.1", 2222, "agent");
    const socket = await startSshSigningSocket({
      privateKey: client.privateKey,
      publicKeyBlob: client.publicKeyBlob,
      ...endpoint,
      hostKey: goodHost.hostKey,
    });
    const sessionId = randomBytes(32);
    const key = client.publicKeyBlob;
    const refused: readonly (readonly [string, Buffer])[] = [
      ["session", buildUserauthSignFrame(key, randomBytes(32), "agent")],
      ["empty session", buildUserauthSignFrame(key, Buffer.alloc(0), "agent")],
      [
        "message type",
        buildUserauthSignFrame(key, sessionId, "agent", { messageType: 51 }),
      ],
      ["user", buildUserauthSignFrame(key, sessionId, "root")],
      [
        "service",
        buildUserauthSignFrame(key, sessionId, "agent", {
          service: "ssh-userauth",
        }),
      ],
      [
        "method",
        buildUserauthSignFrame(key, sessionId, "agent", {
          method: "hostbased",
        }),
      ],
      [
        "hostbound method without host key",
        buildUserauthSignFrame(key, sessionId, "agent", {
          method: "publickey-hostbound-v00@openssh.com",
        }),
      ],
      [
        "has-signature",
        buildUserauthSignFrame(key, sessionId, "agent", { hasSignature: 0 }),
      ],
      [
        "algorithm",
        buildUserauthSignFrame(key, sessionId, "agent", {
          algorithm: "rsa-sha2-512",
        }),
      ],
      [
        "userauth key",
        buildUserauthSignFrame(key, sessionId, "agent", {
          userauthKeyBlob: otherClient.publicKeyBlob,
        }),
      ],
      [
        "request key",
        buildUserauthSignFrame(key, sessionId, "agent", {
          requestKeyBlob: otherClient.publicKeyBlob,
        }),
      ],
      [
        "trailing byte",
        buildUserauthSignFrame(key, sessionId, "agent", {
          trailing: Buffer.from([0]),
        }),
      ],
      [
        "hostbound host key",
        buildUserauthSignFrame(key, sessionId, "agent", {
          hostboundServerKeyBlob: rogueHost.publicKeyBlob,
        }),
      ],
      [
        "hostbound trailing byte",
        buildUserauthSignFrame(key, sessionId, "agent", {
          hostboundServerKeyBlob: goodHost.publicKeyBlob,
          trailing: Buffer.from([0]),
        }),
      ],
    ];
    const valid = buildUserauthSignFrame(key, sessionId, "agent", {
      hostboundServerKeyBlob: goodHost.publicKeyBlob,
    });

    try {
      const bound = await connectUnixSocket(socket.socketPath.value);
      const unbound = await connectUnixSocket(socket.socketPath.value);
      try {
        const bindReply = await sendAgentFrame(
          bound,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
          ),
        );
        expect(Array.from(bindReply)).toEqual([6]);
        const refusedNames: string[] = [];
        for (const [name, frame] of refused) {
          const reply = await sendAgentFrame(bound, frame);
          if (reply.length === 1 && reply[0] === 5) refusedNames.push(name);
        }
        expect(refusedNames).toEqual(refused.map(([name]) => name));
        expect(socket.stats().signRejected).toBe(refused.length);
        expect(socket.stats().signCount).toBe(0);

        const skippedBind = await sendAgentFrame(unbound, valid);
        expect(Array.from(skippedBind)).toEqual([5]);
        expect(socket.stats().signCount).toBe(0);

        const signed = await sendAgentFrame(bound, valid);
        expect(signed[0]).toBe(14);
        expect(socket.stats().signCount).toBe(1);
        const second = await sendAgentFrame(bound, valid);
        expect(Array.from(second)).toEqual([5]);
        expect(socket.stats().signCount).toBe(1);
      } finally {
        bound.destroy();
        unbound.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("mutating agent requests 17, 18, 19, 20, 21, 22, 23, 25, and 26 return failure and leave the identity, bind state, and sign cap untouched", async () => {
    const { client, goodHost, socket } = await startFixtureSocket();
    try {
      const conn = await connectUnixSocket(socket.socketPath.value);
      try {
        const sessionId = randomBytes(32);
        const mutating = [17, 18, 19, 20, 21, 22, 23, 25, 26];
        const replies: number[][] = [];
        for (const opcode of mutating) {
          const body = Buffer.concat([Buffer.from([opcode]), randomBytes(24)]);
          replies.push(
            Array.from(await sendAgentFrame(conn, frameAgentPayload(body))),
          );
        }
        expect(replies).toEqual(mutating.map(() => [5]));
        expect(socket.stats()).toEqual({
          ...emptyStats,
          mutatingRejected: mutating.length,
        });
        const unknownReply = await sendAgentFrame(
          conn,
          frameAgentPayload(Buffer.from([24])),
        );
        expect(Array.from(unknownReply)).toEqual([5]);
        expect(socket.stats().mutatingRejected).toBe(mutating.length);

        const bindReply = await sendAgentFrame(
          conn,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
          ),
        );
        expect(Array.from(bindReply)).toEqual([6]);
        for (const opcode of mutating) {
          const reply = await sendAgentFrame(
            conn,
            frameAgentPayload(Buffer.from([opcode])),
          );
          expect(Array.from(reply)).toEqual([5]);
        }
        expectIdentities(
          await sendAgentFrame(conn, frameAgentPayload(Buffer.from([11]))),
        );
        const signed = await sendAgentFrame(
          conn,
          buildUserauthSignFrame(client.publicKeyBlob, sessionId, "agent"),
        );
        expect(signed[0]).toBe(14);
        expect(socket.stats()).toEqual({
          ...emptyStats,
          boundOk: 1,
          signCount: 1,
          mutatingRejected: 2 * mutating.length,
        });
      } finally {
        conn.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("a 65,536-byte frame is answered, while a 65,537-byte or empty frame destroys only that peer", async () => {
    const { socket } = await startFixtureSocket();
    try {
      const atLimit = await connectUnixSocket(socket.socketPath.value);
      const overLimit = await connectUnixSocket(socket.socketPath.value);
      const emptyFrame = await connectUnixSocket(socket.socketPath.value);
      try {
        const largest = Buffer.alloc(65_536, 0);
        largest[0] = 200;
        const reply = await sendAgentFrame(atLimit, frameAgentPayload(largest));
        expect(Array.from(reply)).toEqual([5]);

        const overHeader = Buffer.alloc(4);
        overHeader.writeUInt32BE(65_537, 0);
        const overClosed = waitForSocketClose(overLimit);
        overLimit.write(overHeader);
        await overClosed;
        expect(overLimit.destroyed).toBe(true);

        const emptyClosed = waitForSocketClose(emptyFrame);
        emptyFrame.write(Buffer.alloc(4));
        await emptyClosed;
        expect(emptyFrame.destroyed).toBe(true);

        expectIdentities(
          await sendAgentFrame(atLimit, frameAgentPayload(Buffer.from([11]))),
        );
        expect(socket.stats()).toEqual(emptyStats);
      } finally {
        atLimit.destroy();
        overLimit.destroy();
        emptyFrame.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("peer bytes are kept up to 131,072 buffered bytes and refused one byte over", () => {
    const kept = limitPeerBytes(Buffer.alloc(65_536), Buffer.alloc(65_536));
    expect(kept?.length).toBe(131_072);
    expect(
      limitPeerBytes(Buffer.alloc(65_536), Buffer.alloc(65_537)),
    ).toBeUndefined();
    expect(
      limitPeerBytes(Buffer.alloc(0), Buffer.alloc(131_073)),
    ).toBeUndefined();
  });

  test("a fifth concurrent connection is destroyed while the first four stay usable, and a freed slot is reusable", async () => {
    const { socket } = await startFixtureSocket();
    try {
      const identities = frameAgentPayload(Buffer.from([11]));
      const peers = [];
      for (let index = 0; index < 4; index += 1) {
        const peer = await connectUnixSocket(socket.socketPath.value);
        peers.push(peer);
        expectIdentities(await sendAgentFrame(peer, identities));
      }
      const fifth = await connectUnixSocket(socket.socketPath.value);
      try {
        const fifthReply = await sendAgentFrame(fifth, identities).catch(
          (error: unknown) => error,
        );
        expect(fifthReply instanceof Error).toBe(true);
        for (const peer of peers) {
          expectIdentities(await sendAgentFrame(peer, identities));
        }
        const [first] = peers;
        if (first === undefined) throw new Error("Expected a first peer.");
        const firstClosed = waitForSocketClose(first);
        first.destroy();
        await firstClosed;
        let replacementReply: Buffer | undefined;
        for (let attempt = 0; attempt < 50; attempt += 1) {
          const replacement = await connectUnixSocket(socket.socketPath.value);
          const reply = await sendAgentFrame(replacement, identities).catch(
            () => undefined,
          );
          replacement.destroy();
          if (reply !== undefined) {
            replacementReply = reply;
            break;
          }
        }
        expect(replacementReply?.[0]).toBe(12);
      } finally {
        fifth.destroy();
        for (const peer of peers) peer.destroy();
      }
    } finally {
      await socket.close();
    }
  });

  test("peers that vanish mid-frame or mid-reply, and a peer whose unread replies fail the write, leave the socket healthy for the next peer", async () => {
    const { client, goodHost, socket } = await startFixtureSocket();
    try {
      const identities = frameAgentPayload(Buffer.from([11]));
      for (let round = 0; round < 6; round += 1) {
        const abrupt = await connectUnixSocket(socket.socketPath.value);
        const closed = waitForSocketClose(abrupt);
        const flood = Buffer.concat(
          Array.from({ length: 2_000 }, () => identities),
        );
        abrupt.write(
          round % 2 === 0 ? flood : flood.subarray(0, flood.length - 3),
        );
        abrupt.destroy();
        await closed;
      }

      const unread = await connectUnixSocket(socket.socketPath.value);
      const unreadClosed = waitForSocketClose(unread);
      unread.pause();
      await new Promise<void>((resolve) => {
        unread.write(
          Buffer.concat(Array.from({ length: 1_000 }, () => identities)),
          () => {
            resolve();
          },
        );
      });
      unread.destroy();
      await unreadClosed;
      const witness = await connectUnixSocket(socket.socketPath.value);
      try {
        for (
          let roundTrip = 0;
          roundTrip < 2_000 && socket.stats().peerErrors === 0;
          roundTrip += 1
        ) {
          expectIdentities(await sendAgentFrame(witness, identities));
        }
      } finally {
        witness.destroy();
      }
      expect(socket.stats().peerErrors).toBeGreaterThanOrEqual(1);

      const next = await connectUnixSocket(socket.socketPath.value);
      try {
        const sessionId = randomBytes(32);
        expectIdentities(await sendAgentFrame(next, identities));
        const bindReply = await sendAgentFrame(
          next,
          buildSessionBindFrame(
            goodHost.publicKeyBlob,
            goodHost.privateKey,
            sessionId,
          ),
        );
        expect(Array.from(bindReply)).toEqual([6]);
        const signed = await sendAgentFrame(
          next,
          buildUserauthSignFrame(client.publicKeyBlob, sessionId, "agent"),
        );
        expect(signed[0]).toBe(14);
        expect(socket.stats().signCount).toBe(1);
      } finally {
        next.destroy();
      }
    } finally {
      await socket.close();
    }
  });
});
