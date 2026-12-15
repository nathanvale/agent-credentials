import { describe, expect, test } from "bun:test";
import { buildKeychainPipe } from "../../src/adapters/keychain-pipe.ts";
import { buildPipeServiceFront } from "../../src/adapters/service-front-pipe.ts";
import { buildLaunchPlanFrames } from "../../src/shared/launch-plan.ts";

const greeting = Buffer.from("ACLP0001", "ascii");
const readyTag = 0x10;
const failedTag = 0x11;

function answerFrame(tag: number, body: string): Uint8Array {
  const frame = Buffer.alloc(5 + body.length);
  frame.writeUInt8(tag, 0);
  frame.writeUInt32BE(body.length, 1);
  frame.write(body, 5, "latin1");
  return frame;
}

function scriptedFront(options: {
  readonly incoming: readonly Uint8Array[];
  readonly isSocket?: boolean;
}) {
  const incoming = Buffer.concat(options.incoming);
  let consumed = 0;
  let closed = false;
  const written: number[] = [];
  const pipe = buildKeychainPipe({
    platform: "darwin",
    isSocketFd: () => options.isSocket ?? true,
    readFd: (_fd, buffer, offset, length) => {
      const count = Math.min(length, incoming.length - consumed);
      buffer.set(incoming.subarray(consumed, consumed + count), offset);
      consumed += count;
      return Promise.resolve(count);
    },
    writeFd: (_fd, buffer, offset, length) => {
      written.push(...buffer.subarray(offset, offset + length));
      return Promise.resolve(length);
    },
    closeFd: () => {
      closed = true;
    },
  });
  return {
    front: buildPipeServiceFront(pipe),
    written: () => Uint8Array.from(written),
    isClosed: () => closed,
  };
}

function refusedFrames() {
  const built = buildLaunchPlanFrames({
    kind: "refused",
    cause: "secret-missing",
  });
  if (!built.ok) throw new Error("A refused outcome always fits its frames.");
  return built.frames;
}

describe("Service front hand-off over the Keychain pipe", () => {
  test("ready: the frames are written unchanged after the greeting, and the pipe is closed", async () => {
    const scripted = scriptedFront({
      incoming: [greeting, answerFrame(readyTag, "")],
    });
    const frames = refusedFrames();
    const sent = Uint8Array.from(frames.bytes);
    expect(await scripted.front.handOff(frames)).toEqual({ kind: "ready" });
    expect(scripted.written()).toEqual(sent);
    expect(scripted.isClosed()).toBe(true);
  });

  test("failed: the cause the front names is returned, at its longest too", async () => {
    for (const cause of ["executable-missing", "c".repeat(64)]) {
      const scripted = scriptedFront({
        incoming: [greeting, answerFrame(failedTag, cause)],
      });
      expect(await scripted.front.handOff(refusedFrames())).toEqual({
        kind: "failed",
        cause,
      });
      expect(scripted.isClosed()).toBe(true);
    }
  });

  test.each([
    [
      "a failed answer with no cause",
      answerFrame(failedTag, ""),
      "keychain-pipe-protocol-error",
    ],
    [
      "a failed answer whose cause is not a plain code",
      answerFrame(failedTag, "Executable Missing"),
      "keychain-pipe-protocol-error",
    ],
    [
      "a failed answer whose cause is 65 bytes",
      answerFrame(failedTag, "c".repeat(65)),
      "keychain-pipe-oversized",
    ],
    [
      "a ready answer that carries a body",
      answerFrame(readyTag, "x"),
      "keychain-pipe-protocol-error",
    ],
    [
      "a secret-read answer",
      answerFrame(0x00, "leaked"),
      "keychain-pipe-protocol-error",
    ],
    [
      "an unknown answer",
      answerFrame(0x7f, ""),
      "keychain-pipe-protocol-error",
    ],
    [
      "a pipe closed before the answer",
      new Uint8Array(0),
      "keychain-pipe-closed",
    ],
    [
      "an answer cut inside its header",
      Uint8Array.of(readyTag, 0, 0),
      "keychain-pipe-closed",
    ],
  ] as const)(
    "%s is unavailable, never ready",
    async (_title, answer, reason) => {
      const scripted = scriptedFront({ incoming: [greeting, answer] });
      expect(await scripted.front.handOff(refusedFrames())).toEqual({
        kind: "unavailable",
        reason,
      });
      expect(scripted.isClosed()).toBe(true);
    },
  );

  test("a descriptor that is not a socket hands nothing off", async () => {
    const scripted = scriptedFront({
      incoming: [greeting, answerFrame(readyTag, "")],
      isSocket: false,
    });
    expect(await scripted.front.handOff(refusedFrames())).toEqual({
      kind: "unavailable",
      reason: "keychain-pipe-unavailable",
    });
    expect(scripted.written()).toEqual(new Uint8Array(0));
  });
});
