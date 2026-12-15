import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { buildKeychainPipe } from "../../src/adapters/keychain-pipe.ts";
import { buildPipeServiceFront } from "../../src/adapters/service-front-pipe.ts";
import { runReleaseCli } from "../../src/builds/release.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import { createTrustAnchorFixture } from "../support/trust-anchor-fixtures.ts";
import { buildRefusalFrames } from "../../src/shared/launch-plan.ts";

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
  readonly silentAfterIncoming?: boolean;
  readonly handoffMilliseconds?: number;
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
      if (count === 0 && options.silentAfterIncoming === true) {
        return new Promise<number>(() => undefined);
      }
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
    pipe,
    front: buildPipeServiceFront(pipe, options.handoffMilliseconds),
    written: () => Uint8Array.from(written),
    isClosed: () => closed,
  };
}

function refusedFrames(): ReturnType<typeof buildRefusalFrames> {
  return buildRefusalFrames({ kind: "permanent", cause: "secret-missing" });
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

  test("a front that stays silent past the hand-off time limit is unavailable, and the pipe is closed", async () => {
    const scripted = scriptedFront({
      incoming: [greeting],
      silentAfterIncoming: true,
      handoffMilliseconds: 40,
    });
    expect(await scripted.front.handOff(refusedFrames())).toEqual({
      kind: "unavailable",
      reason: "keychain-pipe-timeout",
    });
    expect(scripted.isClosed()).toBe(true);
  });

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

describe("Release build wiring of the Service front", () => {
  async function runReleaseServiceLaunch(adoptPipe: boolean): Promise<{
    readonly output: string;
    readonly written: Uint8Array;
    readonly serviceJournalHolds: boolean;
    readonly anchorStateHolds: boolean;
  }> {
    const fixture = createTrustAnchorFixture("ac8-release-service-");
    try {
      const reference = "memory://mem-scope/server-key";
      const serviceFolder = join(fixture.chainTop, "service");
      const workingFolder = join(serviceFolder, "work");
      const executable = join(serviceFolder, "server");
      const serviceState = join(serviceFolder, "service-state");
      mkdirSync(workingFolder, { recursive: true });
      writeFileSync(executable, Uint8Array.of(0xcf, 0xfa, 0xed, 0xfe));
      chmodSync(executable, 0o755);
      const underChainTop = (path: string): boolean =>
        path === fixture.chainTop || path.startsWith(`${fixture.chainTop}/`);
      writeFileSync(
        fixture.policyPath,
        JSON.stringify({
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [],
          serviceRules: [
            {
              label: "release-server",
              name: "Release wiring server",
              executable,
              cwd: workingFolder,
              secrets: [
                {
                  scope: "mem-scope",
                  reference,
                  delivery: { kind: "env", variable: "RELEASE_SERVER_KEY" },
                },
              ],
            },
          ],
        }),
        { mode: 0o600 },
      );
      const scripted = scriptedFront({
        incoming: [greeting, answerFrame(readyTag, "")],
      });
      if (adoptPipe) expect(await scripted.pipe.adopt()).toBe(true);
      const adapter = buildInMemoryTestAdapter(
        new Map([[reference, "release-wiring-secret"]]),
      );
      let output = "";
      await runReleaseCli(
        ["service", "launch", "--label", "release-server", "--json"],
        {
          userHome: requireAbsolutePath(fixture.userHome, "userHome"),
          callerFolder: () => fixture.root,
          environment: {},
          epochSeconds: () => 1_765_843_200,
          uid: 0,
          ownerUidForPath: (path, statUid) =>
            underChainTop(path) ? 0 : fixture.ownerUidForPath(path, statUid),
          chainTop: requireAbsolutePath(fixture.chainTop, "chainTop"),
          platform: "darwin",
          readServiceUser: () => Promise.resolve({ kind: "found", uid: 4_242 }),
        },
        {
          trustAnchorPath: requireAbsolutePath(fixture.anchorPath, "anchor"),
          adapters: new Map([[adapter.name, adapter]]),
          keychainPipe: scripted.pipe,
          serviceFolders: {
            log: requireAbsolutePath(join(serviceFolder, "log"), "log"),
            run: requireAbsolutePath(join(serviceFolder, "run"), "run"),
            state: requireAbsolutePath(serviceState, "state"),
          },
          writeStdout: (text) => {
            output += text;
          },
        },
      );
      const holdsOperations = (stateRoot: string): boolean =>
        ["operations", "settled"].some(
          (shelf) =>
            existsSync(join(stateRoot, shelf)) &&
            readdirSync(join(stateRoot, shelf)).length > 0,
        );
      return {
        output,
        written: scripted.written(),
        serviceJournalHolds: holdsOperations(join(serviceState, "journal")),
        anchorStateHolds: holdsOperations(fixture.stateRoot),
      };
    } finally {
      rmSync(fixture.root, { recursive: true, force: true });
    }
  }

  test("with an adopted Keychain pipe, the Release build hands its launch plan to the front and reports started", async () => {
    const ran = await runReleaseServiceLaunch(true);
    expect(ran.output).toContain('"causeCode":"SUCCESS_COMPLETED"');
    expect(ran.output).toContain('"serviceUser":"_ac-release-server"');
    expect(ran.output).not.toContain("release-wiring-secret");
    expect(ran.written[0]).toBe(0x03);
    expect(Buffer.from(ran.written).includes("RELEASE_SERVER_KEY")).toBe(true);
  });

  test("the Release build journals a Service launch under the Service state folder, not under the trust anchor's state folder", async () => {
    const ran = await runReleaseServiceLaunch(true);
    expect({
      serviceJournalHolds: ran.serviceJournalHolds,
      anchorStateHolds: ran.anchorStateHolds,
    }).toEqual({ serviceJournalHolds: true, anchorStateHolds: false });
  });

  test("with no adopted Keychain pipe, the Release build refuses because no Service front waits, and writes nothing to the pipe", async () => {
    const ran = await runReleaseServiceLaunch(false);
    expect(ran.output).toContain(
      '"causeCode":"DOMAIN_CREDENTIALS_UNAVAILABLE"',
    );
    expect(ran.output).toContain("No Service front is waiting");
    expect(ran.written).toEqual(new Uint8Array(0));
  });
});
