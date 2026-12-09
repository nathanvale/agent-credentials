import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { boundary, type ProgramRequest } from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import {
  connectLinuxBrokerSocket,
  hardenLinuxBrokerProcess,
  type LinuxBrokerPeer,
  startLinuxBrokerSocketServer,
} from "agent-cli-kernel/linux-broker";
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
