import { afterEach, describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  connectLinuxBrokerSocket,
  encodeLinuxBrokerFrame,
  type LinuxBrokerSocketClient,
} from "agent-cli-kernel/linux-broker";
import type { BrokerSocket } from "../../src/broker/broker-socket.ts";
import { startCredentialBroker } from "../../src/builds/broker.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
  hardenedLinuxStub,
} from "../support/broker-fixtures.ts";
import { readOpRecords } from "../support/credentials-fixtures.ts";

const activeServers: BrokerSocket[] = [];
const activeClients: LinuxBrokerSocketClient[] = [];
const cleanupRoots: string[] = [];

function trackServer(server: BrokerSocket): BrokerSocket {
  activeServers.push(server);
  return server;
}

function trackClient(client: LinuxBrokerSocketClient): LinuxBrokerSocketClient {
  activeClients.push(client);
  return client;
}

function trackRoot(root: string): string {
  cleanupRoots.push(root);
  return root;
}

afterEach(async () => {
  while (activeClients.length > 0) {
    activeClients.pop()?.close();
  }
  while (activeServers.length > 0) {
    const server = activeServers.pop();
    if (server !== undefined) {
      await server.close();
    }
  }
  while (cleanupRoots.length > 0) {
    const root = cleanupRoots.pop();
    if (root !== undefined) {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

function readAllFilesRecursively(dir: string): string {
  let combined = "";
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      combined += readAllFilesRecursively(full);
    } else if (entry.isFile()) {
      combined += readFileSync(full, "utf8");
    }
  }
  return combined;
}

describe.if(process.platform === "linux")(
  "spec 4 check 2: Linux credential broker socket RPC, peer auth, op SHA256, and frame guards",
  () => {
    test("check, exec, and pending succeed over real Unix socket with zero secret bytes in stdout, stderr, or journal", async () => {
      const fx = createBrokerTestFixture("ac36-rpc-");
      trackRoot(fx.root);

      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
        }),
      );

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );

      const checkJson = await captureReleaseCli(["check", "--json"], fx.host, {
        trustAnchorPath: anchorPath,
      });
      expect(checkJson.exitCode).toBe(0);
      expect(checkJson.stdout).toContain("SUCCESS_UNCHANGED");
      expect(checkJson.stdout).not.toContain(fx.secretValue);
      expect(checkJson.stdout).not.toContain(fx.tokenValue);

      const execJson = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(execJson.exitCode).toBe(0);
      expect(execJson.stdout).toContain("SUCCESS_COMPLETED");
      expect(execJson.stdout).not.toContain(fx.secretValue);
      expect(execJson.stdout).not.toContain(fx.tokenValue);
      expect(execJson.stderr).not.toContain(fx.secretValue);
      expect(execJson.stderr).not.toContain(fx.tokenValue);

      const execPlain = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(execPlain.exitCode).toBe(0);
      expect(execPlain.stdout).not.toContain(fx.secretValue);
      expect(execPlain.stdout).not.toContain(fx.tokenValue);

      const pendingJson = await captureReleaseCli(
        ["pending", "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(pendingJson.exitCode).toBe(0);
      expect(pendingJson.stdout).toContain("SUCCESS_UNCHANGED");

      const journalText = readAllFilesRecursively(fx.stateRoot);
      expect(journalText).not.toContain(fx.secretValue);
      expect(journalText).not.toContain(fx.tokenValue);

      const records = readOpRecords(fx.opRecordFile);
      expect(records.length).toBeGreaterThanOrEqual(2);
    });

    test("NC: peer mismatch returns DOMAIN_CREDENTIALS_UNAPPROVED (peer-unapproved) with zero op adapter calls", async () => {
      const fx = createBrokerTestFixture("ac36-peer-mismatch-", {
        allowedPeerUids: [fxUidNotSelf()],
      });
      trackRoot(fx.root);

      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: hardenedLinuxStub,
          socketAllowedPeerUids: [fx.myUid],
          dropChildPrivilege: false,
        }),
      );

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const ran = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(ran.exitCode).toBe(3);
      expect(ran.stdout).toContain("DOMAIN_CREDENTIALS_UNAPPROVED");
      expect(ran.stdout).toContain("peer-unapproved");
      expect(readOpRecords(fx.opRecordFile)).toHaveLength(0);
    });

    test("NC: tampered opSha256 returns DOMAIN_CREDENTIALS_UNAVAILABLE with zero op invocations", async () => {
      const fx = createBrokerTestFixture("ac36-bad-op-sha-", {
        opSha256Override: "f".repeat(64),
      });
      trackRoot(fx.root);

      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
        }),
      );

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const ran = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(ran.exitCode).toBe(3);
      expect(ran.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
      expect(readOpRecords(fx.opRecordFile)).toHaveLength(0);
    });

    test("bad JSON, bad protocol version, extra callerFolder key, oversize frame, idle timeout, and maxConnections + 1 fail closed", async () => {
      const fx = createBrokerTestFixture("ac36-frame-guards-", {
        childBody: "#!/bin/sh\nsleep 0.08\n",
      });
      trackRoot(fx.root);

      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
          maxConnections: 2,
          idleTimeoutMilliseconds: 20,
        }),
      );

      const encoder = new TextEncoder();

      for (const badPayload of [
        encoder.encode("{bad-json"),
        encoder.encode(JSON.stringify({ version: 2, argv: ["pending"] })),
        encoder.encode(
          JSON.stringify({
            version: 1,
            argv: ["pending"],
            callerFolder: fx.root,
          }),
        ),
      ]) {
        const client = trackClient(
          await connectLinuxBrokerSocket({
            socketPath: fx.socketPath,
            allowedServerUids: [fx.myUid],
            requestTimeoutMilliseconds: 2_000,
          }),
        );
        let rejected = false;
        try {
          await client.request(badPayload);
        } catch {
          rejected = true;
        } finally {
          client.close();
        }
        expect(rejected).toBe(true);
      }

      expect(() =>
        encodeLinuxBrokerFrame(new Uint8Array(65_537), 65_536),
      ).toThrow("exceeds maxFrameBytes");

      const idleClient = trackClient(
        await connectLinuxBrokerSocket({
          socketPath: fx.socketPath,
          allowedServerUids: [fx.myUid],
          requestTimeoutMilliseconds: 2_000,
        }),
      );
      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const activeExec = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(activeExec.exitCode).toBe(0);
      let idleClosed = false;
      try {
        await idleClient.request(
          encoder.encode(JSON.stringify({ version: 1, argv: ["pending"] })),
        );
      } catch {
        idleClosed = true;
      } finally {
        idleClient.close();
      }
      expect(idleClosed).toBe(true);

      const c1 = trackClient(
        await connectLinuxBrokerSocket({
          socketPath: fx.socketPath,
          allowedServerUids: [fx.myUid],
          requestTimeoutMilliseconds: 2_000,
        }),
      );
      const c2 = trackClient(
        await connectLinuxBrokerSocket({
          socketPath: fx.socketPath,
          allowedServerUids: [fx.myUid],
          requestTimeoutMilliseconds: 2_000,
        }),
      );
      let thirdRejected = false;
      try {
        const c3 = trackClient(
          await connectLinuxBrokerSocket({
            socketPath: fx.socketPath,
            allowedServerUids: [fx.myUid],
            requestTimeoutMilliseconds: 1_000,
          }),
        );
        try {
          await c3.request(
            encoder.encode(JSON.stringify({ version: 1, argv: ["pending"] })),
          );
        } finally {
          c3.close();
        }
      } catch {
        thirdRejected = true;
      }
      expect(thirdRejected).toBe(true);
      c1.close();
      c2.close();
    });
  },
);

function fxUidNotSelf(): number {
  const myUid = process.getuid?.() ?? 1_000;
  return myUid + 50;
}
