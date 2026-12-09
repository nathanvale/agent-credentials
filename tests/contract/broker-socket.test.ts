import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { join } from "node:path";
import {
  connectLinuxBrokerSocket,
  encodeLinuxBrokerFrame,
  linuxBrokerFrameHeaderBytes,
  linuxBrokerFrameVersion,
  type LinuxBrokerSocketClient,
} from "agent-cli-kernel/linux-broker";
import type { BrokerSocket } from "../../src/broker/broker-socket.ts";
import { startBrokerSeam } from "../../src/builds/broker.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
  hardenedLinuxStub,
  raceWithTimeout,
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
        await startBrokerSeam({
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

    test("NC: peer mismatch disconnects at SO_PEERCRED and returns DOMAIN_CREDENTIALS_UNAVAILABLE with zero op adapter calls", async () => {
      const myUid = process.getuid?.() ?? 1_000;
      const fx = createBrokerTestFixture("ac36-peer-mismatch-", {
        allowedPeerUids: [myUid + 999],
      });
      trackRoot(fx.root);

      trackServer(
        await startBrokerSeam({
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
      const ranJson = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(ranJson.exitCode).toBe(3);
      expect(ranJson.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
      expect(ranJson.stdout).toContain("repair-custody");

      const ranPlain = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(ranPlain.exitCode).toBe(3);
      expect(ranPlain.stdout).toContain("repair-custody");
      expect(existsSync(fx.opRecordFile)).toBe(false);
    });

    test("NC: tampered opSha256 returns DOMAIN_CREDENTIALS_UNAVAILABLE with zero op invocations", async () => {
      const fx = createBrokerTestFixture("ac36-bad-op-sha-", {
        opSha256Override: "f".repeat(64),
      });
      trackRoot(fx.root);

      trackServer(
        await startBrokerSeam({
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

    test("NC: setgid bit (02755) on pinned op binary returns DOMAIN_CREDENTIALS_UNAVAILABLE with zero op invocations", async () => {
      const fx = createBrokerTestFixture("ac36-op-sgid-");
      trackRoot(fx.root);
      chmodSync(fx.opPath, 0o2755);

      trackServer(
        await startBrokerSeam({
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
        await startBrokerSeam({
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

      const oversizeClosed = await new Promise<boolean>((resolve) => {
        const rawSocket = createConnection({ path: fx.socketPath });
        let settled = false;
        const finish = (closed: boolean): void => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          rawSocket.destroy();
          resolve(closed);
        };
        const timer = setTimeout(() => finish(false), 3_000);
        rawSocket.on("close", () => finish(true));
        rawSocket.on("error", () => finish(true));
        rawSocket.on("connect", () => {
          const oversizeLength = 65_537;
          const oversizeFrame = new Uint8Array(
            linuxBrokerFrameHeaderBytes + oversizeLength,
          );
          oversizeFrame[0] = linuxBrokerFrameVersion;
          const view = new DataView(
            oversizeFrame.buffer,
            oversizeFrame.byteOffset,
            oversizeFrame.byteLength,
          );
          view.setUint32(1, oversizeLength, false);
          rawSocket.write(oversizeFrame);
        });
      });
      expect(oversizeClosed).toBe(true);

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const afterOversize = await captureReleaseCli(
        ["check", "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(afterOversize.exitCode).toBe(0);
      expect(afterOversize.stdout).toContain("SUCCESS_UNCHANGED");

      const idleClient = trackClient(
        await connectLinuxBrokerSocket({
          socketPath: fx.socketPath,
          allowedServerUids: [fx.myUid],
          requestTimeoutMilliseconds: 2_000,
        }),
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

      const capFx = createBrokerTestFixture("ac36-max-conn-");
      trackRoot(capFx.root);
      trackServer(
        await startBrokerSeam({
          manifestPath: requireAbsolutePath(capFx.manifestPath, "manifestPath"),
          host: capFx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
          maxConnections: 2,
          idleTimeoutMilliseconds: 5_000,
        }),
      );

      const c1 = trackClient(
        await connectLinuxBrokerSocket({
          socketPath: capFx.socketPath,
          allowedServerUids: [capFx.myUid],
          requestTimeoutMilliseconds: 2_000,
        }),
      );
      const c2 = trackClient(
        await connectLinuxBrokerSocket({
          socketPath: capFx.socketPath,
          allowedServerUids: [capFx.myUid],
          requestTimeoutMilliseconds: 2_000,
        }),
      );
      let thirdRejected = false;
      try {
        const c3 = trackClient(
          await connectLinuxBrokerSocket({
            socketPath: capFx.socketPath,
            allowedServerUids: [capFx.myUid],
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

    test("runBrokerSeamProcess keeps SIGTERM and SIGINT handlers installed until server.close() settles and ignores duplicate signals", async () => {
      const fx = createBrokerTestFixture("ac36-signal-drain-");
      trackRoot(fx.root);
      const repoRoot = join(import.meta.dir, "../..");
      const runner = join(fx.root, "run-broker-signal.ts");
      writeFileSync(
        runner,
        `import { runBrokerSeamProcess } from ${JSON.stringify(join(repoRoot, "src/builds/broker.ts"))};
import { buildHostSeam } from ${JSON.stringify(join(repoRoot, "src/shared/host-seam.ts"))};
import { requireAbsolutePath } from ${JSON.stringify(join(repoRoot, "src/shared/secret-references.ts"))};

const chainTop = ${JSON.stringify(fx.chainTop)};
const stateRoot = ${JSON.stringify(fx.stateRoot)};
const host = {
  ...buildHostSeam(),
  userHome: requireAbsolutePath(${JSON.stringify(fx.userHome)}, "userHome"),
  chainTop: requireAbsolutePath(chainTop, "chainTop"),
  ownerUidForPath: (path: string, statUid: number) =>
    path === stateRoot ? ${String(fx.brokerUid)} : path === chainTop || path.startsWith(chainTop + "/") ? 0 : statUid,
  platform: "linux" as const,
};
let closeCount = 0;
await runBrokerSeamProcess(["--manifest", ${JSON.stringify(fx.manifestPath)}], {
  host,
  harden: () => ({ kind: "hardened", uid: ${String(fx.brokerUid)}, gid: ${String(fx.myGid)}, dumpable: 0, capAmbient: 0n, capInheritable: 0n }),
  dropChildPrivilege: false,
  onReady: () => { process.stdout.write("READY\\n"); },
  socketSeam: {
    startServer: () => Promise.resolve({
      socketPath: ${JSON.stringify(fx.socketPath)},
      close: () => {
        closeCount += 1;
        process.stdout.write(\`CLOSING:\${closeCount}:\${process.listenerCount("SIGTERM")}:\${process.listenerCount("SIGINT")}\\n\`);
        return new Promise<void>((resolve) => {
          process.stdin.resume();
          process.stdin.once("data", () => resolve());
        });
      },
    }),
    connect: () => Promise.reject(new Error("unused")),
  },
});
process.stdout.write(\`DONE:\${closeCount}:\${process.listenerCount("SIGTERM")}:\${process.listenerCount("SIGINT")}\\n\`);
`,
      );

      const proc = Bun.spawn([process.execPath, "run", runner], {
        cwd: fx.root,
        stdin: "pipe",
        stdout: "pipe",
        stderr: "pipe",
      });
      const reader = proc.stdout.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      const readLine = async (): Promise<string> => {
        while (!buffer.includes("\n")) {
          const chunk = await raceWithTimeout(reader.read(), 5_000);
          if (chunk.timedOut || chunk.value.done) return buffer;
          buffer += decoder.decode(chunk.value.value, { stream: true });
        }
        const newline = buffer.indexOf("\n");
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        return line;
      };

      try {
        expect(await readLine()).toBe("READY");
        proc.kill("SIGTERM");
        expect(await readLine()).toBe("CLOSING:1:1:1");
        proc.kill("SIGTERM");
        proc.kill("SIGINT");
        await proc.stdin.write("go\n");
        await proc.stdin.end();
        expect(await readLine()).toBe("DONE:1:0:0");
        const exited = await raceWithTimeout(proc.exited, 5_000);
        expect(exited.timedOut).toBe(false);
        if (!exited.timedOut) {
          expect(exited.value).toBe(0);
        }
      } finally {
        reader.releaseLock();
        proc.kill("SIGKILL");
      }
    });
  },
);
