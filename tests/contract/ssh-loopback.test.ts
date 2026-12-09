import { afterEach, describe, expect, test } from "bun:test";
import { randomBytes, verify } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import {
  readSshHost,
  readSshHostKey,
  readSshHostService,
  readSshUser,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { startSshSigningSocket } from "../../src/ssh/signing-socket.ts";
import { buildSshCommandArgv } from "../../src/ssh/ssh-run.ts";
import {
  allocateLoopbackPort,
  buildSessionBindFrame,
  buildUserauthSignFrame,
  connectUnixSocket,
  frameAgentPayload,
  generateEd25519Pair,
  runAsyncCommand,
  runDirectSsh,
  runSshFixtureSubprocess,
  sendAgentFrame,
  startLoopbackSshd,
  writeSshPolicyFixture,
} from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const sshdPath = join("/", "usr", "sbin", "sshd");
const sshPath = join("/", "usr", "bin", "ssh");
const sshKeygenPath = join("/", "usr", "bin", "ssh-keygen");
const minimalPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
const cleanupDirs: string[] = [];
const cleanupPids: number[] = [];

afterEach(() => {
  while (cleanupPids.length > 0) {
    const pid = cleanupPids.pop();
    if (pid !== undefined) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        continue;
      }
    }
  }
  while (cleanupDirs.length > 0) {
    const dir = cleanupDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function requireSshEndpoint(hostRaw: string, portRaw: number, userRaw: string) {
  const host = readSshHost(hostRaw);
  const port = readSshHostService(portRaw);
  const user = readSshUser(userRaw);
  if (host === undefined || port === undefined || user === undefined) {
    throw new Error("Expected valid SSH host, port, and user.");
  }
  return { host, port, user };
}

function makeTrackedFolder(prefix: string): string {
  const dir = testFolder(prefix);
  cleanupDirs.push(dir);
  return dir;
}

describe("credentials ssh walking skeleton", () => {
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
      expect(readFileSync(socket.knownHostsPath.value, "utf8")).toBe(
        `[127.0.0.1]:2222 ${goodHost.hostKey.value}\n`,
      );
      expect(readdirSync(socketDir).sort()).toEqual(["kh", "s"]);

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

  test("policy rejects unknown sshRules keys and cross-list duplicate labels, and credentials ssh refuses on Tripwire", () => {
    const rootDir = makeTrackedFolder("ssh-policy-");
    const workDir = join(rootDir, "work");
    const callerDir = join(rootDir, "caller");
    mkdirSync(workDir, { recursive: true, mode: 0o700 });
    mkdirSync(callerDir, { recursive: true, mode: 0o700 });
    const goodHost = generateEd25519Pair();
    const client = generateEd25519Pair();

    const baseSshRule = {
      label: "mini-ssh",
      scope: "test-vault",
      reference: "memory://test-vault/ssh-key",
      host: "127.0.0.1",
      port: 2222,
      user: "agent",
      hostKey: goodHost.hostKey.value,
      cwd: workDir,
      timeoutMs: 15_000,
    };

    const validFixture = writeSshPolicyFixture({
      rootDir,
      workingFolder: workDir,
      callerFolder: callerDir,
      sshRules: [baseSshRule],
    });
    expect(
      readCredentialPolicy(
        validFixture.policyPath,
        validFixture.adapters,
        validFixture.host,
      ).ok,
    ).toBe(true);

    const unknownKeyDir = makeTrackedFolder("ssh-unknown-key-");
    const unknownKeyFixture = writeSshPolicyFixture({
      rootDir: unknownKeyDir,
      workingFolder: workDir,
      callerFolder: callerDir,
      sshRules: [{ ...baseSshRule, knownHostsPath: join(unknownKeyDir, "kh") }],
    });
    expect(
      readCredentialPolicy(
        unknownKeyFixture.policyPath,
        unknownKeyFixture.adapters,
        unknownKeyFixture.host,
      ).ok,
    ).toBe(false);

    const dupLabelFixture = writeSshPolicyFixture({
      rootDir: makeTrackedFolder("ssh-dup-label-"),
      workingFolder: workDir,
      callerFolder: callerDir,
      rules: [
        {
          label: "mini-ssh",
          name: "Duplicate bearer rule",
          scope: "test-vault",
          reference: "memory://test-vault/token",
          program: sshPath,
          args: ["-V"],
          cwd: workDir,
        },
      ],
      sshRules: [baseSshRule],
    });
    expect(
      readCredentialPolicy(
        dupLabelFixture.policyPath,
        dupLabelFixture.adapters,
        dupLabelFixture.host,
      ).ok,
    ).toBe(false);

    const child = runSshFixtureSubprocess({
      configPath: join(rootDir, "tripwire-run.json"),
      cwd: workDir,
      fixture: {
        rootDir,
        workingFolder: workDir,
        callerFolder: workDir,
        sshRules: [baseSshRule],
        secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
      },
      argv: ["ssh", "--label", "mini-ssh", "--", "mini-check", "ac-43"],
    });
    expect(child.exitCode).toBe(3);
    expect(child.stdout).toBe("");
    expect(child.stderr).toContain("working folder");
  });

  test.if(existsSync(sshdPath))(
    "real loopback sshd happy path, rogue host rejection, 2nd sign cap, and port forwarding refusal",
    async () => {
      const rootDir = makeTrackedFolder("ssh-sshd-");
      const workDir = join(rootDir, "work");
      const callerDir = join(rootDir, "caller");
      mkdirSync(workDir, { recursive: true, mode: 0o700 });
      mkdirSync(callerDir, { recursive: true, mode: 0o700 });

      const client = generateEd25519Pair();
      const gateScript = join(rootDir, "gate.sh");
      writeFileSync(
        gateScript,
        '#!/bin/sh\nprintf "GATE_OK %s\\n" "$SSH_ORIGINAL_COMMAND"\n',
        { mode: 0o755 },
      );
      chmodSync(gateScript, 0o755);

      const goodPort = await allocateLoopbackPort();
      const roguePort = await allocateLoopbackPort();
      const goodSshd = await startLoopbackSshd({
        sshdPath,
        sshKeygenPath,
        baseDir: rootDir,
        name: "good",
        port: goodPort,
        clientPublicKeyOpenSsh: client.publicKeyOpenSsh,
        gateScriptPath: gateScript,
      });
      cleanupPids.push(goodSshd.pid);
      const rogueSshd = await startLoopbackSshd({
        sshdPath,
        sshKeygenPath,
        baseDir: rootDir,
        name: "rogue",
        port: roguePort,
        clientPublicKeyOpenSsh: client.publicKeyOpenSsh,
        gateScriptPath: gateScript,
      });
      cleanupPids.push(rogueSshd.pid);

      const currentUser = userInfo().username;
      const sshRule = {
        label: "mini-ssh",
        scope: "test-vault",
        reference: "memory://test-vault/ssh-key",
        host: "127.0.0.1",
        port: goodPort,
        user: currentUser,
        hostKey: goodSshd.hostKeyOpenSsh,
        cwd: workDir,
        timeoutMs: 15_000,
      };
      const happy = runSshFixtureSubprocess({
        configPath: join(rootDir, "happy-run.json"),
        cwd: callerDir,
        fixture: {
          rootDir,
          workingFolder: workDir,
          callerFolder: callerDir,
          sshRules: [sshRule],
          secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
        },
        argv: ["ssh", "--label", "mini-ssh", "--", "mini-check", "ac-43"],
      });
      expect(happy.exitCode).toBe(0);
      expect(happy.stdout).toContain("GATE_OK mini-check ac-43");

      const endpoint = requireSshEndpoint("127.0.0.1", goodPort, currentUser);
      const parsedGoodHostKey = readSshHostKey(goodSshd.hostKeyOpenSsh);
      if (parsedGoodHostKey === undefined) {
        throw new Error("Expected valid SSH loopback host key.");
      }
      const socketBase = {
        privateKey: client.privateKey,
        publicKeyBlob: client.publicKeyBlob,
        ...endpoint,
        hostKey: parsedGoodHostKey,
      };

      const rogueSocket = await startSshSigningSocket(socketBase);
      const rogueKh = join(rootDir, "rogue_kh");
      writeFileSync(
        rogueKh,
        `[127.0.0.1]:${String(roguePort)} ${rogueSshd.hostKeyOpenSsh}\n`,
        { mode: 0o600 },
      );
      try {
        const rogueRun = await runDirectSsh({
          sshPath,
          socketPath: rogueSocket.socketPath.value,
          knownHostsPath: rogueKh,
          port: roguePort,
          user: currentUser,
          remoteArgs: ["mini-check", "rogue"],
        });
        expect(rogueRun.exitCode).toBe(255);
        expect(rogueSocket.stats().boundRejected).toBe(1);
        expect(rogueSocket.stats().signCount).toBe(0);
      } finally {
        await rogueSocket.close();
      }

      const capSocket = await startSshSigningSocket(socketBase);
      try {
        const argv = buildSshCommandArgv(endpoint, capSocket.knownHostsPath, [
          "mini-check",
          "cap-1",
        ]);
        const first = await runAsyncCommand([sshPath, ...argv], {
          env: {
            PATH: minimalPath,
            SSH_AUTH_SOCK: capSocket.socketPath.value,
          },
        });
        expect(first.exitCode).toBe(0);
        expect(capSocket.stats().signCount).toBe(1);

        const second = await runAsyncCommand([sshPath, ...argv], {
          env: {
            PATH: minimalPath,
            SSH_AUTH_SOCK: capSocket.socketPath.value,
          },
        });
        expect(second.exitCode).toBe(255);
        expect(capSocket.stats().signCount).toBe(1);
      } finally {
        await capSocket.close();
      }

      const fwdSocket = await startSshSigningSocket(socketBase);
      try {
        const fwdPort = await allocateLoopbackPort();
        const fwdRun = await runDirectSsh({
          sshPath,
          socketPath: fwdSocket.socketPath.value,
          knownHostsPath: fwdSocket.knownHostsPath.value,
          port: goodPort,
          user: currentUser,
          remoteArgs: ["mini-check", "fwd"],
          extraFlags: [
            "-o",
            "ExitOnForwardFailure=yes",
            "-L",
            `127.0.0.1:${String(fwdPort)}:127.0.0.1:${String(goodPort)}`,
          ],
        });
        expect(fwdRun.exitCode).toBe(255);
      } finally {
        await fwdSocket.close();
      }
    },
  );
});
