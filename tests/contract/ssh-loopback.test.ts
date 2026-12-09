import { afterEach, describe, expect, test } from "bun:test";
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
import {
  readSshHost,
  readSshHostKey,
  readSshHostService,
  readSshUser,
} from "../../src/shared/secret-references.ts";
import { startSshSigningSocket } from "../../src/ssh/signing-socket.ts";
import { buildSshCommandArgv } from "../../src/ssh/ssh-run.ts";
import {
  allocateLoopbackPort,
  generateEd25519Pair,
  runAsyncCommand,
  runDirectSsh,
  startLoopbackSshd,
} from "../support/ssh-loopback-fixtures.ts";
import { runSshFixtureSubprocess } from "../support/ssh-loopback-runner.ts";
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

function writeLoopbackGateScript(rootDir: string): string {
  const gateScript = join(rootDir, "gate.sh");
  writeFileSync(
    gateScript,
    [
      "#!/bin/sh",
      'if [ "$SSH_ORIGINAL_COMMAND" = "exit-7" ]; then',
      '  printf "FAIL_7\\n"',
      "  exit 7",
      "fi",
      'printf "GATE_OK %s\\n" "$SSH_ORIGINAL_COMMAND"',
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  chmodSync(gateScript, 0o755);
  return gateScript;
}

async function startTrackedSshd(
  rootDir: string,
  name: string,
  clientPublicKeyOpenSsh: string,
  gateScriptPath: string,
) {
  const port = await allocateLoopbackPort();
  const started = await startLoopbackSshd({
    sshdPath,
    sshKeygenPath,
    baseDir: rootDir,
    name,
    port,
    clientPublicKeyOpenSsh,
    gateScriptPath,
  });
  cleanupPids.push(started.pid);
  return { port, hostKeyOpenSsh: started.hostKeyOpenSsh };
}

function extractPemBodyFragment(privateKeyPem: string): string {
  const body = privateKeyPem
    .split("\n")
    .filter((line) => !line.startsWith("-----") && line.trim().length > 0)
    .join("");
  return body.slice(0, 24);
}

function listSigningSocketDirs(parentDir: string): string[] {
  return readdirSync(parentDir).filter((entry) => entry.startsWith("ac-ssh-"));
}

describe("credentials ssh loopback sshd", () => {
  test.if(existsSync(sshdPath))(
    "happy path, non-zero exit passthrough, PEM leak absence, and socket folder cleanup",
    async () => {
      const rootDir = makeTrackedFolder("ssh-happy-");
      const workDir = join(rootDir, "work");
      const callerDir = join(rootDir, "caller");
      mkdirSync(workDir, { recursive: true, mode: 0o700 });
      mkdirSync(callerDir, { recursive: true, mode: 0o700 });

      const client = generateEd25519Pair();
      const gateScript = writeLoopbackGateScript(rootDir);
      const goodSshd = await startTrackedSshd(
        rootDir,
        "good",
        client.publicKeyOpenSsh,
        gateScript,
      );

      const currentUser = userInfo().username;
      const sshRule = {
        label: "mini-ssh",
        scope: "test-vault",
        reference: "memory://test-vault/ssh-key",
        host: "127.0.0.1",
        port: goodSshd.port,
        user: currentUser,
        hostKey: goodSshd.hostKeyOpenSsh,
        cwd: workDir,
        timeoutMs: 15_000,
      };
      const socketParentDir = dirname(rootDir);
      const beforeDirs = new Set(listSigningSocketDirs(socketParentDir));
      const happyConfigPath = join(rootDir, "happy-run.json");
      const happy = runSshFixtureSubprocess({
        configPath: happyConfigPath,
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
      const pemFragment = extractPemBodyFragment(client.privateKeyPem);
      const remainingDirs = listSigningSocketDirs(socketParentDir).filter(
        (entry) => !beforeDirs.has(entry),
      );

      expect(readFileSync(happyConfigPath, "utf8")).not.toContain(
        "BEGIN PRIVATE KEY",
      );
      expect(happy.exitCode).toBe(0);
      expect(happy.stdout).toBe("GATE_OK mini-check ac-43\n");
      expect(happy.stderr).toBe("");
      expect(happy.stdout).not.toContain("BEGIN PRIVATE KEY");
      expect(happy.stderr).not.toContain("BEGIN PRIVATE KEY");
      expect(happy.stdout).not.toContain(pemFragment);
      expect(happy.stderr).not.toContain(pemFragment);
      expect(remainingDirs).toEqual([]);

      const exit7 = runSshFixtureSubprocess({
        configPath: join(rootDir, "exit-7-run.json"),
        cwd: callerDir,
        fixture: {
          rootDir,
          workingFolder: workDir,
          callerFolder: callerDir,
          sshRules: [sshRule],
          secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
        },
        argv: ["ssh", "--label", "mini-ssh", "--", "exit-7"],
      });
      expect(exit7.exitCode).toBe(7);
      expect(exit7.stdout).toBe("FAIL_7\n");
      expect(exit7.stderr).toBe("");
    },
  );

  test.if(existsSync(sshdPath))(
    "rejects rogue host via session-bind before signing",
    async () => {
      const rootDir = makeTrackedFolder("ssh-rogue-");
      const client = generateEd25519Pair();
      const gateScript = writeLoopbackGateScript(rootDir);
      const goodSshd = await startTrackedSshd(
        rootDir,
        "good",
        client.publicKeyOpenSsh,
        gateScript,
      );
      const rogueSshd = await startTrackedSshd(
        rootDir,
        "rogue",
        client.publicKeyOpenSsh,
        gateScript,
      );

      const currentUser = userInfo().username;
      const endpoint = requireSshEndpoint(
        "127.0.0.1",
        goodSshd.port,
        currentUser,
      );
      const parsedGoodHostKey = readSshHostKey(goodSshd.hostKeyOpenSsh);
      if (parsedGoodHostKey === undefined) {
        throw new Error("Expected valid SSH loopback host key.");
      }
      const rogueSocket = await startSshSigningSocket({
        privateKey: client.privateKey,
        publicKeyBlob: client.publicKeyBlob,
        ...endpoint,
        hostKey: parsedGoodHostKey,
      });
      const rogueKh = join(rootDir, "rogue_kh");
      writeFileSync(
        rogueKh,
        `[127.0.0.1]:${String(rogueSshd.port)} ${rogueSshd.hostKeyOpenSsh}\n`,
        { mode: 0o600 },
      );
      try {
        const rogueRun = await runDirectSsh({
          sshPath,
          socketPath: rogueSocket.socketPath.value,
          knownHostsPath: rogueKh,
          port: rogueSshd.port,
          user: currentUser,
          remoteArgs: ["mini-check", "rogue"],
        });
        expect(rogueRun.exitCode).toBe(255);
        expect(rogueSocket.stats().boundRejected).toBe(1);
        expect(rogueSocket.stats().signCount).toBe(0);
      } finally {
        await rogueSocket.close();
      }
    },
  );

  test.if(existsSync(sshdPath))(
    "enforces 1-sign cap per signing socket",
    async () => {
      const rootDir = makeTrackedFolder("ssh-cap-");
      const client = generateEd25519Pair();
      const gateScript = writeLoopbackGateScript(rootDir);
      const goodSshd = await startTrackedSshd(
        rootDir,
        "good",
        client.publicKeyOpenSsh,
        gateScript,
      );

      const currentUser = userInfo().username;
      const endpoint = requireSshEndpoint(
        "127.0.0.1",
        goodSshd.port,
        currentUser,
      );
      const parsedGoodHostKey = readSshHostKey(goodSshd.hostKeyOpenSsh);
      if (parsedGoodHostKey === undefined) {
        throw new Error("Expected valid SSH loopback host key.");
      }
      const capSocket = await startSshSigningSocket({
        privateKey: client.privateKey,
        publicKeyBlob: client.publicKeyBlob,
        ...endpoint,
        hostKey: parsedGoodHostKey,
      });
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
    },
  );

  test.if(existsSync(sshdPath))(
    "refuses remote forwarding on sshd and ClearAllForwardings=yes strips forwarding before sshd",
    async () => {
      const rootDir = makeTrackedFolder("ssh-fwd-");
      const client = generateEd25519Pair();
      const gateScript = writeLoopbackGateScript(rootDir);
      const goodSshd = await startTrackedSshd(
        rootDir,
        "good",
        client.publicKeyOpenSsh,
        gateScript,
      );

      const currentUser = userInfo().username;
      const endpoint = requireSshEndpoint(
        "127.0.0.1",
        goodSshd.port,
        currentUser,
      );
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
      const remoteForwardSpec = `127.0.0.1:0:127.0.0.1:${String(goodSshd.port)}`;

      const fwdSocket = await startSshSigningSocket(socketBase);
      try {
        const fwdRun = await runDirectSsh({
          sshPath,
          socketPath: fwdSocket.socketPath.value,
          knownHostsPath: fwdSocket.knownHostsPath.value,
          port: goodSshd.port,
          user: currentUser,
          remoteArgs: ["mini-check", "fwd"],
          extraFlags: [
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            remoteForwardSpec,
          ],
        });
        expect(fwdRun.exitCode).toBe(255);
      } finally {
        await fwdSocket.close();
      }

      const ncSocket = await startSshSigningSocket(socketBase);
      try {
        const lockedArgv = buildSshCommandArgv(
          endpoint,
          ncSocket.knownHostsPath,
          ["mini-check", "nc-fwd"],
        );
        const ncRun = await runAsyncCommand(
          [
            sshPath,
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            remoteForwardSpec,
            ...lockedArgv,
          ],
          {
            env: {
              PATH: minimalPath,
              SSH_AUTH_SOCK: ncSocket.socketPath.value,
            },
          },
        );
        expect(ncRun.exitCode).toBe(0);
        expect(ncRun.stdout).toBe("GATE_OK mini-check nc-fwd\n");
      } finally {
        await ncSocket.close();
      }
    },
  );

  test.if(existsSync(sshdPath))(
    "runReleaseCli executes credentials ssh end-to-end with raw passthrough",
    async () => {
      const rootDir = makeTrackedFolder("ssh-release-");
      const workDir = join(rootDir, "work");
      const callerDir = join(rootDir, "caller");
      mkdirSync(workDir, { recursive: true, mode: 0o700 });
      mkdirSync(callerDir, { recursive: true, mode: 0o700 });

      const client = generateEd25519Pair();
      const gateScript = writeLoopbackGateScript(rootDir);
      const goodSshd = await startTrackedSshd(
        rootDir,
        "good",
        client.publicKeyOpenSsh,
        gateScript,
      );

      const currentUser = userInfo().username;
      const releaseRun = runSshFixtureSubprocess({
        configPath: join(rootDir, "release-run.json"),
        cwd: callerDir,
        mode: "release-cli",
        fixture: {
          rootDir,
          workingFolder: workDir,
          callerFolder: callerDir,
          sshRules: [
            {
              label: "mini-ssh",
              scope: "test-vault",
              reference: "memory://test-vault/ssh-key",
              host: "127.0.0.1",
              port: goodSshd.port,
              user: currentUser,
              hostKey: goodSshd.hostKeyOpenSsh,
              cwd: workDir,
              timeoutMs: 15_000,
            },
          ],
          secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
        },
        argv: ["ssh", "--label", "mini-ssh", "--", "mini-check", "release"],
      });
      expect(releaseRun.exitCode).toBe(0);
      expect(releaseRun.stdout).toBe("GATE_OK mini-check release\n");
      expect(releaseRun.stderr).toBe("");
    },
  );
});
