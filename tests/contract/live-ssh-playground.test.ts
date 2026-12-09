import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import {
  compileLiveBuildWithShim,
  minimalPath,
  playgroundAccount,
  playgroundKey,
  readPlaygroundToken,
  runPlaygroundOp,
  withPlaygroundRateLimitCheck,
} from "../support/live-playground-fixtures.ts";
import {
  allocateLoopbackPort,
  runAsyncCommand,
  startLoopbackSshd,
} from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const sshdPath = join("/", "usr", "sbin", "sshd");
const sshKeygenPath = join("/", "usr", "bin", "ssh-keygen");
const shPath = join("/", "bin", "sh");
const privateKeyMarkers = ["PRIVATE KEY", "openssh-key-v1"];

const isLiveSshPlayground =
  process.env.AGENT_CREDENTIALS_LIVE === "ssh-playground";

function requireLiveSetting(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.length === 0) {
    throw new Error(
      `${name} is not set. Repair: export ${name} with the Playground SSH Key value, then run the live SSH Playground test again.`,
    );
  }
  return value;
}

function readLiveToken(userHome: string): {
  readonly token: string;
  readonly tokenSource: Readonly<Record<string, string>>;
} {
  const tokenPath = process.env.AGENT_CREDENTIALS_LIVE_OP_TOKEN_PATH;
  if (tokenPath === undefined || tokenPath.length === 0) {
    return {
      token: readPlaygroundToken(userHome),
      tokenSource: {
        kind: "macos-keychain",
        service: playgroundKey,
        account: playgroundAccount,
      },
    };
  }
  return {
    token: readFileSync(tokenPath, "utf8").replace(/\r?\n$/, ""),
    tokenSource: { kind: "host-secret-file", path: tokenPath },
  };
}

function listFilesWithMarker(folder: string): string[] {
  const hits: string[] = [];
  for (const entry of readdirSync(folder, {
    recursive: true,
    withFileTypes: true,
  })) {
    if (!entry.isFile()) continue;
    const filePath = join(entry.parentPath, entry.name);
    const content = readFileSync(filePath).toString("latin1");
    if (privateKeyMarkers.some((marker) => content.includes(marker))) {
      hits.push(filePath);
    }
  }
  return hits;
}

describe("spec 5 check 7: live Playground SSH Key contract", () => {
  test.skipIf(!isLiveSshPlayground)(
    "AGENT_CREDENTIALS_LIVE=ssh-playground: credentials ssh logs in to a loopback sshd with the Playground Ed25519 key and leaves no private key bytes in stdout, stderr, or files",
    async () => {
      const userHome = userInfo().homedir;
      const vaultId = requireLiveSetting("AGENT_CREDENTIALS_LIVE_SSH_VAULT_ID");
      const itemId = requireLiveSetting("AGENT_CREDENTIALS_LIVE_SSH_ITEM_ID");
      const field =
        process.env.AGENT_CREDENTIALS_LIVE_SSH_FIELD ?? "private key";
      const { token, tokenSource } = readLiveToken(userHome);

      await withPlaygroundRateLimitCheck(
        {
          userHome,
          token,
          rawReserve: process.env.AGENT_CREDENTIALS_LIVE_RATE_LIMIT_RESERVE,
          expectedReads: 4,
          expectedWrites: 0,
        },
        async () => {
          const root = testFolder("ac5-live-ssh-");
          const sshdRoot = testFolder("ac5-live-sshd-");
          let sshdPid: number | undefined;
          try {
            const publicKeyRead = runPlaygroundOp(
              ["read", ["op:/", vaultId, itemId, "public key"].join("/")],
              userHome,
              token,
            );
            expect(publicKeyRead.exitCode).toBe(0);
            const publicKey = publicKeyRead.stdout
              .trim()
              .split(/\s+/)
              .slice(0, 2)
              .join(" ");
            expect(publicKey).toMatch(/^ssh-ed25519 [A-Za-z0-9+/=]+$/);

            const workingFolder = join(root, "work");
            const callerFolder = join(root, "caller");
            const policyFolder = join(root, "policy-dir");
            for (const folder of [workingFolder, callerFolder, policyFolder]) {
              mkdirSync(folder, { recursive: true, mode: 0o700 });
              chmodSync(folder, 0o700);
            }
            const gateScript = join(sshdRoot, "gate.sh");
            writeFileSync(gateScript, `#!${shPath}\nprintf "GATE_OK\\n"\n`, {
              mode: 0o755,
            });
            chmodSync(gateScript, 0o755);
            const port = await allocateLoopbackPort();
            const sshd = await startLoopbackSshd({
              sshdPath,
              sshKeygenPath,
              baseDir: sshdRoot,
              name: "good",
              port,
              clientPublicKeyOpenSsh: publicKey,
              gateScriptPath: gateScript,
            });
            sshdPid = sshd.pid;

            const policyPath = join(policyFolder, "policy.json");
            writeFileSync(
              policyPath,
              JSON.stringify({
                scopes: {
                  [playgroundKey]: {
                    adapter: "service-account",
                    vaultId,
                    tokenSource,
                  },
                },
                rules: [],
                sshRules: [
                  {
                    label: "playground-ssh",
                    scope: playgroundKey,
                    reference: ["op:/", vaultId, itemId, field].join("/"),
                    host: "127.0.0.1",
                    port,
                    user: userInfo().username,
                    hostKey: sshd.hostKeyOpenSsh,
                    cwd: workingFolder,
                    timeoutMs: 30_000,
                  },
                ],
              }),
              { mode: 0o600 },
            );
            chmodSync(policyPath, 0o600);
            const shimPath = compileLiveBuildWithShim(
              root,
              policyPath,
              join(root, "state"),
            );

            const checked = await runAsyncCommand(
              [shimPath, "check", "--label", "playground-ssh", "--json"],
              { cwd: callerFolder, env: { PATH: minimalPath } },
            );
            expect(checked.exitCode).toBe(0);

            const ran = await runAsyncCommand(
              [shimPath, "ssh", "--label", "playground-ssh", "--", "live"],
              { cwd: callerFolder, env: { PATH: minimalPath } },
            );

            expect(ran.stderr).toBe("");
            expect(ran.exitCode).toBe(0);
            expect(ran.stdout).toBe("GATE_OK\n");
            for (const marker of privateKeyMarkers) {
              expect(ran.stdout).not.toContain(marker);
              expect(ran.stderr).not.toContain(marker);
              expect(checked.stdout).not.toContain(marker);
              expect(checked.stderr).not.toContain(marker);
            }
            expect(listFilesWithMarker(root)).toEqual([]);
          } finally {
            if (sshdPid !== undefined) {
              try {
                process.kill(sshdPid, "SIGKILL");
              } catch {
                expect(sshdPid).toBeGreaterThan(0);
              }
            }
            rmSync(root, { recursive: true, force: true });
            rmSync(sshdRoot, { recursive: true, force: true });
          }
        },
      );
    },
    120_000,
  );
});
