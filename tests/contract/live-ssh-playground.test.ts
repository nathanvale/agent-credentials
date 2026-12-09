import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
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
import { readLeakNeedles } from "../../scripts/verify-linux-ssh-socket.ts";
import {
  compileLiveBuildWithShim,
  minimalPath,
  playgroundAccount,
  playgroundKey,
  readJsonId,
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
const armourMarker = "PRIVATE KEY";
const sshLabel = "playground-ssh";

const isLiveSshPlayground =
  process.env.AGENT_CREDENTIALS_LIVE === "ssh-playground";

type LivePlayground = {
  readonly userHome: string;
  readonly token: string;
  readonly tokenSource: Readonly<Record<string, string>>;
  readonly vaultId: string;
};

function requireLiveSetting(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.length === 0) {
    throw new Error(
      `${name} is not set. Repair: export ${name} with the Playground vault value, then run the live SSH Playground test again.`,
    );
  }
  return value;
}

function readLiveToken(
  userHome: string,
): Pick<LivePlayground, "token" | "tokenSource"> {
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

function readItemField(
  live: LivePlayground,
  itemId: string,
  field: string,
): string {
  const read = runPlaygroundOp(
    ["read", ["op:/", live.vaultId, itemId, field].join("/")],
    live.userHome,
    live.token,
  );
  expect(read.exitCode).toBe(0);
  return read.stdout;
}

function readSecretFragments(privateKeyPem: string): readonly string[] {
  const needles = readLeakNeedles(privateKeyPem);
  const seed = Buffer.from(needles.seedHex, "hex");
  return [
    needles.keyLine,
    needles.keyLine.slice(-24),
    needles.seedHex,
    seed.toString("base64").slice(0, 42),
    seed.toString("base64url").slice(0, 42),
  ];
}

function listFilesHolding(
  folder: string,
  fragments: readonly string[],
): string[] {
  const hits: string[] = [];
  for (const entry of readdirSync(folder, {
    recursive: true,
    withFileTypes: true,
  })) {
    if (!entry.isFile()) continue;
    const filePath = join(entry.parentPath, entry.name);
    const content = readFileSync(filePath).toString("latin1");
    if (fragments.some((fragment) => content.includes(fragment))) {
      hits.push(filePath);
    }
  }
  return hits;
}

function countItemsTitled(live: LivePlayground, title: string): number {
  const listed = runPlaygroundOp(
    ["item", "list", "--vault", live.vaultId, "--format", "json"],
    live.userHome,
    live.token,
  );
  expect(listed.exitCode).toBe(0);
  const parsed: unknown = JSON.parse(listed.stdout);
  if (!Array.isArray(parsed)) {
    throw new Error("op item list did not return a JSON array.");
  }
  return parsed.filter(
    (item: unknown) => Reflect.get(Object(item), "title") === title,
  ).length;
}

function writeLivePolicy(
  live: LivePlayground,
  folders: { readonly policyFolder: string; readonly workingFolder: string },
  rule: {
    readonly itemId: string;
    readonly port: number;
    readonly hostKey: string;
  },
): string {
  const policyPath = join(folders.policyFolder, "policy.json");
  writeFileSync(
    policyPath,
    JSON.stringify({
      scopes: {
        [playgroundKey]: {
          adapter: "service-account",
          vaultId: live.vaultId,
          tokenSource: live.tokenSource,
        },
      },
      rules: [],
      sshRules: [
        {
          label: sshLabel,
          scope: playgroundKey,
          reference: ["op:/", live.vaultId, rule.itemId, "private key"].join(
            "/",
          ),
          host: "127.0.0.1",
          port: rule.port,
          user: userInfo().username,
          hostKey: rule.hostKey,
          cwd: folders.workingFolder,
          timeoutMs: 30_000,
        },
      ],
    }),
    { mode: 0o600 },
  );
  chmodSync(policyPath, 0o600);
  return policyPath;
}

async function expectLoopbackLoginWithoutLeak(
  live: LivePlayground,
  itemId: string,
): Promise<void> {
  const root = testFolder("ac5-live-ssh-");
  const sshdRoot = testFolder("ac5-live-sshd-");
  let sshdPid: number | undefined;
  try {
    const publicKey = readItemField(live, itemId, "public key")
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .join(" ");
    expect(publicKey).toMatch(/^ssh-ed25519 [A-Za-z0-9+/=]+$/);
    const secretFragments = readSecretFragments(
      readItemField(live, itemId, "private key"),
    );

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
    const shimPath = compileLiveBuildWithShim(
      root,
      writeLivePolicy(
        live,
        { policyFolder, workingFolder },
        { itemId, port, hostKey: sshd.hostKeyOpenSsh },
      ),
      join(root, "state"),
    );
    const settings = { cwd: callerFolder, env: { PATH: minimalPath } };

    const checked = await runAsyncCommand(
      [shimPath, "check", "--label", sshLabel, "--json"],
      settings,
    );
    const ran = await runAsyncCommand(
      [shimPath, "ssh", "--label", sshLabel, "--", "live"],
      settings,
    );

    expect(checked.exitCode).toBe(0);
    expect(ran.stderr).toBe("");
    expect(ran.exitCode).toBe(0);
    expect(ran.stdout).toBe("GATE_OK\n");
    for (const output of [
      ran.stdout,
      ran.stderr,
      checked.stdout,
      checked.stderr,
    ]) {
      expect(
        [armourMarker, ...secretFragments].filter((fragment) =>
          output.includes(fragment),
        ),
      ).toHaveLength(0);
    }
    expect(listFilesHolding(root, secretFragments)).toEqual([]);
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
}

describe("spec 5 check 7: live Playground SSH Key contract", () => {
  test.skipIf(!isLiveSshPlayground)(
    "AGENT_CREDENTIALS_LIVE=ssh-playground: a throwaway Ed25519 SSH Key item is created, credentials ssh logs in to a loopback sshd with it and leaves no private key bytes in stdout, stderr, or files, the item is deleted, and 0 items with its title remain",
    async () => {
      const userHome = userInfo().homedir;
      const live: LivePlayground = {
        userHome,
        vaultId: requireLiveSetting("AGENT_CREDENTIALS_LIVE_SSH_VAULT_ID"),
        ...readLiveToken(userHome),
      };

      await withPlaygroundRateLimitCheck(
        {
          userHome,
          token: live.token,
          rawReserve: process.env.AGENT_CREDENTIALS_LIVE_RATE_LIMIT_RESERVE,
          expectedReads: 6,
          expectedWrites: 2,
        },
        async () => {
          const uniqueTitle = `ac-live-ssh-${randomBytes(8).toString("hex")}`;
          let itemId: string | undefined;
          let deleteExitCode: number | undefined;
          try {
            const created = runPlaygroundOp(
              [
                "item",
                "create",
                "--category",
                "SSH Key",
                "--vault",
                live.vaultId,
                "--title",
                uniqueTitle,
                "--ssh-generate-key",
                "ed25519",
                "--format",
                "json",
              ],
              userHome,
              live.token,
            );
            expect(created.exitCode).toBe(0);
            itemId = readJsonId(created.stdout);
            if (itemId === undefined) {
              throw new Error("Throwaway SSH Key item ID could not be read.");
            }
            await expectLoopbackLoginWithoutLeak(live, itemId);
          } finally {
            deleteExitCode = runPlaygroundOp(
              [
                "item",
                "delete",
                itemId ?? uniqueTitle,
                "--vault",
                live.vaultId,
              ],
              userHome,
              live.token,
            ).exitCode;
          }
          expect(deleteExitCode).toBe(0);
          expect(countItemsTitled(live, uniqueTitle)).toBe(0);
        },
      );
    },
    120_000,
  );
});
