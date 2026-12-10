import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  type ProgramsCapability,
  type RunAddon,
  runInProcess,
} from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { buildKeychainPipe } from "../../src/adapters/keychain-pipe.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { buildReleaseAdapters } from "../../src/builds/release.ts";
import { recordKeychainPipeClose } from "../../src/shared/credential-adapter.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import {
  buildKeychainPipeFixtureSeam,
  buildKeychainPipeTestFixtures,
  buildNoSecurityPrograms,
  encodePipeResponse,
} from "../support/keychain-pipe-fixtures.ts";
import {
  generateEd25519Pair,
  writeSshPolicyFixture,
} from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");

describe("Release Keychain pipe wiring and child FD 3 close contracts", () => {
  test("buildReleaseAdapters routes service-account macos-keychain tokens and keychain reads/probes through KeychainPipe without /usr/bin/security", async () => {
    const fx = buildKeychainPipeTestFixtures();
    const mock = buildKeychainPipeFixtureSeam({
      onRequest: (req) => {
        if (req.op === 0x02) {
          return encodePipeResponse(0x00, new Uint8Array(0));
        }
        return encodePipeResponse(
          0x00,
          Buffer.from(`pipe-secret:${req.service}:${req.account}`, "utf8"),
        );
      },
    });
    const pipe = buildKeychainPipe(mock.seam);
    const host = {
      ...buildHostSeam(),
      platform: "darwin" as const,
      userHome: fx.userHome,
      uid: 501,
      ownerUidForPath: (_path: string, statUid: number): number => statUid,
    };
    const adapters = buildReleaseAdapters(fx.opPath, host, pipe);
    const strict = buildNoSecurityPrograms(() => ({
      stdout: "op-secret-via-pipe-token\n",
      stderr: "",
      exitCode: 0,
      terminationConfirmed: true,
      outputTruncated: false,
    }));

    const serviceAccount = adapters.get("service-account");
    const keychain = adapters.get("keychain");
    expect(serviceAccount).toBeDefined();
    expect(keychain).toBeDefined();
    if (serviceAccount === undefined || keychain === undefined) {
      throw new Error("Expected release adapters to be registered.");
    }

    const saSecret = await serviceAccount.readSecret(
      fx.opRef.reference,
      {
        scope: fx.scope,
        adapter: "service-account",
        vaultId: fx.vaultId,
        tokenSource: {
          kind: "macos-keychain",
          service: "release-sa-svc",
          account: "release-sa-acct",
        },
      },
      strict.capability,
    );
    expect(saSecret.kind).toBe("secret");
    expect(strict.requests).toHaveLength(1);
    expect(String(strict.requests[0]?.executable)).toBe(fx.opPath.value);
    expect(strict.requests[0]?.environment?.OP_SERVICE_ACCOUNT_TOKEN).toBe(
      "pipe-secret:release-sa-svc:release-sa-acct",
    );

    const kcProbe = await keychain.checkReference(
      fx.kcRef.reference,
      { scope: fx.kcScope, adapter: "keychain", service: fx.kcService },
      strict.capability,
    );
    expect(kcProbe).toEqual({ kind: "ready" });

    const kcRead = await keychain.readSecret(
      fx.kcRef.reference,
      { scope: fx.kcScope, adapter: "keychain", service: fx.kcService },
      strict.capability,
    );
    expect(kcRead.kind).toBe("secret");
    if (kcRead.kind === "secret") {
      expect(kcRead.secret.consume()).toBe(
        `pipe-secret:${fx.kcService.value}:token-account`,
      );
    }

    expect(mock.recordedRequests).toEqual([
      { op: 0x01, service: "release-sa-svc", account: "release-sa-acct" },
      { op: 0x02, service: fx.kcService.value, account: "token-account" },
      { op: 0x01, service: fx.kcService.value, account: "token-account" },
    ]);
    expect(strict.requests).toHaveLength(1);
  });

  test("service-account macos-keychain retries after failed null read without poisoning cache", async () => {
    const fx = buildKeychainPipeTestFixtures();
    const strict = buildNoSecurityPrograms(() => ({
      stdout: "op-secret-retried\n",
      stderr: "",
      exitCode: 0,
      terminationConfirmed: true,
      outputTruncated: false,
    }));
    let attempts = 0;
    const adapter = buildServiceAccountAdapter({
      opPath: fx.opPath,
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome: fx.userHome,
      host: {
        uid: 501,
        ownerUidForPath: (_path: string, statUid: number): number => statUid,
      },
      platform: "darwin",
      readKeychainSecret: () => {
        attempts += 1;
        return Promise.resolve(attempts === 1 ? null : "recovered_token\n");
      },
    });
    const tokenScope = {
      scope: fx.scope,
      adapter: "service-account" as const,
      vaultId: fx.vaultId,
      tokenSource: {
        kind: "macos-keychain" as const,
        service: "svc",
        account: "transient-fail",
      },
    };
    expect(
      await adapter.readSecret(
        fx.opRef.reference,
        tokenScope,
        strict.capability,
      ),
    ).toEqual({ kind: "unavailable", reason: "token-unavailable" });
    expect(attempts).toBe(1);

    const second = await adapter.readSecret(
      fx.opRef.reference,
      tokenScope,
      strict.capability,
    );
    expect(second.kind).toBe("secret");
    expect(attempts).toBe(2);

    const third = await adapter.readSecret(
      fx.opRef.reference,
      tokenScope,
      strict.capability,
    );
    expect(third.kind).toBe("secret");
    expect(attempts).toBe(2);
  });

  test("exec-run and ssh-run both invoke closeKeychainPipe before spawning child programs", async () => {
    const root = testFolder("ac62-close-order-");
    chmodSync(root, 0o755);
    const workDir = join(root, "work");
    const callerDir = join(root, "caller");
    const execMarkerFile = join(root, "exec-child-ran.marker");
    const sshMarkerFile = join(root, "ssh-child-ran.marker");
    mkdirSync(workDir, { recursive: true, mode: 0o700 });
    mkdirSync(callerDir, { recursive: true, mode: 0o700 });
    chmodSync(workDir, 0o700);
    chmodSync(callerDir, 0o700);

    const childProgram = join(root, "mark-child.sh");
    writeFileSync(
      childProgram,
      `#!/bin/sh\necho ran > ${JSON.stringify(execMarkerFile)}\n`,
    );
    chmodSync(childProgram, 0o755);

    const sshProgram = join(root, "mark-ssh.sh");
    writeFileSync(
      sshProgram,
      `#!/bin/sh\necho ran > ${JSON.stringify(sshMarkerFile)}\n`,
    );
    chmodSync(sshProgram, 0o755);

    const events: string[] = [];
    const basePrograms = programsAddon();
    const observedPrograms: RunAddon<ProgramsCapability> = {
      attach(run) {
        const attached = basePrograms.attach(run);
        return {
          ...attached,
          capability: {
            ...attached.capability,
            domain: (recorded) => {
              const domain = attached.capability.domain(recorded);
              return {
                ...domain,
                start: (request) => {
                  events.push(`start:${String(request.executable)}`);
                  return domain.start({
                    executable: request.executable,
                    args: request.args,
                    workingFolder: request.workingFolder,
                    environment: request.environment,
                    ...(request.input === undefined
                      ? {}
                      : { input: request.input }),
                    timeoutMilliseconds: request.timeoutMilliseconds,
                    outputLimitBytes: request.outputLimitBytes,
                    shutdownMilliseconds: request.shutdownMilliseconds,
                  });
                },
              };
            },
          },
        };
      },
    };

    const hostPair = generateEd25519Pair();
    const clientPair = generateEd25519Pair();
    const fixture = writeSshPolicyFixture({
      rootDir: root,
      workingFolder: workDir,
      callerFolder: callerDir,
      extraRootPaths: [sshProgram],
      programsAddon: observedPrograms,
      rules: [
        {
          label: "exec-close-test",
          name: "Exec close keychain pipe test",
          scope: "test-vault",
          reference: "memory://test-vault/item",
          program: childProgram,
          args: [],
          cwd: workDir,
          timeoutMs: 10_000,
        },
      ],
      sshRules: [
        {
          label: "ssh-close-test",
          scope: "test-vault",
          reference: "memory://test-vault/ssh-key",
          sshPath: sshProgram,
          host: "127.0.0.1",
          port: 2222,
          user: "agent",
          hostKey: hostPair.hostKey.value,
          cwd: workDir,
          timeoutMs: 10_000,
        },
      ],
      secrets: {
        "memory://test-vault/item": "secret-val",
        "memory://test-vault/ssh-key": clientPair.privateKeyPem,
      },
    });

    recordKeychainPipeClose(() => {
      events.push("close-pipe");
    });

    try {
      const execResult = await runInProcess(
        fixture.cli.contract,
        fixture.cli.setup,
      )([
        "exec",
        "--label",
        "exec-close-test",
        "--program",
        childProgram,
        "--json",
      ]);
      expect(execResult).toMatchObject({ kind: "envelope", exitCode: 0 });
      expect(existsSync(execMarkerFile)).toBe(true);

      const sshResult = await runInProcess(
        fixture.cli.contract,
        fixture.cli.setup,
      )(["ssh", "--label", "ssh-close-test", "--", "echo", "ok"]);
      expect(sshResult).toMatchObject({ kind: "envelope", exitCode: 0 });
      expect(existsSync(sshMarkerFile)).toBe(true);
      expect(events).toEqual([
        "close-pipe",
        `start:${childProgram}`,
        "close-pipe",
        `start:${sshProgram}`,
      ]);
    } finally {
      recordKeychainPipeClose(() => undefined);
      rmSync(root, { recursive: true, force: true });
    }
  });

  test.if(process.platform === "darwin")(
    "unlaunched darwin child calling sharedKeychainPipe and closeKeychainPipe returns unavailable and exits 0 cleanly",
    () => {
      const pipeModule = join(repoRoot, "src/adapters/keychain-pipe.ts");
      const script = `
import { closeKeychainPipe, sharedKeychainPipe } from ${JSON.stringify(pipeModule)};
const result = await sharedKeychainPipe().readSecret({
  service: "svc",
  account: "acct",
  timeoutMilliseconds: 500,
  maxBytes: 1024,
});
closeKeychainPipe();
console.log(JSON.stringify(result));
`;
      const ran = Bun.spawnSync([process.execPath, "-e", script], {
        cwd: repoRoot,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 10_000,
      });
      expect(ran.exitCode).toBe(0);
      expect(JSON.parse(ran.stdout.toString().trim())).toMatchObject({
        kind: "unavailable",
      });
    },
  );
});
