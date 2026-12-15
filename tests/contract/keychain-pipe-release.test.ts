import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import {
  buildKeychainPipe,
  closeKeychainPipe,
} from "../../src/adapters/keychain-pipe.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { buildReleaseAdapters } from "../../src/builds/release.ts";
import { testBuild } from "../../src/builds/test.ts";
import { recordKeychainPipeClose } from "../../src/shared/credential-adapter.ts";
import {
  makeFixtureId,
  rootChainHostForPolicy,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  buildFixtureHost,
  buildKeychainPipeFixtureSeam,
  buildKeychainPipeTestFixtures,
  buildNoSecurityPrograms,
  buildObservedProgramsAddon,
  buildOkOpResult,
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
    const host = buildFixtureHost("darwin", fx.userHome);
    const adapters = buildReleaseAdapters(fx.opPath, host, {
      keychainPipe: pipe,
    });
    const strict = buildNoSecurityPrograms(() =>
      buildOkOpResult("op-secret-via-pipe-token\n"),
    );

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
      { op: 0x04, service: "release-sa-svc", account: "release-sa-acct" },
      { op: 0x02, service: fx.kcService.value, account: "token-account" },
      { op: 0x01, service: fx.kcService.value, account: "token-account" },
    ]);
    expect(strict.requests).toHaveLength(1);
  });

  test("service-account macos-keychain retries after failed null read without poisoning cache", async () => {
    const fx = buildKeychainPipeTestFixtures();
    const strict = buildNoSecurityPrograms(() =>
      buildOkOpResult("op-secret-retried\n"),
    );
    let attempts = 0;
    const adapter = buildServiceAccountAdapter({
      opPath: fx.opPath,
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome: fx.userHome,
      host: buildFixtureHost("darwin", fx.userHome),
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
    const observedPrograms = buildObservedProgramsAddon(events);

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
          program: childProgram,
          args: [],
          cwd: workDir,
          timeoutMs: 10_000,
          secrets: [
            { scope: "test-vault", reference: "memory://test-vault/item" },
          ],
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

  test("adopt transitions a greeted FD 3 to adopted so closeKeychainPipe closes it with zero secret reads or probes", async () => {
    const mock = buildKeychainPipeFixtureSeam({});
    const pipe = buildKeychainPipe(mock.seam);
    recordKeychainPipeClose(() => {
      pipe.close();
    });
    try {
      expect(pipe.isAdopted()).toBe(false);
      expect(await pipe.adopt()).toBe(true);
      expect(pipe.isAdopted()).toBe(true);
      expect(mock.recordedRequests).toHaveLength(0);
      expect(mock.closedCount()).toBe(0);

      closeKeychainPipe();
      expect(mock.closedCount()).toBe(1);
      expect(pipe.isAdopted()).toBe(false);
    } finally {
      recordKeychainPipeClose(() => undefined);
    }

    const nonSocket = buildKeychainPipeFixtureSeam({ isSocket: false });
    const rejectedPipe = buildKeychainPipe(nonSocket.seam);
    recordKeychainPipeClose(() => {
      rejectedPipe.close();
    });
    try {
      expect(await rejectedPipe.adopt()).toBe(false);
      expect(rejectedPipe.isAdopted()).toBe(false);
      closeKeychainPipe();
      expect(nonSocket.closedCount()).toBe(0);
    } finally {
      recordKeychainPipeClose(() => undefined);
    }
  });

  test("buildReleaseAdapters with explicit readKeychainSecret seam serves service-account macos-keychain on darwin and fails closed on linux", async () => {
    const fx = buildKeychainPipeTestFixtures();
    const tokenScope = {
      scope: fx.scope,
      adapter: "service-account" as const,
      vaultId: fx.vaultId,
      tokenSource: {
        kind: "macos-keychain" as const,
        service: "live-sa-svc",
        account: "live-sa-acct",
      },
    };
    const darwinStrict = buildNoSecurityPrograms(() =>
      buildOkOpResult("op-secret-via-live-seam\n"),
    );
    const darwinAdapters = buildReleaseAdapters(
      fx.opPath,
      buildFixtureHost("darwin", fx.userHome),
      {
        readKeychainSecret: (input) =>
          Promise.resolve(
            `live-seam-token:${input.service.value}:${input.account.value}\n`,
          ),
      },
    );
    const darwinServiceAccount = darwinAdapters.get("service-account");
    if (darwinServiceAccount === undefined) {
      throw new Error("Expected darwin service-account adapter.");
    }
    const darwinResult = await darwinServiceAccount.readSecret(
      fx.opRef.reference,
      tokenScope,
      darwinStrict.capability,
    );
    expect(darwinResult.kind).toBe("secret");
    expect(darwinStrict.requests).toHaveLength(1);
    expect(
      darwinStrict.requests[0]?.environment?.OP_SERVICE_ACCOUNT_TOKEN,
    ).toBe("live-seam-token:live-sa-svc:live-sa-acct");

    let linuxReaderCalls = 0;
    const linuxStrict = buildNoSecurityPrograms(() =>
      buildOkOpResult("should-not-run\n"),
    );
    const linuxAdapters = buildReleaseAdapters(
      fx.opPath,
      buildFixtureHost("linux", fx.userHome),
      {
        readKeychainSecret: () => {
          linuxReaderCalls += 1;
          return Promise.resolve("linux-token-should-not-be-read");
        },
      },
    );
    const linuxServiceAccount = linuxAdapters.get("service-account");
    if (linuxServiceAccount === undefined) {
      throw new Error("Expected linux service-account adapter.");
    }
    expect(
      await linuxServiceAccount.readSecret(
        fx.opRef.reference,
        tokenScope,
        linuxStrict.capability,
      ),
    ).toEqual({ kind: "unavailable", reason: "token-unavailable" });
    expect(linuxReaderCalls).toBe(0);
    expect(linuxStrict.requests).toHaveLength(0);
  });

  test("check scopes service-account token cache to a single check run and deduplicates beyond 64 distinct pairs", async () => {
    const root = testFolder("ac62-cache-scope-");
    try {
      const recordFile = join(root, "op-records.jsonl");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "unused-secret",
        mode: "normal",
      });
      const scopes: Record<string, unknown> = {};
      const addScope = (name: string, index: number): void => {
        scopes[name] = {
          adapter: "service-account",
          vaultId: makeFixtureId(String.fromCharCode(97 + (index % 26))),
          tokenSource: {
            kind: "macos-keychain",
            service: `svc-${String(index)}`,
            account: `acct-${String(index)}`,
          },
        };
      };
      for (let index = 0; index < 66; index += 1) {
        addScope(`sa-scope-${String(index)}`, index);
      }
      addScope("sa-scope-dup-64", 64);
      addScope("sa-scope-dup-65", 65);
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes,
        rules: [],
      });

      let generation = 1;
      const seenKeys: string[] = [];
      const built = testBuild({
        policyPath,
        stateRoot: join(root, "state"),
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome: join(root, "home"),
        platform: "darwin",
        ...rootChainHostForPolicy(policyPath),
        readKeychainSecret: (input) => {
          seenKeys.push(`${input.service.value}:${input.account.value}`);
          return Promise.resolve(
            `tok-gen-${String(generation)}-${input.account.value}\n`,
          );
        },
      });

      const firstRun = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--json"]);
      expect(firstRun).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_UNCHANGED" } },
      });
      expect(seenKeys).toHaveLength(66);

      generation = 2;
      seenKeys.length = 0;
      const secondRun = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--json"]);
      expect(secondRun).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_UNCHANGED" } },
      });
      expect(seenKeys).toHaveLength(66);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
