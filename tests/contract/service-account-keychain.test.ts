import { describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { rmSync } from "node:fs";
import { createConnection, createServer } from "node:net";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildKeychainAdapter } from "../../src/adapters/keychain-adapter.ts";
import {
  buildKeychainPipe,
  closeKeychainPipe,
} from "../../src/adapters/keychain-pipe.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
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
  buildOkOpResult,
  encodePipeResponse,
} from "../support/keychain-pipe-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");

describe("Keychain pipe FD 3 client and adapter contracts", () => {
  test("protocol framing, greeting adoption, serialization, UTF-8 validation, maxBytes, and non-adoption guards", async () => {
    let releaseSlow: (() => void) | undefined;
    let slowStarted: (() => void) | undefined;
    const slowStartedPromise = new Promise<void>((resolve) => {
      slowStarted = resolve;
    });
    const slowGate = new Promise<void>((resolve) => {
      releaseSlow = resolve;
    });
    const mock = buildKeychainPipeFixtureSeam({
      onRequest: async (req) => {
        if (req.account === "slow") {
          slowStarted?.();
          await slowGate;
        }
        if (req.op === 0x02) {
          if (req.account === "missing")
            return encodePipeResponse(0x01, new Uint8Array(0));
          if (req.account === "acl-denied")
            return encodePipeResponse(0x02, new Uint8Array(0));
          return encodePipeResponse(0x00, new Uint8Array(0));
        }
        if (req.account === "missing")
          return encodePipeResponse(0x01, new Uint8Array(0));
        if (req.account === "unavailable")
          return encodePipeResponse(0x02, new Uint8Array(0));
        if (req.account === "bad-utf8")
          return encodePipeResponse(0x00, new Uint8Array([0xc0, 0xaf]));
        if (req.account === "bom-secret")
          return encodePipeResponse(
            0x00,
            new Uint8Array([0xef, 0xbb, 0xbf, 0x41]),
          );
        return encodePipeResponse(
          0x00,
          Buffer.from(`secret:${req.account}`, "utf8"),
        );
      },
    });
    const pipe = buildKeychainPipe(mock.seam);
    expect(pipe.isAdopted()).toBe(false);

    const batchPromise = Promise.all([
      pipe.readSecret({
        service: "svc",
        account: "slow",
        timeoutMilliseconds: 2_000,
        maxBytes: 1_024,
      }),
      pipe.readSecret({
        service: "svc",
        account: "fast",
        timeoutMilliseconds: 2_000,
        maxBytes: 1_024,
      }),
      pipe.probeSecret({
        service: "svc",
        account: "ok",
        timeoutMilliseconds: 2_000,
      }),
      pipe.probeSecret({
        service: "svc",
        account: "missing",
        timeoutMilliseconds: 2_000,
      }),
      pipe.probeSecret({
        service: "svc",
        account: "acl-denied",
        timeoutMilliseconds: 2_000,
      }),
    ]);
    await slowStartedPromise;
    expect(mock.recordedRequests).toHaveLength(1);
    releaseSlow?.();
    const [first, second, probeReady, probeMissing, probeDenied] =
      await batchPromise;

    expect(pipe.isAdopted()).toBe(true);
    expect(first).toEqual({ kind: "secret", value: "secret:slow" });
    expect(second).toEqual({ kind: "secret", value: "secret:fast" });
    expect(probeReady).toEqual({ kind: "ready" });
    expect(probeMissing).toEqual({ kind: "missing" });
    expect(probeDenied).toEqual({
      kind: "unavailable",
      reason: "keychain-unavailable",
    });

    expect(
      await pipe.readSecret({
        service: "svc",
        account: "missing",
        timeoutMilliseconds: 2_000,
        maxBytes: 1_024,
      }),
    ).toEqual({ kind: "missing" });
    expect(
      await pipe.readSecret({
        service: "svc",
        account: "unavailable",
        timeoutMilliseconds: 2_000,
        maxBytes: 1_024,
      }),
    ).toEqual({ kind: "unavailable", reason: "keychain-unavailable" });
    expect(
      await pipe.readSecret({
        service: "svc",
        account: "bad-utf8",
        timeoutMilliseconds: 2_000,
        maxBytes: 1_024,
      }),
    ).toEqual({ kind: "unavailable", reason: "keychain-pipe-invalid-utf8" });
    expect(
      await pipe.readSecret({
        service: "svc",
        account: "bom-secret",
        timeoutMilliseconds: 2_000,
        maxBytes: 1_024,
      }),
    ).toEqual({ kind: "secret", value: "\uFEFFA" });
    expect(
      await pipe.readSecret({
        service: "svc",
        account: "fast",
        timeoutMilliseconds: 2_000,
        maxBytes: 4,
      }),
    ).toEqual({ kind: "unavailable", reason: "keychain-pipe-oversized" });
    expect(mock.closedCount()).toBe(1);
    pipe.close();
    expect(mock.closedCount()).toBe(1);

    for (const badSeam of [
      buildKeychainPipeFixtureSeam({ isSocket: false }),
      buildKeychainPipeFixtureSeam({ greeting: Buffer.from("WRONG001") }),
      buildKeychainPipeFixtureSeam({ greetingHangs: true }),
    ]) {
      const rejectedPipe = buildKeychainPipe({
        ...badSeam.seam,
        greetingTimeoutMilliseconds: 30,
      });
      expect(
        await rejectedPipe.probeSecret({
          service: "svc",
          account: "acct",
          timeoutMilliseconds: 30,
        }),
      ).toEqual({ kind: "unavailable", reason: "keychain-pipe-unavailable" });
      rejectedPipe.close();
      expect(badSeam.closedCount()).toBe(0);
    }
  });

  test("readSecret rejects NaN, negative, fractional, and infinite maxBytes without reading the pipe", async () => {
    const oversizedSecret = Buffer.from("s".repeat(128), "utf8");
    const mock = buildKeychainPipeFixtureSeam({
      onRequest: () => encodePipeResponse(0x00, oversizedSecret),
    });
    const pipe = buildKeychainPipe(mock.seam);

    for (const invalidMaxBytes of [
      Number.NaN,
      -1,
      1.5,
      Number.POSITIVE_INFINITY,
    ]) {
      expect(
        await pipe.readSecret({
          service: "svc",
          account: "acct",
          timeoutMilliseconds: 2_000,
          maxBytes: invalidMaxBytes,
        }),
      ).toEqual({
        kind: "unavailable",
        reason: "keychain-pipe-invalid-request",
      });
    }
    expect(mock.recordedRequests).toHaveLength(0);
    expect(pipe.isAdopted()).toBe(false);
  });

  test("service-account macos-keychain never spawns /usr/bin/security and fails closed on non-darwin", async () => {
    const fx = buildKeychainPipeTestFixtures();
    const strict = buildNoSecurityPrograms(() =>
      buildOkOpResult("op-secret\n"),
    );
    const tokenScope = {
      scope: fx.scope,
      adapter: "service-account" as const,
      vaultId: fx.vaultId,
      tokenSource: {
        kind: "macos-keychain" as const,
        service: "svc",
        account: "acct",
      },
    };
    const darwinAdapter = buildServiceAccountAdapter({
      opPath: fx.opPath,
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome: fx.userHome,
      host: buildFixtureHost("darwin", fx.userHome),
      platform: "darwin",
      readKeychainSecret: () => Promise.resolve("ops_token_value\n"),
    });
    expect(
      (
        await darwinAdapter.readSecret(
          fx.opRef.reference,
          tokenScope,
          strict.capability,
        )
      ).kind,
    ).toBe("secret");
    expect(strict.requests).toHaveLength(1);
    expect(String(strict.requests[0]?.executable)).toBe(fx.opPath.value);

    let linuxReaderCalled = false;
    const linuxAdapter = buildServiceAccountAdapter({
      opPath: fx.opPath,
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome: fx.userHome,
      host: buildFixtureHost("linux", fx.userHome),
      platform: "linux",
      readKeychainSecret: () => {
        linuxReaderCalled = true;
        return Promise.resolve("should-not-be-called");
      },
    });
    expect(
      await linuxAdapter.readSecret(
        fx.opRef.reference,
        tokenScope,
        strict.capability,
      ),
    ).toEqual({ kind: "unavailable", reason: "token-unavailable" });
    expect(linuxReaderCalled).toBe(false);
  });

  test("service-account macos-keychain enforces exact 16,384-byte UTF-8 boundary including multibyte characters", async () => {
    const fx = buildKeychainPipeTestFixtures();
    const runWithToken = async (tokenValue: string) => {
      const strict = buildNoSecurityPrograms(() =>
        buildOkOpResult("secret-ok\n"),
      );
      const adapter = buildServiceAccountAdapter({
        opPath: fx.opPath,
        opVerifier: () => Promise.resolve({ ok: true }),
        userHome: fx.userHome,
        host: buildFixtureHost("darwin", fx.userHome),
        platform: "darwin",
        readKeychainSecret: () => Promise.resolve(tokenValue),
      });
      return await adapter.readSecret(
        fx.opRef.reference,
        {
          scope: fx.scope,
          adapter: "service-account",
          vaultId: fx.vaultId,
          tokenSource: {
            kind: "macos-keychain",
            service: "svc",
            account: "acct",
          },
        },
        strict.capability,
      );
    };

    const exactAscii = "a".repeat(16_384);
    expect(Buffer.byteLength(exactAscii, "utf8")).toBe(16_384);
    expect((await runWithToken(exactAscii)).kind).toBe("secret");

    const overAscii = "a".repeat(16_385);
    expect(Buffer.byteLength(overAscii, "utf8")).toBe(16_385);
    expect(await runWithToken(overAscii)).toEqual({
      kind: "unavailable",
      reason: "token-unavailable",
    });

    const exactMultibyte = "é".repeat(8_192);
    expect(exactMultibyte.length).toBe(8_192);
    expect(Buffer.byteLength(exactMultibyte, "utf8")).toBe(16_384);
    expect((await runWithToken(exactMultibyte)).kind).toBe("secret");

    const overMultibyte = `${"é".repeat(8_192)}a`;
    expect(overMultibyte.length).toBe(8_193);
    expect(Buffer.byteLength(overMultibyte, "utf8")).toBe(16_385);
    expect(await runWithToken(overMultibyte)).toEqual({
      kind: "unavailable",
      reason: "token-unavailable",
    });
  });

  test("check deduplicates identical macos-keychain service-account token reads across 20 scopes", async () => {
    const root = testFolder("ac62-dedupe-");
    try {
      const opDouble = writeOpDouble(root, {
        recordFile: join(root, "op-records.jsonl"),
        secretValue: "unused-secret-value",
        mode: "normal",
      });
      const scopes: Record<string, unknown> = {};
      for (let index = 0; index < 20; index += 1) {
        const char = String.fromCharCode(97 + (index % 20));
        scopes[`sa-scope-${String(index)}`] = {
          adapter: "service-account",
          vaultId: makeFixtureId(char),
          tokenSource: {
            kind: "macos-keychain",
            service: "shared-service-account",
            account: "shared-account",
          },
        };
      }
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes,
        rules: [],
      });
      let readCount = 0;
      const built = testBuild({
        policyPath,
        stateRoot: join(root, "state"),
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome: join(root, "home"),
        platform: "darwin",
        ...rootChainHostForPolicy(policyPath),
        readKeychainSecret: () => {
          readCount += 1;
          return Promise.resolve("shared-service-token\n");
        },
      });
      const result = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--json"]);
      expect(result).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_UNCHANGED" } },
      });
      expect(readCount).toBe(1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("keychain checkReference status-only probe distinguishes ready, missing, and ACL refusal without false ready", async () => {
    const fx = buildKeychainPipeTestFixtures();
    const strict = buildNoSecurityPrograms(() => {
      throw new Error("programs.inspect must not be called when pipe active");
    });
    for (const [tag, expected] of [
      [0x00, { kind: "ready" }],
      [0x01, { kind: "missing" }],
      [0x02, { kind: "unavailable", reason: "keychain-unavailable" }],
    ] as const) {
      const mock = buildKeychainPipeFixtureSeam({
        onRequest: (req) => {
          expect(req.op).toBe(0x02);
          return encodePipeResponse(tag, new Uint8Array(0));
        },
      });
      const adapter = buildKeychainAdapter({
        securityPath: fx.securityPath,
        userHome: fx.userHome,
        platform: "darwin",
        keychainPipe: buildKeychainPipe(mock.seam),
      });
      expect(await adapter.verify(strict.capability)).toEqual({ ok: true });
      expect(
        await adapter.checkReference(
          fx.kcRef.reference,
          { scope: fx.kcScope, adapter: "keychain", service: fx.kcService },
          strict.capability,
        ),
      ).toEqual(expected);
    }
  });

  test("closeKeychainPipe without launcher greeting is a safe no-op and calibrated negative control proves adopted FD 3 closes to EBADF", async () => {
    expect(() => closeKeychainPipe()).not.toThrow();
    expect(() => closeKeychainPipe()).not.toThrow();

    const root = testFolder("ac62-fd3-control-");
    const socketPath = join(root, "pipe.sock");
    const server = createServer((conn) => {
      conn.write("ACLP0001");
      conn.on("data", () => {
        conn.write(encodePipeResponse(0x00, new Uint8Array(0)));
      });
    });
    try {
      await new Promise<void>((resolve) => {
        server.listen(socketPath, resolve);
      });
      const runChild = async (shouldClose: boolean): Promise<string> => {
        const client = createConnection(socketPath);
        await new Promise<void>((resolve) => {
          client.once("connect", resolve);
        });
        const handle: unknown = Reflect.get(client, "_handle");
        const clientFd: unknown =
          typeof handle === "object" && handle !== null
            ? Reflect.get(handle, "fd")
            : undefined;
        if (typeof clientFd !== "number") {
          client.destroy();
          throw new Error("Could not obtain socket fd for negative control.");
        }
        const pipeModule = join(repoRoot, "src/adapters/keychain-pipe.ts");
        const adapterModule = join(
          repoRoot,
          "src/shared/credential-adapter.ts",
        );
        const childScript = `
import { fstatSync } from "node:fs";
import { buildKeychainPipe, closeKeychainPipe } from ${JSON.stringify(pipeModule)};
import { recordKeychainPipeClose } from ${JSON.stringify(adapterModule)};
const pipe = buildKeychainPipe({ platform: "darwin" });
recordKeychainPipeClose(() => { pipe.close(); });
const probe = await pipe.probeSecret({ service: "svc", account: "acct", timeoutMilliseconds: 2000 });
if (probe.kind !== "ready") process.exit(2);
if (${String(shouldClose)}) closeKeychainPipe();
let fdState = "open";
try { fstatSync(3); } catch (error) {
  fdState = error && typeof error === "object" && "code" in error ? String(error.code) : "error";
}
console.log(fdState);
`;
        const child = spawn(process.execPath, ["-e", childScript], {
          stdio: ["ignore", "pipe", "pipe", clientFd],
        });
        client.destroy();
        let stdout = "";
        let stderr = "";
        child.stdout?.on("data", (chunk: Buffer) => {
          stdout += chunk.toString("utf8");
        });
        child.stderr?.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
        });
        const exitCode = await new Promise<number | null>((resolve) => {
          child.on("exit", resolve);
        });
        if (exitCode !== 0) {
          throw new Error(
            `Child exited ${String(exitCode)}: stdout=${stdout} stderr=${stderr}`,
          );
        }
        return stdout.trim();
      };

      expect(await runChild(true)).toBe("EBADF");
      expect(await runChild(false)).toBe("open");
    } finally {
      server.close();
      rmSync(root, { recursive: true, force: true });
    }
  });
});
