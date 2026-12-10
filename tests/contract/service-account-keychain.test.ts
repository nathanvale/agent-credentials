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
import { testBuild } from "../../src/builds/test.ts";
import {
  rootChainHostForPolicy,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  buildFd3ProbeChildScript,
  buildKeychainDedupeScopes,
  buildKeychainPipeFixtureSeam,
  buildKeychainPipeTestFixtures,
  buildNoSecurityPrograms,
  createDeferredGate,
  encodePipeResponse,
  extractSocketFd,
  readServiceAccountKeychainSecret,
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
    const read = (account: string, maxBytes = 1_024) =>
      pipe.readSecret({
        service: "svc",
        account,
        timeoutMilliseconds: 2_000,
        maxBytes,
      });
    const probe = (account: string) =>
      pipe.probeSecret({ service: "svc", account, timeoutMilliseconds: 2_000 });
    expect(pipe.isAdopted()).toBe(false);

    const batchPromise = Promise.all([
      read("slow"),
      read("fast"),
      probe("ok"),
      probe("missing"),
      probe("acl-denied"),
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

    expect(await read("missing")).toEqual({ kind: "missing" });
    expect(await read("unavailable")).toEqual({
      kind: "unavailable",
      reason: "keychain-unavailable",
    });
    expect(await read("bad-utf8")).toEqual({
      kind: "unavailable",
      reason: "keychain-pipe-invalid-utf8",
    });
    expect(await read("bom-secret")).toEqual({
      kind: "secret",
      value: "\uFEFFA",
    });
    expect(await read("fast", 4)).toEqual({
      kind: "unavailable",
      reason: "keychain-pipe-oversized",
    });
    expect(mock.closedCount()).toBe(0);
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

  test("drains in-ceiling oversized bodies without closing the shared pipe and closes on above-ceiling bodies", async () => {
    const mock = buildKeychainPipeFixtureSeam({
      onRequest: (req) => {
        if (req.account === "over-max") {
          return encodePipeResponse(0x00, Buffer.from("x".repeat(16_385)));
        }
        if (req.account === "over-ceiling") {
          return encodePipeResponse(0x00, Buffer.from("y".repeat(65_537)));
        }
        return encodePipeResponse(0x00, Buffer.from("next-scope-secret"));
      },
    });
    const pipe = buildKeychainPipe(mock.seam);
    const read = (account: string) =>
      pipe.readSecret({
        service: "svc",
        account,
        timeoutMilliseconds: 2_000,
        maxBytes: 16_384,
      });
    expect(await read("over-max")).toEqual({
      kind: "unavailable",
      reason: "keychain-pipe-oversized",
    });
    expect(mock.closedCount()).toBe(0);
    expect(await read("ok")).toEqual({
      kind: "secret",
      value: "next-scope-secret",
    });
    expect(await read("over-ceiling")).toEqual({
      kind: "unavailable",
      reason: "keychain-pipe-oversized",
    });
    expect(mock.closedCount()).toBe(1);
    expect(await read("ok")).toEqual({
      kind: "unavailable",
      reason: "keychain-pipe-closed",
    });
  });

  test("close during in-flight greeting closes verified launcher FD and refuses adoption without closing unverified FD", async () => {
    const runInFlightClose = async (options: {
      readonly greeting?: Buffer;
      readonly greetingHangs?: boolean;
      readonly timeoutMilliseconds: number;
    }) => {
      const started = createDeferredGate();
      const gate = createDeferredGate();
      const mock = buildKeychainPipeFixtureSeam({
        ...(options.greeting === undefined
          ? {}
          : { greeting: options.greeting }),
        ...(options.greetingHangs === true
          ? { greetingHangs: true }
          : { greetingGate: gate.promise }),
        onGreetingReadStarted: started.release,
      });
      const pipe = buildKeychainPipe({
        ...mock.seam,
        greetingTimeoutMilliseconds: options.timeoutMilliseconds,
      });
      const probePromise = pipe.probeSecret({
        service: "svc",
        account: "acct",
        timeoutMilliseconds: options.timeoutMilliseconds,
      });
      await started.promise;
      pipe.close();
      const closedBeforeGreeting = mock.closedCount();
      gate.release();
      return {
        result: await probePromise,
        adopted: pipe.isAdopted(),
        closedBeforeGreeting,
        closedAfter: mock.closedCount(),
      };
    };

    expect(await runInFlightClose({ timeoutMilliseconds: 2_000 })).toEqual({
      result: { kind: "unavailable", reason: "keychain-pipe-closed" },
      adopted: false,
      closedBeforeGreeting: 0,
      closedAfter: 1,
    });
    expect(
      await runInFlightClose({
        greeting: Buffer.from("WRONG001"),
        timeoutMilliseconds: 2_000,
      }),
    ).toEqual({
      result: { kind: "unavailable", reason: "keychain-pipe-unavailable" },
      adopted: false,
      closedBeforeGreeting: 0,
      closedAfter: 0,
    });
    expect(
      await runInFlightClose({ greetingHangs: true, timeoutMilliseconds: 30 }),
    ).toEqual({
      result: { kind: "unavailable", reason: "keychain-pipe-unavailable" },
      adopted: false,
      closedBeforeGreeting: 0,
      closedAfter: 0,
    });
  });

  test("service-account macos-keychain never spawns /usr/bin/security and fails closed on non-darwin", async () => {
    const darwin = await readServiceAccountKeychainSecret({
      platform: "darwin",
      readKeychainSecret: () => Promise.resolve("ops_token_value\n"),
    });
    expect(darwin.result.kind).toBe("secret");
    expect(darwin.requests).toHaveLength(1);
    expect(String(darwin.requests[0]?.executable)).toBe(darwin.opPath.value);

    let linuxReaderCalled = false;
    const linux = await readServiceAccountKeychainSecret({
      platform: "linux",
      readKeychainSecret: () => {
        linuxReaderCalled = true;
        return Promise.resolve("should-not-be-called");
      },
    });
    expect(linux.result).toEqual({
      kind: "unavailable",
      reason: "token-unavailable",
    });
    expect(linuxReaderCalled).toBe(false);
  });

  test("service-account macos-keychain preserves policy-valid service and account names containing slashes", async () => {
    const seen: Array<{ service: string; account: string }> = [];
    const { result } = await readServiceAccountKeychainSecret({
      service: "org/service",
      account: "team/account",
      readKeychainSecret: ({ service, account }) => {
        seen.push({ service: service.value, account: account.value });
        return Promise.resolve("ops_slash_token\n");
      },
    });
    expect(result.kind).toBe("secret");
    expect(seen).toEqual([{ service: "org/service", account: "team/account" }]);
  });

  test("service-account macos-keychain enforces exact 16,384-byte UTF-8 boundary including multibyte characters", async () => {
    const runWithToken = async (tokenValue: string) =>
      (
        await readServiceAccountKeychainSecret({
          readKeychainSecret: () => Promise.resolve(tokenValue),
        })
      ).result;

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
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: buildKeychainDedupeScopes(20),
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
        let clientFd: number;
        try {
          clientFd = extractSocketFd(client);
        } catch (error) {
          client.destroy();
          throw error;
        }
        const child = spawn(
          process.execPath,
          ["-e", buildFd3ProbeChildScript(repoRoot, shouldClose)],
          { stdio: ["ignore", "pipe", "pipe", clientFd] },
        );
        client.destroy();
        let stdout = "";
        let stderr = "";
        child.stdout?.on("data", (chunk: Buffer) => {
          stdout += chunk.toString("utf8");
        });
        child.stderr?.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
        });
        const exitCode = await new Promise<number | null>((resolve, reject) => {
          child.once("error", reject);
          child.once("close", resolve);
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
