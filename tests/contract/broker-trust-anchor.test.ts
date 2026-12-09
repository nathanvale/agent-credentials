import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import type {
  LinuxBrokerSocketClient,
  LinuxBrokerSocketClientOptions,
} from "agent-cli-kernel/linux-broker";
import type { BrokerSocketSeam } from "../../src/broker/broker-socket.ts";
import {
  brokerTrustAnchorPath,
  readTrustAnchor,
} from "../../src/policy/trust-anchor.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
} from "../support/broker-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";
import {
  collectTsFiles,
  writeTrustAnchorFile,
} from "../support/trust-anchor-fixtures.ts";

class CodedError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

const repoRoot = join(import.meta.dir, "../..");
const tsTranspiler = new Bun.Transpiler({ loader: "ts" });
const cleanupRoots: string[] = [];

function trackRoot(root: string): string {
  cleanupRoots.push(root);
  return root;
}

afterEach(() => {
  while (cleanupRoots.length > 0) {
    const root = cleanupRoots.pop();
    if (root !== undefined) {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

function collectReachableFiles(entryFile: string): Set<string> {
  const visited = new Set<string>();
  const queue = [resolve(entryFile)];
  while (queue.length > 0) {
    const current = queue.pop();
    if (current === undefined || visited.has(current)) continue;
    visited.add(current);
    const source = readFileSync(current, "utf8");
    for (const scanned of tsTranspiler.scanImports(source)) {
      if (scanned.path.startsWith(".")) {
        queue.push(resolve(dirname(current), scanned.path));
      }
    }
  }
  return visited;
}

function makeFaultyConnectSeam(
  connect: (
    options: LinuxBrokerSocketClientOptions,
  ) => Promise<LinuxBrokerSocketClient>,
): BrokerSocketSeam {
  return {
    startServer: () => Promise.reject(new Error("unused in client test")),
    connect,
  };
}

describe("spec 4 check 1: Linux broker-client trust anchor, unconfigured refusal, and transport errors", () => {
  test("brokerTrustAnchorPath uses /etc/agent-credentials/trust-anchor.json and readTrustAnchor parses valid broker-client anchor with default timeoutMs", () => {
    expect(brokerTrustAnchorPath().value).toBe(
      join("/", "etc", "agent-credentials", "trust-anchor.json"),
    );
    const fx = createBrokerTestFixture("ac36-anchor-ok-");
    trackRoot(fx.root);

    writeTrustAnchorFile(fx.trustAnchorPath, {
      kind: "broker-client",
      socketPath: fx.socketPath,
    });
    const parsed = readTrustAnchor(
      requireAbsolutePath(fx.trustAnchorPath, "trustAnchorPath"),
      fx.host,
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.anchor.kind).toBe("broker-client");
    if (parsed.anchor.kind !== "broker-client") return;
    expect(parsed.anchor.socketPath.value).toBe(fx.socketPath);
    expect(parsed.anchor.timeoutMs.value).toBe(630_000);
  });

  test("unconfigured Linux invocation exits 0 for empty args, --help, --version, --discover, and --discover-all", async () => {
    const fx = createBrokerTestFixture("ac36-help-");
    trackRoot(fx.root);
    rmSync(fx.trustAnchorPath, { force: true });

    for (const argv of [
      [],
      ["--help"],
      ["--version"],
      ["--discover"],
      ["--discover-all"],
    ]) {
      const ran = await captureReleaseCli(argv, fx.host, {
        trustAnchorPath: requireAbsolutePath(
          fx.trustAnchorPath,
          "trustAnchorPath",
        ),
      });
      expect(ran.exitCode).toBe(0);
    }
  });

  test("NC: missing Linux trust anchor refuses credentials.unconfigured with zero ~/.config or XDG_CONFIG_HOME fallback", async () => {
    const fx = createBrokerTestFixture("ac36-no-fallback-");
    trackRoot(fx.root);
    rmSync(fx.trustAnchorPath, { force: true });

    const homePolicyDir = join(fx.userHome, ".config", "agent-credentials");
    const xdgRoot = join(fx.root, "xdg");
    const xdgPolicyDir = join(xdgRoot, "agent-credentials");
    mkdirSync(homePolicyDir, { recursive: true, mode: 0o700 });
    mkdirSync(xdgPolicyDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(homePolicyDir, "policy.json"), "{}", { mode: 0o600 });
    writeFileSync(join(xdgPolicyDir, "policy.json"), "{}", { mode: 0o600 });

    const hostWithEnv = {
      ...fx.host,
      environment: { HOME: fx.userHome, XDG_CONFIG_HOME: xdgRoot },
    };
    const jsonRan = await captureReleaseCli(["check", "--json"], hostWithEnv, {
      trustAnchorPath: requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      ),
    });
    expect(jsonRan.exitCode).toBe(3);
    expect(jsonRan.stdout).toContain("credentials.unconfigured");
    expect(jsonRan.stdout).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
    expect(jsonRan.stdout).toContain("repair-custody");

    const plainRan = await captureReleaseCli(["check"], hostWithEnv, {
      trustAnchorPath: requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      ),
    });
    expect(plainRan.exitCode).toBe(3);
    expect(plainRan.stdout).toContain("repair-custody");
  });

  test("NC: cross-platform trust anchor kinds refuse via credentials.unconfigured", async () => {
    const fx = createBrokerTestFixture("ac36-cross-platform-");
    trackRoot(fx.root);

    writeTrustAnchorFile(fx.trustAnchorPath, {
      kind: "local-macos",
      policyPath: fx.policyPath,
      stateRoot: fx.stateRoot,
    });
    const linuxWithMacos = await captureReleaseCli(
      ["check", "--json"],
      fx.host,
      {
        trustAnchorPath: requireAbsolutePath(
          fx.trustAnchorPath,
          "trustAnchorPath",
        ),
      },
    );
    expect(linuxWithMacos.exitCode).toBe(3);
    expect(linuxWithMacos.stdout).toContain("credentials.unconfigured");
    expect(linuxWithMacos.stdout).toContain(
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
    );

    writeTrustAnchorFile(fx.trustAnchorPath, {
      kind: "broker-client",
      socketPath: fx.socketPath,
    });
    const darwinWithBroker = await captureReleaseCli(
      ["check", "--json"],
      { ...fx.host, platform: "darwin" },
      {
        trustAnchorPath: requireAbsolutePath(
          fx.trustAnchorPath,
          "trustAnchorPath",
        ),
      },
    );
    expect(darwinWithBroker.exitCode).toBe(3);
    expect(darwinWithBroker.stdout).toContain("credentials.unconfigured");
    expect(darwinWithBroker.stdout).toContain(
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
    );
  });

  test("strict broker-client schema rejects SUN_LEN >= 100, bad parent modes, symlink parents, bad timeoutMs, and extra keys", () => {
    const fx = createBrokerTestFixture("ac36-schema-");
    trackRoot(fx.root);
    const anchorPath = requireAbsolutePath(
      fx.trustAnchorPath,
      "trustAnchorPath",
    );

    const longName = `${"a".repeat(100)}.sock`;
    const longSocketPath = join(fx.runDir, longName);
    expect(Buffer.byteLength(longSocketPath, "utf8")).toBeGreaterThanOrEqual(
      100,
    );

    const symlinkParent = join(fx.chainTop, "run-link");
    symlinkSync(fx.runDir, symlinkParent);

    const badModeDir = join(fx.chainTop, "run-bad-mode");
    mkdirSync(badModeDir, { mode: 0o775 });
    chmodSync(badModeDir, 0o775);

    const invalidPayloads: readonly unknown[] = [
      { kind: "broker-client" },
      { kind: "broker-client", socketPath: "relative.sock" },
      { kind: "broker-client", socketPath: longSocketPath },
      { kind: "broker-client", socketPath: join(symlinkParent, "b.sock") },
      { kind: "broker-client", socketPath: join(badModeDir, "b.sock") },
      { kind: "broker-client", socketPath: fx.socketPath, timeoutMs: 999 },
      { kind: "broker-client", socketPath: fx.socketPath, timeoutMs: 660_001 },
      { kind: "broker-client", socketPath: fx.socketPath, timeoutMs: 1_500.5 },
      {
        kind: "broker-client",
        socketPath: fx.socketPath,
        extraField: "disallowed",
      },
    ];

    for (const payload of invalidPayloads) {
      writeTrustAnchorFile(fx.trustAnchorPath, payload);
      expect(readTrustAnchor(anchorPath, fx.host)).toEqual({
        ok: false,
        reason: "anchor-invalid",
      });
    }

    chmodSync(fx.runDir, 0o750);
    writeTrustAnchorFile(fx.trustAnchorPath, {
      kind: "broker-client",
      socketPath: fx.socketPath,
      timeoutMs: 1_000,
    });
    expect(readTrustAnchor(anchorPath, fx.host).ok).toBe(true);

    writeTrustAnchorFile(fx.trustAnchorPath, {
      kind: "broker-client",
      socketPath: fx.socketPath,
      timeoutMs: 660_000,
    });
    expect(readTrustAnchor(anchorPath, fx.host).ok).toBe(true);
  });

  test("transport errors (ENOENT, ECONNREFUSED, timeout, disconnect, malformed/oversize reply) emit DOMAIN_CREDENTIALS_UNAVAILABLE in JSON and plain modes", async () => {
    const fx = createBrokerTestFixture("ac36-transport-err-");
    trackRoot(fx.root);
    const anchorPath = requireAbsolutePath(
      fx.trustAnchorPath,
      "trustAnchorPath",
    );

    const enoentJson = await captureReleaseCli(["check", "--json"], fx.host, {
      trustAnchorPath: anchorPath,
    });
    expect(enoentJson.exitCode).toBe(3);
    expect(enoentJson.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
    expect(enoentJson.stdout).toContain("repair-custody");

    const enoentPlain = await captureReleaseCli(["check"], fx.host, {
      trustAnchorPath: anchorPath,
    });
    expect(enoentPlain.exitCode).toBe(3);
    expect(enoentPlain.stdout).toContain("repair-custody");

    const errWithCode = (code: string, message: string): Error =>
      new CodedError(code, message);

    const faultCases: readonly {
      readonly name: string;
      readonly seam: BrokerSocketSeam;
    }[] = [
      {
        name: "ECONNREFUSED",
        seam: makeFaultyConnectSeam(() =>
          Promise.reject(errWithCode("ECONNREFUSED", "connect refused")),
        ),
      },
      {
        name: "timeout",
        seam: makeFaultyConnectSeam(() =>
          Promise.reject(errWithCode("ETIMEDOUT", "request timed out")),
        ),
      },
      {
        name: "mid-reply-disconnect",
        seam: makeFaultyConnectSeam(() =>
          Promise.resolve({
            serverPeer: { pid: process.pid, uid: fx.myUid, gid: fx.myGid },
            request: () =>
              Promise.reject(new Error("Linux broker socket ended by peer.")),
            close: () => undefined,
          }),
        ),
      },
      {
        name: "malformed-json-reply",
        seam: makeFaultyConnectSeam(() =>
          Promise.resolve({
            serverPeer: { pid: process.pid, uid: fx.myUid, gid: fx.myGid },
            request: () =>
              Promise.resolve(new TextEncoder().encode("{not-json")),
            close: () => undefined,
          }),
        ),
      },
      {
        name: "oversize-reply",
        seam: makeFaultyConnectSeam(() =>
          Promise.resolve({
            serverPeer: { pid: process.pid, uid: fx.myUid, gid: fx.myGid },
            request: () => Promise.resolve(new Uint8Array(65_537)),
            close: () => undefined,
          }),
        ),
      },
    ];

    for (const fault of faultCases) {
      const jsonRan = await captureReleaseCli(["check", "--json"], fx.host, {
        trustAnchorPath: anchorPath,
        socketSeam: fault.seam,
        allowedServerUids: [fx.myUid],
      });
      expect(jsonRan.exitCode).toBe(3);
      expect(jsonRan.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
      expect(jsonRan.stdout).toContain("repair-custody");

      const plainRan = await captureReleaseCli(["check"], fx.host, {
        trustAnchorPath: anchorPath,
        socketSeam: fault.seam,
        allowedServerUids: [fx.myUid],
      });
      expect(plainRan.exitCode).toBe(3);
      expect(plainRan.stdout).toContain("repair-custody");
    }
  });

  test("static check: broker.ts cannot reach in-memory-test-adapter.ts and src/ has zero banned runtime APIs or process.exit", () => {
    const brokerFiles = collectReachableFiles(
      join(repoRoot, "src/builds/broker.ts"),
    );
    expect(
      brokerFiles.has(
        resolve(repoRoot, "src/adapters/in-memory-test-adapter.ts"),
      ),
    ).toBe(false);

    const srcFiles = collectTsFiles(join(repoRoot, "src"));
    for (const file of srcFiles) {
      const content = readFileSync(file, "utf8");
      expect(content).not.toContain("bun:ffi");
      expect(content).not.toContain("Bun.listen");
      expect(content).not.toContain("Bun.connect");
      expect(content).not.toContain("Bun.spawn");
      expect(content).not.toContain("node:child_process");
      expect(content).not.toContain("process.exit(");
    }

    const scratch = testFolder("ac36-static-");
    trackRoot(scratch);
  });
});
