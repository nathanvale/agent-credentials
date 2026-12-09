import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { buildSha256Verifier } from "../../src/adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { readBrokerManifest } from "../../src/broker/broker-manifest.ts";
import type { BrokerSocket } from "../../src/broker/broker-socket.ts";
import {
  runBrokerSeamProcess,
  startBrokerSeam,
  startCredentialBroker,
} from "../../src/builds/broker.ts";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import { readRootOwnedFile } from "../../src/policy/root-chain.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
  expectBrokerStartupRefusal,
  hardenedLinuxStub,
  raceWithTimeout,
} from "../support/broker-fixtures.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
} from "../support/credentials-fixtures.ts";
import { collectTsFiles } from "../support/trust-anchor-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const tsTranspiler = new Bun.Transpiler({ loader: "ts" });
const activeServers: BrokerSocket[] = [];
const cleanupRoots: string[] = [];

function collectReachableFiles(entryFile: string): Set<string> {
  const visited = new Set<string>();
  const queue = [resolve(entryFile)];
  while (queue.length > 0) {
    const current = queue.pop();
    if (current === undefined || visited.has(current)) continue;
    visited.add(current);
    const source = readFileSync(current, "utf8");
    for (const scanned of tsTranspiler.scanImports(source)) {
      if (scanned.path.startsWith(".") && scanned.path.endsWith(".ts")) {
        queue.push(resolve(dirname(current), scanned.path));
      }
    }
  }
  return visited;
}

function trackServer(server: BrokerSocket): BrokerSocket {
  activeServers.push(server);
  return server;
}

function trackRoot(root: string): string {
  cleanupRoots.push(root);
  return root;
}

afterEach(async () => {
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

describe("spec 4 check 3a: broker manifest, UID/GID custody, hardening, and policy working folder custody", () => {
  test("NC: readBrokerManifest rejects zero or overlapping UIDs/GIDs, bad modes, and invalid shapes", () => {
    const fx = createBrokerTestFixture("ac36-manifest-");
    trackRoot(fx.root);
    const manifestPath = requireAbsolutePath(fx.manifestPath, "manifestPath");

    expect(
      readBrokerManifest(manifestPath, fx.host, readRootOwnedFile).ok,
    ).toBe(true);

    const baseManifest = {
      policyPath: fx.policyPath,
      stateRoot: fx.stateRoot,
      socketPath: fx.socketPath,
      brokerUid: 2002,
      runnerUid: 2003,
      runnerGid: 2003,
      allowedPeerUids: [2001],
      opPath: fx.opPath,
      opSha256: fx.opSha256,
    };

    const invalidManifests: readonly Record<string, unknown>[] = [
      { ...baseManifest, brokerUid: 0 },
      { ...baseManifest, runnerUid: 0 },
      { ...baseManifest, runnerGid: 0 },
      { ...baseManifest, allowedPeerUids: [0] },
      { ...baseManifest, allowedPeerUids: [] },
      { ...baseManifest, brokerUid: 2003, runnerUid: 2003 },
      { ...baseManifest, brokerUid: 2001, allowedPeerUids: [2001] },
      { ...baseManifest, runnerUid: 2001, allowedPeerUids: [2001] },
      { ...baseManifest, allowedPeerUids: [2001, 2001] },
      { ...baseManifest, extraKey: true },
    ];

    for (const candidate of invalidManifests) {
      chmodSync(fx.manifestPath, 0o600);
      writeFileSync(fx.manifestPath, JSON.stringify(candidate), {
        mode: 0o440,
      });
      chmodSync(fx.manifestPath, 0o440);
      expect(
        readBrokerManifest(manifestPath, fx.host, readRootOwnedFile),
      ).toEqual({
        ok: false,
        reason: "manifest-invalid",
      });
    }

    chmodSync(fx.manifestPath, 0o600);
    writeFileSync(fx.manifestPath, JSON.stringify(baseManifest), {
      mode: 0o644,
    });
    chmodSync(fx.manifestPath, 0o644);
    expect(
      readBrokerManifest(manifestPath, fx.host, readRootOwnedFile),
    ).toEqual({
      ok: false,
      reason: "manifest-unreadable",
    });

    chmodSync(fx.manifestPath, 0o640);
    expect(
      readBrokerManifest(manifestPath, fx.host, readRootOwnedFile),
    ).toEqual({
      ok: false,
      reason: "manifest-unreadable",
    });
  });

  test("NC: broker refuses startup on brokerUid mismatch, runnerGid collision with broker GID, or manifest GID mismatch", async () => {
    const fx = createBrokerTestFixture("ac36-custody-uid-gid-");
    trackRoot(fx.root);
    const manifestPath = requireAbsolutePath(fx.manifestPath, "manifestPath");

    await expectBrokerStartupRefusal(
      startBrokerSeam({
        manifestPath,
        host: fx.host,
        harden: () => hardenedLinuxStub(fx.brokerUid + 1, fx.myGid),
        dropChildPrivilege: false,
      }),
      "brokerUid",
    );

    const runnerGidFx = createBrokerTestFixture("ac36-custody-runner-gid-", {
      runnerGid: process.getgid?.() ?? 1_000,
    });
    trackRoot(runnerGidFx.root);
    await expectBrokerStartupRefusal(
      startBrokerSeam({
        manifestPath: requireAbsolutePath(
          runnerGidFx.manifestPath,
          "manifestPath",
        ),
        host: runnerGidFx.host,
        harden: () =>
          hardenedLinuxStub(runnerGidFx.brokerUid, runnerGidFx.myGid),
        dropChildPrivilege: false,
      }),
      "runnerGid",
    );

    await expectBrokerStartupRefusal(
      startBrokerSeam({
        manifestPath,
        host: fx.host,
        harden: () => hardenedLinuxStub(fx.brokerUid, fx.myGid + 77),
        dropChildPrivilege: false,
      }),
      "manifest-unreadable",
    );
  });

  test.if(process.platform === "linux")(
    "NC: linux-broker policy refuses 0640 mode or policy file GID mismatch",
    async () => {
      const fx = createBrokerTestFixture("ac36-policy-gid-mode-");
      trackRoot(fx.root);
      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );

      trackServer(
        await startBrokerSeam({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: () => hardenedLinuxStub(fx.brokerUid, fx.myGid),
          dropChildPrivilege: false,
        }),
      );

      chmodSync(fx.policyPath, 0o640);
      const badMode = await captureReleaseCli(["check", "--json"], fx.host, {
        trustAnchorPath: anchorPath,
      });
      expect(badMode.exitCode).toBe(3);
      expect(badMode.stdout).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");

      chmodSync(fx.policyPath, 0o440);
      const badGid = readCredentialPolicy(
        requireAbsolutePath(fx.policyPath, "policyPath"),
        new Map(),
        fx.host,
        {
          policyMode: "linux-broker",
          expectedPolicyGid: fx.myGid + 77,
        },
      );
      expect(badGid).toEqual({ ok: false, reason: "policy-unreadable" });
    },
  );

  test("startBrokerSeam refuses startup when hardenLinuxBrokerProcess fails", async () => {
    const fx = createBrokerTestFixture("ac36-harden-fail-");
    trackRoot(fx.root);

    await expectBrokerStartupRefusal(
      startBrokerSeam({
        manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
        host: fx.host,
        harden: () => ({
          kind: "refused",
          code: "root-uid",
          message: "refused root uid",
        }),
      }),
      "root-uid",
    );

    await expectBrokerStartupRefusal(
      startCredentialBroker({
        manifestPath: requireAbsolutePath(
          join(fx.root, "missing-manifest.json"),
          "manifestPath",
        ),
      }),
      "failed",
    );

    for (const [argv, expected] of [
      [["--manifest"], "--manifest"],
      [["--manifest="], "--manifest"],
      [["--manfest", fx.manifestPath], "--manfest"],
      [[fx.manifestPath], fx.manifestPath],
      [
        ["--manifest", fx.manifestPath, "--manifest", fx.manifestPath],
        "Duplicate",
      ],
      [
        [`--manifest=${fx.manifestPath}`, `--manifest=${fx.manifestPath}`],
        "Duplicate",
      ],
    ] as const) {
      await expectBrokerStartupRefusal(
        runBrokerSeamProcess(argv, {
          host: fx.host,
          harden: () => hardenedLinuxStub(fx.brokerUid, fx.myGid),
        }),
        expected,
      );
    }
  });

  test.if(process.platform === "linux")(
    "broker policy refuses working folder inside /tmp",
    async () => {
      const fx = createBrokerTestFixture("ac36-tmp-cwd-");
      trackRoot(fx.root);
      const scopedTmp = join(fx.chainTop, "tmp");
      mkdirSync(scopedTmp, { mode: 0o755 });
      chmodSync(scopedTmp, 0o755);

      const badFx = createBrokerTestFixture("ac36-tmp-cwd-bad-", {
        workingFolderOverride: scopedTmp,
      });
      trackRoot(badFx.root);

      trackServer(
        await startBrokerSeam({
          manifestPath: requireAbsolutePath(badFx.manifestPath, "manifestPath"),
          host: badFx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
        }),
      );

      const anchorPath = requireAbsolutePath(
        badFx.trustAnchorPath,
        "trustAnchorPath",
      );
      const ran = await captureReleaseCli(
        [
          "exec",
          "--label",
          "broker-rule",
          "--program",
          badFx.childPath,
          "--json",
        ],
        badFx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(ran.exitCode).toBe(3);
      expect(ran.stdout).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
    },
  );

  test.if(process.platform === "linux")(
    "NC: linux-broker refuses 0755 root-owned working folder inside writable ancestor directory",
    () => {
      const fx = createBrokerTestFixture("ac36-cwd-anc-");
      trackRoot(fx.root);
      const writableParent = join(fx.chainTop, "writable-parent");
      const nestedWork = join(writableParent, "work");
      mkdirSync(nestedWork, { recursive: true, mode: 0o755 });
      chmodSync(nestedWork, 0o755);
      chmodSync(writableParent, 0o777);

      const policyText = JSON.stringify({
        scopes: {
          "sa-scope": {
            adapter: "service-account",
            vaultId: makeFixtureId("a"),
            tokenSource: { kind: "host-secret-file", path: fx.tokenPath },
          },
        },
        rules: [
          {
            label: "broker-rule",
            name: "Broker test rule",
            scope: "sa-scope",
            reference: makeFixtureOpReference("a", "b", "secret"),
            program: fx.childPath,
            args: [],
            cwd: nestedWork,
            timeoutMs: 60_000,
          },
        ],
      });
      chmodSync(fx.policyPath, 0o600);
      writeFileSync(fx.policyPath, policyText, { mode: 0o440 });
      chmodSync(fx.policyPath, 0o440);

      const hostWithRootNestedWork = {
        ...fx.host,
        ownerUidForPath: (path: string, statUid: number) =>
          path === nestedWork || path === writableParent
            ? 0
            : fx.host.ownerUidForPath(path, statUid),
      };

      const adapter = buildServiceAccountAdapter({
        opPath: requireAbsolutePath(fx.opPath, "opPath"),
        opVerifier: buildSha256Verifier(fx.opSha256),
        userHome: fx.host.userHome,
        host: hostWithRootNestedWork,
      });
      const read = readCredentialPolicy(
        requireAbsolutePath(fx.policyPath, "policyPath"),
        new Map([[adapter.name, adapter]]),
        hostWithRootNestedWork,
        {
          policyMode: "linux-broker",
          expectedPolicyGid: fx.myGid,
        },
      );
      expect(read).toEqual({ ok: false, reason: "policy-rule-invalid" });
    },
  );

  test("NC: readCredentialPolicy rejects setgid (02755) approved program executable", () => {
    const fx = createBrokerTestFixture("ac36-prog-sgid-");
    trackRoot(fx.root);
    chmodSync(fx.childPath, 0o2755);
    const adapter = buildServiceAccountAdapter({
      opPath: requireAbsolutePath(fx.opPath, "opPath"),
      opVerifier: buildSha256Verifier(fx.opSha256),
      userHome: fx.host.userHome,
      host: fx.host,
    });
    const read = readCredentialPolicy(
      requireAbsolutePath(fx.policyPath, "policyPath"),
      new Map([[adapter.name, adapter]]),
      fx.host,
      { policyMode: "linux-broker", expectedPolicyGid: fx.myGid },
    );
    expect(read).toEqual({ ok: false, reason: "policy-rule-invalid" });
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
  });

  test.if(process.platform === "linux")(
    "release client in broker-client mode self-exits cleanly with matching exit code",
    async () => {
      const fx = createBrokerTestFixture("ac36-release-self-exit-");
      trackRoot(fx.root);
      const server = await startBrokerSeam({
        manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
        host: fx.host,
        harden: () => hardenedLinuxStub(fx.brokerUid, fx.myGid),
        dropChildPrivilege: false,
      });
      try {
        const clientRunner = join(fx.root, "run-release-client.ts");
        writeFileSync(
          clientRunner,
          `import { runReleaseCli } from ${JSON.stringify(join(repoRoot, "src/builds/release.ts"))};
import { buildHostSeam } from ${JSON.stringify(join(repoRoot, "src/shared/host-seam.ts"))};
import { requireAbsolutePath } from ${JSON.stringify(join(repoRoot, "src/shared/secret-references.ts"))};

const chainTop = ${JSON.stringify(fx.chainTop)};
const baseHost = buildHostSeam();
const host = {
  ...baseHost,
  userHome: requireAbsolutePath(${JSON.stringify(fx.userHome)}, "userHome"),
  chainTop: requireAbsolutePath(chainTop, "chainTop"),
  ownerUidForPath: (path: string, statUid: number) =>
    path === chainTop || path.startsWith(chainTop + "/") ? 0 : statUid,
  platform: "linux" as const,
};
await runReleaseCli(
  ["check", "--json"],
  host,
  { trustAnchorPath: requireAbsolutePath(${JSON.stringify(fx.trustAnchorPath)}, "trustAnchorPath") },
);
`,
        );

        const proc = Bun.spawn([process.execPath, "run", clientRunner], {
          cwd: fx.root,
          stdout: "pipe",
          stderr: "pipe",
        });
        const stdoutPromise = new Response(proc.stdout).text();
        const stderrPromise = new Response(proc.stderr).text();
        try {
          const outcome = await raceWithTimeout(proc.exited, 5_000);
          expect(outcome.timedOut).toBe(false);
          if (!outcome.timedOut) {
            expect(outcome.value).toBe(0);
          }
          const [stdout] = await Promise.all([stdoutPromise, stderrPromise]);
          expect(stdout).toContain("SUCCESS_UNCHANGED");
        } finally {
          proc.kill("SIGKILL");
        }
      } finally {
        await server.close();
      }
    },
    10_000,
  );
});
