import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { readBrokerManifest } from "../../src/broker/broker-manifest.ts";
import type { BrokerSocket } from "../../src/broker/broker-socket.ts";
import { startCredentialBroker } from "../../src/builds/broker.ts";
import { readRootOwnedFile } from "../../src/policy/root-chain.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
  hardenedLinuxStub,
} from "../support/broker-fixtures.ts";
import { waitForFileContent } from "../support/execution-timeout-fixtures.ts";
import {
  createQualifiedStateRoot,
  seedWiderScopeUnresolvedCase,
} from "../support/pending-case-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const activeServers: BrokerSocket[] = [];
const cleanupRoots: string[] = [];
const cleanupCallbacks: (() => void)[] = [];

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
  while (cleanupCallbacks.length > 0) {
    cleanupCallbacks.pop()?.();
  }
  while (cleanupRoots.length > 0) {
    const root = cleanupRoots.pop();
    if (root !== undefined) {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

describe("spec 4 check 3: broker manifest validation, hardening refusal, locks, timeouts, disconnect, and SIGTERM", () => {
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
  });

  test("startCredentialBroker refuses startup when hardenLinuxBrokerProcess fails", async () => {
    const fx = createBrokerTestFixture("ac36-harden-fail-");
    trackRoot(fx.root);

    let message = "";
    try {
      await startCredentialBroker({
        manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
        host: fx.host,
        harden: () => ({
          kind: "refused",
          code: "root-uid",
          message: "refused root uid",
        }),
      });
    } catch (error) {
      message = error instanceof Error ? error.message : String(error);
    }
    expect(message).toContain("root-uid");
  });

  test.if(process.platform === "linux")(
    "broker enforces DOMAIN_CREDENTIALS_HELD on concurrent access rule execution",
    async () => {
      const markerFx = createBrokerTestFixture("ac36-held-m-");
      trackRoot(markerFx.root);
      const marker = join(markerFx.root, "started.txt");
      const fx = createBrokerTestFixture("ac36-held-", {
        childBody: `#!/bin/sh\necho started > '${marker}'\nsleep 1\n`,
        ruleTimeoutMs: 5_000,
      });
      trackRoot(fx.root);

      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
        }),
      );

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const firstRun = captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );

      expect(await waitForFileContent(marker, 5_000)).toBe("started");

      const secondRun = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(secondRun.exitCode).toBe(3);
      expect(secondRun.stdout).toContain("DOMAIN_CREDENTIALS_HELD");

      const firstOutcome = await firstRun;
      expect(firstOutcome.exitCode).toBe(0);
    },
  );

  test.if(process.platform === "linux")(
    "broker enforces DOMAIN_CREDENTIALS_TIMED_OUT and surfaces DOMAIN_CREDENTIALS_UNRESOLVED",
    async () => {
      const fx = createBrokerTestFixture("ac36-timeout-", {
        childBody: "#!/bin/sh\nsleep 10\n",
        ruleTimeoutMs: 1_000,
      });
      trackRoot(fx.root);

      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
        }),
      );

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const timedOut = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(timedOut.exitCode).toBe(3);
      expect(timedOut.stdout).toContain("DOMAIN_CREDENTIALS_TIMED_OUT");

      const qualifiedParent = trackRoot(testFolder("ac36-unresolved-q-"));
      const qualified = createQualifiedStateRoot(qualifiedParent);
      cleanupCallbacks.push(qualified.cleanup);
      const unresolvedFx = createBrokerTestFixture("ac36-unresolved-", {
        stateRootOverride: qualified.stateRoot,
      });
      trackRoot(unresolvedFx.root);
      await seedWiderScopeUnresolvedCase(
        unresolvedFx.stateRoot,
        unresolvedFx.expectedRuleDigest,
      );
      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(
            unresolvedFx.manifestPath,
            "manifestPath",
          ),
          host: unresolvedFx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
        }),
      );
      const unresolvedAnchor = requireAbsolutePath(
        unresolvedFx.trustAnchorPath,
        "trustAnchorPath",
      );
      const blocked = await captureReleaseCli(
        [
          "exec",
          "--label",
          "broker-rule",
          "--program",
          unresolvedFx.childPath,
          "--json",
        ],
        unresolvedFx.host,
        { trustAnchorPath: unresolvedAnchor },
      );
      expect(blocked.exitCode).toBe(3);
      expect(blocked.stdout).toContain("DOMAIN_CREDENTIALS_UNRESOLVED");

      const pending = await captureReleaseCli(
        ["pending", "--json"],
        unresolvedFx.host,
        { trustAnchorPath: unresolvedAnchor },
      );
      expect(pending.exitCode).toBe(0);
      expect(pending.stdout).toContain("cases");
    },
  );

  test.if(process.platform === "linux")(
    "client disconnect mid-exec finishes journal writes without stranding locks",
    async () => {
      const markerFx = createBrokerTestFixture("ac36-disc-m-");
      trackRoot(markerFx.root);
      const startMarker = join(markerFx.root, "started.txt");
      const doneMarker = join(markerFx.root, "done.txt");
      const fx = createBrokerTestFixture("ac36-disc-", {
        childBody: `#!/bin/sh\necho started > '${startMarker}'\nsleep 0.3\necho done > '${doneMarker}'\n`,
        ruleTimeoutMs: 5_000,
      });
      trackRoot(fx.root);

      trackServer(
        await startCredentialBroker({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: hardenedLinuxStub,
          dropChildPrivilege: false,
        }),
      );

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const controller = new AbortController();
      const disconnectedPromise = captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath, signal: controller.signal },
      );

      expect(await waitForFileContent(startMarker, 5_000)).toBe("started");
      controller.abort();
      const disconnected = await disconnectedPromise;
      expect(disconnected.exitCode).toBe(3);
      expect(disconnected.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");

      expect(await waitForFileContent(doneMarker, 5_000)).toBe("done");

      let settled = false;
      for (let attempt = 0; attempt < 10 && !settled; attempt += 1) {
        const nextRun = await captureReleaseCli(
          [
            "exec",
            "--label",
            "broker-rule",
            "--program",
            fx.childPath,
            "--json",
          ],
          fx.host,
          { trustAnchorPath: anchorPath },
        );
        if (nextRun.exitCode === 0) {
          expect(nextRun.stdout).toContain("SUCCESS_COMPLETED");
          settled = true;
        }
      }
      expect(settled).toBe(true);
    },
  );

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
        await startCredentialBroker({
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
    "graceful SIGTERM self-exit closes broker server and unlinks socket",
    async () => {
      const fx = createBrokerTestFixture("ac36-sigterm-");
      trackRoot(fx.root);

      const readyMarker = join(fx.root, "ready.txt");
      const runnerScript = join(fx.root, "run-broker.ts");
      writeFileSync(
        runnerScript,
        `import { writeFileSync } from "node:fs";
import { startCredentialBroker } from ${JSON.stringify(join(import.meta.dir, "../../src/builds/broker.ts"))};
import { buildHostSeam } from ${JSON.stringify(join(import.meta.dir, "../../src/shared/host-seam.ts"))};
import { requireAbsolutePath } from ${JSON.stringify(join(import.meta.dir, "../../src/shared/secret-references.ts"))};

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
const server = await startCredentialBroker({
  manifestPath: requireAbsolutePath(${JSON.stringify(fx.manifestPath)}, "manifestPath"),
  host,
  dropChildPrivilege: false,
});
writeFileSync(${JSON.stringify(readyMarker)}, "ready\\n");
await new Promise<void>((resolve, reject) => {
  const stop = () => {
    process.removeListener("SIGTERM", stop);
    void server.close().then(resolve, reject);
  };
  process.on("SIGTERM", stop);
});
process.exitCode = 0;
`,
      );

      const proc = Bun.spawn([process.execPath, "run", runnerScript], {
        cwd: fx.root,
        stdout: "pipe",
        stderr: "pipe",
      });

      expect(await waitForFileContent(readyMarker, 5_000)).toBe("ready");
      expect(existsSync(fx.socketPath)).toBe(true);

      proc.kill("SIGTERM");
      const exitCode = await proc.exited;
      expect(exitCode).toBe(0);
      expect(existsSync(fx.socketPath)).toBe(false);
    },
  );
});
