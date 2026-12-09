import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import type { ProgramRequest } from "agent-cli-kernel";
import type { BrokerSocket } from "../../src/broker/broker-socket.ts";
import { startBrokerSeam } from "../../src/builds/broker.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
  createRecordingProgramsAddon,
  expectBrokerStartupRefusal,
  hardenedLinuxStub,
  raceWithTimeout,
  replaceManifestPathField,
  waitForProcessGone,
} from "../support/broker-fixtures.ts";
import { brokerProcessRunnerPath } from "../support/broker-process-runner.ts";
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

describe("spec 4 check 3b: broker locks, timeouts, disconnect, SIGTERM, and child privilege drop", () => {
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
        await startBrokerSeam({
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
        await startBrokerSeam({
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
        baseDir: dirname(qualified.stateRoot),
      });
      trackRoot(unresolvedFx.root);
      await seedWiderScopeUnresolvedCase(
        unresolvedFx.stateRoot,
        unresolvedFx.expectedRuleDigest,
      );
      trackServer(
        await startBrokerSeam({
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
        await startBrokerSeam({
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
    "graceful SIGTERM self-exit aborts in-flight exec child, unlinks socket, and leaves no stranded state lock",
    async () => {
      const markerFx = createBrokerTestFixture("ac36-sigterm-m-");
      trackRoot(markerFx.root);
      const pidFile = join(markerFx.root, "child.pid");
      const fx = createBrokerTestFixture("ac36-sigterm-", {
        childBody: `#!/bin/sh\necho $$ > '${pidFile}'\nexec sleep 60\n`,
        ruleTimeoutMs: 60_000,
      });
      trackRoot(fx.root);

      const readyFile = join(fx.root, "ready.txt");
      const configPath = join(fx.root, "broker-runner-config.json");
      writeFileSync(
        configPath,
        JSON.stringify({
          chainTop: fx.chainTop,
          stateRoot: fx.stateRoot,
          userHome: fx.userHome,
          manifestPath: fx.manifestPath,
          readyFile,
          brokerUid: fx.brokerUid,
          brokerGid: fx.myGid,
        }),
      );
      const proc = Bun.spawn(
        [process.execPath, "run", brokerProcessRunnerPath, configPath],
        {
          cwd: fx.root,
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      const stdoutPromise = new Response(proc.stdout).text();
      const stderrPromise = new Response(proc.stderr).text();
      let childPid: number | undefined;
      try {
        expect(await waitForFileContent(readyFile, 5_000)).toBe("ready");
        expect(existsSync(fx.socketPath)).toBe(true);

        const anchorPath = requireAbsolutePath(
          fx.trustAnchorPath,
          "trustAnchorPath",
        );
        const execPromise = captureReleaseCli(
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

        const pidText = await waitForFileContent(pidFile, 5_000);
        childPid = Number.parseInt(pidText, 10);
        expect(Number.isSafeInteger(childPid) && childPid > 0).toBe(true);

        const termStarted = Date.now();
        proc.kill("SIGTERM");
        const exitOutcome = await raceWithTimeout(proc.exited, 5_000);
        expect(exitOutcome.timedOut).toBe(false);
        if (!exitOutcome.timedOut) {
          expect([0, 143]).toContain(exitOutcome.value);
        }
        expect(Date.now() - termStarted).toBeLessThan(5_000);

        await Promise.all([stdoutPromise, stderrPromise]);
        await execPromise;

        expect(await waitForProcessGone(childPid, 2_000)).toBe(true);
        expect(existsSync(fx.socketPath)).toBe(false);

        const followUpServer = trackServer(
          await startBrokerSeam({
            manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
            host: fx.host,
            harden: () => hardenedLinuxStub(fx.brokerUid, fx.myGid),
            dropChildPrivilege: false,
          }),
        );
        const pendingAfter = await captureReleaseCli(
          ["pending", "--json"],
          fx.host,
          { trustAnchorPath: anchorPath },
        );
        expect(pendingAfter.exitCode).toBe(0);
        expect(pendingAfter.stdout).not.toContain("DOMAIN_CREDENTIALS_HELD");
        await followUpServer.close();
      } finally {
        proc.kill("SIGKILL");
        if (childPid !== undefined) {
          try {
            process.kill(-childPid, "SIGKILL");
          } catch {
            try {
              process.kill(childPid, "SIGKILL");
            } catch {
              process.exitCode = process.exitCode ?? 0;
            }
          }
        }
      }
    },
    15_000,
  );

  test.if(process.platform === "linux")(
    "startBrokerWithSeam with production privilege drop passes runnerUid/runnerGid to approved child and omits uid/gid for op",
    async () => {
      const fx = createBrokerTestFixture("ac36-uid-gid-drop-");
      trackRoot(fx.root);
      const recorded: ProgramRequest[] = [];
      const recordingPrograms = createRecordingProgramsAddon(recorded);

      trackServer(
        await startBrokerSeam({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host: fx.host,
          harden: () => hardenedLinuxStub(fx.brokerUid, fx.myGid),
          programsAddon: recordingPrograms,
        }),
      );

      const anchorPath = requireAbsolutePath(
        fx.trustAnchorPath,
        "trustAnchorPath",
      );
      const ran = await captureReleaseCli(
        ["exec", "--label", "broker-rule", "--program", fx.childPath, "--json"],
        fx.host,
        { trustAnchorPath: anchorPath },
      );
      expect(ran.exitCode).toBe(0);
      expect(ran.stdout).toContain("SUCCESS_COMPLETED");

      const opCalls = recorded.filter((req) => req.executable === fx.opPath);
      const childCalls = recorded.filter(
        (req) => req.executable === fx.childPath,
      );
      expect(opCalls.length).toBeGreaterThanOrEqual(1);
      for (const req of opCalls) {
        expect(req.uid).toBeUndefined();
        expect(req.gid).toBeUndefined();
      }
      expect(childCalls).toHaveLength(1);
      expect(childCalls[0]?.uid).toBe(fx.runnerUid);
      expect(childCalls[0]?.gid).toBe(fx.runnerGid);
    },
  );

  test("NC: startBrokerSeam refuses stateRoot with mode 0755, symlink, wrong owner, writable ancestor, or /tmp location", async () => {
    const startWith = (
      fx: ReturnType<typeof createBrokerTestFixture>,
      host = fx.host,
    ) =>
      expectBrokerStartupRefusal(
        startBrokerSeam({
          manifestPath: requireAbsolutePath(fx.manifestPath, "manifestPath"),
          host,
          harden: () => hardenedLinuxStub(fx.brokerUid, fx.myGid),
          dropChildPrivilege: false,
        }),
        "stateRoot",
      );

    const modeFx = createBrokerTestFixture("ac36-st-mode-");
    trackRoot(modeFx.root);
    chmodSync(modeFx.stateRoot, 0o755);
    await startWith(modeFx);

    const symFx = createBrokerTestFixture("ac36-st-sym-");
    trackRoot(symFx.root);
    const symTarget = join(symFx.root, "target-state");
    mkdirSync(symTarget, { mode: 0o700 });
    rmSync(symFx.stateRoot, { recursive: true, force: true });
    symlinkSync(symTarget, symFx.stateRoot);
    await startWith(symFx);

    const ownFx = createBrokerTestFixture("ac36-st-own-");
    trackRoot(ownFx.root);
    await startWith(ownFx, {
      ...ownFx.host,
      ownerUidForPath: (path, statUid) =>
        path === ownFx.stateRoot
          ? ownFx.brokerUid + 1
          : ownFx.host.ownerUidForPath(path, statUid),
    });

    for (const [dirName, dirMode] of [
      ["w-anc", 0o777],
      ["tmp", 0o755],
    ] as const) {
      const fx = createBrokerTestFixture("ac36-st-loc-");
      trackRoot(fx.root);
      const parentDir = join(fx.chainTop, dirName);
      const nestedState = join(parentDir, "s");
      mkdirSync(nestedState, { recursive: true, mode: 0o700 });
      chmodSync(parentDir, dirMode);
      chmodSync(nestedState, 0o700);
      replaceManifestPathField(fx.manifestPath, fx.stateRoot, nestedState);
      await startWith(fx, {
        ...fx.host,
        ownerUidForPath: (path, statUid) =>
          path === nestedState
            ? fx.brokerUid
            : path === parentDir
              ? 0
              : fx.host.ownerUidForPath(path, statUid),
      });
    }
  });
});
