import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  boundary,
  changing,
  contractFor,
  emptyInput,
  type ProgramsCapability,
  type RunAddon,
  runInProcess,
  station,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { stateAddon } from "agent-cli-kernel/addons/state";
import { buildPendingCommand } from "../../src/execution/pending.ts";
import {
  checkCallerFolderTripwire,
  matchAccessRule,
  matchSshAccessRule,
  readCredentialPolicy,
} from "../../src/policy/credential-policy.ts";
import {
  credentialCauses,
  pendingCommandName,
} from "../../src/shared/credential-causes.ts";
import {
  readSshHost,
  readSshHostService,
  readSshUser,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  buildSshCommandArgv,
  matchSshRule,
  runSshRule,
} from "../../src/ssh/ssh-run.ts";
import {
  generateEd25519Pair,
  writeSshPolicyFixture,
} from "../support/ssh-loopback-fixtures.ts";
import { runSshFixtureSubprocess } from "../support/ssh-loopback-runner.ts";
import { testFolder } from "../support/test-folder.ts";

const sshPath = join("/", "usr", "bin", "ssh");
const shPath = join("/", "bin", "sh");
const cleanupDirs: string[] = [];

afterEach(() => {
  for (const dir of cleanupDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeTrackedFolder(prefix: string): string {
  const dir = testFolder(prefix);
  cleanupDirs.push(dir);
  return dir;
}

function makeBaseSshRule(hostKey: string, cwd: string) {
  return {
    label: "mini-ssh",
    scope: "test-vault",
    reference: "memory://test-vault/ssh-key",
    host: "127.0.0.1",
    port: 2222,
    user: "agent",
    hostKey,
    cwd,
    timeoutMs: 15_000,
  };
}

function makeSshScenario(
  prefix: string,
  options?: {
    readonly policyMode?: "root-chain" | "linux-broker";
    readonly programsAddon?: RunAddon<ProgramsCapability>;
    readonly sshBinary?: (rootDir: string) => {
      readonly sshPath: string;
      readonly extraRootPaths: readonly string[];
    };
  },
) {
  const rootDir = makeTrackedFolder(prefix);
  const workDir = join(rootDir, "work");
  const callerDir = join(rootDir, "caller");
  mkdirSync(workDir, { recursive: true, mode: 0o700 });
  mkdirSync(callerDir, { recursive: true, mode: 0o700 });
  const goodHost = generateEd25519Pair();
  const client = generateEd25519Pair();
  const sshBinary = options?.sshBinary?.(rootDir);
  const sshRule = {
    ...makeBaseSshRule(goodHost.hostKey.value, workDir),
    ...(sshBinary === undefined ? {} : { sshPath: sshBinary.sshPath }),
  };
  const fixture = writeSshPolicyFixture({
    rootDir,
    workingFolder: workDir,
    callerFolder: callerDir,
    sshRules: [sshRule],
    secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
    ...(sshBinary === undefined
      ? {}
      : { extraRootPaths: sshBinary.extraRootPaths }),
    ...(options?.policyMode === undefined
      ? {}
      : { policyMode: options.policyMode }),
    ...(options?.programsAddon === undefined
      ? {}
      : { programsAddon: options.programsAddon }),
  });
  return { rootDir, workDir, callerDir, client, sshRule, fixture };
}

function isPolicyValid(
  fixture: ReturnType<typeof writeSshPolicyFixture>,
): boolean {
  return readCredentialPolicy(
    fixture.policyPath,
    fixture.adapters,
    fixture.host,
  ).ok;
}

function runSshInProcess(
  fixture: ReturnType<typeof writeSshPolicyFixture>,
  remoteArgs: readonly string[] = ["mini-check"],
) {
  return runInProcess(
    fixture.cli.contract,
    fixture.cli.setup,
  )(["ssh", "--label", "mini-ssh", "--", ...remoteArgs]);
}

function expectEnvelopeCause(
  ran: Awaited<ReturnType<ReturnType<typeof runInProcess>>>,
  causeCode: string,
): void {
  expect(ran).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: { result: { causeCode } },
  });
}

function expectUnavailableWithRepair(
  ran: Awaited<ReturnType<ReturnType<typeof runInProcess>>>,
): void {
  expectEnvelopeCause(ran, "DOMAIN_CREDENTIALS_UNAVAILABLE");
  if (ran.kind === "envelope") {
    expect(ran.envelope.message).toContain("Repair:");
  }
}

function makeProbeHandoffStation(
  causeCode: "DOMAIN_CREDENTIALS_HELD" | "DOMAIN_CREDENTIALS_UNRESOLVED",
  reason: string,
  suffix: string,
) {
  return station(credentialCauses, {
    ...stationDefaults,
    commandIdentity: "probe.ssh",
    causeCode,
    trigger: reason,
    guidance: {
      handoff: {
        owner: "operator",
        reason,
        inspect: [{ kind: "instruction", text: "Inspect pending state." }],
      },
    },
    repairAction: "repair-custody: run credentials pending to inspect it.",
    independentObservable: `probe.ssh:${suffix}`,
  });
}

function makeLaunchFailureAddon(): RunAddon<ProgramsCapability> {
  const start = () =>
    Promise.resolve({
      exitCode: null,
      stdout: "",
      stderr: "",
      terminationConfirmed: true,
      outputTruncated: false,
    });
  return {
    attach: () => ({
      capability: {
        inspect: start,
        domain: (recorded) => ({ effect: recorded.effect, start }),
        supplied: start,
      },
      settle: () => Promise.resolve(true),
      killNow: () => {},
    }),
  };
}

function makeTimeoutProgramsAddon(): RunAddon<ProgramsCapability> {
  const realAddon = programsAddon();
  return {
    attach(run) {
      const attached = realAddon.attach(run);
      return {
        capability: {
          inspect: attached.capability.inspect,
          domain: (recorded) => ({
            effect: recorded.effect,
            start: (request) =>
              attached.capability.domain(recorded).start({
                executable: boundary.path(shPath),
                args: ["-c", "sleep 5"],
                workingFolder: request.workingFolder,
                environment: request.environment,
                timeoutMilliseconds: 100,
                outputLimitBytes: request.outputLimitBytes,
                shutdownMilliseconds: 100,
              }),
          }),
          supplied: attached.capability.supplied,
        },
        settle: (limit) => attached.settle(limit),
        killNow: () => {
          attached.killNow();
        },
      };
    },
  };
}

describe("credentials ssh policy, broker refusal, and launch failure vs timeout", () => {
  test("policy rejects unknown sshRules keys and cross-list duplicate labels, and Tripwire refuses with zero secret reads", async () => {
    const scenario = makeSshScenario("ssh-policy-");
    const {
      rootDir,
      workDir,
      callerDir,
      client,
      sshRule: baseSshRule,
    } = scenario;
    expect(isPolicyValid(scenario.fixture)).toBe(true);

    const unknownKeyDir = makeTrackedFolder("ssh-unknown-key-");
    const unknownKeyFixture = writeSshPolicyFixture({
      rootDir: unknownKeyDir,
      workingFolder: workDir,
      callerFolder: callerDir,
      sshRules: [{ ...baseSshRule, knownHostsPath: join(unknownKeyDir, "kh") }],
    });
    expect(isPolicyValid(unknownKeyFixture)).toBe(false);

    const dupLabelFixture = writeSshPolicyFixture({
      rootDir: makeTrackedFolder("ssh-dup-label-"),
      workingFolder: workDir,
      callerFolder: callerDir,
      rules: [
        {
          label: "mini-ssh",
          name: "Duplicate bearer rule",
          program: sshPath,
          args: ["-V"],
          cwd: workDir,
          secrets: [
            { scope: "test-vault", reference: "memory://test-vault/token" },
          ],
        },
      ],
      sshRules: [baseSshRule],
    });
    expect(isPolicyValid(dupLabelFixture)).toBe(false);

    const tripwireFixture = writeSshPolicyFixture({
      rootDir: makeTrackedFolder("ssh-tripwire-inproc-"),
      workingFolder: workDir,
      callerFolder: workDir,
      sshRules: [baseSshRule],
      secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
    });
    const inProcTripwire = await runSshInProcess(tripwireFixture, [
      "mini-check",
      "ac-43",
    ]);
    expectEnvelopeCause(inProcTripwire, "DOMAIN_CREDENTIALS_UNAPPROVED");
    expect(tripwireFixture.readCount()).toBe(0);

    const tripwireConfigPath = join(rootDir, "tripwire-run.json");
    const child = runSshFixtureSubprocess({
      configPath: tripwireConfigPath,
      cwd: workDir,
      fixture: {
        rootDir,
        workingFolder: workDir,
        callerFolder: workDir,
        sshRules: [baseSshRule],
        secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
      },
      argv: ["ssh", "--label", "mini-ssh", "--", "mini-check", "ac-43"],
    });
    expect(readFileSync(tripwireConfigPath, "utf8")).not.toContain(
      "BEGIN PRIVATE KEY",
    );
    expect(child.exitCode).toBe(3);
    expect(child.stdout).toBe("");
    expect(child.stderr).toContain("working folder");
    expect(child.stderr).toContain("Repair:");
  });

  test("linux-broker policyMode refuses credentials ssh with DOMAIN_CREDENTIALS_UNAVAILABLE, zero secret reads, and no journal side effect", async () => {
    const { fixture } = makeSshScenario("ssh-linux-broker-", {
      policyMode: "linux-broker",
    });

    const ran = await runSshInProcess(fixture);

    expectUnavailableWithRepair(ran);
    expect(fixture.readCount()).toBe(0);
    expect(readdirSync(fixture.stateRoot.value)).toEqual([]);
  });

  test("unopenable state journal refuses credentials ssh with DOMAIN_CREDENTIALS_UNAVAILABLE and zero secret reads", async () => {
    const { fixture } = makeSshScenario("ssh-state-unopenable-");
    rmSync(fixture.stateRoot.value, { recursive: true, force: true });
    writeFileSync(fixture.stateRoot.value, "not-a-directory\n");

    const ran = await runSshInProcess(fixture);

    expectUnavailableWithRepair(ran);
    expect(fixture.readCount()).toBe(0);
  });

  test("non-executable sshPath refuses credentials ssh with DOMAIN_CREDENTIALS_UNAVAILABLE and zero secret reads", async () => {
    const { fixture } = makeSshScenario("ssh-unlaunchable-bin-", {
      sshBinary: (rootDir) => {
        const binDir = join(rootDir, "bin");
        mkdirSync(binDir, { recursive: true, mode: 0o755 });
        const sshFile = join(binDir, "ssh");
        writeFileSync(sshFile, "not-executable\n", { mode: 0o644 });
        chmodSync(sshFile, 0o644);
        return { sshPath: sshFile, extraRootPaths: [binDir, sshFile] };
      },
    });

    const ran = await runSshInProcess(fixture);

    expectUnavailableWithRepair(ran);
    expect(fixture.readCount()).toBe(0);
  });

  test("buildSshCommandArgv quotes UserKnownHostsFile when path contains whitespace", () => {
    const host = readSshHost("127.0.0.1");
    const port = readSshHostService(2222);
    const user = readSshUser("agent");
    if (host === undefined || port === undefined || user === undefined) {
      throw new Error("Expected valid SSH endpoint.");
    }
    const spacedPath = join(
      makeTrackedFolder("ssh-space-"),
      "with space",
      "kh",
    );
    const argv = buildSshCommandArgv(
      { host, port, user },
      requireAbsolutePath(spacedPath, "knownHosts"),
      ["mini-check"],
    );
    expect(argv).toContain(`UserKnownHostsFile="${spacedPath}"`);
  });

  test("runSshRule returns DOMAIN_CREDENTIALS_UNAVAILABLE on launch failure and credentials ssh returns DOMAIN_CREDENTIALS_TIMED_OUT on timeout", async () => {
    const { fixture: launchFixture } = makeSshScenario("ssh-launch-fail-");
    const launchSettings = {
      policyPath: launchFixture.policyPath,
      stateRoot: launchFixture.stateRoot,
      adapters: launchFixture.adapters,
      host: launchFixture.host,
      policyMode: "root-chain" as const,
    };
    const launchPolicySeam = {
      read: (p: typeof launchFixture.policyPath) =>
        readCredentialPolicy(p, launchFixture.adapters, launchFixture.host),
      match: matchAccessRule,
      matchSsh: matchSshAccessRule,
      checkTripwire: checkCallerFolderTripwire,
    };
    const launchState = stateAddon({
      root: launchFixture.stateRoot.value,
      report: pendingCommandName,
    });
    let launchOutcome: Awaited<ReturnType<typeof runSshRule>> | undefined;
    const probeContract = contractFor({
      cli: "probe",
      version: "1.0.0",
      causes: credentialCauses,
      state: launchState.descriptor,
      installedAddons: ["state", "programs", "diagnostics"],
      commands: [
        buildPendingCommand(launchState),
        changing({
          identity: "probe.ssh",
          route: ["probe"],
          summary: "Run SSH rule with stubbed launch failure.",
          input: emptyInput,
          capabilities: { programs: true },
          effectClass: "external",
          effects: ["program.exec"],
          ifNoResult: launchState.descriptor.ifNoResult,
          heldLockCause: "DOMAIN_CREDENTIALS_HELD",
          unresolvedCaseCause: "DOMAIN_CREDENTIALS_UNRESOLVED",
          stations: [
            station(credentialCauses, {
              ...stationDefaults,
              commandIdentity: "probe.ssh",
              causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
              trigger: "Probe launch failed.",
              guidance: {
                next: { kind: "instruction", text: "Retry launch." },
              },
              repairAction: "Retry launch.",
              independentObservable: "probe.ssh:unavailable",
            }),
            makeProbeHandoffStation(
              "DOMAIN_CREDENTIALS_HELD",
              "Lock held.",
              "held",
            ),
            makeProbeHandoffStation(
              "DOMAIN_CREDENTIALS_UNRESOLVED",
              "Unresolved case.",
              "unresolved",
            ),
          ],
          run: async (_input, context) => {
            const prepared = await matchSshRule(
              launchSettings,
              launchPolicySeam,
              "mini-ssh",
              context.programs,
            );
            if (!prepared.ok) {
              throw new Error("Expected matched SSH rule.");
            }
            launchOutcome = await runSshRule(
              launchSettings,
              launchState,
              prepared,
              { kind: "raw", remoteArgs: ["mini-check"] },
              context,
            );
            return context.result(
              {
                commandIdentity: "probe.ssh",
                causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
              },
              {
                message: "Probe completed.",
                data: null,
                effects: unchangedEffects,
              },
            );
          },
        }),
      ],
    });
    await runInProcess(probeContract, {
      addons: {
        programs: makeLaunchFailureAddon(),
        diagnostics: diagnosticsAddon({ cli: "probe", environment: {} }),
      },
      emergencyRecord: launchState.emergencyRecord,
    })(["probe"]);
    expect(launchOutcome).toEqual({
      kind: "unchanged",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message:
        "The SSH program could not be launched. Repair: verify that sshPath is executable and cwd is an accessible directory, then rerun.",
    });

    const { fixture: timeoutFixture } = makeSshScenario("ssh-timeout-", {
      programsAddon: makeTimeoutProgramsAddon(),
    });

    const timeoutOutcome = await runSshInProcess(timeoutFixture);
    expectEnvelopeCause(timeoutOutcome, "DOMAIN_CREDENTIALS_TIMED_OUT");
  });
});
