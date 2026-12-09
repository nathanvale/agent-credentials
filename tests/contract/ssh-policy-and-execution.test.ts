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
import { matchSshRule, runSshRule } from "../../src/ssh/ssh-run.ts";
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
  while (cleanupDirs.length > 0) {
    const dir = cleanupDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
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
  },
) {
  const rootDir = makeTrackedFolder(prefix);
  const workDir = join(rootDir, "work");
  const callerDir = join(rootDir, "caller");
  mkdirSync(workDir, { recursive: true, mode: 0o700 });
  mkdirSync(callerDir, { recursive: true, mode: 0o700 });
  const goodHost = generateEd25519Pair();
  const client = generateEd25519Pair();
  const fixture = writeSshPolicyFixture({
    rootDir,
    workingFolder: workDir,
    callerFolder: callerDir,
    sshRules: [makeBaseSshRule(goodHost.hostKey.value, workDir)],
    secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
    ...(options?.policyMode === undefined
      ? {}
      : { policyMode: options.policyMode }),
    ...(options?.programsAddon === undefined
      ? {}
      : { programsAddon: options.programsAddon }),
  });
  return { rootDir, workDir, callerDir, fixture };
}

function expectUnavailableWithRepair(
  ran: Awaited<ReturnType<ReturnType<typeof runInProcess>>>,
): void {
  expect(ran).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: {
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      },
    },
  });
  if (ran.kind === "envelope") {
    expect(ran.envelope.message).toContain("Repair:");
  }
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
    attach() {
      return {
        capability: {
          inspect: start,
          domain: (recorded) => ({ effect: recorded.effect, start }),
          supplied: start,
        },
        settle: () => Promise.resolve(true),
        killNow: () => {},
      };
    },
  };
}

function makeTimeoutProgramsAddon(): RunAddon<ProgramsCapability> {
  const realAddon = programsAddon();
  return {
    attach(run) {
      const attached = realAddon.attach(run);
      const capability: ProgramsCapability = {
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
      };
      return {
        capability,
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
    const rootDir = makeTrackedFolder("ssh-policy-");
    const workDir = join(rootDir, "work");
    const callerDir = join(rootDir, "caller");
    mkdirSync(workDir, { recursive: true, mode: 0o700 });
    mkdirSync(callerDir, { recursive: true, mode: 0o700 });
    const goodHost = generateEd25519Pair();
    const client = generateEd25519Pair();

    const baseSshRule = makeBaseSshRule(goodHost.hostKey.value, workDir);

    const validFixture = writeSshPolicyFixture({
      rootDir,
      workingFolder: workDir,
      callerFolder: callerDir,
      sshRules: [baseSshRule],
    });
    expect(
      readCredentialPolicy(
        validFixture.policyPath,
        validFixture.adapters,
        validFixture.host,
      ).ok,
    ).toBe(true);

    const unknownKeyDir = makeTrackedFolder("ssh-unknown-key-");
    const unknownKeyFixture = writeSshPolicyFixture({
      rootDir: unknownKeyDir,
      workingFolder: workDir,
      callerFolder: callerDir,
      sshRules: [{ ...baseSshRule, knownHostsPath: join(unknownKeyDir, "kh") }],
    });
    expect(
      readCredentialPolicy(
        unknownKeyFixture.policyPath,
        unknownKeyFixture.adapters,
        unknownKeyFixture.host,
      ).ok,
    ).toBe(false);

    const dupLabelFixture = writeSshPolicyFixture({
      rootDir: makeTrackedFolder("ssh-dup-label-"),
      workingFolder: workDir,
      callerFolder: callerDir,
      rules: [
        {
          label: "mini-ssh",
          name: "Duplicate bearer rule",
          scope: "test-vault",
          reference: "memory://test-vault/token",
          program: sshPath,
          args: ["-V"],
          cwd: workDir,
        },
      ],
      sshRules: [baseSshRule],
    });
    expect(
      readCredentialPolicy(
        dupLabelFixture.policyPath,
        dupLabelFixture.adapters,
        dupLabelFixture.host,
      ).ok,
    ).toBe(false);

    const tripwireFixture = writeSshPolicyFixture({
      rootDir: makeTrackedFolder("ssh-tripwire-inproc-"),
      workingFolder: workDir,
      callerFolder: workDir,
      sshRules: [baseSshRule],
      secrets: { "memory://test-vault/ssh-key": client.privateKeyPem },
    });
    const inProcTripwire = await runInProcess(
      tripwireFixture.cli.contract,
      tripwireFixture.cli.setup,
    )(["ssh", "--label", "mini-ssh", "--", "mini-check", "ac-43"]);
    expect(inProcTripwire).toMatchObject({
      kind: "envelope",
      exitCode: 3,
      envelope: {
        result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" },
      },
    });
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

    const ran = await runInProcess(
      fixture.cli.contract,
      fixture.cli.setup,
    )(["ssh", "--label", "mini-ssh", "--", "mini-check"]);

    expectUnavailableWithRepair(ran);
    expect(fixture.readCount()).toBe(0);
    expect(readdirSync(fixture.stateRoot.value)).toEqual([]);
  });

  test("unopenable state journal refuses credentials ssh with DOMAIN_CREDENTIALS_UNAVAILABLE and zero secret reads", async () => {
    const { fixture } = makeSshScenario("ssh-state-unopenable-");
    rmSync(fixture.stateRoot.value, { recursive: true, force: true });
    writeFileSync(fixture.stateRoot.value, "not-a-directory\n");

    const ran = await runInProcess(
      fixture.cli.contract,
      fixture.cli.setup,
    )(["ssh", "--label", "mini-ssh", "--", "mini-check"]);

    expectUnavailableWithRepair(ran);
    expect(fixture.readCount()).toBe(0);
  });

  test("unlaunchable workingFolder refuses credentials ssh with DOMAIN_CREDENTIALS_UNAVAILABLE and zero secret reads", async () => {
    const { workDir, fixture } = makeSshScenario("ssh-unlaunchable-cwd-");
    chmodSync(workDir, 0o000);
    try {
      const ran = await runInProcess(
        fixture.cli.contract,
        fixture.cli.setup,
      )(["ssh", "--label", "mini-ssh", "--", "mini-check"]);

      expectUnavailableWithRepair(ran);
      expect(fixture.readCount()).toBe(0);
    } finally {
      chmodSync(workDir, 0o700);
    }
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
      read: (policyPath: typeof launchFixture.policyPath) =>
        readCredentialPolicy(
          policyPath,
          launchFixture.adapters,
          launchFixture.host,
        ),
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
            station(credentialCauses, {
              ...stationDefaults,
              commandIdentity: "probe.ssh",
              causeCode: "DOMAIN_CREDENTIALS_HELD",
              trigger: "Lock held.",
              guidance: {
                handoff: {
                  owner: "operator",
                  reason: "Lock held.",
                  inspect: [
                    { kind: "instruction", text: "Inspect pending state." },
                  ],
                },
              },
              repairAction: "none",
              independentObservable: "probe.ssh:held",
            }),
            station(credentialCauses, {
              ...stationDefaults,
              commandIdentity: "probe.ssh",
              causeCode: "DOMAIN_CREDENTIALS_UNRESOLVED",
              trigger: "Unresolved case.",
              guidance: {
                handoff: {
                  owner: "operator",
                  reason: "Unresolved case.",
                  inspect: [
                    { kind: "instruction", text: "Inspect pending state." },
                  ],
                },
              },
              repairAction: "none",
              independentObservable: "probe.ssh:unresolved",
            }),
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
              ["mini-check"],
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

    const timeoutOutcome = await runInProcess(
      timeoutFixture.cli.contract,
      timeoutFixture.cli.setup,
    )(["ssh", "--label", "mini-ssh", "--", "mini-check"]);
    expect(timeoutOutcome).toMatchObject({
      kind: "envelope",
      exitCode: 3,
      envelope: {
        result: { causeCode: "DOMAIN_CREDENTIALS_TIMED_OUT" },
      },
    });
  });
});
