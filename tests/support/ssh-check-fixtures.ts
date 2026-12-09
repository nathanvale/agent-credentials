import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  boundary,
  type ProgramsCapability,
  type RunAddon,
  runInProcess,
} from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  generateEd25519Pair,
  writeSshPolicyFixture,
} from "./ssh-loopback-fixtures.ts";

const truePath = join("/", "usr", "bin", "true");
const keyReference = "memory://test-vault/ssh-key";

type FixtureOverrides = {
  readonly sshRule?: Record<string, unknown>;
  readonly rules?: readonly Record<string, unknown>[];
  readonly secrets?: Readonly<Record<string, string>>;
  readonly programsAddon?: RunAddon<ProgramsCapability>;
  readonly plantSshBinary?: number;
  readonly trustAnchor?: boolean;
};

export function makeSshCheckFixture(
  rootDir: string,
  overrides: FixtureOverrides = {},
) {
  const workDir = join(rootDir, "work");
  const callerDir = join(rootDir, "caller");
  const binDir = join(rootDir, "bin");
  const plantedSsh = join(binDir, "ssh");
  const trustAnchorFile = join(rootDir, "etc", "trust-anchor.json");
  for (const dir of [workDir, callerDir]) mkdirSync(dir, { mode: 0o700 });
  mkdirSync(binDir, { mode: 0o755 });
  if (overrides.plantSshBinary !== undefined) {
    writeFileSync(plantedSsh, "#!/bin/sh\nexit 0\n");
    chmodSync(plantedSsh, overrides.plantSshBinary);
  }
  const client = generateEd25519Pair();
  const fixture = writeSshPolicyFixture({
    rootDir,
    workingFolder: workDir,
    callerFolder: callerDir,
    platform: "darwin",
    extraRootPaths: [binDir, plantedSsh, trustAnchorFile],
    rules: overrides.rules ?? [],
    sshRules: [
      {
        label: "mini-ssh",
        scope: "test-vault",
        reference: keyReference,
        host: "127.0.0.1",
        port: 2222,
        user: "agent",
        hostKey: generateEd25519Pair().hostKey.value,
        cwd: workDir,
        timeoutMs: 15_000,
        ...(overrides.plantSshBinary === undefined
          ? {}
          : { sshPath: plantedSsh }),
        ...overrides.sshRule,
      },
    ],
    secrets: overrides.secrets ?? { [keyReference]: client.privateKeyPem },
    ...(overrides.programsAddon === undefined
      ? {}
      : { programsAddon: overrides.programsAddon }),
  });
  if (overrides.trustAnchor === true) {
    writeFileSync(
      trustAnchorFile,
      `${JSON.stringify({
        kind: "local-macos",
        policyPath: fixture.policyPath.value,
        stateRoot: fixture.stateRoot.value,
        opPath: truePath,
      })}\n`,
      { mode: 0o644 },
    );
    chmodSync(trustAnchorFile, 0o644);
  }
  return {
    ...fixture,
    rootDir,
    workDir,
    trustAnchorPath: requireAbsolutePath(trustAnchorFile, "trustAnchorPath"),
    run: (argv: readonly string[]) =>
      runInProcess(fixture.cli.contract, fixture.cli.setup)(argv),
  };
}

export function makeRecordingProgramsAddon(
  seen: string[][],
): RunAddon<ProgramsCapability> {
  const real = programsAddon();
  return {
    attach(run) {
      const attached = real.attach(run);
      return {
        capability: {
          inspect: attached.capability.inspect,
          supplied: attached.capability.supplied,
          domain: (recorded) => ({
            effect: recorded.effect,
            start: (request) => {
              seen.push([...request.args]);
              return attached.capability.domain(recorded).start({
                executable: boundary.path(truePath),
                args: [],
                workingFolder: request.workingFolder,
                environment: request.environment,
                timeoutMilliseconds: 5_000,
                outputLimitBytes: request.outputLimitBytes,
                shutdownMilliseconds: 100,
              });
            },
          }),
        },
        settle: (limit) => attached.settle(limit),
        killNow: () => {
          attached.killNow();
        },
      };
    },
  };
}
