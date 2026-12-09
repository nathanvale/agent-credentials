import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeReleaseScopeSettings,
  makeReleaseSecretReference,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { compileTestBinary } from "../support/launch-shim-fixtures.ts";
import {
  makeSshStreamScenario,
  minimalPath,
  sshdPath,
  sshLabel,
  writeStandInSsh,
} from "../support/ssh-git-fixtures.ts";
import { runAsyncCommand } from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const pgrepPath = join("/", "usr", "bin", "pgrep");
const shimShellPath =
  process.platform === "darwin"
    ? join("/", "bin", "zsh")
    : join("/", "usr", "bin", "dash");
const cleanupDirs: string[] = [];
const cleanupPids: number[] = [];

afterEach(() => {
  for (const pid of cleanupPids.splice(0)) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      continue;
    }
  }
  for (const dir of cleanupDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeTrackedFolder(prefix: string): string {
  const rootDir = testFolder(prefix);
  cleanupDirs.push(rootDir);
  return rootDir;
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

describe("spec 5 check 4: credentials ssh timeout cleanup and Launch shim", () => {
  test("a SIGTERM-ignoring stand-in ssh program is stopped after timeoutMs, its signing socket folder is gone within 500 ms of exit, and no child is left running", async () => {
    const rootDir = makeTrackedFolder("ssh-timeout-");
    const pidFile = join(rootDir, "stand-in.pid");
    const standIn = writeStandInSsh(rootDir, [
      "trap '' TERM",
      `echo $$ > '${pidFile}'`,
      "sleep 30",
    ]);
    const scenario = await makeSshStreamScenario(rootDir, {
      sshd: false,
      ruleChanges: { sshPath: standIn.sshPath, timeoutMs: 1_000 },
      extraRootPaths: standIn.extraRootPaths,
    });

    const started = performance.now();
    const ran = await scenario.run("timeout", [
      "ssh",
      "--label",
      sshLabel,
      "--",
      "hang",
    ]);
    const exited = performance.now();
    const elapsed = exited - started;
    const leftover = scenario.leftoverSocketFolders();
    const cleanupMilliseconds = performance.now() - exited;

    expect(leftover).toEqual([]);
    expect(cleanupMilliseconds).toBeLessThanOrEqual(500);
    expect(ran.exitCode).not.toBe(0);
    expect(ran.stdout.length).toBe(0);
    expect(ran.stderr).toContain("timed out");
    expect(ran.readCount).toBe(1);
    expect(elapsed).toBeGreaterThanOrEqual(1_000);
    expect(elapsed).toBeLessThan(10_000);

    const standInPid = Number.parseInt(readFileSync(pidFile, "utf8"), 10);
    expect(Number.isSafeInteger(standInPid) && standInPid > 1).toBe(true);
    expect(isProcessAlive(standInPid)).toBe(false);
    const group = await runAsyncCommand(
      [pgrepPath, "-g", String(standInPid)],
      {},
    );
    expect(group.stdout).toBe("");
    expect(group.exitCode).toBe(1);
  }, 30_000);

  test("--git forwards GIT_PROTOCOL to the ssh program only for an exact version value and only with SendEnv", async () => {
    const rootDir = makeTrackedFolder("ssh-git-protocol-");
    const standIn = writeStandInSsh(rootDir, [
      `printf '%s\\n' "GIT_PROTOCOL=\${GIT_PROTOCOL-unset}" "$@"`,
    ]);
    const outputs: string[] = [];
    for (const [name, value] of [
      ["exact", "version=2"],
      ["hostile", "version=2:exec=id"],
    ] as const) {
      const scenario = await makeSshStreamScenario(rootDir, {
        sshd: false,
        ruleChanges: { sshPath: standIn.sshPath },
        extraRootPaths: standIn.extraRootPaths,
        hostEnvironment: { GIT_PROTOCOL: value },
      });
      const ran = await scenario.run(name, [
        "ssh",
        "--label",
        sshLabel,
        "--git",
        "--",
        "-o",
        "SendEnv=GIT_PROTOCOL",
        "-6",
        "127.0.0.1",
        "git-upload-pack 'repo.git'",
      ]);
      expect(ran.exitCode).toBe(0);
      expect(ran.stderr).toBe("");
      outputs.push(ran.stdout.toString());
    }

    const exactLines = outputs[0]?.split("\n") ?? [];
    expect(exactLines[0]).toBe("GIT_PROTOCOL=version=2");
    expect(exactLines.slice(-9, -3)).toEqual([
      "-6",
      "-o",
      "SendEnv=GIT_PROTOCOL",
      "-p",
      "2222",
      "--",
    ]);
    expect(exactLines.at(-3)).toMatch(/^[^@]+@127\.0\.0\.1$/);
    expect(exactLines.slice(-2)).toEqual(["git-upload-pack 'repo.git'", ""]);
    expect(outputs[1]?.split("\n")[0]).toBe("GIT_PROTOCOL=unset");
    expect(outputs[1]).not.toContain("exec=id");
  }, 30_000);

  test.if(existsSync(sshdPath) && existsSync(shimShellPath))(
    "compiled binary through the Launch shim runs credentials ssh from a caller folder with poisoned .env and bunfig.toml, runs no preload, and writes only the remote bytes",
    async () => {
      const rootDir = makeTrackedFolder("ssh-shim-");
      const scenario = await makeSshStreamScenario(rootDir, {
        sshd: true,
      });
      if (scenario.sshdPid !== undefined) cleanupPids.push(scenario.sshdPid);

      const markerPath = join(rootDir, "evil-preload-marker");
      writeFileSync(
        join(scenario.callerDir, "evil-preload.ts"),
        `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(markerPath)}, "preloaded");\n`,
      );
      writeFileSync(
        join(scenario.callerDir, "bunfig.toml"),
        'preload = ["./evil-preload.ts"]\n',
      );
      writeFileSync(
        join(scenario.callerDir, ".env"),
        `POISON_ENV_LOADED=1\nSSH_AUTH_SOCK=${join("/", "tmp", "evil")}\n`,
      );

      const tokenPath = join(rootDir, "sa-token");
      writeFileSync(tokenPath, "ops_fixture_ssh_shim_token\n", { mode: 0o600 });
      const opDouble = writeOpDouble(rootDir, {
        recordFile: join(rootDir, "op-record.jsonl"),
        secretValue: scenario.privateKeyPem.trimEnd(),
      });
      const policyPath = writePolicyFile(
        join(rootDir, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "fixture-scope": makeReleaseScopeSettings("service-account", {
              vaultId: makeFixtureId("a"),
              tokenPath,
              account: "acct-ssh-shim-fixture",
            }),
          },
          rules: [],
          sshRules: [
            {
              ...scenario.sshRule,
              scope: "fixture-scope",
              reference: makeReleaseSecretReference("service-account", {
                vaultChar: "a",
                itemChar: "b",
              }),
            },
          ],
        },
      );
      const binaryPath = join(rootDir, "credentials-test");
      const compiled = compileTestBinary({
        cwd: rootDir,
        outfile: binaryPath,
        policyPath,
        stateRoot: join(rootDir, "compiled-state"),
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
      });
      expect(compiled.exitCode).toBe(0);
      const shimPath = join(rootDir, "credentials");
      writeFileSync(
        shimPath,
        buildLaunchShim(
          requireAbsolutePath(binaryPath, "binaryPath"),
          process.platform === "darwin" ? "darwin" : "linux",
        ),
        { mode: 0o700 },
      );
      chmodSync(shimPath, 0o700);
      mkdirSync(join(rootDir, "compiled-state"), {
        recursive: true,
        mode: 0o700,
      });

      const ran = await runAsyncCommand(
        [shimPath, "ssh", "--label", sshLabel, "--", "mini-check", "shim"],
        {
          cwd: scenario.callerDir,
          env: {
            PATH: minimalPath,
            SSH_AUTH_SOCK: join("/", "tmp", "evil"),
            BUN_OPTIONS: `--preload ${join(scenario.callerDir, "evil-preload.ts")}`,
          },
        },
      );

      expect(ran.stderr).toBe("");
      expect(ran.exitCode).toBe(0);
      expect(ran.stdout).toBe("GATE_OK mini-check shim\n");
      expect(existsSync(markerPath)).toBe(false);
      expect(ran.stdout).not.toContain("POISON_ENV_LOADED");
      expect(ran.stdout).not.toContain("PRIVATE KEY");
    },
    90_000,
  );
});
