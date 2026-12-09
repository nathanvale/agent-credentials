import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { git } from "../support/git-fixture.ts";
import { minimalPath } from "../support/live-playground-fixtures.ts";
import {
  commitFixtureFile,
  makeBareRepository,
  makeBinaryBytes,
  makeSshStreamScenario,
  matchesSentBytes,
  readPrivateKeySeedTail,
  secretReference,
  sha256Of,
  sshdPath,
  sshLabel,
  writeGitSshWrapper,
} from "../support/ssh-git-fixtures.ts";
import { runAsyncCommand } from "../support/ssh-loopback-fixtures.ts";
import { writeSshFixtureRun } from "../support/ssh-loopback-runner.ts";
import { testFolder } from "../support/test-folder.ts";

const nullDevice = join("/", "dev", "null");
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

async function startScenario(prefix: string) {
  const rootDir = testFolder(prefix);
  cleanupDirs.push(rootDir);
  const scenario = await makeSshStreamScenario(rootDir, { sshd: true });
  if (scenario.sshdPid !== undefined) cleanupPids.push(scenario.sshdPid);
  return scenario;
}

const sshArgv = (...remoteArgs: string[]): string[] => [
  "ssh",
  "--label",
  sshLabel,
  "--",
  ...remoteArgs,
];

const gitArgv = (...gitArgs: string[]): string[] => [
  "ssh",
  "--label",
  sshLabel,
  "--git",
  "--",
  ...gitArgs,
];

describe("spec 5 check 4: credentials ssh streaming and --git", () => {
  test.if(existsSync(sshdPath))(
    "empty output gives 0 stdout bytes and exit 0, exit 7 passes through with exact stdout and stderr, and each run reads the key once and exits by itself",
    async () => {
      const scenario = await startScenario("ssh-stream-exit-");

      const empty = await scenario.run("empty", sshArgv("empty"));
      expect(empty.exitCode).toBe(0);
      expect(empty.stdout.length).toBe(0);
      expect(empty.stderr).toBe("");
      expect(empty.readCount).toBe(1);

      const exit7 = await scenario.run("exit-7", sshArgv("exit-7"));
      expect(exit7.exitCode).toBe(7);
      expect(exit7.stdout.toString()).toBe("FAIL_7\n");
      expect(exit7.stderr).toBe("ERR_7\n");
      expect(exit7.readCount).toBe(1);
      expect(scenario.leftoverSocketFolders()).toEqual([]);
    },
    30_000,
  );

  test.if(existsSync(sshdPath))(
    "more than 64 KiB of binary stdin returns byte-identical stdout with length and SHA-256 parity, a planted trailing newline byte fails the same comparison, and no private key seed bytes appear",
    async () => {
      const scenario = await startScenario("ssh-stream-bytes-");
      const sent = makeBinaryBytes(96 * 1024 + 3);
      expect(sent.length).toBeGreaterThan(80 * 1024);
      for (const edgeByte of [0x00, 0xff, 0x0a, 0x0d]) {
        expect(sent.includes(edgeByte)).toBe(true);
      }
      expect(Buffer.from(sent.toString("utf8"), "utf8").equals(sent)).toBe(
        false,
      );

      const echoed = await scenario.run(
        "echo-bytes",
        sshArgv("echo-bytes"),
        sent,
      );
      const planted = await scenario.run(
        "echo-bytes-then-newline",
        sshArgv("echo-bytes-then-newline"),
        sent,
      );

      expect(echoed.exitCode).toBe(0);
      expect(echoed.stderr).toBe("");
      expect(echoed.stdout.length).toBe(sent.length);
      expect(matchesSentBytes(echoed.stdout, sent)).toBe(true);
      expect(echoed.stdout.equals(sent)).toBe(true);

      expect(planted.exitCode).toBe(0);
      expect(planted.stdout.length).toBe(sent.length + 1);
      expect(planted.stdout.subarray(0, sent.length).equals(sent)).toBe(true);
      expect(planted.stdout.at(-1)).toBe(0x0a);
      expect(sha256Of(planted.stdout)).not.toBe(sha256Of(sent));
      expect(matchesSentBytes(planted.stdout, sent)).toBe(false);

      const seedTail = readPrivateKeySeedTail(scenario.privateKeyPem);
      expect(scenario.privateKeyPem).toContain(seedTail);
      for (const ran of [echoed, planted]) {
        expect(ran.stdout.includes(seedTail)).toBe(false);
        expect(ran.stderr).not.toContain(seedTail);
      }
    },
    30_000,
  );

  test.if(existsSync(sshdPath))(
    "4 concurrent credentials ssh calls all exit 0 with exact stdout, 0 DOMAIN_CREDENTIALS_HELD, and 0 leftover signing socket folders",
    async () => {
      const scenario = await startScenario("ssh-stream-concurrent-");

      const runs = await Promise.all(
        [1, 2, 3, 4].map((call) =>
          scenario.run(
            `concurrent-${String(call)}`,
            sshArgv("call", String(call)),
          ),
        ),
      );

      expect(runs.map((run) => run.exitCode)).toEqual([0, 0, 0, 0]);
      expect(runs.map((run) => run.stdout.toString())).toEqual([
        "GATE_OK call 1\n",
        "GATE_OK call 2\n",
        "GATE_OK call 3\n",
        "GATE_OK call 4\n",
      ]);
      expect(runs.map((run) => run.stderr)).toEqual(["", "", "", ""]);
      expect(
        runs.filter((run) => run.stderr.includes("DOMAIN_CREDENTIALS_HELD")),
      ).toHaveLength(0);
      expect(runs.map((run) => run.readCount)).toEqual([1, 1, 1, 1]);
      expect(scenario.leftoverSocketFolders()).toEqual([]);
    },
    60_000,
  );

  test.if(existsSync(sshdPath))(
    "real git clone over ssh://host:port and git fetch in scp form through GIT_SSH_COMMAND fetch the exact commits",
    async () => {
      const scenario = await startScenario("ssh-git-fetch-");
      const served = makeBareRepository(scenario.rootDir);
      const run = writeSshFixtureRun(scenario.fixtureRun("git", gitArgv()));
      const wrapper = writeGitSshWrapper(scenario.rootDir, run.command);
      const cloneParent = join(scenario.rootDir, "clones");
      mkdirSync(cloneParent, { recursive: true, mode: 0o700 });
      const gitEnv = {
        PATH: minimalPath,
        HOME: cloneParent,
        TMPDIR: scenario.socketRoot,
        GIT_CONFIG_GLOBAL: nullDevice,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_TERMINAL_PROMPT: "0",
        GIT_OPTIONAL_LOCKS: "0",
        GIT_NO_LAZY_FETCH: "1",
        GIT_NO_REPLACE_OBJECTS: "1",
        GIT_SSH_VARIANT: "ssh",
        GIT_SSH_COMMAND: wrapper,
        SSH_LOOPBACK_TEST_SECRETS: JSON.stringify({
          [secretReference]: scenario.privateKeyPem,
        }),
      };
      const target = `${scenario.user}@127.0.0.1`;

      const cloned = await runAsyncCommand(
        [
          "git",
          "clone",
          "--quiet",
          `ssh://${target}:${String(scenario.port)}${served.bareRepo}`,
          "cloned",
        ],
        { cwd: cloneParent, env: gitEnv },
      );
      expect(cloned.stderr).toBe("");
      expect(cloned.exitCode).toBe(0);
      const cloneDir = join(cloneParent, "cloned");
      expect(git(cloneDir, "rev-parse", "HEAD")).toBe(served.commitSha);

      const secondSha = commitFixtureFile(served.sourceRepo, "second");
      git(served.sourceRepo, "push", "--quiet", served.bareRepo, "main");
      const fetched = await runAsyncCommand(
        ["git", "fetch", "--quiet", `${target}:${served.bareRepo}`, "main"],
        { cwd: cloneDir, env: gitEnv },
      );
      expect(fetched.stderr).toBe("");
      expect(fetched.exitCode).toBe(0);
      expect(git(cloneDir, "rev-parse", "FETCH_HEAD")).toBe(secondSha);
      expect(secondSha).not.toBe(served.commitSha);
      expect(scenario.leftoverSocketFolders()).toEqual([]);
    },
    60_000,
  );

  test.if(existsSync(sshdPath))(
    "scp-form --git invocation without -p reaches git-upload-pack on the pinned port and advertises the served commit",
    async () => {
      const scenario = await startScenario("ssh-git-scp-");
      const served = makeBareRepository(scenario.rootDir);

      const advertised = await scenario.run(
        "scp-form",
        gitArgv(
          `${scenario.user}@127.0.0.1`,
          `git-upload-pack '${served.bareRepo}'`,
        ),
        Buffer.from("0000"),
      );

      expect(advertised.stderr).toBe("");
      expect(advertised.exitCode).toBe(0);
      expect(advertised.stdout.toString("latin1")).toContain(served.commitSha);
      expect(advertised.readCount).toBe(1);
    },
    30_000,
  );

  test("--git -G probe exits 0 with 0 stdout bytes, 0 stderr bytes, 0 secret reads, and no signing socket folder", async () => {
    const rootDir = testFolder("ssh-git-probe-");
    cleanupDirs.push(rootDir);
    const scenario = await makeSshStreamScenario(rootDir, { sshd: false });

    const probe = await scenario.run("probe", gitArgv("-G", "127.0.0.1"));

    expect(probe.exitCode).toBe(0);
    expect(probe.stdout.length).toBe(0);
    expect(probe.stderr).toBe("");
    expect(probe.readCount).toBe(0);
    expect(scenario.leftoverSocketFolders()).toEqual([]);

    const refused = await scenario.run(
      "probe-refused",
      gitArgv("-G", "127.0.0.2"),
    );
    expect(refused.exitCode).not.toBe(0);
    expect(refused.stdout.length).toBe(0);
    expect(refused.stderr).toContain("Repair:");
    expect(refused.readCount).toBe(0);
    expect(readFileSync(join(rootDir, "probe-run.json"), "utf8")).not.toContain(
      "PRIVATE KEY",
    );
  }, 30_000);
});
