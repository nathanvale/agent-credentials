import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import {
  readSshHost,
  readSshHostService,
  readSshUser,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  buildGitEnvironment,
  buildGitSshOptions,
  readSshInvocation,
} from "../../src/ssh/ssh-git.ts";
import { buildSshCommandArgv } from "../../src/ssh/ssh-run.ts";
import {
  generateEd25519Pair,
  writeSshPolicyFixture,
} from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const cleanupDirs: string[] = [];

afterEach(() => {
  for (const dir of cleanupDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function endpoint(portRaw: number) {
  const host = readSshHost("127.0.0.1");
  const port = readSshHostService(portRaw);
  const user = readSshUser("agent");
  if (host === undefined || port === undefined || user === undefined) {
    throw new Error("Expected valid SSH host, port, and user.");
  }
  return { host, port, user };
}

const uploadPack = "git-upload-pack '/srv/git/repo.git'";

function readGit(tokens: readonly string[], portRaw = 2222) {
  return readSshInvocation(true, tokens, endpoint(portRaw));
}

function makeInProcessFixture() {
  const rootDir = testFolder("ssh-git-refusal-");
  cleanupDirs.push(rootDir);
  const workDir = join(rootDir, "work");
  const callerDir = join(rootDir, "caller");
  mkdirSync(workDir, { recursive: true, mode: 0o700 });
  mkdirSync(callerDir, { recursive: true, mode: 0o700 });
  const reference = "memory://test-vault/ssh-key";
  return writeSshPolicyFixture({
    rootDir,
    workingFolder: workDir,
    callerFolder: callerDir,
    sshRules: [
      {
        label: "git-ssh",
        scope: "test-vault",
        reference,
        host: "127.0.0.1",
        port: 2222,
        user: "agent",
        hostKey: generateEd25519Pair().hostKey.value,
        cwd: workDir,
        timeoutMs: 15_000,
      },
    ],
    secrets: { [reference]: generateEd25519Pair().privateKeyPem },
  });
}

describe("spec 5 check 4: --git grammar", () => {
  test("without --git every argument passes through as a raw remote argument", () => {
    expect(
      readSshInvocation(false, ["-G", "anything", "sh -c id"], endpoint(22)),
    ).toEqual({
      ok: true,
      invocation: { kind: "raw", remoteArgs: ["-G", "anything", "sh -c id"] },
    });
  });

  test("scp form against a port 22 rule gives a git invocation with no options", () => {
    expect(
      readGit(["agent@127.0.0.1", "git-upload-pack 'repo.git'"], 22),
    ).toEqual({
      ok: true,
      invocation: {
        kind: "git",
        remoteCommand: "git-upload-pack 'repo.git'",
        sendEnvGitProtocol: false,
      },
    });
  });

  test.each([
    [["-o", "SendEnv=GIT_PROTOCOL", "-p", "2222", "agent@127.0.0.1"]],
    [["-oSendEnv=GIT_PROTOCOL", "-p2222", "127.0.0.1"]],
    [["-p", "2222", "-o", "SendEnv=GIT_PROTOCOL", "agent@127.0.0.1"]],
  ])("accepts the options git passes in either token form: %j", (options) => {
    expect(readGit([...options, uploadPack])).toEqual({
      ok: true,
      invocation: {
        kind: "git",
        remoteCommand: uploadPack,
        sendEnvGitProtocol: true,
      },
    });
  });

  test.each(["-4", "-6"] as const)(
    "carries the %s address family into the locked argv before --",
    (family) => {
      const read = readGit([family, "agent@127.0.0.1", uploadPack]);
      expect(read).toMatchObject({
        ok: true,
        invocation: { kind: "git", addressFamily: family },
      });
      if (!read.ok || read.invocation.kind !== "git") return;
      const argv = buildSshCommandArgv(
        endpoint(2222),
        requireAbsolutePath(join("/", "tmp", "kh"), "knownHostsPath"),
        [read.invocation.remoteCommand],
        buildGitSshOptions({ ...read.invocation, sendEnvGitProtocol: true }),
      );
      const separator = argv.indexOf("--");
      expect(argv.slice(separator - 5)).toEqual([
        family,
        "-o",
        "SendEnv=GIT_PROTOCOL",
        "-p",
        "2222",
        "--",
        "agent@127.0.0.1",
        uploadPack,
      ]);
      expect(argv.slice(0, 2)).toEqual(["-F", join("/", "dev", "null")]);
    },
  );

  test.each([
    "git-upload-pack '/srv/git/repo.git'",
    "git-receive-pack '~/repo.git'",
    "git-upload-archive 'team/repo-1_x.git'",
  ])("accepts the approved git command %s", (remoteCommand) => {
    expect(readGit(["agent@127.0.0.1", remoteCommand])).toMatchObject({
      ok: true,
      invocation: { kind: "git", remoteCommand },
    });
  });

  test.each([
    ["-G alone", ["-G", "127.0.0.1"]],
    ["-G with options", ["-G", "-p", "2222", "-4", "agent@127.0.0.1"]],
  ])("%s gives a probe invocation", (_name, tokens) => {
    expect(readGit(tokens)).toEqual({
      ok: true,
      invocation: { kind: "probe" },
    });
  });

  test.each([
    [
      "ProxyCommand option",
      ["-o", "ProxyCommand=sh -c id", "127.0.0.1", uploadPack],
    ],
    [
      "joined ProxyCommand option",
      ["-oProxyCommand=id", "127.0.0.1", uploadPack],
    ],
    ["-o with no value", ["-o"]],
    ["local forward", ["-L", "8080:127.0.0.1:80", "127.0.0.1", uploadPack]],
    ["remote forward", ["-R", "8080:127.0.0.1:80", "127.0.0.1", uploadPack]],
    ["dynamic forward", ["-D", "1080", "127.0.0.1", uploadPack]],
    ["config file", ["-F", "config", "127.0.0.1", uploadPack]],
    ["identity file", ["-i", "key", "127.0.0.1", uploadPack]],
    ["option terminator", ["--", "127.0.0.1", uploadPack]],
    ["both address families", ["-4", "-6", "127.0.0.1", uploadPack]],
    ["repeated address family", ["-4", "-4", "127.0.0.1", uploadPack]],
    ["repeated -G", ["-G", "-G", "127.0.0.1"]],
    ["repeated -G around an option", ["-G", "-4", "-G", "127.0.0.1"]],
    [
      "repeated SendEnv option",
      [
        "-o",
        "SendEnv=GIT_PROTOCOL",
        "-oSendEnv=GIT_PROTOCOL",
        "127.0.0.1",
        uploadPack,
      ],
    ],
    ["repeated port", ["-p", "2222", "-p2222", "127.0.0.1", uploadPack]],
    ["wrong port", ["-p", "22", "127.0.0.1", uploadPack]],
    ["wrong joined port", ["-p2223", "127.0.0.1", uploadPack]],
    ["non-decimal port", ["-p", "0x8ae", "127.0.0.1", uploadPack]],
    ["port with leading zero", ["-p", "02222", "127.0.0.1", uploadPack]],
    ["missing port value", ["-p"]],
    ["wrong host", ["127.0.0.2", uploadPack]],
    ["wrong user", ["root@127.0.0.1", uploadPack]],
    ["empty user", ["@127.0.0.1", uploadPack]],
    ["empty host", ["agent@", uploadPack]],
    ["extra @", ["agent@evil@127.0.0.1", uploadPack]],
    ["no host", []],
    ["no remote command", ["127.0.0.1"]],
    ["two remote tokens", ["127.0.0.1", "git-upload-pack", "'repo.git'"]],
    ["probe with a remote command", ["-G", "127.0.0.1", uploadPack]],
    ["shell injection", ["127.0.0.1", "git-upload-pack 'repo; id'"]],
    ["command after the quote", ["127.0.0.1", "git-upload-pack 'repo'; id"]],
    ["pipe", ["127.0.0.1", "git-upload-pack 'repo|id'"]],
    ["command substitution", ["127.0.0.1", "git-upload-pack '$(id)'"]],
    ["backtick", ["127.0.0.1", "git-upload-pack '`id`'"]],
    ["newline", ["127.0.0.1", "git-upload-pack 'repo'\nid"]],
    ["trailing newline", ["127.0.0.1", "git-upload-pack 'repo'\n"]],
    ["double quotes", ["127.0.0.1", 'git-upload-pack "repo"']],
    ["embedded quote", ["127.0.0.1", "git-upload-pack 'a'b'"]],
    ["empty path", ["127.0.0.1", "git-upload-pack ''"]],
    ["parent path segment", ["127.0.0.1", "git-upload-pack '/srv/../etc'"]],
    ["leading parent segment", ["127.0.0.1", "git-upload-pack '../repo'"]],
    ["option-shaped path", ["127.0.0.1", "git-upload-pack '--help'"]],
    ["single dash path", ["127.0.0.1", "git-upload-pack '-'"]],
    ["other user home path", ["127.0.0.1", "git-upload-pack '~root/.ssh'"]],
    ["bare home path", ["127.0.0.1", "git-upload-pack '~/'"]],
    ["bare tilde path", ["127.0.0.1", "git-upload-pack '~'"]],
    ["tilde inside the path", ["127.0.0.1", "git-upload-pack 'srv/~root'"]],
    ["dash after home prefix", ["127.0.0.1", "git-upload-pack '~/-x'"]],
    ["non-git command", ["127.0.0.1", "sh -c id"]],
    ["other git verb", ["127.0.0.1", "git-shell 'repo'"]],
  ])("refuses %s with Repair guidance", (_name, tokens) => {
    const read = readGit(tokens);
    expect(read.ok).toBe(false);
    if (read.ok) return;
    expect(read.message).toContain("Repair:");
  });

  test("a path holding two dots inside one segment is not a parent segment", () => {
    expect(
      readGit(["127.0.0.1", "git-upload-pack 'team/repo..old.git'"]).ok,
    ).toBe(true);
  });

  test.each([
    ["version=2", true, { GIT_PROTOCOL: "version=2" }],
    ["version=1", true, { GIT_PROTOCOL: "version=1" }],
    ["version=2", false, {}],
    ["version=3", true, {}],
    ["version=2:evil=1", true, {}],
    ["version=2\n", true, {}],
    [undefined, true, {}],
  ])(
    "GIT_PROTOCOL %j with SendEnv %j gives child environment %j",
    (value, sendEnvGitProtocol, expected) => {
      expect(
        buildGitEnvironment(
          { kind: "git", remoteCommand: uploadPack, sendEnvGitProtocol },
          { GIT_PROTOCOL: value, OTHER: "ignored" },
        ),
      ).toEqual(expected);
    },
  );
});

describe("spec 5 check 4: credentials ssh --git negative controls", () => {
  test.each([
    [
      "ProxyCommand option",
      ["-o", "ProxyCommand=sh -c id", "127.0.0.1", uploadPack],
    ],
    ["repeated -G", ["-G", "-G", "127.0.0.1"]],
    ["wrong host", ["agent@127.0.0.2", uploadPack]],
    ["wrong user", ["root@127.0.0.1", uploadPack]],
    ["wrong -p", ["-p", "22", "agent@127.0.0.1", uploadPack]],
    ["shell injection", ["agent@127.0.0.1", "git-upload-pack 'repo; id'"]],
    [
      "parent path segment",
      ["agent@127.0.0.1", "git-upload-pack '/srv/../etc'"],
    ],
    ["non-git command", ["agent@127.0.0.1", "sh -c id"]],
    ["option-shaped path", ["agent@127.0.0.1", "git-upload-pack '--help'"]],
    ["single dash path", ["agent@127.0.0.1", "git-upload-pack '-'"]],
    [
      "other user home path",
      ["agent@127.0.0.1", "git-upload-pack '~root/.ssh'"],
    ],
    ["bare home path", ["agent@127.0.0.1", "git-upload-pack '~/'"]],
  ])(
    "%s is refused with DOMAIN_CREDENTIALS_UNAPPROVED before any secret read",
    async (_name, gitArgs) => {
      const fixture = makeInProcessFixture();

      const ran = await runInProcess(
        fixture.cli.contract,
        fixture.cli.setup,
      )(["ssh", "--label", "git-ssh", "--git", "--", ...gitArgs]);

      expect(ran).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" } },
      });
      if (ran.kind === "envelope") {
        expect(ran.envelope.message).toContain("Repair:");
      }
      expect(fixture.readCount()).toBe(0);
    },
  );

  test("the same remote command without --git is not refused by the grammar, proving the gate is the --git flag", async () => {
    const fixture = makeInProcessFixture();

    const ran = await runInProcess(
      fixture.cli.contract,
      fixture.cli.setup,
    )(["ssh", "--label", "git-ssh", "--", "sh -c id"]);

    expect(ran).toMatchObject({ kind: "envelope" });
    if (ran.kind === "envelope") {
      expect(ran.envelope.result.causeCode).not.toBe(
        "DOMAIN_CREDENTIALS_UNAPPROVED",
      );
    }
    expect(fixture.readCount()).toBe(1);
  });
});
