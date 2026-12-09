import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import { git } from "./git-fixture.ts";
import {
  allocateLoopbackPort,
  generateEd25519Pair,
  startLoopbackSshd,
} from "./ssh-loopback-fixtures.ts";
import { runSshFixtureProcess } from "./ssh-loopback-runner.ts";

export const sshdPath = join("/", "usr", "sbin", "sshd");
const sshKeygenPath = join("/", "usr", "bin", "ssh-keygen");
const shPath = join("/", "bin", "sh");
export const secretReference = "memory://test-vault/ssh-key";
export const sshLabel = "mini-ssh";

function writeStreamGateScript(rootDir: string): string {
  const gateScript = join(rootDir, "gate.sh");
  writeFileSync(
    gateScript,
    [
      `#!${shPath}`,
      'case "$SSH_ORIGINAL_COMMAND" in',
      '  empty) printf "" ;;',
      '  exit-7) printf "FAIL_7\\n"; printf "ERR_7\\n" >&2; exit 7 ;;',
      "  echo-bytes) exec cat ;;",
      '  echo-bytes-then-newline) cat; printf "\\n" ;;',
      `  git-upload-pack\\ *) exec ${shPath} -c "$SSH_ORIGINAL_COMMAND" ;;`,
      '  *) printf "GATE_OK %s\\n" "$SSH_ORIGINAL_COMMAND" ;;',
      "esac",
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  chmodSync(gateScript, 0o755);
  return gateScript;
}

export function makeBinaryBytes(length: number): Buffer {
  const bytes = Buffer.alloc(length);
  const edgeBytes = [0x00, 0xff, 0x0a, 0x0d, 0x80, 0xfe, 0x1b, 0x7e];
  for (let index = 0; index < length; index += 1) {
    bytes[index] =
      index % 17 === 0
        ? (edgeBytes[(index / 17) % edgeBytes.length] ?? 0)
        : (index * 131 + 89) % 256;
  }
  return bytes;
}

export function sha256Of(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function matchesSentBytes(
  received: Uint8Array,
  sent: Uint8Array,
): boolean {
  return (
    received.length === sent.length && sha256Of(received) === sha256Of(sent)
  );
}

export function readPrivateKeySeedTail(privateKeyPem: string): string {
  const body = privateKeyPem
    .split("\n")
    .filter((line) => line.length > 0 && !line.startsWith("-----"))
    .join("");
  const seedTail = body.slice(-24);
  if (seedTail.length !== 24) {
    throw new Error(
      "Private key PEM body is shorter than 24 base64 characters.",
    );
  }
  return seedTail;
}

function listSigningSocketFolders(socketRoot: string): string[] {
  return readdirSync(socketRoot).filter((entry) => entry.startsWith("ac-ssh-"));
}

export function writeStandInSsh(
  rootDir: string,
  bodyLines: readonly string[],
): { readonly sshPath: string; readonly extraRootPaths: readonly string[] } {
  const binDir = join(rootDir, "bin");
  mkdirSync(binDir, { recursive: true, mode: 0o755 });
  chmodSync(binDir, 0o755);
  const sshFile = join(binDir, "ssh");
  writeFileSync(sshFile, [`#!${shPath}`, ...bodyLines, ""].join("\n"), {
    mode: 0o755,
  });
  chmodSync(sshFile, 0o755);
  return { sshPath: sshFile, extraRootPaths: [binDir, sshFile] };
}

type SshStreamScenario = {
  readonly rootDir: string;
  readonly workDir: string;
  readonly callerDir: string;
  readonly socketRoot: string;
  readonly leftoverSocketFolders: () => string[];
  readonly user: string;
  readonly port: number;
  readonly sshdPid: number | undefined;
  readonly privateKeyPem: string;
  readonly sshRule: Readonly<Record<string, unknown>>;
  readonly run: (
    name: string,
    argv: readonly string[],
    stdin?: Uint8Array,
  ) => Promise<{
    readonly exitCode: number;
    readonly stdout: Buffer;
    readonly stderr: string;
    readonly readCount: number;
  }>;
  readonly fixtureRun: (
    name: string,
    argv: readonly string[],
  ) => Parameters<typeof runSshFixtureProcess>[0];
};

export async function makeSshStreamScenario(
  rootDir: string,
  options: {
    readonly sshd: boolean;
    readonly ruleChanges?: Readonly<Record<string, unknown>>;
    readonly extraRootPaths?: readonly string[];
    readonly hostEnvironment?: Readonly<Record<string, string>>;
  },
): Promise<SshStreamScenario> {
  const workDir = join(rootDir, "work");
  const callerDir = join(rootDir, "caller");
  mkdirSync(workDir, { recursive: true, mode: 0o700 });
  mkdirSync(callerDir, { recursive: true, mode: 0o700 });
  const socketRoot = dirname(rootDir);
  const knownSocketFolders = new Set(listSigningSocketFolders(socketRoot));
  const client = generateEd25519Pair();
  const user = userInfo().username;
  let port = 2222;
  let hostKey = generateEd25519Pair().hostKey.value;
  let sshdPid: number | undefined;
  if (options.sshd) {
    port = await allocateLoopbackPort();
    const started = await startLoopbackSshd({
      sshdPath,
      sshKeygenPath,
      baseDir: rootDir,
      name: "good",
      port,
      clientPublicKeyOpenSsh: client.publicKeyOpenSsh,
      gateScriptPath: writeStreamGateScript(rootDir),
    });
    hostKey = started.hostKeyOpenSsh;
    sshdPid = started.pid;
  }
  const sshRule = {
    label: sshLabel,
    scope: "test-vault",
    reference: secretReference,
    host: "127.0.0.1",
    port,
    user,
    hostKey,
    cwd: workDir,
    timeoutMs: 20_000,
    ...options.ruleChanges,
  };
  const fixtureRun = (name: string, argv: readonly string[]) => ({
    configPath: join(rootDir, `${name}-run.json`),
    cwd: callerDir,
    fixture: {
      rootDir,
      workingFolder: workDir,
      callerFolder: callerDir,
      sshRules: [sshRule],
      secrets: { [secretReference]: client.privateKeyPem },
      ...(options.extraRootPaths === undefined
        ? {}
        : { extraRootPaths: options.extraRootPaths }),
      ...(options.hostEnvironment === undefined
        ? {}
        : { hostEnvironment: options.hostEnvironment }),
    },
    argv,
    readCountPath: join(rootDir, `${name}-reads`),
    environment: { TMPDIR: socketRoot },
  });
  return {
    rootDir,
    workDir,
    callerDir,
    socketRoot,
    leftoverSocketFolders: () =>
      listSigningSocketFolders(socketRoot).filter(
        (entry) => !knownSocketFolders.has(entry),
      ),
    user,
    port,
    sshdPid,
    privateKeyPem: client.privateKeyPem,
    sshRule,
    fixtureRun,
    run: async (name, argv, stdin) => {
      const settings = fixtureRun(name, argv);
      const ran = await runSshFixtureProcess({
        ...settings,
        ...(stdin === undefined ? {} : { stdin }),
      });
      return {
        ...ran,
        readCount: Number.parseInt(
          readFileSync(settings.readCountPath, "utf8"),
          10,
        ),
      };
    },
  };
}

export function makeBareRepository(rootDir: string): {
  readonly sourceRepo: string;
  readonly bareRepo: string;
  readonly commitSha: string;
} {
  const sourceRepo = join(rootDir, "source");
  const bareRepo = join(rootDir, "served.git");
  mkdirSync(sourceRepo, { recursive: true, mode: 0o700 });
  git(sourceRepo, "init", "--quiet", "--initial-branch=main");
  commitFixtureFile(sourceRepo, "first");
  git(rootDir, "clone", "--quiet", "--bare", sourceRepo, bareRepo);
  return {
    sourceRepo,
    bareRepo,
    commitSha: git(sourceRepo, "rev-parse", "HEAD"),
  };
}

export function commitFixtureFile(repo: string, content: string): string {
  writeFileSync(join(repo, "fixture.txt"), `${content}\n`);
  git(repo, "add", "fixture.txt");
  git(repo, "commit", "--quiet", "-m", `fixture ${content}`);
  return git(repo, "rev-parse", "HEAD");
}

export function writeGitSshWrapper(
  rootDir: string,
  command: readonly string[],
): string {
  const wrapperPath = join(rootDir, "git-ssh-wrapper.sh");
  const quoted = command.map((part) => `'${part}'`).join(" ");
  writeFileSync(wrapperPath, `#!${shPath}\nexec ${quoted} "$@"\n`, {
    mode: 0o755,
  });
  chmodSync(wrapperPath, 0o755);
  return wrapperPath;
}
