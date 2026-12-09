import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runProcess } from "agent-cli-kernel";
import { runReleaseCli } from "../../src/builds/release.ts";
import {
  readRecordMap,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { writeSshPolicyFixture } from "./ssh-loopback-fixtures.ts";

const sshLoopbackRunnerPath = import.meta.path;

type SshFixtureRun = {
  readonly configPath: string;
  readonly cwd: string;
  readonly mode?: "process" | "release-cli";
  readonly fixture: {
    readonly rootDir: string;
    readonly workingFolder: string;
    readonly callerFolder: string;
    readonly sshRules: readonly Record<string, unknown>[];
    readonly secrets: Readonly<Record<string, string>>;
    readonly extraRootPaths?: readonly string[];
    readonly hostEnvironment?: Readonly<Record<string, string>>;
  };
  readonly argv: readonly string[];
  readonly readCountPath?: string;
  readonly environment?: Readonly<Record<string, string>>;
};

export function writeSshFixtureRun(options: SshFixtureRun): {
  readonly command: readonly string[];
  readonly env: Record<string, string | undefined>;
} {
  const { secrets, ...nonSecretFixture } = options.fixture;
  writeFileSync(
    options.configPath,
    JSON.stringify({
      mode: options.mode ?? "process",
      fixture: nonSecretFixture,
      argv: options.argv,
      ...(options.readCountPath === undefined
        ? {}
        : { readCountPath: options.readCountPath }),
    }),
  );
  return {
    command: [
      process.execPath,
      "run",
      sshLoopbackRunnerPath,
      options.configPath,
    ],
    env: {
      ...process.env,
      ...options.environment,
      SSH_LOOPBACK_TEST_SECRETS: JSON.stringify(secrets),
    },
  };
}

export function runSshFixtureSubprocess(options: SshFixtureRun): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const run = writeSshFixtureRun(options);
  const child = Bun.spawnSync([...run.command], {
    cwd: options.cwd,
    stdout: "pipe",
    stderr: "pipe",
    env: run.env,
  });
  return {
    exitCode: child.exitCode,
    stdout: child.stdout.toString(),
    stderr: child.stderr.toString(),
  };
}

export async function runSshFixtureProcess(
  options: SshFixtureRun & { readonly stdin?: Uint8Array },
): Promise<{
  readonly exitCode: number;
  readonly stdout: Buffer;
  readonly stderr: string;
}> {
  const run = writeSshFixtureRun(options);
  const child = Bun.spawn([...run.command], {
    cwd: options.cwd,
    stdin: options.stdin ?? "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: run.env,
  });
  const [exitCode, stdout, stderr] = await Promise.all([
    child.exited,
    new Response(child.stdout).bytes(),
    new Response(child.stderr).text(),
  ]);
  return { exitCode, stdout: Buffer.from(stdout), stderr };
}

function readRuleRecords(raw: unknown): Record<string, unknown>[] {
  if (!Array.isArray(raw)) throw new Error("Invalid sshRules field.");
  const ruleList: Record<string, unknown>[] = [];
  for (const item of raw) {
    const entry = readRecordMap(item);
    if (entry === undefined) throw new Error("Invalid sshRules entry.");
    ruleList.push(Object.fromEntries(entry));
  }
  return ruleList;
}

function readStringMap(raw: unknown): Record<string, string> {
  if (raw === undefined) return {};
  const map = readRecordMap(raw);
  if (map === undefined) throw new Error("Invalid secrets field.");
  const result: Record<string, string> = {};
  for (const [key, value] of map) {
    if (typeof value !== "string") {
      throw new Error(`Invalid secret value for key: ${key}`);
    }
    result[key] = value;
  }
  return result;
}

function readStringList(raw: unknown): string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) throw new Error("Invalid argv field.");
  const list: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") throw new Error("Invalid argv entry.");
    list.push(item);
  }
  return list;
}

function readRunnerMode(raw: unknown): "process" | "release-cli" {
  if (raw === undefined || raw === "process") return "process";
  if (raw === "release-cli") return "release-cli";
  throw new Error("Invalid runner mode.");
}

function requireStringField(
  fields: ReadonlyMap<string, unknown>,
  key: string,
): string {
  const value = fields.get(key);
  if (typeof value !== "string") {
    throw new Error(`Invalid fixture field: ${key}`);
  }
  return value;
}

function readSecretsFromEnvironment(): Record<string, string> {
  const raw = process.env.SSH_LOOPBACK_TEST_SECRETS;
  delete process.env.SSH_LOOPBACK_TEST_SECRETS;
  if (raw === undefined) {
    return {};
  }
  const parsed: unknown = JSON.parse(raw);
  return readStringMap(parsed);
}

function parseRunnerPayload(configPath: string) {
  const parsed: unknown = JSON.parse(readFileSync(configPath, "utf8"));
  const config = readRecordMap(parsed);
  const fields = readRecordMap(config?.get("fixture"));
  if (config === undefined || fields === undefined) {
    throw new Error("Invalid runner payload.");
  }
  return {
    mode: readRunnerMode(config.get("mode")),
    rootDir: requireStringField(fields, "rootDir"),
    workingFolder: requireStringField(fields, "workingFolder"),
    callerFolder: requireStringField(fields, "callerFolder"),
    sshRules: readRuleRecords(fields.get("sshRules")),
    secrets: readSecretsFromEnvironment(),
    extraRootPaths: readStringList(fields.get("extraRootPaths")),
    hostEnvironment: readStringMap(fields.get("hostEnvironment")),
    argv: [...readStringList(config.get("argv")), ...process.argv.slice(3)],
    readCountPath: config.get("readCountPath"),
  };
}

if (import.meta.main) {
  const configPath = process.argv[2];
  if (configPath === undefined) {
    throw new Error("Config path is required.");
  }
  const payload = parseRunnerPayload(configPath);
  if (payload.mode === "release-cli") {
    const trustAnchorFile = join(payload.rootDir, "etc", "trust-anchor.json");
    const fixture = writeSshPolicyFixture({
      rootDir: payload.rootDir,
      workingFolder: payload.workingFolder,
      callerFolder: payload.callerFolder,
      sshRules: payload.sshRules,
      secrets: payload.secrets,
      platform: "darwin",
      extraRootPaths: [trustAnchorFile],
    });
    const trustAnchorPath = requireAbsolutePath(
      trustAnchorFile,
      "trustAnchorPath",
    );
    writeFileSync(
      trustAnchorPath.value,
      `${JSON.stringify(
        {
          kind: "local-macos",
          policyPath: fixture.policyPath.value,
          stateRoot: fixture.stateRoot.value,
          opPath: join("/", "usr", "bin", "true"),
        },
        null,
        2,
      )}\n`,
      { mode: 0o644 },
    );
    chmodSync(trustAnchorPath.value, 0o644);
    await runReleaseCli(payload.argv, fixture.host, {
      trustAnchorPath,
      adapters: fixture.adapters,
    });
  } else {
    const fixture = writeSshPolicyFixture({
      rootDir: payload.rootDir,
      workingFolder: payload.workingFolder,
      callerFolder: payload.callerFolder,
      sshRules: payload.sshRules,
      secrets: payload.secrets,
      extraRootPaths: payload.extraRootPaths,
      hostEnvironment: payload.hostEnvironment,
    });
    const { readCountPath } = payload;
    if (typeof readCountPath === "string") {
      process.on("exit", () => {
        writeFileSync(readCountPath, String(fixture.readCount()));
      });
    }
    await runProcess(fixture.cli.contract, fixture.cli.setup)(payload.argv);
  }
}
