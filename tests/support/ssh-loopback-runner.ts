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

export function runSshFixtureSubprocess(options: {
  readonly configPath: string;
  readonly cwd: string;
  readonly mode?: "process" | "release-cli";
  readonly fixture: {
    readonly rootDir: string;
    readonly workingFolder: string;
    readonly callerFolder: string;
    readonly sshRules: readonly Record<string, unknown>[];
    readonly secrets: Readonly<Record<string, string>>;
  };
  readonly argv: readonly string[];
}): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const { secrets, ...nonSecretFixture } = options.fixture;
  writeFileSync(
    options.configPath,
    JSON.stringify({
      mode: options.mode ?? "process",
      fixture: nonSecretFixture,
      argv: options.argv,
    }),
  );
  const child = Bun.spawnSync(
    [process.execPath, "run", sshLoopbackRunnerPath, options.configPath],
    {
      cwd: options.cwd,
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        SSH_LOOPBACK_TEST_SECRETS: JSON.stringify(secrets),
      },
    },
  );
  return {
    exitCode: child.exitCode,
    stdout: child.stdout.toString(),
    stderr: child.stderr.toString(),
  };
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
    argv: readStringList(config.get("argv")),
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
    });
    await runProcess(fixture.cli.contract, fixture.cli.setup)(payload.argv);
  }
}
