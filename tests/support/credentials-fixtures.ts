import { expect } from "bun:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { testBuild } from "../../src/builds/test.ts";
import { formatAdapterVerificationRefusal } from "../../src/shared/credential-causes.ts";

type OpCallRecord = {
  readonly argv: readonly string[];
  readonly cwd: string;
  readonly env: Readonly<Record<string, string>>;
};

export const releaseAdapterNames = [
  "service-account",
  "desktop-app",
  "keychain",
] as const;

export type ReleaseAdapterName = (typeof releaseAdapterNames)[number];

export function makeReleaseScopeSettings(
  adapter: ReleaseAdapterName,
  options: {
    readonly vaultId: string;
    readonly tokenPath: string;
    readonly account: string;
    readonly service?: string;
  },
): Readonly<Record<string, unknown>> {
  if (adapter === "service-account") {
    return {
      adapter: "service-account",
      vaultId: options.vaultId,
      tokenSource: { kind: "host-secret-file", path: options.tokenPath },
    };
  }
  if (adapter === "keychain") {
    return {
      adapter: "keychain",
      service: options.service ?? "fixture.keychain.service",
    };
  }
  return {
    adapter: "desktop-app",
    vaultId: options.vaultId,
    account: options.account,
  };
}

export function makeReleaseSecretReference(
  adapter: ReleaseAdapterName,
  options: {
    readonly vaultChar: string;
    readonly itemChar: string;
    readonly field?: string;
    readonly service?: string;
    readonly keychainAccount?: string;
  },
): string {
  if (adapter === "keychain") {
    return `keychain://${options.service ?? "fixture.keychain.service"}/${options.keychainAccount ?? "fixture-account"}`;
  }
  return makeFixtureOpReference(
    options.vaultChar,
    options.itemChar,
    options.field ?? "credential",
  );
}

export function createWorkspaceDirs(root: string): {
  readonly userHome: string;
  readonly workingFolder: string;
  readonly callerFolder: string;
  readonly stateRoot: string;
} {
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const callerFolder = join(root, "caller");
  const stateRoot = join(root, "state");
  mkdirSync(userHome, { recursive: true, mode: 0o700 });
  mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
  mkdirSync(callerFolder, { recursive: true, mode: 0o700 });
  return { userHome, workingFolder, callerFolder, stateRoot };
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function makeFixtureId(char: string): string {
  return char.repeat(26);
}

export function makeFixtureOpReference(
  vaultChar: string,
  itemChar: string,
  field: string,
): string {
  return [
    "op:/",
    makeFixtureId(vaultChar),
    makeFixtureId(itemChar),
    field,
  ].join("/");
}

function writeExecutableScript(filePath: string, body: string): void {
  writeFileSync(filePath, body, { mode: 0o700 });
  chmodSync(filePath, 0o700);
}

export function writeExecutableWithSha256(
  filePath: string,
  body: string,
): { readonly path: string; readonly sha256: string } {
  writeExecutableScript(filePath, body);
  const sha256 = createHash("sha256")
    .update(readFileSync(filePath))
    .digest("hex");
  return { path: filePath, sha256 };
}

export function rootChainHostForPolicy(
  policyPath: string,
  options?: {
    readonly chainTop?: string;
    readonly overrides?: ReadonlyMap<string, number>;
  },
): {
  readonly chainTop: string;
  readonly ownerUidForPath: (path: string, statUid: number) => number;
} {
  const chainTop = options?.chainTop ?? dirname(policyPath);
  const rootPaths = new Set<string>([policyPath]);
  let current = dirname(policyPath);
  for (;;) {
    rootPaths.add(current);
    if (current === chainTop) break;
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return {
    chainTop,
    ownerUidForPath: (path: string, statUid: number): number => {
      const override = options?.overrides?.get(path);
      if (override !== undefined) return override;
      return rootPaths.has(path) ? 0 : statUid;
    },
  };
}

export function testBuildWithRootChain(
  settings: Parameters<typeof testBuild>[0],
): ReturnType<typeof testBuild> {
  return testBuild({
    ...rootChainHostForPolicy(settings.policyPath),
    ...settings,
  });
}

export function writePolicyFile(
  folder: string,
  fileName: string,
  policy: unknown,
  options?: { readonly folderMode?: number; readonly fileMode?: number },
): string {
  const folderMode = options?.folderMode ?? 0o755;
  const fileMode = options?.fileMode ?? 0o600;
  mkdirSync(folder, { recursive: true, mode: folderMode });
  chmodSync(folder, folderMode);
  const policyPath = join(folder, fileName);
  writeFileSync(policyPath, JSON.stringify(policy), { mode: fileMode });
  chmodSync(policyPath, fileMode);
  return policyPath;
}

export function writeFixtureChild(
  root: string,
  expected: {
    readonly secretSha256: string;
    readonly args: readonly string[];
    readonly workingFolder: string;
    readonly home: string;
    readonly delivery?:
      | { readonly kind: "stdin" }
      | { readonly kind: "env"; readonly variable: string };
    readonly exitCode?: number;
    readonly fileName?: string;
  },
): string {
  const scriptPath = join(root, expected.fileName ?? "fixture-child.ts");
  const expectedArgsJson = JSON.stringify(expected.args);
  const expectedPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
  const delivery = expected.delivery ?? { kind: "stdin" };
  const expectedEnvEntries: Record<string, string> = {
    HOME: expected.home,
    LANG: "C",
    PATH: expectedPath,
  };
  const envVariable = delivery.kind === "env" ? delivery.variable : null;
  const expectedEnvKeysJson = JSON.stringify(
    envVariable === null
      ? ["HOME", "LANG", "PATH"]
      : ["HOME", "LANG", "PATH", envVariable].sort(),
  );
  const code = `#!${process.execPath}
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";

const stdinBytes = await new Response(Bun.stdin.stream()).bytes();
const envVariable = ${JSON.stringify(envVariable)};
if (envVariable === null) {
  const actualSha = createHash("sha256").update(stdinBytes).digest("hex");
  if (actualSha !== ${JSON.stringify(expected.secretSha256)}) process.exit(11);
} else {
  if (stdinBytes.length !== 0) process.exit(15);
  const envSecret = process.env[envVariable];
  if (typeof envSecret !== "string") process.exit(11);
  const actualSha = createHash("sha256").update(envSecret, "utf8").digest("hex");
  if (actualSha !== ${JSON.stringify(expected.secretSha256)}) process.exit(11);
}

const actualArgs = process.argv.slice(2);
if (JSON.stringify(actualArgs) !== ${JSON.stringify(expectedArgsJson)}) process.exit(12);

const envKeys = Object.keys(process.env).sort();
const expectedEnv = ${JSON.stringify(expectedEnvEntries)};
if (JSON.stringify(envKeys) !== ${JSON.stringify(expectedEnvKeysJson)}) process.exit(13);
for (const key of envKeys) {
  if (key === envVariable) continue;
  if (process.env[key] !== expectedEnv[key]) process.exit(13);
}

if (realpathSync(process.cwd()) !== realpathSync(${JSON.stringify(expected.workingFolder)})) {
  process.exit(14);
}

process.exit(${String(expected.exitCode ?? 0)});
`;
  writeExecutableScript(scriptPath, code);
  return scriptPath;
}

export function writeOpDouble(
  root: string,
  options: {
    readonly recordFile: string;
    readonly secretValue: string;
    readonly mode?:
      | "normal"
      | "missing"
      | "vault-missing"
      | "oversized"
      | "empty"
      | "locked"
      | "stall"
      | "malformed-json"
      | "mismatched-account"
      | "empty-accounts";
    readonly accounts?: readonly string[];
    readonly accountEntries?: readonly Readonly<Record<string, unknown>>[];
    readonly fileName?: string;
  },
): { readonly path: string; readonly sha256: string } {
  const opPath = join(root, options.fileName ?? "op-double.ts");
  const mode = options.mode ?? "normal";
  const code = `#!${process.execPath}
import { appendFileSync } from "node:fs";

const argv = process.argv.slice(2);
const record = {
  argv,
  cwd: process.cwd(),
  env: { ...process.env },
};
appendFileSync(${JSON.stringify(options.recordFile)}, JSON.stringify(record) + "\\n");

const mode = ${JSON.stringify(mode)};
if (mode === "stall") {
  await new Promise((resolve) => setTimeout(resolve, 30_000));
  process.exit(1);
}
if (mode === "locked") {
  process.stderr.write("[ERROR] desktop app locked SENSITIVE-STDERR-MARKER\\n");
  process.exit(1);
}
if (mode === "oversized") {
  process.stdout.write("x".repeat(70000));
  process.exit(0);
}
if (mode === "vault-missing") {
  process.stderr.write('"vault" isn\\'t a vault.\\n');
  process.exit(1);
}
if (argv[0] === "account" && argv[1] === "list") {
  if (mode === "malformed-json") {
    process.stdout.write("{not-valid-json\\n");
    process.exit(0);
  }
  if (mode === "empty-accounts") {
    process.stdout.write("[]\\n");
    process.exit(0);
  }
  if (mode === "mismatched-account") {
    process.stdout.write(
      JSON.stringify([
        {
          account_uuid: "other-account",
          url: "other.1password.com",
          email: "other@example.test",
          user_uuid: "other-user",
        },
      ]) + "\\n",
    );
    process.exit(0);
  }
  const customEntries = ${JSON.stringify(options.accountEntries ?? null)};
  if (customEntries !== null) {
    process.stdout.write(JSON.stringify(customEntries) + "\\n");
    process.exit(0);
  }
  const accounts = ${JSON.stringify(options.accounts ?? [])};
  const entries = accounts.map((accountUuid, index) => ({
    account_uuid: accountUuid,
    url: "example.1password.com",
    email: "owner@example.test",
    user_uuid: index === 0 ? "fixture-user" : "fixture-user-" + String(index),
  }));
  process.stdout.write(JSON.stringify(entries) + "\\n");
  process.exit(0);
}
if (argv[0] === "vault" && argv[1] === "get") {
  if (mode === "missing") {
    process.stderr.write('"vault" isn\\'t a vault.\\n');
    process.exit(1);
  }
  process.stdout.write("ID: fixture-vault\\nName: Fixture Vault\\n");
  process.exit(0);
}
if (argv[0] === "item" && argv[1] === "get") {
  if (mode === "missing") {
    process.stderr.write('"item" isn\\'t an item in the vault.\\n');
    process.exit(1);
  }
  process.stdout.write("credential: [concealed]\\n");
  process.exit(0);
}
if (mode === "missing") {
  process.stderr.write('"item" isn\\'t an item in the vault.\\n');
  process.exit(1);
}
if (mode === "empty") {
  process.stdout.write("\\n");
  process.exit(0);
}
process.stdout.write(${JSON.stringify(`${options.secretValue}\n`)});
process.exit(0);
`;
  return writeExecutableWithSha256(opPath, code);
}

function readStringRecord(
  value: unknown,
): Readonly<Record<string, string>> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return undefined;
  const out: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry !== "string") return undefined;
    out[key] = entry;
  }
  return out;
}

function parseOpCallRecord(line: string): OpCallRecord {
  const parsed: unknown = JSON.parse(line);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid op double record line.");
  }
  const entries = new Map<string, unknown>(Object.entries(parsed));
  const argv = entries.get("argv");
  const cwd = entries.get("cwd");
  const env = readStringRecord(entries.get("env"));
  if (
    !Array.isArray(argv) ||
    !argv.every((item) => typeof item === "string") ||
    typeof cwd !== "string" ||
    env === undefined
  ) {
    throw new Error("Malformed op double record fields.");
  }
  return { argv, cwd, env };
}

export function independentRuleDigestOracle(fields: {
  readonly args: readonly string[];
  readonly cwd: string;
  readonly label: string;
  readonly name: string;
  readonly program: string;
  readonly secrets: readonly {
    readonly scope: string;
    readonly reference: string;
    readonly delivery?:
      | { readonly kind: "stdin" }
      | { readonly kind: "env"; readonly variable: string };
  }[];
  readonly timeoutMs: number;
}): string {
  const secretsJson = fields.secrets
    .map((entry, index) => {
      const delivery = entry.delivery ?? { kind: "stdin" as const };
      const deliveryJson =
        delivery.kind === "stdin"
          ? '{"kind":"stdin"}'
          : `{"kind":"env","variable":${JSON.stringify(delivery.variable)}}`;
      return (
        "{" +
        `"delivery":${deliveryJson},` +
        `"position":${String(index)},` +
        `"reference":${JSON.stringify(entry.reference)},` +
        `"scope":${JSON.stringify(entry.scope)}` +
        "}"
      );
    })
    .join(",");
  const canonical =
    "{" +
    `"args":${JSON.stringify(fields.args)},` +
    `"cwd":${JSON.stringify(fields.cwd)},` +
    `"formatVersion":2,` +
    `"kind":"access",` +
    `"label":${JSON.stringify(fields.label)},` +
    `"name":${JSON.stringify(fields.name)},` +
    `"program":${JSON.stringify(fields.program)},` +
    `"secrets":[${secretsJson}],` +
    `"timeoutMs":${String(fields.timeoutMs)}` +
    "}";
  return createHash("sha256")
    .update(canonical, "utf8")
    .digest("hex")
    .slice(0, 12);
}

export function readOpRecords(recordFile: string): readonly OpCallRecord[] {
  if (!existsSync(recordFile)) return [];
  const raw = readFileSync(recordFile, "utf8").trim();
  if (raw.length === 0) return [];
  return raw.split("\n").map(parseOpCallRecord);
}

export function expectAdapterVerificationRefusal(
  ran: unknown,
  adapterName: string,
): void {
  const expectedMessage = formatAdapterVerificationRefusal(adapterName);
  expect(ran).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      message: expectedMessage,
      result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
    },
  });
  expect(expectedMessage).toContain(adapterName);
  expect(expectedMessage).not.toContain("op binary");
  expect(expectedMessage).not.toContain("op verifier");
}
