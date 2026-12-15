import { expect } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildTrustAnchorRun } from "../../src/builds/launch-shim.ts";
import { testTrustAnchorBuild } from "../../src/builds/test.ts";
import {
  rootChainHostForPolicy,
  sha256Hex,
  writeFixtureChild,
} from "./credentials-fixtures.ts";
import { generateInvalidFileModes } from "./root-chain-fixtures.ts";
import { testFolder } from "./test-folder.ts";

type TrustAnchorFixture = {
  readonly root: string;
  readonly chainTop: string;
  readonly anchorParentDir: string;
  readonly anchorPath: string;
  readonly policyParentDir: string;
  readonly policyPath: string;
  readonly policyText: string;
  readonly policySha256: string;
  readonly stateRoot: string;
  readonly userHome: string;
  readonly workingFolder: string;
  readonly childPath: string;
  readonly opPath: string;
  readonly ownerUidForPath: (path: string, statUid: number) => number;
};

function makeDirectoriesWithMode(
  directories: readonly string[],
  mode: number,
): void {
  for (const directory of directories) {
    mkdirSync(directory, { recursive: true, mode });
    chmodSync(directory, mode);
  }
}

export function collectTsFiles(dir: string): string[] {
  const collected: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      collected.push(...collectTsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      collected.push(full);
    }
  }
  return collected;
}

export function expectUnconfiguredRefusal(result: unknown): void {
  expect(result).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: {
        commandIdentity: "credentials.unconfigured",
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      },
    },
  });
}

export function expectUnconfiguredRepairSequence(
  text: string,
  anchorPath: string,
): void {
  const kindNeedle = '"kind":"local-macos"';
  const policyPathNeedle = '"policyPath"';
  const stateRootNeedle = '"stateRoot"';
  const writeStep = `sudo tee ${anchorPath}`;
  const chownStep = `sudo chown root:wheel ${anchorPath}`;
  const chmodStep = `sudo chmod 0644 ${anchorPath}`;

  expect(text).toContain("repair-custody");
  expect(text).toContain(anchorPath);
  expect(text).toContain("sudo");
  expect(text).toContain(kindNeedle);
  expect(text).toContain(policyPathNeedle);
  expect(text).toContain(stateRootNeedle);
  expect(text).toContain(writeStep);
  expect(text).toContain(chownStep);
  expect(text).toContain(chmodStep);

  const writeIndex = text.indexOf(writeStep);
  const chownIndex = text.indexOf(chownStep);
  const chmodIndex = text.indexOf(chmodStep);
  expect(text.indexOf(kindNeedle)).toBeLessThan(writeIndex);
  expect(text.indexOf(policyPathNeedle)).toBeLessThan(writeIndex);
  expect(text.indexOf(stateRootNeedle)).toBeLessThan(writeIndex);
  expect(writeIndex).toBeLessThan(chownIndex);
  expect(chownIndex).toBeLessThan(chmodIndex);
}

export function expectUnconfiguredRepairJson(
  jsonText: string,
  anchorPath: string,
): void {
  const parsed: unknown = JSON.parse(jsonText);
  const message =
    typeof parsed === "object" &&
    parsed !== null &&
    typeof Reflect.get(parsed, "message") === "string"
      ? String(Reflect.get(parsed, "message"))
      : "";
  expectUnconfiguredRepairSequence(message, anchorPath);
}

export function makeCombinedRootOwnership(
  chainTop: string,
  targetPaths: readonly string[],
  overrides?: ReadonlyMap<string, number>,
): (path: string, statUid: number) => number {
  const owners = targetPaths.map((targetPath) =>
    rootChainHostForPolicy(targetPath, {
      chainTop,
      ...(overrides === undefined ? {} : { overrides }),
    }),
  );
  return (path: string, statUid: number): number => {
    const overridden = overrides?.get(path);
    if (overridden !== undefined) return overridden;
    for (const owner of owners) {
      if (owner.ownerUidForPath(path, statUid) === 0) return 0;
    }
    return statUid;
  };
}

export function writeTrustAnchorFile(
  anchorPath: string,
  payload: unknown,
  mode = 0o644,
): void {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload);
  writeFileSync(anchorPath, text, { mode });
  chmodSync(anchorPath, mode);
}

export function createTrustAnchorFixture(
  prefix: string,
  options?: {
    readonly anchorMode?: number;
    readonly includePolicySha256?: boolean;
    readonly anchorPayloadOverride?: unknown;
    readonly skipAnchorWrite?: boolean;
    readonly ownerOverrides?: ReadonlyMap<string, number>;
  },
): TrustAnchorFixture {
  const root = testFolder(prefix);
  const chainTop = join(root, "chain-top");
  const etcDir = join(chainTop, "private", "etc");
  const anchorParentDir = join(etcDir, "agent-credentials");
  const policyParentDir = join(chainTop, "policy-dir");
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const stateRoot = join(root, "state");

  makeDirectoriesWithMode(
    [
      chainTop,
      join(chainTop, "private"),
      etcDir,
      anchorParentDir,
      policyParentDir,
    ],
    0o755,
  );
  makeDirectoriesWithMode([userHome, workingFolder], 0o700);

  const childPath = writeFixtureChild(root, {
    secretSha256: sha256Hex("trust-anchor-secret"),
    args: [],
    workingFolder,
    home: userHome,
  });

  const policyPayload = {
    scopes: { "mem-scope": { adapter: "in-memory-test" } },
    rules: [
      {
        label: "anchor-rule",
        name: "Trust anchor rule",
        program: childPath,
        args: [],
        cwd: workingFolder,
        secrets: [{ scope: "mem-scope", reference: "memory://mem-scope/item" }],
      },
    ],
  };
  const policyText = JSON.stringify(policyPayload);
  const policySha256 = sha256Hex(policyText);
  const policyPath = join(policyParentDir, "policy.json");
  writeFileSync(policyPath, policyText, { mode: 0o600 });
  chmodSync(policyPath, 0o600);

  const opPath = join(root, "unused-op");
  const anchorPath = join(anchorParentDir, "trust-anchor.json");
  if (options?.skipAnchorWrite !== true) {
    const anchorPayload =
      options?.anchorPayloadOverride ??
      ({
        kind: "local-macos",
        policyPath,
        stateRoot,
        ...(options?.includePolicySha256 === true ? { policySha256 } : {}),
      } as const);
    writeTrustAnchorFile(
      anchorPath,
      anchorPayload,
      options?.anchorMode ?? 0o644,
    );
  }

  const ownerUidForPath = makeCombinedRootOwnership(
    chainTop,
    [anchorPath, policyPath],
    options?.ownerOverrides,
  );

  return {
    root,
    chainTop,
    anchorParentDir,
    anchorPath,
    policyParentDir,
    policyPath,
    policyText,
    policySha256,
    stateRoot,
    userHome,
    workingFolder,
    childPath,
    opPath,
    ownerUidForPath,
  };
}

export async function runTrustAnchorFixtureCli(
  fx: TrustAnchorFixture,
  argv: readonly string[],
  options?: {
    readonly anchorPath?: string;
    readonly platform?: NodeJS.Platform;
    readonly ownerUidForPath?: (path: string, statUid: number) => number;
    readonly environment?: Readonly<Record<string, string | undefined>>;
    readonly onInMemoryRead?: () => void;
  },
): Promise<Awaited<ReturnType<ReturnType<typeof runInProcess>>>> {
  const target = buildTrustAnchorRun(argv, () =>
    testTrustAnchorBuild({
      trustAnchorPath: options?.anchorPath ?? fx.anchorPath,
      opPath: fx.opPath,
      opSha256: "0".repeat(64),
      userHome: fx.userHome,
      chainTop: fx.chainTop,
      platform: options?.platform ?? "darwin",
      ownerUidForPath: options?.ownerUidForPath ?? fx.ownerUidForPath,
      ...(options?.environment === undefined
        ? {}
        : { environment: options.environment }),
      inMemorySecrets: new Map([
        ["memory://mem-scope/item", "trust-anchor-secret"],
      ]),
      ...(options?.onInMemoryRead === undefined
        ? {}
        : { onInMemoryRead: options.onInMemoryRead }),
    }),
  );
  return await runInProcess(target.contract, target.setup)(target.argv);
}

export function generateInvalidTrustAnchorModes(): readonly number[] {
  return generateInvalidFileModes(new Set([0o444, 0o644]));
}

export const declaredWorkflowCommands = [
  "credentials check --json",
  "credentials check --label <label> --json",
  "credentials exec --label <label> --program <path> [--arg <value>]... --json",
  "credentials ssh --label <label> -- <args...>",
  'GIT_SSH_VARIANT=ssh GIT_SSH_COMMAND="credentials ssh --label <label> --git --" git fetch',
  "credentials pending --json",
] as const;

const tsTranspiler = new Bun.Transpiler({ loader: "ts" });

function resolveRelativeImport(fromFile: string, specifier: string): string {
  const candidate = resolve(dirname(fromFile), specifier);
  if (existsSync(candidate) && statSync(candidate).isFile()) {
    return candidate;
  }
  const withTs = `${candidate}.ts`;
  if (existsSync(withTs) && statSync(withTs).isFile()) {
    return withTs;
  }
  const indexTs = join(candidate, "index.ts");
  if (existsSync(indexTs) && statSync(indexTs).isFile()) {
    return indexTs;
  }
  return candidate;
}

export function collectReachableFiles(entryFile: string): Set<string> {
  const visited = new Set<string>();
  const queue = [resolve(entryFile)];
  while (queue.length > 0) {
    const current = queue.pop();
    if (current === undefined || visited.has(current)) continue;
    visited.add(current);
    const source = readFileSync(current, "utf8");
    for (const scanned of tsTranspiler.scanImports(source)) {
      if (scanned.path.startsWith(".") && !scanned.path.endsWith(".json")) {
        queue.push(resolveRelativeImport(current, scanned.path));
      }
    }
  }
  return visited;
}

function runCompiledBinary(
  binaryPath: string,
  cwd: string,
  argv: readonly string[],
): string {
  const ran = Bun.spawnSync([binaryPath, ...argv], {
    cwd,
    env: {},
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
  expect(ran.exitedDueToTimeout).toBe(false);
  expect(ran.exitCode).toBe(0);
  return ran.stdout.toString();
}

function readJsonRecord(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Expected a JSON object.");
  }
  return Object.fromEntries(Object.entries(value));
}

export function expectCompiledReleaseMetadata(
  binaryPath: string,
  cwd: string,
  expectedVersion: string,
): void {
  const versionText = runCompiledBinary(binaryPath, cwd, ["--version"]);
  expect(versionText.startsWith(`credentials ${expectedVersion} (`)).toBe(true);

  const versionJson: unknown = JSON.parse(
    runCompiledBinary(binaryPath, cwd, ["--version", "--json"]),
  );
  const versionData = readJsonRecord(
    readJsonRecord(readJsonRecord(versionJson)["result"])["data"],
  );
  expect(versionData["version"]).toBe(expectedVersion);

  const helpJson: unknown = JSON.parse(
    runCompiledBinary(binaryPath, cwd, ["--help", "--json"]),
  );
  const helpData = readJsonRecord(
    readJsonRecord(readJsonRecord(helpJson)["result"])["data"],
  );
  const agentStart = readJsonRecord(helpData["agentStart"]);
  const rawCommands = agentStart["commands"];
  expect(Array.isArray(rawCommands)).toBe(true);
  if (!Array.isArray(rawCommands)) return;
  expect(rawCommands).toHaveLength(6);
  const commands = rawCommands.map((entry) =>
    String(readJsonRecord(entry)["command"]),
  );
  expect(commands).toEqual([...declaredWorkflowCommands]);
}

export function generateInvalidTrustAnchorShapes(
  policyPath: string,
  stateRoot: string,
): readonly unknown[] {
  return [
    null,
    [],
    "local-macos",
    42,
    {},
    {
      kind: "local-macos",
      policyPath: "relative/policy.json",
      stateRoot,
    },
    {
      kind: "local-macos",
      policyPath,
      stateRoot: "relative/state",
    },
    {
      kind: "local-macos",
      policyPath,
      stateRoot,
      opPath: "relative/op",
    },
    {
      kind: "local-macos",
      policyPath,
      stateRoot,
      opPath: null,
    },
    {
      kind: "local-macos",
      policyPath,
      stateRoot,
      policySha256: "A".repeat(64),
    },
    {
      kind: "local-macos",
      policyPath,
      stateRoot,
      policySha256: "a".repeat(63),
    },
  ];
}
