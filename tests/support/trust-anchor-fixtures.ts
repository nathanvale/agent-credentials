import { expect } from "bun:test";
import { chmodSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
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
        scope: "mem-scope",
        reference: "memory://mem-scope/item",
        program: childPath,
        args: [],
        cwd: workingFolder,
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
