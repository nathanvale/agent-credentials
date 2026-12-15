import { expect } from "bun:test";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "./credentials-fixtures.ts";
import { testFolder } from "./test-folder.ts";

type RootChainPolicyPayload = {
  readonly scopes: {
    readonly "mem-scope": { readonly adapter: "in-memory-test" };
  };
  readonly rules: readonly [
    {
      readonly label: string;
      readonly name: string;
      readonly program: string;
      readonly args: readonly string[];
      readonly cwd: string;
      readonly secrets: readonly [
        { readonly scope: string; readonly reference: string },
      ];
    },
  ];
};

type RootChainFixture = {
  readonly root: string;
  readonly chainTop: string;
  readonly grandparentDir: string;
  readonly parentDir: string;
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly userHome: string;
  readonly workingFolder: string;
  readonly childPath: string;
  readonly policyPayload: RootChainPolicyPayload;
  readonly ownerUidForPath: (path: string, statUid: number) => number;
};

export function makeRootChainOwnership(
  chainTop: string,
  policyPath: string,
  overrides?: ReadonlyMap<string, number>,
): (path: string, statUid: number) => number {
  return rootChainHostForPolicy(policyPath, {
    chainTop,
    ...(overrides === undefined ? {} : { overrides }),
  }).ownerUidForPath;
}

export function createRootChainFixture(
  prefix: string,
  options?: {
    readonly policyMode?: number;
    readonly ownerOverrides?: ReadonlyMap<string, number>;
  },
): RootChainFixture {
  const root = testFolder(prefix);
  const chainTop = join(root, "chain-top");
  const grandparentDir = join(chainTop, "etc");
  const parentDir = join(grandparentDir, "agent-credentials");
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const stateRoot = join(root, "state");

  for (const dir of [chainTop, grandparentDir, parentDir]) {
    mkdirSync(dir, { recursive: true, mode: 0o755 });
    chmodSync(dir, 0o755);
  }
  for (const dir of [userHome, workingFolder]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
  }

  const childPath = writeFixtureChild(root, {
    secretSha256: sha256Hex("root-chain-secret"),
    args: [],
    workingFolder,
    home: userHome,
  });

  const policyPayload: RootChainPolicyPayload = {
    scopes: { "mem-scope": { adapter: "in-memory-test" } },
    rules: [
      {
        label: "root-chain-rule",
        name: "Root chain rule",
        program: childPath,
        args: [],
        cwd: workingFolder,
        secrets: [{ scope: "mem-scope", reference: "memory://mem-scope/item" }],
      },
    ],
  };

  const policyMode = options?.policyMode ?? 0o600;
  const policyPath = join(parentDir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(policyPayload), {
    mode: policyMode,
  });
  chmodSync(policyPath, policyMode);

  return {
    root,
    chainTop,
    grandparentDir,
    parentDir,
    policyPath,
    stateRoot,
    userHome,
    workingFolder,
    childPath,
    policyPayload,
    ownerUidForPath: makeRootChainOwnership(
      chainTop,
      policyPath,
      options?.ownerOverrides,
    ),
  };
}

export function buildRootChainFixtureCli(
  fx: RootChainFixture,
  options?: {
    readonly policyPath?: string;
    readonly ownerUidForPath?: (path: string, statUid: number) => number;
    readonly onAdapterRead?: () => void;
  },
): ReturnType<typeof testBuild> {
  return testBuild({
    policyPath: options?.policyPath ?? fx.policyPath,
    stateRoot: fx.stateRoot,
    opPath: join(fx.root, "unused-op"),
    opSha256: "0".repeat(64),
    userHome: fx.userHome,
    chainTop: fx.chainTop,
    ownerUidForPath: options?.ownerUidForPath ?? fx.ownerUidForPath,
    inMemorySecrets: new Map([
      ["memory://mem-scope/item", "root-chain-secret"],
    ]),
    ...(options?.onAdapterRead === undefined
      ? {}
      : { onInMemoryRead: options.onAdapterRead }),
  });
}

export async function expectPolicyInvalidWithZeroAdapterCalls(
  fx: RootChainFixture,
  options?: {
    readonly policyPath?: string;
    readonly ownerUidForPath?: (path: string, statUid: number) => number;
  },
): Promise<void> {
  let adapterCalls = 0;
  const built = buildRootChainFixtureCli(fx, {
    ...options,
    onAdapterRead: () => {
      adapterCalls += 1;
    },
  });
  const checkResult = await runInProcess(
    built.contract,
    built.setup,
  )(["check", "--json"]);
  expect(checkResult).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
    },
  });
  const execResult = await runInProcess(
    built.contract,
    built.setup,
  )([
    "exec",
    "--label",
    "root-chain-rule",
    "--program",
    fx.childPath,
    "--json",
  ]);
  expect(execResult).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
    },
  });
  expect(adapterCalls).toBe(0);
}

export function generateInvalidDirModes(): readonly number[] {
  const modes: number[] = [];
  for (const groupBits of [0, 2, 3, 6, 7]) {
    for (const otherBits of [0, 2, 3, 6, 7]) {
      const mode = (7 << 6) | (groupBits << 3) | otherBits;
      if ((mode & 0o022) !== 0) modes.push(mode);
    }
  }
  return modes;
}

export function generateInvalidFileModes(
  allowlisted: ReadonlySet<number> = new Set([0o400, 0o600, 0o440, 0o640]),
): readonly number[] {
  const modes: number[] = [];
  for (const ownerBits of [4, 6, 7]) {
    for (const groupBits of [0, 2, 4, 6, 7]) {
      for (const otherBits of [0, 2, 4, 6]) {
        const mode = (ownerBits << 6) | (groupBits << 3) | otherBits;
        if (!allowlisted.has(mode)) modes.push(mode);
      }
    }
  }
  return modes;
}

export function createCheck4TokenFixture(root: string): {
  readonly userHome: string;
  readonly workingFolder: string;
  readonly stateRoot: string;
  readonly validTokenPath: string;
  readonly opDouble: { readonly path: string; readonly sha256: string };
  readonly childPath: string;
  readonly rootPolicyPath: string;
  readonly directLivePolicyPath: string;
} {
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const stateRoot = join(root, "state");
  mkdirSync(userHome, { recursive: true, mode: 0o700 });
  mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

  const validTokenPath = join(root, "sa-token-check4");
  writeFileSync(validTokenPath, "ops_check4_valid_token\n", { mode: 0o400 });
  chmodSync(validTokenPath, 0o400);

  const opDouble = writeOpDouble(root, {
    recordFile: join(root, "op-check4.jsonl"),
    secretValue: "check4-secret",
  });
  const childPath = writeFixtureChild(root, {
    secretSha256: sha256Hex("check4-secret"),
    args: [],
    workingFolder,
    home: userHome,
  });
  const rootPolicyPath = writePolicyFile(
    join(root, "root-policy-dir"),
    "policy.json",
    {
      scopes: {
        "fixture-scope": {
          adapter: "service-account",
          vaultId: makeFixtureId("a"),
          tokenSource: { kind: "host-secret-file", path: validTokenPath },
        },
      },
      rules: [
        {
          label: "check4-rule",
          name: "Check 4 rule",
          program: childPath,
          args: [],
          cwd: workingFolder,
          secrets: [
            {
              scope: "fixture-scope",
              reference: makeFixtureOpReference("a", "b", "credential"),
            },
          ],
        },
      ],
    },
  );
  const directLivePolicyPath = writePolicyFile(
    join(root, "live-direct-policy-dir"),
    "policy.json",
    {
      scopes: {
        "keychain-scope": {
          adapter: "keychain",
          service: "fixture.check4.service",
        },
      },
      rules: [
        {
          label: "live-direct-rule",
          name: "Live direct fixture rule",
          program: childPath,
          args: [],
          cwd: workingFolder,
          secrets: [
            {
              scope: "keychain-scope",
              reference: "keychain://fixture.check4.service/acct",
            },
          ],
        },
      ],
    },
    { folderMode: 0o700, fileMode: 0o600 },
  );
  return {
    userHome,
    workingFolder,
    stateRoot,
    validTokenPath,
    opDouble,
    childPath,
    rootPolicyPath,
    directLivePolicyPath,
  };
}

export function createCrAndEmptyServiceAccountFixtures(root: string): {
  readonly crBuilt: ReturnType<typeof testBuild>;
  readonly crChild: string;
  readonly emptyBuilt: ReturnType<typeof testBuild>;
  readonly markerChild: string;
  readonly childMarker: string;
} {
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const stateRoot = join(root, "state");
  mkdirSync(userHome, { recursive: true });
  mkdirSync(workingFolder, { recursive: true });

  const tokenPath = join(root, "sa-token");
  writeFileSync(tokenPath, `ops_host_${randomBytes(8).toString("hex")}\n`, {
    mode: 0o600,
  });

  const crSecret = "secret-ending-with-cr\r";
  const crOp = writeOpDouble(root, {
    recordFile: join(root, "op-cr-record.json"),
    secretValue: crSecret,
  });
  const crChild = writeFixtureChild(root, {
    secretSha256: sha256Hex(crSecret),
    args: [],
    workingFolder,
    home: userHome,
  });
  const crPolicyPath = writePolicyFile(
    join(root, "policy-cr-dir"),
    "policy-cr.json",
    {
      scopes: {
        "fixture-scope": {
          adapter: "service-account",
          vaultId: makeFixtureId("a"),
          tokenSource: { kind: "host-secret-file", path: tokenPath },
        },
      },
      rules: [
        {
          label: "cr-secret",
          name: "CR secret",
          program: crChild,
          args: [],
          cwd: workingFolder,
          secrets: [
            {
              scope: "fixture-scope",
              reference: makeFixtureOpReference("a", "b", "credential"),
            },
          ],
        },
      ],
    },
  );
  const crBuilt = testBuild({
    policyPath: crPolicyPath,
    stateRoot,
    opPath: crOp.path,
    opSha256: crOp.sha256,
    userHome,
    chainTop: dirname(crPolicyPath),
    ownerUidForPath: makeRootChainOwnership(
      dirname(crPolicyPath),
      crPolicyPath,
    ),
  });

  const emptyRoot = join(root, "empty-case");
  mkdirSync(emptyRoot, { recursive: true });
  const emptyOp = writeOpDouble(emptyRoot, {
    recordFile: join(emptyRoot, "op-empty-record.json"),
    secretValue: "",
    mode: "empty",
  });
  const childMarker = join(emptyRoot, "child-ran.txt");
  const markerChild = join(emptyRoot, "marker-child.ts");
  writeFileSync(
    markerChild,
    `#!${process.execPath}
import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(childMarker)}, "spawned");
process.exit(0);
`,
    { mode: 0o700 },
  );
  chmodSync(markerChild, 0o700);
  const emptyPolicyPath = writePolicyFile(
    join(emptyRoot, "policy-empty-dir"),
    "policy-empty.json",
    {
      scopes: {
        "fixture-scope": {
          adapter: "service-account",
          vaultId: makeFixtureId("a"),
          tokenSource: { kind: "host-secret-file", path: tokenPath },
        },
      },
      rules: [
        {
          label: "empty-secret",
          name: "Empty secret",
          program: markerChild,
          args: [],
          cwd: workingFolder,
          secrets: [
            {
              scope: "fixture-scope",
              reference: makeFixtureOpReference("a", "b", "credential"),
            },
          ],
        },
      ],
    },
  );
  const emptyBuilt = testBuild({
    policyPath: emptyPolicyPath,
    stateRoot: join(emptyRoot, "state"),
    opPath: emptyOp.path,
    opSha256: emptyOp.sha256,
    userHome,
    chainTop: dirname(emptyPolicyPath),
    ownerUidForPath: makeRootChainOwnership(
      dirname(emptyPolicyPath),
      emptyPolicyPath,
    ),
  });
  return { crBuilt, crChild, emptyBuilt, markerChild, childMarker };
}
