import {
  chmodSync,
  mkdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import type {
  checkOwnerChain,
  OwnerChainCheck,
} from "../../src/shared/owner-chain.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import type { Randomness } from "./launch-plan-fixtures.ts";
import { testFolder } from "./test-folder.ts";

export type OwnerExpectation = Parameters<
  typeof checkOwnerChain
>[0]["expected"];

export type OwnerChainCondition = Extract<
  OwnerChainCheck,
  { readonly ok: false }
>["condition"];

const rootUid = 0;
export const serviceUid = 4_242;
export const strangerUid = 5_151;

export const ownerExpectations = {
  rootOnly: { kind: "root-only" },
  rootOnlyPrivate: { kind: "root-only-private" },
  rootAndServiceUser: {
    kind: "root-and-service-user",
    serviceUser: { kind: "found", uid: serviceUid },
  },
} as const satisfies Readonly<Record<string, OwnerExpectation>>;

type PlantedComponent = {
  readonly name: string;
  readonly owner: number;
  readonly sharedBits: number;
};

export type PlantedChain = {
  readonly folders: readonly PlantedComponent[];
  readonly leaf: PlantedComponent & { readonly shape: "file" | "folder" };
};

export type OwnerChainWorkspace = {
  readonly root: string;
  readonly chainTop: string;
  readonly leafPath: string;
  readonly componentPath: (depth: number) => string;
  readonly host: {
    readonly chainTop: ReturnType<typeof requireAbsolutePath>;
    readonly ownerUidForPath: (path: string, statUid: number) => number;
  };
};

export const cleanChain: PlantedChain = {
  folders: [
    { name: "outer", owner: rootUid, sharedBits: 0o055 },
    { name: "inner", owner: rootUid, sharedBits: 0o055 },
  ],
  leaf: { name: "leaf", owner: rootUid, sharedBits: 0, shape: "file" },
};

export function plantOwnerChain(chain: PlantedChain): OwnerChainWorkspace {
  const root = testFolder("ac102-owner-chain-");
  const chainTop = join(root, "top");
  mkdirSync(chainTop, { mode: 0o755 });
  chmodSync(chainTop, 0o755);
  const owners = new Map<string, number>([[chainTop, rootUid]]);
  const paths: string[] = [];
  let current = chainTop;
  for (const folder of chain.folders) {
    current = join(current, folder.name);
    mkdirSync(current);
    owners.set(current, folder.owner);
    paths.push(current);
  }
  const leafPath = join(current, chain.leaf.name);
  if (chain.leaf.shape === "file") {
    writeFileSync(leafPath, "leaf");
    chmodSync(leafPath, 0o600 | chain.leaf.sharedBits);
  } else {
    mkdirSync(leafPath);
    chmodSync(leafPath, 0o700 | chain.leaf.sharedBits);
  }
  owners.set(leafPath, chain.leaf.owner);
  paths.push(leafPath);
  chain.folders.forEach((folder, depth) => {
    const path = paths[depth];
    if (path !== undefined) chmodSync(path, 0o700 | folder.sharedBits);
  });
  return {
    root,
    chainTop,
    leafPath,
    componentPath: (depth) => {
      const path = paths[depth];
      if (path === undefined) {
        throw new Error(`The planted chain has no component ${String(depth)}.`);
      }
      return path;
    },
    host: {
      chainTop: requireAbsolutePath(chainTop, "chainTop"),
      ownerUidForPath: (path, statUid) => owners.get(path) ?? statUid,
    },
  };
}

export function removeOwnerChain(workspace: OwnerChainWorkspace): void {
  rmSync(workspace.root, { recursive: true, force: true });
}

export function replaceWithLink(path: string, target: string): void {
  rmSync(path, { recursive: true, force: true });
  symlinkSync(target, path);
}

const sharedBitConditions: readonly (readonly [number, OwnerChainCondition])[] =
  [
    [0o020, "group-write"],
    [0o002, "world-write"],
    [0o040, "group-read"],
    [0o004, "world-read"],
    [0o010, "group-execute"],
    [0o001, "world-execute"],
  ];

function firstRefusedBit(
  sharedBits: number,
  refusedBits: number,
): OwnerChainCondition | undefined {
  return sharedBitConditions.find(
    ([bit]) => (sharedBits & refusedBits & bit) !== 0,
  )?.[1];
}

function refusedLeafBits(expected: OwnerExpectation): number {
  switch (expected.kind) {
    case "root-only":
      return 0o022;
    case "root-only-private":
      return 0o077;
    case "root-and-service-user":
      return 0o002;
    default: {
      const unhandled: never = expected;
      return unhandled;
    }
  }
}

function leafOwnerPasses(owner: number, expected: OwnerExpectation): boolean {
  if (owner === rootUid) return true;
  return (
    expected.kind === "root-and-service-user" &&
    expected.serviceUser.kind === "found" &&
    expected.serviceUser.uid === owner
  );
}

export function expectedOwnerChainCheck(
  chain: PlantedChain,
  workspace: OwnerChainWorkspace,
  expected: OwnerExpectation,
): OwnerChainCheck {
  for (const [depth, folder] of chain.folders.entries()) {
    const condition =
      folder.owner === rootUid
        ? firstRefusedBit(folder.sharedBits, 0o022)
        : "owner";
    if (condition !== undefined) {
      return {
        ok: false,
        component: workspace.componentPath(depth),
        role: "folder",
        condition,
      };
    }
  }
  const condition = leafOwnerPasses(chain.leaf.owner, expected)
    ? firstRefusedBit(chain.leaf.sharedBits, refusedLeafBits(expected))
    : "owner";
  return condition === undefined
    ? { ok: true }
    : {
        ok: false,
        component: workspace.leafPath,
        role: "leaf",
        condition,
      };
}

const generatedFolderOwners = [
  rootUid,
  rootUid,
  rootUid,
  rootUid,
  rootUid,
  rootUid,
  rootUid,
  rootUid,
  serviceUid,
  strangerUid,
] as const;
const generatedFolderBits = [
  0, 0o055, 0o055, 0o050, 0o005, 0o044, 0o011, 0o055, 0o020, 0o002,
] as const;
const generatedLeafOwners = [
  rootUid,
  rootUid,
  rootUid,
  serviceUid,
  strangerUid,
] as const;
const generatedLeafBits = [
  0, 0, 0o055, 0o040, 0o004, 0o010, 0o001, 0o020, 0o002, 0o077,
] as const;

export function generateOwnerChain(random: Randomness): PlantedChain {
  const depth = random.integer(1, 4);
  const folders: PlantedComponent[] = [];
  for (let index = 0; index < depth; index += 1) {
    folders.push({
      name: `folder-${String(index)}`,
      owner: random.pick(generatedFolderOwners),
      sharedBits: random.pick(generatedFolderBits),
    });
  }
  return {
    folders,
    leaf: {
      name: "leaf",
      owner: random.pick(generatedLeafOwners),
      sharedBits: random.pick(generatedLeafBits),
      shape: random.pick(["file", "folder"] as const),
    },
  };
}
