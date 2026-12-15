import { lstatSync, type Stats } from "node:fs";
import { dirname } from "node:path";
import type { HostSeam } from "./host-seam.ts";
import type { AbsolutePath } from "./secret-references.ts";
import { checkFilePath } from "./token-secret-file.ts";

export type ServiceUserRead =
  | { readonly kind: "found"; readonly uid: number }
  | { readonly kind: "absent" };

type OwnerExpectation =
  | { readonly kind: "root-only" }
  | { readonly kind: "root-only-private" }
  | {
      readonly kind: "root-and-service-user";
      readonly serviceUser: ServiceUserRead;
    };

type OwnerChainCondition =
  | "outside-chain-top"
  | "missing"
  | "unreadable"
  | "linked"
  | "not-folder"
  | "not-file-or-folder"
  | "owner"
  | "group-write"
  | "world-write"
  | "group-read"
  | "world-read"
  | "group-execute"
  | "world-execute";

type OwnerChainFailure = {
  readonly ok: false;
  readonly component: string;
  readonly role: "folder" | "leaf";
  readonly condition: OwnerChainCondition;
};

export type OwnerChainCheck = { readonly ok: true } | OwnerChainFailure;

type OwnerChainHost = Pick<HostSeam, "ownerUidForPath" | "chainTop">;

const rootUid = 0;
const groupAndWorldWriteBits = 0o022;
const groupAndWorldBits = 0o077;
const worldWriteBit = 0o002;

const sharedBitConditions = [
  [0o020, "group-write"],
  [worldWriteBit, "world-write"],
  [0o040, "group-read"],
  [0o004, "world-read"],
  [0o010, "group-execute"],
  [0o001, "world-execute"],
] as const satisfies readonly (readonly [number, OwnerChainCondition])[];

type ComponentRead =
  | { readonly kind: "read"; readonly stat: Stats }
  | { readonly kind: "refused"; readonly condition: OwnerChainCondition };

function readComponent(path: string): ComponentRead {
  let stat: Stats | undefined;
  try {
    stat = lstatSync(path, { throwIfNoEntry: false });
  } catch {
    return { kind: "refused", condition: "unreadable" };
  }
  if (stat === undefined) return { kind: "refused", condition: "missing" };
  if (stat.isSymbolicLink() || !checkFilePath(path)) {
    return { kind: "refused", condition: "linked" };
  }
  return { kind: "read", stat };
}

function refusedBitCondition(
  mode: number,
  refusedBits: number,
): OwnerChainCondition | undefined {
  return sharedBitConditions.find(
    ([bit]) => (mode & refusedBits & bit) !== 0,
  )?.[1];
}

function folderCondition(
  path: string,
  host: OwnerChainHost,
): OwnerChainCondition | undefined {
  const component = readComponent(path);
  if (component.kind === "refused") return component.condition;
  if (!component.stat.isDirectory()) return "not-folder";
  if (host.ownerUidForPath(path, component.stat.uid) !== rootUid) {
    return "owner";
  }
  return refusedBitCondition(component.stat.mode, groupAndWorldWriteBits);
}

function refusedLeafBits(expected: OwnerExpectation): number {
  switch (expected.kind) {
    case "root-only":
      return groupAndWorldWriteBits;
    case "root-only-private":
      return groupAndWorldBits;
    case "root-and-service-user":
      return worldWriteBit;
    default: {
      const unhandled: never = expected;
      return unhandled;
    }
  }
}

function checkLeafOwner(ownerUid: number, expected: OwnerExpectation): boolean {
  if (ownerUid === rootUid) return true;
  switch (expected.kind) {
    case "root-only":
    case "root-only-private":
      return false;
    case "root-and-service-user":
      return (
        expected.serviceUser.kind === "found" &&
        expected.serviceUser.uid === ownerUid
      );
    default: {
      const unhandled: never = expected;
      return unhandled;
    }
  }
}

function leafCondition(
  path: string,
  host: OwnerChainHost,
  expected: OwnerExpectation,
): OwnerChainCondition | undefined {
  const component = readComponent(path);
  if (component.kind === "refused") return component.condition;
  if (!component.stat.isFile() && !component.stat.isDirectory()) {
    return "not-file-or-folder";
  }
  if (
    !checkLeafOwner(host.ownerUidForPath(path, component.stat.uid), expected)
  ) {
    return "owner";
  }
  return refusedBitCondition(component.stat.mode, refusedLeafBits(expected));
}

function foldersFromTop(top: string, path: string): string[] {
  const folders: string[] = [];
  let current = dirname(path);
  for (;;) {
    folders.unshift(current);
    if (current === top) return folders;
    const parent = dirname(current);
    if (parent === current) return folders;
    current = parent;
  }
}

export function checkOwnerChainFolders(
  host: OwnerChainHost,
  path: AbsolutePath,
): OwnerChainCheck {
  const top = host.chainTop.value;
  const prefix = top === "/" ? "/" : `${top}/`;
  if (path.value === top || !path.value.startsWith(prefix)) {
    return {
      ok: false,
      component: path.value,
      role: "leaf",
      condition: "outside-chain-top",
    };
  }
  for (const folder of foldersFromTop(top, path.value)) {
    const condition = folderCondition(folder, host);
    if (condition !== undefined) {
      return { ok: false, component: folder, role: "folder", condition };
    }
  }
  return { ok: true };
}

export function checkOwnerChain(input: {
  readonly host: OwnerChainHost;
  readonly path: AbsolutePath;
  readonly expected: OwnerExpectation;
}): OwnerChainCheck {
  const folders = checkOwnerChainFolders(input.host, input.path);
  if (!folders.ok) return folders;
  const condition = leafCondition(input.path.value, input.host, input.expected);
  return condition === undefined
    ? { ok: true }
    : {
        ok: false,
        component: input.path.value,
        role: "leaf",
        condition,
      };
}

export function formatOwnerChainFailure(failure: OwnerChainFailure): string {
  return `${failure.component} (${failure.role}: ${failure.condition})`;
}
