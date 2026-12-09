import { dirname, join } from "node:path";
import type { HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  checkRecordKeys,
  type Milliseconds,
  type PolicyDigest,
  readAbsolutePath,
  readMilliseconds,
  readPolicyDigest,
  readRecordMap,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import { checkBrokerSocketPath } from "../shared/token-secret-file.ts";
import { readRootOwnedFile, validateRootChain } from "./root-chain.ts";

const brokerUidBrand: unique symbol = Symbol("BrokerUid");

type BrokerUid = {
  readonly [brokerUidBrand]: "BrokerUid";
  readonly value: number;
};

type LocalMacosTrustAnchor = {
  readonly kind: "local-macos";
  readonly policyPath: AbsolutePath;
  readonly stateRoot: AbsolutePath;
  readonly opPath: AbsolutePath;
  readonly policySha256?: PolicyDigest;
};

type BrokerClientTrustAnchor = {
  readonly kind: "broker-client";
  readonly socketPath: AbsolutePath;
  readonly timeoutMs: Milliseconds;
  readonly brokerUid?: BrokerUid;
};

export type TrustAnchor = LocalMacosTrustAnchor | BrokerClientTrustAnchor;

export type TrustAnchorRefusalReason =
  | "unsupported-platform"
  | "anchor-unreadable"
  | "anchor-invalid";

type TrustAnchorRead =
  | { readonly ok: true; readonly anchor: TrustAnchor }
  | { readonly ok: false; readonly reason: TrustAnchorRefusalReason };

const trustAnchorAllowedModes = new Set([0o444, 0o644]);
const trustAnchorMaxBytes = 64 * 1024;
const brokerSocketParentAllowedModes = new Set([0o755, 0o750]);
const brokerDefaultTimeoutMilliseconds = 630_000;
const brokerMinTimeoutMilliseconds = 1_000;
const brokerMaxTimeoutMilliseconds = 660_000;
const maxBrokerUid = 2_147_483_647;

const localMacosTrustAnchorKeys = new Set([
  "kind",
  "policyPath",
  "stateRoot",
  "opPath",
  "policySha256",
]);

const brokerClientTrustAnchorKeys = new Set([
  "kind",
  "socketPath",
  "timeoutMs",
  "brokerUid",
]);

export function releaseTrustAnchorPath(): AbsolutePath {
  return requireAbsolutePath(
    join("/", "private", "etc", "agent-credentials", "trust-anchor.json"),
    "trustAnchorPath",
  );
}

export function brokerTrustAnchorPath(): AbsolutePath {
  return requireAbsolutePath(
    join("/", "etc", "agent-credentials", "trust-anchor.json"),
    "trustAnchorPath",
  );
}

export function trustAnchorPathForPlatform(
  platform: NodeJS.Platform,
): AbsolutePath {
  return platform === "linux"
    ? brokerTrustAnchorPath()
    : releaseTrustAnchorPath();
}

function defaultMacosOpPath(): AbsolutePath {
  return requireAbsolutePath(
    join("/", "opt", "homebrew", "bin", "op"),
    "opPath",
  );
}

function readBrokerClientTimeout(raw: unknown): Milliseconds | undefined {
  const value = raw === undefined ? brokerDefaultTimeoutMilliseconds : raw;
  const parsed = readMilliseconds(value);
  if (
    parsed === undefined ||
    parsed.value < brokerMinTimeoutMilliseconds ||
    parsed.value > brokerMaxTimeoutMilliseconds
  )
    return undefined;
  return parsed;
}

function parseLocalMacosTrustAnchor(
  fields: ReadonlyMap<string, unknown>,
): LocalMacosTrustAnchor | undefined {
  if (!checkRecordKeys(fields, localMacosTrustAnchorKeys)) return undefined;
  if (fields.get("kind") !== "local-macos") return undefined;

  const policyPath = readAbsolutePath(fields.get("policyPath"));
  const stateRoot = readAbsolutePath(fields.get("stateRoot"));
  if (policyPath === undefined || stateRoot === undefined) return undefined;

  const rawOpPath = fields.get("opPath");
  const opPath =
    rawOpPath === undefined
      ? defaultMacosOpPath()
      : readAbsolutePath(rawOpPath);
  if (opPath === undefined) return undefined;

  const rawPolicySha256 = fields.get("policySha256");
  const policySha256 =
    rawPolicySha256 === undefined
      ? undefined
      : readPolicyDigest(rawPolicySha256);
  if (rawPolicySha256 !== undefined && policySha256 === undefined)
    return undefined;

  return Object.freeze({
    kind: "local-macos" as const,
    policyPath,
    stateRoot,
    opPath,
    ...(policySha256 === undefined ? {} : { policySha256 }),
  });
}

function readBrokerUid(raw: unknown): BrokerUid | undefined {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 1 ||
    raw > maxBrokerUid
  )
    return undefined;
  return Object.freeze({
    [brokerUidBrand]: "BrokerUid" as const,
    value: raw,
  });
}

function parseBrokerClientTrustAnchor(
  fields: ReadonlyMap<string, unknown>,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
): BrokerClientTrustAnchor | undefined {
  if (!checkRecordKeys(fields, brokerClientTrustAnchorKeys)) return undefined;
  if (fields.get("kind") !== "broker-client") return undefined;

  const socketPath = readAbsolutePath(fields.get("socketPath"));
  if (
    socketPath === undefined ||
    !checkBrokerSocketPath(socketPath, brokerSocketParentAllowedModes)
  )
    return undefined;

  const socketParent = readAbsolutePath(dirname(socketPath.value));
  if (socketParent === undefined || !validateRootChain(socketParent, host))
    return undefined;

  const timeoutMs = readBrokerClientTimeout(fields.get("timeoutMs"));
  if (timeoutMs === undefined) return undefined;

  const rawBrokerUid = fields.get("brokerUid");
  const brokerUid =
    rawBrokerUid === undefined ? undefined : readBrokerUid(rawBrokerUid);
  if (rawBrokerUid !== undefined && brokerUid === undefined) return undefined;

  return Object.freeze({
    kind: "broker-client" as const,
    socketPath,
    timeoutMs,
    ...(brokerUid === undefined ? {} : { brokerUid }),
  });
}

export function readTrustAnchor(
  trustAnchorPath: AbsolutePath,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop" | "platform">,
): TrustAnchorRead {
  if (host.platform !== "darwin" && host.platform !== "linux") {
    return { ok: false, reason: "unsupported-platform" };
  }

  const opened = readRootOwnedFile({
    filePath: trustAnchorPath,
    host,
    allowedModes: trustAnchorAllowedModes,
    maxBytes: trustAnchorMaxBytes,
  });
  if (!opened.ok) {
    return { ok: false, reason: "anchor-unreadable" };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(opened.text);
  } catch {
    return { ok: false, reason: "anchor-invalid" };
  }

  const fields = readRecordMap(parsedJson);
  if (fields === undefined) {
    return { ok: false, reason: "anchor-invalid" };
  }

  const rawKind = fields.get("kind");
  if (host.platform === "darwin") {
    if (rawKind === "broker-client") {
      return { ok: false, reason: "unsupported-platform" };
    }
    const anchor = parseLocalMacosTrustAnchor(fields);
    if (anchor === undefined) {
      return { ok: false, reason: "anchor-invalid" };
    }
    return { ok: true, anchor };
  }

  if (rawKind === "local-macos") {
    return { ok: false, reason: "unsupported-platform" };
  }
  const anchor = parseBrokerClientTrustAnchor(fields, host);
  if (anchor === undefined) {
    return { ok: false, reason: "anchor-invalid" };
  }
  return { ok: true, anchor };
}
