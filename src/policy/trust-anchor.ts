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

type LocalLinuxServiceTrustAnchor = {
  readonly kind: "local-linux-service";
  readonly policyPath: AbsolutePath;
  readonly opPath: AbsolutePath;
  readonly opSha256: PolicyDigest;
  readonly policySha256?: PolicyDigest;
};

export type TrustAnchor =
  | LocalMacosTrustAnchor
  | BrokerClientTrustAnchor
  | LocalLinuxServiceTrustAnchor;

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

const localLinuxServiceTrustAnchorKeys = new Set([
  "kind",
  "policyPath",
  "opPath",
  "opSha256",
  "policySha256",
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

export function serviceTrustAnchorPath(): AbsolutePath {
  return requireAbsolutePath(
    join("/", "etc", "agent-credentials", "service-anchor.json"),
    "serviceTrustAnchorPath",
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

function defaultLinuxOpPath(): AbsolutePath {
  return requireAbsolutePath(join("/", "usr", "bin", "op"), "opPath");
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

function readOptionalPolicySha256(
  fields: ReadonlyMap<string, unknown>,
):
  | { readonly ok: true; readonly digest?: PolicyDigest }
  | { readonly ok: false } {
  const raw = fields.get("policySha256");
  if (raw === undefined) return { ok: true };
  const parsed = readPolicyDigest(raw);
  return parsed === undefined ? { ok: false } : { ok: true, digest: parsed };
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
  const policyDigest = readOptionalPolicySha256(fields);
  if (opPath === undefined || !policyDigest.ok) return undefined;

  return Object.freeze({
    kind: "local-macos" as const,
    policyPath,
    stateRoot,
    opPath,
    ...(policyDigest.digest === undefined
      ? {}
      : { policySha256: policyDigest.digest }),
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

function parseLocalLinuxServiceTrustAnchor(
  fields: ReadonlyMap<string, unknown>,
): LocalLinuxServiceTrustAnchor | undefined {
  if (!checkRecordKeys(fields, localLinuxServiceTrustAnchorKeys)) {
    return undefined;
  }
  if (fields.get("kind") !== "local-linux-service") return undefined;

  const policyPath = readAbsolutePath(fields.get("policyPath"));
  const opSha256 = readPolicyDigest(fields.get("opSha256"));
  if (policyPath === undefined || opSha256 === undefined) return undefined;

  const rawOpPath = fields.get("opPath");
  const opPath =
    rawOpPath === undefined
      ? defaultLinuxOpPath()
      : readAbsolutePath(rawOpPath);
  const policyDigest = readOptionalPolicySha256(fields);
  if (opPath === undefined || !policyDigest.ok) return undefined;

  return Object.freeze({
    kind: "local-linux-service" as const,
    policyPath,
    opPath,
    opSha256,
    ...(policyDigest.digest === undefined
      ? {}
      : { policySha256: policyDigest.digest }),
  });
}

function parseAnchorForPlatform(
  fields: ReadonlyMap<string, unknown>,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop" | "platform">,
): TrustAnchorRead {
  const rawKind = fields.get("kind");
  if (host.platform === "darwin") {
    if (rawKind === "broker-client" || rawKind === "local-linux-service") {
      return { ok: false, reason: "unsupported-platform" };
    }
    const anchor = parseLocalMacosTrustAnchor(fields);
    return anchor === undefined
      ? { ok: false, reason: "anchor-invalid" }
      : { ok: true, anchor };
  }
  if (rawKind === "local-macos") {
    return { ok: false, reason: "unsupported-platform" };
  }
  const anchor =
    rawKind === "local-linux-service"
      ? parseLocalLinuxServiceTrustAnchor(fields)
      : parseBrokerClientTrustAnchor(fields, host);
  return anchor === undefined
    ? { ok: false, reason: "anchor-invalid" }
    : { ok: true, anchor };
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
  return parseAnchorForPlatform(fields, host);
}
