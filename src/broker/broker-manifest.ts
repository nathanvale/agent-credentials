import type { HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  checkRecordKeys,
  type PolicyDigest,
  readAbsolutePath,
  readPolicyDigest,
  readRecordMap,
} from "../shared/secret-references.ts";
import { checkBrokerSocketPath } from "../shared/token-secret-file.ts";

const brokerUserIdBrand: unique symbol = Symbol("BrokerUserId");

type BrokerUserId = {
  readonly [brokerUserIdBrand]: "BrokerUserId";
  readonly value: number;
};

type RootOwnedFileReader = (input: {
  readonly filePath: AbsolutePath;
  readonly host: Pick<HostSeam, "ownerUidForPath" | "chainTop">;
  readonly allowedModes: ReadonlySet<number>;
  readonly maxBytes: number;
  readonly expectedGid?: number;
}) => { readonly ok: true; readonly text: string } | { readonly ok: false };

export type BrokerManifest = {
  readonly policyPath: AbsolutePath;
  readonly policySha256?: PolicyDigest;
  readonly stateRoot: AbsolutePath;
  readonly socketPath: AbsolutePath;
  readonly socketMode: number;
  readonly brokerUid: BrokerUserId;
  readonly runnerUid: BrokerUserId;
  readonly runnerGid: BrokerUserId;
  readonly allowedPeerUids: readonly [BrokerUserId, ...BrokerUserId[]];
  readonly opPath: AbsolutePath;
  readonly opSha256: PolicyDigest;
};

type BrokerManifestRefusalReason = "manifest-unreadable" | "manifest-invalid";

type BrokerManifestRead =
  | { readonly ok: true; readonly manifest: BrokerManifest }
  | { readonly ok: false; readonly reason: BrokerManifestRefusalReason };

const brokerManifestAllowedModes = new Set([0o440]);
const brokerManifestMaxBytes = 64 * 1024;
const maxUserId = 2_147_483_647;
const defaultBrokerSocketMode = 0o660;
const allowedSocketModes = new Set([0o600, 0o660, 0o666]);

const brokerManifestKeys = new Set([
  "policyPath",
  "policySha256",
  "stateRoot",
  "socketPath",
  "socketMode",
  "brokerUid",
  "runnerUid",
  "runnerGid",
  "allowedPeerUids",
  "opPath",
  "opSha256",
]);

function readBrokerUserId(raw: unknown): BrokerUserId | undefined {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 1 ||
    raw > maxUserId
  )
    return undefined;
  return Object.freeze({
    [brokerUserIdBrand]: "BrokerUserId" as const,
    value: raw,
  });
}

function readAllowedPeerUids(
  raw: unknown,
): readonly [BrokerUserId, ...BrokerUserId[]] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) return undefined;
  const parsed: BrokerUserId[] = [];
  const seen = new Set<number>();
  for (const item of raw) {
    const uid = readBrokerUserId(item);
    if (uid === undefined || seen.has(uid.value)) return undefined;
    seen.add(uid.value);
    parsed.push(uid);
  }
  const [first, ...rest] = parsed;
  if (first === undefined) return undefined;
  return Object.freeze([first, ...rest] as const);
}

function readManifestSocketMode(raw: unknown): number | undefined {
  if (raw === undefined) return defaultBrokerSocketMode;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw)) return undefined;
  return allowedSocketModes.has(raw) ? raw : undefined;
}

function areUserIdsDisjoint(
  brokerUid: BrokerUserId,
  runnerUid: BrokerUserId,
  allowedPeerUids: readonly [BrokerUserId, ...BrokerUserId[]],
): boolean {
  if (brokerUid.value === runnerUid.value) return false;
  for (const peerUid of allowedPeerUids) {
    if (
      peerUid.value === brokerUid.value ||
      peerUid.value === runnerUid.value
    ) {
      return false;
    }
  }
  return true;
}

function parseBrokerManifestFields(
  fields: ReadonlyMap<string, unknown>,
): BrokerManifest | undefined {
  if (!checkRecordKeys(fields, brokerManifestKeys)) return undefined;

  const policyPath = readAbsolutePath(fields.get("policyPath"));
  const stateRoot = readAbsolutePath(fields.get("stateRoot"));
  const socketPath = readAbsolutePath(fields.get("socketPath"));
  const socketMode = readManifestSocketMode(fields.get("socketMode"));
  const brokerUid = readBrokerUserId(fields.get("brokerUid"));
  const runnerUid = readBrokerUserId(fields.get("runnerUid"));
  const runnerGid = readBrokerUserId(fields.get("runnerGid"));
  const allowedPeerUids = readAllowedPeerUids(fields.get("allowedPeerUids"));
  const opPath = readAbsolutePath(fields.get("opPath"));
  const opSha256 = readPolicyDigest(fields.get("opSha256"));

  const rawPolicySha256 = fields.get("policySha256");
  const policySha256 =
    rawPolicySha256 === undefined
      ? undefined
      : readPolicyDigest(rawPolicySha256);
  if (rawPolicySha256 !== undefined && policySha256 === undefined)
    return undefined;

  if (
    policyPath === undefined ||
    stateRoot === undefined ||
    socketPath === undefined ||
    !checkBrokerSocketPath(socketPath) ||
    socketMode === undefined ||
    brokerUid === undefined ||
    runnerUid === undefined ||
    runnerGid === undefined ||
    allowedPeerUids === undefined ||
    opPath === undefined ||
    opSha256 === undefined
  )
    return undefined;

  if (!areUserIdsDisjoint(brokerUid, runnerUid, allowedPeerUids))
    return undefined;

  return Object.freeze({
    policyPath,
    ...(policySha256 === undefined ? {} : { policySha256 }),
    stateRoot,
    socketPath,
    socketMode,
    brokerUid,
    runnerUid,
    runnerGid,
    allowedPeerUids,
    opPath,
    opSha256,
  });
}

export function readBrokerManifest(
  manifestPath: AbsolutePath,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
  readRootFile: RootOwnedFileReader,
  expectedGid?: number,
): BrokerManifestRead {
  const opened = readRootFile({
    filePath: manifestPath,
    host,
    allowedModes: brokerManifestAllowedModes,
    maxBytes: brokerManifestMaxBytes,
    ...(expectedGid === undefined ? {} : { expectedGid }),
  });
  if (!opened.ok) {
    return { ok: false, reason: "manifest-unreadable" };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(opened.text);
  } catch {
    return { ok: false, reason: "manifest-invalid" };
  }

  const fields = readRecordMap(parsedJson);
  if (fields === undefined) {
    return { ok: false, reason: "manifest-invalid" };
  }

  const manifest = parseBrokerManifestFields(fields);
  if (manifest === undefined) {
    return { ok: false, reason: "manifest-invalid" };
  }

  return { ok: true, manifest };
}
