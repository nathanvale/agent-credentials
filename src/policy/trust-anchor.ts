import { join } from "node:path";
import type { HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  type PolicyDigest,
  readAbsolutePath,
  readPolicyDigest,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import { readRootOwnedFile } from "./root-chain.ts";
import { checkRecordKeys, readRecordMap } from "./secret-scopes.ts";

type LocalMacosTrustAnchor = {
  readonly kind: "local-macos";
  readonly policyPath: AbsolutePath;
  readonly stateRoot: AbsolutePath;
  readonly opPath: AbsolutePath;
  readonly policySha256?: PolicyDigest;
};

export type TrustAnchorRefusalReason =
  | "unsupported-platform"
  | "anchor-unreadable"
  | "anchor-invalid";

type TrustAnchorRead =
  | { readonly ok: true; readonly anchor: LocalMacosTrustAnchor }
  | { readonly ok: false; readonly reason: TrustAnchorRefusalReason };

const trustAnchorAllowedModes = new Set([0o444, 0o644]);
const trustAnchorMaxBytes = 64 * 1024;
const trustAnchorKeys = new Set([
  "kind",
  "policyPath",
  "stateRoot",
  "opPath",
  "policySha256",
]);

export function releaseTrustAnchorPath(): AbsolutePath {
  return requireAbsolutePath(
    join("/", "private", "etc", "agent-credentials", "trust-anchor.json"),
    "trustAnchorPath",
  );
}

function defaultMacosOpPath(): AbsolutePath {
  return requireAbsolutePath(
    join("/", "opt", "homebrew", "bin", "op"),
    "opPath",
  );
}

function parseTrustAnchorFields(
  fields: ReadonlyMap<string, unknown>,
): LocalMacosTrustAnchor | undefined {
  if (!checkRecordKeys(fields, trustAnchorKeys)) return undefined;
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

export function readTrustAnchor(
  trustAnchorPath: AbsolutePath,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop" | "platform">,
): TrustAnchorRead {
  if (host.platform !== "darwin") {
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

  const anchor = parseTrustAnchorFields(fields);
  if (anchor === undefined) {
    return { ok: false, reason: "anchor-invalid" };
  }

  return { ok: true, anchor };
}
