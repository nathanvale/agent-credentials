import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { basename } from "node:path";

type ChecksumVerifyResult =
  | { readonly ok: true; readonly sha256: string }
  | {
      readonly ok: false;
      readonly code: "checksum-mismatch" | "invalid-checksums" | "io-error";
      readonly message: string;
    };

const sha256LinePattern = /^([0-9a-f]{64}) {2}([^\s/]+)$/;

function errorDetail(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function parseChecksumsManifest(
  text: string,
  checksumsPath: string,
):
  | { readonly ok: true; readonly entries: Map<string, string> }
  | { readonly ok: false; readonly message: string } {
  const entries = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    if (line === "") continue;
    const match = sha256LinePattern.exec(line);
    if (match === null || match[1] === undefined || match[2] === undefined) {
      return {
        ok: false,
        message: `Malformed line in ${checksumsPath}. Repair: fix or remove ${checksumsPath} and rerun bun run release:archive.`,
      };
    }
    if (entries.has(match[2])) {
      return {
        ok: false,
        message: `Duplicate SHA-256 entry for ${match[2]} in ${checksumsPath}. Repair: fix or remove ${checksumsPath} and rerun bun run release:archive.`,
      };
    }
    entries.set(match[2], match[1]);
  }
  return { ok: true, entries };
}

export function readExistingChecksums(
  checksumsPath: string,
):
  | { readonly ok: true; readonly entries: Map<string, string> }
  | { readonly ok: false; readonly message: string } {
  const stat = lstatSync(checksumsPath, { throwIfNoEntry: false });
  if (stat === undefined) {
    return { ok: true, entries: new Map<string, string>() };
  }
  if (!stat.isFile()) {
    return {
      ok: false,
      message: `Existing ${checksumsPath} is not a regular file. Repair: remove or replace ${checksumsPath} and rerun bun run release:archive.`,
    };
  }
  return parseChecksumsManifest(
    readFileSync(checksumsPath, "utf8"),
    checksumsPath,
  );
}

export function formatChecksums(entries: ReadonlyMap<string, string>): string {
  const sortedNames = [...entries.keys()].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
  return `${sortedNames.map((name) => `${entries.get(name) ?? ""}  ${name}`).join("\n")}\n`;
}

export function verifyReleaseArchiveChecksum(
  archivePath: string,
  checksumsPath: string,
): ChecksumVerifyResult {
  let checksumsText: string;
  let archiveBytes: Buffer;
  try {
    const archiveStat = lstatSync(archivePath);
    const checksumsStat = lstatSync(checksumsPath);
    if (!archiveStat.isFile() || !checksumsStat.isFile()) {
      return {
        ok: false,
        code: "io-error",
        message:
          "Archive and SHA256SUMS.txt must be regular files. Repair: regenerate the release archive.",
      };
    }
    checksumsText = readFileSync(checksumsPath, "utf8");
    archiveBytes = readFileSync(archivePath);
  } catch (error) {
    return {
      ok: false,
      code: "io-error",
      message: `Failed reading archive or checksums: ${errorDetail(error)}. Repair: verify file paths and permissions.`,
    };
  }

  const parsed = parseChecksumsManifest(checksumsText, checksumsPath);
  if (!parsed.ok) {
    return {
      ok: false,
      code: "invalid-checksums",
      message: parsed.message,
    };
  }
  const expectedFilename = basename(archivePath);
  const expectedSha256 = parsed.entries.get(expectedFilename);
  if (expectedSha256 === undefined) {
    return {
      ok: false,
      code: "invalid-checksums",
      message: `No valid SHA-256 entry for ${expectedFilename} in ${checksumsPath}. Repair: regenerate SHA256SUMS.txt with bun run release:archive.`,
    };
  }
  const actualSha256 = createHash("sha256").update(archiveBytes).digest("hex");
  if (actualSha256 !== expectedSha256) {
    return {
      ok: false,
      code: "checksum-mismatch",
      message: `SHA-256 mismatch for ${expectedFilename}: expected ${expectedSha256}, got ${actualSha256}. Repair: re-download or rebuild the release archive.`,
    };
  }
  return { ok: true, sha256: actualSha256 };
}
