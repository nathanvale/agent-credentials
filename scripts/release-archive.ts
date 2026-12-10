import { createHash } from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { basename, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { gzipSync } from "node:zlib";

const releaseVersionBrand: unique symbol = Symbol("ReleaseVersion");

type ReleaseVersion = {
  readonly [releaseVersionBrand]: "ReleaseVersion";
  readonly value: string;
};

type ReleaseArchivePlatform = "darwin-arm64" | "linux-x64" | "linux-arm64";

type ReleaseArchiveErrorCode =
  | "usage"
  | "version-mismatch"
  | "missing-input"
  | "io-error";

type ReleaseArchiveOptions = {
  readonly version: ReleaseVersion;
  readonly platform: ReleaseArchivePlatform;
  readonly inputDir: string;
  readonly outDir: string;
  readonly packageJsonPath?: string;
};

type ReleaseArchiveResult =
  | {
      readonly ok: true;
      readonly archivePath: string;
      readonly checksumsPath: string;
      readonly archiveFilename: string;
      readonly sha256: string;
    }
  | {
      readonly ok: false;
      readonly code: ReleaseArchiveErrorCode;
      readonly message: string;
    };

type ChecksumVerifyResult =
  | { readonly ok: true; readonly sha256: string }
  | {
      readonly ok: false;
      readonly code: "checksum-mismatch" | "invalid-checksums" | "io-error";
      readonly message: string;
    };

type TarEntry = {
  readonly path: string;
  readonly content: Buffer;
  readonly mode: number;
};

const releaseVersionPattern =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const sha256LinePattern = /^([0-9a-f]{64}) {2}([^\s/]+)$/;
const fixedArchiveMtimeSeconds = 1_767_225_600;
const tarBlockSize = 512;
const tarMaxNameBytes = 100;
const tarExecutableMode = 0o755;

const usageLine =
  "Usage: bun run release:archive --version <vX.Y.Z|X.Y.Z> --platform <darwin-arm64|linux-x64|linux-arm64> --input-dir <dir> --out-dir <dir> [--package-json <path>]";

const platformRequiredEntries: Readonly<
  Record<ReleaseArchivePlatform, readonly string[]>
> = {
  "darwin-arm64": ["credentials", "credentials-bin"],
  "linux-x64": ["credentials-bin", "credentials-broker"],
  "linux-arm64": ["credentials-bin", "credentials-broker"],
};

export function readReleaseVersion(raw: unknown): ReleaseVersion | undefined {
  if (typeof raw !== "string") return undefined;
  const normalized = raw.startsWith("v") ? raw.slice(1) : raw;
  if (!releaseVersionPattern.test(normalized)) return undefined;
  return Object.freeze({
    [releaseVersionBrand]: "ReleaseVersion" as const,
    value: normalized,
  });
}

function isReleaseArchivePlatform(
  value: string,
): value is ReleaseArchivePlatform {
  return (
    value === "darwin-arm64" || value === "linux-x64" || value === "linux-arm64"
  );
}

export function parseReleaseArchiveArgs(
  argv: readonly string[],
  cwd: string = process.cwd(),
):
  | { readonly ok: true; readonly options: ReleaseArchiveOptions }
  | { readonly ok: false; readonly code: "usage"; readonly message: string } {
  let values: {
    readonly version?: string;
    readonly platform?: string;
    readonly "input-dir"?: string;
    readonly "out-dir"?: string;
    readonly "package-json"?: string;
  };
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        version: { type: "string" },
        platform: { type: "string" },
        "input-dir": { type: "string" },
        "out-dir": { type: "string" },
        "package-json": { type: "string" },
      },
      strict: true,
      allowPositionals: false,
    }).values;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      code: "usage",
      message: `${detail}. Repair: ${usageLine}`,
    };
  }
  const rawVersion = values.version;
  const rawPlatform = values.platform;
  const rawInputDir = values["input-dir"];
  const rawOutDir = values["out-dir"];
  if (
    rawVersion === undefined ||
    rawPlatform === undefined ||
    rawInputDir === undefined ||
    rawInputDir.trim() === "" ||
    rawOutDir === undefined ||
    rawOutDir.trim() === ""
  ) {
    return {
      ok: false,
      code: "usage",
      message: `Missing required options (--version, --platform, --input-dir, --out-dir). Repair: ${usageLine}`,
    };
  }
  const version = readReleaseVersion(rawVersion);
  if (version === undefined) {
    return {
      ok: false,
      code: "usage",
      message: `Invalid --version "${rawVersion}". Repair: pass semantic version X.Y.Z or vX.Y.Z.`,
    };
  }
  if (!isReleaseArchivePlatform(rawPlatform)) {
    return {
      ok: false,
      code: "usage",
      message: `Invalid --platform "${rawPlatform}". Repair: pass darwin-arm64, linux-x64, or linux-arm64.`,
    };
  }
  const rawPackageJson = values["package-json"];
  return {
    ok: true,
    options: {
      version,
      platform: rawPlatform,
      inputDir: resolve(cwd, rawInputDir),
      outDir: resolve(cwd, rawOutDir),
      ...(rawPackageJson === undefined
        ? {}
        : { packageJsonPath: resolve(cwd, rawPackageJson) }),
    },
  };
}

function writeOctalField(
  header: Buffer,
  offset: number,
  length: number,
  value: number,
): void {
  const digits = value.toString(8).padStart(length - 1, "0");
  header.write(`${digits}\0`, offset, length, "ascii");
}

function buildUstarHeader(entry: TarEntry): Buffer {
  const nameBytes = Buffer.from(entry.path, "utf8");
  if (nameBytes.length === 0 || nameBytes.length > tarMaxNameBytes) {
    throw new Error(`Invalid archive entry path: ${entry.path}`);
  }
  const header = Buffer.alloc(tarBlockSize, 0);
  nameBytes.copy(header, 0);
  writeOctalField(header, 100, 8, entry.mode);
  writeOctalField(header, 108, 8, 0);
  writeOctalField(header, 116, 8, 0);
  writeOctalField(header, 124, 12, entry.content.length);
  writeOctalField(header, 136, 12, fixedArchiveMtimeSeconds);
  header.fill(0x20, 148, 156);
  header[156] = 0x30;
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  writeOctalField(header, 329, 8, 0);
  writeOctalField(header, 337, 8, 0);

  let checksum = 0;
  for (const byte of header) {
    checksum += byte;
  }
  const checksumField = `${checksum.toString(8).padStart(6, "0")}\0 `;
  header.write(checksumField, 148, 8, "ascii");
  return header;
}

function createDeterministicTarGz(entries: readonly TarEntry[]): Buffer {
  const sorted = [...entries].sort((left, right) =>
    left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
  );
  const chunks: Buffer[] = [];
  for (const entry of sorted) {
    chunks.push(buildUstarHeader(entry));
    chunks.push(entry.content);
    const remainder = entry.content.length % tarBlockSize;
    if (remainder !== 0) {
      chunks.push(Buffer.alloc(tarBlockSize - remainder, 0));
    }
  }
  chunks.push(Buffer.alloc(tarBlockSize * 2, 0));
  const compressed = Buffer.from(gzipSync(Buffer.concat(chunks), { level: 9 }));
  compressed[4] = 0;
  compressed[5] = 0;
  compressed[6] = 0;
  compressed[7] = 0;
  compressed[9] = 0x03;
  return compressed;
}

function readPackageVersion(
  packageJsonPath: string,
):
  | { readonly ok: true; readonly version: ReleaseVersion }
  | { readonly ok: false; readonly message: string } {
  let rawText: string;
  try {
    rawText = readFileSync(packageJsonPath, "utf8");
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      message: `Cannot read ${packageJsonPath}: ${detail}. Repair: pass a valid --package-json path.`,
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      message: `Invalid JSON in ${packageJsonPath}: ${detail}. Repair: fix package.json syntax.`,
    };
  }
  const rawVersion: unknown =
    typeof parsed === "object" && parsed !== null
      ? Reflect.get(parsed, "version")
      : undefined;
  const version = readReleaseVersion(rawVersion);
  if (version === undefined) {
    return {
      ok: false,
      message: `package.json at ${packageJsonPath} has invalid version "${String(rawVersion)}". Repair: set a valid X.Y.Z version in package.json.`,
    };
  }
  return { ok: true, version };
}

function loadRequiredEntries(
  inputDir: string,
  platform: ReleaseArchivePlatform,
):
  | { readonly ok: true; readonly entries: readonly TarEntry[] }
  | { readonly ok: false; readonly message: string } {
  let resolvedInputDir: string;
  try {
    resolvedInputDir = realpathSync(inputDir);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      message: `Cannot resolve --input-dir ${inputDir}: ${detail}. Repair: pass an existing folder containing compiled release binaries.`,
    };
  }
  const entries: TarEntry[] = [];
  for (const name of platformRequiredEntries[platform]) {
    const fullPath = join(resolvedInputDir, name);
    const stat = lstatSync(fullPath, { throwIfNoEntry: false });
    if (stat === undefined || !stat.isFile()) {
      return {
        ok: false,
        message: `Missing required regular file "${name}" in ${resolvedInputDir} for ${platform}. Repair: build all required binaries before running bun run release:archive.`,
      };
    }
    entries.push({
      path: name,
      content: readFileSync(fullPath),
      mode: tarExecutableMode,
    });
  }
  return { ok: true, entries };
}

export function runReleaseArchive(
  argv: readonly string[],
  repoRoot: string = join(import.meta.dir, ".."),
): ReleaseArchiveResult {
  const parsed = parseReleaseArchiveArgs(argv, repoRoot);
  if (!parsed.ok) return parsed;
  const { options } = parsed;

  const pkgPath = options.packageJsonPath ?? join(repoRoot, "package.json");
  const pkgVersion = readPackageVersion(pkgPath);
  if (!pkgVersion.ok) {
    return { ok: false, code: "io-error", message: pkgVersion.message };
  }
  if (pkgVersion.version.value !== options.version.value) {
    return {
      ok: false,
      code: "version-mismatch",
      message: `Requested --version "${options.version.value}" does not match package.json version "${pkgVersion.version.value}". Repair: align --version with package.json before archiving.`,
    };
  }

  const loaded = loadRequiredEntries(options.inputDir, options.platform);
  if (!loaded.ok) {
    return { ok: false, code: "missing-input", message: loaded.message };
  }

  const archiveFilename = `agent-credentials-v${options.version.value}-${options.platform}.tar.gz`;
  const archivePath = join(options.outDir, archiveFilename);
  const checksumsPath = join(options.outDir, "SHA256SUMS.txt");

  try {
    mkdirSync(options.outDir, { recursive: true });
    const archiveBytes = createDeterministicTarGz(loaded.entries);
    const sha256 = createHash("sha256").update(archiveBytes).digest("hex");
    writeFileSync(archivePath, archiveBytes);
    writeFileSync(checksumsPath, `${sha256}  ${archiveFilename}\n`, "utf8");
    return {
      ok: true,
      archivePath,
      checksumsPath,
      archiveFilename,
      sha256,
    };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      code: "io-error",
      message: `Failed writing release archive in ${options.outDir}: ${detail}. Repair: pass a writable folder to --out-dir and rerun bun run release:archive.`,
    };
  }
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
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      code: "io-error",
      message: `Failed reading archive or checksums: ${detail}. Repair: verify file paths and permissions.`,
    };
  }

  const expectedFilename = basename(archivePath);
  const lines = checksumsText
    .split(/\r?\n/)
    .filter((line) => line.trim() !== "");
  const matchedLine = lines.find((line) => {
    const match = sha256LinePattern.exec(line);
    return match !== null && match[2] === expectedFilename;
  });
  const match =
    matchedLine === undefined ? null : sha256LinePattern.exec(matchedLine);
  if (match === null || match[1] === undefined) {
    return {
      ok: false,
      code: "invalid-checksums",
      message: `No valid SHA-256 entry for ${expectedFilename} in ${checksumsPath}. Repair: regenerate SHA256SUMS.txt with bun run release:archive.`,
    };
  }
  const actualSha256 = createHash("sha256").update(archiveBytes).digest("hex");
  if (actualSha256 !== match[1]) {
    return {
      ok: false,
      code: "checksum-mismatch",
      message: `SHA-256 mismatch for ${expectedFilename}: expected ${match[1]}, got ${actualSha256}. Repair: re-download or rebuild the release archive.`,
    };
  }
  return { ok: true, sha256: actualSha256 };
}

if (import.meta.main) {
  const result = runReleaseArchive(process.argv.slice(2));
  if (!result.ok) {
    process.stderr.write(
      `release:archive [${result.code}]: ${result.message}\n`,
    );
    process.exitCode = result.code === "usage" ? 2 : 1;
  }
}
