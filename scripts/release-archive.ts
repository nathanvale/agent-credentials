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

function errorDetail(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function failResult<C extends string>(
  code: C,
  message: string,
): { readonly ok: false; readonly code: C; readonly message: string } {
  return { ok: false, code, message };
}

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
    return failResult("usage", `${errorDetail(error)}. Repair: ${usageLine}`);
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
    return failResult(
      "usage",
      `Missing required options (--version, --platform, --input-dir, --out-dir). Repair: ${usageLine}`,
    );
  }
  const version = readReleaseVersion(rawVersion);
  if (version === undefined) {
    return failResult(
      "usage",
      `Invalid --version "${rawVersion}". Repair: pass semantic version X.Y.Z or vX.Y.Z.`,
    );
  }
  if (!isReleaseArchivePlatform(rawPlatform)) {
    return failResult(
      "usage",
      `Invalid --platform "${rawPlatform}". Repair: pass darwin-arm64, linux-x64, or linux-arm64.`,
    );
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

function readPackageVersion(packageJsonPath: string):
  | { readonly ok: true; readonly version: ReleaseVersion }
  | {
      readonly ok: false;
      readonly code: "io-error" | "version-mismatch";
      readonly message: string;
    } {
  let rawText: string;
  try {
    rawText = readFileSync(packageJsonPath, "utf8");
  } catch (error) {
    return failResult(
      "io-error",
      `Cannot read ${packageJsonPath}: ${errorDetail(error)}. Repair: pass a valid --package-json path.`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (error) {
    return failResult(
      "io-error",
      `Invalid JSON in ${packageJsonPath}: ${errorDetail(error)}. Repair: fix package.json syntax.`,
    );
  }
  const rawVersion: unknown =
    typeof parsed === "object" && parsed !== null
      ? Reflect.get(parsed, "version")
      : undefined;
  const version = readReleaseVersion(rawVersion);
  if (version === undefined) {
    return failResult(
      "version-mismatch",
      `package.json at ${packageJsonPath} has invalid version "${String(rawVersion)}". Repair: set a valid X.Y.Z version in package.json.`,
    );
  }
  return { ok: true, version };
}

function loadRequiredEntries(
  inputDir: string,
  platform: ReleaseArchivePlatform,
):
  | { readonly ok: true; readonly entries: readonly TarEntry[] }
  | {
      readonly ok: false;
      readonly code: "missing-input" | "io-error";
      readonly message: string;
    } {
  let resolvedInputDir: string;
  try {
    resolvedInputDir = realpathSync(inputDir);
  } catch (error) {
    return failResult(
      "missing-input",
      `Cannot resolve --input-dir ${inputDir}: ${errorDetail(error)}. Repair: pass an existing folder containing compiled release binaries.`,
    );
  }
  const entries: TarEntry[] = [];
  for (const name of platformRequiredEntries[platform]) {
    const fullPath = join(resolvedInputDir, name);
    try {
      const stat = lstatSync(fullPath, { throwIfNoEntry: false });
      if (stat === undefined || !stat.isFile()) {
        return failResult(
          "missing-input",
          `Missing required regular file "${name}" in ${resolvedInputDir} for ${platform}. Repair: build all required binaries before running bun run release:archive.`,
        );
      }
      entries.push({
        path: name,
        content: readFileSync(fullPath),
        mode: tarExecutableMode,
      });
    } catch (error) {
      return failResult(
        "io-error",
        `Cannot read required file "${name}" in ${resolvedInputDir}: ${errorDetail(error)}. Repair: verify permissions on ${fullPath} and rerun bun run release:archive.`,
      );
    }
  }
  return { ok: true, entries };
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

function readExistingChecksums(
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

function formatChecksums(entries: ReadonlyMap<string, string>): string {
  const sortedNames = [...entries.keys()].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
  return `${sortedNames.map((name) => `${entries.get(name) ?? ""}  ${name}`).join("\n")}\n`;
}

export function runReleaseArchive(
  argv: readonly string[],
  repoRoot: string = join(import.meta.dir, ".."),
  cwd: string = process.cwd(),
): ReleaseArchiveResult {
  const parsed = parseReleaseArchiveArgs(argv, cwd);
  if (!parsed.ok) return parsed;
  const { options } = parsed;

  const pkgPath = options.packageJsonPath ?? join(repoRoot, "package.json");
  const pkgVersion = readPackageVersion(pkgPath);
  if (!pkgVersion.ok) return pkgVersion;
  if (pkgVersion.version.value !== options.version.value) {
    return failResult(
      "version-mismatch",
      `Requested --version "${options.version.value}" does not match package.json version "${pkgVersion.version.value}". Repair: align --version with package.json before archiving.`,
    );
  }

  const loaded = loadRequiredEntries(options.inputDir, options.platform);
  if (!loaded.ok) return loaded;

  const archiveFilename = `agent-credentials-v${options.version.value}-${options.platform}.tar.gz`;
  const archivePath = join(options.outDir, archiveFilename);
  const checksumsPath = join(options.outDir, "SHA256SUMS.txt");

  try {
    const existing = readExistingChecksums(checksumsPath);
    if (!existing.ok) return failResult("io-error", existing.message);
    const archiveBytes = createDeterministicTarGz(loaded.entries);
    const sha256 = createHash("sha256").update(archiveBytes).digest("hex");
    existing.entries.set(archiveFilename, sha256);
    const checksumsContent = formatChecksums(existing.entries);
    mkdirSync(options.outDir, { recursive: true });
    writeFileSync(archivePath, archiveBytes);
    writeFileSync(checksumsPath, checksumsContent, "utf8");
    return {
      ok: true,
      archivePath,
      checksumsPath,
      archiveFilename,
      sha256,
    };
  } catch (error) {
    return failResult(
      "io-error",
      `Failed writing release archive in ${options.outDir}: ${errorDetail(error)}. Repair: pass a writable folder to --out-dir and rerun bun run release:archive.`,
    );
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
      return failResult(
        "io-error",
        "Archive and SHA256SUMS.txt must be regular files. Repair: regenerate the release archive.",
      );
    }
    checksumsText = readFileSync(checksumsPath, "utf8");
    archiveBytes = readFileSync(archivePath);
  } catch (error) {
    return failResult(
      "io-error",
      `Failed reading archive or checksums: ${errorDetail(error)}. Repair: verify file paths and permissions.`,
    );
  }

  const parsed = parseChecksumsManifest(checksumsText, checksumsPath);
  if (!parsed.ok) return failResult("invalid-checksums", parsed.message);
  const expectedFilename = basename(archivePath);
  const expectedSha256 = parsed.entries.get(expectedFilename);
  if (expectedSha256 === undefined) {
    return failResult(
      "invalid-checksums",
      `No valid SHA-256 entry for ${expectedFilename} in ${checksumsPath}. Repair: regenerate SHA256SUMS.txt with bun run release:archive.`,
    );
  }
  const actualSha256 = createHash("sha256").update(archiveBytes).digest("hex");
  if (actualSha256 !== expectedSha256) {
    return failResult(
      "checksum-mismatch",
      `SHA-256 mismatch for ${expectedFilename}: expected ${expectedSha256}, got ${actualSha256}. Repair: re-download or rebuild the release archive.`,
    );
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
  } else {
    process.stdout.write(
      `${JSON.stringify({
        archivePath: result.archivePath,
        checksumsPath: result.checksumsPath,
        archiveFilename: result.archiveFilename,
        sha256: result.sha256,
      })}\n`,
    );
  }
}
