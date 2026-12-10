import { createHash } from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { gzipSync } from "node:zlib";
import { buildLaunchShim } from "../src/builds/launch-shim.ts";
import { requireAbsolutePath } from "../src/shared/secret-references.ts";
import {
  formatChecksums,
  readExistingChecksums,
  verifyReleaseArchiveChecksum,
} from "./release-archive-digest.ts";

export { verifyReleaseArchiveChecksum };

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

type TarEntry = {
  readonly path: string;
  readonly content: Buffer;
  readonly mode: number;
};

const releaseVersionPattern =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const fixedArchiveMtimeSeconds = 1_767_225_600;
const tarBlockSize = 512;
const tarMaxNameBytes = 100;
const tarExecutableMode = 0o755;

const usageLine =
  "Usage: bun run release:archive --version <vX.Y.Z|X.Y.Z> --platform <darwin-arm64|linux-x64|linux-arm64> --input-dir <dir> --out-dir <dir> [--package-json <path>]";

const linuxInstalledCredentialsPath = requireAbsolutePath(
  join("/", "usr", "local", "libexec", "agent-credentials", "credentials"),
  "binaryPath",
);

const platformRequiredEntries: Readonly<
  Record<ReleaseArchivePlatform, readonly string[]>
> = {
  "darwin-arm64": [
    "credentials",
    "credentials-bin",
    "credentials-provisioner",
    "host-installer.sh",
  ],
  "linux-x64": ["credentials-bin", "credentials-broker", "host-installer.sh"],
  "linux-arm64": ["credentials-bin", "credentials-broker", "host-installer.sh"],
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

function resolveEntryPath(
  name: string,
  resolvedInputDir: string,
  repoRoot: string,
): string {
  const inputPath = join(resolvedInputDir, name);
  if (name !== "host-installer.sh") return inputPath;
  const inputStat = lstatSync(inputPath, { throwIfNoEntry: false });
  if (inputStat !== undefined) return inputPath;
  return join(repoRoot, "scripts", "host-installer.sh");
}

function loadRequiredEntries(
  inputDir: string,
  platform: ReleaseArchivePlatform,
  repoRoot: string,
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
    const fullPath = resolveEntryPath(name, resolvedInputDir, repoRoot);
    try {
      const stat = lstatSync(fullPath, { throwIfNoEntry: false });
      if (stat === undefined || !stat.isFile()) {
        return failResult(
          "missing-input",
          `Missing required regular file "${name}" in ${resolvedInputDir} for ${platform}. Repair: build all required binaries and provide scripts/host-installer.sh before running bun run release:archive.`,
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
        `Cannot read required file "${name}" at ${fullPath}: ${errorDetail(error)}. Repair: verify permissions on ${fullPath} and rerun bun run release:archive.`,
      );
    }
  }
  if (platform === "linux-x64" || platform === "linux-arm64") {
    entries.push({
      path: "credentials",
      content: Buffer.from(
        buildLaunchShim(linuxInstalledCredentialsPath, "linux"),
        "utf8",
      ),
      mode: tarExecutableMode,
    });
  }
  return { ok: true, entries };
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

  const loaded = loadRequiredEntries(
    options.inputDir,
    options.platform,
    repoRoot,
  );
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
