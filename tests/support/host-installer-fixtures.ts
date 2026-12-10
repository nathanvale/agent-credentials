import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { testFolder } from "./test-folder.ts";

export const repoRoot = join(import.meta.dir, "../..");
const hostInstallerPath = join(repoRoot, "scripts", "host-installer.sh");

type InstallerRunResult = {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
};

type RawTarEntry = {
  readonly name: string;
  readonly typeflag: "0" | "2" | "1" | "5";
  readonly content?: Buffer;
  readonly linkname?: string;
  readonly mode?: number;
};

const tarBlockSize = 512;

export function withInstallerTemp(
  prefix: string,
  body: (root: string) => void,
): void {
  const root = testFolder(prefix);
  try {
    body(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

export async function withInstallerTempAsync(
  prefix: string,
  body: (root: string) => Promise<void>,
): Promise<void> {
  const root = testFolder(prefix);
  try {
    await body(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

export function runHostInstaller(
  args: readonly string[],
  options?: {
    readonly cwd?: string;
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly scriptPath?: string;
  },
): InstallerRunResult {
  const ran = Bun.spawnSync(
    ["/bin/sh", options?.scriptPath ?? hostInstallerPath, ...args],
    {
      cwd: options?.cwd ?? repoRoot,
      env: { ...process.env, ...options?.env },
      stdout: "pipe",
      stderr: "pipe",
      timeout: 30_000,
      killSignal: "SIGKILL",
    },
  );
  return {
    exitCode: ran.exitCode ?? 128,
    stdout: ran.stdout.toString(),
    stderr: ran.stderr.toString(),
  };
}

function buildRawUstarHeader(entry: RawTarEntry): Buffer {
  const header = Buffer.alloc(tarBlockSize, 0);
  const contentLength = entry.content?.length ?? 0;
  const fields: readonly (readonly [number, number, number])[] = [
    [100, 8, entry.mode ?? 0o755],
    [108, 8, 0],
    [116, 8, 0],
    [124, 12, contentLength],
    [136, 12, 1_767_225_600],
    [329, 8, 0],
    [337, 8, 0],
  ];
  Buffer.from(entry.name, "utf8").copy(header, 0, 0, 100);
  for (const [offset, length, value] of fields) {
    header.write(
      `${value.toString(8).padStart(length - 1, "0")}\0`,
      offset,
      length,
      "ascii",
    );
  }
  header.fill(0x20, 148, 156);
  header[156] = entry.typeflag.charCodeAt(0);
  if (entry.linkname !== undefined) {
    Buffer.from(entry.linkname, "utf8").copy(header, 157, 0, 100);
  }
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");

  let checksum = 0;
  for (const byte of header) {
    checksum += byte;
  }
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

export function createRawTarGz(entries: readonly RawTarEntry[]): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    chunks.push(buildRawUstarHeader(entry));
    if (entry.content !== undefined && entry.content.length > 0) {
      chunks.push(entry.content);
      const remainder = entry.content.length % tarBlockSize;
      if (remainder !== 0) {
        chunks.push(Buffer.alloc(tarBlockSize - remainder, 0));
      }
    }
  }
  chunks.push(Buffer.alloc(tarBlockSize * 2, 0));
  return Buffer.from(gzipSync(Buffer.concat(chunks), { level: 9 }));
}

export function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function buildStubCredentialsLauncher(
  version: string,
  options?: { readonly leakBunHelp?: boolean | undefined },
): Buffer {
  const helpBody =
    options?.leakBunHelp === true
      ? 'if [ "${BUN_BE_BUN:-}" = "1" ]; then printf "%s\\n" "Bun is a fast JavaScript runtime"; exit 0; fi'
      : 'printf "%s\\n" "credentials CLI: exec ssh check pending"';
  const script = [
    "#!/bin/sh",
    "set -eu",
    'if [ "${1:-}" = "--version" ]; then',
    `  printf "credentials %s (kernel contract 3.0.0)\\n" "${version}"`,
    "  exit 0",
    "fi",
    'if [ "${1:-}" = "--help" ]; then',
    `  ${helpBody}`,
    "  exit 0",
    "fi",
    "exit 0",
  ].join("\n");
  return Buffer.from(`${script}\n`, "utf8");
}

export function createFixtureReleaseDir(
  dir: string,
  version: string,
  options?: {
    readonly reportedVersion?: string;
    readonly leakBunHelp?: boolean;
    readonly binContent?: Buffer;
    readonly installerContent?: Buffer;
  },
): {
  readonly archiveName: string;
  readonly archivePath: string;
  readonly checksumsPath: string;
  readonly sha256: string;
} {
  mkdirSync(dir, { recursive: true });
  const archiveName = `agent-credentials-v${version}-darwin-arm64.tar.gz`;
  const archivePath = join(dir, archiveName);
  const checksumsPath = join(dir, "SHA256SUMS.txt");
  const launcher = buildStubCredentialsLauncher(
    options?.reportedVersion ?? version,
    { leakBunHelp: options?.leakBunHelp },
  );
  const binContent =
    options?.binContent ??
    Buffer.from(`#!/bin/sh\necho credentials-bin-${version}\n`, "utf8");
  const installerContent =
    options?.installerContent ??
    Buffer.from(`#!/bin/sh\necho host-installer-${version}\n`, "utf8");
  const tarBytes = createRawTarGz([
    { name: "credentials", typeflag: "0", content: launcher, mode: 0o755 },
    {
      name: "credentials-bin",
      typeflag: "0",
      content: binContent,
      mode: 0o755,
    },
    {
      name: "host-installer.sh",
      typeflag: "0",
      content: installerContent,
      mode: 0o755,
    },
  ]);
  const digest = sha256Hex(tarBytes);
  writeFileSync(archivePath, tarBytes);
  writeFileSync(checksumsPath, `${digest}  ${archiveName}\n`, "utf8");
  return { archiveName, archivePath, checksumsPath, sha256: digest };
}

export function writeStubGh(
  binDir: string,
  logPath: string,
  exitCode = 0,
): void {
  mkdirSync(binDir, { recursive: true });
  const ghPath = join(binDir, "gh");
  const script = [
    "#!/bin/sh",
    `printf '%s\\n' "$*" >> "${logPath}"`,
    `exit ${String(exitCode)}`,
  ].join("\n");
  writeFileSync(ghPath, `${script}\n`, "utf8");
  chmodSync(ghPath, 0o755);
}

export function currentUidString(): string {
  return String(process.getuid?.() ?? 0);
}

export function testInstallArgs(
  version: string,
  sha256: string,
  fromDir: string,
  prefix: string,
  uid: string,
): string[] {
  return [
    "install",
    "--version",
    `v${version}`,
    "--sha256",
    sha256,
    "--from-dir",
    fromDir,
    "--prefix",
    prefix,
    "--expect-uid",
    uid,
    "--allow-non-root-for-tests",
    "--allow-adhoc-for-tests",
  ];
}

export function testCheckArgs(
  prefix: string,
  uid: string,
  extra: readonly string[] = [],
): string[] {
  return [
    "check",
    ...extra,
    "--prefix",
    prefix,
    "--expect-uid",
    uid,
    "--allow-adhoc-for-tests",
  ];
}

export function readPackageJsonVersion(pkgPath: string): string {
  const parsed: unknown = JSON.parse(readFileSync(pkgPath, "utf8"));
  const version: unknown =
    typeof parsed === "object" && parsed !== null
      ? Reflect.get(parsed, "version")
      : undefined;
  if (typeof version !== "string") {
    throw new Error(`Invalid package.json version at ${pkgPath}`);
  }
  return version;
}

export function buildMaliciousTarCases(): readonly {
  readonly label: string;
  readonly entries: readonly RawTarEntry[];
}[] {
  const validBin = Buffer.from("#!/bin/sh\necho bin\n");
  const baseEntries: readonly RawTarEntry[] = [
    {
      name: "credentials",
      typeflag: "0",
      content: buildStubCredentialsLauncher("1.0.0"),
    },
    { name: "credentials-bin", typeflag: "0", content: validBin },
    {
      name: "host-installer.sh",
      typeflag: "0",
      content: Buffer.from("#!/bin/sh\necho inst\n"),
    },
  ];
  return [
    {
      label: "absolute-path",
      entries: [
        ...baseEntries,
        { name: join("/", "etc", "evil"), typeflag: "0", content: validBin },
      ],
    },
    {
      label: "dot-dot-traversal",
      entries: [
        ...baseEntries,
        { name: "../escape", typeflag: "0", content: validBin },
      ],
    },
    {
      label: "symlink-entry",
      entries: [
        ...baseEntries.slice(0, 2),
        {
          name: "host-installer.sh",
          typeflag: "2",
          linkname: join("/", "etc", "passwd"),
        },
      ],
    },
    {
      label: "hardlink-entry",
      entries: [
        ...baseEntries.slice(0, 2),
        { name: "host-installer.sh", typeflag: "1", linkname: "credentials" },
      ],
    },
    {
      label: "extra-file",
      entries: [
        ...baseEntries,
        { name: "evil-extra", typeflag: "0", content: validBin },
      ],
    },
    { label: "missing-file", entries: baseEntries.slice(0, 2) },
  ];
}
