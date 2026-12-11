import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  createFixtureReleaseDir,
  currentUidString,
  repoRoot,
  stubCodesignEnv,
} from "./host-installer-fixtures.ts";
import {
  createLinuxFixtureReleaseDir,
  linuxArchName,
  writeStubUname,
} from "./host-installer-linux-fixtures.ts";

const fetchingInstallerPath = join(
  repoRoot,
  "scripts",
  "fetching-installer.sh",
);
const hostInstallerBytes = readFileSync(
  join(repoRoot, "scripts", "host-installer.sh"),
);

export const fixtureVersion = "1.0.0";

type FetchingInstallerRun = {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
};

type FetchingInstallerHost = {
  readonly prefix: string;
  readonly scratch: string;
  readonly ghLog: string;
  readonly sudoLog: string;
  readonly stubBin: string;
  readonly sha256: string;
  readonly env: Readonly<Record<string, string | undefined>>;
};

function writeExecutable(path: string, lines: readonly string[]): void {
  writeFileSync(path, `${lines.join("\n")}\n`, "utf8");
  chmodSync(path, 0o755);
}

function writeStubGh(path: string, logPath: string, releaseDir: string): void {
  writeExecutable(path, [
    "#!/bin/sh",
    `printf '%s\\n' "$*" >> "${logPath}"`,
    'case "$1 ${2:-}" in',
    '  "auth status") [ "${AC_STUB_GH_SIGNED_OUT:-0}" = 1 ] && exit 1; exit 0 ;;',
    `  "release view") printf '%s\\n' "\${AC_STUB_GH_LATEST:-}"; exit 0 ;;`,
    '  "attestation verify")',
    '    case "$3" in *"${AC_STUB_GH_ATTEST_FAIL_IN:-no-such-path}"*) exit 1 ;; esac',
    "    exit 0 ;;",
    '  "release download")',
    '    [ "${AC_STUB_GH_DOWNLOAD_FAIL:-0}" = 1 ] && exit 1',
    '    out=""',
    '    while [ "$#" -gt 0 ]; do',
    '      if [ "$1" = "--dir" ]; then out="$2"; shift 2; continue; fi',
    "      shift",
    "    done",
    `    cp "${releaseDir}/"* "$out/"; exit 0 ;;`,
    "esac",
    "exit 0",
  ]);
}

function writeStubSudo(path: string, logPath: string): void {
  writeExecutable(path, [
    "#!/bin/sh",
    `printf '%s\\n' "$*" >> "${logPath}"`,
    '[ "${AC_STUB_SUDO_FAIL:-0}" = 1 ] && { echo "sudo: a password is required" >&2; exit 1; }',
    '[ "$1 $2" = "/usr/bin/env -i" ] && shift 3',
    `exec "$@" --expect-uid ${currentUidString()} --allow-non-root-for-tests --allow-adhoc-for-tests`,
  ]);
}

function createRelease(
  releaseDir: string,
  prefix: string,
  platform: "darwin" | "linux",
): string {
  if (platform === "darwin") {
    return createFixtureReleaseDir(releaseDir, fixtureVersion, {
      installerContent: hostInstallerBytes,
    }).sha256;
  }
  const release = createLinuxFixtureReleaseDir(
    releaseDir,
    fixtureVersion,
    prefix,
  );
  writeFileSync(join(releaseDir, "host-installer.sh"), hostInstallerBytes);
  return release.sha256;
}

export function prepareFetchingInstallerHost(
  root: string,
  platform: "darwin" | "linux" = "darwin",
): FetchingInstallerHost {
  const prefix = join(root, "prefix");
  const sha256 = createRelease(join(root, "release"), prefix, platform);
  const releaseDir = join(root, "release");
  const stubBin = join(root, "stub-bin");
  const scratch = join(root, "scratch");
  mkdirSync(scratch, { recursive: true, mode: 0o700 });
  const ghLog = join(root, "gh.log");
  const sudoLog = join(root, "sudo.log");
  const env = stubCodesignEnv(stubBin, {
    TMPDIR: scratch,
    AC_STUB_GH_LATEST: `v${fixtureVersion}`,
  });
  writeStubGh(join(stubBin, "gh"), ghLog, releaseDir);
  writeStubSudo(join(stubBin, "sudo"), sudoLog);
  if (platform === "linux") {
    writeStubUname(
      stubBin,
      "Linux",
      linuxArchName() === "linux-arm64" ? "aarch64" : "x86_64",
    );
  }
  return {
    prefix,
    scratch,
    ghLog,
    sudoLog,
    stubBin,
    sha256,
    env,
  };
}

export function runFetchingInstaller(
  host: FetchingInstallerHost,
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>> = {},
): FetchingInstallerRun {
  const ran = Bun.spawnSync(
    ["/bin/sh", fetchingInstallerPath, ...args, "--prefix", host.prefix],
    {
      cwd: repoRoot,
      env: { ...process.env, ...host.env, ...env },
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

export function logLines(path: string): readonly string[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8").split("\n").filter(Boolean);
}

export function scratchEntries(host: FetchingInstallerHost): readonly string[] {
  return readdirSync(host.scratch);
}
