import { expect } from "bun:test";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  createRawTarGz,
  sha256Hex,
  testStageArgs,
} from "./host-installer-fixtures.ts";

const linuxShell = join("/", "usr", "bin", "dash");

export const brokerUnits = [
  "agent-credentials-broker.service",
  "credential-broker.service",
] as const;

export type BrokerUnit = (typeof brokerUnits)[number];

export function linuxArchName(): "linux-x64" | "linux-arm64" {
  return process.arch === "arm64" ? "linux-arm64" : "linux-x64";
}

export function assertRefused(
  res: { readonly exitCode: number; readonly stderr: string },
  label: string,
  cause: string,
): void {
  expect(res.exitCode, label).not.toBe(0);
  expect(res.stderr, label).toContain(cause);
  expect(res.stderr, label).toContain("Repair:");
}

export function stageOffline(
  version: string,
  fromDir: string,
  outDir: string,
  sha256: string,
): string[] {
  return testStageArgs(version, outDir, [
    "--from-dir",
    fromDir,
    "--skip-attestation",
    "--sha256",
    sha256,
  ]);
}

export function withPath(binDir: string): {
  readonly env: { readonly PATH: string };
} {
  return { env: { PATH: `${binDir}:${process.env.PATH ?? ""}` } };
}

function buildStubLinuxBinary(version: string): Buffer {
  const script = [
    `#!${linuxShell}`,
    "set -eu",
    `if [ "\${1:-}" = "--version" ]; then printf "credentials %s (kernel contract 3.0.0)\\n" "${version}"; exit 0; fi`,
    'if [ "${1:-}" = "--help" ]; then',
    '  if [ "${BUN_BE_BUN:-}" = "1" ]; then printf "Bun is a fast JavaScript runtime\\n"; exit 0; fi',
    '  printf "credentials CLI: exec ssh check pending\\n"; exit 0',
    "fi",
  ].join("\n");
  return Buffer.from(`${script}\n`, "utf8");
}

export function createLinuxFixtureReleaseDir(
  dir: string,
  version: string,
  prefix: string,
  options?: {
    readonly arch?: "linux-x64" | "linux-arm64";
    readonly reportedVersion?: string;
    readonly leakEnvShim?: boolean;
    readonly omitBroker?: boolean;
    readonly brokerMarker?: string;
  },
) {
  mkdirSync(dir, { recursive: true });
  const arch = options?.arch ?? linuxArchName();
  const archiveName = `agent-credentials-v${version}-${arch}.tar.gz`;
  const archivePath = join(dir, archiveName);
  const targetBin = join(prefix, "libexec", "agent-credentials", "credentials");
  const shimContent = Buffer.from(
    options?.leakEnvShim === true
      ? `#!${linuxShell}\nexec '${targetBin}' "$@"\n`
      : buildLaunchShim(requireAbsolutePath(targetBin, "binaryPath"), "linux"),
    "utf8",
  );
  const installerContent = Buffer.from(
    `#!/bin/sh\necho host-installer-${version}\n`,
    "utf8",
  );
  const binContent = buildStubLinuxBinary(options?.reportedVersion ?? version);
  const brokerContent = Buffer.from(
    `#!${linuxShell}\necho ${options?.brokerMarker ?? `broker-${version}`}\n`,
    "utf8",
  );
  const tarBytes = createRawTarGz([
    { name: "credentials", typeflag: "0", content: shimContent },
    { name: "credentials-bin", typeflag: "0", content: binContent },
    ...(options?.omitBroker === true
      ? []
      : [
          {
            name: "credentials-broker",
            typeflag: "0" as const,
            content: brokerContent,
          },
        ]),
    { name: "host-installer.sh", typeflag: "0", content: installerContent },
  ]);
  const sha256 = sha256Hex(tarBytes);
  writeFileSync(archivePath, tarBytes);
  writeFileSync(join(dir, "SHA256SUMS.txt"), `${sha256}  ${archiveName}\n`);
  writeFileSync(join(dir, "host-installer.sh"), installerContent);
  return {
    archiveName,
    archivePath,
    sha256,
    contents: { shimContent, binContent, brokerContent, installerContent },
  };
}

export function writeStubUname(
  binDir: string,
  sysname: string,
  machine: string,
): void {
  mkdirSync(binDir, { recursive: true });
  const unamePath = join(binDir, "uname");
  const script = [
    "#!/bin/sh",
    `if [ "\${1:-}" = "-m" ]; then printf "%s\\n" "${machine}"; else printf "%s\\n" "${sysname}"; fi`,
  ].join("\n");
  writeFileSync(unamePath, `${script}\n`, "utf8");
  chmodSync(unamePath, 0o755);
}

export function writeStubSystemctl(
  binDir: string,
  activeUnits: readonly BrokerUnit[],
): void {
  mkdirSync(binDir, { recursive: true });
  const path = join(binDir, "systemctl");
  const script = [
    "#!/bin/sh",
    'if [ "${1:-}" = "is-active" ] && [ "${2:-}" = "--quiet" ]; then',
    '  case " ${3:-} " in',
    ...activeUnits.map((unit) => `    " ${unit} ") exit 0 ;;`),
    "  esac",
    "  exit 3",
    "fi",
    "exit 4",
  ].join("\n");
  writeFileSync(path, `${script}\n`, "utf8");
  chmodSync(path, 0o755);
}
