import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  createRawTarGz,
  currentUidString,
  runHostInstaller,
  sha256Hex,
  testCheckArgs,
  testInstallArgs,
  testStageArgs,
  withInstallerTemp,
  writeStubId,
} from "../support/host-installer-fixtures.ts";

function linuxArchName(): "linux-x64" | "linux-arm64" {
  return process.arch === "arm64" ? "linux-arm64" : "linux-x64";
}

function assertRefused(
  res: { readonly exitCode: number; readonly stderr: string },
  label?: string,
  snippet?: string,
): void {
  expect(res.exitCode, label).not.toBe(0);
  expect(res.stderr, label).toContain("Repair:");
  if (snippet !== undefined) {
    expect(res.stderr, label).toContain(snippet);
  }
}

function stageOffline(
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

function withPath(binDir: string): { readonly env: { readonly PATH: string } } {
  return { env: { PATH: `${binDir}:${process.env.PATH ?? ""}` } };
}

function buildStubLinuxBinary(version: string): Buffer {
  const script = [
    "#!/usr/bin/dash",
    "set -eu",
    `if [ "\${1:-}" = "--version" ]; then printf "credentials %s (kernel contract 3.0.0)\\n" "${version}"; exit 0; fi`,
    'if [ "${1:-}" = "--help" ]; then',
    '  if [ "${BUN_BE_BUN:-}" = "1" ]; then printf "Bun is a fast JavaScript runtime\\n"; exit 0; fi',
    '  printf "credentials CLI: exec ssh check pending\\n"; exit 0',
    "fi",
  ].join("\n");
  return Buffer.from(`${script}\n`, "utf8");
}

function createLinuxFixtureReleaseDir(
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
      ? `#!/usr/bin/dash\nexec '${targetBin}' "$@"\n`
      : buildLaunchShim(requireAbsolutePath(targetBin, "binaryPath"), "linux"),
    "utf8",
  );
  const installerContent = Buffer.from(
    `#!/bin/sh\necho host-installer-${version}\n`,
    "utf8",
  );
  const brokerEntry = {
    name: "credentials-broker",
    typeflag: "0" as const,
    content: Buffer.from(
      `#!/usr/bin/dash\necho ${options?.brokerMarker ?? `broker-${version}`}\n`,
      "utf8",
    ),
  };
  const tarBytes = createRawTarGz([
    { name: "credentials", typeflag: "0", content: shimContent },
    {
      name: "credentials-bin",
      typeflag: "0",
      content: buildStubLinuxBinary(options?.reportedVersion ?? version),
    },
    ...(options?.omitBroker === true ? [] : [brokerEntry]),
    { name: "host-installer.sh", typeflag: "0", content: installerContent },
  ]);
  const sha256 = sha256Hex(tarBytes);
  writeFileSync(archivePath, tarBytes);
  writeFileSync(join(dir, "SHA256SUMS.txt"), `${sha256}  ${archiveName}\n`);
  writeFileSync(join(dir, "host-installer.sh"), installerContent);
  return { archiveName, archivePath, sha256 };
}

function writeStubUname(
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

function writeStubSystemctl(binDir: string, exitCode: number): void {
  mkdirSync(binDir, { recursive: true });
  const path = join(binDir, "systemctl");
  const script = [
    "#!/bin/sh",
    'if [ "${1:-}" = "is-active" ] && [ "${2:-}" = "--quiet" ] && [ "${3:-}" = "credential-broker.service" ]; then',
    `  exit ${String(exitCode)}`,
    "fi",
    "exit 4",
  ].join("\n");
  writeFileSync(path, `${script}\n`, "utf8");
  chmodSync(path, 0o755);
}

describe.if(process.platform === "linux")(
  "Linux host-installer contract",
  () => {
    test("maps supported Linux architectures and refuses unsupported OS or arch cleanly", () => {
      withInstallerTemp("ac-73-uname-", (root) => {
        const prefix = join(root, "pfx");
        for (const [machine, arch] of [
          ["x86_64", "linux-x64"],
          ["amd64", "linux-x64"],
          ["aarch64", "linux-arm64"],
          ["arm64", "linux-arm64"],
        ] as const) {
          const binDir = join(root, `bin-${machine}`);
          const srcDir = join(root, `src-${machine}`);
          const outDir = join(root, `out-${machine}`);
          writeStubUname(binDir, "Linux", machine);
          const release = createLinuxFixtureReleaseDir(
            srcDir,
            "1.0.0",
            prefix,
            {
              arch,
            },
          );
          const staged = runHostInstaller(
            stageOffline("v1.0.0", srcDir, outDir, release.sha256),
            withPath(binDir),
          );
          expect(staged.exitCode, machine).toBe(0);
          expect(staged.stdout, machine).toContain(release.archiveName);
        }

        for (const [sysname, machine] of [
          ["Linux", "riscv64"],
          ["Linux", "i386"],
          ["FreeBSD", "x86_64"],
        ] as const) {
          const binDir = join(root, `bad-${sysname}-${machine}`);
          writeStubUname(binDir, sysname, machine);
          assertRefused(
            runHostInstaller(["check", "--prefix", prefix], withPath(binDir)),
            `${sysname}-${machine}`,
          );
        }
      });
    });

    test("round-trips stage, install, and check with docs/credential-broker.md layout and systemd restart notice", () => {
      withInstallerTemp("ac-73-roundtrip-", (root) => {
        const uid = currentUidString();
        const srcDir = join(root, "src");
        const stageDir = join(root, "stage");
        const prefix = join(root, "prefix");
        const release = createLinuxFixtureReleaseDir(srcDir, "1.2.3", prefix);

        const staged = runHostInstaller(
          stageOffline("v1.2.3", srcDir, stageDir, release.sha256),
        );
        expect(staged.exitCode).toBe(0);
        expect(staged.stdout).toContain(release.sha256);

        const inactiveBin = join(root, "systemctl-inactive");
        writeStubSystemctl(inactiveBin, 3);
        const installed = runHostInstaller(
          testInstallArgs("1.2.3", release.sha256, stageDir, prefix, uid),
          withPath(inactiveBin),
        );
        expect(installed.exitCode).toBe(0);
        expect(installed.stdout).not.toContain(
          "sudo systemctl restart credential-broker.service",
        );

        const binShim = join(prefix, "bin", "credentials");
        const libexecDir = join(prefix, "libexec", "agent-credentials");
        const installedPaths = [
          binShim,
          join(libexecDir, "credentials"),
          join(libexecDir, "credential-broker"),
          join(libexecDir, "host-installer.sh"),
        ];
        expect(readdirSync(join(prefix, "bin")).sort()).toEqual([
          "credentials",
        ]);
        expect(readdirSync(libexecDir).sort()).toEqual([
          "credential-broker",
          "credentials",
          "host-installer.sh",
        ]);
        for (const installedPath of installedPaths) {
          expect(statSync(installedPath).mode & 0o777).toBe(0o755);
        }
        expect(
          runHostInstaller(testCheckArgs(prefix, uid, ["--version", "1.2.3"]))
            .exitCode,
        ).toBe(0);
        expect(
          runHostInstaller(
            testCheckArgs(prefix, uid, ["--min-version", "1.2.0"]),
          ).exitCode,
        ).toBe(0);
        assertRefused(
          runHostInstaller(
            testCheckArgs(prefix, uid, ["--min-version", "1.3.0"]),
          ),
          "min-version-too-high",
        );

        const activeBin = join(root, "systemctl-active");
        writeStubSystemctl(activeBin, 0);
        const v2Src = join(root, "v2");
        const v2Rel = createLinuxFixtureReleaseDir(v2Src, "1.3.0", prefix);
        const upgraded = runHostInstaller(
          testInstallArgs("1.3.0", v2Rel.sha256, v2Src, prefix, uid),
          withPath(activeBin),
        );
        expect(upgraded.exitCode).toBe(0);
        expect(upgraded.stdout).toContain(
          "sudo systemctl restart credential-broker.service",
        );
      });
    });

    test("refuses missing credentials-broker, malicious tar entries, TOCTOU swap, and env-leaking shim", () => {
      withInstallerTemp("ac-73-negative-", (root) => {
        const uid = currentUidString();
        const prefix = join(root, "prefix");
        const arch = linuxArchName();
        const archiveName = `agent-credentials-v1.0.0-${arch}.tar.gz`;

        const noBrokerDir = join(root, "no-broker");
        const noBroker = createLinuxFixtureReleaseDir(
          noBrokerDir,
          "1.0.0",
          prefix,
          { omitBroker: true },
        );
        assertRefused(
          runHostInstaller(
            stageOffline(
              "v1.0.0",
              noBrokerDir,
              join(root, "out-no-broker"),
              noBroker.sha256,
            ),
          ),
          "missing-credentials-broker",
        );

        const validBin = Buffer.from("#!/bin/sh\necho bin\n");
        const entry = (name: string) => ({
          name,
          typeflag: "0" as const,
          content: validBin,
        });
        const base = [
          entry("credentials"),
          entry("credentials-bin"),
          entry("credentials-broker"),
          entry("host-installer.sh"),
        ];
        const maliciousCases = [
          { label: "traversal", entries: [...base, entry("../escape")] },
          {
            label: "symlink",
            entries: [
              ...base.slice(0, 3),
              {
                name: "host-installer.sh",
                typeflag: "2" as const,
                linkname: join("/", "etc", "passwd"),
              },
            ],
          },
          {
            label: "hardlink",
            entries: [
              ...base.slice(0, 3),
              {
                name: "host-installer.sh",
                typeflag: "1" as const,
                linkname: "credentials",
              },
            ],
          },
          { label: "extra", entries: [...base, entry("extra-file")] },
        ];
        for (const item of maliciousCases) {
          const dir = join(root, item.label);
          mkdirSync(dir, { recursive: true });
          const bytes = createRawTarGz(item.entries);
          const digest = sha256Hex(bytes);
          writeFileSync(join(dir, archiveName), bytes);
          writeFileSync(
            join(dir, "SHA256SUMS.txt"),
            `${digest}  ${archiveName}\n`,
          );
          writeFileSync(join(dir, "host-installer.sh"), "#!/bin/sh\n");
          assertRefused(
            runHostInstaller(
              stageOffline(
                "v1.0.0",
                dir,
                join(root, `out-${item.label}`),
                digest,
              ),
            ),
            item.label,
          );
        }

        const goodSrc = join(root, "good");
        const stageDir = join(root, "stage");
        const good = createLinuxFixtureReleaseDir(goodSrc, "1.0.0", prefix);
        expect(
          runHostInstaller(
            stageOffline("v1.0.0", goodSrc, stageDir, good.sha256),
          ).exitCode,
        ).toBe(0);
        const swapped = createLinuxFixtureReleaseDir(
          join(root, "swapped"),
          "1.0.0",
          prefix,
          { brokerMarker: "tampered" },
        );
        writeFileSync(
          join(stageDir, good.archiveName),
          readFileSync(swapped.archivePath),
        );
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.0.0", good.sha256, stageDir, prefix, uid),
          ),
          "toctou-swap",
        );

        const leakSrc = join(root, "leak-shim");
        const leak = createLinuxFixtureReleaseDir(leakSrc, "1.0.0", prefix, {
          leakEnvShim: true,
        });
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.0.0", leak.sha256, leakSrc, prefix, uid),
          ),
          "env-leaking-shim",
        );
        expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);
      });
    });

    test("rolls back first-install and upgrade failures and enforces check custody controls", () => {
      withInstallerTemp("ac-73-rollback-check-", (root) => {
        const uid = currentUidString();
        const prefix = join(root, "prefix");
        const v1Dir = join(root, "v1");
        const v2Dir = join(root, "v2");
        const badVerDir = join(root, "bad-ver");

        const v1 = createLinuxFixtureReleaseDir(v1Dir, "1.0.0", prefix, {
          brokerMarker: "broker-v1",
        });
        const v2 = createLinuxFixtureReleaseDir(v2Dir, "1.1.0", prefix, {
          brokerMarker: "broker-v2",
        });
        const badVer = createLinuxFixtureReleaseDir(
          badVerDir,
          "1.1.0",
          prefix,
          {
            reportedVersion: "0.9.9",
          },
        );

        assertRefused(
          runHostInstaller(
            testInstallArgs("1.1.0", badVer.sha256, badVerDir, prefix, uid),
          ),
          "first-install-bad-version",
        );
        expect(readdirSync(join(prefix, "bin"))).toEqual([]);
        expect(
          readdirSync(join(prefix, "libexec", "agent-credentials")),
        ).toEqual([]);

        expect(
          runHostInstaller(
            testInstallArgs("1.0.0", v1.sha256, v1Dir, prefix, uid),
          ).exitCode,
        ).toBe(0);

        const libexecDir = join(prefix, "libexec", "agent-credentials");
        const brokerPath = join(libexecDir, "credential-broker");
        const credsPath = join(libexecDir, "credentials");
        const binPath = join(prefix, "bin", "credentials");
        const origBroker = readFileSync(brokerPath, "utf8");
        const origCreds = readFileSync(credsPath, "utf8");
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.1.0", badVer.sha256, badVerDir, prefix, uid),
          ),
          "upgrade-bad-version-rollback",
        );
        expect(readFileSync(brokerPath, "utf8")).toBe(origBroker);
        expect(readFileSync(credsPath, "utf8")).toBe(origCreds);
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.1.0", v2.sha256, v2Dir, prefix, uid),
            { env: { AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1" } },
          ),
          "upgrade-fault-after-libexec-rollback",
        );
        expect(readFileSync(brokerPath, "utf8")).toBe(origBroker);
        expect(readFileSync(credsPath, "utf8")).toBe(origCreds);
        for (const badMode of [0o775, 0o757]) {
          chmodSync(brokerPath, badMode);
          assertRefused(
            runHostInstaller(testCheckArgs(prefix, uid)),
            `mode-${badMode.toString(8)}`,
          );
        }
        chmodSync(brokerPath, 0o755);
        const wrongUid = uid === "0" ? "1" : "0";
        assertRefused(
          runHostInstaller(testCheckArgs(prefix, wrongUid)),
          "wrong-uid",
        );
        const rootBin = join(root, "root-bin");
        writeStubId(rootBin, "0");
        assertRefused(
          runHostInstaller(["check", "--prefix", prefix], withPath(rootBin)),
          "root-check",
          "check must run unprivileged",
        );
        rmSync(brokerPath);
        symlinkSync(binPath, brokerPath);
        assertRefused(
          runHostInstaller(testCheckArgs(prefix, uid)),
          "symlinked-broker",
        );
      });
    });
  },
);
