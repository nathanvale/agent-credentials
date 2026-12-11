import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  createFixtureReleaseDir,
  currentUidString,
  runHostInstaller,
  stubCodesignEnv,
  testCheckArgs,
  testInstallArgs,
  withInstallerTemp,
} from "../support/host-installer-fixtures.ts";

function writeStubMvSignalAfter(
  binDir: string,
  targetSuffix: string,
  signal: string,
): void {
  mkdirSync(binDir, { recursive: true });
  const realMv = Bun.which("mv");
  expect(realMv).not.toBeNull();
  const script = [
    "#!/bin/sh",
    `"${realMv ?? "mv"}" "$@" || exit $?`,
    'for last in "$@"; do :; done',
    `case "$last" in *"${targetSuffix}") kill -${signal} "$PPID" ;; esac`,
  ].join("\n");
  writeFileSync(join(binDir, "mv"), `${script}\n`, "utf8");
  chmodSync(join(binDir, "mv"), 0o755);
}

function leftovers(prefix: string): readonly string[] {
  return ["bin", join("libexec", "agent-credentials")].flatMap((dir) =>
    readdirSync(join(prefix, dir)).filter((name) => name.startsWith(".ac-")),
  );
}

function installedFiles(prefix: string): readonly string[] {
  const libexec = join(prefix, "libexec", "agent-credentials");
  return ["credentials-bin", "credentials-provisioner", "host-installer.sh"]
    .map((name) => readFileSync(join(libexec, name), "utf8").trim())
    .concat(
      readFileSync(join(prefix, "bin", "credentials"), "utf8").includes(
        '"0.9.0"',
      )
        ? "launcher-0.9.0"
        : "launcher-other",
    );
}

const swapPoints = [
  "/libexec/agent-credentials/credentials-bin",
  "/bin/credentials",
] as const;

describe("host installer interrupted install", () => {
  for (const signal of ["INT", "TERM", "HUP"]) {
    for (const swapPoint of swapPoints) {
      test(`a ${signal} after swapping ${swapPoint} restores every previous file`, () => {
        withInstallerTemp("ac-install-signal-", (root) => {
          const uid = currentUidString();
          const prefix = join(root, "prefix");
          const v1 = createFixtureReleaseDir(join(root, "v1"), "0.9.0");
          const v2 = createFixtureReleaseDir(join(root, "v2"), "0.10.0");
          const env = stubCodesignEnv(join(root, "stub-bin"));
          const first = runHostInstaller(
            testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), prefix, uid),
            { env },
          );
          expect(first.exitCode).toBe(0);
          const before = installedFiles(prefix);
          expect(before).toEqual([
            "#!/bin/sh\necho credentials-bin-0.9.0",
            "#!/bin/sh\necho credentials-provisioner-0.9.0",
            "#!/bin/sh\necho host-installer-0.9.0",
            "launcher-0.9.0",
          ]);

          const signalBin = join(root, "signal-bin");
          writeStubMvSignalAfter(signalBin, swapPoint, signal);
          const interrupted = runHostInstaller(
            testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
            { env: stubCodesignEnv(signalBin) },
          );
          expect({
            exitCode: interrupted.exitCode,
            stderr: interrupted.stderr,
          }).toEqual({
            exitCode: 1,
            stderr:
              "host-installer: Install interrupted; rolled back. Repair: rerun install.\n",
          });
          expect(installedFiles(prefix)).toEqual(before);
          const check = runHostInstaller(
            testCheckArgs(prefix, uid, ["--version", "0.9.0"]),
            { env },
          );
          expect(check.exitCode).toBe(0);
          expect(leftovers(prefix)).toEqual([]);
        });
      }, 30_000);
    }
  }
});
