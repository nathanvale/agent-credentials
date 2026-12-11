import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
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

describe("host installer interrupted install", () => {
  for (const signal of ["INT", "TERM", "HUP"]) {
    test(`a ${signal} part way through the file swap restores the previous install`, () => {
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

        const signalBin = join(root, "signal-bin");
        writeStubMvSignalAfter(
          signalBin,
          "/libexec/agent-credentials/credentials-bin",
          signal,
        );
        const interrupted = runHostInstaller(
          testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
          { env: stubCodesignEnv(signalBin) },
        );
        expect(interrupted.exitCode).not.toBe(0);
        expect(interrupted.stderr).toContain(
          "host-installer: Install interrupted; rolled back. Repair: rerun install.",
        );
        const check = runHostInstaller(
          testCheckArgs(prefix, uid, ["--version", "0.9.0"]),
          { env },
        );
        expect(check.stderr).toBe("");
        expect(check.exitCode).toBe(0);
        expect(leftovers(prefix)).toEqual([]);
      });
    }, 30_000);
  }
});
