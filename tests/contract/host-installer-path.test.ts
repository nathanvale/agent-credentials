import { describe, expect, test } from "bun:test";
import {
  existsSync,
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
  testStageArgs,
  withInstallerTemp,
  writeStubUnameDarwin,
} from "../support/host-installer-fixtures.ts";

function stageOfflineArgs(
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
    "--allow-adhoc-for-tests",
  ]);
}

describe("host-installer artifact and destination paths", () => {
  test("stage, install and check verify each artifact at its own path when the temp folder and prefix names hold a colon", () => {
    withInstallerTemp("ac-74-colon-", (root) => {
      const colonTemp = join(root, "tmp:dir");
      mkdirSync(colonTemp);
      writeStubUnameDarwin(join(root, "stub-bin"));
      const env = stubCodesignEnv(join(root, "stub-bin"), {
        TMPDIR: colonTemp,
      });
      const uid = currentUidString();
      const srcDir = join(root, "src");
      const prefix = join(root, "pre:fix");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      for (const args of [
        stageOfflineArgs("v1.2.3", srcDir, join(root, "out"), release.sha256),
        testInstallArgs("1.2.3", release.sha256, srcDir, prefix, uid),
        testCheckArgs(prefix, uid),
      ]) {
        const res = runHostInstaller(args, { env });
        expect(res.exitCode, `${args[0] ?? ""}: ${res.stderr}`).toBe(0);
      }
    });
  });

  test("stage prints an install command that runs the installer from the verified archive", () => {
    withInstallerTemp("ac-74-stage-installer-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const srcDir = join(root, "src");
      const outDir = join(root, "out");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      writeFileSync(
        join(srcDir, "host-installer.sh"),
        "#!/bin/sh\necho stale-standalone-installer\n",
      );
      const staged = runHostInstaller(
        stageOfflineArgs("v1.2.3", srcDir, outDir, release.sha256),
        { env },
      );
      expect(staged.exitCode, staged.stderr).toBe(0);
      expect(staged.stdout).toContain(
        `sudo sh ${join(outDir, "host-installer.sh")} install --version v1.2.3 --sha256 ${release.sha256} --from-dir ${outDir}`,
      );
      expect(readFileSync(join(outDir, "host-installer.sh"), "utf8")).toBe(
        "#!/bin/sh\necho host-installer-1.2.3\n",
      );
    });
  });

  test("install refuses every destination that exists and is not a regular file before moving any artifact", () => {
    withInstallerTemp("ac-74-dest-kind-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const uid = currentUidString();
      const srcDir = join(root, "src");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      const destinations: readonly (readonly string[])[] = [
        ["bin", "credentials"],
        ["libexec", "agent-credentials", "credentials-bin"],
        ["libexec", "agent-credentials", "credentials-provisioner"],
        ["libexec", "agent-credentials", "host-installer.sh"],
      ];
      for (const segments of destinations) {
        const prefix = join(root, `prefix-${segments.join("-")}`);
        const blocked = join(prefix, ...segments);
        mkdirSync(blocked, { recursive: true });
        const res = runHostInstaller(
          testInstallArgs("1.2.3", release.sha256, srcDir, prefix, uid),
          { env },
        );
        expect(res.exitCode, blocked).not.toBe(0);
        expect(res.stderr, blocked).toContain(
          `Not a regular file: ${blocked}. Repair:`,
        );
        expect(readdirSync(blocked), blocked).toEqual([]);
        const others = destinations.filter((other) => other !== segments);
        for (const other of others) {
          expect(existsSync(join(prefix, ...other)), blocked).toBe(false);
        }
      }
    });
  });

  test("an install refusal's Repair runs the staged installer, not the installed one", () => {
    withInstallerTemp("ac-74-repair-installer-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const srcDir = join(root, "src");
      createFixtureReleaseDir(srcDir, "1.2.3");
      const res = runHostInstaller(
        testInstallArgs(
          "1.2.3",
          "0".repeat(64),
          srcDir,
          join(root, "prefix"),
          currentUidString(),
        ),
        { env },
      );
      expect(res.exitCode).not.toBe(0);
      expect(res.stderr).toContain(
        "Repair: host-installer.sh stage --version v1.2.3 --out-dir /tmp/ac-stage && sudo sh /tmp/ac-stage/host-installer.sh install --version v1.2.3",
      );
      expect(res.stderr).not.toContain(
        join("/", "usr", "local", "libexec", "agent-credentials"),
      );
    });
  });
});
