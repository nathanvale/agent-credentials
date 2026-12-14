import { describe, expect, test } from "bun:test";
import {
  copyFileSync,
  existsSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { runReleaseArchive } from "../../scripts/release-archive.ts";
import {
  createFixtureReleaseDir,
  currentUidString,
  readPackageJsonVersion,
  repoRoot,
  runHostInstaller,
  stubCodesignEnv,
  testCheckArgs,
  testInstallArgs,
  testStageArgs,
  withInstallerTemp,
  withInstallerTempAsync,
  writeStubGh,
  writeStubGhFailingAttestation,
  writeStubUnameDarwin,
} from "../support/host-installer-fixtures.ts";

const installedHostInstallerPath = join(
  "/",
  "usr",
  "local",
  "libexec",
  "agent-credentials",
  "host-installer.sh",
);

describe("host-installer signing, entitlements, Team ID, and cutover controls", () => {
  test("stage downloads bootstrap installer, verifies gh attestation, requires staged installer, and prints matching sudo command", () => {
    withInstallerTemp("ac-72-stage-", (root) => {
      const srcDir = join(root, "src");
      const outDir = join(root, "out");
      const binDir = join(root, "bin");
      const ghLog = join(root, "gh.log");
      const bundlePath = join(root, "attest.sigstore.json");
      const trustedRootPath = join(root, "trusted-root.json");
      writeFileSync(bundlePath, "{}");
      writeFileSync(trustedRootPath, "{}");

      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      writeStubGh(binDir, ghLog, 0, srcDir);
      const env = stubCodesignEnv(binDir);

      const staged = runHostInstaller(
        testStageArgs("v1.2.3", outDir, [
          "--from-dir",
          srcDir,
          "--bundle",
          bundlePath,
          "--custom-trusted-root",
          trustedRootPath,
          "--allow-adhoc-for-tests",
        ]),
        { env },
      );
      expect(staged.exitCode).toBe(0);
      expect(staged.stdout).toContain(release.sha256);
      expect(staged.stdout).toContain(
        `sudo sh ${outDir}/host-installer.sh install --version v1.2.3 --sha256 ${release.sha256} --from-dir ${outDir}`,
      );
      expect(staged.stdout).not.toContain(installedHostInstallerPath);
      expect(readdirSync(outDir).sort()).toEqual([
        "SHA256SUMS.txt",
        release.archiveName,
        "host-installer.sh",
      ]);

      const onlineStaged = runHostInstaller(
        testStageArgs("v1.2.3", join(root, "online-out"), [
          "--allow-adhoc-for-tests",
        ]),
        { env },
      );
      expect(onlineStaged.exitCode).toBe(0);

      const logText = readFileSync(ghLog, "utf8");
      for (const expected of [
        "release download v1.2.3",
        "--pattern host-installer.sh",
        "attestation verify",
        "--repo nathanvale/agent-credentials",
        "--signer-workflow nathanvale/agent-credentials/.github/workflows/release.yml",
        "--source-ref refs/tags/v1.2.3",
        "--deny-self-hosted-runners",
        `--bundle ${bundlePath}`,
        `--custom-trusted-root ${trustedRootPath}`,
      ]) {
        expect(logText).toContain(expected);
      }

      writeStubGh(binDir, ghLog, 1);
      const failedAttest = runHostInstaller(
        testStageArgs("v1.2.3", join(root, "out-fail"), [
          "--from-dir",
          srcDir,
          "--allow-adhoc-for-tests",
        ]),
        { env },
      );
      expect(failedAttest.exitCode).not.toBe(0);
      expect(failedAttest.stderr).toContain("Repair:");

      for (const artifactName of [
        release.archiveName,
        "SHA256SUMS.txt",
        "host-installer.sh",
      ]) {
        const attestOut = join(root, `out-attest-${artifactName}`);
        writeStubGhFailingAttestation(binDir, artifactName);
        const namedFailure = runHostInstaller(
          testStageArgs("v1.2.3", attestOut, [
            "--from-dir",
            srcDir,
            "--allow-adhoc-for-tests",
          ]),
          { env },
        );
        expect(namedFailure.exitCode, artifactName).not.toBe(0);
        expect(namedFailure.stderr, artifactName).toContain(
          `Attest failed: ${join(attestOut, artifactName)}. Repair:`,
        );
      }

      const noInstDir = join(root, "no-inst");
      const noInstRel = createFixtureReleaseDir(noInstDir, "1.2.3", {
        omitStandaloneInstaller: true,
      });
      const noInstRes = runHostInstaller(
        testStageArgs("v1.2.3", join(root, "out-no-inst"), [
          "--from-dir",
          noInstDir,
          "--skip-attestation",
          "--sha256",
          noInstRel.sha256,
          "--allow-adhoc-for-tests",
        ]),
        { env },
      );
      expect(noInstRes.exitCode).not.toBe(0);
      expect(noInstRes.stderr).toContain("Repair:");
    });
  });
  test("prints cutover notice when upgrading from ad-hoc launcher to Developer ID launcher", () => {
    withInstallerTemp("ac-72-cutover-", (root) => {
      const uid = currentUidString();
      const binDir = join(root, "stub-bin");
      writeStubUnameDarwin(binDir);
      const env = stubCodesignEnv(binDir);
      const prefix = join(root, "prefix");
      const v1Adhoc = createFixtureReleaseDir(join(root, "v1"), "0.9.0", {
        adhocStub: true,
      });
      const v2DevId = createFixtureReleaseDir(join(root, "v2"), "0.10.0", {
        adhocStub: false,
      });

      const first = runHostInstaller(
        testInstallArgs("0.9.0", v1Adhoc.sha256, join(root, "v1"), prefix, uid),
        { env },
      );
      expect(first.exitCode).toBe(0);
      expect(first.stdout).not.toContain("Cutover notice:");

      const upgraded = runHostInstaller(
        testInstallArgs(
          "0.10.0",
          v2DevId.sha256,
          join(root, "v2"),
          prefix,
          uid,
        ),
        { env },
      );
      expect(upgraded.exitCode).toBe(0);
      expect(upgraded.stdout).toContain("Cutover notice:");
      expect(upgraded.stdout).toContain("credentials-provisioner");
      expect(upgraded.stdout).toContain(
        "credentials check --label <label> --json",
      );
      expect(upgraded.stdout).not.toContain("credentials check --json");
    });
  });

  test("rejects entitled binary and wrong Team ID before touching prefix", () => {
    withInstallerTemp("ac-72-cs-nc-", (root) => {
      const uid = currentUidString();
      const binDir = join(root, "stub-bin");
      writeStubUnameDarwin(binDir);
      const prefix = join(root, "prefix");
      const v1 = createFixtureReleaseDir(join(root, "v1"), "1.0.0");

      const entitledRes = runHostInstaller(
        testInstallArgs("1.0.0", v1.sha256, join(root, "v1"), prefix, uid),
        {
          env: stubCodesignEnv(binDir, { AC_STUB_CODESIGN_ENTITLEMENTS: "1" }),
        },
      );
      expect(entitledRes.exitCode).not.toBe(0);
      expect(entitledRes.stderr).toContain("Repair:");
      expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);

      const wrongTeamRes = runHostInstaller(
        [
          "install",
          "--version",
          "v1.0.0",
          "--sha256",
          v1.sha256,
          "--from-dir",
          join(root, "v1"),
          "--prefix",
          prefix,
          "--expect-uid",
          uid,
          "--allow-non-root-for-tests",
        ],
        {
          env: stubCodesignEnv(binDir, { AC_STUB_CODESIGN_TEAM_FAIL: "1" }),
        },
      );
      expect(wrongTeamRes.exitCode).not.toBe(0);
      expect(wrongTeamRes.stderr).toContain("Repair:");
      expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);

      const cleanInstall = runHostInstaller(
        testInstallArgs("1.0.0", v1.sha256, join(root, "v1"), prefix, uid),
        { env: stubCodesignEnv(binDir) },
      );
      expect(cleanInstall.exitCode).toBe(0);
      const origLauncher = readFileSync(
        join(prefix, "bin", "credentials"),
        "utf8",
      );

      const v2 = createFixtureReleaseDir(join(root, "v2"), "1.1.0");
      const entitledUpgrade = runHostInstaller(
        testInstallArgs("1.1.0", v2.sha256, join(root, "v2"), prefix, uid),
        {
          env: stubCodesignEnv(binDir, { AC_STUB_CODESIGN_ENTITLEMENTS: "1" }),
        },
      );
      expect(entitledUpgrade.exitCode).not.toBe(0);
      expect(readFileSync(join(prefix, "bin", "credentials"), "utf8")).toBe(
        origLauncher,
      );
    });
  });
});

describe.if(process.platform === "darwin")(
  "macOS host-installer real build:release and codesign integration",
  () => {
    test("stages, installs, checks real compiled release binaries and rejects ad-hoc under Developer ID check", async () => {
      await withInstallerTempAsync("ac-72-darwin-e2e-", async (root) => {
        const uid = currentUidString();
        const buildDir = join(root, "build");
        const archiveDir = join(root, "archive");
        const stageDir = join(root, "stage");
        const prefix = join(root, "prefix");
        const targetBin = join(
          prefix,
          "libexec",
          "agent-credentials",
          "credentials-bin",
        );
        const pkgVersion = readPackageJsonVersion(
          join(repoRoot, "package.json"),
        );

        const built = await runBuildRelease(
          [
            "--out-dir",
            buildDir,
            "--sign",
            "-",
            "--credentials-bin-path",
            targetBin,
            "--expect-uid",
            uid,
            "--allow-non-root-for-tests",
          ],
          repoRoot,
          "darwin",
        );
        expect(built.ok).toBe(true);

        const archived = runReleaseArchive(
          [
            "--version",
            pkgVersion,
            "--platform",
            "darwin-arm64",
            "--input-dir",
            buildDir,
            "--out-dir",
            archiveDir,
          ],
          repoRoot,
        );
        expect(archived.ok).toBe(true);
        if (!archived.ok) return;
        copyFileSync(
          join(repoRoot, "scripts", "host-installer.sh"),
          join(archiveDir, "host-installer.sh"),
        );

        const strictStageFail = runHostInstaller([
          "stage",
          "--version",
          `v${pkgVersion}`,
          "--from-dir",
          archiveDir,
          "--out-dir",
          stageDir,
          "--skip-attestation",
          "--sha256",
          archived.sha256,
          "--offline",
        ]);
        expect(strictStageFail.exitCode).not.toBe(0);

        const staged = runHostInstaller([
          "stage",
          "--version",
          `v${pkgVersion}`,
          "--from-dir",
          archiveDir,
          "--out-dir",
          stageDir,
          "--skip-attestation",
          "--sha256",
          archived.sha256,
          "--allow-adhoc-for-tests",
        ]);
        expect(staged.exitCode).toBe(0);

        expect(
          runHostInstaller(
            testInstallArgs(pkgVersion, archived.sha256, stageDir, prefix, uid),
          ).exitCode,
        ).toBe(0);
        expect(
          runHostInstaller(
            testCheckArgs(prefix, uid, ["--version", pkgVersion]),
          ).exitCode,
        ).toBe(0);

        const strictCheckFail = runHostInstaller([
          "check",
          "--version",
          pkgVersion,
          "--prefix",
          prefix,
          "--expect-uid",
          uid,
        ]);
        expect(strictCheckFail.exitCode).not.toBe(0);
        expect(strictCheckFail.stderr).toContain("Repair:");
      });
    }, 120_000);
  },
);
