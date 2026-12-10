import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { runReleaseArchive } from "../../scripts/release-archive.ts";
import {
  buildMaliciousTarCases,
  createFixtureReleaseDir,
  createRawTarGz,
  currentUidString,
  readPackageJsonVersion,
  repoRoot,
  runHostInstaller,
  sha256Hex,
  testCheckArgs,
  testInstallArgs,
  withInstallerTemp,
  withInstallerTempAsync,
  writeStubGh,
} from "../support/host-installer-fixtures.ts";

const defaultUsrLocalPrefix = join("/", "usr", "local");

describe("host-installer POSIX contract", () => {
  test("rejects invalid subcommands, malformed versions, and bad sha256 classes", () => {
    withInstallerTemp("ac-72-args-", (root) => {
      const unusedOut = join(root, "unused");
      for (const badCmd of [[], ["bogus"]]) {
        const res = runHostInstaller(badCmd);
        expect(res.exitCode).not.toBe(0);
        expect(res.stderr).toContain("Repair:");
      }

      const badVersions = [
        "latest",
        "v",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.2.3-rc.1",
        "vv1.2.3",
        "a.b.c",
      ];
      for (const ver of badVersions) {
        const res = runHostInstaller([
          "stage",
          "--version",
          ver,
          "--out-dir",
          unusedOut,
        ]);
        expect(res.exitCode, ver).not.toBe(0);
        expect(res.stderr, ver).toContain("Repair:");
      }

      const badDigests = [
        "",
        "abc",
        "A".repeat(64),
        "g".repeat(64),
        "0".repeat(63),
        "0".repeat(65),
      ];
      for (const digest of badDigests) {
        const res = runHostInstaller([
          "stage",
          "--version",
          "v1.2.3",
          "--out-dir",
          unusedOut,
          "--skip-attestation",
          "--sha256",
          digest,
        ]);
        expect(res.exitCode, digest).not.toBe(0);
        expect(res.stderr, digest).toContain("Repair:");
      }

      const skipNoDigest = runHostInstaller([
        "stage",
        "--version",
        "v1.2.3",
        "--out-dir",
        unusedOut,
        "--skip-attestation",
      ]);
      expect(skipNoDigest.exitCode).not.toBe(0);
      expect(skipNoDigest.stderr).toContain("--sha256");
      expect(skipNoDigest.stderr).toContain("Repair:");
    });
  });

  test("stage verifies gh attestation flags, fails closed on bad attestation, and writes no manifest", () => {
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
      writeStubGh(binDir, ghLog, 0);
      const envWithStub = { PATH: `${binDir}:${process.env.PATH ?? ""}` };

      const staged = runHostInstaller(
        [
          "stage",
          "--version",
          "v1.2.3",
          "--from-dir",
          srcDir,
          "--out-dir",
          outDir,
          "--bundle",
          bundlePath,
          "--custom-trusted-root",
          trustedRootPath,
          "--allow-adhoc-for-tests",
        ],
        { env: envWithStub },
      );
      expect(staged.exitCode).toBe(0);
      expect(staged.stdout).toContain(release.sha256);
      expect(staged.stdout).toContain(
        `sudo ${defaultUsrLocalPrefix}/libexec/agent-credentials/host-installer.sh install --version v1.2.3 --sha256 ${release.sha256} --from-dir ${outDir}`,
      );
      expect(readdirSync(outDir).sort()).toEqual([
        "SHA256SUMS.txt",
        release.archiveName,
      ]);

      const logText = readFileSync(ghLog, "utf8");
      expect(logText).toContain("attestation verify");
      expect(logText).toContain("--repo nathanvale/agent-credentials");
      expect(logText).toContain(
        "--signer-workflow nathanvale/agent-credentials/.github/workflows/release.yml",
      );
      expect(logText).toContain("--source-ref refs/tags/v1.2.3");
      expect(logText).toContain("--deny-self-hosted-runners");
      expect(logText).toContain(`--bundle ${bundlePath}`);
      expect(logText).toContain(`--custom-trusted-root ${trustedRootPath}`);

      writeStubGh(binDir, ghLog, 1);
      const failedAttest = runHostInstaller(
        [
          "stage",
          "--version",
          "v1.2.3",
          "--from-dir",
          srcDir,
          "--out-dir",
          join(root, "out-fail"),
          "--allow-adhoc-for-tests",
        ],
        { env: envWithStub },
      );
      expect(failedAttest.exitCode).not.toBe(0);
      expect(failedAttest.stderr).toContain("Repair:");
    });
  });

  test("stage rejects malicious tar entries before extraction and rejects corrupt SHA256SUMS.txt", () => {
    withInstallerTemp("ac-72-tar-nc-", (root) => {
      const archiveName = "agent-credentials-v1.0.0-darwin-arm64.tar.gz";
      for (const item of buildMaliciousTarCases()) {
        const caseDir = join(root, item.label);
        mkdirSync(caseDir, { recursive: true });
        const bytes = createRawTarGz(item.entries);
        const digest = sha256Hex(bytes);
        writeFileSync(join(caseDir, archiveName), bytes);
        writeFileSync(
          join(caseDir, "SHA256SUMS.txt"),
          `${digest}  ${archiveName}\n`,
        );

        const res = runHostInstaller([
          "stage",
          "--version",
          "v1.0.0",
          "--from-dir",
          caseDir,
          "--out-dir",
          join(root, `out-${item.label}`),
          "--skip-attestation",
          "--sha256",
          digest,
          "--allow-adhoc-for-tests",
        ]);
        expect(res.exitCode, item.label).not.toBe(0);
        expect(res.stderr, item.label).toContain("Repair:");
      }

      const dupDir = join(root, "dup-sums");
      const release = createFixtureReleaseDir(dupDir, "1.0.0");
      writeFileSync(
        release.checksumsPath,
        `${release.sha256}  ${release.archiveName}\n${"0".repeat(64)}  ${release.archiveName}\n`,
      );
      const dupRes = runHostInstaller([
        "stage",
        "--version",
        "v1.0.0",
        "--from-dir",
        dupDir,
        "--out-dir",
        join(root, "dup-out"),
        "--skip-attestation",
        "--sha256",
        release.sha256,
        "--allow-adhoc-for-tests",
      ]);
      expect(dupRes.exitCode).not.toBe(0);
      expect(dupRes.stderr).toContain("Repair:");
    });
  });

  test("install refuses test flags on /usr/local and refuses TOCTOU digest mismatch", () => {
    withInstallerTemp("ac-72-install-guards-", (root) => {
      const fromDir = join(root, "from");
      const release = createFixtureReleaseDir(fromDir, "1.2.3");
      const uid = currentUidString();

      const usrLocalFlags = [
        ["--allow-non-root-for-tests"],
        ["--allow-adhoc-for-tests"],
        ["--expect-uid", "501"],
      ];
      for (const flagSet of usrLocalFlags) {
        const res = runHostInstaller([
          "install",
          "--version",
          "v1.2.3",
          "--sha256",
          release.sha256,
          "--from-dir",
          fromDir,
          "--prefix",
          defaultUsrLocalPrefix,
          ...flagSet,
        ]);
        expect(res.exitCode, flagSet.join(" ")).not.toBe(0);
        expect(res.stderr).toContain(defaultUsrLocalPrefix);
        expect(res.stderr).toContain("Repair:");
      }

      const checkUsrLocal = runHostInstaller([
        "check",
        "--prefix",
        defaultUsrLocalPrefix,
        "--allow-adhoc-for-tests",
      ]);
      expect(checkUsrLocal.exitCode).not.toBe(0);
      expect(checkUsrLocal.stderr).toContain(defaultUsrLocalPrefix);

      const prefix = join(root, "prefix");
      writeFileSync(join(fromDir, "credentials"), "rogue-pre-extracted");
      const toctouFail = runHostInstaller(
        testInstallArgs("1.2.3", "f".repeat(64), fromDir, prefix, uid),
      );
      expect(toctouFail.exitCode).not.toBe(0);
      expect(toctouFail.stderr).toContain("Repair:");
      expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);
    });
  });

  test("install verifies version and BUN_BE_BUN, rolls back on fault, and check verifies custody and semver", () => {
    withInstallerTemp("ac-72-install-check-", (root) => {
      const uid = currentUidString();
      const prefix = join(root, "prefix");
      const v1 = createFixtureReleaseDir(join(root, "v1"), "0.9.0");
      const v2 = createFixtureReleaseDir(join(root, "v2"), "0.10.0");
      const badVer = createFixtureReleaseDir(join(root, "bad-ver"), "0.10.0", {
        reportedVersion: "0.9.0",
      });
      const leakBun = createFixtureReleaseDir(
        join(root, "leak-bun"),
        "0.10.0",
        { leakBunHelp: true },
      );

      const firstFault = runHostInstaller(
        testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), prefix, uid),
        { env: { AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1" } },
      );
      expect(firstFault.exitCode).not.toBe(0);
      expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);
      expect(
        existsSync(
          join(prefix, "libexec", "agent-credentials", "credentials-bin"),
        ),
      ).toBe(false);

      expect(
        runHostInstaller(
          testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), prefix, uid),
        ).exitCode,
      ).toBe(0);

      const binPath = join(prefix, "bin", "credentials");
      const libexecBinPath = join(
        prefix,
        "libexec",
        "agent-credentials",
        "credentials-bin",
      );
      const originalBin = readFileSync(libexecBinPath, "utf8");
      const originalLauncher = readFileSync(binPath, "utf8");

      const faultRun = runHostInstaller(
        testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
        { env: { AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1" } },
      );
      expect(faultRun.exitCode).not.toBe(0);
      expect(readFileSync(libexecBinPath, "utf8")).toBe(originalBin);
      expect(readFileSync(binPath, "utf8")).toBe(originalLauncher);
      expect(readdirSync(join(prefix, "bin"))).toEqual(["credentials"]);

      for (const bad of [
        { dir: join(root, "bad-ver"), sha: badVer.sha256 },
        { dir: join(root, "leak-bun"), sha: leakBun.sha256 },
      ]) {
        const res = runHostInstaller(
          testInstallArgs("0.10.0", bad.sha, bad.dir, prefix, uid),
        );
        expect(res.exitCode).not.toBe(0);
        expect(readFileSync(binPath, "utf8")).toBe(originalLauncher);
      }

      expect(
        runHostInstaller(
          testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
        ).exitCode,
      ).toBe(0);

      expect(
        runHostInstaller(testCheckArgs(prefix, uid, ["--version", "0.10.0"]))
          .exitCode,
      ).toBe(0);
      expect(
        runHostInstaller(testCheckArgs(prefix, uid, ["--min-version", "0.9.0"]))
          .exitCode,
      ).toBe(0);
      const minFail = runHostInstaller(
        testCheckArgs(prefix, uid, ["--min-version", "0.11.0"]),
      );
      expect(minFail.exitCode).not.toBe(0);
      expect(minFail.stderr).toContain("Repair:");

      for (const badMode of [0o775, 0o757]) {
        chmodSync(binPath, badMode);
        const res = runHostInstaller(testCheckArgs(prefix, uid));
        expect(res.exitCode, badMode.toString(8)).not.toBe(0);
        expect(res.stderr).toContain("Repair:");
      }
      chmodSync(binPath, 0o755);

      const libexecDir = join(prefix, "libexec", "agent-credentials");
      chmodSync(libexecDir, 0o775);
      expect(runHostInstaller(testCheckArgs(prefix, uid)).exitCode).not.toBe(0);
      chmodSync(libexecDir, 0o755);

      const symlinkPrefix = join(root, "symlink-prefix");
      mkdirSync(join(symlinkPrefix, "bin"), { recursive: true });
      mkdirSync(join(symlinkPrefix, "libexec", "agent-credentials"), {
        recursive: true,
      });
      symlinkSync(binPath, join(symlinkPrefix, "bin", "credentials"));
      const symlinkFail = runHostInstaller(testCheckArgs(symlinkPrefix, uid));
      expect(symlinkFail.exitCode).not.toBe(0);
      expect(symlinkFail.stderr).toContain("Repair:");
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
    });
  },
);
