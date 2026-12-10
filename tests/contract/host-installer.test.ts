import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  buildMaliciousTarCases,
  createFixtureReleaseDir,
  createRawTarGz,
  currentUidString,
  runHostInstaller,
  sha256Hex,
  stubCodesignEnv,
  testCheckArgs,
  testInstallArgs,
  testStageArgs,
  withInstallerTemp,
  writeStubGh,
  writeStubId,
} from "../support/host-installer-fixtures.ts";

const defaultUsrLocalPrefix = join("/", "usr", "local");
const installedHostInstallerPath = join(
  defaultUsrLocalPrefix,
  "libexec",
  "agent-credentials",
  "host-installer.sh",
);

describe("host-installer POSIX contract", () => {
  test("rejects invalid subcommands, malformed versions, bad sha256, and stage as root", () => {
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
        const res = runHostInstaller(testStageArgs(ver, unusedOut));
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
        const res = runHostInstaller(
          testStageArgs("v1.2.3", unusedOut, [
            "--skip-attestation",
            "--sha256",
            digest,
          ]),
        );
        expect(res.exitCode, digest).not.toBe(0);
        expect(res.stderr, digest).toContain("Repair:");
      }

      const skipNoDigest = runHostInstaller(
        testStageArgs("v1.2.3", unusedOut, ["--skip-attestation"]),
      );
      expect(skipNoDigest.exitCode).not.toBe(0);
      expect(skipNoDigest.stderr).toContain("--sha256");
      expect(skipNoDigest.stderr).toContain("Repair:");

      const rootBinDir = join(root, "root-bin");
      writeStubId(rootBinDir, "0");
      const stageAsRoot = runHostInstaller(testStageArgs("v1.2.3", unusedOut), {
        env: { PATH: `${rootBinDir}:${process.env.PATH ?? ""}` },
      });
      expect(stageAsRoot.exitCode).not.toBe(0);
      expect(stageAsRoot.stderr).toContain("stage must run unprivileged");
      expect(stageAsRoot.stderr).toContain("Repair:");
    });
  });

  test("stage downloads bootstrap installer, verifies gh attestation, and prints matching sudo command", () => {
    withInstallerTemp("ac-72-stage-", (root) => {
      const srcDir = join(root, "src");
      const outDir = join(root, "out");
      const onlineOutDir = join(root, "online-out");
      const binDir = join(root, "bin");
      const ghLog = join(root, "gh.log");
      const bundlePath = join(root, "attest.sigstore.json");
      const trustedRootPath = join(root, "trusted-root.json");
      writeFileSync(bundlePath, "{}");
      writeFileSync(trustedRootPath, "{}");

      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      writeFileSync(join(srcDir, "host-installer.sh"), "#!/bin/sh\n");
      writeStubGh(binDir, ghLog, 0, srcDir);
      const envWithStub = stubCodesignEnv(binDir);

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
        { env: envWithStub },
      );
      expect(staged.exitCode).toBe(0);
      expect(staged.stdout).toContain(release.sha256);
      const expectedSudoCmd = existsSync(installedHostInstallerPath)
        ? `sudo ${installedHostInstallerPath} install --version v1.2.3 --sha256 ${release.sha256} --from-dir ${outDir}`
        : `sudo sh ${outDir}/host-installer.sh install --version v1.2.3 --sha256 ${release.sha256} --from-dir ${outDir}`;
      expect(staged.stdout).toContain(expectedSudoCmd);
      expect(readdirSync(outDir).sort()).toEqual([
        "SHA256SUMS.txt",
        release.archiveName,
        "host-installer.sh",
      ]);

      const onlineStaged = runHostInstaller(
        testStageArgs("v1.2.3", onlineOutDir, ["--allow-adhoc-for-tests"]),
        { env: envWithStub },
      );
      expect(onlineStaged.exitCode).toBe(0);

      const logText = readFileSync(ghLog, "utf8");
      expect(logText).toContain("release download v1.2.3");
      expect(logText).toContain("--pattern host-installer.sh");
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
        testStageArgs("v1.2.3", join(root, "out-fail"), [
          "--from-dir",
          srcDir,
          "--allow-adhoc-for-tests",
        ]),
        { env: envWithStub },
      );
      expect(failedAttest.exitCode).not.toBe(0);
      expect(failedAttest.stderr).toContain("Repair:");
    });
  });

  test("stage rejects malicious tar entries before extraction and rejects corrupt SHA256SUMS.txt", () => {
    withInstallerTemp("ac-72-tar-nc-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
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

        const res = runHostInstaller(
          testStageArgs("v1.0.0", join(root, `out-${item.label}`), [
            "--from-dir",
            caseDir,
            "--skip-attestation",
            "--sha256",
            digest,
            "--allow-adhoc-for-tests",
          ]),
          { env },
        );
        expect(res.exitCode, item.label).not.toBe(0);
        expect(res.stderr, item.label).toContain("Repair:");
      }

      const dupDir = join(root, "dup-sums");
      const release = createFixtureReleaseDir(dupDir, "1.0.0");
      writeFileSync(
        release.checksumsPath,
        `${release.sha256}  ${release.archiveName}\n${"0".repeat(64)}  ${release.archiveName}\n`,
      );
      const dupRes = runHostInstaller(
        testStageArgs("v1.0.0", join(root, "dup-out"), [
          "--from-dir",
          dupDir,
          "--skip-attestation",
          "--sha256",
          release.sha256,
          "--allow-adhoc-for-tests",
        ]),
        { env },
      );
      expect(dupRes.exitCode).not.toBe(0);
      expect(dupRes.stderr).toContain("Repair:");
    });
  });

  test("install refuses test flags on /usr/local or as root, refuses planted symlinks, and blocks TOCTOU swap", () => {
    withInstallerTemp("ac-72-install-guards-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const srcDir = join(root, "src");
      const stageDir = join(root, "stage");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      const uid = currentUidString();

      const usrLocalFlags = [
        ["--allow-non-root-for-tests"],
        ["--allow-adhoc-for-tests"],
        ["--expect-uid", "501"],
      ];
      for (const prefixTarget of [
        defaultUsrLocalPrefix,
        join("/", "Usr", "Local"),
      ]) {
        for (const flagSet of usrLocalFlags) {
          const res = runHostInstaller(
            [
              "install",
              "--version",
              "v1.2.3",
              "--sha256",
              release.sha256,
              "--from-dir",
              srcDir,
              "--prefix",
              prefixTarget,
              ...flagSet,
            ],
            { env },
          );
          expect(res.exitCode, `${prefixTarget} ${flagSet.join(" ")}`).not.toBe(
            0,
          );
          expect(res.stderr).toContain(defaultUsrLocalPrefix);
          expect(res.stderr).toContain("Repair:");
        }
      }

      const rootBinDir = join(root, "root-bin");
      writeStubId(rootBinDir, "0");
      const rootTestFlagFail = runHostInstaller(
        testInstallArgs("1.2.3", release.sha256, srcDir, join(root, "p"), uid),
        { env: { PATH: `${rootBinDir}:${process.env.PATH ?? ""}` } },
      );
      expect(rootTestFlagFail.exitCode).not.toBe(0);
      expect(rootTestFlagFail.stderr).toContain("Repair:");

      const checkUsrLocal = runHostInstaller([
        "check",
        "--prefix",
        defaultUsrLocalPrefix,
        "--allow-adhoc-for-tests",
      ]);
      expect(checkUsrLocal.exitCode).not.toBe(0);
      expect(checkUsrLocal.stderr).toContain(defaultUsrLocalPrefix);

      const staged = runHostInstaller(
        testStageArgs("v1.2.3", stageDir, [
          "--from-dir",
          srcDir,
          "--skip-attestation",
          "--sha256",
          release.sha256,
          "--allow-adhoc-for-tests",
        ]),
        { env },
      );
      expect(staged.exitCode).toBe(0);

      const tampered = createFixtureReleaseDir(
        join(root, "tampered"),
        "1.2.3",
        {
          reportedVersion: "9.9.9",
        },
      );
      writeFileSync(
        join(stageDir, release.archiveName),
        readFileSync(tampered.archivePath),
      );
      writeFileSync(join(stageDir, "credentials"), "rogue-pre-extracted");
      const prefix = join(root, "prefix");
      const toctouFail = runHostInstaller(
        testInstallArgs("1.2.3", release.sha256, stageDir, prefix, uid),
        { env },
      );
      expect(toctouFail.exitCode).not.toBe(0);
      expect(toctouFail.stderr).toContain("Repair:");
      expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);

      const symPrefix = join(root, "sym-prefix");
      const victimPath = join(root, "victim.txt");
      writeFileSync(victimPath, "untouched-victim");
      mkdirSync(join(symPrefix, "bin"), { recursive: true });
      symlinkSync(victimPath, join(symPrefix, "bin", "credentials"));
      const symInstall = runHostInstaller(
        testInstallArgs("1.2.3", release.sha256, srcDir, symPrefix, uid),
        { env },
      );
      expect(symInstall.exitCode).not.toBe(0);
      expect(symInstall.stderr).toContain("Repair:");
      expect(readFileSync(victimPath, "utf8")).toBe("untouched-victim");
    });
  });

  test("install verifies version and BUN_BE_BUN, rolls back on first and upgrade faults, and check enforces custody", () => {
    withInstallerTemp("ac-72-install-check-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const uid = currentUidString();
      const prefix = join(root, "prefix");
      const v1 = createFixtureReleaseDir(join(root, "v1"), "0.9.0");
      const v2 = createFixtureReleaseDir(join(root, "v2"), "0.10.0");
      const badVer = createFixtureReleaseDir(join(root, "bad-ver"), "0.10.0", {
        reportedVersion: "0.9.0",
      });
      const badPrefix = createFixtureReleaseDir(
        join(root, "bad-prefix"),
        "0.10.0",
        { versionPrefix: "other" },
      );
      const leakBun = createFixtureReleaseDir(
        join(root, "leak-bun"),
        "0.10.0",
        { leakBunHelp: true },
      );

      const firstBadVer = runHostInstaller(
        testInstallArgs(
          "0.10.0",
          badVer.sha256,
          join(root, "bad-ver"),
          prefix,
          uid,
        ),
        { env },
      );
      expect(firstBadVer.exitCode).not.toBe(0);
      expect(firstBadVer.stderr).toContain("Repair:");
      expect(readdirSync(join(prefix, "bin"))).toEqual([]);
      expect(readdirSync(join(prefix, "libexec", "agent-credentials"))).toEqual(
        [],
      );

      const firstFault = runHostInstaller(
        testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), prefix, uid),
        {
          env: stubCodesignEnv(join(root, "stub-bin"), {
            AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1",
          }),
        },
      );
      expect(firstFault.exitCode).not.toBe(0);
      expect(readdirSync(join(prefix, "bin"))).toEqual([]);
      expect(readdirSync(join(prefix, "libexec", "agent-credentials"))).toEqual(
        [],
      );

      expect(
        runHostInstaller(
          testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), prefix, uid),
          { env },
        ).exitCode,
      ).toBe(0);

      const binPath = join(prefix, "bin", "credentials");
      const libexecDir = join(prefix, "libexec", "agent-credentials");
      const libexecBinPath = join(libexecDir, "credentials-bin");
      const originalBin = readFileSync(libexecBinPath, "utf8");
      const originalLauncher = readFileSync(binPath, "utf8");

      const faultRun = runHostInstaller(
        testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
        {
          env: stubCodesignEnv(join(root, "stub-bin"), {
            AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1",
          }),
        },
      );
      expect(faultRun.exitCode).not.toBe(0);
      expect(readFileSync(libexecBinPath, "utf8")).toBe(originalBin);
      expect(readFileSync(binPath, "utf8")).toBe(originalLauncher);
      expect(readdirSync(join(prefix, "bin"))).toEqual(["credentials"]);

      for (const bad of [
        { dir: join(root, "bad-ver"), sha: badVer.sha256 },
        { dir: join(root, "bad-prefix"), sha: badPrefix.sha256 },
        { dir: join(root, "leak-bun"), sha: leakBun.sha256 },
      ]) {
        const res = runHostInstaller(
          testInstallArgs("0.10.0", bad.sha, bad.dir, prefix, uid),
          { env },
        );
        expect(res.exitCode, bad.dir).not.toBe(0);
        expect(readFileSync(binPath, "utf8")).toBe(originalLauncher);
      }

      expect(
        runHostInstaller(
          testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
          { env },
        ).exitCode,
      ).toBe(0);

      expect(
        runHostInstaller(testCheckArgs(prefix, uid, ["--version", "0.10.0"]), {
          env,
        }).exitCode,
      ).toBe(0);
      expect(
        runHostInstaller(
          testCheckArgs(prefix, uid, ["--min-version", "0.9.0"]),
          { env },
        ).exitCode,
      ).toBe(0);
      const minFail = runHostInstaller(
        testCheckArgs(prefix, uid, ["--min-version", "0.11.0"]),
        { env },
      );
      expect(minFail.exitCode).not.toBe(0);
      expect(minFail.stderr).toContain("Repair:");

      const wrongUid = uid === "0" ? "1" : "0";
      const wrongOwnerFail = runHostInstaller(testCheckArgs(prefix, wrongUid), {
        env,
      });
      expect(wrongOwnerFail.exitCode).not.toBe(0);
      expect(wrongOwnerFail.stderr).toContain("Repair:");

      for (const badMode of [0o775, 0o757]) {
        chmodSync(binPath, badMode);
        const res = runHostInstaller(testCheckArgs(prefix, uid), { env });
        expect(res.exitCode, badMode.toString(8)).not.toBe(0);
        expect(res.stderr).toContain("Repair:");
      }
      chmodSync(binPath, 0o755);

      chmodSync(libexecDir, 0o775);
      expect(
        runHostInstaller(testCheckArgs(prefix, uid), { env }).exitCode,
      ).not.toBe(0);
      chmodSync(libexecDir, 0o755);

      rmSync(libexecBinPath);
      const missingBinFail = runHostInstaller(testCheckArgs(prefix, uid), {
        env,
      });
      expect(missingBinFail.exitCode).not.toBe(0);
      expect(missingBinFail.stderr).toContain("Repair:");

      const symlinkPrefix = join(root, "symlink-prefix");
      mkdirSync(join(symlinkPrefix, "bin"), { recursive: true });
      mkdirSync(join(symlinkPrefix, "libexec", "agent-credentials"), {
        recursive: true,
      });
      symlinkSync(binPath, join(symlinkPrefix, "bin", "credentials"));
      const symlinkFail = runHostInstaller(testCheckArgs(symlinkPrefix, uid), {
        env,
      });
      expect(symlinkFail.exitCode).not.toBe(0);
      expect(symlinkFail.stderr).toContain("Repair:");
    });
  });
});
