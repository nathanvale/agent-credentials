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
  writeStubId,
  writeStubMvFailRestore,
} from "../support/host-installer-fixtures.ts";

const defaultUsrLocalPrefix = join("/", "usr", "local");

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

function assertOk(
  args: readonly string[],
  env?: Readonly<Record<string, string | undefined>>,
): void {
  expect(runHostInstaller(args, env ? { env } : undefined).exitCode).toBe(0);
}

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

describe("host-installer POSIX contract", () => {
  test("rejects invalid subcommands, malformed versions, bad sha256, and stage or check as root", () => {
    withInstallerTemp("ac-72-args-", (root) => {
      const unusedOut = join(root, "unused");
      for (const badCmd of [[], ["bogus"]]) {
        assertRefused(runHostInstaller(badCmd));
      }

      assertRefused(
        runHostInstaller(testStageArgs("1.2.3", unusedOut)),
        "stage-missing-v",
        "stage requires pinned vX.Y.Z",
      );
      for (const ver of [
        "latest",
        "v",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.2.3-rc.1",
        "vv1.2.3",
        "a.b.c",
      ]) {
        assertRefused(runHostInstaller(testStageArgs(ver, unusedOut)), ver);
      }

      for (const digest of [
        "",
        "abc",
        "A".repeat(64),
        "g".repeat(64),
        "0".repeat(63),
        "0".repeat(65),
      ]) {
        assertRefused(
          runHostInstaller(
            testStageArgs("v1.2.3", unusedOut, [
              "--skip-attestation",
              "--sha256",
              digest,
            ]),
          ),
          digest,
        );
      }

      assertRefused(
        runHostInstaller(
          testStageArgs("v1.2.3", unusedOut, ["--skip-attestation"]),
        ),
        "skip-without-sha256",
        "--sha256",
      );

      const rootBinDir = join(root, "root-bin");
      writeStubId(rootBinDir, "0");
      const rootEnv = { PATH: `${rootBinDir}:${process.env.PATH ?? ""}` };
      assertRefused(
        runHostInstaller(testStageArgs("v1.2.3", unusedOut), { env: rootEnv }),
        "stage-root",
        "stage must run unprivileged",
      );
      assertRefused(
        runHostInstaller(["check", "--prefix", join(root, "unused-pfx")], {
          env: rootEnv,
        }),
        "check-root",
        "check must run unprivileged",
      );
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
        writeFileSync(join(caseDir, "host-installer.sh"), "#!/bin/sh\n");
        assertRefused(
          runHostInstaller(
            stageOfflineArgs(
              "v1.0.0",
              caseDir,
              join(root, `out-${item.label}`),
              digest,
            ),
            { env },
          ),
          item.label,
        );
      }

      const dupDir = join(root, "dup-sums");
      const release = createFixtureReleaseDir(dupDir, "1.0.0");
      writeFileSync(
        release.checksumsPath,
        `${release.sha256}  ${release.archiveName}\n${"0".repeat(64)}  ${release.archiveName}\n`,
      );
      assertRefused(
        runHostInstaller(
          stageOfflineArgs(
            "v1.0.0",
            dupDir,
            join(root, "dup-out"),
            release.sha256,
          ),
          { env },
        ),
      );
    });
  });

  test("install refuses test flags on /usr/local or as root, refuses planted symlinks, bad custody, and TOCTOU swap", () => {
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
        ["--expect-uid", "0"],
      ];
      for (const prefixTarget of [
        defaultUsrLocalPrefix,
        join("/", "Usr", "Local"),
      ]) {
        for (const flagSet of usrLocalFlags) {
          assertRefused(
            runHostInstaller(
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
            ),
            `${prefixTarget} ${flagSet.join(" ")}`,
            "Test flags refused",
          );
        }
      }

      const rootBinDir = join(root, "root-bin");
      writeStubId(rootBinDir, "0");
      assertRefused(
        runHostInstaller(
          testInstallArgs(
            "1.2.3",
            release.sha256,
            srcDir,
            join(root, "p"),
            uid,
          ),
          { env: { PATH: `${rootBinDir}:${process.env.PATH ?? ""}` } },
        ),
        "root-test-flags",
        "Test flags refused",
      );
      assertRefused(
        runHostInstaller([
          "check",
          "--prefix",
          defaultUsrLocalPrefix,
          "--allow-adhoc-for-tests",
        ]),
        "check-usr-local",
        "Test flags refused",
      );

      const realPfxTarget = join(root, "real-pfx-target");
      const linkPfx = join(root, "link-pfx");
      mkdirSync(realPfxTarget, { recursive: true });
      symlinkSync(realPfxTarget, linkPfx);
      for (const badPfx of [linkPfx, join(linkPfx, "child")]) {
        assertRefused(
          runHostInstaller(
            testInstallArgs("1.2.3", release.sha256, srcDir, badPfx, uid),
            { env },
          ),
          `install-${badPfx}`,
          "Symlink in --prefix",
        );
        assertRefused(
          runHostInstaller(testCheckArgs(badPfx, uid), { env }),
          `check-${badPfx}`,
          "Symlink in --prefix",
        );
      }
      expect(readdirSync(realPfxTarget)).toEqual([]);

      const badPermPrefix = join(root, "bad-perm-prefix");
      const badPermBin = join(badPermPrefix, "bin");
      mkdirSync(badPermBin, { recursive: true });
      chmodSync(badPermBin, 0o775);
      assertRefused(
        runHostInstaller(
          testInstallArgs("1.2.3", release.sha256, srcDir, badPermPrefix, uid),
          { env },
        ),
        "preexisting-0775-bin",
        "Custody failed",
      );
      expect(statSync(badPermBin).mode & 0o777).toBe(0o775);
      expect(existsSync(join(badPermBin, "credentials"))).toBe(false);

      assertOk(
        stageOfflineArgs("v1.2.3", srcDir, stageDir, release.sha256),
        env,
      );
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
      assertRefused(
        runHostInstaller(
          testInstallArgs("1.2.3", release.sha256, stageDir, prefix, uid),
          { env },
        ),
      );
      expect(existsSync(join(prefix, "bin", "credentials"))).toBe(false);

      const symPrefix = join(root, "sym-prefix");
      const victimPath = join(root, "victim.txt");
      writeFileSync(victimPath, "untouched-victim");
      mkdirSync(join(symPrefix, "bin"), { recursive: true });
      symlinkSync(victimPath, join(symPrefix, "bin", "credentials"));
      assertRefused(
        runHostInstaller(
          testInstallArgs("1.2.3", release.sha256, srcDir, symPrefix, uid),
          { env },
        ),
      );
      expect(readFileSync(victimPath, "utf8")).toBe("untouched-victim");
    });
  });

  test("install verifies version and BUN_BE_BUN, rolls back on first and upgrade faults, and check enforces custody", () => {
    withInstallerTemp("ac-72-install-check-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const faultEnv = stubCodesignEnv(join(root, "stub-bin"), {
        AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1",
      });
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
        {
          versionPrefix: "other",
        },
      );
      const leakBun = createFixtureReleaseDir(
        join(root, "leak-bun"),
        "0.10.0",
        {
          leakBunHelp: true,
        },
      );

      assertRefused(
        runHostInstaller(
          testInstallArgs(
            "0.10.0",
            badVer.sha256,
            join(root, "bad-ver"),
            prefix,
            uid,
          ),
          { env },
        ),
      );
      expect(readdirSync(join(prefix, "bin"))).toEqual([]);
      expect(readdirSync(join(prefix, "libexec", "agent-credentials"))).toEqual(
        [],
      );

      assertRefused(
        runHostInstaller(
          testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), prefix, uid),
          { env: faultEnv },
        ),
      );
      expect(readdirSync(join(prefix, "bin"))).toEqual([]);
      expect(readdirSync(join(prefix, "libexec", "agent-credentials"))).toEqual(
        [],
      );

      assertOk(
        testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), prefix, uid),
        env,
      );

      const binPath = join(prefix, "bin", "credentials");
      const libexecDir = join(prefix, "libexec", "agent-credentials");
      const libexecBinPath = join(libexecDir, "credentials-bin");
      const originalBin = readFileSync(libexecBinPath, "utf8");
      const originalLauncher = readFileSync(binPath, "utf8");

      assertRefused(
        runHostInstaller(
          testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
          { env: faultEnv },
        ),
      );
      expect(readFileSync(libexecBinPath, "utf8")).toBe(originalBin);
      expect(readFileSync(binPath, "utf8")).toBe(originalLauncher);
      expect(readdirSync(join(prefix, "bin"))).toEqual(["credentials"]);

      for (const bad of [
        { dir: join(root, "bad-ver"), sha: badVer.sha256 },
        { dir: join(root, "bad-prefix"), sha: badPrefix.sha256 },
        { dir: join(root, "leak-bun"), sha: leakBun.sha256 },
      ]) {
        assertRefused(
          runHostInstaller(
            testInstallArgs("0.10.0", bad.sha, bad.dir, prefix, uid),
            { env },
          ),
          bad.dir,
        );
        expect(readFileSync(binPath, "utf8")).toBe(originalLauncher);
      }

      assertOk(
        testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), prefix, uid),
        env,
      );
      assertOk(testCheckArgs(prefix, uid, ["--version", "0.10.0"]), env);
      assertOk(testCheckArgs(prefix, uid, ["--min-version", "0.9.0"]), env);

      const rbPrefix = join(root, "rb-fail-prefix");
      assertOk(
        testInstallArgs("0.9.0", v1.sha256, join(root, "v1"), rbPrefix, uid),
        env,
      );
      const rbStubDir = join(root, "rb-stub-bin");
      writeStubMvFailRestore(rbStubDir);
      assertRefused(
        runHostInstaller(
          testInstallArgs("0.10.0", v2.sha256, join(root, "v2"), rbPrefix, uid),
          {
            env: stubCodesignEnv(rbStubDir, {
              AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC: "1",
            }),
          },
        ),
        "rollback-restore-failure",
        "preserved",
      );
      expect(
        readdirSync(join(rbPrefix, "bin")).some((name) =>
          name.startsWith(".ac-prev."),
        ),
      ).toBe(true);

      assertRefused(
        runHostInstaller(
          testCheckArgs(prefix, uid, ["--min-version", "0.11.0"]),
          {
            env,
          },
        ),
      );
      const wrongUid = uid === "0" ? "1" : "0";
      assertRefused(runHostInstaller(testCheckArgs(prefix, wrongUid), { env }));

      for (const badMode of [0o775, 0o757]) {
        chmodSync(binPath, badMode);
        assertRefused(
          runHostInstaller(testCheckArgs(prefix, uid), { env }),
          badMode.toString(8),
        );
      }
      chmodSync(binPath, 0o755);

      chmodSync(libexecDir, 0o775);
      assertRefused(runHostInstaller(testCheckArgs(prefix, uid), { env }));
      chmodSync(libexecDir, 0o755);

      rmSync(libexecBinPath);
      assertRefused(runHostInstaller(testCheckArgs(prefix, uid), { env }));

      const symlinkPrefix = join(root, "symlink-prefix");
      mkdirSync(join(symlinkPrefix, "bin"), { recursive: true });
      mkdirSync(join(symlinkPrefix, "libexec", "agent-credentials"), {
        recursive: true,
      });
      symlinkSync(binPath, join(symlinkPrefix, "bin", "credentials"));
      assertRefused(
        runHostInstaller(testCheckArgs(symlinkPrefix, uid), { env }),
      );
    });
  });

  test("stage, install and check verify each artifact at its own path when the temp folder and prefix names hold a colon", () => {
    withInstallerTemp("ac-74-colon-", (root) => {
      const colonTemp = join(root, "tmp:dir");
      mkdirSync(colonTemp);
      const env = stubCodesignEnv(join(root, "stub-bin"), {
        TMPDIR: colonTemp,
      });
      const uid = currentUidString();
      const srcDir = join(root, "src");
      const prefix = join(root, "pre:fix");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      assertOk(
        stageOfflineArgs("v1.2.3", srcDir, join(root, "out"), release.sha256),
        env,
      );
      assertOk(
        testInstallArgs("1.2.3", release.sha256, srcDir, prefix, uid),
        env,
      );
      assertOk(testCheckArgs(prefix, uid), env);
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
        assertRefused(res, blocked, `Not a regular file: ${blocked}.`);
        expect(readdirSync(blocked), blocked).toEqual([]);
        const others = destinations.filter((other) => other !== segments);
        for (const other of others) {
          expect(existsSync(join(prefix, ...other)), blocked).toBe(false);
        }
      }
    });
  });
});
