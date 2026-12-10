import { describe, expect, test } from "bun:test";
import { chmodSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  parseBuildReleaseArgs,
  runBuildRelease,
} from "../../scripts/build-release.ts";
import { readReleaseVersion } from "../../scripts/release-archive.ts";
import {
  type AppleTeamId,
  buildDeveloperIdRequirement,
  pinnedAppleTeamId,
  pinnedSigningIdentifierPrefix,
  readAppleTeamId,
  releaseSigningIdentifier,
  runToolSync,
  signAndVerifyReleaseBinary,
  type SignedReleaseBinary,
} from "../../scripts/release-signing.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");

const expectedBinaryIdentifiers: Readonly<Record<SignedReleaseBinary, string>> =
  {
    credentials: "com.nathanvale.agent-credentials",
    "credentials-bin": "com.nathanvale.agent-credentials.bin",
    "credentials-provisioner": "com.nathanvale.agent-credentials.provisioner",
  };

describe("release signing identities, requirements, and guards", () => {
  test("derives distinct per-binary signing identifiers from the pinned prefix", () => {
    expect(pinnedAppleTeamId.value).toBe("6428AK7884");
    expect(pinnedSigningIdentifierPrefix).toBe(
      "com.nathanvale.agent-credentials",
    );

    const binaries: readonly SignedReleaseBinary[] = [
      "credentials",
      "credentials-bin",
      "credentials-provisioner",
    ];
    const derived = binaries.map((binary) => releaseSigningIdentifier(binary));
    expect(new Set(derived).size).toBe(binaries.length);
    for (const binary of binaries) {
      const id = releaseSigningIdentifier(binary);
      expect(id).toBe(expectedBinaryIdentifiers[binary]);
      expect(id.startsWith(pinnedSigningIdentifierPrefix)).toBe(true);
    }
  });

  test("builds the full Apple Developer ID OID designated requirement", () => {
    const id = releaseSigningIdentifier("credentials");
    const req = buildDeveloperIdRequirement(id);
    expect(req).toBe(
      '=identifier "com.nathanvale.agent-credentials" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "6428AK7884"',
    );
    expect(req).toContain("1.2.840.113635.100.6.2.6");
    expect(req).toContain("1.2.840.113635.100.6.1.13");
    expect(req).toContain('subject.OU] = "6428AK7884"');

    const customTeam: AppleTeamId | undefined = readAppleTeamId("2BUA8C4S2C");
    expect(customTeam).toBeDefined();
    if (customTeam !== undefined) {
      expect(
        buildDeveloperIdRequirement(
          releaseSigningIdentifier("credentials-provisioner"),
          customTeam,
        ),
      ).toContain('subject.OU] = "2BUA8C4S2C"');
    }
  });

  test("validates AppleTeamId and ReleaseVersion brands across generated input classes", () => {
    const validTeamIds = [
      "6428AK7884",
      "2BUA8C4S2C",
      "0000000000",
      "ZZZZZZZZZZ",
    ];
    for (const candidate of validTeamIds) {
      const parsed = readAppleTeamId(candidate);
      expect(parsed?.value).toBe(candidate);
    }

    const invalidTeamIds: readonly unknown[] = [
      "",
      "6428AK788",
      "6428AK78840",
      "6428ak7884",
      "6428AK788-",
      "6428AK788 ",
      " 6428AK7884",
      "6428AK7884\n",
      1234567890,
      null,
      undefined,
    ];
    for (const candidate of invalidTeamIds) {
      expect(readAppleTeamId(candidate)).toBeUndefined();
    }

    const validVersions: readonly (readonly [string, string])[] = [
      ["0.0.0", "0.0.0"],
      ["v0.0.0", "0.0.0"],
      ["1.2.3", "1.2.3"],
      ["v1.2.3", "1.2.3"],
      ["10.20.30", "10.20.30"],
    ];
    for (const [input, expected] of validVersions) {
      expect(readReleaseVersion(input)?.value).toBe(expected);
    }

    const invalidVersions: readonly unknown[] = [
      "",
      "v",
      "vv1.2.3",
      "1.2",
      "1.2.3.4",
      "01.2.3",
      "1.02.3",
      "1.2.03",
      "1.2.3-rc.1",
      "1.2.3+build",
      "v1.2.3 ",
      " 1.2.3",
      "-1.2.3",
      "a.b.c",
      123,
      null,
    ];
    for (const candidate of invalidVersions) {
      expect(readReleaseVersion(candidate)).toBeUndefined();
    }
  });

  test("refuses non-ad-hoc --sign when any release invariant is overridden alone", async () => {
    const devId = "Developer ID Application: Nathan Vale (6428AK7884)";

    const baselineAllowed = parseBuildReleaseArgs([
      "--out-dir",
      "dist",
      "--sign",
      devId,
    ]);
    expect(baselineAllowed.ok).toBe(true);

    const cases: readonly {
      readonly label: string;
      readonly extraArgs: readonly string[];
      readonly expectedFragment: string;
    }[] = [
      {
        label: "non-default credentials-bin-path",
        extraArgs: [
          "--credentials-bin-path",
          join(repoRoot, "custom-credentials-bin"),
        ],
        expectedFragment: "--credentials-bin-path",
      },
      {
        label: "non-zero expect-uid",
        extraArgs: ["--expect-uid", "501", "--allow-non-root-for-tests"],
        expectedFragment: "--expect-uid",
      },
      {
        label: "custom identifier",
        extraArgs: ["--identifier", "com.example.override"],
        expectedFragment: "--identifier",
      },
      {
        label: "allow-non-root-for-tests",
        extraArgs: ["--allow-non-root-for-tests"],
        expectedFragment: "--allow-non-root-for-tests",
      },
    ];

    for (const entry of cases) {
      const args = ["--out-dir", "dist", "--sign", devId, ...entry.extraArgs];
      const parsed = parseBuildReleaseArgs(args);
      expect(parsed.ok, entry.label).toBe(false);
      if (!parsed.ok) {
        expect(parsed.code).toBe("usage");
        expect(parsed.message).toContain(entry.expectedFragment);
        expect(parsed.message).toContain("Repair:");
      }
      const ran = await runBuildRelease(args, repoRoot, "darwin");
      expect(ran.ok, entry.label).toBe(false);
      if (!ran.ok) {
        expect(ran.code).toBe("usage");
      }
    }
  });

  test("runToolSync classifies exit 0, non-zero exit, signal kill, and timeout accurately", () => {
    const okRun = runToolSync(
      [process.execPath, "-e", "process.exit(0)"],
      repoRoot,
    );
    expect(okRun.exitCode).toBe(0);

    const failRun = runToolSync(
      [process.execPath, "-e", "process.exit(1)"],
      repoRoot,
    );
    expect(failRun.exitCode).toBe(1);

    const signalRun = runToolSync(
      [process.execPath, "-e", "process.kill(process.pid, 'SIGKILL')"],
      repoRoot,
    );
    expect(signalRun.exitCode).toBe(128);

    const timeoutRun = runToolSync(
      [process.execPath, "-e", "setTimeout(() => {}, 5000)"],
      repoRoot,
      50,
    );
    expect(timeoutRun.exitCode).toBe(124);
  });

  test("verifies Developer ID requirement for non-ad-hoc signing and skips it for ad-hoc builds", () => {
    const root = testFolder("ac-70-codesign-stub-");
    try {
      const binaryPath = join(root, "credentials");
      const logPath = join(root, "codesign.log");
      const stubPath = join(root, "codesign-stub.sh");
      const identifier = releaseSigningIdentifier("credentials");
      const expectedRequirement = buildDeveloperIdRequirement(identifier);
      writeFileSync(binaryPath, "stub-binary");

      const writeStub = (failTestRequirement: boolean): void => {
        const script = [
          "#!/bin/sh",
          `printf '%s\\n' "$*" >> "${logPath}"`,
          'for arg in "$@"; do',
          '  if [ "$arg" = "--test-requirement" ]; then',
          ...(failTestRequirement
            ? [
                '    printf "%s\\n" "failed to satisfy specified code requirement" >&2',
                "    exit 3",
              ]
            : ["    exit 0"]),
          "  fi",
          "done",
          'if [ "$1" = "-dv" ]; then',
          `  printf "Identifier=%s\\nCodeDirectory v=20500 size=100 flags=0x10000(runtime)\\n" "${identifier}" >&2`,
          "  exit 0",
          "fi",
          'if [ "$1" = "-d" ]; then',
          "  exit 0",
          "fi",
          "exit 0",
        ].join("\n");
        writeFileSync(stubPath, `${script}\n`);
        chmodSync(stubPath, 0o755);
      };

      writeStub(true);
      const devIdRejected = signAndVerifyReleaseBinary({
        codesignPath: stubPath,
        binaryPath,
        sign: "Developer ID Application: Nathan Vale (6428AK7884)",
        identifier,
        timestamp: true,
        cwd: root,
      });
      expect(devIdRejected.ok).toBe(false);
      if (!devIdRejected.ok) {
        expect(devIdRejected.code).toBe("codesign-failed");
        expect(devIdRejected.message).toContain(pinnedAppleTeamId.value);
        expect(devIdRejected.message).toContain("Repair:");
      }
      const rejectedLog = readFileSync(logPath, "utf8");
      expect(rejectedLog).toContain(
        `--verify --strict --test-requirement ${expectedRequirement} ${binaryPath}`,
      );

      writeFileSync(logPath, "");
      writeStub(false);
      const devIdAccepted = signAndVerifyReleaseBinary({
        codesignPath: stubPath,
        binaryPath,
        sign: "Developer ID Application: Nathan Vale (6428AK7884)",
        identifier,
        timestamp: true,
        cwd: root,
      });
      expect(devIdAccepted.ok).toBe(true);
      expect(readFileSync(logPath, "utf8")).toContain(
        `--verify --strict --test-requirement ${expectedRequirement} ${binaryPath}`,
      );

      writeFileSync(logPath, "");
      writeStub(true);
      const adHocAccepted = signAndVerifyReleaseBinary({
        codesignPath: stubPath,
        binaryPath,
        sign: "-",
        identifier,
        timestamp: false,
        cwd: root,
      });
      expect(adHocAccepted.ok).toBe(true);
      expect(readFileSync(logPath, "utf8")).not.toContain("--test-requirement");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("pins identical Apple Team ID, identifier prefix, and Developer ID OIDs in scripts/host-installer.sh", () => {
    const installerText = readFileSync(
      join(repoRoot, "scripts", "host-installer.sh"),
      "utf8",
    );
    expect(installerText).toContain(
      `APPLE_TEAM_ID="${pinnedAppleTeamId.value}"`,
    );
    expect(installerText).toContain(
      `SIGNING_IDENTIFIER_PREFIX="${pinnedSigningIdentifierPrefix}"`,
    );
    expect(installerText).toContain("1.2.840.113635.100.6.2.6");
    expect(installerText).toContain("1.2.840.113635.100.6.1.13");
  });
});

describe.if(process.platform === "darwin")(
  "macOS per-binary codesign stamping and OID negative control",
  () => {
    test("stamps distinct per-binary identifiers and rejects ad-hoc binary against Developer ID OID requirement", async () => {
      const outDir = testFolder("ac-70-darwin-sign-");
      try {
        const built = await runBuildRelease(
          ["--out-dir", outDir, "--sign", "-"],
          repoRoot,
          "darwin",
        );
        expect(built.ok).toBe(true);

        const launcherPath = join(outDir, "credentials");
        const binPath = join(outDir, "credentials-bin");

        const launcherInfo = Bun.spawnSync(["codesign", "-dv", launcherPath], {
          cwd: outDir,
          env: { ...process.env },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        });
        expect(launcherInfo.exitCode).toBe(0);
        expect(
          `${launcherInfo.stdout.toString()}\n${launcherInfo.stderr.toString()}`,
        ).toContain("Identifier=com.nathanvale.agent-credentials\n");

        const binInfo = Bun.spawnSync(["codesign", "-dv", binPath], {
          cwd: outDir,
          env: { ...process.env },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        });
        expect(binInfo.exitCode).toBe(0);
        expect(
          `${binInfo.stdout.toString()}\n${binInfo.stderr.toString()}`,
        ).toContain("Identifier=com.nathanvale.agent-credentials.bin\n");

        const plainVerify = Bun.spawnSync(
          ["codesign", "--verify", "--deep", "--strict", launcherPath],
          {
            cwd: outDir,
            env: { ...process.env },
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
          },
        );
        expect(plainVerify.exitCode).toBe(0);

        const launcherReqVerify = Bun.spawnSync(
          [
            "codesign",
            "--verify",
            "--strict",
            "--test-requirement",
            '=identifier "com.nathanvale.agent-credentials"',
            launcherPath,
          ],
          {
            cwd: outDir,
            env: { ...process.env },
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
          },
        );
        expect(launcherReqVerify.exitCode).toBe(0);

        const binReqVerify = Bun.spawnSync(
          [
            "codesign",
            "--verify",
            "--strict",
            "--test-requirement",
            '=identifier "com.nathanvale.agent-credentials.bin"',
            binPath,
          ],
          {
            cwd: outDir,
            env: { ...process.env },
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
          },
        );
        expect(binReqVerify.exitCode).toBe(0);

        const crossIdVerify = Bun.spawnSync(
          [
            "codesign",
            "--verify",
            "--strict",
            "--test-requirement",
            '=identifier "com.nathanvale.agent-credentials"',
            binPath,
          ],
          {
            cwd: outDir,
            env: { ...process.env },
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
          },
        );
        expect(crossIdVerify.exitCode).toBe(3);
        expect(crossIdVerify.stderr.toString()).toContain(
          "failed to satisfy specified code requirement",
        );

        const oidRequirement = buildDeveloperIdRequirement(
          releaseSigningIdentifier("credentials"),
        );
        const oidVerify = Bun.spawnSync(
          [
            "codesign",
            "--verify",
            "--strict",
            "--test-requirement",
            oidRequirement,
            launcherPath,
          ],
          {
            cwd: outDir,
            env: { ...process.env },
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
          },
        );
        expect(oidVerify.exitCode).toBe(3);
        expect(oidVerify.stderr.toString()).toContain(
          "failed to satisfy specified code requirement",
        );
      } finally {
        rmSync(outDir, { recursive: true, force: true });
      }
    });
  },
);
