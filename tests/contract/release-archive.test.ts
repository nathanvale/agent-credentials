import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  parseReleaseArchiveArgs,
  runReleaseArchive,
  verifyReleaseArchiveChecksum,
} from "../../scripts/release-archive.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");

function writeFixturePackageJson(dir: string, version: string): string {
  const pkgPath = join(dir, "package.json");
  writeFileSync(
    pkgPath,
    JSON.stringify({ name: "agent-credentials", version }),
  );
  return pkgPath;
}

function spawnQuiet(command: readonly string[], cwd: string) {
  return Bun.spawnSync([...command], {
    cwd,
    env: { ...process.env },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
}

function buildArchiveArgs(options: {
  readonly version: string;
  readonly platform: string;
  readonly inputDir: string;
  readonly outDir: string;
  readonly packageJsonPath?: string;
}): string[] {
  return [
    "--version",
    options.version,
    "--platform",
    options.platform,
    "--input-dir",
    options.inputDir,
    "--out-dir",
    options.outDir,
    ...(options.packageJsonPath === undefined
      ? []
      : ["--package-json", options.packageJsonPath]),
  ];
}

describe("deterministic release archive builder and checksum verification", () => {
  test("produces byte-identical tar.gz digests across repeated runs and extracts cleanly with real tar", () => {
    const root = testFolder("ac-70-archive-det-");
    try {
      const inputDir = join(root, "input");
      const outDirOne = join(root, "out-1");
      const outDirTwo = join(root, "out-2");
      const extractDir = join(root, "extract");
      mkdirSync(inputDir, { recursive: true });
      mkdirSync(extractDir, { recursive: true });

      const pkgPath = writeFixturePackageJson(root, "1.2.3");
      const binPayload = Buffer.from("#!/bin/sh\necho credentials-bin\n");
      const brokerPayload = Buffer.alloc(1025, 0x42);
      writeFileSync(join(inputDir, "credentials-bin"), binPayload);
      writeFileSync(join(inputDir, "credentials-broker"), brokerPayload);

      const first = runReleaseArchive(
        buildArchiveArgs({
          version: "v1.2.3",
          platform: "linux-arm64",
          inputDir,
          outDir: outDirOne,
          packageJsonPath: pkgPath,
        }),
        root,
      );
      expect(first.ok).toBe(true);

      const mutatedTime = new Date("2020-01-01T00:00:00Z");
      utimesSync(join(inputDir, "credentials-bin"), mutatedTime, mutatedTime);
      utimesSync(
        join(inputDir, "credentials-broker"),
        mutatedTime,
        mutatedTime,
      );
      chmodSync(join(inputDir, "credentials-bin"), 0o600);
      chmodSync(join(inputDir, "credentials-broker"), 0o600);

      const second = runReleaseArchive(
        buildArchiveArgs({
          version: "1.2.3",
          platform: "linux-arm64",
          inputDir,
          outDir: outDirTwo,
          packageJsonPath: pkgPath,
        }),
        root,
      );
      expect(second.ok).toBe(true);

      if (!first.ok || !second.ok) return;

      expect(first.archiveFilename).toBe(
        "agent-credentials-v1.2.3-linux-arm64.tar.gz",
      );
      expect(first.sha256).toBe(second.sha256);
      expect(first.sha256).toMatch(/^[0-9a-f]{64}$/);

      const bytesOne = readFileSync(first.archivePath);
      const bytesTwo = readFileSync(second.archivePath);
      const independentDigest = createHash("sha256")
        .update(bytesOne)
        .digest("hex");
      expect(first.sha256).toBe(independentDigest);
      expect(bytesOne.equals(bytesTwo)).toBe(true);
      expect(bytesOne[0]).toBe(0x1f);
      expect(bytesOne[1]).toBe(0x8b);
      expect(bytesOne[4]).toBe(0);
      expect(bytesOne[5]).toBe(0);
      expect(bytesOne[6]).toBe(0);
      expect(bytesOne[7]).toBe(0);
      expect(bytesOne[9]).toBe(0x03);

      const sumsText = readFileSync(first.checksumsPath, "utf8");
      expect(sumsText).toBe(`${first.sha256}  ${first.archiveFilename}\n`);

      const verified = verifyReleaseArchiveChecksum(
        first.archivePath,
        first.checksumsPath,
      );
      expect(verified.ok).toBe(true);

      const extracted = spawnQuiet(
        ["tar", "-xzf", first.archivePath, "-C", extractDir],
        root,
      );
      expect(extracted.exitCode).toBe(0);
      expect(readdirSync(extractDir).sort()).toEqual([
        "credentials-bin",
        "credentials-broker",
      ]);
      expect(
        readFileSync(join(extractDir, "credentials-bin")).equals(binPayload),
      ).toBe(true);
      expect(
        readFileSync(join(extractDir, "credentials-broker")).equals(
          brokerPayload,
        ),
      ).toBe(true);
      expect(statSync(join(extractDir, "credentials-bin")).mode & 0o777).toBe(
        0o755,
      );
      expect(
        statSync(join(extractDir, "credentials-broker")).mode & 0o777,
      ).toBe(0o755);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("handles 512-byte tar block boundaries cleanly across generated payload sizes", () => {
    const root = testFolder("ac-70-archive-sizes-");
    try {
      const pkgPath = writeFixturePackageJson(root, "0.4.0");
      const boundarySizes = [0, 1, 511, 512, 513, 1024] as const;

      for (const size of boundarySizes) {
        const inputDir = join(root, `in-${String(size)}`);
        const outDir = join(root, `out-${String(size)}`);
        const extractDir = join(root, `ext-${String(size)}`);
        mkdirSync(inputDir, { recursive: true });
        mkdirSync(extractDir, { recursive: true });

        const launcherBytes = Buffer.alloc(size, (size % 251) + 1);
        const binBytes = Buffer.alloc(size + 7, 0x33);
        writeFileSync(join(inputDir, "credentials"), launcherBytes);
        writeFileSync(join(inputDir, "credentials-bin"), binBytes);
        chmodSync(join(inputDir, "credentials"), 0o644);

        const built = runReleaseArchive(
          buildArchiveArgs({
            version: "0.4.0",
            platform: "darwin-arm64",
            inputDir,
            outDir,
            packageJsonPath: pkgPath,
          }),
          root,
        );
        expect(built.ok, `size ${String(size)}`).toBe(true);
        if (!built.ok) continue;

        const tarOut = spawnQuiet(
          ["tar", "-xzf", built.archivePath, "-C", extractDir],
          root,
        );
        expect(tarOut.exitCode, `tar size ${String(size)}`).toBe(0);
        expect(
          readFileSync(join(extractDir, "credentials")).equals(launcherBytes),
        ).toBe(true);
        expect(
          readFileSync(join(extractDir, "credentials-bin")).equals(binBytes),
        ).toBe(true);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails closed on version mismatch, invalid semver, missing required binary, and 1-byte archive tampering", () => {
    const root = testFolder("ac-70-archive-nc-");
    try {
      const inputDir = join(root, "input");
      const outDir = join(root, "out");
      mkdirSync(inputDir, { recursive: true });
      const pkgPath = writeFixturePackageJson(root, "2.0.0");

      const invalidSemver = parseReleaseArchiveArgs(
        buildArchiveArgs({
          version: "2.0",
          platform: "linux-x64",
          inputDir,
          outDir,
        }),
      );
      expect(invalidSemver.ok).toBe(false);
      if (!invalidSemver.ok) {
        expect(invalidSemver.code).toBe("usage");
        expect(invalidSemver.message).toContain("Repair:");
      }

      writeFileSync(join(inputDir, "credentials-bin"), "bin");
      writeFileSync(join(inputDir, "credentials-broker"), "broker");

      const mismatch = runReleaseArchive(
        buildArchiveArgs({
          version: "2.0.1",
          platform: "linux-x64",
          inputDir,
          outDir,
          packageJsonPath: pkgPath,
        }),
        root,
      );
      expect(mismatch.ok).toBe(false);
      if (!mismatch.ok) {
        expect(mismatch.code).toBe("version-mismatch");
        expect(mismatch.message).toContain("Repair:");
      }

      const missingDir = join(root, "missing-input");
      mkdirSync(missingDir, { recursive: true });
      writeFileSync(join(missingDir, "credentials"), "launcher-only");
      const missingBinary = runReleaseArchive(
        buildArchiveArgs({
          version: "2.0.0",
          platform: "darwin-arm64",
          inputDir: missingDir,
          outDir,
          packageJsonPath: pkgPath,
        }),
        root,
      );
      expect(missingBinary.ok).toBe(false);
      if (!missingBinary.ok) {
        expect(missingBinary.code).toBe("missing-input");
        expect(missingBinary.message).toContain("credentials-bin");
        expect(missingBinary.message).toContain("Repair:");
      }

      const good = runReleaseArchive(
        buildArchiveArgs({
          version: "2.0.0",
          platform: "linux-x64",
          inputDir,
          outDir,
          packageJsonPath: pkgPath,
        }),
        root,
      );
      expect(good.ok).toBe(true);
      if (!good.ok) return;

      const tampered = Buffer.from(readFileSync(good.archivePath));
      const lastIndex = tampered.length - 1;
      tampered[lastIndex] = (tampered[lastIndex] ?? 0) ^ 0xff;
      writeFileSync(good.archivePath, tampered);

      const checkTampered = verifyReleaseArchiveChecksum(
        good.archivePath,
        good.checksumsPath,
      );
      expect(checkTampered.ok).toBe(false);
      if (!checkTampered.ok) {
        expect(checkTampered.code).toBe("checksum-mismatch");
      }

      const badPkgPath = join(root, "bad-package.json");
      writeFileSync(badPkgPath, JSON.stringify({ name: "agent-credentials" }));
      const missingPkgVersion = runReleaseArchive(
        buildArchiveArgs({
          version: "2.0.0",
          platform: "linux-x64",
          inputDir,
          outDir,
          packageJsonPath: badPkgPath,
        }),
        root,
      );
      expect(missingPkgVersion.ok).toBe(false);
      if (!missingPkgVersion.ok) {
        expect(missingPkgVersion.code).toBe("version-mismatch");
        expect(missingPkgVersion.message).toContain("Repair:");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("upserts sorted multi-platform entries in SHA256SUMS.txt and fails closed on corrupt checksums", () => {
    const root = testFolder("ac-70-archive-multi-");
    try {
      const linuxIn = join(root, "linux-in");
      const darwinIn = join(root, "darwin-in");
      const outDir = join(root, "out");
      mkdirSync(linuxIn, { recursive: true });
      mkdirSync(darwinIn, { recursive: true });
      const pkgPath = writeFixturePackageJson(root, "1.5.0");

      writeFileSync(join(linuxIn, "credentials-bin"), "linux-bin-v1");
      writeFileSync(join(linuxIn, "credentials-broker"), "linux-broker-v1");
      writeFileSync(join(darwinIn, "credentials"), "darwin-launcher");
      writeFileSync(join(darwinIn, "credentials-bin"), "darwin-bin");

      const linuxArgs = buildArchiveArgs({
        version: "1.5.0",
        platform: "linux-x64",
        inputDir: linuxIn,
        outDir,
        packageJsonPath: pkgPath,
      });
      const linuxRes = runReleaseArchive(linuxArgs, root);
      expect(linuxRes.ok).toBe(true);

      const darwinRes = runReleaseArchive(
        buildArchiveArgs({
          version: "1.5.0",
          platform: "darwin-arm64",
          inputDir: darwinIn,
          outDir,
          packageJsonPath: pkgPath,
        }),
        root,
      );
      expect(darwinRes.ok).toBe(true);
      if (!linuxRes.ok || !darwinRes.ok) return;

      expect(readFileSync(darwinRes.checksumsPath, "utf8")).toBe(
        `${darwinRes.sha256}  ${darwinRes.archiveFilename}\n${linuxRes.sha256}  ${linuxRes.archiveFilename}\n`,
      );
      expect(
        verifyReleaseArchiveChecksum(
          linuxRes.archivePath,
          linuxRes.checksumsPath,
        ).ok,
      ).toBe(true);
      expect(
        verifyReleaseArchiveChecksum(
          darwinRes.archivePath,
          darwinRes.checksumsPath,
        ).ok,
      ).toBe(true);

      writeFileSync(join(linuxIn, "credentials-bin"), "linux-bin-v2");
      const linuxUpdated = runReleaseArchive(linuxArgs, root);
      expect(linuxUpdated.ok).toBe(true);
      if (!linuxUpdated.ok) return;
      expect(linuxUpdated.sha256).not.toBe(linuxRes.sha256);
      expect(readFileSync(linuxUpdated.checksumsPath, "utf8")).toBe(
        `${darwinRes.sha256}  ${darwinRes.archiveFilename}\n${linuxUpdated.sha256}  ${linuxUpdated.archiveFilename}\n`,
      );

      writeFileSync(linuxUpdated.checksumsPath, "not-a-valid-sha256-line\n");
      const malformed = runReleaseArchive(linuxArgs, root);
      expect(malformed.ok).toBe(false);
      if (!malformed.ok) {
        expect(malformed.code).toBe("io-error");
        expect(malformed.message).toContain("Repair:");
      }

      rmSync(linuxUpdated.checksumsPath);
      mkdirSync(linuxUpdated.checksumsPath);
      const nonFile = runReleaseArchive(linuxArgs, root);
      expect(nonFile.ok).toBe(false);
      if (!nonFile.ok) {
        expect(nonFile.code).toBe("io-error");
        expect(nonFile.message).toContain("Repair:");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("resolves relative paths against caller cwd while defaulting omitted package.json to repoRoot", () => {
    const root = testFolder("ac-70-archive-cwd-");
    try {
      const fakeRepo = join(root, "repo");
      const callerCwd = join(root, "caller");
      mkdirSync(fakeRepo, { recursive: true });
      mkdirSync(join(callerCwd, "in"), { recursive: true });
      writeFixturePackageJson(fakeRepo, "4.2.0");
      writeFileSync(join(callerCwd, "in", "credentials-bin"), "bin");
      writeFileSync(join(callerCwd, "in", "credentials-broker"), "broker");

      const result = runReleaseArchive(
        buildArchiveArgs({
          version: "4.2.0",
          platform: "linux-x64",
          inputDir: "in",
          outDir: "out",
        }),
        fakeRepo,
        callerCwd,
      );
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(result.archivePath).toBe(
        join(callerCwd, "out", "agent-credentials-v4.2.0-linux-x64.tar.gz"),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("CLI entrypoint exits non-zero on usage failure and zero on valid run", () => {
    const badCli = spawnQuiet(["bun", "scripts/release-archive.ts"], repoRoot);
    expect(badCli.exitCode).toBe(2);
    expect(badCli.stderr.toString()).toContain("Repair:");

    const root = testFolder("ac-70-archive-cli-");
    try {
      const inputDir = join(root, "in");
      const outDir = join(root, "out");
      mkdirSync(inputDir, { recursive: true });
      const pkgPath = writeFixturePackageJson(root, "3.1.0");
      writeFileSync(join(inputDir, "credentials-bin"), "bin");
      writeFileSync(join(inputDir, "credentials-broker"), "broker");

      const goodCli = spawnQuiet(
        [
          "bun",
          "scripts/release-archive.ts",
          ...buildArchiveArgs({
            version: "v3.1.0",
            platform: "linux-arm64",
            inputDir,
            outDir,
            packageJsonPath: pkgPath,
          }),
        ],
        repoRoot,
      );
      expect(goodCli.exitCode).toBe(0);
      expect(goodCli.stderr.toString()).toBe("");
      const stdoutText = goodCli.stdout.toString();
      expect(stdoutText.endsWith("\n")).toBe(true);
      const expectedArchive = join(
        outDir,
        "agent-credentials-v3.1.0-linux-arm64.tar.gz",
      );
      expect(JSON.parse(stdoutText)).toEqual({
        archivePath: expectedArchive,
        checksumsPath: join(outDir, "SHA256SUMS.txt"),
        archiveFilename: "agent-credentials-v3.1.0-linux-arm64.tar.gz",
        sha256: createHash("sha256")
          .update(readFileSync(expectedArchive))
          .digest("hex"),
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
