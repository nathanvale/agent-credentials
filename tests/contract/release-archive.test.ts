import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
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
        [
          "--version",
          "v1.2.3",
          "--platform",
          "linux-arm64",
          "--input-dir",
          inputDir,
          "--out-dir",
          outDirOne,
          "--package-json",
          pkgPath,
        ],
        root,
      );
      expect(first.ok).toBe(true);

      const second = runReleaseArchive(
        [
          "--version",
          "1.2.3",
          "--platform",
          "linux-arm64",
          "--input-dir",
          inputDir,
          "--out-dir",
          outDirTwo,
          "--package-json",
          pkgPath,
        ],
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

      const extracted = Bun.spawnSync(
        ["tar", "-xzf", first.archivePath, "-C", extractDir],
        {
          cwd: root,
          env: { ...process.env },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        },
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
          [
            "--version",
            "0.4.0",
            "--platform",
            "darwin-arm64",
            "--input-dir",
            inputDir,
            "--out-dir",
            outDir,
            "--package-json",
            pkgPath,
          ],
          root,
        );
        expect(built.ok, `size ${String(size)}`).toBe(true);
        if (!built.ok) continue;

        const tarOut = Bun.spawnSync(
          ["tar", "-xzf", built.archivePath, "-C", extractDir],
          {
            cwd: root,
            env: { ...process.env },
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
          },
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

      const invalidSemver = parseReleaseArchiveArgs([
        "--version",
        "2.0",
        "--platform",
        "linux-x64",
        "--input-dir",
        inputDir,
        "--out-dir",
        outDir,
      ]);
      expect(invalidSemver.ok).toBe(false);
      if (!invalidSemver.ok) {
        expect(invalidSemver.code).toBe("usage");
        expect(invalidSemver.message).toContain("Repair:");
      }

      writeFileSync(join(inputDir, "credentials-bin"), "bin");
      writeFileSync(join(inputDir, "credentials-broker"), "broker");

      const mismatch = runReleaseArchive(
        [
          "--version",
          "2.0.1",
          "--platform",
          "linux-x64",
          "--input-dir",
          inputDir,
          "--out-dir",
          outDir,
          "--package-json",
          pkgPath,
        ],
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
        [
          "--version",
          "2.0.0",
          "--platform",
          "darwin-arm64",
          "--input-dir",
          missingDir,
          "--out-dir",
          outDir,
          "--package-json",
          pkgPath,
        ],
        root,
      );
      expect(missingBinary.ok).toBe(false);
      if (!missingBinary.ok) {
        expect(missingBinary.code).toBe("missing-input");
        expect(missingBinary.message).toContain("credentials-bin");
        expect(missingBinary.message).toContain("Repair:");
      }

      const good = runReleaseArchive(
        [
          "--version",
          "2.0.0",
          "--platform",
          "linux-x64",
          "--input-dir",
          inputDir,
          "--out-dir",
          outDir,
          "--package-json",
          pkgPath,
        ],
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
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("CLI entrypoint exits non-zero on usage failure and zero on valid run", () => {
    const badCli = Bun.spawnSync(["bun", "scripts/release-archive.ts"], {
      cwd: repoRoot,
      env: { ...process.env },
      stdout: "pipe",
      stderr: "pipe",
      timeout: 15_000,
    });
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

      const goodCli = Bun.spawnSync(
        [
          "bun",
          "scripts/release-archive.ts",
          "--version",
          "v3.1.0",
          "--platform",
          "linux-arm64",
          "--input-dir",
          inputDir,
          "--out-dir",
          outDir,
          "--package-json",
          pkgPath,
        ],
        {
          cwd: repoRoot,
          env: { ...process.env },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        },
      );
      expect(goodCli.exitCode).toBe(0);
      expect(goodCli.stderr.toString()).toBe("");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
