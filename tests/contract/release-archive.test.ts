import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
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

function archiveArgs(
  version: string,
  platform: string,
  inputDir: string,
  outDir: string,
  packageJsonPath?: string,
): string[] {
  return [
    "--version",
    version,
    "--platform",
    platform,
    "--input-dir",
    inputDir,
    "--out-dir",
    outDir,
    ...(packageJsonPath === undefined
      ? []
      : ["--package-json", packageJsonPath]),
  ];
}

function withTestRoot(prefix: string, body: (root: string) => void): void {
  const root = testFolder(prefix);
  try {
    body(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function writeRepoInstaller(
  root: string,
  content = "#!/bin/sh\necho inst\n",
): void {
  mkdirSync(join(root, "scripts"), { recursive: true });
  writeFileSync(join(root, "scripts", "host-installer.sh"), content);
}

function writeLinuxFixture(
  dir: string,
  bin: string | Buffer = "bin",
  broker: string | Buffer = "broker",
  installer?: string | Buffer,
): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "credentials-bin"), bin);
  writeFileSync(join(dir, "credentials-broker"), broker);
  if (installer !== undefined) {
    writeFileSync(join(dir, "host-installer.sh"), installer);
  }
}

const expectedLinuxLaunchShim = Buffer.from(
  "#!/usr/bin/dash\nexec /usr/bin/env -i -- '/usr/local/libexec/agent-credentials/credentials' \"$@\"\n",
  "utf8",
);

function expectFailure(
  result:
    | { readonly ok: true }
    | { readonly ok: false; readonly code: string; readonly message: string },
  expectedCode: string,
  expectedFragment?: string,
): void {
  expect(result.ok).toBe(false);
  if (result.ok) return;
  expect(result.code).toBe(expectedCode);
  expect(result.message).toContain("Repair:");
  if (expectedFragment !== undefined) {
    expect(result.message).toContain(expectedFragment);
  }
}

function expectExtracted(
  extractDir: string,
  expected: Readonly<Record<string, Buffer>>,
): void {
  expect(readdirSync(extractDir).sort()).toEqual(Object.keys(expected).sort());
  for (const [name, content] of Object.entries(expected)) {
    expect(readFileSync(join(extractDir, name)).equals(content)).toBe(true);
  }
}

describe("deterministic release archive builder and checksum verification", () => {
  test("produces byte-identical tar.gz digests across repeated runs and extracts cleanly with real tar", () => {
    withTestRoot("ac-70-archive-det-", (root) => {
      const inputDir = join(root, "input");
      const outDirOne = join(root, "out-1");
      const outDirTwo = join(root, "out-2");
      const extractDir = join(root, "extract");
      mkdirSync(extractDir, { recursive: true });

      const pkgPath = writeFixturePackageJson(root, "1.2.3");
      const binPayload = Buffer.from("#!/bin/sh\necho credentials-bin\n");
      const brokerPayload = Buffer.alloc(1025, 0x42);
      const installerPayload = Buffer.from("#!/bin/sh\necho installer\n");
      writeRepoInstaller(root, installerPayload.toString("utf8"));
      writeLinuxFixture(inputDir, binPayload, brokerPayload);

      const first = runReleaseArchive(
        archiveArgs("v1.2.3", "linux-arm64", inputDir, outDirOne, pkgPath),
        root,
      );
      expect(first.ok).toBe(true);

      const mutatedTime = new Date("2020-01-01T00:00:00Z");
      for (const name of ["credentials-bin", "credentials-broker"]) {
        utimesSync(join(inputDir, name), mutatedTime, mutatedTime);
        chmodSync(join(inputDir, name), 0o600);
      }

      const second = runReleaseArchive(
        archiveArgs("1.2.3", "linux-arm64", inputDir, outDirTwo, pkgPath),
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
      expect(first.sha256).toBe(
        createHash("sha256").update(bytesOne).digest("hex"),
      );
      expect(bytesOne.equals(bytesTwo)).toBe(true);
      expect([
        bytesOne[0],
        bytesOne[1],
        bytesOne[4],
        bytesOne[5],
        bytesOne[6],
        bytesOne[7],
        bytesOne[9],
      ]).toEqual([0x1f, 0x8b, 0, 0, 0, 0, 0x03]);
      expect(readFileSync(first.checksumsPath, "utf8")).toBe(
        `${first.sha256}  ${first.archiveFilename}\n`,
      );
      expect(
        verifyReleaseArchiveChecksum(first.archivePath, first.checksumsPath).ok,
      ).toBe(true);

      const extracted = spawnQuiet(
        ["tar", "-xzf", first.archivePath, "-C", extractDir],
        root,
      );
      expect(extracted.exitCode).toBe(0);
      const expectedFiles = {
        credentials: expectedLinuxLaunchShim,
        "credentials-bin": binPayload,
        "credentials-broker": brokerPayload,
        "host-installer.sh": installerPayload,
      };
      expectExtracted(extractDir, expectedFiles);
      for (const name of Object.keys(expectedFiles)) {
        expect(statSync(join(extractDir, name)).mode & 0o777).toBe(0o755);
      }
    });
  });

  test("handles 512-byte tar block boundaries cleanly across generated payload sizes", () => {
    withTestRoot("ac-70-archive-sizes-", (root) => {
      const pkgPath = writeFixturePackageJson(root, "0.4.0");
      for (const size of [0, 1, 511, 512, 513, 1024] as const) {
        const inputDir = join(root, `in-${String(size)}`);
        const outDir = join(root, `out-${String(size)}`);
        const extractDir = join(root, `ext-${String(size)}`);
        mkdirSync(inputDir, { recursive: true });
        mkdirSync(extractDir, { recursive: true });
        const launcherBytes = Buffer.alloc(size, (size % 251) + 1);
        const binBytes = Buffer.alloc(size + 7, 0x33);
        const provBytes = Buffer.alloc(size + 3, 0x55);
        const installerBytes = Buffer.from("#!/bin/sh\necho installer\n");
        writeFileSync(join(inputDir, "credentials"), launcherBytes);
        writeFileSync(join(inputDir, "credentials-bin"), binBytes);
        writeFileSync(join(inputDir, "credentials-provisioner"), provBytes);
        writeFileSync(join(inputDir, "host-installer.sh"), installerBytes);
        chmodSync(join(inputDir, "credentials"), 0o644);
        const built = runReleaseArchive(
          archiveArgs("0.4.0", "darwin-arm64", inputDir, outDir, pkgPath),
          root,
        );
        expect(built.ok, `size ${String(size)}`).toBe(true);
        if (!built.ok) continue;
        expect(
          spawnQuiet(["tar", "-xzf", built.archivePath, "-C", extractDir], root)
            .exitCode,
          `tar size ${String(size)}`,
        ).toBe(0);
        expectExtracted(extractDir, {
          credentials: launcherBytes,
          "credentials-bin": binBytes,
          "credentials-provisioner": provBytes,
          "host-installer.sh": installerBytes,
        });
      }
    });
  });

  test("fails closed on version mismatch, invalid semver, missing required binary, and 1-byte archive tampering", () => {
    withTestRoot("ac-70-archive-nc-", (root) => {
      const inputDir = join(root, "input");
      const outDir = join(root, "out");
      mkdirSync(inputDir, { recursive: true });
      const pkgPath = writeFixturePackageJson(root, "2.0.0");

      const runArchive = (
        ver: string,
        plat: string,
        dir = inputDir,
        pkg = pkgPath,
      ) => runReleaseArchive(archiveArgs(ver, plat, dir, outDir, pkg), root);

      expectFailure(
        parseReleaseArchiveArgs(
          archiveArgs("2.0", "linux-x64", inputDir, outDir),
        ),
        "usage",
      );
      writeLinuxFixture(inputDir);
      expectFailure(
        runArchive("2.0.0", "linux-x64"),
        "missing-input",
        "host-installer.sh",
      );
      writeLinuxFixture(inputDir, "bin", "broker", "#!/bin/sh\necho inst\n");
      expectFailure(runArchive("2.0.1", "linux-x64"), "version-mismatch");
      const missingDir = join(root, "missing-input");
      mkdirSync(missingDir, { recursive: true });
      for (const [present, missing] of [
        ["credentials", "credentials-bin"],
        ["credentials-bin", "credentials-provisioner"],
        ["credentials-provisioner", "host-installer.sh"],
      ] as const) {
        writeFileSync(join(missingDir, present), present);
        expectFailure(
          runArchive("2.0.0", "darwin-arm64", missingDir),
          "missing-input",
          missing,
        );
      }
      const good = runArchive("2.0.0", "linux-x64");
      expect(good.ok).toBe(true);
      if (!good.ok) return;
      const tampered = Buffer.from(readFileSync(good.archivePath));
      const lastIndex = tampered.length - 1;
      tampered[lastIndex] = (tampered[lastIndex] ?? 0) ^ 0xff;
      writeFileSync(good.archivePath, tampered);
      expectFailure(
        verifyReleaseArchiveChecksum(good.archivePath, good.checksumsPath),
        "checksum-mismatch",
      );

      const badPkgPath = join(root, "bad-package.json");
      writeFileSync(badPkgPath, JSON.stringify({ name: "agent-credentials" }));
      expectFailure(
        runArchive("2.0.0", "linux-x64", inputDir, badPkgPath),
        "version-mismatch",
      );
    });
  });

  test("upserts sorted multi-platform entries in SHA256SUMS.txt and fails closed on corrupt checksums", () => {
    withTestRoot("ac-70-archive-multi-", (root) => {
      const linuxIn = join(root, "linux-in");
      const darwinIn = join(root, "darwin-in");
      const outDir = join(root, "out");
      mkdirSync(darwinIn, { recursive: true });
      const pkgPath = writeFixturePackageJson(root, "1.5.0");

      writeLinuxFixture(linuxIn, "linux-bin-v1", "linux-broker-v1");
      writeFileSync(join(darwinIn, "credentials"), "darwin-launcher");
      writeFileSync(join(darwinIn, "credentials-bin"), "darwin-bin");
      writeFileSync(join(darwinIn, "credentials-provisioner"), "darwin-prov");
      writeRepoInstaller(root, "#!/bin/sh\necho repo-fallback-installer\n");

      const linuxArgs = archiveArgs(
        "1.5.0",
        "linux-x64",
        linuxIn,
        outDir,
        pkgPath,
      );
      const linuxRes = runReleaseArchive(linuxArgs, root);
      const darwinRes = runReleaseArchive(
        archiveArgs("1.5.0", "darwin-arm64", darwinIn, outDir, pkgPath),
        root,
      );
      expect(linuxRes.ok && darwinRes.ok).toBe(true);
      if (!linuxRes.ok || !darwinRes.ok) return;

      expect(readFileSync(darwinRes.checksumsPath, "utf8")).toBe(
        `${darwinRes.sha256}  ${darwinRes.archiveFilename}\n${linuxRes.sha256}  ${linuxRes.archiveFilename}\n`,
      );
      for (const entry of [linuxRes, darwinRes]) {
        expect(
          verifyReleaseArchiveChecksum(entry.archivePath, entry.checksumsPath)
            .ok,
        ).toBe(true);
      }

      writeFileSync(join(linuxIn, "credentials-bin"), "linux-bin-v2");
      const linuxUpdated = runReleaseArchive(linuxArgs, root);
      expect(linuxUpdated.ok).toBe(true);
      if (!linuxUpdated.ok) return;
      expect(linuxUpdated.sha256).not.toBe(linuxRes.sha256);
      expect(readFileSync(linuxUpdated.checksumsPath, "utf8")).toBe(
        `${darwinRes.sha256}  ${darwinRes.archiveFilename}\n${linuxUpdated.sha256}  ${linuxUpdated.archiveFilename}\n`,
      );

      writeFileSync(linuxUpdated.checksumsPath, "not-a-valid-sha256-line\n");
      expectFailure(runReleaseArchive(linuxArgs, root), "io-error");

      rmSync(linuxUpdated.checksumsPath);
      mkdirSync(linuxUpdated.checksumsPath);
      expectFailure(runReleaseArchive(linuxArgs, root), "io-error");
    });
  });

  test("resolves relative paths against caller cwd while defaulting omitted package.json to repoRoot", () => {
    withTestRoot("ac-70-archive-cwd-", (root) => {
      const fakeRepo = join(root, "repo");
      const callerCwd = join(root, "caller");
      mkdirSync(fakeRepo, { recursive: true });
      writeRepoInstaller(fakeRepo);
      writeFixturePackageJson(fakeRepo, "4.2.0");
      writeLinuxFixture(join(callerCwd, "in"));

      const result = runReleaseArchive(
        archiveArgs("4.2.0", "linux-x64", "in", "out"),
        fakeRepo,
        callerCwd,
      );
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(result.archivePath).toBe(
        join(callerCwd, "out", "agent-credentials-v4.2.0-linux-x64.tar.gz"),
      );
    });
  });

  test("CLI entrypoint exits non-zero on usage failure and zero on valid run", () => {
    const badCli = spawnQuiet(["bun", "scripts/release-archive.ts"], repoRoot);
    expect(badCli.exitCode).toBe(2);
    expect(badCli.stderr.toString()).toContain("Repair:");
    withTestRoot("ac-70-archive-cli-", (root) => {
      const inputDir = join(root, "in");
      const outDir = join(root, "out");
      const pkgPath = writeFixturePackageJson(root, "3.1.0");
      writeLinuxFixture(inputDir);
      const goodCli = spawnQuiet(
        [
          "bun",
          "scripts/release-archive.ts",
          ...archiveArgs("v3.1.0", "linux-arm64", inputDir, outDir, pkgPath),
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
    });
  });

  test("returns structured errors with Repair on unreadable input, directory-in-place-of-file, and broken symlink", () => {
    const root = testFolder("ac-70-archive-io-");
    const unreadableFile = join(root, "unreadable", "credentials-bin");
    try {
      const pkgPath = writeFixturePackageJson(root, "1.0.0");
      const outDir = join(root, "out");
      writeRepoInstaller(root);

      const runIoCase = (inputDir: string) =>
        runReleaseArchive(
          archiveArgs("1.0.0", "linux-x64", inputDir, outDir, pkgPath),
          root,
        );

      const dirInput = join(root, "dir-entry");
      mkdirSync(join(dirInput, "credentials-bin"), { recursive: true });
      writeFileSync(join(dirInput, "credentials-broker"), "broker");
      expectFailure(runIoCase(dirInput), "missing-input");

      const symlinkInput = join(root, "symlink-entry");
      mkdirSync(symlinkInput, { recursive: true });
      symlinkSync(
        join(root, "does-not-exist"),
        join(symlinkInput, "credentials-bin"),
      );
      writeFileSync(join(symlinkInput, "credentials-broker"), "broker");
      expectFailure(runIoCase(symlinkInput), "missing-input");

      if (process.getuid?.() !== 0) {
        const unreadableInput = join(root, "unreadable");
        writeLinuxFixture(unreadableInput);
        chmodSync(unreadableFile, 0o000);
        expectFailure(runIoCase(unreadableInput), "io-error");
      }
    } finally {
      if (existsSync(unreadableFile)) {
        chmodSync(unreadableFile, 0o600);
      }
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails closed on duplicate filenames and trailing malformed lines in SHA256SUMS.txt", () => {
    withTestRoot("ac-70-archive-manifest-", (root) => {
      const inputDir = join(root, "in");
      const outDir = join(root, "out");
      const pkgPath = writeFixturePackageJson(root, "1.1.0");
      writeLinuxFixture(inputDir, "bin", "broker", "#!/bin/sh\necho inst\n");

      const args = archiveArgs("1.1.0", "linux-x64", inputDir, outDir, pkgPath);
      const created = runReleaseArchive(args, root);
      expect(created.ok).toBe(true);
      if (!created.ok) return;

      const validLine = `${created.sha256}  ${created.archiveFilename}`;
      const bogusDigest = "0".repeat(64);

      const invalidPayloads = [
        `${validLine}\nnot-a-valid-line\n`,
        `${validLine}\n${bogusDigest}  ${created.archiveFilename}\n`,
      ];
      for (const payload of invalidPayloads) {
        writeFileSync(created.checksumsPath, payload);
        expectFailure(
          verifyReleaseArchiveChecksum(
            created.archivePath,
            created.checksumsPath,
          ),
          "invalid-checksums",
        );
      }
      expectFailure(runReleaseArchive(args, root), "io-error");
    });
  });
});
