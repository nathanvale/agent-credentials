import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  accessSync,
  chmodSync,
  constants,
  existsSync,
  linkSync,
  lstatSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, userInfo } from "node:os";
import { dirname, join } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  assertRootOwnedCanaryFile,
  assertRootOwnedFileWithMode,
  assertValidUserOwnedDirectPolicyFixture,
  attemptRefusedRenameWithRollback,
  captureErrorCode,
  compileAndRunLiveCredentialsCheck,
  ensureDefaultNegativeControlCredentialPolicy,
  hasApfsUserReadAcl,
  hasMachOBinaryHeader,
  isPathInsideUserConfig,
  isSameFileInode,
  isValidCredentialsCheckEnvelope,
  isValidLaunchShimScript,
  isValidMacOsNativeLauncher,
  isValidPolicyInvalidEnvelope,
  liveTrustAnchorPaths,
  readApfsAclListing,
  readLiveTrustAnchor,
  runLiveCredentialsCheck,
} from "../support/live-trust-anchor-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const isLiveTrustAnchor = process.env.AGENT_CREDENTIALS_LIVE === "trust-anchor";
const trustAnchorAllowedModes = new Set([0o444, 0o644]);

function assertLiveMacosNonRoot(): void {
  expect(process.platform).toBe("darwin");
  expect(process.getuid?.()).not.toBe(0);
}

function withTempDir(prefix: string, run: (tempDir: string) => void): void {
  const tempDir = testFolder(prefix);
  try {
    run(tempDir);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

describe("live trust-anchor helper verification", () => {
  const sampleHome = join("/", "Users", "example-owner");

  test("liveTrustAnchorPaths resolves expected macOS custody and legacy paths", () => {
    const etcRoot = join("/", "private", "etc", "agent-credentials");
    const usrLocal = join("/", "usr", "local");
    const ncPolicy = join(
      sampleHome,
      ".config",
      "agent-credentials",
      "nc-live-policy.json",
    );
    expect(liveTrustAnchorPaths(sampleHome)).toEqual({
      trustAnchorPath: join(etcRoot, "trust-anchor.json"),
      defaultCanaryPath: join(etcRoot, "canary.txt"),
      defaultNegativeControlTrustAnchorPath: join(
        etcRoot,
        "nc-user-policy-anchor.json",
      ),
      launchShimPath: join(usrLocal, "bin", "credentials"),
      compiledBinaryPath: join(
        usrLocal,
        "libexec",
        "agent-credentials",
        "credentials-bin",
      ),
      legacyShimPath: join(sampleHome, ".local", "bin", "credentials"),
      defaultNegativeControlCredentialPolicyPath: ncPolicy,
    });
  });

  test("hasApfsUserReadAcl matches exact user allow-read entries across generated ls -lde outputs", () => {
    const header = "-r--------+ 1 root  wheel  512 Dec  9 00:00 policy.json";
    const usernames = ["owner", "dev-user", "agent_01"];
    const validPerms = ["read", "read,readattr", "readattr,read,readextattr"];
    const modifyRights = [
      "write",
      "append",
      "delete",
      "writeattr",
      "writeextattr",
      "writesecurity",
      "chown",
    ];
    for (const user of usernames) {
      for (const [index, perms] of validPerms.entries()) {
        const direct = `${header}\n ${String(index)}: user:${user} allow ${perms}`;
        const inherited = `${header}\n ${String(index)}: user:${user} inherited allow ${perms}`;
        expect(hasApfsUserReadAcl(direct, user)).toBe(true);
        expect(hasApfsUserReadAcl(inherited, user)).toBe(true);
      }
      const rejectedOutputs = [
        "-r--------  1 root  wheel  512 Dec  9 00:00 policy.json",
        `${header}\n 0: user:${user} deny read`,
        `${header}\n 0: group:${user} allow read`,
        `${header}\n 0: user:${user}2 allow read`,
        `${header}\n 0: user:${user} allow readattr,readsecurity`,
        ...modifyRights.map(
          (right) => `${header}\n 0: user:${user} allow read,${right}`,
        ),
        `${header}\n 0: user:${user} allow read\n 1: everyone allow write`,
        `${header}\n 0: user:${user} allow read\n 1: group:everyone allow write`,
      ];
      for (const rejected of rejectedOutputs) {
        expect(hasApfsUserReadAcl(rejected, user)).toBe(false);
      }
    }
    expect(hasApfsUserReadAcl(" 0: user: allow read", "")).toBe(false);
  });

  test("isValidCredentialsCheckEnvelope and isValidPolicyInvalidEnvelope validate check envelopes and fail closed", () => {
    const envelope = (id: string, cause: string, data: unknown): string =>
      JSON.stringify({
        result: { commandIdentity: id, causeCode: cause, data },
      });
    const checkSuccess = envelope("credentials.check", "SUCCESS_UNCHANGED", {
      scopes: [
        { scope: "playground", adapter: "keychain", readiness: "ready" },
      ],
    });
    const policyInvalid = envelope(
      "credentials.check",
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
      null,
    );
    const unconfigured = envelope(
      "credentials.unconfigured",
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
      null,
    );
    expect(isValidCredentialsCheckEnvelope(checkSuccess)).toBe(true);
    expect(isValidPolicyInvalidEnvelope(policyInvalid)).toBe(true);
    const badCheck = [
      "",
      "{not-json",
      "null",
      "[]",
      "{}",
      unconfigured,
      policyInvalid,
      envelope("credentials.check", "SUCCESS_UNCHANGED", { scopes: "bad" }),
    ];
    for (const invalid of badCheck) {
      expect(isValidCredentialsCheckEnvelope(invalid)).toBe(false);
    }
    const badPolicyInvalid = [
      "",
      '{"result":{"commandIdentity":"credentials.check","causeCode":"DOMAIN_CREDENTIALS_POLICY_INVALID"',
      "null",
      "{}",
      unconfigured,
      checkSuccess,
    ];
    for (const invalid of badPolicyInvalid) {
      expect(isValidPolicyInvalidEnvelope(invalid)).toBe(false);
    }
  });

  test("isValidLaunchShimScript accepts exact buildLaunchShim output for expected binary and rejects wrong binary or tampered scripts", () => {
    const paths = liveTrustAnchorPaths(sampleHome);
    const binPath = paths.compiledBinaryPath;
    const expectedBin = requireAbsolutePath(binPath, "binaryPath");
    const wrongBin = requireAbsolutePath(
      join(sampleHome, ".local", "bin", "credentials-bin"),
      "binaryPath",
    );
    const envPath = join("/", "usr", "bin", "env");
    expect(isValidLaunchShimScript(buildLaunchShim(expectedBin), binPath)).toBe(
      true,
    );
    for (const rejected of [
      buildLaunchShim(wrongBin),
      `#!/bin/sh\nexec ${envPath} -i -- '${binPath}' "$@"\n`,
      `#!/bin/zsh -f\nexec ${envPath} -- '${binPath}' "$@"\n`,
    ]) {
      expect(isValidLaunchShimScript(rejected, binPath)).toBe(false);
    }
  });

  test("hasMachOBinaryHeader accepts Mach-O 64-bit, 32-bit, and fat magic bytes and rejects scripts, empty buffers, and random bytes", () => {
    for (const bytes of [
      [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01],
      [0xfe, 0xed, 0xfa, 0xcf, 0x00, 0x00, 0x00, 0x00],
      [0xce, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x00],
      [0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x00],
      [0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02],
      [0xbe, 0xba, 0xfe, 0xca, 0x02, 0x00, 0x00, 0x00],
    ]) {
      expect(hasMachOBinaryHeader(new Uint8Array(bytes))).toBe(true);
    }
    for (const candidate of [
      new Uint8Array([]),
      new Uint8Array([0xcf, 0xfa, 0xed]),
      new TextEncoder().encode("#!/bin/dash\nexec env -i -- /usr/local/bin\n"),
      new Uint8Array([0x7f, 0x45, 0x4c, 0x46]),
      new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
    ]) {
      expect(hasMachOBinaryHeader(candidate)).toBe(false);
    }
  });

  test("isPathInsideUserConfig distinguishes descendant paths from sibling prefixes", () => {
    const inside = join(
      sampleHome,
      ".config",
      "agent-credentials",
      "policy.json",
    );
    expect(isPathInsideUserConfig(inside, sampleHome)).toBe(true);
    const rejectedPaths = [
      join(sampleHome, ".config"),
      join(sampleHome, ".config-other", "policy.json"),
      join("/", "private", "etc", "agent-credentials", "policy.json"),
      `${join(sampleHome, ".config")}/../private/etc/policy.json`,
    ];
    for (const candidate of rejectedPaths) {
      expect(isPathInsideUserConfig(candidate, sampleHome)).toBe(false);
    }
  });

  test("captureErrorCode returns error code on throw and undefined when no error is thrown", () => {
    expect(captureErrorCode(() => {})).toBeUndefined();
    withTempDir("live-trust-anchor-err-", (tempDir) => {
      const missingPath = join(tempDir, "does-not-exist");
      expect(captureErrorCode(() => unlinkSync(missingPath))).toBe("ENOENT");
    });
  });

  test("isSameFileInode matches equal dev and ino pairs including hardlinks and rejects mismatches", () => {
    const base = { dev: 1, ino: 42 };
    expect(isSameFileInode(base, { dev: 1, ino: 42 })).toBe(true);
    expect(isSameFileInode(base, { dev: 2, ino: 42 })).toBe(false);
    expect(isSameFileInode(base, { dev: 1, ino: 43 })).toBe(false);
    withTempDir("live-trust-anchor-ino-", (tempDir) => {
      const sourcePath = join(tempDir, "source.json");
      const hardlinkPath = join(tempDir, "hardlink.json");
      const separatePath = join(tempDir, "separate.json");
      writeFileSync(sourcePath, "a");
      writeFileSync(separatePath, "a");
      linkSync(sourcePath, hardlinkPath);
      const srcStat = lstatSync(sourcePath);
      expect(isSameFileInode(srcStat, lstatSync(hardlinkPath))).toBe(true);
      expect(isSameFileInode(srcStat, lstatSync(separatePath))).toBe(false);
    });
  });

  test("attemptRefusedRenameWithRollback restores file if rename unexpectedly succeeds and returns error code on failure", () => {
    withTempDir("live-trust-anchor-rb-", (tempDir) => {
      const sourcePath = join(tempDir, "canary.txt");
      const targetPath = join(tempDir, "canary-rename-refused.txt");
      writeFileSync(sourcePath, "canary-content");
      expect(
        attemptRefusedRenameWithRollback(sourcePath, targetPath),
      ).toBeUndefined();
      expect(existsSync(sourcePath)).toBe(true);
      expect(existsSync(targetPath)).toBe(false);
      expect(readFileSync(sourcePath, "utf8")).toBe("canary-content");
      expect(
        attemptRefusedRenameWithRollback(
          join(tempDir, "missing.txt"),
          targetPath,
        ),
      ).toBe("ENOENT");

      const existingTarget = join(tempDir, "existing-target.txt");
      writeFileSync(existingTarget, "do-not-overwrite");
      expect(() =>
        attemptRefusedRenameWithRollback(sourcePath, existingTarget),
      ).toThrow("already exists");
      expect(readFileSync(existingTarget, "utf8")).toBe("do-not-overwrite");
    });
  });

  test("ensureDefaultNegativeControlCredentialPolicy creates missing default policy exclusively and skips existing files or dangling symlinks", () => {
    const ensure = ensureDefaultNegativeControlCredentialPolicy;
    withTempDir("live-trust-anchor-nc-create-", (tempDir) => {
      const defaultPath = join(tempDir, "nested", "nc-live-policy.json");
      expect(ensure(defaultPath, defaultPath)).toBe(true);
      expect(lstatSync(defaultPath).mode & 0o777).toBe(0o600);
      expect(ensure(defaultPath, defaultPath)).toBe(false);

      const danglingTarget = join(tempDir, "missing-target.json");
      const danglingLink = join(tempDir, "dangling-policy.json");
      symlinkSync(danglingTarget, danglingLink);
      expect(ensure(danglingLink, danglingLink)).toBe(false);
      expect(existsSync(danglingTarget)).toBe(false);
    });
  });

  test("assertValidUserOwnedDirectPolicyFixture accepts valid 0600 policy and refuses symlink, 0644 mode, malformed JSON, and digest mismatch", () => {
    const check = (path: string, sha?: string) => () =>
      assertValidUserOwnedDirectPolicyFixture(path, sha);
    withTempDir("live-trust-anchor-pol-", (tempDir) => {
      const writePolicy = (
        name: string,
        body: string,
        mode: number,
      ): string => {
        const filePath = join(tempDir, name);
        writeFileSync(filePath, body, { mode });
        chmodSync(filePath, mode);
        return filePath;
      };
      const validJson = JSON.stringify({ scopes: {}, rules: [] });
      const validPath = writePolicy("valid-policy.json", validJson, 0o600);
      const validDigest = createHash("sha256").update(validJson).digest("hex");
      expect(check(validPath, validDigest)).not.toThrow();
      expect(check(validPath, "0".repeat(64))).toThrow("policySha256");

      const symlinkPath = join(tempDir, "symlink-policy.json");
      symlinkSync(validPath, symlinkPath);
      expect(check(symlinkPath)).toThrow("regular non-symlink file");
      expect(check(writePolicy("loose-policy.json", validJson, 0o644))).toThrow(
        "mode 0600",
      );
      expect(
        check(writePolicy("malformed-policy.json", "{not-json", 0o600)),
      ).toThrow("policy-json-invalid");
    });
  });
});

describe.skipIf(!isLiveTrustAnchor)(
  "spec 3 check 3: attended live macOS trust-anchor custody contract",
  () => {
    test("AGENT_CREDENTIALS_LIVE=trust-anchor: real trust anchor, root-owned 0400 policy with APFS read ACL, and credentials check --json", () => {
      assertLiveMacosNonRoot();
      const paths = liveTrustAnchorPaths(homedir());

      assertRootOwnedFileWithMode(
        paths.trustAnchorPath,
        trustAnchorAllowedModes,
      );

      const trustAnchor = readLiveTrustAnchor(paths.trustAnchorPath);
      const credentialPolicyPath = trustAnchor.policyPath.value;
      assertRootOwnedFileWithMode(credentialPolicyPath, new Set([0o400]));

      const username = userInfo().username;
      const lsOutput = readApfsAclListing(credentialPolicyPath);
      if (!hasApfsUserReadAcl(lsOutput, username)) {
        throw new Error(
          `Expected read-only APFS ACL for user ${username} on ${credentialPolicyPath}. ls -lde output:\n${lsOutput}`,
        );
      }
      expect(
        captureErrorCode(() =>
          accessSync(credentialPolicyPath, constants.W_OK),
        ),
      ).toBe("EACCES");

      const checked = runLiveCredentialsCheck(paths.launchShimPath);
      expect(checked.exitCode).toBe(0);
      expect(isValidCredentialsCheckEnvelope(checked.stdout)).toBe(true);
    }, 60_000);

    test("AGENT_CREDENTIALS_LIVE=trust-anchor: /usr/local launch shim and compiled binary custody and legacy removal", () => {
      assertLiveMacosNonRoot();
      const paths = liveTrustAnchorPaths(homedir());
      const executableModes = new Set([0o755]);

      assertRootOwnedFileWithMode(paths.launchShimPath, executableModes);
      assertRootOwnedFileWithMode(paths.compiledBinaryPath, executableModes);

      expect(isValidMacOsNativeLauncher(paths.launchShimPath)).toBe(true);
      expect(existsSync(paths.legacyShimPath)).toBe(false);
      expect(captureErrorCode(() => lstatSync(paths.legacyShimPath))).toBe(
        "ENOENT",
      );
    });

    test("AGENT_CREDENTIALS_LIVE=trust-anchor: non-root rename and unlink on root-owned canary refuse with EACCES without touching live policy", () => {
      assertLiveMacosNonRoot();
      const paths = liveTrustAnchorPaths(homedir());
      const trustAnchor = readLiveTrustAnchor(paths.trustAnchorPath);
      const credentialPolicyPath = trustAnchor.policyPath.value;
      const canaryPath =
        process.env.AGENT_CREDENTIALS_LIVE_CANARY_PATH ??
        paths.defaultCanaryPath;
      assertRootOwnedCanaryFile(
        canaryPath,
        paths.trustAnchorPath,
        credentialPolicyPath,
      );

      const siblingTarget = join(
        dirname(canaryPath),
        `canary-rename-refused-${String(process.pid)}.txt`,
      );
      expect(siblingTarget).not.toBe(paths.trustAnchorPath);
      expect(siblingTarget).not.toBe(credentialPolicyPath);
      expect(captureErrorCode(() => lstatSync(siblingTarget))).toBe("ENOENT");
      const renameCode = attemptRefusedRenameWithRollback(
        canaryPath,
        siblingTarget,
      );
      expect(renameCode).toBe("EACCES");
      expect(captureErrorCode(() => unlinkSync(canaryPath))).toBe("EACCES");
      expect(existsSync(canaryPath)).toBe(true);
    });

    test("AGENT_CREDENTIALS_LIVE=trust-anchor: non-root APFS hardlink to trust anchor does not break credentials check --json", () => {
      assertLiveMacosNonRoot();
      const paths = liveTrustAnchorPaths(homedir());
      withTempDir("live-trust-anchor-ln-", (tempDir) => {
        const hardlinkPath = join(tempDir, "trust-anchor-hardlink.json");
        linkSync(paths.trustAnchorPath, hardlinkPath);
        expect(lstatSync(paths.trustAnchorPath).nlink).toBeGreaterThanOrEqual(
          2,
        );
        const checked = runLiveCredentialsCheck(paths.launchShimPath);
        expect(checked.exitCode).toBe(0);
        expect(isValidCredentialsCheckEnvelope(checked.stdout)).toBe(true);
      });
    }, 60_000);

    test("AGENT_CREDENTIALS_LIVE=trust-anchor: negative control compiled live build refuses user-owned ~/.config policy with DOMAIN_CREDENTIALS_POLICY_INVALID", () => {
      assertLiveMacosNonRoot();
      const userHome = homedir();
      const paths = liveTrustAnchorPaths(userHome);
      const negativeControlTrustAnchorPath =
        process.env.AGENT_CREDENTIALS_LIVE_NC_ANCHOR_PATH ??
        paths.defaultNegativeControlTrustAnchorPath;
      if (!existsSync(negativeControlTrustAnchorPath)) {
        throw new Error(
          `Missing negative-control trust anchor at ${negativeControlTrustAnchorPath}. Create it or set AGENT_CREDENTIALS_LIVE_NC_ANCHOR_PATH before running AGENT_CREDENTIALS_LIVE=trust-anchor.`,
        );
      }

      const negativeControlTrustAnchor = readLiveTrustAnchor(
        negativeControlTrustAnchorPath,
      );
      const negativeControlCredentialPolicyPath =
        negativeControlTrustAnchor.policyPath.value;
      expect(
        isPathInsideUserConfig(negativeControlCredentialPolicyPath, userHome),
      ).toBe(true);

      let createdNegativeControlCredentialPolicy = false;
      const tempDir = testFolder("live-trust-anchor-nc-");
      try {
        createdNegativeControlCredentialPolicy =
          ensureDefaultNegativeControlCredentialPolicy(
            negativeControlCredentialPolicyPath,
            paths.defaultNegativeControlCredentialPolicyPath,
          );
        expect(existsSync(negativeControlCredentialPolicyPath)).toBe(true);
        assertValidUserOwnedDirectPolicyFixture(
          negativeControlCredentialPolicyPath,
          negativeControlTrustAnchor.policySha256?.value,
        );

        const positiveRan = compileAndRunLiveCredentialsCheck(
          tempDir,
          "positive-control",
          paths.trustAnchorPath,
        );
        expect(positiveRan.exitCode).toBe(0);
        expect(isValidCredentialsCheckEnvelope(positiveRan.stdout)).toBe(true);

        const ran = compileAndRunLiveCredentialsCheck(
          tempDir,
          "negative-control",
          negativeControlTrustAnchorPath,
        );
        expect(ran.exitCode).toBe(3);
        expect(isValidPolicyInvalidEnvelope(ran.stdout)).toBe(true);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
        if (createdNegativeControlCredentialPolicy) {
          rmSync(negativeControlCredentialPolicyPath, { force: true });
        }
      }
    }, 120_000);
  },
);
