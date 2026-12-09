import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, userInfo } from "node:os";
import { dirname, join } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { validateRootChain } from "../../src/policy/root-chain.ts";
import { readTrustAnchor } from "../../src/policy/trust-anchor.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import { minimalPath } from "../support/live-playground-fixtures.ts";
import {
  captureErrorCode,
  compileLiveTrustAnchorBuildWithShim,
  hasApfsUserReadAcl,
  isPathInsideUserConfig,
  isValidCredentialsCheckEnvelope,
  isValidLaunchShimScript,
  liveTrustAnchorPaths,
  runLiveCredentialsCheck,
} from "../support/live-trust-anchor-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const isLiveTrustAnchor = process.env.AGENT_CREDENTIALS_LIVE === "trust-anchor";
const trustAnchorAllowedModes = new Set([0o444, 0o644]);
const lsExecutable = join("/", "bin", "ls");

function assertLiveMacosNonRoot(): void {
  expect(process.platform).toBe("darwin");
  expect(process.getuid?.()).not.toBe(0);
}

function assertRootOwnedFileWithMode(
  filePath: string,
  allowedModes: ReadonlySet<number>,
): void {
  const host = buildHostSeam();
  const absolute = requireAbsolutePath(filePath, "custodyPath");
  expect(validateRootChain(absolute, host)).toBe(true);
  expect(realpathSync.native(filePath)).toBe(filePath);
  const stat = lstatSync(filePath);
  expect(stat.isFile()).toBe(true);
  expect(stat.isSymbolicLink()).toBe(false);
  expect(stat.uid).toBe(0);
  expect(stat.gid).toBe(0);
  expect(allowedModes.has(stat.mode & 0o777)).toBe(true);
}

function readLiveTrustAnchor(trustAnchorPath: string) {
  if (!existsSync(trustAnchorPath)) {
    throw new Error(
      `Missing trust anchor at ${trustAnchorPath}. Create it before running AGENT_CREDENTIALS_LIVE=trust-anchor.`,
    );
  }
  const host = buildHostSeam();
  const trustAnchorRead = readTrustAnchor(
    requireAbsolutePath(trustAnchorPath, "trustAnchorPath"),
    host,
  );
  if (!trustAnchorRead.ok) {
    throw new Error(
      `Invalid or unreadable trust anchor at ${trustAnchorPath} (${trustAnchorRead.reason}).`,
    );
  }
  return trustAnchorRead.anchor;
}

describe("live trust-anchor helper verification", () => {
  test("liveTrustAnchorPaths resolves expected macOS custody and legacy paths", () => {
    const sampleHome = join("/", "Users", "example-owner");
    const paths = liveTrustAnchorPaths(sampleHome);
    expect(paths.trustAnchorPath).toBe(
      join("/", "private", "etc", "agent-credentials", "trust-anchor.json"),
    );
    expect(paths.defaultCanaryPath).toBe(
      join("/", "private", "etc", "agent-credentials", "canary.txt"),
    );
    expect(paths.defaultNegativeControlTrustAnchorPath).toBe(
      join(
        "/",
        "private",
        "etc",
        "agent-credentials",
        "nc-user-policy-anchor.json",
      ),
    );
    expect(paths.launchShimPath).toBe(
      join("/", "usr", "local", "bin", "credentials"),
    );
    expect(paths.compiledBinaryPath).toBe(
      join(
        "/",
        "usr",
        "local",
        "libexec",
        "agent-credentials",
        "credentials-bin",
      ),
    );
    expect(paths.legacyShimPath).toBe(
      join(sampleHome, ".local", "bin", "credentials"),
    );
    expect(paths.defaultNegativeControlCredentialPolicyPath).toBe(
      join(sampleHome, ".config", "agent-credentials", "nc-live-policy.json"),
    );
  });

  test("hasApfsUserReadAcl matches exact user allow-read entries across generated ls -lde outputs", () => {
    const usernames = ["owner", "dev-user", "agent_01"];
    const validPermissions = [
      "read",
      "read,readattr",
      "readattr,read,readextattr",
    ];
    for (const username of usernames) {
      for (const [index, permissions] of validPermissions.entries()) {
        const directOutput = [
          "-r--------+ 1 root  wheel  512 Dec  9 00:00 policy.json",
          ` ${String(index)}: user:${username} allow ${permissions}`,
        ].join("\n");
        expect(hasApfsUserReadAcl(directOutput, username)).toBe(true);

        const inheritedOutput = [
          "-r--------+ 1 root  wheel  512 Dec  9 00:00 policy.json",
          ` ${String(index)}: user:${username} inherited allow ${permissions}`,
        ].join("\n");
        expect(hasApfsUserReadAcl(inheritedOutput, username)).toBe(true);
      }

      const rejectedOutputs = [
        "-r--------  1 root  wheel  512 Dec  9 00:00 policy.json",
        [
          "-r--------+ 1 root  wheel  512 Dec  9 00:00 policy.json",
          ` 0: user:${username} deny read`,
        ].join("\n"),
        [
          "-r--------+ 1 root  wheel  512 Dec  9 00:00 policy.json",
          ` 0: group:${username} allow read`,
        ].join("\n"),
        [
          "-r--------+ 1 root  wheel  512 Dec  9 00:00 policy.json",
          ` 0: user:${username}2 allow read`,
        ].join("\n"),
        [
          "-r--------+ 1 root  wheel  512 Dec  9 00:00 policy.json",
          ` 0: user:${username} allow readattr,readsecurity`,
        ].join("\n"),
      ];
      for (const rejected of rejectedOutputs) {
        expect(hasApfsUserReadAcl(rejected, username)).toBe(false);
      }
    }
    expect(hasApfsUserReadAcl(" 0: user: allow read", "")).toBe(false);
  });

  test("isValidCredentialsCheckEnvelope accepts valid credentials.check JSON and rejects malformed or mismatched envelopes", () => {
    const validEnvelope = JSON.stringify({
      result: {
        commandIdentity: "credentials.check",
        causeCode: "SUCCESS_UNCHANGED",
        data: {
          scopes: [
            { scope: "playground", adapter: "keychain", readiness: "ready" },
          ],
        },
      },
    });
    expect(isValidCredentialsCheckEnvelope(validEnvelope)).toBe(true);

    const invalidInputs = [
      "",
      "{not-json",
      "null",
      "[]",
      JSON.stringify({}),
      JSON.stringify({
        result: {
          commandIdentity: "credentials.unconfigured",
          causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          data: null,
        },
      }),
      JSON.stringify({
        result: {
          commandIdentity: "credentials.check",
          causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          data: { scopes: [] },
        },
      }),
      JSON.stringify({
        result: {
          commandIdentity: "credentials.check",
          causeCode: "SUCCESS_UNCHANGED",
          data: { scopes: "not-an-array" },
        },
      }),
    ];
    for (const invalid of invalidInputs) {
      expect(isValidCredentialsCheckEnvelope(invalid)).toBe(false);
    }
  });

  test("isValidLaunchShimScript accepts exact buildLaunchShim output for expected binary and rejects wrong binary or tampered scripts", () => {
    const paths = liveTrustAnchorPaths(join("/", "Users", "example-owner"));
    const expectedBinary = requireAbsolutePath(
      paths.compiledBinaryPath,
      "binaryPath",
    );
    const wrongBinary = requireAbsolutePath(
      join("/", "Users", "example-owner", ".local", "bin", "credentials-bin"),
      "binaryPath",
    );
    expect(
      isValidLaunchShimScript(
        buildLaunchShim(expectedBinary),
        paths.compiledBinaryPath,
      ),
    ).toBe(true);
    expect(
      isValidLaunchShimScript(
        buildLaunchShim(wrongBinary),
        paths.compiledBinaryPath,
      ),
    ).toBe(false);
    expect(
      isValidLaunchShimScript(
        `#!/bin/sh\nexec ${join("/", "usr", "bin", "env")} -i -- '${paths.compiledBinaryPath}' "$@"\n`,
        paths.compiledBinaryPath,
      ),
    ).toBe(false);
    expect(
      isValidLaunchShimScript(
        `#!/bin/zsh -f\nexec ${join("/", "usr", "bin", "env")} -- '${paths.compiledBinaryPath}' "$@"\n`,
        paths.compiledBinaryPath,
      ),
    ).toBe(false);
  });

  test("isPathInsideUserConfig distinguishes descendant paths from sibling prefixes", () => {
    const sampleHome = join("/", "Users", "example-owner");
    expect(
      isPathInsideUserConfig(
        join(sampleHome, ".config", "agent-credentials", "policy.json"),
        sampleHome,
      ),
    ).toBe(true);
    expect(
      isPathInsideUserConfig(join(sampleHome, ".config"), sampleHome),
    ).toBe(false);
    expect(
      isPathInsideUserConfig(
        join(sampleHome, ".config-other", "policy.json"),
        sampleHome,
      ),
    ).toBe(false);
    expect(
      isPathInsideUserConfig(
        join("/", "private", "etc", "agent-credentials", "policy.json"),
        sampleHome,
      ),
    ).toBe(false);
    expect(
      isPathInsideUserConfig(
        `${join(sampleHome, ".config")}/../private/etc/policy.json`,
        sampleHome,
      ),
    ).toBe(false);
  });

  test("captureErrorCode returns error code on throw and undefined when no error is thrown", () => {
    expect(captureErrorCode(() => {})).toBeUndefined();
    const tempDir = testFolder("live-trust-anchor-err-");
    try {
      const missingPath = join(tempDir, "does-not-exist");
      expect(captureErrorCode(() => unlinkSync(missingPath))).toBe("ENOENT");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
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

      const lsResult = Bun.spawnSync(
        [lsExecutable, "-lde", credentialPolicyPath],
        {
          cwd: "/",
          env: { PATH: minimalPath, LANG: "C" },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 10_000,
        },
      );
      expect(lsResult.exitedDueToTimeout).toBe(false);
      expect(lsResult.exitCode).toBe(0);
      const username = userInfo().username;
      const lsOutput = lsResult.stdout.toString();
      if (!hasApfsUserReadAcl(lsOutput, username)) {
        throw new Error(
          `Missing APFS read ACL for user ${username} on ${credentialPolicyPath}. ls -lde output:\n${lsOutput}`,
        );
      }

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

      const shimContent = readFileSync(paths.launchShimPath, "utf8");
      expect(
        isValidLaunchShimScript(shimContent, paths.compiledBinaryPath),
      ).toBe(true);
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
      if (!existsSync(canaryPath)) {
        throw new Error(
          `Missing root-owned canary file at ${canaryPath}. Create it or set AGENT_CREDENTIALS_LIVE_CANARY_PATH before running AGENT_CREDENTIALS_LIVE=trust-anchor.`,
        );
      }
      expect(dirname(canaryPath)).toBe(dirname(paths.trustAnchorPath));
      expect(canaryPath).not.toBe(paths.trustAnchorPath);
      expect(realpathSync.native(canaryPath)).not.toBe(
        realpathSync.native(paths.trustAnchorPath),
      );
      expect(canaryPath).not.toBe(credentialPolicyPath);
      expect(realpathSync.native(canaryPath)).not.toBe(
        realpathSync.native(credentialPolicyPath),
      );

      const canaryStat = lstatSync(canaryPath);
      expect(canaryStat.isFile()).toBe(true);
      expect(canaryStat.isSymbolicLink()).toBe(false);
      expect(canaryStat.uid).toBe(0);
      expect(canaryStat.gid).toBe(0);

      const siblingTarget = join(
        dirname(canaryPath),
        "canary-rename-refused.txt",
      );
      expect(
        captureErrorCode(() => renameSync(canaryPath, siblingTarget)),
      ).toBe("EACCES");
      expect(captureErrorCode(() => unlinkSync(canaryPath))).toBe("EACCES");
      expect(existsSync(canaryPath)).toBe(true);
    });

    test("AGENT_CREDENTIALS_LIVE=trust-anchor: non-root APFS hardlink to trust anchor does not break credentials check --json", () => {
      assertLiveMacosNonRoot();
      const paths = liveTrustAnchorPaths(homedir());
      const tempDir = testFolder("live-trust-anchor-ln-");
      try {
        const hardlinkPath = join(tempDir, "trust-anchor-hardlink.json");
        linkSync(paths.trustAnchorPath, hardlinkPath);
        expect(lstatSync(paths.trustAnchorPath).nlink).toBeGreaterThanOrEqual(
          2,
        );

        const checked = runLiveCredentialsCheck(paths.launchShimPath);
        expect(checked.exitCode).toBe(0);
        expect(isValidCredentialsCheckEnvelope(checked.stdout)).toBe(true);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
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
        if (
          !existsSync(negativeControlCredentialPolicyPath) &&
          negativeControlCredentialPolicyPath ===
            paths.defaultNegativeControlCredentialPolicyPath
        ) {
          mkdirSync(dirname(negativeControlCredentialPolicyPath), {
            recursive: true,
            mode: 0o700,
          });
          writeFileSync(
            negativeControlCredentialPolicyPath,
            JSON.stringify({ scopes: {}, rules: [] }),
            { mode: 0o600 },
          );
          chmodSync(negativeControlCredentialPolicyPath, 0o600);
          createdNegativeControlCredentialPolicy = true;
        }
        expect(existsSync(negativeControlCredentialPolicyPath)).toBe(true);

        const positiveDir = join(tempDir, "positive-control");
        const negativeDir = join(tempDir, "negative-control");
        mkdirSync(positiveDir, { mode: 0o700 });
        mkdirSync(negativeDir, { mode: 0o700 });

        const positiveShimPath = compileLiveTrustAnchorBuildWithShim(
          positiveDir,
          paths.trustAnchorPath,
        );
        const positiveRan = runLiveCredentialsCheck(positiveShimPath);
        expect(positiveRan.exitCode).toBe(0);
        expect(isValidCredentialsCheckEnvelope(positiveRan.stdout)).toBe(true);

        const negativeShimPath = compileLiveTrustAnchorBuildWithShim(
          negativeDir,
          negativeControlTrustAnchorPath,
        );
        const ran = runLiveCredentialsCheck(negativeShimPath);
        expect(ran.exitCode).toBe(3);
        expect(ran.stdout).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
        expect(ran.stdout).not.toContain("credentials.unconfigured");
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
        if (createdNegativeControlCredentialPolicy) {
          rmSync(negativeControlCredentialPolicyPath, { force: true });
        }
      }
    }, 120_000);
  },
);
