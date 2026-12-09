import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { version } from "../../package.json" with { type: "json" };
import { testBuild } from "../../src/builds/test.ts";
import {
  readTrustAnchor,
  releaseTrustAnchorPath,
} from "../../src/policy/trust-anchor.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import { rootChainHostForPolicy } from "../support/credentials-fixtures.ts";
import {
  collectTsFiles,
  createTrustAnchorFixture,
  expectCompiledReleaseMetadata,
  expectUnconfiguredRefusal,
  expectUnconfiguredRepairJson,
  expectUnconfiguredRepairSequence,
  generateInvalidTrustAnchorModes,
  generateInvalidTrustAnchorShapes,
  makeCombinedRootOwnership,
  runTrustAnchorFixtureCli,
  writeTrustAnchorFile,
} from "../support/trust-anchor-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");

describe("spec 3 check 1: macOS trust anchor, unconfigured refusal, and neutral builds", () => {
  test("unconfigured bare invocation, --help, --version, and --discover exit 0 listing check, exec, and pending", async () => {
    const fx = createTrustAnchorFixture("ac27-unconfigured-help-", {
      skipAnchorWrite: true,
    });
    try {
      for (const argv of [[], ["--help"], ["--version"], ["--discover"]]) {
        const ran = await runTrustAnchorFixtureCli(fx, argv);
        expect(ran).toMatchObject({ kind: "envelope", exitCode: 0 });
      }
      for (const argv of [[], ["--help"]]) {
        const help = await runTrustAnchorFixtureCli(fx, argv);
        expect(help.kind).toBe("envelope");
        if (help.kind !== "envelope") return;
        expect(help.exitCode).toBe(0);
        const helpText = JSON.stringify(help.envelope);
        expect(helpText).toContain("check");
        expect(helpText).toContain("exec");
        expect(helpText).toContain("pending");
      }
      expectUnconfiguredRefusal(await runTrustAnchorFixtureCli(fx, ["--json"]));

      const discover = await runTrustAnchorFixtureCli(fx, [
        "--discover",
        "--json",
      ]);
      expect(discover.kind).toBe("envelope");
      if (discover.kind !== "envelope") return;
      expect(discover.exitCode).toBe(0);
      const discoverText = JSON.stringify(discover.envelope);
      expect(discoverText).toContain("credentials.check");
      expect(discoverText).toContain("credentials.exec");
      expect(discoverText).toContain("credentials.pending");
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("missing trust anchor refuses credentials.unconfigured (--json and plain) even with valid policy planted in ~/.config and XDG_CONFIG_HOME", async () => {
    const fx = createTrustAnchorFixture("ac27-missing-anchor-", {
      skipAnchorWrite: true,
    });
    try {
      const homePolicyDir = join(fx.userHome, ".config", "agent-credentials");
      const xdgRoot = join(fx.root, "xdg-config");
      const xdgPolicyDir = join(xdgRoot, "agent-credentials");
      mkdirSync(homePolicyDir, { recursive: true, mode: 0o700 });
      mkdirSync(xdgPolicyDir, { recursive: true, mode: 0o700 });
      const homePolicyPath = join(homePolicyDir, "policy.json");
      const xdgPolicyPath = join(xdgPolicyDir, "policy.json");
      writeFileSync(homePolicyPath, fx.policyText, { mode: 0o600 });
      writeFileSync(xdgPolicyPath, fx.policyText, { mode: 0o600 });

      const positiveControl = testBuild({
        policyPath: homePolicyPath,
        stateRoot: fx.stateRoot,
        opPath: fx.opPath,
        opSha256: "0".repeat(64),
        userHome: fx.userHome,
        ...rootChainHostForPolicy(homePolicyPath),
        inMemorySecrets: new Map([
          ["memory://mem-scope/item", "trust-anchor-secret"],
        ]),
      });
      const positiveRun = await runInProcess(
        positiveControl.contract,
        positiveControl.setup,
      )(["check", "--json"]);
      expect(positiveRun).toMatchObject({ kind: "envelope", exitCode: 0 });

      const jsonRun = await runTrustAnchorFixtureCli(fx, ["check", "--json"], {
        environment: {
          HOME: fx.userHome,
          XDG_CONFIG_HOME: xdgRoot,
        },
      });
      expectUnconfiguredRefusal(jsonRun);
      if (jsonRun.kind === "envelope") {
        expectUnconfiguredRepairSequence(
          jsonRun.envelope.message,
          fx.anchorPath,
        );
        expect(jsonRun.envelope.result.repairAction).not.toBeNull();
        if (jsonRun.envelope.result.repairAction !== null) {
          expectUnconfiguredRepairSequence(
            jsonRun.envelope.result.repairAction,
            fx.anchorPath,
          );
        }
        expect(jsonRun.envelope.result.next?.kind).toBe("instruction");
        if (jsonRun.envelope.result.next?.kind === "instruction") {
          expectUnconfiguredRepairSequence(
            jsonRun.envelope.result.next.text,
            fx.anchorPath,
          );
        }
      }

      for (const operationalArgv of [
        ["exec", "--label", "anchor-rule", "--program", fx.childPath, "--json"],
        ["pending", "--json"],
      ]) {
        const refused = await runTrustAnchorFixtureCli(fx, operationalArgv);
        expectUnconfiguredRefusal(refused);
      }

      const plainBinary = join(fx.root, "credentials-missing-darwin");
      const compiled = Bun.spawnSync(
        [
          process.execPath,
          "build",
          "--compile",
          "--no-compile-autoload-bunfig",
          "--no-compile-autoload-dotenv",
          "--define",
          `BUILD_TRUST_ANCHOR_PATH=${JSON.stringify(fx.anchorPath)}`,
          "--define",
          'BUILD_PLATFORM="darwin"',
          join(repoRoot, "src/builds/test.ts"),
          "--outfile",
          plainBinary,
        ],
        { cwd: fx.root, stdout: "pipe", stderr: "pipe", timeout: 30_000 },
      );
      expect(compiled.exitedDueToTimeout).toBe(false);
      expect(compiled.exitCode).toBe(0);
      const plainRun = Bun.spawnSync([plainBinary, "check"], {
        cwd: fx.root,
        env: {},
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
      });
      expect(plainRun.exitedDueToTimeout).toBe(false);
      expect(plainRun.exitCode).toBe(3);
      const plainText = `${plainRun.stdout.toString()}\n${plainRun.stderr.toString()}`;
      expect(plainText).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
      expectUnconfiguredRepairSequence(plainText, fx.anchorPath);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("non-darwin platform refuses credentials.unconfigured without macOS sudo steps", async () => {
    const fx = createTrustAnchorFixture("ac27-linux-platform-");
    try {
      const ran = await runTrustAnchorFixtureCli(fx, ["check", "--json"], {
        platform: "linux",
      });
      expectUnconfiguredRefusal(ran);
      if (ran.kind === "envelope") {
        const serialized = JSON.stringify(ran.envelope);
        expect(serialized).toContain("repair-custody");
        expect(serialized).not.toContain("sudo");
      }
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("each trust anchor guard fails alone while valid baseline passes", async () => {
    const fx = createTrustAnchorFixture("ac27-guards-");
    try {
      const baseline = await runTrustAnchorFixtureCli(fx, ["check", "--json"]);
      expect(baseline).toMatchObject({ kind: "envelope", exitCode: 0 });

      const symlinkAnchor = join(fx.anchorParentDir, "symlink-anchor.json");
      symlinkSync(fx.anchorPath, symlinkAnchor);
      const symlinkRun = await runTrustAnchorFixtureCli(
        fx,
        ["check", "--json"],
        { anchorPath: symlinkAnchor },
      );
      expectUnconfiguredRefusal(symlinkRun);

      const realParent = join(fx.root, "real-anchor-parent");
      mkdirSync(realParent, { recursive: true, mode: 0o755 });
      const realAnchor = join(realParent, "trust-anchor.json");
      writeTrustAnchorFile(realAnchor, {
        kind: "local-macos",
        policyPath: fx.policyPath,
        stateRoot: fx.stateRoot,
      });
      const linkedParent = join(fx.chainTop, "linked-anchor-parent");
      symlinkSync(realParent, linkedParent);
      const symlinkParentRun = await runTrustAnchorFixtureCli(
        fx,
        ["check", "--json"],
        {
          anchorPath: join(linkedParent, "trust-anchor.json"),
          ownerUidForPath: makeCombinedRootOwnership(fx.chainTop, [
            join(linkedParent, "trust-anchor.json"),
            fx.policyPath,
          ]),
        },
      );
      expectUnconfiguredRefusal(symlinkParentRun);

      chmodSync(fx.anchorParentDir, 0o775);
      const groupWritableParent = await runTrustAnchorFixtureCli(fx, [
        "check",
        "--json",
      ]);
      expectUnconfiguredRefusal(groupWritableParent);
      chmodSync(fx.anchorParentDir, 0o755);

      const nonRootAnchor = await runTrustAnchorFixtureCli(
        fx,
        ["check", "--json"],
        {
          ownerUidForPath: makeCombinedRootOwnership(
            fx.chainTop,
            [fx.anchorPath, fx.policyPath],
            new Map([[fx.anchorPath, 501]]),
          ),
        },
      );
      expectUnconfiguredRefusal(nonRootAnchor);

      chmodSync(fx.anchorPath, 0o664);
      const mode0664 = await runTrustAnchorFixtureCli(fx, ["check", "--json"]);
      expectUnconfiguredRefusal(mode0664);
      chmodSync(fx.anchorPath, 0o644);

      const validBase = JSON.stringify({
        kind: "local-macos",
        policyPath: fx.policyPath,
        stateRoot: fx.stateRoot,
      });
      const exactPad = " ".repeat(
        64 * 1024 - Buffer.byteLength(validBase, "utf8"),
      );
      writeTrustAnchorFile(fx.anchorPath, `${validBase}${exactPad}`, 0o644);
      const exact64KiB = await runTrustAnchorFixtureCli(fx, [
        "check",
        "--json",
      ]);
      expect(exact64KiB).toMatchObject({ kind: "envelope", exitCode: 0 });

      writeTrustAnchorFile(fx.anchorPath, `${validBase}${exactPad} `, 0o644);
      const over64KiB = await runTrustAnchorFixtureCli(fx, ["check", "--json"]);
      expectUnconfiguredRefusal(over64KiB);

      writeTrustAnchorFile(fx.anchorPath, {
        kind: "local-macos",
        policyPath: fx.policyPath,
        stateRoot: fx.stateRoot,
        unexpectedKey: true,
      });
      const unknownKey = await runTrustAnchorFixtureCli(fx, [
        "check",
        "--json",
      ]);
      expectUnconfiguredRefusal(unknownKey);

      writeTrustAnchorFile(fx.anchorPath, {
        policyPath: fx.policyPath,
        stateRoot: fx.stateRoot,
      });
      const missingKind = await runTrustAnchorFixtureCli(fx, [
        "check",
        "--json",
      ]);
      expectUnconfiguredRefusal(missingKind);

      writeTrustAnchorFile(fx.anchorPath, {
        kind: "remote-linux",
        policyPath: fx.policyPath,
        stateRoot: fx.stateRoot,
      });
      const wrongKind = await runTrustAnchorFixtureCli(fx, ["check", "--json"]);
      expectUnconfiguredRefusal(wrongKind);

      writeTrustAnchorFile(fx.anchorPath, {
        kind: "local-macos",
        policyPath: fx.policyPath,
        stateRoot: fx.stateRoot,
        policySha256: "not-a-sha256",
      });
      const badDigest = await runTrustAnchorFixtureCli(fx, ["check", "--json"]);
      expectUnconfiguredRefusal(badDigest);

      const movedDir = join(fx.chainTop, "renamed-parent");
      renameSync(fx.anchorParentDir, movedDir);
      const missingMoved = await runTrustAnchorFixtureCli(fx, [
        "check",
        "--json",
      ]);
      expectUnconfiguredRefusal(missingMoved);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("CLI-level policySha256 passes on match and refuses DOMAIN_CREDENTIALS_POLICY_INVALID with zero adapter calls on 1-byte tamper", async () => {
    const fx = createTrustAnchorFixture("ac27-policy-digest-", {
      includePolicySha256: true,
    });
    try {
      const matching = await runTrustAnchorFixtureCli(fx, ["check", "--json"]);
      expect(matching).toMatchObject({ kind: "envelope", exitCode: 0 });

      writeFileSync(fx.policyPath, `${fx.policyText} `, { mode: 0o600 });
      chmodSync(fx.policyPath, 0o600);

      let adapterCalls = 0;
      const tampered = await runTrustAnchorFixtureCli(fx, ["check", "--json"], {
        onInMemoryRead: () => {
          adapterCalls += 1;
        },
      });
      expect(tampered).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          },
        },
      });
      expect(adapterCalls).toBe(0);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("property check: every non-allowlisted file mode and invalid JSON shape is refused by readTrustAnchor", () => {
    const fx = createTrustAnchorFixture("ac27-property-");
    try {
      const anchorPath = requireAbsolutePath(fx.anchorPath, "trustAnchorPath");
      const host = {
        ownerUidForPath: fx.ownerUidForPath,
        chainTop: requireAbsolutePath(fx.chainTop, "chainTop"),
        platform: "darwin" as const,
      };

      for (const allowedMode of [0o444, 0o644]) {
        chmodSync(fx.anchorPath, allowedMode);
        const ok = readTrustAnchor(anchorPath, host);
        expect(ok.ok).toBe(true);
      }

      const invalidModes = generateInvalidTrustAnchorModes();
      expect(invalidModes.length).toBeGreaterThan(20);
      for (const mode of invalidModes) {
        chmodSync(fx.anchorPath, mode);
        const refused = readTrustAnchor(anchorPath, host);
        expect(refused).toEqual({ ok: false, reason: "anchor-unreadable" });
      }
      chmodSync(fx.anchorPath, 0o644);

      const invalidShapes = generateInvalidTrustAnchorShapes(
        fx.policyPath,
        fx.stateRoot,
      );
      for (const shape of invalidShapes) {
        writeTrustAnchorFile(fx.anchorPath, shape, 0o644);
        const refused = readTrustAnchor(anchorPath, host);
        expect(refused).toEqual({ ok: false, reason: "anchor-invalid" });
      }
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("static check: release build pins /, uid 0, process.platform, and releaseTrustAnchorPath; src/**/*.ts has zero my-agent-dojo", () => {
    const releaseSource = readFileSync(
      join(repoRoot, "src/builds/release.ts"),
      "utf8",
    );
    const hostSeamSource = readFileSync(
      join(repoRoot, "src/shared/host-seam.ts"),
      "utf8",
    );
    const rootChainSource = readFileSync(
      join(repoRoot, "src/policy/root-chain.ts"),
      "utf8",
    );

    expect(releaseSource).toContain("releaseTrustAnchorPath()");
    expect(releaseSource).toContain("buildHostSeam()");
    expect(releaseSource).not.toContain("BUILD_");
    expect(hostSeamSource).toContain('requireAbsolutePath("/", "chainTop")');
    expect(hostSeamSource).toContain("platform: process.platform");
    expect(rootChainSource).toContain("!== 0");

    expect(releaseTrustAnchorPath().value).toBe(
      join("/", "private", "etc", "agent-credentials", "trust-anchor.json"),
    );

    const srcFiles = collectTsFiles(join(repoRoot, "src"));
    expect(srcFiles.length).toBeGreaterThan(0);
    const forbiddenNeedle = ["my", "agent", "dojo"].join("-");
    for (const file of srcFiles) {
      const content = readFileSync(file, "utf8");
      expect(content.includes(forbiddenNeedle)).toBe(false);
    }
  });

  test("compiled release binary exits 0 on --help and refuses credentials.unconfigured on check --json", () => {
    const fx = createTrustAnchorFixture("ac27-compiled-release-", {
      skipAnchorWrite: true,
    });
    try {
      const binaryPath = join(fx.root, "credentials-release");
      const compile = Bun.spawnSync(
        [
          process.execPath,
          "build",
          "--compile",
          "--no-compile-autoload-bunfig",
          "--no-compile-autoload-dotenv",
          join(repoRoot, "src/builds/release.ts"),
          "--outfile",
          binaryPath,
        ],
        { cwd: fx.root, stdout: "pipe", stderr: "pipe", timeout: 30_000 },
      );
      expect(compile.exitedDueToTimeout).toBe(false);
      expect(compile.exitCode).toBe(0);

      for (const helpArgs of [[], ["--help"]]) {
        const help = Bun.spawnSync([binaryPath, ...helpArgs], {
          cwd: fx.root,
          env: {},
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        });
        expect(help.exitedDueToTimeout).toBe(false);
        expect(help.exitCode).toBe(0);
        expect(help.stdout.toString()).toContain("check");
        expect(help.stdout.toString()).toContain("exec");
        expect(help.stdout.toString()).toContain("pending");
      }
      expectCompiledReleaseMetadata(binaryPath, fx.root, version);

      if (!existsSync(releaseTrustAnchorPath().value)) {
        const check = Bun.spawnSync([binaryPath, "check", "--json"], {
          cwd: fx.root,
          env: {},
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        });
        expect(check.exitedDueToTimeout).toBe(false);
        expect(check.exitCode).toBe(3);
        const checkOut = check.stdout.toString();
        expect(checkOut).toContain("credentials.unconfigured");
        expect(checkOut).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
        if (process.platform === "darwin") {
          expectUnconfiguredRepairJson(
            checkOut,
            releaseTrustAnchorPath().value,
          );
        }
      }
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });
});
