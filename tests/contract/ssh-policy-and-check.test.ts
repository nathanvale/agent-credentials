import { afterEach, describe, expect, test } from "bun:test";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runBrokerRequest } from "../../src/builds/broker.ts";
import {
  buildTrustAnchorRun,
  checkJsonOption,
  checkSshCommand,
} from "../../src/builds/launch-shim.ts";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
} from "../support/broker-fixtures.ts";
import {
  makeRecordingProgramsAddon,
  makeSshCheckFixture,
} from "../support/ssh-check-fixtures.ts";
import { generateEd25519Pair } from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "..", "..");
const sshPath = join("/", "usr", "bin", "ssh");
const tokenReference = "memory://test-vault/token";
const sshAfterSeparator = [
  "ssh",
  "--label",
  "mini-ssh",
  "--",
  "mini-check",
  "--json",
];
const sshBeforeSeparator = [
  "ssh",
  "--json",
  "--label",
  "mini-ssh",
  "--",
  "mini-check",
];
const cleanupDirs: string[] = [];

afterEach(() => {
  for (const dir of cleanupDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeFixture(
  overrides: Parameters<typeof makeSshCheckFixture>[1] = {},
) {
  const fixture = makeSshCheckFixture(testFolder("ssh-check-"), overrides);
  cleanupDirs.push(fixture.rootDir);
  return fixture;
}

function bearerRule(label: string, cwd: string): Record<string, unknown> {
  return {
    label,
    name: "Bearer fixture rule",
    program: sshPath,
    args: ["-V"],
    cwd,
    secrets: [{ scope: "test-vault", reference: tokenReference }],
  };
}

async function readinessOf(
  fixture: ReturnType<typeof makeFixture>,
  label: string,
): Promise<unknown> {
  const ran = await fixture.run(["check", "--label", label]);
  if (ran.kind !== "envelope") throw new Error("Expected an envelope.");
  expect(ran.exitCode).toBe(0);
  expect(ran.envelope.result.causeCode).toBe("SUCCESS_UNCHANGED");
  return ran.envelope.result.data;
}

async function causeOf(
  fixture: ReturnType<typeof makeFixture>,
  argv: readonly string[],
): Promise<string> {
  const ran = await fixture.run(argv);
  if (ran.kind !== "envelope") throw new Error("Expected an envelope.");
  return ran.envelope.result.causeCode;
}

function isJsonEnvelope(text: string): boolean {
  try {
    const parsed: unknown = JSON.parse(text);
    return typeof parsed === "object" && parsed !== null;
  } catch {
    return false;
  }
}

describe("spec 5 check 1: SSH access rule policy, check --label, and --json scanning", () => {
  test("policy accepts a valid SSH access rule and rejects each invalid brand, unknown key, and cross-list duplicate label as DOMAIN_CREDENTIALS_POLICY_INVALID", async () => {
    const valid = makeFixture();
    expect(await causeOf(valid, ["check"])).toBe("SUCCESS_UNCHANGED");
    expect(
      await causeOf(makeFixture({ sshRule: { port: undefined } }), ["check"]),
    ).toBe("SUCCESS_UNCHANGED");

    const shortBlob = Buffer.alloc(20, 7).toString("base64");
    const invalidRules: readonly (readonly [
      string,
      Record<string, unknown>,
    ])[] = [
      ["relative sshPath", { sshPath: "usr/bin/ssh" }],
      [
        "sshPath outside the Root chain",
        { sshPath: join(valid.workDir, "ssh") },
      ],
      ["sshPath folder", { sshPath: join("/", "usr", "bin") }],
      ["non-Ed25519 hostKey", { hostKey: `ssh-rsa ${shortBlob}` }],
      ["short hostKey blob", { hostKey: `ssh-ed25519 ${shortBlob}` }],
      [
        "hostKey with comment",
        { hostKey: `${generateEd25519Pair().hostKey.value} host` },
      ],
      ["port zero", { port: 0 }],
      ["port above range", { port: 65_536 }],
      ["port string", { port: "22" }],
      ["port fraction", { port: 22.5 }],
      ["user option", { user: "-oProxyCommand=id" }],
      ["user whitespace", { user: "agent smith" }],
      ["user empty", { user: "" }],
      ["host option", { host: "-oProxyCommand=id" }],
      ["host with user", { host: "root@127.0.0.1" }],
      ["host whitespace", { host: "127.0.0.1 evil" }],
      ["timeoutMs below range", { timeoutMs: 999 }],
      ["timeoutMs above range", { timeoutMs: 3_600_001 }],
      ["timeoutMs string", { timeoutMs: "15000" }],
      ["unknown key", { knownHostsPath: join(valid.workDir, "kh") }],
    ];
    const outcomes: [string, boolean, string][] = [];
    for (const [name, sshRule] of invalidRules) {
      const fixture = makeFixture({ sshRule });
      outcomes.push([
        name,
        readCredentialPolicy(fixture.policyPath, fixture.adapters, fixture.host)
          .ok,
        await causeOf(fixture, ["check", "--label", "mini-ssh"]),
      ]);
    }
    expect(outcomes).toEqual(
      invalidRules.map(([name]) => [
        name,
        false,
        "DOMAIN_CREDENTIALS_POLICY_INVALID",
      ]),
    );

    const duplicate = makeFixture({
      rules: [bearerRule("mini-ssh", valid.workDir)],
    });
    expect(
      readCredentialPolicy(
        duplicate.policyPath,
        duplicate.adapters,
        duplicate.host,
      ).ok,
    ).toBe(false);
    for (const argv of [
      ["check"],
      ["check", "--label", "mini-ssh"],
      sshAfterSeparator,
    ]) {
      expect(await causeOf(duplicate, argv)).toBe(
        "DOMAIN_CREDENTIALS_POLICY_INVALID",
      );
    }
    expect(duplicate.readCount()).toBe(0);
  });

  test("check --label reports ready, missing, and unavailable for an SSH access rule with zero secret reads, keeps bearer parity, and refuses an unapproved label", async () => {
    const ready = makeFixture({
      rules: [bearerRule("bearer-token", testFolder("ssh-check-bearer-"))],
    });
    expect(await readinessOf(ready, "mini-ssh")).toMatchObject({
      label: "mini-ssh",
      scope: "test-vault",
      adapter: "in-memory-test",
      readiness: "ready",
      readableCount: 1,
      totalCount: 1,
      summary: "all 1 key readable",
    });
    expect(await readinessOf(ready, "bearer-token")).toMatchObject({
      label: "bearer-token",
      scope: "test-vault",
      adapter: "in-memory-test",
      readiness: "missing",
      readableCount: 0,
      totalCount: 1,
    });
    expect(await causeOf(ready, ["check", "--label", "absent-label"])).toBe(
      "DOMAIN_CREDENTIALS_UNAPPROVED",
    );
    expect(await causeOf(ready, ["check", "--label", "not a label"])).toBe(
      "USAGE_CREDENTIALS_INVALID_LABEL",
    );
    expect(ready.readCount()).toBe(0);

    const missing = makeFixture({ secrets: {} });
    expect(await readinessOf(missing, "mini-ssh")).toMatchObject({
      label: "mini-ssh",
      readiness: "missing",
    });
    expect(missing.readCount()).toBe(0);

    const executable = makeFixture({ plantSshBinary: 0o755 });
    expect(await readinessOf(executable, "mini-ssh")).toMatchObject({
      readiness: "ready",
    });
    const unlaunchable = makeFixture({ plantSshBinary: 0o644 });
    expect(await readinessOf(unlaunchable, "mini-ssh")).toMatchObject({
      label: "mini-ssh",
      scope: "test-vault",
      adapter: "in-memory-test",
      readiness: "unavailable",
      readableCount: 0,
      totalCount: 1,
    });
    expect(unlaunchable.readCount()).toBe(0);

    const goneFolder = makeFixture();
    rmSync(goneFolder.workDir, { recursive: true, force: true });
    writeFileSync(goneFolder.workDir, "not a folder\n");
    expect(await causeOf(goneFolder, ["check", "--label", "mini-ssh"])).toBe(
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
    );
    expect(goneFolder.readCount()).toBe(0);
  });

  test("checkSshCommand is true only when the routed subcommand after valid kernel global switches before -- is ssh", () => {
    expect(checkSshCommand(sshAfterSeparator)).toBe(true);
    expect(checkSshCommand(sshBeforeSeparator)).toBe(true);
    expect(checkSshCommand(["--json", "ssh", "--label", "mini-ssh"])).toBe(
      true,
    );
    expect(
      checkSshCommand(["--deadline-ms", "10000", "ssh", "--label", "mini-ssh"]),
    ).toBe(true);
    expect(
      checkSshCommand(["--deadline-ms=10000", "ssh", "--label", "mini-ssh"]),
    ).toBe(true);
    expect(checkSshCommand(["--json=true", "ssh", "--label", "mini-ssh"])).toBe(
      true,
    );
    expect(checkSshCommand(["--json=true", "--", "ssh"])).toBe(false);
    expect(checkSshCommand(["ssh"])).toBe(true);
    expect(checkSshCommand([])).toBe(false);
    expect(checkSshCommand(["check", "--label", "ssh"])).toBe(false);
    expect(checkSshCommand(["exec", "ssh"])).toBe(false);
    expect(checkSshCommand(["--", "ssh"])).toBe(false);
    expect(checkSshCommand(["--json", "--", "ssh"])).toBe(false);
    expect(checkSshCommand(["--deadline-ms", "10000", "--", "ssh"])).toBe(
      false,
    );
    expect(checkSshCommand(["--deadline-ms", "--", "ssh"])).toBe(false);
    expect(checkSshCommand(["--deadline-ms", "ssh"])).toBe(false);
    expect(checkSshCommand(["--unknown", "ssh"])).toBe(false);
    expect(checkSshCommand(["--label", "ssh", "exec"])).toBe(false);
    expect(checkSshCommand(["sshd"])).toBe(false);
  });

  test("checkJsonOption and the refusal routes read --json only before the -- separator, and every credentials ssh refusal before the spawn writes stderr only", async () => {
    expect(checkJsonOption(sshBeforeSeparator)).toBe(true);
    expect(checkJsonOption(["check", "--json"])).toBe(true);
    expect(checkJsonOption(sshAfterSeparator)).toBe(false);
    expect(checkJsonOption(["--", "--json"])).toBe(false);
    expect(checkJsonOption(["ssh", "--json=1", "--jsonl"])).toBe(false);
    expect(checkJsonOption([])).toBe(false);

    const fixture = makeFixture();
    const refuse = () =>
      ({
        ok: false,
        reason: "anchor-unreadable",
        anchorPath: fixture.trustAnchorPath,
      }) as const;
    expect(
      buildTrustAnchorRun(sshAfterSeparator, refuse, fixture.host).argv,
    ).toEqual(["unconfigured"]);
    expect(
      buildTrustAnchorRun(sshBeforeSeparator, refuse, fixture.host).argv,
    ).toEqual(["unconfigured", "--json"]);

    const missingAnchor = { trustAnchorPath: fixture.trustAnchorPath };
    const plainUnconfigured = await captureReleaseCli(
      sshAfterSeparator,
      fixture.host,
      missingAnchor,
    );
    expect(plainUnconfigured.exitCode).toBe(3);
    expect(plainUnconfigured.stdout).toBe("");
    expect(plainUnconfigured.stderr).toContain("repair-custody");
    expect(isJsonEnvelope(plainUnconfigured.stderr)).toBe(false);
    const jsonUnconfigured = await captureReleaseCli(
      sshBeforeSeparator,
      fixture.host,
      missingAnchor,
    );
    expect(jsonUnconfigured.exitCode).toBe(3);
    expect(jsonUnconfigured.stdout).toBe("");
    expect(isJsonEnvelope(jsonUnconfigured.stderr)).toBe(true);
    expect(jsonUnconfigured.stderr).toContain("credentials.unconfigured");
    const otherRoute = await captureReleaseCli(
      ["check", "--json"],
      fixture.host,
      missingAnchor,
    );
    expect(otherRoute.exitCode).toBe(3);
    expect(isJsonEnvelope(otherRoute.stdout)).toBe(true);
    expect(otherRoute.stderr).toBe("");

    const broker = createBrokerTestFixture("ac44-json-scan-");
    cleanupDirs.push(broker.root);
    const brokerAnchor = {
      trustAnchorPath: requireAbsolutePath(
        broker.trustAnchorPath,
        "trustAnchorPath",
      ),
    };
    const plainBroker = await captureReleaseCli(
      sshAfterSeparator,
      broker.host,
      brokerAnchor,
    );
    expect(plainBroker.exitCode).toBe(3);
    expect(plainBroker.stdout).toBe("");
    expect(plainBroker.stderr).toContain("repair-custody");
    expect(isJsonEnvelope(plainBroker.stderr)).toBe(false);
    const jsonBroker = await captureReleaseCli(
      sshBeforeSeparator,
      broker.host,
      brokerAnchor,
    );
    expect(jsonBroker.stdout).toBe("");
    expect(isJsonEnvelope(jsonBroker.stderr)).toBe(true);
    expect(jsonBroker.stderr).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");

    const anchored = makeFixture({ trustAnchor: true });
    const anchoredOptions = {
      trustAnchorPath: anchored.trustAnchorPath,
      adapters: anchored.adapters,
    };
    const unapprovedAfter = [
      "ssh",
      "--label",
      "absent-label",
      "--",
      "mini-check",
      "--json",
    ];
    const unapprovedBefore = [
      "ssh",
      "--json",
      "--label",
      "absent-label",
      "--",
      "mini-check",
    ];
    const plainLocal = await captureReleaseCli(
      unapprovedAfter,
      anchored.host,
      anchoredOptions,
    );
    expect(plainLocal.exitCode).toBe(3);
    expect(plainLocal.stdout).toBe("");
    expect(plainLocal.stderr).toContain(
      "No SSH access rule approves this label.",
    );
    expect(isJsonEnvelope(plainLocal.stderr)).toBe(false);
    const jsonLocal = await captureReleaseCli(
      unapprovedBefore,
      anchored.host,
      anchoredOptions,
    );
    expect(jsonLocal.stdout).toBe("");
    expect(isJsonEnvelope(jsonLocal.stderr)).toBe(true);
    expect(jsonLocal.stderr).toContain("DOMAIN_CREDENTIALS_UNAPPROVED");
    expect(anchored.readCount()).toBe(0);
  });

  test("the broker request route refuses credentials ssh on stderr only, as JSON only when --json precedes --, and keeps other refusals on stdout", async () => {
    const fixture = makeFixture();
    const after = await runBrokerRequest(fixture.cli, [
      "ssh",
      "--label",
      "absent-label",
      "--",
      "mini-check",
      "--json",
    ]);
    expect(after.exitCode).toBe(3);
    expect(after.stdout).toBe("");
    expect(after.stderr).toContain("No SSH access rule approves this label.");
    expect(isJsonEnvelope(after.stderr)).toBe(false);

    const before = await runBrokerRequest(fixture.cli, [
      "ssh",
      "--json",
      "--label",
      "absent-label",
      "--",
      "mini-check",
    ]);
    expect(before.exitCode).toBe(3);
    expect(before.stdout).toBe("");
    expect(isJsonEnvelope(before.stderr)).toBe(true);
    expect(before.stderr).toContain("DOMAIN_CREDENTIALS_UNAPPROVED");
    expect(fixture.readCount()).toBe(0);

    const check = await runBrokerRequest(fixture.cli, [
      "check",
      "--label",
      "absent-label",
    ]);
    expect(check.exitCode).not.toBe(0);
    expect(check.stdout).not.toBe("");
    expect(check.stderr).toBe("");
  });

  test("a compiled-style start with a non-empty environment refuses credentials ssh on stderr only, as JSON only when --json precedes --", () => {
    const scratch = testFolder("ssh-json-env-");
    cleanupDirs.push(scratch);
    const scriptPath = join(scratch, "start.ts");
    writeFileSync(
      scriptPath,
      [
        `import { runBuildProcess } from ${JSON.stringify(join(repoRoot, "src/builds/launch-shim.ts"))};`,
        "await runBuildProcess(() => Promise.reject(new Error('The build must not run.')));",
      ].join("\n"),
    );
    const start = (argv: readonly string[]) => {
      const ran = Bun.spawnSync(
        [process.execPath, "run", scriptPath, ...argv],
        {
          cwd: scratch,
          env: { AC_44_PLANTED: "1" },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 20_000,
          killSignal: "SIGKILL",
        },
      );
      return {
        exitCode: ran.exitCode,
        stdout: ran.stdout.toString(),
        stderr: ran.stderr.toString(),
      };
    };

    const after = start(sshAfterSeparator);
    expect(after.exitCode).toBe(3);
    expect(after.stdout).toBe("");
    expect(after.stderr).toContain("launch shim");

    const before = start(sshBeforeSeparator);
    expect(before.exitCode).toBe(3);
    expect(before.stdout).toBe("");
    expect(isJsonEnvelope(before.stderr)).toBe(true);
    expect(before.stderr).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");

    const otherRoute = start(["check", "--json"]);
    expect(otherRoute.exitCode).toBe(3);
    expect(isJsonEnvelope(otherRoute.stdout)).toBe(true);
    expect(otherRoute.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
  });

  test("the happy path hands --json after -- to the remote command verbatim with one secret read", async () => {
    const seen: string[][] = [];
    const fixture = makeFixture({
      programsAddon: makeRecordingProgramsAddon(seen),
    });
    const ran = await fixture.run(sshAfterSeparator);
    expect(ran).toMatchObject({
      kind: "envelope",
      exitCode: 0,
      envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
    });
    expect(seen.map((args) => args.slice(-4))).toEqual([
      ["--", "agent@127.0.0.1", "mini-check", "--json"],
    ]);
    expect(seen[0]?.filter((arg) => arg === "--json")).toEqual(["--json"]);
    expect(fixture.readCount()).toBe(1);
  });
});
