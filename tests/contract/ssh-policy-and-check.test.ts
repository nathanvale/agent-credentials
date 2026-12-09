import { afterEach, describe, expect, test } from "bun:test";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  buildTrustAnchorRun,
  checkJsonOption,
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
    scope: "test-vault",
    reference: tokenReference,
    program: sshPath,
    args: ["-V"],
    cwd,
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
    expect(await readinessOf(ready, "mini-ssh")).toEqual({
      label: "mini-ssh",
      scope: "test-vault",
      adapter: "in-memory-test",
      readiness: "ready",
    });
    expect(await readinessOf(ready, "bearer-token")).toEqual({
      label: "bearer-token",
      scope: "test-vault",
      adapter: "in-memory-test",
      readiness: "missing",
    });
    expect(await causeOf(ready, ["check", "--label", "absent-label"])).toBe(
      "DOMAIN_CREDENTIALS_UNAPPROVED",
    );
    expect(await causeOf(ready, ["check", "--label", "not a label"])).toBe(
      "DOMAIN_CREDENTIALS_UNAPPROVED",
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
    expect(await readinessOf(unlaunchable, "mini-ssh")).toEqual({
      label: "mini-ssh",
      scope: "test-vault",
      adapter: "in-memory-test",
      readiness: "unavailable",
    });
    expect(unlaunchable.readCount()).toBe(0);

    const goneFolder = makeFixture();
    rmSync(goneFolder.workDir, { recursive: true, force: true });
    writeFileSync(goneFolder.workDir, "not a folder\n");
    const goneRan = await goneFolder.run(["check", "--label", "mini-ssh"]);
    expect(goneRan.kind).toBe("envelope");
    expect(goneFolder.readCount()).toBe(0);
  });

  test("checkJsonOption and the refusal routes read --json only before the -- separator", async () => {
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
    expect(plainUnconfigured.stdout).toContain("repair-custody");
    expect(isJsonEnvelope(plainUnconfigured.stdout)).toBe(false);
    const jsonUnconfigured = await captureReleaseCli(
      sshBeforeSeparator,
      fixture.host,
      missingAnchor,
    );
    expect(jsonUnconfigured.exitCode).toBe(3);
    expect(isJsonEnvelope(jsonUnconfigured.stdout)).toBe(true);
    expect(jsonUnconfigured.stdout).toContain("credentials.unconfigured");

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
    expect(plainBroker.stdout).toContain("repair-custody");
    expect(isJsonEnvelope(plainBroker.stdout)).toBe(false);
    const jsonBroker = await captureReleaseCli(
      sshBeforeSeparator,
      broker.host,
      brokerAnchor,
    );
    expect(isJsonEnvelope(jsonBroker.stdout)).toBe(true);
    expect(jsonBroker.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");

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
    expect(plainLocal.stdout).toContain(
      "No SSH access rule approves this label.",
    );
    expect(isJsonEnvelope(plainLocal.stdout)).toBe(false);
    const jsonLocal = await captureReleaseCli(
      unapprovedBefore,
      anchored.host,
      anchoredOptions,
    );
    expect(isJsonEnvelope(jsonLocal.stdout)).toBe(true);
    expect(jsonLocal.stdout).toContain("DOMAIN_CREDENTIALS_UNAPPROVED");
    expect(anchored.readCount()).toBe(0);
  });

  test("a compiled-style start with a non-empty environment emits JSON only when --json precedes --", () => {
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
    expect(isJsonEnvelope(before.stdout)).toBe(true);
    expect(before.stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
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
