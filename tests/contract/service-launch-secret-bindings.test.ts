import { describe, expect, test } from "bun:test";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { buildKeychainAdapter } from "../../src/adapters/keychain-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
  writeExecutableWithSha256,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { launchPlanField } from "../support/launch-plan-fixtures.ts";
import {
  frontDeliveryVariable,
  frontLabel,
  serviceRuleOf,
} from "../support/service-front-fixtures.ts";
import {
  buildServiceFrontDouble,
  setupServiceLaunchWorkspace,
  startedServiceLaunches,
} from "../support/service-launch-fixtures.ts";

async function runThreeKeyOpServiceLaunchFailure() {
  const workspace = setupServiceLaunchWorkspace();
  try {
    const opVaultId = makeFixtureId("a");
    const opItem1 = makeFixtureId("b");
    const opItem2 = makeFixtureId("c");
    const opItem3 = makeFixtureId("d");
    const ref1 = makeFixtureOpReference("a", "b", "credential");
    const ref2 = makeFixtureOpReference("a", "c", "credential");
    const ref3 = makeFixtureOpReference("a", "d", "credential");
    const secret1 = "CANARY_SERVICE_SECRET_ONE";
    const tokenPath = join(workspace.root, "sa-token");
    writeFileSync(tokenPath, "ops_fixture_token\n", { mode: 0o600 });
    const recordFile = join(workspace.root, "op-service-record.jsonl");
    const opDouble = writeExecutableWithSha256(
      join(workspace.root, "op-service-double.ts"),
      `#!${process.execPath}
import { appendFileSync } from "node:fs";
const argv = process.argv.slice(2);
appendFileSync(${JSON.stringify(recordFile)}, JSON.stringify(argv) + "\\n");
if (argv[0] === "read") {
  const ref = argv[argv.length - 1] ?? "";
  if (ref.includes(${JSON.stringify(opItem2)})) {
    process.stderr.write('"item" isn\\'t an item in the vault.\\n');
    process.exit(1);
  }
  process.stdout.write(${JSON.stringify(secret1)});
  process.exit(0);
}
process.exit(0);
`,
    );
    const label = String(workspace.serviceRule.label);
    const policyPath = writePolicyFile(
      join(workspace.root, "policy"),
      "policy.json",
      {
        scopes: {
          "op-scope": {
            adapter: "service-account",
            vaultId: opVaultId,
            tokenSource: { kind: "host-secret-file", path: tokenPath },
          },
        },
        serviceRules: [
          {
            ...workspace.serviceRule,
            secrets: [
              {
                scope: "op-scope",
                reference: ref1,
                delivery: { kind: "env", variable: "FIRST_SERVICE_KEY" },
              },
              {
                scope: "op-scope",
                reference: ref2,
                delivery: { kind: "env", variable: "SECOND_SERVICE_KEY" },
              },
              {
                scope: "op-scope",
                reference: ref3,
                delivery: { kind: "env", variable: "THIRD_SERVICE_KEY" },
              },
            ],
          },
        ],
      },
    );
    const front = buildServiceFrontDouble([
      { kind: "failed", cause: "secret-missing" },
    ]);
    const built = testBuild({
      policyPath,
      stateRoot: workspace.stateRoot,
      opPath: opDouble.path,
      opSha256: opDouble.sha256,
      userHome: join(workspace.root, "home"),
      ...rootChainHostForPolicy(policyPath, {
        overrides: new Map([
          [workspace.workingFolder, 0],
          [tokenPath, 0],
          [opDouble.path, 0],
        ]),
      }),
      uid: 0,
      serviceFront: front.seam,
      serviceFolders: {
        log: requireAbsolutePath(workspace.logFolder, "log"),
        run: requireAbsolutePath(workspace.runFolder, "run"),
      },
    });
    const ran = await runInProcess(
      built.contract,
      built.setup,
    )(["service", "launch", "--label", label, "--json"]);
    return {
      ran,
      frontHanded: front.handed,
      startedCount: startedServiceLaunches(workspace.stateRoot).length,
      recordsText: await Bun.file(recordFile).text(),
      opVaultId,
      opItem1,
      opItem2,
      opItem3,
      ref1,
      ref2,
      ref3,
      secret1,
    };
  } finally {
    rmSync(workspace.root, { recursive: true, force: true });
  }
}

describe("service launch multi-secret key failure and read limit", () => {
  test("negative control: service launch stops reading at key 2 of 3 and never requests key 3", async () => {
    const outcome = await runThreeKeyOpServiceLaunchFailure();
    expect(outcome.recordsText).toContain(outcome.ref1);
    expect(outcome.recordsText).toContain(outcome.ref2);
    expect(outcome.recordsText).not.toContain(outcome.ref3);
  });

  test("negative control: service launch sends the secret-missing refusal frame to the Service front and journals no started launch", async () => {
    const outcome = await runThreeKeyOpServiceLaunchFailure();
    expect(outcome.frontHanded).toEqual([
      [
        [
          launchPlanField.outcome,
          `01${Buffer.from("secret-missing").toString("hex")}`,
        ],
        [launchPlanField.end, "00000001"],
      ],
    ]);
    expect(outcome.startedCount).toBe(0);
  });

  test("negative control: service launch names 1-based position 2 and env delivery when key 2 of 3 is missing", async () => {
    const outcome = await runThreeKeyOpServiceLaunchFailure();
    expect(outcome.ran.kind).toBe("envelope");
    if (outcome.ran.kind !== "envelope") return;
    expect(outcome.ran.envelope.result.causeCode).toBe(
      "DOMAIN_CREDENTIALS_MISSING",
    );
    expect(outcome.ran.envelope.message).toContain("position 2");
    expect(outcome.ran.envelope.message).toContain("env SECOND_SERVICE_KEY");
    expect(outcome.ran.envelope.message).not.toContain("position 1");
  });

  test("negative control: service launch leaks zero 1Password IDs or secret values when key 2 of 3 fails", async () => {
    const outcome = await runThreeKeyOpServiceLaunchFailure();
    const serialized = JSON.stringify(outcome.ran);
    expect(serialized).not.toContain(outcome.opVaultId);
    expect(serialized).not.toContain(outcome.opItem1);
    expect(serialized).not.toContain(outcome.opItem2);
    expect(serialized).not.toContain(outcome.opItem3);
    expect(serialized).not.toContain(outcome.secret1);
  });

  test("negative control: service launch names 1-based position 1 and env delivery when key 1 of 2 is missing", async () => {
    const workspace = setupServiceLaunchWorkspace();
    try {
      const policyPath = workspace.writePolicy({
        serviceRules: [
          {
            ...workspace.serviceRule,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/missing-first",
                delivery: { kind: "env", variable: "FIRST_SERVICE_KEY" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/present-second",
                delivery: { kind: "env", variable: "SECOND_SERVICE_KEY" },
              },
            ],
          },
        ],
      });
      const front = buildServiceFrontDouble([
        { kind: "failed", cause: "secret-missing" },
      ]);
      const built = testBuild({
        policyPath,
        stateRoot: workspace.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: join(workspace.root, "home"),
        ...rootChainHostForPolicy(policyPath, {
          overrides: new Map([[workspace.workingFolder, 0]]),
        }),
        uid: 0,
        inMemorySecrets: new Map([["memory://mem-scope/present-second", "v2"]]),
        serviceFront: front.seam,
        serviceFolders: {
          log: requireAbsolutePath(workspace.logFolder, "log"),
          run: requireAbsolutePath(workspace.runFolder, "run"),
        },
      });
      const ran = await runInProcess(
        built.contract,
        built.setup,
      )([
        "service",
        "launch",
        "--label",
        String(workspace.serviceRule.label),
        "--json",
      ]);
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.envelope.result.causeCode).toBe("DOMAIN_CREDENTIALS_MISSING");
      expect(ran.envelope.message).toContain("position 1");
      expect(ran.envelope.message).toContain("env FIRST_SERVICE_KEY");
      expect(ran.envelope.message).not.toContain("position 2");
    } finally {
      rmSync(workspace.root, { recursive: true, force: true });
    }
  });

  test("service launch aborts when exceeding the 30-second total limit and sends a refusal frame", async () => {
    const workspace = setupServiceLaunchWorkspace();
    try {
      const multiRule = {
        ...workspace.serviceRule,
        secrets: [
          {
            scope: "mem-scope",
            reference: "memory://mem-scope/k1",
            delivery: { kind: "env", variable: "KEY_ONE" },
          },
          {
            scope: "mem-scope",
            reference: "memory://mem-scope/k2",
            delivery: { kind: "env", variable: "KEY_TWO" },
          },
        ],
      };
      const policyPath = workspace.writePolicy({ serviceRules: [multiRule] });
      let currentMs = 0;
      const front = buildServiceFrontDouble([
        { kind: "failed", cause: "secret-unavailable" },
      ]);
      const built = testBuild({
        policyPath,
        stateRoot: workspace.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: join(workspace.root, "home"),
        ...rootChainHostForPolicy(policyPath, {
          overrides: new Map([[workspace.workingFolder, 0]]),
        }),
        uid: 0,
        now: () => currentMs,
        inMemorySecrets: new Map([
          ["memory://mem-scope/k1", "value-1"],
          ["memory://mem-scope/k2", "value-2"],
        ]),
        onInMemoryRead: () => {
          currentMs += 31_000;
        },
        serviceFront: front.seam,
        serviceFolders: {
          log: requireAbsolutePath(workspace.logFolder, "log"),
          run: requireAbsolutePath(workspace.runFolder, "run"),
        },
      });
      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(["service", "launch", "--label", String(workspace.serviceRule.label)]);
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.envelope.result.causeCode).toBe(
        "DOMAIN_CREDENTIALS_UNAVAILABLE",
      );
      expect(ran.envelope.message).toContain("30-second");
      expect(ran.envelope.message).toContain("position 1");
      expect(front.handed).toEqual([
        [
          [
            launchPlanField.outcome,
            `01${Buffer.from("secret-unavailable").toString("hex")}`,
          ],
          [launchPlanField.end, "00000001"],
        ],
      ]);
    } finally {
      rmSync(workspace.root, { recursive: true, force: true });
    }
  });

  test("serviceRuleOf overrides secrets cleanly for the missing-secret Service front fixture", () => {
    const workspace = setupServiceLaunchWorkspace();
    try {
      const placement = {
        serverBin: join(workspace.root, "bin", "server"),
        workingFolder: workspace.workingFolder,
        reportPath: (label: string) =>
          join(workspace.root, "reports", `${label}.json`),
      };
      const policyPath = writePolicyFile(
        join(workspace.root, "policy"),
        "policy.json",
        {
          scopes: {
            "actest-scope": { adapter: "keychain", service: "actest.service" },
            "actest-memory": { adapter: "in-memory-test" },
          },
          rules: [],
          serviceRules: [
            serviceRuleOf(placement, frontLabel.starts),
            serviceRuleOf(placement, frontLabel.missingSecret, {
              secrets: [
                {
                  scope: "actest-memory",
                  reference: "memory://actest-memory/absent-key",
                  delivery: { kind: "env", variable: frontDeliveryVariable },
                },
              ],
            }),
          ],
        },
      );
      const adapters = new Map([
        ["in-memory-test" as const, buildInMemoryTestAdapter(new Map())],
        [
          "keychain" as const,
          buildKeychainAdapter({
            platform: "darwin",
            securityPath: requireAbsolutePath(
              join("/", "usr", "bin", "security"),
              "securityPath",
            ),
            userHome: requireAbsolutePath(
              join(workspace.root, "home"),
              "userHome",
            ),
          }),
        ],
      ]);
      const host = {
        uid: process.getuid?.() ?? 0,
        ...rootChainHostForPolicy(policyPath),
      };
      const loaded = readCredentialPolicy(
        requireAbsolutePath(policyPath, "policyPath"),
        adapters,
        {
          uid: host.uid,
          ownerUidForPath: host.ownerUidForPath,
          chainTop: requireAbsolutePath(host.chainTop, "chainTop"),
        },
      );
      expect(loaded.ok).toBe(true);
      if (!loaded.ok) return;
      const missingRule = loaded.policy.serviceRules.find(
        (rule) => rule.label.value === frontLabel.missingSecret,
      );
      expect(missingRule?.secrets.env[0]?.scope.value).toBe("actest-memory");
      expect(missingRule?.secrets.env[0]?.reference.value).toBe(
        "memory://actest-memory/absent-key",
      );
    } finally {
      rmSync(workspace.root, { recursive: true, force: true });
    }
  });
});
