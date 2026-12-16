import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import {
  fixtureTokenValue,
  type ServiceScopeWorkspace,
  serviceScopeLabel,
  serviceScopeName,
  setupServiceScopeWorkspace,
  systemKeychainScope,
} from "../support/service-scope-fixtures.ts";

const rootUid = 0;

async function withWorkspace(
  body: (workspace: ServiceScopeWorkspace) => Promise<void>,
): Promise<void> {
  const workspace = setupServiceScopeWorkspace();
  try {
    await body(workspace);
  } finally {
    rmSync(workspace.root, { recursive: true, force: true });
  }
}

function splitPolicy(workspace: ServiceScopeWorkspace): string {
  return workspace.writePolicy({
    scopes: {
      [serviceScopeName.service]: workspace.hostFileScope("service"),
      [serviceScopeName.agent]: workspace.hostFileScope("agent"),
    },
    rules: [workspace.accessRule(serviceScopeName.agent)],
    serviceRules: [workspace.serviceRule(serviceScopeName.service)],
  });
}

const nonRootUid = 501;

describe("a non-root caller never runs op for a service scope", () => {
  test("check --label on a Service rule reports needs-root for its key and runs op zero times", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: splitPolicy(workspace),
        uid: nonRootUid,
        argv: ["check", "--label", serviceScopeLabel.service],
      });
      expect(ran.result).toMatchObject({
        causeCode: "SUCCESS_UNCHANGED",
        data: {
          label: serviceScopeLabel.service,
          readiness: "needs-root",
          readableCount: 0,
          totalCount: 1,
          keys: [
            {
              position: 1,
              scope: serviceScopeName.service,
              readiness: "needs-root",
            },
          ],
        },
      });
      expect(workspace.opRecords()).toEqual([]);
    });
  });

  test("[positive control] the same caller-readable token on an Access rule's scope reads ready through op", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: splitPolicy(workspace),
        argv: ["check", "--label", serviceScopeLabel.access],
      });
      expect(ran.result).toMatchObject({
        causeCode: "SUCCESS_UNCHANGED",
        data: { readiness: "ready", readableCount: 1, totalCount: 1 },
      });
      expect(
        workspace
          .opRecords()
          .map((record) => record.env.OP_SERVICE_ACCOUNT_TOKEN),
      ).toEqual([fixtureTokenValue]);
    });
  });

  test("as root, check --label on the Service rule reads its key through op", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: splitPolicy(workspace),
        uid: rootUid,
        platform: "darwin",
        argv: ["check", "--label", serviceScopeLabel.service],
      });
      expect(ran.result).toMatchObject({
        data: { readiness: "ready", readableCount: 1 },
      });
      expect(workspace.opRecords()).toHaveLength(1);
    });
  });

  test("check of every scope reports needs-root for the service scope and still checks the agent scope", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: splitPolicy(workspace),
        uid: nonRootUid,
        argv: ["check"],
      });
      expect(ran.result).toMatchObject({
        data: {
          scopes: [
            { scope: serviceScopeName.service, readiness: "needs-root" },
            { scope: serviceScopeName.agent, readiness: "ready" },
          ],
        },
      });
      expect(workspace.opRecords().map((record) => record.argv)).toEqual([
        ["vault", "get", "g".repeat(26)],
      ]);
    });
  });

  test("a scope whose token sits in the System keychain is a service scope before any rule uses it: a non-root check reports needs-root and reads no keychain", async () => {
    await withWorkspace(async (workspace) => {
      const keychainReads: string[] = [];
      const ran = await workspace.runCheck({
        policyPath: workspace.writePolicy({
          scopes: { [serviceScopeName.service]: systemKeychainScope() },
        }),
        uid: nonRootUid,
        argv: ["check"],
        readSystemKeychainSecret: ({ service }) => {
          keychainReads.push(service.value);
          return Promise.resolve(fixtureTokenValue);
        },
      });
      expect(ran.result).toMatchObject({
        data: {
          scopes: [
            { scope: serviceScopeName.service, readiness: "needs-root" },
          ],
        },
      });
      expect(keychainReads).toEqual([]);
      expect(workspace.opRecords()).toEqual([]);
    });
  });
});

describe("the System keychain token source", () => {
  test("as root, a macos-system-keychain scope takes its token from the System keychain reader and hands it to op", async () => {
    await withWorkspace(async (workspace) => {
      const systemReads: string[] = [];
      const loginReads: string[] = [];
      const ran = await workspace.runCheck({
        policyPath: workspace.writePolicy({
          scopes: { [serviceScopeName.service]: systemKeychainScope() },
          serviceRules: [workspace.serviceRule(serviceScopeName.service)],
        }),
        uid: rootUid,
        platform: "darwin",
        argv: ["check", "--label", serviceScopeLabel.service],
        readSystemKeychainSecret: ({ service, account }) => {
          systemReads.push(`${service.value}/${account.value}`);
          return Promise.resolve(fixtureTokenValue);
        },
        readKeychainSecret: ({ service }) => {
          loginReads.push(service.value);
          return Promise.resolve("login-keychain-token");
        },
      });
      expect(ran.result).toMatchObject({ data: { readiness: "ready" } });
      expect(systemReads).toEqual(["actest.system.token/service-account"]);
      expect(loginReads).toEqual([]);
      expect(
        workspace
          .opRecords()
          .map((record) => record.env.OP_SERVICE_ACCOUNT_TOKEN),
      ).toEqual([fixtureTokenValue]);
    });
  });

  test("as root, a macos-system-keychain scope with no System keychain reader is unavailable and runs no op", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: workspace.writePolicy({
          scopes: { [serviceScopeName.service]: systemKeychainScope() },
          serviceRules: [workspace.serviceRule(serviceScopeName.service)],
        }),
        uid: rootUid,
        platform: "darwin",
        argv: ["check", "--label", serviceScopeLabel.service],
        readKeychainSecret: () => Promise.resolve("login-keychain-token"),
      });
      expect(ran.result).toMatchObject({
        data: { readiness: "unavailable" },
      });
      expect(workspace.opRecords()).toEqual([]);
    });
  });
});

describe("a service scope is never shared with an Access rule", () => {
  test("[positive control] a policy whose Service rule and Access rule use separate scopes is valid", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: splitPolicy(workspace),
        argv: ["check", "--label", serviceScopeLabel.access],
      });
      expect(ran.result).toMatchObject({ causeCode: "SUCCESS_UNCHANGED" });
    });
  });

  test("a scope used by both a Service rule and an Access rule makes the policy invalid", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: workspace.writePolicy({
          scopes: {
            [serviceScopeName.service]: workspace.hostFileScope("service"),
          },
          rules: [workspace.accessRule(serviceScopeName.service)],
          serviceRules: [workspace.serviceRule(serviceScopeName.service)],
        }),
        argv: ["check", "--label", serviceScopeLabel.access],
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        outcome: "refused",
      });
      expect(workspace.opRecords()).toEqual([]);
    });
  });

  test("an Access rule on a macos-system-keychain scope makes the policy invalid, with no Service rule present", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await workspace.runCheck({
        policyPath: workspace.writePolicy({
          scopes: { [serviceScopeName.service]: systemKeychainScope() },
          rules: [workspace.accessRule(serviceScopeName.service)],
        }),
        uid: rootUid,
        argv: ["check", "--label", serviceScopeLabel.access],
        readSystemKeychainSecret: () => Promise.resolve(fixtureTokenValue),
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        outcome: "refused",
      });
      expect(workspace.opRecords()).toEqual([]);
    });
  });
});
