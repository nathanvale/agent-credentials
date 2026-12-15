import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  writeOpDouble,
} from "../support/credentials-fixtures.ts";
import { scanForSecret } from "../support/secret-scan.ts";
import {
  buildServiceFrontDouble,
  fixtureDeliveryVariable,
  fixtureServiceLabel,
  serviceFoldersOf,
  serviceLaunchHost,
  type ServiceLaunchWorkspace,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";

const rootUid = 0;
const strangerUid = 5_151;

describe("Service custody of op and the token file", () => {
  type OpWorkspace = {
    readonly workspace: ServiceLaunchWorkspace;
    readonly opPath: string;
    readonly tokenFile: string;
    readonly launch: (owners: ReadonlyMap<string, number>) => Promise<{
      readonly result: Readonly<Record<string, unknown>>;
      readonly message: string;
      readonly opCalls: number;
      readonly handed: string;
    }>;
  };

  function setupOpWorkspace(
    tokenMode: number,
    opMode: "normal" | "missing" = "normal",
  ): OpWorkspace {
    const workspace = setupServiceLaunchWorkspace();
    mkdirSync(join(workspace.root, "tools"));
    mkdirSync(join(workspace.root, "tokens"), { mode: 0o700 });
    const recordFile = join(workspace.root, "op-calls.jsonl");
    const op = writeOpDouble(join(workspace.root, "tools"), {
      recordFile,
      secretValue: "op-delivered-value",
      mode: opMode,
    });
    const tokenFile = join(workspace.root, "tokens", "service-token");
    writeFileSync(tokenFile, "ops_fixture_service_token\n", {
      mode: tokenMode,
    });
    chmodSync(tokenFile, tokenMode);
    const policyPath = workspace.writePolicy({ serviceRules: [] });
    writeFileSync(
      policyPath,
      JSON.stringify({
        scopes: {
          "service-vault": {
            adapter: "service-account",
            vaultId: makeFixtureId("s"),
            tokenSource: { kind: "host-secret-file", path: tokenFile },
          },
        },
        serviceRules: [
          {
            ...workspace.serviceRule,
            secrets: [
              {
                scope: "service-vault",
                reference: makeFixtureOpReference("s", "i", "credential"),
                delivery: { kind: "env", variable: fixtureDeliveryVariable },
              },
            ],
          },
        ],
      }),
    );
    return {
      workspace,
      opPath: op.path,
      tokenFile,
      launch: async (owners) => {
        const host = serviceLaunchHost(workspace, rootUid);
        const front = buildServiceFrontDouble([{ kind: "ready" }]);
        const built = testBuild({
          policyPath,
          stateRoot: workspace.stateRoot,
          opPath: op.path,
          opSha256: op.sha256,
          userHome: join(workspace.root, "home"),
          ...host,
          ownerUidForPath: (path, statUid) =>
            owners.get(path) ?? host.ownerUidForPath(path, statUid),
          uid: rootUid,
          serviceFront: front.seam,
          serviceFolders: serviceFoldersOf(workspace),
        });
        const ran = await runInProcess(
          built.contract,
          built.setup,
        )(["service", "launch", "--label", fixtureServiceLabel]);
        if (ran.kind !== "envelope") {
          throw new Error(`Expected an envelope, got ${ran.kind}.`);
        }
        return {
          result: ran.envelope.result,
          message: ran.envelope.message,
          opCalls: readOpRecords(recordFile).length,
          handed: JSON.stringify(front.handed),
        };
      },
    };
  }

  test("[positive control] a root-owned op and a root-owned 0400 token file pass custody and op reads the secret", async () => {
    const fixture = setupOpWorkspace(0o400);
    try {
      const ran = await fixture.launch(new Map());
      expect(ran.result).toMatchObject({ causeCode: "SUCCESS_COMPLETED" });
      expect(ran.opCalls).toBe(1);
    } finally {
      rmSync(fixture.workspace.root, { recursive: true, force: true });
    }
  });

  test.each([
    ["vault", makeFixtureId("s")],
    ["item", makeFixtureId("i")],
  ])(
    "a refused launch of an op-backed rule leaves no 1Password %s ID in its result, journal, ledger, markers or what the front is told",
    async (_kind, onePasswordId) => {
      const fixture = setupOpWorkspace(0o400, "missing");
      try {
        const ran = await fixture.launch(new Map());
        expect(ran.result).toMatchObject({
          causeCode: "DOMAIN_CREDENTIALS_MISSING",
        });
        expect(
          scanForSecret(onePasswordId, [
            {
              kind: "text",
              name: "result",
              text: JSON.stringify([ran.result, ran.message]),
            },
            { kind: "text", name: "front", text: ran.handed },
            {
              kind: "files",
              name: "journal, ledger and markers",
              roots: [
                fixture.workspace.stateRoot,
                fixture.workspace.serviceState,
              ],
            },
          ]),
        ).toEqual([]);
        expect(
          scanForSecret(onePasswordId, [
            {
              kind: "files",
              name: "policy",
              roots: [join(fixture.workspace.root, "policy")],
            },
          ]),
        ).toHaveLength(1);
      } finally {
        rmSync(fixture.workspace.root, { recursive: true, force: true });
      }
    },
  );

  test("an op program not owned by root is refused, and op never runs", async () => {
    const fixture = setupOpWorkspace(0o400);
    try {
      const ran = await fixture.launch(
        new Map([[fixture.opPath, strangerUid]]),
      );
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        outcome: "refused",
      });
      expect(ran.message).toContain("op program");
      expect(ran.message).toContain("(leaf: owner)");
      expect(ran.message).toContain("Repair:");
      expect(ran.opCalls).toBe(0);
    } finally {
      rmSync(fixture.workspace.root, { recursive: true, force: true });
    }
  });

  test("an op program in a folder not owned by root is refused, and op never runs", async () => {
    const fixture = setupOpWorkspace(0o400);
    try {
      const ran = await fixture.launch(
        new Map([[join(fixture.workspace.root, "tools"), strangerUid]]),
      );
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      });
      expect(ran.message).toContain("(folder: owner)");
      expect(ran.opCalls).toBe(0);
    } finally {
      rmSync(fixture.workspace.root, { recursive: true, force: true });
    }
  });

  test("a token file root can also write is refused, and op never runs", async () => {
    const fixture = setupOpWorkspace(0o600);
    try {
      const ran = await fixture.launch(new Map());
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      });
      expect(ran.message).toContain("not a mode 0400 file");
      expect(ran.opCalls).toBe(0);
    } finally {
      rmSync(fixture.workspace.root, { recursive: true, force: true });
    }
  });

  test("a token file group can read makes the whole policy invalid, and op never runs", async () => {
    const fixture = setupOpWorkspace(0o440);
    try {
      const ran = await fixture.launch(new Map());
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      });
      expect(ran.message).toBe("The host credential policy is invalid.");
      expect(ran.opCalls).toBe(0);
    } finally {
      rmSync(fixture.workspace.root, { recursive: true, force: true });
    }
  });
});
