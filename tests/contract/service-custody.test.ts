import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  writeOpDouble,
} from "../support/credentials-fixtures.ts";
import { launchPlanField } from "../support/launch-plan-fixtures.ts";
import { scanForSecret } from "../support/secret-scan.ts";
import {
  buildServiceFrontDouble,
  fixtureDeliveryVariable,
  fixtureServiceLabel,
  readLedgerRows,
  runServiceLaunchCommand,
  serviceFoldersOf,
  serviceLaunchHost,
  type ServiceLaunchWorkspace,
  type ServiceRuleFixture,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";

const rootUid = 0;
const strangerUid = 5_151;
const serviceUid = 4_242;

const custodyRefusalFrames: [number, string][][] = [
  [
    [
      launchPlanField.outcome,
      `01${Buffer.from("custody-failed").toString("hex")}`,
    ],
    [launchPlanField.end, "00000001"],
  ],
];

type CustodyPlant = {
  readonly rule?: (workspace: ServiceLaunchWorkspace) => ServiceRuleFixture;
  readonly disturb?: (workspace: ServiceLaunchWorkspace) => void;
  readonly owners?: (
    workspace: ServiceLaunchWorkspace,
  ) => ReadonlyMap<string, number>;
};

async function launchPlanted(
  workspace: ServiceLaunchWorkspace,
  plant: CustodyPlant,
): Promise<{
  readonly ran: Awaited<ReturnType<typeof runServiceLaunchCommand>>;
  readonly handed: ReturnType<typeof buildServiceFrontDouble>["handed"];
}> {
  plant.disturb?.(workspace);
  const host = serviceLaunchHost(workspace, rootUid);
  const owners = plant.owners?.(workspace) ?? new Map<string, number>();
  const front = buildServiceFrontDouble([{ kind: "ready" }]);
  const ran = await runServiceLaunchCommand({
    workspace,
    policyPath: workspace.writePolicy({
      serviceRules: [plant.rule?.(workspace) ?? workspace.serviceRule],
    }),
    uid: rootUid,
    serviceFront: front.seam,
    ownerUidForPath: (path, statUid) =>
      owners.get(path) ?? host.ownerUidForPath(path, statUid),
  });
  return { ran, handed: front.handed };
}

async function withWorkspace(
  body: (workspace: ServiceLaunchWorkspace) => Promise<void>,
): Promise<void> {
  const workspace = setupServiceLaunchWorkspace();
  try {
    await body(workspace);
  } finally {
    rmSync(workspace.root, { recursive: true, force: true });
  }
}

describe("Service custody refuses before any secret is read", () => {
  const faults: readonly (readonly [
    string,
    CustodyPlant,
    readonly string[],
  ])[] = [
    [
      "an executable not owned by root",
      { owners: (ws) => new Map([[ws.executable, strangerUid]]) },
      ["executable failed its custody check", "(leaf: owner)"],
    ],
    [
      "an executable that group can write",
      { disturb: (ws) => chmodSync(ws.executable, 0o775) },
      ["executable failed its custody check", "(leaf: group-write)"],
    ],
    [
      "an executable in a folder not owned by root",
      { owners: (ws) => new Map([[join(ws.root, "bin"), strangerUid]]) },
      ["executable failed its custody check", "(folder: owner)"],
    ],
    [
      "an executable in a folder that world can write",
      { disturb: (ws) => chmodSync(join(ws.root, "bin"), 0o757) },
      ["executable failed its custody check", "(folder: world-write)"],
    ],
    [
      "an executable that is a link",
      {
        disturb: (ws) => {
          const real = join(ws.root, "bin", "real-server");
          writeFileSync(real, Uint8Array.of(0xcf, 0xfa, 0xed, 0xfe), {
            mode: 0o755,
          });
          rmSync(ws.executable);
          symlinkSync(real, ws.executable);
        },
      },
      ["executable failed its custody check", "(leaf: linked)"],
    ],
    [
      "an executable with no execute bit",
      { disturb: (ws) => chmodSync(ws.executable, 0o644) },
      ["executable is not an executable file"],
    ],
    [
      "an executable that is a script naming an interpreter",
      {
        disturb: (ws) =>
          writeFileSync(ws.executable, "#!/usr/bin/env bun\nserve();\n"),
      },
      ["is a script that names an interpreter"],
    ],
    [
      "a first argument naming an existing file by absolute path",
      {
        disturb: (ws) =>
          writeFileSync(join(ws.root, "server.ts"), "serve();\n"),
        rule: (ws) => ({
          ...ws.serviceRule,
          args: [join(ws.root, "server.ts"), "--port", "8080"],
        }),
      },
      ["first argument names an existing file", "server.ts"],
    ],
    [
      "a first argument naming an existing file inside the Working folder",
      {
        disturb: (ws) =>
          writeFileSync(join(ws.workingFolder, "index.js"), "serve();\n"),
        rule: (ws) => ({ ...ws.serviceRule, args: ["index.js"] }),
      },
      ["first argument names an existing file", "index.js"],
    ],
    [
      "a Working folder owned by neither root nor the Service user",
      { owners: (ws) => new Map([[ws.workingFolder, strangerUid]]) },
      ["Working folder failed its custody check", "(leaf: owner)"],
    ],
    [
      "a Working folder that world can write",
      { disturb: (ws) => chmodSync(ws.workingFolder, 0o757) },
      ["Working folder failed its custody check", "(leaf: world-write)"],
    ],
  ];

  test.each(faults)(
    "%s is refused naming the failed check, the front is told the refusal is permanent, and nothing is read or recorded",
    async (_title, plant, messageParts) => {
      await withWorkspace(async (workspace) => {
        const { ran, handed } = await launchPlanted(workspace, plant);
        expect(ran.result).toMatchObject({
          causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          outcome: "refused",
          transactionState: "unchanged",
          exitCode: 3,
        });
        for (const part of messageParts) expect(ran.message).toContain(part);
        expect(ran.message).toContain("Repair:");
        expect(ran.secretReads).toBe(0);
        expect(handed).toEqual(custodyRefusalFrames);
        expect(readLedgerRows(workspace)).toEqual([]);
      });
    },
  );

  const passes: readonly (readonly [string, CustodyPlant])[] = [
    ["the unchanged fixture", {}],
    [
      "a first argument naming a path that does not exist",
      {
        rule: (ws) => ({
          ...ws.serviceRule,
          args: [join(ws.root, "absent.ts")],
        }),
      },
    ],
    [
      "a first argument naming a folder",
      { rule: (ws) => ({ ...ws.serviceRule, args: [ws.workingFolder] }) },
    ],
    [
      "a second argument naming an existing file",
      {
        disturb: (ws) => writeFileSync(join(ws.root, "settings.json"), "{}\n"),
        rule: (ws) => ({
          ...ws.serviceRule,
          args: ["--settings", join(ws.root, "settings.json")],
        }),
      },
    ],
    [
      "a group-writable Working folder",
      { disturb: (ws) => chmodSync(ws.workingFolder, 0o775) },
    ],
  ];

  test.each(passes)(
    "[positive control] %s passes custody and the launch starts",
    async (_title, plant) => {
      await withWorkspace(async (workspace) => {
        const { ran } = await launchPlanted(workspace, plant);
        expect(ran.result).toMatchObject({ causeCode: "SUCCESS_COMPLETED" });
      });
    },
  );

  test("[positive control] a Working folder owned by the Service user passes custody", async () => {
    await withWorkspace(async (workspace) => {
      const host = serviceLaunchHost(workspace, rootUid);
      const front = buildServiceFrontDouble([{ kind: "ready" }]);
      const built = testBuild({
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        stateRoot: workspace.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: join(workspace.root, "home"),
        ...host,
        ownerUidForPath: (path, statUid) =>
          path === workspace.workingFolder
            ? serviceUid
            : host.ownerUidForPath(path, statUid),
        readServiceUser: (serviceUser) =>
          Promise.resolve(
            serviceUser.value === `_ac-${fixtureServiceLabel}`
              ? { kind: "found", uid: serviceUid }
              : { kind: "absent" },
          ),
        uid: rootUid,
        inMemorySecrets: new Map([[workspace.secretReference, "value"]]),
        serviceFront: front.seam,
        serviceFolders: serviceFoldersOf(workspace),
      });
      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(["service", "launch", "--label", fixtureServiceLabel]);
      expect(ran).toMatchObject({
        kind: "envelope",
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });
    });
  });
});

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
