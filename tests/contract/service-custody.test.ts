import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import { launchPlanField } from "../support/launch-plan-fixtures.ts";
import {
  buildServiceFrontDouble,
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
  readonly serviceUserAbsent?: true;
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
    ...(plant.serviceUserAbsent === true
      ? { serviceUserAbsent: true as const }
      : { serviceUid }),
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
        expect(existsSync(join(workspace.serviceState, "refused"))).toBe(true);
      });
    },
  );

  test("a Working folder owned by another user while the Service user cannot be found is a temporary refusal, so no marker can strand a host whose user lookup failed", async () => {
    await withWorkspace(async (workspace) => {
      const { ran, handed } = await launchPlanted(workspace, {
        serviceUserAbsent: true,
        owners: (ws) => new Map([[ws.workingFolder, serviceUid]]),
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        outcome: "refused",
      });
      expect(ran.message).toContain("could not be found");
      expect(ran.message).toContain("Repair:");
      expect(ran.secretReads).toBe(0);
      expect(handed).toEqual([
        [
          [
            launchPlanField.outcome,
            `02${Buffer.from("service-user-unavailable").toString("hex")}`,
          ],
          [launchPlanField.end, "00000001"],
        ],
      ]);
    });
  });

  test("an absent Service user is also refused temporarily when the Working folder is root-owned, before reading any secret", async () => {
    await withWorkspace(async (workspace) => {
      const { ran, handed } = await launchPlanted(workspace, {
        serviceUserAbsent: true,
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        outcome: "refused",
      });
      expect(ran.message).toContain("could not be found");
      expect(ran.message).toContain("Repair:");
      expect(ran.secretReads).toBe(0);
      expect(readLedgerRows(workspace)).toEqual([]);
      expect(handed).toEqual([
        [
          [
            launchPlanField.outcome,
            `02${Buffer.from("service-user-unavailable").toString("hex")}`,
          ],
          [launchPlanField.end, "00000001"],
        ],
      ]);
    });
  });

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
      "a first argument too long to be any file's name",
      {
        rule: (ws) => ({
          ...ws.serviceRule,
          args: [`--settings=${"x".repeat(300)}`],
        }),
      },
    ],
    [
      "a first argument that reaches through a file as if it were a folder",
      {
        disturb: (ws) => writeFileSync(join(ws.workingFolder, "data"), "x"),
        rule: (ws) => ({ ...ws.serviceRule, args: ["data/inner"] }),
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
