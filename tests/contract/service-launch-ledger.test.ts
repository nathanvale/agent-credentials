import { describe, expect, test } from "bun:test";
import {
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  crashLoopBound,
  recordServiceRestart,
} from "../../src/service/launch-ledger.ts";
import { ReadOnceSecret } from "../../src/shared/read-once-secret.ts";
import {
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { launchPlanField } from "../support/launch-plan-fixtures.ts";
import {
  buildServiceFrontDouble,
  fixtureEpochSeconds,
  fixtureServiceLabel,
  readLedgerRows,
  readRefusedMarkers,
  runServiceLaunchCommand,
  serviceFoldersOf,
  serviceLaunchHost,
  type ServiceLaunchWorkspace,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const rootUid = 0;
const independentWindowSeconds = 15 * 60;
const independentLaunchLimit = 5;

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

function ledgerFile(workspace: ServiceLaunchWorkspace): string {
  return join(workspace.serviceState, "ledger", fixtureServiceLabel);
}

function plantLedger(workspace: ServiceLaunchWorkspace, text: string): void {
  mkdirSync(join(workspace.serviceState, "ledger"), {
    recursive: true,
    mode: 0o700,
  });
  writeFileSync(ledgerFile(workspace), text, { mode: 0o600 });
}

async function launchAt(
  workspace: ServiceLaunchWorkspace,
  atSeconds: number,
  answer: Parameters<typeof buildServiceFrontDouble>[0][number] = {
    kind: "ready",
  },
): Promise<Awaited<ReturnType<typeof runServiceLaunchCommand>>> {
  return await runServiceLaunchCommand({
    workspace,
    policyPath: workspace.writePolicy({
      serviceRules: [workspace.serviceRule],
    }),
    uid: rootUid,
    serviceFront: buildServiceFrontDouble([answer]).seam,
    epochSeconds: () => atSeconds,
  });
}

async function launchWithKeychainReads(
  workspace: ServiceLaunchWorkspace,
  options: {
    readonly atSeconds: number;
    readonly unavailableFrom: number;
    readonly readMilliseconds?: number;
  },
): Promise<{ readonly causeCode: unknown; readonly reads: number }> {
  let reads = 0;
  let clock = 0;
  const policyPath = workspace.writePolicy({ serviceRules: [] });
  writeFileSync(
    policyPath,
    JSON.stringify({
      scopes: { "outage-keys": { adapter: "keychain", service: "actest.out" } },
      serviceRules: [
        {
          ...workspace.serviceRule,
          secrets: [1, 2].map((key) => ({
            scope: "outage-keys",
            reference: `keychain://actest.out/key-${String(key)}`,
            delivery: { kind: "env", variable: `OUTAGE_KEY_${String(key)}` },
          })),
        },
      ],
    }),
  );
  const built = testBuild({
    policyPath,
    stateRoot: workspace.stateRoot,
    opPath: join("/", "bin", "false"),
    opSha256: "0".repeat(64),
    userHome: join(workspace.root, "home"),
    ...serviceLaunchHost(workspace, rootUid),
    uid: rootUid,
    epochSeconds: () => options.atSeconds,
    now: () => clock,
    serviceFront: buildServiceFrontDouble([{ kind: "ready" }]).seam,
    serviceFolders: serviceFoldersOf(workspace),
    overrideKeychainAdapter: (base) => ({
      ...base,
      verify: () => Promise.resolve({ ok: true }),
      readSecret: () => {
        reads += 1;
        clock += options.readMilliseconds ?? 0;
        return Promise.resolve(
          reads > options.unavailableFrom
            ? { kind: "unavailable", reason: "keychain-unavailable" }
            : {
                kind: "secret",
                secret: new ReadOnceSecret("outage-fixture-value"),
              },
        );
      },
    }),
  });
  const ran = await runInProcess(
    built.contract,
    built.setup,
  )(["service", "launch", "--label", fixtureServiceLabel]);
  if (ran.kind !== "envelope") {
    throw new Error(`Expected an envelope, got ${ran.kind}.`);
  }
  return { causeCode: ran.envelope.result.causeCode, reads };
}

describe("the Crash-loop bound is one pair of numbers", () => {
  test("the ledger module and the Service front agree on a 15-minute window, 5 launches and a 4,096-byte ledger", () => {
    const header = readFileSync(
      join(repoRoot, "native", "launch-ledger.h"),
      "utf8",
    );
    const defined = (name: string): number =>
      Number(new RegExp(`#define ${name} (\\d+)`).exec(header)?.[1]);
    const bound: Readonly<Record<string, number>> = crashLoopBound;
    expect({
      typeScript: {
        window: bound.windowSeconds,
        launches: bound.launchLimit,
        bytes: bound.ledgerLimitBytes,
      },
      native: {
        window: defined("LAUNCH_LEDGER_WINDOW"),
        launches: defined("LAUNCH_LEDGER_LAUNCH_LIMIT"),
        bytes: defined("LAUNCH_LEDGER_LIMIT"),
      },
    }).toEqual({
      typeScript: {
        window: independentWindowSeconds,
        launches: independentLaunchLimit,
        bytes: 4_096,
      },
      native: {
        window: independentWindowSeconds,
        launches: independentLaunchLimit,
        bytes: 4_096,
      },
    });
  });
});

describe("the launch ledger", () => {
  test("a launch row is written with the host seam's wall-clock time before the first secret is read", async () => {
    await withWorkspace(async (workspace) => {
      let rowsAtFirstRead: unknown;
      const front = buildServiceFrontDouble([{ kind: "ready" }]);
      await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: {
          handOff: (frames) => {
            rowsAtFirstRead ??= readLedgerRows(workspace);
            return front.seam.handOff(frames);
          },
        },
        epochSeconds: () => 1_700_000_123,
      });
      expect(rowsAtFirstRead).toEqual([
        {
          label: fixtureServiceLabel,
          kind: "launch",
          atSeconds: 1_700_000_123,
        },
      ]);
    });
  });

  test("the ledger and its folders are private to their owner", async () => {
    await withWorkspace(async (workspace) => {
      await launchAt(workspace, fixtureEpochSeconds);
      const stats = [
        workspace.serviceState,
        join(workspace.serviceState, "ledger"),
        join(workspace.serviceState, "refused"),
        ledgerFile(workspace),
      ].map((path) => statSync(path).mode & 0o777);
      expect(stats).toEqual([0o700, 0o700, 0o700, 0o600]);
    });
  });

  test("rows older than the window are dropped at the next launch, and the last restart row is kept", async () => {
    await withWorkspace(async (workspace) => {
      const now = fixtureEpochSeconds;
      plantLedger(
        workspace,
        [
          `launch ${String(now - 5_000)}`,
          `restart ${String(now - 4_000)}`,
          `launch ${String(now - independentWindowSeconds)}`,
          `started ${String(now - independentWindowSeconds)}`,
          `launch ${String(now - independentWindowSeconds + 1)}`,
          "",
        ].join("\n"),
      );
      await launchAt(workspace, now);
      expect(
        readLedgerRows(workspace).map(
          (row) => `${row.kind} ${String(row.atSeconds)}`,
        ),
      ).toEqual([
        `restart ${String(now - 4_000)}`,
        `launch ${String(now - independentWindowSeconds + 1)}`,
        `launch ${String(now)}`,
        `started ${String(now)}`,
      ]);
    });
  });

  test("launch rows written before the last restart row are dropped, never moved after it", async () => {
    await withWorkspace(async (workspace) => {
      const now = fixtureEpochSeconds;
      plantLedger(
        workspace,
        [`launch ${String(now - 10)}`, `restart ${String(now - 20)}`, ""].join(
          "\n",
        ),
      );
      await launchAt(workspace, now);
      expect(
        readLedgerRows(workspace).map(
          (row) => `${row.kind} ${String(row.atSeconds)}`,
        ),
      ).toEqual([
        `restart ${String(now - 20)}`,
        `launch ${String(now)}`,
        `started ${String(now)}`,
      ]);
    });
  });

  test("a ledger that is not a ledger stops the launch before any secret is read, is left as it was, and the front is told the refusal is temporary", async () => {
    await withWorkspace(async (workspace) => {
      plantLedger(workspace, "launch yesterday\n");
      const front = buildServiceFrontDouble([
        { kind: "failed", cause: "state-unavailable" },
      ]);
      const ran = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: front.seam,
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        outcome: "refused",
        transactionState: "unchanged",
      });
      expect(ran.message).toContain("launch ledger");
      expect(ran.message).toContain("Repair:");
      expect(ran.secretReads).toBe(0);
      expect(readFileSync(ledgerFile(workspace), "utf8")).toBe(
        "launch yesterday\n",
      );
      expect(front.handed).toEqual([
        [
          [
            launchPlanField.outcome,
            `02${Buffer.from("state-unavailable").toString("hex")}`,
          ],
          [launchPlanField.end, "00000001"],
        ],
      ]);
    });
  });

  test("a launch whose first secret is missing read nothing, so it leaves a refused row and no counted launch row", async () => {
    await withWorkspace(async (workspace) => {
      const front = buildServiceFrontDouble([
        { kind: "failed", cause: "secret-missing" },
      ]);
      await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: front.seam,
        secrets: new Map(),
      });
      expect(readLedgerRows(workspace).map((row) => row.kind)).toEqual([
        "refused",
      ]);
      expect(front.handed[0]?.[0]).toEqual([
        launchPlanField.outcome,
        `01${Buffer.from("secret-missing").toString("hex")}`,
      ]);
    });
  });

  test("a launch that read 1 secret before its second was unavailable stays counted", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await launchWithKeychainReads(workspace, {
        atSeconds: fixtureEpochSeconds,
        unavailableFrom: 1,
      });
      expect(ran.reads).toBe(2);
      expect(readLedgerRows(workspace).map((row) => row.kind)).toEqual([
        "launch",
        "unavailable",
      ]);
    });
  });

  test("a launch whose first secret came back after the 30-second budget did read it, so it stays counted", async () => {
    await withWorkspace(async (workspace) => {
      const ran = await launchWithKeychainReads(workspace, {
        atSeconds: fixtureEpochSeconds,
        unavailableFrom: 2,
        readMilliseconds: 30_001,
      });
      expect(ran).toEqual({
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        reads: 1,
      });
      expect(readLedgerRows(workspace).map((row) => row.kind)).toEqual([
        "launch",
        "unavailable",
      ]);
    });
  });

  test("a ledger shelf that is a file, not a folder, stops the launch naming it before any secret is read", async () => {
    await withWorkspace(async (workspace) => {
      mkdirSync(workspace.serviceState, { mode: 0o700 });
      writeFileSync(join(workspace.serviceState, "ledger"), "", {
        mode: 0o600,
      });
      const ran = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: buildServiceFrontDouble([
          { kind: "failed", cause: "state-unavailable" },
        ]).seam,
      });
      expect(ran.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        outcome: "refused",
      });
      expect(ran.message).toContain("ledger (leaf: not-folder)");
      expect(ran.secretReads).toBe(0);
    });
  });

  test("12 launches 10 seconds apart whose first read is unavailable are not counted, so the launch after the outage is the only counted one", async () => {
    await withWorkspace(async (workspace) => {
      for (let attempt = 0; attempt < 12; attempt += 1) {
        const refused = await launchWithKeychainReads(workspace, {
          atSeconds: fixtureEpochSeconds + attempt * 10,
          unavailableFrom: 0,
        });
        expect(refused.causeCode).toBe("DOMAIN_CREDENTIALS_UNAVAILABLE");
      }
      const recovered = await launchWithKeychainReads(workspace, {
        atSeconds: fixtureEpochSeconds + 120,
        unavailableFrom: 2,
      });
      expect(recovered.causeCode).toBe("SUCCESS_COMPLETED");
      expect(
        readLedgerRows(workspace)
          .map((row) => row.kind)
          .filter((kind) => kind === "launch" || kind === "started"),
      ).toEqual(["launch", "started"]);
      expect(readRefusedMarkers(workspace)).toEqual({});
    });
  });

  test("six launches spaced one second past the window each leave only their own rows", async () => {
    await withWorkspace(async (workspace) => {
      const step = independentWindowSeconds + 1;
      for (let launch = 0; launch < 6; launch += 1) {
        const ran = await launchAt(
          workspace,
          fixtureEpochSeconds + launch * step,
        );
        expect(ran.result).toMatchObject({ causeCode: "SUCCESS_COMPLETED" });
      }
      expect(
        readLedgerRows(workspace).map(
          (row) => `${row.kind} ${String(row.atSeconds)}`,
        ),
      ).toEqual([
        `launch ${String(fixtureEpochSeconds + 5 * step)}`,
        `started ${String(fixtureEpochSeconds + 5 * step)}`,
      ]);
    });
  });

  test("a restart leaves one restart row with its time and removes the Refused marker", async () => {
    await withWorkspace(async (workspace) => {
      await launchAt(workspace, fixtureEpochSeconds);
      writeFileSync(
        join(workspace.serviceState, "refused", fixtureServiceLabel),
        "crash-loop\n",
      );
      const label = readSecretLabel(fixtureServiceLabel);
      if (label === undefined) throw new Error("The fixture label is valid.");
      expect(
        recordServiceRestart({
          state: requireAbsolutePath(workspace.serviceState, "state"),
          label,
          atSeconds: fixtureEpochSeconds + 30,
        }),
      ).toBe(true);
      expect(readLedgerRows(workspace)).toEqual([
        {
          label: fixtureServiceLabel,
          kind: "restart",
          atSeconds: fixtureEpochSeconds + 30,
        },
      ]);
      expect(readRefusedMarkers(workspace)).toEqual({});
    });
  });
});
