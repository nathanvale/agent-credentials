import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import type {
  LaunchAcknowledgement,
  ServiceFrontSeam,
} from "../../src/shared/launch-plan.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import { writePolicyFile } from "./credentials-fixtures.ts";
import { launchPlanField, splitWireFrames } from "./launch-plan-fixtures.ts";
import { testFolder } from "./test-folder.ts";

export const serviceLaunchIdentity = "credentials.service.launch";

type HandedField = readonly [field: number, text: string];

type ServiceFrontDouble = {
  readonly seam: ServiceFrontSeam;
  readonly handed: HandedField[][];
  readonly givenBuffers: Uint8Array[];
};

function fieldsOf(wire: Uint8Array): HandedField[] {
  return splitWireFrames(wire).map((payload): HandedField => {
    const field = payload[0] ?? -1;
    const body = payload.subarray(1);
    return [
      field,
      field === launchPlanField.end || field === launchPlanField.outcome
        ? Buffer.from(body).toString("hex")
        : Buffer.from(body).toString("utf8"),
    ];
  });
}

export function buildServiceFrontDouble(
  answers: readonly LaunchAcknowledgement[],
): ServiceFrontDouble {
  const handed: HandedField[][] = [];
  const givenBuffers: Uint8Array[] = [];
  let answered = 0;
  return {
    handed,
    givenBuffers,
    seam: {
      handOff: (frames) => {
        givenBuffers.push(frames.bytes);
        handed.push(fieldsOf(Uint8Array.from(frames.bytes)));
        const answer = answers[answered];
        answered += 1;
        return Promise.resolve(
          answer ?? { kind: "unavailable", reason: "no-scripted-answer" },
        );
      },
    },
  };
}

export type ServiceRuleFixture = Readonly<Record<string, unknown>>;

export type ServiceLaunchWorkspace = {
  readonly root: string;
  readonly stateRoot: string;
  readonly serviceState: string;
  readonly workingFolder: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly executable: string;
  readonly secretReference: string;
  readonly serviceRule: ServiceRuleFixture;
  readonly writePolicy: (policy: {
    readonly rules?: readonly unknown[];
    readonly serviceRules: readonly unknown[];
  }) => string;
};

export const agentScopeName = "agent-scope";
export const fixtureEpochSeconds = 1_765_843_200;
export const fixtureServiceLabel = "world-library-mcp";
export const fixtureDeliveryVariable = "WORLD_LIBRARY_KEY";
export const fixtureSecretValue = "fixture-service-secret-7f3a9c";

export function setupServiceLaunchWorkspace(): ServiceLaunchWorkspace {
  const root = testFolder("ac8-service-launch-");
  mkdirSync(join(root, "work"), { recursive: true });
  mkdirSync(join(root, "home"), { recursive: true });
  mkdirSync(join(root, "bin"));
  const executable = join(root, "bin", "server");
  writeFileSync(executable, Uint8Array.of(0xcf, 0xfa, 0xed, 0xfe));
  chmodSync(executable, 0o755);
  return serviceLaunchWorkspaceAt(root);
}

function serviceLaunchWorkspaceAt(root: string): ServiceLaunchWorkspace {
  const workingFolder = join(root, "work");
  const executable = join(root, "bin", "server");
  const secretReference = "memory://mem-scope/world-library-key";
  return {
    root,
    stateRoot: join(root, "state"),
    serviceState: join(root, "service-state"),
    executable,
    workingFolder,
    logFolder: join(root, "log"),
    runFolder: join(root, "run"),
    secretReference,
    serviceRule: {
      label: fixtureServiceLabel,
      name: "World Library MCP server",
      executable,
      args: ["--port", "8080"],
      cwd: workingFolder,
      secrets: [
        {
          scope: "mem-scope",
          reference: secretReference,
          delivery: { kind: "env", variable: fixtureDeliveryVariable },
        },
      ],
    },
    writePolicy: (policy) =>
      writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: {
          "mem-scope": { adapter: "in-memory-test" },
          [agentScopeName]: { adapter: "in-memory-test" },
        },
        rules: policy.rules ?? [],
        serviceRules: policy.serviceRules,
      }),
  };
}

const fixtureServiceUid = 4_242;

export function serviceLaunchHost(
  workspace: Pick<ServiceLaunchWorkspace, "root" | "workingFolder">,
  uid: number,
): {
  readonly chainTop: string;
  readonly ownerUidForPath: (path: string, statUid: number) => number;
  readonly epochSeconds: () => number;
  readonly readServiceUser: () => Promise<
    | { readonly kind: "found"; readonly uid: number }
    | { readonly kind: "absent" }
  >;
} {
  return {
    chainTop: workspace.root,
    ownerUidForPath: (path, statUid) => {
      if (path === workspace.workingFolder) return uid;
      return path === workspace.root || path.startsWith(`${workspace.root}/`)
        ? 0
        : statUid;
    },
    epochSeconds: () => fixtureEpochSeconds,
    readServiceUser: () =>
      Promise.resolve({ kind: "found", uid: fixtureServiceUid }),
  };
}

export function serviceFoldersOf(
  workspace: Pick<
    ServiceLaunchWorkspace,
    "logFolder" | "runFolder" | "serviceState"
  >,
): {
  readonly log: ReturnType<typeof requireAbsolutePath>;
  readonly run: ReturnType<typeof requireAbsolutePath>;
  readonly state: ReturnType<typeof requireAbsolutePath>;
} {
  return {
    log: requireAbsolutePath(workspace.logFolder, "log"),
    run: requireAbsolutePath(workspace.runFolder, "run"),
    state: requireAbsolutePath(workspace.serviceState, "state"),
  };
}

type ServiceLaunchRun = {
  readonly result: Readonly<Record<string, unknown>>;
  readonly message: string;
  readonly secretReads: number;
};

export async function runServiceLaunchCommand(options: {
  readonly workspace: ServiceLaunchWorkspace;
  readonly policyPath: string;
  readonly uid?: number;
  readonly serviceFront?: ServiceFrontSeam;
  readonly secrets?: ReadonlyMap<string, string>;
  readonly argv?: readonly string[];
  readonly epochSeconds?: () => number;
  readonly ownerUidForPath?: (path: string, statUid: number) => number;
  readonly serviceUid?: number;
  readonly serviceUserAbsent?: true;
}): Promise<ServiceLaunchRun> {
  const { workspace } = options;
  const host = serviceLaunchHost(
    workspace,
    options.uid ?? process.getuid?.() ?? -1,
  );
  let secretReads = 0;
  const built = testBuild({
    policyPath: options.policyPath,
    stateRoot: workspace.stateRoot,
    opPath: join("/", "bin", "false"),
    opSha256: "0".repeat(64),
    userHome: join(workspace.root, "home"),
    ...host,
    ...(options.ownerUidForPath === undefined
      ? {}
      : { ownerUidForPath: options.ownerUidForPath }),
    ...(options.epochSeconds === undefined
      ? {}
      : { epochSeconds: options.epochSeconds }),
    ...(options.serviceUserAbsent === true
      ? {
          readServiceUser: () => Promise.resolve({ kind: "absent" as const }),
        }
      : options.serviceUid === undefined
        ? {}
        : {
            readServiceUser: () =>
              Promise.resolve({
                kind: "found" as const,
                uid: options.serviceUid ?? -1,
              }),
          }),
    ...(options.uid === undefined ? {} : { uid: options.uid }),
    inMemorySecrets:
      options.secrets ??
      new Map([[workspace.secretReference, fixtureSecretValue]]),
    onInMemoryRead: () => {
      secretReads += 1;
    },
    ...(options.serviceFront === undefined
      ? {}
      : { serviceFront: options.serviceFront }),
    serviceFolders: serviceFoldersOf(workspace),
  });
  const ran = await runInProcess(
    built.contract,
    built.setup,
  )(options.argv ?? ["service", "launch", "--label", fixtureServiceLabel]);
  if (ran.kind !== "envelope") {
    throw new Error(`Expected an envelope, got ${ran.kind}.`);
  }
  return {
    result: ran.envelope.result,
    message: ran.envelope.message,
    secretReads,
  };
}

type JournalEntry = {
  readonly operationId: string;
  readonly commandIdentity: string;
  readonly eventKinds: readonly string[];
};

function journalRecords(file: string): Readonly<Record<string, unknown>>[] {
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => line.startsWith("{"))
    .map((line): Readonly<Record<string, unknown>> => {
      const parsed: unknown = JSON.parse(line);
      if (typeof parsed !== "object" || parsed === null) {
        throw new Error(`Journal line in ${file} is not an object.`);
      }
      return Object.fromEntries(Object.entries(parsed));
    });
}

export function readJournalEntries(stateRoot: string): JournalEntry[] {
  const entries: JournalEntry[] = [];
  for (const shelf of ["operations", "settled"]) {
    const folder = join(stateRoot, shelf);
    if (!existsSync(folder)) continue;
    for (const operationId of readdirSync(folder).sort()) {
      const intent = journalRecords(join(folder, operationId, "intent"))[0];
      entries.push({
        operationId,
        commandIdentity: String(intent?.commandIdentity),
        eventKinds: journalRecords(join(folder, operationId, "events")).map(
          (record) => String(record.kind),
        ),
      });
    }
  }
  return entries;
}

export function closedServiceLaunches(stateRoot: string): JournalEntry[] {
  return readJournalEntries(stateRoot).filter(
    (entry) =>
      entry.commandIdentity === serviceLaunchIdentity &&
      entry.eventKinds.includes("completion"),
  );
}

type LedgerRow = {
  readonly label: string;
  readonly kind: string;
  readonly atSeconds: number;
};

export function readLedgerRows(workspace: {
  readonly serviceState: string;
}): LedgerRow[] {
  const folder = join(workspace.serviceState, "ledger");
  if (!existsSync(folder)) return [];
  return readdirSync(folder)
    .sort()
    .flatMap((label) =>
      readFileSync(join(folder, label), "utf8")
        .split("\n")
        .filter((line) => line.length > 0)
        .map((line): LedgerRow => {
          const parts = line.split(" ");
          const [kind, seconds] = parts;
          const atSeconds = Number(seconds);
          if (
            parts.length !== 2 ||
            kind === undefined ||
            kind.length === 0 ||
            !Number.isSafeInteger(atSeconds) ||
            atSeconds < 0
          ) {
            throw new Error(
              `Malformed launch ledger row for ${label}: ${JSON.stringify(line)}.`,
            );
          }
          return { label, kind, atSeconds };
        }),
    );
}

export function startedServiceLaunches(workspace: {
  readonly serviceState: string;
}): LedgerRow[] {
  return readLedgerRows(workspace).filter((row) => row.kind === "started");
}

export function readRefusedMarkers(workspace: {
  readonly serviceState: string;
}): Readonly<Record<string, string>> {
  const folder = join(workspace.serviceState, "refused");
  if (!existsSync(folder)) return {};
  return Object.fromEntries(
    readdirSync(folder)
      .sort()
      .map((label) => [label, readFileSync(join(folder, label), "utf8")]),
  );
}
