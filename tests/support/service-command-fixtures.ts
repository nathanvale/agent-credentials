import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  type ProgramResult,
  type ProgramsCapability,
  type RunAddon,
  runInProcess,
} from "agent-cli-kernel";
import { credentialsCli } from "../../src/commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../../src/shared/credential-adapter.ts";
import {
  readSecretPosition,
  type ServiceRule,
} from "../../src/shared/credential-policy.ts";
import type { HostSeam, ServiceFolders } from "../../src/shared/host-seam.ts";
import { readServiceUser } from "../../src/shared/launch-plan.ts";
import {
  readAbsolutePath,
  readRuleDigest,
  readSafeEnvVarName,
  readSecretLabel,
  readSecretReference,
  readSecretScope,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { ReadOnceSecret } from "../../src/shared/read-once-secret.ts";
import { writePolicyFile } from "./credentials-fixtures.ts";

type FakeOsAccount = {
  readonly uid: number;
  readonly gid: number;
  readonly marker: string;
};

type FakeOsState = {
  readonly accounts: Map<string, FakeOsAccount>;
  readonly groups: Map<
    string,
    { readonly gid: number; readonly marker: string }
  >;
  readonly commands: {
    readonly executable: string;
    readonly args: readonly string[];
  }[];
  running: boolean;
  failSystemctlRestart: boolean;
};

function okResult(stdout = "", stderr = ""): ProgramResult {
  return {
    exitCode: 0,
    stdout,
    stderr,
    terminationConfirmed: true,
    outputTruncated: false,
  };
}

function failResult(exitCode = 1, stderr = "failed"): ProgramResult {
  return {
    exitCode,
    stdout: "",
    stderr,
    terminationConfirmed: true,
    outputTruncated: false,
  };
}

const dsclUsersPrefix = `${join("/", "Users")}/`;

function handleDsclCreate(
  state: FakeOsState,
  user: string,
  args: readonly string[],
  nextId: () => number,
): ProgramResult {
  const id = nextId();
  const existing = state.accounts.get(user) ?? {
    uid: id,
    gid: id,
    marker: "",
  };
  const field = args[3];
  const val = args[4] ?? "";
  if (field === "RealName") {
    state.accounts.set(user, { ...existing, marker: val });
  } else if (field === "UniqueID") {
    const parsed = Number(val);
    state.accounts.set(user, { ...existing, uid: parsed, gid: parsed });
  } else if (!state.accounts.has(user)) {
    state.accounts.set(user, existing);
  }
  return okResult();
}

const dsclGroupsPrefix = `${join("/", "Groups")}/`;

function handleDsclGroup(
  state: FakeOsState,
  verb: string | undefined,
  group: string,
  args: readonly string[],
  nextId: () => number,
): ProgramResult {
  const existing = state.groups.get(group);
  if (verb === "-read") {
    if (existing === undefined) return failResult(1);
    return args[3] === "PrimaryGroupID"
      ? okResult(`PrimaryGroupID: ${String(existing.gid)}\n`)
      : okResult(`RealName:\n ${existing.marker}\n`);
  }
  if (verb === "-create") {
    const base = existing ?? { gid: nextId(), marker: "" };
    const [field, val] = [args[3], args[4] ?? ""];
    if (field === "RealName") state.groups.set(group, { ...base, marker: val });
    else if (field === "PrimaryGroupID")
      state.groups.set(group, { ...base, gid: Number(val) });
    else if (existing === undefined) state.groups.set(group, base);
  }
  if (verb === "-delete") state.groups.delete(group);
  return okResult();
}

function handleDscl(
  state: FakeOsState,
  args: readonly string[],
  nextId: () => number,
): ProgramResult {
  const [verb, record = ""] = [args[1], args[2]];
  if (verb === "-list") return okResult("root 0\n");
  if (record.startsWith(dsclGroupsPrefix)) {
    return handleDsclGroup(
      state,
      verb,
      record.slice(dsclGroupsPrefix.length),
      args,
      nextId,
    );
  }
  if (!record.startsWith(dsclUsersPrefix)) return okResult();
  const user = record.slice(dsclUsersPrefix.length);
  if (verb === "-read") {
    const account = state.accounts.get(user);
    return account === undefined
      ? failResult(1)
      : okResult(`RealName:\n ${account.marker}\n`);
  }
  if (verb === "-create") return handleDsclCreate(state, user, args, nextId);
  if (verb === "-delete") state.accounts.delete(user);
  return okResult();
}

function handleLaunchctl(
  state: FakeOsState,
  verb: string | undefined,
): ProgramResult {
  if (verb === "bootstrap" || verb === "kickstart") state.running = true;
  else if (verb === "bootout") state.running = false;
  else if (verb === "print") {
    return state.running
      ? okResult("state = running\n")
      : failResult(113, "Could not find service");
  }
  return okResult();
}

function handleSystemctl(
  state: FakeOsState,
  verb: string | undefined,
): ProgramResult {
  if (verb === "enable") state.running = true;
  else if (verb === "disable") state.running = false;
  else if (verb === "restart") {
    if (state.failSystemctlRestart) return failResult(1, "restart failed");
    state.running = true;
  } else if (verb === "is-active") {
    return state.running ? okResult("active\n") : failResult(3, "inactive\n");
  }
  return okResult();
}

function handleIdTool(
  state: FakeOsState,
  args: readonly string[],
): ProgramResult {
  const account = state.accounts.get(args[1] ?? "");
  return account === undefined
    ? failResult(1)
    : okResult(`${String(args[0] === "-g" ? account.gid : account.uid)}\n`);
}

function handleGetentTool(
  state: FakeOsState,
  args: readonly string[],
): ProgramResult {
  const user = args[1] ?? "";
  const account = state.accounts.get(user);
  return account === undefined
    ? failResult(2)
    : okResult(
        `${user}:x:${String(account.uid)}:${String(account.gid)}:${account.marker}:/nonexistent:/usr/bin/false\n`,
      );
}

function handleUseraddTool(
  state: FakeOsState,
  args: readonly string[],
  nextId: () => number,
): ProgramResult {
  const user = args.at(-1) ?? "";
  const idx = args.indexOf("--comment");
  const marker = idx >= 0 ? (args[idx + 1] ?? "") : "";
  const id = nextId();
  state.accounts.set(user, { uid: id, gid: id, marker });
  return okResult();
}

function handleAccountTool(
  state: FakeOsState,
  executable: string,
  args: readonly string[],
  nextId: () => number,
): ProgramResult | undefined {
  if (executable.endsWith("/id")) return handleIdTool(state, args);
  if (executable.endsWith("/getent")) return handleGetentTool(state, args);
  if (executable.endsWith("/useradd")) {
    return handleUseraddTool(state, args, nextId);
  }
  if (executable.endsWith("/userdel")) {
    state.accounts.delete(args.at(-1) ?? "");
    return okResult();
  }
  return undefined;
}

function buildFakeOsProgramsAddon(
  state: FakeOsState,
): RunAddon<ProgramsCapability> {
  let uidCounter = 450;
  const nextId = (): number => uidCounter++;
  const capability: ProgramsCapability = {
    supplied: () => Promise.resolve(failResult(1, "unused")),
    domain: (effect) => ({
      effect: effect.effect,
      start: () => Promise.resolve(failResult(1, "unused")),
    }),
    inspect: (request) => {
      const executable = String(request.executable);
      const args = [...request.args];
      state.commands.push({ executable, args });
      const accountResult = handleAccountTool(state, executable, args, nextId);
      if (accountResult !== undefined) return Promise.resolve(accountResult);
      if (executable.endsWith("/dscl")) {
        return Promise.resolve(handleDscl(state, args, nextId));
      }
      if (executable.endsWith("/launchctl")) {
        return Promise.resolve(handleLaunchctl(state, args[0]));
      }
      if (executable.endsWith("/systemctl")) {
        return Promise.resolve(handleSystemctl(state, args[0]));
      }
      return Promise.resolve(okResult());
    },
  };
  return {
    attach: () => ({
      capability,
      settle: () => Promise.resolve(true),
      killNow: () => undefined,
    }),
  };
}

export function buildServiceCommandFixture(options: {
  readonly root: string;
  readonly platform: "darwin" | "linux";
  readonly uid: number;
  readonly label?: string;
  readonly keyReadiness?: "ready" | "missing" | "unavailable";
  readonly includeRuleInPolicy?: boolean;
}) {
  const { root } = options;
  const label = options.label ?? "world-library";
  const binFolder = join(root, "bin");
  const workingFolder = join(root, "work");
  const policyFolder = join(root, "policy");
  const stateRoot = join(root, "state");
  const logFolder = join(root, "log");
  const runFolder = join(root, "run");
  const serviceState = join(root, "service-state");
  const statusFolder = join(root, "service-status");
  const unitsFolder = join(root, "units");
  const rotationFolder = join(root, "rotation");
  for (const dir of [
    binFolder,
    workingFolder,
    policyFolder,
    stateRoot,
    logFolder,
    runFolder,
    serviceState,
    join(serviceState, "ledger"),
    join(serviceState, "refused"),
    statusFolder,
    unitsFolder,
    rotationFolder,
  ]) {
    mkdirSync(dir, { recursive: true, mode: 0o755 });
  }
  chmodSync(serviceState, 0o700);
  chmodSync(join(serviceState, "ledger"), 0o700);
  chmodSync(join(serviceState, "refused"), 0o700);
  chmodSync(runFolder, 0o700);

  const serverBin = join(binFolder, "server");
  writeFileSync(serverBin, new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), {
    mode: 0o755,
  });

  const canarySecret = "SECRET_CANARY_VALUE_999111";
  const fakeOpId = "a".repeat(26);
  const policyPath = writePolicyFile(policyFolder, "policy.json", {
    scopes: { "service-scope": { adapter: "in-memory-test" } },
    rules: [],
    serviceRules:
      options.includeRuleInPolicy === false
        ? []
        : [
            {
              label,
              name: "World Library MCP",
              executable: serverBin,
              args: ["--port", "8080"],
              cwd: workingFolder,
              secrets: [
                {
                  scope: "service-scope",
                  reference: `memory://service-scope/${fakeOpId}`,
                  delivery: { kind: "env", variable: "WORLD_API_KEY" },
                },
                {
                  scope: "service-scope",
                  reference: "memory://service-scope/second-key",
                  delivery: { kind: "env", variable: "WORLD_MCP_KEY" },
                },
              ],
            },
          ],
  });
  chmodSync(policyPath, 0o640);

  const readiness = options.keyReadiness ?? "ready";
  let probeCount = 0;
  const adapter: CredentialAdapter = {
    name: "in-memory-test",
    reportsMissingOnCheck: true,
    validateSecretReference: (raw) => readSecretReference(raw),
    verify: () => Promise.resolve({ ok: true }),
    checkScope: () =>
      Promise.resolve(
        readiness === "unavailable"
          ? { kind: "unavailable", reason: "adapter-unavailable" }
          : { kind: "ready" },
      ),
    checkReference: (reference) => {
      probeCount += 1;
      if (readiness === "missing" && reference.value.includes("second-key")) {
        return Promise.resolve({ kind: "missing" });
      }
      if (readiness === "unavailable") {
        return Promise.resolve({
          kind: "unavailable",
          reason: "adapter-unavailable",
        });
      }
      return Promise.resolve({ kind: "ready" });
    },
    readSecret: () =>
      Promise.resolve({
        kind: "secret",
        secret: new ReadOnceSecret(canarySecret),
      }),
  };

  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    ["in-memory-test", adapter],
  ]);

  const osState: FakeOsState = {
    accounts: new Map(),
    groups: new Map(),
    commands: [],
    running: false,
    failSystemctlRestart: false,
  };

  const serviceFolders: ServiceFolders = {
    log: requireAbsolutePath(logFolder, "log"),
    run: requireAbsolutePath(runFolder, "run"),
    state: requireAbsolutePath(serviceState, "state"),
    readiness: requireAbsolutePath(statusFolder, "status"),
    units: requireAbsolutePath(unitsFolder, "units"),
    logRotation: requireAbsolutePath(rotationFolder, "rotation"),
    frontPath: requireAbsolutePath(
      join("/", "usr", "local", "bin", "credentials"),
      "frontPath",
    ),
  };

  const makeHost = (uid: number): HostSeam => ({
    userHome: requireAbsolutePath(root, "userHome"),
    callerFolder: () => root,
    environment: {},
    uid,
    ownerUidForPath: () => 0,
    chainTop: requireAbsolutePath(root, "chainTop"),
    platform: options.platform,
    epochSeconds: () => 1_700_000_000,
  });

  const runCli = async (argv: readonly string[], uid = options.uid) => {
    const cli = credentialsCli({
      policyPath: requireAbsolutePath(policyPath, "policyPath"),
      stateRoot: requireAbsolutePath(stateRoot, "stateRoot"),
      adapters,
      host: makeHost(uid),
      policyMode: "root-chain",
      serviceFolders,
      programsAddon: buildFakeOsProgramsAddon(osState),
    });
    return await runInProcess(cli.contract, cli.setup)(argv);
  };

  return {
    root,
    label,
    serverBin,
    workingFolder,
    policyPath,
    serviceFolders,
    osState,
    canarySecret,
    fakeOpId,
    probeCount: () => probeCount,
    runCli,
  };
}

export function makeRuleFixture(labelText: string): ServiceRule {
  const label = readSecretLabel(labelText);
  if (label === undefined) throw new Error(`Invalid test label: ${labelText}`);
  const serviceUser = readServiceUser(label);
  if (serviceUser === undefined) {
    throw new Error(`Invalid test service user: ${labelText}`);
  }
  const executable = readAbsolutePath(
    join("/", "usr", "local", "lib", "services", "demo"),
  );
  const workingFolder = readAbsolutePath(join("/", "var", "lib", "demo"));
  const scope = readSecretScope("service-scope");
  const reference = readSecretReference("keychain://svc/key");
  const variable = readSafeEnvVarName("DEMO_KEY");
  const digest = readRuleDigest("0123456789ab");
  const position = readSecretPosition(0);
  if (
    executable === undefined ||
    workingFolder === undefined ||
    scope === undefined ||
    reference === undefined ||
    variable === undefined ||
    digest === undefined ||
    position === undefined
  ) {
    throw new Error("Invalid fixture value");
  }
  return {
    label,
    name: "Demo Service",
    serviceUser,
    executable,
    args: [],
    workingFolder,
    secrets: {
      kind: "env-only",
      env: [
        {
          position,
          scope,
          reference,
          delivery: { kind: "env", variable },
        },
      ],
    },
    digest,
  };
}
