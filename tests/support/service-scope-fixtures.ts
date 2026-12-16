import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import type { ReadKeychainSecret } from "../../src/shared/credential-adapter.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  writeOpDouble,
  writePolicyFile,
} from "./credentials-fixtures.ts";
import { testFolder } from "./test-folder.ts";

export const serviceScopeLabel = {
  service: "actest-scope-service",
  access: "actest-scope-access",
} as const;

export const serviceScopeName = {
  service: "service-vault",
  agent: "agent-vault",
} as const;

export const fixtureTokenValue = "ops_fixture_token_caller_readable";

const serviceVault = "s";
const agentVault = "g";

type ScopeFixture = Readonly<Record<string, unknown>>;

export type ServiceScopeWorkspace = {
  readonly root: string;
  readonly tokenFile: string;
  readonly opRecords: () => ReturnType<typeof readOpRecords>;
  readonly serviceRule: (scope: string) => ScopeFixture;
  readonly accessRule: (scope: string) => ScopeFixture;
  readonly hostFileScope: (vault: "service" | "agent") => ScopeFixture;
  readonly writePolicy: (policy: {
    readonly scopes: Readonly<Record<string, ScopeFixture>>;
    readonly rules?: readonly ScopeFixture[];
    readonly serviceRules?: readonly ScopeFixture[];
  }) => string;
  readonly runCheck: (options: {
    readonly policyPath: string;
    readonly uid?: number;
    readonly platform?: NodeJS.Platform;
    readonly argv: readonly string[];
    readonly readKeychainSecret?: ReadKeychainSecret;
    readonly readSystemKeychainSecret?: ReadKeychainSecret;
  }) => Promise<{
    readonly result: Readonly<Record<string, unknown>>;
    readonly message: string;
  }>;
};

function vaultChar(vault: "service" | "agent"): string {
  return vault === "service" ? serviceVault : agentVault;
}

function serviceVaultReference(vault: "service" | "agent"): string {
  return makeFixtureOpReference(vaultChar(vault), "i", "credential");
}

export function systemKeychainScope(): ScopeFixture {
  return {
    adapter: "service-account",
    vaultId: makeFixtureId(serviceVault),
    tokenSource: {
      kind: "macos-system-keychain",
      service: "actest.system.token",
      account: "service-account",
    },
  };
}

export function setupServiceScopeWorkspace(): ServiceScopeWorkspace {
  const root = testFolder("ac102-service-scope-");
  const workingFolder = join(root, "work");
  const binFolder = join(root, "bin");
  const tokenFolder = join(root, "tokens");
  for (const folder of [workingFolder, binFolder, join(root, "home")]) {
    mkdirSync(folder, { recursive: true, mode: 0o755 });
  }
  mkdirSync(tokenFolder, { mode: 0o700 });
  const tokenFile = join(tokenFolder, "service-account-token");
  writeFileSync(tokenFile, `${fixtureTokenValue}\n`, { mode: 0o600 });
  chmodSync(tokenFile, 0o600);
  const program = join(binFolder, "program");
  writeFileSync(program, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  chmodSync(program, 0o755);
  const recordFile = join(root, "op-calls.jsonl");
  const op = writeOpDouble(root, {
    recordFile,
    secretValue: "fixture-secret-value",
  });
  const policyFolder = join(root, "policy");

  return {
    root,
    tokenFile,
    opRecords: () => readOpRecords(recordFile),
    serviceRule: (scope) => ({
      label: serviceScopeLabel.service,
      name: "Service scope fixture server",
      executable: program,
      args: [],
      cwd: workingFolder,
      secrets: [
        {
          scope,
          reference: serviceVaultReference(
            scope === serviceScopeName.agent ? "agent" : "service",
          ),
          delivery: { kind: "env", variable: "ACTEST_SCOPE_KEY" },
        },
      ],
    }),
    accessRule: (scope) => ({
      label: serviceScopeLabel.access,
      name: "Service scope fixture command",
      program,
      args: [],
      cwd: workingFolder,
      secrets: [
        {
          scope,
          reference: serviceVaultReference(
            scope === serviceScopeName.service ? "service" : "agent",
          ),
        },
      ],
    }),
    hostFileScope: (vault) => ({
      adapter: "service-account",
      vaultId: makeFixtureId(vaultChar(vault)),
      tokenSource: { kind: "host-secret-file", path: tokenFile },
    }),
    writePolicy: (policy) =>
      writePolicyFile(policyFolder, "policy.json", {
        scopes: policy.scopes,
        rules: policy.rules ?? [],
        serviceRules: policy.serviceRules ?? [],
      }),
    runCheck: async (options) => {
      const hostUid = options.uid ?? process.getuid?.() ?? -1;
      const built = testBuild({
        policyPath: options.policyPath,
        stateRoot: join(root, "state"),
        opPath: op.path,
        opSha256: op.sha256,
        userHome: join(root, "home"),
        chainTop: root,
        uid: hostUid,
        ...(options.platform === undefined
          ? {}
          : { platform: options.platform }),
        ownerUidForPath: (path, statUid) => {
          if ([tokenFile, workingFolder, program].includes(path)) {
            return hostUid;
          }
          return path === root || path.startsWith(`${policyFolder}`)
            ? 0
            : statUid;
        },
        ...(options.readKeychainSecret === undefined
          ? {}
          : { readKeychainSecret: options.readKeychainSecret }),
        ...(options.readSystemKeychainSecret === undefined
          ? {}
          : { readSystemKeychainSecret: options.readSystemKeychainSecret }),
      });
      const ran = await runInProcess(built.contract, built.setup)(options.argv);
      if (ran.kind !== "envelope") {
        throw new Error(`Expected an envelope, got ${ran.kind}.`);
      }
      return { result: ran.envelope.result, message: ran.envelope.message };
    },
  };
}
