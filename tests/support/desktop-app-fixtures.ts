import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildDesktopAppAdapter } from "../../src/adapters/desktop-app-adapter.ts";
import { buildKeychainAdapter } from "../../src/adapters/keychain-adapter.ts";
import { buildSha256Verifier } from "../../src/adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import type { ReadKeychainSecret } from "../../src/shared/credential-adapter.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  createWorkspaceDirs,
  makeFixtureId,
  makeFixtureOpReference,
  makeReleaseScopeSettings,
  makeReleaseSecretReference,
  type ReleaseAdapterName,
  type readOpRecords,
  rootChainHostForPolicy,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "./credentials-fixtures.ts";
import {
  type KeychainSecretCall,
  makeRandomFixtureKeychainAccount,
  makeRandomFixtureService,
  writeSecurityDouble,
} from "./keychain-fixtures.ts";

type OpDoubleRecord = ReturnType<typeof readOpRecords>[number];

const minimalPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");

export function makeRandomFixtureAccount(): string {
  return `acct-${randomBytes(8).toString("hex")}`;
}

function assertDesktopOpEnvironment(
  record: OpDoubleRecord,
  expectedHome: string,
): void {
  if (record.cwd !== "/") {
    throw new Error(`Unexpected op cwd: ${record.cwd}.`);
  }
  for (const key of Object.keys(record.env)) {
    if (
      key === "OP_SERVICE_ACCOUNT_TOKEN" ||
      key === "OP_CONNECT_HOST" ||
      key === "OP_CONNECT_TOKEN" ||
      key.startsWith("OP_CONNECT_")
    ) {
      throw new Error(`Forbidden 1Password environment variable: ${key}.`);
    }
  }
  const actualKeys = Object.keys(record.env).sort();
  if (JSON.stringify(actualKeys) !== JSON.stringify(["HOME", "LANG", "PATH"])) {
    throw new Error(`Unexpected op environment keys: ${actualKeys.join(",")}.`);
  }
  if (
    record.env.HOME !== expectedHome ||
    record.env.LANG !== "C" ||
    record.env.PATH !== minimalPath
  ) {
    throw new Error("Unexpected minimal base environment values.");
  }
}

export function assertDesktopCheckRecord(
  record: OpDoubleRecord,
  expectedHome: string,
): void {
  if (record.argv[0] !== "account" || record.argv[1] !== "list") {
    throw new Error(
      `Disallowed op subcommand during desktop-app check: ${record.argv.join(" ")}.`,
    );
  }
  const expectedArgv = ["account", "list", "--format", "json"];
  if (JSON.stringify(record.argv) !== JSON.stringify(expectedArgv)) {
    throw new Error(
      `Unexpected desktop-app check argv: ${record.argv.join(" ")}.`,
    );
  }
  assertDesktopOpEnvironment(record, expectedHome);
}

export function assertDesktopReadRecord(
  record: OpDoubleRecord,
  expectedAccount: string,
  expectedReference: string,
  expectedHome: string,
): void {
  const expectedArgv = [
    "read",
    "--account",
    expectedAccount,
    expectedReference,
  ];
  if (JSON.stringify(record.argv) !== JSON.stringify(expectedArgv)) {
    throw new Error(
      `Unexpected desktop-app read argv: ${record.argv.join(" ")}.`,
    );
  }
  assertDesktopOpEnvironment(record, expectedHome);
}

export function createDesktopAppWorkspace(
  root: string,
  options: {
    readonly secretValue?: string;
    readonly opMode?:
      | "normal"
      | "missing"
      | "vault-missing"
      | "oversized"
      | "empty"
      | "locked"
      | "stall"
      | "malformed-json"
      | "mismatched-account"
      | "empty-accounts";
    readonly account?: string;
    readonly accountEntries?: readonly Readonly<Record<string, unknown>>[];
    readonly vaultChar?: string;
    readonly itemChar?: string;
    readonly delivery?:
      | { readonly kind: "stdin" }
      | { readonly kind: "env"; readonly variable: string };
    readonly args?: readonly string[];
  } = {},
): {
  readonly userHome: string;
  readonly workingFolder: string;
  readonly callerFolder: string;
  readonly stateRoot: string;
  readonly recordFile: string;
  readonly opDouble: { readonly path: string; readonly sha256: string };
  readonly childPath: string;
  readonly policyPath: string;
  readonly account: string;
  readonly vaultId: string;
  readonly opRef: string;
  readonly secretValue: string;
} {
  const { userHome, workingFolder, callerFolder, stateRoot } =
    createWorkspaceDirs(root);

  const secretValue =
    options.secretValue ?? `desktop-secret-${randomBytes(8).toString("hex")}`;
  const account = options.account ?? makeRandomFixtureAccount();
  const vaultChar = options.vaultChar ?? "a";
  const itemChar = options.itemChar ?? "b";
  const args = options.args ?? [];
  const delivery = options.delivery ?? { kind: "stdin" as const };
  const vaultId = makeFixtureId(vaultChar);
  const opRef = makeFixtureOpReference(vaultChar, itemChar, "credential");
  const recordFile = join(root, "op-desktop-record.jsonl");
  const opDouble = writeOpDouble(root, {
    recordFile,
    secretValue,
    mode: options.opMode ?? "normal",
    accounts: [account],
    ...(options.accountEntries !== undefined
      ? { accountEntries: options.accountEntries }
      : {}),
  });
  const childPath = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args,
    workingFolder,
    home: userHome,
    delivery,
  });
  const policyPath = writePolicyFile(join(root, "policy-dir"), "policy.json", {
    scopes: {
      "desktop-scope": {
        adapter: "desktop-app",
        vaultId,
        account,
      },
    },
    rules: [
      {
        label: "desktop-secret",
        name: "Desktop secret rule",
        program: childPath,
        args,
        cwd: workingFolder,
        secrets: [{ scope: "desktop-scope", reference: opRef, delivery }],
      },
    ],
  });

  return {
    userHome,
    workingFolder,
    callerFolder,
    stateRoot,
    recordFile,
    opDouble,
    childPath,
    policyPath,
    account,
    vaultId,
    opRef,
    secretValue,
  };
}

export function readAdapterReportsMissingOnCheck(
  adapterName: ReleaseAdapterName,
): boolean {
  const opPath = readAbsolutePath(join("/", "bin", "false"));
  const userHome = readAbsolutePath(join("/", "tmp"));
  if (opPath === undefined || userHome === undefined) {
    throw new Error("Fixture paths were not absolute.");
  }
  const noopVerifier = () => Promise.resolve({ ok: true as const });
  if (adapterName === "desktop-app") {
    return buildDesktopAppAdapter({
      opPath,
      opVerifier: noopVerifier,
      userHome,
    }).reportsMissingOnCheck;
  }
  if (adapterName === "keychain") {
    return buildKeychainAdapter({
      securityPath: opPath,
      userHome,
      securityVerifier: noopVerifier,
    }).reportsMissingOnCheck;
  }
  return buildServiceAccountAdapter({
    opPath,
    opVerifier: noopVerifier,
    userHome,
    host: {
      uid: 501,
      ownerUidForPath: (_path: string, statUid: number): number => statUid,
    },
  }).reportsMissingOnCheck;
}

export function siblingReleaseAdapter(
  adapterName: ReleaseAdapterName,
): ReleaseAdapterName {
  if (adapterName === "service-account") return "desktop-app";
  if (adapterName === "desktop-app") return "keychain";
  return "service-account";
}

export function createReleaseSuiteWorkspace(
  root: string,
  adapterName: ReleaseAdapterName,
  opMode: "normal" | "missing" | "oversized" = "normal",
) {
  const { userHome, workingFolder, callerFolder, stateRoot } =
    createWorkspaceDirs(root);

  const tokenValue = `ops_coexist_${adapterName}`;
  const tokenPath = join(root, "sa-token");
  writeFileSync(tokenPath, `${tokenValue}\n`, { mode: 0o600 });

  const secretValue = `suite-secret-${adapterName}-${makeRandomFixtureAccount()}`;
  const account = makeRandomFixtureAccount();
  const siblingAccount = makeRandomFixtureAccount();
  const keychainService = makeRandomFixtureService();
  const keychainAccount = makeRandomFixtureKeychainAccount();
  const siblingKeychainService = makeRandomFixtureService();
  const recordFile = join(root, "op-suite.jsonl");
  const securityRecordFile = join(root, "security-suite.jsonl");
  const opDouble = writeOpDouble(root, {
    recordFile,
    secretValue,
    mode: opMode,
    accounts: [account, siblingAccount],
  });
  const securityDouble = writeSecurityDouble(root, {
    recordFile: securityRecordFile,
    mode: opMode,
  });
  const keychainCalls: KeychainSecretCall[] = [];
  const readKeychainSecret: ReadKeychainSecret = ({
    service,
    account: acct,
  }): Promise<string | null> => {
    keychainCalls.push({ service: service.value, account: acct.value });
    if (opMode === "missing") return Promise.resolve(null);
    if (opMode === "oversized")
      return Promise.reject(new Error("keychain-unavailable-fixture"));
    return Promise.resolve(secretValue);
  };

  const childArgs = ["--mode", "stdin"];
  const envArgs = ["--mode", "env"];
  const stdinChild = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args: childArgs,
    workingFolder,
    home: userHome,
    delivery: { kind: "stdin" },
    fileName: "stdin-child.ts",
  });
  const envChild = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args: envArgs,
    workingFolder,
    home: userHome,
    delivery: { kind: "env", variable: "DESKTOP_API_TOKEN" },
    fileName: "env-child.ts",
  });
  const otherChild = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args: ["--other"],
    workingFolder,
    home: userHome,
    fileName: "other-child.ts",
  });
  const failingChild = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args: [],
    workingFolder,
    home: userHome,
    exitCode: 7,
    fileName: "failing-child.ts",
  });

  const vaultA = makeFixtureId("a");
  const vaultB = makeFixtureId("c");
  const vaultC = makeFixtureId("d");
  const opRef = makeReleaseSecretReference(adapterName, {
    vaultChar: "a",
    itemChar: "b",
    field: "credential",
    service: keychainService,
    keychainAccount,
  });
  const policyPath = writePolicyFile(join(root, "policy-dir"), "policy.json", {
    scopes: {
      "primary-scope": makeReleaseScopeSettings(adapterName, {
        vaultId: vaultA,
        tokenPath,
        account,
        service: keychainService,
      }),
      "ruleless-scope": makeReleaseScopeSettings(adapterName, {
        vaultId: vaultB,
        tokenPath,
        account,
        service: `${keychainService}.ruleless`,
      }),
      "sibling-scope": makeReleaseScopeSettings(
        siblingReleaseAdapter(adapterName),
        {
          vaultId: vaultC,
          tokenPath,
          account: siblingAccount,
          service: siblingKeychainService,
        },
      ),
    },
    rules: [
      {
        label: "rule-stdin",
        name: "Explicit stdin rule",
        program: stdinChild,
        args: childArgs,
        cwd: workingFolder,
        secrets: [
          {
            scope: "primary-scope",
            reference: opRef,
            delivery: { kind: "stdin" },
          },
        ],
      },
      {
        label: "rule-default",
        name: "Default stdin rule",
        program: stdinChild,
        args: childArgs,
        cwd: workingFolder,
        secrets: [{ scope: "primary-scope", reference: opRef }],
      },
      {
        label: "rule-env",
        name: "Env delivery rule",
        program: envChild,
        args: envArgs,
        cwd: workingFolder,
        secrets: [
          {
            scope: "primary-scope",
            reference: opRef,
            delivery: { kind: "env", variable: "DESKTOP_API_TOKEN" },
          },
        ],
      },
      {
        label: "rule-other",
        name: "Other program rule",
        program: otherChild,
        args: ["--other"],
        cwd: workingFolder,
        secrets: [{ scope: "primary-scope", reference: opRef }],
      },
      {
        label: "rule-fail",
        name: "Failing child rule",
        program: failingChild,
        args: [],
        cwd: workingFolder,
        secrets: [{ scope: "primary-scope", reference: opRef }],
      },
    ],
  });

  const built = testBuild({
    policyPath,
    stateRoot,
    opPath: opDouble.path,
    opSha256: opDouble.sha256,
    securityPath: securityDouble.path,
    securityVerifier: buildSha256Verifier(securityDouble.sha256),
    readKeychainSecret,
    userHome,
    callerFolder: () => callerFolder,
    ...rootChainHostForPolicy(policyPath),
  });

  return {
    userHome,
    workingFolder,
    callerFolder,
    stateRoot,
    tokenValue,
    secretValue,
    account,
    keychainService,
    keychainAccount,
    keychainCalls,
    readKeychainSecret,
    recordFile,
    securityRecordFile,
    opDouble,
    securityDouble,
    opRef,
    stdinChild,
    envChild,
    otherChild,
    failingChild,
    policyPath,
    built,
  };
}
