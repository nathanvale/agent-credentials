import { randomBytes } from "node:crypto";
import { join } from "node:path";
import {
  createWorkspaceDirs,
  readOpRecords,
  sha256Hex,
  writeExecutableWithSha256,
  writeFixtureChild,
  writePolicyFile,
} from "./credentials-fixtures.ts";

type SecurityDoubleRecord = ReturnType<typeof readOpRecords>[number];

export type KeychainSecretCall = {
  readonly service: string;
  readonly account: string;
};

type SecurityDoubleMode =
  | "normal"
  | "empty-scope"
  | "missing"
  | "unavailable"
  | "oversized"
  | "stall";

const minimalPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");

const forbiddenSecurityFlags = new Set([
  "-w",
  "-g",
  "-ws",
  "delete-generic-password",
  "add-generic-password",
]);

const forbiddenAdapterTokens: readonly {
  readonly label: string;
  readonly pattern: RegExp;
}[] = [
  { label: "-w", pattern: /["'`]-w["'`]/ },
  { label: "-g", pattern: /["'`]-g["'`]/ },
  { label: "-ws", pattern: /["'`]-ws["'`]/ },
  { label: "delete-generic-password", pattern: /delete-generic-password/ },
  { label: "add-generic-password", pattern: /add-generic-password/ },
  { label: ".set(", pattern: /\.set\s*\(/ },
  { label: ".delete(", pattern: /\.delete\s*\(/ },
  { label: "allowUnrestrictedAccess", pattern: /allowUnrestrictedAccess/ },
];

export function scanKeychainAdapterSource(sourceText: string): {
  readonly clean: boolean;
  readonly hits: readonly string[];
} {
  const hits: string[] = [];
  for (const token of forbiddenAdapterTokens) {
    if (token.pattern.test(sourceText)) {
      hits.push(token.label);
    }
  }
  return { clean: hits.length === 0, hits };
}

export function makeRandomFixtureService(): string {
  return `fixture.keychain.service.${randomBytes(6).toString("hex")}`;
}

export function makeRandomFixtureKeychainAccount(): string {
  return `fixture-account-${randomBytes(6).toString("hex")}`;
}

export function makeFixtureKeychainReference(
  service: string,
  account: string,
): string {
  return `keychain://${service}/${account}`;
}

export function writeSecurityDouble(
  root: string,
  options: {
    readonly recordFile: string;
    readonly mode?: SecurityDoubleMode;
    readonly fileName?: string;
    readonly leakSecretValue?: string;
  },
): { readonly path: string; readonly sha256: string } {
  const securityPath = join(root, options.fileName ?? "security-double.ts");
  const mode = options.mode ?? "normal";
  const leakSecretValue = options.leakSecretValue ?? null;
  const code = `#!${process.execPath}
import { appendFileSync } from "node:fs";

const argv = process.argv.slice(2);
const record = {
  argv,
  cwd: process.cwd(),
  env: { ...process.env },
};
appendFileSync(${JSON.stringify(options.recordFile)}, JSON.stringify(record) + "\\n");

const mode = ${JSON.stringify(mode)};
const leakSecretValue = ${JSON.stringify(leakSecretValue)};
if (mode === "stall") {
  await new Promise((resolve) => setTimeout(resolve, 30_000));
  process.exit(1);
}
if (mode === "oversized") {
  process.stdout.write("x".repeat(70_000));
  process.exit(0);
}
if (mode === "unavailable") {
  const marker = leakSecretValue ?? "SENSITIVE-SECURITY-STDERR-MARKER";
  process.stderr.write("security: SecKeychainSearchCopyNext: " + marker + "\\n");
  process.exit(36);
}
if (mode === "empty-scope") {
  process.stderr.write("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\\n");
  process.exit(44);
}
if (mode === "missing") {
  if (argv.includes("-a")) {
    process.stderr.write("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\\n");
    process.exit(44);
  }
  process.stdout.write('keychain: "/Users/fixture/Library/Keychains/login.keychain-db"\\nclass: "genp"\\n');
  process.exit(0);
}
process.stdout.write('keychain: "/Users/fixture/Library/Keychains/login.keychain-db"\\nclass: "genp"\\n');
process.exit(0);
`;
  return writeExecutableWithSha256(securityPath, code);
}

export function readSecurityRecords(
  recordFile: string,
): readonly SecurityDoubleRecord[] {
  return readOpRecords(recordFile);
}

function assertSecurityEnvironment(
  record: SecurityDoubleRecord,
  expectedHome: string,
): void {
  if (record.cwd !== "/") {
    throw new Error(`Unexpected security cwd: ${record.cwd}.`);
  }
  const actualKeys = Object.keys(record.env).sort();
  if (JSON.stringify(actualKeys) !== JSON.stringify(["HOME", "LANG", "PATH"])) {
    throw new Error(
      `Unexpected security environment keys: ${actualKeys.join(",")}.`,
    );
  }
  if (
    record.env.HOME !== expectedHome ||
    record.env.LANG !== "C" ||
    record.env.PATH !== minimalPath
  ) {
    throw new Error("Unexpected security minimal base environment values.");
  }
}

function assertNoForbiddenSecurityArgs(argv: readonly string[]): void {
  for (const arg of argv) {
    if (forbiddenSecurityFlags.has(arg)) {
      throw new Error(`Forbidden security argument: ${arg}.`);
    }
  }
}

export function assertSecurityCheckScopeRecord(
  record: SecurityDoubleRecord,
  expectedService: string,
  expectedHome: string,
): void {
  assertNoForbiddenSecurityArgs(record.argv);
  const expectedArgv = ["find-generic-password", "-s", expectedService];
  if (JSON.stringify(record.argv) !== JSON.stringify(expectedArgv)) {
    throw new Error(
      `Unexpected security checkScope argv: ${record.argv.join(" ")}.`,
    );
  }
  assertSecurityEnvironment(record, expectedHome);
}

export function assertSecurityCheckReferenceRecord(
  record: SecurityDoubleRecord,
  expectedService: string,
  expectedAccount: string,
  expectedHome: string,
): void {
  assertNoForbiddenSecurityArgs(record.argv);
  const expectedArgv = [
    "find-generic-password",
    "-s",
    expectedService,
    "-a",
    expectedAccount,
  ];
  if (JSON.stringify(record.argv) !== JSON.stringify(expectedArgv)) {
    throw new Error(
      `Unexpected security checkReference argv: ${record.argv.join(" ")}.`,
    );
  }
  assertSecurityEnvironment(record, expectedHome);
}

export function createKeychainWorkspace(
  root: string,
  options: {
    readonly secretValue?: string;
    readonly securityMode?: SecurityDoubleMode;
    readonly service?: string;
    readonly account?: string;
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
  readonly securityDouble: { readonly path: string; readonly sha256: string };
  readonly childPath: string;
  readonly policyPath: string;
  readonly service: string;
  readonly account: string;
  readonly keychainRef: string;
  readonly secretValue: string;
} {
  const { userHome, workingFolder, callerFolder, stateRoot } =
    createWorkspaceDirs(root);

  const secretValue =
    options.secretValue ?? `keychain-secret-${randomBytes(8).toString("hex")}`;
  const service = options.service ?? makeRandomFixtureService();
  const account = options.account ?? makeRandomFixtureKeychainAccount();
  const args = options.args ?? [];
  const delivery = options.delivery ?? { kind: "stdin" as const };
  const keychainRef = makeFixtureKeychainReference(service, account);
  const recordFile = join(root, "security-record.jsonl");
  const securityDouble = writeSecurityDouble(root, {
    recordFile,
    mode: options.securityMode ?? "normal",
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
      "keychain-scope": {
        adapter: "keychain",
        service,
      },
    },
    rules: [
      {
        label: "keychain-secret",
        name: "Keychain secret rule",
        scope: "keychain-scope",
        reference: keychainRef,
        program: childPath,
        args,
        cwd: workingFolder,
        delivery,
      },
    ],
  });

  return {
    userHome,
    workingFolder,
    callerFolder,
    stateRoot,
    recordFile,
    securityDouble,
    childPath,
    policyPath,
    service,
    account,
    keychainRef,
    secretValue,
  };
}
