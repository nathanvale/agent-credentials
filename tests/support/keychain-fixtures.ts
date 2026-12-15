import { randomBytes } from "node:crypto";
import { join } from "node:path";
import ts from "typescript";
import type { CredentialAdapter } from "../../src/shared/credential-adapter.ts";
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

const forbiddenAdapterFlags = new Set(["-w", "-g", "-ws"]);

const forbiddenAdapterSubstrings: readonly string[] = [
  "delete-generic-password",
  "add-generic-password",
  "set-generic-password-partition-list",
  "add-internet-password",
  "delete-internet-password",
  "delete-keychain",
  "allowUnrestrictedAccess",
];

const forbiddenSecurityFlags = new Set([
  ...forbiddenAdapterFlags,
  ...forbiddenAdapterSubstrings,
]);

const adapterMethodList: readonly (keyof CredentialAdapter)[] = [
  "verify",
  "validateSecretReference",
  "checkScope",
  "checkReference",
  "readSecret",
];

const adapterMethodNames = new Set<string>(adapterMethodList);

type AstWalkContext = {
  readonly inDefaultReadKeychainSecret: boolean;
  readonly inBuildKeychainAdapter: boolean;
  readonly adapterMethod: string | undefined;
};

function collectBunSecretsIdentifiers(sourceFile: ts.SourceFile): Set<string> {
  const names = new Set<string>(["secrets"]);
  for (const statement of sourceFile.statements) {
    if (!ts.isImportDeclaration(statement)) continue;
    if (
      !ts.isStringLiteral(statement.moduleSpecifier) ||
      statement.moduleSpecifier.text !== "bun"
    )
      continue;
    const bindings = statement.importClause?.namedBindings;
    if (bindings === undefined || !ts.isNamedImports(bindings)) continue;
    for (const element of bindings.elements) {
      const importedName = element.propertyName?.text ?? element.name.text;
      if (importedName === "secrets") {
        names.add(element.name.text);
      }
    }
  }
  return names;
}

function checkForbiddenLiteralText(text: string, hits: string[]): void {
  const parts = text.trim().split(/\s+/);
  for (const part of parts) {
    if (forbiddenAdapterFlags.has(part)) hits.push(part);
  }
  for (const forbidden of forbiddenAdapterSubstrings) {
    if (text.includes(forbidden)) hits.push(forbidden);
  }
}

function checkSecretsReference(
  node: ts.Node,
  label: string,
  context: AstWalkContext,
  hits: string[],
): void {
  if (!context.inDefaultReadKeychainSecret) {
    hits.push(
      `${label} in ${context.adapterMethod ?? "outside-defaultReadKeychainSecret"}`,
    );
  }
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.expression === node) {
    if (parent.name.text !== "get") hits.push(`${label}.${parent.name.text}`);
    return;
  }
  if (ts.isElementAccessExpression(parent) && parent.expression === node) {
    const isLiteralGet =
      ts.isStringLiteral(parent.argumentExpression) &&
      parent.argumentExpression.text === "get";
    if (!isLiteralGet) hits.push(`${label}[computed]`);
    return;
  }
  hits.push(`${label} without .get`);
}

function isBunSecretsExpression(node: ts.Node): boolean {
  if (
    ts.isPropertyAccessExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === "Bun" &&
    node.name.text === "secrets"
  )
    return true;
  return (
    ts.isElementAccessExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === "Bun" &&
    ts.isStringLiteral(node.argumentExpression) &&
    node.argumentExpression.text === "secrets"
  );
}

function isDeclarationOrTypeName(node: ts.Identifier): boolean {
  const parent = node.parent;
  if (ts.isFunctionDeclaration(parent) && parent.name === node) return true;
  if (ts.isVariableDeclaration(parent) && parent.name === node) return true;
  if (ts.isPropertySignature(parent) && parent.name === node) return true;
  return ts.isImportSpecifier(parent);
}

function checkSecretReaderIdentifier(
  node: ts.Identifier,
  context: AstWalkContext,
  hits: string[],
): void {
  if (isDeclarationOrTypeName(node)) return;
  const name = node.text;
  if (name === "readKeychainValue") {
    const allowed =
      context.inBuildKeychainAdapter &&
      (context.adapterMethod === undefined ||
        context.adapterMethod === "readSecret");
    if (!allowed) {
      hits.push(`${name} in ${context.adapterMethod ?? "unexpected-scope"}`);
    }
    return;
  }
  if (name === "defaultReadKeychainSecret" || name === "readKeychainSecret") {
    const allowed =
      context.inBuildKeychainAdapter && context.adapterMethod === undefined;
    if (!allowed) {
      hits.push(`${name} in ${context.adapterMethod ?? "unexpected-scope"}`);
    }
  }
}

function nextWalkContext(
  node: ts.Node,
  context: AstWalkContext,
): AstWalkContext {
  if (ts.isFunctionDeclaration(node) && node.name !== undefined) {
    if (node.name.text === "defaultReadKeychainSecret") {
      return { ...context, inDefaultReadKeychainSecret: true };
    }
    if (node.name.text === "buildKeychainAdapter") {
      return { ...context, inBuildKeychainAdapter: true };
    }
  }
  if (
    context.inBuildKeychainAdapter &&
    context.adapterMethod === undefined &&
    (ts.isPropertyAssignment(node) || ts.isMethodDeclaration(node)) &&
    ts.isIdentifier(node.name) &&
    adapterMethodNames.has(node.name.text)
  ) {
    return { ...context, adapterMethod: node.name.text };
  }
  return context;
}

function checkAstNode(
  node: ts.Node,
  context: AstWalkContext,
  secretsIdentifiers: ReadonlySet<string>,
  hits: string[],
): void {
  if (
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isTemplateHead(node) ||
    ts.isTemplateMiddle(node) ||
    ts.isTemplateTail(node)
  ) {
    checkForbiddenLiteralText(node.text, hits);
    return;
  }
  if (isBunSecretsExpression(node)) {
    checkSecretsReference(node, "Bun.secrets", context, hits);
    return;
  }
  if (!ts.isIdentifier(node)) return;
  if (node.text === "allowUnrestrictedAccess") {
    hits.push("allowUnrestrictedAccess");
    return;
  }
  if (secretsIdentifiers.has(node.text)) {
    const parent = node.parent;
    const isSkipped =
      ts.isImportSpecifier(parent) ||
      (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
      (ts.isPropertySignature(parent) && parent.name === node);
    if (!isSkipped) {
      checkSecretsReference(node, node.text, context, hits);
    }
    return;
  }
  checkSecretReaderIdentifier(node, context, hits);
}

export function scanKeychainAdapterSource(sourceText: string): {
  readonly clean: boolean;
  readonly hits: readonly string[];
} {
  const sourceFile = ts.createSourceFile(
    "keychain-adapter.ts",
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  );
  const secretsIdentifiers = collectBunSecretsIdentifiers(sourceFile);
  const hits: string[] = [];

  function visit(node: ts.Node, context: AstWalkContext): void {
    const current = nextWalkContext(node, context);
    checkAstNode(node, current, secretsIdentifiers, hits);
    ts.forEachChild(node, (child) => {
      visit(child, current);
    });
  }

  visit(sourceFile, {
    inDefaultReadKeychainSecret: false,
    inBuildKeychainAdapter: false,
    adapterMethod: undefined,
  });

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
        program: childPath,
        args,
        cwd: workingFolder,
        secrets: [
          { scope: "keychain-scope", reference: keychainRef, delivery },
        ],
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
