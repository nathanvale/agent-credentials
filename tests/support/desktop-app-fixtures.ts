import { randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  makeFixtureId,
  makeFixtureOpReference,
  type readOpRecords,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "./credentials-fixtures.ts";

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
  expectedAccount: string,
  expectedHome: string,
): void {
  if (record.argv[0] !== "whoami") {
    throw new Error(
      `Disallowed op subcommand during desktop-app check: ${record.argv.join(" ")}.`,
    );
  }
  const expectedArgv = ["whoami", "--account", expectedAccount];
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
  options?: {
    readonly secretValue?: string;
    readonly opMode?:
      | "normal"
      | "missing"
      | "vault-missing"
      | "oversized"
      | "empty"
      | "locked"
      | "stall";
    readonly account?: string;
    readonly vaultChar?: string;
    readonly itemChar?: string;
    readonly delivery?:
      | { readonly kind: "stdin" }
      | { readonly kind: "env"; readonly variable: string };
    readonly args?: readonly string[];
  },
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
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const callerFolder = join(root, "caller");
  const stateRoot = join(root, "state");
  mkdirSync(userHome, { recursive: true, mode: 0o700 });
  mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
  mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

  const secretValue =
    options?.secretValue ?? `desktop-secret-${randomBytes(8).toString("hex")}`;
  const account = options?.account ?? makeRandomFixtureAccount();
  const vaultChar = options?.vaultChar ?? "a";
  const itemChar = options?.itemChar ?? "b";
  const vaultId = makeFixtureId(vaultChar);
  const opRef = makeFixtureOpReference(vaultChar, itemChar, "credential");
  const recordFile = join(root, "op-desktop-record.jsonl");
  const opDouble = writeOpDouble(root, {
    recordFile,
    secretValue,
    mode: options?.opMode ?? "normal",
  });
  const childPath = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args: options?.args ?? [],
    workingFolder,
    home: userHome,
    delivery: options?.delivery ?? { kind: "stdin" },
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
        scope: "desktop-scope",
        reference: opRef,
        program: childPath,
        args: options?.args ?? [],
        cwd: workingFolder,
        delivery: options?.delivery ?? { kind: "stdin" },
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
