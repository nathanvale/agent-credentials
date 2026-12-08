import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { diagnosticsAddon } from "agent-cli-kernel/addons/diagnostics";
import { credentialsCliName } from "../../src/shared/credential-causes.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  makeReleaseScopeSettings,
  type ReleaseAdapterName,
  sha256Hex,
  writeExecutableWithSha256,
  writePolicyFile,
} from "./credentials-fixtures.ts";

type LeakHit = {
  readonly sink: string;
  readonly needle: string;
};

type LeakyOpMarkerEntry = {
  readonly subcommand: string;
  readonly wroteStdout: boolean;
  readonly wroteStderr: boolean;
};

export type ObservableSinks = {
  readonly stdout: string;
  readonly stderr: string;
  readonly envelopeJson: string;
  readonly diagnosticsRoot: string;
  readonly stateRoot: string;
};

type SecretScanWorkspace = {
  readonly userHome: string;
  readonly workingFolder: string;
  readonly callerFolder: string;
  readonly stateRoot: string;
  readonly diagnosticsStateHome: string;
  readonly tokenPath: string;
};

export function createSecretScanWorkspace(root: string): SecretScanWorkspace {
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const callerFolder = join(root, "caller");
  const stateRoot = join(root, "state");
  const diagnosticsStateHome = join(root, "xdg-state");
  mkdirSync(userHome, { recursive: true, mode: 0o700 });
  mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
  mkdirSync(callerFolder, { recursive: true, mode: 0o700 });
  mkdirSync(diagnosticsStateHome, { recursive: true, mode: 0o700 });
  chmodSync(diagnosticsStateHome, 0o700);
  const tokenPath = join(root, "sa-token");
  writeFileSync(tokenPath, `ops_tok_${randomBytes(8).toString("hex")}\n`, {
    mode: 0o600,
  });
  return {
    userHome,
    workingFolder,
    callerFolder,
    stateRoot,
    diagnosticsStateHome,
    tokenPath,
  };
}

export function collectFilesRecursively(root: string): readonly string[] {
  if (!existsSync(root)) return [];
  const results: string[] = [];
  const stack: string[] = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) continue;
    for (const entry of readdirSync(current)) {
      const fullPath = join(current, entry);
      const info = statSync(fullPath);
      if (info.isDirectory()) {
        stack.push(fullPath);
      } else if (info.isFile()) {
        results.push(fullPath);
      }
    }
  }
  return results;
}

function collectTextHits(
  sinkName: string,
  content: string,
  forbiddenValues: readonly string[],
  hits: LeakHit[],
): void {
  for (const needle of forbiddenValues) {
    if (content.includes(needle)) {
      hits.push({ sink: sinkName, needle });
    }
  }
}

function collectFolderHits(
  prefix: string,
  folderPath: string,
  forbiddenValues: readonly string[],
  hits: LeakHit[],
): void {
  for (const filePath of collectFilesRecursively(folderPath)) {
    collectTextHits(
      `${prefix}:${filePath}`,
      readFileSync(filePath, "utf8"),
      forbiddenValues,
      hits,
    );
  }
}

export function scanSinksForLeaks(
  sinks: ObservableSinks,
  forbiddenValues: readonly string[],
): { readonly clean: boolean; readonly hits: readonly LeakHit[] } {
  const hits: LeakHit[] = [];
  collectTextHits("stdout", sinks.stdout, forbiddenValues, hits);
  collectTextHits("stderr", sinks.stderr, forbiddenValues, hits);
  collectTextHits("envelope", sinks.envelopeJson, forbiddenValues, hits);
  collectFolderHits(
    "diagnostics",
    sinks.diagnosticsRoot,
    forbiddenValues,
    hits,
  );
  collectFolderHits("journal", sinks.stateRoot, forbiddenValues, hits);
  return { clean: hits.length === 0, hits };
}

export function writePrintingChild(
  root: string,
  options: {
    readonly fileName: string;
    readonly delivery:
      | { readonly kind: "stdin" }
      | { readonly kind: "env"; readonly variable: string };
    readonly expectedSecretSha256: string;
    readonly expectedArgs: readonly string[];
    readonly markerFile: string;
    readonly exitCode: number;
  },
): string {
  const scriptPath = join(root, options.fileName);
  const envVariable =
    options.delivery.kind === "env" ? options.delivery.variable : null;
  const code = `#!${process.execPath}
import { createHash } from "node:crypto";
import { writeFileSync, writeSync } from "node:fs";
const envVariable = ${JSON.stringify(envVariable)};
const expectedSecretSha256 = ${JSON.stringify(options.expectedSecretSha256)};
const expectedArgsJson = ${JSON.stringify(JSON.stringify(options.expectedArgs))};
const markerFile = ${JSON.stringify(options.markerFile)};
const secretValue =
  envVariable === null
    ? new TextDecoder().decode(await new Response(Bun.stdin.stream()).bytes())
    : (process.env[envVariable] ?? "");
const actualSha256 = createHash("sha256").update(secretValue, "utf8").digest("hex");
if (actualSha256 !== expectedSecretSha256) process.exit(81);
const actualArgs = process.argv.slice(2);
if (JSON.stringify(actualArgs) !== expectedArgsJson) process.exit(82);
const argsText = actualArgs.join(" ");
writeSync(1, "LEAK_STDOUT:" + secretValue + ":" + argsText + "\\n");
writeSync(2, "LEAK_STDERR:" + secretValue + ":" + argsText + "\\n");
writeFileSync(markerFile, "printed", { mode: 0o600 });
process.exit(${String(options.exitCode)});
`;
  writeFileSync(scriptPath, code, { mode: 0o700 });
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

export function writeLeakyOpDouble(
  root: string,
  options: {
    readonly fileName: string;
    readonly secretValue: string;
    readonly failWithLeak: boolean;
    readonly markerFile?: string;
  },
): { readonly path: string; readonly sha256: string } {
  const opPath = join(root, options.fileName);
  const markerFile = options.markerFile ?? null;
  const code = `#!${process.execPath}
import { appendFileSync, writeSync } from "node:fs";
const secretValue = ${JSON.stringify(options.secretValue)};
const failWithLeak = ${JSON.stringify(options.failWithLeak)};
const markerFile = ${JSON.stringify(markerFile)};
const argv = process.argv.slice(2);
const subcommand = argv[0] === "read" ? "read" : argv.slice(0, 2).join(" ");
if (failWithLeak) {
  writeSync(1, "op stdout error with secret " + secretValue + "\\n");
  writeSync(2, "op stderr error with secret " + secretValue + "\\n");
  if (markerFile !== null) {
    appendFileSync(
      markerFile,
      JSON.stringify({ subcommand, wroteStdout: true, wroteStderr: true }) + "\\n",
    );
  }
  process.exit(1);
}
writeSync(1, secretValue + "\\n");
process.exit(0);
`;
  return writeExecutableWithSha256(opPath, code);
}

function parseLeakyOpMarkerLine(line: string): LeakyOpMarkerEntry {
  const parsed: unknown = JSON.parse(line);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid leaky op marker line.");
  }
  const entries = new Map<string, unknown>(Object.entries(parsed));
  const subcommand = entries.get("subcommand");
  const wroteStdout = entries.get("wroteStdout");
  const wroteStderr = entries.get("wroteStderr");
  if (
    typeof subcommand !== "string" ||
    typeof wroteStdout !== "boolean" ||
    typeof wroteStderr !== "boolean"
  ) {
    throw new Error("Malformed leaky op marker fields.");
  }
  return { subcommand, wroteStdout, wroteStderr };
}

export function readLeakyOpMarkers(
  markerFile: string,
): readonly LeakyOpMarkerEntry[] {
  if (!existsSync(markerFile)) return [];
  const raw = readFileSync(markerFile, "utf8").trim();
  if (raw.length === 0) return [];
  return raw.split("\n").map(parseLeakyOpMarkerLine);
}

export async function writeDiagnosticsProbeRecord(
  diagnosticsStateHome: string,
  marker: string,
): Promise<string | null> {
  const addon = diagnosticsAddon({
    cli: credentialsCliName,
    environment: { XDG_STATE_HOME: diagnosticsStateHome },
  });
  const controller = new AbortController();
  const attached = addon.attach({
    runId: `diag-probe-${randomBytes(6).toString("hex")}`,
    commandIdentity: `${credentialsCliName}.exec`,
    summary: "diagnostics positive control",
    signal: controller.signal,
    now: () => performance.now(),
  });
  attached.capability.record("diagnostics.probe", { marker }, "info");
  const frozen: unknown = await attached.freeze(5_000);
  if (typeof frozen !== "object" || frozen === null || Array.isArray(frozen)) {
    return null;
  }
  const fields = new Map<string, unknown>(Object.entries(frozen));
  const status = fields.get("status");
  const closed = fields.get("closed");
  const file = fields.get("file");
  if (status !== "available" || closed !== true || typeof file !== "string") {
    return null;
  }
  return file;
}

export function writeCliRunner(
  root: string,
  config: {
    readonly fileName?: string;
    readonly policyPath: string;
    readonly stateRoot: string;
    readonly opPath: string;
    readonly opSha256: string;
    readonly userHome: string;
    readonly diagnosticsStateHome: string;
    readonly plantedLeak?: {
      readonly stdout?: string;
      readonly stderr?: string;
    };
  },
): string {
  const runnerPath = join(root, config.fileName ?? "run-credentials.ts");
  const kernelModule = fileURLToPath(import.meta.resolve("agent-cli-kernel"));
  const testBuildModule = join(process.cwd(), "src", "builds", "test.ts");
  const plantedStdout = config.plantedLeak?.stdout ?? null;
  const plantedStderr = config.plantedLeak?.stderr ?? null;
  const code = `import { writeSync } from "node:fs";
import { runProcess } from ${JSON.stringify(kernelModule)};
import { testBuild } from ${JSON.stringify(testBuildModule)};

const built = testBuild({
  policyPath: ${JSON.stringify(config.policyPath)},
  stateRoot: ${JSON.stringify(config.stateRoot)},
  opPath: ${JSON.stringify(config.opPath)},
  opSha256: ${JSON.stringify(config.opSha256)},
  userHome: ${JSON.stringify(config.userHome)},
  environment: { XDG_STATE_HOME: ${JSON.stringify(config.diagnosticsStateHome)} },
});

const plantedStdout = ${JSON.stringify(plantedStdout)};
const plantedStderr = ${JSON.stringify(plantedStderr)};
if (plantedStdout !== null) writeSync(1, plantedStdout);
if (plantedStderr !== null) writeSync(2, plantedStderr);

await runProcess(built.contract, built.setup)(process.argv.slice(2));
`;
  writeFileSync(runnerPath, code, { mode: 0o700 });
  return runnerPath;
}

export function scanCapturedRun(
  ran: { readonly stdout: string; readonly stderr: string },
  envelopeJson: string,
  ws: {
    readonly diagnosticsStateHome: string;
    readonly stateRoot: string;
  },
  forbiddenValues: readonly string[],
): { readonly clean: boolean; readonly hits: readonly LeakHit[] } {
  return scanSinksForLeaks(
    {
      stdout: ran.stdout,
      stderr: ran.stderr,
      envelopeJson,
      diagnosticsRoot: ws.diagnosticsStateHome,
      stateRoot: ws.stateRoot,
    },
    forbiddenValues,
  );
}

type PrintingChildCase = {
  readonly label: string;
  readonly program: string;
  readonly markerFile: string;
  readonly expectedExit: number;
  readonly expectedCause: string;
};

export function setupPrintingChildSuite(
  root: string,
  ws: SecretScanWorkspace,
  secretValue: string,
  expectedArgs: readonly string[],
  adapter: ReleaseAdapterName = "service-account",
): {
  readonly runnerPath: string;
  readonly cases: readonly PrintingChildCase[];
} {
  const expectedSecretSha256 = sha256Hex(secretValue);
  const opDouble = writeLeakyOpDouble(root, {
    fileName: "op-normal.ts",
    secretValue,
    failWithLeak: false,
  });
  const specs: readonly {
    readonly label: string;
    readonly name: string;
    readonly delivery:
      | { readonly kind: "stdin" }
      | { readonly kind: "env"; readonly variable: string };
    readonly childExit: number;
    readonly expectedExit: number;
    readonly expectedCause: string;
  }[] = [
    {
      label: "stdin-ok",
      name: "Stdin printing child exit 0",
      delivery: { kind: "stdin" },
      childExit: 0,
      expectedExit: 0,
      expectedCause: "SUCCESS_COMPLETED",
    },
    {
      label: "stdin-fail",
      name: "Stdin printing child exit 7",
      delivery: { kind: "stdin" },
      childExit: 7,
      expectedExit: 3,
      expectedCause: "DOMAIN_CREDENTIALS_CHILD_FAILED",
    },
    {
      label: "env-ok",
      name: "Env printing child exit 0",
      delivery: { kind: "env", variable: "APP_API_TOKEN" },
      childExit: 0,
      expectedExit: 0,
      expectedCause: "SUCCESS_COMPLETED",
    },
    {
      label: "env-fail",
      name: "Env printing child exit 9",
      delivery: { kind: "env", variable: "APP_API_TOKEN" },
      childExit: 9,
      expectedExit: 3,
      expectedCause: "DOMAIN_CREDENTIALS_CHILD_FAILED",
    },
  ];
  const opRef = makeFixtureOpReference("a", "b", "credential");
  const cases: PrintingChildCase[] = [];
  const rules: Record<string, unknown>[] = [];
  for (const spec of specs) {
    const markerFile = join(root, `${spec.label}.marker`);
    const program = writePrintingChild(root, {
      fileName: `${spec.label}.ts`,
      delivery: spec.delivery,
      expectedSecretSha256,
      expectedArgs,
      markerFile,
      exitCode: spec.childExit,
    });
    cases.push({
      label: spec.label,
      program,
      markerFile,
      expectedExit: spec.expectedExit,
      expectedCause: spec.expectedCause,
    });
    rules.push({
      label: spec.label,
      name: spec.name,
      scope: "fixture-scope",
      reference: opRef,
      program,
      args: expectedArgs,
      cwd: ws.workingFolder,
      delivery: spec.delivery,
    });
  }
  const policyPath = writePolicyFile(join(root, "policy-dir"), "policy.json", {
    scopes: {
      "fixture-scope": makeReleaseScopeSettings(adapter, {
        vaultId: makeFixtureId("a"),
        tokenPath: ws.tokenPath,
        account: "acct-check7-fixture",
      }),
    },
    rules,
  });
  const runnerPath = writeCliRunner(root, {
    policyPath,
    stateRoot: ws.stateRoot,
    opPath: opDouble.path,
    opSha256: opDouble.sha256,
    userHome: ws.userHome,
    diagnosticsStateHome: ws.diagnosticsStateHome,
  });
  return { runnerPath, cases };
}

export function runCredentialsSubprocess(
  runnerPath: string,
  argv: readonly string[],
  cwd: string,
): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const ran = Bun.spawnSync([process.execPath, "run", runnerPath, ...argv], {
    cwd,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
    killSignal: "SIGKILL",
  });
  if (
    ran.exitedDueToTimeout ||
    (ran.signalCode !== undefined && ran.signalCode !== null)
  ) {
    throw new Error(
      `Credentials subprocess did not exit cleanly (exitedDueToTimeout=${String(ran.exitedDueToTimeout)}, signalCode=${String(ran.signalCode)}).`,
    );
  }
  return {
    exitCode: ran.exitCode,
    stdout: ran.stdout.toString(),
    stderr: ran.stderr.toString(),
  };
}
