import {
  chmodSync,
  existsSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { writeExecutableWithSha256 } from "./credentials-fixtures.ts";

type LeakHit = {
  readonly sink: string;
  readonly needle: string;
};

export type ObservableSinks = {
  readonly stdout: string;
  readonly stderr: string;
  readonly envelopeJson: string;
  readonly diagnosticsRoot: string;
  readonly stateRoot: string;
};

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
    readonly exitCode: number;
  },
): string {
  const scriptPath = join(root, options.fileName);
  const envVariable =
    options.delivery.kind === "env" ? options.delivery.variable : null;
  const code = `#!${process.execPath}
const envVariable = ${JSON.stringify(envVariable)};
const secretValue =
  envVariable === null
    ? new TextDecoder().decode(await new Response(Bun.stdin.stream()).bytes())
    : (process.env[envVariable] ?? "");
const argsText = process.argv.slice(2).join(" ");
process.stdout.write("LEAK_STDOUT:" + secretValue + ":" + argsText + "\\n");
process.stderr.write("LEAK_STDERR:" + secretValue + ":" + argsText + "\\n");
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
  },
): { readonly path: string; readonly sha256: string } {
  const opPath = join(root, options.fileName);
  const code = `#!${process.execPath}
const secretValue = ${JSON.stringify(options.secretValue)};
const failWithLeak = ${JSON.stringify(options.failWithLeak)};
if (failWithLeak) {
  process.stdout.write("op stdout error with secret " + secretValue + "\\n");
  process.stderr.write("op stderr error with secret " + secretValue + "\\n");
  process.exit(1);
}
process.stdout.write(secretValue + "\\n");
process.exit(0);
`;
  return writeExecutableWithSha256(opPath, code);
}

export function writeCliRunner(
  root: string,
  config: {
    readonly policyPath: string;
    readonly stateRoot: string;
    readonly opPath: string;
    readonly opSha256: string;
    readonly userHome: string;
    readonly diagnosticsStateHome: string;
  },
): string {
  const runnerPath = join(root, "run-credentials.ts");
  const kernelModule = fileURLToPath(import.meta.resolve("agent-cli-kernel"));
  const testBuildModule = join(process.cwd(), "src", "builds", "test.ts");
  const code = `import { runProcess } from ${JSON.stringify(kernelModule)};
import { testBuild } from ${JSON.stringify(testBuildModule)};

const built = testBuild({
  policyPath: ${JSON.stringify(config.policyPath)},
  stateRoot: ${JSON.stringify(config.stateRoot)},
  opPath: ${JSON.stringify(config.opPath)},
  opSha256: ${JSON.stringify(config.opSha256)},
  userHome: ${JSON.stringify(config.userHome)},
  environment: { XDG_STATE_HOME: ${JSON.stringify(config.diagnosticsStateHome)} },
});

await runProcess(built.contract, built.setup)(process.argv.slice(2));
`;
  writeFileSync(runnerPath, code, { mode: 0o700 });
  return runnerPath;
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
