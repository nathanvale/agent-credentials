import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  watch,
  writeFileSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  type OpRateLimitReadResult,
  type RateLimitRequestCount,
  runWithServiceAccountRateLimitCheck,
  type ServiceAccountRateLimitCause,
} from "./live-playground-rate-limit.ts";

const repoRoot = join(import.meta.dir, "../..");
export const playgroundKey = "agent-credentials-playground";
export const playgroundAccount = "service-account";
const securityExecutable = join("/", "usr", "bin", "security");
export const homebrewOpExecutable = join("/", "opt", "homebrew", "bin", "op");
const psExecutable = join("/", "bin", "ps");
export const minimalPath = [join("/", "usr", "bin"), join("/", "bin")].join(
  ":",
);

export function waitForFile(
  folder: string,
  fileName: string,
  timeoutMilliseconds: number,
): Promise<void> {
  const target = join(folder, fileName);
  if (existsSync(target)) return Promise.resolve();
  return new Promise<void>((resolvePromise, rejectPromise) => {
    let settled = false;
    const finish = (error?: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      watcher.close();
      if (error !== undefined) rejectPromise(error);
      else resolvePromise();
    };
    const watcher = watch(folder, (_event, changedName) => {
      if (
        (changedName === null || changedName === fileName) &&
        existsSync(target)
      ) {
        finish();
      }
    });
    const timer = setTimeout(() => {
      finish(new Error(`Timed out waiting for ${fileName}`));
    }, timeoutMilliseconds);
    if (existsSync(target)) finish();
  });
}

export function readJsonId(rawJson: string): string | undefined {
  const parsed: unknown = JSON.parse(rawJson);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return undefined;
  }
  const entry = Object.entries(parsed).find(([key]) => key === "id");
  return typeof entry?.[1] === "string" && entry[1].length > 0
    ? entry[1]
    : undefined;
}

export function readPlaygroundToken(userHome: string): string {
  const result = Bun.spawnSync(
    [
      securityExecutable,
      "find-generic-password",
      "-w",
      "-s",
      playgroundKey,
      "-a",
      playgroundAccount,
    ],
    {
      cwd: "/",
      env: { PATH: minimalPath, LANG: "C", HOME: userHome },
      stdout: "pipe",
      stderr: "pipe",
      timeout: 15_000,
    },
  );
  if (result.exitedDueToTimeout) {
    throw new Error("Timed out reading Playground token from login Keychain.");
  }
  if (result.exitCode !== 0) {
    throw new Error(
      `Failed to read Playground token from login Keychain (exit ${String(result.exitCode)}).`,
    );
  }
  const token = result.stdout.toString().replace(/\r?\n$/, "");
  if (token.length === 0) {
    throw new Error("Playground token from login Keychain was empty.");
  }
  return token;
}

export function normalizeSignalCode(
  signalCode: string | number | null | undefined,
): string | null {
  return signalCode === undefined || signalCode === null
    ? null
    : String(signalCode);
}

export function runPlaygroundOp(
  args: readonly string[],
  userHome: string,
  token: string,
): {
  readonly exitCode: number;
  readonly signalCode: string | null;
  readonly stdout: string;
  readonly stderr: string;
} {
  const result = Bun.spawnSync([homebrewOpExecutable, ...args], {
    cwd: "/",
    env: {
      PATH: minimalPath,
      LANG: "C",
      HOME: userHome,
      OP_SERVICE_ACCOUNT_TOKEN: token,
    },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  if (result.exitedDueToTimeout) {
    throw new Error(
      `Timed out running op ${args[0] ?? "command"} against Playground.`,
    );
  }
  return {
    exitCode: result.exitCode,
    signalCode: normalizeSignalCode(result.signalCode),
    stdout: result.stdout.toString(),
    stderr: result.stderr.toString(),
  };
}

class ServiceAccountRateLimitError extends Error {
  readonly rateLimitCause: ServiceAccountRateLimitCause;

  constructor(rateLimitCause: ServiceAccountRateLimitCause, message: string) {
    super(message);
    this.name = "ServiceAccountRateLimitError";
    this.rateLimitCause = rateLimitCause;
  }
}

function writeStandardErrorLine(line: string): void {
  try {
    writeSync(2, `${line}\n`);
  } catch (error) {
    if (Reflect.get(Object(error), "code") !== "EPIPE") throw error;
  }
}

function requestCount(value: number): RateLimitRequestCount {
  return { kind: "request-count", value };
}

export async function withPlaygroundRateLimitCheck<T>(
  options: {
    readonly userHome: string;
    readonly token: string;
    readonly rawReserve: string | undefined;
    readonly expectedReads: number;
    readonly expectedWrites: number;
  },
  run: () => Promise<T>,
): Promise<T> {
  const result = await runWithServiceAccountRateLimitCheck(
    {
      readRateLimit: (): OpRateLimitReadResult =>
        runPlaygroundOp(
          ["service-account", "ratelimit", "--format", "json"],
          options.userHome,
          options.token,
        ),
      writeLine: writeStandardErrorLine,
      rawReserve: options.rawReserve,
      expectedReads: requestCount(options.expectedReads),
      expectedWrites: requestCount(options.expectedWrites),
    },
    run,
  );
  if (!result.ok) {
    throw new ServiceAccountRateLimitError(result.cause, result.message);
  }
  return result.value;
}

export function inspectProcessEnv(pid: number): string {
  const result = Bun.spawnSync([psExecutable, "eww", "-p", String(pid)], {
    cwd: "/",
    env: { PATH: minimalPath, LANG: "C" },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 10_000,
  });
  if (result.exitedDueToTimeout) {
    throw new Error(`ps eww -p ${String(pid)} timed out.`);
  }
  if (result.exitCode !== 0) {
    throw new Error(
      `ps eww -p ${String(pid)} failed with exit ${String(result.exitCode)}`,
    );
  }
  return result.stdout.toString();
}

export function waitForStopSnippet(
  readyFile: string,
  stopFile: string,
): string {
  return `const readyPath = ${JSON.stringify(readyFile)};
const stopPath = ${JSON.stringify(stopFile)};
const readyTmp = readyPath + ".tmp";
writeFileSync(readyTmp, String(process.pid));
renameSync(readyTmp, readyPath);

if (!existsSync(stopPath)) {
  await new Promise<void>((resolvePromise) => {
    let done = false;
    const stopName = basename(stopPath);
    const finish = (): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      watcher.close();
      resolvePromise();
    };
    const watcher = watch(dirname(stopPath), (_event, changedName) => {
      if ((changedName === null || changedName === stopName) && existsSync(stopPath)) {
        finish();
      }
    });
    const timer = setTimeout(finish, 15_000);
    if (existsSync(stopPath)) finish();
  });
}

process.exit(0);`;
}

export function writeLiveChildScript(
  root: string,
  expectedSha256: string,
  readyFile: string,
  stopFile: string,
): string {
  const scriptPath = join(root, "live-child.ts");
  const code = `#!${process.execPath}
import { createHash } from "node:crypto";
import { existsSync, renameSync, watch, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";

const stdinBytes = await new Response(Bun.stdin.stream()).bytes();
const actualSha = createHash("sha256").update(stdinBytes).digest("hex");
if (actualSha !== ${JSON.stringify(expectedSha256)}) process.exit(11);

${waitForStopSnippet(readyFile, stopFile)}
`;
  writeFileSync(scriptPath, code, { mode: 0o700 });
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

export function compileLiveBuildWithShim(
  root: string,
  policyPath: string,
  stateRoot: string,
): string {
  const binaryPath = join(root, "credentials-live");
  const compile = Bun.spawnSync(
    [
      process.execPath,
      "build",
      "--compile",
      "--no-compile-autoload-bunfig",
      "--no-compile-autoload-dotenv",
      "--define",
      `BUILD_POLICY_PATH=${JSON.stringify(policyPath)}`,
      "--define",
      `BUILD_STATE_ROOT=${JSON.stringify(stateRoot)}`,
      join(repoRoot, "src/builds/live.ts"),
      "--outfile",
      binaryPath,
    ],
    { cwd: root, stdout: "pipe", stderr: "pipe", timeout: 60_000 },
  );
  if (compile.exitedDueToTimeout) {
    throw new Error("Timed out compiling live build.");
  }
  if (compile.exitCode !== 0) {
    throw new Error(
      `Failed to compile live build (exit ${String(compile.exitCode)}): ${compile.stderr.toString()}`,
    );
  }
  const absoluteBinary = readAbsolutePath(binaryPath);
  if (absoluteBinary === undefined) {
    throw new Error("Compiled live binary path was not absolute.");
  }
  const shimPath = join(root, "credentials");
  writeFileSync(shimPath, buildLaunchShim(absoluteBinary), { mode: 0o700 });
  chmodSync(shimPath, 0o700);
  return shimPath;
}

export function createThrowawayPlaygroundItem(
  userHome: string,
  token: string,
  titlePrefix: string,
): {
  readonly vaultId: string;
  readonly itemId: string;
  readonly secretValue: string;
} {
  const vaultResult = runPlaygroundOp(
    ["vault", "get", playgroundKey, "--format", "json"],
    userHome,
    token,
  );
  if (vaultResult.exitCode !== 0) {
    throw new Error(
      `Failed to resolve Playground vault (exit ${String(vaultResult.exitCode)}).`,
    );
  }
  const vaultId = readJsonId(vaultResult.stdout);
  if (vaultId === undefined) {
    throw new Error("Playground vault ID could not be read.");
  }
  const secretValue = randomBytes(24).toString("hex");
  const itemTitle = `${titlePrefix}-${randomBytes(6).toString("hex")}`;
  const createResult = runPlaygroundOp(
    [
      "item",
      "create",
      "--category",
      "API Credential",
      "--vault",
      vaultId,
      "--title",
      itemTitle,
      `credential=${secretValue}`,
      "--format",
      "json",
    ],
    userHome,
    token,
  );
  if (createResult.exitCode !== 0) {
    throw new Error(
      `Failed to create throwaway Playground item (exit ${String(createResult.exitCode)}).`,
    );
  }
  const itemId = readJsonId(createResult.stdout);
  if (itemId === undefined) {
    throw new Error("Throwaway Playground item ID could not be read.");
  }
  return { vaultId, itemId, secretValue };
}

export function deleteThrowawayPlaygroundItem(
  vaultId: string,
  itemId: string,
  userHome: string,
  token: string,
): boolean {
  const deleteResult = runPlaygroundOp(
    ["item", "delete", itemId, "--vault", vaultId],
    userHome,
    token,
  );
  if (deleteResult.exitCode !== 0) return false;
  const listed = runPlaygroundOp(
    ["item", "list", "--vault", vaultId, "--format", "json"],
    userHome,
    token,
  );
  return listed.exitCode === 0 && !listed.stdout.includes(itemId);
}

export async function stopSpawnedProcess(
  proc: ReturnType<typeof Bun.spawn>,
  graceMilliseconds = 5_000,
): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = await Promise.race([
    proc.exited.then(() => false),
    new Promise<boolean>((resolvePromise) => {
      timer = setTimeout(() => resolvePromise(true), graceMilliseconds);
    }),
  ]);
  if (timer !== undefined) clearTimeout(timer);
  if (timedOut) {
    proc.kill("SIGKILL");
    await proc.exited;
  }
}
