import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, isAbsolute, join, relative, resolve } from "node:path";

export type TestRunEnvironment = Readonly<Record<string, string | undefined>>;

export const testRunFolderVariable = "TEST_RUN_FOLDER";
export const testRunProcessVariable = "TEST_RUN_PID";
export const teardownMark = ".test-run-teardown";
export const testRunProcessMark = ".test-run-process";

const bareTempMilliseconds = 10_000;
const signalGraceMilliseconds = 2_000;
const runFolderPrefix = "test-run-";
const startingFolderPattern = new RegExp(`^${runFolderPrefix}([1-9]\\d*)-`);
const missingCodes = new Set<unknown>(["ENOENT", "ENOTDIR"]);
const stoppedCodes = new Set<unknown>(["ESRCH", "EPERM"]);
const liveMarkPattern = new RegExp(
  `^${testRunProcessVariable}=([1-9]\\d*)\\n$`,
);
const markFlags =
  constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
function writeProcessMark(runFolder: string, pid: number): number {
  const tempMark = join(runFolder, `${testRunProcessMark}.tmp`);
  const fd = openSync(
    tempMark,
    constants.O_CREAT |
      constants.O_EXCL |
      constants.O_RDWR |
      constants.O_NOFOLLOW,
    0o600,
  );
  try {
    writeSync(fd, `${testRunProcessVariable}=${pid}\n`);
    renameSync(tempMark, join(runFolder, testRunProcessMark));
    return fd;
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

export function insideFolder(path: string, folder: string): boolean {
  const way = relative(folder, path);
  return way === "" || (!way.startsWith("..") && !isAbsolute(way));
}

export function stopProcess(
  pid: number,
  group: boolean,
  signal: NodeJS.Signals = "SIGKILL",
): void {
  try {
    process.kill(group ? -pid : pid, signal);
  } catch (error) {
    if (!stoppedCodes.has(Reflect.get(Object(error), "code"))) throw error;
  }
}

function namesIn(folder: string): Set<string> {
  try {
    return new Set(readdirSync(folder));
  } catch (error) {
    if (missingCodes.has(Reflect.get(Object(error), "code"))) return new Set();
    throw error;
  }
}

function realFolder(path: string): string {
  return realpathSync.native(path);
}

function bareTemp(bun: string = process.execPath): string {
  const child = Bun.spawnSync(
    [bun, "-e", "process.stdout.write(require('node:os').tmpdir())"],
    {
      env: {},
      stdout: "pipe",
      stderr: "pipe",
      timeout: bareTempMilliseconds,
      killSignal: "SIGKILL",
    },
  );
  if (child.exitedDueToTimeout || child.exitCode !== 0) {
    const why = child.exitedDueToTimeout
      ? `timed out after ${bareTempMilliseconds} ms`
      : `exited ${String(child.exitCode)}: ${child.stderr.toString().trim() || "(no output)"}`;
    throw new Error(
      `Reading the bare system temp folder with ${bun} ${why}. Repair: check that Bun starts cleanly, then run the tests again.`,
    );
  }
  return child.stdout.toString();
}

export function leftoverFolders(
  env: TestRunEnvironment,
  bun: string = process.execPath,
): string[] {
  if (env[testRunFolderVariable] !== undefined) return [];
  const folders = [env.STATE_TEST_DIR, env.TMPDIR || tmpdir(), bareTemp(bun)]
    .filter(
      (folder): folder is string =>
        folder !== undefined && folder !== "" && existsSync(folder),
    )
    .map(realFolder);
  return [...new Set(folders)];
}

export type TestRunOptions = {
  readonly cwd: string;
  readonly env: TestRunEnvironment;
  readonly leftoverFolders: readonly string[];
  readonly strict: boolean;
  readonly report: (line: string) => void;
  readonly limitMilliseconds?: number;
  readonly leftoverOwner?: number;
};

function readProcessMark(folder: string): number | undefined {
  let fd: number;
  try {
    fd = openSync(join(folder, testRunProcessMark), markFlags);
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) return undefined;
    const buffer = new Uint8Array(64);
    const bytes = readSync(fd, buffer, 0, 64, 0);
    const text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(buffer.subarray(0, bytes));
    const pid = Number(liveMarkPattern.exec(text)?.[1]);
    if (!Number.isSafeInteger(pid)) return undefined;
    return pid;
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return Reflect.get(Object(error), "code") === "EPERM";
  }
}

function entryKind(path: string): "directory" | "missing" | "other" {
  try {
    return lstatSync(path).isDirectory() ? "directory" : "other";
  } catch (error) {
    return missingCodes.has(Reflect.get(Object(error), "code"))
      ? "missing"
      : "other";
  }
}

function isStartingRunFolder(path: string): boolean {
  const pid = Number(startingFolderPattern.exec(basename(path))?.[1]);
  return Number.isSafeInteger(pid) && processAlive(pid);
}

function hasMarkEntry(path: string): boolean {
  try {
    return (
      lstatSync(join(path, testRunProcessMark), { throwIfNoEntry: false }) !==
      undefined
    );
  } catch {
    return false;
  }
}

function isLiveRunFolder(path: string): boolean {
  const kind = entryKind(path);
  if (kind !== "directory") return kind === "missing";
  const pid = readProcessMark(path);
  if (pid !== undefined) return processAlive(pid);
  if (hasMarkEntry(path)) return false;
  return isStartingRunFolder(path);
}

const bunNodeFolder = `bun-node-${process.getuid?.()}-${Bun.revision.slice(0, 9)}`;

function isBunOwnFolder(
  folder: string,
  name: string,
  stateFolder: string | undefined,
): boolean {
  if (name !== bunNodeFolder || folder === stateFolder) return false;
  try {
    return lstatSync(join(folder, name)).isDirectory();
  } catch {
    return false;
  }
}

function ownedBy(path: string, owner: number | undefined): boolean {
  if (owner === undefined) return true;
  try {
    return lstatSync(path).uid === owner;
  } catch {
    return true;
  }
}

function leftoversOf(
  folders: readonly string[],
  before: ReadonlyMap<string, Set<string>>,
  runFolder: string,
  stateFolder: string | undefined,
  owner: number | undefined,
): string[] {
  return folders.flatMap((folder) =>
    [...namesIn(folder)]
      .filter(
        (name) =>
          !isBunOwnFolder(folder, name, stateFolder) &&
          !before.get(folder)?.has(name),
      )
      .map((name) => join(folder, name))
      .filter(
        (path) =>
          path !== runFolder && ownedBy(path, owner) && !isLiveRunFolder(path),
      ),
  );
}

export type TestRunResult = {
  readonly exitCode: number;
  readonly signalCode: NodeJS.Signals | null;
};

function startBunTest(
  args: readonly string[],
  options: TestRunOptions,
  runFolder: string,
) {
  return Bun.spawn([process.execPath, "test", ...args], {
    cwd: options.cwd,
    env: {
      ...options.env,
      STATE_TEST_DIR: runFolder,
      TMP: runFolder,
      TEMP: runFolder,
      TMPDIR: runFolder,
      [testRunFolderVariable]: runFolder,
      [testRunProcessVariable]: String(process.pid),
    },
    stdio: ["inherit", "inherit", "inherit"],
    detached: true,
  });
}

async function finished(
  child: ReturnType<typeof startBunTest>,
  options: TestRunOptions,
): Promise<number> {
  const killGroup = () => stopProcess(child.pid, true, "SIGKILL");
  let escalation: ReturnType<typeof setTimeout> | undefined;
  let forwarded = false;
  const forward = (signal: NodeJS.Signals) => {
    if (forwarded) {
      clearTimeout(escalation);
      killGroup();
      return;
    }
    forwarded = true;
    stopProcess(child.pid, true, signal);
    escalation = setTimeout(killGroup, signalGraceMilliseconds);
  };
  const limit =
    options.limitMilliseconds === undefined
      ? undefined
      : setTimeout(killGroup, options.limitMilliseconds);
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
  for (const signal of signals) process.on(signal, forward);
  try {
    return await child.exited;
  } finally {
    clearTimeout(limit);
    clearTimeout(escalation);
    for (const signal of signals) process.off(signal, forward);
  }
}

function leftoverProblems(
  leftovers: readonly string[],
  options: TestRunOptions,
): string[] {
  if (leftovers.length === 0) return [];
  const message = `Tests left ${leftovers.length} entry(ies) in the system temp folder, outside the test run folder:\n${leftovers.map((path) => `  ${path}`).join("\n")}\nRepair: make temporary files under os.tmpdir() (testFolder in tests/support/test-folder.ts) and pass process.env to each child, so they land in the test run folder; write no fixed temp path. Then remove the entries above.`;
  if (options.strict) return [message];
  options.report(
    `Warning (another program on this machine may have made these): ${message}`,
  );
  return [];
}

const reportRefusals = {
  missing: (path: string) =>
    `bun test exited 0 but wrote no JUnit report at ${path}, so either the test run stopped before its end and later tests never ran (a test or the code under test called process.exit), or the run held no test (an empty test file or --shard). Repair: replace each process.exit call the tests reach with process.exitCode, or inject the exit so a test can replace it (run each test file alone with bun test; the one that prints no summary holds the call), or add a test; then run the tests again.`,
  unparseable: (path: string) =>
    `bun test exited 0 but its JUnit report at ${path} is not a complete <testsuites> report with tests and failures counts, so the test run cannot show that it reached its end. Repair: make sure no test or code under test writes to that path or calls process.exit, then run the tests again.`,
  special: (path: string, kind: string) =>
    `The JUnit report path ${path} holds a ${kind}, not a regular file, so the test run left it untouched and cannot read a report there. Repair: give --reporter-outfile a path that is free or holds a regular file, make sure no test or code under test creates anything at that path, then run the tests again.`,
  malformed: () =>
    `--reporter-outfile gives bun test no report path (its value is empty, missing or another option), so the test run cannot check a report. Repair: give the path in the same argument, as --reporter-outfile=<path>, then run the tests again.`,
  empty: (path: string) =>
    `bun test exited 0 but its JUnit report at ${path} counts 0 tests, so the test run proved nothing. Repair: give the run at least one test, then run the tests again.`,
  failed: (path: string, failures: number) =>
    `bun test exited 0 but its JUnit report at ${path} counts ${failures} failure(s), so the exit code hid failed tests. Repair: find what set the exit code to 0 after a failure (process.exit(0) or process.exitCode = 0 in a test, a hook or the code under test), remove it, then run the tests again.`,
};

const reportPattern =
  /^(?:<\?xml\b[^>]*\?>\s*)?<testsuites\b([^>]*)>[\s\S]*<\/testsuites>$/;
const reportCount = (attributes: string, name: string) =>
  Number(new RegExp(`\\s${name}="(\\d+)"`).exec(attributes)?.[1]);

function reportEntryKind(path: string): string | undefined {
  const stats = lstatSync(path, { throwIfNoEntry: false });
  if (stats === undefined) return undefined;
  if (stats.isFile()) return "regular file";
  if (stats.isSymbolicLink()) return "symbolic link";
  if (stats.isDirectory()) return "directory";
  if (stats.isFIFO()) return "FIFO";
  if (stats.isSocket()) return "socket";
  return "device";
}

function prepareCallerReport(path: string | undefined, cwd: string) {
  if (path === undefined) return undefined;
  if (path === "") return reportRefusals.malformed();
  const target = resolve(cwd, path);
  const kind = reportEntryKind(target);
  if (kind === "regular file" || kind === "symbolic link") rmSync(target);
  else if (kind !== undefined) return reportRefusals.special(target, kind);
  return undefined;
}

// Platform: Bun JUnit reports open with one <testsuites> root; generated repositories carry no XML parser, so this reads only that root.
function countedRefusal(path: string, text: string): string | undefined {
  const attributes = reportPattern.exec(text.trim())?.[1] ?? "";
  const tests = reportCount(attributes, "tests");
  const failures = reportCount(attributes, "failures");
  if (!Number.isSafeInteger(tests) || !Number.isSafeInteger(failures))
    return reportRefusals.unparseable(path);
  if (tests === 0) return reportRefusals.empty(path);
  if (failures > 0) return reportRefusals.failed(path, failures);
  return undefined;
}

function testRunReportRefusal(path: string): string | undefined {
  const kind = reportEntryKind(path);
  if (kind === undefined) return reportRefusals.missing(path);
  if (kind !== "regular file") return reportRefusals.special(path, kind);
  try {
    return countedRefusal(path, readFileSync(path, "utf8"));
  } catch {
    return reportRefusals.unparseable(path);
  }
}

function testRunResult(
  code: number,
  rawSignal: NodeJS.Signals | number | null,
  problemCount: number,
): TestRunResult {
  const signalCode = typeof rawSignal === "string" ? rawSignal : null;
  if (code !== 0 || signalCode !== null) return { exitCode: code, signalCode };
  return { exitCode: problemCount > 0 ? 1 : 0, signalCode };
}

export async function runTests(
  args: readonly string[],
  options: TestRunOptions,
): Promise<TestRunResult> {
  const callerReport = outfileOf(args);
  const refusal = prepareCallerReport(callerReport, options.cwd);
  if (refusal !== undefined) {
    options.report(refusal);
    return { exitCode: 1, signalCode: null };
  }
  const before = new Map(
    options.leftoverFolders.map((folder) => [folder, namesIn(folder)]),
  );
  const parent = realFolder(
    options.env.STATE_TEST_DIR || options.env.TMPDIR || tmpdir(),
  );
  const runFolder = realFolder(
    mkdtempSync(join(parent, `${runFolderPrefix}${process.pid}-`)),
  );
  const problems: string[] = [];
  const reportPath = resolve(
    options.cwd,
    callerReport ?? join(runFolder, ".test-run-report.xml"),
  );
  const reportArgs = ["--reporter=junit", `--reporter-outfile=${reportPath}`];
  let markFd: number | undefined;
  let child: ReturnType<typeof startBunTest> | undefined;
  let code: number;
  let marked: boolean;
  let junitRefusal: string | undefined;
  try {
    markFd = writeProcessMark(runFolder, process.pid);
    child = startBunTest([...args, ...reportArgs], options, runFolder);
    code = await finished(child, options);
  } finally {
    if (child !== undefined) stopProcess(child.pid, true);
    marked = existsSync(join(runFolder, teardownMark));
    junitRefusal = testRunReportRefusal(reportPath);
    if (markFd !== undefined) closeSync(markFd);
    rmSync(runFolder, { recursive: true, force: true });
  }
  if (code === 0 && junitRefusal !== undefined) problems.push(junitRefusal);
  if (code === 0 && !marked)
    problems.push(
      `bun test did not load tests/support/test-run-folder.ts, so plain bun test is unguarded and a killed test run would leave its folder behind. Repair: add preload = ["./tests/support/test-run-folder.ts"] under [test] in bunfig.toml.`,
    );
  problems.push(
    ...leftoverProblems(
      leftoversOf(
        options.leftoverFolders,
        before,
        runFolder,
        options.env.STATE_TEST_DIR
          ? realFolder(options.env.STATE_TEST_DIR)
          : undefined,
        options.leftoverOwner ?? process.getuid?.(),
      ),
      options,
    ),
  );
  for (const problem of problems) options.report(problem);
  return testRunResult(code, child.signalCode, problems.length);
}

export const hostedCheckTestResultsFolder = ".test-results";

const outfilePattern = /^--reporter-outfile(?:=([\s\S]*))?$/;
function outfileOf(args: readonly string[]): string | undefined {
  const at = args.findLastIndex((arg) => outfilePattern.test(arg));
  if (at < 0) return undefined;
  const next = args[at + 1] ?? "";
  const inline = outfilePattern.exec(args[at] ?? "")?.[1];
  return inline ?? (next.startsWith("-") ? "" : next);
}

export function hostedCheckReportArgs(
  env: TestRunEnvironment,
  cwd: string,
  existingArgs: readonly string[] = [],
): string[] {
  if (env.CI !== "true" || outfileOf(existingArgs) !== undefined) return [];
  const folder = join(cwd, hostedCheckTestResultsFolder);
  mkdirSync(folder, { recursive: true });
  return [
    "--reporter=junit",
    `--reporter-outfile=${join(folder, "junit.xml")}`,
  ];
}

if (import.meta.main) {
  const rawArgs = process.argv.slice(2);
  const args = [
    ...rawArgs,
    ...hostedCheckReportArgs(process.env, process.cwd(), rawArgs),
  ];
  const result = await runTests(args, {
    cwd: process.cwd(),
    env: process.env,
    leftoverFolders: leftoverFolders(process.env),
    strict: process.env.CI === "true",
    report: (line) => process.stderr.write(`${line}\n`),
  });
  if (result.signalCode !== null) process.kill(process.pid, result.signalCode);
  process.exitCode = result.exitCode;
}
