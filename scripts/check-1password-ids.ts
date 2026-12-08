import { join } from "node:path";
import { gitEnvironment } from "./git-environment.ts";
import { startChild, streamErrorMessage } from "./process-runner.ts";

const standaloneIdPattern =
  /(?<![A-Za-z0-9+/_-])[a-z2-7]{26}(?![A-Za-z0-9+/=_-])/g;
const opReferencePattern = /op:\/\/((?:(?!op:\/\/)[^\r\n"'`<>])+)/g;
const onePasswordWebLinkPattern =
  /https?:\/\/[^\s"'`<>]*1password\.(?:com|eu|ca)\/[^\s"'`<>]+/gi;
const onePasswordIdShape = /^[a-z2-7]{26}$/;
const defaultAllowedOpVaults = new Set([
  "fixture",
  "known-vault",
  "agent-credentials-playground",
]);
const repoAllowedOpVaults = new Set(["fixture", "known-vault"]);
const gitLimitMilliseconds = 20_000;
const maxOutputBytes = 50 * 1024 * 1024;
const repairText =
  "Repair: replace 1Password IDs or non-fixture op:// references with plain secret labels in the host credential policy, then run bun run check:1password-ids again.";

type CliOptions = {
  readonly repo: string;
  readonly explicitRepo: boolean;
  readonly base: string | undefined;
};

type Finding = {
  readonly location: string;
  readonly reason: string;
};

type GitResult =
  | { readonly ok: true; readonly stdout: string }
  | { readonly ok: false; readonly message: string };

function parseArgs(args: readonly string[], defaultRepo: string): CliOptions {
  let repo = defaultRepo;
  let explicitRepo = false;
  let base: string | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--repo") {
      const value = args[index + 1];
      if (value === undefined || value === "")
        throw new Error(`--repo requires a path. ${repairText}`);
      repo = value;
      explicitRepo = true;
      index += 1;
      continue;
    }
    if (arg === "--base") {
      const value = args[index + 1];
      if (value === undefined || value === "")
        throw new Error(`--base requires a git revision. ${repairText}`);
      base = value;
      index += 1;
      continue;
    }
    throw new Error(`Unknown option "${String(arg)}". ${repairText}`);
  }
  return { repo, explicitRepo, base };
}

async function runGit(
  repo: string,
  args: readonly string[],
): Promise<GitResult> {
  const child = startChild(["git", ...args], {
    cwd: repo,
    env: gitEnvironment(process.env),
    limitMilliseconds: gitLimitMilliseconds,
  });
  const finished = await child.finished;
  if (finished.kind === "stream-error")
    return { ok: false, message: streamErrorMessage(finished) };
  if (finished.timedOut)
    return {
      ok: false,
      message: `git ${args.join(" ")} timed out after ${String(gitLimitMilliseconds)} ms. ${repairText}`,
    };
  if (finished.signalCode !== null || finished.exitCode !== 0) {
    const detail =
      finished.stderr.trim() || `exit ${String(finished.exitCode)}`;
    return {
      ok: false,
      message: `git ${args.join(" ")} failed (${detail}). ${repairText}`,
    };
  }
  if (Buffer.byteLength(finished.stdout, "utf8") > maxOutputBytes)
    return {
      ok: false,
      message: `git ${args.join(" ")} output exceeded ${String(maxOutputBytes)} bytes and was truncated. ${repairText}`,
    };
  return { ok: true, stdout: finished.stdout };
}

function hasWebLinkOnePasswordId(line: string): boolean {
  onePasswordWebLinkPattern.lastIndex = 0;
  let linkMatch = onePasswordWebLinkPattern.exec(line);
  while (linkMatch !== null) {
    const tokens = (linkMatch[0] ?? "")
      .split(/[/?&=#]+/)
      .map((token) => token.replace(/[.,;:!?)}\]]+$/, ""));
    if (tokens.some((token) => onePasswordIdShape.test(token))) return true;
    linkMatch = onePasswordWebLinkPattern.exec(line);
  }
  return false;
}

function scanLineOpReferences(
  line: string,
  lineLocation: string,
  allowedVaults: ReadonlySet<string>,
): Finding[] {
  const findings: Finding[] = [];
  opReferencePattern.lastIndex = 0;
  let match = opReferencePattern.exec(line);
  while (match !== null) {
    const body = (match[1] ?? "").trim();
    const parts = body.split("/");
    const vault = parts[0] ?? "";
    const item = parts[1] ?? "";
    if (onePasswordIdShape.test(vault) || onePasswordIdShape.test(item)) {
      findings.push({
        location: lineLocation,
        reason: "contains an op:// reference with a 26-character 1Password ID",
      });
    } else if (parts.length >= 2 && vault !== "" && !allowedVaults.has(vault)) {
      findings.push({
        location: lineLocation,
        reason: "contains a non-exempt op:// reference outside exempt vaults",
      });
    }
    match = opReferencePattern.exec(line);
  }
  return findings;
}

function scanTextForIds(
  text: string,
  location: string,
  allowedVaults: ReadonlySet<string>,
): Finding[] {
  const findings: Finding[] = [];
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? "";
    const lineLocation = `${location}:${String(index + 1)}`;
    standaloneIdPattern.lastIndex = 0;
    if (standaloneIdPattern.test(line)) {
      findings.push({
        location: lineLocation,
        reason: "contains a 26-character 1Password ID",
      });
    } else if (hasWebLinkOnePasswordId(line)) {
      findings.push({
        location: lineLocation,
        reason:
          "contains a 1Password web link with a 26-character 1Password ID",
      });
    }
    findings.push(...scanLineOpReferences(line, lineLocation, allowedVaults));
  }
  return findings;
}

async function resolveMergeBase(
  repo: string,
  requestedBase: string | undefined,
): Promise<GitResult> {
  const candidate = requestedBase ?? process.env.BASE ?? "origin/main";
  const result = await runGit(repo, ["merge-base", candidate, "HEAD"]);
  if (result.ok) return { ok: true, stdout: result.stdout.trim() };
  if (requestedBase !== undefined || process.env.BASE !== undefined)
    return result;
  const fallback = await runGit(repo, ["merge-base", "main", "HEAD"]);
  if (fallback.ok) return { ok: true, stdout: fallback.stdout.trim() };
  return result;
}

async function scanTrackedFiles(
  repo: string,
  allowedVaults: ReadonlySet<string>,
): Promise<{
  readonly findings: Finding[];
  readonly error?: string;
}> {
  const listed = await runGit(repo, [
    "ls-tree",
    "-r",
    "--name-only",
    "-z",
    "HEAD",
  ]);
  if (!listed.ok) return { findings: [], error: listed.message };
  const files = listed.stdout.split("\0").filter((entry) => entry !== "");
  const findings: Finding[] = [];
  for (const file of files) {
    const shown = await runGit(repo, ["show", `HEAD:${file}`]);
    if (!shown.ok) return { findings: [], error: shown.message };
    findings.push(...scanTextForIds(shown.stdout, file, allowedVaults));
  }
  return { findings };
}

function scanHistoryPatch(
  patchOutput: string,
  allowedVaults: ReadonlySet<string>,
): Finding[] {
  const findings: Finding[] = [];
  let currentCommit = "HEAD";
  let currentFile = "";
  let inHeader = false;
  for (const line of patchOutput.split(/\r?\n/)) {
    if (line.startsWith("===COMMIT ")) {
      currentCommit = line.slice("===COMMIT ".length).trim();
      currentFile = "";
      inHeader = true;
      continue;
    }
    if (line.startsWith("diff --git ")) {
      inHeader = false;
      continue;
    }
    if (inHeader) {
      findings.push(
        ...scanTextForIds(line, `commit ${currentCommit}`, allowedVaults),
      );
      continue;
    }
    if (line.startsWith("+++ b/")) {
      currentFile = line.slice("+++ b/".length);
      continue;
    }
    if (line.startsWith("+") && !line.startsWith("+++")) {
      const added = line.slice(1);
      const label =
        currentFile === ""
          ? `commit ${currentCommit}`
          : `commit ${currentCommit} (${currentFile})`;
      findings.push(...scanTextForIds(added, label, allowedVaults));
    }
  }
  return findings;
}

async function scanHistoryRange(
  repo: string,
  mergeBase: string,
  allowedVaults: ReadonlySet<string>,
): Promise<{ readonly findings: Finding[]; readonly error?: string }> {
  const range = `${mergeBase}..HEAD`;
  const log = await runGit(repo, [
    "log",
    "-p",
    "-m",
    "--format====COMMIT %H%n%B",
    range,
  ]);
  if (!log.ok) return { findings: [], error: log.message };
  return { findings: scanHistoryPatch(log.stdout, allowedVaults) };
}

export async function runOnePasswordIdCheck(
  args: readonly string[],
  defaultRepo: string,
): Promise<{ readonly exitCode: number; readonly stderr: string }> {
  let options: CliOptions;
  try {
    options = parseArgs(args, defaultRepo);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { exitCode: 2, stderr: `${message}\n` };
  }

  const mergeBase = await resolveMergeBase(options.repo, options.base);
  if (!mergeBase.ok) return { exitCode: 2, stderr: `${mergeBase.message}\n` };

  const allowedVaults = options.explicitRepo
    ? repoAllowedOpVaults
    : defaultAllowedOpVaults;

  const tracked = await scanTrackedFiles(options.repo, allowedVaults);
  if (tracked.error !== undefined)
    return { exitCode: 2, stderr: `${tracked.error}\n` };

  const history = await scanHistoryRange(
    options.repo,
    mergeBase.stdout,
    allowedVaults,
  );
  if (history.error !== undefined)
    return { exitCode: 2, stderr: `${history.error}\n` };

  const all = [...tracked.findings, ...history.findings];
  if (all.length === 0) return { exitCode: 0, stderr: "" };

  const lines = all.map(
    (finding) => `${finding.location}: ${finding.reason}. ${repairText}`,
  );
  return { exitCode: 1, stderr: `${lines.join("\n")}\n` };
}

if (import.meta.main) {
  const result = await runOnePasswordIdCheck(
    process.argv.slice(2),
    join(import.meta.dir, ".."),
  );
  if (result.stderr !== "") process.stderr.write(result.stderr);
  process.exitCode = result.exitCode;
}
