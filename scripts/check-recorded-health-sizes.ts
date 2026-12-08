import { join, resolve } from "node:path";
import {
  runFallowHealthAtBaseSettings,
  runGit,
} from "./fallow-health-at-base-settings.ts";

type Options = {
  readonly base: string;
  readonly head: string;
  readonly root: string;
  readonly fallow: string;
};
type CountEntry = {
  readonly count: number;
  readonly approved: string | undefined;
};
type CountTable = Map<string, Map<string, CountEntry>>;
type FindingMetric = {
  readonly lineCount: number;
  readonly cyclomatic: number;
  readonly cognitive: number;
};
type HealthData = {
  readonly options: Options;
  readonly baseHealth: CountTable;
  readonly headHealth: CountTable | undefined;
  readonly baseMetrics: ReadonlyMap<string, FindingMetric[]>;
  readonly headMetrics: ReadonlyMap<string, FindingMetric[]>;
  readonly renames: ReadonlyMap<string, string>;
};

const HEALTH_FILE = "recorded-hits/fallow-health.json";
const LEGACY_HEALTH_FILE = "fallow-health-recorded-hits.json";
const ESLINT_FILE = "recorded-hits/eslint-suppressions.json";
const LEGACY_ESLINT_FILE = "eslint-suppressions.json";
const HEALTH_KEYS =
  "kind finding_counts identity_finding_counts runtime_coverage_findings target_keys approved file_lines_categories".split(
    " ",
  );
const UNREAD_HEALTH_KEYS = new Set(["approved", "file_lines_categories"]);
const KNOWN_FLAGS = new Set(["--base", "--head", "--root", "--fallow"]);

const byCodeUnit = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
function fail(message: string): never {
  throw new Error(message);
}
function refuseShape(where: string, shape: string): never {
  fail(
    `${where} is not ${shape}, so the recorded health sizes check cannot read it. Repair: restore that shape, then run this check again.`,
  );
}
function badFallowField(rev: string, key: string): never {
  fail(
    `fallow health JSON at ${rev} has invalid finding field "${key}". Repair: install the pinned fallow with bun install --frozen-lockfile, then run this check again.`,
  );
}

function resolveCommit(root: string, rev: string): string {
  const res = runGit(root, [
    ..."rev-parse --verify --quiet".split(" "),
    `${rev}^{commit}`,
  ]);
  if (res.exitCode !== 0)
    fail(
      `git cannot resolve commit ${rev}: ${res.stderr.trim() || `exit ${res.exitCode}`}. Repair: fetch ${rev} with full history, then run this check again.`,
    );
  return res.stdout.trim();
}

function readCommittedFile(root: string, rev: string, file: string) {
  const listed = runGit(root, ["ls-tree", rev, "--", file]);
  if (listed.exitCode === 0 && listed.stdout === "") return undefined;
  const shown = runGit(root, ["show", `${rev}:${file}`]);
  if (listed.exitCode !== 0 || shown.exitCode !== 0) {
    const reason = [listed.stderr.trim(), shown.stderr.trim()]
      .filter(Boolean)
      .join(" ");
    fail(
      `git cannot read ${file} at ${rev}: ${reason || `exit ${shown.exitCode}`}. Repair: run git fsck, or fetch ${rev} with full history, then run this check again.`,
    );
  }
  return shown.stdout;
}

function parseJson(text: string, where: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    fail(
      `${where} is not valid JSON: ${error instanceof Error ? error.message : String(error)}. Repair: restore valid JSON, then run this check again.`,
    );
  }
}

function asOwnMap(
  value: unknown,
  where: string,
  shape: string,
  keys?: readonly string[],
) {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return refuseShape(where, shape);
  const own = new Map<string, unknown>(Object.entries(value));
  if (keys !== undefined && [...own.keys()].some((k) => !keys.includes(k)))
    return refuseShape(where, shape);
  return own;
}

function parseCountEntry(value: unknown, where: string, shape: string) {
  const own = asOwnMap(value, where, shape, ["count", "approved"]);
  const count = own.get("count");
  if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0)
    return refuseShape(where, shape);
  const approved = own.get("approved");
  if (approved !== undefined && typeof approved !== "string")
    return refuseShape(where, shape);
  const trimmed = approved?.trim();
  return { count, approved: trimmed === "" ? undefined : trimmed };
}

function parseCountTable(value: unknown, where: string, shape: string) {
  const table: CountTable = new Map();
  for (const [key, kindsValue] of asOwnMap(value, where, shape)) {
    const kinds = new Map<string, CountEntry>();
    for (const [kind, record] of asOwnMap(kindsValue, where, shape))
      kinds.set(kind, parseCountEntry(record, where, shape));
    table.set(key, kinds);
  }
  return table;
}

function parseHealthHits(text: string, rev: string): CountTable {
  const where = `${HEALTH_FILE} at ${rev}`;
  const keyList = HEALTH_KEYS.map((key) =>
    UNREAD_HEALTH_KEYS.has(key) ? `${key}?` : key,
  ).join(", ");
  const shape = `{ ${keyList} } as fallow health --baseline-mode identity --save-baseline writes it`;
  const own = asOwnMap(parseJson(text, where), where, shape, HEALTH_KEYS);
  if (own.get("kind") !== "health") return refuseShape(where, shape);
  const counts = own.get("finding_counts");
  const findingCounts =
    counts === undefined ? undefined : parseCountTable(counts, where, shape);
  for (const field of ["runtime_coverage_findings", "target_keys"]) {
    const list = own.get(field);
    if (!Array.isArray(list) || list.some((item) => typeof item !== "string"))
      return refuseShape(where, shape);
  }
  const identities = own.get("identity_finding_counts");
  if (identities === undefined) {
    if (findingCounts !== undefined && findingCounts.size > 0)
      return refuseShape(where, shape);
    return new Map();
  }
  return parseCountTable(identities, where, shape);
}

function findingNum(own: ReadonlyMap<string, unknown>, k: string, rev: string) {
  const v = own.get(k);
  return typeof v === "number" && Number.isFinite(v) && v >= 0
    ? v
    : badFallowField(rev, k);
}

function findingStr(own: ReadonlyMap<string, unknown>, k: string, rev: string) {
  const v = own.get(k);
  return typeof v === "string" && v !== "" ? v : badFallowField(rev, k);
}

function pushMetric(
  byIdentity: Map<string, FindingMetric[]>,
  key: string,
  metric: FindingMetric,
) {
  const list = byIdentity.get(key);
  if (list === undefined) byIdentity.set(key, [metric]);
  else list.push(metric);
}

function parseFallowFindings(stdout: string, rev: string) {
  const where = `fallow health output at ${rev}`;
  const root = asOwnMap(
    parseJson(stdout, where),
    where,
    '{ "findings": [...] }',
  );
  const findings = root.get("findings");
  if (!Array.isArray(findings)) badFallowField(rev, "findings");
  const byIdentity = new Map<string, FindingMetric[]>();
  for (const item of findings) {
    const own = asOwnMap(item, where, "a finding");
    const key = `${findingStr(own, "path", rev)}\0${findingStr(own, "name", rev)}`;
    pushMetric(byIdentity, key, {
      lineCount: findingNum(own, "line_count", rev),
      cyclomatic: findingNum(own, "cyclomatic", rev),
      cognitive: findingNum(own, "cognitive", rev),
    });
  }
  const overrides = root.get("threshold_overrides");
  if (overrides !== undefined) {
    if (!Array.isArray(overrides)) badFallowField(rev, "threshold_overrides");
    for (const item of overrides) {
      const own = asOwnMap(item, where, "a threshold override");
      if (own.get("status") !== "active") continue;
      const key = `${findingStr(own, "path", rev)}\0${findingStr(own, "function", rev)}`;
      const metrics = asOwnMap(own.get("metrics"), where, "override metrics");
      pushMetric(byIdentity, key, {
        lineCount: findingNum(metrics, "line_count", rev),
        cyclomatic: findingNum(metrics, "cyclomatic", rev),
        cognitive: findingNum(metrics, "cognitive", rev),
      });
    }
  }
  return byIdentity;
}

function metricGrowth(
  baseList: readonly FindingMetric[],
  headList: readonly FindingMetric[],
  read: (metric: FindingMetric) => number,
): readonly [number, number] | undefined {
  const baseValues = baseList.map(read).toSorted((a, b) => b - a);
  const headValues = headList.map(read).toSorted((a, b) => b - a);
  for (let i = 0; i < headValues.length; i += 1) {
    const after = headValues[i];
    const before = baseValues[i] ?? 0;
    if (after !== undefined && after > before) return [before, after];
  }
  return undefined;
}

function hasNewHealthApproval(
  baseKinds: ReadonlyMap<string, CountEntry> | undefined,
  headKinds: ReadonlyMap<string, CountEntry> | undefined,
) {
  if (headKinds === undefined) return false;
  const held = new Set<string>();
  for (const entry of baseKinds?.values() ?? [])
    if (entry.approved !== undefined) held.add(entry.approved);
  for (const entry of headKinds.values())
    if (entry.approved !== undefined && !held.has(entry.approved)) return true;
  return false;
}

function grownMetricsFor(
  name: string,
  baseList: readonly FindingMetric[],
  headList: readonly FindingMetric[],
) {
  const checks: readonly [string, (m: FindingMetric) => number][] =
    name === "<file>"
      ? [["file lines", (m) => m.lineCount]]
      : [
          ["function lines", (m) => m.lineCount],
          ["cyclomatic complexity", (m) => m.cyclomatic],
          ["cognitive complexity", (m) => m.cognitive],
        ];
  return checks.flatMap(([label, read]) => {
    const change = metricGrowth(baseList, headList, read);
    return change === undefined
      ? []
      : [`${label} ${change[0]} to ${change[1]}`];
  });
}

function readRenames(
  root: string,
  baseSha: string,
  headSha: string,
): ReadonlyMap<string, string> {
  const res = runGit(root, [
    "diff",
    "--find-renames",
    "--diff-filter=R",
    "--name-status",
    "--no-ext-diff",
    "--no-textconv",
    "--no-relative",
    "-z",
    baseSha,
    headSha,
    "--",
  ]);
  if (res.exitCode !== 0)
    fail(
      `git diff --find-renames failed: ${res.stderr.trim() || `exit ${res.exitCode}`}. Repair: fetch ${baseSha} and ${headSha} with full history, then run this check again.`,
    );
  const fields = res.stdout.split("\0");
  if (fields.at(-1) === "") fields.pop();
  const renames = new Map<string, string>();
  for (let i = 0; i + 2 < fields.length; i += 3) {
    const status = fields[i];
    const oldPath = fields[i + 1];
    const newPath = fields[i + 2];
    if (status?.startsWith("R") && oldPath && newPath)
      renames.set(oldPath, newPath);
  }
  return renames;
}

function splitIdentity(identity: string): readonly [string, string] {
  const sep = identity.indexOf("\0");
  return sep === -1
    ? [identity, ""]
    : [identity.slice(0, sep), identity.slice(sep + 1)];
}

function hasAnyHealthApproval(
  baseKinds: ReadonlyMap<string, CountEntry> | undefined,
  headHealth: CountTable | undefined,
  identities: readonly string[],
): boolean {
  return identities.some((id) =>
    hasNewHealthApproval(baseKinds, headHealth?.get(id)),
  );
}

function findReplacedFunctionGrowth(
  identity: string,
  name: string,
  baseList: readonly FindingMetric[],
  data: HealthData,
):
  | { readonly otherPath: string; readonly grown: readonly string[] }
  | undefined {
  if (name === "<file>" || name === "") return undefined;
  const suffix = `\0${name}`;
  for (const otherIdentity of [...data.headMetrics.keys()].toSorted(
    byCodeUnit,
  )) {
    if (!otherIdentity.endsWith(suffix)) continue;
    const otherHeadList = data.headMetrics.get(otherIdentity) ?? [];
    const otherBaseCount = data.baseMetrics.get(otherIdentity)?.length ?? 0;
    if (otherHeadList.length <= otherBaseCount) continue;
    const grown = grownMetricsFor(name, baseList, otherHeadList);
    if (grown.length === 0) continue;
    if (
      hasAnyHealthApproval(data.baseHealth.get(identity), data.headHealth, [
        otherIdentity,
        identity,
      ])
    )
      continue;
    const [otherPath] = splitIdentity(otherIdentity);
    return { otherPath, grown };
  }
  return undefined;
}

function healthRefusalFor(identity: string, data: HealthData) {
  const [path, name] = splitIdentity(identity);
  const headPath = data.renames.get(path) ?? path;
  const headIdentity = `${headPath}\0${name}`;
  const baseList = data.baseMetrics.get(identity) ?? [];
  const headList = data.headMetrics.get(headIdentity);
  if (headList === undefined || headList.length === 0) {
    const replaced = findReplacedFunctionGrowth(identity, name, baseList, data);
    if (replaced === undefined) return undefined;
    return `${HEALTH_FILE}: ${path} function ${name} was replaced by a larger function ${name} in ${replaced.otherPath} from ${data.options.base} to ${data.options.head}: ${replaced.grown.join(", ")}. Repair: shrink ${name} in ${replaced.otherPath}, or make a reviewed change that gives its entry in ${HEALTH_FILE} a new "approved" field naming the ticket or pull request and its reason.`;
  }
  const grown = grownMetricsFor(name, baseList, headList);
  if (
    grown.length === 0 ||
    hasAnyHealthApproval(
      data.baseHealth.get(identity),
      data.headHealth,
      headIdentity === identity ? [identity] : [headIdentity, identity],
    )
  )
    return undefined;
  const finding = name === "<file>" ? "(<file>)" : `function ${name}`;
  const renamedNote = headPath === path ? "" : ` (renamed to ${headPath})`;
  const target = name === "<file>" ? headPath : `${name} in ${headPath}`;
  return `${HEALTH_FILE}: ${path} ${finding}${renamedNote} grew from ${data.options.base} to ${data.options.head}: ${grown.join(", ")}. Repair: shrink ${target}, or make a reviewed change that gives its entry in ${HEALTH_FILE} a new "approved" field naming the ticket or pull request and its reason.`;
}

function readPair(
  options: Options,
  file: string,
  parse: (text: string, rev: string) => CountTable,
  baseFallback?: string,
) {
  const load = (rev: string, fallback?: string) => {
    const text =
      readCommittedFile(options.root, rev, file) ??
      (fallback === undefined
        ? undefined
        : readCommittedFile(options.root, rev, fallback));
    return text === undefined ? undefined : parse(text, rev);
  };
  return [load(options.base, baseFallback), load(options.head)] as const;
}

function compareHealthSizes(
  options: Options,
  baseSha: string,
  headSha: string,
) {
  const [baseHealth, headHealth] = readPair(
    options,
    HEALTH_FILE,
    parseHealthHits,
    LEGACY_HEALTH_FILE,
  );
  if (baseHealth === undefined) return [];
  const identities = [...baseHealth.entries()]
    .filter(([, kinds]) => [...kinds.values()].some((entry) => entry.count > 0))
    .map(([identity]) => identity)
    .toSorted(byCodeUnit);
  if (identities.length === 0) return [];
  const output = runFallowHealthAtBaseSettings(options, baseSha, headSha);
  const data: HealthData = {
    options,
    baseHealth,
    headHealth,
    baseMetrics: parseFallowFindings(output.base, baseSha),
    headMetrics: parseFallowFindings(output.head, headSha),
    renames: readRenames(options.root, baseSha, headSha),
  };
  return identities.flatMap((id) => {
    const refusal = healthRefusalFor(id, data);
    return refusal === undefined ? [] : [refusal];
  });
}

function suppressionRefusalFor(
  file: string,
  rule: string,
  headEntry: CountEntry,
  baseEntry: CountEntry | undefined,
  options: Options,
) {
  const baseCount = baseEntry?.count ?? 0;
  if (
    headEntry.count <= baseCount ||
    (headEntry.approved !== undefined &&
      headEntry.approved !== baseEntry?.approved)
  )
    return undefined;
  const shrink =
    baseCount === 0
      ? "fix the lint error and remove the suppression"
      : `fix the lint error to shrink the count to ${baseCount} or fewer`;
  return `${ESLINT_FILE}: ${file} rule ${rule} suppression count grew from ${baseCount} at ${options.base} to ${headEntry.count} at ${options.head}. Repair: ${shrink}, or make a reviewed change that gives its entry in ${ESLINT_FILE} a new "approved" field naming the ticket or pull request and its reason.`;
}

function compareEslintSuppressions(options: Options) {
  const [baseTable, headTable] = readPair(
    options,
    ESLINT_FILE,
    (text, rev) =>
      parseCountTable(
        parseJson(text, `${ESLINT_FILE} at ${rev}`),
        `${ESLINT_FILE} at ${rev}`,
        '{ "<path>": { "<rule>": { count, approved? } } }',
      ),
    LEGACY_ESLINT_FILE,
  );
  if (headTable === undefined) return [];
  return [...headTable.keys()].toSorted(byCodeUnit).flatMap((file) => {
    const headRules = headTable.get(file);
    if (headRules === undefined) return [];
    return [...headRules.keys()].toSorted(byCodeUnit).flatMap((rule) => {
      const headEntry = headRules.get(rule);
      const refusal =
        headEntry === undefined
          ? undefined
          : suppressionRefusalFor(
              file,
              rule,
              headEntry,
              baseTable?.get(file)?.get(rule),
              options,
            );
      return refusal === undefined ? [] : [refusal];
    });
  });
}

function parseArguments(args: readonly string[], defaultRoot: string) {
  if (args.length === 0 || args.length % 2 !== 0) return undefined;
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const [flag = "", val = ""] = [args[i], args[i + 1]];
    if (
      !KNOWN_FLAGS.has(flag) ||
      flags.has(flag) ||
      !val ||
      val.startsWith("-")
    )
      return undefined;
    flags.set(flag, val);
  }
  const base = flags.get("--base");
  if (base === undefined) return undefined;
  const root = resolve(flags.get("--root") ?? defaultRoot);
  const fallow = resolve(
    flags.get("--fallow") ?? join(root, "node_modules/.bin/fallow"),
  );
  return { base, head: flags.get("--head") ?? "HEAD", root, fallow };
}

function main(args: readonly string[], defaultRoot: string): number {
  const options = parseArguments(args, defaultRoot);
  if (options === undefined) {
    process.stderr.write(
      "Usage: bun scripts/check-recorded-health-sizes.ts --base <revision> [--head <revision>] [--root <folder>] [--fallow <path>]\n",
    );
    return 2;
  }
  try {
    const baseSha = resolveCommit(options.root, options.base);
    const headSha = resolveCommit(options.root, options.head);
    const refusals = [
      ...compareHealthSizes(options, baseSha, headSha),
      ...compareEslintSuppressions(options),
    ];
    if (refusals.length === 0) return 0;
    process.stderr.write(`${refusals.join("\n")}\n`);
    return 1;
  } catch (error) {
    process.stderr.write(
      `check-recorded-health-sizes: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    return 2;
  }
}

if (import.meta.main)
  process.exitCode = main(process.argv.slice(2), process.cwd());
