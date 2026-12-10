import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  compareVersions,
  createMiseAdapter,
  isMiseVersion,
  LOCK_PLATFORMS,
  type LockCheckEntry,
  lockPlatformsWithUrl,
  type MiseAdapter,
  type MiseLockCheckResult,
  type MiseVersion,
  type MiseVersionResult,
  type ProcessEnvironment,
} from "./mise-adapter.ts";
import {
  TOOLCHAIN_DIAGNOSTICS,
  type ToolchainDiagnosticId,
  type ToolchainFinding,
  type ToolchainSeverity,
  toolchainFinding,
} from "./toolchain-diagnostics.ts";
import {
  checkWorkflowFiles,
  loadWorkflowFiles,
  type WorkflowFile,
} from "./toolchain-workflows.ts";

export {
  checkWorkflowFiles,
  TOOLCHAIN_DIAGNOSTICS,
  type ToolchainDiagnosticId,
  type ToolchainFinding,
  type ToolchainSeverity,
  type WorkflowFile,
};

export const EXACT_VERSION =
  /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export type BunVersion = string & { readonly __brand: "BunVersion" };

export function isBunVersion(value: string): value is BunVersion {
  return EXACT_VERSION.test(value);
}

export type ToolchainFiles = {
  readonly miseToml: string | null;
  readonly localMiseToml?: string | null | undefined;
};

export type ToolchainReadProblem = {
  readonly id: "D10" | "D21" | "D22" | "D23";
  readonly reason: "absent" | "malformed";
  readonly cause: string;
};

export type ReadToolchainResult =
  | {
      readonly ok: true;
      readonly pin: BunVersion;
      readonly minVersion: MiseVersion;
    }
  | { readonly ok: false; readonly problem: ToolchainReadProblem };

export type ToolchainInput = {
  readonly config: ReadToolchainResult;
  readonly lockfileExists: boolean;
  readonly lockfileContent?: string | null | undefined;
  readonly miseVersion: MiseVersionResult | null;
  readonly lockCheck: MiseLockCheckResult | null;
  readonly workflows: readonly WorkflowFile[];
  readonly untrustedSeverity?: ToolchainSeverity | undefined;
};

const TEMPLATE_PATTERN = /\{\{|\{%/;
const TRUST_KEYS = ["env", "settings"] as const;
const BUN_LOCKED_URL_QUIRK =
  /^No lockfile URL found for bun@[^ ]+ on platform [^ ]+ \(--locked mode\)$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function firstErrorLine(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.split(/\r?\n/)[0]?.trim() ?? message;
}

function parseTomlFile(
  file: string,
  text: string,
):
  | { readonly ok: true; readonly data: Record<string, unknown> }
  | { readonly ok: false; readonly problem: ToolchainReadProblem } {
  let parsed: unknown;
  try {
    parsed = Bun.TOML.parse(text);
  } catch (error) {
    return {
      ok: false,
      problem: {
        id: "D23",
        reason: "malformed",
        cause: `${file} is not valid TOML (${firstErrorLine(error)}).`,
      },
    };
  }
  if (!isRecord(parsed))
    return {
      ok: false,
      problem: {
        id: "D23",
        reason: "malformed",
        cause: `${file} root value must be a TOML table.`,
      },
    };
  return { ok: true, data: parsed };
}

function findTrustProblem(
  file: string,
  raw: string,
  data: Record<string, unknown>,
): ToolchainReadProblem | undefined {
  for (const key of TRUST_KEYS)
    if (Object.hasOwn(data, key))
      return {
        id: "D10",
        reason: "malformed",
        cause: `${file} declares [${key}], which requires mise trust.`,
      };
  if (TEMPLATE_PATTERN.test(raw))
    return {
      id: "D10",
      reason: "malformed",
      cause: `${file} contains template syntax, which requires mise trust.`,
    };
  return undefined;
}

type ValidatedLayout =
  | {
      readonly ok: true;
      readonly minVersion: MiseVersion;
      readonly rawBun: unknown;
    }
  | { readonly ok: false; readonly problem: ToolchainReadProblem };

function d21Problem(cause: string): ValidatedLayout {
  return { ok: false, problem: { id: "D21", reason: "malformed", cause } };
}

function validateToolsTable(
  tools: unknown,
  localData: Record<string, unknown> | undefined,
): { readonly ok: true; readonly rawBun: unknown } | ValidatedLayout {
  if (!isRecord(tools))
    return d21Problem("mise.toml must declare [tools] with bun.");
  const unexpectedTool = Object.keys(tools).find(
    (tool) => tool !== "bun" && tool !== "shellcheck",
  );
  if (unexpectedTool !== undefined)
    return d21Problem(
      `mise.toml declares unexpected tool "${unexpectedTool}" under [tools].`,
    );
  if (!Object.hasOwn(tools, "bun"))
    return d21Problem("mise.toml is missing bun under [tools].");
  if (
    localData !== undefined &&
    isRecord(localData.tools) &&
    Object.hasOwn(localData.tools, "bun")
  )
    return d21Problem(
      ".config/mise.toml declares bun, which belongs only in mise.toml.",
    );
  return { ok: true, rawBun: tools.bun };
}

function validateMiseLayout(
  data: Record<string, unknown>,
  localData: Record<string, unknown> | undefined,
): ValidatedLayout {
  const unexpectedKey = Object.keys(data).find(
    (key) => key !== "min_version" && key !== "tools",
  );
  if (unexpectedKey !== undefined)
    return d21Problem(`mise.toml holds unexpected key "${unexpectedKey}".`);
  const minRaw = data.min_version;
  if (typeof minRaw !== "string" || !isMiseVersion(minRaw))
    return d21Problem(
      `mise.toml must set min_version to an exact mise version (got ${JSON.stringify(minRaw)}).`,
    );
  const tools = validateToolsTable(data.tools, localData);
  if (!tools.ok) return tools;
  return { ok: true, minVersion: minRaw, rawBun: tools.rawBun };
}

export function readToolchain(files: ToolchainFiles): ReadToolchainResult {
  if (files.miseToml === null)
    return {
      ok: false,
      problem: { id: "D21", reason: "absent", cause: "mise.toml is missing." },
    };
  const rootParsed = parseTomlFile("mise.toml", files.miseToml);
  if (!rootParsed.ok) return rootParsed;
  let localData: Record<string, unknown> | undefined;
  if (files.localMiseToml !== null && files.localMiseToml !== undefined) {
    const localParsed = parseTomlFile(".config/mise.toml", files.localMiseToml);
    if (!localParsed.ok) return localParsed;
    localData = localParsed.data;
  }
  const rootTrust = findTrustProblem(
    "mise.toml",
    files.miseToml,
    rootParsed.data,
  );
  if (rootTrust !== undefined) return { ok: false, problem: rootTrust };
  if (
    localData !== undefined &&
    files.localMiseToml !== undefined &&
    files.localMiseToml !== null
  ) {
    const localTrust = findTrustProblem(
      ".config/mise.toml",
      files.localMiseToml,
      localData,
    );
    if (localTrust !== undefined) return { ok: false, problem: localTrust };
  }
  const layout = validateMiseLayout(rootParsed.data, localData);
  if (!layout.ok) return layout;
  if (typeof layout.rawBun !== "string" || !isBunVersion(layout.rawBun))
    return {
      ok: false,
      problem: {
        id: "D22",
        reason: "malformed",
        cause: `mise.toml bun value ${JSON.stringify(layout.rawBun)} is not an exact x.y.z version.`,
      },
    };
  return { ok: true, pin: layout.rawBun, minVersion: layout.minVersion };
}

function judgeLockEntries(
  entries: readonly LockCheckEntry[],
  pin: BunVersion,
  platformsWithUrl: ReadonlySet<string>,
): readonly ToolchainFinding[] {
  const mismatch = entries.find(
    (entry) =>
      entry.platform === null ||
      entry.problems.some((problem) =>
        problem.includes("is not in the lockfile"),
      ),
  );
  if (mismatch !== undefined)
    return [
      toolchainFinding(
        "D8",
        `mise.lock does not lock bun@${pin} (${mismatch.problems[0] ?? "version mismatch"}).`,
      ),
    ];
  const findings: ToolchainFinding[] = [];
  for (const platform of LOCK_PLATFORMS) {
    const entry = entries.find(
      (item) => item.tool === "bun" && item.platform === platform,
    );
    if (entry === undefined) {
      findings.push(
        toolchainFinding(
          "D9",
          `mise.lock is missing platform ${platform} for bun@${pin}.`,
        ),
      );
      continue;
    }
    if (entry.version !== pin) {
      findings.push(
        toolchainFinding(
          "D8",
          `mise.lock locks bun@${entry.version} on ${platform}, and mise.toml pins ${pin}.`,
        ),
      );
      continue;
    }
    if (entry.provenance === null || entry.provenance === "none") {
      findings.push(
        toolchainFinding(
          "D9",
          `mise.lock lacks a checksum for bun@${pin} on ${platform}.`,
        ),
      );
      continue;
    }
    const hasPlatformUrl = platformsWithUrl.has(platform);
    const realProblems = entry.problems.filter(
      (problem) => !(hasPlatformUrl && BUN_LOCKED_URL_QUIRK.test(problem)),
    );
    if (realProblems.length > 0)
      findings.push(
        toolchainFinding(
          "D9",
          `mise.lock has a problem for bun@${pin} on ${platform}: ${realProblems[0]}.`,
        ),
      );
  }
  return findings;
}

function judgeMiseVersion(
  version: MiseVersionResult,
  minVersion: MiseVersion,
): readonly ToolchainFinding[] | "ready" {
  switch (version.kind) {
    case "missing":
      return [toolchainFinding("D1", "mise is not installed on PATH.")];
    case "invalid-version":
      return [
        toolchainFinding(
          "D24",
          `mise --version output "${version.firstLine}" cannot be read as a version.`,
        ),
      ];
    case "timed-out":
      return [
        toolchainFinding(
          "D25",
          `${version.command} timed out after ${String(version.limitMilliseconds)} ms.`,
        ),
      ];
    case "exited":
      return [
        toolchainFinding(
          "D24",
          `mise --version exited ${String(version.exitCode)} (${version.stderrFirstLine}).`,
        ),
      ];
    case "ok":
      return compareVersions(version.version, minVersion) < 0
        ? [
            toolchainFinding(
              "D2",
              `found mise ${version.version}, required at least ${minVersion}; lock checks skipped.`,
            ),
          ]
        : "ready";
    default: {
      const unhandled: never = version;
      return unhandled;
    }
  }
}

function judgeLockCheck(
  lockCheck: MiseLockCheckResult,
  pin: BunVersion,
  untrustedSeverity: ToolchainSeverity | undefined,
  lockfileContent: string | null | undefined,
): readonly ToolchainFinding[] {
  switch (lockCheck.kind) {
    case "missing":
      return [toolchainFinding("D1", "mise is not installed on PATH.")];
    case "timed-out":
      return [
        toolchainFinding(
          "D25",
          `${lockCheck.command} timed out after ${String(lockCheck.limitMilliseconds)} ms.`,
        ),
      ];
    case "untrusted":
      return [
        toolchainFinding(
          "D10",
          `mise reported an untrusted config (${lockCheck.stderrFirstLine}).`,
          untrustedSeverity,
        ),
      ];
    case "exited":
      return [
        toolchainFinding(
          "D9",
          `mise lock --check exited ${String(lockCheck.exitCode)} (${lockCheck.stderrFirstLine}).`,
        ),
      ];
    case "ok":
      return judgeLockEntries(
        lockCheck.entries,
        pin,
        lockPlatformsWithUrl(lockfileContent, pin),
      );
    default: {
      const unhandled: never = lockCheck;
      return unhandled;
    }
  }
}

function judgeMiseAndLock(
  facts: ToolchainInput,
  pin: BunVersion,
  minVersion: MiseVersion,
): readonly ToolchainFinding[] {
  if (facts.miseVersion === null) return [];
  const versionCheck = judgeMiseVersion(facts.miseVersion, minVersion);
  if (versionCheck !== "ready") return versionCheck;
  if (!facts.lockfileExists)
    return [toolchainFinding("D7", "mise.lock is missing.")];
  if (facts.lockCheck === null) return [];
  return judgeLockCheck(
    facts.lockCheck,
    pin,
    facts.untrustedSeverity,
    facts.lockfileContent,
  );
}

export function verifyToolchain(
  facts: ToolchainInput,
): readonly ToolchainFinding[] {
  if (!facts.config.ok)
    return [
      toolchainFinding(facts.config.problem.id, facts.config.problem.cause),
    ];
  const { pin, minVersion } = facts.config;
  return [
    ...checkWorkflowFiles(facts.workflows, minVersion),
    ...judgeMiseAndLock(facts, pin, minVersion),
  ];
}

function readOptionalFile(path: string): string | null {
  return existsSync(path) ? readFileSync(path, "utf8") : null;
}

export type CheckToolchainOptions = {
  readonly root: string;
  readonly env?: ProcessEnvironment | undefined;
  readonly mise?: MiseAdapter | undefined;
  readonly includeWorkflows?: boolean | undefined;
  readonly untrustedSeverity?: ToolchainSeverity | undefined;
  readonly timeoutMilliseconds?: number | undefined;
};

export async function checkToolchain(
  options: CheckToolchainOptions,
): Promise<readonly ToolchainFinding[]> {
  const env = options.env ?? process.env;
  const mise = options.mise ?? createMiseAdapter();
  const config = readToolchain({
    miseToml: readOptionalFile(join(options.root, "mise.toml")),
    localMiseToml: readOptionalFile(join(options.root, ".config/mise.toml")),
  });
  if (!config.ok)
    return verifyToolchain({
      config,
      lockfileExists: false,
      miseVersion: null,
      lockCheck: null,
      workflows: [],
      untrustedSeverity: options.untrustedSeverity,
    });
  const probeOptions = {
    cwd: options.root,
    env,
    timeoutMilliseconds: options.timeoutMilliseconds,
  };
  const miseVersion = mise.version(probeOptions);
  const lockfileContent = readOptionalFile(join(options.root, "mise.lock"));
  const lockfileExists = lockfileContent !== null;
  const canCheckLock =
    lockfileExists &&
    miseVersion.kind === "ok" &&
    compareVersions(miseVersion.version, config.minVersion) >= 0;
  const lockCheck = canCheckLock ? mise.checkLock(probeOptions) : null;
  const workflows =
    options.includeWorkflows === false
      ? []
      : await loadWorkflowFiles(options.root);
  return verifyToolchain({
    config,
    lockfileExists,
    lockfileContent,
    miseVersion,
    lockCheck,
    workflows,
    untrustedSeverity: options.untrustedSeverity,
  });
}

async function main(root: string): Promise<number> {
  const findings = await checkToolchain({ root });
  for (const finding of findings) process.stderr.write(`${finding.detail}\n`);
  return findings.some((finding) => finding.severity === "FAIL") ? 1 : 0;
}

if (import.meta.main) process.exitCode = await main(process.cwd());
