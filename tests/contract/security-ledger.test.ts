import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

const repoRoot = resolve(import.meta.dir, "..", "..");
const ledgerPath = join(repoRoot, "docs", "security-ledger.md");
const trustAnchorDocPath = join(repoRoot, "docs", "trust-anchor.md");
const keychainProvisionerPath = `${hostPrefix("usr", "local", "libexec", "agent-credentials")}credentials-provisioner`;
const keychainLabelCheck = `${hostPrefix("usr", "local", "bin")}credentials check --label <label> --json`;

const canonicalDispositions = new Set([
  "fixed-and-gated",
  "open-fixable",
  "accepted-residual",
]);

function hostPrefix(...parts: readonly string[]): string {
  return `${join("/", ...parts)}/`;
}

const allowedNonRepoExactTokens = new Set([
  join("/", "dev", "null"),
  "org/service",
  "team/account",
]);

const allowedNonRepoPrefixes = [
  hostPrefix("usr", "local"),
  hostPrefix("usr", "bin"),
  hostPrefix("bin"),
  hostPrefix("etc"),
  hostPrefix("System", "Library"),
  hostPrefix("usr", "lib"),
  "op://",
  "keychain://",
];

const forbiddenLocalPathTokens = [
  hostPrefix("Users"),
  ".local/state",
  "$TMPDIR",
  "~/",
  hostPrefix("tmp"),
  "$HOME",
  hostPrefix("home"),
  hostPrefix("private", "var", "folders"),
];

const rootLevelFilePattern =
  /^(?:LICENSE|[A-Za-z0-9][A-Za-z0-9._-]*\.(?:md|json|ts|mjs|yml|yaml|toml|sh|c|h))$/;

function isPathInsideRoot(targetPath: string, rootDir: string): boolean {
  const rel = relative(rootDir, targetPath);
  return rel !== ".." && !rel.startsWith("../") && !isAbsolute(rel);
}

function isAllowedNonRepoToken(token: string): boolean {
  if (allowedNonRepoExactTokens.has(token)) return true;
  return allowedNonRepoPrefixes.some((prefix) => token.startsWith(prefix));
}

function stripLineSuffix(token: string): string {
  return token.replace(/:\d+(?:-\d+)?$/, "");
}

function splitTableCells(line: string): string[] {
  return line
    .slice(1, line.endsWith("|") ? -1 : undefined)
    .split("|")
    .map((cell) => cell.trim());
}

function isRepoFileToken(token: string): boolean {
  return token.includes("/") || rootLevelFilePattern.test(token);
}

function isSeparatorRow(
  cells: readonly string[],
  expectedColumnCount: number,
): boolean {
  return (
    cells.length === expectedColumnCount &&
    cells.length > 0 &&
    cells.every((cell) => /^:?-{3,}:?$/.test(cell))
  );
}

function extractBacktickPathTokens(markdown: string): string[] {
  const found = new Set<string>();
  for (const match of markdown.matchAll(/`([^`\n]+)`/g)) {
    const span = match[1];
    if (span === undefined) continue;
    for (const rawWord of span.split(/\s+/)) {
      const cleaned = stripLineSuffix(
        rawWord.replace(/^['"(]+|['"),;]+$/g, ""),
      );
      if (isRepoFileToken(cleaned) && !isAllowedNonRepoToken(cleaned)) {
        found.add(cleaned);
      }
    }
  }
  return [...found].sort();
}

function extractRelativeMarkdownLinks(markdown: string): string[] {
  const targets: string[] = [];
  for (const match of markdown.matchAll(/\[[^\]]+\]\(([^)]+)\)/g)) {
    const rawTarget = match[1];
    if (
      rawTarget === undefined ||
      rawTarget.startsWith("http://") ||
      rawTarget.startsWith("https://") ||
      rawTarget.startsWith("#")
    ) {
      continue;
    }
    const withoutFragment = rawTarget.split("#")[0] ?? "";
    if (withoutFragment !== "") targets.push(withoutFragment);
  }
  return targets;
}

function validateRelativeMarkdownLinks(
  markdown: string,
  markdownFilePath: string,
  rootDir: string,
): { readonly links: readonly string[]; readonly errors: readonly string[] } {
  const errors: string[] = [];
  const links = extractRelativeMarkdownLinks(markdown);
  const baseDir = dirname(markdownFilePath);
  for (const target of links) {
    const resolved = resolve(baseDir, target);
    if (!isPathInsideRoot(resolved, rootDir)) {
      errors.push(`link escapes repo root: ${target}`);
      continue;
    }
    if (!existsSync(resolved)) {
      errors.push(`broken relative link: ${target}`);
    }
  }
  return { links, errors };
}

function validateReferencedRepoPaths(
  markdown: string,
  markdownFilePath: string,
  rootDir: string,
): {
  readonly citedPaths: readonly string[];
  readonly errors: readonly string[];
} {
  const errors: string[] = [];
  const citedPaths = extractBacktickPathTokens(markdown);
  for (const token of citedPaths) {
    const resolved = resolve(rootDir, token);
    if (!isPathInsideRoot(resolved, rootDir)) {
      errors.push(`path escapes repo root: ${token}`);
      continue;
    }
    if (!existsSync(resolved)) {
      errors.push(`missing cited path: ${token}`);
    }
  }
  const linkCheck = validateRelativeMarkdownLinks(
    markdown,
    markdownFilePath,
    rootDir,
  );
  errors.push(...linkCheck.errors);
  return { citedPaths, errors };
}

function collectTableBlocks(markdown: string): string[][] {
  const blocks: string[][] = [];
  let current: string[] = [];
  for (const rawLine of markdown.split("\n")) {
    const line = rawLine.trim();
    if (line.startsWith("|")) {
      current.push(line);
      continue;
    }
    if (current.length > 0) {
      blocks.push(current);
      current = [];
    }
  }
  if (current.length > 0) blocks.push(current);
  return blocks;
}

function validateSingleLedgerTable(
  block: readonly string[],
  tableIndex: number,
  dispositions: string[],
  errors: string[],
): void {
  const headerLine = block[0];
  const separatorLine = block[1];
  if (headerLine === undefined || separatorLine === undefined) {
    errors.push(`table ${String(tableIndex + 1)} missing separator row`);
    return;
  }
  const headerCells = splitTableCells(headerLine);
  const dispositionIndex = headerCells.findIndex(
    (cell) => cell.toLowerCase() === "disposition",
  );
  if (dispositionIndex === -1) {
    errors.push(
      `table ${String(tableIndex + 1)} missing Disposition header column`,
    );
    return;
  }
  const separatorCells = splitTableCells(separatorLine);
  if (!isSeparatorRow(separatorCells, headerCells.length)) {
    errors.push(`table ${String(tableIndex + 1)} missing valid separator row`);
    return;
  }
  const dataRows = block.slice(2);
  if (dataRows.length < 3) {
    errors.push(
      `table ${String(tableIndex + 1)} has fewer than 3 rows (${String(dataRows.length)})`,
    );
  }
  for (let rowIndex = 0; rowIndex < dataRows.length; rowIndex += 1) {
    const row = dataRows[rowIndex];
    if (row === undefined) continue;
    const cells = splitTableCells(row);
    if (cells.length !== headerCells.length) {
      errors.push(
        `table ${String(tableIndex + 1)} row ${String(rowIndex + 1)} column count mismatch: expected ${String(headerCells.length)}, got ${String(cells.length)}`,
      );
    }
    if (!cells.every((cell) => cell.length > 0)) {
      errors.push(
        `table ${String(tableIndex + 1)} row ${String(rowIndex + 1)} has empty cell`,
      );
    }
    const value = (cells[dispositionIndex] ?? "").replaceAll("`", "").trim();
    dispositions.push(value);
    if (!canonicalDispositions.has(value)) {
      errors.push(
        `table ${String(tableIndex + 1)} invalid disposition: ${value}`,
      );
    }
  }
}

function validateLedgerTables(markdown: string): {
  readonly tableCount: number;
  readonly dispositions: readonly string[];
  readonly errors: readonly string[];
} {
  const blocks = collectTableBlocks(markdown);
  const dispositions: string[] = [];
  const errors: string[] = [];
  if (blocks.length !== 3) {
    errors.push(`expected 3 ledger tables, found ${String(blocks.length)}`);
  }
  for (let index = 0; index < blocks.length; index += 1) {
    const block = blocks[index];
    if (block !== undefined) {
      validateSingleLedgerTable(block, index, dispositions, errors);
    }
  }
  return { tableCount: blocks.length, dispositions, errors };
}

function findLocalPathViolations(markdown: string): string[] {
  return forbiddenLocalPathTokens.filter((token) => markdown.includes(token));
}

function findTrustAnchorDocViolations(markdown: string): string[] {
  const violations: string[] = [];
  if (!markdown.includes("build:release")) {
    violations.push("missing build:release reference");
  }
  if (!markdown.includes("Native launcher")) {
    violations.push("missing Native launcher reference");
  }
  if (/security\b[^\n]*(?:\\\n[^\n]*)*-w\b/.test(markdown)) {
    violations.push("forbidden security -w command");
  }
  if (/#!\s*\/bin\/zsh/.test(markdown)) {
    violations.push("forbidden zsh shebang");
  }
  if (/\bbun\s+build\s+--compile\b/.test(markdown)) {
    violations.push("forbidden raw bun build --compile");
  }
  return violations;
}

const manualSecurityWrite =
  /\bsecurity(?:(?:\s|\\\n)+-\w+(?:(?:\s|\\\n)+[^-\s\\]\S*)?)*(?:\s|\\\n)+(?:(?:add|delete)-(?:generic|internet)-password|set-(?:generic|internet)-password-partition-list)\b/;

function findKeychainRecipeViolations(markdown: string): string[] {
  return Object.entries({
    "security write": manualSecurityWrite.test(markdown),
    "missing provisioner route": !markdown.includes(keychainProvisionerPath),
    "op read keeps newline":
      !markdown.includes("op read -n ") ||
      /\bop read(?!\s+-n\b)[^\n|]*\|/.test(markdown),
    "scope readiness proof": /\bscopes?\b[^.\n]*"readiness"/.test(markdown),
    "missing label check": !markdown.includes(keychainLabelCheck),
  }).flatMap(([violation, broken]) => (broken ? [violation] : []));
}

describe("security ledger verification gate", () => {
  test("every cited repository path and link in docs/security-ledger.md exists inside repoRoot", () => {
    const ledger = readFileSync(ledgerPath, "utf8");
    const checked = validateReferencedRepoPaths(ledger, ledgerPath, repoRoot);
    expect(checked.citedPaths.length).toBeGreaterThanOrEqual(10);
    expect(checked.errors).toEqual([]);
  });

  test("docs/security-ledger.md has 3 valid tables with header-driven canonical dispositions", () => {
    const ledger = readFileSync(ledgerPath, "utf8");
    const checked = validateLedgerTables(ledger);
    expect(checked.tableCount).toBe(3);
    expect(checked.dispositions.length).toBeGreaterThanOrEqual(15);
    expect(checked.errors).toEqual([]);
  });

  test("docs/security-ledger.md references zero untracked local state paths", () => {
    const ledger = readFileSync(ledgerPath, "utf8");
    expect(findLocalPathViolations(ledger)).toEqual([]);
  });

  test("docs/trust-anchor.md aligns with build:release and Native launcher", () => {
    const trustAnchorDoc = readFileSync(trustAnchorDocPath, "utf8");
    expect(findTrustAnchorDocViolations(trustAnchorDoc)).toEqual([]);
  });

  test.each([
    "2026-12-10-native-launcher.md",
    "2026-12-10-release-archive.md",
    "release-archive.md",
  ])("docs/%s exists and links cleanly inside repoRoot", (doc) => {
    const docPath = join(repoRoot, "docs", doc);
    expect(existsSync(docPath)).toBe(true);
    const markdown = readFileSync(docPath, "utf8");
    const checked = validateRelativeMarkdownLinks(markdown, docPath, repoRoot);
    expect(checked.links.length).toBeGreaterThanOrEqual(2);
    expect(checked.errors).toEqual([]);
  });

  test.each(["trust-anchor.md", "ssh-signing.md", "release-archive.md"])(
    "docs/%s provisions Keychain items with op read -n into credentials-provisioner and verifies each label",
    (doc) => {
      const markdown = readFileSync(join(repoRoot, "docs", doc), "utf8");
      expect(findKeychainRecipeViolations(markdown)).toEqual([]);
    },
  );
});

describe("security ledger validator planted-fault self-tests", () => {
  test("rejects missing cited paths, :line suffixes on missing paths, and repo-escaping links", () => {
    const missingPath = validateReferencedRepoPaths(
      "See `src/does-not-exist.ts`.",
      ledgerPath,
      repoRoot,
    );
    expect(missingPath.errors).toContain(
      "missing cited path: src/does-not-exist.ts",
    );

    const missingWithLine = validateReferencedRepoPaths(
      "See `src/does-not-exist.ts:42-55`.",
      ledgerPath,
      repoRoot,
    );
    expect(missingWithLine.errors).toContain(
      "missing cited path: src/does-not-exist.ts",
    );

    const missingRootMarkdown = validateReferencedRepoPaths(
      "See `NONEXISTENT.md` and `missing-root.json`.",
      ledgerPath,
      repoRoot,
    );
    expect(missingRootMarkdown.errors).toContain(
      "missing cited path: NONEXISTENT.md",
    );
    expect(missingRootMarkdown.errors).toContain(
      "missing cited path: missing-root.json",
    );

    const escapingLink = validateReferencedRepoPaths(
      "See [hosts](../../../../etc/hosts).",
      ledgerPath,
      repoRoot,
    );
    expect(escapingLink.errors).toContain(
      "link escapes repo root: ../../../../etc/hosts",
    );
  });

  test("rejects bogus dispositions and tables without valid separator rows", () => {
    const bogusDispositionTable = [
      "| Item | Disposition |",
      "| --- | --- |",
      "| A | `fixed-and-gated` |",
      "| B | `made-up-status` |",
      "| C | `open-fixable` |",
    ].join("\n");
    const bogusResult = validateLedgerTables(bogusDispositionTable);
    expect(bogusResult.errors).toContain(
      "table 1 invalid disposition: made-up-status",
    );

    const missingSeparatorTable = [
      "| Item | Disposition |",
      "| A | `fixed-and-gated` |",
      "| B | `open-fixable` |",
    ].join("\n");
    const missingSepResult = validateLedgerTables(missingSeparatorTable);
    expect(missingSepResult.errors).toContain(
      "table 1 missing valid separator row",
    );

    const narrowSeparatorTable = [
      "| Defense | Anchor | Disposition | Owning test | Negative control |",
      "| --- |",
      "| A | `dfcd34d` | `fixed-and-gated` | `t` | `nc` |",
      "| B | `dfcd34d` | `fixed-and-gated` | `t` | `nc` |",
      "| C | `dfcd34d` | `fixed-and-gated` | `t` | `nc` |",
    ].join("\n");
    const narrowSeparatorResult = validateLedgerTables(narrowSeparatorTable);
    expect(narrowSeparatorResult.errors).toContain(
      "table 1 missing valid separator row",
    );
  });

  test("rejects rows with empty cells or mismatched column counts", () => {
    const emptyCellsTable = [
      "| Defense | Anchor | Disposition | Owning test | Negative control |",
      "| --- | --- | --- | --- | --- |",
      "| defense | `dfcd34d` | `fixed-and-gated` | | |",
      "| B | `dfcd34d` | `fixed-and-gated` | `t` | `nc` |",
      "| C | `dfcd34d` | `fixed-and-gated` | `t` | `nc` |",
    ].join("\n");
    const emptyCellsResult = validateLedgerTables(emptyCellsTable);
    expect(emptyCellsResult.errors).toContain("table 1 row 1 has empty cell");

    const shortRowTable = [
      "| Defense | Anchor | Disposition | Owning test | Negative control |",
      "| --- | --- | --- | --- | --- |",
      "| defense | `dfcd34d` | `fixed-and-gated` |",
      "| B | `dfcd34d` | `fixed-and-gated` | `t` | `nc` |",
      "| C | `dfcd34d` | `fixed-and-gated` | `t` | `nc` |",
    ].join("\n");
    const shortRowResult = validateLedgerTables(shortRowTable);
    expect(shortRowResult.errors).toContain(
      "table 1 row 1 column count mismatch: expected 5, got 3",
    );
  });

  test("rejects planted local paths and docs/trust-anchor.md regressions", () => {
    expect(findLocalPathViolations("See ~/code/x for details.")).toContain(
      "~/",
    );
    expect(
      findTrustAnchorDocViolations(
        "build:release Native launcher\nsecurity find-generic-password \\\n -w\n",
      ),
    ).toContain("forbidden security -w command");
    expect(
      findTrustAnchorDocViolations(
        "build:release Native launcher\n#! /bin/zsh\n",
      ),
    ).toContain("forbidden zsh shebang");
    expect(
      findTrustAnchorDocViolations(
        "build:release Native launcher\nbun build --compile src/cli.ts\n",
      ),
    ).toContain("forbidden raw bun build --compile");
  });

  test("generated class: security CLI Keychain writes, op read without -n and scope readiness as item proof are refused; the provisioner recipe passes", () => {
    const pipe = `"<ref>" | ${keychainProvisionerPath} --service s`;
    const recipe = `op read -n ${pipe}\n${keychainLabelCheck}`;
    const findIn = (line: string) =>
      findKeychainRecipeViolations(`${recipe}\n${line}`);
    expect(findIn("security find-generic-password -s s")).toEqual([]);
    expect(findKeychainRecipeViolations("Pipe it.").join()).toBe(
      "missing provisioner route,op read keeps newline,missing label check",
    );
    const gaps = [" ", "\t", " \\\n ", " -q ", " -p kc ", " -i \\\n -p kc "];
    const verbs = "add-generic delete-generic add-internet set-generic";
    for (const verb of verbs.split(" ")) {
      const command = `${verb}-password${verb.startsWith("set") ? "-partition-list" : ""}`;
      for (const gap of gaps) {
        expect(findIn(`security${gap}${command}`)).toEqual(["security write"]);
      }
    }
    for (const line of [`op read ${pipe}`, `op read --account a ${pipe}`]) {
      expect(findIn(line)).toEqual(["op read keeps newline"]);
    }
    expect(findIn('all scopes "readiness"')).toEqual(["scope readiness proof"]);
  });
});
