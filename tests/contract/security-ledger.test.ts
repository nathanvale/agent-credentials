import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const repoRoot = resolve(import.meta.dir, "..", "..");
const ledgerPath = join(repoRoot, "docs", "security-ledger.md");
const nativeLauncherAdrPath = join(
  repoRoot,
  "docs",
  "2026-12-10-native-launcher.md",
);
const trustAnchorDocPath = join(repoRoot, "docs", "trust-anchor.md");

const canonicalDispositions = new Set([
  "fixed-and-gated",
  "open-fixable",
  "accepted-residual",
]);

function extractReferencedRepoPaths(markdown: string): string[] {
  const found = new Set<string>();
  const backtickPattern =
    /`((?:(?:src|native|scripts|tests|docs|\.github)\/[A-Za-z0-9._/-]+)|GLOSSARY\.md)`/g;
  for (const match of markdown.matchAll(backtickPattern)) {
    const candidate = match[1];
    if (candidate !== undefined) found.add(candidate);
  }
  const linkPattern = /\[[^\]]+\]\(([^)]+)\)/g;
  for (const match of markdown.matchAll(linkPattern)) {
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
    if (withoutFragment === "") continue;
    const resolved = resolve(dirname(ledgerPath), withoutFragment);
    const relativeToRoot = resolved.startsWith(`${repoRoot}/`)
      ? resolved.slice(repoRoot.length + 1)
      : withoutFragment;
    found.add(relativeToRoot);
  }
  return [...found].sort();
}

function extractTableDispositions(markdown: string): string[] {
  const dispositions: string[] = [];
  const lines = markdown.split("\n");
  let insideTable = false;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line.startsWith("|")) {
      insideTable = false;
      continue;
    }
    const cells = line
      .slice(1, line.endsWith("|") ? -1 : undefined)
      .split("|")
      .map((cell) => cell.trim());
    if (cells.every((cell) => /^:?-{3,}:?$/.test(cell))) {
      insideTable = true;
      continue;
    }
    if (!insideTable) continue;
    const rawDisposition = cells[2] ?? "";
    dispositions.push(rawDisposition.replaceAll("`", "").trim());
  }
  return dispositions;
}

function extractRelativeMarkdownLinks(markdown: string): string[] {
  const targets: string[] = [];
  const linkPattern = /\[[^\]]+\]\(([^)]+)\)/g;
  for (const match of markdown.matchAll(linkPattern)) {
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

describe("security ledger verification gate", () => {
  test("every cited repository path in docs/security-ledger.md exists on disk", () => {
    const ledger = readFileSync(ledgerPath, "utf8");
    const citedPaths = extractReferencedRepoPaths(ledger);
    expect(citedPaths.length).toBeGreaterThanOrEqual(10);
    const missingPaths = citedPaths.filter(
      (repoPath) => !existsSync(join(repoRoot, repoPath)),
    );
    expect(missingPaths).toEqual([]);
  });

  test("every table row in docs/security-ledger.md uses one canonical disposition", () => {
    const ledger = readFileSync(ledgerPath, "utf8");
    const dispositions = extractTableDispositions(ledger);
    expect(dispositions.length).toBeGreaterThanOrEqual(10);
    const invalidDispositions = dispositions.filter(
      (disposition) => !canonicalDispositions.has(disposition),
    );
    expect(invalidDispositions).toEqual([]);
  });

  test("docs/security-ledger.md references zero untracked local state paths", () => {
    const ledger = readFileSync(ledgerPath, "utf8");
    expect(ledger).not.toMatch(/\/Users\//);
    expect(ledger).not.toContain(".local/state");
    expect(ledger).not.toContain("$TMPDIR");
  });

  test("docs/trust-anchor.md aligns with build:release and Native launcher", () => {
    const trustAnchorDoc = readFileSync(trustAnchorDocPath, "utf8");
    expect(trustAnchorDoc).toContain("build:release");
    expect(trustAnchorDoc).toContain("Native launcher");
    expect(trustAnchorDoc).not.toMatch(/\/usr\/bin\/security\b[^\n]*-w\b/);
    expect(trustAnchorDoc).not.toContain("#!/bin/zsh");
  });

  test("docs/2026-12-10-native-launcher.md exists and links cleanly", () => {
    expect(existsSync(nativeLauncherAdrPath)).toBe(true);
    const adr = readFileSync(nativeLauncherAdrPath, "utf8");
    const links = extractRelativeMarkdownLinks(adr);
    expect(links.length).toBeGreaterThanOrEqual(2);
    const brokenLinks = links.filter(
      (target) => !existsSync(resolve(dirname(nativeLauncherAdrPath), target)),
    );
    expect(brokenLinks).toEqual([]);
  });
});
