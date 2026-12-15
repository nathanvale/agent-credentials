import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";

export type ListedRootTest = {
  readonly file: string;
  readonly title: string;
  readonly platforms: readonly string[];
};

export type RootTestListing = {
  readonly tests: readonly ListedRootTest[];
  readonly problems: readonly string[];
};

const rootPlatforms: ReadonlySet<string> = new Set(["darwin", "linux"]);
const listRepair =
  'Repair: write the call as rootTest("<title>", ["linux", "darwin"], body) with a literal title and a literal list of darwin and linux, then rerun bun run check:root-tests.';
const runRepair =
  "Repair: run the root tests under sudo with ROOT_TEST_LEDGER set, then run bun run check:root-tests --ledger <that file> under sudo in the same job.";

function literalText(node: ts.Node | undefined): string | undefined {
  return node !== undefined &&
    (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
    ? node.text
    : undefined;
}

function literalPlatforms(node: ts.Node | undefined): string[] | undefined {
  if (node === undefined || !ts.isArrayLiteralExpression(node)) {
    return undefined;
  }
  const platforms = node.elements.map((element) => literalText(element));
  return platforms.length > 0 &&
    platforms.every(
      (platform): platform is string =>
        platform !== undefined && rootPlatforms.has(platform),
    )
    ? platforms
    : undefined;
}

export function listRootTests(
  file: string,
  sourceText: string,
): RootTestListing {
  const sourceFile = ts.createSourceFile(
    file,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
  );
  const tests: ListedRootTest[] = [];
  const problems: string[] = [];
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "rootTest"
    ) {
      const title = literalText(node.arguments[0]);
      const platforms = literalPlatforms(node.arguments[1]);
      if (title === undefined || platforms === undefined) {
        const line =
          sourceFile.getLineAndCharacterOfPosition(node.getStart()).line + 1;
        problems.push(
          `${file}:${String(line)} calls rootTest with a title or platforms the gate cannot read. ${listRepair}`,
        );
      } else {
        tests.push({ file, title, platforms });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return { tests, problems };
}

function passedTitles(ledgerText: string | undefined): ReadonlySet<string> {
  const passed = new Set<string>();
  for (const line of (ledgerText ?? "").split("\n")) {
    if (!line.startsWith("{")) continue;
    let record: unknown;
    try {
      record = JSON.parse(line);
    } catch {
      continue;
    }
    const title: unknown =
      typeof record === "object" && record !== null
        ? Object.entries(record).find(([key]) => key === "title")?.[1]
        : undefined;
    if (typeof title === "string") passed.add(title);
  }
  return passed;
}

export function rootTestGateProblems(input: {
  readonly uid: number;
  readonly platform: string;
  readonly listing: RootTestListing;
  readonly ledgerText: string | undefined;
}): string[] {
  if (input.uid !== 0) {
    return [
      `The root tests ran as uid ${String(input.uid)}, not root, so no root test counted. ${runRepair}`,
    ];
  }
  const problems = [...input.listing.problems];
  const listed = input.listing.tests.filter((entry) =>
    entry.platforms.includes(input.platform),
  );
  if (listed.length === 0) {
    problems.push(
      `The gate found no root test listed for ${input.platform}, so this job proves nothing. Repair: list at least one rootTest for ${input.platform} under tests/contract, or remove this root job.`,
    );
  }
  const seen = new Set<string>();
  const passed = passedTitles(input.ledgerText);
  for (const entry of listed) {
    if (seen.has(entry.title)) {
      problems.push(
        `Two root tests share the title "${entry.title}" (${entry.file}), so the ledger cannot tell them apart. Repair: give each root test its own title.`,
      );
      continue;
    }
    seen.add(entry.title);
    if (!passed.has(entry.title)) {
      problems.push(
        `Root test "${entry.title}" (tests/contract/${entry.file}) did not run and pass as root on ${input.platform}. ${runRepair}`,
      );
    }
  }
  return problems;
}

function listRepositoryRootTests(root: string): RootTestListing {
  const folder = join(root, "tests", "contract");
  const listings = readdirSync(folder)
    .filter((name) => name.endsWith(".test.ts"))
    .sort()
    .map((name) =>
      listRootTests(name, readFileSync(join(folder, name), "utf8")),
    );
  return {
    tests: listings.flatMap((listing) => listing.tests),
    problems: listings.flatMap((listing) => listing.problems),
  };
}

if (import.meta.main) {
  const ledgerAt = process.argv.indexOf("--ledger");
  const ledgerPath = ledgerAt === -1 ? undefined : process.argv[ledgerAt + 1];
  const problems =
    ledgerPath === undefined
      ? [
          "check:root-tests needs the ledger the root tests wrote. Repair: pass --ledger <the ROOT_TEST_LEDGER file>.",
        ]
      : rootTestGateProblems({
          uid: process.getuid?.() ?? -1,
          platform: process.platform,
          listing: listRepositoryRootTests(join(import.meta.dir, "..")),
          ledgerText: existsSync(ledgerPath)
            ? readFileSync(ledgerPath, "utf8")
            : undefined,
        });
  process.stderr.write(problems.map((problem) => `${problem}\n`).join(""));
  process.exitCode = problems.length === 0 ? 0 : 1;
}
