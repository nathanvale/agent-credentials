import { readChangesets } from "@changesets/read";
import { isGatedPath, listWorkspacePackages } from "./package-lister.ts";

const baseRef = process.env.BASE ?? "origin/main";
const root = process.cwd();
const gitLocationVariables = new Set([
  "GIT_DIR",
  "GIT_WORK_TREE",
  "GIT_INDEX_FILE",
  "GIT_OBJECT_DIRECTORY",
  "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "GIT_COMMON_DIR",
  "GIT_PREFIX",
  "GIT_SUPER_PREFIX",
  "GIT_QUARANTINE_PATH",
]);
const gitEnv = {
  ...Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) => !gitLocationVariables.has(name),
    ),
  ),
  GIT_OPTIONAL_LOCKS: "0",
  GIT_NO_LAZY_FETCH: "1",
  GIT_TERMINAL_PROMPT: "0",
};

function git(...args: readonly string[]): string {
  const run = Bun.spawnSync(["git", ...args], {
    cwd: root,
    env: gitEnv,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 4_000,
    killSignal: "SIGKILL",
  });
  if (run.exitCode !== 0) {
    if (args[0] === "cat-file") {
      throw new Error(
        `Base ${JSON.stringify(baseRef)} is missing. Repair: Push main first: run bun run check, then git push -u origin main; rerun bun run check:pr after the push. Or pass a base with BASE=<commit> bun run check:changesets (or bun run check:pr).`,
      );
    }
    throw new Error(
      `git ${args.join(" ")} exited ${run.exitCode}: ${run.stderr.toString().trim()}. Repair: fetch ${baseRef} with full history, then run bun run check:changesets again.`,
    );
  }
  return run.stdout.toString();
}

function zeroSeparated(text: string): string[] {
  return text.split("\0").filter((path) => path !== "");
}

function changedPaths(...range: readonly string[]): string[] {
  return zeroSeparated(
    git(
      "diff",
      "--ignore-submodules=none",
      "--no-renames",
      "-z",
      "--name-only",
      "--no-relative",
      ...range,
    ),
  );
}

function readManifest(tree: string, path: string): unknown {
  const text = git("show", `${tree}:${path}`);
  try {
    return JSON.parse(text);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    const where = tree === "" ? "the index" : tree;
    throw new Error(
      `${path} at ${where} is not valid JSON (${detail}). Repair: fix the JSON syntax in ${path}, then run bun run check:changesets again.`,
      { cause: error },
    );
  }
}

function packagesAt(tree: string, paths: readonly string[]): string[] {
  return paths.includes("package.json")
    ? listWorkspacePackages(readManifest(tree, "package.json"), paths, (path) =>
        readManifest(tree, path),
      )
    : ["."];
}

git("cat-file", "-e", `${baseRef}^{commit}`);
const mergeBase = git("merge-base", baseRef, "HEAD").trim();
const packages = [
  ...new Set([
    ...packagesAt(
      mergeBase,
      zeroSeparated(git("ls-tree", "-r", "-z", "--name-only", mergeBase)),
    ),
    ...packagesAt("", zeroSeparated(git("ls-files", "-z"))),
  ]),
];
const gatedPaths = [
  ...new Set([
    ...changedPaths(mergeBase, "HEAD"),
    ...changedPaths("--cached", mergeBase),
    ...changedPaths(mergeBase),
  ]),
].filter((path) => isGatedPath(path, packages) || path.startsWith("native/"));
const [firstGatedPath] = gatedPaths;

if (
  firstGatedPath !== undefined &&
  (await readChangesets(root, baseRef)).length === 0
) {
  process.stderr.write(
    `This branch changes ${gatedPaths.length} gated path(s) (first: ${JSON.stringify(firstGatedPath)}) and adds no changeset. Repair: run bun run --bun changeset add, then git add .changeset. For a change with no consumer effect, run bun run --bun changeset add --empty instead.\n`,
  );
  process.exitCode = 1;
}
