import { readChangesets } from "@changesets/read";

const baseRef = process.env.BASE ?? "origin/main";
const root = process.cwd();

function git(...args: readonly string[]): string {
  const run = Bun.spawnSync(["git", ...args], {
    cwd: root,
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

function changedPaths(...range: readonly string[]): string[] {
  return git(
    "diff",
    "--ignore-submodules=none",
    "--no-renames",
    "-z",
    "--name-only",
    "--no-relative",
    ...range,
  )
    .split("\0")
    .filter((path) => path !== "");
}

function isGatedPath(path: string): boolean {
  return (
    path === "package.json" ||
    path.startsWith("src/") ||
    path.startsWith("native/")
  );
}

git("cat-file", "-e", `${baseRef}^{commit}`);
const mergeBase = git("merge-base", baseRef, "HEAD").trim();
const gatedPaths = [
  ...new Set([
    ...changedPaths(mergeBase, "HEAD"),
    ...changedPaths("--cached", mergeBase),
    ...changedPaths(mergeBase),
  ]),
].filter(isGatedPath);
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
