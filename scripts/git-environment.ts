import { existsSync, realpathSync } from "node:fs";
import { resolve, sep } from "node:path";

export const repositoryLocation: readonly string[] = [
  "GIT_DIR",
  "GIT_WORK_TREE",
  "GIT_INDEX_FILE",
  "GIT_OBJECT_DIRECTORY",
  "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "GIT_COMMON_DIR",
];

export function withoutRepositoryLocation(
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string | undefined> {
  return Object.fromEntries(
    Object.entries(env).filter(([name]) => !repositoryLocation.includes(name)),
  );
}

// Platform: a git call that must fail the same way everywhere: no lock
// contention, no lazy fetch, no credential prompt, no replaced objects.
export const gitHardening: Readonly<Record<string, string>> = {
  GIT_OPTIONAL_LOCKS: "0",
  GIT_NO_LAZY_FETCH: "1",
  GIT_TERMINAL_PROMPT: "0",
  GIT_NO_REPLACE_OBJECTS: "1",
};

export function gitEnvironment(
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string | undefined> {
  return { ...withoutRepositoryLocation(env), ...gitHardening };
}

const indexCheckMilliseconds = 10_000;

export function gitStagedEnvironment(
  root: string,
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string | undefined> {
  const clean = gitEnvironment(env);
  const indexFile = env.GIT_INDEX_FILE;
  if (indexFile === undefined || indexFile === "") return clean;
  const gitDir = Bun.spawnSync(["git", "rev-parse", "--absolute-git-dir"], {
    cwd: root,
    env: clean,
    stdout: "pipe",
    stderr: "pipe",
    timeout: indexCheckMilliseconds,
    killSignal: "SIGKILL",
  });
  const gitDirPath = gitDir.stdout.toString().trim();
  if (gitDir.exitedDueToTimeout || gitDir.exitCode !== 0 || gitDirPath === "")
    return clean;
  const resolvedIndex = resolve(root, indexFile);
  if (!existsSync(resolvedIndex)) return clean;
  const realDir = realpathSync(gitDirPath);
  const realIndex = realpathSync(resolvedIndex);
  return realIndex.startsWith(`${realDir}${sep}`)
    ? { ...clean, GIT_INDEX_FILE: realIndex }
    : clean;
}
