import { lstatSync, rmSync } from "node:fs";
import { dirname } from "node:path";

export function formatBuildError(error: unknown): string {
  if (error instanceof AggregateError) {
    const messages = error.errors.map((entry) =>
      entry instanceof Error ? entry.message : String(entry),
    );
    return messages.length > 0 ? messages.join("; ") : error.message;
  }
  if (error instanceof Error) return error.message;
  return String(error);
}

export function cleanupPaths(paths: readonly string[]): void {
  for (const filePath of paths) {
    if (lstatSync(filePath, { throwIfNoEntry: false })?.isFile() === true) {
      rmSync(filePath, { force: true });
    }
  }
}

export function refuseUnusableOutput(filePath: string): string | undefined {
  let stats: ReturnType<typeof lstatSync>;
  try {
    stats = lstatSync(filePath, { throwIfNoEntry: false });
  } catch (error) {
    const folder = dirname(filePath);
    return `Output path ${filePath} cannot be inspected: ${formatBuildError(error)}. It needs search and write permission on ${folder}. Repair: run chmod u+wx ${folder}, or pass another --out-dir, and rerun bun run build:release.`;
  }
  if (stats === undefined || stats.isFile()) return undefined;
  return `Output path ${filePath} exists and is not a regular file. Repair: move ${filePath} out of --out-dir and rerun bun run build:release.`;
}
