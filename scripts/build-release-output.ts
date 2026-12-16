import { chmodSync, lstatSync, rmSync } from "node:fs";
import { dirname } from "node:path";
import {
  keychainProvisionerSources,
  nativeLauncherSources,
  openSsfC17Flags,
} from "./check-native.ts";
import { runToolSync } from "./release-signing.ts";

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

export function setExecutableModeMessage(filePath: string): string | undefined {
  try {
    chmodSync(filePath, 0o755);
    return undefined;
  } catch (error) {
    return `chmod failed for ${filePath}: ${formatBuildError(error)}. Repair: verify permissions on ${filePath} and rerun bun run build:release.`;
  }
}

export function compileNativeLauncher(input: {
  readonly repoRoot: string;
  readonly credentialsBinPath: string;
  readonly expectUid: number;
  readonly launcherOutfile: string;
  readonly compilerPath: string;
  readonly platform: "darwin" | "linux";
}): string | undefined {
  const platformFlags =
    input.platform === "darwin"
      ? ["-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null"]
      : [];
  const compiled = runToolSync(
    [
      input.compilerPath,
      ...openSsfC17Flags,
      ...platformFlags,
      `-DCRED_TARGET_BIN="${input.credentialsBinPath}"`,
      `-DCRED_EXPECT_UID=${String(input.expectUid)}U`,
      ...nativeLauncherSources(input.repoRoot),
      "-o",
      input.launcherOutfile,
    ],
    input.repoRoot,
  );
  if (compiled.exitCode !== 0) {
    return `C compiler failed building native launcher: ${compiled.stderr.trim()}. Repair: fix the C build error and rerun bun run build:release.`;
  }
  return setExecutableModeMessage(input.launcherOutfile);
}

export function compileMacOsProvisioner(input: {
  readonly repoRoot: string;
  readonly expectUid: number;
  readonly provisionerOutfile: string;
  readonly clangPath: string;
}): string | undefined {
  const compiled = runToolSync(
    [
      input.clangPath,
      ...openSsfC17Flags,
      "-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
      `-DCRED_EXPECT_UID=${String(input.expectUid)}U`,
      ...keychainProvisionerSources(input.repoRoot),
      "-o",
      input.provisionerOutfile,
    ],
    input.repoRoot,
  );
  if (compiled.exitCode !== 0) {
    return `clang failed building keychain provisioner: ${compiled.stderr.trim()}. Repair: fix the C build error and rerun bun run build:release.`;
  }
  return setExecutableModeMessage(input.provisionerOutfile);
}

export function findLinuxCompiler(): string | null {
  return Bun.which("clang") ?? Bun.which("cc") ?? Bun.which("gcc");
}

export function resolveReleaseArtifacts(
  platform: NodeJS.Platform,
  linuxCcPath: string | null,
  outputs: {
    readonly compiledOutfile: string;
    readonly launcherOutfile: string;
    readonly provisionerOutfile: string;
  },
): string[] {
  if (platform === "darwin") return Object.values(outputs);
  return linuxCcPath !== null
    ? [outputs.compiledOutfile, outputs.launcherOutfile]
    : [outputs.compiledOutfile];
}
