import {
  chmodSync,
  existsSync,
  mkdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { openSsfC17Flags } from "../../scripts/check-native.ts";
import {
  argcZeroRunnerSource,
  childProbeSource,
  dyldInjectDylibSource,
  keychainProvisionerSource,
} from "./native-launcher-sources.ts";
import { testFolder } from "./test-folder.ts";

export function writeNativeCheckFixture(
  root: string,
  headerContent: string,
  sourceContent: string,
): void {
  const nativeDir = join(root, "native");
  mkdirSync(nativeDir, { recursive: true });
  writeFileSync(
    join(root, "GLOSSARY.md"),
    `# Fixture\n\n**Keychain pipe**:\nPrivate channel.\n_Avoid_: budget\n`,
  );
  writeFileSync(
    join(root, "names-plain-words.json"),
    JSON.stringify({ words: [] }),
  );
  writeFileSync(join(nativeDir, "keychain-pipe-frame.h"), headerContent);
  writeFileSync(join(nativeDir, "keychain-pipe-frame.c"), sourceContent);
  chmodSync(nativeDir, 0o755);
}

export type MacOsNativeWorkspace = {
  readonly root: string;
  readonly probeBin: string;
  readonly unhardenedProbeBin: string;
  readonly launcherBin: string;
  readonly asanLauncherBin: string;
  readonly dylibPath: string;
  readonly preloadScript: string;
  readonly argcZeroBin: string;
  readonly provisionerBin: string;
  readonly rogueBin: string;
  readonly keychainPath: string;
  readonly uid: number;
};

function mustRun(command: readonly string[], cwd: string): void {
  const ran = Bun.spawnSync([...command], {
    cwd,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  if (ran.exitCode !== 0) {
    throw new Error(
      `${command[0]} failed (exit ${String(ran.exitCode)}): ${ran.stderr.toString()}`,
    );
  }
}

function signHardened(target: string, cwd: string): void {
  mustRun(
    ["codesign", "--force", "--options", "runtime", "--sign", "-", target],
    cwd,
  );
}

export function compileMacOsLauncher(
  repoRoot: string,
  cwd: string,
  keychainPath: string,
  outfile: string,
  targetBin: string,
  expectUid: number,
  extraFlags: readonly string[] = [],
): void {
  mustRun(
    [
      "clang",
      ...openSsfC17Flags,
      ...extraFlags,
      "-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
      `-DCRED_TARGET_BIN="${targetBin}"`,
      `-DCRED_EXPECT_UID=${String(expectUid)}U`,
      `-DCRED_TEST_KEYCHAIN_PATH="${keychainPath}"`,
      join(repoRoot, "native", "root-chain.c"),
      join(repoRoot, "native", "keychain-pipe-frame.c"),
      join(repoRoot, "native", "native-launcher.c"),
      "-o",
      outfile,
    ],
    cwd,
  );
  chmodSync(outfile, 0o755);
  signHardened(outfile, cwd);
}

export async function setupMacOsNativeWorkspace(
  repoRoot: string,
): Promise<MacOsNativeWorkspace> {
  const root = realpathSync(testFolder("ac6-macos-native-"));
  chmodSync(root, 0o700);
  const uid = process.getuid ? process.getuid() : 0;
  const keychainPass = "ac6-throwaway-pass";
  const keychainPath = join(root, "isolated.keychain-db");
  mustRun(
    ["security", "create-keychain", "-p", keychainPass, keychainPath],
    root,
  );
  mustRun(
    ["security", "unlock-keychain", "-p", keychainPass, keychainPath],
    root,
  );

  const probeSourcePath = join(root, "probe.ts");
  writeFileSync(probeSourcePath, childProbeSource);
  const probeBin = join(root, "credentials-probe-bin");
  const builtHardened = await Bun.build({
    entrypoints: [probeSourcePath],
    compile: {
      outfile: probeBin,
      autoloadDotenv: false,
      autoloadBunfig: false,
      autoloadTsconfig: false,
      autoloadPackageJson: false,
    },
  });
  if (!builtHardened.success) {
    throw new Error("Failed to compile hardened probe binary.");
  }
  chmodSync(probeBin, 0o755);
  signHardened(probeBin, root);

  const unhardenedProbeBin = join(root, "credentials-unhardened-bin");
  const builtUnhardened = await Bun.build({
    entrypoints: [probeSourcePath],
    compile: { outfile: unhardenedProbeBin },
  });
  if (!builtUnhardened.success) {
    throw new Error("Failed to compile unhardened probe binary.");
  }
  chmodSync(unhardenedProbeBin, 0o755);

  const launcherBin = join(root, "credentials");
  compileMacOsLauncher(
    repoRoot,
    root,
    keychainPath,
    launcherBin,
    probeBin,
    uid,
  );
  const asanLauncherBin = join(root, "credentials-asan");
  compileMacOsLauncher(
    repoRoot,
    root,
    keychainPath,
    asanLauncherBin,
    probeBin,
    uid,
    ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
  );

  const dylibSource = join(root, "inject.c");
  const dylibPath = join(root, "inject.dylib");
  writeFileSync(dylibSource, dyldInjectDylibSource);
  mustRun(["clang", "-shared", "-fPIC", dylibSource, "-o", dylibPath], root);

  const preloadScript = join(root, "preload.js");
  writeFileSync(
    preloadScript,
    `require("node:fs").writeFileSync(process.env.PRELOAD_MARKER || ${JSON.stringify(join(root, "preload-hit"))}, "HIT");\n`,
  );

  const argcZeroSrc = join(root, "argc0.c");
  const argcZeroBin = join(root, "argc0");
  writeFileSync(argcZeroSrc, argcZeroRunnerSource);
  mustRun(["clang", argcZeroSrc, "-o", argcZeroBin], root);

  const provSrc = join(root, "provisioner.c");
  const provisionerBin = join(root, "provisioner");
  const rogueBin = join(root, "rogue-reader");
  writeFileSync(provSrc, keychainProvisionerSource);
  for (const target of [provisionerBin, rogueBin]) {
    mustRun(
      [
        "clang",
        "-O2",
        provSrc,
        "-framework",
        "Security",
        "-framework",
        "CoreFoundation",
        "-o",
        target,
      ],
      root,
    );
    signHardened(target, root);
  }

  return {
    root,
    probeBin,
    unhardenedProbeBin,
    launcherBin,
    asanLauncherBin,
    dylibPath,
    preloadScript,
    argcZeroBin,
    provisionerBin,
    rogueBin,
    keychainPath,
    uid,
  };
}

export function teardownMacOsNativeWorkspace(
  ws: MacOsNativeWorkspace | undefined,
): void {
  if (ws === undefined) return;
  if (existsSync(ws.keychainPath)) {
    Bun.spawnSync(["security", "delete-keychain", ws.keychainPath], {
      stdout: "pipe",
      stderr: "pipe",
    });
  }
  if (existsSync(ws.root)) {
    rmSync(ws.root, { recursive: true, force: true });
  }
}
