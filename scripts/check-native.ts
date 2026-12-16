import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { declarationHits, readGlossary } from "./glossary.ts";
import { repositoryGlossaryText } from "./glossary-map.ts";
import {
  checkSecretZeroization,
  extractCComments,
  extractCHeaderDeclarations,
  isAllowedComment,
} from "./native-source-scan.ts";
import {
  plainWordsFile,
  readNameWords,
  unknownDeclarationProblems,
} from "./plain-words.ts";

export const openSsfC17Flags: readonly string[] = [
  "-std=c17",
  "-O2",
  "-Wall",
  "-Wextra",
  "-Werror",
  "-Wpedantic",
  "-Wconversion",
  "-Wsign-conversion",
  "-Wshadow",
  "-Wformat=2",
  "-Wstrict-prototypes",
  "-fno-common",
  "-fstack-protector-strong",
];

export type NativeCheckOptions = {
  readonly skipCompile?: boolean;
  readonly platform?: NodeJS.Platform;
};

export type NativeCheckResult = {
  readonly stderr: string;
  readonly code: number;
};

function listNativeFiles(root: string): string[] {
  const nativeDir = join(root, "native");
  if (!existsSync(nativeDir)) return [];
  return readdirSync(nativeDir)
    .filter((entry) => entry.endsWith(".c") || entry.endsWith(".h"))
    .sort()
    .map((entry) => join(nativeDir, entry));
}

function commentProblems(root: string, files: readonly string[]): string[] {
  const problems: string[] = [];
  for (const file of files) {
    const displayPath = relative(root, file);
    const source = readFileSync(file, "utf8");
    for (const comment of extractCComments(source)) {
      if (!isAllowedComment(comment.body)) {
        problems.push(
          `${displayPath}:${comment.line} has a disallowed C comment. Repair: remove the comment or open it with "Platform:" or "Interface:". Done when bun run check:native passes.`,
        );
      }
    }
  }
  return problems;
}

const secretHandlingNativeFiles: ReadonlyMap<string, string> = new Map([
  ["native/native-launcher.c", "secret_buffer"],
  ["native/keychain-provisioner.c", "secret_buffer"],
  ["native/service-front.c", "launch_plan"],
]);

export function nativeLauncherSources(root: string): string[] {
  return [
    "root-chain.c",
    "keychain-pipe-frame.c",
    "launch-plan-frame.c",
    "launch-ledger.c",
    "service-front.c",
    "native-launcher.c",
  ].map((name) => join(root, "native", name));
}

export function keychainProvisionerSources(root: string): string[] {
  return ["root-chain.c", "keychain-path.c", "keychain-provisioner.c"].map(
    (name) => join(root, "native", name),
  );
}

function secretZeroizationProblems(
  root: string,
  files: readonly string[],
): string[] {
  const problems: string[] = [];
  for (const file of files) {
    const displayPath = relative(root, file);
    const buffer = secretHandlingNativeFiles.get(displayPath);
    if (buffer === undefined) continue;
    const source = readFileSync(file, "utf8");
    if (!checkSecretZeroization(source, buffer)) {
      problems.push(
        `${displayPath} is missing #define __STDC_WANT_LIB_EXT1__ 1 or an active memset_s(${buffer}, ...) call. Repair: define __STDC_WANT_LIB_EXT1__ 1 before <string.h> and wipe ${buffer} with memset_s in active code, then rerun bun run check:native.`,
      );
    }
  }
  return problems;
}

function headerNamingProblems(
  root: string,
  files: readonly string[],
): string[] {
  const headers = files.filter((file) => file.endsWith(".h"));
  if (headers.length === 0) return [];
  const glossaryText = repositoryGlossaryText(root, (path) =>
    readFileSync(join(root, path), "utf8"),
  );
  const plainText = readFileSync(join(root, plainWordsFile), "utf8");
  const glossary = readGlossary(glossaryText);
  const words = readNameWords(glossaryText, plainText);
  const declarations = headers.flatMap((file) =>
    extractCHeaderDeclarations(
      relative(root, file),
      readFileSync(file, "utf8"),
    ),
  );
  const avoidProblems = declarationHits(declarations, glossary).map(
    ({ path, line, name, hit }) =>
      `${path}:${line} public C declaration "${name}" uses "${hit.word}"${hit.problem}`,
  );
  const wordProblems = unknownDeclarationProblems(
    words,
    glossary,
    declarations,
  );
  return [...avoidProblems, ...wordProblems];
}

function runCompilerCommand(
  command: readonly string[],
  cwd: string,
  label: string,
  failOnWarning = false,
): string | undefined {
  const ran = Bun.spawnSync([...command], {
    cwd,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
    killSignal: "SIGKILL",
  });
  if (ran.exitedDueToTimeout) {
    return `${label} timed out after 30000 ms. Repair: inspect the compiler invocation and rerun bun run check:native.`;
  }
  const output = ran.stderr.toString().trim() || ran.stdout.toString().trim();
  if (ran.exitCode !== 0 || (failOnWarning && /\bwarning:/i.test(output))) {
    return `${label} failed (exit ${String(ran.exitCode)}): ${output}. Repair: fix the C diagnostic and rerun bun run check:native.`;
  }
  return undefined;
}

type NativeCompileUnit = {
  readonly source: string;
  readonly label: string;
  readonly compileCommand: readonly string[];
  readonly analyzeFlags: readonly string[];
  readonly plistPath: string;
};

function runNativeCompileUnit(
  root: string,
  clangPath: string | null,
  unit: NativeCompileUnit,
): string[] {
  if (!existsSync(unit.source)) return [];
  const problems: string[] = [];
  const compiled = runCompilerCommand(
    unit.compileCommand,
    root,
    `check:native compile ${unit.label}`,
  );
  if (compiled !== undefined) problems.push(compiled);
  if (clangPath === null) return problems;
  const analyzed = runCompilerCommand(
    [
      clangPath,
      "-std=c17",
      ...unit.analyzeFlags,
      "--analyze",
      "-Xanalyzer",
      "-analyzer-output=text",
      unit.source,
      "-o",
      unit.plistPath,
    ],
    root,
    `check:native clang --analyze ${unit.label}`,
    true,
  );
  if (analyzed !== undefined) problems.push(analyzed);
  return problems;
}

function compileAndAnalyzeDarwin(
  root: string,
  ccPath: string,
  clangPath: string | null,
  frameSource: string,
  tempDir: string,
): string[] {
  const rootChainSource = join(root, "native", "root-chain.c");
  const launcherSource = join(root, "native", "native-launcher.c");
  const serviceFrontSource = join(root, "native", "service-front.c");
  const keychainPathSource = join(root, "native", "keychain-path.c");
  const provisionerSource = join(root, "native", "keychain-provisioner.c");
  const sharedSources = existsSync(rootChainSource) ? [rootChainSource] : [];
  const targetDefine =
    '-DCRED_TARGET_BIN="/usr/local/libexec/agent-credentials/credentials-bin"';
  const restrictFlag = "-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null";
  const units: readonly NativeCompileUnit[] = [
    {
      source: rootChainSource,
      label: "native/root-chain.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        rootChainSource,
        "-o",
        join(tempDir, "root-chain.o"),
      ],
      analyzeFlags: [],
      plistPath: join(tempDir, "root-chain.plist"),
    },
    {
      source: launcherSource,
      label: "native/native-launcher.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        restrictFlag,
        targetDefine,
        ...(existsSync(serviceFrontSource)
          ? nativeLauncherSources(root)
          : [...sharedSources, frameSource, launcherSource]),
        "-o",
        join(tempDir, "native-launcher"),
      ],
      analyzeFlags: [targetDefine],
      plistPath: join(tempDir, "native-launcher.plist"),
    },
    {
      source: serviceFrontSource,
      label: "native/service-front.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        serviceFrontSource,
        "-o",
        join(tempDir, "service-front.o"),
      ],
      analyzeFlags: [],
      plistPath: join(tempDir, "service-front.plist"),
    },
    {
      source: keychainPathSource,
      label: "native/keychain-path.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        keychainPathSource,
        "-o",
        join(tempDir, "keychain-path.o"),
      ],
      analyzeFlags: [],
      plistPath: join(tempDir, "keychain-path.plist"),
    },
    {
      source: provisionerSource,
      label: "native/keychain-provisioner.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        restrictFlag,
        ...keychainProvisionerSources(root).filter((source) =>
          existsSync(source),
        ),
        "-o",
        join(tempDir, "keychain-provisioner"),
      ],
      analyzeFlags: [],
      plistPath: join(tempDir, "keychain-provisioner.plist"),
    },
  ];
  return units.flatMap((unit) => runNativeCompileUnit(root, clangPath, unit));
}

function compileAndAnalyzeLinux(
  root: string,
  ccPath: string,
  clangPath: string | null,
  tempDir: string,
): string[] {
  const targetDefine =
    '-DCRED_TARGET_BIN="/usr/local/libexec/agent-credentials/credentials-bin"';
  const units: readonly NativeCompileUnit[] = [
    {
      source: join(root, "native", "root-chain.c"),
      label: "native/root-chain.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        join(root, "native", "root-chain.c"),
        "-o",
        join(tempDir, "root-chain.o"),
      ],
      analyzeFlags: [],
      plistPath: join(tempDir, "root-chain.plist"),
    },
    {
      source: join(root, "native", "launch-ledger.c"),
      label: "native/launch-ledger.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        join(root, "native", "launch-ledger.c"),
        "-o",
        join(tempDir, "launch-ledger.o"),
      ],
      analyzeFlags: [],
      plistPath: join(tempDir, "launch-ledger.plist"),
    },
    {
      source: join(root, "native", "service-front.c"),
      label: "native/service-front.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        join(root, "native", "service-front.c"),
        "-o",
        join(tempDir, "service-front.o"),
      ],
      analyzeFlags: [],
      plistPath: join(tempDir, "service-front.plist"),
    },
    {
      source: join(root, "native", "native-launcher.c"),
      label: "native/native-launcher.c",
      compileCommand: [
        ccPath,
        ...openSsfC17Flags,
        targetDefine,
        ...nativeLauncherSources(root),
        "-o",
        join(tempDir, "native-launcher"),
      ],
      analyzeFlags: [targetDefine],
      plistPath: join(tempDir, "native-launcher.plist"),
    },
  ];
  return units.flatMap((unit) => runNativeCompileUnit(root, clangPath, unit));
}

function compileAndAnalyzeSharedFrames(
  root: string,
  ccPath: string,
  clangPath: string | null,
  tempDir: string,
): string[] {
  const problems: string[] = [];
  for (const name of ["keychain-pipe-frame", "launch-plan-frame"]) {
    const source = join(root, "native", `${name}.c`);
    if (!existsSync(source)) continue;
    const compiled = runCompilerCommand(
      [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        source,
        "-o",
        join(tempDir, `${name}.o`),
      ],
      root,
      `check:native compile native/${name}.c`,
    );
    if (compiled !== undefined) problems.push(compiled);
    if (clangPath === null) continue;
    const analyzed = runCompilerCommand(
      [
        clangPath,
        "-std=c17",
        "--analyze",
        "-Xanalyzer",
        "-analyzer-output=text",
        source,
        "-o",
        join(tempDir, `${name}.plist`),
      ],
      root,
      `check:native clang --analyze native/${name}.c`,
      true,
    );
    if (analyzed !== undefined) problems.push(analyzed);
  }
  return problems;
}

function compileAndAnalyzeProblems(
  root: string,
  platform: NodeJS.Platform,
): string[] {
  const frameSource = join(root, "native", "keychain-pipe-frame.c");
  if (!existsSync(frameSource)) return [];
  const clangPath = Bun.which("clang");
  const ccPath = clangPath ?? Bun.which("cc") ?? Bun.which("gcc");
  if (ccPath === null) {
    return platform === "darwin"
      ? [
          "check:native: clang is unavailable on macOS. Repair: install Xcode Command Line Tools with xcode-select --install, then rerun bun run check:native.",
        ]
      : platform === "linux"
        ? [
            "check:native: no C compiler (clang, cc, or gcc) is available on Linux. Repair: install clang or gcc, then rerun bun run check:native.",
          ]
        : [];
  }
  const tempDir = mkdtempSync(join(tmpdir(), "ac-check-native-"));
  try {
    const shared = compileAndAnalyzeSharedFrames(
      root,
      ccPath,
      clangPath,
      tempDir,
    );
    if (platform === "darwin") {
      return [
        ...shared,
        ...compileAndAnalyzeDarwin(
          root,
          ccPath,
          clangPath,
          frameSource,
          tempDir,
        ),
      ];
    }
    if (platform === "linux") {
      return [
        ...shared,
        ...compileAndAnalyzeLinux(root, ccPath, clangPath, tempDir),
      ];
    }
    return shared;
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

export function runNativeCheck(
  root: string,
  options: NativeCheckOptions = {},
): NativeCheckResult {
  const files = listNativeFiles(root);
  const problems = [
    ...commentProblems(root, files),
    ...secretZeroizationProblems(root, files),
    ...headerNamingProblems(root, files),
    ...(options.skipCompile
      ? []
      : compileAndAnalyzeProblems(root, options.platform ?? process.platform)),
  ];
  return {
    stderr: problems.map((problem) => `${problem}\n`).join(""),
    code: problems.length === 0 ? 0 : 1,
  };
}

if (import.meta.main) {
  const result = runNativeCheck(join(import.meta.dir, ".."));
  process.stderr.write(result.stderr);
  process.exitCode = result.code;
}
