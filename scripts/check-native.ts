import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import {
  declarationHits,
  type PublicDeclaration,
  readGlossary,
} from "./glossary.ts";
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

type NativeComment = {
  readonly line: number;
  readonly body: string;
};

export type NativeCheckOptions = {
  readonly skipCompile?: boolean;
  readonly platform?: NodeJS.Platform;
};

export type NativeCheckResult = {
  readonly stderr: string;
  readonly code: number;
};

function isAllowedComment(body: string): boolean {
  const trimmed = body.trim();
  return trimmed.startsWith("Platform:") || trimmed.startsWith("Interface:");
}

function skipQuotedLiteral(
  source: string,
  start: number,
  quote: string,
): { readonly nextIndex: number; readonly lines: number } {
  let index = start + 1;
  let lines = 0;
  while (index < source.length) {
    const ch = source[index];
    if (ch === "\\") {
      if (source[index + 1] === "\n") lines += 1;
      index += 2;
      continue;
    }
    if (ch === "\n") lines += 1;
    if (ch === quote) return { nextIndex: index + 1, lines };
    index += 1;
  }
  return { nextIndex: index, lines };
}

function scanLineComment(
  source: string,
  start: number,
): { readonly nextIndex: number; readonly body: string } {
  const end = source.indexOf("\n", start + 2);
  if (end === -1) {
    return { nextIndex: source.length, body: source.slice(start + 2) };
  }
  return { nextIndex: end, body: source.slice(start + 2, end) };
}

function scanBlockComment(
  source: string,
  start: number,
): {
  readonly nextIndex: number;
  readonly body: string;
  readonly lines: number;
} {
  const close = source.indexOf("*/", start + 2);
  const end = close === -1 ? source.length : close;
  const body = source.slice(start + 2, end);
  const lines = body.split("\n").length - 1;
  return {
    nextIndex: close === -1 ? source.length : close + 2,
    body,
    lines,
  };
}

export function extractCComments(source: string): NativeComment[] {
  const comments: NativeComment[] = [];
  let index = 0;
  let line = 1;
  while (index < source.length) {
    const ch = source[index];
    const next = source[index + 1];
    if (ch === "\n") {
      line += 1;
      index += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const skipped = skipQuotedLiteral(source, index, ch);
      index = skipped.nextIndex;
      line += skipped.lines;
      continue;
    }
    if (ch === "/" && next === "/") {
      const scanned = scanLineComment(source, index);
      comments.push({ line, body: scanned.body });
      index = scanned.nextIndex;
      continue;
    }
    if (ch === "/" && next === "*") {
      const scanned = scanBlockComment(source, index);
      comments.push({ line, body: scanned.body });
      index = scanned.nextIndex;
      line += scanned.lines;
      continue;
    }
    index += 1;
  }
  return comments;
}

function stripCComments(source: string): string {
  const output: string[] = [];
  let index = 0;
  while (index < source.length) {
    const ch = source[index];
    const next = source[index + 1];
    if (ch === '"' || ch === "'") {
      const skipped = skipQuotedLiteral(source, index, ch);
      output.push(source.slice(index, skipped.nextIndex));
      index = skipped.nextIndex;
      continue;
    }
    if (ch === "/" && next === "/") {
      const scanned = scanLineComment(source, index);
      index = scanned.nextIndex;
      continue;
    }
    if (ch === "/" && next === "*") {
      const scanned = scanBlockComment(source, index);
      output.push("\n".repeat(scanned.lines));
      index = scanned.nextIndex;
      continue;
    }
    output.push(ch ?? "");
    index += 1;
  }
  return output.join("");
}

function pushDeclaration(
  declarations: PublicDeclaration[],
  seen: Set<string>,
  path: string,
  line: number,
  name: string,
): void {
  const key = `${line}:${name}`;
  if (seen.has(key)) return;
  seen.add(key);
  declarations.push({ path, line, name, declaration: name });
}

function extractHeaderLineDeclarations(
  line: string,
  lineNumber: number,
  depth: number,
  path: string,
  declarations: PublicDeclaration[],
  seen: Set<string>,
): void {
  const trimmed = line.trim();
  if (trimmed === "") return;
  const defineMatch = /^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed);
  if (defineMatch?.[1] !== undefined) {
    pushDeclaration(declarations, seen, path, lineNumber, defineMatch[1]);
    return;
  }
  if (trimmed.startsWith("#")) return;
  if (depth === 0) {
    const typedefClose = /^\}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;/.exec(trimmed);
    if (typedefClose?.[1] !== undefined) {
      pushDeclaration(declarations, seen, path, lineNumber, typedefClose[1]);
      return;
    }
    const typedefSimple =
      /^typedef\s+[^;{]+\s+\**([A-Za-z_][A-Za-z0-9_]*)\s*;/.exec(trimmed);
    if (typedefSimple?.[1] !== undefined) {
      pushDeclaration(declarations, seen, path, lineNumber, typedefSimple[1]);
      return;
    }
    const taggedType =
      /^(?:typedef\s+)?(?:struct|enum|union)\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(
        trimmed,
      );
    if (taggedType?.[1] !== undefined) {
      pushDeclaration(declarations, seen, path, lineNumber, taggedType[1]);
    }
    const fnMatch =
      /^(?:[A-Za-z_][A-Za-z0-9_*\s]+?)\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(
        trimmed,
      );
    if (fnMatch?.[1] !== undefined && !trimmed.startsWith("typedef")) {
      pushDeclaration(declarations, seen, path, lineNumber, fnMatch[1]);
    }
  }
}

export function extractCHeaderDeclarations(
  path: string,
  source: string,
): PublicDeclaration[] {
  const cleaned = stripCComments(source);
  const declarations: PublicDeclaration[] = [];
  const seen = new Set<string>();
  let depth = 0;
  for (const [index, line] of cleaned.split("\n").entries()) {
    const closingFirst = line.trim().startsWith("}");
    const openCount = (line.match(/\{/g) ?? []).length;
    const closeCount = (line.match(/\}/g) ?? []).length;
    const effectiveDepth = closingFirst
      ? Math.max(0, depth - closeCount)
      : depth;
    extractHeaderLineDeclarations(
      line,
      index + 1,
      effectiveDepth,
      path,
      declarations,
      seen,
    );
    depth = Math.max(0, depth + openCount - closeCount);
  }
  return declarations;
}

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

function headerNamingProblems(
  root: string,
  files: readonly string[],
): string[] {
  const headers = files.filter((file) => file.endsWith(".h"));
  if (headers.length === 0) return [];
  const glossaryText = readFileSync(join(root, "GLOSSARY.md"), "utf8");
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

function compileAndAnalyzeLauncher(
  root: string,
  ccPath: string,
  clangPath: string | null,
  frameSource: string,
  tempDir: string,
): string[] {
  const launcherSource = join(root, "native", "native-launcher.c");
  if (!existsSync(launcherSource)) return [];
  const problems: string[] = [];
  const targetDefine =
    '-DCRED_TARGET_BIN="/usr/local/libexec/agent-credentials/credentials-bin"';
  const compileLauncher = runCompilerCommand(
    [
      ccPath,
      ...openSsfC17Flags,
      targetDefine,
      frameSource,
      launcherSource,
      "-framework",
      "Security",
      "-framework",
      "CoreFoundation",
      "-o",
      join(tempDir, "native-launcher"),
    ],
    root,
    "check:native compile native/native-launcher.c",
  );
  if (compileLauncher !== undefined) problems.push(compileLauncher);
  if (clangPath !== null) {
    const analyzeLauncher = runCompilerCommand(
      [
        clangPath,
        "-std=c17",
        targetDefine,
        "--analyze",
        "-Xanalyzer",
        "-analyzer-output=text",
        launcherSource,
        "-o",
        join(tempDir, "native-launcher.plist"),
      ],
      root,
      "check:native clang --analyze native/native-launcher.c",
      true,
    );
    if (analyzeLauncher !== undefined) problems.push(analyzeLauncher);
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
      : [];
  }
  const problems: string[] = [];
  const tempDir = mkdtempSync(join(tmpdir(), "ac-check-native-"));
  try {
    const compileFrame = runCompilerCommand(
      [
        ccPath,
        ...openSsfC17Flags,
        "-c",
        frameSource,
        "-o",
        join(tempDir, "keychain-pipe-frame.o"),
      ],
      root,
      "check:native compile native/keychain-pipe-frame.c",
    );
    if (compileFrame !== undefined) problems.push(compileFrame);
    if (clangPath !== null) {
      const analyzeFrame = runCompilerCommand(
        [
          clangPath,
          "-std=c17",
          "--analyze",
          "-Xanalyzer",
          "-analyzer-output=text",
          frameSource,
          "-o",
          join(tempDir, "keychain-pipe-frame.plist"),
        ],
        root,
        "check:native clang --analyze native/keychain-pipe-frame.c",
        true,
      );
      if (analyzeFrame !== undefined) problems.push(analyzeFrame);
    }
    if (platform === "darwin") {
      problems.push(
        ...compileAndAnalyzeLauncher(
          root,
          ccPath,
          clangPath,
          frameSource,
          tempDir,
        ),
      );
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
  return problems;
}

export function runNativeCheck(
  root: string,
  options: NativeCheckOptions = {},
): NativeCheckResult {
  const files = listNativeFiles(root);
  const problems = [
    ...commentProblems(root, files),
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
