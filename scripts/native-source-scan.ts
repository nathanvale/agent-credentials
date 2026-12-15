import type { PublicDeclaration } from "./glossary.ts";

type NativeComment = {
  readonly line: number;
  readonly body: string;
};

export function isAllowedComment(body: string): boolean {
  const trimmed = body.trim();
  return trimmed.startsWith("Platform:") || trimmed.startsWith("Interface:");
}

function skipLineContinuations(
  source: string,
  start: number,
): { readonly index: number; readonly lines: number } {
  let index = start;
  let lines = 0;
  while (index < source.length && source[index] === "\\") {
    if (source[index + 1] === "\n") {
      index += 2;
      lines += 1;
      continue;
    }
    if (source[index + 1] === "\r" && source[index + 2] === "\n") {
      index += 3;
      lines += 1;
      continue;
    }
    break;
  }
  return { index, lines };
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
      if (source[index + 1] === "\r" && source[index + 2] === "\n") {
        lines += 1;
        index += 3;
        continue;
      }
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
  bodyStart: number,
): {
  readonly nextIndex: number;
  readonly body: string;
  readonly lines: number;
} {
  const parts: string[] = [];
  let index = bodyStart;
  let lines = 0;
  while (index < source.length) {
    const spliced = skipLineContinuations(source, index);
    if (spliced.lines > 0) {
      lines += spliced.lines;
      index = spliced.index;
      continue;
    }
    const ch = source[index];
    if (ch === "\n") {
      return { nextIndex: index, body: parts.join(""), lines };
    }
    parts.push(ch ?? "");
    index += 1;
  }
  return { nextIndex: index, body: parts.join(""), lines };
}

function scanBlockComment(
  source: string,
  bodyStart: number,
): {
  readonly nextIndex: number;
  readonly body: string;
  readonly lines: number;
} {
  const parts: string[] = [];
  let index = bodyStart;
  let lines = 0;
  while (index < source.length) {
    const ch = source[index];
    if (ch === "*") {
      const afterStar = skipLineContinuations(source, index + 1);
      if (source[afterStar.index] === "/") {
        return {
          nextIndex: afterStar.index + 1,
          body: parts.join(""),
          lines: lines + afterStar.lines,
        };
      }
    }
    if (ch === "\n") lines += 1;
    parts.push(ch ?? "");
    index += 1;
  }
  return { nextIndex: index, body: parts.join(""), lines };
}

function scanCommentAtSlash(
  source: string,
  slashIndex: number,
):
  | {
      readonly nextIndex: number;
      readonly body: string;
      readonly lines: number;
    }
  | undefined {
  const afterSlash = skipLineContinuations(source, slashIndex + 1);
  const next = source[afterSlash.index];
  if (next === "/") {
    const scanned = scanLineComment(source, afterSlash.index + 1);
    return {
      nextIndex: scanned.nextIndex,
      body: scanned.body,
      lines: afterSlash.lines + scanned.lines,
    };
  }
  if (next === "*") {
    const scanned = scanBlockComment(source, afterSlash.index + 1);
    return {
      nextIndex: scanned.nextIndex,
      body: scanned.body,
      lines: afterSlash.lines + scanned.lines,
    };
  }
  return undefined;
}

function scanCSource(source: string): {
  readonly comments: NativeComment[];
  readonly stripped: string;
  readonly withoutStringsSingleSpace: string;
} {
  const comments: NativeComment[] = [];
  const output: string[] = [];
  const withoutStringsSingleSpace: string[] = [];
  let index = 0;
  let line = 1;
  while (index < source.length) {
    const ch = source[index];
    if (ch === "\n") {
      output.push("\n");
      withoutStringsSingleSpace.push("\n");
      line += 1;
      index += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const skipped = skipQuotedLiteral(source, index, ch);
      output.push(source.slice(index, skipped.nextIndex));
      withoutStringsSingleSpace.push('""');
      index = skipped.nextIndex;
      line += skipped.lines;
      continue;
    }
    const comment = ch === "/" ? scanCommentAtSlash(source, index) : undefined;
    if (comment !== undefined) {
      comments.push({ line, body: comment.body });
      output.push("\n".repeat(comment.lines));
      withoutStringsSingleSpace.push(" ");
      index = comment.nextIndex;
      line += comment.lines;
      continue;
    }
    output.push(ch ?? "");
    withoutStringsSingleSpace.push(ch ?? "");
    index += 1;
  }
  return {
    comments,
    stripped: output.join(""),
    withoutStringsSingleSpace: withoutStringsSingleSpace.join(""),
  };
}

type BranchState = "definitely-true" | "unknown" | "disabled";

type PreprocessorFrame =
  | { readonly kind: "constant-true" }
  | { readonly kind: "unknown-branch" }
  | {
      readonly kind: "disabled-before-else";
      readonly parentState: "definitely-true" | "unknown";
    }
  | { readonly kind: "disabled-permanent" };

function joinCLineSplices(source: string): string {
  return source.replace(/\\[ \t]*\r?\n/g, "");
}

function unwrapBalancedParens(expression: string): string {
  let current = expression.trim();
  while (current.startsWith("(") && current.endsWith(")")) {
    let depth = 0;
    let enclosed = true;
    for (let index = 0; index < current.length - 1; index += 1) {
      if (current[index] === "(") depth += 1;
      else if (current[index] === ")") depth -= 1;
      if (depth <= 0) {
        enclosed = false;
        break;
      }
    }
    if (!enclosed) break;
    current = current.slice(1, -1).trim();
  }
  return current;
}

const integerSuffixPattern = "(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?";
const zeroConditionRegex = new RegExp(
  `^(?:0+|0[xX]0+)${integerSuffixPattern}$`,
);
const oneConditionRegex = new RegExp(
  `^(?:0*1|0[xX]0*1)${integerSuffixPattern}$`,
);

function classifyCondition(expression: string): "zero" | "one" | "other" {
  const bare = unwrapBalancedParens(expression);
  if (zeroConditionRegex.test(bare)) return "zero";
  if (oneConditionRegex.test(bare)) return "one";
  return "other";
}

const frameBranchMap: Readonly<Record<PreprocessorFrame["kind"], BranchState>> =
  {
    "constant-true": "definitely-true",
    "unknown-branch": "unknown",
    "disabled-before-else": "disabled",
    "disabled-permanent": "disabled",
  };

function frameBranchState(frame: PreprocessorFrame | undefined): BranchState {
  return frame === undefined ? "definitely-true" : frameBranchMap[frame.kind];
}

function pushIfFrame(
  stack: PreprocessorFrame[],
  parentState: BranchState,
  expression: string,
): void {
  if (parentState === "disabled") {
    stack.push({ kind: "disabled-permanent" });
    return;
  }
  const cond = classifyCondition(expression);
  if (cond === "zero") {
    stack.push({ kind: "disabled-before-else", parentState });
  } else if (cond === "one" && parentState === "definitely-true") {
    stack.push({ kind: "constant-true" });
  } else {
    stack.push({ kind: "unknown-branch" });
  }
}

function transitionElifFrame(
  top: PreprocessorFrame,
  expression: string,
): PreprocessorFrame {
  if (top.kind !== "disabled-before-else") {
    return { kind: "disabled-permanent" };
  }
  const cond = classifyCondition(expression);
  if (cond === "zero") return top;
  return cond === "one" && top.parentState === "definitely-true"
    ? { kind: "constant-true" }
    : { kind: "unknown-branch" };
}

function transitionElseFrame(top: PreprocessorFrame): PreprocessorFrame {
  if (top.kind !== "disabled-before-else") {
    return { kind: "disabled-permanent" };
  }
  return top.parentState === "definitely-true"
    ? { kind: "constant-true" }
    : { kind: "unknown-branch" };
}

function applyPreprocessorDirective(
  stack: PreprocessorFrame[],
  kind: string,
  expression: string,
): boolean {
  const parentState = frameBranchState(stack[stack.length - 1]);
  switch (kind) {
    case "if":
      pushIfFrame(stack, parentState, expression);
      return true;
    case "ifdef":
    case "ifndef":
      stack.push(
        parentState === "disabled"
          ? { kind: "disabled-permanent" }
          : { kind: "unknown-branch" },
      );
      return true;
    case "elif": {
      const top = stack.pop();
      if (top === undefined) return false;
      stack.push(transitionElifFrame(top, expression));
      return true;
    }
    case "else": {
      const top = stack.pop();
      if (top === undefined) return false;
      stack.push(transitionElseFrame(top));
      return true;
    }
    case "endif":
      return stack.pop() !== undefined;
    default:
      return false;
  }
}

type PreprocessorScan =
  | { readonly ok: false }
  | {
      readonly ok: true;
      readonly definitelyActive: string;
      readonly possiblyActive: string;
    };

function partitionPreprocessorBlocks(code: string): PreprocessorScan {
  const stack: PreprocessorFrame[] = [];
  const definitelyActiveLines: string[] = [];
  const possiblyActiveLines: string[] = [];
  for (const line of code.split("\n")) {
    const directive =
      /^\s*(?:#|%:)\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$/.exec(line);
    if (directive?.[1] !== undefined) {
      if (!applyPreprocessorDirective(stack, directive[1], directive[2] ?? ""))
        return { ok: false };
      continue;
    }
    const state = frameBranchState(stack[stack.length - 1]);
    if (state === "definitely-true") definitelyActiveLines.push(line);
    if (state !== "disabled") possiblyActiveLines.push(line);
  }
  if (stack.length !== 0) return { ok: false };
  return {
    ok: true,
    definitelyActive: definitelyActiveLines.join("\n"),
    possiblyActive: possiblyActiveLines.join("\n"),
  };
}

export function checkSecretZeroization(
  source: string,
  buffer = "secret_buffer",
): boolean {
  const singleSpace = scanCSource(source).withoutStringsSingleSpace;
  const scanned = partitionPreprocessorBlocks(joinCLineSplices(singleSpace));
  if (!scanned.ok) return false;
  const exactAnnexKPattern =
    /^[ \t]*(?:#|%:)[ \t]*define[ \t]+__STDC_WANT_LIB_EXT1__[ \t]+1[ \t\r]*$/m;
  const allAnnexKDefines =
    scanned.possiblyActive.match(
      /^[ \t]*(?:#|%:)[ \t]*define[ \t]+__STDC_WANT_LIB_EXT1__\b.*$/gm,
    ) ?? [];
  const hasAnnexKDefine =
    exactAnnexKPattern.test(scanned.definitelyActive) &&
    allAnnexKDefines.every((line) => exactAnnexKPattern.test(line));
  const hasAnnexKUndef =
    /^[ \t]*(?:#|%:)[ \t]*undef[ \t]+__STDC_WANT_LIB_EXT1__\b/m.test(
      scanned.possiblyActive,
    );
  const size = `sizeof\\s*\\(\\s*${buffer}\\s*\\)`;
  const wipe = `\\bmemset_s\\s*\\(\\s*&?\\s*${buffer}\\s*,\\s*${size}\\s*,\\s*0\\s*,\\s*${size}\\s*\\)`;
  const hasSecretBufferWipe = new RegExp(wipe).test(scanned.definitelyActive);
  return hasAnnexKDefine && !hasAnnexKUndef && hasSecretBufferWipe;
}

export function extractCComments(source: string): NativeComment[] {
  return scanCSource(source).comments;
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

function isPendingReturnTypeLine(trimmed: string): boolean {
  if (trimmed.startsWith("typedef") || trimmed.startsWith("#")) return false;
  return /^[A-Za-z_][A-Za-z0-9_*\s]*$/.test(trimmed);
}

function extractHeaderLineDeclarations(
  line: string,
  lineNumber: number,
  depth: number,
  pendingTypePrefix: boolean,
  path: string,
  declarations: PublicDeclaration[],
  seen: Set<string>,
): boolean {
  const trimmed = line.trim();
  if (trimmed === "") return pendingTypePrefix;
  const defineMatch = /^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed);
  if (defineMatch?.[1] !== undefined) {
    pushDeclaration(declarations, seen, path, lineNumber, defineMatch[1]);
    return false;
  }
  if (trimmed.startsWith("#")) return false;
  if (depth !== 0) return false;
  const typedefClose = /^\}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;/.exec(trimmed);
  if (typedefClose?.[1] !== undefined) {
    pushDeclaration(declarations, seen, path, lineNumber, typedefClose[1]);
    return false;
  }
  const typedefSimple =
    /^typedef\s+[^;{]+\s+\**([A-Za-z_][A-Za-z0-9_]*)\s*;/.exec(trimmed);
  if (typedefSimple?.[1] !== undefined) {
    pushDeclaration(declarations, seen, path, lineNumber, typedefSimple[1]);
    return false;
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
    return false;
  }
  if (pendingTypePrefix && !trimmed.startsWith("typedef")) {
    const continuedFn = /^\**\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(trimmed);
    if (continuedFn?.[1] !== undefined) {
      pushDeclaration(declarations, seen, path, lineNumber, continuedFn[1]);
      return false;
    }
  }
  return isPendingReturnTypeLine(trimmed);
}

export function extractCHeaderDeclarations(
  path: string,
  source: string,
): PublicDeclaration[] {
  const cleaned = scanCSource(source).stripped;
  const declarations: PublicDeclaration[] = [];
  const seen = new Set<string>();
  let depth = 0;
  let pendingTypePrefix = false;
  for (const [index, line] of cleaned.split("\n").entries()) {
    const closingFirst = line.trim().startsWith("}");
    const openCount = (line.match(/\{/g) ?? []).length;
    const closeCount = (line.match(/\}/g) ?? []).length;
    const effectiveDepth = closingFirst
      ? Math.max(0, depth - closeCount)
      : depth;
    pendingTypePrefix = extractHeaderLineDeclarations(
      line,
      index + 1,
      effectiveDepth,
      pendingTypePrefix,
      path,
      declarations,
      seen,
    );
    depth = Math.max(0, depth + openCount - closeCount);
    if (depth > 0) pendingTypePrefix = false;
  }
  return declarations;
}
