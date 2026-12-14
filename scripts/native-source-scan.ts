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

function blankLines(lines: number): string {
  return lines > 0 ? "\n".repeat(lines) : " ";
}

function scanCSource(source: string): {
  readonly comments: NativeComment[];
  readonly stripped: string;
  readonly withoutStrings: string;
} {
  const comments: NativeComment[] = [];
  const output: string[] = [];
  const withoutStrings: string[] = [];
  let index = 0;
  let line = 1;
  while (index < source.length) {
    const ch = source[index];
    if (ch === "\n") {
      output.push("\n");
      withoutStrings.push("\n");
      line += 1;
      index += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const skipped = skipQuotedLiteral(source, index, ch);
      output.push(source.slice(index, skipped.nextIndex));
      withoutStrings.push(blankLines(skipped.lines));
      index = skipped.nextIndex;
      line += skipped.lines;
      continue;
    }
    const comment = ch === "/" ? scanCommentAtSlash(source, index) : undefined;
    if (comment !== undefined) {
      comments.push({ line, body: comment.body });
      output.push("\n".repeat(comment.lines));
      withoutStrings.push(blankLines(comment.lines));
      index = comment.nextIndex;
      line += comment.lines;
      continue;
    }
    output.push(ch ?? "");
    withoutStrings.push(ch ?? "");
    index += 1;
  }
  return {
    comments,
    stripped: output.join(""),
    withoutStrings: withoutStrings.join(""),
  };
}

type PreprocessorFrame =
  | { readonly kind: "constant-true" }
  | { readonly kind: "unknown-branch" }
  | { readonly kind: "disabled-before-else"; readonly parentActive: boolean }
  | { readonly kind: "disabled-permanent" };

function joinCLineSplices(source: string): string {
  return source.replace(/\\\r?\n/g, "");
}

function isPreprocessorZeroCondition(expression: string): boolean {
  return /^\s*\(*\s*(?:0|0[xX]0+)[uUlL]*\s*\)*\s*$/.test(expression);
}

function isPreprocessorOneCondition(expression: string): boolean {
  return /^\s*\(*\s*(?:1|0[xX]0*1)[uUlL]*\s*\)*\s*$/.test(expression);
}

function isPreprocessorFrameActive(
  frame: PreprocessorFrame | undefined,
): boolean {
  if (frame === undefined) return true;
  switch (frame.kind) {
    case "constant-true":
    case "unknown-branch":
      return true;
    case "disabled-before-else":
    case "disabled-permanent":
      return false;
    default: {
      const unhandled: never = frame;
      return unhandled;
    }
  }
}

function pushIfFrame(
  stack: PreprocessorFrame[],
  parentActive: boolean,
  expression: string,
): void {
  if (!parentActive) {
    stack.push({ kind: "disabled-permanent" });
    return;
  }
  if (isPreprocessorZeroCondition(expression)) {
    stack.push({ kind: "disabled-before-else", parentActive: true });
    return;
  }
  if (isPreprocessorOneCondition(expression)) {
    stack.push({ kind: "constant-true" });
    return;
  }
  stack.push({ kind: "unknown-branch" });
}

function transitionElifFrame(
  top: PreprocessorFrame,
  expression: string,
): PreprocessorFrame {
  switch (top.kind) {
    case "constant-true":
    case "disabled-permanent":
      return { kind: "disabled-permanent" };
    case "unknown-branch":
      return isPreprocessorZeroCondition(expression)
        ? { kind: "disabled-before-else", parentActive: true }
        : { kind: "unknown-branch" };
    case "disabled-before-else":
      if (!top.parentActive || isPreprocessorZeroCondition(expression)) {
        return top;
      }
      return isPreprocessorOneCondition(expression)
        ? { kind: "constant-true" }
        : { kind: "unknown-branch" };
    default: {
      const unhandled: never = top;
      return unhandled;
    }
  }
}

function transitionElseFrame(top: PreprocessorFrame): PreprocessorFrame {
  switch (top.kind) {
    case "constant-true":
    case "disabled-permanent":
      return { kind: "disabled-permanent" };
    case "unknown-branch":
      return { kind: "unknown-branch" };
    case "disabled-before-else":
      return top.parentActive
        ? { kind: "constant-true" }
        : { kind: "disabled-permanent" };
    default: {
      const unhandled: never = top;
      return unhandled;
    }
  }
}

function applyPreprocessorDirective(
  stack: PreprocessorFrame[],
  kind: string,
  expression: string,
): void {
  const parentActive = isPreprocessorFrameActive(stack[stack.length - 1]);
  switch (kind) {
    case "if":
      pushIfFrame(stack, parentActive, expression);
      return;
    case "ifdef":
    case "ifndef":
      stack.push(
        parentActive
          ? { kind: "unknown-branch" }
          : { kind: "disabled-permanent" },
      );
      return;
    case "elif": {
      const top = stack.pop();
      if (top !== undefined) stack.push(transitionElifFrame(top, expression));
      return;
    }
    case "else": {
      const top = stack.pop();
      if (top !== undefined) stack.push(transitionElseFrame(top));
      return;
    }
    case "endif":
      stack.pop();
      return;
    default:
      return;
  }
}

function stripDisabledPreprocessorBlocks(code: string): string {
  const stack: PreprocessorFrame[] = [];
  const activeLines: string[] = [];
  for (const line of code.split("\n")) {
    const directive = /^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$/.exec(
      line,
    );
    if (directive?.[1] !== undefined) {
      applyPreprocessorDirective(stack, directive[1], directive[2] ?? "");
      continue;
    }
    if (isPreprocessorFrameActive(stack[stack.length - 1])) {
      activeLines.push(line);
    }
  }
  return activeLines.join("\n");
}

export function checkSecretZeroization(source: string): boolean {
  const withoutStrings = scanCSource(source).withoutStrings;
  const activeCode = stripDisabledPreprocessorBlocks(
    joinCLineSplices(withoutStrings),
  );
  const hasAnnexKDefine =
    /^[ \t]*#[ \t]*define[ \t]+__STDC_WANT_LIB_EXT1__[ \t]+1[ \t\r]*$/m.test(
      activeCode,
    );
  const hasSecretBufferWipe = /\bmemset_s\s*\(\s*(?:&\s*)?secret_buffer\b/.test(
    activeCode,
  );
  return hasAnnexKDefine && hasSecretBufferWipe;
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
