import { readdirSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { platformForms } from "./platform-rules.mjs";
import { withRuleDocs } from "./rule-docs.mjs";
const localeNames = new Set(["localeCompare", "Collator"]);
const folding = new Set(["TemplateLiteral", "BinaryExpression"]);
const comma = { type: "Literal", value: "," };
const plainMarkers = ["Platform", "Interface"];
const safetyMarker = "SAFETY";
const commentMarker = new RegExp(`^(?:${plainMarkers.join("|")}):`);
const safetyJustification = new RegExp(`^${safetyMarker}:\\s*\\S`);
const acceptedDecision = /accepted decisions?\b/i;
const decisionId = String.raw`\b[A-Z][A-Z0-9]*-?\d+[a-z]?\b`;
const rulingDate = String.raw`\b\d{1,2}\s+(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}\b`;
const decisionCitation = new RegExp(
  String.raw`[Aa]ccepted\s+decisions?\s+(?:${decisionId}|\([^)]*?(?:${decisionId}|${rulingDate}|\bquestion\s+\d+\b))`,
);
const directives = [
  [/^@ts-check$/, /^/],
  [/^@ts-(?:expect-error|ignore|nocheck)/, /^@ts-[\w-]+(?![\w-]).*\p{L}/u],
  [/^fallow-ignore(?:-next-line|-file)?(?![\w-])/, /\s-{2,}\s.*\p{L}/u],
  [/^biome-ignore(?:-all)?\s+format:/, /:.*\p{L}/u],
];
const candidate =
  /^[\s/*]*(?:(@ts-|(?:biome|fallow)-ignore)|(?:eslint(?:-enable|-disable(?:(?:-next)?-line)?)?|exported|globals?)(?:\s|$))/m;
const refusals = {
  comment: {
    problem: "A comment reads as permission, and the next agent builds on it.",
    repair: "",
  },
  reason: {
    problem:
      "Without its exact form, its own line and a reason in words, nobody can tell whether this directive holds.",
    repair:
      "give the reason after the directive, alone on its line (fallow-ignore-next-line kind -- reason, @ts-expect-error reason, biome-ignore format: reason; Biome's linter is off here, so delete biome-ignore lint) or fix what it suppresses and ",
  },
  eslint: {
    problem:
      "ESLint inline configuration is off here, so this changes nothing.",
    repair:
      "delete it and fix what ESLint reports; for anything else it says, ",
  },
  platform: {
    problem:
      "This Platform: comment names no platform or tool to check it against.",
    repair:
      "name the platform or tool the fact belongs to (for example Bun, git, macOS, Linux, POSIX, TypeScript or a JavaScript built-in such as Map); if the fact is about this repository's own code, ",
  },
  decision: {
    problem: "This comment names an accepted decision but cites none.",
    repair:
      "cite the decision by its id or ruling date right after the words (accepted decision N4a, or Accepted decision (repository owner, 19 November 2026, 12:08 AEDT), or Accepted decision (Command Contract 3 question 4)); if no ruling exists, ",
  },
};
const castOwners = new Set([
  "ExpressionStatement",
  "PropertyDefinition",
  "ReturnStatement",
  "ThrowStatement",
  "VariableDeclaration",
]);

function constantText(context, node, depth = 0) {
  if (!node || depth > 8) return undefined;
  return folders[node.type]?.(context, node, depth + 1);
}

function foldAll(context, nodes, depth) {
  const parts = nodes.map((node) => constantText(context, node, depth));
  return parts.includes(undefined) ? undefined : parts;
}

const folders = {
  Literal: (context, node) => staticString(node),
  TemplateLiteral(context, node, depth) {
    const parts = foldAll(context, node.expressions, depth);
    return parts
      ?.map((part, index) => node.quasis[index].value.cooked + part)
      .concat(node.quasis.at(-1).value.cooked)
      .join("");
  },
  BinaryExpression(context, node, depth) {
    if (node.operator !== "+") return undefined;
    return foldAll(context, [node.left, node.right], depth)?.join("");
  },
  CallExpression(context, { callee, arguments: args }, depth) {
    const list = callee.property?.name === "join" ? callee.object : undefined;
    if (list?.type !== "ArrayExpression") return undefined;
    const parts = foldAll(
      context,
      [...args, comma].concat(list.elements),
      depth,
    );
    return parts?.slice(args.length + 1).join(parts[0]);
  },
  Identifier(context, node, depth) {
    const definition = lookup(context, node)?.defs[0];
    const simple =
      definition?.parent?.kind === "const" &&
      definition.node.id === definition.name;
    return simple
      ? constantText(context, definition.node.init, depth)
      : undefined;
  },
};

function outermost(context, node) {
  return (
    !folding.has(node.parent?.type) ||
    constantText(context, node.parent) === undefined
  );
}
const testFolderOwner = "/tests/support/test-folder.ts";
const folderCalls = new Set(["tmpdir", "mkdtemp", "mkdtempSync"]);
const timerPromises = new Set(["node:timers/promises", "timers/promises"]);
const bunSleeps = new Set(["sleep", "sleepSync"]);
const typeWrappers = new Set([
  "TSAsExpression",
  "TSSatisfiesExpression",
  "TSNonNullExpression",
  "TSTypeAssertion",
  "TSInstantiationExpression",
]);
const bare = (node) =>
  typeWrappers.has(node?.type) ? bare(node.expression) : node;
export const bareParent = (node) => {
  let current = node;
  while (current.parent && typeWrappers.has(current.parent.type))
    current = current.parent;
  return current;
};
const isUndefined = (node) =>
  (node.type === "Identifier" && node.name === "undefined") ||
  (node.type === "UnaryExpression" && node.operator === "void");
const isFunction = (node) =>
  node?.type === "ArrowFunctionExpression" ||
  node?.type === "FunctionExpression";
const onlyCall = ({ body }) => {
  const expression =
    body.type === "BlockStatement"
      ? body.body.length === 1 && body.body[0].expression
      : body;
  return expression?.type === "CallExpression" ? expression : undefined;
};
const globalModules = new Map([
  ["globalThis", { module: "global" }],
  ["Bun", { module: "bun" }],
  ["process", { module: "process" }],
]);
const staticString = (node) => {
  if (!node) return undefined;
  if (node.type === "Literal")
    return typeof node.value === "string" ? node.value : undefined;
  return node.type === "TemplateLiteral" && node.expressions.length === 0
    ? node.quasis[0].value.cooked
    : undefined;
};
const propertyName = (node) =>
  node.computed ? staticString(node.property) : node.property.name;
const patternPropertyName = (property) =>
  property.computed
    ? staticString(property.key)
    : (staticString(property.key) ?? property.key.name);
const lookup = (context, node) => {
  for (
    let scope = context.sourceCode.getScope(node);
    scope;
    scope = scope.upper
  )
    if (scope.set.has(node.name)) return scope.set.get(node.name);
};
export const scopeEntry = lookup;
const moduleObject = (source) => {
  const specifier = staticString(source);
  return specifier === undefined
    ? undefined
    : { module: specifier.replace(/^node:/, "") };
};
const unboundGlobal = (name) =>
  globalModules.get(name) ?? { module: "global", name };
const memberOf = (base, name) => {
  if (!base?.module || base.name !== undefined) return { name };
  return base.module === "global"
    ? unboundGlobal(name)
    : { module: base.module, name };
};
const isOwnedProperty = (parent, node) =>
  parent?.type === "Property" &&
  (parent.value === node || parent.value?.left === node);
const nextPatternParent = (node) => {
  const parent = node.parent;
  if (parent?.type === "ObjectPattern") return parent;
  return parent?.type === "AssignmentPattern" && parent.left === node
    ? parent
    : undefined;
};
const stepPattern = (current, keys) => {
  if (!isOwnedProperty(current.parent, current))
    return { next: nextPatternParent(current), failed: false };
  const key = patternPropertyName(current.parent);
  if (key === undefined) return { next: undefined, failed: true };
  keys.push(key);
  return { next: current.parent.parent, failed: false };
};
const patternKeys = (declarator, identifier) => {
  const keys = [];
  let current = identifier;
  while (current && current !== declarator) {
    const step = stepPattern(current, keys);
    if (step.failed) return undefined;
    current = step.next;
  }
  return keys.length > 0 ? keys.reverse() : undefined;
};
export const importedName = (specifier) =>
  specifier.type === "ImportSpecifier"
    ? (specifier.imported.name ?? specifier.imported.value)
    : undefined;
const definitionTracers = {
  ImportBinding: (def) => ({
    ...moduleObject(def.parent.source),
    name: importedName(def.node),
  }),
  Variable: (def, node, next) => {
    const { id, init } = def.node;
    if (id === def.name) return next(init) ?? { name: node.name };
    const keys = patternKeys(def.node, def.name);
    if (!keys) return { name: node.name };
    return keys.reduce(memberOf, next(init));
  },
};
const traceIdentifier = (node, next, context) => {
  const def = lookup(context, node)?.defs[0];
  if (!def) return unboundGlobal(node.name);
  return definitionTracers[def.type]?.(def, node, next) ?? { name: node.name };
};
const tracers = {
  Identifier: traceIdentifier,
  MemberExpression: (node, next) => {
    const name = propertyName(node);
    return typeof name === "string"
      ? memberOf(next(node.object), name)
      : undefined;
  },
  CallExpression: ({ callee, arguments: args }, _next, context) =>
    callee.name === "require" && !lookup(context, callee)?.defs.length
      ? moduleObject(args[0])
      : undefined,
  ImportExpression: (node) => moduleObject(node.source),
  AwaitExpression: (node, next) => next(node.argument),
  ChainExpression: (node, next) => next(node.expression),
  SequenceExpression: (node, next) => next(node.expressions.at(-1)),
};
export const origin = (context, node, depth = 0) => {
  const inner = bare(node);
  return inner && depth < 8
    ? tracers[inner.type]?.(
        inner,
        (next) => origin(context, next, depth + 1),
        context,
      )
    : undefined;
};
const isTimer = (traced, name) =>
  traced?.name === name &&
  (traced.module === "global" || traced.module === "timers");
const executorResolve = (context, node) =>
  context.sourceCode
    .getAncestors(node)
    .findLast(
      (ancestor) =>
        isFunction(ancestor) &&
        ancestor.parent.type === "NewExpression" &&
        ancestor.parent.callee.name === "Promise" &&
        ancestor.parent.arguments[0] === ancestor,
    )?.params[0]?.name;
const noValue = (values) =>
  values.length === 0 || (values.length === 1 && isUndefined(bare(values[0])));
const resolves = ([wrapped, , ...values], resolve) => {
  const callback = bare(wrapped);
  if (callback?.type === "Identifier")
    return callback.name === resolve && noValue(values);
  const call = isFunction(callback) ? onlyCall(callback) : undefined;
  return call?.callee.name === resolve && noValue(call.arguments);
};
const delays = (context, node) => {
  const resolve = executorResolve(context, node);
  return resolve !== undefined && resolves(node.arguments, resolve);
};
const namesNothing = (wrapped) => {
  const node = bare(wrapped);
  return (
    isUndefined(node) ||
    staticString(node) === "" ||
    (node.regex !== undefined &&
      new RegExp(node.regex.pattern, node.regex.flags).test("\0"))
  );
};

function commentBlocks(source) {
  const blocks = [];
  for (const comment of source.getAllComments()) {
    const block = blocks.at(-1);
    const last = block?.at(-1);
    if (
      last?.type === "Line" &&
      comment.type === "Line" &&
      comment.loc.start.line === last.loc.end.line + 1
    )
      block.push(comment);
    else blocks.push([comment]);
  }
  return blocks;
}

function isConstAssertion(node) {
  return (
    node.typeAnnotation.type === "TSTypeReference" &&
    node.typeAnnotation.typeName.type === "Identifier" &&
    node.typeAnnotation.typeName.name === "const"
  );
}

function commentAbove(source, node) {
  const comment = source.getCommentsBefore(node).at(-1);
  return comment?.loc.end.line === node.loc.start.line - 1
    ? comment
    : undefined;
}

function castPlacements(source, assertion) {
  const placements = [];
  let node = assertion;
  while (node.parent) {
    placements.push(commentAbove(source, node));
    if (castOwners.has(node.type)) {
      if (
        node.parent.type === "ExportNamedDeclaration" &&
        node.parent.declaration === node
      )
        placements.push(commentAbove(source, node.parent));
      break;
    }
    if (node.parent.type === "Program") break;
    node = node.parent;
  }
  return placements;
}

function directiveKind(source, comment) {
  const match = candidate.exec(comment.value);
  if (!match?.[1]) return match ? "eslint" : "text";
  const text = comment.value.trimStart();
  const found = directives.find(([form]) => form.test(text));
  return source.lines[comment.loc.start.line - 1].trim() ===
    source.getText(comment).trim() && found?.[1].test(text)
    ? "admitted"
    : "reason";
}

function refusalOf(source, block, placed) {
  const kinds = block.map((comment) => directiveKind(source, comment));
  if (kinds.every((kind) => kind === "text"))
    return labelRefusal(source, block, placed);
  if (kinds.every((kind) => kind === "admitted")) return undefined;
  return refusals[kinds.includes("eslint") ? "eslint" : "reason"];
}

function opensAbove(source, block, placed) {
  const { start } = block[0].loc;
  return (
    source.lines[start.line - 1].slice(0, start.column).trim() === "" &&
    placed.has(block.at(-1))
  );
}

function labelRefusal(source, block, placed) {
  const lines = block.map((comment) => comment.value.trim());
  const [first] = lines;
  const text = lines.join(" ");
  const platform = first.startsWith("Platform:");
  if (
    (commentMarker.test(first) &&
      (!platform || platformForms.some((form) => form.test(text)))) ||
    decisionCitation.test(text) ||
    (safetyJustification.test(first) && opensAbove(source, block, placed))
  )
    return undefined;
  if (platform) return refusals.platform;
  return acceptedDecision.test(text) ? refusals.decision : refusals.comment;
}

export default {
  rules: withRuleDocs({
    "no-comments": {
      meta: {
        type: "problem",
        schema: [],
        messages: {
          comment:
            "{{problem}} A comment stays only when it opens with Platform: and names the platform or tool it is about, opens with Interface: (a public contract the types cannot state), cites an accepted decision by its id or ruling date, is a TypeScript, Biome format or Fallow directive alone on its line with a reason in words, or opens with SAFETY: and a justification on its own lines directly above the statement that holds a type cast (as T, not as const). Repair: {{repair}}say this in code (a clearer name, a type, a test title, or a lint rule whose message states the constraint), then delete the comment.",
        },
      },
      create(context) {
        const source = context.sourceCode;
        const placed = new Set();
        const collect = (node) => {
          if (!isConstAssertion(node))
            for (const comment of castPlacements(source, node))
              placed.add(comment);
        };
        return {
          TSAsExpression: collect,
          TSTypeAssertion: collect,
          "Program:exit"() {
            for (const block of commentBlocks(source)) {
              const refusal = refusalOf(source, block, placed);
              if (!refusal) continue;
              context.report({
                loc: { start: block[0].loc.start, end: block.at(-1).loc.end },
                messageId: "comment",
                data: refusal,
              });
            }
          },
        };
      },
    },
    "no-locale-compare": {
      meta: {
        type: "problem",
        schema: [],
        messages: {
          locale:
            "localeCompare and Intl.Collator tie distinct keys and follow the runtime collation. Repair: (a, b) => (a < b ? -1 : a > b ? 1 : 0)",
        },
      },
      create(context) {
        const report = (node, name) => {
          if (localeNames.has(name))
            context.report({ node, messageId: "locale" });
        };
        const constant = (node) => {
          if (outermost(context, node))
            report(node, constantText(context, node));
        };
        return {
          "MemberExpression[computed=false]"(node) {
            report(node.property, node.property.name);
          },
          "ObjectPattern > Property[computed=false]"(node) {
            report(node.key, node.key.name);
          },
          Literal: constant,
          TemplateLiteral: constant,
          "BinaryExpression[operator='+']": constant,
          "CallExpression[callee.property.name='join']": constant,
        };
      },
    },
    "require-to-throw-message": {
      meta: {
        type: "problem",
        schema: [],
        messages: {
          bare: 'A bare {{name}}() passes whatever is thrown. Repair: pass the message or the cause that the test\'s name gives, as in .toThrow("Duplicate command identity.").',
          empty:
            '{{name}}({{argument}}) names no message, so it passes whatever is thrown. Repair: pass the message or the cause that the test\'s name gives, as in .toThrow("Duplicate command identity.").',
        },
      },
      create(context) {
        return {
          "CallExpression > MemberExpression.callee"(node) {
            const name = propertyName(node);
            if (
              !/^toThrow(?:Error)?$/.test(name) ||
              (node.object.type === "MemberExpression" &&
                propertyName(node.object) === "not")
            )
              return;
            const [argument] = node.parent.arguments;
            if (argument && !namesNothing(argument)) return;
            context.report({
              node: node.property,
              messageId: argument ? "empty" : "bare",
              data: {
                name,
                argument: argument && context.sourceCode.getText(argument),
              },
            });
          },
        };
      },
    },
    "tests-use-test-folder": {
      meta: {
        type: "problem",
        schema: [],
        messages: {
          folder:
            "{{name}}() ignores STATE_TEST_DIR, so a run on a chosen filesystem misses this folder. Repair: make the test folder with testFolder(prefix) from tests/support/test-folder.ts.",
        },
      },
      create(context) {
        if (context.filename.replaceAll("\\", "/").endsWith(testFolderOwner))
          return {};
        return {
          CallExpression({ callee }) {
            const name = origin(context, callee)?.name;
            if (folderCalls.has(name))
              context.report({
                node:
                  callee.type === "MemberExpression" ? callee.property : callee,
                messageId: "folder",
                data: { name },
              });
          },
        };
      },
    },
    "tests-no-sleep": {
      meta: {
        type: "problem",
        schema: [],
        messages: {
          sleep:
            "{{what}} waits on wall time, so the test passes on a fast machine and fails on a loaded one. Repair: wait on the event the test is about (a ready file, a ledger line, a barrier or the process exit). To bound a wait, race the event against a setTimeout that rejects or aborts.",
        },
      },
      create(context) {
        const report = (node, what) =>
          context.report({ node, messageId: "sleep", data: { what } });
        return {
          "MemberExpression, CallExpression > Identifier.callee"(node) {
            const traced = origin(context, node);
            if (traced?.module === "bun" && bunSleeps.has(traced.name))
              report(node, `Bun.${traced.name}`);
          },
          "ImportSpecifier[imported.name='setTimeout']"(node) {
            if (timerPromises.has(node.parent.source.value))
              report(node, "The node:timers/promises setTimeout");
          },
          "ImportDefaultSpecifier, ImportNamespaceSpecifier"(node) {
            if (timerPromises.has(node.parent.source.value))
              report(node, "The node:timers/promises module");
          },
          "ImportExpression, CallExpression[callee.name='require']"(node) {
            if (origin(context, node)?.module === "timers/promises")
              report(node, "The node:timers/promises module");
          },
          CallExpression(node) {
            if (
              isTimer(origin(context, node.callee), "setTimeout") &&
              delays(context, node)
            )
              report(node, "A promise that setTimeout only resolves");
          },
        };
      },
    },
    "no-loose-source-with-subjects": {
      meta: {
        type: "problem",
        schema: [
          {
            type: "object",
            properties: {
              exemptFiles: {
                type: "array",
                items: { type: "string" },
              },
            },
            additionalProperties: false,
          },
        ],
        messages: {
          looseSource:
            "Source file {{name}} sits loose in src/ alongside subject folders. Repair: move it into a subject folder (src/<subject>/) or src/shared/; only {{exempt}} stay at src/ root once subject folders exist.",
        },
      },
      create(context) {
        const file = context.filename;
        if (file === "<input>" || file === "<text>") return {};
        const folder = dirname(file);
        if (resolve(folder) !== resolve(context.cwd, "src")) return {};
        const name = basename(file);
        const exemptList = context.options[0]?.exemptFiles ?? [
          "cli.ts",
          "commands.ts",
        ];
        if (new Set(exemptList).has(name)) return {};
        const hasSubjectFolder = readdirSync(folder, {
          withFileTypes: true,
        }).some((entry) => entry.isDirectory() && !entry.name.startsWith("."));
        if (!hasSubjectFolder) return {};
        const exempt = formatExemptFiles(exemptList);
        return {
          Program(node) {
            context.report({
              node,
              messageId: "looseSource",
              data: { name, exempt },
            });
          },
        };
      },
    },
  }),
};

function formatExemptFiles(files) {
  const paths = files.map((entry) => `src/${entry}`);
  if (paths.length === 0) return "no files";
  if (paths.length === 1) return paths[0];
  return `${paths.slice(0, -1).join(", ")} and ${paths.at(-1)}`;
}
