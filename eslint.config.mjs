import "agent-gates/package.json" with { type: "json" };
import js from "@eslint/js";
import { kernelLint } from "agent-cli-kernel/lint";
import kernelRules from "agent-cli-kernel/lint-rules";
import tseslint from "typescript-eslint";
import antiSlop from "./config/anti-slop-rules.mjs";
import payloadRules from "./config/payload-rules.mjs";
import platformRules from "./config/platform-rules.mjs";
import templateRules from "./config/template-rules.mjs";

const bunBuiltInReaders = [
  "yaml",
  "js-yaml",
  "smol-toml",
  "@iarna/toml",
  "toml",
  "jsonc-parser",
  "json5",
  "strip-json-comments",
];
const bunBuiltInReaderMessage =
  "Use Bun's built-in reader: Bun.YAML, Bun.TOML or Bun.JSONC.";

const repository = {
  rules: {
    ...templateRules.rules,
    ...platformRules.rules,
    ...payloadRules.rules,
    ...kernelRules.rules,
  },
};

export default tseslint.config(
  {
    ignores: [
      "node_modules/**",
      "dist/**",
      "coverage/**",
      ".fallow/**",
      ".worktrees/**",
      ".review/**",
    ],
  },
  { linterOptions: { noInlineConfig: true } },
  ...kernelLint({
    rootDir: import.meta.dirname,
    srcDir: "src",
    testDirs: ["tests"],
    addons: ["state", "programs", "diagnostics"],
    plugin: repository,
    allowBunSecrets: ["src/adapters/keychain-adapter.ts", "src/builds/live.ts"],
  }),
  {
    files: ["scripts/**/*.ts"],
    extends: [
      js.configs.recommended,
      ...tseslint.configs.recommendedTypeChecked,
    ],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: { repository },
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/no-non-null-assertion": "error",
      "no-console": "error",
      "repository/no-locale-compare": "error",
      "repository/no-in-operator": "error",
    },
  },
  {
    files: ["**/*.{ts,mts,cts,mjs}"],
    plugins: { repository },
    rules: {
      "repository/no-comments": "error",
      "repository/no-host-path-literal": "error",
    },
  },
  {
    files: ["**/*.ts.txt"],
    languageOptions: { parser: tseslint.parser },
    plugins: { repository: repository },
    rules: { "repository/no-comments": "error" },
  },
  {
    files: ["src/*.{ts,mts,cts,tsx,js,mjs,cjs,jsx}"],
    plugins: { repository },
    rules: {
      "repository/no-loose-source-with-subjects": "error",
    },
  },
  {
    files: ["tests/**/*.{ts,mts,cts}", "**/*.test.{ts,mts,cts}"],
    plugins: { repository },
    rules: {
      "repository/no-locale-compare": "error",
      "repository/no-in-operator": "error",
      "repository/require-to-throw-message": "error",
      "repository/tests-use-test-folder": "error",
      "repository/tests-no-sleep": "error",
    },
  },
  {
    files: ["**/*.{mts,cts,tsx,jsx}"],
    languageOptions: { parser: tseslint.parser },
  },
  {
    files: ["**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}"],
    plugins: { "anti-slop": antiSlop },
    rules: {
      "anti-slop/no-chained-type-assertions": "error",
      "anti-slop/no-accumulating-spread": "error",
      "anti-slop/no-widen-then-assert": "error",
      "anti-slop/no-unknown-type-aliases": "error",
      "anti-slop/no-module-mocking": "error",
      "anti-slop/no-reduce-accumulator-copy": "error",
    },
  },
  {
    files: ["**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}"],
    plugins: { "@typescript-eslint": tseslint.plugin },
    rules: {
      "@typescript-eslint/no-restricted-imports": [
        "error",
        {
          paths: bunBuiltInReaders.map((name) => ({
            name,
            message: bunBuiltInReaderMessage,
          })),
          patterns: [
            {
              group: bunBuiltInReaders.map((name) => `${name}/*`),
              message: bunBuiltInReaderMessage,
            },
          ],
        },
      ],
    },
  },
  {
    files: ["**/*.{ts,mts,cts}"],
    plugins: { "@typescript-eslint": tseslint.plugin },
    rules: {
      "@typescript-eslint/no-unused-vars": [
        "error",
        { args: "all", argsIgnorePattern: "^_" },
      ],
    },
  },
);
