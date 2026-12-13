# Repository commands

The kernel's skills are installed under `.agents/skills/` (and linked under `.claude/skills/`). Read the matching skill before working:

- Write commands on the agent-cli-kernel package: read `.agents/skills/agent-cli-kernel/SKILL.md`.
- Prove that a CLI built on agent-cli-kernel really works, the way a user meets it: read `.agents/skills/verify-cli/SKILL.md`.

Use the existing repository CLI at src/cli.ts. Add commands through src/commands.ts.
Keep domain implementation in separate files and preserve one public application CLI.

Before naming a file, folder or symbol, look in the glossary first ([glossary map](GLOSSARY-MAP.md)); if it has a word for this, use it.
Names check: bun run check:names --staged, or --against <base> for a pull request.

Check command: bun run check
PR check, before handing back or pushing: bun run check:pr (override the base with BASE=<commit>).
Every pull request that changes the package needs a changeset: run bunx changeset add (or --empty).
Smoke: bun run start --help
Source packet: https://github.com/nathanvale/agent-credentials/issues

<!-- BEGIN:agent-repo-template-check-routes -->

## Check routes

- The whole gate: `bun run check`. Types only: `bun check --no-script` (Bun's own type checker, agent-friendly output; without the flag Bun runs this repository's check script instead).
- Edit-time type errors for one file, before saving: TypeScript's language server, `tsc --lsp --stdio`, with pull diagnostics (`textDocument/diagnostic`); your harness's setup starts it; the template does not. Fallback: `bun check --no-script` or `bun run check`.
- What will my change rerun, with reasons, without running it: `bunx turbo query affected --tasks build test --exit-code`. Exit 1 means affected tasks were found, 0 means none, and 2 means an error.
- Where the packages and their tasks are: `bunx turbo ls --output=json`.
- Run only what my change affects: `bunx turbo run build test --affected`.
- Run everything and replay what is unchanged from the cache every worktree shares: `bun run check`.
- Quick loop (stops after 3 failures): `bun run test:quick`; full runs (`bun run check`, Hosted check) never bail.
- Test output: passing test bodies print nothing, not even their `console.log` (hooks still print); coverage goes to `.coverage/lcov.info`; the Hosted check uploads the JUnit report as `test-results` (`gh run download <run> -n test-results`).
- Apply safe lint fixes: `bunx eslint . --fix --fix-type layout,suggestion` (never `problem` fixes); preview with `--fix-dry-run -f json`.
- Did my change add code problems, weaken a test or add a suppression? `bunx fallow audit --format json --quiet --explain` (changed files only; `bun run check` runs the same audit against the merge base with `origin/main`, and the commit hook runs it on the staged tree).
- Before adding a file: `bunx fallow guard --format json --quiet <path>` names the architecture zone and rules that apply to it.
- Opening a pull request: run `bunx fallow decision-surface --base origin/main --format json --quiet` and write its questions in the Decision section of the body, headed "Decisions in this change".
- Fallow recorded hits live in `recorded-hits/`. `bun run check` fails when a fixed finding keeps its entry (repair: `bunx fallow baselines prune`), and the Hosted check fails a pull request that adds one.
- Why a package is installed: `bun why <package>`.
- Urgent patch inside the 3-day wait: `bun update <package> --minimum-release-age-excludes=<package>` (a plain `bun install` keeps the version `bun.lock` already records).

<!-- END:agent-repo-template-check-routes -->

<!-- BEGIN:agent-repo-template-naming-routes -->

## Naming routes

- While designing, run `domain-modeling`: it finds the terms and records them in `GLOSSARY.md`.
- To structure or audit the glossary (one preferred term per concept, synonyms on _Avoid_), run `taxonomy-design`.
- Name files, folders and symbols with glossary terms; `bun run check:names` enforces it.

<!-- END:agent-repo-template-naming-routes -->

<!-- BEGIN:turborepo-agent-rules -->

# This is NOT the Turborepo you know

Turborepo configuration, task behavior, and CLI commands can vary between installed versions and may differ from your training data. Resolve the `turbo` package from this file's directory or relevant workspace; in monorepos, it may not be visible from the repository root. For example, run `node -p "require.resolve('turbo/package.json')"` from a workspace that depends on `turbo`.

Read `docs/README.md` inside that installed package first, then read the relevant pages from its `docs/` directory before changing Turborepo configuration or commands. Heed deprecation notices. These bundled docs match the installed package version and are available without network access.

This block is written and re-added by `turbo` before repository-scoped commands when an AI agent is detected. In the Turborepo source repository, its template is defined in `crates/turborepo-cli/src/cli/agent_guidance.rs`. Removing the managed block while updates are enabled means a later qualifying invocation will add it again. Set `"agentGuidance": true` in the root `turbo.json` or `turbo.jsonc` to opt in; this does not remove an existing block. Keep the block committed with your work to avoid an uncommitted change on the next agent invocation.
<!-- END:turborepo-agent-rules -->

## Comments

Lint refuses a comment in code, so say it in a name, a type or a test title.
A comment that opens with `Platform:` or `Interface:` makes a claim that a reviewer checks. It is not a way to keep a comment.

The lint rule files in config/ are the template's. Change a lint rule in the template, not here.

## Agent skills

### Issue tracker

Issues and specs for this repo are tracked in GitHub Issues on `nathanvale/agent-credentials` via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the five canonical triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Multi-context glossary map (`GLOSSARY-MAP.md` linking `GLOSSARY.md` plus `src/{broker,ssh,web}/GLOSSARY.md`, with numbered ADRs in `docs/adr/`). See `docs/agents/domain.md`.
