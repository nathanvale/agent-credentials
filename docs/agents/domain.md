# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Before exploring, read these

- **`GLOSSARY-MAP.md`** at the repo root. It maps the core `GLOSSARY.md` and the context glossaries (`src/ssh/GLOSSARY.md`, `src/broker/GLOSSARY.md`, `src/web/GLOSSARY.md`). Read the root glossary plus each context glossary relevant to your work.
- **`docs/adr/`**: sequentially numbered decision records such as `docs/adr/0003-native-launcher.md` (ADR 0003). Read the ones that touch the area you're about to work in.

If any of these files don't exist, **proceed silently**. Don't flag their absence; don't suggest creating them upfront. The `/domain-modeling` skill creates them lazily when terms or decisions actually get resolved.

## File structure

Multi-context glossary map with repo-wide ADRs:

```text
/
├── GLOSSARY-MAP.md
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-root-trust-anchor.md
│   ├── 0002-credential-broker.md
│   ├── 0003-native-launcher.md
│   ├── 0004-release-archive.md
│   └── 0005-web-session-handoff.md
└── src/
    ├── broker/GLOSSARY.md
    ├── ssh/GLOSSARY.md
    └── web/GLOSSARY.md
```

## Use the glossary's vocabulary

When your output names a domain concept (in an issue title, a refactor proposal, a hypothesis, a test name), use the term as defined in `GLOSSARY.md`. Don't drift to synonyms the glossary explicitly avoids.

If the concept you need isn't in the glossary yet, that's a signal: either you're inventing language the project doesn't use (reconsider) or there's a real gap (note it for `/domain-modeling`).

## Flag decision conflicts

If your output contradicts an existing decision record, surface it explicitly rather than silently overriding:

> _Contradicts ADR 0003 (native launcher), but worth reopening because…_
