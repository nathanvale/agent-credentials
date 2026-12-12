# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Before exploring, read these

- **`GLOSSARY.md`** at the repo root. `GLOSSARY-MAP.md` points at it, and will point at one `GLOSSARY.md` per context if the glossary splits.
- **Decision records in `docs/`**: the dated files such as `docs/2026-12-10-native-launcher.md` (ADR 0003). Read the ones that touch the area you're about to work in.

If any of these files don't exist, **proceed silently**. Don't flag their absence; don't suggest creating them upfront. The `/domain-modeling` skill creates them lazily when terms or decisions actually get resolved.

## File structure

Single-context repo:

```text
/
├── GLOSSARY-MAP.md      → GLOSSARY.md
├── GLOSSARY.md
├── docs/
│   ├── 2026-12-09-credential-broker.md
│   ├── 2026-12-09-root-trust-anchor.md
│   └── 2026-12-10-native-launcher.md
└── src/
```

## Use the glossary's vocabulary

When your output names a domain concept (in an issue title, a refactor proposal, a hypothesis, a test name), use the term as defined in `GLOSSARY.md`. Don't drift to synonyms the glossary explicitly avoids.

If the concept you need isn't in the glossary yet, that's a signal: either you're inventing language the project doesn't use (reconsider) or there's a real gap (note it for `/domain-modeling`).

## Flag decision conflicts

If your output contradicts an existing decision record, surface it explicitly rather than silently overriding:

> _Contradicts ADR 0003 (native launcher), but worth reopening because…_
