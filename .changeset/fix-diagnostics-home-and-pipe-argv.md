---
"agent-credentials": patch
---

Fix empty-environment `diagnosticsAddon` resolution so release runs launched with an empty environment resolve `HOME` from `host.userHome` (preserving `XDG_STATE_HOME` overrides), and tighten pre-subcommand argument parsing in `native/keychain-pipe-frame.c` and `src/builds/launch-shim.ts` to match `agent-cli-kernel` global switches.
