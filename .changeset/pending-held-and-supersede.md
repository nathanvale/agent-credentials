---
"agent-credentials": patch
---

Map kernel `busy` transaction refusals to `DOMAIN_CREDENTIALS_HELD`, bound concurrent `state.history()` reads in `credentials pending` to 8 workers, and add full Spec Check 8 contract tests covering live `_HELD`, `SIGKILL` supersede, and `_UNRESOLVED` recovery.
