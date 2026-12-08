---
"agent-credentials": patch
---

Enforce five-sink secret redaction and leak-scan contracts, 2 s process-group `SIGTERM`-to-`SIGKILL` timeouts, and 15 s adapter stall bounds across `readSecret`, `checkScope`, and `checkReference`.
