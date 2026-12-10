---
"agent-credentials": patch
---

Add the binary FD 3 Keychain pipe client, wire it into the Release build's Keychain adapter and Service-account adapter with per-run token deduplication and pre-spawn FD 3 close, and remove `/usr/bin/security -w` from the Service-account adapter.
