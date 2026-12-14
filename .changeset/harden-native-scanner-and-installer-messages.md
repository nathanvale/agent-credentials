---
"agent-credentials": patch
---

Harden `scripts/native-source-scan.ts` (ignore `#if 0`-disabled blocks, join C line splices, require exact Annex K value `1`, require active `memset_s(secret_buffer, ...)` wipes), reject masked or commented denial assertions in `tests/support/keychain-provisioner-fixtures.ts`, and align `scripts/host-installer.sh` cutover and out-dir messages with the actual checks.
