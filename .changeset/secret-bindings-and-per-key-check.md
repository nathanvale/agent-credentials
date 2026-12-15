---
"agent-credentials": minor
---

Extended Access rules and Service rules to hold 1 to 8 ordered Secret bindings (`env-only` or `stdin-and-env`, dropping the retired single `reference`/`delivery` shape), made `rules` and `serviceRules` optional, enforced cross-section Secret label uniqueness and the 28-character Service label limit, and added tagged structural policy parse failures. Secret reads now run sequentially, stop at the first failure before starting any child, enforce a 30-second total read limit for Service rules, zero buffers on `discard()`, and report exact 1-based positions and deliveries without printing 1Password IDs or secret values. Keychain pipe limits now match each command and are pinned directly to `KEYCHAIN_PIPE_*_LIMIT` constants, and `credentials check --label <label>` prints one readiness line per key plus a summary (`all N keys readable` or `M of N`).
