---
"agent-credentials": minor
---

Parse unencrypted OpenSSH Ed25519 private keys in memory with zeroed buffers and typed refusals, harden the Signing socket (explicit mutating-request refusal, injected idle clock with a policy-bounded wait after Host key binding, Stale socket sweep), report `credentials check --label` Readiness for SSH access rules with zero secret reads, and stop reading `--json` after `--` in the Launch shim and Release build refusal routes.
