---
"agent-credentials": minor
---

Added Linux Service rules parity for Spec 8 ticket 4:

- **Linux service Trust anchor.** Added `local-linux-service` Trust anchor support at `/etc/agent-credentials/service-anchor.json` storing the root policy path and `op` SHA-256 digest, strictly isolated from `broker-client`, while allowing non-root callers to read allowed Trust anchor and policy metadata without invoking the Credential broker.
- **Linux Service front.** Ported `native/native-launcher.c`, `native/service-front.c`, `native/root-chain.c`, and `native/launch-ledger.c` to Linux with `close_range` file descriptor closure, `initgroups`/`setgid`/`setuid` privilege drop verification, clean `PATH` and signal reset, FD 3 `launch-plan` hand-off, `explicit_bzero` zeroization, and `execve`.
- **systemd unit contract and rate-limit recovery.** Added `systemd` unit rendering and verification requiring `Restart=always`, `RestartSec=10`, `StartLimitIntervalSec=0`, and `LimitCORE=0` (with no `User=` or `Group=` override), plus `restartSystemdService` running `systemctl reset-failed` before `systemctl restart`.
- **Credential broker exclusion.** Excluded `service` commands from `brokerCredentialsCli` at build time and refused `service` invocations in `broker-client` mode with `DOMAIN_CREDENTIALS_SERVICE_BROKER_REFUSED` without contacting the broker socket.
- **Linux root CI.** Extended `linux-root.yml`, `service-launch-root.test.ts`, and `root-test-gate.test.ts` to run Linux native builds, T1 + T3 root launches, and pause-point secret-scan checks on Linux.
