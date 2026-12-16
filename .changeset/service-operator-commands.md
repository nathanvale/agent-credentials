---
"agent-credentials": minor
---

Add Service rule operator commands (`service plan`, `install`, `status`, `restart`, `uninstall`), pure `planService({ rule, host })`, managed Service user and file markers, core-dump suppression (`Core: 0` / `LimitCORE=0`), bounded `0640` log rotation (`newsyslog` and `logrotate`), and world-readable non-root status summaries.
