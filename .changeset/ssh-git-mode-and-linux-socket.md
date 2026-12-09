---
"agent-credentials": minor
---

Add `credentials ssh --git`, which accepts only the arguments git passes under `GIT_SSH_VARIANT=ssh` (pinned host, user, and port, one approved git command, and a `-G` probe with zero secret reads), add Signing socket folder mode, `known_hosts` mode, and group options for the Linux three-UID layout, add `scripts/verify-linux-ssh-socket.sh`, the streaming, concurrency, timeout, and Launch shim contract tests, the live Playground SSH test, and the `docs/ssh-signing.md` operator guide.
