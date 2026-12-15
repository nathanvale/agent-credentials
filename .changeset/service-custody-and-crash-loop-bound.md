---
"agent-credentials": minor
---

Hardened `credentials service launch` on macOS for real servers.

- **Service custody.** Before any secret is read, the Service rule's executable (one compiled program, not a script), its first argument, its Working folder, and each `op` program and token file its scopes use must pass one owner chain check (`root-only`, `root-only-private`, `root-and-service-user`). A failure is refused with the path and the condition that failed.
- **Service scopes and the System keychain.** A scope a Service rule uses, or one whose token source is the new `macos-system-keychain`, is a service scope: no Access rule or SSH access rule may use it, and `credentials check` reports `needs-root` for it to a caller that is not root, without running `op`. `credentials-provisioner --keychain /Library/Keychains/System.keychain`, run as root, provisions the token there.
- **Service state, launch ledger and Refused markers.** Service launches are journalled under a root-only private Service state folder (`/private/var/lib/agent-credentials/service-state`), apart from the trust anchor's state folder. A permanent refusal (missing secret, invalid policy, failed custody) leaves a Refused marker and later starts read nothing; a temporary one (an unreachable adapter) leaves none. `credentials pending` never lists a Service launch.
- **Crash-loop bound.** The Service front counts launches in a launch ledger and stops at 5 inside 15 minutes with a `crash-loop` marker, so a failing server reads at most 5 times its secrets per window. A launch the front answers `failed` is now a closed journal record with its own cause, `DOMAIN_CREDENTIALS_SERVICE_LAUNCH_FAILED`.
- **Smaller fixes.** The pid file is checked before it is emptied, the launch plan tells the front whether a refusal is permanent, and the 30-second read budget now reaches each credential adapter.
