# Service Rules Setup Guide

This guide prepares a macOS host for a **Service rule**: a long-running server that launchd starts through the **Service front**. The binaries, **Trust anchor** and **Credential policy** come from the [macOS Trust Anchor Setup and Migration Guide](trust-anchor.md). Keep every **Credential policy** host-owned outside git.

## 1. Custody, the System Keychain and Service State

A **Service rule** starts a long-running server through the **Service front** ([ADR 0006](adr/0006-service-front.md)). `credentials service launch` runs only as root, and before it reads any secret it proves **Service custody**. Prepare the host as root:

1. **Build the server as one compiled program.** Bun compiles with `.env` and `bunfig.toml` autoload on by default, so compile the server with both `--no-compile-autoload-dotenv` and `--no-compile-autoload-bunfig`, or a file planted in the **Working folder** runs inside the server (`tests/contract/service-working-folder.test.ts` shows both outcomes).
2. **Install it under root-owned folders.** Put the binary in a **Root-owned** folder that group and world cannot write, such as `/usr/local/lib/agent-credentials-services/<label>/`. A script, a link, or a first argument that names an existing file is refused.
3. **Give the Working folder to root or the Service user.** It must be owned by root or `_ac-<label>`, must not be world-writable, and must sit under **Root-owned** folders.
4. **Provision the service-scope token into the System keychain.** A scope whose **Token source** is `macos-system-keychain` is read by the **Service front** from `/Library/Keychains/System.keychain`, so it works with nobody logged in:

   ```sh
   op read -n "<secret reference>" | sudo /usr/local/libexec/agent-credentials/credentials-provisioner \
     --service <service> --account <account> --keychain /Library/Keychains/System.keychain
   ```

   Then require `"readiness": "ready"` from `sudo /usr/local/bin/credentials check --label <label> --json`. The provisioner refuses this keychain to a caller that is not root, and unlocks it with the system's own key when it is locked. A `host-secret-file` token for a **Service scope** must be a **Root-owned** mode `0400` file.
5. **Create the folders the launch writes.** `/private/var/lib/agent-credentials` (mode `0755`), its `run` folder (mode `0700`) and `/private/var/log/agent-credentials` must exist and be **Root-owned**. The launch creates the **Service state folder** `/private/var/lib/agent-credentials/service-state` (mode `0700`) itself.

A **Service scope** is never shared: a policy in which an **Access rule** or **SSH access rule** uses one is invalid, and `credentials check` run without root reports `needs-root` for it without running `op`.

The launchd job must carry the **Restart policy** (`KeepAlive` true, `ThrottleInterval` 10) and no `UserName`: the **Service front** takes the **Service user** from the **Credential policy** alone.

When a start is refused for good (a missing secret, an invalid policy, failed custody), or the **Crash-loop bound** is reached (5 launches that read a secret inside 15 minutes), the **Service front** writes a **Refused marker** and later starts read nothing. To start again, fix what the marker's cause names, then as root remove `refused/<label>` and `ledger/<label>` under the **Service state folder**. A temporary refusal, such as an unreachable 1Password, writes no marker, and launchd's next start tries again.
