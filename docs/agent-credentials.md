---
title: agent-credentials
description: Run authenticated commands from AI coding agents without exposing secret values or private key files.
---

AI coding agents run authenticated commands through `agent-credentials` and never see a secret value or a key file.

You declare what an agent may run in a root-owned **Credential policy**. The agent requests access by **Secret label**, never by secret value. The **Launch shim** starts `credentials` under `env -i`, verifies policy custody, fetches the secret from your vault provider, and runs the approved binary with a minimal fixed environment.

## How secret delivery works

`agent-credentials` supports two delivery modes, chosen by command and policy rule (`rules` or `sshRules`).

- **Secret delivery (`credentials exec`).** `agent-credentials` reads the secret (for example, an API token) from your provider and delivers it into one approved binary by standard input or one named environment variable, using an allowlisted argument shape. It withholds child stdout so prompt injection cannot print the secret back to the agent.
- **Proof-of-possession delivery (`credentials ssh`).** No private key bytes enter the child process or touch disk. `agent-credentials` starts a single-use **Signing socket** that holds the key only in memory, binds it to one pinned host key through `session-bind@openssh.com`, signs one login, and passes stdout, stderr, and exit codes straight through. The release build enables `credentials ssh` on macOS; the Linux credential broker path currently refuses it (see [SSH Signing Guide](/ssh-signing)).

## Security boundaries

Every operational command checks file custody before reading a secret.

- **Root-owned trust anchor and policy.** On both macOS and Linux, a root-owned **Trust anchor** governs how `credentials` loads its policy or reaches the broker. `agent-credentials` verifies every directory and file in the **Root chain** with `O_NOFOLLOW` and strict ownership checks.
- **Provider-agnostic adapters.** Secret storage sits behind the `CredentialAdapter` contract. Built-in adapters support 1Password service accounts, the 1Password desktop app, and macOS Keychain.
- **Three-UID isolation on Linux.** On Linux, a **Credential broker** runs as `cred-broker` and accepts requests over a Unix socket from the `agent` user. The broker spawns each approved child as `cred-runner`. The `agent` user cannot inspect broker memory, read `/proc` environments, or touch the service-account token.

## Commands

Run `bun run start -- --help` to print the command list.

- `credentials check` checks secret scope readiness or one label without reading a secret.
- `credentials exec` runs an approved program with a secret from the credential policy.
- `credentials ssh` authenticates an approved SSH command through an ephemeral signing socket.
- `credentials pending` lists held and unresolved execution cases.
- `credentials service launch` hands a Service rule's launch plan to the Service front that launchd started; only root runs it ([ADR 0006](/adr/0006-service-front)). It first proves Service custody, records each launch in a root-only Service state folder, and stops a failing server at the crash-loop bound ([setup](/service-rules)).

## Guides

- [macOS Trust Anchor Setup and Migration Guide](/trust-anchor) explains macOS installation, trust anchor custody, and policy layout.
- [Service Rules Setup Guide](/service-rules) explains Service custody, System keychain provisioning, the Service state folder, and Refused markers.
- [Linux Credential Broker Setup Guide](/credential-broker) explains the three-UID Linux broker architecture and systemd unit configuration.
- [SSH Signing Guide](/ssh-signing) explains `sshRules`, `ForceCommand` gateway pairing, Git `--git` usage, and macOS versus Linux threat boundaries.
