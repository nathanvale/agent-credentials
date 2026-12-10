# ADR 0001: Root Trust Anchor and Root Chain Policy Custody

## Status

Accepted (2026-12-09). Decision 4 (macOS `zsh` **Launch shim**) is superseded by [ADR 0003](2026-12-10-native-launcher.md).

## Context

In Spec 1, the Release build read a user-owned Credential policy under a hardcoded home path. On macOS, that coupled the public repository to one owner's path and allowed any same-UID agent process to edit, unlink, or rename the policy file or swap a user-owned binary in `~/.local/bin/`.

## Decision

1. **Fixed root-owned Trust anchor**: On macOS, the Release build reads a fixed root-owned Trust anchor at `/private/etc/agent-credentials/trust-anchor.json` (`kind: "local-macos"`) that names the owner's `policyPath`, `stateRoot`, optional `opPath`, and optional `policySha256` (Policy digest). Operational commands refuse when the Trust anchor is missing or invalid, with zero fallback to `~/.config/` or `XDG_CONFIG_HOME`.
2. **Full Root chain verification**: Both the Trust anchor and the Credential policy require a full Root chain: every ancestor directory from `dirname(path)` up to the filesystem root (or `host.chainTop` in tests) must be a real, non-symlink directory whose native realpath equals itself, owned by `uid 0`, with `(mode & 0o022) === 0`. Files are opened once with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verified via `fstatSync`, read with a strict byte cap via `readSync`, decoded with fatal UTF-8, and checked against an optional Policy digest on those exact bytes.
3. **No `nlink === 1` check**: On macOS APFS, a non-root user can create a hard link (`ln`) to a readable root-owned file inside a writable temporary folder, raising `nlink` above 1. Rejecting `nlink > 1` would give a same-UID agent a trivial denial-of-service vector against `credentials`. Full Root chain verification already prevents file substitution, so `nlink === 1` is intentionally not checked.
4. **`#!/bin/zsh -f` Launch shim**: On macOS, `/bin/sh` invokes Bash 3.2, where inherited `SHELLOPTS=xtrace` and `PS4` execute arbitrary commands before the script body runs. The Launch shim keeps `#!/bin/zsh -f` with `/usr/bin/env -i` so caller environment variables cannot execute code before the compiled binary starts.
5. **Separate token file reader**: User-owned `host-secret-file` tokens remain read under `host.uid` (`0400` or `0600`, max 16 KiB) through a shared `readTokenSecretFile` helper so root-owned policy custody does not break service-account token files or direct live-fixture harnesses.

## Consequences

- Same-UID agents on macOS cannot edit, rename, or roll back a root-owned Trust anchor or Credential policy, and cannot DoS `credentials` via APFS hardlinks.
- Hosted CI on Linux verifies every Root chain guard deterministically by setting `host.chainTop` to a temporary test folder and injecting `host.ownerUidForPath`, without requiring `sudo`.
- Real macOS APFS ACLs, kernel `EACCES` on `/private/etc`, and APFS hardlink non-DoS are planned verification for Spec 3 Ticket 3 (`#28`) via the attended macOS live harness.
