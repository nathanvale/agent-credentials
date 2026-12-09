# ADR 0002: Linux Privilege-Separated Credential Broker

## Status

Accepted (2026-12-09).

## Context

On Linux hosts and containers (including Ubuntu 24.04 containers with `kernel.yama.ptrace_scope=0`), macOS-specific primitives (`/bin/zsh`, `codesign`, `/opt/homebrew/bin/op`, and `/usr/bin/security`) are absent, and a same-UID agent process can inspect or `ptrace` any process running under its own UID or read any file that UID owns. Running `credentials` directly as `agent` would let a prompt-injected agent steal the Service-account token or attach to `op`. Moving only the broker to a second UID still leaves the broker's Service-account token and state folder exposed if approved child programs execute under that same broker UID.

## Decision

1. **Three-UID privilege separation**: Linux deployments separate callers, secret custody, and approved child execution across three disjoint non-root UIDs:
   - `agent` (UID A, non-escalating): invokes the `credentials` Release build through a `#!/usr/bin/dash` Launch shim and connects to the Broker socket. It has no access to the Service-account token, the Credential policy, the Broker manifest, or the state folder.
   - `cred-broker` (Broker user, UID B): runs the Credential broker server, owns the `0400` Service-account token file and `0700` state folder, reads the `0440 root:cred-broker` Broker manifest and Credential policy (without `setfacl`), authenticates every caller via Linux `SO_PEERCRED` (`Peer credential`), verifies `op` via Root chain plus the SHA256 verifier, and returns only kernel station JSON over the Broker socket. `SO_PEERCRED` peer filtering runs at socket accept time inside the kernel (`startLinuxBrokerSocketServer`), disconnecting unapproved peers before reading any frame (the client reports `DOMAIN_CREDENTIALS_UNAVAILABLE`).
   - `cred-runner` (Runner user, UID C): executes each approved child program via per-request `uid`/`gid` on the kernel Programs add-on (`Bun.spawn({ uid, gid, detached: true })`), starting in its own process group (`pgid === pid`) with empty supplementary groups (`GROUPS=[]`) and zero Linux capabilities.
2. **Startup process hardening**: Before opening the Broker socket or spawning any child, the Credential broker calls `hardenLinuxBrokerProcess()`, which refuses `uid === 0`, `gid === 0`, or supplementary group `0`, calls `prctl(PR_SET_DUMPABLE, 0)` (verified with `PR_GET_DUMPABLE === 0`), clears ambient capabilities via `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)`, clears inheritable capabilities via `capset` (`CapInh = 0`), and verifies `CapAmb === 0` and `CapInh === 0` from `/proc/self/status`. Because `CapAmb` and `CapInh` are zero before any `exec`, neither `op` nor any Runner user child inherits broker capabilities.
3. **Non-ambient `CAP_SETUID`, `CAP_SETGID`, and `CAP_KILL` on the Broker user**: Switching approved children from `uid B` (`cred-broker`) to `uid C` (`cred-runner`) via `setgroups([])`, `setgid(C)`, and `setuid(C)` requires non-ambient `CAP_SETUID` and `CAP_SETGID` alongside `CAP_KILL` (which terminates a hanging UID C detached process group via `process.kill(-pid, signal)` inside the kernel's `OwnedGroup`). All three capabilities are permitted and effective on the broker process only, with `CapAmb=0` and `CapInh=0` enforced by `hardenLinuxBrokerProcess()` before any `exec`, so neither `op` nor any `cred-runner` child inherits any capability.
   - **Residual risk**: `CAP_SETUID` technically allows `uid B` to call `setuid(0)` unless constrained by Linux SafeSetID LSM policy (restricting `uid B -> uid C` transitions) or a dedicated setuid helper. Defense-in-depth controls mitigate compromise of `uid B`: `PR_SET_DUMPABLE=0`, zero untrusted or caller-supplied code executed as `uid B`, and Root-owned policy, Broker manifest, and `op` SHA-256 verification.
4. **Unified Release build and Linux Trust anchor**: A single `credentials` Release build (`src/builds/release.ts`) dispatches `local-macos` on macOS and `broker-client` on Linux based on the fixed Root-owned Trust anchor (`/etc/agent-credentials/trust-anchor.json` on Linux). Cross-platform kinds refuse via `credentials.unconfigured` (`DOMAIN_CREDENTIALS_POLICY_INVALID`).
5. **Static custody and Linux Launch shim**: On Linux, the Credential broker replaces the macOS Caller folder Tripwire with static Root chain enforcement on the approved program and a non-agent-writable Working folder outside `/tmp`. The Linux Launch shim uses `#!/usr/bin/dash` with `/usr/bin/env -i` as environment hygiene (immune to `SHELLOPTS`, `PS4`, `ENV`, and `BASH_ENV`), while the security boundary is the separate Broker user UID.

## Consequences

- Even with `kernel.yama.ptrace_scope=0`, `agent` (UID A) cannot read the Service-account token, inspect the state folder, or `ptrace` the Credential broker or `op`.
- Approved child programs running as `cred-runner` (UID C) cannot read the broker's Service-account token, Broker manifest, or state folder, cannot escalate back to `cred-broker` or `root`, and cannot outlive their rule timeout.
- Single-UID Hosted CI (`ubuntu-latest`) tests the full socket framing, `SO_PEERCRED` enforcement, `op` SHA-256 verification, locking, timeout, and shutdown paths via the kernel's Linux broker seam, while full three-UID OS isolation under `ptrace_scope=0` is verified in a dedicated Linux container harness.
