# Linux Credential Broker Setup Guide

This guide configures the Linux **Release build** of `credentials` behind a **Root-owned** **Trust anchor** (`/etc/agent-credentials/trust-anchor.json`) and a **Credential broker** running as **Broker user** (`cred-broker`). Keep every **Credential policy**, **Broker manifest**, **Service-account token**, and **Tool secret map** host-owned outside git.

## Security Model and Three-UID Custody Layout

On Linux (including Ubuntu 24.04 with `kernel.yama.ptrace_scope=0`), a same-UID process can `ptrace` its own UID and read its files. Holding a **Service-account token** under `agent`, or running children as `cred-broker`, exposes secrets and `stateRoot`.

Split callers, secret custody, and approved child execution across three disjoint non-root users:

- `agent` (caller): invokes the **Release build** through the **Launch shim** over the **Broker socket**; must never belong to group `cred-broker`, and cannot read broker files or `ptrace` the **Credential broker** or `op`.
- `cred-broker` (**Broker user**): owns the `0400` **Service-account token** and `0700` `stateRoot`, reads `0440 root:cred-broker` **Broker manifest** and **Credential policy**, authenticates callers via `SO_PEERCRED` (**Peer credential**), verifies `op` via **Root chain** and **SHA256 verifier**, and returns station JSON.
- `cred-runner` (**Runner user**): runs approved children in a detached process group (`pgid === pid`) with empty supplementary groups and zero capabilities.

Before `/etc/agent-credentials/trust-anchor.json` exists, `--help`, `--version`, and `--discover*` exit `0`; `check`, `exec`, and `pending` refuse via `credentials.unconfigured` (`DOMAIN_CREDENTIALS_POLICY_INVALID`, `repair-custody`).

| Path | Owner:Group | Mode | Role |
| --- | --- | --- | --- |
| `/usr/local/libexec/agent-credentials/credentials` | `root:root` | `0755` | **Release build** binary |
| `/usr/local/libexec/agent-credentials/credential-broker` | `root:root` | `0755` | **Credential broker** server |
| `/usr/local/bin/credentials` | `root:root` | `0755` | `#!/usr/bin/dash` + `/usr/bin/env -i` **Launch shim** |
| `/etc/agent-credentials/` | `root:root` | `0755` | **Root chain** folder |
| `/etc/agent-credentials/trust-anchor.json` | `root:root` | `0644`/`0444` | `broker-client` **Trust anchor** (`brokerUid`; `SUN_LEN < 100`) |
| `/etc/agent-credentials/broker-manifest.json` | `root:cred-broker` | `0440` | **Broker manifest** (max 64 KiB; zero `setfacl`) |
| `/etc/agent-credentials/policy.json` | `root:cred-broker` | `0440` | **Credential policy** (max 256 KiB; zero `setfacl`) |
| `/var/lib/agent-credentials/` | `root:root` | `0755` | **Root-owned** ancestor for `validateRootChain` |
| `/var/lib/agent-credentials/state/` | `cred-broker:cred-broker` | `0700` | `stateRoot` for **Journal** and **Pending case** records |
| `/var/lib/agent-credentials/token` | `cred-broker:cred-broker` | `0400` | **Service-account token** |
| `/run/agent-credentials/` | `cred-broker:cred-broker` | `0755` | **Broker socket** parent under `/run` |
| `/run/agent-credentials/broker.sock` | `cred-broker:cred-broker` | `0666` | **Broker socket** (`socketMode: 438`), `SO_PEERCRED` auth |
| `/opt/agent-credentials/bin/op` | `root:root` | `0755` | Approved `op` (**Root chain**, no `0o6000`, **SHA256 verifier**) |
| `/opt/agent-credentials/bin/*`, `/opt/agent-credentials/work` | `root:root` | `0755` | Approved programs and **Working folders** (outside `/tmp`, `/var/tmp`) |

## 1. Create Disjoint Linux Users and Custody Folders

Create `cred-broker` and `cred-runner` with UIDs/GIDs disjoint from `root` and `agent`, `/usr/sbin/nologin`, and zero supplementary groups in `/etc/group`:

```sh
sudo groupadd -g 2001 cred-broker
sudo useradd -M -u 2001 -g 2001 -d /var/lib/agent-credentials -s /usr/sbin/nologin cred-broker
sudo groupadd -g 2002 cred-runner
sudo useradd -M -u 2002 -g 2002 -d /nonexistent -s /usr/sbin/nologin cred-runner
id -G cred-broker && id -G cred-runner
```

Confirm `id -G` returns only each user's primary GID, and confirm `agent` is not in group `cred-broker` (membership breaks `0440 root:cred-broker` custody). Create the custody folders:

```sh
sudo install -d -o root -g root -m 0755 \
  /usr/local/bin /usr/local/libexec/agent-credentials \
  /etc/agent-credentials /var/lib/agent-credentials \
  /opt/agent-credentials/bin /opt/agent-credentials/work
sudo install -d -o cred-broker -g cred-broker -m 0700 /var/lib/agent-credentials/state
sudo install -d -o cred-broker -g cred-broker -m 0755 /run/agent-credentials
```

> **Important:** Keep `/var/lib/agent-credentials` `0755 root:root` for `validateRootChain`. Never use `setfacl` on `policy.json` or `broker-manifest.json`.

## 2. Compile Release Build, Credential Broker, and Launch Shim

From the repo root after `bun install`, compile `src/builds/release.ts` and `src/builds/broker.ts` and install the `#!/usr/bin/dash` **Launch shim** (matching `buildLaunchShim(..., "linux")` in `src/builds/launch-shim.ts`):

```sh
BUILD_DIR="$(mktemp -d)"
bun build --compile --no-compile-autoload-bunfig --no-compile-autoload-dotenv \
  src/builds/release.ts --outfile "${BUILD_DIR}/credentials"
bun build --compile --no-compile-autoload-bunfig --no-compile-autoload-dotenv \
  src/builds/broker.ts --outfile "${BUILD_DIR}/credential-broker"
printf '#!/usr/bin/dash\nexec /usr/bin/env -i -- '\''/usr/local/libexec/agent-credentials/credentials'\'' "$@"\n' > "${BUILD_DIR}/credentials-shim"
sudo install -o root -g root -m 0755 "${BUILD_DIR}/credentials" /usr/local/libexec/agent-credentials/credentials
sudo install -o root -g root -m 0755 "${BUILD_DIR}/credential-broker" /usr/local/libexec/agent-credentials/credential-broker
sudo install -o root -g root -m 0755 "${BUILD_DIR}/credentials-shim" /usr/local/bin/credentials
rm -rf "${BUILD_DIR}"
```

## 3. Install Token, Policy, Broker Manifest, and Trust Anchor

### Service-Account Token, `op`, and Approved Programs

Install the token (`0400 cred-broker:cred-broker`), `op`, and every approved child program before writing `policy.json` or computing `OP_SHA256`. Every **Access rule**'s `program` and **Working folder** (`cwd`) must exist and pass **Root chain** custody (no group/other write, no setuid/setgid `0o6000`, `cwd` outside `/tmp` and `/var/tmp`) before the **Credential broker** loads `policy.json`:

```sh
sudo install -o cred-broker -g cred-broker -m 0400 /path/to/staged/service-account-token /var/lib/agent-credentials/token
sudo install -o root -g root -m 0755 /path/to/staged/op /opt/agent-credentials/bin/op
sudo install -o root -g root -m 0755 /path/to/staged/deploy-tool /opt/agent-credentials/bin/deploy-tool
```

### Credential Policy (`0440 root:cred-broker`, zero `setfacl`)

Replace `<vault-id>` and `<item-id>` on the host only; never commit **1Password IDs** to git.

```json
{
  "scopes": {
    "service-scope": {
      "adapter": "service-account",
      "vaultId": "<vault-id>",
      "tokenSource": { "kind": "host-secret-file", "path": "/var/lib/agent-credentials/token" }
    }
  },
  "rules": [
    {
      "label": "deploy-tool",
      "name": "Deploy tool",
      "scope": "service-scope",
      "reference": "op://<vault-id>/<item-id>/token",
      "program": "/opt/agent-credentials/bin/deploy-tool",
      "args": [],
      "cwd": "/opt/agent-credentials/work",
      "delivery": { "kind": "stdin" },
      "timeoutMs": 30000
    }
  ]
}
```

```sh
sudo install -o root -g cred-broker -m 0440 /path/to/staged/policy.json /etc/agent-credentials/policy.json
```

### Broker Manifest (`0440 root:cred-broker`, zero `setfacl`)

The three-UID layout uses `/run/agent-credentials` (`0755 cred-broker:cred-broker`) and `socketMode: 438` (`0666`), with Linux `SO_PEERCRED` enforcing `allowedPeerUids`. Never add the caller account to group `cred-broker`. Override `CALLER_USER` if your caller is not `agent`. Recompute `POLICY_SHA256` after policy edits and `OP_SHA256` after `op` upgrades.

```sh
set -eu
CALLER_USER="${CALLER_USER:-agent}"
CALLER_UID="$(id -u "${CALLER_USER}")"
BROKER_UID="$(id -u cred-broker)"
RUNNER_UID="$(id -u cred-runner)"
RUNNER_GID="$(id -g cred-runner)"
OP_PATH="/opt/agent-credentials/bin/op"
POLICY_SHA256="$(sudo sha256sum /etc/agent-credentials/policy.json | awk '{print $1}')"
OP_SHA256="$(sha256sum "${OP_PATH}" | awk '{print $1}')"
[ -n "${CALLER_UID}" ] && [ -n "${POLICY_SHA256}" ] && [ -n "${OP_SHA256}" ]

STAGE_DIR="$(mktemp -d)"
cat <<EOF > "${STAGE_DIR}/broker-manifest.json"
{
  "policyPath": "/etc/agent-credentials/policy.json",
  "policySha256": "${POLICY_SHA256}",
  "stateRoot": "/var/lib/agent-credentials/state",
  "socketPath": "/run/agent-credentials/broker.sock",
  "socketMode": 438,
  "brokerUid": ${BROKER_UID},
  "runnerUid": ${RUNNER_UID},
  "runnerGid": ${RUNNER_GID},
  "allowedPeerUids": [${CALLER_UID}],
  "opPath": "${OP_PATH}",
  "opSha256": "${OP_SHA256}"
}
EOF
sudo install -o root -g cred-broker -m 0440 "${STAGE_DIR}/broker-manifest.json" /etc/agent-credentials/broker-manifest.json
rm -rf "${STAGE_DIR}"
```

### Trust Anchor (`0644` or `0444 root:root`)

`socketPath` must stay under `SUN_LEN < 100` (max 99 UTF-8 bytes) inside `0755` `/run/agent-credentials`. `brokerUid` pins the server UID; `timeoutMs` is optional (`1000` to `660000`, default `630000`).

```sh
set -eu
BROKER_UID="$(id -u cred-broker)"
[ -n "${BROKER_UID}" ]
STAGE_DIR="$(mktemp -d)"
cat <<EOF > "${STAGE_DIR}/trust-anchor.json"
{
  "kind": "broker-client",
  "socketPath": "/run/agent-credentials/broker.sock",
  "brokerUid": ${BROKER_UID},
  "timeoutMs": 630000
}
EOF
sudo install -o root -g root -m 0644 "${STAGE_DIR}/trust-anchor.json" /etc/agent-credentials/trust-anchor.json
rm -rf "${STAGE_DIR}"
```

## 4. Run on Bare Metal (`systemd`)

Install [credential-broker-service.txt](credential-broker-service.txt) and start the service:

```sh
sudo install -o root -g root -m 0644 docs/credential-broker-service.txt /etc/systemd/system/agent-credentials-broker.service
sudo systemctl daemon-reload
sudo systemctl enable --now agent-credentials-broker.service
sudo systemctl status agent-credentials-broker.service
```

Unit design notes:

- **Omits `StateDirectory=`:** it would `chown /var/lib/agent-credentials` to `cred-broker`, breaking `validateRootChain` on `state/`.
- **`NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, `CapabilityBoundingSet=` / `AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL`:** `systemd` grants ambient caps before `PR_SET_NO_NEW_PRIVS`; `hardenLinuxBrokerProcess()` then sets `PR_SET_DUMPABLE=0` and clears `CapAmb=0` and `CapInh=0` before opening the socket or spawning children, leaving `op` and `cred-runner` with zero caps.
- **`SuccessExitStatus=143`:** treats clean `SIGTERM` shutdown as success.
- **Zero supplementary groups in `/etc/group`:** empty `SupplementaryGroups=` does not clear `initgroups()` groups.

## 5. Run in a Linux Container (`setpriv`)

Without `systemd`, launch the **Credential broker** with `setpriv` (substitute `cred-broker` UID/GID):

```sh
exec setpriv --no-new-privs --reuid=<broker-uid> --regid=<broker-gid> --clear-groups \
  --inh-caps=+setuid,+setgid,+kill --ambient-caps=+setuid,+setgid,+kill \
  -- /usr/local/libexec/agent-credentials/credential-broker --manifest /etc/agent-credentials/broker-manifest.json
```

Container preconditions: `agent` has no `sudo`, `docker`/`admin`/`wheel` membership, and zero caps (`CapInh`/`CapPrm`/`CapEff`/`CapAmb` = `0000000000000000`).

## 6. Verify Live Isolation (`scripts/verify-linux-broker.sh`)

Run smoke checks as `agent` (expect exit `0`, `"causeCode": "SUCCESS_UNCHANGED"`, and `data.scopes[].readiness == "ready"`, or `"readiness": "ready"` on `check --label deploy-tool --json`). Note: `check --json` exits `0` even when a scope reports `"readiness": "unavailable"`:

```sh
/usr/local/bin/credentials check --json
/usr/local/bin/credentials check --label deploy-tool --json
/usr/local/bin/credentials pending --json
```

Harness prerequisites: Docker daemon, host kernel `kernel.yama.ptrace_scope=0` (stock Ubuntu defaults to `1`; on a throwaway VM, run `sudo sysctl kernel.yama.ptrace_scope=0`), and an Ubuntu 24.04 image with `bun`, `dash`, `setpriv`, `python3`, `sha256sum`, `useradd`, `groupadd`, and `timeout` (`--image <ref>` or `VERIFY_LINUX_BROKER_IMAGE`):

```sh
./scripts/verify-linux-broker.sh --image <image-ref>
```

The harness proves:

- Three-UID isolation under `kernel.yama.ptrace_scope=0` (`EACCES` on token, policy, manifest, state; `EPERM` on `ptrace`).
- `NoNewPrivs=1`, `CapAmb=0`, `CapInh=0` on broker; zero caps and empty supplementary groups on `op` and `cred-runner` children.
- `SO_PEERCRED` cross-UID refusal (`cred-runner` gets exit `3`, `DOMAIN_CREDENTIALS_UNAVAILABLE`).
- `CAP_KILL` timeout termination of a hanging `cred-runner` process group (`DOMAIN_CREDENTIALS_TIMED_OUT`).
- NC1 to NC4: NC1 (`agent` starts broker -> `manifest-unreadable`), NC2 (`runnerUid === brokerUid` -> `manifest-invalid`), NC3 (UID `0` -> `hardening failed (root-uid)`), NC4 (tampered `op` -> **SHA256 verifier** `DOMAIN_CREDENTIALS_UNAVAILABLE`, then passes after restore).
- Graceful `SIGTERM` socket unlink and zero secret/token leaks across logs, outputs, and state files.

## 7. Honest Residual Risks and Troubleshooting

### Residual Risks

- **Client `LD_PRELOAD` / `LD_LIBRARY_PATH`:** dynamic linker vars run before `/usr/bin/env -i`; the **Launch shim** on Linux is environment hygiene only, while **Broker user** UID separation, `SO_PEERCRED`, and `0440`/`0400`/`0700` custody are the boundary.
- **`CAP_SETUID` residual:** permits `setuid(0)` unless bounded by Linux SafeSetID LSM (`cred-broker -> cred-runner` only) or a setuid helper; see [ADR 0002](2026-12-09-credential-broker.md).
- **`agent` preconditions:** never grant `sudo`, `docker` group membership, or `CAP_SYS_PTRACE`.
- **`op` TOCTOU:** verified before `exec`, mitigated by **Root chain** custody on `opPath`.

### Troubleshooting

| Refusal / Symptom | Cause | Operator Repair |
| --- | --- | --- |
| `DOMAIN_CREDENTIALS_POLICY_INVALID` (`credentials.unconfigured`) | Missing/invalid `trust-anchor.json`, wrong `kind`, `SUN_LEN >= 100`, broken **Root chain**, or missing `/run/agent-credentials` when `systemd` stopped the service (`RuntimeDirectory=agent-credentials` is removed on stop). | Start the service (`sudo systemctl start agent-credentials-broker.service`) or install `0644 root:root` `trust-anchor.json` (`kind: "broker-client"`, short `socketPath`) with `0755 cred-broker:cred-broker` `/run/agent-credentials`. |
| `DOMAIN_CREDENTIALS_UNAVAILABLE` | Broker stopped while `/run/agent-credentials` exists (container or lingering parent), socket unreachable, caller not in `allowedPeerUids`, client `brokerUid` mismatch, bypassed **Launch shim** (non-empty env), or `op` custody/`opSha256` mismatch on `exec`. | Check broker status, `allowedPeerUids`/`brokerUid`, invoke `/usr/local/bin/credentials`, and verify `opPath` (`0755 root:root`) and `opSha256`. |
| Broker-side `DOMAIN_CREDENTIALS_POLICY_INVALID` (`check`/`exec`/`pending`) | `policy.json` mode not `0440` or wrong group, stale `policySha256` after edit, rule `program`/`cwd` custody failure, or token not `0400`/`0600` owned by `cred-broker`. | Recompute `POLICY_SHA256`, rewrite manifest, enforce `0440 root:cred-broker` on policy and `0400 cred-broker:cred-broker` on token, and install root-owned `program`/`cwd`. |
| Startup: `hardening failed` | Started as UID/GID `0`, holds supplementary group `0`, or failed `PR_SET_DUMPABLE=0` / cap clear. | Run as non-root `cred-broker` with `--clear-groups` and only `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`. |
| Startup: `manifest-unreadable` | `broker-manifest.json` missing, not `0440 root:cred-broker`, inside git, or outside a **Root chain**. | Set `0440 root:cred-broker` inside `0755 root:root` `/etc/agent-credentials`. |
| Startup: `manifest-invalid` | Invalid JSON, unknown keys, non-disjoint UIDs, invalid `socketMode`, or bad SHA-256 digest. | Fix `broker-manifest.json` per Section 3 with pairwise disjoint UIDs. |
| Startup: `brokerUid` mismatch | Process UID differs from `brokerUid` in `broker-manifest.json`. | Start broker as `cred-broker` or set `brokerUid` to `id -u cred-broker`. |
| Startup: `runnerGid` collides with broker GID | `runnerGid` equals the broker process primary GID. | Set `runnerGid` to `id -g cred-runner`, distinct from `cred-broker`. |
| Startup: `stateRoot` custody failed | `stateRoot` under `/tmp`/`/var/tmp`, not `0700 cred-broker:cred-broker`, or `/var/lib/agent-credentials` not `0755 root:root`. | Keep `/var/lib/agent-credentials` `0755 root:root` (no `StateDirectory=`) and `state/` `0700`. |
