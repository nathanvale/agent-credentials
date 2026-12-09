# Linux Credential Broker Setup Guide

This guide configures the public Linux **Release build** of `credentials` behind a fixed **Root-owned** **Trust anchor** at `/etc/agent-credentials/trust-anchor.json` and a privilege-separated **Credential broker** running as the **Broker user** (`cred-broker`).

Keep every **Credential policy**, **Broker manifest**, **Service-account token**, and **Tool secret map** host-owned outside git.

## Security Model and Three-UID Custody Layout

On Linux hosts and containers (including Ubuntu 24.04 with `kernel.yama.ptrace_scope=0`), a same-UID process can `ptrace` processes of its own UID and read any file that UID owns. Holding a **Service-account token** under `agent` exposes it to any prompt-injected process, and running approved children as `cred-broker` would expose the token and `stateRoot` to those children.

Linux deployments therefore split callers, secret custody, and approved child execution across three disjoint non-root users:

- `agent` (caller): invokes the compiled **Release build** through the **Launch shim** over the **Broker socket**; cannot read broker files or `ptrace` the **Credential broker** or `op`.
- `cred-broker` (**Broker user**): owns the `0400` **Service-account token** and `0700` `stateRoot`, reads the `0440 root:cred-broker` **Broker manifest** and **Credential policy**, authenticates callers via `SO_PEERCRED` (**Peer credential**), checks `op` via **Root chain** and **SHA256 verifier**, and returns station JSON.
- `cred-runner` (**Runner user**): executes approved children in a detached process group (`pgid === pid`) with empty supplementary groups and zero Linux capabilities.

Before `/etc/agent-credentials/trust-anchor.json` exists, `--help`, `--version`, and `--discover*` exit `0`; operational commands (`check`, `exec`, `pending`) refuse via `credentials.unconfigured` (`DOMAIN_CREDENTIALS_POLICY_INVALID`, `repair-custody`).

| Path | Owner:Group | Mode | Role |
| --- | --- | --- | --- |
| `/usr/local/libexec/agent-credentials/credentials` | `root:root` | `0755` | Compiled **Release build** binary |
| `/usr/local/libexec/agent-credentials/credential-broker` | `root:root` | `0755` | Compiled **Credential broker** server |
| `/usr/local/bin/credentials` | `root:root` | `0755` | `#!/usr/bin/dash` + `/usr/bin/env -i` **Launch shim** |
| `/etc/agent-credentials/` | `root:root` | `0755` | **Root chain** folder |
| `/etc/agent-credentials/trust-anchor.json` | `root:root` | `0644` or `0444` | `broker-client` **Trust anchor** (optional `brokerUid` pinning; `SUN_LEN < 100`) |
| `/etc/agent-credentials/broker-manifest.json` | `root:cred-broker` | `0440` | Host-owned **Broker manifest** (max 64 KiB; zero `setfacl`) |
| `/etc/agent-credentials/policy.json` | `root:cred-broker` | `0440` | Host-owned **Credential policy** (max 256 KiB; zero `setfacl`) |
| `/var/lib/agent-credentials/` | `root:root` | `0755` | **Root-owned** ancestor required by `validateRootChain` |
| `/var/lib/agent-credentials/state/` | `cred-broker:cred-broker` | `0700` | Runtime `stateRoot` for **Journal** and **Pending case** records |
| `/var/lib/agent-credentials/token` | `cred-broker:cred-broker` | `0400` | **Service-account token** |
| `/run/agent-credentials/` | `cred-broker:cred-broker` | `0755` or `0750` | **Broker socket** parent under **Root-owned** `/run` |
| `/run/agent-credentials/broker.sock` | `cred-broker:cred-broker` | `0660` or `0666` | **Broker socket**, authenticated by Linux `SO_PEERCRED` |
| Approved `op` binary (for example `/opt/agent-credentials/bin/op`) | `root:root` | `0755` | **Root chain**, no group/other write, no setuid/setgid (`0o6000`), verified by **SHA256 verifier** before every call |
| Approved child programs and **Working folders** (`/opt/agent-credentials/bin/*`, `/opt/agent-credentials/work`) | `root:root` | `0755` | **Root chain**, no group/other write, no setuid/setgid (`0o6000`), **Working folder** outside `/tmp` and `/var/tmp` |

## 1. Create Disjoint Linux Users and Custody Folders

Create `cred-broker` and `cred-runner` with UIDs/GIDs disjoint from `root` and `agent`, using `/usr/sbin/nologin` (or `/usr/bin/dash`) and zero supplementary groups in `/etc/group`:

```sh
sudo groupadd -g 2001 cred-broker
sudo useradd -M -u 2001 -g 2001 -d /var/lib/agent-credentials -s /usr/sbin/nologin cred-broker

sudo groupadd -g 2002 cred-runner
sudo useradd -M -u 2002 -g 2002 -d /nonexistent -s /usr/sbin/nologin cred-runner

id -G cred-broker
id -G cred-runner
```

Confirm `id -G` returns only each user's primary GID. Then create the **Root-owned** ancestor folders and `cred-broker` runtime folders:

```sh
sudo install -d -o root -g root -m 0755 \
  /usr/local/bin \
  /usr/local/libexec \
  /usr/local/libexec/agent-credentials \
  /etc/agent-credentials \
  /var/lib/agent-credentials \
  /opt/agent-credentials \
  /opt/agent-credentials/bin \
  /opt/agent-credentials/work

sudo install -d -o cred-broker -g cred-broker -m 0700 /var/lib/agent-credentials/state
sudo install -d -o cred-broker -g cred-broker -m 0755 /run/agent-credentials
```

> **Important:** `/var/lib/agent-credentials` must stay `0755 root:root` so `validateRootChain` succeeds on `/var/lib/agent-credentials/state`. Never use `setfacl` on `policy.json` or `broker-manifest.json`; use plain POSIX `0440 root:cred-broker`.

## 2. Compile Release Build, Credential Broker, and Launch Shim

From the repository root after `bun install`, compile `src/builds/release.ts` and `src/builds/broker.ts` with both autoload-disabling flags and install the `#!/usr/bin/dash` **Launch shim** (matching `buildLaunchShim(..., "linux")` in `src/builds/launch-shim.ts`):

```sh
BUILD_DIR="$(mktemp -d)"

bun build --compile \
  --no-compile-autoload-bunfig \
  --no-compile-autoload-dotenv \
  src/builds/release.ts \
  --outfile "${BUILD_DIR}/credentials"

bun build --compile \
  --no-compile-autoload-bunfig \
  --no-compile-autoload-dotenv \
  src/builds/broker.ts \
  --outfile "${BUILD_DIR}/credential-broker"

cat <<'EOF' > "${BUILD_DIR}/credentials-shim"
#!/usr/bin/dash
exec /usr/bin/env -i -- '/usr/local/libexec/agent-credentials/credentials' "$@"
EOF

sudo install -o root -g root -m 0755 "${BUILD_DIR}/credentials" /usr/local/libexec/agent-credentials/credentials
sudo install -o root -g root -m 0755 "${BUILD_DIR}/credential-broker" /usr/local/libexec/agent-credentials/credential-broker
sudo install -o root -g root -m 0755 "${BUILD_DIR}/credentials-shim" /usr/local/bin/credentials
rm -rf "${BUILD_DIR}"
```

## 3. Install Token, Policy, Broker Manifest, and Trust Anchor

### Service-Account Token

```sh
sudo install -o cred-broker -g cred-broker -m 0400 \
  /path/to/staged/service-account-token \
  /var/lib/agent-credentials/token
```

### Credential Policy (`0440 root:cred-broker`, zero `setfacl`)

Replace `<vault-id>` and `<item-id>` with real 1Password identifiers on the host only; never commit real **1Password IDs** to git.

```json
{
  "scopes": {
    "service-scope": {
      "adapter": "service-account",
      "vaultId": "<vault-id>",
      "tokenSource": {
        "kind": "host-secret-file",
        "path": "/var/lib/agent-credentials/token"
      }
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

`socketMode` is a decimal integer (`432` = `0o660` default, `438` = `0o666`, or `384` = `0o600`); use `438` when `agent` is not in group `cred-broker` (`SO_PEERCRED` still enforces `allowedPeerUids`). Recompute `POLICY_SHA256` after policy edits and `OP_SHA256` after `op` upgrades.

```sh
AGENT_UID="$(id -u agent)"
BROKER_UID="$(id -u cred-broker)"
RUNNER_UID="$(id -u cred-runner)"
RUNNER_GID="$(id -g cred-runner)"
OP_PATH="/opt/agent-credentials/bin/op"
POLICY_SHA256="$(sudo sha256sum /etc/agent-credentials/policy.json | awk '{print $1}')"
OP_SHA256="$(sha256sum "${OP_PATH}" | awk '{print $1}')"

cat <<EOF | sudo tee /etc/agent-credentials/broker-manifest.json >/dev/null
{
  "policyPath": "/etc/agent-credentials/policy.json",
  "policySha256": "${POLICY_SHA256}",
  "stateRoot": "/var/lib/agent-credentials/state",
  "socketPath": "/run/agent-credentials/broker.sock",
  "socketMode": 438,
  "brokerUid": ${BROKER_UID},
  "runnerUid": ${RUNNER_UID},
  "runnerGid": ${RUNNER_GID},
  "allowedPeerUids": [${AGENT_UID}],
  "opPath": "${OP_PATH}",
  "opSha256": "${OP_SHA256}"
}
EOF

sudo chown root:cred-broker /etc/agent-credentials/broker-manifest.json
sudo chmod 0440 /etc/agent-credentials/broker-manifest.json
```

### Trust Anchor (`0644` or `0444 root:root`)

`socketPath` must stay under `SUN_LEN < 100` (max 99 UTF-8 bytes) inside a `0755`/`0750` folder in a **Root chain**. `brokerUid` pins the server UID; `timeoutMs` is optional (`1000` to `660000`, default `630000`).

```sh
BROKER_UID="$(id -u cred-broker)"

cat <<EOF | sudo tee /etc/agent-credentials/trust-anchor.json >/dev/null
{
  "kind": "broker-client",
  "socketPath": "/run/agent-credentials/broker.sock",
  "brokerUid": ${BROKER_UID},
  "timeoutMs": 630000
}
EOF

sudo chown root:root /etc/agent-credentials/trust-anchor.json
sudo chmod 0644 /etc/agent-credentials/trust-anchor.json
```

## 4. Run on Bare Metal (`systemd`)

Install [credential-broker-service.txt](credential-broker-service.txt) and start the service:

```sh
sudo install -o root -g root -m 0644 \
  docs/credential-broker-service.txt \
  /etc/systemd/system/agent-credentials-broker.service

sudo systemctl daemon-reload
sudo systemctl enable --now agent-credentials-broker.service
sudo systemctl status agent-credentials-broker.service
```

Why the unit is shaped this way:

- **Omits `StateDirectory=`:** `StateDirectory=` would `chown /var/lib/agent-credentials` to `cred-broker`, breaking `validateRootChain` on `/var/lib/agent-credentials/state`.
- **`NoNewPrivileges=yes` and `RestrictSUIDSGID=yes` with `CapabilityBoundingSet=` / `AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL`:** `systemd` delivers ambient capabilities before setting `PR_SET_NO_NEW_PRIVS`; `hardenLinuxBrokerProcess()` then sets `PR_SET_DUMPABLE=0` and clears `CapAmb=0` and `CapInh=0` before opening the socket or spawning any child, leaving `op` and `cred-runner` children with zero capabilities.
- **`SuccessExitStatus=143`:** treats clean `SIGTERM` shutdown as success.
- **Zero supplementary groups in `/etc/group`:** an empty `SupplementaryGroups=` directive does not clear `initgroups()` groups from `/etc/group`.

## 5. Run in a Linux Container (`setpriv`)

In containers without `systemd`, launch the **Credential broker** with `setpriv` (substituting your `cred-broker` UID/GID):

```sh
exec setpriv \
  --no-new-privs \
  --reuid=<broker-uid> \
  --regid=<broker-gid> \
  --clear-groups \
  --inh-caps=+setuid,+setgid,+kill \
  --ambient-caps=+setuid,+setgid,+kill \
  -- /usr/local/libexec/agent-credentials/credential-broker \
  --manifest /etc/agent-credentials/broker-manifest.json
```

Container preconditions: `agent` must have no `sudo`, no `docker` group membership (or `admin`/`wheel`), and all four capability sets (`CapInh`, `CapPrm`, `CapEff`, `CapAmb`) equal to zero (`0000000000000000`).

## 6. Verify Live Isolation (`scripts/verify-linux-broker.sh`)

Run post-install smoke checks as `agent` (expect exit `0` and `"causeCode": "SUCCESS_UNCHANGED"`):

```sh
/usr/local/bin/credentials check --json
/usr/local/bin/credentials pending --json
```

Run the three-UID container harness (pass `--image <ref>` or set `VERIFY_LINUX_BROKER_IMAGE=<ref>`):

```sh
./scripts/verify-linux-broker.sh --image <image-ref>
```

The harness proves:

- Three-UID isolation under `kernel.yama.ptrace_scope=0` (`EACCES` on token, policy, manifest, and state; `EPERM` on `ptrace`).
- `NoNewPrivs=1`, `CapAmb=0`, `CapInh=0` on the broker, and zero capabilities plus empty supplementary groups on `op` and `cred-runner` children.
- `SO_PEERCRED` cross-UID refusal (`cred-runner` calling `credentials` gets exit `3` and `DOMAIN_CREDENTIALS_UNAVAILABLE`).
- `CAP_KILL` timeout termination of a hanging detached `cred-runner` process group (`DOMAIN_CREDENTIALS_TIMED_OUT`).
- Negative controls NC1 to NC4: NC1 (`agent` starting broker -> `manifest-unreadable`), NC2 (`runnerUid === brokerUid` -> `manifest-invalid`), NC3 (UID `0` starting broker -> `hardening failed (root-uid)`), and NC4 (tampered `op` -> **SHA256 verifier** refuses with `DOMAIN_CREDENTIALS_UNAVAILABLE`, then succeeds after restore).
- Graceful `SIGTERM` socket unlink and a secret/token leak scan across all logs, outputs, and state files.

## 7. Honest Residual Risks and Troubleshooting

### Residual Risks

- **Client `LD_PRELOAD` / `LD_LIBRARY_PATH`:** dynamic linker variables execute before `/usr/bin/env -i` on the unprivileged client; the Linux **Launch shim** is environment hygiene only, while the real security boundary is the separate **Broker user** UID (`cred-broker`), `SO_PEERCRED`, and `0440`/`0400`/`0700` OS custody.
- **Broker `CAP_SETUID` residual:** `CAP_SETUID` permits `cred-broker` to call `setuid(0)` unless bounded by Linux SafeSetID LSM policy (restricting `cred-broker -> cred-runner` only) or a dedicated setuid helper; see [ADR 0002](2026-12-09-credential-broker.md).
- **Host/container `agent` preconditions:** `agent` must never hold `sudo`, `docker` group membership, or `CAP_SYS_PTRACE`.
- **TOCTOU window on `op` SHA-256 verification:** verified before `exec` and mitigated by **Root chain** custody on `opPath`.

### Troubleshooting

| Refusal / Symptom | Cause | Operator Repair |
| --- | --- | --- |
| `DOMAIN_CREDENTIALS_POLICY_INVALID` (`credentials.unconfigured`) | Missing/invalid `/etc/agent-credentials/trust-anchor.json`, wrong `kind`, `SUN_LEN >= 100`, or broken **Root chain**. | Install `0644 root:root` `trust-anchor.json` with `kind: "broker-client"`, short `socketPath`, and `0755`/`0750` socket parent in a **Root chain**. |
| `DOMAIN_CREDENTIALS_UNAVAILABLE` | Broker stopped, socket unreachable, caller not in `allowedPeerUids`, `brokerUid` mismatch, non-empty env (bypassed **Launch shim**), or `op` custody/SHA-256 failure. | Check broker status, `allowedPeerUids`/`brokerUid`, invoke `/usr/local/bin/credentials`, and verify `opPath` (`0755 root:root`) and `opSha256`. |
| Broker startup: `hardening failed` | Started as UID/GID `0`, holds supplementary group `0`, or failed `PR_SET_DUMPABLE=0` / cap clear. | Run as non-root `cred-broker` with `--clear-groups` (zero supplementary groups) and only `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`. |
| Broker startup: `manifest-unreadable` | `broker-manifest.json` missing, not `0440 root:cred-broker`, inside git, or outside a **Root chain**. | Set `0440 root:cred-broker` on `broker-manifest.json` inside `0755 root:root` `/etc/agent-credentials`. |
| Broker startup: `manifest-invalid` | Invalid JSON, unknown keys, non-disjoint UIDs, invalid `socketMode`, or bad SHA-256 digest. | Fix `/etc/agent-credentials/broker-manifest.json` per Section 3 with pairwise disjoint UIDs. |
| Broker startup: `stateRoot` custody failed | `stateRoot` under `/tmp` or `/var/tmp`, not `0700 cred-broker:cred-broker`, or `/var/lib/agent-credentials` not `0755 root:root`. | Keep `/var/lib/agent-credentials` `0755 root:root` (no `StateDirectory=`) and `state/` `0700 cred-broker:cred-broker`. |
