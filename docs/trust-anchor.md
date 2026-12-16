# macOS Trust Anchor Setup and Migration Guide

This guide configures the public macOS **Release build** of `credentials` behind a fixed **Root-owned** **Trust anchor** at `/private/etc/agent-credentials/trust-anchor.json`, migrates an existing user-owned `~/.local/bin/credentials` install, and verifies custody live.

Replace `<owner>` with your macOS short username (`id -un`). Keep every **Credential policy** and **Tool secret map** host-owned outside git.

## Security Model and Custody Layout

| Path | Owner | Mode | Role |
| --- | --- | --- | --- |
| `/usr/local/libexec/agent-credentials/credentials-bin` | `root:wheel` | `0755` | Compiled **Release build** binary (`autoload* = false`, **Hardened runtime**, zero entitlements) |
| `/usr/local/libexec/agent-credentials/credentials-provisioner` | `root:wheel` | `0755` | Compiled C **Keychain provisioner** (**Hardened runtime**, zero entitlements; secret on stdin only) |
| `/usr/local/bin/credentials` | `root:wheel` | `0755` | Compiled C **Native launcher** (`__RESTRICT,__restrict`, **Hardened runtime**, zero entitlements, FD 3 **Keychain pipe**) |
| `/private/etc/agent-credentials/` | `root:wheel` | `0755` | Ancestor folder in the **Root chain** holding the **Trust anchor** and **Credential policy** |
| `/private/etc/agent-credentials/policy.json` | `root:wheel` | `0400` + APFS read ACL | Host-owned **Credential policy** (max 256 KiB; outside git) |
| `/private/etc/agent-credentials/trust-anchor.json` | `root:wheel` | `0644` (or `0444`) | Fixed `local-macos` **Trust anchor** (max 64 KiB; outside git) |
| `/Users/<owner>/.local/state/agent-credentials` | `<owner>` | `0700` | Runtime `stateRoot` for **Journal** and **Pending case** records |

Before the **Trust anchor** exists, `--help`, `--version`, and `--discover*` exit `0` without reading the **Trust anchor** or `stateRoot`. Operational commands (`check`, `exec`, `pending`) refuse through `credentials.unconfigured` (`DOMAIN_CREDENTIALS_POLICY_INVALID`, `repair-custody`) and never fall back to `~/.config/` or `XDG_CONFIG_HOME`.

If you are migrating from an existing `~/.local/bin/credentials` install, complete Section 5 step 1 to stop callers and drain any **Pending case** records before starting Section 1.

## 1. Compile the Release Build and Native Launcher

Run `bun run build:release` from the repository root after `bun install`. It compiles `src/builds/release.ts` with `autoloadDotenv`, `autoloadBunfig`, `autoloadTsconfig`, and `autoloadPackageJson` disabled, compiles the C17 **Native launcher** (`native/native-launcher.c`, `native/keychain-pipe-frame.c`) with `__RESTRICT,__restrict` and OpenSSF hardening flags, and signs both binaries with **Hardened runtime** (`--options runtime`) and zero entitlements.

```sh
BUILD_DIR="$(mktemp -d)"

bun run build:release --out-dir "${BUILD_DIR}"
```

The **Native launcher** replaces the retired macOS `zsh` **Launch shim** (see [ADR 0003](adr/0003-native-launcher.md)). It links only `libSystem`, scrubs its environment to empty before lazily loading `CoreFoundation` and `Security` via `dlopen`, verifies the **Root chain** of `/usr/local/libexec/agent-credentials/credentials-bin`, launches `credentials-bin` with an empty environment, and serves Keychain lookups over the private FD 3 **Keychain pipe**.

The same build also compiles the **Keychain provisioner** (`native/keychain-provisioner.c`, `native/keychain-path.c`) as `credentials-provisioner`.

Local builds default to ad-hoc signing (`--sign -`), which changes each binary's `cdhash` on rebuild, so every rebuild needs Keychain items re-provisioned (Section 7). Releases cut by `.github/workflows/release.yml` (none published yet) are Developer ID signed and notarized, keep a stable Keychain identity across upgrades, and install with the **Host installer**; see the [Release Runbook](release-archive.md).

## 2. Install Root-Owned Binary and Native Launcher

Install the three files as `0755 root:wheel` under `/usr/local/` and remove the temporary build folder. Every ancestor folder (`/`, `/usr`, `/usr/local`, `/usr/local/bin`, `/usr/local/libexec`, `/usr/local/libexec/agent-credentials`) must be **Root-owned** (`uid 0`) and not group-writable or world-writable (`(mode & 0o022) === 0`).

> **Note:** `sudo install -d -o root -g wheel -m 0755 /usr/local/bin` changes existing folder ownership. On Intel Macs where Homebrew owns `/usr/local/bin`, inspect `ls -ld /usr/local/bin` first, because the **Root chain** requires **Root-owned** `/usr/local/bin`.

```sh
sudo install -d -o root -g wheel -m 0755 \
  /usr/local/bin \
  /usr/local/libexec \
  /usr/local/libexec/agent-credentials

sudo install -o root -g wheel -m 0755 \
  "${BUILD_DIR}/credentials-bin" \
  /usr/local/libexec/agent-credentials/credentials-bin

sudo install -o root -g wheel -m 0755 \
  "${BUILD_DIR}/credentials-provisioner" \
  /usr/local/libexec/agent-credentials/credentials-provisioner

sudo install -o root -g wheel -m 0755 \
  "${BUILD_DIR}/credentials" \
  /usr/local/bin/credentials

rm -rf "${BUILD_DIR}"
```

## 3. Install the Credential Policy with an APFS Read ACL

Create `/private/etc/agent-credentials/` (`0755 root:wheel`), install your host-owned `policy.json` (`0400 root:wheel`), clear any stale ACL entries (`chmod -N`), and grant `<owner>` a read-only APFS ACL.

```sh
OWNER="$(id -un)"

sudo install -d -o root -g wheel -m 0755 /private/etc/agent-credentials

sudo install -o root -g wheel -m 0400 \
  /path/to/staged/policy.json \
  /private/etc/agent-credentials/policy.json

sudo chmod -N /private/etc/agent-credentials/policy.json
sudo chmod +a "user:${OWNER} allow read" /private/etc/agent-credentials/policy.json

ls -lde /private/etc/agent-credentials/policy.json
```

The **Root chain** reader accepts modes `0400`, `0600`, `0440`, and `0640` on `policy.json`, but `0400 root:wheel` with a single per-user APFS `allow read` entry keeps the file readable by `<owner>` while blocking writes from same-UID processes.

> **Warning:** Never grant `write`, `append`, `delete`, `writeattr`, `writeextattr`, `writesecurity`, or `chown` to `<owner>`, `everyone`, or `group:everyone` on `/private/etc/agent-credentials/policy.json`. Any of those permissions breaks **Credential policy** immutability and fails the live custody check.

## 4. Write the Trust Anchor (with Optional Policy Digest Pinning)

Create `/private/etc/agent-credentials/trust-anchor.json` (`0644 root:wheel` or `0444 root:wheel`, max 64 KiB).

Fields accepted by the `local-macos` **Trust anchor**:

- `kind` (required): must be `"local-macos"`.
- `policyPath` (required): absolute path to the **Root-owned** **Credential policy** inside a **Root chain** (for example `/private/etc/agent-credentials/policy.json`).
- `stateRoot` (required): absolute path to the owner's runtime state folder (for example `/Users/<owner>/.local/state/agent-credentials`).
- `opPath` (optional): absolute path to the signed 1Password CLI binary, verified at runtime by the **Codesign verifier**. Defaults to `/opt/homebrew/bin/op` (Homebrew on Apple Silicon); on Intel Macs, Homebrew installs `op` at `/usr/local/bin/op`, so Intel hosts must set `opPath` explicitly (or resolve it with `command -v op`).
- `policySha256` (optional): 64-character lowercase hex **Policy digest** verified against the exact bytes read from `policy.json`'s `O_NOFOLLOW` file descriptor.

Write `/private/etc/agent-credentials/trust-anchor.json` after verifying `OP_PATH` points to your signed `op` binary (`/opt/homebrew/bin/op` on Apple Silicon or `/usr/local/bin/op` on Intel Macs; Apple Silicon hosts may omit `opPath` to use the `/opt/homebrew/bin/op` default):

```sh
OP_PATH="$(command -v op)"

cat <<EOF | sudo tee /private/etc/agent-credentials/trust-anchor.json >/dev/null
{
  "kind": "local-macos",
  "policyPath": "/private/etc/agent-credentials/policy.json",
  "stateRoot": "${HOME}/.local/state/agent-credentials",
  "opPath": "${OP_PATH}"
}
EOF

sudo chown root:wheel /private/etc/agent-credentials/trust-anchor.json
sudo chmod 0644 /private/etc/agent-credentials/trust-anchor.json
```

To pin the **Policy digest** as well, compute `POLICY_SHA256` and include `"policySha256"` (never leave `"policySha256"` empty, because an empty string is rejected as invalid):

```sh
OP_PATH="$(command -v op)"
POLICY_SHA256="$(sudo shasum -a 256 /private/etc/agent-credentials/policy.json | awk '{print $1}')"

cat <<EOF | sudo tee /private/etc/agent-credentials/trust-anchor.json >/dev/null
{
  "kind": "local-macos",
  "policyPath": "/private/etc/agent-credentials/policy.json",
  "stateRoot": "${HOME}/.local/state/agent-credentials",
  "opPath": "${OP_PATH}",
  "policySha256": "${POLICY_SHA256}"
}
EOF

sudo chown root:wheel /private/etc/agent-credentials/trust-anchor.json
sudo chmod 0644 /private/etc/agent-credentials/trust-anchor.json
```

Whenever you edit `/private/etc/agent-credentials/policy.json`, recompute `POLICY_SHA256` and update `policySha256` in `/private/etc/agent-credentials/trust-anchor.json`.

## 5. Migrate from a User-Owned `~/.local/bin/credentials` Install

Follow this order so no held **Pending case** is orphaned during cutover:

1. **Stop callers and drain pending cases first** using the existing binary:

   - Stop automated callers, scripts, and hooks invoking `~/.local/bin/credentials` before draining, and keep them stopped through cutover until step 3 removes `~/.local/bin/credentials` and step 4 completes Keychain reprovisioning and verification, so no new run starts after `pending --json` returns empty.
   - Run `pending --json`, which is read-only and lists both `held` (in-flight) and `unresolved` **Pending case** records:

     ```sh
     ~/.local/bin/credentials pending --json
     ```

   - For any `held` (in-flight) case, wait for the running command to finish and rerun `pending --json` until no `held` cases remain.
   - For any `unresolved` case (which stays listed because `pending` is read-only), inspect its record, verify the underlying command externally, and confirm no unverified side effects remain. Once the owner lease is free, rerunning `exec` for the same **Access rule** supersedes the unresolved case (if `exec` refuses with `DOMAIN_CREDENTIALS_UNRESOLVED`, follow the repair guidance emitted by the CLI), then rerun `pending --json` to confirm the list is empty before cutover. If the **Trust anchor** points at a new `stateRoot`, it does not read previous case records from an earlier state folder.

2. **Install the root-owned binary, Native launcher, Credential policy, and Trust anchor** using sections 1 through 4.
3. **Remove the legacy user-owned install** so a same-UID process cannot shadow or re-invoke it. If the old shim pointed at a separate user-owned compiled binary, remove that specific binary file as well rather than running `rm -rf` on an unowned folder:

   ```sh
   rm -f "$HOME/.local/bin/credentials"
   ```

4. **Reprovision macOS Keychain items and verify readiness before resuming callers**: For each existing `macos-keychain` **Token source** or **Keychain adapter** item, reprovision it via delete-then-create pinned solely to `/usr/local/bin/credentials` (see Section 7), and verify each label before callers resume:

   ```sh
   /usr/local/bin/credentials check --label <label> --json
   ```

5. **Resume callers by invoking `/usr/local/bin/credentials` by absolute path** from every caller, script, and hook instead of relying on `PATH` resolution.

## 6. Verify Live

### Smoke-Check Readiness

Run `check --json` through the installed **Native launcher** as your normal non-root user:

```sh
/usr/local/bin/credentials check --json
```

Confirm exit code `0` and `"causeCode": "SUCCESS_UNCHANGED"` with the expected **Secret scope** **Readiness** entries. Scope readiness never probes your Keychain items; prove each item with `check --label` (Section 7).

### Run the Attended Check 3 Custody Contract

The attended macOS contract harness (`tests/contract/live-trust-anchor.test.ts`) proves real `/private/etc/agent-credentials/` **Root chain** custody, the APFS per-user read ACL, `EACCES` on non-root rename/unlink of a root-owned canary, APFS hardlink non-DoS, `/usr/local/` binary and **Launch shim** custody, absence of `~/.local/bin/credentials`, and a negative control proving a user-owned `~/.config/` policy is refused with `DOMAIN_CREDENTIALS_POLICY_INVALID`.

#### Step 1: Provision the Two Temporary Root-Owned Check 3 Fixtures

```sh
printf 'canary\n' | sudo tee /private/etc/agent-credentials/canary.txt >/dev/null
sudo chown root:wheel /private/etc/agent-credentials/canary.txt
sudo chmod 0644 /private/etc/agent-credentials/canary.txt

cat <<EOF | sudo tee /private/etc/agent-credentials/nc-user-policy-anchor.json >/dev/null
{
  "kind": "local-macos",
  "policyPath": "${HOME}/.config/agent-credentials/nc-live-policy.json",
  "stateRoot": "${HOME}/.local/state/agent-credentials"
}
EOF
sudo chown root:wheel /private/etc/agent-credentials/nc-user-policy-anchor.json
sudo chmod 0644 /private/etc/agent-credentials/nc-user-policy-anchor.json
```

If `/Users/<owner>/.config/agent-credentials/nc-live-policy.json` does not exist, the test creates a minimal `0600` user-owned fixture for the negative control and removes it in `finally`.

#### Step 2: Run Check 3 as the Non-Root User

Run from the repository root as `<owner>`:

```sh
AGENT_CREDENTIALS_LIVE=trust-anchor bun run test tests/contract/live-trust-anchor.test.ts
```

#### Step 3: Clean Up Both Temporary Fixtures

```sh
sudo rm -f \
  /private/etc/agent-credentials/canary.txt \
  /private/etc/agent-credentials/nc-user-policy-anchor.json
```

## 7. Native Keychain Provisioning and Accepted Residual Risks

Provision every `macos-keychain` **Token source** and **Keychain adapter** item with the shipped **Keychain provisioner**, piping the secret on stdin from its source of record:

```sh
op read -n "<secret reference>" | /usr/local/libexec/agent-credentials/credentials-provisioner \
  --service <service> --account <account>
/usr/local/bin/credentials check --label <label> --json
```

Use `op read -n`, because the provisioner stores every byte and a trailing newline would reach the child. Then require `"readiness": "ready"` from `check --label` for every label that uses the item, since only a label check probes the item against its ACL. The provisioner verifies the **Root chain** of `/usr/local/bin/credentials`, builds a replacement item whose ACL trusts only that launcher, then deletes any prior item (including a rogue pre-planted one) and adds the replacement in your default keychain (pass `--keychain <path>` for another). It refuses a terminal on stdin, an empty secret, more than 65,536 bytes, and any secret on the command line. Re-run it after every ad-hoc rebuild, and once when moving to a Developer ID release (see the [Release Runbook](release-archive.md)). Never grant ACL access to `/usr/local/libexec/agent-credentials/credentials-bin` or `/usr/bin/security`. Both the **Keychain adapter** and the **Service-account adapter** read macOS Keychain items solely over the FD 3 **Keychain pipe**, with zero `/usr/bin/security` secret-read spawns.

The `local-macos` **Trust anchor** and **Native launcher** harden policy custody, environment hygiene, and Keychain access against same-UID agents inside the logged-in macOS user session. The following residual risks remain (tracked with owning tests in the [Security Ledger](security-ledger.md) and [ADR 0003](adr/0003-native-launcher.md)):

- **Owner-writable `stateRoot`:** Touch ID and the macOS login Keychain require the logged-in user session, so `stateRoot` remains writable by `<owner>`.
- **Same-UID `host-secret-file` reads:** User-owned `host-secret-file` tokens remain reachable by same-UID processes. Prefer `macos-keychain` (read through the **Keychain pipe**) on macOS or the Linux three-UID **Credential broker**.
- **Same-UID Keychain item deletion and ad-hoc `cdhash` re-pinning:** macOS allows a same-UID process to delete a login Keychain item (mitigated by re-provisioning), and ad-hoc local rebuilds change `cdhash`, so items need re-provisioning after each rebuild. Developer ID releases avoid the re-pinning but accept that any launcher signed with the production identifier satisfies the ACL ([ADR 0004](adr/0004-release-archive.md)).
- **No cryptographic `credentials-bin` binary-identity binding:** Neither the **Trust anchor** nor **Native launcher**'s `verify_target_custody` (`native/native-launcher.c`) cryptographically binds `credentials-bin` by `cdhash` or signature; it verifies root ownership, non-writable permissions, regular file type, and the `O_NOFOLLOW` ancestor chain.
- **Writable approved programs and Working folders:** User-owned approved programs and **Working folders** remain writable by same-UID processes unless they are **Root-owned** (`validateProgramCustody` accepts `uid 0`). Install approved programs under a **Root-owned** folder where possible.

## 8. Service Rules

A **Service rule** needs its own host setup: custody of the server binary and its **Working folder**, an approved token source (`macos-system-keychain` in the **System keychain** or a root-owned mode `0400` `host-secret-file`), and a **Service state folder**. See the [Service Rules Setup Guide](service-rules.md).
