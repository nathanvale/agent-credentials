# ADR 0004: Developer ID Release Archives and the Host Installer

## Status

Accepted (2026-12-11). Implemented in Spec 7 (`fc4ceca`, `8909af2`, `1dbecdb`, `8e7f815`, `7636207`). The first Developer ID signed and notarized run passed end to end on `main` ([run 48677383070](https://github.com/nathanvale/agent-credentials/actions/runs/48677383070), with fixes `a51958c` and `799f8d8`); the first `v*` tag is still pending, and the [Security Ledger](../security-ledger.md) keeps that row `open-fixable` until a tag run receipt exists. [ADR 0003](0003-native-launcher.md) stays accepted and unchanged; this record supersedes only its note that the **Keychain provisioner** was not yet shipped.

## Context

After Spec 6, a host got `credentials` only by cloning this repository and running `bun run build:release`. Three problems followed:

1. **Root chain breakage by user-space installers.** `mise` and `bun install -g` write user-writable paths, so the **Root chain** checks in the **Native launcher** and **Trust anchor** refuse them.
2. **Ad-hoc `cdhash` churn.** An ad-hoc signature binds a Keychain item ACL to one `cdhash`, so every rebuild forced the operator to re-pin every item.
3. **Manual Keychain provisioning.** Operators ran `security` delete and add commands by hand, which is easy to get wrong (`-U` keeps rogue ACL entries).

## Decision

### 1. One Developer ID identity per binary

`scripts/release-signing.ts` derives three identifiers from the prefix `com.nathanvale.agent-credentials` and Apple Team ID `6428AK7884`:

| Binary | Installed path (macOS) | Identifier |
| --- | --- | --- |
| **Native launcher** | `/usr/local/bin/credentials` | `com.nathanvale.agent-credentials` |
| **Release build** | `/usr/local/libexec/agent-credentials/credentials-bin` | `com.nathanvale.agent-credentials.bin` |
| **Keychain provisioner** | `/usr/local/libexec/agent-credentials/credentials-provisioner` | `com.nathanvale.agent-credentials.provisioner` |

Every check uses the full designated requirement, matching `src/adapters/one-password-cli.ts`:

```text
=identifier "<id>" and anchor apple generic
  and certificate 1[field.1.2.840.113635.100.6.2.6]
  and certificate leaf[field.1.2.840.113635.100.6.1.13]
  and certificate leaf[subject.OU] = "6428AK7884"
```

The two OIDs require a Developer ID intermediate and a Developer ID Application leaf, so an Apple Development certificate from the same Team ID fails. Distinct identifiers mean `credentials-bin` and `credentials-provisioner` cannot read an item pinned to the launcher, even though all three share a Team ID. `scripts/build-release.ts` refuses a non-ad-hoc `--sign` whenever `--credentials-bin-path`, `--expect-uid` or `--identifier` differs from its default, so a test build cannot be signed with a test path, UID or identifier. It does not stop a non-ad-hoc build with every default: signed with the Developer ID certificate, that build carries the production launcher identity, so the barrier is access to the signing identity (in CI, the `release` Environment secrets). `scripts/host-installer.sh` and `.github/workflows/release.yml` pin the same Team ID and prefix, and `tests/contract/release-signing.test.ts` fails if they drift.

### 2. Notarize bare Mach-O binaries without stapling

In `.github/workflows/release.yml`, `bun run build:release --sign <Developer ID>` signs all three binaries with **Hardened runtime**, a secure timestamp and zero entitlements; the job zips the build folder with `ditto -c -k` and submits it with `xcrun notarytool submit --wait`, failing unless the status is `Accepted`. `xcrun stapler` only staples app bundles, disk images and installer packages, and refuses a bare Mach-O executable. The ticket therefore lives with Apple: `host-installer.sh stage` checks it online with `codesign --check-notarization`, and the zero-network `install` step checks the signature and requirement offline.

### 3. Deterministic Release archive

`scripts/release-archive.ts` writes `agent-credentials-v<version>-<platform>.tar.gz` as a pure TypeScript USTAR archive with sorted entries, a fixed `2026-01-01T00:00:00Z` mtime, uid and gid `0`, and no extended attributes, then gzips it. Two runs produce identical bytes. It refuses a `--version` that differs from `package.json`, embeds `host-installer.sh` in every archive, and records each digest in `SHA256SUMS.txt`.

### 4. TOCTOU-proof stage and root install

The **Host installer** splits network work from root work:

```text
stage    (you, network)  download, gh attestation verify each asset, match SHA256SUMS.txt,
                         allowlist tar entries, codesign checks, print the sudo command
install  (root, offline) copy the archive into a root 0700 folder, verify --sha256 against
                         that copy, allowlist again, extract, codesign offline, swap files
check    (you, offline)  custody, signatures, and version against --min-version
```

Because `install` re-hashes its own root `0700` copy against the digest on its command line, swapping the staged archive after `stage` fails closed. `stage` refuses an out-dir that is a symlink, not owned by the caller, or group- or world-writable, or that sits under a folder another non-root user owns or can write without the sticky bit, because the printed command runs the staged `host-installer.sh` as root. `install` swaps `libexec` files first and `bin/credentials` last, checks `--version` and that `BUN_BE_BUN=1` still prints `credentials` help, and restores the previous files on any failure. It refuses test-only flags on `/usr/local`.

### 5. Shared Root chain helpers

`native/root-chain.h` and `native/root-chain.c` own the `O_NOFOLLOW` ancestor checks and the environment scrub. `native/native-launcher.c` and `native/keychain-provisioner.c` both call them, so the launcher and the provisioner verify custody the same way.

### 6. Shipped Keychain provisioner

`native/keychain-provisioner.c` reads 1 to 65,536 bytes from a non-TTY stdin, never from arguments. It checks the launcher's **Root chain**, turns off Keychain user interaction, builds the replacement item and its ACL pinned to `/usr/local/bin/credentials`, then deletes any prior item and adds the replacement in the same keychain. `scripts/native-source-scan.ts` fails `check:native` when the source has no `memset_s` call or no Annex K define. Four scanner blind spots and one masked proof assertion are `open-fixable` in the [Security Ledger](../security-ledger.md).

## Alternatives Rejected

1. **Stapled `.pkg`, `.dmg` or Homebrew Cask.** Adds a container format and an installer we do not control, only to staple a ticket that online `codesign --check-notarization` already checks.
2. **`mise` or `bun install -g`.** Installs into user-writable paths that the **Root chain** rejects.
3. **One identifier for all three binaries.** Any of them could then read items pinned to the launcher.
4. **Root fetching over the network.** Keeps `gh`, TLS and download parsing out of the root step.
5. **Resolving `latest`.** `stage` requires a pinned `vX.Y.Z`, so a host never installs a version nobody chose.

## Consequences

- Developer ID releases keep Keychain items readable across upgrades, because the ACL holds the launcher's designated requirement rather than a `cdhash`.
- **Accepted residual, launcher downgrade:** any launcher signed with identifier `com.nathanvale.agent-credentials` by Team `6428AK7884`, from any release and at any path, satisfies the item ACL. The launcher still launches only the **Root-owned** `credentials-bin`, but revoking a flawed launcher release needs a new identifier and re-provisioning every item.
- **Accepted residual, same-user script swap:** `stage` and the **Fetching installer** (`scripts/fetching-installer.sh`) keep the verified `host-installer.sh` in folders the installing user owns, and root re-checks the archive digest but not that script before running it. A process running as that user can replace it between the check and `sudo`, which is within reach of the same-user agents this design defends against; Developer ID signatures cover the binaries only. Both refuse a temporary folder that other users can write.
- **Accepted residual, add after delete:** if `SecItemAdd` fails after the prior item is deleted, that item is lost. Every failure a test can reach happens before the delete; rerun the provisioner from the secret's source of record.
- Linux archives carry the `#!/usr/bin/dash` **Launch shim** and the **Credential broker** binary and have no code signature; attestation and the archive digest are their integrity proof.
- GitHub settings this design needs (the `release` Environment, its five Apple secrets, and the `v*` tag ruleset) live outside `repository-settings.json`. The [Release Runbook](../release-archive.md) sets them up and covers bootstrap, upgrades and the Developer ID cutover.
