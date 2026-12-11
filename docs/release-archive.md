# Release Runbook: Publishing, Installing and Upgrading

This runbook publishes a signed **Release archive**, installs it on a fresh host with the **Host installer**, moves an ad-hoc macOS host to Developer ID signing, and checks an install from a consumer repository. The design and its residual risks are in [ADR 0004](2026-12-10-release-archive.md) and the [Security Ledger](security-ledger.md).

Status: the workflow, installer and provisioner are shipped and tested, and the first Developer ID signed and notarized run passed (run 48677383070), but no `v*` tag has happened yet. Until the first release, install from source with the [macOS Trust Anchor Setup and Migration Guide](trust-anchor.md).

## What a Release Contains

Each tag publishes three archives, `SHA256SUMS.txt`, a standalone `host-installer.sh`, and `install.sh` (the **Fetching installer**), each with a GitHub Artifact Attestation.

| Archive | `/usr/local/bin/credentials` | `/usr/local/libexec/agent-credentials/` |
| --- | --- | --- |
| `darwin-arm64` | **Native launcher** | `credentials-bin`, `credentials-provisioner`, `host-installer.sh` |
| `linux-x64`, `linux-arm64` | `#!/usr/bin/dash` **Launch shim** | `credentials`, `credential-broker`, `host-installer.sh` |

Files are `0755`, owned by `root:wheel` on macOS and `root:root` on Linux. The macOS archive needs Apple silicon and macOS 13 or later (Bun's floor).

## 1. One-Time GitHub Setup

`repository-settings.json` models only the branch ruleset, so set these by hand in the repository settings. Environments, required reviewers, tag rulesets and attestations are free on this public repository.

1. **`release` Environment.** Settings, Environments, New environment `release`. Add yourself as the required reviewer and limit deployments to the `main` branch and tags matching `v*.*.*`.
2. **Five Apple secrets in that Environment only**, set from stdin so no value enters shell history:

   ```sh
   R=nathanvale/agent-credentials
   base64 -i <developer-id>.p12 | gh secret set APPLE_DEVELOPER_ID_P12_BASE64 --env release -R "$R"
   gh secret set APPLE_DEVELOPER_ID_P12_PASSWORD --env release -R "$R"
   base64 -i <AuthKey>.p8 | gh secret set APPLE_NOTARY_KEY_P8_BASE64 --env release -R "$R"
   gh secret set APPLE_NOTARY_KEY_ID --env release -R "$R"
   gh secret set APPLE_NOTARY_ISSUER_ID --env release -R "$R"
   ```

   The `.p12` holds exactly one `Developer ID Application` identity for Team `6428AK7884`; the `.p8` is an App Store Connect API key for `notarytool`.
3. **`v*` tag ruleset.** Settings, Rules, Rulesets, New tag ruleset targeting `v*`: restrict creation, update and deletion, with yourself as the only bypass.

Rehearse before the first tag. A dry run builds ad-hoc archives with no secrets; `dry_run=false` waits for your approval, then signs, notarizes and runs the live sibling ACL proof without publishing:

```sh
gh workflow run release.yml --ref main -f dry_run=true
gh workflow run release.yml --ref main -f dry_run=false
```

A green `dry_run=false` run is the receipt the ledger's Developer ID row needs.

## 2. Cut a Release with Changesets

`.changeset/config.json` sets `privatePackages.tag: false`, so Changesets never creates the git tag; you push it.

1. On a branch from `origin/main`, consume the pending changesets and bump `package.json`:

   ```sh
   bunx changeset version
   bunx changeset add --empty
   bun run check:pr
   ```

   The version pull request changes `package.json`, a gated path, but has no changeset left after `changeset version`, so the `--empty` changeset keeps `check:changesets` green.
2. Open the pull request titled `chore(release): version X.Y.Z` and squash-merge it into `main`.
3. Fetch `main`, check that its tip is the version squash commit, then tag that commit and push the tag:

   ```sh
   git fetch origin main
   git log -1 --format='%H %s' origin/main
   git tag vX.Y.Z <squash commit>
   git push origin vX.Y.Z
   ```

   The workflow refuses a tag that is not on `main` or that differs from `v` plus the `package.json` version.
4. Approve the `release` deployment. The publish job attests every asset and runs `gh release create`.

## 3. Bootstrap a Fresh Host

Use this on a host with no install yet (`mac-mini`, a new Linux host). It needs `gh`, signed in with `gh auth login`.

### One command

```sh
R=nathanvale/agent-credentials; V="$(gh release view -R "$R" --json tagName -q .tagName)" && cd "$(mktemp -d)" && gh release download "$V" -R "$R" -p install.sh && gh attestation verify install.sh -R "$R" --signer-workflow "$R/.github/workflows/release.yml" --source-ref "refs/tags/$V" --deny-self-hosted-runners && sh install.sh "$V"
```

`install.sh` runs only after its own attestation check passes for that tag. Set `V=vX.Y.Z` instead of the lookup to pin a version. It checks the attestation of `host-installer.sh` before running it, runs `stage` in a fresh private folder, then asks for your password once for `install`, which runs with a clean environment and `PATH=/usr/bin:/bin:/usr/sbin:/sbin`:

```text
Checking agent-credentials vX.Y.Z...
Verified: checksum, build attestation and Developer ID signatures match release vX.Y.Z.
Installing into /usr/local needs your password once.
Installed agent-credentials vX.Y.Z. Try: credentials --version
```

On Linux the second line names only the checksum and build attestation. `install.sh` prints any `Cutover notice:` or `Restart notice:` from `install`; `--verbose` also shows the digest and every `stage` and `install` line. Every refusal names its cause and its repair, and nothing privileged runs before every check passes.

### Step by step

The standalone `host-installer.sh` is the first thing you will run, so verify it before it runs:

```sh
V=vX.Y.Z
BOOT="$(mktemp -d)"
if gh release download "$V" -R nathanvale/agent-credentials -p host-installer.sh -D "$BOOT" &&
  gh attestation verify "$BOOT/host-installer.sh" -R nathanvale/agent-credentials \
    --signer-workflow nathanvale/agent-credentials/.github/workflows/release.yml \
    --source-ref "refs/tags/$V" --deny-self-hosted-runners; then
  sh "$BOOT/host-installer.sh" stage --version "$V" --out-dir "$(mktemp -d)"
else
  echo "Refused: host-installer.sh was not downloaded and verified, so it did not run. Repair: check the version and gh auth status, then rerun this block." >&2
fi
```

The installer runs only after the download and the attestation check both pass; a failure stops with the cause above and never runs an unverified file.

Without `gh` on the host, verify the file on a trusted machine and compare `shasum -a 256` (or `sha256sum`) against that digest; `SHA256SUMS.txt` lists only the archives.

`stage` attests the archive, `SHA256SUMS.txt` and the installer, checks signatures, replaces the staged installer with the copy inside the verified archive, and prints one line:

```text
sudo sh <out-dir>/host-installer.sh install --version vX.Y.Z --sha256 <hex> --from-dir <out-dir>
```

Run that line exactly. Use a fresh `"$(mktemp -d)"` out-dir because root runs the staged script: in a shared or fixed folder another user could replace `host-installer.sh` after `stage` checked it. `stage` refuses an out-dir that is a symlink, not owned by you, or group- or world-writable, and one under a folder that another non-root user owns or can write without the sticky bit. `install` needs no network.

On macOS, continue with the [macOS Trust Anchor Setup and Migration Guide](trust-anchor.md) from section 3; on Linux, with the [Linux Credential Broker Setup Guide](credential-broker.md).

Air-gapped hosts pass `--from-dir <folder with the three assets>` plus either `--bundle <file> --custom-trusted-root <file>` or `--skip-attestation --sha256 <hex>` with a digest you got out of band. Add `--offline` to skip the online notarization check.

## 4. Upgrade an Installed Host

Run the one command from section 3 again. Step by step, the installed installer is **Root-owned**, so it needs no bootstrap check:

```sh
/usr/local/libexec/agent-credentials/host-installer.sh stage --version vX.Y.Z --out-dir "$(mktemp -d)"
```

Then run the printed `sudo` line. A failed install restores the previous files and says `Install failed; rolled back.`

## 5. Move a macOS Host from Ad-Hoc to Developer ID

An ad-hoc install binds each Keychain item to one launcher `cdhash`, so the first Developer ID launcher cannot read any existing item until you re-provision it.

1. **Stop callers and drain.** Stop every caller of `/usr/local/bin/credentials`, then repeat until the list is empty (see section 5 of the [macOS Trust Anchor Setup and Migration Guide](trust-anchor.md) for `held` and `unresolved` cases):

   ```sh
   /usr/local/bin/credentials pending --json
   ```

2. **List the items.** From your **Credential policy**, note the service and account of every `keychain://` reference and every `macos-keychain` **Token source**, and every label that uses one. Note the commit of your current build for rollback.
3. **Install the release** with section 3 (a source install has no host installer, so section 4 does not apply). `install` prints `Cutover notice:` because the old launcher shows `Signature=adhoc`.
4. **Re-provision every item** by piping the secret from its source of record:

   ```sh
   op read -n "<secret reference>" | /usr/local/libexec/agent-credentials/credentials-provisioner \
     --service <service> --account <account>
   ```

   Use `op read -n`, because the provisioner stores every byte and a trailing newline would reach the child. The provisioner pins the item to `/usr/local/bin/credentials` in your default keychain, refuses a terminal on stdin, and never takes the secret as an argument.
5. **Verify**, then resume callers by absolute path:

   ```sh
   /usr/local/bin/credentials check --label <label> --json
   /usr/local/libexec/agent-credentials/host-installer.sh check --min-version X.Y.Z
   ```

   Run the first command for every label noted in step 2 and require `"readiness": "ready"` for each. It probes each item through the new launcher, so Keychain enforces the item ACL; scope readiness in plain `check --json` probes a stand-in account, never your items.

**Rollback.** Fix forward first: re-run step 4 for any label step 5 does not report ready. To return to the ad-hoc build, rebuild the noted commit with `bun run build:release`, reinstall it with sections 1 and 2 of the [macOS Trust Anchor Setup and Migration Guide](trust-anchor.md), and re-provision every item with that build's `credentials-provisioner`, since items pinned to the Developer ID launcher are unreadable to an ad-hoc one.

## 6. Linux Notes

- **CPU.** Bun 1.4 ships one x64 runtime that needs SSE4.2 (Intel Nehalem, AMD Bulldozer or newer) and picks AVX2 code paths at run time; the `-baseline` target names are aliases of that binary, so no separate baseline archive exists. Check with `grep -m1 -o sse4_2 /proc/cpuinfo`. Source: [Bun CPU requirements](https://github.com/oven-sh/bun/blob/bun-v1.4.5/docs/installation.mdx), at the Bun version this repository pins.
- **Restart the broker after an upgrade.** `install` prints `Restart notice:` for each active unit (`agent-credentials-broker.service` or `credential-broker.service`); run the `sudo systemctl restart` it names.

## 7. Consumer Doctor in `the-world-library`

Do not install `agent-credentials` through `mise`. Add a task to `.config/mise.toml` that checks the **Root-owned** install:

```toml
[tasks."credentials:doctor"]
description = "Check the root-owned agent-credentials install"
run = "/usr/local/libexec/agent-credentials/host-installer.sh check --min-version 0.1.0"
```

`mise run credentials:doctor` exits `0` with `OK: v<version> under /usr/local`, or names the failed check with a `Repair:` line giving the `stage` and `sudo install` commands.
