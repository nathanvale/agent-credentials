#!/bin/sh
set -eu
REPO=nathanvale/agent-credentials
WF="$REPO/.github/workflows/release.yml"
HI=host-installer.sh
USAGE="sh install.sh [vX.Y.Z] [--reinstall] [--verbose] [--prefix /path]"
say() { printf '%s\n' "$*"; }
fail() { printf 'install.sh: %s Repair: %s\n' "$1" "$2" >&2; exit 1; }
V=; REINSTALL=0; VERBOSE=0; PREFIX=/usr/local
while [ "$#" -gt 0 ]; do
  case "$1" in
    --reinstall) REINSTALL=1;;
    --verbose) VERBOSE=1;;
    --prefix) [ "$#" -ge 2 ] || fail "--prefix needs a value." "pass --prefix /path."; PREFIX="$2"; shift;;
    -h|--help) say "Usage: $USAGE"; exit 0;;
    v*) [ -z "$V" ] || fail "More than one version given." "pass one vX.Y.Z."; V="$1";;
    *) fail "Unknown argument '$1'." "run: $USAGE";;
  esac
  shift
done
[ "$(id -u)" -ne 0 ] || fail "install.sh is running as root." "run it without sudo; it asks for your password once, at the install step."
command -v gh >/dev/null 2>&1 || fail "GitHub CLI (gh) not found." "install gh from https://cli.github.com, run gh auth login, then rerun."
gh auth status >/dev/null 2>&1 || fail "GitHub CLI is not signed in." "run gh auth login, then rerun."
if [ -z "$V" ]; then
  V="$(gh release view --repo "$REPO" --json tagName --jq .tagName 2>/dev/null)" || V=
  [ -n "$V" ] || fail "Could not find the latest release of $REPO." "pass a version: $USAGE"
fi
case "$V" in v*.*.*) ;; *) fail "Bad version '$V'." "pass vX.Y.Z.";; esac
case "${V#v}" in *[!0-9.]*) fail "Bad version '$V'." "pass vX.Y.Z.";; esac
CURRENT="$("$PREFIX/bin/credentials" --version 2>/dev/null | head -n 1)" || CURRENT=
case "$CURRENT" in
  "credentials ${V#v}"|"credentials ${V#v} "*)
    if [ "$REINSTALL" -eq 0 ]; then
      say "agent-credentials $V is already installed. Nothing to do."
      say "To reinstall it: sh install.sh $V --reinstall"
      exit 0
    fi;;
esac
TMP="${TMPDIR:-/tmp}"; BOOT="$(mktemp -d "${TMP%/}/ac-boot.XXXXXX")"; OUT="$(mktemp -d "${TMP%/}/ac-out.XXXXXX")"
trap 'rm -rf "$BOOT" "$OUT"' EXIT
trap 'rm -rf "$BOOT" "$OUT"; exit 130' HUP INT TERM
say "Checking agent-credentials $V..."
gh release download "$V" --repo "$REPO" --pattern "$HI" --dir "$BOOT" >/dev/null 2>&1 \
  || fail "Could not download $HI from release $V." "check the release exists: gh release view $V --repo $REPO"
gh attestation verify "$BOOT/$HI" --repo "$REPO" --signer-workflow "$WF" --source-ref "refs/tags/$V" --deny-self-hosted-runners >/dev/null 2>&1 \
  || fail "$HI from release $V failed its build attestation check, so it was not run." "report this at https://github.com/$REPO/issues"
if ! STAGED="$(sh "$BOOT/$HI" stage --version "$V" --out-dir "$OUT" 2>&1)"; then
  say "$STAGED" >&2
  fail "Release $V failed verification, so nothing was installed." "follow the repair in the line above, then rerun."
fi
[ "$VERBOSE" -eq 0 ] || say "$STAGED"
SHA="$(say "$STAGED" | sed -n 's/^Verified .* SHA-256: \([0-9a-f]\{64\}\)$/\1/p')"
[ "${#SHA}" -eq 64 ] || fail "Could not read the verified checksum from $HI stage." "rerun with --verbose and report the output."
say "Verified: checksum, build attestation and signatures all match release $V."
say "Installing into $PREFIX needs your password once."
if ! INSTALLED="$(sudo sh "$OUT/$HI" install --version "$V" --sha256 "$SHA" --from-dir "$OUT" --prefix "$PREFIX" 2>&1)"; then
  say "$INSTALLED" >&2
  fail "The install step did not finish." "follow the repair in the line above, then rerun sh install.sh $V."
fi
if [ "$VERBOSE" -eq 1 ]; then say "$INSTALLED"; else say "$INSTALLED" | grep -E '^(Cutover|Restart) notice:' || :; fi
CHECK="credentials --version"; [ "$PREFIX" = /usr/local ] || CHECK="$PREFIX/bin/credentials --version"
say "Installed agent-credentials $V. Try: $CHECK"
