#!/bin/sh
set -eu
refuse() {
  printf 'release-host-installer-check: %s Repair: %s\n' "$1" "$2" >&2
  exit 1
}
[ "$#" -eq 1 ] || refuse "Missing platform." "pass darwin-arm64, linux-x64 or linux-arm64."
[ -n "${RELEASE_VERSION:-}" ] && [ -n "${DIST_DIR:-}" ] || refuse "RELEASE_VERSION or DIST_DIR is unset." "set both to the release version and the Release archive folder."
installer="$(cd "$(dirname "$0")" && pwd -P)/host-installer.sh"
archive="agent-credentials-v$RELEASE_VERSION-$1.tar.gz"
sha="$(awk -v name="$archive" '$2 == name { print $1; exit }' "$DIST_DIR/SHA256SUMS.txt")"
[ -n "$sha" ] || refuse "SHA256SUMS.txt has no digest for $archive." "rerun bun run release:archive for $1, then rerun this check."
src="$(mktemp -d)"
out="$(mktemp -d)"
trap 'rm -rf "$src" "$out"' EXIT
cp "$DIST_DIR/$archive" "$DIST_DIR/SHA256SUMS.txt" "$src/"
cp "$installer" "$src/host-installer.sh"
sh "$installer" stage --version "v$RELEASE_VERSION" --from-dir "$src" --out-dir "$out" --skip-attestation --sha256 "$sha"
sudo sh "$out/host-installer.sh" install --version "v$RELEASE_VERSION" --sha256 "$sha" --from-dir "$out"
sh "$installer" check --version "v$RELEASE_VERSION"
