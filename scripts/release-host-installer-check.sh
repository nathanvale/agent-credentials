#!/bin/sh
set -eu
refuse() {
  printf 'release-host-installer-check: %s Repair: %s\n' "$1" "$2" >&2
  exit 1
}
require_readable() {
  [ -f "$1/$2" ] && [ -r "$1/$2" ] || refuse "Cannot read $2 in $1." "$3"
}
remove_staging() {
  [ -z "$prefix" ] || sudo rm -rf "$prefix"
  [ -z "$staging" ] || rm -rf "$staging"
}
[ "$#" -eq 1 ] || refuse "Missing platform." "pass darwin-arm64, linux-x64 or linux-arm64."
[ -n "${RELEASE_VERSION:-}" ] && [ -n "${DIST_DIR:-}" ] || refuse "RELEASE_VERSION or DIST_DIR is unset." "set both to the release version and the Release archive folder."
scripts_dir="$(cd "$(dirname "$0")" && pwd -P)"
installer="$scripts_dir/host-installer.sh"
archive="agent-credentials-v$RELEASE_VERSION-$1.tar.gz"
archive_repair="rerun bun run release:archive for $1, then rerun this check."
temp_repair="free space or fix permissions in the temp folder, then rerun this check."
require_readable "$DIST_DIR" SHA256SUMS.txt "$archive_repair"
require_readable "$DIST_DIR" "$archive" "$archive_repair"
require_readable "$scripts_dir" host-installer.sh "restore scripts/host-installer.sh beside this check from the repository, then rerun this check."
sha="$(awk -v name="$archive" '$2 == name { print $1; exit }' "$DIST_DIR/SHA256SUMS.txt" 2>/dev/null)" || refuse "Could not read the digest for $archive from SHA256SUMS.txt." "$archive_repair"
[ -n "$sha" ] || refuse "SHA256SUMS.txt has no digest for $archive." "$archive_repair"
staging=""
prefix=""
trap remove_staging EXIT
temp_root="${TMPDIR:-/tmp}"
staging="$(mktemp -d "${temp_root%/}/release-host-installer-check.XXXXXX" 2>/dev/null)" || refuse "Could not make a staging folder in the temp folder." "$temp_repair"
src="$staging/from"
out="$staging/out"
failure="$(mkdir "$src" "$out" 2>&1)" || refuse "Could not make the from and out folders in the staging folder ($failure)." "$temp_repair"
failure="$(cp "$DIST_DIR/$archive" "$DIST_DIR/SHA256SUMS.txt" "$src/" 2>&1)" || refuse "Could not copy $archive and SHA256SUMS.txt into the staging folder ($failure)." "$temp_repair"
failure="$(cp "$installer" "$src/host-installer.sh" 2>&1)" || refuse "Could not copy host-installer.sh into the staging folder ($failure)." "$temp_repair"
sh "$installer" stage --version "v$RELEASE_VERSION" --from-dir "$src" --out-dir "$out" --skip-attestation --sha256 "$sha"
case "$1" in
  linux-*)
    failure="$(sudo mkdir -m 0755 "$staging/prefix" 2>&1)" || refuse "Could not make a root-owned prefix in the staging folder ($failure)." "$temp_repair"
    prefix="$staging/prefix"
    set -- --prefix "$prefix"
    ;;
  *) set -- ;;
esac
sudo sh "$out/host-installer.sh" install --version "v$RELEASE_VERSION" --sha256 "$sha" --from-dir "$out" "$@"
sh "$installer" check --version "v$RELEASE_VERSION" "$@"
