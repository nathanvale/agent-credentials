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
trap remove_staging EXIT
staging="$(mktemp -d "${TMPDIR:-/tmp}/release-host-installer-check.XXXXXX" 2>/dev/null)" || refuse "Could not make a staging folder in the temp folder." "$temp_repair"
src="$staging/from"
out="$staging/out"
failure="$(mkdir "$src" "$out" 2>&1)" || refuse "Could not make the from and out folders in the staging folder ($failure)." "$temp_repair"
failure="$(cp "$DIST_DIR/$archive" "$DIST_DIR/SHA256SUMS.txt" "$src/" 2>&1)" || refuse "Could not copy $archive and SHA256SUMS.txt into the staging folder ($failure)." "$temp_repair"
failure="$(cp "$installer" "$src/host-installer.sh" 2>&1)" || refuse "Could not copy host-installer.sh into the staging folder ($failure)." "$temp_repair"
sh "$installer" stage --version "v$RELEASE_VERSION" --from-dir "$src" --out-dir "$out" --skip-attestation --sha256 "$sha"
case "${RUNNER_ENVIRONMENT:-}" in
  github-hosted)
    if ! { sudo -n chown 0:0 /usr/local/bin && sudo -n chmod 0755 /usr/local/bin; }; then
      refuse "Could not give the GitHub-hosted runner's /usr/local/bin root custody." "give /usr/local/bin owner 0:0 and mode 0755 with passwordless sudo, then rerun this check."
    fi
    ;;
esac
sudo sh "$out/host-installer.sh" install --version "v$RELEASE_VERSION" --sha256 "$sha" --from-dir "$out"
sh "$installer" check --version "v$RELEASE_VERSION"
