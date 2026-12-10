#!/bin/sh
set -eu

APPLE_TEAM_ID="6428AK7884"
SIGNING_IDENTIFIER_PREFIX="com.nathanvale.agent-credentials"
GITHUB_REPO="nathanvale/agent-credentials"
SIGNER_WORKFLOW="nathanvale/agent-credentials/.github/workflows/release.yml"
USAGE="host-installer.sh <stage|install|check> [flags]"
TD=""

cleanup_temp() { [ -n "$TD" ] && [ -d "$TD" ] && rm -rf "$TD" || true; }
trap 'cleanup_temp' EXIT HUP INT TERM

fail() { printf 'host-installer: %s Repair: %s\n' "$1" "$2" >&2; exit 1; }
reg_f() { [ -f "$1" ] && [ ! -L "$1" ] || fail "Missing $1." "$2"; }
mk_td() { TD="$(mktemp -d "${TMPDIR:-/tmp}/ac.XXXXXX")"; chmod 0700 "$TD"; }
untar() { tar --no-same-owner --no-same-permissions -xzf "$1" -C "$2"; }
two_step() { printf 'host-installer.sh stage --version v%s --out-dir /tmp/ac-stage && sudo /usr/local/libexec/agent-credentials/host-installer.sh install --version v%s --sha256 <digest> --from-dir /tmp/ac-stage' "${1:-X.Y.Z}" "${1:-X.Y.Z}"; }

is_sha() { case "$1" in *[!0-9a-f]* | "") return 1 ;; esac; [ "${#1}" -eq 64 ]; }
is_uint() { case "$1" in *[!0-9]* | "") return 1 ;; *) return 0 ;; esac; }
is_part() { case "$1" in 0) return 0 ;; "" | 0* | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }

norm_ver() {
  case "$1" in v*) nv="${1#v}" ;; *) nv="$1" ;; esac
  ma="${nv%%.*}"; r1="${nv#*.}"; [ "$r1" != "$nv" ] || return 1
  mi="${r1%%.*}"; pa="${r1#*.}"; [ "$pa" != "$r1" ] || return 1
  case "$pa" in *.*) return 1 ;; esac
  is_part "$ma" && is_part "$mi" && is_part "$pa" || return 1
  printf '%s' "$nv"
}

ver_ge() {
  a1="${1%%.*}"; ar="${1#*.}"; a2="${ar%%.*}"; a3="${ar#*.}"
  b1="${2%%.*}"; br="${2#*.}"; b2="${br%%.*}"; b3="${br#*.}"
  [ "$a1" -ne "$b1" ] && { [ "$a1" -gt "$b1" ]; return; }
  [ "$a2" -ne "$b2" ] && { [ "$a2" -gt "$b2" ]; return; }
  [ "$a3" -ge "$b3" ]
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then s="$(shasum -a 256 "$1")"
  elif command -v sha256sum >/dev/null 2>&1; then s="$(sha256sum "$1")"
  else fail "No sha256 tool." "install shasum or sha256sum."
  fi
  h="${s%% *}"
  is_sha "$h" || fail "Bad SHA-256." "check $1."
  printf '%s' "$h"
}

resolve_prefix() {
  case "$1" in /*) ;; *) fail "--prefix must be absolute." "pass absolute path." ;; esac
  rp="$1"
  while [ "$rp" != / ]; do case "$rp" in */) rp="${rp%/}" ;; *) break ;; esac; done
  if [ -d "$rp" ]; then (cd "$rp" && pwd -P); else printf '%s' "$rp"; fi
}

guard_usr() {
  [ "$1" = /usr/local ] && [ "$2" -eq 1 ] && fail "Test flags refused on /usr/local." "omit test flags." || true
}

custody() {
  [ -e "$1" ] && [ ! -L "$1" ] || fail "Missing or symlink: $1." "$4"
  f="$(find "$1" -prune -type "$2" -user "$3" ! \( -perm -020 -o -perm -002 \) 2>/dev/null || true)"
  [ -n "$f" ] || fail "Custody failed: $1." "$4"
}

verify_cs() {
  [ "$(uname -s)" = Darwin ] || return 0
  vb="$1"; cid="$SIGNING_IDENTIFIER_PREFIX"; [ "$2" = credentials-bin ] && cid="$cid.bin"
  va="$3"; vn="$4"; vr="$5"
  codesign --verify --deep --strict "$vb" >/dev/null 2>&1 || fail "codesign verify failed." "$vr"
  if [ "$va" -eq 0 ]; then
    req="=identifier \"$cid\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$APPLE_TEAM_ID\""
    set -- --verify --strict; [ "$vn" -eq 1 ] && set -- "$@" --check-notarization
    codesign "$@" --test-requirement "$req" "$vb" >/dev/null 2>&1 || fail "Developer ID check failed." "$vr"
  fi
  info="$(codesign -dv "$vb" 2>&1 || true)"
  printf '%s\n' "$info" | grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' || fail "Missing runtime flag." "$vr"
  printf '%s\n' "$info" | grep -Fqx "Identifier=$cid" || fail "Bad Identifier." "$vr"
  [ -z "$(codesign -d --entitlements - "$vb" 2>/dev/null || true)" ] || fail "Non-empty entitlements." "$vr"
}

verify_pair() {
  verify_cs "$1" credentials "$3" "$4" "$5"
  verify_cs "$2" credentials-bin "$3" "$4" "$5"
}

validate_tar() {
  tv="$(tar -tvzf "$1" 2>/dev/null)" || fail "Bad tar." "$2"
  tl="$(tar -tzf "$1" 2>/dev/null)" || fail "Bad tar." "$2"
  vc=0; tc=0; sn=""
  while IFS= read -r ln; do
    [ -n "$ln" ] || continue; vc=$((vc + 1))
    case "$ln" in -*) ;; *) fail "Non-regular tar entry." "$2" ;; esac
  done <<EOF
$tv
EOF
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    case "$e" in /* | .. | ../* | */.. | */../*) fail "Unsafe tar path." "$2" ;; esac
    case "$e" in credentials | credentials-bin | host-installer.sh) ;; *) fail "Unexpected tar entry." "$2" ;; esac
    case " $sn " in *" $e "*) fail "Duplicate tar entry." "$2" ;; esac
    sn="$sn $e"; tc=$((tc + 1))
  done <<EOF
$tl
EOF
  [ "$tc" -eq 3 ] && [ "$vc" -eq 3 ] || fail "Tar must have exact 3 entries." "$2"
}

verify_sums() {
  reg_f "$1" "$4"
  m=""; sn=""
  while IFS= read -r ln; do
    [ -n "$ln" ] || continue
    case "$ln" in *"  "*) hx="${ln%%  *}"; fn="${ln#*  }" ;; *) fail "Bad SHA256SUMS.txt." "$4" ;; esac
    is_sha "$hx" || fail "Bad digest." "$4"
    case "$fn" in "" | *" "* | *"/"* | *"	"*) fail "Bad filename." "$4" ;; esac
    case " $sn " in *" $fn "*) fail "Duplicate $fn." "$4" ;; esac
    sn="$sn $fn"; [ "$fn" = "$2" ] && m="$hx"
  done < "$1"
  [ "$m" = "$3" ] || fail "SHA256SUMS mismatch." "$4"
}

gh_verify() {
  gf="$1"; gv="$2"; gb="$3"; gt="$4"; gr="$5"
  command -v gh >/dev/null 2>&1 || fail "gh required." "install gh or pass --skip-attestation --sha256."
  set -- attestation verify "$gf" --repo "$GITHUB_REPO" --signer-workflow "$SIGNER_WORKFLOW" --source-ref "refs/tags/v$gv" --deny-self-hosted-runners
  [ -n "$gb" ] && set -- "$@" --bundle "$gb"
  [ -n "$gt" ] && set -- "$@" --custom-trusted-root "$gt"
  gh "$@" >/dev/null 2>&1 || fail "Attestation failed: $gf." "$gr"
}

read_ver() {
  out="$("$1" --version 2>&1)" || fail "$1 --version failed." "$2"
  first="$(printf '%s\n' "$out" | head -n 1)"
  f2=""
  IFS=' 	' read -r _ f2 _ <<EOF
$first
EOF
  if [ -z "$f2" ] || ! norm_ver "$f2"; then fail "Bad --version: $first." "$2"; fi
}

verify_help() {
  out="$(BUN_BE_BUN=1 "$1" --help 2>&1)" || fail "BUN_BE_BUN=1 failed." "$2"
  printf '%s\n' "$out" | grep -Fq "Bun is a fast JavaScript runtime" && fail "BUN_BE_BUN leaked Bun help." "$2"
  printf '%s\n' "$out" | grep -Fq "bun <command>" && fail "BUN_BE_BUN leaked Bun usage." "$2"
  if ! printf '%s\n' "$out" | grep -Fq "exec" || ! printf '%s\n' "$out" | grep -Fq "ssh"; then fail "Missing credentials help." "$2"; fi
}

chown_root() {
  [ "$(id -u)" -eq 0 ] || return 0
  if [ "$(uname -s)" = "Darwin" ]; then chown root:wheel "$@"; else chown 0:0 "$@"; fi
}

rollback_all() {
  pid="$1"; shift
  for t in "$@"; do
    if [ -f "$t.prev.$pid" ]; then mv -f "$t.prev.$pid" "$t" || true; else rm -f "$t" || true; fi
    rm -f "$t.new.$pid" "$t.prev.$pid" || true
  done
}

cutover_notice() {
  [ "$(uname -s)" = "Darwin" ] && [ -f "$1" ] && [ ! -L "$1" ] || return 0
  if codesign -dv "$1" 2>&1 | grep -Fq "Signature=adhoc" && ! codesign -dv "$2" 2>&1 | grep -Fq "Signature=adhoc"; then
    printf 'Cutover notice: re-provision Keychain items with /usr/local/libexec/agent-credentials/credentials-provisioner and verify /usr/local/bin/credentials check --json.\n'
  fi
}

cmd_stage() {
  [ "$(id -u)" -ne 0 ] || fail "stage must run unprivileged." "rerun without sudo."
  [ -n "$OV" ] && [ -n "$OO" ] || fail "stage needs --version and --out-dir." "$USAGE"
  nv="$(norm_ver "$OV")" || fail "Invalid --version." "pass vX.Y.Z."
  [ -z "$OS" ] || is_sha "$OS" || fail "Invalid --sha256." "pass 64 hex chars."
  [ "$OK" -eq 0 ] || [ -n "$OS" ] || fail "--skip-attestation requires --sha256." "pass --sha256."

  aname="agent-credentials-v${nv}-darwin-arm64.tar.gz"
  rep="verify release v${nv} and rerun stage."
  mkdir -p "$OO"
  if [ -n "$OF" ]; then
    reg_f "$OF/$aname" "$rep"; reg_f "$OF/SHA256SUMS.txt" "$rep"
    cp "$OF/$aname" "$OO/$aname"; cp "$OF/SHA256SUMS.txt" "$OO/SHA256SUMS.txt"
    [ -f "$OF/host-installer.sh" ] && [ ! -L "$OF/host-installer.sh" ] && cp "$OF/host-installer.sh" "$OO/host-installer.sh" || true
  else
    command -v gh >/dev/null 2>&1 || fail "gh required." "install gh or pass --from-dir."
    gh release download "v$nv" --repo "$GITHUB_REPO" --dir "$OO" --pattern "$aname" --pattern "SHA256SUMS.txt" --clobber >/dev/null 2>&1 || fail "gh download failed." "$rep"
  fi
  if [ "$OK" -eq 0 ]; then
    for af in "$OO/$aname" "$OO/SHA256SUMS.txt" "$OO/host-installer.sh"; do [ -f "$af" ] && gh_verify "$af" "$nv" "$OB" "$OT" "$rep"; done
  fi
  act="$(sha256_file "$OO/$aname")"
  verify_sums "$OO/SHA256SUMS.txt" "$aname" "$act" "$rep"
  [ -z "$OS" ] || [ "$act" = "$OS" ] || fail "Digest mismatch." "$rep"
  validate_tar "$OO/$aname" "$rep"
  mk_td; untar "$OO/$aname" "$TD"
  notar=1; [ "$OL" -eq 1 ] && notar=0
  verify_pair "$TD/credentials" "$TD/credentials-bin" "$OA" "$notar" "$rep"
  printf 'Verified %s SHA-256: %s\n  sudo /usr/local/libexec/agent-credentials/host-installer.sh install --version v%s --sha256 %s --from-dir %s\n' "$aname" "$act" "$nv" "$act" "$OO"
}

cmd_install() {
  [ -n "$OV" ] && [ -n "$OS" ] && [ -n "$OF" ] || fail "install needs --version, --sha256, --from-dir." "$USAGE"
  nv="$(norm_ver "$OV")" || fail "Invalid --version." "pass vX.Y.Z."
  is_sha "$OS" || fail "Invalid --sha256." "pass 64 hex chars."
  is_uint "$OU" || fail "Invalid --expect-uid." "pass integer."
  rp="$(resolve_prefix "$OP")"; rep="$(two_step "$nv")"
  unsafe=0
  if [ "$ON" -eq 1 ] || [ "$OA" -eq 1 ] || [ "$OU" -ne 0 ] || [ "${AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC:-0}" = 1 ]; then unsafe=1; fi
  guard_usr "$rp" "$unsafe"
  [ "$(id -u)" -eq 0 ] || [ "$ON" -eq 1 ] || fail "install requires root." "rerun with sudo: $rep"

  aname="agent-credentials-v${nv}-darwin-arm64.tar.gz"
  reg_f "$OF/$aname" "$rep"
  mk_td; cp "$OF/$aname" "$TD/$aname"
  [ "$(sha256_file "$TD/$aname")" = "$OS" ] || fail "TOCTOU digest mismatch." "$rep"
  validate_tar "$TD/$aname" "$rep"
  ex="$TD/ex"; mkdir -p "$ex"; chmod 0700 "$ex"; untar "$TD/$aname" "$ex"
  verify_pair "$ex/credentials" "$ex/credentials-bin" "$OA" 0 "$rep"

  ldir="$rp/libexec/agent-credentials"
  mkdir -p "$rp/bin" "$ldir"; chmod 0755 "$rp" "$rp/bin" "$rp/libexec" "$ldir"; chown_root "$rp/bin" "$rp/libexec" "$ldir"
  tb="$rp/bin/credentials"; tl="$ldir/credentials-bin"; ti="$ldir/host-installer.sh"; pid="$$"
  cutover_notice "$tb" "$ex/credentials"
  for t in "$tb" "$tl" "$ti"; do [ -f "$t" ] && cp -p "$t" "$t.prev.$pid" || true; done
  cp "$ex/credentials-bin" "$tl.new.$pid"; cp "$ex/host-installer.sh" "$ti.new.$pid"; cp "$ex/credentials" "$tb.new.$pid"
  chmod 0755 "$tl.new.$pid" "$ti.new.$pid" "$tb.new.$pid"; chown_root "$tl.new.$pid" "$ti.new.$pid" "$tb.new.$pid"
  ok=1
  mv -f "$tl.new.$pid" "$tl" && mv -f "$ti.new.$pid" "$ti" || ok=0
  if [ "$ok" -eq 1 ] && [ "$ON" -eq 1 ] && [ "$rp" != /usr/local ] && [ "${AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC:-0}" = 1 ]; then ok=0; fi
  [ "$ok" -eq 1 ] && { mv -f "$tb.new.$pid" "$tb" || ok=0; }
  [ "$ok" -eq 1 ] && { iv="$(read_ver "$tb" "$rep")" && [ "$iv" = "$nv" ] || ok=0; }
  [ "$ok" -eq 1 ] && { (verify_help "$tb" "$rep") || ok=0; }
  if [ "$ok" -ne 1 ]; then rollback_all "$pid" "$tb" "$tl" "$ti"; fail "Install failed; rolled back." "$rep"; fi
  rm -f "$tb.prev.$pid" "$tl.prev.$pid" "$ti.prev.$pid"
  printf 'Installed v%s into %s\n' "$nv" "$rp"
}

cmd_check() {
  [ -z "$OM" ] || [ -z "$OV" ] || fail "Use --min-version or --version." "$USAGE"
  is_uint "$OU" || fail "Invalid --expect-uid." "pass integer."
  nm=""; [ -n "$OM" ] && { nm="$(norm_ver "$OM")" || fail "Invalid --min-version." "pass X.Y.Z."; }
  nr=""; [ -n "$OV" ] && { nr="$(norm_ver "$OV")" || fail "Invalid --version." "pass X.Y.Z."; }
  rp="$(resolve_prefix "$OP")"; rep="$(two_step "${nr:-${nm:-X.Y.Z}}")"
  unsafe=0; if [ "$OA" -eq 1 ] || [ "$OU" -ne 0 ]; then unsafe=1; fi
  guard_usr "$rp" "$unsafe"
  if [ "$rp" = /usr/local ]; then custody / d 0 "$rep"; custody /usr d 0 "$rep"; fi
  ld="$rp/libexec/agent-credentials"
  for d in "$rp" "$rp/bin" "$rp/libexec" "$ld"; do custody "$d" d "$OU" "$rep"; done
  b="$rp/bin/credentials"; lb="$ld/credentials-bin"
  for f in "$b" "$lb" "$ld/host-installer.sh"; do custody "$f" f "$OU" "$rep"; done
  verify_pair "$b" "$lb" "$OA" 0 "$rep"
  iv="$(read_ver "$b" "$rep")"
  [ -z "$nr" ] || [ "$iv" = "$nr" ] || fail "Installed $iv != $nr." "$rep"
  [ -z "$nm" ] || ver_ge "$iv" "$nm" || fail "Installed $iv < $nm." "$rep"
  printf 'OK: v%s under %s\n' "$iv" "$rp"
}

[ "$#" -ge 1 ] || fail "Missing subcommand." "$USAGE"
cmd="$1"; shift
OV=""; OM=""; OO=""; OF=""; OB=""; OT=""; OS=""; OP=/usr/local; OU=0; OK=0; OL=0; ON=0; OA=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-attestation) OK=1; shift; continue ;;
    --offline) OL=1; shift; continue ;;
    --allow-non-root-for-tests) ON=1; shift; continue ;;
    --allow-adhoc-for-tests) OA=1; shift; continue ;;
  esac
  [ "$#" -ge 2 ] || fail "$1 needs value." "$USAGE"
  case "$1" in
    --version) OV="$2" ;;
    --min-version) OM="$2" ;;
    --out-dir) OO="$2" ;;
    --from-dir) OF="$2" ;;
    --bundle) OB="$2" ;;
    --custom-trusted-root) OT="$2" ;;
    --sha256) OS="$2" ;;
    --prefix) OP="$2" ;;
    --expect-uid) OU="$2" ;;
    *) fail "Unknown option '$1'." "$USAGE" ;;
  esac
  shift 2
done

case "$cmd" in
  stage) cmd_stage ;;
  install) cmd_install ;;
  check) cmd_check ;;
  *) fail "Unknown subcommand '$cmd'." "$USAGE" ;;
esac
