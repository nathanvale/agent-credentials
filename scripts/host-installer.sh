#!/bin/sh
set -eu

APPLE_TEAM_ID="6428AK7884"
SIGNING_IDENTIFIER_PREFIX="com.nathanvale.agent-credentials"
REPO="nathanvale/agent-credentials"
WF="$REPO/.github/workflows/release.yml"
CR="credentials"; CB="credentials-bin"; HI="host-installer.sh"; SM="SHA256SUMS.txt"
LD="libexec/agent-credentials"; INST="/usr/local/$LD/$HI"
USAGE="$HI <stage|install|check> [flags]"
FH="${AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC:-0}"
TD=""; PB=""; PL=""; PI=""; NB=""; NL=""; NI=""

cln() {
  [ -n "$TD" ] && [ -d "$TD" ] && rm -rf "$TD" || true
  for sf in "$PB" "$PL" "$PI" "$NB" "$NL" "$NI"; do [ -n "$sf" ] && rm -f "$sf" || true; done
}
trap 'cln' EXIT
trap 'cln; exit 130' HUP INT TERM

fail() { printf 'host-installer: %s Repair: %s\n' "$1" "$2" >&2; exit 1; }
reg_f() { [ -f "$1" ] && [ ! -L "$1" ] || fail "Missing $1." "$2"; }
no_sym() { r="$1"; shift; for x in "$@"; do [ ! -L "$x" ] || fail "Symlink: $x." "$r"; done; }
arc() { printf 'agent-credentials-v%s-darwin-arm64.tar.gz' "$1"; }
req_ver() { norm_ver "$1" || fail "Invalid $2." "pass X.Y.Z."; }
req_sha() { is_sha "$1" || fail "Invalid --sha256." "pass 64 hex chars."; }
req_uid() { is_uint "$OU" || fail "Invalid --expect-uid." "pass integer."; }
need_gh() { command -v gh >/dev/null 2>&1 || fail "gh required." "install gh."; }
mk_td() {
  if [ "$(id -u)" -eq 0 ]; then TD="$(mktemp -d /tmp/ac.XXXXXX)"; else TD="$(mktemp -d "${TMPDIR:-/tmp}/ac.XXXXXX")"; fi
  chmod 0700 "$TD"
}
untar() { tar --no-same-owner --no-same-permissions -xzf "$1" -C "$2"; }
two_step() { printf '%s stage --version v%s --out-dir /tmp/ac-stage && sudo %s install --version v%s --sha256 <digest> --from-dir /tmp/ac-stage' "$HI" "${1:-X.Y.Z}" "$INST" "${1:-X.Y.Z}"; }
is_sha() { case "$1" in ""|*[!0-9a-f]*) return 1;; esac; [ "${#1}" -eq 64 ]; }
is_uint() { case "$1" in ""|*[!0-9]*) return 1;; esac; }
is_part() { case "$1" in 0) ;; ""|0*|*[!0-9]*) return 1;; esac; }

norm_ver() {
  case "$1" in v*) nv="${1#v}";; *) nv="$1";; esac
  ma="${nv%%.*}"; r1="${nv#*.}"; [ "$r1" != "$nv" ] || return 1
  mi="${r1%%.*}"; pa="${r1#*.}"; [ "$pa" != "$r1" ] || return 1
  case "$pa" in *.*) return 1;; esac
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
  else fail "No sha256." "install shasum."
  fi
  h="${s%% *}"; is_sha "$h" || fail "Bad SHA-256." "check $1."
  printf '%s' "$h"
}
res_pfx() {
  case "$1" in /*) ;; *) fail "--prefix not absolute." "pass absolute path.";; esac
  rp="$1"; while [ "$rp" != / ]; do case "$rp" in */) rp="${rp%/}";; *) break;; esac; done
  if [ -d "$rp" ]; then (cd "$rp" && pwd -P); else printf '%s' "$rp"; fi
}
guard_usr() {
  if [ "$ON" -eq 1 ] || [ "$OA" -eq 1 ] || [ "$OU" -ne 0 ] || [ "$FH" = 1 ]; then
    lc="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
    if [ "$(id -u)" -eq 0 ] || [ "$lc" = /usr/local ]; then fail "Test flags refused as root or on /usr/local." "omit test flags."; fi
  fi
}
custody() {
  [ -e "$1" ] && [ ! -L "$1" ] || fail "Missing/symlink: $1." "$4"
  f="$(find "$1" -prune -type "$2" -user "$3" ! \( -perm -020 -o -perm -002 \) 2>/dev/null || true)"
  [ -n "$f" ] || fail "Custody failed: $1." "$4"
}

verify_cs() {
  [ "$(uname -s)" = Darwin ] || return 0
  vb="$1"; cid="$SIGNING_IDENTIFIER_PREFIX"; [ "$2" = "$CB" ] && cid="$cid.bin"
  va="$3"; vn="$4"; vr="$5"
  codesign --verify --deep --strict "$vb" >/dev/null 2>&1 || fail "codesign failed." "$vr"
  if [ "$va" -eq 0 ]; then
    req="=identifier \"$cid\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$APPLE_TEAM_ID\""
    set -- --verify --strict; [ "$vn" -eq 1 ] && set -- "$@" --check-notarization
    codesign "$@" --test-requirement "$req" "$vb" >/dev/null 2>&1 || fail "Developer ID failed." "$vr"
  fi
  info="$(codesign -dv "$vb" 2>&1 || true)"
  printf '%s\n' "$info" | grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' || fail "No runtime flag." "$vr"
  printf '%s\n' "$info" | grep -Fqx "Identifier=$cid" || fail "Bad Identifier." "$vr"
  [ -z "$(codesign -d --entitlements - "$vb" 2>/dev/null || true)" ] || fail "Entitlements set." "$vr"
}

v_pair() { verify_cs "$1" "$CR" "$3" "$4" "$5"; verify_cs "$2" "$CB" "$3" "$4" "$5"; }

v_tar() {
  tv="$(tar -tvzf "$1" 2>/dev/null)" || fail "Bad tar." "$2"
  tl="$(tar -tzf "$1" 2>/dev/null)" || fail "Bad tar." "$2"
  vc=0; tc=0; sn=""
  while IFS= read -r ln; do
    [ -n "$ln" ] || continue; vc=$((vc+1))
    case "$ln" in -*) ;; *) fail "Non-regular tar." "$2";; esac
  done <<EOF
$tv
EOF
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    case "$e" in /*|..|../*|*/..|*/../*) fail "Unsafe path." "$2";; esac
    case "$e" in "$CR"|"$CB"|"$HI") ;; *) fail "Unexpected entry." "$2";; esac
    case " $sn " in *" $e "*) fail "Duplicate entry." "$2";; esac
    sn="$sn $e"; tc=$((tc+1))
  done <<EOF
$tl
EOF
  [ "$tc" -eq 3 ] && [ "$vc" -eq 3 ] || fail "Tar needs 3 entries." "$2"
}
v_sums() {
  reg_f "$1" "$4"; m=""; sn=""
  while IFS= read -r ln; do
    [ -n "$ln" ] || continue
    case "$ln" in *"  "*) hx="${ln%%  *}"; fn="${ln#*  }";; *) fail "Bad $SM." "$4";; esac
    is_sha "$hx" || fail "Bad digest." "$4"
    case "$fn" in ""|*" "*|*"/"*|*"	"*) fail "Bad filename." "$4";; esac
    case " $sn " in *" $fn "*) fail "Duplicate $fn." "$4";; esac
    sn="$sn $fn"; [ "$fn" != "$2" ] || m="$hx"
  done < "$1"
  [ "$m" = "$3" ] || fail "$SM mismatch." "$4"
}
gh_verify() {
  gf="$1"; gv="$2"; gb="$3"; gt="$4"; gr="$5"; need_gh
  set -- attestation verify "$gf" --repo "$REPO" --signer-workflow "$WF" --source-ref "refs/tags/v$gv" --deny-self-hosted-runners
  [ -z "$gb" ] || set -- "$@" --bundle "$gb"
  [ -z "$gt" ] || set -- "$@" --custom-trusted-root "$gt"
  gh "$@" >/dev/null 2>&1 || fail "Attest failed: $gf." "$gr"
}
read_ver() {
  out="$("$1" --version 2>&1)" || fail "$1 --version failed." "$2"
  first="$(printf '%s\n' "$out" | head -n 1)"; f1=""; f2=""
  IFS=' 	' read -r f1 f2 _ <<EOF
$first
EOF
  if [ "$f1" != "$CR" ] || [ -z "$f2" ] || ! norm_ver "$f2"; then fail "Bad --version: $first." "$2"; fi
}

v_help() {
  out="$(BUN_BE_BUN=1 "$1" --help 2>&1)" || fail "BUN_BE_BUN=1 failed." "$2"
  case "$out" in *"Bun is a fast JavaScript runtime"*|*"bun <command>"*) fail "BUN_BE_BUN leaked." "$2";; esac
  case "$out" in *exec*ssh*|*ssh*exec*) ;; *) fail "Missing credentials help." "$2";; esac
}

chr() {
  [ "$(id -u)" -eq 0 ] || return 0
  if [ "$(uname -s)" = "Darwin" ]; then chown root:wheel "$@"; else chown 0:0 "$@"; fi
}

bk() { [ -f "$1" ] || return 0; bf="$(mktemp "$2/.ac-prev.XXXXXX")"; cp -p "$1" "$bf"; printf '%s' "$bf"; }
st() { sf="$(mktemp "$2/.ac-new.XXXXXX")"; cp "$1" "$sf"; chmod 0755 "$sf"; chr "$sf"; printf '%s' "$sf"; }
rb() {
  if [ -n "$2" ] && [ -f "$2" ]; then mv -f "$2" "$1" || true; else rm -f "$1" || true; fi
  [ -n "$3" ] && rm -f "$3" || true; [ -n "$2" ] && rm -f "$2" || true
}

cutover() {
  [ "$(uname -s)" = Darwin ] && [ -f "$1" ] && [ ! -L "$1" ] || return 0
  if codesign -dv "$1" 2>&1 | grep -Fq "Signature=adhoc" && ! codesign -dv "$2" 2>&1 | grep -Fq "Signature=adhoc"; then
    printf 'Cutover notice: re-provision with /usr/local/%s/credentials-provisioner and verify /usr/local/bin/credentials check --json.\n' "$LD"
  fi
}

cmd_stage() {
  [ "$(id -u)" -ne 0 ] || fail "stage must run unprivileged." "rerun without sudo."
  [ -n "$OV" ] && [ -n "$OO" ] || fail "Missing stage flags." "$USAGE"
  nv="$(req_ver "$OV" --version)"; [ -z "$OS" ] || req_sha "$OS"
  [ "$OK" -eq 0 ] || [ -n "$OS" ] || fail "--skip-attestation requires --sha256." "pass --sha256."
  an="$(arc "$nv")"; rep="verify v${nv} and rerun stage."; mkdir -p "$OO"
  if [ -n "$OF" ]; then
    reg_f "$OF/$an" "$rep"; reg_f "$OF/$SM" "$rep"; cp "$OF/$an" "$OF/$SM" "$OO/"
    if [ -f "$OF/$HI" ] && [ ! -L "$OF/$HI" ]; then cp "$OF/$HI" "$OO/$HI"; fi
  else
    need_gh
    gh release download "v$nv" --repo "$REPO" --dir "$OO" --pattern "$an" --pattern "$SM" --pattern "$HI" --clobber >/dev/null 2>&1 || fail "gh download failed." "$rep"
  fi
  if [ "$OK" -eq 0 ]; then
    for af in "$OO/$an" "$OO/$SM" "$OO/$HI"; do if [ -f "$af" ]; then gh_verify "$af" "$nv" "$OB" "$OT" "$rep"; fi; done
  fi
  act="$(sha256_file "$OO/$an")"; v_sums "$OO/$SM" "$an" "$act" "$rep"
  [ -z "$OS" ] || [ "$act" = "$OS" ] || fail "Digest mismatch." "$rep"
  v_tar "$OO/$an" "$rep"; mk_td; untar "$OO/$an" "$TD"
  notar=1; [ "$OL" -eq 0 ] || notar=0
  v_pair "$TD/$CR" "$TD/$CB" "$OA" "$notar" "$rep"
  runner="sh $OO/$HI"; [ ! -f "$INST" ] || [ -L "$INST" ] || runner="$INST"
  printf 'Verified %s SHA-256: %s\n  sudo %s install --version v%s --sha256 %s --from-dir %s\n' "$an" "$act" "$runner" "$nv" "$act" "$OO"
}

cmd_install() {
  [ -n "$OV" ] && [ -n "$OS" ] && [ -n "$OF" ] || fail "Missing install flags." "$USAGE"
  nv="$(req_ver "$OV" --version)"; req_sha "$OS"; req_uid
  rp="$(res_pfx "$OP")"; rep="$(two_step "$nv")"; guard_usr "$rp"
  [ "$(id -u)" -eq 0 ] || [ "$ON" -eq 1 ] || fail "install needs root." "sudo: $rep"
  an="$(arc "$nv")"; reg_f "$OF/$an" "$rep"; mk_td; cp "$OF/$an" "$TD/$an"
  [ "$(sha256_file "$TD/$an")" = "$OS" ] || fail "TOCTOU digest mismatch." "$rep"
  v_tar "$TD/$an" "$rep"; ex="$TD/ex"; mkdir -p "$ex"; chmod 0700 "$ex"; untar "$TD/$an" "$ex"
  v_pair "$ex/$CR" "$ex/$CB" "$OA" 0 "$rep"
  ld="$rp/$LD"; no_sym "$rep" "$rp" "$rp/bin" "$rp/libexec" "$ld"
  mkdir -p "$rp/bin" "$ld"; chmod 0755 "$rp" "$rp/bin" "$rp/libexec" "$ld"; chr "$rp/bin" "$rp/libexec" "$ld"
  custody "$rp/bin" d "$OU" "$rep"; custody "$ld" d "$OU" "$rep"
  tb="$rp/bin/$CR"; tl="$ld/$CB"; ti="$ld/$HI"; no_sym "$rep" "$tb" "$tl" "$ti"
  cutover "$tb" "$ex/$CR"
  PB="$(bk "$tb" "$rp/bin")"; PL="$(bk "$tl" "$ld")"; PI="$(bk "$ti" "$ld")"
  NB="$(st "$ex/$CR" "$rp/bin")"; NL="$(st "$ex/$CB" "$ld")"; NI="$(st "$ex/$HI" "$ld")"
  ok=1
  mv -f "$NL" "$tl" && mv -f "$NI" "$ti" || ok=0
  if [ "$ok" -eq 1 ] && [ "$ON" -eq 1 ] && [ "$rp" != /usr/local ] && [ "$FH" = 1 ]; then ok=0; fi
  [ "$ok" -eq 1 ] && { mv -f "$NB" "$tb" || ok=0; }
  [ "$ok" -eq 1 ] && { iv="$(read_ver "$tb" "$rep")" && [ "$iv" = "$nv" ] || ok=0; }
  [ "$ok" -eq 1 ] && { (v_help "$tb" "$rep") || ok=0; }
  if [ "$ok" -ne 1 ]; then
    rb "$tb" "$PB" "$NB"; rb "$tl" "$PL" "$NL"; rb "$ti" "$PI" "$NI"
    fail "Install failed; rolled back." "$rep"
  fi
  for pf in "$PB" "$PL" "$PI"; do [ -z "$pf" ] || rm -f "$pf"; done
  PB=""; PL=""; PI=""; NB=""; NL=""; NI=""
  printf 'Installed v%s into %s\n' "$nv" "$rp"
}
cmd_check() {
  [ -z "$OM" ] || [ -z "$OV" ] || fail "Use --min-version or --version." "$USAGE"; req_uid
  nm=""; [ -z "$OM" ] || nm="$(req_ver "$OM" --min-version)"
  nr=""; [ -z "$OV" ] || nr="$(req_ver "$OV" --version)"
  rp="$(res_pfx "$OP")"; rep="$(two_step "${nr:-${nm:-X.Y.Z}}")"; guard_usr "$rp"
  if [ "$rp" = /usr/local ]; then custody / d 0 "$rep"; custody /usr d 0 "$rep"; fi
  ld="$rp/$LD"; b="$rp/bin/$CR"; lb="$ld/$CB"
  for d in "$rp" "$rp/bin" "$rp/libexec" "$ld"; do custody "$d" d "$OU" "$rep"; done
  for f in "$b" "$lb" "$ld/$HI"; do custody "$f" f "$OU" "$rep"; done
  v_pair "$b" "$lb" "$OA" 0 "$rep"; iv="$(read_ver "$b" "$rep")"
  [ -z "$nr" ] || [ "$iv" = "$nr" ] || fail "$iv != $nr." "$rep"
  [ -z "$nm" ] || ver_ge "$iv" "$nm" || fail "$iv < $nm." "$rep"
  printf 'OK: v%s under %s\n' "$iv" "$rp"
}
[ "$#" -ge 1 ] || fail "Missing subcommand." "$USAGE"
cmd="$1"; shift
OV=""; OM=""; OO=""; OF=""; OB=""; OT=""; OS=""; OP=/usr/local; OU=0; OK=0; OL=0; ON=0; OA=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-attestation) OK=1; shift; continue;; --offline) OL=1; shift; continue;;
    --allow-non-root-for-tests) ON=1; shift; continue;; --allow-adhoc-for-tests) OA=1; shift; continue;;
  esac
  [ "$#" -ge 2 ] || fail "$1 needs value." "$USAGE"
  case "$1" in
    --version) OV="$2";; --min-version) OM="$2";; --out-dir) OO="$2";;
    --from-dir) OF="$2";; --bundle) OB="$2";; --custom-trusted-root) OT="$2";;
    --sha256) OS="$2";; --prefix) OP="$2";; --expect-uid) OU="$2";;
    *) fail "Unknown '$1'." "$USAGE";;
  esac
  shift 2
done
case "$cmd" in stage) cmd_stage;; install) cmd_install;; check) cmd_check;; *) fail "Unknown '$cmd'." "$USAGE";; esac
