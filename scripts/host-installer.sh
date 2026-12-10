#!/bin/sh
set -eu
APPLE_TEAM_ID="6428AK7884"
SIGNING_IDENTIFIER_PREFIX="com.nathanvale.agent-credentials"
REPO=nathanvale/agent-credentials
WF="$REPO/.github/workflows/release.yml"
CR=credentials; CB=credentials-bin; CP=credentials-provisioner; HI=host-installer.sh; SM=SHA256SUMS.txt
UL=/usr/local; LD=libexec/agent-credentials
U="$HI <stage|install|check> [flags]"
FH="${AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC:-0}"
U0="$(id -u)"; OSN="$(uname -s)"; TD=
clr() { PB=; PL=; PP=; PI=; NB=; NL=; NP=; NI=; }; clr
cln() { [ -z "$TD" ] || rm -rf "$TD" || :; for f in "$PB" "$PL" "$PP" "$PI" "$NB" "$NL" "$NP" "$NI"; do [ -z "$f" ] || rm -f "$f" || :; done; }
trap 'cln' EXIT
trap 'cln; exit 130' HUP INT TERM
q() { "$@" >/dev/null 2>&1; }
fail() { printf 'host-installer: %s Repair: %s\n' "$1" "${2:-$rep}" >&2; exit 1; }
rf() { [ -f "$1" ] && [ ! -L "$1" ] || fail "Missing $1."; }
arc() { printf 'agent-credentials-v%s-darwin-arm64.tar.gz' "$1"; }
rver() { nver "$1" || fail "Bad $2." "pass X.Y.Z."; }
rsha() { isha "$1" || fail "Bad --sha256." "pass 64 hex."; }
ruid() { case "$OU" in ""|*[!0-9]*) fail "Bad --expect-uid." "pass int.";; esac; }
ngh() { q command -v gh || fail "gh required." "install gh."; }
mtd() { d="${TMPDIR:-/tmp}"; [ "$U0" -eq 0 ] && d=/tmp; TD="$(mktemp -d "$d/ac.XXXXXX")"; chmod 0700 "$TD"; }
untar() { tar --no-same-owner --no-same-permissions -xzf "$1" -C "$2"; }
tstep() { printf "%s stage --version v%s --out-dir \"\$(mktemp -d)\", then run the install command it prints." "$HI" "${1:-X.Y.Z}"; }
isha() { case "$1" in ""|*[!0-9a-f]*) return 1;; esac; [ "${#1}" -eq 64 ]; }
ipart() { case "$1" in 0) ;; ""|0*|*[!0-9]*) return 1;; esac; }
nver() {
  case "$1" in v*) nv="${1#v}";; *) nv="$1";; esac
  a="${nv%%.*}"; r="${nv#*.}"; [ "$r" != "$nv" ] || return 1
  b="${r%%.*}"; c="${r#*.}"; [ "$c" != "$r" ] || return 1
  case "$c" in *.*) return 1;; esac
  ipart "$a" && ipart "$b" && ipart "$c" || return 1; printf '%s' "$nv"
}
vge() {
  IFS=. read -r a1 a2 a3 <<EOF
$1
EOF
  IFS=. read -r b1 b2 b3 <<EOF
$2
EOF
  [ "$a1" -ne "$b1" ] && { [ "$a1" -gt "$b1" ]; return; }
  [ "$a2" -ne "$b2" ] && { [ "$a2" -gt "$b2" ]; return; }
  [ "$a3" -ge "$b3" ]
}
h256() {
  if q command -v shasum; then s="$(shasum -a 256 "$1")"; elif q command -v sha256sum; then s="$(sha256sum "$1")"; else fail "No sha256." "install shasum."; fi
  h="${s%% *}"; isha "$h" || fail "Bad SHA-256." "check $1."; printf '%s' "$h"
}
rpfx() {
  case "$1" in /*) ;; *) fail "--prefix not abs." "pass /path.";; esac
  rp="$1"; while [ "$rp" != / ] && [ "${rp%/}" != "$rp" ]; do rp="${rp%/}"; done
  cur=; rem="${rp#/}"
  while [ -n "$rem" ]; do
    seg="${rem%%/*}"; [ "$seg" = "$rem" ] && rem= || rem="${rem#*/}"; [ -n "$seg" ] || continue
    case "$seg" in .|..) fail "--prefix not canonical." "omit . and ..";; esac
    cur="$cur/$seg"; [ ! -L "$cur" ] || fail "Symlink in --prefix: $cur." "use real path."
  done
  if [ -d "$rp" ]; then cd "$rp" && pwd -P; else printf '%s' "${cur:-/}"; fi
}
gusr() {
  [ "$ON$OA$OX" = 000 ] && [ "$FH" != 1 ] && return 0
  if [ "$U0" -eq 0 ] || [ "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" = "$UL" ]; then fail "Test flags refused on $UL or as root." "omit test flags."; fi
}
fx() { f="$1"; shift; [ -n "$(find "$f" -prune "$@" 2>/dev/null)" ]; }
okc() { [ ! -L "$1" ] && fx "$1" -type "$2" -user "$3" ! -perm -020 ! -perm -002; }
cst() { okc "$1" "$2" "$3" || fail "Custody failed: $1."; }
vcs() {
  [ "$OSN" = Darwin ] || return 0
  vb="$1"; cid="$SIGNING_IDENTIFIER_PREFIX"; case "$2" in "$CB") cid="$cid.bin";; "$CP") cid="$cid.provisioner";; esac; va="$3"; vn="$4"
  q codesign --verify --deep --strict "$vb" || fail "codesign failed."
  if [ "$va" -eq 0 ]; then
    req="=identifier \"$cid\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$APPLE_TEAM_ID\""
    set -- --verify --strict; [ "$vn" -eq 1 ] && set -- "$@" --check-notarization
    q codesign "$@" --test-requirement "$req" "$vb" || fail "Dev ID failed."
  fi
  info="$(codesign -dv "$vb" 2>&1 || true)"
  printf '%s\n' "$info" | grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' || fail "No runtime."
  printf '%s\n' "$info" | grep -Fqx "Identifier=$cid" || fail "Bad Identifier."
  [ -z "$(codesign -d --entitlements - "$vb" 2>/dev/null || true)" ] || fail "Entitlements set."
}
vp() { va="$1"; vn="$2"; shift 2; for n in "$CR" "$CB" "$CP"; do vcs "$1" "$n" "$va" "$vn"; shift; done; }
vtar() {
  if ! tv="$(tar -tvzf "$1" 2>/dev/null)" || ! tl="$(tar -tzf "$1" 2>/dev/null)"; then fail "Bad tar."; fi
  vc=0; tc=0; sn=
  while IFS= read -r l; do [ -n "$l" ] || continue; vc=$((vc+1)); case "$l" in -*) ;; *) fail "Non-reg tar.";; esac; done <<EOF
$tv
EOF
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    case "$e" in "$CR"|"$CB"|"$CP"|"$HI") ;; *) fail "Bad entry.";; esac
    case " $sn " in *" $e "*) fail "Dup entry.";; esac; sn="$sn $e"; tc=$((tc+1))
  done <<EOF
$tl
EOF
  [ "$tc$vc" = 44 ] || fail "Need 4 entries."
}
vsum() {
  rf "$1"; m=; sn=
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    case "$l" in *"  "*) hx="${l%%  *}"; fn="${l#*  }";; *) fail "Bad $SM.";; esac
    isha "$hx" || fail "Bad digest."
    case "$fn" in ""|*" "*|*"/"*|*"	"*) fail "Bad name.";; esac
    case " $sn " in *" $fn "*) fail "Dup $fn.";; esac
    sn="$sn $fn"; [ "$fn" != "$2" ] || m="$hx"
  done < "$1"
  [ "$m" = "$3" ] || fail "$SM mismatch."
}
ghv() {
  gf="$1"; gv="$2"; gb="$3"; gt="$4"; ngh
  set -- attestation verify "$gf" --repo "$REPO" --signer-workflow "$WF" --source-ref "refs/tags/v$gv" --deny-self-hosted-runners
  [ -z "$gb" ] || set -- "$@" --bundle "$gb"; [ -z "$gt" ] || set -- "$@" --custom-trusted-root "$gt"
  q gh "$@" || fail "Attest failed: $gf."
}
rdrv() {
  out="$("$1" --version 2>&1)" || fail "$1 --version failed."
  f1=; f2=
  IFS=' 	' read -r f1 f2 _ <<EOF
$(printf '%s\n' "$out" | head -n 1)
EOF
  if [ "$f1" != "$CR" ] || [ -z "$f2" ] || ! nver "$f2"; then fail "Bad --version."; fi
}
vhlp() {
  out="$(BUN_BE_BUN=1 "$1" --help 2>&1)" || fail "BUN_BE_BUN failed."
  case "$out" in *"Bun is a fast JavaScript runtime"*|*"bun <command>"*) fail "BUN_BE_BUN leaked.";; esac
  case "$out" in *exec*ssh*|*ssh*exec*) ;; *) fail "Missing help.";; esac
}
chr() { [ "$U0" -eq 0 ] || return 0; g=0:0; [ "$OSN" = Darwin ] && g=root:wheel; chown "$g" "$@"; }
bk() { [ -f "$1" ] || return 0; bf="$(mktemp "$2/.ac-prev.XXXXXX")"; cp -p "$1" "$bf"; printf '%s' "$bf"; }
st() { sf="$(mktemp "$2/.ac-new.XXXXXX")" && cp "$1" "$sf" && chmod 0755 "$sf" && chr "$sf" && printf '%s' "$sf"; }
rb() {
  if [ -n "$2" ] && [ -f "$2" ]; then mv -f "$2" "$1" || { re=1; rk="${rk:+$rk, }$2"; printf 'host-installer: Restore failed %s; preserved: %s\n' "$1" "$2" >&2; }
  else rm -f "$1" || { re=1; printf 'host-installer: Remove failed %s\n' "$1" >&2; }; fi
  [ -n "$3" ] && rm -f "$3" || true
}
adh() { codesign -dv "$1" 2>&1 | grep -Fq Signature=adhoc; }
cutover() {
  [ "$OSN" = Darwin ] && [ -f "$1" ] && [ ! -L "$1" ] || return 0
  if adh "$1" && ! adh "$2"; then
    printf 'Cutover notice: re-provision with %s/%s/credentials-provisioner and verify %s/bin/credentials check --json.\n' "$UL" "$LD" "$UL"
  fi
}
pdir() {
  pr="pass --out-dir \"\$(mktemp -d)\"."; [ -L "$OO" ] || (umask 077; mkdir -p "$OO") || :
  okc "$OO" d "$U0" || fail "Out-dir not a private, unlinked folder you own: $OO." "$pr"
  OO="$(cd "$OO" && pwd -P)"; p="$OO"
  while [ -n "$p" ]; do p="${p%/*}"; fx "${p:-/}" \( -user 0 -o -user "$U0" \) \( -perm -1000 -o ! -perm -020 ! -perm -002 \) || fail "Out-dir parent writable by others: ${p:-/}." "$pr"; done
}
put() { if ! { NI="$(st "$1" "$OO")" && mv -f "$NI" "$2"; }; then fail "Write failed: $2."; fi; }
cstage() {
  [ "$U0" -ne 0 ] || fail "stage must run unprivileged." "rerun without sudo."
  [ -n "$OV" ] && [ -n "$OO" ] || fail "Missing flags." "$U"
  case "$OV" in v*) ;; *) fail "stage requires pinned vX.Y.Z." "pass --version vX.Y.Z.";; esac
  nv="$(rver "$OV" --version)"; [ -z "$OS" ] || rsha "$OS"
  [ "$OK" -eq 0 ] || [ -n "$OS" ] || fail "--skip-attestation needs --sha256." "pass --sha256."
  an="$(arc "$nv")"; rep="verify v${nv} and rerun stage."; pdir
  if [ -n "$OF" ]; then for f in "$an" "$SM" "$HI"; do rf "$OF/$f"; put "$OF/$f" "$OO/$f"; done
  else ngh; q gh release download "v$nv" --repo "$REPO" --dir "$OO" --pattern "$an" --pattern "$SM" --pattern "$HI" --clobber || fail "gh download failed."; fi
  for f in "$an" "$SM" "$HI"; do rf "$OO/$f"; [ "$OK" -eq 1 ] || ghv "$OO/$f" "$nv" "$OB" "$OT"; done
  act="$(h256 "$OO/$an")"; vsum "$OO/$SM" "$an" "$act"
  [ -z "$OS" ] || [ "$act" = "$OS" ] || fail "Digest mismatch."
  vtar "$OO/$an"; mtd; untar "$OO/$an" "$TD"
  vp "$OA" "$((1-OL))" "$TD/$CR" "$TD/$CB" "$TD/$CP"; put "$TD/$HI" "$OO/$HI"
  printf 'Verified %s SHA-256: %s\n  sudo sh %s install --version v%s --sha256 %s --from-dir %s\n' "$an" "$act" "$OO/$HI" "$nv" "$act" "$OO"
}
cinst() {
  [ -n "$OV" ] && [ -n "$OS" ] && [ -n "$OF" ] || fail "Missing flags." "$U"
  nv="$(rver "$OV" --version)"; rsha "$OS"; ruid
  rp="$(rpfx "$OP")"; rep="$(tstep "$nv")"; gusr "$rp"
  [ "$U0" -eq 0 ] || [ "$ON" -eq 1 ] || fail "install needs root." "sudo: $rep"
  an="$(arc "$nv")"; rf "$OF/$an"; mtd; cp "$OF/$an" "$TD/$an"
  [ "$(h256 "$TD/$an")" = "$OS" ] || fail "TOCTOU mismatch."
  vtar "$TD/$an"; ex="$TD/ex"; mkdir "$ex"; chmod 0700 "$ex"; untar "$TD/$an" "$ex"
  vp "$OA" 0 "$ex/$CR" "$ex/$CB" "$ex/$CP"
  ld="$rp/$LD"; set -- "$rp" "$rp/bin" "$rp/libexec" "$ld"
  for d do if [ ! -e "$d" ] && [ ! -L "$d" ]; then mkdir -p "$d"; chmod 0755 "$d"; chr "$d"; fi; cst "$d" d "$OU"; done
  tb="$rp/bin/$CR"; tl="$ld/$CB"; tp="$ld/$CP"; ti="$ld/$HI"
  for x in "$tb" "$tl" "$tp" "$ti"; do if [ -L "$x" ] || { [ -e "$x" ] && [ ! -f "$x" ]; }; then fail "Not a regular file: $x."; fi; done
  cutover "$tb" "$ex/$CR"
  PB="$(bk "$tb" "$rp/bin")"; PL="$(bk "$tl" "$ld")"; PP="$(bk "$tp" "$ld")"; PI="$(bk "$ti" "$ld")"
  NB="$(st "$ex/$CR" "$rp/bin")"; NL="$(st "$ex/$CB" "$ld")"; NP="$(st "$ex/$CP" "$ld")"; NI="$(st "$ex/$HI" "$ld")"
  ok=1; mv -f "$NL" "$tl" && mv -f "$NP" "$tp" && mv -f "$NI" "$ti" || ok=0
  [ "$ok$ON$FH" = 111 ] && [ "$rp" != "$UL" ] && ok=0 || true
  if [ "$ok" -eq 1 ]; then mv -f "$NB" "$tb" && iv="$(rdrv "$tb")" && [ "$iv" = "$nv" ] && (vhlp "$tb") || ok=0; fi
  if [ "$ok" -ne 1 ]; then
    re=0; rk=; rb "$tb" "$PB" "$NB"; rb "$tl" "$PL" "$NL"; rb "$tp" "$PP" "$NP"; rb "$ti" "$PI" "$NI"; clr
    [ "$re" -eq 0 ] || fail "Rollback incomplete; preserved: ${rk:-none}."
    fail "Install failed; rolled back."
  fi
  printf 'Installed v%s into %s\n' "$nv" "$rp"
}
cchk() {
  [ "$U0" -ne 0 ] || fail "check must run unprivileged." "rerun without sudo."
  [ -z "$OM" ] || [ -z "$OV" ] || fail "Use --min-version or --version." "$U"; ruid
  nm=; [ -z "$OM" ] || nm="$(rver "$OM" --min-version)"; nr=; [ -z "$OV" ] || nr="$(rver "$OV" --version)"
  rp="$(rpfx "$OP")"; rep="$(tstep "${nr:-${nm:-X.Y.Z}}")"; gusr "$rp"
  if [ "$rp" = "$UL" ]; then cst / d 0; cst /usr d 0; fi
  ld="$rp/$LD"; b="$rp/bin/$CR"; lb="$ld/$CB"; lp="$ld/$CP"
  for d in "$rp" "$rp/bin" "$rp/libexec" "$ld"; do cst "$d" d "$OU"; done
  for f in "$b" "$lb" "$lp" "$ld/$HI"; do cst "$f" f "$OU"; done
  vp "$OA" 0 "$b" "$lb" "$lp"; iv="$(rdrv "$b")"
  [ -z "$nr" ] || [ "$iv" = "$nr" ] || fail "$iv != $nr."
  [ -z "$nm" ] || vge "$iv" "$nm" || fail "$iv < $nm."
  printf 'OK: v%s under %s\n' "$iv" "$rp"
}
[ "$#" -ge 1 ] || fail "Missing cmd." "$U"
cmd="$1"; shift
rep=; OV=; OM=; OO=; OF=; OB=; OT=; OS=; OP="$UL"; OU=0; OX=0; OK=0; OL=0; ON=0; OA=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-attestation) OK=1;; --offline) OL=1;; --allow-non-root-for-tests) ON=1;; --allow-adhoc-for-tests) OA=1;;
    *) [ "$#" -ge 2 ] || fail "$1 needs value." "$U"
       case "$1" in
         --version) OV="$2";; --min-version) OM="$2";; --out-dir) OO="$2";; --from-dir) OF="$2";;
         --bundle) OB="$2";; --custom-trusted-root) OT="$2";; --sha256) OS="$2";; --prefix) OP="$2";;
         --expect-uid) OU="$2"; OX=1;; *) fail "Unknown '$1'." "$U";;
       esac; shift;;
  esac; shift
done
case "$cmd" in stage) cstage;; install) cinst;; check) cchk;; *) fail "Unknown '$cmd'." "$U";; esac
