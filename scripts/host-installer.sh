#!/bin/sh
set -eu
APPLE_TEAM_ID="6428AK7884"
SIGNING_IDENTIFIER_PREFIX="com.nathanvale.agent-credentials"
REPO=nathanvale/agent-credentials
WF="$REPO/.github/workflows/release.yml"
CR=credentials; CB=credentials-bin; CP=credentials-provisioner; CK=credentials-broker; HI=host-installer.sh; SM=SHA256SUMS.txt
UL=/usr/local; LD=libexec/agent-credentials
U="$HI <stage|install|check> [flags]"
FH="${AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC:-0}"
U0="$(id -u)"; OSN="$(uname -s)"; TD=; SW=0; rep="$U"
q() { "$@" >/dev/null 2>&1; }
fail() { printf 'host-installer: %s Repair: %s\n' "$1" "${2:-$rep}" >&2; exit 1; }
case "$OSN" in
  Darwin) PL=darwin-arm64; OW=root:wheel; A="$CP"; M="$CB:$LD/$CB $CP:$LD/$CP";;
  Linux) OW=0:0; A="$CK"; M="$CB:$LD/$CR $CK:$LD/credential-broker"; m="$(uname -m)"
    case "$m" in x86_64|amd64) PL=linux-x64;; aarch64|arm64) PL=linux-arm64;; *) fail "Bad arch: $m." "use x86_64 or arm64.";; esac;;
  *) fail "Bad OS: $OSN." "use macOS or Linux.";;
esac
A="$CR $CB $A $HI"; M="$M $HI:$LD/$HI $CR:bin/$CR"
cln() { [ -n "$TD" ] || return 0; [ ! -f "$TD/t" ] || while IFS= read -r f; do rm -f "$f" || :; done < "$TD/t"; rm -rf "$TD" || :; }
trap 'cln' EXIT
trap '[ "$SW" != 1 ] || { rbk; fail "Install interrupted; rolled back." "rerun install."; }; cln; exit 130' HUP INT TERM
rf() { [ -f "$1" ] && [ ! -L "$1" ] || fail "Missing $1."; }
arc() { printf 'agent-credentials-v%s-%s.tar.gz' "$1" "$PL"; }
nrt() { [ "$U0" -ne 0 ] || fail "$1 must run unprivileged." "rerun without sudo."; }
rver() { nver "$1" || fail "Bad $2." "pass X.Y.Z."; }
ngh() { q command -v gh || fail "gh required." "install gh."; }
mtd() { d="${TMPDIR:-/tmp}"; [ "$U0" -eq 0 ] && d=/tmp; TD="$(mktemp -d "$d/ac.XXXXXX")"; }
untar() { tar --no-same-owner --no-same-permissions -xzf "$1" -C "$2"; }
tstep() { printf "%s stage --version v%s --out-dir \"\$(mktemp -d)\", then run the install command it prints." "$HI" "${1:-X.Y.Z}"; }
isha() { case "$1" in ""|*[!0-9a-f]*) return 1;; esac; [ "${#1}" -eq 64 ]; }
nver() { v="${1#v}"; case "$v" in *.*.*.*) return 1;; *.*.*) ;; *) return 1;; esac; r="${v#*.}"; for p in "${v%%.*}" "${r%%.*}" "${r#*.}"; do case "$p" in 0) ;; ""|0*|*[!0-9]*) return 1;; esac; done; printf '%s' "$v"; }
vge() { printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n -c 2>/dev/null; }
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
  vb="$1"; cid="$SIGNING_IDENTIFIER_PREFIX"; case "${vb##*/}" in "$CB") cid="$cid.bin";; "$CP") cid="$cid.provisioner";; esac
  q codesign --verify --deep --strict "$vb" || fail "codesign failed: $vb."
  vn="$3"; if [ "$2" -eq 0 ]; then
    req="=identifier \"$cid\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$APPLE_TEAM_ID\""
    set -- --verify --strict; [ "$vn" -eq 1 ] && set -- "$@" --check-notarization
    q codesign "$@" --test-requirement "$req" "$vb" || fail "Dev ID failed: $vb."
  fi
  info="$(codesign -dv "$vb" 2>&1 || :)"
  printf '%s\n' "$info" | grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' || fail "No runtime flag: $vb."
  printf '%s\n' "$info" | grep -Fqx "Identifier=$cid" || fail "Bad Identifier: $vb."
  [ -z "$(codesign -d --entitlements - "$vb" 2>/dev/null || :)" ] || fail "Entitlements set: $vb."
}
vp() { [ "$OSN" = Darwin ] || return 0; for n in "$2" "$1/$CB" "$1/$CP"; do vcs "$n" "$3" "$4"; done; }
vtar() {
  if ! tv="$(tar -tvzf "$1" 2>/dev/null)" || ! tl="$(tar -tzf "$1" 2>/dev/null)"; then fail "Bad tar: $1."; fi
  vc=0; sn=
  while IFS= read -r l; do [ -n "$l" ] || continue; vc=$((vc+1)); case "$l" in -*) ;; *) fail "Non-regular entry: $l.";; esac; done <<EOF
$tv
EOF
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    ke=; for a in $A; do [ "$e" != "$a" ] || ke=1; done; [ -n "$ke" ] || fail "Bad entry: $e."
    case " $sn " in *" $e "*) fail "Duplicate entry: $e.";; esac; sn="$sn $e"
  done <<EOF
$tl
EOF
  for e in $A; do case " $sn " in *" $e "*) ;; *) fail "Missing entry: $e.";; esac; done
  [ "$vc" -eq 4 ] || fail "Need 4 entries."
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
rdrv() {
  out="$("$1" --version 2>&1)" || fail "$1 --version failed."
  f1=; f2=
  IFS=' 	' read -r f1 f2 _ <<EOF
$(printf '%s\n' "$out" | head -n 1)
EOF
  if [ "$f1" != "$CR" ] || [ -z "$f2" ] || ! nver "$f2"; then fail "Bad --version output from $1."; fi
}
vhlp() {
  out="$(BUN_BE_BUN=1 "$1" --help 2>&1)" || fail "BUN_BE_BUN failed."
  case "$out" in *"Bun is a fast JavaScript runtime"*|*"bun <command>"*) fail "BUN_BE_BUN leaked.";; esac
  case "$out" in *exec*ssh*|*ssh*exec*) ;; *) fail "Missing help.";; esac
}
chr() { [ "$U0" -ne 0 ] || chown "$OW" "$@"; }
nw() { s="$(mktemp "$1/.ac-new.XXXXXX")" && printf '%s\n' "$s" >> "$TD/t" && cp "$2" "$s" && chmod 0755 "$s" && chr "$s" && printf '%s' "$s"; }
prep() {
  b=; if [ -f "$1" ]; then b="$(mktemp "$2/.ac-prev.XXXXXX")"; printf '%s\n' "$b" >> "$TD/t"; cp -p "$1" "$b"; fi
  s="$(nw "$2" "$3")"; printf '%s\n%s\n%s\n' "$1" "$b" "$s" >> "$TD/m"
}
rbk() {
  trap '' HUP INT TERM; rk=; while IFS= read -r d && IFS= read -r b && IFS= read -r s; do
    if [ -n "$b" ]; then mv -f "$b" "$d" || rk="$rk preserved: $b;"; else rm -f "$d" || rk="$rk Remove failed: $d;"; fi; rm -f "$s" || :
  done < "$TD/m"; : > "$TD/t"
  [ -z "$rk" ] || fail "Rollback incomplete;${rk%;}."
}
adh() { codesign -dv "$1" 2>&1 | grep -Fq Signature=adhoc; }
pdir() {
  pr="pass --out-dir \"\$(mktemp -d)\"."; [ -L "$OO" ] || (umask 077; mkdir -p "$OO") || :
  okc "$OO" d "$U0" || fail "Out-dir must be a caller-owned directory, not a symlink, and not group- or world-writable: $OO." "$pr"
  OO="$(cd "$OO" && pwd -P)"; p="$OO"
  while [ -n "$p" ]; do p="${p%/*}"; fx "${p:-/}" \( -user 0 -o -user "$U0" \) \( -perm -1000 -o ! -perm -020 ! -perm -002 \) || fail "Out-dir parent writable by others: ${p:-/}." "$pr"; done
}
put() { if ! { n="$(nw "$OO" "$1")" && mv -f "$n" "$2"; }; then fail "Write failed: $2."; fi; }
cstage() {
  nrt stage; [ -n "$OV" ] && [ -n "$OO" ] || fail "Missing flags."
  case "$OV" in v*) ;; *) fail "stage requires pinned vX.Y.Z." "pass --version vX.Y.Z.";; esac
  nv="$(rver "$OV" --version)"
  [ "$OK" -eq 0 ] || [ -n "$OS" ] || fail "--skip-attestation needs --sha256." "pass --sha256."
  an="$(arc "$nv")"; rep="verify v${nv} and rerun stage."; pdir; mtd
  if [ -n "$OF" ]; then for f in "$an" "$SM" "$HI"; do rf "$OF/$f"; put "$OF/$f" "$OO/$f"; done
  else ngh; q gh release download "v$nv" --repo "$REPO" --dir "$OO" --pattern "$an" --pattern "$SM" --pattern "$HI" --clobber || fail "gh download failed."; fi
  for f in "$an" "$SM" "$HI"; do
    gf="$OO/$f"; rf "$gf"; [ "$OK" -eq 0 ] || continue; ngh
    set -- attestation verify "$gf" --repo "$REPO" --signer-workflow "$WF" --source-ref "refs/tags/v$nv" --deny-self-hosted-runners
    [ -z "$OB" ] || set -- "$@" --bundle "$OB"; [ -z "$OT" ] || set -- "$@" --custom-trusted-root "$OT"
    q gh "$@" || fail "Attest failed: $gf."
  done
  act="$(h256 "$OO/$an")"; vsum "$OO/$SM" "$an" "$act"
  [ -z "$OS" ] || [ "$act" = "$OS" ] || fail "Digest mismatch."
  vtar "$OO/$an"; mkdir "$TD/x"; untar "$OO/$an" "$TD/x"
  vp "$TD/x" "$TD/x/$CR" "$OA" "$((1-OL))"; put "$TD/x/$HI" "$OO/$HI"
  printf 'Verified %s SHA-256: %s\n  sudo sh %s install --version v%s --sha256 %s --from-dir %s\n' "$an" "$act" "$OO/$HI" "$nv" "$act" "$OO"
}
cinst() {
  [ -n "$OV" ] && [ -n "$OS" ] && [ -n "$OF" ] || fail "Missing flags."
  nv="$(rver "$OV" --version)"; rp="$(rpfx "$OP")"; rep="$(tstep "$nv")"; gusr "$rp"
  [ "$U0" -eq 0 ] || [ "$ON" -eq 1 ] || fail "install needs root." "sudo: $rep"
  an="$(arc "$nv")"; rf "$OF/$an"; mtd; cp "$OF/$an" "$TD/$an"
  [ "$(h256 "$TD/$an")" = "$OS" ] || fail "TOCTOU mismatch."
  vtar "$TD/$an"; ex="$TD/x"; mkdir -m 0700 "$ex"; untar "$TD/$an" "$ex"
  vp "$ex" "$ex/$CR" "$OA" 0
  set -- "$rp" "$rp/bin" "$rp/libexec" "$rp/$LD"
  for d do if [ ! -e "$d" ] && [ ! -L "$d" ]; then mkdir -p "$d"; chmod 0755 "$d"; chr "$d"; fi; cst "$d" d "$OU"; done
  for p in $M; do x="$rp/${p#*:}"; [ ! -L "$x" ] || fail "Symlink: $x."; [ ! -e "$x" ] || [ -f "$x" ] || fail "Not a regular file: $x."; prep "$x" "${x%/*}" "$ex/${p%%:*}"; done
  tb="$rp/bin/$CR"; if adh "$tb" && ! adh "$ex/$CR"; then
    printf 'Cutover notice: re-provision every Keychain item with %s/%s/credentials-provisioner and verify each re-provisioned label with %s/bin/credentials check --label <label> --json.\n' "$UL" "$LD" "$UL"
  fi
  SW=1; ok=1; while IFS= read -r d && IFS= read -r _ && IFS= read -r s; do
    [ "$d" = "$tb" ] && { nb="$s"; continue; }; mv -f "$s" "$d" || { ok=0; break; }
  done < "$TD/m"
  [ "$ok$ON$FH" = 111 ] && [ "$rp" != "$UL" ] && ok=0 || :
  if [ "$ok" -eq 1 ]; then mv -f "$nb" "$tb" && iv="$(rdrv "$tb")" && [ "$iv" = "$nv" ] && (vhlp "$tb") || ok=0; fi
  if [ "$ok" -ne 1 ]; then rbk; fail "Install failed; rolled back."; fi; SW=0
  if [ "$OSN" = Linux ] && q command -v systemctl; then
    for u in agent-credentials-broker.service credential-broker.service; do
      if q systemctl is-active --quiet "$u"; then printf 'Restart notice: %s is active; run sudo systemctl restart %s\n' "$u" "$u"; fi
    done
  fi
  printf 'Installed v%s into %s\n' "$nv" "$rp"
}
cchk() {
  nrt check; [ -z "$OM" ] || [ -z "$OV" ] || fail "Use --min-version or --version."
  nm=; [ -z "$OM" ] || nm="$(rver "$OM" --min-version)"; nr=; [ -z "$OV" ] || nr="$(rver "$OV" --version)"
  rp="$(rpfx "$OP")"; rep="$(tstep "${nr:-${nm:-X.Y.Z}}")"; gusr "$rp"
  if [ "$rp" = "$UL" ]; then cst / d 0; cst /usr d 0; fi
  for d in "$rp" "$rp/bin" "$rp/libexec" "$rp/$LD"; do cst "$d" d "$OU"; done
  for p in $M; do cst "$rp/${p#*:}" f "$OU"; done
  b="$rp/bin/$CR"; vp "$rp/$LD" "$b" "$OA" 0; iv="$(rdrv "$b")"
  [ -z "$nr" ] || [ "$iv" = "$nr" ] || fail "$iv != $nr."
  [ -z "$nm" ] || vge "$iv" "$nm" || fail "$iv < $nm."
  printf 'OK: v%s under %s\n' "$iv" "$rp"
}
[ "$#" -ge 1 ] || fail "Missing cmd."
cmd="$1"; shift
OV=; OM=; OO=; OF=; OB=; OT=; OS=; OP="$UL"; OU=0; OX=0; OK=0; OL=0; ON=0; OA=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-attestation) OK=1;; --offline) OL=1;; --allow-non-root-for-tests) ON=1;; --allow-adhoc-for-tests) OA=1;;
    *) [ "$#" -ge 2 ] || fail "$1 needs value."
       case "$1" in
         --version) OV="$2";; --min-version) OM="$2";; --out-dir) OO="$2";; --from-dir) OF="$2";;
         --bundle) OB="$2";; --custom-trusted-root) OT="$2";; --sha256) OS="$2";; --prefix) OP="$2";;
         --expect-uid) OU="$2"; OX=1;; *) fail "Unknown '$1'.";;
       esac; shift;;
  esac; shift
done
[ -z "$OS" ] || isha "$OS" || fail "Bad --sha256." "pass 64 hex."
case "$OU" in ""|*[!0-9]*) fail "Bad --expect-uid." "pass int.";; esac
for f in --out-dir:"$OO" --prefix:"$OP"; do case "${f#*:}" in *[[:cntrl:]]*) fail "Control character in ${f%%:*}." "pass a path with no newline.";; esac; done
case "$cmd" in stage) cstage;; install) cinst;; check) cchk;; *) fail "Unknown '$cmd'.";; esac
