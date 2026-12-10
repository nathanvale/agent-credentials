#!/bin/sh
set -eu
APPLE_TEAM_ID="6428AK7884"
SIGNING_IDENTIFIER_PREFIX="com.nathanvale.agent-credentials"
R=nathanvale/agent-credentials;WF="$R/.github/workflows/release.yml"
CR=credentials;CB=credentials-bin;CK=credentials-broker;BR=credential-broker;HI=host-installer.sh;SM=SHA256SUMS.txt
UL=/usr/local;LD=libexec/agent-credentials;INST="$UL/$LD/$HI";U="$HI <stage|install|check> [flags]";REP="$U"
FH="${AC_HOST_INSTALLER_FAULT_AFTER_LIBEXEC:-0}";U0="$(id -u)";OSN="$(uname -s)";TD=
q() { "$@" >/dev/null 2>&1; }
fail() { printf 'host-installer: %s Repair: %s\n' "$1" "${2:-$REP}" >&2; exit 1; }
case "$OSN" in
  Darwin) PL=darwin-arm64;LB="$CB";OW=root:wheel;N=3;;
  Linux) LB="$CR";OW=0:0;N=4
    case "$(uname -m)" in x86_64|amd64) PL=linux-x64;; aarch64|arm64) PL=linux-arm64;; *) fail "Bad arch." "use x86_64/arm64.";; esac;;
  *) fail "Bad OS." "use macOS/Linux.";;
esac
cln() { [ -n "$TD" ] || return 0; [ ! -f "$TD/t" ] || while IFS= read -r f; do rm -f "$f" || true; done < "$TD/t"; rm -rf "$TD" || true; }
trap 'cln' EXIT
trap 'cln; exit 130' HUP INT TERM
rf() { [ -f "$1" ] && [ ! -L "$1" ] || fail "Missing $1."; }
rver() { nver "$1" || fail "Bad $2." "pass X.Y.Z."; }
nrt() { [ "$U0" -ne 0 ] || fail "$1 must run unprivileged." "rerun without sudo."; }
ngh() { q command -v gh || fail "gh required." "install gh."; }
mtd() { d="${TMPDIR:-/tmp}"; [ "$U0" -ne 0 ] || d=/tmp; TD="$(mktemp -d "$d/ac.XXXXXX")"; chmod 0700 "$TD"; }
ut() { tar --no-same-owner --no-same-permissions -xzf "$1" -C "$2"; }
ts() { printf '%s stage --version v%s --out-dir /tmp/ac-stage && sudo %s install --version v%s --sha256 <digest> --from-dir /tmp/ac-stage' "$HI" "${1:-X.Y.Z}" "$INST" "${1:-X.Y.Z}"; }
isha() { case "$1" in ""|*[!0-9a-f]*) return 1;; esac; [ "${#1}" -eq 64 ]; }
nver() { v="${1#v}"; case "$v" in *.*.*.*) return 1;; *.*.*) ;; *) return 1;; esac; r="${v#*.}"; for p in "${v%%.*}" "${r%%.*}" "${r#*.}"; do case "$p" in 0) ;; ""|0*|*[!0-9]*) return 1;; esac; done; printf '%s' "$v"; }
vge() { printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n -c 2>/dev/null; }
h256() {
  if q command -v sha256sum; then s="$(sha256sum "$1")"; elif q command -v shasum; then s="$(shasum -a 256 "$1")"; else fail "No sha256." "install sha256sum."; fi
  h="${s%% *}"; isha "$h" || fail "Bad SHA-256." "check $1."; printf '%s' "$h"
}
rpfx() {
  case "$1" in /*) ;; *) fail "--prefix not abs." "pass /path.";; esac
  p="$1"; while [ "$p" != / ] && [ "${p%/}" != "$p" ]; do p="${p%/}"; done
  c=;r="${p#/}"
  while [ -n "$r" ]; do
    g="${r%%/*}"; [ "$g" = "$r" ] && r= || r="${r#*/}"; [ -n "$g" ] || continue
    case "$g" in .|..) fail "--prefix bad." "omit . and ..";; esac
    c="$c/$g"; [ ! -L "$c" ] || fail "Symlink in --prefix: $c." "use real path."
  done
  if [ -d "$p" ]; then (cd "$p" && pwd -P); else printf '%s' "${c:-/}"; fi
}
gusr() { [ "$ON$OA$OX" != 000 ] || [ "$FH" = 1 ] || return 0; lc="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"; [ "$U0" -ne 0 ] && [ "$lc" != "$UL" ] || fail "Test flags refused." "omit test flags."; }
okc() { [ -e "$1" ] && [ ! -L "$1" ] && [ -n "$(find "$1" -prune -type "$2" -user "$3" ! \( -perm -020 -o -perm -002 \) 2>/dev/null || true)" ]; }
cst() { okc "$1" "$2" "$3" || fail "Custody failed: $1."; }
iok() { for d in / /usr "$UL" "$UL/libexec" "$UL/$LD"; do okc "$d" d 0 || return 1; done; okc "$INST" f 0; }
vcs() {
  [ "$OSN" = Darwin ] || return 0
  vb="$1";id="$2";va="$3";vn="$4"
  q codesign --verify --deep --strict "$vb" || fail "codesign."
  if [ "$va" -eq 0 ]; then
    req="=identifier \"$id\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$APPLE_TEAM_ID\""
    set -- --verify --strict; [ "$vn" -eq 1 ] && set -- "$@" --check-notarization
    q codesign "$@" --test-requirement "$req" "$vb" || fail "Dev ID."
  fi
  i="$(codesign -dv "$vb" 2>&1 || true)"
  printf '%s\n' "$i" | grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' || fail "No runtime."
  printf '%s\n' "$i" | grep -Fqx "Identifier=$id" || fail "Bad id."
  [ -z "$(codesign -d --entitlements - "$vb" 2>/dev/null || true)" ] || fail "Entitlements."
}
vp() { vcs "$1" "$SIGNING_IDENTIFIER_PREFIX" "$3" "$4"; vcs "$2" "$SIGNING_IDENTIFIER_PREFIX.bin" "$3" "$4"; }
vtar() {
  if ! tv="$(tar -tvzf "$1" 2>/dev/null)" || ! tl="$(tar -tzf "$1" 2>/dev/null)"; then fail "Bad tar."; fi
  vc=0;tc=0;sn=
  while IFS= read -r l; do [ -n "$l" ] || continue; vc=$((vc+1)); case "$l" in -*) ;; *) fail "Non-reg.";; esac; done <<EOF
$tv
EOF
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    case "$e" in "$CR"|"$CB"|"$HI") ;; "$CK") [ "$OSN" = Linux ] || fail "Bad entry.";; *) fail "Bad entry.";; esac
    case " $sn " in *" $e "*) fail "Dup.";; esac; sn="$sn $e"; tc=$((tc+1))
  done <<EOF
$tl
EOF
  [ "$tc$vc" = "$N$N" ] || fail "Need $N."
}
vsum() {
  rf "$1";m=;sn=
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    case "$l" in *"  "*) x="${l%%  *}";n="${l#*  }";; *) fail "Bad $SM.";; esac
    isha "$x" || fail "Bad digest."
    case "$n" in ""|*" "*|*"/"*|*"	"*) fail "Bad name.";; esac
    case " $sn " in *" $n "*) fail "Dup.";; esac; sn="$sn $n"; [ "$n" != "$2" ] || m="$x"
  done < "$1"
  [ "$m" = "$3" ] || fail "$SM mismatch."
}
rdrv() {
  o="$("$1" --version 2>&1)" || fail "--version."
  f1=;f2=
  IFS=' 	' read -r f1 f2 _ <<EOF
$o
EOF
  if [ "$f1" != "$CR" ] || [ -z "$f2" ] || ! nver "$f2"; then fail "Bad --version."; fi
}
vhlp() {
  o="$(BUN_BE_BUN=1 "$1" --help 2>&1)" || fail "BUN_BE_BUN."
  case "$o" in *"Bun is a fast JavaScript runtime"*|*"bun <command>"*) fail "BUN_BE_BUN leaked.";; esac
  case "$o" in *exec*ssh*|*ssh*exec*) ;; *) fail "No help.";; esac
}
chr() { [ "$U0" -ne 0 ] || chown "$OW" "$@"; }
prep() {
  bf=; if [ -f "$1" ]; then bf="$(mktemp "$2/.ac-prev.XXXXXX")"; cp -p "$1" "$bf"; printf '%s\n' "$bf" >> "$TD/t"; fi
  sf="$(mktemp "$2/.ac-new.XXXXXX")"; cp "$3" "$sf"; chmod 0755 "$sf"; chr "$sf"; printf '%s\n' "$sf" >> "$TD/t"
  printf '%s\n%s\n%s\n' "$1" "$bf" "$sf" >> "$TD/m"
}
cstage() {
  nrt stage; [ -n "$OV" ] && [ -n "$OO" ] || fail "Missing flags."
  case "$OV" in v*) ;; *) fail "stage requires pinned vX.Y.Z." "pass --version vX.Y.Z.";; esac
  nv="$(rver "$OV" --version)"; [ "$OK" -eq 0 ] || [ -n "$OS" ] || fail "--skip-attestation needs --sha256." "pass --sha256."
  an="agent-credentials-v$nv-$PL.tar.gz"; REP="verify v$nv and rerun stage."; mkdir -p "$OO"
  if [ -z "$OF" ]; then ngh; q gh release download "v$nv" --repo "$R" --dir "$OO" --pattern "$an" --pattern "$SM" --pattern "$HI" --clobber || fail "gh download."; fi
  for f in "$an" "$SM" "$HI"; do
    if [ -n "$OF" ]; then rf "$OF/$f"; cp "$OF/$f" "$OO/$f"; fi
    rf "$OO/$f"
    if [ "$OK" -eq 0 ]; then
      ngh; set -- attestation verify "$OO/$f" --repo "$R" --signer-workflow "$WF" --source-ref "refs/tags/v$nv" --deny-self-hosted-runners
      [ -z "$OB" ] || set -- "$@" --bundle "$OB"; [ -z "$OT" ] || set -- "$@" --custom-trusted-root "$OT"
      q gh "$@" || fail "Attest."
    fi
  done
  act="$(h256 "$OO/$an")"; vsum "$OO/$SM" "$an" "$act"; [ -z "$OS" ] || [ "$act" = "$OS" ] || fail "Digest."
  vtar "$OO/$an"; mtd; ut "$OO/$an" "$TD"; vp "$TD/$CR" "$TD/$CB" "$OA" "$((1-OL))"
  rn="sh $OO/$HI"; if iok; then rn="$INST"; fi
  printf 'Verified %s SHA-256: %s\n  sudo %s install --version v%s --sha256 %s --from-dir %s\n' "$an" "$act" "$rn" "$nv" "$act" "$OO"
}
cinst() {
  [ -n "$OV" ] && [ -n "$OS" ] && [ -n "$OF" ] || fail "Missing flags."
  nv="$(rver "$OV" --version)"; rp="$(rpfx "$OP")"; REP="$(ts "$nv")"; gusr "$rp"
  [ "$U0" -eq 0 ] || [ "$ON" -eq 1 ] || fail "install needs root." "sudo: $REP"
  an="agent-credentials-v$nv-$PL.tar.gz"; rf "$OF/$an"; mtd; cp "$OF/$an" "$TD/$an"
  [ "$(h256 "$TD/$an")" = "$OS" ] || fail "TOCTOU."
  vtar "$TD/$an"; ex="$TD/ex"; mkdir -m 0700 "$ex"; ut "$TD/$an" "$ex"; vp "$ex/$CR" "$ex/$CB" "$OA" 0
  ld="$rp/$LD"; set -- "$rp" "$rp/bin" "$rp/libexec" "$ld"
  for d do if [ -e "$d" ] || [ -L "$d" ]; then cst "$d" d "$OU"; fi; done
  for d do if [ ! -d "$d" ]; then mkdir -p "$d"; chmod 0755 "$d"; chr "$d"; fi; cst "$d" d "$OU"; done
  tb="$rp/bin/$CR"
  if [ "$OSN" = Linux ]; then set -- "$CB:$CR" "$CK:$BR" "$HI:$HI"; else set -- "$CB:$CB" "$HI:$HI"; fi
  [ ! -L "$tb" ] || fail "Symlink."
  for p do [ ! -L "$ld/${p#*:}" ] || fail "Symlink."; done
  if [ "$OSN" = Darwin ] && [ -f "$tb" ] && [ ! -L "$tb" ] && codesign -dv "$tb" 2>&1 | grep -Fq "Signature=adhoc" && ! codesign -dv "$ex/$CR" 2>&1 | grep -Fq "Signature=adhoc"; then
    printf 'Cutover notice: re-provision with %s/%s/credentials-provisioner and verify %s/bin/credentials check --json.\n' "$UL" "$LD" "$UL"
  fi
  for p do prep "$ld/${p#*:}" "$ld" "$ex/${p%%:*}"; done
  prep "$tb" "$rp/bin" "$ex/$CR"
  ok=1
  while IFS= read -r d && IFS= read -r _ && IFS= read -r s; do
    [ "$d" = "$tb" ] && { nb="$s"; continue; }; mv -f "$s" "$d" || { ok=0; break; }
  done < "$TD/m"
  if [ "$ok$ON$FH" = 111 ] && [ "$rp" != "$UL" ]; then ok=0; fi
  if [ "$ok" -eq 1 ]; then if ! mv -f "$nb" "$tb" || ! iv="$(rdrv "$tb")" || [ "$iv" != "$nv" ] || ! (vhlp "$tb"); then ok=0; fi; fi
  if [ "$ok" -ne 1 ]; then
    re=0;rk=
    while IFS= read -r d && IFS= read -r b && IFS= read -r s; do
      if [ -n "$b" ] && [ -f "$b" ]; then mv -f "$b" "$d" || { re=1; rk="${rk:+$rk, }$b"; printf 'Restore failed %s; preserved: %s\n' "$d" "$b" >&2; }
      elif ! rm -f "$d"; then re=1; fi
      [ -n "$s" ] && rm -f "$s" || true
    done < "$TD/m"
    rm -f "$TD/t"; [ "$re" -eq 0 ] || fail "Rollback incomplete; preserved: ${rk:-none}."; fail "Rolled back."
  fi
  if [ "$OSN" = Linux ] && q command -v systemctl && q systemctl is-active --quiet credential-broker.service; then
    printf 'Restart notice: sudo systemctl restart credential-broker.service\n'
  fi
  printf 'Installed v%s into %s\n' "$nv" "$rp"
}
cchk() {
  nrt check; [ -z "$OM" ] || [ -z "$OV" ] || fail "Use --min-version or --version."
  nm=;nr=;[ -z "$OM" ] || nm="$(rver "$OM" --min-version)"; [ -z "$OV" ] || nr="$(rver "$OV" --version)"
  rp="$(rpfx "$OP")"; REP="$(ts "${nr:-${nm:-X.Y.Z}}")"; gusr "$rp"
  if [ "$rp" = "$UL" ]; then cst / d 0; cst /usr d 0; fi
  ld="$rp/$LD";b="$rp/bin/$CR";lb="$ld/$LB"
  for d in "$rp" "$rp/bin" "$rp/libexec" "$ld"; do cst "$d" d "$OU"; done
  set -- "$b" "$lb" "$ld/$HI"; [ "$OSN" != Linux ] || set -- "$@" "$ld/$BR"
  for f do cst "$f" f "$OU"; done
  vp "$b" "$lb" "$OA" 0; iv="$(rdrv "$b")"; vhlp "$b"
  [ -z "$nr" ] || [ "$iv" = "$nr" ] || fail "$iv != $nr."
  [ -z "$nm" ] || vge "$iv" "$nm" || fail "$iv < $nm."
  printf 'OK: v%s under %s\n' "$iv" "$rp"
}
[ "$#" -ge 1 ] || fail "Missing cmd."; cmd="$1"; shift
OV=;OM=;OO=;OF=;OB=;OT=;OS=;OP="$UL";OU=0;OX=0;OK=0;OL=0;ON=0;OA=0
while [ "$#" -gt 0 ]; do
  k="$1"; shift
  case "$k" in --skip-attestation) OK=1; continue;; --offline) OL=1; continue;; --allow-non-root-for-tests) ON=1; continue;; --allow-adhoc-for-tests) OA=1; continue;; esac
  [ "$#" -ge 1 ] || fail "$k needs value."
  case "$k" in --version) OV="$1";; --min-version) OM="$1";; --out-dir) OO="$1";; --from-dir) OF="$1";; --bundle) OB="$1";; --custom-trusted-root) OT="$1";; --sha256) OS="$1";; --prefix) OP="$1";; --expect-uid) OU="$1";OX=1;; *) fail "Unknown $k.";; esac
  shift
done
[ -z "$OS" ] || isha "$OS" || fail "Bad --sha256." "pass 64 hex."
case "$OU" in ""|*[!0-9]*) fail "Bad --expect-uid." "pass int.";; esac
case "$cmd" in stage) cstage;; install) cinst;; check) cchk;; *) fail "Unknown $cmd.";; esac
