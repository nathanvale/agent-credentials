#!/usr/bin/env bash
set -euo pipefail

IMAGE_REF="${VERIFY_LINUX_BROKER_IMAGE:-contract3-linux:ubuntu24.04-bun1.4.4}"
IN_CONTAINER=0
BROKER_PID=""
WORK_TMP=""
Z="0000000000000000"

die() { printf 'ERROR: %s\nRepair: %s\n' "$1" "$2" >&2; exit 1; }
log() { printf '[verify-linux-broker] %s\n' "$1"; }
as_agent() { setpriv --reuid=2000 --regid=2000 --clear-groups -- "$@"; }
as_broker() { setpriv --reuid=2001 --regid=2001 --clear-groups "$@"; }
run_cred() { as_agent /usr/local/bin/credentials "$@"; }

wait_gone() {
  local pid="$1" limit="$2" i=0
  while [ "$i" -lt "$limit" ] && kill -0 "$pid" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --in-container) IN_CONTAINER=1; shift ;;
    --image)
      [ "$#" -ge 2 ] && [ -n "${2:-}" ] || die "--image requires a ref." "Pass --image <ref> or set VERIFY_LINUX_BROKER_IMAGE."
      IMAGE_REF="$2"; shift 2 ;;
    --help|-h) printf 'Usage: %s [--image <ref>] [--in-container]\n' "$0"; exit 0 ;;
    *) die "Unknown argument: $1" "Run $0 --help." ;;
  esac
done

run_host_wrapper() {
  command -v docker >/dev/null 2>&1 || die "docker CLI missing." "Install Docker and start the daemon."
  local repo_root rand_hex cname host_tmp=""
  repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  rand_hex="$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || printf '%s%s' "$RANDOM" "$RANDOM")"
  cname="verify-linux-broker-$$-${rand_hex}"
  cleanup_host() {
    docker rm -f "$cname" >/dev/null 2>&1 || true
    [ -n "$host_tmp" ] && [ -d "$host_tmp" ] && rm -rf "$host_tmp"
  }
  trap cleanup_host EXIT INT TERM
  log "Running throwaway container ${cname} (${IMAGE_REF})"
  docker run --rm --name "$cname" -v "${repo_root}:/src:ro" "$IMAGE_REF" /src/scripts/verify-linux-broker.sh --in-container
}

cleanup_container() {
  if [ -n "$BROKER_PID" ] && kill -0 "$BROKER_PID" 2>/dev/null; then
    kill -TERM "$BROKER_PID" 2>/dev/null || true
    wait_gone "$BROKER_PID" 30
    kill -0 "$BROKER_PID" 2>/dev/null && kill -KILL "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
  BROKER_PID=""
  [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ] && rm -rf "$WORK_TMP"
  WORK_TMP=""
}

ensure_user() {
  getent group "$1" >/dev/null 2>&1 || groupadd -g "$2" "$1"
  id -u "$1" >/dev/null 2>&1 || useradd -M -u "$2" -g "$2" -d "$3" -s /usr/bin/dash "$1"
  [ "$(id -u "$1")" = "$2" ] && [ "$(id -g "$1")" = "$2" ] && [ "$(id -G "$1")" = "$2" ] || die \
    "User $1 UID/GID/groups mismatch." "Run in a clean container where UID/GID $2 is free."
}

run_in_container() {
  [ -f /.dockerenv ] || [ "${VERIFY_LINUX_BROKER_ALLOW_HOST:-0}" = "1" ] || die "Not in container." "Run without --in-container or set VERIFY_LINUX_BROKER_ALLOW_HOST=1."
  [ "$(id -u)" = "0" ] || die "Requires root." "Run container as root."
  trap cleanup_container EXIT INT TERM

  [ -r /proc/sys/kernel/yama/ptrace_scope ] || die "ptrace_scope unreadable." "Run on Linux with Yama sysctl."
  log "kernel.yama.ptrace_scope=$(cat /proc/sys/kernel/yama/ptrace_scope)"

  local t
  for t in bun dash setpriv python3 sha256sum useradd groupadd; do
    command -v "$t" >/dev/null 2>&1 || die "Missing tool: ${t}." "Install ${t} in the container image."
  done

  ensure_user agent 2000 /nonexistent
  ensure_user cred-broker 2001 /var/lib/agent-credentials
  ensure_user cred-runner 2002 /nonexistent

  if command -v sudo >/dev/null 2>&1 && as_agent sudo -n true >/dev/null 2>&1; then die "agent can sudo." "Remove sudo rules for agent."; fi
  id -Gn agent | tr ' ' '\n' | grep -qx 'docker' && die "agent in docker group." "Remove agent from docker group."
  [ "$(as_agent awk '/^CapEff:/{print $2}' /proc/self/status)" = "$Z" ] || die "agent CapEff non-zero." "Drop agent capabilities."

  local E=/etc/agent-credentials V=/var/lib/agent-credentials O=/opt/agent-credentials R=/run/agent-credentials L=/usr/local/libexec/agent-credentials
  WORK_TMP="$(mktemp -d /tmp/verify-linux-broker.XXXXXX)"
  mkdir -p "${WORK_TMP}/repo"
  [ -d /src/src ] || die "Repo not mounted at /src." "Mount repo read-only at /src:ro."
  tar -C /src --exclude=.git -cf - . | tar -C "${WORK_TMP}/repo" -xf -
  [ -d "${WORK_TMP}/repo/node_modules/agent-cli-kernel" ] || (cd "${WORK_TMP}/repo" && bun install --frozen-lockfile)

  install -d -m 0755 -o root -g root "$L" /usr/local/bin "$E" "$V" "$O" "${O}/bin" "${O}/work"
  install -d -m 0700 -o cred-broker -g cred-broker "${V}/state" "${V}/op-proof"
  install -d -m 0700 -o cred-runner -g cred-runner "${V}/runner-proof"
  install -d -m 0755 -o cred-broker -g cred-broker "$R"

  (
    cd "${WORK_TMP}/repo"
    for pair in "release.ts:credentials" "broker.ts:credential-broker"; do
      bun build --compile --no-compile-autoload-bunfig --no-compile-autoload-dotenv \
        "src/builds/${pair%%:*}" --outfile "${L}/${pair##*:}"
    done
  )
  chown root:root "${L}/credentials" "${L}/credential-broker" && chmod 0755 "${L}/credentials" "${L}/credential-broker"

  printf '#!/usr/bin/dash\nexec /usr/bin/env -i -- '\''%s/credentials'\'' "$@"\n' "$L" > /usr/local/bin/credentials
  chown root:root /usr/local/bin/credentials && chmod 0755 /usr/local/bin/credentials

  local tok sec sec_sha
  tok="fixture-sa-token-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  sec="fixture-secret-value-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  sec_sha="$(printf '%s' "$sec" | sha256sum | awk '{print $1}')"
  printf '%s\n' "$tok" > "${V}/token"; printf '%s' "$sec" > "${V}/fixture-secret"
  chown cred-broker:cred-broker "${V}/token" "${V}/fixture-secret"; chmod 0400 "${V}/token" "${V}/fixture-secret"

  python3 - "$E" "$V" "$O" "$R" <<'PY'
import hashlib, json, os, stat, sys
E, V, O, R = sys.argv[1:5]
def wr(p, t, u, g, m): open(p, "w").write(t); os.chown(p, u, g); os.chmod(p, m)

wr(f"{E}/trust-anchor.json", json.dumps({"kind": "broker-client", "socketPath": f"{R}/broker.sock", "brokerUid": 2001, "timeoutMs": 15000}) + "\n", 0, 0, 0o644)

st = 's={k.strip():v.strip() for l in open("/proc/self/status") if ":" in l for k,v in [l.split(":",1)]}'
cp = '**{k:s[k] for k in ("CapInh","CapPrm","CapEff","CapAmb")}'
gr = '[int(x) for x in s.get("Groups","").split()]'
op_src = f'#!/usr/bin/python3\nimport json,os,sys\n{st}\nif os.environ.get("OP_SERVICE_ACCOUNT_TOKEN","")!=open("{V}/token").read().rstrip("\\r\\n"):sys.exit(1)\njson.dump({{"uid":os.getuid(),"gid":os.getgid(),"groups":{gr},{cp}}},open("{V}/op-proof/op.json","w"))\na=sys.argv[1:]\nif len(a)>=2 and a[0]=="read":sys.stdout.write(open("{V}/fixture-secret").read());sys.exit(0)\nif len(a)>=3 and a[0] in ("vault","item") and a[1]=="get":sys.stdout.write(\'{{"id":"ok"}}\\n\');sys.exit(0)\nsys.exit(2)\n'
probe_src = f'#!/usr/bin/python3\nimport errno,hashlib,json,os,sys\n{st}\ndef su(u):\n try:os.setuid(u);return "OK"\n except OSError as e:return errno.errorcode.get(e.errno,str(e.errno))\ndef op(p):\n try:\n  with open(p,"rb"):return "OK"\n except OSError as e:return errno.errorcode.get(e.errno,str(e.errno))\njson.dump({{"secretSha256":hashlib.sha256(sys.stdin.buffer.read()).hexdigest(),"uid":os.getuid(),"gid":os.getgid(),"pgidEqualsPid":os.getpgrp()==os.getpid(),"groups":{gr},{cp},"setuid0":su(0),"setuid2001":su(2001),"openToken":op("{V}/token"),"openManifest":op("{E}/broker-manifest.json"),"openPolicy":op("{E}/policy.json")}},open("{V}/runner-proof/probe.json","w"))\n'
hang_src = f'#!/usr/bin/python3\nimport os,time\nwith open("{V}/runner-proof/hang.pid","w") as f:f.write(str(os.getpid()));f.flush()\ntime.sleep(60)\n'

for fn, src in (("op", op_src), ("probe-child", probe_src), ("hang-child", hang_src)):
    wr(f"{O}/bin/{fn}", src, 0, 0, 0o755)

v, i = "a" * 26, "b" * 26
ref = "op" + "://" + v + "/" + i + "/secret"
mk = lambda lb, nm, pg, tm: {"label": lb, "name": nm, "scope": "sa-scope", "reference": ref, "program": f"{O}/bin/{pg}", "args": [], "cwd": f"{O}/work", "delivery": {"kind": "stdin"}, "timeoutMs": tm}
pol = json.dumps({"scopes": {"sa-scope": {"adapter": "service-account", "vaultId": v, "tokenSource": {"kind": "host-secret-file", "path": f"{V}/token"}}}, "rules": [mk("probe-rule", "Probe", "probe-child", 10000), mk("hang-rule", "Hang", "hang-child", 2000)]}) + "\n"
wr(f"{E}/policy.json", pol, 0, 2001, 0o440)
man = json.dumps({"policyPath": f"{E}/policy.json", "policySha256": hashlib.sha256(pol.encode()).hexdigest(), "stateRoot": f"{V}/state", "socketPath": f"{R}/broker.sock", "socketMode": 438, "brokerUid": 2001, "runnerUid": 2002, "runnerGid": 2002, "allowedPeerUids": [2000], "opPath": f"{O}/bin/op", "opSha256": hashlib.sha256(op_src.encode()).hexdigest()}) + "\n"
wr(f"{E}/broker-manifest.json", man, 0, 2001, 0o440)

for p in (f"{E}/policy.json", f"{E}/broker-manifest.json"):
    s = os.lstat(p); assert stat.S_IMODE(s.st_mode) == 0o440 and s.st_uid == 0 and s.st_gid == 2001
    try: xa = os.listxattr(p)
    except OSError: xa = []
    assert "system.posix_acl_access" not in xa
PY
  if command -v getfacl >/dev/null 2>&1; then
    getfacl -p "${E}/policy.json" "${E}/broker-manifest.json" | grep -qE '^(user|group):[^:]+:' && die "Extended ACL found." "Use plain 0440."
  fi

  local blog="${WORK_TMP}/broker.log" w=0
  as_broker --inh-caps=+setuid,+setgid,+kill --ambient-caps=+setuid,+setgid,+kill -- "${L}/credential-broker" >"$blog" 2>&1 &
  BROKER_PID="$!"
  while [ "$w" -lt 100 ] && [ ! -S "${R}/broker.sock" ]; do
    kill -0 "$BROKER_PID" 2>/dev/null || { cat "$blog" >&2 || true; die "Broker exited early." "Check broker log."; }
    sleep 0.1; w=$((w + 1))
  done
  [ -S "${R}/broker.sock" ] || { cat "$blog" >&2 || true; die "broker.sock timeout." "Check broker log."; }
  [ "$(awk '/^CapAmb:/{print $2}' "/proc/${BROKER_PID}/status")" = "$Z" ] && [ "$(awk '/^CapInh:/{print $2}' "/proc/${BROKER_PID}/status")" = "$Z" ] || die "Broker CapAmb/CapInh non-zero." "Check hardenLinuxBrokerProcess()."

  log "Proof 1 & 2: agent check + exec probe-rule"
  run_cred check --json >"${WORK_TMP}/c.out" 2>"${WORK_TMP}/c.err"
  rm -f "${V}/runner-proof/probe.json" "${V}/op-proof/op.json"
  run_cred exec --label probe-rule --program "${O}/bin/probe-child" --json >"${WORK_TMP}/e.out" 2>"${WORK_TMP}/e.err"
  python3 - "$WORK_TMP" "$V" "$sec" "$tok" "$sec_sha" <<'PY'
import json, os, sys
wt, V, sec, tok, sha = sys.argv[1:6]
Z, CAPS = "0" * 16, ("CapInh", "CapPrm", "CapEff", "CapAmb")
for fn in ("c.out", "c.err", "e.out", "e.err"):
    t = open(f"{wt}/{fn}").read(); assert sec not in t and tok not in t
    if fn.endswith(".out"): assert "result" in json.loads(t)
for r, _, fs in os.walk(f"{V}/state"):
    for f in fs: b = open(os.path.join(r, f), "rb").read(); assert sec.encode() not in b and tok.encode() not in b
p = json.load(open(f"{V}/runner-proof/probe.json"))
assert p["secretSha256"] == sha and p["uid"] == 2002 and p["gid"] == 2002 and p["pgidEqualsPid"] and p["groups"] == []
assert all(p[c] == Z for c in CAPS) and p["setuid0"] == "EPERM" and p["setuid2001"] == "EPERM"
assert p["openToken"] == "EACCES" and p["openManifest"] == "EACCES" and p["openPolicy"] == "EACCES"
o = json.load(open(f"{V}/op-proof/op.json"))
assert o["uid"] == 2001 and all(o[c] == Z for c in CAPS)
PY

  log "Proof 3: agent attacks fail (EACCES/EPERM)"
  as_agent python3 - "$BROKER_PID" "$V" <<'PY'
import ctypes, errno, os, sys
pid, V = int(sys.argv[1]), sys.argv[2]
try: open(f"{V}/token", "rb"); raise AssertionError("token")
except OSError as e: assert e.errno == errno.EACCES
try: os.listdir(f"{V}/state"); raise AssertionError("state")
except OSError as e: assert e.errno == errno.EACCES
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]; libc.ptrace.restype = ctypes.c_long
assert libc.ptrace(16, pid, None, None) == -1 and ctypes.get_errno() == errno.EPERM
PY

  log "Proof 4: hanging child timeout"
  rm -f "${V}/runner-proof/hang.pid"
  local t0 t1 hrc=0; t0="$(date +%s)"; set +e
  run_cred exec --label hang-rule --program "${O}/bin/hang-child" --json >"${WORK_TMP}/h.out" 2>"${WORK_TMP}/h.err"; hrc=$?; set -e
  t1="$(date +%s)"
  [ "$hrc" -ne 0 ] && [ $((t1 - t0)) -le 12 ] && grep -q 'DOMAIN_CREDENTIALS_TIMED_OUT' "${WORK_TMP}/h.out" || die "hang-rule failed (rc=${hrc})." "Check timeout and CAP_KILL."
  [ -f "${V}/runner-proof/hang.pid" ] && ! kill -0 "$(cat "${V}/runner-proof/hang.pid")" 2>/dev/null || die "hang-child still alive." "Verify process-group kill."
  python3 -c 'import glob
for p in glob.glob("/proc/[0-9]*/cmdline"):
 try: assert b"hang-child" not in open(p,"rb").read(), p
 except OSError: pass'
  run_cred pending --json >/dev/null; run_cred check --json >/dev/null

  log "NC1..NC4 negative controls"
  ! as_agent "${L}/credential-broker" --manifest "${E}/broker-manifest.json" >/dev/null 2>&1 || die "NC1 failed." "Enforce 0440 and brokerUid."
  python3 -c 'import json,os; m=json.load(open("/etc/agent-credentials/broker-manifest.json")); m.update(runnerUid=2001,socketPath="/run/agent-credentials/nc2.sock"); p="/etc/agent-credentials/nc2.json"; json.dump(m,open(p,"w")); os.chown(p,0,2001); os.chmod(p,0o440)'
  if as_broker -- "${L}/credential-broker" --manifest "${E}/nc2.json" >/dev/null 2>&1; then rm -f "${E}/nc2.json"; die "NC2 failed." "Reject runnerUid==brokerUid."; fi
  rm -f "${E}/nc2.json"
  [ "$(as_broker --inh-caps=+kill --ambient-caps=+kill -- awk '/^CapAmb:/{print $2}' /proc/self/status)" != "$Z" ] || die "NC3 CapAmb control failed." "Expected non-zero CapAmb."
  ! "${L}/credential-broker" --manifest "${E}/broker-manifest.json" >/dev/null 2>&1 || die "NC3 failed." "Refuse UID 0."
  printf '\n' >> "${O}/bin/op"; rm -f "${V}/op-proof/op.json"
  local nc4_rc=0; set +e
  run_cred exec --label probe-rule --program "${O}/bin/probe-child" --json >"${WORK_TMP}/nc4.out" 2>"${WORK_TMP}/nc4.err"; nc4_rc=$?; set -e
  [ "$nc4_rc" -eq 3 ] && grep -q 'DOMAIN_CREDENTIALS_UNAVAILABLE' "${WORK_TMP}/nc4.out" && [ ! -e "${V}/op-proof/op.json" ] || die "NC4 failed (rc=${nc4_rc})." "Block tampered op before exec."

  log "Graceful SIGTERM shutdown"
  kill -TERM "$BROKER_PID"; wait_gone "$BROKER_PID" 100
  kill -0 "$BROKER_PID" 2>/dev/null && die "Broker hung on SIGTERM." "Check SIGTERM handler."
  local trc=0; wait "$BROKER_PID" || trc=$?; BROKER_PID=""
  [ "$trc" -eq 0 ] && [ ! -e "${R}/broker.sock" ] || die "Unclean SIGTERM (rc=${trc})." "Ensure exit 0 and socket unlink."
  log "All three-UID Linux broker checks and negative controls passed."
}

if [ "$IN_CONTAINER" -eq 1 ]; then run_in_container; else run_host_wrapper; fi
