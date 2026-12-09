#!/usr/bin/env bash
set -euo pipefail

IMAGE_REF="${VERIFY_LINUX_BROKER_IMAGE:-contract3-linux:ubuntu24.04-bun1.4.4}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_HELPER="${SCRIPT_DIR}/verify-linux-broker.py"
IN_CONTAINER=0
BROKER_PID=""
WORK_TMP=""
CNAME=""
DIAG_DUMPED=0
AGENT_UID="2000"
AGENT_GID="2000"
Z="0000000000000000"

die() { printf 'ERROR: %s\nRepair: %s\n' "$1" "$2" >&2; exit 1; }
log() { printf '[verify-linux-broker] %s\n' "$1"; }
as_agent() { setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --init-groups -- "$@"; }
as_broker() { setpriv --reuid=2001 --regid=2001 --clear-groups "$@"; }
run_cred() { as_agent /usr/local/bin/credentials "$@"; }
py() { python3 "$PY_HELPER" "$@"; }
wait_gone() { local i=0; while [ "$i" -lt "$2" ] && kill -0 "$1" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --in-container) IN_CONTAINER=1; shift ;;
    --image) [ "$#" -ge 2 ] && [ -n "${2:-}" ] && [[ "${2}" != -* ]] || die "--image needs ref" "Pass --image <ref>."; IMAGE_REF="$2"; shift 2 ;;
    --help|-h) printf 'Usage: %s [--image <ref>] [--in-container]\n' "$0"; exit 0 ;;
    *) die "Unknown arg: $1" "Run $0 --help." ;;
  esac
done

run_host_wrapper() {
  command -v docker >/dev/null 2>&1 || die "docker missing" "Start Docker."
  local repo_root rand_hex
  repo_root="$(cd "${SCRIPT_DIR}/.." && pwd)"
  rand_hex="$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || printf '%s%s' "$RANDOM" "$RANDOM")"
  CNAME="verify-linux-broker-$$-${rand_hex}"
  cleanup_host() { if [ -n "$CNAME" ]; then docker rm -f "$CNAME" >/dev/null 2>&1 || true; fi; }
  trap 'cleanup_host' EXIT
  trap 'cleanup_host; exit 130' INT
  trap 'cleanup_host; exit 143' TERM
  log "Running throwaway container ${CNAME} (${IMAGE_REF})"
  docker run --rm --user 0:0 --name "$CNAME" -e "VERIFY_LINUX_BROKER_RUN=${CNAME}" -v "${repo_root}:/src:ro" "$IMAGE_REF" /src/scripts/verify-linux-broker.sh --in-container
}

dump_diagnostics() {
  [ "$DIAG_DUMPED" -eq 0 ] || return 0
  DIAG_DUMPED=1
  if [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ]; then
    if [ -f "${WORK_TMP}/broker.log" ] && [ -s "${WORK_TMP}/broker.log" ]; then
      printf -- '--- broker.log ---\n' >&2
      cat "${WORK_TMP}/broker.log" >&2 || true
    fi
    local errf
    for errf in "${WORK_TMP}"/*.err; do
      [ -f "$errf" ] && [ -s "$errf" ] || continue
      printf -- '--- %s ---\n' "$(basename "$errf")" >&2
      cat "$errf" >&2 || true
    done
  fi
}

on_err() {
  local rc=$?
  case "$-" in
    *e*) ;;
    *) return 0 ;;
  esac
  printf 'ERROR: Command failed (exit %s): %s\nRepair: Inspect preserved diagnostics in %s and rerun.\n' "$rc" "$BASH_COMMAND" "${WORK_TMP:-<none>}" >&2
  dump_diagnostics
}

cleanup_container() {
  local rc="${1:-$?}"
  if [ -n "$BROKER_PID" ] && kill -0 "$BROKER_PID" 2>/dev/null; then
    kill -TERM "$BROKER_PID" 2>/dev/null || true
    wait_gone "$BROKER_PID" 30
    kill -0 "$BROKER_PID" 2>/dev/null && kill -KILL "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
  BROKER_PID=""
  if [ "$rc" -eq 0 ]; then
    if [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ]; then rm -rf "$WORK_TMP"; fi
    WORK_TMP=""
  else
    dump_diagnostics
    if [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ]; then
      printf '[verify-linux-broker] Preserved failure diagnostics in %s\n' "$WORK_TMP" >&2
    fi
  fi
}

ensure_user() {
  getent group "$1" >/dev/null 2>&1 || groupadd -g "$2" "$1"
  id -u "$1" >/dev/null 2>&1 || useradd -M -u "$2" -g "$2" -d "$3" -s /usr/bin/dash "$1"
  [ "$(id -u "$1")" = "$2" ] && [ "$(id -g "$1")" = "$2" ] && [ "$(id -G "$1")" = "$2" ] || die "User $1 mismatch" "Use clean container."
}

run_in_container() {
  set -E
  [ -f /.dockerenv ] || [ "${VERIFY_LINUX_BROKER_ALLOW_HOST:-0}" = "1" ] || die "Not in container" "Omit --in-container."
  [ -n "${VERIFY_LINUX_BROKER_RUN:-}" ] || [ "${VERIFY_LINUX_BROKER_ALLOW_HOST:-0}" = "1" ] || die "VERIFY_LINUX_BROKER_RUN is not set" "Run via host wrapper or set VERIFY_LINUX_BROKER_ALLOW_HOST=1 in a throwaway container."
  [ "$(id -u)" = "0" ] || die "Requires root" "Run container as root."
  [ -f "$PY_HELPER" ] || die "Missing helper ${PY_HELPER}" "Mount repository scripts."

  local E=/etc/agent-credentials V=/var/lib/agent-credentials O=/opt/agent-credentials R=/run/agent-credentials L=/usr/local/libexec/agent-credentials
  local existing_path
  for existing_path in "$E" "$V" "$O" "$R" "$L" /usr/local/bin/credentials; do
    [ ! -e "$existing_path" ] && [ ! -L "$existing_path" ] || die "Refusing to overwrite existing custody path: ${existing_path}" "Run in a clean throwaway container."
  done

  export PATH="${PATH}:/usr/local/sbin:/usr/sbin:/sbin"
  trap 'on_err' ERR
  trap 'cleanup_container $?' EXIT
  trap 'cleanup_container 130; exit 130' INT
  trap 'cleanup_container 143; exit 143' TERM

  [ -r /proc/sys/kernel/yama/ptrace_scope ] || die "ptrace_scope unreadable" "Run on Linux with Yama."
  local ptrace_scope
  ptrace_scope="$(cat /proc/sys/kernel/yama/ptrace_scope)"
  log "kernel.yama.ptrace_scope=${ptrace_scope}"
  [ "$ptrace_scope" = "0" ] || die "ptrace_scope must be 0 (got ${ptrace_scope})" "Run inside a container with kernel.yama.ptrace_scope=0."

  local t
  for t in bun dash setpriv python3 sha256sum useradd groupadd timeout; do
    command -v "$t" >/dev/null 2>&1 || die "Missing $t" "Install $t."
  done

  if id -u agent >/dev/null 2>&1; then
    AGENT_UID="$(id -u agent)"
    AGENT_GID="$(id -g agent)"
    [ "$AGENT_UID" != "0" ] && [ "$AGENT_UID" != "2001" ] && [ "$AGENT_UID" != "2002" ] || die "agent UID collision" "Use clean container."
  else
    ensure_user agent "$AGENT_UID" /nonexistent
  fi
  ensure_user cred-broker 2001 /var/lib/agent-credentials
  ensure_user cred-runner 2002 /nonexistent

  local priv_gids="0 2001 2002" grp gid bad
  for grp in sudo admin wheel docker; do
    gid="$(getent group "$grp" 2>/dev/null | cut -d: -f3 || true)"
    [ -n "$gid" ] && priv_gids="${priv_gids} ${gid}"
  done
  for gid in "$AGENT_GID" $(id -G agent); do
    for bad in $priv_gids; do
      [ "$gid" != "$bad" ] || die "agent GID ${gid} collides with privileged or reserved group" "Remove agent from privileged groups."
    done
  done

  if command -v sudo >/dev/null 2>&1; then
    local sudo_out="" sudo_rc=0
    set +e; sudo_out="$(sudo -l -U agent 2>&1)"; sudo_rc=$?; set -e
    if [ "$sudo_rc" -eq 0 ] || ! printf '%s' "$sudo_out" | grep -qi 'not allowed to run sudo'; then
      die "agent has sudo privileges or unexpected sudo -l output: ${sudo_out}" "Remove agent from sudoers."
    fi
  fi
  as_agent python3 "$PY_HELPER" verify-agent-caps || die "agent capability sets non-zero" "Drop all capabilities on agent."

  WORK_TMP="$(mktemp -d /tmp/verify-linux-broker.XXXXXX)"
  mkdir -p "${WORK_TMP}/repo"
  [ -d /src/src ] || die "No /src" "Mount /src:ro."
  tar -C /src --exclude=.git -cf - . | tar -C "${WORK_TMP}/repo" -xf -
  [ -d "${WORK_TMP}/repo/node_modules/agent-cli-kernel" ] || (cd "${WORK_TMP}/repo" && bun install --frozen-lockfile)

  install -d -m 0755 -o root -g root "$L" /usr/local/bin "$E" "$V" "$O" "${O}/bin" "${O}/work"
  install -d -m 0700 -o cred-broker -g cred-broker "${V}/state" "${V}/op-proof"
  install -d -m 0700 -o cred-runner -g cred-runner "${V}/runner-proof"
  install -d -m 0755 -o cred-broker -g cred-broker "$R"

  (cd "${WORK_TMP}/repo" && for p in "release.ts:credentials" "broker.ts:credential-broker"; do
    bun build --compile --no-compile-autoload-bunfig --no-compile-autoload-dotenv "src/builds/${p%%:*}" --outfile "${L}/${p##*:}"
  done)
  chown root:root "${L}/credentials" "${L}/credential-broker" && chmod 0755 "${L}/credentials" "${L}/credential-broker"

  (cd "${WORK_TMP}/repo" && bun -e 'import { buildLaunchShim } from "./src/builds/launch-shim.ts"; import { requireAbsolutePath } from "./src/shared/secret-references.ts"; process.stdout.write(buildLaunchShim(requireAbsolutePath(process.argv[1], "binaryPath"), "linux"));' "${L}/credentials") > /usr/local/bin/credentials
  chown root:root /usr/local/bin/credentials && chmod 0755 /usr/local/bin/credentials

  local tok sec sec_sha
  tok="fixture-sa-token-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  sec="fixture-secret-value-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  sec_sha="$(printf '%s' "$sec" | sha256sum | awk '{print $1}')"
  printf '%s\n' "$tok" > "${V}/token"; printf '%s' "$sec" > "${V}/fixture-secret"
  chown cred-broker:cred-broker "${V}/token" "${V}/fixture-secret"; chmod 0400 "${V}/token" "${V}/fixture-secret"

  py write-fixtures "$E" "$V" "$O" "$R" "$AGENT_UID"
  if command -v getfacl >/dev/null 2>&1; then
    getfacl -p "${E}/policy.json" "${E}/broker-manifest.json" | grep -qE '^(user|group):[^:]+:' && die "Extended ACL found." "Use plain 0440."
  fi

  local blog="${WORK_TMP}/broker.log" w=0
  setpriv --no-new-privs --reuid=2001 --regid=2001 --clear-groups --inh-caps=+setuid,+setgid,+kill --ambient-caps=+setuid,+setgid,+kill -- "${L}/credential-broker" >"$blog" 2>&1 &
  BROKER_PID="$!"
  while [ "$w" -lt 100 ] && [ ! -S "${R}/broker.sock" ]; do
    kill -0 "$BROKER_PID" 2>/dev/null || die "Broker exited early." "Check broker.log."
    sleep 0.1; w=$((w + 1))
  done
  [ -S "${R}/broker.sock" ] || die "broker.sock timeout." "Check broker.log."
  [ "$(awk '/^Uid:/{print $2}' "/proc/${BROKER_PID}/status")" = "2001" ] || die "Broker UID mismatch" "Check setpriv launch."
  [ "$(awk '/^NoNewPrivs:/{print $2}' "/proc/${BROKER_PID}/status")" = "1" ] || die "Broker NoNewPrivs not 1" "Launch broker with --no-new-privs."
  py verify-broker-caps "$BROKER_PID" || die "Broker capability check failed" "Check hardenLinuxBrokerProcess() and setpriv launch."

  run_probe() { run_cred exec --label probe-rule --program "${O}/bin/probe-child" --json; }

  log "Proof 1 & 2: agent check + exec probe-rule"
  run_cred check --json >"${WORK_TMP}/c.out" 2>"${WORK_TMP}/c.err"
  rm -f "${V}/runner-proof/probe.json" "${V}/op-proof/op.json"
  run_probe >"${WORK_TMP}/e.out" 2>"${WORK_TMP}/e.err"
  py verify-proofs "$WORK_TMP" "$V" "$sec" "$tok" "$sec_sha"

  log "Proof 3: agent attacks fail (EACCES/EPERM)"
  as_agent python3 "$PY_HELPER" verify-agent-attacks "$BROKER_PID" "$E" "$V"

  log "Proof 4: hanging child timeout"
  rm -f "${V}/runner-proof/hang.pid" "${V}/runner-proof/hang-signal.json"
  local t0 t1 rc=0; t0="$(date +%s)"; set +e
  run_cred exec --label hang-rule --program "${O}/bin/hang-child" --json >"${WORK_TMP}/h.out" 2>"${WORK_TMP}/h.err"; rc=$?; set -e
  t1="$(date +%s)"
  [ "$rc" -ne 0 ] && [ $((t1 - t0)) -le 12 ] || die "hang-rule failed ($rc)" "Check timeout/CAP_KILL."
  py verify-hang-timeout "${WORK_TMP}/h.out"
  [ -f "${V}/runner-proof/hang.pid" ] || die "hang-child did not write hang.pid" "Check hang-child fixture."
  local hang_pid
  hang_pid="$(cat "${V}/runner-proof/hang.pid")"
  wait_gone "$hang_pid" 30
  ! kill -0 "$hang_pid" 2>/dev/null || die "hang-child still alive (pid=${hang_pid})" "Check process-group kill."
  py verify-hang-signal "$V" "$hang_pid"
  py verify-no-hang-child
  run_cred pending --json >/dev/null; run_cred check --json >/dev/null

  log "Proof 5: cross-UID SO_PEERCRED refusal as cred-runner"
  rm -f "${V}/op-proof/op.json"
  rc=0; set +e
  setpriv --reuid=2002 --regid=2002 --clear-groups -- /usr/local/bin/credentials check --json >"${WORK_TMP}/p5.out" 2>"${WORK_TMP}/p5.err"; rc=$?; set -e
  [ "$rc" -eq 3 ] && grep -q 'DOMAIN_CREDENTIALS_UNAVAILABLE' "${WORK_TMP}/p5.out" && [ ! -e "${V}/op-proof/op.json" ] || die "Proof 5 failed (rc=${rc})" "Reject unapproved peer UIDs."
  run_cred check --json >/dev/null

  log "NC1..NC4 negative controls"
  rc=0; set +e
  timeout 10 setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --init-groups -- "${L}/credential-broker" --manifest "${E}/broker-manifest.json" >"${WORK_TMP}/nc1.out" 2>"${WORK_TMP}/nc1.err"; rc=$?; set -e
  [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && grep -q 'manifest-unreadable' "${WORK_TMP}/nc1.err" || die "NC1 failed (rc=${rc})" "Expected manifest-unreadable as agent."

  py write-nc2 "$E"
  rc=0; set +e
  timeout 10 setpriv --reuid=2001 --regid=2001 --clear-groups -- "${L}/credential-broker" --manifest "${E}/nc2.json" >"${WORK_TMP}/nc2.out" 2>"${WORK_TMP}/nc2.err"; rc=$?; set -e
  rm -f "${E}/nc2.json"
  [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && grep -q 'manifest-invalid' "${WORK_TMP}/nc2.err" || die "NC2 failed (rc=${rc})" "Expected manifest-invalid when runnerUid==brokerUid."

  [ "$(as_broker --inh-caps=+kill --ambient-caps=+kill -- awk '/^CapAmb:/{print $2}' /proc/self/status)" != "$Z" ] || die "NC3 CapAmb sensor failed" "Expected non-zero CapAmb."
  rc=0; set +e
  timeout 10 "${L}/credential-broker" --manifest "${E}/broker-manifest.json" >"${WORK_TMP}/nc3.out" 2>"${WORK_TMP}/nc3.err"; rc=$?; set -e
  [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && grep -q 'hardening failed (root-uid)' "${WORK_TMP}/nc3.err" || die "NC3 failed (rc=${rc})" "Expected hardening failed (root-uid) as UID 0."

  cp "${O}/bin/op" "${WORK_TMP}/op.orig"
  printf '\n' >> "${O}/bin/op"; rm -f "${V}/op-proof/op.json"
  rc=0; set +e
  run_probe >"${WORK_TMP}/nc4.out" 2>"${WORK_TMP}/nc4.err"; rc=$?; set -e
  [ "$rc" -eq 3 ] && grep -q 'DOMAIN_CREDENTIALS_UNAVAILABLE' "${WORK_TMP}/nc4.out" && [ ! -e "${V}/op-proof/op.json" ] || die "NC4 failed ($rc)" "Block tampered op."
  cp "${WORK_TMP}/op.orig" "${O}/bin/op"
  chown root:root "${O}/bin/op" && chmod 0755 "${O}/bin/op"
  rc=0; set +e
  run_probe >"${WORK_TMP}/nc4-restore.out" 2>"${WORK_TMP}/nc4-restore.err"; rc=$?; set -e
  [ "$rc" -eq 0 ] && [ -f "${V}/op-proof/op.json" ] || die "NC4 restore failed (rc=${rc})" "Expected exec to succeed after restoring op."

  log "Graceful SIGTERM shutdown"
  kill -TERM "$BROKER_PID"; wait_gone "$BROKER_PID" 100
  kill -0 "$BROKER_PID" 2>/dev/null && die "Broker hung" "Check SIGTERM."
  rc=0; wait "$BROKER_PID" || rc=$?; BROKER_PID=""
  ( [ "$rc" -eq 0 ] || [ "$rc" -eq 143 ] ) && [ ! -e "${R}/broker.sock" ] || die "Unclean SIGTERM ($rc)" "Unlink socket."

  log "Scanning logs, outputs, and state for secret or token leaks"
  py scan-leaks "$WORK_TMP" "$V" "$sec" "$tok"

  log "All three-UID Linux broker checks and negative controls passed."
}

if [ "$IN_CONTAINER" -eq 1 ]; then run_in_container; else run_host_wrapper; fi
