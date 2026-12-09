#!/usr/bin/env bash
set -euo pipefail

IMAGE_REF="${VERIFY_LINUX_SSH_IMAGE:-contract3-linux:ubuntu24.04-bun1.4.4}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IN_CONTAINER=0
WORK_TMP=""
CNAME=""
DIAG_DUMPED=0
BACKGROUND_PIDS=()
AGENT_UID="2000"
AGENT_GID="2000"
BROKER_ID="2001"
RUNNER_ID="2002"
RUNNER_HOME="/home/cred-runner"
POISON_MARKER="/tmp/ac-ssh-poison-marker"
SOCKET_ROOT="/run/ac-ssh"
GOOD_PORT="22201"
ROGUE_PORT="22202"
SAFE_PATH="/usr/bin:/bin"
BUN_BIN=""
KEY_LINE=""
KEY_SEED_HEX=""
ARMOUR_NEEDLE="BEGIN OPENSSH ""PRIVATE KEY"
HELPER="scripts/verify-linux-ssh-socket.ts"
SETUP="${SCRIPT_DIR}/verify-linux-ssh-socket-setup.sh"

die() { printf 'ERROR: %s\nRepair: %s\n' "$1" "$2" >&2; exit 1; }
log() { printf '[verify-linux-ssh-socket] %s\n' "$1"; }
as_agent() { setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --init-groups -- "$@"; }
as_broker() { setpriv --reuid="$BROKER_ID" --regid="$BROKER_ID" --init-groups -- "$@"; }
as_runner() { setpriv --reuid="$RUNNER_ID" --regid="$RUNNER_ID" --clear-groups -- "$@"; }
wait_gone() { local i=0; while [ "$i" -lt "$2" ] && kill -0 "$1" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; }
wait_file() { local i=0; while [ "$i" -lt 100 ] && [ ! -s "$1" ]; do sleep 0.1; i=$((i + 1)); done; [ -s "$1" ] || die "Timed out waiting for $1" "Inspect the logs in ${WORK_TMP}."; }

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
  CNAME="verify-linux-ssh-socket-$$-${rand_hex}"
  cleanup_host() { if [ -n "$CNAME" ]; then docker rm -f "$CNAME" >/dev/null 2>&1 || true; fi; }
  trap 'cleanup_host' EXIT
  trap 'cleanup_host; exit 130' INT
  trap 'cleanup_host; exit 143' TERM
  log "Running throwaway container ${CNAME} (${IMAGE_REF})"
  docker run --rm --user 0:0 --name "$CNAME" -e "VERIFY_LINUX_SSH_RUN=${CNAME}" -v "${repo_root}:/src:ro" "$IMAGE_REF" /src/scripts/verify-linux-ssh-socket.sh --in-container
}

dump_diagnostics() {
  [ "$DIAG_DUMPED" -eq 0 ] || return 0
  DIAG_DUMPED=1
  [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ] || return 0
  local logf
  for logf in "${WORK_TMP}"/*.log "${WORK_TMP}"/*.err; do
    [ -f "$logf" ] && [ -s "$logf" ] || continue
    printf -- '--- %s ---\n' "$(basename "$logf")" >&2
    cat "$logf" >&2 || true
  done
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
  local rc="${1:-$?}" pid
  for pid in "${BACKGROUND_PIDS[@]:-}"; do
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || continue
    kill -TERM "$pid" 2>/dev/null || true
    wait_gone "$pid" 30
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  BACKGROUND_PIDS=()
  rm -f "$POISON_MARKER"
  if [ "$rc" -eq 0 ]; then
    if [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ]; then rm -rf "$WORK_TMP"; fi
    rm -rf "$SOCKET_ROOT"
    WORK_TMP=""
  else
    dump_diagnostics
    if [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ]; then
      printf '[verify-linux-ssh-socket] Preserved failure diagnostics in %s\n' "$WORK_TMP" >&2
    fi
  fi
}


SOCKET_PID=""
start_socket() {
  local name="$1" state="${WORK_TMP}/broker/${1}"
  install -d -m 0700 -o cred-broker -g cred-broker "$state"
  (cd "${WORK_TMP}/repo" && exec setpriv --reuid="$BROKER_ID" --regid="$BROKER_ID" --init-groups -- \
    env -i HOME="${WORK_TMP}/broker/home" PATH="$SAFE_PATH" BUN_RUNTIME_TRANSPILER_CACHE_PATH=0 \
    "$BUN_BIN" "$HELPER" serve "$state" "$SOCKET_ROOT" "${WORK_TMP}/broker/client_ed25519" \
    "${WORK_TMP}/pub/good_host_ed25519.pub" "$GOOD_PORT" cred-runner "$RUNNER_ID") >"${WORK_TMP}/socket-${name}.log" 2>&1 &
  SOCKET_PID="$!"
  BACKGROUND_PIDS+=("$SOCKET_PID")
  wait_file "${state}/socket"
}

stat_of() {
  local name="$1" pid="$2" key="$3" state="${WORK_TMP}/broker/${1}"
  rm -f "${state}/stats"
  kill -USR1 "$pid"
  wait_file "${state}/stats"
  awk -F= -v key="$key" '$1 == key { print $2 }' "${state}/stats"
}

runner_ssh() {
  local sock="$1"; shift
  as_runner env -i HOME=/nonexistent PATH="$SAFE_PATH" SSH_AUTH_SOCK="$sock" /usr/bin/ssh "$@"
}

connect_probe() { (cd "${WORK_TMP}/repo" && "$@" env -i HOME=/nonexistent PATH="$SAFE_PATH" BUN_RUNTIME_TRANSPILER_CACHE_PATH=0 "$BUN_BIN" "$HELPER" connect "$PROBE_SOCKET"); }

leak_found() {
  local needle candidate rc
  local -a scan_paths=()
  for candidate in "${WORK_TMP}"/*.log "${WORK_TMP}"/*.out "${WORK_TMP}"/*.err "${WORK_TMP}/pub"; do
    if [ -e "$candidate" ]; then scan_paths+=("$candidate"); fi
  done
  for needle in "$ARMOUR_NEEDLE" "$KEY_LINE" "$KEY_SEED_HEX"; do
    [ -n "$needle" ] || die "A leak scan needle is empty" "Check the leak-needles step in ${SETUP}."
    [ "${#scan_paths[@]}" -gt 0 ] || continue
    rc=0
    grep -rqF -- "$needle" "${scan_paths[@]}" || rc="$?"
    case "$rc" in
      0) return 0 ;;
      1) ;;
      *) die "Leak scan failed (grep exit ${rc})" "Inspect permissions on scanned files in ${WORK_TMP}." ;;
    esac
  done
  return 1
}

check_leak_scanner() {
  local probe="${WORK_TMP}/leak-probe.out" planted
  for planted in "$ARMOUR_NEEDLE" "$KEY_LINE" "$KEY_SEED_HEX"; do
    (umask 077; printf 'planted %s\n' "$planted" > "$probe")
    if grep -qF -- "$planted" "$probe" && leak_found; then rm -f "$probe"; continue; fi
    rm -f "$probe"
    die "Leak scanner self-check failed" "The scanner must catch a planted probe that holds each needle."
  done
}

run_in_container() {
  set -E
  [ -f /.dockerenv ] || [ "${VERIFY_LINUX_SSH_ALLOW_HOST:-0}" = "1" ] || die "Not in container" "Omit --in-container."
  [ -n "${VERIFY_LINUX_SSH_RUN:-}" ] || [ "${VERIFY_LINUX_SSH_ALLOW_HOST:-0}" = "1" ] || die "VERIFY_LINUX_SSH_RUN is not set" "Run via host wrapper or set VERIFY_LINUX_SSH_ALLOW_HOST=1 in a throwaway container."
  [ "$(id -u)" = "0" ] || die "Requires root" "Run container as root."
  [ -f "${SCRIPT_DIR}/verify-linux-ssh-socket.ts" ] && [ -f "$SETUP" ] || die "Missing helper ${HELPER} or ${SETUP}" "Mount repository scripts."
  . "$SETUP"
  local existing_path
  for existing_path in "$SOCKET_ROOT" "${RUNNER_HOME}/.ssh/config" "$POISON_MARKER"; do
    [ ! -e "$existing_path" ] && [ ! -L "$existing_path" ] || die "Refusing to overwrite existing path: ${existing_path}" "Run in a clean throwaway container."
  done

  export PATH="${PATH}:/usr/local/sbin:/usr/sbin:/sbin"
  trap 'on_err' ERR
  trap 'cleanup_container $?' EXIT
  trap 'cleanup_container 130; exit 130' INT
  trap 'cleanup_container 143; exit 143' TERM

  setup_container

  log "Starting Signing socket as cred-broker (uid ${BROKER_ID}, supplementary gid ${RUNNER_ID})"
  start_socket main
  local main_pid="$SOCKET_PID" sock sock_dir rc=0
  sock="$(cat "${WORK_TMP}/broker/main/socket")"
  sock_dir="$(dirname "$sock")"
  local -a locked_argv
  mapfile -t locked_argv < "${WORK_TMP}/broker/main/argv"
  [ "${locked_argv[0]}" = "-F" ] && [ "${locked_argv[1]}" = "/dev/null" ] || die "Locked argv does not start with -F /dev/null" "Check buildSshCommandArgv."
  [ "$(awk '/^Uid:/{print $2}' "/proc/${main_pid}/status")" = "$BROKER_ID" ] || die "Signing socket process UID mismatch" "Check setpriv launch."
  [ "$(awk '/^CapEff:/{print $2}' "/proc/${main_pid}/status")" = "0000000000000000" ] || die "Signing socket process holds capabilities" "Run it with zero capabilities (no CAP_CHOWN)."
  [ "$(stat -c '%a %u %g' "$sock_dir")" = "2710 ${BROKER_ID} ${RUNNER_ID}" ] || die "Socket folder is $(stat -c '%a %u %g' "$sock_dir")" "Expected 2710 ${BROKER_ID} ${RUNNER_ID}."
  [ "$(stat -c '%a %u %g' "$sock")" = "660 ${BROKER_ID} ${RUNNER_ID}" ] || die "Socket is $(stat -c '%a %u %g' "$sock")" "Expected 660 ${BROKER_ID} ${RUNNER_ID}."
  [ "$(stat -c '%a %u %g' "${sock_dir}/kh")" = "640 ${BROKER_ID} ${RUNNER_ID}" ] || die "known_hosts is $(stat -c '%a %u %g' "${sock_dir}/kh")" "Expected 640 ${BROKER_ID} ${RUNNER_ID}."
  log "socketDirMode=2710 socketMode=0660 knownHostsMode=0640 socketGid=${RUNNER_ID}"

  log "Negative control: without -F /dev/null the real pw_dir config runs"
  rc=0; set +e
  runner_ssh "$sock" "${locked_argv[@]:2}" >"${WORK_TMP}/nc.out" 2>"${WORK_TMP}/nc.err"; rc=$?; set -e
  [ "$rc" -ne 0 ] && [ -e "$POISON_MARKER" ] || die "Negative control failed (rc=${rc}): poison marker missing" "The poisoned ${RUNNER_HOME}/.ssh/config must run when -F /dev/null is dropped."
  log "poisonMarkerExists=true (negative control)"
  rm -f "$POISON_MARKER"
  [ "$(stat_of main "$main_pid" signCount)" = "0" ] || die "Negative control consumed a signature" "The poisoned ProxyCommand must fail before authentication."

  log "Proof 1: agent (uid ${AGENT_UID}) is denied the socket folder and socket"
  rc=0; set +e
  as_agent ls "$sock_dir" >"${WORK_TMP}/p1-ls.out" 2>"${WORK_TMP}/p1-ls.err"; rc=$?; set -e
  [ "$rc" -ne 0 ] && grep -q 'Permission denied' "${WORK_TMP}/p1-ls.err" || die "Proof 1 failed: agent listed the socket folder (rc=${rc})" "Socket folder must be 2710 owned by cred-broker:cred-runner."
  PROBE_SOCKET="$sock"
  [ "$(connect_probe as_agent 2>"${WORK_TMP}/p1-connect.err")" = "connect=EACCES" ] || die "Proof 1 failed: agent connect was not EACCES" "Socket must be 0660 in a 2710 folder outside the agent's groups."
  [ "$(connect_probe as_runner 2>"${WORK_TMP}/p1-runner.err")" = "connect=ok" ] || die "Proof 1 sensor failed: cred-runner could not connect" "cred-runner must reach the socket through its group."

  log "Proof 2: cred-runner login with HOME=/nonexistent ignores the real pw_dir config"
  rc=0; set +e
  runner_ssh "$sock" "${locked_argv[@]}" >"${WORK_TMP}/p2.out" 2>"${WORK_TMP}/p2.err"; rc=$?; set -e
  [ "$rc" -eq 0 ] && [ "$(cat "${WORK_TMP}/p2.out")" = "GATE_OK" ] || die "Proof 2 failed (rc=${rc})" "Check p2.err and the good sshd log."
  [ ! -e "$POISON_MARKER" ] || die "Proof 2 failed: poison marker exists" "-F /dev/null must defeat the pw_dir ~/.ssh/config."
  [ "$(stat_of main "$main_pid" signCount)" = "1" ] || die "Proof 2 failed: signCount is not 1" "Check the Signing socket log."
  log "poisonMarkerExists=false signCount=1"

  log "Proof 3: rogue host is rejected by Host key binding"
  start_socket rogue
  local rogue_pid="$SOCKET_PID" rogue_sock
  rogue_sock="$(cat "${WORK_TMP}/broker/rogue/socket")"
  rc=0; set +e
  runner_ssh "$rogue_sock" -F /dev/null -a -T -o IdentityFile=none -o IdentitiesOnly=no -o StrictHostKeyChecking=yes -o BatchMode=yes \
    -o GlobalKnownHostsFile=/dev/null -o "UserKnownHostsFile=${WORK_TMP}/pub/rogue_known_hosts" -p "$ROGUE_PORT" -- cred-runner@127.0.0.1 proof \
    >"${WORK_TMP}/p3.out" 2>"${WORK_TMP}/p3.err"; rc=$?; set -e
  [ "$rc" -eq 255 ] || die "Proof 3 failed: rogue login exit ${rc}" "Expected 255."
  [ "$(stat_of rogue "$rogue_pid" boundRejected)" = "1" ] && [ "$(stat_of rogue "$rogue_pid" signCount)" = "0" ] || die "Proof 3 failed: boundRejected or signCount mismatch" "Expected boundRejected=1 and signCount=0."
  log "boundRejected=1 signCount=0"

  log "Proof 4: second login on the used socket hits the 1-sign cap"
  rc=0; set +e
  runner_ssh "$sock" "${locked_argv[@]}" >"${WORK_TMP}/p4.out" 2>"${WORK_TMP}/p4.err"; rc=$?; set -e
  [ "$rc" -eq 255 ] && [ "$(stat_of main "$main_pid" signCount)" = "1" ] || die "Proof 4 failed (rc=${rc})" "Expected exit 255 and signCount=1."
  [ ! -e "$POISON_MARKER" ] || die "Proof 4 failed: poison marker exists" "-F /dev/null must defeat the pw_dir ~/.ssh/config."

  log "Proof 5: clean self-exit and cleanup"
  local pid name
  for name in main rogue; do
    pid="$main_pid"; [ "$name" = "main" ] || pid="$rogue_pid"
    kill -TERM "$pid"; wait_gone "$pid" 100
    kill -0 "$pid" 2>/dev/null && die "Signing socket ${name} did not exit" "Check socket-${name}.log."
    rc=0; wait "$pid" || rc=$?
    [ "$rc" -eq 0 ] || die "Signing socket ${name} exit ${rc}" "Expected a clean self-exit with 0."
    [ "$(cat "${WORK_TMP}/broker/${name}/closed")" = "folderRemoved=true" ] || die "Signing socket ${name} left its folder" "close() must remove the socket folder."
  done
  [ ! -e "$sock_dir" ] && [ -z "$(ls -A "$SOCKET_ROOT")" ] || die "Socket root is not empty" "close() must remove every socket folder."

  log "Scanning outputs and logs for private key bytes"
  check_leak_scanner
  ! leak_found || die "Private key bytes leaked" "Inspect the outputs in ${WORK_TMP}."
  log "leakScannerSelfCheck=passed leakedNeedles=0"

  log "All three-UID Linux Signing socket checks and negative controls passed."
}

if [ "$IN_CONTAINER" -eq 1 ]; then run_in_container; else run_host_wrapper; fi
