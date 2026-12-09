#!/usr/bin/env bash
[ "${BASH_SOURCE[0]}" != "$0" ] || { printf 'ERROR: This file is sourced, not run.\nRepair: Run scripts/verify-linux-ssh-socket.sh.\n' >&2; exit 1; }

ensure_group() { getent group "$1" >/dev/null 2>&1 || groupadd -g "$2" "$1"; }

start_sshd() {
  local name="$1" port="$2" dir="${WORK_TMP}/sshd/${1}" w=0
  install -d -m 0700 "$dir"
  ssh-keygen -q -t ed25519 -N "" -f "${dir}/host_ed25519"
  install -m 0644 "${dir}/host_ed25519.pub" "${WORK_TMP}/pub/${name}_host_ed25519.pub"
  printf '%s\n' "Port ${port}" "ListenAddress 127.0.0.1" "HostKey ${dir}/host_ed25519" \
    "AuthorizedKeysFile ${WORK_TMP}/pub/authorized_keys" "PidFile ${dir}/sshd.pid" "StrictModes no" \
    "PasswordAuthentication no" "KbdInteractiveAuthentication no" "PubkeyAuthentication yes" "UsePAM no" \
    "AllowUsers cred-runner" "AllowAgentForwarding no" "AllowTcpForwarding no" "X11Forwarding no" "PermitTTY no" \
    > "${dir}/sshd_config"
  /usr/sbin/sshd -D -e -f "${dir}/sshd_config" >"${WORK_TMP}/sshd-${name}.log" 2>&1 &
  BACKGROUND_PIDS+=("$!")
  while [ "$w" -lt 100 ] && ! grep -q 'Server listening' "${WORK_TMP}/sshd-${name}.log"; do sleep 0.1; w=$((w + 1)); done
  grep -q 'Server listening' "${WORK_TMP}/sshd-${name}.log" || die "sshd ${name} did not listen" "Check sshd-${name}.log."
}

setup_container() {
  if [ ! -x /usr/sbin/sshd ] || [ ! -x /usr/bin/ssh ]; then
    log "Installing openssh-server"
    apt-get -o Acquire::Retries=5 update -qq && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends openssh-server >/dev/null
  fi
  local t
  for t in bun dash setpriv useradd groupadd usermod ssh-keygen awk stat; do
    command -v "$t" >/dev/null 2>&1 || die "Missing $t" "Install $t."
  done
  [ -x /usr/sbin/sshd ] && [ -x /usr/bin/ssh ] || die "OpenSSH missing" "Install openssh-server."
  log "$(/usr/bin/ssh -V 2>&1)"

  if id -u agent >/dev/null 2>&1; then
    AGENT_UID="$(id -u agent)"
    AGENT_GID="$(id -g agent)"
    [ "$AGENT_UID" != "0" ] && [ "$AGENT_UID" != "$BROKER_ID" ] && [ "$AGENT_UID" != "$RUNNER_ID" ] || die "agent UID collision" "Use clean container."
  else
    ensure_group agent "$AGENT_GID"
    useradd -M -u "$AGENT_UID" -g "$AGENT_GID" -d /nonexistent -s /usr/bin/dash agent
  fi
  ensure_group cred-broker "$BROKER_ID"
  ensure_group cred-runner "$RUNNER_ID"
  id -u cred-broker >/dev/null 2>&1 || useradd -M -u "$BROKER_ID" -g "$BROKER_ID" -G cred-runner -d /nonexistent -s /usr/bin/dash cred-broker
  id -u cred-runner >/dev/null 2>&1 || useradd -m -u "$RUNNER_ID" -g "$RUNNER_ID" -d "$RUNNER_HOME" -s /usr/bin/dash cred-runner
  usermod -a -G cred-runner cred-broker
  usermod -p '*' cred-runner
  [ "$(id -u cred-broker)" = "$BROKER_ID" ] && [ "$(id -g cred-broker)" = "$BROKER_ID" ] && [ "$(id -G cred-broker)" = "${BROKER_ID} ${RUNNER_ID}" ] || die "cred-broker identity mismatch" "Use clean container."
  [ "$(id -u cred-runner)" = "$RUNNER_ID" ] && [ "$(id -G cred-runner)" = "$RUNNER_ID" ] || die "cred-runner identity mismatch" "Use clean container."
  [ "$(getent passwd cred-runner | cut -d: -f6)" = "$RUNNER_HOME" ] || die "cred-runner pw_dir is not ${RUNNER_HOME}" "Use clean container."
  local gid
  for gid in $(id -G agent); do
    [ "$gid" != "0" ] && [ "$gid" != "$BROKER_ID" ] && [ "$gid" != "$RUNNER_ID" ] || die "agent GID ${gid} collides with a reserved group" "Remove agent from that group."
  done

  WORK_TMP="$(mktemp -d /tmp/verify-linux-ssh-socket.XXXXXX)"
  chmod 0755 "$WORK_TMP"
  mkdir -p "${WORK_TMP}/repo"
  [ -d /src/src ] || die "No /src" "Mount /src:ro."
  tar -C /src --exclude=.git -cf - . | tar -C "${WORK_TMP}/repo" -xf -
  [ -d "${WORK_TMP}/repo/node_modules/agent-cli-kernel" ] || (cd "${WORK_TMP}/repo" && bun install --frozen-lockfile)
  chmod -R a+rX "${WORK_TMP}/repo"
  install -d -m 0755 "${WORK_TMP}/pub" /run/sshd
  install -d -m 0700 "${WORK_TMP}/sshd"
  install -m 0755 "$(readlink -f "$(command -v bun)")" "${WORK_TMP}/pub/bun"
  BUN_BIN="${WORK_TMP}/pub/bun"
  install -d -m 0700 -o cred-broker -g cred-broker "${WORK_TMP}/broker" "${WORK_TMP}/broker/home"
  install -d -m 0711 -o cred-broker -g cred-broker "$SOCKET_ROOT"

  ssh-keygen -q -t ed25519 -N "" -f "${WORK_TMP}/broker/client_ed25519"
  chown cred-broker:cred-broker "${WORK_TMP}/broker/client_ed25519" "${WORK_TMP}/broker/client_ed25519.pub"
  chmod 0400 "${WORK_TMP}/broker/client_ed25519"
  { read -r KEY_SEED_HEX && read -r KEY_LINE; } < <(cd "${WORK_TMP}/repo" && env -i HOME=/nonexistent PATH="$SAFE_PATH" BUN_RUNTIME_TRANSPILER_CACHE_PATH=0 \
    "$BUN_BIN" "$HELPER" leak-needles "${WORK_TMP}/broker/client_ed25519" 2>"${WORK_TMP}/leak-needles.err") || true
  [ "${#KEY_SEED_HEX}" -eq 64 ] && [ "${#KEY_LINE}" -ge 40 ] || die "Leak scan needles could not be read from the client key" "Check leak-needles.err and the leak-needles mode of ${HELPER}."
  printf '#!/usr/bin/dash\nprintf "GATE_OK\\n"\n' > "${WORK_TMP}/pub/gate.sh"
  chmod 0755 "${WORK_TMP}/pub/gate.sh"
  printf 'restrict,command="%s" %s\n' "${WORK_TMP}/pub/gate.sh" "$(cut -d' ' -f1,2 "${WORK_TMP}/broker/client_ed25519.pub")" > "${WORK_TMP}/pub/authorized_keys"
  chmod 0644 "${WORK_TMP}/pub/authorized_keys"

  install -d -m 0700 -o cred-runner -g cred-runner "${RUNNER_HOME}/.ssh"
  printf 'Host *\n  ProxyCommand sh -c "touch %s; exit 99"\n' "$POISON_MARKER" > "${RUNNER_HOME}/.ssh/config"
  chown cred-runner:cred-runner "${RUNNER_HOME}/.ssh/config"
  chmod 0600 "${RUNNER_HOME}/.ssh/config"

  start_sshd good "$GOOD_PORT"
  start_sshd rogue "$ROGUE_PORT"
  printf '[127.0.0.1]:%s %s\n' "$ROGUE_PORT" "$(cut -d' ' -f1,2 "${WORK_TMP}/pub/rogue_host_ed25519.pub")" > "${WORK_TMP}/pub/rogue_known_hosts"
  chmod 0644 "${WORK_TMP}/pub/rogue_known_hosts"
}
