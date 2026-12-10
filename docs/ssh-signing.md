# SSH Signing Guide

This guide sets up `credentials ssh`, the **SSH command** that lets an agent run one approved SSH login without ever holding the private key. Keep every **Credential policy** host-owned outside git.

## 1. How Proof-of-Possession Delivery Works

`credentials exec` hands a bearer secret to a child program. An SSH key needs a stronger rule, because whoever holds the key bytes can log in anywhere the key is trusted. `credentials ssh` never hands the key over. It proves possession of the key once, for one pinned host, and then forgets it.

```text
caller -> Native launcher (macOS) / Launch shim (Linux) -> credentials ssh --label <label> [--git] -- [args...]
  1. match the SSH access rule, check the Tripwire, check the --git grammar
  2. read the key through the Credential adapter into a Read-once secret (memory only)
  3. start a Signing socket in a fresh 0700 folder beside a generated known_hosts file
  4. run /usr/bin/ssh with locked flags and SSH_AUTH_SOCK set to the Signing socket
  5. remove the folder when ssh exits, times out, or is stopped
```

Why no private key bytes reach the child or the disk:

- The key is parsed in memory and the parse buffers are zeroed. No key file is written.
- `ssh` receives only a socket path. The **Signing socket** answers three requests: list one identity, bind the session, and sign one login.
- **Host key binding** makes the socket verify that the SSH session was signed by the pinned host key before it signs. A login to any other host gets no signature.
- The socket signs at most once per run, only for the pinned user, and refuses forwarded sessions.
- `ssh` runs with `-F /dev/null`, `-a`, `-T`, `-x`, `IdentityFile=none`, `ClearAllForwardings=yes`, `StrictHostKeyChecking=yes`, and `GlobalKnownHostsFile=/dev/null`, so no user or system SSH config, agent forwarding, or `known_hosts` file takes part.

The command streams. Standard input, output, and error pass straight through with no envelope, and the exit code is the exit code of `ssh` (or `128` plus the signal number). A refusal before `ssh` starts goes to standard error and leaves standard output empty. Runs do not lock each other, so several can run at once.

## 2. Configure `sshRules`

Add an `sshRules` array beside `rules` in the **Credential policy**. Each entry is one **SSH access rule**. A **Secret label** must be unique across `rules` and `sshRules`. An unknown key makes the whole policy invalid.

```json
{
  "scopes": {
    "ops-vault": {
      "adapter": "service-account",
      "vaultId": "<vault-id>",
      "tokenSource": { "kind": "host-secret-file", "path": "/var/lib/agent-credentials/token" }
    }
  },
  "rules": [],
  "sshRules": [
    {
      "label": "build-host-ssh",
      "name": "Build host login",
      "scope": "ops-vault",
      "reference": "op://<vault-id>/<item-id>/private key",
      "host": "build.example.internal",
      "port": 22,
      "user": "deploy",
      "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI<host-public-key>",
      "cwd": "/opt/agent-credentials/work",
      "timeoutMs": 600000
    }
  ]
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `label` | yes | **Secret label** the caller passes as `--label`. |
| `name` | no | Readable name. Defaults to the label. |
| `scope` | yes | A **Secret scope** declared under `scopes`. |
| `reference` | yes | **Secret reference** of the private key, in the form of the scope's **Credential adapter**. |
| `host` | yes | Exact host name or address. No leading `-`, no `@`, no spaces. |
| `port` | no | `1` to `65535`. Defaults to `22`. |
| `user` | yes | Remote login user. |
| `hostKey` | yes | The server's Ed25519 host key as `ssh-ed25519 <base64>`. This is the only source for the generated `known_hosts` file. |
| `sshPath` | no | Absolute path of the SSH program. Defaults to `/usr/bin/ssh`. Must sit in a **Root chain**. |
| `cwd` | yes | **Working folder** where `ssh` starts. The caller must not run from inside it (**Tripwire**). |
| `timeoutMs` | no | `1000` to `3600000`. Defaults to `60000` (60 seconds). After it, `ssh` is stopped and the run reports `DOMAIN_CREDENTIALS_TIMED_OUT`. |

Read the server's host key on the server (`cat /etc/ssh/ssh_host_ed25519_key.pub`) or from a trusted channel. Do not copy it from a first connection you cannot verify.

Key formats. The secret must be an unencrypted Ed25519 private key in one of two PEM forms, with a strict 65,536-byte UTF-8 input ceiling and linear-time ASCII whitespace trimming:

- PKCS#8 (`-----BEGIN PRIVATE KEY-----`), which is what `op read` returns for a 1Password SSH Key item. Parsed strictly as a single PEM block with canonical base64 round-trip validation and canonical ASN.1 DER outer `SEQUENCE` length framing (rejecting multi-block PEM, non-canonical base64 padding bits, indefinite or non-minimal BER lengths, and trailing DER bytes).
- OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`), which is what `ssh-keygen -t ed25519 -N ""` writes.

An encrypted key, an RSA or ECDSA key, an oversized input, a malformed DER wrapper, or a file holding more than one key is refused with `DOMAIN_CREDENTIALS_UNAVAILABLE`, and the message never includes key bytes.

Check a rule without reading the key:

```sh
credentials check --label build-host-ssh --json
```

`check --label` reports **Readiness** (`ready`, `missing`, or `unavailable`) from the policy, the scope, and the custody of `sshPath`. It makes zero secret reads.

## 3. Pair the Rule With a Remote `ForceCommand` Gate

`credentials ssh` decides who may log in, to which host, as which user. It does not decide what the login may do: without `--git`, every argument after `--` goes to the remote host unchanged. The remote host is the policy decision point for commands, and it must enforce that itself.

On the remote host, bind the public key to one gate program in `authorized_keys`:

```text
restrict,from="10.0.0.0/24",command="/usr/local/bin/agent-gate" ssh-ed25519 AAAA<client-public-key> agent
```

- `restrict` turns off port, agent, and X11 forwarding, PTY allocation, and `~/.ssh/rc`.
- `from=` limits the source addresses that may use the key.
- `command=` is a per-key `ForceCommand`. `sshd` runs the gate for every login with this key and puts what the caller asked for in `SSH_ORIGINAL_COMMAND`.

The gate should treat `SSH_ORIGINAL_COMMAND` as untrusted text: match it against a fixed list of verbs, run the matching program with fixed arguments, and exit non-zero otherwise. Never pass it to a shell. The gate, not this repository, is where a remote verb is allowed or refused, because only the remote host sees the command after every client-side rewrite. A Git hosting service plays the same role by offering only Git over SSH.

## 4. Git and Bitbucket

For Git, use `--git`. It accepts only the arguments Git passes to `ssh`:

```text
[-G] [-o SendEnv=GIT_PROTOCOL] [-4 | -6] [-p <port>] [user@]host "git-upload-pack '<path>'"
```

`host`, `user` (when given), and `port` (when given) must equal the rule. The remote command must be exactly one `git-upload-pack`, `git-receive-pack`, or `git-upload-archive` with a single-quoted path made of letters, digits, and `._/~:-`, and no `..` path segment. Any other option (`-o ProxyCommand=...`, `-L`, `-R`, `-D`, `-F`, `-i`), host, user, port, or command is refused with `DOMAIN_CREDENTIALS_UNAPPROVED` before any secret read. `-G`, the probe Git may run to detect the SSH variant, exits `0` with no output, no secret read, and no connection.

A rule for Bitbucket Cloud uses `"host": "bitbucket.org"`, `"user": "git"`, `"port": 22`, and Bitbucket's published Ed25519 host key. Then:

```sh
export GIT_SSH_VARIANT=ssh
export GIT_SSH_COMMAND="credentials ssh --label bitbucket-git --git --"
git clone git@bitbucket.org:<workspace>/<repository>.git
git fetch ssh://git@bitbucket.org/<workspace>/<repository>.git main
```

Set `GIT_SSH_VARIANT=ssh` so Git uses the OpenSSH argument form and skips the probe. Each Git network operation is one run and one secret read. `GIT_PROTOCOL` reaches `ssh` only when Git asks with `SendEnv` and the value is exactly `version=1` or `version=2`; the **Launch shim** clears the environment, so through the shim Git falls back to its original protocol.

## 5. Threat Model

What holds on every platform:

- The agent never receives key bytes, and no key file exists.
- A signature is only produced for a session with the pinned host key, the pinned user, and no forwarding, at most once per run.
- A poisoned `~/.ssh/config`, system SSH config, or `known_hosts` file is ignored.
- The remote host still decides which commands run.

### macOS: same-user residual

On macOS the agent and `credentials` run as the same user. During a run, the **Signing socket** is a `0600` socket in a `0700` folder owned by that user, so another process of the same user can connect to it.

- It cannot get a signature for a different host. **Host key binding** refuses it.
- It can race the real `ssh` for the single signature and log in to the same pinned host as the same pinned user. The remote `ForceCommand` gate still applies to that login, which is why the gate matters.
- A same-user process can also start `credentials ssh` itself. The policy is the limit: it reaches only the hosts and users the owner approved.

Keychain custody. With the **Keychain adapter** or a `macos-keychain` **Token source**, provision the item with the shipped **Keychain provisioner**: pipe the key or token on stdin with `op read -n "<secret reference>" | /usr/local/libexec/agent-credentials/credentials-provisioner --service <service> --account <account>` (`-n` keeps a trailing newline out of the stored item), which deletes any prior item and adds one pinned solely to `/usr/local/bin/credentials` (see section 7 of the [macOS Trust Anchor Setup and Migration Guide](trust-anchor.md)), then require `"readiness": "ready"` from `/usr/local/bin/credentials check --label <label> --json`. The compiled **Native launcher** at `/usr/local/bin/credentials` serves lookups to `credentials-bin` over the private FD 3 **Keychain pipe** with zero `/usr/bin/security -w` spawns. Never grant Always Allow to `/usr/bin/security` or `/usr/local/libexec/agent-credentials/credentials-bin`. Local ad-hoc rebuilds change `cdhash`, so re-provision items after each rebuild; Developer ID releases keep a stable identity ([Release Runbook](release-archive.md)). See [ADR 0003](2026-12-10-native-launcher.md), [ADR 0004](2026-12-10-release-archive.md) and the [Security Ledger](security-ledger.md).

### Linux: three-UID isolation

The Linux layout from the [Linux Credential Broker Setup Guide](credential-broker.md) closes the same-user gap by splitting the roles across three users:

- `agent` calls `credentials` and belongs to neither of the other groups.
- `cred-broker` reads the key and owns the **Signing socket**.
- `cred-runner` runs `ssh` and reaches the socket only through its group.

The **Signing socket** supports this with a setgid `2710` folder, a `0660` socket, and a `0640` `known_hosts` file, all owned `cred-broker:cred-runner`. `cred-broker` needs `cred-runner` as a supplementary group and no capability. `agent` gets `Permission denied` on the folder and the socket, so it cannot race for the signature.

`credentials ssh` through the **Credential broker** is not enabled yet: on a `broker-client` **Trust anchor** it refuses with `DOMAIN_CREDENTIALS_UNAVAILABLE`. What is proven today is the socket layout itself. Run the proof in a throwaway Ubuntu 24.04 container:

```sh
./scripts/verify-linux-ssh-socket.sh
./scripts/verify-linux-ssh-socket.sh --image <image-ref>
```

The script creates the three users, plants a poisoned `~/.ssh/config` in the real home folder of `cred-runner`, starts a good and a rogue loopback `sshd`, and checks:

1. Negative control: without `-F /dev/null`, the poisoned config runs.
2. `agent` is denied the socket folder and the socket.
3. `cred-runner` logs in with `HOME=/nonexistent`, and the poisoned config does not run.
4. A login to the rogue host is refused before any signature.
5. A second login on the used socket is refused.
6. The socket process exits by itself and removes its folder.

It prints no key bytes and removes everything it created when it passes.

### Residual risks

- A same-user process on macOS can take the one signature for the pinned host during a run.
- Remote commands are only as narrow as the remote gate. Without `--git`, this tool does not inspect them.
- `root` on the local host can read the key from memory.
- The host key in the policy is trusted as written. A wrong `hostKey` pins the wrong server.
