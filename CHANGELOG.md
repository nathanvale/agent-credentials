# agent-credentials

## 0.1.0

### Minor Changes

- 8e7f815: Extract shared Root chain C helpers into native/root-chain.{h,c}, add the shipped macOS Keychain provisioner with strict stdin and memset_s zeroization checks, wire credentials-provisioner into build:release, release:archive, host-installer.sh, and CI, and add the live Developer ID sibling ACL proof to the signed macOS release workflow.
- 7636207: Extend Release archives and the POSIX Host installer for Linux (`linux-x64` and `linux-arm64`) with the `/usr/bin/dash` Launch shim, Linux `credential-broker` installation layout, systemd restart notice, root-owned CI smoke steps, and standalone `host-installer.sh` release attestation and upload.
- f49b343: Add `install.sh`, a fetching installer published and attested with each release. One command checks the release, stages it in a private folder, and installs it behind a single password prompt with a clean root environment.
- dfcd34d: Add `credentials ssh --git`, which accepts only the arguments git passes under `GIT_SSH_VARIANT=ssh` (pinned host, user, and port, one approved git command, and a `-G` probe with zero secret reads), add Signing socket folder mode, `known_hosts` mode, and group options for the Linux three-UID layout, add `scripts/verify-linux-ssh-socket.sh`, the streaming, concurrency, timeout, and Launch shim contract tests, the live Playground SSH test, and the `docs/ssh-signing.md` operator guide.
- 0e2fbe5: Parse unencrypted OpenSSH Ed25519 private keys in memory with zeroed buffers and typed refusals, harden the Signing socket (explicit mutating-request refusal, injected idle clock with a policy-bounded wait after Host key binding, Stale socket sweep), report `credentials check --label` Readiness for SSH access rules with zero secret reads, and stop reading `--json` after `--` in the Launch shim and Release build refusal routes.
- da42c4b: Add the credentials ssh walking skeleton with sshRules policy parsing, PKCS#8 Ed25519 key parsing, host-key-bound Signing socket, and locked ssh invocation.

### Patch Changes

- 6111d66: Give `credentials --help` a summary, an Agent start block, and the Help groups `Inspect (read-only)` and `Deliver secrets (external)`, report the `package.json` version from `credentials --version`, and name the credential adapter instead of `op` in the `exec` and `ssh` adapter verification refusals.
- 31a50f9: Enforce caller folder tripwire in `credentials exec`, add full Check 5 launch shim and planted-fault contract tests, guard `src/cli.ts` with `import.meta.main`, replace regex import scan with `Bun.Transpiler`, and tighten `check:1password-ids` against non-exempt `op://` vaults, 1Password web links, and `.env` overrides.
- be897d7: Add the desktop-app credential adapter, `OnePasswordAccount` scope policy validation, shared 1Password CLI verifier/helper module, release/live/test build registrations, Spec 2 Check 1 and Check 5 contract tests, and the Check 2 live test harness.
- 1dbecdb: Add the privilege-separated POSIX Host installer with stage, install, and check subcommands, embed host-installer.sh in darwin-arm64 Release archives, and add a pinned shellcheck lint gate.
- 2f565ca: The host installer now restores the previous install when it receives HUP, INT or TERM part way through replacing files, instead of deleting its backups and leaving a mix of old and new files.
- a66a0ea: Move the agent-cli-kernel pin from ebaddd4 to b77f05d (adds allowBunSecrets option to kernelLint).
- 9de0c91: Move the agent-cli-kernel pin from e94a270 to de9a3ed (adds raw-passthrough commands and stdio inherit on ProgramRequest).
- c5eb393: Move the agent-cli-kernel pin from b77f05d to e94a270 (adds agent-cli-kernel/linux-broker and non-root uid/gid support on ProgramRequest).
- 898d684: Move the agent-cli-kernel pin from 64e0faa to ebaddd4 (brings in exact child environment and workingFolder support on ProgramRequest).
- 5391988: Add the read-only macOS Keychain adapter (`keychain`) with `keychain://<service>/<account>` credential policy support, Release/Live/Test build registrations, Check 3/5 contract tests, and Check 4 live harness.
- bb52dfa: Add the binary FD 3 Keychain pipe client, wire it into the Release build's Keychain adapter and Service-account adapter with per-run token deduplication and pre-spawn FD 3 close, and remove `/usr/bin/security -w` from the Service-account adapter.
- 98a7eb8: Enforce five-sink secret redaction and leak-scan contracts, 2 s process-group `SIGTERM`-to-`SIGKILL` timeouts, and 15 s adapter stall bounds across `readSecret`, `checkScope`, and `checkReference`.
- 5e61799: Add public Linux Credential broker owner setup guide (`docs/credential-broker.md`).
- e3d9670: Add three-UID Linux container verification harness (`scripts/verify-linux-broker.sh`), bare-metal systemd service unit template (`docs/credential-broker-service.txt`), and contract test (`tests/contract/linux-broker-service.test.ts`).
- a48e861: Add Linux broker-client Trust anchor, privilege-separated Credential broker server, Broker manifest and Broker socket modules, and `#!/usr/bin/dash` Launch shim.
- ef13d74: Add the compiled C Native launcher, Keychain pipe frame parser, polyglot check:native gate, build:release script, and macOS Hosted check workflow, and retire the macOS zsh Launch shim.
- 93de079: Map kernel `busy` transaction refusals to `DOMAIN_CREDENTIALS_HELD`, bound concurrent `state.history()` reads in `credentials pending` to 8 workers, and add full Spec Check 8 contract tests covering live `_HELD`, `SIGKILL` supersede, and `_UNRESOLVED` recovery.
- a84180c: Add `credentials check [--label]`, env secret delivery, full credential policy and filesystem custody checks, and `GLOSSARY.md` cleanup.
- ab5de34: Add macOS Trust anchor loader (`readTrustAnchor`), pre-contract `credentials.unconfigured` refusal, unconfigured `--help` and discovery routing through `src/cli.ts`, neutral Release/Live/Test builds with zero `my-agent-dojo` references in `src/`, and `env = false` in `bunfig.toml`.
- fc4ceca: Add per-binary Apple Developer ID signing identity derivation and verification, a deterministic Release archive builder with SHA-256 checksums, and Release archive, Keychain provisioner, and Host installer glossary terms.
- b98ff35: Add Root chain policy verification, bounded `readRootOwnedFile` and shared `readTokenSecretFile` readers, branded `PolicyDigest`, `HostSeam` `chainTop` and `platform`, and Spec 3 glossary updates.
- 0b1d41f: Enforce strict single-block PKCS#8 PEM framing, canonical base64 round-trip decoding, canonical ASN.1 DER outer SEQUENCE length validation, and a 65,536-byte input ceiling in `readSshKey` while preserving encrypted-key precedence. Intentionally, PKCS#1 (`BEGIN RSA PRIVATE KEY`) inputs now return `invalid-key` instead of `unsupported-key-type`, and an OpenSSH key combined with an `ENCRYPTED PRIVATE KEY` marker now returns `encrypted-key`.
- 6c25170: Upgraded template da45bb7 to 5176ea7
- ff303e1: Add the Ticket 1 (#3) walking skeleton for `credentials exec` and minimal `credentials pending`, release/live/test builds, launch shim, `GLOSSARY.md`, `check:1password-ids`, in-memory test adapter, and 1Password service-account adapter.
