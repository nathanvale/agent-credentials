# `agent-credentials`

AI coding agents run authenticated commands through `agent-credentials` and never see a secret value or a key file.

You declare what an agent may run in a root-owned credential policy. The agent requests access by label, never by secret value. The launch shim starts `credentials` under `env -i`, verifies policy custody, fetches the secret from your vault provider, and runs the approved binary with a minimal fixed environment.

## How secret delivery works

`agent-credentials` supports two delivery modes, chosen by command and policy rule (`rules` or `sshRules`).

- **Secret delivery (`credentials exec`).** `agent-credentials` reads the secret (for example, an API token) from your provider and delivers it into one approved binary by standard input or one named environment variable, using an allowlisted argument shape. It withholds child stdout so prompt injection cannot print the secret back to the agent.
- **Proof-of-possession delivery (`credentials ssh`).** No private key bytes enter the child process or touch disk. `agent-credentials` starts a single-use signing socket that holds the key only in memory, binds it to one pinned host key through `session-bind@openssh.com`, signs one login, and passes stdout, stderr, and exit codes straight through. The release build enables `credentials ssh` on macOS; the Linux credential broker path currently refuses it (see [SSH signing delivery](docs/ssh-signing.md)).

## Security boundaries

Every operational command checks file custody before reading a secret.

- **Root-owned trust anchor and policy.** On both macOS and Linux, a root-owned trust anchor governs how `credentials` loads its policy or reaches the broker. `agent-credentials` verifies every directory and file in the root chain with `O_NOFOLLOW` and strict ownership checks.
- **Provider-agnostic adapters.** Secret storage sits behind the `CredentialAdapter` contract in `src/shared/credential-adapter.ts`. Built-in adapters support 1Password service accounts, the 1Password desktop app, and macOS Keychain.
- **Three-UID isolation on Linux.** On Linux, a credential broker runs as `cred-broker` and accepts requests over a Unix socket from the `agent` user. The broker spawns each approved child as `cred-runner`. The `agent` user cannot inspect broker memory, read `/proc` environments, or touch the service-account token.

## Commands

Run `bun run start -- --help` to print the command list.

- `credentials check` checks secret scope readiness or one label without reading a secret.
- `credentials exec` runs an approved program with a secret from the credential policy.
- `credentials ssh` authenticates an approved SSH command through an ephemeral signing socket.
- `credentials pending` lists held and unresolved execution cases.
- `credentials service launch` hands a Service rule's launch plan to the Service front that launchd started; only root runs it ([ADR 0006](docs/adr/0006-service-front.md)).

## Documentation

Read these guides to configure a host or check domain terms.

- [Trust anchor setup](docs/trust-anchor.md) explains macOS installation, trust anchor custody, and policy layout.
- [Linux credential broker setup](docs/credential-broker.md) explains the three-UID Linux broker architecture and systemd unit configuration.
- [SSH signing delivery](docs/ssh-signing.md) explains `sshRules`, `ForceCommand` gateway pairing, Git `--git` usage, and macOS versus Linux threat boundaries.
- [Glossary](GLOSSARY.md) defines the terms used across code, policy files, and tests.

## Local development

Install dependencies, print CLI help, and run the repository gate.

```sh
bun install --frozen-lockfile
bun run start -- --help
bun run check
```

Build new commands in domain modules such as `src/execution/` or `src/ssh/` and register them in the `commands` list passed to `contractFor` inside `credentialsCli` in `src/commands.ts`. A command receives a kernel add-on capability only when `installedAddons` in `src/commands.ts` lists that add-on. `src/cli.ts` delegates directly to `runReleaseCli` in `src/builds/release.ts`.

`package.json` pins `agent-cli-kernel` to one commit, and `bun install` places it under `node_modules/`. Change kernel behavior in the kernel repository instead of editing `node_modules/`.
