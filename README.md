# `agent-credentials`

AI coding agents run authenticated commands through `agent-credentials` and never see a secret value or a key file.

You declare what an agent may run in a root-owned credential policy. The agent requests access by label, never by secret value. `agent-credentials` checks the policy, fetches the secret from your vault provider, and runs the approved binary in an `env -i` environment.

## How secret delivery works

`agent-credentials` supports two delivery modes. The mode matches whether the target binary expects a bearer token or an SSH signature.

- **Bearer token delivery (`credentials exec`).** `agent-credentials` reads the secret from your provider and injects it into one approved binary with an allowlisted argument shape. It withholds child stdout so prompt injection cannot print the token back to the agent.
- **Proof-of-possession delivery (`credentials ssh`).** No private key bytes enter the child process or touch disk. `agent-credentials` starts a single-use, in-memory signing socket bound to one pinned host key through `session-bind@openssh.com`. It signs one login and passes stdout, stderr, and exit codes straight through.

## Security boundaries

Every operational command checks file custody before reading a secret.

- **Root-owned trust anchor and policy.** On macOS, a root-owned trust anchor points to your policy file. `agent-credentials` verifies every directory and file in that chain with `O_NOFOLLOW` and strict ownership checks.
- **Provider-agnostic adapters.** Secret storage sits behind the `CredentialAdapter` contract in `src/shared/credential-adapter.ts`. Built-in adapters support 1Password service accounts, the 1Password desktop app, and macOS Keychain.
- **Three-UID isolation on Linux.** On Linux, a credential broker runs as `cred-broker` and accepts requests over a Unix socket from the `agent` user. The broker spawns each approved child as `cred-runner`. The `agent` user cannot inspect broker memory, read `/proc` environments, or touch vault tokens.

## Commands

Run `bun run start -- --help` to print the command list.

- `credentials check` checks secret scope readiness or one label without reading a secret.
- `credentials exec` runs an approved program with a bearer secret from the credential policy.
- `credentials ssh` authenticates an approved SSH command through an ephemeral signing socket.
- `credentials pending` lists held and unresolved execution cases.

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

Declare new commands in `src/commands.ts` and register them in the `commands` list there. `src/cli.ts` passes that list to `agent-cli-kernel`. The kernel handles input parsing, routing, and output contracts.

`package.json` pins `agent-cli-kernel` to one commit under `node_modules/`. Change kernel behavior in the kernel repository instead of editing `node_modules/`.
