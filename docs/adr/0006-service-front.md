# ADR 0006: Service Front Becomes the Server After a Launch Plan Handoff

## Status

Accepted (2026-12-13). Decided by Nathan in Spec 8 (`#95`); the walking skeleton lands in `#100`.

## Context

A **Service rule** runs a long-running program, such as an MCP server, that launchd or systemd starts and restarts. The program needs its secrets at start, must run as its own **Service user**, and must keep running after `credentials` has exited. An **Access rule** cannot do this: the **Exec command** stops its program at the rule's timeout and holds a journal case while the program runs.

Three forces shape the launch path:

1. **Who holds root.** Only root may switch to the **Service user**, and agents have no root. Whatever starts the server therefore runs as root and must stay small enough to audit.
2. **Who keeps the secrets.** JavaScript strings cannot be scrubbed, so the Bun **Release build** that reads the secrets must be short-lived and must never be the server's parent for the server's lifetime.
3. **Who the supervisor watches.** launchd and systemd restart the process they started. If the server is a grandchild, the supervisor watches the wrong process and a crash is not restarted cleanly.

[ADR 0003](0003-native-launcher.md) already places a compiled C **Native launcher** in front of the **Release build**, with a private **Keychain pipe** on file descriptor 3.

## Decision

launchd or systemd starts the **Native launcher** in its service mode, the **Service front**. It runs `credentials service launch --label <label>` for a **Launch plan** and then becomes the server in the same process.

1. **Service mode is a route, not a second binary.** The **Native launcher** enters service mode when its arguments name the `service launch` route. No new installed binary, signing identity or Keychain access entry is added.
2. **`credentials` decides, the front acts.** `credentials service launch` refuses unless its effective user is root (`DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT`), reads the rule from the root-owned **Credential policy**, reads the secret, and returns one **Launch plan** over the **Keychain pipe**: an outcome, the **Service user**, log file, pid file, **Working folder**, executable, arguments, delivery names and secret values, closed by a count. The service file never names the user, so an edited service file cannot change it.
3. **One recorded effect, acknowledged before it is journalled.** The handoff is the single recorded effect `service.handoff`. The **Service front** opens the log with append and no-follow, writes the pid file, switches user (`initgroups`, `setgid`, `setuid`, then verifies `getuid` and `geteuid`), enters the **Working folder** and checks the executable. Only then does it answer `ready`. Any earlier failure answers `failed` with its cause and exits non-zero, and `credentials` records no started **Service launch**.
4. **The front becomes the server.** After `ready`, the front waits for the **Release build** to exit 0, then replaces itself with the server using `posix_spawn` with `POSIX_SPAWN_SETEXEC` and `POSIX_SPAWN_CLOEXEC_DEFAULT`. The server keeps the supervisor's process id, inherits no file descriptor 3, gets a fixed `PATH` plus its delivery variables, default signal dispositions and an empty signal mask, and writes to the opened log.
5. **Secrets never touch argv or the front's own environment.** Secret values travel only inside **Launch plan** frames and are set only on the final exec. The front wipes its frame buffer with `memset_s` after each frame and wipes the plan on every path that does not become the server, a plan cut short included.

## Alternatives Rejected

1. **An always-running macOS broker.** A persistent root broker, like the Linux **Credential broker** of [ADR 0002](0002-credential-broker.md), would hold secret-reading authority for the machine's whole uptime, need its own socket, caller authentication and crash recovery, and give the supervisor a broker to watch rather than the server. The **Service front** holds root only for the seconds between start and exec.
2. **A post-result hook.** Letting `credentials` finish and then run a hook that starts the server would make the Bun process, or a shell it spawns, the server's parent. Secrets would cross a second process boundary on argv, an environment or a temporary file, the journal would close before anyone knew whether the server started, and the supervisor would watch a process that has already exited.
3. **`process.execve` from the Bun build.** Becoming the server from JavaScript would put unscrubbable secret strings, the Bun runtime's open descriptors and its signal state in the path of the user switch.

## Security Invariants

- A non-root caller of `credentials service launch` is refused before any secret is read or anything is spawned.
- The **Service front** answers `ready` only after the user switch is verified and the executable check passes, so a started **Service launch** is never journalled for a server that could not start.
- No secret value appears in any process's argv, in the front's environment, in diagnostics, in command output or in the journal. A scan with compile-time pause points and a planted positive control proves it (`tests/contract/service-front-secret-scan.test.ts`).
- A release-shaped build carries no test-only compile-time define: a test compares its bytes with a test build's. The self user switch define is also refused at run time when the front runs as root. A **Pause point** works as root, so the hosted root test can scan a real launch; only a test build has one.

## Consequences

- The server's lifetime is no longer bounded by a rule timeout, and a **Service launch** is a closed record, never a **Pending case**.
- Rotating a secret means restarting the server, because the secret is delivered only at exec.
- The front runs as root until the user switch, so every step before it is part of the trusted base and is covered by `bun run check:native` and the sanitizer harnesses.
- This walking skeleton delivers one environment-variable secret on macOS. Several secrets, custody of the executable and token, the **Refused marker**, the crash-loop bound, the Linux front and the operator commands follow in later tickets of Spec 8.
- Confirmation: `tests/contract/service-launch.test.ts`, `tests/contract/service-front.test.ts`, `tests/contract/launch-plan-frame.test.ts`, and the hosted macOS `sudo` step in `.github/workflows/native-launcher.yml`.
