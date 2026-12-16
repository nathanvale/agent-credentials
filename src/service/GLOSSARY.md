# Service Rules Glossary

Terms owned by the Service rules context (`src/service/` and the native **Service front**). Core policy, adapter, and build terms live in [GLOSSARY.md](../../GLOSSARY.md).

## Language

**Service rule**:
Approved binding in a **Credential policy** for a long-running program that launchd or systemd starts and restarts, shaped like an **Access rule** but with no timeout, run by a **Service front** as its own **Service user**, with environment-variable **Secret delivery** only; an agent never starts one; see also **Service launch**.
_Avoid_: service access rule, daemon rule, no-timeout rule

**Service user**:
The dedicated operating-system account (`_ac-<label>`) agent-credentials runs a **Service rule**'s program as, never an agent's account; see also **Runner user** and **Broker user**.
_Avoid_: daemon user, runner (unqualified), service account (a 1Password term)

**Service launch**:
One start of a **Service rule**'s program by `credentials service launch`, recorded as a single closed journal record; a refused start leaves a **Refused marker** instead; see also **Pending case**.
_Avoid_: service run, service case

**Service front**:
The **Native launcher** in its service mode: started by launchd or systemd as root, it gets a **Service rule**'s **Launch plan** from `credentials`, switches to the **Service user** and becomes the program; see also **Service launch**.
_Avoid_: service wrapper, final stage, handover hook

**Launch plan**:
The framed record `credentials service launch` returns to the **Service front** over the **Keychain pipe**: an outcome, the **Service user**, log file, pid file, **Working folder**, executable, arguments, delivery names and secret values, closed by a count; the **Service front** answers it with a **Launch acknowledgement**.
_Avoid_: launch spec, start plan, handoff payload

**Launch acknowledgement**:
The **Service front**'s answer to a **Launch plan** over the **Keychain pipe**: `ready` once the user switch is verified and the executable check has passed, or `failed` with its cause; `credentials` records a started **Service launch** only after `ready`.
_Avoid_: ack (in prose), launch reply, handoff result

**Pause point**:
A named place in a test build of the **Service front** where it stops, marks itself reached and waits for the test to resume it, so a secret scan can inspect a real **Service launch** part way through; a test-only compile-time define adds it, and no **Release build** carries one.
_Avoid_: breakpoint, sync point, sleep (for a pause point)

**Refused marker**:
A root-owned record in the **Service state folder** (`refused/<label>`) that a **Service rule**'s start was permanently refused (a missing secret, an invalid policy, failed **Service custody**) or hit the **Crash-loop bound**, with its cause; later starts read no secret until root clears it. A temporary refusal, such as an unreachable **Credential adapter**, leaves none.
_Avoid_: failure flag, lock file

**Service scope**:
A **Secret scope** that only root reads: one a **Service rule** uses, or one whose **Token source** is `macos-system-keychain`. No **Access rule** or **SSH access rule** may use it, and a caller that is not root gets `needs-root` **Readiness** for it without `op` running; see also **System keychain**.
_Avoid_: root scope, server scope

**System keychain**:
The **Root-owned** macOS keychain at `/Library/Keychains/System.keychain`, which the system unlocks with its own key when nobody is logged in; it holds what a **Service rule** reads at start, and only root provisions it with the **Keychain provisioner**.
_Avoid_: system store, root keychain

**Owner chain**:
The check that every folder from the **Root chain** top down to a path is a real **Root-owned** folder that group and world cannot write, and that the path itself meets one expectation: `root-only`, `root-only-private` (also no group or world read) or `root-and-service-user` (owned by root or the **Service user**, not world-writable); see also **Root chain** and **Service custody**.
_Avoid_: ownership walk, permission check

**Service custody**:
What `credentials service launch` proves before it reads a secret: the **Service rule**'s executable is one compiled program under an **Owner chain**, its first argument names no existing file, its **Working folder** passes `root-and-service-user`, and each `op` program and token file its **Service scopes** use is `root-only`; see also **Owner chain**.
_Avoid_: service ownership check, launch hardening

**Service state folder**:
The `root-only-private` folder (`/private/var/lib/agent-credentials/service-state` on macOS) that holds every **Service launch**'s journal, the **Launch ledger** and the **Refused markers**, apart from the state folder a **Trust anchor** names for **Credential execution**.
_Avoid_: service state root (in prose), daemon state

**Launch ledger**:
The per-label record, kept in the **Service state folder** outside the journal, of each **Service launch** that read a secret, how each launch ended (`started`, `failed`, `refused` or `unavailable`) and when the rule was last restarted; the **Service front** counts it for the **Crash-loop bound**.
_Avoid_: launch log, restart counter

**Crash-loop bound**:
The limit of 5 **Service launches** that read a secret, for one label in 15 minutes, counted from the **Launch ledger** by the **Service front** before any secret is read; at the limit it writes a **Refused marker** with cause `crash-loop`, so a failing server reads at most 5 times its secrets per window. A launch that read nothing, such as one an unreachable **Credential adapter** stopped at its first read, is not counted.
_Avoid_: restart limit, rate limit (for the crash-loop bound), backoff

**Restart policy**:
How a supervisor restarts a **Service rule**'s program: always (launchd `KeepAlive` true with `ThrottleInterval` 10, systemd `Restart=always`), because a refusal is state held in the **Refused marker**, not an exit code; the **Crash-loop bound** is what stops a failing server.
_Avoid_: retry policy, backoff policy

**Systemd unit**:
The Linux systemd service file (`agent-credentials-<label>.service` under `/etc/systemd/system/`) that starts a **Service rule**'s **Service front** with the **Restart policy** (`Restart=always`, `RestartSec=10`, `StartLimitIntervalSec=0`) and `LimitCORE=0`, and never names a `User` or `Group`.
_Avoid_: daemon unit, service config

**Service plan**:
The deterministic cross-platform list of steps `planService({ rule, host })` builds for a **Service rule**: its **Service user**, folders, `0640` log file, **Log rotation** config, launchd plist or **Systemd unit**, and supervisor activation.
_Avoid_: install spec, setup manifest

**Service marker**:
The explicit management marker written into every file (`agent-credentials-managed: service=<label>`) and **Service user** record (`dscl` attribute on macOS, GECOS on Linux) created by **Service install**, so install refuses to adopt and **Service uninstall** refuses to delete unmanaged accounts or files.
_Avoid_: ownership tag, stamp

**Readiness summary**:
The root-written world-readable JSON file (`service-status/<label>.json`, mode `0644`) recording a **Service rule**'s non-secret health stages, **Refused marker** cause and last start outcome, so unprivileged `service status` and `service plan` can report **Readiness** without reading secrets or 1Password IDs.
_Avoid_: health cache, status dump

**Log rotation**:
The bounded rotation of a **Service rule**'s mode `0640` (`root:<service-group>`) log file over a 10 MiB threshold keeping at most 5 compressed archives, using hourly **Newsyslog** (without `U`, pid file invalidated on exit) on macOS and `logrotate` (`postrotate` `systemctl kill`) on Linux.
_Avoid_: log cleanup, log rolling

**Service install**:
The idempotent root-only command (`credentials service install`) that verifies every key is `ready`, creates a marked **Service user**, folders, `0640` log file, **Log rotation** file, **Launchd plist** or **Systemd unit**, and starts the rule through the **Service supervisor**.
_Avoid_: daemon setup, unit deploy

**Service uninstall**:
The idempotent root-only command (`credentials service uninstall`) that stops a **Service rule** and deletes only marked files and its marked **Service user**, preserving the **Working folder** unless `--remove-data` is passed, even after the rule leaves the policy.
_Avoid_: daemon teardown, service purge

**Launchd plist**:
The macOS launchd property-list file (`com.nathanvale.agent-credentials.service.<label>.plist`) carrying the **Restart policy**, `SoftResourceLimits` and `HardResourceLimits` `Core` 0, and a **Service marker**, with no `UserName` or `GroupName`.
_Avoid_: daemon plist, launchd config

**Newsyslog**:
The macOS hourly **Log rotation** program and its `/private/etc/newsyslog.d/agent-credentials-<label>.conf` entry (mode `640`, 5 compressed archives over 10 MiB, no `U` flag, pid file invalidated on exit).
_Avoid_: mac logrotate

**Service supervisor**:
launchd on macOS or systemd on Linux, which starts, restarts and stops a **Service rule**'s **Service front**.
_Avoid_: init system, daemon manager

**Sudo command**:
The exact `["sudo", "/usr/local/bin/credentials", ...]` argument list returned when an unprivileged caller inspects a root-only **Service rule** stage.
_Avoid_: root hint, elevation string
