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
