# Agent Credentials

Policy-gated credential execution for agents. A host-owned credential policy decides which approved program may receive which secret, without exposing secret bytes to the caller.

## Language

Inside a spec or document that has used a qualified term once, its short form (rule, scope, reference, policy, delivery, verifier) means the qualified term. Elsewhere, and in code, use the qualified term.

### Policy and access

**Credential policy**:
The host-owned file declaring allowed **Secret scopes**, **Access rules**, and optional **SSH access rules** and **Service rules** (with **Secret labels** unique across all three) for one machine; see also **Trust anchor**, **Root chain**, and **Policy digest**.
Here host-owned means kept on one machine outside git, distinct from root-owned (`uid 0`) and user-owned (`host.uid`).
_Avoid_: policy (unqualified, outside the policy file); allowlist; config (for the credential policy)

**Trust anchor**:
The **Root-owned**, host-owned file at a fixed operating-system path that binds a **Release build** either to its local **Credential policy** (optionally pinned by a **Policy digest**) and runtime state folder or to a **Broker socket**; see also **Root chain**, **Credential policy**, and **Broker socket**.
_Avoid_: anchor (unqualified), bootstrap config, config pointer, root config

**Root chain**:
The ancestor folder chain of a target file path from its immediate parent up to the filesystem root, where every ancestor is a real, **Root-owned** directory not writable by non-root users; see also **Trust anchor**, **Credential policy**, and **Root-owned**.
_Avoid_: folder chain, parent chain, custody chain

**Root-owned**:
Owned by the operating-system superuser (`uid 0`), distinct from host-owned (kept on one machine outside git) and user-owned (`host.uid`); see also **Trust anchor** and **Root chain**.

**Policy digest**:
The 64-character lowercase hex SHA-256 of a **Credential policy**'s exact bytes, optionally pinned in a **Trust anchor** and verified on the policy's open file descriptor; see also **Rule digest** and **Trust anchor**.
_Avoid_: policy hash, policy checksum, policy fingerprint

**Secret scope**:
A 1Password vault (with a **Token source** for the **Service-account adapter** or an `account` field for the **Desktop-app adapter**) or macOS Keychain service (with a `service` field for the **Keychain adapter**) that is part of a **Credential policy** and mapped to one **Credential adapter**; see also **Secret reference**.
Here Secret scope means a policy-allowed container of secrets, not an OAuth permission or a state add-on coordination lock resource.
_Avoid_: scope (unqualified, outside the policy file); vault (when a Keychain service is also meant); namespace

**Secret reference**:
The address of one secret in its **Credential adapter**'s own form (1Password: `op://<vault id>/<item id>/<field>`, by **1Password ID**; Keychain: `keychain://<service>/<account>`), held only in a host-owned **Credential policy** or **Tool secret map**, never in a repository; see also **Secret scope** and **Secret label**.
_Avoid_: reference (unqualified, for a secret reference); ref (in prose); secret URI, locator

**Secret label**:
The plain name that identifies one **Access rule**, **SSH access rule** or **Service rule** (unique across all three); a caller passes it, and the rule holds its **Secret references** and readable name, so a new store never changes a caller.
_Avoid_: ref (in prose); alias; key (for the label)

**Tool secret map**:
A host-owned file outside `credentials` that maps plain **Secret labels** to **Secret references** for one tool, keeping **1Password IDs** out of tracked repositories; see also **Secret reference**.

**Access rule**:
One approved binding that is part of a **Credential policy**, uniquely identified by one **Secret label** (1:1 rule-to-label uniqueness) and pairing one or more required **Secret references**, each with its own **Secret delivery**, with an exact program, exact arguments, a **Working folder**, and a timeout.
Approval here means an exact match in the **Credential policy**, not a single-use **Grant** from the kernel's **Approval add-on**.
_Avoid_: rule (unqualified); grant (owned by the kernel's approval add-on); allowance, entry

**Service rule**:
Approved binding in a **Credential policy** for a long-running program that launchd or systemd starts and restarts, shaped like an **Access rule** but with no timeout, run by a **Service front** as its own **Service user**, with environment-variable **Secret delivery** only; an agent never starts one; see also **Service launch**.
_Avoid_: service access rule, daemon rule, no-timeout rule

**Service user**:
The dedicated operating-system account (`_ac-<label>`) agent-credentials runs a **Service rule**'s program as, never an agent's account; see also **Runner user** and **Broker user**.
_Avoid_: daemon user, runner (unqualified), service account (a 1Password term)

**Secret delivery**:
The channel by which an approved program receives one secret from an **Access rule** or **Service rule**, either standard input or one named environment variable, with at most one standard-input delivery per rule; see also **Read-once secret**.
Here Secret delivery means the transfer channel, not software delivery or the runtime event of passing the secret.
_Avoid_: delivery (unqualified, outside an access rule); injection, inject, channel, transport

**Secret binding**:
One ordered entry in an **Access rule** or **Service rule** pairing a **Secret scope**, a **Secret reference**, a **Secret delivery**, and its **Secret position**; a rule holds 1 to 8 bindings with unique environment variable names and at most one standard-input delivery.

**Secret position**:
The branded zero-based index (`SecretPosition`) of one **Secret binding** in a **Credential policy** rule's `secrets` array, rendered one-based (`position 1` through `position 8`) in diagnostics and refusals so operators locate a failing key without printing any **1Password ID** or secret value.

**Working folder**:
The resolved folder that an **Access rule** or **Service rule** declares for its approved program to start in; see also **Caller folder**.
This is always the approved program's start folder, never the folder where `credentials` was started.
_Avoid_: cwd (in prose; JSON key is cwd); working directory, directory, rule folder; folder (unqualified)

**Caller folder**:
The resolved folder where `credentials` was started; see also **Working folder** and **Tripwire**.
Used only for the **Tripwire** check and never passed to the approved program.
_Avoid_: caller's folder, caller cwd, caller directory

**Tripwire**:
The check in the **Exec command** on local macOS runs that refuses execution when the **Caller folder** equals, sits inside, or (unless `/` or home) contains the **Working folder**; on Linux the **Credential broker** instead enforces a static **Root chain** on the approved program and a non-agent-writable **Working folder**; see also **Caller folder**, **Working folder**, and **Credential broker**.

**Readiness**:
Once the **Credential policy** is valid, whether a **Secret scope**'s **Credential adapter** can serve secrets (scope readiness: `ready` or `unavailable`) or whether each of a **Secret label**'s **Secret references** is present (label readiness: `ready`, `missing`, `unavailable`, or `needs-root` when only root may check it), reported without reading a secret value.
_Avoid_: custody (for readiness; custody means safekeeping or ownership of secrets or records); health, status

**Security ledger**:
The repository's canonical record of verified security defenses, closed defects, accepted operating-system residuals, owning tests, and calibrated **Negative controls**, anchored by commit SHAs and repository-relative paths.
_Avoid_: threat ledger, security tracker, risk register

### Credential adapters and builds

**Credential adapter**:
An **Adapter** behind the credential **Seam** that checks **Readiness** and reads a **Read-once secret** for one or more **Secret scopes**. Its four kinds are **Service-account adapter**, **Desktop-app adapter**, **Keychain adapter**, and **In-memory test adapter**.
_Avoid_: provider; backend (for the adapter module)

**Service-account adapter**:
A kind of **Credential adapter** that reads 1Password secrets headlessly using a **Service-account token**.
_Avoid_: service account backend, op service adapter

**Service-account token**:
The 1Password service-account credential that authorizes the **Service-account adapter** on a machine, sourced from the macOS login Keychain, the System keychain for a **Service rule**, or a local token file; see also **Playground token**; see also **Service-account rate limit**.
_Avoid_: secret zero, bootstrap secret, bootstrap token

**Service-account rate limit**:
The external 1Password request ceiling and remaining window capacity checked before live **Playground** runs; see also **Service-account token** and **Playground**.
Here Service-account rate limit means the external 1Password request ceiling checked by live **Playground** tests, not an internal `credentials` throttle.
_Avoid_: rate limit (unqualified), quota, budget

**Playground**:
A 1Password vault where one repository's agents and tests create, read and delete throwaway items; see also **Playground service account** and **Secret scope**; see also **Service-account rate limit**.
Here Playground means a vault holding no real secret, one per repository; local agent or CI sandboxes are not Playgrounds.
_Avoid_: Agent Playground (the former shared vault); sandbox, test vault

**Playground service account**:
The 1Password service account that can read and write items in exactly one **Playground** and cannot share it; see also **Playground**.
_Avoid_: playground account, test service account

**Playground token**:
A kind of **Service-account token** that authorizes one **Playground service account**, kept in the laptop's login Keychain.
_Avoid_: playground secret, test token

**Playground key**:
The one name a repository's **Playground**, **Playground service account** and Keychain service share.
_Avoid_: playground name, vault slug

**Desktop-app adapter**:
A kind of **Credential adapter** that reads 1Password secrets through the interactive 1Password desktop app with owner biometric unlock, using the **Secret scope**'s `account` field (`OnePasswordAccount`, any non-flag 1Password account identifier, shorthand, or UUID passed to `op --account`, distinct from a 26-character **1Password ID**) and never reporting `missing` on check.
_Avoid_: desktop adapter, interactive adapter, Touch ID adapter

**Keychain adapter**:
A kind of **Credential adapter** that checks and reads read-only items from the macOS login Keychain using the **Secret scope**'s `service` field (`KeychainService`, a non-flag, non-traversal Keychain service name) and `keychain://<service>/<account>` **Secret references**, checking **Readiness** with `/usr/bin/security find-generic-password` (reporting `missing` on check) and reading values with `Bun.secrets.get`.
_Avoid_: Bun.secrets adapter, macOS adapter

**In-memory test adapter**:
A kind of **Credential adapter** backed by in-memory fixture data, compiled only into the **Test build**.
_Avoid_: fake adapter, mock adapter, memory adapter

**Read-once secret**:
A private holder for one secret value that yields its bytes at most once, clears itself on consumption, and redacts itself in all string, JSON, and inspect forms; see also **Secret delivery**.
_Avoid_: one-shot secret, single-use secret

**Release build**:
The compiled `credentials` binary that reads the fixed **Trust anchor** to run locally on macOS (with the **Codesign verifier**) or forward requests over the **Broker socket** on Linux, excluding the **In-memory test adapter**; see also **Live build**, **Test build**, **Trust anchor**, and **Broker socket**.
_Avoid_: prod build, production build

**Live build**:
The compiled `credentials` binary with the **Release build**'s adapters, **`op` verifier**, and neutral fixture roots; used by the live checks and the registry check; see also **Release build**.
_Avoid_: staging build, check build

**`op` verifier**:
The runtime check that the `op` binary at the configured path is the vendor's: the **Codesign verifier** in the macOS **Release build** and **Live build**, and the **SHA256 verifier** in the **Test build** and the Linux **Credential broker**.
_Avoid_: signature check (unqualified); op validator

**Rule digest**:
The first 12 hex characters of the SHA-256 of an **Access rule**'s or **Service rule**'s canonical JSON (sorted keys, defaults filled, no whitespace); it keys the rule's coordination lock and names the rule in audit facts; see also **Policy digest**.
_Avoid_: rule index, rule id

**Test build**:
The compiled `credentials` binary with neutral fixture roots that registers the **In-memory test adapter** for contract tests; see also **Release build**.
_Avoid_: dev build, debug build, fixture build

**Launch shim**:
The platform environment-resetting entry point that invokes a compiled `credentials` binary with an empty environment: on macOS its compiled kind is the **Native launcher**, while on Linux a shell script provides environment hygiene alongside **Broker user** privilege separation; see also **Native launcher**, **Release build**, and **Broker user**.
_Avoid_: wrapper script (for the launch shim), Linux launch shim

**Native launcher**:
A compiled macOS kind of **Launch shim** signed with **Hardened runtime** that verifies the **Root chain**, starts the **Release build** with an empty environment, and serves Keychain lookups over the **Keychain pipe**.
Here Native launcher means the macOS compiled entry executable, not the Linux shell **Launch shim**.
_Avoid_: C launcher, wrapper binary, macos-launcher

**Keychain pipe**:
The private anonymous channel between the **Native launcher** and a **Release build** used to read or probe macOS Keychain items without granting the **Release build** Keychain access, and to return a **Service rule**'s **Launch plan** to the **Service front**. See also **Keychain adapter** and **Service-account token**.
_Avoid_: FD 3 channel, keychain socket, secret pipe

**Hardened runtime**:
The macOS code-signing protection that strips dynamic-linker injection and blocks unauthorized process attachment on the **Native launcher** and **Release build**. See also **Codesign verifier**.
_Avoid_: hardened mode, runtime flag

**Release archive**:
A deterministic compressed tarball of compiled release binaries accompanied by a SHA-256 checksum file for one platform.

**Keychain provisioner**:
A native macOS executable that builds a replacement Keychain item bound to the launcher signing identity, then deletes any prior item and adds the replacement, so a failure while building leaves the prior item in place.

**Host installer**:
A privilege-separated POSIX shell script that stages verified release artifacts and installs or checks them under the **Root chain**.

**Fetching installer**:
A POSIX shell script, published with each release as `install.sh`, that verifies the **Host installer**'s attestation, runs its `stage`, then runs its `install` behind one `sudo` prompt.
_Avoid_: bootstrap script, setup script, install script

**Credential execution**:
Running one approved program via the **Exec command** with a secret from an **Access rule** inside a kernel state transaction.

**Exec command**:
The `credentials exec` changing command that executes an approved program with a secret from the **Credential policy**.

**Pending case**:
A held or unresolved **Credential execution** case reported by `credentials pending`; a **Service launch** is never one.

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
A root-owned record that a **Service rule**'s last start was refused, with its cause; later starts read no secret until `service restart` clears it.
_Avoid_: failure flag, lock file

**1Password ID**:
A 26-character lowercase base32 (`[a-z2-7]{26}`) 1Password vault, item, or account identifier (`OnePasswordId` in code), held only in a host-owned **Credential policy** or **Tool secret map** and refused in tracked files and commit history; distinct from a **Desktop-app adapter** scope's `account` (`OnePasswordAccount`), which accepts any non-flag account identifier, shorthand, or UUID passed to `op --account`.

**Adapter registry**:
The build-time map of registered **Credential adapters** compiled into a build.

**Token source**:
The configured origin of a **Service-account token** for a **Secret scope** (`macos-keychain`, `macos-system-keychain` for a **Service rule**, or `host-secret-file`).

**Codesign verifier**:
The **Release build** and **Live build** **`op` verifier** checking the configured `op` binary with macOS `codesign` against the 1Password requirement.

**SHA256 verifier**:
The **`op` verifier** checking the configured `op` binary against its expected SHA-256 digest in the **Test build** and the Linux **Credential broker**.

**Host seam**:
The injected **Seam** supplying host-owned user home, **Caller folder**, environment, platform, **Root chain** top, path ownership mapping, and built **Child environment** to a build.

**Child environment**:
The minimal environment (`PATH`, `LANG`, `HOME`, plus an approved **Safe env var name** on **Exec command** or `SSH_AUTH_SOCK` on **SSH command** when configured) passed to an approved program.

**Safe env var name**:
A branded environment variable name (`SafeEnvVarName`) approved for **Secret delivery** outside denied system and runtime prefixes.

**Credential causes**:
The domain cause rows declared for `credentials` stations.

### Wrapper cutover

**Wrapper caller**:
A script or configuration that invokes the retired `with-one-password-token` Bash wrapper and is moved during the **Cutover window**; a document that names the wrapper is a mention, not a caller. Every wrapper caller is either a **Rule caller** or an **Output caller**.
Here Wrapper caller refers only to callers of the retired Bash wrapper, not to callers of the `credentials` launch shim.
_Avoid_: legacy caller, old caller, bash caller

**Output caller**:
A kind of **Wrapper caller** that requires the child program's standard output or interactive terminal and therefore moves directly to the owner-attended 1Password desktop app outside `credentials`; see also **Rule caller**.
_Avoid_: interactive caller, terminal caller, passthrough caller

**Rule caller**:
A kind of **Wrapper caller** that moves to an **Access rule**: any wrapper caller that is not an **Output caller**.
_Avoid_: normal caller, exec caller

**Cutover record**:
The private, host-held list of every **Wrapper caller**, its class (**Rule caller** or **Output caller**), the evidence for that class, and its new route (including program and arguments for an **Output caller**); see also **Cutover window**.
_Avoid_: caller inventory, migration list

**Cutover window**:
The merges and local host edits, in a fixed order, in which repositories and hosts move every **Wrapper caller** off `with-one-password-token` and delete both wrapper copies; see also **Cutover record**.
_Avoid_: migration window, switchover

### Words owned upstream

This repository uses the following terms without redefining them. Each belongs to its upstream glossary:

- **agent-cli-kernel** (`GLOSSARY-MAP.md` and its context glossaries): **Pin**, **Installed kernel**, **Add-on**, **Add-on selection**, **State add-on**, **Journal**, **Case**, **Unresolved case**, **Programs add-on**, **Diagnostics add-on**, **Approval add-on**, **Grant**, **Repair action**, **Kernel station**, **Plain renderer**, **Help group**, **Agent start block**, and **Shared edge**; and **Command Contract 3** for **Station**, **Cause row**, **Cause code**, **Outcome**, and **Handoff**.
- **agent-repo-template** (`GLOSSARY.md`): **Generated repository**, **Template upgrade**, **Check command**, **Hosted check**, **Gate**, **Lint rule**, **Refusal**, **Repair**, **Negative control**, and **Planted fault**.
- **codebase-design** (`SKILL.md`): **Module**, **Interface**, **Seam**, and **Adapter**.
