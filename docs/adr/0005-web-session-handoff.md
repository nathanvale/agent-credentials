# ADR 0005: Web Session Brokering via Disposable Login Worker

## Status

Superseded (2026-12-14). Never implemented.

## Superseded By

Superseded on 2026-12-14 before implementation to preserve `agent-credentials` as a thin front door (`exec`, `ssh`, and service rules) with zero browser automation engine, Chrome CDP driver, vendored Public Suffix List, or fourth compiled release binary inside this repository.

For the narrow non-MFA static-password portal case (such as weekly unattended timesheets), invoke a small, separate root-owned Playwright helper through the existing **Exec command** (`credentials exec`), keeping browser and selector maintenance decoupled from `agent-credentials` releases. MFA-gated portals remain human-authenticated.

## Context

`agent-credentials` currently provides two distinct security primitives:

1. **Exec command** (`credentials exec`): confined-sink **Secret delivery** into an immutable binary with exact static arguments, withheld standard output, and zero authority surviving process exit.
2. **SSH command** (`credentials ssh`): proof-of-possession signing through an ephemeral **Signing socket** bound by **Host key binding**, paired with remote `ForceCommand` attenuation.

Browser-based portal sign-in is a third, fundamentally different primitive: static-to-bearer session minting, where a portal exchanges a long-lived username and password for authenticated cookies or web storage. Earlier user-space browser login helpers read 1Password directly via a retired shell wrapper, stored portal rules in user-writable files, and typed credentials into a caller-created browser session, leaving them exposed to pre-positioned DOM listeners (confused deputy), retained `ignoreHttpsErrors` state, main-world JavaScript tampering, and cross-origin `<form action>` submission.

## Decision

Add a `credentials web-login` command and `webRules` as a third first-class primitive inside `agent-credentials`, keeping browser automation strictly out-of-process inside a disposable login worker:

1. **Separate the three primitives.** Keep **Access rules** (`exec`), **SSH access rules** (`ssh`), and web access rules (`web-login`) distinct in **Credential policy** and the CLI. Never overload **Exec command** with a general dynamic-argument or workflow interpreter, and never accept a caller-created browser session for credential entry.
2. **Root-owned policy with split origins.** Declare each portal's web access rule inside the **Root-owned** **Credential policy**, pinning:
   - exact `loginUrl` and allowed credential origins (eligible to receive typed credentials or form submissions, including federated sign-in origins), strictly separate from runtime domains (third-party asset hosts that may never receive credentials);
   - login form selectors (single-stage or multi-stage), optional declared harmless pre-login dismiss buttons, and a required post-login success check (password input absent from the DOM plus expected post-login URL path or visible signed-in marker);
   - a `mode` field defaulting to `brokered-state` for v1 (reserving space for a future Layer-7 credential-injecting proxy mode without breaking the policy schema) and a maximum session lifetime (`maxSessionMs`) that caps exported persistent cookie `expires` timestamps and audit-ticket `expiresAt` (while server-side session cookies and `localStorage` tokens remain governed by the portal's own expiry, with no revocation command in v1).
3. **One-way authority drop into a dedicated root-owned login worker.** Compile and install a small dedicated Chrome helper (`credentials-web-worker`, **Hardened runtime**, zero entitlements) alongside `credentials-bin` under the **Root chain**. On each `web-login` run:
   - `credentials-bin` validates the web access rule, reads all required stage **Read-once secrets** from the configured **Credential adapter**, and closes the **Keychain pipe** before spawning the login worker;
   - the login worker launches headless Chrome in an ephemeral temporary profile with strict TLS verification (`ignoreHttpsErrors: false`), communicates directly over Chrome's `--remote-debugging-pipe` (no Playwright or `agent-browser` dependency during sign-in), enforces origin restrictions at the network layer during authentication, evaluates DOM and `<form action>` / top-frame guards inside an isolated execution world, and confirms the post-login success check before exporting state;
   - on MFA, CAPTCHA, unrecognized interstitials, timeout, or failed post-login proof, the login worker fails closed by killing the browser process group, wiping the ephemeral profile, and returning a typed handoff refusal.
4. **Origin-scoped session handoff via private one-shot file.** For v1 (`brokered-state`), the login worker strips identity-provider and third-party cookies, exports only target-origin cookies and web storage in standard Playwright `storageState` JSON format (usable by `agent-browser state load`, Playwright, or any CDP client), and immediately destroys itself and its temporary profile. `credentials-bin` writes the session handoff to a private `0600` one-shot file inside `stateRoot` (never printing cookies to standard output or agent transcripts), auto-sweeps unconsumed files after ~60 seconds, and audit-logs each session ticket through the kernel's LogTape-backed **Diagnostics add-on** (no separate revocation command in v1).
5. **macOS first, Linux-compatible worker protocol.** Design the login worker pipe protocol so Linux three-UID **Credential broker** deployments can run the disposable worker as **Runner user** without leaving a persistent `cred-runner` browser alive. Ship and live-prove macOS **Native launcher** first, and refuse `web-login` explicitly on Linux **Credential broker** until live-tested there (matching **SSH command**).

## Alternatives Rejected

1. **Dynamic `--param` / pipeline DSL on Exec command:** Turning `credential-policy.ts` from a finite, closed-world authorization table into a regex/template/workflow interpreter inflates the trusted computing base, introduces parser-differential and argument-injection surfaces, and breaks **Exec command**'s confined-sink guarantee.
2. **Injecting credentials into a caller-supplied `--session`:** Allowing an untrusted caller to create or touch a browser session before credential entry creates a confused-deputy vulnerability (pre-installed DOM listeners or overridden input setters can capture plaintext passwords during fill) and cannot guarantee TLS-at-birth.
3. **Layer-7 HTTPS proxy mode in v1:** Over HTTPS, a forward proxy sees an opaque `CONNECT` tunnel and cannot inject `Cookie` headers without installing a local TLS-intercepting CA; a non-MITM local reverse proxy requires origin and cookie rewriting that breaks third-party portals' redirects, `Secure` cookies, and same-origin checks. Deferring proxy mode avoids MITM CA blast radius in v1 while keeping the policy `mode` field open for compatible upstreams later.
4. **Shelling out to `agent-browser` CLI inside the login worker:** `agent-browser` is installed under user-writable `$HOME`, evaluates guards in the page's spoofable main JavaScript world, and couples `agent-credentials` releases to external CLI flag churn. Driving Chrome directly over `--remote-debugging-pipe` keeps the login worker under the **Root chain**, provides isolated-world DOM checks and network-layer origin enforcement, and leaves the caller free to use `agent-browser` or Playwright after handoff.
5. **Printing session handoff JSON on standard output:** Any agent invoking `credentials web-login` directly would capture raw session cookies inside its model context and chat logs. Writing a private `0600` one-shot file in `stateRoot` with automatic sweep keeps session tokens out of stdout and transcripts.

## Security Invariants

- Static passwords exist only inside **Read-once secret** holders and the short-lived login worker pipe; the **Keychain pipe** is closed before the login worker starts.
- Login worker never attaches to a pre-existing browser session and never runs with `ignoreHttpsErrors` enabled.
- Only credential origins may receive typed credentials or form submissions (`input.form?.action` and submit `formAction` verified in an isolated execution world, top-level frame only); runtime domains never receive credentials.
- Any sign-in failure, MFA/CAPTCHA wall, unexpected interstitial, or missing post-login proof kills the browser process group and wipes the temporary profile before returning.
- Session handoff strips identity-provider and third-party cookies, exports only target-origin state, never appears on stdout/stderr or in diagnostics logs, and is auto-swept if unconsumed.

## Consequences

- **Accepted residual (pre-consumption same-UID handoff window):** Before the caller loads and unlinks the `0600` session handoff file, any same-UID process can read it until the caller deletes it or the ~60-second sweep removes unconsumed files on the next `web-login` run; deleting the file cannot revoke a copy already read. This window must be recorded explicitly in the [Security Ledger](../security-ledger.md) with calibrated negative controls proving `0600` permissions, symlink refusal, and stale-file sweeping.
- **Accepted residual (post-consumption bearer session authority):** Once a caller loads a session handoff into its interactive browser, that browser holds full target-origin bearer session authority (including cookie visibility via CDP) until the portal session or capped cookie expiry ends. This residual must be recorded explicitly in the [Security Ledger](../security-ledger.md) alongside calibrated negative controls (refusing cross-origin `form.action`, stripping IdP cookies, capping exported persistent cookie `expires` to `maxSessionMs`, wiping on failed sign-in, and sweeping unconsumed handoff files).
- **Release build adds a fourth root-owned binary:** `scripts/build-release.ts`, `scripts/host-installer.sh`, and Developer ID signing ([ADR 0004](0004-release-archive.md)) would include `credentials-web-worker` (`com.nathanvale.agent-credentials.web-worker`) under `/usr/local/libexec/agent-credentials/` if implemented.
- **Selector changes require a privileged policy edit:** Because login form selectors live in **Root-owned** **Credential policy** for v1, portal login redesigns require a `sudo` policy update (and **Policy digest** refresh if pinned).
