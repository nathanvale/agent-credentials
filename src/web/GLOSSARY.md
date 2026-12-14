# Web Session Handoff Glossary

Terms owned by the web session brokering context (`src/web/`). Core policy, adapter, and build terms live in [GLOSSARY.md](../../GLOSSARY.md).

## Language

**Web access rule**:
Approved binding that is part of a **Credential policy**, pairing a **Secret label** and **Secret references** with allowed **Credential origins**, optional **Runtime domains**, login form selectors, and a maximum session lifetime; see also **Access rule**, **SSH access rule**, and **Web command**.
_Avoid_: web rule (unqualified), browser rule, site config

**Web command**:
The `credentials web-login` changing command that authenticates to a web portal through a disposable **Login worker** and returns a scoped **Session handoff**; see also **Exec command**, **SSH command**, and **Web access rule**.
_Avoid_: browser fill, web exec, web proxy

**Credential origin**:
An exact HTTPS origin declared as part of a **Web access rule** that is permitted to receive typed credentials or form submissions; see also **Runtime domain**.
Here Credential origin includes login and federated sign-in origins and excludes third-party asset hosts.
_Avoid_: login domain, allowed domain (when asset hosts are excluded)

**Runtime domain**:
A hostname declared as part of a **Web access rule** that a portal requires to load assets or scripts and that may never receive credentials; see also **Credential origin**.
_Avoid_: allowed domain (unqualified), asset origin

**Login worker**:
A disposable, isolated browser process started by the **Web command** after the **Keychain pipe** closes to complete sign-in, export a **Session handoff**, and destroy itself on completion or failure; see also **Session handoff**.
Here Login worker means the ephemeral authentication process, not the caller's interactive browser and not the Linux **Runner user**.
_Avoid_: auth browser, worker user, login daemon

**Session handoff**:
The origin-scoped cookies and web storage exported by a **Login worker** for one target origin, stripped of identity-provider and third-party state and bounded by a tracked **Session ticket**; see also **Login worker** and **Session ticket**.
Here Session handoff is an unattenuated bearer credential for the target origin, distinct from **Secret delivery** on an **Access rule**.
_Avoid_: storage state, cookie dump, browser state

**Session ticket**:
A time-bounded record tracking one active **Session handoff** issued by a **Web command** until expiry or revocation; see also **Session handoff** and **Pending case**.
Here Session ticket tracks an issued web session's lifetime, not a kernel **Approval add-on** **Grant** and not a coordination lock lease.
_Avoid_: web lease, session lease, session grant
