# Linux Credential Broker Glossary

Terms owned by the Linux three-UID credential broker context (`src/broker/`). Core policy, adapter, and build terms live in [GLOSSARY.md](../../GLOSSARY.md).

## Language

**Broker user**:
Dedicated unprivileged Linux account, disjoint from agents, **Runner user**, and `root`, running the **Credential broker** and owning its **Service-account token** and state folder; see also **Credential broker** and **Runner user**.
_Avoid_: broker account; **Service user** (a different account)

**Credential broker**:
Privilege-separated Linux server running as **Broker user** that authenticates callers by **Peer credential**, validates **Root-owned** **Credential policy** and **Broker manifest**, executes approved programs as **Runner user**, and returns station JSON over the **Broker socket**; see also **Broker user**, **Broker manifest**, and **Broker socket**.
_Avoid_: daemon, broker daemon, agent broker, secret server, proxy

**Broker manifest**:
**Root-owned**, host-owned file read only by the **Credential broker** declaring policy, state, socket, allowed callers, **Runner user**, and `op` verification settings; see also **Credential broker** and **Root chain**.
_Avoid_: broker config, server config, daemon config

**Broker socket**:
Local Unix socket connecting a **Release build** in broker-client mode to one **Credential broker**; see also **Credential broker**, **Peer credential**, and **Trust anchor**.
_Avoid_: unix socket (unqualified), ipc socket, control socket

**Peer credential**:
Linux kernel-verified caller identity (`pid`, `uid`, `gid`) from an accepted **Broker socket**; see also **Broker socket**.
_Avoid_: peer uid, caller uid, ucred (in prose)

**Runner user**:
Unprivileged Linux user, disjoint from agents, **Broker user**, and `root`, running approved children with zero capabilities and empty supplementary groups; see also **Broker user**, **Credential broker** and **Service user**.
_Avoid_: child user, exec user, worker user
