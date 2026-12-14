# SSH Signing Glossary

Terms owned by the SSH signing context (`src/ssh/`). Core policy, adapter, and build terms live in [GLOSSARY.md](../../GLOSSARY.md).

## Language

**SSH access rule**:
Approved binding in a **Credential policy** pairing a **Secret label** and **Secret reference** for an SSH key with a pinned host, port, user, host key, **Working folder**, and timeout; see also **Access rule** and **Signing socket**.
_Avoid_: ssh rule (unqualified), ssh entry, host rule

**Signing socket**:
Ephemeral, read-only, in-process OpenSSH agent socket holding a **Read-once secret** key in memory, verifying **Host key binding**, and serving at most one signature; see also **SSH access rule** and **Host key binding**.
_Avoid_: ssh agent (for our socket), auth socket, signing daemon

**Host key binding**:
Cryptographic check in a **Signing socket** that a connection's SSH session identity was signed by the pinned server host key and is not forwarded; see also **Signing socket**.
_Avoid_: destination binding (unqualified), host pinning

**Stale socket sweep**:
The removal, when a **Signing socket** starts, of socket folders that earlier runs of the same user left behind and that are older than a safe age; see also **Signing socket**.
_Avoid_: socket cleanup, folder purge, garbage collection

**SSH command**:
Streaming command authenticating SSH through a **Signing socket** without exposing private key bytes or wrapping standard output in an envelope; see also **Exec command** and **Signing socket**.
_Avoid_: ssh exec, ssh proxy

**SSH invocation**:
The parsed form of the arguments a caller passes after `--` on an **SSH command**: raw remote arguments, a git probe that reads no secret, or one approved git command for the pinned host; see also **SSH command** and **SSH access rule**.
_Avoid_: ssh request, ssh call, git mode (for the parsed arguments)
