# ADR 0003: Compiled C Native Launcher and FD 3 Keychain Pipe

## Status

Accepted (2026-12-10). Implemented in Spec 6 (`ef13d74`, `bb52dfa`).

## Context

In Spec 3 ([ADR 0001](2026-12-09-root-trust-anchor.md)), macOS custody placed a `#!/bin/zsh -f` **Launch shim** at `/usr/local/bin/credentials` to invoke the compiled Bun **Release build** at `/usr/local/libexec/agent-credentials/credentials-bin` under `/usr/bin/env -i`. That shim cleared the environment when callers invoked `/usr/local/bin/credentials`, but two structural gaps remained under the macOS same-UID threat model:

1. **Direct-exec Bun pre-JS environment bypasses**: Because `credentials-bin` is a standalone compiled Bun executable, any same-UID caller could invoke `/usr/local/libexec/agent-credentials/credentials-bin` directly with Bun pre-JS environment variables (`BUN_BE_BUN`, `BUN_OPTIONS`, `BUN_INSPECT`, `BUN_BYTECODE_ORDER_OUT`, `BUN_BYTECODE_DIGEST_OUT`, `BUN_JSC_useSamplingProfiler`), an empty-name environment entry (`""="1"`), or `DYLD_INSERT_LIBRARIES`. If `credentials-bin` held macOS Keychain ACL access, direct invocation could extract Keychain secrets before user JavaScript ran.
2. **Broad `/usr/bin/security -w` Keychain custody**: Reading `macos-keychain` **Service-account tokens** through `/usr/bin/security find-generic-password -w` required granting ACL access to `/usr/bin/security`, a general-purpose macOS system tool that any same-UID process can invoke directly.

## Decision

Replace the retired macOS `zsh` **Launch shim** with a compiled C17 **Native launcher** (`native/keychain-pipe-frame.h`, `native/keychain-pipe-frame.c`, `native/native-launcher.c`) installed at `/usr/local/bin/credentials`, built and signed by `bun run build:release` (`scripts/build-release.ts`):

1. **Minimal `libSystem`-only linkage and post-scrub `dlopen`**: The **Native launcher** links only against `libSystem` at startup, scrubs its own environment to an empty set, and loads `CoreFoundation` and `Security` lazily via `dlopen` only after scrubbing. No framework initializers run while caller-supplied environment variables are present.
2. **Mach-O `__RESTRICT,__restrict` and Hardened runtime**: The **Native launcher** (`/usr/local/bin/credentials`) is linked with `-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null`, while `credentials-bin` (`/usr/local/libexec/agent-credentials/credentials-bin`) relies on **Hardened runtime** with zero entitlements (both binaries are signed with `codesign --options runtime` and zero entitlements). `scripts/build-release.ts` compiles `credentials-bin` via `Bun.build` `compile` options `autoloadDotenv: false`, `autoloadBunfig: false`, `autoloadTsconfig: false`, and `autoloadPackageJson: false`.
3. **Root chain verification and zero-env child launch**: Before spawning `credentials-bin`, the **Native launcher** verifies the full **Root chain** of the target binary path (`CRED_TARGET_BIN`, `CRED_EXPECT_UID=0U`), ensures standard file descriptors are open, and spawns `credentials-bin` with an empty environment (`envp = { NULL }`).
4. **FD 3 Keychain pipe**: The **Native launcher** creates a private anonymous `AF_UNIX` `socketpair`, passes one end to `credentials-bin` as file descriptor 3 (the **Keychain pipe**), and serves bounded read and probe requests against the macOS login Keychain via `SecItemCopyMatching` (returning item bytes or presence status without ever granting `credentials-bin` or `/usr/bin/security` a Keychain ACL entry). Secret buffers are scrubbed before release.
5. **Eager adoption and pre-spawn close in `credentials-bin`**: `src/builds/release.ts` (`import.meta.main`) eagerly adopts FD 3 on launch (`src/adapters/keychain-pipe.ts`), while `src/execution/exec-run.ts` and `src/ssh/ssh-run.ts` call `closeKeychainPipe()` right before spawning the approved child program or `/usr/bin/ssh` (after secret lookup completes, not before `op`). Both the **Keychain adapter** (`src/adapters/keychain-adapter.ts`) and the **Service-account adapter** (`src/adapters/service-account-adapter.ts`) read `macos-keychain` secrets solely through the **Keychain pipe**, eliminating `/usr/bin/security -w` spawns.

## Alternatives Rejected

1. **Bun binary byte-patching**: Patching `BUN_*` string literals inside the compiled Bun binary fails against macOS libc `getenv` empty-name environment bypasses (`""="1"`), requires tracking many `BUN_*` runtime variables across Bun upgrades, and corrupts internal binary sections such as `internal:debugger`.
2. **Swift**: Compiling a Swift launcher links additional Swift and Foundation runtime dylibs and a larger toolchain surface for a small pre-exec security boundary where minimal startup surface and linking only `/usr/lib/libSystem.B.dylib` are primary goals.
3. **Rust**: Introducing a Rust toolchain and crate dependency graph for a small macOS-only boundary adds build complexity and supply-chain surface without improving on C17 with OpenSSF hardening flags and sanitizers.
4. **Keeping the retired macOS `zsh` Launch shim and `/usr/bin/security -w`**: A shell script cannot hold a dedicated macOS Keychain ACL identity distinct from `/bin/zsh`, cannot prevent direct execution of `credentials-bin` with `BUN_*` environment variables if `credentials-bin` holds Keychain access, and leaves `/usr/bin/security -w` exposed to every same-UID caller.

## Security Invariants

- Only `/usr/local/bin/credentials` (the compiled **Native launcher**) is placed on macOS Keychain item ACLs; `/usr/local/libexec/agent-credentials/credentials-bin` and `/usr/bin/security` never receive Keychain ACL access.
- A dedicated native delete-then-create operator Keychain provisioner is planned for Spec 7 and is not yet shipped (the C delete-then-create mechanism is verified in `tests/support/native-launcher-sources.ts` and `tests/contract/native-launcher-pipe.test.ts`). In the meantime, human operators delete any pre-existing item with `security delete-generic-password -s <service> -a <account>` and recreate it pinned solely to `/usr/local/bin/credentials` via `security add-generic-password -s <service> -a <account> -T /usr/local/bin/credentials ...` (avoiding `-U` update-in-place).
- `credentials-bin` receives an empty environment and FD 3 only; `src/builds/release.ts` eagerly adopts FD 3 on launch, and `src/execution/exec-run.ts` and `src/ssh/ssh-run.ts` call `closeKeychainPipe()` right before spawning the approved child program or `/usr/bin/ssh` (after secret lookup completes).
- On Linux, `macos-keychain` **Token sources** fail closed before invoking any `libsecret` or Keychain backend (`tests/contract/service-account-keychain.test.ts`).

## Polyglot Governance

The small C17 boundary under `native/` is governed by the same repository gates as TypeScript:

- **`bun run check:native` (`scripts/check-native.ts`)**: Compiles `native/` with OpenSSF C17 hardening flags (`-std=c17 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wformat=2 -Wstrict-prototypes -fno-common -fstack-protector-strong`), enforces comment rules (`Platform:` or `Interface:` only), and checks public C header declarations against `GLOSSARY.md`.
- **Changeset gating (`scripts/check-gated-paths.ts`)**: Treats `native/` alongside `src/` and `package.json` as gated consumer paths.
- **Sanitizers and macOS CI (`.github/workflows/native-launcher.yml`)**: Runs `check:native`, ASan/UBSan-instrumented framing and launcher tests (`tests/contract/native-launcher.test.ts`, `tests/contract/native-launcher-pipe.test.ts`), and a root-owned `build:release` + live throwaway Keychain smoke test on `macos-latest`.

## Consequences

- Direct execution of `credentials-bin` with `BUN_*` or `DYLD_*` variables yields zero Keychain access because `credentials-bin` is never trusted by the Keychain.
- Local builds use ad-hoc signing (`codesign --sign -`), which changes the binary `cdhash` on each rebuild and requires re-pinning Keychain item ACLs locally. Spec 7 eliminates this friction for public releases by signing with an Apple Developer ID certificate and notarizing via `xcrun notarytool`, preserving stable Team ID and designated-requirement identity across upgrades.
- Linux deployments are unchanged by this ADR and continue using the `#!/usr/bin/dash` **Launch shim** paired with three-UID **Credential broker** isolation ([ADR 0002](2026-12-09-credential-broker.md)).
- Every verified defense, closed defect, accepted residual, and owning test is tracked in the canonical [Security Ledger](security-ledger.md).
