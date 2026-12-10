---
"agent-credentials": minor
---

Extract shared Root chain C helpers into native/root-chain.{h,c}, add the shipped macOS Keychain provisioner with strict stdin and memset_s zeroization checks, wire credentials-provisioner into build:release, release:archive, host-installer.sh, and CI, and add the live Developer ID sibling ACL proof to the signed macOS release workflow.
