---
"agent-credentials": patch
---

Enforce strict single-block PKCS#8 PEM framing, canonical base64 round-trip decoding, canonical ASN.1 DER outer SEQUENCE length validation, and a 65,536-byte input ceiling in `readSshKey` while preserving encrypted-key precedence. Intentionally, PKCS#1 (`BEGIN RSA PRIVATE KEY`) inputs now return `invalid-key` instead of `unsupported-key-type`, and an OpenSSH key combined with an `ENCRYPTED PRIVATE KEY` marker now returns `encrypted-key`.
