---
"agent-credentials": patch
---

Enforce strict single-block PKCS#8 PEM framing, canonical base64 round-trip decoding, canonical ASN.1 DER outer SEQUENCE length validation, and a 65,536-byte input ceiling in `readSshKey` while preserving encrypted-key precedence.
