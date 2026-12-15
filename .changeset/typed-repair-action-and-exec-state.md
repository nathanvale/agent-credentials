---
"agent-credentials": patch
---

Add typed `credentialStation` refusing `"none"` repair actions at compile time, replace remaining `"none"` station repair actions with concrete operator guidance, introduce `DOMAIN_CREDENTIALS_APPROVAL_DENIED` for approval failures and `USAGE_CREDENTIALS_INVALID_LABEL` for malformed `--label` input, and replace `operationId: ""` and `exitCode: null` sentinels in `src/execution/exec-run.ts` with a single tagged discriminated union.
