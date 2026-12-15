---
"agent-credentials": minor
---

Added `credentials service launch --label <label>` and the `serviceRules` policy section: a root-only command that hands the native Service front one launch plan over the Keychain pipe, after which the front switches to the rule's Service user (`_ac-<label>`) and becomes the server. A non-root caller is refused with `DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT`; a front that cannot start the program answers `failed` and no started launch is journalled. This first slice delivers one environment-variable secret on macOS.
