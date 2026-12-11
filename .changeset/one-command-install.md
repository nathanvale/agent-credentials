---
"agent-credentials": minor
---

Add `install.sh`, a fetching installer published and attested with each release. One command checks the release, stages it, and installs it behind a single password prompt; it skips a version that is already installed unless `--reinstall` is passed.
