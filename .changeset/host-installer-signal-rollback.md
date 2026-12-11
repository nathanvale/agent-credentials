---
"agent-credentials": patch
---

The host installer now restores the previous install when it receives HUP, INT or TERM part way through replacing files, instead of deleting its backups and leaving a mix of old and new files.
