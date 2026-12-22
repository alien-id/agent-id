---
"@alien-id/agent-id-vault": minor
---

Every write to `vault.enc` holds a lock: the CLI's writing commands, `import`, `rekey` and the
proxy. The file is re-read under it, so two writers no longer undo each other. The lock file
`vault.enc.lock` names its holder by pid and start time and is taken over when that process is
gone; a writer waits up to 10 s for a live one and then answers `VAULT_BUSY`, with nothing changed.
A handle takes it with `beginWrite()` and gives it back with `endWrite()` or `lock()`. A `save()`
without it takes the lock for the save alone and fails with `VAULT_CHANGED` when the file was
written since the handle read it.

New command `rename --name X --to Y`: the record keeps everything but its name and its `updatedAt`.
It refuses a name that is taken and a credential that is not there.
