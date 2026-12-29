---
id: 187
status: open
---
**Restore Codex diagnostic log writes under Paseo** (2026-12-29, operator report, Mac Desktop screenshot at 15:01 local time). Paseo displayed “Codex couldn't save diagnostic logs to its local database” after a turn in a remote ADE lead session. Identify the Codex process host and effective database path before investigating the client. Run `codex doctor` in the affected environment and check space, permissions, database locks and concurrent writers. Keep evidence private and preserve session history. The warning suggests `/feedback` with logs before closing Codex, which requires operator approval before sharing. Fix the confirmed cause and verify that new diagnostic records persist across successive turns and a session reopen without the warning.
