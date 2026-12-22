# Baton writer quota check

Snapshot 2026-12-22. Queue carried 182. Operator `/steps` pick: ADE plugin
quota check and healthy fallback for future Baton writer launches.

## What shipped in source

`plugins/ade-baton-writer-quota` hooks `agent.create.before`. When the create
is a Baton `[Handoff writer]` (title, `baton-writer=1` label, or the live
`baton-handoff-writer` profile), `bin/ade_baton_writer_quota.py decide` reads
pool headroom. At or above 15% remaining the profile stays. Below that the
hook rewrites `config.provider` and `config.model` to a healthy writer pool
(`grok`, `claude-mit` haiku, `claude` haiku, or `cursor` composer) and drops
the previous provider's `modeId` / `providerOptions`. The plugin is listed
before `ade-yolo` so yolo then stamps unattended settings for the healthy
pool. If none has room, or quota is unreadable, the hook throws and Baton
writes its mechanical fallback. The helper timeout is 8 s.

Fork 13 `agent.create.before` does not carry labels or the create title, so
the live profile match is required. The match needs the profile's provider
and model, including the split `provider` + `model` form. Another create of
that same provider/model/thinking is quota-checked too. A modeless create of
the same provider is left alone.

`agent.turn.after` quota failures and `agent.archive.after` copy writer
evidence to `~/.local/state/djbclark-ade/baton-writer-preserve/<id>/`.
The plugin never sends to a dead writer.

Host scope is `mac` and `bigmac`, matching Baton. This change does not
install the plugin or restart a daemon.

## Live Mac profile (2026-12-22)

`handoffProfileId=baton-handoff-writer`, provider `grok`, model `grok-4.7`,
thinking `low`. Mac grok remaining was 69%. `claude-mit` on bigmac was 94%.
