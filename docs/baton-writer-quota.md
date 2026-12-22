# Baton writer quota check

Snapshot 2026-12-22. Queue carried 182. Operator `/steps` pick: ADE plugin
quota check and healthy fallback for future Baton writer launches.

## What shipped in source

`plugins/ade-baton-writer-quota` hooks `agent.create.before`. When the create
is a Baton `[Handoff writer]`, `bin/ade_baton_writer_quota.py decide` reads
pool headroom. At or above 15% remaining the profile stays. Below that the
hook rewrites `config.provider` and `config.model` to a healthy writer pool
(`grok`, `claude-mit` haiku, `claude` haiku, or `cursor` composer) and drops
the previous provider's `modeId` / `providerOptions`. The plugin is listed
before `ade-yolo` so yolo then stamps unattended settings for the healthy
pool. If none has room, or quota is unreadable, the hook throws and Baton
writes its mechanical fallback. The helper timeout is 8 s. A malformed
helper decision also throws.

Fork 13 `agent.create.before` carries `config`, `env`, `metadata` and
`workspaceId`. Labels and the create title are applied after that hook.
The hook therefore identifies a writer from those marks when present, and
otherwise from Baton's persisted `~/.paseo/plugin-data/baton/baton-state.json`
entry whose `workspaceId` matches and whose `status` is `writing`. Baton
marks that status before it spawns the writer; the hook retries a short
read if the write has not landed yet. A Continue create uses the same
workspace after the handoff is `done`, so a matching provider/model is
not treated as a writer. An empty `handoffProfileId` means Baton uses the
idle agent's own model; that writer is still identified by the writing
status. If Baton is installed and the state file is unreadable, the hook
refuses the create.

`agent.turn.after` quota failures and `agent.archive.after` copy writer
evidence to `~/.local/state/djbclark-ade/baton-writer-preserve/<id>/`.
The plugin never sends to a dead writer.

Host scope is `mac` and `bigmac`, matching Baton. This change does not
install the plugin or restart a daemon.

## Live Mac profile (2026-12-22)

`handoffProfileId=baton-handoff-writer`, provider `grok`, model `grok-4.7`,
thinking `low`. Mac grok remaining was 69%. `claude-mit` on bigmac was 94%.
