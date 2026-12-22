# `ade-baton-writer-quota` — Paseo server plugin

Quota check and healthy fallback for Baton `[Handoff writer]` launches
(queue carried 182, operator `/steps` pick 2026-12-22).

## Why this plugin exists

Baton on the Macs launches each writer from the saved profile
`baton-handoff-writer`. That profile was moved from exhausted
`claude/claude-haiku-5-5` to `grok/grok-4.7`, but each later launch still
uses the saved profile with no quota read. A depleted pool kills the writer.

## Behaviour

1. **Create.** `agent.create.before` rewrites `config.provider`,
   `config.model` and `thinkingOptionId` when the chosen writer pool is below
   the 15% floor and another writer pool is healthy, and drops the previous
   provider's `modeId` / `providerOptions`. Load this plugin before
   `ade-yolo` so yolo stamps the healthy pool. If no writer pool has room, or
   quota is unreadable, the hook throws. Baton then writes its mechanical
   fallback. The helper timeout is 8 s.
2. **Identify the writer.** Fork 13 `agent.create.before` carries `config`,
   `env`, `metadata` and `workspaceId`, not labels or the create `title`.
   The hook matches `config.title` `[Handoff writer]` when present, label
   `baton-writer=1` when present, otherwise the live
   `~/.paseo/config.json` profile named by
   `plugin-settings/baton/baton.json` `handoffProfileId`
   (`baton-handoff-writer`). The profile match requires that provider and
   model. Another create of that same provider/model/thinking is
   quota-checked too.
3. **Preserve.** On `agent.turn.after` quota failure and on
   `agent.archive.after`, copy the writer title, labels, last error, and any
   readable timeline tail plus a Baton handoff file into
   `~/.local/state/djbclark-ade/baton-writer-preserve/<agent-id>/`.
   The plugin never sends to a dead writer (a send un-archives).
4. **Host scope.** Manifest `host_scope = ["mac", "bigmac"]`, same as Baton.

## Installation (operator-approved only)

This tree is source and offline tests only. It does not install into
`~/.paseo` or restart the live daemon.

```bash
paseo plugin install ~/src/djbclark-ade/plugins/ade-baton-writer-quota
```
