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
   The hook matches those marks when present (`[Handoff writer]`,
   `baton-writer=1`, `BATON_WRITER=1`). Otherwise it reads
   `~/.paseo/plugin-data/baton/baton-state.json` and treats a create in a
   workspace whose Baton entry is `writing` as the writer. A Continue
   create after the handoff is `done` is left alone. An empty
   `handoffProfileId` uses the idle agent's model and is still identified
   by the writing status. Unreadable Baton state refuses the create.
3. **Preserve.** On `agent.turn.after` quota failure and on
   `agent.archive.after`, copy the writer title, labels, last error, and
   any readable timeline tail into
   `~/.local/state/djbclark-ade/baton-writer-preserve/<agent-id>/`.
   The plugin never sends to a dead writer (a send un-archives).
4. **Host scope.** Manifest `host_scope = ["mac", "bigmac"]`, same as Baton.

## Installation (operator-approved only)

This tree is source and offline tests only. It does not install into
`~/.paseo` or restart the live daemon.

```bash
paseo plugin install ~/src/djbclark-ade/plugins/ade-baton-writer-quota
```
