---
title: Standing watcher and Baton writer identity must use structured proof
author: Daniel
date: 2026-12-22
branch: baton-writer-quota
id: l-eeae3d09
scope: repo
status: active
src: agent
touches:
  - bin/ade_tell_all_local.py
  - plugins/ade-baton-writer-quota/server/quota-lib.mjs
---

## Decided
Standing-watcher quota reconcile must identify the watcher from `$LW_STATE_DIR/watcher.json` and structured labels (`ade.box=WATCH`, watcher `ade.role`). A window named `WATCH all` is a UI label and cannot authorize a model switch.

Baton writer launches on Fork 13 cannot be identified by matching the saved profile. `agent.create.before` never sees the create title or `baton-writer` label, Continue uses the same provider/model, and an empty `handoffProfileId` falls back to the idle agent's model. Identity is create marks when present, otherwise Baton's persisted `status: writing` entry for the create `workspaceId`. Unreadable Baton state and malformed quota decisions refuse the launch.

## Tried and ruled out
Profile-only matching was both too narrow (unreadable or empty profile, agent-model fallback) and too wide (Continue and any same grok/grok-4.7 low create).

## Watch out
`persistEntries()` is not awaited before writer spawn, so a state-file read can race; the hook retries briefly. Do not live-install `ade-baton-writer-quota` without operator approval.

In the code: `bin/ade_tell_all_local.py` `standing_watcher_row` / `registered_standing_watcher_id`; `plugins/ade-baton-writer-quota/server/quota-lib.mjs` `classifyBatonWriterCreate`.
