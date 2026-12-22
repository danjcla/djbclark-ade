---
title: Baton writer creates are identified by the live handoff profile because Fork 13 create hooks omit labels
author: Daniel
date: 2026-12-22
branch: baton-writer-quota
id: l-7da930c6
scope: repo
status: active
src: agent
touches:
  - bin/ade_baton_writer_quota.py
---

## Decided
Fork 13 `agent.create.before` only carries config, env, metadata and workspaceId. Labels and the create title are applied after that hook, and `agent.open.before` can see labels but cannot change provider. So the ADE quota plugin matches the live `baton-handoff-writer` profile when title/labels are absent, and rewrites `config.provider` on create.

## Tried and ruled out
Identifying writers only by `baton-writer=1` on create.before: the payload never includes that label on the running Mac daemon (Paseo 0.21.1 fork13).
Using `route_agent.py route` for fallback: `grok` is `never_route` for ADE slices, but it is the live Baton writer profile and had headroom.

## Watch out
A create of the same provider/model/thinking as the Baton profile is quota-checked too. Live plugin install still needs an operator yes.

In the code:
- `bin/ade_baton_writer_quota.py`
- `plugins/ade-baton-writer-quota`
- Mac profile verified 2026-12-22: grok / grok-4.7 / low
