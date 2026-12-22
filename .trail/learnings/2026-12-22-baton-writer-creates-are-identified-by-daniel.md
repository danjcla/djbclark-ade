---
title: Baton writer creates are identified by the live handoff profile because Fork 13 create hooks omit labels
author: Daniel
date: 2026-12-22
branch: baton-writer-quota
id: l-7da930c6
scope: repo
status: superseded
src: agent
touches:
  - bin/ade_baton_writer_quota.py
  - plugins/ade-baton-writer-quota/server/quota-lib.mjs
---

## Decided
Fork 13 `agent.create.before` only carries config, env, metadata and workspaceId. Labels and the create title are applied after that hook, and `agent.open.before` can see labels but cannot change provider.

Profile matching was the first identifier and is no longer used. Continue uses the same provider/model, an empty `handoffProfileId` falls back to the idle agent's model, and an unreadable profile failed open. Writer identity is now create marks when present, otherwise Baton's persisted `status: writing` entry for the create workspace. See the later learning on structured proof.

## Tried and ruled out
Identifying writers only by `baton-writer=1` on create.before: the payload never includes that label on the running Mac daemon (Paseo 0.21.1 fork13).
Matching the live `baton-handoff-writer` profile: too narrow for Baton's agent-model fallback and too wide for Continue.
Using `route_agent.py route` for fallback: `grok` is `never_route` for ADE slices, but it is the live Baton writer profile and had headroom.

## Watch out
A create of the same provider/model/thinking as the Baton profile is not a writer by itself. Live plugin install still needs an operator yes.

In the code:
- `bin/ade_baton_writer_quota.py`
- `plugins/ade-baton-writer-quota`
- Mac profile verified 2026-12-22: grok / grok-4.7 / low
