---
id: 173
status: open
---
**Failsafe quota recovery and in-time handoff (umbrella)** (operator, 2026-12-19; issue #1677): design in [docs/quota-recovery.md](quota-recovery.md): failure taxonomy (spend-cap, window, balance, rate-limit, auth, unknown) with per-provider signatures; a scripted, locked, deduped `bin/ade-quota-recover` pass that latches with expiry and re-dispatches a dead worker once on a healthy pool into the same worktree (fence first, claim transfer, continuation brief); dead-lead recovery by the standing watcher through cross-agent `ade-self-session handoff`; burn-rate forecast tiers that trigger a rolling checkpoint and self-handoff before the wall; six slices (1 and 2 depend on PR #1678); four operator decisions. Folds in Carried 59, 65, 68, 69, 70, 73, 82, 156 and 159.
