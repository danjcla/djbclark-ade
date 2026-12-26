---
id: 186
status: open
---
**Post-#1955 fleet schedule failover migrations** (2026-12-26; PR #1955 `48172f94b` merged `bin/ade-fleet-schedule-run`). Migrate `com.djbclark.mods-reminder`, `com.djbclark.coderabbit-feeder`, and fleet-wide single-winner `config/ade.toml` scheduled jobs (`routing-recalibrate`, `paseo-upstream-pending`, `harden-check`, `pr-policy`) onto `bin/ade-fleet-schedule-run` for best-effort multi-box failover and staggered deduplication (see `docs/scheduling.md`).
