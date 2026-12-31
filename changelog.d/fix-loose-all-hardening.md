### Fixed

- Avoided paginating archived agents in `WsClient.list_pending_permissions()` by defaulting `include_archived=False` (preventing 14–41 s remote permission RPCs during `loose-all` sweeps) (#2011)
- Cached coordinator quota snapshots across remote targets with a 60 s TTL and shared one snapshot across all boxes in `FleetIdleSweep` (#2011)
- Passed `allow_closed`/`require_live_workspace` in `Monitor.report("plan")` so `--include-collected --dry-run` previews `quota_checks` and `planned_model` for collected closed tabs (#2011)
- Parallelized `FleetIdleSweep.report()` across connected boxes and isolated per-box `DaemonError`/`OSError` failures into `unavailable_hosts` (#2011)

### Added

- Added `--jitter SECS` to `ade-tell-all-local idle` for bounded randomized per-send stagger (`0..SECS`) to prevent synchronized provider bursts, and documented `--max-running`, `--jitter`, and Exit-2 `--resume` guidance in `skills/loose-all/SKILL.md` and `skills/tell-all-local/SKILL.md` (#2011)
