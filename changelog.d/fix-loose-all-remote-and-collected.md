### Fixed

- Routed remote `ade-tell-all-local` queued delivery and `ade_send_guard` registered-server inspection through the local daemon's authenticated registered link when the CLI lacks `--server` (#1959)

### Added

- Added `--include-collected` (opt-in sweep of unarchived `closed` idle-collected agents in live workspaces) and `--max-running N` (per-box in-flight concurrency cap) to `ade-tell-all-local idle` and documented both in `skills/loose-all/SKILL.md` (#1959)
