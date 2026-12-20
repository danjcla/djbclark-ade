### Fixed
- `.gitignore` now ignores `.claude/settings.local.json`, `uv.lock`, a root `error.log` and `/.trail/`, the per-machine leftovers that made `ade-fleet doctor` report `fleet.checkout_dirty` on vps-hub and mac. (#1773)
