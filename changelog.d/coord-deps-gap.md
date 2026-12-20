### Added
- `ade-fleet doctor` now reports `fleet.coord_deps_missing.<host>` when the configured `ade-coord` Paseo plugin runtime lacks required `@nats-io/*` packages under `lib/ade-coord/node_modules`, pointing operators to `bin/ade-coord-install` and `bin/ade-paseo-plugins reconcile` instead of `npm install` in a shared checkout. (#1775)

### Fixed
- `plugins/ade-coord` now logs one deduplicated remediation line when `CoordDaemon` fails to start with missing npm dependencies instead of silently discarding stderr in a respawn loop. (#1775)
- `.gitignore` now ignores `node_modules/` and `lib/ade-coord/package-lock.json`, and `docs/nats-coordination.md` documents runtime-bundle installation and missing-dependency recovery. (#1775)
