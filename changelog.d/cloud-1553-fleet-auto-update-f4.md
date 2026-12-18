### Added

- Added `bin/ade_ff_checkout.py` as the shared collision-check, fast-forward checkout, detached-HEAD rollback (`djbclark-ade` only, under an `ade_claims` hold claim), and unhold-guard helper for `bin/ade-update` and `bin/ade-update-auto` (#1632).
- Added `--to <sha>`, `--check --to <sha>` (offline/no-fetch target verification accepting detached HEAD when equal), and `--allow-detached` relink support to `bin/ade-update` (#1632).
- Added fleet-auto-update F4 lifecycle support to `bin/ade-update-auto` (`--promote` and `--unhold`): 12-hour first-seen soak, fail-closed ring gate (`ring 0 -> ring 1 -> ring 2`), extra `~/ops` checkout promotion without automatic rollback, durable hold file + `ade_claims` rollback claim + guarded unhold, `(host, stage, outcome, target)` event dedupe, and `update-auto.jsonl` (#1632).
- Added `config/launchd/com.djbclark.ade-update-auto.plist` (`chosen=false`, scheduled at 05:15 local with `RunAtLoad=false`; not enabled in `config/ade.toml`) (#1632).

### Fixed

- Caught `StateLockTimeout` during post-apply and pre-apply state saves in `bin/ade-update-auto` so lock contention returns a clear retryable status (`EXIT_DEFERRED`) instead of crashing (#1632).
- Froze the `before` inventory snapshot once an apply starts (`before_locked` + `apply_seq`) so an overlapping `--inventory` run cannot overwrite pre-apply observations (#1632).
