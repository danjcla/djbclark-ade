### Added

- Added `bin/ade_ff_checkout.py` as the shared collision-check, fast-forward checkout (`git merge --ff-only --no-autostash`), detached-HEAD rollback (`djbclark-ade` only, under an `ade_claims` hold claim with mandatory pre-move porcelain guard), and unhold-guard helper for `bin/ade-update` and `bin/ade-update-auto` (#1632).
- Added `--to <sha>`, `--check --to <sha>` (offline/no-fetch target verification accepting detached HEAD when equal), `--allow-detached` relink support, and `--no-autostash` hardening to `bin/ade-update` (#1632).
- Added fleet-auto-update F4 lifecycle support to `bin/ade-update-auto` (`--promote` and `--unhold`): run-level `update-auto.lock` flock, 12-hour first-seen soak, fail-closed ring gate (`ring 0 -> ring 1 -> ring 2`, configurable `ring0_hosts`/`ring1_hosts`, unknown hosts fail-closed to ring 2, real `paseo host ls --json` schema parsing, strict `verified` beacon outcome), extra `ops` checkout promotion gated on `--ops-release-lock` / `[update_auto].ops_release_lock` without automatic rollback, durable hold file + `ade_claims` rollback claim + guarded unhold, `(host, stage, outcome, target)` event dedupe, and `update-auto.jsonl` (#1632).
- Added `config/launchd/com.djbclark.ade-update-auto.plist` (`chosen=false`, scheduled at 05:15 local with `RunAtLoad=false`; `config/ade.toml` link deferred to post-#1614/#1583 follow-up) (#1632).

### Fixed

- Caught `StateLockTimeout` during post-apply and pre-apply state saves in `bin/ade-update-auto` so lock contention returns a clear retryable status (`EXIT_DEFERRED`) while persisting `sent_events` instead of crashing or repeating pings (#1632).
- Froze the `before` inventory snapshot once an apply starts (`before_locked` + `apply_seq`) so an overlapping `--inventory` run cannot overwrite pre-apply observations (#1632).
- Failed closed in `ade_ff_checkout.check_active_claim` when sibling `ade_claims.py` cannot be imported, and avoided recording dedupe keys when `hermes-ping` fails or is missing (#1632).
