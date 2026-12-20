### Fixed

- Fixed `ade-queue-age` so a held queued item is classified by the target agent's Paseo status. Status `closed` is `held-closed` (warn; the notice says the target is closed and needs reopening, not an up-arrow), `error` is `held-error` and `initializing` is `held-initializing` (both warn, for the same reason), and any other non-busy status is `held-other`. `held-idle` stays the only ALERT and only for status `idle`. The new kinds use the existing per-item dedup and `--renotify-after` rules, and `ade-uparrow-smoke` still counts only `held-idle` (#1794)
