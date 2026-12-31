### Fixed

- Separated `subprocess.TimeoutExpired` (exit `124`) from `OSError` (exit `125`) in `bin/ade_fleet_doctor.py`, added one 15s retry for `sudo-secretspec` checks, and reported persistent timeouts as `secretspec_check_timeout` instead of `secretspec_version_unknown`, `secretspec_machine_unverified`, or `ade_nats_*_unavailable` (tracking #1412) (#2015)
