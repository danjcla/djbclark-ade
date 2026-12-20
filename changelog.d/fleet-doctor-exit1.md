### Fixed

- A scheduled job can list extra success exit codes with the plist key `SuccessExitStatus`. systemd renders `SuccessExitStatus=`, cron's wrapper exits 0 for those codes, and launchd is unchanged because an interval job is not marked failed. `ade-fleet-doctor` and `ade-queue-age` treat exit 1 (findings) as success, and `ade-vm-reaper` treats exit 1 (a successful stop) as success. Exit 2 stays a failure. (#1797)
