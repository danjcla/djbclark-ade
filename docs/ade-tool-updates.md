# ADE tool and plugin updates (`bin/ade-tool-updates`, 2026-11-28)

`bin/ade-tool-updates` runs modular, fork-safe drop-in updaters for all non-Homebrew
AI TUIs, Pi extensions, Paseo plugins, Claude Code plugins/marketplaces, Codex CLI/marketplaces,
and other ADE agent CLIs. Host/OS package managers (Homebrew formulae & casks, including
the `paseo` fork hold and Homebrew-installed agent casks, plus `uv` and non-ADE packages)
stay in the host layer (`site-public-djbclark`'s `host-updates` + `host-updates.d/`,
moving to `tendcf` once its executor is deployed), so `djbclark-ade` stays 100% Homebrew-free
and cross-platform on macOS and Linux.

## Drop-in directory contract (`libexec/ade-updates.d/`)

Follows strict Unix `run-parts` + systemd `*.d` drop-in conventions:

- **Primary directory:** `<ADE_ROOT>/libexec/ade-updates.d/`
- **Local override/mask directory:** `~/.config/ade/updates.d/` (only an executable regular
  file/symlink overrides a repo unit, or a symlink to `/dev/null` masks/disables it; non-executable
  files or dangling symlinks are ignored with a stderr warning).
- **Host-updater coordination:** skips cleanly (exit `0`) when the host updater (`brew_flock.py`
  for `host-updates` / `brew-fast-upgrade`) holds its advisory flock.
- **Naming & ordering:** executable regular files or symlinks matching
  `^[A-Za-z0-9][A-Za-z0-9_-]*$` (two-digit numeric prefix `NN-name`; no extensions,
  dotfiles, or `~` backups), run in strict ASCII lexical order.
- **Isolation:** each unit runs non-interactively (`stdin` from `/dev/null`) in its own
  process group (`start_new_session=True`) with its own timeout (default 600 s; timeouts
  `SIGTERM` then `SIGKILL` the entire process group so no grandchildren outlive the lock)
  and log file (`~/.local/state/djbclark-ade/tool-updates/<unit>.log`).
  A failed or timed-out unit does not stop later units; the runner exits `1` if any unit failed.
- **Structured stdout markers:** `UPDATED <detail>`, `WOULD_UPDATE <detail>`,
  `SKIPPED <detail>`, `WARNING <detail>`, `FAILED <detail>`.

## Built-in drop-in units

| Unit | What it updates | Fork & safety guards |
|---|---|---|
| `10-npm-agents` | Outdated global npm packages in `~/.local` (`pi`, `pi-acp`, ACP servers, `zcode-app-cli`, etc.) | Skips `npm`, `@djbclark/*`, `@frdminc/*`, `config/forks.toml`, symlinked (`npm link`) installs, and non-registry `_resolved` (git/file) installs; never touches `/opt/homebrew`. |
| `20-pi-extensions` | Installs a missing required package ([Pi services](pi-services.md), question cards), then updates every non-fork package in `~/.pi/agent/settings.json` (`pi update --extension <src> --no-approve`) + `pi update --models --no-approve` | Runs with `cwd=Path.home()` and `--no-approve` so repo-local Pi packages are never picked up; skips local `extensions`, local paths, `djbclark/*`, `frdminc/*`, and `config/forks.toml` slugs (including `npm:pi-goal` and versioned `npm:pi-goal@*`). Whenever `pi-goal` is configured, verifies `continuation-pacing.ts` (and its import in `index.ts`) under `<pi-agent-dir>/npm/node_modules/pi-goal/` (`Michaelliv/pi-goal#19`, Issue #1157), failing closed even in `--dry-run` if missing. |
| `30-paseo-plugins` | All installed non-fork Paseo plugins (enabled & disabled) via per-plugin `paseo plugin update <id> --yes` | Parses `paseo plugin update --all --check --json` stdout even on rc 1; skips `directory` plugins, `config/forks.toml` (`baton`, `pr-radar`, `session-recovery`, `ade-*`), and `djbclark/*`/`frdminc/*` remotes. Note: `paseo plugin update` tracks a git plugin's default-branch tip, so mask or list any third-party PR-branch install in `config/forks.toml`. Disabled check errors log `WARNING`; never touches `Paseo.app` or restarts the daemon. |
| `40-claude-plugins` | Remote non-fork Claude Code marketplaces + installed non-fork plugins | Skips `local`, `djbclark-ade`, `macroscope-local`, `directory` marketplaces, and owned/forked repos. **Never passes `-y`/`--yes`** to `claude plugin update`. |
| `50-codex` | Standalone native Codex CLI, local Paseo model catalog, and `codex plugin marketplace upgrade` | Runs the standalone installer only for `~/.codex/packages/standalone/` and fails closed on CLI and marketplace updates if `config/forks.toml` is missing. Uses `paseo provider diagnostic codex --json` after installation and to retry pending catalog refreshes. |
| `60-other-agent-clis` | `@deepseek-ai/dsh` (+ native binding repair + `~/.dsh/profiles/*`), `macroscope` (`MACROSCOPE_REQUIRE_CHECKSUM=1`, requires install state), `chrome-use` (+ ff-only pull if non-fork), `venicecode` | Explicitly skips `~/.hermes/hermes-agent` fork, fails closed on unreadable `chrome-use` `origin` remote, and skips any `djbclark/*`/`frdminc/*` remote. |

## Shared fork guard (`bin/ade_fork_guard.py`)

Every drop-in imports `ade_fork_guard` (injected via `PYTHONPATH`), reading `config/forks.toml`
(fail closed if missing) and enforcing the same protection across Pi, Paseo, Claude, npm, and git.

## Retry a Codex catalog refresh

After a successful standalone install, the updater gives the local Paseo diagnostic 110 seconds
to report Codex as ready with a positive model count. It preserves the local profile and drops
the remote host override. A failed refresh, including a missing Paseo CLI, emits
`FAILED codex-catalog (refresh-needed: …)` with a bounded diagnostic summary where available.
The updater atomically saves `codex-catalog-refresh-needed.json` in the state directory with the
local Paseo home, Codex executable path, failure reason, and UTC timestamp. A successful refresh
clears the record. Later runs retry the recorded profile even if the installer fails or is skipped.
Use a separate state directory per profile when running against multiple local Paseo instances.

To retry through the normal runner locks with just the diagnostic step, use the same state
directory as the original run. The refresh happens in the running daemon.

```sh
ADE_CODEX_REFRESH_ONLY=1 ade-tool-updates --only 50-codex
```

## Usage & scheduling (`ade-sched`)

```sh
ade-tool-updates --list
ade-tool-updates --dry-run
ade-tool-updates --only 20-pi-extensions --only 30-paseo-plugins --dry-run
ade-tool-updates --json
```

Scheduled via `ade-sched` (`config/launchd/com.djbclark.ade-tool-updates.plist`, daily at `04:30`,
well after `03:10` `host-updates`, `03:30` `mac-dns-apply`, `03:50` `context-budget`, and `04:20`
`ade-backup-stores`):

```sh
bin/ade-sched install config/launchd/com.djbclark.ade-tool-updates.plist \
  --ade ~/src/djbclark-ade \
  --set __STATE__=$HOME/.local/state/djbclark-ade/tool-updates
```

## Local Paseo directory plugins

`bin/ade-update --check --json` includes `plugin_schema: 1`, a `plugins` array
and `plugin_observation_error` for the local default Paseo profile. Read each
row’s configured source, enabled state, runtime status, checkout revision,
checkout fingerprint, loaded digest and last verified reload independently.
A JSON null loaded digest means unknown. Check only reads daemon status and
the plugin list. Plugin findings leave the checkout and link exit codes
unchanged.

The versioned `ade-plugin-deploy-v1` SHA-256 fingerprint covers relative paths,
Git executable modes and file content in each ADE plugin’s deploy scopes.
It includes entrypoints, assets, and explicitly owned helpers such as
`bin/ade_ws_autoname.py` and `bin/ade_ws_names.py`. It excludes documented
test, README and cache paths. A dirty byte, missing file, unexpected link,
or untracked or ignored input in those scopes makes the checkout fingerprint
unknown. An ADE coordination package’s archive SHA, when available from the
configured managed release’s installer receipt, is exposed separately as
`dependency_artifact`. This includes the installer's `current` pointer when
it consistently names a managed release. The field describes the configured
archive on disk.

`bin/ade-update --reload-plugin ade-window-name --json` is a separate local
action for an approved, supervised maintenance window. It requires the
default profile, the canonical primary checkout at cached `origin/master`,
an enabled and running plugin at the canonical path, and a proven loaded
fingerprint. Equal fingerprints exit 0 without a reload. A refusal exits 4.
Ordinary checkout updates and the scheduled updater skip reloads.
`ade-window-name` is the sole allowlisted plugin.

The currently verified Paseo protocol exposes status and source but lacks
the activation evidence required by this action. Such daemons remain in
observation mode. The checked-reload boundary exercised by fixtures requires
an authoritative `activation` record in each supported plugin row with
`scheme`, `epoch` (server ID, profile, supervisor start and PID, worker PID),
`source`, `generation` and `fingerprint`. The daemon must bind the digest to
the inputs it actually compiled or staged. An advertised `conditionalReload: 1`
must support a versioned `--expect-activation` JSON intent on the reload call.
The daemon must compare source, epoch, prior generation and digest in its
lifecycle queue, validate the candidate before stopping the existing plugin,
and fence launches while the WATCH launch guard is offline. A successful
reply and independent readback must agree on the operation ID, the next
generation, the expected hooks and the functional window-naming probe.
Integration of this boundary with Paseo and a disposable-profile canary
are required before live use.

The updater journals an intent in `~/.local/state/ade/applied.plugins.json`
before the reload request. After timeout or partial activation, it reads
back the daemon and retains the pending intent and failed phase for incident
review. A subsequent apply reports the outstanding intent and leaves it in
place. Resolve the incident under maintenance using independent daemon
evidence before retiring the pending record. A previous verified receipt is
historical evidence. A newer generation or changed daemon/profile requires
fresh runtime evidence.
