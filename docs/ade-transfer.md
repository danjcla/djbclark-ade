# `ade-transfer`: Resumable Cross-Host Agent Transfer Controller

`bin/ade-transfer` (backed by library module `bin/ade_transfer.py`) is ADE's thin, resumable, atomic-ledger-backed cross-host agent transfer controller. It wraps ADE's existing transfer primitives across six idempotent, fail-closed stages instead of duplicating their logic.

For the underlying operational runbook and manual fallback steps, see `skills/paseo-fleet-transfer/SKILL.md` and `docs/research-fleet-sync-transfer-offload.md` (Part 2, §§2.2–2.4).

## Wrapped Primitives

`bin/ade-transfer` invokes every existing primitive via argv lists (never `shell=True`) with explicit CLI path overrides or `ADE_TRANSFER_*` environment variables (never mutating `PATH`):

| Stage | Primitive | CLI Flag | Env Override |
|---|---|---|---|
| 1. `preflight_parity` | `bin/ade-host-parity`, `bin/ade-tell-all-local` (`transfer-plan`), `config/fleet.toml` `[fleet.sync_deny]`, `config/secret_deny_policy.json` | `--ade-host-parity`, `--ade-tell-all-local`, `--fleet-config`, `--secret-deny-policy` | `ADE_TRANSFER_HOST_PARITY_BIN`, `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_FLEET_CONFIG`, `ADE_TRANSFER_SECRET_DENY_POLICY` |
| 2. `quiesce_fence` | `bin/ade-tell-all-local` (`quiet`) | `--ade-tell-all-local` | `ADE_TRANSFER_TELL_ALL_BIN` |
| 3. `sync_repo_worktrees` | `git`, `rsync` (optional), `ssh` (optional), pure-Python pointer/hook/symlink rewriters | `--git-bin`, `--rsync-bin`, `--ssh-bin`, `--dest-head-cmd` | `ADE_TRANSFER_GIT_BIN`, `ADE_TRANSFER_RSYNC_BIN`, `ADE_TRANSFER_SSH_BIN`, `ADE_TRANSFER_DEST_HEAD_BIN` |
| 4. `stage_transcripts_import` | Pure-Python JSONL `cwd` + Claude slug rewriter, optional fenced importer, `bin/paseo-set-model` | `--import-cmd`, `--paseo-set-model` | `ADE_TRANSFER_IMPORT_BIN`, `ADE_TRANSFER_PASEO_SET_MODEL_BIN` |
| 5. `rebind_labels_coord` | `bin/ade-tell-all-local` (`transfer-rebind`), `bin/ade-coord` (`handoff transfer`) | `--ade-tell-all-local`, `--ade-coord` | `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_COORD_BIN` |
| 6. `verify_retire_source` | `bin/ade-lead-of` (`get --json`), `bin/ade_send_guard.py`, optional retirement helper | `--ade-lead-of`, `--ade-send-guard`, `--retire-cmd` | `ADE_TRANSFER_LEAD_OF_BIN`, `ADE_TRANSFER_SEND_GUARD_BIN`, `ADE_TRANSFER_RETIRE_BIN` |

Controller subprocesses run with `PASEO_AGENT_ID` unset per `skills/paseo-fleet-transfer/SKILL.md` Phase 5.

## Six Idempotent Stages

1. **`preflight_parity`** — Loads and validates `[fleet.sync_deny]` from `config/fleet.toml` plus `config/secret_deny_policy.json`. Runs `ade-host-parity --expect-server <dest-server-id> --json` (or validates `--dest-parity-report`) and `ade-tell-all-local transfer-plan --dest-server <dest-server-id> --dest-root <dest-root> --dest-parity-report <path> --output <manifest> --json`. Fails closed if parity fails, server IDs mismatch, or `eligible_for_native_set` is not `true`.
2. **`quiesce_fence`** — Runs `ade-tell-all-local quiet` (`--dry-run` when not applying) to verify running turns, pending permissions, and pending questions are drained, then records a pre-transfer checkpoint (`<state-dir>/<transfer-id>.checkpoint.json`, mode `0600`) in the ledger.
3. **`sync_repo_worktrees`** — Filters trees against `[fleet.sync_deny]`, `config/secret_deny_policy.json`, and build caches (`.venv`, `venv`, `node_modules`, `__pycache__`, `target`, `build`, `.pytest_cache`, etc.); refuses symlinks targeting secret-denied paths or escaping the root. Copies safely (local mode or `rsync -rltDz --executability --no-perms`), rewrites `.git` pointer files, `.git/worktrees/*/gitdir` backlinks, Bash hook shebangs (`#!/usr/bin/env bash`), and old-root symlinks atomically while preserving modes, and verifies exact `git rev-parse --verify HEAD` parity between source and destination.
4. **`stage_transcripts_import`** — Rewrites provider transcript JSONL `cwd` values and computes Claude Code's sanitized project directory slug (matching `ade_tell_all_local.claude_project`, including UTF-16LE hashing for paths over 200 characters) without mutating outside the target directory; fails closed on malformed JSON. Imports sessions under the destination fence, then queries `paseo-set-model get <id> --json --host <dest-host>` and restores explicit `model` values via `paseo-set-model set` with post-set readback verification (issue `#1474`), plus permission-mode verification.
5. **`rebind_labels_coord`** — Runs `ade-tell-all-local transfer-rebind` (`--apply` only when applying; refuses any non-empty `blockers`). Drives `ade-coord handoff transfer` over stdin JSON only for `resource_free: true` roles with empty `source_claim_ids`. Verifies bidirectional `ade.transferred_from` and `ade.transferred_to` (plus `ade.retired_to` when present) proof across every moved agent (pass `--source-proof <json>` to supply source-side transfer labels when `transfer-rebind` runs destination-only).
6. **`verify_retire_source`** — Calls `ade-lead-of get <repo> --json` and requires `verified: true`, `host == dest_host`, `server_id == dest_server_id`, and a matching destination lead ID; calls `ade_send_guard.py <old_id>` and requires exit `3` (`action: "redirect"`, matching `target` and `dest_server_id`). **Only after both checks pass** does it invoke `--retire-cmd` and mark the source retired in the ledger.

## Atomic Ledger & Concurrency

Ledgers live in a private `0700` state directory (configured via `--state-dir`, `ADE_TRANSFER_STATE_DIR`, or `$XDG_STATE_HOME/djbclark-ade/transfers`). Each transfer uses:

- `<state-dir>/<transfer-id>.lock` (`0600`, `O_NOFOLLOW`, non-blocking `fcntl.flock` `LOCK_EX | LOCK_NB`) — concurrent runs for the same `transfer_id` fail closed immediately with exit code `3`.
- `<state-dir>/<transfer-id>.json` (`0600`, `O_NOFOLLOW`, sibling temp file + `fsync` + `os.replace`) with schema `ade-transfer-ledger-v1`:
  - Top-level fields: `schema`, `transfer_id`, `repo`, `source_host`, `dest_host`, `source_server_id`, `dest_server_id`, `source_root`, `dest_root`, `mode`, `created_at`, `updated_at`, `checkpoint`, `stages`.
  - Per-stage record (`preflight_parity` through `verify_retire_source`): `status` (`pending | done | failed | skipped_dry_run`), `started_at`, `finished_at`, `summary`, `artifacts`, `error`.

Symlinks for the state directory, lock file, or ledger file are refused. Overly permissive modes (any group/other permission bits) and invalid `transfer_id` values (path separators, `..`, control characters) are rejected fail-closed.

## CLI Usage

```bash
# Compute and print the deterministic 6-stage transfer plan (no mutations)
bin/ade-transfer plan \
  --repo my-repo \
  --source-host host-a \
  --dest-host host-b \
  --dest-server-id srv-dest \
  --source-root /srv/src-root \
  --dest-root /srv/dst-root \
  --json

# Dry-run the controller (default mode; performs no source/dest mutations)
bin/ade-transfer run \
  --transfer-id xfer-001 \
  --repo my-repo \
  --source-host host-a \
  --dest-host host-b \
  --dest-server-id srv-dest \
  --source-root /srv/src-root \
  --dest-root /srv/dst-root \
  --json

# Execute mutating stages explicitly
bin/ade-transfer run --apply \
  --transfer-id xfer-001 \
  --repo my-repo \
  --source-host host-a \
  --dest-host host-b \
  --dest-server-id srv-dest \
  --source-root /srv/src-root \
  --dest-root /srv/dst-root

# Resume from the first non-done stage without re-running completed stages
bin/ade-transfer run --apply --resume xfer-001

# Inspect ledger state and per-stage outcomes
bin/ade-transfer status --transfer-id xfer-001 --json
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (`plan`, `run`, or `status` completed cleanly) |
| `1` | Stage execution or fail-closed verification error (recorded in ledger) |
| `2` | CLI usage, schema, path-traversal, symlink, or permission validation error |
| `3` | Concurrent transfer lock contention (`flock` held by another run) |
