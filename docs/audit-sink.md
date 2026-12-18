# Tamper-evident audit sink contract and runbook

**Date:** 2026-12-18 (Slice 1; issue #1013).
**Code:** [`bin/ade-audit`](../bin/ade-audit) (CLI front door), [`bin/ade_audit.py`](../bin/ade_audit.py) (hash-chained spooler, redactor, shipper, verifier, health checker), [`tests/test_ade_audit.py`](../tests/test_ade_audit.py).

This document is the canonical shared sink contract and operator runbook for off-host, append-only audit logging across `djbclark-ade` ([#1013](https://github.com/frdminc/djbclark-ade/issues/1013)), `sudo-secretspec` ([#16](https://github.com/frdminc/sudo-secretspec/issues/16) and [#14](https://github.com/frdminc/sudo-secretspec/issues/14)), and `tendcf` ([#119](https://github.com/frdminc/tendcf/issues/119)).

### Slice 1 scope vs deferred slices

- **Delivered in Slice 1 (this PR):** this shared contract and runbook, plus the standalone client CLI (`bin/ade-audit` / `bin/ade_audit.py`: `emit`, `ship`, `verify`, `status`) with per-`(host, source)` isolated hash-chained spools, pinned watermarks, checkpointed compaction, provable unpinned torn-tail recovery, allowlist/redaction controls, argv-only SSH drop client, and warn-by-default/opt-in-refuse status checks.
- **Not yet delivered in Slice 1 (deferred to subsequent slices):** the nixncus `audit-append` OpenSSH forced command, sink-side `seq`/`prev_hash` verification and quarantine files, nixncus NixOS declarative sink deployment (ZFS snapshot schedule + guest ext4 `chattr +a`), signed periodic shipper heartbeats, optional `age` E2E payload encryption, Tier 3 pull-only checkpoint anchoring, wiring existing hooks (`docs/git-guard.md`, `docs/archived-send-guard.md`, `docs/harden-check.md`), OS-level collectors (`eslogger` / osquery on macOS), and tripwires.

## Threat model and guarantees

- **In scope:** a prompt-injected agent, malicious skill, hook, plugin, dependency, or compromised operator-uid process attempts to hide prior actions by editing, truncating, or deleting local logs (`~/.local/state/djbclark-ade/`), stopping the shipper, or skewing the local clock (see [`docs/threat-model.md`](threat-model.md)).
- **Unkeyed SHA-256 chain & where tamper evidence rests:** `entry_hash` is an **unkeyed SHA-256 hash chain** (no per-event MAC or hardware key in Slice 1). Any process with operator-uid write access can recompute a local chain from scratch or raise `shipped_seq`/`shipped_hash` in `state.json` (causing local `ship` and `status` to report `ok` while silently dropping unshipped local entries). Tamper evidence therefore rests on the **off-host append-only sink** (plus sink-side `seq`/`prev_hash` gap detection when deployed) together with `bin/ade-audit verify --sink` comparing the local stream and pinned checkpoints against the sink copy.
- **Guarantee:** every entry shipped to the remote sink before compromise cannot be altered, reordered, or deleted undetectably. Entries emitted after compromise cannot be trusted (the Schneier & Kelsey model).
- **Out of scope:** simultaneous compromise of both the audited host and the sink host (mitigated at Tier 3 by pull-only checkpoint anchoring and host-side ZFS snapshots), kernel/firmware rootkits, and secret confidentiality (callers must never emit secret values).

## Canonical envelope (`ade-audit-event-v1`)

**Normative contract:** the `ade-audit-event-v1` schema below is the normative shared wire format for `djbclark-ade`, `sudo-secretspec`, and `tendcf`. It intentionally expands the abbreviated sketch field names from Issue #1013 (`v` -> `schema`, `src` -> `source`, `prev` -> `prev_hash`, `type` -> `event`, `data` -> `meta`, `h` -> `entry_hash`, plus `mono_ns`) for self-describing cross-repo JSONL readability.

Each audit record is one UTF-8 JSON object per line (JSONL). Every producer maintains a per-`(host, source)` monotonic sequence and SHA-256 hash chain.

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | yes | Fixed literal `"ade-audit-event-v1"`. |
| `seq` | integer | yes | Strictly monotonic positive integer (`1, 2, 3, ...`) per `(host, source)`. |
| `ts` | string | yes | UTC RFC 3339 timestamp with trailing `Z` (e.g. `"2026-12-18T17:20:00Z"`). |
| `host` | string | yes | Lowercased short hostname identifier. |
| `source` | string | yes | Emitter source identifier (e.g. `ade`, `tendcf`, `secretspec`, `sudo-secretspec`, `eslogger`). |
| `event` | string | yes | Structured event type (e.g. `git_guard.refusal`, `send_guard.override`, `ade_update.result`, `audit.torn_tail`, `tripwire.hit`, `shipper.heartbeat`, `hook.exec`). |
| `boot_id` | string | recommended | Host boot UUID (Linux `/proc/sys/kernel/random/boot_id` or macOS boot session UUID; `"unknown"` if unavailable). |
| `mono_ns` | integer | recommended | Monotonic clock reading in nanoseconds recorded beside wall-clock `ts` to detect clock jumps within one boot. |
| `prev_hash` | string | yes | Lowercase 64-hex SHA-256 of the preceding entry (`"0" * 64` genesis hash for `seq == 1`). |
| `meta` | object | yes | Allowlisted, scrubbed metadata object (`{}` when empty). |
| `entry_hash` | string | yes | Lowercase 64-hex `SHA-256(prev_hash + "\n" + canonical_json(entry_without_entry_hash))`, where `canonical_json` uses **integer-only numbers** (floats, `NaN`, and `Infinity` are rejected; `allow_nan=False`), sorted keys, compact separators `(",", ":")`, and ASCII escaping (`ensure_ascii=True`) so Python, Rust, and JS validators produce byte-identical hashes. |

Optional end-to-end payload encryption (`age`, deferred): producers may encrypt `meta` to an offline `age` recipient key in a future slice while keeping the outer envelope (`schema`, `seq`, `ts`, `host`, `source`, `event`, `prev_hash`, `entry_hash`) in the clear so the sink can verify chain continuity without reading command metadata.

### Cross-repository alignment

- **`frdminc/sudo-secretspec#16`** (upstream-compatible SecretSpec shipping, successor to `djbclark/secretspec-sqlite#2`): ships existing local SecretSpec audit records through a durable spool before the 1 MiB local cap truncates them, keeping `meta.reason` by default and offering an operator option (`--reason-mode keep|hash|drop` in `ade-audit`) to drop or SHA-256 hash `reason` for less-trusted sinks (decided `2026-11-28`). User-global configuration only; a repo-local `secretspec.toml` must never disable or redirect shipping.
- **`frdminc/sudo-secretspec#14`** (broker ledger tip-pinning): reuses the broker SQLite ledger's existing `sequence`, `previous_hash`, and `event_hash` chain and compares the local ledger tip against the sink copy so tail truncation or ledger deletion fails verification.
- **`frdminc/tendcf#119`** (fleet compliance witness): ships chained capture JSONL as an off-device forensic witness. Per #119, `tendcf` always runs fail-open and never opts into the refusal policy (`cf-agent` continues when the sink is unreachable; delayed line, never blocked enforce).

## What to log and redaction rules

- **Log:** agent id, provider, session id, cwd, redacted or argv0-only `argv` (scrubbed against [`config/secret-deny.toml`](../config/secret-deny.toml)), exit status, git-guard refusals and overrides, send-guard overrides, Paseo launches, changes to skills/hooks/config (path plus `before_sha256` / `after_sha256`, never file contents), `ade-update` results, torn-tail recoveries (`audit.torn_tail`), tripwire hits, and shipper health / heartbeats.
- **Never log:** environment variables or values, secret values, prompts or model output, message text, file contents, URL userinfo credentials or secret query tokens, private key PEM blocks, or bearer/API tokens. Record secret **names** only (`meta.secret_name`), never values.

`bin/ade_audit.py` combines **hard structural controls** with **best-effort defense-in-depth redaction heuristics** before writing to the local spool:

1. **Allowlisted metadata keys only (hard structural):** `agent_id`, `provider`, `session_id`, `cwd`, `argv`, `exit_code`, `outcome`, `action`, `reason`, `reason_sha256`, `rule`, `override`, `target`, `path`, `before_sha256`, `after_sha256`, `secret_name`, `profile`, `project`, `release_id`, `release_sha256`, `uid`, `pid`, `ppid`, `component`, `detail_code`, `backlog`, `oldest_age_s`, `dropped_meta_count`, and `dropped_bytes`. Floating-point values (`NaN`, `Infinity`, decimals) are rejected.
2. **Forbidden fields stripped or refused (hard structural):** `env`, `environ`, `environment`, `prompt`, `prompts`, `model_output`, `output`, `response`, `message`, `messages`, `message_text`, `content`, `contents`, `file_content`, `file_contents`, `body`, `secret`, `secrets`, `secret_value`, `secret_values`, `password`, `passwd`, `token`, `tokens`, `api_key`, `apikey`, `private_key`, `credential`, `credentials`, `authorization`, `cookie`, `cookies`, `stdin`, `stdout`, `stderr`, plus any unknown key (`--strict-meta` fails instead of stripping). Only an integer `dropped_meta_count` is recorded when keys are stripped so neither values nor untrusted key names leak.
3. **Caller-selectable argv & reason minimization (hard structural):** callers that cannot vouch for every argument or free-text reason MUST use `--argv0-only` / `--argv-mode argv0` (records only `argv[0]`, never argument values) or `--argv-mode drop` (omits `argv`), and `--reason-mode hash` (records only `reason_sha256`) or `--reason-mode drop`.
4. **`config/secret-deny.toml` path scrubbing (defense-in-depth):** `argv` entries and `meta.path` values matching any deny glob (`.env`, `.env.*`, `*.key`, `~/.ssh/**`, `~/.aws/credentials`, `~/.netrc`, etc., including other users' absolute home paths such as `/home/<user>/...`, `/Users/<user>/...`, and `/root/...`) and not matching an allow exception (`.env.example`, `*.pub`, `~/.ssh/known_hosts`, `~/.ssh/config`) are replaced with `[REDACTED:secret-deny]` (see [`docs/secret-deny.md`](secret-deny.md)).
5. **CLI flag, header, shell `-c`, URL, and token scrubbing (best-effort heuristics):** `UPPER_CASE=VALUE` and secret-named env assignments become `NAME=[REDACTED]`; sensitive CLI flags (`-u`/`--user`, `-p`/`-p<val>` for password-taking tools, `--pass`/`-pass`/`--passwd`/`--password`/`--passphrase`, `--with-token`, `--token`, `--secret`, `--api-key`, `--auth`, `--cookie`, `-H Authorization: ...` and `X-*-Token`/`Key`/`Secret`/`Auth` headers) redact their values; `sh -c`/`bash -c` command strings scrub piped passwords (`echo ... | sudo -S`), inline `NAME=VALUE` assignments, and inner command flags/paths; URLs strip `user:pass@` userinfo and sensitive query parameters; PEM private keys, JWTs, `Bearer`/`Basic` credentials, inline `password=...`/`api_key:...` pairs, and high-risk token prefixes are scrubbed to `[REDACTED:token]` or `[REDACTED:private-key]`.
6. **Known heuristic limitations (caller responsibility):** regex and flag heuristics are defense-in-depth, **not** an airtight boundary against arbitrary inputs. Untrusted free-text prose (e.g. `meta.reason` containing `"typed password <value>"` without `=`/`:`), tool-specific positional credential arguments, base64/URL-encoded secrets, or opaque shell scripts can evade heuristics. Callers must never pass raw secrets or unvetted `argv`/free-text to `ade-audit emit`; prefer `--argv0-only` / `--argv-mode drop` and `--reason-mode hash|drop` whenever argument safety is not guaranteed.

## Shipping options (ranked)

1. **SSH append-only drop (Tier 1, default first step):** works on macOS, Linux, and Termux with no new client daemon. Client implemented by `bin/ade-audit ship`; sink forced command deferred to the nixncus slice.
2. **Native Linux path (Tier 2):** `systemd-journal-upload` to `systemd-journal-remote` (with Forward Secure Sealing via `journalctl --setup-keys` and a TLS terminator in front when Nixpkgs builds systemd without GnuTLS) plus `auditd` with `audisp-remote`, or rsyslog RELP / syslog over TLS (RFC 5425).
3. **Checkpoint anchoring (Tier 3, deferred):** hourly sink-signed tip hash per `(host, source)` pulled by a second independent host so a wiped sink becomes detectable.
4. **Immutable object storage (Tier 4, deferred):** daily batch to S3 Object Lock (compliance mode) if defense against a compromised sink administrator is needed.
5. **Transparency log (Tier 5, deferred):** Sigsum / Tessera / Rekor / tlog-tiles (strongest model, deferred).

Plain UDP syslog and local-only logs are explicitly rejected.

## SSH append-only drop protocol and nixncus storage layout

### Client-to-sink SSH protocol

Clients (`bin/ade-audit ship`, delivered in Slice 1) ship unshipped JSONL batches over stdin using an argv-only SSH invocation (zero shell evaluation) with a dedicated write-only Ed25519 key:

```text
ssh -o BatchMode=yes -o IdentitiesOnly=yes -o ClearAllForwardings=yes \
    -o ForwardAgent=no -o ForwardX11=no -o PermitLocalCommand=no \
    -o StrictHostKeyChecking=yes -T -i <client-write-only-key> -- audit-append@nixncus
```

Target sink configuration on **nixncus** (deferred to the nixncus deployment slice): `services.openssh.enable = true` disables password and keyboard-interactive authentication, and each client key will be pinned in the `audit-append` system user's `authorized_keys` (no interactive shell) with an OpenSSH forced command:

```text
restrict,command="audit-append <host> <src>" ssh-ed25519 AAAA... <host>-<src>-audit
```

When deployed, the `audit-append` forced command will:

- Read JSONL lines from stdin and validate envelope structure (`schema`, `seq`, `prev_hash`, `entry_hash`).
- Append validated lines only to `/srv/audit/<host>/<src>/YYYY-MM-DD.jsonl` (UTC date of sink receipt) and record the sink's receive time alongside or in sink metadata as the authoritative "no later than" timestamp.
- Quarantine any sequence gap or fork into a separate quarantine file rather than silently discarding evidence.
- Set `chattr +a` on newly created log files and call `fsync` before exiting `0`.
- Grant the client key **zero** read, list, rename, truncate, or delete capability.

The client (`bin/ade-audit ship`) advances `state.json`'s durable `shipped_seq` / `shipped_hash` watermark atomically (`os.replace`) **only** after the sink exits `0`, then atomically compacts delivered records (`seq <= shipped_seq`) out of the active `spool.jsonl` and advances `checkpoint_seq` / `checkpoint_hash`. Any outage or non-zero exit preserves every unshipped entry in `spool.jsonl` so subsequent runs resume cleanly from `shipped_seq + 1` with no loss and no duplicate sequences.

### Target storage layout on nixncus (decided 2026-11-28; deployment deferred)

Production is designed to run on **nixncus**, a minimal declarative NixOS Incus VM on the local server (rebuildable from config, no extra services, no PHP):

- **Host layer (ZFS):** the Incus host stores the VM volume on ZFS and takes frequent **read-only snapshots** of the log VM volume. Snapshots are completely out of reach of `root` inside the guest VM. ZFS checksums detect silent corruption, and optional `zfs send` replicates snapshots offsite.
- **Guest layer (ext4 + `chattr +a`):** inside the NixOS Incus guest, the ZFS-backed virtual disk is formatted `ext4`. After creating each daily `/srv/audit/<host>/<src>/YYYY-MM-DD.jsonl` file, the append helper applies `chattr +a` as an extra layer against casual tampering. Because `chattr +a` only blocks non-root (a compromised guest `root` can clear it) and ZFS has no `+a` equivalent, the two layers complement each other: `chattr +a` hardens the guest append path, and host ZFS snapshots protect against a compromised guest.

### Time synchronization (NTS-capable Chrony)

Both the nixncus sink and clients (where supported) should run Chrony with Network Time Security (RFC 8915):

```nix
services.chrony.enable = true;
services.chrony.enableNTS = true;
services.chrony.servers = [
  "time.cloudflare.com"
  "nts.netnod.se"
  "ptbtime1.ptb.de"
];
```

Explicit NTS-capable servers are required because the default NixOS NTP pools do not support NTS. Clients also record `boot_id` and `mono_ns` alongside wall-clock `ts`, and investigators treat the sink's receive timestamp as the authoritative upper bound.

## Health policy: warn by default, opt-in refusal

Clients **warn by default** when the sink is behind, silent, or the local spool is stuck — an offline laptop must keep working unless the operator explicitly enables refusal:

| Health state | Exit code | Default triggers |
|---|---|---|
| `ok` | `0` | Chain and pinned watermarks valid, zero consecutive failures, backlog and age below warning thresholds. |
| `warn` | `0` | Any consecutive ship failure (`sink unreachable / behind`), backlog `>= 100` (`spool behind`), oldest unshipped age `>= 300s` (`spool stuck`), or outage duration `>= 300s` (`sink silent`). Intended for [`docs/harden-check.md`](harden-check.md) / `just harden-check` reporting. |
| `refuse` | `3` | **Opt-in only.** Triggered strictly when an explicit refusal flag is configured and breached: `--refuse-backlog N`, `--refuse-oldest-age SECONDS`, or `--refuse-outage SECONDS`. |
| `error` | `1` | Local spool or state file is deleted, truncated/rolled back below pinned watermarks, corrupt, tampered, cross-linked, or a symlink. |

## CLI reference (`bin/ade-audit`)

### Per-`(host, source)` stream layout and checkpointed compaction

Local spool state lives under `~/.local/state/djbclark-ade/audit-spool` (override with `--spool-dir` or `ADE_AUDIT_SPOOL_DIR`), partitioned into isolated per-`(host, source)` stream directories mirroring the sink layout:

```text
<spool-dir>/streams/<host>/<source>/
  spool.jsonl   # active unshipped tail (0600); compacted to 0 bytes after delivery
  state.json    # durable checkpoint_seq/hash, shipped_seq/hash, last_seq/hash, health (0600)
  spool.lock    # per-stream spool flock (0600; LOCK_EX on write, LOCK_SH on status/verify)
  ship.lock     # per-stream shipper flock (0600; serializes shippers without blocking emit)
```

- **Stream isolation:** `host` and `source` must be path-safe tokens (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, no `/` or `..`). Multiple producers (such as `ade` and `tendcf`) sharing one `--spool-dir` maintain completely independent genesis chains starting at `seq=1`, `prev_hash="0" * 64` and never cross-link. Every read/write also rejects records whose `(host, source)` does not match the stream. When multiple streams exist under `--spool-dir`, `ship` (and `verify --sink`) require `--host` / `--source` to select one stream unambiguously.
- **Bounded active spool, concurrency & checkpointed compaction:** `emit` validates the active unshipped spool (`O(unshipped)` in backlog size; `O(1)` when drained), appends via `O_APPEND | O_NOFOLLOW` + `fsync` (rolling back partial writes with `ftruncate` on `OSError`/`ENOSPC`), and atomically updates `state.json` (`last_seq`, `last_hash`) via temp file + `fsync` + `os.replace`. `ship` serializes concurrent shippers with `ship.lock` and releases `spool.lock` around the SSH/sink subprocess so `emit` hooks never stall during slow links or outages. On verified exit `0`, `ship` re-acquires `spool.lock`, re-validates the spool (preserving any events emitted concurrently), and executes a crash-safe 3-step transition: (1) persist `shipped_seq`/`shipped_hash` and `pending_checkpoint_*` in `state.json`, (2) atomically replace `spool.jsonl` with only remaining unshipped records (0 bytes when fully drained), and (3) finalize `checkpoint_seq`/`checkpoint_hash` in `state.json`. Subsequent `emit` calls anchor cleanly at `seq = checkpoint_seq + 1` with `prev_hash = checkpoint_hash`.
- **Provable torn-tail recovery:** if a crash or `ENOSPC` mid-append leaves an incomplete final line without a trailing newline (including ext4 zero-filled tail bytes) that fails to parse, while every byte before the last newline validates cleanly and reaches `state.last_seq` (proving the torn fragment was at `last_seq + 1` and was never pinned), `emit` or `ship` atomically truncates `spool.jsonl` to the last newline and appends a chained `audit.torn_tail` event recording `meta.dropped_bytes` so the repair itself is auditable. Any torn line whose `seq` is already pinned by `state.json`, any corrupt line ending with `\n`, or any earlier corruption still **fails closed**.
- **Fail-closed watermark validation:** `emit`, `ship`, `status`, and `verify` all validate `spool.jsonl` against `state.json`'s pinned `checkpoint_seq`/`checkpoint_hash`, `shipped_seq`/`shipped_hash`, and `last_seq`/`last_hash`. Deleting `spool.jsonl`, truncating below `shipped_seq` or `last_seq`, or breaking the anchor/chain fails closed with an explicit rollback/tamper error rather than reusing sequence numbers, skipping records, or reporting `ok`. `status` and `verify` acquire a read-only-safe shared `LOCK_SH` on `spool.lock` when present.
- **Filesystem hardening:** `emit` and `ship` create or tighten spool and stream directories to `0700`; `spool.jsonl`, `state.json`, `spool.lock`, and `ship.lock` are `0600`; all directory and file opens enforce `O_NOFOLLOW` symlink refusal.

```text
bin/ade-audit emit --event EVENT [--source SRC] [--host HOST] [--spool-dir DIR]
                   [--secret-deny PATH] [--meta-json JSON] [--meta KEY=VALUE]...
                   [--argv-json JSON] [--argv-mode redact|argv0|drop] [--argv0-only]
                   [--strict-meta] [--reason-mode keep|hash|drop]
                   [--now RFC3339] [--json]

bin/ade-audit ship [--spool-dir DIR] [--host HOST] [--source SRC]
                   (--ssh-target USER@HOST [--ssh-key PATH] [--ssh-known-hosts PATH]
                    | --sink-cmd PROG [--sink-arg ARG]...
                    | --sink-cmd-json JSON)
                   [--max-batch N] [--timeout SECONDS] [--now RFC3339] [--json]

bin/ade-audit verify [--spool-dir DIR] [--host HOST] [--source SRC]
                     [--local FILE] [--state FILE] [--sink FILE_OR_DIR] [--json]

bin/ade-audit status [--spool-dir DIR] [--host HOST] [--source SRC] [--now RFC3339]
                     [--warn-backlog N] [--warn-oldest-age S] [--warn-outage S]
                     [--refuse-backlog N] [--refuse-oldest-age S] [--refuse-outage S]
                     [--json]
```

## Incident verification runbook

When a client machine is suspected of compromise:

1. **Preserve the host-side sink snapshot first.** On the nixncus **host** (never from the suspect client), take or pin a read-only ZFS snapshot of the nixncus volume before inspecting anything:
   ```text
   zfs snapshot <pool>/incus/virtual-machines/nixncus@incident-YYYY-MM-DD-HHMM
   ```
2. **Export the authoritative sink copy to an analysis workstation.** Copy `/srv/audit/<host>/<src>/` (all daily `YYYY-MM-DD.jsonl` files, plus any quarantine files) read-only from the ZFS snapshot or nixncus guest to a clean investigator machine.
3. **Acquire the suspect local stream (if still present).** Copy the suspect machine's `~/.local/state/djbclark-ade/audit-spool/streams/<host>/<src>/spool.jsonl` and `state.json` read-only onto the analysis workstation without modifying timestamps.
4. **Verify internal integrity and cross-check local against sink:**
   ```text
   bin/ade-audit verify --local /evidence/<host>/<src>/spool.jsonl --sink /evidence/sink/<host>/<src>/ --json
   ```
   (When `state.json` sits beside `spool.jsonl` — or is passed via `--state` / `--spool-dir` — `verify` validates the full genesis-to-tip chain on the sink copy, checks the local `checkpoint_hash` / `shipped_hash` / `last_hash` against the sink, verifies every retained local record hash-for-hash, and checks that any unshipped local tail chains directly from the sink tip.)
   - Exit `0` confirms full genesis-to-tip integrity on the sink, checkpoint/watermark agreement, and clean chaining of any extra local tail (`unshipped_tail > 0`).
   - Exit `1` lists structured findings: `spool_deleted`, `local_deleted`, `local_truncated`, `local_below_watermark`, `local_below_last_seq`, `local_missing_seq`, `local_sink_mismatch`, `checkpoint_sink_mismatch`, `watermark_sink_mismatch`, `stream_identity_mismatch`, `mixed_stream`, `broken_link`, `hash_mismatch`, or `seq_gap_or_order`.
5. **Establish the compromise boundary.** Inspect the last valid `seq` and sink receive timestamp before the first discrepancy, gap, or unexpected silence window. Treat every event received by the sink before that boundary as forensic ground truth and every local entry after it as untrusted.
6. **Cross-check ZFS snapshot history.** If guest-side tampering on nixncus is suspected, compare `/srv/audit/<host>/<src>/` across earlier host ZFS snapshots to confirm no daily file was rewritten or truncated after initial append.

## Client-key rotation runbook

> **Key management note:** the write-only SSH identity key is **host-local and never repo-managed** (provision via `sudo-secretspec` or host secret management; `~/.config/djbclark-ade/audit_ed25519` below is an example `0600` host-local runtime path). A stolen write-only key cannot read, list, rename, truncate, or delete existing sink logs, **but** it still allows an attacker to append forged-but-valid entries (or intentionally trigger sink-side quarantines) for that `(host, source)` stream until the public key is revoked on nixncus.

### Planned rotation (zero-downtime dual-key)

1. **Generate a fresh write-only keypair on the client** (Ed25519, dedicated to audit shipping, never reused for login or Git):
   ```text
   ssh-keygen -t ed25519 -a 100 -C "<host>-<src>-audit-YYYY-MM" -f ~/.config/djbclark-ade/audit_ed25519.new
   ```
2. **Stage the new public key on nixncus alongside the old key.** Add a second restricted entry to the NixOS `users.users.audit-append.openssh.authorizedKeys.keys` declaration with the exact forced command:
   ```text
   restrict,command="audit-append <host> <src>" ssh-ed25519 AAAA... <host>-<src>-audit-YYYY-MM
   ```
   Rebuild and switch nixncus declaratively (`nixos-rebuild switch`).
3. **Switch the client key atomically and verify delivery.** Move the new private key into place (`chmod 0600`), emit a key-rotation event, and ship it:
   ```text
   bin/ade-audit emit --event audit.key_rotated --meta-json '{"component":"ade-audit","outcome":"ok"}'
   bin/ade-audit ship --ssh-target audit-append@nixncus --ssh-key ~/.config/djbclark-ade/audit_ed25519
   ```
4. **Confirm receipt on nixncus.** Verify the `audit.key_rotated` sequence appears in `/srv/audit/<host>/<src>/YYYY-MM-DD.jsonl` and passes `bin/ade-audit verify --sink /srv/audit/<host>/<src>/`.
5. **Revoke the old key.** Remove the old public key from the nixncus NixOS configuration, run `nixos-rebuild switch`, confirm the old key is rejected (`BatchMode=yes` exits non-zero), and delete the old private key from the client.

### Emergency rotation (suspected client compromise)

1. **Immediately remove the compromised client's public key** from nixncus and run `nixos-rebuild switch` (blocking further forged appends or forced quarantines from the compromised host).
2. **Pin a host ZFS snapshot** of nixncus (`incident-*`) before provisioning a replacement key.
3. **Only after re-establishing host trust** (clean reinstall or verified remediation), issue a new keypair and resume shipping; if the local spool was destroyed during remediation, start a fresh `(host, source)` epoch or record the sink tip before resetting so forensic continuity remains explicit.

