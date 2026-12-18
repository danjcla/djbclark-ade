# Tamper-evident audit sink contract and runbook

**Date:** 2026-12-18 (Slice 1; issue #1013).
**Code:** [`bin/ade-audit`](../bin/ade-audit) (CLI front door), [`bin/ade_audit.py`](../bin/ade_audit.py) (hash-chained spooler, redactor, shipper, verifier, health checker), [`tests/test_ade_audit.py`](../tests/test_ade_audit.py).

This document is the canonical shared sink contract and operator runbook for off-host, append-only audit logging across `djbclark-ade` ([#1013](https://github.com/frdminc/djbclark-ade/issues/1013)), `sudo-secretspec` ([#16](https://github.com/frdminc/sudo-secretspec/issues/16) and [#14](https://github.com/frdminc/sudo-secretspec/issues/14)), and `tendcf` ([#119](https://github.com/frdminc/tendcf/issues/119)).

Slice 1 delivers this contract, the runbook, and the standalone spooling emitter/shipper/verifier/status CLI (`bin/ade-audit`). Subsequent slices wire existing hooks (`docs/git-guard.md`, `docs/archived-send-guard.md`, `docs/harden-check.md`), add OS-level collectors (`eslogger` / osquery on macOS), tripwires, and deploy the declarative NixOS sink module on **nixncus**.

## Threat model and guarantees

- **In scope:** a prompt-injected agent, malicious skill, hook, plugin, dependency, or compromised operator-uid process attempts to hide prior actions by editing, truncating, or deleting local logs (`~/.local/state/djbclark-ade/`), stopping the shipper, or skewing the local clock (see [`docs/threat-model.md`](threat-model.md)).
- **Guarantee:** every entry shipped to the remote sink before compromise cannot be altered, reordered, or deleted undetectably. Entries emitted after compromise cannot be trusted (the Schneier & Kelsey model).
- **Out of scope:** simultaneous compromise of both the audited host and the sink host (mitigated at Tier 3 by pull-only checkpoint anchoring and host-side ZFS snapshots), kernel/firmware rootkits, and secret confidentiality (secret values are never emitted or shipped).

## Canonical envelope (`ade-audit-event-v1`)

Each audit record is one UTF-8 JSON object per line (JSONL). Every producer maintains a per-`(host, source)` monotonic sequence and SHA-256 hash chain.

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | yes | Fixed literal `"ade-audit-event-v1"`. |
| `seq` | integer | yes | Strictly monotonic positive integer (`1, 2, 3, ...`) per `(host, source)`. |
| `ts` | string | yes | UTC RFC 3339 timestamp with trailing `Z` (e.g. `"2026-12-18T17:20:00Z"`). |
| `host` | string | yes | Lowercased short hostname identifier. |
| `source` | string | yes | Emitter source identifier (e.g. `ade`, `tendcf`, `secretspec`, `sudo-secretspec`, `eslogger`). |
| `event` | string | yes | Structured event type (e.g. `git_guard.refusal`, `send_guard.override`, `ade_update.result`, `tripwire.hit`, `shipper.heartbeat`, `hook.exec`). |
| `boot_id` | string | recommended | Host boot UUID (Linux `/proc/sys/kernel/random/boot_id` or macOS boot session UUID; `"unknown"` if unavailable). |
| `mono_ns` | integer | recommended | Monotonic clock reading in nanoseconds recorded beside wall-clock `ts` to detect clock jumps within one boot. |
| `prev_hash` | string | yes | Lowercase 64-hex SHA-256 of the preceding entry (`"0" * 64` genesis hash for `seq == 1`). |
| `meta` | object | yes | Allowlisted, secret-scrubbed metadata object (`{}` when empty). |
| `entry_hash` | string | yes | Lowercase 64-hex `SHA-256(prev_hash + "\n" + canonical_json(entry_without_entry_hash))`, where `canonical_json` uses sorted keys, compact separators `(",", ":")`, and ASCII escaping (`ensure_ascii=True`). |

Optional end-to-end payload encryption (`age`): producers may encrypt `meta` to an offline `age` recipient key in a future extension while keeping the outer envelope (`schema`, `seq`, `ts`, `host`, `source`, `event`, `prev_hash`, `entry_hash`) in the clear so the sink can verify chain continuity without reading command metadata.

### Cross-repository alignment

- **`frdminc/sudo-secretspec#16`** (upstream-compatible SecretSpec shipping, successor to `djbclark/secretspec-sqlite#2`): ships existing local SecretSpec audit records through a durable spool before the 1 MiB local cap truncates them, keeping `meta.reason` by default and offering an operator option (`--reason-mode keep|hash|drop` in `ade-audit`) to drop or SHA-256 hash `reason` for less-trusted sinks (decided `2026-11-28`). User-global configuration only; a repo-local `secretspec.toml` must never disable or redirect shipping.
- **`frdminc/sudo-secretspec#14`** (broker ledger tip-pinning): reuses the broker SQLite ledger's existing `sequence`, `previous_hash`, and `event_hash` chain and compares the local ledger tip against the sink copy so tail truncation or ledger deletion fails verification.
- **`frdminc/tendcf#119`** (fleet compliance witness): ships chained capture JSONL as an off-device forensic witness. Per #119, `tendcf` always runs fail-open and never opts into the refusal policy (`cf-agent` continues when the sink is unreachable; delayed line, never blocked enforce).

## What to log and strict redaction rules

- **Log:** agent id, provider, session id, cwd, redacted `argv` (scrubbed against [`config/secret-deny.toml`](../config/secret-deny.toml)), exit status, git-guard refusals and overrides, send-guard overrides, Paseo launches, changes to skills/hooks/config (path plus `before_sha256` / `after_sha256`, never file contents), `ade-update` results, tripwire hits, and shipper health / heartbeats.
- **Never log:** environment variables or values, secret values, prompts or model output, message text, file contents, URL userinfo credentials or secret query tokens, private key PEM blocks, or bearer/API tokens. Record secret **names** only (`meta.secret_name`), never values.

`bin/ade_audit.py` enforces this boundary in code before any byte reaches the local spool or sink:

1. **Allowlisted metadata keys only:** `agent_id`, `provider`, `session_id`, `cwd`, `argv`, `exit_code`, `outcome`, `action`, `reason`, `reason_sha256`, `rule`, `override`, `target`, `path`, `before_sha256`, `after_sha256`, `secret_name`, `profile`, `project`, `release_id`, `release_sha256`, `uid`, `pid`, `ppid`, `component`, `detail_code`, `backlog`, `oldest_age_s`, and `dropped_meta_count`.
2. **Forbidden fields stripped (or refused with `--strict-meta`):** `env`, `environ`, `environment`, `prompt`, `prompts`, `model_output`, `output`, `response`, `message`, `messages`, `message_text`, `content`, `contents`, `file_content`, `file_contents`, `body`, `secret`, `secrets`, `secret_value`, `secret_values`, `password`, `passwd`, `token`, `tokens`, `api_key`, `apikey`, `private_key`, `credential`, `credentials`, `authorization`, `cookie`, `cookies`, `stdin`, `stdout`, `stderr`, plus any unknown key. Only an integer `dropped_meta_count` is recorded when keys are stripped so neither values nor untrusted key names leak.
3. **`config/secret-deny.toml` path scrubbing:** `argv` entries and `meta.path` values matching any deny glob (`.env`, `.env.*`, `*.key`, `~/.ssh/**`, `~/.aws/credentials`, `~/.netrc`, etc.) and not matching an allow exception (`.env.example`, `*.pub`, `~/.ssh/known_hosts`, `~/.ssh/config`) are replaced with `[REDACTED:secret-deny]` (see [`docs/secret-deny.md`](secret-deny.md)).
4. **Value, header, URL, and token scrubbing:** `UPPER_CASE=VALUE` and secret-named env assignments become `NAME=[REDACTED]`; sensitive CLI flags (`--token`, `--password`, `--secret`, `--api-key`, `-H Authorization: ...`) redact their values; URLs strip `user:pass@` userinfo and sensitive query parameters (`token`, `access_token`, `api_key`, `key`, `secret`, `password`, `auth`, `sig`, `jwt`, `code`, etc.); PEM private keys, JWTs, `Bearer`/`Basic` credentials, and high-risk token prefixes are scrubbed to `[REDACTED:token]` or `[REDACTED:private-key]`.

## Shipping options (ranked)

1. **SSH append-only drop (Tier 1, default first step):** works on macOS, Linux, and Termux with no new client daemon. Implemented by `bin/ade-audit ship`.
2. **Native Linux path (Tier 2):** `systemd-journal-upload` to `systemd-journal-remote` (with Forward Secure Sealing via `journalctl --setup-keys` and a TLS terminator in front when Nixpkgs builds systemd without GnuTLS) plus `auditd` with `audisp-remote`, or rsyslog RELP / syslog over TLS (RFC 5425).
3. **Checkpoint anchoring (Tier 3):** hourly sink-signed tip hash per `(host, source)` pulled by a second independent host so a wiped sink becomes detectable.
4. **Immutable object storage (Tier 4):** daily batch to S3 Object Lock (compliance mode) if defense against a compromised sink administrator is needed.
5. **Transparency log (Tier 5):** Sigsum / Tessera / Rekor / tlog-tiles (strongest model, deferred).

Plain UDP syslog and local-only logs are explicitly rejected.

## SSH append-only drop protocol and nixncus storage layout

### Client-to-sink SSH protocol

Clients ship unshipped JSONL batches over stdin using an argv-only SSH invocation (zero shell evaluation) with a dedicated write-only Ed25519 key:

```text
ssh -o BatchMode=yes -o IdentitiesOnly=yes -o ClearAllForwardings=yes \
    -o ForwardAgent=no -o ForwardX11=no -o PermitLocalCommand=no \
    -o StrictHostKeyChecking=yes -T -i <client-write-only-key> -- audit-append@nixncus
```

On the sink (`nixncus`), `services.openssh.enable = true` disables password and keyboard-interactive authentication. Each client key is pinned in the `audit-append` system user's `authorized_keys` (no interactive shell) with an OpenSSH forced command:

```text
restrict,command="audit-append <host> <src>" ssh-ed25519 AAAA... <host>-<src>-audit
```

The forced command:

- Reads JSONL lines from stdin and validates envelope structure (`schema`, `seq`, `prev_hash`, `entry_hash`).
- Appends validated lines only to `/srv/audit/<host>/<src>/YYYY-MM-DD.jsonl` (UTC date of sink receipt) and records the sink's receive time alongside or in sink metadata as the authoritative "no later than" timestamp.
- Quarantines any sequence gap or fork into a separate quarantine file rather than silently discarding evidence.
- Sets `chattr +a` on newly created log files and calls `fsync` before exiting `0`.
- Grants the client key **zero** read, list, rename, truncate, or delete capability.

The client (`bin/ade-audit ship`) advances `state.json`'s durable `shipped_seq` / `shipped_hash` watermark atomically (`os.replace`) **only** after the sink exits `0`, then atomically compacts delivered records (`seq <= shipped_seq`) out of the active `spool.jsonl` and advances `checkpoint_seq` / `checkpoint_hash`. Any outage or non-zero exit preserves every unshipped entry in `spool.jsonl` so subsequent runs resume cleanly from `shipped_seq + 1` with no loss and no duplicate sequences.

### Production storage layout on nixncus (decided 2026-11-28)

Production runs on **nixncus**, a minimal declarative NixOS Incus VM on the local server (rebuildable from config, no extra services, no PHP):

- **Host layer (ZFS):** the Incus host stores the VM volume on ZFS and takes frequent **read-only snapshots** of the log VM volume. Snapshots are completely out of reach of `root` inside the guest VM. ZFS checksums detect silent corruption, and optional `zfs send` replicates snapshots offsite.
- **Guest layer (ext4 + `chattr +a`):** inside the NixOS Incus guest, the ZFS-backed virtual disk is formatted `ext4`. After creating each daily `/srv/audit/<host>/<src>/YYYY-MM-DD.jsonl` file, the append helper applies `chattr +a` as an extra layer against casual tampering. Because `chattr +a` only blocks non-root (a compromised guest `root` can clear it) and ZFS has no `+a` equivalent, the two layers complement each other: `chattr +a` hardens the guest append path, and host ZFS snapshots protect against a compromised guest.

### Time synchronization (NTS-capable Chrony)

Both the nixncus sink and clients (where supported) run Chrony with Network Time Security (RFC 8915):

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
  spool.lock    # per-stream exclusive flock file (0600)
```

- **Stream isolation:** `host` and `source` must be path-safe tokens (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, no `/` or `..`). Multiple producers (such as `ade` and `tendcf`) sharing one `--spool-dir` maintain completely independent genesis chains starting at `seq=1`, `prev_hash="0" * 64` and never cross-link. Every read/write also rejects records whose `(host, source)` does not match the stream. When multiple streams exist under `--spool-dir`, `ship` (and `verify --sink`) require `--host` / `--source` to select one stream unambiguously.
- **Bounded active spool & checkpointed compaction:** `emit` appends each new line with `O_APPEND | O_NOFOLLOW` + `fsync` (no quadratic rewrite of delivered history) and atomically updates `state.json` (`last_seq`, `last_hash`) via temp file + `fsync` + `os.replace`. On verified exit `0`, `ship` uses a crash-safe 3-step transition under `flock`: (1) persist `shipped_seq`/`shipped_hash` and `pending_checkpoint_*` in `state.json`, (2) atomically replace `spool.jsonl` with only remaining unshipped records (0 bytes when fully drained), and (3) finalize `checkpoint_seq`/`checkpoint_hash` in `state.json`. Subsequent `emit` calls anchor cleanly at `seq = checkpoint_seq + 1` with `prev_hash = checkpoint_hash`.
- **Fail-closed watermark validation:** `emit`, `ship`, `status`, and `verify` all validate `spool.jsonl` against `state.json`'s pinned `checkpoint_seq`/`checkpoint_hash`, `shipped_seq`/`shipped_hash`, and `last_seq`/`last_hash`. Deleting `spool.jsonl`, truncating below `shipped_seq` or `last_seq`, or breaking the anchor/chain fails closed with an explicit rollback/tamper error rather than reusing sequence numbers, skipping records, or reporting `ok`.
- **Filesystem hardening:** every spool and stream directory is `0700`; `spool.jsonl`, `state.json`, and `spool.lock` are `0600`; all directory and file opens enforce `O_NOFOLLOW` symlink refusal.

```text
bin/ade-audit emit --event EVENT [--source SRC] [--host HOST] [--spool-dir DIR]
                   [--secret-deny PATH] [--meta-json JSON] [--meta KEY=VALUE]...
                   [--argv-json JSON] [--strict-meta] [--reason-mode keep|hash|drop]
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

1. **Immediately remove the compromised client's public key** from nixncus and run `nixos-rebuild switch` (blocking further forged appends from the compromised host).
2. **Pin a host ZFS snapshot** of nixncus (`incident-*`) before provisioning a replacement key.
3. **Only after re-establishing host trust** (clean reinstall or verified remediation), issue a new keypair and resume shipping; if the local spool was destroyed during remediation, start a fresh `(host, source)` epoch or record the sink tip before resetting so forensic continuity remains explicit.
