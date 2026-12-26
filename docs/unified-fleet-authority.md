# Unified Fleet Authority & Singleton Lead Control Plane ("One Big Computer")

- **Status:** Architecture & Slice 0 Record (2026-12-26). Slice 0 live provisioning, seeding, and triage executed ([frdminc/djbclark-ade#1954](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8106435401)); Slices 1–3 queued in `docs/queue.md` under Epic `#1954`.
- **Tracking:** Epic [frdminc/djbclark-ade#1954](https://github.com/frdminc/djbclark-ade/issues/1954); operator `/steps` rulings ([issuecomment-8100885117](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8100885117)); Slice 0 execution record ([issuecomment-8106435401](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8106435401)); companion best-effort schedule failover PR [#1955](https://github.com/frdminc/djbclark-ade/pull/1955) (`48172f94b`).
- **Related docs (non-overlapping):**
  - [docs/fleet-load-distribution.md](fleet-load-distribution.md) §XII.E — defines the `ADE_FLEET_LEADS_V1` record schema, `active`/`creating`/`transferring` state machine, and 4-phase fenced cross-host handoff protocol. This document elevates that mechanism from `ade.lead_mode=headless` opt-in to **universal NATS-sole lead authority** across every host and repository.
  - [docs/nats-coordination.md](nats-coordination.md) — covers immutable `ADE_COORD_V1` (`ade.v1.>`) role/inbox/claim coordination. All fleet authority streams remain on the disjoint `ade.fleet.v1.*` namespace (`ADE_FLEET_LEADS_V1`, `ADE_FLEET_LEASES_V1`, `ADE_FLEET_HEALTH_V1`, `ADE_FLEET_STATE_V1`, `ADE_FLEET_QUOTA_V1`).
  - [docs/scheduling.md](scheduling.md) — covers `bin/ade-fleet-schedule-run` (PR `#1955`), the best-effort SSH + `fleet.toml` failover runner for idempotent scheduled checks; strict broker-wide NATS CAS single-winner authority belongs to Epic `#1954`.
- **Deferred pointer note:** The 1-line `AGENTS.md` doc-table pointer row for `docs/unified-fleet-authority.md` is deferred from Slice 4 while `AGENTS.md` is exclusively claimed by `djbclark-ade-trail-wiring-hub-wt-20261225T043636Z-5df9` (`6d45ac9f-447b-4e53-b5bb-f2fcff26a911`), and is tracked in the Epic `#1954` Slices 1–3 queue item.

---

## I. Operator Directive, Root Cause, & `/steps` Rulings (2026-12-26)

### Operator directive

Relayed on 2026-12-26 via retiring `lead aiuse` `40379b7` (`40379b78-b24d-4dea-a1ef-f5bb0e403340`, `bigmac` `srv_3QHQeiJniWBD`):

1. **Prevent duplicate leads across boxes (and duplicates in general) for ALL projects, including `djbclark-ade` itself.** Triggering incidents: `aiuse` had simultaneous live leads `40379b78` on `bigmac` and `6f5325c3` on `vps-hub` with conflicting per-host `repo-leads/aiuse.json` files; `bigmac`'s `repo-leads/djbclark-ade.json` still pointed to `f2b33fca` while `vps-hub` pointed to `15d8178c`; and `mac` held 3 `LEAD` workspaces with multiple unarchived lead-like tabs (`ops`, `paseo`, `secretspec-all`).
2. **Treat all Paseo boxes as one unified system ("one big computer").** Treat `bigmac`, `mac`, `vps-hub`, `dann`, etc. as one unified control plane for lead authority, deduplication, state, and orchestration rather than per-box silos.
3. **Ground the design in distributed-systems prior art** and execute in sequenced slices.

### Live root-cause diagnosis (2026-12-26)

Four compounding gaps produced duplicate leads prior to Slice 0:

1. **`ADE_FLEET_LEADS_V1` and `ADE_FLEET_LEASES_V1` were unprovisioned live:** Although `vps-hub`'s `ade-coord` `daemon.js` (`b74a66d965dd`) already advertised `capabilities: ["fleet_leads_v1"]`, both streams returned `provisioned: false` (`fleet_leads_not_provisioned`), and both `_probe_fleet_lead_client()` (`bin/ade_lead_of.py`) and `_read_fleet_leads()` (`bin/ade_send_guard.py`) treated unprovisioned status as a silent bypass back to host-local JSON.
2. **Fragmented lead registries with host-local JSON checked first:** `resolve_repo_lead()` (`bin/ade_lead_of.py`) read host-local `~/.local/state/djbclark-ade/self-session/repo-leads/<repo>.json` before NATS (`ade.v1.role.lead_<repo>` or `ADE_FLEET_LEADS_V1`), while `ade-lead-of set` and non-`--migrate-host` `ade-self-session finish|link` updated local JSON only.
3. **`headless` opt-in bypass and missing universal admission gate:** `is_headless_lead_eligible()` (`bin/ade_fleet_leads.py`) gated Phase 2D fleet authority behind `ade.lead_mode=headless` (plus `.ade/fleet.toml` `lead_host != "local"`). Neither `plugins/ade-coord/server/hook.mjs` (`agent.open.before`) nor `bin/ade-paseo-guard` enforced singleton admission across all `LEAD` workspaces and agents.
4. **On-demand Paseo RPC polling misses sleeping/slow hosts:** During the 2026-12-26 audit, `bigmac` (`srv_3QHQeiJniWBD`) timed out on live Paseo RPC while continuing to publish fresh NATS beacons (`ADE_FLEET_HEALTH_V1`), demonstrating why fleet census must read NATS push/beacon state rather than polling every Paseo daemon synchronously.

### Locked-in `/steps` rulings (2026-12-26)

Recorded on `djbclark-ade` lead `15d8178` (`15d8178c-9bce-41ea-a6ca-e64a8992cce5`, `vps-hub` `srv_N-kMZYxz7uv1`) in [issuecomment-8100885117](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8100885117):

1. **Decision 1 — Slice 0 (Live provisioning & reconciliation): APPROVED and executed.** Provision `ADE_FLEET_LEADS_V1` + `ADE_FLEET_LEASES_V1`, seed all active leads, reconcile stale per-host `repo-leads/*.json` caches, and triage duplicate `LEAD` tabs on `mac` (`LEAD ops (macOS)`, `LEAD paseo (fork)`, `LEAD secretspec-all`), respecting the `bigmac` zero-agent hold through `2026-12-27 04:00 EST` and executing right after PR `#1955` merged.
2. **Decision 2 — Slice 2 (Singleton lead admission): APPROVED — Universal.** Enforce fail-closed `(epoch, seq)` singleton lead admission universally across **all** `LEAD` workspaces and agents on every host — including interactive chats — refusing a 2nd live lead until handoff or clean archive.
3. **Decision 3 — Slice 1 (Authoritative lead registry): APPROVED — NATS-sole.** Make NATS `ADE_FLEET_LEADS_V1` the **sole authoritative lead registry** for every repository (including `djbclark-ade`), demoting per-host `repo-leads/*.json` to stamped read-only projection caches and failing closed when NATS is unreachable.

---

## II. Distributed-Systems Prior Art & Design Invariants

### Prior art synthesis

- **Monotonic fencing tokens over bare TTL leases (Martin Kleppmann, *"How to do distributed locking"*):** Time-based leases alone cannot prevent split-brain when a lock holder undergoes macOS sleep, GC/event-loop pause, or network partition: its lease expires, a successor takes ownership, and the waking zombie owner keeps acting. Safety requires a strictly monotonic fencing token — here **`(epoch, jetstream_seq)`** — validated fail-closed at every admission, send, handoff, and mutation boundary (`token <= last_seen` rejected).
- **Single System Image (SSI) via unified control plane, not shared OS kernel:** Classic kernel-level SSI systems (GLUnix, OpenSSI) suffered from tight failure coupling. Production distributed orchestrators deliver "one logical computer" by pairing one strongly consistent control-plane store with location-transparent routing and push/watch reactivity while keeping host execution decoupled:
  - **Kubernetes `Lease` + API server** (`coordination.k8s.io/v1` + etcd optimistic concurrency on `resourceVersion`).
  - **Akka `ClusterSingletonManager` + external lease + Split Brain Resolver (SBR)** (single cluster-wide actor fenced against network partitions).
  - **HashiCorp Nomad `count = 1` + Raft/Consul** (single-instance scheduling coupled with consensus-backed placement state).
  - **Ray Global Control Store (GCS)** (centralized metadata/location registry decoupling actor placement from callers).
  - **Erlang/OTP supervision trees** (explicit lifecycle supervision and clean restart/retirement rather than silent duplication).

### Core ADE control-plane invariants

1. **Atomic CAS on JetStream (`Nats-Expected-Last-Subject-Sequence`):** Every state transition on `ade.fleet.v1.lead.<repo>` in `ADE_FLEET_LEADS_V1` uses optimistic concurrency control against the exact expected last subject sequence (`expect.lastSubjectSequence`). Conflicting writers fail immediately, re-read the authoritative state, and never overwrite or fork a parallel lead.
2. **Minimal authority payloads:** `ADE_FLEET_LEADS_V1` stores only small JSON authority records (`repo`, `epoch`, `state`, `owner`, `candidate`, `predecessor`, `fence_deadline_ms`, `source`). Large handoff checkpoints and reports stay in NATS Object Store (`OBJ_ADE_ARTIFACTS_V1`), never in the lead stream.
3. **Fail closed on hub unavailability:** Where multi-node JetStream clusters exist, critical coordination streams use replication (`R>=3`). On a single-hub broker (current `vps-hub` topology), unavailability of `ADE_FLEET_LEADS_V1` **fails closed** — refusing new lead creation, ownership changes, or unverified sends rather than falling back to stale per-host `repo-leads/*.json`.
4. **Push/Watch & beacon census over polling storms:** Fleet health and duplicate-lead detection consume push-updated NATS beacons (`ADE_FLEET_HEALTH_V1`, carrying `agent_census_ts_ms` and `running_agent_ids`) and `Watch`/stream projections instead of synchronous per-host Paseo CLI polling (aligns with `#1942`).
5. **Continuous orphan fence reconciliation:** A creator or handoff initiator can crash while a record is in `creating` or `transferring`. Standbys carry `ade.creating_attempt` / `ade.handing_off` markers and are prohibited from starting repo work until their CAS commit succeeds; past `fence_deadline_ms`, reconcilers (`ade-agent-sweep` / subsequent `ensure` or rollback CAS) bump `epoch` and archive any uncommitted orphan cleanly (state machine defined in [docs/fleet-load-distribution.md](fleet-load-distribution.md) §XII.E.2–3).

---

## III. Slice 0 Live Provisioning & Seeding Record (2026-12-26)

Executed on 2026-12-26 right after PR [#1955](https://github.com/frdminc/djbclark-ade/pull/1955) squash-merged (`48172f94bee12fb5cceaac9cb3dc54df4956a7d0`); full operational record at [issuecomment-8106435401](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8106435401).

### 1. Broker stream provisioning & daemon verification (`vps-hub`, `srv_N-kMZYxz7uv1`)

Executed `printf '{"confirm":"ADE_FLEET_V1"}\n' | bin/ade-coord broker provision-fleet`:

- **Streams provisioned/verified (`5/5`, `implicit: false`):**
  `ADE_FLEET_HEALTH_V1`, `ADE_FLEET_STATE_V1`, `ADE_FLEET_QUOTA_V1`, `ADE_FLEET_LEASES_V1`, `ADE_FLEET_LEADS_V1`
- **`bin/ade-coord fleet doctor`:** `ok: true` (`5/5` streams validated)
- **`bin/ade-coord fleet lead list`:** `provisioned: true` (`18` seeded leads)
- **`bin/ade-coord fleet lease list`:** `provisioned: true` (`0` active leases)
- **`bin/ade-coord daemon stats`:** `running: true`, `pid: 2437128`, `connected: true`, `auth_circuit_open: false`, `release_id: b74a66d965dda2caa0c9072159f8d49b20b002aa`, `capabilities: ["fleet_leads_v1"]`

### 2. Seeded active repo leads (`18/18`, `epoch: 1`, `source: "slice0-seed"`, `seq` 1–18)

Distribution: **14** on `vps-hub` (`srv_N-kMZYxz7uv1`), **1** on `dann` (`srv_DIviLykMZPIM`), **3** on `mac` (`srv_Tx7RCZhoP1fs`).

| Repo | Host (`server_id`) | Owner `agent_id` | Predecessor `agent_id` | `seq` | `epoch` |
| --- | --- | --- | --- | ---: | ---: |
| `Obtainium` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `5053d275-6200-4cde-8e55-ac394bf621c7` | `null` | 1 | 1 |
| `ShizukuPlus` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `9208d8f7-21a8-4ebc-8061-a4caf7bcf684` | `c05be345-c4ea-47bd-a558-47cbe3fce5a5` | 2 | 1 |
| `aiuse` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `6f5325c3-c772-4fa4-8af0-a4e4cbac0b60` | `40379b78-b24d-4dea-a1ef-f5bb0e403340` (`bigmac`) | 3 | 1 |
| `djbclark-ade` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `15d8178c-9bce-41ea-a6ca-e64a8992cce5` | `69341992-ea4d-4e13-8f01-66cc60701d63` | 4 | 1 |
| `fiefd` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `07ca1711-6cc8-47b9-a294-a65acea70e25` | `9bd131f4-3919-44cd-9bf1-5b6638e0f0e0` | 5 | 1 |
| `handqa` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `01f35033-2c5e-4ad2-8ead-5b80c3eac40f` | `null` | 6 | 1 |
| `litellm` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `36c7d2bb-7dcc-43a4-bb3e-6adbffa67ab7` | `null` | 7 | 1 |
| `paseo-baton` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `c081e2b8-c82d-4891-98b9-1d64078f5d7a` | `null` | 8 | 1 |
| `paseo-plugin-questions-please` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `54e7774d-e31a-4870-bbeb-a38a2d2ec774` | `null` | 9 | 1 |
| `paseo-session-recovery` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `484750d0-878e-4439-bb74-039a700a7ff8` | `null` | 10 | 1 |
| `pi-goal` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `24086bf6-d231-4d12-a8d5-3dcc6825771b` | `null` | 11 | 1 |
| `plektra-djbclark` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `328967e0-d5a0-4942-a184-4330d0adf003` | `67401859-9f3e-4051-90d1-a1a1d9760471` | 12 | 1 |
| `site-djbclark` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `257ad64e-3fb1-4bc5-b2d1-a2ddacd8a686` | `6930e4cf-bfcc-4bb1-9a03-febac802e7c1` | 13 | 1 |
| `tendcf` | `vps-hub` (`srv_N-kMZYxz7uv1`) | `a57b8380-8dd8-4725-9464-d4112c64e442` | `dd024d68-7542-4cc6-b702-822cc7d7fae9` | 14 | 1 |
| `techno-euphora` | `dann` (`srv_DIviLykMZPIM`) | `dd7df4cc-574a-471c-abbd-db13118d1ad3` | `fee2d83e-b88d-4d20-bfd1-25394783469c` (`vps-hub`) | 15 | 1 |
| `ops` | `mac` (`srv_Tx7RCZhoP1fs`) | `e1d6f91b-4502-47fd-a559-fe7ab91ceb01` | `3a6a4b8e-2a30-4f0d-ae0b-617f8ef89ced` | 16 | 1 |
| `paseo` | `mac` (`srv_Tx7RCZhoP1fs`) | `01e043c2-daa2-4bcf-b66f-3cad14f88df5` | `bbbd308d-7ca7-4f1c-b07d-bf471aaacae3` | 17 | 1 |
| `secretspec-all` | `mac` (`srv_Tx7RCZhoP1fs`) | `a45f8abc-b6df-4d9e-9dbd-2da0a74a1e76` | `a3faf55a-ed91-4e27-b62b-de33fc8b72c3` | 18 | 1 |

### 3. Per-host cache & daemon status

- **`vps-hub` (`srv_N-kMZYxz7uv1`):** Reconciled `~/.local/state/djbclark-ade/self-session/repo-leads/site-djbclark.json` from archived predecessor `7dd07d83` to `257ad64e-3fb1-4bc5-b2d1-a2ddacd8a686` via `bin/ade-lead-of set`. Verified `bin/ade-lead-of get --json` returns `verified: true` for `site-djbclark` (`257ad64e`), `djbclark-ade` (`15d8178c`), and `aiuse` (`6f5325c3`).
- **`bigmac` (`srv_3QHQeiJniWBD`):** Untouched per the zero-agent hold through `2026-12-27 04:00 EST`.
- **`mac` (`srv_Tx7RCZhoP1fs`):** Local cache reconciliation and updating the stale `ade-coord` daemon (`releases/873f2716bfe5-baf6f04497f8`) remain pending operator approval; the stale daemon continues to degrade gracefully via `_daemon_lacks_fleet_leads_capability`.

### 4. `mac` duplicate-`LEAD` triage outcome (read-only; nothing archived)

| Workspace (`workspaceId`) | Seeded Canonical Lead | Non-Canonical Tab | Status & Lifecycle | Outcome |
| --- | --- | --- | --- | --- |
| `LEAD ops (macOS)` (`wks_cb1d5ae782a0cb19`) | `e1d6f91` | `85b3fdc` (`85b3fdc8-9719-43a7-9050-bb12b9796cba`) — *Bigmac backups — Time Machine/Karabiner* | `idle`, `keep_working`, 2 open waits (`bigmac` Karabiner + post-`#1681` doc refresh) | Preserved; move to `OTHER ops` when tidying |
| `LEAD ops (macOS)` (`wks_cb1d5ae782a0cb19`) | `e1d6f91` | `6f0cf28` (`6f0cf280-7ec8-4fe7-82b2-a5c6d7be9bb2`) — *Read-only audit for the user's request to reduce Paseo watch* | `idle`, `keep_working`, waiting on worker `820d1ce` | Preserved; move to `OTHER paseo` when tidying |
| `LEAD paseo (fork)` (`wks_8f1f66b2b9e56478`) | `01e043c` | `9398382` (`9398382d-073a-408f-83e2-c2a8ccdd405a`) — *Find Paseo faster-build method; open discussion if none* | `idle`, `finish_archive`, 0 open items, 0 active claims; archive request `9c279a24-1b84-4b2a-aa9a-63b0c6177529` pending on `52c71b7` | Queued; blocked only on stale `mac` `ade-coord` daemon update |
| `LEAD paseo (fork)` (`wks_8f1f66b2b9e56478`) | `01e043c` | `075e4ca` (`075e4cad-a275-4ffc-bcac-4dda79d5c77b`) — *Simple display shell triage* | `closed`, parent `01e043c`, 0 active claims, Cursor retirement handoffs delivered | Ready for clean archive by parent `01e043c`/operator |
| `LEAD secretspec-all` (`wks_7481ac261f80c48f`) | `a45f8ab` | `bc82b79` (`bc82b796-1703-4037-8dbb-a701d4df2ac1`) — *Simplify sudo-secretspec upgrades across intermediate versions* | `idle`, `keep_working`, 3 confidential `cachix/secretspec` review items parked by operator | Preserved; move to `OTHER secretspec-all` when tidying |

---

## IV. Slice 1–3 Architectural Contracts & Verification Gates

### Slice 1 — NATS-Sole Lead Authority (`ADE_FLEET_LEADS_V1` for Every Repo)

**Goal:** Eliminate split lead registries so every tool on every box resolves and updates one authoritative record in `ADE_FLEET_LEADS_V1`, including `djbclark-ade` itself (closes `#1832`, `#1657`).

**Contracts:**

1. **NATS-first resolution in `resolve_repo_lead()` (`bin/ade_lead_of.py`):**
   - Query `ADE_FLEET_LEADS_V1` (`ade.fleet.v1.lead.<repo>`) first for every repository, returning host-qualified `{host, server_id, agent_id, epoch, seq, state, predecessor}`.
   - Where a repo also has an enrolled `ade.v1.role.lead_<repo>` role in `ADE_COORD_V1`, cross-check consistency and surface drift explicitly rather than silently preferring host-local files.
2. **Universal CAS writes (remove `ade.lead_mode=headless` bypass):**
   - `bin/ade-lead-of set`, `bin/ade-lead-of ensure`, and **all** `bin/ade-self-session finish|link` paths (local and cross-host) CAS-update `ADE_FLEET_LEADS_V1` via `expect.lastSubjectSequence`, advancing `(epoch, seq)` monotonically.
   - Remove the `is_headless_lead_eligible()` / `ade.lead_mode=headless` authority bypass in `bin/ade_fleet_leads.py` (keeping `lead_host = "local"` in `.ade/fleet.toml` strictly as a *placement* preference, never an opt-out from singleton registration).
3. **Read-only projection caches (`repo-leads/*.json`):**
   - Demote `~/.local/state/djbclark-ade/self-session/repo-leads/<repo>.json` to a stamped read-only projection cache (`projected_from: "ADE_FLEET_LEADS_V1"`, `epoch`, `seq`, `projected_at`) written atomically (`0600`) after a committed NATS read/write.
   - Never promote an unstamped or stale local file into authority.
4. **Fail closed when NATS is unreachable:**
   - Remove silent local-JSON fallback in `_probe_fleet_lead_client()` (`bin/ade_lead_of.py`) and `_read_fleet_leads()` (`bin/ade_send_guard.py`) whenever NATS is unavailable or `ADE_FLEET_LEADS_V1` cannot be read.
   - Return explicit structured errors (`fleet_leads_unreachable` / `fleet_leads_not_provisioned`) so callers refuse lead creation or unverified routing instead of forking a second lead. (During the brief rolling window before `mac` updates off `releases/873f2716bfe5-baf6f04497f8`, only explicit capability-gated diagnostics may note the stale daemon; all hosts must run `fleet_leads_v1` before Slice 1 completes.)

**Slice 1 verification gates:**

- Unit & integration tests proving `resolve_repo_lead()` ignores a conflicting/newer-mtime local `repo-leads/<repo>.json` in favor of `ADE_FLEET_LEADS_V1`, including for `djbclark-ade`.
- Tests proving `ade-lead-of set|ensure` and non-`--migrate-host` `ade-self-session finish|link` CAS-update `ADE_FLEET_LEADS_V1` without `ade.lead_mode=headless`.
- Fault-injection test with `coord.sock` / NATS stopped proving `ade-lead-of ensure|set` and `resolve_repo_lead()` fail closed rather than falling back to host-local JSON.
- Live canary verifying `bin/ade-lead-of get --json djbclark-ade` returns identical `(host, server_id, agent_id, epoch, seq)` from every enrolled host.

---

### Slice 2 — Universal Singleton Admission, Fencing & Duplicate Detection

**Goal:** Enforce the operator's **Universal** ruling: at most one live lead per repository across the entire fleet — including interactive chats — fenced monotonically by `(epoch, seq)` at every admission and messaging boundary.

**Contracts:**

1. **Paseo plugin admission gate (`plugins/ade-coord/server/hook.mjs` — `agent.open.before`):**
   - Inspect workspace/label metadata (`ade.box=LEAD`, `LEAD <repo>` workspace binding, `ade.repo`, `ade.lead_role`) for **every** `agent.open.before` call on every host, including interactive chats opened in the Paseo UI.
   - Query `ADE_FLEET_LEADS_V1` via `coord.sock` and validate `(epoch, seq)` + `owner`:
     - Allow only if the opening agent is the committed `owner.agent_id` for `(epoch, seq)`, a validly fenced `creating`/`transferring` candidate carrying the matching `attempt_id` (in standby until CAS commit), or the repo has no active owner.
     - Refuse fail-closed when another live lead owns the repo (`state == "active"` with a different live `owner`, or `state in ("creating", "transferring")` inside `fence_deadline_ms`) or when NATS authority is unreachable. Operators who want a non-lead ad-hoc chat open it in `OTHER <repo>` (as in the Slice 0 `mac` triage), never a second tab in `LEAD <repo>`.
2. **CLI launch guard (`bin/ade-paseo-guard` / `libexec/agent-bin/paseo`):**
   - Intercept `paseo run` and `paseo agent create` targeting a `LEAD` workspace or carrying lead labels; verify `ADE_FLEET_LEADS_V1` singleton admission before spawning and fail closed (`exit 4`) on conflict or unreachable authority.
3. **Universal cross-host send fencing & redirect (`bin/ade_send_guard.py` + `bin/ade-send-registered`):**
   - Validate every send targeting a repo lead (by repo name or by a stale predecessor UUID) against `ADE_FLEET_LEADS_V1` `(epoch, seq)`.
   - Automatically redirect stale UUIDs to the current authoritative `(owner.server_id, owner.agent_id)` across hosts (rewriting `--host <server_id>` and `<agent_id>`), refuse/defer sends while `state == "transferring"` (`exit 4`), and fail closed on unreachable authority or revoked `(epoch, seq)` tokens.
4. **Fleet-wide duplicate-lead census (`ade-lead-of check --fleet` & `WATCH all`):**
   - Reconcile live lead-like agents across all hosts using NATS beacons (`ADE_FLEET_HEALTH_V1` `agent_census_ts_ms` + `running_agent_ids`) cross-checked against `ADE_FLEET_LEADS_V1`, so sleeping or RPC-slow Paseo daemons (such as `bigmac` during the 2026-12-26 audit) cannot hide duplicates.
   - Detect and alert on: (a) two unarchived lead-like agents for the same repo on any combination of hosts, (b) an orphaned `creating`/`transferring` fence past `fence_deadline_ms` (triggering deterministic reconciliation), and (c) host cache drift vs `ADE_FLEET_LEADS_V1`.

**Slice 2 verification gates:**

- Concurrent `ade-lead-of ensure` / `paseo run` races from two hosts produce strictly 1 active lead and 1 fail-closed refusal.
- Opening a second interactive chat inside a `LEAD <repo>` workspace is refused by `plugins/ade-coord/server/hook.mjs` while an active lead exists, and succeeds cleanly in `OTHER <repo>` or after handoff/archive.
- Simulated host sleep / zombie resume with stale `(epoch, seq)` is rejected at both `agent.open.before` and send/mutation guards.
- Simulated `paseo send` to a stale predecessor UUID redirects cleanly across hosts to the committed `E+1` owner, and defers (`exit 4`) during `transferring`.
- `ade-lead-of check --fleet` detects a synthetic duplicate on a host whose Paseo RPC is simulated unreachable using NATS beacon census data.

---

### Slice 3 — "One Big Computer" Unified Operations

**Goal:** Remove remaining per-box friction so operators and agents interact with the fleet by repo/agent identity rather than host mechanics.

**Contracts:**

1. **Location-transparent CLIs:**
   - `bin/ade-send-registered --repo <repo>` resolves the authoritative owner from `ADE_FLEET_LEADS_V1` and routes directly to `{server_id, agent_id}` without callers tracking which box hosts the lead.
   - `bin/ade-tidy --fleet` audits and tidies workspaces/tabs across all configured hosts using `ADE_FLEET_LEADS_V1` + beacon census.
   - Cross-host `bin/ade-request-archive` (`#1870`) routes archive requests cleanly to the owning host/lead.
   - Cross-host `bin/paseo-set-model --host` (`#1474`) updates model selection on remote daemons safely.
2. **Fleet-wide NATS-backed `ade_claims`:**
   - Extend NATS-backed worktree/resource claims beyond statically enrolled `ADE_COORD_V1` roles to all repositories, retaining host-scoped filesystem paths while giving every box a single consistent view of active claims.
3. **Symmetric cross-host worker dispatch (`vps-hub` → Macs; Queue `#165` / `#175`):**
   - Complete Phase 2C scoped Core NATS RPC (`ade.fleet.v1.exec.<host>`, [docs/fleet-load-distribution.md](fleet-load-distribution.md) §XII.B) so `vps-hub` leads dispatch workers and macOS/memory-heavy builds onto headless `bigmac`/`mac` with zero VPS→Mac SSH keys and full `route_agent.py` + report-stub + launch-receipt integration.
4. **Paseo MCP remote inspection parity (Queue `#181`):**
   - Add `serverId` support (in Paseo, then ADE readers `bin/ade-permit-guard.py` and `bin/ade-queue-age`) to `list_pending_permissions` and `get_agent_queue` so leads and `WATCH all` observe pending cards and queues uniformly across hosts.
5. **NATS `Watch` / push projections (`#1942`):**
   - Replace periodic Paseo CLI polling loops in fleet watchers and lead checks with JetStream `Watch` / push projections over `ADE_FLEET_HEALTH_V1` and `ADE_FLEET_LEADS_V1`.
6. **Strict single-winner scheduled jobs (follow-up to PR `#1955`):**
   - Best-effort idempotent checks migrate first onto `bin/ade-fleet-schedule-run` (tracked separately in `docs/queue.md`); jobs requiring strict partition-safe single-winner execution upgrade onto NATS CAS leases under `ADE_FLEET_LEASES_V1`.

**Slice 3 verification gates:**

- End-to-end location-transparent CLI smoke across `vps-hub`, `mac`, and `bigmac` (`ade-send-registered --repo`, `ade-tidy --fleet`, cross-host `ade-request-archive`, `paseo-set-model --host`).
- `route_agent.py plan --host mac` and `--host bigmac` from `vps-hub` dispatch through the router over Core NATS RPC with zero SSH, verified report sync, and `--lead-ack`.
- Cross-host MCP `list_pending_permissions` / `get_agent_queue` returns remote host state accurately under `serverId`.
- `Watch`/push projection telemetry confirms zero regression in Paseo daemon RPC load under multi-host fan-out.
