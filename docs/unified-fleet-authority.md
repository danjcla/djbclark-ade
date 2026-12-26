# Unified Fleet Authority & Singleton Lead Control Plane ("One Big Computer")

- **Status:** Architecture & Slice 0 Record (2026-12-26). Slice 0 live provisioning, active-lead seeding, and read-only triage executed ([frdminc/djbclark-ade#1954](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8106435401)); Slices 1–3 queued in `docs/queue.md` (Carried `#185`).
- **Tracking:** Epic [frdminc/djbclark-ade#1954](https://github.com/frdminc/djbclark-ade/issues/1954); operator `/steps` rulings ([issuecomment-8100885117](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8100885117)); Slice 0 execution record ([issuecomment-8106435401](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8106435401)); companion best-effort schedule failover PR [#1955](https://github.com/frdminc/djbclark-ade/pull/1955) (`48172f94b`).
- **Related docs (non-overlapping):**
  - [docs/fleet-load-distribution.md](fleet-load-distribution.md) §XII.E — defines the Phase 2D `ADE_FLEET_LEADS_V1` state machine (`active`/`creating`/`transferring`) and 4-phase fenced cross-host handoff protocol. This document elevates that mechanism from `ade.lead_mode=headless` opt-in to **universal NATS-sole lead authority** across every host and repository, and aligns stream settings with `lib/ade-coord/fleet.js` (superseding §XII.E's earlier `discard: "old"` note).
  - [docs/nats-coordination.md](nats-coordination.md) — covers immutable `ADE_COORD_V1` (`ade.v1.>`) role/inbox/claim coordination. Fleet authority streams live on the disjoint `ade.fleet.v1.*` namespace (`ADE_FLEET_HEALTH_V1`, `ADE_FLEET_STATE_V1`, `ADE_FLEET_QUOTA_V1`, `ADE_FLEET_LEASES_V1`, `ADE_FLEET_LEADS_V1`, plus planned `ADE_FLEET_SCHED_V1`).
  - [docs/workspace-layout.md](workspace-layout.md) — establishes that display names (`LEAD <repo>`, `WORKERS <repo>`, `OTHER <repo>`) are human UI labels only and never authoritative metadata; structured `ade.*` labels, window registries, and git/cwd inspection govern classification, with child-worker markers taking precedence over placement hints.
  - [docs/scheduling.md](scheduling.md) — covers `bin/ade-fleet-schedule-run` (PR `#1955`), the best-effort SSH + `fleet.toml` failover runner for duplicate-safe idempotent scheduled checks; strict broker-wide NATS CAS single-winner authority belongs to Epic `#1954` Slice 3 (`ADE_FLEET_SCHED_V1`).
- **Deferred pointer note:** Adding the 1-line `AGENTS.md` doc-table pointer row for `docs/unified-fleet-authority.md` is deferred until an active exclusive claim on `AGENTS.md` clears, and is tracked in Carried `#185`.

---

## I. Operator Directive, Shipped-Code Diagnosis, & `/steps` Rulings (2026-12-26)

### Operator directive

1. **Prevent duplicate leads across boxes (and duplicates in general) for ALL projects, including `djbclark-ade` itself.** Prior to Slice 0, multiple repositories accumulated conflicting per-host `repo-leads/<repo>.json` files, simultaneous live leads across hosts, and multiple unarchived tabs inside `LEAD` workspaces.
2. **Treat all Paseo boxes as one unified system ("one big computer").** Operate the fleet through one unified control plane for lead authority, deduplication, state, and orchestration rather than per-box silos.
3. **Ground the design in distributed-systems prior art** and execute in sequenced slices.

### Live & shipped-code diagnosis (2026-12-26)

Four distinct behaviors in the shipped codebase combined to permit duplicate leads prior to Slice 0 (clearly separating **current shipped behavior** from **planned Slice 1–2 fail-closed universal behavior**):

1. **`ADE_FLEET_LEADS_V1` and `ADE_FLEET_LEASES_V1` were unprovisioned live, and shipped probe/read helpers intentionally skipped unprovisioned streams:**
   - `_probe_fleet_lead_client()` (`bin/ade_lead_of.py:2510–2546`, called by both `_resolve_role_record_lead()` and `ensure_repo_lead()`) returns `(None, None)` when a host is unconfigured or when the broker confirms `ADE_FLEET_LEADS_V1` is unprovisioned (`fleet_leads_not_provisioned`, `UNKNOWN_COMMAND`, `FLEET_NOT_PROVISIONED`, `UNSUPPORTED`). On a configured coordination host, transport/socket failures already return an error (`fail closed`) rather than silently falling back.
   - `_read_fleet_leads()` (`bin/ade_send_guard.py:794–846`) returns `([], None)` when unconfigured, unprovisioned, or talking to a daemon lacking `"fleet_leads_v1"` in `capabilities`, allowing `ade_send_guard.py` to proceed with its other local/enrolled routing mechanisms. On an explicit/configured host encountering a transport or broker error, it already returns `(None, err_code)`.
   - Because live streams were unprovisioned before Slice 0, both paths cleanly bypassed `ADE_FLEET_LEADS_V1` on every host.
2. **Local-first resolution order in `resolve_repo_lead()` (`bin/ade_lead_of.py:1016–1091,1183–1288`):**
   - Shipped `resolve_repo_lead()` checks host-local `~/.local/state/djbclark-ade/self-session/repo-leads/<repo>.json` and local succession lineage **first**; only when no live local record is verified does it consult `_resolve_role_record_lead()` (enrolled `ADE_COORD_V1` role `lead_<repo>`, then `ADE_FLEET_LEADS_V1`) and live workspace candidates.
   - Shipped `ade-lead-of set` and non-`--migrate-host` `ade-self-session finish|link` update host-local JSON only.
3. **`headless` opt-in bypass, dual authority, and missing universal admission gate:**
   - `is_headless_lead_eligible()` (`bin/ade_fleet_leads.py:44–63`) restricts Phase 2D fleet lead authority to agents carrying `ade.lead_mode=headless` (and `.ade/fleet.toml` `lead_host != "local"`).
   - `plugins/ade-coord/server/hook.mjs:353–366,507–545` and `lib/ade-coord/daemon.js:1154` (`_handleHookOpenBefore`) validate only enrolled `ADE_COORD_V1` role ownership (`ade.coord.role` / `aliases`), not `ADE_FLEET_LEADS_V1` or universal `LEAD` workspace admission.
   - `bin/ade-paseo-guard` (`libexec/agent-bin/paseo`) has no `paseo run` / `agent create` singleton lead gate.
4. **Synchronous Paseo RPC polling vs health/census separation:**
   - During the 2026-12-26 audit, one host timed out on live Paseo RPC while continuing to publish fresh health beacons on `ADE_FLEET_HEALTH_V1`. A fresh health beacon during an RPC timeout is evidence of **health publication** only — **not** evidence that the agent census succeeded (`bin/load-watch:2635–2668` returns an empty `running_agent_ids` list with a fresh timestamp on RPC failure). Reliable duplicate detection therefore requires an explicit lead-specific census projection with freshness/completeness status (§IV, Slice 2).

### Locked-in `/steps` rulings (2026-12-26)

Recorded in [issuecomment-8100885117](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8100885117):

1. **Decision 1 — Slice 0 (Live provisioning & reconciliation): APPROVED and executed.** Provision `ADE_FLEET_LEADS_V1` + `ADE_FLEET_LEASES_V1`, seed active leads, reconcile stale caches where permitted (respecting active host maintenance holds), and triage multi-tab `LEAD` workspaces read-only right after PR `#1955` merged.
2. **Decision 2 — Slice 2 (Singleton lead admission): APPROVED — Universal.** Enforce fail-closed `(epoch, seq)` singleton lead admission universally across **all** `LEAD` workspaces and agents on every host — including interactive chats — refusing a 2nd live lead until handoff or clean archive.
3. **Decision 3 — Slice 1 (Authoritative lead registry): APPROVED — NATS-sole.** Make NATS `ADE_FLEET_LEADS_V1` the **sole authoritative lead registry** for every repository (including `djbclark-ade`), demoting per-host `repo-leads/*.json` to stamped read-only projection caches and failing closed when NATS is unreachable.

---

## II. Distributed-Systems Prior Art & Design Invariants

### Prior art: specific lessons and scope

Each reference system contributes a specific architectural lesson rather than one identical mechanism:

- **Martin Kleppmann (*How to do distributed locking*, 2016):** Time-based leases alone fail across macOS sleep, GC/event-loop pauses, and network partitions because a waking zombie owner can still write after its lease expired. Safety requires a strictly monotonic fencing token validated at the receiving storage/mutation boundary ([Kleppmann 2016](https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html)).
- **GLUnix (Ghormley et al., UC Berkeley):** A **user-level** (not kernel-level) cluster operating-system layer built atop commodity Unix workstations that delivered transparent remote execution and global process management without kernel changes — illustrating why ADE layers a unified control plane over independent host daemons rather than sharing an OS kernel ([GLUnix paper](https://homes.cs.washington.edu/~tom/pubs/glunix.html)).
- **Kubernetes `Lease` + API server:** Uses `coordination.k8s.io/v1` `Lease` objects with etcd-backed optimistic concurrency (`resourceVersion`) for active-passive leader election ([Kubernetes Leases](https://kubernetes.io/docs/concepts/architecture/leases/) · [Kubernetes API Concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/)).
- **Akka `ClusterSingletonManager` + configurable Split Brain Resolver (SBR) / external lease:** Provides a single cluster-wide actor whose partition safety depends on configurable SBR downing strategies and optional external distributed leases rather than cluster membership gossip alone ([Akka Cluster Singleton](https://doc.akka.io/libraries/akka-core/current/typed/cluster-singleton.html) · [Akka Split Brain Resolver](https://doc.akka.io/libraries/akka-core/current/split-brain-resolver.html)).
- **HashiCorp Nomad (`count = 1` + server Raft):** `count = 1` expresses *desired* single-instance placement backed by Nomad's own server-side Raft consensus (not Consul-backed placement consensus, and not by itself partition-safe execution fencing for running allocations — motivating ADE's separate fencing tokens) ([Nomad Group `count`](https://developer.hashicorp.com/nomad/docs/job-specification/group) · [Nomad Consensus / Raft](https://developer.hashicorp.com/nomad/docs/architecture/cluster/consensus)).
- **Ray Global Control Store (GCS):** Centralizes cluster metadata and actor-location lookups so callers address logical identities instead of hosts, with **default in-memory state** unless external persistence is configured — motivating ADE's durable JetStream stream ([Ray GCS Fault Tolerance](https://docs.ray.io/en/latest/core/fault-tolerance/gcs.html)).
- **Erlang/OTP supervision trees:** Supplies hierarchical restart and lifecycle-supervision policies without a global ownership registry — motivating explicit standby/orphan supervision paired with ADE's separate JetStream authority store ([OTP Supervisor Behaviour](https://www.erlang.org/doc/system/sup_princ.html)).
- **NATS JetStream OCC:** Enforces per-subject atomic compare-and-swap via `Nats-Expected-Last-Subject-Sequence`, rejecting stale concurrent writes with `400` / error code `10071` (`wrong last sequence`) ([NATS JetStream API Headers](https://docs.nats.io/reference/jetstream/api/headers/)).

### Authoritative schema, markers, stream configuration, & fencing invariants

1. **Authoritative `ADE_FLEET_LEADS_V1` record schema (`lib/ade-coord/fleet.js:151–196`):**
   - Subject: `ade.fleet.v1.lead.<repo>` (validated `REPO_SLUG`, payload `<= 8 KiB`, zero credential keys/patterns).
   - Minimal authority payload (large handoff checkpoints and reports remain in Object Store `OBJ_ADE_ARTIFACTS_V1`):
     ```json
     {
       "repo": "<repo>",
       "epoch": 1,
       "state": "active | creating | transferring",
       "owner": { "host": "<host>", "server_id": "<server_id>", "agent_id": "<uuid>" },
       "candidate": {
         "host": "<host>",
         "server_id": "<server_id>",
         "attempt_id": "<uuid>",
         "fence_deadline_ms": 1798000000000,
         "agent_id": "<uuid>"
       },
       "predecessor": { "host": "<host>", "server_id": "<server_id>", "agent_id": "<uuid>" },
       "source": "<originator>"
     }
     ```
   - `attempt_id` and `fence_deadline_ms` live strictly **inside `candidate`** (required whenever `state` is `"creating"` or `"transferring"`; `owner` is required for `"active"` and `"transferring"` and may be `null` or the prior owner during `"creating"`).
   - **Marker ownership & expired-fence outcomes (`docs/fleet-load-distribution.md:604–617`):**
     - `ade.creating_attempt=<attempt_id>` is stamped on a **creation standby** (`state == "creating"`). If `now_ms >= candidate.fence_deadline_ms` before activation CAS commits, no active owner was superseded; a subsequent `ensure` CAS-bumps `epoch -> epoch+1` with a fresh `creating` reservation, and the target reconciler (`ade-agent-sweep`) detects `ade.creating_attempt` != committed `owner.agent_id` and archives the uncommitted standby.
     - `ade.handing_off=<attempt_id>` is stamped on the **predecessor `P`** (`state == "transferring"`), while the handoff standby `S` carries `ade.predecessor=<P_server_id>:<P_agent_id>` and `ade.chain=<chain_id>`. If `now_ms >= candidate.fence_deadline_ms` before `S` commits `accept`, `P` recovers **only** by CAS-bumping `transferring(epoch=E) -> active(epoch=E+1, owner=P, candidate=null, abandoned=S)`, permanently fencing any late `S` into self-archive, and queues best-effort cleanup of `S`.
2. **Shipped stream configuration vs proposed availability policy (`lib/ade-coord/fleet.js:38–57`):**
   - **Shipped (authoritative):** `fleetStreamConfigs()` provisions `ADE_FLEET_LEADS_V1` with `retention: "limits"`, **`discard: "new"`** (preventing stream-wide `max_bytes: 4 MiB` pressure from evicting a quiet repo's sole active lead while `max_msgs_per_subject: 64` trims per-repo history), `max_age: 0` (no TTL), and **no explicit `num_replicas`** (single-broker default on the current hub). This supersedes the earlier `discard: "old"` wording in [docs/fleet-load-distribution.md](fleet-load-distribution.md) §XII.E.
   - **Proposed availability policy:** While running on a single hub broker, hub unavailability **fails closed** (refusing new lead creation, ownership changes, or unverified routing). If high availability via a multi-node broker cluster (`R>=3`) becomes a rollout gate, `fleetStreamConfigs()` and `fleetDoctor` MUST explicitly configure and validate `num_replicas: 3`.
3. **Monotonic fencing token rule & delayed effects (fixes `token <= last_seen`):**
   - Every committed authority state defines a monotonic token **`token = (epoch, seq)`** bound to a **host-qualified owner `(host, server_id, agent_id)`**.
   - At each receiving execution/mutation boundary (provider open, `ADE_COORD_V1` inbox ack/dispose, managed job launch, claim/git-guard mutation, outbound cross-host send, handoff/state CAS):
     - **Stale generation (`token < committed`) or mismatched host-qualified owner:** **reject fail-closed**.
     - **Current generation (`token == committed` and matching host-qualified owner):** **allow repeated legitimate actions** (multiple sends, tool runs, or operations under the same active lead).
     - **Within-generation deduplication:** handle duplicate delivery of the *same* operation separately via per-operation idempotency keys (`msg_id`, `attempt_id`, `job_id`, `shared_operation.id`) rather than rejecting `token == committed`.
   - **Takeover / stream-recovery non-reuse:** On broker restoration, stream rebuild, or forced recovery, the recovery step MUST seed the next `epoch` strictly above the highest off-broker high-water `epoch` recorded across independent host state / generation manifests so no previously issued `(epoch, seq)` tuple can ever be reused by a waking zombie.
   - **Boundaries that cannot enforce a token:** External services (GitHub/Forgejo APIs, third-party HTTP endpoints) and arbitrary untracked local filesystem writes cannot natively validate `(epoch, seq)`. Where ADE wraps them (`ade-coord job run`, `ade-git-guard`, `ade-paseo-guard`, `ade-gh-guard`, `shared-operation intent`), the wrapper checks current committed `(epoch, seq)` immediately before dispatch and records an idempotent operation intent; unmediated local filesystem edits or external API calls after wrapper dispatch remain explicitly outside hard fencing (no false claim of arbitrary filesystem/external hard fencing, matching [docs/nats-coordination.md](nats-coordination.md)).

---

## III. Slice 0 Live Provisioning & Seeding Record (2026-12-26)

Executed on 2026-12-26 right after PR [#1955](https://github.com/frdminc/djbclark-ade/pull/1955) squash-merged (`48172f94bee12fb5cceaac9cb3dc54df4956a7d0`). Full operational evidence and per-lead identifiers remain in [issuecomment-8106435401](https://github.com/frdminc/djbclark-ade/issues/1954#issuecomment-8106435401) (omitted here to keep tracked public source free of per-host operational mappings, PIDs, release hashes, hold windows, and per-tab identifiers).

- **Live broker provisioning & verification:** `bin/ade-coord broker provision-fleet` (`confirm: "ADE_FLEET_V1"`) created/verified **5/5** fleet streams (`implicit: false`): `ADE_FLEET_HEALTH_V1`, `ADE_FLEET_STATE_V1`, `ADE_FLEET_QUOTA_V1`, `ADE_FLEET_LEASES_V1`, and `ADE_FLEET_LEADS_V1`. `bin/ade-coord fleet doctor` reported `ok: true` (`5/5` streams), `fleet lead list` and `fleet lease list` reported `provisioned: true`, and `daemon stats` confirmed `connected: true`, `auth_circuit_open: false`, and `capabilities: ["fleet_leads_v1"]`.
- **Active lead seeding:** **18/18** active repository leads seeded into `ADE_FLEET_LEADS_V1` (`epoch: 1`, `source: "slice0-seed"`, `seq` 1–18) across 3 hosts (14 / 1 / 3 split).
- **Host cache & daemon reconciliation:** Reconciled 1 stale host-local `repo-leads/` cache on the hub and verified `ade-lead-of get --json` returns `verified: true` for reconciled repos; left one host untouched under an active zero-agent maintenance hold; one host's local cache reconciliation and stale `ade-coord` daemon upgrade remain pending operator approval (degrading gracefully via `_daemon_lacks_fleet_leads_capability` until upgraded).
- **Read-only duplicate-`LEAD` triage (nothing archived):** Audited 3 multi-tab `LEAD` workspaces on one host — preserved **3** active non-canonical operator tabs (to relocate to `OTHER` workspaces when tidying) and identified **2** finished tabs for clean archive (1 queued pending daemon update, 1 closed and ready for archive by its parent/operator).

---

## IV. Slice 1–3 Architectural Contracts & Verification Gates

### Slice 1 — NATS-Sole Lead Authority & `ADE_COORD_V1` Cutover

**Goal:** Eliminate split lead registries and dual-authority conflicts so every tool on every host resolves, enforces, and updates **one single lead-owner decision** backed by `ADE_FLEET_LEADS_V1` for every repository, including `djbclark-ade` itself (closes `#1832`, `#1657`).

**Contracts:**

1. **NATS-first resolution in `resolve_repo_lead()` (`bin/ade_lead_of.py`):**
   - Flip resolution order so `ADE_FLEET_LEADS_V1` (`ade.fleet.v1.lead.<repo>`) is consulted **first** for every repository, returning host-qualified `{host, server_id, agent_id, epoch, seq, state, predecessor}`.
   - Remove the silent unprovisioned/local bypass in `_probe_fleet_lead_client()` and `_read_fleet_leads()` once all participating hosts run `fleet_leads_v1`; return explicit structured fail-closed errors (`fleet_leads_unreachable`, `fleet_leads_not_provisioned`) when NATS authority is unavailable.
2. **Universal CAS writes (remove `ade.lead_mode=headless` bypass):**
   - `bin/ade-lead-of set`, `bin/ade-lead-of ensure`, and **all** `bin/ade-self-session finish|link` paths (local and cross-host) CAS-update `ADE_FLEET_LEADS_V1` via `expect.lastSubjectSequence`, advancing `(epoch, seq)` monotonically.
   - Remove the `is_headless_lead_eligible()` / `ade.lead_mode=headless` authority bypass in `bin/ade_fleet_leads.py`. Keep `.ade/fleet.toml` `lead_host = "local"` strictly as a *placement* constraint, never an opt-out from singleton registration.
3. **Read-only projection caches (`repo-leads/*.json`):**
   - Demote `~/.local/state/djbclark-ade/self-session/repo-leads/<repo>.json` to a stamped read-only projection cache (`projected_from: "ADE_FLEET_LEADS_V1"`, `epoch`, `seq`, `projected_at`) written atomically (`0600`) after a committed NATS read/write. Never promote an unstamped or stale local file into authority.
4. **Per-repo cutover eliminating dual authority with `ADE_COORD_V1` (`plugins/ade-coord/server/hook.mjs:353–366,507–545`, `lib/ade-coord/daemon.js:1154`):**
   - For repositories that also hold an enrolled `ADE_COORD_V1` role (`lead_<repo>`), define an explicit **per-repo cutover** with **one single lead-owner decision** so `hook.mjs` and `daemon.js` (`_handleHookOpenBefore`) never enforce a divergent `ADE_COORD_V1` owner against `ADE_FLEET_LEADS_V1`:
     - **Synchronized transfer:** Any handoff/recovery of an enrolled repo lead enters `ADE_FLEET_LEADS_V1` `state = "transferring"` (blocking both old and new owners), transfers the `ADE_COORD_V1` role `lead_<repo>` (preserving unprocessed inbox items and rebinding claim projections) to the exact same host-qualified `(host, server_id, agent_id)`, and commits `ADE_FLEET_LEADS_V1` `active(epoch=E+1)` only once synchronized.
     - **Single-decision enforcement & conflict blocking:** `daemon.js` (`_handleHookOpenBefore`), `hook.mjs`, and `ADE_COORD_V1` inbox/claim permission checks verify `ADE_FLEET_LEADS_V1` alongside `ADE_COORD_V1` during transition and **fail closed (`CONFLICTING_LEAD_AUTHORITY`)** whenever `ADE_FLEET_LEADS_V1` and `ADE_COORD_V1` disagree on `(host, server_id, agent_id)` or when legacy unmigrated ownership contradicts the committed fleet owner — blocking execution for both conflicting agents until reconciled.
     - **Mixed-version hosts:** A host running a daemon that lacks the cutover capability is blocked from mutating or claiming cut-over repo ownership (and cannot admit a conflicting local role owner).

**Slice 1 verification gates:**

- Unit & integration tests proving `resolve_repo_lead()` ignores a conflicting or newer-mtime local `repo-leads/<repo>.json` in favor of `ADE_FLEET_LEADS_V1`, including for `djbclark-ade`.
- Tests proving `ade-lead-of set|ensure` and non-`--migrate-host` `ade-self-session finish|link` CAS-update `ADE_FLEET_LEADS_V1` without `ade.lead_mode=headless`.
- Fault-injection test with `coord.sock`/NATS unavailable proving `ade-lead-of ensure|set` and `resolve_repo_lead()` fail closed rather than falling back to local JSON.
- Enrolled-role handoff test injecting conflicting `ADE_FLEET_LEADS_V1` vs `ADE_COORD_V1` owners (proving execution blocks fail-closed until reconciled, and inbox/claim permissions follow the synchronized owner once committed) plus a mixed-version host test.

---

### Slice 2 — Universal Singleton Admission, Fencing & Lead Census

**Goal:** Enforce the operator's **Universal** ruling: at most one live lead per repository across every host — including UI-opened interactive chats — without check-then-spawn races, fenced monotonically at every execution/mutation boundary, and audited by a lead-specific census projection.

**Contracts:**

1. **Race-free CAS pre-reservation on every create/open path (UI and CLI):**
   - **Never** admit a new lead merely because a pre-check observed an empty subject or absent owner. Every lead creation/open path (Paseo UI and CLI `ade-lead-of ensure` / `paseo run` / `paseo agent create`) MUST first reserve a `creating` slot in `ADE_FLEET_LEADS_V1` via atomic `Nats-Expected-Last-Subject-Sequence` CAS (`candidate: {host, server_id, attempt_id, fence_deadline_ms}`).
   - **Owner liveness vs unreachable distinction:** A `creating` CAS may supersede an existing `active` record **only** after positively verifying `owner.agent_id` is `Archived == true` or absent on `owner.server_id` (or when an existing `creating` record is expired with `now_ms >= candidate.fence_deadline_ms`). If `owner.server_id` is unreachable or inspection times out, admission **fails closed** (`owner_liveness_unverified`).
   - **Single-use candidate binding & standby release:** When `candidate.agent_id` is not yet assigned before spawn, the local initiator holds a single-use reservation lock for `attempt_id` on `(candidate.host, candidate.server_id)` and binds **exactly one** newly created host-qualified standby `agent_id` to that reservation before provider open; any duplicate use of `attempt_id`, any host/server mismatch, or any expired reservation (`now_ms >= candidate.fence_deadline_ms`) is rejected fail-closed. The standby remains prohibited from starting repository work or dispatching workers until the activation CAS (`creating(epoch=E, candidate.attempt_id)` -> `active(epoch=E, owner={host, server_id, agent_id}, candidate=null)`) commits.
   - **Trusted metadata for unlabeled UI requests & child-worker preservation (`docs/workspace-layout.md:43–45`):**
     - Never parse human-editable workspace/tab titles as authoritative metadata.
     - For unlabeled UI opens, the Paseo daemon resolves canonical repo/box binding from structured workspace metadata (`workspaceId` -> structured `box == "LEAD"` + canonical `repo` from workspace metadata / validated `windows.json` `entries` / `primary_checkout_of(cwd)`).
     - Explicitly authorized child workers carrying structured worker-ownership markers (`ade.lead`, `slice`, or `parentAgentId` matching the committed lead owner — e.g. `ade-worker-run --placement lead`) take precedence over `ade.box=LEAD` / `ade.placement=main` placement hints and are admitted as children rather than rejected as duplicate leads.
   - **Daemon admission hook coverage:** `agent.open.before` (`plugins/ade-coord/server/hook.mjs`) currently intercepts provider opens. Slice 2 MUST either prove in Paseo daemon tests that `agent.open.before` executes synchronously before agent creation and workspace assignment (so no unarchived duplicate lead record can be created on refusal) **or** add a Paseo daemon admission hook at `agent.create.before` and `agent.workspace.assign.before` enforcing the identical CAS-reservation contract.
2. **CLI launch guard (`bin/ade-paseo-guard` / `libexec/agent-bin/paseo`):**
   - Intercept `paseo run` and `paseo agent create` targeting a structured `LEAD` workspace or carrying lead identity labels (excluding verified child workers carrying `ade.lead`/`slice`/`parentAgentId`); require a valid CAS `creating` reservation (or route through `ade-lead-of ensure`) and fail closed (`exit 4`) on conflict, expiration, or unreachable authority.
3. **Cross-host send fencing & redirect (`bin/ade_send_guard.py` + `bin/ade-send-registered`):**
   - Validate every send targeting a repo lead (by repo name or stale UUID) against committed `ADE_FLEET_LEADS_V1` `(epoch, seq)` and host-qualified owner `(host, server_id, agent_id)`.
   - Allow repeated legitimate sends under the current committed `(epoch, seq)` (`token == committed`), deduplicating identical retries by `msg_id`; reject stale generations (`token < committed`), redirect stale predecessor UUIDs across hosts (rewriting `--host <server_id>` and `<agent_id>`), defer sends during `state == "transferring"` (`exit 4`), and fail closed when authority is unreachable.
   - Enforce the same `(epoch, seq)` validation at receiving execution/mutation boundaries so an already-open zombie predecessor resuming a turn or a delayed queued effect arriving after handoff is rejected fail-closed (§II.3).
4. **Lead-specific census projection (`ade-lead-of check --fleet` & `WATCH all`):**
   - Do **not** rely on `beacon.running_agent_ids` (`bin/load-watch:2635–2668,4043`), which is capped at 32 `running`/`initializing` IDs with no repo/workspace binding and emits `[]` with a fresh timestamp on RPC failure (rendering idle and closed duplicate tabs invisible).
   - Add a dedicated **lead-specific census projection** (embedded under `lead_census` in `ADE_FLEET_HEALTH_V1` or published on `ade.fleet.v1.lead_census.<host>`) carrying:
     - `census_status: "ok" | "unavailable" | "truncated"`
     - `census_ts_ms` (captured before querying Paseo), `total_unarchived_leads`, `truncated: bool`
     - `leads: [{agent_id, host, server_id, workspace_id, repo, box, status, archived: false, parent_agent_id?, ade_lead?, ade_creating_attempt?, ade_handing_off?}]` covering **all unarchived** lead-workspace / lead-labeled agents regardless of `status` (`running`, `initializing`, `idle`, `closed`, `error`).
   - On Paseo RPC failure or timeout, emit `census_status: "unavailable"` with `leads: null` (never `[]`). Readers treat `unavailable`, `truncated`, stale, or missing census evidence as **`unknown`** (never reporting "0 duplicates").

**Slice 2 verification gates:**

- Concurrent **UI-vs-UI** and **UI-vs-CLI** lead creation races across two hosts produce strictly 1 committed active lead and 1 fail-closed refusal (zero check-then-spawn duplicates).
- **Abandoned reservation** (`creating` past `fence_deadline_ms`): late activation is rejected fail-closed, subsequent `ensure` bumps `epoch`, and reconciler archives the uncommitted standby.
- **Unreachable owner:** simulated offline `owner.server_id` causes `ensure` and UI open to fail closed (`owner_liveness_unverified`) instead of spawning a second lead.
- **Child-worker preservation:** authorized interactive child (`ade.lead` / `parentAgentId` matching committed owner) opens cleanly in `LEAD <repo>` while a second unlabeled UI lead is refused.
- **Fencing & delayed effects:** repeated valid sends under the same committed `(epoch, seq)` succeed; an already-open zombie predecessor attempting a post-handoff mutation/send is rejected fail-closed; a delayed effect queued before handoff and delivered after `epoch` advances is rejected at the receiving boundary.
- **Lead census:** detects an **idle** unarchived duplicate lead; flags a **truncated** census as `unknown`/incomplete; flags a host with a **fresh health beacon whose lead census is `unavailable`** as `unknown` (never clean).

---

### Slice 3 — "One Big Computer" Unified Operations & Fenced Scheduled Jobs

**Goal:** Remove remaining per-box friction so operators and agents interact with the fleet by logical repo/agent/job identity rather than host mechanics.

**Contracts:**

1. **Location-transparent CLIs:**
   - `bin/ade-send-registered --repo <repo>` resolves the committed owner from `ADE_FLEET_LEADS_V1` and routes directly to `{server_id, agent_id}`.
   - `bin/ade-tidy --fleet` audits and tidies workspaces/tabs across all configured hosts using `ADE_FLEET_LEADS_V1` + the lead-specific census projection.
   - Cross-host `bin/ade-request-archive` (`#1870`) routes archive requests cleanly to the owning host/lead.
   - `bin/paseo-set-model --host` (already implemented for `set`/`get`/`list`; `#1474` closed): add fleet host-resolution integration (resolving `--repo` / host alias from `ADE_FLEET_LEADS_V1` + `fleet.toml`) and end-to-end cross-host verification.
2. **Fleet-wide NATS-backed `ade_claims`:**
   - Extend NATS-backed worktree/resource claims beyond statically enrolled `ADE_COORD_V1` roles to all repositories, retaining host-scoped filesystem paths while giving every box one consistent view of active claims.
3. **Symmetric cross-host worker dispatch (`vps-hub` → Macs; Queue `#165` / `#175`):**
   - Complete Phase 2C scoped Core NATS RPC (`ade.fleet.v1.exec.<host>`, [docs/fleet-load-distribution.md](fleet-load-distribution.md) §XII.B) so `vps-hub` leads dispatch workers and macOS/memory-heavy builds onto headless Macs with zero VPS→Mac SSH keys and full `route_agent.py` + report-stub + launch-receipt integration.
4. **Paseo MCP remote inspection parity (Queue `#181`):**
   - Add `serverId` support in Paseo for `list_pending_permissions` and `get_agent_queue`, then wire ADE readers (`bin/ade_permit_guard.py`, `bin/ade-queue-age`) to consume per-host remote views uniformly.
5. **NATS `Watch` / push projections (`#1942`):**
   - Replace periodic Paseo CLI polling loops in fleet watchers and lead checks with JetStream `Watch` / push projections over `ADE_FLEET_HEALTH_V1`, lead-census subjects, and `ADE_FLEET_LEADS_V1`.
6. **Dedicated fenced scheduled-job stream (`ADE_FLEET_SCHED_V1` — separate from `ADE_FLEET_LEASES_V1`):**
   - Do **not** place scheduled jobs on `ADE_FLEET_LEASES_V1` (`ade.fleet.v1.pending.>`, 60 s `max_age`, per-host/per-caller worker launch reservations where `leasePublish()` validates only stream/phase shape in `lib/ade-coord/fleet.js:47–50,336–343`).
   - Provision a dedicated stream **`ADE_FLEET_SCHED_V1`**:
     - **Subjects:** `ade.fleet.v1.sched.<job_id>.<window_key>` (one fleet-wide CAS key per `(job_id, window_key)`, independent of caller host).
     - **Retention:** `retention: "limits"`, `discard: "new"`, `max_msgs_per_subject: 16`, `max_age: 35d` (exceeding monthly job windows), `max_bytes: 4 MiB`.
     - **ACLs:** Enrolled scheduler hosts receive publish/subscribe ACLs scoped to `ade.fleet.v1.sched.>` disjoint from `ade.fleet.v1.lead.>` and `ade.fleet.v1.pending.>`.
     - **Protocol & effect fencing:** Initial claim uses `Nats-Expected-Last-Subject-Sequence: 0` with monotonic `(attempt_epoch, seq)` heartbeat/completion transitions; non-idempotent jobs (such as state-mutating `pr-policy` or unverified feeders) require either verified duplicate-safe idempotency or fenced execution on `ADE_FLEET_SCHED_V1` with effect-boundary validation before mutating external state (see Carried `#186`).

**Slice 3 verification gates:**

- End-to-end location-transparent CLI smoke across fleet hosts (`ade-send-registered --repo`, `ade-tidy --fleet`, cross-host `ade-request-archive`, and `paseo-set-model --host` fleet host-resolution integration).
- Cross-host router dispatch from Linux to headless Macs over Core NATS RPC with zero SSH, verified report sync, and `--lead-ack`.
- Cross-host MCP `list_pending_permissions` / `get_agent_queue` returns remote host state accurately under `serverId` in `bin/ade_permit_guard.py` and `bin/ade-queue-age`.
- `ADE_FLEET_SCHED_V1` concurrent multi-host trigger test proves strictly one winner per `(job_id, window_key)` under `Nats-Expected-Last-Subject-Sequence: 0` and rejects stale attempt fencing tokens at the effect boundary.
- `Watch`/push projection telemetry confirms zero regression in Paseo daemon RPC load under multi-host fan-out.
