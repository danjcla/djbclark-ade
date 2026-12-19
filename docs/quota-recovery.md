# Failsafe quota recovery and in-time handoff (design, 2026-12-19)

Status: design only. No code, schedule or config changes ship with this doc.

Operator directive, 2026-12-19: "We need to have a robust, failsafe system to recover whenever an agent runs out of
quota, and also to try to do handoffs in time". Standing directive, Carried 70 (2026-11-17): re-handoff a stuck,
broken or errored session to a healthy pool on its own, without asking the operator first.

Trigger incident (issue #1677, vps-hub, 2026-12-19): three tendcf Pi workers on `pi` / `anthropic/claude-opus-5-5`
died with HTTP 400 `invalid_request_error` "You have reached your specified API usage limits. You will regain access
on 2027-01-01 at 00:00 UTC." aiuse still showed the pool usable (credits, not the Console spend cap). The lead latched
the pool by hand and the owning lead re-dispatched by hand. PR #1678 (branch `spendcap-latch`, head `392fa037`, in
review) automates the latch for that one case. This doc builds the rest around it.

Umbrella item: Carried 173 (`docs/queue.d/carried/173-failsafe-quota-recovery.md`). It folds in Carried 59, 65, 68, 69, 70, 73, 82, 156 and 159.

## I. What exists today (verified 2026-12-19 against `origin/master` 4aca41bc)

### A. Detection

1. **Launch receipts and the NO-REPORT watcher.** `bin/ade-worker-run` writes one receipt per launch
   (`bin/ade-worker-run:2613` calls `write_receipt`, `bin/ade_no_report.py:131-154`) under
   `~/.local/state/djbclark-ade/no-report/` (`bin/ade_no_report.py:69-73`). The receipt holds agent, lead, cwd, slice,
   workspace, report and done paths. It does not hold the brief. The watcher reads `Status` from
   `paseo agent inspect` (`bin/ade_no_report.py:208-224`), writes a `NO-REPORT:` done marker and sends one notice. It
   never retries (`bin/ade_no_report.py:1-17`). Its job is `chosen = false` and macOS only (`config/ade.toml:1835-1846`):
   it runs nowhere by default.
2. **Sub-agent stalls.** `bin/ade_subagent_stalls.py:138-142` defines four classes. `CLASS_API = "api-error-quota"`
   is set when the last transcript record is Claude Code's synthetic API-error ending (`isApiErrorMessage` or
   `model: "<synthetic>"`, `:805-817`, `classify` at `:1036-1044`). It is never resumed (`:1018-1021`).
   **Correction to the brief:** this class lumps credits, quota **and authentication** together (`:140`, `:806`). It
   cannot tell a spend wall from a logged-out account.
3. **Agent sweep.** `bin/ade-agent-sweep:15-20` runs `ade-supervisor-scan`, `ade-progress scan --yes`,
   `ade-subagent-stalls --notify` and `ade-lead-of check --notify` every 300 s. It is **macOS only**
   (`config/ade.toml:1807-1818`). On Linux only `ade-progress scan --yes` is scheduled (`config/ade.toml:1794-1804`).
   The standalone `ade-supervisor-scan` job is retired (`config/ade.toml:1955-1960`).
4. **Supervisor scan and re-handoff.** `bin/ade-pi-stuck:1-22` flags live Pi agents on an exhausted account and any
   agent in `error`, on every provider. Non-Pi agents get no alternative (quality downgrade and cross-vendor data move).
   `bin/ade-supervisor-scan:1-18` turns that into a once-per-finding lead message. `bin/ade-supervisor-rehandoff:1-16`
   drives `ade-self-session handoff --predecessor UUID --route-kind code` for Pi entries only, and needs
   `PASEO_AGENT_ID`: a launchd run fails closed. Nothing schedules it.
5. **Queue age.** `bin/ade-queue-age` (docs/queue-age.md) reads stranded queued messages. It sees a message held by a
   dead agent, not the death.
6. **Burn alert.** **Correction to the brief:** `agent_stats.py` is not in this repo. It is
   `~/ops/site-public-djbclark/bin/agent_stats.py`. `burn()` (`:450`) projects hours-to-empty linearly from the worst
   window over 72 h, but only for `HERMES_POOLS = ("opencode-zen", "clinepass")` (`:447`). It is called from a report
   at `:400` and the `burn` subcommand at `:646`. I found no 6 h scheduler in either repo. It does not forecast the
   pools workers and leads use.
7. **Quota signals.** `bin/quota_signals.py` (read-only) already projects each window's remaining percent at its reset:
   `projected = left - ratio * 100 / duration * minutes` (`:172`), `conserve` when the deficit passes
   `conserve_deficit_percent` (`:174`, `config/quota-signals.toml`, 5). Unknown never grants quota (`:66-95`). It is
   advisory and nothing acts on it. `bin/quota_nudge.py` prints the same advice at batch boundaries
   (docs/quota-advisory.md).

### B. Prevention

1. **Routing.** `bin/route_agent.py plan` has `--exclude` and `--exclude-pool` (`:6538-6548`), so a re-route can skip
   the failed pool and its shared-quota siblings. `adjust` moves kinds off a pool under its floor with hysteresis
   (`:6568`, `config/ade.toml:179-187`: `restore_margin = 10`, `min_dwell_seconds = 900`).
2. **Pi latch.** `pi_blocked_services()` (`bin/route_agent.py:914-929`) reads
   `~/.local/state/ade/pi-defaults/blocks.json`. A malformed file blocks every Pi service (fail closed). The latch joins
   the disabled set at `:1227`. It covers **Pi services only**, has **no expiry**, and records only reason and time
   (`bin/pi_defaults.py:75`). Clearing is an operator act (docs/pi-defaults.md C4).
3. **PR #1678** adds `classify_cap()` (`bin/pi_defaults.py:133` on the branch): an HTTP status plus JSON envelope from
   the daemon's `lastError`, matched to three rules: the Anthropic 400 spend limit, a 402/429 `billing_error` with cap
   wording, and a 402/429 `insufficient_quota`. `latch_from_snapshot()` (`:164`) maps the model to a Pi service and
   calls `update_block`. `_latch_worker_cap()` (`bin/ade_no_report.py:563` on the branch) joins receipts to errored Pi
   snapshots. `ade-progress scan --yes` runs it every five minutes, so on Linux the latch fires once #1678 merges.
   It latches. It does not re-dispatch and does not parse the reset date.

### C. Recovery and handoff

1. **`bin/ade-self-session`** (docs/self-session.md). **Carried 59 is mostly superseded.** Cross-provider handoff now
   exists: `--provider PROVIDER/MODEL` (docs/self-session.md section C), `--work-profile` / `--auto-route` through
   `route_agent plan` (section I, `:1226`), and cross-agent `--predecessor AGENT_ID`, which accepts a predecessor in
   `error` (`bin/ade_self_session.py:2367`, docs/self-session.md:112-125). What is left:
   - `--route-kind` supports a Pi destination only (docs/self-session.md:935-936).
   - Non-Pi to Pi handoffs are refused outside `--route-kind` / `appoint` (`:25`).
   - Hermes is a same-provider successor only (`bin/ade_self_session.py:1628`). Leads are moving to Hermes
     (`config/ade.toml:293-298`).
   - Frontier models are never inherited automatically (`bin/ade_self_session.py:2590`).
   - A dead incumbent is out of scope: "This is coordinated takeover, not autonomous recovery of an unavailable or
     dead incumbent; such a case remains blocked without a separate verified observer"
     (docs/self-session.md:1003-1005).
   - A checkpoint must be written by someone who knows the work (section A). A lead that is already dead cannot
     write one.
2. **`bin/ade-revive`** un-archives a non-replaced agent and proves it live. It never revives a handed-off agent
   (`bin/ade-revive:1-25`).
3. **`bin/ade-net-resume --quota`** resumes a Pi agent stopped by a provider window once aiuse shows the reset. It
   covers the z.ai 5-hour code-1308 line only. Windows over 360 minutes never qualify, and auth, billing, credit and
   balance lines are excluded (docs/net-resume.md:148-237). `--transition-below` sends a preventive transition request
   below a remaining percent (`:105-147`). The template is not loaded and no margin is approved. A lead that replaces a
   quota-stopped agent must archive it, or the agent may be resumed later (`:234`). This is a duplicate-writer risk.
4. **Session-guard and usage-auto-resume** (Paseo plugins) own pause-and-resume for Claude and Codex
   (docs/model-routing.md:235, D4). Live read on vps-hub, 2026-12-19 20:15Z: `enabled: true`, no pauses, and
   `usedPct: null` for every provider. On this host it has no usage to act on.
5. **Context.** `claude/hooks/context_size_nudge.py` prompts compaction or handoff by context size. `bin/context-watch`
   reports it (docs/context-hygiene.md). Neither reads quota.
6. **Claims.** `bin/ade_claims.py` has `delegate` (lead to worker, `:3777-3781`), `successor-of` (self-handoff,
   `:3782-3786`) and `rebind-owner`, which is for the plugin only (`:3770-3776`). No sanctioned command moves a dead
   worker's claim to its replacement.
7. **Watcher lifecycle.** `skills/watch/SKILL.md:156-164` (section 3b) defines single-instance watchers and the
   `RETIRING` / `RETIRED` sequence. AGENTS.md order 14 makes the djbclark-ade LEAD keep a watcher live.

### D. The gap in one line

We detect most deaths. We latch one Pi case (after #1678). We forecast without acting. We never re-dispatch a worker,
never recover a dead lead without a person, and on Linux most detectors do not run.

### E. Queue items this design folds in

1. **Carried 59** (same-provider self-session): mostly done (I.C.1). The rest goes to slice 5: non-Pi first-turn
   adapters, and a dead-predecessor path.
2. **Carried 65** (continuation after network loss): out of scope for quota. This design keeps quota and auth apart
   from transient errors, as 65 asks. `rate-limit` stays with the retry path (II.D).
3. **Carried 68** (quota-probe freshness): a hard input. Stale or unknown readings never qualify a re-route and never
   trigger a preemptive act (IV.C, V.A).
4. **Carried 69** (workspace layout): the successor reuses the dead worker's workspace and window, so recovery adds no
   windows (IV.E).
5. **Carried 70** (automatic re-handoff of stuck sessions): slices 3 to 5 build it for the quota classes.
   `unknown-error` keeps the stuck-session path.
6. **Carried 73** (pool pin and successor verification): routing gates (IV.C); first-real-turn proof for every
   successor (slice 5); the go-accounts catch-all is `auth`, not quota (II.B.10).
7. **Carried 82** (quota walls strand agents): dead lead recovery (III.B.2); the classifier names the provider and
   the class (slice 1).
8. **Carried 156** (fallbacks other than claude): decides which pools a judgment or frontier slice may move to
   (decision 4).
9. **Carried 159** (pre-reserve handoff): the forecast tiers (V).

## II. Failure taxonomy

Each class has a fixed id. The classifier returns one class, a confidence level and a rule id. Raw provider text is
never stored. Evidence is the rule id, the HTTP status, the error type and a SHA-256 of `lastError`.

### A. Classes

| Class | Meaning | Action | Latch |
|---|---|---|---|
| `spend-cap` | a hard cap until a date (Console spend limit, tier monthly cap) | re-route now | until the parsed date, else until the operator clears it |
| `window` | a rolling 5 h, daily or weekly window with a reset time | wait if the reset is soon (II.D), else re-route | until the reset plus grace; expires by itself |
| `balance` | a prepaid balance or credit pool at zero | re-route now | until the operator clears it (a top-up is not proof, pi-defaults C4) |
| `rate-limit` | a transient 429, 529 or overload | retry in place with backoff; never re-route on one | none; only a breaker after repeats (II.D) |
| `auth` | 401, 403, failed login, missing managed credential | **never latch, never re-route silently**; notify lead and operator | none |
| `unknown-error` | an error state with no matching rule | Carried 70 stuck path: probe resumability, then notify | none |

### B. Per-provider signatures

Confidence: **confirmed** means a structured envelope matched (status, type and fixed wording). **corroborated** means
text matched and aiuse or `paseo usage` shows the same pool exhausted. **suspected** means text only. Only confirmed
or corroborated quota classes may latch or re-route. Suspected ones notify.

1. **Anthropic API spend limit (via Pi `anthropic`, or any API-key client).** HTTP 400 `invalid_request_error`,
   message starts "You have reached your specified API usage limits" (or the "workspace API usage limits" variant).
   Class `spend-cap`. Parse "regain access on YYYY-MM-DD at HH:MM UTC" as `until`. Anthropic documents that the Claude
   Code workspace may return 429 for the same limit. Source: `lastError` on the Paseo snapshot. Confirmed. #1678
   already matches it.
2. **Anthropic tier cap.** HTTP 429 `rate_limit_error` naming `enforced_spend_limit_reached`. Class `spend-cap`,
   `until` 00:00 UTC on the first of next month. Without that name a 429 `rate_limit_error` is `rate-limit`.
3. **Anthropic credits.** "credit balance is too low" with `billing_error`. Class `balance`. #1678 matches it.
4. **OpenAI API.** HTTP 429 `insufficient_quota` (prepaid at zero or billing hard limit). Class `balance`. A plain 429
   `rate_limit_exceeded` is `rate-limit`.
5. **Codex with ChatGPT login.** "You've hit your usage limit" with either "try again at TIME" (class `window`,
   `until` = TIME) or "try again later" (class `window`, no reset: treat as unknown reset and re-route). Community
   reports (2026) show this message while `/status` reads plenty left. So it is **suspected** unless aiuse
   corroborates. Source: the Paseo snapshot `lastError` or the timeline's last `error` item; verify which one carries
   it in slice 1.
6. **xAI Grok.** HTTP 402 "Grok Build usage balance exhausted" (Carried 82, docs/pi-services.md:47). Class `balance`.
7. **z.ai.** 429 code `1308` "Usage limit reached for 5 hour" (`bin/ade-net-resume:61`). Class `window`; the reset is
   from aiuse. Code `1302` is a rate limit. `1113` is a balance (`bin/ade-net-resume:73`).
8. **Gemini and Antigravity.** HTTP 429 `RESOURCE_EXHAUSTED`. The `QuotaFailure` detail names the metric: a
   per-minute metric is `rate-limit`; a per-day metric or a spend cap is `window` or `spend-cap`. `RetryInfo` is a hint
   only: Google forum reports show a `1s` delay on a daily limit. A bare "Resource has been exhausted" with no detail
   is suspected `window` with unknown reset.
9. **Claude Code synthetic ending** (any Claude Code session or Agent-tool sub-agent). The last transcript record has
   `isApiErrorMessage` or `model: "<synthetic>"` (`bin/ade_subagent_stalls.py:805-817`). Today one class. Slice 1
   splits it by the record's text: a usage limit with "resets TIME" is `window`; "out of usage credits" or "credit
   balance" is `balance`; "Failed to authenticate", "invalid API key" or "/login" is `auth`; anything else is
   `unknown-error`.
10. **Pi RPC `error` state.** Snapshot `status: "error"` with `lastError` framed as `HTTP NNN {json}` and an optional
    `(stopReason=error, model=...)` suffix (parsed by #1678). Rules 1-8 apply to the JSON. A Pi error without a
    matching envelope is `unknown-error`. "Managed Go credential unavailable" is `auth` and proves nothing about the
    upstream (Carried 73 d).
11. **Auth everywhere.** 401, 403, "API key auth failed", "Failed to authenticate", OAuth refresh failures. Class
    `auth`. It never latches a pool and never moves work to another pool: a re-route would hide a credential problem
    and move data across accounts. It notifies the lead and pings the operator once.

### C. Where each signal is read

1. Paseo snapshot (`paseo agent inspect --json`, or the daemon list used by #1678): `status`, `lastError`, `provider`,
   `model`, `UpdatedAt`, `PendingPermissions`. Primary for Pi and Paseo-run agents.
2. Paseo timeline (`iter_agent_timeline_pages`, `bin/ade_no_report.py:227-251`): the last `error` item. A fallback when
   `lastError` is empty.
3. Claude Code transcript JSONL: the synthetic record. Sub-agents and Claude sessions.
4. Launch receipts: who launched the agent, the slice, the report and the done paths.
5. aiuse and `paseo usage ls --json`: **corroboration only, never the trigger.** The incident shows aiuse can read
   usable while the Console cap blocks every call.

### D. Wait or re-route

1. `spend-cap` and `balance`: re-route now.
2. `window` with a known reset: wait when the reset is within `wait_max_minutes` (default 30 for a worker, 20 for a
   lead), and leave the wait to `ade-net-resume --quota` (Pi) or session-guard (Claude, Codex). Otherwise re-route.
3. `window` with an unknown reset: re-route.
4. `rate-limit`: the provider client and Paseo retry. The recovery pass acts only when the same agent has had three or
   more `rate-limit` errors in 30 minutes and is now `error`. It then treats the agent as `unknown-error`. It never
   latches on a rate limit.

## III. Recovery per role

One scripted pass, `bin/ade-quota-recover` (module `bin/ade_quota_recover.py`), does detection, classification,
latching and worker re-dispatch. It never calls a model. It runs inside `ade-agent-sweep` on macOS and inside the
`ade-progress` timer on Linux (the same place #1678 hooks), so both hosts are covered with no new job.

### A. Worker (dispatched by `bin/ade-worker-run`)

1. **Detect.** A receipt joins an agent whose snapshot is `error`, or `closed` with a classifiable `lastError`, with
   no pending permission, archived false, and a receipt younger than 48 h.
2. **Classify** (II). Stop at `auth` or `unknown-error`: notify only.
3. **Latch** the failed service with its `until` (IV.B). Pi services use #1678's writer; the same file gains non-Pi
   services in slice 2.
4. **Wait or re-route** (II.D). On wait, hand the agent to the wait path and record that it did.
5. **Fence the old worker** before anything else writes:
   - re-read its snapshot (still `error` or `closed`, still no pending card, `UpdatedAt` unchanged);
   - check that no process from it still runs in the worktree (Paseo terminal list for the agent; `bgrun` jobs for the
     cwd);
   - set labels `ade.retired=1`, `ade.retired_to=<successor>` (written after step 7), `ade.recovery=<episode id>`;
   - archive it with `paseo agent archive` (no `--force`). Archiving is reversible with `bin/ade-revive`;
   - write a `superseded` row to the `ade-net-resume` ledger, so a later reset never resumes it (docs/net-resume.md:234).
6. **Preserve work.** Record HEAD, `git status --porcelain`, `git diff --stat` and the commits since the slice base.
   Save `git diff` and the untracked file list to `<state>/episodes/<id>/worktree.patch` (mode 0600). Never stash,
   reset, commit or clean the tree. The successor works in the same tree.
7. **Re-dispatch once.**
   - Plan with `route_agent.py plan --kinds <kind> --exclude-pool <failed service> --lead <lead> --slice <slice> --cwd
     <cwd>`. The plan's gates hold (freshness, floors, acceptance, `dispatch_warnings`). No healthy pool means no
     launch: notify the lead and escalate (IV.G).
   - Launch through `bin/ade-worker-run`, same cwd, same workspace, same report path and done marker. The lead's
     `wait-file` keeps working. The report stub still reads `STATUS: working`, so `ade-worker-run` accepts it.
   - The brief is the original brief (slice 4 stores its path and SHA-256 in the receipt) plus a recovery preamble:
     predecessor id, class and time, HEAD, diff stat, commits since base, the report stub's current text, and a
     bounded transcript tail (the last assistant messages, at most 8 KB, through the existing secret scrub). The
     preamble says: verify the tree first, do not redo committed work, do not repeat outward acts (pushes, PRs,
     messages) without checking that they already happened.
8. **Transfer the claim** to the successor. A new `ade_claims.py recover-transfer --id ID --from-agent DEAD
   --owner-agent NEW --episode ID` records the dead owner's proof (archived, error class) in `history`. It refuses
   when the old owner is live, not archived, or not the claim's owner.
9. **Notify the lead** once: `paseo send --json --no-wait --behavior queue`, with the old and new ids, class, pool
   left and pool chosen, and `Please reply: ack <id> <msg-id>`.
10. **Bound.** One automatic re-dispatch per slice per episode. If the successor also dies on a quota class, the pass
    latches that pool too, does not re-dispatch, and escalates. Never a third launch.

**Never a duplicate writer.** Step 5 runs before step 7. If any part of step 5 fails, the pass stops, logs
`fence-failed` and notifies. Paseo has no atomic inspect-and-archive, so the pass re-reads the snapshot right before
the archive and again before the launch. A live successor of a prior episode for the same slice blocks a new one.

### B. Lead

1. **Before the wall** (the normal case, V). The lead runs `ade-self-session handoff --auto-route` (or
   `--work-profile`) itself. That path already re-routes across providers and refuses a scarce pool.
2. **Dead lead.** A lead in `error` on a quota class cannot run a turn (Carried 82). The scripted pass detects it,
   latches the pool and notifies. It does not run the handoff itself (open decision 2). The **standing watcher**, a
   Paseo agent on a different pool, runs the cross-agent path: `ade-self-session handoff --predecessor <lead>
   --auto-route --checkpoint <rolling checkpoint> --quiesced`. The watcher is the "separate verified observer" that
   docs/self-session.md:1003-1005 asks for.
3. **Changes `ade-self-session` needs** (slice 5):
   - **Rolling checkpoint.** A lead refreshes a checkpoint file at each batch boundary and at each forecast tier
     (V.B) through a new `ade-self-session checkpoint --rolling` (the same checkpoint rules, section A). A
     cross-agent handoff for a dead predecessor may use the newest rolling checkpoint younger than 6 h, plus a
     generated appendix: live workers labelled `ade.lead=<lead>`, their receipts and report states, the lead's open
     PRs, and the Tier 1 pointer. The appendix holds ids and paths only.
   - **First-turn evidence for non-Pi successors.** `--route-kind` and the `verify-turn` adapter support Pi only. Add
     Claude, Codex and Hermes adapters, so a routed successor on any provider proves its first real turn
     (Carried 73 b, e).
   - **Hermes leads.** A Hermes lead hands off to a Hermes successor with a different model (a same-provider
     handoff, allowed today). Hermes' own provider chain (`route_agent.py hermes-chain`, `:6594`) is the first
     line; ADE acts when the Hermes agent itself is in `error`.
   - **Worker custody.** `finish` already rebinds claims (`successor-of`). It must also repoint every live worker's
     `ade.lead` label and `<report>.done` waiter to the successor. The send guard already redirects messages.
4. **When the watcher is dead too**, or no pool passes routing: `hermes-ping` the operator once, naming the lead, the
   class, and `until`.

### C. Standing watcher

1. The watcher must sit on a different pool from the lead it watches. Routing for the watcher excludes the lead's
   pool (decided default).
2. A watcher in quota `error` is detected by the pass and reported to the djbclark-ade LEAD (order 14). The LEAD
   starts a fresh watcher on another pool, registers it with `bin/load-watch watcher set --paseo <id>`, and runs the
   section 3b retirement sequence on the old one.
3. If the LEAD is the dead one, the watcher handles it (B.2). If both are dead, `hermes-ping`.

### D. Agent-tool sub-agent

1. A sub-agent runs on its parent's account. A quota death in a sub-agent means the parent's pool is at the wall too.
2. `ade-subagent-stalls` reports the split class (II.B.9). The pass never re-dispatches a sub-agent: it has no Paseo
   id and no receipt.
3. The parent is told: do not resume the sub-agent; write a rolling checkpoint now; move the sub-agent's work to a
   Paseo worker on another pool (`ade-worker-run`), or self-hand off. The pass marks the parent's pool as at the wall
   for forecasting (V).

## IV. Failsafe properties

### A. Pass mechanics

1. **Scripted.** No recurring model prompt. One pass per run under an advisory lock
   (`<state>/lock`, the `fcntl` pattern of `bin/ade_no_report.py`). A held lock skips the run.
2. **State** in `~/.local/state/djbclark-ade/quota-recovery/` (0700): `episodes/<episode>.json` (0600, atomic replace),
   `audit.jsonl`, `lock`.
3. **Episode key:** `sha256(agent_id, class, sha256(lastError), UpdatedAt)`. One episode, one recovery. A second pass
   reads the episode and continues from its last recorded step. A step that started and was not confirmed is never
   repeated (the `sending` pattern of `bin/ade_no_report.py:52`).
4. **Slice key:** `(lead, slice, report path)`. At most one automatic re-dispatch per slice per 24 h, whatever the
   episodes.
5. **Rate bounds:** at most `max_actions_per_run = 3` and `max_actions_per_hour = 6` launches fleet-wide. A breaker
   opens after two failed recoveries in an hour and holds until the operator or the LEAD clears it.

### B. Latch with expiry

1. The latch file moves to schema 2: `{service: {reason, at, until, rule, episode}}`. `until` is optional.
2. `route_agent` reads it for every service, not only Pi. A v1 file still reads. A malformed file still blocks.
3. A `window` latch expires at `until` plus 5 minutes. A `spend-cap` latch with a parsed date expires at that date.
   `balance` and `spend-cap` without a date need `pi-default --clear-block` (renamed `ade-pool-latch clear` with an
   alias).
4. **Known invisible caps.** Meters cannot see a Console spend limit. `config/ade.toml [quota_recovery.known_caps]`
   lets the operator record one (service, monthly USD, date entered). The forecast treats the pool as capped at
   that spend. Until it is recorded, the first failure is the only signal and costs one launch.
   The forecast (V) reads the same table.

### C. Routing

Fail closed. A re-route uses `route_agent plan` with all its gates. Stale, unknown or approval-required pools never
qualify (Carried 68). A pin never relabels stale headroom as fresh (Carried 73 a). Cross-family moves for judgment,
frontier or security kinds follow open decision 4 and Carried 156.

### D. Never discard paid work

The pass never deletes a worktree, a branch, a report or a transcript. It never kills a running agent. It archives
only an agent in `error` or `closed`. The archive is reversible. The worktree patch is a copy, not a move.

### E. Preserve identity

Worktree, claims (transferred, not released), `ade.lead` and chain labels, report and done paths, and the workspace
stay the same. The successor's title is the old title with a `(recovered)` suffix
(docs/workspace-layout.md applies).

### F. Audit log

`audit.jsonl`, one line per decision, 0600, rotated at 1 MiB: `ts`, `host`, `pass_id`, `episode`, `agent`, `role`,
`provider`, `model`, `service`, `class`, `confidence`, `rule`, `error_sha256`, `action`, `outcome`, `successor`,
`attempt`, `latch_until`. No raw error text, no brief text, no prompt text.

### G. Notify and escalate

1. The owning lead gets one queued message per episode and an ack request (AGENTS.md order 10).
2. The operator gets one `hermes-ping` per episode only when: no healthy pool exists, the class is `auth`, the breaker
   opens, the lead and the watcher are both dead, or a fence fails.

### H. Kill switch

`config/ade.toml`:

```toml
[quota_recovery]
mode = "observe"          # off | observe | latch | act
roles = ["worker"]        # roles allowed to act; "lead" needs slice 5
wait_max_minutes_worker = 30
wait_max_minutes_lead = 20
max_actions_per_run = 3
max_actions_per_hour = 6
```

`off` stops everything. `observe` classifies and logs. `latch` also writes latches. `act` also fences and
re-dispatches. A file `<state>/STOP` overrides the config to `off` for an emergency without a commit.

### I. The lead is the one out of quota

The pass does not need the lead: it runs from the host scheduler. It latches and notifies the watcher (III.B.2). A
worker that finishes while its lead is dead keeps its `.done` and report. The successor lead reads them on takeover.
Workers of a dead lead are not re-dispatched by the pass unless they died themselves.

## V. In time: before the wall

### A. Forecast per pool

1. A new read-only `bin/ade_quota_forecast.py` extends `bin/quota_signals.py`. It adds burn rate from aiuse history:
   percentage points per hour over the worst window, from at least three samples in 3 h, the method of
   `agent_stats.burn()` (`~/ops/site-public-djbclark/bin/agent_stats.py:450`) applied to every routable pool.
2. Per pool it outputs `remaining`, `burn_per_hour`, `hours_to_empty`, `hours_to_reset` and the binding window.
3. A pool **hits the wall** when `hours_to_empty < hours_to_reset`. Unknown or stale readings produce no preemptive
   act: only the reactive path (III) runs.
4. Known invisible caps (IV.B.4) count as a window that resets on the first of the month.

### B. Thresholds per role

1. **Lead.** Measure the handoff cost: median wall time from `handoff` to `finish` in the self-session records
   (`H`, seeded at 15 minutes until measured). Tier 1 at `hours_to_empty <= 4 H` or `remaining <= conserve`
   (docs/quota-advisory.md: floor x 3): write a rolling checkpoint and stop starting new long work on this pool.
   Tier 2 at `hours_to_empty <= 2 H` or `remaining <= critical` (floor x 1): self-hand off with `--auto-route`.
   The lead's own context tier (`context_size_nudge`) and the quota tier feed one decision,
   `ade-self-session lifecycle`, so a lead never hands off twice for two reasons.
2. **Worker.** Tier 1: the lead tells it once to commit work in progress to its own branch and update its report.
   A running worker is not moved preemptively. New dispatches already avoid the pool through the router floors.
3. **Delivery.** The forecast runs inside the same pass. A tier crossing is one queued message to the lead with the
   numbers, once per depletion episode (the rule of docs/net-resume.md:118-127).

### C. No thrash

1. A successor pool must have `hours_to_empty >= 4 H` by the same forecast, or the handoff is not made.
2. A lead does not hand off for quota twice within 60 minutes unless it died.
3. Hysteresis: a pool cleared for a tier stays cleared until it falls `restore_margin` (10 points) below the line
   again (`config/ade.toml [routing.adjust]`).
4. One request per depletion episode. A changed reset string alone never re-arms (docs/net-resume.md:125-127).
5. A latch that expires lets the pool back only through the normal routing gates and a fresh reading.

### D. Testing

1. Fake clock and aiuse time-series fixtures: steady burn, burst burn (the clinepass case of Carried 159, 0 to 87 % in
   21 minutes), stale readings, an invisible cap.
2. Assert tier crossings, single delivery per episode, no act on stale data, and no handoff onto a pool that the
   forecast says will also hit the wall.

## VI. Build plan

Every slice ships behind `mode` (IV.H), uses fake Paseo and fake provider errors only, and never touches a live pool.

| Slice | What | Files | Tests | Acceptance evidence | Needs |
|---|---|---|---|---|---|
| 1 Classifier | one provider-agnostic table (II.B), reset-date parsing, confidence, rule ids; `ade_subagent_stalls` splits `api-error-quota` into `api-quota`, `api-auth`, `api-unknown` | new `bin/ade_quota_classify.py`; `bin/pi_defaults.py` (calls it); `bin/ade_subagent_stalls.py` | fixture per signature in II.B, including the issue #1677 string, a bare 429, an auth 401, a Codex "try again later", a Gemini per-minute vs per-day `QuotaFailure` | all fixtures green; #1678's tests unchanged | **#1678 merged** |
| 2 Latch v2 | `until`, `rule`, `episode`; all services; expiry; `known_caps` | `bin/pi_defaults.py`, `bin/route_agent.py`, `config/ade.toml`, `docs/pi-defaults.md` | v1 file still reads; malformed blocks all; expiry by fake clock; non-Pi service skipped by `plan` | `route_agent.py plan` JSON names the latched pool under `skipped` | **#1678**, slice 1 |
| 3 Observe pass | lock, episodes, audit, kill switch, lead notice; hooked into `ade-agent-sweep` and the Linux `ade-progress` timer | new `bin/ade-quota-recover`, `bin/ade_quota_recover.py`; `bin/ade-agent-sweep`; `bin/ade-progress` | two passes, one notice; lock contention; `STOP` file; audit has no raw text | one week of `observe` logs on vps-hub and mac | slices 1, 2 |
| 4 Worker re-dispatch | brief in receipt; fence; worktree patch; `recover-transfer`; net-resume `superseded`; `ade-worker-run` with preamble; bounds | `bin/ade-worker-run`, `bin/ade_no_report.py`, `bin/ade_claims.py`, `bin/ade-net-resume`, `bin/ade_quota_recover.py` | fake daemon: error then fence then launch; fence failure stops; second death escalates; live process blocks; no healthy pool escalates | one operator-approved canary on a throwaway slice with an injected 402 | slice 3 |
| 5 Lead and watcher | rolling checkpoint; non-Pi first-turn adapters; dead-predecessor handoff by the watcher; worker repoint; watcher pool diversity | `bin/ade_self_session.py`, `docs/self-session.md`, `skills/watch/SKILL.md`, `bin/load-watch` | fake runner: dead Claude lead to Codex successor with first-turn proof; Hermes to Hermes; both dead pings | canary on a scratch lead chain | slice 3, decision 2 |
| 6 In-time forecast | burn rate, tiers, lifecycle trigger, worker checkpoint notice, no-thrash rules | new `bin/ade_quota_forecast.py`; `bin/quota_signals.py`; `bin/ade_quota_recover.py`; `bin/ade_self_session.py` | V.D fixtures | forecast lines in the pass log match aiuse within one sample for a week | slice 3 |

Slices 1 and 2 depend on #1678. Slices 5 and 6 can run in parallel after slice 3.

## VII. Open decisions for the operator

1. **May the pass fence and re-dispatch a dead worker with no lead ack?** Recommended: yes, for workers, once slice 4
   has its canary. The lead is told and can stop it with `mode`. This is what Carried 70 asked for.
2. **Who recovers a dead lead?** Recommended: the standing watcher agent runs the cross-agent handoff. The scheduled
   pass only detects. The alternative, a service identity for the script, adds an actor with no session to audit.
3. **Wait or re-route for a short window?** Recommended: wait when the reset is within 30 minutes for a worker and
   20 for a lead; re-route otherwise. `spend-cap` and `balance` always re-route.
4. **Cross-family re-route for judgment, frontier and security slices?** Recommended: allowed only to a pool at the
   kind's quality floor (docs/model-routing.md), in the order Carried 156 sets. Otherwise queue and notify. Never a
   pool below the floor.

## VIII. Sources

Prior art / docs checked: WebSearch (built-in Google not available in this runtime; Firecrawl down per memory,
2026-12-19) for the Anthropic spend-limit error (platform.claude.com/docs/en/api/errors: 400 `invalid_request_error`
"You have reached your specified API usage limits", Claude Code workspace may return 429; tier cap 429
`enforced_spend_limit_reached`), Codex "You've hit your usage limit" (community.openai.com reports, with "try again
later" and timestamped variants, and false positives against `/status`), Gemini 429 `RESOURCE_EXHAUSTED` and
`RetryInfo` (ai.google.dev troubleshooting, discuss.ai.google.dev reports of misleading `retryDelay`), and LiteLLM
router cooldowns and fallbacks (docs.litellm.ai reliability: per-deployment cooldown, `allowed_fails_policy` per
error type). Local: the files cited above, PR #1678 diff, issue #1677 (author `djbclark`), and a live
`session_guard_status` read on vps-hub.
