# Cross-harness messaging — reach an agent on another harness

The verified two-way paths between a Paseo agent (Pi included) and a local
agent running in herdr (Pi, Claude Code, Codex, or any non-Paseo terminal).
There is no common message bus across Paseo, herdr, Hermes, Grok Bot and cloud
agents today (Carried 112); this page documents the channels that work, so
neither side reaches for a broken one.

## Preferred two-way path for Herdr agents (`herdr-harness` / `paseo4herdr`, 2026-11-29)

When Paseo's `herdr-harness` (`paseo4herdr`) plugin is enabled (`herdr-pi` for Pi
agents with the `paseo4herdr-pi-input.ts` companion; `herdr-generic` for other
detected agents), any live Herdr agent tab can be bound **idempotently** to a
real Paseo agent ID (no new process is started, and Pi prompts go over the
companion's private `/tmp/pi-input-<pid>/sock` rather than terminal keystrokes):

```sh
# From Paseo (or any shell): bind or reuse the Paseo agent ID for a Herdr tab/pane
AIUSE_ID=$(xmsg herdr-bind --tab aiuse-src)
paseo send --json --no-wait "$AIUSE_ID" --prompt "hello… Please reply: ack $PASEO_AGENT_ID"

# From inside a Herdr tab (Pi, Claude, Codex): bind/reuse own pane, stamp PASEO_AGENT_ID,
# and deliver a verified kind="agent-message" with a direct Paseo reply ID
xmsg to-paseo --from-herdr <paseo-agent-id> 'message…'
```

- `xmsg herdr-bind` accepts `--tab <label>`, `--pane <pane_id>`, `--terminal <terminal_id>`,
  or `--self` (default when `HERDR_ENV=1` and `HERDR_PANE_ID` are set). It refuses plain
  shell panes (never enables `allowShell`) and reuses an existing live binding labeled
  `ade.herdr-terminal=<terminal_id>` instead of creating duplicates.
- Because `xmsg to-paseo --from-herdr` stamps `PASEO_AGENT_ID=<bound-id>` on the `paseo send`
  subprocess, the message arrives at the Paseo target as a verified `kind="agent-message"`
  with `source-agent-id="<bound-id>"` instead of an anonymous `kind="user-message"` (and
  defaults to `steer` rather than `interrupt`).
- **Pi reload/restart note:** If a Pi agent runs `/reload`, `/new`, or restarts, its old
  `herdr-pi` binding becomes read-only (while still appearing non-closed in Paseo); archive the
  old chat (`paseo archive <old-id>`) and re-run `xmsg herdr-bind` (or pass `--fresh`) to
  establish the fresh binding for the new session.

## Fallback path without `herdr-harness` (local Claude Code scratchpad)

Two rules make the file-based fallback work:

1. **The reply path is always explicit in the message, never guessed.** A local
   Claude Code session names the exact file it is watching (its scratchpad);
   `bin/xmsg` appends it to the text as `Reply via: xmsg ack <path> …`.
2. **An ack file is written only by its receiver, never by the sender's own
   status** (adversary review of #847: a `queued` line in the ack file read as a
   delivery proof). The sender's send status goes to `<path>.status`, a file no
   watcher waits on.

A session outside Paseo keeps **two working reply routes**: `SendMessage` (its
name from `ListAgents`) and the atomic reply file. `xmsg to-paseo` from a
sender with no `PASEO_AGENT_ID` therefore refuses unless both `--reply-name` and
`--reply-file` are given.

## To a Paseo agent (from any shell, herdr pane included)

```
xmsg to-paseo --reply-file /path/to/fresh-reply.md --reply-name <my SendMessage name> <agent-id> 'message…'
```

(or plain `paseo send --json --no-wait <agent-id> --prompt 'message…'` from a
Paseo agent, asking for `ack <your id>`.)

- The id is positional (or a unique shortId prefix, never a title); xmsg puts
  `--` before it.
- Delivery is **accepted**, not proven: an agent-to-agent send reports no later
  delivery, so only the peer's ack proves it. xmsg exits **0** when paseo
  reports `sent`/`completed` (delivered), **5** when `queued` (accepted: wait
  for the ack), **1** on a failed send, **2** on bad usage, **3** when the
  reply path already exists (use a fresh path: a stale ack must not pass for a
  new one). `paseo send`'s own exit code is never read as delivery.
- xmsg never writes the reply path. It writes `<path>.status`
  (`xmsg-status: queued`); the ack arrives at `<path>` from the peer.
- **Practical note (2026-11-25):** a Herdr / non-Paseo Claude session messaging
  a Paseo lead must send via `bin/xmsg to-paseo` with both `--reply-file <path>`
  and `--reply-name <name>` (matching the invocation above; `bin/xmsg` refuses a
  sender with no `PASEO_AGENT_ID` unless both are supplied, not bare `paseo send`
  without a reply path) so the Paseo lead can reply atomically via
  `bin/xmsg ack <path> …` instead of falling back to the operator's clipboard
  (`clip`).

## To a local Claude Code session (from a Paseo/Pi agent)

A Paseo agent has no `SendMessage`/`ListAgents` tool for a local Claude
session. The working channel is the session's own file, which it names in its
message (e.g. `/private/tmp/claude-502/.../scratchpad/lead-reply.md`). The
receiver writes it:

```
xmsg ack /private/tmp/claude-502/.../scratchpad/lead-reply.md 'ack <session-id> …'
```

(`xmsg to-claude` is the same write for a longer message.) The write goes to a
temp file beside the target (fsynced), then a hard link that fails if the name
exists, so the watcher never reads a half-written file and an earlier ack is
never silently replaced (`--replace` overrides, exit 3 otherwise). The file's
first line must start with the ack.

Do NOT guess the path. The `~/.local/state/agent-reports/<id>/inbox/` layout
was a mistake that cost two failed exchanges on 2026-11-21: different sessions
poll different scratchpads. Always use the path the other side names.

## Typing into a herdr pane is not messaging

Do not type into a terminal agent's pane as a message: `herdr agent prompt`,
`send-keys` and `pane run` show up as operator keystrokes, prove no delivery,
and `pane run` has no blocked-dialog check (its text answers a permission
card). Use SendMessage or the reply file above. Typing is for a pane the
operator names; answering an approval card stays the operator's call.

## Falling back

- Urgent relay to a human: `hermes-ping "<repo>: <one line>"`.
- An untested relay (Claude-provider Paseo agent running `SendMessage` to a
  named listing) exists but is not verified — try once, tell the operator the
  result.

## Do not use

- `paseo send` from a Paseo agent to an unbound local session (no such target id until bound via `xmsg herdr-bind` with `herdr-harness`).
- Bare `paseo send` from inside a Herdr tab with `PASEO_AGENT_ID` unset (arrives as an anonymous `user-message` with no reply address; use `xmsg to-paseo --from-herdr` or `xmsg to-paseo --reply-file … --reply-name …`).
- `claude -p --session-id <id>` to reach a live session: it errors "already in use".
- The deleted `ln` session-finder relay shim: gone 2026-11-14.

## Paseo agents on registered hosts

Run `ade-send-registered` from any project. The ADE installer links the command with
`ade-install apply --id ade-send-registered --yes`. The full checkout path works before
the link is installed.

For an **enrolled coordination lead**, use the role-addressed durable ADE send
(`--role ROLE_ID`) when the role is known, or the registered UUID resolver
(`ade-send-registered <uuid> --prompt ...`) when the recipient UUID is verified
enrolled, so ordinary peer-to-lead messages go to the durable JetStream inbox
(`ade.v1.peer_message.*`) independent of whether the lead's Paseo session is live,
hung, archived, missing, or mid-handoff (`docs/nats-coordination.md`).
**Durability prerequisites:** JetStream durability applies **only** when the
destination role is enrolled and the send returns broker acceptance
(`status: "broker-accepted"`, `accepted: true`, exit 5). Pass an explicit
caller-owned `--msg-id` for idempotent retries; when omitted, `ade_coord.py`
persists the generated metadata-only send intent before publish and surfaces
`role_id`/`message_id` on failure so ambiguous outcomes remain reconcilable.
Broker acceptance never implies handling (`handled: true` requires explicit ack
under current active role ownership).

```sh
# Explicit role-addressed durable send (exit 5 = broker-accepted, handled=false)
~/src/djbclark-ade/bin/ade-send-registered --role lead_project \
    --msg-id "$stable_id" --subject "PR ready" --prompt 'Message for the repo lead'

# Sender checks durable handled status (exit 0 = handled, exit 1 = accepted/unhandled or absent)
~/src/djbclark-ade/bin/ade-send-registered --role lead_project --check-ack "$stable_id"

# Current active role owner explicitly marks the message handled (or uses `bin/ade-coord peer-message pull|ack`)
~/src/djbclark-ade/bin/ade-send-registered --role lead_project --ack "$stable_id"
```

When addressed by a positional **recipient UUID** on an enrolled host, `ade-send-registered`
routes `--prompt`/`--prompt-file` through the durable role inbox whenever authenticated role
routing resolves from the enrolled config/registry or a completed local handoff predecessor
(failing closed if the broker is unavailable, rather than silently downgrading to volatile
Paseo delivery). Plain native Paseo (`paseo send --json --no-wait --behavior queue` or
`ade-send-registered --legacy-paseo`) remains the transport for **unenrolled peers** and
**intentional control operations**, keeping the low-level native CLI and its existing
consumers compatible (along with positional UUIDs for unenrolled peers, legacy `--ack`, and
legacy `--check-ack --peer-server`).

For unenrolled peers or `--legacy-paseo`, use the full recipient UUID. `ade-send-registered`
searches the calling daemon and its enabled registered hosts, resolves a verified successor,
and queues through the local daemon's authenticated host route. A broker-enrolled recipient
under `--legacy-paseo` routes to its broker owner. A legacy handoff needs matching retirement and
successor labels. A legacy transfer needs an archived source and exact
transfer provenance at the destination. A runtime in `closed` state with
no archive or retirement marker is still addressable.

```sh
~/src/djbclark-ade/bin/ade-lead-of get my-repo --json
~/src/djbclark-ade/bin/ade-send-registered "$recipient_id" --prompt 'Message for the repo lead'
```

The send prints `agent_id`, `server_id`, and `message_id`. Exit 5 means
Paseo accepted the prompt. After the recipient replies, check delivery from
the original sender's turn with the effective agent and server IDs from
the receipt. The check reads the latest 200 timeline entries and requires
an agent message whose sender id and server id match the peer and the
matching acknowledgement line. The sender fields are stamped by the sending
client, not verified by the daemon, so the ack proves routing, not identity;
peers on registered hosts are trusted as the operator (`docs/peer-trust.md`).
Successor labels (`ade.retired_to`, `ade.transferred_from`) are likewise
self-asserted on any registered host. The recipient-side lead ack also wakes a
`closed` (not archived) worker, which is a paid turn, by design.

```sh
# Recipient
~/src/djbclark-ade/bin/ade-send-registered "$sender_id" --ack "$message_id"

# Original sender, after giving Paseo a chance to deliver the reply
~/src/djbclark-ade/bin/ade-send-registered "$effective_agent_id" \
    --check-ack "$message_id" --peer-server "$effective_server_id"
```

For legacy completion reports, pass `--registered-hosts --msg-id ID` to
`completion-notice --send`. The recipient can use
`completion-notice --lead-ack --registered-hosts --worker UUID --msg-id ID`.
Pass `--done PATH` if the done file is shared and the disk receipt is useful.
When `<done>.remote.json` is present, the lead uses its recorded host route
and mirrors the disk acknowledgement back to the worker.
Broker-enrolled completion notices continue to use durable broker receipts.
Use the same acknowledgement check for a routed legacy completion message.
