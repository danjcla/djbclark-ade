---
name: tell-chief-of-staff
description: Pointer (2026-11-06) for messaging the operator's cloud Grok Bot "Chief of Staff" ("tell grok", "tell Chief of Staff", "hand this to grokbot") and for its ask_claude callback; the sender and its setup live outside this repository.
---

What it was: this skill's instructions for POSTing `{"from":"claude-code","message":...}` to the Chief of Staff webhook and for the read-only `ask_claude` MCP callback (`~/.local/libexec/claude-mcp-bridge/claude_mcp.py`); reduced to a pointer in slim-down E6 (2026-11-06; the full text is in git history).
Where the code went: the sender is Hermes's `~/.hermes/skills/agent-tooling/tell-chief-of-staff/scripts/tell_chief_of_staff.py` (its `setup.sh` stores the Keychain items); the Grok-bot channel code is re-homed to the peer-link repository (`frdminc/peer-link`, ruling E9j).
What to run instead: `~/.hermes/skills/agent-tooling/tell-chief-of-staff/scripts/tell_chief_of_staff.py --from claude-code "self-contained message"` (or `-` for stdin); it prints `sent (HTTP nnn)` and is fire-and-forget; send only what the operator asked to share, never secrets.

## Email escalation

Any agent can escalate an outstanding issue after reviewing the original
source, confirming it still needs operator attention and checking whether it
was already escalated. Coordinate with the incident owner when several agents
are investigating. For overdue peer ACKs, reconcile the original receipt and
follow the [standing watcher policy](../../docs/messaging-architecture.md)
at the 30-minute threshold.

### Private configuration

Link `~/.config/djbclark-ade/chief-of-staff.toml` to the TOML file in the
private site checkout on each participating host. Run the commands below
from an ADE checkout. Run
`bin/ade-chief-of-staff check` to validate it without printing any values.
Use the [synthetic example](../../config/chief-of-staff.example.toml) for field
names. Keep credentials in the existing credential store. If the check fails
or Gmail is unavailable, use the existing operator alert path. A sender
outside the configured allowlist needs to be added by the operator.

The `mail` table defines three direct routes, two address templates with one
`{assistant}` placeholder each, and the sender allowlist. The `assistants`
table maps routing slugs to responsibilities. The `delivery` table records
the receiving service's brief cutoff, time zone, urgent follow-up delay and
channels, and email reply policy. Those actions run at the receiving service.
Agents contact it by email.

### Gmail workflow

1. Reopen the original alert and look for a current operator action, an
   acknowledgment, or a resolution. Stop if the alert is resolved, handled,
   or already escalated. For the incident key, use its stable canonical URL or
   durable namespaced ID. Reuse the same key across agents and routes.
2. Run `bin/ade-chief-of-staff reference INCIDENT`. Search the connected Gmail
   mailbox for `in:sent subject:REFERENCE`. Check the incident record for a
   receipt or uncertain prior submission as well. If Gmail finds the reference,
   or the search fails or is inconclusive, hold the send and reconcile first.
3. List Gmail sending identities. Pass the JSON object containing `send_as`
   to the helper's stdin with no credentials. Run
   `bin/ade-chief-of-staff prepare INCIDENT ROUTE --source-open yes --sent-status clear`
   and optionally add `--assistant SLUG`. Use `directory` to look up slugs
   privately. Use `general` for current actionable items, `briefs` for items
   that can wait, and `urgent` only if the operator needs to act now. A brief
   supplies its routing suggestion in the body. The helper selects an accepted
   Gmail identity that is also on the private allowlist.
4. Send one plain-text email with the connected Gmail tool using the prepared
   `to` and `from_address`. Put the reference in a specific subject and
   include the agent name, source link, impact, deadline and time zone when
   applicable, suggested assistant, and requested action. Keep sensitive
   material out of the message. Record the Gmail message ID alongside the
   incident key in the private incident record. It proves Gmail accepted the
   submission. If the send result is uncertain, record that state and search
   Sent again before considering a retry. A single empty search after a timeout
   can be an indexing delay. Hold the retry until the prior attempt is reconciled.
