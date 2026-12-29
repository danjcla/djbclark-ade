# ade-codex-plan — automatic Codex Plan Mode for `/loose` and `/steps`

Paseo plugin (client + server) that puts Codex agents into Plan Mode (`plan_mode: true`) before `/loose` and `/steps` start so Codex's `request_user_input` picklist cards work, then toggles `plan_mode` back off once questions are complete and Codex is ready to begin implementation.

## How it works

1. **Enter Plan Mode before the turn starts:**
   - **UI composer (`index.client.ts`):** registers `/loose` and `/steps` via `client.addSlashCommand`. On Codex agents not already in `plan_mode`, calls `setOptions({ plan_mode: true })`, marks `ade-codex-plan.active` in agent metadata (and `ade-codex-plan.pendingTurn` when queued behind an active turn), and forwards the slash command. Non-Codex agents pass through untouched.
   - **Daemon-wide (`index.server.ts`, `agent.prompt.before`):** when the host Paseo daemon supports `agent.prompt.before`, intercepts `/loose` and `/steps` across UI (including attachments), CLI `paseo send`, `ade-tell-all-local`, MCP `send_agent_prompt`, and peer sends. Degrades cleanly on Paseo builds without `agent.prompt.before`.
2. **Exit Plan Mode when questions are complete:**
   - **Explicit handoff (`ade_codex_exit_plan_mode` tool):** injected on interactive Codex opens (`agent.open.before`; strict-host safe, `tools` only). Refuses unless `ade-codex-plan.active` is set (never exiting manual Plan Mode), `pendingTurn` is cleared, and no pending decision reminders or `question` or `plan` permissions remain. When Codex finishes `/steps` questions and is ready to implement, calling `ade_codex_exit_plan_mode` defers exit to the turn-end check. This leaves Plan Mode on while the provider publishes any approval it has buffered. It never sends an implementation prompt. Use the native Implement action or give an explicit instruction in chat. Older callers may still pass `resume_implementation` and `summary`. The plugin ignores both and discards old continuation requests.
   - **Turn-end check (`agent.turn.after`):** if the plugin auto-enabled `plan_mode` (never touching manually toggled Plan Mode) and a turn completes with no unresolved plan reminders or pending `question` or `plan` permissions, `plan_mode` is toggled back off automatically.

## Recover a pending plan

On a host with this plugin enabled, choose **Review pending plan** below the chat. The footer survives a return to Default, reconnect and reload. Use the original Paseo card when available. If the card disappeared, read the recovered plan and give your explicit answer in chat. Choose **Already decided in chat** to close the reminder, or **Dismiss this reminder** to set it aside. Neither control sends a prompt, grants permission or starts implementation. An open native permission must be answered in Paseo first.

The server records each Codex plan request ID in durable per-agent metadata, with a separate decision key so out-of-order hooks cannot reopen a decision. A selected Implement, Implement and resume, or Dismiss action settles that request. A new prompt, automatic denial, cancellation or mode change does not. Free-form chat is never parsed as consent. The client fetches the matching text from the same agent's canonical timeline only when expanded. If history is unavailable retry or dismiss the reminder without loading its text. Metadata contains no copy of the proposed plan.

The native permission hook is the primary signal. As a fallback the turn-end hook checks up to eight whole turns of canonical history for the exact completed Codex turn, including a standalone `<proposed_plan>` message. If the provider emits neither a card nor a timeline row, there is no proposal for the plugin to record. It cannot reconstruct missing history or identify a text-only proposal without a turn ID. It does not backfill old sessions. Native card persistence and permission handling belong to Paseo. Hosts without chat footer support need a current client for recovery.

## Install & test

```sh
node --test plugins/ade-codex-plan/client/commands.test.mjs plugins/ade-codex-plan/server/*.test.mjs
paseo plugin install /Users/djbclark/src/djbclark-ade/plugins/ade-codex-plan
```
