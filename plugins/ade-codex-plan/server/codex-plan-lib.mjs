import { decision, explicitChoice, knownPlan, pendingPlans, proposal, completedTurn, turnProposals } from "../shared/decisions.mjs";
import {
  CODEX_PROVIDER,
  EXIT_PLAN_TOOL_NAME,
  META_ACTIVE,
  META_COMMAND,
  META_CONTINUE,
  META_CONTINUE_SUMMARY,
  META_PENDING_TURN,
  isPlanModeEnabled,
  parsePlanSlashCommand,
} from "../shared/codex-plan-contract.mjs";

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasPendingQuestionOrPlan(agent) {
  const pending = agent?.pendingPermissions;
  if (!Array.isArray(pending) || pending.length === 0) return false;
  return pending.some(
    (req) => req && typeof req === "object" && (req.kind === "question" || req.kind === "plan"),
  );
}

async function safeSetMetadata(handle, patch) {
  if (typeof handle?.setMetadata !== "function") return false;
  try {
    await handle.setMetadata(patch);
    return true;
  } catch {
    return false;
  }
}

/**
 * Create the server-side tool execution handler for `ade_codex_exit_plan_mode`.
 */
export function createExitPlanModeExecutor(state) {
  return async function executeExitPlanMode(_input, { agent, paseo }) {
    const agentId = agent?.id;
    if (!agentId) {
      return { isError: true, text: "Missing agent id." };
    }
    if (agent.provider !== CODEX_PROVIDER) {
      return {
        text: `Agent provider is ${agent.provider}; Codex plan_mode toggle is not applicable.`,
        structuredContent: { changed: false, provider: agent.provider },
      };
    }

    const handle = paseo.agents.ref(agentId);

    const refreshed = (await handle.refresh?.().catch(() => null))?.agent ?? null;
    const meta = isPlainObject(refreshed?.metadata) ? refreshed.metadata : {};
    const pluginOwned = state.active.has(agentId) || meta[META_ACTIVE] === true;
    if (!pluginOwned) {
      return {
        isError: true,
        text: "Refused: Plan Mode was not enabled by ade-codex-plan for /loose or /steps; manual Plan Mode is never exited by this tool.",
        structuredContent: { changed: false, reason: "not_plugin_owned" },
      };
    }
    if (meta[META_PENDING_TURN] === true) {
      return {
        isError: true,
        text: "Refused: the queued /loose or /steps turn has not started yet.",
        structuredContent: { changed: false, reason: "pending_turn" },
      };
    }
    if (refreshed?.id !== agentId || pendingPlans(meta).length || hasPendingQuestionOrPlan(refreshed)) {
      return {
        isError: true,
        text: "Refused: pending question or plan approval cards must be resolved before exiting Plan Mode.",
        structuredContent: { changed: false, reason: "pending_question_or_plan" },
      };
    }

    // Paseo publishes the native approval just before turn_completed.
    // Changing the live option here could discard its private plan result.
    // Keep ownership intact for the guarded agent.turn.after hook below.
    return {
      text: "Exit deferred until the turn ends and all decisions are resolved. No turn will be started. Wait for explicit approval before implementing.",
      structuredContent: { changed: false, deferred: true, resume_implementation: false },
    };
  };
}

/**
 * Register server hooks for `ade-codex-plan`:
 * 1. `agent.open.before`: attach `ade_codex_exit_plan_mode` tool and short Codex guidance.
 * 2. `agent.prompt.before` (when supported by the Paseo daemon): enable `plan_mode: true`
 *    on `/loose` and `/steps` prompts for Codex across UI, CLI, MCP, and peer sends.
 * 3. Track explicit plan decisions and restore plugin-owned mode at turn end.
 */
export function registerAdeCodexPlanServer(server, deps = {}) {
  const log = deps.log ?? ((line) => console.error(line));
  const exitPlanTool = deps.exitPlanTool ?? null;
  const state = deps.state ?? {
    active: new Set(),
  };

  const cleanups = [];

  // 1. Attach exit-plan tool on interactive Codex opens (strict-host safe: tools only, no appendSystemPrompt).
  cleanups.push(
    server.addHook("agent.open.before", async ({ request }) => {
      if (request?.provider !== CODEX_PROVIDER || request?.purpose !== "interactive") {
        return;
      }
      if (!exitPlanTool) return;
      const existingTools = Array.isArray(request.tools) ? request.tools : [];
      if (existingTools.some((t) => t?.name === EXIT_PLAN_TOOL_NAME)) {
        return;
      }

      return {
        ...request,
        tools: [...existingTools, exitPlanTool],
      };
    }),
  );

  // 2. Register blocking `agent.prompt.before` when the host daemon supports it.
  try {
    cleanups.push(
      server.addHook("agent.prompt.before", async ({ request }, { paseo }) => {
        if (request?.provider !== CODEX_PROVIDER) return;
        const parsed = parsePlanSlashCommand(request.prompt);
        if (!parsed) return;

        const handle = paseo?.agents?.ref?.(request.agentId);
        let snap = null;
        if (handle && typeof handle.refresh === "function") {
          snap = (await handle.refresh().catch(() => null))?.agent ?? null;
        }
        // A soft steer and an idle queue dispatch can both say "steer".
        // Paseo projects a queued follow-up as running even after the active
        // turn has ended. Only arm Plan Mode when a new turn can negotiate it.
        const queuedFollowUp = snap?.activeTurn === null && snap.nextTurnPending === true;
        if (request.activeTurnBehavior === "steer" && snap?.status !== "idle" && !queuedFollowUp) {
          return;
        }

        const alreadyPlan =
          request.options?.plan_mode === true || isPlanModeEnabled(snap);
        if (alreadyPlan) return;

        state.active.add(request.agentId);
        if (handle) {
          await safeSetMetadata(handle, {
            [META_ACTIVE]: true,
            [META_COMMAND]: parsed.name,
            [META_PENDING_TURN]: null,
            [META_CONTINUE]: null,
            [META_CONTINUE_SUMMARY]: null,
          });
        }

        return {
          ...request,
          options: {
            ...(isPlainObject(request.options) ? request.options : {}),
            plan_mode: true,
          },
        };
      }),
    );
  } catch (err) {
    // Stock Paseo daemons without `agent.prompt.before` rely on index.client.ts slash commands.
    log(`ade-codex-plan: agent.prompt.before unavailable (${err?.message ?? err}); using client slash commands only`);
  }

  // Permission hooks are notifications. Never answer a permission here.
  // An automatic denial on prompt submission has no selected action.
  cleanups.push(
    server.addHook("agent.permission.before", async ({ agent, request }, { paseo }) => {
      if (agent?.provider !== CODEX_PROVIDER || request?.kind !== "plan" ||
          request.name !== "CodexPlanApproval" || !request.id) return;
      await paseo.agents.ref(agent.id).setMetadata(proposal(request.id));
    }),
    server.addHook("agent.permission.after", async ({ agent, requestId, resolution }, { paseo }) => {
      if (agent?.provider !== CODEX_PROVIDER || !requestId?.startsWith("permission-")) return;
      const choice = explicitChoice(resolution);
      if (choice) await paseo.agents.ref(agent.id).setMetadata(decision(requestId, choice));
    }),
  );

  // Never send an implementation prompt. Only native user actions or a new message can start work.
  cleanups.push(
    server.addHook("agent.turn.after", async (event, { paseo }) => {
      const agent = event?.agent;
      if (!agent || agent.provider !== CODEX_PROVIDER || agent.background) return;
      const agentId = agent.id;
      if (!agentId) return;

      const handle = paseo?.agents?.ref?.(agentId);
      if (!handle) return;

      const refreshed = (await handle.refresh?.().catch(() => null))?.agent ?? null;
      const meta = isPlainObject(refreshed?.metadata) ? refreshed.metadata : {};

      // Retire one-shot requests left by older builds. An exit tool call
      // does not establish consent, even with no visible permission card.
      if (meta[META_CONTINUE] || meta[META_CONTINUE_SUMMARY]) {
        await safeSetMetadata(handle, { [META_CONTINUE]: null, [META_CONTINUE_SUMMARY]: null });
      }

      let inconclusive = !refreshed;
      const observed = {};
      if (event.outcome?.kind === "completed") {
        try {
          const entries = await completedTurn(handle, agentId, event.turnId);
          if (!entries) inconclusive = true;
          const ids = turnProposals(entries ?? [], event.turnId);
          if (ids.length) {
            // Decisions may arrive during pagination. Only store reminders
            // still absent after the read, without rewriting settled keys.
            const current = (await handle.refresh()).agent;
            if (current?.id !== agentId) return;
            const patch = {};
            for (const id of ids) {
              const ref = proposal(id);
              Object.assign(observed, ref);
              if (!knownPlan(current.metadata, id)) {
                Object.assign(patch, ref);
              }
            }
            if (Object.keys(patch).length) await handle.setMetadata(patch);
          }
        } catch {
          inconclusive = true;
          log("ade-codex-plan: could not verify the completed turn, suppressing automatic mode changes");
        }
      }

      const pluginOwned = state.active.has(agentId) || meta[META_ACTIVE] === true;
      if (!pluginOwned) return;

      // If /loose or /steps was queued behind an already-running turn, this turn.after belongs
      // to that earlier turn. Clear the pending-turn marker and keep plan_mode armed for the
      // queued /loose or /steps turn that starts next.
      if (meta[META_PENDING_TURN] === true) {
        await safeSetMetadata(handle, { [META_PENDING_TURN]: null });
        return;
      }

      // Keep plan_mode active while an async question or plan-approval card awaits the user.
      if (inconclusive) return;
      // A newer turn or permission can arrive during timeline pagination.
      const latest = (await handle.refresh().catch(() => null))?.agent;
      if (latest?.id !== agentId || latest.activeTurn || latest.nextTurnPending ||
          latest.metadata?.[META_PENDING_TURN] || pendingPlans({ ...latest.metadata, ...observed }).length ||
          hasPendingQuestionOrPlan(latest)) return;

      // Turn completed with no remaining questions/plans, or was canceled/failed: restore normal mode.
      state.active.delete(agentId);
      if (isPlanModeEnabled(latest)) {
        await handle.setOptions({ plan_mode: false });
      }
      await safeSetMetadata(handle, {
        [META_ACTIVE]: null,
        [META_COMMAND]: null,
        [META_PENDING_TURN]: null,
      });
    }),
  );

  return () => {
    for (const cleanup of cleanups) {
      cleanup?.();
    }
  };
}
