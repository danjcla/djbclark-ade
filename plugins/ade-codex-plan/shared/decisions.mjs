// Paseo persists metadata patches on the agent. Keep only opaque references
// here. The original, potentially sensitive plan stays in its own timeline.
const OPEN = "ade-codex-plan.proposal.";
const CLOSED = "ade-codex-plan.decided.";

export function pendingPlans(metadata = {}) {
  return Object.keys(metadata ?? {})
    .filter((key) => key.startsWith(OPEN) && metadata[key] === true)
    .map((key) => key.slice(OPEN.length))
    .filter((id) => id && !metadata[CLOSED + id]);
}

export function knownPlan(metadata, id) {
  return metadata?.[OPEN + id] === true || Boolean(metadata?.[CLOSED + id]);
}

export function proposal(id) {
  return { [OPEN + id]: true };
}

// The two facts commute even if non-blocking hooks finish out of order.
// A late proposal or replay must never resurrect a recorded choice.
export function decision(id, choice) {
  return { [CLOSED + id]: choice, [OPEN + id]: null };
}

export function explicitChoice(resolution) {
  const { behavior, selectedActionId } = resolution ?? {};
  if (behavior === "allow" && ["implement", "implement_resume"].includes(selectedActionId)) {
    return selectedActionId;
  }
  if (behavior === "deny" && selectedActionId === "dismiss") return "dismiss";
  return null;
}

function reference(entry) {
  const item = entry.item;
  if (entry.provider !== "codex") return null;
  if (item.type === "tool_call" && item.detail?.type === "plan" && item.callId) {
    if (item.name === "plan_approval") return item.callId;
    if (item.name === "plan" && item.status === "completed") return "tool:" + item.callId;
  }
  if (item.type === "assistant_message" && entry.turnId && Number.isSafeInteger(entry.seqStart)
      && /^\s*<proposed_plan>[\s\S]+<\/proposed_plan>\s*$/.test(item.text)) {
    return "text:" + entry.turnId + ":" + entry.seqStart;
  }
  return null;
}

// A native approval row, a plan tool result and the final text can all
// represent the same proposal. Prefer the request the native UI can answer.
export function turnProposals(entries, turnId) {
  if (!turnId) return [];
  const ids = entries.filter((e) => e.turnId === turnId).map(reference).filter(Boolean);
  for (const prefix of ["permission-", "tool:", "text:"]) {
    const group = ids.filter((id) => id.startsWith(prefix));
    if (group.length) return [...new Set(group)];
  }
  return [];
}

async function* history(handle, agentId, options, signal) {
  let cursor;
  do {
    if (signal?.aborted) return;
    const page = await handle.timeline.refetch({
      direction: cursor ? "before" : "tail", cursor, ...options, projection: "canonical",
    });
    if (page.agentId !== agentId || page.error || page.staleCursor || page.reset ||
        (cursor && page.epoch !== cursor.epoch)) break;
    yield page.entries;
    const next = page.startCursor;
    if (!page.hasOlder || !next || next.epoch !== page.epoch ||
        !Number.isSafeInteger(next.seq) || next.seq < 0 || (cursor && next.seq >= cursor.seq)) break;
    cursor = next;
  } while (cursor);
}

// A newer turn can start before this hook reads the tail. Look back a
// bounded number of whole turns and never attribute a neighbor's plan.
export async function completedTurn(handle, agentId, turnId) {
  if (!turnId) return null;
  let remaining = 8;
  for await (const entries of history(handle, agentId, { limit: 1, wholeTurns: true })) {
    const matching = entries.filter((entry) => entry.turnId === turnId);
    if (matching.length) return matching;
    if (--remaining === 0) break;
  }
  return null;
}

export async function recoverPlan(handle, agentId, id, signal) {
  for await (const entries of history(handle, agentId, { limit: 100 }, signal)) {
    const row = entries.find((e) => reference(e) === id);
    if (row) return row.item.detail?.text ?? row.item.text;
  }
  return null;
}

// A recovery receipt does not approve, deny or send a prompt. Native
// permissions remain solely under Paseo's own user-facing controls.
export async function closeReminder(handle, agentId, id, choice) {
  if (!["decided-in-chat", "dismissed-reminder"].includes(choice)) return false;
  const { agent } = await handle.refresh();
  if (agent?.id !== agentId || !pendingPlans(agent.metadata).includes(id) ||
      !Array.isArray(agent.pendingPermissions) ||
      agent.pendingPermissions.some((p) => p.id === id)) return false;
  await handle.setMetadata(decision(id, choice));
  return true;
}
