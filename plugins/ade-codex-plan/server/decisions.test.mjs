import test from "node:test";
import assert from "node:assert/strict";
import { createExitPlanModeExecutor, registerAdeCodexPlanServer } from "./codex-plan-lib.mjs";
import { closeReminder, pendingPlans, recoverPlan, turnProposals } from "../shared/decisions.mjs";
import { META_ACTIVE, META_CONTINUE } from "../shared/codex-plan-contract.mjs";

const id = "permission-example";
const plan = "Only in the timeline";
const request = { id, kind: "plan", name: "CodexPlanApproval", input: { plan } };
const row = { provider: "codex", turnId: "t",
  item: { type: "tool_call", name: "plan_approval", callId: id,
    status: "completed", metadata: { approved: false }, detail: { type: "plan", text: plan } } };
const page = { agentId: "a", entries: [row], epoch: "e" };

function setup(metadata = {}) {
  const agent = { id: "a", provider: "codex", metadata, pendingPermissions: [], options: { plan_mode: true } };
  const hooks = new Map();
  const calls = [];
  const handle = {
    refresh: async () => ({ agent: structuredClone(agent) }),
    setMetadata: async (patch) => {
      for (const [k,v] of Object.entries(patch)) {
        if (v === null) delete agent.metadata[k];
        else agent.metadata[k] = v;
      }
    },
    timeline: { refetch: async () => page },
    setOptions: async (options) => { calls.push(options); Object.assign(agent.options, options); },
    send: async (prompt) => calls.push(prompt),
  };
  const paseo = { agents: { ref: () => handle } };
  const state = { active: new Set() };
  registerAdeCodexPlanServer({ addHook: (k,v) => { hooks.set(k,v); return () => hooks.delete(k); } },
    { state, log: () => {} });
  const fire = (event, data) => hooks.get("agent." + event)({ agent, ...data }, { paseo });
  return { agent, handle, calls, fire, ids: () => pendingPlans(agent.metadata),
    open: (req = request) => fire("permission.before", { request: req }),
    answer: (resolution) => fire("permission.after", { requestId: id, resolution }),
    exit: () => createExitPlanModeExecutor(state)({}, { agent, paseo }),
  };
}

test("unanswered permission survives mode change, turn end, reconnect and plugin reload", async () => {
  const x = setup({ [META_ACTIVE]: true });
  await x.open();
  x.agent.options.plan_mode = false;
  await x.answer({ behavior: "deny", message: "Dismissed by a new prompt" });
  await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
  assert.deepEqual(x.ids(), [id]);
  assert.ok(!JSON.stringify(x.agent.metadata).includes(plan));
  const y = setup(JSON.parse(JSON.stringify(x.agent.metadata)));
  await y.fire("turn.after", { outcome: { kind: "canceled" } });
  assert.deepEqual(y.ids(), [id]);
  assert.equal((await y.exit()).isError, true);
  assert.deepEqual(y.calls, []);
  assert.equal(await recoverPlan(y.handle, "a", id, new AbortController().signal), plan);
});

test("no auto-implementation on card loss, turn-end proposal or unavailable history", async () => {
  for (const refetch of [async () => page, async () => { throw new Error("offline"); }]) {
    const x = setup({ [META_CONTINUE]: true });
    x.handle.timeline.refetch = refetch;
    await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
    assert.deepEqual(x.calls, []);
    assert.equal(x.agent.metadata[META_CONTINUE], undefined);
  }
});

test("explicit action closes only the named plan despite delayed proposal, replay and stale denial", async () => {
  for (const [behavior, selectedActionId] of [["allow","implement"],["allow","implement_resume"],["deny","dismiss"]]) {
    const x = setup();
    await x.answer({ behavior, selectedActionId });
    await x.open();
    await x.open({ ...request, id: "permission-other" });
    await x.answer({ behavior: "deny", message: "Superseded by a newer plan" });
    await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
    assert.deepEqual(x.ids(), ["permission-other"]);
  }
});

test("chat receipt is explicit and cannot resolve a live card, different session or later plan", async () => {
  const x = setup();
  await x.open();
  await x.open({ ...request, id: "permission-second" });
  const close = (agentId = "a") => closeReminder(x.handle, agentId, id, "decided-in-chat");
  x.agent.pendingPermissions = [request];
  assert.equal(await close(), false);
  x.agent.pendingPermissions = [];
  assert.equal(await close("b"), false);
  assert.equal(await closeReminder(x.handle, "a", id, "implement"), false);
  assert.equal(await close(), true);
  await x.open();
  assert.deepEqual(x.ids(), ["permission-second"]);
  assert.deepEqual(x.calls, []);
});

test("fallback only accepts the matching Codex turn and prefers the native request", () => {
  const text = { provider: "codex", turnId: "t", seqStart: 10,
    item: { type: "assistant_message", text: "<proposed_plan>Example</proposed_plan>" } };
  const tool = { ...row, item: { ...row.item, name: "plan", callId: "result" } };
  assert.deepEqual(turnProposals([text], "t"), ["text:t:10"]);
  assert.deepEqual(turnProposals([text, tool], "t"), ["tool:result"]);
  assert.deepEqual(turnProposals([text, tool, row, row], "t"), [id]);
  assert.deepEqual(turnProposals([text], "earlier"), []);
  assert.deepEqual(turnProposals([{...text, provider:"other"}, {...text, item:{...text.item, type:"user_message"}}], "t"), []);
});

test("read older plan on demand, refuse other sessions, changed epochs and stuck cursors", async () => {
  for (const next of [page, {...page,agentId:"other"}, {...page,epoch:"new"}, {...page,staleCursor:true}, null]) {
    const older = { ...page, entries: [], startCursor:{ epoch:"e",seq:51 }, hasOlder:true };
    let reads = 0;
    const timeline = { refetch: async ({cursor}) => {
      assert.ok(++reads <= 2);
      return cursor ? next ?? older : older;
    }};
    assert.equal(await recoverPlan({timeline}, "a", id, new AbortController().signal), next === page ? plan : null);
  }
});

test("an armed legacy exit never starts work on missing ID, no signal, or newer turn", async () => {
  for (const [turnId, entries] of [[null, [row]], ["t", []], ["t", [{ ...row, turnId: "other" }]]]) {
    const x = setup({ [META_ACTIVE]: true, [META_CONTINUE]: true });
    x.handle.timeline.refetch = async () => ({ ...page, entries });
    x.agent.options.plan_mode = false;
    await x.fire("turn.after", { turnId, outcome: { kind: "completed" } });
    assert.equal(x.agent.metadata[META_CONTINUE], undefined);
    assert.deepEqual(x.calls, []);
    assert.deepEqual(x.ids(), []);
  }
});

test("a native dismissal vetoes an old continuation even if its plan row replays", async () => {
  const x = setup({ [META_CONTINUE]: true });
  await x.open();
  await x.answer({ behavior: "deny", selectedActionId: "dismiss" });
  await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
  assert.equal(x.agent.metadata[META_CONTINUE], undefined);
  assert.deepEqual(x.ids(), []);
  assert.deepEqual(x.calls, []);
});

test("turn end looks behind a newer turn and includes plans outside a short tail", async () => {
  const x = setup();
  const reads = [];
  x.handle.timeline.refetch = async ({ direction, wholeTurns, limit }) => {
    reads.push([direction, wholeTurns, limit]);
    if (direction === "tail") return { ...page, entries: [{ ...row, turnId: "later" }],
      hasOlder: true, startCursor: { epoch: "e", seq: 90 } };
    return { ...page, entries: [row, ...Array(50).fill({ ...row, item: { type: "other" } })] };
  };
  await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
  assert.deepEqual(reads, [["tail", true, 1], ["before", true, 1]]);
  assert.deepEqual(x.ids(), [id]);
});

test("missing history allows explicit dismissal of a stale reminder only", async () => {
  const x = setup({ [META_CONTINUE]: true });
  await x.open();
  x.handle.timeline.refetch = async () => ({ ...page, entries: [] });
  assert.equal(await recoverPlan(x.handle, "a", id, new AbortController().signal), null);
  const dismiss = () => closeReminder(x.handle, "a", id, "dismissed-reminder");
  x.agent.pendingPermissions = [request];
  assert.equal(await dismiss(), false);
  x.agent.pendingPermissions = [];
  assert.equal(await dismiss(), true);
  await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
  assert.deepEqual(x.ids(), []);
  assert.deepEqual(x.calls, []);
});

test("plugin exit preserves a private provider plan until its native approval is published", async () => {
  const x = setup({ [META_ACTIVE]: true });
  // Codex has cached the result but suppressed its row in Plan Mode.
  let entries = [];
  x.handle.timeline.refetch = async () => ({ ...page, entries });
  assert.equal((await x.exit()).structuredContent.deferred, true);
  assert.deepEqual(x.calls, []);
  // Paseo only publishes the card at completion if the live mode is still on.
  if (x.agent.options.plan_mode) {
    entries = [row];
    x.agent.pendingPermissions = [request];
    await x.open();
  }
  await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
  assert.deepEqual(x.ids(), [id]);
  assert.deepEqual(x.calls, []);
  assert.equal(await recoverPlan(x.handle, "a", id, new AbortController().signal), plan);
});

test("an earlier turn cannot exit Plan Mode under a newer active turn", async () => {
  const x = setup({ [META_ACTIVE]: true });
  await x.exit();
  x.handle.timeline.refetch = async () => {
    x.agent.activeTurn = { turnId: "new" };
    return { ...page, entries: [{...row, item: { type: "other" }}] };
  };
  await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
  assert.deepEqual(x.calls, []);
});

test("a decision during the timeline read settles only that plan before mode exit", async () => {
  for (const second of [false, true]) {
    const x = setup({ [META_ACTIVE]: true });
    await x.open();
    x.handle.timeline.refetch = async () => {
      await x.answer({ behavior: "deny", selectedActionId: "dismiss" });
      if (second) await x.open({ ...request, id: "permission-other" });
      return page;
    };
    await x.fire("turn.after", { turnId: "t", outcome: { kind: "completed" } });
    assert.deepEqual(x.ids(), second ? ["permission-other"] : []);
    assert.deepEqual(x.calls, second ? [] : [{ plan_mode: false }]);
  }
});
