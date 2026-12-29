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
    setOptions: async (options) => calls.push(options),
    send: async (prompt) => calls.push(prompt),
  };
  const paseo = { agents: { ref: () => handle } };
  const state = { active: new Set(), pendingContinue: new Map() };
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
