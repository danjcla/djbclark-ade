import test from "node:test";
import assert from "node:assert/strict";
import { BATON_WRITER_TITLE, isBatonWriter, quotaVerdict, targetProvider, vendorFor } from "./quota-lib.mjs";
import { registerAdeBatonQuotaGate } from "./hook.mjs";

const writer = (over = {}) => ({
  config: { provider: "grok/grok-4.7", title: BATON_WRITER_TITLE, ...over },
  metadata: {},
  workspaceId: "wks_x",
});

function fakeServer() {
  const hooks = {};
  return {
    hooks,
    addHook(name, handler) {
      hooks[name] = handler;
      return () => delete hooks[name];
    },
  };
}

test("isBatonWriter matches the exact Baton writer title and the label markers", () => {
  assert.equal(isBatonWriter(writer()), true);
  assert.equal(isBatonWriter({ config: { title: "handoff writer" } }), false);
  assert.equal(isBatonWriter({ config: {}, metadata: { "baton-writer": "1" } }), true);
  assert.equal(isBatonWriter({ config: {}, labels: { "baton-writer": "1" } }), true);
  assert.equal(isBatonWriter({ config: { title: "Lead djbclark-ade" } }), false);
  assert.equal(isBatonWriter(undefined), false);
});

test("targetProvider accepts combined and separate forms", () => {
  assert.equal(targetProvider({ provider: "grok/grok-4.7" }), "grok");
  assert.equal(targetProvider({ provider: "claude", model: "claude-opus-5-5" }), "claude");
  assert.equal(targetProvider({}), null);
  assert.equal(targetProvider({ provider: "  " }), null);
});

test("vendorFor honors the aiuse provider_to_vendor table", () => {
  assert.equal(vendorFor("claude", { provider_to_vendor: { claude: "anthropic" } }), "anthropic");
  assert.equal(vendorFor("grok", {}), "grok");
  assert.equal(vendorFor("grok", undefined), "grok");
});

const GROK_OK = {
  available: [
    { pool_id: "grok:default", usable_now: true, headroom_above_floor_percent: 80 },
  ],
  semantics: { provider_to_vendor: { claude: "anthropic" } },
};

test("quotaVerdict allows when the vendor has a usable pool above floor", () => {
  const v = quotaVerdict({ payload: GROK_OK, provider: "grok" });
  assert.equal(v.allow, true);
  assert.equal(v.pool_id, "grok:default");
  assert.equal(v.headroom, 80);
});

test("quotaVerdict maps claude onto its anthropic vendor rows", () => {
  const payload = {
    available: [{ pool_id: "anthropic:subscription", usable_now: true, headroom_above_floor_percent: 5 }],
    semantics: { provider_to_vendor: { claude: "anthropic" } },
  };
  const v = quotaVerdict({ payload, provider: "claude" });
  assert.equal(v.allow, true);
  assert.equal(v.vendor, "anthropic");
});

test("quotaVerdict blocks exhausted pools and unknown vendors, and picks the best row", () => {
  const exhausted = quotaVerdict({ payload: { available: [], semantics: {} }, provider: "grok" });
  assert.equal(exhausted.allow, false);
  assert.match(exhausted.reason, /no grok pool/);

  const unusable = quotaVerdict({
    payload: { available: [{ pool_id: "grok:default", usable_now: false, headroom_above_floor_percent: 50 }], semantics: {} },
    provider: "grok",
  });
  assert.equal(unusable.allow, false);
  assert.match(unusable.reason, /exhausted or at its floor/);

  const best = quotaVerdict({
    payload: {
      available: [
        { pool_id: "grok:default", usable_now: true, headroom_above_floor_percent: 3 },
        { pool_id: "grok:alt", usable_now: true, headroom_above_floor_percent: 77 },
      ],
      semantics: {},
    },
    provider: "grok",
  });
  assert.equal(best.pool_id, "grok:alt");
});

test("hook passes non-writer creations through without calling aiuse", async () => {
  const s = fakeServer();
  let calls = 0;
  registerAdeBatonQuotaGate(s, {
    runAiuse: async () => {
      calls += 1;
      return GROK_OK;
    },
    env: {},
  });
  const plain = { request: { config: { provider: "pi/pi-model", title: "Lead djbclark-ade" }, metadata: {} } };
  const out = await s.hooks["agent.create.before"](plain);
  assert.equal(out, plain.request); // the hook returns the request object, not the wrapper
  assert.equal(calls, 0);
});

test("hook allows a writer when the pool is healthy, and returns the payload unchanged", async () => {
  const s = fakeServer();
  let calls = 0;
  registerAdeBatonQuotaGate(s, {
    runAiuse: async () => {
      calls += 1;
      return GROK_OK;
    },
    env: {},
  });
  const payload = { request: writer() };
  const out = await s.hooks["agent.create.before"](payload);
  assert.equal(out, payload.request);
  assert.equal(calls, 1);
});

test("hook fails closed when aiuse is missing, unreadable, or the pool is exhausted", async () => {
  for (const [name, runAiuse, provider] of [
    ["missing", async () => { throw new Error("ENOENT"); }, "grok"],
    ["bad-json", async () => ({}), "grok"],
    ["exhausted", async () => ({ available: [], semantics: {} }), "grok"],
  ]) {
    const s = fakeServer();
    registerAdeBatonQuotaGate(s, { runAiuse, env: {} });
    await assert.rejects(
      () => s.hooks["agent.create.before"]({ request: writer({ provider: `${provider}/x` }) }),
      (err) => err instanceof Error && err.message.startsWith("ade-baton-quota-gate: refusing"),
      name,
    );
  }
});

test("hook refuses a writer with no provider, and ADE_BATON_QUOTA_GATE=off disables the gate", async () => {
  const s = fakeServer();
  let calls = 0;
  registerAdeBatonQuotaGate(s, {
    runAiuse: async () => {
      calls += 1;
      return GROK_OK;
    },
    env: {},
  });
  await assert.rejects(
    () => s.hooks["agent.create.before"]({ request: { config: { title: BATON_WRITER_TITLE }, metadata: {} } }),
    /no provider in the request config/,
  );

  const off = fakeServer();
  registerAdeBatonQuotaGate(off, { runAiuse: async () => { throw new Error("should not run"); }, env: { ADE_BATON_QUOTA_GATE: "off" } });
  const payload = { request: writer() };
  assert.equal(await off.hooks["agent.create.before"](payload), payload.request);
  assert.equal(calls, 0);
});
