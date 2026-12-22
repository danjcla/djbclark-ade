import assert from "node:assert/strict";
import test from "node:test";
import { registerAdeBatonWriterQuotaHooks } from "./hook.mjs";
import {
  applyDecision,
  isBatonWriterCreate,
  looksLikeQuotaFailure,
  profileMatches,
  providerModelOf,
} from "./quota-lib.mjs";

const PROFILE = { id: "baton-handoff-writer", provider: "grok", model: "grok-4.7", thinkingOptionId: "low" };

function makeServer() {
  const hooks = new Map();
  return {
    hooks,
    addHook(name, handler) {
      hooks.set(name, handler);
      return () => hooks.delete(name);
    },
  };
}

test("providerModelOf joins provider and model", () => {
  assert.equal(providerModelOf({ provider: "grok/grok-4.7" }), "grok/grok-4.7");
  assert.equal(providerModelOf({ provider: "grok", model: "grok-4.7" }), "grok/grok-4.7");
});

test("profileMatches the live Baton writer profile", () => {
  assert.equal(profileMatches({ provider: "grok/grok-4.7", thinkingOptionId: "low" }, PROFILE), true);
  assert.equal(profileMatches({ provider: "grok/grok-4.7", thinkingOptionId: "high" }, PROFILE), false);
  assert.equal(profileMatches({ provider: "claude/haiku", thinkingOptionId: "low" }, PROFILE), false);
});

test("isBatonWriterCreate accepts title, label, or profile match", () => {
  assert.equal(isBatonWriterCreate({ config: { title: "[Handoff writer]", provider: "claude/haiku" } }, PROFILE), true);
  assert.equal(isBatonWriterCreate({ labels: { "baton-writer": "1" }, config: { provider: "claude/haiku" } }, PROFILE), true);
  assert.equal(isBatonWriterCreate({ config: { provider: "grok/grok-4.7", thinkingOptionId: "low" } }, PROFILE), true);
  assert.equal(isBatonWriterCreate({ config: { provider: "grok", model: "grok-4.7", thinkingOptionId: "low" } }, PROFILE), true);
  assert.equal(isBatonWriterCreate({ config: { provider: "grok", thinkingOptionId: "low" } }, PROFILE), false);
  assert.equal(isBatonWriterCreate({ config: { provider: "cursor/composer-2.5" } }, PROFILE), false);
});

test("applyDecision rewrites fallback and throws on refuse", () => {
  const request = {
    config: {
      provider: "grok",
      model: "grok-4.7",
      thinkingOptionId: "low",
      cwd: "/tmp",
      modeId: "bypassPermissions",
      providerOptions: { auto_accept: true },
    },
  };
  const kept = applyDecision(request, { action: "keep" });
  assert.equal(kept, undefined);
  const next = applyDecision(request, {
    action: "fallback",
    providerModel: "claude-mit/claude-haiku-5-5",
    model: "claude-haiku-5-5",
    thinking: "low",
  });
  assert.equal(next.config.provider, "claude-mit/claude-haiku-5-5");
  assert.equal(next.config.model, "claude-haiku-5-5");
  assert.equal(next.config.cwd, "/tmp");
  assert.equal(next.config.modeId, undefined);
  assert.equal(next.config.providerOptions, undefined);
  assert.throws(() => applyDecision(request, { action: "refuse", reason: "no healthy writer pool" }), /refuse writer launch/);
});

test("looksLikeQuotaFailure matches weekly-limit text", () => {
  assert.equal(looksLikeQuotaFailure("You've hit your weekly limit"), true);
  assert.equal(looksLikeQuotaFailure("tool failed"), false);
});

test("create hook rewrites a depleted writer profile and ignores other creates", async () => {
  const server = makeServer();
  registerAdeBatonWriterQuotaHooks(server, {
    readProfile: () => PROFILE,
    decide: async ({ providerModel }) => {
      assert.equal(providerModel, "grok/grok-4.7");
      return {
        action: "fallback",
        providerModel: "claude-mit/claude-haiku-5-5",
        model: "claude-haiku-5-5",
        thinking: "low",
        reason: "grok depleted",
      };
    },
    log: () => {},
  });
  const create = server.hooks.get("agent.create.before");
  const rewritten = await create({
    request: { config: { provider: "grok/grok-4.7", thinkingOptionId: "low", cwd: "/repo" } },
  }, {});
  assert.equal(rewritten.config.provider, "claude-mit/claude-haiku-5-5");
  const untouched = await create({
    request: { config: { provider: "cursor/composer-2.5", cwd: "/repo" } },
  }, {});
  assert.equal(untouched, undefined);
});

test("create hook refuses when no healthy pool remains", async () => {
  const server = makeServer();
  registerAdeBatonWriterQuotaHooks(server, {
    readProfile: () => PROFILE,
    decide: async () => ({ action: "refuse", reason: "no healthy writer pool" }),
    log: () => {},
  });
  const create = server.hooks.get("agent.create.before");
  await assert.rejects(
    () => create({ request: { config: { provider: "grok/grok-4.7", thinkingOptionId: "low", cwd: "/repo" } } }, {}),
    /refuse writer launch/,
  );
});
