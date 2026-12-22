import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { registerAdeBatonWriterQuotaHooks } from "./hook.mjs";
import {
  applyDecision,
  classifyBatonWriterCreate,
  isBatonWriterCreate,
  looksLikeQuotaFailure,
  providerModelOf,
  readBatonProfile,
  runDecide,
} from "./quota-lib.mjs";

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

function tmpHome() {
  return mkdtempSync(join(tmpdir(), "ade-baton-writer-"));
}

function writeBatonHome(home, { profileId = "baton-handoff-writer", state } = {}) {
  const settingsDir = join(home, ".paseo", "plugin-settings", "baton");
  mkdirSync(settingsDir, { recursive: true });
  writeFileSync(join(settingsDir, "baton.json"), JSON.stringify({ values: { handoffProfileId: profileId } }));
  if (state !== undefined) {
    const dataDir = join(home, ".paseo", "plugin-data", "baton");
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(join(dataDir, "baton-state.json"), typeof state === "string" ? state : JSON.stringify(state));
  }
}

test("providerModelOf joins provider and model", () => {
  assert.equal(providerModelOf({ provider: "grok/grok-4.7" }), "grok/grok-4.7");
  assert.equal(providerModelOf({ provider: "grok", model: "grok-4.7" }), "grok/grok-4.7");
});

test("isBatonWriterCreate accepts title, label, metadata, or env marks", () => {
  assert.equal(isBatonWriterCreate({ config: { title: "[Handoff writer]", provider: "claude/haiku" } }), true);
  assert.equal(isBatonWriterCreate({ labels: { "baton-writer": "1" }, config: { provider: "claude/haiku" } }), true);
  assert.equal(isBatonWriterCreate({ metadata: { "baton-writer": "1" }, config: { provider: "claude/haiku" } }), true);
  assert.equal(isBatonWriterCreate({ env: { BATON_WRITER: "1" }, config: { provider: "claude/haiku" } }), true);
  assert.equal(isBatonWriterCreate({ config: { provider: "grok/grok-4.7", thinkingOptionId: "low" } }), false);
});

test("profile match alone is not writer identity", async () => {
  const home = tmpHome();
  writeBatonHome(home, {
    state: {
      idle: { agentId: "idle", workspaceId: "wks_done", status: "done" },
    },
  });
  assert.equal(
    await classifyBatonWriterCreate(
      { workspaceId: "wks_done", config: { provider: "grok/grok-4.7", thinkingOptionId: "low" } },
      { home, retries: 0 },
    ),
    false,
  );
});

test("writing handoff identifies a writer even on the idle-agent fallback model", async () => {
  const home = tmpHome();
  writeBatonHome(home, {
    profileId: "",
    state: {
      idle: { agentId: "idle", workspaceId: "wks_writing", status: "writing" },
    },
  });
  assert.equal(
    await classifyBatonWriterCreate(
      { workspaceId: "wks_writing", config: { provider: "claude/haiku", thinkingOptionId: "low" } },
      { home, retries: 0 },
    ),
    true,
  );
});

test("unreadable Baton state refuses a create once Baton is in scope", async () => {
  const home = tmpHome();
  writeBatonHome(home, { state: "{not-json" });
  await assert.rejects(
    () => classifyBatonWriterCreate({ workspaceId: "wks_any", config: { provider: "cursor/composer-2.5" } }, { home, retries: 0 }),
    /baton state unreadable/,
  );
});

test("empty handoffProfileId does not substitute baton-handoff-writer", () => {
  const home = tmpHome();
  writeBatonHome(home, { profileId: "" });
  mkdirSync(join(home, ".paseo"), { recursive: true });
  writeFileSync(join(home, ".paseo", "config.json"), JSON.stringify({
    daemon: { agentProfiles: [{ id: "baton-handoff-writer", provider: "grok", model: "grok-4.7" }] },
  }));
  assert.equal(readBatonProfile({ home }), null);
});

test("applyDecision rewrites fallback and throws on refuse or malformed", () => {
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
  assert.throws(() => applyDecision(request, null), /malformed writer decision/);
  assert.throws(() => applyDecision(request, ["keep"]), /malformed writer decision/);
  assert.throws(() => applyDecision(request, { action: "keep-going" }), /malformed writer decision/);
});

test("runDecide rejects malformed helper JSON", async () => {
  await assert.rejects(
    () => runDecide({
      python: "python3",
      script: "/tmp/unused.py",
      providerModel: "grok/grok-4.7",
      exec: (_python, _args, _opts, cb) => cb(null, JSON.stringify({ ok: true }), ""),
    }),
    /malformed writer decision/,
  );
});

test("looksLikeQuotaFailure matches weekly-limit text", () => {
  assert.equal(looksLikeQuotaFailure("You've hit your weekly limit"), true);
  assert.equal(looksLikeQuotaFailure("tool failed"), false);
});

test("create hook rewrites a depleted writer and ignores other creates", async () => {
  const home = tmpHome();
  const server = makeServer();
  registerAdeBatonWriterQuotaHooks(server, {
    home,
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
    request: {
      labels: { "baton-writer": "1" },
      config: { provider: "grok/grok-4.7", thinkingOptionId: "low", cwd: "/repo" },
    },
  }, {});
  assert.equal(rewritten.config.provider, "claude-mit/claude-haiku-5-5");
  const untouched = await create({
    request: { config: { provider: "cursor/composer-2.5", cwd: "/repo" } },
  }, {});
  assert.equal(untouched, undefined);
});

test("create hook identifies a writing-workspace writer and leaves Continue alone", async () => {
  const home = tmpHome();
  writeBatonHome(home, {
    state: {
      idle: { agentId: "idle", workspaceId: "wks_writing", status: "writing" },
    },
  });
  const server = makeServer();
  registerAdeBatonWriterQuotaHooks(server, {
    home,
    decide: async () => ({ action: "keep", reason: "healthy" }),
    log: () => {},
  });
  const create = server.hooks.get("agent.create.before");
  const kept = await create({
    request: {
      workspaceId: "wks_writing",
      config: { provider: "claude/haiku", thinkingOptionId: "low", cwd: "/repo" },
    },
  }, {});
  assert.equal(kept, undefined);
  writeBatonHome(home, {
    state: {
      idle: { agentId: "idle", workspaceId: "wks_writing", status: "done" },
    },
  });
  const continued = await create({
    request: {
      workspaceId: "wks_writing",
      config: { provider: "grok/grok-4.7", thinkingOptionId: "low", cwd: "/repo" },
    },
  }, {});
  assert.equal(continued, undefined);
});

test("create hook refuses when no healthy pool remains", async () => {
  const home = tmpHome();
  const server = makeServer();
  registerAdeBatonWriterQuotaHooks(server, {
    home,
    decide: async () => ({ action: "refuse", reason: "no healthy writer pool" }),
    log: () => {},
  });
  const create = server.hooks.get("agent.create.before");
  await assert.rejects(
    () => create({
      request: {
        title: "[Handoff writer]",
        config: { provider: "grok/grok-4.7", thinkingOptionId: "low", cwd: "/repo" },
      },
    }, {}),
    /refuse writer launch/,
  );
});

test("create hook refuses a malformed decision", async () => {
  const home = tmpHome();
  const server = makeServer();
  registerAdeBatonWriterQuotaHooks(server, {
    home,
    decide: async () => null,
    log: () => {},
  });
  const create = server.hooks.get("agent.create.before");
  await assert.rejects(
    () => create({
      request: {
        labels: { "baton-writer": "1" },
        config: { provider: "grok/grok-4.7", cwd: "/repo" },
      },
    }, {}),
    /malformed writer decision/,
  );
});
