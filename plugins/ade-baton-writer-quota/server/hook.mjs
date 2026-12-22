import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  applyDecision,
  isBatonWriterAgent,
  isBatonWriterCreate,
  isPlainObject,
  looksLikeQuotaFailure,
  preserveDir,
  providerModelOf,
  readBatonProfile,
  resolveHelperScript,
  resolvePluginRoot,
  runDecide,
  thinkingOf,
} from "./quota-lib.mjs";

const logWith = (logger) => (msg) => (logger?.warn ?? logger?.info ?? console.warn).call(logger ?? console, msg);

async function snapshotAgent(paseo, agentId) {
  const refFn = paseo?.agents?.ref;
  if (!agentId || typeof refFn !== "function") return null;
  const refreshed = await refFn.call(paseo.agents, agentId)?.refresh?.().catch(() => undefined);
  return refreshed?.agent ?? null;
}

async function timelineTail(paseo, agentId) {
  try {
    const timeline = paseo?.agents?.ref?.(agentId)?.timeline;
    if (!timeline?.refetch) return [];
    const result = await timeline.refetch({ direction: "tail", limit: 20 });
    return Array.isArray(result?.items) ? result.items : Array.isArray(result) ? result : [];
  } catch {
    return [];
  }
}

function writePreserve(agentId, payload, env) {
  const dir = preserveDir(agentId, env);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(join(dir, "preserve.json"), `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
  return dir;
}

/**
 * @param {any} server
 * @param {{ processEnv?: Record<string, string | undefined>, home?: string, decide?: Function, readProfile?: Function }} [options]
 */
export function registerAdeBatonWriterQuotaHooks(server, options = {}) {
  const env = options.processEnv ?? process.env;
  const log = options.log;
  const offCreate = server.addHook("agent.create.before", async ({ request }, ctx = {}) => {
    const logger = log ?? logWith(ctx.logger);
    const profile = (options.readProfile ?? readBatonProfile)({ home: options.home });
    if (!isBatonWriterCreate(request, profile)) return;
    const providerModel = providerModelOf(request.config);
    if (!providerModel) {
      throw new Error("ade-baton-writer-quota: writer create has no provider");
    }
    let decision;
    if (typeof options.decide === "function") {
      decision = await options.decide({
        providerModel,
        thinking: thinkingOf(request.config),
        request,
      });
    } else {
      const pluginRoot = resolvePluginRoot({ pluginRoot: options.pluginRoot, home: options.home });
      const script = resolveHelperScript({ env, pluginRoot });
      decision = await runDecide({
        python: env.ADE_PYTHON || "python3",
        script,
        providerModel,
        thinking: thinkingOf(request.config),
      });
    }
    logger(`ade-baton-writer-quota create ${JSON.stringify({ providerModel, action: decision?.action, reason: decision?.reason })}`);
    return applyDecision(request, decision);
  });

  const preserve = async (agent, ctx, why) => {
    const logger = log ?? logWith(ctx?.logger);
    const snap = (await snapshotAgent(ctx?.paseo, agent?.id)) ?? agent;
    const merged = {
      ...(isPlainObject(agent) ? agent : {}),
      ...(isPlainObject(snap) ? snap : {}),
      labels: { ...(agent?.labels || {}), ...(snap?.labels || {}) },
    };
    if (!isBatonWriterAgent(merged) && !isBatonWriterAgent(agent)) return;
    const items = await timelineTail(ctx?.paseo, agent.id);
    const errorText = JSON.stringify(merged.lastError ?? merged.error ?? why ?? "");
    const payload = {
      capturedAt: new Date().toISOString(),
      why,
      agentId: agent.id,
      title: merged.title ?? agent.title ?? null,
      labels: merged.labels ?? {},
      provider: merged.provider ?? agent.provider ?? null,
      quotaFailure: looksLikeQuotaFailure(errorText) || looksLikeQuotaFailure(why),
      error: errorText.slice(0, 2000),
      timelineTail: items.slice(-20),
    };
    const dir = writePreserve(agent.id, payload, env);
    logger(`ade-baton-writer-quota preserved ${agent.id} at ${dir}`);
  };

  const offTurn = server.addHook("agent.turn.after", async (event, ctx = {}) => {
    const agent = event?.agent;
    if (!agent?.id) return;
    const outcome = event?.outcome;
    const failed = outcome?.kind === "failed" ? String(outcome?.error?.message || "") : "";
    if (failed && looksLikeQuotaFailure(failed)) {
      await preserve(agent, ctx, failed);
    }
  });

  const offArchive = server.addHook("agent.archive.after", async (event, ctx = {}) => {
    const agent = event?.agent;
    if (!agent?.id) return;
    await preserve(agent, ctx, "archive");
  });

  return () => {
    offCreate();
    offTurn();
    offArchive();
  };
}
