/**
 * Identify a Baton handoff-writer create and apply a quota decision.
 *
 * Fork 13 `agent.create.before` carries config/env/metadata/workspaceId.
 * Labels and the create title are often absent there, so the live Baton
 * profile is the fallback identifier.
 */

import { accessSync, constants, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { execFile } from "node:child_process";
import { userInfo } from "node:os";

export const WRITER_TITLE = "[Handoff writer]";
export const WRITER_LABEL = "baton-writer";
export const PROFILE_ID = "baton-handoff-writer";
export const PRESERVE_ENV = "ADE_BATON_WRITER_PRESERVE_DIR";

const QUOTA_FAIL = /weekly limit|usage limit|quota|rate.?limit|\b429\b|exhausted|billing|insufficient.?credit/i;

export function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function providerModelOf(config) {
  if (!isPlainObject(config)) return "";
  const provider = typeof config.provider === "string" ? config.provider.trim() : "";
  const model = typeof config.model === "string" ? config.model.trim() : "";
  if (provider.includes("/")) return provider;
  if (provider && model) return `${provider}/${model}`;
  return provider;
}

export function thinkingOf(config) {
  if (!isPlainObject(config)) return null;
  return typeof config.thinkingOptionId === "string" && config.thinkingOptionId.trim()
    ? config.thinkingOptionId.trim()
    : null;
}

export function labelsMarkWriter(labels) {
  return isPlainObject(labels) && String(labels[WRITER_LABEL] ?? "") === "1";
}

export function titleMarksWriter(title) {
  return typeof title === "string" && title.trim() === WRITER_TITLE;
}

export function profileMatches(config, profile) {
  if (!isPlainObject(profile) || !isPlainObject(config)) return false;
  const wantProvider = typeof profile.provider === "string" ? profile.provider.trim() : "";
  const wantModel = typeof profile.model === "string" ? profile.model.trim() : "";
  if (!wantProvider) return false;
  const got = providerModelOf(config);
  const want = wantModel ? `${wantProvider}/${wantModel}` : wantProvider;
  if (got !== want) return false;
  const wantThinking = typeof profile.thinkingOptionId === "string" ? profile.thinkingOptionId.trim() : "";
  if (!wantThinking) return true;
  return thinkingOf(config) === wantThinking;
}

export function isBatonWriterCreate(request, profile) {
  if (!isPlainObject(request)) return false;
  if (labelsMarkWriter(request.labels) || labelsMarkWriter(request.config?.labels)) return true;
  if (titleMarksWriter(request.title) || titleMarksWriter(request.config?.title)) return true;
  return profileMatches(request.config, profile);
}

export function isBatonWriterAgent(agent) {
  if (!isPlainObject(agent)) return false;
  if (labelsMarkWriter(agent.labels)) return true;
  return titleMarksWriter(agent.title);
}

export function looksLikeQuotaFailure(text) {
  return typeof text === "string" && QUOTA_FAIL.test(text);
}

export function applyDecision(request, decision) {
  if (!isPlainObject(request) || !isPlainObject(request.config) || !isPlainObject(decision)) {
    return undefined;
  }
  if (decision.action === "keep") return undefined;
  if (decision.action !== "fallback") {
    const reason = typeof decision.reason === "string" ? decision.reason : "no healthy writer pool";
    throw new Error(`ade-baton-writer-quota: refuse writer launch: ${reason}`);
  }
  const providerModel = typeof decision.providerModel === "string" ? decision.providerModel : "";
  if (!providerModel.includes("/")) {
    throw new Error("ade-baton-writer-quota: fallback decision missing provider/model");
  }
  const config = { ...request.config, provider: providerModel };
  if (typeof decision.model === "string" && decision.model) {
    config.model = decision.model;
  } else {
    delete config.model;
  }
  if (typeof decision.thinking === "string" && decision.thinking) {
    config.thinkingOptionId = decision.thinking;
  } else {
    delete config.thinkingOptionId;
  }
  // Drop the depleted provider's unattended settings; ade-yolo must run after
  // this rewrite so the healthy pool gets its own mode / auto-accept.
  delete config.modeId;
  delete config.providerOptions;
  return { ...request, config };
}

export function paseoHome(home = userInfo().homedir) {
  return join(home, ".paseo");
}

export function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

export function readBatonProfile({ home = userInfo().homedir } = {}) {
  const settings = readJson(join(paseoHome(home), "plugin-settings", "baton", "baton.json"));
  const profileId =
    (isPlainObject(settings?.values) && typeof settings.values.handoffProfileId === "string"
      && settings.values.handoffProfileId) || PROFILE_ID;
  const config = readJson(join(paseoHome(home), "config.json"));
  const profiles = config?.daemon?.agentProfiles ?? config?.agentProfiles;
  if (!Array.isArray(profiles)) return null;
  const row = profiles.find((candidate) => isPlainObject(candidate) && candidate.id === profileId);
  if (!row) return null;
  return {
    id: profileId,
    provider: row.provider ?? null,
    model: row.model ?? null,
    thinkingOptionId: row.thinkingOptionId ?? null,
  };
}

export function resolveHelperScript({ env = process.env, pluginRoot, readable = isReadable } = {}) {
  const candidate = env.ADE_BATON_WRITER_QUOTA_PY
    || (pluginRoot ? join(pluginRoot, "..", "..", "bin", "ade_baton_writer_quota.py") : "");
  if (!candidate.startsWith("/") || !readable(candidate)) {
    throw new Error(`ade_baton_writer_quota.py is not readable at ${candidate || "(unset)"}`);
  }
  return candidate;
}

function isReadable(path) {
  try {
    accessSync(path, constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

export function resolvePluginRoot({ pluginRoot, home = userInfo().homedir } = {}) {
  if (typeof pluginRoot === "string" && pluginRoot.startsWith("/")) return pluginRoot;
  const config = readJson(join(paseoHome(home), "config.json"));
  const path = config?.plugins?.["ade-baton-writer-quota"]?.path;
  if (typeof path === "string" && path.startsWith("/")) return path;
  return join(home, "src", "djbclark-ade", "plugins", "ade-baton-writer-quota");
}

export function runDecide({ python = "python3", script, providerModel, thinking, timeoutMs = 8_000, exec = execFile } = {}) {
  return new Promise((resolve, reject) => {
    const args = ["-I", script, "decide", "--provider-model", providerModel, "--json"];
    if (thinking) args.push("--thinking", thinking);
    exec(python, args, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
      const text = String(stdout || "").trim();
      if (text) {
        try {
          resolve(JSON.parse(text));
          return;
        } catch {
          // fall through
        }
      }
      reject(new Error(`ade_baton_writer_quota decide failed: ${err ? String(err.message || err) : "no JSON"}${stderr ? `: ${String(stderr).slice(0, 300)}` : ""}`));
    });
  });
}

export function preserveDir(agentId, env = process.env, home = homedir()) {
  const root = env[PRESERVE_ENV] || join(home, ".local", "state", "djbclark-ade", "baton-writer-preserve");
  return join(root, agentId);
}
