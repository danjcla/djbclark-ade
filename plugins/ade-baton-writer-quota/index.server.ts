import type { PluginServerContext } from "@getpaseo/plugin/server";
import { registerAdeBatonWriterQuotaHooks } from "./server/hook.mjs";

/**
 * Paseo server entry: quota-check Baton handoff-writer creates and preserve
 * a quota-failed writer. Does not install itself; live install needs an
 * operator yes (AGENTS.md orders 11 and 12).
 */
export default function contribute(server: PluginServerContext) {
  return registerAdeBatonWriterQuotaHooks(server);
}
