import { defineAgentTool, type PluginServerContext } from "@getpaseo/plugin/server";
import { z } from "zod";
import { EXIT_PLAN_SUMMARY_MAX_LENGTH, EXIT_PLAN_TOOL_NAME } from "./shared/codex-plan-contract.mjs";
import { createExitPlanModeExecutor, registerAdeCodexPlanServer } from "./server/codex-plan-lib.mjs";

export default function contribute(server: PluginServerContext) {
  const state = {
    active: new Set<string>(),
  };

  const exitPlanTool = defineAgentTool({
    name: EXIT_PLAN_TOOL_NAME,
    title: "Exit Codex Plan Mode",
    description:
      "Request exit from plugin-owned Plan Mode at turn end after /loose or /steps decisions are resolved. This tool cannot approve a plan or start work.",
    input: z.object({
      resume_implementation: z
        .boolean()
        .optional()
        .default(false)
        .describe("Legacy input. Ignored even when true."),
      summary: z
        .string()
        .max(EXIT_PLAN_SUMMARY_MAX_LENGTH)
        .optional()
        .describe(`Legacy input. Ignored. Maximum ${EXIT_PLAN_SUMMARY_MAX_LENGTH} UTF-16 code units.`),
    }),
    execute: createExitPlanModeExecutor(state),
  });

  return registerAdeCodexPlanServer(server, { exitPlanTool, state });
}
