import type { PluginClientContext } from "@getpaseo/plugin/client";
import { registerAdeCodexPlanClient } from "./client/commands.mjs";
import { DecisionFooter } from "./client/decision-footer";

export default function contribute(client: PluginClientContext) {
  const commands = registerAdeCodexPlanClient(client);
  const footer = client.addChatFooterItem?.({ id: "pending-plan", Component: DecisionFooter });
  return () => {
    footer?.();
    commands();
  };
}
