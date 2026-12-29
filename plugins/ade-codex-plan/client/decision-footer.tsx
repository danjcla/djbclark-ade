import React, { useEffect, useRef, useState } from "react";
import { Pressable, Text, View } from "react-native";
import { useAgent, usePaseo, type PluginChatFooterItemProps } from "@getpaseo/plugin/client";
import { closeReminder, pendingPlans, recoverPlan } from "../shared/decisions.mjs";

type RowProps = { agentId: string; id: string; color: string };

function PlanRow({ agentId, id, color }: RowProps) {
  const paseo = usePaseo();
  const controller = useRef<AbortController | null>(null);
  const [text, setText] = useState("");
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState("");
  useEffect(() => () => controller.current?.abort(), []);

  async function toggle() {
    if (text || loading) {
      controller.current?.abort();
      setLoading(false);
      setText("");
      setNotice("");
      return;
    }
    const request = new AbortController();
    controller.current = request;
    setLoading(true);
    setNotice("");
    try {
      const body = await recoverPlan(paseo.agents.ref(agentId), agentId, id, request.signal);
      if (request.signal.aborted) return;
      if (body) setText(body);
      else setNotice("Plan unavailable. Reconnect and retry or check the transcript.");
    } catch {
      if (!request.signal.aborted) setNotice("Could not load the plan. Retry after reconnecting.");
    } finally {
      if (!request.signal.aborted) setLoading(false);
    }
  }

  async function resolve(choice: string) {
    try {
      if (!await closeReminder(paseo.agents.ref(agentId), agentId, id, choice)) {
        setNotice("Use the original plan card if it is still open. Otherwise refresh and retry.");
      }
    } catch {
      setNotice("Could not save your choice. Reconnect and retry.");
    }
  }

  return (
    <View style={{ padding: 10, gap: 8 }}>
      <Pressable accessibilityRole="button" onPress={toggle}>
        <Text style={{ color, fontWeight: "600" }}>
          {loading ? "Cancel loading plan" : text ? "Collapse pending plan" : "Review pending plan"}
        </Text>
      </Pressable>
      {text || notice ? <>
        {text ? <Text selectable style={{ color }}>{text}</Text> : null}
        <Text style={{ color }}>Use the original card or reply in chat. Closing this reminder never starts work.</Text>
        {text ? <Pressable accessibilityRole="button" onPress={() => resolve("decided-in-chat")}>
          <Text style={{ color, textDecorationLine: "underline" }}>Already decided in chat</Text>
        </Pressable> : null}
        <Pressable accessibilityRole="button" onPress={() => resolve("dismissed-reminder")}>
          <Text style={{ color, textDecorationLine: "underline" }}>Dismiss this reminder</Text>
        </Pressable>
      </> : null}
      {notice ? <Text style={{ color }}>{notice}</Text> : null}
    </View>
  );
}

export function DecisionFooter({ agentId, theme }: PluginChatFooterItemProps) {
  const metadata = useAgent(agentId, (agent) => agent.metadata);
  const ids = pendingPlans(metadata ?? {});
  if (!ids.length) return null;
  return <View>{ids.map((id) =>
    <PlanRow key={JSON.stringify([agentId, id])} agentId={agentId} id={id} color={theme.colors.foreground} />
  )}</View>;
}
