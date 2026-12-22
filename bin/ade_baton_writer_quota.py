#!/usr/bin/env python3
"""Quota check and healthy fallback for Baton handoff-writer launches.

Solves: Baton launches `[Handoff writer]` from a saved profile with no quota
read, so a depleted pool kills the writer. This helper reads pool headroom and
either keeps the profile, rewrites to a healthy writer pool, or refuses so
Baton can write its mechanical fallback.

Fork 13 `agent.create.before` carries config, env, metadata and workspaceId,
not labels or title. Callers identify a writer from those marks when present
and otherwise from Baton's persisted writing entry for the create workspace.
An empty `handoffProfileId` means Baton uses the idle agent's own model.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path
from typing import Any

BIN = Path(__file__).resolve().parent
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

FLOOR = 15.0
WRITER_TITLE = "[Handoff writer]"
WRITER_LABEL = "baton-writer"

# Cheap writer models only. Family globs are left out so a fallback is a
# concrete Paseo provider/model the create hook can write.
FALLBACKS: tuple[dict[str, str | None], ...] = (
    {"pool": "grok", "provider": "grok", "model": "grok-4.7", "thinking": "low"},
    {"pool": "claude-mit", "provider": "claude-mit", "model": "claude-haiku-5-5", "thinking": "low"},
    {"pool": "claude", "provider": "claude", "model": "haiku", "thinking": "low"},
    {"pool": "cursor", "provider": "cursor", "model": "composer-2.5", "thinking": None},
)


def split_provider_model(provider_model: str, model: str | None = None) -> tuple[str, str]:
    raw = (provider_model or "").strip()
    extra = (model or "").strip()
    if extra:
        provider = raw.split("/", 1)[0] if raw else ""
        return provider, extra
    if "/" in raw:
        provider, rest = raw.split("/", 1)
        return provider, rest
    return raw, ""


def pool_for(provider: str, model: str) -> str:
    try:
        import route_agent
    except Exception:  # noqa: BLE001 - helper still maps the known writer providers
        route_agent = None  # type: ignore[assignment]
    if route_agent is not None:
        name = route_agent.dispatch_service_name(provider, model or None)
        if name:
            return name
    if provider == "cursor" and model.startswith("grok"):
        return "cursor-grok"
    return provider


def remaining_of(quota: dict[str, Any], pool: str) -> float | None:
    info = quota.get(pool)
    if not isinstance(info, dict):
        return None
    raw = info.get("remaining")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    value = float(raw)
    if not math.isfinite(value):
        return None
    return value


def load_quota() -> dict[str, Any] | None:
    canned = os.environ.get("ADE_BATON_WRITER_QUOTA_JSON")
    if canned:
        path = Path(canned)
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("ADE_BATON_WRITER_QUOTA_JSON must be a JSON object")
        return data
    try:
        import route_agent
    except Exception:  # noqa: BLE001
        return None
    quota, _age = route_agent.load_snapshot(bypass_memo=True)
    return quota if isinstance(quota, dict) and quota else None


def decide(
    provider_model: str,
    *,
    model: str | None = None,
    thinking: str | None = None,
    quota: dict[str, Any] | None = None,
    floor: float = FLOOR,
) -> dict[str, Any]:
    provider, resolved_model = split_provider_model(provider_model, model)
    pool = pool_for(provider, resolved_model)
    if quota is None:
        quota = load_quota()
    if not isinstance(quota, dict) or not quota:
        return {
            "action": "refuse",
            "reason": "quota unreadable",
            "pool": pool,
            "remaining": None,
            "provider": provider,
            "model": resolved_model,
            "thinking": thinking,
        }
    remaining = remaining_of(quota, pool)
    if remaining is None:
        return {
            "action": "refuse",
            "reason": f"pool {pool} unmeasured",
            "pool": pool,
            "remaining": None,
            "provider": provider,
            "model": resolved_model,
            "thinking": thinking,
        }
    if remaining >= floor:
        return {
            "action": "keep",
            "reason": f"{pool} {remaining:g}% left",
            "pool": pool,
            "remaining": remaining,
            "provider": provider,
            "model": resolved_model,
            "thinking": thinking,
            "providerModel": f"{provider}/{resolved_model}" if resolved_model else provider,
        }
    for cand in FALLBACKS:
        cand_pool = str(cand["pool"])
        cand_left = remaining_of(quota, cand_pool)
        if cand_left is None or cand_left < floor:
            continue
        if cand_pool == pool:
            continue
        cand_provider = str(cand["provider"])
        cand_model = str(cand["model"])
        cand_thinking = cand["thinking"]
        return {
            "action": "fallback",
            "reason": f"{pool} {remaining:g}% left; fallback {cand_pool} {cand_left:g}%",
            "pool": cand_pool,
            "remaining": cand_left,
            "from_pool": pool,
            "from_remaining": remaining,
            "provider": cand_provider,
            "model": cand_model,
            "thinking": cand_thinking,
            "providerModel": f"{cand_provider}/{cand_model}",
        }
    return {
        "action": "refuse",
        "reason": f"{pool} {remaining:g}% left; no healthy writer pool",
        "pool": pool,
        "remaining": remaining,
        "provider": provider,
        "model": resolved_model,
        "thinking": thinking,
    }


def read_baton_profile(home: Path | None = None) -> dict[str, Any] | None:
    root = home or Path.home()
    settings_path = root / ".paseo" / "plugin-settings" / "baton" / "baton.json"
    config_path = root / ".paseo" / "config.json"
    profile_id = ""
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        values = settings.get("values") if isinstance(settings, dict) else None
        if isinstance(values, dict) and isinstance(values.get("handoffProfileId"), str):
            profile_id = values["handoffProfileId"].strip()
    except (OSError, json.JSONDecodeError):
        pass
    if not profile_id:
        return None
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    daemon = config.get("daemon") if isinstance(config, dict) else None
    profiles = None
    if isinstance(daemon, dict):
        profiles = daemon.get("agentProfiles")
    if profiles is None and isinstance(config, dict):
        profiles = config.get("agentProfiles")
    if not isinstance(profiles, list):
        return None
    for row in profiles:
        if isinstance(row, dict) and row.get("id") == profile_id:
            return {
                "id": profile_id,
                "provider": row.get("provider"),
                "model": row.get("model"),
                "thinkingOptionId": row.get("thinkingOptionId"),
            }
    return None


def profile_provider_model(profile: dict[str, Any] | None) -> str:
    if not profile:
        return ""
    provider = str(profile.get("provider") or "").strip()
    model = str(profile.get("model") or "").strip()
    if provider and model:
        return f"{provider}/{model}"
    return provider


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    decide_p = sub.add_parser("decide", help="keep, fallback, or refuse a writer launch")
    decide_p.add_argument("--provider-model", required=True)
    decide_p.add_argument("--model", default=None)
    decide_p.add_argument("--thinking", default=None)
    decide_p.add_argument("--json", action="store_true")
    sub.add_parser("profile", help="print the live Baton handoff profile")
    args = parser.parse_args(argv)
    if args.cmd == "profile":
        profile = read_baton_profile()
        json.dump(profile or {}, sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        return 0 if profile else 1
    result = decide(args.provider_model, model=args.model, thinking=args.thinking)
    json.dump(result, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if result.get("action") != "refuse" else 3


if __name__ == "__main__":
    sys.exit(main())
