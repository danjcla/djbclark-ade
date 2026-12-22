"""Offline tests for Baton writer quota decisions and the plugin node suite."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "bin" / "ade_baton_writer_quota.py"
PLUGIN = ROOT / "plugins" / "ade-baton-writer-quota"
NODE = shutil.which("node")


def _run_decide(quota: dict, provider_model: str, thinking: str | None, tmp: Path) -> dict:
    path = tmp / "quota.json"
    path.write_text(json.dumps(quota), encoding="utf-8")
    env = os.environ.copy()
    env["ADE_BATON_WRITER_QUOTA_JSON"] = str(path)
    args = [sys.executable, "-I", str(HELPER), "decide", "--provider-model", provider_model, "--json"]
    if thinking:
        args.extend(["--thinking", thinking])
    result = subprocess.run(args, capture_output=True, text=True, timeout=30, env=env, check=False)
    payload = json.loads(result.stdout)
    payload["_rc"] = result.returncode
    return payload


def test_keep_when_profile_pool_has_headroom(tmp_path: Path):
    quota = {"grok": {"remaining": 69.0}, "claude-mit": {"remaining": 94.0}}
    got = _run_decide(quota, "grok/grok-4.7", "low", tmp_path)
    assert got["action"] == "keep"
    assert got["pool"] == "grok"
    assert got["_rc"] == 0


def test_fallback_when_profile_pool_is_depleted(tmp_path: Path):
    quota = {
        "grok": {"remaining": 0.0},
        "claude": {"remaining": 0.0},
        "claude-mit": {"remaining": 94.0},
        "cursor": {"remaining": 0.0},
    }
    got = _run_decide(quota, "grok/grok-4.7", "low", tmp_path)
    assert got["action"] == "fallback"
    assert got["providerModel"] == "claude-mit/claude-haiku-5-5"
    assert got["_rc"] == 0


def test_refuse_when_no_writer_pool_has_room(tmp_path: Path):
    quota = {
        "grok": {"remaining": 4.0},
        "claude": {"remaining": 0.0},
        "claude-mit": {"remaining": 10.0},
        "cursor": {"remaining": 0.0},
    }
    got = _run_decide(quota, "grok/grok-4.7", "low", tmp_path)
    assert got["action"] == "refuse"
    assert got["_rc"] == 3


def test_refuse_when_remaining_is_not_finite(tmp_path: Path):
    quota = {"grok": {"remaining": float("inf")}, "claude-mit": {"remaining": 94.0}}
    got = _run_decide(quota, "grok/grok-4.7", "low", tmp_path)
    assert got["action"] == "refuse"
    assert got["reason"] == "pool grok unmeasured"
    assert got["_rc"] == 3


def test_empty_handoff_profile_id_does_not_substitute_default(tmp_path: Path):
    home = tmp_path / "home"
    settings = home / ".paseo" / "plugin-settings" / "baton"
    settings.mkdir(parents=True)
    (settings / "baton.json").write_text(json.dumps({"values": {"handoffProfileId": ""}}), encoding="utf-8")
    (home / ".paseo" / "config.json").write_text(
        json.dumps({"daemon": {"agentProfiles": [{"id": "baton-handoff-writer", "provider": "grok", "model": "grok-4.7"}]}}),
        encoding="utf-8",
    )
    sys.path.insert(0, str(ROOT / "bin"))
    import ade_baton_writer_quota as quota  # noqa: E402

    assert quota.read_baton_profile(home) is None


def test_refuse_when_quota_file_missing(tmp_path: Path):
    env = os.environ.copy()
    env["ADE_BATON_WRITER_QUOTA_JSON"] = str(tmp_path / "missing.json")
    result = subprocess.run(
        [sys.executable, "-I", str(HELPER), "decide", "--provider-model", "grok/grok-4.7", "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )
    assert result.returncode != 0


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_ade_baton_writer_quota_node_suite():
    result = subprocess.run(
        [NODE, "--test", "server/quota-lib.test.mjs"],
        cwd=PLUGIN,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
