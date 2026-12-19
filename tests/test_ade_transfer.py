"""Unit and integration tests for bin/ade_transfer.py and bin/ade-transfer."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin"
if str(BIN_DIR) not in sys.path:
    sys.path.insert(0, str(BIN_DIR))

import ade_tell_all_local  # noqa: E402
import ade_transfer  # noqa: E402


OLD_LEAD_ID = "11111111-1111-4111-8111-111111111111"
NEW_LEAD_ID = "22222222-2222-4222-8222-222222222222"
SESSION_ID = "33333333-3333-4333-8333-333333333333"


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_git_repo_with_worktree(src_root: Path) -> Dict[str, Path]:
    """Create a real temp git repo + linked worktree + bash hook + symlink + secret/cache fixtures."""
    src_root.mkdir(parents=True, exist_ok=True)
    main_repo = src_root / "demo-repo"
    main_repo.mkdir()
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    subprocess.run(["git", "-C", str(main_repo), "init", "-b", "main"], check=True, capture_output=True, env=git_env)
    (main_repo / "README.md").write_text("# Demo Repo\n", encoding="utf-8")
    (main_repo / ".env").write_text("API_KEY=not-for-sync\n", encoding="utf-8")
    (main_repo / ".env.example").write_text("API_KEY=placeholder\n", encoding="utf-8")
    (main_repo / "app_credentials.json").write_text('{"token":"nope"}\n', encoding="utf-8")
    (main_repo / ".venv").mkdir()
    (main_repo / ".venv" / "marker.py").write_text("x = 1\n", encoding="utf-8")
    (main_repo / "node_modules").mkdir()
    (main_repo / "node_modules" / "pkg.js").write_text("module.exports = 1;\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(main_repo), "add", "README.md", ".env.example"],
        check=True,
        capture_output=True,
        env=git_env,
    )
    subprocess.run(
        ["git", "-C", str(main_repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
        env=git_env,
    )

    wt_dir = src_root / "demo-repo-wt"
    subprocess.run(
        ["git", "-C", str(main_repo), "worktree", "add", "-b", "feat-x", str(wt_dir)],
        check=True,
        capture_output=True,
        env=git_env,
    )

    # Hardcoded Homebrew bash hook with 0755 mode.
    hook = main_repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/opt/homebrew/bin/bash\nset -euo pipefail\nexit 0\n", encoding="utf-8")
    hook.chmod(0o755)

    # Absolute symlink under src_root pointing to README.md.
    os.symlink(str(main_repo / "README.md"), str(wt_dir / "README-link.md"))

    return {"main": main_repo, "wt": wt_dir, "hook": hook}


def _make_fake_tools(
    tmp_path: Path,
    *,
    src_root: Path,
    dst_root: Path,
    call_log: Path,
    state_cfg_path: Path,
    src_server: str = "srv-src",
    dst_server: str = "srv-dst",
    dst_host: str = "host-dst",
) -> Dict[str, Path]:
    """Build explicit executable fake ADE CLIs (injected via flags, never via PATH)."""
    fdir = tmp_path / "fake-tools"
    fdir.mkdir(exist_ok=True)
    retire_marker = tmp_path / "retired.marker"
    model_state_file = tmp_path / "model-state.json"
    model_state_file.write_text(json.dumps({NEW_LEAD_ID: {"model": "default-model", "permission_mode": "bypassPermissions"}}), encoding="utf-8")

    state_cfg_path.write_text(
        json.dumps({
            "parity_ok": True,
            "transfer_plan_eligible": True,
            "quiet_active": [],
            "model_set_fail": False,
            "model_readback_stale": False,
            "permission_mode": "bypassPermissions",
            "rebind_blockers": [],
            "coord_resource_free": True,
            "coord_claims": [],
            "bad_transferred_to": False,
            "bad_transferred_from": False,
            "lead_of_host": dst_host,
            "lead_of_server": dst_server,
            "lead_of_verified": True,
            "lead_of_id": NEW_LEAD_ID,
            "send_guard_exit": 3,
            "send_guard_action": "redirect",
            "send_guard_target": NEW_LEAD_ID,
            "send_guard_server": dst_server,
        }),
        encoding="utf-8",
    )

    parity = _write_exec(
        fdir / "fake-host-parity",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-host-parity", "argv": sys.argv[1:]}}) + "\\n")
srv = sys.argv[sys.argv.index("--expect-server") + 1]
ok = bool(cfg.get("parity_ok", True))
print(json.dumps({{"schema": "ade-host-parity-v1", "server_id": srv, "ok": ok, "missing": [] if ok else ["hook"]}}))
sys.exit(0 if ok else 2)
""",
    )

    tell_all = _write_exec(
        fdir / "fake-tell-all-local",
        f"""
import json, os, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
sub = sys.argv[1]
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-tell-all-local", "sub": sub, "argv": sys.argv[1:]}}) + "\\n")

if sub == "transfer-plan":
    out_idx = sys.argv.index("--output") + 1
    out_path = Path(sys.argv[out_idx])
    eligible = bool(cfg.get("transfer_plan_eligible", True))
    manifest = {{
        "version": 1,
        "source_server_id": {src_server!r},
        "dest_server_id": {dst_server!r},
        "dest_root": {str(dst_root)!r},
        "leads": [{OLD_LEAD_ID!r}],
        "eligible_for_native_set": eligible,
        "workspaces": [
            {{
                "source_workspace_id": "wks_main",
                "repo": "demo-repo",
                "box": "LEAD",
                "source_cwd": {str(src_root / 'demo-repo')!r},
                "destination_cwd": {str(dst_root / 'demo-repo')!r},
                "agents": [
                    {{
                        "old_agent_id": {OLD_LEAD_ID!r},
                        "session_id": {SESSION_ID!r},
                        "provider": "claude",
                        "model": "claude-opus-4-6",
                        "permission_mode": "bypassPermissions",
                    }}
                ],
            }},
            {{
                "source_workspace_id": "wks_wt",
                "repo": "demo-repo",
                "box": "WORKTREE",
                "source_cwd": {str(src_root / 'demo-repo-wt')!r},
                "destination_cwd": {str(dst_root / 'demo-repo-wt')!r},
                "agents": [],
            }},
        ],
        "coordination_roles": [],
    }}
    out_path.write_text(json.dumps(manifest), encoding="utf-8")
    os.chmod(out_path, 0o600)
    print(json.dumps(manifest))
    sys.exit(0 if eligible else 2)

if sub == "quiet":
    active = cfg.get("quiet_active", [])
    print(json.dumps({{"status": "quiet" if not active else "active", "active": active, "idle_count": 1}}))
    sys.exit(0)

if sub == "transfer-rebind":
    blockers = cfg.get("rebind_blockers", [])
    tfrom = "wrong:id" if cfg.get("bad_transferred_from") else f"{src_server}:{OLD_LEAD_ID}"
    tto = "wrong:id" if cfg.get("bad_transferred_to") else f"{dst_server}:{NEW_LEAD_ID}"
    res = {{
        "mode": "apply" if "--apply" in sys.argv else "dry-run",
        "dest_server_id": {dst_server!r},
        "blockers": blockers,
        "workspace_ids": {{"wks_main": "wks_dst_main"}},
        "lead_ids": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}},
        "label_updates": [
            {{
                "old_agent_id": {OLD_LEAD_ID!r},
                "new_agent_id": {NEW_LEAD_ID!r},
                "labels": {{"ade.transferred_from": tfrom}},
            }}
        ],
        "source_labels": {{
            {OLD_LEAD_ID!r}: {{
                "ade.transferred_to": tto,
                "ade.retired_to": {NEW_LEAD_ID!r},
            }}
        }},
        "coordination_actions": [
            {{
                "role_id": "role-demo-lead",
                "resource_free": bool(cfg.get("coord_resource_free", True)),
                "source_claim_ids": list(cfg.get("coord_claims", [])),
                "next_owner": {{"server": {dst_server!r}, "agent": {NEW_LEAD_ID!r}}},
            }}
        ],
    }}
    print(json.dumps(res))
    sys.exit(0 if not blockers else 2)

sys.exit(2)
""",
    )

    import_cmd = _write_exec(
        fdir / "fake-import",
        f"""
import json, sys
from pathlib import Path
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "import-cmd", "argv": sys.argv[1:]}}) + "\\n")
print(json.dumps({{"ok": True, "agent_map": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}}}}))
""",
    )

    set_model = _write_exec(
        fdir / "fake-paseo-set-model",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
mfile = Path({str(model_state_file)!r})
mstate = json.loads(mfile.read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "paseo-set-model", "argv": sys.argv[1:]}}) + "\\n")
cmd = sys.argv[1]
agent = sys.argv[2]
if cmd == "get":
    entry = mstate.get(agent, {{"model": "unknown"}})
    print(json.dumps({{"id": agent, "model": entry["model"], "permission_mode": cfg.get("permission_mode", "bypassPermissions")}}))
    sys.exit(0)
if cmd == "set":
    if cfg.get("model_set_fail"):
        print("failed to switch model", file=sys.stderr)
        sys.exit(4)
    new_model = sys.argv[3]
    if not cfg.get("model_readback_stale"):
        mstate[agent] = {{"model": new_model, "permission_mode": cfg.get("permission_mode", "bypassPermissions")}}
        mfile.write_text(json.dumps(mstate))
    print(json.dumps({{"ok": True, "id": agent, "model": new_model}}))
    sys.exit(0)
sys.exit(2)
""",
    )

    coord = _write_exec(
        fdir / "fake-ade-coord",
        f"""
import json, os, sys
req = json.load(sys.stdin)
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-coord", "argv": sys.argv[1:], "req": req, "paseo_agent_id": os.environ.get("PASEO_AGENT_ID")}}) + "\\n")
print(json.dumps({{"ok": True, "result": {{"role_id": req["role_id"], "status": "transferred"}}}}))
""",
    )

    lead_of = _write_exec(
        fdir / "fake-ade-lead-of",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-lead-of", "argv": sys.argv[1:]}}) + "\\n")
print(json.dumps({{
    "lead": cfg.get("lead_of_id"),
    "host": cfg.get("lead_of_host"),
    "server_id": cfg.get("lead_of_server"),
    "verified": cfg.get("lead_of_verified", True),
}}))
sys.exit(0)
""",
    )

    send_guard = _write_exec(
        fdir / "fake-ade-send-guard",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-send-guard", "argv": sys.argv[1:]}}) + "\\n")
print(json.dumps({{
    "action": cfg.get("send_guard_action", "redirect"),
    "target": cfg.get("send_guard_target"),
    "target_server_id": cfg.get("send_guard_server"),
    "reason": "transferred",
}}))
sys.exit(int(cfg.get("send_guard_exit", 3)))
""",
    )

    retire_cmd = _write_exec(
        fdir / "fake-retire",
        f"""
import json, sys
from pathlib import Path
req = json.load(sys.stdin)
Path({str(retire_marker)!r}).write_text(json.dumps(req), encoding="utf-8")
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "retire-cmd", "req": req}}) + "\\n")
print(json.dumps({{"ok": True, "retired": sorted(req.get("agent_map", {{}}).keys())}}))
""",
    )

    return {
        "parity": parity,
        "tell_all": tell_all,
        "import_cmd": import_cmd,
        "set_model": set_model,
        "coord": coord,
        "lead_of": lead_of,
        "send_guard": send_guard,
        "retire_cmd": retire_cmd,
        "retire_marker": retire_marker,
    }


def _read_calls(call_log: Path) -> List[Dict[str, Any]]:
    if not call_log.exists():
        return []
    return [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]


def _base_cli_args(
    *,
    state_dir: Path,
    src_root: Path,
    dst_root: Path,
    src_claude: Path,
    dst_claude: Path,
    tools: Dict[str, Path],
    transfer_id: str = "xfer-test-001",
) -> List[str]:
    return [
        "--state-dir", str(state_dir),
        "--transfer-id", transfer_id,
        "--repo", "demo-repo",
        "--source-host", "host-src",
        "--dest-host", "host-dst",
        "--dest-server-id", "srv-dst",
        "--source-root", str(src_root),
        "--dest-root", str(dst_root),
        "--src-claude-dir", str(src_claude),
        "--dest-claude-dir", str(dst_claude),
        "--ade-host-parity", str(tools["parity"]),
        "--ade-tell-all-local", str(tools["tell_all"]),
        "--import-cmd", str(tools["import_cmd"]),
        "--paseo-set-model", str(tools["set_model"]),
        "--ade-coord", str(tools["coord"]),
        "--ade-lead-of", str(tools["lead_of"]),
        "--ade-send-guard", str(tools["send_guard"]),
        "--retire-cmd", str(tools["retire_cmd"]),
        "--json",
    ]


def _seed_claude_transcript(src_claude: Path, old_cwd: Path) -> Path:
    slug = ade_transfer.claude_project_slug(str(old_cwd))
    tdir = src_claude / "projects" / slug
    tdir.mkdir(parents=True, exist_ok=True)
    tfile = tdir / f"{SESSION_ID}.jsonl"
    lines = [
        json.dumps({"type": "user", "cwd": str(old_cwd), "text": "hello"}),
        json.dumps({"type": "tool", "meta": {"cwd": f"{old_cwd}/subdir"}, "other": "keep"}),
    ]
    tfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tfile


# ---------------------------------------------------------------------------
# End-to-end tests: plan, dry-run, apply, status, and resumability
# ---------------------------------------------------------------------------


def test_end_to_end_plan_dry_run_apply_and_status(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
    )

    # 1. `plan` prints 6-stage deterministic plan without mutating destination or calling external CLIs.
    plan_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "plan", *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert plan_proc.returncode == 0, plan_proc.stderr
    plan_json = json.loads(plan_proc.stdout)
    assert plan_json["schema"] == ade_transfer.PLAN_SCHEMA
    assert [s["stage"] for s in plan_json["stages"]] == list(ade_transfer.STAGES)
    assert not dst_root.exists()
    assert not tools["retire_marker"].exists()

    # 2. `run` (default `--dry-run`) performs zero mutations on destination and marks stages skipped_dry_run.
    dry_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_proc.returncode == 0, dry_proc.stderr
    dry_ledger = json.loads(dry_proc.stdout)
    assert dry_ledger["mode"] == "dry-run"
    for stage in ade_transfer.STAGES:
        assert dry_ledger["stages"][stage]["status"] == ade_transfer.STAGE_STATUS_SKIPPED_DRY_RUN
    assert not dst_root.exists()
    assert not tools["retire_marker"].exists()
    dry_calls = _read_calls(call_log)
    assert all(c["tool"] not in ("ade-coord", "retire-cmd", "ade-lead-of", "ade-send-guard") for c in dry_calls)

    # 3. `run --apply --resume` executes all 6 mutating stages (since dry-run stages are not `done`).
    call_log.unlink()
    apply_env = {**os.environ, "PASEO_AGENT_ID": OLD_LEAD_ID}
    apply_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-test-001", *base],
        capture_output=True,
        text=True,
        check=False,
        env=apply_env,
    )
    assert apply_proc.returncode == 0, apply_proc.stderr
    apply_ledger = json.loads(apply_proc.stdout)
    assert apply_ledger["schema"] == ade_transfer.LEDGER_SCHEMA
    assert apply_ledger["mode"] == "apply"
    for stage in ade_transfer.STAGES:
        assert apply_ledger["stages"][stage]["status"] == ade_transfer.STAGE_STATUS_DONE

    # Verify secret/cache exclusions and worktree/hook/symlink rewrites on destination.
    assert (dst_root / "demo-repo" / "README.md").is_file()
    assert (dst_root / "demo-repo" / ".env.example").is_file()
    assert not (dst_root / "demo-repo" / ".env").exists()
    assert not (dst_root / "demo-repo" / "app_credentials.json").exists()
    assert not (dst_root / "demo-repo" / ".venv").exists()
    assert not (dst_root / "demo-repo" / "node_modules").exists()

    dst_wt_git = (dst_root / "demo-repo-wt" / ".git").read_text(encoding="utf-8")
    assert str(dst_root) in dst_wt_git
    assert str(src_root) not in dst_wt_git
    dst_hook = dst_root / "demo-repo" / ".git" / "hooks" / "pre-commit"
    assert dst_hook.read_text(encoding="utf-8").startswith("#!/usr/bin/env bash\n")
    assert stat.S_IMODE(dst_hook.stat().st_mode) & stat.S_IXUSR
    assert os.readlink(dst_root / "demo-repo-wt" / "README-link.md") == str(dst_root / "demo-repo" / "README.md")

    # Verify rewritten Claude transcript exists under sanitized destination slug with mode 0600.
    dst_slug = ade_transfer.claude_project_slug(str(dst_root / "demo-repo"))
    dst_transcript = dst_claude / "projects" / dst_slug / f"{SESSION_ID}.jsonl"
    assert dst_transcript.is_file()
    assert stat.S_IMODE(dst_transcript.stat().st_mode) == 0o600
    tlines = [json.loads(ln) for ln in dst_transcript.read_text(encoding="utf-8").splitlines()]
    assert tlines[0]["cwd"] == str(dst_root / "demo-repo")
    assert tlines[1]["meta"]["cwd"] == f"{dst_root / 'demo-repo'}/subdir"

    # Verify explicit model restoration happened via paseo-set-model set + readback.
    calls = _read_calls(call_log)
    set_calls = [c for c in calls if c["tool"] == "paseo-set-model" and c["argv"][0] == "set"]
    assert len(set_calls) == 1
    assert set_calls[0]["argv"] == ["set", NEW_LEAD_ID, "claude-opus-4-6", "--host", "host-dst"]

    # Verify ade-coord ran with PASEO_AGENT_ID unset and resource_free=True.
    coord_calls = [c for c in calls if c["tool"] == "ade-coord"]
    assert len(coord_calls) == 1
    assert coord_calls[0]["paseo_agent_id"] is None
    assert coord_calls[0]["req"]["resource_free"] is True
    assert coord_calls[0]["req"]["next_owner"]["agent"] == NEW_LEAD_ID

    # Verify source retirement ran AFTER destination verification.
    assert tools["retire_marker"].is_file()

    # 4. `status` subcommand returns accurate ledger state.
    st_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "status", "--state-dir", str(state_dir), "--transfer-id", "xfer-test-001", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert st_proc.returncode == 0, st_proc.stderr
    assert json.loads(st_proc.stdout)["stages"]["verify_retire_source"]["artifacts"]["source_retired"] is True


def test_resumability_skips_completed_stages_after_stage4_failure(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Inject Stage 4 failure (`paseo-set-model set` exits 4).
    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    cfg["model_set_fail"] = True
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-resume-01",
    )
    first = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert first.returncode == ade_transfer.EXIT_ERROR
    assert "paseo-set-model set failed" in first.stderr

    ledger = ade_transfer.load_ledger(state_dir / "xfer-resume-01.json")
    assert ledger["stages"]["preflight_parity"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["quiesce_fence"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["sync_repo_worktrees"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["stage_transcripts_import"]["status"] == ade_transfer.STAGE_STATUS_FAILED
    assert ledger["stages"]["rebind_labels_coord"]["status"] == ade_transfer.STAGE_STATUS_PENDING
    assert ledger["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_PENDING
    assert not tools["retire_marker"].exists()

    # Clear the fault and resume via `--resume` — stages 1..3 must NOT be re-executed.
    cfg["model_set_fail"] = False
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
    call_log.unlink()

    resumed = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--resume",
            "xfer-resume-01",
            "--state-dir", str(state_dir),
            "--src-claude-dir", str(src_claude),
            "--dest-claude-dir", str(dst_claude),
            "--ade-host-parity", str(tools["parity"]),
            "--ade-tell-all-local", str(tools["tell_all"]),
            "--import-cmd", str(tools["import_cmd"]),
            "--paseo-set-model", str(tools["set_model"]),
            "--ade-coord", str(tools["coord"]),
            "--ade-lead-of", str(tools["lead_of"]),
            "--ade-send-guard", str(tools["send_guard"]),
            "--retire-cmd", str(tools["retire_cmd"]),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resumed.returncode == 0, resumed.stderr
    resumed_calls = _read_calls(call_log)
    assert not any(c["tool"] == "ade-host-parity" for c in resumed_calls)
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") in ("transfer-plan", "quiet") for c in resumed_calls)
    assert any(c["tool"] == "paseo-set-model" and c["argv"][0] == "set" for c in resumed_calls)
    assert any(c["tool"] == "ade-tell-all-local" and c.get("sub") == "transfer-rebind" for c in resumed_calls)
    assert tools["retire_marker"].is_file()


# ---------------------------------------------------------------------------
# Direct unit tests: git worktree rewrites, sync_deny, HEAD parity, rsync
# ---------------------------------------------------------------------------


def test_git_worktree_rewrite_idempotent_and_head_parity_mismatch_fails(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    dst_root = tmp_path / "dst"
    repos = _make_git_repo_with_worktree(src_root)
    policy = ade_transfer.load_sync_deny_policy()

    copy_res = ade_transfer.copy_safe_tree(src_root, dst_root, policy)
    assert copy_res["copied"] > 0
    excluded_secret_paths = {item["path"] for item in copy_res["excluded_secret"]}
    assert "demo-repo/.env" in excluded_secret_paths
    assert "demo-repo/app_credentials.json" in excluded_secret_paths
    assert "demo-repo/.venv" in copy_res["excluded_cache"]
    assert "demo-repo/node_modules" in copy_res["excluded_cache"]

    ptr1 = ade_transfer.rewrite_git_pointers(dst_root, str(src_root), str(dst_root))
    assert len(ptr1["rewritten"]) == 2
    ptr2 = ade_transfer.rewrite_git_pointers(dst_root, str(src_root), str(dst_root))
    assert ptr2["rewritten"] == []

    hk1 = ade_transfer.rewrite_hook_shebangs(dst_root, str(src_root), str(dst_root))
    assert len(hk1["rewritten"]) == 1
    assert hk1["rewritten"][0]["after"] == "#!/usr/bin/env bash"
    hk2 = ade_transfer.rewrite_hook_shebangs(dst_root, str(src_root), str(dst_root))
    assert hk2["rewritten"] == []

    sym1 = ade_transfer.rewrite_symlinks(dst_root, str(src_root), str(dst_root))
    assert len(sym1["rewritten"]) == 1

    # Verify HEAD parity passes for both main repo and linked worktree.
    parity = ade_transfer.verify_head_parity(
        {"main": repos["main"], "wt": repos["wt"]},
        {"main": dst_root / "demo-repo", "wt": dst_root / "demo-repo-wt"},
    )
    assert parity["ok"] is True

    # Introduce a divergent commit on destination and verify fail-closed HEAD mismatch.
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    (dst_root / "demo-repo" / "diverge.txt").write_text("drift\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(dst_root / "demo-repo"), "add", "diverge.txt"], check=True, capture_output=True, env=git_env)
    subprocess.run(["git", "-C", str(dst_root / "demo-repo"), "commit", "-m", "drift"], check=True, capture_output=True, env=git_env)
    with pytest.raises(ade_transfer.TransferError, match="HEAD parity mismatch"):
        ade_transfer.verify_head_parity(
            {"main": repos["main"]},
            {"main": dst_root / "demo-repo"},
        )


def test_sync_refuses_escaping_and_secret_symlinks_and_builds_rsync_args(tmp_path: Path) -> None:
    policy = ade_transfer.load_sync_deny_policy()

    # Pure-stdlib TOML fallback matches real config/fleet.toml patterns.
    fallback = ade_transfer._parse_fleet_sync_deny_fallback((ROOT / "config" / "fleet.toml").read_text(encoding="utf-8"))
    assert tuple(fallback) == policy.fleet_deny_patterns

    # Escaping relative symlink refused.
    src_a = tmp_path / "src-escape"
    src_a.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("hi\n", encoding="utf-8")
    os.symlink("../outside.txt", str(src_a / "escape-link"))
    with pytest.raises(ade_transfer.TransferError, match="escapes source root"):
        ade_transfer.copy_safe_tree(src_a, tmp_path / "dst-a", policy)

    # Symlink targeting secret-denied file refused.
    src_b = tmp_path / "src-secret-link"
    src_b.mkdir()
    secret = tmp_path / "private.key"
    secret.write_text("SECRET\n", encoding="utf-8")
    os.symlink(str(secret), str(src_b / "innocent.txt"))
    with pytest.raises(ade_transfer.TransferError, match="secret-denied"):
        ade_transfer.copy_safe_tree(src_b, tmp_path / "dst-b", policy)

    # Deterministic rsync argv includes -rltDz --executability --no-perms and --exclude rules.
    rsync_argv = ade_transfer.build_rsync_args(src_a, "host-dst:/srv/dst/", policy, rsync_bin="/usr/bin/rsync", dry_run=True)
    assert rsync_argv[:5] == ["/usr/bin/rsync", "-rltDz", "--executability", "--no-perms", "--dry-run"]
    assert ".venv" in rsync_argv
    assert ".env" in rsync_argv
    assert "*credentials*" in rsync_argv


# ---------------------------------------------------------------------------
# Transcript cwd & Claude project slug tests
# ---------------------------------------------------------------------------


def test_claude_project_slug_matches_ade_tell_all_local_including_long_paths() -> None:
    samples = [
        "/srv/work/my_repo",
        "/opt/projects/a.b-c_d/sub dir",
        "/very/long/" + "/".join(f"segment_{i:02d}" for i in range(40)),
    ]
    for path in samples:
        assert ade_transfer.claude_project_slug(path) == ade_tell_all_local.claude_project(path)


def test_transcript_rewrite_malformed_json_and_symlink_fail_closed(tmp_path: Path) -> None:
    bad_src = tmp_path / "bad.jsonl"
    bad_src.write_text('{"cwd":"/old/a"}\n{not-valid-json\n', encoding="utf-8")
    dst = tmp_path / "out.jsonl"
    with pytest.raises(ade_transfer.TransferError, match="malformed JSON"):
        ade_transfer.rewrite_transcript_jsonl(bad_src, dst, "/old/a", "/new/a")
    assert not dst.exists()

    good_src = tmp_path / "good.jsonl"
    good_src.write_text('{"cwd":"/old/a"}\n', encoding="utf-8")
    sym_src = tmp_path / "sym.jsonl"
    os.symlink(str(good_src), str(sym_src))
    with pytest.raises(ade_transfer.TransferValidationError, match="refusing symlink"):
        ade_transfer.rewrite_transcript_jsonl(sym_src, dst, "/old/a", "/new/a")


# ---------------------------------------------------------------------------
# Fail-closed Stage 4, Stage 5, Stage 6 safety gates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cfg_override", "expected_err"),
    [
        ({"parity_ok": False}, "ade-host-parity failed"),
        ({"transfer_plan_eligible": False}, "transfer-plan refused"),
        ({"quiet_active": ["agent-busy"]}, "quiesce incomplete"),
        ({"model_readback_stale": True}, "model restore readback mismatch"),
        ({"permission_mode": "default"}, "permission mode mismatch"),
        ({"rebind_blockers": [{"reason": "missing_dest"}]}, "transfer-rebind failed"),
        ({"coord_claims": ["claim-1"]}, "non-resource-free role"),
        ({"coord_resource_free": False}, "non-resource-free role"),
        ({"bad_transferred_from": True}, "ade.transferred_from mismatch"),
        ({"bad_transferred_to": True}, "ade.transferred_to mismatch"),
        ({"lead_of_host": "host-src"}, "refusing source retirement"),
        ({"lead_of_server": "srv-wrong"}, "refusing source retirement"),
        ({"lead_of_verified": False}, "refusing source retirement"),
        ({"send_guard_exit": 4, "send_guard_action": "refuse"}, "refusing source retirement"),
        ({"send_guard_target": OLD_LEAD_ID}, "refusing source retirement"),
        ({"send_guard_server": "srv-wrong"}, "refusing source retirement"),
    ],
)
def test_fail_closed_gates_prevent_source_retirement(
    tmp_path: Path,
    cfg_override: Dict[str, Any],
    expected_err: str,
) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    cfg.update(cfg_override)
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-gate-test",
    )
    proc = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert proc.returncode == ade_transfer.EXIT_ERROR
    assert expected_err in proc.stderr
    assert not tools["retire_marker"].exists()


def test_resumability_via_explicit_ledger_after_stage3_failure_and_human_outputs(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Plant an escaping relative symlink in src_root to force Stage 3 failure.
    outside = tmp_path / "outside-file.txt"
    outside.write_text("escape\n", encoding="utf-8")
    bad_link = src_root / "demo-repo" / "bad-escape-link"
    os.symlink("../../outside-file.txt", str(bad_link))

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-stage3-resume",
    )
    first = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert first.returncode == ade_transfer.EXIT_ERROR
    assert "escapes source root" in first.stderr

    ledger_path = state_dir / "xfer-stage3-resume.json"
    ledger = ade_transfer.load_ledger(ledger_path)
    assert ledger["stages"]["preflight_parity"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["quiesce_fence"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["sync_repo_worktrees"]["status"] == ade_transfer.STAGE_STATUS_FAILED

    # Remove bad symlink and resume via `--ledger <path>`.
    bad_link.unlink()
    call_log.unlink()
    resumed = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--ledger", str(ledger_path),
            "--src-claude-dir", str(src_claude),
            "--dest-claude-dir", str(dst_claude),
            "--ade-host-parity", str(tools["parity"]),
            "--ade-tell-all-local", str(tools["tell_all"]),
            "--import-cmd", str(tools["import_cmd"]),
            "--paseo-set-model", str(tools["set_model"]),
            "--ade-coord", str(tools["coord"]),
            "--ade-lead-of", str(tools["lead_of"]),
            "--ade-send-guard", str(tools["send_guard"]),
            "--retire-cmd", str(tools["retire_cmd"]),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resumed.returncode == 0, resumed.stderr
    assert "verify_retire_source: done" in resumed.stdout
    resumed_calls = _read_calls(call_log)
    assert not any(c["tool"] == "ade-host-parity" for c in resumed_calls)
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") in ("transfer-plan", "quiet") for c in resumed_calls)
    assert tools["retire_marker"].is_file()

    # Human-readable `status` and `run --plan` output.
    st_human = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "status", "--ledger", str(ledger_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert st_human.returncode == 0
    assert "transfer: xfer-stage3-resume" in st_human.stdout

    plan_human = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--plan",
            "--repo", "demo-repo",
            "--source-host", "host-src",
            "--dest-host", "host-dst",
            "--dest-server-id", "srv-dst",
            "--source-root", str(src_root),
            "--dest-root", str(dst_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert plan_human.returncode == 0
    assert "1. preflight_parity" in plan_human.stdout
    assert "6. verify_retire_source" in plan_human.stdout


# ---------------------------------------------------------------------------
# Ledger security: 0700 dir, 0600 file, symlink refusal, bad IDs, flock
# ---------------------------------------------------------------------------


def test_ledger_security_permissions_symlinks_bad_ids_and_concurrent_flock(tmp_path: Path) -> None:
    state_dir = tmp_path / "secure-state"
    lpath = ade_transfer.ledger_path_for(state_dir, "xfer-sec-01")
    ledger = ade_transfer.init_ledger(
        transfer_id="xfer-sec-01",
        repo="demo-repo",
        source_host="host-a",
        dest_host="host-b",
        dest_server_id="srv-b",
        source_root="/srv/src",
        dest_root="/srv/dst",
        mode="plan",
    )
    ade_transfer.save_ledger(lpath, ledger)
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(lpath.stat().st_mode) == 0o600

    # Permissive ledger file (0644) refused.
    lpath.chmod(0o644)
    with pytest.raises(ade_transfer.TransferValidationError, match="too permissive"):
        ade_transfer.load_ledger(lpath)
    lpath.chmod(0o600)

    # Permissive state dir (0755) refused.
    state_dir.chmod(0o755)
    with pytest.raises(ade_transfer.TransferValidationError, match="too permissive"):
        ade_transfer.ensure_state_dir(state_dir)
    state_dir.chmod(0o700)

    # Symlink state dir refused.
    sym_dir = tmp_path / "sym-state"
    os.symlink(str(state_dir), str(sym_dir))
    with pytest.raises(ade_transfer.TransferValidationError, match="refusing symlink"):
        ade_transfer.ensure_state_dir(sym_dir)

    # Symlink ledger file refused.
    sym_ledger = state_dir / "xfer-sym.json"
    os.symlink(str(lpath), str(sym_ledger))
    with pytest.raises(ade_transfer.TransferValidationError, match="refusing symlink"):
        ade_transfer.load_ledger(sym_ledger)

    # Invalid transfer_id refused fail-closed.
    for bad_id in ("../escape", "a/b", "bad\nid", "-leading-dash", ""):
        with pytest.raises(ade_transfer.TransferValidationError):
            ade_transfer.validate_transfer_id(bad_id)

    # Concurrent flock contention returns EXIT_LOCKED (3) immediately.
    with ade_transfer.transfer_lock(state_dir, "xfer-locked"):
        proc = subprocess.run(
            [
                str(BIN_DIR / "ade-transfer"),
                "plan",
                "--write-ledger",
                "--state-dir", str(state_dir),
                "--transfer-id", "xfer-locked",
                "--repo", "demo-repo",
                "--source-host", "host-a",
                "--dest-host", "host-b",
                "--dest-server-id", "srv-b",
                "--source-root", "/srv/src",
                "--dest-root", "/srv/dst",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == ade_transfer.EXIT_LOCKED
        assert "concurrent transfer run already holds lock" in proc.stderr
