"""ade-lead-of set verifies the agent across the Paseo fleet before writing."""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_lead_of as lead_of  # noqa: E402
import ade_paseo_client as pc  # noqa: E402

A = "23b7ee0b-3917-4325-83ad-dc5453d9525c"
OLD = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def agent(*, archived=False, ident=A):
    return {
        "id": ident, "archivedAt": "2026-12-29T00:00:00Z" if archived else None,
        "status": "closed", "labels": {}, "cwd": "/src/project", "title": "LEAD project",
    }


@pytest.fixture
def fleet_env(tmp_path, monkeypatch):
    for key in ("ADE_PASEO_URL", "ADE_PASEO_TRANSPORT", "ADE_REPO_LEADS_DIR"):
        monkeypatch.delenv(key, raising=False)
    state, records, home = tmp_path / "state", tmp_path / "records", tmp_path / "paseo"
    home.mkdir()
    w = SimpleNamespace(
        rows={"srv_local": {}, "srv_dann": {}, "srv_bigmac": {}},
        status={"srv_dann": "online", "srv_bigmac": "online"},
        returned={"srv_dann": "srv_dann", "srv_bigmac": "srv_bigmac"},
        errors={}, connect_error=None, client_envs=[],
        records=records, home=home,
    )

    def fetch(server, ident):
        if server in w.errors:
            raise w.errors[server]
        if ident not in w.rows[server]:
            raise pc.AgentNotFoundError(ident)
        return w.rows[server][ident]

    @contextmanager
    def routed(server):
        yield SimpleNamespace(
            server_info={"serverId": w.returned[server]},
            fetch_agent=lambda ident: fetch(server, ident),
        )

    def connect():
        if w.connect_error:
            raise w.connect_error

    root = SimpleNamespace(
        server_info={"serverId": "srv_local"},
        connect=connect, close=lambda: None,
        host_directory=lambda: {
            "self": {"serverId": "srv_local", "name": "vps-hub"},
            "hosts": [
                {"serverId": "srv_dann", "name": "dann", "enabled": True, "status": w.status["srv_dann"]},
                {"serverId": "srv_bigmac", "name": "bigmac", "enabled": True, "status": w.status["srv_bigmac"]},
            ],
        },
        fetch_agent=lambda ident: fetch("srv_local", ident),
        routed=routed,
    )

    def client(*, env=None, timeout=5):
        w.client_envs.append(dict(env or {}))
        return SimpleNamespace(websocket=lambda: root)

    monkeypatch.setattr(pc, "PaseoClient", client)

    def no_local_fallback(*_args, **_kwargs):
        raise AssertionError("daemon-mode set must use the fleet lookup")

    monkeypatch.setattr(lead_of, "paseo_inspect_fn", no_local_fallback)
    argv = ["--state-dir", str(state), "--repo-leads-dir", str(records), "--paseo-home", str(home), "set", "project"]
    w.run = lambda *extra: lead_of.main([*argv, A, *extra])
    w.path = records / "project.json"
    lead_of.write_repo_lead("project", OLD, source="manual", repo_leads_dir=records, state_dir=state, home=home)
    w.before = w.path.read_bytes()
    return w


@pytest.mark.parametrize("server", ["srv_local", "srv_dann"])
def test_set_records_unique_live_agent_on_local_or_remote_host(fleet_env, server):
    w = fleet_env
    w.rows[server][A] = agent()
    assert w.run() == lead_of.EXIT_OK
    rec = json.loads(w.path.read_text())
    assert rec["lead"] == A
    assert rec["cwd"] == "/src/project"
    assert w.client_envs[0]["PASEO_HOME"] == str(w.home)


def test_set_refuses_archived_remote_agent(fleet_env, capsys):
    w = fleet_env
    w.rows["srv_dann"][A] = agent(archived=True)
    assert w.run() == lead_of.EXIT_NOT_FOUND
    assert "refusing to record archived agent" in capsys.readouterr().err
    assert w.path.read_bytes() == w.before


@pytest.mark.parametrize("local_archived", [False, True])
def test_set_refuses_agent_on_multiple_hosts(fleet_env, capsys, local_archived):
    w = fleet_env
    w.rows["srv_local"][A] = agent(archived=local_archived)
    w.rows["srv_dann"][A] = agent()
    assert w.run() == lead_of.EXIT_NOT_FOUND
    assert "multiple registered hosts" in capsys.readouterr().err
    assert w.path.read_bytes() == w.before


def test_set_refuses_missing_agent(fleet_env, capsys):
    w = fleet_env
    assert w.run() == lead_of.EXIT_NOT_FOUND
    assert "not found in Paseo" in capsys.readouterr().err
    assert w.path.read_bytes() == w.before


@pytest.mark.parametrize("failure", ["offline", "error", "connecting", "timeout", "oserror", "identity", "agent-identity"])
@pytest.mark.parametrize("found", [False, True])
def test_set_refuses_incomplete_fleet_lookup(fleet_env, capsys, failure, found):
    w = fleet_env
    if found:
        w.rows["srv_dann"][A] = agent()
    if failure in ("offline", "error", "connecting"):
        w.status["srv_bigmac"] = failure
    elif failure == "timeout":
        w.errors["srv_bigmac"] = pc.DaemonError("timed out")
    elif failure == "oserror":
        w.errors["srv_bigmac"] = OSError("unreachable")
    elif failure == "identity":
        w.returned["srv_bigmac"] = "srv_other"
    else:
        w.rows["srv_bigmac"][A] = agent(ident=OLD)
    assert w.run() == lead_of.EXIT_NOT_FOUND
    err = capsys.readouterr().err
    assert "cannot inspect" in err and "bigmac" in err
    assert w.path.read_bytes() == w.before


def test_set_refuses_when_local_daemon_is_unavailable(fleet_env, capsys):
    w = fleet_env
    w.rows["srv_dann"][A] = agent()
    w.connect_error = pc.DaemonError("local daemon offline")
    assert w.run() == lead_of.EXIT_NOT_FOUND
    assert "local daemon offline" in capsys.readouterr().err
    assert w.path.read_bytes() == w.before


def test_set_refuses_when_local_host_lookup_fails(fleet_env, capsys):
    w = fleet_env
    w.rows["srv_dann"][A] = agent()
    w.errors["srv_local"] = pc.DaemonError("local lookup failed")
    assert w.run() == lead_of.EXIT_NOT_FOUND
    assert "vps-hub" in capsys.readouterr().err
    assert w.path.read_bytes() == w.before


def test_explicit_offline_set_skips_verification(fleet_env):
    w = fleet_env
    w.connect_error = pc.DaemonError("offline")
    assert w.run("--offline") == lead_of.EXIT_OK
    assert json.loads(w.path.read_text())["lead"] == A
    assert w.client_envs == []


@pytest.mark.parametrize("scenario", ["remote", "single-host", "ambiguous", "unreachable", "local-error", "archived",
                        "discovery-error", "discovery-timeout", "discovery-invalid", "remote-mismatch", "remote-ambiguous"])
def test_set_cli_transport_uses_paired_hosts(tmp_path, monkeypatch, capsys, scenario):
    monkeypatch.delenv("ADE_PASEO_URL", raising=False)
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")

    def run(cmd, **_kwargs):
        args = cmd[1:]
        rc, out, err = 0, "", ""
        if args == ["host", "ls", "--json"]:
            if scenario == "discovery-timeout":
                raise subprocess.TimeoutExpired(cmd, 5)
            if scenario == "discovery-error":
                return subprocess.CompletedProcess(cmd, 1, "", "failed")
            if scenario == "discovery-invalid":
                return subprocess.CompletedProcess(cmd, 0, "not-json", "")
            if scenario == "single-host":
                return subprocess.CompletedProcess(cmd, 0, "[]", "")
            out = json.dumps([{"serverId": "srv_dann", "name": "dann", "targetDescription": "dann", "enabled": True}])
        elif args == ["status", "--json"]:
            out = json.dumps({"serverId": "srv_local"})
        elif args == ["agent", "inspect", A, "--json"]:
            if scenario in ("ambiguous", "single-host", "discovery-error", "discovery-timeout", "discovery-invalid"):
                out = json.dumps({"Id": A, "Archived": False})
            elif scenario == "local-error":
                rc, err = 2, "daemon failed"
            else:
                rc, err = 1, "not found"
        elif args == ["--host", "dann", "agent", "inspect", A, "--json"]:
            if scenario == "unreachable":
                rc, err = 2, "connection failed"
            elif scenario == "remote-mismatch":
                out = json.dumps({"Id": OLD, "Archived": False})
            elif scenario == "remote-ambiguous":
                rc, err = 1, "agent id is ambiguous"
            else:
                out = json.dumps({"Id": A, "Archived": scenario == "archived"})
        else:
            raise AssertionError(cmd)
        return subprocess.CompletedProcess(cmd, rc, out, err)

    monkeypatch.setattr(lead_of.subprocess, "run", run)
    state, records, home = tmp_path / "state", tmp_path / "records", tmp_path / "paseo"
    home.mkdir()
    rc = lead_of.main(["--state-dir", str(state), "--repo-leads-dir", str(records),
                       "--paseo-home", str(home), "set", "project", A])
    if scenario in ("remote", "single-host"):
        assert rc == lead_of.EXIT_OK, capsys.readouterr().err
        assert json.loads((records / "project.json").read_text())["lead"] == A
    else:
        assert rc == lead_of.EXIT_NOT_FOUND
        assert not (records / "project.json").exists()


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("scenario", ["live", "archived", "closed", "missing", "offline", "ambiguous"])
def test_ensure_checks_fleet_before_replacing_locally_missing_lead(fleet_env, tmp_path, monkeypatch, capsys, scenario, dry_run):
    w = fleet_env
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(lead_of, "enrolled_hold", lambda *a, **k: None)
    monkeypatch.setattr(lead_of, "_probe_fleet_lead_client", lambda *a, **k: (None, None))
    row = agent(archived=scenario == "archived")
    row["status"] = "closed" if scenario == "closed" else "idle"
    if scenario != "missing":
        w.rows["srv_dann"][A] = row
    if scenario == "offline":
        w.status["srv_bigmac"] = "offline"
    if scenario == "ambiguous":
        w.rows["srv_bigmac"][A] = dict(row)

    state = tmp_path / "state"
    lead_of.write_repo_lead("project", A, source="manual", repo_leads_dir=w.records, state_dir=state, home=w.home)
    before = w.path.read_bytes()
    launched = []

    def local_inspect(ident):
        raise LookupError(ident)

    def launch(*args, **kwargs):
        launched.append(args)
        return OLD

    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: local_inspect)
    monkeypatch.setattr(lead_of, "paseo_list_agents_fn", lambda *a, **k: (lambda: []))
    monkeypatch.setattr(lead_of, "paseo_list_workspaces_fn", lambda *a, **k: (lambda: []))
    monkeypatch.setattr(lead_of, "plan_lead_launch", lambda *a, **k: ["--provider", "claude/opus-routed"])
    monkeypatch.setattr(lead_of, "launch_top_level_lead", launch)
    args = ["--state-dir", str(state), "--repo-leads-dir", str(w.records), "--paseo-home", str(w.home),
            "ensure", "project", "--cwd", str(tmp_path), "--json"]
    if dry_run:
        args.append("--dry-run")
    rc = lead_of.main(args)
    captured = capsys.readouterr()
    if scenario == "live":
        assert rc == lead_of.EXIT_LIVE, captured.err
        result = json.loads(captured.out)
        assert result["status"] == "live" and result["lead"] == A
        assert launched == [] and w.path.read_bytes() == before
    elif scenario in ("archived", "missing"):
        assert rc == lead_of.EXIT_OK, captured.err
        result = json.loads(captured.out)
        assert result["status"] == ("dry-run" if dry_run else "opened")
        assert len(launched) == (0 if dry_run else 1)
    else:
        assert rc == lead_of.EXIT_NOT_FOUND, captured.out
        assert "refusing to open a lead" in captured.err
        assert launched == [] and w.path.read_bytes() == before
