"""A host's system-origin admission cannot travel to another daemon."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_supervisor_watcher as watcher  # noqa: E402


@pytest.mark.parametrize(("environment", "server", "admitted"), [
    ({}, "srv_local", True),
    ({}, "srv_other", False),
    ({"ADE_PASEO_URL": "ws://localhost:7245/ws"}, "srv_other", False),
    ({"PASEO_HOST": "admitted-host"}, "srv_local", False),
])
def test_watcher_selection_binds_system_admission_to_local_daemon(monkeypatch, tmp_path, environment, server, admitted):
    target = "98dbfeb4-cdf0-42ec-a9b9-2612cf34ac09"
    (tmp_path / "server-id").write_text("srv_local\n")
    for key in ("ADE_PASEO_URL", "PASEO_HOST", "ADE_SEND_ORIGIN_OFF"):
        monkeypatch.delenv(key, raising=False)
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(watcher, "resolve_paseo_home", lambda: tmp_path)
    monkeypatch.setattr(watcher, "clients_compatible", lambda *_: True)
    monkeypatch.setattr(watcher, "read_config",
                        lambda _: {"channel": "paseo", "target": target, "server_id": server})

    def fetch_agent(agent_id):
        assert admitted, "must not select an unadmitted fallback"
        return {"id": agent_id, "archivedAt": None, "status": "idle"}

    ws = SimpleNamespace(
        server_info={"serverId": server, "features": {"nonAgentMessageQueueArchiveGuard": True, "systemMessageOrigin": True}},
        fetch_agent=fetch_agent,
    )
    assert watcher.watcher(ws) == (target if admitted else None)


def test_fleet_watcher_uses_only_registered_unique_admitted_host(monkeypatch):
    agent = "98dbfeb4-cdf0-42ec-a9b9-2612cf34ac09"
    names = {"srv_local": "local-host", "srv_remote": "remote"}
    fleet = SimpleNamespace(hosts={"srv_remote": {}}, unavailable=set(), local_server="srv_local",
                            host_name=names.get)
    route = SimpleNamespace(action="pass", target=agent, server_id="srv_remote")
    monkeypatch.setattr(watcher, "guard_registered", lambda *_: route)
    monkeypatch.setattr(watcher, "clients_compatible", lambda args, env: args == ("--host", "remote"))
    assert watcher.fleet_target(fleet, agent, "srv_remote")
    assert not watcher.fleet_target(fleet, agent, "srv_missing")
    route.action = "refuse"
    assert not watcher.fleet_target(fleet, agent, "srv_remote")
    route.action = "pass"
    route.server_id = "srv_local"
    assert not watcher.fleet_target(fleet, agent, "srv_remote")
    route.server_id = "srv_remote"
    names["srv_local"] = "remote"
    assert not watcher.fleet_target(fleet, agent, "srv_remote")


def test_fleet_watcher_requires_explicit_external_registration(monkeypatch, tmp_path):
    import json
    monkeypatch.setenv("ADE_SUPERVISOR_STATE_DIR", str(tmp_path))
    path = tmp_path / "fleet-watcher.json"
    assert watcher.fleet_registration() is None
    target = "98dbfeb4-cdf0-42ec-a9b9-2612cf34ac09"
    registration = {"channel": "paseo", "target": target}
    path.write_text(json.dumps(registration))
    assert watcher.fleet_registration() is None
    registration["server_id"] = "srv_remote"
    path.write_text(json.dumps(registration))
    assert watcher.fleet_registration() == (target, "srv_remote")


@pytest.mark.parametrize("change", ["none", "archived", "registration", "daemon", "held", "successor", "transfer", "local_down"])
def test_verify_remote_notice_on_exact_socket(monkeypatch, change):
    from contextlib import nullcontext
    import io

    target = "98dbfeb4-cdf0-42ec-a9b9-2612cf34ac09"
    server = "srv_remote"
    for key in (watcher.ENV_DAEMON_URL, "PASEO_HOST", watcher.ADE_SEND_ORIGIN_OFF):
        monkeypatch.delenv(key, raising=False)
    delivered = []
    features = {"systemMessageOrigin": change != "held", "nonAgentMessageQueueArchiveGuard": True}
    ws = SimpleNamespace(
        server_info={"serverId": "srv_other" if change == "daemon" else server, "features": features},
        fetch_agent=lambda ident: {"id": ident, "status": "idle", "archivedAt": 1 if change == "archived" else None},
        send_unarchived_notice=lambda *args, **kw: delivered.append((args, kw)) or {"deliveryStatus": "queued"},
    )
    fleet = SimpleNamespace(local_server="srv_here", connect=lambda sid: nullcontext(ws))
    from contextlib import contextmanager

    @contextmanager
    def local_socket():
        if change == "local_down":
            raise OSError("local probe failed")
        yield None

    monkeypatch.setattr(watcher, "PaseoClient", lambda **kw: SimpleNamespace(websocket=local_socket))
    monkeypatch.setattr(watcher, "watcher", lambda _: None)
    monkeypatch.setattr(watcher, "Fleet", lambda: nullcontext(fleet))
    monkeypatch.setattr(watcher, "_read_bounded_regular", lambda *_: b"srv_here")
    monkeypatch.setattr(watcher, "fleet_target", lambda *_: True)
    registered = (target, server)
    snapshots = iter([registered, None if change == "registration" else registered])
    monkeypatch.setattr(watcher, "fleet_registration", lambda: next(snapshots))
    argv = ["watcher", "--send", f"{server}/{target}"]
    if change in ("successor", "transfer"):
        argv.extend(["--supervisor", "a" * 36])
        action = "redirect" if change == "successor" else "refuse"
        decision = SimpleNamespace(action=action, server_id=server, target=target)
        monkeypatch.setattr(watcher, "guard_registered", lambda *_: decision)
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(sys, "stdin", io.StringIO("pending"))
    assert watcher.main() == (0 if change in ("none", "successor", "local_down") else 1)
    assert delivered == ([((target, "pending"), {"origin": "ade:supervisor-scan"})] if change in ("none", "successor", "local_down") else [])
