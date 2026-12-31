"""Offline unit tests for ade-paseo-tab-watch and its ade-sched wiring."""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_paseo_tab_watch as W  # noqa: E402
import ade_sched as S  # noqa: E402
from ade_paseo_client import DaemonError  # noqa: E402

LABEL = "com.djbclark.ade-paseo-tab-watch"
PLIST = ROOT / "config" / "launchd" / f"{LABEL}.plist"
SCRIPT = BIN / "ade-paseo-tab-watch"


class FakeWs:
    def __init__(self, agents, timeline_err=None, timeline_delay=0.0, list_delay=0.0, fresh_map=None, clock=None):
        self._agents = agents
        self._timeline_err = timeline_err or {}
        self._timeline_delay = timeline_delay
        self._list_delay = list_delay
        self._fresh_map = fresh_map or {}
        self._clock = clock
        self.probed_timelines: list[str] = []
        self.sent_notices: list[tuple[str, str, str]] = []
        self.list_commands_called = False

    def fetch_agents(self, **_kwargs):
        if self._clock is not None:
            self._clock[0] += self._list_delay
        return list(self._agents)

    def fetch_agent(self, agent_id, **_kwargs):
        if agent_id in self._fresh_map:
            return dict(self._fresh_map[agent_id])
        for a in self._agents:
            if a.get("id") == agent_id:
                return dict(a)
        raise DaemonError("not found")

    def fetch_agent_timeline(self, agent_id, **_kwargs):
        self.probed_timelines.append(agent_id)
        if self._clock is not None:
            self._clock[0] += self._timeline_delay
        err = self._timeline_err.get(agent_id)
        if err is not None:
            raise err
        return {"entries": []}

    def send_unarchived_notice(self, agent_id, prompt, *, origin):
        self.sent_notices.append((agent_id, prompt, origin))
        return {"deliveryStatus": "queued"}


class FakeFleet:
    def __init__(self, local_server, names, hosts_meta, sockets):
        self.local_server = local_server
        self._names = names
        self.hosts = hosts_meta
        self._sockets = sockets
        self.root = sockets[local_server]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def host_name(self, server_id):
        return self._names.get(server_id, server_id)

    @contextmanager
    def connect(self, server_id):
        ws = self._sockets[server_id]
        if isinstance(ws, Exception):
            raise ws
        yield ws


def test_healthy_multibox_skips_closed_and_never_calls_list_commands(tmp_path):
    clock = [100.0]
    sockets = {
        "srv_hub": FakeWs(
            [
                {"id": "a-idle", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
                {"id": "a-closed", "status": "closed", "cwd": "/home/djbclark/src/djbclark-ade"},
                {"id": "a-arch", "status": "error", "archivedAt": "2026-12-31T00:00:00Z"},
            ],
            clock=clock,
        ),
        "srv_mac": FakeWs(
            [{"id": "m-run", "status": "running", "cwd": "/Users/djbclark/src/paseo"}],
            clock=clock,
        ),
        "srv_bigmac": FakeWs(
            [{"id": "b-closed", "status": "closed", "cwd": "/Users/djbclark/src/paseo"}],
            clock=clock,
        ),
    }
    fleet = FakeFleet(
        "srv_hub",
        {"srv_hub": "vps-hub", "srv_mac": "mac", "srv_bigmac": "bigmac"},
        {"srv_mac": {"status": "online"}, "srv_bigmac": {"status": "online"}},
        sockets,
    )
    rc = W.main(
        ["--check", "--no-daemon-logs", "--json", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        monotonic=lambda: clock[0],
        now=lambda: 1000.0,
    )
    assert rc == 0
    assert sockets["srv_hub"].probed_timelines == ["a-idle"]
    assert sockets["srv_mac"].probed_timelines == ["m-run"]
    assert sockets["srv_bigmac"].probed_timelines == []
    assert all(not ws.list_commands_called for ws in sockets.values())


def test_detects_all_five_failure_classes(tmp_path, capsys):
    clock = [0.0]
    sockets = {
        "srv_hub": FakeWs(
            [
                {"id": "tab-err", "status": "error", "cwd": "/home/djbclark/src/paseo"},
                {
                    "id": "tab-init",
                    "status": "initializing",
                    "updatedAt": "2026-12-31T21:50:00Z",
                    "cwd": "/home/djbclark/src/djbclark-ade",
                },
                {"id": "tab-hang", "status": "running", "cwd": "/home/djbclark/src/paseo"},
            ],
            timeline_err={"tab-hang": DaemonError("timeout")},
            clock=clock,
        ),
        "srv_mac": FakeWs(
            [{"id": "tab-slow", "status": "idle", "cwd": "/Users/djbclark/src/paseo"}],
            timeline_delay=6.0,
            clock=clock,
        ),
        "srv_bigmac": FakeWs([], clock=clock),
    }
    fleet = FakeFleet(
        "srv_hub",
        {"srv_hub": "vps-hub", "srv_mac": "mac", "srv_bigmac": "bigmac"},
        {"srv_mac": {"status": "online"}, "srv_bigmac": {"status": "offline"}},
        sockets,
    )
    journal_out = "\n".join(
        ["Source message delivery unavailable"] * 21 + ["ws_slow_request fetch_agents_request"] * 2
    )

    def fake_run(argv, _timeout):
        if argv[0] == "journalctl":
            return 0, journal_out, ""
        return 127, "", "unexpected"

    now_ts = 1798754400.0  # 2026-12-31T22:00:00Z -> tab-init is 600s stale
    rc = W.main(
        ["--check", "--json", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        run=fake_run,
        monotonic=lambda: clock[0],
        now=lambda: now_ts,
    )
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    kinds = {(f["host"], f["kind"]) for f in data["findings"]}
    assert ("vps-hub", "tab_error_state") in kinds
    assert ("vps-hub", "tab_stuck_initializing") in kinds
    assert ("vps-hub", "tab_timeline_unresponsive") in kinds
    assert ("mac", "tab_timeline_slow") in kinds
    assert ("bigmac", "host_unreachable") in kinds
    assert ("vps-hub", "daemon_delivery_storm") in kinds


def test_apply_respects_dann_self_permissions_and_cooldown(tmp_path, monkeypatch, capsys):
    unstick = tmp_path / "ade-unstick-ask"
    unstick.write_text("#!/bin/sh\nexit 0\n")
    unstick.chmod(0o755)
    monkeypatch.setenv("PASEO_AGENT_ID", "self-id")

    calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        calls.append(argv)
        if argv[0] == str(unstick):
            return 0, '{"ok": true}', ""
        if argv[:3] == ["paseo", "agent", "stop"]:
            return 0, '{"stoppedCount": 1}', ""
        return 0, "", ""

    fresh = {
        "stuck-ok": {"id": "stuck-ok", "status": "initializing", "pendingPermissions": []},
        "dann-init": {"id": "dann-init", "status": "initializing", "pendingPermissions": []},
        "self-id": {"id": "self-id", "status": "initializing", "pendingPermissions": []},
        "perm-init": {"id": "perm-init", "status": "initializing", "pendingPermissions": [{"id": "p1"}]},
    }
    sockets = {
        "srv_hub": FakeWs(
            [
                {"id": "stuck-ok", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/home/djbclark/src/paseo"},
                {"id": "dann-init", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/home/djbclark/src/techno-euphora"},
                {"id": "self-id", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/home/djbclark/src/paseo"},
                {"id": "perm-init", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/home/djbclark/src/paseo", "pendingPermissions": [{"id": "p1"}]},
            ],
            fresh_map=fresh,
        ),
        "srv_dann": FakeWs(
            [{"id": "dann-host-init", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/Users/dann/src/app"}]
        ),
    }

    def make_fleet():
        return FakeFleet(
            "srv_hub",
            {"srv_hub": "vps-hub", "srv_dann": "dann"},
            {"srv_dann": {"status": "online"}},
            sockets,
        )

    state_file = tmp_path / "state.json"
    now_ts = 1798754400.0
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--paseo", "paseo", "--unstick-bin", str(unstick), "--state-file", str(state_file)],
        fleet_factory=make_fleet,
        run=fake_run,
        sleep=lambda _s: None,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    rem = {f["agent_id"]: f["remediation"] for f in out["findings"] if f["kind"] == "tab_stuck_initializing"}
    assert rem["stuck-ok"] == "recovered_in_place"
    assert rem["dann-init"] == "skipped-dann-self-sufficient"
    assert rem["dann-host-init"] == "skipped-dann-self-sufficient"
    assert rem["self-id"] == "skipped-self"
    assert rem["perm-init"] == "skipped-pending-permissions"
    assert [str(unstick), "--apply", "--json"] in calls
    assert ["paseo", "agent", "stop", "stuck-ok", "--json"] in calls

    # Second run inside cooldown skips stopping stuck-ok again.
    calls.clear()
    rc2 = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--paseo", "paseo", "--unstick-bin", str(unstick), "--state-file", str(state_file)],
        fleet_factory=make_fleet,
        run=fake_run,
        sleep=lambda _s: None,
        now=lambda: now_ts + 60.0,
    )
    assert rc2 == 1
    out2 = json.loads(capsys.readouterr().out)
    rem2 = {f["agent_id"]: f["remediation"] for f in out2["findings"] if f["kind"] == "tab_stuck_initializing"}
    assert rem2["stuck-ok"] == "skipped-cooldown"
    assert not any(c[:3] == ["paseo", "agent", "stop"] for c in calls)


def test_notify_dedups_and_dry_run_is_side_effect_free(tmp_path, capsys):
    calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        calls.append(argv)
        return 0, "", ""

    def make_fleet():
        ws = FakeWs([{"id": "bad", "status": "error", "cwd": "/home/djbclark/src/paseo"}])
        return FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})

    state_file = tmp_path / "state.json"
    # Dry run writes nothing and sends nothing.
    rc = W.main(
        ["--notify", "--dry-run", "--no-daemon-logs", "--json", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=make_fleet,
        run=fake_run,
        now=lambda: 1000.0,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc == 1
    dry = json.loads(capsys.readouterr().out)
    assert dry["notify"]["would_send"] == 1
    assert calls == []
    assert not state_file.exists()

    # Live run notifies watcher and hermes-ping once.
    f1 = make_fleet()
    rc1 = W.main(
        ["--notify", "--no-daemon-logs", "--json", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: f1,
        run=fake_run,
        now=lambda: 1000.0,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc1 == 1
    assert len(f1.root.sent_notices) == 1
    assert f1.root.sent_notices[0][0] == "watch-1"
    assert f1.root.sent_notices[0][2] == "ade:paseo-tab-watch"
    assert len(calls) == 1 and calls[0][0] == "hp"
    assert state_file.exists()
    capsys.readouterr()

    # Immediate rerun suppresses duplicate notifications.
    f2 = make_fleet()
    calls.clear()
    rc2 = W.main(
        ["--notify", "--no-daemon-logs", "--json", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: f2,
        run=fake_run,
        now=lambda: 1100.0,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc2 == 1
    assert f2.root.sent_notices == []
    assert calls == []


def test_import_failure_exits_2(tmp_path):
    copy = tmp_path / SCRIPT.name
    copy.write_bytes(SCRIPT.read_bytes())
    copy.chmod(0o755)
    proc = subprocess.run([sys.executable, "-I", str(copy)], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 2
    assert "runtime error" in proc.stderr


def test_plist_catalog_and_render_launchd_and_systemd(tmp_path):
    with PLIST.open("rb") as fh:
        plist = plistlib.load(fh)
    assert plist["Label"] == LABEL
    assert plist["SuccessExitStatus"] == [1]
    assert plist["StartInterval"] == 300

    inventory = tomllib.loads((ROOT / "config" / "ade.toml").read_text())["install"]
    row = next(j for j in inventory["jobs"] if j["name"] == "ade-paseo-tab-watch")
    assert row["label"] == LABEL
    assert row["platforms"] == ["mac", "linux"]
    assert ROOT / row["plist"] == PLIST

    subst = {
        "__ADE__": str(ROOT),
        "__HOME__": str(tmp_path),
        "__STATE__": str(tmp_path / "state"),
    }
    job = S.Job.from_plist(PLIST, subst, ade=ROOT)
    assert job.success_exit_status == (1,)
    svc = S.render_systemd(job)[0][f"{LABEL}.service"]
    assert "SuccessExitStatus=1" in svc
    rendered_launchd = S.render_launchd(job)
    assert LABEL in rendered_launchd
