"""Offline unit tests for ade-paseo-tab-watch and its ade-sched wiring."""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import plistlib
import stat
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
    def __init__(
        self,
        agents,
        timeline_err=None,
        timeline_delay=0.0,
        list_delay=0.0,
        fresh_map=None,
        clock=None,
        queues=None,
        queue_errors=None,
        promote_responses=None,
    ):
        self._agents = agents
        self._timeline_err = timeline_err or {}
        self._timeline_delay = timeline_delay
        self._list_delay = list_delay
        self._fresh_map = fresh_map or {}
        self._clock = clock
        self._queues = queues or {}
        self._queue_errors = queue_errors or {}
        self._promote_responses = promote_responses or {}
        self.server_info = {"features": {"agentMessageQueue": True}}
        self.probed_timelines: list[str] = []
        self.sent_notices: list[tuple[str, str, str]] = []
        self.promotions: list[tuple[str, str, str]] = []
        self.list_commands_called = False

    def rpc(self, msg, expected_type=None, timeout=None):
        rtype = msg.get("type")
        if rtype == "agent.queue.sync.request":
            aid = msg["args"]["agentId"]
            err = self._queue_errors.get(aid)
            if err is not None:
                raise err
            q = self._queues.get(aid) or {"held": False, "readiness": None, "items": []}
            return {
                "type": "agent.queue.sync.response",
                "snapshot": {
                    "meta": {"held": q.get("held", False), "readiness": q.get("readiness")},
                    "items": [{"seq": i, "value": it} for i, it in enumerate(q.get("items", []))],
                },
                "error": None,
            }, None
        if rtype == "agent.queue.promote.request":
            aid = msg["agentId"]
            mid = msg["messageId"]
            beh = msg["activeTurnBehavior"]
            self.promotions.append((aid, mid, beh))
            resp = self._promote_responses.get((aid, mid), {"promoted": True, "dispatchedIds": [mid], "reason": None, "error": None})
            if isinstance(resp, Exception):
                raise resp
            return {"type": "agent.queue.promote.response", **resp}, None
        raise AssertionError(f"unexpected rpc: {rtype}")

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


def test_detects_all_five_failure_classes(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(W.sys, "platform", "linux")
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


def test_apply_respects_dann_self_permissions_unstick_and_cooldown(tmp_path, monkeypatch, capsys):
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
            return 0, '{"stoppedCount": 1, "agentIds": ["stuck-ok"]}', ""
        return 0, "", ""

    fresh = {
        "stuck-ok": {"id": "stuck-ok", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "pendingPermissions": []},
        "stuck-fresh": {"id": "stuck-fresh", "status": "initializing", "updatedAt": "2026-12-31T21:59:30Z", "pendingPermissions": []},
        "dann-init": {"id": "dann-init", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "pendingPermissions": []},
        "self-id": {"id": "self-id", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "pendingPermissions": []},
        "perm-init": {"id": "perm-init", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "pendingPermissions": [{"id": "p1"}]},
    }
    sockets = {
        "srv_hub": FakeWs(
            [
                {"id": "agy-ok", "status": "running", "provider": "antigravity/gemini-4-neon", "cwd": "/home/djbclark/src/paseo"},
                {"id": "agy-dann", "status": "running", "provider": "antigravity/gemini-4-neon", "cwd": "/home/djbclark/src/techno-euphora"},
                {"id": "stuck-ok", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/home/djbclark/src/paseo"},
                {"id": "stuck-fresh", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/home/djbclark/src/paseo"},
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

    # After stop, stuck-ok transitions to idle so post-stop recovery is verified honestly.
    orig_stop = fake_run

    def stateful_run(argv, timeout):
        res = orig_stop(argv, timeout)
        if argv[:4] == ["paseo", "agent", "stop", "stuck-ok"]:
            fresh["stuck-ok"] = {"id": "stuck-ok", "status": "idle", "pendingPermissions": []}
        return res

    state_file = tmp_path / "state.json"
    now_ts = 1798754400.0
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--paseo", "paseo", "--unstick-bin", str(unstick), "--state-file", str(state_file)],
        fleet_factory=make_fleet,
        run=stateful_run,
        sleep=lambda _s: None,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    rem = {f["agent_id"]: f["remediation"] for f in out["findings"] if f["kind"] == "tab_stuck_initializing"}
    assert rem["stuck-ok"] == "recovered_in_place"
    assert rem["stuck-fresh"] == "skipped-fresh-updated"
    assert rem["dann-init"] == "skipped-dann-self-sufficient"
    assert rem["dann-host-init"] == "skipped-dann-self-sufficient"
    assert rem["self-id"] == "skipped-self"
    assert rem["perm-init"] == "skipped-pending-permissions"
    # ade-unstick-ask MUST be called with --only-agent for non-Dann local Antigravity only.
    assert [str(unstick), "--apply", "--only-agent", "agy-ok", "--json"] in calls
    assert not any("agy-dann" in c for c in calls)
    assert ["paseo", "agent", "stop", "stuck-ok", "--json"] in calls

    # Second run inside cooldown skips stopping stuck-ok again.
    calls.clear()
    fresh["stuck-ok"] = {"id": "stuck-ok", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "pendingPermissions": []}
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


def test_stop_unconfirmed_closed_reprobe_and_still_initializing(tmp_path, capsys):
    now_ts = 1798754400.0
    ws_local = FakeWs(
        [{"id": "s-zero", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/home/djbclark/src/paseo"}],
        fresh_map={"s-zero": {"id": "s-zero", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "pendingPermissions": []}},
    )
    ws_remote = FakeWs(
        [
            {"id": "r-closed", "status": "error", "cwd": "/Users/djbclark/src/paseo"},
            {"id": "r-init", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "cwd": "/Users/djbclark/src/paseo"},
        ],
        fresh_map={
            "r-closed": {"id": "r-closed", "status": "closed", "pendingPermissions": []},
            "r-init": {"id": "r-init", "status": "initializing", "updatedAt": "2026-12-31T21:50:00Z", "pendingPermissions": []},
        },
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub", "srv_mac": "mac"}, {"srv_mac": {"status": "online"}}, {"srv_hub": ws_local, "srv_mac": ws_remote})

    def fake_run(argv, _timeout):
        if argv[:3] == ["paseo", "agent", "stop"]:
            return 0, '{"stoppedCount": 0, "agentIds": []}', ""
        return 0, "", ""

    state_file = tmp_path / "state.json"
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--paseo", "paseo", "--unstick-bin", "", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        run=fake_run,
        sleep=lambda _s: None,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    rem = {f["agent_id"]: f["remediation"] for f in out["findings"] if f.get("agent_id")}
    assert rem["s-zero"] == "stop-failed:unconfirmed"
    assert rem["r-closed"] == "skipped-closed"
    assert rem["r-init"] == "needs_assisted_handoff"
    # Cooldown must NOT be stamped for failed stop.
    saved = json.loads(state_file.read_text())
    assert "vps-hub|s-zero|tab_stuck_initializing" not in saved["remediated"]
    # Closed fresh snapshot must NOT be timeline-probed again during remediation.
    assert ws_remote.probed_timelines.count("r-closed") == 1


def test_notify_dedups_retries_partial_channel_and_daemon_unreachable(tmp_path, capsys):
    calls: list[list[str]] = []
    fail_hermes = [True]

    def fake_run(argv, _timeout):
        calls.append(argv)
        return (1, "", "down") if fail_hermes[0] else (0, "", "")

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

    # Live run 1: watcher succeeds, hermes fails.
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
    assert len(calls) == 1
    capsys.readouterr()

    # Live run 2 inside cooldown: retries ONLY hermes, does NOT duplicate watcher notice.
    fail_hermes[0] = False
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
    assert len(calls) == 1 and calls[0][0] == "hp"

    # Live run 3 inside cooldown: both channels satisfied -> silent.
    f3 = make_fleet()
    calls.clear()
    rc3 = W.main(
        ["--notify", "--no-daemon-logs", "--json", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: f3,
        run=fake_run,
        now=lambda: 1200.0,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc3 == 1
    assert f3.root.sent_notices == []
    assert calls == []

    # Local daemon unreachable with --notify sends out-of-band hermes-ping and exits 2.
    def broken_fleet():
        raise DaemonError("connection refused")

    calls.clear()
    rc4 = W.main(
        ["--notify", "--no-daemon-logs", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=broken_fleet,
        run=fake_run,
        now=lambda: 1300.0,
    )
    assert rc4 == 2
    assert len(calls) == 1 and "local Paseo daemon unreachable" in calls[0][1]


def test_save_state_prunes_and_preserves_existing_parent_mode(tmp_path):
    custom_dir = tmp_path / "existing-dir"
    custom_dir.mkdir(mode=0o755)
    state_file = custom_dir / "state.json"
    state = {
        "notified": {
            "old": {"ts": 100.0, "severity": "alert", "watcher": True, "hermes": True},
            "new": {"ts": 10000000.0, "severity": "alert", "watcher": True, "hermes": True},
        },
        "remediated": {"old-r": 100.0, "new-r": 10000000.0},
        "promoted": {"old-p": 100.0, "new-p": 10000000.0},
    }
    W._save_state(state_file, state, ts_now=10000000.0)
    assert stat.S_IMODE(custom_dir.stat().st_mode) == 0o755
    saved = json.loads(state_file.read_text())
    assert list(saved["notified"].keys()) == ["new"]
    assert list(saved["remediated"].keys()) == ["new-r"]
    assert list(saved["promoted"].keys()) == ["new-p"]


def test_import_failure_exits_2(tmp_path):
    copy = tmp_path / SCRIPT.name
    copy.write_bytes(SCRIPT.read_bytes())
    copy.chmod(0o755)
    proc = subprocess.run([sys.executable, "-I", str(copy)], capture_output=True, text=True, timeout=10, check=False)
    assert proc.returncode == 2
    assert "runtime error" in proc.stderr


def test_plist_catalog_and_render_launchd_and_systemd(tmp_path):
    with PLIST.open("rb") as fh:
        plist = plistlib.load(fh)
    assert plist["Label"] == LABEL
    assert plist["SuccessExitStatus"] == [1]
    assert plist["StartInterval"] == 120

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


def test_queue_drain_batch_prefix_idle_held_and_sync_errors(tmp_path, capsys):
    now_ts = 1798754400.0  # 2026-12-31T22:00:00Z
    agents = [
        {"id": "mac-run", "status": "running", "cwd": "/Users/djbclark/src/paseo"},
        {"id": "mac-idle", "status": "idle", "cwd": "/Users/djbclark/src/paseo"},
        {"id": "mac-user", "status": "idle", "cwd": "/Users/djbclark/src/paseo"},
        {"id": "mac-qerr", "status": "idle", "cwd": "/Users/djbclark/src/paseo"},
    ]
    queues = {
        "mac-run": {
            "held": False,
            "readiness": {
                "isRunning": True,
                "isCompacting": False,
                "canSteer": True,
                "pendingPermissionsCount": 0,
                "steerBlockedReason": None,
            },
            "items": [
                {
                    "id": "msg-run-1",
                    "seq": 10,
                    "enqueuedAt": "2026-12-31T21:54:00Z",  # 360s
                    "sender": {"kind": "agent_message", "agentId": "peer-1"},
                    "held": False,
                    "state": "queued",
                },
                {
                    "id": "msg-run-2",
                    "seq": 11,
                    "enqueuedAt": "2026-12-31T21:55:00Z",  # 300s -> contiguous batch target!
                    "sender": {"kind": "agent_message", "agentId": "peer-2"},
                    "held": False,
                    "state": "queued",
                },
                {
                    "id": "msg-user-after",
                    "seq": 12,
                    "enqueuedAt": "2026-12-31T21:55:10Z",
                    "sender": {"kind": "user"},
                    "held": False,
                    "state": "queued",
                },
            ],
        },
        "mac-idle": {
            "held": True,
            "readiness": {
                "isRunning": False,
                "isCompacting": False,
                "canSteer": True,
                "pendingPermissionsCount": 0,
                "steerBlockedReason": None,
            },
            "items": [
                {
                    "id": "msg-idle-held",
                    "seq": 2,
                    "enqueuedAt": "2026-12-31T21:59:30Z",  # 30s >= 15s
                    "sender": {"kind": "system", "label": "ade:test"},
                    "held": True,
                    "state": "queued",
                }
            ],
        },
        "mac-user": {
            "held": True,
            "readiness": {
                "isRunning": False,
                "isCompacting": False,
                "canSteer": True,
                "pendingPermissionsCount": 0,
                "steerBlockedReason": None,
            },
            "items": [
                {
                    "id": "msg-human",
                    "seq": 1,
                    "enqueuedAt": "2026-12-31T21:40:00Z",
                    "sender": {"kind": "user"},
                    "held": True,
                    "state": "queued",
                }
            ],
        },
    }
    ws = FakeWs(agents, queues=queues, queue_errors={"mac-qerr": DaemonError("sync boom")})
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        calls.append(argv)
        return 0, "", ""

    state_file = tmp_path / "state.json"
    rc = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--json", "--unstick-bin", "", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: now_ts,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    # Contiguous eligible batch promotes msg-run-2 (stopping before msg-user-after).
    assert sorted(ws.promotions) == [
        ("mac-idle", "msg-idle-held", "steer"),
        ("mac-run", "msg-run-2", "steer"),
    ]
    q_err = next(f for f in out["findings"] if f["kind"] == "queue_sync_failed")
    assert q_err["extra"]["failed_count"] == 1
    # Only queue_sync_failed notifies (clean drains stay silent).
    assert len(calls) == 1 and "queue_sync_failed" in calls[0][1]

    # Second run inside promote cooldown skips re-promoting msg-run-2 / msg-idle-held.
    ws.promotions.clear()
    rc2 = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--json", "--unstick-bin", "", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: now_ts + 60.0,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc2 == 1
    assert ws.promotions == []


def test_queue_blockers_self_and_failed_promote_set_cooldown_and_notify(tmp_path, monkeypatch, capsys):
    now_ts = 1798754400.0
    monkeypatch.setenv("PASEO_AGENT_ID", "self-agent")
    old_ts = "2026-12-31T21:50:00Z"
    base_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    agents = [
        {"id": "self-agent", "status": "running", "cwd": "/home/djbclark"},
        {"id": "a-perm", "status": "running", "cwd": "/home/djbclark/src/paseo", "pendingPermissions": [{"id": "p"}]},
        {"id": "a-compact", "status": "running", "cwd": "/home/djbclark/src/paseo"},
        {"id": "a-nosteer", "status": "running", "cwd": "/home/djbclark/src/paseo"},
        {"id": "a-blocked", "status": "running", "cwd": "/home/djbclark/src/paseo"},
        {"id": "a-closed", "status": "closed", "cwd": "/home/djbclark/src/paseo"},
        {"id": "a-error", "status": "error", "cwd": "/home/djbclark/src/paseo"},
        {"id": "a-human-ahead", "status": "running", "cwd": "/home/djbclark/src/paseo"},
        {"id": "a-switch", "status": "running", "cwd": "/home/djbclark/src/paseo"},
        {"id": "a-dann", "status": "running", "cwd": "/home/djbclark/src/techno-euphora"},
        {"id": "a-exc", "status": "running", "cwd": "/home/djbclark/src/paseo"},
    ]

    def item(mid, seq=5, kind="agent_message", **extra):
        return {"id": mid, "seq": seq, "enqueuedAt": old_ts, "sender": {"kind": kind}, "held": False, "state": "queued", **extra}

    queues = {
        "self-agent": {"readiness": base_ready, "items": [item("m-self")]},
        "a-perm": {"readiness": {**base_ready, "pendingPermissionsCount": 1}, "items": [item("m-perm")]},
        "a-compact": {"readiness": {**base_ready, "isCompacting": True}, "items": [item("m-comp")]},
        "a-nosteer": {"readiness": {**base_ready, "canSteer": False}, "items": [item("m-ns")]},
        "a-blocked": {"readiness": {**base_ready, "steerBlockedReason": "nosteer_until"}, "items": [item("m-blk")]},
        "a-closed": {"readiness": {**base_ready, "isRunning": False}, "items": [item("m-cls")]},
        "a-error": {"readiness": {**base_ready, "isRunning": False}, "items": [item("m-err")]},
        "a-human-ahead": {"readiness": base_ready, "items": [item("m-u", seq=1, kind="user"), item("m-a", seq=2)]},
        "a-switch": {"readiness": base_ready, "items": [item("m-sw", seq=2, providerSwitch={"provider": "claude"})]},
        "a-dann": {"readiness": base_ready, "items": [item("m-dann")]},
        "a-exc": {"readiness": base_ready, "items": [item("m-exc")]},
    }
    ws = FakeWs(
        agents,
        queues=queues,
        promote_responses={("a-exc", "m-exc"): DaemonError("rpc timeout")},
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        calls.append(argv)
        return 0, "", ""

    state_file = tmp_path / "state.json"
    rc = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--json", "--unstick-bin", "", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: now_ts,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert ws.promotions == [("a-exc", "m-exc", "steer")]
    blockers = {f["agent_id"]: f["extra"].get("blocker") for f in out["findings"] if f["kind"] == "queue_cross_agent_blocked"}
    assert "self-agent" not in {f["agent_id"] for f in out["findings"]}
    assert blockers == {
        "a-perm": "pending_permissions",
        "a-compact": "agent_compacting",
        "a-nosteer": "running_cannot_steer",
        "a-blocked": "steer_blocked:nosteer_until",
        "a-closed": "agent_closed",
        "a-error": "agent_error",
        "a-human-ahead": "human_item_ahead",
        "a-switch": "provider_or_mode_switch",
        "a-dann": "dann_self_sufficient",
    }
    fail_f = next(f for f in out["findings"] if f["agent_id"] == "a-exc")
    assert fail_f["severity"] == "alert"
    assert fail_f["remediation"] == "promote_failed:rpc timeout"
    assert len(calls) == 1 and calls[0][0] == "hp"
    assert len(ws.sent_notices) == 1
    # Promotion RPC exception MUST still stamp promoted cooldown so next sweep doesn't tight-loop.
    saved = json.loads(state_file.read_text())
    assert "vps-hub|a-exc|m-exc" in saved["promoted"]
