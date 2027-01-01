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
                {"id": "agy-expired-ns", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "2026-12-31T21:55:00Z"}},
                {"id": "agy-active-ns", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "2026-12-31T22:10:00Z"}},
                {"id": "agy-bad-ns", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "not-a-timestamp"}},
                {"id": "agy-ext", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.kind": "external-review"}},
                {"id": "agy-bad-labels", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo", "labels": "bad"},
                {"id": "agy-perm", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo", "pendingPermissions": [{"id": "p1"}]},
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
    # Default --apply MUST invoke ade-unstick-ask with --check (no unattended stops)
    # and skip Dann, unexpired/malformed nosteer_until, external-review, bad labels, and pending perms.
    assert [str(unstick), "--check", "--only-agent", "agy-ok", "--json"] in calls
    assert [str(unstick), "--check", "--only-agent", "agy-expired-ns", "--json"] in calls
    for skipped_id in ("agy-dann", "agy-active-ns", "agy-bad-ns", "agy-ext", "agy-bad-labels", "agy-perm"):
        assert not any(skipped_id in c for c in calls)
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
    # Cooldown MUST be stamped on failed/unconfirmed stop and reprobe exception so runs don't loop every 120s.
    saved = json.loads(state_file.read_text())
    assert "vps-hub|s-zero|tab_stuck_initializing" in saved["remediated"]
    # Closed fresh snapshot must NOT be timeline-probed again during remediation.
    assert ws_remote.probed_timelines.count("r-closed") == 1

    # Verify reprobe exception also stamps remediation cooldown.
    ws_reprobe_err = FakeWs(
        [{"id": "r-boom", "status": "error", "cwd": "/home/djbclark/src/paseo"}],
        fresh_map={},
    )
    orig_fetch = ws_reprobe_err.fetch_agent

    def boom_fetch(agent_id, **kwargs):
        if agent_id == "r-boom":
            raise DaemonError("reprobe boom")
        return orig_fetch(agent_id, **kwargs)

    ws_reprobe_err.fetch_agent = boom_fetch
    fleet_boom = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws_reprobe_err})
    state_boom = tmp_path / "boom.json"
    W.main(
        ["--apply", "--no-daemon-logs", "--json", "--paseo", "paseo", "--unstick-bin", "", "--state-file", str(state_boom)],
        fleet_factory=lambda: fleet_boom,
        sleep=lambda _s: None,
        now=lambda: now_ts,
    )
    capsys.readouterr()
    assert "vps-hub|r-boom|tab_error_state" in json.loads(state_boom.read_text())["remediated"]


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
            "old-ch": {"watcher": {"ts": 100.0, "severity": "warn"}, "hermes": {"ts": 200.0, "severity": "alert"}},
            "mixed-ch": {"watcher": {"ts": 100.0, "severity": "warn"}, "hermes": {"ts": 10000000.0, "severity": "alert"}},
        },
        "remediated": {"old-r": 100.0, "new-r": 10000000.0},
        "promoted": {"old-p": 100.0, "new-p": 10000000.0},
    }
    W._save_state(state_file, state, ts_now=10000000.0)
    assert stat.S_IMODE(custom_dir.stat().st_mode) == 0o755
    saved = json.loads(state_file.read_text())
    assert sorted(saved["notified"].keys()) == ["mixed-ch", "new"]
    assert list(saved["notified"]["mixed-ch"].keys()) == ["hermes"]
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
    assert "--local-only" in plist["ProgramArguments"]
    assert "--allow-unstick-stop" not in plist["ProgramArguments"]

    inventory = tomllib.loads((ROOT / "config" / "ade.toml").read_text())["install"]
    row = next(j for j in inventory["jobs"] if j["name"] == "ade-paseo-tab-watch")
    assert row["label"] == LABEL
    assert row["platforms"] == ["mac", "linux"]
    assert ROOT / row["plist"] == PLIST
    assert "--local-only" in row["command"]
    assert "--allow-unstick-stop" not in row["command"]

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
        {"id": "mac-run", "status": "running", "provider": "claude", "cwd": "/Users/djbclark/src/paseo", "labels": {}},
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
    ws = FakeWs(
        agents,
        queues=queues,
        queue_errors={"mac-qerr": DaemonError("sync boom")},
        fresh_map={
            "peer-1": {"id": "peer-1", "status": "idle", "labels": {}},
            "peer-2": {"id": "peer-2", "status": "idle", "labels": {}},
        },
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
        {"id": "a-perm", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "pendingPermissions": [{"id": "p"}], "labels": {}},
        {"id": "a-compact", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-nosteer", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-blocked", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-closed", "status": "closed", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-error", "status": "error", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-human-ahead", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-switch", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-dann", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/techno-euphora", "labels": {}},
        {"id": "a-exc", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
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
        "a-exc": {"readiness": base_ready, "items": [item("m-exc", sender={"kind": "agent_message", "agentId": "peer-1"})]},
    }
    ws = FakeWs(
        agents,
        queues=queues,
        promote_responses={("a-exc", "m-exc"): DaemonError("rpc timeout")},
        fresh_map={"peer-1": {"id": "peer-1", "status": "idle", "labels": {}}},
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


def test_self_notice_ignored_no_alert_loop(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("PASEO_AGENT_ID", raising=False)
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:50:00Z"
    agents = [
        {"id": "watch-1", "status": "running", "cwd": "/home/djbclark", "pendingPermissions": [{"id": "p1"}], "labels": {}},
        {"id": "watch-2", "status": "running", "cwd": "/home/djbclark", "pendingPermissions": [{"id": "p2"}], "labels": {}},
    ]
    queues = {
        "watch-1": {
            "readiness": {
                "isRunning": True,
                "isCompacting": False,
                "canSteer": False,
                "pendingPermissionsCount": 1,
                "steerBlockedReason": None,
            },
            "items": [
                {
                    "id": "self-origin",
                    "seq": 1,
                    "enqueuedAt": old_ts,
                    "sender": {"kind": "system", "label": W.ORIGIN},
                    "text": "something else",
                    "held": False,
                    "state": "queued",
                },
                {
                    "id": "self-prefix",
                    "seq": 2,
                    "enqueuedAt": old_ts,
                    "sender": {"kind": "system", "label": "other"},
                    "text": f"  {W.NOTICE_MARKER} 1 finding(s):\n- [alert] vps-hub tab_error_state: x",
                    "held": False,
                    "state": "queued",
                },
            ],
        },
        "watch-2": {
            "readiness": {
                "isRunning": True,
                "isCompacting": False,
                "canSteer": False,
                "pendingPermissionsCount": 1,
                "steerBlockedReason": None,
            },
            "items": [
                {
                    "id": "self-behind",
                    "seq": 1,
                    "enqueuedAt": old_ts,
                    "sender": {"kind": "system", "label": W.ORIGIN},
                    "text": f"{W.NOTICE_MARKER} 1 finding(s):",
                    "held": False,
                    "state": "queued",
                },
                {
                    "id": "peer-real",
                    "seq": 2,
                    "enqueuedAt": old_ts,
                    "sender": {"kind": "agent_message", "agentId": "peer-1"},
                    "text": f"{W.NOTICE_MARKER} forwarded notice from peer",
                    "held": False,
                    "state": "queued",
                },
            ],
        },
    }
    ws_clean = FakeWs([agents[0]], queues={"watch-1": queues["watch-1"]})
    fleet_clean = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws_clean})
    calls: list[list[str]] = []
    rc_clean = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--json", "--unstick-bin", "", "--hermes-ping", "hp", "--state-file", str(tmp_path / "s1.json")],
        fleet_factory=lambda: fleet_clean,
        run=lambda argv, _t: (calls.append(argv) or (0, "", "")),
        now=lambda: now_ts,
        watcher_lookup=lambda _ws: "watch-1",
    )
    assert rc_clean == 0
    assert ws_clean.sent_notices == []
    assert calls == []
    capsys.readouterr()

    # A real peer agent_message behind a system self-notice MUST still be detected.
    ws_mixed = FakeWs([agents[1]], queues={"watch-2": queues["watch-2"]})
    fleet_mixed = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws_mixed})
    rc_mixed = W.main(
        ["--check", "--no-daemon-logs", "--json", "--state-file", str(tmp_path / "s2.json")],
        fleet_factory=lambda: fleet_mixed,
        now=lambda: now_ts,
    )
    assert rc_mixed == 1
    mixed = json.loads(capsys.readouterr().out)
    assert [(f["kind"], f["extra"]["message_id"]) for f in mixed["findings"]] == [("queue_cross_agent_blocked", "peer-real")]


def test_two_phase_queue_first_across_hosts_and_budget_exceeded_finding(tmp_path, capsys):
    now_ts = 1798754400.0
    clock = [0.0]
    events: list[str] = []
    unstick = tmp_path / "ade-unstick-ask"
    unstick.write_text("#!/bin/sh\nexit 0\n")
    unstick.chmod(0o755)

    class TrackingWs(FakeWs):
        def __init__(self, tag, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._tag = tag

        def rpc(self, msg, expected_type=None, timeout=None):
            if msg.get("type") == "agent.queue.sync.request":
                events.append(f"queue:{self._tag}:{msg['args']['agentId']}")
            elif msg.get("type") == "agent.queue.promote.request":
                events.append(f"promote:{self._tag}:{msg['agentId']}")
            return super().rpc(msg, expected_type=expected_type, timeout=timeout)

        def fetch_agent_timeline(self, agent_id, **kwargs):
            events.append(f"timeline:{self._tag}:{agent_id}")
            return super().fetch_agent_timeline(agent_id, **kwargs)

    ws_local = TrackingWs(
        "hub",
        [
            {"id": "hub-slow", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
            {"id": "hub-agy", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo"},
        ],
        timeline_delay=50.0,
        clock=clock,
    )
    ws_remote = TrackingWs(
        "mac",
        [{"id": "mac-q", "status": "idle", "cwd": "/Users/djbclark/src/paseo"}],
        queues={
            "mac-q": {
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
                        "id": "mac-msg-1",
                        "seq": 1,
                        "enqueuedAt": "2026-12-31T21:55:00Z",
                        "sender": {"kind": "agent_message", "agentId": "peer-1"},
                        "held": True,
                        "state": "queued",
                    }
                ],
            }
        },
        clock=clock,
    )
    fleet = FakeFleet(
        "srv_hub",
        {"srv_hub": "vps-hub", "srv_mac": "mac"},
        {"srv_mac": {"status": "online"}},
        {"srv_hub": ws_local, "srv_mac": ws_remote},
    )

    def fake_run(argv, _timeout):
        if argv[0] == str(unstick):
            events.append(f"unstick:{argv[3]}")
            return 0, '{"results": [], "errors": []}', ""
        return 0, "", ""

    rc = W.main(
        ["--apply", "--no-daemon-logs", "--max-runtime-s", "10", "--unstick-bin", str(unstick), "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: now_ts,
        monotonic=lambda: clock[0],
    )
    assert rc == 1
    out_text = capsys.readouterr().out
    assert "scan_budget_exceeded" in out_text
    assert events.index("queue:mac:mac-q") < events.index("promote:mac:mac-q") < events.index("timeline:hub:hub-slow")
    assert events.index("promote:mac:mac-q") < events.index("unstick:hub-agy")
    assert ws_remote.promotions == [("mac-q", "mac-msg-1", "steer")]


def test_local_only_skips_remote_hosts_and_rejects_host_combo(tmp_path, capsys):
    ws_local = FakeWs([{"id": "hub-ok", "status": "idle", "cwd": "/home/djbclark/src/paseo"}])
    ws_mac = FakeWs([{"id": "mac-err", "status": "error", "cwd": "/Users/djbclark/src/paseo"}])
    fleet = FakeFleet(
        "srv_hub",
        {"srv_hub": "vps-hub", "srv_mac": "mac", "srv_bigmac": "bigmac"},
        {"srv_mac": {"status": "online"}, "srv_bigmac": {"status": "offline"}},
        {"srv_hub": ws_local, "srv_mac": ws_mac, "srv_bigmac": DaemonError("should not connect")},
    )
    rc = W.main(
        ["--local-only", "--check", "--no-daemon-logs", "--json", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: 1000.0,
    )
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert [h["host"] for h in report["hosts"]] == ["vps-hub"]
    assert ws_mac.probed_timelines == []

    rc_bad = W.main(
        ["--local-only", "--host", "mac", "--check", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
    )
    assert rc_bad == 2
    assert "--local-only cannot be combined with --host" in capsys.readouterr().err


def test_unstick_ask_stop_and_failures_emit_findings_and_notify_without_json(tmp_path, capsys):
    unstick = tmp_path / "ade-unstick-ask"
    unstick.write_text("#!/bin/sh\nexit 0\n")
    unstick.chmod(0o755)
    # Default --apply (without --allow-unstick-stop) runs read-only --check and alerts on would-recover.
    ws_chk = FakeWs([{"id": "agy-1", "status": "running", "provider": "antigravity/gemini-4-neon", "cwd": "/home/djbclark/src/paseo"}])
    fleet_chk = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws_chk})
    chk_calls: list[list[str]] = []

    def chk_run(argv, _timeout):
        chk_calls.append(argv)
        if argv[0] == str(unstick):
            return 0, json.dumps({"results": [{"agent_id": "agy-1", "action": "would-recover", "stuck_seconds": 350.0}], "errors": []}), ""
        return 0, "", ""

    rc_chk = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--unstick-bin", str(unstick), "--hermes-ping", "hp", "--state-file", str(tmp_path / "check.json")],
        fleet_factory=lambda: fleet_chk,
        run=chk_run,
        now=lambda: 1000.0,
        watcher_lookup=lambda _ws: "watch-1",
    )
    cap_chk = capsys.readouterr()
    assert rc_chk == 1
    assert [str(unstick), "--check", "--only-agent", "agy-1", "--json"] in chk_calls
    assert "unstick_ask_detected" in cap_chk.out
    assert "needs_operator_unstick" in cap_chk.out
    assert "ade-unstick-ask" in cap_chk.err
    assert len(ws_chk.sent_notices) == 1
    assert any(c[0] == "hp" for c in chk_calls)

    # Explicit --allow-unstick-stop passes --apply and reports actions, rc=1, and rc=124 timeouts.
    cases = [
        (
            "cancel",
            (0, json.dumps({"results": [{"agent_id": "agy-1", "action": "recovered-by-cancel", "stuck_seconds": 350.0}], "errors": []}), ""),
            "unstick_ask_action",
            "recovered-by-cancel",
        ),
        (
            "rc1",
            (1, json.dumps({"results": [{"agent_id": "agy-1", "action": "cancel-failed"}], "errors": [{"agent_id": "agy-1", "action": "cancel-failed", "error": "boom"}]}), "boom"),
            "unstick_ask_failed",
            "unstick-failed:rc=1",
        ),
        (
            "timeout",
            (124, "", "timed out after 90s"),
            "unstick_ask_failed",
            "unstick-failed:rc=124",
        ),
    ]
    for label, unstick_resp, expected_kind, expected_rem in cases:
        ws = FakeWs([{"id": "agy-1", "status": "running", "provider": "antigravity/gemini-4-neon", "cwd": "/home/djbclark/src/paseo"}])
        fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
        seen_unstick: list[list[str]] = []
        hp_calls: list[list[str]] = []

        def fake_run(argv, _timeout, _resp=unstick_resp, _hp=hp_calls, _su=seen_unstick):
            if argv[0] == str(unstick):
                _su.append(argv)
                return _resp
            _hp.append(argv)
            return 0, "", ""

        rc = W.main(
            ["--apply", "--allow-unstick-stop", "--notify", "--no-daemon-logs", "--unstick-bin", str(unstick), "--hermes-ping", "hp", "--state-file", str(tmp_path / f"{label}.json")],
            fleet_factory=lambda _f=fleet: _f,
            run=fake_run,
            now=lambda: 1000.0,
            watcher_lookup=lambda _ws: "watch-1",
        )
        captured = capsys.readouterr()
        assert rc == 1
        assert [str(unstick), "--apply", "--only-agent", "agy-1", "--json"] in seen_unstick
        assert expected_kind in captured.out
        assert expected_rem in captured.out
        assert "ade-unstick-ask" in captured.err
        assert len(ws.sent_notices) == 1
        assert expected_kind in ws.sent_notices[0][1]
        assert len(hp_calls) == 1 and hp_calls[0][0] == "hp"


def test_default_run_replaces_invalid_utf8():
    rc, out, err = W._default_run(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff\\xfe\\n')"],
        5.0,
    )
    assert rc == 0
    assert "ok" in out
    assert "\ufffd" in out
    assert err == ""


def test_state_persisted_in_finally_on_escaping_exception(tmp_path):
    now_ts = 1798754400.0
    ws = FakeWs(
        [
            {"id": "a-one", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
            {"id": "a-err", "status": "error", "cwd": "/home/djbclark/src/paseo"},
        ],
        queues={
            "a-one": {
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
                        "id": "m-one",
                        "seq": 1,
                        "enqueuedAt": "2026-12-31T21:55:00Z",
                        "sender": {"kind": "agent_message", "agentId": "peer-1"},
                        "held": True,
                        "state": "queued",
                    }
                ],
            }
        },
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    state_file = tmp_path / "state.json"

    def exploding_watcher(_ws):
        raise RuntimeError("boom")

    rc = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--unstick-bin", "", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        run=lambda _argv, _t: (0, "", ""),
        now=lambda: now_ts,
        watcher_lookup=exploding_watcher,
    )
    assert rc == 2
    saved = json.loads(state_file.read_text())
    assert "vps-hub|a-one|m-one" in saved["promoted"]


def test_queue_guards_nosteer_external_review_and_queue_only(tmp_path, capsys):
    now_ts = 1798754400.0  # 2026-12-31T22:00:00Z
    old_ts = "2026-12-31T21:50:00Z"
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    def item(mid, seq=1, held=False, **extra):
        return {
            "id": mid,
            "seq": seq,
            "enqueuedAt": old_ts,
            "sender": {"kind": "agent_message", "agentId": "peer-1"},
            "held": held,
            "state": "queued",
            **extra,
        }

    agents = [
        {"id": "a-ns-active", "status": "running", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "2026-12-31T22:10:00Z"}},
        {"id": "a-ns-bad", "status": "running", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "not-a-timestamp"}},
        {"id": "a-ns-expired", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "2026-12-31T21:55:00Z"}},
        {"id": "a-ext-run", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.kind": "external-review"}},
        {"id": "a-ext-idle", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.kind": "external-review"}},
        {"id": "a-qo-null", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-qo-cls", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-qo-ms", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-qo-idle", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
    ]
    queues = {
        "a-ns-active": {"readiness": run_ready, "items": [item("m-ns-active")]},
        "a-ns-bad": {"readiness": run_ready, "items": [item("m-ns-bad")]},
        "a-ns-expired": {"readiness": run_ready, "items": [item("m-ns-expired")]},
        "a-ext-run": {"readiness": run_ready, "items": [item("m-ext-run")]},
        "a-ext-idle": {"held": True, "readiness": idle_ready, "items": [item("m-ext-idle", held=True)]},
        "a-qo-null": {
            "readiness": run_ready,
            "items": [
                item("m-qo-1", seq=1, max_queue_wait_s=None),
                item("m-after-qo", seq=2),
            ],
        },
        "a-qo-cls": {"readiness": run_ready, "items": [item("m-qo-cls", deliveryClass="queue-only")]},
        "a-qo-ms": {"readiness": run_ready, "items": [item("m-qo-ms", maxQueueWaitMs=None)]},
        "a-qo-idle": {"held": True, "readiness": idle_ready, "items": [item("m-qo-idle", held=True, max_queue_wait_s=None)]},
    }
    ws = FakeWs(
        agents,
        queues=queues,
        fresh_map={"peer-1": {"id": "peer-1", "status": "idle", "labels": {}}},
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert sorted(ws.promotions) == [
        ("a-ns-expired", "m-ns-expired", "steer"),
        ("a-qo-idle", "m-qo-idle", "steer"),
    ]
    blockers = {
        (f["agent_id"], f["extra"]["message_id"]): f["extra"]["blocker"]
        for f in out["findings"]
        if f["kind"] == "queue_cross_agent_blocked"
    }
    assert blockers == {
        ("a-ns-active", "m-ns-active"): "nosteer_until",
        ("a-ns-bad", "m-ns-bad"): "invalid_nosteer_until",
        ("a-ext-run", "m-ext-run"): "external_review",
        ("a-ext-idle", "m-ext-idle"): "external_review",
        ("a-qo-null", "m-qo-1"): "queue_only",
        ("a-qo-null", "m-after-qo"): "queue_only",
        ("a-qo-cls", "m-qo-cls"): "queue_only",
        ("a-qo-ms", "m-qo-ms"): "queue_only",
    }


def test_sender_external_review_and_unavailable_sender_labels_block_batch(tmp_path, capsys):
    now_ts = 1798754400.0  # 2026-12-31T22:00:00Z
    old_ts = "2026-12-31T21:50:00Z"
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    def item(mid, sender_id, seq=1, held=False):
        return {
            "id": mid,
            "seq": seq,
            "enqueuedAt": old_ts,
            "sender": {"kind": "agent_message", "agentId": sender_id},
            "held": held,
            "state": "queued",
        }

    agents = [
        {"id": "ext-sender", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {"ade.kind": "external-review"}},
        {"id": "ok-sender", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-ext-solo", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-ext-batch", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-missing", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-nolabels", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-idle-missing", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
    ]
    queues = {
        "r-ext-solo": {"readiness": run_ready, "items": [item("m-ext-solo", "ext-sender")]},
        "r-ext-batch": {"readiness": run_ready, "items": [item("m-ext-1", "ext-sender", seq=1), item("m-ok-2", "ok-sender", seq=2)]},
        "r-missing": {"readiness": run_ready, "items": [item("m-missing", "missing-peer")]},
        "r-nolabels": {"readiness": run_ready, "items": [item("m-nolabels", "nolabels-peer")]},
        "r-idle-missing": {"held": True, "readiness": idle_ready, "items": [item("m-idle-ok", "missing-peer", held=True)]},
    }
    ws = FakeWs(
        agents,
        queues=queues,
        fresh_map={"nolabels-peer": {"id": "nolabels-peer", "status": "idle"}},
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert ws.promotions == [("r-idle-missing", "m-idle-ok", "steer")]
    blockers = {
        (f["agent_id"], f["extra"]["message_id"]): f["extra"]["blocker"]
        for f in out["findings"]
        if f["kind"] == "queue_cross_agent_blocked"
    }
    assert blockers == {
        ("r-ext-solo", "m-ext-solo"): "sender_external_review",
        ("r-ext-batch", "m-ext-1"): "sender_external_review",
        ("r-ext-batch", "m-ok-2"): "sender_external_review",
        ("r-missing", "m-missing"): "sender_labels_unavailable",
        ("r-nolabels", "m-nolabels"): "sender_labels_unavailable",
    }


def test_system_and_bridge_origins_blocked_while_running_allowed_on_idle(tmp_path, capsys):
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:50:00Z"
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    def sys_item(mid, label=None, seq=1, held=False, **extra):
        sender = {"kind": "system"}
        if label is not None:
            sender["label"] = label
        return {"id": mid, "seq": seq, "enqueuedAt": old_ts, "sender": sender, "held": held, "state": "queued", **extra}

    agents = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-wake", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-cloud", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-unattr", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-nats", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-gh", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-hp", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-c", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-br", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-local-ok", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "i-wake", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
        {"id": "i-nats", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
    ]
    queues = {
        "r-wake": {
            "readiness": run_ready,
            "items": [
                sys_item("m-wake", "ade:coord-wake", seq=1),
                {"id": "m-behind-wake", "seq": 2, "enqueuedAt": old_ts, "sender": {"kind": "agent_message", "agentId": "ok-peer"}, "held": False, "state": "queued"},
            ],
        },
        "r-cloud": {"readiness": run_ready, "items": [sys_item("m-cloud", "ade:cloud-intake")]},
        "r-unattr": {"readiness": run_ready, "items": [sys_item("m-unattr", None)]},
        "r-nats": {"readiness": run_ready, "items": [sys_item("m-nats", "ade:load-watch", originTransport="nats")]},
        "r-gh": {"readiness": run_ready, "items": [sys_item("m-gh", "ade:load-watch", originTransport="github")]},
        "r-hp": {"readiness": run_ready, "items": [sys_item("m-hp", "ade:load-watch", originTransport="holepunch")]},
        "r-c": {"readiness": run_ready, "items": [sys_item("m-c", "ade:load-watch", originTransport="cloud")]},
        "r-br": {"readiness": run_ready, "items": [sys_item("m-br", "ade:load-watch", originTransport="bridge")]},
        "r-local-ok": {"readiness": run_ready, "items": [sys_item("m-local-ok", "ade:load-watch", originTransport="local")]},
        "i-wake": {"held": True, "readiness": idle_ready, "items": [sys_item("m-i-wake", "ade:coord-wake", held=True)]},
        "i-nats": {"held": True, "readiness": idle_ready, "items": [sys_item("m-i-nats", "ade:load-watch", held=True, originTransport="nats")]},
    }
    ws = FakeWs(agents, queues=queues)
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert sorted(ws.promotions) == [
        ("i-nats", "m-i-nats", "steer"),
        ("i-wake", "m-i-wake", "steer"),
        ("r-local-ok", "m-local-ok", "steer"),
    ]
    blockers = {
        (f["agent_id"], f["extra"]["message_id"]): f["extra"]["blocker"]
        for f in out["findings"]
        if f["kind"] == "queue_cross_agent_blocked"
    }
    assert blockers[("r-wake", "m-wake")] == "disallowed_steer_origin:ade:coord-wake"
    assert blockers[("r-wake", "m-behind-wake")] == "disallowed_steer_origin:ade:coord-wake"
    assert blockers[("r-cloud", "m-cloud")] == "disallowed_steer_origin:ade:cloud-intake"
    assert blockers[("r-unattr", "m-unattr")] == "unattributed_system_origin"
    assert blockers[("r-nats", "m-nats")] == "disallowed_origin_transport:nats"
    assert blockers[("r-gh", "m-gh")] == "disallowed_origin_transport:github"
    assert blockers[("r-hp", "m-hp")] == "disallowed_origin_transport:holepunch"
    assert blockers[("r-c", "m-c")] == "disallowed_origin_transport:cloud"
    assert blockers[("r-br", "m-br")] == "disallowed_origin_transport:bridge"


def test_numeric_delivery_class_thresholds_while_running(tmp_path, capsys):
    base_ts = 1798754400.0  # 2026-12-31T22:00:00Z
    enq_ts = "2026-12-31T22:00:00Z"
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    def run_at(age_s, idx):
        agents = [
            {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-c0-local", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-c0-xhost", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-c1", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-c2", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-c3", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-omit", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-wait600", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
            {"id": "a-wait600-camel", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        ]

        def it(mid, *, server_id=None, **extra):
            sender = {"kind": "agent_message", "agentId": "ok-peer"}
            if server_id is not None:
                sender["serverId"] = server_id
            return {"id": mid, "seq": 1, "enqueuedAt": enq_ts, "sender": sender, "held": False, "state": "queued", **extra}

        queues = {
            "a-c0-local": {"readiness": run_ready, "items": [it("m-c0-local", deliveryClass=0)]},
            "a-c0-xhost": {"readiness": run_ready, "items": [it("m-c0-xhost", server_id="srv_mac", deliveryClass=0)]},
            "a-c1": {"readiness": run_ready, "items": [it("m-c1", deliveryClass=1)]},
            "a-c2": {"readiness": run_ready, "items": [it("m-c2", deliveryClass=2)]},
            "a-c3": {"readiness": run_ready, "items": [it("m-c3", deliveryClass=3)]},
            "a-omit": {"readiness": run_ready, "items": [it("m-omit")]},
            "a-wait600": {"readiness": run_ready, "items": [it("m-wait600", deliveryClass=3, max_queue_wait_s=600)]},
            "a-wait600-camel": {"readiness": run_ready, "items": [it("m-wait600-camel", deliveryClass=3, maxQueueWait=600)]},
        }
        ws_local = FakeWs(agents, queues=queues)
        ws_mac = FakeWs([], fresh_map={"ok-peer": {"id": "ok-peer", "status": "idle", "labels": {}}})
        fleet = FakeFleet(
            "srv_hub",
            {"srv_hub": "vps-hub", "srv_mac": "mac"},
            {"srv_mac": {"status": "online"}},
            {"srv_hub": ws_local, "srv_mac": ws_mac},
        )
        W.main(
            ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / f"s{idx}.json")],
            fleet_factory=lambda: fleet,
            now=lambda: base_ts + age_s,
        )
        capsys.readouterr()
        return sorted(ws_local.promotions)

    assert run_at(45.0, 1) == [("a-c0-local", "m-c0-local", "steer")]
    assert run_at(140.0, 2) == [
        ("a-c0-local", "m-c0-local", "steer"),
        ("a-c0-xhost", "m-c0-xhost", "steer"),
        ("a-c1", "m-c1", "steer"),
    ]
    assert run_at(200.0, 3) == [
        ("a-c0-local", "m-c0-local", "steer"),
        ("a-c0-xhost", "m-c0-xhost", "steer"),
        ("a-c1", "m-c1", "steer"),
        ("a-c2", "m-c2", "steer"),
        ("a-c3", "m-c3", "steer"),
        ("a-omit", "m-omit", "steer"),
    ]


def test_non_steerable_provider_blocked_while_running_allowed_on_idle(tmp_path, capsys):
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:50:00Z"
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    def item(mid, held=False):
        return {
            "id": mid,
            "seq": 1,
            "enqueuedAt": old_ts,
            "sender": {"kind": "agent_message", "agentId": "ok-peer"},
            "held": held,
            "state": "queued",
        }

    agents = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-agy", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-agy-m", "status": "running", "provider": "antigravity/gemini-4-neon", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-hermes", "status": "running", "provider": "hermes-djbclark-ade", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-grok", "status": "running", "provider": "grok", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-none", "status": "running", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-claude", "status": "running", "provider": "claude-mit", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-codex", "status": "running", "provider": "codex", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-pi", "status": "running", "provider": "pi", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p-agy-idle", "status": "idle", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo"},
    ]
    queues = {
        "p-agy": {"readiness": run_ready, "items": [item("m-agy")]},
        "p-agy-m": {"readiness": run_ready, "items": [item("m-agy-m")]},
        "p-hermes": {"readiness": run_ready, "items": [item("m-hermes")]},
        "p-grok": {"readiness": run_ready, "items": [item("m-grok")]},
        "p-none": {"readiness": run_ready, "items": [item("m-none")]},
        "p-claude": {"readiness": run_ready, "items": [item("m-claude")]},
        "p-codex": {"readiness": run_ready, "items": [item("m-codex")]},
        "p-pi": {"readiness": run_ready, "items": [item("m-pi")]},
        "p-agy-idle": {"held": True, "readiness": idle_ready, "items": [item("m-agy-idle", held=True)]},
    }
    ws = FakeWs(agents, queues=queues)
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert sorted(ws.promotions) == [
        ("p-agy-idle", "m-agy-idle", "steer"),
        ("p-claude", "m-claude", "steer"),
        ("p-codex", "m-codex", "steer"),
        ("p-pi", "m-pi", "steer"),
    ]
    blockers = {
        (f["agent_id"], f["extra"]["message_id"]): f["extra"]["blocker"]
        for f in out["findings"]
        if f["kind"] == "queue_cross_agent_blocked"
    }
    assert blockers == {
        ("p-agy", "m-agy"): "provider_not_steerable:antigravity",
        ("p-agy-m", "m-agy-m"): "provider_not_steerable:antigravity",
        ("p-hermes", "m-hermes"): "provider_not_steerable:hermes",
        ("p-grok", "m-grok"): "provider_not_steerable:grok",
        ("p-none", "m-none"): "provider_not_steerable:unknown",
    }


def test_notify_escalation_and_renotify_retry_failed_channel_independently():
    state: dict[str, dict] = {"notified": {}}
    f_warn = W.Finding(key="vps-hub|k1", kind="tab_timeline_slow", severity="warn", host="vps-hub", server_id="srv_hub", detail="slow")
    f_alert = W.Finding(key="vps-hub|k1", kind="tab_timeline_slow", severity="alert", host="vps-hub", server_id="srv_hub", detail="worse")
    hp_fail = [False]
    hp_calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        hp_calls.append(argv)
        return (1, "", "down") if hp_fail[0] else (0, "", "")

    ws1 = FakeWs([])
    fleet1 = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws1})
    w_due, h_due = W.select_notifiable_channels([f_warn], state, renotify_after_s=3600.0, now=lambda: 1000.0)
    assert len(w_due) == 1 and len(h_due) == 1
    W.notify_findings(fleet1, w_due, h_due, state, hermes_ping="hp", run=fake_run, now=lambda: 1000.0, watcher_lookup=lambda _ws: "watch-1")
    assert len(ws1.sent_notices) == 1 and len(hp_calls) == 1

    # Escalation warn -> alert: watcher succeeds, hermes fails.
    hp_fail[0] = True
    hp_calls.clear()
    ws2 = FakeWs([])
    fleet2 = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws2})
    w_due, h_due = W.select_notifiable_channels([f_alert], state, renotify_after_s=3600.0, now=lambda: 1100.0)
    assert len(w_due) == 1 and len(h_due) == 1
    W.notify_findings(fleet2, w_due, h_due, state, hermes_ping="hp", run=fake_run, now=lambda: 1100.0, watcher_lookup=lambda _ws: "watch-1")
    assert len(ws2.sent_notices) == 1 and len(hp_calls) == 1

    # Next tick inside cooldown: MUST retry ONLY hermes (NOT drop it, NOT duplicate watcher).
    hp_fail[0] = False
    hp_calls.clear()
    ws3 = FakeWs([])
    fleet3 = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws3})
    w_due, h_due = W.select_notifiable_channels([f_alert], state, renotify_after_s=3600.0, now=lambda: 1200.0)
    assert w_due == [] and len(h_due) == 1
    W.notify_findings(fleet3, w_due, h_due, state, hermes_ping="hp", run=fake_run, now=lambda: 1200.0, watcher_lookup=lambda _ws: "watch-1")
    assert ws3.sent_notices == [] and len(hp_calls) == 1

    # Renotify expiry at t=5000: watcher succeeds, hermes fails -> t=5100 retries ONLY hermes.
    hp_fail[0] = True
    hp_calls.clear()
    ws4 = FakeWs([])
    fleet4 = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws4})
    w_due, h_due = W.select_notifiable_channels([f_alert], state, renotify_after_s=3600.0, now=lambda: 5000.0)
    assert len(w_due) == 1 and len(h_due) == 1
    W.notify_findings(fleet4, w_due, h_due, state, hermes_ping="hp", run=fake_run, now=lambda: 5000.0, watcher_lookup=lambda _ws: "watch-1")
    hp_fail[0] = False
    hp_calls.clear()
    ws5 = FakeWs([])
    fleet5 = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws5})
    w_due, h_due = W.select_notifiable_channels([f_alert], state, renotify_after_s=3600.0, now=lambda: 5100.0)
    assert w_due == [] and len(h_due) == 1
    W.notify_findings(fleet5, w_due, h_due, state, hermes_ping="hp", run=fake_run, now=lambda: 5100.0, watcher_lookup=lambda _ws: "watch-1")
    assert ws5.sent_notices == [] and len(hp_calls) == 1


def test_unknown_host_exits_2_without_notify_and_runtime_error_separate_from_daemon_unreachable(tmp_path, capsys):
    state_file = tmp_path / "state.json"
    hp_calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        hp_calls.append(argv)
        return 0, "", ""

    ws = FakeWs([{"id": "a-err", "status": "error", "cwd": "/home/djbclark/src/paseo"}])
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc_unk = W.main(
        ["--host", "bogus", "--notify", "--no-daemon-logs", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: 1000.0,
    )
    assert rc_unk == 2
    assert "unknown --host value(s): bogus" in capsys.readouterr().err
    assert hp_calls == []

    # Runtime error AFTER Fleet.__enter__ uses local|runtime_error, separate from local|daemon_unreachable.
    def boom(_ws):
        raise RuntimeError("boom")

    rc_rt = W.main(
        ["--notify", "--no-daemon-logs", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: 1000.0,
        watcher_lookup=boom,
    )
    assert rc_rt == 2
    assert len(hp_calls) == 1 and "tab-watch runtime error" in hp_calls[0][1]

    # Subsequent Fleet.__enter__ failure MUST still send local|daemon_unreachable!
    def broken_fleet():
        raise DaemonError("connection refused")

    hp_calls.clear()
    rc_down = W.main(
        ["--notify", "--no-daemon-logs", "--hermes-ping", "hp", "--state-file", str(state_file)],
        fleet_factory=broken_fleet,
        run=fake_run,
        now=lambda: 1100.0,
    )
    assert rc_down == 2
    assert len(hp_calls) == 1 and "local Paseo daemon unreachable" in hp_calls[0][1]
    saved = json.loads(state_file.read_text())
    assert "local|runtime_error" in saved["notified"]
    assert "local|daemon_unreachable" in saved["notified"]


def test_running_recipient_missing_labels_fails_closed(tmp_path, capsys):
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:50:00Z"
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    agents = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "r-nolabels", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo"},
        {"id": "i-nolabels", "status": "idle", "provider": "claude", "cwd": "/home/djbclark/src/paseo"},
    ]
    queues = {
        "r-nolabels": {"readiness": run_ready, "items": [{"id": "m-r", "seq": 1, "enqueuedAt": old_ts, "sender": {"kind": "agent_message", "agentId": "ok-peer"}, "held": False, "state": "queued"}]},
        "i-nolabels": {"held": True, "readiness": idle_ready, "items": [{"id": "m-i", "seq": 1, "enqueuedAt": old_ts, "sender": {"kind": "agent_message", "agentId": "ok-peer"}, "held": True, "state": "queued"}]},
    }
    ws = FakeWs(agents, queues=queues)
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert ws.promotions == [("i-nolabels", "m-i", "steer")]
    blocked = [f for f in out["findings"] if f["agent_id"] == "r-nolabels"]
    assert blocked[0]["extra"]["blocker"] == "recipient_labels_unavailable"


def test_stuck_initializing_stop_respects_nosteer_and_external_review(tmp_path, capsys):
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:50:00Z"
    agents = [
        {"id": "s-ns", "status": "initializing", "updatedAt": old_ts, "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "2026-12-31T22:10:00Z"}},
        {"id": "s-bad-ns", "status": "initializing", "updatedAt": old_ts, "cwd": "/home/djbclark/src/paseo", "labels": {"ade.nosteer_until": "bad"}},
        {"id": "s-ext", "status": "initializing", "updatedAt": old_ts, "cwd": "/home/djbclark/src/paseo", "labels": {"ade.kind": "external-review"}},
        {"id": "s-bad-lbl", "status": "initializing", "updatedAt": old_ts, "cwd": "/home/djbclark/src/paseo", "labels": "oops"},
    ]
    ws = FakeWs(agents)
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    stop_calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        stop_calls.append(argv)
        return 0, '{"stoppedCount": 1}', ""

    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--paseo", "paseo", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    rem = {f["agent_id"]: f["remediation"] for f in out["findings"] if f["kind"] == "tab_stuck_initializing"}
    assert rem == {
        "s-ns": "skipped-nosteer-until",
        "s-bad-ns": "skipped-invalid-nosteer-until",
        "s-ext": "skipped-external-review",
        "s-bad-lbl": "skipped-invalid-labels",
    }
    assert stop_calls == []


def test_queue_missing_seq_falls_back_to_index_and_preserves_entry_seq():
    # Entry-level seq is preserved when value omits seq.
    class EntrySeqWs:
        server_info = {"features": {"agentMessageQueue": True}}

        def rpc(self, _msg, expected_type=None, timeout=None):
            return {
                "type": expected_type,
                "snapshot": {
                    "meta": {"held": False, "readiness": None},
                    "items": [{"seq": 7, "value": {"id": "m7", "state": "queued"}}],
                },
                "error": None,
            }, None

    synced = W.sync_agent_queue(EntrySeqWs(), "a1")
    assert synced is not None and synced["items"][0]["seq"] == 7

    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    agent = {"id": "a1", "status": "running", "provider": "claude", "labels": {}}
    qdata = {"held": False, "readiness": run_ready, "items": []}

    user_first = [
        {"id": "u1", "state": "queued", "sender": {"kind": "user"}},
        {"id": "p1", "state": "queued", "sender": {"kind": "agent_message", "agentId": "ok"}},
    ]
    assert W._evaluate_queue_blocker(
        agent, qdata, user_first[1], user_first, dann_agent=False, self_agent_id="", sender_labels_fn=lambda _i: {}
    ) == "human_item_ahead"

    qo_first = [
        {"id": "q1", "state": "queued", "max_queue_wait_s": None, "sender": {"kind": "agent_message", "agentId": "ok"}},
        {"id": "p2", "state": "queued", "sender": {"kind": "agent_message", "agentId": "ok"}},
    ]
    assert W._evaluate_queue_blocker(
        agent, qdata, qo_first[1], qo_first, dann_agent=False, self_agent_id="", sender_labels_fn=lambda _i: {}
    ) == "queue_only"

    ext_first = [
        {"id": "e1", "state": "queued", "sender": {"kind": "agent_message", "agentId": "ext"}},
        {"id": "p3", "state": "queued", "sender": {"kind": "agent_message", "agentId": "ok"}},
    ]
    assert W._evaluate_queue_blocker(
        agent,
        qdata,
        ext_first[1],
        ext_first,
        dann_agent=False,
        self_agent_id="",
        sender_labels_fn=lambda it: {"ade.kind": "external-review"} if it["id"] == "e1" else {},
    ) == "sender_external_review"


def test_hermes_names_multiple_findings_and_only_stamps_named_batch():
    findings = [
        W.Finding(key=f"vps-hub|k{i}", kind=f"kind_{i}", severity="alert", host="vps-hub", server_id="srv_hub", detail=f"det-{i}")
        for i in range(8)
    ]
    state: dict[str, dict] = {"notified": {}}
    hp_calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        hp_calls.append(argv)
        return 0, "", ""

    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": FakeWs([])})
    W.notify_findings(fleet, [], findings, state, hermes_ping="hp", run=fake_run, now=lambda: 1000.0)
    assert len(hp_calls) == 1
    first_msg = hp_calls[0][1]
    for i in range(6):
        assert f"kind_{i}" in first_msg
    assert "+2 more" in first_msg
    assert sorted(state["notified"].keys()) == [f"vps-hub|k{i}" for i in range(6)]

    # Remaining 2 overflow findings MUST remain due immediately without 1h suppression.
    hp_calls.clear()
    _w_due, h_due = W.select_notifiable_channels(findings, state, renotify_after_s=3600.0, now=lambda: 1100.0)
    assert [f.key for f in h_due] == ["vps-hub|k6", "vps-hub|k7"]
    W.notify_findings(fleet, [], h_due, state, hermes_ping="hp", run=fake_run, now=lambda: 1100.0)
    assert len(hp_calls) == 1 and "kind_6" in hp_calls[0][1] and "kind_7" in hp_calls[0][1]
    assert sorted(state["notified"].keys()) == [f"vps-hub|k{i}" for i in range(8)]


def test_dead_socket_mid_scan_emits_single_host_unreachable_no_cascade(tmp_path, capsys):
    class DroppingWs(FakeWs):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.dead = False
            self.closed_calls = 0

        def close(self):
            self.closed_calls += 1

        def connect(self):
            if self.dead:
                raise ConnectionResetError("daemon gone")

        def fetch_agent_timeline(self, agent_id, **kwargs):
            if agent_id == "t2":
                self.probed_timelines.append(agent_id)
                self.dead = True
                raise ConnectionResetError("peer reset")
            return super().fetch_agent_timeline(agent_id, **kwargs)

    ws = DroppingWs(
        [
            {"id": "t1", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
            {"id": "t2", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
            {"id": "t3", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
            {"id": "t4", "status": "error", "cwd": "/home/djbclark/src/paseo"},
        ]
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    state_file = tmp_path / "state.json"
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        now=lambda: 1000.0,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    unreach = [f for f in out["findings"] if f["kind"] == "host_unreachable"]
    assert len(unreach) == 1
    assert [f for f in out["findings"] if f["kind"] == "tab_timeline_unresponsive"] == []
    assert ws.probed_timelines == ["t1", "t2"]
    assert ws.closed_calls == 1
    assert out["unreachable_servers"] == ["srv_hub"]
    t4_f = next(f for f in out["findings"] if f["agent_id"] == "t4")
    assert t4_f["remediation"] == "skipped-host-unreachable"
    saved = json.loads(state_file.read_text())
    assert saved["remediated"] == {}


def test_aged_item_behind_silent_prefix_closer_emits_blocked_finding(tmp_path, capsys):
    now_ts = 1798754400.0  # 2026-12-31T22:00:00Z
    old_ts = "2026-12-31T21:56:40Z"  # 200s old (>= 180s, < 600s)
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    agents = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-bad-ts", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-custom", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a-wait", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
    ]

    def peer(mid, seq=2, enq=old_ts, **extra):
        return {
            "id": mid,
            "seq": seq,
            "enqueuedAt": enq,
            "sender": {"kind": "agent_message", "agentId": "ok-peer"},
            "held": False,
            "state": "queued",
            **extra,
        }

    queues = {
        "a-bad-ts": {
            "readiness": run_ready,
            "items": [peer("p-bad", seq=1, enq=""), peer("m-after-bad", seq=2)],
        },
        "a-custom": {
            "readiness": run_ready,
            "items": [
                {"id": "p-cust", "seq": 1, "enqueuedAt": old_ts, "sender": {"kind": "custom"}, "held": False, "state": "queued"},
                peer("m-after-cust", seq=2),
            ],
        },
        "a-wait": {
            "readiness": run_ready,
            "items": [peer("p-wait", seq=1, maxQueueWaitMs=600000), peer("m-after-wait", seq=2)],
        },
    }
    ws = FakeWs(agents, queues=queues)
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert ws.promotions == []
    blockers = {
        (f["agent_id"], f["extra"]["message_id"]): f["extra"]["blocker"]
        for f in out["findings"]
        if f["kind"] == "queue_cross_agent_blocked"
    }
    assert blockers == {
        ("a-bad-ts", "m-after-bad"): "preceding_invalid_enqueued_at",
        ("a-custom", "m-after-cust"): "preceding_sender:custom",
        ("a-wait", "m-after-wait"): "preceding_not_yet_aged",
    }


def test_remediate_budget_exceeded_stops_remaining_unstick_and_reprobes(tmp_path, capsys):
    clock = [0.0]
    unstick = tmp_path / "ade-unstick-ask"
    unstick.write_text("#!/bin/sh\nexit 0\n")
    unstick.chmod(0o755)
    ws = FakeWs(
        [
            {"id": "agy-1", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo"},
            {"id": "agy-2", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo"},
            {"id": "err-1", "status": "error", "cwd": "/home/djbclark/src/paseo"},
        ]
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    unstick_seen: list[str] = []

    def fake_run(argv, _timeout):
        if argv[0] == str(unstick):
            unstick_seen.append(argv[3])
            clock[0] += 10.0
            return 0, '{"results": [], "errors": []}', ""
        return 0, "", ""

    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--max-remediate-s", "5", "--unstick-bin", str(unstick), "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: 1000.0,
        monotonic=lambda: clock[0],
        sleep=lambda _s: None,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert unstick_seen == ["agy-1"]
    assert any(f["kind"] == "remediate_budget_exceeded" for f in out["findings"])
    err_f = next(f for f in out["findings"] if f["agent_id"] == "err-1")
    assert err_f["remediation"] == "skipped-remediate-budget"


def test_promote_aligns_and_restores_ws_and_routed_socket_timeout():
    class Sock:
        def __init__(self, timeout):
            self.timeout = timeout

    class ParentWs:
        def __init__(self, timeout):
            self.timeout = timeout
            self._ws = Sock(timeout)

    class Route:
        def __init__(self, parent):
            self.parent = parent

    class TimeoutWs:
        def __init__(self, timeout, *, routed=False, fail=False):
            self.timeout = timeout
            self._parent = ParentWs(timeout) if routed else None
            self._ws = Route(self._parent) if routed else Sock(timeout)
            self._fail = fail
            self.observed: list[tuple[float, ...]] = []

        def rpc(self, _msg, expected_type=None, timeout=None):
            if self._parent is not None:
                self.observed.append((timeout, self.timeout, self._parent.timeout, self._parent._ws.timeout))
            else:
                self.observed.append((timeout, self.timeout, self._ws.timeout))
            if self._fail:
                raise DaemonError("boom")
            return {"type": expected_type, "promoted": True, "dispatchedIds": ["m1"]}, None

    local_ws = TimeoutWs(10.0)
    res = W.promote_agent_queue_item(local_ws, "a1", "m1", timeout=10.0)
    assert res["promoted"] is True
    assert local_ws.observed == [(20.0, 20.0, 20.0)]
    assert local_ws.timeout == 10.0 and local_ws._ws.timeout == 10.0

    routed_fail = TimeoutWs(10.0, routed=True, fail=True)
    try:
        W.promote_agent_queue_item(routed_fail, "a1", "m1", timeout=10.0)
        raise AssertionError("expected DaemonError")
    except DaemonError:
        pass
    assert routed_fail.observed == [(20.0, 20.0, 20.0, 20.0)]
    assert routed_fail.timeout == 10.0
    assert routed_fail._parent.timeout == 10.0
    assert routed_fail._parent._ws.timeout == 10.0


def test_rpc_level_daemon_error_does_not_mark_host_dead(tmp_path, capsys):
    assert W._is_socket_dropped_error(DaemonError("daemon RPC error (INTERNAL): ACP transport closed")) is False
    assert W._is_socket_dropped_error(DaemonError("daemon RPC failed: socket closed")) is False
    assert W._is_socket_dropped_error(DaemonError("typeof error")) is False
    assert W._is_socket_dropped_error(DaemonError("daemon WebSocket timed out")) is False
    assert W._is_socket_dropped_error(DaemonError("daemon WebSocket frame is not JSON")) is False

    assert W._is_socket_dropped_error(ConnectionResetError("peer reset")) is True
    assert W._is_socket_dropped_error(DaemonError("daemon WebSocket closed unexpectedly")) is True
    assert W._is_socket_dropped_error(DaemonError("registered host route closed")) is True
    assert W._is_socket_dropped_error(DaemonError("unexpected EOF on stream")) is True

    class RpcErrWs(FakeWs):
        def fetch_agent_timeline(self, agent_id, **kwargs):
            self.probed_timelines.append(agent_id)
            if agent_id == "t1":
                raise DaemonError("daemon RPC error (INTERNAL): ACP transport closed")
            return {"entries": []}

    ws = RpcErrWs(
        [
            {"id": "t1", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
            {"id": "t2", "status": "idle", "cwd": "/home/djbclark/src/paseo"},
        ]
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    rc = W.main(
        ["--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: 1000.0,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["unreachable_servers"] == []
    assert [f for f in out["findings"] if f["kind"] == "host_unreachable"] == []
    assert ws.probed_timelines == ["t1", "t2"]
    unresp = [f for f in out["findings"] if f["kind"] == "tab_timeline_unresponsive"]
    assert [f["agent_id"] for f in unresp] == ["t1"]


def test_phase1_queue_reopen_still_runs_status_and_unstick_checks(tmp_path, capsys):
    unstick = tmp_path / "ade-unstick-ask"
    unstick.write_text("#!/bin/sh\nexit 0\n")
    unstick.chmod(0o755)

    class ReopenQueueWs(FakeWs):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.rpc_calls: dict[str, int] = {}
            self.closed_calls = 0
            self.connect_calls = 0

        def close(self):
            self.closed_calls += 1

        def connect(self):
            self.connect_calls += 1

        def rpc(self, msg, expected_type=None, timeout=None):
            if msg.get("type") == "agent.queue.sync.request":
                aid = msg["args"]["agentId"]
                n = self.rpc_calls.get(aid, 0) + 1
                self.rpc_calls[aid] = n
                if n == 1:
                    raise ConnectionResetError(f"drop {aid}")
                if aid == "agy-1":
                    raise DaemonError("daemon RPC error (INTERNAL): queue busy")
            return super().rpc(msg, expected_type=expected_type, timeout=timeout)

    ws = ReopenQueueWs(
        [
            {"id": "err-1", "status": "error", "provider": "claude", "cwd": "/home/djbclark/src/paseo"},
            {"id": "agy-1", "status": "running", "provider": "antigravity", "cwd": "/home/djbclark/src/paseo"},
            {
                "id": "init-1",
                "status": "initializing",
                "updatedAt": "2026-12-31T21:50:00Z",
                "cwd": "/home/djbclark/src/paseo",
            },
        ]
    )
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    unstick_seen: list[str] = []

    def fake_run(argv, _timeout):
        if argv[0] == str(unstick):
            assert argv[1:3] == ["--check", "--only-agent"]
            unstick_seen.append(argv[3])
            return 0, '{"results": [], "errors": []}', ""
        return 0, "", ""

    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", str(unstick), "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: 1798754400.0,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["unreachable_servers"] == []
    assert [f for f in out["findings"] if f["kind"] == "host_unreachable"] == []
    assert [f["agent_id"] for f in out["findings"] if f["kind"] == "tab_error_state"] == ["err-1"]
    assert [f["agent_id"] for f in out["findings"] if f["kind"] == "tab_stuck_initializing"] == ["init-1"]
    assert unstick_seen == ["agy-1"]
    q_fail = [f for f in out["findings"] if f["kind"] == "queue_sync_failed"]
    assert len(q_fail) == 1 and q_fail[0]["extra"]["failed_count"] == 1
    assert ws.connect_calls == 3


def test_phase2_connect_failure_marks_server_unreachable_and_skips_reprobe(tmp_path, capsys):
    class Phase2FailFleet(FakeFleet):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.mac_connects = 0

        @contextmanager
        def connect(self, server_id):
            if server_id == "srv_mac":
                self.mac_connects += 1
                if self.mac_connects >= 2:
                    raise DaemonError("registered host route closed")
            yield self._sockets[server_id]

    ws_local = FakeWs([])
    ws_mac = FakeWs([{"id": "err-mac", "status": "error", "cwd": "/Users/djbclark/src/paseo"}])
    fleet = Phase2FailFleet(
        "srv_hub",
        {"srv_hub": "vps-hub", "srv_mac": "mac"},
        {"srv_mac": {"status": "online"}},
        {"srv_hub": ws_local, "srv_mac": ws_mac},
    )
    state_file = tmp_path / "state.json"
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(state_file)],
        fleet_factory=lambda: fleet,
        now=lambda: 1000.0,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert "srv_mac" in out["unreachable_servers"]
    unreach = [f for f in out["findings"] if f["kind"] == "host_unreachable" and f["server_id"] == "srv_mac"]
    assert len(unreach) == 1
    err_f = next(f for f in out["findings"] if f["agent_id"] == "err-mac")
    assert err_f["remediation"] == "skipped-host-unreachable"
    assert fleet.mac_connects == 2
    saved = json.loads(state_file.read_text())
    assert saved["remediated"] == {}


def test_idle_to_running_flip_skips_unaged_running_batch_without_alert(tmp_path, capsys):
    now_ts = 1798754400.0  # 2026-12-31T22:00:00Z
    ts_20s = "2026-12-31T21:59:40Z"
    ts_200s = "2026-12-31T21:56:40Z"
    ts_400s = "2026-12-31T21:53:20Z"
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }
    run_ready = {
        "isRunning": True,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    class FlippingWs(FakeWs):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.sync_counts: dict[str, int] = {}

        def rpc(self, msg, expected_type=None, timeout=None):
            if msg.get("type") == "agent.queue.sync.request":
                aid = msg["args"]["agentId"]
                n = self.sync_counts.get(aid, 0) + 1
                self.sync_counts[aid] = n
                if aid in self._queues and n >= 2:
                    q = dict(self._queues[aid])
                    q["readiness"] = run_ready
                    return {
                        "type": "agent.queue.sync.response",
                        "snapshot": {
                            "meta": {"held": q.get("held", False), "readiness": q["readiness"]},
                            "items": [{"seq": i, "value": it} for i, it in enumerate(q.get("items", []))],
                        },
                        "error": None,
                    }, None
            return super().rpc(msg, expected_type=expected_type, timeout=timeout)

    def peer(mid, seq, enq, **extra):
        return {
            "id": mid,
            "seq": seq,
            "enqueuedAt": enq,
            "sender": {"kind": "agent_message", "agentId": "ok-peer"},
            "held": True,
            "state": "queued",
            **extra,
        }

    # Subcase 1: single 20s-old Class 3 / maxQueueWaitMs=600000 item flips idle->running.
    agents1 = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "a1", "status": "idle", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
    ]
    ws1 = FlippingWs(
        agents1,
        fresh_map={"a1": {"id": "a1", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}}},
        queues={"a1": {"held": True, "readiness": idle_ready, "items": [peer("m1", 1, ts_20s, deliveryClass=3, maxQueueWaitMs=600000)]}},
    )
    state1 = tmp_path / "s1.json"
    rc1 = W.main(
        ["--apply", "--notify", "--dry-run", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(state1)],
        fleet_factory=lambda: FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws1}),
        now=lambda: now_ts,
    )
    # Use non-dry-run so pre-promote recheck actually executes.
    capsys.readouterr()
    assert rc1 == 1
    ws1b = FlippingWs(
        agents1,
        fresh_map={"a1": {"id": "a1", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}}},
        queues={"a1": {"held": True, "readiness": idle_ready, "items": [peer("m1", 1, ts_20s, deliveryClass=3, maxQueueWaitMs=600000)]}},
    )
    rc = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(state1)],
        fleet_factory=lambda: FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws1b}),
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert ws1b.promotions == []
    f1 = next(f for f in out["findings"] if f["agent_id"] == "a1")
    assert f1["kind"] == "queue_cross_agent_drainable"
    assert f1["remediation"] == "skipped-running-not-yet-aged"
    assert out["notify"]["would_send"] == 0
    assert json.loads(state1.read_text())["promoted"] == {}

    # Subcase 2: 2-item batch where target item 2 is 400s old, item 1 ahead has maxQueueWaitMs=600000 (200s old).
    ws2 = FlippingWs(
        agents1,
        fresh_map={"a1": {"id": "a1", "status": "running", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}}},
        queues={
            "a1": {
                "held": True,
                "readiness": idle_ready,
                "items": [
                    peer("m-head", 1, ts_200s, maxQueueWaitMs=600000),
                    peer("m-tail", 2, ts_400s),
                ],
            }
        },
    )
    state2 = tmp_path / "s2.json"
    rc2 = W.main(
        ["--apply", "--notify", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(state2)],
        fleet_factory=lambda: FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws2}),
        now=lambda: now_ts,
    )
    assert rc2 == 1
    out2 = json.loads(capsys.readouterr().out)
    assert ws2.promotions == []
    f2 = next(f for f in out2["findings"] if f["agent_id"] == "a1")
    assert f2["kind"] == "queue_cross_agent_drainable"
    assert f2["remediation"] == "skipped-running-not-yet-aged"
    assert out2["notify"]["would_send"] == 0
    assert json.loads(state2.read_text())["promoted"] == {}


def test_promote_socket_drop_reopens_or_marks_host_unreachable(tmp_path, capsys):
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:55:00Z"
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    def q_entry(mid):
        return {
            "held": True,
            "readiness": idle_ready,
            "items": [
                {
                    "id": mid,
                    "seq": 1,
                    "enqueuedAt": old_ts,
                    "sender": {"kind": "agent_message", "agentId": "ok-peer"},
                    "held": True,
                    "state": "queued",
                }
            ],
        }

    # Subcase A: transient socket drop during recheck recovers via reopen.
    class ReopenRecheckWs(FakeWs):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.dropped_once = False
            self.reopens = 0

        def close(self):
            pass

        def connect(self):
            self.reopens += 1

        def fetch_agent(self, agent_id, **kwargs):
            if agent_id == "p1" and not self.dropped_once:
                self.dropped_once = True
                raise ConnectionResetError("transient reset")
            return super().fetch_agent(agent_id, **kwargs)

    agents_a = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p1", "status": "idle", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
    ]
    ws_a = ReopenRecheckWs(agents_a, queues={"p1": q_entry("m1")})
    rc_a = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "sa.json")],
        fleet_factory=lambda: FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws_a}),
        now=lambda: now_ts,
    )
    assert rc_a == 1
    out_a = json.loads(capsys.readouterr().out)
    assert ws_a.reopens == 1
    assert ws_a.promotions == [("p1", "m1", "steer")]
    assert out_a["unreachable_servers"] == []
    assert next(f for f in out_a["findings"] if f["agent_id"] == "p1")["remediation"] == "promoted_in_place"

    # Subcase B: unrecoverable socket drop during promote skips remaining agents and Phase 2 probes.
    class DeadRecheckWs(FakeWs):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.dead = False

        def close(self):
            pass

        def connect(self):
            if self.dead:
                raise ConnectionResetError("daemon dead")

        def fetch_agent(self, agent_id, **kwargs):
            if agent_id == "p1":
                self.dead = True
                raise ConnectionResetError("socket dropped")
            raise AssertionError("should not fetch after host marked unreachable")

    agents_b = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p1", "status": "idle", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p2", "status": "idle", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
    ]
    ws_b = DeadRecheckWs(agents_b, queues={"p1": q_entry("m1"), "p2": q_entry("m2")})
    state_b = tmp_path / "sb.json"
    rc_b = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(state_b)],
        fleet_factory=lambda: FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws_b}),
        now=lambda: now_ts,
    )
    assert rc_b == 1
    out_b = json.loads(capsys.readouterr().out)
    assert out_b["unreachable_servers"] == ["srv_hub"]
    assert len([f for f in out_b["findings"] if f["kind"] == "host_unreachable"]) == 1
    assert next(f for f in out_b["findings"] if f["agent_id"] == "p1")["remediation"] == "skipped-host-unreachable"
    assert next(f for f in out_b["findings"] if f["agent_id"] == "p2")["remediation"] == "skipped-host-unreachable"
    assert ws_b.probed_timelines == []
    assert json.loads(state_b.read_text())["promoted"] == {}


def test_promote_enforces_max_remediate_budget_and_skips_remaining(tmp_path, capsys):
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:55:00Z"
    clock = [0.0]
    idle_ready = {
        "isRunning": False,
        "isCompacting": False,
        "canSteer": True,
        "pendingPermissionsCount": 0,
        "steerBlockedReason": None,
    }

    class SlowPromoteWs(FakeWs):
        def rpc(self, msg, expected_type=None, timeout=None):
            if msg.get("type") == "agent.queue.promote.request" and msg["agentId"] == "p1":
                clock[0] += 10.0
            return super().rpc(msg, expected_type=expected_type, timeout=timeout)

    def q_entry(mid):
        return {
            "held": True,
            "readiness": idle_ready,
            "items": [
                {
                    "id": mid,
                    "seq": 1,
                    "enqueuedAt": old_ts,
                    "sender": {"kind": "agent_message", "agentId": "ok-peer"},
                    "held": True,
                    "state": "queued",
                }
            ],
        }

    agents = [
        {"id": "ok-peer", "status": "idle", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p1", "status": "idle", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "p2", "status": "idle", "provider": "claude", "cwd": "/home/djbclark/src/paseo", "labels": {}},
        {"id": "err-1", "status": "error", "cwd": "/home/djbclark/src/paseo", "labels": {}},
    ]
    ws = SlowPromoteWs(agents, queues={"p1": q_entry("m1"), "p2": q_entry("m2")})
    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--max-remediate-s", "5", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws}),
        now=lambda: now_ts,
        monotonic=lambda: clock[0],
        sleep=lambda _s: None,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert ws.promotions == [("p1", "m1", "steer")]
    assert next(f for f in out["findings"] if f["agent_id"] == "p2")["remediation"] == "skipped-promote-budget"
    assert next(f for f in out["findings"] if f["agent_id"] == "err-1")["remediation"] == "skipped-remediate-budget"
    b_findings = [f for f in out["findings"] if f["kind"] == "remediate_budget_exceeded"]
    assert len(b_findings) == 1 and b_findings[0]["extra"]["phase"] == "promote"


def test_queue_api_capability_gate_accepts_readiness_and_warns_when_unsupported(tmp_path, capsys):
    class NoQueueRpcWs(FakeWs):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.server_info = {"features": {}}
            self.queue_sync_called = False

        def rpc(self, msg, expected_type=None, timeout=None):
            if msg.get("type") == "agent.queue.sync.request":
                self.queue_sync_called = True
                raise AssertionError("queue sync must not be called when unsupported")
            return super().rpc(msg, expected_type=expected_type, timeout=timeout)

    ws_hub = FakeWs([{"id": "h1", "status": "idle", "cwd": "/home/djbclark/src/paseo"}])
    ws_hub.server_info = {"features": {"queueReadinessApi": True}}
    ws_mac = NoQueueRpcWs(
        [
            {"id": "m1", "status": "idle", "cwd": "/Users/djbclark/src/paseo"},
            {"id": "m2", "status": "idle", "cwd": "/Users/djbclark/src/paseo"},
        ]
    )
    fleet = FakeFleet(
        "srv_hub",
        {"srv_hub": "vps-hub", "srv_mac": "mac"},
        {"srv_mac": {"status": "online"}},
        {"srv_hub": ws_hub, "srv_mac": ws_mac},
    )
    rc = W.main(
        ["--no-daemon-logs", "--json", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        now=lambda: 1000.0,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert ws_mac.queue_sync_called is False
    assert out["queues_checked"] == 1
    unsup = [f for f in out["findings"] if f["kind"] == "queue_api_unsupported"]
    assert len(unsup) == 1
    assert unsup[0]["server_id"] == "srv_mac" and unsup[0]["severity"] == "warn"


def test_stuck_initializing_stop_skips_missing_or_invalid_fresh_updated_at(tmp_path, capsys):
    now_ts = 1798754400.0
    old_ts = "2026-12-31T21:50:00Z"
    agents = [
        {"id": "s-no-ts", "status": "initializing", "updatedAt": old_ts, "cwd": "/home/djbclark/src/paseo"},
        {"id": "s-bad-ts", "status": "initializing", "updatedAt": old_ts, "cwd": "/home/djbclark/src/paseo"},
    ]
    fresh_map = {
        "s-no-ts": {"id": "s-no-ts", "status": "initializing", "pendingPermissions": []},
        "s-bad-ts": {"id": "s-bad-ts", "status": "initializing", "updatedAt": "not-a-timestamp", "pendingPermissions": []},
    }
    ws = FakeWs(agents, fresh_map=fresh_map)
    fleet = FakeFleet("srv_hub", {"srv_hub": "vps-hub"}, {}, {"srv_hub": ws})
    stop_calls: list[list[str]] = []

    def fake_run(argv, _timeout):
        stop_calls.append(argv)
        return 0, '{"stoppedCount": 1}', ""

    rc = W.main(
        ["--apply", "--no-daemon-logs", "--json", "--paseo", "paseo", "--unstick-bin", "", "--state-file", str(tmp_path / "state.json")],
        fleet_factory=lambda: fleet,
        run=fake_run,
        now=lambda: now_ts,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    rem = {f["agent_id"]: f["remediation"] for f in out["findings"] if f["kind"] == "tab_stuck_initializing"}
    assert rem == {
        "s-no-ts": "skipped-missing-updated-at",
        "s-bad-ts": "skipped-missing-updated-at",
    }
    assert stop_calls == []
