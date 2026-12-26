"""Unit tests for bin/ade-fleet-schedule-run."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import subprocess
import time
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "ade-fleet-schedule-run"


def _load_mod():
    loader = importlib.machinery.SourceFileLoader("ade_fleet_schedule_run", str(SCRIPT))
    spec = importlib.util.spec_from_loader("ade_fleet_schedule_run", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


mod = _load_mod()

FLEET_TOML = """
schema_version = 1

[fleet]
default_interactive = "bigmac"

[[fleet.host]]
name = "bigmac"
ssh_alias = "bigmac"
os = "macos"
eligible_workers = {bigmac_workers}
eligible_builds = true
interactive_candidate = true
exec_path = "/Users/djbclark/.local/bin:/usr/bin:/bin"
repo_roots = ["/Users/djbclark/src"]

[[fleet.host]]
name = "mac"
ssh_alias = "mac"
os = "macos"
eligible_workers = {mac_workers}
eligible_builds = true
interactive_candidate = true
exec_path = "/Users/djbclark/.local/bin:/usr/bin:/bin"
repo_roots = ["/Users/djbclark/src"]

[[fleet.host]]
name = "vps-hub"
ssh_alias = "vps-hub"
os = "linux"
eligible_workers = {vps_workers}
eligible_builds = true
interactive_candidate = false
exec_path = "/home/djbclark/.local/bin:/usr/bin:/bin"
repo_roots = ["/home/djbclark/src"]

[[fleet.host]]
name = "dann"
os = "macos"
eligible_workers = false
eligible_builds = false
interactive_candidate = false
"""


def _write_fleet(tmp_path: Path, *, bigmac: bool = True, mac: bool = True, vps: bool = True) -> Path:
    p = tmp_path / "fleet.toml"
    p.write_text(
        FLEET_TOML.format(
            bigmac_workers="true" if bigmac else "false",
            mac_workers="true" if mac else "false",
            vps_workers="true" if vps else "false",
        ),
        encoding="utf-8",
    )
    return p


def _write_beacons(tmp_path: Path, entries: dict[str, dict]) -> tuple[Path, Path]:
    bf = tmp_path / "fleet_beacons.json"
    lb = tmp_path / "beacon.json"
    bf.write_text(json.dumps({"beacons": entries}), encoding="utf-8")
    return bf, lb


def test_default_ordering_and_exclusions(tmp_path: Path, monkeypatch, capsys):
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "context-budget",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(tmp_path / "state"),
        "--dry-run", "--json",
        "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["vps-hub", "mac", "bigmac"]
    assert out["skipped"] == {"dann": "excluded"}


def test_skips_ineligible_bigmac(tmp_path: Path, monkeypatch, capsys):
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "context-budget",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(tmp_path / "state"),
        "--dry-run", "--json",
        "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["vps-hub", "mac"]
    assert out["skipped"]["bigmac"] == "not_eligible_workers"
    assert out["skipped"]["dann"] == "excluded"


def test_beacon_demotes_overloaded_host(tmp_path: Path, monkeypatch, capsys):
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    now = time.time()
    bf, lb = _write_beacons(tmp_path, {
        "vps-hub": {"ts_epoch": now, "admit_workers_ok": False},
        "mac": {"ts_epoch": now, "admit_workers_ok": True},
        "bigmac": {"ts_epoch": now, "admit_workers_ok": True},
    })
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "test-job",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(tmp_path / "state"),
        "--dry-run", "--json",
        "--", "true",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["mac", "bigmac", "vps-hub"]


def test_failover_primary_to_secondary_and_replication(tmp_path: Path, monkeypatch, capsys):
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    state = tmp_path / "state"
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[0] == "ssh" and "cat" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "")
        if argv[0] == "ssh" and "vps-hub" in argv:
            if "python3 -c" in argv[-1]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 255, "", "connection refused")
        if argv[0] == "ssh" and "bigmac" in argv:
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 1, "breach", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    rc = mod.main([
        "--job", "context-budget",
        "--window-key", "2026-12-26",
        "--allow-exit", "0,1",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "__ADE__/bin/context-budget-check", "--instruction-lint",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["host"] == "mac"
    assert out["exit_code"] == 1
    assert [a["reason"] for a in out["attempts"]] == ["exit_255", "ok"]
    assert out["replication"]["vps-hub"] == "ok"
    marker = json.loads((state / "context-budget" / "2026-12-26.done.json").read_text())
    assert marker["status"] == "succeeded"
    assert marker["host"] == "mac"
    # Verify __ADE__ expanded per local mac home
    local_execs = [c for c in calls if c[0] != "ssh"]
    assert local_execs and local_execs[0][0].startswith(str(Path.home()))


def test_local_and_peer_done_markers_short_circuit(tmp_path: Path, monkeypatch, capsys):
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    state = tmp_path / "state"
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Peer done marker short-circuits and mirrors locally
    peer_marker = {
        "schema_version": 1,
        "job": "context-budget",
        "window_key": "2026-12-26",
        "status": "succeeded",
        "host": "vps-hub",
        "exit_code": 0,
    }
    exec_called = []

    def fake_run(argv, **kwargs):
        if argv[0] == "ssh" and "cat" in argv:
            if "vps-hub" in argv:
                return subprocess.CompletedProcess(argv, 0, json.dumps(peer_marker), "")
            return subprocess.CompletedProcess(argv, 1, "", "")
        exec_called.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    rc = mod.main([
        "--job", "context-budget",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "echo", "should-not-run",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "already_succeeded_peer"
    assert out["host"] == "vps-hub"
    assert exec_called == []

    # Second run short-circuits locally without any SSH calls
    ssh_calls = []

    def fake_run_2(argv, **kwargs):
        ssh_calls.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run_2)
    rc2 = mod.main([
        "--job", "context-budget",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "echo", "should-not-run",
    ])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["status"] == "already_succeeded"
    assert ssh_calls == []


def test_paseo_agent_requires_mode_and_fails_over_on_quota(tmp_path: Path, monkeypatch, capsys):
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    state = tmp_path / "state"
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Missing --paseo-mode fails closed with exit 2
    rc_bad = mod.main([
        "--job", "agent-job",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--prompt", "check stuff",
        "--fleet-overlay", str(fleet),
        "--state-dir", str(state),
    ])
    assert rc_bad == 2

    def fake_run(argv, **kwargs):
        if argv[0] == "ssh" and "cat" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "")
        if argv[0] == "ssh" and "vps-hub" in argv and "python3 -c" not in argv[-1]:
            return subprocess.CompletedProcess(argv, 0, "You've hit your weekly limit", "")
        if argv[0] == "ssh" and "python3 -c" in argv[-1]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "ok", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    rc = mod.main([
        "--job", "agent-job",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--prompt", "run check in __ADE__",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["host"] == "mac"
    assert out["attempts"][0]["reason"].startswith("quota_error:")
    assert out["attempts"][1]["reason"] == "ok"


def test_all_failed_sends_one_ping_and_no_eligible_exits_3(tmp_path: Path, monkeypatch, capsys):
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    state = tmp_path / "state"
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    monkeypatch.setenv("ADE_FLEET_SCHEDULE_PING", "/fake/hermes-ping")

    pings = []

    def fake_run(argv, **kwargs):
        if argv[0] == "/fake/hermes-ping":
            pings.append(argv[1])
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "ssh" and "cat" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "")
        return subprocess.CompletedProcess(argv, 3, "", "boom")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    rc = mod.main([
        "--job", "failing-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "false",
    ])
    assert rc == 1
    assert len(pings) == 1
    assert "failing-job" in pings[0]
    capsys.readouterr()

    # Zero eligible hosts exits 3
    fleet_empty = _write_fleet(tmp_path, bigmac=False, mac=False, vps=False)
    pings.clear()
    rc_empty = mod.main([
        "--job", "empty-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet_empty),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "true",
    ])
    assert rc_empty == 3
    assert len(pings) == 1
    out_empty = json.loads(capsys.readouterr().out)
    assert out_empty["status"] == "no_eligible_hosts"


def test_dry_run_writes_no_marker_and_pings_nothing(tmp_path: Path, monkeypatch):
    fleet = _write_fleet(tmp_path, bigmac=False, mac=False, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    state = tmp_path / "state"
    calls = []
    monkeypatch.setattr(mod.subprocess, "run", lambda argv, **kw: calls.append(argv))
    rc = mod.main([
        "--job", "dry-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--dry-run",
        "--", "echo", "hi",
    ])
    assert rc == 3
    assert calls == []
    assert not state.exists()


def test_discover_coord_beacons_file_from_enrollment(tmp_path: Path, monkeypatch):
    coord_state = tmp_path / "pilots" / "hub"
    coord_state.mkdir(parents=True)
    cfg = coord_state / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(coord_state)}), encoding="utf-8")
    marker = tmp_path / "enrollment.json"
    marker.write_text(json.dumps({"config": str(cfg)}), encoding="utf-8")
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(marker))
    assert mod._discover_coord_beacons_file() == coord_state / "fleet_beacons.json"
