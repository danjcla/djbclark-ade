"""Unit and regression tests for bin/ade-fleet-schedule-run."""
from __future__ import annotations

import base64
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import shlex
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "ade-fleet-schedule-run"
UUID_1 = "11111111-1111-4111-8111-111111111111"
UUID_2 = "22222222-2222-4222-8222-222222222222"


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
    os.chmod(p, 0o600)
    return p


def _write_beacons(tmp_path: Path, entries: dict[str, dict]) -> tuple[Path, Path]:
    bf = tmp_path / "fleet_beacons.json"
    lb = tmp_path / "beacon.json"
    bf.write_text(json.dumps({"beacons": entries}), encoding="utf-8")
    os.chmod(bf, 0o600)
    return bf, lb


def _setup_home(tmp_path: Path, monkeypatch) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    os.chmod(home, 0o700)
    monkeypatch.setenv("HOME", str(home))
    return home / ".local" / "state" / "djbclark-ade" / "fleet-schedule"


def _extract_wrapper_cfg(argv: list[str]) -> dict:
    """Decode the cfg payload embedded inside a remote wrapper command."""
    script = shlex.split(argv[-1])[-1]
    marker = "base64.b64decode('"
    idx = script.index(marker) + len(marker)
    end = script.index("'", idx)
    return json.loads(base64.b64decode(script[idx:end]).decode("utf-8"))


def _make_wrapper_sentinel(payload: dict) -> bytes:
    return (f"\n{mod.WRAPPER_SENTINEL}{json.dumps(payload, separators=(',', ':'))}\n").encode("utf-8")


def _bproc(
    rc: int | None = 0,
    out: bytes = b"",
    err: bytes = b"",
    *,
    timed_out: bool = False,
    terminated: bool = True,
) -> dict:
    return {
        "rc": rc,
        "stdout_bytes": out,
        "stderr_bytes": err,
        "timed_out": timed_out,
        "terminated": terminated,
    }


def _is_reader_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and "legacy_done_name" in argv[-1] and mod.WRAPPER_SENTINEL not in argv[-1]


def _is_wrapper_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRAPPER_SENTINEL in argv[-1]


def _is_writer_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and "payload_b64" in argv[-1] and mod.WRAPPER_SENTINEL not in argv[-1]


def _ssh_target_alias(argv: list[str]) -> str:
    idx = argv.index("--")
    return argv[idx + 1]


def _empty_reader() -> dict:
    return _bproc(0, json.dumps({"state": None, "legacy_done": None}).encode("utf-8"))


def test_default_ordering_and_exclusions(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "context-budget",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--dry-run", "--json",
        "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["vps-hub", "mac", "bigmac"]
    assert out["skipped"] == {"dann": "excluded"}


def test_skips_ineligible_bigmac_and_demotes_overloaded(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    now = time.time()
    bf, lb = _write_beacons(tmp_path, {
        "vps-hub": {"ts_epoch": now, "admit_workers_ok": False},
        "mac": {"ts_epoch": now, "admit_workers_ok": True},
    })
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "context-budget",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--dry-run", "--json",
        "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["mac", "vps-hub"]
    assert out["skipped"]["bigmac"] == "not_eligible_workers"
    assert out["skipped"]["dann"] == "excluded"


def test_failover_primary_to_secondary_and_stripped_state_file(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    calls = []

    def fake_bounded(argv, **kwargs):
        calls.append(argv)
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, b"ok\n", b"")
        return _bproc(1, b"SECRET_TOKEN_VALUE_SHOULD_NOT_PERSIST", b"stderr_secret_leak")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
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
    assert out["executor_host"] == "mac"
    assert out["exit_code"] == 1
    assert [a["reason_code"] for a in out["attempts"]] == ["ssh_preconnect_255", "ok"]
    assert out["replication"]["vps-hub"] == "ok"

    state_path = state / "context-budget" / "2026-12-26.state.json"
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(state_path.parent.stat().st_mode) == 0o700
    raw = state_path.read_text(encoding="utf-8")
    assert "SECRET_TOKEN_VALUE" not in raw
    assert "stderr_secret_leak" not in raw
    rec = json.loads(raw)
    assert rec["state"] == "succeeded"
    assert rec["executor_host"] == "mac"
    assert all("stdout" not in a and "stderr" not in a for a in rec["attempts"])
    assert all(a["reason_code"] in mod.VALID_REASON_CODES for a in rec["attempts"])
    local_execs = [c for c in calls if c[0] != "ssh"]
    assert local_execs and local_execs[0][0].startswith(str(Path.home()))


def test_200kib_remote_output_through_real_outer_capture_cap(tmp_path: Path):
    """Real remote wrapper emitting 200 KiB stdout runs through real _run_subprocess_bounded without truncation."""
    rstate = tmp_path / "rstate"
    digest = mod.compute_command_digest(mode="exec", job="bigout-job", raw_cmd=["big"], allow_exit={0})
    cfg = {
        "state_dir": str(rstate),
        "job": "bigout-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "attempt_id": "att-big-200k",
        "initiator_host": "mac",
        "target_host": "vps-hub",
        "mode": "exec",
        "allow_exit": [0],
        "allow_overlap_on_ambiguous": False,
        "argv": [sys.executable, "-c", "import sys; sys.stdout.write('A' * 210000); sys.stderr.write('B' * 50000)"],
        "exec_path_list": ["/usr/bin", "/bin"],
        "timeout_s": 10,
        "grace_s": 2.0,
        "claim_ttl_s": 120.0,
        "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json",
        "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    script = mod._build_remote_exec_wrapper_script(cfg)
    # Run through the REAL outer _run_subprocess_bounded (256 KiB outer capture limit!)
    proc = mod._run_subprocess_bounded([sys.executable, "-c", script], timeout_s=15)
    assert proc["rc"] == 0
    assert proc["timed_out"] is False
    # Compact sentinel stays well under 4 KiB despite 210 KiB child stdout + 50 KiB stderr
    assert len(proc["stdout_bytes"]) < mod.MAX_SENTINEL_BYTES
    sentinel = mod._parse_and_validate_wrapper_sentinel(proc["stdout_bytes"], expected_attempt_id="att-big-200k")
    assert sentinel is not None
    assert sentinel["status"] == "executed"
    assert sentinel["child_rc"] == 0
    assert sentinel["done_written"] is True
    assert sentinel["reason_code"] == "ok"
    saved = json.loads((rstate / "bigout-job" / "2026-12-26.state.json").read_text())
    assert saved["state"] == "succeeded"
    assert saved["executor_host"] == "vps-hub"


def test_sentinel_validation_rejects_malformed_mismatched_nonzero_and_truncated(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Direct unit checks on _parse_and_validate_wrapper_sentinel
    good_frame = {
        "version": 1, "attempt_id": "att-1", "status": "executed",
        "child_rc": 0, "timed_out": False, "terminated": True,
        "done_written": True, "ambiguous": False, "reason_code": "ok",
        "agent_id": None, "agent_status": None, "diag_preview": "",
    }
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel(good_frame), expected_attempt_id="att-1") is not None
    # Mismatched attempt_id rejected
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel(good_frame), expected_attempt_id="att-OTHER") is None
    # Boolean masquerading as int version or child_rc rejected
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel({**good_frame, "version": True}), expected_attempt_id="att-1") is None
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel({**good_frame, "child_rc": True}), expected_attempt_id="att-1") is None
    # Unknown reason_code rejected
    assert mod._parse_and_validate_wrapper_sentinel(_make_wrapper_sentinel({**good_frame, "reason_code": "freeform text"}), expected_attempt_id="att-1") is None
    # Truncated/interrupted frame rejected
    trunc = _make_wrapper_sentinel(good_frame)[:40]
    assert mod._parse_and_validate_wrapper_sentinel(trunc, expected_attempt_id="att-1") is None

    # End-to-end: outer SSH exits nonzero (rc=1) WITH a valid-looking frame -> MUST fail closed as ambiguous!
    # Also done_written=False on rc=0 -> MUST fail closed as target_commit_unconfirmed!
    cases = [
        ("2026-12-26", "nonzero_ssh", "ssh_transport_ambiguous"),
        ("2026-12-27", "done_false", "target_commit_unconfirmed"),
        ("2026-12-28", "truncated", "malformed_wrapper_frame"),
    ]
    for wkey, mode_case, expected_reason in cases:
        local_ran: list = []

        def fake_bounded(argv, _case=mode_case, _local=local_ran, **kwargs):
            if _is_reader_cmd(argv):
                return _empty_reader()
            if _is_wrapper_cmd(argv):
                cfg = _extract_wrapper_cfg(argv)
                base_frame = {
                    "version": 1, "attempt_id": cfg["attempt_id"], "status": "executed",
                    "child_rc": 0, "timed_out": False, "terminated": True,
                    "done_written": True, "ambiguous": False, "reason_code": "ok",
                    "agent_id": None, "agent_status": None, "diag_preview": "",
                }
                if _case == "nonzero_ssh":
                    return _bproc(1, _make_wrapper_sentinel(base_frame), b"connection lost")
                if _case == "done_false":
                    return _bproc(0, _make_wrapper_sentinel({**base_frame, "done_written": False}), b"")
                return _bproc(0, _make_wrapper_sentinel(base_frame)[:35], b"")
            _local.append(argv)
            return _bproc(0, b"ok", b"")

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
        rc = mod.main([
            "--job", "frame-job",
            "--window-key", wkey,
            "--fleet-overlay", str(fleet),
            "--beacons-file", str(bf),
            "--local-beacon", str(lb),
            "--state-dir", str(state),
            "--no-notify", "--json",
            "--", "run-it",
        ])
        assert rc == 1
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == "ambiguous_fail_closed"
        assert out["attempts"][0]["reason_code"] == expected_reason
        assert local_ran == []


def test_target_side_zero_agent_hold_refuses_stale_initiator_overlay(tmp_path: Path):
    """Real remote wrapper reads target's OWN fleet.toml and refuses launch even if initiator thought eligible=true."""
    target_fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    rstate = tmp_path / "rstate"
    marker_file = tmp_path / "should_not_exist"
    digest = mod.compute_command_digest(
        mode="paseo-agent", job="hold-job", provider="claude/sonnet", paseo_mode="auto", prompt="hi", allow_exit={0}
    )
    cfg = {
        "state_dir": str(rstate),
        "job": "hold-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "attempt_id": "att-hold-1",
        "initiator_host": "mac",
        "target_host": "bigmac",
        "mode": "paseo-agent",
        "allow_exit": [0],
        "allow_overlap_on_ambiguous": False,
        "argv": [sys.executable, "-c", f"open({str(marker_file)!r}, 'w').write('ran')"],
        "exec_path_list": ["/usr/bin", "/bin"],
        "timeout_s": 10,
        "grace_s": 2.0,
        "claim_ttl_s": 120.0,
        "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json",
        "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    script = mod._build_remote_exec_wrapper_script(cfg)
    env = dict(os.environ)
    env["ADE_FLEET_OVERLAY"] = str(target_fleet)
    proc = mod._run_subprocess_bounded([sys.executable, "-c", script], env=env, timeout_s=10)
    assert proc["rc"] == 0
    sentinel = mod._parse_and_validate_wrapper_sentinel(proc["stdout_bytes"], expected_attempt_id="att-hold-1")
    assert sentinel is not None
    assert sentinel["status"] == "executed"
    assert sentinel["reason_code"] == "target_zero_agent_hold"
    assert sentinel["done_written"] is False
    assert not marker_file.exists()


def test_durable_initiator_ambiguity_and_overlap_override_consistency(tmp_path: Path, monkeypatch, capsys):
    """Ambiguity persists durably on local initiator with no short TTL; --allow-overlap-on-ambiguous consistently overrides."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # 1. Remote SSH drops mid-session -> persists durable ambiguous state locally (exit 1)
    def fake_drop(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"client_loop: send disconnect: Broken pipe")
        return _bproc(0, b"ok", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_drop)
    rc1 = mod.main([
        "--job", "amb-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify", "--json",
        "--", "do-work",
    ])
    assert rc1 == 1
    out1 = json.loads(capsys.readouterr().out)
    assert out1["status"] == "ambiguous_fail_closed"
    state_file = state / "amb-job" / "2026-12-26.state.json"
    saved = json.loads(state_file.read_text())
    assert saved["state"] == "ambiguous"
    assert "expires_epoch" not in saved  # durable for the entire window, no short TTL!

    # 2. Simulate 2 hours later with target unreachable -> next invocation STILL fails closed (exit 1)
    saved["started_epoch"] = time.time() - 7200
    state_file.write_text(json.dumps(saved), encoding="utf-8")
    os.chmod(state_file, 0o600)

    ran_exec = []

    def fake_later(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _bproc(255, b"", b"Connection refused")
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, b"ok\n", b"")
        ran_exec.append(argv)
        return _bproc(0, b"ok", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_later)
    rc2 = mod.main([
        "--job", "amb-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify", "--json",
        "--", "do-work",
    ])
    assert rc2 == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
    assert ran_exec == []

    # 3. Passing --allow-overlap-on-ambiguous consistently bypasses local ambiguous state and succeeds on mac!
    rc3 = mod.main([
        "--job", "amb-job",
        "--window-key", "2026-12-26",
        "--allow-overlap-on-ambiguous",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify", "--json",
        "--", "do-work",
    ])
    assert rc3 == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["status"] == "succeeded"
    assert out3["executor_host"] == "mac"
    assert len(ran_exec) == 1


def test_single_file_state_transitions_and_concurrent_target_lock(tmp_path: Path):
    """Real remote wrapper proves single-file running->succeeded and concurrent target exclusion."""
    rstate = tmp_path / "target state"
    digest = mod.compute_command_digest(mode="exec", job="conc-job", raw_cmd=["sleep"], allow_exit={0})
    base_cfg = {
        "state_dir": str(rstate),
        "job": "conc-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "initiator_host": "mac",
        "target_host": "vps-hub",
        "mode": "exec",
        "allow_exit": [0],
        "allow_overlap_on_ambiguous": False,
        "exec_path_list": ["/usr/bin", "/bin"],
        "timeout_s": 10,
        "grace_s": 2.0,
        "claim_ttl_s": 120.0,
        "max_capture_bytes": 65536,
        "max_marker_bytes": 65536,
        "state_name": "2026-12-26.state.json",
        "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    cfg1 = {**base_cfg, "attempt_id": "att-1", "argv": [sys.executable, "-c", "import time; time.sleep(1.2)"]}
    cfg2 = {**base_cfg, "attempt_id": "att-2", "argv": [sys.executable, "-c", "print('nope')"]}

    p1 = subprocess.Popen([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    st_path = rstate / "conc-job" / "2026-12-26.state.json"
    deadline = time.monotonic() + 5.0
    while not st_path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert st_path.exists()
    assert json.loads(st_path.read_text())["state"] == "running"

    p2 = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg2)], capture_output=True, timeout=10, check=False)
    out1, _ = p1.communicate(timeout=10)
    assert p1.returncode == 0 and p2.returncode == 0

    s2 = mod._parse_and_validate_wrapper_sentinel(p2.stdout, expected_attempt_id="att-2")
    s1 = mod._parse_and_validate_wrapper_sentinel(out1, expected_attempt_id="att-1")
    assert s2 is not None and s2["status"] == "claimed_busy"
    assert s1 is not None and s1["status"] == "executed" and s1["done_written"] is True
    assert json.loads(st_path.read_text())["state"] == "succeeded"


def test_separate_initiator_and_target_locks_do_not_deadlock(tmp_path: Path):
    """Holding .init.<w>.lock on a host must NOT block target .exec.<w>.lock execution from another initiator."""
    state = tmp_path / "state"
    job_dir = state / "nodeadlock-job"
    job_dir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(job_dir, 0o700)

    # Hold initiator lock on host B (simulating B running a timer targeting host A)
    init_fd = os.open(job_dir / ".init.2026-12-26.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(init_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        # Incoming remote wrapper targeting host B acquires .exec.2026-12-26.lock cleanly!
        digest = mod.compute_command_digest(mode="exec", job="nodeadlock-job", raw_cmd=["true"], allow_exit={0})
        cfg = {
            "state_dir": str(state),
            "job": "nodeadlock-job",
            "window_key": "2026-12-26",
            "command_digest": digest,
            "attempt_id": "att-cross",
            "initiator_host": "mac",
            "target_host": "vps-hub",
            "mode": "exec",
            "allow_exit": [0],
            "allow_overlap_on_ambiguous": False,
            "argv": [sys.executable, "-c", "print('ran')"],
            "exec_path_list": ["/usr/bin", "/bin"],
            "timeout_s": 10,
            "grace_s": 2.0,
            "claim_ttl_s": 120.0,
            "max_capture_bytes": 65536,
            "max_marker_bytes": 65536,
            "state_name": "2026-12-26.state.json",
            "legacy_done_name": "2026-12-26.done.json",
            "lock_name": ".exec.2026-12-26.lock",
        }
        proc = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], timeout_s=10)
        assert proc["rc"] == 0
        s = mod._parse_and_validate_wrapper_sentinel(proc["stdout_bytes"], expected_attempt_id="att-cross")
        assert s is not None and s["status"] == "executed" and s["done_written"] is True
    finally:
        fcntl.flock(init_fd, fcntl.LOCK_UN)
        os.close(init_fd)


def test_legacy_round1_done_json_compatibility_local_and_peer(tmp_path: Path, monkeypatch, capsys):
    """Read-only compatibility honors legacy Round 1 .done.json (no command_digest) locally and over peer SSH."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    legacy_done = {
        "schema_version": 1,
        "job": "legacy-job",
        "window_key": "2026-12-26",
        "status": "succeeded",
        "host": "vps-hub",
        "exit_code": 0,
    }
    exec_called = []

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(0, json.dumps({"state": None, "legacy_done": legacy_done}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _empty_reader()
        exec_called.append(argv)
        return _bproc(1, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "legacy-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "already_succeeded_peer"
    assert out["executor_host"] == "vps-hub"
    assert out["legacy_marker"] is True
    assert exec_called == []


def test_third_host_replica_accepted_and_excluded_executor_rejected(tmp_path: Path, monkeypatch, capsys):
    """Host mac querying bigmac accepts a replica whose executor_host is vps-hub, but rejects excluded dann."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="rep-job", raw_cmd=["true"], allow_exit={0})
    valid_replica = {
        "schema_version": 1,
        "state": "succeeded",
        "job": "rep-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "executor_host": "vps-hub",
        "replicated_from": "vps-hub",
        "exit_code": 0,
    }
    ran = []

    def fake_replica(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "bigmac":
            return _bproc(0, json.dumps({"state": valid_replica, "legacy_done": None}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _bproc(255, b"", b"Connection refused")
        ran.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_replica)
    rc = mod.main([
        "--job", "rep-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "true",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "already_succeeded_peer"
    assert out["executor_host"] == "vps-hub"
    assert out["replicated_from"] == "bigmac"
    assert ran == []

    # Replica claiming excluded host "dann" must be rejected
    bad_replica = {**valid_replica, "window_key": "2026-12-27", "executor_host": "dann"}
    k, rec = mod._classify_state_record(
        bad_replica,
        job="rep-job",
        window_key="2026-12-27",
        command_digest=digest,
        now_ts=time.time(),
        valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"},
        queried_peer_host="bigmac",
    )
    assert k is None and rec is None


def test_conditional_remote_replication_does_not_overwrite_succeeded(tmp_path: Path):
    """Real remote writer skips overwriting an existing succeeded record."""
    rstate = tmp_path / "rep state"
    digest = mod.compute_command_digest(mode="exec", job="cond-job", raw_cmd=["true"], allow_exit={0})
    first = {
        "schema_version": 1, "state": "succeeded", "job": "cond-job",
        "window_key": "2026-12-26", "command_digest": digest,
        "executor_host": "vps-hub", "host": "vps-hub", "exit_code": 0,
    }
    second = {**first, "executor_host": "mac", "host": "mac", "replicated_from": "mac"}

    s1 = mod._build_remote_writer_script(
        str(rstate), "cond-job", "2026-12-26.state.json", ".exec.2026-12-26.lock",
        digest, json.dumps(first).encode("utf-8"),
    )
    p1 = subprocess.run(["sh", "-c", mod._remote_python_cmd(s1)], capture_output=True, text=True, timeout=10, check=False)
    assert p1.returncode == 0 and p1.stdout.strip() == "ok"

    s2 = mod._build_remote_writer_script(
        str(rstate), "cond-job", "2026-12-26.state.json", ".exec.2026-12-26.lock",
        digest, json.dumps(second).encode("utf-8"),
    )
    p2 = subprocess.run(["sh", "-c", mod._remote_python_cmd(s2)], capture_output=True, text=True, timeout=10, check=False)
    assert p2.returncode == 0 and p2.stdout.strip() == "already_succeeded"
    # Original executor_host="vps-hub" preserved!
    stored = json.loads((rstate / "cond-job" / "2026-12-26.state.json").read_text())
    assert stored["executor_host"] == "vps-hub"


def test_command_digest_mismatch_surfaces_config_conflict_and_includes_repo(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # --repo changes command_digest
    d1 = mod.compute_command_digest(mode="paseo-agent", job="j", provider="p", paseo_mode="m", repo="repo-a", prompt="hi")
    d2 = mod.compute_command_digest(mode="paseo-agent", job="j", provider="p", paseo_mode="m", repo="repo-b", prompt="hi")
    assert d1 != d2

    # Peer holding mismatched command_digest surfaces explicit config_conflict (exit 2)
    mismatched = {
        "schema_version": 1, "state": "succeeded", "job": "conf-job",
        "window_key": "2026-12-26", "command_digest": "0" * 64,
        "executor_host": "vps-hub", "exit_code": 0,
    }
    exec_called = []

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(0, json.dumps({"state": mismatched, "legacy_done": None}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _empty_reader()
        exec_called.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "conf-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "echo", "real",
    ])
    assert rc == 2
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "config_conflict"
    assert out["conflict"]["found_digest"] == "0" * 64
    assert exec_called == []


def test_paseo_agent_requires_uuid_hard_hold_and_strict_status_handling(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # 1. Hard zero-agent hold even with --ignore-eligibility
    rc_hold = mod.main([
        "--job", "agent-hold",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--prompt=-check",
        "--hosts", "bigmac",
        "--ignore-eligibility",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--dry-run", "--json",
    ])
    assert rc_hold == 3
    assert json.loads(capsys.readouterr().out)["skipped"]["bigmac"] == "zero_agent_hold"

    # 2. Completed status WITHOUT valid UUID fails closed (paseo_missing_agent_id)
    def fake_bad_uuid(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"Connection refused")
        return _bproc(0, json.dumps({"agentId": "not-a-uuid", "status": "completed"}).encode("utf-8"), b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bad_uuid)
    rc_bad = mod.main([
        "--job", "agent-uuid",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--prompt", "check",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify", "--json",
    ])
    assert rc_bad == 1
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["status"] == "ambiguous_fail_closed"
    assert out_bad["attempts"][1]["reason_code"] == "paseo_missing_agent_id"

    # 3. Nonzero CLI exit with unstructured output fails closed as ambiguous (paseo_unstructured_error)
    def fake_unstruct_err(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"Connection refused")
        return _bproc(1, b"unstructured crash", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_unstruct_err)
    rc_un = mod.main([
        "--job", "agent-unstruct",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--prompt", "check",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify", "--json",
    ])
    assert rc_un == 1
    assert json.loads(capsys.readouterr().out)["attempts"][1]["reason_code"] == "paseo_unstructured_error"

    # 4. Valid UUID + completed ignores quota text on stdout; error+quota fails over cleanly
    seen_paseo_argv = []

    def fake_ok(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            cfg = _extract_wrapper_cfg(argv)
            sent = _make_wrapper_sentinel({
                "version": 1, "attempt_id": cfg["attempt_id"], "status": "executed",
                "child_rc": 0, "timed_out": False, "terminated": True,
                "done_written": False, "ambiguous": False, "reason_code": "quota_error",
                "agent_id": UUID_1, "agent_status": "error", "diag_preview": "",
            })
            return _bproc(0, sent, b"")
        if _is_writer_cmd(argv):
            return _bproc(0, b"ok\n", b"")
        seen_paseo_argv.append(argv)
        ok_json = json.dumps({
            "agentId": UUID_2,
            "status": "completed",
            "title": "Mentions insufficient_quota safely",
        })
        return _bproc(0, ok_json.encode("utf-8"), b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_ok)
    rc_ok = mod.main([
        "--job", "agent-ok",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--repo", "my-repo",
        "--prompt=--dash-prompt in __ADE__",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
    ])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["executor_host"] == "mac"
    assert out_ok["agent_id"] == UUID_2
    assert out_ok["attempts"][0]["reason_code"] == "quota_error"
    pargv = seen_paseo_argv[0]
    assert "--json" in pargv and "ade.box=OTHER" in pargv and "ade.repo=my-repo" in pargv
    assert pargv[pargv.index("--") + 1].startswith("--dash-prompt")


def test_lock_inode_hardlink_and_intermediate_symlink_rejected(tmp_path: Path):
    """Hardlinked lock file is rejected BEFORE fchmod; intermediate parent symlink is rejected by anchor-to-leaf walk."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    os.chmod(home, 0o700)

    # Hardlinked lock file rejected
    jdir = home / "state" / "job1"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(home / "state", 0o700)
    os.chmod(jdir, 0o700)
    lock_file = jdir / ".init.2026-12-26.lock"
    lock_file.write_text("", encoding="utf-8")
    os.chmod(lock_file, 0o644)
    os.link(lock_file, jdir / "hardlink_copy")

    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with pytest.raises(PermissionError, match="hardlink"):
            mod._open_and_verify_lock_fd(dfd, ".init.2026-12-26.lock")
        # Permissions were NOT mutated by fchmod before inode check
        assert stat.S_IMODE(lock_file.stat().st_mode) == 0o644
    finally:
        os.close(dfd)

    # Intermediate parent symlink rejected by anchor-to-leaf dirfd walk
    real_parent = home / "real_parent"
    real_parent.mkdir(mode=0o700)
    os.chmod(real_parent, 0o700)
    sym_parent = home / "sym_parent"
    sym_parent.symlink_to(real_parent)
    with pytest.raises(PermissionError, match="symlink"):
        mod._open_trusted_dir_chain(sym_parent / "sub" / "job", create=True)


def test_remote_state_dir_root_rejected_unique_alias_unknown_local_and_clean_path(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)

    # 1. --remote-state-dir "/" and bare "__HOME__" rejected
    for bad_remote in ("/", "///", "__HOME__", "__ADE__", "relative/dir", "/var/../etc"):
        with pytest.raises(ValueError):
            mod._resolve_remote_state_template(tmp_path / "outside", bad_remote)

    # Outside $HOME without --remote-state-dir exits 2
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc_out = mod.main([
        "--job", "out-job", "--fleet-overlay", str(fleet),
        "--state-dir", str(tmp_path / "outside"), "--dry-run", "--", "true",
    ])
    assert rc_out == 2
    assert "--remote-state-dir" in capsys.readouterr().err

    # 2. Duplicate ssh_alias rejected in load_fleet_overlay
    dup_alias = tmp_path / "dup_alias.toml"
    dup_alias.write_text(
        '[fleet]\n'
        '[[fleet.host]]\nname = "a"\nssh_alias = "same-box"\neligible_workers = true\n'
        '[[fleet.host]]\nname = "b"\nssh_alias = "SAME-BOX"\neligible_workers = true\n',
        encoding="utf-8",
    )
    os.chmod(dup_alias, 0o600)
    with pytest.raises(ValueError, match="duplicate ssh_alias"):
        mod.load_fleet_overlay(dup_alias)

    # 3. Unknown local_host fails closed (exit 2, never SSH-to-self)
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "ghost-host")
    rc_unk = mod.main([
        "--job", "unk-job", "--fleet-overlay", str(fleet),
        "--state-dir", str(state), "--dry-run", "--", "true",
    ])
    assert rc_unk == 2
    assert "not listed" in capsys.readouterr().err

    # 4. _merge_exec_path strips empty and relative entries from inherited PATH while keeping absolute ADE shims first
    merged = mod._merge_exec_path(":.:./evil:/home/u/libexec/agent-bin:rel/bin:/usr/bin", "/usr/local/bin:/usr/bin")
    assert merged == "/home/u/libexec/agent-bin:/usr/bin:/usr/local/bin"


def test_local_timeout_kills_grandchild_and_strict_preconnect_classification(tmp_path: Path):
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    res = mod._run_subprocess_bounded([sys.executable, "-c", script], timeout_s=0.6, grace_s=0.5)
    assert res["timed_out"] is True and res["terminated"] is True
    gc_pid = int(pid_file.read_text().strip())
    with pytest.raises(ProcessLookupError):
        os.kill(gc_pid, 0)

    # Strict pre-connect classification:
    assert mod._is_ssh_preconnect_error("Permission denied (publickey,keyboard-interactive).", b"") is True
    assert mod._is_ssh_preconnect_error("ssh: connect to host x: Connection refused", b"") is True
    # Generic "permission denied" (e.g. remote command/file error) or non-empty stdout -> NOT pre-connect!
    assert mod._is_ssh_preconnect_error("Permission denied", b"") is False
    assert mod._is_ssh_preconnect_error("Connection timed out", b"partial stdout") is False


def test_clock_skew_rejected_and_running_ttl_bound_by_attempt_not_caller():
    now = time.time()
    digest = "a" * 64
    # Future clock skew > 60s rejected
    skewed = {
        "schema_version": 1, "state": "running", "job": "j", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "a1", "executor_host": "vps-hub",
        "started_epoch": now + 120.0, "ttl_s": 300.0, "expires_epoch": now + 420.0,
    }
    k, _ = mod._classify_state_record(
        skewed, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub"}, queried_peer_host="vps-hub",
    )
    assert k is None

    # Attempt with 600s ttl_s remains active even if a later caller has smaller --timeout (not shortened)
    valid_run = {
        **skewed, "started_epoch": now - 200.0, "ttl_s": 600.0, "expires_epoch": now + 400.0,
    }
    k2, rec2 = mod._classify_state_record(
        valid_run, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub"}, queried_peer_host="vps-hub",
    )
    assert k2 == "running" and rec2 is not None


def test_remote_transport_255_vs_workload_255_and_recheck_before_second(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # 1. SSH transport 255 does NOT count as success even with --allow-exit 0,255
    def fake_t255(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, b"ok\n", b"")
        return _bproc(255, b"work-255", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_t255)
    rc = mod.main([
        "--job", "e255", "--window-key", "2026-12-26", "--allow-exit", "0,255",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "run-it",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["attempts"][0]["reason_code"] == "ssh_preconnect_255"
    assert out["executor_host"] == "mac" and out["exit_code"] == 255

    # 2. Recheck before 2nd candidate observes peer completion
    digest = mod.compute_command_digest(mode="exec", job="rc-job", raw_cmd=["run-it"], allow_exit={0})
    reads = {"n": 0}
    local_called = []

    def fake_recheck(argv, **kwargs):
        if _is_reader_cmd(argv):
            reads["n"] += 1
            if reads["n"] >= 3 and _ssh_target_alias(argv) == "vps-hub":
                done = {
                    "schema_version": 1, "state": "succeeded", "job": "rc-job",
                    "window_key": "2026-12-26", "command_digest": digest,
                    "executor_host": "vps-hub", "exit_code": 0,
                }
                return _bproc(0, json.dumps({"state": done, "legacy_done": None}).encode("utf-8"))
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"Connection refused")
        local_called.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_recheck)
    rc2 = mod.main([
        "--job", "rc-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "run-it",
    ])
    assert rc2 == 0
    assert json.loads(capsys.readouterr().out)["status"] == "already_succeeded_peer"
    assert local_called == []


def test_sanitized_ping_typed_reason_codes_and_per_window_init_lock(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    monkeypatch.setenv("ADE_FLEET_SCHEDULE_PING", "/fake/hermes-ping")

    pings = []

    def fake_fail(argv, **kwargs):
        if argv[0] == "/fake/hermes-ping":
            pings.append(argv[1])
            return _bproc(0)
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            cfg = _extract_wrapper_cfg(argv)
            return _bproc(0, _make_wrapper_sentinel({
                "version": 1, "attempt_id": cfg["attempt_id"], "status": "executed",
                "child_rc": 3, "timed_out": False, "terminated": True,
                "done_written": False, "ambiguous": False, "reason_code": "exit_nonzero",
                "agent_id": None, "agent_status": None, "diag_preview": "RAW_SECRET_EXCEPTION_TEXT",
            }))
        return _bproc(3, b"RAW_LOCAL_SECRET", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_fail)
    rc = mod.main([
        "--job", "fail-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "false",
    ])
    assert rc == 1
    assert len(pings) == 1
    assert "vps-hub=exit_nonzero" in pings[0]
    assert "mac=exit_nonzero" in pings[0]
    assert "RAW_SECRET" not in pings[0]
    assert "RAW_LOCAL_SECRET" not in pings[0]
    capsys.readouterr()

    # Per-window initiator lock contention exits 4 without blocking another window
    jdir = state / "lock-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    lfd = os.open(jdir / ".init.2026-12-26.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        rc_busy = mod.main([
            "--job", "lock-job", "--window-key", "2026-12-26",
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--json", "--", "true",
        ])
        assert rc_busy == 4
        assert json.loads(capsys.readouterr().out)["status"] == "locked_busy"
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)


def test_remote_reader_spaces_quotes_symlinks_oversized_and_dst_and_hostname(tmp_path: Path, monkeypatch):
    # Remote reader with spaces & apostrophes + symlink rejection
    rstate = tmp_path / "dir with space's"
    jdir = rstate / "job1"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(rstate, 0o700)
    os.chmod(jdir, 0o700)
    st_obj = {"schema_version": 1, "state": "succeeded", "job": "job1", "window_key": "2026-12-26"}
    st_file = jdir / "2026-12-26.state.json"
    st_file.write_text(json.dumps(st_obj), encoding="utf-8")
    os.chmod(st_file, 0o600)
    script = mod._build_remote_reader_script(str(rstate), "job1", "2026-12-26.state.json", "2026-12-26.done.json")
    proc = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["state"] == st_obj

    # Oversized state file ignored
    st_file.write_text("{" + " " * (mod.MAX_MARKER_BYTES + 100) + "}", encoding="utf-8")
    proc2 = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    assert proc2.returncode == 0 and json.loads(proc2.stdout)["state"] is None

    # DST repeated hourly window keys disambiguated
    tz = ZoneInfo("America/New_York")
    t_edt = datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=0).timestamp()
    t_est = datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=1).timestamp()
    k1 = mod.compute_window_key("hourly", "America/New_York", now_ts=t_edt)
    k2 = mod.compute_window_key("hourly", "America/New_York", now_ts=t_est)
    assert k1 == "2026-11-01T01-0400" and k2 == "2026-11-01T01-0500"
    assert mod.WINDOW_KEY_RE.fullmatch(k1) and mod.WINDOW_KEY_RE.fullmatch(k2)

    # Local host resolution (case-insensitive & alias)
    hosts = {"mac": {"name": "mac", "ssh_alias": "djbclark@mac-studio.tailnet"}}
    monkeypatch.delenv("ADE_FLEET_LOCAL_HOST", raising=False)
    monkeypatch.delenv("ADE_FLEET_HOST_NAME", raising=False)
    monkeypatch.delenv("LW_HOST_NAME", raising=False)
    monkeypatch.setattr(mod.socket, "gethostname", lambda: "MAC.local")
    assert mod.local_host_name(hosts) == "mac"
    monkeypatch.setattr(mod.socket, "gethostname", lambda: "mac-studio")
    assert mod.local_host_name(hosts) == "mac"


def test_overlay_hardening_and_enrollment_and_dry_run(tmp_path: Path, monkeypatch):
    state = _setup_home(tmp_path, monkeypatch)
    good = _write_fleet(tmp_path, bigmac=False, mac=False, vps=False)
    bf, lb = _write_beacons(tmp_path, {})

    # Symlink / world-writable / bad bool / duplicate host / dash alias / bad exec_path
    sym = tmp_path / "sym.toml"
    sym.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod.load_fleet_overlay(sym)

    ww = tmp_path / "ww.toml"
    ww.write_text(good.read_text(), encoding="utf-8")
    os.chmod(ww, 0o666)
    with pytest.raises(ValueError, match="unsafe permissions"):
        mod.load_fleet_overlay(ww)

    bad_bool = tmp_path / "bad_bool.toml"
    bad_bool.write_text('[fleet]\n[[fleet.host]]\nname = "mac"\neligible_workers = "false"\n', encoding="utf-8")
    os.chmod(bad_bool, 0o600)
    with pytest.raises(ValueError, match="must be a boolean"):
        mod.load_fleet_overlay(bad_bool)

    dash = tmp_path / "dash.toml"
    dash.write_text('[fleet]\n[[fleet.host]]\nname = "mac"\nssh_alias = "-oProxyCommand=x"\n', encoding="utf-8")
    os.chmod(dash, 0o600)
    with pytest.raises(ValueError, match="invalid ssh_alias"):
        mod.load_fleet_overlay(dash)

    assert mod._ssh_base_argv("vps-hub", 5)[-2:] == ["--", "vps-hub"]

    # Enrollment trust checks
    coord_state = tmp_path / "pilots" / "hub"
    coord_state.mkdir(parents=True, mode=0o700)
    os.chmod(coord_state.parent, 0o700)
    os.chmod(coord_state, 0o700)
    cfg = coord_state / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(coord_state)}), encoding="utf-8")
    os.chmod(cfg, 0o600)
    marker = tmp_path / "enrollment.json"
    marker.write_text(json.dumps({"config": str(cfg)}), encoding="utf-8")
    os.chmod(marker, 0o600)
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(marker))
    assert mod._discover_coord_beacons_file() == coord_state / "fleet_beacons.json"
    os.chmod(marker, 0o666)
    assert mod._discover_coord_beacons_file() == Path.home() / ".local/state/ade-coord/fleet_beacons.json"

    # Dry-run writes no state and calls nothing
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    calls = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: calls.append(argv) or _bproc(0))
    rc = mod.main([
        "--job", "dry-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(good), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--dry-run", "--", "echo", "hi",
    ])
    assert rc == 3 and calls == [] and not state.exists()
