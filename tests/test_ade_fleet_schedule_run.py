"""Unit and regression tests for bin/ade-fleet-schedule-run."""
from __future__ import annotations

import base64
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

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
    return argv[0] == "ssh" and "read_one" in argv[-1]


def _is_wrapper_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRAPPER_SENTINEL in argv[-1]


def _is_writer_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and "payload_b64" in argv[-1] and mod.WRAPPER_SENTINEL not in argv[-1]


def _ssh_target_alias(argv: list[str]) -> str:
    idx = argv.index("--")
    return argv[idx + 1]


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


def test_skips_ineligible_bigmac(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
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
    assert out["candidates"] == ["vps-hub", "mac"]
    assert out["skipped"]["bigmac"] == "not_eligible_workers"
    assert out["skipped"]["dann"] == "excluded"


def test_beacon_demotes_overloaded_host(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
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
        "--state-dir", str(state),
        "--dry-run", "--json",
        "--", "true",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["mac", "bigmac", "vps-hub"]


def test_failover_primary_to_secondary_and_stripped_marker_output(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    calls = []

    def fake_bounded(argv, **kwargs):
        calls.append(argv)
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            # Pre-connect SSH failure (non-ambiguous) fails over cleanly
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, b"", b"")
        # Local execution on mac returning allowed exit 1 with sensitive stdout/stderr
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
    assert out["host"] == "mac"
    assert out["exit_code"] == 1
    assert [a["reason"] for a in out["attempts"]] == ["ssh_transport_255", "ok"]
    assert out["replication"]["vps-hub"] == "ok"
    # Local CLI output has diagnostic snippet, but persisted marker strips stdout/stderr completely
    assert "SECRET_TOKEN_VALUE" in out["attempts"][1]["stdout"]

    marker_path = state / "context-budget" / "2026-12-26.done.json"
    assert stat.S_IMODE(marker_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(marker_path.parent.stat().st_mode) == 0o700
    marker_raw = marker_path.read_text(encoding="utf-8")
    assert "SECRET_TOKEN_VALUE" not in marker_raw
    assert "stderr_secret_leak" not in marker_raw
    marker = json.loads(marker_raw)
    assert marker["status"] == "succeeded"
    assert marker["host"] == "mac"
    assert all("stdout" not in a and "stderr" not in a for a in marker["attempts"])
    # Local exec expanded __ADE__ against local HOME
    local_execs = [c for c in calls if c[0] != "ssh"]
    assert local_execs and local_execs[0][0].startswith(str(Path.home()))


def test_recheck_before_second_attempt_observes_peer_done_and_claim(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="recheck-job", raw_cmd=["echo", "hi"], allow_exit={0})
    phase = {"reader_calls": 0}
    local_ran = []

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv):
            phase["reader_calls"] += 1
            # First precheck sees nothing; second precheck (before 2nd candidate) sees peer done!
            if phase["reader_calls"] >= 3 and _ssh_target_alias(argv) == "vps-hub":
                done = {
                    "schema_version": 1,
                    "job": "recheck-job",
                    "window_key": "2026-12-26",
                    "command_digest": digest,
                    "status": "succeeded",
                    "host": "vps-hub",
                    "exit_code": 0,
                }
                return _bproc(0, json.dumps({"done": done, "claim": None}).encode("utf-8"))
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            # First candidate (vps-hub) fails with pre-connect error
            return _bproc(255, b"", b"Connection refused")
        local_ran.append(argv)
        return _bproc(0, b"ran", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "recheck-job",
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
    assert out["host"] == "vps-hub"
    assert local_ran == []


def test_peer_active_claim_exits_4_in_progress(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="claim-job", raw_cmd=["true"], allow_exit={0})
    now = time.time()
    peer_claim = {
        "schema_version": 1,
        "attempt_id": "att-123",
        "job": "claim-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "initiator_host": "vps-hub",
        "target_host": "vps-hub",
        "pid": 4242,
        "started_at": mod._utc_now_iso(now),
        "started_epoch": now,
        "expires_at": mod._utc_now_iso(now + 300),
        "expires_epoch": now + 300,
    }
    execs = []

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(0, json.dumps({"done": None, "claim": peer_claim}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        execs.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "claim-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "true",
    ])
    assert rc == 4
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "in_progress"
    assert out["host"] == "vps-hub"
    assert execs == []


def test_target_side_concurrent_claim_blocks_second_initiator(tmp_path: Path):
    """Run the real remote wrapper script against a real directory to prove target-side mutual exclusion."""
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
        "exec_path_list": ["/usr/bin", "/bin"],
        "timeout_s": 10,
        "grace_s": 2.0,
        "claim_ttl_s": 120.0,
        "max_capture_bytes": 65536,
        "max_marker_bytes": 65536,
        "done_name": "2026-12-26.done.json",
        "claim_name": "2026-12-26.claim.json",
        "lock_name": "2026-12-26.lock",
    }
    cfg1 = {**base_cfg, "attempt_id": "att-1", "argv": [sys.executable, "-c", "import time; time.sleep(1.5)"]}
    cfg2 = {**base_cfg, "attempt_id": "att-2", "argv": [sys.executable, "-c", "print('should_not_run')"]}

    s1 = mod._build_remote_exec_wrapper_script(cfg1)
    s2 = mod._build_remote_exec_wrapper_script(cfg2)

    p1 = subprocess.Popen([sys.executable, "-c", s1], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Wait until claim file appears (p1 holds target lock)
    claim_path = rstate / "conc-job" / "2026-12-26.claim.json"
    deadline = time.monotonic() + 5.0
    while not claim_path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert claim_path.exists()

    p2 = subprocess.run([sys.executable, "-c", s2], capture_output=True, timeout=10, check=False)
    out1, _ = p1.communicate(timeout=10)
    assert p1.returncode == 0
    assert p2.returncode == 0

    res2 = mod._parse_wrapper_sentinel(p2.stdout)
    res1 = mod._parse_wrapper_sentinel(out1)
    assert res2 is not None and res2["status"] == "claimed_busy"
    assert res1 is not None and res1["status"] == "executed" and res1["child_rc"] == 0 and res1["done_written"] is True
    assert (rstate / "conc-job" / "2026-12-26.done.json").exists()
    assert not claim_path.exists()


def test_local_timeout_kills_grandchild_process_group(tmp_path: Path):
    """Real local execution: timeout sends SIGTERM/SIGKILL to whole pgid so zero descendants survive."""
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    res = mod._run_subprocess_bounded([sys.executable, "-c", script], timeout_s=0.6, grace_s=0.5)
    assert res["timed_out"] is True
    assert res["terminated"] is True
    assert pid_file.exists()
    gc_pid = int(pid_file.read_text().strip())
    # Give OS a tiny moment if needed; grandchild must be dead (ESRCH)
    with pytest.raises(ProcessLookupError):
        os.kill(gc_pid, 0)


def test_remote_transport_exit_255_vs_workload_exit_255(tmp_path: Path, monkeypatch, capsys):
    """SSH transport exit 255 NEVER counts as success even when --allow-exit includes 255; wrapper child_rc 255 DOES."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Case 1: SSH transport exits 255 (pre-connect) with --allow-exit 0,255 -> must NOT succeed on vps-hub!
    def fake_transport_255(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, b"", b"")
        return _bproc(255, b"workload_255", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_transport_255)
    rc = mod.main([
        "--job", "exit255-job",
        "--window-key", "2026-12-26",
        "--allow-exit", "0,255",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "run-it",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["attempts"][0]["host"] == "vps-hub"
    assert out["attempts"][0]["ok"] is False
    assert out["attempts"][0]["reason"] == "ssh_transport_255"
    assert out["host"] == "mac"
    assert out["exit_code"] == 255

    # Case 2: Remote wrapper returns framed child_rc=255 -> treated as workload exit 255 (success)
    def fake_remote_child_255(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            sent = _make_wrapper_sentinel({
                "wrapper_version": 1,
                "status": "executed",
                "child_rc": 255,
                "timed_out": False,
                "terminated": True,
                "done_written": True,
                "stdout_b64": base64.b64encode(b"remote-255").decode("ascii"),
                "stderr_b64": "",
            })
            return _bproc(0, sent, b"")
        if _is_writer_cmd(argv):
            return _bproc(0, b"", b"")
        return _bproc(1, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_remote_child_255)
    rc2 = mod.main([
        "--job", "exit255-job",
        "--window-key", "2026-12-27",
        "--allow-exit", "0,255",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "run-it",
    ])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["host"] == "vps-hub"
    assert out2["exit_code"] == 255
    assert out2["replication"]["vps-hub"] == "ok_target_committed"


def test_ambiguous_timeout_fails_closed_unless_flag_set(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    local_called = []

    def fake_ambiguous(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            # Outer SSH timed out without sentinel -> ambiguous termination!
            return _bproc(None, b"", b"", timed_out=True, terminated=False)
        if _is_writer_cmd(argv):
            return _bproc(0, b"", b"")
        local_called.append(argv)
        return _bproc(0, b"ok", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_ambiguous)
    rc = mod.main([
        "--job", "amb-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify",
        "--json",
        "--", "do-work",
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "ambiguous_fail_closed"
    assert local_called == []

    # With --allow-overlap-on-ambiguous, failover proceeds to mac
    rc2 = mod.main([
        "--job", "amb-job",
        "--window-key", "2026-12-26",
        "--allow-overlap-on-ambiguous",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify",
        "--json",
        "--", "do-work",
    ])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["host"] == "mac"
    assert len(local_called) == 1


def test_fleet_overlay_hardening_rejects_unsafe_files_and_values(tmp_path: Path):
    good = _write_fleet(tmp_path)
    # Symlink rejected
    sym = tmp_path / "sym.toml"
    sym.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod.load_fleet_overlay(sym)

    # World-writable rejected
    ww = tmp_path / "ww.toml"
    ww.write_text(good.read_text(), encoding="utf-8")
    os.chmod(ww, 0o666)
    with pytest.raises(ValueError, match="unsafe permissions"):
        mod.load_fleet_overlay(ww)

    # Non-boolean string "false" rejected
    bad_bool = tmp_path / "bad_bool.toml"
    bad_bool.write_text(
        '[fleet]\n[[fleet.host]]\nname = "mac"\neligible_workers = "false"\n',
        encoding="utf-8",
    )
    os.chmod(bad_bool, 0o600)
    with pytest.raises(ValueError, match="must be a boolean"):
        mod.load_fleet_overlay(bad_bool)

    # Duplicate host name rejected
    dup = tmp_path / "dup.toml"
    dup.write_text(
        '[fleet]\n[[fleet.host]]\nname = "mac"\neligible_workers = true\n'
        '[[fleet.host]]\nname = "mac"\neligible_workers = false\n',
        encoding="utf-8",
    )
    os.chmod(dup, 0o600)
    with pytest.raises(ValueError, match="duplicate host name"):
        mod.load_fleet_overlay(dup)

    # Dash-prefixed ssh_alias rejected
    dash = tmp_path / "dash.toml"
    dash.write_text(
        '[fleet]\n[[fleet.host]]\nname = "mac"\nssh_alias = "-oProxyCommand=evil"\neligible_workers = true\n',
        encoding="utf-8",
    )
    os.chmod(dash, 0o600)
    with pytest.raises(ValueError, match="invalid ssh_alias"):
        mod.load_fleet_overlay(dash)

    # Relative or empty exec_path entry rejected
    bad_path = tmp_path / "bad_path.toml"
    bad_path.write_text(
        '[fleet]\n[[fleet.host]]\nname = "mac"\nexec_path = "/usr/bin::./rel"\neligible_workers = true\n',
        encoding="utf-8",
    )
    os.chmod(bad_path, 0o600)
    with pytest.raises(ValueError, match="exec_path"):
        mod.load_fleet_overlay(bad_path)

    # Pre-alias "--" in _ssh_base_argv and direct dash rejection
    base = mod._ssh_base_argv("vps-hub", 5)
    assert base[-2:] == ["--", "vps-hub"]
    with pytest.raises(ValueError, match="invalid ssh_alias"):
        mod._ssh_base_argv("-oProxyCommand=evil", 5)

    # _merge_exec_path preserves existing ADE shim order first
    merged = mod._merge_exec_path("/home/u/src/djbclark-ade/libexec/agent-bin:/usr/bin", "/usr/local/bin:/usr/bin")
    assert merged.startswith("/home/u/src/djbclark-ade/libexec/agent-bin:")
    assert merged.endswith(":/usr/local/bin")


def test_remote_reader_handles_spaces_quotes_and_rejects_symlinks_and_oversized(tmp_path: Path):
    """Run the actual remote reader script on paths containing spaces and apostrophes."""
    rdir = tmp_path / "dir with space's" / "job1"
    rdir.mkdir(parents=True, mode=0o700)
    os.chmod(rdir.parent, 0o700)
    os.chmod(rdir, 0o700)
    done_obj = {"schema_version": 1, "status": "succeeded", "job": "job1", "window_key": "2026-12-26"}
    done_file = rdir / "2026-12-26.done.json"
    done_file.write_text(json.dumps(done_obj), encoding="utf-8")
    os.chmod(done_file, 0o600)

    # Symlink claim should be ignored (returned as None)
    real_claim = tmp_path / "real_claim.json"
    real_claim.write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
    os.chmod(real_claim, 0o600)
    (rdir / "2026-12-26.claim.json").symlink_to(real_claim)

    script = mod._build_remote_reader_script(str(rdir), "2026-12-26.done.json", "2026-12-26.claim.json")
    remote_cmd = mod._remote_python_cmd(script)
    # Run through real sh -c to verify shlex quoting with spaces and apostrophes
    proc = subprocess.run(["sh", "-c", remote_cmd], capture_output=True, text=True, timeout=10, check=False)
    assert proc.returncode == 0
    parsed = json.loads(proc.stdout)
    assert parsed["done"] == done_obj
    assert parsed["claim"] is None

    # Oversized file rejected
    done_file.write_text("{" + " " * (mod.MAX_MARKER_BYTES + 100) + "}", encoding="utf-8")
    proc2 = subprocess.run(["sh", "-c", remote_cmd], capture_output=True, text=True, timeout=10, check=False)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["done"] is None


def test_paseo_agent_structured_json_quota_ignored_on_success_and_hard_hold(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # 1. Hard zero-agent hold: --ignore-eligibility MUST STILL refuse bigmac in --mode paseo-agent!
    rc_hold = mod.main([
        "--job", "agent-hold",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--prompt", "-check flags safely",
        "--hosts", "bigmac",
        "--ignore-eligibility",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--dry-run", "--json",
    ])
    assert rc_hold == 3
    out_hold = json.loads(capsys.readouterr().out)
    assert out_hold["candidates"] == []
    assert out_hold["skipped"]["bigmac"] == "zero_agent_hold"

    # 2. Structured JSON: vps-hub returns status="error" + quota text -> fails over;
    #    mac returns status="completed" even though title mentions "insufficient_quota" -> SUCCEEDS!
    seen_paseo_argv = []

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            # Extract embedded argv from wrapper to verify --json, labels, and -- separator
            err_json = json.dumps({"agentId": "ag-vps-1", "status": "error"})
            sent = _make_wrapper_sentinel({
                "wrapper_version": 1,
                "status": "executed",
                "child_rc": 0,
                "timed_out": False,
                "terminated": True,
                "done_written": False,
                "stdout_b64": base64.b64encode(err_json.encode("utf-8")).decode("ascii"),
                "stderr_b64": base64.b64encode(b"You've hit your weekly limit").decode("ascii"),
            })
            return _bproc(0, sent, b"")
        if _is_writer_cmd(argv):
            return _bproc(0, b"", b"")
        seen_paseo_argv.append(argv)
        ok_json = json.dumps({
            "agentId": "ag-mac-2",
            "status": "completed",
            "title": "Discussed insufficient_quota error handling",
        })
        return _bproc(0, ok_json.encode("utf-8"), b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "agent-job",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--prompt", "--start-with-dash run check in __ADE__",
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
    assert out["agent_id"] == "ag-mac-2"
    assert out["attempts"][0]["reason"].startswith("quota_error:")
    assert out["attempts"][0]["agent_id"] == "ag-vps-1"
    assert out["attempts"][1]["reason"] == "ok"
    assert seen_paseo_argv
    pargv = seen_paseo_argv[0]
    assert "--json" in pargv
    assert "ade.box=OTHER" in pargv
    assert "ade.repo=djbclark-ade" in pargv
    sep = pargv.index("--")
    assert pargv[sep + 1].startswith("--start-with-dash")

    # 3. Missing --paseo-mode exits 2; unresolved paseo status (permission/timeout) fails closed
    rc_nomode = mod.main([
        "--job", "agent-nomode",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--prompt", "hi",
        "--fleet-overlay", str(fleet),
        "--state-dir", str(state),
    ])
    assert rc_nomode == 2

    mac_called = []

    def fake_permission(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            perm_json = json.dumps({"agentId": "ag-perm-1", "status": "permission"})
            sent = _make_wrapper_sentinel({
                "wrapper_version": 1,
                "status": "executed",
                "child_rc": 0,
                "timed_out": False,
                "terminated": True,
                "done_written": False,
                "stdout_b64": base64.b64encode(perm_json.encode("utf-8")).decode("ascii"),
                "stderr_b64": "",
            })
            return _bproc(0, sent, b"")
        mac_called.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_permission)
    rc_perm = mod.main([
        "--job", "agent-perm",
        "--mode", "paseo-agent",
        "--provider", "claude/sonnet",
        "--paseo-mode", "auto",
        "--prompt", "check stuff",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--no-notify",
        "--json",
    ])
    assert rc_perm == 1
    out_perm = json.loads(capsys.readouterr().out)
    assert out_perm["status"] == "ambiguous_fail_closed"
    assert out_perm["attempts"][0]["reason"] == "paseo_status:permission"
    assert out_perm["attempts"][0]["agent_id"] == "ag-perm-1"
    assert mac_called == []


def test_local_and_peer_done_markers_short_circuit_and_mirror(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="mirror-job", raw_cmd=["echo", "nope"], allow_exit={0})
    peer_marker = {
        "schema_version": 1,
        "job": "mirror-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "status": "succeeded",
        "host": "vps-hub",
        "exit_code": 0,
    }
    exec_called = []

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(0, json.dumps({"done": peer_marker, "claim": None}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        exec_called.append(argv)
        return _bproc(1, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "mirror-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "echo", "nope",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "already_succeeded_peer"
    assert out["host"] == "vps-hub"
    assert exec_called == []

    # Second run short-circuits locally without any SSH calls
    ssh_calls = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: ssh_calls.append(argv) or _bproc(1))
    rc2 = mod.main([
        "--job", "mirror-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "echo", "nope",
    ])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["status"] == "already_succeeded"
    assert ssh_calls == []


def test_symlink_state_dir_rejected(tmp_path: Path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    os.chmod(home, 0o700)
    monkeypatch.setenv("HOME", str(home))
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    real_dir = home / "real_state"
    real_dir.mkdir(mode=0o700)
    os.chmod(real_dir, 0o700)
    sym_state = home / "sym_state"
    sym_state.symlink_to(real_dir)

    rc = mod.main([
        "--job", "sym-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(sym_state),
        "--", "true",
    ])
    assert rc == 2
    assert "unsafe state directory" in capsys.readouterr().err


def test_peer_marker_rejects_digest_and_host_mismatch(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="sec-job", raw_cmd=["echo", "real"], allow_exit={0})

    # Forged marker from vps-hub claiming host="mac" OR wrong command_digest MUST be rejected
    forged_wrong_host = {
        "schema_version": 1,
        "job": "sec-job",
        "window_key": "2026-12-26",
        "command_digest": digest,
        "status": "succeeded",
        "host": "mac",
        "exit_code": 0,
    }
    forged_wrong_digest = {
        "schema_version": 1,
        "job": "sec-job",
        "window_key": "2026-12-26",
        "command_digest": "0" * 64,
        "status": "succeeded",
        "host": "vps-hub",
        "exit_code": 0,
    }
    for forged in (forged_wrong_host, forged_wrong_digest):
        ran_local: list[list[str]] = []

        def fake_bounded(argv, _forged=forged, _ran_local=ran_local, **kwargs):
            if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
                return _bproc(0, json.dumps({"done": _forged, "claim": None}).encode("utf-8"))
            if _is_reader_cmd(argv):
                return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
            if _is_wrapper_cmd(argv):
                return _bproc(255, b"", b"Connection refused")
            if _is_writer_cmd(argv):
                return _bproc(0, b"", b"")
            _ran_local.append(argv)
            return _bproc(0, b"executed", b"")

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
        wkey = "2026-12-26" if forged is forged_wrong_host else "2026-12-27"
        rc = mod.main([
            "--job", "sec-job",
            "--window-key", wkey,
            "--fleet-overlay", str(fleet),
            "--beacons-file", str(bf),
            "--local-beacon", str(lb),
            "--state-dir", str(state),
            "--json",
            "--", "echo", "real",
        ])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == "succeeded"
        assert len(ran_local) == 1


def test_outside_home_state_dir_requires_remote_state_dir(tmp_path: Path, monkeypatch, capsys):
    _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    outside = tmp_path / "outside_state"

    # Without --remote-state-dir -> exit 2
    rc = mod.main([
        "--job", "outside-job",
        "--fleet-overlay", str(fleet),
        "--state-dir", str(outside),
        "--dry-run",
        "--", "true",
    ])
    assert rc == 2
    assert "--remote-state-dir" in capsys.readouterr().err

    # With explicit --remote-state-dir -> accepted
    rc2 = mod.main([
        "--job", "outside-job",
        "--fleet-overlay", str(fleet),
        "--state-dir", str(outside),
        "--remote-state-dir", "/var/lib/ade-fleet-schedule",
        "--dry-run", "--json",
        "--", "true",
    ])
    assert rc2 == 0


def test_per_window_lock_contention_exits_4_and_other_window_runs(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    job_dir = state / "lock-job"
    job_dir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(job_dir, 0o700)
    lock_path = job_dir / "2026-12-26.lock"
    lfd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        # Same window contends -> exit 4 locked_busy (NOT 0!)
        rc_busy = mod.main([
            "--job", "lock-job",
            "--window-key", "2026-12-26",
            "--fleet-overlay", str(fleet),
            "--beacons-file", str(bf),
            "--local-beacon", str(lb),
            "--state-dir", str(state),
            "--json",
            "--", "true",
        ])
        assert rc_busy == 4
        out_busy = json.loads(capsys.readouterr().out)
        assert out_busy["status"] == "locked_busy"

        # Different window is NOT blocked by 2026-12-26's lock!
        monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: (
            _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
            if _is_reader_cmd(argv)
            else _bproc(0, b"ok", b"")
        ))
        rc_other = mod.main([
            "--job", "lock-job",
            "--window-key", "2026-12-27",
            "--fleet-overlay", str(fleet),
            "--beacons-file", str(bf),
            "--local-beacon", str(lb),
            "--state-dir", str(state),
            "--json",
            "--", "true",
        ])
        assert rc_other == 0
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)


def test_non_utf8_output_does_not_abort_failover(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            sent = _make_wrapper_sentinel({
                "wrapper_version": 1,
                "status": "executed",
                "child_rc": 1,
                "timed_out": False,
                "terminated": True,
                "done_written": False,
                "stdout_b64": base64.b64encode(b"\xff\xfe\xfd binary fail").decode("ascii"),
                "stderr_b64": base64.b64encode(b"\x80\x81 bad utf8").decode("ascii"),
            })
            return _bproc(0, sent, b"")
        if _is_writer_cmd(argv):
            return _bproc(0, b"", b"")
        return _bproc(0, b"good \xff output", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "bin-job",
        "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf),
        "--local-beacon", str(lb),
        "--state-dir", str(state),
        "--json",
        "--", "run-bin",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["host"] == "mac"
    assert "\ufffd" in out["attempts"][0]["stdout"]


def test_dst_repeated_hourly_window_keys_disambiguated():
    tz = ZoneInfo("America/New_York")
    # 2026-11-01 01:30 EDT (fold=0, -0400) vs 2026-11-01 01:30 EST (fold=1, -0500)
    t_edt = datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=0).timestamp()
    t_est = datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=1).timestamp()
    k1 = mod.compute_window_key("hourly", "America/New_York", now_ts=t_edt)
    k2 = mod.compute_window_key("hourly", "America/New_York", now_ts=t_est)
    assert k1 == "2026-11-01T01-0400"
    assert k2 == "2026-11-01T01-0500"
    assert k1 != k2
    assert mod.WINDOW_KEY_RE.fullmatch(k1)
    assert mod.WINDOW_KEY_RE.fullmatch(k2)
    # Positive UTC offset is also valid under WINDOW_KEY_RE
    k_utc = mod.compute_window_key("hourly", "UTC", now_ts=t_edt)
    assert k_utc == "2026-11-01T05+0000"
    assert mod.WINDOW_KEY_RE.fullmatch(k_utc)


def test_local_host_resolution_case_insensitive_and_alias(monkeypatch):
    hosts = {
        "mac": {"name": "mac", "ssh_alias": "djbclark@mac-studio.tailnet"},
        "vps-hub": {"name": "vps-hub", "ssh_alias": "hub-box"},
    }
    monkeypatch.delenv("ADE_FLEET_LOCAL_HOST", raising=False)
    monkeypatch.delenv("ADE_FLEET_HOST_NAME", raising=False)
    monkeypatch.delenv("LW_HOST_NAME", raising=False)

    monkeypatch.setattr(mod.socket, "gethostname", lambda: "MAC.local")
    assert mod.local_host_name(hosts) == "mac"

    monkeypatch.setattr(mod.socket, "gethostname", lambda: "hub-box.internal")
    assert mod.local_host_name(hosts) == "vps-hub"

    monkeypatch.setattr(mod.socket, "gethostname", lambda: "mac-studio")
    assert mod.local_host_name(hosts) == "mac"


def test_discover_coord_beacons_file_trust_checks(tmp_path: Path, monkeypatch):
    coord_state = tmp_path / "pilots" / "hub"
    coord_state.mkdir(parents=True, mode=0o700)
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

    # Relative state_dir is rejected -> falls back to default
    cfg.write_text(json.dumps({"state_dir": "relative/path"}), encoding="utf-8")
    assert mod._discover_coord_beacons_file() == Path.home() / ".local/state/ade-coord/fleet_beacons.json"

    # World-writable enrollment.json is rejected -> falls back to default
    cfg.write_text(json.dumps({"state_dir": str(coord_state)}), encoding="utf-8")
    os.chmod(marker, 0o666)
    assert mod._discover_coord_beacons_file() == Path.home() / ".local/state/ade-coord/fleet_beacons.json"


def test_remote_writer_script_atomic_mode_and_cleanup(tmp_path: Path):
    rstate = tmp_path / "rep state"
    payload = (json.dumps({"schema_version": 1, "status": "succeeded"}) + "\n").encode("utf-8")
    script = mod._build_remote_writer_script(str(rstate), "rep-job", "2026-12-26.done.json", payload)
    proc = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    assert proc.returncode == 0
    dest = rstate / "rep-job" / "2026-12-26.done.json"
    assert dest.exists()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert stat.S_IMODE(dest.parent.stat().st_mode) == 0o700
    # Verify no leftover temp files
    assert [p.name for p in dest.parent.iterdir()] == ["2026-12-26.done.json"]


def test_all_failed_sends_one_ping_and_no_eligible_exits_3(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    monkeypatch.setenv("ADE_FLEET_SCHEDULE_PING", "/fake/hermes-ping")

    pings = []

    def fake_bounded(argv, **kwargs):
        if argv[0] == "/fake/hermes-ping":
            pings.append(argv[1])
            return _bproc(0, b"", b"")
        if _is_reader_cmd(argv):
            return _bproc(0, json.dumps({"done": None, "claim": None}).encode("utf-8"))
        if _is_wrapper_cmd(argv):
            sent = _make_wrapper_sentinel({
                "wrapper_version": 1,
                "status": "executed",
                "child_rc": 3,
                "timed_out": False,
                "terminated": True,
                "done_written": False,
                "stdout_b64": "",
                "stderr_b64": base64.b64encode(b"boom").decode("ascii"),
            })
            return _bproc(0, sent, b"")
        return _bproc(3, b"", b"boom")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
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
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=False, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    calls = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: calls.append(argv) or _bproc(0))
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
