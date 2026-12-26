"""Unit and regression tests for bin/ade-fleet-schedule-run."""
from __future__ import annotations

import base64
import errno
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


def _write_fleet(
    tmp_path: Path, *, bigmac: bool = True, mac: bool = True, vps: bool = True, name: str = "fleet.toml"
) -> Path:
    p = tmp_path / name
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


def _extract_embedded_cfg(argv: list[str]) -> dict:
    script = shlex.split(argv[-1])[-1]
    marker = "base64.b64decode('"
    idx = script.index(marker) + len(marker)
    end = script.index("'", idx)
    return json.loads(base64.b64decode(script[idx:end]).decode("utf-8"))


def _make_wrapper_sentinel(payload: dict) -> bytes:
    return (f"\n{mod.WRAPPER_SENTINEL}{json.dumps(payload, separators=(',', ':'))}\n").encode("utf-8")


def _make_writer_ack(
    status: str = "ok",
    *,
    attempt_id: str = "",
    command_digest: str = "",
    durability_warning: str | None = None,
) -> bytes:
    obj = {
        "version": 1,
        "status": status,
        "attempt_id": attempt_id,
        "command_digest": command_digest,
        "durability_warning": durability_warning,
    }
    return (f"\n{mod.WRITER_ACK_SENTINEL}{json.dumps(obj, separators=(',', ':'))}\n").encode("utf-8")


def _make_bound_writer_ack(argv: list[str], status: str = "ok", durability_warning: str | None = None) -> bytes:
    cfg = _extract_embedded_cfg(argv)
    return _make_writer_ack(
        status,
        attempt_id=cfg["attempt_id"],
        command_digest=cfg["command_digest"],
        durability_warning=durability_warning,
    )


def _bproc(
    rc: int | None = 0,
    out: bytes = b"",
    err: bytes = b"",
    *,
    timed_out: bool = False,
    terminated: bool = True,
    signaled: bool = False,
) -> dict:
    return {
        "rc": rc,
        "signaled": signaled,
        "stdout_bytes": out,
        "stderr_bytes": err,
        "timed_out": timed_out,
        "terminated": terminated,
    }


def _is_reader_cmd(argv: list[str]) -> bool:
    return (
        argv[0] == "ssh"
        and "legacy_done_name" in argv[-1]
        and mod.WRAPPER_SENTINEL not in argv[-1]
        and mod.WRITER_ACK_SENTINEL not in argv[-1]
    )


def _is_wrapper_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRAPPER_SENTINEL in argv[-1]


def _is_writer_cmd(argv: list[str]) -> bool:
    return argv[0] == "ssh" and mod.WRITER_ACK_SENTINEL in argv[-1]


def _ssh_target_alias(argv: list[str]) -> str:
    idx = argv.index("--")
    return argv[idx + 1]


def _empty_reader() -> dict:
    return _bproc(0, json.dumps({"state_exists": False, "state": None, "legacy_done": None}).encode("utf-8"))


# --- 1. Host selection, ordering, beacons, dry-run ---


def test_default_ordering_and_exclusions(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "context-budget", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--dry-run", "--json", "--", "echo", "hi",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["vps-hub", "mac", "bigmac"]
    assert out["skipped"] == {"dann": "excluded"}


def test_beacon_demotes_overloaded_and_skips_ineligible(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    now = time.time()
    bf, lb = _write_beacons(tmp_path, {
        "vps-hub": {"ts_epoch": now, "admit_workers_ok": False},
        "mac": {"ts_epoch": now, "admit_workers_ok": True},
    })
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    rc = mod.main([
        "--job", "test-job", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--dry-run", "--json", "--", "true",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["candidates"] == ["mac", "vps-hub"]
    assert out["skipped"]["bigmac"] == "not_eligible_workers"


def test_dry_run_writes_no_state_and_pings_nothing(tmp_path: Path, monkeypatch):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=False, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    calls = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: calls.append(argv) or _bproc(0))
    rc = mod.main([
        "--job", "dry-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--dry-run", "--", "echo", "hi",
    ])
    assert rc == 3 and calls == [] and not state.exists()


# --- 2. Failover, transport 255 vs workload 255, recheck before 2nd candidate ---


def test_failover_primary_to_secondary_stripped_output_and_bound_writer_ack(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    def fake_bounded(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
        return _bproc(1, b"SECRET_SHOULD_NOT_PERSIST", b"stderr_secret")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bounded)
    rc = mod.main([
        "--job", "context-budget", "--window-key", "2026-12-26", "--allow-exit", "0,1",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json",
        "--", "__ADE__/bin/context-budget-check", "--instruction-lint",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["executor_host"] == "mac" and out["exit_code"] == 1
    assert [a["reason_code"] for a in out["attempts"]] == ["ssh_preconnect_255", "ok"]
    assert out["replication"]["vps-hub"] == "ok"
    assert not (state / "context-budget" / "2026-12-26.journal.json").exists()
    raw = (state / "context-budget" / "2026-12-26.state.json").read_text(encoding="utf-8")
    assert "SECRET_SHOULD_NOT_PERSIST" not in raw and "stderr_secret" not in raw


def test_transport_255_vs_workload_255_and_recheck_before_second_candidate(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # SSH transport 255 NEVER counts as success even with --allow-exit 0,255; workload 255 DOES
    def fake_t255(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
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

    # Peer re-check before 2nd candidate observes peer completion and short-circuits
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
                return _bproc(0, json.dumps({"state_exists": True, "state": done, "legacy_done": None}).encode("utf-8"))
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        local_called.append(argv)
        return _bproc(0, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_recheck)
    rc2 = mod.main([
        "--job", "rc-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "run-it",
    ])
    assert rc2 == 0 and json.loads(capsys.readouterr().out)["status"] == "already_succeeded_peer"
    assert local_called == []


# --- 3. Real concurrent target wrappers & crossed initiator/target locks ---


def test_real_concurrent_target_wrappers_mutual_exclusion(tmp_path: Path):
    rstate = tmp_path / "target state"
    digest = mod.compute_command_digest(mode="exec", job="conc-job", raw_cmd=["sleep"], allow_exit={0})
    base_cfg = {
        "state_dir": str(rstate), "job": "conc-job", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": digest, "initiator_host": "mac", "target_host": "vps-hub",
        "mode": "exec", "allow_exit": [0], "allow_overlap_on_ambiguous": False,
        "valid_non_excluded_hosts": ["mac", "vps-hub"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": 65536, "max_marker_bytes": 65536,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    cfg1 = {**base_cfg, "attempt_id": "att-1", "argv": [sys.executable, "-c", "import time; time.sleep(1.2)"]}
    cfg2 = {**base_cfg, "attempt_id": "att-2", "argv": [sys.executable, "-c", "print('nope')"]}

    p1 = subprocess.Popen([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    st_path = rstate / "conc-job" / "2026-12-26.state.json"
    dl = time.monotonic() + 5.0
    while not st_path.exists() and time.monotonic() < dl:
        time.sleep(0.05)
    assert st_path.exists() and json.loads(st_path.read_text())["state"] == "running"

    p2 = subprocess.run([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg2)], capture_output=True, timeout=10, check=False)
    out1, _ = p1.communicate(timeout=10)
    assert p1.returncode == 0 and p2.returncode == 0
    s2 = mod._parse_and_validate_wrapper_sentinel(p2.stdout, expected_attempt_id="att-2")
    s1 = mod._parse_and_validate_wrapper_sentinel(out1, expected_attempt_id="att-1")
    assert s2 is not None and s2["status"] == "claimed_busy"
    assert s1 is not None and s1["status"] == "executed" and s1["done_written"] is True
    assert json.loads(st_path.read_text())["state"] == "succeeded"


def test_crossed_initiator_and_target_locks_do_not_deadlock(tmp_path: Path):
    state = tmp_path / "state"
    jdir = state / "cross-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    init_fd = os.open(jdir / ".init.2026-12-26.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(init_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        digest = mod.compute_command_digest(mode="exec", job="cross-job", raw_cmd=["true"], allow_exit={0})
        cfg = {
            "state_dir": str(state), "job": "cross-job", "window_key": "2026-12-26", "is_daily": True,
            "command_digest": digest, "attempt_id": "att-cross", "initiator_host": "mac",
            "target_host": "vps-hub", "mode": "exec", "allow_exit": [0],
            "allow_overlap_on_ambiguous": False, "valid_non_excluded_hosts": ["mac", "vps-hub"],
            "argv": [sys.executable, "-c", "print('ran')"], "exec_path_list": ["/usr/bin", "/bin"],
            "timeout_s": 10, "grace_s": 2.0, "claim_ttl_s": 120.0,
            "max_capture_bytes": 65536, "max_marker_bytes": 65536,
            "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
            "lock_name": ".exec.2026-12-26.lock",
        }
        proc = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg)], timeout_s=10)
        assert proc["rc"] == 0
        s = mod._parse_and_validate_wrapper_sentinel(proc["stdout_bytes"], expected_attempt_id="att-cross")
        assert s is not None and s["status"] == "executed" and s["done_written"] is True
    finally:
        fcntl.flock(init_fd, fcntl.LOCK_UN)
        os.close(init_fd)


def test_monotonic_publication_protects_running_and_succeeded_under_concurrent_locks(tmp_path: Path):
    state = tmp_path / "state"
    jdir = state / "mono-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    digest = mod.compute_command_digest(mode="exec", job="mono-job", raw_cmd=["true"], allow_exit={0})
    now = time.time()
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        run_rec = mod._make_running_state(
            attempt_id="att-local-run", job="mono-job", window_key="2026-12-26",
            command_digest=digest, initiator_host="vps-hub", executor_host="mac",
            pid=os.getpid(), now_ts=now, ttl_s=300.0,
        )
        mod._atomic_write_json_in_dir(dfd, "2026-12-26.state.json", run_rec)

        exec_fd = mod._open_and_verify_lock_fd(dfd, ".exec.2026-12-26.lock")
        fcntl.flock(exec_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            out_status, _, _ = mod._publish_state_monotonic_locked(
                dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
                new_record={
                    "schema_version": 1, "state": "succeeded", "job": "mono-job",
                    "window_key": "2026-12-26", "command_digest": digest,
                    "executor_host": "vps-hub", "attempt_id": "att-peer-1", "exit_code": 0,
                },
                valid_non_excluded_hosts={"mac", "vps-hub"},
            )
            assert out_status == "claimed_busy"
            assert json.loads((jdir / "2026-12-26.state.json").read_text())["state"] == "running"
        finally:
            fcntl.flock(exec_fd, fcntl.LOCK_UN)
            os.close(exec_fd)

        # Same attempt transitions running -> succeeded; subsequent publish NEVER overwrites succeeded
        out_ok, _, _ = mod._publish_state_monotonic_locked(
            dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
            new_record={
                "schema_version": 1, "state": "succeeded", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "mac", "attempt_id": "att-local-run", "exit_code": 0,
            },
            valid_non_excluded_hosts={"mac", "vps-hub"},
        )
        assert out_ok == "ok"
        out_dup, eff, _ = mod._publish_state_monotonic_locked(
            dfd, job="mono-job", window_key="2026-12-26", command_digest=digest,
            new_record={
                "schema_version": 1, "state": "ambiguous", "job": "mono-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "attempt_id": "att-late", "started_epoch": now,
                "reason_code": "ssh_transport_ambiguous",
            },
            valid_non_excluded_hosts={"mac", "vps-hub"},
        )
        assert out_dup == "already_succeeded" and eff is not None and eff["executor_host"] == "mac"
    finally:
        os.close(dfd)


# --- 4. Round 5 HIGH II.1 regressions: per-attempt journal, expired running -> ambiguous, corrupt fail-closed ---


def test_per_attempt_journal_survives_override_preconnect_failure(tmp_path: Path, monkeypatch, capsys):
    """Interrupted A -> override B -> B pre-connect failure -> default run (no override) STILL fails closed on A!"""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    digest = mod.compute_command_digest(mode="exec", job="j-multi", raw_cmd=["work"], allow_exit={0})
    jdir = state / "j-multi"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    # Seed interrupted attempt A in journal (simulating killed initiator mid-SSH to vps-hub)
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mod._journal_add_attempt(
            dfd, attempt_id="att-interrupted-A", job="j-multi", window_key="2026-12-26",
            command_digest=digest, initiator_host="mac", target_host="vps-hub",
            started_ts=time.time() - 60.0, valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"},
        )
    finally:
        os.close(dfd)

    # Override run targets bigmac (B), which gets anchored pre-connect failure -> deletes ONLY B, leaves A intact!
    def fake_b_refused(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host bigmac port 22: Connection refused")
        return _bproc(1, b"", b"")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_b_refused)
    rc_ov = mod.main([
        "--job", "j-multi", "--window-key", "2026-12-26", "--hosts", "bigmac",
        "--allow-overlap-on-ambiguous", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_ov == 1
    capsys.readouterr()

    # Journal MUST still contain att-interrupted-A!
    jdata = json.loads((jdir / "2026-12-26.journal.json").read_text())
    assert list(jdata["unresolved"].keys()) == ["att-interrupted-A"]

    # Subsequent DEFAULT run (no override) MUST fail closed on A without executing!
    ran_exec = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else ran_exec.append(argv) or _bproc(0))
    rc_def = mod.main([
        "--job", "j-multi", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "work",
    ])
    assert rc_def == 1
    out_def = json.loads(capsys.readouterr().out)
    assert out_def["status"] == "ambiguous_fail_closed"
    assert out_def["state_record"]["attempt_id"] == "att-interrupted-A"
    assert ran_exec == []


def test_expired_running_becomes_ambiguous_and_preserves_prior_ambiguous_ids(tmp_path: Path):
    """Expired unconfirmed running -> ambiguous; interrupted override running -> restores original prior_ambiguous IDs!"""
    digest = "a" * 64
    now = time.time()
    # 1. Plain expired running -> ambiguous (expired_running_unconfirmed), never absent!
    expired_run = {
        "schema_version": 1, "state": "running", "job": "j", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "att-crashed", "executor_host": "vps-hub",
        "initiator_host": "mac", "started_epoch": now - 600.0, "ttl_s": 120.0,
        "expires_epoch": now - 480.0, "agent_id": UUID_1,
    }
    k, rec = mod._classify_state_record(
        expired_run, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub", "mac"}, queried_peer_host="vps-hub",
    )
    assert k == "ambiguous" and rec["reason_code"] == "expired_running_unconfirmed"
    assert rec["attempt_id"] == "att-crashed" and rec["agent_id"] == UUID_1

    # 2. Target prior_ambiguous -> interrupted replacement (running expired) -> restores ORIGINAL attempt_id & agent_id!
    orig_amb = mod._make_ambiguous_state(
        attempt_id="att-orig-1", job="j", window_key="2026-12-26", command_digest=digest,
        initiator_host="mac", executor_host="vps-hub", started_ts=now - 1000.0,
        reason_code="paseo_permission", agent_id=UUID_2, agent_status="permission",
    )
    override_expired = {
        **expired_run, "attempt_id": "att-override-2", "prior_ambiguous": orig_amb,
    }
    k2, rec2 = mod._classify_state_record(
        override_expired, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub", "mac"}, queried_peer_host="vps-hub",
    )
    assert k2 == "ambiguous"
    assert rec2["attempt_id"] == "att-orig-1"
    assert rec2["agent_id"] == UUID_2
    assert rec2["reason_code"] == "paseo_permission"


def test_corrupt_state_and_corrupt_journal_fail_closed(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Corrupt .state.json fails closed (exit 1), NEVER treated as absent!
    jdir1 = state / "corrupt-st"
    jdir1.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir1, 0o700)
    (jdir1 / "2026-12-26.state.json").write_text("{corrupt json", encoding="utf-8")
    os.chmod(jdir1 / "2026-12-26.state.json", 0o600)
    ran = []
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: ran.append(argv) or _bproc(0))
    rc1 = mod.main([
        "--job", "corrupt-st", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc1 == 1 and ran == []
    assert json.loads(capsys.readouterr().out)["state_record"]["reason_code"] == "corrupt_state_file"

    # Corrupt .journal.json fails closed (exit 1), NEVER treated as absent!
    jdir2 = state / "corrupt-j"
    jdir2.mkdir(parents=True, mode=0o700)
    os.chmod(jdir2, 0o700)
    (jdir2 / "2026-12-26.journal.json").write_text("not-json", encoding="utf-8")
    os.chmod(jdir2 / "2026-12-26.journal.json", 0o600)
    rc2 = mod.main([
        "--job", "corrupt-j", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc2 == 1 and ran == []
    assert json.loads(capsys.readouterr().out)["state_record"]["reason_code"] == "corrupt_journal_file"


# --- 5. Round 5 HIGH II.2 regressions: post-rename fsync fault injection & lock-protected pruning ---


def test_post_rename_dir_fsync_error_preserves_visible_succeeded(tmp_path: Path, monkeypatch, capsys):
    """Fault-injected post-rename os.fsync(dirfd) EIO MUST preserve visible succeeded and emit durability_warning."""
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=False)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    real_fsync = os.fsync

    def failing_dir_fsync(fd):
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise OSError(errno.EIO, "simulated dir fsync I/O error")
        return real_fsync(fd)

    monkeypatch.setattr(mod.os, "fsync", failing_dir_fsync)
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else _bproc(0, b"ok"))
    rc = mod.main([
        "--job", "fsync-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "succeeded"
    assert out["durability_warning"] == "dir_fsync_failed"
    # Visible state file on disk MUST remain succeeded (NEVER overwritten with ambiguous!)
    saved = json.loads((state / "fsync-job" / "2026-12-26.state.json").read_text())
    assert saved["state"] == "succeeded"


def test_prune_old_markers_skips_locked_window_and_preserves_ambiguous_and_journal(tmp_path: Path):
    state = tmp_path / "state"
    jdir = state / "prune-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    old_ts = time.time() - 60 * 86400

    f_free = jdir / "2026-01-01.state.json"
    f_locked = jdir / "2026-01-02.state.json"
    f_amb = jdir / "2026-01-03.state.json"
    f_jour = jdir / "2026-01-04.journal.json"
    f_free.write_text(json.dumps({"state": "succeeded"}), encoding="utf-8")
    f_locked.write_text(json.dumps({"state": "succeeded"}), encoding="utf-8")
    f_amb.write_text(json.dumps({"state": "ambiguous"}), encoding="utf-8")
    f_jour.write_text(json.dumps({"unresolved": {}}), encoding="utf-8")
    for f in (f_free, f_locked, f_amb, f_jour):
        os.chmod(f, 0o600)
        os.utime(f, (old_ts, old_ts))

    # Hold .exec.2026-01-02.lock -> prune_old_markers MUST skip 2026-01-02!
    lfd = os.open(jdir / ".exec.2026-01-02.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        mod.prune_old_markers(state, "prune-job", retention_days=30)
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)

    assert not f_free.exists()
    assert f_locked.exists()
    assert f_amb.exists()
    assert f_jour.exists()


# --- 6. Reconciliation, override consistency, third-host replica, live TTL & clock skew ---


def test_peer_reconciliation_and_direct_allow_overlap_on_ambiguous(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="rec-job", raw_cmd=["do-work"], allow_exit={0})

    # 1. Lost SSH -> ambiguous locally; next run reconciles to vps-hub's succeeded (reconciled_succeeded, exit 0)
    def fake_drop(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"client_loop: send disconnect: Broken pipe")
        return _bproc(0)

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_drop)
    assert mod.main([
        "--job", "rec-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ]) == 1
    capsys.readouterr()

    def fake_reconcile(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            succ = {
                "schema_version": 1, "state": "succeeded", "job": "rec-job",
                "window_key": "2026-12-26", "command_digest": digest,
                "executor_host": "vps-hub", "exit_code": 0,
            }
            return _bproc(0, json.dumps({"state_exists": True, "state": succ, "legacy_done": None}).encode("utf-8"))
        return _empty_reader()

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_reconcile)
    rc_rec = mod.main([
        "--job", "rec-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ])
    assert rc_rec == 0 and json.loads(capsys.readouterr().out)["status"] == "reconciled_succeeded"

    # 2. Direct --allow-overlap-on-ambiguous bypasses unresolved ambiguity and succeeds on mac
    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_drop)
    assert mod.main([
        "--job", "rec-job", "--window-key", "2026-12-27",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ]) == 1
    capsys.readouterr()

    ran = []

    def fake_ov(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
        ran.append(argv)
        return _bproc(0, b"ok")

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_ov)
    rc_ov = mod.main([
        "--job", "rec-job", "--window-key", "2026-12-27", "--allow-overlap-on-ambiguous",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "do-work",
    ])
    assert rc_ov == 0 and len(ran) == 1
    assert json.loads(capsys.readouterr().out)["executor_host"] == "mac"


def test_third_host_replica_accepted_and_excluded_executor_rejected(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="rep-job", raw_cmd=["true"], allow_exit={0})
    valid_replica = {
        "schema_version": 1, "state": "succeeded", "job": "rep-job", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "vps-hub", "replicated_from": "vps-hub", "exit_code": 0,
    }
    ran = []

    def fake_rep(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "bigmac":
            return _bproc(0, json.dumps({"state_exists": True, "state": valid_replica, "legacy_done": None}).encode("utf-8"))
        if _is_reader_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        ran.append(argv)
        return _bproc(0)

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_rep)
    rc = mod.main([
        "--job", "rep-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "true",
    ])
    assert rc == 0 and ran == []
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "already_succeeded_peer" and out["executor_host"] == "vps-hub" and out["replicated_from"] == "bigmac"

    # Excluded executor "dann" rejected as corrupt_state
    k_bad, _ = mod._classify_state_record(
        {**valid_replica, "executor_host": "dann"}, job="rep-job", window_key="2026-12-26",
        command_digest=digest, now_ts=time.time(),
        valid_non_excluded_hosts={"mac", "bigmac", "vps-hub"}, queried_peer_host="bigmac",
    )
    assert k_bad == "corrupt_state"


def test_live_running_ttl_clock_skew_bounded_timestamps_and_missing_exit_code():
    now = time.time()
    digest = "a" * 64
    # Live running bounded by attempt's own ttl_s
    valid_run = {
        "schema_version": 1, "state": "running", "job": "j", "window_key": "2026-12-26",
        "command_digest": digest, "attempt_id": "a1", "executor_host": "vps-hub",
        "started_epoch": now - 200.0, "ttl_s": 600.0, "expires_epoch": now + 400.0,
    }
    k, _ = mod._classify_state_record(
        valid_run, job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub"}, queried_peer_host="vps-hub",
    )
    assert k == "running"

    # Future clock skew > 60s -> corrupt_state
    k_skew, _ = mod._classify_state_record(
        {**valid_run, "started_epoch": now + 120.0, "expires_epoch": now + 720.0},
        job="j", window_key="2026-12-26", command_digest=digest,
        now_ts=now, valid_non_excluded_hosts={"vps-hub"}, queried_peer_host="vps-hub",
    )
    assert k_skew == "corrupt_state"

    # Out-of-range finite timestamp (e.g. 1e20) rejected cleanly WITHOUT raising OverflowError/ValueError!
    assert mod._validate_and_sanitize_state_record({**valid_run, "started_epoch": 1e20, "expires_epoch": 1e20}) is None
    assert mod._validate_and_sanitize_state_record({**valid_run, "started_epoch": -50.0}) is None

    # Missing or invalid exit_code on succeeded record rejected (never defaults to 0!)
    no_ec = {
        "schema_version": 1, "state": "succeeded", "job": "j", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "vps-hub",
    }
    assert mod._validate_and_sanitize_state_record(no_ec) is None
    assert mod._validate_and_sanitize_state_record({**no_ec, "exit_code": True}) is None
    assert mod._validate_and_sanitize_state_record({**no_ec, "exit_code": 0}) is not None


# --- 7. Round 5 MEDIUM II.3 regressions: daily-only legacy, never reconciles journal, peer conflict scan, bound writer ack ---


def test_daily_only_legacy_done_and_never_reconciles_journal(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="leg-job", raw_cmd=["true"], allow_exit={0})

    # 1. Non-daily window (hourly) NEVER consults legacy .done.json!
    jdir = state / "leg-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    hr_leg = {"schema_version": 1, "status": "succeeded", "job": "leg-job", "window_key": "2026-12-26T01-0500", "host": "vps-hub", "exit_code": 0}
    (jdir / "2026-12-26T01-0500.done.json").write_text(json.dumps(hr_leg), encoding="utf-8")
    os.chmod(jdir / "2026-12-26T01-0500.done.json", 0o600)
    kh, rh = mod.read_local_state(
        state, "leg-job", "2026-12-26T01-0500", command_digest=digest, now_ts=time.time(),
        valid_non_excluded_hosts={"mac", "vps-hub"},
    )
    assert kh is None and rh is None

    # 2. Daily legacy .done.json NEVER reconciles/clears an unresolved journal!
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mod._journal_add_attempt(
            dfd, attempt_id="att-unres-1", job="leg-job", window_key="2026-12-26",
            command_digest=digest, initiator_host="mac", target_host="vps-hub",
            started_ts=time.time() - 30.0, valid_non_excluded_hosts={"mac", "vps-hub"},
        )
    finally:
        os.close(dfd)

    daily_leg = {"schema_version": 1, "status": "succeeded", "job": "leg-job", "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0}
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: (
        _bproc(0, json.dumps({"state_exists": False, "state": None, "legacy_done": daily_leg}).encode("utf-8"))
        if _is_reader_cmd(argv) else _bproc(0)
    ))
    rc = mod.main([
        "--job", "leg-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json", "--", "true",
    ])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
    assert (jdir / "2026-12-26.journal.json").exists()


def test_full_peer_conflict_scan_and_bound_writer_ack_and_legacy_respect(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=True, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = mod.compute_command_digest(mode="exec", job="scan-job", raw_cmd=["true"], allow_exit={0})

    bigmac_succ = {
        "schema_version": 1, "state": "succeeded", "job": "scan-job",
        "window_key": "2026-12-26", "command_digest": digest, "executor_host": "bigmac", "exit_code": 0,
    }
    vps_conflict = {
        "schema_version": 1, "state": "succeeded", "job": "scan-job",
        "window_key": "2026-12-26", "command_digest": "f" * 64, "executor_host": "vps-hub", "exit_code": 0,
    }

    def fake_scan(argv, **kwargs):
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "bigmac":
            return _bproc(0, json.dumps({"state_exists": True, "state": bigmac_succ, "legacy_done": None}).encode("utf-8"))
        if _is_reader_cmd(argv) and _ssh_target_alias(argv) == "vps-hub":
            return _bproc(0, json.dumps({"state_exists": True, "state": vps_conflict, "legacy_done": None}).encode("utf-8"))
        return _empty_reader()

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_scan)
    rc = mod.main([
        "--job", "scan-job", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--json", "--", "true",
    ])
    assert rc == 2 and json.loads(capsys.readouterr().out)["status"] == "config_conflict"

    # Real remote writer: bound ack (attempt_id + command_digest) & respects existing daily legacy .done.json!
    rstate = tmp_path / "rep_ack_state"
    jdir = rstate / "ack-job"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(rstate, 0o700)
    os.chmod(jdir, 0o700)
    (jdir / "2026-12-26.done.json").write_text(json.dumps({
        "schema_version": 1, "status": "succeeded", "job": "ack-job",
        "window_key": "2026-12-26", "host": "vps-hub", "exit_code": 0,
    }), encoding="utf-8")
    os.chmod(jdir / "2026-12-26.done.json", 0o600)

    rec = {
        "schema_version": 1, "state": "succeeded", "job": "ack-job", "window_key": "2026-12-26",
        "command_digest": digest, "executor_host": "mac", "host": "mac", "exit_code": 0, "attempt_id": "att-w1",
    }
    s = mod._build_remote_writer_script(
        str(rstate), "ack-job", "2026-12-26", digest, "att-w1", {"mac", "vps-hub"}, json.dumps(rec).encode("utf-8"),
    )
    p = subprocess.run(["sh", "-c", mod._remote_python_cmd(s)], capture_output=True, timeout=10, check=False)
    assert p.returncode == 0
    ack_st, _ = mod._parse_writer_ack(p.stdout, expected_attempt_id="att-w1", expected_command_digest=digest)
    assert ack_st == "already_succeeded"
    # Mismatched attempt_id or digest rejected!
    assert mod._parse_writer_ack(p.stdout, expected_attempt_id="att-WRONG", expected_command_digest=digest) == (None, None)
    assert mod._parse_writer_ack(p.stdout, expected_attempt_id="att-w1", expected_command_digest="0" * 64) == (None, None)


# --- 8. Round 5 MEDIUM II.4 regressions: negative-outcome frame checks, journal preservation, signal never matches allow-exit ---


def test_negative_outcome_frame_consistency_journal_retention_and_signal_allow_exit(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    digest = "a" * 64

    base_frame = {
        "version": 1, "attempt_id": "att-1", "status": "executed",
        "child_rc": 1, "timed_out": False, "terminated": True,
        "done_written": False, "ambiguous": False, "reason_code": "exit_nonzero",
        "agent_id": None, "agent_status": None, "diag_preview": "",
    }
    # terminated=False, timed_out=False, ambiguous=False MUST be rejected!
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({**base_frame, "terminated": False}), expected_attempt_id="att-1"
    ) is None
    # agent_status="permission" with ambiguous=False MUST be rejected!
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({**base_frame, "agent_status": "permission", "reason_code": "paseo_permission"}),
        expected_attempt_id="att-1",
    ) is None
    # config_conflict with non-hex or matching digest MUST be rejected!
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({"version": 1, "attempt_id": "att-1", "status": "config_conflict", "state_record": {"found_digest": "not-hex"}}),
        expected_attempt_id="att-1", command_digest=digest,
    ) is None
    assert mod._parse_and_validate_wrapper_sentinel(
        _make_wrapper_sentinel({"version": 1, "attempt_id": "att-1", "status": "config_conflict", "state_record": {"found_digest": digest}}),
        expected_attempt_id="att-1", command_digest=digest,
    ) is None

    # End-to-end: rejected frame (terminated=False, ambiguous=False) AND nonzero outer SSH with valid frame
    # BOTH fail closed AND retain the unresolved journal entry!
    for wkey, bad_kind in (("2026-12-26", "unterminated_false_amb"), ("2026-12-27", "nonzero_ssh_with_frame")):
        def fake_bad(argv, _bk=bad_kind, **kwargs):
            if _is_reader_cmd(argv):
                return _empty_reader()
            if _is_wrapper_cmd(argv):
                cfg = _extract_embedded_cfg(argv)
                if _bk == "unterminated_false_amb":
                    return _bproc(0, _make_wrapper_sentinel({**base_frame, "attempt_id": cfg["attempt_id"], "terminated": False}))
                good = {**base_frame, "attempt_id": cfg["attempt_id"], "child_rc": 0, "done_written": True, "reason_code": "ok"}
                return _bproc(1, _make_wrapper_sentinel(good), b"ssh dropped")
            return _bproc(0)

        monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bad)
        rc = mod.main([
            "--job", "neg-frame", "--window-key", wkey,
            "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
            "--state-dir", str(state), "--no-notify", "--json", "--", "run-it",
        ])
        assert rc == 1
        assert json.loads(capsys.readouterr().out)["status"] == "ambiguous_fail_closed"
        assert (state / "neg-frame" / f"{wkey}.journal.json").exists()

    # POSIX signal-killed exit (-15 -> 143) NEVER matches --allow-exit even when 143 is in allow_exit!
    sig_res = mod._evaluate_execution_result(
        host="mac", attempt_id="att-s", mode="exec", allow_exit={0, 143},
        started_at=mod._utc_now_iso(), rc=-15, stdout_bytes=b"", stderr_bytes=b"",
        timed_out=False, terminated=True, signaled=True,
    )
    assert sig_res["ok"] is False and sig_res["rc"] == 143 and sig_res["reason_code"] == "signaled_exit"


def test_200kib_remote_output_and_real_signal_in_wrapper(tmp_path: Path):
    rstate = tmp_path / "rstate"
    digest = mod.compute_command_digest(mode="exec", job="bigout-job", raw_cmd=["big"], allow_exit={0})
    base_cfg = {
        "state_dir": str(rstate), "job": "bigout-job", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": digest, "initiator_host": "mac", "target_host": "vps-hub",
        "mode": "exec", "allow_exit": [0, 143], "allow_overlap_on_ambiguous": False,
        "valid_non_excluded_hosts": ["mac", "vps-hub"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    # 1. Real 210 KiB stdout + 50 KiB stderr through real outer 256 KiB capture
    cfg_big = {**base_cfg, "attempt_id": "att-big", "argv": [sys.executable, "-c", "import sys; sys.stdout.write('A'*215040); sys.stderr.write('B'*51200)"]}
    p_big = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg_big)], timeout_s=15)
    assert p_big["rc"] == 0 and len(p_big["stdout_bytes"]) < mod.MAX_SENTINEL_BYTES
    s_big = mod._parse_and_validate_wrapper_sentinel(p_big["stdout_bytes"], expected_attempt_id="att-big")
    assert s_big is not None and s_big["done_written"] is True and s_big["reason_code"] == "ok"

    # 2. Real SIGTERM child with 143 in allow_exit MUST STILL NOT succeed (signaled_exit)!
    cfg_sig = {**base_cfg, "window_key": "2026-12-27", "state_name": "2026-12-27.state.json", "lock_name": ".exec.2026-12-27.lock", "attempt_id": "att-sig", "argv": [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"]}
    p_sig = mod._run_subprocess_bounded([sys.executable, "-c", mod._build_remote_exec_wrapper_script(cfg_sig)], timeout_s=10)
    s_sig = mod._parse_and_validate_wrapper_sentinel(p_sig["stdout_bytes"], expected_attempt_id="att-sig")
    assert s_sig is not None and s_sig["child_rc"] == 143 and s_sig["signaled"] is True and s_sig["reason_code"] == "signaled_exit" and s_sig["done_written"] is False


# --- 9. Round 5 MEDIUM II.5 + behavioral Paseo tests: target hold inside .exec lock, no prod env override, quota ignored on success ---


def test_physical_target_hold_revalidated_inside_exec_lock_and_no_env_override(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    target_fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True, name="target_fleet.toml")
    rstate = tmp_path / "rstate"
    marker_file = tmp_path / "should_not_exist"
    digest = mod.compute_command_digest(
        mode="paseo-agent", job="hold-job", provider="claude/sonnet", paseo_mode="auto", prompt="hi", allow_exit={0}
    )
    base_cfg = {
        "state_dir": str(rstate), "job": "hold-job", "window_key": "2026-12-26", "is_daily": True,
        "command_digest": digest, "initiator_host": "mac", "mode": "paseo-agent",
        "allow_exit": [0], "allow_overlap_on_ambiguous": False,
        "valid_non_excluded_hosts": ["bigmac", "mac", "vps-hub"],
        "argv": [sys.executable, "-c", f"open({str(marker_file)!r}, 'w').write('ran')"],
        "exec_path_list": ["/usr/bin", "/bin"], "timeout_s": 10, "grace_s": 2.0,
        "claim_ttl_s": 120.0, "max_capture_bytes": mod.MAX_CAPTURE_BYTES,
        "max_marker_bytes": mod.MAX_MARKER_BYTES,
        "state_name": "2026-12-26.state.json", "legacy_done_name": "2026-12-26.done.json",
        "lock_name": ".exec.2026-12-26.lock",
    }
    env = dict(os.environ)
    env["ADE_FLEET_LOCAL_HOST"] = "bigmac"

    # Wrong physical host (initiator asked for vps-hub, landed on bigmac) -> target_host_mismatch
    s_mis = mod._build_remote_exec_wrapper_script({**base_cfg, "attempt_id": "att-m", "target_host": "vps-hub"}, _target_policy_path=str(target_fleet))
    p1 = mod._run_subprocess_bounded([sys.executable, "-c", s_mis], env=env, timeout_s=10)
    r1 = mod._parse_and_validate_wrapper_sentinel(p1["stdout_bytes"], expected_attempt_id="att-m")
    assert r1 is not None and r1["reason_code"] == "target_host_mismatch" and not marker_file.exists()

    # Right host name (bigmac) but held -> target_zero_agent_hold
    s_hold = mod._build_remote_exec_wrapper_script({**base_cfg, "attempt_id": "att-h", "target_host": "bigmac"}, _target_policy_path=str(target_fleet))
    p2 = mod._run_subprocess_bounded([sys.executable, "-c", s_hold], env=env, timeout_s=10)
    r2 = mod._parse_and_validate_wrapper_sentinel(p2["stdout_bytes"], expected_attempt_id="att-h")
    assert r2 is not None and r2["reason_code"] == "target_zero_agent_hold" and not marker_file.exists()

    # Production ADE_FLEET_TARGET_OVERLAY env var is IGNORED (fixed ~/.config/djbclark-ade/fleet.toml via seam)
    monkeypatch.setenv("ADE_FLEET_TARGET_OVERLAY", str(target_fleet))
    assert mod._target_policy_overlay_path() == Path.home() / ".config/djbclark-ade/fleet.toml"

    # Local hold revalidated inside .exec lock: if lock is held, returns claimed_busy BEFORE hold check runs
    jdir = state / "lock-order"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(state, 0o700)
    os.chmod(jdir, 0o700)
    hold_checked = []
    monkeypatch.setattr(mod, "_check_local_target_zero_agent_hold", lambda h: hold_checked.append(h) or "target_zero_agent_hold")
    lfd = os.open(jdir / ".exec.2026-12-26.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        res = mod.execute_on_host(
            "mac", {"name": "mac", "eligible_workers": True}, "mac", ["paseo"],
            job="lock-order", window_key="2026-12-26", command_digest=digest,
            mode="paseo-agent", allow_exit={0}, timeout_s=10, ssh_timeout_s=5,
            state_dir=state, remote_state_template="__HOME__/x",
            valid_non_excluded_hosts={"mac"},
        )
        assert res["short_circuit"] == "claimed_busy"
        assert hold_checked == []  # Proves hold check happens INSIDE .exec lock!
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)


def test_paseo_behavioral_quota_ignored_on_completed_preserves_id_on_permission_and_rejects_bad_uuid(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")
    monkeypatch.setattr(mod, "_target_policy_overlay_path", lambda: fleet)

    # 1. Quota text inside completed exit 0 with valid UUID is IGNORED -> SUCCEEDS!
    seen_argv = []

    def fake_ok(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            cfg = _extract_embedded_cfg(argv)
            return _bproc(0, _make_wrapper_sentinel({
                "version": 1, "attempt_id": cfg["attempt_id"], "status": "executed",
                "child_rc": 0, "timed_out": False, "terminated": True,
                "done_written": False, "ambiguous": False, "reason_code": "quota_error",
                "agent_id": UUID_1, "agent_status": "error", "diag_preview": "",
            }))
        if _is_writer_cmd(argv):
            return _bproc(0, _make_bound_writer_ack(argv, "ok"), b"")
        seen_argv.append(argv)
        return _bproc(0, json.dumps({"agentId": UUID_2, "status": "completed", "title": "insufficient_quota discussion"}).encode("utf-8"))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_ok)
    rc = mod.main([
        "--job", "ag-ok", "--mode", "paseo-agent", "--provider", "claude/sonnet",
        "--paseo-mode", "auto", "--repo", "my-repo", "--prompt=--dash prompt",
        "--window-key", "2026-12-26", "--fleet-overlay", str(fleet),
        "--beacons-file", str(bf), "--local-beacon", str(lb), "--state-dir", str(state), "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["agent_id"] == UUID_2 and out["attempts"][0]["reason_code"] == "quota_error"
    assert "--json" in seen_argv[0] and "ade.repo=my-repo" in seen_argv[0] and seen_argv[0][seen_argv[0].index("--") + 1] == "--dash prompt"

    # 2. Permission status preserves valid UUID agent_id in durable ambiguous state
    def fake_perm(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        return _bproc(0, json.dumps({"agentId": UUID_1, "status": "permission"}).encode("utf-8"))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_perm)
    rc_p = mod.main([
        "--job", "ag-perm", "--mode", "paseo-agent", "--provider", "claude/sonnet",
        "--paseo-mode", "auto", "--prompt", "hi", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json",
    ])
    assert rc_p == 1
    out_p = json.loads(capsys.readouterr().out)
    assert out_p["state_record"]["agent_id"] == UUID_1 and out_p["state_record"]["reason_code"] == "paseo_permission"

    # 3. Missing/invalid UUID on completed fails closed (paseo_missing_agent_id)
    def fake_bad_uuid(argv, **kwargs):
        if _is_reader_cmd(argv):
            return _empty_reader()
        if _is_wrapper_cmd(argv):
            return _bproc(255, b"", b"ssh: connect to host vps-hub port 22: Connection refused")
        return _bproc(0, json.dumps({"agentId": "not-a-uuid", "status": "completed"}).encode("utf-8"))

    monkeypatch.setattr(mod, "_run_subprocess_bounded", fake_bad_uuid)
    rc_u = mod.main([
        "--job", "ag-uuid", "--mode", "paseo-agent", "--provider", "claude/sonnet",
        "--paseo-mode", "auto", "--prompt", "hi", "--window-key", "2026-12-26",
        "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb),
        "--state-dir", str(state), "--no-notify", "--json",
    ])
    assert rc_u == 1 and json.loads(capsys.readouterr().out)["attempts"][1]["reason_code"] == "paseo_missing_agent_id"


# --- 10. Real remote reader (spaces/apostrophes, oversized, symlinks), enrollment, path/alias/SSH/sanitization/pgid/locks ---


def test_real_remote_reader_spaces_apostrophes_oversized_and_unsafe_files(tmp_path: Path):
    rstate = tmp_path / "dir with space's"
    jdir = rstate / "job1"
    jdir.mkdir(parents=True, mode=0o700)
    os.chmod(rstate, 0o700)
    os.chmod(jdir, 0o700)
    st_obj = {"schema_version": 1, "state": "succeeded", "job": "job1", "window_key": "2026-12-26"}
    st_file = jdir / "2026-12-26.state.json"
    st_file.write_text(json.dumps(st_obj), encoding="utf-8")
    os.chmod(st_file, 0o600)

    script = mod._build_remote_reader_script(str(rstate), "job1", "2026-12-26")
    p1 = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    assert p1.returncode == 0 and json.loads(p1.stdout)["state"] == st_obj

    # Oversized (> 64 KiB) returns state_exists=True, state=None (fail-closed corrupt_state!)
    st_file.write_text("{" + " " * (mod.MAX_MARKER_BYTES + 100) + "}", encoding="utf-8")
    p2 = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    res2 = json.loads(p2.stdout)
    assert p2.returncode == 0 and res2["state_exists"] is True and res2["state"] is None

    # World-writable file rejected
    st_file.write_text(json.dumps(st_obj), encoding="utf-8")
    os.chmod(st_file, 0o666)
    p3 = subprocess.run(["sh", "-c", mod._remote_python_cmd(script)], capture_output=True, text=True, timeout=10, check=False)
    assert p3.returncode == 0 and json.loads(p3.stdout)["state"] is None


def test_enrollment_trust_checks_and_overlay_hardening(tmp_path: Path, monkeypatch):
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

    # Effective SSH destination uniqueness + bad bool + symlink overlay
    coll = tmp_path / "coll.toml"
    coll.write_text('[fleet]\n[[fleet.host]]\nname = "mac"\neligible_workers = true\n[[fleet.host]]\nname = "other"\nssh_alias = "mac"\n', encoding="utf-8")
    os.chmod(coll, 0o600)
    with pytest.raises(ValueError, match="duplicate effective SSH destination"):
        mod.load_fleet_overlay(coll)
    sym = tmp_path / "sym.toml"
    sym.symlink_to(coll)
    with pytest.raises(ValueError, match="symlink"):
        mod.load_fleet_overlay(sym)


def test_raw_paths_anchored_ssh_rc127_timeout_bounds_sanitization_pgid_locks_and_dst(tmp_path: Path, monkeypatch, capsys):
    state = _setup_home(tmp_path, monkeypatch)
    fleet = _write_fleet(tmp_path, bigmac=False, mac=True, vps=True)
    bf, lb = _write_beacons(tmp_path, {})
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "mac")

    # Raw remote path checks + bounded timeout > 86340
    for bad in ("/", "///", "//var/state", "/var/./state", "/var/../state", "__HOME__", "rel/path", "/var/a\x07b"):
        with pytest.raises(ValueError):
            mod._resolve_remote_state_template(tmp_path / "outside", bad)
    assert mod.main(["--job", "t", "--timeout", "86341", "--fleet-overlay", str(fleet), "--state-dir", str(state), "--dry-run", "--", "true"]) == 2
    capsys.readouterr()

    # Anchored SSH preconnect + rc 127 ambiguous + control-char PATH stripping
    assert mod._is_ssh_preconnect_error("ssh: connect to host vps-hub port 22: Connection refused\n", b"") is True
    assert mod._is_ssh_preconnect_error("proxy: Connection refused\n", b"") is False
    assert mod._merge_exec_path("/bad\x7f/bin:/bad\x07/bin:.:/good/shim", "/usr/bin") == "/good/shim:/usr/bin"

    orig_run = mod._run_subprocess_bounded
    monkeypatch.setattr(mod, "_run_subprocess_bounded", lambda argv, **kw: _empty_reader() if _is_reader_cmd(argv) else _bproc(127, b"", b"sh: python3: not found"))
    assert mod.main(["--job", "rc127", "--window-key", "2026-12-26", "--fleet-overlay", str(fleet), "--beacons-file", str(bf), "--local-beacon", str(lb), "--state-dir", str(state), "--no-notify", "--json", "--", "true"]) == 1
    assert json.loads(capsys.readouterr().out)["attempts"][0]["reason_code"] == "ssh_transport_ambiguous"
    monkeypatch.setattr(mod, "_run_subprocess_bounded", orig_run)

    # Unhashable peer record fields never raise TypeError
    clean = mod._validate_and_sanitize_state_record({
        "schema_version": 1, "state": "succeeded", "job": "j", "window_key": "2026-12-26",
        "command_digest": "a" * 64, "executor_host": "vps-hub", "exit_code": 0,
        "started_at": "NOT-ISO", "agent_status": ["unhashable"],
        "attempts": [{"host": "vps-hub", "reason_code": {"bad": 1}, "agent_status": ["bad"]}],
    })
    assert clean is not None and "started_at" not in clean and clean["attempts"][0]["reason_code"] == "remote_wrapper_error"

    # Local pgid grandchild kill
    pid_file = tmp_path / "gc.pid"
    res = mod._run_subprocess_bounded(
        [
            sys.executable, "-c",
            f"import subprocess, sys, time; "
            f"p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
            f"f=open({str(pid_file)!r},'w'); f.write(str(p.pid)); f.flush(); f.close(); "
            f"time.sleep(60)",
        ],
        timeout_s=0.8,
        grace_s=0.5,
    )
    assert res["timed_out"] is True and res["terminated"] is True
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text().strip()), 0)

    # Hardlinked lock rejected before fchmod + intermediate symlink rejected + DST hourly keys
    jdir = tmp_path / "lk"
    jdir.mkdir(mode=0o700)
    os.chmod(jdir, 0o700)
    lf = jdir / ".exec.2026-12-26.lock"
    lf.write_text("", encoding="utf-8")
    os.chmod(lf, 0o644)
    os.link(lf, jdir / "copy")
    dfd = os.open(jdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with pytest.raises(PermissionError, match="hardlink"):
            mod._open_and_verify_lock_fd(dfd, ".exec.2026-12-26.lock")
        assert stat.S_IMODE(lf.stat().st_mode) == 0o644
    finally:
        os.close(dfd)

    sym_p = tmp_path / "sym_p"
    sym_p.symlink_to(jdir)
    with pytest.raises(PermissionError, match="symlink"):
        mod._open_trusted_dir_chain(sym_p / "sub" / "job", create=True)

    tz = ZoneInfo("America/New_York")
    assert mod.compute_window_key("hourly", "America/New_York", now_ts=datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=0).timestamp()) == "2026-11-01T01-0400"
    assert mod.compute_window_key("hourly", "America/New_York", now_ts=datetime(2026, 11, 1, 1, 30, tzinfo=tz, fold=1).timestamp()) == "2026-11-01T01-0500"
