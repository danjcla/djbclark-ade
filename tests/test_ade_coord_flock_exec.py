"""Disposable local tests of the daemon lock wrapper, without a live daemon."""
import os
import select
import stat
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "bin/ade_coord_flock_exec.py"


def command(state, program):
    return [sys.executable, str(SCRIPT), "--state-dir", str(state), "--", sys.executable, "-c", program]


def test_flock_survives_exec_and_releases_on_exit(tmp_path):
    state = tmp_path / "state"
    cmd = command(state, "print('ready', flush=True); input()")
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as first:
        try:
            assert select.select([first.stdout], [], [], 5)[0]
            assert first.stdout.readline().strip() == "ready"
            lock = state / "daemon.lock"
            assert lock.read_text().strip() == str(first.pid)
            assert stat.S_IMODE(lock.stat().st_mode) == 0o600
            assert stat.S_IMODE(state.stat().st_mode) == 0o700
            other = subprocess.run(command(state, "raise SystemExit(19)"), timeout=5, check=False)
            assert other.returncode == 75
        finally:
            if first.poll() is None:
                first.stdin.write("\n")
                first.stdin.flush()
            first.wait(timeout=5)
    assert subprocess.run(command(state, "pass"), timeout=5, check=False).returncode == 0


def test_invalid_option_does_not_echo_argument(tmp_path):
    r = subprocess.run([sys.executable, str(SCRIPT), "--ordinary-sample"], capture_output=True,
                       text=True, timeout=5, check=False)
    assert r.returncode == 2
    assert r.stderr == "ade_coord_flock_exec: invalid arguments\n"


def test_failed_exec_is_fixed_diagnostic(tmp_path):
    state = tmp_path / "state"
    absent = tmp_path / "ordinary-missing-command"
    r = subprocess.run([sys.executable, str(SCRIPT), "--state-dir", str(state), "--", os.fspath(absent)],
                       capture_output=True, text=True, timeout=5, check=False)
    assert r.returncode == 1
    assert r.stderr == "ade_coord_flock_exec: exec failed\n"
    assert subprocess.run(command(state, "pass"), timeout=5, check=False).returncode == 0


def test_rejects_nonregular_lock_without_running_target(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "daemon.lock").mkdir()
    r = subprocess.run(command(state, "raise SystemExit(19)"), capture_output=True,
                       text=True, timeout=5, check=False)
    assert r.returncode == 2
    assert r.stderr == "ade_coord_flock_exec: lockfile untrusted\n"
