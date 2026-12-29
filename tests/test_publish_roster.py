"""Unit tests for .github/scripts/publish-roster.py hardening."""
from __future__ import annotations

import fcntl
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parent.parent
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

import ade_diag_redact

SCRIPT = REPO / ".github" / "scripts" / "publish-roster.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("publish_roster_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


pr = _load_module()
RED = ade_diag_redact.REDACTED


def _make_minimal_repo(root: Path, *, roster_script_text: str | None = None) -> Path:
    (root / "bin").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "alpha").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "alpha" / "SKILL.md").write_text(
        "---\nname: alpha\ndescription: Alpha skill.\n---\n",
        encoding="utf-8",
    )
    script = root / "bin" / "ade-roster"
    if roster_script_text is None:
        script.write_text((REPO / "bin" / "ade-roster").read_text(encoding="utf-8"), encoding="utf-8")
    else:
        script.write_text(roster_script_text, encoding="utf-8")
    script.chmod(0o755)
    return root


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.strip()


def _init_git_with_remote(tmp_path: Path, *, roster_script_text: str | None = None) -> tuple[Path, Path]:
    root = _make_minimal_repo(tmp_path / "repo", roster_script_text=roster_script_text)
    remote = tmp_path / "remote.git"
    remote.mkdir()
    _git(remote, "init", "--bare")
    _git(root, "init", "-b", "master")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "initial")
    _git(root, "remote", "add", "origin", str(remote))
    return root, remote


def test_validate_oid():
    sha1 = "a" * 40
    sha256 = "0123456789abcdef" * 4
    assert pr._validate_oid(sha1, "HEAD") == sha1
    assert pr._validate_oid(sha256, "blob") == sha256
    for bad in ("", "a" * 39, "a" * 41, "A" * 40, "g" * 40, sha1 + "\n", f" {sha1}"):
        with pytest.raises(pr.PublishError):
            pr._validate_oid(bad, "test")


def test_validate_root_rejects_bad_paths_and_symlinks(tmp_path: Path):
    for bad in (
        "",
        "bad\x00path",
        "bad\npath",
        "bad\x1bpath",
        "bad\x7fpath",
        "bad\x85path",
        "bad\ud800path",
        "bad\u202epath",
        "bad\u200bpath",
        "bad\u2028path",
        "bad\u2029path",
        "a" * (pr.MAX_PATH_LEN + 1),
        "\u4e2d" * 1500,  # 1500 chars <= 4096, 4500 UTF-8 bytes > 4096
    ):
        with pytest.raises(pr.PublishError):
            pr._validate_root(bad)
    assert pr.main(["--root", ""]) == 1

    missing = tmp_path / "missing"
    with pytest.raises(pr.PublishError):
        pr._validate_root(missing)

    regular = tmp_path / "file"
    regular.write_text("x", encoding="utf-8")
    with pytest.raises(pr.PublishError):
        pr._validate_root(regular)

    sym_root = tmp_path / "sym_bin"
    real_bin = tmp_path / "real_bin"
    real_bin.mkdir()
    (sym_root / "skills").mkdir(parents=True)
    os.symlink(real_bin, sym_root / "bin")
    with pytest.raises(pr.PublishError):
        pr._validate_root(sym_root)

    sym_skills = tmp_path / "sym_skills"
    real_skills = tmp_path / "real_skills"
    real_skills.mkdir()
    (sym_skills / "bin").mkdir(parents=True)
    os.symlink(real_skills, sym_skills / "skills")
    with pytest.raises(pr.PublishError):
        pr._validate_root(sym_skills)


def test_open_and_read_regular_guards(tmp_path: Path):
    reg = tmp_path / "regular.txt"
    reg.write_bytes(b"hello")
    assert pr._open_and_read_regular(reg, max_bytes=10, label="reg") == b"hello"

    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(reg, max_bytes=4, label="reg")

    sym = tmp_path / "link.txt"
    os.symlink(reg, sym)
    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(sym, max_bytes=10, label="sym")

    d = tmp_path / "subdir"
    d.mkdir()
    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(d, max_bytes=10, label="dir")

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(pr.PublishError):
        pr._open_and_read_regular(fifo, max_bytes=10, label="fifo")


def test_publish_rejects_bad_roster_script(tmp_path: Path):
    root = _make_minimal_repo(tmp_path / "repo")
    target = root / "bin" / "ade-roster"
    other = tmp_path / "other.py"
    other.write_text("# other\n", encoding="utf-8")
    target.unlink()
    os.symlink(other, target)
    with pytest.raises(pr.PublishError):
        pr.publish(root)

    target.unlink()
    target.write_bytes(b"")
    with pytest.raises(pr.PublishError):
        pr.publish(root)

    target.write_bytes(b"print(1)\x00bad")
    with pytest.raises(pr.PublishError):
        pr.publish(root)

    target.write_bytes(b"x" * (pr.MAX_SCRIPT_BYTES + 1))
    with pytest.raises(pr.PublishError):
        pr.publish(root)


def test_env_and_home_validation():
    base = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp/user",
        "GIT_DIR": "/evil",
        "GIT_WORK_TREE": "/evil",
        "GIT_INDEX_FILE": "/evil",
        "LD_PRELOAD": "/evil.so",
        "PYTHONPATH": "/evil_py",
        "PYTHONSTARTUP": "/evil_start.py",
    }
    git_env = pr._build_git_env(base)
    assert git_env["GIT_TERMINAL_PROMPT"] == "0"
    assert git_env["GIT_AUTHOR_NAME"] == "github-actions[bot]"
    assert git_env["GIT_COMMITTER_NAME"] == "github-actions[bot]"
    for stripped in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "LD_PRELOAD"):
        assert stripped not in git_env

    roster_env = pr._build_roster_env(base)
    for stripped in base.keys() - {"PATH", "HOME"}:
        assert stripped not in roster_env

    for ok_home in ("", "/tmp/clean"):
        assert pr._build_git_env({"HOME": ok_home})["HOME"] == ok_home
    assert "HOME" not in pr._build_git_env({})

    for bad_home in (
        "a" * (pr.MAX_HOME_LEN + 1),
        "\u4e2d" * 1500,  # 1500 chars <= 4096, 4500 UTF-8 bytes > 4096
        "/tmp/bad\x00x",
        "/tmp/bad\nx",
        "/tmp/bad\x1bx",
        "/tmp/bad\x7fx",
        "/tmp/bad\ud800x",
        "/tmp/bad\u202ex",
        "/tmp/bad\u2028x",
        "/tmp/bad\u2029x",
    ):
        with pytest.raises(pr.PublishError):
            pr._build_git_env({"HOME": bad_home})
        with pytest.raises(pr.PublishError):
            pr._build_roster_env({"HOME": bad_home})


def test_run_subprocess_normal_stdin_and_replace():
    rc, out, err = pr._run_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok:' + b'\\xff' + b'!')"],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=10.0,
        input_bytes=None,
        label="test-replace",
    )
    assert rc == 0
    assert out == "ok:\ufffd!"
    assert err == ""

    payload = b"x" * 150_000
    rc, out, err = pr._run_subprocess(
        [sys.executable, "-c", "import sys; d = sys.stdin.buffer.read(); print(len(d))"],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=10.0,
        input_bytes=payload,
        max_input_bytes=200_000,
        label="test-stdin",
    )
    assert rc == 0
    assert out.strip() == str(len(payload))
    assert err == ""

    rc, out, err = pr._run_subprocess(
        [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=10.0,
        input_bytes=b"ignored" * 20_000,
        max_input_bytes=200_000,
        label="test-broken-pipe",
    )
    assert rc == 3
    assert out == ""
    assert err == "boom"


def test_run_subprocess_bounds_and_invalid_timeout():
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for bad in (0.0, -1.0, float("nan"), float("inf"), True, False):
        with pytest.raises(pr.PublishError):
            pr._run_subprocess([sys.executable, "-c", "pass"], env=env, timeout=bad, label="bad-to")

    with pytest.raises(pr.PublishError):
        pr._run_subprocess(
            [sys.executable, "-c", "pass"],
            env=env,
            timeout=5.0,
            input_bytes=b"12345",
            max_input_bytes=4,
            label="big-in",
        )

    with pytest.raises(pr.PublishError):
        pr._run_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 5000)"],
            env=env,
            timeout=5.0,
            max_stdout_bytes=100,
            label="big-out",
        )

    leaked = "oversized-stderr-fixture-words"
    with pytest.raises(pr.PublishError, match=r"big-err stderr exceeded maximum size \(100 bytes\)") as exc_info:
        pr._run_subprocess(
            [sys.executable, "-c", f"import sys; sys.stderr.write({leaked!r} + 'x' * 5000)"],
            env=env,
            timeout=5.0,
            max_stderr_bytes=100,
            label="big-err",
        )
    assert leaked not in str(exc_info.value)


def test_run_subprocess_timeout_kills_process_group(tmp_path: Path):
    pid_file = tmp_path / "grandchild.pid"
    code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(pr.PublishError, match="timed out"):
        pr._run_subprocess(
            [sys.executable, "-c", code],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            timeout=0.5,
            label="sleepy",
        )
    assert pid_file.exists()
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.kill(gc_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        os.kill(gc_pid, signal.SIGKILL)
        pytest.fail("grandchild process survived timeout killpg")


@pytest.mark.parametrize("inherit_pipes", [False, True])
def test_run_subprocess_nonzero_kills_group_after_pipes_close(tmp_path: Path, inherit_pipes: bool):
    lock = tmp_path / "descendant.lock"
    ready = tmp_path / "descendant.ready"
    release = tmp_path / "descendant.release"
    descendant = (
        "import fcntl, time; from pathlib import Path; "
        f"lock = open({str(lock)!r}, 'w'); "
        "fcntl.flock(lock, fcntl.LOCK_EX); "
        f"Path({str(ready)!r}).touch(); "
        "deadline = time.monotonic() + 10; "
        f"release = Path({str(release)!r});\n"
        "while not release.exists() and time.monotonic() < deadline: time.sleep(0.01)"
    )
    redirect = "" if inherit_pipes else ", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL"
    leader = (
        "import subprocess, sys, time; from pathlib import Path; "
        f"subprocess.Popen([sys.executable, '-c', {descendant!r}], "
        f"stdin=subprocess.DEVNULL{redirect}); "
        f"ready = Path({str(ready)!r}); deadline = time.monotonic() + 4;\n"
        "while not ready.exists() and time.monotonic() < deadline: time.sleep(0.01)\n"
        "if not ready.exists(): sys.exit(4)\n"
        "print('ordinary error', file=sys.stderr); sys.exit(3)"
    )
    try:
        rc, stdout, stderr = pr._run_subprocess(
            [sys.executable, "-c", leader], env=os.environ.copy(), timeout=5.0
        )
        assert (rc, stdout, stderr) == (3, "", "ordinary error\n")
        assert ready.exists()
        with lock.open("r+") as receipt:
            deadline = time.monotonic() + 2.0
            while True:
                try:
                    fcntl.flock(receipt, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        pytest.fail("same-group descendant survived the failed leader")
                    time.sleep(0.01)
    finally:
        release.touch()  # Leave no background process behind even if the test fails.


def test_nonzero_drains_output_written_between_select_and_poll(monkeypatch: pytest.MonkeyPatch):
    processes = []
    real_popen = pr.subprocess.Popen

    def capture_popen(*args, **kwargs):
        proc = real_popen(*args, **kwargs)
        processes.append(proc)
        return proc

    class FirstSelectMissesOutput(pr.selectors.DefaultSelector):
        missed = False

        def select(self, timeout=None):
            if not self.missed:
                self.missed = True
                # Simulate a timed-out selection followed by a write and exit.
                processes[0].wait(timeout=2)
                return []
            return super().select(timeout)

    monkeypatch.setattr(pr.subprocess, "Popen", capture_popen)
    monkeypatch.setattr(pr.selectors, "DefaultSelector", FirstSelectMissesOutput)
    assert pr._run_subprocess(
        [sys.executable, "-c", "import sys; print('ordinary error', file=sys.stderr); sys.exit(3)"],
        env=os.environ.copy(),
        timeout=5.0,
    ) == (3, "", "ordinary error\n")


def test_kill_process_group_guards_own_pgrp_and_reaped_proc(monkeypatch: pytest.MonkeyPatch):
    own_pgrp = os.getpgrp()
    killpg_calls: list[tuple[int, int]] = []

    class FakeProc:
        def __init__(self, pid: int, returncode: int | None = None) -> None:
            self.pid = pid
            self.returncode = returncode
            self.killed = False
            self.waited = False

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: float | None = None) -> int:
            self.waited = True
            self.returncode = -9
            return -9

    monkeypatch.setattr(os, "getpgrp", lambda: own_pgrp)
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: killpg_calls.append((pgid, sig)))

    same_group = FakeProc(pid=own_pgrp, returncode=None)
    pr._kill_process_group(same_group)
    assert killpg_calls == []
    assert same_group.killed is True
    assert same_group.waited is True

    already_reaped = FakeProc(pid=12346, returncode=0)
    pr._kill_process_group(already_reaped)
    assert killpg_calls == [(12346, signal.SIGKILL)]
    assert already_reaped.killed is False
    assert already_reaped.waited is True


def test_selector_setup_failure_cleans_up_subprocess(monkeypatch: pytest.MonkeyPatch):
    proc = mock.Mock()
    proc.pid = 12346
    proc.returncode = None
    killpg = mock.Mock()
    monkeypatch.setattr(pr.subprocess, "Popen", mock.Mock(return_value=proc))
    monkeypatch.setattr(pr.selectors, "DefaultSelector", mock.Mock(side_effect=OSError("setup")))
    monkeypatch.setattr(os, "getpgrp", lambda: 12345)
    monkeypatch.setattr(os, "killpg", killpg)

    with pytest.raises(OSError, match="setup"):
        pr._run_subprocess(["unused"], env={}, timeout=1.0)

    killpg.assert_called_once_with(12346, signal.SIGKILL)
    proc.wait.assert_called_once_with(timeout=pr.REAP_WAIT_S)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        stream.close.assert_called_once()


@pytest.mark.parametrize(
    ("stream", "failure", "message"),
    [
        ("stdin", OSError, "could not write complete stdin"),
        ("stdin", BrokenPipeError, "could not write complete stdin"),
        ("stdin", None, "could not write complete stdin"),
        ("stdout", OSError, "could not read stdout"),
        ("stderr", OSError, "could not read stderr"),
    ],
)
def test_publish_aborts_on_child_pipe_failure(tmp_path, monkeypatch, stream, failure, message):
    root, remote = _init_git_with_remote(
        tmp_path, roster_script_text="print('synthetic roster')\n"
    )
    real_popen = subprocess.Popen
    real_read = os.read
    real_write = os.write
    injected_fd = None
    inject_count = 0
    commands = []

    def popen(argv, **kwargs):
        nonlocal injected_fd
        proc = real_popen(argv, **kwargs)
        commands.append(argv)
        if "hash-object" in argv:
            injected_fd = getattr(proc, stream).fileno()
        return proc

    def read(fd, count):
        nonlocal inject_count
        if stream != "stdin" and fd == injected_fd:
            inject_count += 1
            raise failure("fixture read failure")
        return real_read(fd, count)

    def write(fd, data):
        nonlocal inject_count
        if stream == "stdin" and fd == injected_fd:
            inject_count += 1
            if failure is None:
                return 0
            raise failure("fixture write failure")
        return real_write(fd, data)

    with monkeypatch.context() as patches:
        patches.setattr(subprocess, "Popen", popen)
        patches.setattr(os, "read", read)
        patches.setattr(os, "write", write)
        with pytest.raises(pr.PublishError, match=message):
            pr.publish(root)

    assert inject_count == 1
    assert not any("push" in argv for argv in commands)
    assert _git(remote, "for-each-ref", "refs/heads/generated-roster") == ""


def test_main_keyboard_interrupt_returns_130(tmp_path: Path):
    with mock.patch.object(pr, "publish", side_effect=KeyboardInterrupt):
        rc = pr.main(["--root", str(tmp_path)])
    assert rc == 130


def test_sanitize_text_delegates_to_shared_ade_diag_redact(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    assert pr.REDACTED == ade_diag_redact.REDACTED
    assert pr._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []
    real_fn = ade_diag_redact.sanitize_diagnostic

    def spy(
        value: object,
        *,
        max_len: int | None = ade_diag_redact.DEFAULT_MAX_LEN,
        max_bytes: int | None = None,
        single_line: bool = True,
    ) -> str:
        calls.append((value, max_len, single_line))
        return real_fn(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

    monkeypatch.setattr(pr, "_shared_sanitize_diagnostic", spy)

    out = pr.sanitize_text("hello\nworld", max_chars=42)
    assert out == "hello world"
    assert calls == [("hello\nworld", 42, True)]

    calls.clear()
    with mock.patch.object(pr, "publish", side_effect=pr.PublishError("boom\x1b[31m")):
        rc = pr.main(["--root", "/nonexistent"])
    assert rc == 1
    assert capsys.readouterr().err == "publish-roster: boom\n"
    assert calls == [("boom\x1b[31m", pr.MAX_DIAG_CHARS, True)]


def test_sanitize_text_integration_redaction_coercion_and_bounds():
    placeholder = "harmless-fixture-words"
    raw = f"password={placeholder}"
    clean = pr.sanitize_text(raw)
    assert placeholder not in clean
    assert RED in clean
    assert pr.sanitize_text(clean) == clean
    assert clean == ade_diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=True)

    benign = "roster build complete"
    assert pr.sanitize_text(benign) == benign
    assert pr.sanitize_text(None) == ""
    assert pr.sanitize_text(123) == "123"
    assert pr.sanitize_text("roster\x1b[31m ready\x1b[0m") == "roster ready"

    message = f"ok {RED} more text"
    result = pr.sanitize_text(message, max_chars=12)
    assert result.startswith("ok")
    assert "[REDACT" not in result or RED in result
    assert pr.sanitize_text(result, max_chars=12) == result
    assert len(result) <= 12
    assert RED in pr.sanitize_text(message, max_chars=16)


def test_publish_disables_fsmonitor_and_sanitizes_errors(tmp_path: Path):
    root, remote = _init_git_with_remote(tmp_path)
    marker = tmp_path / "hook-fired"
    hook = tmp_path / "fsmonitor.sh"
    hook.write_text(f"#!/bin/sh\necho fired > {marker}\nprintf ''\n", encoding="utf-8")
    hook.chmod(0o755)
    _git(root, "config", "core.fsmonitor", str(hook))
    _git(root, "config", "core.fsmonitorHook", str(hook))
    _git(root, "config", "core.hooksPath", str(tmp_path / "hooks"))
    (tmp_path / "hooks").mkdir()
    pre_push = tmp_path / "hooks" / "pre-push"
    pre_push.write_text(f"#!/bin/sh\necho hook > {marker}\nexit 1\n", encoding="utf-8")
    pre_push.chmod(0o755)

    head = _git(root, "rev-parse", "HEAD")
    assert pr.publish(root) == head
    assert not marker.exists()
    assert _git(remote, "show", "generated-roster:ROSTER.md").find(head) != -1

    # Use ordinary fixture words in a recognized assignment, not a token-shaped value.
    placeholder = "harmless-fixture-words"
    bad_roster = (
        "import sys\n"
        f"sys.stderr.write({f'password={placeholder}'!r})\n"
        "sys.stderr.write('\\x1b[31m\\x1b[0m')\n"
        "sys.exit(1)\n"
    )
    bad_root, _ = _init_git_with_remote(tmp_path / "bad", roster_script_text=bad_roster)
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(bad_root)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 1
    assert placeholder not in res.stderr
    assert "\x1b" not in res.stderr
    assert RED in res.stderr

    # Oversized stderr from ade-roster is withheld with a fixed safe message (no pre-redaction slice).
    huge_roster = (
        "import sys\n"
        f"sys.stderr.write({placeholder!r} * {pr.MAX_STDERR_BYTES})\n"
        "sys.exit(1)\n"
    )
    huge_root, _ = _init_git_with_remote(tmp_path / "huge", roster_script_text=huge_roster)
    huge_res = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(huge_root)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert huge_res.returncode == 1
    assert placeholder not in huge_res.stderr
    assert f"ade-roster stderr exceeded maximum size ({pr.MAX_STDERR_BYTES} bytes)" in huge_res.stderr

    # NUL byte in ade-roster stdout fails closed.
    nul_roster = "#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b'ok\\x00bad')\n"
    nul_root, _ = _init_git_with_remote(tmp_path / "nul_case", roster_script_text=nul_roster)
    with pytest.raises(pr.PublishError, match="NUL"):
        pr.publish(nul_root)
