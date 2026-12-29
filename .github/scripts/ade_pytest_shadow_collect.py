"""Opt-in pytest outcome capture for ADE shadow evidence; never selects tests."""
from __future__ import annotations

import errno
import importlib.util
import json
import math
import os
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

PLUGIN = "ade_pytest_shadow_collect"
SPEC = importlib.util.spec_from_file_location(
    "shadow_evidence", Path(__file__).with_name("pytest-shadow-evidence.py")
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("unable to load shadow evidence module")
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_ENV_VAL_LEN = 4096
MAX_BYTES = int(evidence.MAX_INPUT)
MAX_IDENTITY_BYTES = 64 * 1024
GIT_TIMEOUT_SECONDS = 2.0
MAX_TIMEOUT_SECONDS = 30.0
KILL_GRACE_SECONDS = 0.05
WAIT_REAP_SECONDS = 1.0
MAX_CMD_OUTPUT_BYTES = 4096

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

def _validate_path(raw: object, *, require_abs: bool = False) -> Path:
    if not isinstance(raw, (str, Path)):
        raise ValueError("invalid-path")
    text = os.fspath(raw)
    if not isinstance(text, str) or not text or len(text) > MAX_PATH_LEN:
        raise ValueError("invalid-path")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid-path") from exc
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in text):
        raise ValueError("invalid-path")
    if require_abs and not os.path.isabs(text):
        raise ValueError("relative-path-refused")
    return Path(text)


def _open_parent_dir(parent: Path) -> int:
    return os.open(
        parent,
        os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
    )


def _fsync_dir(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EROFS):
            raise


def read_json_file(path: str | Path, *, max_bytes: int = MAX_BYTES) -> object:
    """Read the collector's identity with the shared evidence parser."""
    target = _validate_path(path)
    return evidence.read_input(target, max_bytes=max_bytes, nofollow_parent=True)


def _atomic_write_bytes(path: str | Path, data: bytes, *, replace: bool = False) -> None:
    """Write bytes atomically via 0o600 mkstemp, fsync, dir_fd link/replace, parent fsync, cleanup."""
    target = _validate_path(path)
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid-write-data")
    if len(data) > MAX_BYTES:
        raise ValueError("oversized-output")
    name = target.name
    if name in ("", ".", ".."):
        raise ValueError("invalid-path")

    dir_fd = _open_parent_dir(target.parent)
    fd = -1
    temp_path: str | None = None
    temp_name: str | None = None
    temp_id: tuple[int, int] | None = None
    dir_matched = False
    replaced = False
    try:
        dir_st = os.fstat(dir_fd)
        try:
            dst_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None:
            if not replace:
                raise FileExistsError(errno.EEXIST, "destination exists", str(target))
            if not stat.S_ISREG(dst_st.st_mode):
                raise ValueError("not-regular-file")
            if dst_st.st_nlink != 1:
                raise ValueError("hardlink-refused")

        fd, temp_path = tempfile.mkstemp(prefix=".ade-shadow-", dir=target.parent)
        temp_name = Path(temp_path).name
        fd_st = os.fstat(fd)
        if not stat.S_ISREG(fd_st.st_mode) or fd_st.st_nlink != 1:
            raise ValueError("invalid-temp-file")
        temp_id = (fd_st.st_dev, fd_st.st_ino)

        parent_st = os.lstat(target.parent)
        if (parent_st.st_dev, parent_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise ValueError("parent-dir-changed")
        dir_matched = True
        linked_st = os.stat(temp_name, dir_fd=dir_fd, follow_symlinks=False)
        if (linked_st.st_dev, linked_st.st_ino) != temp_id:
            raise ValueError("temp-file-changed")

        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("short-write")
            written += count
        os.fsync(fd)
        os.close(fd)
        fd = -1

        if replace:
            os.replace(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
        else:
            os.link(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
        _fsync_dir(dir_fd)
    finally:
        if fd != -1:
            os.close(fd)
        if temp_name is not None and not replaced:
            if dir_matched:
                try:
                    os.unlink(temp_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            elif temp_path is not None and temp_id is not None:
                try:
                    cur = os.lstat(temp_path)
                    if (cur.st_dev, cur.st_ino) == temp_id:
                        os.unlink(temp_path)
                except OSError:
                    pass
        os.close(dir_fd)


# ---- Subprocess guards -------------------------------------------------------


def _valid_env_dir(raw: object, max_len: int) -> str | None:
    if not isinstance(raw, str) or not raw or len(raw) > max_len:
        return None
    if not os.path.isabs(raw):
        return None
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in raw):
        return None
    return raw


def _scrubbed_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    raw_path = src.get("PATH", "")
    parts: list[str] = []
    if isinstance(raw_path, str):
        for entry in raw_path.split(os.pathsep):
            clean = _valid_env_dir(entry, MAX_PATH_LEN)
            if clean is not None:
                parts.append(clean)
    safe_path = os.pathsep.join(parts)
    if not safe_path or len(safe_path) > MAX_ENV_VAL_LEN:
        safe_path = os.pathsep.join(("/usr/local/bin", "/usr/bin", "/bin"))

    env = {
        "PATH": safe_path,
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    home = _valid_env_dir(src.get("HOME"), MAX_HOME_LEN)
    if home is not None:
        env["HOME"] = home
    tmpdir = _valid_env_dir(src.get("TMPDIR"), MAX_PATH_LEN)
    if tmpdir is not None:
        env["TMPDIR"] = tmpdir
    return env


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Reap a child launched with start_new_session, even after its leader exits."""
    pid = proc.pid
    try:
        if pid > 1 and pid != os.getpid() and pid != os.getpgrp():
            try:
                os.killpg(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            else:
                time.sleep(KILL_GRACE_SECONDS)
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        elif proc.poll() is None:
            proc.kill()
    except OSError:
        pass
    finally:
        try:
            proc.wait(timeout=WAIT_REAP_SECONDS)
        except (OSError, subprocess.SubprocessError):
            pass


def _run_bounded(
    argv: list[str] | tuple[str, ...],
    *,
    cwd: str | Path,
    env: dict[str, str] | None = None,
    timeout: float = GIT_TIMEOUT_SECONDS,
    max_stdout: int = MAX_CMD_OUTPUT_BYTES,
) -> str:
    """Read bounded stdout; never attach child data to diagnostics."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("invalid-argv")
    clean_argv: list[str] = []
    for arg in argv:
        if not isinstance(arg, str) or not arg or len(arg) > MAX_PATH_LEN or "\x00" in arg:
            raise ValueError("invalid-argv")
        try:
            arg.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("invalid-argv") from exc
        clean_argv.append(arg)

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
        raise ValueError("invalid-timeout")
    if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
        raise ValueError("invalid-timeout")

    cwd_path = _validate_path(cwd)
    cwd_st = os.lstat(cwd_path)
    if not stat.S_ISDIR(cwd_st.st_mode):
        raise ValueError("invalid-cwd")

    child_env = _scrubbed_git_env() if env is None else env
    proc = subprocess.Popen(
        clean_argv,
        cwd=cwd_path,
        env=child_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        shell=False,
        start_new_session=True,
        close_fds=True,
    )
    try:
        out_buf = bytearray()
        deadline = time.monotonic() + float(timeout)
        stream = proc.stdout
        if stream is None:
            raise ValueError("missing-command-output")
        with selectors.DefaultSelector() as sel:
            sel.register(stream, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not sel.select(timeout=remaining):
                    raise subprocess.TimeoutExpired("git-head", timeout)
                chunk = os.read(stream.fileno(), min(4096, max_stdout + 1 - len(out_buf)))
                if not chunk:
                    break
                if len(out_buf) + len(chunk) > max_stdout:
                    raise ValueError("command-output-limit")
                out_buf.extend(chunk)
        try:
            returncode = proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise subprocess.TimeoutExpired("git-head", timeout) from None
        if returncode != 0:
            raise subprocess.CalledProcessError(returncode, "git-head")
    except BaseException:
        _kill_process_group(proc)
        raise
    finally:
        if proc.stdout is not None:
            proc.stdout.close()

    return out_buf.decode("utf-8", errors="replace")


def checked_head(root):
    head = _run_bounded(
        ["git", "--no-replace-objects", "rev-parse", "--verify", "HEAD"],
        cwd=root,
        timeout=GIT_TIMEOUT_SECONDS,
        max_stdout=MAX_CMD_OUTPUT_BYTES,
    ).strip()
    if not evidence.sha(head):
        raise ValueError("invalid-head-sha")
    return head


def full_invocation(config):
    """Only the normal named suite and explicit collector invocation qualify."""
    return (
        config.invocation_params.dir == config.rootpath
        and tuple(config.invocation_params.args) in (("tests/", "-q"), ("tests/", "-q", "-p", PLUGIN))
        and not os.environ.get("PYTEST_ADDOPTS")
        and not config.getini("addopts")
        and not config.getoption("numprocesses", default=0)
    )


def terminal(phases):
    if not isinstance(phases, dict):
        return None
    setup, call, teardown = (phases.get(phase) for phase in ("setup", "call", "teardown"))
    if any(value not in (None, "passed", "failed", "skipped") for value in (setup, call, teardown)):
        return None
    if setup is None or teardown is None or (setup == "passed") != (call is not None):
        return None
    if setup == "failed" or teardown == "failed":
        return "error"
    if call == "failed":
        return "failed"
    if "skipped" in (setup, call, teardown):
        return "skipped"
    return "passed"


def publish_once(path, record):
    # A stalled/failed writer must never replace evidence for another attempt.
    data = json.dumps(
        record, separators=(",", ":"), sort_keys=True, allow_nan=False,
    ).encode("utf-8")
    if len(data) > evidence.MAX_INPUT:
        return
    _atomic_write_bytes(path, data, replace=False)


class Collector:
    def __init__(self, identity, path, before_run=None):
        self.before_run = before_run
        self.identity = identity
        self.path = path
        self.catalog = None
        self.invalid = False
        self.finished_collection = False
        self.phases = {}

    def ids(self, items):
        if not 0 < len(items) <= evidence.MAX_COLLECTED:
            self.invalid = True
            return set()
        if not all(evidence.valid_node(item.nodeid) for item in items):
            self.invalid = True
            return set()
        ids = {evidence.digest(item.nodeid) for item in items}
        if len(ids) != len(items):
            self.invalid = True
        return ids

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_collection_modifyitems(self, items):
        if self.catalog is not None:
            self.invalid = True
        self.catalog = self.ids(items)
        yield
        if self.ids(items) != self.catalog:
            self.invalid = True

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_collection_finish(self, session):
        yield
        self.finished_collection = bool(self.catalog) and self.ids(session.items) == self.catalog
        if self.before_run is not None and self.finished_collection and not self.invalid:
            try:
                # Same observed full invocation, before test results are known.
                # The raw catalogue never leaves process memory.
                self.before_run(session.config.rootpath, [item.nodeid for item in session.items])
            except Exception:  # noqa: BLE001 - optional predictor failure cannot change required pytest
                pass

    def pytest_collectreport(self, report):
        # Module/collector skip/failure is not a per-item skip. Its missing
        # nodes cannot certify full-suite collection.
        if report.outcome != "passed":
            self.invalid = True

    def pytest_deselected(self, items):
        if items:
            self.invalid = True

    def pytest_runtest_logreport(self, report):
        if self.invalid:
            return
        if not evidence.valid_node(report.nodeid):
            self.invalid = True
            return
        node = evidence.digest(report.nodeid)
        if (not self.finished_collection or not self.catalog or node not in self.catalog
                or report.outcome not in ("passed", "failed", "skipped")
                or report.when not in ("setup", "call", "teardown")):
            # A retry/repeated phase is not a proven terminal history yet.
            self.invalid = True
            return
        phases = self.phases.setdefault(node, {})
        if report.when in phases:
            self.invalid = True
            return
        phases[report.when] = report.outcome

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_sessionfinish(self, session):
        yield
        try:
            if isinstance(session.exitstatus, bool):
                return
            exit_code = int(session.exitstatus)
            complete = (
                not self.invalid and self.finished_collection and self.catalog is not None
                and session.testscollected == len(self.catalog)
                and self.phases.keys() == self.catalog and exit_code in (0, 1)
                and checked_head(session.config.rootpath) == self.identity["tested_sha"]
            )
            results = []
            if complete:
                for node, phases in sorted(self.phases.items()):
                    status = terminal(phases)
                    if status is None:
                        complete = False
                        results = []
                        break
                    results.append([node, status])
            publish_once(self.path, {
                "schema": evidence.SCHEMA, "identity": self.identity, "node_encoding": "sha256",
                "session_complete": complete, "pytest_exit": exit_code,
                "collected": len(self.catalog or ()), "results": results,
            })
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            # Missing or unsuitable evidence is unknown, without changing pytest.
            return


class Enrollment:
    """Programmatic plugin loading without extra pytest CLI arguments or PYTHONPATH."""
    def __init__(self, record, path, before_run=None):
        self.before_run = before_run
        self.record = record
        self.path = path

    def pytest_configure(self, config):
        if not full_invocation(config):
            return
        try:
            _validate_path(self.path)
            evidence.validate_identity(self.record)
            if checked_head(config.rootpath) != self.record["tested_sha"]:
                return
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            return
        config.pluginmanager.register(Collector(self.record, self.path, self.before_run))


def pytest_configure(config):
    identity = os.environ.get("ADE_SHADOW_IDENTITY")
    outcome = os.environ.get("ADE_SHADOW_OUTCOME")
    if not identity or not outcome or not full_invocation(config):
        return
    try:
        identity_path = _validate_path(identity, require_abs=True)
        outcome_path = _validate_path(outcome, require_abs=True)
        record = read_json_file(identity_path, max_bytes=MAX_IDENTITY_BYTES)
    except (OSError, ValueError, RecursionError):
        return
    Enrollment(record, outcome_path).pytest_configure(config)
