#!/usr/bin/env python3
"""Publish a standalone roster from trusted master to generated-roster (2026-11-12).

Run only in the master-only Roster workflow. Git plumbing leaves the checkout and
master ref unchanged; the sole remote write is refs/heads/generated-roster.
"""
from __future__ import annotations

import argparse
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata

_LIB_DIR = str(Path(__file__).resolve().parents[2] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import (
    REDACTED as REDACTED,
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_ROSTER_BYTES = 8 * 1024 * 1024
MAX_GIT_INPUT_BYTES = MAX_ROSTER_BYTES + 65536
MAX_GIT_OUTPUT_BYTES = 64 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_DIAG_CHARS = 2048
GIT_TIMEOUT_S = 120.0
ROSTER_TIMEOUT_S = 60.0
REAP_WAIT_S = 2.0
_IO_CHUNK_BYTES = 65536

_REPO_URL = "https://github.com/djbclark/djbclark-ade"
_GIT_BOT_NAME = "github-actions[bot]"
_GIT_BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
_GIT_SAFE = (
    "-c",
    "core.fsmonitor=",
    "-c",
    "core.fsmonitorHook=",
    "-c",
    f"core.hooksPath={os.devnull}",
)
_GIT_STRIPPED_ENV_KEYS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
        "GIT_EXTERNAL_DIFF",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
    }
)
_ROSTER_STRIPPED_ENV_KEYS = _GIT_STRIPPED_ENV_KEYS | frozenset(
    {
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "PYTHONHOME",
        "PYTHONUSERBASE",
    }
)
_OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_FORBIDDEN_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))


class PublishError(RuntimeError):
    """Raised when roster validation or publication fails."""


def _validate_clean_text(
    value: str,
    label: str,
    *,
    max_chars: int,
    max_bytes: int | None = None,
    allow_empty: bool = False,
    allow_ws: bool = False,
) -> str:
    if not isinstance(value, str):
        raise PublishError(f"{label} must be a string")
    if not value and not allow_empty:
        raise PublishError(f"{label} must not be empty")
    if len(value) > max_chars:
        raise PublishError(f"{label} exceeds maximum length ({max_chars} chars)")
    for ch in value:
        if allow_ws and ch in ("\t", "\n", "\r"):
            continue
        cat = unicodedata.category(ch)
        if cat == "Cs":
            raise PublishError(f"{label} contains a surrogate character")
        if cat in _FORBIDDEN_UNICODE_CATS:
            raise PublishError(f"{label} contains a disallowed control or format character")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PublishError(f"{label} is not valid UTF-8") from exc
    if max_bytes is not None and len(encoded) > max_bytes:
        raise PublishError(f"{label} exceeds maximum size ({max_bytes} bytes)")
    return value


def _validate_home(env: dict[str, str]) -> None:
    if "HOME" not in env:
        return
    _validate_clean_text(
        env["HOME"],
        "HOME",
        max_chars=MAX_HOME_LEN,
        max_bytes=MAX_HOME_LEN,
        allow_empty=True,
        allow_ws=False,
    )


def _validate_oid(value: str, label: str) -> str:
    if not _OID_RE.fullmatch(value):
        raise PublishError(f"invalid git object id for {label}")
    return value


def sanitize_text(value: object, *, max_chars: int | None = None) -> str:
    """Strip unsafe terminal/control/invisible chars and redact credentials via shared `ade_diag_redact`."""
    return _shared_sanitize_diagnostic(value, max_len=max_chars, single_line=True)


def _validate_root(root: str | Path) -> Path:
    raw = os.fspath(root)
    _validate_clean_text(
        raw,
        "--root",
        max_chars=MAX_PATH_LEN,
        max_bytes=MAX_PATH_LEN,
        allow_empty=False,
        allow_ws=False,
    )
    resolved_str = os.path.realpath(raw)
    _validate_clean_text(
        resolved_str,
        "--root",
        max_chars=MAX_PATH_LEN,
        max_bytes=MAX_PATH_LEN,
        allow_empty=False,
        allow_ws=False,
    )
    resolved = Path(resolved_str)
    try:
        st = os.lstat(resolved)
    except OSError as exc:
        raise PublishError(f"cannot access root directory: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise PublishError("root path is not a directory")
    for sub in ("bin", "skills"):
        sub_path = resolved / sub
        try:
            sub_st = os.lstat(sub_path)
        except OSError as exc:
            raise PublishError(f"cannot access {sub}/ under root: {exc}") from exc
        if stat.S_ISLNK(sub_st.st_mode) or not stat.S_ISDIR(sub_st.st_mode):
            raise PublishError(f"{sub}/ under root must be a real directory")
    return resolved


def _open_and_read_regular(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular non-symlink file with O_NOFOLLOW | O_NONBLOCK and a strict byte cap."""
    raw_path = os.fspath(path)
    _validate_clean_text(
        raw_path,
        label,
        max_chars=MAX_PATH_LEN,
        max_bytes=MAX_PATH_LEN,
        allow_empty=False,
        allow_ws=False,
    )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw_path, flags)
    except OSError as exc:
        raise PublishError(f"cannot open {label}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PublishError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise PublishError(f"{label} exceeds maximum size ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _IO_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PublishError(f"{label} exceeds maximum size ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise PublishError(f"cannot read {label}: {exc}") from exc
    finally:
        os.close(fd)


def _build_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    env = {k: v for k, v in src.items() if k not in _GIT_STRIPPED_ENV_KEYS}
    _validate_home(env)
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "GIT_AUTHOR_NAME": _GIT_BOT_NAME,
            "GIT_AUTHOR_EMAIL": _GIT_BOT_EMAIL,
            "GIT_COMMITTER_NAME": _GIT_BOT_NAME,
            "GIT_COMMITTER_EMAIL": _GIT_BOT_EMAIL,
        }
    )
    return env


def _build_roster_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    env = {k: v for k, v in src.items() if k not in _ROSTER_STRIPPED_ENV_KEYS}
    _validate_home(env)
    return env


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    # start_new_session makes the child's PID its process-group ID.
    # The group can outlive its leader, so do not look up the leader.
    killed_group = False
    if (
        hasattr(os, "killpg")
        and hasattr(os, "getpgrp")
        and isinstance(proc.pid, int)
        and proc.pid > 1
        and proc.pid != os.getpid()
        and proc.pid != os.getpgrp()
    ):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            killed_group = True
        except OSError:
            pass
    if not killed_group and proc.returncode is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=REAP_WAIT_S)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _close_fd_quiet(file_obj: object) -> None:
    if file_obj is None:
        return
    close = getattr(file_obj, "close", None)
    if callable(close):
        try:
            close()
        except OSError:
            pass


def _run_subprocess(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout: float,
    input_bytes: bytes | None = None,
    max_input_bytes: int = MAX_GIT_INPUT_BYTES,
    max_stdout_bytes: int = MAX_GIT_OUTPUT_BYTES,
    max_stderr_bytes: int = MAX_STDERR_BYTES,
    label: str = "subprocess",
) -> tuple[int, str, str]:
    """Run argv in a new session with bounded pipes, explicit timeout, and killpg reap."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise PublishError(f"{label} timeout must be positive and finite")
    if input_bytes is not None and len(input_bytes) > max_input_bytes:
        raise PublishError(f"{label} stdin exceeds maximum size ({max_input_bytes} bytes)")

    stdin_mode = subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL
    try:
        proc = subprocess.Popen(
            argv,
            stdin=stdin_mode,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise PublishError(f"failed to start {label}: {exc}") from exc

    sel: selectors.BaseSelector | None = None
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    in_view = memoryview(input_bytes) if input_bytes is not None else None
    in_offset = 0
    deadline = time.monotonic() + timeout
    successful_exit = False
    rc: int | None = None

    try:
        sel = selectors.DefaultSelector()
        if proc.stdin is not None and in_view is not None:
            if len(in_view) == 0:
                _close_fd_quiet(proc.stdin)
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PublishError(f"{label} timed out after {timeout:.0f}s")
            # Wake periodically even when descendants keep the pipes open.
            if rc is None:
                events = sel.select(timeout=min(remaining, 0.1))
            else:
                # One readiness snapshot can miss output written just before exit.
                # Drain only currently readable output, never wait for descendant EOF.
                events = [(key, mask) for key, mask in sel.select(timeout=0) if key.data != "stdin"]
                if not events:
                    break
            for key, _mask in events:
                stream = key.fileobj
                tag = key.data
                if tag == "stdin" and in_view is not None:
                    fd = stream.fileno()
                    try:
                        chunk_end = min(in_offset + _IO_CHUNK_BYTES, len(in_view))
                        written = os.write(fd, in_view[in_offset:chunk_end])
                    except (BlockingIOError, InterruptedError):
                        continue
                    except BrokenPipeError:
                        # Preserve a failing child's diagnostics, but an early EOF
                        # must never be accepted as a successful write.
                        sel.unregister(stream)
                        _close_fd_quiet(stream)
                        continue
                    except OSError as exc:
                        raise PublishError(f"{label} could not write complete stdin") from exc
                    if written <= 0:
                        raise PublishError(f"{label} could not write complete stdin")
                    in_offset += written
                    if in_offset >= len(in_view):
                        sel.unregister(stream)
                        _close_fd_quiet(stream)
                else:
                    fd = stream.fileno()
                    try:
                        chunk = os.read(fd, _IO_CHUNK_BYTES)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError as exc:
                        raise PublishError(f"{label} could not read {tag}") from exc
                    if not chunk:
                        sel.unregister(stream)
                        _close_fd_quiet(stream)
                        continue
                    if tag == "stdout":
                        if len(stdout_buf) + len(chunk) > max_stdout_bytes:
                            raise PublishError(
                                f"{label} stdout exceeded maximum size ({max_stdout_bytes} bytes)"
                            )
                        stdout_buf.extend(chunk)
                    else:
                        if len(stderr_buf) + len(chunk) > max_stderr_bytes:
                            raise PublishError(
                                f"{label} stderr exceeded maximum size ({max_stderr_bytes} bytes)"
                            )
                        stderr_buf.extend(chunk)

            if rc is None:
                leader_rc = proc.poll()
                if leader_rc is not None and leader_rc != 0:
                    rc = leader_rc

        if rc is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PublishError(f"{label} timed out after {timeout:.0f}s")
            try:
                rc = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired as exc:
                raise PublishError(f"{label} timed out after {timeout:.0f}s") from exc
        if rc == 0 and in_view is not None and in_offset != len(in_view):
            raise PublishError(f"{label} could not write complete stdin")
        successful_exit = rc == 0
    finally:
        if not successful_exit:
            _kill_process_group(proc)
        if sel is not None:
            sel.close()
        _close_fd_quiet(proc.stdin)
        _close_fd_quiet(proc.stdout)
        _close_fd_quiet(proc.stderr)

    stdout_text = stdout_buf.decode("utf-8", errors="replace")
    stderr_text = stderr_buf.decode("utf-8", errors="replace")
    return rc, stdout_text, stderr_text


def _encode_utf8_checked(text: str, label: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PublishError(f"{label} contains non-UTF-8 surrogate characters") from exc


def publish(root: str | Path) -> str:
    resolved_root = _validate_root(root)
    roster_script = resolved_root / "bin" / "ade-roster"
    script_bytes = _open_and_read_regular(
        roster_script,
        max_bytes=MAX_SCRIPT_BYTES,
        label="bin/ade-roster",
    )
    if not script_bytes or b"\x00" in script_bytes:
        raise PublishError("bin/ade-roster is empty or contains NUL bytes")

    git_env = _build_git_env()
    roster_env = _build_roster_env()

    def git(*args: str, data: str | None = None) -> str:
        subcmd = args[0] if args else "git"
        payload = None if data is None else _encode_utf8_checked(data, f"git {subcmd} stdin")
        rc, out, err = _run_subprocess(
            ["git", *_GIT_SAFE, "-C", str(resolved_root), *args],
            env=git_env,
            timeout=GIT_TIMEOUT_S,
            input_bytes=payload,
            max_input_bytes=MAX_GIT_INPUT_BYTES,
            max_stdout_bytes=MAX_GIT_OUTPUT_BYTES,
            max_stderr_bytes=MAX_STDERR_BYTES,
            label=f"git {subcmd}",
        )
        if rc != 0:
            detail = sanitize_text(err, max_chars=MAX_DIAG_CHARS).strip()
            suffix = f": {detail}" if detail else ""
            raise PublishError(f"git {subcmd} failed (exit {rc}){suffix}")
        return out.strip()

    source = _validate_oid(git("rev-parse", "HEAD"), "HEAD")
    rc, roster, roster_err = _run_subprocess(
        [
            sys.executable,
            "-I",
            str(roster_script),
            "--root",
            str(resolved_root),
            "--link-prefix",
            f"{_REPO_URL}/blob/{source}/",
        ],
        env=roster_env,
        timeout=ROSTER_TIMEOUT_S,
        input_bytes=None,
        max_stdout_bytes=MAX_ROSTER_BYTES,
        max_stderr_bytes=MAX_STDERR_BYTES,
        label="ade-roster",
    )
    if rc != 0:
        detail = sanitize_text(roster_err, max_chars=MAX_DIAG_CHARS).strip()
        suffix = f": {detail}" if detail else ""
        raise PublishError(f"ade-roster failed (exit {rc}){suffix}")
    if "\x00" in roster:
        raise PublishError("ade-roster output contains NUL bytes")

    document = f"# Skill and tool roster\n\nSource: [{source}]({_REPO_URL}/commit/{source})\n\n{roster}"
    blob = _validate_oid(git("hash-object", "-w", "--stdin", data=document), "blob")
    tree = _validate_oid(git("mktree", data=f"100644 blob {blob}\tROSTER.md\n"), "tree")
    commit = _validate_oid(git("commit-tree", tree, data=f"Publish roster for {source}\n"), "commit")
    git("push", "--force", "--", "origin", f"{commit}:refs/heads/generated-roster")
    return source


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=str, default=None)
    args = parser.parse_args(argv)
    target_root: str | Path = Path(__file__).resolve().parents[2] if args.root is None else args.root
    try:
        source = publish(target_root)
    except KeyboardInterrupt:
        return 130
    except (PublishError, OSError) as exc:
        msg = sanitize_text(str(exc), max_chars=MAX_DIAG_CHARS)
        sys.stderr.write(f"publish-roster: {msg}\n")
        return 1
    sys.stdout.write(f"Published roster for {source}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
