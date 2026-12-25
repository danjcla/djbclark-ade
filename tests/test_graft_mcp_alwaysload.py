"""Tests for claude/hooks/graft_mcp_alwaysload.py."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

HOOK_PATH = Path(__file__).resolve().parents[1] / "claude" / "hooks" / "graft_mcp_alwaysload.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_hook() -> Any:
    spec = importlib.util.spec_from_file_location("graft_mcp_alwaysload_under_test", HOOK_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


HOOK = _load_hook()


def _write_mcp(directory: Path, doc: Any, mode: int = 0o644) -> Path:
    path = directory / ".mcp.json"
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, mode)
    return path


def test_hook_is_executable_and_disables_bytecode() -> None:
    st = os.stat(HOOK_PATH)
    assert st.st_mode & stat.S_IXUSR
    assert HOOK.sys.dont_write_bytecode is True


def test_restores_always_load_and_preserves_siblings_and_mode(tmp_path: Path) -> None:
    path = _write_mcp(
        tmp_path,
        {
            "mcpServers": {
                "graft": {"command": "graft", "args": ["mcp"]},
                "other": {"command": "other", "alwaysLoad": False},
            },
            "meta": {"keep": 42},
        },
        mode=0o640,
    )
    out = io.StringIO()
    rc = HOOK.main(
        stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})),
        environ={},
        stdout=out,
    )
    assert rc == 0
    payload = json.loads(out.getvalue())
    assert payload["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "alwaysLoad:true" in payload["hookSpecificOutput"]["additionalContext"]

    updated = json.loads(path.read_text(encoding="utf-8"))
    assert updated["mcpServers"]["graft"]["alwaysLoad"] is True
    assert updated["mcpServers"]["graft"]["args"] == ["mcp"]
    assert updated["mcpServers"]["other"]["alwaysLoad"] is False
    assert updated["meta"] == {"keep": 42}
    assert path.read_text(encoding="utf-8").endswith("\n")
    assert (os.stat(path).st_mode & 0o777) == 0o640
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("bad_value", [False, None, 1, "true", 0])
def test_restores_non_boolean_true_always_load(tmp_path: Path, bad_value: Any) -> None:
    path = _write_mcp(
        tmp_path,
        {"mcpServers": {"graft": {"command": "graft", "alwaysLoad": bad_value}}},
    )
    out = io.StringIO()
    rc = HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out)
    assert rc == 0
    assert out.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_noop_when_already_true_or_absent(tmp_path: Path) -> None:
    path = _write_mcp(
        tmp_path,
        {"mcpServers": {"graft": {"command": "graft", "alwaysLoad": True}}},
    )
    before_bytes = path.read_bytes()
    before_ino = os.stat(path).st_ino
    out = io.StringIO()
    rc = HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out)
    assert rc == 0
    assert out.getvalue() == ""
    assert path.read_bytes() == before_bytes
    assert os.stat(path).st_ino == before_ino

    other_dir = tmp_path / "empty"
    other_dir.mkdir()
    out2 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(other_dir)})), environ={}, stdout=out2) == 0
    assert out2.getvalue() == ""

    for doc in ([], {"mcpServers": "nope"}, {"mcpServers": {}}, {"mcpServers": {"graft": "nope"}}):
        d = tmp_path / f"case_{hash(str(doc)) & 0xFFFF}"
        d.mkdir()
        p = _write_mcp(d, doc)
        raw_before = p.read_bytes()
        o = io.StringIO()
        assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(d)})), environ={}, stdout=o) == 0
        assert o.getvalue() == ""
        assert p.read_bytes() == raw_before


def test_stdin_bounds_and_strict_json(tmp_path: Path) -> None:
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})
    original = path.read_bytes()

    pad = " " * (HOOK.MAX_STDIN_BYTES + 1)
    bad_inputs: list[tuple[str, Any]] = [
        ("empty", io.StringIO("")),
        ("whitespace", io.StringIO("   ")),
        ("invalid_json", io.StringIO("{not json")),
        ("trailing_garbage", io.StringIO("{}{}")),
        ("list_root", io.StringIO("[]")),
        ("str_root", io.StringIO('"str"')),
        ("int_root", io.StringIO("123")),
        ("bool_root", io.StringIO("true")),
        ("null_root", io.StringIO("null")),
        ("nan", io.StringIO('{"cwd": "' + str(tmp_path) + '", "x": NaN}')),
        ("inf", io.StringIO('{"cwd": "' + str(tmp_path) + '", "x": Infinity}')),
        ("neg_inf", io.StringIO('{"cwd": "' + str(tmp_path) + '", "x": -Infinity}')),
        ("dup_key", io.StringIO('{"cwd": "' + str(tmp_path) + '", "cwd": "' + str(tmp_path) + '"}')),
        ("deep_nest", io.StringIO('{"a":' * 2000 + "1" + "}" * 2000)),
        ("deep_nest_arr", io.StringIO("[" * 2000 + "1" + "]" * 2000)),
        ("depth_33_obj", io.StringIO('{"a":' * (HOOK.MAX_JSON_DEPTH + 1) + "1" + "}" * (HOOK.MAX_JSON_DEPTH + 1))),
        ("depth_33_arr", io.StringIO("[" * (HOOK.MAX_JSON_DEPTH + 1) + "1" + "]" * (HOOK.MAX_JSON_DEPTH + 1))),
        ("over_cap_str", io.StringIO(json.dumps({"cwd": str(tmp_path)}) + pad)),
        ("over_cap_utf8", io.StringIO('{"cwd": "' + str(tmp_path) + '", "e": "' + ("\U0001f600" * (HOOK.MAX_STDIN_BYTES // 3)) + '"}')),
        ("lone_surrogate", io.StringIO('{"cwd": "' + str(tmp_path) + '", "s": "\ud800"}')),
        ("bad_utf8_bytes", io.BytesIO(b"\xff\xfe")),
        ("bad_utf8_wrapper", io.TextIOWrapper(io.BytesIO(b"\xff\xfe"), encoding="utf-8")),
        ("over_cap_bytes", io.BytesIO(json.dumps({"cwd": str(tmp_path)}).encode("utf-8") + b" " * (HOOK.MAX_STDIN_BYTES + 1))),
    ]
    for label, stream in bad_inputs:
        out = io.StringIO()
        assert HOOK.main(stdin=stream, environ={}, stdout=out) == 0, label
        assert out.getvalue() == "", label
        assert path.read_bytes() == original, label

    closed = io.StringIO("{}")
    closed.close()
    assert HOOK.main(stdin=closed, environ={}, stdout=io.StringIO()) == 0
    assert path.read_bytes() == original

    # Valid nested MCP JSON at exactly MAX_JSON_DEPTH (with escaped quotes and braces inside strings) succeeds.
    nested: Any = "leaf"
    for _ in range(HOOK.MAX_JSON_DEPTH - 1):
        nested = {"n": nested}
    payload_at_cap = {
        "cwd": str(tmp_path),
        "meta": nested,
        "braces": 'escaped \\"quote\\" ' + ("{" * 50) + ("[" * 50),
    }
    out_cap = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps(payload_at_cap)), environ={}, stdout=out_cap) == 0
    assert out_cap.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True

    # Reset for BytesIO/TextIOWrapper smoke check.
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})

    # Valid BytesIO and TextIOWrapper inputs succeed.
    wrapped = io.TextIOWrapper(io.BytesIO(json.dumps({"cwd": str(tmp_path)}).encode("utf-8")), encoding="utf-8")
    out_ok = io.StringIO()
    assert HOOK.main(stdin=wrapped, environ={}, stdout=out_ok) == 0
    assert out_ok.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_path_validation_and_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    path = _write_mcp(proj, {"mcpServers": {"graft": {"command": "graft"}}})
    original = path.read_bytes()

    # Invalid cwd must reject without falling back to CLAUDE_PROJECT_DIR.
    invalid_cwds: list[Any] = [
        123, ["x"], {}, "   ", f"{proj}\x00", f"{proj}\n", f"{proj}\x7f", f"{proj}\ud800",
        f"{proj}\u200b", f"{proj}\u202e", f"{proj}\u2028", f"{proj}\u2029",
        "~/sub", "~other/sub",
    ]
    for bad in invalid_cwds:
        out = io.StringIO()
        rc = HOOK.main(
            stdin=io.StringIO(json.dumps({"cwd": bad})),
            environ={"CLAUDE_PROJECT_DIR": str(proj)},
            stdout=out,
        )
        assert rc == 0
        assert out.getvalue() == ""
        assert path.read_bytes() == original

    # Unexpanded ~ rejected when HOME is blank, relative, ~, or contains control/format/separator chars.
    for bad_home in (
        "", "   ", "relative/home", "~/nested", f"{tmp_path}\x00bad", f"{tmp_path}\nbad",
        f"{tmp_path}\u200bbad", f"{tmp_path}\u2028bad", f"{tmp_path}\u2029bad",
    ):
        out = io.StringIO()
        rc = HOOK.main(
            stdin=io.StringIO(json.dumps({"cwd": "~/proj"})),
            environ={"HOME": bad_home},
            stdout=out,
        )
        assert rc == 0
        assert out.getvalue() == ""
        assert path.read_bytes() == original

    # Missing HOME rejects ~ expansion.
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": "~/proj"})), environ={}, stdout=io.StringIO()) == 0
    assert path.read_bytes() == original

    # os.getcwd() OSError falls back safely.
    def _boom() -> str:
        raise OSError("deleted cwd")

    monkeypatch.setattr(HOOK.os, "getcwd", _boom)
    assert HOOK.main(stdin=io.StringIO("{}"), environ={}, stdout=io.StringIO()) == 0
    assert path.read_bytes() == original

    # Valid CLAUDE_PROJECT_DIR works when cwd absent or empty.
    out_env = io.StringIO()
    assert HOOK.main(
        stdin=io.StringIO(json.dumps({"cwd": ""})),
        environ={"CLAUDE_PROJECT_DIR": str(proj)},
        stdout=out_env,
    ) == 0
    assert out_env.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True

    # Valid ~/proj expands against HOME.
    home_proj = tmp_path / "home" / "proj2"
    home_proj.mkdir(parents=True)
    p2 = _write_mcp(home_proj, {"mcpServers": {"graft": {"command": "graft"}}})
    out_home = io.StringIO()
    assert HOOK.main(
        stdin=io.StringIO(json.dumps({"cwd": "~/proj2"})),
        environ={"HOME": str(tmp_path / "home")},
        stdout=out_home,
    ) == 0
    assert out_home.getvalue() != ""
    assert json.loads(p2.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_symlink_and_special_file_guards(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_mcp = _write_mcp(real_dir, {"mcpServers": {"graft": {"command": "graft"}}})
    real_bytes = real_mcp.read_bytes()

    # Symlinked parent directory is rejected (O_NOFOLLOW).
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    out = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(link_dir)})), environ={}, stdout=out) == 0
    assert out.getvalue() == ""
    assert real_mcp.read_bytes() == real_bytes

    # Symlinked .mcp.json is rejected (O_NOFOLLOW).
    sym_dir = tmp_path / "sym_file"
    sym_dir.mkdir()
    (sym_dir / ".mcp.json").symlink_to(real_mcp)
    out2 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(sym_dir)})), environ={}, stdout=out2) == 0
    assert out2.getvalue() == ""
    assert real_mcp.read_bytes() == real_bytes

    # FIFO .mcp.json does not block and is rejected.
    fifo_dir = tmp_path / "fifo"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / ".mcp.json")
    t0 = time.monotonic()
    out3 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(fifo_dir)})), environ={}, stdout=out3) == 0
    assert time.monotonic() - t0 < 1.0
    assert out3.getvalue() == ""

    # Predictable .mcp.json.tmp symlink is ignored and victim stays untouched.
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP", encoding="utf-8")
    tmp_link = real_dir / ".mcp.json.tmp"
    tmp_link.symlink_to(victim)
    out4 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(real_dir)})), environ={}, stdout=out4) == 0
    assert out4.getvalue() != ""
    assert victim.read_text(encoding="utf-8") == "KEEP"
    assert tmp_link.is_symlink()
    assert json.loads(real_mcp.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True
    assert sorted(p.name for p in real_dir.iterdir()) == [".mcp.json", ".mcp.json.tmp"]


def test_mcp_json_strict_validation_and_size_bounds(tmp_path: Path) -> None:
    bad_payloads = [
        b'{"mcpServers": {"graft": {"command": "graft", "x": NaN}}}',
        b'{"mcpServers": {"graft": {"command": "graft", "x": Infinity}}}',
        b'{"mcpServers": {"graft": {"command": "graft"}}, "mcpServers": {"graft": {"alwaysLoad": true}}}',
        b'{"a":' * 2000 + b"1" + b"}" * 2000,
        b'{"a":' * (HOOK.MAX_JSON_DEPTH + 1) + b"1" + b"}" * (HOOK.MAX_JSON_DEPTH + 1),
        b"[" * (HOOK.MAX_JSON_DEPTH + 1) + b"1" + b"]" * (HOOK.MAX_JSON_DEPTH + 1),
        b"\xff\xfe",
        b"[]",
        b"{" + b" " * (HOOK.MAX_MCP_JSON_BYTES + 10),
    ]
    for idx, raw in enumerate(bad_payloads):
        d = tmp_path / f"bad_{idx}"
        d.mkdir()
        p = d / ".mcp.json"
        p.write_bytes(raw)
        out = io.StringIO()
        assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(d)})), environ={}, stdout=out) == 0
        assert out.getvalue() == ""
        assert p.read_bytes() == raw

    # File just under MAX_MCP_JSON_BYTES whose updated payload would exceed the bound is skipped safely.
    d_edge = tmp_path / "edge"
    d_edge.mkdir()
    base = '{"mcpServers":{"graft":{"command":"graft"}},"pad":"'
    pad_len = HOOK.MAX_MCP_JSON_BYTES - len(base) - len('"}')
    edge_text = base + ("x" * pad_len) + '"}'
    assert len(edge_text.encode("utf-8")) == HOOK.MAX_MCP_JSON_BYTES
    edge_path = d_edge / ".mcp.json"
    edge_path.write_text(edge_text, encoding="utf-8")
    out_edge = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(d_edge)})), environ={}, stdout=out_edge) == 0
    assert out_edge.getvalue() == ""
    assert edge_path.read_text(encoding="utf-8") == edge_text


def test_atomic_write_fsync_toctou_cleanup_and_keyboard_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})
    original = path.read_bytes()

    # Spy on fchmod and fsync call order for both file and parent dir_fd.
    events: list[tuple[str, int]] = []
    real_fchmod = HOOK.os.fchmod
    real_fsync = HOOK.os.fsync

    def _spy_fchmod(fd: int, mode: int) -> None:
        events.append(("fchmod", fd))
        real_fchmod(fd, mode)

    def _spy_fsync(fd: int) -> None:
        events.append(("fsync", fd))
        real_fsync(fd)

    monkeypatch.setattr(HOOK.os, "fchmod", _spy_fchmod)
    monkeypatch.setattr(HOOK.os, "fsync", _spy_fsync)
    out = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out) == 0
    assert [ev[0] for ev in events] == ["fchmod", "fsync", "fsync"]
    assert events[0][1] == events[1][1]
    assert out.getvalue() != ""

    # Reset and simulate target swapped to symlink before os.replace.
    path.write_bytes(original)
    victim = tmp_path / "victim.json"
    victim.write_text("{}", encoding="utf-8")
    real_replace = HOOK.os.replace
    verify_calls = {"n": 0}
    real_verify = HOOK._verify_target_unchanged

    def _swap_before_replace(dir_fd: int, orig_dev: int, orig_ino: int) -> bool:
        verify_calls["n"] += 1
        if verify_calls["n"] == 2:
            path.unlink()
            path.symlink_to(victim)
        return real_verify(dir_fd, orig_dev, orig_ino)

    monkeypatch.setattr(HOOK, "_verify_target_unchanged", _swap_before_replace)
    monkeypatch.setattr(HOOK.os, "replace", real_replace)
    out_swap = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out_swap) == 0
    assert out_swap.getvalue() == ""
    assert path.is_symlink()
    assert victim.read_text(encoding="utf-8") == "{}"
    assert sorted(p.name for p in tmp_path.iterdir()) == [".mcp.json", "victim.json"]

    # Simulate os.replace OSError -> temp file unlinked and original intact.
    path.unlink()
    path.write_bytes(original)
    monkeypatch.setattr(HOOK, "_verify_target_unchanged", real_verify)

    def _fail_replace(*args: Any, **kwargs: Any) -> None:
        raise OSError("rename blocked")

    monkeypatch.setattr(HOOK.os, "replace", _fail_replace)
    out_err = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out_err) == 0
    assert out_err.getvalue() == ""
    assert path.read_bytes() == original
    assert sorted(p.name for p in tmp_path.iterdir()) == [".mcp.json", "victim.json"]

    # Simulate KeyboardInterrupt during replace -> temp file unlinked and exit 130.
    def _interrupt_replace(*args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt()

    monkeypatch.setattr(HOOK.os, "replace", _interrupt_replace)
    rc = HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=io.StringIO())
    assert rc == 130
    assert path.read_bytes() == original
    assert sorted(p.name for p in tmp_path.iterdir()) == [".mcp.json", "victim.json"]


def test_executable_subprocess_smoke(tmp_path: Path) -> None:
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})
    proc = subprocess.run(
        [str(HOOK_PATH)],
        input=json.dumps({"cwd": str(tmp_path)}),
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    assert json.loads(proc.stdout)["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_static_json_error_messages_do_not_echo_untrusted_input() -> None:
    assert not hasattr(HOOK, "sanitize_diagnostic")

    secret_const = _join("NaN_", "tok_", "AbCdEf", "123456")
    with pytest.raises(ValueError) as const_exc:
        HOOK._reject_json_constant(secret_const)
    assert str(const_exc.value) == "invalid JSON constant"
    assert secret_const not in str(const_exc.value)

    secret_key = _join("sk-", "proj-", "AbCdEf", "123456", "7890", "xyzW")
    with pytest.raises(ValueError) as dup_exc:
        HOOK._strict_object_pairs_hook([(secret_key, 1), (secret_key, 2)])
    assert str(dup_exc.value) == "duplicate JSON key"
    assert secret_key not in str(dup_exc.value)
