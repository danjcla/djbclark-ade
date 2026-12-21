"""Unit tests for skills/cspaper-review/scripts/setup-review.py hardening."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import signal
import statistics
import subprocess
import sys
import time
from uuid import uuid4

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "skills/cspaper-review/scripts/setup-review.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("cspaper_setup_review", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = _load_module()


def _join(*parts: str) -> str:
    return "".join(parts)


def _assert_redacted(name: str, raw: str, forbidden: list[str]) -> str:
    once = mod.sanitize_diagnostic(raw, max_len=None)
    twice = mod.sanitize_diagnostic(once, max_len=None)
    for needle in forbidden:
        assert needle not in once, f"{name}: leaked {needle!r} in {once!r}"
    assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"
    assert "]]" not in once, f"{name}: double closing bracket in {once!r}"
    return once


def test_python310_ast_future_annotations_and_no_prod_assert():
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 10))
    assert any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_keyboard_interrupt_returns_130_and_helpers_propagate(monkeypatch):
    def boom(_raw, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "_safe_home", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(sys, "stdin", type("Tty", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(mod, "_resolve_executable", lambda _name: "/usr/bin/true")
    assert mod.main([]) == 130

    monkeypatch.setattr(mod, "_validate_path_str", boom)
    with pytest.raises(KeyboardInterrupt):
        mod._read_regular_bytes("/tmp/unused")


def test_safe_io_and_home_validation(tmp_path, monkeypatch):
    good = tmp_path / "collector.py"
    good.write_bytes(b"print('ok')\n")
    assert mod._read_regular_bytes(good) == b"print('ok')\n"
    assert mod._verify_regular_file(good) == good

    link = tmp_path / "link.py"
    link.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod._read_regular_bytes(link)
    with pytest.raises(ValueError, match="symlink"):
        mod._verify_regular_file(link)

    with pytest.raises(ValueError, match="regular file"):
        mod._read_regular_bytes(tmp_path)
    with pytest.raises(ValueError, match="regular file"):
        mod._verify_regular_file(tmp_path)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.py"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="regular file"):
            mod._read_regular_bytes(fifo)
        with pytest.raises(ValueError, match="regular file"):
            mod._verify_regular_file(fifo)

    big = tmp_path / "big.py"
    big.write_bytes(b"x" * 128)
    with pytest.raises(ValueError, match="exceeds"):
        mod._read_regular_bytes(big, max_bytes=64)
    with pytest.raises(ValueError, match="exceeds"):
        mod._verify_regular_file(big, max_bytes=64)

    monkeypatch.setattr(os, "environ", {"HOME": str(tmp_path)})
    assert mod._safe_home() == tmp_path

    for bad_home in (
        None,
        "",
        "relative/home",
        "-leading",
        str(tmp_path / "a" / ".." / "b"),
        "/" + "a" * mod.MAX_HOME_LEN,
        "/" + "\u00e9" * (mod.MAX_HOME_LEN // 2 + 1),
        "/tmp/bad\x00dir",
        "/tmp/bad\ndir",
        "/tmp/bad\x1bdir",
        "/tmp/bad\u202edir",
        "/tmp/bad\ud800dir",
        "/tmp/bad\udfffdir",
    ):
        env = {} if bad_home is None else {"HOME": bad_home}
        monkeypatch.setattr(os, "environ", env)
        with pytest.raises(ValueError):
            mod._safe_home()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "-broker",
        "a/../b",
        "a" * (mod.MAX_PATH_LEN + 1),
        "\u00e9" * (mod.MAX_PATH_LEN // 2 + 1),
        "p\x00q",
        "p\nq",
        "p\u202eq",
        "p\ud800q",
        "p\udfffq",
    ],
)
def test_validate_path_str_rejects_unsafe(bad_path):
    with pytest.raises(ValueError):
        mod._validate_path_str(bad_path, label="path")


@pytest.mark.parametrize(
    "payload",
    [
        '{"a":1,"a":2}',
        '{"n":' + ("9" * (mod.MAX_JSON_INT_DIGITS + 1)) + "}",
        '{"n":1e500}',
        '{"n":NaN}',
        '{"n":Infinity}',
        '{"n":-Infinity}',
        "[" * 2000 + "]" * 2000,
        " " * (mod.MAX_JSON_BYTES + 1),
        '{"bad\\u0000key":1}',
        '{"bad\\u202ekey":1}',
        '{"bad\\ud800key":1}',
    ],
)
def test_load_json_strict_rejects_bad_payloads(payload):
    with pytest.raises(ValueError):
        mod._load_json_strict(payload)


def test_strict_int_rejects_bool():
    assert mod._is_strict_int(1) is True
    assert mod._is_strict_int(0) is True
    assert mod._is_strict_int(True) is False
    assert mod._is_strict_int(False) is False


def test_subprocess_guards_timeout_reap_devnull_truncation_and_replace(tmp_path):
    with pytest.raises(ValueError):
        mod._run_subprocess([sys.executable, "-c", "pass"], timeout=0)
    with pytest.raises(ValueError):
        mod._run_subprocess([sys.executable, "-c", "pass"], timeout=float("nan"))

    # Child reading stdin sees immediate EOF (DEVNULL), emits invalid UTF-8.
    rc, out, err, trunc = mod._run_subprocess(
        [
            sys.executable,
            "-c",
            "import sys; d = sys.stdin.read(); sys.stdout.buffer.write(b'ok:' + d.encode() + b'\\xff'); "
            "sys.stderr.buffer.write(b'e\\xfe')",
        ],
        timeout=5.0,
        capture_stdout=True,
        capture_stderr=True,
    )
    assert rc == 0
    assert out == "ok:\ufffd"
    assert err == "e\ufffd"
    assert trunc is False

    # Bounded output capture sets truncated=True.
    rc, out, _err, trunc = mod._run_subprocess(
        [sys.executable, "-c", "print('a' * 2048)"],
        timeout=5.0,
        capture_stdout=True,
        max_output_bytes=128,
    )
    assert rc == 0
    assert trunc is True
    assert len(out) <= 129

    # Timeout reaps entire process group including background grandchild.
    pid_file = tmp_path / "grandchild.pid"
    child_code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        mod._run_subprocess([sys.executable, "-c", child_code], timeout=0.5)
    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.05)
    if alive:
        try:
            os.kill(grandchild_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    assert not alive, f"grandchild pid {grandchild_pid} survived killpg reap"


def test_main_links_nontty_and_sanitized_uuid_error(capsys):
    assert mod.main(["--links"]) == 0
    out = capsys.readouterr().out
    for line in mod.URLS:
        assert line in out

    with pytest.raises(SystemExit) as exc:
        mod.main(["--notify-agent", "bad\x1b[31m" + _join("to", "ken=zz99secret")])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "zz99secret" not in err


def test_main_full_enrollment_and_notify_receipts(tmp_path, monkeypatch, capsys):
    agent_id = str(uuid4())
    successor_id = str(uuid4())
    collector = tmp_path / mod.COLLECTOR_RELPATH
    collector.parent.mkdir(parents=True)
    collector.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")

    broker = tmp_path / "broker"
    broker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    broker.chmod(0o755)
    paseo = tmp_path / "paseo"
    paseo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    paseo.chmod(0o755)

    env_map = {
        "HOME": str(tmp_path),
        "PATH": str(tmp_path),
        "PASEO_AGENT_ID": "caller-id",
        "PASEO_AGENT_CWD": "/tmp/caller",
        "PASEO_WORKSPACE_ID": "ws-id",
        mod.SECRET: _join("csp_live_", "should_be_stripped_123"),
    }
    monkeypatch.setattr(os, "environ", env_map)
    monkeypatch.setattr(sys, "stdin", type("Tty", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(
        mod,
        "_resolve_executable",
        lambda name: str(broker) if name == "sudo-secretspec" else (str(paseo) if name == "paseo" else None),
    )

    calls: list[tuple[list[str], dict[str, str] | None]] = []
    verify_results = iter([1, 0])
    receipt_payload = json.dumps(
        {
            "agentId": successor_id,
            "status": "queued",
            "note": _join("ok \x1b[31m", "to", "ken=leak99val"),
        }
    )

    def fake_run(cmd, *, env=None, timeout=0, capture_stdout=False, capture_stderr=False, interactive=False, max_output_bytes=0):
        calls.append((cmd, env))
        if cmd[0] == str(broker):
            assert env is not None and mod.SECRET not in env
            assert not interactive
            return next(verify_results), "", "", False
        if len(cmd) > 2 and cmd[2] == str(collector):
            assert interactive is True
            assert env is not None and mod.SECRET not in env
            return 0, "", "", False
        assert cmd[0] == str(paseo)
        assert env is not None
        for stripped in mod._STRIPPED_PASEO_ENV:
            assert stripped not in env
        assert not interactive
        return 5, receipt_payload, _join("warn \x1b[32m", "Bea", "rer z9sec88tok"), False

    monkeypatch.setattr(mod, "_run_subprocess", fake_run)
    rc = mod.main(["--notify-agent", agent_id])
    assert rc == 0
    captured = capsys.readouterr()
    assert "\x1b" not in captured.out
    assert "\x1b" not in captured.err
    assert "leak99val" not in captured.out
    assert "z9sec88tok" not in captured.err
    assert successor_id in captured.out
    assert len(calls) == 4


def test_validate_receipt_edge_cases():
    uid = str(uuid4())
    ok, disp = mod._validate_receipt(json.dumps({"agentId": uid, "status": "sent"}), truncated=False)
    assert ok is True
    assert uid in disp

    sec = _join("Zz", "Secret", "99Val")
    ok, disp = mod._validate_receipt(
        json.dumps({"agentId": uid, "status": "queued", _join("api_", "key"): sec}),
        truncated=False,
    )
    assert ok is True
    assert sec not in disp

    for raw, trunc in (
        (json.dumps({"agentId": uid, "status": "sent"}), True),
        ('{"agentId":"' + uid + '","status":"sent","agentId":"' + uid + '"}', False),
        ('{"agentId":"not-a-uuid","status":"sent"}', False),
        (json.dumps({"agentId": uid, "status": "failed"}), False),
        (json.dumps({"agentId": uid, "status": True}), False),
        ("not-json \x1b[31m" + _join("to", "ken=", sec), False),
        ("[]", False),
    ):
        ok, disp = mod._validate_receipt(raw, truncated=trunc)
        assert ok is False
        assert "\x1b" not in disp
        assert sec not in disp


def test_verified_rejects_unsafe_broker_and_sanitizes_stderr(monkeypatch, capsys):
    with pytest.raises(ValueError):
        mod.verified("-bad-broker")

    monkeypatch.setattr(
        mod,
        "_run_subprocess",
        lambda *a, **kw: (1, "", _join("err \x1b[31m", "csp_live_", "abc123def456"), False),
    )
    assert mod.verified("/usr/bin/true") is False
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "abc123def456" not in err

    monkeypatch.setattr(
        mod,
        "_run_subprocess",
        lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(["x"], 1)),
    )
    assert mod.verified("/usr/bin/true") is False
    assert "Timed out" in capsys.readouterr().err


def test_redacts_all_secret_classes_and_is_idempotent():
    red = "[REDACTED]"
    sec = _join("S3cr", "etVal", "987654")
    sec2 = _join("AltS", "ecret", "445566")
    cases = [
        ("pem_rsa", _join("-----BE", "GIN RSA PRIVATE KEY-----\nabc123\n-----E", "ND RSA PRIVATE KEY-----"), ["abc123"]),
        ("pem_openssh", _join("-----BE", "GIN OPENSSH PRIVATE KEY-----\nxyz987\n-----E", "ND OPENSSH PRIVATE KEY-----"), ["xyz987"]),
        ("pem_trunc", _join("-----BE", "GIN PRIVATE KEY-----\n", sec), [sec]),
        ("ppk_r_only", _join("PuTTY-User-", "Key-File-3: ssh-ed25519\rEncryption: none\rComment: ", sec, "\rPrivate-", "Lines: 1\r", sec2, "\rPrivate-", "MAC: deadbeef0123"), [sec, sec2, "deadbeef0123"]),
        ("ppk_partial_hdrless", _join("Public-", "Lines: 1\\nAAAAC3Nza\\nPrivate-", "Lines: 1\\n", sec), [sec]),
        ("ppk_bad_tail_hdrless", _join("Private-", "Lines: 1\\n", sec, "\\nPrivate-", "MAC: deadbeefXYZ"), [sec, "deadbeefXYZ"]),
        (
            "ppk_v3_r_only_hdrless",
            _join(
                "Encryption: none\\rComment: ", sec,
                "\\rPublic-", "Lines: 1\\rAAAAC3\\rPrivate-", "Lines: 1\\r", sec2,
                "\\rPrivate-", "MAC: cafe0123",
            ),
            [sec, sec2, "cafe0123"],
        ),
        ("ppk_v3_r_only_mac", _join("AAAA", sec, "\\rPrivate-", "MAC: deadbeef0123"), [sec, "deadbeef0123"]),
        ("ppk_v3_r_only_mac_hash", _join("AAAA", sec, "\\rPrivate-", "Hash: deadbeef0123"), [sec, "deadbeef0123"]),
        ("ppk_json_escaped", _join('{"k":"Private-', "Lines: 1\\n", sec, "\\nPrivate-", 'MAC: deadbeefXYZ\\"}'), [sec, "deadbeefXYZ"]),
        ("der_b64_pkcs8_80", _join("key=", "MIIE", "AAAA", "A" * 72), ["MIIE"]),
        ("der_b64_mc4", _join("k=", "MC4", "CAQAw", "B" * 52), ["MC4CAQAw"]),
        ("age_secret_41", _join("AGE-", "SEC", "RET-", "KEY-1", "Q" * 25), ["Q" * 20]),
        ("age_secret_59", _join("AGE-", "SEC", "RET-", "KEY-1", "P" * 59), ["P" * 20]),
        ("age_secret_lower", _join("age-", "sec", "ret-", "key-1", "z" * 41), ["z" * 20]),
        ("slack_xoxb", _join("xo", "xb-123456-abcdef99"), ["123456-abcdef99"]),
        ("slack_wh_short", _join("https://hoo", "ks.sla", "ck.com/ser", "vices/T1/B2/abc"), ["T1/B2/abc"]),
        ("slack_gov", _join("https://hoo", "ks.sla", "ck-gov.com/ser", "vices/T123/B456/", sec), [sec]),
        ("discord_full", _join("https://dis", "cord.com/api/web", "hooks/1234567890/", sec), [sec, "1234567890"]),
        ("discord_rel", _join("/api/web", "hooks/123456789012345678/", sec), [sec, "123456789012345678"]),
        ("discord_rel_v9", _join("/api/v9/web", "hooks/123456789012345678/", sec), [sec, "123456789012345678"]),
        ("discord_rel_short", _join("/api/web", "hooks/12/AbCd12"), ["AbCd12", "12"]),
        ("discord_rel_pct", _join("%2fapi%2fv10%2fweb", "hooks%2f12345%2f", sec), [sec, "12345"]),
        ("gh_pat", _join("g", "hp_", "A" * 20), ["A" * 16]),
        ("aws_akia", _join("A", "KIA", "0123456789ABCDEF"), ["0123456789ABCDEF"]),
        ("csp_live", _join("csp_", "live_", sec), [sec]),
        ("jwt", _join("ey", "Jabcdefghij", ".", "klmnopqrstu", ".", "vwxyz123456"), ["klmnopqrstu"]),
        ("digest", _join("Authori", "zation: Di", "gest user", 'name="alice", res', 'ponse="', sec, '"'), [sec, "alice"]),
        ("digest_standalone", _join("Di", "gest user", 'name="alice", no', 'nce="', sec, '"'), [sec, "alice"]),
        ("dbl_bracket_digest", _join("Di", "gest [", red, "] ", sec), [sec]),
        ("dbl_bracket_digest_only", _join("Di", "gest [", red, "]"), []),
        ("env_tok", _join("API_TO", "KEN=", sec), [sec]),
        ("env_export_tok", _join("export TO", "KEN=", sec), [sec]),
        ("env_export_quoted", _join('export "TO', "KEN=", sec, '"'), [sec]),
        ("yaml_pw", _join("pass", "word: ", sec), [sec]),
        ("json_tok", _join('{"to', 'ken":"', sec, '"}'), [sec]),
        ("json_pw", _join('{"pass', 'word":"', sec, '"}'), [sec]),
        ("json_esc_kv", _join('{\\"to', 'ken\\":\\"', sec, '\\"}'), [sec]),
        ("json_esc_kv_dbl", _join('{\\\\"to', 'ken\\\\":\\\\"', sec, '\\\\"}'), [sec]),
        ("cli_u", _join("cu", "rl -", "u alice:", sec), ["alice", sec]),
        ("cli_u_spaced", _join("cu", "rl -", "u alice : ", sec), ["alice", sec]),
        ("cli_u_quoted", _join("cu", "rl -", 'u "alice:', sec, '"'), ["alice", sec]),
        ("crlf_hdr", _join("ok\r\nX-API-", "Key: ", sec, "\r\nX-Other: fine"), [sec]),
        ("crlf_hdr_esc", _join("ok\\r\\nX-Auth-", "Token: ", sec, "\\r\\nX-Other: fine"), [sec]),
        ("hdr_x_auth_token_nocolon", _join("X-Auth-", "Token ", sec), [sec]),
        ("ovh_app", _join("X-OVH-", "Application: ", sec), [sec]),
        ("ovh_consumer", _join("X-OVH-", "Consumer ", sec), [sec]),
        ("ovh_sig", _join("X-OVH-", "Signature: ", sec), [sec]),
        ("ovh_tok", _join("X-OVH-", "Token: ", sec), [sec]),
        ("prose_bearer", _join("Bea", "rer ", sec), [sec]),
        ("prose_tok", _join("access to", "ken is ", sec), [sec]),
        ("trail_q_dot_space", _join("https://example.com?to", "ken=", sec, ". Done"), [sec]),
        ("dbl_slash_eq_red_sp", _join("//=", red, " ", sec, "@example.com"), [sec]),
        ("red_smug_pct_slash", _join("https://", red, "%2f", sec, "@example.com/p"), [sec]),
        ("red_smug_pct_slash_kv", _join("to", "ken=", red, "%2f", sec), [sec]),
        ("red_smug_at_slash_sp", _join("https://", red, "@ /", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_pct", _join("https://", red, "%2f@/", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_pct2", _join("https://", red, "%252f%2540", sec), [sec]),
        ("red_smug_at_slash_kv", _join("to", "ken=", red, "@/", sec), [sec]),
        ("red_smug_at_slash_rev", _join(sec, " @/ ", red), [sec]),
        ("red_at_bare_tok_tight", _join(red, "@", sec), [sec]),
        ("red_at_bare_tok_pct", _join(red, "%40", sec), [sec]),
        ("red_at_bare_tok_trail_sp", _join(red, " ", sec, " @"), [sec]),
        ("red_at_bare_tok_chain", _join(red, " @ ", sec, " @example.com"), [sec]),
        ("https_sp_at_colon_sp", _join("https://alice: ", sec, "@example.com"), ["alice", sec]),
        ("https_sp_at_colon_both_sp", _join("https://alice: ", sec, " @example.com"), ["alice", sec]),
        ("https_sp_at_two_tok", _join("https://alice ", sec, "@example.com"), ["alice", sec]),
        ("enc1_userinfo_pw", _join("https%3a%2f%2falice%3a", sec, "%40example.com"), ["alice", sec]),
        ("enc1_userinfo_pw_upper", _join("https%3A%2F%2Falice%3A", sec, "%40example.com"), ["alice", sec]),
        ("enc2_userinfo_pw", _join("https%253a%252f%252falice%253a", sec, "%2540example.com"), ["alice", sec]),
        ("enc2_userinfo_pw_upper", _join("https%253A%252F%252Falice%253A", sec, "%2540example.com"), ["alice", sec]),
        ("slash_only_pw_bare_spcol", _join("alice :/@db"), ["alice"]),
        ("slash_only_pw_bare_dblcol", _join("alice:://@example.com"), ["alice"]),
        ("slash_only_pw_bare_sp_sl", _join("alice: / @db"), ["alice"]),
        ("slash_only_pw_bare_sec", _join("alice:/@", sec), ["alice", sec]),
        ("at_slash_bare_uri_noslash", _join("https://@", sec, "/"), [sec]),
        ("at_slash_bare_uri_sp", _join("https://@ / ", sec), [sec]),
        ("at_slash_bare_uri_path", _join("https://example.com/", sec, "@/"), [sec]),
        ("at_slash_bare_pct_uri_noslash", _join("https%3a%2f%2f%40", sec, "%2f"), [sec]),
        ("at_slash_bare_raw_slash", _join("/", sec, "@/"), [sec]),
        ("at_slash_bare_raw_sp", _join(sec, " @/"), [sec]),
        ("at_slash_bare_raw_aftsp", _join(sec, "@ /"), [sec]),
        ("at_slash_bare_raw_pct", _join(sec, "%40%2f"), [sec]),
    ]
    for name, raw, forbidden in cases:
        _assert_redacted(name, raw, forbidden)

    # Anchored prefix_redacted_start must NOT swallow harmless text between an earlier [REDACTED] and %2f.
    anchored_inp = _join(red, " harmless https://", red, "%2f", sec, "@example.com/p")
    anchored_out = mod.sanitize_diagnostic(anchored_inp, max_len=None)
    assert "harmless" in anchored_out
    assert sec not in anchored_out
    assert mod.sanitize_diagnostic(anchored_out, max_len=None) == anchored_out

    # DER PKCS#8 length boundary: 79 chars preserved, 80 chars redacted.
    assert "MIIE" in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 71), max_len=None)
    assert "MIIE" not in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 72), max_len=None)

    # Bracketed CLI/scheme forms preserve outer unmatched closing bracket idempotently.
    for inp, expected in (
        (_join("[cu", "rl -", "u ", red, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u alice:", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u ", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[Bea", "rer ", red, "]"), _join("[Bea", "rer ", red, "]")),
        (_join("[Author", "ization: Bea", "rer ", red, "]"), _join("[Author", "ization: Bea", "rer ", red, "]")),
        (_join("cu", "rl -", "u ", red, "]"), _join("cu", "rl -", "u ", red, "]")),
        (_join("[https://example.com?to", "ken=", sec, "]"), _join("[https://example.com?to", "ken=", red, "]")),
    ):
        once = mod.sanitize_diagnostic(inp, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert once == expected, f"bracket form {inp!r} -> {once!r} != {expected!r}"
        assert twice == expected, f"bracket form not idempotent: {once!r} != {twice!r}"


def test_load_json_strict_handles_recursion_error(monkeypatch):
    def boom(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", boom)
    with pytest.raises(ValueError, match="nesting depth"):
        mod._load_json_strict("{}")


def test_ansi_controls_surrogates_truncation_and_preservation():
    red = "[REDACTED]"
    dirty = (
        "\x1b]0;evil\x07\x1bP1;dcs\x1b\\\x1b[31m"
        + "\u202e\u2066\u200b\ufeff\ud800\udfff\x00\x07\x7f\x9b31m"
        + "hello"
    )
    assert mod.sanitize_diagnostic(dirty, max_len=None) == "hello"

    for safe in (
        "https://example.com/docs/@alice/guide?page=2",
        "https://example.com:8443/@alice/post",
        "contact alice@example.com for details",
        "see https://example.com contact alice@example.com",
        "email:alice@example.com",
        "mailto:alice@example.com",
        "python -u app.py && sort -u items.txt",
        "git push -u origin main",
        "git@github.com:org/repo.git",
        '{"a":["' + red + '"]}',
        _join("X-Auth-", "Token is missing"),
        _join("X-Ovh-", "Timestamp: 1700000000"),
        _join("the to", "ken / key is missing"),
        _join("the to", "ken count is 42 items"),
        _join("to", "ken=", red, " --verbose"),
        _join("to", "ken_count=42"),
        _join("my-to", "ken-name=keep"),
        "Encryption: AES-256\\nComment: benign note",
        "https://@example.com/path",
        "https://" + red + "@example.com/path",
    ):
        assert mod.sanitize_diagnostic(safe, max_len=None) == safe

    assert "keep" not in mod.sanitize_diagnostic(_join("my-to", "ken=keep"), max_len=None)

    # Truncation must never split [REDACTED] or combining sequences.
    cut_red = mod._truncate_safe("ab " + red + " cd", 8)
    assert "[R" not in cut_red and cut_red.endswith("...")
    cut_comb = mod._truncate_safe("ae\u0301e\u0301x", 5)
    assert cut_comb == "a..."
    cut_full_comb = mod._truncate_safe("e\u0301e\u0301e\u0301", 5)
    assert cut_full_comb == "e\u0301..."


def test_sanitizer_50k_timings_under_50ms():
    probes = {
        "plain": "a" * 50000,
        "lbrackets": "[" * 50000,
        "lrbrackets": "[" * 25000 + "]" * 25000,
        "ats": "@" * 50000,
        "at_sp": "@ " * 25000,
        "dbl_slash": "//" * 25000,
        "scheme_only": "://" * 16600,
        "pct40": "%40" * 16600,
        "pct2f": "%2f" * 16600,
        "esc_q": '\\"' * 25000,
        "colons": ":" * 50000,
        "equals": "=" * 50000,
        "dashes": "-" * 50000,
        "tok_sp": _join("to", "ken ") * 8300,
        "bearer_sp": _join("Bea", "rer ") * 7100,
        "digest_sp": _join("Di", "gest ") * 7100,
        "curl_u_sp": _join("cu", "rl -u ") * 6200,
        "pub_lines": _join("Public-", "Lines: 1\n") * 3300,
        "priv_mac": _join("Private-", "MAC: ") * 3800,
        "one_at": "x" * 25000 + "@" + "y" * 25000,
        "csi": "\x1b[" * 25000,
        "osc": "\x1b]" * 25000,
        "surrogate": "\ud800" * 50000,
        "red_rep": "[REDACTED]" * 5000,
        "red_at": "[REDACTED]@" * 4500,
        "red_pct2f": "[REDACTED]%2f" * 3800,
        "https_rep": "https://" * 6200,
        "qs_rep": "a=1&" * 12500,
        "dbl_slash_tok": "//a " * 12500 + "@",
    }
    slow: list[str] = []
    for name, payload in probes.items():
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            mod.sanitize_diagnostic(payload, max_len=None)
            samples.append(time.perf_counter() - t0)
        med = statistics.median(samples)
        if med >= 0.05:
            slow.append(f"{name}={med:.4f}s")
    assert not slow, f"50k probes exceeded 0.05s: {', '.join(slow)}"
