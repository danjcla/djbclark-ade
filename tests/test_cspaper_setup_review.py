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
        ("dbl_slash_eq_sp_red_sp", _join("//= ", red, " ", sec, "@example.com/p"), [sec]),
        ("dbl_slash_eq_tab_red_sp", _join("//=\t", red, " ", sec, "@example.com/p"), [sec]),
        ("dbl_slash_eq_sp_red_sp_noat", _join("//= ", red, " ", sec), [sec]),
        ("dbl_slash_eq_red_sp_noat", _join("//=", red, " ", sec), [sec]),
        ("dbl_slash_eq_sp_red_red_sp", _join("url=//= ", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("dbl_slash_eq_sp_red_mid_sp", _join("url=//= ", red, " ", sec, " ", red, "@example.com/p"), [sec]),
        ("dbl_slash_eq_red_mid_sp", _join("url=//=", red, " ", sec, " ", red, "@example.com/p"), [sec]),
        ("dbl_slash_eq_sp_red_only", _join("//= ", red), []),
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
        ("cookie_hdr", _join("Coo", "kie: sess=", sec, "; other=1"), [sec]),
        ("set_cookie_hdr", _join("Set-Coo", "kie: sid=", sec, "; Path=/; HttpOnly"), [sec]),
        ("set_cookie_quoted", _join("Set-Coo", 'kie: sid="', sec, '"; Path=/; HttpOnly'), [sec]),
        ("cookie_crlf", _join("ok\r\nCoo", "kie: sess=", sec, "; a=1\r\nX-Ok: 1"), [sec]),
        ("cookie_crlf_esc", _join("ok\\r\\nSet-Coo", "kie: sid=", sec, "; Path=/\\r\\nX-Ok: 1"), [sec]),
        ("cookie_pct_crlf", _join("Coo", "kie:%20sid=", sec, ";a=1%0d%0aX-Ok:%201"), [sec]),
        ("cookie_crlf_next_sens", _join("ok\r\nCoo", "kie: sess=", sec, "\r\nX-API-K", "ey: ", sec2), [sec, sec2]),
        ("cookie_comma", _join("Set-Coo", "kie: sid=", sec, ", other=2"), [sec]),
        ("cookie_smug_after_red", _join("Coo", "kie: ", red, "; sid=", sec), [sec]),
        ("cookie_json", _join('{"Coo', 'kie":"sess=', sec, '"}'), [sec]),
        ("cookie_pydict", _join("headers={'Coo", "kie': 'sess=", sec, "'}"), [sec]),
        ("cookie_curl_h", _join('-H "Coo', "kie: sid=", sec, '; x=1"'), [sec]),
        ("ovh_consumer_key", _join("OVH_CONSU", "MER_KEY=", sec), [sec]),
        ("ovh_cons_key_q", _join('{"consu', 'merKey":"', sec, '"}'), [sec]),
        ("ovh_cons_key_esc", _join('{\\"consu', 'merKey\\":\\"', sec, '\\"}'), [sec]),
        ("ovh_cons_key_yaml", _join("consu", "merKey: ", sec), [sec]),
        ("ovh_cons_key_query", _join("https://example.com?consu", "mer_key=", sec), [sec]),
        ("ovh_app_key", _join("OVH_APPLI", "CATION_KEY=", sec), [sec]),
        ("ovh_app_key_q", _join('{"appli', 'cationKey":"', sec, '"}'), [sec]),
        ("ovh_app_key_esc", _join('{\\"appli', 'cationKey\\":\\"', sec, '\\"}'), [sec]),
        ("ovh_app_key_yaml_ovh", _join("ovh_appli", "cation_key: ", sec), [sec]),
        ("ovh_app_key_query_ovh", _join("https://example.com?ovh_appli", "cation_key=", sec), [sec]),
        ("red_smug_at_slash_nosl", _join("https://", red, "@", sec, "/p"), [sec]),
        ("red_smug_at_slash_pct40", _join("https://", red, "%40", sec, "/p"), [sec]),
        ("red_smug_at_slash_hdr", _join("https://", red, "@ /", sec), [sec]),
        ("red_smug_slash_mid", _join("https://", red, "/", sec, "/x@example.com/p"), [sec]),
        ("red_smug_slash_host", _join("https://", red, "/", sec, "@example.com/p"), [sec]),
        ("red_smug_slash_dbl_red", _join("https://", red, "/", sec, "/", red, "@example.com/p"), [sec]),
        ("red_smug_slash_bare", _join(red, "/", sec, "@example.com/p"), [sec]),
        ("red_smug_tok_sp", _join("to", "ken=", red, " ", sec), [sec]),
        ("red_smug_tok_sp_yaml", _join("to", "ken: ", red, " ", sec), [sec]),
        ("red_smug_tok_sp_apikey", _join("api_k", "ey=", red, " ", sec), [sec]),
        ("red_smug_tok_sp_bearer", _join("Bea", "rer ", red, " ", sec), [sec]),
        ("red_smug_tok_sp_chain", _join("to", "ken=", red, " ", red, " ", sec, " --verbose"), [sec]),
        ("red_smug_tok_sp_uri", _join("https://example.com?to", "ken=", red, " ", sec), [sec]),
        ("red_smug_tok_sp_uri_pct", _join("https://example.com?to", "ken=", red, "%20", sec), [sec]),
        ("red_smug_tok_sp_uri_amp", _join("https://example.com?to", "ken=", red, "%20", sec, "&ok=1"), [sec]),
        ("red_smug_stop_no_swallow", _join("to", "ken=", red, " is to", "ken=", sec), [sec]),
        ("red_smug_stop_hdr_no_swallow", _join("to", "ken=", red, " X-API-K", "ey: ", sec), [sec]),
        ("eq_dbl_slash_red_red_sp", _join("url=//", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_bare", _join("=//", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_sl", _join("=//", red, "/", red, " ", sec, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_mid", _join("url=//", red, " ", sec, " ", red, "@example.com/p"), [sec]),
        ("eq_dbl_slash_red_red_sp_noat", _join("=//", red, " ", red, " ", sec), [sec]),
        ("eq_dbl_slash_red_red_only", _join("=//", red, " ", red), []),
        ("slash_only_pw_bare_colon1", _join("https://alice:/", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare_colon1_bare", _join("alice:/", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare_colon2", _join("https://alice: /", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare_colon2_bare", _join("alice::/", sec, "@example.com/p"), ["alice", sec]),
        ("slash_only_pw_bare", _join("/", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_sp", _join("foo /", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_triple", _join("https:///", sec, "@example.com/p"), [sec]),
        ("cli_bearer_dbl_slash_red_red", _join("--oauth2-bea", "rer //", red, " ", red, " ", sec, "@example.com"), [sec]),
        ("cli_bearer_dbl_slash_red_red_sp", _join("--bea", "rer ", red, "//", red, " ", sec), [sec]),
        ("cli_bearer_dbl_slash_red_red_eq", _join("--oauth2-bea", "rer=//", red, " ", red, " ", sec), [sec]),
        ("cli_bearer_dbl_slash_prose", _join("Bea", "rer //", red, " ", red, " ", sec), [sec]),
        ("cli_bearer_dbl_slash_hdr", _join("Authori", "zation: Bea", "rer //", red, " ", red, " ", sec, "@example.com"), [sec]),
        ("ppk_mac_only_32", _join("Private-", "MAC: ", "01234567", "89abcdef", "01234567", "89abcdef"), [_join("01234567", "89abcdef", "01234567", "89abcdef")]),
        ("ppk_mac_only_64", _join("Private-", "MAC: ", "01234567", "89abcdef" * 3, "fedcba98", "76543210" * 3), [_join("01234567", "89abcdef" * 3, "fedcba98", "76543210" * 3)]),
        ("ppk_mac_prefix_64", _join("err Private-", "MAC: ", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_mac_json_32", _join('{"Private-', 'MAC":"', "01234567", "89abcdef" * 3, '"}'), [_join("01234567", "89abcdef" * 3)]),
        ("ppk_mac_eq_64", _join("Private-", "MAC=", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_mac_us_yaml_32", _join("private_", "mac: ", "01234567", "89abcdef" * 3), [_join("01234567", "89abcdef" * 3)]),
        ("ppk_mac_sp_32", _join("Private-", "MAC ", "01234567", "89abcdef" * 3), [_join("01234567", "89abcdef" * 3)]),
        ("ppk_mac_nl_64", _join("Private-", "MAC:\n", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_mac_pct1_64", _join("Private-", "MAC%3A%20", "01234567", "89abcdef" * 7), [_join("01234567", "89abcdef" * 7)]),
        ("ppk_hash_only_32", _join("Private-", "Hash: ", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("ppk_hash_only_64", _join("Private-", "Hash: ", "fedcba98", "76543210" * 7), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_prefix_64", _join("err Private-", "Hash: ", "fedcba98", "76543210" * 7), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_json_64", _join('{"Private-', 'Hash":"', "fedcba98", "76543210" * 7, '"}'), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_eq_32", _join("Private-", "Hash=", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("ppk_hash_sp_64", _join("Private-", "Hash ", "fedcba98", "76543210" * 7), [_join("fedcba98", "76543210" * 7)]),
        ("ppk_hash_nl_32", _join("Private-", "Hash:\n", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("ppk_hash_pct2_32", _join("Private-", "Hash%253A%2520", "fedcba98", "76543210" * 3), [_join("fedcba98", "76543210" * 3)]),
        ("slash_only_pw_bare_colon2_u", _join("u:", sec, "/x@example.com/p"), ["u:", sec]),
        ("slash_only_pw_bare_colon2_sp", _join("u: ", sec, "/x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_dblsl", _join("u:", sec, "//x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_2seg", _join("u:", sec, "/a/b@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_pfx", _join("err u:", sec, "/x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_https", _join("https://u:", sec, "/x@example.com/p"), [sec]),
        ("enc1_tok", _join("to", "ken%3D", sec), [sec]),
        ("enc1_tok_amp", _join("to", "ken%3D", sec, "%26ok=1"), [sec]),
        ("enc1_tok_colon", _join("to", "ken%3A%20", sec), [sec]),
        ("enc1_tok_json", _join("%22to", "ken%22%3A%22", sec, "%22"), [sec]),
        ("enc1_tok_paren", _join("%28to", "ken%3D", sec, "%29"), [sec]),
        ("enc1_tok_brack", _join("%5Bto", "ken%3D", sec, "%5D"), [sec]),
        ("enc1_tok_smug", _join("to", "ken%3D", red, "%20", sec), [sec]),
        ("enc1_tok_stop_next", _join("to", "ken%3D", red, "%20is%20to", "ken%3D", sec), [sec]),
        ("enc2_tok", _join("to", "ken%253D", sec), [sec]),
        ("enc2_tok_q", _join("https://example.com%3fto", "ken%253d", sec), [sec]),
        ("enc2_tok_q2", _join("https://example.com%253fto", "ken%253D", sec), [sec]),
        ("enc2_tok_amp", _join("a=1%2526to", "ken%253D", sec), [sec]),
        ("enc2_tok_colon", _join("to", "ken%253A%2520", sec), [sec]),
        ("enc2_tok_json", _join("%2522to", "ken%2522%253A%2522", sec, "%2522"), [sec]),
        ("enc2_tok_smug", _join("to", "ken%253D", red, "%2520", sec), [sec]),
        ("enc2_tok_stop_next", _join("to", "ken%253D", red, "%2520is%2520to", "ken%253D", sec), [sec]),
        ("enc1_bearer", _join("Authori", "zation%3A%20Bea", "rer%20", sec), [sec]),
        ("enc1_bearer_bare", _join("Bea", "rer%20", sec), [sec]),
        ("enc1_bearer_crlf", _join("Authori", "zation%3A%20Bea", "rer%20", sec, "%0D%0AX-Ok%3A%201"), [sec]),
        ("enc1_bearer_nocolon", _join("Authori", "zation%20Bea", "rer%20", sec), [sec]),
        ("enc1_bearer_smug", _join("Bea", "rer%20", red, "%20", sec), [sec]),
        ("enc1_digest_hdr", _join("Authori", "zation%3A%20Di", "gest%20user", "name%3D%22alice%22%2C%20res", "ponse%3D%22", sec, "%22"), [sec, "alice"]),
        ("enc2_bearer", _join("Authori", "zation%253A%2520Bea", "rer%2520", sec), [sec]),
        ("enc2_bearer_bare", _join("Bea", "rer%2520", sec), [sec]),
        ("enc2_bearer_crlf", _join("Authori", "zation%253A%2520Bea", "rer%2520", sec, "%250D%250AX-Ok%253A%25201"), [sec]),
        ("enc2_bearer_nocolon", _join("Authori", "zation%2520Bea", "rer%2520", sec), [sec]),
        ("enc2_bearer_smug", _join("Bea", "rer%2520", red, "%2520", sec), [sec]),
        ("enc2_digest_hdr", _join("Authori", "zation%253A%2520Di", "gest%2520user", "name%253D%2522alice%2522%252C%2520res", "ponse%253D%2522", sec, "%2522"), [sec, "alice"]),
        ("enc1_cookie", _join("Coo", "kie%3A%20sid%3D", sec), [sec]),
        ("enc1_cookie_set", _join("Set-Coo", "kie%3A%20sid%3D", sec, "%3B%20Path%3D%2F"), [sec]),
        ("enc1_cookie_crlf", _join("Coo", "kie%3A%20sid%3D", sec, "%0D%0AX-Ok%3A%201"), [sec]),
        ("enc1_cookie_crlf_sens", _join("Coo", "kie%3A%20sid%3D", sec, "%0D%0AX-API-K", "ey%3A%20", sec2), [sec, sec2]),
        ("enc1_cookie_json", _join("%22Coo", "kie%22%3A%22sid%3D", sec, "%22"), [sec]),
        ("enc1_cookie_smug", _join("Coo", "kie%3A%20", red, "%3B%20sid%3D", sec), [sec]),
        ("enc2_cookie", _join("Coo", "kie%253A%2520sid%253D", sec), [sec]),
        ("enc2_cookie_set", _join("Set-Coo", "kie%253A%2520sid%253D", sec, "%253B%2520Path%253D%252F"), [sec]),
        ("aws4_hdr", _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, "/20261225/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signa", "ture=", sec), [sec, sec2]),
        ("aws4_hdr_proxy", _join("Proxy-Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", SignedHeaders=host, Signa", "ture=", sec), [sec, sec2]),
        ("aws4_hdr_no_colon", _join("Authori", "zation AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", SignedHeaders=host, Signa", "ture=", sec), [sec, sec2]),
        ("aws4_hdr_opaque_first", _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", sec2, ", SignedHeaders=host, Signa", "ture=", sec), [sec, sec2]),
        ("aws4_hdr_prered", _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red, ", SignedHeaders=host;x-amz-date, Signa", "ture=", sec), [sec]),
        ("aws4_standalone", _join("AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, "/2026/us/s3/aws4_request, SignedHeaders=host;x-amz-date, Signa", "ture=", sec), [sec, sec2]),
        ("aws4_standalone_sig_only", _join("AWS4-HMAC-", "SHA256 SignedHeaders=host, Signa", "ture=", sec), [sec]),
        ("aws4_standalone_sp", _join("AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, " SignedHeaders=host Signa", "ture=", sec), [sec, sec2]),
        ("aws4_standalone_quoted", _join('AWS4-HMAC-SHA256 Creden', 'tial="', sec2, '/bar", SignedHeaders="host", Signa', 'ture="', sec, '"'), [sec, sec2]),
        ("aws4_standalone_reorder", _join("AWS4-HMAC-", "SHA256 Signa", "ture=", sec, ", SignedHeaders=host, Creden", "tial=", sec2), [sec, sec2]),
        ("aws4_hdr_pct1", _join("Authori", "zation%3A%20AWS4-HMAC-", "SHA256%20Creden", "tial%3D", sec2, "%2F2026%2C%20SignedHeaders%3Dhost%3Bx-amz-date%2C%20Signa", "ture%3D", sec), [sec, sec2]),
        ("aws4_standalone_pct2", _join("AWS4-HMAC-", "SHA256%2520Creden", "tial%253D", sec2, "%252C%2520SignedHeaders%253Dhost%252C%2520Signa", "ture%253D", sec), [sec, sec2]),
        ("aws4_trail_semi", _join("AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", Signa", "ture=", sec, "; ok=1"), [sec, sec2]),
        ("aws4_trail_dot", _join("AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", Signa", "ture=", sec, ". Done"), [sec, sec2]),
        ("aws4_next_hdr", _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", Signa", "ture=", sec, ", X-API-K", "ey: xyz999"), [sec, sec2, "xyz999"]),
        ("aws4_amz_sec_tok", _join("AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", X-Amz-Security-To", "ken=tok999, Signa", "ture=", sec), [sec, sec2, "tok999"]),
        ("slash_bare_u", _join("u/", sec, "@example.com/p"), [sec]),
        ("slash_bare_err_u", _join("err u/", sec, "@example.com/p"), [sec]),
        ("slash_bare_error_u", _join("error: u/", sec, "@example.com/p"), [sec]),
        ("slash_bare_https_u", _join("https://u/", sec, "@example.com/p"), [sec]),
        ("slash_bare_url_eq_u", _join("url=u/", sec, "@example.com/p"), [sec]),
        ("slash_bare_u_pct", _join("u%2F", sec, "%40example.com%2Fp"), [sec]),
        ("slash_bare_u_pct2", _join("u%252F", sec, "%2540example.com%252Fp"), [sec]),
        ("slash_bare_u_col_sl", _join("u:", sec, "/p@example.com"), [sec, "u:"]),
        ("slash_bare_u_col_sl_pct", _join("u%3a", sec, "%2fp%40example.com"), [sec]),
        ("slash_bare_u_sl_col", _join("u/:", sec, "@example.com/p"), [sec, "u/:"]),
        ("slash_bare_u_sl_col_pct", _join("u%2f%3a", sec, "%40example.com%2fp"), [sec]),
        ("slash_bare_u_sl_a_col", _join("u/a:", sec, "@example.com/p"), [sec, "u/a:"]),
        ("slash_bare_u_sl_a_col_pct", _join("u%2fa%3a", sec, "%40example.com%2fp"), [sec]),
        ("ovh_short_app_env", _join("OVH_APP_K", "EY=", sec), [sec]),
        ("ovh_short_app_low", _join("ovh_app_k", "ey=", sec), [sec]),
        ("ovh_short_app_sq", _join("ovh_app_k", "ey='", sec, "'"), [sec]),
        ("ovh_short_app_dq", _join("OVH_APP_K", 'EY="', sec, '"'), [sec]),
        ("ovh_short_app_dash", _join("ovh-app-k", "ey=", sec), [sec]),
        ("ovh_short_app_yaml", _join("ovh_app_k", "ey: ", sec), [sec]),
        ("ovh_short_app_json", _join('{"ovh_app_k', 'ey":"', sec, '"}'), [sec]),
        ("ovh_short_app_esc", _join('{\\"ovh_app_k', 'ey\\":\\"', sec, '\\"}'), [sec]),
        ("ovh_short_app_pct1", _join("ovh_app_k", "ey%3D", sec), [sec]),
        ("ovh_short_app_pct2", _join("ovh_app_k", "ey%253D", sec), [sec]),
        ("ovh_short_app_query", _join("https://example.com?ovh_app_k", "ey=", sec), [sec]),
        ("ovh_short_app_camel", _join("ovhAppK", "ey=", sec), [sec]),
        ("ovh_short_app_flat", _join("ovhappk", "ey=", sec), [sec]),
        ("ovh_short_cons_env", _join("OVH_CONS_K", "EY=", sec), [sec]),
        ("ovh_short_cons_low", _join("ovh_cons_k", "ey=", sec), [sec]),
        ("ovh_short_cons_sq", _join("ovh_cons_k", "ey='", sec, "'"), [sec]),
        ("ovh_short_cons_dq", _join("OVH_CONS_K", 'EY="', sec, '"'), [sec]),
        ("ovh_short_cons_dash", _join("ovh-cons-k", "ey='", sec, "'"), [sec]),
        ("ovh_short_cons_yaml", _join("ovh_cons_k", "ey: ", sec), [sec]),
        ("ovh_short_cons_json", _join('{"ovh_cons_k', 'ey":"', sec, '"}'), [sec]),
        ("ovh_short_cons_esc", _join('{\\"ovh_cons_k', 'ey\\":\\"', sec, '\\"}'), [sec]),
        ("ovh_short_cons_pct1", _join("ovh_cons_k", "ey%3D%27", sec, "%27"), [sec]),
        ("ovh_short_cons_pct2", _join("ovh_cons_k", "ey%253D%2527", sec, "%2527"), [sec]),
        ("ovh_short_cons_query", _join("https://example.com?ovh_cons_k", "ey=", sec), [sec]),
        ("ovh_short_cons_camel", _join("ovhConsK", "ey=", sec), [sec]),
        ("ovh_short_cons_flat", _join("ovhconsk", "ey=", sec), [sec]),
        ("der_b64_sec1_40", _join("k=", "MHc", "CAQEE", "A" * 32), [_join("MHc", "CAQEE")]),
        ("der_b64_sec1_long", _join("k=", "MHc", "CAQEE", "I", "A" * 100, "=="), [_join("MHc", "CAQEE")]),
        ("der_b64_sec1_standalone", _join("MHc", "CAQEE", "B" * 32), [_join("MHc", "CAQEE")]),
    ]
    for name, raw, forbidden in cases:
        _assert_redacted(name, raw, forbidden)

    # Pass-2 idempotency preserves trailing path for at_slash_bare_* forms.
    for name, raw, expected in (
        ("at_slash_bare_uri", _join("https://example.com/", sec, "@/p"), f"https://example.com/{red}@/p"),
        ("at_slash_bare_pct_uri", _join("https://example.com/", sec, "%40%2fp"), f"https://example.com/{red}%40%2fp"),
        ("at_slash_bare_raw", _join(sec, "@/p"), f"{red}@/p"),
        ("at_slash_bare_raw_leading_slash", _join("/", sec, "@/p"), f"/{red}@/p"),
        ("at_slash_bare_uri_host", _join("https://@", sec, "/p"), f"https://@{red}/p"),
    ):
        once = mod.sanitize_diagnostic(raw, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert sec not in once, f"{name}: leaked {sec!r} in {once!r}"
        assert once == expected, f"{name}: {once!r} != {expected!r}"
        assert twice == expected, f"{name}: not idempotent: {once!r} != {twice!r}"

    # Trailing delimiters preserved on CLI user flags (7/7 + bare curl -u).
    for name, raw, expected in (
        ("tc_comma", _join("cu", "rl -u alice:", sec, ", ok"), f"curl -u {red}, ok"),
        ("tc_semi", _join("cu", "rl -u alice:", sec, "; ok"), f"curl -u {red}; ok"),
        ("tc_dot", _join("cu", "rl -u alice:", sec, ". ok"), f"curl -u {red}. ok"),
        ("tc_paren", _join("(cu", "rl -u alice:", sec, ")"), f"(curl -u {red})"),
        ("tc_dq", _join("cu", 'rl -u "alice:', sec, '"'), f'curl -u "{red}"'),
        ("tc_sq", _join("cu", "rl -u 'alice:", sec, "'"), f"curl -u '{red}'"),
        ("tc_brack", _join("[cu", "rl -u alice:", sec, "]"), f"[curl -u {red}]"),
        ("tc_bare_comma", _join("cu", "rl -u ", sec, ", ok"), f"curl -u {red}, ok"),
        ("tc_bare_semi", _join("cu", "rl -u ", sec, "; ok"), f"curl -u {red}; ok"),
        ("tc_bare_dot", _join("cu", "rl -u ", sec, ". ok"), f"curl -u {red}. ok"),
    ):
        once = mod.sanitize_diagnostic(raw, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert once == expected, f"{name}: {once!r} != {expected!r}"
        assert twice == expected, f"{name}: not idempotent: {once!r} != {twice!r}"

    # Anchored prefix_redacted_start must NOT swallow harmless text between an earlier [REDACTED] and %2f.
    anchored_inp = _join(red, " harmless https://", red, "%2f", sec, "@example.com/p")
    anchored_out = mod.sanitize_diagnostic(anchored_inp, max_len=None)
    assert "harmless" in anchored_out
    assert sec not in anchored_out
    assert mod.sanitize_diagnostic(anchored_out, max_len=None) == anchored_out

    # DER PKCS#8 length boundary: 79 chars preserved, 80 chars redacted.
    assert "MIIE" in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 71), max_len=None)
    assert "MIIE" not in mod.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 72), max_len=None)
    # DER SEC1 EC length boundary: 39 chars preserved, 40 chars redacted.
    assert _join("MHc", "CAQEE") in mod.sanitize_diagnostic(_join("key=", "MHc", "CAQEE", "A" * 31), max_len=None)
    assert _join("MHc", "CAQEE") not in mod.sanitize_diagnostic(_join("key=", "MHc", "CAQEE", "A" * 32), max_len=None)

    # Bracketed CLI/scheme forms preserve outer unmatched closing bracket idempotently.
    for inp, expected in (
        (_join("[cu", "rl -", "u ", red, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u alice:", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[cu", "rl -", "u ", sec, "]"), _join("[cu", "rl -", "u ", red, "]")),
        (_join("[Bea", "rer ", red, "]"), _join("[Bea", "rer ", red, "]")),
        (_join("[Author", "ization: Bea", "rer ", red, "]"), _join("[Author", "ization: Bea", "rer ", red, "]")),
        (_join("cu", "rl -", "u ", red, "]"), _join("cu", "rl -", "u ", red, "]")),
        (_join("[https://example.com?to", "ken=", sec, "]"), _join("[https://example.com?to", "ken=", red, "]")),
        (
            _join("[Author", "ization: AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", Signa", "ture=", sec, "]"),
            _join("[Author", "ization: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red, "]"),
        ),
    ):
        once = mod.sanitize_diagnostic(inp, max_len=None)
        twice = mod.sanitize_diagnostic(once, max_len=None)
        assert once == expected, f"bracket form {inp!r} -> {once!r} != {expected!r}"
        assert twice == expected, f"bracket form not idempotent: {once!r} != {twice!r}"

    # Wave 6 regressions: AWS4 partial [REDACTED]/scope, structured AWS4 header preservation,
    # bare u/<S>@localhost/p and u/<S>@example.com, with pass-2 and pass-3 idempotency at max_len=None and 512.
    sec_sym = _join("sec", "_val")
    wave6_exact = [
        (
            "aws4_cred_red_scope_bare",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, "/20261225/us-east-1/s3/aws4_request, SignedHeaders=host, Signa", "ture=", sec),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host, Signa", "ture=", red),
            [sec, "20261225"],
        ),
        (
            "aws4_cred_red_scope_hdr",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, "/20261225/us-east-1/s3/aws4_request, SignedHeaders=host, Signa", "ture=", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host, Signa", "ture=", red),
            [sec, "20261225"],
        ),
        (
            "aws4_cred_full_hdr_preserves_structure",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, "/20261225/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signa", "ture=", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host;x-amz-date, Signa", "ture=", red),
            [sec, sec2, "20261225"],
        ),
        (
            "aws4_sh_first_hdr_preserves_structure",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 SignedHeaders=host, Signa", "ture=", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 SignedHeaders=host, Signa", "ture=", red),
            [sec],
        ),
        (
            "aws4_cred_dbl_red_scope_bare",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=[", red, "]/20261225/us-east-1/s3/aws4_request, SignedHeaders=host, Signa", "ture=", sec),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host, Signa", "ture=", red),
            [sec, "20261225"],
        ),
        (
            "aws4_red_scope_bare",
            _join("AWS4-HMAC-", "SHA256 ", red, "/scope, Signa", "ture=", sec),
            _join("AWS4-HMAC-", "SHA256 ", red, "/scope, Signa", "ture=", red),
            [sec],
        ),
        (
            "aws4_dbl_red_scope_bare",
            _join("AWS4-HMAC-", "SHA256 [", red, "]/scope, Signa", "ture=", sec),
            _join("AWS4-HMAC-", "SHA256 ", red, "/scope, Signa", "ture=", red),
            [sec],
        ),
        (
            "aws4_red_scope_hdr",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red, "/scope, Signa", "ture=", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red, ", Signa", "ture=", red),
            [sec, "/scope"],
        ),
        (
            "aws4_dbl_red_scope_hdr",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 [", red, "]/scope, Signa", "ture=", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red, ", Signa", "ture=", red),
            [sec, "/scope"],
        ),
        (
            "aws4_red_scope_pct",
            _join("AWS4-HMAC-", "SHA256%20", red, "%2Fscope%2C%20Signa", "ture%3D", sec),
            _join("AWS4-HMAC-", "SHA256%20", red, "%2Fscope%2C%20Signa", "ture%3D", red),
            [sec],
        ),
        (
            "aws4_cred_red_scope_sp",
            _join("AWS4-HMAC-", "SHA256 ", red, "/scope Signa", "ture=", sec),
            _join("AWS4-HMAC-", "SHA256 ", red, "/scope Signa", "ture=", red),
            [sec],
        ),
        (
            "aws4_cred_red_mid_bare",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=pre", red, "/scope, Signa", "ture=", sec),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec, "pre", "/scope"],
        ),
        (
            "bare_u_localhost_p",
            _join("u/", sec, "@localhost/p"),
            _join(red, "@localhost/p"),
            [sec],
        ),
        (
            "bare_u_localhost_port_p",
            _join("u/", sec, "@localhost:8080/p"),
            _join(red, "@localhost:8080/p"),
            [sec],
        ),
        (
            "bare_u_https_localhost_p",
            _join("https://u/", sec, "@localhost/p"),
            _join("https://", red, "@localhost/p"),
            [sec],
        ),
        (
            "bare_u_localhost_pct_p",
            _join("u%2F", sec, "%40localhost%2Fp"),
            _join(red, "%40localhost%2Fp"),
            [sec],
        ),
        (
            "bare_u_localhost_port_pct_p",
            _join("u%2F", sec, "%40localhost%3A8080%2Fp"),
            _join(red, "%40localhost%3A8080%2Fp"),
            [sec],
        ),
        (
            "bare_u_example_no_trail",
            _join("u/", sec, "@example.com"),
            _join(red, "@example.com"),
            [sec],
        ),
        (
            "bare_u_example_pct_no_trail",
            _join("u%2F", sec, "%40example.com"),
            _join(red, "%40example.com"),
            [sec],
        ),
        (
            "bare_u_example_sym_no_trail",
            _join("u/", sec_sym, "@example.com"),
            _join(red, "@example.com"),
            [sec_sym],
        ),
    ]
    for name, raw, expected, forbidden in wave6_exact:
        for cap_label, cap in (("none", None), ("512", 512)):
            p1 = mod.sanitize_diagnostic(raw, max_len=cap)
            p2 = mod.sanitize_diagnostic(p1, max_len=cap)
            p3 = mod.sanitize_diagnostic(p2, max_len=cap)
            for needle in forbidden:
                assert needle not in p1, f"{name}[{cap_label}]: leaked {needle!r} in {p1!r}"
            assert p1 == expected, f"{name}[{cap_label}]: {p1!r} != {expected!r}"
            assert p2 == p1, f"{name}[{cap_label}]: pass2 mismatch: {p1!r} != {p2!r}"
            assert p3 == p1, f"{name}[{cap_label}]: pass3 mismatch: {p1!r} != {p3!r}"
            assert "]]" not in p1, f"{name}[{cap_label}]: double closing bracket in {p1!r}"

    # Verify I1a fails closed if _sub_hdr_colon ever sees unredacted or non-structured AWS4 params.
    for raw_hdr, expected_hdr in (
        (
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec2),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red),
        ),
        (
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, "/20261225"),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red),
        ),
        (
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, " extra"),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red),
        ),
        (
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, " foo=", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red),
        ),
        (
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 SignedHeaders=", red),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red),
        ),
    ):
        assert mod._SENSITIVE_HDR_COLON_RE.sub(mod._sub_hdr_colon, raw_hdr) == expected_hdr

    # Long AWS4 header ensures truncation idempotency across pass 2 and pass 3 at default max_len=512.
    long_aws4 = _join(
        "Authori",
        "zation: AWS4-HMAC-",
        "SHA256 Creden",
        "tial=",
        red,
        "/20261225/us-east-1/s3/aws4_request, SignedHeaders=host, Signa",
        "ture=",
        sec,
        " ",
        "x" * 600,
    )
    lp1 = mod.sanitize_diagnostic(long_aws4)
    lp2 = mod.sanitize_diagnostic(lp1)
    lp3 = mod.sanitize_diagnostic(lp2)
    assert sec not in lp1 and "20261225" not in lp1
    assert lp2 == lp1 and lp3 == lp1


def test_round2_remediation_regressions():
    red = "[REDACTED]"
    sec = _join("S3cr", "etVal", "987654")
    sec2 = _join("AltS", "ecret", "445566")

    exact_cases = [
        # C1: [REDACTED]@ left-scan across colon/slash (raw, 1x/2x pct-encoded, spaces, scheme, /x)
        ("c1_u_col", _join("u/", sec, ":", red, "@example.com/p"), _join(red, "@example.com/p"), [sec]),
        ("c1_u_col_notrail", _join("u/", sec, ":", red, "@example.com"), _join(red, "@example.com"), [sec]),
        ("c1_u_pct1", _join("u%2F", sec, "%3A", red, "%40example.com%2Fp"), _join(red, "%40example.com%2Fp"), [sec]),
        ("c1_u_pct2", _join("u%252F", sec, "%253A", red, "%2540example.com%252Fp"), _join(red, "%2540example.com%252Fp"), [sec]),
        ("c1_u_col_x", _join("u/", sec, ":", red, "/x@example.com/p"), _join(red, "@example.com/p"), [sec, "/x"]),
        ("c1_users_col", _join("users/", sec, ":", red, "@example.com/p"), _join("users/", red, "@example.com/p"), [sec]),
        ("c1_https_u_col", _join("https://u/", sec, ":", red, "@example.com/p"), _join("https://", red, "@example.com/p"), [sec]),
        ("c1_dbl_sl_u_col", _join("//u/", sec, ":", red, "@example.com/p"), _join("//", red, "@example.com/p"), [sec]),
        ("c1_u_sp_col", _join("u/", sec, " :", red, "@example.com/p"), _join(red, "@example.com/p"), [sec]),
        ("c1_u_sl", _join("u/", sec, "/", red, "@example.com/p"), _join(red, "@example.com/p"), [sec]),
        ("c1_u_col_ipv6", _join("u/", sec, ":", red, "@[::1]/p"), _join(red, "@[::1]/p"), [sec]),
        ("c1_a_u_col", _join("a/u/", sec, ":", red, "@example.com/p"), _join("a/", red, "@example.com/p"), [sec]),
        ("c1_dbl_sl_u_col_x", _join("//u/", sec, ":", red, "/x@example.com/p"), _join("//", red, "@example.com/p"), [sec, "/x"]),
        ("c1_u_pct_x", _join("u/", sec, "%3A", red, "/x@example.com/p"), _join(red, "@example.com/p"), [sec, "/x"]),
        # C2: AWS4 residuals (comma-spanning header, smuggled keys, +/%2b/%252b, quote parity, glued suffix, opaque leading)
        (
            "c2_hdr_comma_smug",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red, " ", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec],
        ),
        (
            "c2_hdr_comma_unred_cred",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec2, ", Signa", "ture=", red, " ", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c2_hdr_sh_smug",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host;x-amz-date, Signa", "ture=", red, " ", sec),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host;x-amz-date, Signa", "ture=", red),
            [sec],
        ),
        (
            "c2_hdr_sh_preserves",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host;x-amz-date, Signa", "ture=", red),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", SignedHeaders=host;x-amz-date, Signa", "ture=", red),
            [],
        ),
        ("c2_sig_smug", _join("AWS4-HMAC-", "SHA256 Signa", "ture=", red, " ", sec), _join("AWS4-HMAC-", "SHA256 Signa", "ture=", red), [sec]),
        ("c2_xamz_sig_smug", _join("AWS4-HMAC-", "SHA256 X-Amz-Signa", "ture=", red, " ", sec), _join("AWS4-HMAC-", "SHA256 X-Amz-Signa", "ture=", red), [sec]),
        ("c2_cred_smug", _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, " ", sec), _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red), [sec]),
        ("c2_xamz_cred_smug", _join("AWS4-HMAC-", "SHA256 X-Amz-Creden", "tial=", red, " ", sec), _join("AWS4-HMAC-", "SHA256 X-Amz-Creden", "tial=", red), [sec]),
        (
            "c2_plus_sep",
            _join("AWS4-HMAC-", "SHA256+Creden", "tial=", sec, ",Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256+Creden", "tial=", red, ",Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c2_hdr_plus_sep",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256+Creden", "tial=", sec, ",Signa", "ture=", sec2),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256+Creden", "tial=", red, ",Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c2_pct2b_sep",
            _join("AWS4-HMAC-", "SHA256%2bCreden", "tial=", sec, "%2cSigna", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256%2bCreden", "tial=", red, "%2cSigna", "ture=", red),
            [sec, sec2],
        ),
        (
            "c2_pct252b_sep",
            _join("AWS4-HMAC-", "SHA256%252bCreden", "tial=", sec, "%252cSigna", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256%252bCreden", "tial=", red, "%252cSigna", "ture=", red),
            [sec, sec2],
        ),
        ("c2_sq_esc1", _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "\\'", sec, "'"), _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "'"), [sec]),
        ("c2_sq_esc2", _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "\\\\'", sec, "'"), _join("AWS4-HMAC-", "SHA256 Signa", "ture=", red), [sec]),
        ("c2_sq_esc3", _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "\\\\\\'", sec, "'"), _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "'"), [sec]),
        ("c2_sq_glued", _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "'", sec, "'"), _join("AWS4-HMAC-", "SHA256 Signa", "ture=", red), [sec]),
        ("c2_dq_esc1", _join("AWS4-HMAC-", "SHA256 Signa", 'ture="', red, '\\"', sec, '"'), _join("AWS4-HMAC-", "SHA256 Signa", 'ture="', red, '"'), [sec]),
        ("c2_sq_trail_dot", _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "'. Done"), _join("AWS4-HMAC-", "SHA256 Signa", "ture='", red, "'. Done"), []),
        ("c2_opaque_sig", _join("AWS4-HMAC-", "SHA256 ", sec, ", Signa", "ture=", sec2), _join("AWS4-HMAC-", "SHA256 ", red, ", Signa", "ture=", red), [sec, sec2]),
        (
            "c2_opaque_sh_sig",
            _join("AWS4-HMAC-", "SHA256 ", sec, ", SignedHeaders=host, Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256 ", red, ", SignedHeaders=host, Signa", "ture=", red),
            [sec, sec2],
        ),
        # C3: bare slash userinfo (IPv6 + port bounds, explicit allowlist, /u/ and a/u/)
        ("c3_sec_pw", _join("u/", "secret", "pass@example.com/p"), _join(red, "@example.com/p"), [_join("secret", "pass")]),
        ("c3_user_sec_pw", _join("user/", "secret", "pass@example.com/p"), _join(red, "@example.com/p"), [_join("secret", "pass")]),
        ("c3_alice_keep", "u/alice@example.com/p", "u/alice@example.com/p", []),
        ("c3_git_keep", "u/git@github.com/org/repo", "u/git@github.com/org/repo", []),
        ("c3_alice_smith_keep", "u/alice_smith@example.com/p", "u/alice_smith@example.com/p", []),
        ("c3_alice_bob_keep", "u/alice.bob@example.com", "u/alice.bob@example.com", []),
        ("c3_ipv6", _join("u/", sec, "@[::1]/p"), _join(red, "@[::1]/p"), [sec]),
        ("c3_ipv6_port", _join("u/", sec, "@[::1]:8080/p"), _join(red, "@[::1]:8080/p"), [sec]),
        ("c3_ipv6_full", _join("u/", sec, "@[2001:db8::1]:443/p"), _join(red, "@[2001:db8::1]:443/p"), [sec]),
        ("c3_ipv6_pct", _join("u%2F", sec, "%40[::1]%3A8080%2Fp"), _join(red, "%40[::1]%3A8080%2Fp"), [sec]),
        ("c3_ipv6_port_max", _join("u/", sec, "@[::1]:65535/p"), _join(red, "@[::1]:65535/p"), [sec]),
        ("c3_ipv6_port0", _join("u/", sec, "@[::1]:0/p"), _join("u/", sec, "@[::1]:0/p"), []),
        ("c3_ipv6_port_ovr", _join("u/", sec, "@[::1]:65536/p"), _join("u/", sec, "@[::1]:65536/p"), []),
        ("c3_lead_slash_u", _join("/u/", sec, "@example.com/p"), _join("/", red, "@example.com/p"), [sec]),
        ("c3_a_u", _join("a/u/", sec, "@example.com/p"), _join("a/", red, "@example.com/p"), [sec]),
        ("c3_a_u_alice_keep", "a/u/alice@example.com/p", "a/u/alice@example.com/p", []),
        # I1: ellipsis idempotency
        ("i1_ellipsis", _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, "..."), _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, "..."), []),
        (
            "i1_hdr_ellipsis",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, "..."),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, "..."),
            [],
        ),
        # I2 & Decision A: unified smuggled-secret predicate & chained-stop rules
        ("i2_cli_owner_repo", _join("cli --to", "ken=", sec, " owner/repo"), _join("cli --to", "ken=", red, " owner/repo"), [sec]),
        ("i2_cli_red_owner_repo", _join("cli --to", "ken=", red, " owner/repo"), _join("cli --to", "ken=", red, " owner/repo"), []),
        ("i2_cli_red_subcmd", _join("cli --to", "ken=", red, " subcommand"), _join("cli --to", "ken=", red, " subcommand"), []),
        ("i2_cli_chain_owner", _join("cli --to", "ken=", red, " ", red, " owner/repo"), _join("cli --to", "ken=", red, " owner/repo"), []),
        ("i2_cli_chain_subcmd", _join("cli --to", "ken=", red, " ", red, " subcommand"), _join("cli --to", "ken=", red, " subcommand"), []),
        ("i2_yaml_retry", _join("to", "ken: ", sec, " retry"), _join("to", "ken: ", red, " retry"), [sec]),
        ("i2_yaml_low_dig", _join("to", "ken: ", red, " ", "abc", "123"), _join("to", "ken: ", red), [_join("abc", "123")]),
        ("i2_yaml_sec_stem", _join("to", "ken: ", red, " ", "mysec", "ret"), _join("to", "ken: ", red), [_join("mysec", "ret")]),
        ("i2_yaml_retry_red", _join("to", "ken: ", red, " retry"), _join("to", "ken: ", red, " retry"), []),
        ("i2_yaml_ok", _join("to", "ken: ", red, " ok"), _join("to", "ken: ", red, " ok"), []),
        ("i2_yaml_done", _join("to", "ken: ", red, " done"), _join("to", "ken: ", red, " done"), []),
        ("i2_chain_ok", _join("to", "ken: ", red, " ", red, " ok"), _join("to", "ken: ", red, " ok"), []),
        ("i2_chain_end", _join("to", "ken=", red, " ", red, " end"), _join("to", "ken=", red, " end"), []),
        ("i2_chain_next", _join("to", "ken=", red, " ", red, " next"), _join("to", "ken=", red, " next"), []),
        ("i2_chain_sec_ok", _join("to", "ken=", red, " ", red, " ", "abc", "123 ok"), _join("to", "ken=", red, " ok"), [_join("abc", "123")]),
        ("i2_chain_hdr", _join("to", "ken=", red, " ", red, " X-Ok: 1"), _join("to", "ken=", red, " X-Ok: 1"), []),
        ("i2_chain_url_ci", _join("to", "ken=", red, " ", red, " HTTPS://example.com"), _join("to", "ken=", red, " HTTPS://example.com"), []),
        ("i2_chain_flag", _join("to", "ken=", red, " ", red, " --verbose"), _join("to", "ken=", red, " --verbose"), []),
        ("i2_chain_kv", _join("to", "ken=", red, " ", red, " foo=bar"), _join("to", "ken=", red, " foo=bar"), []),
        ("i2_single_dash_sec", _join("to", "ken=", red, " -", "s3cr3t", "Tok99"), _join("to", "ken=", red), [_join("s3cr3t", "Tok99")]),
        ("i2_single_dash_v", _join("to", "ken=", red, " -v"), _join("to", "ken=", red, " -v"), []),
        ("i2_single_dash_dry", _join("to", "ken=", red, " -dry-run"), _join("to", "ken=", red, " -dry-run"), []),
        ("i2_exc_valerr", _join("to", "ken=", red, " ValueError"), _join("to", "ken=", red, " ValueError"), []),
        ("i2_exc_run", _join("to", "ken=", red, " RuntimeException"), _join("to", "ken=", red, " RuntimeException"), []),
        ("i2_exc_warn", _join("to", "ken=", red, " DeprecationWarning"), _join("to", "ken=", red, " DeprecationWarning"), []),
        ("i2_exc_digit", _join("to", "ken=", red, " ", "MyErr", "or1"), _join("to", "ken=", red), [_join("MyErr", "or1")]),
        ("i2_alnum_sha", _join("to", "ken=", red, " sha256"), _join("to", "ken=", red, " sha256"), []),
        ("i2_alnum_ed", _join("to", "ken=", red, " ed25519"), _join("to", "ken=", red, " ed25519"), []),
        ("i2_alnum_x509", _join("to", "ken=", red, " x509"), _join("to", "ken=", red, " x509"), []),
        ("i2_kv_eq_pad", _join("to", "ken=", red, " a=b=="), _join("to", "ken=", red, " a=b=="), []),
        ("i2_b64_pad", _join("to", "ken=", red, " ", "abcd", "1234=="), _join("to", "ken=", red), [_join("abcd", "1234==")]),
        ("i2_b64_pad_only", _join("to", "ken=", red, " ========"), _join("to", "ken=", red, " ========"), []),
        ("i2_b64_slash", _join("to", "ken=", red, " ", "Abcd", "ef12/3456", "7890"), _join("to", "ken=", red), [_join("Abcd", "ef12/3456", "7890")]),
        ("i2_b64_slash_dot", _join("to", "ken=", red, " Abcdef12/345678.9"), _join("to", "ken=", red, " Abcdef12/345678.9"), []),
        ("i2_path_api", _join("to", "ken=", red, " example.com/api"), _join("to", "ken=", red, " example.com/api"), []),
        ("i2_jwt_3seg", _join("to", "ken=", red, " ", "abcdef.", "ghijkl.", "mnopqr"), _join("to", "ken=", red), [_join("abcdef.", "ghijkl.", "mnopqr")]),
        ("i2_camel", _join("to", "ken=", red, " ", "MySec", "ret"), _join("to", "ken=", red), [_join("MySec", "ret")]),
        ("i2_hdr_camel", _join("to", "ken=", red, " AuthHeader:"), _join("to", "ken=", red, " AuthHeader:"), []),
        ("i2_3cls_5", _join("to", "ken=", red, " ", "Ab1", "cd"), _join("to", "ken=", red), [_join("Ab1", "cd")]),
        ("i2_3cls_dotcol", _join("to", "ken=", red, " Ab1.c:d"), _join("to", "ken=", red, " Ab1.c:d"), []),
        ("i2_low_dig_5", _join("to", "ken=", red, " a1234"), _join("to", "ken=", red, " a1234"), []),
        ("i2_up_dig_6", _join("to", "ken=", red, " ", "ABC", "123"), _join("to", "ken=", red), [_join("ABC", "123")]),
        # I3: SEC1 DER URL-safe base64
        ("i3_urlsafe_31_keep", _join("k=", "MHc", "CAQEE", "A_B-C_D-E_F-G_H-I_J-K_L-M_N-O_P"), _join("k=", "MHc", "CAQEE", "A_B-C_D-E_F-G_H-I_J-K_L-M_N-O_P"), []),
        ("i3_urlsafe_32", _join("k=", "MHc", "CAQEE", "A_B-C_D-E_F-G_H-I_J-K_L-M_N-O_P-"), _join("k=", red), [_join("MHc", "CAQEE")]),
        ("i3_urlsafe_32_pad", _join("k=", "MHc", "CAQEE", "A_B-C_D-E_F-G_H-I_J-K_L-M_N-O_P-=="), _join("k=", red), [_join("MHc", "CAQEE")]),
    ]
    for name, raw, expected, forbidden in exact_cases:
        for cap_label, cap in (("none", None), ("512", 512)):
            p1 = mod.sanitize_diagnostic(raw, max_len=cap)
            p2 = mod.sanitize_diagnostic(p1, max_len=cap)
            p3 = mod.sanitize_diagnostic(p2, max_len=cap)
            for needle in forbidden:
                assert needle not in p1, f"{name}[{cap_label}]: leaked {needle!r} in {p1!r}"
            assert p1 == expected, f"{name}[{cap_label}]: {p1!r} != {expected!r}"
            assert p2 == p1, f"{name}[{cap_label}]: pass2 mismatch: {p1!r} != {p2!r}"
            assert p3 == p1, f"{name}[{cap_label}]: pass3 mismatch: {p1!r} != {p3!r}"
            assert "]]" not in p1, f"{name}[{cap_label}]: double closing bracket in {p1!r}"

    # Direct _looks_like_smuggled_secret checks for trailing colon variants.
    assert mod._looks_like_smuggled_secret("AuthHeader:") is False
    assert mod._looks_like_smuggled_secret("X-ApiKey1:.") is False
    assert mod._looks_like_smuggled_secret("X-Ok%3a") is False
    assert mod._looks_like_smuggled_secret(_join("s3cr3t", "Tok99.")) is True

    # Direct _SENSITIVE_HDR_COLON_RE check spanning comma-separated AWS4 params.
    raw_c2_hdr = _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red, " ", sec)
    assert mod._SENSITIVE_HDR_COLON_RE.sub(mod._sub_hdr_colon, raw_c2_hdr) == _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red)

    # I1: default max_len=512 truncation idempotency on AWS4 ending right at Credential=[REDACTED]...
    trunc_aws4 = "a" * 470 + _join(" AWS4-HMAC-", "SHA256 Creden", "tial=", sec, ", Signa", "ture=", sec2)
    tp1 = mod.sanitize_diagnostic(trunc_aws4)
    tp2 = mod.sanitize_diagnostic(tp1)
    tp3 = mod.sanitize_diagnostic(tp2)
    assert sec not in tp1 and sec2 not in tp1
    assert tp1.endswith(f"Credential={red}...")
    assert tp2 == tp1 and tp3 == tp1
    tn1 = mod.sanitize_diagnostic(trunc_aws4, max_len=None)
    assert sec not in tn1 and sec2 not in tn1
    assert mod.sanitize_diagnostic(tn1, max_len=None) == tn1


def test_round3_remediation_regressions():
    red = "[REDACTED]"
    sec = _join("S3cr", "etVal", "987654")
    sec2 = _join("AltS", "ecret", "445566")

    exact_cases = [
        # C1: non-colon /[REDACTED]@ under bare dir words preserves dir word and redacts <S>/
        ("c1_users_sl", _join("users/", sec, "/", red, "@example.com/p"), _join("users/", red, "@example.com/p"), [sec]),
        ("c1_docs_sl", _join("docs/", sec, "/", red, "@example.com/p"), _join("docs/", red, "@example.com/p"), [sec]),
        ("c1_members_sl", _join("members/", sec, "/", red, "@example.com/p"), _join("members/", red, "@example.com/p"), [sec]),
        ("c1_users_pct1", _join("users%2F", sec, "%2F", red, "%40example.com/p"), _join("users%2F", red, "%40example.com/p"), [sec]),
        ("c1_docs_pct2", _join("docs%252F", sec, "%252F", red, "%2540example.com/p"), _join("docs%252F", red, "%2540example.com/p"), [sec]),
        ("c1_users_alice_keep", _join("users/alice/", red, "@example.com/p"), _join("users/alice/", red, "@example.com/p"), []),
        ("c1_users_docs_keep", _join("users/docs/", red, "@example.com/p"), _join("users/docs/", red, "@example.com/p"), []),
        ("c1_users_host_keep", _join("users/foo.bar/", red, "@example.com/p"), _join("users/foo.bar/", red, "@example.com/p"), []),
        ("c1_users_lh_keep", _join("users/localhost/", red, "@example.com/p"), _join("users/localhost/", red, "@example.com/p"), []),
        ("c1_users_col_keep", _join("users/", sec, ":", red, "@example.com/p"), _join("users/", red, "@example.com/p"), [sec]),
        # C2: first AWS4 token with empty or padding-only value is treated as opaque and redacted
        ("c2_eq_comma", _join("AWS4-HMAC-", "SHA256 ", sec, "=, Signa", "ture=", sec2), _join("AWS4-HMAC-", "SHA256 ", red, ", Signa", "ture=", red), [sec, sec2]),
        (
            "c2_b64_pad2",
            _join("AWS4-HMAC-", "SHA256 ", "AbCd", "Ef12==, SignedHeaders=host, Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256 ", red, ", SignedHeaders=host, Signa", "ture=", red),
            [_join("AbCd", "Ef12=="), sec2],
        ),
        (
            "c2_pct_eq_comma",
            _join("AWS4-HMAC-", "SHA256 ", sec, "%3d, Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256 ", red, ", Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c2_b64_pct_pad2",
            _join("AWS4-HMAC-", "SHA256 ", "AbCd", "Ef12%3d%3d, SignedHeaders=host, Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256 ", red, ", SignedHeaders=host, Signa", "ture=", red),
            [_join("AbCd", "Ef12%3d%3d"), sec2],
        ),
        (
            "c2_hdr_eq_comma",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", sec, "=, Signa", "ture=", sec2),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red, ", Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c2_hdr_b64_pad2",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", "AbCd", "Ef12==, SignedHeaders=host, Signa", "ture=", sec2),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", red, ", SignedHeaders=host, Signa", "ture=", red),
            [_join("AbCd", "Ef12=="), sec2],
        ),
        ("c2_normal_kv_keep", _join("AWS4-HMAC-", "SHA256 foo=bar, Signa", "ture=", sec2), _join("AWS4-HMAC-", "SHA256 foo=bar, Signa", "ture=", red), [sec2]),
        ("c2_quoted_kv_keep", _join("AWS4-HMAC-", 'SHA256 foo="bar", Signa', "ture=", sec2), _join("AWS4-HMAC-", 'SHA256 foo="bar", Signa', "ture=", red), [sec2]),
        # C3: optional // smuggling separator after [REDACTED] only when followed by secret/redacted token
        ("c3_cli_dbl_sec", _join("cli --to", "ken=", red, " // ", sec), _join("cli --to", "ken=", red), [sec]),
        ("c3_cli_dbl_red", _join("cli --to", "ken=", red, " // ", red), _join("cli --to", "ken=", red), []),
        ("c3_cli_dbl_sec_ok", _join("cli --to", "ken=", red, " // ", sec, " ok"), _join("cli --to", "ken=", red, " ok"), [sec]),
        ("c3_cli_dbl_retry", _join("cli --to", "ken=", red, " // retry"), _join("cli --to", "ken=", red, " // retry"), []),
        ("c3_cli_dbl_ok", _join("cli --to", "ken=", red, " // ok"), _join("cli --to", "ken=", red, " // ok"), []),
        ("c3_cli_sec_dbl_sec", _join("cli --to", "ken=", sec, " // ", sec2), _join("cli --to", "ken=", red), [sec, sec2]),
        ("c3_cli_chain_dbl", _join("cli --to", "ken=", red, " ", red, " // ", sec), _join("cli --to", "ken=", red), [sec]),
        ("c3_pct1_dbl_sec", _join("to", "ken=", red, "%20//%20", sec), _join("to", "ken=", red), [sec]),
        ("c3_pct1_dbl_ok", _join("to", "ken=", red, "%20//%20ok"), _join("to", "ken=", red, "%20//%20ok"), []),
        ("c3_pct2_dbl_sec", _join("to", "ken=", red, "%2520//%2520", sec), _join("to", "ken=", red), [sec]),
        ("c3_pct2_dbl_retry", _join("to", "ken=", red, "%2520//%2520retry"), _join("to", "ken=", red, "%2520//%2520retry"), []),
        ("c3_cli_dbl_dbl", _join("cli --to", "ken=", red, " // // ", sec), _join("cli --to", "ken=", red), [sec]),
        # I2: YAML inline key=val preservation, key= before quotes/[REDACTED], punctuation before colon/%3a/%253a, ASCII core
        ("i2_yaml_kv", _join("to", "ken: ", sec, " key=val"), _join("to", "ken: ", red, " key=val"), [sec]),
        ("i2_yaml_foo", _join("to", "ken: ", sec, " foo=bar"), _join("to", "ken: ", red, " foo=bar"), [sec]),
        ("i2_yaml_sens_kv", _join("to", "ken: ", sec, " pass", "word=", sec2), _join("to", "ken: ", red, " pass", "word=", red), [sec, sec2]),
        ("i2_red_pw_q", _join("to", "ken=", red, " pass", 'word="', red, '"'), _join("to", "ken=", red, " pass", 'word="', red, '"'), []),
        ("i2_red_kv_q_val", _join("to", "ken=", red, ' myKey1="hello"'), _join("to", "ken=", red, ' myKey1="hello"'), []),
        ("i2_red_kv_pct_q", _join("to", "ken=", red, " myKey1%3D%22hello%22"), _join("to", "ken=", red, " myKey1%3D%22hello%22"), []),
        ("i2_red_kv_pct2_q", _join("to", "ken=", red, " myKey1%253D%2522hi%2522"), _join("to", "ken=", red, " myKey1%253D%2522hi%2522"), []),
        ("i2_red_kv_bracket", _join("to", "ken=", red, " myKey1=", red), _join("to", "ken=", red, " myKey1=", red), []),
        ("i2_b64_before_q", _join("to", "ken=", red, " ", "abcd", '1234== "hi"'), _join("to", "ken=", red, ' "hi"'), [_join("abcd", "1234==")]),
        ("i2_colon_pct_dot", _join("to", "ken=", red, " X-Ok%3a."), _join("to", "ken=", red, " X-Ok%3a."), []),
        ("i2_colon_pct2_bang", _join("to", "ken=", red, " X-Ok%253a!"), _join("to", "ken=", red, " X-Ok%253a!"), []),
        ("i2_non_ascii", _join("to", "ken=", red, " Caf\u00e9123"), _join("to", "ken=", red, " Caf\u00e9123"), []),
        ("i2_non_ascii_stem", _join("to", "ken=", red, " \u00e9mysec", "ret"), _join("to", "ken=", red, " \u00e9mysec", "ret"), []),
    ]
    for name, raw, expected, forbidden in exact_cases:
        for cap_label, cap in (("none", None), ("512", 512)):
            p1 = mod.sanitize_diagnostic(raw, max_len=cap)
            p2 = mod.sanitize_diagnostic(p1, max_len=cap)
            p3 = mod.sanitize_diagnostic(p2, max_len=cap)
            for needle in forbidden:
                assert needle not in p1, f"{name}[{cap_label}]: leaked {needle!r} in {p1!r}"
            assert p1 == expected, f"{name}[{cap_label}]: {p1!r} != {expected!r}"
            assert p2 == p1, f"{name}[{cap_label}]: pass2 mismatch: {p1!r} != {p2!r}"
            assert p3 == p1, f"{name}[{cap_label}]: pass3 mismatch: {p1!r} != {p3!r}"
            assert "]]" not in p1, f"{name}[{cap_label}]: double closing bracket in {p1!r}"

    # Direct _looks_like_smuggled_secret checks for trailing punctuation + %3a/%253a and ASCII core.
    assert mod._looks_like_smuggled_secret("X-Ok%3a.") is False
    assert mod._looks_like_smuggled_secret("X-Ok%253a!") is False
    assert mod._looks_like_smuggled_secret("AuthHeader:?") is False
    assert mod._looks_like_smuggled_secret("Caf\u00e9123") is False
    assert mod._looks_like_smuggled_secret(_join("\u00e9mysec", "ret")) is False

    # I1: pad=420..505 sweep at default max_len=512 across all AWS4, percent-encoded, and YAML boundaries.
    sweep_bodies = [
        ("hdr_aws4_short", _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec, ", Signa", "ture=", sec2)),
        (
            "hdr_aws4_sh",
            _join(
                "Authori",
                "zation: AWS4-HMAC-",
                "SHA256 Creden",
                "tial=",
                red,
                "/20261225/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signa",
                "ture=",
                sec,
            ),
        ),
        (
            "hdr_aws4_long",
            _join(
                "Authori",
                "zation: AWS4-HMAC-",
                "SHA256 Creden",
                "tial=",
                red,
                "/20261225/us-east-1/s3/aws4_request, SignedHeaders=host, Signa",
                "ture=",
                sec,
                " ",
                "x" * 60,
            ),
        ),
        (
            "hdr_aws4_opaque",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 ", sec, ", SignedHeaders=host, Signa", "ture=", sec2),
        ),
        (
            "hdr_aws4_pct",
            _join("Authori", "zation%3A%20AWS4-HMAC-", "SHA256%20Creden", "tial%3D", sec, "%2C%20Signa", "ture%3D", sec2),
        ),
        (
            "proxy_hdr_aws4",
            _join("Proxy-Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", sec, ", Signa", "ture=", sec2),
        ),
        (
            "standalone_aws4",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", sec, ", SignedHeaders=host, Signa", "ture=", sec2),
        ),
        (
            "standalone_aws4_red",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", sec2),
        ),
        ("tok_pct1", _join("to", "ken%3D", sec, "%20retry")),
        ("tok_pct2", _join("to", "ken%253D", sec, "%2520retry")),
        ("tok_yaml", _join("to", "ken: ", sec, " retry")),
    ]
    for name, body in sweep_bodies:
        for pad in range(420, 506):
            raw = "a" * pad + " " + body
            p1 = mod.sanitize_diagnostic(raw)
            p2 = mod.sanitize_diagnostic(p1)
            p3 = mod.sanitize_diagnostic(p2)
            assert sec not in p1 and sec2 not in p1, f"{name}[pad={pad}]: leaked secret in {p1[pad:]!r}"
            assert p2 == p1, f"{name}[pad={pad}]: pass2 mismatch: {p1[pad:]!r} != {p2[pad:]!r}"
            assert p3 == p1, f"{name}[pad={pad}]: pass3 mismatch: {p1[pad:]!r} != {p3[pad:]!r}"
            assert len(p1) <= 512, f"{name}[pad={pad}]: exceeded max_len=512 ({len(p1)})"


def test_round4_remediation_regressions():
    red = "[REDACTED]"
    dred = "[[" + "REDACTED" + "]]"
    sec = _join("s3cr3t", "Tok99", "XyZ")
    sec2 = _join("AbCdEf", "Gh1234", "5678")
    f_sec = _join("-s3c", "r3t")
    f_hex = _join("-dead", "beef1234")
    f_abc = _join("-abc", "123")

    exact_cases = [
        # C1: smuggled tokens after unquoted already-redacted sensitive AWS4 params
        (
            "c1_aws4_cred_smug",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, " ", sec, ", Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c1_aws4_hdr_smug",
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, " ", sec, ", Signa", "ture=", sec2),
            _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c1_aws4_dbl_smug",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", dred, " ", sec, ", Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c1_aws4_sig_end",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red, " ", sec),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec],
        ),
        (
            "c1_aws4_no_comma",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, " ", sec, " Signa", "ture=", sec2),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, " Signa", "ture=", red),
            [sec, sec2],
        ),
        (
            "c1_aws4_pct",
            _join("AWS4-HMAC-", "SHA256%20Creden", "tial%3D", red, "%20", sec, "%2C%20Signa", "ture%3D", sec2),
            _join("AWS4-HMAC-", "SHA256%20Creden", "tial%3D", red, "%2C%20Signa", "ture%3D", red),
            [sec, sec2],
        ),
        (
            "c1_aws4_red_ok",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, " ", red, " ok"),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, " ok"),
            [],
        ),
        # C2: collapse balanced [[REDACTED]] before KV and _redact_red_smug_sp
        ("c2_red_dbl_sec", _join("to", "ken=", red, " ", dred, " ", sec), _join("to", "ken=", red), [sec]),
        ("c2_dbl_sec", _join("to", "ken=", dred, " ", sec), _join("to", "ken=", red), [sec]),
        ("c2_red_dbl_ok", _join("to", "ken=", red, " ", dred, " ok"), _join("to", "ken=", red, " ok"), []),
        ("c2_red_dbl", _join("to", "ken=", red, " ", dred), _join("to", "ken=", red), []),
        ("c2_yaml_dbl_sec", _join("to", "ken: ", dred, " ", sec), _join("to", "ken: ", red), [sec]),
        ("c2_pct_dbl_sec", _join("to", "ken=", red, "%20", dred, "%20", sec), _join("to", "ken=", red), [sec]),
        ("c2_triple_sec", _join("to", "ken=[", dred, "] ", sec), _join("to", "ken=", red), [sec]),
        # I1: glued tails after quoted AWS4 params include opening quote and trailing quotes
        (
            "i1_glued_extra",
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="', sec, '"extra, Signa', 'ture="', sec2, '"more'),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec, sec2, "extra", "more"],
        ),
        (
            "i1_glued_sq",
            _join("AWS4-HMAC-", "SHA256 Creden", "tial='", sec, "'extra, Signa", "ture='", sec2, "'more"),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", "ture=", red),
            [sec, sec2, "extra", "more"],
        ),
        (
            "i1_glued_adj_q",
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="a""b", Signa', 'ture="', sec2, '"'),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", 'ture="', red, '"'),
            ['"b"', sec2],
        ),
        (
            "i1_glued_trail_q",
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="', sec, '"extra", Signa', 'ture="', sec2, '"'),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", 'ture="', red, '"'),
            [sec, "extra", sec2],
        ),
        (
            "i1_glued_red_extra",
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="', red, '"extra, Signa', 'ture="', sec2, '"'),
            _join("AWS4-HMAC-", "SHA256 Creden", "tial=", red, ", Signa", 'ture="', red, '"'),
            ["extra", sec2],
        ),
        (
            "i1_quoted_normal",
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="', sec, '", Signa', 'ture="', sec2, '"'),
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="', red, '", Signa', 'ture="', red, '"'),
            [sec, sec2],
        ),
        (
            "i1_quoted_trail_dot",
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="', sec, '".'),
            _join("AWS4-HMAC-", "SHA256 Creden", 'tial="', red, '".'),
            [sec],
        ),
        # I2: shared CLI-flag check rejects digit-bearing pseudo-flags while keeping real flags
        ("i2_red_f_sec", _join("to", "ken=", red, " ", f_sec), _join("to", "ken=", red), [f_sec]),
        ("i2_red_f_hex", _join("to", "ken=", red, " ", f_hex), _join("to", "ken=", red), [f_hex]),
        ("i2_red_f_abc", _join("to", "ken=", red, " ", f_abc), _join("to", "ken=", red), [f_abc]),
        ("i2_yaml_f_sec", _join("to", "ken: ", sec, " ", f_sec), _join("to", "ken: ", red), [sec, f_sec]),
        ("i2_yaml_f_hex", _join("to", "ken: ", sec, " ", f_hex), _join("to", "ken: ", red), [sec, f_hex]),
        ("i2_yaml_f_abc", _join("to", "ken: ", sec, " ", f_abc), _join("to", "ken: ", red), [sec, f_abc]),
        ("i2_red_keep_v", _join("to", "ken=", red, " -v"), _join("to", "ken=", red, " -v"), []),
        ("i2_red_keep_flag", _join("to", "ken=", red, " -flag"), _join("to", "ken=", red, " -flag"), []),
        ("i2_red_keep_dry", _join("to", "ken=", red, " -dry-run"), _join("to", "ken=", red, " -dry-run"), []),
        ("i2_red_keep_under", _join("to", "ken=", red, " -dry_run"), _join("to", "ken=", red, " -dry_run"), []),
        ("i2_red_keep_long", _join("to", "ken=", red, " --verbose"), _join("to", "ken=", red, " --verbose"), []),
        ("i2_yaml_keep_v", _join("to", "ken: ", sec, " -v"), _join("to", "ken: ", red, " -v"), [sec]),
        ("i2_yaml_keep_flag", _join("to", "ken: ", sec, " -flag"), _join("to", "ken: ", red, " -flag"), [sec]),
        ("i2_yaml_keep_dry", _join("to", "ken: ", sec, " -dry-run"), _join("to", "ken: ", red, " -dry-run"), [sec]),
        ("i2_yaml_keep_long", _join("to", "ken: ", sec, " --verbose"), _join("to", "ken: ", red, " --verbose"), [sec]),
    ]
    for name, raw, expected, forbidden in exact_cases:
        for cap_label, cap in (("none", None), ("512", 512)):
            p1 = mod.sanitize_diagnostic(raw, max_len=cap)
            p2 = mod.sanitize_diagnostic(p1, max_len=cap)
            p3 = mod.sanitize_diagnostic(p2, max_len=cap)
            for needle in forbidden:
                assert needle not in p1, f"{name}[{cap_label}]: leaked {needle!r} in {p1!r}"
            assert p1 == expected, f"{name}[{cap_label}]: {p1!r} != {expected!r}"
            assert p2 == p1, f"{name}[{cap_label}]: pass2 mismatch: {p1!r} != {p2!r}"
            assert p3 == p1, f"{name}[{cap_label}]: pass3 mismatch: {p1!r} != {p3!r}"
            assert "]]" not in p1, f"{name}[{cap_label}]: double closing bracket in {p1!r}"

    for tok, expected in (
        (f_sec, False),
        (f_hex, False),
        (f_abc, False),
        ("-12345", False),
        ("-AbCdE", False),
        ("-v", True),
        ("-flag", True),
        ("-dry-run", True),
        ("-dry_run", True),
        ("--verbose", True),
    ):
        assert mod._is_cli_flag_tok(tok) is expected, f"_is_cli_flag_tok({tok!r}) != {expected}"

    # I3: _last_valid_aws4_hdr_cut semantics and O(N) scaling across 5k/10k/20k
    lead_hdr = _join(
        "Authori",
        "zation: AWS4-HMAC-",
        "SHA256 ",
        red,
        "/20261225/us-east-1/s3/aws4_request, Creden",
        "tial=",
        red,
        ", SignedHeaders=host;x-amz-date, Signa",
        "ture=",
        sec,
    )
    lead_cut = mod._stabilize_trunc_cut(lead_hdr, len(lead_hdr) - 1)
    assert lead_hdr[:lead_cut].endswith(_join("Creden", "tial=", red))

    cred_unit = _join("Creden", "tial=", red, ", ")
    bad_unit = _join("foo=", red, ", ")
    timings_stab: list[float] = []
    timings_san: list[float] = []
    for target in (5000, 10000, 20000):
        reps = target // len(cred_unit)
        pay = _join("Authori", "zation: AWS4-HMAC-", "SHA256 ") + cred_unit * reps + "x=y, " + bad_unit * reps
        expected_cut = len(_join("Authori", "zation: AWS4-HMAC-", "SHA256 ") + cred_unit * reps) - 2
        s_stab = []
        s_san = []
        for _ in range(3):
            t0 = time.perf_counter()
            got_cut = mod._stabilize_trunc_cut(pay, len(pay) - 1)
            s_stab.append(time.perf_counter() - t0)
            assert got_cut == expected_cut
            t0 = time.perf_counter()
            mod.sanitize_diagnostic(pay, max_len=len(pay) - 1)
            s_san.append(time.perf_counter() - t0)
        timings_stab.append(statistics.median(s_stab))
        timings_san.append(statistics.median(s_san))
    for label, vals in (("stabilize", timings_stab), ("sanitize", timings_san)):
        assert vals[2] < 0.05, f"I3 {label} 20k took {vals[2]:.4f}s >= 0.05s"
        for i in (1, 2):
            ratio = vals[i] / max(vals[i - 1], 0.002)
            assert ratio <= 2.5, f"I3 {label} step {i} ratio={ratio:.2f}x ({vals[i - 1]:.4f}s -> {vals[i]:.4f}s)"


def test_load_json_strict_handles_recursion_error(monkeypatch):
    def boom(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", boom)
    with pytest.raises(ValueError, match="nesting depth"):
        mod._load_json_strict("{}")


def test_ansi_controls_surrogates_truncation_and_preservation():
    red = "[REDACTED]"
    dirty = (
        "\x1b]0;evil\x07\x1bP1;dcs\x1b\\\x1b[31m\x1b(B"
        + "\u061c\u202e\u2066\u200b\ufeff\ud800\udfff\x00\x07\x7f\x9b31m"
        + "hello"
    )
    assert mod.sanitize_diagnostic(dirty, max_len=None) == "hello"

    for safe in (
        "https://example.com/docs/@alice/guide?page=2",
        "https://example.com:8443/@alice/post",
        "https://example.com/users/alice@example.com/profile",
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
        _join("Coo", "kie: is missing"),
        _join("the to", "ken / key is missing"),
        _join("the to", "ken count is 42 items"),
        _join("to", "ken=", red, " --verbose"),
        _join("to", "ken_count=42"),
        _join("to", "ken_ttl=3600"),
        _join("my-to", "ken-name=keep"),
        _join("Bea", "rer ", red, " good news arrived"),
        _join("the to", "ken ", red, " is 42 items"),
        "Encryption: AES-256\\nComment: benign note",
        "https://@example.com/path",
        "https://" + red + "@example.com/path",
        _join("OVH_APPLI", "CATION_KEY_NAME=keep"),
        _join("//= ", red, " --verbose"),
        _join("//= ", red, " ok"),
        "https://example.com:8443/users/alice@example.com/profile",
        "http://localhost:3000/users/alice@example.com/profile",
        "error: docs/alice@example.com",
        _join("to", "ken_count%3D42"),
        _join("to", "ken%3A%20missing"),
        _join("Coo", "kie%3A%20is%20missing"),
        _join("error Private-", "MAC: is missing"),
        _join("k=", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", "A" * 50),
        "AWS4-HMAC-SHA256 is required",
        _join("OVH_APP_K", "EY_NAME=keep"),
        _join("OVH_CONS_K", "EY_NAME=keep"),
        _join("ovh_app_k", "ey_prefix=keep"),
        _join("ovh_cons_k", "ey_count=42"),
        "https://example.com/bob/alice@example.com/profile",
        "http://localhost:3000/alice@example.com/profile",
        "users/alice@example.com/profile",
        "users/alice@example.com",
        "docs/alice@example.com",
        "docs/alice@example.com/p",
        "example.com/alice@example.com",
        "localhost/alice@example.com/p",
        "org/repo@main",
        "dir/file@2x.png",
        "assets/logo-dark@2x.png",
        "u/git@github.com/org/repo",
        "u/alice@example.com/p",
        "u/alice.bob@example.com",
    ):
        assert mod.sanitize_diagnostic(safe, max_len=None) == safe
        assert mod.sanitize_diagnostic(safe, max_len=512) == safe

    assert "keep" not in mod.sanitize_diagnostic(_join("my-to", "ken=keep"), max_len=None)

    # Truncation must never split [REDACTED] or combining sequences.
    cut_red = mod._truncate_safe("ab " + red + " cd", 8)
    assert "[R" not in cut_red and cut_red.endswith("...")
    cut_comb = mod._truncate_safe("ae\u0301e\u0301x", 5)
    assert cut_comb == "a..."
    cut_full_comb = mod._truncate_safe("e\u0301e\u0301e\u0301", 5)
    assert cut_full_comb == "e\u0301..."


def test_round5_aws4_lead_red_quoted_tail_and_cli_dbl_bracket():
    red = "[REDACTED]"
    # C1: _match_aws4_lead_red linear scanner semantics.
    assert mod._match_aws4_lead_red(red + "/20261225/us-east-1/s3/aws4_request, Signature=" + red) == (
        ", Signature=" + red,
        "Signature=" + red,
    )
    assert mod._match_aws4_lead_red("[" + red + "]/scope, Signature=" + red) == (
        ", Signature=" + red,
        "Signature=" + red,
    )
    assert mod._match_aws4_lead_red(red.lower() + "/foo%20%2520%2c%20Signature=" + red) == (
        "%20%2520%2c%20Signature=" + red,
        "Signature=" + red,
    )
    assert mod._match_aws4_lead_red(red + "%2fscope%2cSignature=" + red) == (
        "%2cSignature=" + red,
        "Signature=" + red,
    )
    assert mod._match_aws4_lead_red(red + "%252fscope%252c%2520Signature=" + red) == (
        "%252c%2520Signature=" + red,
        "Signature=" + red,
    )
    assert mod._match_aws4_lead_red(red + "%20%20, Signature=" + red) == (
        "%20%20, Signature=" + red,
        "Signature=" + red,
    )
    assert mod._match_aws4_lead_red(red + "/foo\t%20, Signature=" + red) == (
        "\t%20, Signature=" + red,
        "Signature=" + red,
    )
    assert mod._match_aws4_lead_red(red + "/foo%20bar, Signature=" + red) == (
        ", Signature=" + red,
        "Signature=" + red,
    )
    for no_match in (
        red + "/foo bar, Signature=" + red,
        red + "/foo\nbar, Signature=" + red,
        red + "/foo]bar, Signature=" + red,
        red + "/foo;bar, Signature=" + red,
        red + "/foo&bar, Signature=" + red,
        red + '/foo"bar, Signature=' + red,
        red + "/foo'bar, Signature=" + red,
        red + " + , Signature=" + red,
        red + "/foo, ",
        red + "/" + "%20" * 1000,
    ):
        assert mod._match_aws4_lead_red(no_match) is None, repr(no_match)

    # C1: 10k / 20k / 40k linear scaling for encoded whitespace without comma.
    hdr_lead = _join("Authori", "zation: AWS4-HMAC-", "SHA256 ") + red + "/"
    for unit in ("%20", "%2520", "%20%20"):
        timings = []
        for size in (10000, 20000, 40000):
            payload = hdr_lead + unit * (size // len(unit))
            samples = []
            for _ in range(3):
                t0 = time.perf_counter()
                out = mod.sanitize_diagnostic(payload, max_len=None)
                samples.append(time.perf_counter() - t0)
                assert out == hdr_lead[:-1]
            timings.append(statistics.median(samples))
        ratio = timings[2] / max(timings[0], 0.002)
        assert timings[2] < 0.15, f"{unit} 40k too slow: {timings}"
        assert ratio < 7.5, f"{unit} scaled nonlinearly 10k->40k: {timings} ({ratio:.2f}x)"

    # C2: Quoted smuggled tails in AWS4 headers must be redacted and remain idempotent.
    smug = _join("s3cr3t", "Tok99XyZ")
    sig = _join("AbCdEf", "Gh12345678")
    auth_aws4 = _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=") + red
    bare_aws4 = _join("AWS4-HMAC-", "SHA256 Creden", "tial=") + red
    sig_kv = _join("Signa", "ture=") + sig
    sig_red = _join("Signa", "ture=") + red
    c2_cases = [
        (f'{auth_aws4} "{smug}", {sig_kv}', f"{auth_aws4}, {sig_red}"),
        (f"{auth_aws4} '{smug}', {sig_kv}", f"{auth_aws4}, {sig_red}"),
        (f'{bare_aws4} "{smug}", {sig_kv}', f"{bare_aws4}, {sig_red}"),
        (f"{auth_aws4}%20%22{smug}%22%2C%20{sig_kv}", f"{auth_aws4}%2C%20{sig_red}"),
        (f"{auth_aws4}%20%27{smug}%27%2C%20{sig_kv}", f"{auth_aws4}%2C%20{sig_red}"),
        (f"{auth_aws4}%2520%2522{smug}%2522%252C%2520{sig_kv}", f"{auth_aws4}%252C%2520{sig_red}"),
        (f'{auth_aws4} \\"{smug}\\", {sig_kv}', f"{auth_aws4}, {sig_red}"),
        (f'{auth_aws4} "{red}" "{smug}", {sig_kv}', f"{auth_aws4}, {sig_red}"),
        (f'{auth_aws4} "{smug}"', auth_aws4),
        (f'{auth_aws4} "ok", {sig_kv}', f'{auth_aws4} "ok", {sig_red}'),
        (f'{auth_aws4} "{smug}" "ok", {sig_kv}', f'{auth_aws4} "ok", {sig_red}'),
        (f'{auth_aws4} "ok"', f'{auth_aws4} "ok"'),
    ]
    for raw, expected in c2_cases:
        p1 = mod.sanitize_diagnostic(raw, max_len=None)
        p2 = mod.sanitize_diagnostic(p1, max_len=None)
        p3 = mod.sanitize_diagnostic(p2, max_len=None)
        assert p1 == expected, f"{raw!r} -> {p1!r} != {expected!r}"
        assert p1 == p2 == p3
        assert smug not in p1
        assert sig not in p1

    # I1: [[REDACTED]] collapse runs before CLI secret-flag redaction.
    for raw in (
        _join("cli --to", "ken=[", red, "] ", smug),
        _join("cli --to", "ken=[", red, "] ", red, " ", smug),
        _join("cli --to", "ken=[[", red, "]] ", smug),
    ):
        expected = _join("cli --to", "ken=", red)
        p1 = mod.sanitize_diagnostic(raw, max_len=None)
        p2 = mod.sanitize_diagnostic(p1, max_len=None)
        p3 = mod.sanitize_diagnostic(p2, max_len=None)
        assert p1 == expected, f"{raw!r} -> {p1!r} != {expected!r}"
        assert p1 == p2 == p3
        assert smug not in p1


def test_round5_followup_aws4_brackets_tails_and_multiline():
    red = "[REDACTED]"
    smug = _join("s3cr3t", "Tok99XyZ")
    smug_scope = _join("s3cr3t", "/scope")
    smug_under = _join("x_y_z_", "secret")
    smug_abc = _join("abc", "12")
    sig = _join("AbCdEf", "Gh12345678")
    hdr_auth = _join("Authori", "zation: AWS4-HMAC-", "SHA256 ")
    hdr_proxy = _join("Proxy-Authori", "zation: AWS4-HMAC-", "SHA256 ")
    bare = _join("AWS4-HMAC-", "SHA256 ")
    cred_k = _join("Creden", "tial=")
    sig_k = _join("Signa", "ture=")

    def check_case(raw: str, expected: str, forbidden: tuple[str, ...] = ()) -> None:
        p1 = mod.sanitize_diagnostic(raw, max_len=None)
        p2 = mod.sanitize_diagnostic(p1, max_len=None)
        p3 = mod.sanitize_diagnostic(p2, max_len=None)
        assert p1 == expected, f"{raw!r} -> {p1!r} != {expected!r}"
        assert p1 == p2 == p3, f"not idempotent: {raw!r} -> {p1!r} / {p2!r} / {p3!r}"
        assert "]]" not in p1, f"double closing bracket in {p1!r}"
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} in {p1!r}"

    # I2: 3+ balanced brackets around REDACTED collapse before _redact_aws4_auth.
    for raw, expected in (
        (f"{hdr_auth}[[[{red}]]]/scope, {sig_k}{sig}", f"{hdr_auth}{red}, {sig_k}{red}"),
        (f"{hdr_auth}[[[[{red}]]]]/scope, {sig_k}{sig}", f"{hdr_auth}{red}, {sig_k}{red}"),
        (f"{hdr_proxy}[[[{red}]]]/scope, {sig_k}{sig}", f"{hdr_proxy}{red}, {sig_k}{red}"),
        (f"{bare}[[[{red}]]]/scope, {sig_k}{sig}", f"{bare}{red}/scope, {sig_k}{red}"),
        (f"{hdr_auth}{cred_k}[[[{red}]]], {sig_k}{sig}", f"{hdr_auth}{cred_k}{red}, {sig_k}{red}"),
        (f'{hdr_auth}{cred_k}[[[{red}]]] "{smug}", {sig_k}{sig}', f"{hdr_auth}{cred_k}{red}, {sig_k}{red}"),
        (f"{bare}{cred_k}[[[{red}]]]+%22{smug}%22, {sig_k}{sig}", f"{bare}{cred_k}{red}, {sig_k}{red}"),
    ):
        check_case(raw, expected, (smug, sig))

    # C1: Glued quoted tails, +/%2b/%252b quote tails, and quoted [REDACTED] values.
    for pfx in (hdr_auth, hdr_proxy, bare):
        for raw, expected in (
            (f'{pfx}{cred_k}{red}"{smug}", {sig_k}{sig}', f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f"{pfx}{cred_k}{red}'{smug}', {sig_k}{sig}", f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f"{pfx}{cred_k}{red}%22{smug}%22, {sig_k}{sig}", f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f"{pfx}{cred_k}{red}+%22{smug}%22, {sig_k}{sig}", f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f"{pfx}{cred_k}{red}%2b%22{smug}%22, {sig_k}{sig}", f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f"{pfx}{cred_k}{red}%252b%22{smug}%22, {sig_k}{sig}", f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f'{pfx}{cred_k}{red}\\"{smug}\\", {sig_k}{sig}', f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f'{pfx}{cred_k}{red}\\\\"{smug}\\\\", {sig_k}{sig}', f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f'{pfx}{cred_k}{red}+"{smug}", {sig_k}{sig}', f"{pfx}{cred_k}{red}, {sig_k}{red}"),
            (f'{pfx}{sig_k}"{red}" "{smug}"', f"{pfx}{sig_k}{red}"),
            (f'{pfx}{sig_k}"{red}""{smug}"', f"{pfx}{sig_k}{red}"),
            (f'{pfx}{sig_k}"{red}"+%22{smug}%22', f"{pfx}{sig_k}{red}"),
            (f'{pfx}{sig_k}"{red}"%2b%22{smug}%22', f"{pfx}{sig_k}{red}"),
            (f'{pfx}{sig_k}"{red}"%252b%22{smug}%22', f"{pfx}{sig_k}{red}"),
            (f'{pfx}{cred_k}"{red}" "{smug}" "ok", {sig_k}{sig}', f'{pfx}{cred_k}{red} "ok", {sig_k}{red}'),
        ):
            check_case(raw, expected, (smug, sig))
    check_case(
        f'{bare}{cred_k}"{red}" "ok", {sig_k}{sig}',
        f'{bare}{cred_k}"{red}" "ok", {sig_k}{red}',
        (sig,),
    )

    # C2: Quoted non-stopword tails must be redacted; stopword tails step cleanly.
    for tok in ("foo/bar", "foo", "a b", "foo=bar", smug_scope, smug_under, smug_abc, ""):
        for pfx in (hdr_auth, hdr_proxy, bare):
            check_case(
                f'{pfx}{cred_k}{red} "{tok}", {sig_k}{sig}',
                f"{pfx}{cred_k}{red}, {sig_k}{red}",
                (tok, sig) if tok else (sig,),
            )
    for raw, expected, forbidden in (
        (f'{hdr_auth}{cred_k}{red} "ok" "{smug}", {sig_k}{sig}', f"{hdr_auth}{cred_k}{red}, {sig_k}{red}", (smug, sig)),
        (f'{hdr_auth}{cred_k}{red} "missing" "{smug}", {sig_k}{sig}', f"{hdr_auth}{cred_k}{red}, {sig_k}{red}", (smug, sig)),
        (f'{bare}{cred_k}{red} ok "{smug}", {sig_k}{sig}', f"{bare}{cred_k}{red}, {sig_k}{red}", (smug, sig)),
        (f'{bare}{cred_k}{red} "ok" ok "{smug}", {sig_k}{sig}', f"{bare}{cred_k}{red}, {sig_k}{red}", (smug, sig)),
        (
            f'{hdr_auth}{cred_k}{red} "ok" "missing" "{smug}" "invalid", {sig_k}{sig}',
            f'{hdr_auth}{cred_k}{red} "invalid", {sig_k}{red}',
            (smug, sig),
        ),
        (
            f'{hdr_auth}{cred_k}{red} "ok" SignedHeaders=host, {sig_k}{sig}',
            f'{hdr_auth}{cred_k}{red} "ok" SignedHeaders=host, {sig_k}{red}',
            (sig,),
        ),
        (
            f'{hdr_auth}{cred_k}{red} "missing" SignedHeaders=host, {sig_k}{sig}',
            f'{hdr_auth}{cred_k}{red} "missing" SignedHeaders=host, {sig_k}{red}',
            (sig,),
        ),
        (
            f"{bare}{cred_k}{red} ok SignedHeaders=host, {sig_k}{sig}",
            f"{bare}{cred_k}{red} ok SignedHeaders=host, {sig_k}{red}",
            (sig,),
        ),
        (
            f'{hdr_auth}{cred_k}{red} "missing", {sig_k}{sig}',
            f'{hdr_auth}{cred_k}{red} "missing", {sig_k}{red}',
            (sig,),
        ),
        (
            f"{bare}{cred_k}{red} missing, {sig_k}{sig}",
            f"{bare}{cred_k}{red} missing, {sig_k}{red}",
            (sig,),
        ),
        (
            f'{hdr_auth}{cred_k}{red} " ok ", {sig_k}{sig}',
            f'{hdr_auth}{cred_k}{red} " ok ", {sig_k}{red}',
            (sig,),
        ),
        (f'{bare}{cred_k}{red} "ok', f"{bare}{cred_k}{red}", ()),
    ):
        check_case(raw, expected, forbidden)

    # I1: Multiline CR/LF inside AWS4 header value must not leak or diverge across passes.
    for raw, expected, forbidden in (
        (f"{hdr_auth}{red}/foo\nbar, {sig_k}{red}", f"{hdr_auth}{red}, {sig_k}{red}", ("bar",)),
        (f"{hdr_auth}{red}/foo\rbar, {sig_k}{red}", f"{hdr_auth}{red}, {sig_k}{red}", ("bar",)),
        (f"{hdr_auth}{red}/foo\n{smug}, {sig_k}{sig}", f"{hdr_auth}{red}, {sig_k}{red}", (smug, sig)),
        (f"{hdr_proxy}{red}/foo\n{smug}, {sig_k}{sig}", f"{hdr_proxy}{red}, {sig_k}{red}", (smug, sig)),
        (f'{hdr_auth}{cred_k}{red}\n"{smug}", {sig_k}{sig}', f"{hdr_auth}{cred_k}{red}, {sig_k}{red}", (smug, sig)),
        (
            _join("Authori", "zation: Bea", "rer ", red, "\nfoo=bar"),
            _join("Authori", "zation: Bea", "rer ", red, " foo=bar"),
            (),
        ),
        (
            _join("Authori", "zation: Bea", "rer ", red, "\n", hdr_auth, red, "/foo\nbar, ", sig_k, red),
            _join("Authori", "zation: Bea", "rer ", red, " ", hdr_auth, red, ", ", sig_k, red),
            ("bar",),
        ),
    ):
        check_case(raw, expected, forbidden)

    # Round 6 C1: Leading [REDACTED] with +/%2b/%252b/space quoted tails or /scope+quoted tails without Credential=.
    for pfx in (hdr_auth, hdr_proxy, bare):
        for raw, expected in (
            (f"{pfx}[[[[[{red}]]]]]+%22{smug}%22, {sig_k}{sig}", f"{pfx}{red}, {sig_k}{red}"),
            (f"{pfx}{red}+%22{smug}%22, {sig_k}{sig}", f"{pfx}{red}, {sig_k}{red}"),
            (f"{pfx}{red}%2b%22{smug}%22, {sig_k}{sig}", f"{pfx}{red}, {sig_k}{red}"),
            (f"{pfx}{red}%252b%2522{smug}%2522, {sig_k}{sig}", f"{pfx}{red}, {sig_k}{red}"),
            (f"{pfx}{red} %22{smug}%22, {sig_k}{sig}", f"{pfx}{red}, {sig_k}{red}"),
            (f'{pfx}{red}+"{smug}", {sig_k}{sig}', f"{pfx}{red}, {sig_k}{red}"),
            (f"{pfx}{red}/scope+%22{smug}%22, {sig_k}{sig}", f"{pfx}{red}, {sig_k}{red}"),
        ):
            check_case(raw, expected, (smug, sig))
    for pad in range(430, 445):
        raw = "a" * pad + " " + f"{hdr_auth}[[[[[{red}]]]]]+%22{smug}%22, {sig_k}{sig}"
        p1 = mod.sanitize_diagnostic(raw, max_len=512)
        p2 = mod.sanitize_diagnostic(p1, max_len=512)
        p3 = mod.sanitize_diagnostic(p2, max_len=512)
        assert p1 == p2 == p3, f"trunc not idempotent pad={pad}: {p1!r} / {p2!r} / {p3!r}"
        assert smug not in p1 and sig not in p1, f"trunc leaked pad={pad}: {p1!r}"

    # Round 6 C2: Unquoted non-stopword tails after redacted AWS4 params must be redacted.
    for tok in ("foo", "pass1", "ok+foo", "foo/bar", "abcd", "ok foo"):
        for pfx in (hdr_auth, hdr_proxy, bare):
            check_case(
                f"{pfx}{cred_k}{red} {tok}, {sig_k}{sig}",
                f"{pfx}{cred_k}{red}, {sig_k}{red}",
                (tok, sig),
            )
    for pfx in (hdr_auth, hdr_proxy, bare):
        check_case(
            f"{pfx}{cred_k}{red} ok, {sig_k}{sig}",
            f"{pfx}{cred_k}{red} ok, {sig_k}{red}",
            (sig,),
        )

    # Round 6 I1: Matched quoted [REDACTED] after =/%3d/%253d with trailing stopwords and JSON control.
    json_auth = _join('{"Authori', 'zation": "AWS4-HMAC-', "SHA256 Creden", "tial=", red, ", Signa", "ture=", red, '", "other": "val"}')
    for raw, expected, forbidden in (
        (f'{hdr_auth}{cred_k}"{red}" "ok", {sig_k}{sig}', f'{hdr_auth}{cred_k}"{red}" "ok", {sig_k}{red}', (sig,)),
        (f'{hdr_proxy}{cred_k}"{red}" "ok", {sig_k}{sig}', f'{hdr_proxy}{cred_k}"{red}" "ok", {sig_k}{red}', (sig,)),
        (f'{bare}{cred_k}"{red}" "ok", {sig_k}{sig}', f'{bare}{cred_k}"{red}" "ok", {sig_k}{red}', (sig,)),
        (f'{hdr_auth}{cred_k}"{red}" "missing", {sig_k}{sig}', f'{hdr_auth}{cred_k}"{red}" "missing", {sig_k}{red}', (sig,)),
        (f'{hdr_proxy}{cred_k}"{red}" "missing", {sig_k}{sig}', f'{hdr_proxy}{cred_k}"{red}" "missing", {sig_k}{red}', (sig,)),
        (f'{bare}{cred_k}"{red}" "missing", {sig_k}{sig}', f'{bare}{cred_k}"{red}" "missing", {sig_k}{red}', (sig,)),
        (f'{hdr_auth}{cred_k}"{red}" ok, {sig_k}{sig}', f'{hdr_auth}{cred_k}"{red}" ok, {sig_k}{red}', (sig,)),
        (f'{hdr_auth}{cred_k}%22{red}%22 "ok", {sig_k}{sig}', f'{hdr_auth}{cred_k}{red} "ok", {sig_k}{red}', (sig,)),
        (json_auth, json_auth, ()),
    ):
        check_case(raw, expected, forbidden)

    # Linear O(N) scaling at 4k / 40k for _match_aws4_lead_red and sanitize_diagnostic.
    def _median_run(fn_call) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn_call()
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    for fn, build in (
        ("lead_red", lambda sz: mod._match_aws4_lead_red(red + "/" + "a" * sz + ", " + sig_k + red)),
        ("tail_ok", lambda sz: mod.sanitize_diagnostic(f"{bare}{cred_k}{red}" + ' "ok"' * (sz // 5), max_len=None)),
        ("nl_aws4", lambda sz: mod.sanitize_diagnostic(f"{hdr_auth}{red}/" + "a" * sz + f"\nbar, {sig_k}{red}", max_len=None)),
    ):
        t_lo = _median_run(lambda b=build: b(4000))
        t_hi = _median_run(lambda b=build: b(40000))
        ratio = t_hi / max(t_lo, 0.002)
        assert t_hi < 0.25, f"{fn} 40k too slow: {t_lo:.4f}s -> {t_hi:.4f}s"
        assert ratio < 15.0, f"{fn} scaled nonlinearly 4k->40k: {t_lo:.4f}s -> {t_hi:.4f}s ({ratio:.2f}x)"

    for fn, build in (
        ("r6_c1_lead_plus_q", lambda sz: f"{hdr_auth}{red}+%22" + "a" * sz + f"%22, {sig_k}{sig}"),
        ("r6_c2_unq_tail", lambda sz: f"{bare}{cred_k}{red}" + " ok" * (sz // 3) + f", {sig_k}{sig}"),
        ("r6_i1_q_red_ok", lambda sz: hdr_auth + f'{cred_k}"{red}" ok, ' * (sz // 28) + f"{sig_k}{sig}"),
    ):
        t_lo = _median_run(lambda b=build: mod.sanitize_diagnostic(b(4000), max_len=None))
        t_hi = _median_run(lambda b=build: mod.sanitize_diagnostic(b(32000), max_len=None))
        ratio = t_hi / max(t_lo, 0.002)
        assert t_hi < 0.25, f"{fn} 32k too slow: {t_lo:.4f}s -> {t_hi:.4f}s"
        assert ratio < 15.0, f"{fn} scaled nonlinearly 4k->32k: {t_lo:.4f}s -> {t_hi:.4f}s ({ratio:.2f}x)"


def test_round7_aws4_lead_dot_env_json_and_trunc():
    hdr_auth = _join("Authori", "zation: AWS4-HMAC-", "SHA256 ")
    hdr_proxy = _join("Proxy-Authori", "zation: AWS4-HMAC-", "SHA256 ")
    bare = _join("AWS4-HMAC-", "SHA256 ")
    cred_k = _join("Creden", "tial=")
    sig_k = _join("Signa", "ture=")
    x_cred_pct = _join("X-Amz-Creden", "tial%3D")
    x_tok_pct2 = _join("X-Amz-Security-To", "ken%253d")
    x_tok_eq = _join("X-Amz-Security-To", "ken=")
    tok_k = _join("to", "ken=")
    red = "[REDACTED]"
    smug = _join("s3cr", "3tTok", "99XyZ")
    sig = _join("AbCd", "EfGh", "1234", "5678")
    akia = _join("AK", "IA", "1234")
    auth_key = _join("Authori", "zation")

    def check_case(raw: str, expected: str, forbidden: tuple[str, ...]) -> None:
        p1 = mod.sanitize_diagnostic(raw, max_len=None)
        p2 = mod.sanitize_diagnostic(p1, max_len=None)
        p3 = mod.sanitize_diagnostic(p2, max_len=None)
        p4 = mod.sanitize_diagnostic(p3, max_len=None)
        assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        assert p1 == p2 == p3 == p4, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}"
        for secret in forbidden:
            assert secret not in p1, f"leaked {secret!r} in {p1!r}"

    # C1: _is_clean_aws4_lead_red unit checks and end-to-end lead redaction.
    for clean in (
        red,
        f"{red}/20250101/us-east-1/s3/aws4_request",
        f"{red}/foo",
        "[[REDACTED]]/20250101/us-east-1/s3/aws4_request",
        f"{red}%2f20250101%2fus-east-1%2fs3%2faws4_request",
        f"{red}%252f20250101%252fus-east-1%252fs3%252faws4_request",
        f"{red}...",
    ):
        assert mod._is_clean_aws4_lead_red(clean) is True, f"expected clean: {clean!r}"
    for dirty in (
        f"{red}+{smug}",
        f"{red}%2b{smug}",
        f"{red}%252b{smug}",
        f"{red}%2B{smug}",
        f"{red}++{smug}",
        f"{red}/scope+{smug}",
        f"{red}{smug}",
        f"{red}/scope{smug}",
        f"{red}/scope{akia}",
        f"{red}%252fscope%252B{smug}",
    ):
        assert mod._is_clean_aws4_lead_red(dirty) is False, f"expected dirty: {dirty!r}"
        check_case(f"{bare}{dirty}, {sig_k}{sig}", f"{bare}{red}, {sig_k}{red}", (smug, sig, akia))
        check_case(f"{hdr_auth}{dirty}, {sig_k}{sig}", f"{hdr_auth}{red}, {sig_k}{red}", (smug, sig, akia))
    check_case(
        f"{bare}{red}/20250101/us-east-1/s3/aws4_request, {sig_k}{sig}",
        f"{bare}{red}/20250101/us-east-1/s3/aws4_request, {sig_k}{red}",
        (sig,),
    )
    check_case(
        f"{hdr_auth}{red}/20250101/us-east-1/s3/aws4_request, {sig_k}{sig}",
        f"{hdr_auth}{red}, {sig_k}{red}",
        (sig,),
    )

    # C2: Dot continuation inside _scan_aws4_redacted_tail and saw_sentence_dot.
    for pfx in (hdr_auth, hdr_proxy, bare):
        check_case(
            f'{pfx}{cred_k}{red} "ok". {smug}, {sig_k}{sig}',
            f"{pfx}{cred_k}{red}, {sig_k}{red}",
            (smug, sig),
        )
        check_case(
            f"{pfx}{cred_k}{red}. Done, {sig_k}{sig}",
            f"{pfx}{cred_k}{red}. Done, {sig_k}{red}",
            (sig,),
        )
        check_case(f"{pfx}{sig_k}{red}. Done", f"{pfx}{sig_k}{red}. Done", ())
        for sep in (". ", ".. ", ".%20", ".%2520"):
            check_case(f"{pfx}{sig_k}{red}{sep}{smug}", f"{pfx}{sig_k}{red}", (smug,))

    # I1: Separator/escape tokens before quoted/escaped [REDACTED] in header, env-eq, and pct-kv.
    for raw, expected in (
        (f'{hdr_auth}{cred_k}%20"{red}"', f'{hdr_auth}{cred_k}%20"{red}"'),
        (f'{hdr_auth}{cred_k}+"{red}"', f'{hdr_auth}{cred_k}+"{red}"'),
        (f'{hdr_auth}{cred_k}\\"{red}\\"', f'{hdr_auth}{cred_k}\\"{red}\\"'),
        (f"{hdr_auth}{cred_k}\\'{red}\\'", f"{hdr_auth}{cred_k}\\'{red}\\'"),
        (f'{hdr_auth}{cred_k}%2b"{red}"', f'{hdr_auth}{cred_k}%2b"{red}"'),
        (f'{hdr_auth}{cred_k}%252b"{red}"', f'{hdr_auth}{cred_k}%252b"{red}"'),
        (f'{hdr_auth}{cred_k}%2520"{red}"', f'{hdr_auth}{cred_k}%2520"{red}"'),
        (f'{hdr_auth}{cred_k}\\\\"{red}\\\\"', f'{hdr_auth}{cred_k}\\\\"{red}\\\\"'),
        (f'{bare}{cred_k}%20"{red}"', f'{bare}{cred_k}%20"{red}"'),
        (f'{bare}{cred_k}+"{red}"', f'{bare}{cred_k}+"{red}"'),
        (f'{bare}{cred_k}\\"{red}\\"', f'{bare}{cred_k}\\"{red}\\"'),
        (f'{tok_k}%20"{red}"', f'{tok_k}%20"{red}"'),
        (f'{tok_k}+"{red}"', f'{tok_k}+"{red}"'),
        (f'{tok_k}\\"{red}\\"', f'{tok_k}\\"{red}\\"'),
        (f"{tok_k}%2520'{red}'", f"{tok_k}%2520'{red}'"),
        (f'{hdr_auth}{x_tok_pct2}\\"{sig}\\"', f'{hdr_auth}{x_tok_pct2}\\"{red}\\"'),
        (f"{hdr_auth}{x_cred_pct}%2b\\'{red}\\'", f"{hdr_auth}{x_cred_pct}%2b\\'{red}\\'"),
        (f'{{"{auth_key}": "{bare}{x_tok_eq}%2522{red}%2522. Done", "other": "val"}}',
         f'{{"{auth_key}": "{bare}{x_tok_eq}{red}. Done", "other": "val"}}'),
        (f"{_join('api_', 'key')}=ok. {smug}", f"{_join('api_', 'key')}={red}"),
    ):
        check_case(raw, expected, (smug, sig))

    # I2: Trailing whitespace before outer JSON closing quote must not eat sibling keys.
    json_ws = f'{{"{auth_key}": "{bare}{cred_k}{red}, {sig_k}{red} ", "other": "val"}}'
    check_case(json_ws, json_ws, ())

    # I3: Truncation stabilization across quoted/unquoted redacted AWS4 params and trailing stopwords.
    for label, body in (
        ("q_red_ok", f'{hdr_auth}{cred_k}"{red}" "ok", {sig_k}{sig}'),
        ("unq_red_ok", f"{hdr_auth}{cred_k}{red} ok, {sig_k}{sig}"),
        ("q_red_q_ok", f'{hdr_auth}{cred_k}"{red}" "ok" "missing", {sig_k}{sig}'),
        ("unq_red_q_ok", f'{hdr_auth}{cred_k}{red} "ok", {sig_k}{sig}'),
        ("q_red_only", f'{hdr_auth}{cred_k}"{red}", {sig_k}{sig}'),
    ):
        for pad in range(425, 466):
            raw = "a" * pad + " " + body
            p1 = mod.sanitize_diagnostic(raw, max_len=512)
            p2 = mod.sanitize_diagnostic(p1, max_len=512)
            p3 = mod.sanitize_diagnostic(p2, max_len=512)
            assert p1 == p2 == p3, f"{label} pad={pad} not idempotent: {p1!r} / {p2!r}"
            assert smug not in p1 and sig not in p1, f"{label} pad={pad} leaked: {p1!r}"

    # Round 7/8 4k->32k O(N) scaling checks on repeated inner-loop triggers.
    def _med(fn_call) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn_call()
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    for name, build in (
        ("a_eq_pct", lambda sz: "a=%" * (sz // 3)),
        ("a_col_pct", lambda sz: "a:%" * (sz // 3)),
        ("a_eq_brack", lambda sz: "a=[" * (sz // 3)),
        ("a_eq_bs", lambda sz: "a=\\" * (sz // 3)),
        ("a_pct3d_pct", lambda sz: "a%3d%" * (sz // 5)),
        ("a_eq_pct22", lambda sz: "a=%22" * (sz // 5)),
        ("pct20", lambda sz: "%20" * (sz // 3)),
        ("spaces", lambda sz: " " * sz),
        ("quotes", lambda sz: '"' * sz),
        ("dot_sp", lambda sz: f"{bare}{cred_k}{red} " + ". " * (sz // 2)),
        ("rep_ok", lambda sz: f"{bare}{cred_k}{red}" + ' "ok"' * (sz // 5)),
        ("rep_dot_done", lambda sz: f"{bare}{cred_k}{red}" + ". Done " * (sz // 7)),
        ("auth_bs_run", lambda sz: f"{hdr_auth}{cred_k}=" + "\\" * sz + '"'),
    ):
        t4 = _med(lambda b=build: mod.sanitize_diagnostic(b(4000), max_len=None))
        t32 = _med(lambda b=build: mod.sanitize_diagnostic(b(32000), max_len=None))
        ratio = t32 / max(t4, 0.002)
        assert t32 < 0.25, f"{name} 32k too slow: {t4:.4f}s -> {t32:.4f}s"
        assert ratio < 15.0, f"{name} scaled nonlinearly 4k->32k: {t4:.4f}s -> {t32:.4f}s ({ratio:.2f}x)"


def test_round8_reviewer_a8_c1_i1_i2_and_redos():
    auth = _join("Authori", "zation")
    proxy = _join("Proxy-Authori", "zation")
    aws4 = _join("AWS4-HMAC-", "SHA256")
    cred_k = _join("Creden", "tial=")
    tok_k = _join("to", "ken")
    api_k = _join("api_", "key")
    ovh_app = _join("X-Ovh-App", "Key")
    ovh_cons = _join("X-Ovh-Cons", "Key")
    ovh_cons_q = _join("ovh_cons_", "key")
    red = "[REDACTED]"
    sec = _join("s3cr3t", "Tok99")
    sig = _join("AbCdEf", "12Gh34")
    opaque = _join("opaq", "ueTok")

    def check_idem(raw: str, forbidden: tuple[str, ...], expected: str | None = None, max_len: int | None = None) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
        p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
        assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        for secret in forbidden:
            assert secret not in p1, f"leaked {secret!r} in {p1!r} (raw={raw!r})"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        return p1

    # C1: arbitrary quoted values after AWS4-HMAC-SHA256 <sep>= across all quote styles.
    for raw, exp in (
        (f'{auth}: {aws4}+=\\"{sec}\\"', f"{auth}: {aws4}+{red}"),
        (f'{auth}: {aws4}%2b=\\"{sec}\\"', f"{auth}: {aws4}%2b{red}"),
        (f'{auth}: {aws4}%252b=\\"{sec}\\"', f"{auth}: {aws4}%252b{red}"),
        (f'{auth}: {aws4}+="{sec}"', f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}+=\\'{sec}\\'", f"{auth}: {aws4}+{red}"),
        (f'{auth}: {aws4} =\\"{sec}\\"', f"{auth}: {aws4} {red}"),
        (f'{auth}: {aws4}+=\\\\"{sec}\\\\"', f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}+=\\\\'{sec}\\\\'", f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}+='{sec}'", f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}+=%22{sec}%22", f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}+=%2522{sec}%2522", f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}+=%27{sec}%27", f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}+=%2527{sec}%2527", f"{auth}: {aws4}+{red}"),
        (f"{auth}: {aws4}%2b%3d%22{sec}%22", f"{auth}: {aws4}%2b{red}"),
        (f"{auth}: {aws4}%252b%253d%2522{sec}%2522", f"{auth}: {aws4}%252b{red}"),
        (f'{auth}: {aws4}+="a\\"{sec}b"', f"{auth}: {aws4}+{red}"),
        (f'{auth}: {aws4}+="{sec}" "other"', f"{auth}: {aws4}+{red}"),
        (f"{auth}%3A{aws4} %253d%2527{sec}\\r\\nNext: ok", f"{auth}%3A{aws4} {red}\\r\\nNext: ok"),
    ):
        check_idem(raw, (sec,), exp)

    # I1: truncation stabilization across +/\\/pct-plus/pct-eq/quote prefixes (pad=485..505).
    for pat in (
        f'{tok_k}=+"{sec}"',
        f'{tok_k}=\\\\"{sec}\\\\"',
        f'{tok_k}%3d%2b"{sec}"',
        f'{tok_k}%3d%252b"{sec}"',
        f'{tok_k}%3d\\\\\\\\"{sec}\\\\\\\\"',
        f'{tok_k}=%2b"{sec}"',
        f'{tok_k}=++"{sec}"',
        f'{tok_k}=+%20+"{sec}"',
        f'{tok_k}=+"{red}"',
        f'{tok_k}=\\\\"{red}\\\\"',
        f'{tok_k}%3d%2b"{red}"',
        f'{tok_k}%3d%252b"{red}"',
        f'{tok_k}%3d\\\\"{red}\\\\"',
        f'{tok_k}=%2b"{red}"',
        f'{tok_k}=++"{red}"',
        f'{tok_k}=+%20+"{red}"',
    ):
        for pad in range(485, 506):
            check_idem("a" * pad + " " + pat, (sec,), max_len=512)
    for pat in (
        f"{api_k}%253a%252b\\\\'{sec}\\\\'",
        f"{tok_k}%253d+%2527{red}%2527",
    ):
        for pad in range(475, 506):
            check_idem("a" * pad + " " + pat, (sec,), max_len=512)

    # I2: enclosing quote backward lookup across [Proxy-]Authorization and glued quote tails.
    for raw, exp, forb in (
        (f'"{auth}: {aws4} {cred_k}{red}""{sec}"', f'"{auth}: {aws4} {cred_k}{red}"', (sec,)),
        (f'"{proxy}:{aws4}%2b{opaque}"', f'"{proxy}:{aws4}%2b{red}"', (opaque,)),
        (f'{aws4}%2520{red}/{sec}""{sig}', f"{aws4}%2520{red}", (sec, sig)),
        (f'{aws4} {red}"ok"{sig}', f"{aws4} {red}", (sig,)),
        (f'"{auth}%253a{aws4}+{opaque}%2522%2522. Done"', f'"{auth}%253a{aws4}+{red}. Done"', (opaque,)),
        (f'{aws4} {red}"". Done', f"{aws4} {red}. Done", ()),
        (
            f'\\"{proxy}%253A%2520{aws4}\t{red}/%2b{sec}"". {sec}\\"',
            f'\\"{proxy}%253A%2520{aws4} {red}\\"',
            (sec,),
        ),
        (f'"{auth}: {aws4} {cred_k}{red}", "other": "val"', f'"{auth}: {aws4} {cred_k}{red}", "other": "val"', ()),
    ):
        check_idem(raw, forb, exp)

    # Differential-fuzz regressions: OVH short headers, semicolon query sep, and escaped-quote query values.
    check_idem(
        f'{ovh_cons}%253a{_join("Bea", "rer")} {red}/p@{sec}%2f{sec}%2540{sec}%40{sec}"',
        (sec,),
        f'{ovh_cons}%253a{red}"',
    )
    check_idem(f"{ovh_app}%3a{_join('Ba', 'sic')} {sec}", (sec,), f"{ovh_app}%3a{red}")
    check_idem(
        f"https://example.com/p?x=1;{ovh_cons_q}=%27{sec}%27;y=2",
        (sec,),
        f"https://example.com/p?x=1;{ovh_cons_q}={red};y=2",
    )
    check_idem(f"https://example.com/p?x=1&{ovh_cons_q}=%20\\\\'{sec}\\\\'&y=2", ())

    # ReDoS 4k -> 32k linear scaling for repeated @ / /, unclosed AWS4 quotes, and repeated = / + / space.
    for name, build in (
        ("hdr_red_rep_at", lambda sz: f"{auth}: {red}" + "@" * sz),
        ("hdr_red_rep_slash", lambda sz: f"{auth}: {red}" + "/" * sz),
        ("hdr_aws4_unclosed_dq", lambda sz: f'{auth}: {aws4}+="' + "a" * sz),
        ("hdr_aws4_unclosed_bs2", lambda sz: f'{auth}: {aws4}+=\\\\"' + "\\" * sz),
        ("hdr_aws4_unclosed_pct2522", lambda sz: f"{auth}: {aws4}+=%2522" + "%25" * (sz // 3) + "x"),
        ("hdr_aws4_rep_eq_sp", lambda sz: f"{auth}: {aws4}+" + "= " * (sz // 2)),
        ("hdr_aws4_eq_sp_unclosed", lambda sz: f"{auth}: {aws4}+=" + " " * sz + '"a'),
        ("hdr_aws4_eq_pct2b_unclosed", lambda sz: f"{auth}: {aws4}+=" + "%2b" * (sz // 3) + "%22a"),
        ("hdr_aws4_rep_eq_plus", lambda sz: f"{auth}: {aws4}+" + "=+" * (sz // 2)),
    ):
        t4 = _median_sanitize_time(build(4000))
        t32 = _median_sanitize_time(build(32000))
        ratio = t32 / max(t4, 0.005)
        if t32 >= 0.25 or ratio >= 15.0:
            t4 = _median_sanitize_time(build(4000))
            t32 = _median_sanitize_time(build(32000))
            ratio = t32 / max(t4, 0.005)
        assert t32 < 0.25, f"{name} 32k too slow: {t4:.4f}s -> {t32:.4f}s"
        assert ratio < 15.0, f"{name} scaled nonlinearly 4k->32k: {t4:.4f}s -> {t32:.4f}s ({ratio:.2f}x)"


def test_round10_reviewer_a9_c1_i1_i2_and_polish():
    auth = _join("Authori", "zation")
    proxy = _join("Proxy-Authori", "zation")
    cookie = _join("Coo", "kie")
    aws4 = _join("AWS4-HMAC-", "SHA256")
    cred_k = _join("X-Amz-Creden", "tial=")
    sig_k = _join("Signa", "ture=")
    amz_sig_k = _join("X-Amz-Signa", "ture")
    x_sec_tok = _join("X-Amz-Security-To", "ken=")
    ovh_app_long = _join("X-Ovh-Appli", "cation-Key")
    ovh_cons_long = _join("X-Ovh-Consu", "mer-Key")
    ovh_app_short = _join("X-Ovh-App", "Key")
    ovh_cons_short = _join("X-Ovh-Cons", "Key")
    ovh_app_q = _join("ovh_app_", "key")
    ovh_sig = _join("X-Ovh-Signa", "ture")
    tok_k = _join("to", "ken")
    pw_k = _join("pass", "word")
    red = "[REDACTED]"
    sec = _join("s3cr3t", "Tok99XyZ")
    sec2 = _join("AbCdEf", "12Gh34")

    def check_idem(raw: str, forbidden: tuple[str, ...], expected: str | None = None, max_len: int | None = None) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
        p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
        assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        assert f"{red}]" not in p1, f"stray bracket in {p1!r} (raw={raw!r})"
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} in {p1!r} (raw={raw!r})"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        return p1

    # C1: glued-quote loop skips intact [REDACTED] / [[REDACTED]] before checking ].
    for raw, forb in (
        (f'"{cookie}: {aws4}%252b{cred_k}""\\"{red}\\" {sec2}"', (sec2,)),
        (f'{ovh_cons_long}: {aws4}%20{cred_k}""\\\\"{red} ok\\\\""{sec2}"', (sec2,)),
        (f'{ovh_cons_long}: {aws4}%20{cred_k}""{red}+{sec}&b={sec2}', (sec, sec2)),
        (f'{cookie}: {aws4} {cred_k}""\\"{red}. Done\\""{sec2}"', (sec2,)),
        (f'{auth}: {aws4} {cred_k}""[[REDACTED]]+{sec}', (sec,)),
    ):
        check_idem(raw, forb)

    # I1: %2c/%252c leak, %20 lookbehind in _ENV_EQ_KV_RE, and OVH &b= / space-only regressions.
    check_idem(f"{aws4}+{cred_k}%2c%20{red} {sec}extra", (sec,), f"{aws4}+{cred_k}{red}")
    check_idem(f"{aws4}+{cred_k}%252c%2520{red} {sec}extra", (sec,), f"{aws4}+{cred_k}{red}")
    check_idem(f"{tok_k}={red}%2c%20{pw_k}={sec}", (sec,), f"{tok_k}={red}%2c%20{pw_k}={red}")
    for hdr in (ovh_app_long, ovh_cons_long, ovh_app_short, ovh_cons_short):
        check_idem(f"{hdr}: {red} &b={sec2}", (sec2,), f"{hdr}: {red}")
        check_idem(f"{hdr}: {red} {sec}&b={sec2}", (sec, sec2), f"{hdr}: {red}")
        check_idem(f"{hdr}: {red} &b={sec2}\\n{ovh_sig}: ok", (sec2,))
    for hdr in (ovh_app_short, ovh_cons_short):
        check_idem(f"{hdr} {sec2}", (sec2,), f"{hdr} {red}")
        check_idem(f"https://example.com/?{hdr}={sec2}&ok=1", (sec2,), f"https://example.com/?{hdr}={red}&ok=1")

    # I2: KV/userinfo -> AWS4 convergence, sibling JSON preservation, truncation stabilization, and [REDACTED]] guard.
    check_idem(f'{aws4} {x_sec_tok}%2526\\\\"{red}+{sec}\\\\" // {sec2}', (sec, sec2), f"{aws4} {x_sec_tok}{red}")
    check_idem(f'"{aws4}%2b{cred_k}%26\'a\'""{sec2}"', (sec2,), f'"{aws4}%2b{cred_k}{red}"')
    check_idem(
        f'{auth.lower()}%3a{aws4}%20{ovh_app_q}=%2b\'{red} ok\' "other": "val"}}',
        (),
        f'{auth.lower()}%3a{aws4}%20{red}"other": "val"}}',
    )
    check_idem(f"{aws4}%2b{sig_k}%2c%20{red} ok", ())
    check_idem(f"{aws4} {tok_k}%3d@ // {sec2}", (sec2,), f"{aws4} {red}")
    check_idem(f'{proxy}%3a%20{aws4}%2b{sig_k}%2c%20%22[[REDACTED]]%22}}{sec2}', (sec2,))
    check_idem(f"{ovh_cons_short}=%253a{red}, {sig_k}{red} {cookie.lower()}%3a{red}", ())
    check_idem(f"{ovh_cons_short}%3a{amz_sig_k}%253d{sec2}", (sec2,), f"{ovh_cons_short}%3a{red}")
    check_idem(f"{amz_sig_k}%253d{sec2}", (sec2,), f"{amz_sig_k}%253d{red}")
    check_idem(f"{ovh_app_short}: {red} Host: example.com", ())
    # Round 10 independent 10k fuzz catches.
    api_k = _join("api_", "key")
    ovh_app_d = _join("X-Ovh-App-", "Key")
    ovh_cons_d = _join("X-Ovh-Cons-", "Key")
    bearer = _join("Bea", "rer")
    check_idem(
        f"{ovh_app_short}%3a{red}/{sec}%0d%0a{ovh_cons_short}%3a{red}&b={sec2}",
        (sec,),
        f"{ovh_app_short}%3a{red}%0d%0a{ovh_cons_short}%3a{red}&b={sec2}",
    )
    check_idem(
        f'{tok_k}%3d++-v {sec2}\r{ovh_cons_long}: {aws4} =Credential%3d.. %27-v%27 "other":"val"}}',
        (sec2,),
        f"{tok_k}%3d++{red} {ovh_cons_long}: {red}}}",
    )
    check_idem(
        f"{ovh_app_long}: {aws4}+{cred_k}%2f\\\\'{red} ok\\\\'extra\\n{aws4} {api_k}=%40%27{red} ok%27 {sec2}",
        (sec2,),
        f"{ovh_app_long}: {red}",
    )
    check_idem(
        f'{proxy}%3a%20{aws4}\t{amz_sig_k}=%252b\\"[[REDACTED]]\\" -deadbeef9876\\n{aws4}%20{sig_k[:-1]}%253d//= \\"foo\\"}}',
        (),
        f"{proxy}%3a%20{aws4} {red}",
    )
    check_idem(
        f'{proxy}: {bearer} {sec}\\n{ovh_app_long}: {aws4}%252b{pw_k}=, {red}+{sec2} "other":"val"}}',
        (sec, sec2),
        f"{proxy}: {bearer} {red}",
    )
    check_idem(
        f'{aws4}%2b{tok_k}%3d+{sec} {sec2}\\r\\n{auth}%253a{aws4}%252b{tok_k}%3d%252f"{red}. Done',
        (sec, sec2),
        f"{aws4}%2b{tok_k}%3d+{red}\\r\\n{auth}%253a{aws4}%252b{red}",
    )
    check_idem(f"{ovh_app_short}: [[REDACTED]] -dry-run\r{ovh_app_short} {red}/{sec}&b={sec2}", (sec, sec2))
    check_idem(
        f"{auth.lower()}%3a{aws4}+{sig_k[:-1]}%253d%2540{red} -dry-run\n{proxy}%253a%2520{aws4} {sig_k[:-1]}%253d%2520{sec} &b={sec2}",
        (sec,),
    )
    check_idem(
        f'{ovh_cons_d}: {aws4}\tCredential=%252f%22--dry-run%22 -dry-run\r\n{aws4}%2b={sig_k}%2526"{red}+{sec}&b={sec2}',
        (sec, sec2),
    )
    check_idem(
        f"{ovh_app_d}: {aws4} {api_k}=@'foo'\\\"{sec2}\\\"\r{aws4}+{pw_k}=/'--dry-run' \"other\": \"val\"}}",
        (sec2,),
    )
    for pad in range(475, 507):
        check_idem("a" * pad + f" {auth}%253a{sig_k[:-1]}%253d%2f{red}+{sec}, {sig_k}{sec2}", (sec, sec2), max_len=512)
        check_idem("a" * pad + f' "{auth}: {aws4}%252b""\\"a\\"""{sec2}"', (sec2,), max_len=512)
        check_idem("a" * pad + f" {auth}: {_join('Bea', 'rer')} {sec2}", (sec2,), max_len=512)
        check_idem("a" * pad + f" {ovh_app_short}: {red} -dry-run", (), max_len=512)
        check_idem("a" * pad + f' {ovh_cons_short}: {red} "other": "val"}}', (), max_len=512)
        check_idem("a" * pad + f" {ovh_app_short}%253a{red}\\\\x", (), max_len=512)
        check_idem("a" * pad + f' {ovh_cons_short}={red} "{tok_k}": "{sec2}"}}', (sec2,), max_len=512)
        check_idem("a" * pad + f" {ovh_app_short} {sec2}", (sec2,), max_len=512)
        check_idem("a" * pad + f" {cookie.lower()}%3a{red}\r\n{ovh_cons_short}: {sec2}", (sec2,), max_len=512)

    # Polish: ^ anchor on _ENV_TRAIL_BENIGN_RE keeps .search() linear/instant on adversarial input.
    assert mod._ENV_TRAIL_BENIGN_RE.pattern.startswith("^")
    t0 = time.perf_counter()
    assert mod._ENV_TRAIL_BENIGN_RE.search(" " * 8000 + "A" * 8000 + ",") is None
    assert (time.perf_counter() - t0) < 0.1


def test_round11_reviewer_a10_c1_c2_c3_and_redos():
    red = "[REDACTED]"
    auth = _join("Authori", "zation")
    proxy = _join("Proxy-Authori", "zation")
    aws4 = _join("AWS4-HMAC-", "SHA256")
    tok_k = _join("to", "ken")
    api_k = _join("api_", "key")
    auth_tok = _join("X-Auth-To", "ken")
    x_api_k = _join("X-Api-", "Key")
    x_amz_tok = _join("X-Amz-Security-To", "ken")
    ovh_cons_d = _join("X-Ovh-Consu", "mer-Key")
    ovh_app_d = _join("X-Ovh-App-", "Key")
    ovh_cons_s = _join("X-Ovh-Cons", "Key")
    ovh_cons_ld = _join("ovh_cons_", "key")
    bearer = _join("Bea", "rer")
    digest = _join("Di", "gest")
    basic = _join("Ba", "sic")
    sig_k = _join("Signa", "ture")
    cookie = _join("Coo", "kie")
    sec = _join("s3cr3t", "Tok99", "XyZ")
    sec_b = _join("AbCdEf", "12Gh", "34")

    def check_idem(raw: str, forbidden: tuple[str, ...], expected: str | None = None, max_len: int | None = None) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
        p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
        assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} in {p1!r} (raw={raw!r})"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        return p1

    # C1: consecutive '//  //', '//  foo //', glued '//<sec>', and 'Done //  <sec>' while preserving plain Done.
    for raw, exp, forb in (
        (f"{tok_k}={red} //  // {sec_b}", f"{tok_k}={red}", (sec_b,)),
        (f"{tok_k}%3d{red} //  // {sec_b}", f"{tok_k}%3d{red}", (sec_b,)),
        (f"{tok_k}={red} //  foo // {sec_b}", f"{tok_k}={red}", (sec_b,)),
        (f"{tok_k}={red} //  //{sec_b}", f"{tok_k}={red}", (sec_b,)),
        (f"{ovh_cons_d}: {red}. Done //  {sec_b}", f"{ovh_cons_d}: {red}", (sec_b,)),
        (f'{ovh_cons_d}: {_join("To", "ken")} ""\\\\"{red}. Done //  {sec_b}', f"{ovh_cons_d}: {red}", (sec_b,)),
        (f"{ovh_cons_d}: {red}. Done", f"{ovh_cons_d}: {red} Done", ()),
        (f"{tok_k}={red} //  //", f"{tok_k}={red} //  //", ()),
        (f"{tok_k}={red} //  foo // bar", f"{tok_k}={red} //  foo // bar", ()),
        (f"{tok_k}={red} //  note: {sec_b}", f"{tok_k}={red} //  note: {sec_b}", ()),
    ):
        check_idem(raw, forb, exp)

    # C2: _PCT_KV_RE/_RED_ANCHOR_EQ_RE/_sub_hdr_colon/_sub_hdr_no_colon/_sub_prose_bearer.
    for raw, exp, forb in (
        (
            f'"{auth_tok}%253d{digest}%2520{sig_k}%20=%20{red} {sec}extra\\" "other": "val"}}',
            f'"{auth_tok}%253d{red}%2520{sig_k}%20=%20{red}" "other": "val"}}',
            (sec,),
        ),
        (
            f"{auth_tok}%253d{digest}%2520{sig_k}%20=%20{red} {sec}extra",
            f"{auth_tok}%253d{red}%2520{sig_k}%20=%20{red}",
            (sec,),
        ),
        (
            f"{x_api_k}%253d{digest}%2520{x_amz_tok}%20%3d%20{red} {sec}",
            f"{x_api_k}%253d{red}%2520{x_amz_tok}%20%3d%20{red}",
            (sec,),
        ),
        (
            f"{ovh_app_d}%3a{bearer} {x_amz_tok}=%22{sec}",
            f"{ovh_app_d}%3a{bearer} {red}",
            (sec,),
        ),
        (
            f"{ovh_app_d}%3a{bearer}%20%22{sec}%22",
            f"{ovh_app_d}%3a{bearer}%20%22{red}%22",
            (sec,),
        ),
        (
            f'{ovh_cons_s}%3a%20{bearer}\t{api_k}=%22{red} {sec}\' "other": "val"}}',
            f'{ovh_cons_s}%3a%20{bearer} {red}\' "other": "val"}}',
            (sec,),
        ),
        (
            f'"{ovh_app_d}%3a{bearer} {api_k} = %27{red} {sec}extra\\\\" "other": "val"}}',
            f'"{ovh_app_d}%3a{bearer} {api_k} = {red}" "other": "val"}}',
            (sec,),
        ),
        (
            f"'{x_amz_tok}: {basic} {sig_k}=\"\"a%2526%26b={sec_b}",
            f"'{x_amz_tok}: {red}",
            (sec_b,),
        ),
        # A9 idempotency invariants on AWS4 headers containing sensitive key= before quotes (matches BASE).
        (
            f'{cookie}: {aws4}%2b{ovh_cons_ld}=++"ok. {sec}, {sig_k}={sec_b}',
            f'{cookie}: {red}"ok. {sec}, {sig_k}={sec_b}',
            (),
        ),
        (
            f'{cookie}: {aws4}%2520{tok_k}=%252b"{sec} {sec_b}',
            f'{cookie}: {red}"{sec} {sec_b}',
            (),
        ),
    ):
        check_idem(raw, forb, exp)

    # C3: AWS4 tail scan stops before sensitive header boundaries and scales linearly.
    for hdr_tok in (auth, proxy):
        sample = f"{auth}: {aws4} {red} {hdr_tok}: {bearer} {sec}"
        low_sample = sample.lower()
        tail_start = sample.index(red) + len(red)
        ate_smug, _smug_end, next_cur = mod._scan_aws4_redacted_tail(
            sample, low_sample, tail_start, len(sample)
        )
        assert ate_smug is False
        assert sample[next_cur:].lstrip().startswith(f"{hdr_tok}:")
        check_idem(sample, (sec,), f"{auth}: {aws4} {red}")

    for name, build in (
        ("multi_aws4_no_val", lambda sz: f"{auth}: {aws4} " * (sz // 32)),
        ("multi_aws4_red", lambda sz: f"{auth}: {aws4} {red} " * (sz // 43)),
        ("multi_aws4_opaque", lambda sz: f"{auth}: {aws4} foo " * (sz // 36)),
        ("multi_proxy_aws4", lambda sz: f"{proxy}: {aws4} " * (sz // 38)),
        ("aws4_dot_scheme", lambda sz: f"{aws4} a.{aws4}." * (sz // 36)),
        ("smug_dbl_slash_rep", lambda sz: f"{tok_k}={red} " + "//  " * (sz // 4)),
        ("smug_done_dbl_rep", lambda sz: f"{tok_k}={red} " + "Done // " * (sz // 8)),
        ("hdr_ovh_bearer_q", lambda sz: f"{ovh_app_d}%3a{bearer}%20%22" * (sz // 28)),
    ):
        ts = {}
        for sz in (4096, 16384, 32768, 65536):
            payload = build(sz)
            t0 = time.process_time()
            mod.sanitize_diagnostic(payload, max_len=None)
            ts[sz] = time.process_time() - t0
        if name == "multi_aws4_no_val":
            assert ts[16384] < 0.05, f"{name} 16k too slow: {ts[16384]:.4f}s"
        ratio_64_32 = ts[65536] / max(ts[32768], 0.002)
        if ratio_64_32 >= 3.5:
            t32_vals = []
            t64_vals = []
            for _ in range(3):
                t0 = time.process_time()
                mod.sanitize_diagnostic(build(32768), max_len=None)
                t32_vals.append(time.process_time() - t0)
                t0 = time.process_time()
                mod.sanitize_diagnostic(build(65536), max_len=None)
                t64_vals.append(time.process_time() - t0)
            ratio_64_32 = statistics.median(t64_vals) / max(statistics.median(t32_vals), 0.002)
        assert ratio_64_32 < 3.5, (
            f"{name} scaled nonlinearly 32k->64k: {ts[32768]:.4f}s -> {ts[65536]:.4f}s ({ratio_64_32:.2f}x)"
        )


def test_round12_reviewer_a11_c1_c2_and_i1():
    red = "[REDACTED]"
    auth = _join("Authori", "zation")
    tok_k = _join("to", "ken")
    api_k = _join("api_", "key")
    cred_k = _join("Creden", "tial")
    x_cred = _join("X-Amz-Creden", "tial")
    x_api_k = _join("X-Api-", "Key")
    x_amz_tok = _join("X-Amz-Security-To", "ken")
    ovh_cons_l = _join("X-Ovh-Consu", "mer-Key")
    ovh_cons_d = _join("X-Ovh-Cons-", "Key")
    ovh_cons_s = _join("X-Ovh-Cons", "Key")
    ovh_app_d = _join("X-Ovh-App-", "Key")
    ovh_app_s = _join("X-Ovh-App", "Key")
    ovh_cons_ld = _join("ovh_cons_", "key")
    ovh_app_ld = _join("ovh_app_", "key")
    sig_k = _join("Signa", "ture")
    cookie = _join("Coo", "kie")
    bearer = _join("Bea", "rer")
    basic = _join("Ba", "sic")
    digest = _join("Di", "gest")
    tok_sc = _join("To", "ken")
    api_sc = _join("Api", "Key")
    sec = _join("s3cr3t", "Tok99", "XyZ")
    sec_b = _join("AbCdEf", "12Gh", "34")
    sec_c = _join("z9Xw8", "Vu7Ts", "6Qr5")
    sec_d = _join("Kp2Lm", "4Nq6R", "s8Tv")

    def check_idem(
        raw: str,
        forbidden: tuple[str, ...],
        expected: str | None = None,
        max_len: int | None = None,
    ) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
        p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
        assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} in {p1!r} (raw={raw!r})"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        return p1

    # C1: All 7 non-AWS4 auth schemes (unclosed/closed %2527 + plain <scheme> <secret>) and %253d bearer.
    for scheme in (bearer, basic, digest, tok_sc, "Bot", "SSWS", api_sc):
        check_idem(f"{ovh_app_d}%3a{scheme}%20{x_cred}%3d%2527{sec}", (sec,))
        check_idem(f"{ovh_app_d}%3a{scheme}%20{x_cred}%3d%2527{sec}%2527", (sec,))
        check_idem(f"{ovh_app_d}%3a{scheme}%20{sec}", (sec,), f"{ovh_app_d}%3a{red}")
    check_idem(
        f'{ovh_cons_d}%3a{api_sc}%20{x_cred}%3d%2527{sec}\\"" "other": "val"}}',
        (sec,),
    )
    check_idem(
        f"info=ok\r\na={ovh_cons_s}%3a%20{digest} {cred_k} =%27{red} {sec}extra // \r\n{x_api_k}: {sec_b}",
        (f"{sec}extra", sec_b),
        f"info=ok a={ovh_cons_s}%3a%20{digest} {cred_k} ={red} //  {x_api_k}: {red}",
    )
    check_idem(
        f'{ovh_app_s}%253a{basic}\t{x_cred}%253d"{sec_c}"',
        (sec_c,),
        f'{ovh_app_s}%253a{basic} {x_cred}%253d"{red}"',
    )
    check_idem(
        f"a={ovh_cons_s}%253d{bearer.lower()}%20{x_cred}%3d+{sec_c}& // {sec_d}",
        (sec_c, sec_d),
        f"a={ovh_cons_s}%253d{bearer.lower()}%20{red}",
    )
    check_idem(
        f"a={ovh_cons_s}%253d{bearer.lower()}%20{sec_c}",
        (sec_c,),
        f"a={ovh_cons_s}%253d{red}",
    )

    # C2: Bounded <=4 benign-token lookahead across '// <ws> <non-prose-smuggled-secret>'.
    check_idem(f"{tok_k}={red} // foo bar // {sec}", (sec,), f"{tok_k}={red}")
    check_idem(f"{tok_k}={red} // a b c d // {sec}", (sec,), f"{tok_k}={red}")
    check_idem(
        f"{tok_k}={red} // a b c d e // {sec}",
        (),
        f"{tok_k}={red} // a b c d e // {sec}",
    )
    check_idem(f"{tok_k}={red} // foo // bar", (), f"{tok_k}={red} // foo // bar")
    check_idem(
        f"{tok_k}={red} // foo // note: {sec}",
        (),
        f"{tok_k}={red} // foo // note: {sec}",
    )
    check_idem(
        f"{ovh_cons_l}: {red}%20. Done //  note: {sec}",
        (),
        f"{ovh_cons_l}: {red} Done //  note: {sec}",
    )
    check_idem(f"{ovh_cons_l}: {red}%20. Done //  {sec_b}", (sec_b,), f"{ovh_cons_l}: {red}")

    # I1: Truncation rollback for header+scheme(+key[=][quote]), bearer+kv, and =[REDACTED] preservation.
    check_idem(("a" * 99) + f" {ovh_app_d}%3a{bearer}%20%22{sec}", (sec,), max_len=128)
    check_idem(("a" * 468) + f" {ovh_app_d}%3a{bearer}%20{api_k}%20=%20%2522{sec}", (sec,), max_len=512)
    check_idem(
        ("a" * 483) + f" {x_amz_tok}%3a{bearer} {tok_k} =%2527{red} // %26b={sec}",
        (sec,),
        max_len=512,
    )
    check_idem(
        ("a" * 445) + f" {x_amz_tok}%3a{bearer} {tok_k} =%2527{red} // %26b={sec_d}",
        (sec_d,),
        max_len=512,
    )
    check_idem(
        ("a" * 105) + f' "%3d{bearer.lower()}%20{ovh_cons_ld} =\\"{red}%20\\n{cookie}: sid={sec_d}',
        (sec_d,),
        max_len=128,
    )
    check_idem(
        ("a" * 97) + f' {auth}={bearer}%2520{ovh_app_ld}%20=%20\\\\"host;x-amz-date%20 Proxy-{auth}: {bearer} {sec_d}',
        (sec_d,),
        max_len=128,
    )
    check_idem(
        ("a" * 473) + f' a={ovh_cons_d}%3a%20{bearer} {tok_k}=%22host;x-amz-date"", {sig_k}={sec_d}',
        (sec_d,),
        max_len=512,
    )
    check_idem(("a" * 479) + f" {ovh_app_d}%3a{bearer}%20{tok_k}=%22{sec_c}", (sec_c,), max_len=512)
    check_idem(("a" * 491) + f" {ovh_app_d}%3a{bearer}%20%2522{red} {sec_c}", (sec_c,), max_len=512)


def test_round13_reviewer_a12_c1_c2_c3():
    red = "[REDACTED]"
    dred = "[[" + "REDACTED" + "]]"
    auth = _join("Authori", "zation")
    proxy_auth = _join("Proxy-", "Authori", "zation")
    api_k = _join("api_", "key")
    cred_k = _join("Creden", "tial")
    x_cred = _join("X-Amz-Creden", "tial")
    x_api_k = _join("X-Api-", "Key")
    x_amz_tok = _join("X-Amz-Security-To", "ken")
    ovh_cons_d = _join("X-Ovh-Cons-", "Key")
    ovh_cons_s = _join("X-Ovh-Cons", "Key")
    ovh_app_d = _join("X-Ovh-App-", "Key")
    ovh_app_s = _join("X-Ovh-App", "Key")
    ovh_cons_ld = _join("ovh_cons_", "key")
    ovh_sig = _join("X-Ovh-Signa", "ture")
    sig_k = _join("Signa", "ture")
    tok_k = _join("to", "ken")
    bearer = _join("Bea", "rer")
    basic = _join("Ba", "sic")
    digest = _join("Di", "gest")
    tok_sc = _join("To", "ken")
    api_sc = _join("Api", "Key")
    sec = _join("s3cr3t", "Tok99", "XyZ")
    sec_b = _join("AbCdEf", "12Gh", "34")
    sec_c = _join("z9Xw8", "Vu7Ts", "6Qr5")
    sec_d = _join("Kp2Lm", "4Nq6R", "s8Tv")
    age_k = _join("Age-Secret-", "Key-1", "q" * 29, "q" * 29)
    b64_pad = _join("abcd", "efgh", "1234")

    def check_case(
        raw: str,
        forbidden: tuple[str, ...],
        expected: str | None = None,
        max_len: int | None = None,
        require_idem: bool = True,
    ) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} in {p1!r} (raw={raw!r})"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        if require_idem:
            p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
            p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
            assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        return p1

    # C1: _sub_digest_dbl_bracket preserves only recognized header stems, not secret-shaped tokens.
    for sep in (":", "%3a", "%253a"):
        check_case(f"{digest} {dred} {sec}{sep} foo", (sec,), f"{digest} {red} foo", require_idem=False)
    check_case(f"{digest} {dred} X-{sec}: foo", (sec,), f"{digest} {red} foo", require_idem=False)
    check_case(f"{digest} {dred} {_join('s3c', 'r3t')}={x_api_k}: foo", (_join("s3c", "r3t"),), f"{digest} {red} foo", require_idem=False)
    check_case(f"{digest} {dred} {auth}: {red}", (), f"{digest} {red} {auth}: {red}")
    check_case(f"{digest} {dred} {x_api_k}: {sec_b}", (sec_b,), f"{digest} {red} {x_api_k}: {red}")
    check_case(f"{digest} {dred} Host: example.com", (), f"{digest} {red} Host: example.com")
    check_case(f"{digest} {dred} Content-Type: application/json", (), f"{digest} {red} Content-Type: application/json")

    # C2: _sub_hdr_colon does not preserve <scheme> <key>= ahead of dirty quoted [REDACTED]+secret.
    for scheme in (bearer, basic, digest, tok_sc, "Bot", "SSWS", api_sc):
        check_case(
            f"{x_amz_tok}: {scheme} {sig_k}='{red}+{sec}\\\\" + '""',
            (sec,),
            f"{x_amz_tok}: {red}",
        )
    check_case(
        f"{x_amz_tok}: {digest} {sig_k}='{red}'",
        (),
        f"{x_amz_tok}: {red} {sig_k}='{red}'",
    )
    check_case(
        f"{ovh_app_s}%253a{bearer}%2520{x_cred}%253d%2522{red}+{sec_c}",
        (sec_c,),
        f"{ovh_app_s}%253a{bearer}%2520{x_cred}%253d%2522{red}",
    )

    # C3: _sub_prose_bearer / _sub_prose_tok preserve sensitive KV keys/key+sep; inner %20=%20 KV redacted.
    check_case(
        f"a={ovh_cons_d}%3d{bearer.lower()}%20{cred_k}%253d\\\"{sec} // {sec_d}",
        (sec, sec_d),
        f'a={ovh_cons_d}%3d{bearer.lower()}%20{cred_k}%253d\\"{red}',
        max_len=256,
    )
    check_case(
        f"a={ovh_cons_s}%3a%20SSWS%20{tok_k}%253d%2b%2522{age_k}%2522 {sec_c}extra //  {x_api_k}: {sec_b}",
        ("q" * 20, sec_b),
        f"a={ovh_cons_s}%3a%20SSWS%20{tok_k}%253d%2b%2522{red}%2522 {sec_c}extra //  {x_api_k}: {red}",
        max_len=128,
    )
    check_case(
        f"a={ovh_cons_d}%253d{bearer.lower()} {x_cred}%253d%27{sec_c} // {sec_d}",
        (sec_c, sec_d),
        f"a={ovh_cons_d}%253d{bearer.lower()} {x_cred}%253d%27{red}",
        max_len=256,
    )
    check_case(
        f'info=ok a={tok_k}%3a%20{tok_sc}\t{ovh_cons_ld}%253d"{red} {proxy_auth}%3d%20%2520{sec_d}',
        (sec_d,),
        f'info=ok a={tok_k}%3a%20{tok_sc} {ovh_cons_ld}%253d"{red}',
        max_len=128,
    )
    check_case(
        f'a={ovh_cons_d}%3d{bearer}\t{api_k}=\\\\"{sec} // {sec_d}',
        (sec, sec_d),
        f'a={ovh_cons_d}%3d{bearer} {api_k}=\\\\"{red}',
        max_len=256,
    )
    check_case(
        f"a={ovh_app_d}%3d{bearer}\t{api_k}%253d%2527{sec_c} {sec_c}extra // \r\n{x_api_k}: {sec_b}",
        (sec_c, sec_b),
        f"a={ovh_app_d}%3d{bearer} {api_k}%253d%2527{red} //  {x_api_k}: {red}",
        max_len=256,
    )
    check_case(
        f"a={ovh_app_d}%3d{bearer.lower()} {api_k}%253d'{sec} // {sec_d}\r\nHost: example.com",
        (sec, sec_d),
        f"a={ovh_app_d}%3d{bearer.lower()} {api_k}%253d'{red} Host: example.com",
        max_len=None,
    )
    check_case(
        f'a={ovh_cons_s}%3d{bearer}\t{x_cred}%253d\\\\"{sec} {sec_c}extra // \r\n{x_api_k}: {sec_b}',
        (sec, sec_c, sec_b),
        f'a={ovh_cons_s}%3d{bearer} {x_cred}%253d\\\\"{red} //  {x_api_k}: {red}',
        max_len=128,
    )
    check_case(
        f"{api_k}%3d{bearer}%2520{ovh_cons_ld}%20=%20{sec_c} // foo // note: ",
        (sec_c,),
        f"{api_k}%3d{bearer}%2520{ovh_cons_ld}%20=%20{red} // foo // note: ",
        max_len=128,
    )
    check_case(
        f"info=ok a=a={ovh_app_s}%3a%20{tok_sc}\t{ovh_cons_ld}%253d%2b%2522{red} {ovh_sig}={bearer} {sec_d}",
        (sec_d,),
        f"info=ok a=a={ovh_app_s}%3a%20{tok_sc} {ovh_cons_ld}%253d%2b%2522{red} {ovh_sig}={red}",
        max_len=512,
    )
    check_case(f"{bearer} {_join('s3c', 'r3t')}={api_k}=foo", (_join("s3c", "r3t"),), f"{bearer} {red}")
    check_case(f"{bearer} {b64_pad}%3d", (b64_pad,), f"{bearer} {red}")


def test_round14_reviewer_a13_blockers():
    red = "[REDACTED]"
    dred = "[[" + "REDACTED" + "]]"
    api_k = _join("api_", "key")
    cred_k = _join("Creden", "tial")
    x_cred = _join("X-Amz-Creden", "tial")
    x_api_k = _join("X-Api-", "Key")
    x_amz_tok = _join("X-Amz-Security-To", "ken")
    ovh_app_d = _join("X-Ovh-App-", "Key")
    ovh_cons_ld = _join("ovh_cons_", "key")
    ovh_cons_f = _join("X-Ovh-Consu", "mer-Key")
    ovh_sig = _join("X-Ovh-Signa", "ture")
    sig_k = _join("Signa", "ture")
    tok_k = _join("to", "ken")
    bearer = _join("Bea", "rer")
    basic = _join("Ba", "sic")
    digest = _join("Di", "gest")
    tok_sc = _join("To", "ken")
    api_sc = _join("Api", "Key")
    cookie_k = _join("Coo", "kie")
    sec = _join("s3cr3t", "Tok99", "XyZ")
    sec_b = _join("AbCdEf", "12Gh", "34")
    sec_c = _join("z9Xw8", "Vu7Ts", "6Qr5")
    sec_d = _join("Kp2Lm", "4Nq6R", "s8Tv")
    age_k = _join("Age-Secret-", "Key-1", "q" * 29, "q" * 29)

    def check_case(
        raw: str,
        forbidden: tuple[str, ...],
        expected: str | None = None,
        max_len: int | None = None,
        require_idem: bool = True,
    ) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} in {p1!r} (raw={raw!r})"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        if require_idem:
            p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
            p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
            assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        return p1

    def med_cpu(fn) -> float:
        vals = []
        for _ in range(3):
            t0 = time.process_time()
            fn()
            vals.append(time.process_time() - t0)
        return statistics.median(vals)

    # C1: _PCT_KV_RE direct and E2E linear process_time() scaling on A13 payloads.
    for label, build in (
        ("p20_q_fail", lambda n: "k%20=%20" + "%20" * (n // 3) + '""'),
        ("p20_pct_fail", lambda n: "k%20=%20" + "%20" * (n // 3) + "%20"),
        ("p20_bang", lambda n: "k%20=%20" + "%20" * (n // 3) + "!"),
        ("p20_a_eq_b", lambda n: "k%20=%20" + "%20" * (n // 3) + "a%3d"),
        ("p2520_bang", lambda n: "k%20=%20" + "%2520" * (n // 5) + "!"),
    ):
        d1 = med_cpu(lambda b=build: mod._PCT_KV_RE.search(b(1000)))
        d8 = med_cpu(lambda b=build: mod._PCT_KV_RE.search(b(8000)))
        e1 = med_cpu(lambda b=build: mod.sanitize_diagnostic(b(1000), max_len=None))
        e8 = med_cpu(lambda b=build: mod.sanitize_diagnostic(b(8000), max_len=None))
        assert d8 < 0.02, f"C1 direct {label} 8k took {d8:.5f}s"
        assert d8 / max(d1, 0.0005) < 16.0, f"C1 direct {label} superlinear: {d1:.5f}s -> {d8:.5f}s"
        assert e8 < 0.02, f"C1 e2e {label} 8k took {e8:.5f}s"
        assert e8 / max(e1, 0.0005) < 16.0, f"C1 e2e {label} superlinear: {e1:.5f}s -> {e8:.5f}s"

    # C2: raw '=' with inner sensitive KV (%3d/%253d or ws+%3d) resumes at inner key; base64 padding redacted.
    check_case(
        f"{ovh_app_d}%2520=%2520{bearer}+{ovh_cons_ld}%253d%2b%2527{sec}%253d%2527 {sec_c}extra",
        (sec,),
        f"{ovh_app_d}%2520=%2520{bearer}+{ovh_cons_ld}%253d%2b%2527{red}%2527 {sec_c}extra",
    )
    check_case(
        f"a=a={tok_k}%2520=%2520SSWS%2b{api_k}%3d%20%2520%27{age_k}%27 // note:",
        ("q" * 20,),
        f"a=a={tok_k}%2520=%2520SSWS%2b{api_k}%3d%20%2520%27{red}%27 // note:",
    )
    check_case(
        f"{bearer}%2520{api_k}%20=%20{sec}%3d",
        (sec,),
        f"{bearer}%2520{api_k}%20=%20{red}",
    )
    check_case(
        f'a={ovh_cons_f}%2520=%2520{api_sc}%2520%3d\'{sec}%3d\'\\\\""\r\nHost: example.com',
        (sec,),
        f'a={ovh_cons_f}%2520=%2520{api_sc}%2520%3d\'{red}\'\\\\"" Host: example.com',
    )
    check_case(f"{api_k}%20=%20{sec}%3d // note", (sec,), f"{api_k}%20=%20{red} // note")
    check_case(f"{api_k}%20=\t{sec}", (sec,))

    # C3 Part A: 7-scheme x 8-quote-style dirty-tail matrix on raw ':' and long quote/backslash runs.
    quote_pairs = (
        ('"', '"'),
        ("'", "'"),
        ('\\"', '\\"'),
        ('\\\\"', '\\\\"'),
        ("%22", "%22"),
        ("%27", "%27"),
        ("%2522", "%2522"),
        ("%2527", "%2527"),
    )
    for scheme in (bearer, basic, digest, tok_sc, "Bot", "SSWS", api_sc):
        for q_open, q_close in quote_pairs:
            check_case(
                f"{x_amz_tok}: {scheme} {sig_k}={q_open}{red}{q_close}{sec}",
                (sec,),
                f"{x_amz_tok}: {red}",
            )
    check_case(
        f'{x_amz_tok}: {bearer} {sig_k}="{dred}\\"' + ("\\" * 28) + sec,
        (sec,),
        f"{x_amz_tok}: {red}",
    )
    check_case(
        f'{x_amz_tok}: {bearer} {sig_k}="{dred}"' + ('"' * 28) + sec,
        (sec,),
        f"{x_amz_tok}: {red}",
    )
    # C3 Part B: %3d/%253d and sensitive raw-= with percent-encoded quotes preserve scheme so KV redacts tail.
    check_case(
        f"{ovh_sig}: {bearer}\t{x_cred}%3d%22{dred}+{sec}%20ok",
        (sec,),
        f"{ovh_sig}: {bearer} {x_cred}%3d%22{red}%20ok",
    )
    check_case(
        f"{ovh_sig}:SSWS%20{tok_k}%3d'{dred}+{sec}%20ok",
        (sec,),
        f"{ovh_sig}:SSWS%20{tok_k}%3d'{red}%20ok",
    )
    check_case(
        f"{cookie_k}: {bearer.lower()}%2520{api_k}%253d'{red}+{sec}%20ok",
        (sec,),
        f"{cookie_k}: {bearer.lower()}%2520{api_k}%253d'{red}%20ok",
    )
    check_case(
        f"{ovh_sig}:{digest} {ovh_cons_ld}=%2522{red}%2522{sec}",
        (sec,),
        f"{ovh_sig}:{digest} {ovh_cons_ld}={red}",
    )

    # C4: _is_prose_sens_eq_key branch (b) and _sub_digest_dbl_bracket reject secret-shaped stems.
    for raw in (
        f"{bearer} {sec}_{tok_k}=",
        f"{bearer} {sec}_{api_k}%3d",
        f"{bearer} {sec}_{tok_k}%253d",
        f"{tok_k} {sec}_{tok_k}=",
        f"{tok_k} {sec}_{tok_k}%3d",
    ):
        check_case(raw, (sec,))
    check_case(f"{digest} {dred} {sec}_{tok_k}: foo", (sec,), f"{digest} {red}")
    check_case(f"{digest} {dred} {sec}_{api_k}: foo", (sec,), f"{digest} {red}")
    check_case(f"{digest} {dred} {x_api_k}: {sec_b}", (sec_b,), f"{digest} {red} {x_api_k}: {red}")
    check_case(f"{digest} {dred} {x_cred}: {sec_b}", (sec_b,), f"{digest} {red} {x_cred}: {red}")
    check_case(f"{digest} {dred} {cred_k}: {sec_b}", (sec_b,), f"{digest} {red} {cred_k}: {red}")

    # C5: _sub_pct_kv preserves schemes before quoted values; _sub_env_eq_kv redacts scheme and trailing secret.
    check_case(
        f"{ovh_app_d}%253d%20{tok_sc}\t%2527{age_k}%2527 {sec_c}extra //  {x_api_k}: {sec_b}",
        ("q" * 20, sec_b),
        f"{ovh_app_d}%253d%20{tok_sc} %2527{red}%2527 {sec_c}extra //  {x_api_k}: {red}",
    )
    check_case(f"{ovh_sig}={bearer} {sec_d}", (sec_d,), f"{ovh_sig}={red}")
    check_case(f"{ovh_sig}={tok_sc} {sec_d}", (sec_d,), f"{ovh_sig}={red}")
    check_case(f"{ovh_sig}={api_sc} {sec_d}", (sec_d,), f"{ovh_sig}={red}")
    check_case(
        f"{'a' * 110} {_join('ovh_app_', 'key')} = {basic}\t{x_amz_tok}{sec}%3d&b={sec_b}",
        (sec,),
        f"{'a' * 110} {_join('ovh_app_', 'key')} = {red}&b={sec_b}",
    )


def test_round15_reviewer_a14_fixes():
    red = "[REDACTED]"
    dred = "[[" + "REDACTED" + "]]"
    api_k = _join("api_", "key")
    tok_k = _join("to", "ken")
    digest = _join("Di", "gest")
    bearer = _join("Bea", "rer")
    tok_sc = _join("To", "ken")
    ovh_cons_f = _join("X-Ovh-Consu", "mer-Key")
    ovh_cons_ld = _join("ovh_cons_", "key")
    ovh_sig = _join("X-Ovh-Signa", "ture")
    sec = _join("s3cr3t", "Tok99", "XyZ")
    sec_b = _join("AbCdEf", "12Gh", "34")
    sec_c = _join("z9Xw8", "Vu7Ts", "6Qr5")
    sec_d = _join("Kp2Lm", "4Nq6R", "s8Tv")
    der_sec1 = _join("MHc", "CAQEE", "aB3cD4eF", "5gH6iJ7k")

    def check_case(
        raw: str,
        forbidden: tuple[str, ...],
        expected: str | None = None,
        max_len: int | None = None,
    ) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} in {p1!r} (raw={raw!r})"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
        p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
        assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        return p1

    # C1: stripped secret-shaped sensitive header stems consume their following value on P1.
    check_case(f"{digest} {dred} {sec_b}_{api_k}: {sec_c}", (sec_b, sec_c), f"{digest} {red}")
    check_case(f"{digest} {dred} {sec}_{tok_k}%3a {sec_d}", (sec, sec_d), f"{digest} {red}")
    check_case(f"{digest} {dred} {sec}_{api_k}%253a %22{sec_c}%22", (sec, sec_c), f"{digest} {red}")
    check_case(f"{digest} {dred} {sec}_{api_k}:\"{sec_c}\"", (sec, sec_c), f"{digest} {red}")
    check_case(f"{digest} {dred} {sec}_{tok_k}: foo", (sec,), f"{digest} {red}")
    check_case(f"{digest} {dred} {sec}_{api_k}: {sec_c}\r\nHost: example.com", (sec, sec_c), f"{digest} {red} Host: example.com")

    # C2: _redact_pct_kv consumes trailing quoted value after stripped %3d/%253d/%3a/%253a tail.
    check_case(
        f"{api_k}%2520=%2520{sec}_{tok_k}%253d%27{der_sec1}%27",
        (sec, der_sec1[:12]),
        f"{api_k}%2520=%2520{red}",
    )
    check_case(
        f"{api_k}%2520=%2520{sec}_{tok_k}%253d%2b%2522{sec_b}%2522 ok",
        (sec, sec_b),
        f"{api_k}%2520=%2520{red} ok",
    )
    check_case(
        f"{api_k}%20=%20{sec}%3d // note",
        (sec,),
        f"{api_k}%20=%20{red} // note",
    )

    # C3: _sub_env_eq_kv redacts scheme after '=' and _redact_red_smug_sp anchors on _SIG_PARAM_KEYS.
    check_case(
        f"{ovh_cons_f} = {tok_sc} {sec} {sec_c}extra",
        (sec, sec_c),
        f"{ovh_cons_f} = {red}",
    )
    check_case(
        f"{ovh_cons_f} = {tok_sc}\t{sec}_{api_k}%253d{sec_d} {sec_c}extra",
        (sec_d, sec_c),
        f"{ovh_cons_f} = {red} {sec}_{api_k}%253d{red}",
    )
    check_case(f"{ovh_sig}={bearer} {red}", (), f"{ovh_sig}={red}")

    # I1: clean query/parameter delimiters after closing quote of [REDACTED] are not dirty.
    check_case(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{sec_b}\\\\"%26b=foo\rHost: example.com',
        (sec_b,),
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{red}\\\\"%26b=foo Host: example.com',
        max_len=1024,
    )
    check_case(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{sec_b}\\\\"%26b={sec_b}\rHost: example.com',
        (),
        f'{ovh_sig}:  {red}\\\\"{red}\\\\"%26b={sec_b} Host: example.com',
        max_len=1024,
    )


def test_round16_reviewer_a15_fixes():
    red = "[REDACTED]"
    dred = "[[" + "REDACTED" + "]]"
    digest = _join("Di", "gest")
    bearer = _join("Bea", "rer")
    basic = _join("Ba", "sic")
    tok_sc = _join("To", "ken")
    api_sc = _join("Api", "Key")
    aws4 = _join("AWS4-", "HMAC-", "SHA256")
    sec = _join("z9Xw", "8Vu7", "Ts6Qr5")
    sec_b = _join("Kp2L", "m4Nq", "6Rs8Tv")
    sec_c = _join("Q7r9", "T2v4", "W6x8")
    sec_d = _join("aB3d", "E5fG", "7Hj9")
    s3 = _join("s3cr3t", "Tok99", "XyZ")
    ab = _join("AbCdEf", "12Gh", "34")
    der_sec1 = _join("MHc", "CAQEE", "aB3cD4eF", "5gH6iJ7k")
    api_k = _join("api_", "key")
    tok_k = _join("to", "ken")
    sec_k = _join("sec", "ret")
    auth_k = _join("Authori", "zation")
    cred_k = _join("Creden", "tial")
    sig_k = _join("Signa", "ture")
    x_api_k = _join("X-Api-", "Key")
    x_amz_cred = _join("X-Amz-Creden", "tial")
    x_amz_tok = _join("X-Amz-Security-To", "ken")
    ovh_app_h = _join("X-Ovh-", "App-", "Key")
    ovh_tok_h = _join("X-Ovh-To", "ken")
    ovh_cons_h = _join("X-Ovh-Cons", "Key")
    ovh_cons_ld = _join("ovh_", "cons_", "key")
    ovh_sig = _join("X-Ovh-", "Signa", "ture")

    def check_case(
        raw: str,
        forbidden: tuple[str, ...],
        expected: str | None = None,
        *,
        max_len: int | None = None,
        require_idem: bool = True,
    ) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=max_len)
        for needle in forbidden:
            assert needle not in p1, f"leaked {needle!r} for raw={raw!r} -> p1={p1!r}"
        assert red + "]" not in p1, f"corrupted {red + ']'!r} for raw={raw!r} -> p1={p1!r}"
        if expected is not None:
            assert p1 == expected, f"raw={raw!r}\n  p1={p1!r}\n  exp={expected!r}"
        if require_idem:
            p2 = mod.sanitize_diagnostic(p1, max_len=max_len)
            p3 = mod.sanitize_diagnostic(p2, max_len=max_len)
            assert p1 == p2 == p3, f"non-idempotent raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        return p1

    # C1: _consume_tok_until_delim skips [[REDACTED]]/[REDACTED] before stop_chars.
    check_case(
        f"info=ok a={api_k}%253d{digest}{ovh_cons_ld}%3d+%2527{red}\\r\\na={auth_k}={basic} {sec_b}",
        (),
        max_len=256,
    )
    check_case(
        f"info=ok a={api_k}%253d%20{tok_k}%253d%2b%27{red}\\r\\n{ovh_app_h}:{tok_sc}\t{sec_b}",
        (sec_b,),
        max_len=512,
    )
    check_case(
        f"{sec_k}%253a%20{digest}+{s3}_{api_k}%253d%2b%2522%2527{red}%2527 // {x_api_k}: {ab}",
        (s3, ab),
        max_len=160,
    )
    check_case(
        f'{digest} {dred} Host%20=%22{aws4}%2b\\"{s3}\\"\\\\"" {digest} {dred} {s3}_{api_k}: "{ab}\r{api_k}%20=%20{sec}',
        (ab, sec),
        max_len=160,
    )
    check_case(
        f'{digest} {dred} {s3}_{api_k}%253a{dred}%2526b={sec} {digest} {dred} {ab}_{api_k}: "{sec}\r{ovh_sig}={bearer} {ab}',
        (ab,),
        max_len=512,
    )

    # C2(a): _redact_digest_dbl_bracket stops before valid non-secret-shaped sensitive assignments
    # and stays idempotent on Pass 2; secret-shaped assignment keys consume attached quoted values.
    check_case(
        f"{digest} {dred} {ab}_{tok_k}: {ovh_cons_ld}%3a%2527{dred}+{s3} Host: example.com",
        (ab, s3),
        f"{digest} {red} {ovh_cons_ld}%3a%2527{red} Host: example.com",
    )
    check_case(
        f"{digest} {dred} {ab}_{tok_k}: {digest}+{x_amz_tok}=%22{sec}%22+{s3}",
        (ab, sec, s3),
        f"{digest} {red} {digest}+{x_amz_tok}={red}",
    )
    check_case(
        f"{digest} {dred} {s3}_{api_k}: {x_amz_cred}%3a%20%2527{red}+{s3}%2527&b={ab}",
        (s3,),
        f"{digest} {red} {x_amz_cred}%3a%20%2527{red}%2527&b={ab}",
    )
    check_case(
        f"{digest} {dred} {ab}_{tok_k}: SSWS%2b{x_api_k}:%22{der_sec1}%22)",
        (ab, der_sec1[:12]),
        f"{digest} {red} SSWS%2b{x_api_k}:{red}",
    )
    check_case(
        f"{digest} {dred} {s3}_{api_k}: SSWS%2b{cred_k}%253d%2b%22{dred}+{s3} {ovh_sig}={bearer} {sec_b}",
        (s3, sec_b),
        f"{digest} {red} SSWS%2b{cred_k}%253d%2b%22{red} {ovh_sig}={red}",
    )
    check_case(
        f'{digest} {dred} {s3}_{api_k}: {tok_k}%253d%2b\\"{sec}\\"   {ovh_app_h}: {ab}',
        (s3, sec, ab),
        f'{digest} {red} {tok_k}%253d%2b\\"{red}\\"   {ovh_app_h}: {red}',
    )
    check_case(
        f'{digest} {dred} {s3}_{api_k}: {basic}+{api_k}: \\\\"{sec_b}\\\\")\n{digest} {dred} {s3}_{api_k}: {s3}',
        (s3, sec_b),
        f"{digest} {red} {basic}+{api_k}: {red}",
    )
    check_case(
        f"{digest} {dred} {ab}_{tok_k}: {digest}%2b{api_k}%253d%2b%2527{ab}%2527 ok\r{ovh_sig}={tok_sc} {ab}",
        (ab,),
        f"{digest} {red} {digest}%2b{api_k}%253d%2b%2527{red}%2527 ok {ovh_sig}={red}",
    )
    check_case(
        f"{digest} {dred} {s3}_{api_k}: {api_sc}+{tok_k}%3d%20%2520%2527{der_sec1}%2527\r\nHost: example.com",
        (s3, der_sec1[:12]),
        f"{digest} {red} {api_sc}+{tok_k}%3d%20%2520%2527{red}%2527 Host: example.com",
    )
    check_case(
        f"{digest} {dred} {ab}_{tok_k}: {basic}%252b{x_amz_cred}%3a%20%22{s3}\n  {ovh_app_h}: {ab}",
        (ab, s3),
        f"{digest} {red} {basic}%252b{x_amz_cred}%3a%20%22{red}   {ovh_app_h}: {red}",
    )
    check_case(
        f"{digest} {dred} {s3}_{api_k}: {tok_sc}%2b{s3}_{api_k}:%22{sec}_{api_k}%2cfoo\r\n{digest} {dred} {ab}_{api_k}: {sec}",
        (s3, sec, ab),
        f"{digest} {red}%2cfoo {digest} {red}",
    )

    # I1: multi-token smuggled values after stripped secret-shaped Digest stems redact on P1.
    check_case(
        f"{digest} {dred} {sec}_{api_k}: %22{sec_b} {sec_c}",
        (sec, sec_b, sec_c),
        f"{digest} {red}",
    )
    check_case(
        f'{digest} {dred} {sec}_{api_k}: \\"{sec_b}\\" {sec_c}',
        (sec, sec_b, sec_c),
        f"{digest} {red}",
    )
    check_case(
        f"{digest} {dred} {sec}_{api_k}: %22{sec_b} ok Host: example.com",
        (sec, sec_b),
        f"{digest} {red} ok Host: example.com",
        require_idem=False,
    )
    check_case(
        f"{digest} {dred} {sec}_{api_k}: %22{sec_b} Host: example.com",
        (sec, sec_b),
        f"{digest} {red} Host: example.com",
    )
    check_case(
        f"{digest} {dred} {sec}_{api_k}: %22{sec_b} {digest} {dred} {sec_c}_{api_k}: %22{sec_d}",
        (sec, sec_b, sec_c, sec_d),
        f"{digest} {red}",
    )
    check_case(
        f"{digest} {dred} {ab}_{tok_k}%2520=%2520{x_amz_tok}%253d%2b%2522%2527{dred} {sec}extra\r{ovh_sig}={tok_sc} {sec_b}",
        (ab, sec, sec_b),
        f"{digest} {red} {ovh_sig}={red}",
        max_len=512,
    )

    # C2(b): unclosed quote in _redact_pct_kv stops at literal escaped newlines.
    check_case(
        f"info=ok a={ovh_tok_h}%3dSSWS{cred_k}%3d%22{s3}\\r\\na={ovh_cons_h}%3d%20Bot {sec_b}",
        (s3, sec_b),
        f"info=ok a={ovh_tok_h}%3d{red}\\r\\na={ovh_cons_h}%3d%20{red}",
        max_len=512,
    )
    check_case(
        f"info=ok a={ovh_tok_h}%3dSSWS{cred_k}%3d%22{s3}\\na={ovh_cons_h}%3d%20Bot {sec_b}",
        (s3, sec_b),
        f"info=ok a={ovh_tok_h}%3d{red}\\na={ovh_cons_h}%3d%20{red}",
        max_len=512,
    )
    check_case(
        f"info=ok a={ovh_tok_h}%3dSSWS{cred_k}%3d%22{s3}\\\\r\\\\na={ovh_cons_h}%3d%20Bot {sec_b}",
        (s3, sec_b),
        max_len=512,
        require_idem=False,
    )

    # C3: _has_dirty_red_quote_tail rejects %20/%2520 and bare secrets after query delimiters.
    check_case(
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'%20{s3}",
        (s3,),
        f"{x_amz_tok}: {red}",
    )
    check_case(
        f'{x_amz_tok}: {bearer} {sig_k}=\\"{red}\\"%20{s3}',
        (s3,),
        f"{x_amz_tok}: {red}",
    )
    check_case(
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'%2520{s3}",
        (s3,),
        f"{x_amz_tok}: {red}",
    )
    for tail, expected_dirty in (
        (f"%26{s3}", True),
        (f"&{s3}", True),
        (f"%2526{s3}", True),
        (f"%3b{s3}", True),
        (f"%253b{s3}", True),
        (f",{s3}", True),
        (f"%26{api_k}={ab}", True),
        ("%26b=foo\rHost: example.com", False),
        (f"%26b={ab}\rHost: example.com", True),
    ):
        probe_s = f'"{red}"{tail}'
        assert mod._has_dirty_red_quote_tail(probe_s, 0, probe_s[:8].lower()) is expected_dirty, (
            f"tail={tail!r} expected dirty={expected_dirty}"
        )
    check_case(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{ab}\\\\"%26b=foo\rHost: example.com',
        (ab,),
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{red}\\\\"%26b=foo Host: example.com',
        max_len=1024,
    )
    check_case(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{ab}\\\\"%26b={ab}\rHost: example.com',
        (),
        f'{ovh_sig}:  {red}\\\\"{red}\\\\"%26b={ab} Host: example.com',
        max_len=1024,
    )


def test_round17_reviewer_a16_fixes():
    red = "[REDACTED]"
    bearer = _join("Bea", "rer")
    sig_k = _join("Signa", "ture")
    x_amz_tok = _join("X-Amz-Security-", "Token")
    s3 = _join("s3cr3t", "Tok99", "XyZ")
    api_k = _join("api_", "key")

    def check_idem(raw: str, banned: tuple[str, ...], expected: str | None = None) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=None)
        p2 = mod.sanitize_diagnostic(p1, max_len=None)
        p3 = mod.sanitize_diagnostic(p2, max_len=None)
        assert p1 == p2 == p3, f"not idempotent:\n  raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        for tok in banned:
            assert tok not in p1, f"leaked {tok!r} in {p1!r} from {raw!r}"
        if expected is not None:
            assert p1 == expected, f"unexpected:\n  raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        return p1

    # A16 C1: all 4 repros redact cleanly to X-Amz-Security-Token: [REDACTED]
    for raw in (
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26{_join('my_', 'tok')}={s3}",
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26b=foo%26{s3}",
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26b=foo%20{s3}",
        f'{x_amz_tok}: {bearer} {sig_k}=\'{red}\'%26b="{s3}"',
    ):
        check_idem(raw, (s3,), f"{x_amz_tok}: {red}")

    # Additional E2E chained/sensitive/quoted/delimited cases
    for tail in (
        f"%26b=foo%26{_join('my_', 'tok')}={s3}",
        f"%26b=foo%26{api_k}={s3}",
        f"%26b=foo%26c=bar%20{s3}",
        f"%26b=foo%2526{_join('my', 'Tok')}={s3}",
        f"%26b=foo%3bc=bar%3b{s3}",
        f"%26b=foo%253b{s3}",
        f"%26b=foo%22{s3}",
        f"%26b=foo%2527{s3}",
        f"%26b=foo%3d{s3}",
        f"%26b=foo%253a{s3}",
        f"%26b=foo({s3})",
        f"%26b=foo+{s3}",
        f"%26b=foo%2b{s3}",
        f"%26b=foo%2f{s3}",
        f"%26b=foo%5c{s3}",
        "%26b=foo%20Host: example.com",
        "%26b=",
        "%26b=foo%26",
    ):
        check_idem(f"{x_amz_tok}: {bearer} {sig_k}='{red}'{tail}", (s3,), f"{x_amz_tok}: {red}")

    # Trailing disallowed header name is rejected as a plain query tail (both headers redacted)
    check_idem(
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26b=foo X-Api-Key: {s3}",
        (s3,),
        f"{x_amz_tok}: {red} X-Api-Key: {red}",
    )

    # Comma stops _SENSITIVE_HDR_COLON_RE (pre-existing behavior, same as A16 c3_comma_raw_sec);
    # _is_plain_query_param_assign itself still rejects %26b=foo,{s3} (asserted below).
    check_idem(
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26b=foo,{s3}",
        (),
        f"{x_amz_tok}: {red},{s3}",
    )

    # Benign chained query params remain accepted (not dirty); Bearer itself still redacts independently
    for raw, exp in (
        (
            f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26b=foo%26page=2%3blang=en-US%2526sort=asc",
            f"{x_amz_tok}: {red} {sig_k}='{red}'%26b=foo%26page=2%3blang=en-US%2526sort=asc",
        ),
        (
            f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26b=foo%2526c=bar%0d%0aHost: example.com",
            f"{x_amz_tok}: {red} {sig_k}='{red}'%26b=foo%2526c=bar%0d%0aHost: example.com",
        ),
        (
            f"{x_amz_tok}: {bearer} {sig_k}='{red}'%26b=foo%26c=v1.2)",
            f"{x_amz_tok}: {red} {sig_k}='{red}'%26b=foo%26c=v1.2)",
        ),
        (
            f'{_join("X-Ovh-Signa", "ture")}:  SSWS {_join("ovh_cons_", "key")} = \\\\"{_join("AbCdEf", "12Gh", "34")}\\\\"%26b=foo%26page=2%3blang=en-US%2526sort=asc',
            f'{_join("X-Ovh-Signa", "ture")}:  SSWS {_join("ovh_cons_", "key")} = \\\\"{red}\\\\"%26b=foo%26page=2%3blang=en-US%2526sort=asc',
        ),
    ):
        check_idem(raw, (), exp)

    # Direct helper checks on key token splitting and RHS validation
    sens_keys = (
        _join("my_", "tok"),
        _join("my", "Tok"),
        _join("user_", "pwd"),
        _join("user_", "pw"),
        _join("my_", "sec"),
        _join("my_", "cred"),
        _join("my_", "au", "th"),
        _join("my_", "key"),
        _join("my_", "sig"),
        _join("my_", "pa", "ss"),
        _join("my_", "sec", "ret"),
        _join("my_", "to", "ken"),
        _join("my.", "tok"),
        _join("my-", "tok"),
    )
    for k in sens_keys:
        s = f"{k}=ok"
        assert mod._is_plain_query_param_assign(s, 0, len(s)) is False, f"expected reject for {s!r}"

    for s in (
        "b=foo",
        "page=2",
        "lang=en-US",
        "b=foo&c=bar",
        "b=foo;c=bar",
        "b=foo%26c=bar",
        "b=foo%2526c=bar",
        "b=foo%3bc=bar",
        "b=foo%253bc=bar",
        "b=foo\rHost: example.com",
        "b=foo\nHost: example.com",
        "b=foo)",
        "b=foo]",
        "b=foo}",
        "b=foo%0d%0aHost: example.com",
        "b=foo%0aHost: example.com",
        "b=foo%250d%250a",
        "b=foo%250a",
        "b=foo Host: example.com",
        "b=foo\tContent-Type: text/plain",
        "b=v1.2",
    ):
        assert mod._is_plain_query_param_assign(s, 0, len(s)) is True, f"expected accept for {s!r}"

    for s in (
        "",
        "b=",
        "b=v1.2_beta~1",
        "b=&c=1",
        "b=%26c=1",
        "b=)",
        "b=\r",
        "b=%0d",
        "b=foo&",
        "b=foo%26",
        "b=foo%26)",
        "b=foo%26c=",
        f"b=foo%26{s3}",
        'b="foo"',
        "b='foo'",
        'b=foo"bar',
        "b=foo'bar",
        "b=foo\\bar",
        "b=foo=bar",
        "b=foo:bar",
        "b=foo%22bar",
        "b=foo%27bar",
        "b=foo%2522bar",
        "b=foo%2527bar",
        "b=foo%3dbar",
        "b=foo%253dbar",
        "b=foo%3abar",
        "b=foo%253abar",
        "b=foo%20bar",
        "b=foo%2520bar",
        "b=foo%2cbar",
        "b=foo%252cbar",
        "b=foo bar",
        "b=foo\tbar",
        "b=foo,bar",
        "b=foo(bar)",
        "b=foo+bar",
        "b=foo%2bbar",
        "b=foo%2fbar",
        "b=foo%5cbar",
        "b= Host: example.com",
        "b=foo Host",
        "b=foo%20Host: example.com",
        "b=foo X-Api-Key: ok",
        f"b=foo%26{_join('my_', 'tok')}=bar",
    ):
        assert mod._is_plain_query_param_assign(s, 0, len(s)) is False, f"expected reject for {s!r}"

    # Linear O(N) CPU scaling on chained %26a=1%26a=1... up to 32k
    prefix = f"{x_amz_tok}: {bearer} {sig_k}='{red}'"

    def med_cpu(fn) -> float:
        vals = []
        for _ in range(3):
            t0 = time.process_time()
            fn()
            vals.append(time.process_time() - t0)
        return statistics.median(vals)

    d_lo = "a=1" + "%26a=1" * 1365
    d_hi = "a=1" + "%26a=1" * 5461  # ~32.8k chars (4x)
    t_d_lo = med_cpu(lambda: mod._is_plain_query_param_assign(d_lo, 0, len(d_lo)))
    t_d_hi = med_cpu(lambda: mod._is_plain_query_param_assign(d_hi, 0, len(d_hi)))
    assert t_d_hi < 0.15, f"direct 32k chained query too slow: {t_d_hi:.4f}s"
    assert t_d_hi / max(t_d_lo, 0.002) < 7.5, f"direct nonlinear: {t_d_lo:.4f}s -> {t_d_hi:.4f}s"

    e_lo = prefix + "%26a=1" * 1365
    e_hi = prefix + "%26a=1" * 5461
    t_e_lo = med_cpu(lambda: mod.sanitize_diagnostic(e_lo, max_len=None))
    t_e_hi = med_cpu(lambda: mod.sanitize_diagnostic(e_hi, max_len=None))
    assert t_e_hi < 0.30, f"E2E 32k chained query too slow: {t_e_hi:.4f}s"
    assert t_e_hi / max(t_e_lo, 0.005) < 7.5, f"E2E nonlinear: {t_e_lo:.4f}s -> {t_e_hi:.4f}s"


def test_round18_reviewer_a17_fixes():
    red = "[REDACTED]"
    bearer = _join("Bea", "rer")
    sig_k = _join("Signa", "ture")
    x_amz_tok = _join("X-Amz-Security-", "Token")
    x_api_k = _join("X-Api-", "Key")
    ovh_sig = _join("X-Ovh-Signa", "ture")
    ovh_cons_ld = _join("ovh_cons_", "key")
    s3 = _join("s3cr3t", "Tok99", "XyZ")
    ab = _join("AbCdEf", "12Gh", "34")
    long16 = _join("a1B2", "c3D4", "e5F6", "g7H8")
    prefix = f"{x_amz_tok}: {bearer} {sig_k}='{red}'"

    def check_idem(raw: str, banned: tuple[str, ...], expected: str | None = None) -> str:
        p1 = mod.sanitize_diagnostic(raw, max_len=None)
        p2 = mod.sanitize_diagnostic(p1, max_len=None)
        p3 = mod.sanitize_diagnostic(p2, max_len=None)
        assert p1 == p2 == p3, f"not idempotent:\n  raw={raw!r}\n  p1={p1!r}\n  p2={p2!r}\n  p3={p3!r}"
        for tok in banned:
            assert tok not in p1, f"leaked {tok!r} in {p1!r} from {raw!r}"
        if expected is not None:
            assert p1 == expected, f"unexpected:\n  raw={raw!r}\n  got={p1!r}\n  exp={expected!r}"
        return p1

    # C2: sensitive stem substring matching inside query parameter names
    for k in (
        _join("MY", "TOK"),
        _join("TOK", "Val"),
        _join("tok", "1"),
        _join("sess", "ionid"),
        _join("cs", "rf"),
        _join("hm", "ac"),
        _join("non", "ce"),
        _join("my_", "tok"),
        _join("user_", "jwt"),
        _join("my_", "pat"),
        _join("co", "okie"),
        _join("priv", "val"),
        _join("oa", "uth"),
        _join("be", "arer"),
        _join("salt", "v"),
        _join("hash", "v"),
        _join("mac", "v"),
        _join("api", "v"),
    ):
        s = f"b=foo%26{k}=ok"
        assert mod._is_plain_query_param_assign(s, 0, len(s)) is False, f"expected key reject for {k!r}"
        check_idem(f"{prefix}%26{k}={s3}", (s3,), f"{x_amz_tok}: {red}")
    for k in ("b", "c", "page", "lang", "sort", "mode", "id", "ref"):
        s = f"{k}=foo"
        assert mod._is_plain_query_param_assign(s, 0, len(s)) is True, f"expected benign key accept for {k!r}"

    # C1: secret-shaped RHS values (whole or split on [-_.~]) and bad trailing content
    for val in (
        long16,
        s3,
        f"foo-{s3}",
        f"foo_{s3}",
        f"foo.{s3}",
        f"foo~{s3}",
    ):
        check_idem(f"{prefix}%26b={val}", (val, s3, long16), f"{x_amz_tok}: {red}")
    for bad_tail in (
        f"%26b=foo%26c={s3}",
        f"%26b=foo){s3}",
        f"%26b=foo%0a{s3}",
        f"%26b=foo%250d%250a{s3}",
        f"%26b=foo%0d%0aHost: x Host: {s3}",
        f"%26b=foo\r{s3}",
        f"%26b=foo\n{s3}",
        f"%26b=foo Host: {s3}",
        f"%26b=foo Host: example.com%20{s3}",
        f"%26b=foo Referer: https://x?{_join('my_', 'tok')}={s3}",
        f"%26b=foo User-Agent: {s3}",
        f"%26b=foo\tHost: {s3}",
        f"%26b=foo Host: x\n{_join('api_', 'key')}={s3}",
    ):
        check_idem(f"{prefix}{bad_tail}", (s3,), f"{x_amz_tok}: {red}")
    for bad_s in (
        f"b={long16}",
        f"b={s3}",
        f"b=foo-{s3}",
        f"b=foo_{s3}",
        f"b=foo.{s3}",
        f"b=foo~{s3}",
        f"b=foo){s3}",
        f"b=foo%0a{s3}",
        f"b=foo%250d%250a{s3}",
        f"b=foo%0d%0aHost: x Host: {s3}",
        f"b=foo\r{s3}",
        f"b=foo\n{s3}",
        f"b=foo Host: {s3}",
        f"b=foo Host: example.com%20{s3}",
        f"b=foo Referer: https://x?{_join('my_', 'tok')}={s3}",
        f"b=foo User-Agent: {s3}",
        "b=foo Host: x\rHost: example.com",
        "b=foo X-Request-Id: req-123",
    ):
        assert mod._is_plain_query_param_assign(bad_s, 0, len(bad_s)) is False, f"expected reject for {bad_s!r}"
    for good_s in (
        "b=foo",
        "page=2",
        "lang=en-US",
        "sort=asc",
        "b=foo\rHost: example.com",
        "b=foo%0d%0aHost: example.com",
        "b=foo Host: example.com",
        "b=foo Host: api.example.com:8443",
        "b=foo X-Request-Id: req-id",
        "b=foo X-Request-Id: req-1",
    ):
        assert mod._is_plain_query_param_assign(good_s, 0, len(good_s)) is True, f"expected accept for {good_s!r}"

    # Pass-1 / Pass-2 / Pass-3 parity on OVH quoted header tails
    check_idem(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{ab}\\\\"%26b={ab}\rHost: example.com',
        (),
        f'{ovh_sig}:  {red}\\\\"{red}\\\\"%26b={ab} Host: example.com',
    )
    check_idem(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{ab}\\\\"%26b={ab}%20Host: example.com',
        (),
        f'{ovh_sig}:  {red}\\\\"{red}\\\\"%26b={ab}%20Host: example.com',
    )
    check_idem(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{ab}\\\\"%26page=foo%0d%0aHost: x\rHost: example.com',
        (),
        f'{ovh_sig}:  {red}\\\\"{red}\\\\"%26page=foo%0d%0aHost: x Host: example.com',
    )
    check_idem(
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{ab}\\\\"%26b=foo\rHost: example.com',
        (ab,),
        f'{ovh_sig}:  SSWS {ovh_cons_ld} = \\\\"{red}\\\\"%26b=foo Host: example.com',
    )

    # C3: _yaml_keep_tail rejects dirty/secret non-sensitive and sensitive header tails
    for raw in (
        f'{x_amz_tok}: {bearer} {sig_k}="{red}"&page=%2526{_join("pa", "ss")}=1 Host: {s3}',
        f'{x_amz_tok}: {bearer} {sig_k}=\\"{red}\\"%2526{_join("tok", "Val")}=foo {x_api_k}: {s3}%2526pw=1&{s3}',
        f"{x_amz_tok}: {bearer} {sig_k}='{red}'&{_join('access', 'Tok')}=foo {x_api_k}: {s3}%253bsig={s3}%26{s3}",
        f'{x_amz_tok}: {bearer} {sig_k}="{red}"&{_join("MY_", "TOK")}=foo Referer: http://x?k={s3}%2526b=1%26{s3}',
        f'{x_amz_tok}: {bearer} {sig_k}=\\"{red}\\"%253b{_join("access", "Tok")}=foo Host: x&{_join("x-", "tok")}=foo Host: {s3}',
    ):
        check_idem(raw, (s3,), f"{x_amz_tok}: {red}")

    for tail in (
        "Host: example.com",
        "Host: api.example.com:8443",
        "X-Request-Id: req-id",
        "X-Request-Id: req-1",
        f"{x_api_k}: {red}",
        f"{x_api_k}: {red} Host: example.com",
    ):
        assert mod._yaml_keep_tail(tail) is True, f"expected _yaml_keep_tail accept for {tail!r}"
    for tail in (
        "X-Request-Id: req-123",
        f"Host: {s3}",
        f"Host: {long16}",
        f"Host: api.{s3}.com",
        f"Host: x&{_join('x-', 'tok')}=foo Host: {s3}",
        f"Referer: http://x?k={s3}",
        f"{x_api_k}: {red}%2526pw=1&{s3}",
        f"{x_api_k}: {red}%26foo={s3} {s3}",
        f"{x_api_k}: {red} {s3}",
    ):
        assert mod._yaml_keep_tail(tail) is False, f"expected _yaml_keep_tail reject for {tail!r}"

    # Linear O(N) CPU scaling on chained YAML headers and query tails
    def med_cpu(fn) -> float:
        vals = []
        for _ in range(3):
            t0 = time.process_time()
            fn()
            vals.append(time.process_time() - t0)
        return statistics.median(vals)

    h_lo = "Host: example.com " * 220
    h_hi = "Host: example.com " * 880
    th_lo = med_cpu(lambda: mod._yaml_keep_tail(h_lo))
    th_hi = med_cpu(lambda: mod._yaml_keep_tail(h_hi))
    assert th_hi < 0.15, f"_yaml_keep_tail 16k chain too slow: {th_hi:.4f}s"
    assert th_hi / max(th_lo, 0.002) < 7.5, f"_yaml_keep_tail nonlinear: {th_lo:.4f}s -> {th_hi:.4f}s"

    q_lo = prefix + "%26b=foo" * 500 + " Host: example.com"
    q_hi = prefix + "%26b=foo" * 2000 + " Host: example.com"
    tq_lo = med_cpu(lambda: mod.sanitize_diagnostic(q_lo, max_len=None))
    tq_hi = med_cpu(lambda: mod.sanitize_diagnostic(q_hi, max_len=None))
    assert tq_hi < 0.30, f"E2E query+Host chain too slow: {tq_hi:.4f}s"
    assert tq_hi / max(tq_lo, 0.005) < 7.5, f"E2E query+Host nonlinear: {tq_lo:.4f}s -> {tq_hi:.4f}s"


def _median_sanitize_time(payload: str) -> float:
    samples = []
    for _ in range(3):
        t0 = time.perf_counter()
        mod.sanitize_diagnostic(payload, max_len=None)
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def test_sanitizer_50k_timings_and_linear_scaling():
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
        "cli_u_100k": _join("cu", "rl -u ") * 12500,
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
        "https_ats_sp": "https://@ " * 5000,
        "https_bare_at": "https://a" * 5555 + "@",
        "enc2_https_rep": "https%253A%252F%252F" * 2630,
        "pct_mixed": "%25%2f%40%3a" * 4166,
        "tok_lbrack": _join("to", "ken=[") * 7142,
        "qs_rep": "a=1&" * 12500,
        "dbl_slash_tok": "//a " * 12500 + "@",
        "cookie_rep": _join("Coo", "kie: a=1; b=2\r\n") * 2777,
        "cookie_q_rep": _join("Coo", 'kie: "') * 5555,
        "eq_dbl_red": "=//[REDACTED] [REDACTED] " * 2000,
        "red_smug_sp": _join("to", "ken=[REDACTED] ") + "[REDACTED] " * 4500,
        "red_slash_at": "[REDACTED]/a/" * 3800 + "@",
        "pct_mac_inline": _join("x Private-", "MAC: ") * 3500,
        "pct_auth_hdr": _join("Authori", "zation%3A%20Bea", "rer%20a%0d%0a") * 1500,
        "pct2_auth_hdr": _join("Authori", "zation%253A%2520Bea", "rer%2520a%250d%250a") * 1100,
        "pct_cookie_rep": _join("Coo", "kie%3A%20a%3D1%3B%20b%3D2%0d%0a") * 1600,
        "pct2_cookie_rep": _join("Coo", "kie%253A%2520a%253D1%253B%2520b%253D2%250d%250a") * 1200,
        "pct_smug_sp": _join("to", "ken%253d[REDACTED]%2520") + "[REDACTED]%2520" * 3000,
        "slash_colon_at": "u:a/b/c/d/e/f/g@" * 3125,
        "aws4_rep": _join("AWS4-HMAC-", "SHA256 Creden", "tial=a, SignedHeaders=host;x-amz-date, Signa", "ture=b, ") * 650,
        "aws4_opaque": _join("AWS4-HMAC-", "SHA256 x, ") * 2500,
        "aws4_red_scope": _join("AWS4-HMAC-", "SHA256 [REDACTED]/scope, Signa", "ture=b, ") * 1000,
        "aws4_unclosed_q": _join("AWS4-HMAC-", 'SHA256 Signa', 'ture="') + ("a" * 49970),
        "u_slash_at": "u/a@example.com/p " * 2777,
        "u_pct_slash_at": "u%2Fa%40example.com%2Fp " * 2080,
        "u_slash_col_at": "u/a:b@example.com/p " * 2500,
        "der_sec1_rep": _join("MHc", "CAQEE") * 6250,
        "aws4_hdr_comma_rep": _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=[REDACTED], Signa", "ture=[REDACTED], ") * 580,
        "aws4_bs_quote_unclosed": _join("AWS4-HMAC-", "SHA256 Signa", "ture='") + ("\\" * 49970),
        "u_ipv6_at": "u/a@[::1]:8080/p " * 2777,
        "u_red_colon_at": "u/a:[REDACTED]@example.com/p " * 1720,
        "red_smug_chain_mixed": _join("to", "ken=[REDACTED] ") + "[REDACTED] ok " * 3570,
    }
    slow: list[str] = []
    for name, payload in probes.items():
        med = _median_sanitize_time(payload)
        if med >= 0.30:
            med = _median_sanitize_time(payload)
        if med >= 0.30:
            slow.append(f"{name}={med:.4f}s")
    assert not slow, f"50k probes exceeded 0.30s: {', '.join(slow)}"

    scaling_probes = [
        ("https_ats_sp", "https://@ ", 1250, 5000),
        ("https_bare_at", "https://a", 1388, 5555),
        ("cookie_rep", _join("Coo", "kie: a=1; b=2\r\n"), 694, 2777),
        ("eq_dbl_red", "=//[REDACTED] [REDACTED] ", 500, 2000),
        ("cli_u", _join("cu", "rl -u "), 3125, 12500),
        ("pct_mac_inline", _join("x Private-", "MAC: "), 875, 3500),
        ("pct2_auth_hdr", _join("Authori", "zation%253A%2520Bea", "rer%2520a%250d%250a"), 275, 1100),
        ("aws4_rep", _join("AWS4-HMAC-", "SHA256 Creden", "tial=a, SignedHeaders=host;x-amz-date, Signa", "ture=b, "), 162, 650),
        ("aws4_opaque", _join("AWS4-HMAC-", "SHA256 x, "), 625, 2500),
        ("aws4_red_scope", _join("AWS4-HMAC-", "SHA256 [REDACTED]/scope, Signa", "ture=b, "), 250, 1000),
        ("u_slash_at", "u/a@example.com/p ", 694, 2777),
        ("u_pct_slash_at", "u%2Fa%40example.com%2Fp ", 520, 2080),
        ("aws4_hdr_comma_rep", _join("Authori", "zation: AWS4-HMAC-", "SHA256 Creden", "tial=[REDACTED], Signa", "ture=[REDACTED], "), 145, 580),
        ("u_ipv6_at", "u/a@[::1]:8080/p ", 694, 2777),
        ("u_red_colon_at", "u/a:[REDACTED]@example.com/p ", 430, 1720),
        ("red_smug_chain_mixed", _join("to", "ken=[REDACTED] [REDACTED] ok "), 310, 1240),
    ]
    nonlinear: list[str] = []
    for name, unit, n_lo, n_hi in scaling_probes:
        t_lo = _median_sanitize_time(unit * n_lo)
        t_hi = _median_sanitize_time(unit * n_hi)
        ratio = t_hi / max(t_lo, 0.005)
        if ratio >= 7.5:
            t_lo = _median_sanitize_time(unit * n_lo)
            t_hi = _median_sanitize_time(unit * n_hi)
            ratio = t_hi / max(t_lo, 0.005)
        if ratio >= 7.5:
            nonlinear.append(f"{name}={t_lo:.4f}s->{t_hi:.4f}s({ratio:.2f}x)")
    assert not nonlinear, f"probes scaled nonlinearly for 4x input: {', '.join(nonlinear)}"
