"""Offline unit tests for skills/operator-script/templates/operator_script.py."""
from __future__ import annotations

import importlib.util
import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "skills" / "operator-script" / "templates" / "operator_script.py"
SKILL_MD = REPO / "skills" / "operator-script" / "SKILL.md"
VALID_UUID = "adc10229-a76a-457d-91e6-ad66a90e153f"


def _load_template():
    spec = importlib.util.spec_from_file_location("operator_script_template", TEMPLATE)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_fake_secretspec(tmp_path: Path, *, stdout_val: str = "", exit_code: int = 0) -> tuple[Path, Path, Path]:
    argv_log = tmp_path / "ss-argv.json"
    stdin_log = tmp_path / "ss-stdin.txt"
    val_file = tmp_path / "ss-out.txt"
    val_file.write_text(stdout_val, encoding="utf-8")
    exe = tmp_path / "fake-sudo-secretspec"
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"Path({str(argv_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        f"Path({str(stdin_log)!r}).write_text(sys.stdin.read(), encoding='utf-8')\n"
        f"sys.stdout.write(Path({str(val_file)!r}).read_text(encoding='utf-8'))\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    return exe, argv_log, stdin_log


def _make_fake_paseo(tmp_path: Path, *, exit_code: int = 5) -> tuple[Path, Path]:
    argv_log = tmp_path / "paseo-argv.json"
    exe = tmp_path / "fake-paseo"
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"Path({str(argv_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    return exe, argv_log


def test_skill_and_template_exist():
    assert SKILL_MD.is_file()
    assert TEMPLATE.is_file()
    text = SKILL_MD.read_text(encoding="utf-8")
    assert "Measure, don't assume" in text
    assert "sudo-secretspec" in text


def test_validate_agent_id_accepts_canonical_uuid_and_rejects_bad_inputs():
    mod = _load_template()
    assert mod.validate_agent_id(VALID_UUID) == VALID_UUID
    for bad in ("", "not-a-uuid", f"-{VALID_UUID}", f" {VALID_UUID}", f"{VALID_UUID}\n", "1234"):
        with pytest.raises(mod.StepError) as exc_info:
            mod.validate_agent_id(bad)
        assert exc_info.value.code == mod.EXIT_USAGE


def test_ss_get_and_ss_set_enforce_stdin_only_and_never_leak_secret(tmp_path: Path, capsys):
    mod = _load_template()
    secret = "super-synthetic-secret-value-999"

    get_dir = tmp_path / "get"
    get_dir.mkdir()
    ss_get_exe, get_argv, _ = _make_fake_secretspec(get_dir, stdout_val=secret + "\n", exit_code=0)
    val = mod.ss_get("TEST_SYNTHETIC_SECRET", "unit test read", secretspec_bin=str(ss_get_exe))
    assert val == secret
    assert json.loads(get_argv.read_text(encoding="utf-8")) == ["get", "TEST_SYNTHETIC_SECRET", "--reason", "unit test read"]

    set_dir = tmp_path / "set"
    set_dir.mkdir()
    ss_set_exe, set_argv, set_stdin = _make_fake_secretspec(set_dir, exit_code=0)
    mod.ss_set("TEST_SYNTHETIC_SECRET", secret, "unit test write", secretspec_bin=str(ss_set_exe))
    argv_written = json.loads(set_argv.read_text(encoding="utf-8"))
    assert argv_written == ["set", "TEST_SYNTHETIC_SECRET", "--reason", "unit test write"]
    assert secret not in json.dumps(argv_written)
    assert set_stdin.read_text(encoding="utf-8") == secret
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    assert mod.sha8(secret) in captured.out

    # Dry-run ss_set does not invoke broker or print secret.
    dry_dir = tmp_path / "dry"
    dry_dir.mkdir()
    ss_dry_exe, dry_argv, _ = _make_fake_secretspec(dry_dir, exit_code=0)
    mod.ss_set("TEST_SYNTHETIC_SECRET", secret, "dry write", secretspec_bin=str(ss_dry_exe), dry_run=True)
    assert not dry_argv.exists()
    captured_dry = capsys.readouterr()
    assert secret not in captured_dry.out

    # Non-zero broker exit maps to deterministic EXIT_PREFLIGHT / EXIT_STORE.
    fail_dir = tmp_path / "fail"
    fail_dir.mkdir()
    ss_fail_exe, _, _ = _make_fake_secretspec(fail_dir, exit_code=1)
    with pytest.raises(mod.StepError) as exc_get:
        mod.ss_get("TEST_SYNTHETIC_SECRET", "fail read", secretspec_bin=str(ss_fail_exe))
    assert exc_get.value.code == mod.EXIT_PREFLIGHT
    with pytest.raises(mod.StepError) as exc_set:
        mod.ss_set("TEST_SYNTHETIC_SECRET", secret, "fail write", secretspec_bin=str(ss_fail_exe))
    assert exc_set.value.code == mod.EXIT_STORE


def test_ss_get_error_paths_detach_causes_and_preserve_whitespace(tmp_path: Path):
    mod = _load_template()

    # 1. Timeout with partial secret bytes on stdout must NOT attach TimeoutExpired as __cause__/__context__.
    secret_marker = "TOP_SECRET_TIMEOUT_TOKEN_XYZ"
    slow_exe = tmp_path / "slow-ss"
    slow_exe.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        f"sys.stdout.write({secret_marker!r})\n"
        "sys.stdout.flush()\n"
        "time.sleep(5)\n",
        encoding="utf-8",
    )
    slow_exe.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_to:
        mod.ss_get("TEST_TIMEOUT_SECRET", "timeout test", secretspec_bin=str(slow_exe), timeout=1)
    assert exc_to.value.code == mod.EXIT_PREFLIGHT
    assert exc_to.value.__cause__ is None
    assert exc_to.value.__context__ is None
    assert secret_marker not in str(exc_to.value)

    # 2. Invalid UTF-8 bytes from broker must map to EXIT_PREFLIGHT with no chained UnicodeDecodeError.
    bad_utf8 = tmp_path / "bad-utf8-ss"
    bad_utf8.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stdout.buffer.write(b'\\xff\\xfeSECRET\\n')\n",
        encoding="utf-8",
    )
    bad_utf8.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_dec:
        mod.ss_get("TEST_BAD_UTF8", "utf8 test", secretspec_bin=str(bad_utf8))
    assert exc_dec.value.code == mod.EXIT_PREFLIGHT
    assert exc_dec.value.__cause__ is None
    assert exc_dec.value.__context__ is None
    assert "SECRET" not in str(exc_dec.value)

    # 3. Single framing LF stripped, payload whitespace and trailing CR preserved on read; outer whitespace rejected on set.
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    ws_exe, _, _ = _make_fake_secretspec(ws_dir, stdout_val="  padded token  \n", exit_code=0)
    assert mod.ss_get("TEST_WS_SECRET", "ws read", secretspec_bin=str(ws_exe)) == "  padded token  "
    cr_exe = tmp_path / "cr-ss"
    cr_exe.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stdout.buffer.write(b'token\\r\\n')\n",
        encoding="utf-8",
    )
    cr_exe.chmod(0o700)
    assert mod.ss_get("TEST_CR_SECRET", "cr read", secretspec_bin=str(cr_exe)) == "token\r"
    for bad_val in (" leading", "trailing ", "has\x00nul"):
        with pytest.raises(mod.StepError) as exc_ws:
            mod.ss_set("TEST_WS_SECRET", bad_val, "ws write", secretspec_bin=str(ws_exe))
        assert exc_ws.value.code == mod.EXIT_USAGE


def test_atomic_write_private_sets_0600_maps_setup_errors_and_cleans_temp(tmp_path: Path):
    mod = _load_template()
    target = tmp_path / "priv" / "state.json"
    mod.atomic_write_private(target, '{"ok": true}\n')
    assert target.read_text(encoding="utf-8") == '{"ok": true}\n'
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    # Non-private mode rejected with EXIT_USAGE.
    with pytest.raises(mod.StepError) as exc_mode:
        mod.atomic_write_private(target, "{}", mode=0o644)
    assert exc_mode.value.code == mod.EXIT_USAGE

    # Setup failure (parent is a regular file, not a directory) maps to EXIT_STORE instead of uncaught OSError.
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file", encoding="utf-8")
    with pytest.raises(mod.StepError) as exc_mkdir:
        mod.atomic_write_private(blocker / "state.json", "{}")
    assert exc_mkdir.value.code == mod.EXIT_STORE

    # Invalid UTF-8 (lone surrogate) maps to EXIT_STORE in both dry-run and live paths without leaving temp files.
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    with pytest.raises(mod.StepError) as exc_dry_enc:
        mod.atomic_write_private(clean_dir / "state.json", "\ud800", dry_run=True)
    assert exc_dry_enc.value.code == mod.EXIT_STORE
    with pytest.raises(mod.StepError) as exc_enc:
        mod.atomic_write_private(clean_dir / "state.json", "\ud800")
    assert exc_enc.value.code == mod.EXIT_STORE
    assert list(clean_dir.iterdir()) == []

    # Replace failure (target is a directory) maps to EXIT_STORE and cleans up the staged temp file.
    dir_target = clean_dir / "existing-dir"
    dir_target.mkdir()
    with pytest.raises(mod.StepError) as exc_rep:
        mod.atomic_write_private(dir_target, "{}")
    assert exc_rep.value.code == mod.EXIT_STORE
    assert list(clean_dir.iterdir()) == [dir_target]


def test_cli_dry_run_and_live_notify_exit_codes(tmp_path: Path):
    paseo_exe, paseo_argv = _make_fake_paseo(tmp_path, exit_code=5)

    # --dry-run succeeds and does not invoke paseo binary.
    r_dry = subprocess.run(
        [sys.executable, str(TEMPLATE), "--dry-run", "--notify-agent", VALID_UUID, "--paseo-bin", str(paseo_exe)],
        capture_output=True, text=True, check=False,
    )
    assert r_dry.returncode == 0, r_dry.stderr
    assert "VERDICT:" in r_dry.stdout
    assert not paseo_argv.exists()

    # Live run invokes paseo send --json --no-wait -- <uuid> <msg> and treats exit 5 (queued) as success.
    r_live = subprocess.run(
        [sys.executable, str(TEMPLATE), "--notify-agent", VALID_UUID, "--paseo-bin", str(paseo_exe)],
        capture_output=True, text=True, check=False,
    )
    assert r_live.returncode == 0, r_live.stderr
    sent_argv = json.loads(paseo_argv.read_text(encoding="utf-8"))
    assert sent_argv[:5] == ["send", "--json", "--no-wait", "--", VALID_UUID]
    assert "operator-script-template: ok" in sent_argv[5]

    # Invalid --notify-agent fails with deterministic EXIT_USAGE (2).
    r_bad = subprocess.run(
        [sys.executable, str(TEMPLATE), "--notify-agent", "--evil"],
        capture_output=True, text=True, check=False,
    )
    assert r_bad.returncode == 2


def test_ss_assert_declared_uses_exact_set_membership_and_fails_closed(tmp_path: Path, monkeypatch):
    mod = _load_template()
    sample_toml = (
        '[project]\n'
        'name = "demo"\n'
        'MY_NAME = "project-key-must-not-match"\n'
        '\n'
        '[profiles.default]\n'
        'MY_NAME_SUFFIX = { description = "near match", required = false }\n'
        'EXACT_TARGET = { description = "real target", required = false } # comment with """\n'
        '"QUOTED_TARGET" = { description = "quoted key", required = false }\n'
        'DOTTED_TARGET.description = "dotted key"\n'
        '\n'
        '[[other]]\n'
        'ARRAY_TABLE_KEY = { description = "must not leak into default" }\n'
        '\n'
        '[profiles.default.SUBTABLE_TARGET]\n'
        'description = """\n'
        'SPOOFED_IN_MULTILINE = "not a declaration"\n'
        '"""\n'
        'required = false\n'
        '\n'
        '[profiles.dev.prod]\n'
        'NESTED_DEV_PROD_KEY = { description = "nested under dev, not literal dev.prod" }\n'
        '\n'
        '[profiles."dev.prod"]\n'
        'LITERAL_DOTTED_PROFILE_KEY = { description = "literal dotted profile" }\n'
        '\n'
        '[profiles.staging]\n'
        'STAGING_ONLY = { description = "wrong profile", required = false }\n'
    )
    decl_dir = tmp_path / "decl"
    decl_dir.mkdir()
    ss_decl_exe, decl_argv, _ = _make_fake_secretspec(decl_dir, stdout_val=sample_toml, exit_code=0)

    # Exact matches in [profiles.default] succeed (inline, quoted, dotted, and subtable syntax).
    for ok_name in ("EXACT_TARGET", "QUOTED_TARGET", "DOTTED_TARGET", "SUBTABLE_TARGET"):
        mod.ss_assert_declared(ok_name, "preflight check", secretspec_bin=str(ss_decl_exe))
    assert json.loads(decl_argv.read_text(encoding="utf-8")) == ["export-declarations", "--reason", "preflight check"]

    # Substring near-match, project-level key, array-table key, and multiline spoof MUST fail EXIT_PREFLIGHT.
    for bad_name in ("MY_NAME", "ARRAY_TABLE_KEY", "SPOOFED_IN_MULTILINE"):
        with pytest.raises(mod.StepError) as exc_sub:
            mod.ss_assert_declared(bad_name, "preflight check", secretspec_bin=str(ss_decl_exe))
        assert exc_sub.value.code == mod.EXIT_PREFLIGHT
        assert f"sudo-secretspec add {bad_name}" in exc_sub.value.fix

    # Wrong profile and dotted-profile vs nested-table scoping MUST be exact.
    with pytest.raises(mod.StepError) as exc_prof:
        mod.ss_assert_declared("STAGING_ONLY", "preflight check", secretspec_bin=str(ss_decl_exe))
    assert exc_prof.value.code == mod.EXIT_PREFLIGHT
    mod.ss_assert_declared("STAGING_ONLY", "preflight check", profile="staging", secretspec_bin=str(ss_decl_exe))
    mod.ss_assert_declared("LITERAL_DOTTED_PROFILE_KEY", "preflight check", profile="dev.prod", secretspec_bin=str(ss_decl_exe))
    with pytest.raises(mod.StepError) as exc_nested:
        mod.ss_assert_declared("NESTED_DEV_PROD_KEY", "preflight check", profile="dev.prod", secretspec_bin=str(ss_decl_exe))
    assert exc_nested.value.code == mod.EXIT_PREFLIGHT

    # Missing TOML parser (e.g. bare Python 3.9/3.10 without tomli) MUST fail closed with EXIT_PREFLIGHT.
    monkeypatch.setattr(mod, "tomllib", None)
    with pytest.raises(mod.StepError) as exc_noparser:
        mod.ss_assert_declared("EXACT_TARGET", "no parser", secretspec_bin=str(ss_decl_exe))
    assert exc_noparser.value.code == mod.EXIT_PREFLIGHT
    monkeypatch.undo()

    # Non-zero exit, bad UTF-8, and malformed TOML (including missing assignment value) fail closed with detached EXIT_PREFLIGHT.
    fail_dir = tmp_path / "decl-fail"
    fail_dir.mkdir()
    ss_fail_exe, _, _ = _make_fake_secretspec(fail_dir, stdout_val="", exit_code=1)
    with pytest.raises(mod.StepError) as exc_rc:
        mod.ss_assert_declared("EXACT_TARGET", "fail", secretspec_bin=str(ss_fail_exe))
    assert exc_rc.value.code == mod.EXIT_PREFLIGHT

    for idx, bad_toml in enumerate(("[profiles.default\nbroken", "[profiles.default]\nWRONG_TARGET =\n")):
        bad_toml_dir = tmp_path / f"decl-bad-toml-{idx}"
        bad_toml_dir.mkdir()
        ss_bad_toml, _, _ = _make_fake_secretspec(bad_toml_dir, stdout_val=bad_toml, exit_code=0)
        with pytest.raises(mod.StepError) as exc_toml:
            mod.ss_assert_declared("WRONG_TARGET", "bad toml", secretspec_bin=str(ss_bad_toml))
        assert exc_toml.value.code == mod.EXIT_PREFLIGHT
        assert exc_toml.value.__cause__ is None
        assert exc_toml.value.__context__ is None

    bad_utf8_exe = tmp_path / "decl-bad-utf8"
    bad_utf8_exe.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'\\xff\\xfe')\n", encoding="utf-8")
    bad_utf8_exe.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_utf8:
        mod.ss_assert_declared("EXACT_TARGET", "bad utf8", secretspec_bin=str(bad_utf8_exe))
    assert exc_utf8.value.code == mod.EXIT_PREFLIGHT
    assert exc_utf8.value.__cause__ is None
    assert exc_utf8.value.__context__ is None


def _join(*parts: str) -> str:
    return "".join(parts)


def test_sanitize_diagnostic_redacts_all_probe_families_and_is_idempotent():
    mod = _load_template()
    san = mod.sanitize_diagnostic

    redaction_cases = [
        # Core provider tokens, JWT, cookies, age keys, PEM, PPK, DER PKCS#8, pct URIs, enc1/enc2, digest.
        ("openai_sk", _join("err=", "sk-", "proj-", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234"), _join("AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234")),
        ("openai_sk_plain", _join("k ", "sk-", "AbCdEf", "GhIjKl", "MnOpQr", "St1234"), _join("AbCdEf", "GhIjKl", "MnOpQr", "St1234")),
        ("google_aiza", _join("k=", "AIza", "SyAbCd", "EfGhIj", "KlMnOp", "QrStUv", "WxYz01", "23456"), _join("SyAbCd", "EfGhIj", "KlMnOp", "QrStUv", "WxYz01", "23456")),
        ("gitlab_pat", _join("tok ", "glpat-", "AbCdEf", "GhIjKl", "MnOp1234"), _join("AbCdEf", "GhIjKl", "MnOp1234")),
        ("hf_tok", _join("tok ", "hf_", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234"), _join("AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "1234")),
        ("gh_pat", _join("tok ", "ghp_", "AbCdEf", "GhIjKl", "MnOpQr", "St1234", "56"), _join("AbCdEf", "GhIjKl", "MnOpQr", "St1234", "56")),
        ("aws_key", _join("key ", "AKIA", "0123", "4567", "89AB", "CDEF"), _join("0123", "4567", "89AB", "CDEF")),
        ("jwt", _join("j=", "eyJhbG", "ciOiJI", "UzI1NiJ9", ".", "eyJzdW", "IiOiIx", "MjM0NTYifQ", ".", "SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ", "f36POk6y"), _join("eyJzdW", "IiOiIx", "MjM0NTYifQ")),
        ("cookie_hdr", _join("Cookie", ": ", "sid=synth", "eticVAL999", "; pref=dark"), _join("synth", "eticVAL999")),
        ("set_cookie_hdr", _join("Set-Cookie", ": ", "session=SYN", "TH987; HttpOnly"), _join("SYN", "TH987")),
        ("age_secret_upper", _join("AGE-", "SECRET-", "KEY-", "1QPZRY", "9X8GF2", "TVDW0S", "3JN54K", "HCE"), _join("1QPZRY", "9X8GF2", "TVDW0S", "3JN54K", "HCE")),
        ("age_secret_lower", _join("age-", "secret-", "key-", "1qpzry", "9x8gf2", "tvdw0s", "3jn54"), _join("1qpzry", "9x8gf2", "tvdw0s", "3jn54")),
        ("age_secret_20", _join("Age-", "Secret-", "Key-", "ABCDE", "FGHIJ", "KLMNO", "PQRST"), _join("ABCDE", "FGHIJ", "KLMNO", "PQRST")),
        ("pem", _join("-----BEGIN ", "OPENSSH ", "PRIVATE KEY", "-----\n", "AAAASEC", "RET99\n", "-----END ", "OPENSSH ", "PRIVATE KEY", "-----"), _join("AAAASEC", "RET99")),
        ("ppk_full", _join("PuTTY-User-Key-File-", "3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n", "AAAAPPK", "SEC\n", "Private-", "MAC: ", "01234567", "89abcdef", "01234567", "89abcdef"), _join("AAAAPPK", "SEC")),
        ("ppk_headerless_esc", _join("Private-", "Lines: 2\\n", "AAAAPPK", "ESC1\\nBBBPPK", "ESC2\\n", "Private-", "MAC: ", "deadbeef", "01234567", "89abcdef"), _join("AAAAPPK", "ESC1")),
        ("ppk_headerless_esc_nomac", _join('"Private-', 'Lines: 1\\n', "AAAAPPK", "ESCNO", '\\n"'), _join("AAAAPPK", "ESCNO")),
        ("ppk_mac_only", _join("Private-", "MAC: ", "deadbeef", "01234567", "89abcdef", "01234567", "89abcdef"), _join("deadbeef", "01234567", "89abcdef")),
        ("der_pkcs8_rsa", _join("MII", "EvgIBA", "DANBgk", "qhkiG9", "w0BAQE", "FAASCBK", "A" * 50), _join("EvgIBA", "DANBgk", "qhkiG")),
        ("der_pkcs8_ec", _join("MIG", "HAgEAM", "BMGByq", "GSM49A", "gEGCCq", "GSM49AwEH", "B" * 50), _join("HAgEAM", "BMGByq", "GSM49")),
        ("der_pkcs8_80", _join("MII", "Q" * 77), "Q" * 40),
        ("der_pkcs8_ed25519", _join("MC4CAQ", "AwBQYD", "2VwBCI", "EI", "C" * 44), _join("2VwBCI", "EI")),
        ("http_userinfo_pct1", _join("https://", "alice%3A", "MyPctSec", "@example.com/p"), "MyPctSec"),
        ("http_userinfo_pct2", _join("https://", "alice:", "p%40MyPctSec2", "@example.com/p"), "MyPctSec2"),
        ("http_userinfo_pct3", _join("https://", "alice%3A", "MyPctSec3", "%40example.com/p"), "MyPctSec3"),
        ("http_userinfo_pct4", _join("https%3A%2F%2F", "alice%3A", "MyPctSec4", "%40example.com%2Fp"), "MyPctSec4"),
        ("http_userinfo_pct_slash_host", _join("https://", "a.b%2F", "MyPctSec5", "@example.com/p"), "MyPctSec5"),
        ("at_slash_bare_pct_uri1", _join("https://", "bare%2F", "SlashPctTok1", "@example.com/p"), "SlashPctTok1"),
        ("at_slash_bare_pct_uri2", _join("https://", "bare%2F", "SlashPctTok2", "%40example.com/p"), "SlashPctTok2"),
        ("at_slash_bare_pct_uri3", _join("https://", "bare/part%20", "SlashPctTok3", "@example.com/p"), "SlashPctTok3"),
        ("enc1_tok", _join("access_", "token", "%3D", "EncOne", "Secret123", "%26ok%3D1"), _join("EncOne", "Secret123")),
        ("enc1_bearer", _join("Bearer", "%20", "EncBearer", "Tok123"), _join("EncBearer", "Tok123")),
        ("enc1_cookie", _join("Cookie", "%3A%20", "sid%3D", "EncCook123"), "EncCook123"),
        ("enc2_tok", _join("pass", "word", "%253D", "EncTwo", "Secret456", "%2526ok%253D1"), _join("EncTwo", "Secret456")),
        ("enc2_bearer", _join("Bearer", "%2520", "EncTwo", "Bearer456"), _join("EncTwo", "Bearer456")),
        ("enc2_auth", _join("Author", "ization", "%253A%2520", "Basic%2520", "ZHVtbX", "k6c2Vj"), _join("ZHVtbX", "k6c2Vj")),
        ("enc_u003d", _join("tok", "en", "\\u003d", "EscUnicode", "Tok99"), _join("EscUnicode", "Tok99")),
        ("digest_hdr", _join("Author", "ization", ": ", 'Digest username="alice", realm="r", nonce="n1", response="', "deadbeef", "DIGEST99", '"'), _join("deadbeef", "DIGEST99")),
        ("digest_bare", _join("Digest ", 'username="alice", nonce="n2", response="', "cafeBABE", '99"'), _join("cafeBABE", "99")),
        ("basic_hdr", _join("Author", "ization", ": ", "Basic ", "YWxpY2", "U6c2Vj", "cmV0"), _join("YWxpY2", "U6c2Vj", "cmV0")),
        ("basic_bare", _join("Basic ", "YWxpY2", "U6c2Vj", "cmV0"), _join("YWxpY2", "U6c2Vj", "cmV0")),
        ("auth_hdr_quoted", _join('-H "Author', "ization", ": ", "Bearer ", "QAuth", "Tok99", '" --verbose'), _join("QAuth", "Tok99")),
        # Webhooks (Discord 1-22 digits, Slack standard/short/gov, Teams, Telegram).
        ("discord_full", _join("https://discord.com/api/v10/webhooks/", "123456", "789012", "345678", "/", "AbCdEf", "Gh_Tok123"), _join("AbCdEf", "Gh_Tok123")),
        ("discord_short_id", _join("https://discord.com/api/webhooks/", "42", "/", "DiscShort", "Tok9"), _join("DiscShort", "Tok9")),
        ("discord_22_id", _join("https://canary.discordapp.com/api/webhooks/", "123456", "789012", "345678", "9012", "/", "Disc22", "Tok9"), _join("Disc22", "Tok9")),
        ("discord_pct", _join("https://discord.com%2Fapi%2Fwebhooks%2F", "999", "%2F", "DiscPct", "Tok9"), _join("DiscPct", "Tok9")),
        ("slack_std", _join("https://hooks.slack.com/services/", "T00001/", "B00002/", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("slack_short", _join("https://hooks.slack.com/services/", "T1/", "B2/", "x9y8"), "x9y8"),
        ("slack_gov", _join("https://hooks.slack-gov.com/services/", "T01/", "B02/", "GovTok", "77"), _join("GovTok", "77")),
        ("slack_noscheme", _join("hooks.slack.com/services/", "T11/", "B22/", "NoScheme", "Tok"), _join("NoScheme", "Tok")),
        ("teams", _join("https://contoso.webhook.office.com/webhookb2/", "aaa-bbb/", "IncomingWebhook/", "TeamsTok", "99"), _join("TeamsTok", "99")),
        ("telegram", _join("https://api.telegram.org/bot", "12345678", ":AA", "BbCcDd", "EeFfGg", "HhIiJj", "KkLlMm", "NnOo"), _join("BbCcDd", "EeFfGg", "HhIiJj", "KkLlMm", "NnOo")),
        # OVH env/JSON/escaped-JSON/headers/CLI.
        ("ovh_env_ck", _join("OVH_CON", "SUMER_KEY", "=", "ovhCK_", "SYNTH_999"), _join("ovhCK_", "SYNTH_999")),
        ("ovh_env_as", _join("OVH_APP", "LICATION_SECRET", "=", "ovhAS_", "SYNTH_888"), _join("ovhAS_", "SYNTH_888")),
        ("ovh_env_ak", _join("OVH_APP", "LICATION_KEY", "=", "ovhAK_", "SYNTH_777"), _join("ovhAK_", "SYNTH_777")),
        ("ovh_json_ck", _join('{"', "consumer", "Key", '": "', "ovhJson", "CK_666", '"}'), _join("ovhJson", "CK_666")),
        ("ovh_esc_json_ck", _join('{\\"', "consumer", "Key", '\\":\\"', "ovhEsc", "CK_555", '\\"}'), _join("ovhEsc", "CK_555")),
        ("ovh_json_as", _join('{"', "application", "Secret", '": "', "ovhJson", "AS_444", '"}'), _join("ovhJson", "AS_444")),
        ("ovh_hdr", _join("X-Ovh-", "Consumer", ": ", "ovhHdr", "CK_333"), _join("ovhHdr", "CK_333")),
        ("ovh_hdr_sig", _join("X-Ovh-", "Signature", ": ", "$1$dead", "beefSIG222"), _join("dead", "beefSIG222")),
        ("ovh_cli", _join("tool --", "consumer", "-key ", "ovhCli", "CK_111"), _join("ovhCli", "CK_111")),
        # Extra smuggling cases.
        ("red_smug_tok_sp_1", _join("https://", "[REDACTED]", " ", "SMUG_TOK_SP_1", "@example.com/p"), "SMUG_TOK_SP_1"),
        ("red_smug_tok_sp_2", _join("https://", "[REDACTED]:[REDACTED]", " ", "SMUG_TOK_SP_2", "@example.com/p"), "SMUG_TOK_SP_2"),
        ("red_smug_tok_sp_3", _join("https://user:", "[REDACTED]", " ", "SMUG_TOK_SP_3", "@example.com/p"), "SMUG_TOK_SP_3"),
        ("red_smug_tok_sp_4", _join("Bearer ", "[REDACTED]", "SMUG_TOK_SP_4"), "SMUG_TOK_SP_4"),
        ("red_smug_slash_1", _join("https://", "[REDACTED]/", "SMUG_SLASH_1", "@example.com/p"), "SMUG_SLASH_1"),
        ("red_smug_slash_2", _join("https://user:", "[REDACTED]/", "SMUG_SLASH_2", "@example.com/p"), "SMUG_SLASH_2"),
        ("red_smug_slash_3", _join("https://", "[REDACTED]:a/", "SMUG_SLASH_3", "@example.com/p"), "SMUG_SLASH_3"),
        ("eq_dbl_slash_red_red_sp_1", _join("url=//", "[REDACTED]:[REDACTED]", " ", "EQ_DBL_SEC_1", "@host.example/p"), "EQ_DBL_SEC_1"),
        ("eq_dbl_slash_red_red_sp_2", _join("url=//", "[REDACTED] [REDACTED]", " ", "EQ_DBL_SEC_2", "@host.example/p"), "EQ_DBL_SEC_2"),
        ("eq_dbl_slash_red_red_sp_3", _join("url=//", "[REDACTED]:[REDACTED]", " ", "EQ_DBL_SEC_3"), "EQ_DBL_SEC_3"),
        ("eq_dbl_slash_red_red_sp_4", _join("url=//", "[REDACTED] [REDACTED]", " ", "EQ_DBL_SEC_4"), "EQ_DBL_SEC_4"),
        ("slash_only_pw_bare_1", _join("https://user:/", "SLASH_PW_1", "@example.com/p"), "SLASH_PW_1"),
        ("slash_only_pw_bare_2", _join("https://:/", "SLASH_PW_2", "@example.com/p"), "SLASH_PW_2"),
        ("slash_only_pw_bare_3", _join("https:///", "SLASH_PW_3", "@example.com/p"), "SLASH_PW_3"),
        ("slash_only_pw_bare_4", _join("https://bare/", "SLASH_PW_4", "@example.com/p"), "SLASH_PW_4"),
        ("red_at_bare_tok_1", _join("https://", "[REDACTED]", "@", "RED_AT_TOK_1", "@example.com/p"), "RED_AT_TOK_1"),
        ("red_at_bare_tok_2", _join("https://", "[REDACTED]:[REDACTED]", "@", "RED_AT_TOK_2", "@example.com/p"), "RED_AT_TOK_2"),
        ("red_at_bare_tok_3", _join("://", "[REDACTED]", "@", "RED_AT_TOK_3", "@example.com/p"), "RED_AT_TOK_3"),
        ("red_at_bare_tok_4", _join("https://", "[REDACTED]", "@bare/", "RED_AT_TOK_4", "@example.com/p"), "RED_AT_TOK_4"),
        # 7 trail_cli cases.
        ("cli_token", _join("tool --", "token", " ", "CLI_TOK_1"), "CLI_TOK_1"),
        ("cli_token_eq", _join("tool --", "token", "=", "CLI_TOK_2"), "CLI_TOK_2"),
        ("cli_password", _join("tool --", "password", " ", '"CLI PASS 3"'), "CLI PASS 3"),
        ("cli_api_key", _join("tool --", "api-key", " ", "CLI_KEY_4"), "CLI_KEY_4"),
        ("cli_secret_argv", _join("['tool', '--", "secret", "', '", "CLI_SEC_5", "']"), "CLI_SEC_5"),
        ("cli_curl_u", _join("curl -u ", "alice:CLI_PASS_6", " https://example.com"), "CLI_PASS_6"),
        ("cli_client_secret", _join("tool --", "client-secret", " ", "CLI_CS_7", " --dry-run"), "CLI_CS_7"),
    ]
    for name, raw, forbidden in redaction_cases:
        out = san(raw)
        assert forbidden not in out, f"{name}: leaked {forbidden!r} in {out!r}"
        assert san(out) == out, f"{name}: not idempotent: {out!r} -> {san(out)!r}"

    # 25 ANSI / control / invisible / bidi / ISO-2022 / lone-surrogate cases.
    ansi_cases = [
        ("sgr_color", "\x1b[31merr\x1b[0m", "\x1b"),
        ("sgr_truecolor", "\x1b[38;2;255;0;128mhi\x1b[0m", "\x1b"),
        ("cursor_move", "\x1b[2J\x1b[Hok", "\x1b"),
        ("dec_private", "\x1b[?25lhide\x1b[?25h", "\x1b"),
        ("bracket_paste", "\x1b[200~x\x1b[201~", "\x1b"),
        ("c1_csi", "\x9b31mred\x9b0m", "\x9b"),
        ("osc_bel", "\x1b]0;spoof\x07ok", "spoof"),
        ("osc_st", "\x1b]0;spoof\x1b\\ok", "spoof"),
        ("osc_8", "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\", "evil.example"),
        ("c1_osc", "\x9d0;spoof\x9cok", "spoof"),
        ("dcs", "\x1bP+q436f\x1b\\ok", "436f"),
        ("sos", "\x1bXhidden\x1b\\ok", "hidden"),
        ("pm", "\x1b^priv\x1b\\ok", "priv"),
        ("apc", "\x1b_Gf=32;AAA\x1b\\ok", "Gf=32"),
        ("iso2022_jp", "\x1b$B$3$s\x1b(Bok", "\x1b"),
        ("iso2022_utf8", "\x1b%Gok\x1b%@", "\x1b"),
        ("iso2022_sosi", "a\x0eb\x0fc", "\x0e"),
        ("zwsp", "a\u200bb", "\u200b"),
        ("zwj", "a\u200db", "\u200d"),
        ("bidi_alm", "a\u061cb", "\u061c"),
        ("bidi_rlo", "a\u202eb", "\u202e"),
        ("bidi_isolate", "a\u2066b\u2069", "\u2066"),
        ("bom_tag", "\ufeffa\U000e0041b", "\ufeff"),
        ("lone_surrogate", "a\ud800b\udfffc", "\ud800"),
        ("c0_c1_ls", "a\x00b\x07c\x08d\x7fe\x85f\u2028g\u2029h", "\x85"),
    ]
    assert len(ansi_cases) == 25
    for name, raw, forbidden in ansi_cases:
        out = san(raw)
        assert forbidden not in out, f"{name}: {forbidden!r} survived in {out!r}"
        assert san(out) == out, f"{name}: not idempotent"

    # ZWSP / ANSI smuggling inside a token must still be redacted.
    smuggled = _join("tok ", "gh", "\u200b", "p_", "\x1b[31m", "AbCdEfGhIjKlMnOpQrSt123456")
    assert "AbCdEfGhIjKlMnOpQrSt123456" not in san(smuggled)

    # 9 preservation cases.
    pres_cases = [
        ("prose_bearer", "Use a Bearer token in the Authorization header"),
        ("prose_tok", "token expired, please re-authenticate"),
        ("token_ttl", "token_ttl=3600"),
        ("git_push_u", "git push -u origin main"),
        ("clean_url", "https://example.com/api/v1/status?page=2&limit=10"),
        ("email_path", "https://example.com/users/alice@example.com"),
        ("url_then_email", "See https://example.com or email alice@example.com"),
        ("token_file_flag", "tool --token-file /tmp/tok.txt --dry-run"),
        ("verdict", "VERDICT: operator-script-template: ok (mode=dry-run, sha8=deadbeef)"),
    ]
    assert len(pres_cases) == 9
    for name, expected in pres_cases:
        assert san(expected) == expected, f"{name}: altered unexpectedly"
        assert san(san(expected)) == expected

    # DER PKCS#8 boundary: length 79 stays unredacted, length 80 is redacted.
    assert san(_join("MII", "Q" * 76)) == _join("MII", "Q" * 76)
    assert san(_join("MII", "Q" * 77)) == "[REDACTED]"

    # max_len truncation, bytes input, and non-str coercion.
    assert san(b"ok\x1b[0m", max_len=None) == "ok"
    assert san("abcdefghij", max_len=6) == "abc..."
    assert san(42) == "42"


def test_sanitize_diagnostic_linear_scaling_and_latency():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic
    unit = "ok step=1 mode=dry-run status=200 sha8=deadbeef https://example.com/a/b\n"

    def median_time(size: int) -> float:
        payload = (unit * ((size // len(unit)) + 1))[:size]
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    t25 = median_time(25_000)
    t100 = median_time(100_000)
    assert t100 < 0.30, f"100k median too slow: {t100:.4f}s"
    ratio = t100 / max(t25, 1e-6)
    assert 1.5 <= ratio <= 8.0, f"non-linear 4x scaling ratio: {ratio:.2f}x (25k={t25:.4f}s, 100k={t100:.4f}s)"


def test_sanitize_diagnostic_wave2_regressions_and_cli_scaling():
    import statistics
    import time

    mod = _load_template()
    san = mod.sanitize_diagnostic

    wave2_leaks = [
        # PPK escaped MAC boundary and Private-Hash field redaction.
        (
            "putty_ppk_esc_pub_priv_mac_nonhex",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "1\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "1\\nPrivate-MAC: ",
                "deadbeef", "SEC99\\nX-Ok: 1",
            ),
            _join("deadbeef", "SEC99"),
        ),
        (
            "putty_ppk_esc_pub_priv_mac_esctab",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "2\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "2\\nPrivate-MAC:\\t",
                "deadbeef", "01234567", "89abcdef\\n",
            ),
            _join("deadbeef", "01234567", "89abcdef"),
        ),
        (
            "putty_ppk_esc_pub_priv_mac_spcolon",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "3\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "3\\nPrivate-MAC : ",
                "deadbeef", "01234567\\nX-Ok: 1",
            ),
            _join("deadbeef", "01234567"),
        ),
        (
            "putty_ppk_esc_pub_priv_mac_quote_cmt",
            _join(
                "PuTTY-User-Key-File-",
                '3: ssh-ed25519\\nComment: "k"\\nPublic-Lines: 1\\n',
                "AAAAPUB", "4\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "4\\nPrivate-MAC: ",
                "01234567", "89abcdef\\n",
            ),
            _join("AAAAPRIV", "4"),
        ),
        (
            "putty_ppk_esc_hdrless_mac_nonhex",
            _join("Private-Lines: 1\\n", "AAAAPRIV", "5\\nPrivate-MAC: ", "deadbeef", "SEC99\\n"),
            _join("SEC", "99"),
        ),
        (
            "putty_ppk_esc_after_mac_priv_hash",
            _join(
                "PuTTY-User-Key-File-",
                "3: ssh-ed25519\\nPublic-Lines: 1\\n",
                "AAAAPUB", "6\\nPrivate-Lines: 1\\n",
                "AAAAPRIV", "6\\nPrivate-MAC: ",
                "deadbeef", "01234567\\nPrivate-Hash: ",
                "cafebabe", "12345678\\n",
            ),
            _join("cafebabe", "12345678"),
        ),
        ("ppk_hash_only_hex", _join("Private-", "Hash: ", "deadbeef", "01234567", "89abcdef"), _join("deadbeef", "01234567", "89abcdef")),
        ("ppk_hash_only_nonhex", _join("Private-", "Hash: ", "synth", "HASHval999"), _join("synth", "HASHval999")),
        ("ppk_hash_only_quoted", _join("Private-", 'Hash: "', "synth", 'HASHval999"'), _join("synth", "HASHval999")),
        # 14 extra leak families.
        ("red_smug_tok_sp_no_at", _join("https://", "[REDACTED] ", "SMUG_", "SP_A"), _join("SMUG_", "SP_A")),
        ("red_smug_tok_sp_mid", _join("https://", "tok [REDACTED] ", "SMUG_", "SP_B@example.com/p"), _join("SMUG_", "SP_B")),
        ("red_smug_tok_sp_user", _join("https://", "user:[REDACTED] ", "SMUG_", "SP_C"), _join("SMUG_", "SP_C")),
        ("red_smug_tok_sp_host", _join("https://", "example.com [REDACTED] ", "SMUG_", "SP_D@evil.com/p"), _join("SMUG_", "SP_D")),
        ("red_smug_tok_sp_bearer_colon", _join("Bearer ", "[REDACTED]:", "SMUG_", "SP_E"), _join("SMUG_", "SP_E")),
        ("red_smug_at_slash_host", _join("https://", "[REDACTED]@example.com/", "SMUG_", "AS_1@evil.com"), _join("SMUG_", "AS_1")),
        ("red_smug_at_slash_empty", _join("https://", "[REDACTED]@/", "SMUG_", "AS_2"), _join("SMUG_", "AS_2")),
        ("red_smug_at_slash_pct", _join("https%3A%2F%2F", "[REDACTED]%40example.com%2F", "SMUG_", "AS_3%40evil.com"), _join("SMUG_", "AS_3")),
        ("dbl_slash_eq_red_sp_one", _join("url=//", "[REDACTED] ", "DBL_", "SP_1"), _join("DBL_", "SP_1")),
        ("dbl_slash_eq_red_sp_two", _join("url=//", "[REDACTED] [REDACTED] ", "DBL_", "SP_2A ", "DBL_", "SP_2B"), _join("DBL_", "SP_2B")),
        ("dbl_slash_eq_red_sp_pct", _join("url=//", "[REDACTED]%20", "DBL_", "SP_3"), _join("DBL_", "SP_3")),
        ("dbl_slash_eq_red_sp_colon", _join("url=//", "[REDACTED]:", "DBL_", "SP_4"), _join("DBL_", "SP_4")),
        ("slash_only_pw_bare_raw", _join("bare/", "SL_", "PW_1@example.com/p"), _join("SL_", "PW_1")),
        ("slash_only_pw_bare_root", _join("/", "SL_", "PW_2@example.com/p"), _join("SL_", "PW_2")),
        ("slash_only_pw_bare_empty_port", _join("https://user:/", "SL_", "PW_3"), _join("SL_", "PW_3")),
        ("slash_only_pw_bare_colon1_host", _join("https://example.com:/", "SL_", "C1_1@evil.com/p"), _join("SL_", "C1_1")),
        ("slash_only_pw_bare_colon1_raw", _join("user:/", "SL_", "C1_2@example.com/p"), _join("SL_", "C1_2")),
        ("slash_only_pw_bare_colon2_host", _join("https://example.com:443/", "SL_", "C2_1@evil.com/p"), _join("SL_", "C2_1")),
        ("slash_only_pw_bare_colon2_ipv6", _join("https://[::1]:80/", "SL_", "C2_2@evil.com/p"), _join("SL_", "C2_2")),
        ("slash_only_pw_bare_colon2_raw", _join("a:b:c/", "SL_", "C2_3@example.com/p"), _join("SL_", "C2_3")),
        ("red_at_bare_tok_dbl", _join("//", "[REDACTED]@", "RAB_", "1@example.com"), _join("RAB_", "1")),
        ("red_at_bare_tok_host", _join("https://", "[REDACTED]@a.b/", "RAB_", "2@example.com"), _join("RAB_", "2")),
        ("red_at_bare_tok_raw", _join("[REDACTED]@", "RAB_", "3@example.com"), _join("RAB_", "3")),
        ("red_at_bare_tok_sp", _join("https://", "[REDACTED]@bare ", "RAB_", "4@example.com"), _join("RAB_", "4")),
        ("cli_bearer_dbl_slash_red_red_colon", _join("tool --bearer //", "[REDACTED]:[REDACTED] ", "CB_", "RR_1"), _join("CB_", "RR_1")),
        ("cli_bearer_dbl_slash_red_red_sp", _join("tool --bearer //", "[REDACTED] [REDACTED] ", "CB_", "RR_2"), _join("CB_", "RR_2")),
        ("cli_bearer_dbl_slash_red_red_bare", _join("Bearer //", "[REDACTED]:[REDACTED] ", "CB_", "RR_3"), _join("CB_", "RR_3")),
        ("at_slash_bare_uri_host", _join("https://", "example.com/", "ASB_", "U1@evil.com"), _join("ASB_", "U1")),
        ("at_slash_bare_uri_local", _join("https://", "localhost/", "ASB_", "U2@evil.com"), _join("ASB_", "U2")),
        ("at_slash_bare_pct_uri_host", _join("https%3A%2F%2F", "example.com%2F", "ASB_", "P1%40evil.com"), _join("ASB_", "P1")),
        ("at_slash_bare_raw_bare", _join("bare/", "ASB_", "R1@example.com"), _join("ASB_", "R1")),
        ("at_slash_bare_raw_eq", _join("url=bare/", "ASB_", "R2@example.com"), _join("ASB_", "R2")),
        ("query_sig_plain", _join("https://example.com/p?", "sig=", "QSIG_", "VAL1&a=1"), _join("QSIG_", "VAL1")),
        ("query_sig_amz", _join("https://example.com/p?", "X-Amz-Signature=", "QSIG_", "VAL2&a=1"), _join("QSIG_", "VAL2")),
        ("query_sig_goog", _join("https://example.com/p?", "X-Goog-Signature=", "QSIG_", "VAL3"), _join("QSIG_", "VAL3")),
        ("query_sig_hmac", _join("https://example.com/p?", "hmac=", "QSIG_", "VAL4"), _join("QSIG_", "VAL4")),
        ("query_sig_sas", _join("https://example.com/p?", "sas=", "QSIG_", "VAL5"), _join("QSIG_", "VAL5")),
        ("query_sig_pct", _join("https://example.com/p?", "sig%3D", "QSIG_", "VAL6%26a%3D1"), _join("QSIG_", "VAL6")),
        ("cli_u_attached_plain", _join("cu", "rl -u", "alice", ":", "CLI_UA_", "1 https://example.com"), _join("CLI_UA_", "1")),
        ("cli_u_attached_sgl", _join("cu", "rl -u'", "alice", ":", "CLI_UA_", "2' https://example.com"), _join("CLI_UA_", "2")),
        ("cli_u_attached_dbl", _join("cu", 'rl -u"', "alice", ":", "CLI_UA_", '3" https://example.com'), _join("CLI_UA_", "3")),
        ("cli_u_attached_nocolon_user", _join("cu", "rl -u", ":", "CLI_UA_", "4 https://example.com"), _join("CLI_UA_", "4")),
        ("prose_auth_pw_plain", _join("authenticated with pass", "word ", "PROSE_PW_", "1"), _join("PROSE_PW_", "1")),
        ("prose_auth_pw_is", _join("auth pass", "word is ", "PROSE_PW_", "2"), _join("PROSE_PW_", "2")),
        ("prose_auth_pw_colon_is", _join("pass", "word: is ", "PROSE_PW_", "3"), _join("PROSE_PW_", "3")),
        ("prose_auth_pw_eq", _join("auth with p", "w=", "PROSE_PW_", "4"), _join("PROSE_PW_", "4")),
        ("prose_auth_pw_auth_colon", _join("au", "th: user/", "PROSE_PW_", "5"), _join("PROSE_PW_", "5")),
        ("prose_auth_pw_nospace_colon", _join("au", "th:", "PROSE_PW_", "6"), _join("PROSE_PW_", "6")),
    ]
    for name, raw, forbidden in wave2_leaks:
        out = san(raw)
        assert forbidden not in out, f"{name}: leaked {forbidden!r} in {out!r}"
        assert san(out) == out, f"{name}: not idempotent: {out!r} -> {san(out)!r}"

    # PPK block keeps trailing non-secret header after escaped newline.
    ppk_tail = _join(
        "PuTTY-User-Key-File-",
        "3: ssh-ed25519\\nPublic-Lines: 1\\n",
        "AAAAPUB", "T\\nPrivate-Lines: 1\\n",
        "AAAAPRIV", "T\\nPrivate-MAC: ",
        "deadbeef", "01234567\\nX-Ok: 1",
    )
    assert san(ppk_tail) == "[REDACTED]\\nX-Ok: 1"
    assert san(san(ppk_tail)) == "[REDACTED]\\nX-Ok: 1"

    # CRLF header boundary idempotency and preservation of ' X-Ok: 1'.
    crlf_cases = [
        (_join("Author", "ization: Bearer ", "CRLF_", "S1\r\nX-Ok: 1"), "Authorization: [REDACTED] X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S2\rX-Ok: 1"), "Authorization: [REDACTED] X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S3\\r\\nX-Ok: 1"), "Authorization: [REDACTED]\\r\\nX-Ok: 1"),
        (_join("Coo", "kie: sid=", "CRLF_", "S4\r\nX-Ok: 1"), "Cookie: [REDACTED] X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S5\r\n X-Ok: 1"), "Authorization: [REDACTED]  X-Ok: 1"),
        (_join("Author", "ization: Bearer ", "CRLF_", "S6\\r\\nX-Api-Key: ", "CRLF_", "S7\\r\\nX-Ok: 1"), "Authorization: [REDACTED]\\r\\nX-Api-Key: [REDACTED]\\r\\nX-Ok: 1"),
    ]
    for raw, expected in crlf_cases:
        out = san(raw)
        assert out == expected, f"crlf mismatch: {raw!r} -> {out!r} != {expected!r}"
        assert san(out) == out, f"crlf non-idempotent: {out!r} -> {san(out)!r}"

    # CLI trailing punctuation preservation (',', ';', '.', ')') and idempotency.
    tc_cases = [
        (_join("tool --", "token ", "TC_", "1, done"), "tool --token [REDACTED], done"),
        (_join("tool --", "token ", "TC_", "2; echo ok"), "tool --token [REDACTED]; echo ok"),
        (_join("tool --", "token ", "TC_", "3."), "tool --token [REDACTED]."),
        (_join("(tool --", "token ", "TC_", "4)"), "(tool --token [REDACTED])"),
        (_join("cu", "rl -u ", "alice", ":", "TC_", "5, done"), "curl -u [REDACTED], done"),
        (_join("cu", "rl -u ", "alice", ":", "TC_", "6; echo ok"), "curl -u [REDACTED]; echo ok"),
        (_join("cu", "rl -u ", "alice", ":", "TC_", "7."), "curl -u [REDACTED]."),
        (_join("(cu", "rl -u ", "alice", ":", "TC_", "8)"), "(curl -u [REDACTED])"),
        (_join("sshpass -p ", "TC_", "9, echo"), "sshpass -p [REDACTED], echo"),
        (_join("mysql -p", "TC_", "10."), "mysql -p[REDACTED]."),
        (_join("(redis-cli -a ", "TC_", "11)"), "(redis-cli -a [REDACTED])"),
        (_join("openssl req -passin pass:", "TC_", "12;"), "openssl req -passin pass:[REDACTED];"),
        (_join("Bearer ", "TC_", "13."), "Bearer [REDACTED]."),
    ]
    for raw, expected in tc_cases:
        out = san(raw)
        assert out == expected, f"tc mismatch: {raw!r} -> {out!r} != {expected!r}"
        assert san(out) == out, f"tc non-idempotent: {out!r} -> {san(out)!r}"

    # 26th ANSI case (unterminated OSC) and extra preservation checks.
    osc_out = san("\x1b]0;spoof_unterm")
    assert "spoof_unterm" not in osc_out and san(osc_out) == osc_out
    for clean in (
        "password is missing",
        "password: is empty",
        "auth: failed",
        "curl -unix:///var/run/docker.sock",
        "curl -url:https://example.com",
        "tool -u https://example.com",
        "@babel/core@7.24.0",
        "git@github.com:org/repo.git",
        "https://[REDACTED]@db/api",
        "https://[REDACTED]:8080/api",
    ):
        assert san(clean) == clean, f"clean altered: {clean!r} -> {san(clean)!r}"

    # Linear timing check on adversarial cli_u_100k and space-padded header inputs.
    def med(payload: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    for lbl, builder in (
        ("cli_u_spaces", lambda s: ("-u " * (s // 3)) + ":x"),
        ("cli_u_attached", lambda s: "-u" + ("a" * s) + ":x"),
        ("auth_hdr_red_sp", lambda s: "Authorization: [REDACTED]" + (" " * s) + "X-Ok: 1"),
    ):
        t25 = med(builder(25_000))
        t100 = med(builder(100_000))
        ratio = t100 / max(t25, 1e-6)
        assert ratio <= 8.0, f"{lbl} non-linear 4x ratio: {ratio:.2f}x (25k={t25:.4f}s, 100k={t100:.4f}s)"
        assert t100 < 0.60, f"{lbl} 100k too slow: {t100:.4f}s"


def test_read_bounded_and_validate_path_hardening(tmp_path: Path, monkeypatch):
    import os

    mod = _load_template()
    root = tmp_path / "root"
    root.mkdir()
    priv = root / "priv.txt"
    priv.write_text("hello", encoding="utf-8")
    priv.chmod(0o600)
    assert mod.read_bounded_text(priv, require_private=True, allowed_root=root) == "hello"

    # Symlink target rejected (O_NOFOLLOW).
    link = root / "link.txt"
    link.symlink_to(priv)
    with pytest.raises(mod.StepError) as exc_sym:
        mod.read_bounded_bytes(link)
    assert exc_sym.value.code == mod.EXIT_PREFLIGHT

    # FIFO rejected without blocking (O_NONBLOCK + S_ISREG).
    fifo = root / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(mod.StepError) as exc_fifo:
        mod.read_bounded_bytes(fifo)
    assert exc_fifo.value.code == mod.EXIT_PREFLIGHT

    # Directory, oversized file, non-private mode, and bad UTF-8 rejected.
    with pytest.raises(mod.StepError):
        mod.read_bounded_bytes(root)
    with pytest.raises(mod.StepError):
        mod.read_bounded_bytes(priv, max_bytes=3)
    world = root / "world.txt"
    world.write_text("x", encoding="utf-8")
    world.chmod(0o644)
    with pytest.raises(mod.StepError):
        mod.read_bounded_bytes(world, require_private=True)
    bad_utf8 = root / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(mod.StepError) as exc_utf8:
        mod.read_bounded_text(bad_utf8)
    assert exc_utf8.value.__cause__ is None
    assert exc_utf8.value.__context__ is None

    # Path / HOME / tilde validation.
    for bad_path in ("", "-flag", "a\x00b", "a\u202eb", "a\ud800b", "~otheruser/.ssh"):
        with pytest.raises(mod.StepError) as exc_p:
            mod.validate_path(bad_path)
        assert exc_p.value.code == mod.EXIT_USAGE
    with pytest.raises(mod.StepError):
        mod.validate_path(root / ".." / "escape", reject_dotdot=True)
    with pytest.raises(mod.StepError):
        mod.validate_path(tmp_path / "outside.txt", allowed_root=root)

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(mod.os, "environ", {"HOME": str(fake_home)})
    assert mod.validate_path("~/sub/file.txt") == fake_home / "sub" / "file.txt"
    monkeypatch.setattr(mod.os, "environ", {"HOME": "relative/home"})
    with pytest.raises(mod.StepError) as exc_home:
        mod.validate_path("~/sub/file.txt")
    assert exc_home.value.code == mod.EXIT_USAGE


def test_atomic_write_private_extra_guards_and_json_strict(tmp_path: Path):
    mod = _load_template()
    root = tmp_path / "w"
    root.mkdir()
    good = root / "ok.json"
    mod.atomic_write_private(good, '{"a": 1}\n', mode=0o400, allowed_root=root)
    assert stat.S_IMODE(good.stat().st_mode) == 0o400
    assert mod.load_json_private(good, allowed_root=root) == {"a": 1}

    # Bool mode rejected, symlink target and symlink parent rejected.
    with pytest.raises(mod.StepError) as exc_bool:
        mod.atomic_write_private(root / "b.json", "{}", mode=True)
    assert exc_bool.value.code == mod.EXIT_USAGE
    sym_target = root / "sym.json"
    sym_target.symlink_to(good)
    with pytest.raises(mod.StepError) as exc_sym_t:
        mod.atomic_write_private(sym_target, "{}")
    assert exc_sym_t.value.code == mod.EXIT_STORE
    sym_parent = root / "symdir"
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    sym_parent.symlink_to(real_dir)
    with pytest.raises(mod.StepError) as exc_sym_p:
        mod.atomic_write_private(sym_parent / "f.json", "{}")
    assert exc_sym_p.value.code == mod.EXIT_STORE

    # JSON strictness: NaN/Infinity, depth, node count, byte limit, and root shape.
    for bad_json in ("NaN", '{"x": Infinity}', '{"x": -Infinity}', "{" * 40 + "}" * 40, "[1,2,3,4,5,6]"):
        with pytest.raises(mod.StepError) as exc_j:
            mod.parse_json_strict(bad_json, max_depth=8, max_nodes=4)
        assert exc_j.value.code == mod.EXIT_USAGE
        assert exc_j.value.__cause__ is None
        assert exc_j.value.__context__ is None
    list_file = root / "list.json"
    mod.atomic_write_private(list_file, "[1, 2]\n", mode=0o600)
    with pytest.raises(mod.StepError) as exc_type:
        mod.load_json_private(list_file, expected_type=dict)
    assert exc_type.value.code == mod.EXIT_USAGE


def test_toml_shape_bounded_subprocess_notify_sigint_and_ast(tmp_path: Path, monkeypatch):
    import ast
    import math

    mod = _load_template()

    # Malformed TOML shape must fail closed.
    bad_shape_dir = tmp_path / "bad-shape"
    bad_shape_dir.mkdir()
    for idx, content in enumerate(('profiles = "oops"\n', "[profiles]\ndefault = 123\n")):
        d = bad_shape_dir / str(idx)
        d.mkdir()
        exe, _, _ = _make_fake_secretspec(d, stdout_val=content, exit_code=0)
        with pytest.raises(mod.StepError) as exc_shape:
            mod.ss_declared_names("shape check", secretspec_bin=str(exe))
        assert exc_shape.value.code == mod.EXIT_PREFLIGHT

    # Bounded stdout cap kills overly chatty broker without leaking output.
    secret_chunk = "NOISY_SECRET_PART_"
    noisy_exe = tmp_path / "noisy-ss"
    noisy_exe.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.stdout.write({secret_chunk!r} * 5000)\n",
        encoding="utf-8",
    )
    noisy_exe.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_cap:
        mod.ss_get("TEST_CAP_SECRET", "cap test", secretspec_bin=str(noisy_exe), max_bytes=128)
    assert exc_cap.value.code == mod.EXIT_PREFLIGHT
    assert "OutputTooLarge" in str(exc_cap.value)
    assert secret_chunk not in str(exc_cap.value)

    # Timeout and reason validation.
    for bad_timeout in (True, 0, -1, math.inf, math.nan, 9999):
        with pytest.raises(mod.StepError) as exc_to:
            mod.ss_get("TEST_TO", "ok", secretspec_bin=str(noisy_exe), timeout=bad_timeout)
        assert exc_to.value.code == mod.EXIT_USAGE
    for bad_reason in ("", "--flag", "bad\nline", "bad\u202eline"):
        with pytest.raises(mod.StepError) as exc_r:
            mod.ss_get("TEST_REASON", bad_reason, secretspec_bin=str(noisy_exe))
        assert exc_r.value.code == mod.EXIT_USAGE

    # Lone surrogate rejected in ss_set dry-run without uncaught UnicodeEncodeError.
    with pytest.raises(mod.StepError) as exc_surr:
        mod.ss_set("TEST_SURR", "\ud800", "dry surr", dry_run=True)
    assert exc_surr.value.code == mod.EXIT_USAGE

    # notify_agent sanitizes ANSI and secrets before passing argv to paseo.
    paseo_exe, paseo_argv = _make_fake_paseo(tmp_path, exit_code=0)
    dirty_msg = _join("done \x1b[31m", "token=", "SuperSecretNotify99", "\x1b[0m")
    assert mod.notify_agent(VALID_UUID, dirty_msg, paseo_bin=str(paseo_exe)) is True
    sent = json.loads(paseo_argv.read_text(encoding="utf-8"))
    assert "SuperSecretNotify99" not in sent[5]
    assert "\x1b" not in sent[5]

    # KeyboardInterrupt maps to exit code 130.
    def _raise_sigint(_checks):
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "run_preflight", _raise_sigint)
    with pytest.raises(SystemExit) as exc_sig:
        mod.main([])
    assert exc_sig.value.code == 130

    # Template source hygiene: Python 3.10 AST, zero assert, zero suppression comments.
    src = TEMPLATE.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TEMPLATE), feature_version=(3, 10))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    assert _join("type: ", "ignore") not in src
    assert _join("no", "sec") not in src
    assert _join("# ", "noqa") not in src
