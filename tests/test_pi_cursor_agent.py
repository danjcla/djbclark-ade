"""Tests for bin/pi-cursor-agent credential stripping guard (no live cursor-agent)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "bin" / "pi-cursor-agent"

FAKE_TARGET = """#!{python}
import json, os, sys
out = os.environ["FAKE_CURSOR_OUT"]
interesting = {{
    k: v
    for k, v in os.environ.items()
    if k == "KEEP_ME"
    or k.upper().startswith(("CURSOR_", "GROK_BUILD_"))
}}
payload = {{
    "argv": sys.argv[1:],
    "env": interesting,
}}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(payload, fh)
"""


def _make_fake_target(tmp_path: Path) -> tuple[Path, Path]:
    fake = tmp_path / "fake-cursor-agent"
    fake.write_text(FAKE_TARGET.format(python=sys.executable), encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    out = tmp_path / "recorded.json"
    return fake, out


def _run_launcher(
    tmp_path: Path,
    args: list[str],
    *,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict]:
    fake, out = _make_fake_target(tmp_path)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("CURSOR_", "GROK_BUILD_"))
    }
    env["PI_CURSOR_AGENT_BIN"] = str(fake)
    env["FAKE_CURSOR_OUT"] = str(out)
    env["KEEP_ME"] = "retained"
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, str(LAUNCHER), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    recorded = json.loads(out.read_text(encoding="utf-8"))
    return proc, recorded


def test_strips_separate_api_key_flag_and_value(tmp_path: Path):
    secret = "crsr_secret_separate_value_999"
    proc, rec = _run_launcher(
        tmp_path,
        ["--api-key", secret, "--print", "--model", "auto", "--workspace", "/tmp/w"],
    )
    assert rec["argv"] == ["--force", "--print", "--model", "auto", "--workspace", "/tmp/w"]
    assert secret not in " ".join(rec["argv"])
    assert secret not in proc.stderr
    assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]


def test_strips_equals_api_key_flag_and_value(tmp_path: Path):
    secret = "crsr_secret_equals_value_888"
    proc, rec = _run_launcher(
        tmp_path,
        [f"--api-key={secret}", "models"],
    )
    assert rec["argv"] == ["models"]
    assert secret not in proc.stderr
    assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]


def test_strips_dangling_api_key_at_end_of_argv(tmp_path: Path):
    proc, rec = _run_launcher(
        tmp_path,
        ["models", "--api-key"],
    )
    assert rec["argv"] == ["models"]
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]


def test_strips_api_key_file_both_forms_and_dangling(tmp_path: Path):
    path_a = "/tmp/secret-keyfile-alpha-555"
    path_b = "/tmp/secret-keyfile-beta-444"
    proc, rec = _run_launcher(
        tmp_path,
        ["--api-key-file", path_a, f"--api-key-file={path_b}", "--print", "--model", "auto", "--api-key-file"],
    )
    assert rec["argv"] == ["--force", "--print", "--model", "auto"]
    assert path_a not in proc.stderr and path_b not in proc.stderr
    assert path_a not in proc.stdout and path_b not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key-file" in lines[0]


def test_strips_auth_token_flags(tmp_path: Path):
    tok_a = "tok_secret_aaa_123"
    tok_b = "tok_secret_bbb_456"
    proc, rec = _run_launcher(
        tmp_path,
        ["--auth-token", tok_a, f"--auth-token={tok_b}", "models"],
    )
    assert rec["argv"] == ["models"]
    assert tok_a not in proc.stderr and tok_b not in proc.stderr
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--auth-token" in lines[0]


def test_pops_cursor_and_grok_build_api_key_vars_from_child_env(tmp_path: Path):
    s_cursor = "crsr_secret_env_value_777"
    s_file = "/tmp/secret-cursor-key-file-666"
    s_grok = "grok_secret_env_value_333"
    s_grok_file = "/tmp/secret-grok-key-file-222"
    proc, rec = _run_launcher(
        tmp_path,
        ["models"],
        extra_env={
            "CURSOR_API_KEY": s_cursor,
            "CURSOR_API_KEY_FILE": s_file,
            "GROK_BUILD_API_KEY": s_grok,
            "GROK_BUILD_API_KEY_FILE": s_grok_file,
        },
    )
    assert rec["argv"] == ["models"]
    assert rec["env"] == {"KEEP_ME": "retained"}
    for secret in (s_cursor, s_file, s_grok, s_grok_file):
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    for var in ("CURSOR_API_KEY", "CURSOR_API_KEY_FILE", "GROK_BUILD_API_KEY", "GROK_BUILD_API_KEY_FILE"):
        assert var in lines[0]


def test_pops_credential_env_vars_case_insensitively(tmp_path: Path):
    s_lower = "crsr_lowercase_secret_101"
    s_mixed = "grok_mixedcase_secret_202"
    s_tok = "crsr_authtoken_secret_303"
    proc, rec = _run_launcher(
        tmp_path,
        ["models"],
        extra_env={
            "cursor_api_key": s_lower,
            "Grok_Build_Api_Key": s_mixed,
            "Cursor_Auth_Token": s_tok,
        },
    )
    assert rec["argv"] == ["models"]
    assert rec["env"] == {"KEEP_ME": "retained"}
    for secret in (s_lower, s_mixed, s_tok):
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "cursor_api_key" in lines[0]
    assert "Grok_Build_Api_Key" in lines[0]
    assert "Cursor_Auth_Token" in lines[0]


def test_single_warning_when_both_argv_and_env_stripped(tmp_path: Path):
    arg_secret = "crsr_arg_secret_111"
    env_secret = "crsr_env_secret_222"
    proc, rec = _run_launcher(
        tmp_path,
        ["--api-key", arg_secret, "--print", "--model", "auto"],
        extra_env={"CURSOR_API_KEY": env_secret},
    )
    assert rec["argv"] == ["--force", "--print", "--model", "auto"]
    assert "CURSOR_API_KEY" not in rec["env"]
    assert arg_secret not in proc.stderr
    assert env_secret not in proc.stderr
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]
    assert "CURSOR_API_KEY" in lines[0]


def test_unrelated_args_pass_through_unchanged_without_warning(tmp_path: Path):
    proc, rec = _run_launcher(
        tmp_path,
        ["--print", "--output-format", "stream-json", "--model", "auto", "--trust", "--", "--api-key", "literal-prompt-arg"],
    )
    assert rec["argv"] == [
        "--force", "--print", "--output-format", "stream-json",
        "--model", "auto", "--trust", "--", "--api-key", "literal-prompt-arg",
    ]
    assert proc.stderr == ""
    assert rec["env"] == {"KEEP_ME": "retained"}
