"""Tests for bin/pi-cursor-agent API-key stripping guard (no live cursor-agent)."""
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
payload = {{
    "argv": sys.argv[1:],
    "env": {{
        k: os.environ.get(k)
        for k in ("CURSOR_API_KEY", "CURSOR_API_KEY_FILE", "KEEP_ME")
        if k in os.environ
    }},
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
    env = dict(os.environ)
    env.pop("CURSOR_API_KEY", None)
    env.pop("CURSOR_API_KEY_FILE", None)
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


def test_pops_cursor_api_key_and_file_from_child_env(tmp_path: Path):
    secret = "crsr_secret_env_value_777"
    key_file = "/tmp/secret-cursor-key-file-666"
    proc, rec = _run_launcher(
        tmp_path,
        ["models"],
        extra_env={"CURSOR_API_KEY": secret, "CURSOR_API_KEY_FILE": key_file},
    )
    assert rec["argv"] == ["models"]
    assert "CURSOR_API_KEY" not in rec["env"]
    assert "CURSOR_API_KEY_FILE" not in rec["env"]
    assert rec["env"]["KEEP_ME"] == "retained"
    assert secret not in proc.stderr
    assert key_file not in proc.stderr
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "CURSOR_API_KEY" in lines[0]
    assert "CURSOR_API_KEY_FILE" in lines[0]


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
    assert rec["env"]["KEEP_ME"] == "retained"
