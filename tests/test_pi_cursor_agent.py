"""Tests for bin/pi-cursor-agent credential stripping guard (no live cursor-agent)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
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


def _load_launcher_module():
    loader = importlib.machinery.SourceFileLoader("pi_cursor_agent_mod", str(LAUNCHER))
    spec = importlib.util.spec_from_loader("pi_cursor_agent_mod", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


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
    cfg_dir = tmp_path / "cursor-cfg"
    cfg_dir.mkdir(exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("CURSOR_", "GROK_BUILD_"))
    }
    env["PI_CURSOR_AGENT_BIN"] = str(fake)
    env["FAKE_CURSOR_OUT"] = str(out)
    env["CURSOR_CONFIG_DIR"] = str(cfg_dir)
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


def test_strips_token_command_and_auth_and_worker_token_flags(tmp_path: Path):
    cmd_a = "sh -c 'echo secret_tok_cmd_a'"
    cmd_b = "sh -c 'echo secret_tok_cmd_b'"
    tok_a = "tok_secret_aaa_123"
    tok_b = "tok_secret_bbb_456"
    local_k = "local_secret_ccc_789"
    id_file = "/tmp/secret-id-token-file"
    proc, rec = _run_launcher(
        tmp_path,
        [
            "--token-command", cmd_a,
            f"--token-command={cmd_b}",
            "--auth-token", tok_a,
            f"--auth-token-file={tok_b}",
            "--local-agent-api-key", local_k,
            "--identity-token-file", id_file,
            "models",
            "--token-command",
        ],
    )
    assert rec["argv"] == ["models"]
    for secret in (cmd_a, cmd_b, tok_a, tok_b, local_k, id_file):
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    for flag in ("--token-command", "--auth-token", "--auth-token-file", "--local-agent-api-key", "--identity-token-file"):
        assert flag in lines[0]


def test_pops_all_credential_env_classes_from_child_env(tmp_path: Path):
    secrets = {
        "CURSOR_API_KEY": "crsr_secret_env_value_777",
        "CURSOR_API_KEY_FILE": "/tmp/secret-cursor-key-file-666",
        "CURSOR_TOKEN_COMMAND": "echo secret_token_cmd_901",
        "CURSOR_REFRESH_TOKEN": "crsr_refresh_token_secret_902",
        "CURSOR_IDENTITY_TOKEN": "crsr_identity_token_secret_903",
        "CURSOR_LOCAL_AGENT_API_KEY": "crsr_local_api_key_904",
        "CURSOR_LOCAL_AGENT_API_KEY_HELPER": "/tmp/secret-helper-905",
        "CURSOR_LLM_GATEWAY_API_KEY_HELPER": "/tmp/secret-gw-helper-906",
        "CURSOR_ASKPASS_SECRET": "crsr_askpass_secret_907",
        "GROK_BUILD_API_KEY": "grok_secret_env_value_333",
        "GROK_BUILD_API_KEY_FILE": "/tmp/secret-grok-key-file-222",
        "GROK_BUILD_AUTH_TOKEN": "grok_auth_token_secret_908",
        # Future class-matched vars (not in static set, caught by suffix class rule):
        "CURSOR_OAUTH_BEARER_TOKEN": "crsr_future_token_909",
        "GROK_BUILD_TOKEN_COMMAND": "echo future_grok_cmd_910",
        "CURSOR_CUSTOM_PASSWORD": "crsr_future_password_911",
    }
    preserved = {
        "CURSOR_API_ENDPOINT": "https://api2.cursor.sh",
        "CURSOR_CLI_DPOP_KEY": "software",
        "CURSOR_AGENT_PATH": "/tmp/some-wrapper",
    }
    proc, rec = _run_launcher(
        tmp_path,
        ["models"],
        extra_env={**secrets, **preserved},
    )
    assert rec["argv"] == ["models"]
    for key in secrets:
        assert key not in rec["env"], f"{key} leaked to child env"
    for key, val in preserved.items():
        assert rec["env"].get(key) == val
    assert rec["env"]["KEEP_ME"] == "retained"
    for secret in secrets.values():
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    for var in ("CURSOR_API_KEY", "CURSOR_TOKEN_COMMAND", "CURSOR_REFRESH_TOKEN", "GROK_BUILD_API_KEY", "CURSOR_OAUTH_BEARER_TOKEN"):
        assert var in lines[0]


def test_pops_credential_env_vars_case_insensitively(tmp_path: Path):
    s_lower = "crsr_lowercase_secret_101"
    s_mixed = "grok_mixedcase_secret_202"
    s_tok = "crsr_authtoken_secret_303"
    s_cmd = "echo lower_token_cmd_404"
    s_ref = "crsr_lower_refresh_505"
    proc, rec = _run_launcher(
        tmp_path,
        ["models"],
        extra_env={
            "cursor_api_key": s_lower,
            "Grok_Build_Api_Key": s_mixed,
            "Cursor_Auth_Token": s_tok,
            "cursor_token_command": s_cmd,
            "Cursor_Refresh_Token": s_ref,
        },
    )
    assert rec["argv"] == ["models"]
    assert set(rec["env"].keys()) == {"KEEP_ME", "CURSOR_CONFIG_DIR"}
    for secret in (s_lower, s_mixed, s_tok, s_cmd, s_ref):
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    for name in ("cursor_api_key", "Grok_Build_Api_Key", "Cursor_Auth_Token", "cursor_token_command", "Cursor_Refresh_Token"):
        assert name in lines[0]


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


def test_warns_without_value_when_cli_config_sets_token_command(tmp_path: Path):
    cfg_dir = tmp_path / "cursor-cfg"
    cfg_dir.mkdir(exist_ok=True)
    secret_cmd = "my-secret-token-generator --key=xyz_999"
    (cfg_dir / "cli-config.json").write_text(
        json.dumps({"tokenCommand": secret_cmd}),
        encoding="utf-8",
    )
    proc, rec = _run_launcher(tmp_path, ["models"])
    assert rec["argv"] == ["models"]
    assert secret_cmd not in proc.stderr
    assert secret_cmd not in proc.stdout
    assert "tokenCommand" in proc.stderr
    assert "cli-config.json" in proc.stderr


def test_unrelated_args_pass_through_unchanged_without_warning(tmp_path: Path):
    proc, rec = _run_launcher(
        tmp_path,
        ["--print", "--output-format", "stream-json", "--model", "auto", "--trust", "--", "--api-key", "literal-prompt-arg", "--token-command", "literal"],
    )
    assert rec["argv"] == [
        "--force", "--print", "--output-format", "stream-json",
        "--model", "auto", "--trust", "--", "--api-key", "literal-prompt-arg", "--token-command", "literal",
    ]
    assert proc.stderr == ""
    assert set(rec["env"].keys()) == {"KEEP_ME", "CURSOR_CONFIG_DIR"}


def test_bundle_credential_inventory_coverage_and_drift_detection():
    """Verify full coverage of cursor-agent 2026.12.15-99da7c2 credential inputs,
    preservation of non-credential CURSOR_* env vars, and loud failure when a newer
    bundle introduces an uncovered credential input."""
    mod = _load_launcher_module()
    assert mod.SCANNED_CURSOR_AGENT_VERSION == "2026.12.15-99da7c2"

    # Complete credential inventory scanned from bundle 2026.12.15-99da7c2:
    bundle_2026_12_15_envs = (
        "CURSOR_API_KEY",
        "CURSOR_API_KEY_FILE",
        "CURSOR_AUTH_TOKEN",
        "CURSOR_AUTH_TOKEN_FILE",
        "CURSOR_SERVICE_ACCOUNT_KEY",
        "CURSOR_TOKEN_COMMAND",
        "CURSOR_REFRESH_TOKEN",
        "CURSOR_IDENTITY_TOKEN",
        "CURSOR_LOCAL_AGENT_API_KEY",
        "CURSOR_LOCAL_AGENT_API_KEY_HELPER",
        "CURSOR_LLM_GATEWAY_API_KEY_HELPER",
        "CURSOR_ASKPASS_SECRET",
        "GROK_BUILD_API_KEY",
        "GROK_BUILD_API_KEY_FILE",
        "GROK_BUILD_AUTH_TOKEN",
        "GROK_BUILD_AUTH_TOKEN_FILE",
        "GROK_BUILD_SERVICE_ACCOUNT_KEY",
    )
    bundle_2026_12_15_flags = (
        "--api-key",
        "--api-key-file",
        "--auth-token",
        "--auth-token-file",
        "--token-command",
        "--local-agent-api-key",
        "--identity-token-file",
        "--session-token-file",
    )
    uncovered_envs, uncovered_flags = mod.find_uncovered_credentials(
        bundle_2026_12_15_envs,
        bundle_2026_12_15_flags,
    )
    assert uncovered_envs == []
    assert uncovered_flags == []

    # Non-credential CURSOR_* vars from bundle 2026.12.15-99da7c2 must NOT be stripped.
    non_cred_envs = (
        "CURSOR_AGENT_PATH",
        "CURSOR_CONFIG_DIR",
        "CURSOR_DATA_DIR",
        "CURSOR_API_ENDPOINT",
        "CURSOR_CLI_DPOP_KEY",
        "CURSOR_AUTH_TOKEN_EXPIRES_AT",
        "CURSOR_CLI_TOKEN_LIFETIME",
        "CURSOR_CLI_API_KEY_EXCHANGE_LIMIT",
        "CURSOR_SANDBOX",
        "CURSOR_LOGIN",
    )
    for var in non_cred_envs:
        assert not mod.is_stripped_env_var(var), f"non-credential var {var} was wrongly stripped"

    # Simulated future bundle drift: class-matched env is caught automatically, while
    # a novel non-matching credential env or new CLI flag is reported loudly.
    future_uncovered_envs, future_uncovered_flags = mod.find_uncovered_credentials(
        (*bundle_2026_12_15_envs, "CURSOR_OAUTH_BEARER_TOKEN", "CURSOR_NOVEL_AUTH_BLOB"),
        (*bundle_2026_12_15_flags, "--oauth-bearer-file"),
    )
    assert future_uncovered_envs == ["CURSOR_NOVEL_AUTH_BLOB"]
    assert future_uncovered_flags == ["--oauth-bearer-file"]
