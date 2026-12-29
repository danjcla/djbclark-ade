"""Tests for bin/ade-recipient-lint (runtime recipient literal CI regression check)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]
TOOL = REPO / "bin" / "ade-recipient-lint"
SAMPLE_UUID = "15d8178c-9bce-41ea-a6ca-e64a8992cce5"
SAMPLE_UUID_2 = "73b8930b-4444-4555-8666-777777777777"
RFC_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
NIL_UUID = "00000000-0000-0000-0000-000000000000"
NIL_V4_UUID = "00000000-0000-4000-8000-000000000000"


def load_module():
    loader = importlib.machinery.SourceFileLoader("ade_recipient_lint", str(TOOL))
    spec = importlib.util.spec_from_loader("ade_recipient_lint", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def run_cli(*args: str, root: Path | None = None) -> subprocess.CompletedProcess[str]:
    argv = [sys.executable, str(TOOL)]
    if root is not None:
        argv += ["--root", str(root)]
    argv += list(args)
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)


def write_tree(root: Path, files: dict[str, str], *, git_init: bool = False) -> Path:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    if git_init:
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    return root


# ------------------------------------------------------------------ detection across runtime categories

@pytest.mark.parametrize(
    "rel,content,expected_rule,expected_val",
    [
        # ADE executable Python code
        ("bin/tool.py", f'TARGET = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("bin/tool-exec", f'#!/usr/bin/env python3\ndef f(lead="{SAMPLE_UUID}"):\n    return lead\n', "hardcoded-uuid", SAMPLE_UUID),
        ("bin/split.py", 'ID = "15d8178c-" + "9bce-41ea-a6ca-e64a8992cce5"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("bin/short_kw.py", 'def notify(lead="15d8178c"):\n    return lead\n', "hardcoded-short-recipient", "15d8178c"),
        ("bin/short_argv.py", 'CMD = ["paseo", "send", "--behavior", "queue", "15d8178c", "hi"]\n', "hardcoded-short-recipient", "15d8178c"),
        ("bin/short_flag.py", 'CMD = ["ade-worker-run", "--lead", "994234ba"]\n', "hardcoded-short-recipient", "994234ba"),
        ("bin/short_env.py", 'ENV = {"ADE_SUPERVISOR_LEAD": "994234ba"}\n', "hardcoded-short-recipient", "994234ba"),
        ("bin/srv.py", 'HOST = "srv_N-kMZYxz7uv1"\n', "hardcoded-paseo-id", "srv_N-kMZYxz7uv1"),
        ("bin/wks.py", 'WS = "wks_0123456789abcdef"\n', "hardcoded-paseo-id", "wks_0123456789abcdef"),
        ("bin/mail.py", 'alert_email = "ops@frdm.internal"\n', "hardcoded-email-recipient", "ops@frdm.internal"),
        ("claude/hooks/gate.py", f'LEAD = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        # Defaults & config
        ("config/ade.toml", f'[watcher]\ntarget = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("config/ade.toml", '[watcher]\nlead_id = "15d8178c"\n', "hardcoded-short-recipient", "15d8178c"),
        ("config/defaults.json", json.dumps({"default_recipient": "ops@frdm.internal"}), "hardcoded-email-recipient", "ops@frdm.internal"),
        ("config/fork-picks.toml", f'[[pick]]\nid = "x"\nbranch = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        # Installer templates
        ("agents/hermes/config.yaml.tmpl", f"watcher_id: {SAMPLE_UUID}\n", "hardcoded-uuid", SAMPLE_UUID),
        ("agents/claude/settings.json.tmpl", json.dumps({"env": {"PASEO_AGENT_ID": SAMPLE_UUID}}), "hardcoded-uuid", SAMPLE_UUID),
        ("agents/codex/config.toml.tmpl", 'default_lead = "15d8178c"\n', "hardcoded-short-recipient", "15d8178c"),
        # Scripts & workflows
        ("scripts/notify.sh", f'#!/bin/sh\npaseo send --behavior queue {SAMPLE_UUID} "hi"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("scripts/notify-short.sh", '#!/bin/sh\npaseo send --behavior queue 15d8178c "hi"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/env-short.sh", '#!/bin/sh\nADE_SUPERVISOR_LEAD=15d8178c ade-supervisor-scan\n', "hardcoded-short-recipient", "15d8178c"),
        (".github/workflows/job.yml", f"name: x\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo {SAMPLE_UUID}\n", "hardcoded-uuid", SAMPLE_UUID),
        ("justfile", f"notify:\n    paseo send --behavior queue {SAMPLE_UUID} hi\n", "hardcoded-uuid", SAMPLE_UUID),
        # Schedules (launchd plists)
        (
            "config/launchd/com.djbclark.test.plist",
            f'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>--lead</string><string>{SAMPLE_UUID}</string></array></dict></plist>\n',
            "hardcoded-uuid",
            SAMPLE_UUID,
        ),
        (
            "launchd/com.djbclark.test.plist",
            '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>--lead</string><string>15d8178c</string></array></dict></plist>\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "config/launchd/com.djbclark.env.plist",
            '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>EnvironmentVariables</key><dict><key>ADE_SUPERVISOR_LEAD</key><string>994234ba</string></dict></dict></plist>\n',
            "hardcoded-short-recipient",
            "994234ba",
        ),
        # Plugins & extensions
        ("plugins/ade-coord/server/hook.mjs", f'const LEAD = "{SAMPLE_UUID}";\n', "hardcoded-uuid", SAMPLE_UUID),
        ("pi-extensions/notify/index.mjs", 'const SRV = "srv_N-kMZYxz7uv1";\n', "hardcoded-paseo-id", "srv_N-kMZYxz7uv1"),
        ("opencode-plugins/notify.ts", 'const target = "15d8178c";\nconst cmd = "paseo send --behavior queue 15d8178c hi";\n', "hardcoded-short-recipient", "15d8178c"),
    ],
)
def test_detects_runtime_recipient_literals(tmp_path, rel, content, expected_rule, expected_val):
    write_tree(tmp_path, {rel: content})
    res = run_cli("--json", root=tmp_path)
    assert res.returncode == 1, res.stdout + res.stderr
    data = json.loads(res.stdout)
    assert data["ok"] is False
    assert any(
        f["file"] == rel and f["rule"] == expected_rule and f["value"] == expected_val
        for f in data["findings"]
    ), data["findings"]


# ------------------------------------------------------------------ narrow exceptions

def test_allows_narrow_exceptions(tmp_path):
    write_tree(
        tmp_path,
        {
            # Protocol constant (RFC 6455 WebSocket GUID)
            "bin/ws.py": f'WS_MAGIC = "{RFC_WS_GUID}"\n',
            "plugins/ade-coord/ws.mjs": f'const GUID = "{RFC_WS_GUID}";\n',
            # Nil sentinel UUIDs allowed in executable source code ONLY
            "bin/placeholder.py": f'NIL = "{NIL_UUID}"\nNIL4 = "{NIL_V4_UUID}"\n',
            # Inert historical notes field in config/fork-picks.toml
            "config/fork-picks.toml": (
                'schema_version = 1\n'
                '[[pick]]\n'
                'id = "paseo-example"\n'
                f'notes = "approved by past lead {SAMPLE_UUID} on 2026-11-24"\n'
            ),
            # Test fixtures and test suites
            "tests/test_sample.py": f'LEAD = "{SAMPLE_UUID}"\n',
            "plugins/ade-coord/server/hook.test.mjs": f'const id = "{SAMPLE_UUID}";\n',
            "plugins/ade-coord/tests/fixture.json": json.dumps({"agent": SAMPLE_UUID}),
            # Inert historical docs & prompts
            "docs/handoffs/HANDOFF.md": f"Lead {SAMPLE_UUID} handed off to {SAMPLE_UUID_2}.\n",
            "changelog.d/fix.md": f"### Fixed\n- Handled {SAMPLE_UUID} (#1)\n",
            "skills/tidy/SKILL.md": f"Example: {SAMPLE_UUID}\n",
            "README.md": f"Historical lead {SAMPLE_UUID}\n",
            # Comments & docstrings do not trigger false positives
            "bin/commented.py": (
                f'"""Historical incident {SAMPLE_UUID}."""\n'
                f'# Previously broke on {SAMPLE_UUID_2}\n'
                'def ok(lead="acceded"):\n'
                '    """English hex word without digits is not a short agent id."""\n'
                '    return lead\n'
            ),
            "plugins/ade-coord/commented.mjs": (
                f'// Incident {SAMPLE_UUID}\n'
                f'/* Legacy {SAMPLE_UUID_2} */\n'
                'export const ok = true;\n'
            ),
            # Plist XML comments containing `--` flags and template placeholders are fine
            "config/launchd/com.djbclark.ok.plist": (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                f'<!-- Historical note about --notify and {SAMPLE_UUID} -->\n'
                '<plist version="1.0"><dict><key>ProgramArguments</key>'
                '<array><string>__ADE__/bin/ade-net-resume</string><string>--lead</string><string>__LEAD__</string></array>'
                '</dict></plist>\n'
            ),
            # Template placeholders and example.com addresses are allowed
            "agents/hermes/config.yaml.tmpl": (
                "notify_email: '{{ .operator_email }}'\n"
                "to_email: 'alerts@example.com'\n"
            ),
        },
    )
    res = run_cli("--json", root=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    data = json.loads(res.stdout)
    assert data["ok"] is True
    assert data["findings"] == []
    assert data["errors"] == []


@pytest.mark.parametrize(
    "rel,content",
    [
        (
            "config/launchd/com.djbclark.nil.plist",
            f'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>--lead</string><string>{NIL_UUID}</string></array></dict></plist>\n',
        ),
        ("config/defaults.toml", f'lead = "{NIL_UUID}"\n'),
        ("agents/claude/settings.json.tmpl", json.dumps({"env": {"PASEO_AGENT_ID": NIL_UUID}})),
    ],
)
def test_nil_uuid_rejected_in_schedules_configs_and_templates(tmp_path, rel, content):
    write_tree(tmp_path, {rel: content})
    res = run_cli("--json", root=tmp_path)
    assert res.returncode == 1, res.stdout + res.stderr
    data = json.loads(res.stdout)
    assert any(f["file"] == rel and f["rule"] == "hardcoded-uuid" for f in data["findings"])


# ------------------------------------------------------------------ fail-closed operational errors

def test_malformed_runtime_files_fail_closed_exit_2(tmp_path):
    write_tree(
        tmp_path,
        {
            "bin/broken.py": "def nope(:\n",
            "config/broken.toml": "not = [valid\n",
            "config/broken.json": "{not json",
            "config/launchd/broken.plist": "<plist><unclosed>",
        },
    )
    res = run_cli("--json", root=tmp_path)
    assert res.returncode == 2
    data = json.loads(res.stdout)
    assert data["ok"] is False
    assert len(data["errors"]) == 4


def test_symlinked_ancestor_fails_closed_exit_2(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(f'X = "{SAMPLE_UUID}"\n', encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "linked").symlink_to(outside)
    res = run_cli("--json", "linked/secret.py", root=repo)
    assert res.returncode == 2
    data = json.loads(res.stdout)
    assert data["ok"] is False
    assert any("symlinked directory" in err for err in data["errors"])


def test_path_traversal_and_missing_explicit_file_fail_closed_exit_2(tmp_path):
    res = run_cli("--json", "../outside.py", root=tmp_path)
    assert res.returncode == 2
    res_missing = run_cli("--json", "bin/does-not-exist.py", root=tmp_path)
    assert res_missing.returncode == 2


def test_git_repo_ignores_untracked_files(tmp_path):
    write_tree(tmp_path, {"bin/clean.py": "X = 1\n"}, git_init=True)
    (tmp_path / "bin" / "untracked.py").write_text(f'LEAD = "{SAMPLE_UUID}"\n', encoding="utf-8")
    res = run_cli("--json", root=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr


def test_list_flag_outputs_covered_files(tmp_path):
    write_tree(tmp_path, {"bin/a.py": "X = 1\n", "docs/b.md": "hi\n", "tests/test_a.py": "X = 1\n"})
    res = run_cli("--list", root=tmp_path)
    assert res.returncode == 0
    assert res.stdout.strip().splitlines() == ["bin/a.py"]


# ------------------------------------------------------------------ live repo & CI integration checks

def test_live_repo_passes_recipient_lint():
    res = run_cli("--json", root=REPO)
    assert res.returncode == 0, res.stdout + res.stderr
    data = json.loads(res.stdout)
    assert data["ok"] is True
    assert data["findings"] == []
    assert data["errors"] == []
    checked = set(data["checked_files"])
    for expected in (
        "bin/ade-recipient-lint",
        "bin/ade_queue_age.py",
        "bin/completion-notice",
        "bin/ade_request_archive.py",
        "config/ade.toml",
        "config/fork-picks.toml",
        "config/launchd/com.djbclark.ade-queue-age.plist",
        "launchd/com.djbclark.load-watch.plist",
        "agents/claude/settings.json.tmpl",
        "agents/hermes/config.yaml.tmpl",
        "scripts/github-ci-run",
        "plugins/ade-coord/server/hook.mjs",
        "plugins/ade-retired-guard/server/retired-lib.mjs",
        ".github/workflows/test.yml",
        ".github/workflows/fork-ci.yml",
    ):
        assert expected in checked, f"expected runtime file {expected} to be covered"
    assert "docs/orchestration-practices.md" not in checked
    assert "tests/test_ade_recipient_lint.py" not in checked


def test_ci_workflows_wire_recipient_lint():
    for wf in (REPO / ".github/workflows/test.yml", REPO / ".github/workflows/fork-ci.yml"):
        text = wf.read_text(encoding="utf-8")
        assert "python3 bin/ade-recipient-lint --root ." in text, wf
