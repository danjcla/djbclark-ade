"""Tests for bin/ade-recipient-lint (runtime recipient literal CI regression check)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time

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
        ("bin/mail_display.py", 'notify_to = "Alice <alice@corp.com>"\n', "hardcoded-email-recipient", "alice@corp.com"),
        ("bin/mail_csv.py", 'notify_to = "safe@example.com, bob@corp.com"\n', "hardcoded-email-recipient", "bob@corp.com"),
        ("bin/sub_lead.py", 'cfg = {}\ncfg["lead"] = "15d8178c"\n', "hardcoded-short-recipient", "15d8178c"),
        ("bin/sub_env.py", 'import os\nos.environ["PASEO_AGENT_ID"] = "15d8178c"\n', "hardcoded-short-recipient", "15d8178c"),
        ("claude/hooks/gate.py", f'LEAD = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("claude/agents/helper.py", f'LEAD = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        # Active skill scripts, hooks, and agent settings/configs
        ("skills/example/scripts/run.py", f'LEAD = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("skills/example/scripts/send", '#!/bin/sh\npaseo send --behavior queue 15d8178c "hi"\n', "hardcoded-short-recipient", "15d8178c"),
        (".claude/helpers/hook.cjs", f'const LEAD = "{SAMPLE_UUID}";\n', "hardcoded-uuid", SAMPLE_UUID),
        (".claude/settings.json", json.dumps({"hooks": {"args": ["paseo", "send", "--behavior", "queue", "15d8178c", "hi"]}}), "hardcoded-short-recipient", "15d8178c"),
        (".claude/settings.json", json.dumps({"env": {"ADE_SUPERVISOR_LEAD": "15d8178c"}}), "hardcoded-short-recipient", "15d8178c"),
        (".codex/hooks.json", json.dumps({"args": ["--lead", "994234ba"]}), "hardcoded-short-recipient", "994234ba"),
        (".codex/config.toml", f'lead = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        (".codex/config.toml", 'cmd = ["paseo", "send", "--behavior", "queue", "15d8178c", "hi"]\n', "hardcoded-short-recipient", "15d8178c"),
        (".cursor/hooks/hook.cjs", f'const LEAD = "{SAMPLE_UUID}";\n', "hardcoded-uuid", SAMPLE_UUID),
        (".cursor/mcp.json", json.dumps({"args": ["__ADE__/bin/ade-send-registered", "15d8178c", "hi"]}), "hardcoded-short-recipient", "15d8178c"),
        (".trail/hook.cjs", f'const LEAD = "{SAMPLE_UUID}";\n', "hardcoded-uuid", SAMPLE_UUID),
        # Defaults & config
        ("config/ade.toml", f'[watcher]\ntarget = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("config/ade.toml", '[watcher]\nlead_id = "15d8178c"\n', "hardcoded-short-recipient", "15d8178c"),
        ("config/ade.toml", '[alerts]\nnotify_to = ["ops@corp.com"]\n', "hardcoded-email-recipient", "ops@corp.com"),
        ("config/ade.toml", '[alerts]\nlead = ["15d8178c"]\n', "hardcoded-short-recipient", "15d8178c"),
        ("config/defaults.json", json.dumps({"default_recipient": "ops@frdm.internal"}), "hardcoded-email-recipient", "ops@frdm.internal"),
        ("config/fork-picks.toml", f'[[pick]]\nid = "x"\nbranch = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("skills/rollout/examples/paseo.rollout.toml", f'[[quiet.allow]]\nunit = "{SAMPLE_UUID}"\n', "hardcoded-uuid", SAMPLE_UUID),
        # Installer templates
        ("agents/hermes/config.yaml.tmpl", f"watcher_id: {SAMPLE_UUID}\n", "hardcoded-uuid", SAMPLE_UUID),
        ("agents/hermes/config.yaml.tmpl", 'recipient: "15d8178c"\n', "hardcoded-short-recipient", "15d8178c"),
        ("agents/hermes/config.yaml.tmpl", "PASEO_AGENT_ID: 15d8178c\n", "hardcoded-short-recipient", "15d8178c"),
        ("agents/hermes/config.yaml.tmpl", "notify_email: ops@frdm.internal\n", "hardcoded-email-recipient", "ops@frdm.internal"),
        ("agents/hermes/config.yaml.tmpl", f'lead: \'{{{{ "{SAMPLE_UUID}" }}}}\'\n', "hardcoded-uuid", SAMPLE_UUID),
        ("agents/claude/settings.json.tmpl", json.dumps({"env": {"PASEO_AGENT_ID": SAMPLE_UUID}}), "hardcoded-uuid", SAMPLE_UUID),
        ("agents/claude/settings.json.tmpl", '{"notify_to": "ops@corp.com"}\n', "hardcoded-email-recipient", "ops@corp.com"),
        ("agents/claude/settings.json.tmpl", '{"env": {"PASEO_AGENT_ID": "15d8178c"}}\n', "hardcoded-short-recipient", "15d8178c"),
        ("agents/claude/settings.json.tmpl", '{"lead": "15d8178c"}\n', "hardcoded-short-recipient", "15d8178c"),
        ("agents/codex/config.toml.tmpl", 'default_lead = "15d8178c"\n', "hardcoded-short-recipient", "15d8178c"),
        # Scripts & workflows
        ("scripts/notify.sh", f'#!/bin/sh\npaseo send --behavior queue {SAMPLE_UUID} "hi"\n', "hardcoded-uuid", SAMPLE_UUID),
        ("scripts/notify-short.sh", '#!/bin/sh\npaseo send --behavior queue 15d8178c "hi"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-host-short.sh", '#!/bin/sh\npaseo --host vps-hub agent send --behavior queue 15d8178c "hi"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-multiword.sh", '#!/bin/sh\npaseo send --prompt-file "/tmp/prompt file.txt" 15d8178c\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-quoted-sep.sh", '#!/bin/sh\npaseo send --prompt "hello; world" 15d8178c\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-len.sh", '#!/bin/sh\necho ${#ids} && paseo send --behavior queue 15d8178c "hi"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-subst.sh", '#!/bin/sh\nOUT=$(paseo send --behavior queue 15d8178c "hi")\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-subst-quoted.sh", '#!/bin/sh\nOUT="$(paseo send --prompt "hello world" 15d8178c)"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-subst-nested.sh", '#!/bin/sh\nOUT="$(echo $(paseo --host vps-hub agent send 15d8178c "hi"))"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-backtick.sh", '#!/bin/sh\nOUT=`paseo send --behavior queue 15d8178c hi`\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-backtick-quoted.sh", '#!/bin/sh\nOUT="`paseo send --behavior queue 15d8178c hi`"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-opt-subst.sh", '#!/bin/sh\npaseo send --prompt "$(echo hello world)" 15d8178c\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-cont.sh", '#!/bin/sh\npaseo send --behavior queue \\\n  15d8178c "hi"\n', "hardcoded-short-recipient", "15d8178c"),
        ("scripts/notify-email.sh", '#!/bin/sh\nnotify_email=ops@frdm.internal\n', "hardcoded-email-recipient", "ops@frdm.internal"),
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
        (
            "config/launchd/com.djbclark.pos.plist",
            '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>paseo</string><string>send</string><string>--behavior</string><string>queue</string><string>15d8178c</string><string>hello</string></array></dict></plist>\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "config/launchd/com.djbclark.wrapped.plist",
            '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>__ADE__/bin/ade-job-run</string><string>--lock-dir</string><string>__ADMISSION__</string><string>job</string><string>--</string><string>/opt/homebrew/bin/paseo</string><string>agent</string><string>send</string><string>15d8178c</string><string>hello</string></array></dict></plist>\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "config/launchd/com.djbclark.registered.plist",
            '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>__ADE__/bin/ade-send-registered</string><string>15d8178c</string><string>hello</string></array></dict></plist>\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "bin/dynamic_opt_val.py",
            'def f(mode):\n    return ["paseo", "send", "--behavior", mode, "15d8178c", "hello"]\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "bin/global_host_opt.py",
            'def f(host):\n    return ["paseo", "--host", host, "agent", "send", "--behavior", "queue", "15d8178c", "hello"]\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "bin/global_host_eq.py",
            'CMD = ["paseo", "--host=vps-hub", "send", "15d8178c", "hello"]\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "config/launchd/com.djbclark.global_host.plist",
            '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>/opt/homebrew/bin/paseo</string><string>--host</string><string>vps-hub</string><string>agent</string><string>send</string><string>15d8178c</string><string>hello</string></array></dict></plist>\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            ".claude/settings.json",
            json.dumps({"hooks": {"args": ["paseo", "--host", "vps-hub", "agent", "send", "15d8178c", "hi"]}}),
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            ".codex/config.toml",
            'cmd = ["paseo", "--host", "vps-hub", "agent", "send", "15d8178c", "hi"]\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        (
            "bin/registered_dynamic_opt.py",
            'def f(host):\n    return ["bin/ade-send-registered", "--host", host, "15d8178c", "hello"]\n',
            "hardcoded-short-recipient",
            "15d8178c",
        ),
        # Plugins & extensions
        ("plugins/ade-coord/server/hook.mjs", f'const LEAD = "{SAMPLE_UUID}";\n', "hardcoded-uuid", SAMPLE_UUID),
        ("plugins/ade-coord/server/regex.mjs", f'const re = /https?:\\/\\//; const LEAD = "{SAMPLE_UUID}";\n', "hardcoded-uuid", SAMPLE_UUID),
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
            # Inert historical notes/ruling fields in config/example TOML files
            "config/fork-picks.toml": (
                'schema_version = 1\n'
                '[[pick]]\n'
                'id = "paseo-example"\n'
                f'notes = "approved by past lead {SAMPLE_UUID} on 2026-11-24"\n'
            ),
            "skills/rollout/examples/paseo.rollout.toml": (
                '[[quiet.allow]]\n'
                'id = "example"\n'
                f'ruling = "operator approved in past session {SAMPLE_UUID}"\n'
            ),
            # Test fixtures and test suites
            "tests/test_sample.py": f'LEAD = "{SAMPLE_UUID}"\n',
            "plugins/ade-coord/server/hook.test.mjs": f'const id = "{SAMPLE_UUID}";\n',
            "plugins/ade-coord/tests/fixture.json": json.dumps({"agent": SAMPLE_UUID}),
            # Inert historical docs, skill prose, cursor rules, and prompt prose
            "docs/handoffs/HANDOFF.md": f"Lead {SAMPLE_UUID} handed off to {SAMPLE_UUID_2}.\n",
            "changelog.d/fix.md": f"### Fixed\n- Handled {SAMPLE_UUID} (#1)\n",
            "skills/tidy/SKILL.md": f"Example: {SAMPLE_UUID}\n",
            ".agents/skills/graft/SKILL.md": f"Example: {SAMPLE_UUID}\n",
            ".cursor/rules/graft.mdc": f"Rule note: {SAMPLE_UUID}\n",
            "prompts/setup/hermes.md": f"Setup example: {SAMPLE_UUID}\n",
            "claude/agents/adversary.md": f"Prompt note: {SAMPLE_UUID}\n",
            "vendor/hermes/claude-collaboration.SKILL.md": f"Upstream prose: {SAMPLE_UUID}\n",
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


def test_dynamic_argv_slots_do_not_flag_hex_prompt(tmp_path):
    write_tree(
        tmp_path,
        {
            "bin/dynamic_send.py": (
                'def send_all(host, target, mode, extra):\n'
                '    a = ["paseo", "send", "--behavior", "queue", target, "dead1234"]\n'
                '    b = ["paseo", "send", "--behavior", mode, target, "dead1234"]\n'
                '    c = ["paseo", "send", *extra, "dead1234"]\n'
                '    d = ["paseo", "send", "--", target, "dead1234"]\n'
                '    e = ["bin/ade-send-registered", target, "dead1234"]\n'
                '    f = ["paseo", "--host", host, "agent", "send", "--behavior", "queue", target, "dead1234"]\n'
                '    g = ["paseo", "--host", "vps-hub", "send", target, "dead1234"]\n'
                '    h = ["paseo", "--host", "vps-hub", "ls", "send", "dead1234"]\n'
                '    return (a, b, c, d, e, f, g, h)\n'
            ),
            "scripts/dynamic_host_send.sh": (
                '#!/bin/sh\n'
                'paseo --host "$HOST" agent send --behavior queue "$TARGET" dead1234\n'
                'OUT="$(paseo send --behavior queue "$(resolve_target)" dead1234)"\n'
            ),
            "config/launchd/com.djbclark.prompt.plist": (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<plist version="1.0"><dict><key>ProgramArguments</key><array>'
                '<string>paseo</string><string>--host</string><string>vps-hub</string>'
                '<string>agent</string><string>send</string>'
                '<string>--behavior</string><string>queue</string>'
                '<string>__LEAD__</string><string>dead1234</string>'
                '</array></dict></plist>\n'
            ),
            ".claude/settings.json": json.dumps({
                "commands": [
                    ["paseo", "send", "--behavior", "queue", "__LEAD__", "dead1234"],
                    ["paseo", "--host", "vps-hub", "agent", "send", "__LEAD__", "dead1234"],
                    ["paseo", "send", 123, "dead1234"],
                ]
            }),
        },
    )
    res = run_cli("--json", root=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    data = json.loads(res.stdout)
    assert data["ok"] is True
    assert data["findings"] == []


def test_size_cap_applies_only_after_exclusions(tmp_path):
    mod = load_module()
    oversized = "x" * (mod.MAX_FILE_BYTES + 1024)

    # Excluded oversized files (test fixture, doc, binary extension) must not fail discovery.
    excl_repo = tmp_path / "excl"
    write_tree(
        excl_repo,
        {
            "bin/ok.py": "X = 1\n",
            "tests/fixtures/huge.json": oversized,
            "docs/huge.md": oversized,
            "assets/huge.png": oversized,
        },
        git_init=True,
    )
    res_excl = run_cli("--json", root=excl_repo)
    assert res_excl.returncode == 0, res_excl.stdout + res_excl.stderr
    data_excl = json.loads(res_excl.stdout)
    assert data_excl["ok"] is True
    assert data_excl["checked_files"] == ["bin/ok.py"]

    # Covered oversized runtime file must still fail closed with exit 2.
    cov_repo = tmp_path / "cov"
    write_tree(cov_repo, {"bin/huge.py": f'X = "{oversized}"\n'}, git_init=True)
    res_cov = run_cli("--json", root=cov_repo)
    assert res_cov.returncode == 2, res_cov.stdout + res_cov.stderr
    data_cov = json.loads(res_cov.stdout)
    assert data_cov["ok"] is False
    assert any("bin/huge.py" in err and "exceeds" in err for err in data_cov["errors"])


def test_nul_containing_runtime_files_fail_closed_exit_2(tmp_path):
    (tmp_path / "config").mkdir(parents=True)
    (tmp_path / "config" / "utf16.json").write_bytes(b'{\x00"a": 1}')
    res = run_cli("--json", root=tmp_path)
    assert res.returncode == 2
    data = json.loads(res.stdout)
    assert data["ok"] is False
    assert any("NUL" in err for err in data["errors"])


def test_list_mode_reports_errors_and_exits_2(tmp_path):
    write_tree(tmp_path, {"bin/ok.py": "X = 1\n"})
    (tmp_path / "bin" / "bad.py").write_bytes(b"\xff\xfeinvalid")
    res_text = run_cli("--list", root=tmp_path)
    assert res_text.returncode == 2
    assert "bin/bad.py" in res_text.stderr
    res_json = run_cli("--list", "--json", root=tmp_path)
    assert res_json.returncode == 2
    data = json.loads(res_json.stdout)
    assert data["ok"] is False
    assert any("bin/bad.py" in err for err in data["errors"])


def test_repeated_non_send_paseo_mentions_stay_linear(tmp_path):
    """Repeated non-send `paseo` mentions + `send` must scan in O(N), not quadratic time."""
    repeated = ("paseo " * 40000) + "send\n"
    alternating = ("paseo --host x " * 20000) + "send\n"
    nested_subst = ("$(" * 5000) + ("paseo " * 5000) + "send" + (")" * 5000) + "\n"
    write_tree(
        tmp_path,
        {
            "bin/prose.py": f'MSG = {repeated!r}\nALT = {alternating!r}\n',
            "scripts/mentions.sh": f'#!/bin/sh\necho "{repeated.strip()}"\n{nested_subst}',
        },
    )
    t0 = time.monotonic()
    res = run_cli("--json", root=tmp_path)
    elapsed = time.monotonic() - t0
    assert res.returncode == 0, res.stdout + res.stderr
    assert elapsed < 10.0, f"expected linear scan, took {elapsed:.2f}s"

    # A real send command after many non-send mentions is still detected.
    (tmp_path / "scripts" / "mentions.sh").write_text(
        f'#!/bin/sh\necho {"paseo " * 5000}; paseo --host vps-hub send 15d8178c "hi"\n',
        encoding="utf-8",
    )
    res_hit = run_cli("--json", root=tmp_path)
    assert res_hit.returncode == 1
    data = json.loads(res_hit.stdout)
    assert any(f["rule"] == "hardcoded-short-recipient" and f["value"] == "15d8178c" for f in data["findings"])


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
        "skills/dialogue/scripts/dialogue.py",
        "skills/session-finder/session-history.py",
        "skills/operator-script/templates/operator_script.py",
        ".claude/settings.json",
        ".claude/helpers/graft-hooks.cjs",
        ".codex/config.toml",
        ".codex/hooks.json",
        ".cursor/hooks.json",
        ".cursor/hooks/graft-hooks.cjs",
        ".trail/hook.cjs",
        ".github/workflows/test.yml",
        ".github/workflows/fork-ci.yml",
    ):
        assert expected in checked, f"expected runtime file {expected} to be covered"
    assert "docs/orchestration-practices.md" not in checked
    assert "tests/test_ade_recipient_lint.py" not in checked
    assert "skills/tidy/SKILL.md" not in checked
    assert ".cursor/rules/graft.mdc" not in checked
    assert "prompts/setup/hermes.md" not in checked


def test_ci_workflows_wire_recipient_lint():
    for wf in (REPO / ".github/workflows/test.yml", REPO / ".github/workflows/fork-ci.yml"):
        text = wf.read_text(encoding="utf-8")
        assert "python3 bin/ade-recipient-lint --root ." in text, wf
