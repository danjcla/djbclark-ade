"""Exercise the email preflight with synthetic Gmail send-as responses."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config/chief-of-staff.example.toml"
COMMAND = ROOT / "bin/ade-chief-of-staff"
IDENTITIES = {"send_as": [
    {"send_as_email": "outside@example.invalid", "is_primary": True, "is_default": True},
    {"send_as_email": "sender@example.invalid", "verification_status": "accepted"},
]}


def run(config, *args, identities=IDENTITIES):
    return subprocess.run(
        [sys.executable, str(COMMAND), "--config", str(config), *args],
        input=json.dumps(identities), capture_output=True, text=True, check=False,
    )


@pytest.mark.parametrize(("route", "assistant", "address"), [
    ("general", None, "intake@example.invalid"),
    ("briefs", None, "intake+briefs@example.invalid"),
    ("briefs", "work", "intake+briefs@example.invalid"),
    ("urgent", None, "intake+urgent@example.invalid"),
    ("general", "work", "intake+work@example.invalid"),
    ("urgent", "work", "intake+urgent-work@example.invalid"),
])
def test_prepares_gmail_fields(route, assistant, address):
    hint = ["--assistant", assistant] if assistant else []
    result = run(EXAMPLE, "prepare", "project:42", route, "--source-open", "yes",
                 "--sent-status", "clear", *hint)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "to": address,
        "from_address": "sender@example.invalid",
        "reference": run(EXAMPLE, "reference", "project:42").stdout.strip(),
    }


@pytest.mark.parametrize(("source", "sent", "identities", "message"), [
    ("no", "clear", IDENTITIES, "no longer needs attention"),
    ("yes", "found", IDENTITIES, "requires reconciliation"),
    ("yes", "uncertain", IDENTITIES, "requires reconciliation"),
    ("yes", "clear", {}, "send-as listing required"),
    ("yes", "clear", {"send_as": [IDENTITIES["send_as"][0]]}, "private allowlist"),
    ("yes", "clear", {"send_as": [
        {"send_as_email": "sender@example.invalid", "verification_status": "pending"},
    ]}, "private allowlist"),
])
def test_preflight_holds_send(source, sent, identities, message):
    result = run(EXAMPLE, "prepare", "project:42", "general", "--source-open", source,
                 "--sent-status", sent, identities=identities)
    assert result.returncode == 2
    assert not result.stdout
    assert message in result.stderr


def test_config_diagnostics_do_not_print_values(tmp_path):
    path = tmp_path / "private.toml"
    assert run(path, "check").returncode == 2
    path.write_text('private@example.invalid = "unterminated')
    result = run(path, "check")
    assert result.returncode == 2
    assert "private@example.invalid" not in result.stderr
    path.write_text(EXAMPLE.read_text().replace("09:00", "29:00"))
    assert "delivery.briefs_fallback_time" in run(path, "check").stderr
    result = run(EXAMPLE, "check")
    assert result.returncode == 0
    assert "example.invalid" not in result.stdout
