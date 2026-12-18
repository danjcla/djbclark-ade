"""Unit tests for bin/ade-audit and bin/ade_audit.py (issue #1013 Slice 1).

Covers hash-chain integrity, offline spool survival & resume shipping, tamper detection
(deleted/truncated/edited/reordered/forged local lines vs sink copy), strict redaction
against config/secret-deny.toml + URL/token scrubbing + forbidden fields, symlink/O_NOFOLLOW
refusal, warn-by-default vs opt-in refusal thresholds in status, and CLI --help / --json.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_CLI = REPO_ROOT / "bin" / "ade-audit"
SECRET_DENY_TOML = REPO_ROOT / "config" / "secret-deny.toml"


def _run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, str(BIN_CLI), *args],
        capture_output=True,
        text=True,
        env=run_env,
        check=False,
    )


def _write_fake_sink(tmp_path: Path, *, mode: str = "append") -> tuple[Path, Path]:
    """Create a fake append-only sink helper script and return (script_path, sink_file)."""
    sink_file = tmp_path / "sink.jsonl"
    script = tmp_path / f"fake_sink_{mode}.py"
    if mode == "append":
        body = (
            "import sys\n"
            "from pathlib import Path\n"
            "out = Path(sys.argv[1])\n"
            "data = sys.stdin.buffer.read()\n"
            "if not data:\n"
            "    sys.exit(0)\n"
            "with out.open('ab') as fh:\n"
            "    fh.write(data)\n"
            "sys.exit(0)\n"
        )
    elif mode == "fail":
        body = (
            "import sys\n"
            "sys.stderr.write('simulated sink outage\\n')\n"
            "sys.exit(255)\n"
        )
    else:
        raise ValueError(mode)
    script.write_text(body, encoding="utf-8")
    script.chmod(0o700)
    return script, sink_file


def _sink_cmd_json(script: Path, sink_file: Path) -> str:
    return json.dumps([sys.executable, str(script), str(sink_file)])


def _synthetic_secrets() -> dict[str, str]:
    """Build synthetic secret-like strings dynamically so static scanners find zero real secrets."""
    return {
        "gh_tok": "".join(["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]),
        "sk_tok": "".join(["s", "k-", "proj-", "SyntheticTestValue9876543210abcdef"]),
        "aws_key": "".join(["AK", "IA", "IOSFODNN7SYNTHETIC"]),
        "slack_tok": "".join(["xox", "b-", "111111111111-", "222222222222-", "SyntheticSlackTok"]),
        "jwt_tok": ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ0ZXN0In0", "SyntheticSig123456"]),
        "pem_hdr": "".join(["-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEFAKEBODY\n-----END ", "RSA PRIVATE KEY-----"]),
        "url_pass": "".join(["Super", "Secret", "UrlPass99"]),
        "query_tok": "".join(["Query", "Secret", "TokenValue42"]),
        "env_val": "".join(["Env", "Secret", "Material777"]),
        "prompt_text": "SECRET PROMPT DO NOT LOG THIS USER MESSAGE",
        "msg_text": "PRIVATE MESSAGE BODY MUST NOT APPEAR",
        "file_body": "TOP SECRET FILE CONTENT LINE ONE",
    }


def test_cli_help_and_subcommand_help() -> None:
    res = _run_cli("--help")
    assert res.returncode == 0, res.stderr
    for sub in ("emit", "ship", "verify", "status"):
        assert sub in res.stdout
        sub_res = _run_cli(sub, "--help")
        assert sub_res.returncode == 0, f"{sub} --help failed: {sub_res.stderr}"


def test_hash_chain_integrity_and_permissions(tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    entries = []
    for idx, ts in enumerate(
        ("2026-12-18T17:00:00Z", "2026-12-18T17:01:00Z", "2026-12-18T17:02:00Z"),
        start=1,
    ):
        res = _run_cli(
            "emit",
            "--spool-dir", str(spool_dir),
            "--event", f"git_guard.event_{idx}",
            "--source", "ade",
            "--host", "testmac",
            "--now", ts,
            "--meta-json", json.dumps({"agent_id": "agent-1", "outcome": "refused", "exit_code": 2}),
            "--json",
        )
        assert res.returncode == 0, res.stderr
        entries.append(json.loads(res.stdout))

    assert [e["seq"] for e in entries] == [1, 2, 3]
    assert all(e["schema"] == "ade-audit-event-v1" for e in entries)
    assert entries[0]["prev_hash"] == "0" * 64
    assert entries[1]["prev_hash"] == entries[0]["entry_hash"]
    assert entries[2]["prev_hash"] == entries[1]["entry_hash"]
    assert all(len(e["entry_hash"]) == 64 for e in entries)

    # Check permissions: 0700 spool dir, 0600 spool file
    assert stat.S_IMODE(spool_dir.stat().st_mode) == 0o700
    spool_file = spool_dir / "spool.jsonl"
    assert stat.S_IMODE(spool_file.stat().st_mode) == 0o600

    # Verify passes cleanly
    ver = _run_cli("verify", "--spool-dir", str(spool_dir), "--json")
    assert ver.returncode == 0, ver.stderr
    vdata = json.loads(ver.stdout)
    assert vdata["ok"] is True
    assert vdata["local_count"] == 3


def test_offline_spool_survival_and_resume_shipping(tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    fail_script, _ = _write_fake_sink(tmp_path, mode="fail")
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")

    # Emit 2 entries
    for idx, ts in enumerate(("2026-12-18T17:00:00Z", "2026-12-18T17:01:00Z"), start=1):
        r = _run_cli(
            "emit", "--spool-dir", str(spool_dir),
            "--event", f"hook.exec_{idx}", "--host", "mac1", "--now", ts, "--json",
        )
        assert r.returncode == 0, r.stderr

    # Attempt ship while offline -> fails, watermark stays 0
    s_fail = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(fail_script, sink_file),
        "--now", "2026-12-18T17:02:00Z",
        "--json",
    )
    assert s_fail.returncode != 0
    s_fail_data = json.loads(s_fail.stdout)
    assert s_fail_data["ok"] is False
    assert s_fail_data["shipped_seq"] == 0
    assert s_fail_data["backlog"] == 2
    assert stat.S_IMODE((spool_dir / "state.json").stat().st_mode) == 0o600

    # Emit 2 more entries while still offline
    for idx, ts in enumerate(("2026-12-18T17:03:00Z", "2026-12-18T17:04:00Z"), start=3):
        r = _run_cli(
            "emit", "--spool-dir", str(spool_dir),
            "--event", f"hook.exec_{idx}", "--host", "mac1", "--now", ts, "--json",
        )
        assert r.returncode == 0, r.stderr

    # Sink recovers -> all 4 entries ship in order
    s_ok = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:05:00Z",
        "--json",
    )
    assert s_ok.returncode == 0, s_ok.stderr
    s_ok_data = json.loads(s_ok.stdout)
    assert s_ok_data["ok"] is True
    assert s_ok_data["shipped_count"] == 4
    assert s_ok_data["shipped_seq"] == 4
    assert s_ok_data["backlog"] == 0

    # Re-shipping immediately sends nothing (no duplicates)
    s_noop = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:06:00Z",
        "--json",
    )
    assert s_noop.returncode == 0, s_noop.stderr
    assert json.loads(s_noop.stdout)["shipped_count"] == 0

    # Emit 5th entry and ship -> only seq 5 appended
    r5 = _run_cli(
        "emit", "--spool-dir", str(spool_dir),
        "--event", "ade_update.result", "--host", "mac1", "--now", "2026-12-18T17:07:00Z", "--json",
    )
    assert r5.returncode == 0
    s5 = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:08:00Z",
        "--json",
    )
    assert s5.returncode == 0
    assert json.loads(s5.stdout)["shipped_count"] == 1

    sink_lines = [json.loads(line) for line in sink_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [e["seq"] for e in sink_lines] == [1, 2, 3, 4, 5]

    # Emit 6th entry (unshipped tail) -> verify against sink still succeeds and reports unshipped_tail == 1
    r6 = _run_cli(
        "emit", "--spool-dir", str(spool_dir),
        "--event", "shipper.heartbeat", "--host", "mac1", "--now", "2026-12-18T17:09:00Z", "--json",
    )
    assert r6.returncode == 0
    ver = _run_cli("verify", "--local", str(spool_dir / "spool.jsonl"), "--sink", str(sink_file), "--json")
    assert ver.returncode == 0, ver.stderr
    vdata = json.loads(ver.stdout)
    assert vdata["ok"] is True
    assert vdata["unshipped_tail"] == 1


def test_ssh_drop_argv_flags(tmp_path: Path) -> None:
    """Verify default SSH shipping invokes ssh with hardened argv flags and no shell."""
    spool_dir = tmp_path / "spool"
    r = _run_cli(
        "emit", "--spool-dir", str(spool_dir),
        "--event", "shipper.heartbeat", "--host", "mac1", "--now", "2026-12-18T17:00:00Z",
    )
    assert r.returncode == 0

    recorded_argv = tmp_path / "ssh_argv.json"
    recorded_stdin = tmp_path / "ssh_stdin.jsonl"
    fake_ssh = tmp_path / "fake_ssh"
    fake_ssh.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"Path({str(recorded_argv)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        f"Path({str(recorded_stdin)!r}).write_bytes(sys.stdin.buffer.read())\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    fake_ssh.chmod(0o700)
    fake_key = tmp_path / "audit_ed25519"
    fake_key.write_text("placeholder", encoding="utf-8")
    fake_key.chmod(0o600)

    res = _run_cli(
        "ship",
        "--spool-dir", str(spool_dir),
        "--ssh-bin", str(fake_ssh),
        "--ssh-target", "audit-append@nixncus.example",
        "--ssh-key", str(fake_key),
        "--now", "2026-12-18T17:01:00Z",
        "--json",
    )
    assert res.returncode == 0, res.stderr
    argv = json.loads(recorded_argv.read_text(encoding="utf-8"))
    assert "BatchMode=yes" in argv
    assert "IdentitiesOnly=yes" in argv
    assert "ClearAllForwardings=yes" in argv
    assert "ForwardAgent=no" in argv
    assert "ForwardX11=no" in argv
    assert "PermitLocalCommand=no" in argv
    assert "StrictHostKeyChecking=yes" in argv
    assert "-T" in argv
    assert "-i" in argv and str(fake_key) in argv
    assert argv[-2:] == ["--", "audit-append@nixncus.example"]
    stdin_lines = recorded_stdin.read_text(encoding="utf-8").splitlines()
    assert len(stdin_lines) == 1
    assert json.loads(stdin_lines[0])["seq"] == 1


def test_tamper_detection_deleted_edited_truncated_and_forged(tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")
    for idx in range(1, 5):
        r = _run_cli(
            "emit", "--spool-dir", str(spool_dir),
            "--event", f"git_guard.step_{idx}", "--host", "mac1",
            "--now", f"2026-12-18T17:0{idx}:00Z",
        )
        assert r.returncode == 0
    s = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:05:00Z",
    )
    assert s.returncode == 0

    spool_file = spool_dir / "spool.jsonl"
    orig_lines = spool_file.read_text(encoding="utf-8").splitlines()

    # 1. Deleted middle line (seq 2 removed)
    deleted_mid = tmp_path / "deleted_mid.jsonl"
    deleted_mid.write_text("\n".join([orig_lines[0], orig_lines[2], orig_lines[3]]) + "\n", encoding="utf-8")
    v1 = _run_cli("verify", "--local", str(deleted_mid), "--sink", str(sink_file), "--json")
    assert v1.returncode != 0
    assert json.loads(v1.stdout)["ok"] is False

    # 2. Edited local line (seq 2 event modified, hash left stale)
    edited = tmp_path / "edited.jsonl"
    rec2 = json.loads(orig_lines[1])
    rec2["event"] = "benign.coverup"
    edited.write_text(
        "\n".join([orig_lines[0], json.dumps(rec2), orig_lines[2], orig_lines[3]]) + "\n",
        encoding="utf-8",
    )
    v2 = _run_cli("verify", "--local", str(edited), "--sink", str(sink_file), "--json")
    assert v2.returncode != 0
    assert json.loads(v2.stdout)["ok"] is False

    # 3. Forged local chain (attacker rewrites seq 2 and recomputes valid hashes for 2..4)
    sys.path.insert(0, str(REPO_ROOT / "bin"))
    import ade_audit  # noqa: E402

    forged_recs = [json.loads(line) for line in orig_lines]
    forged_recs[1]["event"] = "forged.event"
    prev = forged_recs[0]["entry_hash"]
    for rec in forged_recs[1:]:
        rec["prev_hash"] = prev
        rec["entry_hash"] = ade_audit.compute_entry_hash(rec)
        prev = rec["entry_hash"]
    forged = tmp_path / "forged.jsonl"
    forged.write_text("\n".join(json.dumps(r, sort_keys=True) for r in forged_recs) + "\n", encoding="utf-8")
    # Internal chain alone looks valid, so comparison against sink MUST catch it!
    v3 = _run_cli("verify", "--local", str(forged), "--sink", str(sink_file), "--json")
    assert v3.returncode != 0
    v3_data = json.loads(v3.stdout)
    assert v3_data["ok"] is False
    assert any(f.get("seq") == 2 for f in v3_data["findings"])

    # 4. Tail truncation (local truncated to seq 1..2 while sink has 1..4)
    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text("\n".join(orig_lines[:2]) + "\n", encoding="utf-8")
    v4 = _run_cli("verify", "--local", str(truncated), "--sink", str(sink_file), "--json")
    assert v4.returncode != 0
    assert json.loads(v4.stdout)["ok"] is False

    # 5. Deleted local spool completely while sink has entries
    missing_local = tmp_path / "does_not_exist.jsonl"
    v5 = _run_cli("verify", "--local", str(missing_local), "--sink", str(sink_file), "--json")
    assert v5.returncode != 0
    assert json.loads(v5.stdout)["ok"] is False

    # 6. Reordered lines
    reordered = tmp_path / "reordered.jsonl"
    reordered.write_text("\n".join([orig_lines[0], orig_lines[2], orig_lines[1], orig_lines[3]]) + "\n", encoding="utf-8")
    v6 = _run_cli("verify", "--local", str(reordered), "--sink", str(sink_file), "--json")
    assert v6.returncode != 0
    assert json.loads(v6.stdout)["ok"] is False

    # 7. Sink as a directory of daily YYYY-MM-DD.jsonl files
    daily_dir = tmp_path / "daily_sink"
    daily_dir.mkdir()
    (daily_dir / "2026-12-17.jsonl").write_text("\n".join(orig_lines[:2]) + "\n", encoding="utf-8")
    (daily_dir / "2026-12-18.jsonl").write_text("\n".join(orig_lines[2:]) + "\n", encoding="utf-8")
    v_daily = _run_cli("verify", "--local", str(spool_file), "--sink", str(daily_dir), "--json")
    assert v_daily.returncode == 0, v_daily.stderr
    assert json.loads(v_daily.stdout)["ok"] is True


def test_strict_redaction_and_secret_deny_scrubbing(tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")
    sec = _synthetic_secrets()

    argv_input = [
        "curl",
        "-H", f"Authorization: Bearer {sec['gh_tok']}",
        "--token", sec["sk_tok"],
        f"--api-key={sec['slack_tok']}",
        f"https://alice:{sec['url_pass']}@api.example.com/v1/items?token={sec['query_tok']}&page=2",
        f"AWS_SECRET_ACCESS_KEY={sec['env_val']}",
        ".env",
        ".env.example",
        "/tmp/project/server.key",
        "~/.ssh/id_ed25519",
        "~/.ssh/id_ed25519.pub",
        "~/.aws/credentials",
    ]
    meta_input = {
        "agent_id": "agent-42",
        "provider": "claude",
        "secret_name": "PROD_DB_TOKEN",
        "reason": f"checking {sec['aws_key']} and {sec['jwt_tok']} and {sec['pem_hdr']}",
        "env": {"MY_SECRET": sec["env_val"]},
        "prompt": sec["prompt_text"],
        "model_output": sec["prompt_text"],
        "message": sec["msg_text"],
        "content": sec["file_body"],
        "secret_value": sec["gh_tok"],
        "unknown_extra_field": sec["sk_tok"],
    }

    res = _run_cli(
        "emit",
        "--spool-dir", str(spool_dir),
        "--secret-deny", str(SECRET_DENY_TOML),
        "--event", "hook.exec",
        "--host", "mac1",
        "--now", "2026-12-18T17:10:00Z",
        "--argv-json", json.dumps(argv_input),
        "--meta-json", json.dumps(meta_input),
        "--json",
    )
    assert res.returncode == 0, res.stderr
    emitted = json.loads(res.stdout)

    ship_res = _run_cli(
        "ship",
        "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:11:00Z",
        "--json",
    )
    assert ship_res.returncode == 0, ship_res.stderr

    spool_raw = (spool_dir / "spool.jsonl").read_text(encoding="utf-8")
    sink_raw = sink_file.read_text(encoding="utf-8")

    # Zero secret values, env values, prompt text, message text, file contents, or URL tokens
    for label, secret_val in sec.items():
        assert secret_val not in spool_raw, f"secret {label} leaked into spool!"
        assert secret_val not in sink_raw, f"secret {label} leaked into sink!"

    # Forbidden keys must not exist in emitted metadata
    for forbidden in ("env", "prompt", "model_output", "message", "content", "secret_value", "unknown_extra_field"):
        assert forbidden not in emitted["meta"]

    # Allowed metadata & secret-deny allow exceptions are preserved
    assert emitted["meta"]["agent_id"] == "agent-42"
    assert emitted["meta"]["secret_name"] == "PROD_DB_TOKEN"
    redacted_argv = emitted["meta"]["argv"]
    assert ".env.example" in redacted_argv
    assert "~/.ssh/id_ed25519.pub" in redacted_argv
    assert ".env" not in redacted_argv
    assert "/tmp/project/server.key" not in redacted_argv
    assert "~/.ssh/id_ed25519" not in redacted_argv
    assert "~/.aws/credentials" not in redacted_argv
    assert any(arg == "AWS_SECRET_ACCESS_KEY=[REDACTED]" for arg in redacted_argv)
    assert any("api.example.com/v1/items" in arg and "page=2" in arg for arg in redacted_argv)

    # --strict-meta refuses forbidden fields and does not write to spool
    strict_res = _run_cli(
        "emit",
        "--spool-dir", str(spool_dir),
        "--event", "hook.exec",
        "--meta-json", json.dumps({"env": {"X": "Y"}}),
        "--strict-meta",
    )
    assert strict_res.returncode != 0
    assert len((spool_dir / "spool.jsonl").read_text(encoding="utf-8").splitlines()) == 1

    # --reason-mode hash and drop (aligned with sudo-secretspec #16)
    r_hash = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--event", "secret.get",
        "--meta-json", json.dumps({"reason": "deploying prod release"}),
        "--reason-mode", "hash", "--json",
    )
    assert r_hash.returncode == 0
    meta_h = json.loads(r_hash.stdout)["meta"]
    assert "reason" not in meta_h
    assert len(meta_h["reason_sha256"]) == 64

    r_drop = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--event", "secret.get",
        "--meta-json", json.dumps({"reason": "deploying prod release"}),
        "--reason-mode", "drop", "--json",
    )
    assert r_drop.returncode == 0
    meta_d = json.loads(r_drop.stdout)["meta"]
    assert "reason" not in meta_d
    assert "reason_sha256" not in meta_d


def test_symlink_and_nofollow_refusal(tmp_path: Path) -> None:
    # 1. Symlinked spool_dir refused
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    r1 = _run_cli("emit", "--spool-dir", str(link_dir), "--event", "test.symlink_dir")
    assert r1.returncode != 0
    assert "symlink" in r1.stderr.lower()
    assert not (real_dir / "spool.jsonl").exists()

    # 2. Symlinked spool.jsonl refused
    spool_dir = tmp_path / "spool_file_link"
    spool_dir.mkdir(mode=0o700)
    decoy = tmp_path / "decoy.txt"
    decoy.write_text("untouched\n", encoding="utf-8")
    (spool_dir / "spool.jsonl").symlink_to(decoy)
    r2 = _run_cli("emit", "--spool-dir", str(spool_dir), "--event", "test.symlink_file")
    assert r2.returncode != 0
    assert "symlink" in r2.stderr.lower()
    assert decoy.read_text(encoding="utf-8") == "untouched\n"

    # 3. Symlinked state.json refused on status and ship
    spool_dir2 = tmp_path / "spool_state_link"
    spool_dir2.mkdir(mode=0o700)
    (spool_dir2 / "state.json").symlink_to(decoy)
    r3 = _run_cli("status", "--spool-dir", str(spool_dir2))
    assert r3.returncode != 0
    assert "symlink" in r3.stderr.lower()

    # 4. Symlinked spool.lock refused
    spool_dir3 = tmp_path / "spool_lock_link"
    spool_dir3.mkdir(mode=0o700)
    (spool_dir3 / "spool.lock").symlink_to(decoy)
    r4 = _run_cli("emit", "--spool-dir", str(spool_dir3), "--event", "test.symlink_lock")
    assert r4.returncode != 0
    assert "symlink" in r4.stderr.lower()


def test_status_warn_by_default_and_opt_in_refusal(tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    fail_script, sink_file = _write_fake_sink(tmp_path, mode="fail")
    ok_script, _ = _write_fake_sink(tmp_path, mode="append")

    # Empty spool is ok
    st0 = _run_cli("status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T17:00:00Z", "--json")
    assert st0.returncode == 0
    assert json.loads(st0.stdout)["health"] == "ok"

    # Emit 2 entries at 17:00 and 17:01, fail ship at 17:02
    _run_cli("emit", "--spool-dir", str(spool_dir), "--event", "e1", "--now", "2026-12-18T17:00:00Z")
    _run_cli("emit", "--spool-dir", str(spool_dir), "--event", "e2", "--now", "2026-12-18T17:01:00Z")
    _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(fail_script, sink_file),
        "--now", "2026-12-18T17:02:00Z",
    )

    # At 17:20 (20 min oldest age, 18 min outage, backlog 2):
    # Default status WARNS (exit 0) and does NOT refuse!
    st_warn = _run_cli("status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T17:20:00Z", "--json")
    assert st_warn.returncode == 0, st_warn.stderr
    wdata = json.loads(st_warn.stdout)
    assert wdata["health"] == "warn"
    assert wdata["backlog"] == 2
    assert wdata["oldest_unshipped_age_s"] == 1200
    assert wdata["outage_duration_s"] == 1080
    assert len(wdata["warnings"]) >= 1
    assert wdata["refuse_reasons"] == []

    # Opt-in refusal by backlog count
    st_ref_backlog = _run_cli(
        "status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T17:20:00Z",
        "--refuse-backlog", "2", "--json",
    )
    assert st_ref_backlog.returncode == 3
    assert json.loads(st_ref_backlog.stdout)["health"] == "refuse"

    # Opt-in refusal by oldest unshipped age
    st_ref_age = _run_cli(
        "status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T17:20:00Z",
        "--refuse-oldest-age", "600", "--json",
    )
    assert st_ref_age.returncode == 3
    assert json.loads(st_ref_age.stdout)["health"] == "refuse"

    # Opt-in refusal by outage duration
    st_ref_outage = _run_cli(
        "status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T17:20:00Z",
        "--refuse-outage", "600", "--json",
    )
    assert st_ref_outage.returncode == 3
    assert json.loads(st_ref_outage.stdout)["health"] == "refuse"

    # Higher refusal thresholds stay in warn (exit 0)
    st_under = _run_cli(
        "status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T17:20:00Z",
        "--refuse-backlog", "10", "--refuse-oldest-age", "3600", "--refuse-outage", "3600", "--json",
    )
    assert st_under.returncode == 0
    assert json.loads(st_under.stdout)["health"] == "warn"

    # After shipping succeeds, status returns to ok (exit 0) even with refusal thresholds set
    s_ok = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:21:00Z",
    )
    assert s_ok.returncode == 0
    st_ok = _run_cli(
        "status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T17:22:00Z",
        "--refuse-backlog", "1", "--refuse-oldest-age", "60", "--refuse-outage", "60", "--json",
    )
    assert st_ok.returncode == 0
    assert json.loads(st_ok.stdout)["health"] == "ok"


def test_direct_shebang_batch_shipping_watermark_and_corrupt_status(tmp_path: Path) -> None:
    # Direct executable invocation (shebang)
    direct = subprocess.run([str(BIN_CLI), "--help"], capture_output=True, text=True, check=False)
    assert direct.returncode == 0, direct.stderr
    assert "ade-audit" in direct.stdout

    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")
    for idx in range(1, 5):
        r = _run_cli(
            "emit", "--spool-dir", str(spool_dir),
            "--event", f"batch.e{idx}", "--host", "mac1",
            "--now", f"2026-12-18T18:0{idx}:00Z",
        )
        assert r.returncode == 0

    # Chunked shipping with --max-batch 2
    s1 = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--max-batch", "2", "--now", "2026-12-18T18:10:00Z", "--json",
    )
    assert s1.returncode == 0
    d1 = json.loads(s1.stdout)
    assert d1["shipped_count"] == 2 and d1["shipped_seq"] == 2 and d1["backlog"] == 2

    s2 = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--max-batch", "2", "--now", "2026-12-18T18:11:00Z", "--json",
    )
    assert s2.returncode == 0
    d2 = json.loads(s2.stdout)
    assert d2["shipped_count"] == 2 and d2["shipped_seq"] == 4 and d2["backlog"] == 0

    # Standalone sink verification (without --local)
    v_sink = _run_cli("verify", "--sink", str(sink_file), "--json")
    assert v_sink.returncode == 0
    vs_data = json.loads(v_sink.stdout)
    assert vs_data["ok"] is True and vs_data["sink_count"] == 4

    # Truncating local spool below state.json shipped_seq watermark is caught even without --sink
    spool_file = spool_dir / "spool.jsonl"
    orig_lines = spool_file.read_text(encoding="utf-8").splitlines()
    spool_file.write_text("\n".join(orig_lines[:2]) + "\n", encoding="utf-8")
    v_wm = _run_cli("verify", "--spool-dir", str(spool_dir), "--json")
    assert v_wm.returncode != 0
    assert any(f["kind"] == "local_below_watermark" for f in json.loads(v_wm.stdout)["findings"])

    # Tampered spool line causes status to report health=error and exit 1
    corrupt = json.loads(orig_lines[0])
    corrupt["event"] = "tampered.event"
    spool_file.write_text(json.dumps(corrupt) + "\n", encoding="utf-8")
    st_err = _run_cli("status", "--spool-dir", str(spool_dir), "--json")
    assert st_err.returncode == 1
    assert json.loads(st_err.stdout)["health"] == "error"

    # Symlinked --secret-deny policy is refused
    link_policy = tmp_path / "secret-deny-link.toml"
    link_policy.symlink_to(SECRET_DENY_TOML)
    r_link = _run_cli(
        "emit", "--spool-dir", str(tmp_path / "fresh_spool"),
        "--secret-deny", str(link_policy), "--event", "test.policy_link",
    )
    assert r_link.returncode != 0
    assert "symlink" in r_link.stderr.lower()

