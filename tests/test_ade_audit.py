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


def _stream_dir(spool_dir: Path, host: str, source: str = "ade") -> Path:
    return spool_dir / "streams" / host / source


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

    # Check permissions: 0700 spool & stream dirs, 0600 spool & state files
    sdir = _stream_dir(spool_dir, "testmac", "ade")
    assert stat.S_IMODE(spool_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((spool_dir / "streams").stat().st_mode) == 0o700
    assert stat.S_IMODE(sdir.stat().st_mode) == 0o700
    spool_file = sdir / "spool.jsonl"
    state_file = sdir / "state.json"
    assert stat.S_IMODE(spool_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600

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
    assert stat.S_IMODE((_stream_dir(spool_dir, "mac1", "ade") / "state.json").stat().st_mode) == 0o600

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
    spool_file = _stream_dir(spool_dir, "mac1", "ade") / "spool.jsonl"
    ver = _run_cli("verify", "--local", str(spool_file), "--sink", str(sink_file), "--json")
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
    spool_file = _stream_dir(spool_dir, "mac1", "ade") / "spool.jsonl"
    orig_lines = spool_file.read_text(encoding="utf-8").splitlines()

    s = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:05:00Z",
    )
    assert s.returncode == 0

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

    # 7. Sink as a directory of daily YYYY-MM-DD.jsonl files (compacted local spool + state.json)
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

    spool_file = _stream_dir(spool_dir, "mac1", "ade") / "spool.jsonl"
    spool_raw = spool_file.read_text(encoding="utf-8")

    ship_res = _run_cli(
        "ship",
        "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T17:11:00Z",
        "--json",
    )
    assert ship_res.returncode == 0, ship_res.stderr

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
        "--host", "mac1",
        "--event", "hook.exec",
        "--meta-json", json.dumps({"env": {"X": "Y"}}),
        "--strict-meta",
    )
    assert strict_res.returncode != 0
    assert len(spool_file.read_text(encoding="utf-8").splitlines()) == 0

    # --reason-mode hash and drop (aligned with sudo-secretspec #16)
    r_hash = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--event", "secret.get",
        "--meta-json", json.dumps({"reason": "deploying prod release"}),
        "--reason-mode", "hash", "--json",
    )
    assert r_hash.returncode == 0
    meta_h = json.loads(r_hash.stdout)["meta"]
    assert "reason" not in meta_h
    assert len(meta_h["reason_sha256"]) == 64

    r_drop = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--event", "secret.get",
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
    r1 = _run_cli("emit", "--spool-dir", str(link_dir), "--host", "mac1", "--event", "test.symlink_dir")
    assert r1.returncode != 0
    assert "symlink" in r1.stderr.lower()
    assert not (real_dir / "streams").exists()

    # 2. Symlinked stream spool.jsonl refused (and legacy top-level spool.jsonl refused)
    decoy = tmp_path / "decoy.txt"
    decoy.write_text("untouched\n", encoding="utf-8")
    spool_dir = tmp_path / "spool_file_link"
    sdir = _stream_dir(spool_dir, "mac1", "ade")
    sdir.mkdir(parents=True, mode=0o700)
    (sdir / "spool.jsonl").symlink_to(decoy)
    r2 = _run_cli("emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--event", "test.symlink_file")
    assert r2.returncode != 0
    assert "symlink" in r2.stderr.lower()
    assert decoy.read_text(encoding="utf-8") == "untouched\n"

    # 3. Symlinked state.json refused on status and ship (both root-level and stream-level)
    spool_dir2 = tmp_path / "spool_state_link"
    spool_dir2.mkdir(mode=0o700)
    (spool_dir2 / "state.json").symlink_to(decoy)
    r3 = _run_cli("status", "--spool-dir", str(spool_dir2))
    assert r3.returncode != 0
    assert "symlink" in r3.stderr.lower()

    spool_dir2b = tmp_path / "spool_stream_state_link"
    sdir2b = _stream_dir(spool_dir2b, "mac1", "ade")
    sdir2b.mkdir(parents=True, mode=0o700)
    (sdir2b / "state.json").symlink_to(decoy)
    r3b = _run_cli("status", "--spool-dir", str(spool_dir2b))
    assert r3b.returncode != 0
    assert "symlink" in r3b.stderr.lower()

    # 4. Symlinked spool.lock refused
    spool_dir3 = tmp_path / "spool_lock_link"
    sdir3 = _stream_dir(spool_dir3, "mac1", "ade")
    sdir3.mkdir(parents=True, mode=0o700)
    (sdir3 / "spool.lock").symlink_to(decoy)
    r4 = _run_cli("emit", "--spool-dir", str(spool_dir3), "--host", "mac1", "--event", "test.symlink_lock")
    assert r4.returncode != 0
    assert "symlink" in r4.stderr.lower()

    # 5. Symlinked streams/ directory refused
    spool_dir4 = tmp_path / "spool_streams_link"
    spool_dir4.mkdir(mode=0o700)
    (spool_dir4 / "streams").symlink_to(real_dir)
    r5 = _run_cli("emit", "--spool-dir", str(spool_dir4), "--host", "mac1", "--event", "test.symlink_streams")
    assert r5.returncode != 0
    assert "symlink" in r5.stderr.lower()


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

    # Truncating/rolling back local spool below state.json shipped_seq watermark is caught even without --sink
    spool_file = _stream_dir(spool_dir, "mac1", "ade") / "spool.jsonl"
    orig_lines = sink_file.read_text(encoding="utf-8").splitlines()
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


def test_p1_pinned_watermark_spool_deleted_fails_closed(tmp_path: Path) -> None:
    """P1 (#4980954512): deleting spool.jsonl while state.json survives fails emit, ship, status, and verify."""
    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")

    for idx in range(1, 4):
        r = _run_cli(
            "emit", "--spool-dir", str(spool_dir),
            "--host", "mac1", "--source", "ade",
            "--event", f"wm.del_{idx}",
            "--now", f"2026-12-18T19:0{idx}:00Z",
            "--json",
        )
        assert r.returncode == 0, r.stderr

    # Ship first 2 records so shipped_seq=2, last_seq=3 (unshipped tail present)
    s = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--max-batch", "2",
        "--now", "2026-12-18T19:05:00Z",
        "--json",
    )
    assert s.returncode == 0, s.stderr

    sdir = _stream_dir(spool_dir, "mac1", "ade")
    spool_file = sdir / "spool.jsonl"
    state_file = sdir / "state.json"
    assert state_file.is_file()
    assert spool_file.is_file()

    # Delete spool.jsonl while state.json survives
    spool_file.unlink()

    # emit MUST fail closed and NEVER recreate spool.jsonl or reuse seq=1
    e_res = _run_cli(
        "emit", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--event", "wm.after_delete",
        "--now", "2026-12-18T19:06:00Z",
        "--json",
    )
    assert e_res.returncode != 0, f"emit must fail when spool deleted: {e_res.stdout}"
    assert not spool_file.exists(), "emit must not recreate deleted spool.jsonl"

    # ship MUST fail closed (never return ok=True with 0 shipped)
    sh_res = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T19:07:00Z",
        "--json",
    )
    assert sh_res.returncode != 0, f"ship must fail when spool deleted: {sh_res.stdout}"

    # status MUST report error (exit 1), NEVER healthy / 0 backlog
    st_res = _run_cli(
        "status", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--now", "2026-12-18T19:08:00Z",
        "--json",
    )
    assert st_res.returncode == 1, f"status must fail closed: {st_res.stdout}"
    st_data = json.loads(st_res.stdout)
    assert st_data["health"] == "error"
    assert st_data["chain_ok"] is False

    # verify MUST fail closed
    v_res = _run_cli(
        "verify", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--json",
    )
    assert v_res.returncode != 0
    assert json.loads(v_res.stdout)["ok"] is False

    # Also test deleting a fully-shipped (compacted 0-byte) spool.jsonl
    spool_dir2 = tmp_path / "spool_compacted_del"
    sub2 = tmp_path / "sub2"
    sub2.mkdir(exist_ok=True)
    ok_script2, sink_file2 = _write_fake_sink(sub2, mode="append")
    r_c = _run_cli(
        "emit", "--spool-dir", str(spool_dir2),
        "--host", "mac1", "--source", "ade",
        "--event", "wm.compacted_1", "--now", "2026-12-18T19:10:00Z",
    )
    assert r_c.returncode == 0
    s_c = _run_cli(
        "ship", "--spool-dir", str(spool_dir2),
        "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script2, sink_file2),
        "--now", "2026-12-18T19:11:00Z",
    )
    assert s_c.returncode == 0
    (_stream_dir(spool_dir2, "mac1", "ade") / "spool.jsonl").unlink()
    assert _run_cli(
        "emit", "--spool-dir", str(spool_dir2),
        "--host", "mac1", "--source", "ade",
        "--event", "wm.compacted_after_del", "--now", "2026-12-18T19:12:00Z",
    ).returncode != 0
    assert _run_cli(
        "ship", "--spool-dir", str(spool_dir2),
        "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script2, sink_file2),
        "--now", "2026-12-18T19:13:00Z",
    ).returncode != 0
    st_c = _run_cli(
        "status", "--spool-dir", str(spool_dir2),
        "--host", "mac1", "--source", "ade",
        "--now", "2026-12-18T19:14:00Z", "--json",
    )
    assert st_c.returncode == 1
    assert json.loads(st_c.stdout)["health"] == "error"


def test_p1_pinned_watermark_spool_truncated_below_shipped_fails_closed(tmp_path: Path) -> None:
    """P1 (#4980954512): truncating spool below shipped_seq/last_seq or replacing with rolled-back seq fails emit/ship/status."""
    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")

    emitted = []
    for idx in range(1, 5):
        r = _run_cli(
            "emit", "--spool-dir", str(spool_dir),
            "--host", "mac1", "--source", "ade",
            "--event", f"wm.trunc_{idx}",
            "--now", f"2026-12-18T19:2{idx}:00Z",
            "--json",
        )
        assert r.returncode == 0, r.stderr
        emitted.append(json.loads(r.stdout))

    # Ship first 3 records -> shipped_seq=3, checkpoint_seq=3, last_seq=4
    s = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--max-batch", "3",
        "--now", "2026-12-18T19:25:00Z",
        "--json",
    )
    assert s.returncode == 0, s.stderr

    sdir = _stream_dir(spool_dir, "mac1", "ade")
    spool_file = sdir / "spool.jsonl"
    state_file = sdir / "state.json"

    # Case 1: Roll back spool to [seq 1, seq 2] (valid genesis chain, but below shipped_seq=3!)
    sink_lines = sink_file.read_text(encoding="utf-8").splitlines()
    spool_file.write_text("\n".join(sink_lines[:2]) + "\n", encoding="utf-8")

    # Even if state.json had checkpoint_seq=0 (uncompacted rollback simulation), still MUST fail closed!
    state_orig = json.loads(state_file.read_text(encoding="utf-8"))
    state_uncompacted = dict(state_orig)
    state_uncompacted["checkpoint_seq"] = 0
    state_uncompacted["checkpoint_hash"] = "0" * 64
    state_file.write_text(json.dumps(state_uncompacted, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    for cmd in (
        ("emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--event", "wm.reuse_seq", "--now", "2026-12-18T19:26:00Z"),
        ("ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file), "--now", "2026-12-18T19:27:00Z"),
        ("status", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--now", "2026-12-18T19:28:00Z", "--json"),
        ("verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--json"),
    ):
        res = _run_cli(*cmd)
        assert res.returncode != 0, f"{cmd[0]} must fail on tail truncation below shipped_seq: {res.stdout}"
        if cmd[0] == "status":
            assert json.loads(res.stdout)["health"] == "error"

    # Case 2: Restore compacted state (checkpoint_seq=3, last_seq=4) and truncate spool to empty (0 bytes)
    state_file.write_text(json.dumps(state_orig, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    spool_file.write_text("", encoding="utf-8")
    for cmd in (
        ("emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--event", "wm.after_trunc", "--now", "2026-12-18T19:29:00Z"),
        ("ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file), "--now", "2026-12-18T19:30:00Z"),
        ("status", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--now", "2026-12-18T19:31:00Z", "--json"),
        ("verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--json"),
    ):
        res = _run_cli(*cmd)
        assert res.returncode != 0, f"{cmd[0]} must fail when unshipped tail truncated: {res.stdout}"
        if cmd[0] == "status":
            assert json.loads(res.stdout)["health"] == "error"


def test_p2_host_source_chain_isolation(tmp_path: Path) -> None:
    """P2 (#4980954493): ade and tendcf sharing one --spool-dir maintain independent genesis chains."""
    spool_dir = tmp_path / "shared_spool"
    ade_dir = tmp_path / "ade_sink"
    tendcf_dir = tmp_path / "tendcf_sink"
    ade_dir.mkdir()
    tendcf_dir.mkdir()
    ade_script, ade_sink = _write_fake_sink(ade_dir, mode="append")
    tendcf_script, tendcf_sink = _write_fake_sink(tendcf_dir, mode="append")

    # Interleaved emits for (mac1, ade), (mac1, tendcf), and (mac2, ade) into the SAME spool_dir
    a1 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "git_guard.refusal", "--now", "2026-12-18T20:00:00Z", "--json",
    ).stdout)
    t1 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "tendcf",
        "--event", "compliance.check", "--now", "2026-12-18T20:01:00Z", "--json",
    ).stdout)
    a2 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "hook.exec", "--now", "2026-12-18T20:02:00Z", "--json",
    ).stdout)
    t2 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "tendcf",
        "--event", "compliance.drift", "--now", "2026-12-18T20:03:00Z", "--json",
    ).stdout)
    m2 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac2", "--source", "ade",
        "--event", "shipper.heartbeat", "--now", "2026-12-18T20:04:00Z", "--json",
    ).stdout)

    # Completely independent genesis chains starting at seq=1, prev_hash=GENESIS
    genesis = "0" * 64
    assert a1["seq"] == 1 and a1["prev_hash"] == genesis
    assert a2["seq"] == 2 and a2["prev_hash"] == a1["entry_hash"]
    assert t1["seq"] == 1 and t1["prev_hash"] == genesis
    assert t2["seq"] == 2 and t2["prev_hash"] == t1["entry_hash"]
    assert m2["seq"] == 1 and m2["prev_hash"] == genesis
    assert a1["entry_hash"] != t1["entry_hash"]

    # Ambiguous ship without --host/--source MUST fail closed when multiple streams exist
    ambig = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--sink-cmd-json", _sink_cmd_json(ade_script, ade_sink),
        "--now", "2026-12-18T20:05:00Z", "--json",
    )
    assert ambig.returncode != 0

    # Ship each stream independently
    s_ade = _run_cli(
        "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ade_script, ade_sink),
        "--now", "2026-12-18T20:05:00Z", "--json",
    )
    assert s_ade.returncode == 0, s_ade.stderr
    assert json.loads(s_ade.stdout)["shipped_count"] == 2

    s_tendcf = _run_cli(
        "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "tendcf",
        "--sink-cmd-json", _sink_cmd_json(tendcf_script, tendcf_sink),
        "--now", "2026-12-18T20:06:00Z", "--json",
    )
    assert s_tendcf.returncode == 0, s_tendcf.stderr
    assert json.loads(s_tendcf.stdout)["shipped_count"] == 2

    # Each sink received ONLY its own stream
    ade_records = [json.loads(ln) for ln in ade_sink.read_text(encoding="utf-8").splitlines()]
    tendcf_records = [json.loads(ln) for ln in tendcf_sink.read_text(encoding="utf-8").splitlines()]
    assert [(r["host"], r["source"], r["seq"]) for r in ade_records] == [("mac1", "ade", 1), ("mac1", "ade", 2)]
    assert [(r["host"], r["source"], r["seq"]) for r in tendcf_records] == [("mac1", "tendcf", 1), ("mac1", "tendcf", 2)]

    # Verify each stream independently against its own sink
    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink", str(ade_sink), "--json",
    ).returncode == 0
    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "tendcf",
        "--sink", str(tendcf_sink), "--json",
    ).returncode == 0
    # Cross-verifying ade against tendcf sink MUST fail
    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink", str(tendcf_sink), "--json",
    ).returncode != 0

    # Aggregate verify & status across all streams in spool_dir
    v_all = _run_cli("verify", "--spool-dir", str(spool_dir), "--json")
    assert v_all.returncode == 0, v_all.stderr
    assert json.loads(v_all.stdout)["ok"] is True

    st_all = _run_cli("status", "--spool-dir", str(spool_dir), "--now", "2026-12-18T20:07:00Z", "--json")
    assert st_all.returncode == 0, st_all.stderr
    st_all_data = json.loads(st_all.stdout)
    assert st_all_data["backlog"] == 1  # only mac2/ade has 1 unshipped record
    assert len(st_all_data["streams"]) == 3

    # Unsafe host/source path traversal tokens MUST be rejected
    for bad in ("../evil", "a/b", "foo:bar", "..", "."):
        assert _run_cli("emit", "--spool-dir", str(spool_dir), "--host", bad, "--event", "test.bad").returncode != 0
        assert _run_cli("emit", "--spool-dir", str(spool_dir), "--source", bad, "--event", "test.bad").returncode != 0

    # Injecting a foreign-source record into a stream's spool MUST be caught
    sys.path.insert(0, str(REPO_ROOT / "bin"))
    import ade_audit  # noqa: E402

    mac2_spool = _stream_dir(spool_dir, "mac2", "ade") / "spool.jsonl"
    rec = json.loads(mac2_spool.read_text(encoding="utf-8").splitlines()[0])
    rec["source"] = "tendcf"
    rec["entry_hash"] = ade_audit.compute_entry_hash(rec)
    mac2_spool.write_text(json.dumps(rec, sort_keys=True) + "\n", encoding="utf-8")
    assert _run_cli("verify", "--spool-dir", str(spool_dir), "--host", "mac2", "--source", "ade").returncode != 0
    assert _run_cli("status", "--spool-dir", str(spool_dir), "--host", "mac2", "--source", "ade").returncode == 1
    assert _run_cli("emit", "--spool-dir", str(spool_dir), "--host", "mac2", "--source", "ade", "--event", "x").returncode != 0


def test_p2_compacted_bounded_spool_and_tamper_detection(tmp_path: Path) -> None:
    """P2 (#4980954524): ship compacts delivered records to 0 bytes; next emit continues at seq+1; tamper still caught."""
    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")

    entries = []
    for idx in range(1, 6):
        r = _run_cli(
            "emit", "--spool-dir", str(spool_dir),
            "--host", "mac1", "--source", "ade",
            "--event", f"compact.e{idx}",
            "--now", f"2026-12-18T21:0{idx}:00Z",
            "--json",
        )
        assert r.returncode == 0, r.stderr
        entries.append(json.loads(r.stdout))

    sdir = _stream_dir(spool_dir, "mac1", "ade")
    spool_file = sdir / "spool.jsonl"
    state_file = sdir / "state.json"
    assert len(spool_file.read_text(encoding="utf-8").splitlines()) == 5

    # Ship all 5 -> active spool MUST be compacted to 0 bytes!
    s1 = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T21:06:00Z",
        "--json",
    )
    assert s1.returncode == 0, s1.stderr
    assert spool_file.is_file()
    assert spool_file.stat().st_size == 0, "delivered spool must be compacted to 0 bytes"
    assert stat.S_IMODE(spool_file.stat().st_mode) == 0o600

    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert state["checkpoint_seq"] == 5
    assert state["checkpoint_hash"] == entries[4]["entry_hash"]
    assert state["shipped_seq"] == 5
    assert state["shipped_hash"] == entries[4]["entry_hash"]
    assert state["last_seq"] == 5
    assert state["last_hash"] == entries[4]["entry_hash"]

    # Verify passes cleanly on 0-byte compacted spool against sink
    v0 = _run_cli(
        "verify", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink", str(sink_file), "--json",
    )
    assert v0.returncode == 0, v0.stderr
    assert json.loads(v0.stdout)["ok"] is True

    # Emit 6th & 7th events -> seamlessly continues from checkpoint_seq=5 with bounded 2-line spool
    e6 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--event", "compact.e6", "--now", "2026-12-18T21:07:00Z", "--json",
    ).stdout)
    assert e6["seq"] == 6
    assert e6["prev_hash"] == entries[4]["entry_hash"]
    assert len(spool_file.read_text(encoding="utf-8").splitlines()) == 1

    e7 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--event", "compact.e7", "--now", "2026-12-18T21:08:00Z", "--json",
    ).stdout)
    assert e7["seq"] == 7
    assert e7["prev_hash"] == e6["entry_hash"]
    assert len(spool_file.read_text(encoding="utf-8").splitlines()) == 2

    # Partial ship (--max-batch 1) compacts seq 6, leaves ONLY seq 7 in spool.jsonl
    s_part = _run_cli(
        "ship", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--max-batch", "1", "--now", "2026-12-18T21:09:00Z", "--json",
    )
    assert s_part.returncode == 0, s_part.stderr
    rem_lines = spool_file.read_text(encoding="utf-8").splitlines()
    assert len(rem_lines) == 1
    assert json.loads(rem_lines[0])["seq"] == 7

    # Verify with compacted spool + 1 unshipped tail against sink (seq 1..6) passes
    v_tail = _run_cli(
        "verify", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink", str(sink_file), "--json",
    )
    assert v_tail.returncode == 0, v_tail.stderr
    vt_data = json.loads(v_tail.stdout)
    assert vt_data["ok"] is True
    assert vt_data["sink_count"] == 6
    assert vt_data["local_count"] == 1
    assert vt_data["unshipped_tail"] == 1

    # Tamper A: editing sink record 2 (even recomputing forged chain 2..6) is caught via checkpoint_hash!
    sys.path.insert(0, str(REPO_ROOT / "bin"))
    import ade_audit  # noqa: E402

    orig_sink = sink_file.read_text(encoding="utf-8")
    forged_sink_recs = [json.loads(ln) for ln in orig_sink.splitlines()]
    forged_sink_recs[1]["event"] = "forged.sink.edit"
    prev = forged_sink_recs[0]["entry_hash"]
    for rec in forged_sink_recs[1:]:
        rec["prev_hash"] = prev
        rec["entry_hash"] = ade_audit.compute_entry_hash(rec)
        prev = rec["entry_hash"]
    forged_sink = tmp_path / "forged_sink.jsonl"
    forged_sink.write_text("\n".join(json.dumps(r, sort_keys=True) for r in forged_sink_recs) + "\n", encoding="utf-8")
    v_forged_sink = _run_cli(
        "verify", "--spool-dir", str(spool_dir),
        "--host", "mac1", "--source", "ade",
        "--sink", str(forged_sink), "--json",
    )
    assert v_forged_sink.returncode != 0
    assert json.loads(v_forged_sink.stdout)["ok"] is False

    # Tamper B: editing unshipped local record (seq 7) is caught by verify, emit, ship, status
    orig_spool = spool_file.read_text(encoding="utf-8")
    edited_rec = json.loads(orig_spool.splitlines()[0])
    edited_rec["event"] = "tampered.unshipped"
    spool_file.write_text(json.dumps(edited_rec, sort_keys=True) + "\n", encoding="utf-8")
    assert _run_cli("verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--sink", str(sink_file)).returncode != 0
    assert _run_cli("emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--event", "x").returncode != 0
    assert _run_cli("ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file)).returncode != 0
    assert _run_cli("status", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade").returncode == 1

    # Restore spool, Tamper C: forging checkpoint_hash in state.json is caught by verify, emit, ship, status
    spool_file.write_text(orig_spool, encoding="utf-8")
    bad_state = json.loads(state_file.read_text(encoding="utf-8"))
    bad_state["checkpoint_hash"] = "f" * 64
    bad_state["shipped_hash"] = "f" * 64
    state_file.write_text(json.dumps(bad_state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    assert _run_cli("verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--sink", str(sink_file)).returncode != 0
    assert _run_cli("emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--event", "x").returncode != 0
    assert _run_cli("ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file)).returncode != 0
    assert _run_cli("status", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade").returncode == 1


def test_torn_tail_recovery_unpinned_and_fail_closed_when_pinned(tmp_path: Path) -> None:
    """MEDIUM 1: unpinned torn final line recovers via audit.torn_tail; pinned torn line fails closed."""
    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")

    # Emit 2 committed entries (state.last_seq == 2)
    e1 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "torn.e1", "--now", "2026-12-18T22:00:00Z", "--json",
    ).stdout)
    e2 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "torn.e2", "--now", "2026-12-18T22:01:00Z", "--json",
    ).stdout)
    assert e1["seq"] == 1 and e2["seq"] == 2

    sdir = _stream_dir(spool_dir, "mac1", "ade")
    spool_file = sdir / "spool.jsonl"

    # Case A: simulate crash mid-append of seq 3 (partial JSON line without trailing newline; state.last_seq is still 2)
    partial_tail = b'{"schema":"ade-audit-event-v1","seq":3,"event":"torn.crashed'
    with spool_file.open("ab") as fh:
        fh.write(partial_tail)

    # Next emit MUST recover by truncating torn tail, emitting audit.torn_tail at seq 3, then new event at seq 4
    e4_res = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "torn.after_recover", "--now", "2026-12-18T22:02:00Z", "--json",
    )
    assert e4_res.returncode == 0, f"emit should recover unpinned torn tail: {e4_res.stderr}"
    e4 = json.loads(e4_res.stdout)
    assert e4["seq"] == 4

    records = [json.loads(ln) for ln in spool_file.read_text(encoding="utf-8").splitlines()]
    assert [r["seq"] for r in records] == [1, 2, 3, 4]
    assert records[2]["event"] == "audit.torn_tail"
    assert records[2]["meta"]["dropped_bytes"] == len(partial_tail)
    assert records[2]["prev_hash"] == e2["entry_hash"]
    assert records[3]["prev_hash"] == records[2]["entry_hash"]
    assert _run_cli("verify", "--spool-dir", str(spool_dir), "--json").returncode == 0

    # Case B: zero-filled ext4 power-loss tail (no trailing newline, seq == state.last_seq + 1) recovered by ship!
    zero_tail = b"\x00" * 37
    with spool_file.open("ab") as fh:
        fh.write(zero_tail)

    sh_res = _run_cli(
        "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T22:03:00Z", "--json",
    )
    assert sh_res.returncode == 0, f"ship should recover unpinned zero-filled torn tail: {sh_res.stderr}"
    sh_data = json.loads(sh_res.stdout)
    assert sh_data["shipped_count"] == 5
    assert sh_data["shipped_seq"] == 5

    sink_records = [json.loads(ln) for ln in sink_file.read_text(encoding="utf-8").splitlines()]
    assert [r["seq"] for r in sink_records] == [1, 2, 3, 4, 5]
    assert sink_records[4]["event"] == "audit.torn_tail"
    assert sink_records[4]["meta"]["dropped_bytes"] == 37
    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink", str(sink_file), "--json",
    ).returncode == 0

    # Case C: corrupt line WITH trailing newline MUST still fail closed (not a torn write)
    with spool_file.open("ab") as fh:
        fh.write(b'{"broken": true\n')
    assert _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "torn.should_fail_nl", "--now", "2026-12-18T22:04:00Z",
    ).returncode != 0
    assert _run_cli(
        "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T22:04:00Z",
    ).returncode != 0

    # Case D: a torn line whose seq IS ALREADY PINNED by state.json MUST fail closed!
    spool_dir2 = tmp_path / "spool_pinned"
    sub2 = tmp_path / "sub_pinned"
    sub2.mkdir()
    ok_script2, sink_file2 = _write_fake_sink(sub2, mode="append")
    for idx in range(1, 4):
        assert _run_cli(
            "emit", "--spool-dir", str(spool_dir2), "--host", "mac1", "--source", "ade",
            "--event", f"pinned.e{idx}", "--now", f"2026-12-18T22:1{idx}:00Z",
        ).returncode == 0
    spool_file2 = _stream_dir(spool_dir2, "mac1", "ade") / "spool.jsonl"
    raw = spool_file2.read_bytes()
    # Truncate last 40 bytes of already-pinned seq 3 -> state.last_seq is 3, prefix only reaches seq 2!
    spool_file2.write_bytes(raw[:-40])

    assert _run_cli(
        "emit", "--spool-dir", str(spool_dir2), "--host", "mac1", "--source", "ade",
        "--event", "pinned.after_trunc", "--now", "2026-12-18T22:15:00Z",
    ).returncode != 0
    assert _run_cli(
        "ship", "--spool-dir", str(spool_dir2), "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script2, sink_file2),
        "--now", "2026-12-18T22:16:00Z",
    ).returncode != 0


def test_enospc_partial_write_rolls_back_and_raises_audit_error(tmp_path: Path, monkeypatch) -> None:
    """MEDIUM 1: ENOSPC after a partial os.write raises AuditError and truncates back to pre-append size."""
    import errno as _errno

    sys.path.insert(0, str(REPO_ROOT / "bin"))
    import ade_audit  # noqa: E402

    spool_dir = tmp_path / "spool"
    e1 = ade_audit.emit_event(spool_dir=spool_dir, event="enospc.e1", host="mac1", source="ade")
    spool_file = _stream_dir(spool_dir, "mac1", "ade") / "spool.jsonl"
    before_bytes = spool_file.read_bytes()

    real_write = os.write
    calls = {"n": 0}

    def flaky_write(fd: int, data: bytes) -> int:
        calls["n"] += 1
        if calls["n"] == 1:
            # Write partial chunk (12 bytes), then fail with ENOSPC on next write
            return real_write(fd, bytes(data[:12]))
        raise OSError(_errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "write", flaky_write)
    try:
        try:
            ade_audit.emit_event(spool_dir=spool_dir, event="enospc.fail", host="mac1", source="ade")
            raise AssertionError("expected AuditError on ENOSPC")
        except ade_audit.AuditError as exc:
            assert "space" in str(exc).lower() or "append" in str(exc).lower()
    finally:
        monkeypatch.setattr(os, "write", real_write)

    # Spool MUST be rolled back cleanly to pre-append bytes
    assert spool_file.read_bytes() == before_bytes
    # Subsequent emit succeeds cleanly at seq 2
    e2 = ade_audit.emit_event(spool_dir=spool_dir, event="enospc.e2", host="mac1", source="ade")
    assert e2["seq"] == 2
    assert e2["prev_hash"] == e1["entry_hash"]
    assert ade_audit.verify_logs(spool_dir=spool_dir)["ok"] is True


def test_expanded_redaction_probes_and_argv0_only_mode(tmp_path: Path) -> None:
    """MEDIUM 2: credential CLI flags, X-*-Token headers, sh -c scrubbing, other-user homes, and --argv0-only."""
    sys.path.insert(0, str(REPO_ROOT / "bin"))
    import ade_audit  # noqa: E402

    policy = ade_audit.load_secret_deny_policy(SECRET_DENY_TOML)
    pw = "".join(["Synthetic", "Pass", "9981"])
    tok = "".join(["Synthetic", "Tok", "7742"])
    hdr_val = "".join(["Synthetic", "Hdr", "5519"])

    cases = [
        (["curl", "-u", f"alice:{pw}", "https://api.example.com"], pw),
        (["curl", "--user", f"alice:{pw}", "https://api.example.com"], pw),
        (["curl", f"--user=alice:{pw}", "https://api.example.com"], pw),
        (["mysql", "-uroot", f"-p{pw}"], pw),
        (["sshpass", "-p", pw, "ssh", "host.example"], pw),
        (["docker", "login", "-u", "alice", "-p", pw], pw),
        (["gh", "auth", "login", "--with-token", tok], tok),
        (["openssl", "enc", "-pass", f"pass:{pw}"], pw),
        (["gpg", "--passphrase", pw, "-d", "file.gpg"], pw),
        (["sh", "-c", f"echo {pw} | sudo -S ls"], pw),
        (["bash", "-lc", f"export API_KEY={tok} && run"], tok),
        (["curl", "-H", f"X-Custom-Token: {hdr_val}", "https://api.example.com"], hdr_val),
        (["curl", "-H", f"X-Service-Key: {hdr_val}", "https://api.example.com"], hdr_val),
        (["cat", "/home/otheruser/.aws/credentials"], "/home/otheruser/.aws/credentials"),
        (["cat", "/Users/otheruser/.ssh/id_ed25519"], "/Users/otheruser/.ssh/id_ed25519"),
        (["cat", "/root/.netrc"], "/root/.netrc"),
    ]
    for raw_argv, forbidden_substr in cases:
        redacted = ade_audit.redact_argv(raw_argv, policy)
        joined = " ".join(redacted)
        assert forbidden_substr not in joined, f"{forbidden_substr!r} leaked in {redacted!r} for {raw_argv!r}"

    # Allow-listed path in another user's home is preserved
    allowed_other = ade_audit.redact_argv(["cat", "/Users/otheruser/.ssh/known_hosts"], policy)
    assert allowed_other == ["cat", "/Users/otheruser/.ssh/known_hosts"]

    # CLI --argv0-only and --argv-mode drop keep secret arguments completely off the spool
    spool_dir = tmp_path / "spool"
    r_argv0 = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--event", "hook.exec",
        "--argv-json", json.dumps(["custom-cli", "positional-secret-val", pw]),
        "--argv0-only", "--now", "2026-12-18T22:20:00Z", "--json",
    )
    assert r_argv0.returncode == 0, r_argv0.stderr
    m0 = json.loads(r_argv0.stdout)["meta"]
    assert m0["argv"] == ["custom-cli"]
    assert pw not in r_argv0.stdout

    r_drop = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--event", "hook.exec",
        "--argv-json", json.dumps(["custom-cli", pw]),
        "--argv-mode", "drop", "--now", "2026-12-18T22:21:00Z", "--json",
    )
    assert r_drop.returncode == 0, r_drop.stderr
    md = json.loads(r_drop.stdout)["meta"]
    assert "argv" not in md
    assert pw not in r_drop.stdout


def test_openssl_passin_passout_and_redis_cli_auth_redaction() -> None:
    """#1628 follow-up: OpenSSL -passin/-passout and redis-cli -a are redacted; unrelated -a flags stay intact."""
    sys.path.insert(0, str(REPO_ROOT / "bin"))
    import ade_audit  # noqa: E402

    policy = ade_audit.load_secret_deny_policy(SECRET_DENY_TOML)
    pw_in = "".join(["Synthetic", "PassIn", "4182"])
    pw_out = "".join(["Synthetic", "PassOut", "6391"])
    pw_redis = "".join(["Synthetic", "RedisAuth", "8504"])

    # OpenSSL -passin / -passout (separate arg, = form, env: form, and nested in sh -c)
    res_in = ade_audit.redact_argv(["openssl", "pkey", "-in", "pub.pem", "-passin", f"pass:{pw_in}"], policy)
    assert res_in == ["openssl", "pkey", "-in", "pub.pem", "-passin", "[REDACTED]"]
    assert pw_in not in " ".join(res_in)

    res_out = ade_audit.redact_argv(["openssl", "pkcs12", "-export", "-passout", f"pass:{pw_out}"], policy)
    assert res_out == ["openssl", "pkcs12", "-export", "-passout", "[REDACTED]"]
    assert pw_out not in " ".join(res_out)

    res_eq = ade_audit.redact_argv(
        ["openssl", "enc", f"-passin=pass:{pw_in}", f"-passout=pass:{pw_out}"],
        policy,
    )
    assert res_eq == ["openssl", "enc", "-passin=[REDACTED]", "-passout=[REDACTED]"]
    assert pw_in not in " ".join(res_eq)
    assert pw_out not in " ".join(res_eq)

    res_env = ade_audit.redact_argv(["openssl", "rsa", "-passin", "env:CERT_PASS"], policy)
    assert res_env == ["openssl", "rsa", "-passin", "[REDACTED]"]

    res_sh_ssl = ade_audit.redact_argv(["sh", "-c", f"openssl rsa -passin pass:{pw_in} -passout pass:{pw_out}"], policy)
    assert pw_in not in " ".join(res_sh_ssl)
    assert pw_out not in " ".join(res_sh_ssl)

    # redis-cli / valkey-cli -a (separate, attached, --pass, wrapped, and nested in sh -c)
    res_r_sep = ade_audit.redact_argv(["redis-cli", "-h", "127.0.0.1", "-a", pw_redis, "PING"], policy)
    assert res_r_sep == ["redis-cli", "-h", "127.0.0.1", "-a", "[REDACTED]", "PING"]
    assert pw_redis not in " ".join(res_r_sep)

    res_r_att = ade_audit.redact_argv(["redis-cli", f"-a{pw_redis}", "PING"], policy)
    assert res_r_att == ["redis-cli", "-a[REDACTED]", "PING"]
    assert pw_redis not in " ".join(res_r_att)

    res_r_pass = ade_audit.redact_argv(["redis-cli", "--pass", pw_redis, "PING"], policy)
    assert res_r_pass == ["redis-cli", "--pass", "[REDACTED]", "PING"]
    assert pw_redis not in " ".join(res_r_pass)

    res_r_wrap = ade_audit.redact_argv(["sudo", "redis-cli", "-a", pw_redis, "PING"], policy)
    assert res_r_wrap == ["sudo", "redis-cli", "-a", "[REDACTED]", "PING"]
    assert pw_redis not in " ".join(res_r_wrap)

    res_valkey = ade_audit.redact_argv(["valkey-cli", "-a", pw_redis, "PING"], policy)
    assert res_valkey == ["valkey-cli", "-a", "[REDACTED]", "PING"]

    res_sh_redis = ade_audit.redact_argv(["sh", "-c", f"redis-cli -a {pw_redis} PING"], policy)
    assert pw_redis not in " ".join(res_sh_redis)

    # Negative tests: non-secret -a / -a* flags on unrelated tools stay completely intact
    assert ade_audit.redact_argv(["ls", "-a", "/tmp"], policy) == ["ls", "-a", "/tmp"]
    assert ade_audit.redact_argv(["git", "commit", "-a", "-m", "update docs"], policy) == [
        "git", "commit", "-a", "-m", "update docs",
    ]
    assert ade_audit.redact_argv(["git", "commit", "-am", "update docs"], policy) == [
        "git", "commit", "-am", "update docs",
    ]
    assert ade_audit.redact_argv(["cp", "-a", "src", "dst"], policy) == ["cp", "-a", "src", "dst"]


def test_canonical_json_rejects_nan_infinity_and_floats(tmp_path: Path) -> None:
    """LOW 3: NaN, Infinity, and floats are rejected so poison lines never enter the spool."""
    spool_dir = tmp_path / "spool"
    for bad_meta in (
        '{"exit_code": NaN}',
        '{"exit_code": Infinity}',
        '{"exit_code": -Infinity}',
        '{"exit_code": 1.5}',
    ):
        res = _run_cli(
            "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--event", "bad.num",
            "--meta-json", bad_meta, "--json",
        )
        assert res.returncode != 0, f"expected rejection for {bad_meta}: {res.stdout}"

    # Spool must remain clean (no poison lines written)
    spool_file = _stream_dir(spool_dir, "mac1", "ade") / "spool.jsonl"
    assert not spool_file.exists() or spool_file.read_text(encoding="utf-8") == ""


def test_preexisting_permissive_spool_dir_tightened_to_0700(tmp_path: Path) -> None:
    """LOW 6: pre-existing 0755 spool directory is tightened to 0700 on emit."""
    spool_dir = tmp_path / "preexisting_spool"
    spool_dir.mkdir(mode=0o755)
    os.chmod(spool_dir, 0o755)
    assert stat.S_IMODE(spool_dir.stat().st_mode) == 0o755

    res = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--event", "perm.check",
        "--now", "2026-12-18T22:30:00Z", "--json",
    )
    assert res.returncode == 0, res.stderr
    assert stat.S_IMODE(spool_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(_stream_dir(spool_dir, "mac1", "ade").stat().st_mode) == 0o700


def test_concurrent_emit_not_blocked_by_slow_ship_and_survives_compaction(tmp_path: Path) -> None:
    """LOW 4 & LOW 8: emit runs concurrently during slow ship without blocking; new event survives compaction."""
    import threading
    import time as _time

    spool_dir = tmp_path / "spool"
    sink_file = tmp_path / "slow_sink.jsonl"
    started_flag = tmp_path / "sink_started.flag"
    release_flag = tmp_path / "sink_release.flag"

    slow_sink = tmp_path / "slow_sink.py"
    slow_sink.write_text(
        "import sys, time\n"
        "from pathlib import Path\n"
        f"started = Path({str(started_flag)!r})\n"
        f"release = Path({str(release_flag)!r})\n"
        f"out = Path({str(sink_file)!r})\n"
        "data = sys.stdin.buffer.read()\n"
        "started.write_text('go', encoding='utf-8')\n"
        "deadline = time.monotonic() + 5.0\n"
        "while not release.exists() and time.monotonic() < deadline:\n"
        "    time.sleep(0.02)\n"
        "with out.open('ab') as fh:\n"
        "    fh.write(data)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    slow_sink.chmod(0o700)

    # Emit initial 2 entries
    for idx in (1, 2):
        assert _run_cli(
            "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
            "--event", f"conc.init_{idx}", "--now", f"2026-12-18T22:4{idx}:00Z",
        ).returncode == 0

    ship_result: dict[str, subprocess.CompletedProcess] = {}

    def run_ship() -> None:
        ship_result["res"] = _run_cli(
            "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
            "--sink-cmd-json", json.dumps([sys.executable, str(slow_sink)]),
            "--now", "2026-12-18T22:45:00Z", "--json",
        )

    t = threading.Thread(target=run_ship)
    t.start()

    # Wait until fake sink is actively running (ship is mid-subprocess)
    deadline = _time.monotonic() + 5.0
    while not started_flag.exists() and _time.monotonic() < deadline:
        _time.sleep(0.02)
    assert started_flag.exists(), "slow sink never started"

    # Emit seq 3 WHILE ship is still blocked in slow_sink -> MUST complete immediately without deadlock/stall!
    t0 = _time.monotonic()
    e3_res = _run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "conc.during_ship", "--now", "2026-12-18T22:46:00Z", "--json",
    )
    emit_elapsed = _time.monotonic() - t0
    # Release slow sink so ship finishes
    release_flag.write_text("done", encoding="utf-8")
    t.join(timeout=10.0)

    assert e3_res.returncode == 0, e3_res.stderr
    assert emit_elapsed < 2.0, f"emit stalled waiting for ship subprocess ({emit_elapsed:.2f}s)"
    assert json.loads(e3_res.stdout)["seq"] == 3

    sh1 = ship_result["res"]
    assert sh1.returncode == 0, sh1.stderr
    sh1_data = json.loads(sh1.stdout)
    assert sh1_data["shipped_count"] == 2
    assert sh1_data["shipped_seq"] == 2
    assert sh1_data["backlog"] == 1

    # seq 3 MUST survive compaction in spool.jsonl and ship cleanly on the second ship
    sh2 = _run_cli(
        "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", json.dumps([sys.executable, str(slow_sink)]),
        "--now", "2026-12-18T22:47:00Z", "--json",
    )
    assert sh2.returncode == 0, sh2.stderr
    sh2_data = json.loads(sh2.stdout)
    assert sh2_data["shipped_count"] == 1
    assert sh2_data["shipped_seq"] == 3
    assert sh2_data["backlog"] == 0

    sink_recs = [json.loads(ln) for ln in sink_file.read_text(encoding="utf-8").splitlines()]
    assert [r["seq"] for r in sink_recs] == [1, 2, 3]
    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink", str(sink_file), "--json",
    ).returncode == 0


def test_crash_recovery_between_ship_compaction_steps(tmp_path: Path) -> None:
    """LOW 8: simulated crashes after ship step 1 and step 2 recover cleanly without data loss or tamper false-positives."""
    spool_dir = tmp_path / "spool"
    ok_script, sink_file = _write_fake_sink(tmp_path, mode="append")

    entries = []
    for idx in range(1, 4):
        res = _run_cli(
            "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
            "--event", f"crash.e{idx}", "--now", f"2026-12-18T22:5{idx}:00Z", "--json",
        )
        assert res.returncode == 0, res.stderr
        entries.append(json.loads(res.stdout))

    sdir = _stream_dir(spool_dir, "mac1", "ade")
    spool_file = sdir / "spool.jsonl"
    state_file = sdir / "state.json"
    orig_spool_lines = spool_file.read_text(encoding="utf-8").splitlines()

    # Simulate sink having received seq 1..2
    sink_file.write_text("\n".join(orig_spool_lines[:2]) + "\n", encoding="utf-8")

    # Crash A: right after Step 1 (shipped_seq=2 & pending_checkpoint_seq=2 saved, spool.jsonl NOT yet compacted)
    st = json.loads(state_file.read_text(encoding="utf-8"))
    st["shipped_seq"] = 2
    st["shipped_hash"] = entries[1]["entry_hash"]
    st["pending_checkpoint_seq"] = 2
    st["pending_checkpoint_hash"] = entries[1]["entry_hash"]
    state_file.write_text(json.dumps(st, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink", str(sink_file), "--json",
    ).returncode == 0
    sh_a = _run_cli(
        "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T22:55:00Z", "--json",
    )
    assert sh_a.returncode == 0, sh_a.stderr
    assert json.loads(sh_a.stdout)["shipped_count"] == 1  # only seq 3 shipped (no duplicates!)
    assert [json.loads(ln)["seq"] for ln in sink_file.read_text(encoding="utf-8").splitlines()] == [1, 2, 3]

    # Crash B: right after Step 2 (spool.jsonl replaced with seq 5 only, checkpoint_seq still 3, pending_checkpoint_seq=4)
    e4 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "crash.e4", "--now", "2026-12-18T22:56:00Z", "--json",
    ).stdout)
    e5 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "crash.e5", "--now", "2026-12-18T22:57:00Z", "--json",
    ).stdout)
    spool_lines_45 = spool_file.read_text(encoding="utf-8").splitlines()
    with sink_file.open("a", encoding="utf-8") as fh:
        fh.write(spool_lines_45[0] + "\n")  # seq 4 delivered to sink

    st2 = json.loads(state_file.read_text(encoding="utf-8"))
    st2["shipped_seq"] = 4
    st2["shipped_hash"] = e4["entry_hash"]
    st2["pending_checkpoint_seq"] = 4
    st2["pending_checkpoint_hash"] = e4["entry_hash"]
    state_file.write_text(json.dumps(st2, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # Step 2 already compacted spool.jsonl to only seq 5, then crashed before Step 3 cleared pending_checkpoint
    spool_file.write_text(spool_lines_45[1] + "\n", encoding="utf-8")

    # status, verify, emit, and ship MUST all recover cleanly!
    st_res = _run_cli("status", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade", "--json")
    assert st_res.returncode == 0, st_res.stderr
    assert json.loads(st_res.stdout)["chain_ok"] is True

    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink", str(sink_file), "--json",
    ).returncode == 0

    e6 = json.loads(_run_cli(
        "emit", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--event", "crash.e6", "--now", "2026-12-18T22:58:00Z", "--json",
    ).stdout)
    assert e6["seq"] == 6 and e6["prev_hash"] == e5["entry_hash"]

    sh_b = _run_cli(
        "ship", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink-cmd-json", _sink_cmd_json(ok_script, sink_file),
        "--now", "2026-12-18T22:59:00Z", "--json",
    )
    assert sh_b.returncode == 0, sh_b.stderr
    assert json.loads(sh_b.stdout)["shipped_count"] == 2
    assert [json.loads(ln)["seq"] for ln in sink_file.read_text(encoding="utf-8").splitlines()] == [1, 2, 3, 4, 5, 6]
    assert _run_cli(
        "verify", "--spool-dir", str(spool_dir), "--host", "mac1", "--source", "ade",
        "--sink", str(sink_file), "--json",
    ).returncode == 0



