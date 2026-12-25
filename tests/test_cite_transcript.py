"""Unit and hardening tests for skills/dialogue/scripts/cite_transcript.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import statistics
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "skills" / "dialogue" / "scripts" / "cite_transcript.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("cite_transcript_mod", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cite_transcript_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


CT = _load_module()

RED = "[REDACTED]"
SCH = _join("ht", "tps://")
SCH_HTTP = _join("ht", "tp://")
FAKE_USER = _join("alice", "acct")
FAKE_HOST = _join("example", ".invalid")
FAKE_SECRET = _join("synth", "Val_", "987654", "xyz")
PW_KEY = _join("pass", "word")
DB_PW_KEY = _join("data", "base_", PW_KEY)
TOK_KEY = _join("to", "ken")
PEM_START = _join("-----", "BEG", "IN ", "PRI", "VATE ", "KEY-----")
PEM_END = _join("-----", "E", "ND ", "PRI", "VATE ", "KEY-----")
PGP_START = _join("-----", "BEG", "IN ", "PGP ", "PRI", "VATE ", "KEY ", "BLOCK-----")
PGP_END = _join("-----", "E", "ND ", "PGP ", "PRI", "VATE ", "KEY ", "BLOCK-----")
PGP_PUB_START = _join("-----", "BEG", "IN ", "PGP ", "PUB", "LIC ", "KEY ", "BLOCK-----")
PGP_PUB_END = _join("-----", "E", "ND ", "PGP ", "PUB", "LIC ", "KEY ", "BLOCK-----")
PPK_HDR_2 = _join("PuTTY-User-", "Key-File-2: ", "ssh-rsa")
PPK_HDR_3 = _join("PuTTY-User-", "Key-File-3: ", "ssh-ed25519")
PPK_PRIV_LINES = _join("Private-", "Lines")
PPK_PRIV_MAC = _join("Private-", "MAC")
PPK_PRIV_HASH = _join("Private-", "Hash")
PPK_ARGON_SALT = _join("Argon2-", "Salt")
HDR_AUTH = _join("Author", "ization")
HDR_XAUTH = _join("X-Auth-", "To", "ken")
HDR_OVH_APP = _join("X-Ovh-", "Appli", "cation")
HDR_OVH_APP_KEY = _join("X-Ovh-", "App-", "Key")
HDR_OVH_APP_SEC = _join("X-Ovh-", "App-", "Sec", "ret")
HDR_OVH_CONS = _join("X-Ovh-", "Consu", "mer")
HDR_OVH_SIG = _join("X-Ovh-", "Signa", "ture")
HDR_OVH_SEC = _join("X-Ovh-", "Sec", "ret")
HDR_OVH_TOK = _join("X-Ovh-", "To", "ken")
SYNTH_DER = _join("M", "II", "AbCdEf01" * 10, "==")
SYNTH_AGE_UPPER = _join("AGE-", "SEC", "RET-", "KEY-1", "Q" * 58)
SYNTH_AGE_LOWER = _join("age-", "sec", "ret-", "key-1", "q" * 58)
_BECH32_UNIT = _join("QPZR", "Y9X8")
SYNTH_AGE_41 = _join("AGE-", "SEC", "RET-", "KEY-1", (_BECH32_UNIT * 6)[:41])
SYNTH_AGE_59 = _join("AGE-", "SEC", "RET-", "KEY-1", (_BECH32_UNIT * 8)[:59])
SYNTH_AGE_41_LOW = _join("age-", "sec", "ret-", "key-1", (_BECH32_UNIT.lower() * 6)[:41])
SYNTH_AGE_59_LOW = _join("age-", "sec", "ret-", "key-1", (_BECH32_UNIT.lower() * 8)[:59])
SYNTH_SLACK_SHORT = _join("T12345678", "/", "B87654321", "/", "shortTok99")
SYNTH_SLACK_BARE = _join("hooks.", "sla", "ck.com", "/services/", "T12345678/B87654321/abc12345")
SYNTH_SLACK_GOV = _join("ht", "tps://hooks.", "sla", "ck-gov.com", "/services/", "T12345678/B87654321/govTok99")
SYNTH_DISCORD_V = _join("ht", "tps://disc", "ord.com/api/v10/", "web", "hooks/123456789/discTok_123")
SYNTH_DISCORD_NOV = _join("ht", "tps://disc", "ordapp.com/api/", "web", "hooks/123456789/discTok_456")
SYNTH_DISCORD_REL = _join("/v10/", "web", "hooks/123456789/relTok_789")
SYNTH_DISCORD_REL_SHORT = _join("/api/v9/", "web", "hooks/12345/shortRel_99")
SYNTH_DISCORD_SHORT_ID = _join("ht", "tps://disc", "ord.com/api/", "web", "hooks/12345/shortId_99")
SYNTH_GHP = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1")
SYNTH_GH_FG = _join("git", "hub_pat_", "A1b2C3d4E5f6G7h8I9j0K1")
SYNTH_GLPAT = _join("gl", "pat-", "A1b2C3d4E5f6G7h8I9j0K1")
SYNTH_GLPAT_ROUTABLE = _join("gl", "pat-", "A1b2C3d4E5f6G7h8I9j0", ".01.0w1234567")
SYNTH_HF = _join("hf", "_", "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5")
SYNTH_AKIA = _join("AK", "IA", "0123456789ABCDEF")
SYNTH_XOX = _join("xo", "xb-", "1234567890-abcdef1234")
SYNTH_XOXE = _join("xo", "xe.xo", "xp-", "1234567890-abcdef1234")
SYNTH_SK = _join("s", "k-", "proj-", "AbCdEfGhIjKlMnOpQrStUv12")
SYNTH_AIZA = _join("AI", "za", "0123456789abcdefghijABCDEFGHIJ_-12")
SYNTH_NKEY = _join("S", "A", "A" * 54)
SYNTH_JWT = _join("ey", "J", "abcdefghij", ".", "ey", "J", "klmnopqrst", ".", "uvwxyz12")
CLI_TOOL = _join("cu", "rl ")
CLI_U = _join("-", "u")
DIGEST_WORD = _join("Di", "gest")
BEARER_WORD = _join("Bea", "rer")
CLI_BEARER_FLAG = _join("--oauth2-", "bearer")
COOKIE_WORD = _join("Coo", "kie")
SET_COOKIE_WORD = _join("Set-", COOKIE_WORD)
SYNTH_ED25519 = _join("MC4", "CAQAw", "BQYDK2VwBCIEI", "AbCdEf01" * 5, "ABC")
SYNTH_ED25519_SHORT = _join("MC4", "CAQAw", "AbCdEf01" * 4)
SYNTH_ED25519_PAD = _join("MC4", "CAQAw", "BQYDK2VwBCIEI", "AbCdEf01" * 3, "==")


def _write_evidence(path: Path, rows: list[dict]) -> None:
    content = "\n".join(json.dumps(r) for r in rows) + "\n"
    path.write_text(content, encoding="utf-8")


def test_python_310_ast_and_stdlib_only():
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH), feature_version=(3, 10))
    assert tree is not None
    # Guard against production assert statements.
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_convert_report_and_idempotency(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(
        evidence,
        [
            {"id": "E0001", "claim": "First claim", "title": "Paper A", "locator": "p.1", "url": SCH + FAKE_HOST + "/1"},
            {"id": "E0002", "claim": "Second claim", "title": "Paper B", "locator": "p.2", "url": SCH + FAKE_HOST + "/2"},
            {"id": "E0003", "claim": "Third claim", "title": "Paper C", "locator": "p.3", "url": SCH + FAKE_HOST + "/3"},
        ],
    )
    transcript.write_text(
        "Intro [E0002] [E0001] middle <sup>[9](#E0003)</sup> tail [E0002][E0003].\n\n"
        "## Citation footnotes\n\n"
        '1. <a id="E0003"></a>E0003 — stale\n',
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc1:
        CT.main([str(transcript), str(evidence)])
    assert exc1.value.code == 0
    out1 = capsys.readouterr().out
    assert "token_check=PASS" in out1
    assert "wrote=" in out1
    assert "targets=5 (acceptance: targets > 0)" in out1

    mode = stat.S_IMODE(transcript.stat().st_mode)
    assert mode == 0o600
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))

    after = transcript.read_text(encoding="utf-8")
    assert "<sup>[1](#E0002) [2](#E0001)</sup>" in after
    assert "<sup>[3](#E0003)</sup>" in after
    assert "<sup>[1](#E0002) [3](#E0003)</sup>" in after
    assert after.count("## Citation footnotes") == 1

    # Also verify comma+space run conversion preserves existing convert() behavior.
    cs_out, cs_stats = CT.convert("A [E0001], [E0002].\n", CT.load_rows(evidence))
    assert cs_stats["markers_converted"] == 2
    assert "<sup>[1](#E0001) [2](#E0002)</sup>" in cs_out

    # Second run is idempotent and leaves file unchanged.
    with pytest.raises(SystemExit) as exc2:
        CT.main([str(transcript), str(evidence)])
    assert exc2.value.code == 0
    out2 = capsys.readouterr().out
    assert "unchanged" in out2
    assert transcript.read_text(encoding="utf-8") == after


def test_allow_empty_and_unknown_marker(tmp_path: Path):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(evidence, [{"id": "E0001", "claim": "One"}])
    transcript.write_text("Nothing cited here.\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exc_fail:
        CT.main([str(transcript), str(evidence)])
    assert exc_fail.value.code == 2

    with pytest.raises(SystemExit) as exc_ok:
        CT.main([str(transcript), str(evidence), "--allow-empty"])
    assert exc_ok.value.code == 0

    transcript.write_text("Missing [E9999] marker.\n", encoding="utf-8")
    after, stats = CT.convert(transcript.read_text(encoding="utf-8"), CT.load_rows(evidence))
    assert stats["unknown_ids"] == ["E9999"]
    assert stats["markers_left"] == 1
    assert "[E9999]" in after


def test_subprocess_isolated_mode_zero_resource_warning(tmp_path: Path):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(evidence, [{"id": "E0010", "claim": "Ok"}])
    transcript.write_text("Check [E0010].\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-I", "-W", "error::ResourceWarning", str(SCRIPT_PATH), str(transcript), str(evidence)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0
    assert "ResourceWarning" not in proc.stderr
    assert "targets=1" in proc.stdout


def test_safe_io_rejects_symlinks_dirs_fifos_and_bounds(tmp_path: Path):
    real_file = tmp_path / "real.jsonl"
    _write_evidence(real_file, [{"id": "E0001"}])
    sym = tmp_path / "sym.jsonl"
    sym.symlink_to(real_file)

    with pytest.raises(OSError):
        CT.load_rows(sym)

    with pytest.raises(OSError):
        CT._safe_read_bytes(tmp_path, max_bytes=1024, label="dir")

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        CT.load_rows(fifo)

    with pytest.raises(OSError):
        CT._safe_read_bytes(real_file, max_bytes=2, label="tiny")

    target = tmp_path / "out.md"
    with pytest.raises(OSError):
        CT._atomic_write_text(target, "x" * 20, max_bytes=5)
    assert not target.exists()
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))

    # Atomic write refuses to replace an existing symlink target.
    sym_out = tmp_path / "sym_out.md"
    sym_out.symlink_to(real_file)
    with pytest.raises(OSError):
        CT._atomic_write_text(sym_out, "hello", max_bytes=1024)
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))


def test_strict_json_guards(tmp_path: Path):
    bad_cases = [
        '{"id": "E0001", "id": "E0002"}',
        '{"id": "E0001", "nested": {"a": 1, "a": 2}}',
        '{"id": "E0001", "n": ' + ("9" * (CT.MAX_JSON_INT_DIGITS + 1)) + "}",
        '{"id": "E0001", "f": 1e500}',
        '{"id": "E0001", "f": NaN}',
        '{"id": "E0001", "f": Infinity}',
        '{"id": "E0001", "deep": ' + ("[" * (CT.MAX_JSON_DEPTH + 2)) + ("]" * (CT.MAX_JSON_DEPTH + 2)) + "}",
        '{"id": "E0001", "\\ud800": 1}',
        '{"id": true}',
        '{"id": 123}',
        '{"id": "E0001\\u0000"}',
        '{"id": "E0001\\u202e"}',
        '["not-an-object"]',
    ]
    for idx, line in enumerate(bad_cases):
        ev = tmp_path / f"bad_{idx}.jsonl"
        ev.write_text(line + "\n", encoding="utf-8")
        with pytest.raises(CT.InputValidationError):
            CT.load_rows(ev)

    # Oversized line cap and line count cap.
    big_line = tmp_path / "big_line.jsonl"
    big_line.write_text('{"id":"E0001","claim":"' + ("a" * (CT.MAX_JSON_LINE_BYTES + 10)) + '"}\n', encoding="utf-8")
    with pytest.raises(CT.InputValidationError):
        CT.load_rows(big_line)

    many_lines = tmp_path / "many.jsonl"
    many_lines.write_text("\n" * (CT.MAX_EVIDENCE_LINES + 1), encoding="utf-8")
    with pytest.raises(CT.InputValidationError):
        CT.load_rows(many_lines)

    # U+2028 inside a JSON string must not split the JSONL line.
    u2028 = tmp_path / "u2028.jsonl"
    u2028.write_text('{"id": "E0001", "claim": "a\u2028b"}\n', encoding="utf-8")
    loaded = CT.load_rows(u2028)
    assert loaded["E0001"]["claim"] == "a\u2028b"

    # RecursionError from json.loads is converted cleanly to InputValidationError.
    with mock.patch.object(CT.json, "loads", side_effect=RecursionError("too deep")):
        with pytest.raises(CT.InputValidationError):
            CT._parse_json_object('{"id": "E0001"}', line_no=1)

    # Reject bool for strict int in footnote() and guard huge cite numbers.
    with pytest.raises(CT.InputValidationError):
        CT.footnote(True, "E0001", {"claim": "c"})
    huge = "9" * (CT.MAX_CITE_NUM_DIGITS + 5)
    assert CT._cite_num_str(huge) == huge
    with pytest.raises(CT.InputValidationError):
        CT.report(f"<sup>[{huge}](#E0001)</sup>\n\n## Citation footnotes\n\n", {})


def test_input_path_home_truncation_and_interrupt(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    # validate_home checks chars, UTF-8 byte length, controls, bidi, and surrogates.
    assert CT.validate_home("/valid/path") == "/valid/path"
    for bad in ("", "a" * (CT.MAX_HOME_LEN + 1), "é" * 2049, "/a\x00b", "/a\x1bb", "/a\x9bb", "/a\u202eb", "/a\ud800b", "/a\udfffb"):
        with pytest.raises(CT.InputValidationError):
            CT.validate_home(bad)

    for bad_path in ("", ".", "..", "a\x00b", "a\u2066b", "a\ud800b", "é" * 2049):
        with pytest.raises(CT.InputValidationError):
            CT.validate_path_arg(bad_path, label="transcript")

    with pytest.raises(CT.InputValidationError):
        CT.convert("bad\x00text", {})
    with pytest.raises(CT.InputValidationError):
        CT.convert("bad\ud800text", {})

    # Non-splitting UTF-8 truncation and avoiding clipped [REDACTED prefix.
    truncated = CT._truncate_utf8("abécd", 3)
    assert truncated == "ab"
    assert truncated.encode("utf-8") == b"ab"
    assert CT._truncate_utf8("err " + RED, 7) == "err "

    # KeyboardInterrupt exits 130.
    with mock.patch.object(CT, "load_rows", side_effect=KeyboardInterrupt):
        with pytest.raises(SystemExit) as exc_kb:
            CT.main([str(tmp_path / "t.md"), str(tmp_path / "e.jsonl")])
        assert exc_kb.value.code == 130

    # Diagnostics on invalid JSON / paths scrub ANSI and secrets.
    bad_ev = tmp_path / "bad.jsonl"
    bad_ev.write_text('{"id": "E0001", "k": ' + SYNTH_GHP + "\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_bad:
        CT.main([str(tmp_path / "t.md"), str(bad_ev)])
    assert exc_bad.value.code == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert SYNTH_GHP not in err

    bad_arg = _join("bad\x1b[31m", SYNTH_GHP, ".md")
    with pytest.raises(SystemExit) as exc_arg:
        CT.main([bad_arg, str(bad_ev)])
    assert exc_arg.value.code == 1
    err_arg = capsys.readouterr().err
    assert "\x1b" not in err_arg
    assert SYNTH_GHP not in err_arg


def test_sanitize_diagnostic_classes_and_idempotency():
    cases: list[tuple[str, list[str], list[str]]] = [
        # ANSI / OSC / DCS / CSI / C1 / bidi / control / surrogate
        (
            _join("\x1b]0;title\x07\x1bP1$r\x1b\\\x9b31m", "gh", "p_", "A1b2C3d4E5f6G7h8I9j0", "\u202e\ud800\udfff\x00\u2028ok"),
            [RED, "ok"],
            ["\x1b", "\x07", "\x9b", "\u202e", "\u2028", "\ud800", "\udfff", "\x00", "A1b2C3d4E5f6G7h8I9j0"],
        ),
        # PEM/PGP raw, escaped, CRLF, truncated, and public-key preservation
        (
            _join("err ", PEM_START, "\nSECRETBODYLINE\n", PEM_END, " tail"),
            [RED, "tail"],
            ["SECRETBODYLINE", PEM_START],
        ),
        (
            _join("err ", PEM_START, "\\nTRUNCATEDSECRET"),
            [RED],
            ["TRUNCATEDSECRET", PEM_START],
        ),
        (
            _join("err ", PGP_START, "\nVersion: GnuPG\n\nPGPBODYSECRET\n=ABCD\n", PGP_END, " tail"),
            [_join("err ", RED, " tail")],
            ["PGPBODYSECRET", "Version: GnuPG", "=ABCD", PGP_START, PGP_END],
        ),
        (
            _join("err ", PGP_START, "\\nVersion: GnuPG\\n\\nESCPGPBODY\\n", PGP_END, " tail"),
            [_join("err ", RED, " tail")],
            ["ESCPGPBODY", "Version: GnuPG", PGP_START, PGP_END],
        ),
        (
            _join("err ", PGP_START, "\r\nVersion: GnuPG\r\n\r\nCRLFPGPBODY\r\n", PGP_END, " tail"),
            [_join("err ", RED, " tail")],
            ["CRLFPGPBODY", "Version: GnuPG", PGP_START, PGP_END],
        ),
        (
            _join("err ", PGP_START, "\\nTRUNCPGPSECRET"),
            [_join("err ", RED)],
            ["TRUNCPGPSECRET", PGP_START],
        ),
        (
            _join("ok ", PGP_PUB_START, "\nPUBKEYBODY\n", PGP_PUB_END, " tail"),
            [_join("ok ", PGP_PUB_START, "\nPUBKEYBODY\n", PGP_PUB_END, " tail")],
            [RED],
        ),
        # PuTTY PPK escaped v2 with bad_tail, headerless bad_tail, and v3 raw CR
        (
            _join(PPK_HDR_2, "\\n", PPK_PRIV_LINES, ": 2\\nAAASEC1\\n!!badtail!\\n", PPK_PRIV_MAC, ": deadbeef"),
            [RED],
            ["AAASEC1", "badtail", "deadbeef"],
        ),
        (
            _join(PPK_PRIV_LINES, ": 2\rHDRLESS1\r!!badtail!\r", PPK_PRIV_MAC, ": cafe0123"),
            [RED],
            ["HDRLESS1", "badtail", "cafe0123"],
        ),
        (
            _join(PPK_HDR_3, "\r", PPK_ARGON_SALT, ": aabbcc\r", PPK_PRIV_LINES, ": 1\rV3SECRET\r", PPK_PRIV_HASH, ": 112233\rok"),
            [RED, "ok"],
            ["aabbcc", "V3SECRET", "112233"],
        ),
        (
            _join(PPK_PRIV_LINES, ": 1\t\\x\nRAWSEC99\n", PPK_PRIV_MAC, ": 445566"),
            [RED],
            ["RAWSEC99", "445566"],
        ),
        (
            _join('err "', PPK_PRIV_MAC, ": ", FAKE_SECRET, '\\r"'),
            [RED],
            [FAKE_SECRET],
        ),
        # der_b64_pkcs8_80 with '=' before MII (excluded from lookbehind)
        (
            _join("blob=", SYNTH_DER, " end"),
            [_join("blob=", RED, " end")],
            [SYNTH_DER],
        ),
        # age_secret (41, 58, 59 chars; arbitrary & bech32; upper & lower)
        (_join("age=", SYNTH_AGE_UPPER, " ok"), [RED, "ok"], [SYNTH_AGE_UPPER]),
        (_join("age=", SYNTH_AGE_LOWER, " ok"), [RED, "ok"], [SYNTH_AGE_LOWER]),
        (_join("age=", SYNTH_AGE_41, " ok"), [RED, "ok"], [SYNTH_AGE_41]),
        (_join("age=", SYNTH_AGE_59, " ok"), [RED, "ok"], [SYNTH_AGE_59]),
        (_join("age=", SYNTH_AGE_41_LOW, " ok"), [RED, "ok"], [SYNTH_AGE_41_LOW]),
        (_join("age=", SYNTH_AGE_59_LOW, " ok"), [RED, "ok"], [SYNTH_AGE_59_LOW]),
        # Slack short / bare / gov / tokens
        (SYNTH_SLACK_SHORT, [RED], ["shortTok99"]),
        (SYNTH_SLACK_BARE, [RED], ["abc12345"]),
        (SYNTH_SLACK_GOV, [RED], ["govTok99"]),
        (SYNTH_XOX, [RED], [SYNTH_XOX]),
        (SYNTH_XOXE, [RED], [SYNTH_XOXE]),
        # Discord full (vN, no vN, short ID) and relative (incl. 5-digit ID)
        (SYNTH_DISCORD_V, [RED], ["discTok_123"]),
        (SYNTH_DISCORD_NOV, [RED], ["discTok_456"]),
        (SYNTH_DISCORD_REL, [RED], ["relTok_789"]),
        (SYNTH_DISCORD_REL_SHORT, [RED], ["shortRel_99"]),
        (SYNTH_DISCORD_SHORT_ID, [RED], ["shortId_99"]),
        # GH PAT, GitLab PAT, Hugging Face, AWS AKIA, sk-, Google key, NKey seed, JWT
        (SYNTH_GHP, [RED], [SYNTH_GHP]),
        (SYNTH_GH_FG, [RED], [SYNTH_GH_FG]),
        (SYNTH_GLPAT, [RED], [SYNTH_GLPAT]),
        (SYNTH_GLPAT_ROUTABLE, [RED], [SYNTH_GLPAT_ROUTABLE, "0w1234567"]),
        (_join(SYNTH_GLPAT, ". Next"), [_join(RED, ". Next")], [SYNTH_GLPAT]),
        (_join("gl", "pat-", "short"), [_join("gl", "pat-", "short")], [RED]),
        (SYNTH_HF, [RED], [SYNTH_HF]),
        (_join(SYNTH_HF, ". Next"), [_join(RED, ". Next")], [SYNTH_HF]),
        (_join("hf", "_", "transformers_cache"), [_join("hf", "_", "transformers_cache")], [RED]),
        (SYNTH_AKIA, [RED], [SYNTH_AKIA]),
        (SYNTH_SK, [RED], [SYNTH_SK]),
        (SYNTH_AIZA, [RED], [SYNTH_AIZA]),
        (SYNTH_NKEY, [RED], [SYNTH_NKEY]),
        (SYNTH_JWT, [RED], [SYNTH_JWT]),
        # digest (in header), digest_standalone (raw + escaped), dbl_bracket_digest
        (
            _join(HDR_AUTH, ": ", DIGEST_WORD, ' username="u", response="abc123"'),
            [RED],
            ["abc123"],
        ),
        (
            _join(DIGEST_WORD, ' username="u", realm="r", nonce="n", response="resp99". done'),
            [_join(DIGEST_WORD, " ", RED, ". done")],
            ["resp99", "nonce"],
        ),
        (
            _join(DIGEST_WORD, ' username=\\"u\\", response=\\"resp88\\" ok'),
            [_join(DIGEST_WORD, " ", RED, " ok")],
            ["resp88"],
        ),
        (_join("[[sha256:", "a1b2c3d4" * 8, "]]"), [RED], ["a1b2c3d4"]),
        (_join("[[", "f0e1d2c3" * 8, "]]"), [RED], ["f0e1d2c3"]),
        # env_tok / env_export_tok / quoted export / yaml_pw / json_tok / json_pw / json_esc_kv
        (_join("API_", "TO", "KEN=", FAKE_SECRET), [_join("API_TO", "KEN=", RED)], [FAKE_SECRET]),
        (_join("exp", "ort AUTH_", "TO", "KEN=", FAKE_SECRET), [_join("AUTH_TO", "KEN=", RED)], [FAKE_SECRET]),
        (_join("exp", 'ort "AUTH_', "TO", "KEN=", FAKE_SECRET, '"'), [_join('"AUTH_TO', "KEN=", RED, '"')], [FAKE_SECRET]),
        (_join("exp", "ort 'AUTH_", "TO", "KEN=", FAKE_SECRET, "'"), [_join("'AUTH_TO", "KEN=", RED, "'")], [FAKE_SECRET]),
        (_join(DB_PW_KEY, ": ", FAKE_SECRET), [RED], [FAKE_SECRET]),
        (_join('{"access_', TOK_KEY, '": "', FAKE_SECRET, '"}'), [RED], [FAKE_SECRET]),
        (_join('{"', PW_KEY, '": "', FAKE_SECRET, '"}'), [RED], [FAKE_SECRET]),
        (_join('\\"', PW_KEY, '\\": \\"abc\\\\\\"', FAKE_SECRET, '\\" next'), [RED, "next"], [FAKE_SECRET]),
        (_join(PW_KEY, "_required: true"), ["true"], [RED]),
        (_join(TOK_KEY, "_ttl=3600"), [_join(TOK_KEY, "_ttl=3600")], [RED]),
        # cli_u / cli_u_spaced / cli_u_quoted / trail_cli (7/7) + non-secret flags preserved
        (_join(CLI_TOOL, CLI_U, FAKE_USER, ":", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, ' "', FAKE_USER, ":", FAKE_SECRET, '" ', SCH, FAKE_HOST), [_join(CLI_U, ' "', RED, '"')], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " '", FAKE_USER, ":", FAKE_SECRET, "' ", SCH, FAKE_HOST), [_join(CLI_U, " '", RED, "'")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, " : ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ": ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join('"', CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, '"'), [_join('"', CLI_TOOL, CLI_U, " ", RED, '"')], [FAKE_SECRET]),
        (_join("'", CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, "'"), [_join("'", CLI_TOOL, CLI_U, " ", RED, "'")], [FAKE_SECRET]),
        (_join("(", CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, ")"), [_join("(", CLI_TOOL, CLI_U, " ", RED, ")")], [FAKE_SECRET]),
        (_join("[", CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, "]"), [_join("[", CLI_TOOL, CLI_U, " ", RED, "]")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, ","), [_join(CLI_U, " ", RED, ",")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, ";"), [_join(CLI_U, " ", RED, ";")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, "."), [_join(CLI_U, " ", RED, ".")], [FAKE_SECRET]),
        (_join("py", "thon3 ", CLI_U, " script.py"), [_join("py", "thon3 ", CLI_U, " script.py")], [RED]),
        (_join("g", "it push ", CLI_U, " origin main"), [_join("g", "it push ", CLI_U, " origin main")], [RED]),
        # crlf_hdr, all OVH headers, hdr_x_auth_token_nocolon
        (
            _join("x\r\n", HDR_AUTH, ": ", BEARER_WORD, " ", FAKE_SECRET, "\r", HDR_OVH_SIG, ": ovhsig99"),
            [RED],
            [FAKE_SECRET, "ovhsig99"],
        ),
        (
            _join("x%0d%0a", HDR_OVH_APP, ": app99\\r\\n", HDR_OVH_CONS, ": cons99"),
            [RED],
            ["app99", "cons99"],
        ),
        (
            _join(HDR_OVH_APP_KEY, " k99 ", HDR_OVH_APP_SEC, " s99 ", HDR_OVH_SEC, " x99 ", HDR_OVH_TOK, " t99"),
            [RED],
            ["k99", "s99", "x99", "t99"],
        ),
        (
            _join(HDR_XAUTH, " ", FAKE_SECRET, ". next"),
            [_join(HDR_XAUTH, " ", RED, ". next")],
            [FAKE_SECRET],
        ),
        (
            _join("Coo", "kie: a=\"1\"; sid=\"", FAKE_SECRET, "\""),
            [RED],
            [FAKE_SECRET],
        ),
        (
            _join('{"', HDR_AUTH, '": "', BEARER_WORD, " ", FAKE_SECRET, '"}'),
            [_join('"', RED, '"')],
            [FAKE_SECRET],
        ),
        (
            _join(CLI_TOOL, '-H "', HDR_AUTH, ": ", BEARER_WORD, " ", FAKE_SECRET, '" ', SCH, FAKE_HOST),
            [_join(RED, '" ', SCH, FAKE_HOST)],
            [FAKE_SECRET],
        ),
        # prose_bearer / prose_tok and stopword / prose preservation
        (_join("invalid ", BEARER_WORD, " ", FAKE_SECRET, ". done"), [RED, ". done"], [FAKE_SECRET]),
        (_join(TOK_KEY, " is ", FAKE_SECRET, ". done"), [RED, ". done"], [FAKE_SECRET]),
        (_join(BEARER_WORD, " ", TOK_KEY, " missing"), ["missing"], [RED]),
        (_join("bea", "rer of good news arrived"), [_join("bea", "rer of good news arrived")], [RED]),
        (_join("the ", TOK_KEY, " count is 42 items"), [_join("the ", TOK_KEY, " count is 42 items")], [RED]),
        # trail_q_dot_space
        (_join(TOK_KEY, '="', FAKE_SECRET, '". Next'), [_join('"', RED, '". Next')], [FAKE_SECRET]),
        (_join(SCH, FAKE_HOST, "/p?", TOK_KEY, "=", FAKE_SECRET, "?. Next"), [_join(RED, "?. Next")], [FAKE_SECRET]),
        # red_smug_* / dbl_slash_eq_red_sp / eq_dbl_slash_red_red_sp / red_at_bare_tok / https_sp_at
        (_join(SCH, RED, "@/", FAKE_SECRET), [_join(SCH, RED, "@/", RED)], [FAKE_SECRET]),
        (_join(RED, "@/", FAKE_SECRET), [_join(RED, "@/", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, "/", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, RED, "%2f", FAKE_SECRET, "%40", FAKE_HOST, "/p"), [_join(SCH, RED, "%40", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, FAKE_SECRET, "/", RED, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(RED, " ", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, FAKE_SECRET, " ", RED, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, "x=", RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, "x=", FAKE_SECRET, " ", RED, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("x=//", RED, RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join("x=//", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join("x=//", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, "=", FAKE_SECRET, " @", FAKE_HOST), [_join("=", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, "=", RED, " @", FAKE_HOST), [_join("=", RED, " @", FAKE_HOST)], []),
        (_join(SCH, RED, "@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [_join(RED, "@", RED)]),
        (_join(RED, "@", FAKE_SECRET), [_join(RED, "@", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, "@", FAKE_SECRET), [_join(SCH, RED, "@", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, "@", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, " ", FAKE_USER, ":", FAKE_SECRET, "@", FAKE_HOST), [_join(SCH, " ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, " ", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, " @", FAKE_SECRET), [_join(SCH, " @", RED)], [FAKE_SECRET]),
        # red_smug_tok_sp (token=[REDACTED] <S>) and safe-tail preservation
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", "abc123"), [_join(TOK_KEY, "=", RED)], ["abc123"]),
        (_join(TOK_KEY, "=", RED, " ", "mysecret"), [_join(TOK_KEY, "=", RED)], ["mysecret"]),
        (_join(TOK_KEY, "=", RED, " ", RED, " ", "abc123"), [_join(TOK_KEY, "=", RED)], ["abc123"]),
        (_join(TOK_KEY, "=", RED, " ", RED, " ", "mysecret"), [_join(TOK_KEY, "=", RED)], ["mysecret"]),
        (_join(TOK_KEY, "=", RED, " ", RED, " ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=[", RED, "] ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", RED, FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, ": ", RED, " ", FAKE_SECRET), [_join(TOK_KEY, ": ", RED)], [FAKE_SECRET]),
        (_join("API_", TOK_KEY.upper(), "=", RED, " ", FAKE_SECRET), [_join("API_", TOK_KEY.upper(), "=", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, " ", RED, " ", FAKE_SECRET), [_join(BEARER_WORD, " ", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET, ". Next"), [_join(TOK_KEY, "=", RED, ". Next")], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET, " FOO=bar"), [_join(TOK_KEY, "=", RED, " FOO=bar")], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", "abcd1234=="), [_join(TOK_KEY, "=", RED)], ["abcd1234=="]),
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET, "@", FAKE_HOST), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " missing"), [_join(TOK_KEY, "=", RED, " missing")], []),
        (_join(TOK_KEY, "=", RED, " ok"), [_join(TOK_KEY, "=", RED, " ok")], []),
        (_join(TOK_KEY, "=", RED, " ", RED), [_join(TOK_KEY, "=", RED)], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " --verbose"), [_join(TOK_KEY, "=", RED, " --verbose")], []),
        (_join(TOK_KEY, "=", RED, " ", SCH, FAKE_HOST, "/ok"), [_join(TOK_KEY, "=", RED, " ", SCH, FAKE_HOST, "/ok")], []),
        (_join("items=[", TOK_KEY, "=[", RED, "]]"), [_join("items=[", TOK_KEY, "=", RED, "]")], []),
        # enc2_userinfo_pw / _upper / http_userinfo_pct
        (_join(SCH, FAKE_USER, "%253a", FAKE_SECRET, "%2540", FAKE_HOST), [_join(RED, "%2540", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, FAKE_USER, "%253A", FAKE_SECRET, "%2540", FAKE_HOST), [_join(RED, "%2540", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH_HTTP, FAKE_USER, ":", FAKE_SECRET, "%2Fx@", FAKE_HOST, "/p"), [_join(SCH_HTTP, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        # slash_only_pw_bare / at_slash_bare*
        (_join(SCH, "/", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("///", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, FAKE_SECRET, "/@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(FAKE_SECRET, "/@", FAKE_HOST, "/p"), [_join(RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("@/", FAKE_SECRET), [_join("@/", RED)], [FAKE_SECRET]),
        (_join(FAKE_SECRET, "@/path"), [_join(RED, "@/", RED)], [FAKE_SECRET]),
        (_join(SCH, "@/", FAKE_SECRET), [_join(SCH, "@/", RED)], [FAKE_SECRET]),
        (_join(SCH, "%40%2f", FAKE_SECRET), [_join(SCH, "%40%2f", RED)], [FAKE_SECRET]),
        # benign email / URL / handle preservation
        (_join(FAKE_USER, "@", FAKE_HOST), [_join(FAKE_USER, "@", FAKE_HOST)], [RED]),
        (_join("mailto:", FAKE_USER, "@", FAKE_HOST), [_join("mailto:", FAKE_USER, "@", FAKE_HOST)], [RED]),
        (_join(SCH, FAKE_HOST, "/users/", FAKE_USER, "@", FAKE_HOST), [_join(SCH, FAKE_HOST, "/users/", FAKE_USER, "@", FAKE_HOST)], [RED]),
        (_join(SCH, FAKE_HOST, "/@channel"), [_join(SCH, FAKE_HOST, "/@channel")], [RED]),
        (_join("see ", SCH, FAKE_HOST, " ", FAKE_USER, "@", FAKE_HOST), [_join(FAKE_USER, "@", FAKE_HOST)], [RED]),
        # deferred bracket collapse
        (_join("[[[", RED, "]]]"), [RED], [_join("[[", RED, "]]")]),
        (_join("items=[[", "RED", "ACTED], ok]"), [_join("items=[[", "RED", "ACTED], ok]")], []),
        # eq_dbl_slash_red_red_sp (without @) and safe-tail preservation
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET, "/p"), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET, ". Next"), [_join("x=//", RED, ". Next")], [FAKE_SECRET]),
        (_join("x=//=", RED, " ", RED, " ", FAKE_SECRET), [_join("x=//=", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, " ", RED, " ", FAKE_SECRET), [_join(SCH, RED)], [FAKE_SECRET]),
        (_join("x=//[[[", RED, "]]] [[[", RED, "]]] ", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=//", RED, " ", RED, " ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, RED, FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ok"), [_join("x=//", RED, " ok")], [_join(RED, " ", RED)]),
        (_join(SCH, RED, " foo"), [_join(SCH, RED, " foo")], []),
        # cli_bearer_dbl_slash_red_red
        (_join(CLI_TOOL, CLI_BEARER_FLAG, " //", RED, " ", RED, " ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_BEARER_FLAG, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_BEARER_FLAG, "=//", RED, " ", RED, " ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_BEARER_FLAG, "=", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_BEARER_FLAG, " //", RED, RED, " ", FAKE_SECRET), [_join(CLI_BEARER_FLAG, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_BEARER_FLAG, " // ", RED, " ", RED, " ", FAKE_SECRET), [_join(CLI_BEARER_FLAG, " ", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, " //", RED, " ", RED, " ", FAKE_SECRET), [_join(BEARER_WORD, " ", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, " //", RED, " ", RED, " ", FAKE_SECRET, " ok"), [_join(BEARER_WORD, " ", RED, " ok")], [FAKE_SECRET]),
        # der_b64_ed25519 (RFC 8410 PKCS#8 base64, short, padded, and bare-prefix preservation)
        (SYNTH_ED25519, [RED], [SYNTH_ED25519]),
        (_join("blob=", SYNTH_ED25519, " end"), [_join("blob=", RED, " end")], [SYNTH_ED25519]),
        (SYNTH_ED25519_SHORT, [RED], [SYNTH_ED25519_SHORT]),
        (SYNTH_ED25519_PAD, [RED], [SYNTH_ED25519_PAD]),
        (_join("MC4", "CAQAw"), [_join("MC4", "CAQAw")], [RED]),
        # enc1/enc2 percent-encoded KV, Bearer, and Cookie forms
        (_join(TOK_KEY, "%3D", FAKE_SECRET, "%26x%3D1"), [_join(TOK_KEY, "%3D", RED, "%26x%3D1")], [FAKE_SECRET]),
        (_join("x%3f", TOK_KEY, "%3D", FAKE_SECRET, "%26a%3D1"), [_join("x%3f", TOK_KEY, "%3D", RED, "%26a%3D1")], [FAKE_SECRET]),
        (_join("%3Fkey%3D", FAKE_SECRET, "%26a%3D1"), [_join("%3Fkey%3D", RED, "%26a%3D1")], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3A%20", FAKE_SECRET), [_join(TOK_KEY, "%3A%20", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3D", BEARER_WORD, "%20", FAKE_SECRET), [_join(TOK_KEY, "%3D", BEARER_WORD, "%20", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3D", RED, "%20", FAKE_SECRET), [_join(TOK_KEY, "%3D", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%253D", FAKE_SECRET, "%2526x%253D1"), [_join(TOK_KEY, "%253D", RED, "%2526x%253D1")], [FAKE_SECRET]),
        (_join("%253f", TOK_KEY, "%253D", FAKE_SECRET, "%2526a%253D1"), [_join("%253f", TOK_KEY, "%253D", RED, "%2526a%253D1")], [FAKE_SECRET]),
        (_join(TOK_KEY, "%253D", RED, "%2520", FAKE_SECRET), [_join(TOK_KEY, "%253D", RED)], [FAKE_SECRET]),
        (_join(HDR_AUTH, "%3A%20", BEARER_WORD, "%20", FAKE_SECRET, "%0d%0aHost%3A%20", FAKE_HOST), [_join(HDR_AUTH, "%3A%20", RED, "%0d%0aHost%3A%20", FAKE_HOST)], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%20", FAKE_SECRET), [_join(BEARER_WORD, "%20", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, "+", FAKE_SECRET, "%26x%3D1"), [_join(BEARER_WORD, "+", RED, "%26x%3D1")], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%20", RED, "%20", FAKE_SECRET), [_join(BEARER_WORD, "%20", RED)], [FAKE_SECRET]),
        (_join(HDR_AUTH, "%253A%2520", BEARER_WORD, "%2520", FAKE_SECRET, "%250d%250a"), [_join(HDR_AUTH, "%253A%2520", RED, "%250d%250a")], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%2520", FAKE_SECRET), [_join(BEARER_WORD, "%2520", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%2520", RED, "%2520", FAKE_SECRET), [_join(BEARER_WORD, "%2520", RED)], [FAKE_SECRET]),
        (_join(COOKIE_WORD, "%3A%20sid%3D", FAKE_SECRET, "%3B%20HttpOnly"), [_join(COOKIE_WORD, "%3A%20", RED)], [FAKE_SECRET]),
        (_join(SET_COOKIE_WORD, "%3A%20session%3D", FAKE_SECRET, "%3B%20HttpOnly"), [_join(SET_COOKIE_WORD, "%3A%20", RED)], [FAKE_SECRET]),
        (_join("cu", "rl%20-H%20%22", COOKIE_WORD, "%3A%20sid%3D", FAKE_SECRET, "%22%20", "ht", "tps%3A%2F%2F", FAKE_HOST), [_join(COOKIE_WORD, "%3A%20", RED, "%22")], [FAKE_SECRET]),
        (_join(COOKIE_WORD, "%253A%2520sid%253D", FAKE_SECRET), [_join(COOKIE_WORD, "%253A%2520", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3Dfalse%26page%3D1"), [_join(TOK_KEY, "%3Dfalse%26page%3D1")], [RED]),
        (_join(BEARER_WORD, "%20of%20good%20news"), [_join(BEARER_WORD, "%20of%20good%20news")], [RED]),
        (_join(TOK_KEY, "%3D", RED, "%20ok"), [_join(TOK_KEY, "%3D", RED, "%20ok")], []),
        # slash_only_pw_bare_colon1 / multi-component parent path idempotency
        (_join("///a/b:", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("///", FAKE_SECRET, "/:", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, "/", FAKE_SECRET, "/:1@", FAKE_HOST), [_join(SCH, "/", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("x:/ :", FAKE_SECRET, "@", FAKE_HOST), [_join("x:/ ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, FAKE_HOST, "/users/alice:pw@", FAKE_HOST), [_join(SCH, FAKE_HOST, "/", RED, "@", FAKE_HOST)], ["alice:pw"]),
        # Wave 6: slash_only_pw_bare_colon1 / slash_only_pw_bare (raw + 1x/2x pct-encoded) & preservation
        (_join("u:", FAKE_SECRET, "/x@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("u/:", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u/a:", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("a/u:", FAKE_SECRET, "/x@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("u/a:", FAKE_SECRET, "/x@", FAKE_HOST, "/p"), [_join(RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, FAKE_HOST, ":8443/u/a:", FAKE_SECRET, "/x@", FAKE_HOST, "/p"), [_join(SCH, FAKE_HOST, ":8443/", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%3a", FAKE_SECRET, "%2fx%40", FAKE_HOST), [_join(RED, "%40", FAKE_HOST)], [FAKE_SECRET]),
        (_join("u%2f%3a", FAKE_SECRET, "%40", FAKE_HOST, "/p"), [_join(RED, "%40", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%2fa%3a", FAKE_SECRET, "%40", FAKE_HOST, "/p"), [_join(RED, "%40", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%2f", FAKE_SECRET, "%40", FAKE_HOST, "/p"), [_join(RED, "%40", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%2f", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, "%40", FAKE_HOST, "/p"), [_join(RED, "%40", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%253a", FAKE_SECRET, "%252fx%2540", FAKE_HOST), [_join(RED, "%2540", FAKE_HOST)], [FAKE_SECRET]),
        (_join("u%252f%253a", FAKE_SECRET, "%2540", FAKE_HOST, "/p"), [_join(RED, "%2540", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%252fa%253a", FAKE_SECRET, "%2540", FAKE_HOST, "/p"), [_join(RED, "%2540", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%252f", FAKE_SECRET, "%2540", FAKE_HOST, "/p"), [_join(RED, "%2540", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("u%2f", FAKE_SECRET, "%40", FAKE_HOST, "%2fp"), [_join(RED, "%40", FAKE_HOST, "%2fp")], [FAKE_SECRET]),
        (_join("///u/", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join("///", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, "u/", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, FAKE_HOST, ":8443/users/", FAKE_USER, "@", FAKE_HOST, "/p"), [_join(SCH, FAKE_HOST, ":8443/users/", FAKE_USER, "@", FAKE_HOST, "/p")], [RED]),
        (_join(SCH, FAKE_HOST, ":8443/@channel"), [_join(SCH, FAKE_HOST, ":8443/@channel")], [RED]),
        (_join(SCH, FAKE_HOST, "/@alice/post"), [_join(SCH, FAKE_HOST, "/@alice/post")], [RED]),
        (_join("path/to/", FAKE_USER, "@", FAKE_HOST), [_join("path/to/", FAKE_USER, "@", FAKE_HOST)], [RED]),
        # Wave 6: dbl_slash_eq_red_sp forms and safe-tail preservation
        (_join("//", RED, "=", RED, " ", FAKE_SECRET), [_join("//", RED)], [FAKE_SECRET]),
        (_join("=", RED, "//", RED, " ", FAKE_SECRET), [_join("=", RED)], [FAKE_SECRET]),
        (_join("//", RED, "=", FAKE_SECRET), [_join("//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "=", RED, " ", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=", RED, "//", RED, " ", FAKE_SECRET), [_join("x=", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "=", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "=", RED, " ", FAKE_SECRET, ". Next"), [_join("x=//", RED, ". Next")], [FAKE_SECRET]),
        (_join("x=//", RED, "=", RED, " ok"), [_join("x=//", RED, "=", RED, " ok")], []),
        (_join("//", RED, " = ", FAKE_SECRET), [_join("//", RED)], [FAKE_SECRET]),
        (_join("//", RED, " = ok"), [_join("//", RED, " = ok")], []),
        (_join("//", RED, "= ok"), [_join("//", RED, "= ok")], []),
        (_join(SCH, RED, "=", RED, " ", FAKE_SECRET), [_join(SCH, RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "=", FAKE_SECRET, "/p"), [_join("x=//", RED, "/p")], [FAKE_SECRET]),
        (_join("x=//", RED, " = ", RED, " ", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("=", RED, " // ", RED, " ", FAKE_SECRET), [_join("=", RED)], [FAKE_SECRET]),
        # Wave 6: cli_token_eq and non-token flag preservation
        (_join("cli --to", "ken=", FAKE_SECRET, " ok"), [_join("cli --to", "ken=", RED, " ok")], [FAKE_SECRET]),
        (_join("cli --to", "ken ", FAKE_SECRET, " ok"), [_join("cli --to", "ken ", RED, " ok")], [FAKE_SECRET]),
        (_join("cli --to", 'ken="', FAKE_SECRET, '" ok'), [_join("cli --to", 'ken="', RED, '" ok')], [FAKE_SECRET]),
        (_join("cli --to", "ken='", FAKE_SECRET, "' ok"), [_join("cli --to", "ken='", RED, "' ok")], [FAKE_SECRET]),
        (_join("cli --to", "ken=", RED, " ok"), [_join("cli --to", "ken=", RED, " ok")], []),
        (_join("cli --to", "ken=", RED, " ", FAKE_SECRET, " ok"), [_join("cli --to", "ken=", RED, " ok")], [FAKE_SECRET]),
        (_join("cli --to", "kenizer=abc ok"), [_join("cli --to", "kenizer=abc ok")], [RED]),
        # Wave 6: ovh_cons_key_q, der_b64_sec1, and mixed-case age secret
        (_join("ovh_cons_key='", FAKE_SECRET, "'"), [_join("ovh_cons_key='", RED, "'")], [FAKE_SECRET]),
        (_join("ovh_cons_key=", FAKE_SECRET), [_join("ovh_cons_key=", RED)], [FAKE_SECRET]),
        (_join("OVH_CONS_KEY=", FAKE_SECRET), [_join("OVH_CONS_KEY=", RED)], [FAKE_SECRET]),
        (_join("ovh-cons-key: ", FAKE_SECRET), [_join("ovh-cons-key: ", RED)], [FAKE_SECRET]),
        (_join("ovh-cons-key=", FAKE_SECRET), [_join("ovh-cons-key=", RED)], [FAKE_SECRET]),
        (_join("ovhConsKey=", FAKE_SECRET), [_join("ovhConsKey=", RED)], [FAKE_SECRET]),
        (_join("ovh_cons_key_required: true"), [_join("ovh_cons_key_required: true")], [RED]),
        (_join("MHc", "CAQEE", "AbCdEf01" * 4), [RED], [_join("MHc", "CAQEE")]),
        (_join("blob=", "MHc", "CAQEE", "AbCdEf01" * 5, " end"), [_join("blob=", RED, " end")], [_join("MHc", "CAQEE")]),
        (_join("MHc", "CAQEE", "A" * 31), [_join("MHc", "CAQEE", "A" * 31)], [RED]),
        (_join("AMHc", "CAQEE", "A" * 40), [_join("AMHc", "CAQEE", "A" * 40)], [RED]),
        (_join("MHc", "CAQEE"), [_join("MHc", "CAQEE")], [RED]),
        (_join("AGE-", "SEC", "RET-", "KEY-1", "q" * 58), [RED], [_join("AGE-", "SEC", "RET-")]),
        (_join("age-", "sec", "ret-", "key-1", "Q" * 58), [RED], [_join("age-", "sec", "ret-")]),
        (_join("Age-", "Sec", "ret-", "Key-1", (_BECH32_UNIT.lower() * 6)[:41]), [RED], [_join("Age-", "Sec", "ret-")]),
    ]
    for raw, must_have, must_not in cases:
        once = CT.sanitize_diagnostic(raw, max_bytes=4096)
        twice = CT.sanitize_diagnostic(once, max_bytes=4096)
        assert twice == once, f"non-idempotent on {raw!r}: {once!r} -> {twice!r}"
        for needle in must_have:
            assert needle in once, f"missing {needle!r} in {once!r} (from {raw!r})"
        for banned in must_not:
            assert banned not in once, f"leaked {banned!r} in {once!r} (from {raw!r})"


def test_sanitize_diagnostic_50k_timings_linear():
    n = 50_000
    payloads = {
        "open_brackets": "[" * n,
        "wrapped_redacted": ("[" * 24_995) + RED + ("]" * 24_995),
        "at_runs": "@" * n,
        "pct40_runs": "%40" * (n // 3),
        "pct2540_runs": "%2540" * (n // 5),
        "scheme_runs": SCH * (n // len(SCH)),
        "colon_at_runs": "a:b@" * (n // 4),
        "colon_no_at": "a:" * (n // 2),
        "mii_runs": _join("M", "II") * (n // 3),
        "age_runs": _join("AGE-", "SEC", "RET-") * (n // 11),
        "digest_runs": _join(DIGEST_WORD, " ") * (n // 7),
        "digest_param_runs": _join(DIGEST_WORD, " username=a,") * (n // 18),
        "ppk_esc_runs": _join(PPK_PRIV_LINES, ": 1\\n") * (n // 20),
        "ppk_hdr_runs": _join(PPK_HDR_2, "\\n") * (n // 30),
        "ppk_v3_r_runs": _join(PPK_HDR_3, "\r", PPK_PRIV_LINES, ": 1\r") * 1000,
        "ppk_headerless_r_runs": _join(PPK_PRIV_LINES, ": 1\r") * 2500,
        "kv_esc_quotes": _join('\\"', PW_KEY, '\\": \\"') + ('\\\\"' * 10_000),
        "bearer_runs": _join(BEARER_WORD, " ") * (n // 7),
        "xauth_runs": _join(HDR_XAUTH, " ") * (n // 13),
        "hdr_crlf_runs": _join("\r\n", HDR_XAUTH, " ") * 3000,
        "export_runs": _join("exp", "ort A=") * (n // 9),
        "csi_runs": "\x1b[31m" * (n // 5),
        "osc_unclosed": "\x1b]" * (n // 2),
        "eq_runs": "a=" * (n // 2),
        "pem_unclosed": PEM_START + ("A" * n),
        "dbl_bracket_hex": ("[" * 25_000) + ("a" * 64) + "]]",
        "slash_at_runs": "/@" * (n // 2),
        "ui_stop_runs": " a@b " * (n // 5),
        "tok_lbrack_sp": _join(TOK_KEY, " [") * (n // 7),
        "tok_lbrack_run": _join(TOK_KEY, " ") + ("[" * n),
        "tok_lbrack_eq": _join(TOK_KEY, "=") + ("[" * n),
        "https_ats_sp": SCH + ("@ " * (n // 2)),
        "https_bare_at": _join(SCH, "@") * (n // 9),
        "pct_mixed": "%40%2f%3a%2540%253a" * 2700,
        "cli_u_100k": _join(CLI_U, " ") * 33_333,
        "enc2_https_rep": _join(SCH, "a%253ab%2540", FAKE_HOST, " ") * 2630,
        "glpat_runs": _join("gl", "pat-") * (n // 6),
        "glpat_dots": _join("gl", "pat-", "a") + ("a." * (n // 2)),
        "glpat_spaced": _join(" ", "gl", "pat-") * (n // 7),
        "glpat_dot_flood": _join("gl", "pat-") + ("." * n),
        "hf_runs": _join(" ", "hf", "_") * (n // 4),
        "tok_red_sp_runs": _join(TOK_KEY, "=", RED, " ") * (n // 17),
        "tok_red_x_runs": _join(TOK_KEY, "=", RED) + (" x" * (n // 2)),
        "tok_red_dup_runs": _join(TOK_KEY, "=", RED, " ") + (RED + " ") * (n // 11),
        "eq_dbl_slash_red_runs": _join("x=//", RED, " ") * (n // 15),
        "bearer_dbl_slash_runs": _join(BEARER_WORD, " //", RED, " ") * (n // 20),
        "ed25519_runs": _join(" MC4", "CAQAw") * (n // 9),
        "pct_tok_red_runs": _join(TOK_KEY, "%3D", RED, "%20") * (n // 21),
        "pct_tok_sp_flood": _join("tok", "%20" * 500) * (n // 1503) + "%3d",
        "pct_hdr_sp_flood": _join(COOKIE_WORD.lower(), "%20" * 500) * (n // 1506) + "%3a",
        "pct_bearer_sp_flood": _join(BEARER_WORD.lower(), "%20" * 500) * (n // 1506) + "%20",
        "parent_walk_runs": _join(SCH, "/", "a/" * (n // 2), ":1@", FAKE_HOST),
        "tok_red_sp_dbl_end": _join(TOK_KEY, "=", RED, " ") * (n // 17) + "//",
        "dbl_slash_eq_red_sp": _join("//", RED, "=", RED, " ") * (n // 24),
        "eq_red_dbl_red_sp": _join("=", RED, "//", RED, " ") * (n // 24),
        "dbl_slash_red_eq_runs": _join("//", RED, "=") * (n // 13),
        "slash_flood_red": ("/" * n) + RED,
        "slash_flood_ok": ("/" * n) + "ok",
        "eq_red_sp_dbl_end": _join("=", RED, " ") * (n // 12) + "//",
        "cli_token_red_sp": _join("cli --to", "ken=", RED, " ") * (n // 23),
        "pct_slash_runs": ("a%2f" * (n // 4)) + RED + "%40" + FAKE_HOST + "%2fp",
        "bare_slash_runs": ("a/" * (n // 2)) + "x@" + FAKE_HOST + "/p",
        "sec1_runs": _join(" MHc", "CAQEE") * (n // 9),
        "age_mixed_runs": _join("Age-", "Sec", "ret-", "Key-1") * (n // 16),
        "ovh_cons_runs": _join("ovh_cons_key=", RED, " ") * (n // 24),
        "basic_red_runs": _join("Ba", "sic ", RED, " ", "Ba", "sic ") * (n // 24),
        "ovh_app_cli_runs": _join("cli --ovh-", "app-", "key=", RED, " ") * (n // 29),
        "ovh_cons_hdr_runs": _join("X-Ovh-", "Cons-", "Key ", RED, " ") * (n // 26),
        "eq_dbl_slash_ext_runs": _join("x=//", RED, "abc/p ") * (n // 21),
        "cli_token_dbl_slash_runs": _join("cli --to", "ken=", RED, " // ") * (n // 26),
        "tok_yaml_retry_runs": _join(TOK_KEY, ": ", RED, " retry ") * (n // 24),
    }
    for name, payload in payloads.items():
        t1s: list[float] = []
        t2s: list[float] = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = CT.sanitize_diagnostic(payload, max_bytes=len(payload) + 64)
            t1s.append(time.perf_counter() - t0)
            t1 = time.perf_counter()
            out2 = CT.sanitize_diagnostic(out, max_bytes=len(out) + 64)
            t2s.append(time.perf_counter() - t1)
            assert out2 == out, f"{name} not idempotent"
        med1 = statistics.median(t1s)
        med2 = statistics.median(t2s)
        assert med1 < 0.30, f"{name} median took {med1:.4f}s (>=0.30s)"
        assert med2 < 0.30, f"{name} pass 2 median took {med2:.4f}s (>=0.30s)"

    # Verify O(N) scaling ratios (50k -> 100k) with median-of-3 to avoid GC/jitter flakes.
    ratio_cases = {
        "https_ats_sp": lambda sz: SCH + ("@ " * (sz // 2)),
        "https_bare_at": lambda sz: _join(SCH, "@") * (sz // 9),
        "glpat_dots": lambda sz: _join("gl", "pat-", "a") + ("a." * (sz // 2)),
        "tok_red_sp_runs": lambda sz: _join(TOK_KEY, "=", RED, " ") * (sz // 17),
        "tok_red_dup_runs": lambda sz: _join(TOK_KEY, "=", RED, " ") + (RED + " ") * (sz // 11),
        "pct_tok_red_runs": lambda sz: _join(TOK_KEY, "%3D", RED, "%20") * (sz // 21),
        "eq_dbl_slash_red_runs": lambda sz: _join("x=//", RED, " ") * (sz // 15),
        "parent_walk_runs": lambda sz: _join(SCH, "/", "a/" * (sz // 2), ":1@", FAKE_HOST),
        "dbl_slash_eq_red_sp": lambda sz: _join("//", RED, "=", RED, " ") * (sz // 24),
        "eq_red_dbl_red_sp": lambda sz: _join("=", RED, "//", RED, " ") * (sz // 24),
        "dbl_slash_red_eq_runs": lambda sz: _join("//", RED, "=") * (sz // 13),
        "cli_token_red_sp": lambda sz: _join("cli --to", "ken=", RED, " ") * (sz // 23),
        "pct_slash_runs": lambda sz: ("a%2f" * (sz // 4)) + RED + "%40" + FAKE_HOST + "%2fp",
        "basic_red_runs": lambda sz: _join("Ba", "sic ", RED, " ", "Ba", "sic ") * (sz // 24),
        "eq_dbl_slash_ext_runs": lambda sz: _join("x=//", RED, "abc/p ") * (sz // 21),
        "cli_token_dbl_slash_runs": lambda sz: _join("cli --to", "ken=", RED, " // ") * (sz // 26),
    }
    for name, build in ratio_cases.items():
        p50 = build(50_000)
        p100 = build(100_000)
        t50 = statistics.median(
            _time_sanitize(p50) for _ in range(3)
        )
        t100 = statistics.median(
            _time_sanitize(p100) for _ in range(3)
        )
        cap = max(t50 * 4.0, 0.05)
        assert t100 < cap, f"{name} scaling superlinear: 50k={t50:.4f}s, 100k={t100:.4f}s (cap={cap:.4f}s)"


def _time_sanitize(payload: str) -> float:
    t0 = time.perf_counter()
    CT.sanitize_diagnostic(payload, max_bytes=len(payload) + 64)
    return time.perf_counter() - t0


def test_looks_like_smuggled_secret_cases():
    pred = CT._looks_like_smuggled_secret
    b64_slash = _join("AbCdEf", "12/", "34567890")
    b64_slash_pad = _join("AbCdEf", "12/", "34567==")
    jwt_shape = _join("abCD12", ".", "efGH34", ".", "ijKL56")
    camel_16 = _join("AbCdEfGh", "IjKlMnOp")
    camel_secret = _join("My", "Sec", "ret", "Key")
    dash_secret = _join("-s3", "cr3t", "Tok99")
    assert not pred("")
    assert not pred("retry")
    assert not pred("subcommand")
    assert not pred("--verbose")
    assert not pred(_join("--s3", "cr3t", "Tok99"))
    assert not pred("-v")
    assert not pred("-flag")
    assert not pred("-foo")
    assert not pred("-")
    assert not pred(_join(RED, "tail"))
    assert not pred(_join(SCH, FAKE_HOST))
    assert not pred(_join(SCH_HTTP, FAKE_HOST))
    assert not pred("AbCd1234:")
    assert not pred("AbCd1234:.")
    assert not pred(_join("AbCd1234", "%3a"))
    assert not pred(_join("AbCd1234", "%253A"))
    assert not pred(_join("AbCd1234", "%3A."))
    assert not pred(_join("my", "sec", "ret", "\u00e9"))
    assert not pred(_join("sec", "r\u00e9", "tok"))
    assert not pred("missing")
    assert not pred("ok")
    assert not pred("FOO=bar")
    assert not pred("a=b==")
    assert not pred("====")
    assert not pred("owner/repo")
    assert not pred(_join("abCD", "/1=="))
    assert not pred(_join("example", ".com/api"))
    assert not pred(_join("Api1.example", ".com:8443"))
    assert not pred("v1.2.3")
    assert not pred("MyLong_Snake_Case")
    assert not pred("ValueError")
    assert not pred("RuntimeWarning")
    assert not pred("CustomException")
    for non_secret in (
        "sha1", "sha256", "sha384", "sha512", "md5", "base64", "utf8", "utf16",
        "ipv4", "ipv6", "http2", "http3", "tls12", "tls13", "oauth2", "python3",
        "node22", "ubuntu24", "ed25519", "x25519", "ed448", "x448", "rsa2048",
        "rsa4096", "ecdsa256", "pkcs8", "x509",
    ):
        assert not pred(non_secret), f"unexpected match on {non_secret!r}"
    assert pred(_join("abc", "123"))
    assert pred(_join("my", "sec", "ret"))
    assert pred(_join("MYK", "12AB"))
    assert pred(_join("abcdefg", "1"))
    assert pred(dash_secret)
    assert pred(FAKE_SECRET)
    assert pred(_join("Ab1", "cD"))
    assert pred(_join("Ab1", "cD2"))
    assert pred(_join("SECRET", "12"))
    assert pred(_join("tok", "en123"))
    assert pred(_join("abcdefgh", "ijklm1"))
    assert pred(_join("abcd", "1234=="))
    assert pred(b64_slash)
    assert pred(b64_slash_pad)
    assert pred(jwt_shape)
    assert pred(camel_16)
    assert pred(camel_secret)


def test_wave6_remediation_idempotency_and_bounds():
    assert CT.MAX_ERROR_BYTES == 512
    ex_com = _join("example", ".com")
    gh_com = _join("git", "hub.com")
    cli_tok_eq = _join("cli --to", "ken=")
    ovh_cons_q = _join("ovh_", "cons_", "key=")
    ovh_app_q = _join("ovh_", "app_", "key=")
    ovh_cons_pct = _join("x%3f", "ovh_", "cons_", "key%3D")
    ovh_app_pct = _join("x%3f", "ovh_", "app_", "key%3D")
    b64_slash = _join("AbCdEf", "12/", "34567890")
    age_bad_1 = _join("AGE-", "SEC", "RET-", "KEY-1", "1", "q" * 24)
    age_bad_b = _join("AGE-", "SEC", "RET-", "KEY-1", "q" * 12, "b", "q" * 12)
    age_bad_i = _join("AGE-", "SEC", "RET-", "KEY-1", "q" * 12, "i", "q" * 12)
    age_bad_o = _join("AGE-", "SEC", "RET-", "KEY-1", "q" * 12, "o", "q" * 12)
    age_ok_upper = _join("AGE-", "SEC", "RET-", "KEY-1", _BECH32_UNIT * 4)
    age_ok_lower = _join("age-", "sec", "ret-", "key-1", _BECH32_UNIT.lower() * 4)
    age_ok_mixed = _join("Age-", "Sec", "ret-", "Key-1", _join("QpZr", "Y9x8") * 4)
    cases = [
        # C1: glued = inside =//[REDACTED] and //[REDACTED]= tails
        (_join("x=//", RED, "abc=def"), [_join("x=//", RED)], ["abc=def", "=def"]),
        (_join("//", RED, "=abc=def"), [_join("//", RED)], ["abc=def", "=def"]),
        (_join("url=//", RED, " ok"), [_join("url=//", RED, " ok")], []),
        (_join("//", RED, " key=val"), [_join("//", RED, " key=val")], []),
        # C2: bare single [REDACTED] preserves non-secret trailing args across passes
        (_join(cli_tok_eq, FAKE_SECRET, " subcommand"), [_join(cli_tok_eq, RED, " subcommand")], [FAKE_SECRET]),
        (_join(cli_tok_eq, FAKE_SECRET, " owner/repo"), [_join(cli_tok_eq, RED, " owner/repo")], [FAKE_SECRET]),
        (_join(cli_tok_eq, RED, " subcommand"), [_join(cli_tok_eq, RED, " subcommand")], []),
        (_join(cli_tok_eq, RED, " owner/repo"), [_join(cli_tok_eq, RED, " owner/repo")], []),
        (_join(cli_tok_eq, RED, " ", b64_slash), [_join(cli_tok_eq, RED)], [b64_slash]),
        (_join(cli_tok_eq, "//", RED, " subcommand"), [_join(cli_tok_eq, RED, " subcommand")], []),
        (_join(TOK_KEY, "=", FAKE_SECRET, " retry"), [_join(TOK_KEY, "=", RED, " retry")], [FAKE_SECRET]),
        (_join(BEARER_WORD, " ", FAKE_SECRET, " retry"), [_join(BEARER_WORD, " ", RED, " retry")], [FAKE_SECRET]),
        # I1: benign dir exclusions, u/alice & u/git preservation, and host-only u/<S>@host
        (_join("u/", FAKE_SECRET, "@", ex_com), [_join(RED, "@", ex_com)], [FAKE_SECRET]),
        (_join("users/", "alice@", ex_com, "/p"), [_join("users/", "alice@", ex_com, "/p")], [RED]),
        (_join("docs/", "alice@", ex_com, "/profile"), [_join("docs/", "alice@", ex_com, "/profile")], [RED]),
        (_join("u/", "alice@", ex_com, "/p"), [_join("u/", "alice@", ex_com, "/p")], [RED]),
        (_join("u/", "git@", gh_com, "/org/repo"), [_join("u/", "git@", gh_com, "/org/repo")], [RED]),
        # I2: OVH query keys (raw + percent-encoded) and Bech32 age_secret validation
        (_join("?", ovh_cons_q, FAKE_SECRET, "&x=1"), [_join("?", ovh_cons_q, RED, "&x=1")], [FAKE_SECRET]),
        (_join("?", ovh_app_q, FAKE_SECRET), [_join("?", ovh_app_q, RED)], [FAKE_SECRET]),
        (_join(ovh_cons_pct, FAKE_SECRET, "%26x%3D1"), [_join(ovh_cons_pct, RED, "%26x%3D1")], [FAKE_SECRET]),
        (_join(ovh_app_pct, FAKE_SECRET), [_join(ovh_app_pct, RED)], [FAKE_SECRET]),
        (age_bad_1, [age_bad_1], [RED]),
        (age_bad_b, [age_bad_b], [RED]),
        (age_bad_i, [age_bad_i], [RED]),
        (age_bad_o, [age_bad_o], [RED]),
        (age_ok_upper, [RED], [_join("AGE-", "SEC", "RET-")]),
        (age_ok_lower, [RED], [_join("age-", "sec", "ret-")]),
        (age_ok_mixed, [RED], [_join("Age-", "Sec", "ret-")]),
    ]
    for max_bytes in (1_000_000, 512):
        for raw, must_have, must_not in cases:
            p1 = CT.sanitize_diagnostic(raw, max_bytes=max_bytes)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=max_bytes)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=max_bytes)
            assert p2 == p1, f"pass 2 mismatch (max_bytes={max_bytes}) on {raw!r}: {p1!r} -> {p2!r}"
            assert p3 == p2, f"pass 3 mismatch (max_bytes={max_bytes}) on {raw!r}: {p2!r} -> {p3!r}"
            for needle in must_have:
                assert needle in p1, f"missing {needle!r} (max_bytes={max_bytes}) in {p1!r} (from {raw!r})"
            for banned in must_not:
                assert banned not in p1, f"leaked {banned!r} (max_bytes={max_bytes}) in {p1!r} (from {raw!r})"


def test_wave6_round2_remediation():
    ex_com = _join("example", ".com")
    gh_com = _join("git", "hub.com")
    cli_tok_eq = _join("cli --to", "ken=")
    basic_w = _join("Ba", "sic")
    hdr_ovh_cons_key = _join("X-Ovh-", "Cons-", "Key")
    cli_ovh_app = _join("--ovh-", "app-", "key")
    cli_ovh_cons = _join("--ovh-", "cons-", "key")
    pw_sec = _join("sec", "ret", "pass")
    pw_s3c = _join("s3", "cr3t")
    pw_w0rd = _join("pass", "w0rd")
    pw_my = _join("my_", "pass")
    cases = [
        # C1: all 8 Reviewer A repros (+ scheme/dbl-slash spaced colon variants)
        (_join("u/", FAKE_SECRET, ":", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, ":", RED, "@", ex_com), [_join(RED, "@", ex_com)], [FAKE_SECRET]),
        (_join("u%2F", FAKE_SECRET, "%3A", RED, "%40", ex_com, "%2Fp"), [_join(RED, "%40", ex_com, "%2Fp")], [FAKE_SECRET]),
        (_join("u%252F", FAKE_SECRET, "%253A", RED, "%2540", ex_com, "%252Fp"), [_join(RED, "%2540", ex_com, "%252Fp")], [FAKE_SECRET]),
        (_join("users/", FAKE_SECRET, ":", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join(SCH, "u/", FAKE_SECRET, ":", RED, "@", ex_com, "/p"), [_join(SCH, RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("//u/", FAKE_SECRET, ":", RED, "@", ex_com, "/p"), [_join("//", RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, " :", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join(SCH, "u/", FAKE_SECRET, " :", RED, "@", ex_com, "/p"), [_join(SCH, RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("//u/", FAKE_SECRET, " :", RED, "@", ex_com, "/p"), [_join("//", RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        # C2: bare slash u/ and user/ allowlist
        (_join("u/", pw_sec, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [pw_sec]),
        (_join("u/", pw_s3c, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [pw_s3c]),
        (_join("u/", pw_w0rd, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [pw_w0rd]),
        (_join("u/", pw_my, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [pw_my]),
        (_join("u/", pw_sec, "@", ex_com), [_join(RED, "@", ex_com)], [pw_sec]),
        (_join("user/", pw_sec, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [pw_sec]),
        (_join("u/", "alice@", ex_com, "/p"), [_join("u/", "alice@", ex_com, "/p")], [RED]),
        (_join("u/", "alice_smith@", ex_com, "/p"), [_join("u/", "alice_smith@", ex_com, "/p")], [RED]),
        (_join("u/", "git@", gh_com, "/org/repo"), [_join("u/", "git@", gh_com, "/org/repo")], [RED]),
        # C3: _redact_eq_dbl_slash_redacted quoted =/= , glued -<S>, abc/<S>, abc?x=<S>, abc%2f<S>
        (_join('x=//', RED, '="', FAKE_SECRET, '"'), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join('x=//', RED, '= "', FAKE_SECRET, '"'), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "='", FAKE_SECRET, "'"), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "= '", FAKE_SECRET, "'"), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join('x=//', RED, '= "ok"'), [_join("x=//", RED, '= "ok"')], []),
        (_join("x=//", RED, "-", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " -", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " -v"), [_join("x=//", RED, " -v")], []),
        (_join("x=//", RED, "abc/", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "abc?x=", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "abc%2f", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "abc%252f", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, "abc%2f", FAKE_SECRET, "%20ok"), [_join("x=//", RED, "%20ok")], [FAKE_SECRET]),
        # C4: cli --token=[REDACTED] // <S>, Basic [REDACTED] Basic <S>, curl -u [REDACTED] <S> / "<S>"
        (_join(cli_tok_eq, RED, " // ", FAKE_SECRET), [_join(cli_tok_eq, RED)], [FAKE_SECRET]),
        (_join(cli_tok_eq, RED, " // ", FAKE_SECRET, " ok"), [_join(cli_tok_eq, RED, " ok")], [FAKE_SECRET]),
        (_join(cli_tok_eq, RED, " / ", FAKE_SECRET), [_join(cli_tok_eq, RED)], [FAKE_SECRET]),
        (_join(cli_tok_eq, RED, " // ok"), [_join(cli_tok_eq, RED, " // ok")], []),
        (_join(basic_w, " ", RED, " ", basic_w, " ", FAKE_SECRET), [_join(basic_w, " ", RED)], [FAKE_SECRET]),
        (_join(basic_w, " ", RED, " ", basic_w, " ", FAKE_SECRET, " ok"), [_join(basic_w, " ", RED, " ok")], [FAKE_SECRET]),
        (_join(basic_w, " ", RED, " ", basic_w, " ok"), [_join(basic_w, " ", RED, " ", basic_w, " ok")], []),
        (_join(CLI_TOOL, CLI_U, " ", RED, " ", FAKE_SECRET), [_join(CLI_TOOL, CLI_U, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", RED, ' "', FAKE_SECRET, '"'), [_join(CLI_TOOL, CLI_U, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", RED, ' "', SCH, ex_com, '"'), [_join(CLI_TOOL, CLI_U, " ", RED, ' "', SCH, ex_com, '"')], []),
        (_join(CLI_TOOL, CLI_U, " ", RED, " -v"), [_join(CLI_TOOL, CLI_U, " ", RED, " -v")], []),
        # I2: retry preservation & token%3D<S>%20retry idempotency & Decision A #4 chained stops
        (_join("x=//", RED, " retry"), [_join("x=//", RED, " retry")], []),
        (_join(TOK_KEY, ": ", FAKE_SECRET, " retry"), [_join(TOK_KEY, ": ", RED, " retry")], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", RED, " retry"), [_join(TOK_KEY, "=", RED, " retry")], [_join(RED, " ", RED)]),
        (_join("x=//", RED, " ", RED, " retry"), [_join("x=//", RED, " retry")], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "%3D", FAKE_SECRET, "%20retry"), [_join(TOK_KEY, "%3D", RED, "%20retry")], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3D", RED, "%20", RED, "%20retry"), [_join(TOK_KEY, "%3D", RED, "%20retry")], [_join(RED, "%20", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " done"), [_join(TOK_KEY, "=", RED, " done")], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " next"), [_join(TOK_KEY, "=", RED, " next")], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " end"), [_join(TOK_KEY, "=", RED, " end")], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " --verbose"), [_join(TOK_KEY, "=", RED, " --verbose")], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " -v"), [_join(TOK_KEY, "=", RED, " -v")], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " X-Ok: hi"), [_join(TOK_KEY, "=", RED, " X-Ok: hi")], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " HT", "TP://", ex_com), [_join(TOK_KEY, "=", RED, " HT", "TP://", ex_com)], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " FOO=bar"), [_join(TOK_KEY, "=", RED, " FOO=bar")], [_join(RED, " ", RED)]),
        # I3: OVH short-key headers (no-colon) & CLI flags
        (_join(hdr_ovh_cons_key, " ", FAKE_SECRET), [_join(hdr_ovh_cons_key, " ", RED)], [FAKE_SECRET]),
        (_join(HDR_OVH_APP_KEY, " ", FAKE_SECRET), [_join(HDR_OVH_APP_KEY, " ", RED)], [FAKE_SECRET]),
        (_join("cli ", cli_ovh_app, "=", FAKE_SECRET), [_join("cli ", cli_ovh_app, "=", RED)], [FAKE_SECRET]),
        (_join("cli ", cli_ovh_cons, "=", FAKE_SECRET), [_join("cli ", cli_ovh_cons, "=", RED)], [FAKE_SECRET]),
        (_join("cli ", cli_ovh_app, " ", FAKE_SECRET), [_join("cli ", cli_ovh_app, " ", RED)], [FAKE_SECRET]),
        (_join("cli ", cli_ovh_cons, " ", FAKE_SECRET), [_join("cli ", cli_ovh_cons, " ", RED)], [FAKE_SECRET]),
        (_join("cli ", cli_ovh_app, "=", RED, " // ", FAKE_SECRET), [_join("cli ", cli_ovh_app, "=", RED)], [FAKE_SECRET]),
        (_join("cli ", cli_ovh_cons, "=", RED, " // ", FAKE_SECRET), [_join("cli ", cli_ovh_cons, "=", RED)], [FAKE_SECRET]),
        (_join("cli ", cli_ovh_app, "-required=true"), [_join("cli ", cli_ovh_app, "-required=true")], [RED]),
        (_join("cli ", cli_ovh_cons, "-required=true"), [_join("cli ", cli_ovh_cons, "-required=true")], [RED]),
        # Round 3 C1: spaced ':' / '/' before [REDACTED]@host
        (_join("u/", FAKE_SECRET, ": ", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, " : ", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, "/ ", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, " /", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("u/", FAKE_SECRET, " / ", RED, "@", ex_com, "/p"), [_join(RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join(SCH, "u/", FAKE_SECRET, ": ", RED, "@", ex_com, "/p"), [_join(SCH, RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join(SCH, "u/", FAKE_SECRET, " : ", RED, "@", ex_com, "/p"), [_join(SCH, RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join(SCH, "u/", FAKE_SECRET, "/ ", RED, "@", ex_com, "/p"), [_join(SCH, RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join(SCH, "u/", FAKE_SECRET, " /", RED, "@", ex_com, "/p"), [_join(SCH, RED, "@", ex_com, "/p")], [FAKE_SECRET]),
        (_join("foo: ", RED, "@", ex_com, "/p"), [_join("foo: ", RED, "@", ex_com, "/p")], []),
        (_join(SCH, ex_com, "/ ", RED, "@", ex_com, "/p"), [_join(SCH, ex_com, "/ ", RED, "@", ex_com, "/p")], []),
        (_join("see / ", RED, "@", ex_com, "/p"), [_join("see / ", RED, "@", ex_com, "/p")], []),
        # Round 3 C2: '-' secret-shaped tail vs CLI flags
        (_join(cli_tok_eq, RED, " ", _join("-s3", "cr3t", "Tok99")), [_join(cli_tok_eq, RED)], [_join("s3", "cr3t", "Tok99")]),
        (_join(cli_tok_eq, RED, " --verbose"), [_join(cli_tok_eq, RED, " --verbose")], []),
        (_join(cli_tok_eq, RED, " -v"), [_join(cli_tok_eq, RED, " -v")], []),
        (_join(cli_tok_eq, RED, " -foo"), [_join(cli_tok_eq, RED, " -foo")], []),
        (_join(cli_tok_eq, RED, " -"), [_join(cli_tok_eq, RED, " -")], []),
        (_join(cli_tok_eq, RED, " // --verbose"), [_join(cli_tok_eq, RED, " // --verbose")], []),
        (_join(cli_tok_eq, RED, " // -v"), [_join(cli_tok_eq, RED, " // -v")], []),
        (_join(cli_tok_eq, RED, " // -foo"), [_join(cli_tok_eq, RED, " // -foo")], []),
        # Round 3 I2: '&' boundary and glued CLI flag preservation
        (_join("x=//", RED, "/abc?x=", FAKE_SECRET, "&y=ok"), [_join("x=//", RED, "&y=ok")], [FAKE_SECRET]),
        (_join("x=//", RED, "-v"), [_join("x=//", RED, "-v")], []),
        (_join("x=//", RED, "--verbose"), [_join("x=//", RED, "--verbose")], []),
        (_join("x=//", RED, "-foo"), [_join("x=//", RED, "-foo")], []),
        # Round 3 I3: Basic duplicate [REDACTED] collapse with safe trailing word
        (_join(basic_w, " ", RED, " ", RED, " ok"), [_join(basic_w, " ", RED, " ok")], [_join(RED, " ", RED)]),
        (_join(basic_w, " ", RED, " ", RED, " retry"), [_join(basic_w, " ", RED, " retry")], [_join(RED, " ", RED)]),
        # Round 3 I4: non-ASCII stems, %3a/%253a, and '='/%3d/%253d before quotes/[REDACTED]
        (_join(TOK_KEY, "=", RED, " ", _join("sec", "ret", "\u00e9s")), [_join(TOK_KEY, "=", RED, " ", _join("sec", "ret", "\u00e9s"))], []),
        (_join(TOK_KEY, "=", RED, " ", RED, " ", _join("sec", "ret", "%3A")), [_join(TOK_KEY, "=", RED, " ", _join("sec", "ret", "%3A"))], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " ", _join("sec", "ret", "%253A")), [_join(TOK_KEY, "=", RED, " ", _join("sec", "ret", "%253A"))], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, ' foo="', RED, '"'), [_join(TOK_KEY, "=", RED, ' foo="', RED, '"')], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, ' foo="bar"'), [_join(TOK_KEY, "=", RED, ' foo="bar"')], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, ' foo%3D"bar"'), [_join(TOK_KEY, "=", RED, ' foo%3D"bar"')], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, ' foo%253D"bar"'), [_join(TOK_KEY, "=", RED, ' foo%253D"bar"')], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " foo%3D", RED), [_join(TOK_KEY, "=", RED, " foo%3D", RED)], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", RED, " foo%253D", RED), [_join(TOK_KEY, "=", RED, " foo%253D", RED)], [_join(RED, " ", RED)]),
        (_join(TOK_KEY, "=", RED, " ", PW_KEY, '="', RED, '"'), [_join(TOK_KEY, "=", RED, " ", PW_KEY, '="', RED, '"')], []),
        (_join(TOK_KEY, "=", RED, " ", PW_KEY, '="bar"'), [_join(TOK_KEY, "=", RED, " ", PW_KEY, '="', RED, '"')], ['"bar"']),
    ]
    for max_bytes in (1_000_000, 512):
        for raw, must_have, must_not in cases:
            p1 = CT.sanitize_diagnostic(raw, max_bytes=max_bytes)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=max_bytes)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=max_bytes)
            assert p2 == p1, f"pass 2 mismatch (max_bytes={max_bytes}) on {raw!r}: {p1!r} -> {p2!r}"
            assert p3 == p2, f"pass 3 mismatch (max_bytes={max_bytes}) on {raw!r}: {p2!r} -> {p3!r}"
            for needle in must_have:
                assert needle in p1, f"missing {needle!r} (max_bytes={max_bytes}) in {p1!r} (from {raw!r})"
            for banned in must_not:
                assert banned not in p1, f"leaked {banned!r} (max_bytes={max_bytes}) in {p1!r} (from {raw!r})"

    # I1: pad=470..520 default max_bytes=512 truncation idempotency sweep
    for tmpl in (
        _join("u/", FAKE_SECRET, "@", ex_com, "/p"),
        _join("u%2F", FAKE_SECRET, "%40", ex_com, "%2Fp"),
        _join("u%252F", FAKE_SECRET, "%2540", ex_com, "%252Fp"),
        _join(TOK_KEY, "%3D", FAKE_SECRET, "%20retry"),
        _join(TOK_KEY, "%253D", FAKE_SECRET, "%2520retry"),
    ):
        for pad in range(470, 521):
            raw = ("a" * pad) + " " + tmpl
            p1 = CT.sanitize_diagnostic(raw, max_bytes=512)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=512)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=512)
            assert len(p1.encode("utf-8")) <= 512
            assert FAKE_SECRET not in p1, f"leaked secret for {tmpl!r} pad={pad}: {p1!r}"
            assert p2 == p1, f"pass 2 mismatch for {tmpl!r} pad={pad}: {p1!r} -> {p2!r}"
            assert p3 == p2, f"pass 3 mismatch for {tmpl!r} pad={pad}: {p2!r} -> {p3!r}"


def test_wave6_round4_remediation():
    cli_tok_eq = _join("cli --to", "ken=")
    tok_colon = _join(TOK_KEY, ": ")
    flg_abc = _join("-abc", "123")
    flg_s3c = _join("-s3", "cr3t")
    flg_hex = _join("-dead", "beef", "1234")
    smug_tok = _join("s3", "cr3t", "Tok99", "XyZ")
    b64_mix = _join("AbCd", "1234")
    b64_up = _join("YWJj", "ZGVm")
    # I1: strict ASCII lowercase CLI-flag detection
    for not_flag in (flg_abc, flg_s3c, flg_hex, "-_--_", _join("-a", "\u00e9")):
        assert not CT._is_cli_flag_tok(not_flag), f"expected False for {not_flag!r}"
    for ok_flag in ("-", "-v", "-flag", "-dry-run", "--verbose"):
        assert CT._is_cli_flag_tok(ok_flag), f"expected True for {ok_flag!r}"

    # I2: plain-identifier KV stem classifier
    for plain in ("foo", "FOO", "foo1", PW_KEY, _join(PW_KEY, "1"), "api_key", "api.key-1", "apiKey"):
        assert CT._is_plain_kv_stem(plain), f"expected plain KV stem for {plain!r}"
    for non_plain in (b64_mix, b64_up, "ApiKey", _join("foo", "%3d"), _join("secr", "\u00e9t")):
        assert not CT._is_plain_kv_stem(non_plain), f"expected non-plain stem for {non_plain!r}"

    cases = [
        # I1: non-ASCII / digit-bearing dash tokens redacted; benign flags preserved
        (_join(cli_tok_eq, RED, " ", flg_abc), [_join(cli_tok_eq, RED)], [flg_abc]),
        (_join(cli_tok_eq, RED, " ", flg_s3c), [_join(cli_tok_eq, RED)], [flg_s3c]),
        (_join(cli_tok_eq, RED, " ", flg_hex), [_join(cli_tok_eq, RED)], [flg_hex]),
        (_join(tok_colon, RED, " ", flg_hex), [_join(tok_colon, RED)], [flg_hex]),
        (_join(cli_tok_eq, RED, " -v"), [_join(cli_tok_eq, RED, " -v")], []),
        (_join(cli_tok_eq, RED, " -flag"), [_join(cli_tok_eq, RED, " -flag")], []),
        (_join(cli_tok_eq, RED, " -dry-run"), [_join(cli_tok_eq, RED, " -dry-run")], []),
        (_join(cli_tok_eq, RED, " --verbose"), [_join(cli_tok_eq, RED, " --verbose")], []),
        # I2 Case 1: pct-encoded KV pair with non-padding RHS
        (_join(cli_tok_eq, RED, " foo%3d%22bar%22"), [_join(cli_tok_eq, RED, " foo%3d%22bar%22")], []),
        (_join(cli_tok_eq, RED, " foo%253d%27bar%27"), [_join(cli_tok_eq, RED, " foo%253d%27bar%27")], []),
        (_join(cli_tok_eq, RED, " foo%3d%5B", "REDACTED", "%5D"), [_join(cli_tok_eq, RED, " foo%3d%5B", "REDACTED", "%5D")], []),
        (_join(cli_tok_eq, RED, " foo%253d%255B", "REDACTED", "%255D"), [_join(cli_tok_eq, RED, " foo%253d%255B", "REDACTED", "%255D")], []),
        (_join(cli_tok_eq, RED, " foo%3D%22bar%22"), [_join(cli_tok_eq, RED, " foo%3D%22bar%22")], []),
        (_join(cli_tok_eq, RED, " foo%253D%27bar%27"), [_join(cli_tok_eq, RED, " foo%253D%27bar%27")], []),
        # I2 Case 2: trailing %3d / %253d plain-stem KV prefix vs padded base64 secrets
        (_join(cli_tok_eq, RED, ' foo%3d "bar"'), [_join(cli_tok_eq, RED, ' foo%3d "bar"')], []),
        (_join(cli_tok_eq, RED, ' foo%253d "bar"'), [_join(cli_tok_eq, RED, ' foo%253d "bar"')], []),
        (_join(cli_tok_eq, RED, " foo%3d ", RED), [_join(cli_tok_eq, RED, " foo%3d ", RED)], []),
        (_join(cli_tok_eq, RED, " foo%253d ", RED), [_join(cli_tok_eq, RED, " foo%253d ", RED)], []),
        (_join(cli_tok_eq, RED, " foo%3d ", smug_tok), [_join(cli_tok_eq, RED, " foo%3d ", smug_tok)], []),
        (_join(cli_tok_eq, RED, " foo%253d ", smug_tok), [_join(cli_tok_eq, RED, " foo%253d ", smug_tok)], []),
        (_join(cli_tok_eq, RED, ' // foo%3d "bar"'), [_join(cli_tok_eq, RED, ' // foo%3d "bar"')], []),
        (_join(cli_tok_eq, RED, " ", b64_mix, "%3d"), [_join(cli_tok_eq, RED)], [b64_mix]),
        (_join(cli_tok_eq, RED, " ", b64_up, "%3d"), [_join(cli_tok_eq, RED)], [b64_up]),
        (_join(cli_tok_eq, RED, " ", b64_mix, "%253d"), [_join(cli_tok_eq, RED)], [b64_mix]),
        (_join(cli_tok_eq, RED, " ", b64_up, "%253d"), [_join(cli_tok_eq, RED)], [b64_up]),
        (_join(cli_tok_eq, RED, " // ", b64_mix, "%3d"), [_join(cli_tok_eq, RED)], [b64_mix]),
        (_join(cli_tok_eq, RED, " foo%3d%3d"), [_join(cli_tok_eq, RED)], ["foo%3d%3d"]),
        (_join(cli_tok_eq, RED, " ", b64_mix, "%3d%3d"), [_join(cli_tok_eq, RED)], [b64_mix]),
        # I2 Case 3: spaced plain-stem = / %3d / %253d (and optional %20 / %2520)
        (_join(cli_tok_eq, RED, " ", PW_KEY, " %3d foo"), [_join(cli_tok_eq, RED, " ", PW_KEY, " %3d ", RED)], ["foo"]),
        (_join(cli_tok_eq, RED, " ", PW_KEY, " %253d foo"), [_join(cli_tok_eq, RED, " ", PW_KEY, " %253d ", RED)], ["foo"]),
        (_join(cli_tok_eq, RED, " ", PW_KEY, " %3d ", RED), [_join(cli_tok_eq, RED, " ", PW_KEY, " %3d ", RED)], []),
        (_join(cli_tok_eq, RED, " ", PW_KEY, ' %3d "bar"'), [_join(cli_tok_eq, RED, " ", PW_KEY, ' %3d "', RED, '"')], ['"bar"']),
        (_join(cli_tok_eq, RED, " ", PW_KEY, " %3d ", smug_tok), [_join(cli_tok_eq, RED, " ", PW_KEY, " %3d ", RED)], [smug_tok]),
        (_join(cli_tok_eq, RED, " ", PW_KEY, " %20%3d foo"), [_join(cli_tok_eq, RED, " ", PW_KEY, " %20%3d ", RED)], ["foo"]),
        (_join(cli_tok_eq, RED, " ", PW_KEY, " %2520%253d foo"), [_join(cli_tok_eq, RED, " ", PW_KEY, " %2520%253d ", RED)], ["foo"]),
        (_join(cli_tok_eq, RED, " ", PW_KEY, " = foo"), [_join(cli_tok_eq, RED, " ", PW_KEY, " = ", RED)], ["foo"]),
        (_join(tok_colon, RED, " ", PW_KEY, ' %3d "bar"'), [_join(tok_colon, RED, " ", PW_KEY, ' %3d "', RED, '"')], ['"bar"']),
        (_join(cli_tok_eq, RED, " ", PW_KEY), [_join(cli_tok_eq, RED)], [PW_KEY]),
        (_join(PW_KEY, ' "%3d"'), [_join(PW_KEY, ' "', RED, '"')], ["%3d"]),
        (_join(PW_KEY, ": %3d"), [_join(PW_KEY, ": ", RED)], ["%3d"]),
    ]
    for max_bytes in (1_000_000, 512):
        for raw, must_have, must_not in cases:
            p1 = CT.sanitize_diagnostic(raw, max_bytes=max_bytes)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=max_bytes)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=max_bytes)
            assert p2 == p1, f"pass 2 mismatch (max_bytes={max_bytes}) on {raw!r}: {p1!r} -> {p2!r}"
            assert p3 == p2, f"pass 3 mismatch (max_bytes={max_bytes}) on {raw!r}: {p2!r} -> {p3!r}"
            for needle in must_have:
                assert needle in p1, f"missing {needle!r} (max_bytes={max_bytes}) in {p1!r} (from {raw!r})"
            for banned in must_not:
                assert banned not in p1, f"leaked {banned!r} (max_bytes={max_bytes}) in {p1!r} (from {raw!r})"


def test_wave6_round5_truncation_remediation():
    cli_tok_eq = _join("cli --to", "ken=")
    smug_tok = _join("s3", "cr3t", "Tok99", "XyZ")
    pw_templates = (
        _join(cli_tok_eq, RED, " ", PW_KEY, " %3d ", smug_tok),
        _join(cli_tok_eq, RED, " ", PW_KEY, " %253d ", smug_tok),
        _join(cli_tok_eq, RED, " ", PW_KEY, " = ", smug_tok),
    )
    foo_tmpl = _join(cli_tok_eq, RED, " foo %3d ", smug_tok)
    retry_tmpl = _join(cli_tok_eq, RED, " retry ok")
    all_templates = (*pw_templates, foo_tmpl, retry_tmpl)

    for tmpl in all_templates:
        for pad in range(450, 506):
            raw = ("a" * pad) + " " + tmpl
            p1 = CT.sanitize_diagnostic(raw, max_bytes=512)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=512)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=512)
            assert len(p1.encode("utf-8")) <= 512
            if tmpl in pw_templates:
                assert smug_tok not in p1, f"leaked secret for {tmpl!r} pad={pad}: {p1!r}"
            assert p2 == p1, f"pass 2 mismatch for {tmpl!r} pad={pad}: {p1!r} -> {p2!r}"
            assert p3 == p2, f"pass 3 mismatch for {tmpl!r} pad={pad}: {p2!r} -> {p3!r}"

    # Verify clipped secret-keyword tails are stripped cleanly without trailing keyword residue.
    for pad in (477, 478, 479, 480):
        res = CT.sanitize_diagnostic(("a" * pad) + " " + pw_templates[0], max_bytes=512)
        assert res.endswith(_join(" ", cli_tok_eq, RED)), f"unexpected tail at pad={pad}: {res[pad:]!r}"
    for pad in (475, 476, 477, 478, 479, 480):
        res = CT.sanitize_diagnostic(("a" * pad) + " " + pw_templates[1], max_bytes=512)
        assert res.endswith(_join(" ", cli_tok_eq, RED)), f"unexpected tail at pad={pad}: {res[pad:]!r}"
    for pad in (479, 480):
        res = CT.sanitize_diagnostic(("a" * pad) + " " + pw_templates[2], max_bytes=512)
        assert res.endswith(_join(" ", cli_tok_eq, RED)), f"unexpected tail at pad={pad}: {res[pad:]!r}"

    # Verify complete benign words are preserved across trailing-space and word-boundary cuts.
    assert CT.sanitize_diagnostic(("a" * 482) + " " + foo_tmpl, max_bytes=512).endswith(" foo ")
    assert CT.sanitize_diagnostic(("a" * 485) + " " + foo_tmpl, max_bytes=512).endswith(" foo")
    assert CT.sanitize_diagnostic(("a" * 480) + " " + retry_tmpl, max_bytes=512).endswith(" retry ok")
    assert CT.sanitize_diagnostic(("a" * 482) + " " + retry_tmpl, max_bytes=512).endswith(" retry ")
    assert CT.sanitize_diagnostic(("a" * 483) + " " + retry_tmpl, max_bytes=512).endswith(" retry")


def test_wave6_round5_review_fixes():
    cli_tok_eq = _join("cli --to", "ken=")
    smug_tok = _join("s3", "cr3t", "Tok99", "XyZ")
    expected_red = _join(" ", cli_tok_eq, RED)

    # I1: trailing raw/encoded spaces and equals after secret keyword must yield P1 == P2 == P3.
    pw_templates = {
        "pw_dblsp_%3d": _join(cli_tok_eq, RED, " ", PW_KEY, "  %3d ", smug_tok),
        "pw_%20%3d": _join(cli_tok_eq, RED, " ", PW_KEY, "%20%3d ", smug_tok),
        "pw_%2520%253d": _join(cli_tok_eq, RED, " ", PW_KEY, "%2520%253d ", smug_tok),
        "pw_dblsp_eq": _join(cli_tok_eq, RED, " ", PW_KEY, "  = ", smug_tok),
        "pw_sp_eq_sp": _join(cli_tok_eq, RED, " ", PW_KEY, " = ", smug_tok),
        "pw_eq_nosp": _join(cli_tok_eq, RED, " ", PW_KEY, "=", smug_tok),
        "pw_quoted_eq": _join(cli_tok_eq, RED, " ", PW_KEY, '="', smug_tok, '"'),
        "pw_%3d_nosp": _join(cli_tok_eq, RED, " ", PW_KEY, "%3d", smug_tok),
        "pw_%253d_nosp": _join(cli_tok_eq, RED, " ", PW_KEY, "%253d", smug_tok),
    }
    benign_templates = {
        "foo": _join(cli_tok_eq, RED, " foo %3d ", smug_tok),
        "foo_%3d_nosp": _join(cli_tok_eq, RED, " foo%3d", smug_tok),
        "foo_%253d_nosp": _join(cli_tok_eq, RED, " foo%253d", smug_tok),
        "retry_ok": _join(cli_tok_eq, RED, " retry ok"),
    }
    for name, tmpl in {**pw_templates, **benign_templates}.items():
        for pad in range(450, 506):
            raw = ("a" * pad) + " " + tmpl
            p1 = CT.sanitize_diagnostic(raw, max_bytes=512)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=512)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=512)
            assert len(p1.encode("utf-8")) <= 512
            if name in pw_templates:
                assert smug_tok not in p1, f"leaked secret for {name} pad={pad}: {p1[pad:]!r}"
            assert p2 == p1, f"pass 2 mismatch for {name} pad={pad}: {p1[pad:]!r} -> {p2[pad:]!r}"
            assert p3 == p2, f"pass 3 mismatch for {name} pad={pad}: {p2[pad:]!r} -> {p3[pad:]!r}"

    for name, pads in (
        ("pw_dblsp_%3d", (478, 479, 480)),
        ("pw_dblsp_eq", (478, 479, 480)),
        ("pw_eq_nosp", range(470, 481)),
    ):
        for pad in pads:
            res = CT.sanitize_diagnostic(("a" * pad) + " " + pw_templates[name], max_bytes=512)
            assert res.endswith(expected_red), f"unexpected tail for {name} pad={pad}: {res[pad:]!r}"

    assert CT.sanitize_diagnostic(("a" * 482) + " " + benign_templates["foo"], max_bytes=512).endswith(" foo ")
    assert CT.sanitize_diagnostic(("a" * 480) + " " + benign_templates["retry_ok"], max_bytes=512).endswith(" retry ok")

    # I2: nested brackets around [REDACTED] must collapse before CLI flag redaction so P1 matches P2.
    cli_cases = (
        _join(cli_tok_eq, "[[", "REDACTED", "]] ", smug_tok),
        _join(cli_tok_eq, "[[[", "REDACTED", "]]] ", smug_tok),
        _join(cli_tok_eq, "[[[[", "REDACTED", "]]]] ", smug_tok),
        _join(cli_tok_eq, "[[[", "REDACTED", "]]] ", RED, " ", smug_tok),
    )
    forbidden = (smug_tok, _join("[[", "REDACTED", "]]"))
    for raw in cli_cases:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p1 == _join(cli_tok_eq, RED), f"unexpected P1 for {raw!r}: {p1!r}"
        assert p2 == p1, f"pass 2 mismatch for {raw!r}: {p1!r} -> {p2!r}"
        assert p3 == p2, f"pass 3 mismatch for {raw!r}: {p2!r} -> {p3!r}"
        for banned in forbidden:
            assert banned not in p1, f"unexpected {banned!r} in {p1!r} (from {raw!r})"

    # Round 6 I1: non-password sensitive keys with attached =/%20/%2520/%3d/%253d at 512 and 128 bytes.
    i1_keys = (
        _join("api", "_", "key"),
        _join("api", "-", "key"),
        _join("api", "key"),
        _join("client", "_", "sec", "ret"),
        _join("access", "_", TOK_KEY),
        _join("priv", "ate_", "key"),
        _join("pass", "wd"),
        _join("pa", "ss"),
        _join("p", "w"),
        _join("sec", "ret"),
        TOK_KEY,
        "key",
        _join("au", "th"),
        PW_KEY,
    )
    i1_seps = ("=", "%20=%20", "%2520=%2520", "%3d", "%253d", "%20%3d", "%2520%253d", " = ", "  %3d ")
    i1_prefix = _join(cli_tok_eq, RED, " ")
    i1_prefix_len = len(i1_prefix)
    for k in i1_keys:
        for sep in i1_seps:
            tmpl = _join(i1_prefix, k, sep, smug_tok)
            offsets = range(max(0, len(k) - 1), len(k) + len(sep) + 2)
            for max_bytes in (512, 128):
                for off in offsets:
                    pad = max_bytes - 1 - (i1_prefix_len + off)
                    if pad < 0:
                        continue
                    raw = ("a" * pad) + " " + tmpl
                    p1 = CT.sanitize_diagnostic(raw, max_bytes=max_bytes)
                    p2 = CT.sanitize_diagnostic(p1, max_bytes=max_bytes)
                    p3 = CT.sanitize_diagnostic(p2, max_bytes=max_bytes)
                    assert len(p1.encode("utf-8")) <= max_bytes
                    assert smug_tok not in p1, f"leaked secret for {k!r} {sep!r} mb={max_bytes} pad={pad}"
                    assert p2 == p1, f"pass 2 mismatch for {k!r} {sep!r} mb={max_bytes} pad={pad}: {p1[pad:]!r} -> {p2[pad:]!r}"
                    assert p3 == p2, f"pass 3 mismatch for {k!r} {sep!r} mb={max_bytes} pad={pad}: {p2[pad:]!r} -> {p3[pad:]!r}"
    # Benign trailing words with space remain intact after Round 6 I1.
    for benign_word, pad in (("foo", 482), ("ok", 483), ("retry", 482)):
        b_tmpl = _join(i1_prefix, benign_word, " %3d ", smug_tok)
        res = CT.sanitize_diagnostic(("a" * pad) + " " + b_tmpl, max_bytes=512)
        assert res.endswith(f" {benign_word} "), f"unexpected benign tail for {benign_word!r}: {res[pad:]!r}"
    # Verify exact stripped endings for representative non-password sensitive key tails.
    for k, sep, pad in (
        (_join("api", "_", "key"), "=", 471),
        (_join("client", "_", "sec", "ret"), "=", 465),
        (_join("pa", "ss"), "%20=%20", 478),
        (TOK_KEY, "%2520=%2520", 473),
    ):
        tmpl = _join(i1_prefix, k, sep, smug_tok)
        res = CT.sanitize_diagnostic(("a" * pad) + " " + tmpl, max_bytes=512)
        assert res.endswith(expected_red), f"unexpected tail for {k!r} {sep!r} pad={pad}: {res[pad:]!r}"

    # Round 6 I2: space before %3d/%253d (and optional %20/%2520) untruncated and truncated.
    i2_seps = (
        "%253d%20",
        "%3d%20",
        "%253d",
        "%3d",
        "%3d%2520",
        "%253d%2520",
        "%3d%20 ",
        "%20%3d%20",
        "%2520%253d%2520",
    )
    bad_clip = _join(RED, "]")
    bad_dbl_red = _join(RED, " ", RED)
    for sep in i2_seps:
        raw = _join(i1_prefix, PW_KEY, " ", sep, smug_tok)
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert smug_tok not in p1, f"leaked secret for I2 sep={sep!r}: {p1!r}"
        assert bad_clip not in p1, f"clipped bracket for I2 sep={sep!r}: {p1!r}"
        assert bad_dbl_red not in p1, f"double redacted for I2 sep={sep!r}: {p1!r}"
        assert p2 == p1, f"pass 2 mismatch for I2 sep={sep!r}: {p1!r} -> {p2!r}"
        assert p3 == p2, f"pass 3 mismatch for I2 sep={sep!r}: {p2!r} -> {p3!r}"
        for pad in range(450, 506):
            rawp = ("a" * pad) + " " + raw
            tp1 = CT.sanitize_diagnostic(rawp, max_bytes=512)
            tp2 = CT.sanitize_diagnostic(tp1, max_bytes=512)
            tp3 = CT.sanitize_diagnostic(tp2, max_bytes=512)
            assert len(tp1.encode("utf-8")) <= 512
            assert smug_tok not in tp1, f"leaked secret for I2 sep={sep!r} pad={pad}: {tp1[pad:]!r}"
            assert bad_clip not in tp1, f"clipped bracket for I2 sep={sep!r} pad={pad}: {tp1[pad:]!r}"
            assert tp2 == tp1, f"pass 2 mismatch for I2 sep={sep!r} pad={pad}: {tp1[pad:]!r} -> {tp2[pad:]!r}"
            assert tp3 == tp2, f"pass 3 mismatch for I2 sep={sep!r} pad={pad}: {tp2[pad:]!r} -> {tp3[pad:]!r}"
    for extra in (
        _join(i1_prefix, PW_KEY, " %253d%20[[", "REDACTED", "]]"),
        _join(i1_prefix, PW_KEY, " %253d%20[[[", "REDACTED", "]]]"),
        _join(i1_prefix, PW_KEY, " %253d%20", RED, " ok"),
        _join(i1_prefix, PW_KEY, " %253d%20", RED, " ", smug_tok),
        _join("items=[", PW_KEY, " %253d%20", RED, "]"),
    ):
        ep1 = CT.sanitize_diagnostic(extra)
        ep2 = CT.sanitize_diagnostic(ep1)
        ep3 = CT.sanitize_diagnostic(ep2)
        assert smug_tok not in ep1, f"leaked secret for {extra!r}: {ep1!r}"
        assert ep2 == ep1, f"pass 2 mismatch for {extra!r}: {ep1!r} -> {ep2!r}"
        assert ep3 == ep2, f"pass 3 mismatch for {extra!r}: {ep2!r} -> {ep3!r}"


def test_wave6_round7_review_fixes():
    cli_tok_eq = _join("cli --to", "ken=")
    cli_bearer = _join("cli --oa", "uth2-bea", "rer ")
    bearer_red = _join("Bea", "rer ", RED, " ")
    basic_red = _join("Ba", "sic ", RED, " ")
    prefix = _join(cli_tok_eq, RED, " ")
    expected_red = _join(" ", cli_tok_eq, RED)
    smug_tok = _join("s3", "cr3t", "Tok99", "XyZ")
    smug_tok2 = _join("Xy9", "Ab8", "Cd7", "Ef6")
    bad_clip = _join(RED, "]")
    bad_dbl_red = _join(RED, " ", RED)
    api_us_key = _join("api", "_", "key")
    api_dash_key = _join("api", "-", "key")
    api_flat_key = _join("api", "key")
    acc_tok = _join("access", "_", TOK_KEY)
    sec_key = _join("sec", "ret")
    passwd_key = _join("pass", "wd")

    # C1: colon and 1x/2x pct-encoded colon (both cases) must break cleanly untruncated and truncated.
    for sep in (" : ", " %3a ", " %3A ", " %253a ", " %253A "):
        raw = _join(prefix, PW_KEY, sep, smug_tok)
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p1 == _join(prefix, PW_KEY, sep, RED), f"unexpected C1 P1 for {sep!r}: {p1!r}"
        assert p2 == p1, f"C1 pass 2 mismatch for {sep!r}: {p1!r} -> {p2!r}"
        assert p3 == p2, f"C1 pass 3 mismatch for {sep!r}: {p2!r} -> {p3!r}"
        for pad in range(470, 486):
            rawp = ("a" * pad) + " " + raw
            tp1 = CT.sanitize_diagnostic(rawp, max_bytes=512)
            tp2 = CT.sanitize_diagnostic(tp1, max_bytes=512)
            tp3 = CT.sanitize_diagnostic(tp2, max_bytes=512)
            assert len(tp1.encode("utf-8")) <= 512
            assert smug_tok not in tp1, f"C1 leak for {sep!r} pad={pad}: {tp1[pad:]!r}"
            assert bad_clip not in tp1, f"C1 clip for {sep!r} pad={pad}: {tp1[pad:]!r}"
            assert bad_dbl_red not in tp1, f"C1 dbl_red for {sep!r} pad={pad}: {tp1[pad:]!r}"
            assert tp2 == tp1, f"C1 pass 2 mismatch for {sep!r} pad={pad}: {tp1[pad:]!r} -> {tp2[pad:]!r}"
            assert tp3 == tp2, f"C1 pass 3 mismatch for {sep!r} pad={pad}: {tp2[pad:]!r} -> {tp3[pad:]!r}"
        for pad in (477, 478, 479, 480):
            res = CT.sanitize_diagnostic(("a" * pad) + " " + raw, max_bytes=512)
            assert res.endswith(expected_red), f"C1 unexpected tail for {sep!r} pad={pad}: {res[pad:]!r}"
    for sep in (" %3a", " %253a"):
        raw = _join(prefix, PW_KEY, sep, smug_tok)
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p1 == _join(prefix, PW_KEY, sep, RED), f"unexpected C1 nosp P1 for {sep!r}: {p1!r}"
        assert p2 == p1 and p3 == p2

    # I1: smuggled tail after pct-encoded sep + [REDACTED] collapsed while benign ' ok' stays preserved.
    for sep in ("%253d%20", "%3d%20", "%253D%20", "%3D%20", "%253d%2520", "%3d%2520", "%3a%20", "%253a%20"):
        raw = _join(PW_KEY, " ", sep, "// ", smug_tok)
        exp = _join(PW_KEY, " ", sep, RED)
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p1 == exp, f"unexpected I1 P1 for {sep!r}: {p1!r}"
        assert p2 == p1 and p3 == p2
        raw_ok = _join(PW_KEY, " ", sep, RED, " ok")
        ok1 = CT.sanitize_diagnostic(raw_ok)
        ok2 = CT.sanitize_diagnostic(ok1)
        assert ok1 == raw_ok and ok2 == ok1

    # I2: dangling %20/%2520 left at EOF after _TRUNC_PCT_TAIL_RE strips clipped %253 must stay unredacted.
    for pad, tmpl, exp_end in (
        (495, _join(PW_KEY, " %20%253d%20", smug_tok), _join(" ", PW_KEY, " %20")),
        (493, _join(PW_KEY, " %2520%253d%2520", smug_tok), _join(" ", PW_KEY, " %2520")),
    ):
        raw = ("a" * pad) + " " + tmpl
        p1 = CT.sanitize_diagnostic(raw, max_bytes=512)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=512)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=512)
        assert p1.endswith(exp_end), f"I2 unexpected tail at pad={pad}: {p1[pad:]!r}"
        assert RED not in p1
        assert p2 == p1 and p3 == p2
    for tmpl in (
        _join(PW_KEY, " %20%253d%20", smug_tok),
        _join(PW_KEY, " %2520%253d%2520", smug_tok),
        _join(PW_KEY, " %20%3d%20", smug_tok),
        _join(PW_KEY, " %2520%253d%20", smug_tok),
        _join(PW_KEY, " %20%20%253d%20", smug_tok),
    ):
        for pad in range(440, 513):
            raw = ("a" * pad) + " " + tmpl
            tp1 = CT.sanitize_diagnostic(raw, max_bytes=512)
            tp2 = CT.sanitize_diagnostic(tp1, max_bytes=512)
            tp3 = CT.sanitize_diagnostic(tp2, max_bytes=512)
            assert len(tp1.encode("utf-8")) <= 512
            assert smug_tok not in tp1, f"I2 leak for {tmpl!r} pad={pad}: {tp1[pad:]!r}"
            assert tp2 == tp1, f"I2 pass 2 mismatch for {tmpl!r} pad={pad}: {tp1[pad:]!r} -> {tp2[pad:]!r}"
            assert tp3 == tp2, f"I2 pass 3 mismatch for {tmpl!r} pad={pad}: {tp2[pad:]!r} -> {tp3[pad:]!r}"

    # Round 8 differential-fuzz regressions: pct-spaced KV breaks, // and //[REDACTED], and pct tail lookahead.
    fuzz_cases = (
        (_join(prefix, api_dash_key, '=  "', smug_tok, '"]'), [api_dash_key, _join('"', RED, '"')], [smug_tok]),
        (_join(prefix, PW_KEY, "%20%253D  '", smug_tok, "'"), [_join("'", RED, "'")], [smug_tok]),
        (_join(basic_red, sec_key, "%20%3d%20", RED, " ", smug_tok), [_join(sec_key, "%20%3d%20", RED)], [smug_tok]),
        (_join(basic_red, acc_tok, "%20%3a%20", RED, " ", smug_tok, "]"), [_join(acc_tok, "%20%3a%20", RED, "]")], [smug_tok]),
        (_join(basic_red, sec_key, "%2520:%20[[[", "REDACTED", "]]] ", smug_tok, " ok"), [_join(sec_key, "%2520:%20", RED)], [_join("[[[", "REDACTED", "]]]")]),
        (_join(basic_red, api_us_key, "  %253a // ", smug_tok, " ok"), [_join(api_us_key, "  %253a ", RED, " ok")], [smug_tok]),
        (_join(prefix, api_us_key, "\t%253D  =// ", RED, ";done"), [_join(api_us_key, "\t%253D  ", RED, ";done")], [bad_dbl_red]),
        (_join("ctx ", api_flat_key, " %3d%2520=// ", RED, " ", smug_tok), [_join(api_flat_key, " %3d%2520", RED)], [smug_tok, bad_dbl_red]),
        (_join(cli_bearer, RED, " ", api_flat_key, "%253A//", RED, " o"), [_join(api_flat_key, "%253A", RED)], [bad_clip]),
        (_join(prefix, passwd_key, "  %3D%2520//", RED, " o"), [_join(passwd_key, "  %3D%2520", RED)], [bad_clip]),
        (_join(prefix, acc_tok, "%2520%3D%20%20 ", smug_tok, " ", RED, " ", smug_tok2), [_join(acc_tok, "%2520%3D%20%20 ", RED)], [smug_tok, smug_tok2]),
        (_join(bearer_red, api_us_key, "%2520%3D%2520%20", RED, " ", smug_tok2, "]] key%2520::%2520", smug_tok2), [_join("key%2520::%2520", smug_tok2)], []),
    )
    for raw, must_have, must_not in fuzz_cases:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p2 == p1, f"Round 8 pass 2 mismatch for {raw!r}: {p1!r} -> {p2!r}"
        assert p3 == p2, f"Round 8 pass 3 mismatch for {raw!r}: {p2!r} -> {p3!r}"
        for needle in must_have:
            assert needle in p1, f"Round 8 missing {needle!r} in {p1!r} (from {raw!r})"
        for banned in must_not:
            assert banned not in p1, f"Round 8 unexpected {banned!r} in {p1!r} (from {raw!r})"


def test_wave6_round8_review_fixes():
    sec = _join("s3", "cr3t", "Tok99")
    sec2 = _join("Xy9", "Ab8", "Cd7", "Ef6")
    tok_w = TOK_KEY
    sec_w = _join("sec", "ret")
    pw_short = _join("p", "w")
    api_us = _join("api", "_", "key")
    api_dash = _join("api", "-", "key")
    passwd_w = _join("pass", "wd")
    cli_tok_eq = _join("cli --to", "ken=")
    cli_bearer = _join("cli --oa", "uth2-bea", "rer ")
    basic_red = _join("Ba", "sic ", RED, " ")
    bad_dbl_red = _join(RED, " ", RED)
    bad_clip = _join(RED, "]")

    # C1: 2-char sensitive key (pw), raw =/: after %20/%2520, unbounded %20 spacing,
    # secret-shaped %3a/%253a stems, and unhandled pct/quoted/query tail regressions.
    c1_cases = (
        (_join(tok_w, " ", RED, " ", api_us, "%20=%20", sec), [_join(api_us, "%20=%20", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20", pw_short, "%20%3d%20", sec), [_join(pw_short, "%20%3d%20", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20", pw_short, "%20%3a%20", sec), [_join(pw_short, "%20%3a%20", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20", api_us, "%20=%20", sec), [_join(api_us, "%20=%20", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20", api_us, "%20" * 5, "%3d%20", sec), [_join(api_us, "%20" * 5, "%3d%20", RED)], [sec]),
        (_join(tok_w, " ", RED, " ", sec, "%3afoo"), [_join(tok_w, " ", RED)], [sec]),
        (_join(tok_w, " ", RED, " ", sec, "%253afoo"), [_join(tok_w, " ", RED)], [sec]),
        (_join(tok_w, " ", RED, " ", sec, "%3a"), [_join(tok_w, " ", RED)], [sec]),
        (_join(tok_w, " ", RED, " ", sec, "%253a"), [_join(tok_w, " ", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20", pw_short, "%20=%20", sec), [_join(pw_short, "%20=%20", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20", pw_short, " = ", sec), [_join(tok_w, "%3d", RED)], [sec]),
        (_join(pw_short, "%20%3d%20", sec), [_join(pw_short, "%20%3d%20", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20foo%20%3d%20", sec), [_join(tok_w, "%3d", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20key%20%3d%20", sec), [_join(tok_w, "%3d", RED)], [sec]),
        (_join(tok_w, ": ", RED, " //= ", sec, "%26a=1"), [_join(tok_w, ": ", RED)], [sec]),
        (_join(tok_w, "=//", RED, " %22", sec_w, "%22+%3D\t//%20", sec, "&a=1"), [_join(tok_w, "=", RED)], [sec]),
        (_join(basic_red, sec, "%20%2520%3A%20%2f%2ffoo%20", RED, " ok"), [_join(basic_red, "ok")], [sec, bad_clip]),
        (_join(cli_tok_eq, RED, " %22", tok_w, "%22%3A%20'", sec, "'"), [_join("'", RED, "'")], [sec]),
        (_join(tok_w, "=//", RED, " %2522", "Api", "Key", "%2522\t://", sec, " "), [_join("Api", "Key", "%2522\t:", RED)], [sec]),
        (_join(tok_w, "=//", RED, " ", passwd_w, " = ", RED, "%20", sec, "%3by=1;done"), [_join(passwd_w, " = ", RED)], [sec]),
        (_join(tok_w, " ", RED, " ", sec, "%20%20%3d%20", sec, "%3a%20", RED), [_join(tok_w, " ", RED)], [sec]),
        (_join(tok_w, " ", RED, " foo%253a ", RED, "%20", sec, "%20access_", tok_w, "%20:", sec2, "%20", RED), [_join(tok_w, " ", RED)], [sec, sec2]),
        (_join(cli_bearer, RED, " status %3a\t", RED, " ", sec, "%252f"), [_join(cli_bearer, RED)], [sec]),
        (_join(tok_w, "%253d", RED, "%2520", sec2, "+=+", sec, "%20", RED), [_join(tok_w, "%253d", RED)], [sec, sec2]),
        (_join(tok_w, "%3d", RED, "%20", api_us, "%20" * 12, "%3d%20", sec), [_join(api_us, "%20" * 12, "%3d%20", RED)], [sec]),
        (_join(tok_w, "%3d", RED, "%20status%3d%252f%252ffoo%20", RED, "%2540x"), [_join(tok_w, "%3d", RED, " ", RED, "%2540", RED)], [_join(RED, RED)]),
        (_join(basic_red, "%2527", "Api", "Key", "%2527 %20 %3D%20%20%20%20%20//foo%20", RED, "%2540x"), [_join("//", RED, "%2540", RED)], ["foo"]),
        (_join(tok_w, ": ", RED, " ", api_dash, " %253D%20%2520//", sec, "%20api", "key%2520=%20%20", sec2, "%2540x"), [_join("%2540", RED)], [sec, sec2]),
        (_join("Bea", "rer ", RED, ' "acc', "ess_", tok_w, '"%20%3D%20%20%20%20%20%22', sec, "%22%2540x"), [_join(RED, "%2540", RED)], [sec]),
        (_join(cli_bearer, RED, " key  %3a%20%20", RED, "%20", sec, "%20", api_us, "%2520:  ", sec2, "%2540x"), [_join(cli_bearer, RED, "%20", api_us, "%2520:  ", RED)], [sec, sec2]),
        (_join(cli_bearer, RED, " ", pw_short, "%20%2520%3d%20%20%27", sec, "%27%2540x"), [_join(cli_bearer, RED)], [sec]),
        (_join(cli_tok_eq, RED, " %2522", pw_short, "%2522  %3D%27", sec, "%27%40x"), [_join(cli_tok_eq, RED)], [sec]),
    )
    for raw, must_have, must_not in c1_cases:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p2 == p1, f"Round 9 C1 pass 2 mismatch for {raw!r}: {p1!r} -> {p2!r}"
        assert p3 == p2, f"Round 9 C1 pass 3 mismatch for {raw!r}: {p2!r} -> {p3!r}"
        for needle in must_have:
            assert needle in p1, f"Round 9 C1 missing {needle!r} in {p1!r} (from {raw!r})"
        for banned in must_not:
            assert banned not in p1, f"Round 9 C1 unexpected {banned!r} in {p1!r} (from {raw!r})"

    # Pure raw KV pairs must remain in raw passes and still redact cleanly.
    raw_kv = _join(api_us, " = ", sec)
    assert CT.sanitize_diagnostic(raw_kv) == _join(api_us, " = ", RED)
    assert CT.sanitize_diagnostic(_join(tok_w, " = ", sec)) == _join(tok_w, " = ", RED)
    assert CT._redact_pct_kv(raw_kv) == raw_kv

    # I1: non-empty // raw_val followed by %20[REDACTED] collapses on pass 1 (P1 == P2 == P3).
    i1_cases = (
        (_join(tok_w, "%3d//=foo%20", RED), _join(tok_w, "%3d", RED)),
        (_join(tok_w, "%3da//b%20", RED), _join(tok_w, "%3d", RED)),
        (_join(tok_w, "%20%253d%20//foo%20", RED), _join(tok_w, "%20%253d%20", RED)),
        (_join(api_us, "%20%253d%20a//b%20", RED, "'"), _join(api_us, "%20%253d%20", RED, "'")),
    )
    for raw, expected in i1_cases:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p1 == expected, f"Round 9 I1 unexpected P1 for {raw!r}: {p1!r}"
        assert p2 == p1 and p3 == p2
        assert bad_dbl_red not in p1

    # I2: unquoted prose redaction collapses trailing [REDACTED] without touching normal prose.
    for raw, expected in (
        (_join(sec_w, "  ", sec, " ", RED), _join(sec_w, "  ", RED)),
        (_join(sec_w, "\t", sec, "\t", RED), _join(sec_w, "\t", RED)),
        (_join(sec_w, " ", sec, " [[", "REDACTED", "]]"), _join(sec_w, " ", RED)),
        (_join(sec_w, " ", sec, " hello"), _join(sec_w, " ", RED, " hello")),
    ):
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p1 == expected, f"Round 9 I2 unexpected P1 for {raw!r}: {p1!r}"
        assert p2 == p1 and p3 == p2
        assert sec not in p1

    # I3: truncation trims clipped // tails and trailing sensitive key fragments (pw) before value.
    i3a_tmpl = _join(tok_w, " ", RED, " ", api_dash, "%20= // ok]")
    assert CT.sanitize_diagnostic(("a" * 490) + " " + i3a_tmpl, max_bytes=512).endswith(_join(" ", tok_w, " ", RED))
    for pad in range(470, 505):
        raw = ("a" * pad) + " " + i3a_tmpl
        p1 = CT.sanitize_diagnostic(raw, max_bytes=512)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=512)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=512)
        assert len(p1.encode("utf-8")) <= 512
        assert p2 == p1 and p3 == p2

    for sep in ("%3d", "=", "%3a", "%253d", "%253a"):
        tmpl = _join(tok_w, "%3d", RED, "%20", pw_short, "%20", sep, "%20", sec)
        for pad in range(95, 111):
            raw = ("a" * pad) + " " + tmpl
            p1 = CT.sanitize_diagnostic(raw, max_bytes=128)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=128)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=128)
            assert len(p1.encode("utf-8")) <= 128
            assert sec not in p1, f"Round 9 I3b leak {sep!r} pad={pad}: {p1[pad:]!r}"
            assert p2 == p1, f"Round 9 I3b non-idempotent {sep!r} pad={pad}: {p1[pad:]!r} -> {p2[pad:]!r}"
            assert p3 == p2

    # Truncation slicing immediately before %2540 must not leave a trailing dup [REDACTED].
    i3c_raw = (
        ("a" * 97)
        + " "
        + _join(tok_w, "%3d", sec_w, "%20" * 5, "%3a\t", RED, "%2520", sec, "%2540host%20pass", "word", "%20" * 5, "%3a%2520", sec2, "%2526a=1")
    )
    i3c_p1 = CT.sanitize_diagnostic(i3c_raw, max_bytes=128)
    i3c_p2 = CT.sanitize_diagnostic(i3c_p1, max_bytes=128)
    assert len(i3c_p1.encode("utf-8")) <= 128
    assert i3c_p1.endswith(_join(" ", tok_w, "%3d", RED))
    assert i3c_p2 == i3c_p1

    # Ensure unbounded pct-ws scanning in _redact_pct_kv remains strictly linear (4k -> 32k).
    for build in (
        lambda sz: _join(api_us, "%20" * (sz // 3), "!"),
        lambda sz: _join("a" * 30, "%20" * 200) * max(1, sz // 630),
        lambda sz: _join(tok_w, "%20" * 200, "!") * max(1, sz // 606),
    ):
        s4 = build(4_096)
        s32 = build(32_768)
        t4 = statistics.median(_time_sanitize(s4) for _ in range(3))
        t32 = statistics.median(_time_sanitize(s32) for _ in range(3))
        assert t32 < max(t4 * 16.0, 0.05), f"pct-ws scaling superlinear: 4k={t4:.4f}s 32k={t32:.4f}s"


def test_wave6_round10_review_fixes() -> None:
    """Round 10 fixes for A9 C1/I1/I2 repros, escaped-newline/pct-ws fuzz findings, and scaling."""
    sec = _join("s3cr3t", "Tok99")
    sec2 = _join("r8Ty3", "Bn6Mj1Hc")
    ex_host = _join("svc.exam", "ple.invalid")
    tok_w = _join("to", "ken")
    sec_w = _join("sec", "ret")
    pw_short = _join("p", "w")
    api_us = _join("api", "_", "key")
    api_dash = _join("api", "-", "key")
    api_glued = _join("api", "key")
    ovh_app = _join("ovh", "_app_", "key")
    ovh_cons = _join("ovh", "_cons_", "key")
    cli_tok = _join("cli --", "to", "ken ")
    cli_tok_eq = _join("cli --", "to", "ken=")
    cli_app = _join("cli --ovh-", "app-", "key")
    cli_cons = _join("cli --ovh-", "cons-", "key")
    cli_bearer = _join("cli --oa", "uth2-bea", "rer ")
    cli_u_cap = _join("cli -", "U ")
    curl_u = _join("cu", "rl -u ")
    curl_user = _join("cu", "rl --us", "er ")
    wget_pu = _join("wg", "et --proxy-us", "er=")
    bear_w = _join("Bea", "rer")
    client_sec = _join("client_", "secret")
    acc_tok = _join("access_", "token")
    ref_tok = _join("refresh_", "token")
    auth_hdr = _join("Authori", "zation")
    sch = _join("ht", "tps://")
    esc_nl = "\\n"
    bad_clip = _join(RED, "]")

    # C1: all 8 Reviewer A9 C1 repros (zero leak + idempotent P1 == P2 == P3).
    c1_repros = (
        (_join(cli_tok, "//=foo%26", tok_w, '%3a"', sec, '"'), [sec]),
        (_join(cli_tok, RED, "%20%2f%20", api_us, '%3a"', sec, '"'), [sec]),
        (_join(cli_cons, " ", RED, "%3a", api_dash, '%2520%253d%2520"', sec, '"'), [sec]),
        (_join(cli_tok_eq, "///%2526", tok_w, "%2520%253a%2520'", sec, "'"), [sec]),
        (_join(pw_short, "%253d=", api_us, '%20%3a%20"', sec, '"'), [sec]),
        (_join(cli_tok_eq, "://", RED, "%253d-a\u00e9 = ", sec, "%253afoo"), [sec]),
        (_join(cli_app, "=://", RED, "//", sec_w, " = ", sec, "%2540", ex_host), [sec]),
        (_join(cli_app, "==//", RED, " // ", api_us, " // ", sec), [sec]),
    )
    for raw, forbidden in c1_repros:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p2 == p1 and p3 == p2, f"Round 10 C1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for banned in forbidden:
            assert banned not in p1, f"Round 10 C1 leak {banned!r} in {p1!r} (from {raw!r})"
        assert bad_clip not in p1

    # I1: glued -v followed by ' = <SEC>', non-sensitive foo%3a/bar%3a, and --oauth2-bearer vs --token=.
    i1_repros = (
        (_join(sch, "://", RED, "=-v = ", sec, "%40", ex_host), [sec]),
        (_join(api_us, "=[[", RED[1:-1], "]]\tbar%3A", sec, " ", RED), [sec]),
        (_join(tok_w, " ", RED, " foo%3a%2522", sec, "%2522"), [sec]),
        (_join(cli_bearer, RED, " foo%253d %22", sec, "%22%20", RED), [sec, bad_clip]),
        (_join(cli_bearer, RED, " foo%3d %22", sec, "%22%20", RED), [sec, bad_clip]),
        (_join(cli_bearer, RED, " foo%253d ", sec), [sec]),
        (_join(cli_bearer, RED, " ", api_us, "%253d %22", sec, "%22%20", RED), [sec, bad_clip]),
        (_join(cli_bearer, RED, " foo%253d %22bar%22%20", RED), [bad_clip]),
    )
    for raw, forbidden in i1_repros:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p2 == p1 and p3 == p2, f"Round 10 I1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for banned in forbidden:
            assert banned not in p1, f"Round 10 I1 forbidden {banned!r} in {p1!r} (from {raw!r})"

    # Preserve tested --token= behavior (non-sensitive foo%3d stays unredacted).
    tok_keep = _join(cli_tok_eq, RED, " foo%3d ", sec)
    assert CT.sanitize_diagnostic(tok_keep) == tok_keep

    # I2: A9 non-idempotence repros.
    i2_repros = (
        (_join(cli_tok_eq, "///%20", pw_short, ' = "', sec, '"'), [sec]),
        (_join(sec_w, " =//", RED, "%253d", ovh_cons, "%2520", sec, "/p"), [sec]),
        (_join(cli_cons, " /foo%253d", sec, " ", RED), [sec]),
        (_join("a%2fb%2f", RED, "/", sec, "@", ex_host), [sec]),
    )
    for raw, forbidden in i2_repros:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p2 == p1 and p3 == p2, f"Round 10 I2 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for banned in forbidden:
            assert banned not in p1, f"Round 10 I2 leak {banned!r} in {p1!r} (from {raw!r})"

    # Additional Round 10 fuzz findings (escaped newlines, [REDACTED]], raw sep + %20, /pw : //, CLI tails).
    fuzz_repros = (
        (_join(tok_w, ": ://", RED, "/", pw_short, " : //", sec), [sec, bad_clip]),
        (_join(api_us, "=", RED, esc_nl, cli_tok, RED), [bad_clip]),
        (_join(ref_tok, " ", RED, esc_nl, cli_cons, "=", RED, ' "', sec, '"'), [bad_clip]),
        (_join(curl_u, "=//", RED, "=-q%3D%27", sec, "%27", esc_nl, acc_tok, ": [[[", RED[1:-1], "]]]//", api_glued, " %253d ", sec2, "%253aextra"), [sec, sec2]),
        (_join(ovh_cons, "=%20//%20", tok_w, " : %2527", sec, "%2527"), [sec]),
        (_join(ovh_cons, "=%20%20", client_sec, " = ", sec, "%20", RED), [sec]),
        (_join(cli_u_cap, "%27", sec, '%27 // status : "', sec, '"'), [sec]),
        (_join(cli_cons, "=[[[", RED[1:-1], "]]]/", sec_w, "%20=%20'", sec, "'"), [sec]),
        (_join(wget_pu, sec, "%3d%2520%2520", ovh_app, " : ", sec, " ", RED), [sec]),
        (_join(curl_user, "//tok=-dry-run %3a ", sec, " ", RED), [sec]),
        (_join(cli_u_cap, "/ // -a\u00e9 %253a ", sec, "@", ex_host, esc_nl, auth_hdr, ": ", RED), [sec]),
        (_join(curl_u, "/%2540", pw_short, "=", sec, "%40", ex_host, esc_nl, bear_w, "%2520%2527", sec, "%2527%20//%20", ovh_cons, "%253a", sec2, "%2540", ex_host), [sec, sec2]),
        (_join("///", RED, esc_nl, cli_tok_eq, "'", sec, "'"), [sec]),
        (_join(bear_w, "%2520=//", RED, "%253a", pw_short, " %3d ", sec), [sec]),
        (_join(ovh_cons, "=u//v+", api_dash, " %253a ", sec), [sec]),
        (_join(ovh_cons, "==//", RED, "/ : ", sec), [sec]),
        (_join(tok_w, ": //", RED, "%3d-", sec, ":", sec2, ";done"), [sec, sec2]),
        (_join(sch, "://", RED, "%20", api_glued, "'", sec, "'"), [sec]),
        (_join(tok_w, ": [[[", RED[1:-1], "]]]  bar%20", sec, "%26ok=1"), [sec]),
        (_join(api_us, "=//tok ", _join("pass", "word"), " ", sec, "&ok=1"), [sec]),
    )
    for raw, forbidden in fuzz_repros:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p2 == p1 and p3 == p2, f"Round 10 fuzz non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for banned in forbidden:
            assert banned not in p1, f"Round 10 fuzz forbidden {banned!r} in {p1!r} (from {raw!r})"

    # Ensure _PCT_KV_RE lookbehind handles repeated 'q' floods linearly (4k -> 32k).
    q_s4 = "q" * 4_096
    q_s32 = "q" * 32_768
    q_t4 = statistics.median(_time_sanitize(q_s4) for _ in range(3))
    q_t32 = statistics.median(_time_sanitize(q_s32) for _ in range(3))
    assert q_t32 < max(q_t4 * 16.0, 0.05), f"pct_kv_q_flood superlinear: 4k={q_t4:.4f}s 32k={q_t32:.4f}s"


def test_wave6_round11_review_fixes() -> None:
    """Round 11 fixes for A10 C1/I1/I2 repros, post-quote pct tail scans, and scaling."""
    sec = _join("s3cr3t", "Tok99")
    sec_b = _join("AbCdEf", "12Gh34")
    ex_com = _join("ex", "ample.com")
    tok_w = _join("to", "ken")
    sec_w = _join("sec", "ret")
    pw_short = _join("p", "w")
    api_us = _join("api", "_", "key")
    api_dash = _join("api", "-", "key")
    api_glued = _join("api", "key")
    ovh_app = _join("x-ovh-", "app-", "key")
    ovh_cons = _join("ovh_", "cons_", "key")
    ovh_cons_hdr = _join("x-ovh-", "cons-", "key")
    cli_tok = _join("cli --", "to", "ken ")
    cli_tok_eq = _join("cli --", "to", "ken=")
    cli_u = _join("cli -", "u ")
    auth_basic = _join("Authori", "zation: Ba", "sic ")
    basic_w = _join("Ba", "sic ")
    sch = _join("ht", "tps://")
    bad_clip = _join(RED, "]")

    # C1: non-benign '&' tails, raw '=' plain-stem pct tails, and --token :// // foo%253d<S>.
    c1_cases = (
        (_join(basic_w, "=//", RED, "&", sec), [sec]),
        (_join(api_dash, ": =//", RED, "&a%253A", sec), [sec]),
        (_join("://", RED, "&", api_glued, sec), [sec]),
        (_join(pw_short, "=://", RED, "&-v%3A", sec, "/p"), [sec]),
        (_join("//=//", RED, "&tok ", sec, "%3afoo"), [sec]),
        (_join(sec_w, " ://", RED, "&-a\u00e9%253d", sec, " ", RED), [sec]),
        (_join(cli_u, "==//", RED, "%20%252f%20b=", sec, "%2540", ex_com), [sec]),
        (_join(cli_tok, "://", RED, " // foo%253d", sec), [sec]),
        (_join(basic_w, "=//", RED, "%20", ovh_cons_hdr, " ", sec, "&b=", sec_b), [sec, sec_b]),
        (_join("http://==//", RED, "%253d", ovh_cons, "%20//%20", sec, "&b=", sec_b), [sec, sec_b]),
        (_join(pw_short, "%3d%252f%3afoo%253d%22bar%22 // ", sec), [sec]),
        (_join(api_us, "%253d//@b=%22", sec, "%22 ", sec, "@", ex_com), [sec]),
    )
    for raw, forbidden in c1_cases:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p2 == p1 and p3 == p2, f"Round 11 C1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for banned in forbidden:
            assert banned not in p1, f"Round 11 C1 leak {banned!r} in {p1!r} (from {raw!r})"
        assert bad_clip not in p1

    # Preserve benign '&' params, closing '%5D' cleanup, and tested --token= behavior.
    assert CT.sanitize_diagnostic(_join("x=//", RED, "/abc?x=", sec, "&y=ok")) == _join("x=//", RED, "&y=ok")
    assert CT.sanitize_diagnostic(_join("//=//", RED, "%2520foo%253d%5B", "REDACTED", "%5D&ok=1")) == _join("//=//", RED, "&ok=1")
    tok_keep = _join(cli_tok_eq, RED, " foo%3d ", sec)
    assert CT.sanitize_diagnostic(tok_keep) == tok_keep

    # I1: preserve %3f before downstream-handled sensitive KVs and settle P1 == P2 == P3.
    i1_cases = (
        (_join(sch, RED, "%3ftok%20%3a%20'", sec, "'"), _join(sch, RED, "%3ftok%20%3a%20'", RED, "'")),
        (_join(sch, "[[", RED[1:-1], "]]%3ftok%20%3a%20'", sec, "'"), _join(sch, RED, "%3ftok%20%3a%20'", RED, "'")),
        (_join(tok_w, "%3d//", RED, "%3f", ovh_cons, "%20%3d%20", sec, "%253afoo"), _join(tok_w, "%3d", RED, "%3f", ovh_cons, "%20%3d%20", RED)),
    )
    for raw, expected in i1_cases:
        p1 = CT.sanitize_diagnostic(raw)
        p2 = CT.sanitize_diagnostic(p1)
        p3 = CT.sanitize_diagnostic(p2)
        assert p1 == expected, f"Round 11 I1 unexpected P1 for {raw!r}: {p1!r}"
        assert p2 == p1 and p3 == p2
        assert sec not in p1

    # I2: all 6 A10 truncation-boundary repros plus 3 extra base non-idem truncation cases.
    i2_cases = (
        (512, ("a" * 440) + _join(tok_w, "%3d//", RED, "%3f", ovh_cons, "%20%3d%20", sec, "%253afoo")),
        (128, ("a" * 97) + _join("\n", cli_tok, "a//b%3f", api_us, " = '", sec, "'")),
        (128, ("a" * 86) + _join(" ", cli_tok_eq, "//", RED, "&", api_us, " : ", sec, "&b=", sec_b)),
        (128, ("a" * 86) + _join("\n", pw_short, "%3d//=foo\r\n", pw_short, "%3d///%2f", ovh_app, '%253A"', sec, '"')),
        (128, ("a" * 103) + _join(" ", pw_short, "%3d%252f", pw_short, "%20%3a%20//", sec)),
        (128, ("a" * 69) + _join("\n", auth_basic, "=\\", RED, "\r\n", pw_short, "%253d//%40", api_dash, "%20%3d%20%2522", sec, "%2522")),
        (128, ("a" * 95) + _join("\n", tok_w, "%3d///%2f", ovh_cons, '%20=%20"', sec, '"\n', cli_tok_eq, '"', sec, '"')),
        (512, ("a" * 440) + _join(tok_w, "%20%253d%20tok=", tok_w, '%2520%253d%2520"', sec, '"')),
        (128, ("a" * 97) + _join(" ", api_us, "%253d//@", tok_w, "%2520%253d%2520", sec, "%2fp\r\n", sec_w, "=", sec, "%2fp")),
    )
    for mb, raw in i2_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=mb)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=mb)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=mb)
        assert len(p1.encode("utf-8")) <= mb
        assert sec not in p1, f"Round 11 I2 leak (mb={mb}): {p1!r}"
        assert p2 == p1 and p3 == p2, f"Round 11 I2 non-idempotent (mb={mb}): {p1!r} -> {p2!r}"

    sl_raw = _join(
        cli_u, "==//", RED, "%3f", api_glued, sec, "&b=", sec_b,
        "\n", sch, RED, "%40b=", sec, "%2540", ex_com, " -v\n",
        cli_tok_eq, RED, "%252fb=%22bar%22 -v",
    )
    sl_p1 = CT.sanitize_diagnostic(sl_raw, max_bytes=96, single_line=True)
    sl_p2 = CT.sanitize_diagnostic(sl_p1, max_bytes=96, single_line=True)
    assert not sl_p1.endswith(" ") and sl_p2 == sl_p1

    # Verify linear 4k -> 32k scaling on new '&' and truncation-tail paths.
    for build, force_trunc in (
        (lambda sz: _join("=//", RED) + "&a=ok" * (sz // 5), False),
        (lambda sz: _join("=//", RED) + "&-v" * (sz // 3), False),
        (lambda sz: _join("a" * 10, " ", pw_short, "%3d") + "/%2f%40&;?" * (sz // 10) + "x", True),
        (lambda sz: _join("a=", tok_w, "%20" * (sz // 3), "%253d"), True),
    ):
        s4 = build(4_096)
        s32 = build(32_768)
        mb4 = len(s4.encode("utf-8")) - 1 if force_trunc else 1_000_000
        mb32 = len(s32.encode("utf-8")) - 1 if force_trunc else 1_000_000
        t4_vals = []
        t32_vals = []
        for _ in range(3):
            t0 = time.perf_counter()
            CT.sanitize_diagnostic(s4, max_bytes=mb4)
            t4_vals.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            CT.sanitize_diagnostic(s32, max_bytes=mb32)
            t32_vals.append(time.perf_counter() - t0)
        t4 = statistics.median(t4_vals)
        t32 = statistics.median(t32_vals)
        assert t32 < max(t4 * 16.0, 0.05), f"Round 11 scaling superlinear: 4k={t4:.4f}s 32k={t32:.4f}s"


def test_wave6_round12_review_fixes() -> None:
    """Round 12 fixes for A11 C1 quadratic truncation tails, 9 C2 leak repros, and I1."""
    sec = _join("z9Xw", "8Vu7", "Ts6")
    sec_b = _join("Kp2L", "m4Nq", "6Rs8")
    ex_com = _join("ex", "ample.com")
    api_us = _join("api", "_", "key")
    api_dash = _join("api", "-", "key")
    pw_w = _join("pass", "word")
    pw_short = _join("p", "w")
    sec_w = _join("sec", "ret")
    tok_eq = _join("cli --", "to", "ken=")
    oauth_b = _join("cli --oa", "uth2-bea", "rer ")
    bear_w = _join("Bea", "rer ")
    ovh_hdr = _join("X-Ovh-", "Applica", "tion-Key: ")
    red_pct = _join("%5B", "REDACTED", "%5D")
    bad_clip = _join(RED, "]")

    # C2: all 9 A11 untruncated/truncated leak regressions vs TRUE base.
    c2_cases = (
        (_join(api_us, "=//%26", api_dash, " ", sec, "/p"), {}, [sec]),
        (_join("x=///%2f%40foo%3d", sec, ":tail"), {}, [sec]),
        (_join(bear_w, RED, " ", pw_short, "%20", sec, "%26b=", sec_b), {}, [sec, sec_b]),
        (
            _join(
                pw_w, "=", red_pct, "%3b", api_dash, " ", sec, "&", api_us, "=", sec_b,
                "\r\n", sec_w, "=", sec, "&", api_us, "=", sec_b,
            ),
            {"single_line": True},
            [sec, sec_b],
        ),
        (_join(sec_w, "=//=foo x%20", sec, "&ok=1"), {"single_line": True}, [sec]),
        (_join(oauth_b, "///\n", api_us, "=", red_pct, " bar ", sec), {}, [sec]),
        (_join(ovh_hdr, "=\\", RED, "%20%252f%20ok%20=%20", sec, "%40", ex_com), {}, [sec]),
        (_join("y%3d", red_pct, "\r\n", pw_w, "=tok//page //", sec), {}, [sec]),
        (
            ("a" * 477) + _join(api_us, "%3d///%2f@a:", sec, "&b=", sec_b),
            {"max_bytes": 512, "single_line": True},
            [sec, sec_b],
        ),
    )
    for raw, kw, forbidden in c2_cases:
        p1 = CT.sanitize_diagnostic(raw, **kw)
        p2 = CT.sanitize_diagnostic(p1, **kw)
        p3 = CT.sanitize_diagnostic(p2, **kw)
        assert p2 == p1 and p3 == p2, f"Round 12 C2 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for banned in forbidden:
            assert banned not in p1, f"Round 12 C2 leak {banned!r} in {p1!r} (from {raw!r})"
        assert bad_clip not in p1

    # I1: raw '=' anchor when slash/delim tail begins with //, %2f, %252f, %3f, or %253f.
    i1_cases = (
        (512, ("a" * 493) + _join(tok_eq, "//%3f", api_dash, " = ", sec, "&b=", sec_b)),
        (128, ("a" * 102) + _join(" ", tok_eq, "//%3f", api_dash, " = ", sec)),
        (128, ("a" * 112) + _join(" ", pw_short, "%3d//", RED, "@", sec_w, "%3D\"", sec, "\"")),
        (128, ("a" * 94) + _join(" ", api_us, "%253d%253a", pw_short, "%2520%253a%2520%2527", sec, "%2527")),
    )
    for mb, raw in i1_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=mb)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=mb)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=mb)
        assert len(p1.encode("utf-8")) <= mb
        assert sec not in p1, f"Round 12 I1 leak (mb={mb}): {p1!r}"
        assert p2 == p1 and p3 == p2, f"Round 12 I1 non-idempotent (mb={mb}): {p1!r} -> {p2!r}"

    # C1: strict linear time.process_time() scaling on the 3 A11 quadratic payloads.
    for build in (
        lambda sz: "a%3d" + "%3d" * (sz // 3) + "a" * 20 + "!!",
        lambda sz: "a%3d" + "%253a" * (sz // 5) + "a" * 20 + "!!",
        lambda sz: _join(RED) + "%253d" * (sz // 5) + "a" * 20 + "!!",
    ):
        timings: list[float] = []
        for sz in (4_096, 8_192, 16_384, 32_768):
            payload = build(sz)
            mb = len(payload.encode("utf-8")) - 1
            reps = []
            for _ in range(3):
                t0 = time.process_time()
                CT.sanitize_diagnostic(payload, max_bytes=mb)
                reps.append(time.process_time() - t0)
            timings.append(statistics.median(reps))
        assert timings[2] < 0.02, f"Round 12 C1 16k too slow: {timings}"
        assert timings[3] < max(timings[0] * 16.0, 0.05), f"Round 12 C1 superlinear: {timings}"


def test_wave6_round13_review_fixes() -> None:
    """Round 13 fixes for A12 C1 ([REDACTED]] split) and I1 (trailing %20/%2520 idempotency)."""
    sec = _join("z9Xw", "8Vu7", "Ts6")
    sec_c = _join("Q7r9", "T2v4", "W6x8")
    sec_w = _join("sec", "ret")
    oauth_eq = _join("cli --oa", "uth2-bea", "rer=")
    der_sec1 = _join("MHc", "CAQEE")
    bad_clip = _join(RED, "]")

    # C1: [REDACTED] must not spoof mixed-case+digit or be split into [REDACTED]].
    c1_cases = (
        _join(sec_w, "=//=Done //%252f", RED, "%40/", RED, '"', sec),
        _join(sec_w, "=//=Done //%252fnote:%3b%40//\\\\\"", sec, "%27 // ", sec_c),
        _join(sec_w, "=//=Done //%252f", RED, "%40/[", RED, ']"', sec),
        _join(sec_w, "=//=Done //%252f", RED, "%40/", sec, "/", RED, '"foo'),
    )
    for raw in c1_cases:
        p1 = CT.sanitize_diagnostic(raw, single_line=False)
        p2 = CT.sanitize_diagnostic(p1, single_line=False)
        p3 = CT.sanitize_diagnostic(p2, single_line=False)
        assert bad_clip not in p1, f"Round 13 C1 bad clip in {p1!r} (from {raw!r})"
        assert bad_clip not in p2, f"Round 13 C1 bad clip on P2 in {p2!r} (from {raw!r})"
        assert p2 == p1 and p3 == p2, f"Round 13 C1 non-idempotent: {p1!r} -> {p2!r}"

    # C1 nested secret in second segment after %40 must still be redacted without bad clip.
    c1_nested = _join(sec_w, "=//=Done //%252f", RED, "%40/", sec, "/", RED, '"foo')
    p1_nested = CT.sanitize_diagnostic(c1_nested, single_line=False)
    assert sec not in p1_nested, f"Round 13 C1 nested secret leaked: {p1_nested!r}"

    # I1: trailing %20/%2520 immediately after [REDACTED] at EOF/EOL must be stripped on pass 1.
    i1_cases = (
        (128, ("a" * 94) + _join(oauth_eq, der_sec1, " //foo/bar%22", RED, "%20")),
        (128, ("a" * 94) + _join(oauth_eq, der_sec1, " //foo/bar%22", RED, "%2520")),
        (128, ("a" * 90) + _join(oauth_eq, der_sec1, " //foo/bar%22", RED, "%20\nok")),
        (128, ("a" * 90) + _join(oauth_eq, der_sec1, " //foo/bar%22", RED, "%2520\r\nok")),
    )
    for mb, raw in i1_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=mb, single_line=False)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=mb, single_line=False)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=mb, single_line=False)
        assert len(p1.encode("utf-8")) <= mb
        assert bad_clip not in p1
        assert p2 == p1 and p3 == p2, f"Round 13 I1 non-idempotent (mb={mb}): {p1!r} -> {p2!r}"


def test_wave6_round14_review_fixes() -> None:
    """Round 14 fixes for A13 C1 (=Bearer/=Token scheme), C2 ([REDACTED]]/slash+@/%27), and I1."""
    sec = _join("z9Xw", "8Vu7", "Ts6")
    sec_ex = _join(sec, "extra")
    sec_b = _join("Kp2L", "m4Nq", "6Rs8")
    sec_c = _join("Q7r9", "T2v4", "W6x8")
    sec_d = _join("aB3d", "E5fG", "7")
    der_sec1 = _join("MHc", "CAQEE", "aB3cD4eF", "5gH6iJ7k")
    age_mix = _join("Age-", "Sec", "ret-", "Key-1") + ("q" * 58)
    pw_pct = _join("p", "w%253d")
    pw_1 = _join("p", "w%3d")
    tok_w = _join("to", "ken")
    sec_w = _join("sec", "ret")
    api_pct = _join("api_", "key%3d")
    api_hdr = _join("api-", "key: ")
    cli_tok = _join("cli --", "to", "ken ")
    cli_ovh_cons = _join("cli --ovh-", "cons-", "key=")
    cli_ovh_app = _join("cli --ovh-", "app-", "key ")
    bear_w = _join("Bea", "rer")
    tok_cap = _join("To", "ken")
    basic_w = _join("Ba", "sic")
    ovh_cons_hdr = _join("X-Ovh-", "Cons-", "Key: ")
    ovh_cons_pct = _join("X-Ovh-", "Cons-", "Key%253a")
    cookie_sid = _join("Coo", "kie: sid=")
    bad_clip = _join(RED, "]")

    # C1: leading =/%3d/%253d before Bearer/Token in _redact_pct_kv and CLI &b=<secret> tails.
    c1_cases = (
        (_join(pw_pct, "=", bear_w, " %2522", der_sec1, "%27%2520"), True, None, [der_sec1]),
        (_join(pw_pct, "=", bear_w, " %26b=", sec_ex, "%3d/", RED), True, None, [sec_ex, sec]),
        (_join(pw_pct, "=", tok_cap, " %2526", age_mix, "///[[", RED[1:-1], "]]\r\nHeader: ok\r\napi_key%253d", age_mix, "\nok"), False, 512, [age_mix, "q" * 20]),
        (_join(pw_pct, tok_cap), True, None, [tok_cap]),
        (_join(pw_pct, "=", tok_cap), True, None, [tok_cap]),
        (_join(pw_pct, "=", tok_cap, " none"), True, None, [tok_cap]),
        (_join(pw_pct, "=", tok_cap, "%20", sec), True, None, [sec]),
        (_join(pw_pct, "=", tok_cap, ' "', sec, '"'), True, None, [sec]),
        (_join(pw_pct, "=", basic_w, " ", sec), True, None, [sec]),
        (_join(cli_ovh_cons, bear_w, " &b=", sec_ex, "%22 // ", sec_c), True, None, [sec_ex, sec, sec_c]),
        (_join(cli_tok, tok_cap, " &b=", sec_d, "=%2520", sec, "\napi_key=", sec_ex, "\nok"), False, None, [sec_d, sec, sec_ex]),
    )
    for raw, sl, mb, banned in c1_cases:
        kw: dict[str, object] = {"single_line": sl}
        if mb is not None:
            kw["max_bytes"] = mb
        p1 = CT.sanitize_diagnostic(raw, **kw)
        p2 = CT.sanitize_diagnostic(p1, **kw)
        p3 = CT.sanitize_diagnostic(p2, **kw)
        assert p2 == p1 and p3 == p2, f"Round 14 C1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 14 C1 leak {tok!r} in {p1!r} (from {raw!r})"

    assert CT.sanitize_diagnostic(_join(cli_tok, tok_cap, " &b=foo"), single_line=True) == _join(cli_tok, RED, " &b=foo")

    # C2: [REDACTED]] smuggled tails, smuggled [REDACTED] before slash+@, Age+%27 glued secret, chained @.
    c2_cases = (
        (_join(api_pct, RED, "] = ", sec_ex, " /", sec_b, "/", RED, '"foo'), True, 256, [sec_ex, sec, sec_b]),
        (_join(api_pct, RED, "]%20%2520", sec_c, "%2520%20\n  ", cli_ovh_cons, sec_ex), False, 512, [sec_c, sec_ex]),
        (_join(tok_w, "=", RED, "]%2522", sec_ex, "%252f%40", sec), True, None, [sec_ex, sec]),
        (_join(tok_w, " ", age_mix, "%27", sec, "= \n  ", cli_ovh_app, der_sec1, "\n", sec_w, "=", sec_b), False, None, ["q" * 20, sec, der_sec1, sec_b]),
        (_join(api_pct, RED, "%252f@", der_sec1, " = %2520", sec, "\n", tok_w, "=", ovh_cons_pct, sec_b), False, 160, [der_sec1, sec, sec_b]),
        (_join("http://u/]@", sec_c, "%2520%40", sec, "\r\n", tok_w, " ", sec), False, 256, [sec_c, sec]),
    )
    for raw, sl, mb, banned in c2_cases:
        kw = {"single_line": sl}
        if mb is not None:
            kw["max_bytes"] = mb
        p1 = CT.sanitize_diagnostic(raw, **kw)
        p2 = CT.sanitize_diagnostic(p1, **kw)
        p3 = CT.sanitize_diagnostic(p2, **kw)
        assert bad_clip not in p1, f"Round 14 C2 bad clip in {p1!r}"
        assert p2 == p1 and p3 == p2, f"Round 14 C2 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 14 C2 leak {tok!r} in {p1!r} (from {raw!r})"

    # I1: all 6 leaking non-idempotencies at max_bytes=1_000_000 plus =]] and foo/[REDACTED]%27.
    i1_cases = (
        (("a" * 32) + _join(sec_w, "=//=", age_mix, "%252f", sec, '%2f\\"'), True, [sec, "q" * 20]),
        (("a" * 90) + _join(api_hdr, age_mix, "@", sec_d, "%253d%27 // ", sec_c), True, [sec_d, "q" * 20]),
        (_join(tok_w, ": ", basic_w, ' "', age_mix, "%40", sec, "\r\n", pw_1, der_sec1), False, [sec, "q" * 20, der_sec1]),
        (("a" * 95) + _join(tok_w, "%3d", RED, '/\\\\"', age_mix, "%40&b=", sec_b, "\n  ", ovh_cons_hdr, sec_b, "\nok"), False, [sec_b, "q" * 20]),
        (_join(sec_w, "=//=Done //%252f", RED, "foo%40", RED, "%22%40", sec, "\n", sec_w, "=", sec_b), False, [sec, sec_b]),
        (("a" * 115) + _join(cookie_sid, der_sec1, "/", sec_ex, "@", sec, "%3d\r\nHeader: ok\r\n", sec_w, "=//=", der_sec1), False, [sec, sec_ex, der_sec1]),
        (_join(pw_pct, "=]]\t", der_sec1, "%253b "), True, [der_sec1]),
        (_join(tok_w, " foo/", RED, "%27", sec_ex, "%20. ok"), False, [sec_ex, sec]),
    )
    for raw, sl, banned in i1_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=sl)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=sl)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=sl)
        assert p2 == p1 and p3 == p2, f"Round 14 I1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 14 I1 leak {tok!r} in {p1!r} (from {raw!r})"

    # Linear 4k -> 32k scaling on edited paths (time.process_time()).
    for build in (
        lambda sz: _join(pw_pct, "=", bear_w, " %2522") + ("a" * sz),
        lambda sz: _join(api_pct, RED) + ("]" * sz) + _join(" ", sec),
        lambda sz: _join(tok_w, " ", RED, "%27") + ("a" * sz) + "%20",
        lambda sz: _join("http://u/", RED, "%252f@", sec, "@") * max(1, sz // 32),
        lambda sz: _join(sec_w, "=//=", age_mix, "%252f") + ("x" * sz),
    ):
        timings: list[float] = []
        for sz in (1_024, 4_096, 8_192, 16_384, 32_768):
            payload = build(sz)
            reps: list[float] = []
            for _ in range(3):
                t0 = time.process_time()
                CT.sanitize_diagnostic(payload, max_bytes=1_000_000)
                reps.append(time.process_time() - t0)
            timings.append(statistics.median(reps))
        assert timings[4] < max(timings[1] * 16.0, 0.05), f"Round 14 superlinear: {timings}"


def test_wave6_round15_review_fixes() -> None:
    """Round 15 fixes for A14 C1, C2, and I1(a)/(b) plus scheme/glued-quote fuzz edge cases."""
    sec = _join("z9Xw", "8Vu7", "Ts6")
    sec_b = _join("Kp2L", "m4Nq", "6Rs8")
    sec_c = _join("Q7r9", "T2v4", "W6x8")
    sec_d = _join("aB3d", "E5fG", "7Hj9")
    sec_e = _join("mN5p", "Q7rS", "9Tu1")
    s3 = _join("s3cr3t", "Tok99", "XyZ")
    der_sec1 = _join("MHc", "CAQEE", "aB3cD4eF", "5gH6iJ7k")
    age_mix = _join("Age-", "Sec", "ret-", "Key-1") + ("q" * 58)
    age_low = _join("age-", "sec", "ret-", "key-1") + ("q" * 58)
    nkey_tok = _join(
        "SA", "ABCDEF", "GH2345", "67IJKLMN", "OPQRSTUV",
        "WXYZ2345", "67ABCDEF", "GH234567", "IJKL",
    )
    tok_w = _join("to", "ken")
    tok_cap = _join("To", "ken")
    bear_w = _join("Bea", "rer")
    pw_1 = _join("p", "w%3d")
    pw_2 = _join("p", "w%253d")
    api_sp = _join("api_", "key%20=%20")
    api_2 = _join("api_", "key%253d")
    bad_clip = _join(RED, "]")

    # C1: %3d/%253d + Token and double-%3d + Bearer with quoted/amp smuggled tails.
    c1_cases = (
        (_join(tok_w, "%3d", tok_cap, " ", sec), True, [sec]),
        (_join(tok_w, "%253d", tok_cap, " ", sec), True, [sec]),
        (_join(pw_2, tok_cap, " ", sec), True, [sec]),
        (_join(tok_w, "%3d%3d", bear_w, "%20", sec_b, "%22", der_sec1), True, [sec_b, der_sec1]),
        (_join(pw_1, "%3d", bear_w, "%20%2526%20%2520", age_mix, "%40", sec_b), True, ["q" * 20, sec_b]),
        # R15 fuzz edge cases: &b=%2520<sec>, %22:<sec>, [REDACTED]]]%20<sec>, chained pct-quotes.
        (_join(tok_w, " %3d", bear_w, "%20&b=%2520", sec, "   ", _join("X-Ovh-", "Cons-", "Key: "), sec_e, " ok"), True, [sec, sec_e]),
        (_join(tok_w, " %3d", bear_w, "%20%22:", der_sec1, '\\\\"///[[', RED[1:-1], "]]"), True, [der_sec1]),
        (_join(api_sp, bear_w, "%20%22:", sec_c, '\\"%2527', sec_b), True, [sec_c, sec_b]),
        (_join(pw_1, "=", tok_cap, " ", RED, "]]%20", sec_e, "%253d%27 // ", sec_d), True, [sec_e, sec_d]),
        (_join(tok_w, "=%3d", bear_w, "%20", RED, "%2522", sec_c, '"%22', sec_c), True, [sec_c]),
    )
    for raw, sl, banned in c1_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=sl)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=sl)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=sl)
        assert p2 == p1 and p3 == p2, f"Round 15 C1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 15 C1 leak {tok!r} in {p1!r} (from {raw!r})"

    # Preserve benign stopwords and non-secret &b=foo after scheme prefixes.
    assert CT.sanitize_diagnostic(_join(api_sp, tok_cap, " &b=foo"), single_line=True) == _join(api_sp, RED, " &b=foo")
    assert CT.sanitize_diagnostic(_join(pw_2, "=", tok_cap, " none"), single_line=True) == _join(pw_2, RED, " none")

    # C2: %20=%20=Token, %253d=Bearer, and %20=%20Token NKey=DER@.
    c2_cases = (
        (_join(api_sp, "=", tok_cap, " ", age_mix, "%252f", der_sec1, "%2527", sec_b), True, ["q" * 20, der_sec1, sec_b]),
        (_join(api_2, "=", bear_w, " ", age_low, '"', sec), True, ["q" * 20, sec]),
        (_join(api_sp, tok_cap, " ", nkey_tok, "=", der_sec1, "@"), True, [nkey_tok[:12], der_sec1]),
    )
    for raw, sl, banned in c2_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=sl)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=sl)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=sl)
        assert p2 == p1 and p3 == p2, f"Round 15 C2 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 15 C2 leak {tok!r} in {p1!r} (from {raw!r})"

    # I1(a)/(b): glued %27 secret + trailing %2520/%20 secret and =]] before DER secret.
    i1_cases = (
        (_join(tok_w, "=foo/", RED, "%27", sec_d, "%2520", sec_e), _join(tok_w, "=", RED), [sec_d, sec_e]),
        (_join(pw_1, "%3d=]] ", der_sec1, "%2520", sec_e), _join(pw_1, RED), [der_sec1, sec_e, bad_clip]),
        (_join(tok_w, " ", age_mix, "%27", s3, " %20", sec_b, "Tv"), _join(tok_w, " ", RED), ["q" * 20, s3, sec_b]),
    )
    for raw, expected, banned in i1_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=True)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=True)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=True)
        assert p1 == expected and p2 == p1 and p3 == p2, f"Round 15 I1 mismatch for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 15 I1 leak {tok!r} in {p1!r} (from {raw!r})"


def test_wave6_round16_review_fixes() -> None:
    """Round 16 fixes for A15 C1 repros plus C2/C3/C4 4k->32k linear scaling."""
    sec = _join("z9Xw", "8Vu7", "Ts6")
    sec_b = _join("Kp2L", "m4Nq", "6Rs8")
    sec_c = _join("Q7r9", "T2v4", "W6x8")
    sec_d = _join("aB3d", "E5fG", "7Hj9")
    sec_e = _join("mN5p", "Q7rS", "9Tu1")
    der_sec1 = _join("MHc", "CAQEE", "aB3cD4eF", "5gH6iJ7k")
    age_low = _join("age-", "sec", "ret-", "key-1") + ("q" * 58)
    tok_w = _join("to", "ken")
    tok_cap = _join("To", "ken")
    bear_w = _join("Bea", "rer")
    pw_1 = _join("p", "w%3d")
    pw_2 = _join("p", "w%253d")
    api_1 = _join("api_", "key%3d")
    api_sp = _join("api_", "key%2520=%2520")
    api_sp1 = _join("api_", "key%20=%20")
    bad_clip = _join(RED, "]")

    c1_cases = (
        # C1(a): plain Bearer + %20/%2520 + quoted values delegated cleanly to _redact_pct_bearer.
        (_join(api_1, bear_w, "%2520%2522:&b=", sec_e, '\\\\"%27'), True, [sec_e]),
        (_join(pw_2, bear_w, "%20%27 &b=", sec_e, "&b=", sec_b), True, [sec_e, sec_b]),
        (_join(api_sp, bear_w, "%2520%22:%2527/", age_low, " &b=", sec, "\n", pw_1, der_sec1), False, ["q" * 20, sec, der_sec1]),
        # C1(b): scheme amp secret with _pct_body_has_secret, empty-& chaining, and glued post-quote tail.
        (_join(tok_w, "%3d%3d=", bear_w, " &b=//", sec_d, "%2522", sec, "%22", sec_b), True, [sec_d, sec, sec_b]),
        (_join(tok_w, "%3d=", bear_w, " %26b=%2526b=", sec_e, "&b= none"), True, [sec_e]),
        (_join(tok_w, "%3d%253d=", bear_w, " &b=%20=%20", der_sec1, '\\"%27', sec_c, "%2520", sec_d), True, [der_sec1, sec_c, sec_d]),
        (_join(tok_w, "%253d=", tok_cap, " %26b=%27", age_low, "%27", sec_c, "%2520", sec_d, "\rapi_key= ", sec_d), False, ["q" * 20, sec_c, sec_d]),
        # C1(c): nested/empty quotes, prefixed unclosed quotes, and %20%22%20<sec> (Repro 4).
        (_join(tok_w, "%253d%253d=", tok_cap, " %2522%22:%2522", sec, "%22", sec_b), True, [sec, sec_b]),
        (_join(tok_w, "%253d%253d=", bear_w, " %2522%2522%3a", age_low, '"foo'), True, ["q" * 20]),
        (_join(api_sp1, "=", bear_w, " %2522%2522", sec, "@", sec), True, [sec]),
        (_join(api_sp, "=", bear_w, " ", sec_d, "%20%22%20", sec_c), True, [sec_d, sec_c]),
        # C1(d): ]+ followed immediately by %2f/%253d + secret (Repro 6 & sibling).
        (_join(tok_w, " %3d=", bear_w, " ", RED, "]]]]%2f", age_low, "%253a%26b=", sec_c), True, ["q" * 20, sec_c, bad_clip]),
        (_join(tok_w, " %3d=", bear_w, " ", RED, "]]]%253d", sec_c, '"foo'), True, [sec_c, bad_clip]),
        # C1(e): stopword ok/none followed by ws/amp/quote + secret (Repro 7 & sibling).
        (_join(tok_w, "%3d%253d", bear_w, "%2520ok\t", sec, '\\"%2527', sec_b), True, [sec, sec_b]),
        (_join(api_sp1, "=", bear_w, " none%26b=%2520", sec_d, '"%22', sec), True, [sec_d, sec]),
    )
    for raw, sl, banned in c1_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=sl)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=sl)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=sl)
        assert p2 == p1 and p3 == p2, f"Round 16 C1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 16 C1 leak {tok!r} in {p1!r} (from {raw!r})"

    # Preserve benign stopwords and prefix-only quotes when no secret follows.
    assert CT.sanitize_diagnostic(_join(tok_w, "%3d=", bear_w, " ok"), single_line=True) == _join(tok_w, "%3d", RED, " ok")
    assert CT.sanitize_diagnostic(_join(api_sp1, tok_cap, " &b=foo"), single_line=True) == _join(api_sp1, RED, " &b=foo")
    assert CT.sanitize_diagnostic(_join(tok_w, "%3d", tok_cap, "%20%22:%22 ok"), single_line=True) == _join(tok_w, "%3d", RED, "%20%22:%22 ok")
    assert CT.sanitize_diagnostic(_join(tok_w, "%3D", bear_w, "%20", sec), single_line=True) == _join(tok_w, "%3D", bear_w, "%20", RED)

    # C2/C3/C4: linear 4k -> 32k scaling (time.process_time()).
    for build in (
        lambda sz: _join(tok_w, "%3d", tok_cap, "%20%22") * max(1, sz // 19),
        lambda sz: _join(tok_w, "%3d", tok_cap, "%20%2522") * max(1, sz // 21),
        lambda sz: _join(tok_w, "%3d", tok_cap, "%20%22:") * max(1, sz // 20),
        lambda sz: _join(tok_w, "%3d", bear_w, "%20&b=") + ("%253d" * max(1, sz // 5)) + sec,
        lambda sz: _join(tok_w, "%3d", bear_w, "%20&b=") + ("%3d" * max(1, sz // 3)) + sec,
        lambda sz: _join(tok_w, "%3d") + ("=" * sz) + _join(bear_w, "%20", sec),
        lambda sz: _join(tok_w, "%3d") + ("%253d" * max(1, sz // 5)) + _join(bear_w, "%20", sec),
    ):
        s4 = build(4_096)
        s32 = build(32_768)
        t4_vals = []
        t32_vals = []
        for _ in range(3):
            t0 = time.process_time()
            CT.sanitize_diagnostic(s4, max_bytes=1_000_000)
            t4_vals.append(time.process_time() - t0)
            t0 = time.process_time()
            CT.sanitize_diagnostic(s32, max_bytes=1_000_000)
            t32_vals.append(time.process_time() - t0)
        t4 = statistics.median(t4_vals)
        t32 = statistics.median(t32_vals)
        assert t32 < max(t4 * 16.0, 0.05), f"Round 16 superlinear: 4k={t4:.4f}s 32k={t32:.4f}s"


def test_wave6_round17_review_fixes() -> None:
    """Round 17 fixes for A16 C1 quoted Bearer tail leaks, pre-redacted idempotency, and scaling."""
    sec_b = _join("Kp2L", "m4Nq", "6Rs8")
    sec_c = _join("Q7r9", "T2v4", "W6x8")
    sec_e = _join("mN5p", "Q7rS", "9Tu1")
    tok_w = _join("to", "ken")
    bear_w = _join("Bea", "rer")
    pw_2 = _join("p", "w%253d")
    api_1 = _join("api_", "key%3d")
    dred = _join("[", RED, "]")

    # All 5 A16 C1 repros plus glued/spaced/chained variants (single_line=True and False).
    c1_cases = (
        (_join(api_1, bear_w, "%20%22", sec_e, "%22 ", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_e, sec_b]),
        (_join(api_1, bear_w, "%20%22", sec_e, "%22&b=", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_e, sec_b]),
        (_join(tok_w, "%3d", bear_w, "%20%22", sec_e, "%22 ", sec_b), _join(tok_w, "%3d", bear_w, "%20%22", RED, "%22"), [sec_e, sec_b]),
        (_join(pw_2, bear_w, "%20%22", sec_e, "%22%20", sec_b), _join(pw_2, bear_w, "%20%22", RED, "%22"), [sec_e, sec_b]),
        (_join(api_1, bear_w, '%20"', sec_e, '" ', sec_b), _join(api_1, bear_w, '%20"', RED, '"'), [sec_e, sec_b]),
        (_join(api_1, bear_w, "%2520%2522:&b=", sec_e, "%2522", sec_b), _join(api_1, bear_w, "%2520%2522", RED, "%2522"), [sec_e, sec_b]),
        (_join(api_1, bear_w, "%2520%2522:&b=", sec_e, "%2522%20", sec_b), _join(api_1, bear_w, "%2520%2522", RED, "%2522"), [sec_e, sec_b]),
        (_join(api_1, bear_w, "%20%22", sec_e, "%22&b=", sec_b, "&c=", sec_c), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_e, sec_b, sec_c]),
        (_join(api_1, bear_w, "%20%22", sec_e, "%22&b=", sec_b, "%20", sec_c), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_e, sec_b, sec_c]),
        (_join(api_1, bear_w, "%20%22", sec_e, "%22&b=", sec_b, "%22", sec_c), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_e, sec_b, sec_c]),
        # Pre-redacted quoted Bearer values with trailing secret/smuggled tails.
        (_join(api_1, bear_w, "%20%22", RED, "%22 ", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_b]),
        (_join(api_1, bear_w, "%20%22", RED, "%22%20", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_b]),
        (_join(api_1, bear_w, "%20%22", RED, "%22&b=", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_b]),
        (_join(api_1, bear_w, "%20%22", RED, "%22", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_b]),
        (_join(api_1, bear_w, "%20%22", dred, "%22%20", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_b]),
        (_join(api_1, bear_w, '%20"', RED, '" ', sec_b), _join(api_1, bear_w, '%20"', RED, '"'), [sec_b]),
        (_join(api_1, bear_w, "%20%27", RED, "%27&b=", sec_b), _join(api_1, bear_w, "%20%27", RED, "%27"), [sec_b]),
        (_join(api_1, bear_w, "%2520%2522", RED, "%2522", sec_b), _join(api_1, bear_w, "%2520%2522", RED, "%2522"), [sec_b]),
        (_join(api_1, bear_w, "%20%22", RED, "%22 ok ", sec_b), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_b]),
        (_join(api_1, bear_w, "%20%22", RED, "%22&b=", sec_b, "&c=", sec_c), _join(api_1, bear_w, "%20%22", RED, "%22"), [sec_b, sec_c]),
    )
    for raw, expected, banned in c1_cases:
        for sl in (True, False):
            p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=sl)
            p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=sl)
            p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=sl)
            assert p1 == expected, f"Round 17 C1 mismatch (sl={sl}) for {raw!r}: {p1!r} != {expected!r}"
            assert p2 == p1 and p3 == p2, f"Round 17 C1 non-idempotent (sl={sl}) for {raw!r}: {p1!r} -> {p2!r}"
            for tok in banned:
                assert tok not in p1, f"Round 17 C1 leak {tok!r} (sl={sl}) in {p1!r} (from {raw!r})"

    # Preserve benign quoted Bearer tails (both raw and pre-redacted).
    benign_cases = (
        (_join(bear_w, "%20%22abc%22 ok"), True, _join(bear_w, "%20%22", RED, "%22 ok")),
        (_join(bear_w, "%20%22abc%22 ok"), False, _join(bear_w, "%20%22", RED, "%22 ok")),
        (_join(bear_w, "%20%22abc%22&page=2"), True, _join(bear_w, "%20%22", RED, "%22&page=2")),
        (_join(bear_w, "%20%22abc%22&page=2"), False, _join(bear_w, "%20%22", RED, "%22&page=2")),
        (_join(bear_w, "%20%22abc%22\nHost: example.com"), True, _join(bear_w, "%20%22", RED, "%22 Host: example.com")),
        (_join(bear_w, "%20%22abc%22\nHost: example.com"), False, _join(bear_w, "%20%22", RED, "%22\nHost: example.com")),
        (_join(bear_w, "%20%22", RED, "%22 ok"), True, _join(bear_w, "%20%22", RED, "%22 ok")),
        (_join(bear_w, "%20%22", RED, "%22&page=2"), True, _join(bear_w, "%20%22", RED, "%22&page=2")),
        (_join(bear_w, "%20%22", RED, "%22\nHost: example.com"), False, _join(bear_w, "%20%22", RED, "%22\nHost: example.com")),
    )
    for raw, sl, expected in benign_cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=sl)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=sl)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=sl)
        assert p1 == expected and p2 == p1 and p3 == p2, (
            f"Round 17 benign mismatch (sl={sl}) for {raw!r}: {p1!r} -> {p2!r} (expected {expected!r})"
        )

    # Linear 4k -> 32k scaling on raw and pre-redacted quoted Bearer tail paths.
    for build in (
        lambda sz: _join(api_1, bear_w, "%20%22a%22") + "&b=" * max(1, sz // 3) + "ok",
        lambda sz: _join(api_1, bear_w, "%20%22a%22") + "%2526b=" * max(1, sz // 7) + "ok",
        lambda sz: _join(api_1, bear_w, "%20%22a%22&b=") + ("%253d" * max(1, sz // 5)) + "ok",
        lambda sz: _join(api_1, bear_w, "%20%22a%22") + ("%2522:" * max(1, sz // 6)) + "ok",
        lambda sz: _join(api_1, bear_w, "%20%22", RED, "%22") + "&b=" * max(1, sz // 3) + "ok",
        lambda sz: _join(api_1, bear_w, "%20%22", RED, "%22&page=2 ") * max(1, sz // 40),
        lambda sz: _join(api_1, bear_w, "%20%22a%22") + (_join("&b=", sec_b) * max(1, sz // 15)),
    ):
        s4 = build(4_096)
        s32 = build(32_768)
        t4_vals = []
        t32_vals = []
        for _ in range(3):
            t0 = time.process_time()
            CT.sanitize_diagnostic(s4, max_bytes=1_000_000)
            t4_vals.append(time.process_time() - t0)
            t0 = time.process_time()
            CT.sanitize_diagnostic(s32, max_bytes=1_000_000)
            t32_vals.append(time.process_time() - t0)
        t4 = statistics.median(t4_vals)
        t32 = statistics.median(t32_vals)
        assert t32 < max(t4 * 16.0, 0.05), f"Round 17 superlinear: 4k={t4:.4f}s 32k={t32:.4f}s"


def test_wave6_round18_review_fixes() -> None:
    """Round 18 fixes for A17 I1 single_line whitespace/bracket collapse before percent-Bearer pass."""
    sec_b = _join("Kp2L", "m4Nq", "6Rs8")
    sec_e = _join("mN5p", "Q7rS", "9Tu1")
    bear_w = _join("Bea", "rer")
    api_1 = _join("api_", "key%3d")
    api_2 = _join("api_", "key%253d")
    tred = _join("[[", RED, "]]")

    cases = (
        (
            _join(api_1, bear_w, "%20%22", RED, "%22\n", sec_b),
            _join(api_1, bear_w, "%20%22", RED, "%22"),
            [sec_b],
        ),
        (
            _join(api_2, bear_w, "%20'", tred, "'\n", sec_b, ";c=ok"),
            _join(api_2, bear_w, "%20'", RED, "';c=ok"),
            [sec_b],
        ),
        (
            _join(bear_w, "%20'", tred, "'\n", sec_b),
            _join(bear_w, "%20'", RED, "'"),
            [sec_b],
        ),
        (
            _join(api_1, bear_w, "%20%22", tred, "%22 ", sec_b),
            _join(api_1, bear_w, "%20%22", RED, "%22"),
            [sec_b],
        ),
        (
            _join(api_1, bear_w, "%20%22", sec_e, "%22\n", sec_b),
            _join(api_1, bear_w, "%20%22", RED, "%22"),
            [sec_e, sec_b],
        ),
        (
            _join(api_1, bear_w, "%20%22", RED, "%22 ok\n", sec_b),
            _join(api_1, bear_w, "%20%22", RED, "%22"),
            [sec_b],
        ),
    )
    for raw, expected, banned in cases:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=True)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=True)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=True)
        assert p1 == expected, f"Round 18 I1 mismatch for {raw!r}: {p1!r} != {expected!r}"
        assert p2 == p1 and p3 == p2, f"Round 18 I1 non-idempotent for {raw!r}: {p1!r} -> {p2!r}"
        for tok in banned:
            assert tok not in p1, f"Round 18 I1 leak {tok!r} in {p1!r} (from {raw!r})"

    benign = (
        (
            _join(api_1, bear_w, "%20%22", sec_e, "%22\nHost: example.com"),
            _join(api_1, bear_w, "%20%22", RED, "%22 Host: example.com"),
        ),
        (
            _join(api_1, bear_w, "%20%22", tred, "%22\nHost: example.com"),
            _join(api_1, bear_w, "%20%22", RED, "%22 Host: example.com"),
        ),
        (
            _join(bear_w, "%20'", tred, "'\nok"),
            _join(bear_w, "%20'", RED, "' ok"),
        ),
    )
    for raw, expected in benign:
        p1 = CT.sanitize_diagnostic(raw, max_bytes=1_000_000, single_line=True)
        p2 = CT.sanitize_diagnostic(p1, max_bytes=1_000_000, single_line=True)
        p3 = CT.sanitize_diagnostic(p2, max_bytes=1_000_000, single_line=True)
        assert p1 == expected and p2 == p1 and p3 == p2, (
            f"Round 18 benign mismatch for {raw!r}: {p1!r} -> {p2!r} (expected {expected!r})"
        )

    for build in (
        lambda sz: _join(api_1, bear_w, "%20%22", tred, "%22\n") + "&b=" * max(1, sz // 3) + "ok",
        lambda sz: _join(api_1, bear_w, "%20%22", RED, "%22\n&page=2 ") * max(1, sz // 36),
    ):
        s4 = build(4_096)
        s32 = build(32_768)
        t4_vals = []
        t32_vals = []
        for _ in range(3):
            t0 = time.process_time()
            CT.sanitize_diagnostic(s4, max_bytes=1_000_000, single_line=True)
            t4_vals.append(time.process_time() - t0)
            t0 = time.process_time()
            CT.sanitize_diagnostic(s32, max_bytes=1_000_000, single_line=True)
            t32_vals.append(time.process_time() - t0)
        t4 = statistics.median(t4_vals)
        t32 = statistics.median(t32_vals)
        assert t32 < max(t4 * 16.0, 0.05), f"Round 18 superlinear: 4k={t4:.4f}s 32k={t32:.4f}s"
