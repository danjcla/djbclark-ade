"""Unit tests for bin/ade_clip.py, bin/ade-clip-send, bin/ade-clip-recv, and the unchosen Mac LaunchAgent."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_clip  # noqa: E402


class FakeCoordBroker:
    """In-memory fake CoordDaemon Unix socket server implementing ADE_COORD_V1 commands for unit tests."""

    def __init__(self, sock_path: Path, *, generation: str = "gen1", supports_receipt_status: bool = True):
        self.sock_path = sock_path
        self.generation = generation
        self.supports_receipt_status = supports_receipt_status
        self.roles: dict[str, dict[str, Any]] = {}
        self.reports: dict[tuple[str, str], dict[str, Any]] = {}
        self.receipts: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.commands: list[tuple[str, dict[str, Any]]] = []
        self._rev = 1
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        self._srv.listen(16)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def add_role(self, role_id: str, *, host: str, server: str = "srv1", agent: str = "a1", state: str = "active", generation: str | None = None) -> None:
        with self._lock:
            rev = self._next_rev()
            self.roles[role_id] = {
                "record": {
                    "role_id": role_id,
                    "generation": generation or self.generation,
                    "owner": {"host": host, "server": server, "agent": agent},
                    "ownership_epoch": 1,
                    "state": state,
                    "controller": False,
                    "wake": False,
                },
                "revision": rev,
            }

    def set_receipt(self, role_id: str, msg_id: str, stage: str, disposition: str) -> None:
        with self._lock:
            rev = self._next_rev()
            self.receipts[(role_id, msg_id, stage)] = {
                "record": {
                    "role_id": role_id,
                    "message_id": msg_id,
                    "stage": stage,
                    "disposition": disposition,
                    "generation": self.generation,
                },
                "revision": rev,
            }

    def _next_rev(self) -> int:
        r = self._rev
        self._rev += 1
        return r

    def _handle(self, command: str, inp: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.commands.append((command, inp))
            if inp.get("generation") != self.generation:
                return {"ok": False, "error": {"code": "GENERATION"}}
            if command == "role get":
                return {"ok": True, "result": self.roles.get(inp.get("role_id"))}
            if command == "receipt status":
                if not self.supports_receipt_status:
                    return {"ok": False, "error": {"code": "INVALID"}}
                stage = inp.get("stage") or "processed"
                key = (inp.get("role_id"), inp.get("message_id"), stage)
                return {"ok": True, "result": self.receipts.get(key)}
            if command == "report publish":
                rep = inp["report"]
                key = (rep["role_id"], rep["message_id"])
                rev = self._next_rev()
                self.reports[key] = {"record": {"report": rep, "digest": "d"}, "revision": rev}
                return {"ok": True, "result": self.reports[key]}
            if command == "inbox pull":
                role_id = inp["snapshot"]["record"]["role_id"]
                limit = inp.get("limit") or 100
                msgs = []
                for (r, mid), item in sorted(self.reports.items(), key=lambda kv: kv[1]["revision"]):
                    if r != role_id:
                        continue
                    if (r, mid, "processed") in self.receipts:
                        continue
                    msgs.append(item)
                    if len(msgs) >= limit:
                        break
                return {"ok": True, "result": {"role_id": role_id, "count": len(msgs), "messages": msgs, "quarantined": []}}
            if command == "inbox ack":
                role_id = inp["snapshot"]["record"]["role_id"]
                msg_id = inp["message_id"]
                disp = inp.get("disposition") or "processed"
                rev = self._next_rev()
                self.receipts[(role_id, msg_id, "processed")] = {
                    "record": {
                        "role_id": role_id,
                        "message_id": msg_id,
                        "stage": "processed",
                        "disposition": disp,
                        "generation": self.generation,
                    },
                    "revision": rev,
                }
                return {"ok": True, "result": {"status": "processed", "role_id": role_id, "message_id": msg_id, "disposition": disp, "revision": rev}}
            return {"ok": False, "error": {"code": "INVALID"}}

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(5.0)
                buf = bytearray()
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                if not buf:
                    continue
                req = json.loads(bytes(buf).split(b"\n", 1)[0].decode("utf-8"))
                resp = self._handle(req["command"], req.get("input") or {})
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except (OSError, json.JSONDecodeError, KeyError, UnicodeDecodeError):
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=3.0)


def _write_coord_env(root: Path, *, host: str = "vps-hub", server: str = "srv-linux", assignments: dict[str, Any] | None = None, roles: dict[str, Any] | None = None) -> tuple[Path, Path, Path]:
    state = root / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    manifest = root / "generation.json"
    manifest.write_text(json.dumps({"generation": "gen1", "reconciled": True}), encoding="utf-8")
    cfg_path = root / "coord.json"
    cfg_path.write_text(
        json.dumps({
            "generation": "gen1",
            "generation_manifest": str(manifest),
            "state_dir": str(state),
            "identity": {"host": host, "server": server},
            "roles": roles or {},
            "claims": {},
            "aliases": {},
            "assignments": assignments if assignments is not None else {
                "clip_vps_hub": {"id": "clip_vps_hub_to_mac_clip", "recipient_role": "mac_clip"}
            },
        }),
        encoding="utf-8",
    )
    marker = root / "enrollment.json"
    marker.write_text(json.dumps({"config": str(cfg_path)}), encoding="utf-8")
    os.chmod(marker, 0o600)
    return state, cfg_path, marker


def _make_fake_clip(path: Path, out_bytes: Path, out_meta: Path, *, rc: int = 0) -> Path:
    path.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
data = sys.stdin.buffer.read()
Path({str(out_bytes)!r}).write_bytes(data)
Path({str(out_meta)!r}).write_text(json.dumps({{"argv": sys.argv[1:], "lc_ctype": os.environ.get("LC_CTYPE")}}), encoding="utf-8")
sys.stderr.write("clip: sensitive-echo-must-never-leak " + data.decode("utf-8", "replace") + "\\n")
sys.exit({rc})
""",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class AdeClipSenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()

    def _run_send_cli(self, stdin_bytes: bytes, *, env_extra: dict[str, str], args: list[str] | None = None) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if not k.startswith("ADE_COORD_") and not k.startswith("ADE_CLIP_")}
        env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(ROOT / "bin" / "ade-clip-send"), *(args or [])],
            input=stdin_bytes,
            capture_output=True,
            env=env,
            timeout=15,
            check=False,
        )

    def test_no_route_when_unenrolled_or_sock_absent_or_role_absent(self) -> None:
        # 1. Unenrolled host -> exit 3
        missing_marker = self.root / "no-enrollment.json"
        r1 = self._run_send_cli(b"hello", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(missing_marker)})
        self.assertEqual(r1.returncode, 3)
        self.assertIn("no route:", r1.stderr.decode("utf-8"))

        # 2. Enrolled, but coord.sock absent -> exit 3
        state, _cfg, marker = _write_coord_env(self.root)
        r2 = self._run_send_cli(b"hello", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(r2.returncode, 3)
        self.assertIn("coord.sock absent", r2.stderr.decode("utf-8"))

        # 3. coord.sock running, but mac_clip role absent -> exit 3
        broker = FakeCoordBroker(state / "coord.sock")
        self.addCleanup(broker.close)
        r3 = self._run_send_cli(b"hello", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(r3.returncode, 3)
        self.assertIn("absent", r3.stderr.decode("utf-8"))

        # 4. mac_clip role draining (not active) -> exit 3
        broker.add_role("mac_clip", host="bigmac", server="srv-mac", state="draining")
        r4 = self._run_send_cli(b"hello", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(r4.returncode, 3)
        self.assertIn("not active", r4.stderr.decode("utf-8"))

    def test_pre_upgrade_daemon_without_receipt_status_exits_3_without_publishing(self) -> None:
        state, _cfg, marker = _write_coord_env(self.root)
        broker = FakeCoordBroker(state / "coord.sock", supports_receipt_status=False)
        self.addCleanup(broker.close)
        broker.add_role("mac_clip", host="bigmac", server="srv-mac")

        res = self._run_send_cli(b"hello", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(res.returncode, 3)
        self.assertIn("receipt status", res.stderr.decode("utf-8"))
        self.assertEqual(len(broker.reports), 0)

    def test_validation_caps_nul_utf8_and_symlink_socket(self) -> None:
        state, _cfg, marker = _write_coord_env(self.root)

        # Exceeds 256 KiB cap -> exit 1
        r_big = self._run_send_cli(b"a" * (ade_clip.MAX_CLIP_BYTES + 1), env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(r_big.returncode, 1)
        self.assertIn("cap", r_big.stderr.decode("utf-8"))

        # NUL byte refused, never stripped -> exit 1
        r_nul = self._run_send_cli(b"hello\x00world", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(r_nul.returncode, 1)
        self.assertIn("NUL", r_nul.stderr.decode("utf-8"))
        self.assertNotIn("hello", r_nul.stderr.decode("utf-8"))

        # Invalid UTF-8 refused -> exit 1
        r_utf8 = self._run_send_cli(b"\xff\xfe\xfd", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(r_utf8.returncode, 1)
        self.assertIn("UTF-8", r_utf8.stderr.decode("utf-8"))

        # Symlink coord.sock fails closed -> exit 1 (NOT exit 3!)
        decoy = self.root / "decoy"
        decoy.write_text("x", encoding="utf-8")
        (state / "coord.sock").symlink_to(decoy)
        r_sym = self._run_send_cli(b"hello", env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)})
        self.assertEqual(r_sym.returncode, 1)
        self.assertIn("untrusted", r_sym.stderr.decode("utf-8"))

    def test_send_delivered_never_logs_clipboard_text(self) -> None:
        state, _cfg, marker = _write_coord_env(self.root)
        broker = FakeCoordBroker(state / "coord.sock")
        self.addCleanup(broker.close)
        broker.add_role("mac_clip", host="bigmac", server="srv-mac")

        secret_phrase = "SUPER_UNIQUE_CLIPBOARD_MARKER_99182 — em-dash\nline two"
        raw = secret_phrase.encode("utf-8")
        sha_prefix = hashlib.sha256(raw).hexdigest()[:12]

        # Background thread acks the published report as processed once it lands.
        def auto_ack() -> None:
            for _ in range(100):
                if broker.reports:
                    (role, msg_id) = next(iter(broker.reports))
                    broker.set_receipt(role, msg_id, "processed", "processed")
                    return
                threading.Event().wait(0.02)

        t = threading.Thread(target=auto_ack, daemon=True)
        t.start()
        res = self._run_send_cli(
            raw,
            env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)},
            args=["--timeout", "3", "--poll-interval", "0.05", "--json"],
        )
        t.join(timeout=3)
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))
        stdout_text = res.stdout.decode("utf-8")
        stderr_text = res.stderr.decode("utf-8")
        self.assertNotIn("SUPER_UNIQUE_CLIPBOARD_MARKER_99182", stdout_text)
        self.assertNotIn("SUPER_UNIQUE_CLIPBOARD_MARKER_99182", stderr_text)
        self.assertIn(f"{len(raw)} bytes", stderr_text)
        self.assertIn(sha_prefix, stderr_text)
        data = json.loads(stdout_text)
        self.assertTrue(data["ok"])
        self.assertEqual(data["bytes"], len(raw))
        self.assertEqual(data["sha256_prefix"], sha_prefix)

    def test_send_rejected_and_timeout_exit_1(self) -> None:
        state, _cfg, marker = _write_coord_env(self.root)
        broker = FakeCoordBroker(state / "coord.sock")
        self.addCleanup(broker.close)
        broker.add_role("mac_clip", host="bigmac", server="srv-mac")

        # Timeout when nobody acks -> exit 1
        r_to = self._run_send_cli(
            b"timeout text",
            env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)},
            args=["--timeout", "0.2", "--poll-interval", "0.05"],
        )
        self.assertEqual(r_to.returncode, 1)
        self.assertIn("timed out", r_to.stderr.decode("utf-8"))
        self.assertNotIn("timeout text", r_to.stderr.decode("utf-8"))

        # Receiver rejects -> immediate exit 1
        broker.reports.clear()

        def auto_reject() -> None:
            for _ in range(100):
                if broker.reports:
                    (role, msg_id) = next(iter(broker.reports))
                    broker.set_receipt(role, msg_id, "processed", "rejected")
                    return
                threading.Event().wait(0.02)

        t = threading.Thread(target=auto_reject, daemon=True)
        t.start()
        r_rej = self._run_send_cli(
            b"rejected text",
            env_extra={"ADE_COORD_ENROLLMENT_MARKER": str(marker)},
            args=["--timeout", "3", "--poll-interval", "0.05"],
        )
        t.join(timeout=3)
        self.assertEqual(r_rej.returncode, 1)
        self.assertIn("rejected", r_rej.stderr.decode("utf-8"))
        self.assertNotIn("rejected text", r_rej.stderr.decode("utf-8"))


class AdeClipReceiverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()

    def _make_report(self, text: str, *, msg_id: str = "clip-1", sender: str = "clip_vps_hub", sender_host: str = "vps-hub", role_id: str = "mac_clip", kind: str = "clip.v1", bad_sha: bool = False) -> dict[str, Any]:
        raw = text.encode("utf-8")
        digest = ("0" * 64) if bad_sha else hashlib.sha256(raw).hexdigest()
        return {
            "role_id": role_id,
            "message_id": msg_id,
            "producer_assignment": {"id": "clip_vps_hub_to_mac_clip", "recipient_role": role_id, "message_id": msg_id},
            "payload": {
                "kind": kind,
                "sender": sender,
                "sender_host": sender_host,
                "text": text,
                "byte_len": len(raw),
                "sha256": digest,
            },
        }

    def test_recv_applies_valid_message_keeps_clip_verification_and_never_logs_text(self) -> None:
        state, _cfg, marker = _write_coord_env(self.root, host="bigmac", server="srv-mac")
        broker = FakeCoordBroker(state / "coord.sock")
        self.addCleanup(broker.close)
        broker.add_role("mac_clip", host="bigmac", server="srv-mac")
        broker.add_role("clip_vps_hub", host="vps-hub", server="srv-linux")

        payload_text = "PRIVATE_TEXT_7731 \u2014 unicode check\nsecond line"
        rep = self._make_report(payload_text, msg_id="clip-ok1")
        broker.reports[("mac_clip", "clip-ok1")] = {"record": {"report": rep, "digest": "d"}, "revision": 10}

        out_bytes = self.root / "clip_in.bin"
        out_meta = self.root / "clip_meta.json"
        fake_clip = _make_fake_clip(self.root / "fake-clip", out_bytes, out_meta, rc=0)

        env = {k: v for k, v in os.environ.items() if not k.startswith("ADE_COORD_") and not k.startswith("ADE_CLIP_")}
        env["ADE_COORD_ENROLLMENT_MARKER"] = str(marker)
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin" / "ade-clip-recv"),
                "--once",
                "--allow-non-darwin",
                "--clip-bin",
                str(fake_clip),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(out_bytes.read_bytes(), payload_text.encode("utf-8"))
        meta = json.loads(out_meta.read_text(encoding="utf-8"))
        # Must NOT pass --quiet so `clip` runs AppKit mojibake verification, and must force LC_CTYPE=UTF-8.
        # (Python 3 on Linux PEP 538 coerces bare `UTF-8` to `C.UTF-8` in the fake-clip child.)
        self.assertEqual(meta["argv"], [])
        self.assertEqual(ade_clip._safe_clip_env()["LC_CTYPE"], "UTF-8")
        self.assertIn(meta["lc_ctype"], ("UTF-8", "C.UTF-8"))
        # Clipboard text and fake clip stderr must NEVER leak into receiver logs or JSON.
        self.assertNotIn("PRIVATE_TEXT_7731", proc.stdout)
        self.assertNotIn("PRIVATE_TEXT_7731", proc.stderr)
        self.assertNotIn("sensitive-echo-must-never-leak", proc.stderr)
        # Durable processed receipt committed.
        receipt = broker.receipts.get(("mac_clip", "clip-ok1", "processed"))
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["record"]["disposition"], "processed")

    def test_recv_rejects_unauthenticated_tampered_and_nul_messages_without_running_clip(self) -> None:
        state, _cfg, marker = _write_coord_env(self.root, host="bigmac", server="srv-mac")
        broker = FakeCoordBroker(state / "coord.sock")
        self.addCleanup(broker.close)
        broker.add_role("mac_clip", host="bigmac", server="srv-mac")
        broker.add_role("clip_vps_hub", host="vps-hub", server="srv-linux")
        broker.add_role("clip_retired", host="old-box", server="srv-old", state="retired")

        cases = [
            self._make_report("x", msg_id="clip-unenrolled", sender="rogue_role", sender_host="vps-hub"),
            self._make_report("x", msg_id="clip-retired", sender="clip_retired", sender_host="old-box"),
            self._make_report("x", msg_id="clip-wronghost", sender="clip_vps_hub", sender_host="spoof-host"),
            self._make_report("x", msg_id="clip-badsha", sender="clip_vps_hub", sender_host="vps-hub", bad_sha=True),
            self._make_report("bad\x00nul", msg_id="clip-nul", sender="clip_vps_hub", sender_host="vps-hub"),
            self._make_report("x", msg_id="clip-badkind", sender="clip_vps_hub", sender_host="vps-hub", kind="other.v1"),
            self._make_report("x", msg_id="clip-self", sender="mac_clip", sender_host="bigmac"),
        ]
        for idx, rep in enumerate(cases, start=1):
            broker.reports[("mac_clip", rep["message_id"])] = {"record": {"report": rep, "digest": "d"}, "revision": idx}

        out_bytes = self.root / "clip_in.bin"
        out_meta = self.root / "clip_meta.json"
        fake_clip = _make_fake_clip(self.root / "fake-clip", out_bytes, out_meta, rc=0)

        env = {k: v for k, v in os.environ.items() if not k.startswith("ADE_COORD_") and not k.startswith("ADE_CLIP_")}
        env["ADE_COORD_ENROLLMENT_MARKER"] = str(marker)
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin" / "ade-clip-recv"),
                "--once",
                "--allow-non-darwin",
                "--clip-bin",
                str(fake_clip),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(out_bytes.exists(), "clip must never run for rejected messages")
        summary = json.loads(proc.stdout)
        self.assertEqual(len(summary["applied"]), 0)
        self.assertEqual(len(summary["rejected"]), len(cases))
        for rep in cases:
            rec = broker.receipts.get(("mac_clip", rep["message_id"], "processed"))
            self.assertIsNotNone(rec)
            self.assertEqual(rec["record"]["disposition"], "rejected")

    def test_recv_does_not_ack_processed_when_clip_fails(self) -> None:
        state, _cfg, marker = _write_coord_env(self.root, host="bigmac", server="srv-mac")
        broker = FakeCoordBroker(state / "coord.sock")
        self.addCleanup(broker.close)
        broker.add_role("mac_clip", host="bigmac", server="srv-mac")
        broker.add_role("clip_vps_hub", host="vps-hub", server="srv-linux")

        rep = self._make_report("hello", msg_id="clip-fail1")
        broker.reports[("mac_clip", "clip-fail1")] = {"record": {"report": rep, "digest": "d"}, "revision": 1}

        fake_clip = _make_fake_clip(self.root / "fake-clip-fail", self.root / "b", self.root / "m", rc=1)
        env = {k: v for k, v in os.environ.items() if not k.startswith("ADE_COORD_") and not k.startswith("ADE_CLIP_")}
        env["ADE_COORD_ENROLLMENT_MARKER"] = str(marker)
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin" / "ade-clip-recv"),
                "--once",
                "--allow-non-darwin",
                "--clip-bin",
                str(fake_clip),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn(("mac_clip", "clip-fail1", "processed"), broker.receipts)

    def test_recv_with_fake_ade_coord_cli(self) -> None:
        payload_text = "via-ade-coord-cli \u2014 ok"
        rep = self._make_report(payload_text, msg_id="clip-cli1")
        ack_log = self.root / "acks.jsonl"
        fake_coord = self.root / "fake-ade-coord"
        fake_coord.write_text(
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
cmd = " ".join(sys.argv[1:])
req = json.load(sys.stdin)
if cmd == "inbox pull":
    print(json.dumps({{"ok": True, "result": {{"role_id": req["role_id"], "count": 1, "messages": [{{"record": {{"report": {rep!r}}}, "revision": 5}}], "quarantined": [], "authority": {{"generation": "gen1"}}}}}}))
elif cmd == "role get":
    print(json.dumps({{"ok": True, "result": {{"record": {{"role_id": req["role_id"], "generation": "gen1", "state": "active", "owner": {{"host": "vps-hub", "server": "srv-linux", "agent": "a1"}}}}, "revision": 2}}}}))
elif cmd == "inbox ack":
    with Path({str(ack_log)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(req) + "\\n")
    print(json.dumps({{"ok": True, "result": {{"status": "processed", "disposition": req["disposition"]}}}}))
else:
    print(json.dumps({{"ok": False, "error": {{"code": "INVALID"}}}}))
    sys.exit(1)
""",
            encoding="utf-8",
        )
        fake_coord.chmod(fake_coord.stat().st_mode | stat.S_IXUSR)

        out_bytes = self.root / "clip_cli.bin"
        out_meta = self.root / "clip_cli_meta.json"
        fake_clip = _make_fake_clip(self.root / "fake-clip", out_bytes, out_meta, rc=0)

        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin" / "ade-clip-recv"),
                "--once",
                "--allow-non-darwin",
                "--coord-bin",
                str(fake_coord),
                "--clip-bin",
                str(fake_clip),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(out_bytes.read_bytes(), payload_text.encode("utf-8"))
        acks = [json.loads(line) for line in ack_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(acks, [{"role_id": "mac_clip", "message_id": "clip-cli1", "disposition": "processed"}])

    def test_end_to_end_sender_to_watching_receiver_roundtrip(self) -> None:
        # Shared fake broker socket with distinct sender (vps-hub) and receiver (bigmac) coord configs.
        broker_dir = self.root / "broker"
        broker_dir.mkdir(mode=0o700)
        sock_path = broker_dir / "coord.sock"
        broker = FakeCoordBroker(sock_path)
        self.addCleanup(broker.close)
        broker.add_role("mac_clip", host="bigmac", server="srv-mac")
        broker.add_role("clip_vps_hub", host="vps-hub", server="srv-linux")

        linux_dir = self.root / "linux"
        linux_dir.mkdir()
        _, _, linux_marker = _write_coord_env(linux_dir, host="vps-hub", server="srv-linux")
        mac_dir = self.root / "mac"
        mac_dir.mkdir()
        _, _, mac_marker = _write_coord_env(mac_dir, host="bigmac", server="srv-mac")

        out_bytes = self.root / "mac_pasteboard.bin"
        out_meta = self.root / "mac_pasteboard.meta.json"
        fake_clip = _make_fake_clip(self.root / "fake-clip", out_bytes, out_meta, rc=0)

        recv_env = {k: v for k, v in os.environ.items() if not k.startswith("ADE_COORD_") and not k.startswith("ADE_CLIP_")}
        recv_env["ADE_COORD_ENROLLMENT_MARKER"] = str(mac_marker)
        recv_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "bin" / "ade-clip-recv"),
                "--watch",
                "--interval",
                "0.05",
                "--duration",
                "2.0",
                "--allow-non-darwin",
                "--sock",
                str(sock_path),
                "--clip-bin",
                str(fake_clip),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=recv_env,
        )
        try:
            send_env = {k: v for k, v in os.environ.items() if not k.startswith("ADE_COORD_") and not k.startswith("ADE_CLIP_")}
            send_env["ADE_COORD_ENROLLMENT_MARKER"] = str(linux_marker)
            payload = "roundtrip UTF-8 \u2014 check \u2713\nline 2".encode("utf-8")
            send_res = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "bin" / "ade-clip-send"),
                    "--sock",
                    str(sock_path),
                    "--timeout",
                    "3.0",
                    "--poll-interval",
                    "0.05",
                ],
                input=payload,
                capture_output=True,
                env=send_env,
                timeout=10,
                check=False,
            )
            self.assertEqual(send_res.returncode, 0, send_res.stderr.decode("utf-8", "replace"))
            self.assertEqual(out_bytes.read_bytes(), payload)
        finally:
            recv_proc.terminate()
            recv_proc.wait(timeout=5)
            if recv_proc.stdout:
                recv_proc.stdout.close()
            if recv_proc.stderr:
                recv_proc.stderr.close()

    @unittest.skipIf(sys.platform == "darwin", "Linux-only macOS guard check")
    def test_recv_refuses_non_darwin_without_override(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "bin" / "ade-clip-recv"), "--once"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertIn("macOS only", proc.stderr)


class AdeClipSchedInventoryTests(unittest.TestCase):
    def test_plist_renders_via_ade_sched_and_inventory_is_unchosen(self) -> None:
        plist = ROOT / "config" / "launchd" / "com.djbclark.ade-clip-recv.plist"
        self.assertTrue(plist.is_file())
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin" / "ade-sched"),
                "--backend",
                "launchd",
                "--ade",
                str(ROOT),
                "--set",
                "__STATE__=/tmp/test-clip-recv",
                "render",
                str(plist),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("com.djbclark.ade-clip-recv", proc.stdout)
        self.assertIn("ade-clip-recv", proc.stdout)
        self.assertIn("ade-job-run", proc.stdout)

        for cfg_rel in ("config/ade.toml", "tests/fixtures/config/legacy/config/install.toml"):
            data = tomllib.loads((ROOT / cfg_rel).read_text(encoding="utf-8"))
            jobs = {j["name"]: j for j in data["install"]["jobs"]}
            self.assertIn("ade-clip-recv", jobs, cfg_rel)
            row = jobs["ade-clip-recv"]
            self.assertEqual(row["class"], "optional")
            self.assertIs(row["chosen"], False)
            self.assertEqual(row["platforms"], ["mac"])
            self.assertEqual(row["label"], "com.djbclark.ade-clip-recv")
            self.assertEqual(row["plist"], "config/launchd/com.djbclark.ade-clip-recv.plist")

        # Verify unified config/ade.toml still matches the frozen legacy fixture export.
        import shutil
        import ade_config_export as acx  # noqa: PLC0415
        import model_tiers as mt  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            (troot / "config").mkdir(parents=True)
            for name in (
                "routing.toml",
                "gates.toml",
                "model-tiers.toml",
                "install.toml",
                "context-budget.toml",
                "ade.schema.json",
                "install.schema.json",
            ):
                shutil.copy2(ROOT / "tests" / "fixtures" / "config" / "legacy" / "config" / name, troot / "config" / name)
            generated = acx.generate_unified(troot)
            production = (ROOT / "config" / "ade.toml").read_text(encoding="utf-8")
            p_path = troot / "prod.toml"
            g_path = troot / "gen.toml"
            p_path.write_text(production, encoding="utf-8")
            g_path.write_text(generated, encoding="utf-8")
            self.assertEqual(
                mt.rewrite_unified(p_path, tomllib.loads(production)["model_tiers"]),
                mt.rewrite_unified(g_path, tomllib.loads(generated)["model_tiers"]),
            )


if __name__ == "__main__":
    unittest.main()
