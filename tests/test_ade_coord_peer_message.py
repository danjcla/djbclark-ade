"""Tests for durable ADE coordination peer-to-lead messages and ade-send-registered migration."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
sys.path.insert(0, str(BIN))

import ade_coord as coord  # noqa: E402

SENDER = "11111111-1111-4111-8111-111111111111"
OLD_LEAD = "22222222-2222-4222-8222-222222222222"
NEW_LEAD = "33333333-3333-4333-8333-333333333333"
OTHER_AGENT = "44444444-4444-4444-8444-444444444444"
UNENROLLED_PEER = "55555555-5555-4555-8555-555555555555"


def _extract_complete_nats_url(buf: str, *, eof: bool = False) -> tuple[str | None, str]:
    """Parse complete newline-terminated nats-server readiness lines without matching partial ports."""
    pattern = re.compile(r"Listening for client connections on (127\.0\.0\.1:\d+)(?:\s|$)")
    while "\n" in buf:
        line, buf = buf.split("\n", 1)
        m = pattern.search(line.rstrip("\r"))
        if m:
            return "nats://" + m.group(1), buf
    if eof and buf:
        m = pattern.search(buf.rstrip("\r"))
        if m:
            return "nats://" + m.group(1), ""
    return None, buf


def _make_cfg(
    root: Path,
    *,
    roles=None,
    aliases=None,
    assignments=None,
    identity=None,
):
    manifest = root / "gen.json"
    manifest.write_text(json.dumps({"generation": "g1", "reconciled": True}))
    state = root / "state"
    state.mkdir(parents=True, exist_ok=True)
    state.chmod(0o700)
    marker = root / "enrollment.json"
    cfg_file = root / "config.json"
    cfg_data = {
        "generation": "g1",
        "generation_manifest": str(manifest),
        "state_dir": str(state),
        "identity": identity or {"host": "h1", "server": "srv_local"},
        "roles": roles if roles is not None else {"lead_proj": {"controller": True, "wake": False}},
        "claims": {},
        "aliases": aliases if aliases is not None else {OLD_LEAD: "lead_proj", NEW_LEAD: "lead_proj"},
        "assignments": assignments if assignments is not None else {},
        "broker_url": "nats://127.0.0.1:4222",
    }
    cfg_file.write_text(json.dumps(cfg_data))
    marker.write_text(json.dumps({"config": str(cfg_file)}))
    return cfg_file, marker, state


class FakePeerBroker:
    """In-memory disposable broker stub enforcing role ownership, handoff, dedup, and availability."""

    def __init__(self, *, roles=None):
        self.available = True
        self.seq = 0
        self.roles = roles or {
            "lead_proj": {
                "record": {
                    "role_id": "lead_proj",
                    "generation": "g1",
                    "ownership_epoch": 1,
                    "state": "active",
                    "owner": {"host": "h1", "server": "srv_local", "agent": OLD_LEAD},
                    "bindings": [],
                },
                "revision": 1,
            }
        }
        self.messages = {}  # (role_id, msg_id) -> {"revision": int, "record": {"generation": ..., "message": ..., "digest": ...}}
        self.receipts = {}  # (role_id, msg_id, stage) -> {"revision": int, "record": ...}

    def handoff(self, role_id: str, next_owner: dict):
        cur = self.roles[role_id]
        self.seq += 1
        rec = {
            **cur["record"],
            "owner": next_owner,
            "ownership_epoch": cur["record"]["ownership_epoch"] + 1,
            "state": "active",
        }
        self.roles[role_id] = {"record": rec, "revision": self.seq + 10}
        return self.roles[role_id]

    def call(self, command: str, request: dict, *, cfg=None, **_kw):
        if not self.available:
            raise coord.CoordinationError("UNKNOWN_COORDINATION_OUTCOME")
        if command == "role get":
            role = self.roles.get(request["role_id"])
            return role
        if command == "peer-message send":
            msg = request["message"]
            role_id, msg_id = msg["role_id"], msg["message_id"]
            role = self.roles.get(role_id)
            if not role:
                raise coord.CoordinationError("ROLE_NOT_ENROLLED")
            if role["record"]["state"] == "retired":
                raise coord.CoordinationError("STALE")
            canon = json.dumps(msg, sort_keys=True, separators=(",", ":"))
            import hashlib

            dig = hashlib.sha256(canon.encode()).hexdigest()
            existing = self.messages.get((role_id, msg_id))
            if existing:
                if existing["record"]["digest"] != dig:
                    raise coord.CoordinationError("IMMUTABLE")
                handled = (role_id, msg_id, "handled") in self.receipts
                return {
                    "status": "broker-accepted",
                    "accepted": True,
                    "handled": handled,
                    "duplicate": True,
                    "role_id": role_id,
                    "message_id": msg_id,
                    "revision": existing["revision"],
                    "digest": dig,
                }
            self.seq += 1
            self.messages[(role_id, msg_id)] = {
                "revision": self.seq,
                "record": {"generation": "g1", "message": msg, "digest": dig},
            }
            return {
                "status": "broker-accepted",
                "accepted": True,
                "handled": False,
                "duplicate": False,
                "role_id": role_id,
                "message_id": msg_id,
                "revision": self.seq,
                "digest": dig,
            }
        if command == "peer-message status":
            role_id, msg_id = request["role_id"], request["message_id"]
            found = self.messages.get((role_id, msg_id))
            if not found:
                return {
                    "status": "not-found",
                    "accepted": False,
                    "recorded": False,
                    "handled": False,
                    "role_id": role_id,
                    "message_id": msg_id,
                    "revision": None,
                    "digest": None,
                    "disposition": None,
                    "receipt": None,
                }
            handled = self.receipts.get((role_id, msg_id, "handled"))
            recorded = self.receipts.get((role_id, msg_id, "ADE-inbox-recorded"))
            return {
                "status": "handled" if handled else "accepted",
                "accepted": True,
                "recorded": bool(handled or recorded),
                "handled": bool(handled),
                "role_id": role_id,
                "message_id": msg_id,
                "revision": found["revision"],
                "digest": found["record"]["digest"],
                "disposition": handled["record"]["disposition"] if handled else None,
                "receipt": handled["record"] if handled else None,
            }
        if command in ("peer-message pull", "peer-message ack"):
            snap = request["snapshot"]
            auth = request["authority"]
            role_id = snap["record"]["role_id"]
            cur = self.roles.get(role_id)
            if not cur or cur != snap or auth != coord.authority(cur) or cur["record"]["state"] != "active":
                raise coord.CoordinationError("STALE")
            if command == "peer-message pull":
                pending = [
                    v
                    for (r, mid), v in sorted(self.messages.items(), key=lambda kv: kv[1]["revision"])
                    if r == role_id and (r, mid, "handled") not in self.receipts
                ]
                if request.get("limit"):
                    pending = pending[: request["limit"]]
                if not request.get("dry_run"):
                    for item in pending:
                        mid = item["record"]["message"]["message_id"]
                        if (role_id, mid, "ADE-inbox-recorded") not in self.receipts:
                            self.seq += 1
                            self.receipts[(role_id, mid, "ADE-inbox-recorded")] = {
                                "revision": self.seq,
                                "record": {
                                    "role_id": role_id,
                                    "message_id": mid,
                                    "stage": "ADE-inbox-recorded",
                                    "disposition": "recorded",
                                    "owner": cur["record"]["owner"],
                                    "ownership_epoch": cur["record"]["ownership_epoch"],
                                    "generation": "g1",
                                    "role_revision": cur["revision"],
                                },
                            }
                return {"role_id": role_id, "count": len(pending), "messages": pending, "authority": auth}
            # peer-message ack
            msg_id = request["message_id"]
            if (role_id, msg_id) not in self.messages:
                raise coord.CoordinationError("INVALID")
            existing = self.receipts.get((role_id, msg_id, "handled"))
            disp = request.get("disposition", "handled")
            note = request.get("note")
            if existing:
                if existing["record"]["disposition"] == disp and existing["record"].get("note") == note:
                    return {
                        "status": "handled",
                        "accepted": True,
                        "handled": True,
                        "role_id": role_id,
                        "message_id": msg_id,
                        "disposition": disp,
                        "revision": existing["revision"],
                        "receipt": existing["record"],
                    }
                raise coord.CoordinationError("IMMUTABLE")
            self.seq += 1
            rec = {
                "role_id": role_id,
                "message_id": msg_id,
                "stage": "handled",
                "disposition": disp,
                "owner": cur["record"]["owner"],
                "ownership_epoch": cur["record"]["ownership_epoch"],
                "generation": "g1",
                "role_revision": cur["revision"],
            }
            if note is not None:
                rec["note"] = note
            self.receipts[(role_id, msg_id, "handled")] = {"revision": self.seq, "record": rec}
            return {
                "status": "handled",
                "accepted": True,
                "handled": True,
                "role_id": role_id,
                "message_id": msg_id,
                "disposition": disp,
                "revision": self.seq,
                "receipt": rec,
            }
        raise AssertionError(f"unexpected command: {command}")


class PeerMessageAdapterTests(unittest.TestCase):
    def test_send_dedup_handoff_and_unauthorized_owner_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file, marker, _ = _make_cfg(root)
            broker = FakePeerBroker()
            base_env = {
                "ADE_COORD_CONFIG": str(cfg_file),
                "ADE_COORD_ENROLLMENT_MARKER": str(marker),
            }
            with patch.object(coord, "call", side_effect=broker.call):
                # Peer sends with stable dedup ID (destination session liveness never checked).
                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": SENDER}, clear=False):
                    sent = coord.peer_message_send({
                        "role_id": "lead_proj",
                        "message_id": "msg-stable-1",
                        "body": "Please merge PR #999",
                        "subject": "PR #999 ready",
                    })
                    self.assertEqual(sent["status"], "broker-accepted")
                    self.assertTrue(sent["accepted"])
                    self.assertFalse(sent["handled"])
                    self.assertFalse(sent["duplicate"])

                    # Identical retry returns duplicate=True with same revision.
                    dup = coord.peer_message_send({
                        "role_id": "lead_proj",
                        "message_id": "msg-stable-1",
                        "body": "Please merge PR #999",
                        "subject": "PR #999 ready",
                    })
                    self.assertTrue(dup["duplicate"])
                    self.assertEqual(dup["revision"], sent["revision"])

                    # Conflicting payload with same ID fails closed.
                    with self.assertRaisesRegex(coord.CoordinationError, "IMMUTABLE"):
                        coord.peer_message_send({
                            "role_id": "lead_proj",
                            "message_id": "msg-stable-1",
                            "body": "Different body",
                            "subject": "PR #999 ready",
                        })

                    # Sender spoofing fails closed.
                    with self.assertRaisesRegex(coord.CoordinationError, "SENDER_MISMATCH"):
                        coord.peer_message_send({
                            "role_id": "lead_proj",
                            "message_id": "msg-spoof",
                            "body": "Spoof",
                            "sender": {"agent": OTHER_AGENT, "host": "h1", "server": "srv_local"},
                        })
                    with self.assertRaisesRegex(coord.CoordinationError, "SENDER_IDENTITY_MISMATCH"):
                        coord.peer_message_send({
                            "role_id": "lead_proj",
                            "message_id": "msg-spoof-host",
                            "body": "Spoof",
                            "sender": {"agent": SENDER, "host": "evil_host", "server": "srv_local"},
                        })

                # Missing PASEO_AGENT_ID fails closed even when explicit sender.agent is supplied.
                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": ""}, clear=False):
                    with self.assertRaisesRegex(coord.CoordinationError, "SENDER_AGENT_REQUIRED"):
                        coord.peer_message_send({
                            "role_id": "lead_proj",
                            "message_id": "msg-no-env-actor",
                            "body": "Missing PASEO_AGENT_ID",
                            "sender": {"agent": SENDER, "host": "h1", "server": "srv_local"},
                        })

                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": SENDER}, clear=False):

                    # Class 0 refused on NATS peer messages.
                    with self.assertRaisesRegex(coord.CoordinationError, "INVALID"):
                        coord.peer_message_send({
                            "role_id": "lead_proj",
                            "message_id": "msg-class0",
                            "body": "No steer",
                            "delivery_class": 0,
                        })

                # Unauthorized owner (wrong PASEO_AGENT_ID or unset) cannot pull or ack.
                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": OTHER_AGENT}, clear=False):
                    with self.assertRaisesRegex(coord.CoordinationError, "CURRENT_OWNER_REQUIRED"):
                        coord.peer_message_pull({"role_id": "lead_proj"})
                    with self.assertRaisesRegex(coord.CoordinationError, "CURRENT_OWNER_REQUIRED"):
                        coord.peer_message_ack({"role_id": "lead_proj", "message_id": "msg-stable-1"})

                env_no_agent = {k: v for k, v in os.environ.items() if k != "PASEO_AGENT_ID"}
                env_no_agent.update(base_env)
                with patch.dict(os.environ, env_no_agent, clear=True):
                    with self.assertRaisesRegex(coord.CoordinationError, "CURRENT_OWNER_REQUIRED"):
                        coord.peer_message_pull({"role_id": "lead_proj"})

                # Old lead pulls (recorded, still unhandled), then hands off to NEW_LEAD.
                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": OLD_LEAD}, clear=False):
                    pulled = coord.peer_message_pull({})
                    self.assertEqual(pulled["count"], 1)
                    st = coord.peer_message_status({"role_id": "lead_proj", "message_id": "msg-stable-1"})
                    self.assertTrue(st["accepted"])
                    self.assertTrue(st["recorded"])
                    self.assertFalse(st["handled"])

                broker.handoff("lead_proj", {"host": "h1", "server": "srv_local", "agent": NEW_LEAD})

                # Old lead can no longer pull or ack after handoff.
                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": OLD_LEAD}, clear=False):
                    with self.assertRaisesRegex(coord.CoordinationError, "CURRENT_OWNER_REQUIRED"):
                        coord.peer_message_ack({"role_id": "lead_proj", "message_id": "msg-stable-1"})

                # New lead pulls the surviving message and acknowledges it.
                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": NEW_LEAD}, clear=False):
                    pulled2 = coord.peer_message_pull({})
                    self.assertEqual(pulled2["count"], 1)
                    self.assertEqual(pulled2["messages"][0]["record"]["message"]["message_id"], "msg-stable-1")
                    acked = coord.peer_message_ack({"message_id": "msg-stable-1", "disposition": "handled"})
                    self.assertTrue(acked["handled"])
                    self.assertEqual(acked["receipt"]["ownership_epoch"], 2)
                    self.assertEqual(coord.peer_message_pull({})["count"], 0)

                # Status now reports handled=True.
                with patch.dict(os.environ, {**base_env, "PASEO_AGENT_ID": SENDER}, clear=False):
                    st_done = coord.peer_message_status({"role_id": "lead_proj", "message_id": "msg-stable-1"})
                    self.assertEqual(st_done["status"], "handled")
                    self.assertTrue(st_done["accepted"])
                    self.assertTrue(st_done["handled"])

    def test_resolve_peer_role_follows_completed_local_handoff_predecessor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file, marker, _ = _make_cfg(root, aliases={NEW_LEAD: "lead_proj"})
            handoff_dir = root / "self-session"
            handoff_dir.mkdir(mode=0o700)
            paseo_home = root / "paseo"
            paseo_home.mkdir()
            (handoff_dir / f"handoff-{OLD_LEAD}.json").write_text(
                json.dumps({
                    "kind": "handoff",
                    "predecessor": OLD_LEAD,
                    "successor": NEW_LEAD,
                    "home": str(paseo_home.resolve()),
                    "status": "archived",
                    "ack": {"agent_id": NEW_LEAD},
                })
            )
            with patch.dict(
                os.environ,
                {"ADE_COORD_CONFIG": str(cfg_file), "ADE_COORD_ENROLLMENT_MARKER": str(marker)},
            ):
                resolved = coord.resolve_peer_role(OLD_LEAD, state_dir=handoff_dir, home=paseo_home)
                self.assertEqual(resolved, "lead_proj")
                self.assertIsNone(coord.resolve_peer_role(UNENROLLED_PEER, state_dir=handoff_dir, home=paseo_home))


class AdeSendRegisteredMigrationTests(unittest.TestCase):
    def _load_main(self):
        return runpy.run_path(str(BIN / "ade-send-registered"))["main"]

    def test_explicit_role_send_status_ack_and_destination_absent_never_touches_fleet(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file, marker, _ = _make_cfg(root)
            broker = FakePeerBroker()
            main = self._load_main()
            fleet_ctor = Mock(side_effect=AssertionError("Fleet() must not be called for durable role routing"))
            env = {
                "ADE_COORD_CONFIG": str(cfg_file),
                "ADE_COORD_ENROLLMENT_MARKER": str(marker),
                "PASEO_AGENT_ID": SENDER,
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(coord, "call", side_effect=broker.call),
                patch.dict(main.__globals__, {"Fleet": fleet_ctor, "ade_coord": coord}),
            ):
                from io import StringIO
                import contextlib

                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--role", "lead_proj", "--prompt", "Survives absent session", "--msg-id", "m-role-1"])
                self.assertEqual(rc, 5)
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["route"], "ade-coord-peer-message")
                self.assertTrue(payload["accepted"])
                self.assertFalse(payload["handled"])
                self.assertEqual(payload["message_id"], "m-role-1")
                fleet_ctor.assert_not_called()

                # Check-ack before handling exits 1 and distinguishes accepted vs handled.
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--role", "lead_proj", "--check-ack", "m-role-1"])
                self.assertEqual(rc, 1)
                status = json.loads(out.getvalue())
                self.assertTrue(status["accepted"])
                self.assertFalse(status["handled"])

                # Unauthorized sender cannot ack the destination role's message.
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--role", "lead_proj", "--ack", "m-role-1"])
                self.assertEqual(rc, 4)
                self.assertIn("CURRENT_OWNER_REQUIRED", err.getvalue())

            # Current owner acknowledges, then sender check-ack exits 0.
            with (
                patch.dict(os.environ, {**env, "PASEO_AGENT_ID": OLD_LEAD}, clear=False),
                patch.object(coord, "call", side_effect=broker.call),
                patch.dict(main.__globals__, {"Fleet": fleet_ctor, "ade_coord": coord}),
            ):
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--role", "lead_proj", "--ack", "m-role-1", "--note", "Handled cleanly"])
                self.assertEqual(rc, 0)
                ack_out = json.loads(out.getvalue())
                self.assertTrue(ack_out["handled"])

            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(coord, "call", side_effect=broker.call),
                patch.dict(main.__globals__, {"Fleet": fleet_ctor, "ade_coord": coord}),
            ):
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--role", "lead_proj", "--check-ack", "m-role-1"])
                self.assertEqual(rc, 0)
                status_after = json.loads(out.getvalue())
                self.assertTrue(status_after["accepted"])
                self.assertTrue(status_after["handled"])

    def test_uuid_target_migrates_only_when_enrolled_and_preserves_legacy_and_unavailable_broker_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file, marker, _ = _make_cfg(root)
            broker = FakePeerBroker()
            main = self._load_main()
            env = {
                "ADE_COORD_CONFIG": str(cfg_file),
                "ADE_COORD_ENROLLMENT_MARKER": str(marker),
                "PASEO_AGENT_ID": SENDER,
            }
            from io import StringIO
            import contextlib

            # 1. Enrolled UUID target routes durably via role inbox without calling Fleet().
            fleet_fail = Mock(side_effect=AssertionError("Fleet() must not be used for enrolled durable route"))
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(coord, "call", side_effect=broker.call),
                patch.dict(main.__globals__, {"Fleet": fleet_fail, "ade_coord": coord}),
            ):
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main([OLD_LEAD, "--prompt", "Routed via alias", "--msg-id", "m-alias-1"])
                self.assertEqual(rc, 5)
                res = json.loads(out.getvalue())
                self.assertEqual(res["route"], "ade-coord-peer-message")
                self.assertEqual(res["role_id"], "lead_proj")
                self.assertEqual(res["resolved_from_target"], OLD_LEAD)
                fleet_fail.assert_not_called()

                # 2. Unavailable broker fails closed (exit 1, never falls back to legacy Paseo, never echoes body).
                broker.available = False
                secret_prompt = "TOP_SECRET_PROMPT_NEVER_IN_STDERR"
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main([OLD_LEAD, "--prompt", secret_prompt, "--msg-id", "m-offline-1"])
                self.assertEqual(rc, 1)
                self.assertNotIn(secret_prompt, err.getvalue())
                fleet_fail.assert_not_called()

            # 3. Deliberate legacy send (--legacy-paseo) and unenrolled UUID keep legacy Fleet() path.
            broker.available = True
            fake_fleet = Mock()
            fake_fleet.__enter__ = Mock(return_value=fake_fleet)
            fake_fleet.__exit__ = Mock(return_value=None)
            fake_route = Mock(action="pass", target=OLD_LEAD, server_id="srv_remote")
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(coord, "call", side_effect=broker.call),
                patch.dict(
                    main.__globals__,
                    {
                        "Fleet": lambda: fake_fleet,
                        "ade_coord": coord,
                        "guard_registered": Mock(return_value=fake_route),
                        "send_registered": Mock(return_value={"status": "queued", "agent_id": OLD_LEAD, "server_id": "srv_remote", "message_id": "m-leg"}),
                    },
                ),
            ):
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main([OLD_LEAD, "--legacy-paseo", "--prompt", "Deliberate legacy send"])
                self.assertEqual(rc, 5)
                res = json.loads(out.getvalue())
                self.assertEqual(res["status"], "queued")
                self.assertNotIn("route", res)

                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main([UNENROLLED_PEER, "--prompt", "Ordinary unenrolled peer"])
                self.assertEqual(rc, 5)
                self.assertEqual(json.loads(out.getvalue())["status"], "queued")

    def test_generated_id_persisted_before_publish_and_exposed_on_ambiguous_failure(self):
        from io import StringIO
        import contextlib

        main = self._load_main()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file, marker, state_dir = _make_cfg(root)
            broker = FakePeerBroker()
            env = {
                "ADE_COORD_CONFIG": str(cfg_file),
                "ADE_COORD_ENROLLMENT_MARKER": str(marker),
                "PASEO_AGENT_ID": SENDER,
            }
            captured_sent = []

            def ambiguous_after_commit(command, request, **kw):
                if command == "peer-message send":
                    # Simulate broker committing the message, then dropping the IPC reply!
                    res = broker.call(command, request, **kw)
                    captured_sent.append(res)
                    raise coord.CoordinationError("UNKNOWN_COORDINATION_OUTCOME")
                return broker.call(command, request, **kw)

            secret_body = "DO_NOT_LOG_TO_INTENTS_BODY"
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(coord, "call", side_effect=ambiguous_after_commit),
                patch.dict(main.__globals__, {"ade_coord": coord}),
            ):
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--role", "lead_proj", "--prompt", secret_body])
                self.assertEqual(rc, 1)
                self.assertEqual(len(captured_sent), 1)
                committed_id = captured_sent[0]["message_id"]
                self.assertIn("UNKNOWN_COORDINATION_OUTCOME", err.getvalue())
                self.assertIn(f"role_id=lead_proj message_id={committed_id}", err.getvalue())

            # Metadata-only intent journal persisted before publish (0600, no body text).
            intent_path = state_dir / "peer-send-intents.jsonl"
            self.assertTrue(intent_path.is_file())
            self.assertEqual(intent_path.stat().st_mode & 0o777, 0o600)
            intent_text = intent_path.read_text(encoding="utf-8")
            self.assertNotIn(secret_body, intent_text)
            intent_row = json.loads(intent_text.strip().splitlines()[-1])
            self.assertEqual(intent_row["role_id"], "lead_proj")
            self.assertEqual(intent_row["message_id"], committed_id)

            # Caller reconciles status & idempotent retry using the exposed message_id!
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(coord, "call", side_effect=broker.call),
                patch.dict(main.__globals__, {"ade_coord": coord}),
            ):
                out, err = StringIO(), StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--role", "lead_proj", "--msg-id", committed_id, "--prompt", secret_body])
                self.assertEqual(rc, 5)
                res = json.loads(out.getvalue())
                self.assertTrue(res["duplicate"])
                self.assertEqual(res["message_id"], committed_id)
                self.assertEqual(res["revision"], captured_sent[0]["revision"])


def _find_nats_server() -> str | None:
    import glob
    import shutil

    explicit = os.environ.get("NATS_SERVER")
    if explicit and Path(explicit).is_file():
        return explicit
    found = shutil.which("nats-server")
    if found:
        return found
    for cand in sorted(glob.glob("/nix/store/*-nats-server-*/bin/nats-server"), reverse=True):
        if os.access(cand, os.X_OK):
            return cand
    return None


def _node_env_for_ade_coord() -> dict[str, str] | None:
    if (ROOT / "lib/ade-coord/node_modules/@nats-io/jetstream").is_dir():
        return dict(os.environ)
    installed = Path.home() / ".local/share/djbclark-ade/coord/current/lib/ade-coord"
    if (installed / "node_modules/@nats-io/jetstream").is_dir():
        import base64

        hook = (
            'import { registerHooks } from "node:module";'
            'import { pathToFileURL } from "node:url";'
            f'const base = pathToFileURL({json.dumps(str(installed / "index.js"))}).href;'
            'registerHooks({ resolve(spec, ctx, next) {'
            '  if (spec.startsWith("@nats-io/")) return next(spec, { ...ctx, parentURL: base });'
            '  return next(spec, ctx);'
            '} });'
        )
        data_url = "data:text/javascript;base64," + base64.b64encode(hook.encode()).decode()
        env = dict(os.environ)
        prev = env.get("NODE_OPTIONS", "").strip()
        env["NODE_OPTIONS"] = f"{prev} --import {data_url}".strip()
        return env
    return None


class DisposableBrokerJsConformanceTests(unittest.TestCase):
    def test_real_disposable_nats_peer_message_js_suite(self):
        import shutil

        if sys.platform != "linux":
            self.skipTest("disposable nats-server suite runs on Linux")
        if shutil.which("node") is None:
            self.skipTest("node unavailable")
        nats_bin = _find_nats_server()
        if not nats_bin:
            self.skipTest("nats-server binary unavailable")
        env = _node_env_for_ade_coord()
        if env is None:
            self.skipTest("@nats-io runtime dependencies unavailable")
        env["NATS_SERVER"] = nats_bin
        proc = subprocess.run(
            ["node", "--test", str(ROOT / "lib/ade-coord/test/peer-message.test.js")],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"peer-message.test.js failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}",
        )

    def test_readiness_parser_requires_complete_line_before_matching_port(self):
        buf = "[123] [INF] Listening for client connections on 127.0.0.1:42"
        url, buf = _extract_complete_nats_url(buf)
        self.assertIsNone(url)
        buf += "195\n[123] [INF] Server is ready\n"
        url, _ = _extract_complete_nats_url(buf)
        self.assertEqual(url, "nats://127.0.0.1:42195")

    def test_end_to_end_cli_to_coord_daemon_and_disposable_nats_broker(self):
        import select
        import shutil
        import time

        if sys.platform != "linux":
            self.skipTest("disposable nats-server suite runs on Linux")
        if shutil.which("node") is None:
            self.skipTest("node unavailable")
        nats_bin = _find_nats_server()
        if not nats_bin:
            self.skipTest("nats-server binary unavailable")
        node_env = _node_env_for_ade_coord()
        if node_env is None:
            self.skipTest("@nats-io runtime dependencies unavailable")

        with tempfile.TemporaryDirectory(prefix="ade-peer-e2e-") as tmp:
            root = Path(tmp)
            nats_conf = root / "nats.conf"
            nats_conf.write_text(
                f'host: 127.0.0.1\nport: -1\njetstream {{ store_dir: "{root / "store"}", sync_interval: always }}\n',
                encoding="utf-8",
            )
            nats_proc = subprocess.Popen(
                [nats_bin, "-c", str(nats_conf)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            daemon_proc = None
            try:
                nats_url = None
                deadline = time.monotonic() + 10.0
                buf = ""
                log_chunks = []
                assert nats_proc.stderr is not None
                stderr_fd = nats_proc.stderr.fileno()
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    ready, _, _ = select.select([stderr_fd], [], [], remaining)
                    if not ready:
                        break
                    chunk = os.read(stderr_fd, 4096)
                    if not chunk:
                        nats_url, buf = _extract_complete_nats_url(buf, eof=True)
                        break
                    text = chunk.decode("utf-8", errors="replace")
                    log_chunks.append(text)
                    buf += text
                    nats_url, buf = _extract_complete_nats_url(buf)
                    if nats_url is not None:
                        break
                self.assertIsNotNone(nats_url, f"nats-server failed to start: {''.join(log_chunks)}")

                # Provision ADE_COORD_V1 + ADE_ARTIFACTS_V1 on the disposable broker.
                prov_env = {**node_env, "ADE_NATS_URL": nats_url, "ADE_NATS_TOKEN": "disposable-token"}
                state_dir = root / "state"
                state_dir.mkdir(mode=0o700)
                prov = subprocess.run(
                    ["node", str(ROOT / "lib/ade-coord/cli.js"), "broker", "provision", "--state-dir", str(state_dir)],
                    input=json.dumps({"generation": "g1", "confirm": "ADE_COORD_V1"}),
                    text=True,
                    capture_output=True,
                    env=prov_env,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(prov.returncode, 0, prov.stdout + prov.stderr)

                # Fake credential boundary returning disposable token via M/V framing.
                boundary = root / "sudo-secretspec"
                boundary.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "get" ] && [ "$2" = "ADE_NATS_TOKEN" ]; then printf "Vdisposable-token"; exit 0; fi\n'
                    'if [ "$1" = "get" ] && [ "$2" = "ADE_NATS_URL" ]; then printf "V' + nats_url + '"; exit 0; fi\n'
                    "exit 1\n",
                    encoding="utf-8",
                )
                boundary.chmod(0o700)

                manifest = root / "gen.json"
                manifest.write_text(json.dumps({"generation": "g1", "reconciled": True}), encoding="utf-8")
                cfg_file = root / "config.json"
                cfg_file.write_text(
                    json.dumps({
                        "generation": "g1",
                        "generation_manifest": str(manifest),
                        "state_dir": str(state_dir),
                        "identity": {"host": "h1", "server": "srv_local"},
                        "broker_url": nats_url,
                        "credential_boundary": str(boundary),
                        "roles": {},
                        "claims": {},
                        "aliases": {},
                        "assignments": {},
                    }),
                    encoding="utf-8",
                )
                marker = root / "enrollment.json"
                marker.write_text(json.dumps({"config": str(cfg_file)}), encoding="utf-8")

                # Start real CoordDaemon pointing at disposable broker.
                daemon_proc = subprocess.Popen(
                    ["node", str(ROOT / "lib/ade-coord/daemon.js"), "--config", str(cfg_file)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env={**node_env, "ADE_COORD_CONFIG": str(cfg_file), "ADE_COORD_ENROLLMENT_MARKER": str(marker)},
                )
                sock_path = state_dir / "coord.sock"
                wait_until = time.monotonic() + 10.0
                while time.monotonic() < wait_until and not sock_path.exists():
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists(), "CoordDaemon did not open coord.sock")

                def run_coord(cmd_args, payload, *, agent_id):
                    env = {
                        **os.environ,
                        "ADE_COORD_CONFIG": str(cfg_file),
                        "ADE_COORD_ENROLLMENT_MARKER": str(marker),
                        "PASEO_AGENT_ID": agent_id,
                    }
                    return subprocess.run(
                        [sys.executable, str(BIN / "ade-coord"), *cmd_args],
                        input=json.dumps(payload) if payload is not None else "",
                        text=True,
                        capture_output=True,
                        env=env,
                        timeout=30,
                        check=False,
                    )

                def run_send(args, *, agent_id):
                    env = {
                        **os.environ,
                        "ADE_COORD_CONFIG": str(cfg_file),
                        "ADE_COORD_ENROLLMENT_MARKER": str(marker),
                        "PASEO_AGENT_ID": agent_id,
                    }
                    return subprocess.run(
                        [sys.executable, "-I", str(BIN / "ade-send-registered"), *args],
                        text=True,
                        capture_output=True,
                        env=env,
                        timeout=30,
                        check=False,
                    )

                # Wait briefly until daemon reports connected=True via daemon stats.
                connected = False
                for _ in range(40):
                    st = run_coord(["daemon", "stats"], {}, agent_id=OLD_LEAD)
                    if st.returncode == 0 and json.loads(st.stdout).get("result", {}).get("connected") is True:
                        connected = True
                        break
                    time.sleep(0.1)
                self.assertTrue(connected, "CoordDaemon did not connect to disposable nats-server")

                # Enroll lead_e2e owned by OLD_LEAD (no Paseo daemon exists at all!).
                enr = run_coord(["role", "enroll"], {"role_id": "lead_e2e", "owner": OLD_LEAD}, agent_id=OLD_LEAD)
                self.assertEqual(enr.returncode, 0, enr.stdout + enr.stderr)

                # Peer sends via bin/ade-send-registered --role with no live destination Paseo session.
                sent = run_send(
                    ["--role", "lead_e2e", "--prompt", "E2E durable message", "--msg-id", "e2e-msg-1", "--subject", "E2E"],
                    agent_id=SENDER,
                )
                self.assertEqual(sent.returncode, 5, sent.stdout + sent.stderr)
                sent_json = json.loads(sent.stdout)
                self.assertTrue(sent_json["accepted"])
                self.assertFalse(sent_json["handled"])
                self.assertFalse(sent_json["duplicate"])

                # Duplicate retry with same --msg-id returns duplicate=True with same revision.
                dup = run_send(
                    ["--role", "lead_e2e", "--prompt", "E2E durable message", "--msg-id", "e2e-msg-1", "--subject", "E2E"],
                    agent_id=SENDER,
                )
                self.assertEqual(dup.returncode, 5, dup.stdout + dup.stderr)
                dup_json = json.loads(dup.stdout)
                self.assertTrue(dup_json["duplicate"])
                self.assertEqual(dup_json["revision"], sent_json["revision"])

                # Unauthorized agent cannot pull or ack.
                bad_pull = run_coord(["peer-message", "pull"], {"role_id": "lead_e2e"}, agent_id=OTHER_AGENT)
                self.assertEqual(bad_pull.returncode, 1)
                self.assertEqual(json.loads(bad_pull.stdout)["error"]["code"], "CURRENT_OWNER_REQUIRED")

                # Check-ack before handling exits 1 (accepted, not handled).
                chk1 = run_send(["--role", "lead_e2e", "--check-ack", "e2e-msg-1"], agent_id=SENDER)
                self.assertEqual(chk1.returncode, 1, chk1.stdout + chk1.stderr)
                self.assertTrue(json.loads(chk1.stdout)["accepted"])
                self.assertFalse(json.loads(chk1.stdout)["handled"])

                # Current owner pulls via bin/ade-coord peer-message pull (empty stdin resolves role from PASEO_AGENT_ID!).
                pulled = run_coord(["peer-message", "pull"], None, agent_id=OLD_LEAD)
                self.assertEqual(pulled.returncode, 0, pulled.stdout + pulled.stderr)
                pulled_res = json.loads(pulled.stdout)["result"]
                self.assertEqual(pulled_res["count"], 1)
                self.assertEqual(pulled_res["messages"][0]["record"]["message"]["body"], "E2E durable message")

                # Still unhandled after pull; explicit ack marks handled.
                acked = run_coord(
                    ["peer-message", "ack"],
                    {"message_id": "e2e-msg-1", "disposition": "handled", "note": "E2E verified"},
                    agent_id=OLD_LEAD,
                )
                self.assertEqual(acked.returncode, 0, acked.stdout + acked.stderr)
                self.assertTrue(json.loads(acked.stdout)["result"]["handled"])

                # Check-ack now exits 0 with handled=True.
                chk2 = run_send(["--role", "lead_e2e", "--check-ack", "e2e-msg-1"], agent_id=SENDER)
                self.assertEqual(chk2.returncode, 0, chk2.stdout + chk2.stderr)
                self.assertTrue(json.loads(chk2.stdout)["handled"])
            finally:
                if daemon_proc is not None and daemon_proc.poll() is None:
                    daemon_proc.terminate()
                    try:
                        daemon_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        daemon_proc.kill()
                        daemon_proc.wait(timeout=5)
                if nats_proc.poll() is None:
                    nats_proc.terminate()
                    try:
                        nats_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        nats_proc.kill()
                        nats_proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
