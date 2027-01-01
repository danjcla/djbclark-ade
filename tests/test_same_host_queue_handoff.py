"""Tests for Milestone 1 same-host daemon-owned successor binding and durable queue transfer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

BIN = Path(__file__).resolve().parents[1] / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_paseo_client as pc  # noqa: E402
import ade_self_session as ss  # noqa: E402
import ade_send_guard as sg  # noqa: E402


PRED = "11111111-1111-4111-8111-111111111111"
SUCC = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"
SENDER = "44444444-4444-4444-8444-444444444444"
HANDOFF_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


class _FakeWsTransport:
    """In-memory fake WebSocket framing server_info + deterministic RPC replies."""

    def __init__(self, *, features: dict | None = None, handler=None) -> None:
        self.features = {} if features is None else dict(features)
        self.handler = handler
        self.sent: list[dict] = []
        self._inbox: list[dict] = []
        self.connected = False
        self.closed = False

    def connect(self) -> None:
        self.connected = True

    def close(self) -> None:
        self.closed = True

    def send_json(self, msg: dict) -> None:
        self.sent.append(msg)
        if msg.get("type") == "hello":
            self._inbox.append({
                "type": "session",
                "message": {
                    "type": "status",
                    "payload": {
                        "status": "server_info",
                        "serverId": "srv_local123",
                        "features": self.features,
                    },
                },
            })
            return
        if msg.get("type") == "session" and self.handler is not None:
            inner = msg["message"]
            reply = self.handler(inner)
            if reply is not None:
                self._inbox.append({"type": "session", "message": reply})

    def recv_json(self, deadline: float) -> dict:
        if not self._inbox:
            raise pc.DaemonError("no queued fake WS reply")
        return self._inbox.pop(0)


# ---------------------------------------------------------------- WsClient & PaseoClient tests


def test_ws_bind_agent_handoff_success_enrolled_and_unenrolled():
    seen_reqs: list[dict] = []

    def handler(req: dict) -> dict:
        seen_reqs.append(req)
        assert req["type"] == "agent.handoff.bind.request"
        return {
            "type": "agent.handoff.bind.response",
            "payload": {
                "requestId": req["requestId"],
                "ok": True,
                "predecessorAgentId": req["predecessorAgentId"],
                "successorAgentId": req["successorAgentId"],
                "handoffId": req["handoffId"],
                "epoch": req.get("epoch"),
                "boundAt": "2027-01-01T01:50:00Z",
                "idempotent": False,
                "migratedCount": 2,
                "migratedMessageIds": ["msg-1", "msg-2"],
            },
        }

    transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=handler)
    ws = pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: transport)
    with ws:
        assert ws.supports_agent_handoff_bind() is True
        res1 = ws.bind_agent_handoff(PRED, SUCC, HANDOFF_ID, epoch=9)
        res2 = ws.bind_agent_handoff(PRED, SUCC, HANDOFF_ID)

    assert res1["migratedMessageIds"] == ["msg-1", "msg-2"]
    assert res1["epoch"] == 9
    assert seen_reqs[0]["epoch"] == 9
    assert "epoch" not in seen_reqs[1]
    assert res2["epoch"] is None


def test_paseo_client_bind_agent_handoff_graceful_when_capability_absent():
    transport = _FakeWsTransport(features={"queueReadinessApi": True})
    client = pc.PaseoClient(
        "http://127.0.0.1:7263",
        ws_factory=lambda _t, _to: transport,
    )
    res = client.bind_agent_handoff(PRED, SUCC, HANDOFF_ID, epoch=9)
    assert res == {"supported": False, "capability": "agentHandoffBind"}
    assert all(m.get("type") == "hello" for m in transport.sent)


@pytest.mark.parametrize("error_code,already_bound", [
    ("HANDOFF_CONFLICT", OTHER),
    ("HANDOFF_CYCLE", None),
    ("AGENT_NOT_FOUND", None),
    ("INVALID_HANDOFF", None),
])
def test_ws_bind_agent_handoff_refusal_codes_fail_closed(error_code, already_bound):
    def handler(req: dict) -> dict:
        payload = {
            "requestId": req["requestId"],
            "ok": False,
            "errorCode": error_code,
            "error": f"refused: {error_code}",
        }
        if already_bound is not None:
            payload["alreadyBoundTo"] = already_bound
        return {"type": "agent.handoff.bind.response", "payload": payload}

    transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=handler)
    with pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: transport) as ws:
        with pytest.raises(pc.HandoffBindError) as exc_info:
            ws.bind_agent_handoff(PRED, SUCC, HANDOFF_ID)
    assert exc_info.value.error_code == error_code
    assert exc_info.value.already_bound_to == already_bound


def test_ws_bind_agent_handoff_rejects_mismatched_or_malformed_response():
    def bad_echo(req: dict) -> dict:
        return {
            "type": "agent.handoff.bind.response",
            "payload": {
                "requestId": req["requestId"],
                "ok": True,
                "predecessorAgentId": PRED,
                "successorAgentId": OTHER,  # wrong successor!
                "handoffId": HANDOFF_ID,
                "epoch": None,
                "boundAt": "2027-01-01T01:50:00Z",
                "idempotent": False,
                "migratedCount": 0,
                "migratedMessageIds": [],
            },
        }

    transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=bad_echo)
    with pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: transport) as ws:
        with pytest.raises(pc.HandoffBindError) as exc_info:
            ws.bind_agent_handoff(PRED, SUCC, HANDOFF_ID)
    assert exc_info.value.error_code == "MALFORMED_RESPONSE"


def test_ws_archive_agent_queue_nonempty_raises_typed_error_with_count():
    def handler(req: dict) -> dict:
        assert req["type"] == "archive_agent_request"
        assert "force" not in req
        return {
            "type": "rpc_error",
            "payload": {
                "requestId": req["requestId"],
                "code": "AGENT_QUEUE_NONEMPTY",
                "requestType": "archive_agent_request",
                "undeliveredCount": 3,
                "error": "3 undelivered queued messages remain with no bound successor",
            },
        }

    transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=handler)
    with pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: transport) as ws:
        with pytest.raises(pc.AgentQueueNonEmptyError) as exc_info:
            ws.archive_agent(PRED)
    assert exc_info.value.code == "AGENT_QUEUE_NONEMPTY"
    assert exc_info.value.undelivered_count == 3
    assert exc_info.value.request_type == "archive_agent_request"


def test_mcp_archive_agent_queue_nonempty_raises_typed_error():
    def opener(url, body, headers, timeout):
        req = json.loads(body.decode("utf-8"))
        resp = {
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": json.dumps({
                    "code": "AGENT_QUEUE_NONEMPTY",
                    "undeliveredCount": 2,
                    "message": "undelivered messages remain",
                })}],
            },
        }
        return 200, "application/json", json.dumps(resp).encode("utf-8")

    mcp = pc.McpClient("http://127.0.0.1:7263/mcp/agents", opener=opener)
    with pytest.raises(pc.AgentQueueNonEmptyError) as exc_info:
        mcp.archive_agent(PRED)
    assert exc_info.value.undelivered_count == 2


def test_send_forwarding_receipt_fields_propagated_and_validated():
    def handler(req: dict) -> dict:
        if req["type"] == "fetch_agent_request":
            return {
                "type": "fetch_agent_response",
                "payload": {
                    "requestId": req["requestId"],
                    "agent": {"id": PRED, "status": "idle", "archivedAt": None},
                },
            }
        assert req["type"] == "send_agent_message_request"
        return {
            "type": "send_agent_message_response",
            "payload": {
                "requestId": req["requestId"],
                "agentId": PRED,
                "accepted": True,
                "deliveryStatus": "queued",
                "resolvedAgentId": SUCC,
                "forwardedFromAgentId": PRED,
                "hopCount": 1,
            },
        }

    transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=handler)
    ws = pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: transport)

    class _FakeFleet:
        local_server = "srv_local123"

        def inspect(self, agent_id, server_id):
            return {"Id": agent_id, "Archived": False}

        def connect(self, server_id):
            return ws

    decision = sg.Decision(
        action=sg.PASS, target=PRED, reason="", server_id="srv_local123", host="vps-hub",
    )
    out = sg.send_registered(_FakeFleet(), decision, "hello", sender=SENDER, message_id="m-fwd-1")
    assert out["agent_id"] == PRED
    assert out["resolved_agent_id"] == SUCC
    assert out["forwarded_from_agent_id"] == PRED
    assert out["hop_count"] == 1


def test_send_forwarding_receipt_sanitizes_malformed_fields_without_failing_accepted_send():
    def handler(req: dict) -> dict:
        return {
            "type": "send_agent_message_response",
            "payload": {
                "requestId": req["requestId"],
                "agentId": PRED,
                "accepted": True,
                "deliveryStatus": "queued",
                "resolvedAgentId": "",
                "forwardedFromAgentId": 123,
                "hopCount": True,  # bool is not a valid int hop count
            },
        }

    transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=handler)
    with pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: transport) as ws:
        receipt = ws.send_agent_message(PRED, "hi", sender=SENDER, sender_server="srv_local123", message_id="m-bad")
    assert receipt["accepted"] is True
    assert receipt["agentId"] == PRED
    assert "resolvedAgentId" not in receipt
    assert "forwardedFromAgentId" not in receipt
    assert "hopCount" not in receipt


def test_ws_non_bind_rpc_error_agent_not_found_still_raises_agent_not_found_error():
    def handler(req: dict) -> dict:
        assert req["type"] == "fetch_agent_request"
        return {
            "type": "rpc_error",
            "payload": {
                "requestId": req["requestId"],
                "code": "AGENT_NOT_FOUND",
                "error": "agent missing",
            },
        }

    transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=handler)
    with pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: transport) as ws:
        with pytest.raises(pc.AgentNotFoundError):
            ws.fetch_agent(PRED)


def test_ws_bind_rpc_error_handoff_cycle_and_not_found_raise_handoff_bind_error():
    for code in ("HANDOFF_CYCLE", "AGENT_NOT_FOUND"):
        def handler(req: dict, code=code) -> dict:
            assert req["type"] == "agent.handoff.bind.request"
            return {
                "type": "rpc_error",
                "payload": {
                    "requestId": req["requestId"],
                    "code": code,
                    "error": f"refused: {code}",
                },
            }

        transport = _FakeWsTransport(features={"agentHandoffBind": True}, handler=handler)
        with pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to, tr=transport: tr) as ws:
            with pytest.raises(pc.HandoffBindError) as exc_info:
                ws.bind_agent_handoff(PRED, SUCC, HANDOFF_ID)
        assert exc_info.value.error_code == code


# ---------------------------------------------------------------- ade_self_session integration tests


def _make_self_session_fixture(tmp_path: Path, *, binder=None, archive_error=None, coord_role=None, prior_epoch=None):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    state = tmp_path / "state"
    state.mkdir()
    home = tmp_path / "paseo"
    home.mkdir()
    checkpoint = state / f"{HANDOFF_ID}.checkpoint.md"
    checkpoint.write_text("# checkpoint\n", encoding="utf-8")
    chk_sha = ss.digest(checkpoint.read_bytes())

    rows = {
        PRED: {
            "Id": PRED, "Name": "LEAD demo", "Provider": "codex", "Model": "gpt-6-astra",
            "Thinking": "high", "Status": "idle", "Archived": False, "Mode": "full-access",
            "Cwd": str(repo), "PendingPermissions": [], "ParentAgentId": None,
            "AvailableModes": [{"id": "default"}, {"id": "full-access"}],
            "Labels": {"ade.chain": PRED}, "WorkspaceId": "wks_demo",
        },
        SUCC: {
            "Id": SUCC, "Name": "LEAD demo", "Provider": "codex", "Model": "gpt-6-astra",
            "Thinking": "high", "Status": "running", "Archived": False, "Mode": "full-access",
            "Cwd": str(repo), "PendingPermissions": [], "ParentAgentId": None,
            "AvailableModes": [{"id": "default"}, {"id": "full-access"}],
            "Labels": {"ade.chain": PRED, "ade.predecessor": PRED, "ade.handoff": HANDOFF_ID},
            "WorkspaceId": "wks_demo",
        },
    }

    def runner(cmd, **kwargs):
        if cmd and cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        args = cmd[cmd.index("--json") + 1:]
        if args[:2] == ["agent", "inspect"]:
            aid = args[2]
            return subprocess.CompletedProcess(cmd, 0, json.dumps(rows[aid]), "")
        if args[:2] == ["agent", "ls"]:
            listed = [{"id": k, "name": v["Name"], "status": v["Status"]} for k, v in rows.items() if not v["Archived"]]
            return subprocess.CompletedProcess(cmd, 0, json.dumps(listed), "")
        if args[:2] == ["agent", "update"]:
            aid = args[2]
            if "--name" in args:
                rows[aid]["Name"] = args[args.index("--name") + 1]
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"agentId": aid}), "")
        if args[:2] == ["agent", "archive"]:
            aid = args[2]
            if archive_error is not None:
                return subprocess.CompletedProcess(cmd, 1, "", json.dumps(archive_error))
            rows[aid]["Archived"] = True
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"agentId": aid}), "")
        if args[:2] == ["workspace", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps([{"id": "wks_demo", "name": "LEAD demo"}]), "")
        raise AssertionError(f"unexpected native cmd: {cmd}")

    record = {
        "schema_version": 1,
        "kind": "handoff",
        "token": HANDOFF_ID,
        "status": "awaiting-ack",
        "predecessor": PRED,
        "successor": SUCC,
        "home": str(home.resolve()),
        "cwd": str(repo.resolve()),
        "head": head,
        "checkpoint": str(checkpoint.resolve()),
        "checkpoint_sha256": chk_sha,
        "provider": "codex",
        "model": "gpt-6-astra",
        "thinking": "high",
        "workspace": "wks_demo",
        "mode_plan": {"status": "ready", "provider": "codex", "mode_id": "full-access"},
        "identity": {"title": "LEAD demo", "labels": {"ade.chain": PRED, "ade.predecessor": PRED}},
    }
    if coord_role is not None:
        record["coord_role"] = coord_role
    if prior_epoch is not None:
        record["coord_prior_epoch"] = prior_epoch
    rec_path = state / f"handoff-{PRED}.json"
    rec_path.write_text(json.dumps(record), encoding="utf-8")
    ack_path = state / f"{HANDOFF_ID}.ack.json"
    ack_path.write_text(json.dumps({
        "token": HANDOFF_ID,
        "checkpoint_sha256": chk_sha,
        "head": head,
        "next_action": "continue",
    }), encoding="utf-8")

    ticks = [0.0]

    def clock():
        ticks[0] += 10.0
        return ticks[0]

    service = ss.Service(
        state,
        home,
        env={"PASEO_AGENT_ID": SUCC, "HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")},
        runner=runner,
        verifier=lambda _plan, _row: {"ok": True},
        clock=clock,
        sleep=lambda _s: None,
        daemon_handoff_binder=binder,
    )
    return service, rec_path, ack_path, rows


def test_self_session_accept_and_finish_bind_and_dedup_late_arrivals(tmp_path):
    calls: list[dict] = []

    def binder(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return {
                "supported": True,
                "ok": True,
                "predecessorAgentId": kwargs["predecessor_agent_id"],
                "successorAgentId": kwargs["successor_agent_id"],
                "handoffId": kwargs["handoff_id"],
                "epoch": kwargs["epoch"],
                "boundAt": "2027-01-01T01:50:00Z",
                "idempotent": False,
                "migratedCount": 2,
                "migratedMessageIds": ["m1", "m2"],
            }
        return {
            "supported": True,
            "ok": True,
            "predecessorAgentId": kwargs["predecessor_agent_id"],
            "successorAgentId": kwargs["successor_agent_id"],
            "handoffId": kwargs["handoff_id"],
            "epoch": kwargs["epoch"],
            "boundAt": "2027-01-01T01:50:00Z",
            "idempotent": True,
            "migratedCount": 2,
            "migratedMessageIds": ["m2", "m3"],
        }

    service, rec_path, ack_path, rows = _make_self_session_fixture(tmp_path, binder=binder)
    accepted = service.accept(rec_path, ack_path)
    assert accepted["status"] == "acknowledged"
    assert accepted["daemon_handoff_bind"]["status"] == "bound"
    assert accepted["daemon_handoff_bind"]["stage"] == "accept"
    assert accepted["daemon_handoff_bind"]["migrated_message_ids"] == ["m1", "m2"]
    assert calls[0]["epoch"] is None

    finished = service.finish(rec_path, stable=0, timeout=60, poll=1)
    assert finished["status"] == "archived"
    assert rows[PRED]["Archived"] is True
    assert len(calls) == 2
    assert finished["daemon_handoff_bind"]["stage"] == "finish"
    assert finished["daemon_handoff_bind"]["idempotent"] is True
    assert finished["daemon_handoff_bind"]["migrated_message_ids"] == ["m1", "m2", "m3"]
    assert finished["daemon_handoff_bind"]["migrated_count"] == 3


def test_self_session_bind_conflict_fails_closed_preserving_predecessor(tmp_path):
    def conflict_binder(**kwargs):
        raise pc.HandoffBindError(
            "predecessor already bound to another successor",
            error_code="HANDOFF_CONFLICT",
            already_bound_to=OTHER,
        )

    service, rec_path, ack_path, rows = _make_self_session_fixture(tmp_path, binder=conflict_binder)
    with pytest.raises(ss.SessionError, match="HANDOFF_CONFLICT"):
        service.accept(rec_path, ack_path)
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved["daemon_handoff_bind"]["status"] == "error"
    assert saved["daemon_handoff_bind"]["error_code"] == "HANDOFF_CONFLICT"
    assert saved["daemon_handoff_bind"]["already_bound_to"] == OTHER
    assert rows[PRED]["Archived"] is False

    # Finish must also refuse fail-closed and never archive the predecessor.
    with pytest.raises(ss.SessionError, match="HANDOFF_CONFLICT"):
        service.finish(rec_path, stable=0, timeout=60, poll=1)
    assert rows[PRED]["Archived"] is False


def test_self_session_finish_recovers_after_daemon_restart_between_accept_and_finish(tmp_path):
    attempt = {"n": 0}

    def flaky_then_ok(**kwargs):
        attempt["n"] += 1
        if attempt["n"] == 1:
            raise pc.DaemonError("daemon restarting during accept")
        return {
            "supported": True,
            "ok": True,
            "predecessorAgentId": kwargs["predecessor_agent_id"],
            "successorAgentId": kwargs["successor_agent_id"],
            "handoffId": kwargs["handoff_id"],
            "epoch": kwargs["epoch"],
            "boundAt": "2027-01-01T01:51:00Z",
            "idempotent": False,
            "migratedCount": 1,
            "migratedMessageIds": ["m-after-restart"],
        }

    service, rec_path, ack_path, rows = _make_self_session_fixture(tmp_path, binder=flaky_then_ok)
    with pytest.raises(ss.SessionError, match="daemon handoff bind failed at accept"):
        service.accept(rec_path, ack_path)
    assert rows[PRED]["Archived"] is False

    # Once daemon comes back, finish re-binds before archiving and succeeds cleanly.
    finished = service.finish(rec_path, stable=0, timeout=60, poll=1)
    assert finished["status"] == "archived"
    assert finished["daemon_handoff_bind"]["status"] == "bound"
    assert finished["daemon_handoff_bind"]["migrated_message_ids"] == ["m-after-restart"]
    assert rows[PRED]["Archived"] is True


def test_self_session_finish_archive_refusal_agent_queue_nonempty_preserves_both(tmp_path):
    def unsupported_binder(**kwargs):
        return {"supported": False, "capability": "agentHandoffBind"}

    service, rec_path, ack_path, rows = _make_self_session_fixture(
        tmp_path,
        binder=unsupported_binder,
        archive_error={
            "error": {
                "code": "AGENT_QUEUE_NONEMPTY",
                "message": "2 undelivered messages remain",
                "undeliveredCount": 2,
            },
        },
    )
    accepted = service.accept(rec_path, ack_path)
    assert accepted["daemon_handoff_bind"]["status"] == "unsupported"

    with pytest.raises(ss.SessionError, match="AGENT_QUEUE_NONEMPTY.*2 undelivered"):
        service.finish(rec_path, stable=0, timeout=60, poll=1)
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved["status"] != "archived"
    assert saved["native_error"]["code"] == "AGENT_QUEUE_NONEMPTY"
    assert saved["native_error"]["undelivered_count"] == 2
    assert rows[PRED]["Archived"] is False


def test_self_session_enrolled_role_passes_target_epoch_to_daemon_binder(tmp_path):
    seen: list[dict] = []

    def binder(**kwargs):
        seen.append(kwargs)
        return {
            "supported": True,
            "ok": True,
            "predecessorAgentId": kwargs["predecessor_agent_id"],
            "successorAgentId": kwargs["successor_agent_id"],
            "handoffId": kwargs["handoff_id"],
            "epoch": kwargs["epoch"],
            "boundAt": "2027-01-01T01:52:00Z",
            "idempotent": False,
            "migratedCount": 0,
            "migratedMessageIds": [],
        }

    service, rec_path, ack_path, _rows = _make_self_session_fixture(
        tmp_path, binder=binder, coord_role="lead_demo", prior_epoch=8,
    )
    accepted = service.accept(rec_path, ack_path)
    assert seen[0]["epoch"] == 9
    assert accepted["daemon_handoff_bind"]["epoch"] == 9
    assert accepted["daemon_handoff_bind"]["status"] == "bound"


def test_self_session_preserves_accept_migrated_ids_across_transient_finish_bind_error(tmp_path):
    attempt = {"n": 0}

    def binder(**kwargs):
        attempt["n"] += 1
        if attempt["n"] == 1:
            return {
                "supported": True,
                "ok": True,
                "predecessorAgentId": kwargs["predecessor_agent_id"],
                "successorAgentId": kwargs["successor_agent_id"],
                "handoffId": kwargs["handoff_id"],
                "epoch": kwargs["epoch"],
                "boundAt": "2027-01-01T01:52:00Z",
                "idempotent": False,
                "migratedCount": 2,
                "migratedMessageIds": ["m1", "m2"],
            }
        if attempt["n"] == 2:
            raise pc.DaemonError("transient restart during finish")
        return {
            "supported": True,
            "ok": True,
            "predecessorAgentId": kwargs["predecessor_agent_id"],
            "successorAgentId": kwargs["successor_agent_id"],
            "handoffId": kwargs["handoff_id"],
            "epoch": kwargs["epoch"],
            "boundAt": "2027-01-01T01:52:05Z",
            "idempotent": True,
            "migratedCount": 1,
            "migratedMessageIds": ["m3"],
        }

    service, rec_path, ack_path, rows = _make_self_session_fixture(tmp_path, binder=binder)
    service.accept(rec_path, ack_path)
    with pytest.raises(ss.SessionError, match="daemon handoff bind failed at finish"):
        service.finish(rec_path, stable=0, timeout=60, poll=1)
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved["daemon_handoff_bind"]["status"] == "error"
    assert saved["daemon_handoff_bind"]["migrated_message_ids"] == ["m1", "m2"]
    assert rows[PRED]["Archived"] is False

    finished = service.finish(rec_path, stable=0, timeout=60, poll=1)
    assert finished["status"] == "archived"
    assert finished["daemon_handoff_bind"]["migrated_message_ids"] == ["m1", "m2", "m3"]
    assert finished["daemon_handoff_bind"]["migrated_count"] == 3


def test_self_session_caps_persisted_migrated_message_ids(tmp_path):
    big_ids = [f"msg-{i}" for i in range(ss.MAX_BIND_MIGRATED_IDS + 25)]
    phase = {"n": 0}

    def binder(**kwargs):
        phase["n"] += 1
        if phase["n"] == 1:
            ids = big_ids
            idem = False
        elif phase["n"] == 2:
            # Cumulative idempotent replay of the exact same 537 IDs at finish: must NOT double-count!
            ids = big_ids
            idem = True
        elif phase["n"] == 3:
            # Disjoint delta of 2 newly arrived messages
            ids = ["msg-delta-1", "msg-delta-2"]
            idem = True
        else:
            # Partial overlap with truncated history: lower-bound + approximate marker
            ids = ["msg-0", "msg-partial-new"]
            idem = True
        return {
            "supported": True,
            "ok": True,
            "predecessorAgentId": kwargs["predecessor_agent_id"],
            "successorAgentId": kwargs["successor_agent_id"],
            "handoffId": kwargs["handoff_id"],
            "epoch": kwargs["epoch"],
            "boundAt": "2027-01-01T01:55:00Z",
            "idempotent": idem,
            "migratedCount": len(ids),
            "migratedMessageIds": ids,
        }

    service, rec_path, ack_path, _rows = _make_self_session_fixture(tmp_path, binder=binder)
    accepted = service.accept(rec_path, ack_path)
    bind = accepted["daemon_handoff_bind"]
    assert bind["migrated_count"] == ss.MAX_BIND_MIGRATED_IDS + 25
    assert len(bind["migrated_message_ids"]) == ss.MAX_BIND_MIGRATED_IDS
    assert bind["migrated_message_ids_truncated"] is True
    assert "migrated_count_approximate" not in bind

    # Phase 2: idempotent cumulative replay via finish stays at 537 (not 562)
    finished = service.finish(rec_path, stable=0, timeout=60, poll=1)
    bind2 = finished["daemon_handoff_bind"]
    assert bind2["migrated_count"] == ss.MAX_BIND_MIGRATED_IDS + 25
    assert len(bind2["migrated_message_ids"]) == ss.MAX_BIND_MIGRATED_IDS
    assert bind2["migrated_message_ids_truncated"] is True
    assert "migrated_count_approximate" not in bind2

    # Phase 3: disjoint delta adds cleanly to 539
    bind3 = service.bind_daemon_handoff(finished, rec_path, stage="finish")
    assert bind3["migrated_count"] == ss.MAX_BIND_MIGRATED_IDS + 27
    assert len(bind3["migrated_message_ids"]) == ss.MAX_BIND_MIGRATED_IDS
    assert "migrated_count_approximate" not in bind3

    # Phase 4: partial overlap marks migrated_count_approximate without double-counting
    bind4 = service.bind_daemon_handoff(finished, rec_path, stage="finish")
    assert bind4["migrated_count"] == ss.MAX_BIND_MIGRATED_IDS + 27
    assert bind4["migrated_count_approximate"] is True


def test_self_session_requires_first_turn_defers_bind_for_failed_retry_and_binds_in_finish(tmp_path):
    calls: list[dict] = []
    bound_pairs: dict[str, str] = {}

    def binder(**kwargs):
        calls.append(kwargs)
        pred = kwargs["predecessor_agent_id"]
        succ = kwargs["successor_agent_id"]
        if pred in bound_pairs and bound_pairs[pred] != succ:
            return {
                "supported": True,
                "ok": False,
                "errorCode": "HANDOFF_CONFLICT",
                "alreadyBoundTo": bound_pairs[pred],
                "error": f"already bound to {bound_pairs[pred]}",
            }
        bound_pairs[pred] = succ
        return {
            "supported": True,
            "ok": True,
            "predecessorAgentId": pred,
            "successorAgentId": succ,
            "handoffId": kwargs["handoff_id"],
            "epoch": kwargs["epoch"],
            "boundAt": "2027-01-01T01:56:00Z",
            "idempotent": False,
            "migratedCount": 1,
            "migratedMessageIds": ["m-turn-1"],
        }

    service, rec_path, ack_path, rows = _make_self_session_fixture(tmp_path, binder=binder)
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    rec["requires_first_turn"] = True
    rec["route_kind"] = "code"
    rec["pool"] = "pool-a"
    rec_path.write_text(json.dumps(rec), encoding="utf-8")

    accepted = service.accept(rec_path, ack_path)
    assert accepted["status"] == "ack-pending-turn"
    assert calls == []

    rows[SUCC]["Status"] = "idle"
    pred_service = ss.Service(
        service.state,
        service.home,
        env={"PASEO_AGENT_ID": PRED, "HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")},
        runner=service.runner,
        verifier=service.verifier,
        evidence_reader=lambda _h, _r, _row, **kw: {"state": "complete", "turn_id": "t-1"},
        clock=service.clock,
        sleep=service.sleep,
        daemon_handoff_binder=binder,
    )
    verified = pred_service.verify_turn(rec_path)
    assert verified["status"] == "acknowledged"
    # Bind is intentionally deferred until finish so first-turn-failed -> retry never hits HANDOFF_CONFLICT
    assert calls == []
    assert "daemon_handoff_bind" not in verified

    # Simulate S1 failing after verify_turn before finish binds: check_retirement marks first-turn-failed
    rows[SUCC]["Status"] = "error"
    service.evidence_reader = lambda _h, _r, _row, **kw: {"state": "complete", "turn_id": "t-1"}
    with pytest.raises(ss.SessionError, match="successor failed after acceptance"):
        service.finish(rec_path, stable=0, timeout=60, poll=1)
    failed_rec = json.loads(rec_path.read_text(encoding="utf-8"))
    assert failed_rec["status"] == "first-turn-failed"
    assert calls == []  # P was never bound to failed S1!

    # Now verify retry() is allowed when unbound (stub handoff so retry launches S2 cleanly)
    launched: list[dict] = []
    pred_service.handoff = lambda chk, **kw: (launched.append({"chk": chk, **kw}) or {"status": "awaiting-ack"})
    pred_service.retry(rec_path)
    assert len(launched) == 1
    assert json.loads(rec_path.read_text(encoding="utf-8"))["status"] == "retry-ready"

    # And when S2 reaches finish cleanly, P -> S2 binds once right before archive with no HANDOFF_CONFLICT
    SUCC2 = "33333333-3333-3333-3333-333333333333"
    rows[SUCC2] = {**rows[SUCC], "Id": SUCC2, "Status": "idle"}
    rec2 = json.loads(rec_path.read_text(encoding="utf-8"))
    rec2.update(
        {
            "successor": SUCC2,
            "status": "acknowledged",
            "first_real_turn": {"state": "complete", "turn_id": "t-2"},
            "ack": {"token": rec2["token"], "checkpoint_sha256": rec2["checkpoint_sha256"], "head": rec2["head"]},
        }
    )
    rec_path.write_text(json.dumps(rec2), encoding="utf-8")
    succ2_service = ss.Service(
        service.state,
        service.home,
        env={"PASEO_AGENT_ID": SUCC2, "HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")},
        runner=service.runner,
        verifier=service.verifier,
        evidence_reader=lambda _h, _r, _row, **kw: {"state": "complete", "turn_id": "t-2"},
        clock=service.clock,
        sleep=service.sleep,
        daemon_handoff_binder=binder,
    )
    finished = succ2_service.finish(rec_path, stable=0, timeout=60, poll=1)
    assert finished["status"] == "archived"
    assert finished["daemon_handoff_bind"]["status"] == "bound"
    assert bound_pairs == {PRED: SUCC2}
    assert len(calls) == 1

    # Also verify retry() fails closed if a record already has daemon_handoff_bind.status == "bound"
    rec_bound = json.loads(rec_path.read_text(encoding="utf-8"))
    rec_bound["status"] = "first-turn-failed"
    rec_path.write_text(json.dumps(rec_bound), encoding="utf-8")
    with pytest.raises(ss.SessionError, match="already bound"):
        pred_service.retry(rec_path)


def test_self_session_sticky_bound_and_unknown_outcome_block_retry_and_unfinished_appoint(tmp_path):
    # Case 1: bound -> transient re-bind error -> first-turn-failed -> retry() STILL blocked via sticky ever_bound
    calls = {"n": 0}

    def flaky_binder(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return {
                "supported": True,
                "ok": True,
                "predecessorAgentId": kwargs["predecessor_agent_id"],
                "successorAgentId": kwargs["successor_agent_id"],
                "handoffId": kwargs["handoff_id"],
                "epoch": kwargs["epoch"],
                "boundAt": "2027-01-01T02:23:00Z",
                "idempotent": False,
                "migratedCount": 1,
                "migratedMessageIds": ["m-sticky-1"],
            }
        raise pc.DaemonError("transient socket drop during re-bind")

    c1 = tmp_path / "c1"
    c1.mkdir()
    service, rec_path, ack_path, rows = _make_self_session_fixture(c1, binder=flaky_binder)
    service.accept(rec_path, ack_path)
    with pytest.raises(ss.SessionError, match="daemon handoff bind failed at finish"):
        service.finish(rec_path, stable=0, timeout=60, poll=1)
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved["daemon_handoff_bind"]["status"] == "error"
    assert saved["daemon_handoff_bind"]["ever_bound"] is True
    assert saved["daemon_handoff_bind"]["outcome_unknown"] is True

    saved["status"] = "first-turn-failed"
    saved["route_kind"] = "code"
    saved["pool"] = "pool-a"
    rec_path.write_text(json.dumps(saved), encoding="utf-8")
    pred_service = ss.Service(
        service.state,
        service.home,
        env={"PASEO_AGENT_ID": PRED, "HOME": str(tmp_path / "c1"), "PATH": os.environ.get("PATH", "")},
        runner=service.runner,
        verifier=service.verifier,
        clock=service.clock,
        sleep=service.sleep,
        daemon_handoff_binder=flaky_binder,
    )
    with pytest.raises(ss.SessionError, match="already bound"):
        pred_service.retry(rec_path)

    # Case 2: unfinished appoint() refuses when daemon link is already bound (even after subsequent error)
    APPT = "44444444-4444-4444-4444-444444444444"
    rows[SUCC]["Status"] = "idle"
    rows[APPT] = {
        "Id": APPT,
        "Provider": "pi",
        "Model": "openai/gpt-5.4",
        "Thinking": "high",
        "AvailableModes": [],
        "Archived": False,
        "Cwd": saved["cwd"],
        "ParentAgentId": None,
        "PendingPermissions": [],
        "Status": "idle",
    }
    appt_service = ss.Service(
        service.state,
        service.home,
        env={"PASEO_AGENT_ID": APPT, "HOME": str(tmp_path / "c1"), "PATH": os.environ.get("PATH", "")},
        runner=service.runner,
        verifier=service.verifier,
        clock=service.clock,
        sleep=service.sleep,
    )
    with pytest.raises(ss.SessionError, match="cannot replace candidate via appoint.*already bound"):
        appt_service.appoint(rec_path, appointed=APPT, operator_appointed=True, quiesced=True, pool="pool-b")

    # Case 3: first bind times out (outcome_unknown=True, never confirmed bound) -> BOTH retry and unfinished appoint fail closed
    def timeout_binder(**kwargs):
        raise TimeoutError("daemon bind timed out after commit")

    c2 = tmp_path / "c2"
    c2.mkdir()
    service2, rec_path2, ack_path2, rows2 = _make_self_session_fixture(c2, binder=timeout_binder)
    with pytest.raises(ss.SessionError, match="daemon handoff bind failed at accept"):
        service2.accept(rec_path2, ack_path2)
    saved2 = json.loads(rec_path2.read_text(encoding="utf-8"))
    assert saved2["daemon_handoff_bind"]["status"] == "error"
    assert saved2["daemon_handoff_bind"]["outcome_unknown"] is True
    assert "ever_bound" not in saved2["daemon_handoff_bind"]

    saved2["status"] = "first-turn-failed"
    saved2["route_kind"] = "code"
    saved2["pool"] = "pool-a"
    rec_path2.write_text(json.dumps(saved2), encoding="utf-8")
    pred_service2 = ss.Service(
        service2.state,
        service2.home,
        env={"PASEO_AGENT_ID": PRED, "HOME": str(tmp_path / "c2"), "PATH": os.environ.get("PATH", "")},
        runner=service2.runner,
        verifier=service2.verifier,
        clock=service2.clock,
        sleep=service2.sleep,
    )
    with pytest.raises(ss.SessionError, match="possibly bound"):
        pred_service2.retry(rec_path2)

    rows2[SUCC]["Status"] = "idle"
    rows2[APPT] = {**rows[APPT], "Cwd": saved2["cwd"]}
    appt_service2 = ss.Service(
        service2.state,
        service2.home,
        env={"PASEO_AGENT_ID": APPT, "HOME": str(tmp_path / "c2"), "PATH": os.environ.get("PATH", "")},
        runner=service2.runner,
        verifier=service2.verifier,
        clock=service2.clock,
        sleep=service2.sleep,
    )
    with pytest.raises(ss.SessionError, match="cannot replace candidate via appoint.*possibly bound"):
        appt_service2.appoint(rec_path2, appointed=APPT, operator_appointed=True, quiesced=True, pool="pool-b")

    # Case 4: completed ('archived') record appoint() STILL succeeds (creates new chain incumbent -> appointed)
    saved["status"] = "archived"
    saved.setdefault("workspace_placement", "lead")
    rec_path.write_text(json.dumps(saved), encoding="utf-8")
    cont = appt_service.appoint(rec_path, appointed=APPT, operator_appointed=True, quiesced=True, pool="pool-b")
    assert cont["predecessor"] == SUCC
    assert cont["successor"] == APPT


def test_self_session_enrolled_finish_preserves_agent_queue_nonempty_through_guarded(tmp_path, monkeypatch):
    def unsupported_binder(**kwargs):
        return {"supported": False, "capability": "agentHandoffBind"}

    service, rec_path, ack_path, rows = _make_self_session_fixture(
        tmp_path,
        binder=unsupported_binder,
        coord_role="lead_demo",
        prior_epoch=8,
        archive_error={
            "error": {
                "code": "AGENT_QUEUE_NONEMPTY",
                "message": "4 undelivered messages remain",
                "undeliveredCount": 4,
            },
        },
    )
    service.accept(rec_path, ack_path)

    class _FakeCoordError(ValueError):
        pass

    class _FakeHandoffMod:
        def transfer(self, req, *, cfg, native_call, _authorized_self_handoff):
            native_call("archive", PRED)

    class _FakeResMod:
        def process_identity(self, pid):
            return {"pid": pid}

    class _FakeCoordMod:
        CoordinationError = _FakeCoordError

        def config(self):
            return {
                "identity": {"host": "vps-hub", "server": "srv_local123"},
                "roles": {
                    "lead_demo": {
                        "runtime": {
                            "owner": {"host": "vps-hub", "server": "srv_local123", "agent": PRED},
                            "ownership_epoch": 8,
                            "processes": [],
                        },
                    },
                },
            }

        def role_for(self, agent):
            return "lead_demo" if agent in (PRED, SUCC) else None

        def _sibling(self, name):
            return _FakeHandoffMod() if name == "ade_coord_handoff" else _FakeResMod()

    monkeypatch.setattr(ss, "_coord", lambda: _FakeCoordMod())
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    rec["coord_prior_owner"] = {"host": "vps-hub", "server": "srv_local123", "agent": PRED}
    rec_path.write_text(json.dumps(rec), encoding="utf-8")

    with pytest.raises(_FakeCoordError, match="AGENT_QUEUE_NONEMPTY"):
        service.finish(rec_path, stable=0, timeout=60, poll=1)
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved["native_error"]["code"] == "AGENT_QUEUE_NONEMPTY"
    assert saved["native_error"]["undelivered_count"] == 4
    assert rows[PRED]["Archived"] is False


def test_self_session_bind_strips_unrelated_ade_paseo_url(tmp_path, monkeypatch):
    seen_env: dict = {}

    class _FakePaseoClient:
        def __init__(self, *, paseo_home, env, timeout):
            seen_env["home"] = paseo_home
            seen_env["env"] = dict(env)

        def bind_agent_handoff(self, pred, succ, hid, *, epoch=None):
            return {"supported": False, "capability": "agentHandoffBind"}

    fake_pc = type("_FakePC", (), {"PaseoClient": _FakePaseoClient})()
    monkeypatch.setattr(ss, "_load_sibling", lambda name: fake_pc if name == "ade_paseo_client" else ss._load_sibling(name))

    service, rec_path, _ack_path, _rows = _make_self_session_fixture(tmp_path)
    service.runner = subprocess.run
    service.env["ADE_PASEO_URL"] = "http://127.0.0.1:9999/mcp/agents"
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    res = service.bind_daemon_handoff(rec, rec_path, stage="accept")
    assert res["status"] == "unsupported"
    assert seen_env["home"] == service.home
    assert "ADE_PASEO_URL" not in seen_env["env"]


def test_ws_bind_missing_ok_and_error_code_is_malformed_response():
    tr = _FakeWsTransport(
        features={"agentHandoffBind": True},
        handler=lambda req: {
            "type": "agent.handoff.bind.response",
            "payload": {
                "requestId": req["requestId"],
                "predecessorAgentId": PRED,
                "successorAgentId": SUCC,
            },
        },
    )
    ws = pc.WsClient("ws://127.0.0.1:7263/ws", ws_factory=lambda _t, _to: tr)
    with ws, pytest.raises(pc.HandoffBindError) as exc_info:
        ws.bind_agent_handoff(PRED, SUCC, HANDOFF_ID)
    assert exc_info.value.error_code == "MALFORMED_RESPONSE"


def test_self_session_bind_persists_inflight_intent_before_rpc_and_clears_on_definite_result(tmp_path):
    observed_on_disk: list[dict] = []

    def binder_definite_refusal(**kwargs):
        on_disk = json.loads(rec_path.read_text(encoding="utf-8"))
        observed_on_disk.append(on_disk.get("daemon_handoff_bind"))
        return {"supported": True, "ok": False, "errorCode": "INVALID_HANDOFF", "error": "bad token"}

    c1 = tmp_path / "c1"
    c1.mkdir()
    service, rec_path, ack_path, _rows = _make_self_session_fixture(c1, binder=binder_definite_refusal)
    with pytest.raises(ss.SessionError, match="INVALID_HANDOFF"):
        service.accept(rec_path, ack_path)
    # In-flight marker was durably saved BEFORE binder ran
    assert observed_on_disk[0]["status"] == "binding"
    assert observed_on_disk[0]["outcome_unknown"] is True
    # Definite refusal cleared the in-flight unknown marker so replacement is not blocked
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved["daemon_handoff_bind"]["status"] == "error"
    assert "outcome_unknown" not in saved["daemon_handoff_bind"]
    assert ss.Service._daemon_handoff_blocks_replacement(saved) is None

    # Incomplete response without ok/errorCode keeps outcome_unknown=True and blocks replacement
    def binder_incomplete(**kwargs):
        return {"supported": True, "predecessorAgentId": PRED}

    c2 = tmp_path / "c2"
    c2.mkdir()
    service2, rec_path2, ack_path2, _rows2 = _make_self_session_fixture(c2, binder=binder_incomplete)
    with pytest.raises(ss.SessionError, match="MALFORMED_RESPONSE"):
        service2.accept(rec_path2, ack_path2)
    saved2 = json.loads(rec_path2.read_text(encoding="utf-8"))
    assert saved2["daemon_handoff_bind"]["error_code"] == "MALFORMED_RESPONSE"
    assert saved2["daemon_handoff_bind"]["outcome_unknown"] is True
    assert ss.Service._daemon_handoff_blocks_replacement(saved2) is not None

    # supported=False clears the in-flight marker cleanly
    c3 = tmp_path / "c3"
    c3.mkdir()
    service3, rec_path3, ack_path3, _rows3 = _make_self_session_fixture(
        c3, binder=lambda **kw: {"supported": False, "capability": "agentHandoffBind"},
    )
    service3.accept(rec_path3, ack_path3)
    saved3 = json.loads(rec_path3.read_text(encoding="utf-8"))
    assert saved3["daemon_handoff_bind"]["status"] == "unsupported"
    assert "outcome_unknown" not in saved3["daemon_handoff_bind"]
    assert ss.Service._daemon_handoff_blocks_replacement(saved3) is None


def test_self_session_cross_host_finish_does_not_defer_remote_agent_queue_nonempty(tmp_path):
    service, rec_path, ack_path, rows = _make_self_session_fixture(
        tmp_path,
        archive_error={
            "error": {
                "code": "AGENT_QUEUE_NONEMPTY",
                "message": "2 remote queued messages remain",
                "undeliveredCount": 2,
            },
        },
    )
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    rec["fleet_transfer"] = {
        "repo": "demo",
        "predecessor_server_id": "srv_remote999",
        "accepted_epoch": 5,
    }
    rec["status"] = "acknowledged"
    rec["ack"] = {"token": rec["token"], "checkpoint_sha256": rec["checkpoint_sha256"], "head": rec["head"]}
    rec_path.write_text(json.dumps(rec), encoding="utf-8")

    with pytest.raises(ss.SessionError, match="AGENT_QUEUE_NONEMPTY"):
        service.finish(rec_path, stable=0, timeout=60, poll=1)
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved["status"] != "archived"
    assert saved["native_error"]["code"] == "AGENT_QUEUE_NONEMPTY"
    assert saved["native_error"]["undelivered_count"] == 2
    assert "predecessor_retirement" not in saved["fleet_transfer"]
    assert rows[PRED]["Archived"] is False
