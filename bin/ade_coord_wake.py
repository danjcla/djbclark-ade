"""Opt-in, at-most-once machine wakes. A wake never implies ADE/model processing."""
from __future__ import annotations
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
import uuid
from ade_coord import call, CoordinationError, authority, _sibling, metric
from ade_send_origin import origin_env_for_argv

def native(argv):
    paseo_bin=(os.environ.get("ADE_PASEO_BIN") or "").strip() or "paseo"
    try:
        full=[paseo_bin,*argv]
        result=subprocess.run(full,capture_output=True,text=True,timeout=10, check=False,env=origin_env_for_argv("ade:coord-wake",full))
        data=json.loads(result.stdout)
        if result.returncode not in (0,5):raise ValueError()
        return data
    except Exception:  # noqa: BLE001 - coordination boundary: any native failure is the opaque WAKE_NATIVE_OUTCOME_UNKNOWN
        raise CoordinationError("WAKE_NATIVE_OUTCOME_UNKNOWN") from None

def database(cfg):
    root=Path(cfg["state_dir"]);root.mkdir(parents=True,mode=0o700,exist_ok=True)
    path=root/"wakes.sqlite"
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);os.close(fd)
    db=sqlite3.connect(path,timeout=10)
    db.executescript("""PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS wakes(id TEXT PRIMARY KEY,role TEXT,generation TEXT,epoch INTEGER,owner TEXT,highwater INTEGER,attempt INTEGER,status TEXT,intent TEXT,result TEXT);
      CREATE UNIQUE INDEX IF NOT EXISTS wake_batch_attempt ON wakes(role,generation,epoch,owner,highwater,attempt);""")
    return db

def _rows(db,role):
    db.row_factory=sqlite3.Row
    return [dict(row) for row in db.execute("SELECT * FROM wakes WHERE role=? ORDER BY epoch,highwater,attempt",(role,))]

def status(cfg,role):
    db=database(cfg)
    try:return _rows(db,role)
    finally:db.close()

def blockers(cfg,role,epoch):
    return [row["id"] for row in status(cfg,role) if row["epoch"]==epoch and row["status"] in ("RESERVED","UNKNOWN","ACCEPTED_UNCONFIRMED")]

def _wake_prompt(role, report_ids, peer_ids):
    """Build a bounded notifier prompt that never copies peer message bodies or subjects."""
    if report_ids and peer_ids:
        return (
            f"ADE durable inbox changed for role {role} "
            f"({len(report_ids)} report(s), {len(peer_ids)} peer message(s) pending). "
            "Read worker reports under current active owner authority (`bin/ade-coord inbox pull` / `inbox ack`) "
            "and pull/ack peer messages (`bin/ade-coord peer-message pull` / `peer-message ack`). "
            "Neither broker acceptance nor this wake implies intake, understanding, or handling."
        )
    if peer_ids:
        return (
            f"ADE durable peer inbox has {len(peer_ids)} pending message(s) for role {role}. "
            "Pull under current active owner authority with `bin/ade-coord peer-message pull` "
            "and explicitly acknowledge each handled item with `bin/ade-coord peer-message ack` "
            f"(or `bin/ade-send-registered --role {role} --ack <message_id>`). "
            "Neither broker acceptance nor this wake implies handling."
        )
    return (
        f"ADE durable inbox changed for role {role}. Read the inbox under current authority. "
        "This wake is not intake, understanding or processed proof."
    )


def _local_paseo_ws():
    paseo_client = _sibling("ade_paseo_client")
    target = paseo_client.discover_daemon_target()
    if target.mcp_only:
        raise CoordinationError("ARCHIVE_GUARD_UNSUPPORTED")
    return paseo_client.WsClient(target.ws_url, timeout=10, auth=paseo_client.read_local_auth())


def _peer_ws_preflight(ws, record):
    """Connect and verify serverId, Fork 13 nonAgentMessageQueueArchiveGuard, and unarchived idle owner."""
    server_info = ws.connect()
    if not isinstance(server_info, dict) or server_info.get("serverId") != record["owner"]["server"]:
        return {"status": "refused-daemon", "processed": False, "handled": False}
    features = server_info.get("features")
    if not isinstance(features, dict) or features.get("nonAgentMessageQueueArchiveGuard") is not True:
        return {"status": "refused-archive-guard-unsupported", "processed": False, "handled": False}
    target = record["owner"]["agent"]
    try:
        agent = ws.fetch_agent(target, timeout=10)
    except Exception:  # noqa: BLE001 - absent/uninspectable target fails closed before any wake intent
        return {"status": "refused-target", "processed": False, "handled": False}
    if not isinstance(agent, dict) or agent.get("id") != target or agent.get("archivedAt") is not None:
        return {"status": "refused-target", "processed": False, "handled": False}
    if agent.get("status") not in ("idle", "closed") or agent.get("pendingPermissions") != []:
        return {"status": "deferred-busy", "processed": False, "handled": False}
    return None


def _is_definite_pre_enqueue_refusal(reply, target):
    """True only when Fork 13 positively refused before enqueueing (archived or missing target)."""
    if not isinstance(reply, dict) or reply.get("accepted") is not False or reply.get("agentId") != target:
        return False
    err = str(reply.get("error") or "").strip().lower()
    if not err:
        return False
    return (
        "archived" in err
        or "not found" in err
        or "no such agent" in err
        or "unknown agent" in err
    )


def wake(cfg,role,*,protocol=call,native_call=native,ws_factory=None):
    if cfg["roles"].get(role,{}).get("wake") is not True:
        return {"status":"disabled","processed":False,"handled":False}
    admission=_sibling("ade_coord_resources").admission
    with admission(Path(cfg["state_dir"])):
        current=protocol("role get",{"role_id":role},cfg=cfg);record=current["record"]
        if record["state"]!="active":return {"status":"deferred-role","processed":False,"handled":False}
        if record["owner"]["host"]!=cfg["identity"]["host"] or record["owner"]["server"]!=cfg["identity"]["server"]:
            return {"status":"refused-remote","processed":False,"handled":False}
        auth=authority(current)
        pending_reports=protocol("inbox list",{"snapshot":current,"authority":auth},cfg=cfg) or []
        pending_peers=[]
        try:
            pending_peers=protocol("peer-message list",{"snapshot":current,"authority":auth},cfg=cfg) or []
        except CoordinationError as exc:
            if str(exc) not in ("INVALID_COMMAND","INVALID"):
                raise
        revisions=[row["revision"] for row in pending_reports]+[row["revision"] for row in pending_peers]
        if not revisions:return {"status":"empty","processed":False,"handled":False}
        highwater=max(revisions)
        owner=json.dumps(record["owner"],sort_keys=True,separators=(",",":"));epoch=record["ownership_epoch"]
        report_ids=sorted(row["record"]["report"]["message_id"] for row in pending_reports)
        peer_ids=sorted(row["record"]["message"]["message_id"] for row in pending_peers)
        use_peer_ws=bool(peer_ids)
        db=database(cfg)
        try:
            rows=[row for row in _rows(db,role) if row["generation"]==cfg["generation"] and row["epoch"]==epoch and row["owner"]==owner]
            prior=max((row["highwater"] for row in rows if row["status"]!="REARMED_NOT_APPLIED"),default=0)
            if highwater<=prior:return {"status":"coalesced","processed":False,"handled":False}
            target=record["owner"]["agent"]
            ws_ctx=contextlib.nullcontext(None)
            if use_peer_ws:
                try:
                    ws_obj=(ws_factory or _local_paseo_ws)()
                except CoordinationError as exc:
                    if str(exc)=="ARCHIVE_GUARD_UNSUPPORTED":
                        return {"status":"refused-archive-guard-unsupported","processed":False,"handled":False}
                    return {"status":"refused-daemon","processed":False,"handled":False}
                except Exception:  # noqa: BLE001 - daemon WS unavailable before any wake intent
                    return {"status":"refused-daemon","processed":False,"handled":False}
                ws_ctx=ws_obj
            with ws_ctx as ws:
                if use_peer_ws:
                    try:
                        refused=_peer_ws_preflight(ws,record)
                    except Exception:  # noqa: BLE001 - daemon WS handshake/probe failure before any wake intent
                        return {"status":"refused-daemon","processed":False,"handled":False}
                    if refused is not None:
                        return refused
                else:
                    try:
                        host=native_call(["daemon","status","--json"])
                    except CoordinationError:
                        return {"status":"refused-daemon","processed":False,"handled":False}
                    if not isinstance(host,dict) or host.get("serverId")!=record["owner"]["server"]:
                        return {"status":"refused-daemon","processed":False,"handled":False}
                    try:
                        agent=native_call(["agent","inspect",target,"--json"])
                    except CoordinationError:
                        return {"status":"refused-target","processed":False,"handled":False}
                    if not isinstance(agent,dict) or agent.get("Id")!=target or agent.get("Archived") is not False:
                        return {"status":"refused-target","processed":False,"handled":False}
                    if agent.get("Status") not in ("idle","closed") or agent.get("PendingPermissions")!=[]:
                        return {"status":"deferred-busy","processed":False,"handled":False}
                attempt=1+max((row["attempt"] for row in rows if row["highwater"]==highwater),default=-1)
                key=json.dumps([role,cfg["generation"],epoch,owner,highwater,attempt],separators=(",",":"))
                wake_id="wake_"+hashlib.sha256(key.encode()).hexdigest()
                intent={"kind":"ADE-inbox-wake","role_id":role,"owner":record["owner"],"ownership_epoch":epoch,"highwater":highwater,"reports":report_ids,"nonce":uuid.uuid4().hex}
                if peer_ids:
                    intent["peer_messages"]=peer_ids
                # Persist before any native send or authoritative external-operation intent.
                with db:
                    db.execute("INSERT INTO wakes VALUES (?,?,?,?,?,?,?,'RESERVED',?,NULL)",(wake_id,role,cfg["generation"],epoch,owner,highwater,attempt,json.dumps(intent,sort_keys=True)))
                existing=protocol("shared-operation inspect",{"role_id":role,"id":wake_id},cfg=cfg)
                if existing:
                    operation=existing["record"]
                    adopted={"SUCCEEDED":"ACCEPTED","NOT_APPLIED":"NOT_APPLIED"}.get(operation["state"],"UNKNOWN")
                    with db:db.execute("UPDATE wakes SET status=?,intent=?,result=? WHERE id=?",(adopted,json.dumps(operation["intent"],sort_keys=True),json.dumps(operation.get("resolution")),wake_id))
                    return {"status":"unknown-no-retry" if adopted=="UNKNOWN" else "coalesced-authoritative","wake_id":wake_id,"processed":False,"handled":False}
                protocol("shared-operation intent",{"snapshot":current,"id":wake_id,"intent":intent},cfg=cfg)
                with db:db.execute("UPDATE wakes SET status='UNKNOWN' WHERE id=?",(wake_id,))
                fresh=protocol("role get",{"role_id":role},cfg=cfg)
                if fresh!=current:
                    # Definitely no native send. Resolve only the operation ledger;
                    # this is not an automatic retry or a role grant.
                    protocol("shared-operation reconcile",{"snapshot":fresh,"id":wake_id,"state":"NOT_APPLIED","result":None,"evidence":{"before_send":"role changed"}},cfg=cfg)
                    with db:db.execute("UPDATE wakes SET status='NOT_APPLIED' WHERE id=?",(wake_id,))
                    return {"status":"refused-replaced","wake_id":wake_id,"processed":False,"handled":False}
                prompt=_wake_prompt(role,report_ids,peer_ids)
                started=time.monotonic()
                if use_peer_ws:
                    try:
                        reply,_=ws.rpc(
                            {
                                "type":"send_agent_message_request",
                                "agentId":target,
                                "text":prompt,
                                "activeTurnBehavior":"queue",
                                "unarchive":False,
                                "messageId":wake_id,
                            },
                            expected_type="send_agent_message_response",
                            timeout=10,
                            raise_on_error=False,
                        )
                    except Exception:  # noqa: BLE001 - unconfirmed WS send outcome stays unknown-no-retry
                        return {"status":"unknown-no-retry","wake_id":wake_id,"processed":False,"handled":False}
                    if _is_definite_pre_enqueue_refusal(reply,target):
                        # Server positively refused delivery before enqueueing (e.g. concurrent archive with unarchive:false).
                        try:
                            protocol("shared-operation reconcile",{"snapshot":current,"id":wake_id,"state":"NOT_APPLIED","result":None,"evidence":{"native_rejected":"accepted_false","wake_id":wake_id}},cfg=cfg)
                        except Exception:  # noqa: BLE001 - unconfirmed ledger reconciliation stays unknown-no-retry
                            return {"status":"unknown-no-retry","wake_id":wake_id,"processed":False,"handled":False}
                        with db:db.execute("UPDATE wakes SET status='REARMED_NOT_APPLIED',result=? WHERE id=?",(json.dumps({"native_rejected":"accepted_false"}),wake_id))
                        return {"status":"refused-target","wake_id":wake_id,"processed":False,"handled":False}
                    if not (isinstance(reply,dict) and reply.get("accepted") is True and reply.get("agentId")==target and reply.get("deliveryStatus") in ("queued","sent","completed")):
                        return {"status":"unknown-no-retry","wake_id":wake_id,"processed":False,"handled":False}
                    native_status=reply["deliveryStatus"]
                else:
                    try:
                        answer=native_call(["send", "--json", "--no-wait", "--behavior", "queue", target, "--prompt", prompt])
                        if answer.get("status") not in ("queued","sent","completed"):raise CoordinationError("WAKE_NATIVE_OUTCOME_UNKNOWN")
                    except Exception:  # noqa: BLE001 - an unconfirmed wake send is reported unknown-no-retry and never retried
                        return {"status":"unknown-no-retry","wake_id":wake_id,"processed":False,"handled":False}
                    native_status=answer["status"]
                receipt={"native_status":native_status}
                with db:db.execute("UPDATE wakes SET status='ACCEPTED_UNCONFIRMED',result=? WHERE id=?",(json.dumps(receipt),wake_id))
                metric("inbox wake",time.monotonic()-started,len(prompt.encode()),0,wake_calls=1)
                try:
                    protocol("shared-operation reconcile",{"snapshot":current,"id":wake_id,"state":"SUCCEEDED","result":receipt,"evidence":{"native_acceptance":native_status,"wake_id":wake_id}},cfg=cfg)
                except Exception:return {"status":"accepted-ledger-unknown","wake_id":wake_id,"processed":False,"handled":False}  # noqa: BLE001 - an unconfirmed ledger write after an accepted send is reported accepted-ledger-unknown
                with db:db.execute("UPDATE wakes SET status='ACCEPTED' WHERE id=?",(wake_id,))
                return {"status":"accepted","wake_id":wake_id,"native_status":native_status,"processed":False,"handled":False}
        finally:db.close()

def reconcile(cfg,request,*,protocol=call):
    if request.get("state") not in ("SUCCEEDED","NOT_APPLIED") or not request.get("evidence"):
        raise CoordinationError("WAKE_ENDPOINT_EVIDENCE_REQUIRED")
    with _sibling("ade_coord_resources").admission(Path(cfg["state_dir"])):
        db=database(cfg)
        try:
            db.row_factory=sqlite3.Row
            found=db.execute("SELECT * FROM wakes WHERE id=?",(request["wake_id"],)).fetchone()
            if not found:raise CoordinationError("UNKNOWN_WAKE_ID")
            row=dict(found);current=protocol("role get",{"role_id":row["role"]},cfg=cfg)
            owner=current["record"]["owner"]
            if owner["host"]!=cfg["identity"]["host"] or owner["server"]!=cfg["identity"]["server"]:
                raise CoordinationError("REMOTE_WAKE_RECONCILIATION_REQUIRED")
            if os.environ.get("PASEO_AGENT_ID") and owner["agent"]!=os.environ["PASEO_AGENT_ID"]:
                raise CoordinationError("CURRENT_WAKE_RECONCILIATION_OWNER_REQUIRED")
            existing=protocol("shared-operation inspect",{"role_id":row["role"],"id":row["id"]},cfg=cfg)
            if existing:
                if existing["record"]["state"]!="UNKNOWN":
                    if existing["record"]["state"]!=request["state"]:
                        raise CoordinationError("IMMUTABLE_WAKE_ENDPOINT_RESULT")
                    request={**request,"result":existing["record"]["resolution"]["result"],"evidence":existing["record"]["resolution"]["evidence"]}
                else:
                    protocol("shared-operation reconcile",{"snapshot":current,"id":row["id"],"state":request["state"],"result":request.get("result"),"evidence":request["evidence"]},cfg=cfg)
            elif row["status"]!="RESERVED" or request["state"]!="NOT_APPLIED":
                raise CoordinationError("WAKE_AUTHORITATIVE_INTENT_MISSING")
            state="ACCEPTED" if request["state"]=="SUCCEEDED" else ("REARMED_NOT_APPLIED" if request.get("rearm") is True else "NOT_APPLIED")
            with db:db.execute("UPDATE wakes SET status=?,result=? WHERE id=?",(state,json.dumps({"result":request.get("result"),"evidence":request["evidence"]}),row["id"]))
            return {"wake_id":row["id"],"status":state,"processed":False}
        finally:db.close()


def reconcile_epoch_for_recovery(cfg, role, prior_epoch, evidence, *, protocol=call, _under_admission=False):
    """External recovery reconciliation of unresolved wake attempts for a dead/errored owner."""
    if not evidence:
        raise CoordinationError("WAKE_ENDPOINT_EVIDENCE_REQUIRED")
    lock_ctx = contextlib.nullcontext() if _under_admission else _sibling("ade_coord_resources").admission(Path(cfg["state_dir"]))
    with lock_ctx:
        db = database(cfg)
        reconciled = []
        try:
            rows = [
                row for row in _rows(db, role)
                if row["generation"] == cfg["generation"]
                and row["epoch"] <= prior_epoch
                and row["status"] in ("RESERVED", "UNKNOWN", "ACCEPTED_UNCONFIRMED")
            ]
            if not rows:
                return {"reconciled": []}
            current = protocol("role get", {"role_id": role}, cfg=cfg)
            for row in rows:
                target_state = "SUCCEEDED" if row["status"] == "ACCEPTED_UNCONFIRMED" else "NOT_APPLIED"
                stored_result = json.loads(row["result"]) if row.get("result") else None
                existing = protocol("shared-operation inspect", {"role_id": role, "id": row["id"]}, cfg=cfg)
                if existing:
                    op_state = existing["record"]["state"]
                    if op_state == "UNKNOWN":
                        protocol(
                            "shared-operation reconcile",
                            {"snapshot": current, "id": row["id"], "state": target_state, "result": stored_result, "evidence": evidence},
                            cfg=cfg,
                        )
                        final_local = "ACCEPTED" if target_state == "SUCCEEDED" else "NOT_APPLIED"
                        final_payload = {"result": stored_result, "evidence": evidence}
                    else:
                        final_local = "ACCEPTED" if op_state == "SUCCEEDED" else "NOT_APPLIED"
                        final_payload = existing["record"].get("resolution")
                else:
                    final_local = "NOT_APPLIED"
                    final_payload = {"result": None, "evidence": evidence}
                with db:
                    db.execute("UPDATE wakes SET status=?,result=? WHERE id=?", (final_local, json.dumps(final_payload), row["id"]))
                reconciled.append(row["id"])
            return {"reconciled": reconciled}
        finally:
            db.close()
