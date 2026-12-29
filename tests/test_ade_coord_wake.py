"""Synthetic native wake transport; real broker fencing is covered in Node CI."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"bin"))
from ade_coord import CoordinationError
from ade_coord_wake import wake,reconcile,status,blockers

class WakeTests(unittest.TestCase):
    def setUp(self):
        # `reconcile` refuses a caller whose PASEO_AGENT_ID is not the role owner. Every Paseo agent session exports one,
        # CI none (issue 1163): drop it, so the result never depends on who runs the suite. The owner check has its own test.
        env=mock.patch.dict(os.environ);env.start();self.addCleanup(env.stop)
        os.environ.pop("PASEO_AGENT_ID",None)

    def fixture(self,root):
        cfg={"generation":"g","state_dir":str(root),"identity":{"host":"h","server":"s"},"roles":{"r":{"wake":True}}}
        state={"role":{"revision":1,"record":{"role_id":"r","generation":"g","state":"active","owner":{"host":"h","server":"s","agent":"a"},"ownership_epoch":1}},"pending":[{"revision":10,"record":{"report":{"message_id":"one"}}}],"peer_pending":[],"peer_meta":None,"peer_meta_error":None,"ops":{},"mode":"busy","calls":0,"delivered":0,"gets":0,"prompts":[],"targets":[],"ws_requests":[],"archive_guard":True,"system_origin":True,"ws_calls":0}
        def protocol(command,request,**kwargs):
            if command=="role get":
                state["gets"]+=1
                return copy.deepcopy(state["role"])
            if command=="inbox list":return copy.deepcopy(state["pending"])
            if command=="peer-message list":
                raise AssertionError("wake must use metadata-only peer-message list-meta, never peer-message list")
            if command=="peer-message list-meta":
                if state["peer_meta_error"]:
                    raise CoordinationError(state["peer_meta_error"])
                if state["peer_meta"] is not None:
                    return copy.deepcopy(state["peer_meta"])
                items=[{"message_id":row["record"]["message"]["message_id"],"revision":row["revision"]} for row in state["peer_pending"]]
                items.sort(key=lambda r:r["revision"])
                limit=request.get("limit") or 64
                return {
                    "role_id":"r",
                    "total_pending":len(items),
                    "highwater":items[-1]["revision"] if items else 0,
                    "truncated":len(items)>limit,
                    "items":items[:limit],
                }
            if command=="shared-operation inspect":return copy.deepcopy(state["ops"].get(request["id"]))
            if command=="shared-operation intent":
                state["ops"][request["id"]]={"revision":20,"record":{"state":"UNKNOWN","intent":request["intent"]}};return state["ops"][request["id"]]
            if command=="shared-operation reconcile":
                row=state["ops"][request["id"]];row["record"].update(state=request["state"],resolution={"result":request["result"],"evidence":request["evidence"]});return row
            raise AssertionError(command)
        def native(argv):
            if argv[:2]==["daemon","status"]:
                if state["mode"]=="daemon-down":raise CoordinationError("WAKE_NATIVE_OUTCOME_UNKNOWN")
                return {"serverId":"wrong" if state["mode"]=="wrong-server" else "s"}
            if argv[:2]==["agent","inspect"]:
                if state["mode"]=="missing":raise CoordinationError("WAKE_NATIVE_OUTCOME_UNKNOWN")
                perms=[{"id":"perm-1"}] if state["mode"]=="pending-perm" else []
                return {"Id":state["role"]["record"]["owner"]["agent"],"Archived":state["mode"]=="archived","Status":"running" if state["mode"]=="busy" else "idle","PendingPermissions":perms}
            if argv[0]=="send":
                state["calls"]+=1
                state["targets"].append(argv[argv.index("--prompt")-1])
                state["prompts"].append(argv[argv.index("--prompt")+1])
                if state["mode"]=="unknown":raise CoordinationError("UNKNOWN")
                state["delivered"]+=1;return {"status":"queued"}
            raise AssertionError(argv)
        return cfg,state,protocol,native

    def _ws_factory(self,state):
        class FakeWs:
            def __enter__(self):
                # Mirror real WsClient.__enter__(), which performs the connect/handshake on entry.
                self.connect()
                return self
            def __exit__(self,*_):return None
            def connect(self):
                if state["mode"]=="daemon-down":raise OSError("ws down")
                return {
                    "serverId":"wrong" if state["mode"]=="wrong-server" else "s",
                    "features":{
                        "nonAgentMessageQueueArchiveGuard":state["archive_guard"],
                        "systemMessageOrigin":state["system_origin"],
                    },
                }
            def fetch_agent(self,aid,timeout=None):
                if state["mode"]=="missing":raise LookupError("missing")
                perms=[{"id":"perm-1"}] if state["mode"]=="pending-perm" else []
                return {"id":state["role"]["record"]["owner"]["agent"],"archivedAt":"2026-12-29T00:00:00Z" if state["mode"]=="archived" else None,"status":"running" if state["mode"]=="busy" else "idle","pendingPermissions":perms}
            def rpc(self,msg,expected_type=None,timeout=None,raise_on_error=True):
                state["ws_calls"]+=1
                state["ws_requests"].append(copy.deepcopy(msg))
                # Peer wakes must strictly use admitted Fork 15 system-origin (no unarchive, no sourceAgentId).
                if msg.get("activeTurnBehavior")!="queue" or msg.get("sourceOrigin")!="ade:coord-wake" or "unarchive" in msg or "sourceAgentId" in msg:
                    raise AssertionError(f"invalid Fork 15 system-origin send_agent_message_request: {msg}")
                if state["mode"]=="archive-race":
                    payload={"agentId":msg["agentId"],"accepted":False,"error":f"Agent {msg['agentId']} is archived"}
                    if raise_on_error:
                        raise RuntimeError(payload["error"])
                    return payload,[]
                if state["mode"]=="ambiguous-reject":
                    payload={"agentId":msg["agentId"],"accepted":False,"error":"post-enqueue flush failed"}
                    if raise_on_error:
                        raise RuntimeError(payload["error"])
                    return payload,[]
                if state["mode"]=="unknown":
                    raise OSError("ws dropped")
                state["calls"]+=1
                state["targets"].append(msg["agentId"])
                state["prompts"].append(msg["text"])
                state["delivered"]+=1
                return {"agentId":msg["agentId"],"accepted":True,"deliveryStatus":"queued","messageId":msg["messageId"]},[]
        return FakeWs

    def test_busy_delays_restart_coalesces_deletions_do_not_wake_and_epoch_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"deferred-busy")
            state["mode"]="idle";self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"accepted")
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"coalesced");self.assertEqual(state["calls"],1)
            state["pending"]=[{"revision":9,"record":{"report":{"message_id":"older"}}}]
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"coalesced")
            state["role"]["record"]["ownership_epoch"]=2;state["role"]["record"]["owner"]["agent"]="b"
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"accepted");self.assertEqual(state["calls"],2)
            state["pending"]=[{"revision":11,"record":{"report":{"message_id":"new"}}}]
            state["mode"]="archived";self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"refused-target")
            state["mode"]="wrong-server";self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"refused-daemon");self.assertEqual(state["calls"],2)

    def test_unknown_does_not_retry_and_blocks_handoff_until_endpoint_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="unknown"
            result=wake(cfg,"r",protocol=protocol,native_call=native);self.assertEqual(result["status"],"unknown-no-retry")
            self.assertEqual(blockers(cfg,"r",1),[result["wake_id"]]);state["mode"]="idle"
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"coalesced");self.assertEqual(state["calls"],1)
            reconcile(cfg,{"wake_id":result["wake_id"],"state":"SUCCEEDED","result":{"native_status":"queued"},"evidence":{"endpoint":"confirmed enqueue"}},protocol=protocol)
            self.assertEqual(blockers(cfg,"r",1),[])
            with self.assertRaises(CoordinationError):reconcile(cfg,{"wake_id":result["wake_id"],"state":"NOT_APPLIED","evidence":{"endpoint":"contradiction"}},protocol=protocol)
            self.assertEqual(state["calls"],1)

    def test_explicit_not_applied_rearm_preserves_history_and_one_actual_notification(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="unknown"
            first=wake(cfg,"r",protocol=protocol,native_call=native)
            reconcile(cfg,{"wake_id":first["wake_id"],"state":"NOT_APPLIED","result":None,"evidence":{"endpoint":"verified no enqueue"},"rearm":True},protocol=protocol)
            state["mode"]="idle";second=wake(cfg,"r",protocol=protocol,native_call=native)
            self.assertNotEqual(first["wake_id"],second["wake_id"]);self.assertEqual(state["delivered"],1);self.assertEqual(len(status(cfg,"r")),2)

    def test_reconcile_inside_an_agent_session_requires_the_current_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="unknown"
            first=wake(cfg,"r",protocol=protocol,native_call=native)
            request={"wake_id":first["wake_id"],"state":"SUCCEEDED","result":{"native_status":"queued"},"evidence":{"endpoint":"confirmed enqueue"}}
            os.environ["PASEO_AGENT_ID"]="someone-else"
            with self.assertRaisesRegex(CoordinationError,"CURRENT_WAKE_RECONCILIATION_OWNER_REQUIRED"):reconcile(cfg,request,protocol=protocol)
            self.assertEqual(blockers(cfg,"r",1),[first["wake_id"]])
            os.environ["PASEO_AGENT_ID"]=state["role"]["record"]["owner"]["agent"]
            reconcile(cfg,request,protocol=protocol);self.assertEqual(blockers(cfg,"r",1),[])

    def test_replaced_owner_before_send_is_fenced_without_notification(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="idle"
            def replaced(command,request,**kwargs):
                if command=="role get" and state["gets"]==1:
                    state["role"]["revision"]=2;state["role"]["record"]["ownership_epoch"]=2;state["role"]["record"]["owner"]["agent"]="b"
                return protocol(command,request,**kwargs)
            self.assertEqual(wake(cfg,"r",protocol=replaced,native_call=native)["status"],"refused-replaced");self.assertEqual(state["calls"],0)

    def test_peer_message_wake_omits_body_dedups_and_handles_delayed_recovery_and_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            ws_factory=self._ws_factory(state)
            admitted=lambda _sid:True
            secret_body="CONFIDENTIAL_PEER_BODY_MUST_NOT_ENTER_WAKE_PROMPT"
            secret_subj="CONFIDENTIAL_PEER_SUBJECT"
            state["pending"]=[]
            state["peer_pending"]=[{
                "revision":14,
                "record":{
                    "generation":"g",
                    "message":{
                        "role_id":"r",
                        "message_id":"peer-msg-1",
                        "body":secret_body,
                        "subject":secret_subj,
                    },
                },
            }]
            # Daemon lacking Fork 15 systemMessageOrigin OR archive guard refuses without burning wake state.
            state["mode"]="idle"
            for guard_flag,origin_flag in ((False,True),(True,False),(False,False)):
                state["archive_guard"]=guard_flag
                state["system_origin"]=origin_flag
                res_unsupported=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=admitted)
                self.assertEqual(res_unsupported["status"],"refused-system-origin-unsupported")
                self.assertFalse(res_unsupported["handled"])
                self.assertEqual(status(cfg,"r"),[])
            state["archive_guard"]=True
            state["system_origin"]=True

            # Unavailable daemon, missing session, archived session, busy, and pending permission all refuse without burning wake state.
            for mode,expected in (
                ("daemon-down","refused-daemon"),
                ("wrong-server","refused-daemon"),
                ("missing","refused-target"),
                ("archived","refused-target"),
                ("busy","deferred-busy"),
                ("pending-perm","deferred-busy"),
            ):
                state["mode"]=mode
                res=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=admitted)
                self.assertEqual(res["status"],expected)
                self.assertFalse(res["handled"])
            self.assertEqual(state["calls"],0)
            self.assertEqual(status(cfg,"r"),[])

            # Archive race on Fork 15 system-origin send (sourceOrigin implies no unarchive -> accepted:false):
            # reconciles NOT_APPLIED, leaves no handoff blocker, and keeps message replayable!
            state["mode"]="archive-race"
            res_race=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=admitted)
            self.assertEqual(res_race["status"],"refused-target")
            self.assertFalse(res_race["handled"])
            self.assertEqual(blockers(cfg,"r",1),[])
            self.assertEqual(state["calls"],0)
            self.assertEqual(state["ws_requests"][-1]["activeTurnBehavior"],"queue")
            self.assertEqual(state["ws_requests"][-1]["sourceOrigin"],"ade:coord-wake")
            self.assertNotIn("unarchive",state["ws_requests"][-1])
            self.assertNotIn("sourceAgentId",state["ws_requests"][-1])

            # Delayed recovery: active owner becomes idle -> wakes once via Fork 15 system-origin with zero body leakage.
            state["mode"]="idle"
            res=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=admitted)
            self.assertEqual(res["status"],"accepted")
            self.assertEqual(res["wake_mode"],"system-origin")
            self.assertFalse(res["processed"])
            self.assertFalse(res["handled"])
            self.assertEqual(state["calls"],1)
            self.assertEqual(state["targets"][-1],"a")
            self.assertEqual(state["ws_requests"][-1]["activeTurnBehavior"],"queue")
            self.assertEqual(state["ws_requests"][-1]["sourceOrigin"],"ade:coord-wake")
            self.assertNotIn("unarchive",state["ws_requests"][-1])
            self.assertNotIn("sourceAgentId",state["ws_requests"][-1])
            prompt=state["prompts"][-1]
            self.assertNotIn(secret_body,prompt)
            self.assertNotIn(secret_subj,prompt)
            self.assertIn("bin/ade-coord peer-message pull",prompt)
            self.assertIn("bin/ade-coord peer-message ack",prompt)
            intent=state["ops"][res["wake_id"]]["record"]["intent"]
            self.assertEqual(intent["peer_messages"],["peer-msg-1"])
            self.assertNotIn(secret_body,str(intent))

            # Duplicate send retains same revision -> coalesced with zero extra wakes.
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=admitted)["status"],"coalesced")
            self.assertEqual(state["calls"],1)

            # Owner transfer / handoff (epoch 2): unhandled peer message wakes new owner b.
            state["role"]["revision"]=2
            state["role"]["record"]["ownership_epoch"]=2
            state["role"]["record"]["owner"]["agent"]="b"
            res2=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=admitted)
            self.assertEqual(res2["status"],"accepted")
            self.assertEqual(state["calls"],2)
            self.assertEqual(state["targets"][-1],"b")

            # After explicit ack clears peer_pending, wake reports empty.
            state["peer_pending"]=[]
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=admitted)["status"],"empty")

    def test_combined_reports_and_peer_messages_wake_prompt_guides_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            ws_factory=self._ws_factory(state)
            state["mode"]="idle"
            state["peer_pending"]=[{
                "revision":15,
                "record":{"generation":"g","message":{"role_id":"r","message_id":"peer-msg-2","body":"SECRET_COMBINED_BODY"}},
            }]
            res=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:True)
            self.assertEqual(res["status"],"accepted")
            self.assertEqual(res["wake_mode"],"system-origin")
            prompt=state["prompts"][-1]
            self.assertIn("inbox pull",prompt)
            self.assertIn("peer-message pull",prompt)
            self.assertIn("peer-message ack",prompt)
            self.assertNotIn("SECRET_COMBINED_BODY",prompt)
            self.assertEqual(state["ws_requests"][-1]["activeTurnBehavior"],"queue")
            self.assertEqual(state["ws_requests"][-1]["sourceOrigin"],"ade:coord-wake")
            self.assertNotIn("unarchive",state["ws_requests"][-1])

    def test_report_only_wake_preserves_cli_path_without_opening_ws(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            state["mode"]="idle"
            def fail_ws():
                raise AssertionError("report-only wake must not open peer WS")
            res=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=fail_ws)
            self.assertEqual(res["status"],"accepted")
            self.assertEqual(state["calls"],1)

    def test_peer_wake_ambiguous_rejected_response_fails_closed_as_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            ws_factory=self._ws_factory(state)
            state["pending"]=[]
            state["peer_pending"]=[{
                "revision":14,
                "record":{"generation":"g","message":{"role_id":"r","message_id":"peer-msg-ambig","body":"SECRET"}},
            }]
            state["mode"]="ambiguous-reject"
            res=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:True)
            self.assertEqual(res["status"],"unknown-no-retry")
            self.assertEqual(blockers(cfg,"r",1),[res["wake_id"]])
            self.assertEqual(state["ops"][res["wake_id"]]["record"]["state"],"UNKNOWN")

    def test_peer_wake_selector_protections_server_id_attestation_and_no_fork13_fallback(self):
        import socket
        import ade_send_origin
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            ws_factory=self._ws_factory(state)
            state["pending"]=[]
            state["peer_pending"]=[{
                "revision":22,
                "record":{"generation":"g","message":{"role_id":"r","message_id":"peer-f15-1","body":"SECRET"}},
            }]
            state["mode"]="idle"
            state["system_origin"]=True
            state["archive_guard"]=True

            tmp_cfg=Path(tmp)/"ade.toml"
            tmp_cfg.write_text('[messaging]\nsystem_origin_hosts = ["phys-host"]\n',encoding="utf-8")
            paseo_home=Path(tmp)/"paseo-home"
            paseo_home.mkdir()
            (paseo_home/"server-id").write_text("s\n",encoding="utf-8")

            clean_env={"PASEO_HOME":str(paseo_home)}
            with (
                mock.patch.object(ade_send_origin,"CONFIG_PATH",tmp_cfg),
                mock.patch.object(socket,"gethostname",return_value="phys-host.local"),
                mock.patch.dict(os.environ,clean_env,clear=False),
            ):
                for k in ("ADE_PASEO_URL","PASEO_HOST","ADE_SEND_ORIGIN_OFF"):
                    os.environ.pop(k,None)

                # 1. ADE_PASEO_URL override rejected BEFORE opening WS!
                def fail_ws():
                    raise AssertionError("override must refuse before opening WS")
                with mock.patch.dict(os.environ,{"ADE_PASEO_URL":"ws://127.0.0.1:9999/ws"},clear=False):
                    r_url=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=fail_ws)
                    self.assertEqual(r_url["status"],"refused-system-origin-unsupported")

                # 2. PASEO_HOST override rejected BEFORE opening WS!
                with mock.patch.dict(os.environ,{"PASEO_HOST":"phys-host"},clear=False):
                    r_host=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=fail_ws)
                    self.assertEqual(r_host["status"],"refused-system-origin-unsupported")

                # 3. ADE_SEND_ORIGIN_OFF rejected!
                with mock.patch.dict(os.environ,{"ADE_SEND_ORIGIN_OFF":"1"},clear=False):
                    r_off=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=fail_ws)
                    self.assertEqual(r_off["status"],"refused-system-origin-unsupported")

                # 4. Mismatched PASEO_HOME/server-id rejected!
                (paseo_home/"server-id").write_text("wrong-server\n",encoding="utf-8")
                r_sid=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory)
                self.assertEqual(r_sid["status"],"refused-system-origin-unsupported")
                self.assertEqual(state["calls"],0)
                (paseo_home/"server-id").write_text("s\n",encoding="utf-8")

                # 5. Unadmitted physical host rejected (NO Fork 13 human-queue fallback)!
                tmp_cfg.write_text('[messaging]\nsystem_origin_hosts = ["other-host"]\n',encoding="utf-8")
                r_unadm=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory)
                self.assertEqual(r_unadm["status"],"refused-system-origin-unsupported")
                self.assertEqual(state["calls"],0)
                self.assertEqual(status(cfg,"r"),[])

                # 6. Physical host admitted + attested server-id + Fork 15 capabilities -> succeeds via system-origin!
                tmp_cfg.write_text('[messaging]\nsystem_origin_hosts = ["phys-host"]\n',encoding="utf-8")
                r_ok=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory)
                self.assertEqual(r_ok["status"],"accepted")
                self.assertEqual(r_ok["wake_mode"],"system-origin")
                req15=state["ws_requests"][-1]
                self.assertEqual(req15["sourceOrigin"],"ade:coord-wake")
                self.assertNotIn("unarchive",req15)
                self.assertNotIn("sourceAgentId",req15)
                self.assertEqual(req15["activeTurnBehavior"],"queue")

    def test_mixed_backlog_preserves_report_only_cli_wake_when_peer_system_origin_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            ws_factory=self._ws_factory(state)
            state["mode"]="idle"
            # Peer message revision (8) is LOWER than worker report revision (10) to prove
            # report-only wake does not swallow the deferred peer message's highwater!
            state["pending"]=[{"revision":10,"record":{"report":{"message_id":"rep-1"}}}]
            state["peer_pending"]=[{
                "revision":8,
                "record":{"generation":"g","message":{"role_id":"r","message_id":"peer-mixed-1","body":"SECRET"}},
            }]
            state["system_origin"]=False
            state["archive_guard"]=True

            # 1. Mixed backlog on Fork 13 / unadmitted host -> report-only CLI wake STILL succeeds!
            res1=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:False)
            self.assertEqual(res1["status"],"accepted")
            self.assertTrue(res1.get("peer_wake_deferred"))
            self.assertNotIn("wake_mode",res1)
            self.assertEqual(state["calls"],1)
            self.assertEqual(state["ws_calls"],0)
            self.assertNotIn("peer-message pull",state["prompts"][-1])
            intent1=state["ops"][res1["wake_id"]]["record"]["intent"]
            self.assertEqual(intent1["reports"],["rep-1"])
            self.assertNotIn("peer_messages",intent1)

            # 2. Retry while still unadmitted does NOT duplicate the report wake; keeps peer deferred!
            res2=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:False)
            self.assertEqual(res2["status"],"refused-system-origin-unsupported")
            self.assertEqual(state["calls"],1)

            # 3. Once Fork 15 system-origin becomes admitted, deferred peer message at rev 8 wakes!
            state["system_origin"]=True
            res3=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:True)
            self.assertEqual(res3["status"],"accepted")
            self.assertEqual(res3["wake_mode"],"system-origin")
            self.assertEqual(state["calls"],2)
            self.assertIn("peer-message pull",state["prompts"][-1])

            # 4. New worker report at rev 20 while peer remains at rev 8 takes report-only CLI path without opening WS!
            state["pending"]=[{"revision":20,"record":{"report":{"message_id":"rep-2"}}}]
            def fail_ws():
                raise AssertionError("report-only follow-up must not open WS when peer highwater is unchanged")
            res4=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=fail_ws,host_admitted=lambda _sid:True)
            self.assertEqual(res4["status"],"accepted")
            self.assertEqual(state["calls"],3)
            self.assertNotIn("peer-message pull",state["prompts"][-1])

            # 5. WS connection failure in mixed backlog (new report rev 30 + new peer rev 25) still wakes report via CLI!
            state["pending"]=[{"revision":30,"record":{"report":{"message_id":"rep-3"}}}]
            state["peer_pending"].append({
                "revision":25,
                "record":{"generation":"g","message":{"role_id":"r","message_id":"peer-mixed-2","body":"SECRET2"}},
            })
            state["mode"]="daemon-down"
            # native_call needs idle daemon even though WS connect fails:
            def idle_native(argv):
                if argv[:2]==["daemon","status"]:return {"serverId":"s"}
                if argv[:2]==["agent","inspect"]:return {"Id":"a","Archived":False,"Status":"idle","PendingPermissions":[]}
                if argv[0]=="send":
                    state["calls"]+=1;state["prompts"].append(argv[argv.index("--prompt")+1]);return {"status":"queued"}
                raise AssertionError(argv)
            res5=wake(cfg,"r",protocol=protocol,native_call=idle_native,ws_factory=ws_factory,host_admitted=lambda _sid:True)
            self.assertEqual(res5["status"],"accepted")
            self.assertTrue(res5.get("peer_wake_deferred"))
            self.assertEqual(state["calls"],4)
            self.assertNotIn("peer-message pull",state["prompts"][-1])

    def test_peer_query_failure_keeps_report_wakes_viable_and_defers_peer_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            state["mode"]="idle"
            state["peer_meta_error"]="UNKNOWN_COORDINATION_OUTCOME"
            # Report pending + peer query failed -> report wake STILL succeeds and flags peer_query_degraded!
            res=wake(cfg,"r",protocol=protocol,native_call=native)
            self.assertEqual(res["status"],"accepted")
            self.assertTrue(res.get("peer_query_degraded"))
            self.assertEqual(state["calls"],1)

            # Peer-only (no reports) + peer query failed -> verified pre-send deferral with no wake row!
            state["pending"]=[]
            res2=wake(cfg,"r",protocol=protocol,native_call=native)
            self.assertEqual(res2["status"],"deferred-peer-query")
            self.assertEqual(len(status(cfg,"r")),1)

    def test_same_owner_revision_change_before_send_rearms_instead_of_coalescing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            ws_factory=self._ws_factory(state)
            state["pending"]=[]
            state["peer_pending"]=[{
                "revision":30,
                "record":{"generation":"g","message":{"role_id":"r","message_id":"peer-rev-1","body":"SECRET"}},
            }]
            state["mode"]="idle"
            def rev_bump_once(command,request,**kwargs):
                if command=="role get" and state["gets"]==1:
                    # Same active owner & epoch, only role revision bumped before send!
                    state["role"]["revision"]=2
                return protocol(command,request,**kwargs)
            first=wake(cfg,"r",protocol=rev_bump_once,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:True)
            self.assertEqual(first["status"],"refused-replaced")
            self.assertEqual(state["calls"],0)
            self.assertEqual(status(cfg,"r")[0]["status"],"REARMED_NOT_APPLIED")
            # Next retry for the same owner & epoch MUST wake (not coalesce against its own aborted attempt!).
            second=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:True)
            self.assertEqual(second["status"],"accepted")
            self.assertEqual(state["calls"],1)

    def test_backlogged_metadata_wake_uses_bounded_ids_and_total_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            ws_factory=self._ws_factory(state)
            state["pending"]=[]
            state["mode"]="idle"
            state["peer_meta"]={
                "role_id":"r",
                "total_pending":250,
                "highwater":999,
                "truncated":True,
                "items":[{"message_id":f"m-{i:03d}","revision":700+i} for i in range(64)],
            }
            res=wake(cfg,"r",protocol=protocol,native_call=native,ws_factory=ws_factory,host_admitted=lambda _sid:True)
            self.assertEqual(res["status"],"accepted")
            self.assertIn("250 pending message(s)",state["prompts"][-1])
            intent=state["ops"][res["wake_id"]]["record"]["intent"]
            self.assertEqual(len(intent["peer_messages"]),64)
            self.assertEqual(intent["peer_total"],250)
            self.assertTrue(intent["peer_truncated"])

if __name__=="__main__":unittest.main()
