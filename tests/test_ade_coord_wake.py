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
        state={"role":{"revision":1,"record":{"role_id":"r","generation":"g","state":"active","owner":{"host":"h","server":"s","agent":"a"},"ownership_epoch":1}},"pending":[{"revision":10,"record":{"report":{"message_id":"one"}}}],"peer_pending":[],"ops":{},"mode":"busy","calls":0,"delivered":0,"gets":0,"prompts":[],"targets":[]}
        def protocol(command,request,**kwargs):
            if command=="role get":
                state["gets"]+=1
                return copy.deepcopy(state["role"])
            if command=="inbox list":return copy.deepcopy(state["pending"])
            if command=="peer-message list":return copy.deepcopy(state["peer_pending"])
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
            # Unavailable daemon, missing session, archived session, busy, and pending permission all refuse without burning wake state.
            for mode,expected in (
                ("daemon-down","refused-daemon"),
                ("missing","refused-target"),
                ("archived","refused-target"),
                ("busy","deferred-busy"),
                ("pending-perm","deferred-busy"),
            ):
                state["mode"]=mode
                res=wake(cfg,"r",protocol=protocol,native_call=native)
                self.assertEqual(res["status"],expected)
                self.assertFalse(res["handled"])
            self.assertEqual(state["calls"],0)
            self.assertEqual(status(cfg,"r"),[])

            # Delayed recovery: active owner becomes idle -> wakes once with safe guidance and zero body leakage.
            state["mode"]="idle"
            res=wake(cfg,"r",protocol=protocol,native_call=native)
            self.assertEqual(res["status"],"accepted")
            self.assertFalse(res["processed"])
            self.assertFalse(res["handled"])
            self.assertEqual(state["calls"],1)
            self.assertEqual(state["targets"][-1],"a")
            prompt=state["prompts"][-1]
            self.assertNotIn(secret_body,prompt)
            self.assertNotIn(secret_subj,prompt)
            self.assertIn("bin/ade-coord peer-message pull",prompt)
            self.assertIn("bin/ade-coord peer-message ack",prompt)
            intent=next(iter(state["ops"].values()))["record"]["intent"]
            self.assertEqual(intent["peer_messages"],["peer-msg-1"])
            self.assertNotIn(secret_body,str(intent))

            # Duplicate send retains same revision -> coalesced with zero extra wakes.
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"coalesced")
            self.assertEqual(state["calls"],1)

            # Owner transfer / handoff (epoch 2): unhandled peer message wakes new owner b.
            state["role"]["revision"]=2
            state["role"]["record"]["ownership_epoch"]=2
            state["role"]["record"]["owner"]["agent"]="b"
            res2=wake(cfg,"r",protocol=protocol,native_call=native)
            self.assertEqual(res2["status"],"accepted")
            self.assertEqual(state["calls"],2)
            self.assertEqual(state["targets"][-1],"b")

            # After explicit ack clears peer_pending, wake reports empty.
            state["peer_pending"]=[]
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"empty")

    def test_combined_reports_and_peer_messages_wake_prompt_guides_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            state["mode"]="idle"
            state["peer_pending"]=[{
                "revision":15,
                "record":{"generation":"g","message":{"role_id":"r","message_id":"peer-msg-2","body":"SECRET_COMBINED_BODY"}},
            }]
            res=wake(cfg,"r",protocol=protocol,native_call=native)
            self.assertEqual(res["status"],"accepted")
            prompt=state["prompts"][-1]
            self.assertIn("inbox pull",prompt)
            self.assertIn("peer-message pull",prompt)
            self.assertIn("peer-message ack",prompt)
            self.assertNotIn("SECRET_COMBINED_BODY",prompt)

if __name__=="__main__":unittest.main()
