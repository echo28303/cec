#!/usr/bin/env python3
"""Harness boundary tests; synthetic metadata is never native recovery proof."""
import hashlib
import http.server
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("contention_recovery",str(ROOT/"scripts/cec-contention-recovery.py"))
spec = importlib.util.spec_from_loader(loader.name,loader)
C = importlib.util.module_from_spec(spec);sys.modules[loader.name]=C;loader.exec_module(C)

class HarnessBoundaries(unittest.TestCase):
    def temporary(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name);path.chmod(0o700)
        return path

    def test_changed_sources_refuse_before_state_creation(self):
        root = self.temporary()
        census = {}
        for relative in C.SOURCES:
            path = root/relative;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(b"reviewed public source");census[relative]=C.digest(path)
        provenance = {"source_files_sha256":census}
        with patch.object(C,"ROOT",root):
            C.checked_sources(provenance)
            (root/C.SOURCES[-1]).write_bytes(b"changed plan")
            with self.assertRaisesRegex(C.Refused,"SOURCE_CHANGED"):
                C.checked_sources(provenance)
        self.assertFalse((root/".local").exists())

    def test_bad_provenance_paths_and_missing_inputs_fail_closed(self):
        with self.assertRaisesRegex(C.Refused,"AUXILIARY_SOURCE_CENSUS"):
            C.checked_sources({"source_files_sha256":{}})
        census = {name:"a"*64 for name in C.SOURCES}
        census["../outside"]="a"*64
        with patch.object(C,"digest",return_value="a"*64):
            with self.assertRaisesRegex(C.Refused,"SOURCE_CHANGED"):
                C.checked_sources({"source_files_sha256":census})

    def test_api_refusal_cannot_be_treated_as_admission(self):
        refusal = {"ok":False,"code":"RECOVERY_GUARDED","data":None}
        self.assertIs(C.result_value(refusal),refusal)
        for raw in ({"ok":True,"code":None,"data":None},
                    {"ok":True,"code":"RECOVERY_GUARDED","data":{"tx_id_hex":"a"*64}},
                    {"ok":False,"code":None,"data":None},
                    {"ok":True,"code":None,"data":{},"extra":0}):
            with self.subTest(raw=raw),self.assertRaises(C.Refused):
                C.result_value(raw)
        data={"tx_id_hex":"a"*64}
        self.assertIs(C.result_value({"ok":True,"code":None,"data":data}),data)

    def test_native_timer_change_refuses_one_replica(self):
        root=self.temporary();rows=[]
        for index in range(4):
            name=f"v{index:03d}";home=root/name
            (home/"config").mkdir(parents=True)
            endpoint=f"127.0.0.1:{20000+index}"
            (home/"config/config.toml").write_text(
                '[consensus]\ntimeout_commit="15000ms"\ncreate_empty_blocks_interval="15000ms"\n'
                f'[rpc]\nladdr="tcp://{endpoint}"\n')
            rows.append(dict(engine_home=name,engine_rpc=endpoint,api_address=endpoint))
        run=types.SimpleNamespace(path=root,manifest=dict(validators=rows,mode="cec",
            resources={"checkpoint_interval_ms":15000},guarded_engine={"version":1}))
        C.timers(run)
        changed=root/rows[-1]["engine_home"]/"config/config.toml"
        changed.write_text(changed.read_text().replace('timeout_commit="15000ms"','timeout_commit="1000ms"'))
        with self.assertRaisesRegex(C.Refused,"NATIVE_TIMER_CHANGED"):
            C.timers(run)

    def experiment(self):
        root=self.temporary();experiment=object.__new__(C.Experiment)
        run=types.SimpleNamespace(manifest={"run_id":"public-test-run","code_commit":"b"*40},manifest_hash="a"*64,
                                  start=Mock(return_value={"ready":True}),stop=Mock(),
                                  processes=Mock(return_value=[]),check_process=Mock(return_value=False),save_processes=Mock())
        experiment.run=run;experiment.directory=root
        experiment.commands=[];experiment.scenarios={}
        experiment.fixture=Mock(return_value=({"status":"PASS"},root/"context.json"))
        return experiment

    def test_failed_scenario_stops_later_work_and_retains_failure(self):
        experiment=self.experiment();events=[]
        def pass_a():
            events.append("A");experiment.scenarios["A"]={"status":"PASS"}
        experiment.scenario_a=pass_a
        def fail():
            events.append("B");raise C.Refused("TEST_RETAINED_FAILURE")
        experiment.scenario_b=fail;experiment.scenario_c=lambda:events.append("C")
        result=experiment.execute()
        self.assertEqual(events,["A","B"])
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["error"],"TEST_RETAINED_FAILURE")
        self.assertEqual(result["scenarios"]["A"]["status"],"PASS")
        self.assertEqual(result["scenarios"]["B"]["status"],"FAIL")
        self.assertEqual(result["scenarios"]["C"]["status"],"NOT_RUN")
        experiment.run.stop.assert_called_once()
        self.assertTrue(result["state_retained"])
        self.assertEqual(C.document(experiment.directory/"result.json"),result)

    def test_cleanup_failure_blocks_pass_after_successful_scenarios(self):
        experiment=self.experiment()
        for name in ("a","b","c"):
            def passed(name=name):
                experiment.scenarios[name.upper()]={"status":"PASS"}
            setattr(experiment,"scenario_"+name,passed)
        experiment.run.stop.side_effect=OSError("private exception detail")
        result=experiment.execute()
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["cleanup_error"],"OWNED_CLEANUP_INCOMPLETE")
        self.assertNotIn("private exception",json.dumps(result))

    def test_premature_survivor_spend_stops_before_recovery_and_retains_intent(self):
        experiment=self.experiment();root=experiment.directory
        loser="c"*64;winner="d"*64;events=[]
        for name in ("loser","winner"):
            C.new(root/(name+".payment.bin"),b"exact durable payment bytes")
            C.new(root/(name+".request.json"),{"private":"original request"})
        original={name:(root/name).read_bytes() for name in ("loser.payment.bin","loser.request.json")}
        def fixture(action,**job):
            events.append((action,job))
            if action == "prepare":
                name="loser" if job["wallet"] == "b" else "winner"
                return {"tx_id_hex":loser if name == "loser" else winner},root/(name+".json")
            if action == "refuse-spend":
                self.assertEqual(job["expected_state"],"Conflicted")
                self.assertEqual(job["expected_pending"],60)
                self.assertEqual(job["expected_spendable"],0)
                raise C.Refused("PREMATURE_SPEND_NOT_REFUSED")
            return {"status":"PASS"},root/"oracle.json"
        experiment.fixture=fixture
        experiment.delivery=Mock(return_value=({"votes":1},None))
        experiment.submit=Mock()
        experiment.wait_checkpoint=Mock(return_value={"history":str(root),"height":1})
        experiment.cli=Mock();experiment.restart=Mock()
        with self.assertRaisesRegex(C.Refused,"PREMATURE_SPEND_NOT_REFUSED"):
            experiment.scenario_b()
        experiment.cli.assert_not_called();experiment.restart.assert_not_called()
        self.assertNotIn("B",experiment.scenarios)
        self.assertEqual([name for name,_ in events][-2:],["scan","refuse-spend"])
        self.assertEqual(original,{name:(root/name).read_bytes() for name in original})

    def test_receipt_uses_selected_authenticated_prefix_for_non_genesis_anchor(self):
        experiment=self.experiment()
        experiment.run.manifest["validators"]=[{"api_address":"127.0.0.1:1"}]
        experiment.label=Mock(return_value="selected-receipt")
        experiment.remaining=Mock(return_value=1)
        selected={"history":str(experiment.directory/"winner-prefix"),"height":7}
        tx="e"*64
        response={"ok":True,"code":None,"data":{"tx_id_hex":tx,"kind":"receipt","artifact_b64":"YXV0aGVudGljYXRlZCByZWNlaXB0"}}
        with patch.object(C,"post",return_value=response):
            experiment.receipt(tx,history=selected)
        job=experiment.fixture.call_args.kwargs
        self.assertEqual(job["history"],selected["history"])
        self.assertEqual(job["height"],7)
        self.assertEqual(C.read(job["receipt"]),b"authenticated receipt")

    def test_actual_http_roundtrip_uses_v0_and_ignores_proxy_environment(self):
        observed=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_args):
                pass
            def do_POST(self):
                body=self.rfile.read(int(self.headers["Content-Length"]))
                observed.append((self.path,json.loads(body)))
                response=({"ok":True,"code":None,"data":{"route":"CEC_V0"}} if self.path == "/v0"
                          else {"ok":False,"code":"MALFORMED","data":None})
                raw=C.encoded(response)
                self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers()
                self.wfile.write(raw)
        server=http.server.HTTPServer(("127.0.0.1",0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.dict(os.environ,{"http_proxy":"http://127.0.0.1:1","HTTP_PROXY":"http://127.0.0.1:1",
                                        "ALL_PROXY":"http://127.0.0.1:1","no_proxy":"","NO_PROXY":""}):
                value=C.result_value(C.post(f"127.0.0.1:{server.server_port}",{"operation":"get_health"},timeout=1))
            self.assertEqual(value,{"route":"CEC_V0"})
            self.assertEqual(observed,[("/v0",{"operation":"get_health"})])
        finally:
            server.shutdown();server.server_close();thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_malformed_receipt_fails_immediately_without_mutating_guard_evidence(self):
        experiment=self.experiment();root=experiment.directory
        experiment.run.manifest["validators"]=[{"api_address":"127.0.0.1:1"}]
        experiment.remaining=Mock(return_value=1);experiment.deadline_diagnostics=Mock()
        C.new(root/"guard.json",{"state":"Resolving","inputs_remain_locked":True})
        before=C.digest(root/"guard.json")
        with patch.object(C,"post",return_value={"ok":False,"code":"MALFORMED","data":None}) as request:
            with patch.object(C.time,"sleep") as sleep:
                with self.assertRaisesRegex(C.Refused,"RECEIPT_API_REFUSED"):
                    experiment.receipt("f"*64)
        request.assert_called_once();sleep.assert_not_called()
        experiment.fixture.assert_not_called();experiment.deadline_diagnostics.assert_not_called()
        self.assertEqual(C.digest(root/"guard.json"),before)

    def test_checkpoint_refusal_or_mismatched_success_fails_immediately(self):
        experiment=self.experiment()
        experiment.run.manifest["validators"]=[{"api_address":"127.0.0.1:1"}]
        experiment.remaining=Mock(return_value=1);experiment.history=Mock()
        tx="f"*64
        responses=[{"ok":False,"code":"MALFORMED","data":None},
                   {"ok":True,"code":None,"data":{"tx_id_hex":"0"*64,"status":"CHECKPOINTED",
                    "receipt_b64":None,"checkpoint_height":1,"last_error":None}}]
        for response in responses:
            with self.subTest(response=response),patch.object(C,"post",return_value=response):
                with patch.object(C.time,"sleep") as sleep,self.assertRaises(C.Refused):
                    experiment.wait_checkpoint(tx)
                sleep.assert_not_called()
        experiment.history.assert_not_called()

    def test_noncanonical_or_wrong_identity_receipt_is_refused_before_oracle(self):
        experiment=self.experiment()
        experiment.run.manifest["validators"]=[{"api_address":"127.0.0.1:1"}]
        experiment.remaining=Mock(return_value=1)
        tx="f"*64
        variants=[{"tx_id_hex":tx,"kind":"receipt","artifact_b64":"Zh=="},
                  {"tx_id_hex":tx,"kind":"payment","artifact_b64":"Zg=="},
                  {"tx_id_hex":"0"*64,"kind":"receipt","artifact_b64":"Zg=="}]
        for data in variants:
            with self.subTest(data=data),patch.object(C,"post",return_value={"ok":True,"code":None,"data":data}):
                with self.assertRaises(C.Refused):
                    experiment.receipt(tx)
        experiment.fixture.assert_not_called()

    def test_receipt_deadline_collects_diagnostics_before_owner_shutdown(self):
        experiment=self.experiment()
        experiment.run.manifest["validators"]=[{"api_address":"127.0.0.1:1"}]
        experiment.remaining=Mock(return_value=1)
        experiment.deadline_diagnostics=Mock()
        tx="f"*64
        with patch.object(C.time,"monotonic",side_effect=[0,2]):
            with self.assertRaisesRegex(C.Refused,"RECEIPT_DEADLINE"):
                experiment.receipt(tx)
        experiment.deadline_diagnostics.assert_called_once_with(tx)
        experiment.run.stop.assert_not_called()

    def test_deadline_diagnostics_retains_fixed_classes_without_credentials_or_rows(self):
        experiment=self.experiment();root=experiment.directory;tx="f"*64;secret="a"*64
        experiment.run.path=root
        experiment.run.manifest["validators"]=[{"operator_id":"v000","api_address":"127.0.0.1:1"}]
        (root/"validators/v000").mkdir(parents=True,mode=0o700)
        C.new(root/"validators/v000/metrics-token",secret.encode())
        experiment.label=Mock(return_value="deadline-diagnostic")
        def request(_address,body,**options):
            self.assertEqual(options["timeout"],1)
            if body["operation"] == "get_payment_status":
                return {"tx_id_hex":tx,"status":"PENDING_UNKNOWN","receipt_b64":"private receipt bytes",
                        "checkpoint_height":None,"last_error":"RECOVERY_GUARDED"}
            self.assertEqual(options["token"],secret)
            return {"submitted":1,"private":"arbitrary private row", "diagnostics":{"events":[
                {"tx_id_hex":tx,"stage":"RECOVER","origin":"REMOTE","outcome":"ERROR","code":"RECOVERY_GUARDED",
                 "attempt":2,"verified_votes":1,"quorum":3,"private":"private event details"},
                {"tx_id_hex":"0"*64,"stage":"PRIVATE_OTHER_TRANSACTION"}]}}
        experiment.lab=types.SimpleNamespace(request=request)
        experiment.deadline_diagnostics(tx)
        result=C.document(root/"deadline-diagnostic.json");raw=json.dumps(result)
        self.assertNotIn(secret,raw);self.assertNotIn(tx,raw);self.assertNotIn("private",raw)
        self.assertTrue(result["node_read_only"])
        self.assertFalse(result["absence_establishes_unlock_authority"])
        event=result["validators"][0]["matching_events"][0]
        self.assertEqual(event["code"],"RECOVERY_GUARDED")
        self.assertEqual(event["verified_votes"],1)
        self.assertEqual(result["validators"][0]["payment_status"],"PENDING_UNKNOWN")

    def test_command_timeout_reaps_actual_owned_process(self):
        root=self.temporary();records=[]
        with self.assertRaisesRegex(C.Refused,"COMMAND_DEADLINE"):
            C.command([sys.executable,"-c","import time; time.sleep(60)"],root,"bounded-child",0.05,records)
        self.assertEqual(len(records),1)
        self.assertTrue(records[0]["reaped"])
        self.assertIsNotNone(records[0]["exit_code"])
        self.assertFalse(Path(f'/proc/{records[0]["pid"]}').exists())

    def test_partial_command_failure_retains_output_and_reaps(self):
        root=self.temporary();records=[]
        value=C.command([sys.executable,"-c","print('fixed failure'); raise SystemExit(23)"],
                        root,"retained-child",10,records,allow_failure=True)
        self.assertIsNone(value)
        self.assertEqual(records[0]["exit_code"],23)
        self.assertTrue(records[0]["reaped"])
        self.assertEqual((root/"retained-child.stdout").read_text(),"fixed failure\n")

    def test_successful_helper_cannot_leave_owned_descendant(self):
        root=self.temporary();records=[]
        self.assertEqual(C.ctypes.CDLL(None).prctl(36,1,0,0,0),0)
        child_program="import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)"
        program=("import subprocess,sys,json; "
                 f"child=subprocess.Popen([sys.executable,'-c',{child_program!r}]); "
                 "print(json.dumps({'grandchild':child.pid}))")
        value=C.command([sys.executable,"-c",program],root,"descendant-child",10,records)
        self.assertTrue(records[0]["reaped"])
        self.assertFalse(Path(f'/proc/{value["grandchild"]}').exists())

    def test_existing_evidence_cannot_be_overwritten(self):
        root=self.temporary();path=root/"result.json"
        C.new(path,{"status":"FAIL"})
        with self.assertRaises(FileExistsError):
            C.new(path,{"status":"PASS"})
        self.assertEqual(C.document(path),{"status":"FAIL"})

if __name__ == "__main__":
    unittest.main()
