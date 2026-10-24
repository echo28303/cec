#!/usr/bin/env python3
"""Synthetic harness-boundary tests; no native or monetary acceptance claims."""
import checkpoint_fixture as CF
import http.server
import base64
import importlib.machinery
import importlib.util
import json
import subprocess
import socket
import time
import urllib.error
import errno
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[3]
loader=importlib.machinery.SourceFileLoader("recovery_convergence_under_test",str(ROOT/"scripts/cec-recovery-convergence.py"))
spec=importlib.util.spec_from_loader(loader.name,loader)
R=importlib.util.module_from_spec(spec);sys.modules[loader.name]=R;loader.exec_module(R)

class Boundaries(unittest.TestCase):
    def temporary(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);root=Path(tmp.name);root.chmod(0o700);return root
    def test_real_cli_help_exits_successfully_without_failure_or_runtime_state(self):
        directory=self.temporary()
        result=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/cec-recovery-convergence.py"),"--help"],cwd=directory,capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0)
        self.assertIn("--preflight-only",result.stdout)
        self.assertNotIn('"status": "FAIL"',result.stdout+result.stderr)
        self.assertNotIn("CONTROLLER_FAILURE",result.stdout+result.stderr)
        self.assertEqual(list(directory.iterdir()),[])
    def test_v2_plans_and_fixed_limits(self):
        for n in (4,9):
            value=json.loads((ROOT/f"crates/cec-lab/examples/recovery-convergence-n{n}-plan.json").read_bytes())
            self.assertEqual(R.plan_preflight(value,n)["quorum"],3 if n==4 else 7)
            for field,bad in (("max_frame_bytes",65536),("max_checkpoint_bytes",16777215),("max_checkpoint_transactions",1023)):
                changed=json.loads(json.dumps(value));changed["consensus_limits"][field]=bad
                with self.assertRaises(R.Refused):R.plan_preflight(changed,n)
            value["recovery_contract"]="cec-safe-contention-recovery-v1"
            with self.assertRaisesRegex(R.Refused,"V2_PLAN_IDENTITY"):R.plan_preflight(value,n)
    def test_all_overlap_funding_is_present_before_initializer(self):
        for n in (4,9):
            plan=json.loads((ROOT/f"crates/cec-lab/examples/recovery-convergence-n{n}-plan.json").read_bytes())
            funded={row["name"]:row["allocations_atomic"] for row in plan["wallets"]}
            self.assertEqual(funded["extension"],["60","40","50"])
            self.assertEqual(funded["withheld"],["60","40"])
            changed=json.loads(json.dumps(plan))
            next(row for row in changed["wallets"] if row["name"]=="extension")["allocations_atomic"]=["150"]
            with self.assertRaisesRegex(R.Refused,"EXACT_OVERLAP_FUNDING"):R.plan_preflight(changed,n)
            changed["wallets"]=[row for row in changed["wallets"] if row["name"]!="withheld"]
            with self.assertRaisesRegex(R.Refused,"INDEPENDENT_FUNDED_SCOPES"):R.plan_preflight(changed,n)
    def test_actual_v0_http_route_and_strict_envelope(self):
        observed=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                observed.append((self.path,json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                body=json.dumps(dict(ok=True,code=None,data=dict(work=[],next_seal_id_hex=None))).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            result=R.C.post(f"127.0.0.1:{server.server_port}",dict(operation="get_recovery_work",after_seal_id_hex=None,limit=8))
            self.assertEqual(R.C.result_value(result)["work"],[])
            self.assertEqual(observed[0][0],"/v0")
        finally:server.shutdown();thread.join();server.server_close()
        with self.assertRaises(R.Refused):R.C.post("example.com:80",{})
        with self.assertRaises(R.Refused):R.C.result_value(dict(ok=True,code=None,data=None))
    def test_goal_budget_recorded_once_and_no_automatic_repeat(self):
        root=self.temporary();ledger=root/"attempts.jsonl"
        first=R.record_initializer(ledger,"n4",root/"run-n4")
        self.assertEqual(first["status"],"LAUNCH_RECORDED")
        self.assertEqual(json.loads(ledger.read_text())["attempt"],1)
        with self.assertRaisesRegex(R.Refused,"NAMED_SUITE_ALREADY_ATTEMPTED"):R.record_initializer(ledger,"n4",root/"unchanged-repeat")
        R.record_initializer(ledger,"n9",root/"run-n9")
        R.record_initializer(ledger,"n4",root/"repair-n4",1,"FIX_DIAGNOSED_ROUTE")
        R.record_initializer(ledger,"n9",root/"repair-n9",2,"FIX_DIAGNOSED_SCHEMA")
        with self.assertRaisesRegex(R.Refused,"GOAL_INITIALIZER_BUDGET_EXHAUSTED"):R.record_initializer(ledger,"n4",root/"fifth",3,"FIX_OTHER")
        self.assertEqual(len(ledger.read_text().splitlines()),4)
    def test_no_undocumented_repair(self):
        root=self.temporary();ledger=root/"attempts.jsonl";R.record_initializer(ledger,"n4",root/"first")
        for repair,hypothesis in ((7,"FIX_UNKNOWN"),(1,None),(1,"unbounded retry")):
            with self.assertRaisesRegex(R.Refused,"DIAGNOSED_REPAIR_REQUIRED"):R.record_initializer(ledger,"n4",root/"retry",repair,hypothesis)
        self.assertEqual(len(ledger.read_text().splitlines()),1)
    def test_mutated_source_fails_before_initializer(self):
        root=self.temporary();census={}
        for name in R.SOURCES:
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b"public fixture");census[name]=R.C.digest(path)
        with patch.object(R,"ROOT",root):
            R.checked_sources(dict(source_files_sha256=census))
            (root/R.SOURCES[0]).write_bytes(b"mutated")
            with self.assertRaisesRegex(R.Refused,"SOURCE_CHANGED"):R.checked_sources(dict(source_files_sha256=census))
        self.assertFalse((root/".local").exists())
    def experiment(self):
        root=self.temporary();experiment=object.__new__(R.Experiment);experiment.directory=root;experiment.n=4;experiment.commands=[];experiment.scenarios={}
        experiment.run=types.SimpleNamespace(start=Mock(return_value=dict(ready=True)),stop=Mock(),processes=Mock(return_value=[]),save_processes=Mock())
        experiment.fixture=Mock(return_value=({"status":"PASS","committed_payments":0,"committed_fees_atomic":"0"},root/"fixture.json"));experiment.recovery_case=Mock();experiment.continuation_case=Mock();experiment.extension_case=Mock();experiment.withheld_case=Mock();experiment.history=Mock(return_value={});experiment.proxies=None
        return experiment
    def test_partial_preparation_never_claims_complete_native_pass(self):
        experiment=self.experiment();result=experiment.execute()
        self.assertEqual(result["status"],"PARTIAL_NATIVE")
        self.assertTrue(all(row["status"]=="NOT_IMPLEMENTED" for row in result["missing_cases"].values()))
        experiment.extension_case.assert_called_once();experiment.withheld_case.assert_called_once()
        experiment.run.stop.assert_called_once();self.assertTrue(result["owned_cleanup"])
    def test_failure_stops_later_cases_and_reaps_owned_processes(self):
        experiment=self.experiment();experiment.recovery_case.side_effect=R.Refused("GENUINE_OUTCOME_MISSING")
        result=experiment.execute();self.assertEqual(result["status"],"FAIL");self.assertEqual(result["error"],"GENUINE_OUTCOME_MISSING")
        self.assertEqual(experiment.recovery_case.call_count,1);experiment.run.stop.assert_called_once()
        experiment.extension_case.assert_not_called();experiment.withheld_case.assert_not_called()
    def test_overlap_failure_prevents_later_case_and_retains_failure(self):
        experiment=self.experiment();experiment.extension_case.side_effect=R.Refused("EXTENSION_SIGNED_RESOLVE")
        result=experiment.execute()
        self.assertEqual(result["status"],"FAIL");self.assertEqual(result["error"],"EXTENSION_SIGNED_RESOLVE")
        experiment.withheld_case.assert_not_called();experiment.run.stop.assert_called_once()
        self.assertTrue((experiment.directory/"result.json").exists())
    def test_overlap_cannot_heal_before_uncommitted_seal_refusal(self):
        experiment=self.experiment();experiment.request=Mock(return_value=dict(receipt_available=False,seal_id_hex="a"*64));experiment.heal_checkpoint=Mock();experiment.wait_seal=Mock();experiment.resolve_drivers=Mock()
        experiment.queue_seal=Mock(return_value=dict(receipt_available=False,seal_id_hex="a"*64))
        experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*4)
        recovery=experiment.directory/"child.bin";recovery.write_bytes(b"private synthetic native-byte placeholder");recovery.chmod(0o600)
        with patch.object(R.C,"post",return_value=dict(ok=True,code=None,data=dict(seal_id_hex="a"*64,report_b64="AA==",candidates=[]))):
            with self.assertRaisesRegex(R.Refused,"OVERLAP_SEAL_HELD_BEFORE_HEAL"):experiment.queued_overlap_seal(recovery,"extension",51,50)
        experiment.heal_checkpoint.assert_not_called();experiment.wait_seal.assert_not_called();experiment.resolve_drivers.assert_not_called()
    def test_identical_seal_queued_to_every_live_engine_before_heal(self):
        for n,targets in ((4,[1,2,3]),(9,[1,2,3,4,5,6])):
            experiment,child,_=self.seal_queue_experiment(n)
            with patch.object(R.C,"post",return_value=dict(ok=True,code=None,data=dict(seal_id_hex="a"*64,receipt_available=False))) as post:
                R.Experiment.queue_seal(experiment,child)
            calls=post.call_args_list
            self.assertEqual([row.args[0] for row in calls],[experiment.run.manifest["validators"][index]["api_address"] for index in targets])
            self.assertEqual(len({row.args[1]["payment_b64"] for row in calls}),1)
        with patch.object(R.C,"post",side_effect=[dict(ok=True,code=None,data=dict(seal_id_hex="a"*64,receipt_available=False)),dict(ok=True,code=None,data=dict(seal_id_hex="b"*64,receipt_available=False))]):
            with self.assertRaisesRegex(R.Refused,"EXACT_DUPLICATE_SEAL_ID"):R.Experiment.queue_seal(experiment,child)
    def seal_queue_experiment(self,n=4):
        experiment=self.experiment();experiment.n=n
        child=experiment.directory/"native-child.bin";child.write_bytes(b"synthetic exact R bytes");child.chmod(0o600)
        entry=experiment.directory/"encoded.seal-entry.bin";entry.write_bytes(b"synthetic canonical opaque Seal entry");entry.chmod(0o600)
        experiment.fixture.return_value=(dict(seal_id_hex="a"*64,payment_sha256=R.C.digest(child),entry_sha256=R.C.digest(entry)),experiment.directory/"encoded.json")
        experiment.exact_mempool_entry=Mock(return_value=False)
        experiment.run.manifest=dict(validators=[dict(api_address=f"127.0.0.1:{20000+i}",engine_rpc=f"127.0.0.1:{10000+i}") for i in range(n)])
        experiment.lab=types.SimpleNamespace(pairs=dict)
        return experiment,child,entry.read_bytes()
    def test_duplicate_refusal_requires_exact_entry_readback(self):
        experiment,child,_=self.seal_queue_experiment()
        experiment.exact_mempool_entry.side_effect=[False,True,True,True]
        with patch.object(R.C,"post",return_value=dict(ok=False,code="UNAVAILABLE",data=None)) as post:
            result=R.Experiment.queue_seal(experiment,child)
        self.assertEqual(result["seal_id_hex"],"a"*64);post.assert_called_once()
        experiment.exact_mempool_entry.side_effect=[False,False]
        with patch.object(R.C,"post",return_value=dict(ok=False,code="UNAVAILABLE",data=None)):
            with self.assertRaisesRegex(R.Refused,"SEAL_API_REFUSED_WITHOUT_EXACT_MEMPOOL_ENTRY"):R.Experiment.queue_seal(experiment,child)
    def test_mempool_rpc_exact_bytes_and_fail_closed_envelopes(self):
        experiment,_,entry=self.seal_queue_experiment()
        class Response:
            def __init__(self,raw):self.raw=raw
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,maximum):return self.raw[:maximum]
        def response(transaction):return dict(jsonrpc="2.0",id=-1,result=dict(n_txs="1",total="1",total_bytes=str(len(transaction)),txs=[base64.b64encode(transaction).decode()]))
        for transaction,present in ((entry,True),(entry+b"different",False)):
            with patch.object(R.C.OPENER,"open",return_value=Response(json.dumps(response(transaction)).encode())) as opened:
                self.assertEqual(R.Experiment.exact_mempool_entry(experiment,1,entry),present)
                self.assertEqual(opened.call_args.args[0].full_url,"http://127.0.0.1:10001/unconfirmed_txs?limit=100")
        bad=response(entry);bad["error"]=dict(code=-32603,message="synthetic RPC error")
        with patch.object(R.C.OPENER,"open",return_value=Response(json.dumps(bad).encode())):
            with self.assertRaisesRegex(R.Refused,"MEMPOOL_RPC_ENVELOPE"):R.Experiment.exact_mempool_entry(experiment,1,entry)
        bad=response(entry);bad["result"]["total"]="101"
        with patch.object(R.C.OPENER,"open",return_value=Response(json.dumps(bad).encode())):
            with self.assertRaisesRegex(R.Refused,"MEMPOOL_RPC_COUNTER_BOUND"):R.Experiment.exact_mempool_entry(experiment,1,entry)
    def test_n9_reserve_precedes_additional_engine_stop_and_publish(self):
        experiment=self.experiment();experiment.n=9;events=[]
        experiment.hold_checkpoint=Mock(side_effect=lambda:events.append("two-offline-seven-live"));experiment.hold_n9_after_reserve=Mock(side_effect=lambda:events.append("stop-original-engine7"));experiment.heal_checkpoint=Mock()
        experiment.queue_seal=Mock(return_value=dict(seal_id_hex="a"*64,receipt_available=False));experiment.wait_seal=Mock(return_value=dict(ordinary_checkpointed_before_seal=True));experiment.label=Mock(return_value="prehealing")
        experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*9)
        experiment.fixture.side_effect=[(dict(tx_id_hex="b"*64),experiment.directory/"p.json"),(dict(tx_id_hex="c"*64),experiment.directory/"r.json"),({},experiment.directory/"refused1.json"),({},experiment.directory/"refused2.json")]
        def delivery(phase,payment,tx,targets,**kwargs):
            events.append("reserve7" if phase==1 else "publish4")
            self.assertEqual(targets,tuple(range(1,8)) if phase==1 else (1,2,3,4))
            return dict(votes=7 if phase==1 else 4),experiment.directory/"certificate.json"
        experiment.delivery=Mock(side_effect=delivery)
        with patch.object(R.C,"post",side_effect=[dict(ok=True,code=None,data=dict(status="PENDING_UNKNOWN")),dict(ok=False,code="NOT_FOUND",data=None)]):
            with self.assertRaisesRegex(R.Refused,"ORDINARY_CHECKPOINTED_WITHOUT_COMMITTED_SEAL"):R.Experiment.recovery_case(experiment,"race",publish_signers=4)
        self.assertEqual(events,["two-offline-seven-live","reserve7","stop-original-engine7","publish4"])
    def test_checkpointed_ordinary_without_committed_seal_is_refused(self):
        experiment=self.experiment();experiment.remaining=Mock(return_value=240)
        experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*4)
        with patch.object(R.C,"post",side_effect=[dict(ok=False,code="NOT_FOUND",data=None),dict(ok=True,code=None,data=dict(status="CHECKPOINTED"))]):
            with self.assertRaisesRegex(R.Refused,"ORDINARY_CHECKPOINTED_WITHOUT_COMMITTED_SEAL"):
                R.Experiment.wait_seal(experiment,"a"*64,ordinary_tx="b"*64)
    def test_recovery_case_rejects_missing_seal_even_if_poll_was_bypassed(self):
        experiment=self.experiment();experiment.hold_checkpoint=Mock();experiment.heal_checkpoint=Mock();experiment.queue_seal=Mock(return_value=dict(seal_id_hex="a"*64,receipt_available=False))
        experiment.wait_seal=Mock(return_value=dict(ordinary_checkpointed_before_seal=True));experiment.wait_commit=Mock();experiment.label=Mock(return_value="prehealing")
        experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*4)
        experiment.fixture.side_effect=[(dict(tx_id_hex="b"*64),experiment.directory/"p.json"),(dict(tx_id_hex="c"*64),experiment.directory/"r.json"),({},experiment.directory/"refused-1.json"),({},experiment.directory/"refused-2.json")]
        with patch.object(R.C,"post",side_effect=[dict(ok=True,code=None,data=dict(status="PENDING_UNKNOWN")),dict(ok=False,code="NOT_FOUND",data=None)]):
            with self.assertRaisesRegex(R.Refused,"ORDINARY_CHECKPOINTED_WITHOUT_COMMITTED_SEAL"):R.Experiment.recovery_case(experiment,"heal")
        experiment.wait_commit.assert_not_called();self.assertEqual(experiment.scenarios,{})
    def test_already_checkpointed_api_cannot_prove_old_control_finished(self):
        experiment=self.experiment();experiment.remaining=Mock(return_value=240)
        experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*4)
        experiment.fixture.return_value=(dict(resolve_applied=False,selected=[],disposition=None),experiment.directory/"seal.json")
        with patch.object(R.C,"post",return_value=dict(ok=False,code="ALREADY_CHECKPOINTED",data=None)),patch.object(R.time,"monotonic",side_effect=[0,1,241]),patch.object(R.time,"sleep"):
            with self.assertRaisesRegex(R.Refused,"SIGNED_RESOLVE_CONTROL_COMPLETION_DEADLINE"):
                R.Experiment.wait_resolution(experiment,"a"*64,ordinary=("b"*64,),empty=("Superseded",))
        experiment.fixture.assert_called_once()
    def test_old_child_requires_expected_signed_terminal_disposition(self):
        experiment=self.experiment();experiment.remaining=Mock(return_value=240);experiment.resolve_drivers=Mock()
        experiment.fixture.return_value=(dict(resolve_applied=True,selected=["c"*64],disposition="RecoverySelected"),experiment.directory/"seal.json")
        with self.assertRaisesRegex(R.Refused,"SIGNED_RESOLVE_EXPECTED_TERMINAL_DISPOSITION"):
            R.Experiment.wait_resolution(experiment,"a"*64,ordinary=("b"*64,),empty=("Superseded",))
        expected=dict(resolve_applied=True,selected=[],disposition="Superseded")
        experiment.fixture.return_value=(expected,experiment.directory/"seal.json")
        row,_=R.Experiment.wait_resolution(experiment,"a"*64,ordinary=("b"*64,),empty=("Superseded",))
        self.assertEqual(row,expected)
    def rejoin_experiment(self):
        experiment=self.experiment();experiment.remaining=Mock(return_value=2)
        context=dict(network_id_hex="a"*64,config_hash_hex="b"*64,profile_id_hex="c"*64)
        experiment.run.manifest=dict(context,validators=[dict(api_address="127.0.0.1:1")]*4)
        experiment.run.check_process=Mock(return_value=True)
        return experiment,context,dict(pid=100,kind="node",start_ticks="100"),dict(pid=200,kind="engine",start_ticks="200")
    def health_envelope(self,context,**changes):
        health=dict(ready=True,signing_halted=False,height=2,config_hash_hex=context["config_hash_hex"],profile_id_hex=context["profile_id_hex"])
        health.update(changes)
        return dict(ok=True,code=None,data=health)
    def test_actual_delayed_api_listener_and_health_readiness_before_rejoin_return(self):
        experiment,context,node,engine=self.rejoin_experiment();requests=[];server=[];failure=[]
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1",0));port=reserved.getsockname()[1]
        experiment.run.manifest["validators"][0]["api_address"]=f"127.0.0.1:{port}"
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(handler):
                request=json.loads(handler.rfile.read(int(handler.headers["Content-Length"])));requests.append(request["operation"])
                if request["operation"]=="get_network":reply=dict(ok=True,code=None,data=context)
                else:reply=self.health_envelope(context,ready=requests.count("get_health")>=2)
                body=json.dumps(reply).encode();handler.send_response(200);handler.send_header("Content-Length",str(len(body)));handler.end_headers();handler.wfile.write(body)
            def log_message(self,*args):pass
        started=threading.Event()
        def delayed_server():
            try:
                time.sleep(.2);httpd=http.server.ThreadingHTTPServer(("127.0.0.1",port),Handler);server.append(httpd);started.set();httpd.serve_forever(poll_interval=.05)
            except BaseException as error:failure.append(type(error).__name__);started.set()
        thread=threading.Thread(target=delayed_server);thread.start()
        try:
            R.Experiment.wait_rejoin_api(experiment,0,node,engine)
            self.assertEqual(requests,["get_network","get_health","get_network","get_health"])
            self.assertGreaterEqual(experiment.run.check_process.call_count,8)
            self.assertTrue(all(call.args[0] is node or call.args[0] is engine for call in experiment.run.check_process.call_args_list))
            self.assertEqual(experiment.failure_stage,"REJOIN_API");self.assertEqual(failure,[])
        finally:
            started.wait(2)
            if server:server[0].shutdown();server[0].server_close()
            thread.join(2);self.assertFalse(thread.is_alive())
    def test_rejoin_abci_is_followed_by_owned_engine_and_real_api_barrier(self):
        experiment,_,node,engine=self.rejoin_experiment();events=[]
        experiment.run.lock=Mock(return_value=threading.Lock());experiment.run.processes=Mock(return_value=[])
        experiment.run.manifest["validators"][0]["abci_address"]="127.0.0.1:2"
        experiment.run.native_preflight=Mock();experiment.run.spawn=Mock(side_effect=lambda row,kind,records:events.append(kind) or (node if kind=="node" else engine))
        experiment.wait_rejoin_api=Mock(side_effect=lambda index,n,e:events.append("actual-api-barrier"))
        with patch.object(R.C.socket,"create_connection",return_value=socket.socket()):R.Experiment.restart_index(experiment,0)
        self.assertEqual(events,["node","engine","actual-api-barrier"])
        experiment.wait_rejoin_api.assert_called_once_with(0,node,engine)
    def test_rejoin_process_death_and_timeout_preserve_fixed_failures(self):
        for alive,reason in (([False],"REJOIN_NODE_EXITED"),([True,False],"REJOIN_ENGINE_EXITED")):
            experiment,_,node,engine=self.rejoin_experiment();experiment.run.check_process.side_effect=alive
            with patch.object(R.C,"post") as post:
                with self.assertRaisesRegex(R.Refused,reason):R.Experiment.wait_rejoin_api(experiment,0,node,engine)
            post.assert_not_called()
        experiment,_,node,engine=self.rejoin_experiment();experiment.run.check_process.side_effect=[True,True,False]
        with patch.object(R.C,"post",side_effect=urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED,"private"))) as post,patch.object(R.time,"sleep"):
            with self.assertRaisesRegex(R.Refused,"REJOIN_NODE_EXITED"):R.Experiment.wait_rejoin_api(experiment,0,node,engine)
            self.assertEqual(post.call_count,1)
        experiment,_,node,engine=self.rejoin_experiment();experiment.remaining.return_value=1
        with patch.object(R.C,"post",side_effect=urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED,"private transport"))),patch.object(R.time,"monotonic",side_effect=[0,0,2]),patch.object(R.time,"sleep"):
            with self.assertRaisesRegex(R.Refused,"REJOIN_API_DEADLINE"):R.Experiment.wait_rejoin_api(experiment,0,node,engine)
    def test_rejoin_foreign_malformed_halted_and_auth_evidence_never_retries(self):
        experiment,context,node,engine=self.rejoin_experiment()
        for network,reason in ((dict(context,network_id_hex="d"*64),"REJOIN_API_CONTEXT_MISMATCH"),(dict(network_id_hex=context["network_id_hex"]),"REJOIN_API_CONTEXT_MISMATCH")):
            with patch.object(R.C,"post",return_value=dict(ok=True,code=None,data=network)) as post:
                with self.assertRaisesRegex(R.Refused,reason):R.Experiment.wait_rejoin_api(experiment,0,node,engine)
                self.assertEqual(post.call_count,1)
        for health,reason in ((self.health_envelope(context,ready="true"),"REJOIN_HEALTH_SHAPE"),(self.health_envelope(context,config_hash_hex="e"*64),"REJOIN_HEALTH_CONTEXT_MISMATCH"),(self.health_envelope(context,signing_halted=True),"REJOIN_SIGNING_HALTED"),(dict(ok=False,code="LOCAL_AUTH_REQUIRED",data=None),"REJOIN_HEALTH_REFUSED")):
            with patch.object(R.C,"post",side_effect=[dict(ok=True,code=None,data=context),health]) as post:
                with self.assertRaisesRegex(R.Refused,reason):R.Experiment.wait_rejoin_api(experiment,0,node,engine)
                self.assertEqual(post.call_count,2)
        for error in (json.JSONDecodeError("private", "private-bytes",0),urllib.error.HTTPError("http://127.0.0.1:1",403,"private",None,None),urllib.error.URLError(ValueError("private"))):
            with patch.object(R.C,"post",side_effect=error) as post:
                with self.assertRaises(type(error)):R.Experiment.wait_rejoin_api(experiment,0,node,engine)
                self.assertEqual(post.call_count,1)
    def test_generic_failure_diagnostic_has_only_allowlisted_stage_and_class(self):
        experiment=self.experiment();experiment.failure_stage="REJOIN_API";experiment.recovery_case.side_effect=urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED,"private credential-like exception message"))
        result=experiment.execute()
        self.assertEqual(result["error"],"CONTROLLER_FAILURE")
        self.assertEqual(result["diagnostic"],dict(stage="REJOIN_API",error_class="URL_ERROR"))
        self.assertNotIn("private",json.dumps(result));self.assertNotIn("traceback",json.dumps(result).lower())
        self.assertEqual(R.failure_diagnostic(RuntimeError("private"),"private"),dict(stage="CONTROLLER",error_class="UNEXPECTED_EXCEPTION"))
    def active_cli_row(self):
        return dict(tx_id_hex="b"*64,recovery_tx_id_hex="c"*64,state="RESOLVING",inputs_remain_locked=True,admission_reported=False,code="UNAVAILABLE",work=[dict(seal_id_hex="a"*64,code=None)])
    def test_heal_cli_typed_exact_retained_candidate_and_bounded_rows(self):
        good=self.active_cli_row();R.checked_heal_cli_row(good,"b"*64,"c"*64,"a"*64,False)
        for key,value in (("recovery_tx_id_hex","d"*64),("inputs_remain_locked",False),("state","RECOVERED"),("admission_reported","true"),("work",[]),("work",[dict(seal_id_hex="d"*64)]),("work",good["work"]*17),("code","private debug text")):
            bad=dict(good);bad[key]=value
            with self.assertRaises(R.Refused):R.checked_heal_cli_row(bad,"b"*64,"c"*64,"a"*64,False)
        terminal=dict(tx_id_hex="b"*64,state="RECOVERED",work=[])
        R.checked_heal_cli_row(terminal,"b"*64,"c"*64,"a"*64,True)
        with self.assertRaises(R.Refused):R.checked_heal_cli_row(dict(terminal,work=good["work"]),"b"*64,"c"*64,"a"*64,True)
    def cli_helper_experiment(self):
        experiment=self.experiment();experiment.check=Mock();experiment.remaining=Mock(return_value=180);experiment.logs=experiment.directory/"logs";experiment.logs.mkdir(mode=0o700)
        run=experiment.directory/"run";run.mkdir(mode=0o700);(run/"wallet-configs").mkdir(mode=0o700);(run/"bin").mkdir(mode=0o700)
        original=dict(schema="cec-wallet-cli-v1",api_address="127.0.0.1:9000",wallet_dir=str(run/"wallets/heal"),keyring_dir=str(run/"keyrings/heal"),history_cache=str(run/"public-history/heal"),expected_config_hash="b"*64,proof_threads=2)
        R.C.new(run/"wallet-configs/heal.json",original);R.C.new(run/"bin/cec-wallet",b"synthetic retained binary placeholder")
        experiment.run.path=run;experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:9000"),dict(api_address="127.0.0.1:9001")],immutable_files_sha256={"wallet-configs/heal.json":R.C.digest(run/"wallet-configs/heal.json")},binaries=dict(wallet=dict(file="bin/cec-wallet",sha256=R.C.digest(run/"bin/cec-wallet"))))
        recovery=experiment.directory/"old-r.bin";R.C.new(recovery,b"synthetic immutable retained recovery bytes")
        count=[0]
        def label(action):count[0]+=1;return f"cli-{count[0]}-{action}"
        experiment.label=Mock(side_effect=label)
        return experiment,original,recovery
    def test_four_heal_cli_calls_preserve_config_and_result_bindings(self):
        experiment,original,recovery=self.cli_helper_experiment();active=self.active_cli_row();terminal=dict(tx_id_hex="b"*64,state="RECOVERED",work=[])
        passes=[active,dict(state="RESOLUTION_PASS_COMPLETE",height=2,operations=[active],more_pending=False),terminal,dict(state="RESOLUTION_PASS_COMPLETE",height=4,operations=[],more_pending=False)]
        with patch.object(R.C,"command",side_effect=passes) as command:
            R.Experiment.heal_cli_pass(experiment,"b"*64,"c"*64,"a"*64,recovery)
            R.Experiment.heal_cli_pass(experiment,"b"*64,"c"*64,"a"*64,recovery,terminal=True)
        self.assertEqual([c.args[0][1] for c in command.call_args_list],["recover","resolve","recover","resolve"])
        self.assertTrue(all(c.args[0][0]==str(experiment.run.path/"bin/cec-wallet") for c in command.call_args_list))
        for call in command.call_args_list:
            self.assertEqual(call.args[0][2:4],["--config",str(experiment.directory/"heal-cli-config.json")])
            self.assertEqual(call.args[0][4:],[] if call.args[0][1]=="resolve" else ["--tx-id","b"*64])
        copy=R.C.document(experiment.directory/"heal-cli-config.json");expected=dict(original,api_address="127.0.0.1:9001")
        self.assertEqual(copy,expected);self.assertEqual(R.C.document(experiment.run.path/"wallet-configs/heal.json"),original)
        self.assertEqual((experiment.directory/"heal-cli-config.json").stat().st_mode&0o777,0o600)
        self.assertEqual(len(list(experiment.directory.glob("cli-*-binding.json"))),4)
    def test_heal_resolve_pass_limits_and_terminal_population_fail_closed(self):
        for operations,more,terminal in (([self.active_cli_row()]*17,False,False),([self.active_cli_row()],True,False),([],False,False),([self.active_cli_row()],False,True)):
            experiment,_,recovery=self.cli_helper_experiment()
            recover=dict(tx_id_hex="b"*64,state="RECOVERED",work=[]) if terminal else self.active_cli_row()
            with patch.object(R.C,"command",side_effect=[recover,dict(state="RESOLUTION_PASS_COMPLETE",height=2,operations=operations,more_pending=more)]):
                with self.assertRaises(R.Refused):R.Experiment.heal_cli_pass(experiment,"b"*64,"c"*64,"a"*64,recovery,terminal=terminal)
    def test_heal_cli_active_quorum_barrier_and_terminal_signed_scan_order(self):
        experiment=self.experiment();events=[];experiment.hold_checkpoint=Mock();experiment.heal_checkpoint=Mock();experiment.label=Mock(side_effect=lambda label:label)
        experiment.queue_seal=Mock(return_value=dict(seal_id_hex="a"*64,receipt_available=False));experiment.wait_seal=Mock(side_effect=lambda sid,index=1,**kwargs:events.append(f"seal-{index}") or {})
        experiment.stop_engine=Mock(side_effect=lambda index:events.append(f"stop-engine-{index}"));experiment.restart_index=Mock(side_effect=lambda index:events.append(f"restart-original-{index}"))
        experiment.stop_indices=Mock(side_effect=lambda indices:events.append("stop-driver-1"));experiment.restart_engine=Mock(side_effect=lambda index:events.append(f"restart-engine-{index}"))
        experiment.heal_cli_pass=Mock(side_effect=lambda *args,**kwargs:events.append("cli-terminal" if kwargs.get("terminal") else "cli-active"))
        experiment.wait_commit=Mock(side_effect=lambda tx,**kwargs:events.append("monetary-commit-"+tx[0]));experiment.wait_resolution=Mock(return_value=({},{}));experiment.request=Mock()
        experiment.run.start=Mock(side_effect=lambda:events.append("all-originals-rejoined") or dict(ready=True));experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*4)
        def fixture(action,**fields):
            if action=="prepare":value=dict(tx_id_hex=("b" if fields["amount"]==100 else "d")*64)
            elif action=="recovery":value=dict(tx_id_hex="c"*64)
            else:
                value={}
                if action=="scan" and fields.get("wallet")=="heal-recipient":events.append("signed-successor-scan")
            path=experiment.directory/(action+(str(fields.get("amount")) if action=="prepare" else "")+".json")
            if action=="prepare":R.C.new(path.with_suffix(".payment.bin"),b"synthetic prepared native-byte placeholder")
            return value,path
        experiment.fixture=Mock(side_effect=fixture)
        responses=[dict(ok=True,code=None,data=dict(status="PENDING_UNKNOWN")),dict(ok=False,code="NOT_FOUND",data=None),dict(ok=True,code=None,data=dict(status="PENDING_UNKNOWN")),dict(ok=True,code=None,data=dict(seal_id_hex="a"*64)),dict(ok=True,code=None,data=dict(seal_id_hex="a"*64))]
        with patch.object(R.C,"post",side_effect=responses):R.Experiment.recovery_case(experiment,"heal",lose_driver=True)
        wanted=["stop-engine-2","stop-engine-3","restart-original-0","seal-0","cli-active","stop-driver-1","restart-engine-2","restart-engine-3","monetary-commit-c","all-originals-rejoined","monetary-commit-d","signed-successor-scan","cli-terminal"]
        positions=[events.index(value) for value in wanted];self.assertEqual(positions,sorted(positions))
        self.assertEqual(experiment.heal_cli_pass.call_count,2);self.assertEqual(experiment.scenarios["heal"]["status"],"PASS")
    def test_restart_engine_waits_exact_original_node_and_new_engine_api(self):
        experiment,_,node,engine=self.rejoin_experiment()
        experiment.run.manifest["validators"][0]["operator_id"]="v000"
        from contextlib import nullcontext
        experiment.run.lock=Mock(side_effect=nullcontext);experiment.run.processes=Mock(return_value=[node]);experiment.run.latest=Mock(return_value=node)
        experiment.run.spawn=Mock(return_value=engine);experiment.run.native_preflight=Mock();experiment.run.save_processes=Mock()
        experiment.wait_rejoin_api=Mock()
        R.Experiment.restart_engine(experiment,0)
        experiment.wait_rejoin_api.assert_called_once_with(0,node,engine)
        experiment.run.spawn.assert_called_once_with(experiment.run.manifest["validators"][0],"engine",[node])
        experiment.run.check_process.return_value=False;experiment.run.spawn.reset_mock()
        with self.assertRaisesRegex(R.Refused,"REJOIN_ORIGINAL_NODE_REQUIRED"):R.Experiment.restart_engine(experiment,0)
        experiment.run.spawn.assert_not_called()
    def test_resolver_refusal_preserves_allowlisted_code_without_remote_text(self):
        for code,expected in (("NOT_READY","NOT_READY"),("INVALID_CERTIFICATE","INVALID_CERTIFICATE"),("PRIVATE_STRING","UNKNOWN_REMOTE_CODE")):
            with self.assertRaisesRegex(R.Refused,"^UNEXPECTED_RESOLVER_REFUSAL_"+expected+"$"):
                R.checked_resolver_envelope(dict(ok=False,code=code,data=None))
        for code in ("NOT_FOUND","UNAVAILABLE","BUSY","ALREADY_CHECKPOINTED"):
            R.checked_resolver_envelope(dict(ok=False,code=code,data=None))
        with self.assertRaisesRegex(R.Refused,"HTTP_REFUSAL_ENVELOPE"):
            R.checked_resolver_envelope(dict(ok=False,code="private exception text",data=None))
    def retained_metadata_fixture(self):
        # Synthetic pinned public metadata and opaque bytes exercise harness
        # boundaries only. They are not validated payments/native acceptance.
        root=R.C.directory(self.temporary()/"run");(root/"bin").mkdir(mode=0o700);(root/"evidence").mkdir(mode=0o700)
        evidence=R.C.directory(root/"evidence/recovery-convergence");roles={};binaries={}
        for role in ("engine","helper","node","wallet","generator","engine_guard","driver","scenario","artifact_helper"):
            path=root/"bin"/role;R.C.new(path,role.encode());roles[role]=dict(sha256=R.C.digest(path),bytes=path.stat().st_size);binaries[role]=dict(file="bin/"+role,sha256=roles[role]["sha256"])
        aux={}
        for role in R.ROLES:
            path=root/"bin"/role;R.C.new(path,role.encode());aux[role]=dict(sha256=R.C.digest(path),bytes=path.stat().st_size)
        R.C.new(root/"genesis-public.json",dict(issued_total_atomic="754"))
        manifest=dict(binaries=binaries,immutable_files_sha256={"genesis-public.json":R.C.digest(root/"genesis-public.json"),"wallet-configs/heal.json":"9"*64})
        R.C.new(root/"manifest.json",manifest);manifest_hash=R.C.digest(root/"manifest.json")
        R.C.new(root/"manifest.sha256",manifest_hash.encode());R.C.new(root/"RUN-SENTINEL.json",dict(schema="synthetic-fixture"))
        R.C.new(root/"artifact-build.json",dict(build_id=R.RETAINED_RUNTIME,roles=roles))
        R.C.new(evidence/"artifact-binding.json",dict(manifest_sha256=manifest_hash,auxiliary=dict(roles=aux)))
        R.C.new(evidence/"heal-cli-config.json",dict(api_address="127.0.0.1:1"))
        p,r,sid="b"*64,"c"*64,"a"*64
        for label,value in (("s019-prepare",p),("s020-recovery",r)):
            path=evidence/(label+".payment.bin");R.C.new(path,label.encode());R.C.new(evidence/(label+".json"),dict(status="PASS",tx_id_hex=value,payment_sha256=R.C.digest(path)))
        entry=evidence/"s022-seal-entry.seal-entry.bin";R.C.new(entry,b"synthetic Seal entry")
        R.C.new(evidence/"s022-seal-entry.json",dict(status="PASS",seal_id_hex=sid,recovery_tx_id_hex=r,payment_sha256=R.C.digest(evidence/"s020-recovery.payment.bin"),entry_sha256=R.C.digest(entry)))
        R.C.new(evidence/"s028-driver-lost.json",dict(original_seal_submitter=1,original_state_retained=True,remaining_original_participants=[0,2,3],quorum=3,process_cache_used=False))
        commands=[]
        for operation,label in (("recover","s026-cli-active-recover"),("resolve","s027-cli-active-resolve")):
            active=self.active_cli_row();value=active if operation=="recover" else dict(state="RESOLUTION_PASS_COMPLETE",height=2,operations=[active],more_pending=False)
            R.C.new(evidence/(label+"-binding.json"),dict(schema="cec-recovery-convergence-wallet-cli-binding-v1",operation=operation,command_label=label,terminal=False,tx_id_hex=p,recovery_tx_id_hex=r,seal_id_hex=sid,binary_sha256=roles["wallet"]["sha256"],exact_retained_recovery_payment_sha256=R.C.digest(evidence/"s020-recovery.payment.bin"),original_config_sha256="9"*64,copied_config_sha256=R.C.digest(evidence/"heal-cli-config.json"),result=value))
            commands.append(dict(label=label,exit_code=0,reaped=True))
        R.C.new(evidence/"result.json",dict(status="FAIL",error="UNEXPECTED_RESOLVER_REFUSAL",suite="n4",state_retained=True,owned_cleanup=True,native_proxy_closed=True,scenarios=dict(race=dict(status="PASS",signed_replays=4,selected_outcome="ordinary",respend_tx_id_hex=None)),commands=commands))
        run=types.SimpleNamespace(path=root,manifest=manifest,manifest_hash=manifest_hash,processes=Mock(return_value=[]),check_process=Mock(return_value=False))
        selected=dict(roles=roles);extra=dict(roles=dict(aux));extra["roles"]["recovery_convergence_controller"]=dict(sha256="f"*64,bytes=100)
        return run,selected,extra,evidence
    def test_retained_preflight_exact_pins_and_active_history_without_writes(self):
        run,selected,extra,evidence=self.retained_metadata_fixture()
        before={str(p.relative_to(run.path)):R.C.digest(p) for p in run.path.rglob("*") if p.is_file()}
        resume=R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra)
        self.assertEqual(resume["stage"],"POST_DRIVER_LOSS");self.assertTrue(resume["no_initializer"])
        self.assertEqual((resume["tx_id_hex"],resume["recovery_tx_id_hex"],resume["seal_id_hex"]),("b"*64,"c"*64,"a"*64))
        self.assertEqual(before,{str(p.relative_to(run.path)):R.C.digest(p) for p in run.path.rglob("*") if p.is_file()})
        R.C.new(evidence/"s029-job.json",dict(wallet="hidden"))
        with self.assertRaisesRegex(R.Refused,"FUNDED_SCOPE_ALREADY_USED"):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra)
    def test_retained_preflight_rejects_missing_marker_changed_runtime_aux_and_evidence(self):
        for mutation,reason in (("marker","DRIVER_LOSS_MARKER"),("result","DIAGNOSED_FAILURE"),("runtime","RUNTIME_BUILD_BINDING"),("aux","NONCONTROLLER_AUX_CHANGED"),("payment","RETAINED_NATIVE_BYTES"),("cli","ACTIVE_CLI_BINDING"),("active","PROCESS_STILL_ACTIVE"),("funding","ORIGINAL_FUNDING")):
            run,selected,extra,evidence=self.retained_metadata_fixture()
            if mutation=="marker":(evidence/"s028-driver-lost.json").write_text('{}')
            elif mutation=="result":(evidence/"result.json").write_text('{}')
            elif mutation=="runtime":selected["roles"]["node"]["sha256"]="e"*64
            elif mutation=="aux":extra["roles"]["recovery_convergence_fixture"]=dict(sha256="e"*64,bytes=1)
            elif mutation=="payment":(evidence/"s020-recovery.payment.bin").write_bytes(b"different R")
            elif mutation=="cli":(evidence/"s026-cli-active-recover-binding.json").write_text('{}')
            elif mutation=="active":run.processes.return_value=[{}];run.check_process.return_value=True
            elif mutation=="funding":(run.path/"genesis-public.json").write_text('{"issued_total_atomic":"755"}')
            with self.assertRaisesRegex(R.Refused,reason):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra)
    def test_continuation_is_exact_scope_and_durable_one_use_separate_from_initializers(self):
        root=self.temporary();ledger=root/"native-continuations.jsonl";initializer=root/"native-attempts.jsonl";R.C.new(initializer,b"retained consumed initializer authority\n")
        original=initializer.read_bytes();resume=dict(stage="POST_DRIVER_LOSS",original_result_sha256="a"*64)
        with patch.object(R.os,"fsync",wraps=R.os.fsync) as sync:
            row=R.record_continuation(ledger,root,R.RETAINED_RUNTIME,"b"*64,resume)
            self.assertEqual(sync.call_count,2)
        self.assertEqual(row["maximum_continuations"],1);self.assertTrue(row["no_initializer"])
        self.assertEqual(ledger.stat().st_mode&0o777,0o600)
        with self.assertRaisesRegex(R.Refused,"ALREADY_CONSUMED"):R.record_continuation(ledger,root,R.RETAINED_RUNTIME,"c"*64,resume)
        self.assertEqual(initializer.read_bytes(),original)
        with patch.object(R,"RETAINED_RUN",root):
            R.continuation_scope(root,"n4")
            for suite,repair,hypothesis in (("n9",None,None),("n4",3,None),("n4",None,"NEW_IDENTITY")):
                with self.assertRaisesRegex(R.Refused,"EXACT_RETAINED_CONTINUATION_ONLY"):R.continuation_scope(root,suite,repair,hypothesis)
        with self.assertRaisesRegex(R.Refused,"EXACT_RETAINED_CONTINUATION_ONLY"):R.continuation_scope(root,"n4")
    def test_retained_resume_preserves_driver_loss_order_and_signed_monetary_requirements(self):
        experiment=self.experiment();events=[];recovery=experiment.directory/"old-r.bin";R.C.new(recovery,b"synthetic retained R")
        experiment.resume=dict(tx_id_hex="b"*64,recovery_tx_id_hex="c"*64,seal_id_hex="a"*64,recovery_payment=str(recovery))
        experiment.restart_survivors=Mock(side_effect=lambda:events.extend(["ready-original-0","ready-original-2","ready-original-3"]))
        experiment.restart_index=Mock()
        experiment.wait_seal=Mock(side_effect=lambda *a,**k:events.append("exact-seal-observed"))
        experiment.resolve_drivers=Mock(side_effect=lambda *a,**k:events.append("resolve-original-0-2-3"))
        experiment.wait_commit=Mock(side_effect=lambda tx,**k:events.append("commit-"+tx[0]))
        experiment.survivor_resolution=Mock(side_effect=lambda *a:events.append("survivors-signed-R-before-driver1"))
        experiment.run.start.side_effect=lambda:events.append("restore-original-1") or dict(ready=True)
        experiment.wait_resolution=Mock(side_effect=lambda *a,**k:(events.append("signed-terminal-R") or dict(recovery_tx_id_hex="c"*64,payment_sha256=R.C.digest(recovery)),dict(history="signed")))
        experiment.request=Mock();experiment.history=Mock(side_effect=lambda:events.append("all-four-signed-replays") or dict(history="signed-successor"));experiment.heal_cli_pass=Mock(side_effect=lambda *a,**k:events.append("terminal-cli"))
        def fixture(action,**fields):
            if action=="prepare":
                self.assertEqual(fields["amount"],99);path=experiment.directory/"successor.json";R.C.new(path.with_suffix(".payment.bin"),b"synthetic successor");return dict(tx_id_hex="d"*64),path
            events.append("authenticated-heal-scan" if fields["wallet"]=="heal" else "recipient-99-scan");return {},experiment.directory/"scan.json"
        experiment.fixture.side_effect=fixture
        R.Experiment.resumed_heal(experiment)
        self.assertEqual(events,["ready-original-0","ready-original-2","ready-original-3","exact-seal-observed","resolve-original-0-2-3","commit-c","survivors-signed-R-before-driver1","restore-original-1","signed-terminal-R","authenticated-heal-scan","commit-d","all-four-signed-replays","recipient-99-scan","terminal-cli"])
        experiment.resolve_drivers.assert_called_once_with("a"*64,indices=(0,2,3));experiment.wait_resolution.assert_called_once_with("a"*64,recovery="c"*64)
        self.assertEqual(experiment.scenarios["heal"]["recovery_tx_id_hex"],"c"*64)
    def test_continuation_combines_prior_race_without_rewriting_prior_failed_result(self):
        experiment=self.experiment();prior=experiment.directory/"prior-result.json";R.C.new(prior,dict(status="FAIL"));prior_hash=R.C.digest(prior)
        experiment.resume=dict(original_result_sha256=prior_hash,original_race=dict(status="PASS",respend_tx_id_hex=None))
        experiment.check_preserved_attachment=Mock()
        def case(name,count):experiment.scenarios[name]=dict(status="PASS",respend_tx_id_hex=None,distinct_committed_payments=count)
        experiment.resumed_heal=Mock(side_effect=lambda:case("heal",2));experiment.recovery_case.side_effect=lambda name,**k:case(name,1)
        experiment.continuation_case.side_effect=lambda:case("continuation",3);experiment.extension_case.side_effect=lambda:case("extension",3);experiment.withheld_case.side_effect=lambda:case("withheld",2)
        experiment.fixture.return_value=(dict(committed_payments=13,committed_fees_atomic="13"),experiment.directory/"context.json")
        result=experiment.execute()
        self.assertEqual(result["status"],"PARTIAL_NATIVE");self.assertTrue(result["no_initializer"])
        self.assertEqual(result["accounting"]["distinct_committed_payments"],13)
        self.assertEqual(result["accounting"]["funded_atomic"],"754")
        self.assertEqual([c.args[0] for c in experiment.recovery_case.call_args_list],["hidden","late"])
        self.assertEqual(R.C.digest(prior),prior_hash);self.assertEqual(result["prior_result_status"],"FAIL")
        experiment.run.start.assert_not_called();experiment.run.stop.assert_called_once()
    def test_continuation_partial_progress_failure_keeps_fail_and_cleanup(self):
        experiment=self.experiment();experiment.resume=dict(original_result_sha256="a"*64,original_race=dict(status="PASS",respend_tx_id_hex=None))
        experiment.check_preserved_attachment=Mock();experiment.resumed_heal=Mock(side_effect=R.Refused("SIGNED_RECOVERY_MISSING"))
        result=experiment.execute()
        self.assertEqual(result["status"],"FAIL");self.assertEqual(result["error"],"SIGNED_RECOVERY_MISSING")
        self.assertEqual(set(result["scenarios"]),{"race"});self.assertNotIn("accounting",result)
        self.assertTrue(result["no_initializer"]);experiment.run.stop.assert_called_once();experiment.recovery_case.assert_not_called()
    def test_continuation_attachment_uses_new_paths_and_preserves_original_pins(self):
        run,selected,extra,evidence=self.retained_metadata_fixture()
        resume=R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra)
        run.manifest["native_peer_proxies"]={};run.attach_native_peer_proxies=Mock()
        extra["provenance"]=dict(source_files_sha256={"crates/cec-lab/tests/native_sync_proxy.py":extra["roles"]["recovery_convergence_proxy"]["sha256"]})
        originals={str(path):R.C.digest(path) for path in run.path.rglob("*") if path.is_file()}
        def materialize(digest,path,size):R.C.new(path,digest.encode())
        store=Mock();store.materialize.side_effect=materialize
        proxy=Mock();proxy.listeners={};module=types.SimpleNamespace(ProxyNetwork=Mock(return_value=proxy))
        with patch.object(R.C,"module",return_value=module):
            experiment=R.Experiment(run,Mock(),extra,store,4,resume=resume)
        self.assertEqual(experiment.directory,evidence/"continuation-01")
        self.assertEqual(store.materialize.call_count,4)
        self.assertTrue(all(call.args[1].parent==experiment.directory/"bin" for call in store.materialize.call_args_list))
        self.assertEqual(originals,{str(path):R.C.digest(Path(path)) for path in originals})
        self.assertEqual(R.C.document(experiment.directory/"continuation-binding.json"),resume)
        self.assertTrue(all(path.parent==experiment.directory/"bin" for path in experiment.images.values()))
        proxy.close()
    def obsolete_redelivery_experiment(self):
        experiment=self.experiment();experiment.remaining=Mock(return_value=35);experiment.scenarios=dict(race=dict(respend_tx_id_hex=None));experiment.label=Mock(return_value="obsolete-redelivery")
        experiment.run.manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*4)
        p=experiment.directory/"p.bin";r=experiment.directory/"r.bin";R.C.new(p,b"synthetic old P");R.C.new(r,b"synthetic old R")
        seal=dict(resolve_applied=True,recovery_tx_id_hex="c"*64,payment_sha256=R.C.digest(r),first_height=2,committed_payments=4,committed_fees_atomic="4")
        experiment.fixture=Mock(side_effect=[(seal,experiment.directory/"before.json"),(seal,experiment.directory/"after.json"),({},experiment.directory/"scan1.json"),({},experiment.directory/"scan2.json")])
        experiment.history=Mock(return_value=dict(history="after",height=3))
        envelopes=[dict(ok=False,code="ALREADY_CHECKPOINTED",data=None),dict(ok=True,code=None,data=dict(status="SEALED",tx_id_hex="c"*64,seal_id_hex="a"*64,seal_height=2,receipt_available=False)),dict(ok=False,code="UNAVAILABLE",data=None)]
        return experiment,p,r,envelopes
    def test_C06_obsolete_delivery_exact_refusals_idempotency_and_signed_zero_delta(self):
        experiment,p,r,envelopes=self.obsolete_redelivery_experiment();monetary=dict(burned_atomic="4")
        with patch.object(R.C,"post",side_effect=envelopes) as post,patch.object(R,"signed_monetary_state",return_value=(monetary,"f"*64)):
            result=R.Experiment.obsolete_continuation_redelivery(experiment,"b"*64,p,"c"*64,r,"a"*64,["d"*64,"e"*64,"f"*64],dict(history="before",height=2))
        self.assertEqual([c.args[1]["operation"] for c in post.call_args_list],["submit_payment","submit_recovery","resolve_recovery"])
        self.assertEqual(post.call_args_list[0].args[1]["payment_b64"],base64.b64encode(p.read_bytes()).decode())
        self.assertEqual(post.call_args_list[1].args[1]["payment_b64"],base64.b64encode(r.read_bytes()).decode())
        self.assertEqual(result["old_original_refusal"],"ALREADY_CHECKPOINTED")
        self.assertEqual(result["old_child_result"],"EXACT_RETAINED_IDEMPOTENT_SEALED_NO_RECEIPT")
        self.assertEqual(result["signed_monetary_state_sha256_before"],result["signed_monetary_state_sha256_after"])
        self.assertEqual(result["distinct_continuation_payments"],3)
        scans=[c for c in experiment.fixture.call_args_list if c.args[0]=="scan"]
        self.assertEqual(len(scans),2)
        self.assertTrue(all(c.kwargs["forbidden_transactions"]==["b"*64,"c"*64] and len(c.kwargs["required_transactions"])==3 for c in scans))
    def test_C06_false_success_wrong_code_child_identity_receipt_and_monetary_delta_fail(self):
        for change,reason in (("original-success","OLD_ORIGINAL_SPENT_REFUSAL"),("original-not-ready","OLD_ORIGINAL_SPENT_REFUSAL"),("child-id","OLD_CHILD_EXACT_IDEMPOTENT_SEAL"),("child-receipt","OLD_CHILD_EXACT_IDEMPOTENT_SEAL"),("resolver-success","OLD_TERMINAL_RESOLVER_REFUSAL"),("monetary-delta","SIGNED_MONETARY_UNCHANGED")):
            experiment,p,r,envelopes=self.obsolete_redelivery_experiment()
            if change=="original-success":envelopes[0]=dict(ok=True,code=None,data=dict(status="PENDING_UNKNOWN"))
            elif change=="original-not-ready":envelopes[0]["code"]="NOT_READY"
            elif change=="child-id":envelopes[1]["data"]["seal_id_hex"]="d"*64
            elif change=="child-receipt":envelopes[1]["data"]["receipt_available"]=True
            elif change=="resolver-success":envelopes[2]=dict(ok=True,code=None,data=dict(status="RESOLUTION_PENDING"))
            monetary=[(dict(burned_atomic="4"),"f"*64),(dict(burned_atomic="5" if change=="monetary-delta" else "4"),"e"*64 if change=="monetary-delta" else "f"*64)]
            with patch.object(R.C,"post",side_effect=envelopes),patch.object(R,"signed_monetary_state",side_effect=monetary):
                with self.assertRaisesRegex(R.Refused,reason):R.Experiment.obsolete_continuation_redelivery(experiment,"b"*64,p,"c"*64,r,"a"*64,["d"*64,"e"*64,"f"*64],dict(history="before",height=2))
            self.assertFalse((experiment.directory/"obsolete-redelivery.json").exists())
    def test_C06_signed_monetary_hash_ignores_empty_height_and_binds_real_monetary_fields(self):
        directory=self.temporary();history=R.C.directory(directory/"v000")
        fields=dict(status="VERIFIED_SIGNED_FULL_REPLAY",height=2,root_hex="a"*64,tree_size=8,spent_count=6,issued_atomic="754",burned_atomic="4")
        R.C.new(directory/"result.json",dict(status="PASS",validators=4,height=2,verified=fields))
        before=R.signed_monetary_state(dict(history=str(history),height=2))
        fields["height"]=3;(directory/"result.json").write_bytes(R.C.encoded(dict(status="PASS",validators=4,height=3,verified=fields)))
        self.assertEqual(before,R.signed_monetary_state(dict(history=str(history),height=3)))
        fields["root_hex"]="b"*64;(directory/"result.json").write_bytes(R.C.encoded(dict(status="PASS",validators=4,height=3,verified=fields)))
        self.assertNotEqual(before[1],R.signed_monetary_state(dict(history=str(history),height=3))[1])
        with self.assertRaisesRegex(R.Refused,"SIGNED_REPLAY_BINDING"):R.signed_monetary_state(dict(history=str(history),height=2))
    def survivor_replay_experiment(self):
        # Synthetic signed-replayer effects exercise controller ordering and
        # rejection boundaries; no native-proof or reachability claim.
        experiment=self.experiment();experiment.remaining=Mock(return_value=120);experiment.logs=R.C.directory(experiment.directory/"logs")
        counter=[0]
        def label(action):counter[0]+=1;return f"s{counter[0]:03}-{action}"
        experiment.label=Mock(side_effect=label);experiment.lab=types.SimpleNamespace(MAX_BLOCK_JSON=48*1024*1024,MAX_FULL_HISTORY=1024*1024*1024)
        manifest=dict(validators=[dict(operator_id=f"v{i:03}",api_address=f"127.0.0.1:{9100+i}") for i in range(4)],config_hash_hex="a"*64,profile_id_hex="b"*64,engine_genesis_sha256="e"*64)
        binary=experiment.directory/"generator";R.C.new(binary,b"synthetic immutable generator")
        manifest["binaries"]=dict(generator=dict(file="generator",sha256=R.C.digest(binary)))
        records=[dict(operator=f"v{i:03}",kind=kind,pid=100+i*2+j) for i in range(4) for j,kind in enumerate(("node","engine"))]
        experiment.run.path=experiment.directory;experiment.run.manifest=manifest;experiment.run.processes.return_value=records
        experiment.run.latest=Mock(side_effect=lambda rows,operator,kind:next((row for row in reversed(rows) if row["operator"]==operator and row["kind"]==kind),None))
        experiment.run.check_process=Mock(side_effect=lambda record:record["operator"]!="v001")
        summary=dict(status="VERIFIED_SIGNED_FULL_REPLAY",height=1,state_hash_hex="c"*64,root_hex="d"*64,tree_size=4,native_tip_hex="f"*64,verified_blocks=1,engine_genesis_sha256="e"*64)
        checkpoint=CF.checkpoint(1,b"synthetic signed block",b"synthetic quorum commit",CF.replay("c","d",4,"f"))
        health=dict(ready=True,signing_halted=False,height=1,config_hash_hex="a"*64,profile_id_hex="b"*64)
        experiment.checkpoint_fixture=checkpoint
        def post(address,body,**kwargs):
            return dict(ok=True,code=None,data=health) if body["operation"]=="get_health" else CF.cp.Response(CF.page([experiment.checkpoint_fixture],0,0),None,0)
        recovery=experiment.directory/"oldR.bin";R.C.new(recovery,b"synthetic exact old R")
        decision=dict(resolve_applied=True,disposition="RecoverySelected",selected=["9"*64],recovery_tx_id_hex="9"*64,payment_sha256=R.C.digest(recovery))
        experiment.fixture=Mock(return_value=(decision,experiment.directory/"seal.json"))
        return experiment,summary,checkpoint,post,recovery
    def test_survivor_signed_replayer_runs_all_original_0_2_3_before_driver1_restore(self):
        experiment,summary,checkpoint,post,recovery=self.survivor_replay_experiment()
        with patch.object(R.C,"post",side_effect=post) as requests,patch.object(R.C,"command",return_value=summary) as replay:
            history=R.Experiment.survivor_resolution(experiment,"8"*64,"9"*64,recovery)
        self.assertEqual(replay.call_count,3)
        self.assertEqual([Path(call.args[0][3]).name for call in replay.call_args_list],["v000","v002","v003"])
        self.assertTrue(all(call.args[0][1]=="__replay" for call in replay.call_args_list))
        self.assertEqual({call.args[0] for call in requests.call_args_list},{"127.0.0.1:9100","127.0.0.1:9102","127.0.0.1:9103"})
        experiment.run.start.assert_not_called()
        proof=R.C.document(experiment.directory/"driver-loss-signed-finality.json")
        self.assertTrue(proof["original_driver1_absent"]);self.assertGreater(proof["driver1_absence_checks"],3)
        self.assertEqual(proof["original_indices"],[0,2,3]);self.assertEqual(history["height"],1)
        experiment.fixture.assert_called_once()
        self.assertEqual(experiment.fixture.call_args.args,("seal",))
        fields=dict(experiment.fixture.call_args.kwargs);self.assertGreater(fields.pop("_timeout_cap"),0);self.assertEqual(fields,dict(seal_id_hex="8"*64,**history))
    def test_survivor_foreign_cached_missing_signatures_mismatched_node_or_early_driver_fail(self):
        for change,reason in (("cached","SIGNED_REPLAY_NODE_DISAGREEMENT"),("missing-fields","SIGNED_REPLAY_SHAPE"),("node-state","SIGNED_REPLAY_NODE_DISAGREEMENT"),("driver-live","LOST_DRIVER_RESTORED_EARLY"),("verifier-failed","GENUINE_SIGNATURE_REJECTED"),("wrong-selection","SIGNED_EXACT_TERMINAL_RECOVERY")):
            experiment,summary,checkpoint,post,recovery=self.survivor_replay_experiment()
            if change=="cached":summary["status"]="CACHE_ONLY"
            elif change=="missing-fields":summary.pop("state_hash_hex")
            elif change=="node-state":experiment.checkpoint_fixture=checkpoint._replace(replay=checkpoint.replay._replace(state_hash=bytes(32)))
            elif change=="driver-live":experiment.run.check_process.side_effect=lambda record:True
            elif change=="wrong-selection":experiment.fixture.return_value[0]["selected"]=["0"*64]
            with patch.object(R.C,"post",side_effect=post),patch.object(R.C,"command",side_effect=R.Refused("GENUINE_SIGNATURE_REJECTED") if change=="verifier-failed" else None,return_value=summary):
                with self.assertRaisesRegex(R.Refused,reason):R.Experiment.survivor_resolution(experiment,"8"*64,"9"*64,recovery)
            experiment.run.start.assert_not_called();self.assertFalse((experiment.directory/"driver-loss-signed-finality.json").exists())
    def test_C06_resolver_retries_only_busy_until_fixed_deadline_and_requires_terminal_proof(self):
        for codes,success in ((["BUSY","BUSY","BUSY","UNAVAILABLE"],True),(["BUSY","NOT_READY"],False)):
            experiment,p,r,envelopes=self.obsolete_redelivery_experiment()
            envelopes=envelopes[:2]+[dict(ok=False,code=code,data=None) for code in codes]
            with patch.object(R.C,"post",side_effect=envelopes) as post,patch.object(R.time,"sleep") as sleep,patch.object(R,"signed_monetary_state",return_value=(dict(burned_atomic="4"),"f"*64)):
                if success:
                    result=R.Experiment.obsolete_continuation_redelivery(experiment,"b"*64,p,"c"*64,r,"a"*64,["d"*64,"e"*64,"f"*64],dict(history="before",height=2));self.assertEqual(result["observed_resolver_codes"],codes)
                else:
                    with self.assertRaisesRegex(R.Refused,"OLD_TERMINAL_RESOLVER_REFUSAL"):R.Experiment.obsolete_continuation_redelivery(experiment,"b"*64,p,"c"*64,r,"a"*64,["d"*64,"e"*64,"f"*64],dict(history="before",height=2))
            self.assertEqual(post.call_count,2+len(codes));self.assertEqual(sleep.call_count,len(codes)-1)
    def test_C06_busy_deadline_fails_honestly_and_cleans_up_without_later_cases(self):
        experiment,p,r,envelopes=self.obsolete_redelivery_experiment();ticks=[0]
        experiment.resume=dict(original_result_sha256="a"*64,original_race=dict(status="PASS",respend_tx_id_hex=None));experiment.check_preserved_attachment=Mock()
        experiment.resumed_heal=Mock(side_effect=lambda:R.Experiment.obsolete_continuation_redelivery(experiment,"b"*64,p,"c"*64,r,"a"*64,["d"*64,"e"*64,"f"*64],dict(history="before",height=2)))
        def post(*args,**kwargs):
            if envelopes:return envelopes.pop(0) if len(envelopes)>1 else dict(ok=False,code="BUSY",data=None)
        with patch.object(R.C,"post",side_effect=post),patch.object(R,"signed_monetary_state",return_value=(dict(burned_atomic="4"),"f"*64)),patch.object(R.time,"monotonic",side_effect=lambda:ticks[0]),patch.object(R.time,"sleep",side_effect=lambda _seconds:ticks.__setitem__(0,ticks[0]+20)):
            result=experiment.execute()
        self.assertEqual(result["status"],"FAIL");self.assertEqual(result["error"],"C06_OLD_RESOLVER_DEADLINE")
        experiment.run.stop.assert_called_once();experiment.recovery_case.assert_not_called()
        self.assertTrue(result["owned_cleanup"])
    def test_C06_uses_actual_shared_HTTP_contract_for_every_request_timeout(self):
        experiment,p,r,envelopes=self.obsolete_redelivery_experiment()
        envelopes=envelopes[:2]+[dict(ok=False,code="BUSY",data=None),envelopes[2]]
        class Response:
            def __init__(self,value):self.raw=R.C.encoded(value)
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,bound):return self.raw[:bound]
        # Keep the real C.post loopback/timeout checks. Mock only its HTTP opener.
        with patch.object(R.C.OPENER,"open",side_effect=[Response(value) for value in envelopes]) as opened,patch.object(R.time,"sleep"),patch.object(R,"signed_monetary_state",return_value=(dict(burned_atomic="4"),"f"*64)):
            result=R.Experiment.obsolete_continuation_redelivery(experiment,"b"*64,p,"c"*64,r,"a"*64,["d"*64,"e"*64,"f"*64],dict(history="before",height=2))
        self.assertEqual(result["observed_resolver_codes"],["BUSY","UNAVAILABLE"])
        self.assertEqual(opened.call_count,4)
        self.assertTrue(all(0<call.kwargs["timeout"]<=20 for call in opened.call_args_list))
        self.assertEqual([json.loads(call.args[0].data)["operation"] for call in opened.call_args_list],["submit_payment","submit_recovery","resolve_recovery","resolve_recovery"])
        with self.assertRaisesRegex(R.Refused,"HTTP_BOUND"):R.C.post("127.0.0.1:1",dict(operation="resolve_recovery"),timeout=30)
    def batch_startup_experiment(self):
        # Owned-process records are synthetic; no native process is launched.
        from contextlib import nullcontext
        experiment=self.experiment();experiment.remaining=Mock(return_value=120);events=[]
        context=dict(network_id_hex="a"*64,config_hash_hex="b"*64,profile_id_hex="c"*64)
        rows=[dict(operator_id=f"v{i:03}",abci_address=f"127.0.0.1:{9000+i}",api_address=f"127.0.0.1:{9100+i}") for i in range(4)]
        records=[dict(operator="v001",kind=kind,pid=10+i,alive=False) for i,kind in enumerate(("node","engine"))]
        experiment.run.manifest=dict(context,validators=rows);experiment.run.lock=Mock(side_effect=nullcontext)
        experiment.run.processes.return_value=records
        experiment.run.latest=Mock(side_effect=lambda records,operator,kind:next((r for r in reversed(records) if r["operator"]==operator and r["kind"]==kind),None))
        experiment.run.check_process=Mock(side_effect=lambda record:record["alive"])
        experiment.run.native_preflight=Mock(side_effect=lambda row:events.append("preflight-"+row["operator_id"]))
        def spawn(row,kind,records):
            record=dict(operator=row["operator_id"],kind=kind,pid=100+len(records),alive=True);records.append(record);events.append(kind+"-"+row["operator_id"]);return record
        experiment.run.spawn=Mock(side_effect=spawn)
        def socket_ready(address,**kwargs):events.append("abci-"+str(address[1]-9000));return nullcontext()
        def post(address,body,**kwargs):
            self.assertEqual({(r["operator"],r["kind"]) for r in records if r["alive"]},{(f"v{i:03}",kind) for i in (0,2,3) for kind in ("node","engine")})
            events.append(body["operation"]+"-"+str(int(address.rsplit(":",1)[1])-9100))
            data=context if body["operation"]=="get_network" else dict(config_hash_hex=context["config_hash_hex"],profile_id_hex=context["profile_id_hex"],ready=True,signing_halted=False,height=1)
            return dict(ok=True,code=None,data=data)
        return experiment,events,records,socket_ready,post
    def test_final_batch_starts_all_nodes_and_engines_before_actual_authenticated_API_barrier(self):
        experiment,events,records,socket_ready,post=self.batch_startup_experiment()
        with patch.object(R.C.socket,"create_connection",side_effect=socket_ready),patch.object(R.C,"post",side_effect=post):R.Experiment.restart_survivors(experiment)
        self.assertEqual(events,["preflight-v000","preflight-v002","preflight-v003","node-v000","node-v002","node-v003","abci-0","abci-2","abci-3","engine-v000","engine-v002","engine-v003","get_network-0","get_health-0","get_network-2","get_health-2","get_network-3","get_health-3"])
        proof=R.C.document(experiment.directory/"survivor-startup.json")
        self.assertTrue(proof["all_engines_before_first_api"]);self.assertTrue(proof["original_driver1_absent"])
        self.assertGreater(proof["driver1_absence_checks"],10)
        self.assertEqual(proof["original_indices"],[0,2,3]);self.assertTrue(all(not r["alive"] for r in records if r["operator"]=="v001"))
    def test_batch_rejects_lost_driver_return_survivor_death_and_foreign_API_without_success(self):
        for change,reason in (("driver-before","LOST_DRIVER_MUST_REMAIN_ABSENT"),("driver-during","LOST_DRIVER_MUST_REMAIN_ABSENT"),("survivor-during","SURVIVOR_EXITED"),("foreign","API_CONTEXT_MISMATCH")):
            experiment,events,records,socket_ready,post=self.batch_startup_experiment()
            if change=="driver-before":records[0]["alive"]=True
            def changed_post(address,body,**kwargs):
                result=post(address,body,**kwargs)
                if change=="driver-during":records[0]["alive"]=True
                elif change=="survivor-during":next(r for r in records if r["operator"]=="v003" and r["kind"]=="engine")["alive"]=False
                elif change=="foreign":result["data"]=dict(result["data"],network_id_hex="f"*64)
                return result
            # State changes occur at get_health so the return ownership fence,
            # rather than our synthetic response helper, detects the violation.
            def mutate_post(address,body,**kwargs):return changed_post(address,body,**kwargs) if body["operation"]=="get_health" or change=="foreign" else post(address,body,**kwargs)
            with patch.object(R.C.socket,"create_connection",side_effect=socket_ready),patch.object(R.C,"post",side_effect=mutate_post):
                with self.assertRaisesRegex(R.Refused,reason):R.Experiment.restart_survivors(experiment)
            self.assertFalse((experiment.directory/"survivor-startup.json").exists())
            if change=="driver-before":experiment.run.spawn.assert_not_called()
    def test_batch_ABCI_deadline_spawns_no_engine_and_never_polls_API(self):
        experiment,events,records,_,_=self.batch_startup_experiment()
        with patch.object(R.C.socket,"create_connection",side_effect=ConnectionRefusedError(errno.ECONNREFUSED,"synthetic")),patch.object(R.time,"monotonic",side_effect=[0,0,121]),patch.object(R.time,"sleep"),patch.object(R.C,"post") as post:
            with self.assertRaisesRegex(R.Refused,"SURVIVOR_ABCI_DEADLINE"):R.Experiment.restart_survivors(experiment)
        self.assertEqual([call.args[1] for call in experiment.run.spawn.call_args_list],["node"]*3)
        post.assert_not_called();self.assertFalse((experiment.directory/"survivor-startup.json").exists())
    def failed_first_attachment_fixture(self):
        run,selected,extra,evidence=self.retained_metadata_fixture()
        first_resume=R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra)
        first=R.C.directory(evidence/"continuation-01");R.C.directory(first/"bin");R.C.directory(first/"logs")
        old_aux=R.C.document(evidence/"artifact-binding.json")["auxiliary"]
        for role in R.ROLES:R.C.new(first/"bin"/role,(run.path/"bin"/role).read_bytes())
        R.C.new(first/"artifact-binding.json",dict(manifest_sha256=run.manifest_hash,auxiliary=old_aux))
        R.C.new(first/"continuation-binding.json",first_resume)
        R.C.new(first/"logs/private.log",b"synthetic fixed-class retained failure evidence")
        failure=dict(schema="cec-recovery-convergence-native-v2",suite="n4",status="FAIL",error="REJOIN_NODE_EXITED",diagnostic=dict(stage="REJOIN_API",error_class="UNEXPECTED_EXCEPTION"),commands=[],continuation=1,state_retained=True,no_initializer=True,owned_cleanup=True,native_proxy_closed=True,original_pins_and_failed_evidence_preserved=True,prior_result_sha256=first_resume["original_result_sha256"],scenarios=dict(race=first_resume["original_race"]))
        R.C.new(first/"result.json",failure)
        old_id=R.C.hashlib.sha256(R.C.encoded(old_aux)).hexdigest()
        R.record_continuation(run.path.parent/"native-continuations.jsonl",run.path,R.RETAINED_RUNTIME,old_id,first_resume)
        return run,selected,extra,evidence,first,failure
    def test_ordinal2_gate_preserves_every_first_attachment_file_and_base_evidence(self):
        run,selected,extra,evidence,first,_=self.failed_first_attachment_fixture()
        R.C.new(evidence/"old-public-evidence.log",b"retained base evidence")
        before={str(path):R.C.digest(path) for path in run.path.rglob("*") if path.is_file()}
        resume=R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=2)
        self.assertEqual(resume["continuation"],2);self.assertEqual(resume["previous_continuation"],1)
        self.assertEqual(resume["previous_continuation_result_sha256"],R.C.digest(first/"result.json"))
        self.assertEqual(before,{str(path):R.C.digest(Path(path)) for path in before})
        for path in first.rglob("*"):
            if path.is_file():self.assertEqual(resume["preserved_files_sha256"][str(path.relative_to(run.path))],R.C.digest(path))
        self.assertIn("evidence/recovery-convergence/old-public-evidence.log",resume["preserved_files_sha256"])
        with self.assertRaisesRegex(R.Refused,"ATTACHMENT_ALREADY_EXISTS"):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=1)
        with self.assertRaisesRegex(R.Refused,"FINAL_LIMIT"):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=3)
    def test_ordinal2_accepts_only_exact_zero_command_startup_failure_and_unchanged_first_binding(self):
        cases=(("status","PASS"),("error","OTHER_FAILURE"),("commands",[dict(label="wallet-change")]),("diagnostic",dict(stage="HEAL_CLI_ACTIVE")),("owned_cleanup",False),("native_proxy_closed",False),("original_pins_and_failed_evidence_preserved",False),("no_initializer",False),("continuation",2))
        for key,value in cases:
            run,selected,extra,_,first,failure=self.failed_first_attachment_fixture();failure[key]=value;(first/"result.json").write_bytes(R.C.encoded(failure))
            with self.assertRaisesRegex(R.Refused,"SECOND_EXACT_STARTUP_FAILURE"):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=2)
        run,selected,extra,_,first,_=self.failed_first_attachment_fixture();binding=R.C.document(first/"continuation-binding.json");binding["recovery_tx_id_hex"]="e"*64;(first/"continuation-binding.json").write_bytes(R.C.encoded(binding))
        with self.assertRaisesRegex(R.Refused,"FIRST_BINDING_CHANGED"):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=2)
        run,selected,extra,_,first,_=self.failed_first_attachment_fixture();(first/"bin/recovery_convergence_fixture").write_bytes(b"mutated auxiliary")
        with self.assertRaisesRegex(R.Refused,"FIRST_AUX_PIN"):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=2)
    def test_final_ordinal2_append_fsync_preserves_row1_prefix_and_refuses_further_launch(self):
        run,selected,extra,_,_,_=self.failed_first_attachment_fixture();ledger=run.path.parent/"native-continuations.jsonl";first_bytes=ledger.read_bytes()
        resume=R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=2)
        with patch.object(R.os,"fsync",wraps=R.os.fsync) as sync:
            row=R.record_continuation(ledger,run.path,R.RETAINED_RUNTIME,"e"*64,resume);self.assertEqual(sync.call_count,2)
        self.assertTrue(ledger.read_bytes().startswith(first_bytes));rows=list(map(json.loads,ledger.read_text().splitlines()))
        self.assertEqual(rows[0]["maximum_continuations"],1);self.assertEqual(rows[1]["continuation"],2);self.assertEqual(rows[1]["maximum_continuations"],2)
        self.assertTrue(row["final_retained_continuation"]);self.assertTrue(row["no_initializer"])
        appended=ledger.read_bytes()
        with self.assertRaisesRegex(R.Refused,"FINAL_LIMIT"):R.record_continuation(ledger,run.path,R.RETAINED_RUNTIME,"f"*64,resume)
        with self.assertRaisesRegex(R.Refused,"FINAL_LIMIT"):R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=2)
        self.assertEqual(ledger.read_bytes(),appended)
        with self.assertRaisesRegex(R.Refused,"FINAL_LIMIT"):R.record_continuation(ledger,run.path,R.RETAINED_RUNTIME,"f"*64,dict(resume,continuation=3))
    def test_second_attachment_creates_only_02_paths_and_preserves_01_bytes(self):
        run,selected,extra,evidence,first,_=self.failed_first_attachment_fixture()
        resume=R.continuation_preflight(run,R.RETAINED_RUNTIME,selected,extra,ordinal=2)
        before={str(path):R.C.digest(path) for path in first.rglob("*") if path.is_file()}
        run.manifest["native_peer_proxies"]={};run.attach_native_peer_proxies=Mock()
        extra["provenance"]=dict(source_files_sha256={"crates/cec-lab/tests/native_sync_proxy.py":extra["roles"]["recovery_convergence_proxy"]["sha256"]})
        store=Mock();store.materialize.side_effect=lambda digest,path,size:R.C.new(path,digest.encode())
        proxy=Mock();proxy.listeners={};module=types.SimpleNamespace(ProxyNetwork=Mock(return_value=proxy))
        with patch.object(R.C,"module",return_value=module):experiment=R.Experiment(run,Mock(),extra,store,4,resume=resume)
        self.assertEqual(experiment.directory,evidence/"continuation-02")
        self.assertTrue(all(call.args[1].parent==experiment.directory/"bin" for call in store.materialize.call_args_list))
        self.assertEqual(before,{str(path):R.C.digest(Path(path)) for path in before})
        R.Experiment.check_preserved_attachment(experiment)
        proxy.close()
    def test_cleanup_failure_blocks_partial_success(self):
        experiment=self.experiment();experiment.run.stop.side_effect=OSError("private diagnostic")
        result=experiment.execute();self.assertEqual(result["status"],"FAIL");self.assertEqual(result["cleanup_error"],"OWNED_CLEANUP_INCOMPLETE")
        self.assertNotIn("private diagnostic",json.dumps(result))
    def test_native_proxy_cleanup_failure_blocks_partial_success(self):
        experiment=self.experiment();experiment.proxies=Mock()
        experiment.proxies.snapshot.return_value={"schema":"cec-native-proxy-counters-v0","payload_recorded":False}
        experiment.proxies.close.side_effect=OSError("private socket detail")
        result=experiment.execute()
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["cleanup_error"],"NATIVE_PROXY_CLEANUP_INCOMPLETE")
        experiment.run.stop.assert_called_once();experiment.proxies.close.assert_called_once()
        self.assertNotIn("private socket detail",json.dumps(result))
    def test_native_proxy_listeners_close_after_owned_daemons(self):
        experiment=self.experiment();events=[];experiment.proxies=Mock()
        experiment.proxies.snapshot.return_value={"schema":"cec-native-proxy-counters-v0","payload_recorded":False}
        experiment.run.stop.side_effect=lambda:events.append("owned-daemons-stopped")
        experiment.proxies.close.side_effect=lambda:events.append("proxy-listeners-closed")
        result=experiment.execute();self.assertEqual(result["status"],"PARTIAL_NATIVE")
        self.assertEqual(events,["owned-daemons-stopped","proxy-listeners-closed"])
        self.assertTrue(result["native_proxy_closed"])
    def test_no_borrow_of_active_validator_transport_identity(self):
        experiment=self.experiment();experiment.run.latest=Mock(return_value={"pid":123});experiment.run.check_process=Mock(return_value=True)
        with self.assertRaisesRegex(R.Refused,"TRANSPORT_OWNER_MUST_BE_STOPPED"):experiment.delivery(1,Path("unused"),"a"*64,(1,2,3))

if __name__=="__main__":unittest.main()
