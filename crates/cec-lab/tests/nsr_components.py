#!/usr/bin/env python3
"""Synthetic component-harness checks; never native/cryptographic qualification."""
import contextlib
import copy
import base64
import hashlib
import os
import importlib.machinery
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("nsr_components",str(ROOT/"scripts/cec-nsr-components.py"))
spec = importlib.util.spec_from_loader(loader.name,loader)
c = importlib.util.module_from_spec(spec); loader.exec_module(c)
maintained_nsr = c.module(ROOT/"scripts/cec-nsr.py","component_tests_maintained_nsr")


def plan(**changes):
    value = dict(schema="cec-nsr-components-plan-v1",logical_id="S2-component",recipe="CALLBACKS_COMPONENT",
        population=c.POPULATION,corpus_entries=5,deadline_seconds=900)
    return {**value,**changes}


def engine_fault_log(phase,address="127.0.0.1:12345"):
    error = f"read message: read tcp 127.0.0.1:23456->{address}: read: connection reset by peer"
    rows = [dict(level="error",module="abci-client",_msg="Stopping abci.socketClient for error: "+error),
        dict(level="error",module="proxy",_msg="consensus connection terminated. Did the application crash? Please restart CometBFT",err=error),
        dict(level="error",module="state",_msg="error in proxyAppConn.FinalizeBlock" if phase == "stage" else
            "client error during proxyAppConn.CommitSync",err=error),
        dict(level="error",module="consensus",_msg="CONSENSUS FAILURE!!!",err=("failed to apply block; error " if phase == "stage" else
            "failed to apply block; error commit failed for application: ")+error),
        dict(level="error",module="proxy",_msg="error while stopping consensus client",error="already stopped")]
    return b"\n".join(json.dumps(row).encode() for row in rows)+b"\nnative guard failed closed: native sync shutdown failed\n"


class PlanTests(unittest.TestCase):
    def test_both_finite_recipes_and_boundaries(self):
        for recipe in c.RECIPES:
            for count in (5,16):
                self.assertEqual(c.validate_plan(plan(recipe=recipe,corpus_entries=count))["corpus_entries"],count)

    def test_one_over_under_bool_and_unlimited_refused(self):
        for fields in ({"corpus_entries":4},{"corpus_entries":17},{"corpus_entries":True},
                {"deadline_seconds":0},{"deadline_seconds":901},{"deadline_seconds":None}):
            with self.assertRaisesRegex(c.Refused,"COMPONENT_PLAN_BOUND"):
                c.validate_plan(plan(**fields))

    def test_no_pp_e2e_or_extra_schema_fields(self):
        for fields in ({"population":"PROOF_PREPARED_FULL_PIPELINE"},{"recipe":"E2E"},{"unlimited":True}):
            with self.assertRaises(c.Refused):
                c.validate_plan(plan(**fields))

    def test_replacement_requires_diagnosis_pair(self):
        for fields in ({"replacement_for":"NSR-01"},{"repair_reason":"DIAGNOSED"},
                {"replacement_for":"OLD-01","repair_reason":"DIAGNOSED"}):
            with self.assertRaisesRegex(c.Refused,"PROSPECTIVE_REPLACEMENT_REASON"):
                c.validate_plan(plan(**fields))
        self.assertEqual(c.validate_plan(plan(replacement_for="NSR-01",repair_reason="CORPUS_REPAIRED"))["replacement_for"],"NSR-01")

    def test_ledger_population_is_reliability_not_formal(self):
        row = c.ledger_plan(plan())
        self.assertEqual((row["stage"],row["cell"],row["repetition"],row["population"]),
            ("reliability",None,None,c.POPULATION))

    def test_funded_unique_inventory_at_exact_maximum(self):
        resources = dict(checkpoint_interval_ms=15000,native_block_max_bytes=33554432,aggregate_worker_budget=128)
        nsr = types.SimpleNamespace(LIMITS=dict(max_checkpoint_bytes=16777216,max_checkpoint_transactions=1024),RESOURCES=resources)
        value = c.network_plan(plan(corpus_entries=16),nsr)
        self.assertEqual(value["validator_count"],9)
        self.assertEqual(len(value["wallets"]),35)
        self.assertEqual(len({row["name"] for row in value["wallets"]}),35)
        self.assertEqual(sum(len(row["allocations_atomic"]) for row in value["wallets"]),20)
        self.assertEqual(value["local"],resources)


class ReaderAndExecutionTests(unittest.TestCase):
    def test_duplicate_nonfinite_and_oversized_input_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"plan.json"
            for raw in ('{"schema":1,"schema":2}','{"value":NaN}'):
                path.write_text(raw)
                with self.assertRaises(c.Refused): c.read(path)
            path.write_bytes(b" "*9)
            with self.assertRaisesRegex(c.Refused,"INPUT_BOUND"): c.read(path,8)

    def test_source_binding_changed_missing_and_traversal_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); file = root/"source.py"; file.write_text("one")
            build = {"provenance":{"source_manifest":{"source.py":c.sha(file)}}}
            c.verify_sources(root,build,("source.py",))
            file.write_text("two")
            with self.assertRaisesRegex(c.Refused,"QUALIFIED_SOURCE_CHANGED"): c.verify_sources(root,build)
            with self.assertRaisesRegex(c.Refused,"SOURCE_MANIFEST"): c.verify_sources(root,build,("required.py",))
            build["provenance"]["source_manifest"] = {"../escape.py":"a"*64}
            with self.assertRaisesRegex(c.Refused,"SOURCE_MANIFEST_PATH"): c.verify_sources(root,build)

    def test_filtered_ignored_failed_and_missing_marker_never_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"stdout"
            for raw in ("running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored",
                    "running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored",
                    "running 1 test\nMARK\ntest result: ok. 0 passed; 0 failed; 1 ignored",
                    "running 11 tests\nMARK\ntest result: ok. 1 passed; 0 failed; 0 ignored"):
                path.write_text(raw)
                with self.assertRaisesRegex(c.Refused,"CALLBACK_TEST_NOT_EXECUTED"):
                    c.verify_test_result(directory,{"exit_code":0,"timed_out":False},"MARK")
            path.write_text("running 1 test\nMARK\ntest result: ok. 1 passed; 0 failed; 0 ignored; 99 filtered out")
            c.verify_test_result(directory,{"exit_code":0,"timed_out":False},"MARK")
            for record in ({"exit_code":1,"timed_out":False},{"exit_code":0,"timed_out":True}):
                with self.assertRaisesRegex(c.Refused,"CALLBACK_TEST_EXIT"): c.verify_test_result(directory,record,"MARK")

    def test_public_projection_has_no_wallets_paths_or_payment_denominator(self):
        result = dict(status="PASS",recipe="CALLBACKS_COMPONENT",corpus_entries=5,cleanup="STOPPED",
            owned_survivors=0,wallet="alice",raw_log="/private/run",completed_unique=None)
        value = c.public_result(result,types.SimpleNamespace())
        self.assertEqual(value["population"],c.POPULATION)
        self.assertFalse(value["benchmark_claim"])
        self.assertFalse(value["native_engine_exercised"])
        self.assertNotIn("completed_unique",value)
        self.assertNotIn("wallet",value)
        self.assertNotIn("raw_log",value)


class SyntheticWorker:
    def __init__(self, root, initialization_fails=False, corpus_fails=False, filtered_test=False):
        self.root = root; self.events = []; self.initialization_fails = initialization_fails
        self.corpus_fails = corpus_fails; self.filtered_test = filtered_test
        self.run_path = root/"run"; self.plan_path = root/"plan.json"; self.plan_path.write_text(json.dumps(plan()))
        self.results = []; self.records = []; self.started = False; owner = self
        def write(path,value):
            path = Path(path); path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(value))
        def private(path,create=False):
            path = Path(path)
            if create: path.mkdir(parents=True,exist_ok=True)
            return path
        class Ledger:
            def __init__(self,path): pass
            def start(self,p,identity,run):
                owner.events.append("ledger-start"); return "NSR-01"
            def finish(self,attempt,result):
                owner.events.append("ledger-finish"); owner.results.append(copy.deepcopy(result))
        class Run:
            def __init__(self,path):
                self.path = Path(path); self.manifest = {"run_id":"a"*32}; self.manifest_hash = "b"*64
            def processes(self): return []
            def stop(self): owner.events.append("stop"); return {"status":"STOPPED"}
            def check_process(self,value): return False
            def start(self): owner.started = True; raise AssertionError("component must never start")
        class Commands:
            def __init__(self,path,repository): self.path = Path(path); self.active = []; self.records = []
            def run(self,label,argv,timeout,environment=None):
                owner.events.append(label); self.path.mkdir(parents=True,exist_ok=True)
                record = dict(exit_code=1 if label == "corpus" and owner.corpus_fails else 0,timed_out=False)
                self.records.append(record)
                if label in ("callbacks","cold-after-commit"):
                    directory = self.path/label; directory.mkdir()
                    index = 0 if label == "callbacks" else 1
                    raw = "running 0 tests" if owner.filtered_test else "running 1 test"
                    (directory/"stdout").write_text(raw+"\n"+c.TESTS[index][1]+"\n1 passed; 0 failed; 0 ignored")
                    marker = owner.run_path/"evidence/p1-callback-tests/COMPONENT-ONLY.json"
                    marker.parent.mkdir(parents=True,exist_ok=True); marker.write_text("{}")
                return record
        def initialize(args):
            owner.events.append("initialize")
            if owner.initialization_fails: raise RuntimeError("synthetic init refusal")
            owner.run_path.mkdir()
        self.nsr = types.SimpleNamespace(write=write,private_directory=private,Ledger=Ledger,Commands=Commands,
            check_timers=lambda run:{"checkpoint_interval_ms":15000})
        self.lab = types.SimpleNamespace(command=lambda *args:None,initialize=initialize,Run=Run)
        self.store = types.SimpleNamespace(root=root,materialize=lambda digest,path,size:Path(path).write_bytes(b"image"))
        self.cp = types.SimpleNamespace(load_corpus=lambda run,directory,measured:dict(entries=[{}]*5,signer_count=8))
        self.context = dict(nsr=self.nsr,cp=self.cp,lab=self.lab,plan=plan(),repository=root,run_path=self.run_path,
            store=self.store,funded={},auxiliary={"roles":{"p1_corpus":{"sha256":"c"*64,"bytes":5}}},
            components={"roles":{"p1_abci_tests":{"sha256":"d"*64,"bytes":5}}})
        self.args = types.SimpleNamespace(plan=self.plan_path,artifact_build="a"*64,auxiliary_build="b"*64,
            component_build="c"*64,engine_guard_candidate=root/"guard.json")

    def execute(self):
        with patch.object(c.signal,"signal"),patch.object(c.subprocess,"check_output",return_value="e"*40),\
                patch.dict(c.os.environ,{},clear=False),contextlib.redirect_stdout(io.StringIO()),\
                patch.object(c,"observe_signing_identities",side_effect=lambda run,endpoint: getattr(self,"synthetic_identity",None)
                    or dict(status="NOT_ESTABLISHED")) :
            return c.worker(self.args,self.context)


class LedgerLifecycleTests(unittest.TestCase):
    def test_failed_initializer_consumes_once_and_finishes(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory),initialization_fails=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.events,["ledger-start","initialize","ledger-finish"])
            self.assertEqual(fixture.results[0]["status"],"FAIL")
            self.assertIsNone(fixture.results[0]["completed_unique"])

    def test_failed_preparation_retains_attempt_and_original_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory),corpus_fails=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.events,["ledger-start","initialize","corpus","stop","ledger-finish"])
            self.assertEqual(fixture.results[0]["failure_code"],"CORPUS_PREPARATION_FAILED")
            self.assertEqual(fixture.results[0]["owned_survivors"],0)

    def test_both_genuine_test_roles_requested_component_never_starts(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory))
            self.assertEqual(fixture.execute(),0)
            self.assertFalse(fixture.started)
            self.assertEqual(fixture.events,["ledger-start","initialize","corpus","callbacks","cold-after-commit","stop","ledger-finish"])
            self.assertEqual(fixture.results[0]["callback_suite"],"PASS")
            self.assertEqual(fixture.results[0]["cold_after_commit"],"PASS")
            self.assertIsNone(fixture.results[0]["completed_unique"])

    def test_filtered_test_is_retained_failed_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory),filtered_test=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["failure_code"],"CALLBACK_TEST_NOT_EXECUTED")
            self.assertEqual(fixture.events[-2:],["stop","ledger-finish"])

    def test_wrong_signer_count_refused_before_any_callback(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory))
            fixture.cp.load_corpus = lambda *args:dict(entries=[{}]*5,signer_count=9)
            self.assertEqual(fixture.execute(),1)
            self.assertNotIn("callbacks",fixture.events)
            self.assertEqual(fixture.results[0]["failure_code"],"CORPUS_POPULATION")

    def test_failed_result_persistence_cannot_finish_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory)); original = fixture.nsr.write
            def fail_result(path,value):
                if Path(path).name == "result.json": raise OSError("synthetic full disk")
                original(path,value)
            fixture.nsr.write = fail_result
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["failure_code"],"RESULT_PERSISTENCE_FAILED")
            self.assertIsNone(fixture.results[0]["result_sha256"])


class SupervisorTests(unittest.TestCase):
    def test_abandoned_attempt_finished_fail_once_after_reaping(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); fixture = SyntheticWorker(root)
            row = dict(run_directory=str(fixture.run_path),attempt_id="NSR-01",
                plan_sha256=c.sha(fixture.plan_path),component_build=fixture.args.component_build)
            fixture.nsr.read = lambda path:dict(attempts=[row])
            c.finish_abandoned(fixture.context,fixture.args)
            self.assertEqual(fixture.results[0]["failure_code"],"COMPONENT_WORKER_INTERRUPTED")
            self.assertEqual(fixture.results[0]["cleanup"],"INCOMPLETE")
            row["finished_ns"] = 1
            c.finish_abandoned(fixture.context,fixture.args)
            self.assertEqual(len(fixture.results),1)

    def test_supervisor_refuses_other_attempt_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory))
            fixture.nsr.read = lambda path:dict(attempts=[dict(run_directory=str(fixture.run_path),
                attempt_id="NSR-01",plan_sha256="wrong",component_build=fixture.args.component_build)])
            with self.assertRaisesRegex(c.Refused,"OWNED_ATTEMPT_IDENTITY"):
                c.finish_abandoned(fixture.context,fixture.args)
            self.assertEqual(fixture.results,[])

    def test_fallback_checks_generation_before_signalling(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory)); command = fixture.run_path/"evidence/components/commands/corpus"
            command.mkdir(parents=True)
            (command/"active.json").write_text(json.dumps(dict(pid=101,start_ticks=1,boot_id="wrong",argv=[str(command/"image")])) )
            fixture.nsr.process_sample = lambda pid:dict(start_ticks=1)
            with patch.object(c.os,"killpg") as kill:
                with self.assertRaisesRegex(c.Refused,"OWNED_COMMAND_GENERATION"):
                    c.fallback_commands(fixture.context)
                kill.assert_not_called()

    def test_native_cleanup_runs_even_if_fallback_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory)); fixture.run_path.mkdir()
            (fixture.run_path/"manifest.json").write_text("{}")
            with patch.object(c,"fallback_commands",side_effect=c.Refused("OWNED_COMMAND_GENERATION")):
                cleanup = c.supervisor_cleanup(fixture.context)
            self.assertEqual(fixture.events,["stop"])
            self.assertEqual(cleanup["native"],"PASS")
            self.assertEqual(cleanup["owned_survivors"],0)
            self.assertEqual(cleanup["status"],"FAIL")

    def test_abandoned_cleanup_only_reaped_with_positive_census(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = SyntheticWorker(Path(directory)); fixture.run_path.mkdir()
            (fixture.run_path/"manifest.json").write_text("{}")
            with patch.object(c,"fallback_commands"):
                cleanup = c.supervisor_cleanup(fixture.context)
            self.assertEqual(cleanup["status"],"SUPERVISOR_REAPED")


class NativeRoutingTests(unittest.TestCase):
    def native_fixture(self,root,low_final=False,scan_failure=False,metric_failure=False,incomplete_start=False,
            expected_missing_final=False,unexpected_missing_final=False,dual_missing_final=False):
        fixture = SyntheticWorker(root); fixture.context["plan"] = plan(recipe="NATIVE_STAGE_COMMIT")
        fixture.synthetic_identity = dict(status="PASS_IDENTITY_OBSERVATIONS_ONLY",validators=[dict(operator_id="v"+str(i),
            **{key:"synthetic" for key in ("cec_database_path","cec_identity_path","native_home_path","native_guard_path",
            "cec_key_sha256","cec_guard_header_sha256","native_key_sha256","native_guard_create_identity_sha256")},
            reserve_count=2,durable_sequence=3) for i in range(9)])
        fixture.context["auxiliary"]["roles"].update(p1_fault_node=dict(sha256="f"*64,bytes=5),
            nsr_privacy=dict(sha256="e"*64,bytes=5))
        fixture.context["selected"] = dict(roles={key:dict(sha256="d"*64,bytes=5) for key in ("engine_guard","node","generator")})
        fixture.lab.subprocess = types.SimpleNamespace(Popen=lambda *args,**kwargs:None)
        def materialize(digest,path,size):
            path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(b"image")
        fixture.store.materialize = materialize
        class Run:
            def __init__(self,path):
                self.path = path; self.live = False; self.record = None
                self.engine = None
                self.manifest = {"run_id":"a"*32,"validators":[dict(operator_id="v0",engine_home="validators/v0/comet-home",
                    abci_address="127.0.0.1:12345",api_address="v0")]}; self.manifest_hash = "b"*64
                self.manifest["validators"] += [dict(operator_id="v"+str(i),api_address="v"+str(i)) for i in range(1,9)]
                (path/"manifest.json").write_text(json.dumps(self.manifest))
            def processes(self): return [self.record,self.engine] if self.record is not None else []
            def latest(self,records,operator,kind): return next((r for r in reversed(records) if r["kind"] == kind),None)
            def check_process(self,row): return self.live
            def start(self):
                fixture.events.append("native-start"); self.live = True
                self.record = dict(operator="v0",kind="node",pid=len(fixture.events),start_ticks=str(len(fixture.events)),
                    boot_id="11111111-1111-1111-1111-111111111111",executable=str(getattr(fixture,"next_image",self.path/"bin/cec-node")))
                self.engine = {**self.record,"kind":"engine","pid":self.record["pid"]+1000,
                    "executable":str(self.path/"bin/cec-engine-guard")}
                if dual_missing_final:
                    guard = self.path/"bin/cec-engine-guard"; guard.parent.mkdir(parents=True,exist_ok=True); guard.write_bytes(b"engine")
                    fixture.context["selected"]["roles"]["engine_guard"]["sha256"] = c.sha(guard)
                    self.engine["log"] = "logs/v0-engine-"+f"{self.engine['pid']:032x}"+".log"
                    log = self.path/self.engine["log"]; log.parent.mkdir(parents=True,exist_ok=True)
                    log.write_bytes(engine_fault_log(getattr(fixture,"phase","stage")))
                    child = types.SimpleNamespace(pid=self.engine["pid"],poll=lambda:1 if getattr(fixture,"fault_crashed",False) else None)
                    original_child = fixture.mock_engine_child; fixture.mock_engine_child = child
                    try:
                        fixture.lab.subprocess.Popen([str(guard),"start","--home",str(self.path/"validators/v0/comet-home")])
                    finally: fixture.mock_engine_child = original_child
                (self.path/"processes.json").write_text(json.dumps(dict(run_id=self.manifest["run_id"],
                    manifest_sha256=self.manifest_hash,processes=self.processes())))
                return {"ready":True}
            def stop(self): fixture.events.append("native-stop"); self.live = False; return {"status":"STOPPED"}
        fixture.lab.Run = Run
        fixture.mock_engine_child = None
        fixture.lab.subprocess.Popen = lambda *args,**kwargs:fixture.mock_engine_child
        class Metrics:
            def __init__(self,lab,run,cp,path):
                self.endpoints = []; self.run = run; path.write_text("{}\n")
                self.failures = ["MEMORY_HEADROOM"] if metric_failure else []
            def capture(self,phase):
                fixture.events.append("metrics-"+phase)
                nodes = [dict(operator_index=i,generation={},metrics={},errors=[],
                    processes=[dict(kind=kind,counters={}) for kind in ("node","engine")],
                    health=dict(height=7 if low_final and phase == "final" else 8)) for i in range(9)]
                incomplete = (incomplete_start and phase == "startup" and len(self.endpoints) > 0) or \
                    ((expected_missing_final or unexpected_missing_final or dual_missing_final) and phase == "cleanup_boundary"
                        and getattr(fixture,"fault_crashed",False))
                if incomplete:
                    nodes[0].update(generation=None,metrics=None,health=None,errors=["OWNED_ROLE_CENSUS"])
                    nodes[0]["processes"] = [dict(kind="engine",counters={})]
                    if dual_missing_final:
                        nodes[0].update(processes=[],errors=["OWNED_ROLE_CENSUS","OWNED_ROLE_CENSUS"])
                    if unexpected_missing_final: nodes[1]["metrics"] = None
                value = dict(phase=phase,complete=not incomplete,nodes=nodes)
                self.endpoints.append(value); return value
            def start(self): self.capture("startup")
            def stop(self): fixture.events.append("metrics-stop")
        fixture.nsr.Metrics = Metrics
        fixture.nsr.read = lambda path:json.loads(Path(path).read_text())
        fixture.cp.namespace_setup = lambda repository:fixture.events.append("namespace")
        fixture.cp.load_corpus = lambda *args:dict(entries=[dict(index=i) for i in range(5)],signer_count=9)
        def fault_phase(lab,run,image,entry,directory,evidence,phase,summary):
            fixture.events.append("fault-"+phase)
            fixture.phase = phase
            self.assertEqual(entry["index"],1 if phase == "stage" else 2)
            self.assertEqual(image,fixture.run_path/"bin/p1-fault-node")
            summary["phase"] = phase
            run.stop(); fixture.next_image = image; run.start()
            summary.update(status="PASS",phase=phase,native_occurrences=1,fault_events=1,
                observed_exit_code=86 if phase == "stage" else 87,expected_exit_code=86 if phase == "stage" else 87)
            fault_directory = evidence/("fault-"+phase); fault_directory.mkdir()
            (fault_directory/"event.jsonl").write_text("{}\n")
            fixture.fault_crashed = True; run.stop(); fixture.fault_crashed = False
            fixture.next_image = run.path/"bin/cec-node"; run.start()
            summary["checkpoint_height"] = 8
            for height in (7,8): lab.request("v0",dict(operation="get_checkpoint",height=height))
        fixture.cp.fault_phase = fault_phase
        state = dict(root_hex="1"*64,state_hash_hex="2"*64,native_tip_hex="3"*64,tree_size=2,spent_count=1,issued_atomic="10",burned_atomic="0")
        fixture.lab.request = lambda address,body,**kwargs:dict(height=body["height"],replay={
            **{key:state[key] for key in ("root_hex","state_hash_hex","tree_size")},"engine_block_hash_hex":state["native_tip_hex"]})
        def verify(lab,run,context):
            fixture.events.append("existing-nine-replay")
            for operator in run.manifest["validators"]: lab.request(operator["api_address"],dict(operation="get_checkpoint",height=8))
            return dict(status="PASS",height=8,validators=9,verified=state,evidence="signed-history")
        fixture.cp.verify_after_measurement = verify
        fixture.cp.recheck_prefix = lambda *args:[b"x"*32]*9
        fixture.cp.safe_fault_phase = lambda row:{key:row[key] for key in ("status","phase","native_occurrences")}
        def prepare_scan(run,verified,candidate,evidence,**kwargs):
            self.assertFalse(run.live); self.assertTrue(kwargs["require_stopped"]())
            fixture.events.append("scan-plan")
            output = evidence/"scan.json"; output.write_text(json.dumps(dict(status="FAIL" if scan_failure else "PASS")))
            return dict(required_nofile=0,plan_path=evidence/"scan-plan.json",output_file=output,snapshot={})
        fixture.context["exporter"] = types.SimpleNamespace(endpoint_projection=lambda value:value,
            prepare_scan=prepare_scan,verify_unchanged=lambda *args,**kwargs:fixture.events.append("unchanged"))
        return fixture

    def test_native_recipe_routes_both_real_helper_phases_restart_final_and_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory))
            self.assertEqual(fixture.execute(),0)
            self.assertEqual(fixture.events.count("initialize"),1)
            self.assertEqual(fixture.events.count("ledger-start"),1)
            self.assertEqual(fixture.events.count("fault-stage"),1)
            self.assertEqual(fixture.events.count("fault-commit"),1)
            self.assertEqual(fixture.events.count("existing-nine-replay"),2)
            capture = json.loads((fixture.run_path/"evidence/components/economic-capture-input.json").read_text())
            self.assertEqual(len(capture["pre_restart"]["checkpoints"]),9)
            self.assertEqual(len(capture["post_restart"]["checkpoints"]),9)
            self.assertEqual([row["phase"] for row in capture["faults"]],["stage","commit"])
            self.assertFalse(fixture.results[0]["private_history_completeness_claim"])
            self.assertIn("metrics-cleanup_boundary",fixture.events)
            self.assertLess(fixture.events.index("metrics-final"),fixture.events.index("scan-plan"))
            self.assertEqual(fixture.results[0]["privacy_status"],"PASS")
            self.assertEqual(fixture.results[0]["owned_survivors"],0)
            self.assertIsNone(fixture.results[0]["completed_unique"])

    def test_required_identity_unknown_preserves_replay_and_refuses_aggregate_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory)); fixture.synthetic_identity = dict(status="NOT_ESTABLISHED")
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["economic_identity_status"],"NOT_ESTABLISHED")
            self.assertEqual(fixture.results[0]["restart_replay"],"PASS")
            self.assertEqual(fixture.results[0]["failure_code"],"SIGNING_IDENTITY_NOT_ESTABLISHED")
            self.assertEqual(fixture.events.count("existing-nine-replay"),2)
            self.assertNotIn("scan-plan",fixture.events)
            self.assertEqual(fixture.results[0]["cleanup"],"STOPPED")

    def test_missing_final_height_cannot_pass_or_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory),low_final=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["failure_code"],"FINAL_COUNTER_ENDPOINT_INCOMPLETE")
            self.assertNotIn("scan-plan",fixture.events)
            self.assertEqual(fixture.events[-1],"ledger-finish")

    def test_scanner_failure_remains_failed_retained_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory),scan_failure=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["privacy_status"],"FAIL")
            self.assertEqual(fixture.results[0]["failure_code"],"STOPPED_PRIVACY_SCAN_FAILED")
            self.assertEqual(fixture.events.count("ledger-finish"),1)

    def test_periodic_memory_failure_cannot_be_hidden_by_complete_final(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory),metric_failure=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["failure_code"],"DIAGNOSTIC_METRIC_FAILURE")
            self.assertEqual(fixture.results[0]["metric_failures"],["MEMORY_HEADROOM"])
            self.assertNotIn("scan-plan",fixture.events)

    def test_incomplete_generation_start_is_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory),incomplete_start=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["failure_code"],"GENERATION_STARTUP_COUNTER_INCOMPLETE")

    def test_expected_crashed_slot_has_explicit_missing_counter_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory),expected_missing_final=True)
            self.assertEqual(fixture.execute(),0)
            result = fixture.results[0]
            self.assertFalse(result["all_generation_counters_complete"])
            self.assertEqual(result["counter_unavailability_reason"],"EXPECTED_FAULT_PROCESS_EXIT_BEFORE_FINAL_COUNTER_READ")
            self.assertEqual(len(result["missing_generation_final_counters"]),2)
            public = c.public_result(result,fixture.cp)
            self.assertFalse(public["performance_claim"])
            self.assertNotIn("missing_generation_final_counters",public)

    def test_other_missing_slot_never_relabels_as_expected_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory),unexpected_missing_final=True)
            self.assertEqual(fixture.execute(),1)
            self.assertEqual(fixture.results[0]["failure_code"],"GENERATION_ENDPOINT_CAPTURE_FAILED")

    def test_audited_native_engine_loss_keeps_terminal_counters_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.native_fixture(Path(directory),dual_missing_final=True)
            self.assertEqual(fixture.execute(),0)
            result = fixture.results[0]
            self.assertFalse(result["all_generation_counters_complete"])
            self.assertEqual(result["counter_unavailability_reason"],"EXPECTED_INJECTED_ABCI_ENGINE_EXIT_BEFORE_FINAL_COUNTER_READ")
            self.assertEqual(len(result["missing_generation_final_counters"]),2)
            for phase in result["fault_phases"]:
                self.assertEqual(phase["fault_engine_exit_audit"]["observed_exit_code"],1)
            self.assertFalse(c.public_result(result,fixture.cp)["performance_claim"])

    def test_expected_exit_cannot_hide_missing_engine_or_wrong_gap(self):
        nodes = [dict(operator_index=i,generation={},metrics={},health={},errors=[],
            processes=[dict(kind=kind,counters={}) for kind in ("node","engine")]) for i in range(9)]
        nodes[0].update(generation=None,metrics=None,health=None,errors=["OWNED_ROLE_CENSUS"],
            processes=[dict(kind="engine",counters={})])
        summary = dict(fault_events=1,observed_exit_code=86,expected_exit_code=86)
        record = dict(pid=5,start_ticks="10",boot_id="11111111-1111-1111-1111-111111111111",executable="/private/bin/p1-fault-node")
        summary["fault_node_generation"] = c.node_generation(record)
        self.assertTrue(c.expected_fault_counter_gap(dict(nodes=nodes),summary,record,record["executable"]))
        for index in (0,1,8):
            changed = copy.deepcopy(nodes); changed[index]["processes"] = []
            self.assertFalse(c.expected_fault_counter_gap(dict(nodes=changed),summary,record,record["executable"]))
        changed = copy.deepcopy(nodes); changed[0]["errors"] = ["METRIC_ENDPOINT_UNAVAILABLE"]
        self.assertFalse(c.expected_fault_counter_gap(dict(nodes=changed),summary,record,record["executable"]))

    def test_previous_fault_event_cannot_classify_later_production_loss(self):
        record = dict(pid=5,start_ticks="10",boot_id="11111111-1111-1111-1111-111111111111",executable="/private/bin/p1-fault-node")
        summary = dict(fault_events=1,observed_exit_code=87,expected_exit_code=87,fault_node_generation=c.node_generation(record))
        nodes = [dict(operator_index=i,generation={},metrics={},health={},errors=[],
            processes=[dict(kind=kind,counters={}) for kind in ("node","engine")]) for i in range(9)]
        nodes[0].update(generation=None,metrics=None,health=None,errors=["OWNED_ROLE_CENSUS"],
            processes=[dict(kind="engine",counters={})])
        self.assertTrue(c.expected_fault_counter_gap(dict(nodes=nodes),summary,record,record["executable"]))
        later = {**record,"pid":6,"start_ticks":"11","executable":"/private/bin/cec-node"}
        self.assertFalse(c.expected_fault_counter_gap(dict(nodes=nodes),summary,later,record["executable"]))
        replacement = {**record,"pid":6,"start_ticks":"11"}
        self.assertFalse(c.expected_fault_counter_gap(dict(nodes=nodes),summary,replacement,record["executable"]))


class FaultEngineAuditTests(unittest.TestCase):
    def fixture(self,root,phase="stage"):
        image = root/"bin/cec-engine-guard"; image.parent.mkdir(); image.write_bytes(b"qualified engine")
        record = dict(pid=21,start_ticks="15",boot_id="11111111-1111-1111-1111-111111111111",
            executable=str(image),log="logs/v0-engine-"+"a"*32+".log",terminal=None)
        path = root/record["log"]; path.parent.mkdir(); path.write_bytes(engine_fault_log(phase))
        run = types.SimpleNamespace(path=root,manifest=dict(validators=[dict(operator_id="v0",engine_home="validators/v0/home",
            abci_address="127.0.0.1:12345")]))
        summary = dict(phase=phase,fault_engine_generation=c.node_generation(record))
        child = types.SimpleNamespace(pid=21,poll=lambda:1)
        return run,summary,record,{21:child},c.sha(image),path

    def test_only_exact_confirmed_native_crash_sequence_both_phases(self):
        for phase in ("stage","commit"):
            with tempfile.TemporaryDirectory() as directory:
                run,summary,record,handles,digest,path = self.fixture(Path(directory),phase)
                audit = c.fault_engine_exit_audit(run,summary,record,handles,digest)
                self.assertEqual(audit["phase"],phase)
                self.assertEqual(audit["log_sha256"],c.sha(path))
                self.assertEqual(audit["generation"],c.node_generation(record))
                self.assertEqual(audit["observed_exit_code"],1)

    def test_async_proxy_reset_interleaves_without_changing_causal_failure_order(self):
        for phase in ("stage","commit"):
            for position in (1,2,3):
                with self.subTest(phase=phase,proxy_position=position), tempfile.TemporaryDirectory() as directory:
                    run,summary,record,handles,digest,path = self.fixture(Path(directory),phase)
                    rows = path.read_bytes().splitlines(); proxy = rows.pop(1); rows.insert(position,proxy)
                    path.write_bytes(b"\n".join(rows)+b"\n")
                    audit = c.fault_engine_exit_audit(run,summary,record,handles,digest)
                    self.assertEqual(audit["phase"],phase)
                    self.assertEqual(audit["generation"],c.node_generation(record))
                    self.assertEqual(audit["observed_exit_code"],1)
                    self.assertEqual(audit["log_sha256"],c.sha(path))

    def test_async_reset_refuses_missing_duplicate_mixed_or_uncaused_fault_messages(self):
        for phase in ("stage","commit"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                run,summary,record,handles,digest,path = self.fixture(Path(directory),phase)
                rows = path.read_bytes().splitlines(); socket,proxy,callback,consensus,cleanup,tail = rows
                alternate = [socket,callback,consensus,proxy,cleanup,tail]
                foreign_proxy = proxy.replace(b"127.0.0.1:23456",b"127.0.0.1:23457")
                unrelated_proxy = json.dumps(dict(level="error",module="proxy",_msg="unrelated connection failure",err="ambiguous")).encode()
                variants = [
                    [proxy,socket,callback,consensus,cleanup,tail],
                    [socket,consensus,callback,proxy,cleanup,tail],
                    [socket,callback,consensus,cleanup,proxy,tail],
                    [socket,callback,consensus,foreign_proxy,cleanup,tail],
                    [socket,callback,consensus,proxy,unrelated_proxy,cleanup,tail],
                    [socket,callback,consensus,proxy,cleanup,cleanup,tail],
                    [socket,callback,consensus,proxy,cleanup,b"native guard failed closed: other"],
                ]
                for item in (socket,proxy,callback,consensus):
                    index = alternate.index(item)
                    variants.append(alternate[:index]+alternate[index+1:])
                    variants.append(alternate[:index]+[item]+alternate[index:])
                for index,variant in enumerate(variants):
                    with self.subTest(phase=phase,invalid_case=index):
                        path.write_bytes(b"\n".join(variant)+b"\n")
                        self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,digest))
                path.write_bytes(engine_fault_log("commit" if phase=="stage" else "stage"))
                self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,digest))

    def test_observed_async_order_still_requires_trusted_exit_generation_and_image(self):
        for phase in ("stage","commit"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                run,summary,record,handles,digest,path = self.fixture(Path(directory),phase)
                rows = path.read_bytes().splitlines(); proxy = rows.pop(1); rows.insert(3,proxy)
                path.write_bytes(b"\n".join(rows)+b"\n")
                for code in (None,0,2,-15,86,87):
                    child = types.SimpleNamespace(pid=21,poll=lambda code=code:code)
                    self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,{21:child},digest))
                self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,{},digest))
                for changes in (dict(pid=22),dict(start_ticks="16"),
                        dict(boot_id="22222222-2222-2222-2222-222222222222"),
                        dict(termination_signal="SIGTERM"),dict(terminal="STOPPED_EXIT_UNOBSERVED")):
                    self.assertIsNone(c.fault_engine_exit_audit(run,summary,{**record,**changes},handles,digest))
                self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,"0"*64))

    def test_wrong_or_unknown_exit_no_trusted_handle_wrong_generation_and_signal_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            run,summary,record,handles,digest,path = self.fixture(Path(directory))
            for code in (None,0,2,-15,86,87):
                child = types.SimpleNamespace(pid=21,poll=lambda code=code:code)
                self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,{21:child},digest))
            self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,{},digest))
            self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,{21:types.SimpleNamespace(pid=22,poll=lambda:1)},digest))
            for changes in (dict(pid=22),dict(start_ticks="16"),dict(boot_id="22222222-2222-2222-2222-222222222222"),
                    dict(executable=str(run.path/"other")),dict(termination_signal="SIGTERM"),dict(terminal="STOPPED_EXIT_UNOBSERVED")):
                self.assertIsNone(c.fault_engine_exit_audit(run,summary,{**record,**changes},handles,digest))
            self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,"0"*64))

    def test_wrong_endpoint_callback_order_error_class_and_unexpected_shutdown_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            run,summary,record,handles,digest,path = self.fixture(Path(directory))
            original = path.read_bytes()
            variants = [engine_fault_log("commit"),engine_fault_log("stage","127.0.0.1:54321"),
                original.replace(b"connection reset by peer",b"connection refused"),
                original.replace(b"native sync shutdown failed",b"native sync listener stopped unexpectedly"),
                original.replace(b"\"module\": \"state\"",b"\"module\": \"proxy\""),
                b"\n".join(original.splitlines()[::-1])+b"\n",
                original.replace(b'"level": "error", "module": "state"',b'"level": "info", "module": "state"'),
                original.replace(b'"error": "already stopped"',b'"error": "database close failed"'),
                b"not-json\n"+original,original+b"extra\n"]
            for raw in variants:
                path.write_bytes(raw)
                self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,digest))
            path.write_bytes(original)
            summary["phase"] = "other"
            self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,digest))

    def test_path_gap_symlink_and_finite_log_bound_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            run,summary,record,handles,digest,path = self.fixture(Path(directory))
            for relative in ("../outside.log","logs/other-engine-"+"a"*32+".log",record["log"]+"missing"):
                self.assertIsNone(c.fault_engine_exit_audit(run,summary,{**record,"log":relative},handles,digest))
            original = path.read_bytes(); path.unlink(); target = run.path/"other"; target.write_bytes(original); path.symlink_to(target)
            self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,digest))
            path.unlink(); path.write_bytes(b"x"*(16*1024**2+1))
            self.assertIsNone(c.fault_engine_exit_audit(run,summary,record,handles,digest))

    def test_dual_gap_requires_exact_generation_image_proof_and_eight_complete_peers(self):
        with tempfile.TemporaryDirectory() as directory:
            run,summary,engine,handles,digest,path = self.fixture(Path(directory))
            node = {**engine,"pid":20,"start_ticks":"14","executable":str(run.path/"bin/p1-fault-node")}
            summary.update(fault_events=1,expected_exit_code=86,observed_exit_code=86,fault_node_generation=c.node_generation(node))
            summary["fault_engine_exit_audit"] = c.fault_engine_exit_audit(run,summary,engine,handles,digest)
            nodes = [dict(operator_index=i,generation={},metrics={},health={},errors=[],
                processes=[dict(kind=kind,counters={}) for kind in ("node","engine")]) for i in range(9)]
            nodes[0].update(generation=None,metrics=None,health=None,errors=["OWNED_ROLE_CENSUS","OWNED_ROLE_CENSUS"],processes=[])
            self.assertTrue(c.expected_fault_counter_gap(dict(nodes=nodes),summary,node,node["executable"],engine,digest))
            for index in range(1,9):
                changed = copy.deepcopy(nodes); changed[index]["processes"].pop()
                self.assertFalse(c.expected_fault_counter_gap(dict(nodes=changed),summary,node,node["executable"],engine,digest))
            for changes in (dict(pid=22),dict(termination_signal="SIGTERM"),dict(terminal="NOT_RUNNING_EXIT_UNOBSERVED")):
                self.assertFalse(c.expected_fault_counter_gap(dict(nodes=nodes),summary,node,node["executable"],{**engine,**changes},digest))
            for key,value in (("observed_exit_code",2),("image_sha256","0"*64),("phase","commit"),("reason","OTHER")):
                changed = copy.deepcopy(summary); changed["fault_engine_exit_audit"][key] = value
                self.assertFalse(c.expected_fault_counter_gap(dict(nodes=nodes),changed,node,node["executable"],engine,digest))
            changed = copy.deepcopy(summary); changed.pop("fault_engine_exit_audit")
            self.assertFalse(c.expected_fault_counter_gap(dict(nodes=nodes),changed,node,node["executable"],engine,digest))

    def test_trusted_child_capture_preserves_exact_launch_and_restores_after_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); run = types.SimpleNamespace(path=root,
                manifest=dict(validators=[dict(operator_id="v0",engine_home="validators/v0/home")]))
            children = []; calls = []
            def popen(argv,**kwargs):
                calls.append((argv,kwargs)); child = types.SimpleNamespace(pid=100+len(calls)); children.append(child); return child
            lab = types.SimpleNamespace(subprocess=types.SimpleNamespace(Popen=popen))
            owned = [str(root/"bin/cec-engine-guard"),"start","--home",str(root/"validators/v0/home")]
            with self.assertRaisesRegex(RuntimeError,"fault"):
                with c.tracked_slot0_engines(lab,run) as handles:
                    first = lab.subprocess.Popen(owned,start_new_session=True)
                    lab.subprocess.Popen([*owned[:3],str(root/"validators/v1/home")])
                    self.assertEqual(handles,{first.pid:first})
                    self.assertEqual(calls[0],(owned,dict(start_new_session=True)))
                    raise RuntimeError("fault")
            self.assertIs(lab.subprocess.Popen,popen)


class PreflightTests(unittest.TestCase):
    def context(self,root):
        scripts = root/"scripts"; scripts.mkdir()
        names = ("cec_artifacts.py","cec-lab","cec-scenarios.py","cec-nsr.py","cec-p1-native.py","cec-nsr-export.py",
            "cec-nsr-resources.py","cec-nsr-reconcile.py")
        for name in names: (scripts/name).write_text(name)
        (scripts/"cec-nsr-components.py").write_bytes((ROOT/"scripts/cec-nsr-components.py").read_bytes())
        tests = root/"crates/cec-abci/src"; tests.mkdir(parents=True); (tests/"p1_tests.rs").write_text("compiled test binding")
        local = root/".local/nsr-v1"; local.mkdir(parents=True)
        plan_path = local/"plan.json"; plan_path.write_text(json.dumps(plan())); plan_path.chmod(0o600)
        rows = lambda roles:{name:dict(sha256="a"*64,bytes=1) for name in roles}
        base = dict(roles=rows(c.BASE_ROLES),provenance={"source_manifest":{name:c.sha(root/name)
            for name in ("scripts/cec-lab","scripts/cec_artifacts.py")}})
        for role,path in (("driver","cec-lab"),("artifact_helper","cec_artifacts.py"),("scenario","cec-scenarios.py")):
            base["roles"][role]["sha256"] = c.sha(scripts/path)
        aux = dict(roles=rows(maintained_nsr.AUXILIARY_ROLES),provenance={"source_manifest":{name:c.sha(root/name)
            for name in ("scripts/cec-nsr.py","scripts/cec-p1-native.py","scripts/cec-nsr-export.py",
                "scripts/cec-nsr-resources.py","scripts/cec-nsr-reconcile.py")}})
        for role,path in (("nsr_harness","cec-nsr.py"),("p1_harness","cec-p1-native.py"),("nsr_export","cec-nsr-export.py"),
                ("nsr_resources","cec-nsr-resources.py"),("nsr_reconcile","cec-nsr-reconcile.py")):
            aux["roles"][role]["sha256"] = c.sha(scripts/path)
        component = dict(roles=rows({"nsr_components","p1_abci_tests"}),provenance=dict(native_artifact_build="a"*64,
            auxiliary_artifact_build="b"*64,source_manifest={name:c.sha(root/name)
                for name in ("scripts/cec-nsr-components.py","crates/cec-abci/src/p1_tests.rs")}))
        component["roles"]["nsr_components"]["sha256"] = c.sha(ROOT/"scripts/cec-nsr-components.py")
        builds = {"a"*64:base,"b"*64:aux,"c"*64:component}
        class Store:
            def __init__(self,path,create=False): self.root = path
            def select(self,key): return key,builds[key]
            def object(self,key): return root/key
        calls = []
        nsr = types.SimpleNamespace(LIMITS=dict(max_transaction_bytes=10000,max_frame_bytes=65536,
            max_checkpoint_bytes=16777216,max_checkpoint_transactions=1024),
            RESOURCES=dict(checkpoint_interval_ms=15000,native_block_max_bytes=33554432),
            private_directory=lambda path:path,within=lambda local,path:path,
            host=lambda:dict(memory_bytes=dict(MemAvailable=32*1024**3)))
        def guard(*args):
            calls.append("guard"); return root/"guard.json",dict(binary_sha256="a"*64)
        lab = types.SimpleNamespace(reference_profile_identity=lambda *args:calls.append("profile"),
            reference_guard_candidate=guard,capacity_report=lambda *args:calls.append("capacity"),
            GUARD_ORIGINAL_BINARY_SHA256="a"*64,
            generation_deadline_seconds=lambda *args:900,initialize=lambda *args:calls.append("INITIALIZE"))
        modules = dict(components_artifacts=types.SimpleNamespace(Store=Store),components_nsr=nsr,
            components_cp=types.SimpleNamespace(),components_export=types.SimpleNamespace(),components_lab=lab)
        args = types.SimpleNamespace(repository=str(root),artifact_build="a"*64,auxiliary_build="b"*64,
            component_build="c"*64,plan=str(plan_path),run_dir=str(local/"fresh"),engine_guard_candidate=str(root/"guard.json"))
        return args,builds,modules,calls

    def execute(self,args,modules):
        with patch.object(c,"module",side_effect=lambda path,name:modules[name]),\
                patch.object(c.subprocess,"check_output",return_value=""),\
                patch.object(c.shutil,"disk_usage",return_value=types.SimpleNamespace(free=32*1024**3)):
            return c.preflight(args)

    def test_preflight_is_readonly_and_never_calls_initializer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); args,builds,modules,calls = self.context(root)
            before = {str(path.relative_to(root)):c.sha(path) for path in root.rglob("*") if path.is_file()}
            self.execute(args,modules)
            after = {str(path.relative_to(root)):c.sha(path) for path in root.rglob("*") if path.is_file()}
            self.assertEqual(before,after)
            self.assertFalse(Path(args.run_dir).exists())
            self.assertEqual(calls,["profile","guard","capacity"])

    def capture_role(self, root, args, builds):
        auxiliary = builds[args.auxiliary_build]
        auxiliary["roles"]["nsr_stopped_history"] = dict(sha256="a"*64,bytes=1)
        source = "tools/engine-guard/nsr_stopped_history_capture_test.go"
        path = root/source; path.parent.mkdir(parents=True)
        path.write_text("synthetic test-only capture source")
        auxiliary["provenance"]["source_manifest"][source] = c.sha(path)
        return source

    def test_exact_maintained_auxiliary_roles_with_optional_fixture_and_capture(self):
        self.assertEqual(c.AUX_ROLES,maintained_nsr.AUXILIARY_ROLES)
        self.assertEqual(len(maintained_nsr.AUXILIARY_ROLES),15)
        for fixture,capture in ((False,False),(True,False),(True,True)):
            with self.subTest(fixture=fixture,capture=capture),tempfile.TemporaryDirectory() as directory:
                root = Path(directory); args,builds,modules,calls = self.context(root)
                roles = builds[args.auxiliary_build]["roles"]
                if fixture: roles["nsr_reliability_fixture"] = dict(sha256="a"*64,bytes=1)
                if capture: self.capture_role(root,args,builds)
                before = {str(path.relative_to(root)):c.sha(path) for path in root.rglob("*") if path.is_file()}
                result = self.execute(args,modules)
                after = {str(path.relative_to(root)):c.sha(path) for path in root.rglob("*") if path.is_file()}
                self.assertEqual(len(result["auxiliary"]["roles"]),15+fixture+capture)
                self.assertEqual(before,after)
                self.assertEqual(calls,["profile","guard","capacity"])
                self.assertFalse(Path(args.run_dir).exists())

    def test_missing_required_and_unknown_auxiliary_roles_fail_closed(self):
        for fixture,capture in ((False,False),(True,False),(True,True)):
            for role in sorted(maintained_nsr.AUXILIARY_ROLES|{"unknown_legacy"}):
                with self.subTest(fixture=fixture,capture=capture,role=role),tempfile.TemporaryDirectory() as directory:
                    root=Path(directory);args,builds,modules,calls = self.context(root)
                    roles = builds[args.auxiliary_build]["roles"]
                    if fixture: roles["nsr_reliability_fixture"] = dict(sha256="a"*64,bytes=1)
                    if capture: self.capture_role(root,args,builds)
                    if role == "unknown_legacy": roles[role] = dict(sha256="a"*64,bytes=1)
                    else: roles.pop(role)
                    with self.assertRaisesRegex(c.Refused,"AUXILIARY_ROLE_SET"):
                        self.execute(args,modules)
                    self.assertEqual(calls,[])
                    self.assertFalse(Path(args.run_dir).exists())

    def test_capture_without_fixture_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);args,builds,modules,calls=self.context(root)
            self.capture_role(root,args,builds)
            with self.assertRaisesRegex(c.Refused,"AUXILIARY_ROLE_SET"):
                self.execute(args,modules)
            self.assertEqual(calls,[])
            self.assertFalse(Path(args.run_dir).exists())

    def test_optional_capture_source_must_be_present_and_unchanged(self):
        for error,code in (("missing","SOURCE_MANIFEST"),("changed","QUALIFIED_SOURCE_CHANGED")):
            with self.subTest(error=error),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);args,builds,modules,calls=self.context(root)
                builds[args.auxiliary_build]["roles"]["nsr_reliability_fixture"]=dict(sha256="a"*64,bytes=1)
                source=self.capture_role(root,args,builds)
                if error == "missing":builds[args.auxiliary_build]["provenance"]["source_manifest"].pop(source)
                else:(root/source).write_text("changed synthetic capture source")
                with self.assertRaisesRegex(c.Refused,code):self.execute(args,modules)
                self.assertEqual(calls,[])
                self.assertFalse(Path(args.run_dir).exists())

    def test_optional_capture_image_binding_has_exact_hash_size_schema(self):
        invalid = ({"sha256":"invalid","bytes":1},{"sha256":"a"*64,"bytes":True},
            {"sha256":"a"*64,"bytes":0},{"sha256":"a"*64,"bytes":2*1024**3+1},
            {"sha256":"a"*64,"bytes":1,"unqualified":True})
        for row in invalid:
            with self.subTest(row=row),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);args,builds,modules,calls=self.context(root)
                builds[args.auxiliary_build]["roles"]["nsr_reliability_fixture"]=dict(sha256="a"*64,bytes=1)
                self.capture_role(root,args,builds)
                builds[args.auxiliary_build]["roles"]["nsr_stopped_history"]=row
                with self.assertRaisesRegex(c.Refused,"STOPPED_HISTORY_ROLE_BINDING"):
                    self.execute(args,modules)
                self.assertEqual(calls,[])
                self.assertFalse(Path(args.run_dir).exists())

    def test_new_auxiliary_source_and_helper_pins_fail_before_initializer(self):
        for role in ("nsr_resources","nsr_reconcile"):
            for error,code in (("missing_source","SOURCE_MANIFEST"),("changed_source","QUALIFIED_SOURCE_CHANGED"),
                    ("helper","AUXILIARY_HELPER_PIN")):
                with self.subTest(role=role,error=error),tempfile.TemporaryDirectory() as directory:
                    root = Path(directory); args,builds,modules,calls = self.context(root)
                    auxiliary = builds[args.auxiliary_build]
                    path = "scripts/cec-"+role.replace("_","-")+".py"
                    if error == "missing_source": auxiliary["provenance"]["source_manifest"].pop(path)
                    if error == "changed_source": (root/path).write_text("changed helper")
                    if error == "helper": auxiliary["roles"][role]["sha256"] = "f"*64
                    with self.assertRaisesRegex(c.Refused,code): self.execute(args,modules)
                    self.assertEqual(calls,[])

    def test_incompatible_bundle_and_stale_helper_fail_before_initializer(self):
        for error in ("role","binding","helper"):
            with tempfile.TemporaryDirectory() as directory:
                args,builds,modules,calls = self.context(Path(directory))
                if error == "role": builds[args.auxiliary_build]["roles"]["unknown_legacy"] = {}
                if error == "binding": builds[args.component_build]["provenance"]["native_artifact_build"] = "d"*64
                if error == "helper": builds[args.auxiliary_build]["roles"]["p1_harness"]["sha256"] = "f"*64
                with self.assertRaises(c.Refused): self.execute(args,modules)
                self.assertNotIn("INITIALIZE",calls)


class IdentityAndEconomicCaptureTests(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)/"run"; root.mkdir(mode=0o700)
        validators = []; hashes = {}; journals = []; headers = []
        def put(path,raw):
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            for parent in path.parents:
                if parent == root.parent: break
                parent.chmod(0o700)
            path.write_bytes(raw); path.chmod(0o600)
        for index in range(9):
            op = "v"+str(index); base = root/"validators"/op
            home = base/"comet-home"; guard = base/"native-guard"
            for path in (base/"cec-data",base/"identity",home,guard):
                path.mkdir(mode=0o700,parents=True,exist_ok=True)
            public = bytes([index+1])*32
            native_key = json.dumps(dict(pub_key=dict(value=base64.b64encode(public).decode()))).encode()
            node_key = b'{"synthetic_node_key":"fixture"}'
            put(home/"config/priv_validator_key.json",native_key); put(home/"config/node_key.json",node_key)
            key_hash = hashlib.sha256(native_key).hexdigest(); hashes[op] = key_hash
            config = base/"node.json"
            put(config,json.dumps(dict(database=str(base/"cec-data"),identity=str(base/"identity"))).encode())
            put(base/"identity/cec-signing-key.bin",bytes([index])*32)
            header = base/"identity/cec-continuity.bin"; put(header,b"CEC-CONTINUITY1\0"+public+b"n"*32+b"laterframes")
            headers.append(header)
            operator = dict(operator_id=op,engine_home=str(home.relative_to(root)),native_guard_directory=str(guard.relative_to(root)),
                node_config=str(config.relative_to(root)),api_address=op,engine_node_id="a"*40)
            validators.append(operator)
            data = dict(schema="cec-native-signing-guard-v0",nonce="b"*64,home=str(home),guard_directory=str(guard),
                public_key=public.hex(),node_id="a"*40,key_sha256=key_hash,node_key_sha256=hashlib.sha256(node_key).hexdigest(),
                initial_state_hex=b'{"height":"0","round":0,"step":0}'.hex())
            journal = guard/"journal.bin"
            raw = json.dumps(dict(sequence=1,previous="0"*64,kind="CREATE",data=data),separators=(",",":")).encode()
            put(journal,len(raw).to_bytes(4,"big")+raw+hashlib.sha256(raw).digest()); journals.append(journal)
        run = types.SimpleNamespace(path=root,manifest=dict(run_id="c"*32,validators=validators),
            native_state=lambda operator:dict(key_sha256=hashes[operator["operator_id"]]))
        endpoint = dict(complete=True,nodes=[dict(operator_index=i,generation=dict(pid=i+1),errors=[],
            health=dict(reserve_count=2,durable_sequence=5)) for i in range(9)])
        return run,endpoint,journals,headers

    def rewrite_create(self,path,mutate):
        raw = path.read_bytes(); length = int.from_bytes(raw[:4],"big"); value = json.loads(raw[4:4+length]); mutate(value)
        data = json.dumps(value,separators=(",",":")).encode()
        path.write_bytes(len(data).to_bytes(4,"big")+data+hashlib.sha256(data).digest())

    def test_actual_bounded_header_and_create_hashes_only(self):
        with tempfile.TemporaryDirectory() as directory:
            run,endpoint,journals,headers = self.fixture(directory)
            with patch.object(c.os,"open",wraps=c.os.open) as opened:
                value = c.observe_signing_identities(run,endpoint)
            self.assertEqual(value["status"],"PASS_IDENTITY_OBSERVATIONS_ONLY")
            self.assertEqual(len(value["validators"]),9)
            row = value["validators"][0]; raw = journals[0].read_bytes()
            self.assertEqual(row["native_guard_create_identity_sha256"],hashlib.sha256(raw[4:-32]).hexdigest())
            self.assertEqual(row["cec_guard_header_sha256"],hashlib.sha256(headers[0].read_bytes()[:80]).hexdigest())
            self.assertNotIn("synthetic_node_key",json.dumps(value))
            self.assertTrue(all(Path(str(call.args[0])).name != "cec-data" for call in opened.call_args_list))

    def test_missing_health_and_malformed_create_remain_null(self):
        mutations = [lambda v:v.update(sequence=True),lambda v:v.update(previous="f"*64),lambda v:v.update(kind="BIND"),
            lambda v:v["data"].update(unexpected="field"),lambda v:v["data"].update(nonce="bad"),
            lambda v:v["data"].update(node_key_sha256="f"*64),lambda v:v["data"].update(public_key="f"*64),
            lambda v:v["data"].update(initial_state_hex=b'{"height":"1","round":0,"step":0}'.hex())]
        for mutate in mutations:
            with self.subTest(mutate=mutate),tempfile.TemporaryDirectory() as directory:
                run,endpoint,journals,_ = self.fixture(directory); self.rewrite_create(journals[0],mutate)
                value = c.observe_signing_identities(run,endpoint)
                self.assertEqual(value["status"],"NOT_ESTABLISHED")
                self.assertIsNone(value["validators"][0]["native_guard_create_identity_sha256"])
        with tempfile.TemporaryDirectory() as directory:
            run,endpoint,_,_ = self.fixture(directory); endpoint["nodes"][0]["health"].pop("reserve_count")
            value = c.observe_signing_identities(run,endpoint)
            self.assertIsNone(value["validators"][0]["reserve_count"])
            self.assertEqual(value["status"],"NOT_ESTABLISHED")

    def test_create_checksum_truncation_and_one_over_bound_refused(self):
        for variant in ("checksum","truncated","length","duplicate"):
            with self.subTest(variant=variant),tempfile.TemporaryDirectory() as directory:
                run,endpoint,journals,_ = self.fixture(directory); path = journals[0]; raw = path.read_bytes()
                if variant == "checksum": raw = raw[:-1]+bytes([raw[-1]^1])
                elif variant == "truncated": raw = raw[:-12]
                elif variant == "length": raw = (65537).to_bytes(4,"big")+raw[4:]
                else:
                    data = raw[4:-32].replace(b'{"sequence":1',b'{"sequence":1,"sequence":1')
                    raw = len(data).to_bytes(4,"big")+data+hashlib.sha256(data).digest()
                path.write_bytes(raw)
                self.assertEqual(c.observe_signing_identities(run,endpoint)["status"],"NOT_ESTABLISHED")

    def test_private_symlink_hardlink_and_metadata_bounds(self):
        for variant in ("symlink","hardlink","public","size"):
            with self.subTest(variant=variant),tempfile.TemporaryDirectory() as directory:
                run,_,_,headers = self.fixture(directory); path = headers[0]
                if variant == "symlink":
                    saved = path.with_name("saved"); path.rename(saved); path.symlink_to(saved)
                elif variant == "hardlink": os.link(path,path.with_name("alias"))
                elif variant == "public": path.chmod(0o644)
                else:
                    with path.open("r+b") as file: file.truncate(16*1024**3+1)
                with self.assertRaises((c.Refused,OSError)): c._identity_read(run,path,80,16*1024**3)

    def test_named_parent_replacement_and_midread_mutation_refused(self):
        for variant in ("parent","root","bytes"):
            with self.subTest(variant=variant),tempfile.TemporaryDirectory() as directory:
                run,_,_,headers = self.fixture(directory); path = headers[0]; original = c.os.pread; count = 0
                def race(fd,size,offset):
                    nonlocal count
                    value = original(fd,size,offset); count += 1
                    if count == 1:
                        if variant == "bytes":
                            with path.open("r+b") as stream: stream.write(b"X")
                        else:
                            changed = path.parent if variant == "parent" else run.path
                            changed.rename(changed.with_name(changed.name+"-old")); changed.mkdir(mode=0o700)
                            if variant == "parent": path.write_bytes(b"z"*80); path.chmod(0o600)
                    return value
                with patch.object(c.os,"pread",side_effect=race),self.assertRaises((c.Refused,OSError)):
                    c._identity_read(run,path,80,16*1024**3)

    def test_identity_mutation_refuses_restart_and_missing_not_established(self):
        with tempfile.TemporaryDirectory() as directory:
            run,endpoint,journals,_ = self.fixture(directory)
            before = c.observe_signing_identities(run,endpoint)
            state = dict(root_hex="a"*64,tree_size=1,spent_count=1,issued_atomic="10",burned_atomic="0",state_hash_hex="b"*64)
            replay = dict(height=2,verified=state)
            args = (None,None,run,replay,replay,[b"x"*32]*9,[b"x"*32]*9)
            self.assertEqual(c.compare_economic_restart(*args,(before,before)),"PASS_RETAINED_PREFIX_ECONOMICS_AND_IDENTITIES")
            self.rewrite_create(journals[0],lambda v:v["data"].update(nonce="f"*64))
            after = c.observe_signing_identities(run,endpoint)
            with self.assertRaisesRegex(c.Refused,"IDENTITY_CHANGED"): c.compare_economic_restart(*args,(before,after))
            self.assertEqual(c.compare_economic_restart(*args,(before,dict(status="NOT_ESTABLISHED"))),"NOT_ESTABLISHED")
            for key in ("root_hex","issued_atomic","spent_count"):
                changed = copy.deepcopy(replay); changed["verified"][key] = "9" if isinstance(state[key],str) else 9
                with self.assertRaisesRegex(c.Refused,"VALUE_CHANGED"):
                    c.compare_economic_restart(None,None,run,replay,changed,*args[5:],(before,before))
            with self.assertRaisesRegex(c.Refused,"PREFIX_CHANGED"):
                c.compare_economic_restart(None,None,run,replay,replay,args[5],[b"y"*32]*9,(before,before))

    def test_only_empty_verified_extension_keeps_economic_tuple(self):
        with tempfile.TemporaryDirectory() as directory:
            run,endpoint,_,_ = self.fixture(directory); identity = c.observe_signing_identities(run,endpoint)
            state = dict(root_hex="a"*64,tree_size=1,spent_count=1,issued_atomic="10",burned_atomic="0",state_hash_hex="b"*64)
            before = dict(height=2,verified=state)
            after = dict(height=3,verified={**state,"state_hash_hex":"c"*64},evidence="evidence/verified-post")
            for operator in run.manifest["validators"]:
                path = run.path/after["evidence"]/operator["operator_id"]
                path.mkdir(parents=True); (path/"block-3.json").write_text(json.dumps(dict(result=dict(block=dict(data=dict(txs=[]))))))
            args = (None,None,run,before,after,[b"x"*32]*9,[b"x"*32]*9,(identity,identity))
            self.assertEqual(c.compare_economic_restart(*args),"PASS_RETAINED_PREFIX_ECONOMICS_AND_IDENTITIES")
            path = run.path/after["evidence"]/"v3/block-3.json"
            path.write_text(json.dumps(dict(result=dict(block=dict(data=dict(txs=["not-empty"]))))))
            with self.assertRaisesRegex(c.Refused,"NONEMPTY_EXTENSION"): c.compare_economic_restart(*args)

    def test_query_observer_preserves_original_calls_restores_and_bounds(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,_,_ = self.fixture(directory); calls = []
            def request(address,body,**kwargs): calls.append(body); return dict(height=body["height"],replay={})
            lab = types.SimpleNamespace(request=request)
            with c.observe_checkpoints(lab,run,fault=dict(checkpoint_height=3)) as queries:
                for height in (2,3,4): lab.request("v0",dict(operation="get_checkpoint",height=height))
                lab.request("v1",dict(operation="get_checkpoint",height=3))
            self.assertIs(lab.request,request); self.assertEqual(len(calls),4)
            self.assertEqual(set(queries),{"checkpoint","predecessor_checkpoint"})
            with self.assertRaisesRegex(c.Refused,"COUNT_BOUND"):
                with c.observe_checkpoints(lab,run):
                    for _ in range(9*64+3): lab.request("v0",dict(operation="get_checkpoint",height=1))
            self.assertIs(lab.request,request)

    def test_retained_replay_all_nine_required_and_economic_range(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,_,_ = self.fixture(directory)
            state = dict(root_hex="1"*64,state_hash_hex="2"*64,native_tip_hex="3"*64,tree_size=1,spent_count=1,issued_atomic="10",burned_atomic="0")
            verified = dict(status="PASS",height=2,validators=9,verified=state)
            queries = {v["operator_id"]:dict(height=2,replay={**state,"engine_block_hash_hex":state["native_tip_hex"]}) for v in run.manifest["validators"]}
            nsr = types.SimpleNamespace(private_directory=lambda p,create:p.mkdir(mode=0o700),write=lambda p,v:p.write_text(json.dumps(v)))
            cp = types.SimpleNamespace(recheck_prefix=lambda *args:[b"x"*32]*9)
            refs,_ = c.retain_replay(nsr,cp,None,run,run.path/"retained",verified,queries)
            self.assertEqual(len(refs["checkpoints"]),9)
            queries.pop("v8")
            with self.assertRaisesRegex(c.Refused,"QUERY_REPLAY_BINDING"):
                c.retain_replay(nsr,cp,None,run,run.path/"missing",verified,queries)
            state["issued_atomic"] = str(2**64)
            with self.assertRaisesRegex(c.Refused,"REPLAY_SHAPE"):
                c.retain_replay(nsr,cp,None,run,run.path/"range",verified,queries)


if __name__ == "__main__":
    unittest.main()
