"""Focused controller/data tests only; no native or wallet initialization."""
import checkpoint_fixture as CF
import copy
import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import shutil
import types
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader('llwr_candidate_test_subject', str(ROOT / 'scripts/cec-llwr-benchmark-candidate.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
c = importlib.util.module_from_spec(spec)
loader.exec_module(c)


def policy_fixture(available=32, ceiling=32):
    configured=dict(c.rp.BUILTIN, max_cpu_threads=ceiling, cargo_jobs=ceiling,
                    initializer_proof_threads=ceiling, llwr_preparation_cpu_threads=ceiling)
    effective=min(available,ceiling)
    return dict(schema="cec-resource-policy-v1",config_path="/public/component/resource-policy.json",
        config_sha256="3"*64,source="config",configured=configured,
        cpu_detection=dict(affinity=list(range(available)),affinity_count=available,available_cpu_threads=available,
            quota_cpu_threads=None,cgroups=[dict(path="/public/component/cgroup",cpu_max=None,root_unconstrained=True)]),
        effective_cpu_threads=effective,ceilings={key:min(configured[key],effective) for key in c.rp.THREAD_KEYS})


def future_fixture(requested=32, available=32):
    policy=policy_fixture(available)
    return dict(measurement_profile=c.HEALTHY_PROFILE,resource_policy=policy,
        initializer_proof_threads=policy["ceilings"]["initializer_proof_threads"],
        m4_preparation_resources=c.m4_resources(requested,policy["effective_cpu_threads"]))


class CandidateTests(unittest.TestCase):
    def test_retired_experiment_plan_refuses_before_source_or_artifact_access(self):
        current = dict(schema=c.SCHEMA, arm="B1", phase="G5", goal="CEC-LLWR-v1.0",
                       status="NOT_RUN", attempt_id="B1-N9-11")
        for extra in ({"execution_phase": "retained_m4"}, {"retained_input": {}},
                      {"attempt_kind": "retained_continuation"},
                      {"schema": "cec-llwr-retained-m4-plan-v1"}):
            with self.subTest(extra=extra), patch.object(c, "private"), \
                    patch.object(c, "read", return_value=dict(current, **extra)), \
                    patch.object(c, "shape") as shape, \
                    patch.object(c, "source_binding") as source, \
                    patch.object(c, "load") as load:
                with self.assertRaises(c.Refused):
                    c.preflight(SimpleNamespace(plan=Path("/synthetic/plan")))
                shape.assert_not_called()
                source.assert_not_called()
                load.assert_not_called()

    def test_future_m4_budget_is_cpu_aware_and_preserves_legacy_four_workers(self):
        for available, requested, workers, subset in ((32,32,10,20),(16,16,4,8),(8,8,2,8),(32,14,4,8),(5,5,1,8)):
            resources = c.m4_resources(requested, available)
            self.assertEqual(resources["preparation_workers"],workers)
            self.assertEqual(resources["shared_proof_threads"],workers)
            self.assertEqual(resources["representative_subset"],subset)
            value=future_fixture(requested,available)
            shaped=c.shape(value)
            cell=c.cells(value)[-1]
            concurrent=c.concurrent_plan(cell,Path('/private/reference.json'),value)
            self.assertEqual(concurrent["preparation_resources"],resources)
            self.assertEqual(concurrent["preparation_workers"],workers)
            self.assertEqual((concurrent["arrival_interval_ms"],concurrent["offered_interval_ms"],concurrent["drain_seconds"]),(250,250000,600))
            self.assertEqual(shaped["workers"]["preparation"],workers)
            for key in resources:
                changed=copy.deepcopy(value)
                changed["m4_preparation_resources"][key]=None
                with self.assertRaises(c.Refused): c.shape(changed)
        self.assertEqual(c.m4_resources(32,16)["cpu_budget"],16)
        for requested,available in ((3,32),(33,32),(True,32),(32,4),(32,3),(32,0)):
            with self.assertRaises(c.Refused): c.m4_resources(requested,available)
        legacy=dict(measurement_profile=c.HEALTHY_PROFILE)
        old=c.concurrent_plan(c.cells(legacy)[-1],Path('/private/reference.json'),legacy)
        self.assertEqual(old["preparation_workers"],4)
        self.assertNotIn("preparation_resources",old)

    def test_stored_resource_policy_binds_selection_without_config_reread(self):
        value=future_fixture()
        with patch.object(c.rp,"load_policy",side_effect=AssertionError("CONFIG_REREAD")), \
                patch.object(c.rp,"detect_cpu_limits",side_effect=AssertionError("CPU_REREAD")):
            shaped=c.shape(value)
            self.assertEqual(shaped["network_plan"]["local"]["initializer_proof_threads"],32)
            self.assertEqual(shaped["resource_policy"],value["resource_policy"])
            for key in ("effective_cpu_threads","ceilings","config_sha256"):
                changed=copy.deepcopy(value);changed["resource_policy"][key]=None
                with self.assertRaises(c.Refused): c.shape(changed)
            for width in (True,0,33):
                changed=copy.deepcopy(value);changed["initializer_proof_threads"]=width
                with self.assertRaises(c.Refused): c.shape(changed)
            changed=copy.deepcopy(value);changed.pop("resource_policy")
            with self.assertRaises(c.Refused): c.shape(changed)
        limited=policy_fixture(32,16)
        with patch.object(c.rp,"load_policy",return_value=limited):
            self.assertEqual(c.rp.select_threads(limited,"initializer_proof_threads"),16)
            with self.assertRaises(c.rp.ResourcePolicyError): c.rp.select_threads(limited,"llwr_preparation_cpu_threads",32)
        legacy=c.shape(c.HEALTHY_PROFILE)
        self.assertEqual(legacy["network_plan"]["local"]["initializer_proof_threads"],8)
        self.assertNotIn("resource_policy",legacy)

    def test_modern_declaration_reports_actual_whole_and_prospective_m3(self):
        # A short component checkout keeps the actual Unix socket and ignored
        # path guards meaningful in long worktree paths. Source qualification
        # is a separate test; this declaration checks metadata only.
        with tempfile.TemporaryDirectory(prefix="hm-") as directory:
            component_root=Path(directory);component_root.chmod(0o700)
            base=component_root/".local";base.mkdir(mode=0o700)
            fixture=component_root/"crates/cec-lab/examples/llwr_descriptor_preflight.rs"
            fixture.parent.mkdir(parents=True,mode=0o700)
            fixture.write_bytes((ROOT/"crates/cec-lab/examples/llwr_descriptor_preflight.rs").read_bytes())
            authorization=base/"authorization.json";c.atomic(authorization,{"scope":"DECLARATION_METADATA_COMPONENT_ONLY"})
            reference=base/"reference.json";c.atomic(reference,{"scope":"DECLARATION_METADATA_COMPONENT_ONLY"})
            args=SimpleNamespace(run_dir=base/"run",output_dir=base/"run/evidence/llwr-runtime-healthy",socket_root=base/"s",
                attempt_id="B1-N9-04",runtime_build="1"*64,auxiliary_build="2"*64,measurement_profile=c.HEALTHY_PROFILE,
                authorization_grant=authorization,allowance_reference=reference)
            common=Path(subprocess.check_output(["git","rev-parse","--git-common-dir"],cwd=ROOT,text=True).strip())
            common=(ROOT/common).resolve() if not common.is_absolute() else common.resolve()
            pack=common.parent.parent/"CEC-Long-Lived-Wallet-Runtime-v1.0"
            with patch.object(c.b,'PACK',pack), \
                    patch.object(c.rp,'load_policy',return_value=policy_fixture()), patch.object(c,'ROOT',component_root), \
                    patch.object(c.rp,'_complete_root_cpus',return_value=list(range(32))), \
                    patch.object(c.rp,'apply_cpu_envelope',side_effect=AssertionError("DECLARATION_MUST_STAY_PURE")), \
                    patch.object(c,'source_binding',return_value={"scope":"DECLARATION_METADATA_COMPONENT_ONLY"}):
                value=c.declaration(args)
            self.assertEqual(value["m4_preparation_resources"]["requested_cpu_threads"],32)
            self.assertEqual(value["workers"]["preparation"],10)
            self.assertEqual(value["network_plan"]["local"]["initializer_proof_threads"],32)
            self.assertEqual(value["deadlines"]["whole_seconds"],28800)
            self.assertIn("Whole 28800-second cap",value["limitations"][0])
            self.assertIn("M3 pacing is selected prospectively",value["limitations"][0])
            self.assertIn("M4's 250-second offer",value["limitations"][0])
            self.assertFalse(args.run_dir.exists())
            self.assertEqual(value["resource_policy"], policy_fixture())
            self.assertEqual(value["cpu_envelope"]["selected_cpus"], list(range(32)))
            c.rp.validate_cpu_envelope(value["cpu_envelope"], value["resource_policy"])

    def test_execute_profile_child_deadline_is_parent_workload_cutoff(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);base.chmod(0o700)
            run=SimpleNamespace(path=base/"run")
            evidence=run.path/"evidence";evidence.mkdir(parents=True,mode=0o700)
            output=evidence/"component-output";output.mkdir(mode=0o700)
            plan=base/"plan.json";c.atomic(plan,{"scope":"DEADLINE_INTERFACE_COMPONENT_ONLY"})
            c.atomic(output/"result.json",dict(status="FAIL",cleanup="STOPPED_REAPED"))
            value=dict(attempt_id="COMPONENT-DEADLINE-ONLY",output_directory=str(output),
                       deadlines=dict(whole_seconds=28800))
            args=SimpleNamespace(plan=plan,attempt_ledger=base/"ledger.json",descriptor_preflight=base/"descriptor.json")
            calls=[]
            class Supervisor:
                def supervise(self,argv,env,cwd,logs,seconds,cleanup_seconds,**kwargs):
                    calls.append(dict(argv=list(argv),seconds=seconds,cleanup_seconds=cleanup_seconds,**kwargs))
                    # This test only captures the real launcher interface. It
                    # deliberately returns failure and never executes a child.
                    return dict(failure=None,exit_code=1,resources_closed=True,
                                cleanup=dict(remaining_owned=0,census_complete=True))
            with patch.object(c,"load",return_value=Supervisor()):
                result=c.execute_profile(args,value,run)
            self.assertEqual(result["status"],"FAIL")
            self.assertEqual(len(calls),1)
            call=calls[0]
            child_end=float(call["argv"][call["argv"].index("--absolute-deadline")+1])
            self.assertEqual(child_end,call["whole_deadline"])
            self.assertLessEqual(child_end,call["whole_deadline"])
            self.assertEqual(call["final_deadline"]-child_end,c.CLEANUP+c.FINAL_PUBLICATION)
            self.assertEqual(call["seconds"],28800-c.CLEANUP-c.FINAL_PUBLICATION)
            self.assertEqual(call["cleanup_seconds"],c.CLEANUP)
            self.assertEqual(call["publication_seconds"],c.FINAL_PUBLICATION)
            self.assertIn("_inner",call["argv"])

    def test_live_verification_actual_run_context_nine_replays_and_changed_pin_refusal(self):
        fixture_plan = os.environ.get("CEC_LLWR_PREFIX_TEST_PLAN")
        if not fixture_plan:
            self.skipTest("Explicit tiny signed public fixture plan required")
        plan = c.read(fixture_plan)
        fixture_run, corpus = Path(plan["run_directory"]),Path(plan["fixture_directory"])/"nine"
        S = c.load("scripts/cec-llwr-owned-supervisor.py","healthy_live_replay_component_supervisor")
        lab = c.load("scripts/cec-lab","healthy_live_replay_component_lab")
        area = ROOT / ".local/llwr-v1.0-20261005/healthy-live-verification-component-20261008-01"
        area.mkdir(mode=0o700,exist_ok=True)
        base = Path(tempfile.mkdtemp(prefix="actual-run-context-",dir=area))
        base.chmod(0o700)
        runpath = base/"run";runpath.mkdir(mode=0o700)
        for name in ("RUN-SENTINEL.json","engine-genesis.json","generated-public.json","network-descriptor.json","app-state.json"):
            shutil.copyfile(fixture_run/name,runpath/name);(runpath/name).chmod(0o600)
        sentinel=c.read(runpath/"RUN-SENTINEL.json")
        sentinel["canonical_path"]=str(runpath)
        c.atomic(runpath/"RUN-SENTINEL.json",sentinel,replace=True)
        shutil.copytree(fixture_run/"profile",runpath/"profile")
        (runpath/"evidence").mkdir(mode=0o700)
        (runpath/"bin").mkdir(mode=0o700)
        helper = c.read(fixture_run/"manifest.json")["binaries"]["helper"]
        artifacts = c.load("scripts/cec_artifacts.py","healthy_live_replay_component_artifacts")
        store = artifacts.Store(ROOT/".local/artifact-store")
        roles = {}
        for role,pin,filename in (("generator",plan["generator"],"generator"),("helper",helper,"cec-engine-observer")):
            image = store.verify(pin["sha256"])
            store.materialize(pin["sha256"],runpath/"bin"/filename,image.stat().st_size)
            roles[role] = dict(sha256=pin["sha256"],bytes=image.stat().st_size,file="bin/"+filename)
        manifest = c.read(fixture_run/"manifest.json")
        manifest.update(run_id=sentinel["run_id"],canonical_path=str(runpath),sentinel_sha256=c.digest(runpath/"RUN-SENTINEL.json"),
                        resources=dict(c.b.RESOURCES),binaries=roles)
        for i,row in enumerate(manifest["validators"]):
            row["api_address"] = f"127.0.0.1:{20000+i}"
        c.atomic(runpath/"manifest.json",manifest)
        (runpath/"operation.lock").touch(mode=0o600)
        # PUBLIC_DATA component seam: create the real Run type with only saved
        # fixture metadata. No initializer, signer, wallet or daemon is present.
        run = object.__new__(lab.Run)
        run.path,run.manifest,run.manifest_hash,run._context = runpath,manifest,c.digest(runpath/"manifest.json"),None
        def public_status(self):
            return dict(ready=True,nodes=[dict(health=dict(height=3)) for _ in range(9)])
        run.status = types.MethodType(public_status,run)
        logs=base/"bootstrap";logs.mkdir(mode=0o700)
        summaries={}
        for height in (1,2,3):
            now=time.monotonic()
            summaries[height]=c.isolated_command(S,[str(runpath/"bin/generator"),"__replay",str(runpath),str(corpus),str(height)],
                logs,f"height-{height}",now+20,now+25,[],parse_json=True)
        def checkpoint(address,body,timeout=5):
            self.assertIn(address,{row["api_address"] for row in manifest["validators"]})
            self.assertEqual(body["operation"],"get_checkpoint")
            height=body["height"]
            summary=summaries[height]
            return CF.checkpoint(height,(corpus/f"block-{height}.json").read_bytes(),
                (corpus/f"commit-{height}.json").read_bytes(),CF.cp.Replay(bytes.fromhex(summary["state_hash_hex"]),
                bytes.fromhex(summary["root_hex"]),summary["tree_size"],bytes.fromhex(summary["native_tip_hex"])))
        runtime = dict(roles={name:{key:row[key] for key in ("sha256","bytes")} for name,row in roles.items()})
        value=dict(runtime_build="a"*64,network_plan_sha256="b"*64,_scenario_plan_sha256="c"*64)
        output=runpath/"evidence/component-output";output.mkdir(mode=0o700)
        replay_logs=base/"actual-nine";replay_logs.mkdir(mode=0o700)
        with patch.object(c,"runtime_for_replay",return_value=runtime),patch.object(lab,"request",side_effect=checkpoint):
            live = c.LiveVerification(value,run,S,replay_logs,time.monotonic()+90)
            self.assertEqual(len(live.calls),9)
            self.assertTrue(all(row["exit_code"]==0 and row["cleanup"]["remaining_owned"]==0 for row in live.calls))
            self.assertEqual(live.verified["validators"],9)
            c.atomic(output/"prepared.json",dict(plan_sha256="c"*64,manifest_sha256=run.manifest_hash))
            c.atomic(output/"signed-replay.json",live.verified)
            before=len(live.calls)
            live.close(value,live.verified,output)
            self.assertEqual(len(live.calls),before)
            changed=runpath/live.verified["evidence"]/"v008/commit-3.json"
            changed.write_bytes(changed.read_bytes()+b" ")
            with self.assertRaisesRegex(c.Refused,"LIVE_REPLAY_REUSE_CHANGED_INPUT"):
                live.close(value,live.verified,output)
        c.atomic(base/"component-result.json",dict(status="PASS_COMPONENT_ONLY",real_run_context=True,
            actual_bootstrap_replays=3,actual_nine_node_replays=9,reuse_extra_replays=0,changed_input_refused=True,
            native_fresh=0,native_retained=0,public_fixture_plan_sha256=c.digest(fixture_plan),
            generator_sha256=roles["generator"]["sha256"],helper_sha256=roles["helper"]["sha256"]))

    def test_opt_in_profile_keeps_original_and_orders_healthy_cells(self):
        modern = c.shape(c.HEALTHY_PROFILE)
        self.assertEqual((modern["measured"],modern["readiness_payments"],modern["warmups"],modern["pilot_payments"],modern["expected_full_effects"]),
                         (1122,10,6,0,1138))
        self.assertEqual(modern["funded_atomic"],113524)
        self.assertEqual([row["cell"] for row in c.cells(c.HEALTHY_PROFILE)],
                         ["READINESS","M1","M1","M1","M2","M5","M3","M4"])
        self.assertFalse(any(w["name"].startswith("pilot-") for w in modern["network_plan"]["wallets"]))
        self.assertEqual(c.shape()["expected_full_effects"],1129)
        with self.assertRaisesRegex(c.Refused,"UNKNOWN_HEALTHY_MEASUREMENT_PROFILE"):
            c.shape("wrong-profile")

    def test_prospective_m3_selection_preserves_original_and_uses_service_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cell = next(row for row in c.cells(c.HEALTHY_PROFILE) if row["cell"] == "M3")
            value = dict(measurement_profile=c.HEALTHY_PROFILE,source_binding={"scope":"COMPONENT_ONLY"},**c.shape(c.HEALTHY_PROFILE))
            original = base / "concurrent-plan.json"
            c.atomic(original,c.concurrent_plan(cell,base / "reference-plan.json",value))
            initial = c.digest(original)
            rows = []
            for i in range(10):
                row = self.success(f"{i+1:064x}")
                row.update(sample="measured",started_ns=0,finished_ns=(i+1)*10**9+10**10,deadline_ns=300*10**9,
                           offsets_ns={"bounded_worker_admitted":(i+1)*10**9})
                rows.append(row)
            trace = base / "readiness.json"
            c.atomic(trace,dict(observations=rows))
            selected,path,receipt = c.select_m3_profile(value,cell,trace,original,base)
            self.assertEqual(selected["arrival_interval_ms"],7500)
            self.assertEqual(selected["offered_interval_ms"],750000)
            self.assertTrue(receipt["amended"])
            self.assertEqual(c.digest(original),initial)
            self.assertEqual(c.read(path)["measurement_profile"],c.HEALTHY_PROFILE)
            self.assertEqual(receipt["maximum_service_ns"],10**10)
            self.assertEqual(c.read(path)["drain_seconds"],600)

    def test_m3_unknown_service_and_out_of_capacity_refuse_before_plan_publication(self):
        for latency,missing in ((50*10**9,False),(10**9,True)):
            with tempfile.TemporaryDirectory() as directory:
                base=Path(directory)
                cell=next(row for row in c.cells(c.HEALTHY_PROFILE) if row["cell"] == "M3")
                value=dict(measurement_profile=c.HEALTHY_PROFILE,source_binding={},**c.shape(c.HEALTHY_PROFILE))
                row=self.success("1"*64)
                row.update(sample="measured",finished_ns=latency,deadline_ns=300*10**9,offsets_ns={} if missing else {"bounded_worker_admitted":0})
                trace=base/"readiness.json";c.atomic(trace,dict(observations=[row]*10))
                with self.assertRaises(c.Refused):
                    c.select_m3_profile(value,cell,trace,base/"original.json",base)
                self.assertFalse((base/"concurrent-plan.selected.json").exists())

    def test_profile_preparation_plans_match_real_actor_schema(self):
        actor=os.environ.get("CEC_LLWR_PLAN_VALIDATION_ACTOR")
        if not actor:
            self.skipTest("Actual actor path not supplied; no schema qualification claim")
        before=c.digest(actor)
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);base.chmod(0o700)
            run=SimpleNamespace(path=base/"run",manifest={"run_id":"1"*32},manifest_hash="2"*64)
            output=base/"evidence";output.mkdir(mode=0o700)
            value=dict(measurement_profile=c.HEALTHY_PROFILE,**c.shape(c.HEALTHY_PROFILE))
            c.prepare_all(value,run,output,lambda _:"synthetic_component_address")
            for cell in c.cells(value):
                plans=output/cell["id"]/"plans"
                argv=[actor,"--validate-plan","--cell",cell["cell"],"--plan",str(plans/"reference-plan.json"),"--socket-root",str(base/"socket")]
                if cell["cell"] in ("READINESS","M3","M4"):
                    argv += ["--concurrent-plan",str(plans/"concurrent-plan.json")]
                result=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
                self.assertEqual(result.returncode,0,(cell["cell"],result.stderr.decode()))
                self.assertIn(b"LLWR_RUNTIME_HEALTHY_PLAN_VALIDATED_NO_EXECUTION",result.stdout)
            available=c.effective_cpu_count()
            if available >= 5:
                for requested in (5,32):
                    future=future_fixture(min(requested,available),available)
                    m4=c.cells(future)[-1]
                    plans=output/"M4/plans"
                    path=plans/f"concurrent-plan.future-{requested}.json"
                    c.atomic(path,c.concurrent_plan(m4,plans/"reference-plan.json",future))
                    result=subprocess.run([actor,"--validate-plan","--cell","M4","--plan",str(plans/"reference-plan.json"),
                        "--socket-root",str(base/"socket"),"--concurrent-plan",str(path)],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
            m3=next(row for row in c.cells(value) if row["cell"] == "M3")
            selected=dict(m3,arrival_interval_ms=7500,offered_interval_ms=750000)
            plans=output/"M3/plans"
            path=plans/"concurrent-plan.selected.json"
            c.atomic(path,c.concurrent_plan(selected,plans/"reference-plan.json",value))
            result=subprocess.run([actor,"--validate-plan","--cell","M3","--plan",str(plans/"reference-plan.json"),
                "--socket-root",str(base/"socket"),"--concurrent-plan",str(path)],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            changed=c.read(path);changed["offered_interval_ms"]+=1
            wrong=plans/"wrong-selected.json";c.atomic(wrong,changed)
            result=subprocess.run([actor,"--validate-plan","--cell","M3","--plan",str(plans/"reference-plan.json"),
                "--socket-root",str(base/"socket"),"--concurrent-plan",str(wrong)],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            self.assertNotEqual(result.returncode,0)
        self.assertEqual(c.digest(actor),before)

    def test_actual_profile_supervisor_preserves_parent_service_and_armed_timer(self):
        script = r'''
import importlib.machinery,importlib.util,json,os,signal,subprocess,sys,tempfile,time
from pathlib import Path
root=Path(sys.argv[1])
loader=importlib.machinery.SourceFileLoader('profile_composition',str(root/'scripts/cec-llwr-benchmark-candidate.py'))
spec=importlib.util.spec_from_loader(loader.name,loader);c=importlib.util.module_from_spec(spec);sys.modules[loader.name]=c;loader.exec_module(c)
S=c.load('scripts/cec-llwr-owned-supervisor.py','profile_composition_supervisor')
owner=S.Owner();service=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);owner.acquire(service.pid)
previous=signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(AssertionError('UNEXPECTED_TIMER_EXPIRY')))
signal.setitimer(signal.ITIMER_REAL,20)
try:
 with tempfile.TemporaryDirectory() as directory:
  logs=Path(directory);logs.chmod(0o700);records=[];now=time.monotonic()
  result=c.isolated_command(S,[sys.executable,'-c','print("{\\"component\\":true}")'],logs,'actor',now+4,now+8,records,parse_json=True)
  assert result=={'component':True}
  assert service.poll() is None and 0<signal.getitimer(signal.ITIMER_REAL)[0]<20
  now=time.monotonic()
  result=c.isolated_command(S,[sys.executable,'-c','import sys;sys.exit(7)'],logs,'failure',now+4,now+8,records,allow_failure=True)
  assert result==7 and service.poll() is None
  now=time.monotonic()
  try:c.isolated_command(S,[sys.executable,'-c','import time;time.sleep(60)'],logs,'timeout',now+.5,now+4,records)
  except c.Refused as error:assert str(error)=='HEALTHY_COMMAND_FAILED'
  else:raise AssertionError('TIMEOUT_NOT_REFUSED')
  assert service.poll() is None and signal.getitimer(signal.ITIMER_REAL)[0]>0
finally:
 signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous)
 result=S.cleanup(owner,service,time.monotonic()+5);owner.close()
 assert result['remaining_owned']==0 and result['census_complete'] is True
 assert not S.direct_children(os.getpid())
print('PASS_COMPONENT_ONLY_REAL_TIMER_PARENT_SERVICE_SUPERVISION')
'''
        result=subprocess.run([sys.executable,"-B","-c",script,str(ROOT)],stdin=subprocess.DEVNULL,capture_output=True,timeout=40)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        self.assertIn(b"PASS_COMPONENT_ONLY_REAL_TIMER_PARENT_SERVICE_SUPERVISION",result.stdout)

    def test_exact_population_funding_and_ordinary_envelopes(self):
        value = c.shape()
        self.assertEqual((value['measured'],value['warmups'],value['pilot_payments'],value['expected_full_effects']), (1122,5,2,1129))
        self.assertEqual(value['funded_atomic'],112514)
        network = value['network_plan']
        self.assertNotIn('recovery_contract',network)
        self.assertEqual(network['validator_count'],9)
        self.assertEqual(network['consensus_limits']['max_frame_bytes'],65536)
        self.assertEqual(network['local']['checkpoint_interval_ms'],15000)
        self.assertEqual([w['allocations_atomic'] for w in network['wallets'] if w['name'].startswith('m2-s')], [['101','101']]*3)
        bulk = [row for row in c.cells() if row['cell'] in ('M3','M4')]
        for row,count in zip(bulk,(100,1000)):
            plan = c.b.concurrent_plan(row,Path('/private/reference-plan.json'))
            self.assertEqual((plan['measured_actions'],plan['arrival_interval_ms'],plan['offered_interval_ms']), (count,250,count*250))
            self.assertEqual((plan['issuer_workers'],plan['preparation_workers'],plan['drain_seconds']),(2,4,600))
        m5 = c.cells()[-1]
        self.assertEqual(len(m5['actions']),16)
        self.assertEqual(sum(a['depends_on'] is not None for a in m5['actions']),14)
        pilot = c.cells()[0]['actions']
        self.assertEqual([a['amount'] for a in pilot],[100,99])
        self.assertEqual(pilot[1]['sender'],pilot[0]['recipient'])

    def test_all_preparation_before_runtime_and_global_address_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            run = SimpleNamespace(path=base/'run',manifest={'run_id':'1'*32},manifest_hash='2'*64)
            output = base/'evidence';output.mkdir(mode=0o700)
            calls = []
            def address(path):
                calls.append(('address',str(path)))
                return 'disposable-test-address-'+str(len(calls))
            pins = c.prepare_all({},run,output,address)
            # A driver can be invoked only AFTER this complete return/receipt.
            calls.append(('driver',None))
            self.assertTrue(all(stage == 'address' for stage,_ in calls[:-1]))
            expected = {str(run.path / f"wallet-configs/{a['recipient']}.json") for cell in c.cells() for a in cell['actions']}
            self.assertEqual(len(calls)-1,len(expected))
            self.assertEqual({path for _,path in calls[:-1]},expected)
            refs = []
            for cell in c.cells():
                path = output/cell['id']/'plans/reference-plan.json'
                reference = c.read(path)
                self.assertEqual(reference['schema'],'cec-wallet-end-to-end-plan-v4')
                self.assertEqual(len(reference['actions']),len(cell['actions']))
                self.assertFalse(Path(reference['output_directory']).exists())
                refs += reference['actions']
                self.assertEqual(pins[str(path.relative_to(output))],c.digest(path))
            grouped = {}
            for action in refs:
                address = c.read(action['request_file'])['address']
                grouped.setdefault(action['recipient_config'],set()).add(address)
            self.assertTrue(all(len(values) == 1 for values in grouped.values()))
            self.assertEqual(len(refs),1129)

    def test_unknown_partial_preparation_never_regenerates(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory);run = SimpleNamespace(path=base,manifest={'run_id':'1'*32},manifest_hash='2'*64)
            output = base/'evidence';output.mkdir(mode=0o700)
            count = 0
            def failed(_):
                nonlocal count
                count += 1
                raise c.Refused('ADDRESS_REPLY_UNKNOWN')
            with self.assertRaises(c.Refused):c.prepare_all({},run,output,failed)
            with self.assertRaises(FileExistsError):c.prepare_all({},run,output,failed)
            self.assertEqual(count,1)
            self.assertTrue((output/'pilot/plans/requests').exists())

    def test_actual_source_inventory_includes_new_runtime_modules(self):
        pins = c.compiled_inventory()
        self.assertIn('crates/cec-wallet/src/runtime_history.rs',pins)
        self.assertIn('crates/cec-wallet/src/runtime_contract.rs',pins)
        self.assertIn('crates/cec-wallet/src/runtime_ipc.rs',pins)
        self.assertIn(c.DRIVER,pins)
        self.assertIn('Cargo.lock',pins)
        for name in ('scripts/cec-lab','artifacts/crypto-profile.json','artifacts/crypto-lock.json',
                     'artifacts/verification-key.bin','artifacts/abci-observer-lock.json','artifacts/abci-engine-lock.json',
                     'artifacts/native-vectors/payment.bin','artifacts/native-vectors/duplicate-nullifier.bin',
                     'artifacts/native-vectors/roundtrip.json','artifacts/native-vectors/genesis.bin',
                     'artifacts/native-vectors/respend.bin','artifacts/native-vectors/merge.bin'):
            self.assertIn(name,pins)
        self.assertEqual(pins[c.DRIVER],c.digest(ROOT/c.DRIVER))

    def test_descriptor_receipt_requires_exact_qualified_artifact_role(self):
        receipt=dict(executable_sha256='a'*64)
        c.descriptor_role_binding(receipt,dict(roles={'llwr_descriptor_preflight':dict(sha256='a'*64)}))
        for auxiliary in (dict(roles={}),dict(roles={'llwr_descriptor_preflight':dict(sha256='b'*64)})):
            with self.assertRaises(c.Refused):c.descriptor_role_binding(receipt,auxiliary)

    def test_late_witness_does_not_promote_timing(self):
        row = self.success('1'*64)
        self.assertTrue(c.timely(row))
        row['observed_in_late_census'] = True
        self.assertFalse(c.timely(row))
        row['status'] = 'LATE'
        pop = c.population([row],'measured',1)
        self.assertEqual(pop['timely_spendable'],0)
        self.assertEqual(pop['late_spendable'],1)
        self.assertEqual(pop['terminal_partition']['LATE'],1)

    def test_local_acceptance_not_validator_admission_and_bounds_retained(self):
        row = self.success('1'*64)
        row.update(local_admitted=True,dispatched=None,admitted=None,authenticated_final=False,
                   offset_intervals_ns={'first_dispatch':[13,17],'admission':None})
        pop = c.population([row],'measured',1)
        self.assertEqual(pop['lifecycle']['admitted'],dict(observed_true=0,observed_false=0,unknown=1))
        self.assertEqual(pop['lifecycle']['local_admitted']['observed_true'],1)
        self.assertEqual(pop['lifecycle']['authenticated_final']['observed_true'],0)
        self.assertEqual(pop['stage_intervals']['first_dispatch']['driver_origin_bounds_ns'],[[13,17]])
        self.assertEqual(pop['stage_intervals']['admission']['observed'],0)

    def ledger(self):
        value = dict(phase='G5',attempt_id='B1-N9-01',run_directory='/private/run',network_plan_sha256='a'*64)
        row = dict(attempt_id=value['attempt_id'],kind='fresh_initialization',outcome='INITIALIZER_INVOKED',
                   start='2026-10-06T00:00:00Z',end=None,budget_consumed=True,
                   state_identity={'run_directory':value['run_directory']},prospective_plan={'plan_sha256':'b'*64,'network_plan_sha256':'a'*64})
        return value,dict(goal='CEC-LLWR-v1.0',current_phase='G5',attempts=[row],
                    budget=dict(max_fresh_network_initializations=12,max_retained_network_continuations=16))

    def test_ledger_exact_charge_and_separate_budget(self):
        value,ledger = self.ledger()
        ledger['attempts'] += [dict(attempt_id=f'old-fresh-{i}',kind='fresh_initialization') for i in range(11)]
        ledger['attempts'] += [dict(attempt_id=f'old-cont-{i}',kind='retained_continuation') for i in range(16)]
        result = c.ledger_check(value,ledger,'b'*64,charged=True)
        self.assertEqual((result['fresh_initializations'],result['retained_continuations']),(12,16))
        self.assertFalse(result['execution_authorized'])
        ledger['attempts'].append(dict(attempt_id='one-more',kind='fresh_initialization'))
        with self.assertRaises(c.Refused):c.ledger_check(value,ledger,'b'*64,charged=True)

    def test_ledger_rejects_duplicate_id_wrong_phase_unbound_or_uncharged(self):
        value,original = self.ledger()
        variants = []
        ledger = copy.deepcopy(original);ledger['attempts'].append(copy.deepcopy(ledger['attempts'][0]));variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['current_phase']='G0';variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['attempts'][0]['prospective_plan']['network_plan_sha256']='c'*64;variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['attempts'][0]['budget_consumed']=False;variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['attempts'][0]['outcome']='NOT_RUN';variants.append(ledger)
        for ledger in variants:
            with self.subTest(ledger=ledger):
                with self.assertRaises(c.Refused):c.ledger_check(value,ledger,'b'*64,charged=True)

    def success(self,tx):
        return dict(sample='measured',status='PASS',timely=True,observed_in_late_census=False,
                    checkpointed=True,spendable=True,started_ns=1,finished_ns=20,deadline_ns=30,tx_id_hex=tx)

    def census_data(self,effects=0):
        value = c.shape()
        observed = [(cell,c.blank_rows(cell)) for cell in c.cells()]
        generated = dict(tree_size=20,issued_atomic='112514')
        verified = dict(status='PASS',validators=9,verified=dict(issued_atomic='112514',burned_atomic=str(effects),
                        spent_count=20+2*effects,tree_size=20+2*effects))
        return value,observed,verified,generated

    def test_partial_signed_census_keeps_denominators_and_dummy_slots(self):
        value,observed,verified,generated = self.census_data(1)
        row = self.success('1'*64);row['sample']='measured'
        observed[1][1][0] = row
        result,actions = c.monetary_census(value,observed,verified,{'1'*64:3},generated)
        self.assertEqual(result['planned_partitions'],dict(pilot=2,measured=1122,warmup=5))
        self.assertEqual(result['partitions'],dict(pilot=0,measured=1,warmup=0))
        self.assertEqual(result['spent_count'],22)
        self.assertEqual(result['burned_atomic'],'1')
        self.assertEqual(len(actions),1129)
        self.assertTrue(result['timely_results_unchanged'])

    def test_census_rejects_unaccounted_missing_duplicate_and_false_slots(self):
        value,observed,verified,generated = self.census_data(1)
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{'1'*64:2},generated)
        observed[1][1][0] = self.success('1'*64)
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{},generated)
        observed[2][1][0] = self.success('1'*64)
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{'1'*64:2},generated)
        observed[2][1][0] = c.blank_rows(observed[2][0])[0]
        verified['verified']['spent_count']=21
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{'1'*64:2},generated)

    def test_uncertain_action_absent_at_captured_head_stays_unknown(self):
        value,observed,verified,generated = self.census_data()
        observed[1][1][0].update(status='UNKNOWN',dispatched=None)
        result,_ = c.monetary_census(value,observed,verified,{},generated)
        self.assertEqual(result['unknown_monetary_outcomes'],1)
        self.assertEqual(result['unique_effects'],0)
        self.assertEqual(result['expected_full_effects'],1129)

    def test_partial_journal_preserves_id_without_fabricating_timing(self):
        cell = c.cells()[1]
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory);trace = base/'plans/trace';trace.mkdir(parents=True)
            tx = '1'*64
            events = [dict(schema='cec-llwr-runtime-event-v1',index=0,stage='ipc_observed',offset_ns=2,
                           detail={'transaction_id_hex':tx}),
                      dict(schema='cec-llwr-runtime-event-v1',index=0,stage='actual_dispatch_observed',offset_ns=3,detail=None)]
            (trace/'events.jsonl').write_bytes(b''.join(json.dumps(row).encode()+b'\n' for row in events)+b'{partial')
            rows = c.partial_rows(cell,base)
            self.assertEqual(rows[0]['tx_id_hex'],tx)
            self.assertTrue(rows[0]['dispatched'])
            self.assertEqual(rows[0]['status'],'UNKNOWN')
            self.assertFalse(c.timely(rows[0]))

    def test_safe_export_excludes_private_trace_keys(self):
        cell = c.cells()[1]
        row = self.success('1'*64)
        summary = dict(id=cell['id'],status='PASS',included_in_healthy=True,private_address='PRIVATE_CANARY',
                       private_observations=[row],measured=c.population([row],'measured',1),warmup=c.population([],'warmup',0))
        result = dict(status='FAIL',cleanup='STOPPED_REAPED',cells=[summary],private_path='/private/wallet',
                      commands=[{'argv':['PRIVATE_CANARY']}])
        public = json.dumps(c.export_result(result))
        self.assertNotIn('PRIVATE_CANARY',public)
        self.assertNotIn('1'*64,public)
        self.assertNotIn('/private',public)
        self.assertNotIn('private_observations',public)

    def test_atomic_publication_rejects_duplicate_and_regular_reader_refuses_fifo(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);target=base/'marker.json'
            c.atomic(target,{'ready':True})
            self.assertEqual(c.read(target),{'ready':True})
            with self.assertRaises(FileExistsError):c.atomic(target,{'ready':False})
            self.assertTrue(c.read(target)['ready'])
            fifo=base/'pipe';os.mkfifo(fifo,0o600)
            with self.assertRaises(c.Refused):c.read(fifo)
            duplicate=base/'duplicate.json';duplicate.write_text('{"a":1,"a":2}')
            with self.assertRaises(c.Refused):c.read(duplicate)

    def test_cleanup_continues_after_stop_failure(self):
        events=[]
        class Run:
            def stop(self):events.append('stop');raise RuntimeError('safe')
            def processes(self):return [dict(pid=1)]
            def check_process(self,row):return 'terminate' not in events
            def terminate(self,row):events.append('terminate')
        common=SimpleNamespace(reap_daemons=lambda run:events.append('reap'))
        errors=c.stop_owned(Run(),common)
        self.assertEqual(events,['stop','terminate','reap'])
        self.assertEqual(errors,['RUN_STOP_FAILED'])

    def test_signed_input_closure_hashes_all9_corpora_and_detects_changed_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            run=Path(directory);evidence=run/'evidence/verify-disposable';evidence.mkdir(parents=True)
            manifest=dict(validators=[dict(operator_id=f'v{i:03}') for i in range(9)])
            verified=dict(height=2,evidence='evidence/verify-disposable')
            root,operators,paths=c.signed_corpus_paths(run,manifest,verified)
            for path in paths:
                path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                with path.open('xb') as stream:stream.write(b'public-disposable-input')
                path.chmod(0o600)
            before=c.hash_corpus(run,paths)
            self.assertEqual(len(before),9*2*2+9+1)
            self.assertEqual(len(operators),9)
            target=root/'v008/commit-2.json';target.write_bytes(b'changed-public-disposable-input')
            after=c.hash_corpus(run,paths)
            self.assertNotEqual(before,after)
            self.assertEqual(sum(before[name]!=after[name] for name in before),1)

    def test_closed_corpus_calls9_actual_role_paths_and_refuses_input_mutation(self):
        # Mock ONLY process execution: all ordinary file closure/receipt code is
        # real. These public test bytes do not claim native cryptographic validity.
        for mutate in (False,'commit','profile','foreign_manifest','foreign_role'):
            with self.subTest(mutate=mutate),tempfile.TemporaryDirectory() as directory:
                run=Path(directory);output=run/'evidence/output';output.mkdir(parents=True,mode=0o700)
                root=run/'evidence/verify-disposable';root.mkdir(mode=0o700)
                binary=run/'bin/generator';binary.parent.mkdir(mode=0o700);binary.write_bytes(b'not-executed-public-unit-fixture');binary.chmod(0o500)
                observer=run/'bin/helper';observer.write_bytes(b'not-executed-observer');observer.chmod(0o500)
                manifest=dict(validators=[dict(operator_id=f'v{i:03}') for i in range(9)],
                              run_id='1'*32,binaries={'generator':dict(file='bin/generator',sha256=c.digest(binary)),
                              'helper':dict(file='bin/helper',sha256=c.digest(observer))})
                sentinel=run/'RUN-SENTINEL.json';sentinel.write_text(json.dumps(dict(run_id='1'*32,canonical_path=str(run))));sentinel.chmod(0o600)
                manifest['sentinel_sha256']=c.digest(sentinel)
                if mutate=='foreign_role':manifest['binaries']['helper']['sha256']='f'*64
                (run/'manifest.json').write_text(json.dumps(manifest));(run/'manifest.json').chmod(0o600)
                verified=dict(height=1,evidence='evidence/verify-disposable',verified=dict(issued_atomic='112514'))
                c.atomic(output/'prepared.json',dict(status='PREPARED',plan_sha256='b'*64,
                    manifest_sha256='f'*64 if mutate=='foreign_manifest' else c.digest(run/'manifest.json')))
                c.atomic(output/'signed-replay.json',verified)
                for name in ('engine-genesis.json','generated-public.json','network-descriptor.json','app-state.json',
                             'profile/crypto-profile.json','profile/crypto-lock.json','profile/verification-key.bin','profile/Cargo.lock'):
                    path=run/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                    path.write_bytes(b'public-disposable-trust-input');path.chmod(0o600)
                _,_,paths=c.signed_corpus_paths(run,manifest,verified)
                for path in paths:
                    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                    path.write_text(json.dumps(verified) if path.name=='result.json' else '{}');path.chmod(0o600)
                calls=[]
                def execute(common,argv,logs,label,seconds,records,**kwargs):
                    calls.append((argv,seconds,kwargs))
                    if mutate=='commit' and len(calls)==1:(root/'v008/commit-1.json').write_text('{"changed":true}')
                    if mutate=='profile' and len(calls)==1:(run/'profile/crypto-profile.json').write_bytes(b'changed-public-profile')
                    return verified['verified']
                value=dict(network_plan_sha256='a'*64,_scenario_plan_sha256='b'*64,runtime_build='c'*64)
                runtime=dict(roles={role:dict(sha256=c.digest(image),bytes=image.stat().st_size)
                                   for role,image in (('generator',binary),('helper',observer))})
                old=[signal.getsignal(n) for n in (signal.SIGINT,signal.SIGTERM)]
                try:
                    with patch.object(c.b,'supervised_command',execute),patch.object(c,'runtime_for_replay',return_value=runtime):
                        if mutate:
                            with self.assertRaises(c.Refused):c.close_signed_corpus(value,verified,run,manifest,output)
                        else:
                            c.close_signed_corpus(value,verified,run,manifest,output)
                            receipt=c.read(output/'signed-input-closure.json')
                            self.assertTrue(receipt['before_after_equal'])
                            self.assertEqual(receipt['validators'],9)
                finally:
                    for n,handler in zip((signal.SIGINT,signal.SIGTERM),old):signal.signal(n,handler)
                self.assertEqual(len(calls),0 if mutate in ('foreign_manifest','foreign_role') else 9)
                for index,(argv,seconds,kwargs) in enumerate(calls):
                    self.assertEqual(argv,[str(binary),'__replay',str(run),str(root/f'v{index:03}'),'1'])
                    self.assertTrue(0<seconds<=300)
                    self.assertTrue(kwargs['parse_json'])


if __name__ == '__main__':unittest.main()
