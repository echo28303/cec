"""Exact prospective initializer binding; no initialization/native execution."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import MagicMock, patch

ROOT=Path(__file__).resolve().parents[3]
SPEC=importlib.util.spec_from_file_location("llwr_initializer_subject",ROOT/"scripts/cec-llwr-benchmark-candidate.py")
C=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(C)
N=C.load("scripts/cec-nsr.py","llwr_initializer_timer_subject")


def selected(width=32):
    configured=dict(C.rp.BUILTIN,max_cpu_threads=32,cargo_jobs=32,initializer_proof_threads=32,llwr_preparation_cpu_threads=32)
    policy=dict(schema="cec-resource-policy-v1",config_path="/public/component/policy.json",config_sha256="3"*64,
        source="config",configured=configured,cpu_detection=dict(affinity=list(range(32)),affinity_count=32,
            available_cpu_threads=32,quota_cpu_threads=None,
            cgroups=[dict(path="/public/component/cgroup",cpu_max=None,root_unconstrained=True)]),
        effective_cpu_threads=32,ceilings={key:min(configured[key],32) for key in C.rp.THREAD_KEYS})
    value=dict(measurement_profile=C.HEALTHY_PROFILE,resource_policy=policy,initializer_proof_threads=width,
        m4_preparation_resources=C.m4_resources(32,32))
    return dict(value,**C.shape(value))


class InitializerBindingTests(unittest.TestCase):
    def test_actual_initialized_preflight_requires_exact_selected_manifest_resources(self):
        # Public files and empty state directories only. Artifact publication,
        # descriptor and ledger authentication are independent upstream seams;
        # the actual preflight validates canonical shape, all wallet config
        # pins/trust paths and the initialized manifest resource equality.
        with tempfile.TemporaryDirectory(prefix="llwr-public-preflight-") as directory:
            root=Path(directory);root.chmod(0o700)
            local=root/".local";local.mkdir(mode=0o700)
            run_path=local/"run";run_path.mkdir(mode=0o700)
            (root/"scripts").mkdir(mode=0o700)
            for name in ("cec-lab","cec_artifacts.py"):
                (root/"scripts"/name).write_bytes(b"public helper binding fixture")
            roles={name:dict(sha256="a"*64) for name in
                ("wallet","driver","artifact_helper","node","engine","helper","generator","engine_guard","scenario")}
            for role,name in (("driver","cec-lab"),("artifact_helper","cec_artifacts.py")):
                roles[role]["sha256"]=C.digest(root/"scripts"/name)
            runtime=dict(roles=roles);auxiliary=dict(roles={C.ROLE:dict(sha256="b"*64)})
            config_root=run_path/"wallet-configs";config_root.mkdir(mode=0o700)
            trust=run_path/"public-trust.json";C.atomic(trust,{"public_fixture_only":True})
            helper=run_path/"public-helper";helper.write_bytes(b"public observer fixture");helper.chmod(0o600)
            roles["helper"].update(file="public-helper",sha256=C.digest(helper))
            immutable={"public-trust.json":C.digest(trust)}
            for wallet in selected()["network_plan"]["wallets"]:
                wallet_dir=run_path/(wallet["name"]+"-wallet");wallet_dir.mkdir(mode=0o700)
                keyring_dir=run_path/(wallet["name"]+"-keyring");keyring_dir.mkdir(mode=0o700)
                config=dict(wallet_dir=str(wallet_dir),keyring_dir=str(keyring_dir),proof_threads=2,
                    native_observer=str(helper),**{name:str(trust) for name in
                    ("engine_genesis_file","crypto_profile","crypto_lock","verification_key","cargo_lock")})
                path=config_root/(wallet["name"]+".json");C.atomic(path,config)
                immutable[str(path.relative_to(run_path))]=C.digest(path)
            manifest=dict(schema="cec-lab-manifest-v0",mode="cec",validators=[{} for _ in range(9)],
                resources={},binaries=roles,immutable_files_sha256=immutable)
            run=SimpleNamespace(path=run_path,manifest=manifest,processes=lambda:[])
            args=SimpleNamespace(plan=local/"plan.json",descriptor_preflight=local/"descriptor.json",attempt_ledger=local/"ledger.json")
            C.atomic(args.descriptor_preflight,{});C.atomic(args.attempt_ledger,{})
            store=SimpleNamespace(select=lambda build:(None,runtime if build=="runtime" else auxiliary))
            modules={"scripts/cec_artifacts.py":SimpleNamespace(Store=lambda _:store),"scripts/cec-lab":SimpleNamespace(Run=lambda _:run)}
            with ExitStack() as stack:
                for obj,name,replacement in ((C,"ROOT",root),(C,"source_binding",lambda:dict(compiled_source_sha256={})),
                    (C,"ledger_check",lambda *_args,**_kwargs:{}),(C.b,"check_descriptor_preflight",lambda *_:None),
                    (C,"descriptor_role_binding",lambda *_:None),(C,"provenance",lambda *_:None),
                    (C,"load",lambda relative,_name:modules[relative])):
                    stack.enter_context(patch.object(obj,name,replacement))
                # Selected32 and selected4 are exact; absent legacy selection
                # remains8. Other resource fields remain completely frozen.
                for width,actual_width,other_changed,passed in ((32,32,False,True),(32,8,False,False),
                    (4,4,False,True),(4,32,False,False),(32,32,True,False),(None,8,False,True),(None,32,False,False)):
                    with self.subTest(width=width,actual_width=actual_width,other_changed=other_changed):
                        value=selected(width) if width is not None else dict(measurement_profile=C.HEALTHY_PROFILE,**C.shape(C.HEALTHY_PROFILE))
                        value.update(schema=C.SCHEMA,arm="B1",phase="G5",goal="CEC-LLWR-v1.0",status="NOT_RUN",attempt_id="B1-N9-08",
                            runtime_build="runtime",auxiliary_build="auxiliary",source_binding=C.source_binding(),
                            network_plan_sha256=hashlib.sha256(C.encoded(value["network_plan"])).hexdigest(),
                            run_directory=str(run_path),output_directory=str(run_path/"evidence/llwr-runtime-healthy"),socket_root=str(local/"ipc"))
                        C.atomic(args.plan,value,replace=args.plan.exists())
                        for name in ("input-plan.json","normalized-plan.json"):
                            path=run_path/name;C.atomic(path,value["network_plan"],replace=path.exists())
                        manifest["resources"]=dict(C.b.RESOURCES,initializer_proof_threads=actual_width)
                        if other_changed:manifest["resources"]["verification_workers"]+=1
                        if passed:
                            result=C.preflight(args,initialized=True,inner=True)
                            self.assertIs(result[-1],run)
                        else:
                            with self.assertRaisesRegex(C.Refused,"ACTUAL_N9_MANIFEST"):
                                C.preflight(args,initialized=True,inner=True)

    def test_actual_healthy_controller_checks_nine_public_timer_configs_with_exact_resources(self):
        # Reach the actual controller timer call, then deliberately stop at
        # run.start before any daemon/API operation. Finalization/ownership
        # are test seams; check_timers itself reads all nine real TOML files.
        with tempfile.TemporaryDirectory(prefix="llwr-public-timers-") as directory:
            root=Path(directory);root.chmod(0o700)
            for case,(width,actual_width,other_changed,passed) in enumerate(((32,32,False,True),(32,8,False,False),
                (4,4,False,True),(4,32,False,False),(32,32,True,False),(None,8,False,True))):
                with self.subTest(width=width,actual_width=actual_width,other_changed=other_changed):
                    run_path=root/str(case);run_path.mkdir(mode=0o700)
                    output=run_path/"evidence/llwr-runtime-healthy";output.mkdir(parents=True,mode=0o700)
                    validators=[]
                    for index in range(9):
                        home=run_path/f"engine-{index}";config=home/"config";config.mkdir(parents=True,mode=0o700)
                        (config/"config.toml").write_text('[consensus]\ntimeout_commit="15000ms"\ncreate_empty_blocks_interval="15000ms"\n[mempool]\nrecheck=true\n[p2p]\npex=false\nseeds=""\n')
                        validators.append(dict(engine_home=home.name))
                    C.atomic(run_path/"engine-genesis.json",dict(consensus_params=dict(block=dict(max_bytes="33554432"))))
                    resources=dict(C.b.RESOURCES,initializer_proof_threads=actual_width)
                    if other_changed:resources["verification_workers"]+=1
                    run=MagicMock(path=run_path,manifest=dict(run_id="1"*32,validators=validators,resources=resources),manifest_hash="2"*64)
                    run.start.side_effect=RuntimeError("PUBLIC_TEST_STOP_BEFORE_NATIVE_START")
                    value=selected(width) if width is not None else dict(measurement_profile=C.HEALTHY_PROFILE,**C.shape(C.HEALTHY_PROFILE))
                    value.update(attempt_id="B1-N9-08",output_directory=str(output))
                    plan=run_path/"plan.json";C.atomic(plan,value)
                    store=MagicMock();store.materialize.side_effect=lambda _hash,path,_bytes:path.write_bytes(b"public image fixture")
                    auxiliary=dict(roles={C.ROLE:dict(sha256="3"*64,bytes=20)})
                    sampler=MagicMock();sampler.thread.ident=None
                    supervisor=MagicMock();supervisor.cleanup.return_value=dict(errors=[],remaining_owned=0,census_complete=True)
                    with ExitStack() as stack:
                        for obj,name,replacement in ((C,"ScopedSamples",lambda _:sampler),(C,"stop_owned",lambda *_:[]),
                            (C,"load",lambda relative,_:N if relative=="scripts/cec-nsr.py" else SimpleNamespace()),
                            (C,"retain_unfinished",lambda *_:None)):
                            stack.enter_context(patch.object(obj,name,replacement))
                        stack.enter_context(patch.object(C,"LiveVerification",side_effect=AssertionError("NO_NATIVE_CENSUS")))
                        stack.enter_context(patch.object(C.signal,"signal"));stack.enter_context(patch.object(C.signal,"setitimer"))
                        result=C.profile_controller(value,run,store,auxiliary,SimpleNamespace(plan=plan),supervisor)
                    self.assertEqual(result["status"],"FAIL") # deliberate downstream stop, never acceptance
                    retained=C.read(output/"result.json")
                    self.assertEqual(run.start.called,passed)
                    self.assertEqual(len(retained.get("timer_readbacks",[])),9 if passed else 0)

    def test_every_generated_reference_binds_selected_width_and_canonical_receipt(self):
        for width in (32,4):
            value=selected(width)
            with tempfile.TemporaryDirectory(prefix="llwr-public-initializer-selection-") as directory:
                root=Path(directory);run=SimpleNamespace(path=root/"run",manifest={"run_id":"1"*32},manifest_hash="2"*64)
                output=run.path/"evidence/llwr-runtime-healthy";output.mkdir(parents=True,mode=0o700)
                value["output_directory"]=str(output)
                plan=root/"scenario.json";C.atomic(plan,value)
                with patch.object(C.rp,"load_policy",side_effect=AssertionError("POLICY_REREAD")):
                    pins=C.prepare_all(value,run,output,lambda _:"public-component-address")
                    C.atomic(output/"preparation-once.json",dict(plan_sha256=C.digest(plan),manifest_sha256=run.manifest_hash))
                    receipt=dict(schema="cec-llwr-b1-prepared-v1",status="PREPARED",plan_sha256=C.digest(plan),
                        manifest_sha256=run.manifest_hash,files_sha256=pins)
                    C.atomic(output/"prepared.json",receipt)
                    self.assertEqual(C.validate_prepared(value,plan,run),receipt)
                for cell in C.cells(value):
                    reference=output/cell["id"]/"plans/reference-plan.json"
                    self.assertEqual(C.read(reference)["initializer_proof_threads"],width)
                reference=output/C.cells(value)[0]["id"]/"plans/reference-plan.json"
                changed=C.read(reference);changed["initializer_proof_threads"]=8 if width==32 else 32
                C.atomic(reference,changed,replace=True)
                receipt["files_sha256"][str(reference.relative_to(output))]=C.digest(reference)
                C.atomic(output/"prepared.json",receipt,replace=True)
                with self.assertRaisesRegex(C.Refused,"REFERENCE_RESOURCE_BUDGET_CHANGED"):
                    C.validate_prepared(value,plan,run)

    def test_legacy_references_omit_selection_and_keep_network_width_eight(self):
        value=dict(measurement_profile=C.HEALTHY_PROFILE,**C.shape(C.HEALTHY_PROFILE))
        self.assertEqual(value["network_plan"]["local"]["initializer_proof_threads"],8)
        with tempfile.TemporaryDirectory(prefix="llwr-public-initializer-legacy-") as directory:
            root=Path(directory);output=root/"evidence";output.mkdir(mode=0o700)
            run=SimpleNamespace(path=root/"run",manifest={"run_id":"1"*32},manifest_hash="2"*64)
            C.prepare_all(value,run,output,lambda _:"public-component-address")
            for cell in C.cells(value):
                self.assertNotIn("initializer_proof_threads",C.read(output/cell["id"]/"plans/reference-plan.json"))

    def test_actual_actor_selected_width_readback_and_exact_manifest_refusal(self):
        actor=os.environ.get("CEC_LLWR_PLAN_VALIDATION_ACTOR")
        if not actor:self.skipTest("Actor not supplied; Cargo/actor qualification NOT_RUN")
        before=C.digest(actor)
        with tempfile.TemporaryDirectory(prefix="llwr-public-actor-initializer-") as directory:
            root=Path(directory);root.chmod(0o700)
            for selected_width,manifest_width,passed in ((32,32,True),(4,4,True),(32,8,False),(None,8,True),(None,32,False)):
                resources=dict(C.shape(C.HEALTHY_PROFILE)["network_plan"]["local"])
                resources["initializer_proof_threads"]=manifest_width
                # network local includes launch-only fields; the actor's exact
                # manifest resource settings are the same maintained N9 fields.
                resource_keys=("checkpoint_interval_ms","proof_workers","initializer_proof_threads","verification_workers",
                    "node_proof_threads","collector_workers","max_pending","max_per_peer","request_timeout_ms",
                    "engine_workers","native_block_max_bytes","aggregate_worker_budget")
                resources={key:resources[key] for key in resource_keys}
                manifest=root/f"manifest-{selected_width}-{manifest_width}.json"
                C.atomic(manifest,dict(schema="cec-lab-manifest-v0",run_id="1"*32,mode="cec",resources=resources))
                plans=root/f"plan-{selected_width}-{manifest_width}";plans.mkdir(mode=0o700)
                run=SimpleNamespace(path=root/"run",manifest={"run_id":"1"*32},manifest_hash=C.digest(manifest))
                cell=next(row for row in C.cells(C.HEALTHY_PROFILE) if row["cell"]=="M1")
                reference=C.b.reference_plan(cell,run.path,run.manifest["run_id"],run.manifest_hash,plans,lambda _:"public-component-address")
                if selected_width is not None:reference["initializer_proof_threads"]=selected_width
                path=plans/"reference-plan.json";C.atomic(path,reference)
                result=subprocess.run([actor,"--validate-plan","--cell","M1","--plan",str(path),"--socket-root",str(root/"socket"),
                    "--initializer-manifest",str(manifest)],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
                self.assertEqual(result.returncode==0,passed,result.stderr.decode())
                if passed:self.assertIn(f"LLWR_RUNTIME_PLAN_INITIALIZER_THREADS={selected_width or 8}".encode(),result.stdout)
                else:self.assertIn(b"RUN_N9_SETTINGS",result.stderr)
        self.assertEqual(C.digest(actor),before)


if __name__ == "__main__":unittest.main()
