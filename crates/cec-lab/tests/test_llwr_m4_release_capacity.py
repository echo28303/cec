"""Prospective M4 control contracts only; synthetic DATA is not rate evidence."""
import copy
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
from contextlib import ExitStack, redirect_stdout
import io
import sys
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("llwr_release_subject", ROOT / "scripts/cec-llwr-benchmark-candidate.py")
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)


def prospective(available=32, workers=12):
    configured = dict(C.rp.BUILTIN, max_cpu_threads=32, cargo_jobs=32,
                      initializer_proof_threads=32, llwr_preparation_cpu_threads=32)
    effective = min(available, 32)
    policy = dict(schema="cec-resource-policy-v1", config_path="/public/component/policy.json",
        config_sha256="3"*64, source="config", configured=configured,
        cpu_detection=dict(affinity=list(range(available)), affinity_count=available, available_cpu_threads=available,
            quota_cpu_threads=None, cgroups=[dict(path="/public/component/cgroup", cpu_max=None, root_unconstrained=True)]),
        effective_cpu_threads=effective, ceilings={key:min(configured[key],effective) for key in C.rp.THREAD_KEYS})
    return dict(measurement_profile=C.HEALTHY_PROFILE, resource_policy=policy,
        initializer_proof_threads=effective, m4_preparation_resources=C.m4_resources(effective,effective),
        m4_release_profile=C.release_profile(workers))


def control_trace(cell=None, reference="1"*64, concurrent="2"*64, manifest="3"*64, adapter="4"*64):
    if cell is None:
        cell = C.cells(prospective())[-2]
    rows = C.blank_rows(cell)
    for index, row in enumerate(rows):
        start = 10_000_000_000 + max(0,index-1)*250_000_000
        row.update(status="PASS", timely=True, observed_in_late_census=False,
            constructed=True, offered=True, local_admitted=True, dispatched=True, admitted=True,
            authenticated_final=True, checkpointed=True, spendable=True,
            started_ns=start, finished_ns=start+1_000_000_000, deadline_ns=start+300_000_000_000,
            tx_id_hex=f"{index+1:064x}", offsets_ns=dict(bounded_worker_admitted=start,
                issuer_cycle_complete=start+1_000_000_000), offset_intervals_ns={})
    bulk = cell["cell"] in ("READINESS","M3","M4",C.CAPACITY_CELL)
    workers = cell.get("issuer_workers",2)
    resources = cell.get("preparation_resources")
    binding = dict(schema="cec-llwr-runtime-benchmark-binding-v1", arm="B1", cell=cell["cell"],
        reference_plan_sha256=reference, concurrent_plan_sha256=concurrent, manifest_sha256=manifest,
        adapter_sha256=adapter, late_census_never_promotes_timely_status=True, action_seconds=300, drain_seconds=600,
        runtime_retained=cell["cell"] == "M2", per_admitted_wallet_proof_threads=2, status_poll_interval_ms=1000,
        recipient_poll_interval_ms=1000, max_polls_per_action_per_role=300, reference_artifact_timeout_ms=2000,
        late_census_polls_per_original_per_role_max=600, serial_completion_seconds=cell.get("serial_completion_seconds"),
        active_actor_limit=6 if cell["cell"] == "M2" else workers+1 if bulk else 2,
        active_sender_limit=workers, actual_sender_proof_jobs_bound=workers,
        m4_preparation_workers=resources["preparation_workers"] if resources else 4,
        m4_preparation_shared_rayon_pool_width=resources["shared_proof_threads"] if resources else 4,
        m4_preparation_resources=resources, arrival_interval_ms=cell.get("arrival_interval_ms"),
        offered_interval_ms=cell.get("offered_interval_ms"), release_profile=cell.get("release_profile"),
        release_lane_cpu_opportunities=2*workers+4 if cell.get("release_profile") else None)
    trace = dict(schema="cec-llwr-runtime-healthy-trace-v1", arm="B1", cell=cell["cell"], status="PASS",
        run_error=None, binding=binding, observations=rows,
        measured_denominator=sum(row["sample"]=="measured" for row in rows),
        measured_timely_spendable=sum(row["sample"]=="measured" for row in rows),
        release_capacity_observation=dict(held_count=64,held_at_ns=9_000_000_000,offer_count=64,
            offer_started_ns=10_000_000_000,arrival_interval_ms=250,offered_interval_ms=16000))
    trace["release_capacity_gate"] = C.capacity_gate(trace)
    return trace


class ReleaseCapacityTests(unittest.TestCase):
    def test_v3_is_explicit_and_generated_clocks_keep_warmup_and_other_roles(self):
        value=prospective(30)
        value["m4_release_profile"]=C.select_release_profile("issuer13-capacity64-v3",value["resource_policy"])
        self.assertEqual(value["m4_release_profile"]["schema"],C.RELEASE_PROFILE_V3)
        self.assertEqual(C.select_release_profile("auto",value["resource_policy"])["schema"],C.RELEASE_PROFILE)
        with tempfile.TemporaryDirectory(prefix="v3-public-plans-") as directory:
            root=Path(directory);run=SimpleNamespace(path=root/"run",manifest={"run_id":"1"*32},manifest_hash="2"*64)
            output=run.path/"evidence/llwr-runtime-healthy";output.mkdir(parents=True,mode=0o700)
            C.prepare_all(value,run,output,lambda _:"public-component-address")
            for cell in C.cells(value):
                reference=C.read(output/cell["id"]/"plans/reference-plan.json")
                selected=cell["cell"] in ("M4",C.CAPACITY_CELL)
                self.assertEqual(reference["schema"],"cec-wallet-end-to-end-plan-v5" if selected else "cec-wallet-end-to-end-plan-v4")
                self.assertEqual(reference["max_polls_per_action"],600 if selected else 300)
                self.assertTrue(all(action["deadline_seconds"]==(600 if selected and action["sample"]=="measured" else 300) for action in reference["actions"]))
                if selected:
                    bulk=C.read(output/cell["id"]/"plans/concurrent-plan.json")
                    self.assertEqual((bulk["schema"],bulk["issuer_workers"],bulk["action_deadline_seconds"],bulk["drain_seconds"]),(C.RELEASE_SCHEMA_V3,13,600,600))
                    self.assertEqual(bulk["preparation_deadline_seconds"],1800 if cell["cell"]==C.CAPACITY_CELL else 14400)
        low=prospective(29)
        with self.assertRaises(C.Refused): C.select_release_profile("issuer13-capacity64-v3",low["resource_policy"])

    def test_actual_preparation_receipt_validation_all_cells_v3_and_legacy_profiles(self):
        # The actual generator creates every cell/request; this publishes its
        # normal marker/receipt DATA and calls the maintained prepared validator.
        # No wallet API, keys, runtime driver or native network is used.
        for workers,version,available in ((13,3,30),(12,2,32),(14,2,32)):
            with self.subTest(workers=workers,version=version), tempfile.TemporaryDirectory(prefix="llwr-prepared-roundtrip-") as directory:
                root=Path(directory);root.chmod(0o700)
                value=prospective(available,12 if version==3 else workers)
                value["m4_release_profile"]=C.release_profile(workers,version)
                value.update(C.shape(value))
                run=SimpleNamespace(path=root/"run",manifest={"run_id":"1"*32},manifest_hash="2"*64)
                output=run.path/"evidence/llwr-runtime-healthy";output.mkdir(parents=True,mode=0o700)
                value["output_directory"]=str(output)
                plan=root/"plan.json";C.atomic(plan,value)
                C.atomic(output/"preparation-once.json",dict(schema="cec-llwr-b1-preparation-once-v1",status="ATTEMPTED_NO_AUTORETRY",
                    plan_sha256=C.digest(plan),manifest_sha256=run.manifest_hash))
                pins=C.prepare_all(value,run,output,lambda _:"public-prepared-fixture-address")
                receipt=dict(schema="cec-llwr-b1-prepared-v1",status="PREPARED",plan_sha256=C.digest(plan),manifest_sha256=run.manifest_hash,
                    files_sha256=pins,address_commands_sha256=hashlib.sha256(C.encoded([])).hexdigest(),all_prepared_before_runtime_open=True)
                C.atomic(output/"prepared.json",receipt)
                self.assertEqual(C.validate_prepared(value,plan,run),receipt)
                self.assertEqual(sum(len(C.read(output/cell["id"]/"plans/reference-plan.json")["actions"]) for cell in C.cells(value)),1203)
                for cell in C.cells(value):
                    path=output/cell["id"]/"plans/reference-plan.json"
                    original=C.read(path)
                    if cell["cell"] not in ("READINESS",C.CAPACITY_CELL,"M4"):
                        continue
                    measured=next(index for index,a in enumerate(original["actions"]) if a["sample"]=="measured")
                    mutations=[(lambda v:v.update(schema="cec-wallet-end-to-end-plan-v4" if v["schema"].endswith("v5") else "cec-wallet-end-to-end-plan-v5"),"FRESH_EXACT_REFERENCE_PLAN"),
                        (lambda v:v.update(max_polls_per_action=v["max_polls_per_action"]-1),"REFERENCE_RESOURCE_BUDGET_CHANGED"),
                        (lambda v:v["actions"][measured].update(deadline_seconds=v["actions"][measured]["deadline_seconds"]-1),"PREPARED_ACTION_BINDING")]
                    for mutate,error in mutations:
                        changed=copy.deepcopy(original);mutate(changed)
                        C.atomic(path,changed,replace=True)
                        # Re-pin fixture DATA so refusal must come from the
                        # semantic contract, rather than a stale checksum.
                        receipt["files_sha256"][str(path.relative_to(output))]=C.digest(path)
                        C.atomic(output/"prepared.json",receipt,replace=True)
                        with self.assertRaisesRegex(C.Refused,error):C.validate_prepared(value,plan,run)
                        C.atomic(path,original,replace=True)
                        receipt["files_sha256"][str(path.relative_to(output))]=C.digest(path)
                        C.atomic(output/"prepared.json",receipt,replace=True)
                self.assertEqual(C.validate_prepared(value,plan,run),receipt)

    def test_v3_forecast_uses_full_population_maxima_and_fixed_cutoffs(self):
        old=C.release_feasibility(5_207_485_749,19_029_609_931)
        self.assertFalse(old["fits"])
        self.assertEqual(old["maximum_projected_response_ns"],661_022_476_332)
        self.assertEqual(old["last_projected_completion_ns"],910_772_476_332)
        reduced=C.release_feasibility(4_822_375_072,19_029_609_931)
        self.assertFalse(reduced["fits"])
        self.assertEqual(reduced["last_projected_completion_ns"],881_118_954_203)
        self.assertTrue(C.release_feasibility(1_000_000_000,19_029_609_931)["fits"])
        self.assertEqual((reduced["population"],reduced["issuer_workers"],reduced["recipient_margin_multiplier"]),(1000,13,2))

    def test_v3_reports_nonzero_queues_but_requires_every_full_cycle_and_owned_outcome(self):
        value=prospective(30);value["m4_release_profile"]=C.release_profile(13,3)
        trace=control_trace(C.cells(value)[-2]);trace["binding"].update(action_seconds=600,max_polls_per_action_per_role=600)
        for row in trace["observations"][1:]:
            offered=row["started_ns"]
            row.update(finished_ns=offered+3_000_000_000,deadline_ns=offered+600_000_000_000)
            row["offsets_ns"].update(bounded_worker_admitted=offered+2_000_000_000,issuer_cycle_complete=offered+3_000_000_000)
        gate=C.capacity_gate(trace)
        self.assertEqual(gate["status"],"PASS")
        self.assertEqual(gate["maximum_queue_wait_ns"],2_000_000_000)
        self.assertFalse(gate["all_admitted_in_offer_window"])
        C.validate_trace(C.cells(value)[-2],trace,"1"*64,"2"*64,"3"*64,"4"*64)
        trace["observations"][27]["spendable"]=False
        self.assertEqual(C.capacity_gate(trace)["status"],"FAIL")
        trace["observations"][27]["spendable"]=True
        trace["observations"][27]["offsets_ns"]["issuer_cycle_complete"]=trace["observations"][27]["deadline_ns"]+1
        self.assertEqual(C.capacity_gate(trace)["status"],"FAIL")

    def test_actual_cli_resolves_new_auto_profile_once_and_preserves_explicit12(self):
        for available, flag, expected, timing in [(32, [], 14, None), (28, [], 12, None), (32, ["issuer12-capacity64"], 12, None),
                (30, ["issuer13-capacity64-v3"], 13, None), (30, ["issuer13-capacity64-v3"], 13, "legacy-strict"),
                (30, ["issuer13-capacity64-v3"], 13, C.TIMING_POLICY)]:
            with tempfile.TemporaryDirectory(prefix="r14-") as directory:
                root=Path(directory);root.chmod(0o700);local=root/".local";local.mkdir(mode=0o700)
                fixture=root/"crates/cec-lab/examples/llwr_descriptor_preflight.rs"
                fixture.parent.mkdir(parents=True);fixture.write_bytes((ROOT/"crates/cec-lab/examples/llwr_descriptor_preflight.rs").read_bytes())
                authorization=local/"authorization.json";C.atomic(authorization,{"scope":"METADATA_COMPONENT_ONLY"})
                allowance=local/"allowance.json";C.atomic(allowance,{"scope":"METADATA_COMPONENT_ONLY"})
                policy=local/"policy.json"
                configured=dict(prospective()["resource_policy"]["configured"])
                if expected == 13:
                    for key in ("max_cpu_threads","cargo_jobs","initializer_proof_threads","llwr_preparation_cpu_threads"):
                        configured[key]=30
                C.atomic(policy,configured)
                out=local/"plan.json";run=local/"run"
                argv=["candidate","plan","--run-dir",str(run),"--output-dir",str(run/"evidence/llwr-runtime-healthy"),
                    "--socket-root",str(local/"s"),"--output-plan",str(out),"--attempt-id","B1-N9-09",
                    "--runtime-build","1"*64,"--auxiliary-build","2"*64,"--measurement-profile",C.HEALTHY_PROFILE,
                    "--resource-config",str(policy),"--authorization-grant",str(authorization),"--allowance-reference",str(allowance),
                    "--m4-release-profile"]+flag
                if timing is not None: argv += ["--timing-policy",timing]
                common=Path(subprocess.check_output(["git","rev-parse","--git-common-dir"],cwd=ROOT,text=True).strip())
                common=(ROOT/common).resolve() if not common.is_absolute() else common.resolve()
                pack=common.parent.parent/"CEC-Long-Lived-Wallet-Runtime-v1.0"
                with patch.object(C.b,"PACK",pack), patch.object(C,"ROOT",root), patch.object(C,"source_binding",return_value={"scope":"METADATA_ONLY"}), \
                        patch.object(C.rp,"detect_cpu_limits",return_value=prospective(available)["resource_policy"]["cpu_detection"]), \
                        patch.object(C.rp,"_complete_root_cpus",return_value=list(range(32))), \
                        patch.object(C.rp,"apply_cpu_envelope",side_effect=AssertionError("DECLARATION_MUST_STAY_PURE")), \
                        patch.object(sys,"argv",argv), redirect_stdout(io.StringIO()):
                    self.assertEqual(C.main(),0)
                value=C.read(out)
                self.assertEqual(value.get("timing_policy"), C.TIMING_POLICY if expected==13 and timing!="legacy-strict" else None)
                self.assertEqual(value["m4_release_profile"],C.release_profile(expected,3 if expected==13 else 2))
                self.assertEqual(value["workers"]["m4_release_issuer"],expected)
                self.assertEqual(value["release_resource_scope"]["release_lane_cpu_threads"],2*expected+4)
                if expected == 13:
                    self.assertEqual(value["initializer_proof_threads"],30)
                    resources=value["m4_preparation_resources"]
                    self.assertEqual((resources["cpu_budget"],resources["preparation_workers"],resources["shared_proof_threads"],resources["representative_subset"]),(30,9,9,18))
                self.assertFalse(run.exists())
                self.assertEqual(value["resource_policy"]["cpu_detection"], prospective(available)["resource_policy"]["cpu_detection"])
                self.assertEqual(value["cpu_envelope"]["selected_cpus"], list(range(min(available, configured["max_cpu_threads"]))))
                C.rp.validate_cpu_envelope(value["cpu_envelope"], value["resource_policy"])
                with patch.object(C.rp,"load_policy",side_effect=AssertionError("STORED_PROFILE_MUST_NOT_REROLL")):
                    self.assertEqual(C.shape(value)["m4_release_profile"]["issuer_workers"],expected)

    def test_new14_exact_cpu_schema_and_trace_bindings_keep_old12(self):
        value=prospective(workers=14);declared=C.shape(value)
        self.assertEqual((declared["expected_full_effects"],declared["funded_atomic"],len(declared["network_plan"]["wallets"])),(1203,120089,1216))
        self.assertEqual((declared["workers"]["m4_release_issuer"],declared["release_resource_scope"]["release_lane_cpu_threads"]),(14,32))
        for available in (28,31):
            with self.assertRaises(C.Refused): C.shape(prospective(available,14))
        self.assertEqual(C.declared_release_profile(prospective(28,12))["issuer_workers"],12)
        for cell in C.cells(value)[-2:]:
            concurrent=C.concurrent_plan(cell,Path("/public/episode")/cell["id"]/"plans/reference-plan.json",value)
            self.assertEqual((concurrent["schema"],concurrent["release_profile"],concurrent["issuer_workers"]),(C.RELEASE_SCHEMA14,C.RELEASE_PROFILE14,14))
            trace=control_trace(cell)
            C.validate_trace(cell,trace,"1"*64,"2"*64,"3"*64,"4"*64)
            trace["binding"]["release_lane_cpu_opportunities"]=28
            with self.assertRaises(C.Refused): C.validate_trace(cell,trace,"1"*64,"2"*64,"3"*64,"4"*64)
            trace["binding"]["release_lane_cpu_opportunities"]=32
            trace["binding"]["release_profile"]=C.RELEASE_PROFILE
            with self.assertRaises(C.Refused): C.validate_trace(cell,trace,"1"*64,"2"*64,"3"*64,"4"*64)
        schema=C.read(ROOT/"crates/cec-wallet/examples/llwr_runtime_bulk_plan-v2.schema.json")
        self.assertEqual(schema["properties"]["issuer_workers"]["const"],14)
        self.assertEqual(schema["properties"]["preparation_resources"]["properties"]["effective_cpu_count"]["minimum"],32)
        self.assertEqual(C.compiled_inventory()["crates/cec-wallet/examples/llwr_runtime_bulk_plan-v2.schema.json"],C.digest(ROOT/"crates/cec-wallet/examples/llwr_runtime_bulk_plan-v2.schema.json"))

    def test_opt_in_population_funding_and_distinct_controls_are_derived(self):
        value = prospective()
        with patch.object(C.rp,"load_policy",side_effect=AssertionError("NO_CONFIG_REREAD")):
            shape = C.shape(value)
        self.assertEqual([cell["cell"] for cell in C.cells(value)], ["READINESS","M1","M1","M1","M2","M5","M3",C.CAPACITY_CELL,"M4"])
        network = shape["network_plan"]
        self.assertEqual(len(network["wallets"]),1216)
        self.assertEqual(sum(len(row["allocations_atomic"]) for row in network["wallets"]),1189)
        self.assertEqual(sum(int(amount) for row in network["wallets"] for amount in row["allocations_atomic"]),120089)
        self.assertEqual((shape["measured"],shape["warmups"],shape["readiness_payments"],shape["release_control_actions"],shape["expected_full_effects"]),(1122,6,10,65,1203))
        controls, main = C.cells(value)[-2:]
        control_wallets = {row[key] for row in controls["actions"] for key in ("sender","recipient")}
        main_wallets = {row[key] for row in main["actions"] for key in ("sender","recipient")}
        self.assertFalse(control_wallets & main_wallets)
        self.assertEqual(len(controls["actions"]),65)
        self.assertEqual((main["arrival_interval_ms"],main["offered_interval_ms"]),(250,250000))
        self.assertEqual(shape["deadlines"]["whole_seconds"],31636)
        self.assertEqual(shape["release_resource_scope"]["combined_planned_cpu_opportunities"],100)
        legacy=C.shape(C.HEALTHY_PROFILE)
        self.assertEqual((legacy["expected_full_effects"],legacy["funded_atomic"],legacy["deadlines"]["whole_seconds"]),(1138,113524,28800))
        self.assertNotIn(C.CAPACITY_CELL,[cell["cell"] for cell in C.cells(C.HEALTHY_PROFILE)])

    def test_release_profile_rejects_lower_cpu_and_policy_mutation(self):
        with self.assertRaisesRegex(C.Refused,"M4_RELEASE_CPU_BUDGET"):
            C.shape(prospective(27))
        self.assertEqual(C.shape(prospective(28))["release_control_actions"],65)
        for field in C.release_profile():
            value=prospective();value["m4_release_profile"][field]=None
            with self.subTest(field=field), self.assertRaises(C.Refused): C.shape(value)
        value=prospective();value["m4_release_profile"]["control_warmups"]=True
        with self.assertRaises(C.Refused): C.shape(value)

    def test_actual_prepared_plans_bind_control_paths_schema_and_source_inventory(self):
        value=prospective()
        with tempfile.TemporaryDirectory(prefix="llwr-public-capacity-plans-") as directory:
            root=Path(directory);run=SimpleNamespace(path=root/"run",manifest={"run_id":"1"*32},manifest_hash="2"*64)
            output=run.path/"evidence/llwr-runtime-healthy";output.mkdir(parents=True,mode=0o700)
            pins=C.prepare_all(value,run,output,lambda _:"public-component-address")
            for cell in C.cells(value)[-2:]:
                path=output/cell["id"]/"plans/concurrent-plan.json"
                plan=C.read(path)
                self.assertEqual(plan["schema"],C.RELEASE_SCHEMA)
                self.assertEqual(plan["issuer_workers"],12)
                self.assertEqual((plan["action_deadline_seconds"],plan["drain_seconds"]),(300,600))
                self.assertEqual(pins[str(path.relative_to(output))],C.digest(path))
                if cell["cell"]=="M4":
                    self.assertEqual(plan["capacity_gate_trace_file"],str(output/C.CAPACITY_CELL/"plans/trace/trace.json"))
                    self.assertEqual((plan["measured_actions"],plan["offered_interval_ms"],plan["preparation_deadline_seconds"]),(1000,250000,14400))
                else:
                    self.assertNotIn("capacity_gate_trace_file",plan)
                    self.assertEqual((plan["measured_actions"],plan["offered_interval_ms"],plan["preparation_deadline_seconds"]),(64,16000,1800))
        schema="crates/cec-wallet/examples/llwr_runtime_bulk_plan-v1.schema.json"
        self.assertEqual(C.compiled_inventory()[schema],C.digest(ROOT/schema))
        general=C.read(ROOT/"crates/cec-wallet/examples/concurrent_driver/plan-v5.schema.json")
        self.assertEqual(general["properties"]["issuer_workers"]["maximum"],8)

    def test_actual_actor_accepts_release_plans_and_refuses_wrong_width_and_gate_path(self):
        actor = os.environ.get("CEC_LLWR_PLAN_VALIDATION_ACTOR")
        if not actor:
            self.skipTest("Actual actor not supplied; release schema qualification NOT_RUN")
        before = C.digest(actor)
        self._actual_actor_release_profile(actor,12)
        self._actual_actor_release_profile(actor,14)
        self._actual_actor_release_profile(actor,13,3)
        self.assertEqual(C.digest(actor), before)

    def _actual_actor_release_profile(self, actor, workers, version=2):
        value = prospective(30 if version == 3 else 32,12 if version == 3 else workers)
        if version == 3:
            value["m4_release_profile"] = C.release_profile(13,3)
        with tempfile.TemporaryDirectory(prefix="llwr-public-release-actor-") as directory:
            root = Path(directory)
            root.chmod(0o700)
            run = SimpleNamespace(path=root/"run", manifest={"run_id":"1"*32}, manifest_hash="2"*64)
            output = run.path/"evidence/llwr-runtime-healthy"
            output.mkdir(parents=True, mode=0o700)
            C.prepare_all(value, run, output, lambda _: "public-component-address")
            for cell in C.cells(value)[-2:]:
                plans = output/cell["id"]/"plans"
                reference = plans/"reference-plan.json"
                concurrent = plans/"concurrent-plan.json"
                self.assertEqual(C.read(reference)["initializer_proof_threads"], value["initializer_proof_threads"])
                argv = [actor, "--validate-plan", "--cell", cell["cell"], "--plan", str(reference),
                        "--socket-root", str(root/"socket"), "--concurrent-plan", str(concurrent)]
                result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertIn(f"LLWR_RUNTIME_PLAN_INITIALIZER_THREADS={value["initializer_proof_threads"]}".encode(), result.stdout)
                self.assertIn(b"LLWR_RUNTIME_HEALTHY_PLAN_VALIDATED_NO_EXECUTION", result.stdout)
                mutations = [dict(issuer_workers=14 if version==3 else 13),
                    dict(release_profile=C.RELEASE_PROFILE if workers==14 else C.RELEASE_PROFILE14),
                    dict(schema=C.RELEASE_SCHEMA if workers==14 else C.RELEASE_SCHEMA14)]
                low_cpu=C.read(concurrent)
                resources=low_cpu["preparation_resources"]
                budget=29 if version==3 else 31 if workers==14 else 27
                resources.update(effective_cpu_count=budget,cpu_budget=budget,
                    preparation_workers=(budget-2)//3,shared_proof_threads=(budget-2)//3,
                    representative_subset=max(8,2*((budget-2)//3)))
                low_cpu["preparation_workers"]=(budget-2)//3
                mutations.append(low_cpu)
                if cell["cell"] == "M4":
                    mutations.append(dict(capacity_gate_trace_file=None))
                for index, mutation in enumerate(mutations):
                    changed = C.read(concurrent)
                    changed.update(mutation)
                    wrong = plans/f"wrong-release-{index}.json"
                    C.atomic(wrong, changed)
                    refused = subprocess.run(argv[:-1]+[str(wrong)], stdin=subprocess.DEVNULL,
                                             capture_output=True, timeout=30)
                    self.assertNotEqual(refused.returncode, 0)
            self.assertFalse((root/"socket").exists())

    def test_real_trace_validator_and_capacity_contract_refuse_incomplete_or_slow_data(self):
        cell=C.cells(prospective())[-2];trace=control_trace(cell)
        self.assertEqual(len(C.validate_trace(cell,trace,"1"*64,"2"*64,"3"*64,"4"*64)),65)
        gate=C.capacity_gate(trace)
        self.assertEqual((gate["status"],gate["issuer_cycle_count"],gate["mean_issuer_cycle_ns"]),("PASS",64,1_000_000_000))
        mutations=[lambda t:t["release_capacity_observation"].update(held_count=63),
            lambda t:t["release_capacity_observation"].update(held_at_ns=10_000_000_001),
            lambda t:t["observations"][1]["offsets_ns"].update(bounded_worker_admitted=10_250_000_001),
            lambda t:t["observations"][64]["offsets_ns"].update(bounded_worker_admitted=26_000_000_000),
            lambda t:t["observations"][0].update(authenticated_final=False),
            lambda t:t["observations"][1].update(observed_in_late_census=True),
            lambda t:t["observations"].pop(),
            lambda t:[row["offsets_ns"].update(issuer_cycle_complete=row["started_ns"]+2_500_000_001) for row in t["observations"][1:]]]
        for mutate in mutations:
            changed=copy.deepcopy(trace);mutate(changed)
            self.assertEqual(C.capacity_gate(changed)["status"],"FAIL")
        trace["binding"]["release_profile"]=None
        with self.assertRaisesRegex(C.Refused,"ACTUAL_M4_RELEASE_PROFILE"):
            C.validate_trace(cell,trace,"1"*64,"2"*64,"3"*64,"4"*64)

    def test_census_keeps_all_65_controls_separate_and_checks_actual_genesis(self):
        value=prospective();value.update(C.shape(value))
        observed=[(cell,C.blank_rows(cell)) for cell in C.cells(value)]
        control=observed[-2][1];control[0]=control_trace()["observations"][0]
        verified=dict(status="PASS",validators=9,verified=dict(issued_atomic="120089",burned_atomic="1",spent_count=1192,tree_size=1192))
        generated=dict(tree_size=1190,issued_atomic="120089",capacity=dict(genesis_allocation_count=1189))
        census,rows=C.monetary_census(value,observed,verified,{"0"*63+"1":1},generated)
        self.assertEqual(census["planned_partitions"],dict(measured=1122,warmup=6,readiness=10,release_control=65))
        self.assertEqual(census["partitions"]["release_control"],1)
        self.assertEqual(census["partitions"]["measured"],0)
        self.assertEqual((len(rows),census["expected_full_effects"],census["genesis_slot_count"]),(1203,1203,1190))
        generated["tree_size"]=1188
        with self.assertRaisesRegex(C.Refused,"RELEASE_CONTROL_ACTUAL_GENESIS_SLOTS"):
            C.monetary_census(value,observed,verified,{"0"*63+"1":1},generated)

    def test_genesis_population_accepts_odd_even_padding_and_refuses_mutations(self):
        for notes, slots in ((1,2),(2,2),(3,4),(4,4),(1188,1188),(1189,1190)):
            network = dict(wallets=[dict(allocations_atomic=["101"] * notes)])
            generated = dict(tree_size=slots,capacity=dict(genesis_allocation_count=notes))
            C.validate_release_genesis_population(network,generated)
            for changed_count in (None,True,str(notes),notes-1,notes+1):
                changed = copy.deepcopy(generated)
                changed["capacity"]["genesis_allocation_count"] = changed_count
                with self.assertRaisesRegex(C.Refused,"RELEASE_CONTROL_ACTUAL_GENESIS_NOTES"):
                    C.validate_release_genesis_population(network,changed)
            for changed_slots in (None,True,str(slots),slots-1,slots+1,slots+2):
                changed = copy.deepcopy(generated);changed["tree_size"] = changed_slots
                with self.assertRaisesRegex(C.Refused,"RELEASE_CONTROL_ACTUAL_GENESIS_SLOTS"):
                    C.validate_release_genesis_population(network,changed)
            changed = copy.deepcopy(generated);changed.pop("capacity")
            with self.assertRaisesRegex(C.Refused,"RELEASE_CONTROL_ACTUAL_GENESIS_NOTES"):
                C.validate_release_genesis_population(network,changed)

    @unittest.skipUnless(os.environ.get("CEC_LLWR_GENESIS_POPULATION_FIXTURES"),
        "Explicit retained generated-public fixture pins required; no generation")
    def test_actual_public_genesis_odd_even_population_applicability(self):
        # Existing genuine generated-public summaries only: no replay, wallet
        # access, fresh keys, signing, or acceptance promotion. Exact pins keep
        # historical fixture provenance separate from this arithmetic check.
        fixtures = json.loads(Path(os.environ["CEC_LLWR_GENESIS_POPULATION_FIXTURES"]).read_bytes())
        self.assertEqual({row["allocation_count"] % 2 for row in fixtures}, {0,1})
        for row in fixtures:
            path = Path(row["path"]);self.assertLessEqual(path.stat().st_size,1024*1024)
            before = path.read_bytes();self.assertEqual(hashlib.sha256(before).hexdigest(),row["sha256"])
            generated = json.loads(before)
            self.assertEqual((generated["capacity"]["genesis_allocation_count"],generated["tree_size"]),
                (row["allocation_count"],row["commitment_slots"]))
            network = dict(wallets=[dict(allocations_atomic=["101"] * row["allocation_count"])])
            C.validate_release_genesis_population(network,generated)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),row["sha256"])

    def test_actual_offline_finalizer_recomputes_65_control_partition(self):
        # Exercise the maintained offline finalizer's census entry point and
        # ordinary block decoding. Signed authentication and native throughput
        # are explicitly outside this synthetic accounting fixture.
        spec=importlib.util.spec_from_file_location("llwr_capacity_finalizer",ROOT/"scripts/cec-llwr-native-finalizer.py")
        finalizer=importlib.util.module_from_spec(spec);spec.loader.exec_module(finalizer)
        value=prospective();value.update(C.shape(value))
        with tempfile.TemporaryDirectory(prefix="llwr-public-offline-control-census-") as directory:
            root=Path(directory);run=SimpleNamespace(path=root)
            output=root/"evidence/controller";output.mkdir(parents=True,mode=0o700)
            observed=[(cell,control_trace(cell)["observations"] if cell["cell"]==C.CAPACITY_CELL else C.blank_rows(cell)) for cell in C.cells(value)]
            control=observed[-2][1];ids={row["tx_id_hex"]:1 for row in control}
            verified=dict(status="PASS",validators=9,height=1,evidence="evidence/signed",verified=dict(
                issued_atomic="120089",burned_atomic="65",spent_count=1320,tree_size=1320))
            generated=dict(tree_size=1190,issued_atomic="120089",capacity=dict(genesis_allocation_count=1189))
            monetary,_=C.monetary_census(value,observed,verified,ids,generated)
            for cell,rows in observed:
                path=output/cell["id"];path.mkdir(mode=0o700)
                C.atomic(path/"private-observations.json",rows)
            C.atomic(root/"generated-public.json",generated)
            signed=root/verified["evidence"]/"v000";signed.mkdir(parents=True,mode=0o700)
            C.atomic(signed/"block-1.json",dict(block=dict(data=dict(txs=[base64.b64encode(tx.encode()).decode() for tx in ids]))))
            for name,field in (("signed-input-closure.json","signed_input_closure_sha256"),
                               ("census-inputs-sha256.json","census_inputs_sha256")):
                C.atomic(output/name,dict(status="PASS",before_after_equal=True,input_files_sha256={}))
                monetary[field]=C.digest(output/name)
            native=dict(value,status="FAIL",cleanup="STOPPED_REAPED",cells=[],monetary_census=monetary)
            native.pop("m3_phase_selection",None)
            C.atomic(output/"aggregate.json",C.export_result(native))
            supervisor=SimpleNamespace(read_json=lambda path,**_: (C.read(path),C.digest(path)),
                observe=lambda path,*_args,**_kwargs:(C.digest(path),))
            with patch.object(C.k,"native_entry_id",side_effect=lambda raw:raw.decode()):
                result=finalizer.census(dict(recipe="healthy_b1",controller_output_directory=str(output)),
                    supervisor,C,value,native,run,verified)
            self.assertEqual(result["unique_effects"],65)
            self.assertEqual(result["partitions"],dict(measured=0,warmup=0,readiness=0,release_control=65))
            self.assertEqual(result["planned_partitions"],dict(measured=1122,warmup=6,readiness=10,release_control=65))

    def controller_fixture(self, passes, observing=False, infrastructure=False, missing_held=False):
        """Exercise actual gate ordering, trace validation and publication.

        Workload calls produce synthetic DATA only; this verifies control flow,
        and stops before any actual main preparation or native acceptance.
        """
        with tempfile.TemporaryDirectory(prefix="llwr-public-capacity-controller-") as directory:
            root=Path(directory);run_path=root/"run";run_path.mkdir()
            output=run_path/"evidence/llwr-runtime-healthy";output.mkdir(parents=True,mode=0o700)
            value=prospective(30) if observing else prospective()
            if observing: value.update(m4_release_profile=C.release_profile(13,3),timing_policy=C.TIMING_POLICY)
            value.update(C.shape(value),output_directory=str(output),attempt_id="PUBLIC-COMPONENT",socket_root=str(root/"ipc"))
            Path(value["socket_root"]).mkdir()
            run=MagicMock(path=run_path,manifest={"run_id":"1"*32},manifest_hash="3"*64)
            run.status.return_value=dict(ready=True,nodes=[dict(health=dict(height=1))])
            C.prepare_all(value,run,output,lambda _:"public-component-address")
            plan=root/"plan.json";plan.write_text('{"public_fixture_only":true}')
            binary=b"public-component-executable-data"
            adapter=hashlib.sha256(binary).hexdigest()
            store=MagicMock();store.materialize.side_effect=lambda _hash,path,_bytes:path.write_bytes(binary)
            auxiliary=dict(roles={C.ROLE:dict(sha256=adapter,bytes=len(binary))})
            sampler=MagicMock();sampler.thread.ident=None
            supervisor=MagicMock();supervisor.cleanup.return_value=dict(errors=[],remaining_owned=0,census_complete=True)
            called=[]
            def driver(_supervisor,argv,*_args,**_kwargs):
                name=argv[argv.index("--cell")+1];called.append(name)
                if name=="M4": raise RuntimeError("COMPONENT_STOP_BEFORE_MAIN_PREPARATION")
                cell=next(cell for cell in C.cells(value) if cell["cell"]==name)
                reference=Path(argv[argv.index("--plan")+1]);concurrent=reference.parent/"concurrent-plan.json"
                trace=control_trace(cell,C.digest(reference),C.digest(concurrent) if concurrent.exists() else None,run.manifest_hash,adapter)
                if name==C.CAPACITY_CELL and not passes:
                    trace["observations"][1]["offsets_ns"]["bounded_worker_admitted"]=10_250_000_001
                    trace["release_capacity_gate"]=C.capacity_gate(trace)
                if observing:
                    end=int(argv[argv.index("--execution-deadline-monotonic-ns")+1])
                    seconds=C.release_action_seconds(cell)
                    trace["binding"].update(timing_policy=C.TIMING_POLICY,action_seconds=seconds,
                        max_polls_per_action_per_role=None,late_census_polls_per_original_per_role_max=None,
                        target_max_polls_per_action_per_role=seconds,target_late_census_polls_per_original_per_role_max=600,
                        operational_poll_attempt_ceiling_per_loop=10000,
                        operational_poll_bound_scope="per_loop;actual_per_role_counts_in_rows.query_counts;errors_count;no_rearm",
                        execution_deadline_ns=10**13,execution_deadline_monotonic_ns=end)
                    for row in trace["observations"]: row.update(first_genuine_error_code=None,observed_error_codes=[])
                    trace.update(genuine_failure_seen=False,target_status=trace["status"],completion_status="COMPLETE",execution_status="COMPLETE",
                        execution_safety_end_ns=10**13,finished_ns=100*10**9)
                    if name==C.CAPACITY_CELL:
                        # Explicitly retain a diagnostic forecast miss while
                        # all original owned completions remain genuine DATA.
                        trace["observations"][1]["offsets_ns"]["issuer_cycle_complete"]+=600*10**9
                        trace["release_capacity_gate"]=C.capacity_gate(trace)
                        trace.update(status="FAIL",target_status="FAIL")
                        if missing_held:
                            trace["release_capacity_observation"]["held_count"]=63
                            trace["release_capacity_gate"]=C.capacity_gate(trace)
                        if infrastructure:
                            trace["genuine_failure_seen"]=True
                            trace["observations"][1].update(first_genuine_error_code="RUNTIME_REFUSED",observed_error_codes=["RUNTIME_REFUSED"])
                            trace.update(completion_status="INCOMPLETE",execution_status="FAILED",run_error="RUNTIME_REFUSED")
                            trace["observations"][1].update(status="UNKNOWN",error_code="RUNTIME_REFUSED",authenticated_final=None)
                            trace["measured_timely_spendable"]=63
                            trace["release_capacity_gate"]=C.capacity_gate(trace)
                target=reference.parent/"trace";target.mkdir(mode=0o700)
                C.atomic(target/"trace.json",trace);(target/"events.jsonl").write_bytes(b"")
                return 0
            with ExitStack() as stack:
                for name,replacement in (("ScopedSamples",lambda _:sampler),("isolated_command",driver),
                    ("stop_owned",lambda *_:[]),
                    ("load",lambda *_:SimpleNamespace(check_timers=lambda *_:{})),
                    ("select_m3_profile",lambda _value,cell,_trace,path,_plans:(cell,path,None))):
                    stack.enter_context(patch.object(C,name,side_effect=replacement))
                stack.enter_context(patch.object(C,"LiveVerification",side_effect=RuntimeError("COMPONENT_NO_NATIVE_CENSUS")))
                stack.enter_context(patch.object(C.signal,"signal"));stack.enter_context(patch.object(C.signal,"setitimer"))
                result=C.profile_controller(value,run,store,auxiliary,SimpleNamespace(plan=plan),supervisor)
            self.assertEqual(result["status"],"FAIL")
            retained=C.read(output/"result.json")
            self.assertEqual(retained["m4_capacity_gate"]["status"],"FAIL" if observing else "PASS" if passes else "FAIL")
            self.assertEqual("M4" in called,not (infrastructure or missing_held) if observing else passes)
            if infrastructure or missing_held or not observing and not passes:
                self.assertEqual(retained["failure_code"],"M4_PREPARED_RELEASE_CAPACITY_REFUSED")
                main=next(row for row in retained["cells"] if row["id"]=="M4")
                self.assertEqual(main["status"],"NOT_RUN")
                rows=C.read(output/"M4/private-observations.json")
                self.assertEqual(len(rows),1001)
                self.assertTrue(all(row["status"]=="NOT_RUN" and row.get("tx_id_hex") is None for row in rows))
                self.assertFalse((output/"M4/plans/trace").exists())
            self.assertTrue((output/"m4-capacity-gate.json").is_file())
            self.assertEqual(C.read(output/"aggregate.json")["status"],"FAIL")

    def test_observational_controller_diagnostic_gate_miss_continues_main(self):
        self.controller_fixture(False,observing=True)

    def test_observational_controller_missing_held_corpus_does_not_continue(self):
        self.controller_fixture(False,observing=True,missing_held=True)

    def test_observational_controller_infrastructure_failure_does_not_continue(self):
        self.controller_fixture(False,observing=True,infrastructure=True)

    def test_actual_controller_gate_failure_never_starts_main_driver(self):
        self.controller_fixture(False)

    def test_actual_controller_passed_gate_allows_main_driver_only_after_controls(self):
        self.controller_fixture(True)


class AgeJournalContracts(unittest.TestCase):
    def _age_journal_fixture(self, directory):
        directory.chmod(0o700)
        age=dict(status='PASS_NATIVE_ANCESTRY_AGE_ONLY',anchor_population=1000,authenticated_height=518,
                 all_held_barrier_ns=11,age_phase_started_ns=12,age_receipt_returned_ns=15,
                 anchors=[dict(index=i,public_evidence='x'*4096) for i in range(1,1001)])
        trace=dict(release_capacity_observation=dict(public_age=age))
        sidecar=directory/'m4-public-age-driver-receipt.json';C.atomic(sidecar,age)
        detail=dict(schema='cec-llwr-m4-age-journal-reference-v1',
                    full_driver_receipt=dict(path=str(sidecar),sha256=C.digest(sidecar)),
                    full_driver_receipt_bytes=sidecar.stat().st_size,full_receipt_preserved_in_trace=True)
        for key in ('status','anchor_population','authenticated_height','all_held_barrier_ns','age_phase_started_ns',
                    'preparation_clock_epoch','new_driver_age_call_started_ns','new_driver_live_held_barrier_ns',
                    'new_driver_original_recheck_completed_ns','new_driver_held_count','new_driver_previously_released_count',
                    'final_tip_observation_driver_bounds_ns','age_receipt_returned_ns'):
            if key in age:detail[key]=age[key]
        event=dict(schema='cec-llwr-runtime-event-v1',stage='m4_public_age_verified',detail=detail)
        events=directory/'events.jsonl'
        def publish(rows=None):
            events.write_text(''.join(json.dumps(row)+'\n' for row in ([event] if rows is None else rows)))
            events.chmod(0o600)
        publish()
        return trace,event,events,sidecar,publish


    def test_compact_age_journal_authenticates_full1000_receipt(self):
        with tempfile.TemporaryDirectory(prefix='current-age-journal-') as directory:
            trace,event,events,sidecar,publish=self._age_journal_fixture(Path(directory))
            self.assertGreater(sidecar.stat().st_size,256*1024)
            self.assertLess(events.stat().st_size,256*1024)
            got=C.event_population(events,trace=trace)
            self.assertTrue(all(count==0 for count in got.values()))
            self.assertEqual(C.read(sidecar,64*1024**2),trace['release_capacity_observation']['public_age'])
            # Other event counters retain their existing semantics.
            publish([event,dict(schema='cec-llwr-runtime-event-v1',stage='actual_dispatch_observed')])
            self.assertEqual(C.event_population(events,trace=trace)['actual_dispatch_observed'],1)


    def test_compact_age_journal_rejects_receipt_and_trace_changes(self):
        for change in ('altered','missing','wrong_path','symlink','public_mode','size','oversize','trace','trace_type','compact','compact_type','duplicate_json','duplicate','missing_frame'):
            with self.subTest(change=change),tempfile.TemporaryDirectory(prefix='current-age-negative-') as directory:
                trace,event,events,sidecar,publish=self._age_journal_fixture(Path(directory))
                if change=='altered':
                    raw=sidecar.read_bytes();sidecar.write_bytes(raw.replace(b'xxxx',b'yyyy',1))
                elif change=='missing':sidecar.unlink()
                elif change=='wrong_path':event['detail']['full_driver_receipt']['path']=str(Path(directory)/'elsewhere.json')
                elif change=='symlink':
                    moved=sidecar.with_name('different-receipt.json');sidecar.rename(moved);sidecar.symlink_to(moved)
                elif change=='public_mode':sidecar.chmod(0o644)
                elif change=='size':event['detail']['full_driver_receipt_bytes']+=1
                elif change=='oversize':event['detail']['full_driver_receipt_bytes']=64*1024**2+1
                elif change=='trace':trace['release_capacity_observation']['public_age']['authenticated_height']+=1
                elif change=='trace_type':trace['release_capacity_observation']['public_age']['authenticated_height']=518.0
                elif change=='compact':event['detail']['age_phase_started_ns']=13
                elif change=='compact_type':event['detail']['age_phase_started_ns']=12.0
                elif change=='duplicate_json':
                    raw=sidecar.read_bytes();raw=raw.replace(b'{',b'{"duplicate":1,"duplicate":2,',1);sidecar.write_bytes(raw)
                    event['detail']['full_driver_receipt_bytes']=len(raw);event['detail']['full_driver_receipt']['sha256']=C.digest(sidecar)
                if change=='duplicate':publish([event,event])
                elif change=='missing_frame':publish([])
                else:publish()
                with self.assertRaises(C.Refused):C.event_population(events,trace=trace)



if __name__ == "__main__": unittest.main()
