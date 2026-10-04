#!/usr/bin/env python3
"""Synthetic sealed-campaign regressions; no native experiment is executed."""
import contextlib
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
def module(name,path):
    loader = importlib.machinery.SourceFileLoader(name,str(path)); spec = importlib.util.spec_from_loader(name,loader)
    value = importlib.util.module_from_spec(spec); loader.exec_module(value); return value
c = module("nsr_campaign_test",ROOT/"scripts/cec-nsr-campaign.py")
nsr = module("nsr_campaign_runner_test",ROOT/"scripts/cec-nsr.py")
accounting_tests = module("nsr_campaign_accounting_fixture",ROOT/"crates/cec-lab/tests/nsr_accounting.py")
pressure_templates = {}
BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def plans(first="cec"):
    rows = []
    for row in c.matrix(first):
        cell = row["cell"]; count = dict(F1=100,F2=1000,F3=1000,F4=1000,F5=1000,F6=32)[cell]
        interval = 300 if cell in ("F3","F4") else 120 if cell == "F5" else 1
        value = dict(schema="cec-nsr-run-plan-v1",stage="formal",logical_id=f'{cell}-{row["mode"]}-{row["repetition"]}',
            mode=row["mode"],population=nsr.CELLS[cell][0],count=count,arrival_interval_ms=interval,
            offered_interval_ms=count*interval,drain_seconds=240,action_deadline_seconds=180,
            preparation_deadline_seconds=900,initialization_deadline_seconds=18000,issuer_workers=2,
            preparation_workers=2,cell=cell,repetition=row["repetition"],faults=[])
        if cell == "F5": value["post_query_deadline_seconds"] = 240
        nsr.validate_plan(value); rows.append(value)
    return rows


class Fixture:
    def __init__(self,root):
        self.root = root; self.calls = []; self.rows = plans()
        scripts = root/"scripts"; scripts.mkdir()
        for name in ("cec-nsr.py","cec-nsr-campaign.py","cec-nsr-accounting.py","cec_artifacts.py","cec-nsr-pressure-policy-v4.json"):
            (scripts/name).write_bytes((ROOT/"scripts"/name).read_bytes())
        self.local = root/".local/nsr-v1"; self.local.mkdir(parents=True,mode=0o700)
        self.write(self.local/"attempts.json",dict(schema="cec-nsr-attempt-ledger-v1",maximum_initializer_attempts=64,
            historical_ledgers_reset=False,allocation=dict(formal=24,repair=12),attempts=[]))
        discovery = self.local/"synthetic-discovery.json"; self.write(discovery,{"synthetic":True})
        guard = self.local/"synthetic-guard.json"; self.write(guard,{"synthetic":True})
        self.source = {name:c.digest(root/name) for name in ("scripts/cec-nsr.py","scripts/cec-nsr-campaign.py",
            "scripts/cec-nsr-accounting.py","scripts/cec_artifacts.py","scripts/cec-nsr-pressure-policy-v4.json")}
        self.roles = dict(native={role:"a"*64 for role in ("engine","helper","engine_guard","generator","node","wallet","driver","scenario","artifact_helper")},
            auxiliary={role:"b"*64 for role in nsr.AUXILIARY_ROLES})
        self.roles["auxiliary"]["nsr_accounting"] = self.source["scripts/cec-nsr-accounting.py"]
        self.accounting_image = self.local/self.roles["auxiliary"]["nsr_accounting"]
        self.accounting_image.write_bytes((scripts/"cec-nsr-accounting.py").read_bytes()); self.accounting_image.chmod(0o444)
        self.profile = dict(schema="cec-lab-profile-identity-v1",profile_name="synthetic",profile_id_hex="d"*64,
            artifact_sha256={},driver_sha256="e"*64)
        self.campaign = dict(schema="cec-nsr-campaign-plan-v1",campaign_id="synthetic-unit-tests",first_mode="cec",revision=None,
            native_artifact_build="a"*64,auxiliary_artifact_build="b"*64,runner_sha256=c.digest(root/"scripts/cec-nsr.py"),
            executor_sha256=c.digest(ROOT/"scripts/cec-nsr-campaign.py"),source=dict(head="c"*40,
                dirty_status_sha256=hashlib.sha256(b"synthetic dirty inventory").hexdigest(),source_manifest=self.source),
            profile_identity=self.profile,artifact_roles=copy.deepcopy(self.roles),configuration=dict(validator_count=9,fixed_fee_atomic="1",
                consensus_limits=copy.deepcopy(nsr.LIMITS),local_resources=copy.deepcopy(nsr.RESOURCES)),
            timers=copy.deepcopy(c.TIMERS),clock={**c.CLOCKS,"boot_id":BOOT},
            offering=dict(safe_arrival_interval_ms=300,pressure_arrival_interval_ms=120,selection_note="Synthetic unit-test rates; not discovery evidence."),
            definitions=dict(warmup=dict(excluded_from_measured=True,independent_actions=1,chain_actions=0),
                scheduling={f"F{i}":"SERIAL_CLOSED_LOOP_FOUR_CHAINS" if i == 6 else "INDEPENDENT_OPEN_LOOP" for i in range(1,7)},
                counter_selectors=["verification.crypto_verify_started"],byte_accounting={"loopback":"TX and RX remain separate"}),
            discovery_evidence=[dict(path=str(discovery),sha256=c.digest(discovery))],
            engine_guard_candidate=dict(path=str(guard),sha256=c.digest(guard)),runs=[])
        for index,(row,p) in enumerate(zip(c.matrix("cec"),self.rows),1):
            path = self.local/f"plan-{index:02}.json"; self.write(path,p)
            self.campaign["runs"].append({**row,"plan_path":str(path),"plan_sha256":c.digest(path),"run_dir":str(self.local/f"run-{index:02}")})
        self.campaign_path = self.local/"campaign-plan.json"; self.seal()
        self.fake_nsr = types.SimpleNamespace(read=nsr.read,write=nsr.write,private_directory=nsr.private_directory,
            validate_plan=nsr.validate_plan,LIMITS=nsr.LIMITS,RESOURCES=nsr.RESOURCES,integer=nsr.integer,
            preflight=self.runner_preflight,module=self.frozen_module,sha=nsr.sha,encoded=nsr.encoded,
            pressure_clock_bridge=nsr.pressure_clock_bridge,metric_samples=nsr.metric_samples,HEX=nsr.HEX,
            discovery_attempt_lineage=nsr.discovery_attempt_lineage,Refused=nsr.Refused)
        self.fake_lab = types.SimpleNamespace(reference_profile_identity=lambda *args:(self.profile,{},b"{}"))
        self.selected_bundles = []; self.loaded_modules = []
        fixture = self
        class Store:
            def __init__(self,path,create=True):
                self.root = path
                if create: raise AssertionError("campaign may not create the artifact store")
            def select(self,selection):
                fixture.selected_bundles.append(selection)
                if selection != "b"*64: raise c.Refused("SYNTHETIC_EXACT_BUNDLE_UNAVAILABLE")
                return selection,fixture.build("auxiliary")
            def object(self,digest): return fixture.local/digest
            def verify(self,digest,size):
                path = self.object(digest)
                if c.digest(path) != digest or path.stat().st_size != size or path.stat().st_mode & 0o222:
                    raise c.Refused("SYNTHETIC_IMMUTABLE_OBJECT_CORRUPT")
                return path
        self.artifacts = types.SimpleNamespace(Store=Store,resolve_store_root=lambda:self.local/"synthetic-store")

    def frozen_module(self,path,name):
        self.loaded_modules.append(Path(path))
        if Path(path) == self.root/"scripts/cec_artifacts.py": return self.artifacts
        if Path(path) != self.accounting_image: raise AssertionError("no current-script accounting fallback")
        return nsr.module(path,name)

    def build(self,family):
        return dict(roles={key:dict(sha256=value,bytes=self.accounting_image.stat().st_size if key == "nsr_accounting" else 1)
            for key,value in self.roles[family].items()},provenance=dict(source_manifest=self.source))

    def write(self,path,value):
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(value,sort_keys=True)); path.chmod(0o600)

    def seal(self):
        self.write(self.campaign_path,self.campaign)
        self.args = types.SimpleNamespace(repository=str(self.root),campaign_plan=str(self.campaign_path),
            campaign_plan_sha256=c.digest(self.campaign_path),index=1,all=False)

    def runner_preflight(self,args):
        self.calls.append(args)
        nsr.validate_plan(nsr.read(args.plan))
        if Path(args.run_dir).exists(): raise nsr.Refused("FRESH_RUN_REQUIRED")
        store = types.SimpleNamespace(object=lambda digest:self.local/digest)
        return self.root,store,self.build("native"),self.build("auxiliary"),self.fake_lab,nsr.read(args.plan),Path(args.run_dir),{}

    @contextlib.contextmanager
    def mocks(self):
        with patch.object(c,"load_module",return_value=self.fake_nsr),patch.object(c,"source_snapshot",
                return_value=(self.campaign["source"]["head"],self.campaign["source"]["dirty_status_sha256"])):
            yield

    def context(self):
        with self.mocks(): return c.preflight(self.args)

    def result(self,index,completed=None,status="PASS"):
        row,p = self.campaign["runs"][index-1],self.rows[index-1]
        count = p["count"]; completed = count if completed is None else completed
        terminal = {key:0 for key in c.PARTITIONS}; terminal.update(COMPLETED=completed,TIMED_OUT=count-completed)
        result = dict(schema="cec-nsr-native-result-v1",status=status,stage="formal",mode=row["mode"],logical_id=p["logical_id"],
            population=p["population"],planned=count,plan_sha256=row["plan_sha256"],artifact_build=self.campaign["native_artifact_build"],
            auxiliary_build=self.campaign["auxiliary_artifact_build"],source_head=self.campaign["source"]["head"],
            campaign_plan_sha256=self.args.campaign_plan_sha256,cleanup="STOPPED",owned_survivors=0,privacy_status="PASS",
            private_history_unchanged="PASS",verified_replay="PASS",counter_status="PASS",endpoints_complete=True,
            value_checks=dict(status="PASS"),completed_unique=completed,terminal_populations=terminal,attempt_id=f"NSR-{index:02}",
            formal_cell=row["cell"],pressure_discovery=False,
            timers=[dict(timeout_commit="15000ms",empty_interval="15000ms",mempool_recheck=True,native_block_bytes=33554432) for _ in range(9)])
        if row["cell"] == "F5":
            key = (row["mode"],count,completed)
            if key not in pressure_templates:
                population,evidence,samples,arguments = accounting_tests.pressure_fixture(
                    ("PASS",)*completed+("TIMED_OUT",)*(count-completed),mode=row["mode"])
                pressure_templates[key] = accounting_tests.nsr.pressure_accounting(population,evidence,samples,**arguments)
            result["pressure_accounting"] = copy.deepcopy(pressure_templates[key])
        return result

    def native_result(self,index,**kwargs):
        path = Path(self.campaign["runs"][index-1]["run_dir"])/"evidence/nsr/result.json"
        ledger_path = self.local/"attempts.json"; ledger = json.loads(ledger_path.read_text())
        result = self.result(index,**kwargs); result["attempt_id"] = f'NSR-{len(ledger["attempts"])+1:02}'
        self.write(path,result)
        row,p = self.campaign["runs"][index-1],self.rows[index-1]
        ledger["attempts"].append(dict(attempt_id=result["attempt_id"],status=result["status"],logical_id=p["logical_id"],
            stage="formal",cell=row["cell"],mode=row["mode"],repetition=row["repetition"],run_directory=row["run_dir"],
            plan_sha256=row["plan_sha256"],campaign_plan_sha256=self.args.campaign_plan_sha256,
            artifact_build=self.campaign["native_artifact_build"],auxiliary_build=self.campaign["auxiliary_artifact_build"],
            source_head=self.campaign["source"]["head"],result_sha256=c.digest(path),boot_id=BOOT,started_ns=1,finished_ns=2,
            allocation_bucket="repair" if p.get("replacement_for") else "formal"))
        self.write(ledger_path,ledger); return path


def v3_material(plan, plan_sha256, manifest_sha256, style="pressure", completed=None):
    """Synthetic full generator/queue census; no crypto/native verification."""
    ac = accounting_tests.nsr; second = 10**9; count = plan["count"]
    completed = count if completed is None else completed
    trace = accounting_tests.concurrent([accounting_tests.action(index+1,"PASS" if index < completed else "TIMED_OUT")
        for index in range(count)])
    trace.update(kind="real_wallet" if plan["population"] == "E2E" else "consensus_only",mode=plan["mode"],
        run_manifest_sha256=manifest_sha256,arrival_window_end_ns=10+120*second,global_drain_deadline_ns=10+360*second,
        clock_bridge=dict(clock_name="CLOCK_MONOTONIC",boot_id=BOOT,time_namespace_inode=os.stat("/proc/self/ns/time").st_ino,
            monotonic_before_ns=1000*second-10,monotonic_after_ns=1000*second-10,rust_relative_marker_ns=0,bracket_width_ns=0))
    trace["bounds"].update(spacing_ns=plan["arrival_interval_ms"]*10**6,per_action_limit_ns=plan["action_deadline_seconds"]*second,
        drain_limit_ns=240*second,issuer_workers=plan["issuer_workers"],preparation_workers=plan["preparation_workers"],
        preparation_deadline_seconds=plan["preparation_deadline_seconds"],calibration_only=False)
    for index,row in enumerate(trace["actions"]):
        start = 10+index*plan["arrival_interval_ms"]*10**6
        row.update(scheduled_ns=start,offered_ns=start,dequeued_ns=start+10,deadline_ns=min(start+plan["action_deadline_seconds"]*second,trace["global_drain_deadline_ns"]),
            finished_ns=start+70 if index < completed else trace["global_drain_deadline_ns"]+1)
        row["http"]["0"].update(started_ns=start+20,finished_ns=start+25)
        if index < completed:
            row["marks"].update(admission_reported=start+25,pc_strictly_verified=start+40,final_verified=start+50,
                checkpoint_inclusion_verified=start+60,target_notes_spendable=start+70)
        else: row["marks"] = {key:None for key in row["marks"]}
    if style == "generator-limited":
        row = trace["actions"][-1];row["offered_ns"] += plan["arrival_interval_ms"]*2*10**6
        row["http"]["0"].update(started_ns=row["offered_ns"]+20,finished_ns=row["offered_ns"]+25)
    population = ac.action_population(trace,count)
    _,evidence,template,_ = accounting_tests.pressure_fixture(("PASS",)*count,plan["mode"])
    samples = []
    for offset in [-1,*range(1,120,2),130,350,361]:
        offered = 0 < offset < 120; height = 1+offset//15 if offered else 0 if offset < 0 else 9
        value = (max(0,height-1)*20 if style in ("pressure","unknown","generator-limited") else 0) if offered else 0
        nodes = copy.deepcopy(template[0]["nodes"])
        for node in nodes:
            node["generation"]["boot_id"] = BOOT; node["metrics"] = {}; node["health"]["height"] = height
            node["health"]["backlog"] = value if plan["mode"] == "cec" else 0
            node["health"]["payment_backlog"]["pending_total"] = value if plan["mode"] == "cec" else None
            node["health"]["payment_backlog"]["retained_total"] = 10000 if plan["mode"] == "cec" else None
            node["native_mempool"] = dict(state="AVAILABLE",count=value,height_bracket=dict(before=height,after=height))
        samples.append(dict(complete=True,started_ns=1000*second+offset*second,
            finished_ns=1000*second+offset*second+1,nodes=nodes))
    trace_sha256 = hashlib.sha256(json.dumps(trace,sort_keys=True).encode()).hexdigest()
    evidence.update(original_trace_sha256=trace_sha256,run_manifest_sha256=manifest_sha256,plan_sha256=plan_sha256)
    for detail,row in zip(population["actions"],evidence["observations"]):
        row.update(original_outcome=detail["original_outcome"],effective_cutoff_ns=detail["clocks"]["effective_cutoff_ns"])
        if style == "unknown" and not detail["timely_complete"]:
            for stage in ("checkpoint","spendability"):
                row[stage].update(state="UNKNOWN",reason="QUERY_UNAVAILABLE");row[stage].pop("height",None)
    arguments = dict(original_trace_sha256=trace_sha256,run_manifest_sha256=manifest_sha256,plan_sha256=plan_sha256,
        clock_bridge=nsr.pressure_clock_bridge(trace,trace_sha256))
    pressure = ac.pressure_experiment_accounting(population,evidence,samples,**arguments)
    classification = ac.classify_pressure_experiment(pressure,trace,samples,declaration_sha256=c.PRESSURE_DECLARATION_SHA256) if plan["population"] == "PP" else None
    return dict(generator=trace,population=population,queue=samples,pressure_accounting=pressure,pressure_classification=classification)


def v3_selection(fixture,styles=("pressure","stable")):
    # All six discovery arms share actual formal source/artifacts/resources;
    # only declared population/rate/mode differ.
    refs,rows = [],[]
    for index,(purpose,mode) in enumerate((purpose,mode) for purpose in c.PURPOSES for mode in c.MODES):
        pressure = purpose == "pressure-pp"; interval = 120 if pressure else 300
        plan = dict(schema="cec-nsr-run-plan-v1",stage="discovery",logical_id=f"discovery-{purpose}-{mode}",mode=mode,
            population=c.PURPOSES[purpose],count=120000//interval,arrival_interval_ms=interval,offered_interval_ms=120000,
            drain_seconds=240,action_deadline_seconds=180,preparation_deadline_seconds=900,initialization_deadline_seconds=18000,
            issuer_workers=4,preparation_workers=8,cell=None,repetition=None,faults=[],resource_profile="production")
        if pressure: plan.update(pressure_discovery=True,post_query_deadline_seconds=240)
        nsr.validate_plan(plan)
        root = fixture.local/f"discovery-{index}"; path = root/"plan.json";fixture.write(path,plan)
        material = v3_material(plan,c.digest(path),"c"*64,styles[c.MODES.index(mode)] if pressure else "stable")
        result = fixture.result(17 if mode == "cec" else 18)
        result.update(stage="discovery",logical_id=plan["logical_id"],population=plan["population"],planned=plan["count"],
            completed_unique=plan["count"],terminal_populations=material["population"]["terminal_populations"],plan_sha256=c.digest(path),
            resource_profile="production",pressure_discovery=pressure)
        result.pop("pressure_accounting",None)
        if pressure: result.update(pressure_accounting=material["pressure_accounting"],pressure_classification=material["pressure_classification"])
        payload = dict(plan=plan,result=result,**{key:material[key] for key in ("generator","population","queue")})
        pins = {}
        for key,value in payload.items():
            path = root/(key+".json")
            if key == "queue":
                path.parent.mkdir(parents=True,exist_ok=True);path.write_text("".join(json.dumps(row,sort_keys=True)+"\n" for row in value));path.chmod(0o600)
            else: fixture.write(path,value)
            pins[key] = dict(path=str(path),sha256=c.digest(path))
        refs.append(pins["result"]);rows.append(dict(purpose=purpose,mode=mode,pins=pins))
    # The tracked finite policy is copied into immutable private evidence;
    # the fixture never changes or executes the policy.
    declaration = ROOT/c.PRESSURE_DECLARATION_RELATIVE
    target = fixture.local/"declaration.json";target.write_bytes(declaration.read_bytes());target.chmod(0o600)
    declaration_pin = dict(path=str(target),sha256=c.digest(target))
    source = fixture.campaign["source"]
    decision = dict(schema="cec-nsr-measured-discovery-decision-v4",evidence_authority=None,
        source=dict(head=source["head"],dirty_status_sha256=source["dirty_status_sha256"],source_manifest_sha256=hashlib.sha256(nsr.encoded(source["source_manifest"])).hexdigest()),
        artifact_builds=dict(native=fixture.campaign["native_artifact_build"],auxiliary=fixture.campaign["auxiliary_artifact_build"]),
        selected_intervals={key:fixture.campaign["offering"][key] for key in ("safe_arrival_interval_ms","pressure_arrival_interval_ms")},
        evidence=rows,pressure_policy=dict(declaration=declaration_pin,accounting_sha256=c.digest(fixture.accounting_image),
            selection=dict(classification="PRESSURE" if "pressure" in styles else "STABLE_AT_TESTED_RATE",
                pressure_observed="pressure" in styles, claim="OBSERVED_PRESSURE_AT_TESTED_RATE" if "pressure" in styles
                    else "SUSTAINED_LOWER_BOUND_NO_PRESSURE_OR_UPPER_LIMIT_REACHED")))
    path = fixture.local/"decision.json";fixture.write(path,decision)
    fixture.campaign["discovery_evidence"] = [dict(path=str(path),sha256=c.digest(path)),declaration_pin,*refs];fixture.seal()
    return decision


def v3_result(fixture,index=17,style="pressure",completed=23):
    row,plan = fixture.campaign["runs"][index-1],fixture.rows[index-1]
    root = Path(row["run_dir"]);manifest = root/"manifest.json";fixture.write(manifest,{"synthetic":True})
    material = v3_material(plan,row["plan_sha256"],c.digest(manifest),style,completed)
    path = fixture.native_result(index,completed=completed);result = json.loads(path.read_text())
    result.update(pressure_accounting=material["pressure_accounting"],pressure_classification=material["pressure_classification"])
    fixture.write(root/"evidence/nsr/trace/trace.json",material["generator"])
    metrics = root/"evidence/nsr/metrics.jsonl";metrics.write_text("".join(json.dumps(row,sort_keys=True)+"\n" for row in material["queue"]));metrics.chmod(0o600)
    fixture.write(path,result)
    ledger_path = fixture.local/"attempts.json";ledger=json.loads(ledger_path.read_text());ledger["attempts"][-1]["result_sha256"]=c.digest(path);fixture.write(ledger_path,ledger)
    return path


def audit_bridge_fixture(fixture, *, runtime_changed=False, source_changed=False, execution_changed=False,
        harness_guard_changed=False, harness_execution_changed=False, auxiliary_changed=False):
    """Real maintained Store, tiny public objects and canonical build manifests."""
    artifacts=module("nsr_campaign_bridge_artifacts",ROOT/"scripts/cec_artifacts.py")
    store=artifacts.Store(fixture.local/"bridge-store")
    current=(ROOT/"scripts/cec-nsr-campaign.py").read_bytes()
    previous=b"# Synthetic original audit-only source identity.\n"+current
    if execution_changed:
        previous=previous.replace(b"def execute_one(context,index):",b"def execute_one(context,index):\n    context['unauthorized'] = True",1)
    old_image=fixture.local/"old-audit.py";old_image.write_bytes(previous);old_image.chmod(0o600)
    final_image=fixture.root/"scripts/cec-nsr-campaign.py"
    final_harness=fixture.root/"scripts/cec-nsr.py"
    previous_harness=final_harness.read_bytes()
    if harness_guard_changed:
        previous_harness=previous_harness.replace(b"def require_formal_quiet(store, builds):",
            b"def require_formal_quiet(store, builds):\n    pass  # Synthetic original guard.",1)
    if harness_execution_changed:
        previous_harness=previous_harness.replace(b"def sha(path):",
            b"def sha(path):\n    pass  # Forbidden non-guard execution change.",1)
    old_harness=fixture.local/"old-harness.py";old_harness.write_bytes(previous_harness);old_harness.chmod(0o600)
    common=fixture.local/"shared-public-object";common.write_bytes(b"public synthetic unchanged measured-role bytes");common.chmod(0o600)
    changed=fixture.local/"changed-public-object";changed.write_bytes(b"public synthetic changed measured-role bytes");changed.chmod(0o600)
    final_source=copy.deepcopy(fixture.campaign["source"])
    final_source.update(head="d"*40,dirty_status_sha256=hashlib.sha256(b"").hexdigest())
    final_source["source_manifest"]["crates/cec-lab/tests/nsr_campaign.py"]="f"*64
    original_source=copy.deepcopy(final_source);original_source["head"]="c"*40
    original_source["source_manifest"]["scripts/cec-nsr-campaign.py"]=c.digest(old_image)
    original_source["source_manifest"]["crates/cec-lab/tests/nsr_campaign.py"]="e"*64
    original_source["source_manifest"]["scripts/cec-nsr.py"]=c.digest(old_harness)
    final_source["source_manifest"]["crates/cec-lab/tests/nsr_harness.py"]="a"*64
    original_source["source_manifest"]["crates/cec-lab/tests/nsr_harness.py"]="b"*64 if harness_guard_changed else "a"*64
    if source_changed:original_source["source_manifest"]["scripts/cec-nsr-accounting.py"]="1"*64
    pins={};maps={}
    for label,source in (("original",original_source),("final",final_source)):
        pins[label]={};maps[label]={}
        for family in ("runtime","auxiliary","audit","component","calibration","recovery"):
            roles={"public_fixture":changed if runtime_changed and label == "final" and family == "runtime" else common}
            if family == "auxiliary":roles=dict(nsr_harness=old_harness if label == "original" else final_harness,
                public_fixture=changed if auxiliary_changed and label == "final" else common)
            if family == "audit":roles=dict(nsr_campaign=old_image if label == "original" else final_image,
                nsr_recovery_adapter=common,nsr_recovery_privacy=common)
            build_id=store.publish_build(roles,dict(source_head=source["head"],dirty=False,source_manifest=source["source_manifest"]))
            manifest=store.root/"builds"/(build_id+".json")
            pins[label][family]=dict(path=str(manifest),sha256=build_id)
            maps[label][family]=nsr.read(manifest)["roles"]
    original_sha=hashlib.sha256(nsr.encoded(original_source["source_manifest"])).hexdigest()
    original=dict(schema="cec-nsr-original-discovery-source-authority-v1",source=original_source,
        source_manifest_sha256=original_sha,build_manifests=pins["original"],role_maps=maps["original"],
        publication={},postpublication_review={},scope="Synthetic source bridge, no native acceptance.")
    original_path=fixture.local/"original-authority.json";fixture.write(original_path,original)
    bridge=dict(schema="cec-nsr-original-discovery-final-audit-bridge-v1",
        original_authority=dict(path=str(original_path),sha256=c.digest(original_path)),final_build_manifests=pins["final"])
    bridge_path=fixture.local/"bridge.json";fixture.write(bridge_path,bridge)
    authority=dict(source=dict(head=original_source["head"],dirty_status_sha256=original_source["dirty_status_sha256"],
        source_manifest_sha256=original_sha),artifact_builds=dict(native=pins["original"]["runtime"]["sha256"],
        auxiliary=pins["original"]["auxiliary"]["sha256"]),bridge=dict(path=str(bridge_path),sha256=c.digest(bridge_path)))
    candidate=copy.deepcopy(fixture.campaign);candidate.update(source=final_source,
        native_artifact_build=pins["final"]["runtime"]["sha256"],auxiliary_artifact_build=pins["final"]["auxiliary"]["sha256"],
        artifact_roles={name:{role:item["sha256"] for role,item in maps["final"][family].items()}
                        for name,family in (("native","runtime"),("auxiliary","auxiliary"))})
    return dict(evidence_authority=authority),candidate,dict(nsr=nsr,store=store,artifacts=artifacts),original_source

class MatrixTests(unittest.TestCase):
    def test_exact_24_distinct_balanced_pairs_and_reversed_cells(self):
        for first in c.MODES:
            rows = c.matrix(first)
            self.assertEqual(len({(row["cell"],row["mode"],row["repetition"]) for row in rows}),24)
            for offset in range(0,24,4):
                block = rows[offset:offset+4]
                self.assertEqual(block[0]["mode"],block[3]["mode"])
                self.assertEqual(block[1]["mode"],block[2]["mode"])
                self.assertNotEqual(block[0]["mode"],block[1]["mode"])
            self.assertNotEqual(rows[0]["mode"],rows[4]["mode"])

    def test_missing_duplicate_wrong_order_and_boolean_indices_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            for kind in ("missing","duplicate","order","bool"):
                value = copy.deepcopy(fixture.campaign)
                if kind == "missing": value["runs"].pop()
                if kind == "duplicate": value["runs"][1] = copy.deepcopy(value["runs"][0])
                if kind == "order": value["runs"][1],value["runs"][2] = value["runs"][2],value["runs"][1]
                if kind == "bool": value["runs"][0]["index"] = True
                with self.assertRaises(c.Refused): c.validate_structure(value,nsr)

    def test_shared_resources_timers_clocks_and_serial_chain_are_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            for kind in ("resources","timer","clock","chain"):
                value = copy.deepcopy(fixture.campaign)
                if kind == "resources": value["configuration"]["local_resources"]["verification_workers"] += 1
                if kind == "timer": value["timers"]["native_commit_ms"] = 1000
                if kind == "clock": value["clock"]["driver_actions"] = "HOST_MONOTONIC_NANOSECONDS"
                if kind == "chain": value["definitions"]["scheduling"]["F6"] = "INDEPENDENT_OPEN_LOOP"
                with self.assertRaises(c.Refused): c.validate_structure(value,nsr)

    def test_matched_arm_parameter_or_common_rate_change_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            c.validate_run_plans(fixture.campaign,fixture.rows,nsr)
            changed = copy.deepcopy(fixture.rows); changed[1]["issuer_workers"] = 3
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_MATCHED_CELL_PARAMETERS"):
                c.validate_run_plans(fixture.campaign,changed,nsr)
            value = copy.deepcopy(fixture.campaign); value["offering"]["safe_arrival_interval_ms"] = 500
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_COMMON_SAFE_RATE"):
                c.validate_run_plans(value,fixture.rows,nsr)


class SealTests(unittest.TestCase):
    def test_all24_preflighted_current_runner_zero_initializers_readonly(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); before = sorted(str(p.relative_to(fixture.root)) for p in fixture.root.rglob("*"))
            with fixture.mocks(): context = c.preflight(fixture.args)
            self.assertEqual(len(fixture.calls),24)
            self.assertTrue(all(args.campaign_plan_sha256 == fixture.args.campaign_plan_sha256 for args in fixture.calls))
            self.assertEqual(context["completed_prefix"],0)
            self.assertEqual(before,sorted(str(p.relative_to(fixture.root)) for p in fixture.root.rglob("*")))
            self.assertFalse(context["state_path"].exists())
            self.assertFalse(any(Path(row["run_dir"]).exists() for row in fixture.campaign["runs"]))

    def test_raw_hash_source_head_and_boot_changes_refused(self):
        for kind in ("raw","head","boot"):
            with tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory))
                if kind == "raw": fixture.campaign_path.write_text(fixture.campaign_path.read_text()+"\n")
                if kind == "boot": fixture.campaign["clock"]["boot_id"] = "00000000-0000-0000-0000-000000000000"; fixture.seal()
                with fixture.mocks():
                    if kind == "head":
                        with patch.object(c,"source_snapshot",return_value=("f"*40,fixture.campaign["source"]["dirty_status_sha256"])):
                            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_SOURCE_IDENTITY_CHANGED"): c.preflight(fixture.args)
                    else:
                        with self.assertRaises(c.Refused): c.preflight(fixture.args)
                self.assertEqual(fixture.calls,[])

    def test_original_runplan_mutation_rejected_before_any_initializer(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); path = Path(fixture.campaign["runs"][10]["plan_path"])
            row = json.loads(path.read_text()); row["issuer_workers"] = 3; fixture.write(path,row)
            with fixture.mocks(),self.assertRaisesRegex(c.Refused,"CAMPAIGN_RUN_PLAN_CHANGED"):
                c.preflight(fixture.args)
            self.assertEqual(fixture.calls,[])

    def test_source_profile_and_role_readback_mismatch_refused(self):
        for kind in ("source","profile","role"):
            with tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory))
                if kind == "source": (fixture.root/"scripts/cec-nsr.py").write_text("changed")
                if kind == "profile": fixture.fake_lab.reference_profile_identity = lambda *args:({"other":True},{},b"{}")
                if kind == "role": fixture.campaign["artifact_roles"]["native"]["engine"] = "d"*64; fixture.seal()
                with fixture.mocks(),self.assertRaises(c.Refused): c.preflight(fixture.args)

    def test_exhausted_total_or_formal_budget_is_readonly_refusal(self):
        for kind in ("total","formal"):
            with tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory)); path = fixture.local/"attempts.json"; ledger = json.loads(path.read_text())
                if kind == "total": ledger["attempts"] = [dict(allocation_bucket="discovery") for _ in range(41)]
                if kind == "formal": ledger["attempts"] = [dict(allocation_bucket="formal")]
                fixture.write(path,ledger); before = path.read_bytes()
                with fixture.mocks(),self.assertRaisesRegex(c.Refused,"CAMPAIGN_REMAINING_ATTEMPT_BUDGET"):
                    c.preflight(fixture.args)
                self.assertEqual(path.read_bytes(),before)
                self.assertEqual(fixture.calls,[])

    def test_public_reviewed_guard_retains_mode_without_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); guard = Path(fixture.campaign["engine_guard_candidate"]["path"])
            guard.chmod(0o644); before = guard.read_bytes()
            with fixture.mocks(): c.preflight(fixture.args)
            self.assertEqual(guard.stat().st_mode & 0o777,0o644)
            self.assertEqual(guard.read_bytes(),before)


class V3ResultTests(unittest.TestCase):
    def fixture(self,directory):
        fixture = Fixture(Path(directory))
        for row,plan in zip(fixture.campaign["runs"],fixture.rows):
            plan.update(issuer_workers=4,preparation_workers=8,resource_profile="production")
            fixture.write(Path(row["plan_path"]),plan);row["plan_sha256"]=c.digest(row["plan_path"])
        fixture.seal();v3_selection(fixture)
        fixture.fake_nsr.PRESSURE_DECLARATION_SHA256 = c.PRESSURE_DECLARATION_SHA256
        return fixture

    def test_real_v2_accounting_pressure_and_stable_other_arm_are_evaluable(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.fixture(directory);context=fixture.context()
            for index,style,completed in ((17,"pressure",23),(18,"stable",1000)):
                path=v3_result(fixture,index,style,completed)
                result=json.loads(path.read_text())
                self.assertEqual(result["pressure_accounting"]["schema"],"cec-nsr-pressure-experiment-accounting-v2")
                self.assertIsNone(result["pressure_accounting"]["pressure_observed"])
                self.assertEqual(c.verify_result(context,index,path)["completed_unique"],completed)
                self.assertEqual(result["pressure_accounting"]["original_terminal_populations"]["TIMED_OUT"],1000-completed)

    def test_host_bridge_cannot_be_shifted_even_with_recomputed_recorded_classifier(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);context=fixture.context();path=v3_result(fixture)
            value=json.loads(path.read_text());root=Path(fixture.campaign["runs"][16]["run_dir"])
            trace=nsr.read(root/"evidence/nsr/trace/trace.json")
            samples=nsr.metric_samples(root/"evidence/nsr/metrics.jsonl")
            bridge=value["pressure_accounting"]["source"]["clock_bridge"]
            bridge["host_lower_ns"] += 100;bridge["host_upper_ns"] += 100
            # This small shift preserves current sample phases; the old
            # classifier still accepts it despite its false trace mapping.
            value["pressure_classification"]=context["accounting"].classify_pressure_experiment(
                value["pressure_accounting"],trace,samples,declaration_sha256=c.PRESSURE_DECLARATION_SHA256)
            fixture.write(path,value)
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PRESSURE_CLOCK_BINDING"):
                c.verify_result(context,17,path)
            trace["clock_bridge"]["boot_id"]="ffffffff-ffff-ffff-ffff-ffffffffffff"
            trace_path=root/"evidence/nsr/trace/trace.json";fixture.write(trace_path,trace)
            source=value["pressure_accounting"]["source"]
            source["original_trace_sha256"]=c.digest(trace_path)
            bridge["host_lower_ns"] -= 100;bridge["host_upper_ns"] -= 100
            bridge["evidence_sha256"]=c.digest(trace_path)
            value["pressure_classification"]=context["accounting"].classify_pressure_experiment(
                value["pressure_accounting"],trace,samples,declaration_sha256=c.PRESSURE_DECLARATION_SHA256)
            fixture.write(path,value)
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PRESSURE_CLOCK_BINDING"):
                c.verify_result(context,17,path)

    def test_missing_selected_decision_is_refused_before_any_formal_runner_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory)
            fixture.campaign["discovery_evidence"]=fixture.campaign["discovery_evidence"][1:];fixture.seal()
            with self.assertRaisesRegex(c.Refused,"DISCOVERY_DECISION_REQUIRED"):
                fixture.context()
            self.assertEqual(fixture.calls,[])

    def test_discovery_queue_reader_and_phases_accept_large_bounded_setup_history(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory)
            material=v3_material(fixture.rows[16],fixture.campaign["runs"][16]["plan_sha256"],"c"*64)
            samples=[]
            for index in range(1025):
                row=copy.deepcopy(material["queue"][0]);row["started_ns"]=1000*10**9-(1025-index)*100000000
                row["finished_ns"]=row["started_ns"]+1;samples.append(row)
            samples += material["queue"][1:]
            encoded=b"".join(json.dumps(row,sort_keys=True).encode()+b"\n" for row in samples)
            queue=fixture.local/"large-observed-metrics.jsonl"
            with queue.open("wb") as stream:stream.truncate(125068125)
            queue.chmod(0o600)
            self.assertGreater(queue.stat().st_size,64*1024**2)
            # Real sparse-file metadata reproduces NSR12's125068125-byte
            # history without allocating it. Only the stream/hash adapters are
            # mocked; the real bounded parser and phase/generation guards run.
            pin=dict(path=str(queue),sha256="a"*64)
            with patch.object(c,"digest",return_value="a"*64),patch.object(Path,"open",return_value=io.BytesIO(encoded)):
                read=c.discovery_pin(dict(nsr=nsr),pin,jsonl=True)
            self.assertEqual(len(read),len(samples));self.assertGreater(len(read),1024)
            bridge=nsr.pressure_clock_bridge(material["generator"],"b"*64)
            observed=c.discovery_queues(read,bridge,fixture.rows[16],"cec",accounting_tests.nsr)
            self.assertEqual(observed["nodes"],9)

    def test_discovery_queue_reader_retains_finite_row_byte_and_json_envelopes(self):
        with tempfile.TemporaryDirectory() as directory:
            queue=Path(directory)/"metrics.jsonl";queue.write_bytes(b"{}\n");queue.chmod(0o600)
            pin=dict(path=str(queue),sha256="a"*64);context=dict(nsr=nsr)
            for raw in (b'{"x":1,"x":2}\n',b'{"x":NaN}\n',b'{}'):
                with patch.object(c,"digest",return_value="a"*64),patch.object(Path,"open",return_value=io.BytesIO(raw)):
                    with self.assertRaises(c.Refused):c.discovery_pin(context,pin,jsonl=True)
            with patch.object(c,"digest",return_value="a"*64),patch.object(Path,"open",return_value=io.BytesIO(b"{}\n"*16385)):
                with self.assertRaisesRegex(c.Refused,"DISCOVERY_QUEUE_INPUT_BOUND"):
                    c.discovery_pin(context,pin,jsonl=True)
            class SizedRecord(bytes):
                def __len__(self):return 4*1024**2
            # Mock wire sizes exercise the1GiB total without allocating1GiB;
            # the real reader still requests finite4MiB+1 readline chunks.
            stream=types.SimpleNamespace(readline=unittest.mock.Mock(side_effect=[SizedRecord(b"{}\n")]*257))
            with patch.object(c,"digest",return_value="a"*64),patch.object(Path,"open",return_value=contextlib.nullcontext(stream)):
                with self.assertRaisesRegex(c.Refused,"DISCOVERY_QUEUE_INPUT_BOUND"):
                    c.discovery_pin(context,pin,jsonl=True)
            self.assertTrue(all(call.args == (4*1024**2+1,) for call in stream.readline.call_args_list))

    def test_original_discovery_bridge_uses_canonical_manifests_and_real_object_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory)
            decision,candidate,context,original=audit_bridge_fixture(fixture)
            snapshot=copy.deepcopy(candidate)
            joined=c.discovery_evidence_authority(decision,candidate,nsr,context)
            self.assertEqual(candidate,snapshot)
            self.assertEqual(joined["source"],original)
            self.assertEqual(joined["native_artifact_build"],decision["evidence_authority"]["artifact_builds"]["native"])
            self.assertNotEqual(joined["source"]["head"],candidate["source"]["head"])
            bad=copy.deepcopy(decision);bad["evidence_authority"]["source"]["head"]=candidate["source"]["head"]
            with self.assertRaisesRegex(c.Refused,"DISCOVERY_ORIGINAL_SOURCE_BINDING"):
                c.discovery_evidence_authority(bad,candidate,nsr,context)
            bridge=nsr.read(decision["evidence_authority"]["bridge"]["path"])
            pin=bridge["final_build_manifests"]["audit"]
            data=nsr.read(pin["path"]);item=data["roles"]["nsr_campaign"]
            image=context["store"].object(item["sha256"])
            image.chmod(0o600);image.write_bytes(image.read_bytes()+b"# Changed immutable payload.\n");image.chmod(0o400)
            with self.assertRaises((c.Refused,context["artifacts"].Refused)):
                c.discovery_evidence_authority(decision,candidate,nsr,context)

    def test_original_discovery_bridge_refuses_non_audit_source_roles_and_execution_changes(self):
        for mutation,code in (("runtime_changed","DISCOVERY_BRIDGE_MEASURED_ROLE_CHANGED"),
                ("source_changed","DISCOVERY_BRIDGE_SOURCE_DELTA"),("execution_changed","DISCOVERY_BRIDGE_EXECUTION_CHANGED")):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                fixture=self.fixture(directory)
                decision,candidate,context,_=audit_bridge_fixture(fixture,**{mutation:True})
                with self.assertRaisesRegex(c.Refused,code):
                    c.discovery_evidence_authority(decision,candidate,nsr,context)

    def test_original_discovery_bridge_allows_only_the_formal_visibility_harness_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory)
            decision,candidate,context,original=audit_bridge_fixture(fixture,harness_guard_changed=True)
            joined=c.discovery_evidence_authority(decision,candidate,nsr,context)
            self.assertEqual(joined["source"],original)
            self.assertNotEqual(original["source_manifest"]["scripts/cec-nsr.py"],
                candidate["source"]["source_manifest"]["scripts/cec-nsr.py"])
            bad=copy.deepcopy(candidate);bad["runner_sha256"]="0"*64
            with self.assertRaisesRegex(c.Refused,"DISCOVERY_BRIDGE_CURRENT_HARNESS"):
                c.discovery_evidence_authority(decision,bad,nsr,context)
        for mutation,code in (("harness_execution_changed","DISCOVERY_BRIDGE_HARNESS_EXECUTION_CHANGED"),
                ("auxiliary_changed","DISCOVERY_BRIDGE_AUXILIARY_ROLES"),
                ("source_changed","DISCOVERY_BRIDGE_SOURCE_DELTA")):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                fixture=self.fixture(directory)
                decision,candidate,context,_=audit_bridge_fixture(fixture,**{mutation:True})
                with self.assertRaisesRegex(c.Refused,code):
                    c.discovery_evidence_authority(decision,candidate,nsr,context)

    def test_e2e_wallet_service_is_measured_separately_from_issuer_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);decision=v3_selection(fixture)
            row=decision["evidence"][0]
            payload={key:nsr.read(pin["path"]) if key != "queue" else
                [json.loads(line) for line in Path(pin["path"]).read_text().splitlines()]
                for key,pin in row["pins"].items()}
            trace=payload["generator"];spacing=trace["bounds"]["spacing_ns"]
            for index,action in enumerate(trace["actions"]):
                delay=spacing+index*spacing//len(trace["actions"])+20
                dispatch=action["scheduled_ns"]+delay
                action["http"]["0"].update(started_ns=dispatch,finished_ns=dispatch+5)
                action["finished_ns"]=dispatch+70
                action["marks"].update(admission_reported=dispatch+5,pc_strictly_verified=dispatch+40,
                    final_verified=dispatch+50,checkpoint_inclusion_verified=dispatch+60,target_notes_spendable=dispatch+70)
            def repopulate():
                payload["population"]=accounting_tests.nsr.action_population(trace,payload["plan"]["count"])
                payload["result"].update(completed_unique=payload["population"]["completed_unique"],
                    terminal_populations=payload["population"]["terminal_populations"])
            def after_cutoff(action):
                dispatch=action["deadline_ns"]+1
                action["http"]["0"].update(started_ns=dispatch,finished_ns=dispatch+5)
                action["finished_ns"]=dispatch+70
                action["marks"].update(admission_reported=dispatch+5,pc_strictly_verified=dispatch+40,
                    final_verified=dispatch+50,checkpoint_inclusion_verified=dispatch+60,target_notes_spendable=dispatch+70)
            repopulate()
            accepted=c.discovery_row(row,payload,fixture.campaign,nsr,accounting_tests.nsr)
            delivery=accepted["generator_delivery"]
            self.assertEqual(accepted["completed_unique"],payload["plan"]["count"])
            self.assertEqual(delivery["first_http_offer_window"],payload["plan"]["count"]-1)
            self.assertEqual(delivery["first_http_fixed_drain"],1)
            self.assertGreater(delivery["schedule_to_first_http_max_ns"],spacing)
            self.assertGreater(delivery["dequeue_to_first_http_quarter_mean_ns"][-1],
                delivery["dequeue_to_first_http_quarter_mean_ns"][0])
            good=copy.deepcopy(trace)
            mutations=(lambda action:action.update(dequeued_ns=None),
                lambda action:action.update(dequeued_ns=action["scheduled_ns"]+spacing+1),
                lambda action:action.update(offered_ns=action["scheduled_ns"]+spacing+1),
                after_cutoff,
                lambda action:action["http"]["0"].update(started_ns=action["dequeued_ns"]-1))
            for mutate in mutations:
                with self.subTest(mutate=mutate):
                    trace.clear();trace.update(copy.deepcopy(good));mutate(trace["actions"][-1]);repopulate()
                    with self.assertRaises(c.Refused):
                        c.discovery_row(row,payload,fixture.campaign,nsr,accounting_tests.nsr)
            trace.clear();trace.update(copy.deepcopy(good))
            trace["kind"]="consensus_only";payload["plan"]["population"]="PP";row["purpose"]="safe-pp"
            payload["result"]["population"]="PP";repopulate()
            with self.assertRaisesRegex(c.Refused,"DISCOVERY_GENERATOR_LIMITED"):
                c.discovery_row(row,payload,fixture.campaign,nsr,accounting_tests.nsr)

    def test_both_discovery_arms_stable_select_only_explicit_lower_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);decision=v3_selection(fixture,("stable","stable"))
            checks=c.verify_pressure_selection(fixture.context())
            self.assertEqual([row["pressure_classification"]["classification"] for row in checks
                if row["purpose"] == "pressure-pp"],["STABLE_AT_TESTED_RATE"]*2)
            self.assertEqual(decision["pressure_policy"]["selection"],dict(classification="STABLE_AT_TESTED_RATE",
                pressure_observed=False,claim="SUSTAINED_LOWER_BOUND_NO_PRESSURE_OR_UPPER_LIMIT_REACHED"))
            self.assertEqual(len(fixture.calls),24)
            self.assertEqual(nsr.read(fixture.local/"attempts.json")["attempts"],[])

    def test_stable_pair_cannot_fabricate_pressure_or_omit_lower_bound_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);decision=v3_selection(fixture,("stable","stable"))
            pin=fixture.campaign["discovery_evidence"][0];path=Path(pin["path"])
            for change in (lambda value:value["pressure_policy"]["selection"].update(pressure_observed=True),
                lambda value:value["pressure_policy"]["selection"].update(claim="OBSERVED_PRESSURE_AT_TESTED_RATE"),
                lambda value:value["pressure_policy"]["selection"].pop("claim")):
                value=copy.deepcopy(decision);change(value);fixture.write(path,value);pin["sha256"]=c.digest(path)
                fixture.seal()
                with self.assertRaisesRegex(c.Refused,"DISCOVERY_PRESSURE_SELECTION_"):fixture.context()
            self.assertEqual(fixture.calls,[])

    def test_repair_bookkeeping_does_not_change_matched_discovery_offer(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);decision=v3_selection(fixture,("stable","stable"))
            row=decision["evidence"][0];path=Path(row["pins"]["plan"]["path"]);value=json.loads(path.read_text())
            value.update(replacement_for="NSR-28",repair_reason="DIAGNOSED_ORIGINAL_STATE_SNAPSHOT_HANDOFF")
            fixture.write(path,value);row["pins"]["plan"]["sha256"]=c.digest(path)
            # Repair metadata stays in the authenticated actual plan/result pins.
            resultpath=Path(row["pins"]["result"]["path"]);result=json.loads(resultpath.read_text())
            result["plan_sha256"]=row["pins"]["plan"]["sha256"];fixture.write(resultpath,result)
            row["pins"]["result"]["sha256"]=c.digest(resultpath)
            pin=fixture.campaign["discovery_evidence"][0];fixture.write(Path(pin["path"]),decision);pin["sha256"]=c.digest(Path(pin["path"]))
            for reference in fixture.campaign["discovery_evidence"]:
                if reference["path"] == str(resultpath):reference["sha256"]=row["pins"]["result"]["sha256"]
            fixture.seal();c.verify_pressure_selection(fixture.context())
            calls_before=list(fixture.calls)
            for field,changed,refusal,code in (("arrival_interval_ms",301,c.Refused,"DISCOVERY_MATCHED_PLAN"),
                ("count",401,c.Refused,"DISCOVERY_NATIVE_RESULT_NOT_POSITIVE"),
                ("resource_profile","small-boundary",nsr.Refused,"RESOURCE_PROFILE_SCOPE")):
                changedplan=copy.deepcopy(value);changedplan[field]=changed
                changedplan["offered_interval_ms"]=changedplan["count"]*changedplan["arrival_interval_ms"]
                fixture.write(path,changedplan);row["pins"]["plan"]["sha256"]=c.digest(path)
                result["plan_sha256"]=row["pins"]["plan"]["sha256"];fixture.write(resultpath,result)
                row["pins"]["result"]["sha256"]=c.digest(resultpath)
                fixture.write(Path(pin["path"]),decision);pin["sha256"]=c.digest(Path(pin["path"]))
                for reference in fixture.campaign["discovery_evidence"]:
                    if reference["path"] == str(resultpath):reference["sha256"]=row["pins"]["result"]["sha256"]
                fixture.seal()
                with self.assertRaisesRegex(refusal,code):c.verify_pressure_selection(fixture.context())
                self.assertEqual(fixture.calls,calls_before)
            self.assertEqual(len(fixture.calls),24)
            self.assertEqual(nsr.read(fixture.local/"attempts.json")["attempts"],[])

    def test_discovery_ceiling_counts_failed_initializers_and_repair_descendants(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);v3_selection(fixture,("stable","stable"))
            path=fixture.local/"attempts.json";ledger=json.loads(path.read_text())
            ledger["attempts"]=[dict(attempt_id=f"NSR-{index:02}",stage="discovery",status="FAIL")
                for index in range(1,8)]
            ledger["attempts"].append(dict(attempt_id="NSR-08",stage="repair",replacement_for="NSR-01",status="FAIL"))
            fixture.write(path,ledger);c.verify_pressure_selection(fixture.context())
            calls_before=list(fixture.calls)
            ledger["attempts"].append(dict(attempt_id="NSR-09",stage="repair",replacement_for="NSR-08",status="PASS"))
            fixture.write(path,ledger);before=path.read_bytes()
            with self.assertRaisesRegex(c.Refused,"DISCOVERY_ACTUAL_INITIALIZER_CEILING"):fixture.context()
            self.assertEqual(fixture.calls,calls_before)
            self.assertEqual(len(fixture.calls),24)
            self.assertEqual(path.read_bytes(),before)

    def test_discovery_lineage_rejects_missing_self_forward_cycle_and_nonfailed_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);v3_selection(fixture,("stable","stable"))
            path=fixture.local/"attempts.json";ledger=json.loads(path.read_text())
            invalid = [
                [dict(attempt_id="NSR-01",stage="repair",replacement_for="NSR-99",status="FAIL")],
                [dict(attempt_id="NSR-01",stage="discovery",replacement_for="NSR-01",status="FAIL")],
                [dict(attempt_id="NSR-01",stage="discovery",replacement_for="NSR-02",status="FAIL"),
                 dict(attempt_id="NSR-02",stage="repair",replacement_for="NSR-01",status="FAIL")],
                [dict(attempt_id="NSR-01",stage="formal",status="PASS"),
                 dict(attempt_id="NSR-02",stage="repair",replacement_for="NSR-01",status="FAIL")]]
            for rows in invalid:
                ledger["attempts"]=rows;fixture.write(path,ledger)
                with self.assertRaisesRegex(c.Refused,"DISCOVERY_LEDGER_REPLACEMENT_REFERENCE"):fixture.context()
            self.assertEqual(fixture.calls,[])

    def test_formal_replacement_does_not_consume_discovery_lineage(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);v3_selection(fixture,("stable","stable"))
            path=fixture.local/"attempts.json";ledger=json.loads(path.read_text())
            ledger["attempts"]=[dict(attempt_id=f"NSR-{index:02}",stage="discovery",status="PASS")
                for index in range(1,9)]
            ledger["attempts"].extend([dict(attempt_id="NSR-09",stage="formal",status="FAIL"),
                dict(attempt_id="NSR-10",stage="repair",replacement_for="NSR-09",status="PASS")])
            fixture.write(path,ledger);c.verify_pressure_selection(fixture.context())
            self.assertEqual(len(fixture.calls),24)
            self.assertEqual(nsr.read(path)["attempts"],ledger["attempts"])

    def test_recorded_classification_and_original_sources_cannot_be_fabricated(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);context=fixture.context();path=v3_result(fixture)
            original=json.loads(path.read_text())
            for change,code in ((lambda value:value["pressure_classification"].update(classification="STABLE_AT_TESTED_RATE"),"CLASSIFICATION_NOT_ORIGINAL"),
                (lambda value:value["pressure_accounting"]["source"].update(plan_sha256="f"*64),"SOURCE_BINDING")):
                value=copy.deepcopy(original);change(value);fixture.write(path,value)
                with self.assertRaisesRegex(c.Refused,code):c.verify_result(context,17,path)

    def test_generator_unknown_and_not_established_stay_distinct_from_pressure(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);context=fixture.context()
            for style,wanted in (("generator-limited","GENERATOR_LIMITED"),("unknown","INCOMPLETE"),("stable","NOT_ESTABLISHED")):
                path=v3_result(fixture,17,style,23);value=json.loads(path.read_text())
                self.assertEqual(value["pressure_classification"]["classification"],wanted)
                if style == "unknown":
                    self.assertEqual(value["pressure_accounting"]["current"]["remaining"]["unknown"],977)
                    self.assertEqual(value["completed_unique"],23)
                with self.assertRaisesRegex(c.Refused,"PRESSURE_ARM_NOT_EVALUABLE"):c.verify_result(context,17,path)

    def test_sealed_decision_retains_six_arms_rates_source_and_fixed_windows(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture=self.fixture(directory);context=fixture.context();path=v3_result(fixture)
            decision_pin=fixture.campaign["discovery_evidence"][0];decision_path=Path(decision_pin["path"])
            original=json.loads(decision_path.read_text())
            for change in (lambda value:value["evidence"].pop(0),
                lambda value:value["selected_intervals"].update(pressure_arrival_interval_ms=121),
                lambda value:value["artifact_builds"].update(native="f"*64),
                lambda value:value["source"].update(head="e"*40)):
                value=copy.deepcopy(original);change(value);fixture.write(decision_path,value)
                decision_pin["sha256"]=c.digest(decision_path)
                with self.assertRaises(c.Refused):c.verify_result(context,17,path)
            fixture.write(decision_path,original);decision_pin["sha256"]=c.digest(decision_path)
            changed=Path(original["evidence"][0]["pins"]["generator"]["path"])
            changed.write_text("{}")
            with self.assertRaisesRegex(c.Refused,"DISCOVERY_PIN_BYTES_CHANGED"):c.verify_result(context,17,path)


class ResultTests(unittest.TestCase):
    def test_f5_explicit_timed_out_payments_can_pass_execution_accounting(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context()
            path = fixture.native_result(17,completed=23)
            self.assertEqual(c.verify_result(context,17,path)["completed_unique"],23)
            fixture.write(path,fixture.result(17,completed=23,status="FAIL"))
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_RUN_EXPERIMENT_NOT_PASS"):
                c.verify_result(context,17,path)

    def test_f5_missing_omitted_status_only_and_false_census_never_pass(self):
        mutations = (
            lambda row:row.pop("pressure_accounting"),
            lambda row:row.update(pressure_accounting=None),
            lambda row:row.update(pressure_accounting=dict(status="PASS")),
            lambda row:row["pressure_accounting"].pop("census"),
            lambda row:row["pressure_accounting"].pop("current"),
            lambda row:row["pressure_accounting"].update(status="FAIL"),
            lambda row:row["pressure_accounting"]["census"].update(dispatched=999),
            lambda row:row["pressure_accounting"]["current"]["spendability"].update(present=999),
            lambda row:row["pressure_accounting"]["backlog"]["nodes"][0]["growth"].update(pending=999),
            lambda row:row["pressure_accounting"].update(original_completed_unique=24))
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context(); path = fixture.native_result(17,completed=23)
            for change in mutations:
                result = fixture.result(17,completed=23); change(result); fixture.write(path,result)
                with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PRESSURE_RECONCILIATION_REQUIRED"):
                    c.verify_result(context,17,path)

    def test_f5_pressure_partition_mode_and_plan_denominator_must_match_native_result(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context(); path = fixture.native_result(17,completed=23)
            for replacement in (fixture.result(18,completed=23)["pressure_accounting"],
                    fixture.result(17,completed=24)["pressure_accounting"]):
                result = fixture.result(17,completed=23); result["pressure_accounting"] = replacement; fixture.write(path,result)
                with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PRESSURE_RECONCILIATION_REQUIRED"):
                    c.verify_result(context,17,path)
            population,evidence,samples,arguments = accounting_tests.pressure_fixture(("PASS","TIMED_OUT"))
            result = fixture.result(17,completed=23)
            result["pressure_accounting"] = accounting_tests.nsr.pressure_accounting(population,evidence,samples,**arguments)
            fixture.write(path,result)
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PRESSURE_RECONCILIATION_REQUIRED"):
                c.verify_result(context,17,path)
            for changes in (dict(formal_cell="F4"),dict(pressure_discovery=True),dict(pressure_discovery=None),dict(formal_cell=None)):
                result = fixture.result(17,completed=23); result.update(changes); fixture.write(path,result)
                with self.assertRaisesRegex(c.Refused,"CAMPAIGN_CELL_RESULT_BINDING"):
                    c.verify_result(context,17,path)

    def test_f5_unknown_postcutoff_payments_stay_unknown_without_timely_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context()
            for index in (17,18):
                path = fixture.native_result(index,completed=23); result = json.loads(path.read_text())
                count = result["planned"]
                population,evidence,samples,arguments = accounting_tests.pressure_fixture(
                    ("PASS",)*23+("TIMED_OUT",)*(count-23),mode=result["mode"])
                for row in evidence["observations"][23:]:
                    for stage in ("checkpoint","spendability"):
                        row[stage].update(state="UNKNOWN",reason="QUERY_UNAVAILABLE")
                        row[stage].pop("height",None)
                pressure = accounting_tests.nsr.pressure_accounting(population,evidence,samples,**arguments)
                result["pressure_accounting"] = pressure
                fixture.write(path,result)
                ledger = json.loads((fixture.local/"attempts.json").read_text())
                ledger["attempts"][-1]["result_sha256"] = c.digest(path); fixture.write(fixture.local/"attempts.json",ledger)
                self.assertEqual(c.verify_result(context,index,path)["completed_unique"],23)
                projected = context["accounting"].public_pressure_accounting(pressure)
                self.assertEqual(projected["current"]["remaining"]["unknown"],977)
                self.assertEqual(projected["original_terminal_populations"]["TIMED_OUT"],977)

    def test_historical_context_loads_exact_sealed_accounting_without_pending_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            with fixture.mocks(): context = c.preflight(fixture.args,historical=True)
            self.assertEqual(fixture.calls,[])
            self.assertEqual(fixture.selected_bundles,[fixture.campaign["auxiliary_artifact_build"]])
            self.assertEqual(context["store"].root,fixture.artifacts.resolve_store_root())
            self.assertIn(fixture.accounting_image,fixture.loaded_modules)
            self.assertNotIn(fixture.root/"scripts/cec-nsr-accounting.py",fixture.loaded_modules)
            path = fixture.native_result(17,completed=23)
            self.assertEqual(c.verify_result(context,17,path)["completed_unique"],23)

    def test_accounting_bundle_or_object_mutation_cannot_fall_back_to_current_source(self):
        for kind in ("bundle","role-map","immutable-object"):
            with tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory))
                if kind == "bundle": fixture.campaign["auxiliary_artifact_build"] = "f"*64
                if kind == "role-map": fixture.campaign["artifact_roles"]["auxiliary"]["nsr_accounting"] = "f"*64
                if kind == "immutable-object":
                    fixture.accounting_image.chmod(0o600); fixture.accounting_image.write_bytes(b"def public_pressure_accounting(value): return value")
                fixture.seal()
                with fixture.mocks(),self.assertRaises(c.Refused): c.preflight(fixture.args,historical=True)
                self.assertEqual(fixture.calls,[])
                self.assertNotIn(fixture.root/"scripts/cec-nsr-accounting.py",fixture.loaded_modules)

    def test_real_maintained_store_selects_verified_immutable_accounting(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); artifacts = nsr.module(ROOT/"scripts/cec_artifacts.py","campaign_real_store_test")
            root = fixture.local/"actual-test-store"; store = artifacts.Store(root,free_margin=0)
            source = fixture.root/"scripts/cec-nsr-accounting.py"
            bundle_id = store.publish_build({"nsr_accounting":source},dict(source_manifest=fixture.source))
            _,build = store.select(bundle_id)
            declaration = copy.deepcopy(fixture.campaign)
            declaration["auxiliary_artifact_build"] = bundle_id
            declaration["artifact_roles"]["auxiliary"] = {key:row["sha256"] for key,row in build["roles"].items()}
            context = dict(repository=fixture.root,nsr=nsr,campaign=declaration)
            before = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
            with patch.dict(c.os.environ,{"CEC_ARTIFACT_STORE":str(root)}): c.bind_accounting(context)
            self.assertEqual(context["store"].root,root)
            expected = store.object(build["roles"]["nsr_accounting"]["sha256"])
            self.assertEqual(Path(context["accounting"].__file__),expected)
            self.assertEqual(sorted(str(path.relative_to(root)) for path in root.rglob("*")),before)
            projection = context["accounting"].public_pressure_accounting(fixture.result(17,completed=23)["pressure_accounting"])
            self.assertEqual(projection["original_completed_unique"],23)
            self.assertEqual(projection["original_terminal_populations"]["TIMED_OUT"],977)

    def test_nonpressure_missing_payments_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context(); path = fixture.native_result(1,completed=99)
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PAYMENT_POPULATION"): c.verify_result(context,1,path)

    def test_missing_counters_scanner_cleanup_or_hash_cannot_pass(self):
        for key,value in (("counter_status","INCOMPLETE"),("endpoints_complete",False),("privacy_status","NOT_RUN"),
                ("cleanup","FAIL"),("owned_survivors",None),("completed_unique",None),("campaign_plan_sha256","f"*64)):
            with tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory)); context = fixture.context(); path = fixture.native_result(1)
                result = fixture.result(1); result[key] = value; fixture.write(path,result)
                with self.assertRaises(c.Refused): c.verify_result(context,1,path)

    def test_terminal_partition_and_missing_timer_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context(); path = fixture.native_result(1)
            result = fixture.result(1); result["terminal_populations"]["TIMED_OUT"] = 1; fixture.write(path,result)
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_TERMINAL_ACCOUNTING"): c.verify_result(context,1,path)
            result = fixture.result(1); result["timers"].pop(); fixture.write(path,result)
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_TIMER_READBACK"): c.verify_result(context,1,path)

    def test_pass_result_without_actual_finished_matching_attempt_is_refused(self):
        for kind in ("missing","hash","campaign","unfinished"):
            with tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory)); context = fixture.context(); path = fixture.native_result(1)
                ledger_path = fixture.local/"attempts.json"; ledger = json.loads(ledger_path.read_text())
                if kind == "missing": ledger["attempts"] = []
                if kind == "hash": ledger["attempts"][0]["result_sha256"] = "f"*64
                if kind == "campaign": ledger["attempts"][0]["campaign_plan_sha256"] = "f"*64
                if kind == "unfinished": del ledger["attempts"][0]["finished_ns"]
                fixture.write(ledger_path,ledger)
                with self.assertRaisesRegex(c.Refused,"CAMPAIGN_ACTUAL_ATTEMPT_BINDING"):
                    c.verify_result(context,1,path)


class ExecutionTests(unittest.TestCase):
    def execute(self,fixture,index,exit_code=0,result_status="PASS",mutate_plan=False,spawn_signal=False,context=None):
        context = fixture.context() if context is None else context
        if not context["state_path"].parent.exists(): context["state_path"].parent.mkdir(mode=0o700)
        context["state_path"].mkdir(mode=0o700,exist_ok=True)
        owner = self; fixture.argv = None
        class Child:
            def __init__(self,argv,**kwargs):
                fixture.argv = argv; self.returncode = None
                owner.assertTrue(kwargs["start_new_session"])
                owner.assertNotIn("shell",kwargs)
                fixture.native_result(index,status=result_status)
                if spawn_signal: c.signal.getsignal(c.signal.SIGTERM)(c.signal.SIGTERM,None)
            def wait(self):
                fixture.waited = True
                if mutate_plan:
                    path = Path(fixture.campaign["runs"][index-1]["plan_path"]); path.write_text(path.read_text()+"\n")
                self.returncode = exit_code; return exit_code
            def poll(self): return self.returncode
            def send_signal(self,number):
                if not spawn_signal: raise AssertionError("completed child must not be signaled")
                fixture.signals = getattr(fixture,"signals",[])+[number]
        with fixture.mocks(),patch.object(c.subprocess,"Popen",Child): record = c.execute_one(context,index)
        return context,record

    def test_exact_argv_one_call_sidecars_and_native_result_hash_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context,record = self.execute(fixture,1)
            self.assertEqual(record["status"],"PASS")
            self.assertEqual(fixture.argv,c.runner_argv(context,1))
            intent_path,finish_path = c.sidecars(context,1)
            self.assertEqual(record["intent_sha256"],c.digest(intent_path))
            self.assertEqual(record["native_result_sha256"],c.digest(Path(fixture.campaign["runs"][0]["run_dir"])/"evidence/nsr/result.json"))
            self.assertEqual(json.loads(finish_path.read_text())["native_result"]["completed_unique"],100)
            with fixture.mocks(): self.assertEqual(c.completed_prefix(context),1)

    def test_no_retry_or_overwrite_failed_row(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context,record = self.execute(fixture,1,exit_code=1,result_status="FAIL")
            self.assertEqual(record["status"],"FAIL")
            self.assertEqual(record["native_result"]["status"],"FAIL")
            self.assertEqual(record["native_result_unavailable_reason"],"RETAINED_TERMINAL_RESULT_NOT_CAMPAIGN_PASS")
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PREVIOUS_RUN_FAILED"): c.completed_prefix(context)
            with fixture.mocks(),self.assertRaises(c.Refused): c.execute_one(context,1)

    def test_mutation_during_actual_run_stays_failed_without_rewriting_native_result(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context,record = self.execute(fixture,1,mutate_plan=True)
            self.assertEqual(record["status"],"FAIL")
            self.assertEqual(record["failure_code"],"CAMPAIGN_RUN_PLAN_CHANGED")
            native = Path(fixture.campaign["runs"][0]["run_dir"])/"evidence/nsr/result.json"
            self.assertEqual(json.loads(native.read_text())["status"],"PASS")

    def test_all_stops_on_first_failure_no_automatic_second_run(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context(); fixture.args.all = True
            with fixture.mocks(),patch.object(c,"execute_one",return_value={"status":"FAIL","failure_code":"DECLARED_FAILURE"}) as execute,\
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(c.run_campaign(fixture.args,context),1)
                self.assertEqual(execute.call_count,1)
                self.assertEqual(execute.call_args.args[1],1)

    def test_index_cannot_skip_previous_declared_run(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context(); fixture.args.index = 2
            with fixture.mocks(),patch.object(c,"execute_one") as execute:
                with self.assertRaisesRegex(c.Refused,"CAMPAIGN_NEXT_DECLARED_INDEX_REQUIRED"): c.run_campaign(fixture.args,context)
                execute.assert_not_called()

    def test_interrupted_intent_cannot_automatically_continue(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context = fixture.context(); context["state_path"].mkdir(parents=True,mode=0o700)
            intent,_ = c.sidecars(context,1); fixture.write(intent,{"status":"RUNNING"})
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_INTERRUPTED_OR_OUT_OF_ORDER"): c.completed_prefix(context)

    def test_signal_during_spawn_reaches_new_child_and_retains_failed_call(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory)); context,record = self.execute(fixture,1,spawn_signal=True)
            self.assertEqual(fixture.signals,[c.signal.SIGINT])
            self.assertTrue(fixture.waited)
            self.assertEqual(record["status"],"FAIL")
            self.assertEqual(record["failure_code"],"CAMPAIGN_CANCELLED")
            with self.assertRaisesRegex(c.Refused,"CAMPAIGN_PREVIOUS_RUN_FAILED"): c.completed_prefix(context)

    def test_completed_sidecar_clock_or_counts_cannot_be_reinterpreted(self):
        for kind in ("clock","counts"):
            with tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory)); context,record = self.execute(fixture,1)
                _,path = c.sidecars(context,1); value = json.loads(path.read_text())
                if kind == "clock": value["clock"] = c.CLOCKS["driver_actions"]
                if kind == "counts": value["native_result"]["completed_unique"] = 101
                fixture.write(path,value)
                with self.assertRaises(c.Refused): c.completed_prefix(context)


class RevisionTests(unittest.TestCase):
    def setup_revision(self,root):
        fixture = Fixture(root); runner = ExecutionTests(); context = fixture.context()
        runner.execute(fixture,1,context=context); runner.execute(fixture,2,context=context)
        runner.execute(fixture,3,context=context,exit_code=1,result_status="FAIL")
        parent_path,parent_sha = fixture.campaign_path,fixture.args.campaign_plan_sha256
        originals = [Path(fixture.campaign["runs"][i]["run_dir"])/"evidence/nsr/result.json" for i in (0,1)]
        original_bytes = [path.read_bytes() for path in originals]
        fixture.campaign = copy.deepcopy(fixture.campaign)
        fixture.campaign["campaign_id"] = "synthetic-revision-1"
        fixture.campaign["revision"] = dict(parent_campaign_path=str(parent_path),parent_campaign_sha256=parent_sha,
            retained_prefix_count=2,failed_attempt_id="NSR-03",reason="DIAGNOSED_TRANSIENT_PROCESS_FAILURE")
        fixture.rows[2] = {**fixture.rows[2],"replacement_for":"NSR-03","repair_reason":"DIAGNOSED_TRANSIENT_PROCESS_FAILURE"}
        new_plan = fixture.local/"plan-03-replacement.json"; fixture.write(new_plan,fixture.rows[2])
        fixture.campaign["runs"][2].update(plan_path=str(new_plan),plan_sha256=c.digest(new_plan),run_dir=str(fixture.local/"run-03-replacement"))
        fixture.campaign_path = fixture.local/"campaign-plan-revision.json"; fixture.seal()
        return fixture,originals,original_bytes,parent_path,parent_sha

    def test_partial_campaign_one_diagnosed_failure_retains_prefix_and_uses_repair_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture,originals,original_bytes,parent_path,parent_sha = self.setup_revision(Path(directory))
            fixture.calls.clear()
            with fixture.mocks(): context = c.preflight(fixture.args)
            self.assertEqual(context["completed_prefix"],2)
            self.assertEqual(len(fixture.calls),22)
            self.assertTrue(all(args.run_dir not in [str(path.parents[2]) for path in originals] for args in fixture.calls))
            ledger = json.loads((fixture.local/"attempts.json").read_text())
            self.assertEqual(len(ledger["attempts"]),3)
            runner = ExecutionTests(); _,record = runner.execute(fixture,3,context=context)
            self.assertEqual(record["status"],"PASS")
            self.assertEqual(record["native_result"]["attempt_id"],"NSR-04")
            ledger = json.loads((fixture.local/"attempts.json").read_text())
            self.assertEqual(ledger["attempts"][-1]["allocation_bucket"],"repair")
            self.assertEqual(ledger["attempts"][-1]["campaign_plan_sha256"],fixture.args.campaign_plan_sha256)
            self.assertEqual([path.read_bytes() for path in originals],original_bytes)
            self.assertEqual(c.digest(parent_path),parent_sha)
            with fixture.mocks(): resumed = c.preflight(fixture.args,allow_completed=True)
            self.assertEqual(resumed["completed_prefix"],3)

    def test_edited_original_prefix_refuses_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture,originals,*_ = self.setup_revision(Path(directory))
            result = json.loads(originals[0].read_text()); result["completed_unique"] = 99; fixture.write(originals[0],result)
            with fixture.mocks(),self.assertRaises(c.Refused): c.preflight(fixture.args)

    def test_original_prefix_mutation_after_preflight_is_rechecked_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture,originals,*_ = self.setup_revision(Path(directory))
            with fixture.mocks(): context = c.preflight(fixture.args)
            original = originals[0].read_text(); originals[0].write_text(original+"\n")
            with fixture.mocks(),self.assertRaises(c.Refused): c.verify_seal(context)

    def test_source_family_or_original_failed_result_change_refuses_revision(self):
        for kind in ("family","failed-result","source-input"):
            with tempfile.TemporaryDirectory() as directory:
                fixture,originals,_,parent_path,_ = self.setup_revision(Path(directory))
                if kind == "family":
                    fixture.campaign["offering"]["selection_note"] = "Changed selection declaration"
                    fixture.seal()
                if kind == "failed-result":
                    failed = fixture.local/"run-03/evidence/nsr/result.json"; failed.write_text(failed.read_text()+"\n")
                if kind == "source-input":
                    original_plan = fixture.local/"plan-01.json"; original_plan.write_text(original_plan.read_text()+"\n")
                with fixture.mocks(),self.assertRaises(c.Refused): c.preflight(fixture.args)

    def test_replacement_requires_the_actual_failed_attempt_and_fresh_path(self):
        for kind in ("passed-attempt","reused-path","changed-workload"):
            with tempfile.TemporaryDirectory() as directory:
                fixture,*_ = self.setup_revision(Path(directory))
                if kind == "passed-attempt":
                    fixture.campaign["revision"]["failed_attempt_id"] = "NSR-01"
                    fixture.rows[2]["replacement_for"] = "NSR-01"
                if kind == "reused-path": fixture.campaign["runs"][2]["run_dir"] = str(fixture.local/"run-03")
                if kind == "changed-workload": fixture.rows[2]["action_deadline_seconds"] = 200
                path = Path(fixture.campaign["runs"][2]["plan_path"]); fixture.write(path,fixture.rows[2])
                fixture.campaign["runs"][2]["plan_sha256"] = c.digest(path); fixture.seal()
                with fixture.mocks(),self.assertRaises(c.Refused): c.preflight(fixture.args)


class MethodologyRevisionTests(unittest.TestCase):
    """Block/origin checks after the separately tested frozen-source precondition."""
    def case(self,root):
        fixture=Fixture(root);context=fixture.context()
        fixture.campaign["source"]["dirty_status_sha256"]=hashlib.sha256(b"").hexdigest()
        fixture.campaign["offering"]["pressure_arrival_interval_ms"]=250
        for index in range(16,20):
            fixture.rows[index].update(count=480,arrival_interval_ms=250,offered_interval_ms=120000)
            path=Path(fixture.campaign["runs"][index]["plan_path"]);fixture.write(path,fixture.rows[index])
            fixture.campaign["runs"][index]["plan_sha256"]=c.digest(path)
        decision=fixture.local/"synthetic-original-decision.json"
        fixture.write(decision,dict(schema="cec-nsr-measured-discovery-decision-v4",
            selected_intervals={},evidence=[],pressure_policy={}))
        fixture.campaign["discovery_evidence"].append(dict(path=str(decision),sha256=c.digest(decision)))
        fixture.seal();old=copy.deepcopy(fixture.campaign);original_plans=copy.deepcopy(fixture.rows)
        old_sha=fixture.args.campaign_plan_sha256;state=fixture.local/"campaigns"/old_sha
        state.parent.mkdir(mode=0o700);state.mkdir(mode=0o700)
        parent=dict(campaign=old,campaign_sha256=old_sha,campaign_path=fixture.campaign_path,plans=original_plans,
            local=fixture.local,state_path=state,completed_prefix=18,failed_index=19,
            methodology_original_pins=[(fixture.campaign_path,old_sha)],
            accounting=types.SimpleNamespace(public_pressure_experiment_accounting=lambda value:value))
        ledger=dict(schema="cec-nsr-attempt-ledger-v1",maximum_initializer_attempts=64,historical_ledgers_reset=False,
            allocation=dict(capacity_spendability=6,formal=24,repair=15),attempts=[dict(attempt_id=f"NSR-{n:02}") for n in range(1,51)])
        evidence=dict(superseded_results=[])
        for index in (17,18,19):
            row,plan=old["runs"][index-1],original_plans[index-1];identity=f"NSR-{index+34:02}"
            raw=fixture.result(index);raw.update(attempt_id=identity,campaign_plan_sha256=old_sha,
                pressure_classification=dict(classification="NOT_ESTABLISHED" if index == 19 else "PRESSURE"))
            raw["pressure_accounting"]=dict(status="PASS",mode=row["mode"],planned=480,
                original_completed_unique=raw["completed_unique"],original_terminal_populations=raw["terminal_populations"])
            result=Path(row["run_dir"])/"evidence/nsr/result.json";fixture.write(result,raw)
            finish=state/f"run-{index:02}-result.json"
            projection={key:raw[key] for key in ("status","attempt_id","completed_unique","cleanup",
                "owned_survivors","privacy_status","verified_replay","counter_status")}
            fixture.write(finish,dict(status="FAIL" if index == 19 else "PASS",exit_code=0,
                failure_code="CAMPAIGN_PRESSURE_ARM_NOT_EVALUABLE" if index == 19 else None,
                native_result_sha256=c.digest(result),native_result=projection))
            evidence["superseded_results"].append(dict(index=index,attempt_id=identity,
                native_result=dict(path=str(result),sha256=c.digest(result)),campaign_result=dict(path=str(finish),sha256=c.digest(finish))))
            ledger["attempts"].append(dict(status="PASS",attempt_id=identity,stage="formal",cell="F5",mode=row["mode"],
                repetition=row["repetition"],logical_id=plan["logical_id"],run_directory=row["run_dir"],
                campaign_plan_sha256=old_sha,plan_sha256=row["plan_sha256"],source_head=old["source"]["head"],
                artifact_build=old["native_artifact_build"],auxiliary_build=old["auxiliary_artifact_build"],
                result_sha256=c.digest(result),allocation_bucket="formal",boot_id=BOOT,started_ns=1,finished_ns=2))
        fixture.write(fixture.local/"attempts.json",ledger)
        pin=dict(path=str(fixture.local/"repair-evidence.json"),sha256="d"*64)
        fixture.campaign=copy.deepcopy(old);fixture.campaign["campaign_id"]="synthetic-whole-f5-revision"
        fixture.campaign["revision"]=dict(parent_campaign_path=str(parent["campaign_path"]),parent_campaign_sha256=old_sha,
            retained_prefix_count=16,failed_attempt_id="NSR-53",reason="NATIVE_MEMPOOL_BRACKET_ACQUISITION_REPAIR",
            kind="F5_ACQUISITION_BLOCK_V1",repair_evidence=pin,superseded_attempt_ids=["NSR-51","NSR-52","NSR-53"])
        evidence["fresh_suffix"]=[]
        for index in range(17,25):
            plan=fixture.rows[index-1];plan["logical_id"]="forward-"+plan["logical_id"]
            if index <= 19:plan.update(methodology_replacement_for=f"NSR-{index+34:02}",methodology_repair_evidence=pin)
            path=fixture.local/f"forward-plan-{index:02}.json";fixture.write(path,plan)
            row=fixture.campaign["runs"][index-1];row.update(plan_path=str(path),plan_sha256=c.digest(path),run_dir=str(fixture.local/f"forward-run-{index:02}"))
            evidence["fresh_suffix"].append(dict(index=index,run_directory=row["run_dir"],
                plan={key:value for key,value in plan.items() if key != "methodology_repair_evidence"}))
        fixture.campaign_path=fixture.local/"forward-campaign.json";fixture.seal()
        # The unit below checks the revision block after a frozen-parent precondition.
        # Keep the ordinary preflight above; synthetic authority has no sealed files.
        context.update(campaign=fixture.campaign,campaign_path=fixture.campaign_path,
            campaign_sha256=fixture.args.campaign_plan_sha256,plans=fixture.rows,
            state_path=fixture.local/"campaigns"/fixture.args.campaign_plan_sha256)
        return fixture,context,parent,evidence

    def test_whole_f5_revision_retains_only_literal16_and_original_dual_outcomes(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture,context,parent,evidence=self.case(Path(directory))
            before=[Path(row["native_result"]["path"]).read_bytes() for row in evidence["superseded_results"]]
            c.validate_structure(context["campaign"],nsr);c.validate_run_plans(context["campaign"],context["plans"],nsr)
            with patch.object(c,"methodology_evidence",return_value=evidence):c.validate_methodology_revision(context,parent)
            self.assertEqual(context["retained_prefix"],16);self.assertIs(context["parent_context"],parent)
            self.assertEqual(before,[Path(row["native_result"]["path"]).read_bytes() for row in evidence["superseded_results"]])
            self.assertEqual([row["mode"] for row in context["campaign"]["runs"][16:20]],list(c.MODES)+list(reversed(c.MODES)))
            self.assertTrue(all(not c.sidecars(context,index)[1].exists() for index in range(1,17)))

    def test_whole_f5_revision_refuses_arbitrary_prefix_workload_outcome_and_duplicate_consumption(self):
        for fault in ("prefix","workload","reused-path","native-status","campaign-status","duplicate"):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                fixture,context,parent,evidence=self.case(Path(directory))
                if fault == "prefix":context["campaign"]["runs"][0]["run_dir"]+="-changed"
                if fault == "workload":context["plans"][20]["action_deadline_seconds"]+=1
                if fault == "reused-path":context["campaign"]["runs"][16]["run_dir"]=parent["campaign"]["runs"][16]["run_dir"]
                if fault in ("native-status","campaign-status"):
                    pin=evidence["superseded_results"][-1]["native_result" if fault == "native-status" else "campaign_result"]
                    value=nsr.read(pin["path"]);value["status"]="FAIL" if fault == "native-status" else "PASS"
                    fixture.write(Path(pin["path"]),value);pin["sha256"]=c.digest(pin["path"])
                if fault == "duplicate":
                    ledger=nsr.read(fixture.local/"attempts.json")
                    ledger["attempts"] += [dict(methodology_replacement_for="NSR-51",allocation_purpose="F5_ACQUISITION_BLOCK_V1")]*2
                    fixture.write(fixture.local/"attempts.json",ledger)
                with patch.object(c,"methodology_evidence",return_value=evidence),self.assertRaises(c.Refused):
                    c.validate_methodology_revision(context,parent)

    def test_methodology_normalization_preserves_default_plan_ledger_and_worker_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            source=(ROOT/"scripts/cec-nsr.py").read_text();base=Path(directory)/"base.py";base.write_text(source)
            expected=c.methodology_harness_ast(base)
            for name in ("validate_plan(plan)","worker(args)"):
                mutated=Path(directory)/"changed.py";mutated.write_text(source.replace("def "+name+":","def "+name+":\n    pass",1))
                self.assertNotEqual(c.methodology_harness_ast(mutated),expected)
            mutated=Path(directory)/"changed.py";mutated.write_text(source.replace("def start(self, plan, identity, run):",
                "def start(self, plan, identity, run):\n        pass",1))
            with self.assertRaisesRegex(c.Refused,"F5_REPAIR_LEDGER_START_CHANGED"):c.methodology_harness_ast(mutated)


class RetainedNative54Tests(unittest.TestCase):
    """Original native identity and workflow transitions; no native execution.

    The separately qualified source/immutable-object resolver is the fixture
    boundary. The complete held-history adjudication function runs here.
    """
    def case(self,root):
        fixture=Fixture(root);context=fixture.context()
        origin=dict(context);origin["campaign"]=copy.deepcopy(fixture.campaign)
        origin["plans"]=copy.deepcopy(context["plans"])
        origin["campaign_path"]=fixture.local/"original-campaign.json"
        origin["campaign_sha256"]="4ae17808ab4b4e4bc4c166022403622771bb3bb738e7d925d0e4a91aa2ed2647"
        origin["state_path"]=fixture.local/"campaigns"/origin["campaign_sha256"]
        plan=origin["plans"][16];plan.update(count=480,arrival_interval_ms=250,offered_interval_ms=120000)
        origin["campaign"]["runs"][16]["run_dir"]=str(fixture.local/"held-native54")
        origin["campaign"]["runs"][16]["plan_path"]=str(fixture.local/"held-native54-plan.json")
        bad_command=fixture.local/"original-qualification-last.json";fixture.write(bad_command,{"status":"PASS"})
        bad_pin=dict(path=str(bad_command),sha256=c.digest(bad_command))
        qualification=fixture.local/"original-qualification.json";fixture.write(qualification,{"commands":[bad_pin]})
        authority=fixture.local/"original-authority.json"
        fixture.write(authority,{"qualification":dict(path=str(qualification),sha256=c.digest(qualification))})
        authority_pin=dict(path=str(authority),sha256=c.digest(authority))
        plan.update(methodology_replacement_for="NSR-51",methodology_repair_evidence=authority_pin)
        fixture.write(Path(origin["campaign"]["runs"][16]["plan_path"]),plan)
        origin["campaign"]["runs"][16]["plan_sha256"]=c.digest(Path(origin["campaign"]["runs"][16]["plan_path"]))
        origin["campaign"]["revision"]={"repair_evidence":authority_pin}
        context["campaign"]["runs"][16]=copy.deepcopy(origin["campaign"]["runs"][16])
        context["plans"][16]=copy.deepcopy(plan)
        for index in range(18,25):
            context["campaign"]["runs"][index-1]["run_dir"]=str(fixture.local/f"new-run-{index:02}")
            context["campaign"]["runs"][index-1]["plan_path"]=str(fixture.local/f"new-plan-{index:02}.json")
        native=Path(origin["campaign"]["runs"][16]["run_dir"])/"evidence/nsr/result.json"
        projection=dict(status="PASS",attempt_id="NSR-54",completed_unique=480,cleanup="STOPPED",
            owned_survivors=0,privacy_status="PASS",verified_replay="PASS",counter_status="PASS")
        raw=dict(projection,planned=480,host_preflight={"formal_methodology":{"methodology_repair_evidence":bad_pin}},
            pressure_classification=dict(classification="STABLE_AT_TESTED_RATE",trend_phase_coverage_complete=True,
                fixed_drain_reconciled=True))
        fixture.write(native,raw)
        intent,finish=c.sidecars(origin,17)
        fixture.write(intent,{"argv":c.runner_argv(origin,17)})
        fixture.write(finish,dict(status="FAIL",exit_code=0,failure_code="F5_REPAIR_FOREIGN_CONSUMPTION",
            native_result_unavailable_reason=None,native_result=projection,
            native_result_sha256="8460c3551c30cfa71850d97840522568fb1dbfcbaeeec37b8be1e6796869e526"))
        ledger_row=dict(attempt_id="NSR-54",status="PASS",allocation_bucket="capacity_spendability",
            allocation_purpose="F5_ACQUISITION_BLOCK_V1",methodology_replacement_for="NSR-51",
            methodology_repair_evidence=bad_pin)
        ledger_path=fixture.local/"attempts.json";ledger=json.loads(ledger_path.read_bytes())
        ledger["attempts"]=[ledger_row];fixture.write(ledger_path,ledger)
        snapshot=fixture.local/"native54-row.json";fixture.write(snapshot,ledger_row)
        preflight=fixture.local/"formal-v21-preparation-v1/root-preflight-result.json"
        pref_command=fixture.local/"formal-v21-preparation-v1/root-preflight-command.json"
        fixture.write(pref_command,dict(cwd=str(root),argv=["python3","-B",str(root/"scripts/cec-nsr-campaign.py"),
            "preflight","--repository",str(root),"--campaign-plan",str(origin["campaign_path"]),
            "--campaign-plan-sha256",origin["campaign_sha256"]]))
        pref_output=fixture.local/"formal-v21-preparation-v1/root-preflight.stdout"
        fixture.write(pref_output,dict(status="PASS",campaign_plan_sha256=origin["campaign_sha256"],
            validated_runs=24,initializer_invoked=False))
        fixture.write(preflight,dict(schema="cec-nsr-root-campaign-preflight-result-v21",exit_code=0,timed_out=False,
            source_manifest_unchanged=True,ledger_unchanged=True,fresh_native_initializer_attempts=0,
            stdout_sha256=c.digest(pref_output)))
        preflight_pin=dict(path=str(preflight),sha256=c.digest(preflight))
        command=fixture.local/"formal-v21-matrix-01-command.json"
        fixture.write(command,dict(campaign_plan_sha256=origin["campaign_sha256"],preflight_result=preflight_pin,
            preflight_command=dict(path=str(pref_command),sha256=c.digest(pref_command)),
            preflight_output=dict(path=str(pref_output),sha256=c.digest(pref_output)),
            harness_sha256=origin["campaign"]["runner_sha256"],campaign_executor_sha256=origin["campaign"]["executor_sha256"],
            argv=["python3","-B",str(root/"scripts/cec-nsr-campaign.py"),"run","--repository",str(root),
                "--campaign-plan",str(origin["campaign_path"]),"--campaign-plan-sha256",origin["campaign_sha256"],"--all"]))
        root_result=fixture.local/"formal-v21-matrix-01-result.json"
        fixture.write(root_result,dict(exit_code=1,cancelled=False,campaign_plan_sha256=origin["campaign_sha256"]))
        current_authority=fixture.local/"current-authority.json"
        fixture.write(current_authority,{"final_build_manifests":{}})
        evidence=dict(schema="cec-nsr-native54-ledger-reference-adjudication-v1",original_build_manifests={},final_build_manifests={})
        paths={"original_campaign":origin["campaign_path"],"original_plan":Path(origin["campaign"]["runs"][16]["plan_path"]),
            "original_native_result":native,"original_intent":intent,"original_failure":finish,"original_ledger_row":snapshot,
            "original_root_command":command,"original_root_result":root_result,"original_root_preflight":preflight}
        fixture.write(origin["campaign_path"],origin["campaign"])
        forced={native:"8460c3551c30cfa71850d97840522568fb1dbfcbaeeec37b8be1e6796869e526",
            finish:"5cf413e8f3cdc7a39e3ed2b639cadd9c51857227eecb5535103d36d585764509",
            intent:"7a339b03c5dde23b5fdef4c6bbd05414a1991e2d680c9962be4d148d0cd4f9e2",
            snapshot:"534f1bae95b63207875c266396b1e5fe1d324797439d392445341d9971c5a83e"}
        digest=c.digest
        for key,path in paths.items():evidence[key]=dict(path=str(path),sha256=forced.get(path,digest(path)))
        receipt=fixture.local/"adjudication-input.json";fixture.write(receipt,evidence)
        context["campaign"]["revision"]={"kind":"F5_ACQUISITION_BLOCK_V1",
            "repair_evidence":dict(path=str(current_authority),sha256=digest(current_authority)),
            "native_adjudication":dict(path=str(receipt),sha256=digest(receipt))}
        calls=[]
        origin["frozen_executor"]=types.SimpleNamespace(verify_result=lambda selected,index,path:
            (calls.append((selected,index,path)) or copy.deepcopy(projection)))
        return fixture,context,origin,paths,forced,digest,calls

    def adjudicate(self,case):
        fixture,context,origin,paths,forced,digest,calls=case
        with patch.object(c,"native54_source_context",return_value=origin), \
                patch.object(c,"digest",side_effect=lambda path:forced.get(Path(path),digest(path))):
            return c.retained_native54(context)

    def test_retained_native_pass_is_distinct_from_old_failure_and_uses_original_verifier(self):
        with tempfile.TemporaryDirectory() as directory:
            case=self.case(Path(directory));fixture,context,origin,paths,_,_,calls=case
            before={key:path.read_bytes() for key,path in paths.items()}
            row=self.adjudicate(case)
            self.assertEqual(row["methodology_replacement_for"],"NSR-51")
            self.assertEqual(context["native_adjudication"]["status"],"PASS")
            self.assertEqual(context["native_adjudication"]["original_campaign_status"],"FAIL")
            self.assertIs(context["native_adjudication_origin"],origin)
            self.assertEqual(calls,[(origin,17,paths["original_native_result"])])
            self.assertEqual(before,{key:path.read_bytes() for key,path in paths.items()})
            self.assertFalse(any(c.sidecars(context,index)[1].exists() for index in range(1,18)))

    def test_retained_native_refuses_wrong_badpin_foreign_plan_failure_and_duplicate_ledger(self):
        for fault in ("badpin","origin-plan","failure","duplicate","reused-future-path","pressure"):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                case=self.case(Path(directory));fixture,context,origin,paths,_,_,_=case
                if fault == "badpin":
                    raw=json.loads(paths["original_native_result"].read_bytes())
                    raw["host_preflight"]["formal_methodology"]["methodology_repair_evidence"]={"path":"/bad","sha256":"0"*64}
                    fixture.write(paths["original_native_result"],raw)
                elif fault == "origin-plan":context["plans"][16]["count"]-=1
                elif fault == "failure":
                    raw=json.loads(paths["original_failure"].read_bytes());raw["failure_code"]="SOMETHING_ELSE"
                    fixture.write(paths["original_failure"],raw)
                elif fault == "duplicate":
                    path=fixture.local/"attempts.json";raw=json.loads(path.read_bytes());raw["attempts"]*=2;fixture.write(path,raw)
                elif fault == "reused-future-path":context["campaign"]["runs"][17]["run_dir"]=origin["campaign"]["runs"][16]["run_dir"]
                else:
                    raw=json.loads(paths["original_native_result"].read_bytes());raw["pressure_classification"]["fixed_drain_reconciled"]=False
                    fixture.write(paths["original_native_result"],raw)
                with self.assertRaises(c.Refused):self.adjudicate(case)
                self.assertNotIn("native_adjudication",context)

    def test_revision_transition_retains54_once_then_requires_exact55_and56(self):
        for consumed in range(4):
            with self.subTest(consumed=consumed),tempfile.TemporaryDirectory() as directory:
                fixture,context,parent,evidence=MethodologyRevisionTests().case(Path(directory))
                path=fixture.local/"attempts.json";ledger=json.loads(path.read_bytes())
                held=None
                for offset in range(consumed):
                    index=offset+17;row=context["campaign"]["runs"][index-1];plan=context["plans"][index-1]
                    item=dict(attempt_id=f"NSR-{offset+54:02}",allocation_bucket="capacity_spendability",
                        allocation_purpose="F5_ACQUISITION_BLOCK_V1",methodology_replacement_for=f"NSR-{offset+51:02}",
                        methodology_repair_evidence=context["campaign"]["revision"]["repair_evidence"],
                        campaign_plan_sha256=context["campaign_sha256"],plan_sha256=row["plan_sha256"],
                        run_directory=row["run_dir"],logical_id=plan["logical_id"],stage="formal",cell="F5",
                        mode=row["mode"],repetition=row["repetition"],source_head=context["campaign"]["source"]["head"],
                        artifact_build=context["campaign"]["native_artifact_build"],
                        auxiliary_build=context["campaign"]["auxiliary_artifact_build"])
                    if offset == 0:
                        item["methodology_repair_evidence"]={"path":"/original-last-qualification","sha256":"a"*64}
                        held=copy.deepcopy(item)
                    ledger["attempts"].append(item)
                fixture.write(path,ledger)
                if consumed:
                    context["campaign"]["revision"]["native_adjudication"]={"path":"/held-adjudication","sha256":"b"*64}
                with patch.object(c,"methodology_evidence",return_value=evidence), \
                        patch.object(c,"retained_native54",return_value=held):
                    c.validate_methodology_revision(context,parent)
                    self.assertEqual(context["retained_prefix"],17 if consumed else 16)
                    self.assertEqual(json.loads(path.read_bytes()),ledger)
                    if consumed >= 2:
                        ledger["attempts"][-1]["methodology_repair_evidence"]={"path":"/bad-new-authority","sha256":"c"*64}
                        fixture.write(path,ledger)
                        with self.assertRaisesRegex(c.Refused,"F5_REPAIR_FOREIGN_CONSUMPTION"):
                            c.validate_methodology_revision(context,parent)


if __name__ == "__main__": unittest.main()
