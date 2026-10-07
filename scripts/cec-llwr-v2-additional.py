#!/usr/bin/env python3
"""Source-only retained n4 T13 bridge: native faults and ordinary delivery DATA.

Root must precharge one continuation before execute. No initializer, __fork,
wallet copies, certificates, recovery construction, Resolve or wallet authority.
Three exact genuine Rust consumers independently verify all returned evidence.
Root supplies the external whole-run14400/cleanup150 owned watchdog.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve(strict=True)
COMMON = ROOT / "scripts/cec-llwr-recovery-candidate.py"
COMMON_SHA = "c5118c9ae43ed26574f1ce2377ea3ef6b6e51199fde2809fa0766de7104d8e37"
with COMMON.open("rb") as stream:
    if hashlib.file_digest(stream, "sha256").hexdigest() != COMMON_SHA:
        raise SystemExit("T13_REVIEWED_LIFECYCLE_HELPER_CHANGED")
spec = importlib.util.spec_from_file_location("llwr_t13_common", COMMON)
R = importlib.util.module_from_spec(spec); sys.modules[spec.name] = R; spec.loader.exec_module(R)
C = R.C; need = C.need; atomic_new = R.atomic_new
need(C.ROOT == ROOT, "T13_CANONICAL_CHECKOUT_REQUIRED")
WHOLE, CLEANUP, PHASE, FRAME, MAX_SEQUENCE = 14400, 150, 1800, 1048576, 16
FINALIZATION, PUBLICATION = 3540, 30
WORKLOAD = WHOLE - FINALIZATION - CLEANUP - PUBLICATION
MAX_TEST_IMAGE_BYTES = 1024**3
ROLES = ("hidden", "continuation", "extension")
ACTIONS = {"hold_checkpoint_quorum", "deliver_reserve", "deliver_publish", "heal_to_committed_seal_then_hold", "heal_checkpoint_quorum"}
SCHEMA = "cec-llwr-v2-additional-controller-v1"
HELPERS = ("scripts/cec-lab", "scripts/cec_artifacts.py", "scripts/cec-contention-recovery.py", "scripts/cec-recovery-convergence.py", "scripts/cec-net-exec.py", "crates/cec-lab/tests/native_sync_proxy.py")

def document(path, maximum=65536):
    return C.document(path, maximum)

def pin(path):
    return dict(path=str(path), sha256=C.digest(path))

def checked_test_image_size(size):
    need(type(size) is int and 1 <= size <= MAX_TEST_IMAGE_BYTES,
         "T13_ACTUAL_CONSUMER_PIN_BYTE_BOUND")
    return size

def checked_pin(value, parent=None, maximum=FRAME):
    need(type(value) is dict and set(value) == {"path", "sha256"} and C.HEX.fullmatch(value["sha256"] or ""), "T13_STRICT_PIN")
    path = Path(value["path"])
    if parent is not None: need(path.is_relative_to(parent) and path != parent, "T13_TRANSPORT_INPUT_SCOPE")
    raw = C.read(path, maximum)
    need(hashlib.sha256(raw).hexdigest() == value["sha256"], "T13_PIN_CHANGED")
    return path

def sources(consumer_source):
    path = Path(consumer_source)
    need(path.is_relative_to(ROOT / "crates/cec-wallet") and path.suffix == ".rs"
         and path.resolve(strict=True) == path, "T13_REAL_CONSUMER_SOURCE")
    inventory = R.compiled_source_inventory()
    pending = [ROOT/name for name in inventory if name.endswith(".rs")] + [path]
    inspected = set()
    literal = re.compile(r'include_(?:bytes|str)!\s*\(\s*"([^"\\]+)"\s*\)', re.MULTILINE)
    while pending:
        source = pending.pop()
        if source in inspected: continue
        inspected.add(source); text = source.read_text(); matches = list(literal.finditer(text))
        need(len(matches) == len(re.findall(r"include_(?:bytes|str)!\s*\(", text)), "T13_UNRESOLVED_EMBEDDED_INPUT")
        for match in matches:
            embedded = (source.parent / match[1]).resolve(strict=True)
            need(embedded.is_relative_to(ROOT) and embedded.is_file(), "T13_EMBEDDED_INPUT_SCOPE")
            inventory[str(embedded.relative_to(ROOT))] = C.digest(embedded)
            if embedded.suffix == ".rs": pending.append(embedded)
    return {**inventory, **{name:C.digest(ROOT / name) for name in HELPERS},
        str(COMMON.relative_to(ROOT)):COMMON_SHA, str(path.relative_to(ROOT)):C.digest(path)}

def phase_request(value, binding, role, sequence, phase_directory, run_directory):
    required = {"schema", "continuation_label", "role", "sequence", "action", "plan_sha256", "manifest_sha256", "network_id_hex", "config_hash_hex", "profile_id_hex"}
    optional = {"payment", "reserve", "tx_id_hex", "seal_id_hex"}
    need(type(value) is dict and required <= value.keys() and value.keys() <= required | optional, "T13_STRICT_REQUEST_FIELDS")
    need(value["schema"] == "cec-llwr-v2-phase-request-v1" and value["continuation_label"] == binding["attempt_id"]
         and value["role"] == role and type(value["sequence"]) is int and value["sequence"] == sequence
         and 1 <= sequence <= MAX_SEQUENCE and value["action"] in ACTIONS, "T13_REQUEST_ORDER")
    need(value["plan_sha256"] == binding["plan_sha256"] and value["manifest_sha256"] == binding["manifest_sha256"]
         and all(value[key] == binding[key] for key in ("network_id_hex", "config_hash_hex", "profile_id_hex")), "T13_REQUEST_CONTEXT")
    transport = run_directory / "evidence/recovery-convergence" / ("llwr-v2-" + role + "-transport-v1")
    action = value["action"]
    if action.startswith("deliver_"):
        checked_pin(value.get("payment"), transport, 10000)
        need(C.HEX.fullmatch(value.get("tx_id_hex") or ""), "T13_PUBLIC_TX_ID")
        if action == "deliver_publish": checked_pin(value.get("reserve"), transport, 1024)
        else: need(value.get("reserve") is None, "T13_RESERVE_HAS_NO_CERTIFICATE")
        need(value.get("seal_id_hex") is None, "T13_ORDINARY_NO_SEAL")
    elif action == "heal_to_committed_seal_then_hold":
        need(C.HEX.fullmatch(value.get("seal_id_hex") or ""), "T13_EXPECTED_SEAL_ID")
        need(all(value.get(key) is None for key in ("payment", "reserve", "tx_id_hex")), "T13_SEAL_OBSERVATION_ONLY")
    else:
        need(all(value.get(key) is None for key in optional), "T13_FAULT_NO_PAYMENT_AUTHORITY")
    return value

def ledger_check(value, ledger, plan_sha, invoked=False):
    rows = ledger.get("attempts", [])
    need(ledger.get("goal") == "CEC-LLWR-v1.0" and ledger.get("current_phase") == "G5", "T13_CURRENT_GOAL_PHASE")
    ids = [row.get("attempt_id") for row in rows]
    need(all(type(item) is str for item in ids) and len(set(ids)) == len(ids), "T13_UNIQUE_ATTEMPTS")
    counts = {kind:sum(row.get("kind") == kind for row in rows) for kind in ("fresh_initialization", "retained_continuation")}
    need(counts["fresh_initialization"] <= 12 and counts["retained_continuation"] <= 16 and sum(counts.values()) == len(rows), "T13_NATIVE_BUDGET")
    need(ledger.get("budget", {}).get("max_fresh_network_initializations") == 12 and ledger.get("budget", {}).get("max_retained_network_continuations") == 16, "T13_BUDGET_BINDING")
    matching = [row for row in rows if row["attempt_id"] == value["attempt_id"]]
    need(len(matching) == 1, "T13_PREDECLARED_CONTINUATION_REQUIRED")
    row = matching[0]
    need(row.get("kind") == "retained_continuation" and row.get("end") is None
         and row.get("outcome") in ({"CONTINUATION_INVOKED"} if invoked else {"NOT_RUN", "CONTINUATION_INVOKED"})
         and row.get("prospective_plan", {}).get("plan_sha256") == plan_sha
         and row.get("state_identity", {}).get("run_directory") == value["run_directory"], "T13_PROSPECTIVE_CONTINUATION_BINDING")
    previous = [row for row in rows if row["attempt_id"] == value["previous_attempt_id"]]
    need(len(previous) == 1 and previous[0].get("end") is not None and previous[0].get("processes_reaped") is True
         and previous[0].get("state_identity", {}).get("run_directory") == value["run_directory"], "T13_PRIOR_TERMINAL_REAPED_STATE")
    return row

def declaration(args):
    run = R.path_under_local(args.run_dir)
    lab = C.module(ROOT/"scripts/cec-lab", "llwr_t13_plan_lab")
    original = lab.Run(run)
    output = run / "evidence" / args.attempt_id
    need(re.fullmatch(r"B1-N4-[0-9]{2}-T13-cont[0-9]{2}", args.attempt_id or ""), "T13_EXACT_CONTINUATION_ID")
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}", args.previous_attempt_id or ""), "T13_PREVIOUS_ATTEMPT_ID")
    for value in (args.runtime_build, args.fault_build, args.candidate_build): need(C.HEX.fullmatch(value or ""), "T13_EXACT_BUILD")
    need(re.fullmatch(r"llwr_[a-z0-9_]{1,64}", args.consumer_role or ""), "T13_EXACT_CONSUMER_ROLE")
    return dict(schema=SCHEMA, goal="CEC-LLWR-v1.0", phase="G5", status="NOT_RUN", cell="T13", arm="B1",
        attempt_id=args.attempt_id, previous_attempt_id=args.previous_attempt_id,
        run_directory=str(run), output_directory=str(output), runtime_build=args.runtime_build,
        fault_build=args.fault_build, candidate_build=args.candidate_build, consumer_role=args.consumer_role,
        consumer_source=str(args.consumer_source), source_sha256=sources(args.consumer_source), controller_sha256=C.digest(__file__),
        manifest_sha256=original.manifest_hash, network_plan_sha256=C.digest(run/"normalized-plan.json"),
        roles=list(ROLES), deadlines=dict(whole_seconds=WHOLE, cleanup_seconds=CLEANUP, phase_seconds=PHASE, action_seconds=300,
            native_verify_seconds=1800,closed_replay_seconds=1200,native_rejoin_floor_seconds=240,seal_observation_seconds=240,delivery_seconds=90,
            workload_seconds=WORKLOAD,finalization_seconds=FINALIZATION,publication_seconds=PUBLICATION),
        resources=dict(consumer_rayon_threads=2,consumer_environment_gomaxprocs=1,native_observer_gomaxprocs=2),
        native_manifest_resources=original.manifest["resources"], transport_targets=[1,2,3],
        fault_actions=sorted(ACTIONS), scope="DATA_only_native_fault_and_genuine_ordinary_delivery_Rust_independently_verifies_every_vote_and_CEC_transition",
        original_wallets_keys_genesis_signing_state_retained=True, initializer="FORBIDDEN",
        consumer_plans=[pin(path) for path in args.consumer_plan])

def checked_public_repository(config, original, plan, kind):
    # Each protected wallet keeps its own public repository. The sender-only
    # Rust selected repository field does not replace recipient ownership.
    need(kind in {"sender", "recipient"}, "T13_PUBLIC_REPOSITORY_KIND")
    expected = str(Path(original["wallet_dir"]) / "llwr-public-pages-v2")
    need(config.get("public_pages_v2") == expected
         and (kind != "sender" or expected == plan["public_directory"]),
         "T13_DERIVED_PUBLIC_REPOSITORY_UNCHANGED")

def preflight(args, invoked=False):
    value = document(args.plan,4*1024**2)
    need(value.get("schema") == SCHEMA and value.get("goal") == "CEC-LLWR-v1.0" and value.get("phase") == "G5"
         and value.get("roles") == list(ROLES) and value.get("initializer") == "FORBIDDEN"
         and value.get("transport_targets") == [1,2,3] and value.get("fault_actions") == sorted(ACTIONS)
         and value.get("controller_sha256") == C.digest(__file__) and value.get("source_sha256") == sources(value["consumer_source"])
         and value.get("original_wallets_keys_genesis_signing_state_retained") is True
         and value.get("deadlines") == dict(whole_seconds=WHOLE,cleanup_seconds=CLEANUP,phase_seconds=PHASE,action_seconds=300,
             native_verify_seconds=1800,closed_replay_seconds=1200,native_rejoin_floor_seconds=240,seal_observation_seconds=240,delivery_seconds=90,
             workload_seconds=WORKLOAD,finalization_seconds=FINALIZATION,publication_seconds=PUBLICATION)
         and value.get("resources") == dict(consumer_rayon_threads=2,consumer_environment_gomaxprocs=1,native_observer_gomaxprocs=2), "T13_FROZEN_SCENARIO_CHANGED")
    need(len(value["consumer_plans"]) == 3 and len({entry["path"] for entry in value["consumer_plans"]}) == 3, "T13_EXACT_THREE_EPISODES")
    ledger_check(value, document(args.attempt_ledger,4*1024**2), C.digest(args.plan), invoked)
    artifacts = C.module(ROOT/"scripts/cec_artifacts.py", "llwr_t13_artifacts"); store=artifacts.Store(C.STORE)
    runtime,fault,candidate = [store.select(value[key])[1] for key in ("runtime_build","fault_build","candidate_build")]
    need({"recovery_convergence_delivery","recovery_convergence_proxy"} <= fault["roles"].keys()
         and value["consumer_role"] in candidate["roles"], "T13_ACTUAL_IMMUTABLE_ROLES")
    test_bytes=candidate["roles"][value["consumer_role"]]["bytes"]
    checked_test_image_size(test_bytes)
    for bundle in (fault,candidate):
        claims=bundle.get("provenance",{}).get("source_manifest",bundle.get("provenance",{}).get("source_files_sha256",{}))
        need(type(claims) is dict and 1 <= len(claims) <= 16384, "T13_BOUNDED_SOURCE_CLAIMS")
        for name,expected in claims.items():
            path=ROOT/name
            need(not Path(name).is_absolute() and ".." not in Path(name).parts and path.resolve(strict=True)==path
                 and path.is_file() and C.HEX.fullmatch(expected or "") and C.digest(path)==expected, "T13_CLAIMED_SOURCE_CHANGED")
    fault_claims=fault["provenance"].get("source_manifest",fault["provenance"].get("source_files_sha256",{}))
    need(fault_claims.get("crates/cec-network/examples/recovery_convergence_delivery.rs")==C.digest(ROOT/"crates/cec-network/examples/recovery_convergence_delivery.rs")
         and fault_claims.get("crates/cec-lab/tests/native_sync_proxy.py")==C.digest(ROOT/"crates/cec-lab/tests/native_sync_proxy.py"),"T13_ACTUAL_FAULT_ROLE_SOURCE_BINDING")
    consumer_claims=candidate["provenance"].get("source_manifest",candidate["provenance"].get("source_files_sha256",{}))
    required = {name:sha for name,sha in value["source_sha256"].items() if name not in HELPERS and name != str(COMMON.relative_to(ROOT))}
    need(all(consumer_claims.get(name) == sha for name,sha in required.items()), "T13_CONSUMER_COMPLETE_COMPILED_SOURCE")
    for bundle, names in ((runtime,runtime["roles"]),(fault,("recovery_convergence_delivery","recovery_convergence_proxy")),(candidate,(value["consumer_role"],))):
        for name in names:
            artifact=bundle["roles"][name];store.verify(artifact["sha256"],artifact["bytes"])
    need(fault["roles"]["recovery_convergence_proxy"]["sha256"] == value["source_sha256"]["crates/cec-lab/tests/native_sync_proxy.py"], "T13_PROXY_SOURCE_PIN")
    lab=C.module(ROOT/"scripts/cec-lab","llwr_t13_lab");run=lab.Run(Path(value["run_directory"]))
    need(len(run.manifest["validators"])==4 and run.manifest.get("native_peer_proxies") and run.manifest["mode"]=="cec", "T13_ORIGINAL_N4_PROXY_NETWORK")
    C.timers(run)
    need(value.get("native_manifest_resources")==run.manifest["resources"],"T13_ORIGINAL_NATIVE_RESOURCES")
    need(run.manifest_hash == value["manifest_sha256"] and C.digest(run.path/"normalized-plan.json") == value["network_plan_sha256"], "T13_ORIGINAL_CONTEXT_PLAN_CHANGED")
    need(not any(run.check_process(row) for row in run.processes()) and all(row.get("controller_reaped") for row in run.processes()), "T13_OWNED_NATIVE_REAPED")
    need(not Path(value["output_directory"]).exists(), "T13_NEVER_STARTED_EVIDENCE_PHASE")
    for name, artifact in runtime["roles"].items(): need(run.manifest["binaries"].get(name,{}).get("sha256")==artifact["sha256"], "T13_ORIGINAL_RUN_ARTIFACT_CHANGED")
    for index, entry in enumerate(value["consumer_plans"]):
        path=checked_pin(entry,maximum=4*1024**2); plan=document(path,4*1024**2);role=ROLES[index]
        need(plan.get("schema")=="cec-llwr-retained-b1-n4-v2-"+role+"-plan-v2"
             and plan.get("role")==role and plan.get("continuation_label")==value["attempt_id"]
             and plan.get("run_directory")==value["run_directory"]
             and plan.get("original_manifest")==dict(path=str(run.path/"manifest.json"),sha256=run.manifest_hash)
             and plan.get("phase_directory")==str(run.path/("llwr-v2-"+role+"-bridge-v1"))
             and plan.get("evidence_directory")==str(run.path/("llwr-v2-"+role+"-v1"))
             and plan.get("expected_monetary_effects")==3 and plan.get("expected_fee_atomic")==3
             and type(plan.get("deadline_seconds")) is int and 60<=plan["deadline_seconds"]<=PHASE,
             "T13_REAL_CONSUMER_PLAN_CONTEXT")
        public=Path(plan["public_directory"])
        need(public.is_absolute() and public.is_relative_to(run.path) and public.resolve(strict=False)==public,"T13_ORIGINAL_PUBLIC_CACHE_SCOPE")
        test_pin=plan["test_binary"];native_pin=plan["native_observer"]
        need(test_pin["sha256"]==candidate["roles"][value["consumer_role"]]["sha256"]
             and test_pin["path"]==str(store.object(test_pin["sha256"]))
             and native_pin["sha256"]==runtime["roles"]["helper"]["sha256"],"T13_CONSUMER_AND_NATIVE_ROLE_PINS")
        for kind,alias in (("sender",role),("recipient",role+"-recipient")):
            config_path=checked_pin(plan[kind+"_config"],maximum=65536);config=document(config_path)
            original=document(run.path/"wallet-configs"/(alias+".json"))
            need(config.get("wallet_dir")==original["wallet_dir"] and config.get("keyring_dir")==original["keyring_dir"],"T13_ORIGINAL_WALLET_KEYRING_ONLY")
            derived={"api_address","public_pages_v2","history_cache"}
            checked_public_repository(config,original,plan,kind)
            need({key:val for key,val in config.items() if key not in derived}=={key:val for key,val in original.items() if key not in derived}
                 and config["api_address"] in {row["api_address"] for row in run.manifest["validators"][1:]}
                 and Path(config["history_cache"]).is_absolute() and Path(config["history_cache"]).is_relative_to(run.path)
                 and Path(config["history_cache"]).resolve(strict=False)==Path(config["history_cache"]),"T13_DERIVED_CONFIG_TRUST_UNCHANGED")
    for role in ROLES:
        need(not (run.path/("llwr-v2-"+role+"-bridge-v1")).exists()
             and not (run.path/("llwr-v2-"+role+"-v1")).exists(), "T13_UNTOUCHED_ROLE_STATE_REQUIRED")
    return value,store,runtime,fault,candidate,lab,run

class Bridge:
    """Only bounded transport/fault actions; no CEC or private wallet decisions."""
    def __init__(self,run,lab,fault,store,directory,deadline):
        self.run,self.lab,self.n,self.deadline=run,lab,4,deadline
        self.directory=directory;self.logs=C.directory(directory/"transport-logs")
        self.commands=[];self.sequence=0;self.images={};self.proxies=None
        image_directory=C.directory(directory/"bin")
        for name in ("recovery_convergence_delivery","recovery_convergence_proxy"):
            artifact=fault["roles"][name];path=image_directory/name
            store.materialize(artifact["sha256"],path,artifact["bytes"]);self.images[name]=path
        self.native=C.module(ROOT/"scripts/cec-recovery-convergence.py","llwr_t13_native_fault_methods")
        proxy=C.module(self.images["recovery_convergence_proxy"],"llwr_t13_peer_proxy")
        self.proxies=proxy.ProxyNetwork(run.manifest["native_peer_proxies"])
        try:run.attach_native_peer_proxies({key:value.fileno() for key,value in self.proxies.listeners.items()})
        except BaseException:self.proxies.close();raise
    remaining=C.Experiment.remaining
    label=C.Experiment.label
    def stop_indices(self,indices):return self.native.Experiment.stop_indices(self,indices)
    def stop_engine(self,index):return self.native.Experiment.stop_engine(self,index)
    def wait_rejoin_api(self,*args):return self.native.Experiment.wait_rejoin_api(self,*args)
    def hold(self):
        self.stop_indices([0])
        for name in ("v000","v003"):need(self.proxies.set_isolated(name,True)["edges"]==6,"T13_EXACT_NATIVE_EDGE_CUT")
    def heal(self,include_owner=True):
        for name in ("v000","v003"):need(self.proxies.set_isolated(name,False)["edges"]==6,"T13_EXACT_NATIVE_EDGE_HEAL")
        ready={}
        with self.run.lock():
            records=self.run.processes()
            for index in (2,3):
                row=self.run.manifest["validators"][index];node=self.run.latest(records,row["operator_id"],"node")
                need(node is not None and self.run.check_process(node),"T13_ORIGINAL_OVERLAY_NODE")
                engine=self.run.latest(records,row["operator_id"],"engine")
                if engine is None or not self.run.check_process(engine):
                    self.run.native_preflight(row);engine=self.run.spawn(row,"engine",records)
                ready[index]=(node,engine)
            self.run.save_processes(records)
        for index,(node,engine) in ready.items():self.wait_rejoin_api(index,node,engine)
        if include_owner:
            records=self.run.processes();node=self.run.latest(records,"v000","node")
            if node is None or not self.run.check_process(node):self.native.Experiment.restart_index(self,0)
    def deliver(self,request,role):
        records=self.run.processes();owner=self.run.latest(records,"v000","node")
        need(owner is not None and not self.run.check_process(owner),"T13_TRANSPORT_OWNER_STOPPED")
        parent=self.run.path/"evidence/recovery-convergence"/("llwr-v2-"+role+"-transport-v1")
        payment=checked_pin(request["payment"],parent,10000)
        certificate=checked_pin(request["reserve"],parent,1024) if request["action"]=="deliver_publish" else None
        output=C.directory(parent/("delivery-"+self.label(role)))
        argv=[str(self.images["recovery_convergence_delivery"]),str(self.run.path),"v000",*[self.run.manifest[key] for key in ("network_id_hex","config_hash_hex","profile_id_hex")],str(payment),request["tx_id_hex"],str(output),"2" if certificate else "1",str(certificate) if certificate else "-"]
        generated=document(self.run.path/"generated-public.json",4*1024**2)["validators"]
        for index in (1,2,3):argv += [generated[index]["libp2p_peer_id"],generated[index]["listen_multiaddress"],str(index)]
        observed=C.command(argv,self.logs,self.label("ordinary-delivery"),self.remaining(90),self.commands)
        need(type(observed) is dict and observed.get("schema")=="cec-recovery-convergence-delivery-v2" and observed.get("network_shutdown") is True and observed.get("strict_verification_required") is True, "T13_DELIVERY_DATA_ONLY")
        frames=[]
        for index in range(3):
            path=output/f"response-{index}.bin";C.read(path,FRAME);frames.append(pin(path))
        return frames
    def seal_then_hold(self,request):
        self.heal(False)
        deadline=time.monotonic()+self.remaining(240)
        while time.monotonic()<deadline:
            cursor=None; found=None
            for _page in range(8):
                envelope=C.post(self.run.manifest["validators"][1]["api_address"],dict(operation="get_recovery_work",after_seal_id_hex=cursor,limit=8),timeout=2)
                observed=C.result_value(envelope)
                need(envelope["ok"] and type(observed.get("work")) is list and len(observed["work"])<=8,"T13_SEAL_WORK_DATA_REFUSED")
                if any(row.get("seal_id_hex")==request["seal_id_hex"] for row in observed["work"]):
                    found=hashlib.sha256(C.encoded(observed)).hexdigest();break
                following=observed.get("next_seal_id_hex")
                if following is None:break
                need(C.HEX.fullmatch(following or "") and (cursor is None or following>cursor),"T13_FINITE_SEAL_WORK_CURSOR")
                cursor=following
                need(time.monotonic()<deadline,"T13_SEAL_DATA_POST_CUTOFF")
            if found is not None:
                need(time.monotonic()<deadline,"T13_SEAL_DATA_POST_CUTOFF")
                self.stop_engine(2);self.stop_engine(3)
                need(time.monotonic()<deadline,"T13_SEAL_HOLD_POST_CUTOFF")
                return dict(api_observation_sha256=found,authority="UNVERIFIED_API_DATA_ONLY")
            time.sleep(.1)
        raise C.Refused("T13_SEAL_OBSERVATION_DEADLINE_UNKNOWN")
    def action(self,request,role):
        action=request["action"]
        if action=="hold_checkpoint_quorum":self.hold()
        elif action=="heal_checkpoint_quorum":self.heal()
        elif action=="heal_to_committed_seal_then_hold":
            observed=self.seal_then_hold(request);observed["native_proxy_counters"]=self.proxies.snapshot()
            return [],observed
        else:return self.deliver(request,role),dict(native_proxy_counters=self.proxies.snapshot(),authority="DATA_ONLY")
        return [],dict(native_proxy_counters=self.proxies.snapshot(),authority="DATA_ONLY")

TESTS = {
    "hidden":"retained_hidden_late_ordinary_invalidates_child_and_preserves_unspent_child_padding",
    "continuation":"retained_continuation_partial_child_invalidation_policy_exhaustion_and_real_survivor",
    "extension":"retained_extension_external_seal_discovery_without_private_child",
}

def environment(plan=None):
    env={key:val for key,val in os.environ.items() if key in {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR","LD_LIBRARY_PATH"}}
    env.update(RAYON_NUM_THREADS="2",GOMAXPROCS="1",CEC_ARTIFACT_STORE=str(C.STORE),CEC_LAB_REPOSITORY=str(ROOT))
    if plan is not None:env["CEC_LLWR_B1_V2_DISPOSITION_PLAN600"]=str(plan)
    return env

def spawn(argv,logs,label,records,plan=None):
    stdout,stderr,resources=[logs/(label+suffix) for suffix in (".stdout",".stderr",".resources")]
    with stdout.open("xb") as out,stderr.open("xb") as err:
        os.chmod(stdout,0o600);os.chmod(stderr,0o600)
        child=subprocess.Popen(["/usr/bin/time","-v","-o",str(resources),*map(str,argv)],cwd=ROOT,env=environment(plan),stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
    record=dict(label=label,pid=child.pid,exit_code=None,reaped=False,start_monotonic_ns=time.monotonic_ns())
    records.append(record)
    return child,(stdout,stderr,resources),record

def command_receipt(child,paths,record):
    C.stop_group(child,10)
    record.update(exit_code=child.returncode,reaped=True,end_monotonic_ns=time.monotonic_ns())
    for kind,path in zip(("stdout","stderr","resources"),paths):
        C.read(path,64*1024**2);record[kind+"_sha256"]=C.digest(path)
    record["resource_scope"]="time(1) inclusive CPU/maximum-child RSS, not simultaneous aggregate peak"

def owned_cleanup(run,bridge,services):
    failures=[]
    def step(stage,fn,*args):
        try:return fn(*args)
        except BaseException:failures.append(stage)
    try:
        for index,(child,paths,record) in enumerate(services):
            step(f"consumer_{index}_stop",C.stop_group,child,10)
            step(f"consumer_{index}_receipt",command_receipt,child,paths,record)
        step("native_stop",run.stop)
        if "native_stop" in failures:
            records=step("native_records",run.processes)
            if records is not None:
                for index,record in enumerate(records):step(f"native_{index}_terminate",run.terminate,record)
                step("native_records_save",run.save_processes,records)
                step("native_guarded_stop_retry",run.stop)
        step("native_reap",C.reap_daemons,run)
        def empty():need(not any(run.check_process(row) for row in run.processes()),"T13_NATIVE_PROCESS_REMAINS")
        step("native_empty",empty)
    finally:
        if bridge is not None and bridge.proxies is not None:
            bridge.cleanup_proxy_snapshot=step("proxy_snapshot",bridge.proxies.snapshot)
            step("proxy_close",bridge.proxies.close)
    return failures

def episode(bridge,value,entry,role,image,logs,records,services,whole_deadline):
    phase_directory=bridge.run.path/("llwr-v2-"+role+"-bridge-v1")
    C.directory(phase_directory)
    deadline=min(whole_deadline,time.monotonic()+PHASE);bridge.deadline=deadline
    binding=dict(attempt_id=value["attempt_id"],plan_sha256=entry["sha256"],manifest_sha256=bridge.run.manifest_hash,
        **{key:bridge.run.manifest[key] for key in ("network_id_hex","config_hash_hex","profile_id_hex")})
    sequence=1;actions=[];status="FAIL";unknown=False
    child,paths,record=spawn([image,"--exact","wallet_v2::dispositions::additional::"+TESTS[role],"--ignored","--test-threads=1"],logs,"consumer-"+role,records,entry["path"])
    services.append((child,paths,record))
    try:
        record["consumer_plan_sha256"]=entry["sha256"];record["test_binary_sha256"]=C.digest(image)
        while child.poll() is None:
            need(time.monotonic()<deadline,"T13_CONSUMER_PHASE_DEADLINE_UNKNOWN")
            for path in paths[:2]:need(path.stat().st_size<=64*1024**2,"T13_CONSUMER_LOG_BOUND")
            request_path=phase_directory/f"request-{sequence:04d}.json"
            if not request_path.exists():
                time.sleep(.05);continue
            need(sequence<=MAX_SEQUENCE,"T13_PHASE_ACTION_COUNT_BOUND")
            request_document=document(request_path)
            request_sha=C.digest(request_path)
            request=phase_request(request_document,binding,role,sequence,phase_directory,bridge.run.path)
            need(time.monotonic()<deadline,"T13_REQUEST_OBSERVED_POST_CUTOFF")
            intent=dict(schema="cec-llwr-v2-controller-action-intent-v1",role=role,sequence=sequence,
                action=request["action"],request_sha256=request_sha,consumer_plan_sha256=entry["sha256"],
                scenario_sha256=value["scenario_sha256"],manifest_sha256=bridge.run.manifest_hash,
                monotonic_ns=time.monotonic_ns(),authority="DATA_ONLY",status="UNKNOWN_UNTIL_RESULT")
            atomic_new(phase_directory/f"intent-{sequence:04d}.json",intent)
            started=time.monotonic_ns();frames=[];observation={};completed=False
            previous_deadline=bridge.deadline;bridge.deadline=min(deadline,time.monotonic()+300)
            try:
                frames,observation=bridge.action(request,role)
                need(time.monotonic()<bridge.deadline,"T13_ACTION_POST_CUTOFF_UNKNOWN")
                need(C.digest(request_path)==request_sha,"T13_REQUEST_CHANGED_DURING_ACTION")
                response=dict(schema="cec-llwr-v2-phase-response-v1",status="ACK",continuation_label=binding["attempt_id"],
                    role=role,sequence=sequence,action=request["action"],request_sha256=request_sha,
                    plan_sha256=entry["sha256"],manifest_sha256=bridge.run.manifest_hash,
                    **{key:bridge.run.manifest[key] for key in ("network_id_hex","config_hash_hex","profile_id_hex")},
                    no_initializer=True,response_frames=frames)
                atomic_new(phase_directory/f"response-{sequence:04d}.json",response)
                need(time.monotonic()<bridge.deadline,"T13_RESPONSE_POST_CUTOFF_UNKNOWN")
                completed=True
            finally:
                bridge.deadline=previous_deadline
                receipt=dict(schema="cec-llwr-v2-controller-action-result-v1",role=role,sequence=sequence,action=request["action"],
                    request_sha256=request_sha,status="ACK_DATA_ONLY" if completed else "UNKNOWN_FAILED_ACTION",
                    start_monotonic_ns=started,end_monotonic_ns=time.monotonic_ns(),response_frames=frames,observation=observation,
                    controller_asserts_monetary_validity=False)
                atomic_new(phase_directory/f"action-result-{sequence:04d}.json",receipt);actions.append(receipt)
            sequence+=1
        need(time.monotonic()<deadline,"T13_CONSUMER_EXIT_POST_CUTOFF_UNKNOWN")
        child.wait(timeout=min(10,max(.01,deadline-time.monotonic())))
        result_path=bridge.run.path/("llwr-v2-"+role+"-v1")/"result.json"
        if child.returncode!=0:
            unknown=True
        else:
            result=document(result_path,4*1024**2)
            need(result.get("schema")=="cec-llwr-retained-v2-additional-result-v2" and result.get("status")=="PASS"
                 and result.get("role")==role and result.get("continuation_label")==value["attempt_id"]
                 and result.get("delta_effects")==3 and result.get("delta_fee_atomic")=="3", "T13_RUST_CONSUMER_CENSUS_BINDING")
            need(time.monotonic()<deadline,"T13_RESULT_POST_CUTOFF_UNKNOWN")
            # An ignored libtest filter may exit0 after running no tests. Actual
            # Rust result publication and at least one validated handshake are
            # both mandatory, with exact qualified native input closure later.
            need(actions,"T13_NO_CONSUMER_HANDSHAKE_ACTIONS")
            status="RUST_CONSUMER_PASS_REQUIRES_FINAL_NATIVE_CENSUS"
            record["consumer_result_sha256"]=C.digest(result_path)
            record["consumer_result_path"]=str(result_path)
    except BaseException as error:
        unknown=True
        record["failure_code"]=str(error) if isinstance(error,C.Refused) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}",str(error)) else "T13_CONSUMER_INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
        raise
    finally:
        command_receipt(child,paths,record)
        record.update(role=role,status=status,action_count=len(actions),unknown_monetary_outcome=unknown)
    return record

def closed_verify(value,run,runtime,logs,label,records,deadline):
    seconds=min(1800,deadline-time.monotonic());need(seconds>0,"T13_SIGNED_VERIFY_DEADLINE")
    verified=C.command([sys.executable,"-B",str(ROOT/"scripts/cec-lab"),"verify","--run-dir",str(run.path)],logs,label,seconds,records)
    need(verified.get("status")=="PASS" and verified.get("validators")==4 and type(verified.get("height")) is int and 1<=verified["height"]<=4096,"T13_ACTUAL_FOUR_SIGNED_REPLAYS")
    root=run.path/verified["evidence"];C.private(root,True)
    trust=[run.path/name for name in ("manifest.json","RUN-SENTINEL.json","engine-genesis.json","generated-public.json","network-descriptor.json","app-state.json","profile/crypto-profile.json","profile/crypto-lock.json","profile/verification-key.bin","profile/Cargo.lock")]
    sentinel=document(run.path/"RUN-SENTINEL.json")
    need(sentinel.get("run_id")==run.manifest["run_id"] and sentinel.get("canonical_path")==str(run.path)
         and run.manifest.get("sentinel_sha256")==C.digest(run.path/"RUN-SENTINEL.json"),"T13_ORIGINAL_SENTINEL_BINDING")
    paths=[*trust,root/"result.json"]
    for validator in run.manifest["validators"]:
        operator=validator["operator_id"]
        paths.append(root/(operator+"-observer.log"))
        for height in range(1,verified["height"]+1):
            paths.extend(root/operator/name for name in (f"block-{height}.json",f"commit-{height}.json"))
    def hashes():
        total=0;result={}
        for path in paths:
            raw=C.read(path,64*1024**2);total+=len(raw)
            need(total<=1024**3,"T13_CLOSED_CORPUS_VOLUME_BOUND")
            result[str(path.relative_to(run.path))]=hashlib.sha256(raw).hexdigest()
        return result
    def images():
        result={}
        for role in ("generator","helper"):
            expected=runtime["roles"][role];actual=run.manifest["binaries"][role];path=Path(run.binary(role))
            need(actual["sha256"]==expected["sha256"] and path.is_relative_to(run.path/"bin")
                 and path.resolve(strict=True)==path and path.stat().st_size==expected["bytes"]
                 and path.stat().st_mode&0o222==0 and C.digest(path)==expected["sha256"],"T13_REAL_READONLY_REPLAY_ROLE")
            result[role]=dict(sha256=expected["sha256"],bytes=expected["bytes"])
        return result
    before_images=images();before=hashes()
    need(document(root/"result.json",4*1024**2)==verified,"T13_ACTUAL_SIGNED_RESULT_FILE")
    oracle_logs=C.directory(logs/(label+"-closed-oracle"));oracle_deadline=min(deadline,time.monotonic()+1200)
    for validator in run.manifest["validators"]:
        seconds=min(300,oracle_deadline-time.monotonic());need(seconds>0,"T13_CLOSED_ORACLE_WHOLE_DEADLINE")
        summary=C.command([run.binary("generator"),"__replay",str(run.path),str(root/validator["operator_id"]),str(verified["height"])],oracle_logs,validator["operator_id"],seconds,records)
        need(summary==verified["verified"],"T13_CLOSED_GENUINE_REPLAY_DISAGREEMENT")
    need(before==hashes() and before_images==images(),"T13_INPUT_CHANGED_DURING_NATIVE_CEC_REPLAY")
    receipt=dict(schema="cec-llwr-t13-closed-four-replays-v1",status="PASS",height=verified["height"],
        selected_runtime_build=value["runtime_build"],manifest_sha256=run.manifest_hash,readonly_replay_roles=before_images,
        input_files_sha256=before,actual_summary=verified["verified"],before_after_equal=True)
    atomic_new(logs/(label+"-closed-inputs.json"),receipt)
    return verified,receipt

# Private patch component; DATA only, called after both actual closed replays.
def _retained_prefix_json(raw):
    def pairs(rows):
        out = {}
        for key, value in rows:
            need(key not in out, "T13_PREFIX_DUPLICATE_FIELD")
            out[key] = value
        return out
    try:
        value = json.loads(raw, object_pairs_hook=pairs,
                           parse_constant=lambda _: need(False, "T13_PREFIX_NONFINITE"))
    except (ValueError, UnicodeError, RecursionError):
        need(False, "T13_PREFIX_JSON_CODEC")
    return value


def _retained_commit_shape(value, slots, height):
    need(type(value) is dict and set(value) == {"jsonrpc", "id", "result"}
         and value["jsonrpc"] == "2.0" and type(value["id"]) in (int, str), "T13_PREFIX_ENVELOPE")
    result = value["result"]
    need(type(result) is dict and set(result) == {"signed_header", "canonical"}
         and type(result["canonical"]) is bool, "T13_PREFIX_COMMIT_RESULT")
    signed = result["signed_header"]
    need(type(signed) is dict and set(signed) == {"header", "commit"}, "T13_PREFIX_SIGNED_HEADER")
    header = signed["header"]
    fields = {"version", "chain_id", "height", "time", "last_block_id", "last_commit_hash",
              "data_hash", "validators_hash", "next_validators_hash", "consensus_hash",
              "app_hash", "last_results_hash", "evidence_hash", "proposer_address"}
    need(type(header) is dict and set(header) == fields and header["height"] == str(height)
         # Comet omits the default app=0 field; only these two closed shapes exist.
         and type(header["version"]) is dict and set(header["version"]) in ({"block"}, {"block", "app"}),
         "T13_PREFIX_HEADER")
    commit = signed["commit"]
    need(type(commit) is dict and set(commit) == {"height", "round", "block_id", "signatures"}
         and commit["height"] == str(height) and type(commit["round"]) is int and commit["round"] >= 0,
         "T13_PREFIX_COMMIT")
    for bid in (header["last_block_id"], commit["block_id"]):
        need(type(bid) is dict and set(bid) == {"hash", "parts"}
             and type(bid["parts"]) is dict and set(bid["parts"]) == {"total", "hash"},
             "T13_PREFIX_BLOCK_ID")
    votes = commit["signatures"]
    need(type(votes) is list and len(votes) == slots and slots in (4, 9), "T13_PREFIX_ROSTER_LENGTH")
    addresses = []
    for vote in votes:
        need(type(vote) is dict and set(vote) == {"block_id_flag", "validator_address", "timestamp", "signature"}
             and type(vote["block_id_flag"]) is int and vote["block_id_flag"] in (1, 2, 3),
             "T13_PREFIX_VOTE_SHAPE")
        if vote["block_id_flag"] == 1:
            need(vote["validator_address"] == "" and vote["timestamp"] == "0001-01-01T00:00:00Z"
                 and vote["signature"] is None, "T13_PREFIX_ABSENT_VOTE")
        else:
            need(type(vote["validator_address"]) is str and re.fullmatch(r"[0-9A-F]{40}", vote["validator_address"])
                 and type(vote["timestamp"]) is str
                 and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", vote["timestamp"])
                 and type(vote["signature"]) is str, "T13_PREFIX_PRESENT_VOTE")
            try:
                signature = base64.b64decode(vote["signature"], validate=True)
            except (ValueError, TypeError):
                need(False, "T13_PREFIX_SIGNATURE_CODEC")
            need(len(signature) == 64, "T13_PREFIX_SIGNATURE_LENGTH")
            addresses.append(vote["validator_address"])
    need(len(addresses) == len(set(addresses)), "T13_PREFIX_DUPLICATE_VOTER")
    return commit


def _retained_tip_augmentation(before, after, slots, height, before_height, after_height):
    # This predicate does NOT verify a certificate. Actual native VerifyCommit
    # already verified both complete, independently hash-closed corpora.
    old = _retained_commit_shape(before, slots, height)
    new = _retained_commit_shape(after, slots, height)
    need(height == before_height and after_height > before_height
         and before["result"]["canonical"] is False and after["result"]["canonical"] is True,
         "T13_PREFIX_ONLY_FORMER_TIP")
    # Remove only the two precisely permitted proof transport locations. Every
    # other envelope/header/block-ID/round/unknown-field change is refused.
    old_base = {**before, "result": {"signed_header": {
        "header": before["result"]["signed_header"]["header"],
        "commit": {k: v for k, v in old.items() if k != "signatures"}}}}
    new_base = {**after, "result": {"signed_header": {
        "header": after["result"]["signed_header"]["header"],
        "commit": {k: v for k, v in new.items() if k != "signatures"}}}}
    need(json.dumps(old_base, sort_keys=True, separators=(",", ":"), allow_nan=False)
         == json.dumps(new_base, sort_keys=True, separators=(",", ":"), allow_nan=False),
         "T13_PREFIX_COMMIT_IDENTITY_CHANGED")
    added = 0
    for previous, current in zip(old["signatures"], new["signatures"]):
        if previous == current:
            continue
        need(previous["block_id_flag"] == 1 and current["block_id_flag"] == 2,
             "T13_PREFIX_PRIOR_VOTE_CHANGED")
        added += 1
    need(added > 0, "T13_PREFIX_NO_VOTE_AUGMENTATION")
    return added


def authenticated_retained_prefix(run, before, after, before_closure, after_closure, deadline=None):
    """Bounded audit DATA after two actual closed native+CEC verifications.

    No VerifiedReplay/token/certificate trust is created here. Caller must run
    closed_verify for BOTH original corpora first. All raw maps stay untouched;
    whole-corpus postchecks and real monetary census remain independently required.
    """
    rows = run.manifest["validators"]
    need(type(rows) is list and len(rows) in (4, 9)
         and [r.get("operator_id") for r in rows] == [f"v{i:03d}" for i in range(len(rows))],
         "T13_PREFIX_OPERATOR_ROSTER")
    slots = len(rows)
    need(type(before) is dict and type(after) is dict and before.get("status") == after.get("status") == "PASS"
         and before.get("validators") == after.get("validators") == slots
         and type(before.get("height")) is int and type(after.get("height")) is int
         and 1 <= before["height"] <= after["height"] <= 4096, "T13_PREFIX_REWIND_OR_SCOPE")
    need(type(before["verified"].get("engine_genesis_sha256")) is str
         and C.HEX.fullmatch(before["verified"]["engine_genesis_sha256"])
         and before["verified"]["engine_genesis_sha256"] == after["verified"]["engine_genesis_sha256"],
         "T13_PREFIX_GENESIS_CHANGED")
    need(before_closure.get("selected_runtime_build") == after_closure.get("selected_runtime_build")
         and before_closure.get("readonly_replay_roles") == after_closure.get("readonly_replay_roles"),
         "T13_PREFIX_REPLAY_CIRCUITS_CHANGED")
    for summary, receipt in ((before, before_closure), (after, after_closure)):
        need(summary["verified"].get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
             and summary["verified"].get("height") == summary["height"]
             and summary["verified"].get("verified_blocks") == summary["height"],
             "T13_PREFIX_ACTUAL_SUMMARY_REQUIRED")
        need(type(receipt) is dict and receipt.get("schema") == "cec-llwr-t13-closed-four-replays-v1"
             and receipt.get("status") == "PASS" and receipt.get("before_after_equal") is True
             and receipt.get("height") == summary["height"] and receipt.get("actual_summary") == summary["verified"],
             "T13_PREFIX_CLOSED_REPLAY_REQUIRED")
        need(receipt.get("manifest_sha256") == run.manifest_hash
             and type(receipt.get("input_files_sha256")) is dict, "T13_PREFIX_CLOSED_CONTEXT")
        evidence = Path(summary["evidence"])
        need(not evidence.is_absolute() and evidence.parts and ".." not in evidence.parts,
             "T13_PREFIX_EVIDENCE_SCOPE")
    need(deadline is None or type(deadline) in (int, float), "T13_PREFIX_DEADLINE")
    total = 0
    def read(summary, receipt, operator, filename):
        nonlocal total
        need(deadline is None or time.monotonic() < deadline, "T13_PREFIX_DEADLINE")
        relative = str(Path(summary["evidence"]) / operator / filename)
        expected = receipt["input_files_sha256"].get(relative)
        need(type(expected) is str and C.HEX.fullmatch(expected), "T13_PREFIX_MISSING_RAW_PIN")
        raw = C.read(run.path / relative, 64 * 1024**2)
        total += len(raw)
        need(total <= 1024**3 and hashlib.sha256(raw).hexdigest() == expected,
             "T13_PREFIX_RAW_INPUT_CHANGED")
        return raw
    augmentations = []
    unchanged = 0
    for row in rows:
        operator = row["operator_id"]
        for height in range(1, before["height"] + 1):
            old_block = read(before, before_closure, operator, f"block-{height}.json")
            new_block = read(after, after_closure, operator, f"block-{height}.json")
            need(old_block == new_block, "T13_PREFIX_RAW_BLOCK_CHANGED")
            old_raw = read(before, before_closure, operator, f"commit-{height}.json")
            new_raw = read(after, after_closure, operator, f"commit-{height}.json")
            old = _retained_prefix_json(old_raw); new = _retained_prefix_json(new_raw)
            _retained_commit_shape(old, slots, height); _retained_commit_shape(new, slots, height)
            if old_raw == new_raw:
                unchanged += 1
            else:
                added = _retained_tip_augmentation(old, new, slots, height, before["height"], after["height"])
                augmentations.append(dict(operator=operator, height=height, added_validated_vote_slots=added))
    return dict(schema="cec-llwr-authenticated-retained-prefix-data-v1", status="MATCH",
                before_height=before["height"], after_height=after["height"], operators=slots,
                raw_block_pairs=slots * before["height"], unchanged_raw_commit_pairs=unchanged,
                former_tip_augmentations=augmentations, raw_prefix_bytes_read=total,
                whole_raw_input_sha_maps="RETAINED_UNMODIFIED",
                authority="AUDIT_DATA_AFTER_SEPARATE_ACTUAL_CLOSED_NATIVE_CEC_REPLAYS")


def native_population(run,verified,start):
    """Strict DATA projection AFTER genuine closed native/CEC replay, no tokens."""
    prefix=b"CEC-RCV2-ENTRY-v1\0";effects=[];controls=[];seal_ids=[];entry_hashes=[]
    context=b"".join(bytes.fromhex(run.manifest[key]) for key in ("network_id_hex","config_hash_hex","profile_id_hex"))
    class Cursor:
        def __init__(self,raw):self.raw,self.offset=raw,0
        def take(self,n):
            need(0<=n<=len(self.raw)-self.offset,"T13_NATIVE_PROJECTION_TRUNCATED")
            value=self.raw[self.offset:self.offset+n];self.offset+=n;return value
        def u32(self):return int.from_bytes(self.take(4),"little")
        def framed(self,bound):
            n=self.u32();need(n<=bound,"T13_NATIVE_PROJECTION_FRAME_BOUND");return self.take(n)
    for height in range(start+1,verified["height"]+1):
        block=document(run.path/verified["evidence"]/"v000"/f"block-{height}.json",64*1024**2);block=block.get("result",block)
        need(int(block["block"]["header"]["height"])==height,"T13_NATIVE_PROJECTION_HEIGHT")
        for encoded in block["block"]["data"].get("txs") or []:
            raw=base64.b64decode(encoded,validate=True);r=Cursor(raw);body=r.framed(16777212)
            need(r.offset==len(raw),"T13_NATIVE_PROJECTION_OUTER_FRAME")
            entry_hashes.append(hashlib.sha256(raw).hexdigest())
            if not body.startswith(prefix):
                op=Cursor(body);payment=op.framed(10000)
                need(len(payment)>=115 and payment[114]==1,"T13_ORDINARY_PROJECTION_PAYMENT_KIND")
                effects.append(R.payment_id(payment));continue
            c=Cursor(body);c.take(len(prefix));kind=c.take(1)[0]
            need(c.take(16)==bytes(16) and c.take(96)==context,"T13_CONTROL_PROJECTION_CONTEXT")
            if kind==1:
                c.framed(10000);need(c.offset==len(body),"T13_SEAL_PROJECTION_TRAILING")
                seal_ids.append(hashlib.sha256(b"CEC-RCV2-SEAL-v1\0"+body).hexdigest());continue
            need(kind==2,"T13_CONTROL_PROJECTION_KIND")
            seal=c.take(32).hex();reports=c.u32();need(reports==3,"T13_RESOLVE_REPORT_QUORUM")
            for _ in range(reports):c.framed(369)
            candidates=c.u32();need(candidates<=6,"T13_RESOLVE_CANDIDATE_BOUND")
            for _ in range(candidates):c.take(32);c.framed(10000);c.framed(1024)
            count=c.u32();need(count<=2,"T13_RESOLVE_SELECTION_BOUND")
            selected=[c.take(32).hex() for _ in range(count)];disposition=c.take(1)[0]
            need(c.offset==len(body) and disposition in (1,2,3,4),"T13_RESOLVE_PROJECTION_TRAILING")
            need(disposition in (1,2) or not selected,"T13_NONMONETARY_RESOLVE_HAS_NO_SELECTION")
            effects.extend(selected);controls.append(dict(seal_id_hex=seal,disposition=disposition,selected_ids_hex=selected))
    need(len(entry_hashes)==len(set(entry_hashes)) and len(effects)==len(set(effects))
         and len(seal_ids)==len(set(seal_ids)),"T13_DUPLICATED_NATIVE_EFFECT_OR_CONTROL")
    return dict(selected_ids_hex=effects,controls=controls,seal_ids_hex=seal_ids,entry_hashes_sha256=hashlib.sha256(C.encoded(entry_hashes)).hexdigest())

def episode_census(run,before,after,episodes):
    projection=native_population(run,after,before["height"])
    if len(episodes)!=3 or any(row["status"]!="RUST_CONSUMER_PASS_REQUIRES_FINAL_NATIVE_CENSUS" for row in episodes):
        return dict(status="UNKNOWN_INCOMPLETE_RUST_EPISODES",actual_effects=len(projection["selected_ids_hex"]),controller_claims_completion=False)
    selected=[];forbidden=[];controls=[]
    root=run.path/after["evidence"]/"v000"
    def block_at(height):
        row=document(root/f"block-{height}.json",64*1024**2);return row.get("result",row)
    def state_at(height):
        if height==after["height"]:return after["verified"]["state_hash_hex"]
        return block_at(height+1)["block"]["header"]["app_hash"].lower()
    for episode in episodes:
        path=Path(episode["consumer_result_path"]);result=document(path,4*1024**2)
        need(C.digest(path)==episode["consumer_result_sha256"] and result.get("delta_effects")==3 and result.get("delta_fee_atomic")=="3", "T13_CONSUMER_RESULT_CHANGED")
        ids=result["selected_ids_hex"];bad=result["forbidden_ids_hex"]
        need(type(ids) is list and len(ids)==3 and len(set(ids))==3 and type(bad) is list and len(bad)<=32
             and all(C.HEX.fullmatch(tx or "") for tx in ids+bad),"T13_RUST_EXACT_PAYMENT_POPULATION")
        for which in ("initial","final"):
            height=result["native_"+which+"_height"]
            need(type(height) is int and before["height"]<=height<=after["height"],"T13_RUST_AUTHENTICATED_EPISODE_FLOOR")
            actual=block_at(height)
            need(actual["block_id"]["hash"].lower()==result["native_"+which+"_tip_hex"]
                 and state_at(height)==result["native_"+which+"_state_hash_hex"],"T13_RUST_NATIVE_CEC_RESULT_BINDING")
        selected.extend(ids);forbidden.extend(bad);controls.extend(result["controls"])
    need(len(selected)==len(set(selected))==9 and set(selected)==set(projection["selected_ids_hex"])
         and not set(forbidden)&set(projection["selected_ids_hex"]),"T13_NINE_EFFECTS_NO_FORBIDDEN_EFFECT")
    need(sorted(controls,key=lambda row:row["seal_id_hex"])==sorted(projection["controls"],key=lambda row:row["seal_id_hex"])
         and set(projection["seal_ids_hex"])=={row["seal_id_hex"] for row in controls},"T13_ACTUAL_NATIVE_CONTROL_DISPOSITIONS")
    prior,final=before["verified"],after["verified"]
    need(int(final["burned_atomic"])-int(prior["burned_atomic"])==9 and final["tree_size"]-prior["tree_size"]==18
         and final["spent_count"]-prior["spent_count"]==18 and final["issued_atomic"]==prior["issued_atomic"], "T13_ACTUAL_EFFECT_FEE_CONSERVATION")
    return dict(status="PASS",planned_episodes=3,completed_episodes=3,monetary_effects=9,fees_atomic="9",new_spent_slots=18,new_tree_slots=18,
        forbidden_effects=0,seal_controls=len(projection["seal_ids_hex"]),resolve_controls=len(projection["controls"]),four_closed_signed_replays=True,
        monetary_ids_sha256=hashlib.sha256(C.encoded(sorted(selected))).hexdigest(),native_entry_hashes_sha256=projection["entry_hashes_sha256"])

def isolated(parent):
    need(re.fullmatch(r"[0-9]+:[0-9]+",parent or ""),"T13_PARENT_NAMESPACE_REQUIRED")
    current=os.stat("/proc/self/ns/net");need(parent!=f"{current.st_dev}:{current.st_ino}","T13_DISTINCT_NET_NAMESPACE")
    capabilities=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if int(capabilities["CapEff"].strip(),16):C.namespace_setup(parent)
    else:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            flags=C.struct.unpack("16sH14s",C.fcntl.ioctl(sock,0x8913,C.struct.pack("16sH14s",b"lo",0,b"")))[1]
            need(flags&1==1,"T13_LOOPBACK_UP_REQUIRED")
        need(all(int(capabilities[key].strip(),16)==0 for key in ("CapInh","CapPrm","CapEff","CapAmb")),"T13_CLEARED_CAPABILITIES")
    need({name for _,name in socket.if_nameindex()}=={"lo"},"T13_ISOLATED_CURRENT_NAMESPACE")
    need(C.ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0)==0,"T13_SUBREAPER")

def execute_inner(args):
    value,store,runtime,fault,candidate,lab,run=preflight(args,True)
    isolated(args.inner_parent_netns)
    output=C.directory(Path(value["output_directory"]));logs=C.directory(output/"logs")
    value["scenario_sha256"]=C.digest(args.plan)
    atomic_new(output/"once.json",dict(schema="cec-llwr-v2-additional-once-v1",scenario_sha256=value["scenario_sha256"],manifest_sha256=run.manifest_hash,attempt_id=value["attempt_id"]))
    artifact=candidate["roles"][value["consumer_role"]];image=store.verify(artifact["sha256"],artifact["bytes"])
    result=dict(schema="cec-llwr-v2-additional-result-v1",status="RUNNING",attempt_id=value["attempt_id"],
        phase="G5",arm="B1",cell="T13",scenario_sha256=value["scenario_sha256"],manifest_sha256=run.manifest_hash,
        native_initialized=False,original_state_retained=True,controller_wallet_decisions=0,roles=list(ROLES),
        commands=[],episodes=[],cleanup="PENDING",independent_native_census="NOT_RUN")
    bridge=None;services=[];began=time.monotonic()
    workload_deadline=began+WORKLOAD
    whole_deadline=began+WHOLE-CLEANUP-PUBLICATION
    def interrupted(_signal,_frame):raise C.Refused("T13_SUPERVISOR_INTERRUPTED_UNKNOWN")
    for number in (signal.SIGTERM,signal.SIGINT,signal.SIGALRM):signal.signal(number,interrupted)
    signal.alarm(WHOLE)
    try:
        bridge=Bridge(run,lab,fault,store,output,workload_deadline)
        need(run.start()["ready"],"T13_RETAINED_NATIVE_START")
        before,before_closure=closed_verify(value,run,runtime,logs,"before-four-signed-replays",result["commands"],workload_deadline)
        result["before_signed_replay"]=before
        for role,entry in zip(ROLES,value["consumer_plans"]):
            observed=episode(bridge,value,entry,role,image,logs,result["commands"],services,workload_deadline)
            result["episodes"].append(observed)
            # Transport cleanup before the next independent untouched wallet
            # population, never a retry or a replacement operation.
            bridge.deadline=min(workload_deadline,time.monotonic()+300);bridge.heal()
        bridge.deadline=whole_deadline
        need(run.start()["ready"],"T13_ALL_FOUR_ORIGINAL_VALIDATORS_REJOIN")
        target=before["height"]
        for record in result["episodes"]:
            if "consumer_result_path" in record:
                observed=document(record["consumer_result_path"],4*1024**2)
                target=max(target,observed["native_final_height"])
        floor_deadline=min(whole_deadline,time.monotonic()+240)
        while True:
            hints=[]
            for validator in run.manifest["validators"]:
                envelope=C.post(validator["api_address"],dict(operation="get_health"),timeout=2)
                health=C.result_value(envelope)
                need(envelope["ok"] and type(health.get("height")) is int,"T13_REJOIN_FLOOR_API_DATA")
                hints.append(health["height"])
            need(time.monotonic()<floor_deadline,"T13_ALL_FOUR_TARGET_FLOOR_DEADLINE")
            if min(hints)>=target:break
            time.sleep(.1)
        # API heights above are only availability hints. Actual signed replay
        # below must independently establish this captured target floor.
        verified,after_closure=closed_verify(value,run,runtime,logs,"after-four-signed-replays",result["commands"],whole_deadline)
        result["signed_replay"]=verified
        need(verified["height"]>=target>=before["height"],"T13_NATIVE_HISTORY_REWIND")
        result["authenticated_retained_prefix"] = authenticated_retained_prefix(
            run, before, verified, before_closure, after_closure, whole_deadline)
        prior,final=before["verified"],verified["verified"]
        need(final["issued_atomic"]==prior["issued_atomic"] and int(final["burned_atomic"])>=int(prior["burned_atomic"]),"T13_ISSUANCE_OR_FEE_REWIND")
        result["monetary_data"]=dict(issued_atomic=final["issued_atomic"],new_fees_atomic=str(int(final["burned_atomic"])-int(prior["burned_atomic"])),
            new_spent_slots=final["spent_count"]-prior["spent_count"],new_tree_slots=final["tree_size"]-prior["tree_size"],authority="DATA_from_closed_actual_four_native_CEC_replays_requires_per_episode_Rust_census")
        result["independent_native_census"]=episode_census(run,before,verified,result["episodes"])
        for receipt in (before_closure,after_closure):
            for relative,expected in receipt["input_files_sha256"].items():
                raw=C.read(run.path/relative,64*1024**2)
                need(hashlib.sha256(raw).hexdigest()==expected,"T13_SIGNED_INPUT_CHANGED_DURING_CENSUS")
        phase_pins={}
        for role in ROLES:
            phase=run.path/("llwr-v2-"+role+"-bridge-v1")
            for path in sorted(phase.iterdir()):
                need(re.fullmatch(r"(?:request|response|intent|action-result)-[0-9]{4}\.json",path.name),"T13_PHASE_EVIDENCE_FILE_SCOPE")
                C.read(path,4*1024**2);phase_pins[str(path.relative_to(run.path))]=C.digest(path)
                if path.name.startswith("response-"):
                    for frame in document(path)["response_frames"]:
                        actual=checked_pin(frame,run.path/"evidence/recovery-convergence",FRAME)
                        phase_pins[str(actual.relative_to(run.path))]=frame["sha256"]
        atomic_new(output/"phase-input-closure.json",dict(schema="cec-llwr-t13-phase-input-closure-v1",files_sha256=phase_pins,
            consumer_plans=value["consumer_plans"],manifest_sha256=run.manifest_hash,scenario_sha256=value["scenario_sha256"]))
        result["signed_replay"]=verified
        result["status"]="PASS" if result["independent_native_census"].get("status")=="PASS" else "FAIL"
    except BaseException as error:
        result["status"]="FAIL"
        result["failure_code"]=str(error) if isinstance(error,C.Refused) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}",str(error)) else "T13_INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
        try:
            for service,_,_ in services:
                C.stop_group(service,10)
            need(bridge is not None,"T13_NO_NATIVE_FINALIZATION_CONTEXT")
            bridge.deadline=whole_deadline
            bridge.heal()
            need(run.start()["ready"],"T13_FAILURE_FINAL_REJOIN_NOT_READY")
            captured,_=closed_verify(value,run,runtime,logs,"failure-final-four-signed-replays",result["commands"],whole_deadline)
            result["signed_replay"]=captured
            result["independent_native_census"]=None
            result["native_census_reason"]="INCOMPLETE_EPISODES_OR_WALLET_OUTCOMES"
        except BaseException:
            result["finalization_failure_code"]="T13_FAILURE_FINAL_SIGNED_REPLAY_UNAVAILABLE"
    finally:
        signal.alarm(CLEANUP)
        result["cleanup_failure_stages"]=owned_cleanup(run,bridge,services)
        if bridge is not None:
            result["commands"].extend(bridge.commands)
            result["native_proxy_counters"]=getattr(bridge,"cleanup_proxy_snapshot",None)
        result["cleanup"]="FAILED" if result["cleanup_failure_stages"] else "STOPPED_REAPED"
        if result["cleanup_failure_stages"]:result["status"]="FAIL"
        signal.alarm(0)
        atomic_new(output/"result.json",result)
    return {key:result[key] for key in ("status","cell","attempt_id","cleanup","native_initialized")}

def execute(args):
    if args.inner_parent_netns:return execute_inner(args)
    value,_,_,_,_,_,run=preflight(args,True)
    C.host_preflight()
    need(C.ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0)==0,"T13_OUTER_SUBREAPER")
    parent=os.stat("/proc/self/ns/net")
    outer=C.directory(Path(value["run_directory"])/"evidence"/(value["attempt_id"]+"-supervisor"))
    commands=[];child,paths,record=spawn(["/usr/bin/unshare","--user","--map-current-user","--keep-caps","--net",sys.executable,"-B",str(Path(__file__).resolve()),"execute","--plan",str(args.plan),"--attempt-ledger",str(args.attempt_ledger),"--inner-parent-netns",f"{parent.st_dev}:{parent.st_ino}"],outer,"whole-continuation",commands)
    try:
        try:child.wait(timeout=WHOLE+CLEANUP)
        except subprocess.TimeoutExpired:raise C.Refused("T13_WHOLE_RUN_DEADLINE_UNKNOWN") from None
    finally:
        try:
            command_receipt(child,paths,record)
        finally:
            record["outer_cleanup_failures"] = owned_cleanup(run,None,[])
        atomic_new(outer/"receipt.json",dict(schema="cec-llwr-v2-additional-supervisor-v1",attempt_id=value["attempt_id"],scenario_sha256=C.digest(args.plan),commands=commands,whole_seconds=WHOLE,cleanup_seconds=CLEANUP))
    summary=document(paths[0])
    need(type(summary) is dict and set(summary)=={"status","cell","attempt_id","cleanup","native_initialized"}
         and summary["status"] in ("PASS","FAIL") and summary["cell"]=="T13"
         and summary["attempt_id"]==value["attempt_id"] and summary["native_initialized"] is False
         and child.returncode==(0 if summary["status"]=="PASS" else 1),"T13_INNER_ACTUAL_RESULT_BINDING")
    if record["outer_cleanup_failures"]:summary.update(status="FAIL",cleanup="FAILED")
    return summary

def main():
    parser=argparse.ArgumentParser(description=__doc__);items=parser.add_subparsers(dest="command",required=True)
    item=items.add_parser("plan")
    for name in ("run-dir","plan-out","consumer-source"):item.add_argument("--"+name,required=True,type=Path)
    for name in ("runtime-build","fault-build","candidate-build","consumer-role","attempt-id","previous-attempt-id"):item.add_argument("--"+name,required=True)
    item.add_argument("--consumer-plan",type=Path,action="append",required=True)
    for command in ("preflight","execute"):
        item=items.add_parser(command);item.add_argument("--plan",required=True,type=Path);item.add_argument("--attempt-ledger",required=True,type=Path)
        if command=="execute":item.add_argument("--inner-parent-netns")
    args=parser.parse_args();os.umask(0o077)
    if args.command=="plan":
        value=declaration(args);atomic_new(R.path_under_local(args.plan_out),value)
        result=dict(status="NOT_RUN",plan_sha256=C.digest(args.plan_out),native_initialized=False)
    elif args.command=="preflight":
        preflight(args);result=dict(status="NOT_RUN",preflight="PASS",native_initialized=False)
    else:result=execute(args)
    print(json.dumps(result,sort_keys=True,allow_nan=False));return int(result.get("status")=="FAIL")

if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception:
        print(json.dumps(dict(status="BLOCKED",failure_code="T13_PREFLIGHT_OR_SUPERVISOR_REFUSED")),file=sys.stderr)
        raise SystemExit(1)
