#!/usr/bin/env python3
"""Inactive T06 retained-network native submit-reply-loss qualification.

No initializer, payment constructor or Resolve here. Explicit opted-in Recover is issued by the real Rust client/runtime; controller only forwards and faults transport.
Forward original runtime HTTP body; after the genuine node reply, kill only the
qualified original Rust process before forwarding any response bytes. Root must
precharge the retained continuation and supply external whole/cleanup watchdogs.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import importlib.util

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve(strict=True)
M6 = ROOT / "scripts/cec-llwr-recovery-candidate.py"
M6_SHA = "c5118c9ae43ed26574f1ce2377ea3ef6b6e51199fde2809fa0766de7104d8e37"
DRIVER = ROOT / "crates/cec-wallet/examples/llwr_child_submit_loss.rs"
WHOLE, CLEANUP, MAX_REQUEST, MAX_RESPONSE = 10800, 150, 65536, 64 * 1024**2
FINAL_REPLAY, FINAL_ORACLES, PUBLICATION = 1800, 900, 30
WORKLOAD = WHOLE - FINAL_REPLAY - FINAL_ORACLES - CLEANUP - PUBLICATION
SCHEMA = "cec-llwr-child-submit-loss-scenario-v1"

# Import reviewed private resource/path/lifecycle helpers, never their M6 run.
with M6.open("rb") as stream:
    if hashlib.file_digest(stream,"sha256").hexdigest() != M6_SHA:
        raise SystemExit("T06_MAINTAINED_HELPER_CHANGED")
spec=importlib.util.spec_from_file_location("llwr_child_submit_loss_common",M6)
R=importlib.util.module_from_spec(spec);sys.modules[spec.name]=R;spec.loader.exec_module(R)
C=R.C;need=C.need;document=R.document;atomic_new=R.atomic_new

def decode(raw):
    def unique(pairs):
        value={}
        for key,item in pairs:
            need(key not in value,"DUPLICATE_JSON_FIELD");value[key]=item
        return value
    value=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:need(False,"NONFINITE_JSON"))
    need(type(value) is dict,"JSON_OBJECT_REQUIRED");return value

RETAINED_SCHEMA = "cec-llwr-child-submit-loss-scenario-v2"
ID_FIELDS = ("original_command_id","recipient_receive_id","sender_receive_id","successor_command_id")

def retained_directory(path):
    path=Path(path);C.private(path,True)
    info=path.lstat()
    need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
         and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700,
         "RETAINED_OWNER700_DIRECTORY_REQUIRED")

def retained_identity(info):
    return (info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_nlink,info.st_size,
            info.st_mtime_ns,info.st_ctime_ns)

def retained_pin(value, maximum=256*1024):
    need(type(value) is dict and set(value)=={"path","sha256"}
         and C.HEX.fullmatch(value["sha256"] or ""),"STRICT_RETAINED_PIN")
    path=Path(value["path"])
    need(path.is_absolute() and ".." not in path.parts and path.resolve(strict=True)==path,"RETAINED_CANONICAL_PIN")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(fd);named=path.lstat()
        need(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid()
             and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1
             and before.st_size<=maximum and retained_identity(before)==retained_identity(named),
             "RETAINED_OWNER600_SINGLE_FILE_REQUIRED")
        raw=bytearray()
        while True:
            part=os.read(fd,min(65536,maximum+1-len(raw)))
            if not part:break
            raw.extend(part)
            need(len(raw)<=maximum and len(raw)<=before.st_size,"RETAINED_INPUT_CHANGED")
        after=os.fstat(fd);named=path.lstat()
        need(len(raw)==before.st_size and retained_identity(before)==retained_identity(after)
             and retained_identity(after)==retained_identity(named)
             and path.resolve(strict=True)==path and hashlib.sha256(raw).hexdigest()==value["sha256"],
             "RETAINED_INPUT_METADATA_CHANGED")
        return decode(bytes(raw))
    finally:os.close(fd)

def retained_context(context, directory):
    need(type(context) is dict and set(context)=={"socket","state","identity"},"STRICT_RETAINED_CONTEXT")
    directory=Path(directory);state=directory/"client";socket_path=directory/"sock"
    need(context["socket"]==str(socket_path) and context["state"]==str(state)
         and context["identity"]["path"]==str(state/"context.json"),"ORIGINAL_CLIENT_CONTEXT_SCOPE")
    # Read only existing DATA; never instantiate a client or create a directory.
    retained_directory(directory);retained_directory(state)
    identity=retained_pin(context["identity"],4096)
    retained_directory(directory);retained_directory(state)
    need(set(identity)=={"schema","socket_path_sha256_hex","owner_uid"}
         and identity["schema"]=="cec-wallet-runtime-client-context-v1"
         and type(identity["owner_uid"]) is int and identity["owner_uid"]==0
         and identity["socket_path_sha256_hex"]==hashlib.sha256(os.fsencode(socket_path)).hexdigest(),
         "ORIGINAL_MAPPED_ROOT_CONTEXT_BINDING")
    return identity

def retained_request(context, pin, command_id, kind):
    retained_directory(context["state"])
    record=retained_pin(pin,128*1024)
    retained_directory(context["state"])
    need(set(record)=={"schema","local_request_id","socket_path_sha256_hex","request_sha256_hex","request"}
         and record["schema"]=="cec-wallet-runtime-client-request-v1"
         and re.fullmatch(r"[0-9a-f]{32}",record["local_request_id"] or "")
         and pin["path"]==str(Path(context["state"])/(record["local_request_id"]+".request.json"))
         and record["socket_path_sha256_hex"]==hashlib.sha256(os.fsencode(context["socket"])).hexdigest(),"ORIGINAL_RETAINED_REQUEST_CONTEXT")
    request=record["request"];need(type(request) is dict and set(request)=={"schema","command"}
        and request["schema"]=="cec-wallet-runtime-ipc-v1","ORIGINAL_REQUEST_CODEC")
    command=request["command"];fields={"command","command_id"}|({"address","amount"} if kind=="prepare" else set())
    need(type(command) is dict and set(command)==fields and command["command"]==kind
         and command["command_id"]==command_id,"ORIGINAL_TYPED_REQUEST_ASSOCIATION")
    canonical_command=dict(command=kind,command_id=command_id)
    if kind=="prepare":
        need(type(command["amount"]) is int and command["amount"]==100 and type(command["address"]) is str
             and 0<len(command["address"].encode())<=4096,"ORIGINAL_PREPARE100_REQUIRED")
        canonical_command.update(address=command["address"],amount=100)
    # Exact known RuntimeRequest/typed-command field order, matching Rust serde.
    canonical=json.dumps(dict(schema=request["schema"],command=canonical_command),separators=(',',':'),ensure_ascii=False).encode()
    need(len(canonical)<=65536 and record["request_sha256_hex"]==hashlib.sha256(canonical).hexdigest(),"ORIGINAL_CANONICAL_REQUEST_SHA")
    return record

def retained_setup_binding(setup, run, run_id, manifest_sha256, output, ipc, first_api):
    need(type(setup) is dict and set(setup)=={"prior_driver_plan","prior_terminal_review","sender_client",
        "recipient_client","prepare_request","sender_receive_request","recipient_receive_request"}
        ,"STRICT_RETAINED_SETUP_FIELDS")
    prior=retained_pin(setup["prior_driver_plan"])
    need(prior.get("schema")=="cec-llwr-child-submit-loss-driver-v1" and "retained_setup" not in prior
         and setup["prior_driver_plan"]["path"]==str(Path(prior["output_directory"])/"driver-plan.json")
         and prior["run_directory"]==str(run) and prior["run_id"]==run_id and prior["run_manifest_sha256"]==manifest_sha256
         and prior["original_sender_config"]==str(Path(run)/"wallet-configs/late.json")
         and prior["original_recipient_config"]==str(Path(run)/"wallet-configs/late-recipient.json")
         and prior["original_api_address"]==first_api and prior["original_amount"]==100 and prior["successor_amount"]==99
         and Path(prior["output_directory"]).is_relative_to(Path(run)/"evidence")
         and prior["output_directory"]!=str(output) and prior["ipc_directory"]!=str(ipc),"SAME_ORIGINAL_RETAINED_SETUP_REQUIRED")
    ids={key:prior[key] for key in ID_FIELDS}
    need(all(re.fullmatch(r"[0-9a-f]{32}",value or "") for value in ids.values()) and len(set(ids.values()))==4,"ORIGINAL_FOUR_DISTINCT_IDS")
    review=retained_pin(setup["prior_terminal_review"])
    need(review.get("status")=="CONFIRMED_TERMINAL_FAIL_SOURCE_FIXTURE_COUNTER_GUARD_NATIVE_REPLY_LOSS_NOT_QUALIFIED","PRIOR_COUNTER_FAILURE_REVIEW_REQUIRED")
    retained_context(setup["sender_client"],Path(prior["ipc_directory"])/"s")
    retained_context(setup["recipient_client"],Path(prior["ipc_directory"])/"r")
    retained_request(setup["sender_client"],setup["prepare_request"],ids["original_command_id"],"prepare")
    retained_request(setup["sender_client"],setup["sender_receive_request"],ids["sender_receive_id"],"receive")
    retained_request(setup["recipient_client"],setup["recipient_receive_request"],ids["recipient_receive_id"],"receive")
    return ids

def bindings():
    return {**R.sources(),str(DRIVER.relative_to(ROOT)):C.digest(DRIVER),str(M6.relative_to(ROOT)):M6_SHA}

def declaration(args):
    need(re.fullmatch(r"B1-N4-[0-9]{2}-T06CHILD-cont[0-9]{2}",args.attempt_id or ""),"EXACT_T06_CONTINUATION_ID")
    need(re.fullmatch(r"B1-N4-[0-9]{2}",args.network_attempt_id or ""),"RETAINED_NETWORK_ATTEMPT_ID")
    need(args.attempt_id.startswith(args.network_attempt_id+"-"),"SAME_ORIGINAL_NETWORK_ID")
    for value in (args.runtime_build,args.candidate_build,args.fault_build):need(C.HEX.fullmatch(value or ""),"EXACT_BUILD_ID_REQUIRED")
    run=R.path_under_local(args.run_dir);ipc=R.path_under_local(args.ipc_dir)
    need(len(str(ipc).encode())<=50 and not ipc.exists(),"NEW_SHORT_PRIVATE_IPC_REQUIRED")
    network=R.document(R.NETWORK)
    need(network["validator_count"]==4 and network["recovery_contract"]=="cec-recovery-convergence-v2"
         and [(row["name"],row["allocations_atomic"]) for row in network["wallets"] if row["name"] in ("late","late-recipient")]==[("late",["101"]),("late-recipient",[])],"ORIGINAL_UNTOUCHED_PAIR_REQUIRED")
    host,port=args.proxy_address.rsplit(":",1)
    need(host=="127.0.0.1" and port.isdecimal() and 0<int(port)<65536,"FINITE_LOOPBACK_PROXY")
    value = dict(schema=SCHEMA,goal="CEC-LLWR-v1.0",phase="G5",cell="T06",arm="B1",status="NOT_RUN",
        attempt_id=args.attempt_id,network_attempt_id=args.network_attempt_id,run_directory=str(run),
        output_directory=str(run/"evidence"/args.attempt_id),ipc_directory=str(ipc),proxy_address=args.proxy_address,
        runtime_build=args.runtime_build,candidate_build=args.candidate_build,fault_build=args.fault_build,
        source_sha256=bindings(),controller_sha256=C.digest(__file__),driver_source_sha256=C.digest(DRIVER),
        network_plan_sha256=C.digest(R.NETWORK),network_plan=network,
        scope=dict(sender_alias="late",recipient_alias="late-recipient",allocation_atomic="101",
                   first_amount_atomic="100",successor_amount_atomic="99",original_held_effects=0,child_effects=1,successor_effects=1,
                   child_fees_atomic="1",control_fees_atomic="0",total_new_fees_atomic="2",recovery_children=1,original_state_retained=True),
        boundaries=dict(actual_node_submit_reply_required=True,node_response_bytes_forwarded_before_kill=0,
            authenticated_rust_pid_start_executable_group=True,unchanged_request_body=True,
            live_exact_child_ipc_query_response_held=True,native_peer_hold=["v002","v003"],
            heal_only_after_same_byte_child_retry_reply=True,all_four_native_apis_remain_running=True,
            private_command_inspection_schema="cec-wallet-command-inspection-v1",child_command_derivation="production-automatic-candidate0-v1"),
        deadlines=dict(whole_seconds=WHOLE,cleanup_seconds=CLEANUP,epoch_seconds=1800,
            workload_seconds=WORKLOAD,final_oracles_seconds=FINAL_ORACLES,publication_seconds=PUBLICATION,
                       independent_replay_seconds=1800,proxy_transaction_seconds=5),
        resources=dict(proof_threads=2,go_workers=1,proxy_workers=4,proxy_queue=4,ipc_normal_workers=2,ipc_control_workers=1,ipc_normal_queue=4,ipc_control_queue=2),
        signed_census="Four independent native full Ledger replays before/after; exact retained prefix, new child Seal/Resolve and one successor; original held/uncommitted; delta fees2.",
        uncertain_outcome="Preserve original command/local request/bytes; never replace idempotency key.",
        initializer="FORBIDDEN: retained same original B1-N4 state only; root prospectively charges one continuation.")
    if getattr(args,"retained_setup",None) is not None:
        C.private(args.retained_setup)
        collected=document(args.retained_setup,256*1024)
        need(type(collected) is dict and type(collected.get("retained_setup")) is dict,"REVIEWED_RETAINED_METADATA_REQUIRED")
        value.update(schema=RETAINED_SCHEMA,retained_setup=collected["retained_setup"])
    return value

def ledger_check(value,ledger,scenario,driver=None,inner=False):
    rows=ledger.get("attempts",[])
    need(ledger.get("goal")==value["goal"] and ledger.get("current_phase")=="G5","CURRENT_LLWR_G5_REQUIRED")
    ids=[row.get("attempt_id") for row in rows]
    need(all(type(item) is str for item in ids) and len(ids)==len(set(ids)),"UNIQUE_ATTEMPT_IDS")
    fresh=sum(row.get("kind")=="fresh_initialization" for row in rows)
    continuations=sum(row.get("kind")=="retained_continuation" for row in rows)
    need(fresh<=12 and continuations<=16 and fresh+continuations==len(rows),"LLWR_NATIVE_BUDGET")
    need(ledger.get("budget",{}).get("max_fresh_network_initializations")==12
         and ledger.get("budget",{}).get("max_retained_network_continuations")==16,"BUDGET_BINDING")
    matches=[row for row in rows if row.get("attempt_id")==value["attempt_id"]]
    need(len(matches)==1,"PROSPECTIVE_T06_CONTINUATION_REQUIRED");row=matches[0]
    need(row.get("kind")=="retained_continuation" and row.get("outcome")==("CONTINUATION_INVOKED" if inner else "NOT_RUN")
         and row.get("network_attempt_id")==value["network_attempt_id"] and row.get("end") is None
         and row.get("state_identity",{}).get("run_directory")==value["run_directory"]
         and row.get("prospective_plan",{}).get("plan_sha256")==scenario,"PROSPECTIVE_RETAINED_T06_BINDING")
    previous=[item for item in rows if item.get("attempt_id")==value["network_attempt_id"]]
    need(len(previous)==1 and previous[0].get("kind")=="fresh_initialization"
         and previous[0].get("end") is not None and previous[0].get("processes_reaped") is True,
         "ORIGINAL_B1_N4_TERMINAL_REAPED_REQUIRED")
    if driver is not None:need(row.get("prospective_runtime_plan",{}).get("driver_plan_sha256")==driver,"PROSPECTIVE_DERIVED_CONFIG_REQUIRED")
    return row

def preflight(args,driver=False,inner=False):
    value=document(args.plan)
    retained = value.get('schema') == RETAINED_SCHEMA
    need(set(value)==({'schema','goal','phase','cell','arm','status','attempt_id','network_attempt_id','run_directory',
        'output_directory','ipc_directory','proxy_address','runtime_build','candidate_build','fault_build','source_sha256',
        'controller_sha256','driver_source_sha256','network_plan_sha256','network_plan','scope','boundaries','deadlines',
        'resources','signed_census','uncertain_outcome','initializer'} | ({'retained_setup'} if retained else set())), 'STRICT_SCENARIO_FIELDS')
    need(value.get('goal')=='CEC-LLWR-v1.0' and value.get('phase')=='G5' and value.get('cell')=='T06'
        and value.get('arm')=='B1' and value.get('status')=='NOT_RUN','STRICT_SCENARIO_IDENTITY')
    need(value.get("schema") in (SCHEMA,RETAINED_SCHEMA) and value["source_sha256"]==bindings()
         and value["controller_sha256"]==C.digest(__file__) and value["driver_source_sha256"]==C.digest(DRIVER)
         and value["network_plan"]==document(R.NETWORK) and value["network_plan_sha256"]==C.digest(R.NETWORK),"FROZEN_T06_SOURCES_CHANGED")
    need(value["scope"]==dict(sender_alias="late",recipient_alias="late-recipient",allocation_atomic="101",
        first_amount_atomic="100",successor_amount_atomic="99",original_held_effects=0,child_effects=1,successor_effects=1,
        child_fees_atomic="1",control_fees_atomic="0",total_new_fees_atomic="2",recovery_children=1,original_state_retained=True)
        and value["boundaries"]==dict(actual_node_submit_reply_required=True,node_response_bytes_forwarded_before_kill=0,
            authenticated_rust_pid_start_executable_group=True,unchanged_request_body=True,
            live_exact_child_ipc_query_response_held=True,native_peer_hold=["v002","v003"],
            heal_only_after_same_byte_child_retry_reply=True,all_four_native_apis_remain_running=True,
            private_command_inspection_schema="cec-wallet-command-inspection-v1",child_command_derivation="production-automatic-candidate0-v1"),"EXACT_T06_POPULATION_AND_BOUNDARY")
    need(value["deadlines"]==dict(whole_seconds=WHOLE,cleanup_seconds=CLEANUP,epoch_seconds=1800,independent_replay_seconds=1800,proxy_transaction_seconds=5,
        workload_seconds=WORKLOAD,final_oracles_seconds=FINAL_ORACLES,publication_seconds=PUBLICATION)
         and value["resources"]==dict(proof_threads=2,go_workers=1,proxy_workers=4,proxy_queue=4,ipc_normal_workers=2,ipc_control_workers=1,ipc_normal_queue=4,ipc_control_queue=2),"T06_RESOURCE_SCOPE_CHANGED")
    need(re.fullmatch(r'B1-N4-[0-9]{2}-T06CHILD-cont[0-9]{2}',value['attempt_id'] or '')
         and re.fullmatch(r'B1-N4-[0-9]{2}',value['network_attempt_id'] or '')
         and value['attempt_id'].startswith(value['network_attempt_id']+'-'),'STRICT_RETAINED_IDENTITIES')
    for field in ('runtime_build','candidate_build','fault_build'):need(C.HEX.fullmatch(value[field] or ''),'EXACT_BUILD_ID_REQUIRED')
    run_path=R.path_under_local(Path(value['run_directory']));ipc_path=R.path_under_local(Path(value['ipc_directory']))
    need(Path(value['output_directory'])==run_path/'evidence'/value['attempt_id'] and len(str(ipc_path).encode())<=50,'STRICT_RETAINED_PATH_SCOPE')
    host,port=value['proxy_address'].rsplit(':',1)
    need(host=='127.0.0.1' and port.isdecimal() and 0<int(port)<65536,'FINITE_LOOPBACK_PROXY')
    ledger_check(value,document(args.attempt_ledger),C.digest(args.plan),C.digest(args.driver_plan) if driver else None,inner)
    artifacts=R.load(ROOT/"scripts/cec_artifacts.py","llwr_child_submit_loss_artifacts");store=artifacts.Store(C.STORE)
    runtime,fault,candidate=[store.select(value[key])[1] for key in ("runtime_build","fault_build","candidate_build")]
    need("llwr_child_submit_loss" in candidate["roles"],"ACTUAL_SUBMIT_LOSS_ROLE_REQUIRED")
    pins=candidate.get("provenance",{}).get("source_manifest",candidate.get("provenance",{}).get("source_files_sha256",{}))
    required={**R.compiled_source_inventory(),str(DRIVER.relative_to(ROOT)):value["driver_source_sha256"]}
    need(type(pins) is dict and all(pins.get(name)==expected for name,expected in required.items()),"FULL_COMPILED_CANDIDATE_SOURCE_BINDING")
    need(len(pins)<=16384,"FINITE_ARTIFACT_SOURCE_CENSUS")
    for name,expected in pins.items():
        path=ROOT/name
        need(not Path(name).is_absolute() and ".." not in Path(name).parts and path.is_file()
             and path.resolve(strict=True)==path and C.digest(path)==expected,"CLAIMED_CANDIDATE_SOURCE_CHANGED")
    for bundle in (runtime,fault,candidate):
        for pin in bundle["roles"].values():store.verify(pin["sha256"],pin["bytes"])
    controller=R.load(ROOT/"scripts/cec-recovery-convergence.py","llwr_child_submit_loss_oracle")
    controller.checked_sources(fault["provenance"])
    lab=C.module(ROOT/"scripts/cec-lab","llwr_child_submit_loss_lab");run=lab.Run(Path(value["run_directory"]))
    need(run.processes() and not any(run.check_process(row) for row in run.processes())
         and all(row.get("controller_reaped") for row in run.processes()),"RETAINED_NATIVE_PROCESSES_REAPED")
    need(not (run.path/(value["attempt_id"]+"-ONCE.json")).exists(),"NEVER_STARTED_T06_PHASE")
    for name in ("input-plan.json","normalized-plan.json"):need(document(run.path/name)==value["network_plan"],"ORIGINAL_N4_PLAN_CHANGED")
    for name,pin in runtime["roles"].items():need(run.manifest["binaries"].get(name,{}).get("sha256")==pin["sha256"],"ORIGINAL_NATIVE_ROLE_CHANGED")
    original_ids = (retained_setup_binding(value["retained_setup"],run.path,run.manifest["run_id"],run.manifest_hash,
        value["output_directory"],value["ipc_directory"],run.manifest["validators"][0]["api_address"]) if retained else None)
    C.host_preflight()
    if driver:
        plan=document(args.driver_plan)
        need(set(plan)==({'schema','run_directory','run_id','run_manifest_sha256','prospective_plan_sha256','output_directory','ipc_directory',
            'original_sender_config','original_recipient_config','sender_config','sender_sha256','recipient_config','recipient_sha256',
            'proxy_address','original_api_address','original_command_id','recipient_receive_id','sender_receive_id','successor_command_id',
            'original_amount','successor_amount','phase_deadline_seconds','command_inspection_schema','child_command_derivation'} | ({'retained_setup'} if retained else set())), 'STRICT_PRIVATE_DRIVER_FIELDS')
        need(plan["prospective_plan_sha256"]==C.digest(args.plan) and plan["run_manifest_sha256"]==run.manifest_hash
             and plan["proxy_address"]==value["proxy_address"],"EXACT_PRIVATE_DRIVER_PLAN")
        need(plan.get("schema")==("cec-llwr-child-submit-loss-driver-v2" if retained else "cec-llwr-child-submit-loss-driver-v1") and plan.get("run_id")==run.manifest["run_id"]
             and plan.get("run_directory")==str(run.path) and plan.get("output_directory")==value["output_directory"]
             and plan.get("ipc_directory")==value["ipc_directory"] and plan.get("phase_deadline_seconds")==1800
             and plan.get("original_amount")==100 and plan.get("successor_amount")==99
             and plan.get("command_inspection_schema")=="cec-wallet-command-inspection-v1" and plan.get("child_command_derivation")=="production-automatic-candidate0-v1"
             and plan.get("original_api_address")==run.manifest["validators"][0]["api_address"],"STRICT_PRIVATE_DRIVER_SHAPE")
        ids=[plan[key] for key in ("original_command_id","recipient_receive_id","sender_receive_id","successor_command_id")]
        need(all(re.fullmatch(r"[0-9a-f]{32}",key or "") for key in ids) and len(set(ids))==4,"STABLE_DISTINCT_LOCAL_IDS")
        if retained:
            need(plan.get("retained_setup")==value["retained_setup"]
                and all(plan[key]==original_ids[key] for key in ID_FIELDS),"ORIGINAL_IDS_REQUESTS_CONTEXTS_CHANGED")
        for role,alias,endpoint in (("sender","late",value["proxy_address"]),("recipient","late-recipient",plan["original_api_address"])):
            original=run.path/f"wallet-configs/{alias}.json";path=Path(plan[role+"_config"])
            need(plan["original_"+role+"_config"]==str(original) and path==Path(value["output_directory"])/(role+".json")
                 and C.digest(path)==plan[role+"_sha256"],"ORIGINAL_DERIVED_CONFIG_CHANGED")
            need(run.manifest["immutable_files_sha256"][str(original.relative_to(run.path))]==C.digest(original),"ORIGINAL_CONFIG_PIN_CHANGED")
            wanted=document(original);wanted["api_address"]=endpoint
            need(document(path)==wanted,"ONLY_NATIVE_TRANSPORT_ENDPOINT_MAY_DIFFER")
            C.private(path)
    return value,store,runtime,fault,candidate,controller,lab,run

def prepare(args):
    value,*_,run=preflight(args)
    output=Path(value["output_directory"]);need(not output.exists(),"NEW_PRIVATE_EVIDENCE_REQUIRED");C.private(output.parent,True);output.mkdir(mode=0o700)
    ipc=Path(value["ipc_directory"]);ipc.mkdir(mode=0o700)
    configs={};api=run.manifest["validators"][0]["api_address"]
    retained = value["schema"] == RETAINED_SCHEMA
    original_ids = (retained_setup_binding(value["retained_setup"],run.path,run.manifest["run_id"],run.manifest_hash,
        output,ipc,api) if retained else None)
    for role,alias,address in (("sender","late",value["proxy_address"]),("recipient","late-recipient",api)):
        original=run.path/f"wallet-configs/{alias}.json";config=document(original);config["api_address"]=address
        path=output/f"{role}.json";atomic_new(path,config)
        configs.update({role+"_config":str(path),role+"_sha256":C.digest(path),"original_"+role+"_config":str(original)})
    driver=dict(schema=("cec-llwr-child-submit-loss-driver-v2" if retained else "cec-llwr-child-submit-loss-driver-v1"),run_directory=str(run.path),run_id=run.manifest["run_id"],run_manifest_sha256=run.manifest_hash,
        prospective_plan_sha256=C.digest(args.plan),output_directory=str(output),ipc_directory=str(ipc),**configs,
        proxy_address=value["proxy_address"],original_api_address=api,
        **(original_ids if retained else {key:os.urandom(16).hex() for key in ID_FIELDS}),
        original_amount=100,successor_amount=99,phase_deadline_seconds=1800,command_inspection_schema="cec-wallet-command-inspection-v1",child_command_derivation="production-automatic-candidate0-v1")
    if retained: driver["retained_setup"]=value["retained_setup"]
    atomic_new(output/"driver-plan.json",driver)
    return dict(status="NOT_RUN",driver_plan_sha256=C.digest(output/"driver-plan.json"),
        derived_config_sha256={role:driver[role+"_sha256"] for role in ("sender","recipient")},native_started=False)


class IPCProxy:
    """Two normal workers+one dedicated control, finite queues and UID/PID auth.
    The original Recover response is dropped; once the native child reply is
    available, one fresh exact-child query response is held through actual kill.
    """
    def __init__(self,parent,target,output):
        self.parent=Path(parent);self.target=Path(target);self.output=output
        self.parent.mkdir(mode=0o700);C.private(self.parent,True)
        self.stop=threading.Event();self.lock=threading.Lock();self.live=set();self.listeners=[];self.threads=[];self.records=[]
        self.failure=None;self.pid=None;self.target_records={};self.child_command=None;self.original=None
        self.crashing=threading.Event();self.transport_epoch=0;self.expected_crash_transport_losses=0
        self.child_tx=None;self.hold=False;self.held=threading.Event();self.query_receipt=None;self.query_conn=None;self.query_deadline=None
        for control,count,capacity in ((False,2,4),(True,1,2)):
            leaf='sock.control' if control else 'sock';path=self.parent/leaf
            listener=socket.socket(socket.AF_UNIX);listener.bind(str(path));os.chmod(path,0o600);listener.listen(8);listener.settimeout(.2)
            m=path.lstat();self.records.append(dict(path=str(path),device=m.st_dev,inode=m.st_ino,owner_uid=m.st_uid,mode=384))
            q=queue.Queue(maxsize=capacity);self.listeners.append((listener,q,control))
            for index in range(count):self.threads.append(threading.Thread(target=self.worker,args=(q,control),name=f'child-ipc-{control}-{index}'))
            self.threads.append(threading.Thread(target=self.accept,args=(listener,q),name=f'child-ipc-accept-{control}'))
        for t in self.threads:t.start()
    def accept(self,listener,q):
        while not self.stop.is_set():
            try:conn,_=listener.accept()
            except socket.timeout:continue
            except OSError:break
            try:q.put_nowait(conn)
            except queue.Full:conn.close()
    @staticmethod
    def peer(conn):
        import struct
        return struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    @staticmethod
    def exact(conn,size,end):
        raw=bytearray()
        while len(raw)<size:
            need(time.monotonic()<end,'IPC_FRAME_DEADLINE');conn.settimeout(max(.001,end-time.monotonic()))
            part=conn.recv(size-len(raw));need(part,'IPC_FRAME_TRUNCATED');raw.extend(part)
        return bytes(raw)
    @classmethod
    def frame(cls,conn,end):
        prefix=cls.exact(conn,4,end);size=int.from_bytes(prefix,'big');need(0<size<=65536,'IPC_FRAME_BOUND')
        raw=cls.exact(conn,size,end);conn.settimeout(max(.001,end-time.monotonic()));need(conn.recv(1)==b'','IPC_FRAME_EXTRA_BYTES')
        return prefix+raw,decode(raw)
    def bind(self,pid,ready,child_command,original):
        with self.lock:
            self.pid=pid['pid'];self.child_command=child_command;self.original=original
            self.target_records={Path(r['path']).name:r for r in ready['sockets'] if Path(r['path']).parent==self.target}
            need(set(self.target_records)=={'sock','sock.control'},'EXACT_ACTUAL_IPC_BACKEND')
    def arm(self,tx):
        with self.lock:self.child_tx=tx;self.hold=True
    def identity(self,path,record):
        m=path.lstat();need(stat.S_ISSOCK(m.st_mode) and m.st_uid==os.getuid() and stat.S_IMODE(m.st_mode)==0o600
            and m.st_dev==record['device'] and m.st_ino==record['inode'],'ACTUAL_BACKEND_SOCKET_INODE_CHANGED')
    def worker(self,q,control):
        while not self.stop.is_set():
            try:conn=q.get(timeout=.2)
            except queue.Empty:continue
            with self.lock:self.live.add(conn);epoch=self.transport_epoch
            try:
                end=time.monotonic()+1.2;peer=self.peer(conn)
                with self.lock:pid=self.pid;command=self.child_command;original=self.original;epoch=self.transport_epoch
                need(peer[0]==pid and peer[1]==os.getuid(),'IPC_ACTUAL_RUST_REQUESTER_REQUIRED')
                wire,request=self.frame(conn,end)
                need(set(request)=={'schema','command'} and request['schema']=='cec-wallet-runtime-ipc-v1','STRICT_ACTUAL_IPC_SCHEMA')
                body=request.get('command',{});kind=body.get('command')
                need(kind in ('recover','command_status'),'IPC_FINANCIAL_SCOPE_FIXED')
                need(not control and body.get('command_id')==command,'IPC_EXACT_CHILD_COMMAND')
                if kind=='recover':need(body==dict(command='recover',command_id=command,original_tx_id_hex=original),'IPC_EXACT_ORIGINAL_RECOVER')
                else:need(body==dict(command='command_status',command_id=command),'IPC_EXACT_CHILD_QUERY')
                with self.lock:record=self.target_records['sock']
                path=self.target/'sock';self.identity(path,record)
                with socket.socket(socket.AF_UNIX) as upstream:
                    upstream.settimeout(max(.001,end-time.monotonic()));upstream.connect(str(path))
                    need(self.peer(upstream)[:2]==(pid,os.getuid()),'IPC_GENUINE_DAEMON_PEER_REQUIRED')
                    self.identity(path,record);upstream.sendall(wire);upstream.shutdown(socket.SHUT_WR)
                    reply,decoded=self.frame(upstream,end)
                need(decoded.get('schema')=='cec-wallet-runtime-ipc-v1' and decoded.get('command_id') in (None,command),'STRICT_ACTUAL_IPC_REPLY')
                if kind=='recover':
                    need(decoded.get('status') in ('accepted','observed'),'ACTUAL_RECOVER_ACCEPTANCE_REQUIRED')
                    atomic_new(self.output/'recover-ipc-request.bin',wire)
                    atomic_new(self.output/'recover-ipc-reply.bin',reply)
                    atomic_new(self.output/'recover-ipc-withheld.json',dict(schema='cec-llwr-child-ipc-withheld-v1',command_id=command,
                        request_sha256=hashlib.sha256(wire).hexdigest(),reply_sha256=hashlib.sha256(reply).hexdigest(),ipc_response_bytes_forwarded=0,
                        operation='recover',note='financial work remains asynchronous; client durable Unknown expected'))
                    continue
                with self.lock:holding=self.hold;tx=self.child_tx
                if holding and decoded.get('transaction_id_hex') is not None:
                    need(decoded['transaction_id_hex']==tx,'ACTUAL_CHILD_QUERY_OUTBOX_REQUIRED')
                if holding and decoded.get('transaction_id_hex')==tx:
                    with self.lock:need(self.query_receipt is None,'ONE_HELD_CHILD_QUERY_ONLY')
                    atomic_new(self.output/'child-query-ipc-request.bin',wire);atomic_new(self.output/'child-query-ipc-reply.bin',reply)
                    receipt=dict(schema='cec-llwr-child-ipc-query-held-v1',command_id=command,tx_id_hex=tx,
                        requester_pid=peer[0],requester_uid=peer[1],ipc_response_bytes_forwarded=0,
                        observed_monotonic_ns=time.monotonic_ns(),request_sha256=hashlib.sha256(wire).hexdigest(),reply_sha256=hashlib.sha256(reply).hexdigest())
                    with self.lock:self.query_receipt=receipt;self.query_conn=conn;self.query_deadline=end
                    self.held.set()
                    while not self.stop.is_set() and time.monotonic()<end:time.sleep(.01)
                    continue
                conn.settimeout(max(.001,end-time.monotonic()));conn.sendall(reply)
            except BaseException as error:
                with self.lock:
                    expected_loss=epoch==0 and self.crashing.is_set() and (isinstance(error,(BrokenPipeError,ConnectionResetError,ConnectionAbortedError)) or isinstance(error,C.Refused) and str(error)=='IPC_FRAME_TRUNCATED')
                    if expected_loss:self.expected_crash_transport_losses+=1
                    elif not self.stop.is_set():self.failure=str(error) if isinstance(error,C.Refused) else 'BOUNDED_IPC_PROXY_FAILURE'
            finally:
                with self.lock:self.live.discard(conn)
                conn.close();q.task_done()
    def held_receipt(self,end):
        need(self.held.wait(max(.001,min(.8,end-time.monotonic()))),'LIVE_CHILD_IPC_QUERY_BEFORE_REPLY_REQUIRED')
        with self.lock:conn=self.query_conn;receipt=self.query_receipt;query_end=self.query_deadline
        need(time.monotonic()<query_end and time.monotonic()<end,'CHILD_IPC_BOUNDARY_ALREADY_LATE')
        conn.setblocking(False)
        try:need(conn.recv(1,socket.MSG_PEEK)!=b'','CHILD_IPC_REQUESTER_CLOSED')
        except BlockingIOError:pass
        return receipt
    def restart(self):
        with self.lock:self.transport_epoch=1;self.hold=False;self.held.clear();self.query_conn=None;self.query_receipt=None
    def close(self):
        self.stop.set()
        for listener,q,_ in self.listeners:
            listener.close()
            while True:
                try:q.get_nowait().close();q.task_done()
                except queue.Empty:break
        with self.lock:
            for conn in self.live:
                try:conn.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                conn.close()
        for t in self.threads:t.join(3)
        need(not any(t.is_alive() for t in self.threads),'FINITE_IPC_PROXY_SHUTDOWN')
        # Validate every original proxy inode before removing any endpoint.
        for r in self.records:self.identity(Path(r['path']),r)
        for r in self.records:Path(r['path']).unlink()
        directory=os.open(self.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try:os.fsync(directory)
        finally:os.close(directory)

def safe_proxy_failure(error,stage,operation_class):
    # DATA diagnostics only: no raw exception, HTTP body, ID, address or path.
    if isinstance(error,C.Refused):
        code=str(error)
        fixed=code if code in ('ACTUAL_NATIVE_CHILD_ADMISSION_REQUIRED', 'CHILD_PROXY_FIXED_SCOPE', 'DUPLICATE_HTTP_HEADER', 'EXACT_CHILD_SUBMIT_SCOPE', 'EXACT_RESOLVE_RECOVERY_SCOPE', 'EXACT_RUNTIME_HTTP_ROUTE', 'EXACT_SAME_CHILD_TRANSACTION', 'FINITE_CHILD_SUBMIT_EVENT_BOUND', 'FINITE_HTTP_BODY_LENGTH', 'FINITE_HTTP_HEADERS', 'FINITE_RUNTIME_REQUEST', 'FINITE_UPSTREAM_REPLY', 'GENUINE_RECOVERY_KIND_REQUIRED', 'NATIVE_CHILD_REQUESTER_ALREADY_CLOSED', 'ORIGINAL_MUST_NEVER_BE_SUBMITTED', 'PROXY_BODY_DEADLINE', 'PROXY_HEADER_DEADLINE', 'PROXY_WORKER_SHUTDOWN_DEADLINE', 'RETRY_CHANGED_DURABLE_CHILD_BYTES', 'TRUNCATED_RUNTIME_REQUEST', 'UPSTREAM_REPLY_DEADLINE', 'UPSTREAM_REPLY_POST_CUTOFF_UNKNOWN') else "PROXY_REFUSED_UNCLASSIFIED"
    elif isinstance(error,TimeoutError):fixed="PROXY_SOCKET_TIMEOUT"
    elif isinstance(error,ConnectionRefusedError):fixed="PROXY_UPSTREAM_CONNECTION_REFUSED"
    elif isinstance(error,ConnectionResetError):fixed="PROXY_CONNECTION_RESET"
    elif isinstance(error,BrokenPipeError):fixed="PROXY_BROKEN_PIPE"
    elif isinstance(error,json.JSONDecodeError):fixed="PROXY_JSON_ENCODING"
    elif isinstance(error,UnicodeDecodeError):fixed="PROXY_TEXT_ENCODING"
    elif isinstance(error,http.client.HTTPException):fixed="PROXY_UPSTREAM_HTTP_PROTOCOL"
    elif isinstance(error,OSError):fixed="PROXY_SOCKET_IO"
    else:fixed="PROXY_INTERNAL_UNKNOWN"
    return dict(schema="cec-llwr-submit-proxy-failure-v1",stage=stage,operation_class=operation_class,
        code=fixed,financial_outcome="UNKNOWN",native_cause_confirmed=False)

class SubmitProxy:
    """Exactly four connection workers, one fixed deadline guardian and four queued connections; no per-request threads."""
    def __init__(self,address,target,output,kill):
        self.target=target;self.output=output;self.kill=kill;self.stopping=threading.Event();self.faulted=threading.Event()
        self.queue=queue.Queue(maxsize=4);self.lock=threading.Lock();self.live=set();self.upstreams={};self.events=[];self.failure=None;self.failure_detail=None;self.expected=None;self.first_body=None;self.crashing=threading.Event();self.transport_epoch=0;self.expected_crash_transport_losses=0
        self.listener=socket.socket();self.listener.bind(tuple([address.split(":")[0],int(address.split(":")[1])]))
        self.listener.listen(8);self.listener.settimeout(.2)
        self.workers=[threading.Thread(target=self.worker,name=f"t06-proxy-{i}") for i in range(4)]
        self.acceptor=threading.Thread(target=self.accept,name="t06-proxy-accept")
        self.deadline_guardian=threading.Thread(target=self.guard_deadlines,name="t06-proxy-deadlines")
        for thread in self.workers+[self.acceptor,self.deadline_guardian]:thread.start()
    def accept(self):
        while not self.stopping.is_set():
            try:conn,_=self.listener.accept()
            except socket.timeout:continue
            except OSError:break
            try:self.queue.put_nowait((conn,self.transport_epoch))
            except queue.Full:conn.close()
    @staticmethod
    def shutdown_owned_socket(stream):
        try:stream.shutdown(socket.SHUT_RDWR)
        except OSError:pass
        stream.close()
    def guard_deadlines(self):
        # One fixed guardian for the <=4 owned upstreams. HTTP's line parser
        # can renew inactivity waits; shutdown interrupts it at absolute cutoff.
        while not self.stopping.wait(.01):
            with self.lock:
                now=time.monotonic()
                expired=[stream for stream,end in self.upstreams.items() if now>=end]
            for stream in expired:self.shutdown_owned_socket(stream)
    @staticmethod
    def request(conn,deadline):
        data=bytearray()
        while b"\r\n\r\n" not in data:
            need(time.monotonic()<deadline,"PROXY_HEADER_DEADLINE")
            conn.settimeout(deadline-time.monotonic());data.extend(conn.recv(4096))
            need(data and len(data)<=8192,"FINITE_HTTP_HEADERS")
        head,body=bytes(data).split(b"\r\n\r\n",1);lines=head.split(b"\r\n")
        need(lines[0]==b"POST /v0 HTTP/1.1","EXACT_RUNTIME_HTTP_ROUTE")
        headers={}
        for line in lines[1:]:
            key,val=line.split(b":",1);key=key.strip().lower();need(key not in headers,"DUPLICATE_HTTP_HEADER");headers[key]=val.strip()
        need(b"transfer-encoding" not in headers and headers.get(b"content-length",b"").isdigit(),"FINITE_HTTP_BODY_LENGTH")
        size=int(headers[b"content-length"]);need(0<size<=MAX_REQUEST and len(body)<=size,"FINITE_RUNTIME_REQUEST")
        while len(body)<size:
            need(time.monotonic()<deadline,"PROXY_BODY_DEADLINE")
            conn.settimeout(deadline-time.monotonic());part=conn.recv(min(65536,size-len(body)));need(part,"TRUNCATED_RUNTIME_REQUEST");body+=part
        return body
    def upstream(self,body,deadline):
        address,port=self.target.rsplit(":",1);remote=http.client.HTTPConnection(address,int(port),timeout=max(.001,deadline-time.monotonic()))
        upstream_socket=None;response=None
        try:
            need(not self.stopping.is_set(),"PROXY_SHUTDOWN")
            need(time.monotonic()<deadline,"UPSTREAM_REPLY_DEADLINE")
            remote.connect();upstream_socket=remote.sock
            with self.lock:
                need(not self.stopping.is_set(),"PROXY_SHUTDOWN")
                need(len(self.upstreams)<4,"FINITE_UPSTREAM_SOCKET_OWNERSHIP")
                self.upstreams[upstream_socket]=deadline
            need(time.monotonic()<deadline,"UPSTREAM_REPLY_DEADLINE")
            upstream_socket.settimeout(deadline-time.monotonic())
            remote.request("POST","/v0",body=body,headers={"Content-Type":"application/json","Connection":"close"})
            need(time.monotonic()<deadline,"UPSTREAM_REPLY_DEADLINE")
            upstream_socket.settimeout(deadline-time.monotonic())
            response=remote.getresponse();raw=bytearray()
            while True:
                if response.isclosed():break
                need(time.monotonic()<deadline,"UPSTREAM_REPLY_DEADLINE")
                upstream_socket.settimeout(deadline-time.monotonic())
                part=response.read1(min(65536,MAX_RESPONSE+1-len(raw)))
                if not part:break
                raw.extend(part);need(len(raw)<=MAX_RESPONSE,"FINITE_UPSTREAM_REPLY")
            need(time.monotonic()<deadline,"UPSTREAM_REPLY_POST_CUTOFF_UNKNOWN")
            return response.status,bytes(raw)
        except (OSError,http.client.HTTPException):
            need(time.monotonic()<deadline,"UPSTREAM_REPLY_DEADLINE")
            need(not self.stopping.is_set(),"PROXY_SHUTDOWN")
            raise
        finally:
            if upstream_socket is not None:
                with self.lock:self.upstreams.pop(upstream_socket,None)
                self.shutdown_owned_socket(upstream_socket)
            if response is not None:response.close()
            remote.close()

    def worker(self):
        while not self.stopping.is_set():
            try:conn,connection_epoch=self.queue.get(timeout=.2)
            except queue.Empty:continue
            with self.lock:self.live.add(conn)
            stage="http_request";operation_class="UNCLASSIFIED"
            try:
                end=time.monotonic()+5;body=self.request(conn,end);request=decode(body);operation=request.get('operation')
                need(type(operation) is str and (operation.startswith('get_') or operation in ('stream_checkpoints','submit_recovery','submit_payment','resolve_recovery')),'CHILD_PROXY_FIXED_SCOPE')
                if operation=='resolve_recovery':
                    need(set(request)=={'operation','seal_id_hex'} and type(request['seal_id_hex']) is str
                        and C.HEX.fullmatch(request['seal_id_hex']) is not None,'EXACT_RESOLVE_RECOVERY_SCOPE')
                # Resolve is zero-fee control, forwarded unchanged and never a financial fault target.
                operation_class=("READ_QUERY" if operation.startswith("get_") or operation=="stream_checkpoints" else
                    "ORDINARY_SUBMIT" if operation=="submit_payment" else
                    "RECOVERY_SUBMIT" if operation=="submit_recovery" else "ZERO_FEE_CONTROL")
                submission=operation=='submit_recovery';number=None;tx=None
                if operation=='submit_payment':need(connection_epoch==1,'ORIGINAL_MUST_NEVER_BE_SUBMITTED')
                if submission:
                    need(set(request)=={'operation','payment_b64'},'EXACT_CHILD_SUBMIT_SCOPE')
                    raw=base64.b64decode(request['payment_b64'],validate=True);tx=R.payment_id(raw)
                    need(len(raw)>114 and raw[114]==2,'GENUINE_RECOVERY_KIND_REQUIRED')
                    with self.lock:
                        if self.expected is None:self.expected=tx
                        need(tx==self.expected,'EXACT_SAME_CHILD_TRANSACTION')
                        if self.first_body is None:self.first_body=body
                        need(self.first_body==body,'RETRY_CHANGED_DURABLE_CHILD_BYTES')
                        need(len(self.events)<128,'FINITE_CHILD_SUBMIT_EVENT_BOUND')
                        number=len(self.events);self.events.append(dict(ordinal=number,tx_id_hex=tx,request_sha256=hashlib.sha256(body).hexdigest(),payment_sha256=hashlib.sha256(raw).hexdigest(),response_forwarded=False))
                    atomic_new(self.output/f'submit-{number}.request.bin',body)
                stage="upstream_reply"
                status,reply=self.upstream(body,end)
                if submission:
                    atomic_new(self.output/f'submit-{number}.reply.bin',reply);native=decode(reply)
                    admitted=(status==200 and native.get('ok') is True and native.get('code') is None
                        and native.get('data',{}).get('tx_id_hex')==tx and native.get('data',{}).get('status') in ('PENDING_UNKNOWN','CHECKPOINTED','SEALED'))
                    with self.lock:self.events[number].update(http_status=status,reply_sha256=hashlib.sha256(reply).hexdigest(),node_reply_observed=True,admission_reported=admitted)
                    if number==0:
                        stage="financial_fault_boundary"
                        need(admitted,'ACTUAL_NATIVE_CHILD_ADMISSION_REQUIRED')
                        observed=time.monotonic_ns();self.ipc.arm(tx);ipc=self.ipc.held_receipt(end)
                        conn.setblocking(False)
                        try:need(conn.recv(1,socket.MSG_PEEK)!=b'','NATIVE_CHILD_REQUESTER_ALREADY_CLOSED')
                        except BlockingIOError:pass
                        self.crashing.set();self.ipc.crashing.set();killed=self.kill(end)
                        atomic_new(self.output/'boundary.json',dict(schema='cec-llwr-child-submit-loss-boundary-v1',**killed,
                            tx_id_hex=tx,request_sha256=hashlib.sha256(body).hexdigest(),payment_sha256=hashlib.sha256(raw).hexdigest(),reply_sha256=hashlib.sha256(reply).hexdigest(),
                            actual_node_reply_collected=True,node_admission_reply_monotonic_ns=observed,response_bytes_forwarded=0,
                            financial_boundary='SubmitRecovery native HTTP reply withheld',ipc_boundary='same-child CommandStatus reply withheld',
                            held_ipc_query=ipc,monetary_outcome='UNKNOWN_UNTIL_FOUR_INDEPENDENT_NATIVE_FULL_REPLAYS'))
                        self.faulted.set();continue
                stage="response_forward"
                wire=(f'HTTP/1.1 {status} Upstream\r\nContent-Type: application/json\r\nContent-Length: {len(reply)}\r\nConnection: close\r\n\r\n').encode()+reply
                need(time.monotonic()<end,'UPSTREAM_REPLY_POST_CUTOFF_UNKNOWN')
                conn.settimeout(end-time.monotonic());conn.sendall(wire)
                if submission:
                    with self.lock:self.events[number]['response_forwarded']=True
            except BaseException as error:
                expected_loss=connection_epoch==0 and self.crashing.is_set() and isinstance(error,(BrokenPipeError,ConnectionResetError,ConnectionAbortedError))
                with self.lock:
                    if expected_loss:self.expected_crash_transport_losses+=1
                    else:
                        if self.failure_detail is None:self.failure_detail=safe_proxy_failure(error,stage,operation_class)
                        self.failure=str(error) if isinstance(error,C.Refused) else 'BOUNDED_CHILD_HTTP_PROXY_FAILURE'
            finally:
                with self.lock:self.live.discard(conn)
                conn.close();self.queue.task_done()
    def close(self):
        self.stopping.set();self.listener.close()
        with self.lock:
            upstreams=list(self.upstreams)
            for conn in self.live:
                try:conn.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                conn.close()
        for stream in upstreams:self.shutdown_owned_socket(stream)
        while True:
            try:self.queue.get_nowait()[0].close();self.queue.task_done()
            except queue.Empty:break
        for thread in [self.acceptor,self.deadline_guardian]+self.workers:thread.join(6)
        need(not any(thread.is_alive() for thread in [self.acceptor,self.deadline_guardian]+self.workers),"PROXY_WORKER_SHUTDOWN_DEADLINE")

def actual_pid(wrapper,image):
    children=Path(f"/proc/{wrapper.pid}/task/{wrapper.pid}/children").read_text().split();matches=[]
    for item in children:
        pid=int(item)
        if Path(f"/proc/{pid}/exe").resolve(strict=True)==image:
            fields=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
            need(os.getpgid(pid)==wrapper.pid and fields[2]==str(wrapper.pid),"OWNED_RUNTIME_GROUP_REQUIRED")
            matches.append(dict(pid=pid,start_ticks=fields[19],process_group=wrapper.pid,executable_sha256=C.digest(image)))
    need(len(matches)==1,"EXACT_RUNTIME_PROCESS_REQUIRED");return matches[0]

def remove_dead_sockets(ready,ipc):
    parent=Path(ipc);records=ready['sockets'];expected={parent/f'{role}/{leaf}' for role in ('s','r') for leaf in ('sock','sock.control')}
    need(len(records)==4 and {Path(r['path']) for r in records}==expected,'EXACT_OWNED_SOCKET_INVENTORY')
    def validate(record):
        path=Path(record['path']);metadata=path.lstat()
        need(stat.S_ISSOCK(metadata.st_mode) and metadata.st_dev==record['device'] and metadata.st_ino==record['inode']
             and metadata.st_uid==record['owner_uid']==os.getuid() and stat.S_IMODE(metadata.st_mode)==0o600
             and path.parent.resolve(strict=True)==path.parent,'ONLY_ORIGINAL_DEAD_SOCKET_INODE')
    # No partial cleanup when any endpoint in the captured inventory was replaced.
    for record in records:validate(record)
    for record in records:
        validate(record);path=Path(record['path']);path.unlink();fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try:os.fsync(fd)
        finally:os.close(fd)

def new_entries(run,verified,start):
    controls=[];ordinary=[];hashes=[]
    for height in range(start,verified['height']+1):
        block=document(run.path/verified['evidence']/'v000'/f'block-{height}.json',48*1024**2);block=block.get('result',block)
        need(int(block['block']['header']['height'])==height,'SIGNED_HEIGHT_SEQUENCE')
        for encoded in block['block']['data'].get('txs') or []:
            raw=base64.b64decode(encoded,validate=True);need(4<=len(raw)<=16777216 and int.from_bytes(raw[:4],'little')==len(raw)-4,'SIGNED_ENTRY_FRAMING')
            hashes.append(hashlib.sha256(raw).hexdigest());body=raw[4:];prefix=b'CEC-RCV2-ENTRY-v1\0'
            if body.startswith(prefix):
                kind=body[len(prefix)];need(kind in (1,2),'ACTUAL_CONTROL_KIND')
                identity=hashlib.sha256((b'CEC-RCV2-SEAL-v1\0' if kind==1 else b'CEC-RCV2-RESOLVE-v1\0')+body).hexdigest();controls.append((kind,identity))
            else:
                size=int.from_bytes(body[:4],'little');need(115<=size<=10000 and 4+size<=len(body) and body[118]==1,'ACTUAL_ORDINARY_KIND')
                ordinary.append(R.payment_id(body[4:4+size]))
    need(len(hashes)==len(set(hashes)),'NO_DUPLICATE_NEW_NATIVE_ENTRIES')
    return controls,ordinary,hashes

def census(run,before,after,wallet,context_before,context_after,boundary,selection):
    need(before.get('status')==after.get('status')=='PASS' and before.get('validators')==after.get('validators')==4,'FOUR_NATIVE_FULL_REPLAYS_REQUIRED')
    need(after['height']>=before['height'],'NO_REPLAY_REWIND')
    for height in range(1,before['height']+1):
        old=document(run.path/before['evidence']/'v000'/f'block-{height}.json',48*1024**2)
        new=document(run.path/after['evidence']/'v000'/f'block-{height}.json',48*1024**2)
        need(old.get('result',old)['block']==new.get('result',new)['block'],'RETAINED_SIGNED_PREFIX_CHANGED')
    original,child,successor=[wallet[k] for k in ('original_tx_id_hex','child_tx_id_hex','successor_tx_id_hex')]
    need(all(C.HEX.fullmatch(tx or '') for tx in (original,child,successor)) and len({original,child,successor})==3 and child==boundary['tx_id_hex'],'EXACT_ACTUAL_CHILD_LINEAGE_IDS')
    controls,ordinary,hashes=new_entries(run,after,before['height']+1)
    need([kind for kind,_ in controls].count(1)==[kind for kind,_ in controls].count(2)==1
        and ordinary==[successor] and original not in ordinary,'EXACT_NEW_SEAL_RESOLVE_SUCCESSOR')
    need(selection['resolve_applied'] is True and selection['disposition']=='RecoverySelected'
        and selection['selected']==[child] and selection['recovery_tx_id_hex']==child,'GENUINE_COMMON_LEDGER_CHILD_SELECTION')
    need(context_after['committed_payments']-context_before['committed_payments']==2
        and int(context_after['committed_fees_atomic'])-int(context_before['committed_fees_atomic'])==2,'EXACT_DELTA_CHILD_SUCCESSOR_EFFECTS_FEES')
    old,new=before['verified'],after['verified']
    need(int(old['issued_atomic'])==int(new['issued_atomic'])==754
        and int(new['burned_atomic'])-int(old['burned_atomic'])==2
        and new['tree_size']-old['tree_size']==4 and new['spent_count']-old['spent_count']==4,'ACTUAL_DELTA_FEE_SUPPLY_CONSERVATION')
    return dict(status='PASS',child_unique_effects=1,successor_unique_effects=1,original_held_not_committed=True,
        new_effects=2,new_fees_atomic='2',preexisting_effects=context_before['committed_payments'],
        all_actual_effects=context_after['committed_payments'],four_independent_replays=True,retained_signed_prefix=True,
        new_entry_population_sha256=hashlib.sha256(C.encoded(hashes)).hexdigest(),automatic_m6='NOT_COVERED')

def execute(args):
    # The primary charges INVOKED BEFORE spawning this controller; this phase
    # accepts only that exact original prospective row, never an uncharged run.
    value,store,runtime,fault,candidate,controller,lab,run=preflight(args,driver=True,inner=True)
    need(re.fullmatch(r"[0-9]+:[0-9]+",args.parent_netns or ""),"ORIGINAL_PARENT_NAMESPACE_REQUIRED")
    netns=os.stat("/proc/self/ns/net");need(args.parent_netns!=f"{netns.st_dev}:{netns.st_ino}","ISOLATED_NATIVE_NAMESPACE_REQUIRED")
    caps=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if int(caps["CapEff"].strip(),16):C.namespace_setup(args.parent_netns)
    need({name for _,name in socket.if_nameindex()}=={"lo"},"ISOLATED_LOOPBACK_ONLY")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as control:
        flags=C.struct.unpack("16sH14s",C.fcntl.ioctl(control,0x8913,C.struct.pack("16sH14s",b"lo",0,b"")))[1]
        need(flags&1==1,"ISOLATED_LOOPBACK_MUST_BE_UP")
    caps=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    need(all(int(caps[key].strip(),16)==0 for key in ("CapInh","CapPrm","CapEff","CapAmb")),"NATIVE_CAPABILITIES_CLEARED")
    need(C.ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0)==0,"CHILD_SUBREAPER_REQUIRED")
    output=Path(value["output_directory"]);driver=document(args.driver_plan)
    atomic_new(run.path/(value["attempt_id"]+"-ONCE.json"),dict(schema="cec-llwr-child-submit-loss-once-v1",
        attempt_id=value["attempt_id"],plan_sha256=C.digest(args.plan),driver_plan_sha256=C.digest(args.driver_plan)))
    role=candidate["roles"]["llwr_child_submit_loss"];image=output/"llwr_child_submit_loss";store.materialize(role["sha256"],image,role["bytes"])
    fixture_role=fault["roles"]["recovery_convergence_fixture"];fixture_image=output/"context-replay-oracle"
    store.materialize(fixture_role["sha256"],fixture_image,fixture_role["bytes"])
    proxy_role=fault["roles"]["recovery_convergence_proxy"];proxy_image=output/"native_sync_proxy.py"
    store.materialize(proxy_role["sha256"],proxy_image,proxy_role["bytes"])
    need(proxy_role["sha256"]==fault["provenance"]["source_files_sha256"]["crates/cec-lab/tests/native_sync_proxy.py"],"IMMUTABLE_NATIVE_PROXY_SOURCE")
    context_output=C.directory(run.path/'evidence/recovery-convergence'/value['attempt_id'])
    logs=C.directory(output/"logs");services=[];submit_proxy=None;native_proxy=None;process=None;ipc_proxy=None;isolated=set()
    result=dict(schema="cec-llwr-child-submit-loss-result-v1",status="RUNNING",arm="B1",cell="T06",attempt_id=value["attempt_id"],
        network_attempt_id=value["network_attempt_id"],plan_sha256=C.digest(args.plan),driver_plan_sha256=C.digest(args.driver_plan),
        manifest_sha256=run.manifest_hash,source_sha256=value["source_sha256"],runtime_driver_sha256=role["sha256"],
        runtime_build=value["runtime_build"],candidate_build=value["candidate_build"],fault_build=value["fault_build"],
        deadlines=value["deadlines"],resources=value["resources"],planned=value["scope"],host=C.host_preflight(),
        clocks="CLOCK_MONOTONIC controller and per-epoch Rust Instant are distinct origins; no cross-origin subtraction.",commands=[],cleanup="PENDING")
    started=time.monotonic();workload_cutoff=started+WORKLOAD
    final_cutoff=started+WHOLE-CLEANUP-PUBLICATION;cutoff=workload_cutoff
    def remaining(seconds):
        left=cutoff-time.monotonic();need(left>0,"T06_WHOLE_DEADLINE_UNKNOWN");return min(seconds,left)
    def interrupted(_number,_frame):raise C.Refused("T06_OWNER_SUPERVISOR_INTERRUPTED")
    for number in (signal.SIGTERM,signal.SIGINT,signal.SIGALRM):signal.signal(number,interrupted)
    signal.alarm(WHOLE)
    def start(epoch):
        paths=[output/f"epoch-{epoch}{suffix}" for suffix in (".stdout",".stderr",".resources")]
        env={key:val for key,val in os.environ.items() if key in {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR","LD_LIBRARY_PATH"}}
        env.update(RAYON_NUM_THREADS="2",GOMAXPROCS="1",CEC_ARTIFACT_STORE=str(C.STORE))
        with paths[0].open("xb") as stdout,paths[1].open("xb") as stderr:
            child=subprocess.Popen(["/usr/bin/time","-v","-o",str(paths[2]),str(image),"--plan",str(args.driver_plan),"--epoch",str(epoch)],
                cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
        services.append((epoch,child,paths));return child
    def wait_file(name,child,seconds=1800,permit_dead=False):
        deadline=time.monotonic()+remaining(seconds)
        while time.monotonic()<deadline:
            path=output/name
            if path.exists():
                observed=document(path)
                if time.monotonic()>=deadline:
                    result.setdefault("post_cutoff_data",[]).append(dict(marker=name,sha256=C.digest(path),timely=False))
                    raise C.Refused("POST_CUTOFF_MARKER_UNKNOWN_LATE")
                return observed
            if submit_proxy is not None and submit_proxy.failure is not None:
                with submit_proxy.lock:detail=dict(submit_proxy.failure_detail)
                atomic_new(output/"submit-proxy-failure.json",detail)
                need(False,"SUBMIT_PROXY_SAFE_FAILURE")
            if ipc_proxy is not None:need(ipc_proxy.failure is None,"IPC_PROXY_SAFE_FAILURE")
            if not permit_dead:need(child.poll() is None,"RUNTIME_EXITED_BEFORE_REQUIRED_OBSERVATION")
            time.sleep(.2)
        raise C.Refused("T06_OBSERVATION_DEADLINE_UNKNOWN")
    def verify(label):
        return C.command([sys.executable,"-B",str(ROOT/"scripts/cec-lab"),"verify","--run-dir",str(run.path)],logs,label,remaining(1800),result["commands"])
    def context(verified,label):
        need(verified.get("status")=="PASS" and verified.get("validators")==4,"ALL_SIGNED_ORIGINAL_VALIDATORS_REQUIRED")
        destination=context_output/(label+".json");job=dict(schema="cec-recovery-convergence-fixture-v2",action="context",run=str(run.path),
            manifest_sha256=run.manifest_hash,output=str(destination),history=str(run.path/verified["evidence"]/"v000"),height=verified["height"])
        private_plan=output/(label+"-plan.json");atomic_new(private_plan,job)
        actual=C.command([str(fixture_image),"--input",str(private_plan)],logs,label,remaining(300),result["commands"])
        need(actual==document(destination) and actual.get("status")=="PASS","GENUINE_COMMON_LEDGER_READBACK")
        return actual
    def kill_runtime(deadline):
        nonlocal process
        need(process is not None and first.poll() is None,"ORIGINAL_RUNTIME_STILL_RUNNING")
        current=actual_pid(first,image);need(current==process,"RUST_PID_START_EXE_GROUP_CHANGED")
        fd=os.pidfd_open(process["pid"])
        try:
            need(actual_pid(first,image)==process,"RUST_IDENTITY_CHANGED_BEFORE_SIGNAL")
            need(time.monotonic()<deadline and time.monotonic()<cutoff,"NATIVE_REPLY_FAULT_BOUNDARY_POST_CUTOFF_UNKNOWN")
            signal_time=time.monotonic_ns();signal.pidfd_send_signal(fd,signal.SIGKILL)
        finally:os.close(fd)
        return dict(actual_rust_process=process,signal="SIGKILL",signal_monotonic_ns=signal_time,
                    setup_clean_stop_restart_outside_crash_clock=True,original_wallet_keys_state_retained=True)
    def peer_hold(operator, enabled):
        need(operator in ('v002','v003'),'DECLARED_NATIVE_PEER_HOLD_ONLY')
        # Persist intent before the bounded actual proxy action; retain failures.
        ordinal=len(result.setdefault('native_peer_actions',[]))
        action=dict(ordinal=ordinal,operator=operator,isolated=enabled,monotonic_ns=time.monotonic_ns(),status='INTENT')
        result['native_peer_actions'].append(action)
        atomic_new(output/f'peer-action-{ordinal}-intent.json',action)
        if enabled:isolated.add(operator)
        reply=native_proxy.set_isolated(operator,enabled)
        if not enabled:isolated.discard(operator)
        action.update(status='APPLIED',completed_monotonic_ns=time.monotonic_ns(),proxy_reply=reply)
        atomic_new(output/f'peer-action-{ordinal}-complete.json',action)
    try:
        module=C.module(proxy_image,"llwr_child_submit_loss_native_proxy")
        native_proxy=module.ProxyNetwork(run.manifest["native_peer_proxies"])
        run.attach_native_peer_proxies({key:value.fileno() for key,value in native_proxy.listeners.items()})
        need(run.start()["ready"],"RETAINED_FOUR_ORIGINAL_NATIVE_VALIDATORS_READY")
        before=verify("before-four-signed-replays");result["before_signed_replay"]=before
        context_before=context(before,"before-native-context")
        submit_proxy=SubmitProxy(value["proxy_address"],run.manifest["validators"][0]["api_address"],output,kill_runtime)
        ipc_proxy=IPCProxy(Path(value["ipc_directory"])/"f",Path(value["ipc_directory"])/"s",output)
        submit_proxy.ipc=ipc_proxy
        first=start(0);wait_file("ready-0.json",first)
        held=wait_file("held.json",first);ready=wait_file("submit-ready.json",first)
        need(held["original_command_id"]==driver["original_command_id"] and C.HEX.fullmatch(held["original_tx_id_hex"] or ""),"ORIGINAL_RETAINED_COMMAND_BINDING")
        need(held.get("original_unreleased") is True and re.fullmatch(r"[0-9a-f]{32}",held.get("child_command_id","") or ""),"EXACT_STABLE_CHILD_REQUEST")
        process=actual_pid(first,image)
        ipc_proxy.bind(process,ready,held["child_command_id"],held["original_tx_id_hex"])
        for operator in value["boundaries"]["native_peer_hold"]:peer_hold(operator,True)
        atomic_new(output/"arm.json",dict(schema="cec-llwr-child-submit-loss-barrier-v1",prospective_plan_sha256=C.digest(args.plan)))
        boundary=wait_file("boundary.json",first,permit_dead=True)
        first.wait(timeout=10);need(first.returncode in (137,-signal.SIGKILL) and boundary["actual_rust_process"]==process and boundary["signal"]=="SIGKILL","ACTUAL_PROCESS_SIGKILL_REQUIRED")
        C.stop_group(first,10)
        need(not Path(f"/proc/{process['pid']}").exists(),"KILLED_RUNTIME_NOT_REAPED")
        remove_dead_sockets(ready,value["ipc_directory"])
        with submit_proxy.lock:submit_proxy.transport_epoch=1
        ipc_proxy.restart()
        second=start(1);ready1=wait_file("ready-1.json",second)
        ipc_proxy.bind(actual_pid(second,image),ready1,held["child_command_id"],held["original_tx_id_hex"])
        atomic_new(output/"retry-arm.json",dict(schema="cec-llwr-child-submit-loss-barrier-v1",prospective_plan_sha256=C.digest(args.plan)))
        retention=wait_file("retention-verified.json",second)
        retry_deadline=time.monotonic()+remaining(300)
        while True:
            with submit_proxy.lock:retry=list(submit_proxy.events)
            need(submit_proxy.failure is None and ipc_proxy.failure is None,'RETRY_TRANSPORT_FAILED')
            need(second.poll() is None and time.monotonic()<retry_deadline,'SAME_BYTE_RETRY_BEFORE_HEAL_REQUIRED')
            if len(retry)>=2 and retry[1].get('admission_reported') and retry[1].get('response_forwarded'):
                need(all(row['request_sha256']==retry[0]['request_sha256'] and row['tx_id_hex']==boundary['tx_id_hex'] for row in retry),'EXACT_CHILD_RETRY_BEFORE_HEAL')
                atomic_new(output/'same-byte-retry-before-heal.json',dict(schema='cec-llwr-child-retry-before-heal-v1',
                    attempts=retry,monotonic_ns=time.monotonic_ns(),quorum_peer_edges_still_held=sorted(isolated)))
                break
            time.sleep(.05)
        for operator in tuple(sorted(isolated)):peer_hold(operator,False)
        wallet=wait_file("wallet-complete.json",second);second.wait(timeout=150)
        need(second.returncode==0 and (output/"final-offline-inspection.json").is_file(),"ACTUAL_FINAL_RUNTIME_INSPECTION_REQUIRED")
        cutoff=final_cutoff
        after=verify("after-four-signed-replays");result["after_signed_replay"]=after
        context_after=context(after,"after-native-context")
        controls,_,_=new_entries(run,after,before["height"]+1);seals=[identity for kind,identity in controls if kind==1]
        need(len(seals)==1,"EXACT_NEW_CHILD_SEAL")
        destination=context_output/"child-selection.json";job=dict(schema="cec-recovery-convergence-fixture-v2",action="seal",run=str(run.path),manifest_sha256=run.manifest_hash,output=str(destination),history=str(run.path/after["evidence"]/"v000"),height=after["height"],seal_id_hex=seals[0])
        selection_plan=output/"child-selection-plan.json";atomic_new(selection_plan,job)
        selection=C.command([str(fixture_image),"--input",str(selection_plan)],logs,"child-selection-native-oracle",remaining(300),result["commands"])
        need(selection==document(destination) and selection.get("status")=="PASS","ACTUAL_COMMON_LEDGER_CHILD_ORACLE")
        need(submit_proxy.failure is None and submit_proxy.faulted.is_set(),"EXACT_NATIVE_SUBMIT_FAULT_NOT_QUALIFIED")
        with submit_proxy.lock:attempts=list(submit_proxy.events)
        need(len(attempts)>=2 and all(item["tx_id_hex"]==boundary["tx_id_hex"] and item["request_sha256"]==attempts[0]["request_sha256"] for item in attempts),"ORIGINAL_BYTES_ONLY_NETWORK_RETRIES")
        result.update(status="NATIVE_T06_OBSERVED",before_signed_replay=before,after_signed_replay=after,
            monetary_census=census(run,before,after,wallet,context_before,context_after,boundary,selection),
            boundary=boundary,retention=retention,actual_native_submit_attempts=len(attempts),
            same_byte_retry_observed=len(attempts)>1,all_submit_attempts_exact_original_bytes=True,
            expected_crash_transport_losses=submit_proxy.expected_crash_transport_losses,
            ipc_expected_crash_transport_losses=ipc_proxy.expected_crash_transport_losses,
            control_fee_delta=0,ordinary_original_submitted=False,
            private_scheduler_fee_highwater="NOT_EXPOSED_BY_PUBLIC_INSPECTION; policy1 plus actual native census recorded",
            no_new_initializer=True,no_controller_wallet_decisions=True,explicit_recover=True,automatic_m6="NOT_COVERED")
        def evidence_pin(path):return dict(path=str(path),sha256=C.digest(path))
        result["finalization_handoff"]=dict(wallet=evidence_pin(output/"wallet-complete.json"),
            context_before=evidence_pin(context_output/"before-native-context.json"),
            context_after=evidence_pin(context_output/"after-native-context.json"),
            boundary=evidence_pin(output/"boundary.json"),selection=evidence_pin(destination))
        atomic_new(output/"private-submit-attempts.json",attempts)
    except BaseException as error:
        result.update(status="FAIL",failure_code=str(error) if isinstance(error,C.Refused) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}",str(error)) else "T06_INFRASTRUCTURE_OR_EVIDENCE_FAILURE",
                      monetary_outcome="UNKNOWN_UNLESS_ACTUAL_SIGNED_CENSUS_PRESENT")
        try:
            cutoff=final_cutoff
            for _,service,_ in services:C.stop_group(service,10)
            for operator in tuple(sorted(isolated)):peer_hold(operator,False)
            need(run.start()["ready"],"T06CHILD_FAILURE_FINAL_REJOIN_NOT_READY")
            result["after_signed_replay"]=verify("failure-final-four-signed-replays")
            result["monetary_census"]=None
            result["monetary_census_reason"]="WORKLOAD_FAILED_EXACT_WALLET_OUTCOME_UNAVAILABLE"
        except BaseException:
            result["finalization_failure_code"]="T06CHILD_FAILURE_FINAL_SIGNED_REPLAY_UNAVAILABLE"
    finally:
        signal.alarm(CLEANUP);failures=[]
        def cleanup(stage,function,*arguments):
            try:return function(*arguments)
            except BaseException:failures.append(stage);return None
        try:
            for epoch,child,paths in services:
                cleanup(f"epoch_{epoch}_stop_reap",C.stop_group,child,10)
                def receipt():return dict(label=f"epoch-{epoch}",exit_code=child.returncode,
                    stdout_sha256=C.digest(paths[0]),stderr_sha256=C.digest(paths[1]),resource_time_sha256=C.digest(paths[2]),
                    resource_scope="time(1) inclusive CPU and maximum child RSS, not aggregate peak")
                value_receipt=cleanup(f"epoch_{epoch}_resource_receipt",receipt)
                if value_receipt is not None:result["commands"].append(value_receipt)
            for operator in tuple(sorted(isolated)):cleanup(f"peer_heal_{operator}",peer_hold,operator,False)
            cleanup("native_stop",run.stop)
            if "native_stop" in failures:
                records=cleanup("native_records",run.processes)
                if records is not None:
                    for index,record in enumerate(records):cleanup(f"native_original_record_{index}",run.terminate,record)
                    cleanup("native_save",run.save_processes,records);cleanup("native_guarded_stop_retry",run.stop)
            cleanup("native_reap",C.reap_daemons,run)
        finally:
            if submit_proxy is not None:
                def retained_attempts():
                    with submit_proxy.lock:attempts=list(submit_proxy.events)
                    path=output/'private-submit-attempts.json'
                    if not path.exists():atomic_new(path,attempts)
                    result['actual_native_submit_attempts']=len(attempts)
                    result['expected_crash_transport_losses']=submit_proxy.expected_crash_transport_losses
                cleanup('retain_all_submit_attempts',retained_attempts)
                cleanup("submit_proxy_close",submit_proxy.close)
            if ipc_proxy is not None:cleanup("ipc_proxy_close",ipc_proxy.close)
            if native_proxy is not None:
                counters=cleanup("native_proxy_snapshot",native_proxy.snapshot)
                if counters is not None:result["native_proxy_counters"]=counters
                cleanup("native_proxy_close",native_proxy.close)
            signal.alarm(0)
        result["cleanup"]="FAILED" if failures else "STOPPED_REAPED"
        if failures:result.update(status="FAIL",cleanup_failure_stages=failures)
        result["controller_elapsed_seconds"]=time.monotonic()-started
        atomic_new(output/"result.json",result)
    return {key:result[key] for key in ("status","arm","cell","attempt_id","cleanup")}

def regressions():
    """Focused owner-local source tests; root invokes only after baseline stops."""
    import tempfile
    import unittest
    class TransportBoundaries(unittest.TestCase):
        def test_exact_body_and_duplicate_length_refusal(self):
            for raw,expected in ((b"POST /v0 HTTP/1.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",b"{}"),
                (b"POST /v0 HTTP/1.1\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n{}",None)):
                sender,receiver=socket.socketpair()
                try:
                    sender.sendall(raw);sender.shutdown(socket.SHUT_WR)
                    if expected is None:
                        with self.assertRaises(C.Refused):SubmitProxy.request(receiver,time.monotonic()+1)
                    else:self.assertEqual(SubmitProxy.request(receiver,time.monotonic()+1),expected)
                finally:sender.close();receiver.close()
        def test_truncated_body_refuses_without_waiting_for_new_bytes(self):
            sender,receiver=socket.socketpair()
            try:
                sender.sendall(b"POST /v0 HTTP/1.1\r\nContent-Length: 4\r\n\r\nx");sender.shutdown(socket.SHUT_WR)
                with self.assertRaises(C.Refused):SubmitProxy.request(receiver,time.monotonic()+1)
            finally:sender.close();receiver.close()
        def test_actual_worker_forwards_only_strict_resolve_control_without_financial_fault(self):
            # DATA-only transport fixture: neither the reply nor seal ID creates
            # a verified replay/payment capability. Exercise the actual worker.
            valid=dict(operation='resolve_recovery',seal_id_hex='ab'*32)
            variants=[valid,dict(operation='resolve_recovery'),dict(operation='resolve_recovery',seal_id_hex='ab'),
                dict(operation='resolve_recovery',seal_id_hex='ab'*32,unlock=True)]
            for request in variants:
                sender,receiver=socket.socketpair();sender.settimeout(2)
                proxy=SubmitProxy.__new__(SubmitProxy)
                proxy.stopping=threading.Event();proxy.queue=queue.Queue(maxsize=1);proxy.queue.put((receiver,1))
                proxy.lock=threading.Lock();proxy.live=set();proxy.events=[];proxy.failure=None;proxy.failure_detail=None
                proxy.crashing=threading.Event();proxy.expected_crash_transport_losses=0
                seen=[]
                def upstream(body,end):
                    seen.append(body);proxy.stopping.set()
                    return 200,b'{"transport_fixture_only":true}'
                proxy.upstream=upstream
                proxy.kill=lambda _end:self.fail('Resolve cannot trigger financial SIGKILL')
                body=C.encoded(request);wire=(f'POST /v0 HTTP/1.1\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode()+body
                worker=threading.Thread(target=proxy.worker)
                try:
                    sender.sendall(wire);sender.shutdown(socket.SHUT_WR);worker.start()
                    reply=bytearray()
                    while True:
                        chunk=sender.recv(4096)
                        if not chunk:break
                        reply.extend(chunk)
                    proxy.stopping.set();worker.join(2)
                    self.assertFalse(worker.is_alive());self.assertEqual(proxy.events,[])
                    if request==valid:
                        self.assertEqual(seen,[body]);self.assertIsNone(proxy.failure)
                        self.assertTrue(bytes(reply).endswith(b'{"transport_fixture_only":true}'))
                    else:
                        self.assertEqual(seen,[]);self.assertEqual(proxy.failure,'EXACT_RESOLVE_RECOVERY_SCOPE')
                finally:
                    proxy.stopping.set();sender.close();receiver.close()
                    if worker.ident is not None:worker.join(2)
        def test_ipc_exact_big_endian_frame_and_duplicate_fields(self):
            raw=b'{"schema":"test","command":{}}'
            sender,receiver=socket.socketpair()
            try:
                sender.sendall(len(raw).to_bytes(4,'big')+raw);sender.shutdown(socket.SHUT_WR)
                wire,value=IPCProxy.frame(receiver,time.monotonic()+1)
                self.assertEqual(wire[4:],raw);self.assertEqual(value['schema'],'test')
                with self.assertRaises(C.Refused):decode(b'{"a":1,"a":2}')
            finally:sender.close();receiver.close()
        def test_ipc_truncated_extra_and_oversize_refuse(self):
            for raw in ((2).to_bytes(4,'big')+b'x',(2).to_bytes(4,'big')+b'{}x',(65537).to_bytes(4,'big')):
                sender,receiver=socket.socketpair()
                try:
                    sender.sendall(raw);sender.shutdown(socket.SHUT_WR)
                    with self.assertRaises(C.Refused):IPCProxy.frame(receiver,time.monotonic()+1)
                finally:sender.close();receiver.close()
        def test_closed_or_late_query_cannot_qualify_kill_boundary(self):
            owner,peer=socket.socketpair();proxy=IPCProxy.__new__(IPCProxy)
            proxy.lock=threading.Lock();proxy.held=threading.Event();proxy.held.set()
            proxy.query_conn=owner;proxy.query_receipt={'data_only':'transport fixture'};proxy.query_deadline=time.monotonic()+1
            try:
                peer.close()
                with self.assertRaises(C.Refused):proxy.held_receipt(time.monotonic()+1)
                proxy.query_deadline=time.monotonic()-1
                with self.assertRaises(C.Refused):proxy.held_receipt(time.monotonic()+1)
            finally:owner.close();peer.close()
        def test_proxy_replacement_inode_cleanup_retains_all_other_sockets(self):
            with tempfile.TemporaryDirectory(prefix='cec-t06-ipc-') as name:
                root=Path(name);os.chmod(root,0o700);proxy=IPCProxy(root/'f',root/'s',root)
                replaced=Path(proxy.records[-1]['path']);replaced.unlink()
                replacement=socket.socket(socket.AF_UNIX);replacement.bind(str(replaced));os.chmod(replaced,0o600)
                try:
                    with self.assertRaises(C.Refused):proxy.close()
                    self.assertTrue(all(Path(r['path']).exists() for r in proxy.records))
                finally:replacement.close()
        def test_socket_replacement_inode_is_never_removed(self):
            with tempfile.TemporaryDirectory(prefix="cec-t06-test-") as name:
                root=Path(name);os.chmod(root,0o700);listeners=[];records=[]
                for role in ("s","r"):
                    parent=root/role;parent.mkdir(mode=0o700)
                    for leaf in ("sock","sock.control"):
                        path=parent/leaf;listener=socket.socket(socket.AF_UNIX);listener.bind(str(path));os.chmod(path,0o600);listeners.append(listener)
                        metadata=path.lstat();records.append(dict(path=str(path),device=metadata.st_dev,inode=metadata.st_ino,owner_uid=os.getuid(),mode=384))
                first=Path(records[-1]["path"]);first.unlink();replacement=socket.socket(socket.AF_UNIX);replacement.bind(str(first));os.chmod(first,0o600)
                try:
                    with self.assertRaises(C.Refused):remove_dead_sockets(dict(sockets=records),root)
                    self.assertTrue(all(Path(record["path"]).exists() for record in records))
                finally:
                    replacement.close()
                    for listener in listeners:listener.close()
    outcome=unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.loadTestsFromTestCase(TransportBoundaries))
    return dict(status="PASS" if outcome.wasSuccessful() else "FAIL",native_started=False,tests_run=outcome.testsRun)

def main():
    parser=argparse.ArgumentParser(description=__doc__);commands=parser.add_subparsers(dest="command",required=True)
    commands.add_parser("unit-tests")
    item=commands.add_parser("plan")
    item.add_argument("--retained-setup",type=Path,help="Exact Root-collected old contexts and requests; no fresh setup deliveries")
    for name in ("run-dir","ipc-dir","plan-out"):item.add_argument("--"+name,type=Path,required=True)
    for name in ("attempt-id","network-attempt-id","runtime-build","fault-build","candidate-build","proxy-address"):item.add_argument("--"+name,required=True)
    for name in ("prepare","preflight","execute"):
        item=commands.add_parser(name)
        for key in ("plan","attempt-ledger"):item.add_argument("--"+key,type=Path,required=True)
        if name in ("preflight","execute"):item.add_argument("--driver-plan",type=Path,required=True)
        if name=="execute":item.add_argument("--parent-netns",required=True)
    args=parser.parse_args();os.umask(0o077)
    if args.command=="unit-tests":result=regressions()
    elif args.command=="plan":
        atomic_new(R.path_under_local(args.plan_out),declaration(args));result=dict(status="NOT_RUN",plan_sha256=C.digest(args.plan_out),native_started=False)
    elif args.command=="prepare":result=prepare(args)
    elif args.command=="preflight":preflight(args,driver=True);result=dict(status="NOT_RUN",preflight="PASS",native_started=False)
    else:result=execute(args)
    print(json.dumps(result,sort_keys=True,allow_nan=False));return int(result.get("status")=="FAIL")
if __name__=="__main__":
    try:raise SystemExit(main())
    except (C.Refused,OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps(dict(status="BLOCKED",failure_code="T06_PREFLIGHT_REFUSED")),file=sys.stderr);raise SystemExit(1)
