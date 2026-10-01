#!/usr/bin/env python3
"""Fixed A4 recovery inputs and stopped evidence; never initialize native runs.

Public creates prospective inputs. Bind resolves fresh offline wallets using
only the pinned ordinary address command. Collect requires stopped lifecycle
evidence and creates a private candidate awaiting both secret scan groups.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SELF = "scripts/cec-a4-recovery-inputs.py"
CONTROLLER = "crates/cec-lab/tests/a4_successor_recovery_native.py"
SUPPORT = ROOT.parent / "cec-support"
CANDIDATE = SUPPORT / "evidence/native-validation-successor-a4-a5-20260930-candidate-01"
ROLE = "a4_successor_wallet_recovery"
WALLETS = ["s00", "r00", "s01", "r01"]
SCHEDULE = {"whole_seconds":600,"sender_seconds":120,"receive_seconds":90,
    "sender_hold_seconds":300,"disconnect_seconds":10,"backup_seconds":90,"max_history_height":4096}
PAYLOADS = {"identity.json", "recovery.json", "stopped-replay.json", "companion.json", "experiment-report.md"}
LOCAL = {"checkpoint_interval_ms":15000,"proof_workers":2,"verification_workers":1,
    "node_proof_threads":1,"collector_workers":1,"max_pending":4,"max_per_peer":4,
    "request_timeout_ms":2000,"engine_workers":1}
LIMITS = {"max_transaction_bytes":10000,"max_frame_bytes":65536,
    "max_checkpoint_bytes":65536,"max_checkpoint_transactions":16}

class Refused(ValueError): pass
def need(ok, code):
    if not ok: raise Refused(code)
def digest(v): return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def encoded(v): return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(path, root, exists=True):
    path,root=Path(path),Path(root)
    need(path.is_absolute() and ".." not in path.parts and path.resolve(strict=exists)==path
        and path.is_relative_to(root) and path!=root,"RECOVERY_PATH_SCOPE")
    return path
def read(path, maximum=4*1024**2, private=True):
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path,"RECOVERY_CANONICAL_READ")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        def identity(v): return (v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.getuid()
            and before.st_mode&(0o077 if private else 0o022)==0 and 0<before.st_size<=maximum,"RECOVERY_READ_IDENTITY")
        raw=f.read(maximum+1)
        need(len(raw)==before.st_size and identity(before)==identity(os.fstat(f.fileno()))==identity(path.lstat()),"RECOVERY_READ_CHANGED")
        return raw
def parsed(raw):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out,"RECOVERY_DUPLICATE_JSON");out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(Refused("RECOVERY_JSON_NUMBER")))
def ref(path,private=True): return {"path":str(path),"sha256":sha(read(path,private=private))}
def new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f: f.write(raw);f.flush();os.fsync(f.fileno())
def fresh(path):
    path=canonical(path,ROOT/".local",False)
    need(not path.exists() and path.parent.is_dir(),"RECOVERY_FRESH_OUTPUT")
    path.mkdir(mode=0o700)
    return path
def load(relative,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/relative)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

def initializer():
    return {"schema":"cec-lab-plan-v0","mode":"cec","validator_count":4,
        "wallets":[{"name":name,"allocations_atomic":["100"] if name.startswith("s") else []} for name in WALLETS],
        "fixed_fee_atomic":"1","consensus_limits":dict(LIMITS),"local":dict(LOCAL)}
def workload():
    return {"schema":"cec-concurrent-workload-v1","schedule":{"arrival_interval_ms":5000,"drain_seconds":120},
        "actions":[{"sample":"warmup" if i==0 else "measured","sender":f"s{i:02}","recipient":f"r{i:02}",
            "amount":40,"depends_on":None} for i in range(2)]}
def public(output):
    output=fresh(output)
    rows=[]
    for name,value in (("initializer-plan.json",initializer()),("workload.json",workload())):
        raw=encoded(value);new(output/name,raw);rows.append({"path":name,"sha256":sha(raw)})
    declaration={"schema":"cec-a4-recovery-public-inputs-v1","state":"PUBLIC_INPUTS_ONLY_NATIVE_NOT_RUN",
        "purpose":"NET_TESTS_RECOVERY_EXCLUDED_FROM_PERFORMANCE_POPULATION","files":rows,
        "maximum_initializations":4,"whole_seconds_per_case":600,"schedule":SCHEDULE,
        "actual_recovery_payments":1,"amount_atomic":40,"sender":"s00","recipient":"r00",
        "placeholder_driver_executed":False,"placeholder_workload_purpose":"ordinary freeze selection only",
        "required_wallet_scan_groups":[4,1],"authority":"existing successor allocation; no new budget or run authority"}
    new(output/"DECLARATION.json",encoded(declaration));return declaration

def qualified(authority_path, B):
    authority_path=canonical(authority_path,CANDIDATE)
    value=parsed(read(authority_path,private=False))
    M=load(CONTROLLER,"cec_recovery_authority")
    need(type(value.get("roles")) is dict and set(value["roles"])=={ROLE},
        "RECOVERY_EXACT_QUALIFIED_ROLE")
    # validate_authority authenticates the reviewed alias under ROOT/.local,
    # including its source binding and canonical Store object for shared images.
    for name in ("build_freeze","driver_freeze","network_freeze","qualification","independent_review"):
        canonical(value[name]["path"],CANDIDATE)
    freezes={"source_sha256":value["source_sha256"],"driver_freeze_sha256":value["driver_freeze"]["sha256"],
        "network_freeze_sha256":value["network_freeze"]["sha256"]}
    M.validate_authority(value,{"input":{"build_freeze":value["build_freeze"]}},freezes,B)
    need(value["source_sha256"].get(SELF)==sha(read(ROOT/SELF,private=False)),"RECOVERY_BUILDER_SOURCE_BINDING")
    return value

def declaration(authority_ref,manifest,manifest_sha,sender_ref,recipient_ref,request_ref):
    return {"schema":"cec-a4-successor-recovery-native-v1","run_id":manifest["run_id"],"manifest_sha256":manifest_sha,
        "authority":authority_ref,"wallet_binary_sha256":manifest["binaries"]["wallet"]["sha256"],
        "sender_config":sender_ref,"recipient_config":recipient_ref,"payment_request":request_ref,"schedule":dict(SCHEDULE)}
def fixed_address_argv(run): return [run.binary("wallet"),"address","--config",str(run.path/"wallet-configs/r00.json")]

def bind(authority_path,run_path,manifest_sha,base_plan_path,output):
    B=load("scripts/cec-bench-concurrent.py","cec_recovery_bench")
    authority=qualified(authority_path,B)
    X=load("scripts/cec-concurrent-export.py","cec_recovery_common_export")
    lab,run=X.S.load_reviewed_run(X.S.load_lifecycle(),canonical(run_path,ROOT/".local/runs"))
    need(run.manifest_hash==manifest_sha and digest(manifest_sha),"RECOVERY_MANIFEST_PIN")
    base=parsed(read(base_plan_path))
    need(base.get("execution")=="concurrent" and base.get("kind")=="real_wallet" and base.get("mode")=="cec"
        and re.fullmatch("a4-recovery-0[1-4]",base.get("name",""))
        and base["run"]==str(run.path) and base["run_id"]==run.manifest["run_id"]
        and base["manifest_sha256"]==manifest_sha and base["source_commit"]==authority["source_commit"]==run.manifest["code_commit"],
        "RECOVERY_FIXED_BASE_PLAN")
    with run.lock(False):
        need(not any(run.check_process(p) for p in run.processes()),"RECOVERY_OFFLINE_BIND_ONLY")
        generated=parsed(read(run.path/"generated-public.json"))
        generation=parsed(read(run.path/"generation-request.json"))
        need(generated["wallet_names"]==WALLETS and generation["plan"]==initializer(),"RECOVERY_EXACT_FUNDED_INITIALIZER")
        configs=[]
        for name in ("s00","r00"):
            path=run.path/"wallet-configs"/(name+".json")
            record=ref(path)
            need(run.manifest["immutable_files_sha256"].get("wallet-configs/"+name+".json")==record["sha256"],"RECOVERY_INITIALIZER_CONFIG_PIN")
            configs.append(record)
        wallet=Path(run.binary("wallet"))
        need(B.sha(wallet)==run.manifest["binaries"]["wallet"]["sha256"],"RECOVERY_PINNED_ADDRESS_IMAGE")
        result=subprocess.run(fixed_address_argv(run),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            cwd=ROOT,env={"PATH":os.defpath,"LANG":"C.UTF-8","RAYON_NUM_THREADS":"1"},timeout=30,check=False)
        need(result.returncode==0 and result.stderr==b"" and len(result.stdout)<=65536,"RECOVERY_ADDRESS_COMMAND")
        address=parsed(result.stdout).get("address")
        need(type(address) is str and 1<=len(address)<=2048,"RECOVERY_RECIPIENT_ADDRESS")
        output=canonical(output,run.path/"evidence",False)
        need(output==run.path/"evidence/a4-recovery-inputs","RECOVERY_FIXED_BOUND_INPUTS_PATH")
        output=fresh(output)
        workload_ref=base["references"]["workload"]
        workload_raw=read(workload_ref["path"])
        need(sha(workload_raw)==workload_ref["sha256"] and parsed(workload_raw)==workload(),"RECOVERY_FIXED_PLACEHOLDER_WORKLOAD")
        new(output/"workload.json",workload_raw)
        base["references"]["workload"]=ref(output/"workload.json")
        request=output/"payment-request.json";new(request,encoded({"address":address,"amount":40}))
        value=declaration(ref(authority_path,False),run.manifest,manifest_sha,*configs,ref(request))
        M=load(CONTROLLER,"cec_recovery_bound_declaration");M.shape(value)
        path=output/"recovery-declaration.json";new(path,encoded(value))
        need("recovery_authority" not in base["references"] and "recovery_declaration" not in base["references"],"RECOVERY_NO_REBIND")
        base["schema"]="cec-namespace-a4-recovery-preparation-plan-v1"
        base["references"].update(recovery_authority=ref(authority_path,False),recovery_declaration=ref(path))
        plan=output/"preparation-plan.json";new(plan,encoded(base))
        command={"schema":"cec-a4-recovery-preparation-command-v1","state":"PREPARED_INPUTS_NATIVE_NOT_RUN",
            "argv":["/usr/bin/python3","-I","-B",str(ROOT/"scripts/cec-namespace-benchmark-prepare.py"),"--plan",str(plan),"--plan-sha256",sha(encoded(base))],
            "run_id":run.manifest["run_id"],"maximum_initializations":4,"whole_seconds":600}
        new(output/"command.json",encoded(command));return {k:command[k] for k in ("schema","state","run_id")}

def projection(native,replay):
    need(native.get("schema")=="cec-a4-successor-recovery-native-result-v1" and native.get("status")=="PASS"
        and digest(native.get("tx_id_hex")),"RECOVERY_NATIVE_RESULT")
    stages=native.get("stages")
    need(type(stages) is dict and "checkpoint_inclusion_after_sender_disappearance" in stages,
        "RECOVERY_CHECKPOINT_STAGE_REQUIRED")
    first=stages["publication_before_disconnect"];closed=stages["sender_after_publication_closed"]
    second=stages["receipt_after_sender_disappearance"];included=stages["checkpoint_inclusion_after_sender_disappearance"];backup=stages["fresh_encrypted_secret_backup_rescan"]
    tx=native["tx_id_hex"]
    admitted=stages["actual_sender_pending_unknown"]
    need(admitted["state"]=="PENDING_UNKNOWN" and admitted["tx_id_hex"]==tx
        and admitted["admission_reported"] is True and admitted["retry_exact_bytes"] is True
        and all(type(s["observed_ns"]) is int and s["observed_ns"]>=0 for s in (first,closed,second,included))
        and first["observed_ns"]<closed["observed_ns"]<second["observed_ns"]<=included["observed_ns"],"RECOVERY_OBSERVED_DISCONNECT_ORDER")
    for stage in (first,second,included):
        need(stage["result"]["tx_id_hex"]==tx and stage["result"]["receipt_independently_verified"] is True
            and stage["receipt_fetched_from_validator"] is True and stage["native_proof_and_receipt_verified"] is True
            and stage["child"]["reaped"] is True and stage["child"]["identity_absent"] is True and stage["child"]["exit_code"]==0,
            "RECOVERY_INDEPENDENT_RECEIPT_STAGE")
    need(included["result"].get("state")=="CHECKPOINTED"
        and type(included["result"].get("checkpoint_height_verified")) is int
        and 1<=included["result"]["checkpoint_height_verified"]<=4096
        and included["result"]["checkpoint_height_verified"]>=second["result"]["checkpoint_height_verified"],
        "RECOVERY_EXACT_PAYMENT_CHECKPOINT_INCLUSION")
    need(closed["child"]["reaped"] is True and closed["child"]["identity_absent"] is True and closed["child"]["exit_code"]==0,
        "RECOVERY_OWNED_SENDER_REAPED")
    need(replay.get("status")=="PASS" and replay.get("validators")==4
        and replay.get("verified",{}).get("status")=="VERIFIED_SIGNED_FULL_REPLAY"
        and type(replay.get("height")) is int and 1<=replay["height"]<=4096
        and type(second["result"]["checkpoint_height_verified"]) is int
        and replay["height"]>=included["result"]["checkpoint_height_verified"]
        and backup["verified_height"]==replay["height"] and backup["tx_id_hex"]==tx and backup["outcome"]=="PASS"
        and backup["backup_mode"]=="0600" and backup["backup_plaintext_exported"] is False
        and all(backup[k] is True for k in ("fresh_wallet_directory","full_history_from_trusted_genesis",
            "checkpointed_payment_independently_owned","owned_values_match","seed_recovery_guard_preserved")),"RECOVERY_FULL_BACKUP_REPLAY_JOIN")
    return {"schema":"cec-a4-recovery-public-result-v1","status":"PASS","mode":"cec","tx_id_hex":tx,
        "verified_height":replay["height"],"actual_pending_unknown":True,"sender_reaped_after_publication":True,
        "independent_receipt_after_sender_disappearance":True,
        "authenticated_checkpoint_inclusion_after_sender_disappearance":True,"fresh_encrypted_backup_full_scan":True,
        "owned_values_match":True,"seed_recovery_guard_preserved":True,"backup_mode":"0600",
        "performance_population":False,"resource_measurements":"NOT_RUN_FOR_THIS_CASE"}

def collect(run_path,name,authority_path,output):
    need(type(name) is str and re.fullmatch("a4-recovery-0[1-4]",name),"RECOVERY_FIXED_CASE_NAME")
    B=load("scripts/cec-bench-concurrent.py","cec_recovery_collection_bench");authority=qualified(authority_path,B)
    X=load("scripts/cec-concurrent-export.py","cec_recovery_collection_export")
    lab,run=X.S.load_reviewed_run(X.S.load_lifecycle(),canonical(run_path,ROOT/".local/runs"))
    directory=run.path/"evidence"/("concurrent-"+name)
    with run.lock(False):
        need(not any(run.check_process(p) for p in run.processes()),"RECOVERY_COLLECT_REQUIRES_STOPPED_RUN")
        inputs,supervisor,hashes=X.collection_inputs(run,directory,"recovery")
        before=supervisor["resource_contract_before"]
        X.S.stopped_unit(X.S.systemd_properties(before["unit"],["Id","LoadState","ActiveState","MainPID","InvocationID"]),before)
        native,native_hash=inputs.read(directory/"a4-recovery/result.json")
        need(supervisor.get("a4_recovery")==native and supervisor.get("cleanup_failure_codes")==[]
            and supervisor.get("stopped",{}).get("status")=="STOPPED" and supervisor.get("stopped",{}).get("process_records")==8,
            "RECOVERY_NATIVE_SUPERVISOR_STOP_JOIN")
        replay=supervisor["verified_replay"];public_value=projection(native,replay);public_value["run_id"]=run.manifest["run_id"]
        need(type(run.manifest.get("dirty_tree")) is list and run.manifest["dirty_tree"]==[]
            and run.manifest["code_commit"]==authority["source_commit"],"RECOVERY_FINAL_CLEAN_SOURCE")
        generated,_=inputs.read(run.path/"generated-public.json");need(generated["wallet_names"]==WALLETS,"RECOVERY_SCAN_ROSTER")
        workload_value,workload_hash=inputs.read(run.path/"evidence/a4-recovery-inputs/workload.json")
        need(workload_value==workload() and workload_hash==supervisor["workload_sha256"],"RECOVERY_PLACEHOLDER_WORKLOAD_PIN")
        hashes.update(run_manifest=run.manifest_hash,driver_freeze=authority["driver_freeze"]["sha256"],
            network_freeze=authority["network_freeze"]["sha256"],recovery_native_result=native_hash,
            workload=workload_hash,recovery_authority=ref(authority_path,False)["sha256"])
        identity={"schema":"cec-a4-recovery-identity-v1","privacy_export_status":"NOT_SCANNED_PRIVATE_STAGING",
            **{k:run.manifest[k] for k in ("run_id","mode","config_hash_hex","profile_id_hex","engine_genesis_sha256")},
            "kind":"real_wallet","source_tree_dirty":False,"source_commit":authority["source_commit"],
            "source_sha256":authority["source_sha256"],"input_sha256":hashes,"exporter_sha256":sha(read(ROOT/SELF,private=False)),
            "workload_sha256":workload_hash,"profile":supervisor["freezes"]["profile"],"performance_population":False,
            "required_wallet_scan_groups":[4,1],"wallet_scan_grouping":"all4 original wallets, then independently restored wallet and keyring"}
        output=canonical(output,directory,False);need(output.name=="candidate-summary-a4-recovery","RECOVERY_FIXED_SUMMARY_PATH")
        need(not output.exists(),"RECOVERY_FRESH_CANDIDATE");output.mkdir(mode=0o700)
        safe_replay={k:replay[k] for k in ("status","validators","height")}
        safe_replay.update(schema="cec-a4-recovery-stopped-replay-v1",run_id=run.manifest["run_id"],mode="cec",verified_signed_full_replay=True)
        bundle={"identity.json":encoded(identity),"recovery.json":encoded(public_value),"stopped-replay.json":encoded(safe_replay),
            "companion.json":encoded({"schema":"cec-a4-recovery-companion-v1","status":"PASS_PRIVACY_SCANS_PENDING",
                "run_id":run.manifest["run_id"],"required_wallet_scan_groups":[4,1],"performance_population":False}),
            "experiment-report.md":b"# Recovery component collection\n\nActual sender disappearance and full backup rescan. Secret and both wallet scan groups remain mandatory. No benchmark or native gate acceptance claim.\n"}
        need(set(bundle)==PAYLOADS,"RECOVERY_FIXED_PAYLOADS")
        for filename,raw in bundle.items():new(output/filename,raw)
        table={"schema":"cec-private-a4-recovery-files-v1","privacy_export_status":"NOT_SCANNED_PRIVATE_STAGING",
            "files_sha256":{k:sha(v) for k,v in bundle.items()}}
        new(output/"files-sha256.json",encoded(table));inputs.check()
        return {"schema":"cec-a4-recovery-collection-v1","status":"PRIVATE_CANDIDATE_SCANS_PENDING",
            "run_id":run.manifest["run_id"],"required_wallet_scan_groups":[4,1]}

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="action",required=True)
    p=sub.add_parser("public");p.add_argument("--output",type=Path,required=True)
    p=sub.add_parser("bind")
    for arg in ("authority","run","base-plan","output"):p.add_argument("--"+arg,type=Path,required=True)
    p.add_argument("--manifest-sha256",required=True)
    p=sub.add_parser("collect")
    for arg in ("authority","run","output"):p.add_argument("--"+arg,type=Path,required=True)
    p.add_argument("--name",required=True)
    args=parser.parse_args();os.umask(0o077)
    if args.action=="public":result=public(args.output)
    elif args.action=="bind":result=bind(args.authority,args.run,args.manifest_sha256,args.base_plan,args.output)
    else:result=collect(args.run,args.name,args.authority,args.output)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("CEC_A4_RECOVERY_INPUTS_REFUSED_PRIVATE_DETAILS_SUPPRESSED")
