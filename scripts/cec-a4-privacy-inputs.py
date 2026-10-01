#!/usr/bin/env python3
"""Fixed A4 privacy-memo inputs and stopped evidence; never initialize native runs.

Public creates prospective inputs. Bind uses the ordinary frozen address command.
Collect authenticates stopped capture; supplemental creates one fixed scan job;
finalize independently joins that actual result with the stock four-wallet scan.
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
SELF = "scripts/cec-a4-privacy-inputs.py"
CONTROLLER = "crates/cec-lab/tests/a4_successor_privacy_native.py"
SUPPORT = ROOT.parent / "cec-support"
CANDIDATE = SUPPORT / "evidence/native-validation-successor-a4-a5-20260930-candidate-01"
IMAGES = ROOT / ".local/a4-a5-successor-20260930/qualified-images-candidate-01"
ROLE = "privacy_wallet_lib_test"
WALLETS = ["s00", "r00", "s01", "r01"]
SCHEDULE = {"whole_seconds":600,"prepare_seconds":90,"observe_seconds":120,"max_history_height":4096}
CASE = "a4-privacy-memo-01"
PAYLOADS = {"identity.json", "privacy.json", "stopped-replay.json", "companion.json", "experiment-report.md"}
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
        and path.is_relative_to(root) and path!=root,"PRIVACY_PATH_SCOPE")
    return path
def read(path, maximum=4*1024**2, private=True):
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path,"PRIVACY_CANONICAL_READ")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        def identity(v): return (v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.getuid()
            and before.st_mode&(0o077 if private else 0o022)==0 and 0<before.st_size<=maximum,"PRIVACY_READ_IDENTITY")
        raw=f.read(maximum+1)
        need(len(raw)==before.st_size and identity(before)==identity(os.fstat(f.fileno()))==identity(path.lstat()),"PRIVACY_READ_CHANGED")
        return raw
def parsed(raw):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out,"PRIVACY_DUPLICATE_JSON");out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(Refused("PRIVACY_JSON_NUMBER")))
def ref(path,private=True): return {"path":str(path),"sha256":sha(read(path,private=private))}
def new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f: f.write(raw);f.flush();os.fsync(f.fileno())
def fresh(path):
    path=canonical(path,ROOT/".local",False)
    need(not path.exists() and path.parent.is_dir(),"PRIVACY_FRESH_OUTPUT")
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
    declaration={"schema":"cec-a4-privacy-memo-public-inputs-v1","state":"PUBLIC_INPUTS_ONLY_NATIVE_NOT_RUN",
        "purpose":"PRIVACY_BOUNDARY_MEMO_WITNESS_DEFAULT_SURFACES","files":rows,
        "maximum_initializations":1,"whole_seconds_per_case":600,"schedule":SCHEDULE,
        "actual_payments":1,"amount_atomic":40,"sender":"s00","recipient":"r00",
        "placeholder_driver_executed":False,"placeholder_workload_purpose":"ordinary freeze selection only",
        "required_wallet_scan_groups":[4],"authority":"prospective fixed privacy case; no native authority granted"}
    new(output/"DECLARATION.json",encoded(declaration));return declaration

def qualified(authority_path, B):
    authority_path=canonical(authority_path,CANDIDATE)
    value=parsed(read(authority_path,private=False))
    M=load(CONTROLLER,"cec_privacy_authority")
    need(type(value.get("roles")) is dict and set(value["roles"])=={ROLE}
        and value["roles"][ROLE]["path"]==str(IMAGES/ROLE),"PRIVACY_FIXED_CANDIDATE_IMAGE")
    for name in ("build_freeze","driver_freeze","network_freeze","qualification","independent_review"):
        canonical(value[name]["path"],CANDIDATE)
    freezes={"source_sha256":value["source_sha256"],"driver_freeze_sha256":value["driver_freeze"]["sha256"],
        "network_freeze_sha256":value["network_freeze"]["sha256"]}
    M.validate_authority(value,{"input":{"build_freeze":value["build_freeze"]}},freezes,B)
    need(value["source_sha256"].get(SELF)==sha(read(ROOT/SELF,private=False)),"PRIVACY_BUILDER_SOURCE_BINDING")
    return value

def declaration(authority_ref,manifest,manifest_sha,sender_ref,recipient_ref,request_ref):
    return {"schema":"cec-a4-privacy-memo-native-v1","case":CASE,"run_id":manifest["run_id"],"manifest_sha256":manifest_sha,
        "authority":authority_ref,"wallet_binary_sha256":manifest["binaries"]["wallet"]["sha256"],
        "sender_config":sender_ref,"recipient_config":recipient_ref,"payment_request":request_ref,"schedule":dict(SCHEDULE)}
def fixed_address_argv(run): return [run.binary("wallet"),"address","--config",str(run.path/"wallet-configs/r00.json")]

def bind(authority_path,run_path,manifest_sha,base_plan_path,output):
    B=load("scripts/cec-bench-concurrent.py","cec_privacy-memo_bench")
    authority=qualified(authority_path,B)
    X=load("scripts/cec-concurrent-export.py","cec_privacy-memo_common_export")
    lab,run=X.S.load_reviewed_run(X.S.load_lifecycle(),canonical(run_path,ROOT/".local/runs"))
    need(run.manifest_hash==manifest_sha and digest(manifest_sha),"PRIVACY_MANIFEST_PIN")
    base=parsed(read(base_plan_path))
    need(base.get("execution")=="concurrent" and base.get("kind")=="real_wallet" and base.get("mode")=="cec"
        and base.get("name")==CASE
        and base["run"]==str(run.path) and base["run_id"]==run.manifest["run_id"]
        and base["manifest_sha256"]==manifest_sha and base["source_commit"]==authority["source_commit"]==run.manifest["code_commit"],
        "PRIVACY_FIXED_BASE_PLAN")
    with run.lock(False):
        need(not any(run.check_process(p) for p in run.processes()),"PRIVACY_OFFLINE_BIND_ONLY")
        generated=parsed(read(run.path/"generated-public.json"))
        generation=parsed(read(run.path/"generation-request.json"))
        need(generated["wallet_names"]==WALLETS and generation["plan"]==initializer(),"PRIVACY_EXACT_FUNDED_INITIALIZER")
        configs=[]
        for name in ("s00","r00"):
            path=run.path/"wallet-configs"/(name+".json")
            record=ref(path)
            need(run.manifest["immutable_files_sha256"].get("wallet-configs/"+name+".json")==record["sha256"],"PRIVACY_INITIALIZER_CONFIG_PIN")
            configs.append(record)
        wallet=Path(run.binary("wallet"))
        need(B.sha(wallet)==run.manifest["binaries"]["wallet"]["sha256"],"PRIVACY_PINNED_ADDRESS_IMAGE")
        result=subprocess.run(fixed_address_argv(run),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            cwd=ROOT,env={"PATH":os.defpath,"LANG":"C.UTF-8","RAYON_NUM_THREADS":"1"},timeout=30,check=False)
        need(result.returncode==0 and result.stderr==b"" and len(result.stdout)<=65536,"PRIVACY_ADDRESS_COMMAND")
        address=parsed(result.stdout).get("address")
        need(type(address) is str and 1<=len(address)<=2048,"PRIVACY_RECIPIENT_ADDRESS")
        output=canonical(output,run.path/"evidence",False)
        need(output==run.path/"evidence/privacy-memo-inputs","PRIVACY_FIXED_BOUND_INPUTS_PATH")
        output=fresh(output)
        workload_ref=base["references"]["workload"]
        workload_raw=read(workload_ref["path"])
        need(sha(workload_raw)==workload_ref["sha256"] and parsed(workload_raw)==workload(),"PRIVACY_FIXED_PLACEHOLDER_WORKLOAD")
        new(output/"workload.json",workload_raw)
        base["references"]["workload"]=ref(output/"workload.json")
        request=output/"payment-request.json";new(request,encoded({"address":address,"amount":40}))
        value=declaration(ref(authority_path,False),run.manifest,manifest_sha,*configs,ref(request))
        M=load(CONTROLLER,"cec_privacy-memo_bound_declaration");M.shape(value)
        path=output/"privacy-memo-declaration.json";new(path,encoded(value))
        need("privacy_authority" not in base["references"] and "privacy_declaration" not in base["references"],"PRIVACY_NO_REBIND")
        base["schema"]="cec-namespace-a4-privacy-memo-preparation-plan-v1"
        need("privacy_source_delivery" in base["references"],"PRIVACY_SOURCE_DELIVERY_REQUIRED")
        base["references"].update(privacy_authority=ref(authority_path,False),privacy_declaration=ref(path))
        plan=output/"preparation-plan.json";new(plan,encoded(base))
        command={"schema":"cec-a4-privacy-memo-preparation-command-v1","state":"PREPARED_INPUTS_NATIVE_NOT_RUN",
            "argv":["/usr/bin/python3","-I","-B",str(ROOT/"scripts/cec-namespace-benchmark-prepare.py"),"--plan",str(plan),"--plan-sha256",sha(encoded(base))],
            "run_id":run.manifest["run_id"],"maximum_initializations":1,"whole_seconds":600}
        new(output/"command.json",encoded(command));return {k:command[k] for k in ("schema","state","run_id")}

def surface_roster(native):
    need(type(native) is dict and native.get("schema")=="cec-a4-privacy-memo-native-result-v1"
        and native.get("status")=="NATIVE_CAPTURE_PASS_SUPPLEMENTAL_SCAN_NOT_RUN"
        and native.get("performance_population") is False and native.get("native_gate_promotion") is False,
        "PRIVACY_NATIVE_CAPTURE_REQUIRED")
    rows=native.get("daemon_surfaces")
    need(type(rows) is list and len(rows)==16 and len({r["source"]["path"] for r in rows})==16,
        "PRIVACY_DAEMON_SURFACE_CENSUS")
    expected={(f"v{i:03}-{kind}.{stream}",kind+"_"+stream) for i in range(4) for kind in ("node","engine") for stream in ("stdout","stderr")}
    need({(r.get("label"),r.get("class")) for r in rows}==expected,"PRIVACY_EXACT_STREAM_LABELS")
    for row in rows:
        need(type(row) is dict and set(row)=={"source","class","bytes","label","empty_observed"}
            and type(row["bytes"]) is int and 0<=row["bytes"]<=64*1024**2
            and row["empty_observed"] is (row["bytes"]==0)
            and (row["class"].endswith("stderr") or row["bytes"]>0),"PRIVACY_STREAM_EMPTY_OR_MISSING")
        need(type(row["source"]) is dict and set(row["source"])=={"path","sha256"}
            and digest(row["source"]["sha256"]),"PRIVACY_STREAM_REFERENCE")
    clients=native.get("client_surfaces")
    need(type(clients) is list and 2<=len(clients)<=768 and any(r.get("bytes",0)>0 for r in clients)
        and all(r.get("class")=="wallet_output" for r in clients),"PRIVACY_CLIENT_SURFACES_REQUIRED")
    captures=native.get("stages",{}).get("api_captures")
    need(type(captures) is list and 14<=len(captures)<=128
        and len([r for r in captures if r.get("class")=="metrics"])==12
        and all(r.get("bytes",0)>0 and (r.get("available") is True or r.get("operation") in ("malformed","unauthenticated_metrics")) for r in captures)
        and native["stages"].get("live_metrics_phases")==["before_payment","after_receipt","after_inclusion"],
        "PRIVACY_LIVE_AVAILABLE_METRICS_REQUIRED")
    all_rows=rows+[r for r in clients if r.get("bytes",0)>0]+captures
    need(len({r["source"]["path"] for r in all_rows})==len(all_rows),"PRIVACY_SURFACE_PATH_UNIQUE")
    return all_rows

def projection(native,replay):
    rows=surface_roster(native);stages=native["stages"];prepared=stages.get("native_prepared",{})
    tx=native.get("tx_id_hex");observations=stages.get("recipient_observations")
    need(digest(tx) and prepared.get("tx_id_hex")==tx and prepared.get("nonzero_memo_verified") is True
        and prepared.get("unpublished_witness_verified") is True and prepared.get("ovk_scopes")==4
        and prepared.get("pending_journal_retained") is True,"PRIVACY_GENUINE_MATERIAL_REQUIRED")
    need(type(observations) is list and observations and all(r.get("tx_id_hex")==tx and r.get("receipt_independently_verified") is True for r in observations)
        and observations[-1].get("state")=="CHECKPOINTED" and type(native.get("verified_height")) is int
        and observations[-1].get("checkpoint_height_verified")==native["verified_height"],"PRIVACY_REAL_RECIPIENT_CHECKPOINT")
    need(replay.get("status")=="PASS" and replay.get("validators")==4
        and replay.get("verified",{}).get("status")=="VERIFIED_SIGNED_FULL_REPLAY"
        and type(replay.get("height")) is int and 2<=native["verified_height"]<=replay["height"]<=4096
        and stages.get("full_signed_replay")==replay and native.get("amount_context")=="PASS_FINITE_FIELDS",
        "PRIVACY_FULL_SIGNED_REPLAY_AND_AMOUNT_CONTEXT")
    return {"schema":"cec-a4-privacy-memo-public-result-v1","status":"CAPTURE_PASS_SCANS_PENDING",
        "mode":"cec","tx_id_hex":tx,"verified_height":replay["height"],"real_recipient_checkpointed":True,
        "nonzero_memo_verified":True,"unpublished_witness_verified":True,"ovk_scopes":4,
        "daemon_streams":16,"live_available_metrics":12,"amount_context":"PASS_FINITE_FIELDS",
        "performance_population":False,"resource_measurements":"NOT_RUN_FOR_THIS_CASE",
        "stock_wallet_scan":"NOT_RUN","supplemental_surface_scan":"NOT_RUN","native_gate_promotion":False}

def bundle_values(run,supervisor,native,authority,hashes):
    public_value=projection(native,supervisor["verified_replay"]);public_value["run_id"]=run.manifest["run_id"]
    identity={"schema":"cec-a4-privacy-memo-identity-v1","privacy_export_status":"NOT_SCANNED_PRIVATE_STAGING",
        **{k:run.manifest[k] for k in ("run_id","mode","config_hash_hex","profile_id_hex","engine_genesis_sha256")},
        "kind":"real_wallet","source_tree_dirty":False,"source_commit":authority["source_commit"],
        "source_sha256":authority["source_sha256"],"input_sha256":hashes,"exporter_sha256":authority["source_sha256"][SELF],
        "workload_sha256":hashes["workload"],"profile":supervisor["freezes"]["profile"],"performance_population":False,
        "required_wallet_scan_groups":[4],"wallet_scan_grouping":"all4 original wallets; supplemental memo/witness scan is separate"}
    replay=supervisor["verified_replay"]
    return {"identity.json":identity,"privacy.json":public_value,
        "stopped-replay.json":{"schema":"cec-a4-privacy-memo-stopped-replay-v1","run_id":run.manifest["run_id"],"mode":"cec",
            "status":replay["status"],"validators":replay["validators"],"height":replay["height"],"verified_signed_full_replay":True},
        "companion.json":{"schema":"cec-a4-privacy-memo-companion-v1","status":"CAPTURE_PASS_SCANS_PENDING",
            "run_id":run.manifest["run_id"],"required_wallet_scan_groups":[4],"required_supplemental_daemon_streams":16,
            "performance_population":False,"native_gate_promotion":False}}

def collect(run_path,name,authority_path,output):
    need(name==CASE,"PRIVACY_FIXED_CASE_NAME")
    B=load("scripts/cec-bench-concurrent.py","cec_privacy_collection_bench");authority=qualified(authority_path,B)
    X=load("scripts/cec-concurrent-export.py","cec_privacy_collection_export")
    lab,run=X.S.load_reviewed_run(X.S.load_lifecycle(),canonical(run_path,ROOT/".local/runs"))
    directory=run.path/"evidence"/("concurrent-"+CASE)
    with run.lock(False):
        need(not any(run.check_process(p) for p in run.processes()),"PRIVACY_COLLECT_STOPPED_ONLY")
        inputs,supervisor,hashes=X.collection_inputs(run,directory,"privacy-memo")
        before=supervisor["resource_contract_before"]
        X.S.stopped_unit(X.S.systemd_properties(before["unit"],["Id","LoadState","ActiveState","MainPID","InvocationID"]),before)
        native,native_hash=inputs.read(directory/"privacy-native.json")
        need(native==supervisor.get("a4_privacy") and run.manifest.get("dirty_tree")==[]
            and run.manifest["code_commit"]==authority["source_commit"],"PRIVACY_NATIVE_CLEAN_SOURCE_JOIN")
        generated,generated_hash=inputs.read(run.path/"generated-public.json")
        need(generated["wallet_names"]==WALLETS and generated_hash==run.manifest["immutable_files_sha256"]["generated-public.json"],"PRIVACY_ALL4_WALLET_ROSTER")
        workload_value,workload_hash=inputs.read(run.path/"evidence/privacy-memo-inputs/workload.json")
        need(workload_value==workload() and workload_hash==supervisor["workload_sha256"],"PRIVACY_UNEXECUTED_PLACEHOLDER_PIN")
        hashes.update(run_manifest=run.manifest_hash,driver_freeze=authority["driver_freeze"]["sha256"],network_freeze=authority["network_freeze"]["sha256"],
            privacy_native_result=native_hash,workload=workload_hash,privacy_authority=ref(authority_path,False)["sha256"])
        output=canonical(output,directory,False);need(output==directory/"candidate-summary-a4-privacy-memo" and not output.exists(),"PRIVACY_FRESH_CANDIDATE")
        output.mkdir(mode=0o700);bundle={k:encoded(v) for k,v in bundle_values(run,supervisor,native,authority,hashes).items()}
        bundle["experiment-report.md"]=b"# Privacy component capture\n\nOne genuine memo payment and recipient checkpoint; authenticated raw API and 16 actual daemon streams retained privately. Stock wallet and supplemental memo/witness scans remain required. No native gate acceptance.\n"
        need(set(bundle)==PAYLOADS,"PRIVACY_FIXED_PAYLOADS")
        for filename,raw in bundle.items():new(output/filename,raw)
        new(output/"files-sha256.json",encoded({"schema":"cec-private-a4-privacy-memo-files-v1","privacy_export_status":"NOT_SCANNED_PRIVATE_STAGING","files_sha256":{k:sha(v) for k,v in bundle.items()}}))
        inputs.check();return {"schema":"cec-a4-privacy-memo-collection-v1","status":"PRIVATE_CANDIDATE_SCANS_PENDING","run_id":run.manifest["run_id"]}

def pid_absent(pid):
    need(type(pid) is int and pid>0,'PRIVACY_CLOSED_PID_TYPE')
    try:os.lstat(Path('/proc')/str(pid))
    except FileNotFoundError:return True
    return False

def supplemental(run_path,export_path,authority_path):
    """Create the exact stopped job after stock physical closeout and combined export.

    This creates a prospective command, and executes neither scanner nor wallet.
    """
    B=load("scripts/cec-bench-concurrent.py","cec_privacy_supplement_bench");authority=qualified(authority_path,B)
    X=load("scripts/cec-concurrent-export.py","cec_privacy_supplement_export")
    M=load(CONTROLLER,"cec_privacy_supplement_controller")
    lab,run=X.S.load_reviewed_run(X.S.load_lifecycle(),canonical(run_path,ROOT/".local/runs"))
    directory=run.path/"evidence"/("concurrent-"+CASE);runtime=directory/"runtime";private=directory/"private"
    with run.lock(False):
        need(not any(run.check_process(p) for p in run.processes()),"PRIVACY_SUPPLEMENT_STOPPED_ONLY")
        inputs,supervisor,hashes=X.collection_inputs(run,directory,"privacy-memo")
        closeout,_=inputs.read(directory/"closeout.json");native,_=inputs.read(directory/"privacy-native.json")
        declaration_value,_=inputs.read(private/"privacy-declaration.json")
        M.shape(declaration_value);M.validate_authority(authority,{"input":{"build_freeze":authority["build_freeze"]}},supervisor["freezes"],B,run)
        candidate=directory/"candidate-summary-a4-privacy-memo"
        X.privacy_candidate_readback(run,directory,candidate,supervisor,supervisor["freezes"],inputs,authority,ref(authority_path,False)["sha256"])
        export_path=canonical(export_path,SUPPORT/"evidence/lab"/run.manifest["run_id"])
        report,report_hash=inputs.read(export_path/"report.json",private=False)
        need(report.get("status")==report.get("private_key_scan")=="PASS" and report.get("run_id")==run.manifest["run_id"]
            and report.get("output")==str(export_path) and report.get("replay_binding")=="EXACT_SUPERVISOR_REPLAY_AND_COMPLETE_HISTORY_ALLOWLIST"
            and report.get("source_candidate_manifest_sha256")==inputs.read(candidate/"files-sha256.json")[1]
            and report.get("scanner_sha256")==authority["source_sha256"]["scripts/cec-concurrent-export.py"],"PRIVACY_CURRENT_EXPORT_BINDING")
        # Authentication follows actual stock native records, exact wait4 closure and /proc absence.
        identities=B.recovery_terminal_identities(supervisor,run.processes())
        need(not any(B.same_identity_alive(pid,tick) for pid,tick in identities),"PRIVACY_PHYSICAL_IDENTITY_REMAINS")
        before=supervisor["resource_contract_before"]
        B.stopped_unit(B.systemd_properties(before["unit"],["Id","LoadState","ActiveState","MainPID","InvocationID"]),before)
        processes=[]
        for row in run.processes():
            need(pid_absent(row['pid']),"PRIVACY_MARKER_PID_EXISTS")
            processes.append({"label":row['operator']+'-'+row['kind'],"pid":row['pid'],"reaped":True,"identity_absent":True,"exit_code":row['exit_code']})
        marker=runtime/"closed-marker.json"
        new(marker,encoded({"schema":"cec-native-privacy-closed-v1","run_id":run.manifest['run_id'],"manifest_sha256":run.manifest_hash,"status":"STOPPED","processes":processes}))
        surfaces=surface_roster(native)
        for row in surfaces:
            raw=M.read(row['source']['path'],64*1024**2,empty=row.get('empty_observed',False))
            need(sha(raw)==row['source']['sha256'] and len(raw)==row['bytes'],"PRIVACY_RETAINED_SURFACE_CHANGED")
        capture=runtime/'candidate-capture';capture.mkdir(mode=0o700)
        for path in sorted(candidate.iterdir()):
            target=capture/path.name;new(target,read(path));need(ref(target)['sha256']==ref(path)['sha256'],'PRIVACY_CURRENT_CANDIDATE_CAPTURE')
            surfaces.append({'source':ref(target),'class':'export'})
        need(type(report.get('files_sha256')) is dict and 1<=len(report['files_sha256'])<=4096,"PRIVACY_EXPORT_ALLOWLIST")
        for relative,pin in sorted(report['files_sha256'].items()):
            path=canonical(export_path/relative,export_path);need(sha(read(path,64*1024**2,False))==pin,"PRIVACY_EXPORT_SURFACE_CHANGED")
            surfaces.append({"source":{"path":str(path),"sha256":pin},"class":"export"})
        surfaces.append({"source":{"path":str(export_path/'report.json'),"sha256":report_hash},"class":"export"})
        need(len(surfaces)<=4096 and len({r['source']['path'] for r in surfaces})==len(surfaces),"PRIVACY_FINITE_UNIQUE_SURFACES")
        need(len(surfaces)<=4096 and sum(Path(r['source']['path']).stat().st_size for r in surfaces)<=512*1024**2,'PRIVACY_SURFACE_BYTE_BOUND')
        job={"schema":"cec-native-privacy-memo-job-v1","action":"stopped_scan","run_directory":str(run.path),"manifest_sha256":run.manifest_hash,
            "sender_config":declaration_value['sender_config'],"recipient_config":declaration_value['recipient_config'],"request":ref(private/'payment-request.json'),
            "private_directory":str(private),"output":str(private/'stopped_scan-result.json'),"closed_marker":ref(marker),
            "surfaces":[{"source":r['source'],"class":r['class']} for r in surfaces]}
        M.helper_job_shape(job)
        path=private/'stopped_scan-job.json';new(path,encoded(job))
        role={**authority['roles'][ROLE],'path':str(run.path/'bin'/ROLE)}
        outer=private/'stopped_scan-exec.json';new(outer,encoded({"schema":"cec-a4-privacy-helper-exec-v1","action":"stopped_scan","role":role,"job":ref(path),"source_sha256":authority['source_sha256'][CONTROLLER]}))
        receipt={"schema":"cec-a4-privacy-memo-supplement-command-v1","status":"PREPARED_SCAN_NOT_RUN","run_id":run.manifest['run_id'],
            "argv":["/usr/bin/python3","-I","-B",str(ROOT/CONTROLLER),"--helper-exec",str(outer)],"timeout_seconds":90,
            "job":ref(path),"closed_marker":ref(marker),"closeout_sha256":hashes['closeout'],"supervisor_sha256":hashes['supervisor_result'],
            "native_sha256":ref(directory/'privacy-native.json')['sha256'],"export_report_sha256":report_hash,
            "candidate_manifest_sha256":inputs.read(candidate/'files-sha256.json')[1],"daemon_streams":16,"surfaces":len(surfaces),
            "surface_bytes":sum(Path(r['source']['path']).stat().st_size for r in surfaces),"stock_wallet_scan":"SEPARATE_REQUIRED","native_gate_promotion":False}
        new(runtime/'supplement-command.json',encoded(receipt));inputs.check();return {k:receipt[k] for k in ('schema','status','run_id','surfaces')}


def supplemental_result(result, command, receipt, job, native):
    keys={'schema','status','run_id','tx_id_hex','scanned_files','scanned_bytes','surface_counts','nonzero_memo_positive','ovk_positive','unpublished_witness_positive','private_values_exported','amount_context','native_gate_promotion'}
    need(type(result) is dict and set(result)==keys
        and result['schema']=='cec-native-privacy-memo-surfaces-result-v1' and result['status']=='PASS'
        and result['run_id']==receipt['run_id'] and result['tx_id_hex']==native['tx_id_hex']
        and result['nonzero_memo_positive'] is True and result['unpublished_witness_positive'] is True
        and result['ovk_positive']==4 and result['private_values_exported'] is False
        and result['amount_context']=='SEPARATE_REQUIRED' and result['native_gate_promotion'] is False,
        'PRIVACY_SUPPLEMENTAL_RESULT')
    counts={name:sum(row['class']==name for row in job['surfaces']) for name in load(CONTROLLER,'cec_privacy_result_classes').CLASSES}
    need(result['surface_counts']==counts and all(counts[name]==4 for name in ('node_stdout','node_stderr','engine_stdout','engine_stderr'))
        and all(counts[name]>0 for name in ('api','metrics','wallet_output','export'))
        and type(result['scanned_files']) is int and result['scanned_files']==receipt['surfaces']
        and type(result['scanned_bytes']) is int and result['scanned_bytes']==receipt['surface_bytes'], 'PRIVACY_SUPPLEMENTAL_EXACT_CENSUS')
    need(command.get('command')==receipt['argv'] and command.get('cwd')==str(ROOT)
        and command.get('result')=='PASS' and command.get('exit_code')==0
        and command.get('timeout_seconds')==90 and command.get('timed_out_or_interrupted') is False
        and command.get('output_limit_exceeded') is False and command.get('output_limit_bytes')==64*1024**2,
        'PRIVACY_ACTUAL_BOUNDED_SUPPLEMENT_COMMAND')
    return True

def finalize(run_path,export_path,authority_path,wallet_scan_path):
    """Join actual separate scans without changing historical reports or authority."""
    B=load('scripts/cec-bench-concurrent.py','cec_privacy_final_bench');authority=qualified(authority_path,B)
    X=load('scripts/cec-concurrent-export.py','cec_privacy_final_export');M=load(CONTROLLER,'cec_privacy_final_controller')
    lab,run=X.S.load_reviewed_run(X.S.load_lifecycle(),canonical(run_path,ROOT/'.local/runs'))
    directory=run.path/'evidence'/('concurrent-'+CASE);runtime=directory/'runtime';private=directory/'private'
    with run.lock(False):
        need(not any(run.check_process(row) for row in run.processes()),'PRIVACY_FINAL_STOPPED_ONLY')
        inputs,supervisor,hashes=X.collection_inputs(run,directory,'privacy-memo')
        native,native_hash=inputs.read(directory/'privacy-native.json');projection(native,supervisor['verified_replay'])
        receipt,_=inputs.read(runtime/'supplement-command.json');job,job_hash=inputs.read(private/'stopped_scan-job.json')
        need(receipt['job']=={'path':str(private/'stopped_scan-job.json'),'sha256':job_hash}
            and receipt['closeout_sha256']==hashes['closeout'] and receipt['supervisor_sha256']==hashes['supervisor_result']
            and receipt['native_sha256']==native_hash and receipt['closed_marker']==job['closed_marker'],'PRIVACY_FINAL_STOCK_BINDINGS')
        marker,marker_hash=inputs.read(job['closed_marker']['path']);need(marker_hash==job['closed_marker']['sha256'],'PRIVACY_FINAL_CLOSED_MARKER_PIN')
        need(marker['schema']=='cec-native-privacy-closed-v1' and marker['status']=='STOPPED'
            and marker['run_id']==run.manifest['run_id'] and marker['manifest_sha256']==run.manifest_hash
            and all(pid_absent(row['pid']) for row in marker['processes']),'PRIVACY_FINAL_PHYSICAL_CLOSURE')
        for row in job['surfaces']:
            raw=M.read(row['source']['path'],64*1024**2,empty=row['class'].endswith('stderr'))
            need(sha(raw)==row['source']['sha256'],'PRIVACY_FINAL_SCANNED_SURFACE_CHANGED')
            if row['class'] in ('api','metrics'):M.amount_context(parsed(raw),metrics=row['class']=='metrics')
        result,_=inputs.read(private/'stopped_scan-result.json')
        command,command_hash=inputs.read(runtime/'privacy-supplement-scan.json')
        supplemental_result(result,command,receipt,job,native)
        log_path=runtime/'privacy-supplement-scan.log';log=read(log_path,64*1024**2)
        need(command['log']==str(log_path) and b'NATIVE_PRIVACY_MEMO_SURFACES_PASS' in log,'PRIVACY_SUPPLEMENT_LOG')
        export_path=canonical(export_path,SUPPORT/'evidence/lab'/run.manifest['run_id'])
        export_report,export_hash=inputs.read(export_path/'report.json',private=False)
        wallet_scan_path=canonical(wallet_scan_path,SUPPORT/'evidence/p5-wallet-privacy')
        wallet,wallet_hash=inputs.read(wallet_scan_path,private=False)
        need(export_hash==receipt['export_report_sha256'] and export_report['status']==export_report['private_key_scan']=='PASS'
            and wallet.get('schema')=='cec-native-validation-wallet-privacy-export-v1' and wallet.get('status')=='PASS'
            and wallet.get('run_id')==run.manifest['run_id'] and wallet.get('run_manifest_sha256')==run.manifest_hash
            and wallet.get('combined_export_report_sha256')==export_hash
            and wallet.get('candidate_manifest_sha256')==receipt['candidate_manifest_sha256']
            and wallet.get('source_commit')==authority['source_commit']
            and wallet.get('wallet_derived_scan',{}).get('status')=='PASS'
            and wallet['wallet_derived_scan'].get('required_group_sizes')==[4]
            and len(wallet['wallet_derived_scan'].get('groups',[]))==1
            and wallet['wallet_derived_scan']['groups'][0].get('status')=='PASS'
            and wallet.get('wallet_histories_unchanged') is True and wallet.get('private_values_exported') is False,
            'PRIVACY_STOCK_WALLET_SCAN_SEPARATE_REQUIRED')
        final={'schema':'cec-a4-privacy-memo-component-result-v1','status':'PASS_COMPONENT_ONLY','run_id':run.manifest['run_id'],
            'tx_id_hex':native['tx_id_hex'],'source_commit':authority['source_commit'],'stock_wallet_scan':{'path':str(wallet_scan_path),'sha256':wallet_hash},
            'supplemental_surface_result':ref(private/'stopped_scan-result.json'),'supplemental_command_sha256':command_hash,
            'export_report_sha256':export_hash,'closeout_sha256':hashes['closeout'],'daemon_streams':16,'live_available_metrics':12,
            'amount_context':'PASS_FINITE_FIELDS','private_values_exported':False,'native_gate_promotion':False}
        inputs.check();new(directory/'privacy-component-result.json',encoded(final));return {k:final[k] for k in ('schema','status','run_id','native_gate_promotion')}


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="action",required=True)
    p=sub.add_parser("public");p.add_argument("--output",type=Path,required=True)
    p=sub.add_parser("bind")
    for arg in ("authority","run","base-plan","output"):p.add_argument("--"+arg,type=Path,required=True)
    p.add_argument("--manifest-sha256",required=True)
    p=sub.add_parser("collect")
    for arg in ("authority","run","output"):p.add_argument("--"+arg,type=Path,required=True)
    p.add_argument("--name",required=True)
    p=sub.add_parser("supplemental")
    for arg in ("authority","run","export"):p.add_argument("--"+arg,type=Path,required=True)
    p=sub.add_parser("finalize")
    for arg in ("authority","run","export","wallet-scan"):p.add_argument("--"+arg,type=Path,required=True)
    args=parser.parse_args();os.umask(0o077)
    if args.action=="public":result=public(args.output)
    elif args.action=="bind":result=bind(args.authority,args.run,args.manifest_sha256,args.base_plan,args.output)
    elif args.action=="collect":result=collect(args.run,args.name,args.authority,args.output)
    elif args.action=="supplemental":result=supplemental(args.run,args.export,args.authority)
    else:result=finalize(args.run,args.export,args.authority,args.wallet_scan)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("CEC_A4_PRIVACY_INPUTS_REFUSED_PRIVATE_DETAILS_SUPPRESSED")
