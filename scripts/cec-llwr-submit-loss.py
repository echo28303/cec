#!/usr/bin/env python3
"""Inactive T06 retained-network native submit-reply-loss qualification.

No initializer, wallet decision, payment constructor, recovery or Resolve here.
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
DRIVER = ROOT / "crates/cec-wallet/examples/llwr_submit_loss.rs"
WHOLE, CLEANUP, MAX_REQUEST, MAX_RESPONSE = 10800, 150, 65536, 64 * 1024**2
FINAL_REPLAY, FINAL_ORACLES, PUBLICATION = 1800, 600, 30
WORKLOAD = WHOLE - FINAL_REPLAY - FINAL_ORACLES - CLEANUP - PUBLICATION
SCHEMA = "cec-llwr-submit-loss-scenario-v1"

# Import reviewed private resource/path/lifecycle helpers, never their M6 run.
with M6.open("rb") as stream:
    if hashlib.file_digest(stream,"sha256").hexdigest() != M6_SHA:
        raise SystemExit("T06_MAINTAINED_HELPER_CHANGED")
spec=importlib.util.spec_from_file_location("llwr_submit_loss_common",M6)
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

def bindings():
    return {**R.sources(),str(DRIVER.relative_to(ROOT)):C.digest(DRIVER),str(M6.relative_to(ROOT)):M6_SHA}

def declaration(args):
    need(re.fullmatch(r"B1-N4-[0-9]{2}-T06-cont[0-9]{2}",args.attempt_id or ""),"EXACT_T06_CONTINUATION_ID")
    need(re.fullmatch(r"B1-N4-[0-9]{2}",args.network_attempt_id or ""),"RETAINED_NETWORK_ATTEMPT_ID")
    need(args.attempt_id.startswith(args.network_attempt_id+"-"),"SAME_ORIGINAL_NETWORK_ID")
    for value in (args.runtime_build,args.candidate_build,args.fault_build):need(C.HEX.fullmatch(value or ""),"EXACT_BUILD_ID_REQUIRED")
    run=R.path_under_local(args.run_dir);ipc=R.path_under_local(args.ipc_dir)
    need(len(str(ipc).encode())<=50 and not ipc.exists(),"NEW_SHORT_PRIVATE_IPC_REQUIRED")
    network=R.document(R.NETWORK)
    need(network["validator_count"]==4 and network["recovery_contract"]=="cec-recovery-convergence-v2"
         and [(row["name"],row["allocations_atomic"]) for row in network["wallets"][:2]]==[("race",["101"]),("race-recipient",[])],"ORIGINAL_UNTOUCHED_PAIR_REQUIRED")
    host,port=args.proxy_address.rsplit(":",1)
    need(host=="127.0.0.1" and port.isdecimal() and 0<int(port)<65536,"FINITE_LOOPBACK_PROXY")
    return dict(schema=SCHEMA,goal="CEC-LLWR-v1.0",phase="G5",cell="T06",arm="B1",status="NOT_RUN",
        attempt_id=args.attempt_id,network_attempt_id=args.network_attempt_id,run_directory=str(run),
        output_directory=str(run/"evidence"/args.attempt_id),ipc_directory=str(ipc),proxy_address=args.proxy_address,
        runtime_build=args.runtime_build,candidate_build=args.candidate_build,fault_build=args.fault_build,
        source_sha256=bindings(),controller_sha256=C.digest(__file__),driver_source_sha256=C.digest(DRIVER),
        network_plan_sha256=C.digest(R.NETWORK),network_plan=network,
        scope=dict(sender_alias="race",recipient_alias="race-recipient",allocation_atomic="101",
                   first_amount_atomic="100",successor_amount_atomic="99",first_effects=1,successor_effects=1,
                   first_fees_atomic="1",total_new_fees_atomic="2",recovery_children=0,original_state_retained=True),
        boundaries=dict(actual_node_submit_reply_required=True,node_response_bytes_forwarded_before_kill=0,
            authenticated_rust_pid_start_executable_group=True,unchanged_request_body=True,
            private_command_inspection_schema="cec-wallet-command-inspection-v1"),
        deadlines=dict(whole_seconds=WHOLE,cleanup_seconds=CLEANUP,epoch_seconds=1800,
            workload_seconds=WORKLOAD,final_oracles_seconds=FINAL_ORACLES,publication_seconds=PUBLICATION,
                       independent_replay_seconds=1800,proxy_transaction_seconds=5),
        resources=dict(proof_threads=2,go_workers=1,proxy_workers=4,proxy_queue=4),
        signed_census="Four independent signed full Ledger replays before and after, exact retained prefix and two unique new ordinary effects/fees.",
        uncertain_outcome="Preserve original command/local request/bytes; never replace idempotency key.",
        initializer="FORBIDDEN: retained same original B1-N4 state only; root prospectively charges one continuation.")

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
    need(value.get("schema")==SCHEMA and value["source_sha256"]==bindings()
         and value["controller_sha256"]==C.digest(__file__) and value["driver_source_sha256"]==C.digest(DRIVER)
         and value["network_plan"]==document(R.NETWORK) and value["network_plan_sha256"]==C.digest(R.NETWORK),"FROZEN_T06_SOURCES_CHANGED")
    need(value["scope"]==dict(sender_alias="race",recipient_alias="race-recipient",allocation_atomic="101",
        first_amount_atomic="100",successor_amount_atomic="99",first_effects=1,successor_effects=1,
        first_fees_atomic="1",total_new_fees_atomic="2",recovery_children=0,original_state_retained=True)
        and value["boundaries"]==dict(actual_node_submit_reply_required=True,node_response_bytes_forwarded_before_kill=0,
            authenticated_rust_pid_start_executable_group=True,unchanged_request_body=True,
            private_command_inspection_schema="cec-wallet-command-inspection-v1"),"EXACT_T06_POPULATION_AND_BOUNDARY")
    need(value["deadlines"]==dict(whole_seconds=WHOLE,cleanup_seconds=CLEANUP,epoch_seconds=1800,independent_replay_seconds=1800,proxy_transaction_seconds=5,
        workload_seconds=WORKLOAD,final_oracles_seconds=FINAL_ORACLES,publication_seconds=PUBLICATION)
         and value["resources"]==dict(proof_threads=2,go_workers=1,proxy_workers=4,proxy_queue=4),"T06_RESOURCE_SCOPE_CHANGED")
    ledger_check(value,document(args.attempt_ledger),C.digest(args.plan),C.digest(args.driver_plan) if driver else None,inner)
    artifacts=R.load(ROOT/"scripts/cec_artifacts.py","llwr_submit_loss_artifacts");store=artifacts.Store(C.STORE)
    runtime,fault,candidate=[store.select(value[key])[1] for key in ("runtime_build","fault_build","candidate_build")]
    need("llwr_submit_loss" in candidate["roles"],"ACTUAL_SUBMIT_LOSS_ROLE_REQUIRED")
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
    controller=R.load(ROOT/"scripts/cec-recovery-convergence.py","llwr_submit_loss_oracle")
    controller.checked_sources(fault["provenance"])
    lab=C.module(ROOT/"scripts/cec-lab","llwr_submit_loss_lab");run=lab.Run(Path(value["run_directory"]))
    need(run.processes() and not any(run.check_process(row) for row in run.processes())
         and all(row.get("controller_reaped") for row in run.processes()),"RETAINED_NATIVE_PROCESSES_REAPED")
    need(not (run.path/(value["attempt_id"]+"-ONCE.json")).exists(),"NEVER_STARTED_T06_PHASE")
    for name in ("input-plan.json","normalized-plan.json"):need(document(run.path/name)==value["network_plan"],"ORIGINAL_N4_PLAN_CHANGED")
    for name,pin in runtime["roles"].items():need(run.manifest["binaries"].get(name,{}).get("sha256")==pin["sha256"],"ORIGINAL_NATIVE_ROLE_CHANGED")
    C.host_preflight()
    if driver:
        plan=document(args.driver_plan)
        need(plan["prospective_plan_sha256"]==C.digest(args.plan) and plan["run_manifest_sha256"]==run.manifest_hash
             and plan["proxy_address"]==value["proxy_address"],"EXACT_PRIVATE_DRIVER_PLAN")
        need(plan.get("schema")=="cec-llwr-submit-loss-driver-v1" and plan.get("run_id")==run.manifest["run_id"]
             and plan.get("run_directory")==str(run.path) and plan.get("output_directory")==value["output_directory"]
             and plan.get("ipc_directory")==value["ipc_directory"] and plan.get("phase_deadline_seconds")==1800
             and plan.get("original_amount")==100 and plan.get("successor_amount")==99
             and plan.get("command_inspection_schema")=="cec-wallet-command-inspection-v1"
             and plan.get("original_api_address")==run.manifest["validators"][0]["api_address"],"STRICT_PRIVATE_DRIVER_SHAPE")
        ids=[plan[key] for key in ("original_command_id","recipient_receive_id","sender_receive_id","successor_command_id")]
        need(all(re.fullmatch(r"[0-9a-f]{32}",key or "") for key in ids) and len(set(ids))==4,"STABLE_DISTINCT_LOCAL_IDS")
        for role,alias,endpoint in (("sender","race",value["proxy_address"]),("recipient","race-recipient",plan["original_api_address"])):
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
    for role,alias,address in (("sender","race",value["proxy_address"]),("recipient","race-recipient",api)):
        original=run.path/f"wallet-configs/{alias}.json";config=document(original);config["api_address"]=address
        path=output/f"{role}.json";atomic_new(path,config)
        configs.update({role+"_config":str(path),role+"_sha256":C.digest(path),"original_"+role+"_config":str(original)})
    driver=dict(schema="cec-llwr-submit-loss-driver-v1",run_directory=str(run.path),run_id=run.manifest["run_id"],run_manifest_sha256=run.manifest_hash,
        prospective_plan_sha256=C.digest(args.plan),output_directory=str(output),ipc_directory=str(ipc),**configs,
        proxy_address=value["proxy_address"],original_api_address=api,
        **{key:os.urandom(16).hex() for key in ("original_command_id","recipient_receive_id","sender_receive_id","successor_command_id")},
        original_amount=100,successor_amount=99,phase_deadline_seconds=1800,command_inspection_schema="cec-wallet-command-inspection-v1")
    atomic_new(output/"driver-plan.json",driver)
    return dict(status="NOT_RUN",driver_plan_sha256=C.digest(output/"driver-plan.json"),
        derived_config_sha256={role:driver[role+"_sha256"] for role in ("sender","recipient")},native_started=False)

def safe_proxy_failure(error,stage,operation_class):
    # DATA diagnostics only: no raw exception, HTTP body, ID, address or path.
    if isinstance(error,C.Refused):
        code=str(error)
        fixed=code if code in ('ACTUAL_NODE_ADMISSION_REPLY_REQUIRED', 'DUPLICATE_HTTP_HEADER', 'EXACT_ORIGINAL_RUNTIME_PAYMENT_REQUIRED', 'EXACT_RUNTIME_HTTP_ROUTE', 'EXACT_SUBMIT_SCOPE', 'FAULT_BOUNDARY_REPLY_ALREADY_LATE', 'FINITE_HTTP_BODY_LENGTH', 'FINITE_HTTP_HEADERS', 'FINITE_RUNTIME_REQUEST', 'FINITE_SUBMIT_EVENT_BOUND', 'FINITE_UPSTREAM_REPLY', 'PROXY_BODY_DEADLINE', 'PROXY_HEADER_DEADLINE', 'PROXY_WORKER_SHUTDOWN_DEADLINE', 'RETRY_CHANGED_DURABLE_NATIVE_BYTES', 'RUNTIME_REQUESTER_ALREADY_CLOSED', 'T06_CONTROLLER_WALLET_AUTHORITY_FORBIDDEN', 'TRUNCATED_RUNTIME_REQUEST', 'UPSTREAM_REPLY_DEADLINE', 'UPSTREAM_REPLY_POST_CUTOFF_UNKNOWN') else "PROXY_REFUSED_UNCLASSIFIED"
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
                deadline=time.monotonic()+5;body=self.request(conn,deadline);request=decode(body)
                operation=request.get("operation")
                need(type(operation) is str and (operation.startswith("get_") or operation in ("stream_checkpoints","submit_payment")),"T06_CONTROLLER_WALLET_AUTHORITY_FORBIDDEN")
                operation_class=("READ_QUERY" if operation.startswith("get_") or operation=="stream_checkpoints" else
                    "ORDINARY_SUBMIT" if operation=="submit_payment" else
                    "RECOVERY_SUBMIT" if operation=="submit_recovery" else "ZERO_FEE_CONTROL")
                submission=operation=="submit_payment"
                if submission:
                    need(set(request)=={"operation","payment_b64"},"EXACT_SUBMIT_SCOPE")
                    raw=base64.b64decode(request["payment_b64"],validate=True);tx=R.payment_id(raw)
                    with self.lock:
                        need(self.expected is not None and tx==self.expected,"EXACT_ORIGINAL_RUNTIME_PAYMENT_REQUIRED")
                        if self.first_body is None:self.first_body=body
                        need(self.first_body==body,"RETRY_CHANGED_DURABLE_NATIVE_BYTES")
                        need(len(self.events)<128,"FINITE_SUBMIT_EVENT_BOUND")
                        number=len(self.events);self.events.append(dict(ordinal=number,request_sha256=hashlib.sha256(body).hexdigest(),tx_id_hex=tx,response_forwarded=False))
                    atomic_new(self.output/f"submit-{number}.request.bin",body)
                stage="upstream_reply"
                status,reply=self.upstream(body,deadline)
                if submission:
                    atomic_new(self.output/f"submit-{number}.reply.bin",reply)
                    native=decode(reply)
                    with self.lock:self.events[number].update(http_status=status,reply_sha256=hashlib.sha256(reply).hexdigest(),node_reply_observed=True)
                    if number==0:
                        stage="financial_fault_boundary"
                        need(status==200 and native.get("ok") is True and native.get("code") is None
                             and native.get("data",{}).get("tx_id_hex")==tx
                             and native.get("data",{}).get("status") in ("PENDING_UNKNOWN","CHECKPOINTED"),"ACTUAL_NODE_ADMISSION_REPLY_REQUIRED")
                        need(time.monotonic()<deadline,"FAULT_BOUNDARY_REPLY_ALREADY_LATE")
                        conn.setblocking(False)
                        try:need(conn.recv(1,socket.MSG_PEEK)!=b"","RUNTIME_REQUESTER_ALREADY_CLOSED")
                        except BlockingIOError:pass
                        self.crashing.set()
                        killed=self.kill(deadline)
                        atomic_new(self.output/"boundary.json",dict(schema="cec-llwr-submit-loss-boundary-v1",**killed,
                            request_sha256=hashlib.sha256(body).hexdigest(),reply_sha256=hashlib.sha256(reply).hexdigest(),
                            tx_id_hex=tx,actual_node_reply_collected=True,response_bytes_forwarded=0,
                            monetary_outcome="UNKNOWN_UNTIL_INDEPENDENT_SIGNED_REPLAY"))
                        self.faulted.set();continue
                stage="response_forward"
                wire=(f"HTTP/1.1 {status} Upstream\r\nContent-Type: application/json\r\nContent-Length: {len(reply)}\r\nConnection: close\r\n\r\n").encode()+reply
                need(time.monotonic()<deadline,"UPSTREAM_REPLY_POST_CUTOFF_UNKNOWN")
                conn.settimeout(deadline-time.monotonic());conn.sendall(wire)
                if submission:
                    with self.lock:self.events[number]["response_forwarded"]=True
            except BaseException as error:
                expected_loss=(connection_epoch==0 and self.crashing.is_set()
                    and (isinstance(error,(BrokenPipeError,ConnectionResetError,ConnectionAbortedError))
                         or isinstance(error,C.Refused) and str(error) in ("TRUNCATED_RUNTIME_REQUEST","FINITE_HTTP_HEADERS")))
                with self.lock:
                    if expected_loss:self.expected_crash_transport_losses+=1
                    else:
                        if self.failure_detail is None:self.failure_detail=safe_proxy_failure(error,stage,operation_class)
                        self.failure=str(error) if isinstance(error,C.Refused) else "BOUNDED_PROXY_TRANSPORT_FAILURE"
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
    parent=Path(ipc);need(len(ready["sockets"])==4,"EXACT_OWNED_SOCKET_INVENTORY")
    for record in ready["sockets"]:
        path=Path(record["path"]);need(path in {parent/f"{role}/{leaf}" for role in ("s","r") for leaf in ("sock","sock.control")},"SOCKET_CLEANUP_SCOPE")
        metadata=path.lstat()
        need(stat.S_ISSOCK(metadata.st_mode) and metadata.st_dev==record["device"] and metadata.st_ino==record["inode"]
             and metadata.st_uid==record["owner_uid"]==os.getuid() and stat.S_IMODE(metadata.st_mode)==0o600
             and path.parent.resolve(strict=True)==path.parent,"ONLY_ORIGINAL_DEAD_SOCKET_INODE")
        path.unlink();fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try:os.fsync(fd)
        finally:os.close(fd)

def ordinary_ids(run,verified,start=1):
    found=[]
    for height in range(start,verified["height"]+1):
        block=document(run.path/verified["evidence"]/"v000"/f"block-{height}.json",48*1024**2);block=block.get("result",block)
        need(int(block["block"]["header"]["height"])==height,"SIGNED_HEIGHT_SEQUENCE")
        for value in block["block"]["data"].get("txs") or []:
            raw=base64.b64decode(value,validate=True);need(len(raw)>=4 and int.from_bytes(raw[:4],"little")==len(raw)-4,"SIGNED_ENTRY_ENVELOPE")
            body=raw[4:]
            need(not body.startswith(b"CEC-RCV2-ENTRY-v1\0"),"NO_T06_RECOVERY_CONTROLS")
            size=int.from_bytes(body[:4],"little");need(115<=size<=10000 and 4+size<=len(body) and body[118]==1,"ORDINARY_SIGNED_PAYMENT")
            found.append(R.payment_id(body[4:4+size]))
    return found

def census(run,before,after,wallet,context_before,context_after,boundary):
    need(before.get("status")==after.get("status")=="PASS" and before.get("validators")==after.get("validators")==4,"FOUR_INDEPENDENT_NATIVE_REPLAYS_REQUIRED")
    need(after["height"]>=before["height"],"NO_REPLAY_REWIND")
    for height in range(1,before["height"]+1):
        old=document(run.path/before["evidence"]/"v000"/f"block-{height}.json",48*1024**2)
        new=document(run.path/after["evidence"]/"v000"/f"block-{height}.json",48*1024**2)
        need(old.get("result",old)["block"]==new.get("result",new)["block"],"RETAINED_SIGNED_PREFIX_CHANGED")
    original,successor=wallet["original_tx_id_hex"],wallet["successor_tx_id_hex"]
    need(C.HEX.fullmatch(original or "") and C.HEX.fullmatch(successor or "") and original!=successor
         and original==boundary["tx_id_hex"],"EXACT_ACTUAL_DISTINCT_T06_PAYMENTS")
    ids=ordinary_ids(run,after,before["height"]+1)
    need(ids==[original,successor] and context_after["committed_payments"]-context_before["committed_payments"]==2
         and int(context_after["committed_fees_atomic"])-int(context_before["committed_fees_atomic"])==2,"AT_MOST_ONCE_ACTUAL_MONETARY_EFFECT_AND_FEES")
    old,new=before["verified"],after["verified"]
    need(int(old["issued_atomic"])==int(new["issued_atomic"])==754
         and int(new["burned_atomic"])-int(old["burned_atomic"])==2
         and new["tree_size"]-old["tree_size"]==4 and new["spent_count"]-old["spent_count"]==4,"ACTUAL_FEE_SUPPLY_CONSERVATION")
    return dict(status="PASS",first_unique_effects=1,first_fees_atomic="1",successor_unique_effects=1,
        new_effects=2,new_fees_atomic="2",preexisting_effects=context_before["committed_payments"],
        all_actual_effects=context_after["committed_payments"],all_actual_fees_atomic=str(context_after["committed_fees_atomic"]),
        retained_signed_prefix=True,four_independent_replays=True,recovery_children=0,
        native_entry_population_sha256=hashlib.sha256(C.encoded(ids)).hexdigest())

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
    atomic_new(run.path/(value["attempt_id"]+"-ONCE.json"),dict(schema="cec-llwr-submit-loss-once-v1",
        attempt_id=value["attempt_id"],plan_sha256=C.digest(args.plan),driver_plan_sha256=C.digest(args.driver_plan)))
    role=candidate["roles"]["llwr_submit_loss"];image=output/"llwr_submit_loss";store.materialize(role["sha256"],image,role["bytes"])
    fixture_role=fault["roles"]["recovery_convergence_fixture"];fixture_image=output/"context-replay-oracle"
    store.materialize(fixture_role["sha256"],fixture_image,fixture_role["bytes"])
    proxy_role=fault["roles"]["recovery_convergence_proxy"];proxy_image=output/"native_sync_proxy.py"
    store.materialize(proxy_role["sha256"],proxy_image,proxy_role["bytes"])
    need(proxy_role["sha256"]==fault["provenance"]["source_files_sha256"]["crates/cec-lab/tests/native_sync_proxy.py"],"IMMUTABLE_NATIVE_PROXY_SOURCE")
    context_output=C.directory(run.path/'evidence/recovery-convergence'/value['attempt_id'])
    logs=C.directory(output/"logs");services=[];submit_proxy=None;native_proxy=None;process=None
    result=dict(schema="cec-llwr-submit-loss-result-v1",status="RUNNING",arm="B1",cell="T06",attempt_id=value["attempt_id"],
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
    try:
        module=C.module(proxy_image,"llwr_submit_loss_native_proxy")
        native_proxy=module.ProxyNetwork(run.manifest["native_peer_proxies"])
        run.attach_native_peer_proxies({key:value.fileno() for key,value in native_proxy.listeners.items()})
        need(run.start()["ready"],"RETAINED_FOUR_ORIGINAL_NATIVE_VALIDATORS_READY")
        before=verify("before-four-signed-replays");result["before_signed_replay"]=before
        context_before=context(before,"before-native-context")
        submit_proxy=SubmitProxy(value["proxy_address"],run.manifest["validators"][0]["api_address"],output,kill_runtime)
        first=start(0);wait_file("ready-0.json",first)
        held=wait_file("held.json",first);ready=wait_file("submit-ready.json",first)
        need(held["original_command_id"]==driver["original_command_id"] and C.HEX.fullmatch(held["original_tx_id_hex"] or ""),"ORIGINAL_RETAINED_COMMAND_BINDING")
        with submit_proxy.lock:submit_proxy.expected=held["original_tx_id_hex"]
        process=actual_pid(first,image)
        atomic_new(output/"arm.json",dict(schema="cec-llwr-submit-loss-barrier-v1",prospective_plan_sha256=C.digest(args.plan)))
        boundary=wait_file("boundary.json",first,permit_dead=True)
        first.wait(timeout=10);need(first.returncode!=0,"ACTUAL_PROCESS_DEATH_REQUIRED")
        C.stop_group(first,10)
        need(not Path(f"/proc/{process['pid']}").exists(),"KILLED_RUNTIME_NOT_REAPED")
        remove_dead_sockets(ready,value["ipc_directory"])
        with submit_proxy.lock:submit_proxy.transport_epoch=1
        second=start(1);wait_file("ready-1.json",second)
        retention=wait_file("retention-verified.json",second)
        wallet=wait_file("wallet-complete.json",second);second.wait(timeout=150)
        need(second.returncode==0 and (output/"final-offline-inspection.json").is_file(),"ACTUAL_FINAL_RUNTIME_INSPECTION_REQUIRED")
        cutoff=final_cutoff
        after=verify("after-four-signed-replays");result["after_signed_replay"]=after
        context_after=context(after,"after-native-context")
        need(submit_proxy.failure is None and submit_proxy.faulted.is_set(),"EXACT_NATIVE_SUBMIT_FAULT_NOT_QUALIFIED")
        with submit_proxy.lock:attempts=list(submit_proxy.events)
        need(attempts and all(item["tx_id_hex"]==held["original_tx_id_hex"] and item["request_sha256"]==attempts[0]["request_sha256"] for item in attempts),"ORIGINAL_BYTES_ONLY_NETWORK_RETRIES")
        result.update(status="NATIVE_T06_OBSERVED",before_signed_replay=before,after_signed_replay=after,
            monetary_census=census(run,before,after,wallet,context_before,context_after,boundary),
            boundary=boundary,retention=retention,actual_native_submit_attempts=len(attempts),
            same_byte_retry_observed=len(attempts)>1,all_submit_attempts_exact_original_bytes=True,
            expected_crash_transport_losses=submit_proxy.expected_crash_transport_losses,
            no_new_initializer=True,no_controller_wallet_decisions=True)
        def evidence_pin(path):return dict(path=str(path),sha256=C.digest(path))
        result["finalization_handoff"]=dict(wallet=evidence_pin(output/"wallet-complete.json"),
            context_before=evidence_pin(context_output/"before-native-context.json"),
            context_after=evidence_pin(context_output/"after-native-context.json"),
            boundary=evidence_pin(output/"boundary.json"))
        atomic_new(output/"private-submit-attempts.json",attempts)
    except BaseException as error:
        result.update(status="FAIL",failure_code=str(error) if isinstance(error,C.Refused) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}",str(error)) else "T06_INFRASTRUCTURE_OR_EVIDENCE_FAILURE",
                      monetary_outcome="UNKNOWN_UNLESS_ACTUAL_SIGNED_CENSUS_PRESENT")
        try:
            cutoff=final_cutoff
            for _,service,_ in services:C.stop_group(service,10)
            need(run.start()["ready"],"T06_FAILURE_FINAL_REJOIN_NOT_READY")
            result["after_signed_replay"]=verify("failure-final-four-signed-replays")
            result["monetary_census"]=None
            result["monetary_census_reason"]="WORKLOAD_FAILED_EXACT_WALLET_OUTCOME_UNAVAILABLE"
        except BaseException:
            result["finalization_failure_code"]="T06_FAILURE_FINAL_SIGNED_REPLAY_UNAVAILABLE"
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
            cleanup("native_stop",run.stop)
            if "native_stop" in failures:
                records=cleanup("native_records",run.processes)
                if records is not None:
                    for index,record in enumerate(records):cleanup(f"native_original_record_{index}",run.terminate,record)
                    cleanup("native_save",run.save_processes,records);cleanup("native_guarded_stop_retry",run.stop)
            cleanup("native_reap",C.reap_daemons,run)
        finally:
            if submit_proxy is not None:cleanup("submit_proxy_close",submit_proxy.close)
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
        def test_socket_replacement_inode_is_never_removed(self):
            with tempfile.TemporaryDirectory(prefix="cec-t06-test-") as name:
                root=Path(name);os.chmod(root,0o700);listeners=[];records=[]
                for role in ("s","r"):
                    parent=root/role;parent.mkdir(mode=0o700)
                    for leaf in ("sock","sock.control"):
                        path=parent/leaf;listener=socket.socket(socket.AF_UNIX);listener.bind(str(path));os.chmod(path,0o600);listeners.append(listener)
                        metadata=path.lstat();records.append(dict(path=str(path),device=metadata.st_dev,inode=metadata.st_ino,owner_uid=os.getuid(),mode=384))
                first=Path(records[0]["path"]);first.unlink();replacement=socket.socket(socket.AF_UNIX);replacement.bind(str(first));os.chmod(first,0o600)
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
