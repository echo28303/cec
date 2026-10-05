#!/usr/bin/env python3
"""Bounded v2 native preparation/controller. No automatic initializer retry.

Shared owner-only I/O, /v0 requests, namespace isolation, process supervision and
immutable artifacts reuse the maintained historical controller helpers. This
initial suite covers core convergence/hidden finality; broader cases are explicit
NOT_IMPLEMENTED, never silently promoted to native PASS.
"""
from __future__ import annotations
import argparse
import base64
import errno
import fcntl
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import time
import tomllib
import urllib.error

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", Path(__file__).resolve().parents[1])).resolve()
loader = importlib.machinery.SourceFileLoader("recovery_convergence_common", str(ROOT/"scripts/cec-contention-recovery.py"))
spec = importlib.util.spec_from_loader(loader.name, loader)
C = importlib.util.module_from_spec(spec); sys.modules[loader.name] = C; loader.exec_module(C)
need, Refused = C.need, C.Refused
SOURCES = ("scripts/cec-recovery-convergence.py", "scripts/cec-contention-recovery.py", "scripts/cec-lab", "scripts/cec-net-exec.py", "crates/cec-lab/src/lib.rs", "crates/cec-lab/Cargo.toml", "crates/cec-lab/tests/native_sync_proxy.py", "crates/cec-lab/examples/recovery_convergence_fixture.rs", "crates/cec-network/examples/recovery_convergence_delivery.rs", "crates/cec-lab/examples/recovery-convergence-n4-plan.json", "crates/cec-lab/examples/recovery-convergence-n9-plan.json")
ROLES = {"recovery_convergence_fixture", "recovery_convergence_delivery", "recovery_convergence_controller", "recovery_convergence_proxy"}
MISSING = {"C10": "NATIVE_CONTROLLER_SIGKILL_CASE_NOT_IMPLEMENTED_COMPONENT_EVIDENCE_SEPARATE", "C11_C13_C14": "NATIVE_CONTROLLER_NEGATIVE_RESOURCE_PRIVACY_MATRIX_NOT_IMPLEMENTED_COMPONENT_EVIDENCE_SEPARATE"}

DIAGNOSTIC_STAGES = frozenset(("CONTROLLER", "REJOIN_NODE", "REJOIN_ABCI", "REJOIN_ENGINE", "REJOIN_API", "SEAL_POLL", "HEAL_CLI_ACTIVE", "HEAL_CLI_TERMINAL", "RESOLVE_DRIVER", "RETAINED_CONTINUATION", "SURVIVOR_SIGNED_REPLAY", "C06_REDELIVERY", "REJOIN_SURVIVORS"))

def failure_diagnostic(error, stage="CONTROLLER"):
    """Allowlisted classes only; no exception text, traceback or private bytes."""
    classes = ((urllib.error.HTTPError,"HTTP_ERROR"),(urllib.error.URLError,"URL_ERROR"),
               (ConnectionRefusedError,"CONNECTION_REFUSED"),(TimeoutError,"TIMEOUT"),
               (json.JSONDecodeError,"JSON_DECODE"),(OSError,"OS_ERROR"),
               (TypeError,"TYPE_ERROR"),(KeyError,"KEY_ERROR"),(ValueError,"VALUE_ERROR"))
    return dict(stage=stage if stage in DIAGNOSTIC_STAGES else "CONTROLLER",
                error_class=next((name for cls,name in classes if isinstance(error,cls)),"UNEXPECTED_EXCEPTION"))

def startup_transport_error(error):
    # HTTP status, malformed envelopes, auth errors and unexpected URL causes
    # must fail immediately. Retry only bounded listener startup transports.
    if isinstance(error,urllib.error.HTTPError):return False
    cause=error.reason if isinstance(error,urllib.error.URLError) else error
    return isinstance(cause,TimeoutError) or isinstance(cause,OSError) and cause.errno in (errno.ECONNREFUSED,errno.ECONNRESET,errno.ETIMEDOUT)

# Only source-defined API codes can enter diagnostics; remote text is discarded.
API_CODES = frozenset(("MALFORMED", "WRONG_NETWORK", "WRONG_PROFILE", "WRONG_EPOCH", "INVALID_PROOF", "INVALID_AUTHORIZATION", "INVALID_FEE", "DUPLICATE_NULLIFIER", "UNKNOWN_ANCHOR", "ALREADY_CHECKPOINTED", "RESERVATION_CONFLICT", "CERTIFIED_CONFLICT", "BUSY", "CAPACITY_EXHAUSTED", "STORAGE_FAILURE", "SAFETY_HALT", "INVALID_CERTIFICATE", "NOT_FOUND", "UNAVAILABLE", "NOT_READY", "FAST_PATH_DISABLED", "LOCAL_AUTH_REQUIRED", "RECOVERY_GUARDED"))

def checked_resolver_envelope(envelope):
    C.result_value(envelope)
    if not envelope["ok"] and envelope["code"] not in ("NOT_FOUND", "UNAVAILABLE", "BUSY", "ALREADY_CHECKPOINTED"):
        code = envelope["code"] if envelope["code"] in API_CODES else "UNKNOWN_REMOTE_CODE"
        raise Refused("UNEXPECTED_RESOLVER_REFUSAL_" + code)

RETAINED_RUN = ROOT/".local/recovery-convergence-20261005/native/n4-04"
RETAINED_RUNTIME = "77ef61359dba42346ce9ffd5748e59c2463f409e8d14987f722c459a224e19ba"

def continuation_scope(run, suite, repair_of=None, hypothesis=None, ordinal=1):
    need(type(ordinal) is int and ordinal in (1,2), "GOAL_RETAINED_CONTINUATION_FINAL_LIMIT")
    need(run == RETAINED_RUN and run.resolve(strict=True) == run and suite == "n4" and repair_of is None and hypothesis is None, "EXACT_RETAINED_CONTINUATION_ONLY")
    C.private(run, True)

def continuation_preflight(run, runtime_id, selected, extra, ordinal=1):
    """Public metadata/pinned bytes only; never opens wallet or signing stores."""
    need(type(ordinal) is int and ordinal in (1,2), "GOAL_RETAINED_CONTINUATION_FINAL_LIMIT")
    need(runtime_id == RETAINED_RUNTIME, "CONTINUATION_RUNTIME_ID")
    root = run.path/"evidence/recovery-convergence"
    previous = C.document(root/"result.json")
    need(previous.get("status") == "FAIL" and previous.get("error") == "UNEXPECTED_RESOLVER_REFUSAL" and previous.get("suite") == "n4" and previous.get("state_retained") is True and previous.get("owned_cleanup") is True and previous.get("native_proxy_closed") is True, "CONTINUATION_DIAGNOSED_FAILURE")
    scenarios = previous.get("scenarios")
    need(type(scenarios) is dict and set(scenarios) == {"race"} and scenarios["race"].get("status") == "PASS" and scenarios["race"].get("signed_replays") == 4 and scenarios["race"].get("selected_outcome") == "ordinary" and scenarios["race"].get("respend_tx_id_hex") is None, "CONTINUATION_PRIOR_RACE")
    marker = C.document(root/"s028-driver-lost.json")
    need(marker == dict(original_seal_submitter=1,original_state_retained=True,remaining_original_participants=[0,2,3],quorum=3,process_cache_used=False), "CONTINUATION_DRIVER_LOSS_MARKER")
    build = C.document(run.path/"artifact-build.json")
    need(build.get("build_id") == runtime_id and build.get("roles") == selected["roles"], "CONTINUATION_RUNTIME_BUILD_BINDING")
    genesis = C.document(run.path/"genesis-public.json")
    need(genesis.get("issued_total_atomic") == "754" and C.digest(run.path/"genesis-public.json") == run.manifest["immutable_files_sha256"].get("genesis-public.json"), "CONTINUATION_ORIGINAL_FUNDING")
    old = C.document(root/"artifact-binding.json")
    need(old.get("manifest_sha256") == run.manifest_hash and set(old["auxiliary"]["roles"]) == ROLES, "CONTINUATION_ORIGINAL_AUXILIARY")
    preserved = {}
    def preserve(path):
        need(path.is_file() and not path.is_symlink() and path.resolve(strict=True) == path, "CONTINUATION_PIN_PATH")
        preserved[str(path.relative_to(run.path))] = C.digest(path)
    for role, row in selected["roles"].items():
        binding = run.manifest["binaries"][role]
        path = Path(binding["file"])
        need(not path.is_absolute() and ".." not in path.parts and path.parts[0] == "bin" and row["sha256"] == binding["sha256"] and C.digest(run.path/path) == row["sha256"] and (run.path/path).stat().st_size == row["bytes"], "CONTINUATION_RUNTIME_PIN")
        preserve(run.path/path)
    for role in ROLES-{"recovery_convergence_controller"}:
        row = old["auxiliary"]["roles"][role]
        need(row == extra["roles"][role], "CONTINUATION_NONCONTROLLER_AUX_CHANGED")
        path = run.path/"bin"/role
        need(C.digest(path) == row["sha256"] and path.stat().st_size == row["bytes"], "CONTINUATION_ORIGINAL_AUX_PIN")
        preserve(path)
    pmeta = C.document(root/"s019-prepare.json");rmeta = C.document(root/"s020-recovery.json");seal = C.document(root/"s022-seal-entry.json")
    p, r, sid = pmeta.get("tx_id_hex"), rmeta.get("tx_id_hex"), seal.get("seal_id_hex")
    need(all(type(value) is str and C.HEX.fullmatch(value) for value in (p,r,sid)) and p != r and pmeta.get("status") == rmeta.get("status") == seal.get("status") == "PASS", "CONTINUATION_PREPARED_IDENTITIES")
    payment, recovery, entry = root/"s019-prepare.payment.bin", root/"s020-recovery.payment.bin", root/"s022-seal-entry.seal-entry.bin"
    need(C.digest(payment) == pmeta["payment_sha256"] and C.digest(recovery) == rmeta["payment_sha256"] == seal["payment_sha256"] and C.digest(entry) == seal["entry_sha256"] and seal.get("recovery_tx_id_hex") == r, "CONTINUATION_RETAINED_NATIVE_BYTES")
    for operation, name in (("recover","s026-cli-active-recover"),("resolve","s027-cli-active-resolve")):
        binding = C.document(root/(name+"-binding.json"))
        need(binding.get("schema") == "cec-recovery-convergence-wallet-cli-binding-v1" and binding.get("command_label") == name and binding.get("operation") == operation and binding.get("terminal") is False and (binding.get("tx_id_hex"),binding.get("recovery_tx_id_hex"),binding.get("seal_id_hex")) == (p,r,sid) and binding.get("binary_sha256") == run.manifest["binaries"]["wallet"]["sha256"] and binding.get("exact_retained_recovery_payment_sha256") == rmeta["payment_sha256"] and binding.get("original_config_sha256") == run.manifest["immutable_files_sha256"].get("wallet-configs/heal.json") and binding.get("copied_config_sha256") == C.digest(root/"heal-cli-config.json"), "CONTINUATION_ACTIVE_CLI_BINDING")
        need(any(command.get("label") == name and command.get("exit_code") == 0 and command.get("reaped") is True for command in previous["commands"]), "CONTINUATION_ACTIVE_CLI_COMMAND")
        value = binding["result"]
        if operation == "resolve":
            need(value.get("state") == "RESOLUTION_PASS_COMPLETE" and type(value.get("height")) is int and value["height"] >= 1 and value.get("more_pending") is False and type(value.get("operations")) is list and len(value["operations"]) == 1, "CONTINUATION_ACTIVE_RESOLVE_PASS")
            value = value["operations"][0]
        checked_heal_cli_row(value,p,r,sid,False)
    for relative in ("manifest.json","manifest.sha256","artifact-build.json","RUN-SENTINEL.json","genesis-public.json"):
        preserve(run.path/relative)
    for name in ("result.json","artifact-binding.json","s028-driver-lost.json","s019-prepare.json","s020-recovery.json","s022-seal-entry.json","s026-cli-active-recover-binding.json","s027-cli-active-resolve-binding.json","heal-cli-config.json"):
        preserve(root/name)
    for path in (payment,recovery,entry):preserve(path)
    jobs=list(root.glob("*-job.json"));need(len(jobs)<=256,"CONTINUATION_JOB_HISTORY_BOUND")
    unused=("hidden","late","continuation","extension","withheld")
    for path in jobs:
        job=C.document(path);wallet=job.get("wallet","")
        need(type(wallet) is str and not any(wallet==name or wallet.startswith(name+"-") for name in unused),"CONTINUATION_FUNDED_SCOPE_ALREADY_USED")
    need(not any((root/("fork-"+name)).exists() for name in unused),"CONTINUATION_FUNDED_SCOPE_ALREADY_USED")
    # Hash every historical controller artifact/log without opening a wallet
    # or database. Attachments have their own separate preservation bindings.
    base_files=[path for path in root.rglob("*") if path.relative_to(root).parts[0] not in ("continuation-01","continuation-02")]
    need(len(base_files)<=2048,"CONTINUATION_BASE_EVIDENCE_BOUND")
    for path in base_files:
        need(not path.is_symlink(),"CONTINUATION_PIN_PATH")
        if path.is_file():preserve(path)
        else:C.private(path,True)
    previous_failure = {}
    if ordinal == 2:
        attachment = root/"continuation-01";C.private(attachment,True)
        failure = C.document(attachment/"result.json")
        need(failure.get("schema")=="cec-recovery-convergence-native-v2" and failure.get("suite")=="n4" and failure.get("status")=="FAIL" and failure.get("error")=="REJOIN_NODE_EXITED" and type(failure.get("diagnostic")) is dict and failure["diagnostic"].get("stage")=="REJOIN_API" and failure.get("commands")==[] and failure.get("continuation")==1 and failure.get("state_retained") is True and failure.get("no_initializer") is True and failure.get("owned_cleanup") is True and failure.get("native_proxy_closed") is True and failure.get("original_pins_and_failed_evidence_preserved") is True and failure.get("prior_result_sha256")==preserved["evidence/recovery-convergence/result.json"] and set(failure.get("scenarios",{}))=={"race"},"CONTINUATION_SECOND_EXACT_STARTUP_FAILURE")
        first = C.document(attachment/"continuation-binding.json")
        need(first.get("stage")=="POST_DRIVER_LOSS" and first.get("no_initializer") is True and first.get("state_retained") is True and first.get("original_result_sha256")==preserved["evidence/recovery-convergence/result.json"] and first.get("original_race")==scenarios["race"] and (first.get("tx_id_hex"),first.get("recovery_tx_id_hex"),first.get("seal_id_hex"))==(p,r,sid) and first.get("recovery_payment")==str(recovery),"CONTINUATION_FIRST_BINDING_CHANGED")
        pinned = first.get("preserved_files_sha256")
        need(type(pinned) is dict and pinned and all(preserved.get(relative)==expected for relative,expected in pinned.items()),"CONTINUATION_FIRST_PRESERVATION_BINDING")
        old_attachment = C.document(attachment/"artifact-binding.json")
        need(old_attachment.get("manifest_sha256")==run.manifest_hash and set(old_attachment["auxiliary"]["roles"])==ROLES,"CONTINUATION_FIRST_AUX_BINDING")
        for role,row in old_attachment["auxiliary"]["roles"].items():
            path=attachment/"bin"/role
            need(C.digest(path)==row["sha256"] and path.stat().st_size==row["bytes"],"CONTINUATION_FIRST_AUX_PIN")
            if role!="recovery_convergence_controller":need(row==extra["roles"][role],"CONTINUATION_FIRST_NONCONTROLLER_CHANGED")
        files=list(attachment.rglob("*"));need(len(files)<=1024,"CONTINUATION_FIRST_ATTACHMENT_BOUND")
        for path in files:
            need(not path.is_symlink(),"CONTINUATION_PIN_PATH")
            if path.is_file():preserve(path)
            else:C.private(path,True)
        previous_failure=dict(previous_continuation=1,previous_continuation_result_sha256=preserved["evidence/recovery-convergence/continuation-01/result.json"],previous_continuation_auxiliary_build=C.hashlib.sha256(C.encoded(old_attachment["auxiliary"])).hexdigest())
    need(not (root/f"continuation-{ordinal:02}").exists(), "CONTINUATION_ATTACHMENT_ALREADY_EXISTS")
    for record in run.processes():need(not run.check_process(record), "CONTINUATION_ORIGINAL_PROCESS_STILL_ACTIVE")
    resume=dict(schema="cec-recovery-convergence-retained-continuation-v1",continuation=ordinal,stage="POST_DRIVER_LOSS",**previous_failure,original_result_sha256=preserved["evidence/recovery-convergence/result.json"],original_race=scenarios["race"],tx_id_hex=p,recovery_tx_id_hex=r,seal_id_hex=sid,recovery_payment=str(recovery),preserved_files_sha256=preserved,no_initializer=True,state_retained=True)
    if ordinal==2:checked_first_continuation_ledger(C.read(run.path.parent/"native-continuations.jsonl",65536),run.path,runtime_id,resume)
    return resume

def signed_monetary_state(history):
    # STATE binds checkpoint height/history; its hash can change on an empty
    # block. Compare only these authenticated replay monetary fields instead.
    result=C.document(Path(history["history"]).parent/"result.json")
    need(result.get("status")=="PASS" and result.get("validators")==4 and result.get("height")==history["height"],"C06_SIGNED_REPLAY_BINDING")
    verified=result["verified"]
    need(verified.get("status")=="VERIFIED_SIGNED_FULL_REPLAY" and verified.get("height")==history["height"],"C06_SIGNED_REPLAY_SUMMARY")
    fields={name:verified[name] for name in ("root_hex","tree_size","spent_count","issued_atomic","burned_atomic")}
    need(C.HEX.fullmatch(fields["root_hex"] or "") and all(type(fields[name]) is int and fields[name]>=0 for name in ("tree_size","spent_count")) and all(type(fields[name]) is str and fields[name].isdigit() for name in ("issued_atomic","burned_atomic")),"C06_SIGNED_MONETARY_SHAPE")
    return fields,C.hashlib.sha256(C.encoded(fields)).hexdigest()

def checked_first_continuation_ledger(raw, run, runtime_id, resume):
    rows=[json.loads(line) for line in raw.splitlines()]
    need(len(rows)<2,"GOAL_RETAINED_CONTINUATION_FINAL_LIMIT")
    need(len(rows)==1 and raw.endswith(b"\n"),"CONTINUATION_FIRST_LEDGER_REQUIRED")
    first=rows[0]
    need(first.get("schema")=="cec-recovery-convergence-native-continuation-v1" and first.get("continuation")==1 and first.get("maximum_continuations")==1 and first.get("run")==str(run) and first.get("suite")=="n4" and first.get("runtime_build")==runtime_id and first.get("auxiliary_build")==resume.get("previous_continuation_auxiliary_build") and first.get("stage")=="POST_DRIVER_LOSS" and first.get("original_result_sha256")==resume["original_result_sha256"] and first.get("no_initializer") is True and first.get("status")=="LAUNCH_RECORDED" and resume.get("previous_continuation")==1 and C.HEX.fullmatch(resume.get("previous_continuation_result_sha256") or ""),"CONTINUATION_FIRST_LEDGER_BINDING")

def record_continuation(ledger, run, runtime_id, auxiliary_id, resume):
    """Explicit final startup repair; append-only, durable before owned restarts."""
    ordinal=resume.get("continuation",1)
    need(type(ordinal) is int and ordinal in (1,2),"GOAL_RETAINED_CONTINUATION_FINAL_LIMIT")
    C.private(ledger.parent, True)
    fd = os.open(ledger,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"r+b") as stream:
        fcntl.flock(stream,fcntl.LOCK_EX)
        info = os.fstat(stream.fileno())
        need(info.st_nlink == 1 and info.st_uid == os.getuid() and info.st_mode&0o077 == 0 and info.st_size < 65536, "CONTINUATION_LEDGER")
        raw=stream.read()
        if ordinal==1:need(raw==b"","GOAL_RETAINED_CONTINUATION_ALREADY_CONSUMED")
        else:
            checked_first_continuation_ledger(raw,run,runtime_id,resume)
        row = dict(schema="cec-recovery-convergence-native-continuation-v1",continuation=ordinal,maximum_continuations=ordinal,run=str(run),suite="n4",runtime_build=runtime_id,auxiliary_build=auxiliary_id,stage=resume["stage"],original_result_sha256=resume["original_result_sha256"],no_initializer=True,status="LAUNCH_RECORDED")
        if ordinal==2:row.update(previous_continuation=1,previous_continuation_result_sha256=resume["previous_continuation_result_sha256"],hypothesis="BATCH_ORIGINAL_SURVIVORS_BEFORE_API_READINESS",final_retained_continuation=True)
        stream.seek(0,2);stream.write(C.encoded(row));stream.flush();os.fsync(stream.fileno())
        directory_fd = os.open(ledger.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory_fd)
        finally:os.close(directory_fd)
    return row

def checked_heal_cli_row(row, tx, recovery_tx, seal_id, terminal):
    need(type(row) is dict and row.get("tx_id_hex")==tx,"HEAL_CLI_OPERATION_ID")
    work=row.get("work")
    need(type(work) is list and len(work)<=16,"HEAL_CLI_WORK_BOUND")
    if terminal:
        need(row.get("state")=="RECOVERED" and work==[],"HEAL_CLI_TERMINAL_STATE")
    else:
        need(row.get("state")=="RESOLVING" and row.get("recovery_tx_id_hex")==recovery_tx and row.get("inputs_remain_locked") is True,"HEAL_CLI_RETAINED_CANDIDATE_LOCKED")
        need(len(work)==1 and type(work[0]) is dict and work[0].get("seal_id_hex")==seal_id,"HEAL_CLI_EXACT_COMMITTED_WORK")
        need(type(row.get("admission_reported")) is bool,"HEAL_CLI_ADMISSION_SHAPE")
        for code in (row.get("code"),work[0].get("code")):
            need(code is None or type(code) is str and C.re.fullmatch(r"[A-Z][A-Z_0-9]{0,63}",code),"HEAL_CLI_CODE_SHAPE")

def checked_sources(provenance):
    census = provenance.get("source_files_sha256")
    need(type(census) is dict and set(SOURCES) <= census.keys() and len(census) <= 1024, "SOURCE_CENSUS")
    for relative, expected in census.items():
        path = Path(relative)
        need(not path.is_absolute() and ".." not in path.parts and C.HEX.fullmatch(expected or "") and C.digest(ROOT/path) == expected, "SOURCE_CHANGED")

def plan_preflight(plan, n):
    need(plan["schema"] == "cec-lab-plan-v0" and plan["mode"] == "cec" and plan["validator_count"] == n and n in (4,9) and plan["recovery_contract"] == "cec-recovery-convergence-v2", "V2_PLAN_IDENTITY")
    need(plan["fixed_fee_atomic"] == "1" and plan["consensus_limits"] == dict(max_transaction_bytes=10000,max_frame_bytes=1048576,max_checkpoint_bytes=16777216,max_checkpoint_transactions=1024), "V2_FIXED_LIMITS")
    need(plan["local"]["checkpoint_interval_ms"] == 15000 and plan["local"]["native_block_max_bytes"] == 33554432, "V2_FIXED_TIMERS")
    names = [row["name"] for row in plan["wallets"]]
    need(len(names)==len(set(names)) and all(name in names for name in ("race","heal","hidden","late","continuation","extension","withheld")), "INDEPENDENT_FUNDED_SCOPES")
    allocations = {row["name"]: row["allocations_atomic"] for row in plan["wallets"]}
    for name, values in (("continuation",["60","40"]),("extension",["60","40","50"]),("withheld",["60","40"])):
        need(allocations[name] == values and allocations.get(name+"-recipient") == [], "EXACT_OVERLAP_FUNDING")
    return {"validators":n,"quorum":n-(n-1)//3,"native_initialized":False}

def select_builds(runtime, auxiliary):
    need(C.HEX.fullmatch(runtime or "") and C.HEX.fullmatch(auxiliary or ""), "EXACT_BUILD_IDS")
    helper = C.module(ROOT/"scripts/cec_artifacts.py", "recovery_convergence_artifacts")
    store = helper.Store(C.STORE); _, selected = store.select(runtime); _, extra = store.select(auxiliary)
    need(set(selected["roles"])=={"engine","helper","node","wallet","generator","engine_guard","driver","scenario","artifact_helper"}, "RUNTIME_ROLES")
    need(set(extra["roles"]) == ROLES, "AUXILIARY_ROLES"); checked_sources(extra["provenance"])
    need(extra["roles"]["recovery_convergence_controller"]["sha256"]==C.digest(__file__), "CONTROLLER_PIN")
    for bundle in (selected,extra):
        for row in bundle["roles"].values(): store.verify(row["sha256"],row["bytes"])
    return store,selected,extra

def record_initializer(ledger, suite, run, repair_of=None, hypothesis=None):
    """Atomic finite goal ledger, synchronously written BEFORE initializer launch."""
    C.private(ledger.parent, True)
    fd=os.open(ledger,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"r+b") as stream:
        fcntl.flock(stream,fcntl.LOCK_EX)
        info=os.fstat(stream.fileno()); need(info.st_nlink==1 and info.st_uid==os.getuid() and info.st_mode&0o077==0 and info.st_size<65536,"ATTEMPT_LEDGER")
        rows=[json.loads(line) for line in stream.read().splitlines()]
        need(len(rows)<4,"GOAL_INITIALIZER_BUDGET_EXHAUSTED")
        if repair_of is None:
            need(not any(row["suite"]==suite and row["repair_of"] is None for row in rows),"NAMED_SUITE_ALREADY_ATTEMPTED")
        else:
            need(repair_of in [row["attempt"] for row in rows] and C.re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}",hypothesis or "") and sum(row["repair_of"] is not None for row in rows)<2,"DIAGNOSED_REPAIR_REQUIRED")
        row=dict(attempt=len(rows)+1,suite=suite,run=str(run),repair_of=repair_of,hypothesis=hypothesis,status="LAUNCH_RECORDED",maximum_initializers=4)
        stream.seek(0,2);stream.write(C.encoded(row));stream.flush();os.fsync(stream.fileno())
        directory_fd=os.open(ledger.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory_fd)
        finally:os.close(directory_fd)
    return row

class Experiment(C.Experiment):
    def __init__(self,run,lab,extra,store,n,resume=None):
        self.run,self.lab,self.extra,self.store,self.n=run,lab,extra,store,n
        self.resume=resume
        self.directory=C.directory(run.path/"evidence/recovery-convergence"/(f"continuation-{resume.get('continuation',1):02}" if resume else ""));self.logs=C.directory(self.directory/"logs")
        image_directory=C.directory(self.directory/"bin") if resume else run.path/"bin"
        self.commands,self.scenarios,self.sequence=[],{},0;self.images={};self.proxies=None;self.deadline=time.monotonic()+1800
        for role in sorted(ROLES) if resume else ("recovery_convergence_fixture","recovery_convergence_delivery","recovery_convergence_proxy"):
            row=extra["roles"][role];path=image_directory/role;store.materialize(row["sha256"],path,row["bytes"]);self.images[role]=path
        C.new(self.directory/"artifact-binding.json",dict(auxiliary=extra,manifest_sha256=run.manifest_hash))
        if resume:C.new(self.directory/"continuation-binding.json",resume)
        need(extra["roles"]["recovery_convergence_proxy"]["sha256"]==extra["provenance"]["source_files_sha256"]["crates/cec-lab/tests/native_sync_proxy.py"],"PROXY_SOURCE_PIN")
        if n==4:
            proxy_module=C.module(self.images["recovery_convergence_proxy"],"recovery_native_proxy")
            self.proxies=proxy_module.ProxyNetwork(run.manifest["native_peer_proxies"])
            try:run.attach_native_peer_proxies({key:value.fileno() for key,value in self.proxies.listeners.items()})
            except BaseException:self.proxies.close();raise
    def check(self):
        checked_sources(self.extra["provenance"])
        need(C.digest(self.run.path/"manifest.json")==self.run.manifest_hash,"MANIFEST_CHANGED")
        need(len(self.run.manifest["validators"])==self.n and self.run.manifest.get("guarded_engine") is not None,"GUARDED_ROSTER")
        for row in self.run.manifest["validators"]:
            config=tomllib.loads((self.run.path/row["engine_home"]/"config/config.toml").read_text())
            need(config["consensus"]["timeout_commit"]=="15000ms" and config["consensus"]["create_empty_blocks_interval"]=="15000ms","NATIVE_TIMER_CHANGED")
    def fixture(self,action,_timeout_cap=300,**fields):
        self.check(); label=self.label(action);output=self.directory/(label+".json")
        job=dict(schema="cec-recovery-convergence-fixture-v2",action=action,run=str(self.run.path),manifest_sha256=self.run.manifest_hash,output=str(output),**fields)
        path=self.directory/(label+"-job.json");C.new(path,job)
        result=C.command([str(self.images["recovery_convergence_fixture"]),"--input",str(path)],self.logs,label,self.remaining(_timeout_cap),self.commands)
        need(result==C.document(output) and result.get("status")=="PASS","FIXTURE_READBACK");return result,output
    def history(self):
        checked=self.run.verify();need(checked.get("status")=="PASS" and checked.get("validators")==self.n,"ALL_SIGNED_REPLAYS")
        return dict(history=str(self.run.path/checked["evidence"]/"v000"),height=checked["height"])
    def stop_indices(self,indices):
        with self.run.lock():
            records=self.run.processes()
            for index in indices:
                own=self.run.manifest["validators"][index]["operator_id"]
                for kind in ("engine","node"):
                    record=self.run.latest(records,own,kind);need(record is not None,"OWNED_PROCESS_RECORD")
                    self.run.terminate(record)
                    if kind=="engine":self.run.guard_stopped(record)
            self.run.save_processes(records)
    def stop_engine(self,index):
        with self.run.lock():
            records=self.run.processes();name=self.run.manifest["validators"][index]["operator_id"]
            record=self.run.latest(records,name,"engine");need(record is not None and self.run.check_process(record),"EXACT_OWNED_ENGINE")
            self.run.terminate(record);self.run.guard_stopped(record);self.run.save_processes(records)
    def restart_engine(self,index):
        with self.run.lock():
            records=self.run.processes();row=self.run.manifest["validators"][index]
            self.failure_stage="REJOIN_ENGINE"
            node=self.run.latest(records,row["operator_id"],"node")
            need(node is not None and self.run.check_process(node),"REJOIN_ORIGINAL_NODE_REQUIRED")
            self.run.native_preflight(row);engine=self.run.spawn(row,"engine",records);self.run.save_processes(records)
            self.wait_rejoin_api(index,node,engine)
    def restart_index(self,index):
        with self.run.lock():
            records=self.run.processes();row=self.run.manifest["validators"][index]
            self.failure_stage="REJOIN_NODE"
            self.run.native_preflight(row);node=self.run.spawn(row,"node",records)
            self.failure_stage="REJOIN_ABCI"
            deadline=time.monotonic()+self.remaining(75)
            while time.monotonic()<deadline:
                need(self.run.check_process(node),"REJOIN_NODE_EXITED")
                try:
                    with C.socket.create_connection(tuple(["127.0.0.1",int(row["abci_address"].rsplit(":",1)[1])]),timeout=.2):break
                except OSError:time.sleep(.1)
            else:raise Refused("REJOIN_ABCI_DEADLINE")
            self.failure_stage="REJOIN_ENGINE"
            engine=self.run.spawn(row,"engine",records);self.run.save_processes(records)
            # Production binds ABCI before awaiting engine/history convergence;
            # API/overlay readiness happens only after that convergence. Keep
            # the original PID/start/executable/argv identity checked throughout.
            self.wait_rejoin_api(index,node,engine)
    def restart_survivors(self):
        """Start the exact retained quorum before waiting for native readiness."""
        self.failure_stage="REJOIN_SURVIVORS"
        indices=(0,2,3)
        with self.run.lock():
            records=self.run.processes();nodes={};engines={};absence_checks=0
            def ownership():
                nonlocal absence_checks
                for record in (*nodes.values(),*engines.values()):
                    need(self.run.check_process(record),"REJOIN_SURVIVOR_EXITED")
                latest=self.run.processes()
                for kind in ("node","engine"):
                    record=self.run.latest(latest,self.run.manifest["validators"][1]["operator_id"],kind)
                    need(record is not None and not self.run.check_process(record),"REJOIN_LOST_DRIVER_MUST_REMAIN_ABSENT")
                absence_checks+=1
            ownership()
            for index in indices:self.run.native_preflight(self.run.manifest["validators"][index])
            # Mirror Lab.Run.start's dependency order for this exact subset;
            # an isolated engine may remain catching_up until peers are started.
            for index in indices:
                ownership();nodes[index]=self.run.spawn(self.run.manifest["validators"][index],"node",records)
            deadline=time.monotonic()+self.remaining(75);pending=list(indices)
            while pending and time.monotonic()<deadline:
                ownership()
                for index in pending[:]:
                    row=self.run.manifest["validators"][index]
                    try:
                        with C.socket.create_connection(("127.0.0.1",int(row["abci_address"].rsplit(":",1)[1])),timeout=.2):pending.remove(index)
                    except OSError:pass
                if pending:time.sleep(.1)
            need(not pending,"REJOIN_SURVIVOR_ABCI_DEADLINE")
            for index in indices:
                ownership();engines[index]=self.run.spawn(self.run.manifest["validators"][index],"engine",records)
            self.run.save_processes(records);ownership()
            # Every engine is live before the first API barrier; the callback
            # continues to fence lost1 and all original process identities.
            for index in indices:self.wait_rejoin_api(index,nodes[index],engines[index],_ownership=ownership)
            ownership()
            C.new(self.directory/"survivor-startup.json",dict(original_indices=list(indices),original_driver1_absent=True,driver1_absence_checks=absence_checks,nodes_before_all_abci=True,all_engines_before_first_api=True,authenticated_api_readiness=True,retained_state=True))
    def wait_rejoin_api(self,index,node,engine,_ownership=None):
        self.failure_stage="REJOIN_API"
        row=self.run.manifest["validators"][index]
        expected={name:self.run.manifest[name] for name in ("network_id_hex","config_hash_hex","profile_id_hex")}
        deadline=time.monotonic()+self.remaining(120)
        while time.monotonic()<deadline:
            if _ownership is not None:_ownership()
            need(self.run.check_process(node),"REJOIN_NODE_EXITED")
            need(self.run.check_process(engine),"REJOIN_ENGINE_EXITED")
            try:
                network_envelope=C.post(row["api_address"],dict(operation="get_network"),timeout=2)
                network=C.result_value(network_envelope)
                need(network_envelope["ok"],"REJOIN_NETWORK_REFUSED")
                need(all(type(network.get(name)) is str and network[name]==value for name,value in expected.items()),"REJOIN_API_CONTEXT_MISMATCH")
                health_envelope=C.post(row["api_address"],dict(operation="get_health"),timeout=2)
                health=C.result_value(health_envelope)
                need(health_envelope["ok"],"REJOIN_HEALTH_REFUSED")
                need(health.get("config_hash_hex")==expected["config_hash_hex"] and health.get("profile_id_hex")==expected["profile_id_hex"],"REJOIN_HEALTH_CONTEXT_MISMATCH")
                need(type(health.get("ready")) is bool and type(health.get("signing_halted")) is bool and type(health.get("height")) is int and health["height"]>=0,"REJOIN_HEALTH_SHAPE")
                need(health["signing_halted"] is False,"REJOIN_SIGNING_HALTED")
                if health["ready"] and health["height"]>=1:
                    if _ownership is not None:_ownership()
                    need(self.run.check_process(node),"REJOIN_NODE_EXITED")
                    need(self.run.check_process(engine),"REJOIN_ENGINE_EXITED")
                    return
            except (urllib.error.URLError,OSError) as error:
                if not startup_transport_error(error):raise
            time.sleep(.1)
        raise Refused("REJOIN_API_DEADLINE")
    def hold_checkpoint(self):
        self.stop_indices([0]+([8] if self.n==9 else []))
        if self.n==4:
            for name in ("v000","v003"):need(self.proxies.set_isolated(name,True)["edges"]==6,"EXACT_NATIVE_EDGE_CUT")
            C.new(self.directory/(self.label("partition")+".json"),dict(offline_original_nodes=[0],active_engine_topology=[[1,2],[3]],configured_four_roster_edges=[[0],[1,2],[3]],counters=self.proxies.snapshot(),scope="native engine P2P delivery; three original overlay signers remain reachable"))
        else:
            C.new(self.directory/(self.label("reserve-preparation")+".json"),dict(original_roster=9,quorum=7,offline_nodes=[0,8],engine_votes_available=7,ready_overlay_signers_available=7,publish_intents_delivered=0,native_checkpoint_quorum_unavailable=False))
    def hold_n9_after_reserve(self):
        need(self.n==9,"N9_RESERVE_BEFORE_ENGINE_BARRIER")
        self.stop_engine(7)
        C.new(self.directory/(self.label("quorum-held")+".json"),dict(original_roster=9,quorum=7,offline_nodes=[0,8],temporarily_stopped_additional_engine=7,engine_votes_available=6,ready_overlay_signers_available_at_most=6,previous_genuine_reserve_votes=7,publish_intents_delivered=0,native_checkpoint_quorum_unavailable=True,progress_claimed=False))
    def heal_checkpoint(self):
        if self.n==4:
            for name in ("v000","v003"):need(self.proxies.set_isolated(name,False)["edges"]==6,"EXACT_NATIVE_EDGE_RESTORE")
            C.new(self.directory/(self.label("healed")+".json"),dict(counters=self.proxies.snapshot(),offline_nodes=[0],engine_votes_available=3))
        else:self.restart_engine(7)
    def delivery(self,phase,payment,tx,targets,certificate=None,collect=False):
        need(phase in (1,2) and 0 not in targets and 1<=len(targets)<=self.n-1,"ORDINARY_DELIVERY_SCOPE")
        records=self.run.processes();own=self.run.latest(records,"v000","node")
        need(own is not None and not self.run.check_process(own),"TRANSPORT_OWNER_MUST_BE_STOPPED")
        label=self.label("delivery");output=C.directory(self.directory/label)
        argv=[str(self.images["recovery_convergence_delivery"]),str(self.run.path),"v000",self.run.manifest["network_id_hex"],self.run.manifest["config_hash_hex"],self.run.manifest["profile_id_hex"],str(payment),tx,str(output),str(phase),str(certificate) if certificate else "-"]
        generated=self.lab.read_json(self.run.path/"generated-public.json")["validators"]
        for index in targets:
            row=generated[index];argv += [row["libp2p_peer_id"],row["listen_multiaddress"],str(index)]
        delivered=C.command(argv,self.logs,label,self.remaining(90),self.commands);need(delivered["network_shutdown"] is True,"DELIVERY_CHILD_CLEANUP")
        return self.fixture("collect" if collect else "verify-votes",phase=phase,tx_id_hex=tx,frames=[str(output/f"response-{index}.bin") for index in range(len(targets))])
    def request(self,index,operation,**fields):
        envelope=C.post(self.run.manifest["validators"][index]["api_address"],dict(operation=operation,**fields));value=C.result_value(envelope)
        need(envelope["ok"],"API_REFUSED_"+str(envelope["code"]));return value
    def wait_commit(self,tx,index=1):
        deadline=time.monotonic()+self.remaining(240)
        while time.monotonic()<deadline:
            envelope=C.post(self.run.manifest["validators"][index]["api_address"],dict(operation="get_payment_status",tx_id_hex=tx));row=C.result_value(envelope)
            if not envelope["ok"]:
                need(envelope["code"]=="NOT_FOUND","COMMIT_POLL_REFUSAL");time.sleep(.5);continue
            need(row.get("tx_id_hex")==tx and row.get("status") in ("CHECKPOINTED","FINAL_NOT_YET_SPENDABLE","PENDING_UNKNOWN","UNKNOWN"),"COMMIT_STATUS_SHAPE")
            if row.get("status")=="CHECKPOINTED":return row
            time.sleep(.5)
        raise Refused("MONETARY_COMMIT_DEADLINE")
    def wait_seal(self,sid,index=1,ordinary_tx=None):
        self.failure_stage="SEAL_POLL"
        deadline=time.monotonic()+self.remaining(240)
        while time.monotonic()<deadline:
            envelope=C.post(self.run.manifest["validators"][index]["api_address"],dict(operation="get_recovery_report",seal_id_hex=sid));row=C.result_value(envelope)
            if envelope["ok"]:
                need(row.get("seal_id_hex")==sid and isinstance(row.get("report_b64"),str) and isinstance(row.get("candidates"),list),"COMMITTED_REPORT_SHAPE")
                return row
            if envelope["code"]=="ALREADY_CHECKPOINTED":
                # The production report method returns this only after finding
                # this committed Seal with an applied Resolve. Final selection
                # is still independently checked by the signed replay below.
                return dict(resolution_already_applied=True)
            if envelope["code"]=="NOT_FOUND" and ordinary_tx is not None:
                payment=C.result_value(C.post(self.run.manifest["validators"][index]["api_address"],dict(operation="get_payment_status",tx_id_hex=ordinary_tx)))
                if payment.get("status")=="CHECKPOINTED":raise Refused("ORDINARY_CHECKPOINTED_WITHOUT_COMMITTED_SEAL")
            need(envelope["code"] in ("NOT_FOUND","UNAVAILABLE","BUSY"),"SEAL_POLL_REFUSAL");time.sleep(.5)
        raise Refused("SEAL_COMMIT_DEADLINE")
    def heal_cli_config(self):
        original_path=self.run.path/"wallet-configs/heal.json"
        expected=self.run.manifest["immutable_files_sha256"].get("wallet-configs/heal.json")
        need(C.HEX.fullmatch(expected or "") and C.digest(original_path)==expected,"HEAL_CLI_ORIGINAL_CONFIG_PIN")
        original=C.document(original_path,65536)
        need(type(original) is dict and original.get("schema")=="cec-wallet-cli-v1","HEAL_CLI_CONFIG_SCHEMA")
        copied=dict(original);copied["api_address"]=self.run.manifest["validators"][1]["api_address"]
        config=self.directory/"heal-cli-config.json"
        if hasattr(self,"_heal_cli_config"):
            need(self._heal_cli_config==config and C.document(config,65536)==copied,"HEAL_CLI_CONFIG_CHANGED")
        else:
            C.new(config,copied);self._heal_cli_config=config
            # All wallet/head/history-cache and trusted artifact paths, plus
            # proof_threads, remain byte-equivalent JSON fields. Original stays.
            need({key:value for key,value in C.document(config,65536).items() if key!="api_address"}=={key:value for key,value in original.items() if key!="api_address"},"HEAL_CLI_ONLY_API_CHANGED")
        return config,expected
    def heal_cli_pass(self,tx,recovery_tx,seal_id,recovery,terminal=False):
        self.failure_stage="HEAL_CLI_TERMINAL" if terminal else "HEAL_CLI_ACTIVE"
        self.check()
        config,original_sha=self.heal_cli_config()
        binary=self.run.path/"bin/cec-wallet";binding=self.run.manifest["binaries"]["wallet"]
        need(binding["file"]=="bin/cec-wallet" and C.digest(binary)==binding["sha256"],"HEAL_CLI_RETAINED_BINARY_PIN")
        recovery_sha=C.digest(recovery)
        outputs=[]
        for operation in ("recover","resolve"):
            label=self.label("cli-"+("terminal-" if terminal else "active-")+operation)
            argv=[str(binary),operation,"--config",str(config)]
            if operation=="recover":argv += ["--tx-id",tx]
            value=C.command(argv,self.logs,label,self.remaining(180),self.commands)
            need(type(value) is dict,"HEAL_CLI_TYPED_OUTPUT")
            if operation=="recover":checked_heal_cli_row(value,tx,recovery_tx,seal_id,terminal)
            else:
                operations=value.get("operations")
                need(value.get("state")=="RESOLUTION_PASS_COMPLETE" and type(value.get("height")) is int and value["height"]>=1 and type(operations) is list and len(operations)<=16 and value.get("more_pending") is False,"HEAL_CLI_BOUNDED_RESOLUTION_PASS")
                need(len(operations)==(0 if terminal else 1),"HEAL_CLI_RESOLUTION_POPULATION")
                if not terminal:checked_heal_cli_row(operations[0],tx,recovery_tx,seal_id,False)
            C.new(self.directory/(label+"-binding.json"),dict(schema="cec-recovery-convergence-wallet-cli-binding-v1",operation=operation,terminal=terminal,command_label=label,binary_sha256=binding["sha256"],original_config_sha256=original_sha,copied_config_sha256=C.digest(config),exact_retained_recovery_payment_sha256=recovery_sha,tx_id_hex=tx,recovery_tx_id_hex=recovery_tx,seal_id_hex=seal_id,result=value))
            need(C.digest(self.run.path/"wallet-configs/heal.json")==original_sha and C.digest(recovery)==recovery_sha,"HEAL_CLI_ORIGINALS_CHANGED")
            outputs.append(value)
        return outputs
    def recovery_case(self,name,publish_signers=0,hidden=False,late=False,lose_driver=False):
        self.hold_checkpoint()
        prepared,path=self.fixture("prepare",wallet=name,recipient=name+"-recipient",amount=100)
        p=prepared["tx_id_hex"];payment=path.with_suffix(".payment.bin")
        recovered,rpath=self.fixture("recovery",wallet=name,tx_id_hex=p)
        r=recovered["tx_id_hex"];recovery=rpath.with_suffix(".payment.bin")
        self.fixture("refuse-spend",wallet=name,recipient=name+"-recipient",expected_spendable=0)
        q=self.n-(self.n-1)//3;targets=tuple(range(1,q+1))
        rc=None;publication=None
        if publish_signers:
            reserve,rcpath=self.delivery(1,payment,p,targets,collect=True);need(reserve["votes"]==q,"ADMITTED_RESERVE_QUORUM");rc=rcpath.with_suffix(".certificate.bin")
            if self.n==9:self.hold_n9_after_reserve()
            publication,pcpath=self.delivery(2,payment,p,targets[:publish_signers],certificate=rc,collect=hidden and not late)
            need(publication["votes"]==publish_signers,"EXACT_PUBLISH_POPULATION")
            if hidden and not late:
                self.fixture("receipt",payment=str(payment),reserve=str(rc),publish=str(pcpath.with_suffix(".certificate.bin")))
        seal=self.queue_seal(recovery)
        sid=seal["seal_id_hex"]
        pre=C.result_value(C.post(self.run.manifest["validators"][1]["api_address"],dict(operation="get_payment_status",tx_id_hex=p)))
        need(pre.get("status")!="CHECKPOINTED","PAYMENT_FINALIZED_BEFORE_HEALING")
        report_envelope=C.post(self.run.manifest["validators"][1]["api_address"],dict(operation="get_recovery_report",seal_id_hex=sid));C.result_value(report_envelope)
        need(report_envelope["ok"] is False and report_envelope["code"]=="NOT_FOUND","UNCOMMITTED_SEAL_CANNOT_REPORT")
        self.fixture("refuse-spend",wallet=name,recipient=name+"-recipient",expected_spendable=0)
        C.new(self.directory/(self.label("prehealing-refusal")+".json"),dict(uncommitted_seal_report_refused=True,owned_inputs_not_spendable=True,native_checkpoint_quorum_unavailable=True))
        self.heal_checkpoint()
        seal_observation=self.wait_seal(sid,ordinary_tx=p if publish_signers else None)
        need("ordinary_checkpointed_before_seal" not in seal_observation,"ORDINARY_CHECKPOINTED_WITHOUT_COMMITTED_SEAL")
        if lose_driver:
            need(self.n==4 and "ordinary_checkpointed_before_seal" not in seal_observation,"LOSS_REQUIRES_COMMITTED_SEAL")
            self.stop_engine(2);self.stop_engine(3)
            self.restart_index(0);self.wait_seal(sid,index=0)
            # Only original engines0/1 run here: fewer than q3. CLI admission
            # and Resolve calls cannot substitute for signed monetary finality.
            self.heal_cli_pass(p,r,sid,recovery)
            prior=C.result_value(C.post(self.run.manifest["validators"][1]["api_address"],dict(operation="get_payment_status",tx_id_hex=r)))
            need(prior.get("status")!="CHECKPOINTED","DRIVER_LOSS_TOO_LATE")
            self.stop_indices([1]);self.restart_engine(2);self.restart_engine(3)
            C.new(self.directory/(self.label("driver-lost")+".json"),dict(original_seal_submitter=1,original_state_retained=True,remaining_original_participants=[0,2,3],quorum=3,process_cache_used=False))
        if late:
            _,pcpath=self.fixture("collect",phase=2,tx_id_hex=p,frames=publication["frames"])
            self.fixture("receipt",payment=str(payment),reserve=str(rc),publish=str(pcpath.with_suffix(".certificate.bin")))
        # Two independent authenticated node drivers; background retained driver
        # remains eligible if either explicit invocation races with completion.
        self.resolve_drivers(sid,indices=(2,3) if lose_driver else (1,2))
        winner=p if publish_signers else r
        self.wait_commit(winner,index=2 if lose_driver else 1)
        if late:
            # Presigned responses retained before Seal are assembled after the
            # committed selected outcome; finality may not be retroactively lost.
            need(publication["votes"]==q,"LATE_PC_PREREQUISITE")
        need(self.run.start()["ready"],"COMPATIBLE_REJOIN")
        decision,selected=self.wait_resolution(sid,ordinary=(p,) if winner==p else (),recovery=r if winner==r else None,empty=("AlreadyConsumed",) if winner==p else ())
        self.fixture("scan",wallet=name,required_transactions=[winner],**selected)
        respend_id=None
        if winner==r:
            next_payment,next_path=self.fixture("prepare",wallet=name,recipient=name+"-recipient",amount=99,**selected)
            self.request(1,"submit_payment",payment_b64=base64.b64encode(C.read(next_path.with_suffix(".payment.bin"),10000)).decode())
            self.wait_commit(next_payment["tx_id_hex"]);respend=self.history()
            respend_id=next_payment["tx_id_hex"]
            self.fixture("scan",wallet=name+"-recipient",required_transactions=[next_payment["tx_id_hex"]],expected_spendable=99,**respend)
            if lose_driver:self.heal_cli_pass(p,r,sid,recovery,terminal=True)
        else:
            self.fixture("scan",wallet=name+"-recipient",required_transactions=[p],expected_spendable=100,**selected)
        self.scenarios[name]=dict(status="PASS",selected_outcome="ordinary" if winner==p else "recovery_then_genuine_respend",signed_replays=self.n,quorum=q,initial_unavailable=2 if self.n==9 else 1,driver_loss_after_seal=lose_driver,control_records_not_payments=True,original_tx_id_hex=p,original_partition="COMMITTED" if winner==p else "RESOLVED_BY_RECOVERY",recovery_tx_id_hex=r,recovery_partition="COMMITTED" if winner==r else "NOT_COMMITTED_PROTECTED_ORDINARY",respend_tx_id_hex=respend_id)
    def continuation_case(self):
        need(self.n==4,"CONTINUATION_N4")
        self.fixture("fork",wallet="continuation",expected_initial_notes=[60,40])
        self.hold_checkpoint()
        losing,ppath=self.fixture("prepare",wallet="continuation",recipient="continuation-recipient",amount=99)
        p=losing["tx_id_hex"];old,rpath=self.fixture("recovery",wallet="continuation",tx_id_hex=p)
        oldr=old["tx_id_hex"];oldbytes=rpath.with_suffix(".payment.bin")
        winner,wpath=self.fixture("prepare",wallet="continuation-fork",recipient="continuation-recipient",amount=59)
        w=winner["tx_id_hex"];wbytes=wpath.with_suffix(".payment.bin")
        self.fixture("overlap",payments=[str(ppath.with_suffix(".payment.bin")),str(wbytes)])
        self.fixture("overlap",payments=[str(oldbytes),str(wbytes)])
        reserves,rcpath=self.delivery(1,wbytes,w,(1,2,3),collect=True)
        need(reserves["votes"]==3,"WINNER_GENUINE_RESERVE")
        publishes,pcpath=self.delivery(2,wbytes,w,(1,2,3),certificate=rcpath.with_suffix(".certificate.bin"),collect=True)
        need(publishes["votes"]==3,"WINNER_GENUINE_PUBLISH")
        self.fixture("receipt",payment=str(wbytes),reserve=str(rcpath.with_suffix(".certificate.bin")),publish=str(pcpath.with_suffix(".certificate.bin")))
        initial=self.queue_seal(oldbytes);sid=initial["seal_id_hex"]
        need(initial["receipt_available"] is False,"NO_OLD_CHILD_FAST_FINALITY")
        self.fixture("refuse-spend",wallet="continuation",recipient="continuation-recipient",expected_spendable=0)
        self.heal_checkpoint();observation=self.wait_seal(sid,ordinary_tx=w)
        need("ordinary_checkpointed_before_seal" not in observation,"OLD_CHILD_SEAL_PREREQUISITE_NOT_REACHED")
        self.wait_commit(w);need(self.run.start()["ready"],"CONTINUATION_REJOIN")
        oldseal,first=self.wait_resolution(sid,ordinary=(w,),empty=("Superseded",))
        need(oldseal["payment_sha256"]==C.digest(oldbytes) and oldseal["recovery_tx_id_hex"]==oldr,"OLD_CHILD_BYTES_RETAINED")
        self.fixture("scan",wallet="continuation",required_transactions=[w],forbidden_transactions=[p,oldr],expected_spendable=0,expected_pending=40,**first)
        self.fixture("refuse-spend",wallet="continuation",recipient="continuation-recipient",expected_spendable=0,**first)
        continued,newpath=self.fixture("recovery",wallet="continuation",tx_id_hex=p,**first)
        newr=continued["tx_id_hex"];need(newr!=oldr,"GENUINE_CHILD_CONTINUATION")
        newseal=self.request(1,"submit_recovery",payment_b64=base64.b64encode(C.read(newpath.with_suffix(".payment.bin"),10000)).decode());self.wait_seal(newseal["seal_id_hex"])
        self.resolve_drivers(newseal["seal_id_hex"])
        self.wait_commit(newr);_,second=self.wait_resolution(newseal["seal_id_hex"],recovery=newr)
        self.fixture("scan",wallet="continuation",tx_id_hex=p,expected_state="Recovered",required_transactions=[w,newr],forbidden_transactions=[p,oldr],expected_spendable=39,**second)
        spend,path=self.fixture("prepare",wallet="continuation",recipient="continuation-recipient",amount=38,**second)
        self.request(1,"submit_payment",payment_b64=base64.b64encode(C.read(path.with_suffix(".payment.bin"),10000)).decode());self.wait_commit(spend["tx_id_hex"])
        terminal=self.history();self.fixture("scan",wallet="continuation-recipient",required_transactions=[w,newr,spend["tx_id_hex"]],forbidden_transactions=[p,oldr],expected_spendable=97,**terminal)
        redelivery=self.obsolete_continuation_redelivery(p,ppath.with_suffix(".payment.bin"),oldr,oldbytes,sid,[w,newr,spend["tx_id_hex"]],terminal)
        self.scenarios["continuation"]=dict(status="PASS",original_tx_id_hex=p,original_partition="RESOLVED_BY_CONFLICT_AND_RECOVERY",winning_conflict_tx_id_hex=w,invalidated_recovery_tx_id_hex=oldr,recovery_tx_id_hex=newr,recovery_partition="COMMITTED",respend_tx_id_hex=spend["tx_id_hex"],old_child_retained=True,original_owned_survivor_resolved=True,distinct_committed_payments=3,obsolete_redelivery=redelivery)
    def obsolete_continuation_redelivery(self,p,payment,oldr,recovery,sid,monetary_ids,before):
        need(len(monetary_ids)==len(set(monetary_ids))==3 and p not in monetary_ids and oldr not in monetary_ids,"C06_THREE_DISTINCT_MONETARY_IDS")
        child_hash=C.digest(recovery)
        retained,_=self.fixture("seal",seal_id_hex=sid,**before)
        need(retained.get("resolve_applied") is True and retained.get("recovery_tx_id_hex")==oldr and retained.get("payment_sha256")==child_hash,"C06_TERMINAL_OLD_SEAL")
        fields,before_hash=signed_monetary_state(before)
        previous=sum(row.get("distinct_committed_payments",1+(row["respend_tx_id_hex"] is not None)) for row in self.scenarios.values())
        need(retained["committed_payments"]==previous+3 and int(retained["committed_fees_atomic"])==previous+3 and int(fields["burned_atomic"])==previous+3,"C06_DISTINCT_THREE_PAYMENTS_AND_FEES")
        api=self.run.manifest["validators"][1]["api_address"]
        original=C.post(api,dict(operation="submit_payment",payment_b64=base64.b64encode(C.read(payment,10000)).decode()));C.result_value(original)
        need(original["ok"] is False and original["code"]=="ALREADY_CHECKPOINTED","C06_OLD_ORIGINAL_SPENT_REFUSAL")
        child=C.post(api,dict(operation="submit_recovery",payment_b64=base64.b64encode(C.read(recovery,10000)).decode()));value=C.result_value(child)
        # Production deliberately returns the exact retained Seal before spent
        # validation. This is idempotent control retention, without a receipt.
        need(child["ok"] is True and value.get("status")=="SEALED" and value.get("tx_id_hex")==oldr and value.get("seal_id_hex")==sid and value.get("seal_height")==retained["first_height"] and value.get("receipt_available") is False,"C06_OLD_CHILD_EXACT_IDEMPOTENT_SEAL")
        self.failure_stage="C06_REDELIVERY"
        resolver_codes=[];resolver_deadline=time.monotonic()+self.remaining(35)
        while True:
            available=min(20,self.remaining(20),resolver_deadline-time.monotonic());need(available>0,"C06_OLD_RESOLVER_DEADLINE")
            resolver=C.post(api,dict(operation="resolve_recovery",seal_id_hex=sid),timeout=available);C.result_value(resolver)
            need(resolver["ok"] is False and resolver["code"] in ("BUSY","UNAVAILABLE"),"C06_OLD_TERMINAL_RESOLVER_REFUSAL")
            resolver_codes.append(resolver["code"])
            if resolver["code"]=="UNAVAILABLE":break
            time.sleep(min(.2,max(0,resolver_deadline-time.monotonic())))
        after=self.history();after_fields,after_hash=signed_monetary_state(after)
        observed,_=self.fixture("seal",seal_id_hex=sid,**after)
        need(after_fields==fields and after_hash==before_hash and observed["committed_payments"]==retained["committed_payments"] and observed["committed_fees_atomic"]==retained["committed_fees_atomic"] and observed["payment_sha256"]==child_hash and C.digest(recovery)==child_hash,"C06_SIGNED_MONETARY_UNCHANGED")
        self.fixture("scan",wallet="continuation",required_transactions=monetary_ids,forbidden_transactions=[p,oldr],expected_spendable=0,expected_pending=0,**after)
        self.fixture("scan",wallet="continuation-recipient",required_transactions=monetary_ids,forbidden_transactions=[p,oldr],expected_spendable=97,**after)
        evidence=dict(old_original_refusal="ALREADY_CHECKPOINTED",old_child_result="EXACT_RETAINED_IDEMPOTENT_SEALED_NO_RECEIPT",old_terminal_resolver_refusal="UNAVAILABLE",observed_resolver_codes=resolver_codes,old_child_payment_sha256=child_hash,distinct_continuation_monetary_ids=monetary_ids,distinct_continuation_payments=3,distinct_continuation_fees_atomic="3",signed_monetary_state_sha256_before=before_hash,signed_monetary_state_sha256_after=after_hash,signed_monetary_state_unchanged=True,all_original_signed_replays=4)
        C.new(self.directory/(self.label("obsolete-redelivery")+".json"),evidence)
        return evidence
    def certify_ordinary(self,tx,payment):
        reserve,rcpath=self.delivery(1,payment,tx,(1,2,3),collect=True)
        need(reserve["votes"]==3,"OVERLAP_ADMITTED_RESERVE_QUORUM")
        publish,pcpath=self.delivery(2,payment,tx,(1,2,3),certificate=rcpath.with_suffix(".certificate.bin"),collect=True)
        need(publish["votes"]==3,"OVERLAP_GENUINE_PUBLISH_QUORUM")
        self.fixture("receipt",payment=str(payment),reserve=str(rcpath.with_suffix(".certificate.bin")),publish=str(pcpath.with_suffix(".certificate.bin")))
    def queue_seal(self,recovery):
        # Pin one exact native R body. Every live engine-backed proposer gets
        # the identical Seal entry before the checkpoint barrier is healed.
        body=base64.b64encode(C.read(recovery,10000)).decode()
        encoded,path=self.fixture("seal-entry",payment=str(recovery));entry=C.read(path.with_suffix(".seal-entry.bin"),16384)
        sid=encoded.get("seal_id_hex")
        need(C.HEX.fullmatch(sid or "") and C.digest(recovery)==encoded.get("payment_sha256") and C.digest(path.with_suffix(".seal-entry.bin"))==encoded.get("entry_sha256"),"EXACT_RUST_SEAL_ENTRY_PIN")
        for index in ((1,2,3) if self.n==4 else tuple(range(1,7))):
            if self.exact_mempool_entry(index,entry):continue
            envelope=C.post(self.run.manifest["validators"][index]["api_address"],dict(operation="submit_recovery",payment_b64=body));row=C.result_value(envelope)
            if envelope["ok"]:
                need(row.get("receipt_available") is False and row.get("seal_id_hex")==sid,"EXACT_DUPLICATE_SEAL_ID")
            else:
                need(self.exact_mempool_entry(index,entry),"SEAL_API_REFUSED_WITHOUT_EXACT_MEMPOOL_ENTRY")
        return dict(seal_id_hex=sid,receipt_available=False)
    def exact_mempool_entry(self,index,entry):
        # Actual pinned Comet v0.38.26 route returns at most limit transactions.
        # This is availability evidence only; signed Seal/Resolve remains required.
        address=self.run.manifest["validators"][index]["engine_rpc"]
        need(C.re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}",address) and int(address.rsplit(":",1)[1])<65536,"MEMPOOL_RPC_LOOPBACK")
        request=C.urllib.request.Request("http://"+address+"/unconfirmed_txs?limit=100",method="GET")
        with C.OPENER.open(request,timeout=2) as response:raw=response.read(8*1024*1024+1)
        need(len(raw)<=8*1024*1024,"MEMPOOL_RPC_RESPONSE_BOUND")
        envelope=json.loads(raw,object_pairs_hook=self.lab.pairs)
        need(type(envelope) is dict and envelope.get("jsonrpc")=="2.0" and "error" not in envelope and type(envelope.get("result")) is dict,"MEMPOOL_RPC_ENVELOPE")
        result=envelope["result"]
        def counter(name,maximum):
            value=result.get(name)
            need(type(value) in (int,str) and C.re.fullmatch(r"0|[1-9][0-9]{0,17}",str(value)),"MEMPOOL_RPC_COUNTER")
            number=int(value);need(number<=maximum,"MEMPOOL_RPC_COUNTER_BOUND");return number
        count=counter("n_txs",100);total=counter("total",100);counter("total_bytes",32*1024*1024)
        rows=result.get("txs")
        if rows is None and count==0:rows=[]
        need(type(rows) is list and len(rows)==count and count<=total,"MEMPOOL_RPC_TRANSACTION_COUNT")
        present=False
        for row in rows:
            need(type(row) is str and len(row)<=2*1024*1024,"MEMPOOL_RPC_TRANSACTION_BOUND")
            try:transaction=base64.b64decode(row,validate=True)
            except ValueError:raise Refused("MEMPOOL_RPC_TRANSACTION_ENCODING") from None
            need(base64.b64encode(transaction).decode()==row,"MEMPOOL_RPC_TRANSACTION_ENCODING")
            present=present or transaction==entry
        return present
    def resolve_drivers(self,sid,indices=(1,2)):
        self.failure_stage="RESOLVE_DRIVER"
        for index in indices:
            envelope=C.post(self.run.manifest["validators"][index]["api_address"],dict(operation="resolve_recovery",seal_id_hex=sid));checked_resolver_envelope(envelope)
    def wait_resolution(self,sid,ordinary=(),recovery=None,empty=()):
        deadline=time.monotonic()+self.remaining(240)
        while time.monotonic()<deadline:
            self.resolve_drivers(sid)
            history=self.history();decision,_=self.fixture("seal",seal_id_hex=sid,**history)
            if decision.get("resolve_applied") is True:
                selected=decision.get("selected");disposition=decision.get("disposition")
                need(type(selected) is list and len(selected)==len(set(selected)),"SIGNED_RESOLVE_SELECTION_SHAPE")
                ordinary_selected=disposition=="OrdinarySelected" and bool(selected) and set(selected)<=set(ordinary)
                recovery_selected=disposition=="RecoverySelected" and recovery is not None and selected==[recovery]
                terminal_empty=disposition in empty and selected==[]
                need(ordinary_selected or recovery_selected or terminal_empty,"SIGNED_RESOLVE_EXPECTED_TERMINAL_DISPOSITION")
                return decision,history
            time.sleep(.5)
        raise Refused("SIGNED_RESOLVE_CONTROL_COMPLETION_DEADLINE")
    def queued_overlap_seal(self,recovery,wallet,refusal_amount=1,spendable=0):
        seal=self.queue_seal(recovery)
        sid=seal["seal_id_hex"]
        envelope=C.post(self.run.manifest["validators"][1]["api_address"],dict(operation="get_recovery_report",seal_id_hex=sid));C.result_value(envelope)
        need(envelope["ok"] is False and envelope["code"]=="NOT_FOUND","OVERLAP_SEAL_HELD_BEFORE_HEAL")
        self.fixture("refuse-spend",wallet=wallet,recipient=wallet+"-recipient",amount=refusal_amount,expected_spendable=spendable)
        self.heal_checkpoint();self.wait_seal(sid);self.resolve_drivers(sid)
        return sid
    def extension_case(self):
        need(self.n==4,"EXTENSION_N4")
        self.fixture("fork",wallet="extension",expected_initial_notes=[60,40,50])
        self.hold_checkpoint()
        original,ppath=self.fixture("prepare",wallet="extension",recipient="extension-recipient",amount=99,expected_initial_notes=[60,40,50],expected_post_spendable=50,expected_post_pending=100)
        p=original["tx_id_hex"];pbytes=ppath.with_suffix(".payment.bin")
        old,rpath=self.fixture("recovery",wallet="extension",tx_id_hex=p)
        oldr=old["tx_id_hex"];oldbytes=rpath.with_suffix(".payment.bin")
        winner,wpath=self.fixture("prepare",wallet="extension-fork",recipient="extension-recipient",amount=59,expected_initial_notes=[60,40,50],expected_post_spendable=90,expected_post_pending=60)
        w=winner["tx_id_hex"];wbytes=wpath.with_suffix(".payment.bin")
        independent,qpath=self.fixture("prepare",wallet="extension-fork",recipient="extension-recipient",amount=89,expected_spendable=90,expected_pending=60,expected_post_spendable=0,expected_post_pending=150)
        q=independent["tx_id_hex"];qbytes=qpath.with_suffix(".payment.bin")
        for left,right,count in ((pbytes,oldbytes,2),(pbytes,wbytes,1),(pbytes,qbytes,1),(wbytes,qbytes,0)):
            self.fixture("overlap",payments=[str(left),str(right)],expected_overlap=count)
        # P and Q have native proofs but no Reserve intent. W(A) alone has RC/PC.
        self.certify_ordinary(w,wbytes)
        sid=self.queued_overlap_seal(oldbytes,"extension",refusal_amount=51,spendable=50)
        self.wait_commit(w);need(self.run.start()["ready"],"EXTENSION_FIRST_REJOIN")
        retained,first=self.wait_resolution(sid,ordinary=(w,),empty=("Superseded",))
        need(retained["payment_sha256"]==C.digest(oldbytes) and retained["recovery_tx_id_hex"]==oldr,"EXTENSION_OLD_CHILD_RETAINED")
        self.fixture("scan",wallet="extension",required_transactions=[w],forbidden_transactions=[p,q,oldr],expected_spendable=50,expected_pending=40,**first)
        self.fixture("refuse-spend",wallet="extension",recipient="extension-recipient",amount=51,expected_spendable=50,expected_pending=40,**first)
        # Q(B,C) was independently prepared before W committed. Its retained
        # original wallet now prepares one legitimate own-scope recovery child.
        successor,newpath=self.fixture("recovery",wallet="extension-fork",tx_id_hex=q,expected_spendable=0,expected_pending=90,**first)
        newr=successor["tx_id_hex"];newbytes=newpath.with_suffix(".payment.bin")
        need(newr!=oldr,"EXTENSION_DISTINCT_OWNED_CHILD")
        self.fixture("overlap",payments=[str(qbytes),str(newbytes)],expected_overlap=2,**first)
        self.fixture("overlap",payments=[str(oldbytes),str(newbytes)],expected_overlap=1,**first)
        nextseal=self.request(1,"submit_recovery",payment_b64=base64.b64encode(C.read(newbytes,10000)).decode());nextsid=nextseal["seal_id_hex"]
        need(nextseal["receipt_available"] is False,"EXTENSION_CHILD_NO_FAST_FINALITY")
        self.wait_seal(nextsid);self.resolve_drivers(nextsid);self.wait_commit(newr)
        resolved,second=self.wait_resolution(nextsid,recovery=newr)
        need(resolved["resolve_applied"] and newr in resolved["selected"],"EXTENSION_SIGNED_RESOLVE")
        self.fixture("scan",wallet="extension",tx_id_hex=p,expected_state="Conflicted",required_transactions=[w,newr],forbidden_transactions=[p,q,oldr],expected_spendable=89,expected_pending=0,**second)
        spend,path=self.fixture("prepare",wallet="extension",recipient="extension-recipient",amount=88,**second)
        self.request(1,"submit_payment",payment_b64=base64.b64encode(C.read(path.with_suffix(".payment.bin"),10000)).decode());self.wait_commit(spend["tx_id_hex"])
        terminal=self.history();self.fixture("scan",wallet="extension-recipient",required_transactions=[w,newr,spend["tx_id_hex"]],forbidden_transactions=[p,q,oldr],expected_spendable=147,**terminal)
        oldterminal,_=self.fixture("seal",seal_id_hex=sid,**terminal)
        need(oldterminal["payment_sha256"]==C.digest(oldbytes) and oldterminal["recovery_tx_id_hex"]==oldr,"EXTENSION_TERMINAL_OLD_CHILD_RETAINED")
        self.scenarios["extension"]=dict(status="PASS",original_tx_id_hex=p,original_partition="TERMINAL_CONFLICTED_ALL_ORIGINAL_OWNED_INPUTS_CONSUMED",independently_prepared_tx_id_hex=q,winning_conflict_tx_id_hex=w,invalidated_recovery_tx_id_hex=oldr,recovery_tx_id_hex=newr,recovery_partition="COMMITTED",respend_tx_id_hex=spend["tx_id_hex"],old_child_retained=True,legitimate_new_owned_scope=True,distinct_committed_payments=3)
    def withheld_case(self):
        need(self.n==4,"WITHHELD_N4")
        self.fixture("fork",wallet="withheld",expected_initial_notes=[60,40])
        self.hold_checkpoint()
        original,ppath=self.fixture("prepare",wallet="withheld",recipient="withheld-recipient",amount=99,expected_initial_notes=[60,40],expected_post_spendable=0,expected_post_pending=100)
        p=original["tx_id_hex"];pbytes=ppath.with_suffix(".payment.bin")
        old,rpath=self.fixture("recovery",wallet="withheld",tx_id_hex=p)
        oldr=old["tx_id_hex"];oldbytes=rpath.with_suffix(".payment.bin")
        winner,wpath=self.fixture("prepare",wallet="withheld-fork",recipient="withheld-recipient",amount=59,expected_initial_notes=[60,40],expected_post_spendable=40,expected_post_pending=60)
        w=winner["tx_id_hex"];wbytes=wpath.with_suffix(".payment.bin")
        hidden,tpath=self.fixture("prepare",wallet="withheld-fork",recipient="withheld-recipient",amount=39,expected_spendable=40,expected_pending=60,expected_post_spendable=0,expected_post_pending=100)
        t=hidden["tx_id_hex"];tbytes=tpath.with_suffix(".payment.bin")
        for left,right,count in ((pbytes,oldbytes,2),(pbytes,wbytes,1),(pbytes,tbytes,1),(wbytes,tbytes,0)):
            self.fixture("overlap",payments=[str(left),str(right)],expected_overlap=count)
        # Two disjoint genuine RC/PC roots are reachable. The fixture initially
        # withholds T's assembled receipt; publication peers can reconstruct it.
        self.certify_ordinary(w,wbytes);self.certify_ordinary(t,tbytes)
        sid=self.queued_overlap_seal(oldbytes,"withheld")
        self.wait_commit(w);self.wait_commit(t);need(self.run.start()["ready"],"WITHHELD_COMPATIBLE_REJOIN")
        retained,terminal=self.wait_resolution(sid,ordinary=(w,t),empty=("AlreadyConsumed",))
        need(retained["payment_sha256"]==C.digest(oldbytes) and retained["recovery_tx_id_hex"]==oldr,"WITHHELD_OLD_CHILD_RETAINED")
        self.fixture("scan",wallet="withheld",tx_id_hex=p,expected_state="Conflicted",required_transactions=[w,t],forbidden_transactions=[p,oldr],expected_spendable=0,expected_pending=0,**terminal)
        self.fixture("refuse-spend",wallet="withheld",recipient="withheld-recipient",expected_spendable=0,**terminal)
        self.fixture("scan",wallet="withheld-recipient",required_transactions=[w,t],forbidden_transactions=[p,oldr],expected_spendable=98,**terminal)
        self.scenarios["withheld"]=dict(status="PASS",original_tx_id_hex=p,original_partition="TERMINAL_CONFLICTED_TWO_PROTECTED_ORDINARY_PAYMENTS",winning_conflict_tx_id_hex=w,initially_fixture_withheld_tx_id_hex=t,withholding_scope="assembled final receipt initially held only in fixture; genuine publication peers may independently reconstruct",invalidated_recovery_tx_id_hex=oldr,recovery_partition="NOT_COMMITTED_TWO_DISJOINT_ORDINARY_PAYMENTS_PROTECTED",respend_tx_id_hex=None,old_child_retained=True,distinct_committed_payments=2)
    def survivor_resolution(self,sid,recovery_tx,recovery):
        """C07: genuine three-replica replay while original driver1 stays absent."""
        self.failure_stage="SURVIVOR_SIGNED_REPLAY"
        indices=(0,2,3);records=self.run.processes();owned=[];lost=[]
        for index in indices:
            for kind in ("node","engine"):
                record=self.run.latest(records,self.run.manifest["validators"][index]["operator_id"],kind)
                need(record is not None,"SURVIVOR_OWNED_RECORD");owned.append(record)
        for kind in ("node","engine"):
            record=self.run.latest(records,self.run.manifest["validators"][1]["operator_id"],kind)
            need(record is not None,"SURVIVOR_LOST_DRIVER_RECORD");lost.append(record)
        absence_checks=0
        def ownership():
            nonlocal absence_checks
            for record in owned:need(self.run.check_process(record),"SURVIVOR_ORIGINAL_PROCESS_EXITED")
            latest=self.run.processes()
            for record in lost:
                need(not self.run.check_process(record),"SURVIVOR_LOST_DRIVER_RESTORED_EARLY")
                current=self.run.latest(latest,record["operator"],record["kind"])
                need(current is not None and not self.run.check_process(current),"SURVIVOR_LOST_DRIVER_RESTORED_EARLY")
            absence_checks+=1
        deadline=time.monotonic()+self.remaining(240)
        def bounded(cap):
            remaining=min(self.remaining(cap),deadline-time.monotonic());need(remaining>0,"SURVIVOR_SIGNED_RESOLVE_DEADLINE");return remaining
        while time.monotonic()<deadline:
            ownership();heights=[]
            for index in indices:
                health=C.result_value(C.post(self.run.manifest["validators"][index]["api_address"],dict(operation="get_health"),timeout=bounded(5)))
                need(health.get("ready") is True and health.get("signing_halted") is False and health.get("config_hash_hex")==self.run.manifest["config_hash_hex"] and health.get("profile_id_hex")==self.run.manifest["profile_id_hex"] and type(health.get("height")) is int and 1<=health["height"]<=4096,"SURVIVOR_READY_CONTEXT")
                heights.append(health["height"])
            height=min(heights);directory=C.directory(self.directory/self.label("signed-survivors"));summaries=[]
            for index in indices:
                operator=self.run.manifest["validators"][index];export=C.directory(directory/operator["operator_id"]);total=0;checkpoint=None
                for current in range(1,height+1):
                    ownership()
                    checkpoint=C.result_value(C.post(operator["api_address"],dict(operation="get_checkpoint",height=current),timeout=bounded(5)))
                    need(checkpoint.get("height")==current,"SURVIVOR_CHECKPOINT_SEQUENCE");combined=0
                    for field,name,bound in (("block_json_b64",f"block-{current}.json",self.lab.MAX_BLOCK_JSON),("commit_json_b64",f"commit-{current}.json",4*1024*1024)):
                        text=checkpoint.get(field);need(type(text) is str and len(text)<=2*bound,"SURVIVOR_CHECKPOINT_RESPONSE_BOUND")
                        try:raw=base64.b64decode(text,validate=True)
                        except ValueError:raise Refused("SURVIVOR_CHECKPOINT_ENCODING") from None
                        total+=len(raw);combined+=len(raw)
                        need(len(raw)<=bound and combined<=self.lab.MAX_CHECKPOINT_JSON and total<=self.lab.MAX_FULL_HISTORY,"SURVIVOR_HISTORY_BYTE_BOUND")
                        C.new(export/name,raw)
                binding=self.run.manifest["binaries"]["generator"];binary=self.run.path/binding["file"]
                need(C.digest(binary)==binding["sha256"],"SURVIVOR_PINNED_REPLAYER")
                summary=C.command([str(binary),"__replay",str(self.run.path),str(export),str(height)],self.logs,self.label("survivor-replay-"+operator["operator_id"]),bounded(300),self.commands)
                ownership()
                need(all(type(summary.get(name)) is str and C.HEX.fullmatch(summary[name]) for name in ("state_hash_hex","root_hex","native_tip_hex")) and type(summary.get("tree_size")) is int and summary["tree_size"]>=0 and summary.get("verified_blocks")==height and summary.get("engine_genesis_sha256")==self.run.manifest["engine_genesis_sha256"],"SURVIVOR_SIGNED_REPLAY_SHAPE")
                need(summary.get("status")=="VERIFIED_SIGNED_FULL_REPLAY" and summary.get("height")==height and all(summary.get(name)==checkpoint["replay"].get(name) for name in ("state_hash_hex","root_hex","tree_size")) and summary.get("native_tip_hex")==checkpoint["replay"].get("engine_block_hash_hex"),"SURVIVOR_SIGNED_REPLAY_NODE_DISAGREEMENT")
                summaries.append(summary)
            need(all(summary==summaries[0] for summary in summaries),"SURVIVOR_CROSS_REPLAY_DISAGREEMENT")
            history=dict(history=str(directory/"v000"),height=height)
            decision,_=self.fixture("seal",_timeout_cap=bounded(300),seal_id_hex=sid,**history);bounded(1);ownership()
            C.new(directory/"result.json",dict(status="PASS",validators=3,original_indices=list(indices),height=height,verified=summaries[0],original_driver1_absent=True,driver1_absence_checks=absence_checks,monetary_authority="native signed checkpoint replay"))
            if decision.get("resolve_applied") is True:
                need(decision.get("disposition")=="RecoverySelected" and decision.get("selected")==[recovery_tx] and decision.get("recovery_tx_id_hex")==recovery_tx and decision.get("payment_sha256")==C.digest(recovery),"SURVIVOR_SIGNED_EXACT_TERMINAL_RECOVERY")
                C.new(self.directory/"driver-loss-signed-finality.json",dict(status="PASS",original_indices=list(indices),original_driver1_absent=True,driver1_absence_checks=absence_checks,seal_id_hex=sid,recovery_tx_id_hex=recovery_tx,height=height,signed_history=str(directory.relative_to(self.run.path)),state_hash_hex=summaries[0]["state_hash_hex"],no_initializer=True))
                return history
            time.sleep(min(.5,bounded(.5)))
        raise Refused("SURVIVOR_SIGNED_RESOLVE_DEADLINE")
    def resumed_heal(self):
        # This is the sole documented interruption point; never prepare a new R.
        self.failure_stage="RETAINED_CONTINUATION"
        p,r,sid=(self.resume[name] for name in ("tx_id_hex","recovery_tx_id_hex","seal_id_hex"))
        recovery=Path(self.resume["recovery_payment"])
        self.restart_survivors()
        self.wait_seal(sid,index=0)
        self.resolve_drivers(sid,indices=(0,2,3))
        self.wait_commit(r,index=2)
        self.survivor_resolution(sid,r,recovery)
        need(self.run.start()["ready"],"RETAINED_ORIGINAL_DRIVER_REJOIN")
        decision,selected=self.wait_resolution(sid,recovery=r)
        need(decision.get("recovery_tx_id_hex")==r and decision.get("payment_sha256")==C.digest(recovery),"RETAINED_SIGNED_EXACT_RECOVERY")
        self.fixture("scan",wallet="heal",required_transactions=[r],forbidden_transactions=[p],**selected)
        successor,path=self.fixture("prepare",wallet="heal",recipient="heal-recipient",amount=99,**selected)
        self.request(1,"submit_payment",payment_b64=base64.b64encode(C.read(path.with_suffix(".payment.bin"),10000)).decode())
        self.wait_commit(successor["tx_id_hex"])
        terminal=self.history()
        self.fixture("scan",wallet="heal-recipient",required_transactions=[successor["tx_id_hex"]],expected_spendable=99,**terminal)
        self.heal_cli_pass(p,r,sid,recovery,terminal=True)
        self.scenarios["heal"]=dict(status="PASS",selected_outcome="recovery_then_genuine_respend",signed_replays=4,quorum=3,initial_unavailable=1,driver_loss_after_seal=True,control_records_not_payments=True,original_tx_id_hex=p,original_partition="RESOLVED_BY_RECOVERY",recovery_tx_id_hex=r,recovery_partition="COMMITTED",respend_tx_id_hex=successor["tx_id_hex"],retained_continuation=True)
    def check_preserved_attachment(self):
        for relative,expected in self.resume["preserved_files_sha256"].items():
            need(C.digest(self.run.path/relative)==expected,"CONTINUATION_ORIGINAL_EVIDENCE_CHANGED")
    def execute(self):
        planned=["race","heal","hidden","late","continuation","extension","withheld"] if self.n==4 else ["race"]
        result=dict(schema="cec-recovery-convergence-native-v2",suite=f"n{self.n}",status="RUNNING",scenarios=self.scenarios,planned_native_cases=planned,missing_cases={key:dict(status="NOT_IMPLEMENTED",reason=value) for key,value in MISSING.items()},state_retained=True)
        resume=getattr(self,"resume",None)
        if resume:
            result.update(no_initializer=True,continuation=resume.get("continuation",1),prior_result_sha256=resume["original_result_sha256"],prior_result_status="FAIL")
            self.scenarios["race"]=dict(resume["original_race"],retained_prior_result_sha256=resume["original_result_sha256"])
            if resume.get("continuation")==2:result.update(previous_continuation_result_sha256=resume["previous_continuation_result_sha256"],final_retained_continuation=True)
        try:
            if resume:
                self.check_preserved_attachment();self.resumed_heal()
            else:
                need(self.run.start()["ready"],"INITIAL_READY");self.fixture("context")
                self.recovery_case("race",publish_signers=2 if self.n==4 else 4)
                if self.n==4:self.recovery_case("heal",lose_driver=True)
            if self.n==4:
                self.recovery_case("hidden",publish_signers=3,hidden=True)
                self.recovery_case("late",publish_signers=3,late=True)
                self.continuation_case()
                self.extension_case()
                self.withheld_case()
            final_history=self.history();accounting,_=self.fixture("context",**final_history)
            expected_payments=sum(row.get("distinct_committed_payments",1+(row["respend_tx_id_hex"] is not None)) for row in self.scenarios.values())
            need(accounting["committed_payments"]==expected_payments and int(accounting["committed_fees_atomic"])==expected_payments,"DISTINCT_MONETARY_AND_FEE_ACCOUNTING")
            if resume:need(expected_payments==13,"RETAINED_THIRTEEN_DISTINCT_PAYMENTS")
            result["accounting"]=dict(distinct_committed_payments=expected_payments,committed_fees_atomic=accounting["committed_fees_atomic"],replicas_not_payments=True,seal_resolve_controls_not_payments=True)
            if resume:result["accounting"]["funded_atomic"]="754"
            result["status"]="PARTIAL_NATIVE"
        except BaseException as error:
            result["status"]="FAIL";result["error"]=str(error) if isinstance(error,Refused) else "CONTROLLER_FAILURE"
            result["diagnostic"]=failure_diagnostic(error,getattr(self,"failure_stage","CONTROLLER"))
        finally:
            try:self.run.stop();C.reap_daemons(self.run);result["owned_cleanup"]=True
            except BaseException:result["status"]="FAIL";result["cleanup_error"]="OWNED_CLEANUP_INCOMPLETE"
            finally:
                if self.proxies is not None:
                    try:result["native_proxy_counters"]=self.proxies.snapshot();self.proxies.close();result["native_proxy_closed"]=True
                    except BaseException:result["status"]="FAIL";result["cleanup_error"]="NATIVE_PROXY_CLEANUP_INCOMPLETE"
            if resume:
                try:self.check_preserved_attachment();result["original_pins_and_failed_evidence_preserved"]=True
                except BaseException:result["status"]="FAIL";result["preservation_error"]="CONTINUATION_ORIGINAL_EVIDENCE_CHANGED"
            result["commands"]=self.commands;C.new(self.directory/"result.json",result)
        return result

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--runtime-build",required=True);parser.add_argument("--auxiliary-build",required=True);parser.add_argument("--run",type=Path,required=True);parser.add_argument("--suite",choices=("n4","n9"),required=True);parser.add_argument("--attempt-ledger",type=Path,required=True);parser.add_argument("--repair-of",type=int);parser.add_argument("--hypothesis");parser.add_argument("--preflight-only",action="store_true");parser.add_argument("--inner-parent-netns");parser.add_argument("--continue-after-driver-loss",action="store_true");parser.add_argument("--continuation-ordinal",type=int,choices=(1,2))
    args=parser.parse_args();os.umask(0o077);n=int(args.suite[1:]);run=args.run.absolute();ordinal=args.continuation_ordinal or 1
    need(args.continue_after_driver_loss or args.continuation_ordinal is None,"CONTINUATION_ORDINAL_REQUIRES_MODE")
    if args.continue_after_driver_loss:continuation_scope(run,args.suite,args.repair_of,args.hypothesis,ordinal)
    else:need(run.resolve().is_relative_to(ROOT/".local") and not run.exists(),"NEW_PRIVATE_RUN_REQUIRED")
    plan=ROOT/f"crates/cec-lab/examples/recovery-convergence-{args.suite}-plan.json";plan_preflight(json.loads(plan.read_bytes()),n)
    store,selected,extra=select_builds(args.runtime_build,args.auxiliary_build)
    label_base=run.name+(f"-continuation-{ordinal:02}" if args.continue_after_driver_loss else "")
    logs=run.parent;logs.mkdir(mode=0o700,parents=True,exist_ok=True);C.private(logs,True);records=[]
    row=extra["roles"]["recovery_convergence_fixture"];fixture=store.verify(row["sha256"],row["bytes"])
    preflight=C.command([str(fixture),"--preflight"],logs,label_base+"-schema-preflight"+("-qualification" if args.preflight_only else "-launch")+("-inner" if args.inner_parent_netns else ""),30,records)
    need(preflight.get("api_schema_checked") is True and preflight.get("api_admission_budget_checked") is True and preflight.get("generator_plan_schema_checked") is True and preflight.get("native_initialized") is False,"COMPILED_API_PLAN_PREFLIGHT")
    if args.continue_after_driver_loss:
        lab=C.module(ROOT/"scripts/cec-lab","recovery_v2_retained_lab")
        retained=lab.Run(run);resume=continuation_preflight(retained,args.runtime_build,selected,extra,ordinal)
        preflight.update(retained_continuation_checked=True,no_initializer=True)
    if args.preflight_only:print(json.dumps(preflight));return 0
    if args.inner_parent_netns is None:
        C.host_preflight();need(C.ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0)==0,"OUTER_CHILD_SUBREAPER");parent=os.stat("/proc/self/ns/net")
        argv=["unshare","--user","--map-current-user","--keep-caps","--net",sys.executable,"-B",str(Path(__file__).resolve()),"--runtime-build",args.runtime_build,"--auxiliary-build",args.auxiliary_build,"--run",str(run),"--suite",args.suite,"--attempt-ledger",str(args.attempt_ledger.absolute()),"--inner-parent-netns",f"{parent.st_dev}:{parent.st_ino}"]
        if args.continue_after_driver_loss:argv += ["--continue-after-driver-loss","--continuation-ordinal",str(ordinal)]
        if args.repair_of is not None:argv += ["--repair-of",str(args.repair_of),"--hypothesis",args.hypothesis or ""]
        try:C.command(argv,logs,label_base+"-launcher",C.WHOLE_SECONDS,records,cleanup_grace=120)
        finally:
            if (run/"manifest.json").exists():
                owned=C.module(ROOT/"scripts/cec-lab","recovery_outer_cleanup").Run(run);owned.stop();C.reap_daemons(owned)
            C.new(logs/(label_base+"-launcher-receipt.json"),dict(commands=records,state_retained=True))
        return 0
    C.namespace_setup(args.inner_parent_netns);lab=C.module(ROOT/"scripts/cec-lab","recovery_v2_lab")
    def interrupted(_signum,_frame):raise Refused("SUPERVISOR_INTERRUPTED")
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    need(args.attempt_ledger.absolute().resolve().is_relative_to(ROOT/".local"),"GOAL_ATTEMPT_LEDGER_SCOPE")
    if args.continue_after_driver_loss:
        # A separate one-use goal ledger never spends or rewrites initializer authority.
        retained=lab.Run(run);resume=continuation_preflight(retained,args.runtime_build,selected,extra,ordinal)
        record_continuation(run.parent/"native-continuations.jsonl",run,args.runtime_build,args.auxiliary_build,resume)
        experiment=Experiment(retained,lab,extra,store,n,resume=resume)
        result=experiment.execute();print(json.dumps({key:result[key] for key in ("schema","status","scenarios","missing_cases","state_retained","no_initializer")}));return 0 if result["status"]=="PARTIAL_NATIVE" else 1
    attempt=record_initializer(args.attempt_ledger.absolute(),args.suite,run,args.repair_of,args.hypothesis)
    init_argv=[sys.executable,"-B",str(ROOT/"scripts/cec-lab"),"init","--artifact-build",args.runtime_build,"--input",str(plan),"--run",str(run)]
    if n==4:init_argv.append("--native-peer-proxies")
    C.command(init_argv,logs,run.name+"-initializer",C.INIT_SECONDS,records)
    result=Experiment(lab.Run(run),lab,extra,store,n).execute();print(json.dumps({key:result[key] for key in ("schema","status","scenarios","missing_cases","state_retained")}));return 0 if result["status"]=="PARTIAL_NATIVE" else 1

if __name__=="__main__":
    try:exit_code=main()
    except SystemExit:raise
    except BaseException as error:
        print(json.dumps(dict(status="FAIL",error=str(error) if isinstance(error,Refused) else "CONTROLLER_FAILURE",diagnostic=failure_diagnostic(error))),file=sys.stderr);exit_code=1
    sys.exit(exit_code)
