#!/usr/bin/env python3
"""One prospectively debited retained n9/v0 two-payment lifecycle; no initializer.

The genuine Rust actor owns wallet authority. This adapter coordinates the
maintained launcher, signed captures, bounded census and unconditional cleanup.
Private requests/linkage/observations never enter its finite stdout projection.
Original run images must match the current candidate and source closure. Old
runtime metadata may be inspected as DATA; it cannot select an executable.
"""
from __future__ import annotations
import argparse
import base64
from collections import Counter
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys
import time

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve()

def load(path, name):
    import importlib.machinery
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module

C = load(ROOT / "scripts/cec-llwr-benchmark-candidate.py", "llwr_pilot_maintained")
PREFIX = load(ROOT / "scripts/cec_llwr_prefix.py", "llwr_pilot_authenticated_prefix")
need, Refused, read, digest, atomic = C.need, C.Refused, C.read, C.digest, C.atomic
SCHEMA = "cec-llwr-two-payment-native-plan-v1"
RESULT = "cec-llwr-two-payment-native-result-v1"
ROLE = "llwr_runtime_benchmark"
ATTEMPT = "B1-N9-03-PILOT-cont03"
AUTHORIZATION_ID = "LLWR-CONT03-20261008"
ALLOWANCE_REFERENCE = ROOT / ".local/llwr-v1.0-20261005/two-payment-pilot-retry-20261008-01/attempt-ledger.final.json"
ALLOWANCE_SHA256 = "238250f967f660287fcac846f6b7087aec45044404c27eb3c2f2bf03071dc7eb"
PHASES = dict(startup_authentication_seconds=450, driver_seconds=1320, driver_supervision_cleanup_seconds=65,
              live_finalization_seconds=450, native_cleanup_seconds=100,
              controller_seconds=2400, offline_finalization_seconds=800,
              runner_cleanup_seconds=120, publication_seconds=30, absolute_seconds=3600)
HELPERS = tuple(dict.fromkeys((*C.HELPERS, "scripts/cec-llwr-benchmark-candidate.py",
    "scripts/cec-llwr-runner.py", "scripts/cec-llwr-native-finalizer.py",
    "scripts/cec-llwr-owned-supervisor.py", "scripts/cec-llwr-two-payment-pilot.py",
    "scripts/cec_llwr_prefix.py",
    "crates/cec-wallet/examples/llwr_pilot/lifecycle.rs",
    # Audit the historical bundle's unselected example claims explicitly too.
    "crates/cec-wallet/examples/llwr_runtime_recovery.rs",
    "crates/cec-wallet/examples/llwr_child_submit_loss.rs",
    "crates/cec-wallet/examples/llwr_submit_loss.rs",
    "crates/cec-network/examples/recovery_convergence_delivery.rs",
    "crates/cec-lab/examples/recovery_convergence_fixture.rs")))

def sources():
    return {**C.compiled_inventory(), **{name: digest(ROOT / name) for name in HELPERS}}

def environment():
    env = {k:v for k,v in os.environ.items() if k in {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR"}}
    env.update(CEC_LAB_REPOSITORY=str(ROOT), CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"),
               RAYON_NUM_THREADS="2", GOMAXPROCS="1", CEC_LLWR_ADMISSION_TIMING="1")
    return env

def checked_pin(row):
    need(type(row) is dict and set(row)=={"path","sha256"} and C.HEX.fullmatch(row["sha256"] or ""), "PILOT_PIN_SCHEMA")
    p=Path(row["path"])
    need(p.is_absolute() and p.resolve(strict=True)==p and digest(p)==row["sha256"], "PILOT_PIN_CHANGED")
    return p

def allowance_reference(value):
    pin=value.get("allowance_reference")
    need(pin==dict(path=str(ALLOWANCE_REFERENCE),sha256=ALLOWANCE_SHA256), "PILOT_ALLOWANCE_REFERENCE")
    return read(C.private(checked_pin(pin)))

def extension_authorization(value):
    pin=value.get("authorization_extension")
    auth=read(C.private(checked_pin(pin)))
    expected=dict(schema="cec-llwr-retained-extension-v1",authorization_id=AUTHORIZATION_ID,
        terminal_ledger=value["allowance_reference"],attempt_id=ATTEMPT,network_attempt_id="B1-N9-03",
        additional_fresh_initializations=0,additional_retained_continuations=1,
        **{k:value[k] for k in ("run_directory","run_id","manifest_sha256")})
    need(auth==expected,"PILOT_EXACT_EXTENSION_AUTHORIZATION")
    return auth

def ledger_check(value, ledger, plan_hash, charged, reference=None, authorization=None):
    need(value.get("attempt_id")==ATTEMPT, "PILOT_EXACT_ATTEMPT_ID")
    reference=allowance_reference(value) if reference is None else reference
    authorization=extension_authorization(value) if authorization is None else authorization
    for item,maximum in ((reference,28),(ledger,29)):
        need(item.get("goal")=="CEC-LLWR-v1.0" and item.get("schema")=="cec-llwr-run-ledger-v1", "PILOT_LEDGER_GOAL")
        rows=item.get("attempts")
        need(type(rows) is list and len(rows)<=maximum and all(type(r) is dict for r in rows), "PILOT_FINITE_LEDGER")
        ids=[r.get("attempt_id") for r in rows]
        need(all(type(x) is str and x for x in ids) and len(ids)==len(set(ids)), "PILOT_DUPLICATE_ATTEMPT")
    original=reference["attempts"]
    counts=Counter(r.get("kind") for r in original if r.get("budget_consumed",True))
    budget=reference.get("budget",{})
    need(counts["fresh_initialization"]==budget.get("fresh_initializations_consumed")==12
        and counts["retained_continuation"]==budget.get("retained_continuations_consumed")==16
        and budget.get("max_fresh_network_initializations")==12
        and budget.get("max_retained_network_continuations")==16
        and budget.get("fresh_initializations_limit")==12
        and budget.get("retained_continuations_limit")==16
        and ledger.get("budget")==budget, "PILOT_ALLOWANCE")
    old={r["attempt_id"]:r for r in original if r["attempt_id"] in
         ("B1-N9-03-PILOT-cont01","B1-N9-03-PILOT-cont02")}
    need(len(original)==28 and len(old)==2
        and all(r.get("end") is not None and r.get("budget_consumed") is True for r in old.values())
        and old["B1-N9-03-PILOT-cont01"].get("outcome")=="FAIL_PRE_WALLET_RETAINED_PREFIX_COMPARISON"
        and old["B1-N9-03-PILOT-cont02"].get("outcome")=="FAIL_PRE_WALLET_SUPERVISOR_TIMER_CONTRACT"
        and not any(r["attempt_id"]==ATTEMPT for r in original), "PILOT_TERMINAL_ORIGINAL_ALLOWANCE")
    rows=ledger["attempts"]
    need(rows[:28]==original, "PILOT_HISTORICAL_ROWS_CHANGED")
    debit=int(charged)
    expected={**authorization,"authorization_pin":value["authorization_extension"],
        "retained_continuations_consumed":debit,"remaining":1-debit,
        "lifetime_retained_continuations_consumed":16+debit}
    need(ledger.get("authorization_extension")==expected,"PILOT_EXTENSION_ACCOUNTING")
    matching=[r for r in rows if r.get("attempt_id")==ATTEMPT]
    if charged:
        need(len(rows)==29 and len(matching)==1, "PILOT_PRECHARGED_ROW_REQUIRED")
        r=matching[0]
        need(r.get("kind")=="retained_continuation" and r.get("budget_consumed") is True
            and r.get("end") is None and r.get("outcome")=="CONTINUATION_DECLARED"
            and r.get("authorization_id")==AUTHORIZATION_ID
            and r.get("network_attempt_id")=="B1-N9-03"
            and r.get("prospective_plan",{}).get("plan_sha256")==plan_hash
            and r.get("state_identity",{})=={k:value[k] for k in ("run_directory","run_id","manifest_sha256")},
            "PILOT_EXACT_ATTEMPT")
    else:
        need(len(rows)==28 and not matching, "PILOT_ONE_REMAINING_AUTHORIZATION")

def invocation_check(value, run):
    need(not (run.path/"evidence"/(value["attempt_id"]+"-invoked.json")).exists(),"PILOT_ATTEMPT_CLOSED")

def runtime_argv(value, driver_path):
    return [str(driver_path), "--pilot-plan", value["driver_plan"]["path"], "--socket-root", value["socket_root"]]

def supervision_record(result):
    # The supervisor retains byte stdout/stderr in its controlled log files.
    # The fixed receipt projection must be JSON data, never duplicate raw logs.
    return {key:result.get(key) for key in ("failure","primary_failure","cleanup_failure","finalization_failure",
        "finalization_errors","exit_code","elapsed_seconds","cleanup","resources_closed",
        "whole_deadline_monotonic","cleanup_deadline_monotonic","publication_deadline_monotonic")}

def qualified_prefix_applicability(receipt,c,S,scenario,expected_roles,current):
    qualification_path=checked_pin(receipt["qualification"])
    qualified=read(qualification_path)
    source_path=checked_pin(receipt["qualified_source_pins"])
    source_pins=read(source_path)
    inputs=read(checked_pin(receipt["qualification_inputs"]),32*1024**2)
    need(qualified.get("schema")=="cec-llwr-prefix-repair-retained-qualification-v1"
        and qualified.get("status")=="PASS_COMPONENT_PREFIX_ONLY"
        and qualified.get("genuine_node_replays")==27 and qualified.get("validators_each")==9
        and qualified.get("corpus_heights")==[524,535,541] and qualified.get("replays_complete") is True
        and qualified.get("native_debit")==dict(fresh=0,retained=0)
        and qualified.get("source_pins_sha256")==receipt["qualified_source_pins"]["sha256"],
        "PILOT_PREFIX_QUALIFICATION")
    need(qualified.get("generator")==c["immutable_roles"]["generator"]
        and qualified.get("helper")==c["immutable_roles"]["helper"], "PILOT_PREFIX_QUALIFIED_ROLES")
    # Authorization-path edits do not invalidate unchanged genuine verifier work.
    composed="launch_composition" in receipt
    verifier_names=("tools/engine-observer/main.go",) if composed else ("scripts/cec_llwr_prefix.py","tools/engine-observer/main.go")
    verifier_claims={**C.compiled_inventory(), **{name:current[name] for name in verifier_names}}
    need(all(source_pins.get(str(ROOT/name))==sha==current.get(name)
        for name,sha in verifier_claims.items()), "PILOT_PREFIX_QUALIFIED_SOURCE")
    captures=inputs.get("captures")
    need(type(captures) is list and len(captures)==3
        and [x.get("height") for x in captures]==[524,535,541]
        and (composed or captures[2]==scenario["historical_capture"]), "PILOT_PREFIX_QUALIFIED_REFERENCE")
    comparisons=qualified.get("comparisons",{})
    need(set(comparisons)=={"controller_startup_old_before","finalizer_before_final","historical_old_final"}
        and all(x.get("status")=="PASS" and x.get("validators")==9
            and x.get("contract")=="INDEPENDENT_AUTHENTICATION_COMMON_PREFIX"
            for x in comparisons.values()), "PILOT_PREFIX_QUALIFIED_COMPARISONS")
    capture_pins=inputs.get("capture_files_sha256")
    need(type(capture_pins) is dict and len(capture_pins)==qualified.get("capture_files_preserved")==28803,
        "PILOT_PREFIX_QUALIFIED_INPUTS")
    run=Path(c["run_directory"])
    for path,sha in capture_pins.items():
        need(Path(path).is_relative_to(run/"evidence") and C.HEX.fullmatch(sha or ""), "PILOT_PREFIX_QUALIFIED_INPUTS")
        checked_pin(dict(path=path,sha256=sha))
    identity_pins=qualified.get("identity_output_pins")
    expected={f"capture-{i}-v{j:03}/identity.json" for i in range(3) for j in range(9)}
    need(type(identity_pins) is dict and set(identity_pins)==expected, "PILOT_PREFIX_QUALIFIED_IDENTITIES")
    for relative,sha in identity_pins.items():
        identity=read(checked_pin(dict(path=str(qualification_path.parent/"retained-authentication"/relative),sha256=sha)),32*1024**2)
        index=int(relative.split("-")[1])
        need(identity.get("schema")=="cec-authenticated-prefix-v1"
            and identity.get("summary")==captures[index]["verified"], "PILOT_PREFIX_QUALIFIED_IDENTITIES")
    if composed:
        composed_applicability(receipt,c,scenario,current,captures)
    # Preserve the original all-nine paired replay at the older retained head.
    previous=read(checked_pin(receipt["previous_applicability"]))
    paired=read(checked_pin(previous["paired_receipt"]),32*1024**2)
    need(previous.get("schema")=="cec-llwr-pilot-prospective-replay-applicability-v1"
        and previous.get("status")=="PASS_PAIRED_CAPTURED_PREFIX"
        and previous.get("runtime_build")==scenario["runtime_build"]
        and previous.get("historical_runtime_sha256")==c["historical_runtime"]["sha256"]
        and previous.get("run_manifest_sha256")==receipt["run_manifest_sha256"]
        and paired.get("schema")=="cec-llwr-pilot-dual-replay-v1" and paired.get("status")=="PASS"
        and paired.get("run_id")==c["run_id"] and paired.get("manifest_sha256")==receipt["run_manifest_sha256"]
        and paired.get("capture")==captures[0]
        and paired.get("current_roles")==previous["current_roles"]
        and paired.get("source_before_after_equal") is True
        and paired.get("input_before_sha256")==paired.get("input_after_sha256")
        and C.HEX.fullmatch(paired.get("input_before_sha256") or ""), "PILOT_PREFIX_PAIRED_LINEAGE")
    rows=paired.get("observations",[])
    need(len(rows)==9 and [r.get("operator") for r in rows]==[f"v{i:03}" for i in range(9)]
        and all(r.get("historical")==r.get("current")==captures[0]["verified"]
                and r.get("historical_exit")==r.get("current_exit")==0 for r in rows), "PILOT_PREFIX_PAIRED_LINEAGE")

def composed_applicability(receipt,c,scenario,current,captures):
    review=read(checked_pin(receipt["supervision_review"]))
    prior=read(checked_pin(receipt["supervision_source_pins"]))
    need(review.get("status")=="PASS_SCOPED_EXECUTED_COMPOSITION"
        and review.get("unresolved")==[] and review.get("selected_pass")==205
        and review.get("selected_fail")==0 and review.get("native_fresh")==review.get("native_retained")==0
        and review.get("candidate_pins_sha256")==receipt["supervision_source_pins"]["sha256"],
        "PILOT_SUPERVISION_QUALIFICATION")
    paths=("scripts/cec_llwr_prefix.py","scripts/cec-llwr-owned-supervisor.py","scripts/cec-llwr-native-finalizer.py")
    need(all(prior.get(name)==current.get(name) for name in paths),"PILOT_SUPERVISION_UNCHANGED_PATHS")
    launch=read(checked_pin(receipt["launch_composition"]))
    need(launch.get("schema")=="cec-llwr-pilot-cont03-composition-v1"
        and launch.get("status")=="PASS_COMPONENT_SUPERVISION" and launch.get("case")=="sequence"
        and launch.get("source_sha256")==current
        and launch.get("unchanged_orchestration_sha256")=={name:current[name] for name in paths}
        and launch.get("controller_sha256")==current["scripts/cec-llwr-two-payment-pilot.py"]
        and launch.get("native_debit")==dict(fresh=0,retained=0)
        and launch.get("actor_marker")=="COMPONENT_ONLY"
        and launch.get("finalization")==dict(signed_replay="PASS",financial="MISSING_EXPECTED_COMPONENT_REFUSAL"),
        "PILOT_FINAL_COMPOSED_SOURCE")
    output=read(checked_pin(launch["output"]))
    need(output.get("case")=="sequence" and output.get("status")=="PASS_COMPONENT"
        and output.get("actor_launched") is True and output.get("controller_failure") is None
        and output.get("controller_result")=="FAIL"
        and output.get("census_failure")=="PILOT_FINAL_CAPTURE_OR_CENSUS_FAILED"
        and output.get("owned_children_remaining")==0 and output.get("timer_remaining")==0.0
        and output.get("native_debit")==0,"PILOT_FINAL_COMPOSED_EXECUTION")
    lineage=read(checked_pin(receipt["retained_lineage"]))
    native=read(checked_pin(lineage["native"]),32*1024**2)
    final=native.get("after_signed_replay")
    need(lineage.get("schema")=="cec-llwr-pilot-retry-closed-accounting-v1"
        and lineage.get("status")=="FAIL_PRE_WALLET_SUPERVISOR_TIMER_CONTRACT"
        and native.get("attempt_id")=="B1-N9-03-PILOT-cont02"
        and native.get("manifest_sha256")==receipt["run_manifest_sha256"]
        and final==scenario["historical_capture"] and final.get("height")==552
        and final.get("validators")==9 and final.get("status")=="PASS"
        and lineage.get("independent_signed_replay",{}).get("status")=="PASS"
        and lineage.get("independent_signed_replay",{}).get("before_after_equal") is True
        and lineage.get("public",{}).get("reference_height")==captures[2]["height"]
        and lineage.get("public",{}).get("final_summary")==final.get("verified"),"PILOT_RETAINED_AUTHENTICATED_LINEAGE")
    pins=lineage.get("identity_output_pins")
    need(type(pins) is dict and len(pins)==27,"PILOT_RETAINED_LINEAGE_IDENTITIES")
    groups={i:[] for i in range(3)}
    for path,sha in pins.items():
        match=re.fullmatch(r"capture-([012])-v(00[0-8])",Path(path).parent.name)
        need(match is not None and Path(path).name=="identity.json","PILOT_RETAINED_LINEAGE_IDENTITIES")
        report=read(checked_pin(dict(path=path,sha256=sha)),32*1024**2)
        need(report.get("schema")=="cec-authenticated-prefix-v1","PILOT_RETAINED_LINEAGE_IDENTITIES")
        groups[int(match[1])].append((match[2],report))
    expected_summaries=(native["before_signed_replay"]["verified"],final["verified"],captures[2]["verified"])
    for index,rows in groups.items():
        need(sorted(node for node,_ in rows)==[f"{i:03}" for i in range(9)]
            and all(report.get("summary")==expected_summaries[index] for _,report in rows),
            "PILOT_RETAINED_LINEAGE_IDENTITIES")
    for node in (f"{i:03}" for i in range(9)):
        reports=[dict(groups[i])[node] for i in range(3)]
        need(reports[0].get("context")==reports[1].get("context")==reports[2].get("context")
            and all(len(r.get("blocks",[]))==expected_summaries[i]["height"] for i,r in enumerate(reports)),
            "PILOT_RETAINED_LINEAGE_PREFIX")
        sequences=[tuple(tuple(b[k] for k in PREFIX.IDENTITY) for b in r["blocks"]) for r in reports]
        need(sequences[0]==sequences[1][:len(sequences[0])]
            and sequences[2]==sequences[1][:len(sequences[2])],"PILOT_RETAINED_LINEAGE_PREFIX")

def require_current_runtime(runtime, candidate):
    """Old bundle metadata is DATA, never authority to execute an old oracle."""
    need(candidate.get("provenance", {}).get("source_manifest") == sources(),
         "PILOT_CANDIDATE_PROVENANCE")
    required = {name: sha for name, sha in C.compiled_inventory().items()
                if name not in (C.DRIVER, C.DESCRIPTOR)}
    C.provenance(runtime, required)
    for role in ("generator", "helper"):
        expected = candidate.get("roles", {}).get(role, {})
        actual = runtime.get("roles", {}).get(role, {})
        need(expected.get("sha256") == actual.get("sha256")
             and expected.get("bytes") == actual.get("bytes")
             and type(expected.get("bytes")) is int and expected["bytes"] > 0,
             "PILOT_CURRENT_RUNTIME_ROLE")


def require_current_replay(value, run, candidate=None):
    store = C.load("scripts/cec_artifacts.py", "llwr_pilot_current_replay").Store(ROOT / ".local/artifact-store")
    runtime = store.select(value["runtime_build"])[1]
    if candidate is None:
        candidate = store.select(value["candidate_build"])[1]
    require_current_runtime(runtime, candidate)
    images = C.replay_images(run.path, run.manifest, candidate)
    for role in ("generator", "helper"):
        need(Path(run.binary(role)) == run.path / run.manifest["binaries"][role]["file"],
             "PILOT_ORIGINAL_CURRENT_DISPATCH_REQUIRED")
    return images


def replay_applicability(c,S,runtime,runtime_sources,scenario,manifest,source_map):
    """Pilot-only current oracle contract; no historical recipe is widened."""
    historical=read(checked_pin(c["historical_runtime"]))
    receipt=read(checked_pin(c["replay_applicability"]))
    keys={"schema","status","runtime_build","candidate_build","historical_runtime_sha256","run_manifest_sha256",
          "current_roles","unchanged_source_sha256","changed_source_sha256"}
    composed=receipt.get("schema")=="cec-llwr-pilot-supervision-qualification-applicability-v1"
    reused=composed or receipt.get("schema")=="cec-llwr-pilot-prefix-qualification-applicability-v1"
    keys |= {"qualification","qualified_source_pins","qualification_inputs","previous_applicability"} if reused else {"paired_receipt"}
    if composed:keys |= {"supervision_review","supervision_source_pins","launch_composition","retained_lineage"}
    need(historical==runtime and set(receipt)==keys
        and (receipt["schema"] in {"cec-llwr-pilot-prefix-qualification-applicability-v1","cec-llwr-pilot-supervision-qualification-applicability-v1"} if reused
             else receipt["schema"]=="cec-llwr-pilot-prospective-replay-applicability-v1")
        and receipt["status"]==("PASS_REUSED_VERIFIER_AND_EXECUTED_COMPOSITION" if composed else "PASS_REUSED_AUTHENTICATED_PREFIX_QUALIFICATION" if reused else "PASS_PAIRED_CAPTURED_PREFIX")
        and receipt["runtime_build"]==scenario["runtime_build"]
        and receipt["candidate_build"]==scenario["candidate_build"]
        and receipt["historical_runtime_sha256"]==c["historical_runtime"]["sha256"]
        and receipt["run_manifest_sha256"]==digest(Path(c["run_directory"])/"manifest.json"),"PILOT_REPLAY_APPLICABILITY")
    store=C.load("scripts/cec_artifacts.py","llwr_pilot_replay_store").Store(ROOT/".local/artifact-store")
    _,candidate=store.select(scenario["candidate_build"])
    current=candidate["provenance"].get("source_manifest")
    need(current==sources() and all(source_map.get(str(ROOT/name))==h for name,h in current.items()),
         "PILOT_REPLAY_CURRENT_SOURCE_CLOSURE")
    require_current_runtime(runtime, candidate)
    C.replay_images(Path(c["run_directory"]), manifest, candidate)
    expected_roles={role:candidate["roles"][role] for role in ("generator","helper")}
    need(receipt["current_roles"]==expected_roles
        and candidate["roles"]["helper"]==runtime["roles"]["helper"],"PILOT_REPLAY_RETAINED_HELPER")
    for role in ("generator","helper"):
        p=checked_pin(c["immutable_roles"][role]);row=expected_roles[role]
        need(row["sha256"]==c["immutable_roles"][role]["sha256"] and p.stat().st_size==row["bytes"]
            and p.stat().st_mode&0o222==0,"PILOT_REPLAY_CURRENT_ROLE")
    unchanged,changed=receipt["unchanged_source_sha256"],receipt["changed_source_sha256"]
    need(type(unchanged) is dict and type(changed) is dict and not unchanged.keys()&changed.keys()
        and unchanged.keys()|changed.keys()==runtime_sources.keys(),"PILOT_REPLAY_HISTORICAL_PARTITION")
    for name,historical_hash in runtime_sources.items():
        need(name in current and C.HEX.fullmatch(historical_hash or ""),"PILOT_REPLAY_HISTORICAL_CLAIM")
        if name in unchanged:need(unchanged[name]==historical_hash==current[name],"PILOT_REPLAY_UNCHANGED_CLAIM")
        else:need(changed[name]==dict(historical=historical_hash,current=current[name])
                  and historical_hash!=current[name],"PILOT_REPLAY_CHANGED_CLAIM")
    if reused:
        qualified_prefix_applicability(receipt,c,S,scenario,expected_roles,current)
        return
    paired=read(checked_pin(receipt["paired_receipt"]),32*1024**2)
    need(paired.get("schema")=="cec-llwr-pilot-dual-replay-v1" and paired.get("status")=="PASS"
        and paired.get("run_id")==c["run_id"] and paired.get("manifest_sha256")==receipt["run_manifest_sha256"]
        and paired.get("capture")==scenario["historical_capture"]
        and paired.get("current_roles")==expected_roles
        and paired.get("historical_roles")=={r:runtime["roles"][r] for r in ("generator","helper")}
        and paired.get("source_manifest_sha256")==__import__("hashlib").sha256(C.encoded(current)).hexdigest()
        and paired.get("source_before_after_equal") is True
        and paired.get("input_before_sha256")==paired.get("input_after_sha256")
        and C.HEX.fullmatch(paired.get("input_before_sha256") or ""),"PILOT_REPLAY_PAIRED_BINDING")
    rows=paired.get("observations",[])
    need(len(rows)==9 and [r.get("operator") for r in rows]==[f"v{i:03}" for i in range(9)]
        and all(r.get("historical")==r.get("current")==scenario["historical_capture"]["verified"]
                and r.get("historical_exit")==r.get("current_exit")==0 for r in rows),"PILOT_REPLAY_PAIRED_SUMMARIES")

def preflight(args, *, charged=False, inner=False):
    C.private(args.plan)
    value=read(args.plan)
    keys={"schema","goal","attempt_id","run_directory","run_id","manifest_sha256","output_directory",
          "socket_root","runtime_build","candidate_build","driver_plan","source_sha256","historical_capture",
          "historical_known_effects","protected_wallet_files","phase_budgets","allowance_reference","authorization_extension"}
    need(type(value) is dict and set(value)==keys and value["schema"]==SCHEMA
        and value["goal"]=="CEC-LLWR-v1.0" and value["attempt_id"]==ATTEMPT
        and value["phase_budgets"]==PHASES, "PILOT_PLAN_SCHEMA")
    need(value["source_sha256"]==sources(), "PILOT_SOURCE_CHANGED")
    ledger_check(value,read(C.private(args.attempt_ledger)),digest(args.plan),charged)
    lab=C.load("scripts/cec-lab", "llwr_pilot_lab")
    run=lab.Run(Path(value["run_directory"]))
    need(run.path.name=="B1-N9-03" and run.manifest_hash==value["manifest_sha256"]
        and run.manifest["run_id"]==value["run_id"]
        and len(run.manifest["validators"])==9 and run.manifest["mode"]=="cec"
        and run.manifest["resources"]==C.b.RESOURCES, "PILOT_RETAINED_N9")
    need(not any(run.check_process(r) for r in run.processes()), "PILOT_OWNED_CONFLICT")
    descriptor=read(run.path/"network-descriptor.json")
    need(descriptor.get("schema_version")=="cec-network-descriptor-v0"
        and descriptor.get("fixed_fee_atomic")=="1" and len(descriptor.get("roster",[]))==9
        and "recovery_contract" not in descriptor, "PILOT_ORDINARY_V0_DESCRIPTOR")
    nsr=C.load("scripts/cec-nsr.py", "llwr_pilot_timers")
    nsr.check_timers(run,C.b.RESOURCES)
    artifacts=C.load("scripts/cec_artifacts.py", "llwr_pilot_artifacts")
    store=artifacts.Store(ROOT/".local/artifact-store")
    _,candidate=store.select(value["candidate_build"])
    require_current_replay(value, run, candidate)
    pin=candidate["roles"][ROLE]
    store.verify(pin["sha256"],pin["bytes"])
    need(candidate["provenance"].get("source_manifest")==sources(), "PILOT_CANDIDATE_PROVENANCE")
    driver_plan=checked_pin(value["driver_plan"])
    need(Path(args.driver_plan)==driver_plan, "PILOT_DRIVER_OPTION_FORWARDED")
    driver=read(C.private(driver_plan))
    driver_keys={"schema","run_directory","run_id","run_manifest_sha256","output_directory","configurations",
                 "before_signed_height","before_signed_capture","funding_origin_hex","funding_value_atomic",
                 "amounts_atomic","changes_atomic","fee_atomic","admission_seconds","action_seconds"}
    need(set(driver)==driver_keys and driver.get("schema")=="cec-llwr-two-payment-runtime-plan-v1"
        and driver.get("run_directory")==str(run.path) and driver.get("run_id")==value["run_id"]
        and driver.get("run_manifest_sha256")==run.manifest_hash
        and driver.get("before_signed_height")==value["historical_capture"]["height"]
        and driver.get("before_signed_capture")==str(Path(value["output_directory"])/"before-signed.json")
        and driver.get("output_directory")==str(Path(value["output_directory"])/"runtime")
        and driver.get("admission_seconds")==600 and driver.get("action_seconds")==300
        and len(driver.get("configurations",[]))==3 and len(set(driver["configurations"]))==3
        and driver.get("fee_atomic")==1
        and type(driver.get("funding_value_atomic")) is int and 0<driver["funding_value_atomic"]<2**64
        and C.HEX.fullmatch(driver.get("funding_origin_hex") or "")
        and type(driver.get("amounts_atomic")) is list and len(driver["amounts_atomic"])==2
        and all(type(x) is int and 0<x<2**64 for x in driver["amounts_atomic"])
        and type(driver.get("changes_atomic")) is list and len(driver["changes_atomic"])==2
        and all(type(x) is int and 0<=x<2**64 for x in driver["changes_atomic"])
        and driver["funding_value_atomic"]==driver["amounts_atomic"][0]+driver["changes_atomic"][0]+1
        and driver["amounts_atomic"][0]==driver["amounts_atomic"][1]+1
        and driver["changes_atomic"][1]==0, "PILOT_DRIVER_SCHEMA")
    for config_path in driver["configurations"]:
        p=C.private(config_path)
        need(p.is_relative_to(run.path/"wallet-configs")
            and run.manifest["immutable_files_sha256"].get(str(p.relative_to(run.path)))==digest(p), "PILOT_ORIGINAL_CONFIGURATION")
        cfg=read(p)
        for field in ("wallet_dir","keyring_dir","history_cache"):
            p=C.private(cfg[field],True)
            need(p.is_relative_to(run.path), "PILOT_ORIGINAL_PRIVATE_PATH")
    output=Path(value["output_directory"])
    ipc=C.private(value["socket_root"],True)
    need(output.is_relative_to(run.path/"evidence") and output.parent.resolve(strict=True)==output.parent
        and ipc.is_relative_to(ROOT/".local") and len(str(ipc).encode())<80
        and not any(ipc.iterdir()), "PILOT_OUTPUT_AND_IPC")
    need(not output.exists() or inner and output.is_dir(), "PILOT_ONCE_REQUIRED")
    for relative,expected in value["protected_wallet_files"].items():
        p=run.path/relative
        need(p.resolve(strict=True)==p and p.is_relative_to(run.path) and digest(p)==expected, "PILOT_UNRELATED_WALLET_CHANGED")
    if not inner:
        invocation_check(value,run)
        C.load("scripts/cec-contention-recovery.py","llwr_pilot_host").host_preflight()
        for row in run.manifest["validators"]:
            for field in ("api_address","abci_address","engine_rpc","engine_p2p"):
                endpoint=row.get(field)
                if endpoint is None:continue
                host,port=endpoint.rsplit(":",1)
                need(host=="127.0.0.1", "PILOT_LOOPBACK_PORT")
                with socket.socket() as probe:
                    probe.bind((host,int(port)))
    return value,run,store,candidate

def payloads(run,capture):
    need(capture.get("status")=="PASS" and capture.get("validators")==9
        and type(capture.get("height")) is int and 1<=capture["height"]<=4096, "PILOT_SIGNED_CAPTURE")
    result={}
    for height in range(1,capture["height"]+1):
        envelope=read(run.path/capture["evidence"]/"v000"/f"block-{height}.json",48*1024**2)
        block=envelope.get("result",envelope)
        for encoded in block["block"]["data"].get("txs") or []:
            raw=base64.b64decode(encoded,validate=True)
            tx=C.k.native_entry_id(raw)
            need(tx not in result, "PILOT_DUPLICATE_MONETARY_EFFECT")
            receipt,_=C.k.framed(raw,0,C.b.LIMITS["max_checkpoint_bytes"])
            payment,_=C.k.framed(receipt,0,C.b.LIMITS["max_transaction_bytes"])
            # DATA projection of the current fixed Orchard encoding, only
            # after the genuine independent native replay accepted these bytes.
            need(len(payment)>=115+1682 and payment[115+41]==2, "PILOT_NOTE_SHAPE")
            action=115+42
            nullifiers=[payment[action+i*820+32:action+i*820+64].hex() for i in range(2)]
            commitments=[payment[action+i*820+96:action+i*820+128].hex() for i in range(2)]
            result[tx]=dict(height=height,payment_sha256=__import__("hashlib").sha256(payment).hexdigest(),
                nullifiers=nullifiers,commitments=commitments,fee_atomic=int.from_bytes(payment[116:124],"little",signed=True))
    need(len(result)==int(capture["verified"]["burned_atomic"])
        and all(x["fee_atomic"]==1 for x in result.values()), "PILOT_GLOBAL_FIXED_FEE_CENSUS")
    return result

def prefix_refusal(error):
    refused=Refused(str(error))
    refused.inner_code=error.inner_code
    return refused

def prefix_session(run,generator,S,logs,deadline,source_pins,recorded_pins=None,overall_deadline=None):
    try:
        return PREFIX.Session(run,generator,source_pins,S,logs,deadline,run.manifest_hash,recorded_pins,overall_deadline)
    except PREFIX.Refused as error:
        raise prefix_refusal(error) from None

def retained_prefix(run,before,after,authentication=None):
    need(type(before) is dict and type(after) is dict
         and type(before.get("height")) is int and type(after.get("height")) is int
         and 1<=before["height"]<=after["height"]<=4096
         and before.get("validators")==after.get("validators")==9, "PILOT_PREFIX_HEIGHT")
    need(type(authentication) is PREFIX.Session and authentication.run==run.path,
         "PILOT_PREFIX_AUTHENTICATION_REQUIRED")
    try:
        return authentication.compare(before,after)
    except PREFIX.Refused as error:
        raise prefix_refusal(error) from None

def account_delta(before_map,after_map,pilot_ids,historical_ids):
    need(set(before_map)<=set(after_map) and all(before_map[k]==after_map[k] for k in before_map), "PILOT_LEDGER_REWOUND")
    need(len(pilot_ids)==len(set(pilot_ids))==2 and not set(pilot_ids)&set(before_map), "PILOT_DISTINCT_NEW_AUTHORIZATIONS")
    new=set(after_map)-set(before_map)
    pilot=new&set(pilot_ids)
    historical=new-set(pilot_ids)
    unknown=historical-set(historical_ids)
    return dict(status="PASS" if len(pilot)==2 and not unknown else "PARTIAL",
        planned=2,complete=len(pilot),unknown=2-len(pilot),new_effects=len(new),new_fees_atomic=str(len(new)),
        pilot_effects=len(pilot),pilot_fees_atomic=str(len(pilot)),historical_new_effects=len(historical),
        historical_new_fees_atomic=str(len(historical)),unexplained_new_effects=len(unknown),
        historical_ids=sorted(historical),pilot_ids=pilot_ids,unknown_ids=sorted(unknown))

def request_census(output,requests,driver,held_rows):
    need(type(requests) is dict and set(requests)=={"P1","P2"},"PILOT_DECLARED_REQUESTS")
    for index,key in enumerate(("P1","P2")):
        row=requests[key]
        need(type(row) is dict and set(row)=={"address","amount"}
            and type(row["address"]) is str and 0<len(row["address"])<=1024
            and row["amount"]==driver["amounts_atomic"][index],"PILOT_DECLARED_REQUEST_VALUE")
    prepare=[[],[],[]];releases=[[],[],[]];receives=[0,0,0];observed=0
    allowed={"status","sync","receive","received_spendability","command_status","prepare","release"}
    for slot in range(3):
        directory=C.private(output/"clients"/str(slot),True)
        paths=list(directory.glob("*.request.json"))
        need(len(paths)<=4096,"PILOT_CLIENT_POPULATION_BOUND")
        for path in paths:
            row=read(C.private(path),128*1024);observed+=1
            request=row["request"];command=request["command"];kind=command["command"]
            expected_hash=__import__("hashlib").sha256(json.dumps(request,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
            need(row.get("schema")=="cec-wallet-runtime-client-request-v1"
                and row.get("request_sha256_hex")==expected_hash and kind in allowed,"PILOT_CLIENT_REQUEST_CENSUS")
            if kind=="prepare":prepare[slot].append(command)
            elif kind=="release":releases[slot].append(command)
            elif kind=="receive":receives[slot]+=1
    need([len(x) for x in prepare]==[2,1,0] and [len(x) for x in releases]==[1,1,0]
        and receives==[0,1,1],"PILOT_EXACT_AUTHORIZATION_POPULATION")
    for index in range(2):
        row=requests[("P1","P2")[index]]
        expected=dict(command="prepare",command_id=held_rows[index]["command_id"],address=row["address"],amount=row["amount"])
        need(all(x==expected for x in prepare[index])
            and releases[index]==[dict(command="release",command_id=held_rows[index]["command_id"])],
            "PILOT_EXACT_AUTHORIZATION_LINEAGE")
    return dict(status="PASS",financial_authorizations=2,prepare_deliveries=3,exact_retry_deliveries=1,
                release_deliveries=2,receiver_assignments=2,retained_client_requests=observed)

def census_input_pins(scenario):
    """Finite closure of this pilot's stopped private evidence, never old logs."""
    runtime=C.private(Path(scenario["output_directory"])/"runtime",True)
    paths=list(runtime.rglob("*"))
    need(len(paths)<=32768,"PILOT_CENSUS_INPUT_BOUND")
    files=[]
    for p in paths:
        need(not p.is_symlink(),"PILOT_CENSUS_SYMLINK")
        C.private(p,p.is_dir())
        if p.is_file():files.append(p)
    files.append(C.private(scenario["driver_plan"]["path"]))
    need(sum(p.stat().st_size for p in files)<=256*1024**2,"PILOT_CENSUS_BYTE_BOUND")
    return {str(p):digest(p) for p in files}

def verify_protected_wallets(scenario,run):
    rows=scenario["protected_wallet_files"]
    need(type(rows) is dict and 1<=len(rows)<=16384,"PILOT_PROTECTED_CLOSURE")
    for relative,expected in rows.items():
        p=run.path/relative
        need(not Path(relative).is_absolute() and ".." not in Path(relative).parts
            and C.private(p)==p and digest(p)==expected,"PILOT_UNRELATED_WALLET_CHANGED")
    return dict(status="PASS",files=len(rows),closure_sha256=__import__("hashlib").sha256(C.encoded(rows)).hexdigest())

def census(scenario,native,run,verified,authentication=None):
    before=native["before_signed_replay"]
    prefix=retained_prefix(run,before,verified,authentication)
    old=scenario["historical_capture"]
    retained_prefix(run,old,before,authentication)
    evidence_pins=census_input_pins(scenario)
    protected=verify_protected_wallets(scenario,run)
    initial_map,final_map=payloads(run,before),payloads(run,verified)
    old_map=payloads(run,old)
    historical=set(scenario["historical_known_effects"])
    startup=set(initial_map)-set(old_map)
    need(startup<=historical, "PILOT_UNEXPLAINED_STARTUP_EFFECTS")
    output=Path(scenario["output_directory"])/"runtime"
    trace=read(output/"trace.json")
    observations=trace.get("observations",[])
    need(len(observations)==2 and trace.get("planned")==2, "PILOT_RUNTIME_POPULATION")
    ids=[x.get("tx_id_hex") for x in observations]
    need(all(type(x) is str and C.HEX.fullmatch(x) for x in ids), "PILOT_TRANSACTION_CENSUS_UNKNOWN")
    result=account_delta(initial_map,final_map,ids,historical)
    driver=read(scenario["driver_plan"]["path"])
    requests=read(output/"requests.json")
    complete=True
    financial=[]
    held_rows=[]
    for index,tx in enumerate(ids):
        held=read(output/f"held-{index}.json")
        held_rows.append(held)
        done=read(output/f"completed-command-{index}.json")
        recipient=read(output/f"recipient-{index}.json")
        next_counter=read(output/f"held-inventory-{index}.json")
        baseline=read(output/f"baseline-{index}.json")
        stable=("command_id","kind","payload_sha256","outbox_sha256","transaction_id_hex","input_origins_hex",
                "input_nullifiers_hex","owned_input_value_atomic","internal_counter_digest","external_counter_digest",
                "payment_amount_atomic","change_amount_atomic","fee_atomic")
        need(all(held[k]==done[k] for k in stable) and held["owned_input_count"]==held["reservation_owned_count"]==1
            and held["authenticated_spent_count"]==0 and done["authenticated_spent_count"]==1
            and done["input_spenders_hex"]==[tx], "PILOT_REOPEN_FINANCIAL_IDENTITY")
        if tx in final_map:
            public=final_map[tx]
            need(public["payment_sha256"]==held["outbox_sha256"] and public["fee_atomic"]==1
                and set(held["input_nullifiers_hex"])<=set(public["nullifiers"]), "PILOT_ACTUAL_SIGNED_PAYMENT_BYTES")
        amount=driver["amounts_atomic"][index];change=driver["changes_atomic"][index];fee=driver["fee_atomic"]
        need(held["payment_amount_atomic"]==amount and held["change_amount_atomic"]==change and held["fee_atomic"]==fee
            and int(held["owned_input_value_atomic"])==amount+change+fee, "PILOT_VALUE_CONSERVATION")
        owned=[n for n in recipient["notes"] if n["origin_hex"]==tx and n["value_atomic"]>0]
        need(len(owned)==1 and owned[0]["value_atomic"]==amount and owned[0]["witness_verified"] is True
            and owned[0]["spent_by_hex"] is None and owned[0]["reserved"] is False and owned[0]["sealed"] is False,
            "PILOT_INDEPENDENT_RECIPIENT")
        if tx in final_map:
            need(owned[0]["commitment_hex"] in final_map[tx]["commitments"], "PILOT_SIGNED_RECIPIENT_COMMITMENT")
        expected=driver["funding_origin_hex"] if index==0 else ids[0]
        need(held["input_origins_hex"]==[expected], "PILOT_SUCCESSOR_ORIGIN")
        if index==1:
            previous=read(output/"recipient-0.json")
            note=next(n for n in previous["notes"] if n["origin_hex"]==ids[0] and n["value_atomic"]>0)
            need(held["input_nullifiers_hex"]==[note["nullifier_hex"]], "PILOT_SUCCESSOR_EXACT_RECEIVED_OUTPUT")
        need(next_counter["next_receiver"]==baseline["next_receiver"], "PILOT_EXTERNAL_COUNTER_CHANGED")
        expected_internal=baseline["next_change"][:]
        if change:
            for byte in range(11):
                expected_internal[byte]=(expected_internal[byte]+1)%256
                if expected_internal[byte]:break
            else:raise Refused("PILOT_COUNTER_EXHAUSTED")
        need(next_counter["next_change"]==expected_internal, "PILOT_CHANGE_COUNTER")
        complete &= observations[index].get("status")=="PASS"
        financial.append(dict(transaction_id_hex=tx,owned_input_count=1,received_output_count=1,
            change_output_expected=change>0,value_conservation=True,actual_inclusion_height=final_map.get(tx,{}).get("height")))
    request_result=request_census(output,requests,driver,held_rows)
    inventories=[read(output/f"final-wallet-{i}.json") for i in range(3)]
    available=[]
    for index,row in enumerate(inventories):
        need(row["active_ordinary"]==row["active_recovery"]==row["unspent_lock_count"]==0,
             "PILOT_FINAL_PRIVATE_OBLIGATIONS")
        notes=[n for n in row["notes"] if n["value_atomic"]>0 and n["spent_by_hex"] is None]
        need(all(n["witness_verified"] and not n["reserved"] and not n["sealed"] for n in notes),
             "PILOT_FINAL_NOTE_SPENDABILITY")
        available.append(sum(n["value_atomic"] for n in notes))
        expected=driver["changes_atomic"][0] if index==0 else (0 if index==1 else driver["amounts_atomic"][1])
        need(available[-1]==expected and len(notes)==int(expected>0),"PILOT_FINAL_WALLET_VALUE")
        if notes:
            tx=ids[0] if index==0 else ids[1]
            need(notes[0]["origin_hex"]==tx and tx in final_map
                and notes[0]["commitment_hex"] in final_map[tx]["commitments"],"PILOT_FINAL_CREATED_OUTPUT")
    need(sum(available)+2==driver["funding_value_atomic"],"PILOT_FINAL_VALUE_CONSERVATION")
    result.update(retained_signed_prefix=prefix["status"]=="PASS",startup_historical_effects=len(startup),
                  before_height=before["height"],final_height=verified["height"],financial=financial,
                  final_receiver_spendability=True,successor_consumes_actual_P1_output=True,
                  request_census=request_result,final_wallet_available_atomic=[str(x) for x in available],
                  final_value_conservation=True,protected_wallets=protected,
                  census_inputs_sha256=evidence_pins)
    need(evidence_pins==census_input_pins(scenario),"PILOT_CENSUS_INPUT_CHANGED")
    need(protected==verify_protected_wallets(scenario,run),"PILOT_PROTECTED_CLOSURE_CHANGED")
    if not complete:result["status"]="PARTIAL"
    return result

def verify_wallet_cursors(c,S,run,verified,output,deadline):
    """Bind every retained inspection state to this exact final signed prefix."""
    runtime=Path(c["controller_output_directory"])/"runtime"
    pins={}
    states={}
    for name in [*(f"initial-{i}.json" for i in range(3)),*(f"baseline-{i}.json" for i in range(3)),
                 *(f"held-inventory-{i}.json" for i in range(2)),*(f"recipient-{i}.json" for i in range(2)),
                 *(f"final-wallet-{i}.json" for i in range(3))]:
        p=runtime/name;row,_=S.read_json(p,mode=0o600);pins[str(p)]=S.observe(p)[0]
        height=row["verified_height"]
        need(type(height) is int and 1<=height<=verified["height"]
            and row["private_scan_height"]==height, "PILOT_WALLET_CURSOR_SCOPE")
        states.setdefault(height,set()).add(row["state_hash_hex"])
    for height,expected in states.items():
        logs=output/f"wallet-prefix-{height}";logs.mkdir(mode=0o700)
        seconds=min(60,deadline-time.monotonic()-6)
        need(seconds>0,"PILOT_CURSOR_VERIFICATION_RESERVE")
        observed=S.isolated_supervise([c["immutable_roles"]["generator"]["path"],"__replay",str(run),
            str(run/verified["evidence"]/"v000"),str(height)],environment(),ROOT,logs,seconds,5,publication_seconds=1,
            whole_deadline=time.monotonic()+seconds,final_deadline=deadline)
        need(observed["exit_code"]==0 and observed["failure"] is None
            and observed["cleanup"]["remaining_owned"]==0,"PILOT_WALLET_CURSOR_REPLAY")
        summary=json.loads(observed["stdout"],object_pairs_hook=C.b.pairs)
        need(expected=={summary["state_hash_hex"]},"PILOT_WALLET_PREFIX_DISAGREEMENT")
        atomic(output/f"wallet-prefix-{height}.json",summary)
    need(pins=={p:S.observe(Path(p))[0] for p in pins},"PILOT_INSPECTION_CHANGED")
    atomic(output/"wallet-cursors.json",dict(status="PASS",heights=sorted(states),files_sha256=pins))

def live_finalize(value,run,result,S,deadline,authentication=None):
    output=Path(value["output_directory"])
    try:
        require_current_replay(value, run)
        result["live_finalization_started_monotonic_ns"]=time.monotonic_ns()
        need(time.monotonic()<deadline, "PILOT_LIVE_FINALIZATION_RESERVE_EXHAUSTED")
        signal.setitimer(signal.ITIMER_REAL,deadline-time.monotonic())
        if authentication is not None:authentication.set_phase_deadline(deadline)
        final=run.verify()
        atomic(output/"final-signed.json",final)
        result["after_signed_replay"]=final
        result["monetary_census"]=census(value,result,run,final,authentication)
    except BaseException as error:
        result["status"]="FAIL"
        if getattr(error,"inner_code",None):result["census_inner_code"]=error.inner_code
        result["census_failure_code"]=str(error) if isinstance(error,Refused) and C.SAFE.fullmatch(str(error)) else "PILOT_FINAL_CAPTURE_OR_CENSUS_FAILED"
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        result["live_finalization_finished_monotonic_ns"]=time.monotonic_ns()

def cleanup(run,result,deadline,owner=None,S=None):
    result["cleanup_started_monotonic_ns"]=time.monotonic_ns()
    errors=[]
    try:
        need(time.monotonic()<deadline, "PILOT_CLEANUP_RESERVE_EXHAUSTED")
        reserve=min(5,max(0,(deadline-time.monotonic())/2)) if owner is not None else 0
        native_end=deadline-reserve
        signal.setitimer(signal.ITIMER_REAL,max(.001,native_end-time.monotonic()))
        common=C.load("scripts/cec-contention-recovery.py","llwr_pilot_cleanup")
        errors.extend(C.stop_owned(run,common,native_end))
    except BaseException:
        errors.append("PILOT_NATIVE_CLEANUP_FAILED")
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        if owner is not None:
            try:
                need(time.monotonic()<deadline,"PILOT_CLEANUP_RESERVE_EXHAUSTED")
                signal.setitimer(signal.ITIMER_REAL,max(.001,deadline-time.monotonic()))
                # This Owner predates run.start: at shutdown it owns every
                # controller child, including unknown worker orphans. Subordinate
                # cleanup itself never acquires parent service children.
                closure=S.cleanup(owner,None,deadline)
                result["controller_cleanup"]=closure
                errors.extend(closure["errors"])
                if closure["remaining_owned"]!=0 or not closure["census_complete"]:
                    errors.append("PILOT_CONTROLLER_CLEANUP_UNKNOWN")
            except BaseException:
                errors.append("PILOT_CONTROLLER_CLEANUP_FAILED")
            finally:
                try:owner.close()
                except BaseException:errors.append("PILOT_CONTROLLER_CLOSE_FAILED")
                finally:signal.setitimer(signal.ITIMER_REAL,0)
        result["cleanup_details"]=errors
        result["cleanup"]="STOPPED_REAPED" if not errors else "FAILED"
        if errors:result["status"]="FAIL"
        result["cleanup_finished_monotonic_ns"]=time.monotonic_ns()

def inner(args):
    value,run,store,candidate=preflight(args,charged=True,inner=True)
    C.b.require_isolated_namespace(tuple(int(x) for x in args.parent_netns.split(":")))
    import subprocess
    need(subprocess.run(["ip","link","set","lo","up"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0,"PILOT_LOOPBACK_SETUP")
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(36,1,0,0,0)==0,"PILOT_SUBREAPER")
    C.load("scripts/cec-net-exec.py","llwr_pilot_net").drop_namespace_capabilities(libc)
    S=C.load("scripts/cec-llwr-owned-supervisor.py","llwr_pilot_inner_supervisor")
    return controller_phases(value,run,store,candidate,S)


def controller_phases(value,run,store,candidate,S,phases=None):
    """Shared production sequence; explicit short component budgets use this logic."""
    require_current_replay(value, run, candidate)
    phases=PHASES if phases is None else phases
    output=Path(value["output_directory"])
    result=read(output/"result.json")
    origin=time.monotonic();end=origin+phases["controller_seconds"]
    publication=phases["publication_seconds"]
    work_cap=end-phases["native_cleanup_seconds"]-publication
    startup_end=min(origin+phases["startup_authentication_seconds"],work_cap)
    authentication=None
    owner=None
    result["inner_started_monotonic_ns"]=time.monotonic_ns()
    def interrupted(_n,_f):raise Refused("PILOT_ABSOLUTE_PHASE_DEADLINE")
    def arm_phase(deadline):
        need(time.monotonic()<deadline,"PILOT_ABSOLUTE_PHASE_DEADLINE")
        signal.setitimer(signal.ITIMER_REAL,max(.001,deadline-time.monotonic()))
    saved={sig:signal.getsignal(sig) for sig in (signal.SIGALRM,signal.SIGTERM,signal.SIGINT)}
    for sig in saved:signal.signal(sig,interrupted)
    try:
        arm_phase(startup_end)
        owner=S.Owner()
        run.start();result["native_started"]=True
        result["startup_complete_monotonic_ns"]=time.monotonic_ns()
        require_current_replay(value, run, candidate)
        before=run.verify();atomic(output/"before-signed.json",before);result["before_signed_replay"]=before
        identity_logs=output/"prefix-authentication";identity_logs.mkdir(mode=0o700)
        image=candidate["roles"]["generator"]
        generator=dict(path=str(store.verify(image["sha256"],image["bytes"])),sha256=image["sha256"])
        authentication=prefix_session(run,generator,S,identity_logs,startup_end,
            {str(ROOT/name):sha for name,sha in value["source_sha256"].items()},overall_deadline=work_cap)
        retained_prefix(run,value["historical_capture"],before,authentication)
        result["before_authentication_complete_monotonic_ns"]=time.monotonic_ns()
        arm_phase(work_cap-phases["live_finalization_seconds"])
        atomic(output/"result.json",result,replace=True)
        images=output/"bin";images.mkdir(mode=0o700)
        pin=candidate["roles"][ROLE];executable=images/ROLE;store.materialize(pin["sha256"],executable,pin["bytes"])
        logs=output/"driver-supervisor";logs.mkdir(mode=0o700)
        driver_end=min(time.monotonic()+phases["driver_seconds"],work_cap-phases["live_finalization_seconds"]-phases["driver_supervision_cleanup_seconds"])
        arm_phase(driver_end+phases["driver_supervision_cleanup_seconds"])
        receipt=S.isolated_supervise(runtime_argv(value,executable),environment(),ROOT,logs,phases["driver_seconds"],phases["driver_supervision_cleanup_seconds"]-1,
            publication_seconds=min(5,(phases["driver_supervision_cleanup_seconds"]-1)/4),whole_deadline=driver_end,final_deadline=driver_end+phases["driver_supervision_cleanup_seconds"])
        atomic(output/"driver-receipt.json",supervision_record(receipt))
        result["driver_exit_code"]=receipt["exit_code"]
        need(receipt["cleanup"]["remaining_owned"]==0 and receipt["cleanup"]["census_complete"] is True
            and receipt["resources_closed"] is True, "PILOT_DRIVER_CLEANUP_UNKNOWN")
        need(receipt["failure"] is None and receipt["exit_code"]==0,"PILOT_RUNTIME_LIFECYCLE_FAILED")
        result["status"]="PASS"
    except BaseException as error:
        result["status"]="FAIL"
        if getattr(error,"inner_code",None):result["prefix_inner_code"]=error.inner_code
        result["failure_code"]=str(error) if isinstance(error,Refused) and C.SAFE.fullmatch(str(error)) else "PILOT_STARTUP_OR_DRIVER_FAILED"
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        live_finalize(value,run,result,S,min(time.monotonic()+phases["live_finalization_seconds"],work_cap),authentication)
        cleanup(run,result,end-publication,owner,S)
        result["inner_finished_monotonic_ns"]=time.monotonic_ns()
        try:
            arm_phase(end)
            atomic(output/"result.json",result,replace=True)
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
            for sig,handler in saved.items():signal.signal(sig,handler)
    return 0 if result["status"]=="PASS" and result.get("monetary_census",{}).get("status")=="PASS" else 1

def execute(args):
    value,run,_,_=preflight(args,charged=True)
    invocation_check(value,run)
    output=Path(value["output_directory"]);output.mkdir(mode=0o700)
    invoked=dict(schema="cec-llwr-two-payment-invocation-v1",attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),
        authorization_id=AUTHORIZATION_ID,authorization_extension=value["authorization_extension"],
        retained_debit=1,fresh_debit=0,lifetime_retained_consumed=17,monotonic_ns=time.monotonic_ns(),utc=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()))
    atomic(run.path/"evidence"/(value["attempt_id"]+"-invoked.json"),invoked)
    result=dict(schema=RESULT,status="RUNNING",attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),
        manifest_sha256=run.manifest_hash,planned=2,cleanup="PENDING",native_started=False)
    atomic(output/"result.json",result)
    parent=Path("/proc/self/ns/net").stat()
    argv=["/usr/bin/unshare","--user","--map-current-user","--keep-caps","--net",sys.executable,"-B",str(Path(__file__).resolve()),"_inner",
        "--plan",str(args.plan),"--attempt-ledger",str(args.attempt_ledger),"--driver-plan",str(args.driver_plan),"--parent-netns",f"{parent.st_dev}:{parent.st_ino}"]
    S=C.load("scripts/cec-llwr-owned-supervisor.py","llwr_pilot_outer_supervisor")
    logs=output/"native-supervisor";logs.mkdir(mode=0o700)
    receipt=S.supervise(argv,environment(),ROOT,logs,PHASES["controller_seconds"],70,publication_seconds=5)
    atomic(output/"native-supervisor.json",supervision_record(receipt))
    result=read(output/"result.json")
    if receipt["failure"] is not None or receipt["exit_code"]!=0 or result.get("cleanup")!="STOPPED_REAPED":
        result["status"]="FAIL"
        result.setdefault("failure_code","PILOT_OUTER_EXECUTION_FAILED")
    # The maintained supervisor independently authenticates/reaps descendants.
    if receipt.get("cleanup",{}).get("remaining_owned")==0 and receipt.get("cleanup",{}).get("census_complete") is True:
        result["outer_cleanup"]="STOPPED_REAPED"
        if result["cleanup"]=="PENDING":result["cleanup"]="STOPPED_REAPED"
    atomic(output/"result.json",result,replace=True)
    return 0 if result["status"]=="PASS" else 1

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("preflight","execute","_inner"))
    parser.add_argument("--plan",required=True,type=Path)
    parser.add_argument("--attempt-ledger",required=True,type=Path)
    parser.add_argument("--driver-plan",required=True,type=Path)
    parser.add_argument("--parent-netns")
    args=parser.parse_args()
    os.umask(0o077)
    try:
        if args.command=="preflight":
            preflight(args);print("PILOT_READONLY_PREFLIGHT_PASS");return 0
        return inner(args) if args.command=="_inner" else execute(args)
    except BaseException as error:
        code=str(error) if isinstance(error,Refused) and C.SAFE.fullmatch(str(error)) else "PILOT_SAFE_FAILURE"
        print(code,file=sys.stderr);return 1

if __name__=="__main__":raise SystemExit(main())
