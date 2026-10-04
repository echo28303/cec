#!/usr/bin/env python3
"""Validate and execute an immutable, finite 24-run matched NSR declaration.

This helper declares no rates and initializes no network. It calls the maintained
runner once per selected formal row, retaining immutable intent/result sidecars.
Only a contiguous PASS prefix may continue; failures require a prospective new
declaration. Driver Instant offsets, host event clocks and native header clocks
remain separate.
"""
from __future__ import annotations

import argparse
import ast
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

HEX = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MODES = ("cec","bft-control")
FIELDS = {"schema","campaign_id","first_mode","native_artifact_build","auxiliary_artifact_build",
    "runner_sha256","executor_sha256","source","profile_identity","artifact_roles","configuration",
    "timers","clock","offering","definitions","discovery_evidence","engine_guard_candidate","runs","revision"}
ROW_FIELDS = {"index","cell","mode","repetition","plan_path","plan_sha256","run_dir"}
TIMERS = dict(checkpoint_interval_ms=15000,native_commit_ms=15000,native_empty_interval_ms=15000)
CLOCKS = dict(campaign_events="HOST_MONOTONIC_NANOSECONDS",
    driver_actions="SINGLE_PROCESS_INSTANT_ORIGIN_NANOSECONDS",native_headers="NATIVE_HEADER_RFC3339_UTC")
SECOND = 1_000_000_000
PRESSURE_DECLARATION_SHA256 = "c9f73e359e46dd8651ef2cdd899ce869a819800e7b61443af111f8a97f5cc7e4"
PRESSURE_DECLARATION_RELATIVE = "scripts/cec-nsr-pressure-policy-v4.json"
PURPOSES = {"safe-e2e":"E2E", "safe-pp":"PP", "pressure-pp":"PP"}
PIN_NAMES = {"plan", "result", "population", "generator", "queue"}
PARTITIONS = {"COMPLETED","TIMED_OUT","REJECTED","NOT_DISPATCHED","LATE","INVALID_EVIDENCE",
    "FAILED","INTERRUPTED_UNKNOWN","BACKLOG","UNKNOWN"}


class Refused(RuntimeError):
    pass


def need(value,code):
    if not value: raise Refused(code)


def digest(path):
    with Path(path).open("rb") as stream: return hashlib.file_digest(stream,"sha256").hexdigest()


def load_module(path,name):
    loader = importlib.machinery.SourceFileLoader(name,str(path)); spec = importlib.util.spec_from_loader(name,loader)
    value = importlib.util.module_from_spec(spec); sys.modules[name] = value
    old = sys.dont_write_bytecode; sys.dont_write_bytecode = True
    try: loader.exec_module(value)
    finally: sys.dont_write_bytecode = old
    return value


def matrix(first_mode):
    need(first_mode in MODES,"BALANCED_FIRST_MODE")
    values = []
    for number in range(1,7):
        start = first_mode if number % 2 else MODES[1-MODES.index(first_mode)]
        other = MODES[1-MODES.index(start)]
        for mode,repetition in ((start,1),(other,1),(other,2),(start,2)):
            values.append(dict(index=len(values)+1,cell=f"F{number}",mode=mode,repetition=repetition))
    return values


def text(value,maximum=2048):
    return type(value) is str and 0 < len(value) <= maximum and "\x00" not in value


def validate_structure(value,nsr):
    need(type(value) is dict and set(value) == FIELDS and value["schema"] == "cec-nsr-campaign-plan-v1","CAMPAIGN_SCHEMA")
    need(text(value["campaign_id"],64) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",value["campaign_id"]),"CAMPAIGN_ID")
    for key in ("native_artifact_build","auxiliary_artifact_build","runner_sha256","executor_sha256"):
        need(type(value[key]) is str and HEX.fullmatch(value[key]),"EXACT_CAMPAIGN_HASH")
    revision = value["revision"]
    revision_fields = {"parent_campaign_path","parent_campaign_sha256","retained_prefix_count","failed_attempt_id","reason"}
    methodology = type(revision) is dict and revision.get("kind") == "F5_ACQUISITION_BLOCK_V1"
    if methodology:
        revision_fields |= {"kind","repair_evidence","superseded_attempt_ids"}
        if "native_adjudication" in revision:
            revision_fields.add("native_adjudication")
            exact(revision["native_adjudication"],{"path","sha256"},"F5_NATIVE_ADJUDICATION_PIN")
            need(text(revision["native_adjudication"]["path"],4096)
                and Path(revision["native_adjudication"]["path"]).is_absolute()
                and type(revision["native_adjudication"]["sha256"]) is str
                and HEX.fullmatch(revision["native_adjudication"]["sha256"]),"F5_NATIVE_ADJUDICATION_PIN")
        need(set(revision) == revision_fields,"CAMPAIGN_REVISION_SCHEMA")
        exact(revision["repair_evidence"],{"path","sha256"},"F5_REPAIR_PIN_SCHEMA")
        need(text(revision["repair_evidence"]["path"],4096) and Path(revision["repair_evidence"]["path"]).is_absolute()
            and type(revision["repair_evidence"]["sha256"]) is str and HEX.fullmatch(revision["repair_evidence"]["sha256"]),
            "F5_REPAIR_PIN_SCHEMA")
        need(revision["retained_prefix_count"] == 16 and type(revision["retained_prefix_count"]) is int
            and revision["failed_attempt_id"] == "NSR-53"
            and revision["reason"] == "NATIVE_MEMPOOL_BRACKET_ACQUISITION_REPAIR"
            and revision["superseded_attempt_ids"] == ["NSR-51","NSR-52","NSR-53"],"F5_REPAIR_REVISION_SCOPE")
    need(revision is None or type(revision) is dict and set(revision) == revision_fields
        and text(revision["parent_campaign_path"],4096)
        and Path(revision["parent_campaign_path"]).is_absolute() and type(revision["parent_campaign_sha256"]) is str
        and HEX.fullmatch(revision["parent_campaign_sha256"]) and nsr.integer(revision["retained_prefix_count"],0,23)
        and type(revision["failed_attempt_id"]) is str and re.fullmatch(r"NSR-\d{2}",revision["failed_attempt_id"])
        and type(revision["reason"]) is str and re.fullmatch(r"[A-Z][A-Z0-9_]{3,127}",revision["reason"]),"CAMPAIGN_REVISION_SCHEMA")
    source = value["source"]
    need(type(source) is dict and set(source) == {"head","dirty_status_sha256","source_manifest"}
        and type(source["head"]) is str and re.fullmatch(r"[0-9a-f]{40}",source["head"])
        and type(source["dirty_status_sha256"]) is str and HEX.fullmatch(source["dirty_status_sha256"]),"CAMPAIGN_SOURCE_SCHEMA")
    sources = source["source_manifest"]
    need(type(sources) is dict and 2 <= len(sources) <= 4096
        and {"scripts/cec-nsr.py","scripts/cec-nsr-campaign.py"} <= set(sources),"CAMPAIGN_SOURCE_MANIFEST")
    for name,sha in sources.items():
        need(text(name,512) and not Path(name).is_absolute() and ".." not in Path(name).parts
            and type(sha) is str and HEX.fullmatch(sha),"CAMPAIGN_SOURCE_PATH")
    configuration = value["configuration"]
    need(type(configuration) is dict and configuration == dict(validator_count=9,fixed_fee_atomic="1",
        consensus_limits=nsr.LIMITS,local_resources=nsr.RESOURCES),"CAMPAIGN_CONFIGURATION")
    need(value["timers"] == TIMERS and all(type(item) is int for item in value["timers"].values()),"CAMPAIGN_FIXED_TIMERS")
    clock = value["clock"]
    need(type(clock) is dict and set(clock) == set(CLOCKS)|{"boot_id"}
        and all(clock.get(key) == item for key,item in CLOCKS.items())
        and type(clock["boot_id"]) is str and UUID.fullmatch(clock["boot_id"]),"CAMPAIGN_CLOCK_DOMAINS")
    offering = value["offering"]
    need(type(offering) is dict and set(offering) == {"safe_arrival_interval_ms","pressure_arrival_interval_ms","selection_note"}
        and nsr.integer(offering["safe_arrival_interval_ms"],1,5000)
        and nsr.integer(offering["pressure_arrival_interval_ms"],1,5000)
        and offering["pressure_arrival_interval_ms"] < offering["safe_arrival_interval_ms"]
        and text(offering["selection_note"]),"CAMPAIGN_DECLARED_RATES")
    definitions = value["definitions"]
    need(type(definitions) is dict and set(definitions) == {"warmup","scheduling","counter_selectors","byte_accounting"},"CAMPAIGN_DEFINITIONS")
    need(definitions["warmup"] == dict(excluded_from_measured=True,independent_actions=1,chain_actions=0)
        and type(definitions["warmup"].get("excluded_from_measured")) is bool
        and type(definitions["warmup"].get("independent_actions")) is int
        and type(definitions["warmup"].get("chain_actions")) is int,"CAMPAIGN_WARMUP")
    need(definitions["scheduling"] == {f"F{i}":"SERIAL_CLOSED_LOOP_FOUR_CHAINS" if i == 6 else "INDEPENDENT_OPEN_LOOP"
        for i in range(1,7)},"CAMPAIGN_SCHEDULING")
    selectors = definitions["counter_selectors"]; accounting = definitions["byte_accounting"]
    need(type(selectors) is list and 1 <= len(selectors) <= 128 and all(text(item,128) for item in selectors)
        and len(set(selectors)) == len(selectors) and type(accounting) is dict and 1 <= len(accounting) <= 32
        and all(text(key,128) and text(item) for key,item in accounting.items()),"CAMPAIGN_ACCOUNTING_DEFINITIONS")
    evidence = value["discovery_evidence"]
    need(type(evidence) is list and 1 <= len(evidence) <= 8,"CAMPAIGN_DISCOVERY_BOUND")
    for row in [*evidence,value["engine_guard_candidate"]]:
        need(type(row) is dict and set(row) == {"path","sha256"} and text(row["path"],4096)
            and Path(row["path"]).is_absolute() and type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]),"CAMPAIGN_REFERENCED_BYTES")
    roles = value["artifact_roles"]
    need(type(roles) is dict and set(roles) == {"native","auxiliary"},"CAMPAIGN_ROLE_SCHEMA")
    for family in roles.values():
        need(type(family) is dict and 1 <= len(family) <= 32 and all(text(name,64)
            and type(sha) is str and HEX.fullmatch(sha) for name,sha in family.items()),"CAMPAIGN_ROLE_HASHES")
    rows = value["runs"]; expected = matrix(value["first_mode"])
    need(type(rows) is list and len(rows) == 24,"CAMPAIGN_MATRIX_DENOMINATOR")
    paths,plans = set(),set()
    for row,wanted in zip(rows,expected):
        need(type(row) is dict and set(row) == ROW_FIELDS and all(row.get(key) == item for key,item in wanted.items())
            and type(row["index"]) is int and type(row["repetition"]) is int,"CAMPAIGN_BALANCED_ORDER")
        need(text(row["plan_path"],4096) and text(row["run_dir"],4096) and Path(row["plan_path"]).is_absolute()
            and Path(row["run_dir"]).is_absolute() and type(row["plan_sha256"]) is str and HEX.fullmatch(row["plan_sha256"]),"CAMPAIGN_ROW_PATHS")
        need(row["run_dir"] not in paths and row["plan_path"] not in plans,"CAMPAIGN_FRESH_DISTINCT_PATHS")
        paths.add(row["run_dir"]); plans.add(row["plan_path"])
    return value


def validate_run_plans(value,plans,nsr):
    need(len(plans) == 24,"CAMPAIGN_RUN_PLAN_CENSUS")
    ids = set()
    ignored = {"logical_id","mode","repetition","replacement_for","repair_reason",
        "methodology_replacement_for","methodology_repair_evidence","allocation_purpose"}
    revision = value["revision"]
    for row,plan in zip(value["runs"],plans):
        nsr.validate_plan(plan)
        need(plan["stage"] == "formal" and all(plan[key] == row[key] for key in ("cell","mode","repetition")),"CAMPAIGN_FORMAL_SCOPE")
        methodology = type(revision) is dict and revision.get("kind") == "F5_ACQUISITION_BLOCK_V1"
        need(methodology or not any(key in plan for key in ("methodology_replacement_for","methodology_repair_evidence")),
             "F5_REPAIR_UNDECLARED_BLOCK")
        if methodology:
            expected = {"methodology_replacement_for": f"NSR-{row['index']+34:02}",
                "methodology_repair_evidence":revision["repair_evidence"]}
            need(plan.get("replacement_for") is None and plan.get("repair_reason") is None,"F5_REPAIR_LEGACY_REPLACEMENT")
            if row["index"] == 17 and "native_adjudication" in revision:
                need(plan.get("methodology_replacement_for") == "NSR-51"
                    and type(plan.get("methodology_repair_evidence")) is dict,"F5_NATIVE_ADJUDICATION_PLAN")
            else:
                need(all(plan.get(key) == item for key,item in expected.items()) if 17 <= row["index"] <= 19
                    else not any(key in plan for key in expected),"F5_REPAIR_PLAN_BINDING")
        elif revision is None or row["index"] > revision["retained_prefix_count"]+1:
            need(plan.get("replacement_for") is None and plan.get("repair_reason") is None,"CAMPAIGN_UNDECLARED_REPLACEMENT")
        elif row["index"] == revision["retained_prefix_count"]+1:
            need(plan.get("replacement_for") == revision["failed_attempt_id"]
                and plan.get("repair_reason") == revision["reason"],"CAMPAIGN_REPLACEMENT_PLAN_BINDING")
        need(plan["logical_id"] not in ids,"CAMPAIGN_DISTINCT_LOGICAL_IDS"); ids.add(plan["logical_id"])
    for offset in range(0,24,4):
        reference = {key:item for key,item in plans[offset].items() if key not in ignored}
        need(all({key:item for key,item in plan.items() if key not in ignored} == reference
            for plan in plans[offset:offset+4]),"CAMPAIGN_MATCHED_CELL_PARAMETERS")
    for plan in plans:
        if plan["cell"] in ("F3","F4"):
            need(plan["arrival_interval_ms"] == value["offering"]["safe_arrival_interval_ms"],"CAMPAIGN_COMMON_SAFE_RATE")
        if plan["cell"] == "F5":
            need(plan["arrival_interval_ms"] == value["offering"]["pressure_arrival_interval_ms"],"CAMPAIGN_COMMON_PRESSURE_RATE")
    steady = [plan for plan in plans if plan["cell"] in ("F3","F4")]
    need(len({plan["drain_seconds"] for plan in steady}) == 1,"CAMPAIGN_SHARED_STEADY_DRAIN")
    return plans


def source_snapshot(repository):
    head = subprocess.check_output(["git","rev-parse","HEAD"],cwd=repository,text=True).strip()
    dirty = subprocess.check_output(["git","status","--porcelain=v1","-z","--untracked-files=all"],cwd=repository)
    need(len(dirty) <= 4*1024**2,"CAMPAIGN_DIRTY_INVENTORY_BOUND")
    return head,hashlib.sha256(dirty).hexdigest()


def private_file(path,local=None,maximum=4*1024**2,require_private=True):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_file() and not path.is_symlink()
        and (not require_private or path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0)
        and path.stat().st_size <= maximum and (local is None or path.is_relative_to(local)),"CAMPAIGN_PRIVATE_FILE")
    return path


def verify_seal(context):
    value,repository = context["campaign"],context["repository"]
    need(digest(context["campaign_path"]) == context["campaign_sha256"],"CAMPAIGN_BYTES_CHANGED")
    need(source_snapshot(repository) == (value["source"]["head"],value["source"]["dirty_status_sha256"]),"CAMPAIGN_SOURCE_IDENTITY_CHANGED")
    need(Path("/proc/sys/kernel/random/boot_id").read_text().strip() == value["clock"]["boot_id"],"CAMPAIGN_BOOT_CHANGED")
    need(digest(repository/"scripts/cec-nsr.py") == value["runner_sha256"]
        and digest(Path(__file__)) == value["executor_sha256"],"CAMPAIGN_RUNNER_CHANGED")
    for relative,sha in value["source"]["source_manifest"].items():
        path = repository/relative
        need(path.resolve(strict=True) == path and path.is_file() and digest(path) == sha,"CAMPAIGN_SOURCE_BYTES_CHANGED")
    for row in value["discovery_evidence"]:
        need(digest(private_file(row["path"])) == row["sha256"],"CAMPAIGN_REFERENCED_BYTES_CHANGED")
    guard = value["engine_guard_candidate"]
    need(digest(private_file(guard["path"],require_private=False)) == guard["sha256"],"CAMPAIGN_REFERENCED_BYTES_CHANGED")
    for row in value["runs"]:
        need(digest(private_file(row["plan_path"],context["local"])) == row["plan_sha256"],"CAMPAIGN_RUN_PLAN_CHANGED")
    parent = context.get("parent_context")
    if parent is not None:
        if value["revision"].get("kind") == "F5_ACQUISITION_BLOCK_V1":
            need(all(digest(path) == sha for path,sha in parent["methodology_original_pins"]),
                 "F5_REPAIR_PARENT_BYTES_CHANGED")
            parent["completed_prefix"] = parent["frozen_executor"].completed_prefix(parent,allow_failed_next=True)
        else:
            verify_seal(parent)
            parent["completed_prefix"] = completed_prefix(parent,allow_failed_next=True)
        validate_revision(context,parent)


def runner_args(context,index):
    need(type(index) is int and 1 <= index <= 24,"CAMPAIGN_SELECTED_INDEX_BOUND")
    row = context["campaign"]["runs"][index-1]; value = context["campaign"]
    return argparse.Namespace(repository=str(context["repository"]),plan=row["plan_path"],run_dir=row["run_dir"],
        artifact_build=value["native_artifact_build"],auxiliary_build=value["auxiliary_artifact_build"],
        engine_guard_candidate=value["engine_guard_candidate"]["path"],campaign_plan_sha256=context["campaign_sha256"])


def runner_argv(context,index):
    args = runner_args(context,index)
    result = [sys.executable,"-B",str(context["repository"]/"scripts/cec-nsr.py"),"run"]
    for key in ("repository","plan","run_dir","artifact_build","auxiliary_build","engine_guard_candidate","campaign_plan_sha256"):
        result += ["--"+key.replace("_","-"),getattr(args,key)]
    return result


def attempt_ledger(context):
    value = context["nsr"].read(private_file(context["local"]/"attempts.json"))
    need(type(value) is dict and value.get("schema") == "cec-nsr-attempt-ledger-v1"
        and value.get("maximum_initializer_attempts") == 64 and type(value.get("maximum_initializer_attempts")) is int
        and value.get("historical_ledgers_reset") is False and type(value.get("attempts")) is list
        and len(value["attempts"]) <= 64 and all(type(row) is dict for row in value["attempts"])
        and type(value.get("allocation")) is dict
        and all(type(value["allocation"].get(bucket)) is int and 0 <= value["allocation"][bucket] <= 64
            for bucket in ("formal","repair")),"CAMPAIGN_ATTEMPT_LEDGER")
    return value


def bind_accounting(context):
    """Resolve the sealed bundle even when no pending runner preflight exists."""
    nsr,value = context["nsr"],context["campaign"]
    artifacts = nsr.module(context["repository"]/"scripts/cec_artifacts.py","campaign_artifacts")
    store = artifacts.Store(artifacts.resolve_store_root(),create=False)
    selected,auxiliary = store.select(value["auxiliary_artifact_build"])
    need(selected == value["auxiliary_artifact_build"]
        and value["artifact_roles"]["auxiliary"] == {name:row["sha256"] for name,row in auxiliary["roles"].items()},
        "CAMPAIGN_ACCOUNTING_BUNDLE_BINDING")
    for name,sha in auxiliary.get("provenance",{}).get("source_manifest",{}).items():
        need(value["source"]["source_manifest"].get(name) == sha,"CAMPAIGN_BUNDLE_SOURCE_COVERAGE")
    row = auxiliary["roles"].get("nsr_accounting")
    need(type(row) is dict and type(row.get("sha256")) is str and HEX.fullmatch(row["sha256"])
        and type(row.get("bytes")) is int and row["bytes"] > 0,"CAMPAIGN_ACCOUNTING_ROLE")
    image = store.verify(row["sha256"],row["bytes"])
    accounting = nsr.module(image,"campaign_pressure_accounting_"+value["auxiliary_artifact_build"])
    need(callable(getattr(accounting,"public_pressure_accounting",None)),"CAMPAIGN_ACCOUNTING_MODULE")
    context.update(store=store,auxiliary=auxiliary,accounting=accounting)



def exact(value, fields, code):
    need(type(value) is dict and set(value) == set(fields), code)


def discovery_queues(samples, bridge, plan, mode, accounting):
    """Original host samples only; both fixed cutoff and generation are explicit."""
    need(type(samples) is list and 5 <= len(samples) <= 16384, "DISCOVERY_QUEUE_SAMPLE_BOUND")
    lower, upper = bridge["host_lower_ns"], bridge["host_upper_ns"]
    offered = plan["offered_interval_ms"] * 1_000_000
    total = offered + plan["drain_seconds"] * SECOND
    groups = {key: [] for key in ("baseline", "offer", "drain", "postdrain")}
    previous = None
    for sample in samples:
        need(type(sample) is dict and sample.get("complete") is True, "DISCOVERY_QUEUE_INCOMPLETE")
        start, finish = sample.get("started_ns"), sample.get("finished_ns")
        need(type(start) is int and type(finish) is int and 0 <= start <= finish
             and (previous is None or previous <= start), "DISCOVERY_QUEUE_CLOCK")
        previous = finish
        nodes = sample.get("nodes")
        need(type(nodes) is list and len(nodes) == 9, "DISCOVERY_QUEUE_NINE_NODES")
        observations = []
        for index, row in enumerate(nodes):
            need(type(row) is dict and row.get("operator_index") == index and type(row.get("operator_index")) is int
                 and row.get("errors") == [] and type(row.get("metrics")) is dict,
                 "DISCOVERY_QUEUE_NODE_IDENTITY")
            generation = accounting._generation(row.get("generation"))
            need(generation is not None, "DISCOVERY_QUEUE_GENERATION")
            observations.append(dict(generation=generation, values=accounting._pressure_queues(row, mode)))
        phase = ("baseline" if finish <= lower else "offer" if upper <= start and finish <= lower + offered
                 else "drain" if upper + offered <= start and finish <= lower + total
                 else "postdrain" if upper + total <= start else None)
        if phase:
            groups[phase].append(dict(start=start, finish=finish, nodes=observations))
    need(groups["baseline"] and len(groups["offer"]) >= 2 and groups["drain"] and groups["postdrain"],
         "DISCOVERY_QUEUE_PHASES_MISSING")
    base = groups["baseline"][-1]
    selected = [base, *groups["offer"], *groups["drain"], groups["postdrain"][0]]
    growth, drained = 0, True
    for index in range(9):
        initial = base["nodes"][index]
        need(all(sample["nodes"][index]["generation"] == initial["generation"] for sample in selected),
             "DISCOVERY_QUEUE_GENERATION_CHANGED")
        for key, value in initial["values"].items():
            observed = [sample["nodes"][index]["values"][key] for sample in selected]
            need(all((item is None) == (value is None) for item in observed), "DISCOVERY_QUEUE_APPLICABILITY_CHANGED")
            if value is None:
                continue
            growth += max(0, max(sample["nodes"][index]["values"][key] for sample in groups["offer"]) - value)
            drained = drained and groups["drain"][-1]["nodes"][index]["values"][key] <= value \
                and groups["postdrain"][0]["nodes"][index]["values"][key] <= value
    return dict(offer_queue_growth=growth, drained_at_fixed_cutoff=drained,
                observed_offer_samples=len(groups["offer"]), generation_count_per_node=1, nodes=9)

def discovery_row(row, payload, candidate, nsr, accounting):
    purpose, mode = row["purpose"], row["mode"]
    plan, result, original, trace, samples = (payload[key] for key in ("plan", "result", "population", "generator", "queue"))
    nsr.validate_plan(plan)
    pressure = purpose == "pressure-pp"
    interval = candidate["offering"]["pressure_arrival_interval_ms" if pressure else "safe_arrival_interval_ms"]
    need(plan["stage"] == "discovery" and plan["mode"] == mode and plan["population"] == PURPOSES[purpose]
         and plan["arrival_interval_ms"] == interval and plan["resource_profile"] == "production"
         and plan["issuer_workers"] == 4 and plan["preparation_workers"] == 8 and not plan["faults"]
         and not plan.get("batch_observation", False), "DISCOVERY_MATCHED_PLAN")
    need(plan.get("pressure_discovery", False) is pressure and plan["drain_seconds"] == 240
         and (plan["offered_interval_ms"] == 120000 if pressure else plan["offered_interval_ms"] >= 120000),
         "DISCOVERY_MEASURED_WINDOW")
    expected = dict(schema="cec-nsr-native-result-v1", status="PASS", stage="discovery", mode=mode,
        logical_id=plan["logical_id"], population=plan["population"], planned=plan["count"],
        plan_sha256=row["pins"]["plan"]["sha256"], source_head=candidate["source"]["head"],
        artifact_build=candidate["native_artifact_build"], auxiliary_build=candidate["auxiliary_artifact_build"],
        cleanup="STOPPED", owned_survivors=0, privacy_status="PASS", verified_replay="PASS",
        private_history_unchanged="PASS", counter_status="PASS", endpoints_complete=True,
        resource_profile="production", pressure_discovery=pressure)
    need(type(result) is dict and all(result.get(key) == value and type(result.get(key)) is type(value)
         for key, value in expected.items()), "DISCOVERY_NATIVE_RESULT_NOT_POSITIVE")
    need(type(result.get("value_checks")) is dict and result["value_checks"].get("status") == "PASS",
         "DISCOVERY_VALUE_CHECKS_NOT_POSITIVE")
    timers = dict(timeout_commit="15000ms", empty_interval="15000ms", mempool_recheck=True, native_block_bytes=33554432)
    need(type(result.get("timers")) is list and len(result["timers"]) == 9
         and all(value == timers and type(value.get("mempool_recheck")) is bool for value in result["timers"]),
         "DISCOVERY_FIXED_TIMERS")
    need(trace.get("schema") == "cec-concurrent-load-trace-v5"
         and trace.get("mode") == mode
         and trace.get("kind") == ("real_wallet" if plan["population"] == "E2E" else "consensus_only"),
         "DISCOVERY_GENERATOR_TRACE_MODE")
    expected_bounds = dict(measured_actions=plan["count"], spacing_ns=interval * 1_000_000,
        per_action_limit_ns=plan["action_deadline_seconds"] * SECOND, drain_limit_ns=240 * SECOND,
        issuer_workers=4, preparation_workers=8,
        preparation_deadline_seconds=plan["preparation_deadline_seconds"], calibration_only=False)
    need(type(trace.get("bounds")) is dict and all(trace["bounds"].get(key) == value
         and type(trace["bounds"].get(key)) is type(value) for key, value in expected_bounds.items()),
         "DISCOVERY_GENERATOR_BOUND_PARAMETERS")
    measured = accounting.action_population(trace, plan["count"], trace_sha256=row["pins"]["generator"]["sha256"])
    keys = {"planned", "known_distinct_ids", "completed_unique", "terminal_populations", "offered", "offered_false",
            "offered_unknown", "dispatched", "dispatched_false", "dispatched_unknown", "admitted", "admitted_false",
            "admitted_unknown", "arrival_start_ns", "arrival_window_end_ns", "global_drain_deadline_ns", "scheduling", "lateness"}
    need(type(original) is dict and original.get("schema") == "cec-nsr-population-v1"
         and all(original.get(key) == measured[key] for key in keys), "DISCOVERY_POPULATION_NOT_ORIGINAL_TRACE")
    need(result.get("completed_unique") == measured["completed_unique"]
         and result.get("terminal_populations") == measured["terminal_populations"], "DISCOVERY_RESULT_CENSUS_MISMATCH")
    count = plan["count"]
    need(measured["offered"] == measured["dispatched"] == count
         and (pressure or measured["completed_unique"] > 0 and measured["admitted"] > 0)
         and measured["admitted_unknown"] == 0 and measured["known_distinct_ids"] == count,
         "DISCOVERY_GENERATOR_NOT_OBSERVED")
    need(measured["arrival_window_end_ns"] - measured["arrival_start_ns"] == plan["offered_interval_ms"] * 1_000_000
         and measured["global_drain_deadline_ns"] - measured["arrival_window_end_ns"] == plan["drain_seconds"] * SECOND,
         "DISCOVERY_TRACE_WINDOW_MISMATCH")
    need(all(detail["clocks"]["scheduled_ns"] == measured["arrival_start_ns"] + index * interval * 1_000_000
             for index, detail in enumerate(measured["actions"])), "DISCOVERY_CONFIGURED_RATE_WITHOUT_SCHEDULE")
    for name in accounting.LATENESS:
        timing = measured["lateness"][name]
        need(timing["samples"] == count and timing["missing"] == timing["observation_order"] == 0
             and type(timing["max_ns"]) is int and timing["max_ns"] >= 0
             and (plan["population"] == "E2E" and name == "schedule_to_first_http_dispatch"
                  or timing["max_ns"] <= interval * 1_000_000), "DISCOVERY_GENERATOR_LIMITED")
    # Real-wallet first HTTP follows bootstrap/history/proving service. Its
    # service time is measured, rather than mistaken for issuer scheduling.
    dispatches, service_lags, dequeue_lags = [], [], []
    for raw, detail in zip(trace["actions"], measured["actions"]):
        clocks = detail["clocks"]
        dequeue, scheduled, offered, dispatch, cutoff = (raw.get("dequeued_ns"), clocks["scheduled_ns"],
            clocks["offered_ns"], clocks["dispatch_ns"], clocks["effective_cutoff_ns"])
        need(type(dequeue) is int and type(cutoff) is int
             and offered <= dequeue <= dispatch <= cutoff, "DISCOVERY_GENERATOR_CAUSAL_CLOCKS")
        need(plan["population"] != "E2E" or dequeue - scheduled <= interval * 1_000_000,
             "DISCOVERY_GENERATOR_LIMITED")
        dispatches.append(dispatch); service_lags.append(dispatch - dequeue)
        dequeue_lags.append(dequeue - scheduled)
    ordered = sorted(dispatches)
    gaps = [right-left for left,right in zip(ordered,ordered[1:])]
    quarters = [service_lags[index*count//4:(index+1)*count//4] for index in range(4)]
    delivery = dict(offer_semantics="ELIGIBLE_WALLET_INTENT" if plan["population"] == "E2E" else "PREPARED_HTTP_SUPPLY",
        first_http_offer_window=sum(measured["arrival_start_ns"] <= stamp < measured["arrival_window_end_ns"]
                                    for stamp in dispatches),
        first_http_fixed_drain=sum(measured["arrival_window_end_ns"] <= stamp <= measured["global_drain_deadline_ns"]
                                   for stamp in dispatches),
        first_http_samples=count, first_http_span_ns=ordered[-1]-ordered[0],
        first_http_gap_min_ns=min(gaps) if gaps else None, first_http_gap_max_ns=max(gaps) if gaps else None,
        schedule_to_first_http_max_ns=measured["lateness"]["schedule_to_first_http_dispatch"]["max_ns"],
        schedule_to_dequeue_max_ns=max(dequeue_lags), dequeue_to_first_http_max_ns=max(service_lags),
        dequeue_to_first_http_quarter_mean_ns=[sum(part)//len(part) if part else None for part in quarters])
    need(trace.get("clock_bridge", {}).get("boot_id") == candidate["clock"]["boot_id"], "DISCOVERY_CLOCK_BOOT_CHANGED")
    bridge = nsr.pressure_clock_bridge(trace, row["pins"]["generator"]["sha256"])
    need(all(node.get("generation", {}).get("boot_id") == candidate["clock"]["boot_id"]
             for sample in samples for node in sample.get("nodes", [])), "DISCOVERY_QUEUE_BOOT_CHANGED")
    observed = discovery_queues(samples, bridge, plan, mode, accounting)
    if pressure:
        pressure_result = accounting.public_pressure_experiment_accounting(result.get("pressure_accounting"))
        actual_backlog = accounting._pressure_backlog(samples, bridge, mode, 9)
        need(pressure_result["mode"] == mode and pressure_result["planned"] == count
             and pressure_result["original_completed_unique"] == measured["completed_unique"]
             and pressure_result["original_terminal_populations"] == measured["terminal_populations"]
             and result["pressure_accounting"]["source"]["original_trace_sha256"] == row["pins"]["generator"]["sha256"]
             and result["pressure_accounting"]["source"]["plan_sha256"] == row["pins"]["plan"]["sha256"],
             "DISCOVERY_PRESSURE_SOURCE_MISMATCH")
        need(result["pressure_accounting"]["source"]["clock_bridge"] == bridge
             and result["pressure_accounting"]["backlog"] == actual_backlog,
             "DISCOVERY_PRESSURE_QUEUE_NOT_ORIGINAL")
        classification = accounting.classify_pressure_experiment(result["pressure_accounting"], trace, samples,
            declaration_sha256=PRESSURE_DECLARATION_SHA256)
        need(classification["classification"] in ("PRESSURE", "STABLE_AT_TESTED_RATE"),
            "DISCOVERY_PRESSURE_ARM_NOT_EVALUABLE")
        need(result.get("pressure_classification") == classification,
            "DISCOVERY_PRESSURE_CLASSIFICATION_NOT_ORIGINAL")
        observed["pressure_classification"] = classification
    else:
        need(measured["admitted"] == measured["completed_unique"] == count
             and observed["drained_at_fixed_cutoff"], "DISCOVERY_SAFE_NOT_SUPPORTED")
    return dict(purpose=purpose, mode=mode, planned=count, actual_offered=measured["offered"],
                actual_dispatched=measured["dispatched"], actual_admitted=measured["admitted"],
                completed_unique=measured["completed_unique"], selected_interval_ms=interval, generator_delivery=delivery, **observed)

def discovery_evidence_authority(decision, candidate, nsr, context=None):
    """Verify an audit/process-guard bridge; preserve original native identity."""
    authority = decision["evidence_authority"]
    if authority is None:
        return candidate
    exact(authority, {"source", "artifact_builds", "bridge"}, "DISCOVERY_EVIDENCE_AUTHORITY_SCHEMA")
    need(type(context) is dict and "store" in context, "DISCOVERY_EVIDENCE_AUTHORITY_CONTEXT")
    store, pins = context["store"], []
    def read_pin(pin, manifest=False):
        exact(pin, {"path", "sha256"}, "DISCOVERY_PIN_SCHEMA")
        need(type(pin["sha256"]) is str and HEX.fullmatch(pin["sha256"]), "DISCOVERY_PIN_HASH")
        path = private_file(pin["path"], maximum=4*1024**2)
        need(not manifest or path == store.root/"builds"/(pin["sha256"]+".json"),
             "DISCOVERY_BRIDGE_CANONICAL_MANIFEST")
        need(digest(path) == pin["sha256"], "DISCOVERY_PIN_BYTES_CHANGED")
        pins.append((path,pin["sha256"]))
        return nsr.read(path,4*1024**2)
    bridge = read_pin(authority["bridge"])
    exact(bridge, {"schema", "original_authority", "final_build_manifests"}, "DISCOVERY_BRIDGE_SCHEMA")
    need(bridge["schema"] == "cec-nsr-original-discovery-final-audit-bridge-v1", "DISCOVERY_BRIDGE_SCHEMA")
    original = read_pin(bridge["original_authority"])
    exact(original, {"schema", "source", "source_manifest_sha256", "build_manifests", "role_maps",
        "publication", "postpublication_review", "scope"}, "DISCOVERY_ORIGINAL_AUTHORITY_SCHEMA")
    need(original["schema"] == "cec-nsr-original-discovery-source-authority-v1", "DISCOVERY_ORIGINAL_AUTHORITY_SCHEMA")
    old, final = original["source"], candidate["source"]
    for source in (old, final):
        exact(source, {"head", "dirty_status_sha256", "source_manifest"}, "DISCOVERY_BRIDGE_SOURCE_SCHEMA")
        need(type(source["head"]) is str and re.fullmatch(r"[0-9a-f]{40}",source["head"])
             and source["dirty_status_sha256"] == hashlib.sha256(b"").hexdigest()
             and type(source["source_manifest"]) is dict and 2 <= len(source["source_manifest"]) <= 4096,
             "DISCOVERY_BRIDGE_FROZEN_SOURCE")
        need(all(text(name,512) and not Path(name).is_absolute() and ".." not in Path(name).parts
            and type(sha) is str and HEX.fullmatch(sha) for name,sha in source["source_manifest"].items()),
            "DISCOVERY_BRIDGE_SOURCE_PATH")
    old_manifest, final_manifest = old["source_manifest"], final["source_manifest"]
    old_sha = hashlib.sha256(nsr.encoded(old_manifest)).hexdigest()
    need(original["source_manifest_sha256"] == old_sha and authority["source"] == dict(head=old["head"],
        dirty_status_sha256=old["dirty_status_sha256"],source_manifest_sha256=old_sha), "DISCOVERY_ORIGINAL_SOURCE_BINDING")
    need(set(old_manifest) == set(final_manifest), "DISCOVERY_BRIDGE_SOURCE_KEYSET")
    changed = {name for name in old_manifest if old_manifest[name] != final_manifest[name]}
    need(changed and changed <= {"scripts/cec-nsr-campaign.py", "crates/cec-lab/tests/nsr_campaign.py",
         "scripts/cec-nsr.py", "crates/cec-lab/tests/nsr_harness.py"}
         and "scripts/cec-nsr-campaign.py" in changed, "DISCOVERY_BRIDGE_SOURCE_DELTA")
    families = {"runtime", "auxiliary", "audit", "component", "calibration", "recovery"}
    for manifests in (original["build_manifests"],bridge["final_build_manifests"],original["role_maps"]):
        need(type(manifests) is dict and set(manifests) == families, "DISCOVERY_BRIDGE_FAMILIES")
    builds = {}
    objects = {}
    for label,source,manifest_pins in (("original",old,original["build_manifests"]),
            ("final",final,bridge["final_build_manifests"])):
        builds[label] = {}
        for family,pin in manifest_pins.items():
            build = read_pin(pin,manifest=True)
            exact(build, {"schema", "roles", "provenance"}, "DISCOVERY_BRIDGE_BUILD_SCHEMA")
            need(build["schema"] == "cec-artifact-build-v1" and type(build["roles"]) is dict
                 and 1 <= len(build["roles"]) <= 64 and type(build["provenance"]) is dict,
                 "DISCOVERY_BRIDGE_BUILD_SCHEMA")
            provenance = build["provenance"]
            need(provenance.get("source_head") == source["head"] and provenance.get("dirty") is False
                 and provenance.get("source_manifest") == source["source_manifest"], "DISCOVERY_BRIDGE_BUILD_SOURCE")
            for role,item in build["roles"].items():
                exact(item, {"sha256", "bytes"}, "DISCOVERY_BRIDGE_ROLE_SCHEMA")
                need(text(role,128) and type(item["sha256"]) is str and HEX.fullmatch(item["sha256"])
                     and type(item["bytes"]) is int and item["bytes"] > 0, "DISCOVERY_BRIDGE_ROLE_SCHEMA")
                objects[(item["sha256"],item["bytes"])] = None
            builds[label][family] = build["roles"]
            need(label != "original" or build["roles"] == original["role_maps"][family],
                 "DISCOVERY_ORIGINAL_ROLE_BINDING")
    for family in families - {"audit", "auxiliary"}:
        need(builds["original"][family] == builds["final"][family], "DISCOVERY_BRIDGE_MEASURED_ROLE_CHANGED")
    old_aux, final_aux = builds["original"]["auxiliary"], builds["final"]["auxiliary"]
    need(set(old_aux) == set(final_aux) and "nsr_harness" in old_aux
         and all(old_aux[role] == final_aux[role] for role in old_aux if role != "nsr_harness"),
         "DISCOVERY_BRIDGE_AUXILIARY_ROLES")
    for label,manifest in (("original",old_manifest),("final",final_manifest)):
        need(builds[label]["auxiliary"]["nsr_harness"]["sha256"] == manifest["scripts/cec-nsr.py"],
             "DISCOVERY_BRIDGE_HARNESS_SOURCE")
    need(final_aux["nsr_harness"]["sha256"] == candidate["runner_sha256"] == digest(Path(nsr.__file__)),
         "DISCOVERY_BRIDGE_CURRENT_HARNESS")
    old_audit, final_audit = builds["original"]["audit"], builds["final"]["audit"]
    need(set(old_audit) == set(final_audit) == {"nsr_campaign", "nsr_recovery_adapter", "nsr_recovery_privacy"}
         and all(old_audit[role] == final_audit[role] for role in old_audit if role != "nsr_campaign"),
         "DISCOVERY_BRIDGE_AUDIT_ROLES")
    for label,manifest in (("original",old_manifest),("final",final_manifest)):
        need(builds[label]["audit"]["nsr_campaign"]["sha256"] == manifest["scripts/cec-nsr-campaign.py"],
             "DISCOVERY_BRIDGE_AUDIT_SOURCE")
    need(final_audit["nsr_campaign"]["sha256"] == candidate["executor_sha256"] == digest(Path(__file__)),
         "DISCOVERY_BRIDGE_CURRENT_EVALUATOR")
    for key,family in (("native","runtime"),("auxiliary","auxiliary")):
        need(authority["artifact_builds"].get(key) == original["build_manifests"][family]["sha256"]
             and candidate[key+"_artifact_build"] == bridge["final_build_manifests"][family]["sha256"]
             and candidate["artifact_roles"][key] == {role:item["sha256"] for role,item in builds["final"][family].items()},
             "DISCOVERY_BRIDGE_ARTIFACT_BINDING")
    exact(authority["artifact_builds"], {"native", "auxiliary"}, "DISCOVERY_EVIDENCE_ARTIFACT_SCHEMA")
    # Verify every distinct immutable payload once, including both audit and harness evaluators.
    for sha,size in objects:
        objects[(sha,size)] = store.verify(sha,size)
    allowed_functions = {"discovery_evidence_authority", "discovery_row", "discovery_decision", "verify_pressure_selection"}
    methodology = type(candidate.get("revision")) is dict and candidate["revision"].get("kind") == "F5_ACQUISITION_BLOCK_V1"
    if methodology:
        allowed_functions |= {"validate_structure","validate_run_plans","verify_seal","validate_revision","preflight",
            "methodology_evidence","frozen_methodology_parent","validate_methodology_revision","methodology_harness_ast",
            "native54_source_context","retained_native54"}
    def execution_ast(item, ignored=allowed_functions, ignore_ast_import=True):
        need(item["bytes"] <= 1024**2, "DISCOVERY_BRIDGE_AUDIT_SOURCE_BOUND")
        tree = ast.parse(objects[(item["sha256"],item["bytes"])].read_bytes())
        if ignored == {"require_formal_quiet"}:
            need(sum(isinstance(node,ast.FunctionDef) and node.name == "require_formal_quiet"
                 for node in tree.body) == 1, "DISCOVERY_BRIDGE_HARNESS_GUARD")
        return [ast.dump(node,include_attributes=False) for node in tree.body
            if not (isinstance(node,ast.FunctionDef) and node.name in ignored)
            and not (ignore_ast_import and isinstance(node,ast.Import) and len(node.names) == 1
                     and node.names[0].name == "ast" and node.names[0].asname is None)]
    need(execution_ast(old_audit["nsr_campaign"]) == execution_ast(final_audit["nsr_campaign"]),
         "DISCOVERY_BRIDGE_EXECUTION_CHANGED")
    if methodology:
        need(methodology_harness_ast(objects[(old_aux["nsr_harness"]["sha256"],old_aux["nsr_harness"]["bytes"])])
            == methodology_harness_ast(objects[(final_aux["nsr_harness"]["sha256"],final_aux["nsr_harness"]["bytes"])]),
            "DISCOVERY_BRIDGE_HARNESS_EXECUTION_CHANGED")
    else:
        need(execution_ast(old_aux["nsr_harness"], {"require_formal_quiet"}, False)
             == execution_ast(final_aux["nsr_harness"], {"require_formal_quiet"}, False),
             "DISCOVERY_BRIDGE_HARNESS_EXECUTION_CHANGED")
    need(all(digest(path) == sha for path,sha in pins), "DISCOVERY_PIN_BYTES_CHANGED")
    evidence_candidate = dict(candidate, source=old, native_artifact_build=authority["artifact_builds"]["native"],
        auxiliary_artifact_build=authority["artifact_builds"]["auxiliary"])
    return evidence_candidate

def discovery_decision(decision, candidate, payloads, nsr, accounting, context=None):
    exact(decision, {"schema", "source", "artifact_builds", "selected_intervals", "evidence", "pressure_policy", "evidence_authority"}, "DISCOVERY_DECISION_SCHEMA")
    need(decision["schema"] == "cec-nsr-measured-discovery-decision-v4", "DISCOVERY_DECISION_VERSION")
    policy = decision["pressure_policy"]
    exact(policy, {"declaration", "accounting_sha256", "selection"}, "DISCOVERY_PRESSURE_POLICY_SCHEMA")
    exact(policy["selection"], {"classification", "pressure_observed", "claim"}, "DISCOVERY_PRESSURE_SELECTION_SCHEMA")
    exact(policy["declaration"], {"path", "sha256"}, "DISCOVERY_PRESSURE_POLICY_SCHEMA")
    need(policy["declaration"]["sha256"] == PRESSURE_DECLARATION_SHA256
        and type(policy["declaration"]["path"]) is str and Path(policy["declaration"]["path"]).is_absolute(),
        "DISCOVERY_PRESSURE_DECLARATION_BINDING")
    need(candidate["source"]["source_manifest"].get(PRESSURE_DECLARATION_RELATIVE) == PRESSURE_DECLARATION_SHA256,
        "DISCOVERY_PRESSURE_POLICY_SOURCE_BINDING")
    need(policy["accounting_sha256"] == nsr.sha(Path(accounting.__file__))
        == candidate["source"]["source_manifest"].get("scripts/cec-nsr-accounting.py"),
        "DISCOVERY_PRESSURE_ACCOUNTING_SOURCE_BINDING")
    need(type(decision["selected_intervals"]) is dict
        and type(decision["selected_intervals"].get("safe_arrival_interval_ms")) is int
        and type(decision["selected_intervals"].get("pressure_arrival_interval_ms")) is int
        and 0 < decision["selected_intervals"]["pressure_arrival_interval_ms"]
            < decision["selected_intervals"]["safe_arrival_interval_ms"], "DISCOVERY_PRESSURE_NOT_HIGHER")
    source = candidate["source"]
    need(decision["source"] == dict(head=source["head"], dirty_status_sha256=source["dirty_status_sha256"],
         source_manifest_sha256=hashlib.sha256(nsr.encoded(source["source_manifest"])).hexdigest()), "DISCOVERY_SOURCE_BINDING")
    need(decision["artifact_builds"] == dict(native=candidate["native_artifact_build"],
         auxiliary=candidate["auxiliary_artifact_build"]), "DISCOVERY_ARTIFACT_BINDING")
    need(decision["selected_intervals"] == {key: candidate["offering"][key] for key in
         ("safe_arrival_interval_ms", "pressure_arrival_interval_ms")}, "DISCOVERY_SELECTED_INTERVAL_BINDING")
    evidence_candidate = discovery_evidence_authority(decision, candidate, nsr, context)
    rows = decision["evidence"]
    need(type(rows) is list and 6 <= len(rows) <= 8 and len(payloads) == len(rows), "DISCOVERY_EVIDENCE_DENOMINATOR")
    seen, result_pins, trace_pins = set(), set(), set()
    checks = []
    matched = {}
    for row, payload in zip(rows, payloads):
        exact(row, {"purpose", "mode", "pins"}, "DISCOVERY_EVIDENCE_ROW_SCHEMA")
        need(row["purpose"] in PURPOSES and row["mode"] in ("cec", "bft-control"), "DISCOVERY_EVIDENCE_PURPOSE")
        exact(row["pins"], PIN_NAMES, "DISCOVERY_REQUIRED_EVIDENCE_PINS")
        for pin in row["pins"].values():
            exact(pin, {"path", "sha256"}, "DISCOVERY_PIN_SCHEMA")
            need(type(pin["path"]) is str and Path(pin["path"]).is_absolute()
                 and type(pin["sha256"]) is str and nsr.HEX.fullmatch(pin["sha256"]), "DISCOVERY_PIN_HASH")
        rp, tp = row["pins"]["result"]["path"], row["pins"]["generator"]["path"]
        need(rp not in result_pins and tp not in trace_pins, "DISCOVERY_DUPLICATE_NATIVE_EVIDENCE")
        result_pins.add(rp); trace_pins.add(tp)
        key = (row["purpose"], row["mode"])
        seen.add(key)
        plan = payload["plan"]
        comparable = {key: value for key, value in plan.items() if key not in ("logical_id", "mode", "replacement_for", "repair_reason")}
        purpose = row["purpose"]
        need(purpose not in matched or comparable == matched[purpose], "DISCOVERY_UNMATCHED_ARMS")
        matched[purpose] = comparable
        checks.append(discovery_row(row, payload, evidence_candidate, nsr, accounting))
    need(seen == {(purpose, mode) for purpose in PURPOSES for mode in ("cec", "bft-control")},
         "DISCOVERY_MATCHED_COVERAGE_MISSING")
    pressure_observed = any(check["purpose"] == "pressure-pp"
        and check["pressure_classification"]["classification"] == "PRESSURE" for check in checks)
    selection = dict(classification="PRESSURE" if pressure_observed else "STABLE_AT_TESTED_RATE",
        pressure_observed=pressure_observed, claim="OBSERVED_PRESSURE_AT_TESTED_RATE" if pressure_observed
            else "SUSTAINED_LOWER_BOUND_NO_PRESSURE_OR_UPPER_LIMIT_REACHED")
    need(policy["selection"] == selection
        and all(type(policy["selection"][key]) is type(value) for key,value in selection.items()),
        "DISCOVERY_PRESSURE_SELECTION_NOT_ORIGINAL")
    return checks

def discovery_pin(context, pin, jsonl=False):
    exact(pin, {"path", "sha256"}, "DISCOVERY_PIN_SCHEMA")
    need(type(pin["sha256"]) is str and HEX.fullmatch(pin["sha256"]), "DISCOVERY_PIN_HASH")
    path = private_file(pin["path"], maximum=1024**3 if jsonl else 64*1024**2)
    need(digest(path) == pin["sha256"], "DISCOVERY_PIN_BYTES_CHANGED")
    if not jsonl:
        return context["nsr"].read(path,64*1024**2)
    rows = []
    def pairs(items):
        result = {}
        for key,value in items:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    total = 0
    with path.open("rb") as stream:
        while raw := stream.readline(4*1024**2+1):
            total += len(raw)
            need(len(raw) <= 4*1024**2 and total <= 1024**3 and len(rows) < 16384
                and raw.endswith(b"\n") and raw.strip(), "DISCOVERY_QUEUE_INPUT_BOUND")
            rows.append(json.loads(raw,object_pairs_hook=pairs,
                parse_constant=lambda _: need(False,"NONFINITE_JSON")))
    return rows


def verify_pressure_selection(context):
    """Re-evaluate sealed six-arm V4 selection evidence; no private builder is executed."""
    # Failed initializers and replacement descendants consume the same finite
    # discovery ceiling even when Ledger.start charges a repair allocation.
    try:
        discovery_attempts = context["nsr"].discovery_attempt_lineage(attempt_ledger(context)["attempts"])
    except context["nsr"].Refused as error:
        raise Refused(str(error)) from None
    need(len(discovery_attempts) <= 8, "DISCOVERY_ACTUAL_INITIALIZER_CEILING")
    references = context["campaign"]["discovery_evidence"]
    decisions = [value for pin in references if type(value := discovery_pin(context,pin)) is dict
        and value.get("schema") == "cec-nsr-measured-discovery-decision-v4"]
    need(len(decisions) == 1,"DISCOVERY_DECISION_REQUIRED")
    decision = decisions[0]
    exact(decision,{"schema","source","artifact_builds","selected_intervals","evidence","pressure_policy","evidence_authority"},
        "DISCOVERY_DECISION_SCHEMA")
    exact(decision["pressure_policy"],{"declaration","accounting_sha256","selection"},"DISCOVERY_PRESSURE_POLICY_SCHEMA")
    declaration = decision["pressure_policy"]["declaration"]
    need(declaration in references,"DISCOVERY_DECLARATION_NOT_SEALED")
    value = discovery_pin(context,declaration)
    need(type(value) is dict and value.get("schema") == "cec-nsr-pressure-selection-policy-v4",
        "DISCOVERY_DECLARATION_SCHEMA")
    rows = decision["evidence"]
    need(type(rows) is list and 6 <= len(rows) <= 8,"DISCOVERY_EVIDENCE_DENOMINATOR")
    payloads,required = [],{}
    for row in rows:
        exact(row,{"purpose","mode","pins"},"DISCOVERY_EVIDENCE_ROW_SCHEMA")
        exact(row["pins"],PIN_NAMES,"DISCOVERY_REQUIRED_EVIDENCE_PINS")
        required.setdefault((row["purpose"],row["mode"]),row["pins"]["result"])
        payloads.append({key:discovery_pin(context,pin,jsonl=key == "queue") for key,pin in row["pins"].items()})
    need(len(required) == 6 and all(pin in references for pin in required.values()),
        "DISCOVERY_NATIVE_RESULTS_NOT_SEALED")
    checks = discovery_decision(decision,context["campaign"],payloads,context["nsr"],context["accounting"],context=context)
    need(all(plan["issuer_workers"] == 4 and plan["preparation_workers"] == 8
        and plan.get("resource_profile","production") == "production"
        for plan in context["plans"]),"FORMAL_DISCOVERY_RESOURCE_MISMATCH")
    for pin,jsonl in [*((pin,False) for pin in references),
            *((pin,key == "queue") for row in rows for key,pin in row["pins"].items())]:
        need(digest(private_file(pin["path"],maximum=1024**3 if jsonl else 64*1024**2)) == pin["sha256"],
            "DISCOVERY_PIN_BYTES_CHANGED")
    return checks


def verify_pressure_classification(context,row,plan,result):
    accounting = context["accounting"]
    need(callable(getattr(accounting,"public_pressure_experiment_accounting",None))
        and callable(getattr(accounting,"classify_pressure_experiment",None)),"CAMPAIGN_ACCOUNTING_MODULE")
    root = Path(row["run_dir"])
    trace_path = private_file(root/"evidence/nsr/trace/trace.json",context["local"],maximum=1024**3)
    metrics_path = private_file(root/"evidence/nsr/metrics.jsonl",context["local"],maximum=1024**3)
    manifest_path = private_file(root/"manifest.json",context["local"])
    metrics_sha256 = digest(metrics_path)
    value = result["pressure_accounting"]; source = value.get("source")
    need(type(source) is dict and source.get("original_trace_sha256") == digest(trace_path)
        and source.get("run_manifest_sha256") == digest(manifest_path)
        and source.get("plan_sha256") == row["plan_sha256"],"CAMPAIGN_PRESSURE_SOURCE_BINDING")
    trace = context["nsr"].read(trace_path,1024**3)
    need(trace.get("run_manifest_sha256") == digest(manifest_path)
        and trace.get("bounds",{}).get("spacing_ns") == plan["arrival_interval_ms"]*1_000_000,
        "CAMPAIGN_PRESSURE_SOURCE_BINDING")
    need(trace.get("clock_bridge",{}).get("boot_id") == context["campaign"]["clock"]["boot_id"],
        "CAMPAIGN_PRESSURE_CLOCK_BINDING")
    bridge = context["nsr"].pressure_clock_bridge(trace,digest(trace_path))
    need(source.get("clock_bridge") == bridge,"CAMPAIGN_PRESSURE_CLOCK_BINDING")
    samples = context["nsr"].metric_samples(metrics_path)
    classification = accounting.classify_pressure_experiment(value,trace,samples,
        declaration_sha256=PRESSURE_DECLARATION_SHA256)
    need(result.get("pressure_classification") == classification,"CAMPAIGN_PRESSURE_CLASSIFICATION_NOT_ORIGINAL")
    need(classification["classification"] in ("PRESSURE","STABLE_AT_TESTED_RATE"),
        "CAMPAIGN_PRESSURE_ARM_NOT_EVALUABLE")
    verify_pressure_selection(context)
    need(digest(trace_path) == source["original_trace_sha256"]
        and digest(manifest_path) == source["run_manifest_sha256"]
        and digest(metrics_path) == metrics_sha256,"CAMPAIGN_PRESSURE_SOURCE_BINDING")
    return classification


def verify_result(context,index,path):
    row,plan = context["campaign"]["runs"][index-1],context["plans"][index-1]
    result = context["nsr"].read(private_file(path,context["local"]),4*1024**2)
    expected = dict(schema="cec-nsr-native-result-v1",status="PASS",stage="formal",mode=row["mode"],
        logical_id=plan["logical_id"],population=plan["population"],planned=plan["count"],plan_sha256=row["plan_sha256"],
        artifact_build=context["campaign"]["native_artifact_build"],auxiliary_build=context["campaign"]["auxiliary_artifact_build"],
        source_head=context["campaign"]["source"]["head"],campaign_plan_sha256=context["campaign_sha256"],
        cleanup="STOPPED",owned_survivors=0,privacy_status="PASS",private_history_unchanged="PASS",
        verified_replay="PASS",counter_status="PASS",endpoints_complete=True)
    need(type(result) is dict and all(result.get(key) == value and type(result.get(key)) is type(value)
        for key,value in expected.items()),"CAMPAIGN_RUN_EXPERIMENT_NOT_PASS")
    need(type(result.get("value_checks")) is dict and result["value_checks"].get("status") == "PASS","CAMPAIGN_VALUE_CHECKS")
    completed = result.get("completed_unique")
    need(type(completed) is int and 0 <= completed <= plan["count"]
        and (row["cell"] == "F5" or completed == plan["count"]),"CAMPAIGN_PAYMENT_POPULATION")
    terminal = result.get("terminal_populations")
    need(type(terminal) is dict and set(terminal) == PARTITIONS
        and all(type(item) is int and 0 <= item <= plan["count"] for item in terminal.values())
        and sum(terminal.values()) == plan["count"] and terminal["COMPLETED"] == completed,"CAMPAIGN_TERMINAL_ACCOUNTING")
    need(result.get("formal_cell") == row["cell"] and result.get("pressure_discovery") is False,
         "CAMPAIGN_CELL_RESULT_BINDING")
    if row["cell"] == "F5":
        accounting = context["accounting"]
        modern = (type(result.get("pressure_accounting")) is dict
            and result["pressure_accounting"].get("schema") == "cec-nsr-pressure-experiment-accounting-v2")
        try:
            pressure = (accounting.public_pressure_experiment_accounting(result.get("pressure_accounting"))
                if modern else accounting.public_pressure_accounting(result.get("pressure_accounting")))
        except (accounting.Refused,KeyError,TypeError,ValueError) as error:
            raise Refused("CAMPAIGN_PRESSURE_RECONCILIATION_REQUIRED") from error
        need(pressure["status"] == "PASS" and pressure["mode"] == row["mode"]
             and pressure["planned"] == plan["count"]
             and pressure["original_completed_unique"] == completed
             and pressure["original_terminal_populations"] == terminal,
             "CAMPAIGN_PRESSURE_RECONCILIATION_REQUIRED")
        if modern:
            verify_pressure_classification(context,row,plan,result)
    timers = result.get("timers")
    need(type(timers) is list and len(timers) == 9 and all(timer == dict(timeout_commit="15000ms",empty_interval="15000ms",
        mempool_recheck=True,native_block_bytes=33554432) and type(timer.get("mempool_recheck")) is bool for timer in timers),"CAMPAIGN_TIMER_READBACK")
    need(type(result.get("attempt_id")) is str and re.fullmatch(r"NSR-\d{2}",result["attempt_id"]),"CAMPAIGN_ATTEMPT_ID")
    attempts = [item for item in attempt_ledger(context)["attempts"] if item.get("attempt_id") == result["attempt_id"]]
    expected_attempt = dict(status="PASS",logical_id=plan["logical_id"],stage="formal",cell=row["cell"],mode=row["mode"],
        repetition=row["repetition"],run_directory=row["run_dir"],plan_sha256=row["plan_sha256"],
        campaign_plan_sha256=context["campaign_sha256"],artifact_build=context["campaign"]["native_artifact_build"],
        auxiliary_build=context["campaign"]["auxiliary_artifact_build"],source_head=context["campaign"]["source"]["head"],
        result_sha256=digest(path),boot_id=context["campaign"]["clock"]["boot_id"])
    need(len(attempts) == 1 and all(attempts[0].get(key) == item and type(attempts[0].get(key)) is type(item)
        for key,item in expected_attempt.items()) and type(attempts[0].get("started_ns")) is int
        and type(attempts[0].get("finished_ns")) is int and 0 < attempts[0]["started_ns"] <= attempts[0]["finished_ns"],"CAMPAIGN_ACTUAL_ATTEMPT_BINDING")
    return {key:result[key] for key in ("status","attempt_id","completed_unique","cleanup","owned_survivors",
        "privacy_status","verified_replay","counter_status")}


def sidecars(context,index):
    root = context["state_path"]
    return root/f"run-{index:02}-intent.json",root/f"run-{index:02}-result.json"


def retain_failed_result(context,index,record):
    """Keep a bounded terminal derivative/hash without upgrading campaign FAIL."""
    row = context["campaign"]["runs"][index-1]; root = Path(row["run_dir"])
    candidates = (root/"evidence/nsr/result.json",root.parent/(root.name+"-result.json"))
    for path in candidates:
        if not path.exists(): continue
        try:
            raw = context["nsr"].read(private_file(path,context["local"]))
            record["native_result_sha256"] = digest(path)
            expected = dict(schema="cec-nsr-native-result-v1",plan_sha256=row["plan_sha256"],
                campaign_plan_sha256=context["campaign_sha256"],artifact_build=context["campaign"]["native_artifact_build"],
                auxiliary_build=context["campaign"]["auxiliary_artifact_build"],source_head=context["campaign"]["source"]["head"])
            need(type(raw) is dict and all(raw.get(key) == value for key,value in expected.items())
                and raw.get("status") in ("PASS","FAIL"),"RETAINED_RESULT_IDENTITY")
            enums = dict(cleanup={"STOPPED","FAIL","NATIVE_NOT_STARTED","NOT_RUN"},privacy_status={"PASS","FAIL","NOT_RUN"},
                verified_replay={"PASS","FAIL","NOT_RUN"},counter_status={"PASS","INCOMPLETE","NOT_RUN"})
            need(all(raw.get(key) is None or type(raw[key]) is str and raw[key] in choices for key,choices in enums.items())
                and (raw.get("attempt_id") is None or type(raw["attempt_id"]) is str and re.fullmatch(r"NSR-\d{2}",raw["attempt_id"]))
                and all(raw.get(key) is None or type(raw[key]) is int and 0 <= raw[key] <= bound
                    for key,bound in (("completed_unique",1000),("owned_survivors",10000))),"RETAINED_RESULT_PROJECTION_BOUND")
            record["native_result"] = {key:raw.get(key) for key in ("status","attempt_id","completed_unique","cleanup",
                "owned_survivors","privacy_status","verified_replay","counter_status")}
            record["native_result_unavailable_reason"] = "RETAINED_TERMINAL_RESULT_NOT_CAMPAIGN_PASS"
        except Exception:
            record["native_result_unavailable_reason"] = "NATIVE_RESULT_READ_OR_IDENTITY_FAILED"
        return


def completed_prefix(context,allow_failed_next=False):
    nsr,value = context["nsr"],context["campaign"]; prefix = context.get("retained_prefix",0); ended = False
    for row in value["runs"]:
        index = row["index"]; intent_path,finish_path = sidecars(context,index)
        if index <= context.get("retained_prefix",0):
            need(not intent_path.exists() and not finish_path.exists(),"CAMPAIGN_RETAINED_ROW_REEXECUTED")
            continue
        if not intent_path.exists() and not finish_path.exists():
            ended = True; continue
        need(not ended and intent_path.exists() and finish_path.exists(),"CAMPAIGN_INTERRUPTED_OR_OUT_OF_ORDER")
        intent = nsr.read(private_file(intent_path,context["local"])); finish = nsr.read(private_file(finish_path,context["local"]))
        need(intent.get("schema") == "cec-nsr-campaign-intent-v1"
            and intent.get("campaign_plan_sha256") == context["campaign_sha256"] and intent.get("run_plan_sha256") == row["plan_sha256"]
            and intent.get("argv") == runner_argv(context,index) and intent.get("index") == index and type(intent.get("index")) is int
            and intent.get("source_head") == value["source"]["head"]
            and intent.get("source_dirty_status_sha256") == value["source"]["dirty_status_sha256"]
            and intent.get("artifact_build") == value["native_artifact_build"]
            and intent.get("auxiliary_build") == value["auxiliary_artifact_build"]
            and intent.get("runner_sha256") == value["runner_sha256"] and intent.get("executor_sha256") == value["executor_sha256"],"CAMPAIGN_SIDECAR_IDENTITY")
        need(finish.get("schema") == "cec-nsr-campaign-result-v1" and finish.get("index") == index and type(finish.get("index")) is int
            and finish.get("campaign_plan_sha256") == context["campaign_sha256"]
            and finish.get("intent_sha256") == digest(intent_path),"CAMPAIGN_PREVIOUS_RUN_FAILED")
        need(intent.get("clock") == finish.get("clock") == CLOCKS["campaign_events"]
            and intent.get("boot_id") == finish.get("boot_id") == value["clock"]["boot_id"]
            and type(intent.get("started_ns")) is int and intent["started_ns"] > 0
            and finish.get("started_ns") == intent["started_ns"] and type(finish.get("started_ns")) is int
            and type(finish.get("finished_ns")) is int and finish["finished_ns"] >= finish["started_ns"],"CAMPAIGN_SIDECAR_CLOCK")
        if allow_failed_next and finish.get("status") == "FAIL":
            need(not any(path.exists() for later in value["runs"][index:] for path in sidecars(context,later["index"])),
                "CAMPAIGN_EXECUTED_AFTER_FAILURE")
            context["failed_index"] = index
            return prefix
        need(finish.get("status") == "PASS" and finish.get("exit_code") == 0 and type(finish.get("exit_code")) is int,
            "CAMPAIGN_PREVIOUS_RUN_FAILED")
        result_path = Path(row["run_dir"])/"evidence/nsr/result.json"
        need(finish.get("native_result_sha256") == digest(private_file(result_path,context["local"])),"CAMPAIGN_RESULT_BYTES_CHANGED")
        need(finish.get("native_result") == verify_result(context,index,result_path),"CAMPAIGN_RESULT_PROJECTION_CHANGED"); prefix += 1
    return prefix


def methodology_harness_ast(path):
    """Remove only the declared F5 instrumentation and allocation seams."""
    need(path.stat().st_size <= 1024**2,"F5_REPAIR_HARNESS_SOURCE_BOUND")
    tree = ast.parse(path.read_bytes())
    def dump(node): return ast.dump(node,include_attributes=False)
    def statements(source): return [dump(node) for node in ast.parse(source).body]
    init_extra = statements('''need(metric_acquisition is None or resource_sampler is not None
    and metric_acquisition == formal_metric_acquisition({"cell": "F5"}), "FORMAL_METRIC_ACQUISITION_POLICY")
self.metric_acquisition = None if metric_acquisition is None else dict(metric_acquisition)''')
    preflight_extra = statements('''if plan["cell"] == "F5":
    observed["formal_metric_acquisition"] = formal_metric_acquisition(plan)
if "methodology_replacement_for" in plan:
    ledger = read(local/"attempts.json")
    observed["formal_methodology"] = formal_methodology_allocation(plan,
        dict(plan_sha256=sha(Path(args.plan)),campaign_plan_sha256=campaign),run,ledger["attempts"],local,
        prospective=getattr(args,"methodology_future_only",False))''')
    acquisition_test = dump(ast.parse("self.metric_acquisition is not None",mode="eval").body)
    acquisition_body = statements("self.stable_native_mempool(validator, result, identities)")
    keyword_value = dump(ast.parse('opportunity.get("formal_metric_acquisition")',mode="eval").body)
    class OrdinaryBranch(ast.NodeTransformer):
        def visit_If(self,node):
            if dump(node.test) == acquisition_test:
                need([dump(item) for item in node.body] == acquisition_body and node.orelse,
                     "F5_REPAIR_METRICS_BRANCH_CHANGED")
                return node.orelse
            return self.generic_visit(node)
    class Constructor(ast.NodeTransformer):
        def visit_Call(self,node):
            if isinstance(node.func,ast.Name) and node.func.id == "Metrics":
                for keyword in node.keywords:
                    if keyword.arg == "metric_acquisition":
                        need(len(node.args) == 5 and dump(keyword.value) == keyword_value,
                             "F5_REPAIR_WORKER_CONSTRUCTOR_CHANGED")
                node.keywords = [keyword for keyword in node.keywords if keyword.arg != "metric_acquisition"]
            return self.generic_visit(node)
    # Exact added statement AST hashes from the reviewed acquisition/allocation
    # candidate; changing any original guard leaves the AST comparison unequal.
    additions = {'validate_plan': ['4872c1bf7c2d9d44e8b51f8f2047da530ba36f6f76fe18dbda33946b8ff4de7e', '86fe334936f46c59a26e789f18ba924c9f224174d1e403f7d5868cff6cd01391'], 'Ledger.start': ['21f85ae5f727b0f8a0f20a679b672a2bb80a4a5bcb1096c1cd72dda84a49ad1d', 'bc00408292ab1a840952d27b52ba5f11bbeb5c215d1c682fc65765728cbc9e68', '3ba6ac51e9679ec27d5ec14d6b5badc5cedf67c3e00d83c57d0b2edff23888dc']}
    def added(node,scope):
        return hashlib.sha256(dump(node).encode()).hexdigest() in additions[scope]
    excluded = {"require_formal_quiet","formal_metric_acquisition",
        "read_formal_acquisition_reference","formal_methodology_allocation"}
    result = []
    for node in tree.body:
        if isinstance(node,ast.FunctionDef) and node.name in excluded: continue
        if isinstance(node,ast.FunctionDef) and node.name == "validate_plan":
            node.body = [item for item in node.body if not added(item,"validate_plan")]
            for item in node.body:
                if isinstance(item,ast.Assign) and any(isinstance(t,ast.Name) and t.id == "optional" for t in item.targets):
                    need(isinstance(item.value,ast.Set),"F5_REPAIR_PLAN_OPTIONAL_CHANGED")
                    item.value.elts = [value for value in item.value.elts if not isinstance(value,ast.Constant)
                        or value.value not in ("methodology_replacement_for","methodology_repair_evidence")]
        if isinstance(node,ast.FunctionDef) and node.name == "preflight":
            node.body = [item for item in node.body if dump(item) not in preflight_extra]
        if isinstance(node,ast.FunctionDef) and node.name == "worker": node = Constructor().visit(node)
        if isinstance(node,ast.ClassDef) and node.name == "Ledger":
            for item in node.body:
                if isinstance(item,ast.FunctionDef) and item.name == "start":
                    need(len(item.body) == 1 and isinstance(item.body[0],ast.With),"F5_REPAIR_LEDGER_START_CHANGED")
                    item.body[0].body = [statement for statement in item.body[0].body if not added(statement,"Ledger.start")]
        if isinstance(node,ast.ClassDef) and node.name == "Metrics":
            node.body = [item for item in node.body if not isinstance(item,ast.FunctionDef)
                or item.name != "stable_native_mempool"]
            for item in node.body:
                if not isinstance(item,ast.FunctionDef): continue
                if item.name == "__init__":
                    if item.args.args[-1].arg == "metric_acquisition":
                        need(isinstance(item.args.defaults[-1],ast.Constant) and item.args.defaults[-1].value is None,
                             "F5_REPAIR_METRICS_CONSTRUCTOR_CHANGED")
                        item.args.args.pop();item.args.defaults.pop()
                    item.body = [statement for statement in item.body if dump(statement) not in init_extra]
                if item.name == "one": OrdinaryBranch().visit(item)
        result.append(dump(node))
    return result


def methodology_evidence(context):
    """One prospectively pinned F5 acquisition repair, never a PASS retry rule."""
    revision,value,nsr = context["campaign"]["revision"],context["campaign"],context["nsr"]
    pins = []
    def read_pin(pin):
        exact(pin,{"path","sha256"},"F5_REPAIR_PIN_SCHEMA")
        need(type(pin["sha256"]) is str and HEX.fullmatch(pin["sha256"]),"F5_REPAIR_PIN_HASH")
        path = private_file(pin["path"],context["local"],maximum=4*1024**2)
        need(digest(path) == pin["sha256"],"F5_REPAIR_PIN_CHANGED")
        pins.append((path,pin["sha256"]))
        return nsr.read(path,4*1024**2)
    evidence = read_pin(revision["repair_evidence"])
    exact(evidence,{"schema","parent_campaign_path","parent_campaign_sha256","superseded_results","diagnosis",
        "qualification","original_build_manifests","final_build_manifests","acquisition_policy","allocation","fresh_suffix"},
        "F5_REPAIR_EVIDENCE_SCHEMA")
    need(evidence["schema"] == "cec-nsr-f5-acquisition-repair-evidence-v1"
        and all(evidence[key] == revision[key] for key in ("parent_campaign_path","parent_campaign_sha256")),
        "F5_REPAIR_PARENT_BINDING")
    need(evidence["allocation"] == dict(bucket="capacity_spendability",purpose="F5_ACQUISITION_BLOCK_V1",
        maximum_replacements=3,maximum_initializer_attempts=64,authorized_attempt_ids=["NSR-54","NSR-55","NSR-56"]),
        "F5_REPAIR_ALLOCATION_SCOPE")
    need(evidence["acquisition_policy"] == nsr.formal_metric_acquisition({"cell":"F5"}),"F5_REPAIR_POLICY_BINDING")
    qualification = read_pin(evidence["qualification"])
    exact(qualification,{"schema","status","source_pins","commands"},"F5_REPAIR_QUALIFICATION_SCHEMA")
    sources = {name:value["source"]["source_manifest"][name] for name in
        ("scripts/cec-nsr.py","scripts/cec-nsr-campaign.py","crates/cec-lab/tests/nsr_harness.py","crates/cec-lab/tests/nsr_campaign.py")}
    need(qualification["schema"] == "cec-nsr-f5-acquisition-source-qualification-v1"
        and qualification["status"] == "PASS" and qualification["source_pins"] == sources,
        "F5_REPAIR_QUALIFICATION_BINDING")
    commands = qualification["commands"]
    need(type(commands) is list and 1 <= len(commands) <= 8,"F5_REPAIR_QUALIFICATION_COMMANDS")
    observed = set()
    repository = str(context["repository"])
    for pin in commands:
        command = read_pin(pin)
        required = {"schema","status","exit_code","cancelled","timed_out","argv","cwd",
            "source_before","source_after","stdout_sha256","stderr_sha256","elapsed_ns","test_summary"}
        need(type(command) is dict and required <= set(command)
            and command["schema"] == "cec-nsr-affected-command-result-v1" and command["status"] == "PASS"
            and type(command["exit_code"]) is int and command["exit_code"] == 0
            and command["cancelled"] is False and command["timed_out"] is False
            and command["cwd"] == repository and command["source_before"] == command["source_after"] == sources
            and type(command["elapsed_ns"]) is int and 0 < command["elapsed_ns"] <= 2**64-1
            and all(type(command[key]) is str and HEX.fullmatch(command[key]) for key in ("stdout_sha256","stderr_sha256")),
            "F5_REPAIR_QUALIFICATION_COMMANDS")
        module_name = next((name for name in ("nsr_harness.py","nsr_campaign.py","nsr_export.py")
            if command["argv"] == ["/usr/bin/python3","-B",str(Path(repository)/"crates/cec-lab/tests"/name)]),None)
        summary = command["test_summary"]
        need(module_name is not None and type(summary) is dict
            and set(summary) == {"tests_run","status","failures","errors","skipped"}
            and type(summary["tests_run"]) is int and 1 <= summary["tests_run"] <= 10000 and summary["status"] == "OK"
            and all(type(summary[key]) is int and summary[key] == 0 for key in ("failures","errors","skipped")),
            "F5_REPAIR_QUALIFICATION_COMMANDS")
        observed.add(module_name)
    need({"nsr_harness.py","nsr_campaign.py"} <= observed,"F5_REPAIR_QUALIFICATION_COMMANDS")
    read_pin(evidence["diagnosis"])
    rows = evidence["superseded_results"]
    need(type(rows) is list and len(rows) == 3,"F5_REPAIR_SUPERSEDED_CENSUS")
    for index,row in zip((17,18,19),rows):
        exact(row,{"index","attempt_id","native_result","campaign_result"},"F5_REPAIR_SUPERSEDED_SCHEMA")
        need(type(row["index"]) is int and row["index"] == index
            and row["attempt_id"] == f"NSR-{index+34:02}","F5_REPAIR_SUPERSEDED_IDENTITY")
        for key in ("native_result","campaign_result"): read_pin(row[key])
    need(all(digest(path) == sha for path,sha in pins),"F5_REPAIR_PIN_CHANGED")
    context["methodology_evidence_pins"] = pins
    return evidence


def frozen_methodology_parent(context):
    """Authenticate the old family and its old observations with frozen code."""
    nsr,revision,store = context["nsr"],context["campaign"]["revision"],context["store"]
    evidence = methodology_evidence(context)
    path = private_file(revision["parent_campaign_path"],context["local"])
    need(digest(path) == revision["parent_campaign_sha256"],"F5_REPAIR_PARENT_BYTES_CHANGED")
    old = nsr.read(path)
    need(old.get("revision") is None,"F5_REPAIR_PARENT_ANCESTRY")
    need(old["source"]["dirty_status_sha256"] == context["campaign"]["source"]["dirty_status_sha256"]
        == hashlib.sha256(b"").hexdigest(),"F5_REPAIR_FROZEN_SOURCE")
    families = {"runtime","auxiliary","audit","component","calibration","recovery"}
    builds,pins = {},[(path,revision["parent_campaign_sha256"])]
    for label,source in (("original",old["source"]),("final",context["campaign"]["source"])):
        refs = evidence[label+"_build_manifests"]
        need(type(refs) is dict and set(refs) == families,"F5_REPAIR_BUILD_FAMILIES")
        builds[label] = {}
        for family,pin in refs.items():
            exact(pin,{"path","sha256"},"F5_REPAIR_PIN_SCHEMA")
            image = private_file(pin["path"],maximum=4*1024**2)
            need(image == store.root/"builds"/(pin["sha256"]+".json") and digest(image) == pin["sha256"],
                 "F5_REPAIR_CANONICAL_BUILD")
            build = nsr.read(image,4*1024**2)
            exact(build,{"schema","roles","provenance"},"F5_REPAIR_BUILD_SCHEMA")
            need(build["schema"] == "cec-artifact-build-v1" and build["provenance"].get("source_head") == source["head"]
                and build["provenance"].get("dirty") is False
                and build["provenance"].get("source_manifest") == source["source_manifest"],"F5_REPAIR_BUILD_SOURCE")
            need(hashlib.sha256(nsr.encoded(build)).hexdigest() == pin["sha256"],"F5_REPAIR_CANONICAL_BUILD")
            need(type(build["roles"]) is dict and 1 <= len(build["roles"]) <= 64,"F5_REPAIR_ROLE_CENSUS")
            for role,item in build["roles"].items():
                exact(item,{"sha256","bytes"},"F5_REPAIR_ROLE_SCHEMA")
                need(type(item["sha256"]) is str and HEX.fullmatch(item["sha256"])
                    and type(item["bytes"]) is int and item["bytes"] > 0,"F5_REPAIR_ROLE_SCHEMA")
                store.verify(item["sha256"],item["bytes"])
            builds[label][family] = build
            pins.append((image,pin["sha256"]))
    for family in families-{"auxiliary","audit"}:
        need(builds["original"][family]["roles"] == builds["final"][family]["roles"],"F5_REPAIR_CORE_ROLE_CHANGED")
    for family,allowed,relative in (("auxiliary","nsr_harness","scripts/cec-nsr.py"),
            ("audit","nsr_campaign","scripts/cec-nsr-campaign.py")):
        a,b = builds["original"][family]["roles"],builds["final"][family]["roles"]
        need(set(a) == set(b) and allowed in a and all(a[key] == b[key] for key in a if key != allowed),
             "F5_REPAIR_HELPER_ROLE_SCOPE")
        for label in ("original","final"):
            source = old["source"] if label == "original" else context["campaign"]["source"]
            need(builds[label][family]["roles"][allowed]["sha256"] == source["source_manifest"][relative],
                 "F5_REPAIR_HELPER_SOURCE")
    for value,label in ((old,"original"),(context["campaign"],"final")):
        for key,family in (("native","runtime"),("auxiliary","auxiliary")):
            need(value[key+"_artifact_build"] == evidence[label+"_build_manifests"][family]["sha256"]
                and value["artifact_roles"][key] == {name:row["sha256"] for name,row in builds[label][family]["roles"].items()},
                 "F5_REPAIR_ARTIFACT_BINDING")
    old_aux,old_audit = builds["original"]["auxiliary"]["roles"],builds["original"]["audit"]["roles"]
    final_aux,final_audit = builds["final"]["auxiliary"]["roles"],builds["final"]["audit"]["roles"]
    need(final_aux["nsr_harness"]["sha256"] == context["campaign"]["runner_sha256"] == digest(Path(nsr.__file__))
        and final_audit["nsr_campaign"]["sha256"] == context["campaign"]["executor_sha256"] == digest(Path(__file__)),
        "F5_REPAIR_CURRENT_HELPERS")
    old_image = store.verify(old_aux["nsr_harness"]["sha256"],old_aux["nsr_harness"]["bytes"])
    final_image = store.verify(final_aux["nsr_harness"]["sha256"],final_aux["nsr_harness"]["bytes"])
    need(methodology_harness_ast(old_image) == methodology_harness_ast(final_image),"F5_REPAIR_HARNESS_APPLICABILITY")
    excluded = {"discovery_evidence_authority","discovery_row","discovery_decision","verify_pressure_selection",
        "validate_structure","validate_run_plans","verify_seal","validate_revision","preflight",
        "methodology_evidence","frozen_methodology_parent","validate_methodology_revision","methodology_harness_ast",
        "native54_source_context","retained_native54"}
    def campaign_ast(item):
        need(item["bytes"] <= 1024**2,"F5_REPAIR_CAMPAIGN_SOURCE_BOUND")
        tree = ast.parse(store.verify(item["sha256"],item["bytes"]).read_bytes())
        return [ast.dump(node,include_attributes=False) for node in tree.body
            if not (isinstance(node,ast.FunctionDef) and node.name in excluded)]
    need(campaign_ast(old_audit["nsr_campaign"]) == campaign_ast(final_audit["nsr_campaign"]),
         "F5_REPAIR_CAMPAIGN_APPLICABILITY")
    frozen_nsr = load_module(store.verify(old_aux["nsr_harness"]["sha256"],old_aux["nsr_harness"]["bytes"]),"f5_original_nsr")
    frozen_executor = load_module(store.verify(old_audit["nsr_campaign"]["sha256"],old_audit["nsr_campaign"]["bytes"]),"f5_original_campaign")
    frozen_executor.validate_structure(old,frozen_nsr)
    plans = []
    for row in old["runs"]:
        plan_path = private_file(row["plan_path"],context["local"])
        need(digest(plan_path) == row["plan_sha256"],"F5_REPAIR_PARENT_PLAN_CHANGED")
        plans.append(frozen_nsr.read(plan_path));pins.append((plan_path,row["plan_sha256"]))
    frozen_executor.validate_run_plans(old,plans,frozen_nsr)
    parent = dict(repository=context["repository"],local=context["local"],campaign_path=path,
        campaign_sha256=revision["parent_campaign_sha256"],campaign=old,nsr=frozen_nsr,plans=plans,
        state_path=context["local"]/"campaigns"/revision["parent_campaign_sha256"],frozen_executor=frozen_executor,
        methodology_original_pins=pins,store=store)
    frozen_executor.bind_accounting(parent)
    parent["completed_prefix"] = frozen_executor.completed_prefix(parent,allow_failed_next=True)
    need(parent["completed_prefix"] == 18 and parent.get("failed_index") == 19,"F5_REPAIR_PARENT_TERMINAL_PREFIX")
    return parent


def native54_source_context(context,evidence,read_pin):
    """Authenticate the two exact evaluator origins; do not relabel old data."""
    nsr,store,value = context["nsr"],context["store"],context["campaign"]
    old = read_pin(evidence["original_campaign"])
    need(evidence["original_campaign"]["sha256"] ==
        "4ae17808ab4b4e4bc4c166022403622771bb3bb738e7d925d0e4a91aa2ed2647"
        and old["runner_sha256"] == "40337dc3e1536573322d7d9e8b70d0c63c68028c0b142beab9b571a2dae9ef99"
        and old["executor_sha256"] == "01c2b01278eea8887a2438ce444211bc5f102d7a7fd8293fb05ab88c21a525c7",
        "NATIVE54_EXACT_ORIGIN")
    original_authority = read_pin(old["revision"]["repair_evidence"])
    need(evidence["original_build_manifests"] == original_authority["final_build_manifests"],
        "NATIVE54_ORIGINAL_AUTHORITY_BUILDS")
    sources = old["source"]["source_manifest"],value["source"]["source_manifest"]
    need(set(sources[0]) == set(sources[1]) and all(source["dirty_status_sha256"] == hashlib.sha256(b"").hexdigest()
        for source in (old["source"],value["source"])),"NATIVE54_SOURCE_SCOPE")
    need({key for key in sources[0] if sources[0][key] != sources[1][key]} <=
        {"scripts/cec-nsr.py","scripts/cec-nsr-campaign.py","crates/cec-lab/tests/nsr_harness.py",
         "crates/cec-lab/tests/nsr_campaign.py"},"NATIVE54_SOURCE_SCOPE")
    families = {"runtime","auxiliary","audit","component","calibration","recovery"}
    builds = {}
    for label,source in (("original",old["source"]),("final",value["source"])):
        refs = evidence[label+"_build_manifests"]
        need(type(refs) is dict and set(refs) == families,"NATIVE54_SIX_FAMILIES")
        builds[label] = {}
        for family,pin in refs.items():
            build = read_pin(pin,True)
            exact(build,{"schema","roles","provenance"},"NATIVE54_BUILD_SCHEMA")
            need(build["schema"] == "cec-artifact-build-v1" and build["provenance"].get("dirty") is False
                and build["provenance"].get("source_head") == source["head"]
                and build["provenance"].get("source_manifest") == source["source_manifest"]
                and hashlib.sha256(nsr.encoded(build)).hexdigest() == pin["sha256"],"NATIVE54_BUILD_SOURCE")
            for item in build["roles"].values():
                exact(item,{"sha256","bytes"},"NATIVE54_ROLE_SCHEMA")
                need(type(item["sha256"]) is str and HEX.fullmatch(item["sha256"])
                    and type(item["bytes"]) is int and item["bytes"] > 0,"NATIVE54_ROLE_SCHEMA")
                store.verify(item["sha256"],item["bytes"])
            builds[label][family] = build
    for family in families-{"auxiliary","audit"}:
        need(builds["original"][family]["roles"] == builds["final"][family]["roles"],"NATIVE54_CORE_ROLE_CHANGED")
    for family,allowed in (("auxiliary","nsr_harness"),("audit","nsr_campaign")):
        a,b = builds["original"][family]["roles"],builds["final"][family]["roles"]
        need(set(a) == set(b) and allowed in a and all(a[key] == b[key] for key in a if key != allowed),
            "NATIVE54_HELPER_ROLE_SCOPE")
    for campaign,label in ((old,"original"),(value,"final")):
        for key,family in (("native","runtime"),("auxiliary","auxiliary")):
            need(campaign[key+"_artifact_build"] == evidence[label+"_build_manifests"][family]["sha256"]
                and campaign["artifact_roles"][key] == {role:item["sha256"] for role,item in builds[label][family]["roles"].items()},
                "NATIVE54_CAMPAIGN_BUILD_BINDING")
    images = {}
    for label,campaign in (("original",old),("final",value)):
        images[label] = {}
        for family,role,key,relative in (("auxiliary","nsr_harness","runner_sha256","scripts/cec-nsr.py"),
                ("audit","nsr_campaign","executor_sha256","scripts/cec-nsr-campaign.py")):
            item = builds[label][family]["roles"][role]
            need(item["sha256"] == campaign[key] == campaign["source"]["source_manifest"][relative],
                "NATIVE54_HELPER_SOURCE")
            images[label][role] = store.verify(item["sha256"],item["bytes"])
    need(value["runner_sha256"] == digest(Path(nsr.__file__))
        and value["executor_sha256"] == digest(Path(__file__)),"NATIVE54_CURRENT_HELPERS")
    original_text = images["original"]["nsr_harness"].read_bytes()
    fixed_text = images["final"]["nsr_harness"].read_bytes()
    before = (b'for reference in qualification["commands"]:',
              b'command = read_formal_acquisition_reference(reference, local)')
    after = (b'for command_reference in qualification["commands"]:',
             b'command = read_formal_acquisition_reference(command_reference, local)')
    need(all(original_text.count(item) == 1 for item in before),"NATIVE54_SHADOW_SOURCE")
    for a,b in zip(before,after): original_text = original_text.replace(a,b)
    need(original_text == fixed_text,"NATIVE54_METADATA_ONLY_FIX")
    ignored = {"discovery_evidence_authority","validate_structure","validate_run_plans","frozen_methodology_parent",
        "validate_methodology_revision","native54_source_context","retained_native54"}
    def executable_ast(path):
        need(path.stat().st_size <= 1024**2,"NATIVE54_EVALUATOR_BOUND")
        return [ast.dump(node,include_attributes=False) for node in ast.parse(path.read_bytes()).body
            if not (isinstance(node,ast.FunctionDef) and node.name in ignored)]
    need(executable_ast(images["original"]["nsr_campaign"]) == executable_ast(images["final"]["nsr_campaign"]),
        "NATIVE54_MEASUREMENT_CHANGED")
    frozen_nsr = load_module(images["original"]["nsr_harness"],"native54_original_nsr")
    frozen_executor = load_module(images["original"]["nsr_campaign"],"native54_original_executor")
    frozen_executor.validate_structure(old,frozen_nsr)
    plans = [read_pin(dict(path=row["plan_path"],sha256=row["plan_sha256"])) for row in old["runs"]]
    frozen_executor.validate_run_plans(old,plans,frozen_nsr)
    origin = dict(repository=context["repository"],local=context["local"],campaign=old,plans=plans,
        campaign_path=Path(evidence["original_campaign"]["path"]),campaign_sha256=evidence["original_campaign"]["sha256"],
        nsr=frozen_nsr,store=store,state_path=context["local"]/"campaigns"/evidence["original_campaign"]["sha256"],
        frozen_executor=frozen_executor)
    frozen_executor.bind_accounting(origin)
    frozen_executor.methodology_evidence(origin)
    baseline = frozen_executor.frozen_methodology_parent(origin)
    need(baseline["campaign_sha256"] == context["campaign"]["revision"]["parent_campaign_sha256"],
        "NATIVE54_BASELINE_CHANGED")
    origin.update(retained_prefix=16,parent_context=baseline)
    need(frozen_executor.completed_prefix(origin,allow_failed_next=True) == 16
        and origin.get("failed_index") == 17,"NATIVE54_ORIGINAL_TERMINAL_PREFIX")
    return origin


def retained_native54(context):
    """Readjudicate only the exact shadowed-reference result, without writes."""
    revision,nsr,local = context["campaign"]["revision"],context["nsr"],context["local"]
    pins = []
    def read_pin(pin,manifest=False):
        exact(pin,{"path","sha256"},"NATIVE54_PIN_SCHEMA")
        need(type(pin["sha256"]) is str and HEX.fullmatch(pin["sha256"]),"NATIVE54_PIN_HASH")
        path = private_file(pin["path"],None if manifest else local,maximum=4*1024**2)
        need(not manifest or path == context["store"].root/"builds"/(pin["sha256"]+".json"),"NATIVE54_CANONICAL_MANIFEST")
        need(digest(path) == pin["sha256"],"NATIVE54_PIN_CHANGED")
        pins.append((path,pin["sha256"]))
        return nsr.read(path,4*1024**2)
    evidence = read_pin(revision["native_adjudication"])
    exact(evidence,{"schema","original_campaign","original_plan","original_native_result","original_intent",
        "original_failure","original_ledger_row","original_root_command","original_root_result",
        "original_root_preflight","original_build_manifests","final_build_manifests"},"NATIVE54_EVIDENCE_SCHEMA")
    need(evidence["schema"] == "cec-nsr-native54-ledger-reference-adjudication-v1","NATIVE54_EVIDENCE_SCHEMA")
    origin = native54_source_context(context,evidence,read_pin)
    current_authority = read_pin(revision["repair_evidence"])
    need(evidence["final_build_manifests"] == current_authority["final_build_manifests"],
        "NATIVE54_FINAL_AUTHORITY_CHANGED")
    row,plan = origin["campaign"]["runs"][16],origin["plans"][16]
    need(context["campaign"]["runs"][16] == row and context["plans"][16] == plan,"NATIVE54_RETAINED_PLAN_CHANGED")
    prior_paths = {item[key] for item in origin["campaign"]["runs"] for key in ("plan_path","run_dir")}
    need(all(item[key] not in prior_paths for item in context["campaign"]["runs"][17:]
        for key in ("plan_path","run_dir")),"NATIVE54_REMAINING_PATH_NOT_FRESH")
    need(evidence["original_plan"] == dict(path=row["plan_path"],sha256=row["plan_sha256"]),"NATIVE54_PLAN_PATH")
    need(read_pin(evidence["original_plan"]) == plan,"NATIVE54_PLAN_CHANGED")
    native_path = Path(row["run_dir"])/"evidence/nsr/result.json"
    intent_path,finish_path = sidecars(origin,17)
    for field,path in (("original_native_result",native_path),("original_intent",intent_path),("original_failure",finish_path)):
        need(evidence[field] == dict(path=str(path),sha256=digest(private_file(path,local))),"NATIVE54_ORIGIN_PATH")
    raw,finish,intent = read_pin(evidence["original_native_result"]),read_pin(evidence["original_failure"]),read_pin(evidence["original_intent"])
    need(evidence["original_native_result"]["sha256"] == "8460c3551c30cfa71850d97840522568fb1dbfcbaeeec37b8be1e6796869e526"
        and raw.get("attempt_id") == "NSR-54" and raw.get("planned") == raw.get("completed_unique") == 480,
        "NATIVE54_EXACT_RESULT")
    need(evidence["original_failure"]["sha256"] == "5cf413e8f3cdc7a39e3ed2b639cadd9c51857227eecb5535103d36d585764509"
        and evidence["original_intent"]["sha256"] == "7a339b03c5dde23b5fdef4c6bbd05414a1991e2d680c9962be4d148d0cd4f9e2"
        and evidence["original_ledger_row"]["sha256"] == "534f1bae95b63207875c266396b1e5fe1d324797439d392445341d9971c5a83e",
        "NATIVE54_EXACT_HISTORY")
    need(finish.get("status") == "FAIL" and finish.get("exit_code") == 0
        and finish.get("failure_code") == "F5_REPAIR_FOREIGN_CONSUMPTION"
        and finish.get("native_result_unavailable_reason") is None
        and finish.get("native_result_sha256") == evidence["original_native_result"]["sha256"],"NATIVE54_ORIGINAL_FAILURE")
    need(intent.get("argv") == runner_argv(origin,17),"NATIVE54_ORIGINAL_ARGV")
    snapshot = read_pin(evidence["original_ledger_row"])
    actual = [item for item in attempt_ledger(context)["attempts"] if item.get("attempt_id") == "NSR-54"]
    need(len(actual) == 1 and actual[0] == snapshot and snapshot.get("status") == "PASS"
        and snapshot.get("allocation_bucket") == "capacity_spendability"
        and snapshot.get("allocation_purpose") == "F5_ACQUISITION_BLOCK_V1"
        and snapshot.get("methodology_replacement_for") == "NSR-51","NATIVE54_LEDGER_CHANGED")
    authority_pin = plan["methodology_repair_evidence"]
    need(authority_pin == origin["campaign"]["revision"]["repair_evidence"],"NATIVE54_ORIGINAL_AUTHORITY")
    authority = read_pin(authority_pin);qualification = read_pin(authority["qualification"])
    need(type(qualification.get("commands")) is list and qualification["commands"],"NATIVE54_SHADOW_DERIVATION")
    bad_pin = qualification["commands"][-1];read_pin(bad_pin)
    need(authority_pin != bad_pin and snapshot.get("methodology_repair_evidence") == bad_pin
        and raw.get("host_preflight",{}).get("formal_methodology",{}).get("methodology_repair_evidence") == bad_pin,
        "NATIVE54_SHADOW_DERIVATION")
    command,root_result,preflight = (read_pin(evidence[key]) for key in
        ("original_root_command","original_root_result","original_root_preflight"))
    for field,path in (("original_root_command",local/"formal-v21-matrix-01-command.json"),
            ("original_root_result",local/"formal-v21-matrix-01-result.json"),
            ("original_root_preflight",local/"formal-v21-preparation-v1/root-preflight-result.json")):
        need(evidence[field] == dict(path=str(path),sha256=digest(private_file(path,local))),"NATIVE54_ROOT_PATH")
    need(command.get("campaign_plan_sha256") == origin["campaign_sha256"]
        and command.get("argv") == ["python3","-B",str(context["repository"]/"scripts/cec-nsr-campaign.py"),
            "run","--repository",str(context["repository"]),"--campaign-plan",str(origin["campaign_path"]),
            "--campaign-plan-sha256",origin["campaign_sha256"],"--all"]
        and command.get("harness_sha256") == origin["campaign"]["runner_sha256"]
        and command.get("campaign_executor_sha256") == origin["campaign"]["executor_sha256"]
        and root_result.get("exit_code") == 1 and root_result.get("cancelled") is False
        and root_result.get("campaign_plan_sha256") == origin["campaign_sha256"]
        and preflight.get("schema") == "cec-nsr-root-campaign-preflight-result-v21"
        and preflight.get("exit_code") == 0 and preflight.get("timed_out") is False
        and preflight.get("source_manifest_unchanged") is True and preflight.get("ledger_unchanged") is True
        and type(preflight.get("fresh_native_initializer_attempts")) is int
        and preflight["fresh_native_initializer_attempts"] == 0,
        "NATIVE54_ROOT_AUTHORITY")
    need(command.get("preflight_result") == evidence["original_root_preflight"],"NATIVE54_PREFLIGHT_AUTHORITY")
    pref_command,pref_output = read_pin(command["preflight_command"]),read_pin(command["preflight_output"])
    need(pref_command.get("argv") == ["python3","-B",str(context["repository"]/"scripts/cec-nsr-campaign.py"),
        "preflight","--repository",str(context["repository"]),"--campaign-plan",str(origin["campaign_path"]),
        "--campaign-plan-sha256",origin["campaign_sha256"]]
        and pref_command.get("cwd") == str(context["repository"])
        and preflight.get("stdout_sha256") == command["preflight_output"]["sha256"]
        and pref_output == dict(status="PASS",campaign_plan_sha256=origin["campaign_sha256"],
            validated_runs=24,initializer_invoked=False),"NATIVE54_PREFLIGHT_AUTHORITY")
    # Its pressure/discovery bridge checks the evaluator's actual __file__.
    # Preserve that authenticated old identity rather than passing old data to
    # current globals or substituting a current source/build claim.
    projection = origin["frozen_executor"].verify_result(origin,17,native_path)
    need(finish.get("native_result") == projection,"NATIVE54_ORIGINAL_PROJECTION")
    classification = raw.get("pressure_classification",{})
    need(classification.get("classification") == "STABLE_AT_TESTED_RATE"
        and classification.get("trend_phase_coverage_complete") is True
        and classification.get("fixed_drain_reconciled") is True,"NATIVE54_PRESSURE_NOT_ESTABLISHED")
    need(all(digest(path) == sha for path,sha in pins),"NATIVE54_PIN_CHANGED")
    derivative = dict(schema="cec-nsr-retained-native54-adjudication-v1",status="PASS",original_index=17,
        attempt_id="NSR-54",original_campaign=evidence["original_campaign"],original_campaign_status="FAIL",
        original_native_result=evidence["original_native_result"],original_campaign_failure=evidence["original_failure"],
        original_source=origin["campaign"]["source"],original_native_artifact_build=origin["campaign"]["native_artifact_build"],
        original_auxiliary_artifact_build=origin["campaign"]["auxiliary_artifact_build"],erroneous_recorded_pin=bad_pin,
        intended_original_authority=authority_pin,evaluator_sha256=digest(Path(__file__)),
        corrected_source=context["campaign"]["source"],historical_metadata_unchanged=True,initializer_calls=0)
    context.update(native_adjudication=derivative,native_adjudication_origin=origin,native_adjudication_pins=pins)
    return snapshot


def validate_methodology_revision(context,parent):
    value,old,revision = context["campaign"],parent["campaign"],context["campaign"]["revision"]
    evidence = methodology_evidence(context)
    need(parent["completed_prefix"] == 18 and parent.get("failed_index") == 19 and revision["retained_prefix_count"] == 16,
         "F5_REPAIR_PARENT_TERMINAL_PREFIX")
    allowed = {"campaign_id","runs","revision","source","runner_sha256","executor_sha256",
        "native_artifact_build","auxiliary_artifact_build","artifact_roles","discovery_evidence"}
    need(all(value[key] == old[key] for key in FIELDS-allowed),"F5_REPAIR_FIXED_FAMILY_CHANGED")
    old_sources,new_sources = old["source"]["source_manifest"],value["source"]["source_manifest"]
    need(set(old_sources) == set(new_sources) and {key for key in old_sources if old_sources[key] != new_sources[key]}
        <= {"scripts/cec-nsr.py","scripts/cec-nsr-campaign.py","crates/cec-lab/tests/nsr_harness.py","crates/cec-lab/tests/nsr_campaign.py"},
        "F5_REPAIR_SOURCE_SCOPE")
    prior_paths = {row[key] for row in old["runs"] for key in ("plan_path","run_dir")}
    omitted = {"logical_id","methodology_replacement_for","methodology_repair_evidence","allocation_purpose"}
    suffix = []
    for index,(row,prior,plan,original) in enumerate(zip(value["runs"],old["runs"],context["plans"],parent["plans"]),1):
        if index <= 16:
            need(row == prior and plan == original,"F5_REPAIR_RETAINED_PREFIX_CHANGED")
        else:
            need(row["plan_path"] not in prior_paths and row["run_dir"] not in prior_paths
                and all(row[key] == prior[key] for key in ("index","cell","mode","repetition")),"F5_REPAIR_FRESH_SUFFIX")
            need({key:item for key,item in plan.items() if key not in omitted}
                == {key:item for key,item in original.items() if key not in omitted},"F5_REPAIR_WORKLOAD_CHANGED")
            suffix.append(dict(index=index,run_directory=row["run_dir"],
                plan={key:item for key,item in plan.items() if key != "methodology_repair_evidence"}))
    need(evidence["fresh_suffix"] == suffix,"F5_REPAIR_SUFFIX_AUTHORITY")
    # The same original discoveries/declaration survive; only their separately
    # source-bound decision derivative changes to the qualified final family.
    def decision_refs(campaign):
        refs,decisions = [],[]
        for pin in campaign["discovery_evidence"]:
            raw = context["nsr"].read(private_file(pin["path"],context["local"]))
            need(digest(pin["path"]) == pin["sha256"],"F5_REPAIR_DISCOVERY_PIN_CHANGED")
            if raw.get("schema") == "cec-nsr-measured-discovery-decision-v4": decisions.append(raw)
            else: refs.append(pin)
        need(len(decisions) == 1,"F5_REPAIR_DISCOVERY_DECISION")
        return refs,decisions[0]
    old_refs,old_decision = decision_refs(old);new_refs,new_decision = decision_refs(value)
    need(old_refs == new_refs and all(old_decision[key] == new_decision[key]
        for key in ("selected_intervals","evidence","pressure_policy")),"F5_REPAIR_DISCOVERY_CHANGED")
    ledger = attempt_ledger(context)
    adjudicated = retained_native54(context) if "native_adjudication" in revision else None
    need(ledger["allocation"]["capacity_spendability"] == 6 and ledger["allocation"]["formal"] == 24
        and ledger["allocation"]["repair"] == 15,"F5_REPAIR_ALLOCATION_CHANGED")
    used = [row for row in ledger["attempts"] if row.get("methodology_replacement_for") is not None
        or row.get("allocation_purpose") == "F5_ACQUISITION_BLOCK_V1"]
    need(len(used) <= 3 and len({row.get("methodology_replacement_for") for row in used}) == len(used),
         "F5_REPAIR_DUPLICATE_CONSUMPTION")
    for row in used:
        if adjudicated is not None and row.get("attempt_id") == "NSR-54":
            need(row == adjudicated,"NATIVE54_LEDGER_CHANGED")
            continue  # Exact historical derivation above; no normalization.
        identity = row.get("methodology_replacement_for")
        need(identity in revision["superseded_attempt_ids"],"F5_REPAIR_FOREIGN_CONSUMPTION")
        index = revision["superseded_attempt_ids"].index(identity)+17
        target,plan = value["runs"][index-1],context["plans"][index-1]
        expected = dict(attempt_id=f"NSR-{index+37:02}",allocation_bucket="capacity_spendability",
            allocation_purpose="F5_ACQUISITION_BLOCK_V1",methodology_repair_evidence=revision["repair_evidence"],
            campaign_plan_sha256=context["campaign_sha256"],plan_sha256=target["plan_sha256"],
            run_directory=target["run_dir"],logical_id=plan["logical_id"],stage="formal",cell="F5",
            mode=target["mode"],repetition=target["repetition"],source_head=value["source"]["head"],
            artifact_build=value["native_artifact_build"],auxiliary_build=value["auxiliary_artifact_build"])
        need(all(row.get(key) == item for key,item in expected.items()),"F5_REPAIR_FOREIGN_CONSUMPTION")
    for item in evidence["superseded_results"]:
        index,identity = item["index"],item["attempt_id"]
        prior,plan = old["runs"][index-1],parent["plans"][index-1]
        _,finish_path = sidecars(parent,index)
        result_path = Path(prior["run_dir"])/"evidence/nsr/result.json"
        need(item["campaign_result"] == dict(path=str(finish_path),sha256=digest(finish_path))
            and item["native_result"] == dict(path=str(result_path),sha256=digest(result_path)),"F5_REPAIR_OUTCOME_PATH_BINDING")
        raw,finish = context["nsr"].read(result_path),context["nsr"].read(finish_path)
        expected = dict(status="PASS",attempt_id=identity,stage="formal",cell="F5",mode=prior["mode"],
            repetition=prior["repetition"],logical_id=plan["logical_id"],run_directory=prior["run_dir"],
            campaign_plan_sha256=parent["campaign_sha256"],plan_sha256=prior["plan_sha256"],
            source_head=old["source"]["head"],artifact_build=old["native_artifact_build"],
            auxiliary_build=old["auxiliary_artifact_build"],result_sha256=digest(result_path),allocation_bucket="formal",
            boot_id=old["clock"]["boot_id"])
        matches = [row for row in ledger["attempts"] if row.get("attempt_id") == identity]
        need(len(matches) == 1 and all(matches[0].get(key) == item and type(matches[0].get(key)) is type(item)
            for key,item in expected.items()) and type(matches[0].get("started_ns")) is int
            and type(matches[0].get("finished_ns")) is int
            and 0 < matches[0]["started_ns"] <= matches[0]["finished_ns"],"F5_REPAIR_ORIGINAL_ATTEMPT")
        need(raw.get("status") == "PASS" and raw.get("attempt_id") == identity
            and raw.get("campaign_plan_sha256") == parent["campaign_sha256"]
            and finish.get("native_result_sha256") == digest(result_path)
            and finish.get("native_result",{}).get("status") == "PASS", "F5_REPAIR_DUAL_OUTCOME")
        native_expected = dict(schema="cec-nsr-native-result-v1",status="PASS",stage="formal",mode=prior["mode"],
            logical_id=plan["logical_id"],population="PP",planned=plan["count"],formal_cell="F5",pressure_discovery=False,
            plan_sha256=prior["plan_sha256"],source_head=old["source"]["head"],artifact_build=old["native_artifact_build"],
            auxiliary_build=old["auxiliary_artifact_build"],cleanup="STOPPED",owned_survivors=0,privacy_status="PASS",
            verified_replay="PASS",private_history_unchanged="PASS",counter_status="PASS",endpoints_complete=True)
        need(all(raw.get(key) == item and type(raw.get(key)) is type(item) for key,item in native_expected.items())
            and raw.get("value_checks",{}).get("status") == "PASS"
            and finish["native_result"] == {key:raw[key] for key in ("status","attempt_id","completed_unique","cleanup",
                "owned_survivors","privacy_status","verified_replay","counter_status")},"F5_REPAIR_DUAL_OUTCOME")
        pressure = parent["accounting"].public_pressure_experiment_accounting(raw.get("pressure_accounting"))
        need(pressure["status"] == "PASS" and pressure["mode"] == prior["mode"]
            and pressure["planned"] == plan["count"] and pressure["original_completed_unique"] == raw["completed_unique"]
            and pressure["original_terminal_populations"] == raw["terminal_populations"],"F5_REPAIR_ORIGINAL_ACCOUNTING")
        timers = raw.get("timers")
        need(type(timers) is list and len(timers) == 9 and all(timer == dict(timeout_commit="15000ms",
            empty_interval="15000ms",mempool_recheck=True,native_block_bytes=33554432)
            and type(timer.get("mempool_recheck")) is bool for timer in timers),"F5_REPAIR_ORIGINAL_TIMERS")
        if index == 19:
            need(finish.get("status") == "FAIL" and finish.get("failure_code") == "CAMPAIGN_PRESSURE_ARM_NOT_EVALUABLE"
                and finish.get("exit_code") == 0 and raw.get("pressure_classification",{}).get("classification") == "NOT_ESTABLISHED",
                "F5_REPAIR_ORIGINAL_CAMPAIGN_FAILURE")
        else: need(finish.get("status") == "PASS","F5_REPAIR_ORIGINAL_PASS_CHANGED")
    need(all(digest(path) == sha for path,sha in parent["methodology_original_pins"]),"F5_REPAIR_PARENT_BYTES_CHANGED")
    context.update(retained_prefix=17 if adjudicated is not None else 16,parent_context=parent)


def validate_revision(context,parent):
    if context["campaign"]["revision"].get("kind") == "F5_ACQUISITION_BLOCK_V1":
        return validate_methodology_revision(context,parent)
    value,old = context["campaign"],parent["campaign"]; revision = value["revision"]
    family = FIELDS-{"campaign_id","runs","revision"}
    need(all(value[key] == old[key] for key in family),"CAMPAIGN_REVISION_FAMILY_CHANGED")
    prefix = revision["retained_prefix_count"]; index = prefix+1
    need(parent["completed_prefix"] == prefix and parent.get("failed_index") == index,"CAMPAIGN_REVISION_PARENT_PREFIX")
    for position,(row,prior) in enumerate(zip(value["runs"],old["runs"]),1):
        if position != index:
            need(row == prior,"CAMPAIGN_REVISION_UNCHANGED_ROWS")
        else:
            need(row["run_dir"] != prior["run_dir"] and row["plan_path"] != prior["plan_path"],"CAMPAIGN_REVISION_FRESH_REPLACEMENT")
            omitted = {"replacement_for","repair_reason"}
            need({key:item for key,item in context["plans"][position-1].items() if key not in omitted}
                == {key:item for key,item in parent["plans"][position-1].items() if key not in omitted},"CAMPAIGN_REVISION_WORKLOAD_CHANGED")
    rows = [row for row in attempt_ledger(context)["attempts"] if row.get("attempt_id") == revision["failed_attempt_id"]]
    prior = old["runs"][prefix]; plan = parent["plans"][prefix]
    expected = dict(status="FAIL",stage="formal",logical_id=plan["logical_id"],cell=prior["cell"],mode=prior["mode"],
        repetition=prior["repetition"],run_directory=prior["run_dir"],campaign_plan_sha256=parent["campaign_sha256"],
        plan_sha256=prior["plan_sha256"],artifact_build=old["native_artifact_build"],auxiliary_build=old["auxiliary_artifact_build"],
        source_head=old["source"]["head"],boot_id=old["clock"]["boot_id"])
    need(len(rows) == 1 and all(rows[0].get(key) == item and type(rows[0].get(key)) is type(item)
        for key,item in expected.items()) and type(rows[0].get("finished_ns")) is int,"CAMPAIGN_REVISION_FAILED_ATTEMPT")
    failure_path = Path(prior["run_dir"])/"evidence/nsr/result.json"
    if not failure_path.exists():
        root = Path(prior["run_dir"]); failure_path = root.parent/(root.name+"-result.json")
    need(rows[0].get("result_sha256") == digest(private_file(failure_path,context["local"])),"CAMPAIGN_REVISION_FAILED_RESULT_CHANGED")
    failed = context["nsr"].read(failure_path)
    need(failed.get("status") == "FAIL" and failed.get("attempt_id") == revision["failed_attempt_id"]
        and failed.get("campaign_plan_sha256") == parent["campaign_sha256"],"CAMPAIGN_REVISION_ACTUAL_FAILURE")
    context.update(retained_prefix=prefix,parent_context=parent)


def preflight(args,allow_completed=False,historical=False,ancestors=()):
    repository = Path(args.repository)
    need(repository.is_absolute() and repository.resolve(strict=True) == repository,"CANONICAL_REPOSITORY")
    nsr = load_module(repository/"scripts/cec-nsr.py","campaign_nsr")
    local = nsr.private_directory(repository/".local/nsr-v1")
    campaign_path = private_file(args.campaign_plan,local)
    need(type(args.campaign_plan_sha256) is str and HEX.fullmatch(args.campaign_plan_sha256)
        and digest(campaign_path) == args.campaign_plan_sha256,"CAMPAIGN_RAW_HASH")
    need(len(ancestors) < 64 and args.campaign_plan_sha256 not in ancestors,"CAMPAIGN_REVISION_ANCESTRY_BOUND")
    value = validate_structure(nsr.read(campaign_path),nsr)
    state_parent = local/"campaigns"
    if state_parent.exists(): nsr.private_directory(state_parent)
    state = state_parent/args.campaign_plan_sha256
    if state.exists(): nsr.private_directory(state)
    context = dict(repository=repository,local=local,campaign_path=campaign_path,campaign_sha256=args.campaign_plan_sha256,
        campaign=value,nsr=nsr,state_path=state)
    verify_seal(context)
    plans = [nsr.read(private_file(row["plan_path"],local)) for row in value["runs"]]
    validate_run_plans(value,plans,nsr); context["plans"] = plans
    bind_accounting(context)
    if hasattr(nsr,"PRESSURE_DECLARATION_SHA256"):
        need(nsr.PRESSURE_DECLARATION_SHA256 == PRESSURE_DECLARATION_SHA256,"CAMPAIGN_PRESSURE_POLICY_BINDING")
        verify_pressure_selection(context)
    if value["revision"] is not None:
        revision = value["revision"]
        parent_args = argparse.Namespace(repository=str(repository),campaign_plan=revision["parent_campaign_path"],
            campaign_plan_sha256=revision["parent_campaign_sha256"])
        if revision.get("kind") == "F5_ACQUISITION_BLOCK_V1":
            parent = frozen_methodology_parent(context)
        else:
            parent = preflight(parent_args,allow_completed=True,historical=True,ancestors=(*ancestors,args.campaign_plan_sha256))
        validate_revision(context,parent)
    prefix = completed_prefix(context,allow_failed_next=historical) if allow_completed else context.get("retained_prefix",0)
    context["completed_prefix"] = prefix
    if historical:
        verify_seal(context); return context
    ledger = attempt_ledger(context); pending = 24-prefix
    need(len(ledger["attempts"])+pending <= 64
        and all(sum(row.get("allocation_bucket") == bucket for row in ledger["attempts"])
            +sum(("capacity_spendability" if plan.get("methodology_replacement_for") else
                  "repair" if plan.get("replacement_for") else "formal") == bucket for plan in plans[prefix:])
            <= ledger["allocation"][bucket] for bucket in ("formal","repair",*
                (("capacity_spendability",) if any(plan.get("methodology_replacement_for") for plan in plans) else ()))),
        "CAMPAIGN_REMAINING_ATTEMPT_BUDGET")
    qualified = None
    for row in value["runs"]:
        if row["index"] <= prefix: continue
        future_args = runner_args(context,row["index"])
        if row["index"] > prefix+1 and plans[row["index"]-1].get("methodology_replacement_for"):
            future_args.methodology_future_only = True
        qualified = nsr.preflight(future_args)
        _,store,selected,auxiliary,lab,plan,run,_ = qualified
        need(plan == plans[row["index"]-1] and run == Path(row["run_dir"]),"CAMPAIGN_PREFLIGHT_READBACK")
        for family,build in (("native",selected),("auxiliary",auxiliary)):
            need(value["artifact_roles"][family] == {key:item["sha256"] for key,item in build["roles"].items()},"CAMPAIGN_ARTIFACT_ROLE_READBACK")
            for name,sha in build.get("provenance",{}).get("source_manifest",{}).items():
                need(value["source"]["source_manifest"].get(name) == sha,"CAMPAIGN_BUNDLE_SOURCE_COVERAGE")
    if qualified is not None:
        identity,_,_ = lab.reference_profile_identity(store.object(selected["roles"]["generator"]["sha256"]),selected["roles"]["generator"]["sha256"])
        need(identity == value["profile_identity"],"CAMPAIGN_PROFILE_READBACK")
    verify_seal(context)
    return context


def execute_one(context,index):
    nsr,row = context["nsr"],context["campaign"]["runs"][index-1]
    verify_seal(context)
    intent_path,result_path = sidecars(context,index)
    need(not intent_path.exists() and not result_path.exists(),"CAMPAIGN_NO_RETRY_OR_OVERWRITE")
    nsr.preflight(runner_args(context,index))
    argv = runner_argv(context,index); started = time.monotonic_ns()
    nsr.write(intent_path,dict(schema="cec-nsr-campaign-intent-v1",campaign_plan_sha256=context["campaign_sha256"],index=index,
        cell=row["cell"],mode=row["mode"],repetition=row["repetition"],run_plan_sha256=row["plan_sha256"],argv=argv,
        source_head=context["campaign"]["source"]["head"],source_dirty_status_sha256=context["campaign"]["source"]["dirty_status_sha256"],
        artifact_build=context["campaign"]["native_artifact_build"],auxiliary_build=context["campaign"]["auxiliary_artifact_build"],
        runner_sha256=context["campaign"]["runner_sha256"],executor_sha256=context["campaign"]["executor_sha256"],
        clock="HOST_MONOTONIC_NANOSECONDS",boot_id=context["campaign"]["clock"]["boot_id"],started_ns=started))
    record = dict(schema="cec-nsr-campaign-result-v1",status="FAIL",index=index,campaign_plan_sha256=context["campaign_sha256"],
        intent_sha256=digest(intent_path),exit_code=None,native_result_sha256=None,native_result=None,
        native_result_unavailable_reason="NATIVE_RESULT_NOT_WRITTEN",started_ns=started,
        finished_ns=None,clock="HOST_MONOTONIC_NANOSECONDS",boot_id=context["campaign"]["clock"]["boot_id"])
    child = None; cancelled = False
    def stop(_number,_frame):
        nonlocal cancelled
        if cancelled: return
        cancelled = True
        if child is not None and child.poll() is None:
            try: child.send_signal(signal.SIGINT)  # Runner's existing finally owns native cleanup.
            except ProcessLookupError: pass
    previous = {number:signal.signal(number,stop) for number in (signal.SIGINT,signal.SIGTERM)}
    try:
        with (context["state_path"]/f"run-{index:02}-stdout").open("xb") as output, \
                (context["state_path"]/f"run-{index:02}-stderr").open("xb") as error:
            os.chmod(output.name,0o600); os.chmod(error.name,0o600)
            need(not cancelled,"CAMPAIGN_CANCELLED")
            child = subprocess.Popen(argv,cwd=context["repository"],stdin=subprocess.DEVNULL,stdout=output,stderr=error,
                start_new_session=True,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
            # A signal can arrive inside Popen, before the live handle assignment.
            if cancelled and child.poll() is None:
                try: child.send_signal(signal.SIGINT)
                except ProcessLookupError: pass
            record["exit_code"] = child.wait()  # Maintained runner supplies finite timeout/ownership.
        need(not cancelled,"CAMPAIGN_CANCELLED")
        need(record["exit_code"] == 0,"CAMPAIGN_RUN_EXIT_FAILED")
        native_path = Path(row["run_dir"])/"evidence/nsr/result.json"
        record["native_result"] = verify_result(context,index,native_path)
        record["native_result_sha256"] = digest(native_path)
        record["native_result_unavailable_reason"] = None
        verify_seal(context); record["status"] = "PASS"
    except Exception as error:
        record["failure_code"] = str(error) if isinstance(error,Refused) else type(error).__name__
        if record["native_result"] is None: retain_failed_result(context,index,record)
    finally:
        try:
            if child is not None and child.poll() is None:
                stop(signal.SIGTERM,None); child.wait()
        except Exception:
            record.update(status="FAIL",failure_code="CAMPAIGN_RUNNER_CLEANUP_INCOMPLETE")
        finally:
            for number,handler in previous.items(): signal.signal(number,handler)
            if record["status"] == "FAIL" and record["native_result"] is None:
                retain_failed_result(context,index,record)
            record["finished_ns"] = time.monotonic_ns(); nsr.write(result_path,record)
    return record


def run_campaign(args,context):
    nsr,local = context["nsr"],context["local"]
    descriptor = os.open(local/"campaign-execution.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(descriptor,"r+b") as lock:
        metadata = os.fstat(lock.fileno())
        need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid() and metadata.st_mode & 0o077 == 0,"CAMPAIGN_PRIVATE_LOCK")
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise Refused("CAMPAIGN_EXECUTOR_ALREADY_ACTIVE")
        # All pending plans were preflighted; recheck their seal and PASS prefix
        # after acquiring ownership, then preflight each selected run at launch.
        verify_seal(context); prefix = completed_prefix(context)
        if not context["state_path"].parent.exists(): nsr.private_directory(context["state_path"].parent,create=True)
        if not context["state_path"].exists(): nsr.private_directory(context["state_path"],create=True)
        indices = list(range(prefix+1,25)) if args.all else [args.index]
        need(indices and indices[0] == prefix+1,"CAMPAIGN_NEXT_DECLARED_INDEX_REQUIRED")
        for index in indices:
            record = execute_one(context,index)
            print(json.dumps(dict(status=record["status"],index=index,campaign_plan_sha256=context["campaign_sha256"],
                failure_code=record.get("failure_code"))))
            if record["status"] != "PASS": return 1
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__); commands = parser.add_subparsers(dest="command",required=True)
    for name in ("preflight","run"):
        item = commands.add_parser(name)
        for flag in ("repository","campaign-plan","campaign-plan-sha256"): item.add_argument("--"+flag,required=True)
        if name == "run":
            selected = item.add_mutually_exclusive_group(required=True)
            selected.add_argument("--index",type=int,choices=range(1,25)); selected.add_argument("--all",action="store_true")
    args = parser.parse_args(); os.umask(0o077)
    try:
        context = preflight(args,allow_completed=args.command == "run")
        if args.command == "preflight":
            print(json.dumps(dict(status="PASS",campaign_plan_sha256=context["campaign_sha256"],validated_runs=24,
                initializer_invoked=False))); return 0
        return run_campaign(args,context)
    except Exception as error:
        print(json.dumps(dict(status="FAIL",failure_code=str(error) if isinstance(error,Refused) else type(error).__name__))); return 1


if __name__ == "__main__": raise SystemExit(main())
