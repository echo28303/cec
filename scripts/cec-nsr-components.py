#!/usr/bin/env python3
"""Finite original-state CP reliability diagnostics, never PP/E2E benchmarks.

Preflight creates no network, secrets, ledger entry or native initializer.
Each run calls the maintained initializer once, after appending one NSR ID.
CALLBACKS_COMPONENT consumes a never-started fixture through genuine ignored
ABCI tests. NATIVE_STAGE_COMMIT uses the pinned production engine and qualified
cfg(test) fault image. The two scopes remain separate in every result.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time

HEX = re.compile(r"[0-9a-f]{64}")
POPULATION = "CHECKPOINT_ONLY_PREFORMED_RECEIPTS"
RECIPES = ("CALLBACKS_COMPONENT", "NATIVE_STAGE_COMMIT")
BASE_ROLES = {"engine", "helper", "engine_guard", "generator", "node", "wallet", "driver", "scenario", "artifact_helper"}
AUX_ROLES = {"nsr_harness", "nsr_concurrent", "nsr_sequential", "nsr_privacy", "nsr_accounting", "nsr_export",
    "nsr_reliability", "nsr_faults", "n02_pressure", "a4_malformed_proof", "p1_harness", "p1_corpus", "p1_fault_node",
    "nsr_resources", "nsr_reconcile"}
TESTS = (("application::p1_tests::native_p1_callbacks", "P1_NATIVE_CALLBACK_SUITE PASS"),
    ("application::p1_tests::native_p1_cold_after_commit_callbacks", "P1_T33_OFFLINE_COLD_AFTER_COMMIT_NEW_RECHECK_REAL_PROOFS_WARM_REJECT PASS"))


class Refused(RuntimeError):
    pass


def need(value, code):
    if not value:
        raise Refused(code)


def module(path, name):
    loader = importlib.machinery.SourceFileLoader(name,str(path))
    spec = importlib.util.spec_from_loader(name,loader)
    value = importlib.util.module_from_spec(spec); sys.modules[name] = value
    old = sys.dont_write_bytecode; sys.dont_write_bytecode = True
    try:
        loader.exec_module(value)
    finally:
        sys.dont_write_bytecode = old
    return value


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def read(path, maximum=4*1024**2):
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum,"INPUT_BOUND")
    def pairs(rows):
        value = {}
        for key,item in rows:
            need(key not in value,"DUPLICATE_JSON_KEY"); value[key] = item
        return value
    return json.loads(path.read_bytes(),object_pairs_hook=pairs,
        parse_constant=lambda _:need(False,"NONFINITE_JSON"))


def validate_plan(plan):
    fields = {"schema", "logical_id", "recipe", "population", "corpus_entries", "deadline_seconds"}
    optional = {"replacement_for", "repair_reason"}
    need(type(plan) is dict and fields <= set(plan) <= fields|optional
        and plan["schema"] == "cec-nsr-components-plan-v1", "COMPONENT_PLAN_SCHEMA")
    need(plan["recipe"] in RECIPES and plan["population"] == POPULATION
        and isinstance(plan["logical_id"],str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",plan["logical_id"]),
        "COMPONENT_PLAN_IDENTITY")
    need(type(plan["corpus_entries"]) is int and 5 <= plan["corpus_entries"] <= 16
        and type(plan["deadline_seconds"]) is int and 1 <= plan["deadline_seconds"] <= 900,"COMPONENT_PLAN_BOUND")
    need((plan.get("replacement_for") is None and plan.get("repair_reason") is None) or (
        isinstance(plan.get("replacement_for"),str) and re.fullmatch(r"NSR-\d{2}",plan["replacement_for"])
        and isinstance(plan.get("repair_reason"),str) and re.fullmatch(r"[A-Z][A-Z0-9_]{3,127}",plan["repair_reason"])),
        "PROSPECTIVE_REPLACEMENT_REASON")
    return plan


def ledger_plan(plan):
    value = dict(stage="reliability", logical_id=plan["logical_id"],cell=None,repetition=None,
        mode="cec",population=POPULATION)
    for name in ("replacement_for","repair_reason"):
        if name in plan:
            value[name] = plan[name]
    return value


def network_plan(plan, nsr):
    count = plan["corpus_entries"]-1
    wallets = [dict(name="alice",allocations_atomic=["100","100"]),
        dict(name="bob",allocations_atomic=["100","100"]),dict(name="recipient",allocations_atomic=[])]
    for index in range(count+1):
        wallets += [dict(name=f"p1-s{index:02}",allocations_atomic=["101"]),
            dict(name=f"p1-r{index:02}",allocations_atomic=[])]
    return dict(schema="cec-lab-plan-v0",mode="cec",validator_count=9,wallets=wallets,
        fixed_fee_atomic="1",consensus_limits=dict(nsr.LIMITS),local=dict(nsr.RESOURCES))


def verify_sources(repository, build, required=()):
    sources = build.get("provenance",{}).get("source_manifest")
    need(type(sources) is dict and sources and all(name in sources for name in required),"SOURCE_MANIFEST")
    for relative,digest in sources.items():
        need(type(relative) is str and not Path(relative).is_absolute() and ".." not in Path(relative).parts
            and isinstance(digest,str) and HEX.fullmatch(digest),"SOURCE_MANIFEST_PATH")
        path = repository/relative
        need(path.resolve(strict=True) == path and sha(path) == digest,"QUALIFIED_SOURCE_CHANGED")


def preflight(args):
    repository = Path(args.repository)
    need(repository.is_absolute() and repository.resolve(strict=True) == repository,"CANONICAL_REPOSITORY")
    artifacts = module(repository/"scripts/cec_artifacts.py","components_artifacts")
    store = artifacts.Store(repository/".local/artifact-store",create=False)
    for value in (args.artifact_build,args.auxiliary_build,args.component_build):
        need(isinstance(value,str) and HEX.fullmatch(value),"EXACT_ARTIFACT_BUILD")
    _,selected = store.select(args.artifact_build); _,auxiliary = store.select(args.auxiliary_build)
    _,components = store.select(args.component_build)
    need(set(selected["roles"]) == BASE_ROLES,"NATIVE_ROLE_SET")
    need(set(auxiliary["roles"]) in (AUX_ROLES, AUX_ROLES|{"nsr_reliability_fixture"},
        AUX_ROLES|{"nsr_reliability_fixture", "nsr_stopped_history"}), "AUXILIARY_ROLE_SET")
    # This reader never executes the capture role. Store.select authenticates its
    # build schema and immutable image hash; a reused 17-role bundle also binds
    # the maintained test-only capture source before any component initializer.
    capture_sources = ()
    if "nsr_stopped_history" in auxiliary["roles"]:
        row = auxiliary["roles"]["nsr_stopped_history"]
        need(type(row) is dict and set(row) == {"sha256", "bytes"}
            and type(row["sha256"]) is str and HEX.fullmatch(row["sha256"])
            and type(row["bytes"]) is int and 1 <= row["bytes"] <= 2*1024**3,
            "STOPPED_HISTORY_ROLE_BINDING")
        capture_sources = ("tools/engine-guard/nsr_stopped_history_capture_test.go",)
    need(set(components["roles"]) == {"nsr_components","p1_abci_tests"},"COMPONENT_ROLE_SET")
    need(components["roles"]["nsr_components"]["sha256"] == sha(Path(__file__)),"COMPONENT_HARNESS_PIN")
    binding = components.get("provenance",{})
    need(binding.get("native_artifact_build") == args.artifact_build
        and binding.get("auxiliary_artifact_build") == args.auxiliary_build,"COMPONENT_BUILD_BINDING")
    verify_sources(repository,selected,("scripts/cec-lab","scripts/cec_artifacts.py"))
    verify_sources(repository,components,("scripts/cec-nsr-components.py","crates/cec-abci/src/p1_tests.rs"))
    verify_sources(repository,auxiliary,("scripts/cec-nsr.py","scripts/cec-p1-native.py","scripts/cec-nsr-export.py",
        "scripts/cec-nsr-resources.py","scripts/cec-nsr-reconcile.py") + capture_sources)
    need(selected["roles"]["driver"]["sha256"] == sha(repository/"scripts/cec-lab")
        and selected["roles"]["artifact_helper"]["sha256"] == sha(repository/"scripts/cec_artifacts.py")
        and selected["roles"]["scenario"]["sha256"] == sha(repository/"scripts/cec-scenarios.py"),"MAINTAINED_HELPER_PIN")
    for role,path in (("nsr_harness","cec-nsr.py"),("p1_harness","cec-p1-native.py"),("nsr_export","cec-nsr-export.py"),
            ("nsr_resources","cec-nsr-resources.py"),("nsr_reconcile","cec-nsr-reconcile.py")):
        need(auxiliary["roles"][role]["sha256"] == sha(repository/"scripts"/path),"AUXILIARY_HELPER_PIN")
    nsr = module(store.object(auxiliary["roles"]["nsr_harness"]["sha256"]),"components_nsr")
    cp = module(store.object(auxiliary["roles"]["p1_harness"]["sha256"]),"components_cp")
    exporter = module(store.object(auxiliary["roles"]["nsr_export"]["sha256"]),"components_export")
    local = nsr.private_directory(repository/".local/nsr-v1")
    run_path = nsr.within(local,Path(args.run_dir)); need(not run_path.exists(),"FRESH_RUN_REQUIRED")
    plan_path = nsr.within(local,Path(args.plan))
    need(plan_path.stat().st_uid == os.getuid() and plan_path.stat().st_mode & 0o077 == 0,
        "PRIVATE_PLAN_REQUIRED")
    plan = validate_plan(read(plan_path))
    need(nsr.LIMITS == dict(max_transaction_bytes=10000,max_frame_bytes=65536,
        max_checkpoint_bytes=16777216,max_checkpoint_transactions=1024)
        and nsr.RESOURCES["checkpoint_interval_ms"] == 15000
        and nsr.RESOURCES["native_block_max_bytes"] == 33554432,"CAPACITY_TIMER_PROFILE")
    lab = module(repository/"scripts/cec-lab","components_lab")
    lab.reference_profile_identity(store.object(selected["roles"]["generator"]["sha256"]),selected["roles"]["generator"]["sha256"])
    _,guard = lab.reference_guard_candidate(Path(args.engine_guard_candidate))
    need(selected["roles"]["engine_guard"]["sha256"] == guard["binary_sha256"]
        and selected["roles"]["engine"]["sha256"] == lab.GUARD_ORIGINAL_BINARY_SHA256,"PINNED_ENGINE_GUARD_BINDING")
    funded = network_plan(plan,nsr)
    capacity = lab.capacity_report(funded)
    need(lab.generation_deadline_seconds(funded) <= plan["deadline_seconds"],"DIAGNOSTIC_INITIALIZATION_DEADLINE")
    observed = nsr.host()
    observed["disk_free_bytes"] = shutil.disk_usage(repository).free
    need(observed["memory_bytes"]["MemAvailable"] >= 24*1024**3
        and observed["disk_free_bytes"] >= 16*1024**3,"HOST_HEADROOM")
    names = subprocess.check_output(["ps","-eo","comm="],text=True).splitlines()
    need(not any(name.strip() in {"cargo","rustc","cec-node","cometbft","cec-engine-guard",
        "cec-wallet","p1_native","concurrent_load","end_to_end"} for name in names),"COMPETING_HEAVY_WORK")
    return dict(repository=repository,store=store,selected=selected,auxiliary=auxiliary,components=components,
        nsr=nsr,cp=cp,exporter=exporter,lab=lab,plan=plan,run_path=run_path,funded=funded,host=observed,capacity=capacity)


def verify_test_result(directory, record, marker):
    need(record.get("exit_code") == 0 and record.get("timed_out") is False,"CALLBACK_TEST_EXIT")
    path = Path(directory)/"stdout"
    need(path.stat().st_size <= 16*1024**2,"CALLBACK_OUTPUT_BOUND")
    raw = path.read_bytes()
    need(re.search(rb"(?m)^running 1 test\r?$",raw) and b"1 passed; 0 failed; 0 ignored" in raw
        and marker.encode("ascii") in raw,"CALLBACK_TEST_NOT_EXECUTED")


def public_result(result, cp):
    need(result["status"] in ("PASS","FAIL") and result["recipe"] in RECIPES,"RESULT_CLASS")
    value = dict(schema="cec-nsr-cp-reliability-public-v1",status=result["status"],recipe=result["recipe"],
        population=POPULATION,preparation_excluded_from_timing=True,benchmark_claim=False,
        native_engine_exercised=result["recipe"] == "NATIVE_STAGE_COMMIT",corpus_entries=result["corpus_entries"],
        owned_survivors=result.get("owned_survivors"),cleanup=result["cleanup"],
        callback_suite=result.get("callback_suite"),cold_after_commit=result.get("cold_after_commit"),
        verified_height=result.get("verified_height"),restart_replay=result.get("restart_replay"),
        all_generation_counters_complete=result.get("all_generation_counters_complete"),
        counter_unavailability_reason=result.get("counter_unavailability_reason"),performance_claim=False)
    value["fault_phases"] = [cp.safe_fault_phase(row) for row in result.get("fault_phases",[])]
    return value


def node_generation(record):
    if type(record) is not dict:
        return None
    value = {key:record.get(key) for key in ("pid","start_ticks","boot_id","executable")}
    if type(value["pid"]) is not int or value["pid"] <= 0 or type(value["start_ticks"]) is not str \
            or not value["start_ticks"].isdigit() or int(value["start_ticks"]) <= 0 \
            or type(value["boot_id"]) is not str or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",value["boot_id"]) \
            or type(value["executable"]) is not str or not Path(value["executable"]).is_absolute():
        return None
    return value


@contextlib.contextmanager
def tracked_slot0_engines(lab, run):
    """Retain trusted child handles without replacing maintained launch guards."""
    original = lab.subprocess.Popen
    handles = {}
    target = run.manifest["validators"][0]
    image = str(run.path/"bin/cec-engine-guard")
    home = str(run.path/target["engine_home"])
    def launch(argv, **kwargs):
        owned = isinstance(argv,(list,tuple)) and len(argv) >= 4 and list(argv[:2]) == [image,"start"] \
            and "--home" in argv and argv.index("--home")+1 < len(argv) and argv[argv.index("--home")+1] == home
        if owned:
            need(len(handles) < 4,"FAULT_ENGINE_HANDLE_BOUND")
        child = original(argv, **kwargs)
        if owned:
            handles[child.pid] = child
        return child
    lab.subprocess.Popen = launch
    try:
        yield handles
    finally:
        lab.subprocess.Popen = original


def fault_engine_exit_audit(run, summary, record, handles, image_sha256):
    """A confirmed pinned-engine exit caused by this exact injected ABCI loss.

    This is not a terminal counter sample. Unknown exit codes, unrelated engine
    deaths, supervisor signals and ambiguous logs remain unavailable failures.
    """
    generation = node_generation(record)
    if generation is None or summary.get("fault_engine_generation") != generation \
            or generation["executable"] != str(run.path/"bin/cec-engine-guard") \
            or record.get("termination_signal") is not None or record.get("terminal") is not None:
        return None
    child = handles.get(generation["pid"])
    if child is None or child.pid != generation["pid"] or child.poll() != 1:
        return None
    target = run.manifest["validators"][0]
    relative = record.get("log")
    if type(relative) is not str or not re.fullmatch(r"logs/"+re.escape(target["operator_id"])+r"-engine-[0-9a-f]{32}\.log",relative):
        return None
    path = run.path/relative
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 16*1024**2 \
            or sha(generation["executable"]) != image_sha256:
        return None
    raw = path.read_bytes(); lines = raw.splitlines()
    if not lines or lines[-1] != b"native guard failed closed: native sync shutdown failed" \
            or len(lines) > 100000 or any(len(line) > 65536 for line in lines):
        return None
    phase = summary.get("phase")
    if phase not in ("stage","commit"):
        return None
    state_message = "error in proxyAppConn.FinalizeBlock" if phase == "stage" else "client error during proxyAppConn.CommitSync"
    prefix = "failed to apply block; error " if phase == "stage" else "failed to apply block; error commit failed for application: "
    error_pattern = re.compile(r"read message: read tcp 127\.0\.0\.1:([1-9][0-9]{0,4})->"+
        re.escape(target["abci_address"])+r": read: connection reset by peer")
    ordered = []; connection_error = None; proxy_seen = False; cleanup_seen = False
    for line in lines[:-1]:
        try: row = json.loads(line)
        except (ValueError,UnicodeDecodeError): return None
        if type(row) is not dict: return None
        if row.get("level") != "error": continue
        module_name, message = row.get("module"),row.get("_msg")
        if module_name == "abci-client":
            prefix_message = "Stopping abci.socketClient for error: "
            error = message[len(prefix_message):] if type(message) is str and message.startswith(prefix_message) else None
            match = error_pattern.fullmatch(error) if type(error) is str else None
            if match is None or int(match[1]) > 65535 or ordered: return None
            connection_error = error; ordered.append("ABCI_SOCKET_RESET")
        elif module_name == "proxy" and message == "consensus connection terminated. Did the application crash? Please restart CometBFT":
            error = row.get("err"); match = error_pattern.fullmatch(error) if type(error) is str else None
            # The native proxy watcher runs independently after socket Stop.
            # Its matching reset log may interleave with callback propagation.
            if match is None or int(match[1]) > 65535 or not ordered or proxy_seen or cleanup_seen \
                    or error != connection_error: return None
            proxy_seen = True
        elif module_name == "state":
            if ordered != ["ABCI_SOCKET_RESET"] or message != state_message or row.get("err") != connection_error:
                return None
            ordered.append("PHASE_CALLBACK_FAILURE")
        elif module_name == "consensus":
            if ordered != ["ABCI_SOCKET_RESET","PHASE_CALLBACK_FAILURE"] or message != "CONSENSUS FAILURE!!!" \
                    or row.get("err") != prefix+connection_error:
                return None
            ordered.append("NATIVE_CONSENSUS_STOP")
        elif module_name == "proxy":
            if ordered != ["ABCI_SOCKET_RESET","PHASE_CALLBACK_FAILURE","NATIVE_CONSENSUS_STOP"] \
                    or not proxy_seen or cleanup_seen or message != "error while stopping consensus client" \
                    or row.get("error") != "already stopped":
                return None
            cleanup_seen = True
    if ordered != ["ABCI_SOCKET_RESET","PHASE_CALLBACK_FAILURE","NATIVE_CONSENSUS_STOP"] or not proxy_seen:
        return None
    return dict(schema="cec-nsr-fault-engine-exit-v1",phase=phase,generation=generation,
        image_sha256=image_sha256,log_sha256=hashlib.sha256(raw).hexdigest(),observed_exit_code=1,
        reason="INJECTED_ABCI_CONNECTION_RESET_NATIVE_FAIL_CLOSED")


def expected_fault_counter_gap(endpoint, summary, latest_node=None, fault_image=None, latest_engine=None, engine_image_sha256=None):
    """Only audited slot0 fault generations may lack a terminal read."""
    rows = endpoint.get("nodes")
    generation = node_generation(latest_node)
    if generation is None or fault_image is None or generation["executable"] != str(fault_image) \
            or summary.get("fault_node_generation") != generation \
            or summary.get("fault_events") != 1 or summary.get("observed_exit_code") not in (86,87) \
            or summary.get("observed_exit_code") != summary.get("expected_exit_code") \
            or type(rows) is not list or len(rows) != 9:
        return False
    for index,row in enumerate(rows):
        if row.get("operator_index") != index:
            return False
        processes = row.get("processes")
        if type(processes) is not list or any(type(p.get("counters")) is not dict for p in processes):
            return False
        if index == 0:
            if row.get("generation") is not None or row.get("metrics") is not None or row.get("health") is not None \
                    or row.get("errors") not in (["OWNED_ROLE_CENSUS"],["OWNED_ROLE_CENSUS","OWNED_ROLE_CENSUS"]):
                return False
            if row["errors"] == ["OWNED_ROLE_CENSUS"]:
                if len(processes) != 1 or processes[0].get("kind") != "engine": return False
            else:
                audit = summary.get("fault_engine_exit_audit")
                engine_generation = node_generation(latest_engine)
                if processes or type(audit) is not dict or set(audit) != {"schema","phase","generation","image_sha256","log_sha256","observed_exit_code","reason"} \
                        or audit["schema"] != "cec-nsr-fault-engine-exit-v1" or audit["phase"] != summary.get("phase") \
                        or audit["phase"] not in ("stage","commit") or engine_generation is None \
                        or audit["generation"] != engine_generation or summary.get("fault_engine_generation") != engine_generation \
                        or engine_generation["boot_id"] != generation["boot_id"] \
                        or latest_engine.get("termination_signal") is not None or latest_engine.get("terminal") is not None \
                        or engine_generation["executable"] != str(Path(fault_image).parent/"cec-engine-guard") \
                        or audit["image_sha256"] != engine_image_sha256 \
                        or audit["observed_exit_code"] != 1 or audit["reason"] != "INJECTED_ABCI_CONNECTION_RESET_NATIVE_FAIL_CLOSED" \
                        or not all(type(audit[key]) is str and HEX.fullmatch(audit[key]) for key in ("image_sha256","log_sha256")):
                    return False
        elif row.get("generation") is None or row.get("metrics") is None or row.get("health") is None \
                or row.get("errors") or len(processes) != 2 or {p.get("kind") for p in processes} != {"node","engine"}:
            return False
    return True


def evidence_ref(run, path):
    path = Path(path)
    need(path.resolve(strict=True) == path and path.is_relative_to(run.path) and path.is_file(),"ECONOMIC_EVIDENCE_PATH")
    return dict(path=str(path.relative_to(run.path)),sha256=sha(path))


def retain_processes(nsr, run, directory):
    value = read(run.path/"processes.json")
    need(value.get("run_id") == run.manifest["run_id"] and value.get("manifest_sha256") == run.manifest_hash,
        "ECONOMIC_PROCESS_CONTEXT")
    path = directory/"processes.json"; nsr.write(path,value)
    return evidence_ref(run,path)


@contextlib.contextmanager
def observe_checkpoints(lab, run, *, fault=None):
    """Retain existing calls only, with a finite one-tip-per-validator census."""
    original = lab.request; latest = {}; sizes = {}; calls = 0
    addresses = {row["api_address"]:row["operator_id"] for row in run.manifest["validators"]}
    need(len(addresses) == 9,"ECONOMIC_QUERY_ROSTER")
    def request(address,body,**kwargs):
        nonlocal calls
        value = original(address,body,**kwargs)
        if address in addresses and body.get("operation") == "get_checkpoint":
            calls += 1; need(calls <= 9*64+2,"ECONOMIC_QUERY_COUNT_BOUND")
            key = addresses[address]
            if fault is not None:
                height = fault.get("checkpoint_height")
                if address != run.manifest["validators"][0]["api_address"] or height is None \
                        or body.get("height") not in (height-1,height): return value
                key = "predecessor_checkpoint" if body["height"] == height-1 else "checkpoint"
                if key in latest: return value
            size = lab.checkpoints.HEADER_BYTES + lab.checkpoints.RECORD_BYTES + len(value.block) + len(value.commit)
            need(size <= 64*1024**2,"ECONOMIC_QUERY_BYTE_BOUND")
            sizes[key] = size; need(sum(sizes.values()) <= 512*1024**2,"ECONOMIC_QUERY_AGGREGATE_BOUND")
            latest[key] = value
        return value
    lab.request = request
    try:
        yield latest
    finally:
        lab.request = original


def checkpoint_observation(value):
    """Diagnostic bindings only; raw files stay in the authenticated history."""
    return dict(height=value.height,state_hash_hex=value.replay.state_hash.hex(),
        root_hex=value.replay.root.hex(),tree_size=value.replay.tree_size,
        engine_block_hash_hex=value.replay.engine_block_hash.hex(),
        block_sha256=hashlib.sha256(value.block).hexdigest(),commit_sha256=hashlib.sha256(value.commit).hexdigest())


def retain_replay(nsr, cp, lab, run, directory, verified, queries, prefix_height=None):
    nsr.private_directory(directory,create=True)
    need(verified.get("status") == "PASS" and verified.get("validators") == 9
        and type(verified.get("height")) is int and 1 <= verified["height"] <= 64,"ECONOMIC_STRICT_REPLAY_REQUIRED")
    state = verified.get("verified",{})
    need(all(type(state.get(key)) is str and HEX.fullmatch(state[key]) for key in ("root_hex","state_hash_hex","native_tip_hex"))
        and all(type(state.get(key)) is int and 0 <= state[key] < 2**64 for key in ("tree_size","spent_count"))
        and all(type(state.get(key)) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}",state[key]) and int(state[key]) < 2**64 for key in ("issued_atomic","burned_atomic")),
        "ECONOMIC_REPLAY_SHAPE")
    fingerprints = cp.recheck_prefix(lab,run,verified["height"] if prefix_height is None else prefix_height,verified)
    need(type(fingerprints) is list and len(fingerprints) == 9 and all(type(row) is bytes and len(row) == 32 for row in fingerprints),
        "ECONOMIC_PREFIX_SHAPE")
    replay_path = directory/"replay.json"; nsr.write(replay_path,verified)
    checkpoints = []
    for operator in run.manifest["validators"]:
        value = queries.get(operator["operator_id"])
        need(value is not None and value.height == verified["height"]
            and value.replay.state_hash.hex() == state["state_hash_hex"]
            and value.replay.root.hex() == state["root_hex"] and value.replay.tree_size == state["tree_size"]
            and value.replay.engine_block_hash.hex() == state["native_tip_hex"],"ECONOMIC_QUERY_REPLAY_BINDING")
        path = directory/(operator["operator_id"]+"-checkpoint-metadata.json")
        nsr.write(path,checkpoint_observation(value))
        checkpoints.append(dict(operator_id=operator["operator_id"],file=evidence_ref(run,path)))
    return dict(replay=evidence_ref(run,replay_path),checkpoints=checkpoints),fingerprints


def _identity_read(run, path, count=None, maximum=65536):
    """Descriptor-relative private reads; never open a DB or wallet image."""
    path = Path(path); root = Path(run.path)
    need(root.resolve(strict=True) == root and path.is_relative_to(root) and ".." not in path.parts,"IDENTITY_PATH")
    parent = os.open(root,os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW)
    directories = [(root,os.fstat(parent))]
    try:
        root_info = os.fstat(parent)
        need(root_info.st_uid == os.getuid() and not root_info.st_mode&0o077,"IDENTITY_ROOT_PRIVATE")
        parts = path.relative_to(root).parts
        need(1 <= len(parts) <= 16,"IDENTITY_PATH_BOUND")
        for part in parts[:-1]:
            child = os.open(part,os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
            os.close(parent); parent = child
            info = os.fstat(parent)
            directories.append((root.joinpath(*parts[:len(directories)]),info))
            need(info.st_uid == os.getuid() and not info.st_mode&0o077,"IDENTITY_DIRECTORY_PRIVATE")
        fd = os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            before = os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and not before.st_mode&0o077
                and before.st_nlink == 1 and 0 < before.st_size <= maximum,"IDENTITY_FILE_PRIVATE_BOUND")
            if count == "CREATE":
                first = os.pread(fd,4,0)
                need(len(first) == 4 and 0 < int.from_bytes(first,"big") <= 65536,"IDENTITY_CREATE_BOUND")
                length = int.from_bytes(first,"big")+36
            else:
                length = before.st_size if count is None else count
            need(type(length) is int and 0 < length <= 65536+36 and length <= before.st_size,"IDENTITY_READ_BOUND")
            raw = os.pread(fd,length,0); again = os.pread(fd,length,0)
            after = os.fstat(fd); named = os.stat(parts[-1],dir_fd=parent,follow_symlinks=False)
            identity = lambda row:(row.st_dev,row.st_ino,row.st_uid,row.st_mode,row.st_nlink)
            need(len(raw) == length and raw == again and identity(before) == identity(after) == identity(named)
                and (count is not None or (before.st_size,before.st_mtime_ns,before.st_ctime_ns) ==
                    (after.st_size,after.st_mtime_ns,after.st_ctime_ns))
                and path.resolve(strict=True) == path,"IDENTITY_OBSERVATION_RACE")
            for directory,observed in directories:
                current = directory.lstat()
                need(stat.S_ISDIR(current.st_mode) and identity(current) == identity(observed),"IDENTITY_DIRECTORY_RACE")
            return raw
        finally: os.close(fd)
    finally: os.close(parent)


def observe_signing_identities(run, endpoint):
    result = dict(schema="cec-retained-signing-identities-v1",run_id=run.manifest["run_id"],
        status="PASS_IDENTITY_OBSERVATIONS_ONLY",validators=[])
    rows = endpoint.get("nodes") if type(endpoint) is dict else None
    for index,operator in enumerate(run.manifest["validators"]):
        base = run.path/"validators"/operator["operator_id"]
        value = dict(operator_id=operator["operator_id"],cec_database_path=str(base/"cec-data"),
            cec_identity_path=str(base/"identity"),native_home_path=str(run.path/operator["engine_home"]),
            native_guard_path=str(run.path/operator["native_guard_directory"]),cec_key_sha256=None,
            cec_guard_header_sha256=None,native_key_sha256=None,native_guard_create_identity_sha256=None,
            reserve_count=None,durable_sequence=None,status="NOT_ESTABLISHED",unavailable_reason="IDENTITY_OBSERVATION_REFUSED")
        result["validators"].append(value)
        try:
            need(endpoint.get("complete") is True and type(rows) is list and len(rows) == 9
                and rows[index].get("operator_index") == index and rows[index].get("generation") is not None
                and not rows[index].get("errors"),"IDENTITY_HEALTH_GENERATION")
            health = rows[index].get("health",{})
            need(type(health.get("reserve_count")) is int and 0 <= health["reserve_count"] < 2**64
                and type(health.get("durable_sequence")) is int and 0 < health["durable_sequence"] < 2**64,
                "IDENTITY_HEALTH_FLOOR")
            value.update(reserve_count=health["reserve_count"],durable_sequence=health["durable_sequence"])
            for key in ("cec_database_path","cec_identity_path","native_home_path","native_guard_path"):
                path = Path(value[key]); info = path.lstat()
                need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                    and not info.st_mode&0o077,"IDENTITY_ORIGINAL_DIRECTORY")
            config = read(run.path/operator["node_config"],65536)
            need(config.get("database") == value["cec_database_path"] and config.get("identity") == value["cec_identity_path"],
                "IDENTITY_CEC_CONFIG_PATH")
            native = run.native_state(operator)  # Maintained original key/native-state/guard checks.
            key = _identity_read(run,base/"identity/cec-signing-key.bin",maximum=32)
            need(len(key) == 32,"IDENTITY_CEC_KEY_BYTES")
            cec_key = hashlib.sha256(key).hexdigest(); del key
            header = _identity_read(run,base/"identity/cec-continuity.bin",80,16*1024**3)
            need(header[:16] == b"CEC-CONTINUITY1\0","IDENTITY_CEC_GUARD_HEADER")
            native_key = _identity_read(run,Path(value["native_home_path"])/"config/priv_validator_key.json")
            key_hash = hashlib.sha256(native_key).hexdigest()
            native_public = base64.b64decode(json.loads(native_key)["pub_key"]["value"],validate=True).hex(); del native_key
            node_key = _identity_read(run,Path(value["native_home_path"])/"config/node_key.json")
            node_key_hash = hashlib.sha256(node_key).hexdigest(); del node_key
            need(native.get("key_sha256") == key_hash,"IDENTITY_NATIVE_KEY_BINDING")
            journal = Path(value["native_guard_path"])/"journal.bin"
            frame = _identity_read(run,journal,"CREATE",64*1024**2)
            length = len(frame)-36
            need(int.from_bytes(frame[:4],"big") == length and hashlib.sha256(frame[4:-32]).digest() == frame[-32:],
                "IDENTITY_CREATE_CHECKSUM")
            def pairs(items):
                parsed = {}
                for name,item in items:
                    need(name not in parsed,"IDENTITY_CREATE_DUPLICATE"); parsed[name] = item
                return parsed
            create = json.loads(frame[4:-32],object_pairs_hook=pairs,parse_constant=lambda _:need(False,"IDENTITY_CREATE_NONFINITE"))
            data = create.get("data",{})
            need(set(create) == {"sequence","previous","kind","data"} and type(create["sequence"]) is int
                and create["sequence"] == 1 and create["previous"] == "0"*64 and create["kind"] == "CREATE"
                and type(data) is dict and set(data) == {"schema","nonce","home","guard_directory","public_key",
                    "node_id","key_sha256","node_key_sha256","initial_state_hex"} and data.get("schema") == "cec-native-signing-guard-v0"
                and data.get("home") == value["native_home_path"] and data.get("guard_directory") == value["native_guard_path"]
                and data.get("key_sha256") == key_hash and data.get("node_key_sha256") == node_key_hash
                and data.get("public_key") == native_public and HEX.fullmatch(native_public)
                and data.get("node_id") == operator["engine_node_id"] and re.fullmatch(r"[0-9a-f]{40}",data["node_id"])
                and type(data.get("nonce")) is str and HEX.fullmatch(data["nonce"])
                and type(data.get("initial_state_hex")) is str and re.fullmatch(r"(?:[0-9a-f]{2}){1,65536}",data["initial_state_hex"]),
                "IDENTITY_CREATE_ORIGINAL_BINDING")
            initial = json.loads(bytes.fromhex(data["initial_state_hex"]),object_pairs_hook=pairs)
            need(set(initial) == {"height","round","step"} and initial["height"] == "0"
                and type(initial["round"]) is int and initial["round"] == 0
                and type(initial["step"]) is int and initial["step"] == 0,"IDENTITY_CREATE_INITIAL_STATE")
            value.update(cec_key_sha256=cec_key,cec_guard_header_sha256=hashlib.sha256(header).hexdigest(),
                native_key_sha256=key_hash,native_guard_create_identity_sha256=hashlib.sha256(frame[4:-32]).hexdigest(),
                status="PASS_IDENTITY_OBSERVATIONS_ONLY",unavailable_reason=None)
        except Exception:
            result["status"] = "NOT_ESTABLISHED"
    if len(result["validators"]) != 9: result["status"] = "NOT_ESTABLISHED"
    return result


def retain_identity(nsr, run, directory, endpoint):
    value = observe_signing_identities(run,endpoint)
    path = directory/"private-identity.json"; nsr.write(path,value)
    return dict(processes=retain_processes(nsr,run,directory),private_identity=evidence_ref(run,path)),value


def compare_economic_restart(cp, lab, run, before, after, old_prefix, new_prefix, identities):
    need(after["height"] >= before["height"] and old_prefix == new_prefix,"ECONOMIC_RESTART_PREFIX_CHANGED")
    need(all(before["verified"][key] == after["verified"].get(key) for key in
        ("root_hex","tree_size","spent_count","issued_atomic","burned_atomic")),"ECONOMIC_RESTART_VALUE_CHANGED")
    if after["height"] == before["height"]:
        need(before["verified"]["state_hash_hex"] == after["verified"].get("state_hash_hex"),"ECONOMIC_RESTART_STATE_CHANGED")
    else:
        history = run.path/after["evidence"]
        for operator in run.manifest["validators"]:
            for height in range(before["height"]+1,after["height"]+1):
                block = read(history/operator["operator_id"]/("block-"+str(height)+".json"),64*1024**2)
                need(block["result"]["block"]["data"].get("txs") in (None,[]),"ECONOMIC_RESTART_NONEMPTY_EXTENSION")
    if any(value.get("status") != "PASS_IDENTITY_OBSERVATIONS_ONLY" for value in identities): return "NOT_ESTABLISHED"
    keys = ("cec_database_path","cec_identity_path","native_home_path","native_guard_path","cec_key_sha256",
        "cec_guard_header_sha256","native_key_sha256","native_guard_create_identity_sha256","reserve_count")
    for prior,current in zip(identities[0]["validators"],identities[1]["validators"]):
        need(prior["operator_id"] == current["operator_id"] and all(prior[key] == current[key] for key in keys)
            and current["durable_sequence"] >= prior["durable_sequence"],"ECONOMIC_RESTART_IDENTITY_CHANGED")
    return "PASS_RETAINED_PREFIX_ECONOMICS_AND_IDENTITIES"


def fallback_commands(context):
    """Reap only originally recorded component command images and generations."""
    run,nsr = context["run_path"],context["nsr"]
    directory = run/"evidence/components/commands"
    if not directory.exists():
        return
    entries = list(directory.iterdir()); need(len(entries) <= 16,"OWNED_COMMAND_CENSUS_BOUND")
    for entry in entries:
        need(entry.is_dir() and not entry.is_symlink(),"OWNED_COMMAND_PATH")
        if (entry/"command.json").exists() or not (entry/"active.json").is_file():
            continue
        record = read(entry/"active.json",65536); sample = nsr.process_sample(record["pid"])
        if sample is None:
            continue
        need(record.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            and sample["start_ticks"] == record.get("start_ticks"),"OWNED_COMMAND_GENERATION")
        image = Path(record["argv"][0])
        need(image.is_relative_to(run) and image.resolve(strict=True) == image,"OWNED_COMMAND_IMAGE_SCOPE")
        expected,actual = image.stat(),Path(f"/proc/{record['pid']}/exe").stat()
        need((expected.st_dev,expected.st_ino) == (actual.st_dev,actual.st_ino)
            and os.getpgid(record["pid"]) == record["pid"],"OWNED_COMMAND_IMAGE_IDENTITY")
        os.killpg(record["pid"],signal.SIGTERM); deadline = time.monotonic()+10
        while time.monotonic() < deadline and nsr.process_sample(record["pid"]) is not None:
            time.sleep(.1)
        still = nsr.process_sample(record["pid"])
        if still is not None:
            need(still["start_ticks"] == record["start_ticks"],"OWNED_COMMAND_GENERATION")
            os.killpg(record["pid"],signal.SIGKILL)


def supervisor_cleanup(context):
    """Native stop/census is independent of a refused command-cleanup record."""
    value = dict(status="INCOMPLETE",commands="NOT_RUN",native="NOT_RUN",owned_survivors=None)
    try:
        fallback_commands(context); value["commands"] = "PASS"
    except Exception:
        value["commands"] = "FAIL"
    finally:
        if (context["run_path"]/"manifest.json").exists():
            try:
                run = context["lab"].Run(context["run_path"])
                stopped = run.stop()
                value["owned_survivors"] = sum(run.check_process(row) for row in run.processes())
                value["native"] = "PASS" if stopped["status"] == "STOPPED" and value["owned_survivors"] == 0 else "FAIL"
            except Exception:
                value["native"] = "FAIL"
    if value["commands"] == "PASS" and value["native"] == "PASS":
        value["status"] = "SUPERVISOR_REAPED"
    elif "FAIL" in (value["commands"],value["native"]):
        value["status"] = "FAIL"
    return value


def finish_abandoned(context, args, cleanup=None):
    """After the worker is reaped, an unclosed invocation is terminal FAIL."""
    nsr = context["nsr"]; path = context["repository"]/".local/nsr-v1/attempts.json"
    rows = [row for row in nsr.read(path)["attempts"] if row["run_directory"] == str(context["run_path"])]
    need(len(rows) <= 1,"OWNED_ATTEMPT_CENSUS")
    if rows and "finished_ns" not in rows[0]:
        row = rows[0]
        need(row.get("plan_sha256") == sha(args.plan) and row.get("component_build") == args.component_build,
            "OWNED_ATTEMPT_IDENTITY")
        result = dict(status="FAIL",failure_code="COMPONENT_WORKER_INTERRUPTED",
            cleanup="INCOMPLETE" if cleanup is None else cleanup["status"],supervisor_cleanup=cleanup,
            completed_unique=None,result_sha256=None)
        nsr.Ledger(path).finish(row["attempt_id"],result)


def worker(args, context=None):
    c = preflight(args) if context is None else context
    nsr,cp,lab,plan = (c[key] for key in ("nsr","cp","lab","plan"))
    repository,run_path,store = (c[key] for key in ("repository","run_path","store"))
    os.environ.update(CEC_LAB_REPOSITORY=str(repository),CEC_ARTIFACT_STORE=str(store.root),CEC_P1_METRICS="1")
    if plan["recipe"] == "NATIVE_STAGE_COMMIT":
        cp.namespace_setup(repository)
    def interrupted(_number,_frame):
        raise Refused("OWNED_DIAGNOSTIC_INTERRUPTED")
    signal.signal(signal.SIGTERM,interrupted); signal.signal(signal.SIGINT,interrupted)
    deadline = time.monotonic()+plan["deadline_seconds"]
    def remaining():
        left = deadline-time.monotonic(); need(left > 0,"DIAGNOSTIC_DEADLINE")
        return min(900,left)
    ledger = nsr.Ledger(repository/".local/nsr-v1/attempts.json")
    identity = dict(plan_sha256=sha(args.plan),artifact_build=args.artifact_build,auxiliary_build=args.auxiliary_build,
        component_build=args.component_build,source_head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=repository,text=True).strip())
    result = dict(schema="cec-nsr-cp-reliability-result-v1",status="FAIL",recipe=plan["recipe"],population=POPULATION,
        corpus_entries=plan["corpus_entries"],scope="component callbacks" if plan["recipe"] == "CALLBACKS_COMPONENT" else "native Stage/Commit faults",
        cleanup="NOT_RUN",owned_survivors=None,completed_unique=None,host_preflight=c.get("host"),
        capacity_preflight=c.get("capacity"),**identity)
    attempt_id = None; run = evidence = commands = metrics = verified = None
    economic_capture = None
    try:
        input_path = run_path.with_name(run_path.name+"-network-plan.json"); nsr.write(input_path,c["funded"])
        initialization = argparse.Namespace(input=str(input_path),run_dir=str(run_path),artifact_store=store.root,
            artifact_build=args.artifact_build,engine_guard_candidate=Path(args.engine_guard_candidate),
            native_peer_proxies=False,engine=None,helper=None,node=None,wallet=None,generator=None)
        original = lab.command
        def bounded(argv,log,timeout,workers=2):
            return original(argv,log,min(timeout,remaining()),workers)
        lab.command = bounded
        attempt_id = ledger.start(ledger_plan(plan),identity,run_path)
        result["attempt_id"] = attempt_id
        lab.initialize(initialization)  # Exactly one maintained initializer.
        run = lab.Run(run_path); result["timers"] = nsr.check_timers(run)
        need(run.processes() == [],"NEVER_STARTED_RUN_REQUIRED")
        evidence = nsr.private_directory(run.path/"evidence/components",create=True)
        commands = nsr.Commands(evidence/"commands",repository)
        nsr.write(evidence/"plan.json",plan)
        corpus_image = evidence/"p1-corpus"; row = c["auxiliary"]["roles"]["p1_corpus"]
        store.materialize(row["sha256"],corpus_image,row["bytes"])
        corpus_directory = evidence/"corpus"; prebuild = evidence/"prebuild-plan.json"
        nsr.write(prebuild,dict(schema="cec-p1-corpus-plan-v1",run_directory=str(run.path),run_id=run.manifest["run_id"],
            manifest_sha256=run.manifest_hash,helper_sha256=row["sha256"],output_directory=str(corpus_directory),
            measured_count=plan["corpus_entries"]-1,signer_count=8 if plan["recipe"] == "CALLBACKS_COMPONENT" else 9))
        prepared = commands.run("corpus",[str(corpus_image),"--plan",str(prebuild)],remaining())
        need(prepared["exit_code"] == 0 and not prepared["timed_out"],"CORPUS_PREPARATION_FAILED")
        corpus = cp.load_corpus(run,corpus_directory,plan["corpus_entries"]-1)
        need(len(corpus["entries"]) == plan["corpus_entries"] and corpus.get("signer_count") ==
            (8 if plan["recipe"] == "CALLBACKS_COMPONENT" else 9),"CORPUS_POPULATION")
        if plan["recipe"] == "CALLBACKS_COMPONENT":
            row = c["components"]["roles"]["p1_abci_tests"]; image = evidence/"p1-abci-tests"
            store.materialize(row["sha256"],image,row["bytes"])
            for index,(name,marker) in enumerate(TESTS):
                need(not run.processes(),"COMPONENT_FIXTURE_MUST_NEVER_START")
                label = "callbacks" if index == 0 else "cold-after-commit"
                record = commands.run(label,[str(image),"--ignored","--exact",name,"--nocapture","--test-threads=1"],remaining(),
                    {"CEC_P1_ABCI_RUN":str(run.path),"CEC_P1_ABCI_CORPUS":str(corpus_directory/"corpus.json")})
                verify_test_result(evidence/"commands"/label,record,marker)
                result["callback_suite" if index == 0 else "cold_after_commit"] = "PASS"
            need((run.path/"evidence/p1-callback-tests/COMPONENT-ONLY.json").is_file(),"COMPONENT_MUTATION_MARKER")
        else:
            row = c["auxiliary"]["roles"]["p1_fault_node"]; image = run.path/"bin/p1-fault-node"
            store.materialize(row["sha256"],image,row["bytes"])
            need(run.start()["ready"],"NATIVE_NETWORK_READY")
            metrics = nsr.Metrics(lab,run,cp,evidence/"metrics.jsonl"); metrics.start()
            original_stop,original_start = run.stop,run.start
            engine_handles = {}
            identity_boundary = None; identity_before = None
            economic_capture = dict(faults=[])
            result["missing_generation_final_counters"] = []
            def latest_slot0():
                return run.latest(run.processes(),run.manifest["validators"][0]["operator_id"],"node")
            def latest_slot0_engine():
                return run.latest(run.processes(),run.manifest["validators"][0]["operator_id"],"engine")
            def measured_stop():
                nonlocal identity_before,identity_boundary
                try:
                    if run.processes():
                        endpoint = metrics.capture("cleanup_boundary")
                        if identity_boundary is not None:
                            refs,identity_before = retain_identity(nsr,run,identity_boundary,endpoint)
                            economic_capture["pre_restart"].update(refs)
                            identity_boundary = None
                        if not endpoint["complete"]:
                            last = (result.get("fault_phases") or [{}])[-1]
                            engine = latest_slot0_engine()
                            audit = fault_engine_exit_audit(run,last,engine,engine_handles,
                                c["selected"]["roles"]["engine_guard"]["sha256"])
                            if audit is not None:
                                last["fault_engine_exit_audit"] = audit
                            expected = expected_fault_counter_gap(endpoint,last,latest_slot0(),image,engine,
                                c["selected"]["roles"]["engine_guard"]["sha256"])
                            reason = ("EXPECTED_INJECTED_ABCI_ENGINE_EXIT_BEFORE_FINAL_COUNTER_READ" if expected
                                and endpoint["nodes"][0]["processes"] == [] else
                                "EXPECTED_FAULT_PROCESS_EXIT_BEFORE_FINAL_COUNTER_READ" if expected else "UNEXPECTED_GENERATION_FINAL_COUNTER_INCOMPLETE")
                            result["missing_generation_final_counters"].append(dict(reason=reason,endpoint=endpoint))
                            if not expected:
                                result["endpoint_capture_failed"] = True
                except Exception:
                    result["endpoint_capture_failed"] = True
                try:
                    return original_stop()
                finally:
                    # Trusted Popen.poll reaps any completed child. Live engines
                    # remain under the maintained Run.stop cleanup authority.
                    for child in engine_handles.values():
                        child.poll()
            def measured_start():
                ready = original_start()
                if ready["ready"]:
                    record = node_generation(latest_slot0())
                    if record is not None and record["executable"] == str(image):
                        need(result.get("fault_phases"),"FAULT_GENERATION_WITHOUT_PHASE")
                        result["fault_phases"][-1]["fault_node_generation"] = record
                        engine = node_generation(latest_slot0_engine())
                        need(engine is not None,"FAULT_ENGINE_GENERATION_UNAVAILABLE")
                        result["fault_phases"][-1]["fault_engine_generation"] = engine
                        directory = nsr.private_directory(evidence/("fault-"+result["fault_phases"][-1]["phase"]+"-capture"),create=True)
                        result["fault_phases"][-1]["start_processes"] = retain_processes(nsr,run,directory)
                    need(metrics.capture("startup")["complete"],"GENERATION_STARTUP_COUNTER_INCOMPLETE")
                return ready
            run.stop = measured_stop
            run.start = measured_start
            result["fault_phases"] = []
            for phase,entry in zip(("stage","commit"),corpus["entries"][1:3]):
                remaining(); summary = dict(image_sha256=row["sha256"]); result["fault_phases"].append(summary)
                try:
                    with tracked_slot0_engines(lab,run) as engine_handles, observe_checkpoints(lab,run,fault=summary) as queries:
                        cp.fault_phase(lab,run,image,entry,corpus_directory,evidence,phase,summary)
                    directory = evidence/("fault-"+phase+"-capture")
                    capture = dict(phase=phase,start_processes=summary["start_processes"])
                    for name in ("predecessor_checkpoint","checkpoint"):
                        need(name in queries,"FAULT_ECONOMIC_QUERY_MISSING")
                        path = directory/(name+".json"); nsr.write(path,checkpoint_observation(queries[name])); capture[name] = evidence_ref(run,path)
                    entry_path = directory/"entry.json"; nsr.write(entry_path,entry)
                    capture.update(entry=evidence_ref(run,entry_path),event=evidence_ref(run,evidence/("fault-"+phase)/"event.jsonl"))
                    economic_capture["faults"].append(capture)
                finally:
                    nsr.write(evidence/("fault-"+phase+"-summary.json"),summary)
                economic_capture["faults"][-1]["summary"] = evidence_ref(run,evidence/("fault-"+phase+"-summary.json"))
                need(not metrics.failures,"DIAGNOSTIC_METRIC_FAILURE")
            with observe_checkpoints(lab,run) as queries:
                prior = cp.verify_after_measurement(lab,run,{})
            prior_directory = evidence/"economic-pre-restart"
            economic_capture["pre_restart"],prefix = retain_replay(nsr,cp,lab,run,prior_directory,prior,queries)
            identity_boundary = prior_directory
            run.stop(); need(run.start()["ready"],"ORIGINAL_STATE_RESTART_FAILED")
            with observe_checkpoints(lab,run) as queries:
                verified = cp.verify_after_measurement(lab,run,{})
            post_directory = evidence/"economic-post-restart"
            economic_capture["post_restart"],post_prefix = retain_replay(nsr,cp,lab,run,post_directory,verified,queries,prior["height"])
            final = metrics.capture("final")
            need(final["complete"] and all(value["health"]["height"] >= verified["height"] for value in final["nodes"]),
                "FINAL_COUNTER_ENDPOINT_INCOMPLETE")
            need(not metrics.failures,"DIAGNOSTIC_METRIC_FAILURE")
            refs,identity_after = retain_identity(nsr,run,post_directory,final)
            economic_capture["post_restart"].update(refs)
            result["economic_identity_status"] = compare_economic_restart(cp,lab,run,prior,verified,prefix,post_prefix,
                (identity_before or {"status":"NOT_ESTABLISHED"},identity_after))
            result["private_history_completeness_claim"] = False
            result.update(verified_height=verified["height"],restart_replay="PASS")
            need(result["economic_identity_status"] != "NOT_ESTABLISHED","SIGNING_IDENTITY_NOT_ESTABLISHED")
            nsr.write(evidence/"replay.json",verified)
        need(not result.get("endpoint_capture_failed"),"GENERATION_ENDPOINT_CAPTURE_FAILED")
        result["status"] = "PASS"
    except Exception as error:
        result["failure_code"] = str(error) if isinstance(error,Refused) else type(error).__name__
    finally:
        signal.signal(signal.SIGTERM,signal.SIG_IGN); signal.signal(signal.SIGINT,signal.SIG_IGN)
        if commands is not None:
            for active in list(commands.active):
                try: commands.finish(active)
                except Exception: result.update(status="FAIL",failure_code="OWNED_COMMAND_CLEANUP_FAILED")
        if metrics is not None:
            try: metrics.stop()
            except Exception: result.update(status="FAIL",failure_code="METRIC_CLEANUP_FAILED")
            result["metric_failures"] = list(metrics.failures)
            if metrics.failures:
                result.update(status="FAIL",failure_code="DIAGNOSTIC_METRIC_FAILURE")
        if run is not None:
            try:
                stopped = run.stop(); result["cleanup"] = stopped["status"]
                result["owned_survivors"] = sum(run.check_process(value) for value in run.processes())
                need(result["owned_survivors"] == 0,"OWNED_NATIVE_SURVIVOR")
            except Exception: result.update(status="FAIL",cleanup="FAIL")
        if result.get("endpoint_capture_failed"):
            result.update(status="FAIL",failure_code="GENERATION_ENDPOINT_CAPTURE_FAILED")
        if metrics is not None:
            result["all_generation_counters_complete"] = all(value["complete"] for value in metrics.endpoints)
            result["counter_unavailability_reason"] = None if result["all_generation_counters_complete"] else \
                ("EXPECTED_INJECTED_ABCI_ENGINE_EXIT_BEFORE_FINAL_COUNTER_READ" if not result.get("endpoint_capture_failed")
                    and any(row["reason"] == "EXPECTED_INJECTED_ABCI_ENGINE_EXIT_BEFORE_FINAL_COUNTER_READ"
                        for row in result.get("missing_generation_final_counters",[])) else
                    "EXPECTED_FAULT_PROCESS_EXIT_BEFORE_FINAL_COUNTER_READ" if result.get("missing_generation_final_counters")
                    and not result.get("endpoint_capture_failed") else "GENERATION_COUNTER_ENDPOINT_INCOMPLETE")
        if result["status"] == "PASS" and plan["recipe"] == "NATIVE_STAGE_COMMIT":
            try:
                candidate = nsr.private_directory(evidence/"export-candidate",create=True)
                nsr.write(candidate/"result.json",public_result(result,cp))
                nsr.write(candidate/"population.json",dict(schema="cec-nsr-cp-diagnostic-population-v1",population=POPULATION,
                    corpus_entries=plan["corpus_entries"],fault_entries=2,preparation_excluded=True,benchmark_claim=False))
                nsr.write(candidate/"metrics.json",dict(schema="cec-nsr-public-endpoints-v1",
                    endpoints=[c["exporter"].endpoint_projection(value) for value in metrics.endpoints]))
                nsr.write(candidate/"occupancy.json",dict(schema="cec-nsr-cp-occupancy-v1",
                    fault_occurrences=[value["native_occurrences"] for value in result["fault_phases"]]))
                requests = nsr.private_directory(evidence/"requests",create=True)
                stopped_driver = lambda:not commands.active and all(type(value.get("exit_code")) is int for value in commands.records)
                scan = c["exporter"].prepare_scan(run,verified,candidate,evidence,requests_directory=requests,require_stopped=stopped_driver)
                soft,hard = resource.getrlimit(resource.RLIMIT_NOFILE); need(max(soft,scan["required_nofile"]) <= hard,"SCAN_FD_LIMIT")
                resource.setrlimit(resource.RLIMIT_NOFILE,(max(soft,scan["required_nofile"]),hard))
                row = c["auxiliary"]["roles"]["nsr_privacy"]; image = evidence/"privacy-scanner"
                store.materialize(row["sha256"],image,row["bytes"])
                record = commands.run("privacy-scan",[str(image),str(scan["plan_path"])],min(900,remaining()))
                need(record["exit_code"] == 0 and not record["timed_out"]
                    and nsr.read(scan["output_file"])["status"] == "PASS","STOPPED_PRIVACY_SCAN_FAILED")
                c["exporter"].verify_unchanged(run,scan["snapshot"],require_stopped=stopped_driver)
                result["privacy_status"] = "PASS"
            except Exception as error:
                result.update(status="FAIL",privacy_status="FAIL",failure_code=str(error) if isinstance(error,Refused) else type(error).__name__)
        result_path = (evidence/"result.json") if evidence is not None else run_path.parent/(run_path.name+"-result.json")
        try:
            nsr.write(result_path,result); result["result_sha256"] = sha(result_path)
            if economic_capture is not None and all(key in economic_capture for key in ("pre_restart","post_restart")):
                economic_capture.update(schema="cec-retained-stage-commit-economics-input-v1",evidence_root=str(run.path),
                    manifest=evidence_ref(run,run.path/"manifest.json"),result=evidence_ref(run,result_path),
                    metrics=evidence_ref(run,evidence/"metrics.jsonl"),qualified_roles={
                        **{key:c["selected"]["roles"][key]["sha256"] for key in ("generator","node","engine_guard")},
                        "p1_fault_node":c["auxiliary"]["roles"]["p1_fault_node"]["sha256"]})
                nsr.write(evidence/"economic-capture-input.json",economic_capture)
        except Exception:
            result.update(status="FAIL",failure_code="RESULT_PERSISTENCE_FAILED",result_sha256=None)
            try:
                nsr.write(result_path,result,replace=result_path.exists())
                result["result_sha256"] = sha(result_path)
            except Exception:
                pass
        finally:
            if attempt_id is not None:
                ledger.finish(attempt_id,result)
    print(json.dumps({key:result.get(key) for key in ("status","attempt_id","recipe","cleanup","failure_code")}))
    return 0 if result["status"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command",required=True)
    for name in ("preflight","run"):
        value = commands.add_parser(name)
        for flag in ("repository","plan","run-dir","artifact-build","auxiliary-build","component-build","engine-guard-candidate"):
            value.add_argument("--"+flag,required=True)
        value.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    args = parser.parse_args(); os.umask(0o077)
    try:
        context = preflight(args)
        if args.command == "preflight":
            print(json.dumps(dict(status="PASS",initializer_invoked=False,population=POPULATION,
                recipe=context["plan"]["recipe"],corpus_entries=context["plan"]["corpus_entries"])))
            return 0
        if args.worker:
            return worker(args,context)
        command = [sys.executable,"-B",str(context["store"].object(context["components"]["roles"]["nsr_components"]["sha256"])),
            *sys.argv[1:],"--worker"]
        if context["plan"]["recipe"] == "NATIVE_STAGE_COMMIT":
            command = ["unshare","--user","--map-current-user","--keep-caps","--net",*command]
        cleanup = None; exit_code = 1
        try:
            exit_code = context["nsr"].supervise_worker(command,
                {**os.environ,"PYTHONDONTWRITEBYTECODE":"1"},
                context["plan"]["deadline_seconds"]+180)
        except subprocess.TimeoutExpired:
            exit_code = 1
        finally:
            try:
                cleanup = supervisor_cleanup(context)
            finally:
                finish_abandoned(context,args,cleanup)
        if cleanup["status"] == "FAIL":
            print(json.dumps(dict(status="FAIL",failure_code="SUPERVISOR_CLEANUP_FAILED",cleanup=cleanup)))
            return 1
        return exit_code
    except Exception as error:
        print(json.dumps(dict(status="FAIL",failure_code=str(error) if isinstance(error,Refused) else type(error).__name__)))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
