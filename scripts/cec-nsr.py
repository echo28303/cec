#!/usr/bin/env python3
"""Finite NSR plans and native runs through the maintained CEC lab.

Private journals, wallets and process output remain in the canonical checkout's
ignored local tree. Exported observations are rebuilt from explicit scalar
allowlists. This command never retries a fresh initializer or resets a run.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import datetime
import fcntl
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
import socket
import subprocess
import sys
import threading
import time
import tomllib

HEX = re.compile(r"[0-9a-f]{64}")
SECOND = 1_000_000_000
PRESSURE_DECLARATION_SHA256 = "c9f73e359e46dd8651ef2cdd899ce869a819800e7b61443af111f8a97f5cc7e4"
PRESSURE_DECLARATION_RELATIVE = "scripts/cec-nsr-pressure-policy-v4.json"
LIMITS = dict(max_transaction_bytes=10000, max_frame_bytes=65536,
              max_checkpoint_bytes=16777216, max_checkpoint_transactions=1024)
RESOURCES = dict(checkpoint_interval_ms=15000, proof_workers=2, initializer_proof_threads=8,
                 verification_workers=4, node_proof_threads=1, collector_workers=2,
                 max_pending=1024, max_per_peer=32, request_timeout_ms=30000,
                 engine_workers=1, native_block_max_bytes=33554432,
                 aggregate_worker_budget=128)
STAGES = {"pilot", "reliability", "capacity", "discovery", "formal", "repair"}
CELLS = {"F1": ("E2E", 100), "F2": ("PP", 1000),
         "F3": ("E2E", None), "F4": ("PP", None),
         "F5": ("PP", None), "F6": ("CHAIN", 32)}
ALLOCATIONS = dict(baseline_reliability=12, capacity_spendability=8,
                   discovery=8, formal=24, repair=12)
FAULTS = ("N02", "RESTART", "COLLECTOR_LOSS", "CONFLICT", "MISSING_HISTORY")
AUXILIARY_ROLES = {"nsr_harness", "nsr_concurrent", "nsr_sequential", "nsr_privacy",
    "nsr_accounting", "nsr_export", "nsr_reliability", "nsr_faults", "n02_pressure",
    "a4_malformed_proof", "p1_harness", "p1_corpus", "p1_fault_node",
    "nsr_resources", "nsr_reconcile"}
FAULT_SOURCES = {"nsr_reliability": "scripts/cec-nsr-reliability.py", "nsr_faults": "scripts/cec-nsr-faults.py",
    "n02_pressure": "crates/cec-node/examples/n02_malformed_pressure.rs",
    "a4_malformed_proof": "crates/cec-crypto/examples/a4_malformed_proof.rs",
    "nsr_reliability_fixture": "crates/cec-lab/examples/nsr_reliability_fixture.rs",
    "nsr_stopped_history": "tools/engine-guard/nsr_stopped_history_capture_test.go"}


def auxiliary_roles_valid(roles, faults):
    allowed = (AUXILIARY_ROLES, AUXILIARY_ROLES | {"nsr_reliability_fixture"},
               AUXILIARY_ROLES | {"nsr_reliability_fixture", "nsr_stopped_history"})
    return (roles in allowed and (not any(value in faults for value in ("N02", "CONFLICT"))
                                 or roles == allowed[2]))


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("ascii")


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path, maximum=4 * 1024**2):
    path = Path(path)
    need(not path.is_symlink() and path.is_file() and path.stat().st_size <= maximum,
         "INPUT_BOUND_OR_TYPE")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "INPUT_BOUND_OR_TYPE")
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("NONFINITE_JSON")))


def write(path, value, replace=False):
    path = Path(path)
    raw = encoded(value)
    need(len(raw) <= 1024**3, "OUTPUT_BOUND")
    if replace:
        temporary = path.with_name(path.name + f".tmp-{os.getpid()}")
        with temporary.open("xb") as stream:
            os.chmod(temporary, 0o600)
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
    else:
        with path.open("xb") as stream:
            os.chmod(path, 0o600)
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def module(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[name] = loaded
    loader.exec_module(loaded)
    return loaded


def private_directory(path, create=False):
    path = Path(path)
    if create:
        path.mkdir(mode=0o700)
    need(path.is_absolute() and path.resolve(strict=True) == path
         and not path.is_symlink() and path.is_dir()
         and path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0,
         "PRIVATE_CANONICAL_DIRECTORY")
    return path


def within(root, path):
    path = Path(path)
    need(path.is_absolute() and path != root and path.is_relative_to(root)
         and all(part not in (".", "..") for part in path.parts), "PATH_SCOPE")
    parent = path if path.exists() else path.parent
    need(parent.resolve(strict=True) == parent and not parent.is_symlink(), "PATH_SCOPE")
    return path


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def validate_plan(plan):
    required = {"schema", "stage", "logical_id", "mode", "population", "count",
                "arrival_interval_ms", "offered_interval_ms", "drain_seconds",
                "action_deadline_seconds", "preparation_deadline_seconds",
                "initialization_deadline_seconds", "issuer_workers",
                "preparation_workers", "cell", "repetition", "faults"}
    optional = {"replacement_for", "repair_reason", "resource_profile",
                "pressure_discovery", "post_query_deadline_seconds", "batch_observation",
                "methodology_replacement_for", "methodology_repair_evidence"}
    need(type(plan) is dict and required <= set(plan) <= required | optional
         and plan["schema"] == "cec-nsr-run-plan-v1", "RUN_PLAN_SCHEMA")
    need(plan["stage"] in STAGES and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
         plan["logical_id"] or "") and plan["mode"] in ("cec", "bft-control")
         and plan["population"] in ("E2E", "PP", "CHAIN"), "RUN_PLAN_IDENTITY")
    need(integer(plan["count"], 1, 1000)
         and integer(plan["arrival_interval_ms"], 1, 5000)
         and integer(plan["offered_interval_ms"], 1, 600000)
         and plan["offered_interval_ms"] == plan["count"] * plan["arrival_interval_ms"]
         and integer(plan["drain_seconds"], 1, 900)
         and integer(plan["action_deadline_seconds"], 1, 600)
         and integer(plan["preparation_deadline_seconds"], 1, 7200)
         and integer(plan["initialization_deadline_seconds"], 1, 18000)
         and integer(plan["issuer_workers"], 1, 8)
         and integer(plan["preparation_workers"], 1, 8), "RUN_PLAN_BOUNDS")
    faults = plan["faults"]
    need(type(faults) is list and len(faults) <= len(FAULTS)
         and all(type(value) is str and value in FAULTS for value in faults)
         and faults == [value for value in FAULTS if value in faults], "FAULT_PLAN_ORDER_AND_SCOPE")
    need(not faults or plan["stage"] in ("reliability", "repair") and plan["mode"] == "cec",
         "FAULT_STAGE_AND_MODE")
    need("N02" not in faults or plan["population"] == "E2E", "N02_COLD_E2E_REQUIRED")
    need("CONFLICT" not in faults or "RESTART" in faults, "CONFLICT_ORIGINAL_RESTART_REQUIRED")
    profile = plan.get("resource_profile", "production")
    need(profile in ("production", "small-boundary")
         and (profile == "production" or plan["stage"] in ("reliability", "repair")
              and "N02" in faults), "RESOURCE_PROFILE_SCOPE")
    pressure_discovery = plan.get("pressure_discovery", False)
    need(type(pressure_discovery) is bool and (not pressure_discovery
         or plan["stage"] == "discovery" and plan["population"] == "PP"
         and plan["offered_interval_ms"] == 120000 and plan["drain_seconds"] == 240),
         "PRESSURE_DISCOVERY_SCOPE")
    pressure = plan["cell"] == "F5" or pressure_discovery
    batch = plan.get("batch_observation", False)
    need(type(batch) is bool and (not batch or plan["stage"] in ("capacity", "repair")
         and plan["population"] == "PP"), "BATCH_OBSERVATION_SCOPE")
    observe = pressure or batch
    need((observe and plan.get("post_query_deadline_seconds") == 240
          and type(plan.get("post_query_deadline_seconds")) is int)
         or (not observe and "post_query_deadline_seconds" not in plan),
         "POST_CUTOFF_QUERY_DECLARATION")
    need((plan.get("replacement_for") is None and plan.get("repair_reason") is None)
         or (type(plan.get("replacement_for")) is str
             and re.fullmatch(r"NSR-\d{2}", plan["replacement_for"])
             and type(plan.get("repair_reason")) is str
             and re.fullmatch(r"[A-Z][A-Z0-9_]{3,127}", plan["repair_reason"])),
         "PROSPECTIVE_REPLACEMENT_REASON")
    methodology = "methodology_replacement_for" in plan or "methodology_repair_evidence" in plan
    if methodology:
        reference = plan.get("methodology_repair_evidence")
        need(plan.get("methodology_replacement_for") in ("NSR-51", "NSR-52", "NSR-53")
             and type(reference) is dict and set(reference) == {"path", "sha256"}
             and type(reference["path"]) is str and Path(reference["path"]).is_absolute()
             and type(reference["sha256"]) is str and HEX.fullmatch(reference["sha256"])
             and plan["stage"] == "formal" and plan["cell"] == "F5" and plan["population"] == "PP"
             and plan["count"] == 480 and plan["arrival_interval_ms"] == 250
             and plan["offered_interval_ms"] == 120000 and plan["drain_seconds"] == 240
             and plan.get("replacement_for") is None and plan.get("repair_reason") is None
             and not faults and profile == "production" and not pressure_discovery and not batch,
             "FORMAL_METHODOLOGY_PLAN_SCOPE")
    if plan["stage"] == "formal":
        need(plan["cell"] in CELLS and integer(plan["repetition"], 1, 2), "FORMAL_CELL")
        population, count = CELLS[plan["cell"]]
        need(plan["population"] == population and (count is None or plan["count"] == count),
             "FORMAL_POPULATION")
        if plan["cell"] in ("F3", "F4"):
            need(plan["offered_interval_ms"] == 300000, "FORMAL_STEADY_WINDOW")
        if plan["cell"] == "F5":
            need(plan["offered_interval_ms"] == 120000 and plan["drain_seconds"] == 240,
                 "FORMAL_PRESSURE_WINDOW")
    else:
        need(plan["cell"] is None and plan["repetition"] is None, "NONFORMAL_CELL")
    if plan["population"] == "CHAIN":
        need(plan["count"] in (2, 32), "CHAIN_SHAPE")
    return plan


def resources_for(plan):
    """Small receiver bounds are declared experiments; protocol/timers are fixed."""
    resources = dict(RESOURCES)
    if plan.get("resource_profile", "production") == "small-boundary":
        resources.update(verification_workers=2,
                         collector_workers=1, max_pending=16, max_per_peer=2)
    return resources


def resource_opportunities(plan, resources):
    initialization = resources["initializer_proof_threads"]
    need(integer(initialization, 1, 32), "INITIALIZER_PROOF_THREADS_BOUND")
    runtime = 9 * (resources["verification_workers"] + resources["node_proof_threads"]
                   + resources["collector_workers"] + resources["engine_workers"]) \
              + max(2 * plan["issuer_workers"],
                    2 + plan["preparation_workers"] + min(plan["preparation_workers"], plan["count"]))
    peak = max(initialization, runtime)
    need(peak <= resources["aggregate_worker_budget"], "AGGREGATE_CPU_OPPORTUNITY")
    return dict(planned_active_thread_opportunity=peak,
                planned_initialization_thread_opportunity=initialization,
                planned_runtime_thread_opportunity=runtime)


def network_plan(plan):
    validate_plan(plan)
    if plan["population"] == "CHAIN":
        chains, hops = (4, 8) if plan["count"] == 32 else (1, 2)
        wallets = []
        for chain in range(chains):
            for hop in range(hops + 1):
                wallets.append(dict(name=f"c{chain}-w{hop}",
                                    allocations_atomic=["101"] if hop == 0 else []))
    else:
        wallets = [dict(name="warm-s", allocations_atomic=["101"]),
                   dict(name="warm-r", allocations_atomic=[]),
                   dict(name="measured-r", allocations_atomic=[])]
        wallets += [dict(name=f"s{index:04}", allocations_atomic=["101"])
                    for index in range(plan["count"])]
    if "N02" in plan["faults"]:
        wallets += [dict(name="pressure-s", allocations_atomic=["101"]),
                    dict(name="pressure-r", allocations_atomic=[])]
    if "COLLECTOR_LOSS" in plan["faults"]:
        wallets += [dict(name="loss-s", allocations_atomic=["101"]), dict(name="loss-r", allocations_atomic=[])]
    if "CONFLICT" in plan["faults"]:
        wallets += [dict(name="conflict-s", allocations_atomic=["100", "100"]),
                    dict(name="conflict-r1", allocations_atomic=[]), dict(name="conflict-r2", allocations_atomic=[])]
    return dict(schema="cec-lab-plan-v0", mode=plan["mode"], validator_count=9,
                wallets=wallets, fixed_fee_atomic="1", consensus_limits=dict(LIMITS),
                local=resources_for(plan))


def discovery_attempt_lineage(rows):
    """Bounded original discovery starts plus ordered failed replacements."""
    need(type(rows) is list and len(rows) <= 64 and all(type(row) is dict for row in rows),
         "DISCOVERY_LEDGER_ROWS")
    prior, discovery = {}, set()
    for index,row in enumerate(rows,1):
        identity, replacement = row.get("attempt_id"), row.get("replacement_for")
        need(identity == f"NSR-{index:02}" and row.get("stage") in STAGES,
             "DISCOVERY_LEDGER_IDENTITY")
        if replacement is not None:
            # Earlier failed parents forbid missing, self, forward and cyclic
            # references without recursion or new native queries.
            need(type(replacement) is str and replacement in prior
                 and prior[replacement].get("status") == "FAIL", "DISCOVERY_LEDGER_REPLACEMENT_REFERENCE")
        if row["stage"] == "discovery" or replacement in discovery:
            discovery.add(identity)
        prior[identity] = row
    return discovery


def read_formal_acquisition_reference(reference, local, build_manifest=False):
    """One bounded held read of a prospectively pinned private JSON receipt."""
    need(type(reference) is dict and set(reference) == {"path", "sha256"}
         and type(reference["path"]) is str and type(reference["sha256"]) is str
         and HEX.fullmatch(reference["sha256"]), "FORMAL_METHODOLOGY_REFERENCE")
    if build_manifest:
        builds = local.parents[1] / ".local/artifact-store/builds"
        path = Path(reference["path"])
        need(path.parent == builds and re.fullmatch(r"[0-9a-f]{64}\.json", path.name),
             "FORMAL_METHODOLOGY_BUILD_REFERENCE")
    else:
        path = within(local, Path(reference["path"]))
    need(path.resolve(strict=True) == path, "FORMAL_METHODOLOGY_REFERENCE")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and info.st_mode & 0o077 == 0 and info.st_size <= 4*1024**2,
             "FORMAL_METHODOLOGY_REFERENCE")
        raw = stream.read(4*1024**2+1)
    need(len(raw) <= 4*1024**2 and hashlib.sha256(raw).hexdigest() == reference["sha256"],
         "FORMAL_METHODOLOGY_REFERENCE_CHANGED")
    def pairs(items):
        value = {}
        for key, item in items:
            need(key not in value, "DUPLICATE_JSON_KEY")
            value[key] = item
        return value
    value = json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(Refused("NONFINITE_JSON")))
    if build_manifest:
        need(type(value) is dict and value.get("schema") == "cec-artifact-build-v1"
             and hashlib.sha256(encoded(value)).hexdigest() == path.stem,
             "FORMAL_METHODOLOGY_BUILD_REFERENCE")
    return value


def formal_methodology_allocation(plan, identity, run, rows, local, prospective=False):
    """Exact three prospective F5 replacements; legacy FAIL lineage is separate."""
    need(type(prospective) is bool, "FORMAL_METHODOLOGY_PROJECTION_SCOPE")
    reference = plan["methodology_repair_evidence"]
    authority = read_formal_acquisition_reference(reference, local)
    fields = {"schema", "parent_campaign_path", "parent_campaign_sha256", "superseded_results",
              "diagnosis", "qualification", "original_build_manifests", "final_build_manifests",
              "acquisition_policy", "allocation", "fresh_suffix"}
    need(type(authority) is dict and set(authority) == fields
         and authority["schema"] == "cec-nsr-f5-acquisition-repair-evidence-v1",
         "FORMAL_METHODOLOGY_AUTHORITY_SCHEMA")
    expected_allocation = dict(bucket="capacity_spendability", purpose="F5_ACQUISITION_BLOCK_V1",
        maximum_replacements=3, maximum_initializer_attempts=64,
        authorized_attempt_ids=["NSR-54", "NSR-55", "NSR-56"])
    need(authority["allocation"] == expected_allocation
         and authority["acquisition_policy"] == formal_metric_acquisition({"cell":"F5"}),
         "FORMAL_METHODOLOGY_ALLOCATION_SCOPE")
    parent_hash = authority["parent_campaign_sha256"]
    parent = read_formal_acquisition_reference(dict(path=authority["parent_campaign_path"],
        sha256=parent_hash), local)
    need(type(parent) is dict and parent.get("schema") == "cec-nsr-campaign-plan-v1"
         and type(parent.get("runs")) is list and len(parent["runs"]) == 24,
         "FORMAL_METHODOLOGY_PARENT_CAMPAIGN")
    read_formal_acquisition_reference(authority["diagnosis"], local)
    qualification = read_formal_acquisition_reference(authority["qualification"], local)
    need(type(qualification) is dict and set(qualification) == {"schema","status","source_pins","commands"}
         and qualification["schema"] == "cec-nsr-f5-acquisition-source-qualification-v1"
         and qualification["status"] == "PASS" and type(qualification["source_pins"]) is dict
         and set(qualification["source_pins"]) == {"scripts/cec-nsr.py", "scripts/cec-nsr-campaign.py",
             "crates/cec-lab/tests/nsr_harness.py", "crates/cec-lab/tests/nsr_campaign.py"}
         and all(type(pin) is str and HEX.fullmatch(pin) for pin in qualification["source_pins"].values())
         and qualification["source_pins"]["scripts/cec-nsr.py"] == sha(Path(__file__))
         and type(qualification["commands"]) is list and 1 <= len(qualification["commands"]) <= 8,
         "FORMAL_METHODOLOGY_SOURCE_QUALIFICATION")
    repository = local.parents[1]
    for relative, pin in qualification["source_pins"].items():
        source = repository / relative
        need(source.resolve(strict=True) == source and sha(source) == pin,
             "FORMAL_METHODOLOGY_SOURCE_QUALIFICATION")
    observed_modules = set()
    required_modules = {"nsr_harness.py", "nsr_campaign.py"}
    for command_reference in qualification["commands"]:
        command = read_formal_acquisition_reference(command_reference, local)
        required = {"schema","status","exit_code","cancelled","timed_out","argv","cwd",
                    "source_before","source_after","stdout_sha256","stderr_sha256","elapsed_ns","test_summary"}
        need(type(command) is dict and required <= set(command)
             and command["schema"] == "cec-nsr-affected-command-result-v1"
             and command["status"] == "PASS" and type(command["exit_code"]) is int and command["exit_code"] == 0
             and command["cancelled"] is False and command["timed_out"] is False
             and command["cwd"] == str(repository)
             and command["source_before"] == command["source_after"] == qualification["source_pins"]
             and all(type(command[key]) is str and HEX.fullmatch(command[key])
                 for key in ("stdout_sha256","stderr_sha256"))
             and integer(command["elapsed_ns"],1,2**64-1), "FORMAL_METHODOLOGY_COMMAND_QUALIFICATION")
        module_name = next((name for name in (*sorted(required_modules),"nsr_export.py")
            if command["argv"] == ["/usr/bin/python3","-B",str(repository/"crates/cec-lab/tests"/name)]),None)
        summary = command["test_summary"]
        need(module_name is not None and type(summary) is dict
             and set(summary) == {"tests_run","status","failures","errors","skipped"}
             and integer(summary["tests_run"],1,10000) and summary["status"] == "OK"
             and all(type(summary[key]) is int and summary[key] == 0 for key in ("failures","errors","skipped")),
             "FORMAL_METHODOLOGY_COMMAND_QUALIFICATION")
        observed_modules.add(module_name)
    need(required_modules <= observed_modules, "FORMAL_METHODOLOGY_COMMAND_QUALIFICATION")
    for key in ("original_build_manifests", "final_build_manifests"):
        need(type(authority[key]) is dict and set(authority[key]) ==
             {"runtime","auxiliary","audit","component","calibration","recovery"},
             "FORMAL_METHODOLOGY_BUILD_FAMILIES")
        for build in authority[key].values():
            read_formal_acquisition_reference(build, local, build_manifest=True)
    superseded = authority["superseded_results"]
    need(type(superseded) is list and len(superseded) == 3, "FORMAL_METHODOLOGY_PARENTS")
    for position, old in enumerate(superseded, 17):
        parent_id = f"NSR-{position+34:02}"
        need(type(old) is dict and set(old) == {"index","attempt_id","native_result","campaign_result"}
             and type(old["index"]) is int and old["index"] == position
             and old["attempt_id"] == parent_id, "FORMAL_METHODOLOGY_PARENTS")
        native = read_formal_acquisition_reference(old["native_result"], local)
        sidecar = read_formal_acquisition_reference(old["campaign_result"], local)
        prior = [row for row in rows if row.get("attempt_id") == parent_id]
        declared = parent["runs"][position-1]
        need(type(declared) is dict and declared.get("cell") == "F5"
             and type(declared.get("run_dir")) is str and Path(declared["run_dir"]).is_absolute()
             and type(declared.get("plan_sha256")) is str and HEX.fullmatch(declared["plan_sha256"]),
             "FORMAL_METHODOLOGY_PARENT_CAMPAIGN")
        mode, repetition = (("cec",1),("bft-control",1),("bft-control",2))[position-17]
        need(len(prior) == 1 and prior[0].get("status") == "PASS"
             and prior[0].get("stage") == "formal" and prior[0].get("cell") == "F5"
             and prior[0].get("mode") == mode and prior[0].get("repetition") == repetition
             and prior[0].get("campaign_plan_sha256") == parent_hash
             and prior[0].get("run_directory") == declared.get("run_dir")
             and prior[0].get("plan_sha256") == declared.get("plan_sha256")
             and prior[0].get("result_sha256") == old["native_result"]["sha256"]
             and type(prior[0].get("finished_ns")) is int, "FORMAL_METHODOLOGY_NATIVE_PARENT")
        need(type(native) is dict and native.get("schema") == "cec-nsr-native-result-v1"
             and native.get("status") == "PASS" and native.get("attempt_id") == parent_id
             and native.get("stage") == "formal" and native.get("formal_cell") == "F5"
             and native.get("mode") == mode and native.get("population") == "PP"
             and native.get("planned") == 480 and native.get("campaign_plan_sha256") == parent_hash
             and native.get("plan_sha256") == declared.get("plan_sha256")
             and native.get("cleanup") == "STOPPED" and type(native.get("owned_survivors")) is int
             and native["owned_survivors"] == 0, "FORMAL_METHODOLOGY_NATIVE_PARENT")
        need(type(sidecar) is dict and sidecar.get("schema") == "cec-nsr-campaign-result-v1"
             and type(sidecar.get("index")) is int and sidecar["index"] == position
             and sidecar.get("campaign_plan_sha256") == parent_hash
             and sidecar.get("native_result_sha256") == old["native_result"]["sha256"]
             and sidecar.get("status") == ("FAIL" if position == 19 else "PASS")
             and (position != 19 or sidecar.get("failure_code") == "CAMPAIGN_PRESSURE_ARM_NOT_EVALUABLE")
             and type(sidecar.get("finished_ns")) is int, "FORMAL_METHODOLOGY_CAMPAIGN_OUTCOME")
    suffix = authority["fresh_suffix"]
    need(type(suffix) is list and len(suffix) == 8
         and all(type(row) is dict and set(row) == {"index","run_directory","plan"}
             and type(row["index"]) is int and row["index"] == index
             and type(row["run_directory"]) is str and Path(row["run_directory"]).is_absolute()
             and type(row["plan"]) is dict for index,row in enumerate(suffix,17)),
         "FORMAL_METHODOLOGY_FRESH_SUFFIX")
    need(len({row["run_directory"] for row in suffix}) == 8
         and not any(row["run_directory"] == old.get("run_dir") for row in suffix for old in parent["runs"]),
         "FORMAL_METHODOLOGY_FRESH_SUFFIX")
    f5_order = (("cec",1),("bft-control",1),("bft-control",2),("cec",2))
    f6_order = (("bft-control",1),("cec",1),("cec",2),("bft-control",2))
    for index, row in enumerate(suffix):
        declared_plan = row["plan"]
        need(declared_plan.get("cell") == ("F5" if index < 4 else "F6")
             and (declared_plan.get("mode"),declared_plan.get("repetition")) ==
                 (f5_order[index] if index < 4 else f6_order[index-4])
             and "methodology_repair_evidence" not in declared_plan
             and (declared_plan.get("methodology_replacement_for") == f"NSR-{51+index:02}"
                  if index < 3 else "methodology_replacement_for" not in declared_plan),
             "FORMAL_METHODOLOGY_FRESH_SUFFIX")
        validate_plan({**declared_plan, "methodology_repair_evidence":reference} if index < 3 else declared_plan)
        within(local, Path(row["run_directory"]))
    parent_id = plan["methodology_replacement_for"]
    position = ("NSR-51","NSR-52","NSR-53").index(parent_id)
    expected_id = expected_allocation["authorized_attempt_ids"][position]
    declared = suffix[position]
    # Only the sealed campaign's read-only all-pending preflight may project
    # a future fixed slot. Worker/CLI preflight and locked append stay strict.
    next_id = len(rows)+1
    authorized_number = int(expected_id[4:])
    need((54 <= next_id <= authorized_number if prospective else next_id == authorized_number)
         and not any(row.get("methodology_replacement_for") == parent_id for row in rows)
         and sum(row.get("allocation_purpose") == "F5_ACQUISITION_BLOCK_V1" for row in rows) < 3
         and str(run) == declared["run_directory"]
         and {key:item for key,item in plan.items() if key != "methodology_repair_evidence"} == declared["plan"]
         and type(identity.get("plan_sha256")) is str and HEX.fullmatch(identity["plan_sha256"])
         and type(identity.get("campaign_plan_sha256")) is str
         and HEX.fullmatch(identity["campaign_plan_sha256"]), "FORMAL_METHODOLOGY_FRESH_REPLACEMENT")
    need(not any(row.get("run_directory") == str(run) for row in rows), "FRESH_ATTEMPT_PATH")
    return dict(allocation_bucket="capacity_spendability", allocation_purpose="F5_ACQUISITION_BLOCK_V1",
                methodology_replacement_for=parent_id, methodology_repair_evidence=dict(reference))


class Ledger:
    """One durable ledger. A failed initializer consumes exactly one new ID."""
    def __init__(self, path):
        self.path = Path(path)
        self.lock = self.path.with_suffix(".lock")

    @contextlib.contextmanager
    def locked(self):
        with self.lock.open("a+b") as stream:
            os.chmod(self.lock, 0o600)
            fcntl.flock(stream, fcntl.LOCK_EX)
            value = read(self.path)
            need(value["schema"] == "cec-nsr-attempt-ledger-v1"
                 and value["maximum_initializer_attempts"] == 64
                 and value["historical_ledgers_reset"] is False, "ATTEMPT_LEDGER")
            yield value
            write(self.path, value, replace=True)

    def start(self, plan, identity, run):
        with self.locked() as value:
            rows = value["attempts"]
            need(len(rows) < 64, "NSR_INITIALIZER_BUDGET_EXHAUSTED")
            need(not any(row["run_directory"] == str(run) for row in rows), "FRESH_ATTEMPT_PATH")
            bucket = {"pilot": "baseline_reliability", "reliability": "baseline_reliability",
                      "capacity": "capacity_spendability", "discovery": "discovery",
                      "formal": "formal", "repair": "repair"}[plan["stage"]]
            replacement = plan.get("replacement_for")
            if replacement is not None:
                prior = [row for row in rows if row["attempt_id"] == replacement]
                need(len(prior) == 1 and prior[0]["status"] == "FAIL", "FAILED_REPLACEMENT_TARGET")
                bucket = "repair"
            methodology = None
            if "methodology_replacement_for" in plan:
                methodology = formal_methodology_allocation(plan, identity, run, rows, self.path.parent)
                bucket = methodology["allocation_bucket"]
            discovery = discovery_attempt_lineage(rows)
            need(len(discovery) + int(plan["stage"] == "discovery" or replacement in discovery) <= 8,
                 "DISCOVERY_ACTUAL_INITIALIZER_CEILING")
            need(sum(row.get("allocation_bucket") == bucket for row in rows)
                 < value["allocation"][bucket], "ALLOCATION_REQUIRES_PROSPECTIVE_REVISION")
            seam_rows = [row for row in rows if row.get("stage") == plan["stage"]
                         and row.get("cell") == plan["cell"]]
            if len(seam_rows) >= 2 and all(row["status"] == "FAIL" for row in seam_rows[-2:]) \
                    and seam_rows[-1].get("failure_code") == seam_rows[-2].get("failure_code"):
                need(replacement is not None, "REPEATED_SEAM_REQUIRES_DIAGNOSIS")
            # Reserve no signing network in a read-only preflight. The caller
            # appends immediately before its one maintained initializer call.
            number = len(rows) + 1
            rows.append(dict(attempt_id=f"NSR-{number:02}", logical_id=plan["logical_id"],
                             stage=plan["stage"], cell=plan["cell"],
                             repetition=plan["repetition"], mode=plan["mode"],
                             allocation_bucket=bucket, replacement_for=replacement,
                             repair_reason=plan.get("repair_reason"),
                             run_directory=str(run), started_ns=time.monotonic_ns(),
                             boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                             status="INITIALIZER_INVOKED", **identity))
            if methodology is not None:
                rows[-1].update(methodology)
            return f"NSR-{number:02}"

    def finish(self, attempt_id, result):
        with self.locked() as value:
            rows = [row for row in value["attempts"] if row["attempt_id"] == attempt_id]
            need(len(rows) == 1 and "finished_ns" not in rows[0], "ATTEMPT_TERMINAL_ONCE")
            rows[0].update(finished_ns=time.monotonic_ns(), status=result["status"],
                           failure_code=result.get("failure_code"), cleanup=result.get("cleanup"),
                           completed_unique=result.get("completed_unique"),
                           result_sha256=result.get("result_sha256"))


def host():
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemAvailable", "MemTotal", "SwapTotal", "SwapFree"):
            memory[key] = int(value.split()[0]) * 1024
    return dict(cpu_affinity_count=len(os.sched_getaffinity(0)), memory_bytes=memory)


def require_formal_quiet(store, builds):
    # Linux comm retains only15 bytes. Frozen run-local role names can also
    # differ from Cargo basenames, so compare actual executable inodes too.
    names = {name[:15] for name in {"cargo", "rustc", "cec-node", "cometbft",
        "cec-engine-guard", "cec-wallet", "p1_native", "concurrent_load", "end_to_end",
        "nsr_concurrent", "nsr_sequential", "nsr_privacy", "p1_corpus", "p1_fault_node",
        "engine_guard", "nsr_reliability_fixture"}}
    images = set()
    for build in builds:
        for row in build["roles"].values():
            image = store.object(row["sha256"]).stat()
            images.add((image.st_dev, image.st_ino))
    rows = subprocess.check_output(["ps", "-eo", "pid=,comm="], text=True).splitlines()
    need(len(rows) <= 65536, "FORMAL_PROCESS_CENSUS_BOUND")
    invisible_owned = 0
    invisible_other_owner = 0
    for row in rows:
        fields = row.strip().split(maxsplit=1)
        need(len(fields) == 2 and fields[0].isdigit() and int(fields[0]) > 0,
             "FORMAL_PROCESS_CENSUS_ENCODING")
        pid, name = int(fields[0]), fields[1]
        need(name not in names, "FORMAL_COMPETING_HEAVY_WORK")
        try:
            image = Path(f"/proc/{pid}/exe").stat()
        except FileNotFoundError:
            continue  # Exited processes and kernel threads have no executable.
        except PermissionError:
            try:
                owner = Path(f"/proc/{pid}").stat().st_uid
            except FileNotFoundError:
                continue
            if owner == os.getuid():
                invisible_owned += 1
            else:
                invisible_other_owner += 1
            continue
        need((image.st_dev, image.st_ino) not in images, "FORMAL_COMPETING_HEAVY_WORK")
    return dict(process_census_rows=len(rows), known_frozen_image_inodes=len(images),
                owned_executables_not_visible=invisible_owned,
                other_owner_executables_not_visible=invisible_other_owner,
                scope="host comm names plus exact selected inode checks for visible executables; protected executable identities unknown for either owner")


def pressure_policy_binding(repository, auxiliary):
    """Prospective exact declaration and helper source bytes; no rate inference.

    Root adoption and affected qualification are separate prerequisites. This
    read-only binding precedes the attempt ledger/initializer and never modifies
    old runs. A pinned declaration cannot authorize another native start.
    """
    path = repository / PRESSURE_DECLARATION_RELATIVE
    need(path.resolve(strict=True) == path and path.is_file() and not path.is_symlink()
        and path.stat().st_uid == os.getuid()
        and sha(path) == PRESSURE_DECLARATION_SHA256, "PRESSURE_DECLARATION_SOURCE_PIN")
    declaration = read(path, 1024**2)
    need(declaration.get("schema") == "cec-nsr-pressure-selection-policy-v4"
        and declaration.get("prospective_selection", {}).get("final_common_safe_arrival_interval_ms") is None
        and declaration.get("prospective_selection", {}).get("final_common_pressure_arrival_interval_ms") is None,
        "PRESSURE_DECLARATION_SCHEMA")
    sources = {}
    for role, relative in (("nsr_harness", "scripts/cec-nsr.py"),
            ("nsr_accounting", "scripts/cec-nsr-accounting.py"), ("nsr_export", "scripts/cec-nsr-export.py")):
        source = repository / relative
        need(source.resolve(strict=True) == source and source.is_file()
            and auxiliary["roles"][role]["sha256"] == sha(source), "PRESSURE_HELPER_SOURCE_PIN")
        sources[role] = auxiliary["roles"][role]["sha256"]
    return dict(schema="cec-nsr-prospective-pressure-policy-binding-v4",
        declaration=dict(path=str(path), sha256=PRESSURE_DECLARATION_SHA256), helpers=sources)


def preflight(args):
    repository = Path(args.repository)
    need(repository.is_absolute() and repository.resolve(strict=True) == repository,
         "CANONICAL_REPOSITORY")
    local = private_directory(repository / ".local/nsr-v1")
    run = within(local, Path(args.run_dir))
    need(not run.exists(), "FRESH_RUN_REQUIRED")
    plan = validate_plan(read(args.plan))
    resources = resources_for(plan)
    # The concurrent E2E/PP driver requires wallet proof_threads == 2 before
    # opening its Writer; reject incompatible profiles before initialization.
    if plan["population"] in ("E2E", "PP"):
        need(integer(resources["proof_workers"], 2, 2),
             "CONCURRENT_WALLET_PROOF_THREADS_REQUIRED")
    campaign = getattr(args, "campaign_plan_sha256", None)
    need((plan["stage"] == "formal" and type(campaign) is str and HEX.fullmatch(campaign))
         or (plan["stage"] != "formal" and campaign is None), "FORMAL_CAMPAIGN_BINDING")
    artifacts = module(repository / "scripts/cec_artifacts.py", "nsr_artifacts")
    store = artifacts.Store(repository / ".local/artifact-store")
    need(HEX.fullmatch(args.artifact_build) and HEX.fullmatch(args.auxiliary_build),
         "EXACT_ARTIFACT_BUILDS")
    _, selected = store.select(args.artifact_build)
    _, auxiliary = store.select(args.auxiliary_build)
    need(set(selected["roles"]) == {"engine", "helper", "engine_guard", "generator", "node",
         "wallet", "driver", "scenario", "artifact_helper"}, "NATIVE_ROLE_SET")
    need(auxiliary_roles_valid(set(auxiliary["roles"]), plan["faults"]), "AUXILIARY_ROLE_SET")
    need(auxiliary["roles"]["nsr_harness"]["sha256"] == sha(Path(__file__)), "NSR_HARNESS_PIN")
    for role, path in (("driver", repository / "scripts/cec-lab"),
                       ("artifact_helper", repository / "scripts/cec_artifacts.py")):
        need(selected["roles"][role]["sha256"] == sha(path), "MAINTAINED_SOURCE_PIN")
    lab = module(repository / "scripts/cec-lab", "nsr_lab")
    generator = store.object(selected["roles"]["generator"]["sha256"])
    lab.reference_profile_identity(generator, selected["roles"]["generator"]["sha256"])
    lab.reference_guard_candidate(Path(args.engine_guard_candidate))
    observed = host(); observed["disk_free_bytes"] = shutil.disk_usage(repository).free
    need(observed["memory_bytes"]["MemAvailable"] >= 24 * 1024**3
         and observed["disk_free_bytes"] >= 16 * 1024**3, "HOST_HEADROOM")
    observed.update(resource_opportunities(plan, resources),
                    resource_scope="finite non-overlapping phase pools; counters and measured peaks establish actual use")
    if plan["stage"] == "formal":
        observed["formal_process_check"] = require_formal_quiet(store, (selected, auxiliary))
    source_manifest = selected["provenance"].get("source_manifest")
    need(type(source_manifest) is dict and source_manifest, "CURRENT_SOURCE_MANIFEST")
    for relative, expected in source_manifest.items():
        path = repository / relative
        need(path.is_relative_to(repository) and path.resolve(strict=True) == path
             and HEX.fullmatch(expected) and sha(path) == expected, "QUALIFIED_SOURCE_CHANGED")
    if plan["cell"] == "F5" or plan.get("pressure_discovery", False):
        observed["pressure_policy"] = pressure_policy_binding(repository, auxiliary)
    if plan["cell"] == "F5":
        observed["formal_metric_acquisition"] = formal_metric_acquisition(plan)
    if "methodology_replacement_for" in plan:
        ledger = read(local / "attempts.json")
        observed["formal_methodology"] = formal_methodology_allocation(plan,
            dict(plan_sha256=sha(Path(args.plan)), campaign_plan_sha256=campaign),
            run, ledger["attempts"], local,
            prospective=getattr(args, "methodology_future_only", False))
    # Every funded allocation and wallet is checked by the maintained capacity
    # contract without generating secrets or invoking the initializer.
    funded = network_plan(plan)
    deadline = lab.generation_deadline_seconds(funded)
    need(plan["initialization_deadline_seconds"] >= deadline, "INITIALIZATION_DEADLINE_INVENTORY")
    observed.update(wallet_count=len(funded["wallets"]),
                    funded_allocation_count=sum(len(row["allocations_atomic"]) for row in funded["wallets"]),
                    generation_deadline_seconds=deadline)
    # Artifact selection and plan parsing create no chain, keys or state.
    return repository, store, selected, auxiliary, lab, plan, run, observed


def check_timers(run, expected_resources=None):
    need(len(run.manifest["validators"]) == 9, "N9_ROSTER")
    need(run.manifest["resources"] == (RESOURCES if expected_resources is None else expected_resources),
         "FINAL_RESOURCE_READBACK")
    rows = []
    genesis = read(run.path / "engine-genesis.json", 64 * 1024**2)
    for validator in run.manifest["validators"]:
        config = tomllib.loads((run.path / validator["engine_home"] / "config/config.toml").read_text())
        need(config["consensus"]["timeout_commit"] == "15000ms"
             and config["consensus"]["create_empty_blocks_interval"] == "15000ms"
             and config["mempool"]["recheck"] is True, "FIXED_NATIVE_TIMERS_MEMPOOL")
        need(config["p2p"]["pex"] is False and config["p2p"]["seeds"] == "", "ISOLATED_NATIVE")
        need(int(genesis["consensus_params"]["block"]["max_bytes"]) == 33554432,
             "NATIVE_BLOCK_READBACK")
        rows.append(dict(timeout_commit=config["consensus"]["timeout_commit"],
                         empty_interval=config["consensus"]["create_empty_blocks_interval"],
                         mempool_recheck=True, native_block_bytes=33554432))
    return rows


def workload_plan(run, plan, directory, commands):
    """Only aliases/requests in this private directory connect wallet parties."""
    actions = []
    addresses = {}
    requests = directory / "requests"; private_directory(requests, create=True)
    def action(sender, recipient, amount, index, sample="measured", depends_on=None):
        if recipient not in addresses:
            response = commands.run(f"address-{recipient}",
                                    [str(run.binary("wallet")), "address", "--config",
                                     str(run.path / f"wallet-configs/{recipient}.json")], 120)
            need(response["exit_code"] == 0 and isinstance(response["value"], dict),
                 "WALLET_ADDRESS_FAILED")
            addresses[recipient] = response["value"].get("address")
        address = addresses[recipient]
        need(type(address) is str, "GENERATED_RECEIVER_REQUIRED")
        request = requests / f"{index:04}.json"; write(request, dict(address=address, amount=amount))
        return dict(sample=sample, sender_config=str(run.path / f"wallet-configs/{sender}.json"),
                    recipient_config=str(run.path / f"wallet-configs/{recipient}.json"),
                    request_file=str(request), deadline_seconds=plan["action_deadline_seconds"],
                    depends_on=depends_on)
    if plan["population"] == "CHAIN":
        chains, hops = (4, 8) if plan["count"] == 32 else (1, 2)
        for chain in range(chains):
            for hop in range(hops):
                index = len(actions)
                actions.append(action(f"c{chain}-w{hop}", f"c{chain}-w{hop + 1}",
                                      100 - hop, index,
                                      depends_on=index - 1 if hop else None))
    else:
        actions.append(action("warm-s", "warm-r", 100, 0, "warmup"))
        actions += [action(f"s{index:04}", "measured-r", 100, index + 1)
                    for index in range(plan["count"])]
    reference = dict(schema="cec-wallet-end-to-end-plan-v4", run_directory=str(run.path),
                     run_id=run.manifest["run_id"], run_manifest_sha256=run.manifest_hash,
                     output_directory=str(directory / "trace"), poll_interval_ms=1000,
                     max_polls_per_action=plan["action_deadline_seconds"], artifact_timeout_ms=2000,
                     max_exact_retries=2, drain_seconds=plan["drain_seconds"], actions=actions)
    if plan["population"] == "CHAIN":
        reference["serial_completion_seconds"] = plan["count"] * plan["action_deadline_seconds"]
    reference_path = directory / "reference-plan.json"; write(reference_path, reference)
    if plan["population"] == "CHAIN":
        return "nsr_sequential", reference_path
    schedule = {key: plan[key] for key in ("count", "arrival_interval_ms", "offered_interval_ms",
                "drain_seconds", "action_deadline_seconds", "preparation_deadline_seconds",
                "preparation_workers", "issuer_workers")}
    schedule["measured_actions"] = schedule.pop("count")
    schedule.update(schema="cec-concurrent-load-plan-v5", reference_plan_file=str(reference_path),
                    kind="consensus_only" if plan["population"] == "PP" else "real_wallet",
                    artifact_poll_interval_ms=1000, history_poll_interval_ms=1000,
                    observer_roles=2, retry_rounds=2)
    path = directory / "concurrent-plan.json"; write(path, schedule)
    return "nsr_concurrent", path


def replay_stat(pid):
    try:
        base = Path("/proc")/str(pid)
        need(base.stat().st_uid == os.getuid(), "REPLAY_PROCESS_OWNER")
        fields = (base/"stat").read_text().rsplit(")", 1)[1].split()
        return dict(pid=pid, state=fields[0], parent=int(fields[1]), group=int(fields[2]),
                    session=int(fields[3]), start_ticks=int(fields[19]))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, IndexError):
        raise Refused("REPLAY_PROCESS_CENSUS_UNKNOWN") from None


def replay_group_members(group):
    """Bounded optional /proc evidence; never settlement authority."""
    rows = []
    with os.scandir("/proc") as entries:
        for count, entry in enumerate(entries, 1):
            need(count <= 65536, "REPLAY_PROCESS_CENSUS_BOUND")
            if not entry.name.isdecimal():
                continue
            try:
                if entry.stat().st_uid != os.getuid():
                    continue
            except FileNotFoundError:
                continue
            except OSError:
                raise Refused("REPLAY_PROCESS_CENSUS_UNKNOWN") from None
            row = replay_stat(int(entry.name))
            if row is not None and (row["group"] == group or row["session"] == group):
                need(row["group"] == row["session"] == group, "REPLAY_DESCENDANT_ESCAPED_GROUP")
                rows.append(row)
                need(len(rows) <= 32, "REPLAY_OWNED_MEMBER_BOUND")
    return rows


def replay_kernel_anchor(process, record):
    """Authenticate the unreaped Popen child/session without /proc sampling.

    Popen returned only after successful start_new_session/exec. WNOWAIT proves
    the PID remains our child; its unreaped PID cannot have been reused. Kernel
    SID/PGID readbacks must match before each numeric group signal. Sampling
    errors still forbid replay authentication, while this authority settles it.
    """
    need(record.get("trusted_popen_session") is True and process.pid == record.get("pid")
         and process.returncode is None, "REPLAY_POPEN_SESSION_AUTHORITY_LOST")
    try:
        os.waitid(os.P_PID, process.pid, os.WEXITED|os.WNOHANG|os.WNOWAIT)
        need(os.getsid(process.pid) == os.getpgid(process.pid) == process.pid,
             "REPLAY_KERNEL_SESSION_MISMATCH")
    except (ChildProcessError, OSError):
        raise Refused("REPLAY_KERNEL_SESSION_AUTHORITY_UNKNOWN") from None


def replay_subreaper(value=None):
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    result = ctypes.c_int()
    if value is not None:
        # Explicit restoration must perform SET even if readback is unavailable.
        # Caller obtains prior value before mutation and guards this SET in finally.
        need(value in (0, 1) and libc.prctl(36, value, 0, 0, 0) == 0,
             "REPLAY_SUBREAPER_SET_FAILED")
    need(libc.prctl(37, ctypes.byref(result), 0, 0, 0) == 0,
         "REPLAY_SUBREAPER_READBACK_FAILED")
    if value is not None:
        need(result.value == value, "REPLAY_SUBREAPER_READBACK_FAILED")
    return result.value


class Commands:
    def __init__(self, directory, repository):
        self.directory, self.repository = directory, repository
        private_directory(directory, create=True)
        self.records = []
        self.active = []

    def replay_source_sha256(self):
        return sha(Path(__file__))

    def finish_replay(self, handle, timed_out=False, failure_code=None):
        process, directory, output, error, record = handle
        if record.get("cleanup") == "REAPED_COMPLETE_OWNED_SESSION":
            return record
        record.update(timed_out=timed_out, cleanup="OWNERSHIP_UNRESOLVED",
                      failure_code=record.get("failure_code") or failure_code, value=None)
        observed, images, waited_rows = {}, set(), []
        try:
            def signal_owned(number):
                replay_kernel_anchor(process, record)
                os.killpg(process.pid, number)
            def sample():
                try:
                    rows = replay_group_members(process.pid)
                    for row in rows:
                        key = (row["pid"], row["start_ticks"])
                        observed[key] = row
                        need(len(observed) <= 32, "REPLAY_OWNED_GENERATION_BOUND")
                        if row["state"] != "Z":
                            image = os.stat(Path("/proc")/str(row["pid"])/"exe")
                            roles = [role for role, inode in record["image_inodes"].items()
                                     if (image.st_dev, image.st_ino) == tuple(inode)]
                            need(len(roles) == 1, "REPLAY_UNEXPECTED_PROCESS_IMAGE")
                            images.add((row["pid"], row["start_ticks"], roles[0]))
                            need(len(images) <= 32, "REPLAY_IMAGE_OBSERVATION_BOUND")
                    return rows
                except (Refused, OSError):
                    record["failure_code"] = record["failure_code"] or "REPLAY_PROCESS_VISIBILITY_UNKNOWN"
                    return None  # unknown never becomes an empty census or authentication success
            sample()
            signal_owned(signal.SIGTERM)
            grace = time.monotonic()+2
            while time.monotonic() < grace:
                rows = sample()
                if rows is not None and len(rows) == 1 and rows[0]["pid"] == process.pid and rows[0]["state"] == "Z":
                    break
                time.sleep(0.02)
            # Final group signal while the direct child is still unreaped.
            # There are no numeric group signals after entering group-specific
            # wait4, including after it reaps the original session leader.
            signal_owned(signal.SIGKILL)
            record["group_signals_closed"] = True
            reap_deadline = time.monotonic()+5
            while time.monotonic() < reap_deadline:
                try:
                    pid, status, usage = os.wait4(-process.pid, os.WNOHANG)
                except ChildProcessError:
                    need(process.returncode is not None, "REPLAY_GENERATOR_REAPING_UNKNOWN")
                    record["cleanup"] = "REAPED_COMPLETE_OWNED_SESSION"
                    break
                if not pid:
                    time.sleep(0.02); continue
                candidates = [row for (old_pid, _ticks), row in observed.items() if old_pid == pid]
                waited_rows.append(dict(pid=pid, start_ticks=candidates[0]["start_ticks"] if len(candidates)==1 else None,
                                        exit_code=os.waitstatus_to_exitcode(status), reaped=True))
                need(len(waited_rows) <= 32, "REPLAY_REAPED_MEMBER_BOUND")
                if pid == process.pid:
                    process.returncode = os.waitstatus_to_exitcode(status)
                    record.update(inclusive_user_cpu_ns=round(usage.ru_utime*SECOND),
                                  inclusive_system_cpu_ns=round(usage.ru_stime*SECOND))
            need(record["cleanup"] == "REAPED_COMPLETE_OWNED_SESSION",
                 "REPLAY_OWNED_CLEANUP_NOT_ESTABLISHED")
        except BaseException:
            record["failure_code"] = record["failure_code"] or "REPLAY_OWNED_SETTLEMENT_INCOMPLETE"
            # If kernel group authority itself is unavailable, never signal an
            # unknown numeric PGID. Settle only the still-unreaped direct child
            # via its positive Popen/waitid authority, and retain unresolved
            # descendant ownership as FAIL; no empty-group inference follows.
            if process.returncode is None:
                try:
                    os.waitid(os.P_PID, process.pid, os.WEXITED|os.WNOHANG|os.WNOWAIT)
                    os.kill(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
                except (ChildProcessError, OSError, subprocess.TimeoutExpired):
                    pass
            raise
        finally:
            original_error = sys.exc_info()[0] is not None
            for stream in (output, error):
                try:
                    stream.close()
                except OSError:
                    record["failure_code"] = record["failure_code"] or "REPLAY_LOG_CLOSE_FAILED"
            record.update(finished_ns=time.monotonic_ns(), exit_code=process.returncode,
                descendants_reaped=sum(row["pid"] != process.pid for row in waited_rows),
                waited_processes=waited_rows,
                image_observations=[dict(pid=pid,start_ticks=ticks,role=role) for pid,ticks,role in sorted(images)])
            try:
                for name in ("stdout", "stderr"):
                    size=(directory/name).stat().st_size;record[name+"_bytes"]=size
                    if size <= 64*1024**2:
                        record[name+"_sha256"]=sha(directory/name)
                    else:
                        record[name+"_hash_status"]="NOT_HASHED_BOUND_EXCEEDED"
                        record["failure_code"]=record["failure_code"] or "REPLAY_OUTPUT_BOUND"
                try:
                    record["value"]=read(directory/"stdout",1024**2)
                except (Refused,ValueError,OSError):
                    record["failure_code"]=record["failure_code"] or "REPLAY_OUTPUT_NOT_VALID_SUMMARY"
                if record["cleanup"] == "REAPED_COMPLETE_OWNED_SESSION":
                    self.active[:] = [item for item in self.active if item is not handle]
                if not any(item is record for item in self.records):
                    self.records.append(record)
                write(directory/"command.json",record,replace=(directory/"command.json").exists())
            except BaseException:
                record["failure_code"]=record["failure_code"] or "REPLAY_FAILURE_RECORD_INCOMPLETE"
                if not original_error:
                    raise Refused("REPLAY_FAILURE_RECORD_INCOMPLETE") from None
        return record

    def run_replay(self, label, argv, timeout, image_roles):
        """Replay-specific Commands group ownership, adoption, and fixed deadlines."""
        need(type(timeout) is int and 1 <= timeout <= 300 and len(argv)==5
             and argv[1]=="__replay" and set(image_roles)=={"generator","helper"}, "REPLAY_COMMAND_BOUND")
        image_inodes={}
        for role,binding in image_roles.items():
            path=Path(binding["path"])
            need(path.is_absolute() and not path.is_symlink() and path.is_file()
                 and path.stat().st_mode&0o222==0 and HEX.fullmatch(binding["sha256"])
                 and sha(path)==binding["sha256"],"REPLAY_IMMUTABLE_IMAGE_PIN")
            image_inodes[role]=[path.stat().st_dev,path.stat().st_ino]
        need(str(argv[0])==image_roles["generator"]["path"],"REPLAY_GENERATOR_ROLE")
        previous=replay_subreaper()  # query only: failure here has mutated nothing
        handle=process=output=error=directory=record=None
        try:
            directory=private_directory(self.directory/label,create=True)
            output=(directory/"stdout").open("xb");error=(directory/"stderr").open("xb")
            record=dict(label=label,started_ns=time.monotonic_ns(),argv=argv,
                boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),start_ticks=None,
                replay_group=True,image_roles=image_roles,image_inodes=image_inodes,
                owner_source_sha256=self.replay_source_sha256(),failure_code=None)
            replay_subreaper(1)  # guarded SET/readback; even failure reaches restore
            env={**os.environ,"CEC_LAB_REPOSITORY":str(self.repository),"RAYON_NUM_THREADS":"2",
                 "GOMAXPROCS":"1","PYTHONDONTWRITEBYTECODE":"1"}
            process=subprocess.Popen(argv,cwd=self.repository,stdin=subprocess.DEVNULL,
                stdout=output,stderr=error,env=env,start_new_session=True)
            record.update(pid=process.pid,trusted_popen_session=True)
            handle=process,directory,output,error,record;self.active.append(handle)
            replay_kernel_anchor(process,record)
            state=replay_stat(process.pid)
            need(state is not None,"REPLAY_BIRTH_GENERATION_UNKNOWN")
            record["start_ticks"]=state["start_ticks"]
            need(state["group"]==state["session"]==process.pid,"REPLAY_BIRTH_SESSION_MISMATCH")
            write(directory/"active.json",record)
            deadline=time.monotonic()+timeout
            while True:
                need(os.fstat(output.fileno()).st_size<=1024**2 and os.fstat(error.fileno()).st_size<=1024**2,
                     "REPLAY_OUTPUT_BOUND")
                done=os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                if done is not None or time.monotonic()>=deadline:
                    break
                time.sleep(0.02)
            result=self.finish_replay(handle,timed_out=done is None,
                failure_code="REPLAY_DEADLINE" if done is None else None)
            for binding in image_roles.values():
                need(sha(Path(binding["path"]))==binding["sha256"],"REPLAY_IMMUTABLE_IMAGE_CHANGED")
            return result
        except BaseException:
            # Popen may have returned immediately before an interrupt/sample
            # failure. Its live handle is retained even before disk metadata.
            if process is not None:
                if handle is None:
                    record.update(pid=process.pid,trusted_popen_session=True)
                    handle=process,directory,output,error,record;self.active.append(handle)
                try:
                    self.finish_replay(handle,failure_code="REPLAY_CANCEL_OR_LAUNCH_INCOMPLETE")
                except BaseException:
                    pass  # finish retains fixed failure and unsettled ownership
            else:
                for stream in (output,error):
                    if stream is not None:stream.close()
                if record is not None:
                    record.update(failure_code="REPLAY_ENABLE_OR_PRESPAWN_FAILED",cleanup="NO_CHILD_SPAWNED")
                    self.records.append(record)
                    with contextlib.suppress(OSError,Refused):write(directory/"command.json",record)
            raise
        finally:
            original_error=sys.exc_info()[0] is not None
            try:
                replay_subreaper(previous)
                if record is not None:record["subreaper_restoration"]="RESTORED_PRIOR"
            except BaseException:
                if record is not None:record["subreaper_restoration"]="FAIL_RETAINED"
                if directory is not None:
                    with contextlib.suppress(OSError,Refused):
                        write(directory/"subreaper-restoration-failure.json",
                              dict(status="FAIL_RETAINED",failure_code="REPLAY_SUBREAPER_RESTORATION_NOT_VERIFIED"))
                if not original_error:raise Refused("REPLAY_SUBREAPER_RESTORATION_NOT_VERIFIED") from None
            if directory is not None and record is not None:
                try:
                    write(directory/"subreaper-restoration.json",dict(status=record.get("subreaper_restoration"),prior=previous))
                except BaseException:
                    record["failure_code"]=record.get("failure_code") or "REPLAY_RESTORATION_RECORD_INCOMPLETE"
                    if not original_error:raise Refused("REPLAY_RESTORATION_RECORD_INCOMPLETE") from None

    def launch(self, label, argv, environment=None):
        directory = private_directory(self.directory / label, create=True)
        output = error = process = None
        env = {**os.environ, "CEC_LAB_REPOSITORY": str(self.repository),
               "RAYON_NUM_THREADS": "2", "GOMAXPROCS": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        if environment:
            env.update(environment)
        started = time.monotonic_ns()
        try:
            output = (directory / "stdout").open("xb")
            error = (directory / "stderr").open("xb")
            process = subprocess.Popen(argv, cwd=self.repository, stdin=subprocess.DEVNULL,
                                       stdout=output, stderr=error, env=env, start_new_session=True)
            counters = process_sample(process.pid)
            record = dict(label=label, started_ns=started, pid=process.pid, argv=argv,
                          start_ticks=counters.get("start_ticks") if counters else None,
                          boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
            handle = process, directory, output, error, record
            self.active.append(handle)
            write(directory / "active.json", record)
            return handle
        except BaseException:
            # Persistence can fail after spawn. The live Popen handle remains
            # authority to terminate/reap, even without an on-disk record.
            if process is not None and process.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
            elif process is not None:
                process.wait()
            self.active[:] = [item for item in self.active if item[0] is not process]
            if output is not None:
                output.close()
            if error is not None:
                error.close()
            raise

    def poll(self, handle):
        process, _, _, _, record = handle
        if process.returncode is None:
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                process.returncode = os.waitstatus_to_exitcode(status)
                record.update(inclusive_user_cpu_ns=round(usage.ru_utime * SECOND),
                              inclusive_system_cpu_ns=round(usage.ru_stime * SECOND),
                              max_rss_bytes=usage.ru_maxrss * 1024,
                              major_faults=usage.ru_majflt, minor_faults=usage.ru_minflt)
        return process.returncode

    def finish(self, handle, timed_out=False):
        process, directory, output, error, record = handle
        if record.get("replay_group"):
            return self.finish_replay(handle, timed_out=timed_out,
                                      failure_code="REPLAY_ROOT_FINAL_CLEANUP")
        if not any(item is handle for item in self.active):
            need(process.returncode is not None, "OWNED_COMMAND_HANDLE_LOST")
            return record
        # Every direct child is reaped; a timeout has no authority to discard
        # the durable wallet operation which that child may already have made.
        if self.poll(handle) is None:
            os.killpg(process.pid, signal.SIGTERM)
            deadline = time.monotonic() + 10
            while self.poll(handle) is None and time.monotonic() < deadline:
                time.sleep(0.02)
            if process.returncode is None:
                os.killpg(process.pid, signal.SIGKILL)
                while self.poll(handle) is None:
                    time.sleep(0.02)
        output.close(); error.close()
        record.update(finished_ns=time.monotonic_ns(), exit_code=process.returncode,
                      timed_out=timed_out, value=None)
        try:
            record["value"] = read(directory / "stdout", 64 * 1024**2)
        except (Refused, ValueError, OSError):
            pass
        self.active[:] = [item for item in self.active if item is not handle]
        self.records.append(record)
        write(directory / "command.json", record)
        return record

    def run(self, label, argv, timeout, environment=None):
        handle = self.launch(label, argv, environment)
        try:
            deadline = time.monotonic() + timeout
            while self.poll(handle) is None and time.monotonic() < deadline:
                time.sleep(0.02)
            return self.finish(handle, timed_out=handle[0].returncode is None)
        except BaseException:
            self.finish(handle); raise


def process_sample(pid):
    """Process identity/CPU remain usable when the kernel withholds IO counters."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        fields = raw[raw.rfind(")") + 2:].split()
        if fields[0] == "Z":
            return None
        result = dict(pid=pid, start_ticks=int(fields[19]), user_ticks=int(fields[11]),
                      system_ticks=int(fields[12]), threads=int(fields[17]),
                      waited_children_user_ticks=int(fields[13]),
                      waited_children_system_ticks=int(fields[14]),
                      rss_bytes=max(0, int(fields[21])) * os.sysconf("SC_PAGE_SIZE"),
                      io=None, io_unavailable_reason=None)
        try:
            io = {}
            for line in Path(f"/proc/{pid}/io").read_text().splitlines():
                key, value = line.split(":", 1)
                if key in {"rchar", "wchar", "syscr", "syscw", "read_bytes",
                           "write_bytes", "cancelled_write_bytes"}:
                    io[key] = int(value)
            result["io"] = io
        except OSError:
            result["io_unavailable_reason"] = "KERNEL_PROCESS_IO_UNAVAILABLE"
        return result
    except (OSError, ValueError, IndexError):
        return None


def loopback_counters():
    for line in Path("/proc/self/net/dev").read_text().splitlines():
        if line.lstrip().startswith("lo:"):
            fields = line.split(":", 1)[1].split()
            return dict(received_bytes=int(fields[0]), received_packets=int(fields[1]),
                        sent_bytes=int(fields[8]), sent_packets=int(fields[9]),
                        scope="owned network namespace loopback interface; includes native consensus, CEC, HTTP and instrumentation; do not sum TX and RX")
    raise Refused("OWNED_LOOPBACK_COUNTERS_UNAVAILABLE")


def formal_metric_acquisition(plan):
    # Source-pinned and recorded by preflight before any initializer work.
    if plan["cell"] != "F5":
        return None
    return dict(schema="cec-nsr-f5-native-acquisition-v1", max_attempts=2,
                total_budget_ns=5*SECOND, request_timeout_cap_seconds=5,
                scope="F5 only; fresh health/native brackets; failed attempts retained; no classifier relaxation")


class Metrics:
    """Live generation-bound endpoints, never inferred from periodic tail samples."""
    def __init__(self, lab, run, helper, path, resource_sampler=None, metric_acquisition=None):
        self.lab, self.run, self.helper = lab, run, helper
        self.path = path; self.lock = threading.Lock()
        self.stopped = threading.Event(); self.failures = []
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.endpoints = []
        self.started = False
        self.resource_sampler = resource_sampler
        need(metric_acquisition is None or resource_sampler is not None
             and metric_acquisition == formal_metric_acquisition({"cell": "F5"}),
             "FORMAL_METRIC_ACQUISITION_POLICY")
        self.metric_acquisition = None if metric_acquisition is None else dict(metric_acquisition)
        self.netns = os.stat("/proc/self/ns/net")
        self.last_disk_ns = None
        self.driver_handle = None
        self.driver_generation = None
        self.thread = threading.Thread(target=self.periodic, name="nsr-metrics", daemon=True)

    def one(self, index, validator, records):
        result = dict(started_ns=time.monotonic_ns(), operator_index=index, generation=None, metrics=None, health=None,
                      processes=[], errors=[])
        identities = []
        if self.resource_sampler is not None:
            result["native_mempool"] = dict(state="UNKNOWN", count=None)
        for kind in ("node", "engine"):
            owned = [row for row in records if row["operator"] == validator["operator_id"]
                     and row["kind"] == kind and self.run.check_process(row)]
            if len(owned) != 1:
                result["errors"].append("OWNED_ROLE_CENSUS"); continue
            row = owned[0]
            identities.append(row)
            counters = process_sample(row["pid"])
            if counters is None:
                result["errors"].append("PROCESS_COUNTER_UNAVAILABLE")
            result["processes"].append(dict(kind=kind, counters=counters))
            if kind == "node" and counters is not None:
                result["generation"] = dict(boot_id=self.boot, pid=row["pid"],
                                            start_ticks=counters["start_ticks"])
        if result["generation"] is None:
            result["finished_ns"] = time.monotonic_ns()
            return result
        try:
            token = (self.run.path / "validators" / validator["operator_id"] / "metrics-token").read_text()
            result["metrics"] = self.lab.request(validator["api_address"],
                                                {"operation": "get_metrics"}, token=token, timeout=5)
            if self.metric_acquisition is not None:
                self.stable_native_mempool(validator, result, identities)
            else:
                result["health"] = self.lab.request(validator["api_address"], {"operation": "get_health"}, timeout=5)
                if self.resource_sampler is not None:
                    expected_chain = read(self.run.path / "engine-genesis.json", 64*1024**2)["chain_id"]
                    expected_node = validator.get("engine_node_id")
                    need(type(expected_chain) is str and type(expected_node) is str
                        and re.fullmatch(r"[0-9a-f]{40}", expected_node), "NATIVE_QUEUE_EXPECTED_IDENTITY")
                    def status():
                        started = time.monotonic_ns()
                        value = self.helper.rpc(validator["engine_rpc"], "status", {}, timeout=5)
                        finished = time.monotonic_ns()
                        info, sync = value.get("node_info"), value.get("sync_info")
                        need(type(info) is dict and type(sync) is dict and info.get("id") == expected_node
                            and info.get("network") == expected_chain and sync.get("catching_up") is False,
                            "NATIVE_QUEUE_RESPONSE_IDENTITY")
                        height, block_hash = sync.get("latest_block_height"), sync.get("latest_block_hash")
                        need(type(height) is str and re.fullmatch(r"0|[1-9][0-9]{0,18}",height)
                            and int(height) <= 2**64-1 and type(block_hash) is str
                            and (re.fullmatch(r"[0-9A-Fa-f]{64}",block_hash) or int(height) == 0 and block_hash == ""),
                            "NATIVE_QUEUE_RESPONSE_HEIGHT")
                        return dict(started_ns=started, finished_ns=finished, height=int(height),
                            block_hash=block_hash.upper(), node_id=info["id"], chain_id=info["network"])
                    before = status()
                    pool_started = time.monotonic_ns()
                    pool = self.helper.rpc(validator["engine_rpc"], "num_unconfirmed_txs", {}, timeout=5)
                    pool_finished = time.monotonic_ns()
                    count = pool.get("n_txs")
                    need(type(count) is str and re.fullmatch(r"[0-9]{1,7}", count)
                         and integer(int(count), 0, 1000000), "NATIVE_MEMPOOL_CENSUS_BOUND")
                    result["native_mempool"] = dict(state="AVAILABLE", count=int(count))
                    after = status()
                    # Count remains an actual non-atomic RPC observation if a
                    # checkpoint intervenes. Only unchanged native response
                    # identity/height/hash plus aligned health height yields an
                    # epoch bracket; no aliasability/continuous queue claim.
                    aligned = (before["height"] == after["height"] == result["health"].get("height")
                        and before["block_hash"] == after["block_hash"])
                    result["native_mempool"] = dict(state="AVAILABLE", count=int(count),
                        height_bracket=dict(before=before["height"], after=after["height"]) if aligned else None,
                        acquisition=dict(started_ns=pool_started, finished_ns=pool_finished,
                            before=before, after=after, response_semantics="non-atomic count bracketed by native status RPCs"))
        except (OSError, ValueError, self.lab.LabError):
            result["errors"].append("METRIC_ENDPOINT_UNAVAILABLE")
        if not all(self.run.check_process(row) for row in identities):
            result["errors"].append("GENERATION_CHANGED")
        result["finished_ns"] = time.monotonic_ns()
        return result

    def stable_native_mempool(self, validator, result, identities):
        policy = self.metric_acquisition
        started = time.monotonic_ns()
        deadline = started + policy["total_budget_ns"]
        retained = dict(policy=dict(policy), started_ns=started, finished_ns=None,
                        outcome="UNKNOWN", attempts=[])
        result["native_mempool_attempts"] = retained
        expected_chain = read(self.run.path / "engine-genesis.json", 64*1024**2)["chain_id"]
        expected_node = validator.get("engine_node_id")
        need(type(expected_chain) is str and type(expected_node) is str
             and re.fullmatch(r"[0-9a-f]{40}", expected_node), "NATIVE_QUEUE_EXPECTED_IDENTITY")

        def timeout():
            remaining = (deadline-time.monotonic_ns())/SECOND
            if remaining <= 0:
                raise TimeoutError()
            return min(policy["request_timeout_cap_seconds"], remaining)

        def health():
            lower = time.monotonic_ns()
            value = self.lab.request(validator["api_address"], {"operation": "get_health"}, timeout=timeout())
            return dict(started_ns=lower, finished_ns=time.monotonic_ns(), response=value)

        def status():
            lower = time.monotonic_ns()
            value = self.helper.rpc(validator["engine_rpc"], "status", {}, timeout=timeout())
            upper = time.monotonic_ns()
            info, sync = value.get("node_info"), value.get("sync_info")
            need(type(info) is dict and type(sync) is dict and info.get("id") == expected_node
                 and info.get("network") == expected_chain and sync.get("catching_up") is False,
                 "NATIVE_QUEUE_RESPONSE_IDENTITY")
            height, block_hash = sync.get("latest_block_height"), sync.get("latest_block_hash")
            need(type(height) is str and re.fullmatch(r"0|[1-9][0-9]{0,18}", height)
                 and int(height) <= 2**64-1 and type(block_hash) is str
                 and (re.fullmatch(r"[0-9A-Fa-f]{64}", block_hash) or int(height) == 0 and block_hash == ""),
                 "NATIVE_QUEUE_RESPONSE_HEIGHT")
            return dict(started_ns=lower, finished_ns=upper, height=int(height),
                        block_hash=block_hash.upper(), node_id=info["id"], chain_id=info["network"])

        for index in range(policy["max_attempts"]):
            if time.monotonic_ns() >= deadline:
                retained["outcome"] = "DEADLINE_EXHAUSTED"; break
            if not all(self.run.check_process(row) for row in identities):
                retained["outcome"] = "GENERATION_CHANGED"; break
            attempt = dict(index=index, started_ns=time.monotonic_ns(), finished_ns=None,
                           outcome="UNKNOWN", health_before=None, before=None, count=None,
                           after=None, health_after=None)
            retained["attempts"].append(attempt)
            try:
                attempt["health_before"] = health()
                result["health"] = attempt["health_before"]["response"]
                attempt["before"] = status()
                lower = time.monotonic_ns()
                value = self.helper.rpc(validator["engine_rpc"], "num_unconfirmed_txs", {}, timeout=timeout())
                upper = time.monotonic_ns()
                count = value.get("n_txs")
                need(type(count) is str and re.fullmatch(r"[0-9]{1,7}", count)
                     and integer(int(count), 0, 1000000), "NATIVE_MEMPOOL_CENSUS_BOUND")
                attempt["count"] = dict(started_ns=lower, finished_ns=upper, count=int(count))
                # A completed count remains actual even if a later endpoint fails.
                result["native_mempool"] = dict(state="AVAILABLE", count=int(count))
                attempt["after"] = status()
                attempt["health_after"] = health()
                result["health"] = attempt["health_after"]["response"]
                before, after = attempt["before"], attempt["after"]
                height_before = attempt["health_before"]["response"].get("height")
                height_after = attempt["health_after"]["response"].get("height")
                within_deadline = time.monotonic_ns() <= deadline
                aligned = (type(height_before) is int and type(height_after) is int
                    and before["height"] == after["height"] == height_before == height_after
                    and before["block_hash"] == after["block_hash"]
                    and within_deadline)
                result["native_mempool"] = dict(state="AVAILABLE", count=int(count),
                    height_bracket=dict(before=before["height"], after=after["height"]) if aligned else None,
                    acquisition=dict(started_ns=lower, finished_ns=upper, before=before, after=after,
                        response_semantics="non-atomic count bracketed by native status RPCs"))
                attempt["outcome"] = ("ALIGNED" if aligned else "HEIGHT_OR_HASH_UNALIGNED"
                    if within_deadline else "DEADLINE_EXHAUSTED")
                retained["outcome"] = attempt["outcome"]
                if aligned:
                    break
            except Refused as error:
                # Preserve invalid observations without exposing arbitrary text.
                codes = {"NATIVE_QUEUE_RESPONSE_IDENTITY", "NATIVE_QUEUE_RESPONSE_HEIGHT",
                         "NATIVE_MEMPOOL_CENSUS_BOUND"}
                attempt["failure_code"] = error.args[0] if len(error.args) == 1 and error.args[0] in codes else "UNKNOWN"
                attempt["outcome"] = "INVALID_RESPONSE"
                retained["outcome"] = attempt["outcome"]
                result["native_mempool"] = dict(state="UNKNOWN", count=None)
                result["errors"].append("METRIC_ENDPOINT_UNAVAILABLE")
                break
            except (OSError, ValueError, self.lab.LabError):
                attempt["outcome"] = "DEADLINE_EXHAUSTED" if time.monotonic_ns() >= deadline else "ENDPOINT_UNAVAILABLE"
                retained["outcome"] = attempt["outcome"]
                result["errors"].append("METRIC_ENDPOINT_UNAVAILABLE")
                break  # Retry only completed unaligned observations, never errors.
            finally:
                attempt["finished_ns"] = time.monotonic_ns()
                retained["finished_ns"] = attempt["finished_ns"]
        retained["finished_ns"] = time.monotonic_ns()

    def capture(self, phase):
        with self.lock:
            started = time.monotonic_ns()
            records = self.run.processes()
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                futures = [pool.submit(self.one, i, row, records)
                           for i, row in enumerate(self.run.manifest["validators"])]
                rows = [future.result() for future in futures]
            result = dict(phase=phase, started_ns=started, finished_ns=time.monotonic_ns(),
                          host=host(), loopback=loopback_counters(), nodes=rows,
                          complete=all(row["generation"] is not None
                                       and row["metrics"] is not None and row["health"] is not None
                                       and not row["errors"]
                                       and all(process["counters"] is not None for process in row["processes"])
                                       for row in rows))
            if self.resource_sampler is not None:
                # The owned worker includes finite CLI/collector/helper descendants;
                # explicit native roots retain their roles after reparenting.
                worker = process_sample(os.getpid())
                need(worker is not None, "WORKER_RESOURCE_GENERATION_UNAVAILABLE")
                roots = [dict(role="nsr_worker", pid=os.getpid(), start_ticks=worker["start_ticks"])]
                if self.driver_handle is not None and self.driver_handle.returncode is None \
                        and self.driver_generation is not None:
                    roots.append(dict(role="wallet_driver", **self.driver_generation))
                for record in records:
                    if record["kind"] in ("node", "engine") and self.run.check_process(record):
                        sampled = process_sample(record["pid"])
                        if sampled is not None:
                            roots.append(dict(role=record["kind"], pid=record["pid"],
                                              start_ticks=sampled["start_ticks"]))
                result["owned_resources"] = self.resource_sampler.sample_owned_processes(
                    roots, expected_boot_id=self.boot,
                    expected_netns=(self.netns.st_dev, self.netns.st_ino))
                due = phase != "periodic" or self.last_disk_ns is None or started-self.last_disk_ns >= 15*SECOND
                result["disk_resources"] = None
                if due:
                    areas = {"run": self.run.path,
                             "wallets": self.run.path/"wallets", "keyrings": self.run.path/"keyrings",
                             "validator_state": self.run.path/"validators",
                             "public_history": self.run.path/"public-history",
                             "measurement_evidence": self.run.path/"evidence"}
                    result["disk_resources"] = self.resource_sampler.sample_disk(areas, run_root=self.run.path)
                    self.last_disk_ns = started
                result["finished_ns"] = time.monotonic_ns()
            raw = encoded(result)
            need(len(raw) <= 4 * 1024**2, "METRIC_RECORD_BOUND")
            with self.path.open("ab") as stream:
                os.chmod(self.path, 0o600); stream.write(raw); stream.flush()
                if phase != "periodic":
                    os.fsync(stream.fileno())
            if phase != "periodic":
                self.endpoints.append(result)
            return result

    def periodic(self):
        try:
            while not self.stopped.wait(2):
                sample = self.capture("periodic")
                if sample["host"]["memory_bytes"]["MemAvailable"] < 16 * 1024**3:
                    self.failures.append("MEMORY_HEADROOM"); break
        except Exception:
            self.failures.append("PERIODIC_METRICS_INCOMPLETE")

    def start(self):
        need(self.capture("startup")["complete"], "STARTUP_COUNTERS_INCOMPLETE")
        self.thread.start(); self.started = True

    def stop(self):
        self.stopped.set()
        if self.started:
            self.thread.join(timeout=45)
        need(not self.thread.is_alive(), "METRIC_CHILD_NOT_REAPED")


def collect_native_blocks(run, helper, final_height):
    """Pin the replayed head; later empty blocks cannot enlarge this population."""
    need(integer(final_height, 1, 4096), "NATIVE_HISTORY_HEIGHT_BOUND")
    rows, seen, total, previous = [], set(), 0, None
    address = run.manifest["validators"][0]["engine_rpc"]
    for height in range(1, final_height + 1):
        native = helper.rpc(address, "block", {"height": str(height)}, timeout=10)
        row = helper.block_summary(native)
        need(row["height"] == height, "NATIVE_BLOCK_SEQUENCE")
        entries = native["block"]["data"].get("txs") or []
        need(len(entries) <= LIMITS["max_checkpoint_transactions"], "ACTUAL_CHECKPOINT_COUNT")
        hashes, lengths = [], []
        for entry in entries:
            raw = base64.b64decode(entry, validate=True)
            need(len(raw) <= LIMITS["max_checkpoint_bytes"], "ACTUAL_ENTRY_BOUND")
            digest = hashlib.sha256(raw).hexdigest()
            need(digest not in seen, "DUPLICATE_COMMITTED_ENTRY")
            seen.add(digest); hashes.append(digest); total += len(raw); lengths.append(len(raw))
        need(row["encoded_transaction_bytes"] <= LIMITS["max_checkpoint_bytes"]
             and total <= 1024**3, "ACTUAL_CHECKPOINT_HISTORY_BOUND")
        now = helper.header_ns(row["header_time"])
        row.update(distinct_encoded_entries=len(set(hashes)),
                   entry_sha256s=hashes, header_interval_ns=None if previous is None else now-previous,
                   cec_payload_bytes=sum(lengths), native_data_bytes=native_data_size(lengths),
                   native_block_bytes=None, native_block_size_status="NATIVE_PROTOBUF_BLOCK_SIZE_NOT_MEASURED")
        need(previous is None or now >= previous, "NATIVE_HEADER_REWIND")
        previous = now; rows.append(row)
    return rows


def metric_samples(path):
    """Read complete retained captures with finite line, count and byte budgets."""
    rows, total = [], 0
    with Path(path).open("rb") as stream:
        while raw := stream.readline(4*1024**2+1):
            total += len(raw)
            need(len(raw) <= 4*1024**2 and total <= 1024**3 and len(rows) < 16384
                 and raw.endswith(b"\n"), "METRIC_HISTORY_BOUND_OR_TAIL")
            row = json.loads(raw)
            need(type(row) is dict, "METRIC_HISTORY_ROW")
            rows.append(row)
    need(rows, "METRIC_HISTORY_EMPTY")
    return rows


def pressure_clock_bridge(trace, trace_sha256):
    # Translate the arrival Instant offset using the measured host bracket,
    # rather than treating the two clock origins as interchangeable.
    dispatch_clock_brackets(trace)
    bridge = trace["clock_bridge"]
    arrival = trace["arrival_start_ns"]
    need(integer(arrival, 0, 2**64-1), "PRESSURE_ARRIVAL_CLOCK")
    return dict(schema="cec-nsr-clock-bridge-v1", driver_origin_ns=arrival,
        host_lower_ns=bridge["monotonic_before_ns"]-bridge["rust_relative_marker_ns"]+arrival,
        host_upper_ns=bridge["monotonic_after_ns"]-bridge["rust_relative_marker_ns"]+arrival,
        evidence_sha256=trace_sha256)


def initialize_with_resources(action, sampler, path):
    """Bracket initializer/setup group use without interpreting RSS as peak RAM."""
    baseline = process_sample(os.getpid())
    need(baseline is not None, "INITIALIZER_RESOURCE_GENERATION")
    roots = [dict(role="nsr_worker", pid=os.getpid(), start_ticks=baseline["start_ticks"])]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    netns = os.stat("/proc/self/ns/net")
    stopped = threading.Event(); failures = []; count = total = 0
    with Path(path).open("xb") as stream:
        os.chmod(path, 0o600)
        def capture(phase):
            nonlocal count, total
            sample = sampler.sample_owned_processes(roots, expected_boot_id=boot,
                expected_netns=(netns.st_dev, netns.st_ino))
            raw = encoded(dict(phase=phase, host=host(), owned_resources=sample))
            count += 1; total += len(raw)
            need(count <= 10000 and len(raw) <= 4*1024**2 and total <= 256*1024**2,
                 "INITIALIZER_RESOURCE_RECORD_BOUND")
            stream.write(raw); stream.flush()
        def periodic():
            try:
                while not stopped.wait(2):
                    capture("initialization_periodic")
            except Exception as error:
                failures.append(safe_failure(error))
        capture("initialization_start")
        thread = threading.Thread(target=periodic, name="nsr-initialization-resources")
        thread.start()
        try:
            action()
        finally:
            stopped.set(); thread.join(timeout=45)
            need(not thread.is_alive(), "INITIALIZER_RESOURCE_CHILD_NOT_REAPED")
            capture("initialization_finish"); os.fsync(stream.fileno())
        need(not failures, "INITIALIZER_RESOURCE_SAMPLING_FAILED")
    return dict(series_sha256=sha(path), samples=count, bytes=total,
                scope="initializer worker and owned descendants sampled every two seconds; group PSS where available; neither RSS nor PSS is an exact physical peak")


def native_data_size(lengths):
    need(type(lengths) is list and len(lengths) <= 1024
         and all(integer(size, 0, LIMITS["max_checkpoint_bytes"]) for size in lengths), "NATIVE_DATA_LENGTH_BOUND")
    # Pinned types.pb.go Data.Size: field1 tag + bytes + unsigned-varint length.
    size = sum(1+length+max(1, (length.bit_length()+6)//7) for length in lengths)
    need(size <= RESOURCES["native_block_max_bytes"], "NATIVE_DATA_PROFILE_BOUND")
    return size


def economic_checks(plan, verified, blocks):
    state = verified["verified"]
    funded = network_plan(plan)
    issued = sum(int(amount) for row in funded["wallets"] for amount in row["allocations_atomic"])
    native_entries = sum(row["transactions"] for row in blocks)
    need(int(state["issued_atomic"]) == issued and int(state["burned_atomic"]) == native_entries
         and int(state["burned_atomic"]) <= issued, "REPLAY_VALUE_FEE_CONSERVATION")
    return dict(status="PASS", scope="all-nine strict signed full replay; issued value and one-unit fee per committed genuine payment",
                issued_atomic=str(issued), burned_atomic=state["burned_atomic"],
                committed_unique_entries=native_entries, spent_count=state["spent_count"],
                tree_size=state["tree_size"])


def safe_failure(error):
    if isinstance(error, Refused) or (type(error).__name__ in {"Refused", "LabError", "Failure"}
            and re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", str(error))):
        return str(error)
    return type(error).__name__


def materialize_auxiliary(repository, store, selected, auxiliary, evidence, bundle_id, faults):
    roles = {"nsr_concurrent", "nsr_sequential", "nsr_privacy", "nsr_resources", "nsr_reconcile"}
    if faults:
        roles |= {"nsr_faults", "nsr_reliability"}
    if "N02" in faults:
        roles |= {"n02_pressure", "a4_malformed_proof", "nsr_reliability_fixture", "nsr_stopped_history"}
    if "CONFLICT" in faults:
        roles |= {"nsr_reliability_fixture", "nsr_stopped_history"}
    pins = {**selected["provenance"].get("source_manifest", {}),
            **auxiliary["provenance"].get("source_manifest", {})}
    images, qualified = {}, {}
    for role in sorted(roles):
        row = auxiliary["roles"][role]
        destination = evidence/role
        store.materialize(row["sha256"], destination, row["bytes"])
        images[role] = destination
        if role in FAULT_SOURCES:
            source = FAULT_SOURCES[role]
            need(source in pins and HEX.fullmatch(pins[source]) and sha(repository/source) == pins[source],
                 "FAULT_ROLE_SOURCE_PIN_REQUIRED")
            if role in ("nsr_faults", "nsr_reliability"):
                need(row["sha256"] == pins[source], "FAULT_PYTHON_IMAGE_SOURCE_MISMATCH")
            qualified[role] = dict(row, path=str(destination), source_sha256=pins[source], bundle_id=bundle_id,
                source_files_sha256={name:pin for name,pin in pins.items()
                    if (role != "nsr_stopped_history" and name.startswith("crates/cec-lab/examples/nsr_reliability_fixture"))
                    or (role == "nsr_stopped_history" and (
                        (str(Path(name).parent) == "tools/engine-guard" and name.endswith(".go"))
                        or name in ("scripts/engine-guard-build.py", "artifacts/abci-engine-lock.json")))})
            if role == "nsr_stopped_history":
                producer = auxiliary["provenance"].get("role_producers", {}).get("auxiliary", {}).get(role, {})
                need(type(producer) is dict and producer.get("producer") == "GO_TEST_ONLY_STOPPED_CAPTURE"
                     and producer.get("sha256") == row["sha256"] and producer.get("bytes") == row["bytes"],
                     "STOPPED_CAPTURE_IMMUTABLE_PRODUCER_JOIN")
                qualified[role]["compiler_binding"] = producer.get("compiler_binding")
    return images, qualified


def durable_floors(run, endpoint):
    need(type(endpoint) is dict and endpoint.get("complete") is True, "TRUSTED_FLOOR_COMPLETE_ENDPOINT_REQUIRED")
    rows = endpoint.get("nodes")
    need(type(rows) is list and len(rows) == 9, "TRUSTED_FLOOR_N9_REQUIRED")
    result = {}
    for index, (operator, row) in enumerate(zip(run.manifest["validators"], rows)):
        value = (row.get("health") or {}).get("durable_sequence")
        need(row.get("operator_index") == index and type(row.get("generation")) is dict
             and not row.get("errors") and integer(value, 1, 2**64-1), "TRUSTED_FLOOR_UNKNOWN_OR_GENERATION")
        result[operator["operator_id"]] = value
    need(len(result) == 9, "TRUSTED_FLOOR_OPERATOR_CENSUS")
    return result


def require_endpoint(endpoint):
    need(type(endpoint) is dict and endpoint.get("complete") is True,
         "AUXILIARY_GENERATION_ENDPOINT_INCOMPLETE")
    return endpoint


def close_metrics(metrics, result, *, native_stopped):
    """Retain the last live boundary and fail closed when it is unavailable."""
    try:
        if not native_stopped:
            terminal = metrics.capture("failure_final" if result["status"] == "FAIL"
                                       else "cleanup_boundary")
            if terminal.get("complete") is not True:
                result.update(status="FAIL", endpoints_complete=False,
                              metric_cleanup="INCOMPLETE")
                if result.get("failure_code") is None:
                    result["failure_code"] = "GENERATION_ENDPOINT_CAPTURE_FAILED"
    except Exception:
        result.update(status="FAIL", endpoints_complete=False, metric_cleanup="INCOMPLETE")
    finally:
        try:
            if metrics.endpoints:
                last = metrics.endpoints[-1]
                result["resources"] = dict(owned_resources=last.get("owned_resources"),
                                           disk_resources=last.get("disk_resources"))
        except Exception:
            result.update(status="FAIL", endpoints_complete=False, metric_cleanup="INCOMPLETE")
        try:
            metrics.stop()
        except Exception:
            result.update(status="FAIL", endpoints_complete=False, metric_cleanup="INCOMPLETE")


def signed_entry_count(run, helper, verified, payment_sha256, *, faults, reliability):
    need(type(payment_sha256) is str and HEX.fullmatch(payment_sha256), "AUXILIARY_PAYMENT_DIGEST")
    helper.recheck_prefix(None, run, verified["height"], verified)
    counts = []
    for operator in run.manifest["validators"]:
        count, examined = 0, 0
        directory = run.path/verified["evidence"]/operator["operator_id"]
        for height in range(1, verified["height"]+1):
            native = read(directory/f"block-{height}.json", 64*1024**2)["result"]
            entries = native["block"]["data"].get("txs") or []
            need(len(entries) <= 1024, "AUXILIARY_SIGNED_ENTRY_COUNT_BOUND")
            for value in entries:
                raw = base64.b64decode(value, validate=True)
                need(len(raw) <= LIMITS["max_checkpoint_bytes"], "AUXILIARY_SIGNED_ENTRY_BYTES")
                examined += len(raw)
                need(examined <= 1024**3, "AUXILIARY_SIGNED_HISTORY_BYTES")
                payment = faults.native_entry_payment(raw, run, reliability)
                count += hashlib.sha256(payment).hexdigest() == payment_sha256
        counts.append(count)
    need(len(counts) == 9 and counts == [1]*9, "AUXILIARY_SIGNED_EXACT_ONCE_FAILED")
    return dict(status="PASS_NINE_STRICT_SIGNED_REPLAYS_EXACT_ONCE", unique_payments=1,
                per_operator_inclusions=counts, independent_replay_inclusions=sum(counts))


def dispatch_clock_brackets(trace, *, boot_id=None, time_namespace_inode=None):
    bridge = trace.get("clock_bridge")
    need(type(bridge) is dict and bridge.get("clock_name") == "CLOCK_MONOTONIC", "DRIVER_CLOCK_BRIDGE_REQUIRED")
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip() if boot_id is None else boot_id
    time_namespace_inode = os.stat("/proc/self/ns/time").st_ino if time_namespace_inode is None else time_namespace_inode
    before, after, marker = (bridge.get(key) for key in ("monotonic_before_ns", "monotonic_after_ns", "rust_relative_marker_ns"))
    need(bridge.get("boot_id") == boot_id and bridge.get("time_namespace_inode") == time_namespace_inode
         and all(integer(value, 0, 2**64-1) for value in (before, after, marker))
         and marker <= before <= after and bridge.get("bracket_width_ns") == after-before,
         "DRIVER_CLOCK_BRIDGE_IDENTITY_OR_ORDER")
    clocks = []
    need(trace.get("schema") == "cec-concurrent-load-trace-v5", "N02_CONCURRENT_TRACE_REQUIRED")
    actions = trace.get("actions")
    need(type(actions) is list and 1 <= len(actions) <= 1000, "DRIVER_ACTION_CENSUS_BOUND")
    for row in actions:
        http = row.get("http")
        need(type(http) is dict and len(http) <= 3, "DRIVER_HTTP_DISPATCH_REQUIRED")
        for key, attempt in http.items():
            relative = attempt.get("started_ns")
            need(key in ("0", "1", "2") and integer(relative, 0, 2**64-1)
                 and attempt.get("attempt") == int(key), "DRIVER_HTTP_DISPATCH_CLOCK")
            clocks.append(dict(lower_ns=before-marker+relative, upper_ns=after-marker+relative))
    need(clocks, "DRIVER_MEASURED_HTTP_DISPATCH_MISSING")
    return clocks


def warmup_payment(lab, run, evidence, faults, reliability):
    setup = read(evidence/"trace/setup/trace.json", 1024**3)
    need(setup.get("run_id") == run.manifest["run_id"]
         and setup.get("run_manifest_sha256") == run.manifest_hash, "N02_WARMUP_TRACE_IDENTITY")
    warm = [row for row in setup.get("actions", []) if row.get("sample") == "warmup"]
    need(len(warm) == 1 and warm[0].get("outcome") == "PASS"
         and integer((warm[0].get("offsets_ns") or {}).get("final_verified"), 0, 2**64-1)
         and integer((warm[0].get("offsets_ns") or {}).get("checkpoint_inclusion_verified"), 0, 2**64-1),
         "N02_AUTHENTICATED_WARMUP_REQUIRED")
    tx = warm[0].get("tx_id_hex")
    need(type(tx) is str and HEX.fullmatch(tx), "N02_WARMUP_TX_REQUIRED")
    _, payment = faults.fetch_receipt(lab, run, 1, tx, reliability)
    return payment


def gate_pressure(session, driver_alive, *, seconds):
    need(integer(seconds, 1, 300), "N02_GATE_BOUND")
    deadline = time.monotonic()+seconds
    while not session.event.is_set() and time.monotonic() < deadline:
        need(driver_alive(), "N02_DRIVER_EXIT_BEFORE_RELEASE")
        need(session.error is None, "N02_ACTUAL_WRITE_GATE_FAILED")
        session.event.wait(timeout=min(0.1, max(0, deadline-time.monotonic())))
    need(session.event.is_set() and driver_alive(), "N02_ACTUAL_WRITE_GATE_TIMEOUT")
    need(session.error is None, "N02_ACTUAL_WRITE_GATE_FAILED")


def start_conflict_survivors(lab, run, offline):
    """Borrow maintained launch/preflight/termination APIs; retain original N9/Q7."""
    need(offline == [0, 1] and len(run.manifest["validators"]) == 9, "CONFLICT_FIXED_FINITE_PARTITION")
    survivors = run.manifest["validators"][2:]
    records, created = run.processes(), []
    need(not any(run.check_process(row) for row in records), "CONFLICT_PRESTART_STOPPED_REQUIRED")
    with run.lock():
        try:
            for operator in survivors:
                run.native_preflight(operator)
                created.append(run.spawn(operator, "node", records))
            deadline, pending = time.monotonic()+75, list(survivors)
            while pending and time.monotonic() < deadline:
                for operator in pending[:]:
                    row = run.latest(records, operator["operator_id"], "node")
                    need(row is not None and run.check_process(row), "CONFLICT_SURVIVOR_NODE_EXIT")
                    host, port = operator["abci_address"].rsplit(":", 1)
                    need(host == "127.0.0.1", "CONFLICT_ABCI_LOOPBACK")
                    try:
                        with socket.create_connection((host, int(port)), timeout=0.2):
                            pending.remove(operator)
                    except OSError:
                        pass
                time.sleep(0.1)
            need(not pending, "CONFLICT_SURVIVOR_ABCI_TIMEOUT")
            for operator in survivors:
                created.append(run.spawn(operator, "engine", records))
            deadline = time.monotonic()+120
            while time.monotonic() < deadline:
                need(all(run.check_process(row) for row in created), "CONFLICT_SURVIVOR_PROCESS_EXIT")
                status = run.status()
                healthy = status["nodes"][2:]
                if all(row.get("health") and row["health"].get("ready")
                       and not row["health"].get("signing_halted") and row["health"].get("height", 0) >= 1
                       for row in healthy):
                    return dict(status="SEVEN_ORIGINAL_SURVIVORS_READY", validators=9, quorum=7, offline_indices=offline)
                time.sleep(0.2)
            raise Refused("CONFLICT_SURVIVOR_READINESS_TIMEOUT")
        except BaseException:
            for row in sorted(created, key=lambda row: row["kind"] != "engine"):
                run.terminate(row)
            raise
        finally:
            run.save_processes(records)


def run_conflict_setup(lab, run, evidence, *, faults, reliability, commands, auxiliary_commands,
                       qualified, repository, store):
    prep_dir = private_directory(evidence/"conflict-prepare", create=True)
    prep = faults.invoke_fixture(lab, run, prep_dir, repository=repository, store=store,
        images=qualified, commands=auxiliary_commands, action="conflict_prepare",
        output_directory=run.path/"evidence/nsr-conflict-prepared",
        fields=dict(sender_wallet="conflict-s", recipient_wallets=["conflict-r1", "conflict-r2"],
                    allocations_atomic=[100,100], amounts_atomic=[150,99]))
    seed_dir = private_directory(evidence/"conflict-seed", create=True)
    seeded = faults.invoke_fixture(lab, run, seed_dir, repository=repository, store=store,
        images=qualified, commands=auxiliary_commands, action="conflict_seed",
        output_directory=run.path/"evidence/nsr-conflict-seeded",
        fields=dict(prepared=prep["raw_reference"], operators=[run.manifest["validators"][i]["operator_id"] for i in (0,1)]))
    partition = start_conflict_survivors(lab, run, [0,1])
    payment = faults.read_bytes(run.path/"evidence/nsr-conflict-prepared/fork-winner.bin", 10000, private=True)
    prepared_raw = prep["data"]
    winners = [row for row in prepared_raw["branches"] if row.get("branch") == "winner"]
    need(len(winners) == 1 and winners[0].get("sha256") == hashlib.sha256(payment).hexdigest()
         and winners[0].get("recipient_wallet") == "conflict-r2" and winners[0].get("amount_atomic") == 99,
         "CONFLICT_PREPARED_WINNER_BYTE_BINDING")
    pipeline_dir = private_directory(evidence/"conflict-winner", create=True)
    pipeline = faults.complete_prepared_payment(lab, run, pipeline_dir, commands=commands,
        reliability=reliability, payment=payment, recipient_wallet="conflict-r2", amount_atomic=99,
        original_request=winners[0]["original_request"], api_index=2)
    need(run.start().get("ready") is True, "CONFLICT_ORIGINAL_SEEDED_REJOIN_FAILED")
    return dict(prepared_reference=prep["raw_reference"], seeded_reference=seeded["raw_reference"],
                partition=partition, winner_pipeline=pipeline,
                population_scope="AUXILIARY_ONE_WINNER_NOT_ORDINARY_MEASURED_POPULATION")


def run_conflict_audit(lab, run, evidence, *, faults, qualified, repository, store, auxiliary_commands,
                       seeded_reference, verified, floors, before=None):
    require_stopped_capture(run, verified, faults)
    tag = "conflict-audit-after" if before is not None else "conflict-audit-before"
    directory = private_directory(evidence/tag, create=True)
    fields = dict(prepared=seeded_reference, operators=[row["operator_id"] for row in run.manifest["validators"]],
        history_directory=str(run.path/verified["evidence"]), height=verified["height"], minimum_durable_sequences=floors)
    if before is not None:
        fields["audit_before"] = before["raw_reference"]
    return faults.invoke_fixture(lab, run, directory, repository=repository, store=store, images=qualified,
        commands=auxiliary_commands, action="conflict_audit", output_directory=run.path/"evidence"/("nsr-"+tag), fields=fields)



def n02_population_plan(plan):
    """Separate genuine auxiliary offers from the ordinary measured population."""
    need("N02" in plan["faults"] and plan["mode"] == "cec" and plan["population"] == "E2E",
         "N02_GENUINE_SCOPE")
    unique = plan["count"] + 2 + int("COLLECTOR_LOSS" in plan["faults"]) + int("CONFLICT" in plan["faults"])
    issued = sum(int(v) for row in network_plan(plan)["wallets"] for v in row["allocations_atomic"])
    return dict(schema="cec-nsr-genuine-pressure-population-v1", ordinary_measured=plan["count"],
                warmup=1, auxiliary_duplicate_unique=1, duplicate_direct_peer_offers=2,
                malformed_session_peer_offers=156, total_scenario_peer_offers=158, hostile_http_offers=320,
                auxiliary_api_completion_offers=1, expected_total_unique=unique,
                expected_total_fees_atomic=unique, expected_issued_atomic=issued,
                duplicate_scope="TWO_PRECHECKPOINT_PRODUCTION_TYPE1_OFFERS_BEFORE_MALFORMED_SESSION",
                cold_scope="ORDINARY_HTTP_SUCCESSFUL_STRICT_COLD_JOB_DURING_WRITTEN_ATTACK")


def n02_remaining(deadline_ns, maximum):
    need(integer(deadline_ns, 0, 2**64-1) and integer(maximum, 1, 600), "N02_READY_BUDGET_SHAPE")
    remaining = (deadline_ns-time.monotonic_ns())//SECOND
    need(remaining >= 1, "N02_READY_BARRIER_EXPIRED")
    return min(maximum, remaining)


def n02_ready_deadline(ready):
    bridge = ready.get("clock_bridge", {})
    clock = ready.get("clock_monotonic_ns")
    need(ready.get("wait_limit_seconds") == 300 and type(ready["wait_limit_seconds"]) is int
         and integer(clock, 0, 2**64-1) and clock <= time.monotonic_ns()
         and bridge.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
         and bridge.get("time_namespace_inode") == os.stat("/proc/self/ns/time").st_ino,
         "N02_READY_CLOCK_IDENTITY")
    deadline = clock+300*SECOND
    n02_remaining(deadline, 300)
    return deadline


def n02_packet_reference(faults, path, packet, maximum):
    return dict(path=str(path), sha256=faults.write_loss_proof_bytes(path, packet, maximum))


def n02_source_binding(run, qualified, directory):
    image = qualified["nsr_reliability_fixture"]
    value = dict(schema="cec-nsr-qualified-producer-binding-v1", run_id=run.manifest["run_id"],
                 manifest_sha256=run.manifest_hash, helper_sha256=image["sha256"],
                 node_image_sha256=run.manifest["binaries"]["node"]["sha256"],
                 helper_source_sha256=image["source_sha256"])
    need(all(type(value[key]) is str and HEX.fullmatch(value[key]) for key in
             ("manifest_sha256", "helper_sha256", "node_image_sha256", "helper_source_sha256")),
         "N02_QUALIFIED_PRODUCER_BINDING")
    path = directory/"producer-source-binding.json";write(path, value)
    return dict(path=str(path), sha256=sha(path))


def n02_direct_plan(run, state, faults, reliability, *, phase, first_response=None):
    need(phase in ("first","repeat") and (phase == "first") == (first_response is None),
         "N02_DIRECT_PHASE_AND_FIRST_REFERENCE")
    pressure=faults.default_plan(reliability)
    public=faults.pinned_json(run,"generated-public.json")
    descriptor=faults.pinned_json(run,"network-descriptor.json")
    roster=public.get("validators",[])
    sender=run.manifest["validators"][pressure["sender_index"]]
    target=run.manifest["validators"][pressure["target_index"]]
    select=lambda operator:[row for row in roster if row.get("operator_id") == operator["operator_id"]]
    senders,targets=select(sender),select(target)
    need(len(senders) == len(targets) == 1,"N02_DIRECT_ACTUAL_PEER_ROSTER")
    sender_public,target_public=senders[0],targets[0]
    keys=[row.get("cec_public_key_hex") for row in roster]
    need(keys == [row.get("cec_public_key_hex") for row in descriptor.get("roster",[])],
         "N02_DIRECT_DESCRIPTOR_ORDER_CHANGED")
    need(len(keys) == len(set(keys)) == 9 and all(type(key) is str and HEX.fullmatch(key) for key in keys)
         and target_public.get("cec_public_key_hex") in keys
         and sender_public.get("libp2p_peer_id") != target_public.get("libp2p_peer_id")
         and sender_public.get("api_listen_address") == sender["api_address"]
         and target_public.get("api_listen_address") == target["api_address"], "N02_DIRECT_PINNED_ROSTER")
    config=faults.pinned_json(run,target["node_config"])
    need(any(row.get("peer_id") == sender_public.get("libp2p_peer_id")
             and row.get("address") == sender_public.get("listen_multiaddress") for row in config.get("routes",[])),
         "N02_DIRECT_EXISTING_ALLOWLIST")
    address=target_public.get("listen_multiaddress")
    need(type(address) is str and re.fullmatch(r"/ip4/127\.0\.0\.1/tcp/[1-9][0-9]{0,4}",address)
         and int(address.rsplit("/",1)[1]) <= 65535,"N02_DIRECT_LOOPBACK_TARGET")
    context=faults.context(run,state["payment"])
    direct=dict(phase=phase,input=dict(payment=state["payment_reference"],public_keys_hex=keys,
        target_signer_index=keys.index(target_public["cec_public_key_hex"])),
        accepted_root_hex=context["anchor_hex"],fee_atomic=context["fee"])
    if first_response is not None:direct["first_response"]=first_response
    plan=dict(schema="cec-nsr-peer-duplicate-single-plan-v1",run_id=run.manifest["run_id"],role="n02-test-only-raw-transport",
        sender_peer_id=sender_public["libp2p_peer_id"],target_peer_id=target_public["libp2p_peer_id"],
        target=dict(scope="loopback_fixture",address=address),context={key:context[key] for key in
            ("network_hex","config_hex","profile_hex")},max_frame=65536,named_cases=[],request_timeout_ms=15000,
        overall_deadline_ms=30000,drain_timeout_ms=1000,incomplete_prefix=dict(count=0,hold_ms=0,rounds=0),
        direct_duplicate=direct)
    key=run.path/"validators"/sender["operator_id"]/"transport-key.bin"
    need(key.is_file() and not key.is_symlink() and key.stat().st_mode & 0o077 == 0,"N02_DIRECT_PRIVATE_TRANSPORT_KEY")
    return plan,key,target["operator_id"]


def n02_direct_job(lab,run,evidence,*,state,faults,reliability,qualified,repository,store,auxiliary_commands,
                   phase,first_response=None):
    directory=private_directory(evidence/("duplicate-direct-"+phase),create=True)
    plan,key,target=n02_direct_plan(run,state,faults,reliability,phase=phase,first_response=first_response)
    path=directory/"plan.json";write(path,plan);plan_pin=sha(path)
    output=directory/"result.json"
    records=[row for row in run.processes() if row.get("operator") == target and row.get("kind") == "node"
             and run.check_process(row)]
    need(len(records) == 1,"N02_DIRECT_OWNED_TARGET_GENERATION")
    generation=dict(operator_id=target,boot_id=records[0]["boot_id"],pid=records[0]["pid"],start_ticks=int(records[0]["start_ticks"]))
    image=qualified["n02_pressure"];fd=faults.image_fd(repository,store,qualified,"n02_pressure")
    child=record=None
    try:
        child,record=faults.spawn(fd,["--plan",str(path),"--expected-plan-sha256",plan_pin,
            "--transport-key-file",str(key),"--output",str(output)],directory,"duplicate-"+phase,auxiliary_commands)
        code=child.wait(timeout=45)
        need(code == 0,"N02_DIRECT_SENDER_EXECUTION_FAILED")
        reaped=time.monotonic_ns()
        need(run.check_process(records[0]),"N02_DIRECT_TARGET_GENERATION_CHANGED")
        raw=faults.read_bytes(output,1024**2,private=True)
        def unique(items):
            result={}
            for key,value in items:
                need(key not in result,"N02_DIRECT_DUPLICATE_JSON_KEY");result[key]=value
            return result
        result=json.loads(raw,object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(Refused("N02_DIRECT_NONFINITE_JSON")))
        need(result.get("schema") == "cec-nsr-peer-duplicate-single-result-v1" and result.get("run_id") == run.manifest["run_id"]
             and result.get("status") == "completed" and result.get("plan_sha256") == plan_pin,
             "N02_DIRECT_RESULT_BINDING")
        invocation=dict(schema="cec-nsr-direct-peer-duplicate-invocation-v1",status="EXECUTED_QUALIFIED_REQUIRES_PAIR_ORACLE",
            phase=phase,run_id=run.manifest["run_id"],manifest_sha256=run.manifest_hash,
            sender_image_sha256=image["sha256"],sender_source_sha256=image["source_sha256"],bundle_id=image["bundle_id"],
            plan_reference=dict(path=str(path),sha256=plan_pin),plan_sha256=plan_pin,
            result_reference=dict(path=str(output),sha256=hashlib.sha256(raw).hexdigest()),
            clock_kind="CLOCK_MONOTONIC",spawn_lower_ns=record["started_ns"],
            reaped_upper_ns=reaped,receiver_generation=generation,result=result)
        write(directory/"invocation.json",invocation)
        return invocation
    finally:
        if child is not None:
            faults.terminate_owned(child)
            record.update(exit_code=child.returncode,reaped=True,finished_ns=time.monotonic_ns())
        os.close(fd)


def n02_pending_census(lab,run,evidence,*,state,faults,qualified,repository,store,auxiliary_commands,
                       stage,target,verified,floors,first_response=None,audit_before=None):
    need(not any(run.check_process(row) for row in run.processes()),"N02_PENDING_CENSUS_REQUIRES_STOPPED")
    directory=private_directory(evidence/("duplicate-census-"+stage),create=True)
    fields=dict(operators=[row["operator_id"] for row in run.manifest["validators"]],payments=[state["payment_reference"]],
        history_directory=str(run.path/verified["evidence"]),height=verified["height"],minimum_durable_sequences=floors,
        source_binding=state["pending_source_binding"],pending_stage=stage,target_operator=target)
    if first_response is not None:fields["first_response"]=first_response
    if audit_before is not None:fields["audit_before"]=audit_before
    before=faults.fingerprint(run,deadline_seconds=30)
    invocation=faults.invoke_fixture(lab,run,directory,repository=repository,store=store,images=qualified,
        commands=auxiliary_commands,action="stopped_pending_valid",output_directory=run.path/"evidence"/("nsr-duplicate-"+stage),
        fields=fields,seconds=300)
    oracle=faults.assess_pending_fixture(invocation,run,fields)
    after=faults.fingerprint(run,deadline_seconds=30)
    need(before["files"] == after["files"],"N02_PENDING_READONLY_CENSUS_CHANGED_ORIGINAL_STATE")
    write(directory/"readonly-fingerprints.json",dict(before=before,after=after,status="PASS_UNCHANGED"))
    return dict(invocation=invocation,oracle=oracle,fields=fields)


STOPPED_CAPTURE_SCOPE = "Stopped public native history only; strict native observer and genuine CEC replay/census remain required"


def require_stopped_capture(run, verified, faults):
    need(not any(run.check_process(row) for row in run.processes()), "STOPPED_ORACLE_REQUIRES_STOPPED")
    need(type(verified) is dict and verified.get("status") == "PASS" and verified.get("validators") == 9
         and verified.get("scope") == "STRICT_STOPPED_PUBLIC_REPLAY; UNCHANGED_CEC_CENSUS_REQUIRED",
         "STOPPED_ORACLE_CAPTURE_REQUIRED")
    reference = verified.get("capture_reference")
    need(type(reference) is dict and set(reference) == {"path", "sha256"}
         and type(reference["sha256"]) is str and HEX.fullmatch(reference["sha256"]),
         "STOPPED_ORACLE_CAPTURE_REFERENCE")
    directory = within(run.path, run.path/verified["evidence"])
    need(directory.parent == run.path/"evidence" and directory.name.startswith("nsr-stopped-history-")
         and Path(reference["path"]) == directory/"capture.json"
         and faults.digest(Path(reference["path"]), 64*1024**2) == reference["sha256"],
         "STOPPED_ORACLE_CAPTURE_PIN")
    receipt = faults.read_json(Path(reference["path"]), 64*1024**2)
    need(receipt.get("schema") == "cec-nsr-stopped-history-capture-v1"
         and receipt.get("status") == "CAPTURED_PUBLIC_HISTORY_NOT_REPLAY_VERIFIED"
         and receipt.get("run_id") == run.manifest["run_id"]
         and receipt.get("manifest_sha256") == run.manifest_hash
         and receipt.get("engine_genesis_sha256") == run.manifest["engine_genesis_sha256"]
         and receipt.get("blockstore_read_only_unchanged") is True
         and receipt.get("captured_height") == verified.get("height"),
         "STOPPED_ORACLE_CAPTURE_BINDING")
    return verified


def n02_stopped_minimum_head(run, endpoint):
    durable_floors(run, endpoint)  # complete original-generation endpoint, all nine operators
    heads = [row["health"].get("height") for row in endpoint["nodes"]]
    need(all(integer(height, 1, 4096) for height in heads), "STOPPED_CAPTURE_MINIMUM_HEAD_BOUND")
    return max(heads)


STOPPED_CAPTURE_SYNTHETIC_TESTS = (
    "TestNSRStoppedHistorySyntheticSignedCapture",
    "TestNSRStoppedHistorySyntheticReadOnlyAndLocks",
    "TestNSRStoppedHistorySyntheticMissingCorruptCommitAndBounds",
    "TestNSRStoppedHistorySyntheticHeadConvergence",
    "TestNSRStoppedHistorySyntheticMetadataRestoreRefused",
    "TestNSRStoppedHistorySyntheticCanonicalRunBinding")


def n02_capture_compiler_binding(repository, binding, pins):
    # This exact receipt chain comes from the selected immutable role producer.
    # The SDK module lives in cec-support, not in the local Go source directory.
    chain = binding.get("compiler_binding")
    need(type(chain) is dict and set(chain) == {"schema", "compile", "synthetic"}
         and chain["schema"] == "cec-nsr-stopped-history-compiler-binding-v1",
         "STOPPED_CAPTURE_COMPILER_BINDING_REQUIRED")
    records = {}
    for phase in ("compile", "synthetic"):
        pair = chain[phase]
        need(type(pair) is dict and set(pair) == {"command", "result"}, "STOPPED_CAPTURE_COMPILER_PAIR")
        for kind in ("command", "result"):
            ref = pair[kind]
            need(type(ref) is dict and set(ref) == {"path", "sha256"}
                 and type(ref["path"]) is str and type(ref["sha256"]) is str
                 and HEX.fullmatch(ref["sha256"]), "STOPPED_CAPTURE_COMPILER_REFERENCE")
            path = Path(ref["path"])
            path = path if path.is_absolute() else repository/path
            need(path.resolve(strict=True) == path and not path.is_symlink()
                 and path.stat().st_uid == os.getuid() and path.is_file()
                 and path.stat().st_size <= 4*1024**2 and sha(path) == ref["sha256"],
                 "STOPPED_CAPTURE_COMPILER_RECEIPT_CHANGED")
            records[phase, kind] = read(path)
            need(type(records[phase, kind]) is dict, "STOPPED_CAPTURE_COMPILER_RECORD_TYPE")
            need(sha(path) == ref["sha256"], "STOPPED_CAPTURE_COMPILER_RECEIPT_CHANGED")
    command, result = records["compile", "command"], records["compile", "result"]
    test_command, test = records["synthetic", "command"], records["synthetic", "result"]
    need(command.get("schema") == "cec-nsr-stopped-history-go-build-command-v1"
         and result.get("schema") == "cec-nsr-stopped-history-go-build-result-v1"
         and type(result.get("exit_code")) is int and result["exit_code"] == 0
         and result.get("timed_out") is False and result.get("source_pins_unchanged") is True
         and type(command.get("native_initializers")) is int and command["native_initializers"] == 0
         and type(result.get("native_initializers")) is int and result["native_initializers"] == 0,
         "STOPPED_CAPTURE_COMPILER_NOT_PASS")
    lock = read(repository/"artifacts/abci-engine-lock.json")
    need(lock.get("schema") == "cec-abci-engine-lock-v0", "STOPPED_CAPTURE_ENGINE_LOCK_SCHEMA")
    sdk = repository.parent/"cec-support/upstream/cometbft-v0.38.26-cec-reference"
    go = repository/".local/toolchains"/lock["go_toolchain"]["version"]/"go/bin/go"
    compiled = {str(repository/name):pin for name,pin in pins.items()
                if name.endswith(".go") and (not name.endswith("_test.go")
                    or name == FAULT_SOURCES["nsr_stopped_history"])}
    expected = dict(compiled)
    expected.update({str(repository/name):pins[name] for name in
                     ("scripts/engine-guard-build.py", "artifacts/abci-engine-lock.json")})
    expected.update({str(sdk/"go.mod"):lock["engine"]["go_mod_sha256"],
                     str(sdk/"go.sum"):lock["engine"]["go_sum_sha256"],
                     str(go):lock["go_toolchain"]["bin_go_sha256"]})
    need(len(compiled) == 13 and command.get("source_manifest") == expected and command.get("cwd") == str(sdk)
         and command.get("upstream_head") == lock["engine"]["commit"]
         and command.get("upstream_dirty_files") == lock["engine"]["go_source_changes"]
         and command.get("compiler_source_files") == len(compiled),
         "STOPPED_CAPTURE_SDK_SOURCE_JOIN")
    for name,pin in expected.items():
        path = Path(name)
        need(path.resolve(strict=True) == path and not path.is_symlink() and sha(path) == pin,
             "STOPPED_CAPTURE_COMPILER_SOURCE_CHANGED")
    image = result.get("compiler_artifact")
    need(type(image) is dict and set(image) == {"path", "sha256", "bytes", "target", "profile"}
         and image.get("sha256") == binding.get("sha256")
         and type(image.get("bytes")) is int and image["bytes"] == binding.get("bytes")
         and image.get("target") == "linux_amd64"
         and image.get("profile") == "pinned-go-test-mod-readonly-p2" and type(image.get("path")) is str
         and Path(image["path"]).is_absolute() and Path(image["path"]).resolve() == Path(image["path"]),
         "STOPPED_CAPTURE_COMPILER_IMAGE_JOIN")
    argv = command.get("argv")
    need(type(argv) is list and argv[:8] == [str(go), "test", "-c", "-mod=readonly", "-p", "2", "-o", image["path"]]
         and len(argv[8:]) == len(compiled) and set(argv[8:]) == set(compiled),
         "STOPPED_CAPTURE_COMPILER_ARGV")
    environment = command.get("selected_environment")
    need(type(environment) is dict and all(environment.get(key) == value for key,value in
         {"GOTOOLCHAIN":"local", "GOWORK":"off", "GOENV":"off", "GOFLAGS":"", "GOPROXY":"off", "GOMAXPROCS":"2"}.items()),
         "STOPPED_CAPTURE_COMPILER_ENVIRONMENT")
    names = test.get("top_level_tests")
    need(type(names) is list and len(names) == len(STOPPED_CAPTURE_SYNTHETIC_TESTS)
         and all(type(name) is str for name in names) and set(names) == set(STOPPED_CAPTURE_SYNTHETIC_TESTS),
         "STOPPED_CAPTURE_SYNTHETIC_TEST_CENSUS")
    need(test_command.get("schema") == "cec-nsr-stopped-history-go-synthetic-command-v1"
         and test.get("schema") == "cec-nsr-stopped-history-go-synthetic-result-v1"
         and type(test.get("exit_code")) is int and test["exit_code"] == 0 and test.get("timed_out") is False
         and test.get("image_unchanged") is True and test.get("source_unchanged") is True
         and type(test_command.get("native_initializers")) is int and test_command["native_initializers"] == 0
         and type(test.get("native_initializers")) is int and test["native_initializers"] == 0
         and test_command.get("build_result_sha256") == chain["compile"]["result"]["sha256"]
         and test_command.get("image_sha256") == binding["sha256"]
         and test_command.get("source_sha256") == binding["source_sha256"]
         and test_command.get("argv") == [image["path"], "-test.run", "^TestNSRStoppedHistorySynthetic",
             "-test.parallel", "1", "-test.count", "1", "-test.timeout", "90s", "-test.v"],
         "STOPPED_CAPTURE_SYNTHETIC_NOT_PASS")
    return chain


def n02_capture_source_pins(repository, binding):
    pins = binding.get("source_files_sha256")
    directory = repository/"tools/engine-guard"
    names = {str(path.relative_to(repository)) for path in directory.glob("*.go")}
    names |= {"scripts/engine-guard-build.py", "artifacts/abci-engine-lock.json"}
    need(type(pins) is dict and 3 <= len(names) <= 64 and names == set(pins)
         and FAULT_SOURCES["nsr_stopped_history"] in pins
         and pins[FAULT_SOURCES["nsr_stopped_history"]] == binding.get("source_sha256"),
         "STOPPED_CAPTURE_COMPLETE_SOURCE_CENSUS")
    for name, pin in pins.items():
        path = repository/name
        need(type(pin) is str and HEX.fullmatch(pin) and not path.is_symlink()
             and path.resolve(strict=True) == path and sha(path) == pin,
             "STOPPED_CAPTURE_SOURCE_CHANGED")
    n02_capture_compiler_binding(repository, binding, pins)
    return pins


def n02_assess_stopped_capture(run, output, job, receipt, faults, deadline_ns=None):
    budget = lambda: None if deadline_ns is None else n02_remaining(deadline_ns, 1)
    budget()
    need(type(receipt) is dict and set(receipt) == {
        "schema", "status", "run_id", "manifest_sha256", "capture_binary_sha256",
        "engine_genesis_sha256", "minimum_head", "captured_height", "operators", "output_bytes",
        "blockstore_read_only_unchanged", "scope"}, "STOPPED_CAPTURE_RECEIPT_SCHEMA")
    need(receipt["schema"] == "cec-nsr-stopped-history-capture-v1"
         and receipt["status"] == "CAPTURED_PUBLIC_HISTORY_NOT_REPLAY_VERIFIED"
         and all(receipt[key] == job[key] for key in ("run_id", "manifest_sha256",
             "capture_binary_sha256", "engine_genesis_sha256", "minimum_head"))
         and receipt["blockstore_read_only_unchanged"] is True and receipt["scope"] == STOPPED_CAPTURE_SCOPE,
         "STOPPED_CAPTURE_BINDING_OR_READONLY")
    height = receipt["captured_height"]
    need(integer(height, job["minimum_head"], 4096), "STOPPED_CAPTURE_HEAD_BOUND")
    operators = receipt["operators"]
    ids = [row["operator_id"] for row in run.manifest["validators"]]
    need(ids == ["v%03d" % index for index in range(9)] and type(operators) is list
         and len(operators) == 9, "STOPPED_CAPTURE_ORIGINAL_N9")
    inventory = {"capture.json"}; byte_count = 0
    for operator_id, row in zip(ids, operators):
        budget()
        need(type(row) is dict and set(row) == {"operator_id", "native_height", "blockstore_files", "files"}
             and row["operator_id"] == operator_id and type(row["native_height"]) is int and row["native_height"] == height,
             "STOPPED_CAPTURE_COMMON_ORIGINAL_HEAD")
        fingerprints = row["blockstore_files"]
        need(type(fingerprints) is dict and "." in fingerprints and "LOCK" in fingerprints
             and 2 <= len(fingerprints) <= 129, "STOPPED_CAPTURE_NATIVE_FILE_CENSUS")
        for name, fingerprint in fingerprints.items():
            need(type(name) is str and (name == "." or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name))
                 and name != ".." and type(fingerprint) is dict
                 and set(fingerprint) == {"sha256", "bytes", "mode", "uid", "device", "inode", "mtime_ns", "ctime_ns", "links"}
                 and type(fingerprint["sha256"]) is str and HEX.fullmatch(fingerprint["sha256"])
                 and all(type(fingerprint[key]) is int and fingerprint[key] >= 0 for key in
                         ("bytes", "mode", "uid", "device", "inode", "mtime_ns", "ctime_ns", "links"))
                 and fingerprint["uid"] == os.getuid() and fingerprint["bytes"] <= 256*1024**2
                 and fingerprint["mode"] <= 2**32-1 and fingerprint["links"] >= 1,
                 "STOPPED_CAPTURE_NATIVE_FINGERPRINT")
        need(fingerprints["."]["bytes"] == 0
             and fingerprints["."]["sha256"] == hashlib.sha256(b"").hexdigest(),
             "STOPPED_CAPTURE_DIRECTORY_FINGERPRINT")
        expected = {operator_id+"/"+kind+"-"+str(number)+".json"
                    for number in range(1, height+1) for kind in ("block", "commit")}
        files = row["files"]
        need(type(files) is list and len(files) == 2*height, "STOPPED_CAPTURE_COMPLETE_HISTORY")
        seen = set()
        for item in files:
            budget()
            need(type(item) is dict and set(item) == {"path", "sha256", "bytes"}
                 and type(item["path"]) is str and item["path"] in expected and item["path"] not in seen
                 and type(item["sha256"]) is str and HEX.fullmatch(item["sha256"]),
                 "STOPPED_CAPTURE_FILE_INVENTORY")
            bound = 48*1024**2 if "/block-" in item["path"] else 4*1024**2
            need(integer(item["bytes"], 1, bound), "STOPPED_CAPTURE_FILE_BOUND")
            path = within(output, output/item["path"])
            raw = faults.read_bytes(path, bound, private=True)
            need(len(raw) == item["bytes"] and hashlib.sha256(raw).hexdigest() == item["sha256"],
                 "STOPPED_CAPTURE_FILE_PIN")
            envelope = faults.read_json(path, bound)
            need(type(envelope) is dict and set(envelope) == {"jsonrpc", "id", "result"}
                 and envelope["jsonrpc"] == "2.0" and type(envelope["id"]) is int and envelope["id"] == -1
                 and type(envelope["result"]) is dict, "STOPPED_CAPTURE_RPC_ENVELOPE")
            seen.add(item["path"]); inventory.add(item["path"]); byte_count += len(raw)
            need(byte_count <= 1024**3, "STOPPED_CAPTURE_TOTAL_BOUND")
        need(seen == expected, "STOPPED_CAPTURE_COMPLETE_HISTORY")
    need(type(receipt["output_bytes"]) is int and byte_count == receipt["output_bytes"]
         and byte_count + (output/"capture.json").stat().st_size <= 1024**3,
         "STOPPED_CAPTURE_OUTPUT_BYTES")
    actual = set()
    for path in output.rglob("*"):
        budget()
        need(not path.is_symlink(), "STOPPED_CAPTURE_OUTPUT_SYMLINK")
        if path.is_dir():
            need(path.parent == output and path.name in ids, "STOPPED_CAPTURE_EXTRA_DIRECTORY")
        else:
            actual.add(str(path.relative_to(output)))
    need(actual == inventory, "STOPPED_CAPTURE_OUTPUT_EXACT_INVENTORY")
    budget()
    return height


def n02_stopped_history(lab, run, evidence, *, stage, endpoint, qualified, repository, store, faults, commands, deadline_ns=None):
    """Capture only fully stopped original stores, then strict replay all nine at discovered head."""
    need(stage in ("before_first", "after_first", "after_repeat", "warm_before", "restart_before", "post_fault"),
         "STOPPED_CAPTURE_STAGE")
    budget = lambda maximum: maximum if deadline_ns is None else n02_remaining(deadline_ns, maximum)
    budget(1)
    need(not any(run.check_process(row) for row in run.processes()), "STOPPED_CAPTURE_REQUIRES_STOPPED")
    private_directory(run.path)
    need(run.manifest.get("canonical_path") == str(run.path), "STOPPED_CAPTURE_CANONICAL_ORIGINAL_RUN")
    floor = n02_stopped_minimum_head(run, endpoint)
    manifest = run.path/"manifest.json"
    need(faults.digest(manifest, 32*1024**2) == run.manifest_hash
         and faults.read_json(manifest, 32*1024**2) == run.manifest,
         "STOPPED_CAPTURE_ORIGINAL_MANIFEST")
    role = qualified.get("nsr_stopped_history")
    need(type(role) is dict and HEX.fullmatch(role.get("sha256", ""))
         and integer(role.get("bytes"), 1, 2*1024**3), "STOPPED_CAPTURE_QUALIFIED_ROLE")
    source_pins = n02_capture_source_pins(repository, role)
    image = Path(role["path"]); obj = store.verify(role["sha256"], role["bytes"])
    need(image.is_absolute() and image.resolve(strict=True) == image and not image.is_symlink()
         and image.stat().st_uid == os.getuid() and stat.S_IMODE(image.stat().st_mode) == 0o500
         and image.stat().st_size == role["bytes"] and os.path.samestat(image.stat(), obj.stat()),
         "STOPPED_CAPTURE_IMMUTABLE_IMAGE")
    genesis = run.path/"engine-genesis.json"
    need(faults.digest(genesis, 64*1024**2) == run.manifest["engine_genesis_sha256"],
         "STOPPED_CAPTURE_ORIGINAL_GENESIS")
    output = private_directory(run.path/"evidence"/("nsr-stopped-history-"+stage), create=True)
    job_directory = private_directory(evidence/("stopped-history-job-"+stage), create=True)
    job = dict(schema="cec-nsr-stopped-history-job-v1", run=str(run.path), run_id=run.manifest["run_id"],
        manifest_sha256=run.manifest_hash, capture_binary_sha256=role["sha256"],
        engine_genesis_sha256=run.manifest["engine_genesis_sha256"], minimum_head=floor, output_directory=str(output))
    job_path = job_directory/"job.json"; write(job_path, job)
    job_reference = dict(path=str(job_path), sha256=sha(job_path))
    before = faults.fingerprint(run, deadline_seconds=budget(30))
    argv = [str(image), "-test.run=^TestNSRStoppedHistoryCapture$", "-test.count=1"]
    capture_binding = dict(role="nsr_stopped_history", image_sha256=role["sha256"],
        source_files_sha256=source_pins, compiler_binding=role["compiler_binding"], job=job_reference, argv=argv,
        environment={"CEC_NSR_STOPPED_HISTORY_JOB": str(job_path)},
        child_scope="QUALIFIED_GO_TEST_HELPER_SPAWNS_NO_CHILDREN")
    write(job_directory/"capture-command-binding.json", capture_binding)
    record = commands.run("stopped-history-"+stage, argv, budget(300),
        {"CEC_NSR_STOPPED_HISTORY_JOB": str(job_path)})
    need(record.get("exit_code") == 0 and record.get("timed_out") is False
         and type(record.get("pid")) is int and type(record.get("start_ticks")) is int
         and record.get("argv") == argv and type(record.get("finished_ns")) is int,
         "STOPPED_CAPTURE_COMMAND_FAILED")
    # Commands.run settles and reaps its Popen/session; this qualified helper
    # does not spawn children. Go-test stdout is not the authoritative receipt.
    need(sha(job_path) == job_reference["sha256"] and sha(image) == role["sha256"]
         and os.path.samestat(image.stat(), obj.stat()), "STOPPED_CAPTURE_JOB_OR_IMAGE_CHANGED")
    receipt_path = output/"capture.json"
    receipt = faults.read_json(receipt_path, 64*1024**2)
    height = n02_assess_stopped_capture(run, output, job, receipt, faults, deadline_ns=deadline_ns)
    receipt_sha256 = sha(receipt_path)
    n02_capture_source_pins(repository, role)
    need(sha(manifest) == run.manifest_hash and sha(genesis) == job["engine_genesis_sha256"],
         "STOPPED_CAPTURE_ORIGINAL_BINDING_CHANGED")
    roles = {name: dict(path=run.binary(name), sha256=run.manifest["binaries"][name]["sha256"])
             for name in ("generator", "helper")}
    summaries = []; replays = []
    for operator in run.manifest["validators"]:
        result = commands.run_replay("stopped-history-"+stage+"-"+operator["operator_id"],
            [run.binary("generator"), "__replay", str(run.path), str(output/operator["operator_id"]), str(height)],
            budget(300), roles)
        summary = result.get("value")
        need(result.get("exit_code") == 0 and result.get("timed_out") is False
             and result.get("failure_code") is None and result.get("cleanup") == "REAPED_COMPLETE_OWNED_SESSION"
             and result.get("subreaper_restoration") == "RESTORED_PRIOR"
             and type(summary) is dict and summary.get("height") == height,
             "STOPPED_CAPTURE_STRICT_REPLAY_FAILED")
        summaries.append(summary); replays.append(result)
    need(len(summaries) == 9 and all(value == summaries[0] for value in summaries),
         "STOPPED_CAPTURE_CROSS_NODE_REPLAY_DISAGREEMENT")
    # Re-authenticate captured files after observers; they cannot replace originals.
    need(sha(receipt_path) == receipt_sha256, "STOPPED_CAPTURE_RECEIPT_CHANGED")
    n02_assess_stopped_capture(run, output, job, receipt, faults, deadline_ns=deadline_ns)
    n02_capture_source_pins(repository, role)
    need(sha(manifest) == run.manifest_hash and sha(genesis) == job["engine_genesis_sha256"]
         and sha(job_path) == job_reference["sha256"], "STOPPED_CAPTURE_ORIGINAL_BINDING_CHANGED")
    after = faults.fingerprint(run, deadline_seconds=budget(30))
    need(before["files"] == after["files"], "STOPPED_CAPTURE_CHANGED_ORIGINAL_STATE")
    write(job_directory/"readonly-fingerprints.json", dict(before=before, after=after, status="PASS_UNCHANGED"))
    verified = dict(status="PASS", height=height, validators=9, verified=summaries[0], commands=replays,
        evidence=str(output.relative_to(run.path)), capture_job=job_reference,
        capture_reference=dict(path=str(receipt_path), sha256=sha(receipt_path)), capture_command=record,capture_command_binding=capture_binding,
        source_files_sha256=source_pins, scope="STRICT_STOPPED_PUBLIC_REPLAY; UNCHANGED_CEC_CENSUS_REQUIRED")
    budget(1)
    result_path = job_directory/"strict-replay-result.json"
    write(result_path, verified)
    return dict(verified, result_reference=dict(path=str(result_path), sha256=sha(result_path)))


def n02_reauthenticate_stopped_history(run, verified, *, qualified, repository, store, faults, commands, owner_role=None):
    """Recheck the actual stopped producer layout without online replay aliases."""
    require_stopped_capture(run, verified, faults)
    need(set(verified) == {"status", "height", "validators", "verified", "commands", "evidence",
         "capture_job", "capture_reference", "capture_command", "capture_command_binding",
         "source_files_sha256", "scope", "result_reference"}, "STOPPED_RECHECK_RESULT_SCHEMA")
    output = within(run.path/"evidence", run.path/verified["evidence"])
    stage = output.name.removeprefix("nsr-stopped-history-")
    need(stage in ("before_first", "after_first", "after_repeat", "warm_before", "restart_before", "post_fault"),
         "STOPPED_RECHECK_STAGE")
    command_root = private_directory(Path(commands.directory))
    need(command_root.parent.is_relative_to(run.path/"evidence"), "STOPPED_RECHECK_COMMAND_ROOT")
    job_directory = private_directory(command_root.parent/("stopped-history-job-"+stage))
    def pinned(reference, expected, maximum):
        need(type(reference) is dict and set(reference) == {"path", "sha256"}
             and type(reference.get("path")) is str and Path(reference["path"]) == expected,
             "STOPPED_RECHECK_REFERENCE_PATH")
        raw = faults.pending_pin(run, reference, maximum)
        value = read(expected, maximum)
        need(faults.digest(expected, maximum) == reference["sha256"], "STOPPED_RECHECK_REFERENCE_CHANGED")
        return value
    stored = pinned(verified["result_reference"], job_directory/"strict-replay-result.json", 64*1024**2)
    need(stored == {key:value for key,value in verified.items() if key != "result_reference"},
         "STOPPED_RECHECK_RESULT_PROJECTION")
    need(run.manifest.get("canonical_path") == str(run.path)
         and faults.digest(run.path/"manifest.json", 32*1024**2) == run.manifest_hash
         and faults.read_json(run.path/"manifest.json", 32*1024**2) == run.manifest
         and faults.digest(run.path/"engine-genesis.json", 64*1024**2) == run.manifest["engine_genesis_sha256"],
         "STOPPED_RECHECK_ORIGINAL_CONTEXT")
    def image(role):
        need(type(role) is dict and type(role.get("path")) is str
             and type(role.get("sha256")) is str and HEX.fullmatch(role["sha256"])
             and integer(role.get("bytes"), 1, 2*1024**3), "STOPPED_RECHECK_IMAGE_ROLE")
        path = Path(role["path"]); obj = store.verify(role["sha256"], role["bytes"])
        need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink()
             and path.stat().st_uid == os.getuid() and stat.S_IMODE(path.stat().st_mode) == 0o500
             and path.stat().st_size == role["bytes"] and os.path.samestat(path.stat(), obj.stat()),
             "STOPPED_RECHECK_IMMUTABLE_IMAGE")
        return path
    role = qualified.get("nsr_stopped_history"); capture_image = image(role)
    need(type(owner_role) is dict and type(owner_role.get("sha256")) is str
         and HEX.fullmatch(owner_role["sha256"]), "STOPPED_RECHECK_OWNER_ROLE")
    owner = dict(owner_role, path=str(store.object(owner_role["sha256"]))); image(owner)
    pins = n02_capture_source_pins(repository, role)
    need(verified["source_files_sha256"] == pins, "STOPPED_RECHECK_SOURCE_PINS")
    job = pinned(verified["capture_job"], job_directory/"job.json", 1024**2)
    need(type(job) is dict and set(job) == {"schema", "run", "run_id", "manifest_sha256",
         "capture_binary_sha256", "engine_genesis_sha256", "minimum_head", "output_directory"}
         and job["schema"] == "cec-nsr-stopped-history-job-v1" and job["run"] == str(run.path)
         and job["run_id"] == run.manifest["run_id"] and job["manifest_sha256"] == run.manifest_hash
         and job["capture_binary_sha256"] == role["sha256"]
         and job["engine_genesis_sha256"] == run.manifest["engine_genesis_sha256"]
         and integer(job["minimum_head"], 1, 4096) and job["output_directory"] == str(output),
         "STOPPED_RECHECK_JOB_BINDING")
    receipt = pinned(verified["capture_reference"], output/"capture.json", 64*1024**2)
    height = n02_assess_stopped_capture(run, output, job, receipt, faults)
    need(type(verified["height"]) is int and verified["height"] == height, "STOPPED_RECHECK_HEIGHT")
    argv = [str(capture_image), "-test.run=^TestNSRStoppedHistoryCapture$", "-test.count=1"]
    binding = dict(role="nsr_stopped_history", image_sha256=role["sha256"],
        source_files_sha256=pins, compiler_binding=role["compiler_binding"], job=verified["capture_job"],
        argv=argv, environment={"CEC_NSR_STOPPED_HISTORY_JOB": str(job_directory/"job.json")},
        child_scope="QUALIFIED_GO_TEST_HELPER_SPAWNS_NO_CHILDREN")
    need(verified["capture_command_binding"] == binding
         and read(job_directory/"capture-command-binding.json", 4*1024**2) == binding,
         "STOPPED_RECHECK_CAPTURE_COMMAND_BINDING")
    capture = verified["capture_command"]
    need(type(capture) is dict and capture.get("argv") == argv
         and type(capture.get("exit_code")) is int and capture["exit_code"] == 0 and capture.get("timed_out") is False
         and type(capture.get("pid")) is int and capture["pid"] > 0
         and type(capture.get("start_ticks")) is int and capture["start_ticks"] >= 0
         and type(capture.get("finished_ns")) is int
         and read(command_root/("stopped-history-"+stage)/"command.json", 4*1024**2) == capture,
         "STOPPED_RECHECK_CAPTURE_COMMAND")
    roles = {name:dict(path=run.binary(name), sha256=run.manifest["binaries"][name]["sha256"])
             for name in ("generator", "helper")}
    for item in roles.values():
        path = Path(item["path"])
        need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink()
             and path.stat().st_uid == os.getuid() and stat.S_IMODE(path.stat().st_mode) == 0o500
             and faults.digest(path) == item["sha256"], "STOPPED_RECHECK_REPLAY_IMAGE")
    replays = verified["commands"]
    need(type(replays) is list and len(replays) == 9, "STOPPED_RECHECK_N9_COMMANDS")
    for operator, record in zip(run.manifest["validators"], replays):
        label = "stopped-history-"+stage+"-"+operator["operator_id"]
        directory = private_directory(command_root/label)
        need(type(record) is dict and record.get("label") == label and record.get("argv") == [
             roles["generator"]["path"], "__replay", str(run.path), str(output/operator["operator_id"]), str(height)]
             and record.get("image_roles") == roles and record.get("owner_source_sha256") == owner["sha256"]
             and record.get("image_inodes") == {name:[Path(item["path"]).stat().st_dev,Path(item["path"]).stat().st_ino]
                 for name,item in roles.items()}
             and type(record.get("exit_code")) is int and record["exit_code"] == 0 and record.get("timed_out") is False
             and record.get("failure_code") is None and record.get("cleanup") == "REAPED_COMPLETE_OWNED_SESSION"
             and record.get("subreaper_restoration") == "RESTORED_PRIOR", "STOPPED_RECHECK_REPLAY_COMMAND")
        # finish_replay writes command.json before run_replay finally appends
        # restoration to its returned record. The separate sidecar binds it.
        need(read(directory/"command.json", 4*1024**2) == {key:value for key,value in record.items()
                 if key != "subreaper_restoration"}, "STOPPED_RECHECK_COMMAND_PROJECTION")
        restoration = read(directory/"subreaper-restoration.json", 1024**2)
        need(type(restoration) is dict and set(restoration) == {"status", "prior"}
             and restoration["status"] == "RESTORED_PRIOR" and type(restoration["prior"]) is int
             and restoration["prior"] in (0, 1), "STOPPED_RECHECK_RESTORATION")
        for stream in ("stdout", "stderr"):
            raw = faults.read_bytes(directory/stream, 1024**2, private=True)
            need(type(record.get(stream+"_bytes")) is int and record[stream+"_bytes"] == len(raw)
                 and record.get(stream+"_sha256") == hashlib.sha256(raw).hexdigest(), "STOPPED_RECHECK_STREAM_PIN")
        summary = read(directory/"stdout", 1024**2)
        need(type(summary) is dict and summary == record.get("value") == verified["verified"]
             and summary.get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
             and type(summary.get("height")) is int and summary["height"] == height
             and type(summary.get("verified_blocks")) is int and summary["verified_blocks"] == height
             and summary.get("engine_genesis_sha256") == job["engine_genesis_sha256"],
             "STOPPED_RECHECK_SUMMARY")
    # Full inventory/pins are checked again after reading every observer record.
    n02_assess_stopped_capture(run, output, job, receipt, faults)
    need(faults.digest(Path(verified["result_reference"]["path"]), 64*1024**2) == verified["result_reference"]["sha256"],
         "STOPPED_RECHECK_RESULT_CHANGED")
    return verified


def n02_duplicate_history(lab,run,evidence,*,state,faults,reliability,helper,qualified,repository,store,
                          auxiliary_commands,resource_sampler,commands):
    """Three stopped original-state snapshots and exactly two bounded peer jobs."""
    _,_,target=n02_direct_plan(run,state,faults,reliability,phase="first")
    snapshots={};captured_replays={};first=repeat=None;phase_metrics=None;metrics_refs=[]
    try:
        for stage in ("before_first","after_first","after_repeat"):
            phase_metrics=Metrics(lab,run,helper,evidence/("duplicate-"+stage+"-metrics.jsonl"),resource_sampler)
            phase_metrics.start()
            endpoint=require_endpoint(phase_metrics.capture("duplicate_"+stage+"_live_final"))
            floors=durable_floors(run,endpoint)
            phase_metrics.stop()
            metrics_refs.append(dict(path=str(phase_metrics.path),sha256=sha(phase_metrics.path)))
            need(run.stop().get("status") == "STOPPED","N02_PENDING_ORIGINAL_STATE_STOP_FAILED")
            verified=n02_stopped_history(lab,run,evidence,stage=stage,endpoint=endpoint,qualified=qualified,
                repository=repository,store=store,faults=faults,commands=commands)
            captured_replays[stage]=verified["result_reference"]
            snapshots[stage]=n02_pending_census(lab,run,evidence,state=state,faults=faults,qualified=qualified,
                repository=repository,store=store,auxiliary_commands=auxiliary_commands,stage=stage,target=target,
                verified=verified,floors=floors,first_response=None if first is None else first["result_reference"],
                audit_before=snapshots["after_first"]["invocation"]["raw_reference"] if stage == "after_repeat" else None)
            need(run.start().get("ready") is True,"N02_DUPLICATE_ORIGINAL_STATE_RESTART_FAILED")
            phase_metrics=None
            if stage == "before_first":
                first=n02_direct_job(lab,run,evidence,state=state,faults=faults,reliability=reliability,qualified=qualified,
                    repository=repository,store=store,auxiliary_commands=auxiliary_commands,phase="first")
            elif stage == "after_first":
                repeat=n02_direct_job(lab,run,evidence,state=state,faults=faults,reliability=reliability,qualified=qualified,
                    repository=repository,store=store,auxiliary_commands=auxiliary_commands,phase="repeat",first_response=first["result_reference"])
        pair_fields=dict(payments=[state["payment_reference"]],target_operator=target,
            sender_source_sha256=qualified["n02_pressure"]["source_sha256"],sender_image_sha256=qualified["n02_pressure"]["sha256"],
            bundle_id=qualified["n02_pressure"]["bundle_id"])
        pair=faults.assess_direct_duplicate_pair(first,repeat,run,pair_fields)
        need(snapshots["after_repeat"]["oracle"].get("retention_verified") is True,
             "N02_PRECHECKPOINT_DUPLICATE_RETENTION_NOT_PROVEN")
        need(pair["tx_id_hex"] == state["tx_id_hex"],"N02_PENDING_PAIR_EXACT_TX")
        for stage in ("after_first","after_repeat"):
            data=snapshots[stage]["oracle"]["data"]
            target_rows=[row for row in data["operators"] if row["operator_id"] == target]
            need(data["tx_id_hex"] == pair["tx_id_hex"]
                 and data["payment_sha256"] == state["payment_reference"]["sha256"]
                 and data["first_vote_sha256"] == pair["vote_sha256"]
                 and data["first_response_sha256"] == first["result_reference"]["sha256"]
                 and data["target_operator"] == target and len(target_rows) == 1
                 and target_rows[0]["signer_index"] == pair["signer_index"],
                 "N02_PENDING_NATIVE_VOTE_PAIR_JOIN")
        state.update(duplicate_rows=pair["rows"],duplicate_pair=pair,
            duplicate_pair_envelope=dict(first_invocation=first,repeat_invocation=repeat,fields=pair_fields),
            duplicate_history_status="PASS_PRECHECKPOINT_DUPLICATE_HISTORY_PRESERVED",
            duplicate_history_references={stage:value["invocation"]["raw_reference"] for stage,value in snapshots.items()},
            duplicate_setup_metrics_references=metrics_refs,duplicate_stopped_replay_references=captured_replays)
        write(evidence/"n02-duplicate-precheckpoint.json",dict(status=state["duplicate_history_status"],
            references=state["duplicate_history_references"],pair=pair,metrics_references=metrics_refs,stopped_replay_references=captured_replays))
    finally:
        if phase_metrics is not None:
            phase_metrics.stop()


def n02_prepare(lab, run, evidence, *, plan, faults, qualified, repository, store, auxiliary_commands):
    directory = private_directory(evidence/"pressure-prepare", create=True)
    fields = dict(sender_wallet="pressure-s", recipient_wallet="pressure-r", allocation_atomic=101, amount_atomic=100)
    invocation = faults.invoke_fixture(lab, run, directory, repository=repository, store=store,
        images=qualified, commands=auxiliary_commands, action="pressure_prepare",
        output_directory=run.path/"evidence/nsr-pressure-prepared", fields=fields,
        seconds=min(600, plan["preparation_deadline_seconds"]))
    prepared = faults.assess_pressure_prepared(invocation, run, fields)
    packet = faults.read_bytes(Path(prepared["payment"]["path"]), LIMITS["max_transaction_bytes"], private=True)
    need(hashlib.sha256(packet).hexdigest() == prepared["payment"]["sha256"], "N02_PREPARED_PACKET_CHANGED")
    pending_binding=n02_source_binding(run,qualified,directory)
    return dict(prepared=invocation, prepared_fields=fields, payment=packet, pending_source_binding=pending_binding,
                payment_reference=prepared["payment"], original_request=prepared["original_request"],
                tx_id_hex=prepared["tx_id_hex"],
                population=n02_population_plan(plan), duplicate_history_status="NOT_RUN")


def n02_stopped_valid(lab, run, evidence, *, faults, qualified, repository, store, auxiliary_commands,
                      tag, payment_ref, original_receipts, rejected_receipts, verified, floors,
                      source_binding, deadline_ns=None):
    need(not any(run.check_process(row) for row in run.processes()), "N02_VALID_CENSUS_REQUIRES_STOPPED")
    require_stopped_capture(run, verified, faults)
    budget = lambda maximum: maximum if deadline_ns is None else n02_remaining(deadline_ns, maximum)
    directory = private_directory(evidence/tag, create=True)
    before = faults.fingerprint(run, deadline_seconds=budget(20))
    fields = dict(operators=[row["operator_id"] for row in run.manifest["validators"]], payments=[payment_ref],
        original_receipts=original_receipts, rejected_receipts=rejected_receipts, source_binding=source_binding,
        history_directory=str(run.path/verified["evidence"]), height=verified["height"], minimum_durable_sequences=floors)
    invocation = faults.invoke_fixture(lab, run, directory, repository=repository, store=store, images=qualified,
        commands=auxiliary_commands, action="stopped_valid", output_directory=run.path/"evidence"/("nsr-"+tag),
        fields=fields, seconds=budget(90))
    qualified_result = faults.assess_valid_fixture(invocation, run, fields)
    after = faults.fingerprint(run, deadline_seconds=budget(20))
    need(before["files"] == after["files"], "N02_READONLY_VALID_CENSUS_CHANGED_ORIGINAL_STATE")
    write(directory/"readonly-fingerprints.json", dict(before=before, after=after, status="PASS_UNCHANGED"))
    return dict(invocation=invocation, fields=fields, oracle=qualified_result)



def n02_start_events(run, directory):
    """Opt in all nine maintained node streams without changing Run ownership."""
    prior=os.environ.get("CEC_NSR_NODE_EVENTS_DIRECTORY")
    try:
        os.environ["CEC_NSR_NODE_EVENTS_DIRECTORY"]=str(directory)
        return run.start()
    finally:
        if prior is None:os.environ.pop("CEC_NSR_NODE_EVENTS_DIRECTORY",None)
        else:os.environ["CEC_NSR_NODE_EVENTS_DIRECTORY"]=prior


def n02_warm_baseline(lab, run, evidence, *, state, faults, reliability, helper, metrics, ready,
                      qualified, repository, store, auxiliary_commands, driver_alive, commands):
    deadline = n02_ready_deadline(ready)
    payment = warmup_payment(lab, run, evidence, faults, reliability)
    tx = reliability.transaction_id(payment)
    receipt, observed = faults.fetch_receipt(lab, run, 1, tx, reliability)
    need(observed == payment and tx != state["tx_id_hex"], "N02_WARMUP_DUPLICATE_DISJOINT_BYTES")
    directory = private_directory(evidence/"pressure-original-packets", create=True)
    payment_ref = n02_packet_reference(faults, directory/"warm-payment.bin", payment, LIMITS["max_transaction_bytes"])
    receipt_ref = n02_packet_reference(faults, directory/"warm-receipt.bin", receipt, LIMITS["max_frame_bytes"]-83)
    binding = n02_source_binding(run, qualified, directory)
    n02_remaining(deadline, 30);need(driver_alive(), "N02_DRIVER_EXIT_BEFORE_BASELINE")
    endpoint = require_endpoint(metrics.capture("warm_baseline_live_final"));floors=durable_floors(run, endpoint)
    metrics.stop();need(run.stop().get("status") == "STOPPED", "N02_WARM_BASELINE_STOP_FAILED")
    verified = n02_stopped_history(lab, run, evidence, stage="warm_before", endpoint=endpoint,
        qualified=qualified, repository=repository, store=store, faults=faults, commands=commands,
        deadline_ns=deadline)
    baseline = n02_stopped_valid(lab, run, evidence, faults=faults, qualified=qualified,
        repository=repository, store=store, auxiliary_commands=auxiliary_commands, tag="warm-before",
        payment_ref=payment_ref, original_receipts=[receipt_ref], rejected_receipts=[], verified=verified,
        floors=floors, source_binding=binding, deadline_ns=deadline)
    need(driver_alive(), "N02_DRIVER_EXIT_DURING_BASELINE");n02_remaining(deadline, 30)
    mutation_path = Path(baseline["invocation"]["raw_reference"]["path"]).parent/"mutated-reserve-signature-receipt.bin"
    pressure_plan = faults.default_plan(reliability)
    inputs = faults.genuine_pressure_inputs(state["prepared"], baseline["invocation"], run,
        prepared_fields=state["prepared_fields"], warm_fields=baseline["fields"], original_receipt=receipt,
        reliability=reliability, mutation_path=mutation_path, pressure=pressure_plan)
    # The two actual duplicate offers already ran in their own stopped-state
    # capture scenario. Do not offer them a third/fourth time in this session.
    inputs["peer_probe_inputs"].pop("valid_duplicate")
    event_dir = private_directory(run.path/"evidence/nsr-node-events", create=True)
    need(n02_start_events(run,event_dir).get("ready") is True,
         "N02_ORIGINAL_STATE_RESTART_FAILED")
    n02_remaining(deadline, 30);need(driver_alive(), "N02_DRIVER_EXIT_BEFORE_ATTACK_RESTART")
    state.update(warm_payment=payment,warm_tx=tx,warm_payment_reference=payment_ref,warm_receipt_reference=receipt_ref,
        source_binding=binding,warm_before=baseline,inputs=inputs,ready_deadline_ns=deadline,
        setup_metrics_reference=dict(path=str(metrics.path),sha256=sha(metrics.path)),
        setup_endpoint=endpoint,warm_stopped_replay_reference=verified["result_reference"],
        node_event_stream_scope="ALL_NINE_MAINTAINED_NODES_TARGET_OPERATOR_JOINED")
    return state


def n02_cold_capture(lab, run, evidence, *, state, faults, reliability, metrics, trace, pressure_result):
    target_index = pressure_result["plan"]["target_index"]
    operator = run.manifest["validators"][target_index]
    records = run.processes()
    live = [row for row in records if row.get("kind") == "node" and row.get("operator") == operator["operator_id"]
            and run.check_process(row)]
    need(len(live) == 1, "N02_COLD_EXACT_TARGET_GENERATION")
    before = metrics.one(target_index, operator, records)
    after = metrics.one(target_index, operator, records)
    events = faults.capture_cold_receiver_events(run, live[0], before, after)
    write(evidence/"n02-receiver-event-census.json", events)
    attempts=[];selected=None
    for action in trace.get("actions", []):
        tx=action.get("tx_id_hex");prepared=action.get("prepared") or {}
        need(type(tx) is str and HEX.fullmatch(tx), "N02_ORDINARY_COLD_TX_ID")
        receipt,payment=faults.fetch_receipt(lab,run,target_index,tx,reliability)
        packet_pin=hashlib.sha256(payment).hexdigest()
        need(prepared.get("sha256") == packet_pin and prepared.get("bytes") == len(payment)
             and tx == reliability.transaction_id(payment), "N02_ORDINARY_COLD_PREPARED_PACKET_BINDING")
        try:
            selected=faults.assess_cold_receiver_admission(pressure_result,run=run,
                node_image_sha256=run.manifest["binaries"]["node"]["sha256"],tx=tx,packet_sha256=packet_pin,
                generation=events["receiver_generation"],events=events)
        except faults.Failure as error:
            attempts.append(dict(tx_id_hex=tx,status="NOT_SELECTED",failure_code=str(error)))
        else:
            attempts.append(dict(tx_id_hex=tx,status=selected["status"]));break
    write(evidence/"n02-receiver-cold-selection.json",dict(attempts=attempts,selected=selected))
    need(selected is not None, "N02_GENUINE_RECEIVER_COLD_JOB_NOT_OBSERVED")
    return selected


def n02_complete_auxiliary(lab,run,evidence,*,state,faults,reliability,commands,helper):
    need(state.get("duplicate_history_status") == "PASS_PRECHECKPOINT_DUPLICATE_HISTORY_PRESERVED",
         "N02_PRECHECKPOINT_DUPLICATE_HISTORY_REQUIRED")
    pair=state["duplicate_pair_envelope"]
    strict=faults.assess_direct_duplicate_pair(run=run,**pair)
    need(strict["tx_id_hex"] == state["tx_id_hex"], "N02_DUPLICATE_EXACT_PREPARED_TX")
    directory=private_directory(evidence/"duplicate-completion",create=True)
    pipeline=faults.complete_prepared_payment(lab,run,directory,commands=commands,reliability=reliability,
        payment=state["payment"],recipient_wallet="pressure-r",amount_atomic=100,
        original_request=state["original_request"],duplicate_pair=pair)
    receipt,observed=faults.fetch_receipt(lab,run,2,state["tx_id_hex"],reliability)
    need(observed == state["payment"], "N02_DUPLICATE_COMPLETION_BYTES_CHANGED")
    receipt_ref=n02_packet_reference(faults,directory/"completed-receipt.bin",receipt,LIMITS["max_frame_bytes"]-83)
    verified=helper.verify_after_measurement(lab,run,{})
    exact=signed_entry_count(run,helper,verified,state["payment_reference"]["sha256"],faults=faults,reliability=reliability)
    state.update(completed_receipt_reference=receipt_ref,completion=pipeline,completion_exact_once=exact)
    return verified


def n02_final_censuses(lab,run,evidence,*,state,faults,qualified,repository,store,auxiliary_commands,verified,floors):
    warm=n02_stopped_valid(lab,run,evidence,faults=faults,qualified=qualified,repository=repository,store=store,
        auxiliary_commands=auxiliary_commands,tag="warm-after",payment_ref=state["warm_payment_reference"],
        original_receipts=[state["warm_receipt_reference"]],rejected_receipts=[state["inputs"]["peer_probe_inputs"]["invalid_receipt"]],
        verified=verified,floors=floors,source_binding=state["source_binding"])
    preservation=faults.assess_preserved_valid_rows(state["warm_before"]["invocation"]["data"],warm["invocation"]["data"],
        run=run,tx=state["warm_tx"],mutation_pin=state["inputs"]["mutation"],exact_once=warm["invocation"]["data"]["exact_once"])
    duplicate=n02_stopped_valid(lab,run,evidence,faults=faults,qualified=qualified,repository=repository,store=store,
        auxiliary_commands=auxiliary_commands,tag="duplicate-final",payment_ref=state["payment_reference"],
        original_receipts=[state["completed_receipt_reference"]],rejected_receipts=[],verified=verified,floors=floors,
        source_binding=state["source_binding"])
    return dict(status="PASS_WARM_RECEIPT_PRESERVATION_AND_DUPLICATE_FINAL_EXACT_ONCE",
        warm_preservation=preservation,duplicate_history=state["duplicate_history_status"],
        duplicate_exact_once=duplicate["invocation"]["data"]["exact_once"],
        warm_after_reference=warm["invocation"]["raw_reference"],duplicate_final_reference=duplicate["invocation"]["raw_reference"])


def stop_signal(number, _frame):
    raise Refused("OWNED_RUN_INTERRUPTED")


def worker(args):
    repository, store, selected, auxiliary, lab, plan, run_path, opportunity = preflight(args)
    os.environ["CEC_LAB_REPOSITORY"] = str(repository)
    os.environ["CEC_ARTIFACT_STORE"] = str(store.root)
    os.environ["CEC_P1_METRICS"] = "1"
    namespace = os.stat("/proc/self/ns/net")
    parent_namespace = os.environ.get("CEC_NSR_PARENT_NETNS")
    need(parent_namespace is not None and parent_namespace != f"{namespace.st_dev}:{namespace.st_ino}",
         "OWNED_ISOLATED_NETWORK_REQUIRED")
    helper = module(store.object(auxiliary["roles"]["p1_harness"]["sha256"]), "nsr_runtime_helpers")
    accounting = module(store.object(auxiliary["roles"]["nsr_accounting"]["sha256"]), "nsr_accounting")
    exporter = module(store.object(auxiliary["roles"]["nsr_export"]["sha256"]), "nsr_export")
    resource_sampler = module(store.object(auxiliary["roles"]["nsr_resources"]["sha256"]), "nsr_resources")
    reconciler = module(store.object(auxiliary["roles"]["nsr_reconcile"]["sha256"]), "nsr_reconcile")
    helper.namespace_setup(repository)
    signal.signal(signal.SIGTERM, stop_signal); signal.signal(signal.SIGINT, stop_signal)
    ledger = Ledger(repository / ".local/nsr-v1/attempts.json")
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repository, text=True).strip()
    identity = dict(plan_sha256=sha(Path(args.plan)), artifact_build=args.artifact_build,
                    auxiliary_build=args.auxiliary_build, source_head=source)
    if plan["stage"] == "formal":
        identity["campaign_plan_sha256"] = args.campaign_plan_sha256
    input_path = run_path.with_name(run_path.name + "-network-plan.json")
    write(input_path, network_plan(plan))
    result = dict(schema="cec-nsr-native-result-v1", status="RUNNING", logical_id=plan["logical_id"],
                  stage=plan["stage"], mode=plan["mode"], population=plan["population"],
                  planned=plan["count"], completed_unique=None, **identity,
                  host_preflight=opportunity, timers=None, endpoints_complete=False,
                  cleanup="NOT_RUN", owned_survivors=None, phase="INITIALIZATION",
                  privacy_status="NOT_RUN", value_checks="NOT_RUN")
    result.update(formal_cell=plan["cell"], pressure_discovery=plan.get("pressure_discovery", False),
                  pressure_accounting=None, pressure_classification=None, resources=None,
                  resource_profile=plan.get("resource_profile", "production"))
    if plan["cell"] == "F5" or plan.get("pressure_discovery", False):
        need(accounting.PRESSURE_DECLARATION_SHA256 == PRESSURE_DECLARATION_SHA256,
            "PRESSURE_CLASSIFIER_DECLARATION_PIN")
        result["pressure_policy"] = opportunity["pressure_policy"]
    run = metrics = commands = evidence = handle = attempt_id = None
    verified = population = blocks = images = None
    pressure = pressure_result = warm_payment = conflict = before_conflict = None
    pressure_contract = None
    pressure_state = None
    faults = reliability = qualified = None
    auxiliary_commands, restart_endpoints = [], []
    final = None; native_stopped = False
    try:
        initialization = argparse.Namespace(input=str(input_path), run_dir=str(run_path),
            artifact_store=store.root, artifact_build=args.artifact_build,
            engine_guard_candidate=Path(args.engine_guard_candidate), native_peer_proxies=False,
            engine=None, helper=None, node=None, wallet=None, generator=None)
        original = lab.command
        def bounded(argv, log, timeout, workers=2):
            return original(argv, log, plan["initialization_deadline_seconds"] if "__generate" in argv else timeout, workers)
        lab.command = bounded
        attempt_id = ledger.start(plan, identity, run_path)
        result["attempt_id"] = attempt_id
        initialized = time.monotonic_ns()
        result["initialization_resources"] = initialize_with_resources(
            lambda: lab.initialize(initialization), resource_sampler,
            run_path.with_name(run_path.name+"-initialization-resources.jsonl"))
        result["initialization_elapsed_ns"] = time.monotonic_ns() - initialized
        run = lab.Run(run_path); result["timers"] = check_timers(run, resources_for(plan))
        result["phase"] = "WORKLOAD_SETUP"
        evidence = private_directory(run.path / "evidence/nsr", create=True)
        write(evidence / "run-plan.json", plan)
        write(evidence / "auxiliary-build.json", auxiliary)
        images, qualified = materialize_auxiliary(repository, store, selected, auxiliary, evidence,
                                                   args.auxiliary_build, plan["faults"])
        if plan["faults"]:
            faults = module(images["nsr_faults"], "nsr_native_faults")
            reliability = module(images["nsr_reliability"], "nsr_native_reliability")
        commands = Commands(evidence / "commands", repository)
        if "N02" in plan["faults"]:
            pressure_state=n02_prepare(lab,run,evidence,plan=plan,faults=faults,qualified=qualified,
                repository=repository,store=store,auxiliary_commands=auxiliary_commands)
            result["n02_genuine_population"]=pressure_state["population"]
            result["n02_prepared_reference"]=pressure_state["prepared"]["raw_reference"]
        role, workload = workload_plan(run, plan, evidence, commands)
        ready_path = evidence / "trace/preoffer-ready.json"
        release_path = evidence / "trace/preoffer-release.json"
        if "CONFLICT" in plan["faults"]:
            conflict = run_conflict_setup(lab, run, evidence, faults=faults, reliability=reliability,
                commands=commands, auxiliary_commands=auxiliary_commands, qualified=qualified,
                repository=repository, store=store)
            result["conflict_auxiliary"] = conflict
        else:
            run.start()
        if pressure_state is not None:
            n02_duplicate_history(lab,run,evidence,state=pressure_state,faults=faults,reliability=reliability,
                helper=helper,qualified=qualified,repository=repository,store=store,
                auxiliary_commands=auxiliary_commands,resource_sampler=resource_sampler,commands=commands)
            result["n02_duplicate_history"]=dict(status=pressure_state["duplicate_history_status"],
                references=pressure_state["duplicate_history_references"],
                direct_peer_offers=2,scope="PRECHECKPOINT_BEFORE_MALFORMED_SESSION",stopped_replay_references=pressure_state["duplicate_stopped_replay_references"])
        metrics = Metrics(lab, run, helper, evidence / "metrics.jsonl", resource_sampler,
                          metric_acquisition=opportunity.get("formal_metric_acquisition")); metrics.start()
        handle = commands.launch("pipeline", [str(images[role]), "--plan", str(workload)],
            {"CEC_NSR_PREOFFER_READY": str(ready_path), "CEC_NSR_PREOFFER_RELEASE": str(release_path)})
        initial_driver = process_sample(handle[0].pid)
        need(initial_driver is not None, "DRIVER_START_RESOURCE_GENERATION")
        metrics.driver_handle = handle[0]
        metrics.driver_generation = dict(pid=handle[0].pid, start_ticks=initial_driver["start_ticks"])
        setup_deadline = time.monotonic() + plan["preparation_deadline_seconds"] + plan["action_deadline_seconds"] + 300
        while not ready_path.exists() and commands.poll(handle) is None and time.monotonic() < setup_deadline:
            need(not metrics.failures, "METRIC_RESOURCE_SAMPLING_FAILED")
            time.sleep(0.2)
        need(ready_path.exists() and commands.poll(handle) is None, "PIPELINE_SETUP_OR_BARRIER_FAILED")
        result["phase"] = "PREOFFER"
        ready = read(ready_path)
        reference_path = workload if role == "nsr_sequential" else evidence / "reference-plan.json"
        need(ready["run_id"] == run.manifest["run_id"]
             and ready["reference_plan_sha256"] == sha(reference_path)
             and ready["phase"] == "SETUP_COMPLETE", "PREOFFER_IDENTITY")
        if "N02" in plan["faults"]:
            need(integer(ready.get("wait_limit_seconds"), 300, 300), "N02_FINITE_PROOF_BARRIER_REQUIRED")
            n02_warm_baseline(lab,run,evidence,state=pressure_state,faults=faults,reliability=reliability,
                helper=helper,metrics=metrics,ready=ready,qualified=qualified,repository=repository,store=store,
                auxiliary_commands=auxiliary_commands,driver_alive=lambda:commands.poll(handle) is None,commands=commands)
            # Setup and processing use separate exact node/engine generations.
            metrics=Metrics(lab,run,helper,evidence/"attack-metrics.jsonl",resource_sampler);metrics.start()
            metrics.driver_handle=handle[0];metrics.driver_generation=dict(pid=handle[0].pid,start_ticks=initial_driver["start_ticks"])
            result["n02_setup_metrics_reference"]=pressure_state["setup_metrics_reference"]
            result["n02_pre_attack_generator_scope"]="SETUP_INSIDE_DECLARED_MIXED_RESOURCE_INTERVAL; NATIVE_COUNTER_BASELINE_PRECEDES_SENDER_LAUNCH"
            warm_payment=pressure_state["warm_payment"]
            pressure_contract = faults.pressure_contract(run, profile=("small"
                if plan.get("resource_profile") == "small-boundary" else "production"))
            write(evidence/"pressure-contract.json", pressure_contract)
            # This boundary precedes any malformed peer/HTTP sender launch.
            preoffer=require_endpoint(metrics.capture("preoffer_before_attack"))
            attack_dir = private_directory(evidence/"n02-pressure", create=True)
            attack_plan=faults.default_plan(reliability);attack_plan["generator_seconds"]=n02_remaining(pressure_state["ready_deadline_ns"],30)
            pressure = faults.begin_pressure(lab, run, qualified, auxiliary_commands, attack_dir,
                reliability=reliability, store=store, honest_payment=warm_payment,plan=attack_plan,
                peer_probe_inputs=pressure_state["inputs"]["peer_probe_inputs"])
            gate_pressure(pressure, lambda: commands.poll(handle) is None,
                          seconds=n02_remaining(pressure_state["ready_deadline_ns"],20))
            n02_remaining(pressure_state["ready_deadline_ns"],1)
        else:
            preoffer = metrics.capture("preoffer")
        need(preoffer["complete"], "PREOFFER_COUNTERS_INCOMPLETE")
        driver_preoffer = process_sample(handle[0].pid)
        need(driver_preoffer is not None, "DRIVER_PREOFFER_RESOURCE_ENDPOINT")
        write(evidence / "driver-preoffer.json", driver_preoffer)
        if pressure_state is not None:
            n02_remaining(pressure_state["ready_deadline_ns"],1)
            need(commands.poll(handle) is None,"N02_DRIVER_EXIT_BEFORE_RELEASE")
        write(release_path, dict(run_id=ready["run_id"], reference_plan_sha256=ready["reference_plan_sha256"]))
        result["phase"] = "MEASURE"
        processing_deadline = time.monotonic() + (plan["count"] * plan["action_deadline_seconds"]
                              + plan["drain_seconds"] if plan["population"] == "CHAIN" else plan["offered_interval_ms"] / 1000
                              + plan["drain_seconds"]) + 120
        while commands.poll(handle) is None and time.monotonic() < processing_deadline:
            need(not metrics.failures, "METRIC_RESOURCE_SAMPLING_FAILED")
            time.sleep(0.2)
        timed_out = handle[0].returncode is None
        command = commands.finish(handle, timed_out); handle = None
        metrics.driver_handle = None
        result["pipeline_command"] = {key: command.get(key) for key in ("exit_code", "timed_out", "started_ns",
                 "finished_ns", "inclusive_user_cpu_ns", "inclusive_system_cpu_ns", "max_rss_bytes")}
        trace = read(evidence / "trace/trace.json", 1024**3)
        need(trace.get("run_id") == run.manifest["run_id"]
             and trace.get("run_manifest_sha256") == run.manifest_hash, "MEASURED_TRACE_RUN_IDENTITY")
        if plan["population"] != "CHAIN" and (plan["stage"] in ("formal", "discovery")
                                               or plan.get("batch_observation", False)):
            # Keep observing the declared fixed interval even after an early
            # successful driver exit; later state cannot upgrade timed outcomes.
            bridge = pressure_clock_bridge(trace, sha(evidence/"trace/trace.json"))
            end = bridge["host_upper_ns"] + trace["global_drain_deadline_ns"]-trace["arrival_start_ns"]
            started_wait = time.monotonic_ns()
            while time.monotonic_ns() < end:
                need(not metrics.failures, "METRIC_RESOURCE_SAMPLING_FAILED")
                time.sleep(min(0.2, max(0, (end-time.monotonic_ns())/SECOND)))
            result["fixed_cutoff_wait_ns"] = time.monotonic_ns()-started_wait
            result["fixed_cutoff_host_ns"] = end
        cutoff = metrics.capture("postdrain")
        drain_path = evidence / "trace/drain.json"
        population = accounting.action_population(trace, plan["count"],
            drain=read(drain_path, 1024**3) if drain_path.exists() else None,
            trace_sha256=sha(evidence / "trace/trace.json"))
        write(evidence / "population.json", population)
        result["completed_unique"] = population["completed_unique"]
        result["terminal_populations"] = population["terminal_populations"]
        if plan["population"] == "CHAIN":
            serial = trace.get("bounds", {}).get("serial_measurement", {})
            bridge = trace.get("clock_bridge", {})
            need(trace.get("schema") == "cec-wallet-end-to-end-trace-v2"
                 and trace.get("bounds", {}).get("plan_sha256") == sha(reference_path)
                 and trace.get("bounds", {}).get("action_deadlines_seconds") == [plan["action_deadline_seconds"]] * plan["count"]
                 and all(type(value) is int for value in trace["bounds"]["action_deadlines_seconds"])
                 and serial.get("completion_bound_seconds") == plan["count"] * plan["action_deadline_seconds"]
                 and serial.get("generation", {}).get("pid") == driver_preoffer["pid"]
                 and serial.get("generation", {}).get("start_ticks") == driver_preoffer["start_ticks"]
                 and bridge.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                 and bridge.get("time_namespace_inode") == os.stat("/proc/self/ns/time").st_ino,
                 "SERIAL_MEASUREMENT_SOURCE_IDENTITY")
            result["serial_completion_cutoff_host_upper_ns"] = (bridge["monotonic_after_ns"]
                - bridge["rust_relative_marker_ns"] + serial["completion_cutoff_ns"])
            need(integer(result["serial_completion_cutoff_host_upper_ns"], 0, 2**64-1), "SERIAL_HOST_CUTOFF_BOUND")
            result["cutoff_clock_scope"] = "declared whole serial completion bound caps every action; separate original-target drain cannot upgrade outcomes"
        else:
            result["cutoff_clock_scope"] = "driver action deadlines and fixed arrival/drain cutoff; post-run replay never increases timed success"
        need(command["exit_code"] == 0 and not command["timed_out"], "PIPELINE_EXECUTION_FAILED")
        if pressure is not None:
            need(population["completed_unique"] == plan["count"], "N02_HONEST_COLD_PROGRESS_INCOMPLETE")
            pressure_result = pressure.finish(honest_dispatch_ns=dispatch_clock_brackets(trace))
            warm_id = reliability.transaction_id(warm_payment)
            need(all(row.get("tx_id_hex") is not None and row["tx_id_hex"] != warm_id
                     for row in population["actions"]), "N02_FRESH_HONEST_TRANSACTION_REQUIRED")
            bridge = trace["clock_bridge"]
            progress = faults.assess_honest_progress(pressure_result, trace,
                expected_honest=plan["count"], drain_deadline_ns=bridge["monotonic_before_ns"]
                    -bridge["rust_relative_marker_ns"]+trace["global_drain_deadline_ns"])
            write(evidence/"n02-honest-progress.json", progress)
            result["n02_pressure"] = dict(status=pressure_result["status"],
                overlap=pressure_result["overlap"], honest_completed_unique=population["completed_unique"],
                peer_proof_scope=pressure_result["peer_proof_scope"], stopped_invalid="NOT_RUN",
                malformed_session_peer_offers=156,direct_duplicate_peer_offers=2,total_scenario_peer_offers=158,
                duplicate_under_attack="NOT_CLAIMED_PREPRESSURE_DIRECT_SCHEDULE")
            cold=n02_cold_capture(lab,run,evidence,state=pressure_state,faults=faults,reliability=reliability,
                metrics=metrics,trace=trace,pressure_result=pressure_result)
            result["n02_pressure"]["receiver_cold"]=cold
        result["phase"] = "REPLAY"
        verification_wait = {}
        verified = helper.verify_after_measurement(lab, run, verification_wait)
        write(evidence / "replay.json", verified)
        result["verified_height"] = verified["height"]
        blocks = collect_native_blocks(run, helper, verified["height"])
        # Preserve raw block associations privately; export occupancy alone.
        write(evidence / "blocks.json", blocks)
        final = metrics.capture("final")
        deltas = accounting.endpoint_counter_deltas(preoffer, final,
                                      last_checkpoint_height=verified["height"])
        write(evidence / "counter-deltas.json", deltas)
        result["counter_status"] = "PASS" if deltas["complete"] else "INCOMPLETE"
        result["endpoints_complete"] = all(endpoint["complete"] for endpoint in metrics.endpoints)
        need(result["endpoints_complete"] and cutoff["complete"], "FINAL_COUNTERS_INCOMPLETE")
        need(deltas["complete"], "REQUIRED_COUNTER_DELTAS_INCOMPLETE")
        need(all((row["health"] or {}).get("height", -1) >= verified["height"] for row in final["nodes"]),
             "FINAL_ENDPOINT_BEFORE_LAST_CHECKPOINT")
        result["verified_replay"] = "PASS"
        result["value_checks"] = economic_checks(plan, verified, blocks)
        result["resource_scope"] = "generation-bound owned worker/native/driver group and descendants; sampled PSS sharing caveats, per-role RSS, metadata-only disk/history series; startup/proof preparation and timed processing remain separate"
        result["driver_preoffer_cpu_ns"] = round(SECOND * (
             driver_preoffer["user_ticks"] + driver_preoffer["system_ticks"]
             + driver_preoffer["waited_children_user_ticks"] + driver_preoffer["waited_children_system_ticks"])
             / os.sysconf("SC_CLK_TCK"))
        result["driver_whole_cpu_ns"] = command["inclusive_user_cpu_ns"] + command["inclusive_system_cpu_ns"]
        result["driver_processing_cpu_ns"] = max(0, result["driver_whole_cpu_ns"] - result["driver_preoffer_cpu_ns"])
        result["largest_native_checkpoint_count"] = max((row.get("transactions", row.get("tx_count", 0))
                                                        for row in blocks), default=0)
        if pressure_contract is not None:
            receiver = faults.assess_native_pressure(pressure_result, contract=pressure_contract,
                baseline=preoffer, final=final, samples=metric_samples(metrics.path))
            write(evidence/"n02-receiver-bounds.json", receiver)
            result["n02_pressure"].update(receiver_bounds_status=receiver["status"],
                                          honest_progress_status=progress["status"])
        is_pressure = plan["cell"] == "F5" or plan.get("pressure_discovery", False)
        if is_pressure or plan.get("batch_observation", False):
            observations = reconciler.reconcile(run, plan=plan, population=population,
                trace_sha256=sha(evidence/"trace/trace.json"), plan_sha256=identity["plan_sha256"],
                reference=read(reference_path), verified=verified, commands=commands,
                evidence=evidence/"post-cutoff", deadline_seconds=plan["post_query_deadline_seconds"])
            result["batch_observation"] = dict(status="PASS_COMPLETE_OBSERVATION_CENSUS",
                planned=observations["planned"],
                present_receipts=sum(row["receipt"]["state"] == "PRESENT" for row in observations["observations"]),
                present_checkpoints=sum(row["checkpoint"]["state"] == "PRESENT" for row in observations["observations"]),
                present_spendability=sum(row["spendability"]["state"] == "PRESENT" for row in observations["observations"]))
            if plan.get("batch_observation", False):
                required = ("present_checkpoints", "present_spendability") + (
                    ("present_receipts",) if plan["mode"] == "cec" else ())
                need(all(result["batch_observation"][key] == plan["count"] for key in required),
                     "BATCH_GENUINE_OBSERVATIONS_INCOMPLETE")
        if is_pressure:
            samples = metric_samples(metrics.path)
            pressure_accounting = accounting.pressure_experiment_accounting(population, observations,
                samples, original_trace_sha256=sha(evidence/"trace/trace.json"),
                run_manifest_sha256=run.manifest_hash, plan_sha256=identity["plan_sha256"],
                clock_bridge=pressure_clock_bridge(trace, sha(evidence/"trace/trace.json")))
            write(evidence/"pressure-accounting.json", pressure_accounting)
            result["pressure_accounting"] = pressure_accounting
            classification = accounting.classify_pressure_experiment(pressure_accounting, trace, samples,
                declaration_sha256=result["pressure_policy"]["declaration"]["sha256"])
            write(evidence/"pressure-classification.json", classification)
            result["pressure_classification"] = classification
            result["pressure_generator_interval_ns"] = trace["bounds"]["spacing_ns"]
            # Experiment-accounting PASS is separate from pressure selection.
            # Unknown/limited/stable observations remain accurately labeled;
            # only the reviewed V3 discovery builder can select a common pair.
        positive = not is_pressure
        need(not positive or population["completed_unique"] == plan["count"], "ORDINARY_PAYMENTS_INCOMPLETE")
        result["auxiliary_scope"] = "Auxiliary payments are excluded from the preserved ordinary payment population. N02 hostile work shares the declared mixed preoffer-to-final interval; later loss and restart generations have separate endpoints."
        if pressure_state is not None:
            verified=n02_complete_auxiliary(lab,run,evidence,state=pressure_state,faults=faults,
                reliability=reliability,commands=commands,helper=helper)
            result["n02_pressure"]["duplicate_completion"]=pressure_state["completion"]
            result["n02_pressure"]["duplicate_exact_once"]=pressure_state["completion_exact_once"]
            final=require_endpoint(metrics.capture("post_duplicate_final"))
        if "COLLECTOR_LOSS" in plan["faults"]:
            loss_dir = private_directory(evidence/"collector-loss", create=True)
            result["collector_loss"] = faults.collector_loss(lab, run, loss_dir, commands=commands,
                reliability=reliability, helpers=helper, sender_wallet="loss-s", recipient_wallet="loss-r", amount_atomic=30,
                generation_finished=lambda phase: require_endpoint(metrics.capture(phase)),
                generation_started=lambda phase: require_endpoint(metrics.capture(phase)))
            result["collector_loss"]["global_precheckpoint_lifecycle_acceptance"] = "NOT_PROVEN"
            verified = helper.verify_after_measurement(lab, run, {})
            result["collector_loss"]["exact_once"] = signed_entry_count(run, helper, verified,
                result["collector_loss"]["exact_payment_sha256"], faults=faults, reliability=reliability)
            _, loss_payment = faults.fetch_receipt(lab, run, 1,
                result["collector_loss"]["tx_id_hex"], reliability)
            authentication = faults.authenticate_loss_survivor_prefixes(run, loss_dir,
                result["collector_loss"], commands=commands, reliability=reliability, payment=loss_payment,
                expected_source_bindings={role:auxiliary["roles"][role]["sha256"]
                                          for role in ("nsr_faults", "nsr_harness")})
            need(authentication.get("status") == "PASS_EIGHT_STRICT_CAPTURED_PREFIXES"
                 and authentication.get("global_commit_formation_order") == "NOT_PROVEN"
                 and authentication.get("retry_phase") == "AFTER_CHECKPOINT",
                 "COLLECTOR_LOSS_AUTHENTICATION_SCOPE_CHANGED")
            result["collector_loss"]["captured_prefix_authentication"] = authentication
            result["collector_loss"]["status"] = "PASS_OBSERVED_PREFIX_LOSS_RETRIEVAL_POSTCHECKPOINT_RETRY"
            final = require_endpoint(metrics.capture("post_loss_final"))
        floors = durable_floors(run, final)
        if "RESTART" in plan["faults"]:
            restart_dir = private_directory(evidence/"original-restart", create=True)
            def before_restart(replay):
                nonlocal before_conflict
                if conflict is None:
                    return {"status":"NOT_APPLICABLE"}
                stopped_replay = n02_stopped_history(lab, run, evidence, stage="restart_before", endpoint=final,
                    qualified=qualified, repository=repository, store=store, faults=faults, commands=commands)
                before_conflict = run_conflict_audit(lab, run, evidence, faults=faults, qualified=qualified,
                    repository=repository, store=store, auxiliary_commands=auxiliary_commands,
                    seeded_reference=conflict["seeded_reference"], verified=stopped_replay, floors=floors)
                result["conflict_pre_restart_stopped_replay"] = stopped_replay["result_reference"]
                return {"status":"PASS", "raw_reference":before_conflict["raw_reference"]}
            if conflict is not None:
                metrics.stop()  # join sampler before helper's actual original-state stop/capture
            restart = faults.restart_original_state(lab, run, restart_dir, helpers=helper, end_stopped=False,
                generation_started=lambda: restart_endpoints.append(require_endpoint(metrics.capture("restart_baseline"))),
                generation_finished=lambda: restart_endpoints.append(require_endpoint(metrics.capture("restart_final"))),
                stopped_before_restart=before_restart if conflict is not None else None)
            verified = restart["after"]; final = restart_endpoints[-1]
            floors = durable_floors(run, final)
            need(all(row["health"]["height"] >= verified["height"] for row in final["nodes"]),
                 "RESTART_FINAL_COUNTERS_BEFORE_SIGNED_HEAD")
            result["restart"] = dict(status=restart["status"], equivalence=restart["equivalence"])
            new_deltas = accounting.endpoint_counter_deltas(restart_endpoints[0], final,
                last_checkpoint_height=verified["height"])
            need(new_deltas["complete"], "RESTART_GENERATION_COUNTERS_INCOMPLETE")
            write(evidence/"restart-counter-deltas.json", new_deltas)
        if plan["faults"]:
            auxiliary_blocks = collect_native_blocks(run, helper, verified["height"])
            write(evidence/"auxiliary-blocks.json", auxiliary_blocks)
            result["auxiliary_verified_height"] = verified["height"]
            result["auxiliary_value_checks"] = economic_checks(plan, verified, auxiliary_blocks)
            if pressure_state is not None:
                actual=result["auxiliary_value_checks"];declared=pressure_state["population"]
                need(actual["committed_unique_entries"] == declared["expected_total_unique"]
                     and int(actual["burned_atomic"]) == declared["expected_total_fees_atomic"]
                     and int(actual["issued_atomic"]) == declared["expected_issued_atomic"],
                     "N02_GENUINE_TOTAL_DENOMINATOR_OR_VALUE_MISMATCH")
            metrics.stop()
            need(run.stop().get("status") == "STOPPED", "FAULT_STOPPED_ORACLE_REQUIRES_STOP")
            native_stopped = True
            if pressure_state is not None or conflict is not None:
                # Timed replay, blocks and value checks above remain their own
                # measured prefix. Exact-head fixture inputs use a fresh stopped
                # capture after all auxiliary offers/restarts have terminated.
                verified = n02_stopped_history(lab, run, evidence, stage="post_fault", endpoint=final,
                    qualified=qualified, repository=repository, store=store, faults=faults, commands=commands)
                result["stopped_oracle_replay_reference"] = verified["result_reference"]
                result["stopped_oracle_verified_height"] = verified["height"]
            if pressure_state is not None:
                result["n02_pressure"]["valid_receipt_and_duplicate_oracles"]=n02_final_censuses(
                    lab,run,evidence,state=pressure_state,faults=faults,qualified=qualified,repository=repository,
                    store=store,auxiliary_commands=auxiliary_commands,verified=verified,floors=floors)
            if conflict is not None:
                after_conflict = run_conflict_audit(lab, run, evidence, faults=faults, qualified=qualified,
                    repository=repository, store=store, auxiliary_commands=auxiliary_commands,
                    seeded_reference=conflict["seeded_reference"], verified=verified, floors=floors, before=before_conflict)
                result["conflict_retention"] = dict(status="PASS_POST_RESTART_RETAINED_LOCKS",
                    raw_reference=after_conflict["raw_reference"], unique_winner_payments=1,
                    independent_replay_winner_inclusions=after_conflict["summary"]["native_winner_inclusions"])
            if pressure_result is not None:
                bad_proof = faults.read_bytes(evidence/"n02-pressure/invalid-proof.bin", 10000, private=True)
                invalid = dict(payment=bad_proof, report=read(evidence/"n02-pressure/invalid-proof-report.json"),
                    qualified_role={key:qualified["a4_malformed_proof"][key] for key in ("sha256","source_sha256","bundle_id")})
                bodies, ids = reliability.prepare_cases(pressure_result["http"]["plan"], warm_payment, invalid)
                packets = {kind:base64.b64decode(reliability.document(bodies[kind])["payment_b64"], validate=True) for kind in ids}
                if pressure_state is not None:
                    need(not {pressure_state["warm_tx"],pressure_state["tx_id_hex"]} & set(ids.values()),
                         "N02_VALID_PAYMENT_ID_IN_ZERO_ROW_ORACLE")
                invalid_dir = private_directory(evidence/"stopped-invalid", create=True)
                safety = faults.stopped_invalid(lab, run, invalid_dir, repository=repository, store=store,
                    images=qualified, commands=auxiliary_commands, reliability=reliability, helpers=helper,
                    phase=pressure_result["http"], invalid_payments=packets, verified_replay=verified,
                    minimum_durable_sequences=floors, output_directory=run.path/"evidence/nsr-invalid-oracle",
                    stopped_replay_authenticator=lambda value:n02_reauthenticate_stopped_history(run, value,
                        qualified=qualified, repository=repository, store=store, faults=faults, commands=commands,
                        owner_role=auxiliary["roles"]["nsr_harness"]))
                result["n02_pressure"]["stopped_invalid"] = safety["status"]
        result["status"] = "PASS"
    except Exception as error:
        result.update(status="FAIL", failure_code=safe_failure(error))
    finally:
        # A second terminal signal cannot interrupt signing-state cleanup.
        signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.signal(signal.SIGINT, signal.SIG_IGN)
        if pressure is not None:
            try:
                pressure.close()
            except Exception:
                result.update(status="FAIL", attacker_cleanup="INCOMPLETE")
        if evidence is not None:
            try:
                write(evidence/"auxiliary-commands.json", auxiliary_commands)
            except Exception:
                result.update(status="FAIL", auxiliary_command_capture="INCOMPLETE")
        if handle is not None and commands is not None:
            try:
                commands.finish(handle)
            except Exception:
                result.update(status="FAIL", failure_code="PIPELINE_CLEANUP_FAILED")
        if commands is not None:
            for active in list(commands.active):
                try:
                    commands.finish(active)
                except Exception:
                    result.update(status="FAIL", failure_code="PIPELINE_CLEANUP_FAILED")
        if metrics is not None:
            close_metrics(metrics, result, native_stopped=native_stopped or run is None)
        if run is not None:
            try:
                stopped = run.stop()
                result["cleanup"] = stopped["status"]
                result["owned_survivors"] = sum(run.check_process(row) for row in run.processes())
                need(result["owned_survivors"] == 0, "OWNED_NATIVE_SURVIVOR")
            except Exception:
                result.update(status="FAIL", cleanup="FAIL")
        else:
            result["cleanup"] = "NATIVE_NOT_STARTED"
        if evidence is not None and run is not None and commands is not None \
                and verified is not None and result["cleanup"] == "STOPPED" \
                and result["owned_survivors"] == 0:
            try:
                result["phase"] = "PRIVACY"
                exported = exporter.prepare_export(run, result, population, metrics.endpoints,
                                                  blocks, evidence, accounting=accounting)
                stopped_driver = lambda: handle is None and all(
                    type(record.get("exit_code")) is int for record in commands.records)
                scan = exporter.prepare_scan(run, verified, Path(exported["candidate_directory"]),
                                             evidence, requests_directory=evidence / "requests",
                                             require_stopped=stopped_driver)
                soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                requested = max(soft, scan["required_nofile"])
                need(requested <= hard, "SCAN_PROCESS_FD_HARD_LIMIT")
                resource.setrlimit(resource.RLIMIT_NOFILE, (requested, hard))
                scanned = commands.run("privacy-scan", [str(images["nsr_privacy"]),
                                       str(scan["plan_path"])], 7200)
                need(scanned["exit_code"] == 0 and not scanned["timed_out"], "STOPPED_PRIVACY_SCAN_FAILED")
                scan_result = read(scan["output_file"], 4 * 1024**2)
                need(scan_result.get("status") == "PASS", "PRIVACY_SCAN_ASSERTIONS_FAILED")
                exporter.verify_unchanged(run, scan["snapshot"], require_stopped=stopped_driver)
                result["privacy_status"] = "PASS"
                result["privacy_export"] = {key: exported.get(key) for key in
                                           ("candidate_directory", "candidate_files")}
                result["private_history_unchanged"] = "PASS"
                result["phase"] = "TERMINAL"
            except Exception as error:
                result.update(status="FAIL", privacy_status="FAIL", failure_code=safe_failure(error))
            # Irreversible retained damaged lineage is the final probe, after
            # all wallet, scanner and signing-state checks have terminated.
            if "MISSING_HISTORY" in plan["faults"] and result["status"] == "PASS":
                try:
                    refusal_dir = private_directory(evidence/"missing-history", create=True)
                    result["missing_history"] = faults.missing_native_history_refusal(
                        lab, run, refusal_dir, commands=commands)
                except Exception as error:
                    result.update(status="FAIL", missing_history={"status":"FAIL_RETAINED"},
                                  failure_code=safe_failure(error))
        destination = evidence if evidence is not None else run_path.parent
        result_path = destination / ("result.json" if evidence is not None else run_path.name + "-result.json")
        write(result_path, result)
        if attempt_id is not None:
            ledger.finish(attempt_id, {**result, "result_sha256": sha(result_path)})
    print(json.dumps({key: result.get(key) for key in ("status", "attempt_id", "completed_unique", "cleanup", "failure_code")}))
    return 0 if result["status"] == "PASS" else 1


def fallback_commands(run):
    """Signal only recorded direct child sessions with original image/generation."""
    directory = run / "evidence/nsr/commands"
    if not directory.exists():
        return
    entries = list(directory.iterdir())
    need(len(entries) <= 4096, "OWNED_COMMAND_CENSUS_BOUND")
    for entry in entries:
        need(entry.is_dir() and not entry.is_symlink(), "OWNED_COMMAND_PATH")
        if (entry / "command.json").exists():
            continue
        active = entry / "active.json"
        if not active.is_file():
            continue
        record = read(active, 64 * 1024)
        sample = process_sample(record["pid"])
        if sample is None:
            continue
        need(record.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
             and sample["start_ticks"] == record.get("start_ticks"), "OWNED_COMMAND_GENERATION")
        image = Path(record["argv"][0])
        need(image.is_relative_to(run) and not image.is_symlink(), "OWNED_COMMAND_IMAGE_SCOPE")
        expected, actual = image.stat(), Path(f"/proc/{record['pid']}/exe").stat()
        need((expected.st_dev, expected.st_ino) == (actual.st_dev, actual.st_ino)
             and os.getpgid(record["pid"]) == record["pid"], "OWNED_COMMAND_IMAGE_IDENTITY")
        os.killpg(record["pid"], signal.SIGTERM)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and process_sample(record["pid"]) is not None:
            time.sleep(0.1)
        still = process_sample(record["pid"])
        if still is not None:
            need(still["start_ticks"] == record["start_ticks"], "OWNED_COMMAND_GENERATION")
            os.killpg(record["pid"], signal.SIGKILL)


def supervise_worker(command, environment, timeout, *, cleanup_grace_seconds=60):
    """Latch cancellation across spawn and let the owned worker clean up."""
    process = None
    cancelled = False
    previous = {}
    def cancel(_number, _frame):
        nonlocal cancelled
        cancelled = True
        if process is not None and process.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                process.terminate()
    try:
        for number in (signal.SIGINT, signal.SIGTERM):
            previous[number] = signal.signal(number, cancel)
        process = subprocess.Popen(command, env=environment, start_new_session=True)
        if cancelled:
            cancel(None, None)
        deadline = time.monotonic() + timeout
        while not cancelled:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                code = process.wait(timeout=min(0.25, remaining))
                return 1 if cancelled else code
            except subprocess.TimeoutExpired:
                continue
        return 1
    finally:
        for number in previous:
            signal.signal(number, signal.SIG_IGN)
        try:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=cleanup_grace_seconds)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("preflight", "run"):
        command = commands.add_parser(name)
        for flag in ("repository", "plan", "run-dir", "artifact-build", "auxiliary-build",
                     "engine-guard-candidate"):
            command.add_argument("--" + flag, required=True)
        command.add_argument("--campaign-plan-sha256")
        if name == "run":
            command.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(); os.umask(0o077)
    try:
        if args.command == "preflight":
            *_, plan, run, observed = preflight(args)
            print(json.dumps(dict(status="PASS", state_created=False,
                                  population=plan["population"], count=plan["count"], host=observed)))
            return 0
        if args.worker:
            return worker(args)
        repository, store, _, auxiliary, lab, plan, run, _ = preflight(args)
        namespace = os.stat("/proc/self/ns/net")
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
               "CEC_NSR_PARENT_NETNS": f"{namespace.st_dev}:{namespace.st_ino}"}
        command = ["unshare", "--user", "--map-current-user", "--keep-caps", "--net",
                   sys.executable, "-B", str(store.object(auxiliary["roles"]["nsr_harness"]["sha256"])),
                   *sys.argv[1:], "--worker"]
        code = None
        runtime = plan["count"] * plan["action_deadline_seconds"] + plan["drain_seconds"] if plan["population"] == "CHAIN" \
            else plan["offered_interval_ms"] / 1000 + plan["drain_seconds"]
        timeout = plan["initialization_deadline_seconds"] + plan["preparation_deadline_seconds"] \
            + plan["action_deadline_seconds"] + runtime + 12000
        try:
            code = supervise_worker(command, env, timeout)
            return code
        finally:
            if code != 0 and (run / "manifest.json").is_file():
                try:
                    fallback_commands(run)
                finally:
                    owned = lab.Run(run)
                    owned.stop()
                    need(not any(owned.check_process(row) for row in owned.processes()), "OWNED_NATIVE_SURVIVOR")
    except (Refused, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        code = str(error) if isinstance(error, Refused) else type(error).__name__
        print(json.dumps(dict(status="FAIL", failure_code=code)))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
