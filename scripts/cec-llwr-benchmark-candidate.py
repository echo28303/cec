#!/usr/bin/env python3
"""B1 healthy n9: explicit preparation, one bounded run, retained evidence.

Never initialize a network. The primary prospectively charges and initializes
one exact plan. Preparation allocates every address before any runtime writer.
Execution uses the actual persistent Rust producer, including genuine held M4
proofs. Native replay is the monetary oracle; late effects never promote timing.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import ctypes
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import contextlib
import fcntl
import math
import threading
from pathlib import Path
import re
import signal
import stat
import statistics
import subprocess
import sys
import time
import tomllib

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve(strict=True)
SCHEMA = "cec-llwr-runtime-healthy-plan-v1"
ROLE = "llwr_runtime_benchmark"
M4_RESOURCES = "cec-llwr-m4-preparation-resources-v1"
RELEASE_PROFILE = "CEC-LLWR-M4-ISSUER12-CAPACITY64-V1"
RELEASE_SCHEMA = "cec-llwr-runtime-bulk-plan-v1"
RELEASE_PROFILE14 = "CEC-LLWR-M4-ISSUER14-CAPACITY64-V2"
RELEASE_SCHEMA14 = "cec-llwr-runtime-bulk-plan-v2"
RELEASE_PROFILE_V3 = "CEC-LLWR-M4-ISSUER13-CAPACITY64-V3"
RELEASE_SCHEMA_V3 = "cec-llwr-runtime-bulk-plan-v3"
TIMING_POLICY = "completion-observation-v1"
RELEASE_SCHEMA_OBSERVATION = "cec-llwr-runtime-bulk-plan-v4"
CAPACITY_CELL = "M4_CAPACITY"
CAPACITY_PHASE_SECONDS = 2836
DRIVER = "crates/cec-wallet/examples/llwr_runtime_benchmark.rs"
DESCRIPTOR = "crates/cec-lab/examples/llwr_descriptor_preflight.rs"
# Prospective whole-run allowance includes cold preparation and signed census.
# Per-action, preparation, offer and drain windows remain independently fixed.
WHOLE, CLEANUP = 14400, 150
FINAL_VERIFY, FINAL_CENSUS, FINAL_PUBLICATION = 1800, 1200, 30
WORKLOAD_SECONDS = WHOLE - FINAL_VERIFY - FINAL_CENSUS - CLEANUP - FINAL_PUBLICATION
FROZEN = {
    "scripts/cec-llwr-benchmark.py": "b2e2923a9a014a4da1975697337270c317aaf8f0c15a99b5532d890faaf44256",
    "scripts/cec-llwr-baseline-continuation.py": "d36f65b6087d867c97791aca95b41b0b1f45f86f01f64a096d0a60d11037d107",
}
HELPERS = ("scripts/cec-lab", "scripts/cec_artifacts.py", "scripts/cec-nsr.py", "scripts/cec_llwr_m4_observation.py", "scripts/cec_llwr_m4_completion.py",
           "scripts/cec-p1-native.py", "scripts/cec-contention-recovery.py", "scripts/cec-net-exec.py",
           "scripts/cec-scenarios.py", "tools/engine-observer/main.go",
           "artifacts/crypto-profile.json", "artifacts/crypto-lock.json", "artifacts/verification-key.bin",
           "artifacts/abci-observer-lock.json", "artifacts/abci-engine-lock.json",
           "scripts/cec_llwr_healthy_grant.py", "scripts/cec_llwr_prefix.py",
           "scripts/cec-llwr-owned-supervisor.py", "scripts/cec-llwr-two-payment-pilot.py",
           "scripts/cec_resource_policy.py")
HEALTHY_PROFILE = "LLWR-HEALTHY-M1M5-COMPLETION"
TERMINALS = ("PASS", "LATE", "FAIL", "NOT_DISPATCHED", "UNKNOWN", "NOT_RUN")
HEX = re.compile(r"[0-9a-f]{64}")
SAFE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(relative, name):
    if relative in FROZEN and digest(ROOT / relative) != FROZEN[relative]:
        raise RuntimeError("FROZEN_HELPER_CHANGED")
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / relative))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


b = load("scripts/cec-llwr-benchmark.py", "llwr_candidate_baseline")
k = load("scripts/cec-llwr-baseline-continuation.py", "llwr_candidate_continuation")
need, Refused, encoded = b.need, b.Refused, b.encoded
rp = load("scripts/cec_resource_policy.py", "llwr_candidate_resource_policy")


def read(path, maximum=4 * 1024**2):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, "BOUNDED_REGULAR_INPUT")
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "INPUT_BYTE_BOUND")
    return json.loads(raw, object_pairs_hook=b.pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("NONFINITE_JSON")))


def private(path, directory=False):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "CANONICAL_PRIVATE_PATH")
    info = path.lstat()
    need((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "OWNER_PRIVATE_PATH")
    return path


def planned_path(path):
    path = Path(path).absolute()
    need(path != ROOT / ".local" and path.is_relative_to(ROOT / ".local")
         and path.parent.resolve(strict=True) == path.parent, "CANONICAL_IGNORED_PATH")
    return path


def atomic(path, value, replace=False):
    """Publish complete fsynced JSON; never expose partially written markers."""
    path = Path(path)
    temporary = path.parent / ("." + path.name + f".{os.getpid()}.new")
    b.write_new(temporary, value)
    try:
        if replace:
            need(not path.is_symlink(), "REPLACEMENT_SYMLINK")
            os.replace(temporary, path)
        else:
            os.link(temporary, path, follow_symlinks=False)
            temporary.unlink()
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if temporary.exists():
            temporary.unlink()


def healthy_profile(value):
    profile = value.get("measurement_profile") if isinstance(value, dict) else value
    need(profile in (None, HEALTHY_PROFILE), "UNKNOWN_HEALTHY_MEASUREMENT_PROFILE")
    return profile == HEALTHY_PROFILE


def effective_cpu_count():
    """Current CPU-only capacity check; never reread an existing plan's config."""
    try:
        return rp.detect_cpu_limits()["available_cpu_threads"]
    except rp.ResourcePolicyError as error:
        raise Refused(str(error)) from None


def m4_resources(requested=32, available=None):
    need(type(requested) is int and 4 <= requested <= 32, "M4_CPU_THREAD_CEILING")
    available = effective_cpu_count() if available is None else available
    need(type(available) is int and available >= 0, "M4_CPU_VISIBILITY")
    budget = min(requested, available)
    need(budget >= 5, "M4_CPU_BUDGET_TOO_SMALL")
    workers = (budget - 2) // 3
    return dict(schema=M4_RESOURCES, requested_cpu_threads=requested,
        effective_cpu_count=available, cpu_budget=budget, reserved_cpu_threads=2, native_helper_cpu_threads=2,
        preparation_workers=workers, shared_proof_threads=workers,
        representative_subset=max(8, 2 * workers))


def declared_m4_resources(value):
    resources = value.get("m4_preparation_resources") if isinstance(value, dict) else None
    if resources is not None:
        need(healthy_profile(value) and type(resources) is dict, "M4_RESOURCE_PROFILE")
        keys = {"schema", "requested_cpu_threads", "effective_cpu_count", "cpu_budget",
                "reserved_cpu_threads", "native_helper_cpu_threads", "preparation_workers", "shared_proof_threads", "representative_subset"}
        need(set(resources) == keys and all(type(resources[key]) is int for key in keys - {"schema"}),
             "M4_RESOURCE_BINDING")
        need(resources == m4_resources(resources.get("requested_cpu_threads"),
                                      resources.get("effective_cpu_count")), "M4_RESOURCE_BINDING")
    return resources


def declared_resource_policy(value):
    """Canonical stored policy and selections; no current config resolution."""
    policy = value.get("resource_policy") if isinstance(value, dict) else None
    resources = declared_m4_resources(value)
    need((policy is None) == (resources is None), "RESOURCE_POLICY_BINDING")
    if policy is None:
        need(not isinstance(value, dict) or "initializer_proof_threads" not in value,
             "RESOURCE_POLICY_BINDING")
        return None
    need(healthy_profile(value), "RESOURCE_POLICY_PROFILE")
    try:
        rp.validate_snapshot(policy)
        initializer = rp.select_threads(policy, "initializer_proof_threads", value.get("initializer_proof_threads"))
        ceiling = rp.select_threads(policy, "llwr_preparation_cpu_threads", resources["requested_cpu_threads"])
    except rp.ResourcePolicyError as error:
        raise Refused(str(error)) from None
    need(type(value.get("initializer_proof_threads")) is int
         and initializer == value["initializer_proof_threads"]
         and resources == m4_resources(ceiling, policy["effective_cpu_threads"]),
         "RESOURCE_POLICY_BINDING")
    return policy


def declared_cpu_envelope(value):
    envelope = value.get("cpu_envelope") if isinstance(value, dict) else None
    if envelope is not None:
        policy = declared_resource_policy(value)
        need(policy is not None, "RESOURCE_ENVELOPE_POLICY_REQUIRED")
        try:
            rp.validate_cpu_envelope(envelope, policy)
        except rp.ResourcePolicyError as error:
            raise Refused(str(error)) from None
    return envelope


def enforce_declared_cpu_envelope(value):
    envelope = declared_cpu_envelope(value)
    if envelope is not None:
        try:
            rp.apply_cpu_envelope(envelope, value["resource_policy"])
        except rp.ResourcePolicyError as error:
            raise Refused(str(error)) from None
    return envelope


def expected_manifest_resources(value):
    """Exact frozen runtime settings with the canonical initializer selection."""
    resources = dict(b.RESOURCES)
    if declared_resource_policy(value) is not None:
        resources["initializer_proof_threads"] = value["initializer_proof_threads"]
    return resources


def release_profile(workers=12, version=2):
    need(type(workers) is int and workers in (12,13,14), "M4_RELEASE_PROFILE_BINDING")
    result = dict(schema=RELEASE_PROFILE if workers == 12 else RELEASE_PROFILE14, issuer_workers=workers, prepared_controls=64,
        control_warmups=1, arrival_interval_ms=250, offered_interval_ms=16000,
        preparation_seconds=1800, action_seconds=300, drain_seconds=600,
        phase_seconds=CAPACITY_PHASE_SECONDS, maximum_queue_wait_ns=250000000,
        maximum_mean_cycle_ns=2500000000, recipient_cpu_threads=2,
        sender_network_cpu_threads=2, reserved_cpu_threads=2, release_lane_cpu_threads=2*workers+4)
    need(version in (2,3) and ((version == 3 and workers == 13) or (version == 2 and workers in (12,14))), "M4_RELEASE_PROFILE_BINDING")
    if version == 3:
        result.update(schema=RELEASE_PROFILE_V3, action_seconds=600, maximum_timely_polls=600,
            aged_suffix_surcharge_ns=6090738361, recipient_margin_multiplier=2,
            maximum_pre_offer_suffix_checkpoints=655, maximum_pre_offer_suffix_transactions=4)
        del result["maximum_queue_wait_ns"], result["maximum_mean_cycle_ns"]
    return result


def select_release_profile(requested, policy):
    # Selection happens once at NEW declaration. Stored shapes never use auto.
    if requested in (True, "auto"):
        workers = 14 if policy["effective_cpu_threads"] >= 32 else 12
    else:
        need(requested in ("issuer12-capacity64", "issuer14-capacity64", "issuer13-capacity64-v3"), "M4_RELEASE_PROFILE_BINDING")
        workers = 13 if requested == "issuer13-capacity64-v3" else 12 if requested == "issuer12-capacity64" else 14
    result = release_profile(workers, 3 if requested == "issuer13-capacity64-v3" else 2)
    need(policy["effective_cpu_threads"] >= result["release_lane_cpu_threads"], "M4_RELEASE_CPU_BUDGET")
    return result


def release_schema(selected):
    if selected["schema"] == RELEASE_PROFILE_V3:
        return RELEASE_SCHEMA_V3
    return RELEASE_SCHEMA if selected["issuer_workers"] == 12 else RELEASE_SCHEMA14


def declared_release_profile(value):
    selected = value.get("m4_release_profile") if isinstance(value, dict) else None
    if selected is not None:
        need(healthy_profile(value) and type(selected) is dict and encoded(selected) == encoded(release_profile(selected.get("issuer_workers"),3 if selected.get("schema") == RELEASE_PROFILE_V3 else 2)), "M4_RELEASE_PROFILE_BINDING")
        policy = declared_resource_policy(value)
        need(policy is not None and policy["effective_cpu_threads"] >= selected["release_lane_cpu_threads"],
             "M4_RELEASE_CPU_BUDGET")
    return selected


def declared_timing_policy(value):
    selected = value.get("timing_policy") if isinstance(value, dict) else None
    if selected is not None:
        need(selected == TIMING_POLICY and healthy_profile(value)
             and declared_release_profile(value) == release_profile(13, 3), "TIMING_POLICY_BINDING")
    return selected


def completion_observation_durations():
    return dict(schema="cec-llwr-completion-observation-durations-v1",
        controller_seconds=39170, workload_seconds=39370, runner_seconds=46334,
        root_seconds=46534, episode_seconds=55534, setup_seconds=9000,
        finalization_seconds=5400, cleanup_seconds=150, publication_seconds=30,
        capacity_release_seconds=1800, main_release_seconds=7200,
        release_extra_reserve_seconds=7534)


def completed(row, execution_deadline_ns):
    """Authenticated original completion; a late result is never timely."""
    if row.get("completed_before_c") is True:
        return (row.get("status") == "LATE" and row.get("completion_evidence") is not None
            and all(row.get(k) is True for k in ("authenticated_final","checkpointed","spendable"))
            and all(row.get(k) is None for k in ("started_ns","deadline_ns","finished_ns")))
    return (row.get("status") in ("PASS", "LATE")
        and all(row.get(key) is True for key in ("authenticated_final", "checkpointed", "spendable"))
        and type(row.get("finished_ns")) is int and type(execution_deadline_ns) is int
        and 0 <= row["finished_ns"] <= execution_deadline_ns)


def no_genuine_failure(trace):
    return (trace.get("genuine_failure_seen") is False
        and all("first_genuine_error_code" in row and row["first_genuine_error_code"] is None
            and type(row.get("observed_error_codes")) is list
            and all(type(code) is str and code in SAFETY_ERRORS for code in row["observed_error_codes"])
            for row in trace.get("observations", [])))


def trace_completed(trace):
    binding = trace.get("binding", {})
    deadline = trace.get("execution_safety_end_ns")
    global_end = binding.get("execution_deadline_ns")
    rows = trace.get("observations", [])
    return (binding.get("timing_policy") == TIMING_POLICY
        and trace.get("completion_status") == "COMPLETE" and trace.get("execution_status") == "COMPLETE"
        and type(deadline) is int and type(global_end) is int and 0 < deadline <= global_end
        and trace.get("run_error") is None and no_genuine_failure(trace) and bool(rows)
        and all((row.get("error_code") is None or row["error_code"] in SAFETY_ERRORS)
                and completed(row, deadline) for row in rows))


SAFETY_ERRORS = frozenset(("EXECUTION_SAFETY_LIMIT_UNKNOWN", "QUEUE_EXECUTION_SAFETY_LIMIT",
                          "EXECUTION_SAFETY_LIMIT_NOT_DISPATCHED"))


def continuation_allowed(trace):
    """Only authenticated completion or explicitly elapsed safety censoring."""
    if trace_completed(trace):
        return True
    binding = trace.get("binding", {})
    end, global_end = trace.get("execution_safety_end_ns"), binding.get("execution_deadline_ns")
    rows = trace.get("observations", [])
    return (binding.get("timing_policy") == TIMING_POLICY and bool(rows) and no_genuine_failure(trace)
        and trace.get("execution_status") == "SAFETY_LIMIT" and trace.get("completion_status") == "INCOMPLETE"
        and type(end) is int and type(global_end) is int and 0 < end <= global_end
        and type(trace.get("finished_ns")) is int and trace["finished_ns"] >= end
        and (trace.get("run_error") is None or trace["run_error"] in SAFETY_ERRORS)
        and all((row.get("error_code") is None or row["error_code"] in SAFETY_ERRORS)
            and (completed(row, end) or row.get("status") in ("UNKNOWN", "NOT_DISPATCHED")
                 and row.get("error_code") in SAFETY_ERRORS) for row in rows))


def control_continuation_allowed(trace):
    rows = trace.get("observations", [])
    controls = [row for row in rows if row.get("sample") == "measured"]
    held = trace.get("release_capacity_observation", {})
    at, end, finish = held.get("held_at_ns"), trace.get("execution_safety_end_ns"), trace.get("finished_ns")
    offered = held.get("offer_started_ns")
    return (continuation_allowed(trace) and len(rows) == 65 and len(controls) == 64
        and held.get("held_count") == 64 and all(row.get("constructed") is True for row in controls)
        and all(type(n) is int for n in (at,end,finish)) and 0 <= at <= min(end,finish)
        and (offered is None or type(offered) is int and at <= offered))


def observation_outcome(result):
    cells = result.get("cells", [])
    target = "PASS" if cells and all(row.get("target_status") == "PASS" for row in cells) else "FAIL"
    genuine_failure = any(result.get(key) for key in ("failure_code", "census_failure_code", "cleanup_details"))
    genuine_failure |= any(row.get("execution_status") == "FAILED" for row in cells)
    complete = result.get("status") == "PASS" and not genuine_failure
    execution = "COMPLETE" if complete else "FAILED" if genuine_failure else "SAFETY_LIMIT" if any(
        row.get("execution_status") == "SAFETY_LIMIT" for row in cells) else "FAILED"
    return dict(target_status=target, completion_status="COMPLETE" if complete else "INCOMPLETE", execution_status=execution)


def release_action_seconds(cell):
    return 600 if cell.get("release_profile") == RELEASE_PROFILE_V3 else 300


def cells(value=None):
    if not healthy_profile(value):
        return [b.pilot_cell()] + b.healthy_cells()
    readiness = dict(id="READINESS", cell="READINESS", role="nsr_concurrent", kind="real_wallet",
        actions=[b.action("ready-warm-s", "ready-warm-r", sample="warmup")]
            + [b.action(f"ready-s{i:02}", "ready-r") for i in range(10)],
        arrival_interval_ms=250, offered_interval_ms=2500, mode="online_proofs", runtime_retained=False)
    original = b.healthy_cells()
    selected = [readiness] + [cell for name in ("M1", "M2", "M5", "M3", "M4")
                             for cell in original if cell["cell"] == name]
    resources = declared_m4_resources(value)
    if resources is not None:
        selected[-1] = dict(selected[-1], preparation_resources=resources)
    release = declared_release_profile(value)
    if release is not None:
        control = dict(id=CAPACITY_CELL, cell=CAPACITY_CELL, role="nsr_concurrent", kind="consensus_only",
            actions=[b.action("m4-cap-warm-s", "m4-cap-warm-r", sample="warmup")]
                + [b.action(f"m4-cap-s{i:04}", "m4-cap-r") for i in range(64)],
            arrival_interval_ms=250, offered_interval_ms=16000, mode="genuine_prepared_control",
            runtime_retained=False, preparation_resources=resources, issuer_workers=release["issuer_workers"],
            release_profile=release["schema"])
        selected[-1] = dict(selected[-1], issuer_workers=release["issuer_workers"], release_profile=release["schema"])
        selected.insert(len(selected)-1, control)
    if declared_timing_policy(value):
        selected = [dict(cell, timing_policy=TIMING_POLICY) for cell in selected]
    return selected


def concurrent_plan(cell, reference_path, value=None):
    if cell["cell"] in ("READINESS", CAPACITY_CELL):
        plan = b.concurrent_plan(dict(cell, cell="M3"), reference_path)
    else:
        plan = b.concurrent_plan(cell, reference_path)
    if healthy_profile(value) and cell["cell"] in ("M4", CAPACITY_CELL):
        plan["preparation_deadline_seconds"] = 1800 if cell["cell"] == CAPACITY_CELL else 14400
        resources = declared_m4_resources(value)
        if resources is not None:
            plan.update(preparation_workers=resources["preparation_workers"], preparation_resources=resources)
    if healthy_profile(value) and cell["cell"] == "M3":
        plan["measurement_profile"] = HEALTHY_PROFILE
    release = declared_release_profile(value)
    if release is not None and cell["cell"] in ("M4", CAPACITY_CELL):
        plan.update(schema=release_schema(release), release_profile=release["schema"], issuer_workers=release["issuer_workers"])
        plan["action_deadline_seconds"] = release["action_seconds"]
        if cell["cell"] == "M4":
            output = reference_path.parents[2]
            control = output / CAPACITY_CELL / "plans"
            plan.update(capacity_gate_trace_file=str(control / "trace/trace.json"),
                        capacity_reference_plan_file=str(control / "reference-plan.json"),
                        capacity_concurrent_plan_file=str(control / "concurrent-plan.json"))
    if declared_timing_policy(value):
        plan.update(timing_policy=TIMING_POLICY, schema=RELEASE_SCHEMA_OBSERVATION
                    if cell["cell"] in ("M4", CAPACITY_CELL) else "cec-concurrent-load-plan-v6")
    return plan


def compiled_inventory():
    """Actual local Cargo closure, including new/untracked source modules."""
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    inherited = workspace.get("workspace", {}).get("dependencies", {})
    pending = [ROOT / "crates" / name for name in
               ("cec-wallet", "cec-lab", "cec-core", "cec-crypto", "cec-ledger", "cec-abci", "cec-network", "cec-node")]
    visited, names = set(), {"Cargo.toml", "Cargo.lock", DRIVER, DESCRIPTOR,
                             "crates/cec-wallet/examples/llwr_fixture_support/trust_inputs.rs",
                             "crates/cec-wallet/examples/llwr_fixture_support/m4_age.rs",
                             "crates/cec-wallet/examples/llwr_pilot/lifecycle.rs"}
    while pending:
        package = pending.pop().resolve(strict=True)
        need(package.is_relative_to(ROOT) and package not in (ROOT, ROOT / "crates"), "LOCAL_COMPILED_SCOPE")
        if package in visited:
            continue
        visited.add(package)
        manifest = package / "Cargo.toml"
        names.add(str(manifest.relative_to(ROOT)))
        if (package / "build.rs").exists():
            names.add(str((package / "build.rs").relative_to(ROOT)))
        for path in (package / "src").rglob("*.rs"):
            need(path.is_file() and path.resolve(strict=True) == path and not path.is_symlink(), "SOURCE_SYMLINK")
            names.add(str(path.relative_to(ROOT)))
        declared = tomllib.loads(manifest.read_text())
        for table in [declared] + list(declared.get("target", {}).values()):
            for group in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, dependency in table.get(group, {}).items():
                    origin = package
                    if not isinstance(dependency, dict):
                        continue
                    if dependency.get("workspace") is True:
                        dependency, origin = inherited.get(name, {}), ROOT
                    if isinstance(dependency, dict) and "path" in dependency:
                        pending.append(origin / dependency["path"])
    for name in (".cargo/config", ".cargo/config.toml"):
        if (ROOT / name).exists():
            names.add(name)
    # Follow literal include_bytes!/include_str! inputs, including protected
    # profile/known-answer bytes and the generator's embedded maintained driver.
    # This is conservative for cfg(test) modules too; no Git-tracked-only gap.
    pending = [ROOT / name for name in names if name.endswith(".rs")]
    inspected = set()
    literal = re.compile(r'include_(?:bytes|str)!\s*\(\s*"([^"\\]+)"\s*\)',re.MULTILINE)
    while pending:
        source = pending.pop()
        if source in inspected: continue
        inspected.add(source)
        text = source.read_text()
        matches = list(literal.finditer(text))
        need(len(matches) == len(re.findall(r'include_(?:bytes|str)!\s*\(',text)),"UNRESOLVED_EMBEDDED_INPUT")
        for match in matches:
            input_path = (source.parent / match[1]).resolve(strict=True)
            need(input_path.is_relative_to(ROOT) and input_path.is_file(),"EMBEDDED_INPUT_SCOPE")
            name = str(input_path.relative_to(ROOT));names.add(name)
            if name.endswith(".rs"): pending.append(input_path)
    return {name: digest(ROOT / name) for name in sorted(names)}


def source_binding():
    return dict(compiled_source_sha256=compiled_inventory(),
                helper_sha256={name: digest(ROOT / name) for name in HELPERS},
                frozen_helpers_sha256=dict(FROZEN), controller_sha256=digest(__file__),
                pack_plan_sha256=digest(b.PACK / "benchmark-plan.json"),
                source_head=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=30).decode().strip(),
                scope="Complete conservative local Rust/Cargo closure including untracked modules; exact candidate source claims checked independently")


def shape(profile=None):
    modern = healthy_profile(profile)
    resources = declared_m4_resources(profile)
    selected = cells(profile)
    policy = declared_resource_policy(profile)
    release = declared_release_profile(profile)
    timing_policy = declared_timing_policy(profile)
    envelope = declared_cpu_envelope(profile)
    network = b.network_plan(selected) if modern else b.network_plan()
    if policy is not None:
        network["local"]["initializer_proof_threads"] = profile["initializer_proof_threads"]
    if modern:
        network["wallets"] = [row for row in network["wallets"] if not row["name"].startswith("pilot-")]
    funded = (120089 if release else 113524) if modern else 112514
    whole = 28800 + (CAPACITY_PHASE_SECONDS if release else 0) if modern else WHOLE
    need(sum(int(x) for w in network["wallets"] for x in w["allocations_atomic"]) == funded,
         "FUNDING_POPULATION_CHANGED")
    result = dict(healthy_cells=[cell for cell in selected if cell["cell"] != "PILOT"],
                pilot=None if modern else b.pilot_cell(), network_plan=network,
                funded_atomic=funded, measured=1122, readiness_payments=10 if modern else 0,
                warmups=6 if modern else 5, pilot_payments=0 if modern else 2,
                expected_full_effects=(1203 if release else 1138) if modern else 1129,
                workers=dict(issuer=2, preparation=resources["preparation_workers"] if resources else 4,
                             proof_threads_per_wallet=2),
                deadlines=dict(whole_seconds=whole, cleanup_seconds=CLEANUP,
                               preparation_seconds=14400 if modern else 7200,
                               workload_seconds=whole-FINAL_VERIFY-FINAL_CENSUS-CLEANUP-FINAL_PUBLICATION,
                               final_publication_seconds=FINAL_PUBLICATION,
                               action_seconds=300, drain_seconds=600, command_seconds=120,
                               final_verification_seconds=1800, native_census_seconds=1200),
                evidence_budgets=dict(event_file_bytes=1024**3,event_lines=2000000,event_line_bytes=256*1024,
                                      trace_bytes=128*1024**2,raw_files=65536,raw_bytes=4*1024**3,
                                      signed_files=73760,signed_total_bytes=9*1024**3,signed_height=4096),
                driver_schemas=dict(reference="cec-wallet-end-to-end-plan-v4", concurrent="cec-concurrent-load-plan-v5"))
    if envelope is not None:
        result["cpu_envelope"] = envelope
    if modern:
        result["m3_phase_selection"] = dict(policy="READINESS_ADMISSION_TO_SPENDABILITY_CONSERVATIVE_SERVICE",
            original_arrival_interval_ms=250, original_offered_interval_ms=25000,
            maximum_selected_arrival_interval_ms=30000, service_margin_numerator=3,
            service_margin_denominator=2, issuer_workers=2, action_seconds=300,
            comparison="AMENDED_CANDIDATE_ONLY_NONCOMPARABLE_WITH_ORIGINAL_B0")
    if resources is not None:
        result["m4_preparation_resources"] = resources
    if policy is not None:
        result.update(resource_policy=policy, initializer_proof_threads=profile["initializer_proof_threads"])
    if release:
        result["workers"]["m4_release_issuer"] = release["issuer_workers"]
        result["driver_schemas"]["release_bulk"] = release_schema(release)
        need(len(network["wallets"]) == 1216 and sum(len(w["allocations_atomic"]) for w in network["wallets"]) == 1189,
             "RELEASE_CONTROL_GENESIS_POPULATION")
        native = 9 * sum(network["local"][key] for key in
                         ("verification_workers", "node_proof_threads", "collector_workers", "engine_workers"))
        need(native + release["release_lane_cpu_threads"] <= network["local"]["aggregate_worker_budget"], "RELEASE_NATIVE_COEXECUTION_BUDGET")
        result.update(m4_release_profile=release, release_control_actions=65,
            release_resource_scope=dict(release_lane_cpu_threads=release["release_lane_cpu_threads"], native_planned_cpu_opportunities=native,
                combined_planned_cpu_opportunities=native+release["release_lane_cpu_threads"],
                limitation="Planned opportunities, not measured CPU or an OS thread cap; idle proof pools, actor/helper/observer threads and OS overhead remain."))
        result["deadlines"].update(capacity_preparation_seconds=1800, capacity_phase_seconds=CAPACITY_PHASE_SECONDS)
    if timing_policy:
        durations = completion_observation_durations()
        result.update(timing_policy=timing_policy, completion_observation_durations=durations)
        result["deadlines"].update(whole_seconds=durations["controller_seconds"],
            workload_seconds=durations["controller_seconds"]-FINAL_VERIFY-FINAL_CENSUS-CLEANUP-FINAL_PUBLICATION,
            capacity_phase_seconds=4020)
        result["driver_schemas"].update(reference="cec-wallet-end-to-end-plan-v6",
            concurrent="cec-concurrent-load-plan-v6", release_bulk=RELEASE_SCHEMA_OBSERVATION)
    return result


def declaration(args):
    b.validate_spec(read(b.PACK / "benchmark-plan.json"))
    run, output, ipc = planned_path(args.run_dir), Path(args.output_dir).absolute(), planned_path(args.socket_root)
    need(output == run / "evidence/llwr-runtime-healthy" and not output.exists(), "FRESH_RUN_EVIDENCE_PATH")
    need(not ipc.exists() and len(str(ipc).encode()) <= 66, "FRESH_SHORT_SOCKET_ROOT")
    need(re.fullmatch(r"B1-N9-[0-9]{2}", args.attempt_id or ""), "FRESH_B1_N9_ID")
    for build in (args.runtime_build, args.auxiliary_build):
        need(HEX.fullmatch(build or ""), "EXACT_BUILD_REQUIRED")
    profile = getattr(args, "measurement_profile", None)
    requested = getattr(args, "m4_preparation_cpu_threads", None)
    need(all(getattr(args, name, None) is None for name in
             ("m4_preparation_cpu_threads", "initializer_proof_threads", "resource_config"))
         or healthy_profile(profile), "M4_RESOURCE_PROFILE")
    prospective = dict(measurement_profile=profile)
    requested_release = getattr(args, "m4_release_profile", False)
    need(not requested_release or healthy_profile(profile), "M4_RELEASE_PROFILE_BINDING")
    if healthy_profile(profile):
        try:
            policy = rp.load_policy(getattr(args, "resource_config", None))
            envelope = rp.cpu_envelope(policy)
            ceiling = rp.select_threads(policy, "llwr_preparation_cpu_threads", requested)
            initializer = rp.select_threads(policy, "initializer_proof_threads",
                                            getattr(args, "initializer_proof_threads", None))
        except rp.ResourcePolicyError as error:
            raise Refused(str(error)) from None
        prospective.update(resource_policy=policy, cpu_envelope=envelope, initializer_proof_threads=initializer,
                           m4_preparation_resources=m4_resources(ceiling, policy["effective_cpu_threads"]))
        if requested_release:
            prospective["m4_release_profile"] = select_release_profile(requested_release, policy)
    timing_selection = getattr(args, "timing_policy", None)
    if timing_selection is None and prospective.get("m4_release_profile") == release_profile(13,3):
        timing_selection = TIMING_POLICY
    if timing_selection not in (None, "legacy-strict"):
        prospective["timing_policy"] = timing_selection
        declared_timing_policy(prospective)
    value = dict(schema=SCHEMA, goal="CEC-LLWR-v1.0", phase="G5", arm="B1", status="NOT_RUN",
                 attempt_id=args.attempt_id, run_directory=str(run), output_directory=str(output),
                 socket_root=str(ipc), runtime_build=args.runtime_build, auxiliary_build=args.auxiliary_build,
                 source_binding=source_binding(), **shape(prospective))
    if healthy_profile(profile):
        value.update(measurement_profile=profile, attempt_kind="fresh_initialization", network_attempt_id=args.attempt_id,
                     authorization_grant=dict(path=str(private(args.authorization_grant)),sha256=digest(args.authorization_grant)),
                     allowance_reference=dict(path=str(private(args.allowance_reference)),sha256=digest(args.allowance_reference)))
    value["network_plan_sha256"] = hashlib.sha256(encoded(value["network_plan"])).hexdigest()
    value["descriptor_preflight"] = dict(schema="cec-llwr-descriptor-preflight-v1",
        fixture_source_sha256=digest(ROOT / "crates/cec-lab/examples/llwr_descriptor_preflight.rs"),
        network_plan_sha256=value["network_plan_sha256"],
        required_scope="OFFLINE_COMPONENT_DESCRIPTOR_ADMISSION_NOT_NATIVE_INITIALIZATION")
    timing = (f"Whole {value['deadlines']['whole_seconds']}-second cap includes cold preparation and signed census; "
              "action and drain windows, M4's 250-second offer and all denominators remain fixed; M3 pacing is selected prospectively from readiness service observations."
              if healthy_profile(profile) else
              f"Whole {value['deadlines']['whole_seconds']}-second cap includes cold preparation and signed census; original action/offer/drain windows and denominators remain fixed.")
    if declared_timing_policy(value):
        timing = "Completion observation: schedule/action/drain/forecast clocks are diagnostic targets; one finite original execution safety epoch and finalization reserves remain mandatory."
    value["limitations"] = [timing,
        "Observed unsigned tips are data; only actual native verification/private witnesses establish completion.",
        "Local Accepted is separate from observed validator admission. Stage clock intervals remain bounds.",
        "B1 actor observation architecture differs from the baseline. Shared crypto intervals overlap and are not summed."]
    return value


def ledger_check(value, ledger, plan_sha, charged=False):
    if healthy_profile(value):
        grant = load("scripts/cec_llwr_healthy_grant.py", "llwr_candidate_healthy_grant")
        try:
            result = grant.validate(value, ledger, plan_sha, charged=charged, root=ROOT)
            need(not charged or result["invocation_recorded"], "HEALTHY_INITIALIZER_INVOCATION_REQUIRED")
            return result
        except grant.Refused as error:
            raise Refused(str(error)) from None
    need(ledger.get("goal") == "CEC-LLWR-v1.0" and ledger.get("current_phase") == value["phase"], "LEDGER_CURRENT_GOAL_PHASE")
    rows = ledger.get("attempts")
    need(type(rows) is list and len(rows) <= 28, "FINITE_NATIVE_BUDGET")
    identities = [r.get("attempt_id") for r in rows]
    need(all(type(x) is str and x for x in identities) and len(set(identities)) == len(identities), "UNIQUE_ATTEMPTS")
    kinds = Counter(r.get("kind") for r in rows)
    need(set(kinds) <= {"fresh_initialization", "retained_continuation"}
         and kinds["fresh_initialization"] <= 12 and kinds["retained_continuation"] <= 16, "SEPARATE_NATIVE_BUDGETS")
    need(ledger.get("budget", {}).get("max_fresh_network_initializations") == 12
         and ledger.get("budget", {}).get("max_retained_network_continuations") == 16, "BUDGET_LIMITS")
    matches = [r for r in rows if r["attempt_id"] == value["attempt_id"]]
    if matches or charged:
        need(len(matches) == 1, "PROSPECTIVE_ATTEMPT_REQUIRED")
        row = matches[0]
        need(row["kind"] == "fresh_initialization" and row.get("end") is None
             and row.get("state_identity", {}).get("run_directory") == value["run_directory"]
             and row.get("prospective_plan", {}).get("plan_sha256") == plan_sha
             and row.get("prospective_plan", {}).get("network_plan_sha256") == value["network_plan_sha256"], "EXACT_PROSPECTIVE_ROW")
        need(row.get("outcome") == "INITIALIZER_INVOKED" if charged else
             row.get("outcome") in ("NOT_RUN", "INITIALIZER_INVOKED"), "CHARGED_FRESH_INITIALIZATION_REQUIRED")
        if charged:
            need(row.get("budget_consumed") is True and row.get("start") is not None, "INITIALIZER_PRECHARGE_REQUIRED")
    return dict(fresh_initializations=kinds["fresh_initialization"], retained_continuations=kinds["retained_continuation"],
                planned_row_present=bool(matches), execution_authorized=False)


def provenance(bundle, required):
    pins = bundle.get("provenance", {}).get("source_manifest", bundle.get("provenance", {}).get("source_files_sha256"))
    need(type(pins) is dict and len(pins) <= 16384
         and all(pins.get(name) == pin for name, pin in required.items()), "COMPLETE_COMPILED_PROVENANCE_REQUIRED")
    for name, pin in pins.items():
        need(type(name) is str and not Path(name).is_absolute() and ".." not in Path(name).parts
             and type(pin) is str and HEX.fullmatch(pin), "SOURCE_MANIFEST_SHAPE")
        path = ROOT / name
        need(path.is_file() and path.resolve(strict=True) == path and digest(path) == pin, "CLAIMED_SOURCE_CHANGED")


def descriptor_role_binding(receipt, auxiliary):
    role = auxiliary.get("roles",{}).get("llwr_descriptor_preflight")
    need(role is not None and receipt.get("executable_sha256") == role["sha256"],
         "DESCRIPTOR_RECEIPT_EXACT_QUALIFIED_ROLE")


def preflight(args, initialized=False, prepared=False, inner=False):
    private(args.plan)
    value = read(args.plan)
    need(value.get("schema") == SCHEMA and value.get("arm") == "B1" and value.get("phase") == "G5"
         and value.get("goal") == "CEC-LLWR-v1.0" and value.get("status") == "NOT_RUN"
         and re.fullmatch(r"B1-N9-[0-9]{2}",value.get("attempt_id", "")), "CANDIDATE_PLAN_REQUIRED")
    for key, expected in shape(value).items():
        need(value.get(key) == expected, "CANONICAL_WORKLOAD_CHANGED")
    resources = declared_m4_resources(value)
    release = declared_release_profile(value)
    if release:
        need(effective_cpu_count() >= release["release_lane_cpu_threads"], "M4_RELEASE_CPU_BUDGET_UNAVAILABLE")
    if resources is not None and not initialized:
        need(effective_cpu_count() >= max(resources["cpu_budget"], value["initializer_proof_threads"]),
             "RESOURCE_CPU_BUDGET_UNAVAILABLE")
    need(value["source_binding"] == source_binding(), "SOURCE_CLOSURE_CHANGED")
    need(value["network_plan_sha256"] == hashlib.sha256(encoded(value["network_plan"])).hexdigest(), "NETWORK_PLAN_HASH")
    descriptor_receipt = read(private(args.descriptor_preflight))
    b.check_descriptor_preflight(value, descriptor_receipt)
    ledger = ledger_check(value, read(private(args.attempt_ledger)), digest(args.plan), charged=initialized) if args.attempt_ledger.exists() else None
    need(not initialized or ledger is not None, "INITIALIZER_LEDGER_REQUIRED")
    artifacts = load("scripts/cec_artifacts.py", "llwr_healthy_artifacts")
    store = artifacts.Store(ROOT / ".local/artifact-store")
    bundles = [store.select(value[name])[1] for name in ("runtime_build", "auxiliary_build")]
    runtime, auxiliary = bundles
    descriptor_role_binding(descriptor_receipt,auxiliary)
    need({"wallet", "driver", "artifact_helper", "node", "engine", "helper", "generator", "engine_guard", "scenario"} <= set(runtime["roles"]), "PRODUCTION_RUNTIME_ROLES")
    need(ROLE in auxiliary["roles"], "REAL_RUNTIME_PRODUCER_ROLE")
    required = value["source_binding"]["compiled_source_sha256"]
    provenance(runtime, {n:p for n,p in required.items() if n not in (DRIVER,DESCRIPTOR)})
    provenance(auxiliary, required)
    for role, source in (("driver", "scripts/cec-lab"), ("artifact_helper", "scripts/cec_artifacts.py")):
        need(runtime["roles"][role]["sha256"] == digest(ROOT / source), "MAINTAINED_HELPER_ROLE")
    run_path = Path(value["run_directory"])
    need(run_path.absolute() == run_path and run_path.parent.resolve(strict=True) == run_path.parent
         and run_path.is_relative_to(ROOT / ".local"), "CANONICAL_RUN")
    run = None
    if run_path.exists():
        private(run_path, True)
        for name in ("input-plan.json", "normalized-plan.json"):
            need(read(run_path / name) == value["network_plan"], "INITIALIZED_INVENTORY_ENVELOPE_CHANGED")
        lab = load("scripts/cec-lab", "llwr_healthy_lab")
        run = lab.Run(run_path)
        need(run.processes() == [], "NEVER_STARTED_RUN_REQUIRED")
        manifest = run.manifest
        envelope = declared_cpu_envelope(value)
        if envelope is not None:
            need(all(name in manifest["immutable_files_sha256"] for name in
                     ("resource-policy.json", "cpu-envelope.json")), "INITIALIZED_RESOURCE_PINS")
            need(read(run_path / "resource-policy.json") == value["resource_policy"] and
                 read(run_path / "cpu-envelope.json") == envelope, "INITIALIZED_RESOURCE_ENVELOPE_CHANGED")
        need(manifest["schema"] == "cec-lab-manifest-v0" and manifest["mode"] == "cec"
             and len(manifest["validators"]) == 9 and manifest["resources"] == expected_manifest_resources(value), "ACTUAL_N9_MANIFEST")
        for role, pin in runtime["roles"].items():
            need(manifest["binaries"].get(role, {}).get("sha256") == pin["sha256"], "INITIALIZED_RUNTIME_ROLE_CHANGED")
        configs = set()
        for wallet in value["network_plan"]["wallets"]:
            path = run_path / "wallet-configs" / (wallet["name"] + ".json")
            private(path)
            config = read(path)
            need(manifest["immutable_files_sha256"].get(str(path.relative_to(run_path))) == digest(path)
                 and config.get("proof_threads", 2) == 2, "CONFIG_SOURCE_PIN")
            pair = tuple(config[name] for name in ("wallet_dir", "keyring_dir"))
            need(pair not in configs, "INDEPENDENT_WALLET_POPULATIONS")
            configs.add(pair)
            for name in ("wallet_dir", "keyring_dir"):
                need(Path(config[name]).is_relative_to(run_path), "ORIGINAL_PRIVATE_STATE_REQUIRED")
                private(config[name], True)  # Metadata only, never inspect contents.
            for name in ("engine_genesis_file", "native_observer", "crypto_profile", "crypto_lock", "verification_key", "cargo_lock"):
                trust = Path(config[name])
                need(trust.is_relative_to(run_path) and trust.resolve(strict=True) == trust, "CONFIG_TRUST_CONTEXT_PIN")
                if name == "native_observer":
                    helper = manifest["binaries"]["helper"]
                    helper_file = Path(helper["file"])
                    need(not helper_file.is_absolute() and all(p not in ("", ".", "..") for p in helper["file"].split("/"))
                         and str(run_path / helper_file) == str(trust)
                         and HEX.fullmatch(helper["sha256"]) and helper["sha256"] == digest(trust), "CONFIG_TRUST_CONTEXT_PIN")
                else:
                    need(manifest["immutable_files_sha256"].get(str(trust.relative_to(run_path))) == digest(trust), "CONFIG_TRUST_CONTEXT_PIN")
        marker = run_path / "LLWR-B1-HEALTHY-PHASE.json"
        need(not marker.exists(), "HEALTHY_PHASE_ALREADY_STARTED")
    need(not initialized or run is not None, "EXPLICIT_INITIALIZED_RUN_REQUIRED")
    output, ipc = Path(value["output_directory"]), Path(value["socket_root"])
    need(output == run_path / "evidence/llwr-runtime-healthy" and ipc.is_relative_to(ROOT / ".local")
         and len(str(ipc).encode()) <= 66, "EVIDENCE_SOCKET_SCOPE")
    if prepared:
        validate_prepared(value, args.plan, run)
        private(ipc, True)
        need(all(not (ipc / c["id"]).exists() for c in cells(value)), "RUNTIME_SOCKET_EPOCH_ALREADY_USED")
    elif initialized:
        need(not output.exists() and not ipc.exists(), "PREPARATION_ALREADY_ATTEMPTED")
    if not inner:
        common = load("scripts/cec-contention-recovery.py","llwr_candidate_host")
        common.host_preflight()
        nsr = load("scripts/cec-nsr.py","llwr_candidate_quiet")
        nsr.require_formal_quiet(store,bundles)
    return value, store, runtime, auxiliary, run


def prepare_all(value, run, output, provider):
    """No runtime driver is callable here; global cache covers all populations."""
    cache, pins = {}, {}
    def address(config):
        key = str(config)
        if key not in cache:
            cache[key] = provider(config)
        return cache[key]
    for cell in cells(value):
        directory = output / cell["id"]
        directory.mkdir(mode=0o700)
        plans = directory / "plans"
        plans.mkdir(mode=0o700)
        reference = b.reference_plan(cell, run.path, run.manifest["run_id"], run.manifest_hash, plans, address)
        if cell.get("release_profile") == RELEASE_PROFILE_V3:
            reference.update(schema="cec-wallet-end-to-end-plan-v5", max_polls_per_action=600)
            for action in reference["actions"]:
                if action["sample"] == "measured":
                    action["deadline_seconds"] = 600
        if declared_timing_policy(value):
            reference.update(schema="cec-wallet-end-to-end-plan-v6", timing_policy=TIMING_POLICY)
        if declared_resource_policy(value) is not None:
            reference["initializer_proof_threads"] = value["initializer_proof_threads"]
        reference_path = plans / "reference-plan.json"
        atomic(reference_path, reference)
        paths = [reference_path] + sorted((plans / "requests").glob("*.json"))
        if cell["cell"] in ("READINESS", "M3", "M4", CAPACITY_CELL):
            concurrent_path = plans / "concurrent-plan.json"
            atomic(concurrent_path, concurrent_plan(cell, reference_path, value))
            paths.append(concurrent_path)
        pins.update({str(path.relative_to(output)):digest(path) for path in paths})
    return pins


def validate_prepared(value, plan_path, run):
    output = private(value["output_directory"], True)
    marker = read(private(output / "preparation-once.json"))
    need(marker["plan_sha256"] == digest(plan_path) and marker["manifest_sha256"] == run.manifest_hash, "PREPARATION_ONCE_BINDING")
    receipt = read(private(output / "prepared.json"))
    need(receipt.get("schema") == "cec-llwr-b1-prepared-v1" and receipt.get("status") == "PREPARED"
         and receipt["plan_sha256"] == digest(plan_path) and receipt["manifest_sha256"] == run.manifest_hash,
         "COMPLETE_PREPARATION_REQUIRED_NO_RETRY")
    pins = receipt["files_sha256"]
    expected_names, addresses = set(), {}
    for cell in cells(value):
        plans = output / cell["id"] / "plans"
        reference = read(plans / "reference-plan.json")
        expected_schema = ("cec-wallet-end-to-end-plan-v6" if declared_timing_policy(value) else
            "cec-wallet-end-to-end-plan-v5" if cell.get("release_profile") == RELEASE_PROFILE_V3 else value["driver_schemas"]["reference"])
        need(reference["schema"] == expected_schema
             and reference["run_directory"] == str(run.path) and reference["run_id"] == run.manifest["run_id"]
             and reference["run_manifest_sha256"] == run.manifest_hash
             and reference["output_directory"] == str(plans / "trace") and not (plans / "trace").exists(), "FRESH_EXACT_REFERENCE_PLAN")
        need(len(reference["actions"]) == len(cell["actions"]), "PREPARED_ACTION_POPULATION")
        # Reconstruct using retained request addresses without opening any wallet.
        def retained(config):
            row = next(a for a in reference["actions"] if a["recipient_config"] == str(config))
            return read(row["request_file"])["address"]
        requests = []
        for index, (action, expected) in enumerate(zip(reference["actions"], cell["actions"])):
            request = plans / "requests" / f"{index:04}.json"
            need(action == dict(sample=expected["sample"], sender_config=str(run.path / f"wallet-configs/{expected['sender']}.json"),
                 recipient_config=str(run.path / f"wallet-configs/{expected['recipient']}.json"), request_file=str(request),
                 deadline_seconds=release_action_seconds(cell) if expected["sample"] == "measured" else 300, depends_on=expected["depends_on"]), "PREPARED_ACTION_BINDING")
            data = read(request)
            need(set(data) == {"address", "amount"} and type(data["amount"]) is int
                 and data["amount"] == expected["amount"] and type(data["address"]) is str and 1 <= len(data["address"]) <= 4096
                 and data["address"] == retained(Path(action["recipient_config"])), "PRIVATE_REQUEST_BINDING")
            recipient = action["recipient_config"]
            need(recipient not in addresses or addresses[recipient] == data["address"],"GLOBAL_RECIPIENT_ADDRESS_ASSIGNMENT")
            addresses[recipient] = data["address"]
            requests.append(request)
        canonical = dict(schema="cec-wallet-end-to-end-plan-v4",run_directory=str(run.path),run_id=run.manifest["run_id"],
            run_manifest_sha256=run.manifest_hash,output_directory=str(plans / "trace"),poll_interval_ms=1000,
            max_polls_per_action=300,artifact_timeout_ms=2000,max_exact_retries=2,drain_seconds=600,actions=reference["actions"])
        if cell.get("release_profile") == RELEASE_PROFILE_V3:
            canonical.update(schema="cec-wallet-end-to-end-plan-v5",max_polls_per_action=600)
        if declared_timing_policy(value):
            canonical.update(schema="cec-wallet-end-to-end-plan-v6", timing_policy=TIMING_POLICY)
        if "serial_completion_seconds" in cell:
            canonical["serial_completion_seconds"] = cell["serial_completion_seconds"]
        if declared_resource_policy(value) is not None:
            canonical["initializer_proof_threads"] = value["initializer_proof_threads"]
        need(reference == canonical, "REFERENCE_RESOURCE_BUDGET_CHANGED")
        paths = [plans / "reference-plan.json"] + requests
        if cell["cell"] in ("READINESS", "M3", "M4", CAPACITY_CELL):
            path = plans / "concurrent-plan.json"
            need(read(path) == concurrent_plan(cell, plans / "reference-plan.json", value), "EXACT_V5_WORKLOAD")
            paths.append(path)
        for path in paths:
            relative = str(path.relative_to(output)); expected_names.add(relative)
            private(path)
            need(pins.get(relative) == digest(path), "PREPARED_INPUT_CHANGED")
    need(set(pins) == expected_names, "COMPLETE_PREPARED_INPUT_CENSUS")
    return receipt


def prepare(args):
    value, _, runtime, _, run = preflight(args, initialized=True)
    output = b.private_directory(Path(value["output_directory"]), create=True)
    atomic(output / "preparation-once.json", dict(schema="cec-llwr-b1-preparation-once-v1", status="ATTEMPTED_NO_AUTORETRY",
        plan_sha256=digest(args.plan), manifest_sha256=run.manifest_hash))
    b.private_directory(Path(value["socket_root"]), create=True)
    common = load("scripts/cec-contention-recovery.py", "llwr_healthy_address_lifecycle")
    logs = output / "address-logs"; logs.mkdir(mode=0o700)
    records = []
    wallet = run.path / run.manifest["binaries"]["wallet"]["file"]
    need(digest(wallet) == runtime["roles"]["wallet"]["sha256"], "EXACT_ADDRESS_CLI")
    with (run.path / "wallet-benchmark.lock").open("a+b") as lease:
        fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        def provider(config):
            data = b.supervised_command(common, [str(wallet), "address", "--config", str(config)], logs,
                "address-" + str(len(records)), 120, records, parse_json=True)
            need(type(data) is dict and type(data.get("address")) is str, "ACTUAL_ADDRESS_SETUP_FAILED")
            return data["address"]
        try:
            pins = prepare_all(value, run, output, provider)
            atomic(output / "prepared.json", dict(schema="cec-llwr-b1-prepared-v1",status="PREPARED",
                plan_sha256=digest(args.plan),manifest_sha256=run.manifest_hash,files_sha256=pins,
                address_commands_sha256=hashlib.sha256(encoded(records)).hexdigest(),all_prepared_before_runtime_open=True))
        finally:
            atomic(output / "address-commands.json", records)
    return dict(status="NOT_RUN",preparation="PREPARED",measured=1122,native_started=False)


def timely(row):
    return (row.get("status") == "PASS" and row.get("timely") is True
            and row.get("observed_in_late_census") is not True
            and row.get("checkpointed") is True and row.get("spendable") is True
            and type(row.get("finished_ns")) is int and type(row.get("deadline_ns")) is int
            and row["finished_ns"] <= row["deadline_ns"])


def validate_trace(cell, trace, reference_sha, concurrent_sha, manifest_sha, executable_sha):
    need(trace.get("schema") == "cec-llwr-runtime-healthy-trace-v1" and trace.get("arm") == "B1"
         and trace.get("cell") == cell["cell"] and trace.get("status") in ("PASS", "FAIL"), "PRODUCER_TRACE_SCHEMA")
    bind = trace["binding"]
    observing = cell.get("timing_policy") == TIMING_POLICY
    need(bind["schema"] == "cec-llwr-runtime-benchmark-binding-v1" and bind["arm"] == "B1" and bind["cell"] == cell["cell"]
         and bind["reference_plan_sha256"] == reference_sha and bind["concurrent_plan_sha256"] == concurrent_sha
         and bind["manifest_sha256"] == manifest_sha and bind["adapter_sha256"] == executable_sha
         and bind["late_census_never_promotes_timely_status"] is True
         and bind["action_seconds"] == release_action_seconds(cell) and bind["drain_seconds"] == 600
         and bind["runtime_retained"] == (cell["cell"] == "M2"), "ACTUAL_PRODUCER_BINDING")
    need(bind["per_admitted_wallet_proof_threads"] == 2
         and bind["status_poll_interval_ms"] == 1000 and bind["recipient_poll_interval_ms"] == 1000
         and bind["max_polls_per_action_per_role"] == (None if observing else release_action_seconds(cell)) and bind["reference_artifact_timeout_ms"] == 2000
         and bind["late_census_polls_per_original_per_role_max"] == (None if observing else 600)
         and bind["serial_completion_seconds"] == cell.get("serial_completion_seconds")
         and bind["active_actor_limit"] == (6 if cell["cell"] == "M2" else
             cell.get("issuer_workers",2)+1 if cell["cell"] in ("READINESS","M3","M4",CAPACITY_CELL) else 2),
         "ACTUAL_DRIVER_TIMEOUT_OBSERVATION_BINDING")
    if cell["cell"] in ("READINESS", "M3", "M4", CAPACITY_CELL):
        resources = cell.get("preparation_resources") if cell["cell"] in ("M4",CAPACITY_CELL) else None
        preparation_workers = resources["preparation_workers"] if resources else 4
        retained_stage = cell.get("retained_stage_payments") == 100
        if retained_stage:
            need(cell["cell"] == "M4" and observing and bind.get("retained_mode") is True
                 and bind.get("retained_stage_payments") == 100 and len(cell["actions"]) == 100
                 and bind["active_sender_limit"] == cell.get("issuer_workers",2)
                 and bind.get("retained_preflight_workers") == cell.get("issuer_workers",2)
                 and bind["actual_sender_proof_jobs_bound"] == 0 and bind["m4_preparation_workers"] == 0
                 and bind.get("m4_preparation_proof_jobs_bound") == 0
                 and bind.get("m4_preparation_sender_submission_pool_threads_allocated_bound") == 0
                 and bind.get("m4_preparation_shared_rayon_pool_width") is None
                 and bind.get("m4_preparation_resources") is None
                 and bind.get("initializer_scope") == "HISTORICAL_DECLARATION_NO_INITIALIZATION_IN_CONTINUATION"
                 and bind.get("stage_scope") == ("M4_COMPLETED1_REMAINING99_V1" if cell.get("retained_completed_payments") == 1 else "OWNER_SELECTED_STAGE100_DIAGNOSTIC_ORIGINAL_FULL1000_PLAN_IMMUTABLE")
                 and bind["arrival_interval_ms"] == cell["arrival_interval_ms"]
                 and bind["offered_interval_ms"] == (100-cell.get("retained_resumed_payments",0))*cell["arrival_interval_ms"], "ACTUAL_RETAINED_STAGE100_RESOURCES")
        else:
            need(bind["active_sender_limit"] == cell.get("issuer_workers",2)
                 and bind["actual_sender_proof_jobs_bound"] == cell.get("issuer_workers",2)
                 and bind["m4_preparation_workers"] == preparation_workers and bind["arrival_interval_ms"] == cell["arrival_interval_ms"]
                 and bind["offered_interval_ms"] == cell["offered_interval_ms"], "ACTUAL_BULK_RESOURCE_BINDING")
        if cell["cell"] in ("M4", CAPACITY_CELL) and not retained_stage:
            need(bind["m4_preparation_shared_rayon_pool_width"] == preparation_workers, "ACTUAL_M4_SHARED_POOL")
            if resources is not None:
                need(bind.get("m4_preparation_resources") == resources, "ACTUAL_M4_RESOURCE_BINDING")
        if cell.get("release_profile") is not None:
            need(bind.get("release_profile") == cell["release_profile"], "ACTUAL_M4_RELEASE_PROFILE")
            if cell["release_profile"] in (RELEASE_PROFILE14, RELEASE_PROFILE_V3):
                need(bind.get("release_lane_cpu_opportunities") == (30 if cell["release_profile"] == RELEASE_PROFILE_V3 else 32), "ACTUAL_M4_RELEASE_CPU_BINDING")
    observing = cell.get("timing_policy") == TIMING_POLICY
    need(bind.get("timing_policy") == cell.get("timing_policy"), "ACTUAL_TIMING_POLICY_BINDING")
    if observing:
        need(bind.get("target_max_polls_per_action_per_role") == release_action_seconds(cell)
             and bind.get("target_late_census_polls_per_original_per_role_max") == 600
             and type(bind.get("operational_poll_attempt_ceiling_per_loop")) is int
             and 0 < bind["operational_poll_attempt_ceiling_per_loop"] <= math.ceil(bind.get("execution_deadline_ns",0)/10**9)+1
             and bind.get("operational_poll_bound_scope") == "per_loop;actual_per_role_counts_in_rows.query_counts;errors_count;no_rearm",
             "ACTUAL_OPERATIONAL_POLL_BINDING")
        need(type(trace.get("genuine_failure_seen")) is bool, "ACTUAL_STICKY_FAILURE_BINDING")
        need(trace.get("target_status") == trace["status"]
             and trace.get("completion_status") in ("COMPLETE", "INCOMPLETE")
             and trace.get("execution_status") in ("COMPLETE", "SAFETY_LIMIT", "FAILED")
             and type(bind.get("execution_deadline_ns")) is int and bind["execution_deadline_ns"] > 0
             and type(bind.get("execution_deadline_monotonic_ns")) is int
             and type(trace.get("execution_safety_end_ns")) is int
             and 0 < trace["execution_safety_end_ns"] <= bind["execution_deadline_ns"],
             "ACTUAL_EXECUTION_OBSERVATION_BINDING")
    rows = trace["observations"]
    need(type(rows) is list and len(rows) == len(cell["actions"]), "TRACE_COMPLETE_DENOMINATOR")
    expected = sum(a["sample"] == "measured" for a in cell["actions"])
    need(trace["measured_denominator"] == expected, "MEASURED_DENOMINATOR")
    for index, (row, action) in enumerate(zip(rows,cell["actions"])):
        need(not row.get("completed_before_c") or cell.get("retained_completed_payments") == 1 and index == 0, "M4_C_CARRY_SCOPE")
        need(row["index"] == index and row["sample"] == action["sample"] and row["status"] in TERMINALS[:-1], "TRACE_ACTION_PARTITION")
        for key in ("dispatched", "admitted"):
            need(row.get(key) is None or type(row[key]) is bool, "OBSERVATION_TRISTATE")
        need(row.get("tx_id_hex") is None or HEX.fullmatch(row["tx_id_hex"]), "PRIVATE_TRANSACTION_ID_SHAPE")
        need(row["status"] != "PASS" or timely(row), "FALSE_TIMELY_COMPLETION")
        need(row.get("error_code") is None or type(row["error_code"]) is str,"FIXED_SAFE_ERROR_FIELD")
        if observing:
            first = row.get("first_genuine_error_code")
            need("first_genuine_error_code" in row and (first is None or type(first) is str and SAFE.fullmatch(first))
                 and type(row.get("observed_error_codes")) is list
                 and all(type(code) is str and SAFE.fullmatch(code) for code in row["observed_error_codes"]), "ACTUAL_STICKY_ROW_FAILURE_BINDING")
        for interval in row.get("offset_intervals_ns", {}).values():
            need(interval is None or (type(interval) is list and len(interval) == 2
                 and all(type(x) is int and x >= 0 for x in interval) and interval[0] <= interval[1]), "ACTUAL_STAGE_INTERVAL_BOUNDS")
    need(trace["measured_timely_spendable"] == sum(timely(r) for r in rows if r["sample"] == "measured"), "TRACE_TIMELY_COUNT")
    if observing:
        need(trace.get("completion_status") != "COMPLETE" or trace_completed(trace), "FALSE_AUTHENTICATED_COMPLETION")
    if cell.get("release_profile") == RELEASE_PROFILE_V3 and cell["cell"] == "M4" and (trace["status"] == "PASS" or observing and trace_completed(trace)):
        age = trace.get("release_capacity_observation",{}).get("public_age",{})
        need(age.get("status") == "PASS_NATIVE_ANCESTRY_AGE_ONLY" and age.get("anchor_population") == cell.get("retained_age_population",cell.get("retained_stage_payments",1000))
             and age.get("current_tip_bracket_equal") is True and age.get("before_after_equal") is True
             and type(age.get("max_suffix_checkpoints")) is int and age["max_suffix_checkpoints"] >= 0
             and type(age.get("max_all_raw_suffix_entries")) is int and age["max_all_raw_suffix_entries"] >= 0
             and age.get("helper_exit_code") == 0 and age.get("helper_reaped") is True,
             "ACTUAL_V3_ALL_HELD_PUBLIC_AGE_BINDING")
        if observing:
            need(age.get("timing_policy") == TIMING_POLICY and age.get("target_status") in ("PASS", "FAIL")
                 and age.get("target_status") == ("PASS" if age["max_suffix_checkpoints"] <= 655 and age["max_all_raw_suffix_entries"] <= 4 else "FAIL")
                 and age.get("target_max_suffix_checkpoints") == 655 and age.get("target_max_all_raw_suffix_entries") == 4
                 and age.get("hard_max_authenticated_height") == 2048
                 and type(age.get("authenticated_height")) is int and 1 <= age["authenticated_height"] <= 2048
                 and age["max_suffix_checkpoints"] <= age["authenticated_height"]
                 and type(age.get("public_export_bytes")) is int and 0 < age["public_export_bytes"] <= 4*1024**3
                 and age["max_all_raw_suffix_entries"] <= age["public_export_bytes"]
                 and age.get("helper_mode") == "FULL_FROM_GENESIS_NATIVE_V0"
                 and age.get("application_validation") == "NOT_PERFORMED_NATIVE_AGE_ONLY", "ACTUAL_OBSERVATIONAL_PUBLIC_AGE_BOUND")
        else:
            need(age["max_suffix_checkpoints"] <= 655 and age["max_all_raw_suffix_entries"] <= 4,
                 "ACTUAL_V3_ALL_HELD_PUBLIC_AGE_BINDING")
    return rows


def validate_age_journal_reference(path, detail, trace):
    """Authenticate the compact live age event against its full private receipt."""
    expected = trace.get("release_capacity_observation",{}).get("public_age")
    need(type(expected) is dict and expected.get("status") == "PASS_NATIVE_ANCESTRY_AGE_ONLY"
         and type(expected.get("anchor_population")) is int and expected["anchor_population"] in (99,100,1000),
         "M4_AGE_JOURNAL_TRACE_BINDING")
    need(type(detail) is dict and detail.get("schema") == "cec-llwr-m4-age-journal-reference-v1"
         and detail.get("full_receipt_preserved_in_trace") is True,
         "M4_AGE_JOURNAL_REFERENCE_SCHEMA")
    pin = detail.get("full_driver_receipt")
    size = detail.get("full_driver_receipt_bytes")
    need(type(pin) is dict and set(pin) == {"path","sha256"} and type(pin["path"]) is str
         and type(pin["sha256"]) is str and HEX.fullmatch(pin["sha256"])
         and type(size) is int and 0 < size <= 64*1024**2, "M4_AGE_JOURNAL_REFERENCE_SCHEMA")
    sibling = Path(path).parent/"m4-public-age-driver-receipt.json"
    need(Path(path).is_absolute() and pin["path"] == str(sibling), "M4_AGE_JOURNAL_REFERENCE_PATH")
    try:
        need(sibling.resolve(strict=True) == sibling, "M4_AGE_JOURNAL_REFERENCE_PATH")
        with os.fdopen(os.open(sibling,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
                 and info.st_size == size, "M4_AGE_JOURNAL_RECEIPT_METADATA")
            raw = stream.read(size+1)
        need(len(raw) == size and hashlib.sha256(raw).hexdigest() == pin["sha256"], "M4_AGE_JOURNAL_RECEIPT_CHANGED")
        full = json.loads(raw,object_pairs_hook=b.pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(Refused("M4_AGE_JOURNAL_RECEIPT_ENCODING")))
    except (OSError,ValueError,UnicodeError):
        raise Refused("M4_AGE_JOURNAL_RECEIPT_UNREADABLE") from None
    need(full == expected and encoded(full) == encoded(expected), "M4_AGE_JOURNAL_TRACE_DISAGREEMENT")
    compact = dict(schema="cec-llwr-m4-age-journal-reference-v1",full_driver_receipt=pin,
                   full_driver_receipt_bytes=size,full_receipt_preserved_in_trace=True)
    for key in ("status","anchor_population","authenticated_height","all_held_barrier_ns","age_phase_started_ns",
                "preparation_clock_epoch","new_driver_age_call_started_ns","new_driver_live_held_barrier_ns",
                "new_driver_original_recheck_completed_ns","new_driver_held_count","new_driver_previously_released_count",
                "final_tip_observation_driver_bounds_ns","age_receipt_returned_ns"):
        if key in expected: compact[key] = expected[key]
    need(detail == compact and encoded(detail) == encoded(compact), "M4_AGE_JOURNAL_COMPACT_DISAGREEMENT")


def event_population(path, trace=None):
    allowed = {"late_verified_checkpoint","late_owned_recipient_witness","post_cutoff_recipient_data",
               "post_cutoff_original_status","post_cutoff_receipt_unobserved","fixed_drain_ended_before_cleanup",
               "serial_actions_ended_late_drain_started","serial_late_drain_ended_before_cleanup",
               "fixed_offer_window_started","fixed_offer_window_ended","actual_dispatch_observed","validator_admission_observed"}
    counts, total, lines, age_frames = Counter(),0,0,0
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as stream:
        need(stat.S_ISREG(os.fstat(stream.fileno()).st_mode),"REGULAR_EVENT_EVIDENCE")
        while raw := stream.readline(256*1024+1):
            total += len(raw);lines += 1
            need(len(raw) <= 256*1024 and total <= 1024**3 and lines <= 2000000
                 and raw.endswith(b"\n"),"COMPLETE_BOUNDED_FINAL_EVENT_JOURNAL")
            row = json.loads(raw,object_pairs_hook=b.pairs)
            need(row.get("schema") == "cec-llwr-runtime-event-v1","FINAL_EVENT_SCHEMA")
            if trace is not None and row.get("stage") == "m4_public_age_verified":
                age_frames += 1
                validate_age_journal_reference(path,row.get("detail"),trace)
            if row.get("stage") in allowed: counts[row["stage"]] += 1
    if trace is not None:
        expected = trace.get("release_capacity_observation",{}).get("public_age") or {}
        need(type(expected) is dict, "M4_AGE_JOURNAL_TRACE_BINDING")
        need(age_frames == int(expected.get("status") == "PASS_NATIVE_ANCESTRY_AGE_ONLY"), "M4_AGE_JOURNAL_FRAME_COUNT")
    return {stage:counts[stage] for stage in sorted(allowed)}


def population(rows, sample, planned, execution_deadline_ns=None):
    selected = [r for r in rows if r["sample"] == sample]
    need(len(selected) == planned, "POPULATION_DENOMINATOR")
    terminal = {name:sum(r["status"] == name for r in selected) for name in TERMINALS}
    need(sum(terminal.values()) == planned, "DISJOINT_TERMINAL_PARTITION")
    lifecycles = {key:dict(observed_true=sum(r.get(key) is True for r in selected),
        observed_false=sum(r.get(key) is False for r in selected),unknown=sum(r.get(key) is None for r in selected))
        for key in ("constructed", "offered", "local_admitted", "dispatched", "admitted", "authenticated_final", "checkpointed", "spendable")}
    elapsed = [r["finished_ns"]-r["started_ns"] for r in selected if timely(r) and type(r.get("started_ns")) is int]
    intervals = {}
    for stage in ("first_dispatch", "admission", "constructed_durable", "authenticated_final"):
        spans = [r.get("offset_intervals_ns", {}).get(stage) for r in selected]
        spans = [span for span in spans if span is not None]
        intervals[stage] = dict(observed=len(spans),driver_origin_bounds_ns=spans,
            explanation="Bounds retain backend clock origin uncertainty; no midpoint or summed shared work")
    result = dict(planned=planned,terminal_partition=terminal,lifecycle_counts_overlap=True,lifecycle=lifecycles,
        timely_spendable=sum(timely(r) for r in selected),late_spendable=sum(r["status"] == "LATE" and r.get("spendable") is True for r in selected),
        timely_elapsed_ns=dict(samples=elapsed,median=None if not elapsed else statistics.median(elapsed)),stage_intervals=intervals,
        unavailable_work_counters=None,unavailable_work_reason="No comparable exclusive production work-counter instrumentation")
    if execution_deadline_ns is not None:
        authenticated = [row for row in selected if completed(row, execution_deadline_ns)]
        samples = sorted(row["finished_ns"]-row["started_ns"] for row in authenticated
            if type(row.get("started_ns")) is int and 0 <= row["started_ns"] <= row["finished_ns"])
        def rank(percent):
            return samples[max(0,(len(samples)*percent+99)//100-1)] if samples else None
        result["authenticated_completion_elapsed_ns"] = dict(samples=samples, sample_count=len(samples),
            completed_count=len(authenticated), latency_unavailable_completed_count=len(authenticated)-len(samples),
            p50=rank(50), p95=rank(95), p99=rank(99), maximum=max(samples) if samples else None,
            incomplete_count=planned-len(authenticated),
            unresolved_count=sum(row["status"] in ("UNKNOWN", "NOT_RUN") for row in selected),
            censored_count=sum(row["status"] in ("UNKNOWN", "NOT_RUN", "NOT_DISPATCHED") for row in selected),
            failed_count=sum(row["status"] == "FAIL" for row in selected),
            quantile_method="nearest_rank", scope="actual_user_action_to_authenticated_owned_completion_including_LATE; driver_monotonic_offsets; no_throughput_bound")
    return result


def blank_rows(cell):
    return [dict(index=i,sample=a["sample"],status="NOT_RUN",tx_id_hex=None) for i,a in enumerate(cell["actions"])]


def sample_populations(cell, rows, execution_deadline_ns=None):
    measured = population(rows,"measured",sum(a["sample"] == "measured" for a in cell["actions"]),execution_deadline_ns)
    warmup = population(rows,"warmup",sum(a["sample"] == "warmup" for a in cell["actions"]),execution_deadline_ns)
    return dict(control=measured,control_warmup=warmup) if cell["cell"] == CAPACITY_CELL else dict(measured=measured,warmup=warmup)


def release_feasibility(cycle_max_ns, completion_max_ns):
    """Empirical fixed-population envelope, not a service-time guarantee."""
    if not all(type(value) is int and 0 <= value <= 600000000000 for value in (cycle_max_ns,completion_max_ns)):
        return None
    workers, maximum_response, last_completion = [0]*13, 0, 0
    for index in range(1000):
        offered = index*250000000
        worker = min(range(13),key=lambda slot:(workers[slot],slot))
        workers[worker] = max(offered,workers[worker])+cycle_max_ns+6090738361
        complete = workers[worker]+2*completion_max_ns
        maximum_response = max(maximum_response,complete-offered)
        last_completion = max(last_completion,complete)
    return dict(population=1000,issuer_workers=13,arrival_interval_ns=250000000,
        maximum_control_issuer_cycle_ns=cycle_max_ns,maximum_control_offer_to_owned_ns=completion_max_ns,
        aged_suffix_surcharge_ns=6090738361,recipient_margin_multiplier=2,
        maximum_projected_response_ns=maximum_response,last_projected_completion_ns=last_completion,
        action_bound_ns=600000000000,cutoff_bound_ns=850000000000,
        fits=maximum_response <= 600000000000 and last_completion <= 850000000000,
        scope="empirical_maxima_envelope; not_1000_acceptance_or_service_time_bound")


def capacity_gate(trace):
    """Finite real-control evidence reducer; no throughput claim from mocks."""
    observation = trace.get("release_capacity_observation", {})
    rows = trace.get("observations", [])
    controls = rows[1:] if len(rows) == 65 else []
    origin = observation.get("offer_started_ns")
    valid_origin = type(origin) is int and origin >= 0
    end = origin + 16000000000 if valid_origin else None
    held_at = observation.get("held_at_ns")
    held = (observation.get("held_count") == 64 and type(held_at) is int and valid_origin
            and 0 <= held_at <= origin and observation.get("offer_count") == 64
            and observation.get("arrival_interval_ms") == 250 and observation.get("offered_interval_ms") == 16000)
    queues, cycles = [], []
    admitted = len(controls) == 64 and valid_origin
    for row in controls:
        offsets = row.get("offsets_ns", {})
        offered, start, finish = row.get("started_ns"), offsets.get("bounded_worker_admitted"), offsets.get("issuer_cycle_complete")
        valid = all(type(v) is int for v in (offered,start,finish)) and offered <= start <= finish
        if valid:
            queues.append(start-offered); cycles.append(finish-start)
        admitted = admitted and valid and origin <= offered < end and origin <= start < end
    queue_max = max(queues) if len(queues) == 64 else None
    cycle_total = sum(cycles) if len(cycles) == 64 else None
    complete = len(rows) == 65 and all(type(row.get("index")) is int and row["index"] == index
        and row.get("sample") == ("warmup" if index == 0 else "measured")
        and timely(row) and row.get("dispatched") is True and row.get("admitted") is True
        and row.get("authenticated_final") is True for index,row in enumerate(rows))
    if trace.get("binding",{}).get("release_profile") == RELEASE_PROFILE_V3:
        offered_in_window = len(controls) == 64 and valid_origin and all(
            type(row.get("started_ns")) is int and origin <= row["started_ns"] < end for row in controls)
        full_cycles = len(cycles) == 64 and all(
            type(row.get("deadline_ns")) is int and row["offsets_ns"]["issuer_cycle_complete"] <= row["deadline_ns"] for row in controls)
        completions = [row["finished_ns"]-row["started_ns"] for row in controls
            if type(row.get("finished_ns")) is int and type(row.get("started_ns")) is int and row["finished_ns"] >= row["started_ns"]]
        forecast = release_feasibility(max(cycles),max(completions)) if len(cycles) == len(completions) == 64 else None
        return dict(schema="cec-llwr-m4-release-capacity-gate-v3",status="PASS" if held and offered_in_window and complete and full_cycles and forecast is not None and forecast["fits"] else "FAIL",
            planned_controls=64,completed_controls=sum(timely(row) for row in controls),
            maximum_queue_wait_ns=queue_max,issuer_cycle_count=len(cycles),issuer_cycle_total_ns=cycle_total,
            mean_issuer_cycle_ns=cycle_total//64 if cycle_total is not None else None,
            all_held_before_offer=bool(held),all_admitted_in_offer_window=bool(admitted),timely_complete=complete,
            all_offered_in_offer_window=bool(offered_in_window),all_issuer_cycles_within_action=bool(full_cycles),
            feasibility=forecast,scope="64_finite_full_lifecycle_controls; queue_and_mean_are_observations; not_1000_acceptance")
    passed = (held and admitted and complete and queue_max is not None and queue_max <= 250000000
              and cycle_total is not None and cycle_total <= 64*2500000000)
    return dict(schema="cec-llwr-m4-release-capacity-gate-v1",status="PASS" if passed else "FAIL",
        planned_controls=64,completed_controls=sum(timely(row) for row in controls),
        maximum_queue_wait_ns=queue_max,issuer_cycle_count=len(cycles),issuer_cycle_total_ns=cycle_total,
        mean_issuer_cycle_ns=cycle_total//64 if cycle_total is not None else None,
        all_held_before_offer=bool(held),all_admitted_in_offer_window=bool(admitted),timely_complete=complete,
        queue_bound_ns=250000000,mean_cycle_bound_ns=2500000000,
        scope="64_finite_prepared_controls; occupancy_not_CPU; not_1000_acceptance")


def partial_rows(cell, directory):
    """Interrupted journal projections are DATA, never timely completion.

    A final trace is preferred. A private event tail can retain exact IDs when
    its producer supplies them. If the bytes cannot establish every association,
    final native census refuses unaccounted effects rather than inventing IDs.
    """
    initial = directory / "plans/trace/initial-trace.json"
    rows = read(initial,128*1024**2)["observations"] if initial.exists() else blank_rows(cell)
    need(len(rows) == len(cell["actions"]),"PARTIAL_TRACE_DENOMINATOR")
    for row in rows:
        row.update(status="UNKNOWN",timely=None)
    journal = directory / "plans/trace/events.jsonl"
    if not journal.exists():
        return rows
    total, count = 0, 0
    with os.fdopen(os.open(journal,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode),"REGULAR_JOURNAL_REQUIRED")
        while raw := stream.readline(256*1024+1):
            total += len(raw);count += 1
            need(len(raw) <= 256*1024 and total <= 1024**3 and count <= 2000000,"BOUNDED_EVENT_JOURNAL")
            if not raw.endswith(b"\n"):
                break  # Interrupted incomplete frame remains unobserved.
            event = json.loads(raw,object_pairs_hook=b.pairs)
            need(event.get("schema") == "cec-llwr-runtime-event-v1","PRIVATE_EVENT_SCHEMA")
            if event.get("stage") == "preparation_no_offer":
                for row in rows:
                    if row["sample"] == "measured":
                        need(row.get("dispatched") is not True, "PREPARATION_NO_OFFER_DISPATCH_CONTRADICTION")
                        row.update(dispatched=False,offered=False,status="NOT_DISPATCHED",timely=False)
                continue
            index = event.get("index")
            need(type(index) is int and index >= 0,"PRIVATE_EVENT_INDEX")
            if index >= len(rows):
                continue  # Producer's usize::MAX denotes whole-cell events.
            row, stage, detail = rows[index],event["stage"],event["detail"]
            if isinstance(detail,dict):
                tx = detail.get("transaction_id_hex")
                if tx is not None:
                    need(type(tx) is str and HEX.fullmatch(tx)
                         and row.get("tx_id_hex") in (None,tx),"PARTIAL_ID_ASSOCIATION")
                    row["tx_id_hex"] = tx
            if stage == "user_action":
                row.update(started_ns=event["offset_ns"],offered=True)
            if stage == "actual_dispatch_observed": row["dispatched"] = True
            if stage == "validator_admission_observed": row["admitted"] = True
            if stage == "locally_admitted": row["local_admitted"] = True
            if stage in ("constructed_durable_observed","proof_held","released"): row["constructed"] = True
    return rows


def retain_unfinished(result, output):
    for cell in cells(result):
        if any(row["id"] == cell["id"] for row in result["cells"]):
            continue
        directory = output / cell["id"]
        started = (directory / "logs/driver.stdout").exists() or (directory / "logs/driver/stdout").exists()
        rows = partial_rows(cell,directory) if started else blank_rows(cell)
        path = directory / "private-observations.json"
        if not path.exists(): atomic(path,rows)
        result["cells"].append(dict(id=cell["id"],status="UNKNOWN" if started else "NOT_RUN",
            included_in_healthy=cell["cell"] not in ("PILOT", "READINESS", CAPACITY_CELL),
            **sample_populations(cell,rows,0 if result.get("timing_policy") == TIMING_POLICY else None)))


def validate_release_genesis_population(network, generated):
    """Allocation notes differ from two-action genesis commitment slots."""
    notes = sum(len(wallet["allocations_atomic"]) for wallet in network["wallets"])
    capacity = generated.get("capacity")
    need(type(capacity) is dict and type(capacity.get("genesis_allocation_count")) is int
         and capacity["genesis_allocation_count"] == notes,
         "RELEASE_CONTROL_ACTUAL_GENESIS_NOTES")
    # Canonical generate_genesis chunks two outputs; the native builder pads
    # a final single output to two actions, both retained by Ledger::initialize.
    slots = 2 * ((notes + 1) // 2)
    need(type(generated.get("tree_size")) is int and generated["tree_size"] == slots,
         "RELEASE_CONTROL_ACTUAL_GENESIS_SLOTS")


def monetary_census(value, observed, verified, native_ids, generated):
    """Pure accounting over independently authenticated Ledger results and IDs."""
    need(verified.get("status") == "PASS" and verified.get("validators") == 9, "NINE_INDEPENDENT_SIGNED_REPLAYS")
    known, partitions, unknown, actions = {}, Counter(), 0, []
    planned_partitions = Counter()
    for cell, rows in observed:
        need(len(rows) == len(cell["actions"]), "CENSUS_ALL_PLANNED_ACTIONS")
        for row in rows:
            sample = "release_control" if cell["cell"] == CAPACITY_CELL else "pilot" if cell["cell"] == "PILOT" else "readiness" if cell["cell"] == "READINESS" and row["sample"] == "measured" else row["sample"]
            planned_partitions[sample] += 1
            tx = row.get("tx_id_hex")
            included = tx is not None and tx in native_ids
            if tx is not None:
                need(type(tx) is str and HEX.fullmatch(tx) and tx not in known, "UNIQUE_PRODUCER_ID_ASSOCIATION")
                known[tx] = sample
            need(not timely(row) or included, "TIMELY_EFFECT_MISSING_FROM_SIGNED_LEDGER")
            need(not row.get("checkpointed") or included, "CHECKPOINTED_EFFECT_MISSING_FROM_SIGNED_LEDGER")
            if included:
                partitions[sample] += 1
            elif row.get("dispatched") is not False and row["status"] not in ("NOT_RUN", "NOT_DISPATCHED"):
                unknown += 1
            actions.append(dict(cell=cell["id"],sample=sample,tx_id_hex=tx,terminal=row["status"],timely=timely(row),native_height=native_ids.get(tx)))
    modern = healthy_profile(value)
    expected_partitions = dict(measured=1122,warmup=6,readiness=10) if modern else dict(measured=1122,warmup=5,pilot=2)
    release = declared_release_profile(value)
    if release:
        expected_partitions["release_control"] = 65
    need(planned_partitions == expected_partitions, "CENSUS_DECLARED_FULL_DENOMINATORS")
    need(set(native_ids) <= set(known), "UNACCOUNTED_NATIVE_EFFECT")
    effects = len(native_ids)
    state = verified["verified"]
    slots = int(generated["tree_size"]) + 2*effects
    declared = shape(value)
    funded = declared["funded_atomic"]
    if release:
        validate_release_genesis_population(declared["network_plan"], generated)
    need(value["funded_atomic"] == int(generated["issued_atomic"]) == int(state["issued_atomic"]) == funded
         and int(state["burned_atomic"]) == effects and int(state["spent_count"]) == slots
         and int(state["tree_size"]) == slots, "ACTUAL_LEDGER_FEE_SUPPLY_CONSERVATION")
    return dict(status="PASS",scope="ALL_ACTUAL_EFFECTS_AT_CAPTURED_NINE_SIGNED_HEADS",
        expected_full_effects=declared["expected_full_effects"],unique_effects=effects,partitions={key:partitions[key] for key in expected_partitions},
        planned_partitions=dict(planned_partitions),known_producer_ids=len(known),unknown_monetary_outcomes=unknown,
        issued_atomic=str(funded),burned_atomic=str(effects),conserved_unburned_atomic=str(funded-effects),
        spent_count=slots,tree_size=slots,genesis_slot_count=int(generated["tree_size"]),ordinary_added_slots=2*effects,
        timely_results_unchanged=True), actions


def signed_corpus_paths(run, manifest, verified):
    height = verified["height"]
    need(type(height) is int and 1 <= height <= 4096,"FINITE_CLOSED_SIGNED_HEIGHT")
    root = run / verified["evidence"]
    need(root.resolve(strict=True) == root and root.is_relative_to(run / "evidence"),"CLOSED_SIGNED_CORPUS_SCOPE")
    operators = [row["operator_id"] for row in manifest["validators"]]
    need(len(operators) == len(set(operators)) == 9
         and all(re.fullmatch(r"v[0-9]{3}",name) for name in operators),"NINE_INDEPENDENT_OPERATOR_INPUTS")
    paths = [root / "result.json"]
    for operator in operators:
        paths.append(root / (operator + "-observer.log"))
        for number in range(1,height+1):
            paths.extend(root / operator / f"{kind}-{number}.json" for kind in ("block","commit"))
    return root,operators,paths


def hash_corpus(run, paths, maximum_file_bytes=64*1024**2):
    pins,total = {},0
    need(len(paths) <= 73760,"CLOSED_CORPUS_FILE_BOUND")
    for path in paths:
        private(path)
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            info = os.fstat(stream.fileno());total += info.st_size
            need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum_file_bytes and total <= 9*1024**3,
                 "CLOSED_SIGNED_CORPUS_BYTE_BOUND")
            pins[str(path.relative_to(run))] = hashlib.file_digest(stream,"sha256").hexdigest()
    return pins


def runtime_for_replay(value):
    need(HEX.fullmatch(value.get("runtime_build", "")),"EXACT_REPLAY_ARTIFACT_BUILD")
    artifacts = load("scripts/cec_artifacts.py","llwr_closed_artifact_selection")
    return artifacts.Store(ROOT / ".local/artifact-store").select(value["runtime_build"])[1]


def replay_images(run,manifest,runtime):
    pins = {}
    for role in ("generator","helper"):
        expected = runtime["roles"][role]
        actual = manifest["binaries"][role]
        need(actual["sha256"] == expected["sha256"] and type(expected["bytes"]) is int
             and 1 <= expected["bytes"] <= 8*1024**3,"EXACT_REPLAY_ROLE_AND_LENGTH")
        path = run / actual["file"]
        private(path)
        need(path.is_relative_to(run / "bin"),"ORACLE_ROLE_PATH_SCOPE")
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_size == expected["bytes"]
                 and info.st_mode & 0o222 == 0,"READONLY_EXACT_ORACLE_IMAGE")
            actual_hash = hashlib.file_digest(stream,"sha256").hexdigest()
        need(actual_hash == expected["sha256"],"ORACLE_IMAGE_CHANGED")
        pins[role] = dict(sha256=actual_hash,bytes=expected["bytes"])
    return pins


def runtime_environment():
    environment = {key:val for key,val in os.environ.items() if key in
                   {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR","LD_LIBRARY_PATH"}}
    environment.update(CEC_LAB_REPOSITORY=str(ROOT), CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"),
                       RAYON_NUM_THREADS="2", GOMAXPROCS="1", CEC_LLWR_ADMISSION_TIMING="1")
    return environment


def isolated_command(S, argv, logs, label, deadline, final_deadline, records, *, allow_failure=False, parse_json=False):
    directory = logs / label
    directory.mkdir(mode=0o700)
    start = time.monotonic()
    need(deadline > start and final_deadline > deadline+1.25, "HEALTHY_COMMAND_ABSOLUTE_RESERVE")
    receipt = S.isolated_supervise(argv, runtime_environment(), ROOT, directory,
        deadline-start, min(30,final_deadline-deadline), publication_seconds=1,
        whole_deadline=deadline, final_deadline=final_deadline)
    record = {key:receipt.get(key) for key in ("failure","primary_failure","cleanup_failure","finalization_failure",
        "exit_code","elapsed_seconds","cleanup","resources_closed","whole_deadline_monotonic",
        "cleanup_deadline_monotonic","publication_deadline_monotonic")}
    record.update(label=label,stdout_sha256=digest(directory/"stdout"),stderr_sha256=digest(directory/"stderr"))
    records.append(record)
    atomic(directory / "receipt.json", record)
    need(receipt["resources_closed"] is True and receipt["cleanup"]["remaining_owned"] == 0
         and receipt["cleanup"]["census_complete"] is True, "HEALTHY_COMMAND_CLEANUP_UNKNOWN")
    need(receipt["failure"] is None and (allow_failure or receipt["exit_code"] == 0), "HEALTHY_COMMAND_FAILED")
    return json.loads(receipt["stdout"],object_pairs_hook=b.pairs) if parse_json else receipt["exit_code"]


class LiveVerification:
    """One actual Run.verify capability, bound to immutable inputs in memory.

    The maintained RunContext routes each real replay through the repaired
    supervisor. Every node's files are pinned before that replay and revalidated
    afterward. This object cannot be reconstructed from a serialized PASS marker.
    """
    def __init__(self, value, run, S, logs, deadline):
        self.value = json.loads(json.dumps(value))
        self.run, self.S, self.logs, self.deadline = run, S, logs, deadline
        self.lab = sys.modules[type(run).__module__]
        self.calls, self.node_pins = [], {}
        self.runtime = runtime_for_replay(value)
        self.images = replay_images(run.path,run.manifest,self.runtime)
        self.source = source_binding()
        sentinel = read(run.path / "RUN-SENTINEL.json")
        need(sentinel.get("run_id") == run.manifest.get("run_id")
             and sentinel.get("canonical_path") == str(run.path)
             and digest(run.path / "RUN-SENTINEL.json") == run.manifest.get("sentinel_sha256"),
             "LIVE_REPLAY_RUN_SENTINEL_BINDING")
        self.trust_paths = [run.path / name for name in ("manifest.json","RUN-SENTINEL.json","engine-genesis.json",
            "generated-public.json","network-descriptor.json","app-state.json","profile/crypto-profile.json",
            "profile/crypto-lock.json","profile/verification-key.bin","profile/Cargo.lock")]
        self.trust_pins = hash_corpus(run.path,self.trust_paths)
        need(getattr(run,"_context",None) is None, "LIVE_REPLAY_CONTEXT_ALREADY_BOUND")
        context = self.lab.RunContext(self)
        context.bind(run)
        run._context = context
        try:
            self.verified = run.verify()
        finally:
            run._context = None
        need(len(self.calls) == 9 and hash_corpus(run.path,self.trust_paths) == self.trust_pins
             and source_binding() == self.source
             and replay_images(run.path,run.manifest,self.runtime) == self.images,
             "LIVE_REPLAY_INPUT_CHANGED")
        _, _, paths = signed_corpus_paths(run.path,run.manifest,self.verified)
        self.paths = paths+self.trust_paths
        self.pins = hash_corpus(run.path,self.paths)
        need(all(self.pins.get(k) == v for k,v in self.node_pins.items()), "LIVE_REPLAY_CAPTURE_CHANGED")

    def bind(self, run):
        need(run is self.run, "LIVE_REPLAY_RUN_BINDING")

    def profile_query(self, run, *args, **kwargs):
        raise Refused("LIVE_REPLAY_UNEXPECTED_PROFILE_QUERY")

    def request(self, run, *args, **kwargs):
        need(run is self.run and time.monotonic() < self.deadline, "LIVE_REPLAY_REQUEST_DEADLINE")
        return self.lab.request(*args, **kwargs)

    @contextlib.contextmanager
    def lease(self, run, exclusive=True):
        need(run is self.run, "LIVE_REPLAY_LEASE_BINDING")
        with private(run.path / "operation.lock").open("rb") as stream:
            fcntl.flock(stream.fileno(), (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            yield

    def replay(self, run, argv, log, seconds, workers):
        need(run is self.run and argv[0] == run.binary("generator") and argv[1] == "__replay"
             and argv[2] == str(run.path) and workers == run.manifest["resources"]["proof_workers"],
             "LIVE_REPLAY_EXACT_INTERFACE")
        directory, height = Path(argv[3]), int(argv[4])
        need(directory.is_relative_to(run.path / "evidence") and directory.name in
             {row["operator_id"] for row in run.manifest["validators"]}, "LIVE_REPLAY_OPERATOR")
        paths = [directory / f"{kind}-{h}.json" for h in range(1,height+1) for kind in ("block","commit")]
        before = hash_corpus(run.path,paths)
        now = time.monotonic()
        deadline = min(now+seconds,self.deadline-35)
        summary = isolated_command(self.S,argv,self.logs,directory.name,deadline,self.deadline,self.calls,parse_json=True)
        need(before == hash_corpus(run.path,paths), "LIVE_REPLAY_NODE_CHANGED")
        self.node_pins.update(before)
        atomic(log,summary)
        return dict(exit_code=0,elapsed_ns=int((time.monotonic()-now)*1e9),workers=workers)

    def close(self, value, verified, output):
        need(type(self) is LiveVerification and value == self.value and verified == self.verified
             and output.is_relative_to(self.run.path / "evidence")
             and self.source == source_binding()
             and hash_corpus(self.run.path,self.paths) == self.pins
             and replay_images(self.run.path,self.run.manifest,self.runtime) == self.images,
             "LIVE_REPLAY_REUSE_CHANGED_INPUT")
        paths = self.paths + [output / "prepared.json", output / "signed-replay.json"]
        pins = hash_corpus(self.run.path,paths)
        prepared = read(output / "prepared.json")
        need(prepared.get("plan_sha256") == value["_scenario_plan_sha256"]
             and prepared.get("manifest_sha256") == self.run.manifest_hash
             and read(output / "signed-replay.json") == verified, "LIVE_REPLAY_SELECTED_PLAN_CHANGED")
        receipt = dict(schema="cec-llwr-nine-closed-signed-inputs-v1",status="PASS",validators=9,
            height=verified["height"],network_plan_sha256=value["network_plan_sha256"],
            scenario_plan_sha256=value["_scenario_plan_sha256"],manifest_sha256=self.run.manifest_hash,
            generator_sha256=self.images["generator"]["sha256"],selected_runtime_build=value["runtime_build"],
            readonly_replay_images=self.images,verified_state_sha256=hashlib.sha256(encoded(verified["verified"])).hexdigest(),
            input_files_sha256=pins,before_after_equal=True,actual_replay_commands=self.calls,
            reuse_scope="ACTUAL_LIVE_RUN_VERIFY_IN_MEMORY_UNCHANGED_INPUTS")
        atomic(output / "signed-input-closure.json",receipt)
        return paths,pins


def close_signed_corpus(value, verified, run, manifest, output):
    """Actual9 replay over the hashed closed files, bounded before publication."""
    root,operators,paths = signed_corpus_paths(run,manifest,verified)
    prepared = read(output / "prepared.json")
    need(prepared.get("status") == "PREPARED" and prepared.get("plan_sha256") == value["_scenario_plan_sha256"]
         and prepared.get("manifest_sha256") == digest(run / "manifest.json"),"PREPARED_SELECTED_MANIFEST_CHANGED")
    sentinel = read(run / "RUN-SENTINEL.json")
    need(manifest.get("run_id") == sentinel.get("run_id") and sentinel.get("canonical_path") == str(run)
         and manifest.get("sentinel_sha256") == digest(run / "RUN-SENTINEL.json"),"SELECTED_RUN_SENTINEL_BINDING")
    paths += [run / name for name in ("manifest.json","RUN-SENTINEL.json","engine-genesis.json",
        "generated-public.json","network-descriptor.json","app-state.json","profile/crypto-profile.json",
        "profile/crypto-lock.json","profile/verification-key.bin","profile/Cargo.lock")]
    paths += [output / "prepared.json",output / "signed-replay.json"]
    runtime = runtime_for_replay(value)
    before_images = replay_images(run,manifest,runtime)
    before = hash_corpus(run,paths)
    need(read(root / "result.json") == verified,"VERIFIER_RESULT_FILE_BINDING")
    image_pin = manifest["binaries"]["generator"]
    executable = run / image_pin["file"]
    need(executable.resolve(strict=True) == executable and executable.is_relative_to(run / "bin")
         and digest(executable) == image_pin["sha256"],"EXACT_PRODUCTION_FULL_LEDGER_ORACLE")
    logs = output / "closed-signed-oracle";logs.mkdir(mode=0o700)
    common = load("scripts/cec-contention-recovery.py","llwr_healthy_closed_oracle")
    calls,start = [],time.monotonic()
    def interrupted(_number,_frame): raise Refused("CLOSED_ORACLE_INTERRUPTED")
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    for operator in operators:
        seconds = min(300,int(1200-(time.monotonic()-start)))
        need(seconds > 0,"WHOLE_CLOSED_SIGNED_ORACLE_DEADLINE")
        summary = b.supervised_command(common,[str(executable),"__replay",str(run),str(root / operator),str(verified["height"])],
            logs,operator,seconds,calls,parse_json=True)
        need(summary == verified["verified"],"INDEPENDENT_CLOSED_LEDGER_REPLAY_DISAGREEMENT")
    after = hash_corpus(run,paths)
    need(before == after,"SIGNED_INPUT_CHANGED_DURING_ACTUAL_REPLAY")
    need(runtime_for_replay(value) == runtime and replay_images(run,manifest,runtime) == before_images,
         "ARTIFACT_OR_REPLAY_IMAGE_CHANGED_DURING_READ")
    receipt = dict(schema="cec-llwr-nine-closed-signed-inputs-v1",status="PASS",validators=9,
        height=verified["height"],network_plan_sha256=value["network_plan_sha256"],
        scenario_plan_sha256=value["_scenario_plan_sha256"],
        manifest_sha256=digest(run / "manifest.json"),generator_sha256=image_pin["sha256"],
        selected_runtime_build=value["runtime_build"],readonly_replay_images=before_images,
        verified_state_sha256=hashlib.sha256(encoded(verified["verified"])).hexdigest(),
        input_files_sha256=before,before_after_equal=True,actual_replay_commands=calls)
    atomic(output / "signed-input-closure.json",receipt)
    return paths,before


def census_files(value, verified, live=None, retained=None, authentication=None):
    run = Path(value["run_directory"]); output = Path(value["output_directory"])
    if retained is not None:
        pilot = sys.modules.get("llwr_m4_prefix")
        need(pilot is not None, "RETAINED_LIVE_PREFIX_REQUIRED")
        pilot.retained_prefix(type("RetainedRun",(),{"path":run})(),retained["old_capture"],verified,authentication)
    height = verified["height"]
    need(type(height) is int and 1 <= height <= 4096, "FULL_REPLAY_HEIGHT_BOUND")
    evidence = run / verified["evidence"]
    need(evidence.resolve(strict=True) == evidence and evidence.is_relative_to(run / "evidence"), "ACTUAL_REPLAY_EVIDENCE")
    manifest = read(run / "manifest.json")
    inputs = [run / name for name in ("manifest.json","engine-genesis.json","generated-public.json",
                                      "network-descriptor.json","app-state.json")]
    inputs += [output / "prepared.json",output / "signed-replay.json"]
    for cell in (cells(value) if retained is None else [c for c in cells(value) if c["cell"] == "M4"]):
        directory = output / cell["id"]
        inputs.append(directory / "private-observations.json")
        if healthy_profile(value):
            for name in ("phase-selection.json","concurrent-plan.selected.json"):
                selected = directory / "plans" / name
                if selected.exists():
                    inputs.append(selected)
        for name in ("trace.json","initial-trace.json","binding.json","events.jsonl"):
            path = directory / "plans/trace" / name
            if path.exists(): inputs.append(path)
        if retained is not None:
            sidecar = directory / "plans/trace/m4-public-age-driver-receipt.json"
            if sidecar.exists(): inputs.append(sidecar)
    if retained is not None:
        inputs += [Path(p["path"]) for p in retained["pins"] if Path(p["path"]).is_relative_to(run)]
    before_inputs = hash_corpus(run,inputs,1024**3)
    need(read(output / "signed-replay.json") == verified,"CAPTURED_VERIFIED_SUMMARY_CHANGED")
    closed_paths,closed_pins = (live.close(value, verified, output) if live is not None
                               else close_signed_corpus(value,verified,run,manifest,output))
    blocks = evidence / manifest["validators"][0]["operator_id"]
    native_ids, hashes, total, times = {}, [], 0, []
    native = load("scripts/cec-p1-native.py","llwr_healthy_native_header")
    for number in range(1,height+1):
        path = blocks / f"block-{number}.json"
        total += path.stat().st_size
        need(total <= 1024**3, "SIGNED_HISTORY_BYTE_BOUND")
        envelope = read(path,48*1024**2)
        need(envelope.get("error") is None, "SIGNED_BLOCK_RPC_ERROR")
        block = envelope.get("result",envelope)
        need(int(block["block"]["header"]["height"]) == number, "SIGNED_BLOCK_HEIGHT_SEQUENCE")
        now = native.header_ns(block["block"]["header"]["time"])
        need(not times or now >= times[-1],"ACTUAL_SIGNED_HEADER_TIME_REWIND")
        times.append(now)
        entries = block["block"]["data"].get("txs") or []
        need(len(entries) <= 1024, "SIGNED_BLOCK_ENTRY_COUNT")
        for text in entries:
            need(type(text) is str and len(text) <= 2*b.LIMITS["max_checkpoint_bytes"], "SIGNED_ENTRY_BYTES")
            raw = base64.b64decode(text,validate=True)
            tx = k.native_entry_id(raw)
            need(tx not in native_ids, "DUPLICATE_NATIVE_EFFECT")
            native_ids[tx] = number
            hashes.append(hashlib.sha256(raw).hexdigest())
    need(block["block_id"]["hash"].lower() == verified["verified"]["native_tip_hex"].lower(), "ACTUAL_NATIVE_HEAD_PIN")
    observed = []
    for cell in cells(value):
        summary_path = output / cell["id"] / "private-observations.json"
        rows = read(summary_path,128*1024**2) if summary_path.exists() else blank_rows(cell)
        observed.append((cell,rows))
    if retained is not None:
        rows = read(output / "M4/private-observations.json",128*1024**2)
        observed = retained_observed(retained,rows)
    result, actions = monetary_census(value,observed,verified,native_ids,read(run / "generated-public.json"))
    if retained is not None:
        result.update(retained_effects(retained,rows,native_ids))
    atomic(output / "monetary-actions.json",actions)
    atomic(output / "native-entry-hashes.json",hashes)
    result.update(actions_sha256=digest(output / "monetary-actions.json"),native_entry_hashes_sha256=digest(output / "native-entry-hashes.json"))
    intervals = [after-before for before,after in zip(times,times[1:])]
    result["signed_header_interval_ns"] = dict(observed=len(intervals),minimum=min(intervals) if intervals else None,
        maximum=max(intervals) if intervals else None,median=statistics.median(intervals) if intervals else None)
    need(hash_corpus(run,closed_paths) == closed_pins,"SIGNED_CORPUS_CHANGED_DURING_CENSUS_READ")
    need(hash_corpus(run,inputs,1024**3) == before_inputs,"OBSERVATION_OR_GENESIS_INPUT_CHANGED_DURING_CENSUS")
    if retained is not None:
        for pin in retained["pins"]:
            retained_pin(pin,1024**3)
    atomic(output / "census-inputs-sha256.json",dict(schema="cec-llwr-census-input-closure-v1",status="PASS",
        input_files_sha256=before_inputs,before_after_equal=True,scenario_plan_sha256=value["_scenario_plan_sha256"],
        signed_input_closure_sha256=digest(output / "signed-input-closure.json")))
    result["signed_input_closure_sha256"] = digest(output / "signed-input-closure.json")
    result["census_inputs_sha256"] = digest(output / "census-inputs-sha256.json")
    return result


def stop_owned(run, common, deadline=None):
    """Independent cleanup paths; receipt/hash failure cannot skip termination."""
    errors = []
    try:
        run.stop()
    except BaseException:
        errors.append("RUN_STOP_FAILED")
    records = []
    try:
        records = run.processes()
    except BaseException:
        errors.append("PROCESS_RECORD_READ_FAILED")
    for record in records:
        try:
            if run.check_process(record):
                if deadline is None or time.monotonic()+16 < deadline:
                    run.terminate(record)
                else:
                    # Last bounded lane: authenticated pidfd SIGKILL, then the
                    # outer subreaper owns reaping. Do not start another15s wait
                    # after the cleanup alarm has already expired.
                    fd = os.pidfd_open(record["pid"])
                    try:
                        if run.check_process(record):
                            signal.pidfd_send_signal(fd,signal.SIGKILL)
                    finally:
                        os.close(fd)
        except BaseException:
            errors.append("AUTHENTICATED_TERMINATE_FAILED")
    if records and hasattr(run,"save_processes"):
        try:
            run.save_processes(records)
        except BaseException:
            errors.append("PROCESS_RECORD_SAVE_FAILED")
    try:
        common.reap_daemons(run)
    except BaseException:
        errors.append("RUN_REAP_FAILED")
    need(not any(run.check_process(r) for r in run.processes()), "OWNED_PROCESS_REMAINS")
    return errors


def inner(args):
    retained = None
    if read(args.plan).get("schema") == RETAINED_SCHEMA:
        value,store,_,auxiliary,run,retained = retained_preflight(args,charged=True,inner=True)
    else:
        value, store, _, auxiliary, run = preflight(args,initialized=True,prepared=True,inner=True)
    b.require_isolated_namespace(tuple(int(x) for x in args.parent_netns.split(":")))
    need(subprocess.run(["ip","link","set","lo","up"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
         stderr=subprocess.DEVNULL,timeout=10).returncode == 0,"LOOPBACK_SETUP_FAILED")
    libc = ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(36,1,0,0,0) == 0,"SUBREAPER_REQUIRED")
    load("scripts/cec-net-exec.py","llwr_candidate_net").drop_namespace_capabilities(libc)
    if healthy_profile(value):
        S = load("scripts/cec-llwr-owned-supervisor.py", "llwr_healthy_profile_supervisor")
        if "execution_phase" in value and not selected_completion(value) and observation_module().selected(value):
            return observation_module().controller(sys.modules[__name__], value, run, store, auxiliary, args, S, retained)
        return profile_controller(value, run, store, auxiliary, args, S, retained=retained)
    common = load("scripts/cec-contention-recovery.py","llwr_candidate_common")
    nsr = load("scripts/cec-nsr.py","llwr_candidate_nsr")
    output = Path(value["output_directory"])
    atomic(run.path / "LLWR-B1-HEALTHY-PHASE.json",dict(attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),phase="MEASUREMENT_STARTED"))
    images = output / "bin"; images.mkdir(mode=0o700)
    pin = auxiliary["roles"][ROLE]
    executable = images / ROLE; store.materialize(pin["sha256"],executable,pin["bytes"])
    result = dict(schema="cec-llwr-runtime-healthy-result-v1",arm="B1",status="RUNNING",planned=1122,
        warmups=5,pilot_payments=2,attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),
        manifest_sha256=run.manifest_hash,cells=[],cleanup="PENDING",commands=[])
    nsr.write(output / "result.json",result)
    start = time.monotonic()
    def interrupted(_number,_frame):
        raise Refused("WHOLE_RUN_INTERRUPTED_OR_DEADLINE")
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    signal.signal(signal.SIGALRM,interrupted);signal.alarm(WHOLE)
    def remaining(limit, *, finalizing=False):
        cap = WHOLE - CLEANUP - FINAL_PUBLICATION if finalizing else WORKLOAD_SECONDS
        seconds = min(limit,int(cap-(time.monotonic()-start)))
        need(seconds > 0,"WHOLE_EXECUTION_DEADLINE")
        return seconds
    population_failed = False
    try:
        result["timer_readbacks"] = nsr.check_timers(run,expected_manifest_resources(value))
        run.start()
        for cell in cells():
            status = run.status();need(status["ready"],"NATIVE_NETWORK_NOT_READY")
            directory = output / cell["id"]; plans = directory / "plans"
            reference = plans / "reference-plan.json"
            concurrent = plans / "concurrent-plan.json" if cell["cell"] in ("M3","M4") else None
            socket_root = Path(value["socket_root"]) / cell["id"];socket_root.mkdir(mode=0o700)
            logs = directory / "logs";logs.mkdir(mode=0o700)
            argv = [str(executable),"--cell",cell["cell"],"--plan",str(reference),"--socket-root",str(socket_root)]
            if concurrent: argv += ["--concurrent-plan",str(concurrent)]
            seconds = (7200+300+cell.get("offered_interval_ms",0)//1000+600+120 if concurrent else
                       cell.get("serial_completion_seconds",len(cell["actions"])*300)+600+120)
            start_heights = [n["health"]["height"] for n in status["nodes"]]
            code = b.supervised_command(common,argv,logs,"driver",remaining(seconds),result["commands"],allow_failure=True)
            trace_path = plans / "trace/trace.json"
            trace = read(trace_path,128*1024**2)
            rows = validate_trace(cell,trace,digest(reference),digest(concurrent) if concurrent else None,run.manifest_hash,digest(executable))
            if observing:
                need(trace["binding"]["execution_deadline_monotonic_ns"] == int(execution_end*10**9), "ACTUAL_IMMUTABLE_EXECUTION_DEADLINE")
            atomic(directory / "private-observations.json",rows)
            measured = sum(a["sample"] == "measured" for a in cell["actions"])
            warmups = len(cell["actions"])-measured
            summary = dict(id=cell["id"],status="PASS" if code == 0 and trace["status"] == "PASS" else "FAIL",
                measured=population(rows,"measured",measured),warmup=population(rows,"warmup",warmups),
                included_in_healthy=cell["cell"] != "PILOT",driver_exit_code=code,trace_sha256=digest(trace_path),
                fixed_offer_ms=trace["binding"]["offered_interval_ms"] if retained is not None else cell.get("offered_interval_ms"),fixed_drain_limit_seconds=600,
                starting_heights=start_heights,ending_heights=[n["health"]["height"] for n in run.status()["nodes"]])
            summary["late_and_offer_events"] = event_population(trace_path.parent / "events.jsonl")
            atomic(directory / "summary.json",summary);result["cells"].append(summary)
            nsr.write(output / "result.json",result,replace=True)
            population_failed |= summary["status"] != "PASS"
            if cell["cell"] == "PILOT" and summary["status"] != "PASS":
                break  # Pilot is a prerequisite; unstarted denominators retained below.
            need(trace.get("run_error") is None,"PRODUCER_INFRASTRUCTURE_FAILURE")
    except BaseException as error:
        result["status"] = "FAIL"
        result["failure_code"] = str(error) if isinstance(error,Refused) and SAFE.fullmatch(str(error)) else "INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
    try:
        # Still census actual effects after a failed population or a reaped
        # producer failure, while infrastructure/time permits. No payment retry.
        retain_unfinished(result,output)
        logs = output / "final-verification";logs.mkdir(mode=0o700)
        verified = b.supervised_command(common,[sys.executable,"-B",str(ROOT / "scripts/cec-lab"),"verify","--run-dir",str(run.path)],
            logs,"signed-verify",remaining(FINAL_VERIFY, finalizing=True),result["commands"],parse_json=True)
        atomic(output / "signed-replay.json",verified)
        result["monetary_census"] = b.supervised_command(common,[sys.executable,"-B",str(Path(__file__).resolve()),"_census",
            "--plan",str(args.plan),"--verified",str(output / "signed-replay.json")],logs,"native-census",remaining(FINAL_CENSUS, finalizing=True),result["commands"],parse_json=True)
        result["signed_replay"] = {key:verified[key] for key in ("status","validators","height")}
        result["status"] = "PASS" if "failure_code" not in result and not population_failed and all(r["status"] == "PASS" for r in result["cells"]) and result["monetary_census"]["unique_effects"] == 1129 else "FAIL"
    except BaseException as error:
        result["status"] = "FAIL"
        result["census_status"] = "NOT_COMPLETED"
        result["census_failure_code"] = str(error) if isinstance(error,Refused) and SAFE.fullmatch(str(error)) else "SIGNED_CENSUS_INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
    finally:
        signal.alarm(CLEANUP-15)
        try:
            result["cleanup_details"] = stop_owned(run,common,time.monotonic()+CLEANUP-15)
            result["cleanup"] = "FAILED" if result["cleanup_details"] else "STOPPED_REAPED"
            if result["cleanup_details"]:
                result["status"] = "FAIL"
        except BaseException:
            result["cleanup"] = "FAILED";result["status"] = "FAIL"
        finally:
            signal.alarm(0)
        try:
            retain_unfinished(result,output)
        except BaseException:
            result["status"] = "FAIL";result["failure_code"] = "PARTIAL_POPULATION_EVIDENCE_REFUSED"
        nsr.write(output / "result.json",result,replace=True)
        try:
            atomic(output / "raw-evidence-sha256.json",k.raw_evidence_hashes(
                output, maximum_files=shape(value)["evidence_budgets"]["raw_files"]))
            result["raw_evidence_index_sha256"] = digest(output / "raw-evidence-sha256.json")
        except BaseException:
            result["status"] = "FAIL";result["failure_code"] = "RAW_EVIDENCE_HASH_FAILED"
        nsr.write(output / "result.json",result,replace=True)
        atomic(output / "aggregate.json",export_result(result))
    return dict(status=result["status"],planned=100 if retained is not None else 1122,cleanup=result["cleanup"],attempt_id=value["attempt_id"])


def select_m3_profile(value, cell, readiness_trace, original_path, output):
    need(healthy_profile(value), "M3_PHASE_PROFILE_REQUIRED")
    trace = read(readiness_trace,128*1024**2)
    measured = [row for row in trace["observations"] if row["sample"] == "measured"]
    observing = declared_timing_policy(value) is not None
    need(len(measured) == 10 and (observing or all(timely(row) for row in measured)), "READINESS_NOT_COMPLETE")
    services = []
    for row in measured:
        admitted, finished = row.get("offsets_ns", {}).get("bounded_worker_admitted"), row.get("finished_ns")
        if observing and not (type(admitted) is int and type(finished) is int and 0 <= admitted <= finished):
            continue
        need(type(admitted) is int and type(finished) is int and 0 <= admitted <= finished,
             "READINESS_SERVICE_OBSERVATION_MISSING")
        services.append(finished-admitted)
    maximum = max(services) if services else None
    original = maximum is not None and maximum*75 <= 300*10**9
    interval = 250 if observing or original else max(250,(maximum*3+4*10**6-1)//(4*10**6))
    need(interval <= 30000, "READINESS_CAPACITY_REQUIRES_COMPONENT_REPAIR")
    selected = dict(cell,arrival_interval_ms=interval,offered_interval_ms=100*interval)
    selected_path = output / "concurrent-plan.selected.json"
    atomic(selected_path,concurrent_plan(selected,original_path.parent/"reference-plan.json",value))
    receipt = dict(schema="cec-llwr-m3-prospective-phase-selection-v1",status="SELECTED_BEFORE_M3",
        measurement_profile=HEALTHY_PROFILE,policy=value["m3_phase_selection"],
        readiness_trace=dict(path=str(readiness_trace),sha256=digest(readiness_trace)),
        original_concurrent_plan=dict(path=str(original_path),sha256=digest(original_path)),
        selected_concurrent_plan=dict(path=str(selected_path),sha256=digest(selected_path)),
        admission_to_spendability_samples=len(services),maximum_service_ns=maximum,
        arrival_interval_ms=interval,offered_interval_ms=100*interval,action_seconds=300,drain_seconds=600,
        amended=False if observing else not original,source_binding_sha256=hashlib.sha256(encoded(value["source_binding"])).hexdigest(),
        comparison="OBSERVATIONAL_ORIGINAL_PACING_TARGETS_ONLY" if observing else "ORIGINAL_PACING" if original else "AMENDED_CANDIDATE_ONLY_NONCOMPARABLE_WITH_ORIGINAL_B0",
        clock_scope="READINESS bounded_worker_admitted to durable recipient spendability; queue and all inclusive spans retained separately")
    atomic(output / "phase-selection.json",receipt)
    return selected,selected_path,receipt


class ScopedSamples:
    """Passive controller-subtree samples; no worker CPU attribution or peak claim."""
    def __init__(self, run):
        self.run = run
        self.origin = time.monotonic_ns()
        self.stopped = threading.Event()
        self.samples, self.cpu = [], {}
        self.thread = threading.Thread(target=self._loop,name="llwr-resource-samples",daemon=True)

    def sample(self):
        pending, seen, rss, complete = [os.getpid()], set(), 0, True
        clock = os.sysconf("SC_CLK_TCK")
        pages = os.sysconf("SC_PAGE_SIZE")
        while pending:
            pid = pending.pop()
            if pid in seen:
                continue
            seen.add(pid)
            try:
                fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ",1)[1].split()
                ticks, started = int(fields[11])+int(fields[12]),int(fields[19])
                rss += max(0,int(fields[21]))*pages
                key = (pid,started)
                first,previous = self.cpu.setdefault(key,(ticks,ticks))
                self.cpu[key] = (first,max(previous,ticks))
                pending.extend(map(int,Path(f"/proc/{pid}/task/{pid}/children").read_text().split()))
            except FileNotFoundError:
                continue  # Process ended between passive samples.
            except (OSError,ValueError,IndexError):
                complete = False
        memory = {}
        try:
            memory = {line.split(":",1)[0]:int(line.split()[1])*1024 for line in Path("/proc/meminfo").read_text().splitlines()
                      if line.startswith(("MemAvailable:","SwapFree:"))}
        except (OSError,ValueError):
            pass
        space = os.statvfs(self.run.path)
        row = dict(controller_offset_ns=time.monotonic_ns()-self.origin,
            sampled_processes=len(seen),sampled_rss_sum_bytes=rss if complete else None,
            proc_visibility_complete=complete,cpu_observed_delta_seconds=sum(last-first for first,last in self.cpu.values())/clock,
            host_mem_available_bytes=memory.get("MemAvailable"),host_swap_free_bytes=memory.get("SwapFree"),
            filesystem_available_bytes=space.f_bavail*space.f_frsize,
            backlog=None,backlog_reason="Queue/admission events retained in cell trace; no live queue authority in passive sampler")
        self.samples.append(row)

    def _loop(self):
        while not self.stopped.is_set():
            try:
                self.sample()
            except BaseException:
                self.samples.append(dict(controller_offset_ns=time.monotonic_ns()-self.origin,
                                         sample_missing_reason="PASSIVE_RESOURCE_SAMPLE_UNAVAILABLE"))
            self.stopped.wait(2)

    def start(self):
        self.thread.start()

    def close(self, output):
        self.stopped.set()
        self.thread.join(timeout=3)
        need(not self.thread.is_alive(), "RESOURCE_SAMPLER_NOT_CLOSED")
        atomic(output,dict(schema="cec-llwr-scoped-passive-resource-samples-v1",samples=self.samples,
            clock_scope="controller monotonic origin; controller subtree only",
            cpu_scope="Observed per-process exclusive utime+stime deltas after first observation; short-lived unsampled work missing",
            memory_scope="Sampled RSS sum counts shared pages repeatedly; no true peak or physical private-memory claim",
            storage_scope="Host filesystem available-byte samples; source/runtime allocation growth is not physical I/O"))


# One opt-in retained release of the already proved R11 M4 corpus. These
# functions never generate requests, initialize, debit, or inspect wallet keys.
RETAINED_SCHEMA = "cec-llwr-retained-m4-controller-plan-v1"
RETAINED_INPUT_SCHEMA = "cec-llwr-retained-m4-input-v1"
RETAINED_MODE = "M4_RELEASE_ONLY_V1"
OBSERVATION_MODE = "M4_ACTION1_OBSERVATION_ONLY_V1"
DELIVERY_MODE = "M4_ACTION1_ORIGINAL_DELIVERY_V1"
COMPLETION_MODE = "M4_COMPLETED1_REMAINING99_V1"


def completion_module():
    return load("scripts/cec_llwr_m4_completion.py", "llwr_m4_completion")


def selected_completion(value):
    return completion_module().selected(value)


def observation_module():
    return load("scripts/cec_llwr_m4_observation.py", "llwr_m4_observation")


def retained_pin(row, maximum=128*1024**2):
    need(type(row) is dict and set(row) == {"path", "sha256"}
         and type(row["path"]) is str and HEX.fullmatch(row["sha256"] or ""), "RETAINED_PIN_SCHEMA")
    path = Path(row["path"])
    need(path.is_absolute() and path.resolve(strict=True) == path, "RETAINED_CANONICAL_PIN")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
         and not info.st_mode & 0o022 and info.st_size <= maximum, "RETAINED_PIN_METADATA")
    need(digest(path) == row["sha256"], "RETAINED_PIN_CHANGED")
    return path


def retained_document(row, maximum=128*1024**2):
    return read(retained_pin(row, maximum), maximum)


def retained_closure(value):
    """Read-only static closure. Every named original artifact stays in place."""
    required = {"schema", "attempt_id", "attempt_kind", "network_attempt_id", "run_id", "manifest_sha256",
        "run_directory", "output_directory", "socket_root", "original_scenario", "retained_input",
        "runtime_build", "auxiliary_build", "source_binding", "resource_policy", "cpu_envelope",
        "authorization_grant", "allowance_reference", "timing_policy", "deadlines"}
    completing = selected_completion(value)
    observation = "execution_phase" in value and not completing and observation_module().selected(value)
    if completing:
        required.update(("execution_phase", "grant_terminal_ledger"))
    if observation:
        required.add("execution_phase")
        if "grant_terminal_ledger" in value or "grant_prior_admission_review" in value:
            required.update(("grant_terminal_ledger", "grant_prior_admission_review"))
    need(type(value) is dict and set(value) == required and value["schema"] == RETAINED_SCHEMA
         and value.get("attempt_kind") == "retained_continuation" and value["network_attempt_id"] == "B1-N9-11"
         and value["attempt_id"] != value["network_attempt_id"] and value["timing_policy"] == TIMING_POLICY,
         "RETAINED_CONTROLLER_SCHEMA")
    need(value["source_binding"] == source_binding(), "RETAINED_CURRENT_SOURCE_BINDING")
    original = retained_document(value["original_scenario"])
    need(healthy_profile(original) and declared_timing_policy(original) == TIMING_POLICY
         and declared_release_profile(original).get("schema") == RELEASE_PROFILE_V3
         and original["attempt_id"] == value["network_attempt_id"]
         and original["run_directory"] == value["run_directory"]
         and original["runtime_build"] == value["runtime_build"], "RETAINED_ORIGINAL_SCENARIO")
    # Existing stored scenario stays canonical; it is never upgraded to a new
    # policy or written back. New envelope is only the continuation launch scope.
    expected = shape(original)
    need(all(original.get(k) == v for k,v in expected.items()), "RETAINED_ORIGINAL_SHAPE")
    need(value["deadlines"] == (completion_module().deadlines() if completing else observation_module().deadlines() if observation else original["deadlines"]), "RETAINED_WHOLE_BOUNDS")
    try:
        rp.validate_snapshot(value["resource_policy"])
        rp.validate_cpu_envelope(value["cpu_envelope"], value["resource_policy"])
    except rp.ResourcePolicyError as error:
        raise Refused(str(error)) from None
    data = retained_document(value["retained_input"])
    keys = {"schema","timing_policy","attempt_id","attempt_kind","prior_attempt_id","network_attempt_id",
        "run_directory","run_id","manifest","reference_plan","concurrent_plan","original_trace","original_events",
        "original_scenario","original_result","original_finalizer_result","original_root_cleanup","original_root_exit",
        "original_runner_cleanup","original_signed_input_closure","terminal_ledger","original_capacity_gate",
        "historical_runtime","new_auxiliary_role","source_applicability","original_cells","original_socket_root",
        "new_output_directory","historical_preparation_clock","bounds","entries","stage_payment_count","selected_action_indices"}
    if completing:
        keys.update(("execution_phase", "completed_action1", "remaining_bindings", "prior_continuations"))
    if observation:
        keys.add("execution_phase")
        if observation_module().delivery(value):
            keys.add("delivery_binding")
    need(("execution_phase" in data and not selected_completion(data) and observation_module().selected(data)) == observation, "M4_B_PHASE_BINDING")
    need(selected_completion(data) == completing, "M4_C_EXACT_PHASE_BINDING")
    need(not observation or data.get("execution_phase") == value["execution_phase"], "M4_B_EXACT_PHASE_BINDING")
    need(type(data) is dict and set(data) == keys and data["schema"] == RETAINED_INPUT_SCHEMA
         and all(data[k] == value[k] for k in ("timing_policy","attempt_id","attempt_kind","network_attempt_id","run_directory","run_id"))
         and data["prior_attempt_id"] == value["network_attempt_id"]
         and data["original_scenario"] == value["original_scenario"], "RETAINED_INPUT_CONTEXT")
    run = Path(value["run_directory"])
    private(run,True)
    need(data["manifest"]["path"] == str(run/"manifest.json")
         and data["manifest"]["sha256"] == value["manifest_sha256"], "RETAINED_MANIFEST_PIN")
    manifest = retained_document(data["manifest"])
    need(manifest["run_id"] == value["run_id"] and len(manifest["validators"]) == 9
         and manifest["resources"] == expected_manifest_resources(original), "RETAINED_LEGACY_MANIFEST")
    output = Path(value["output_directory"])
    need(output.is_absolute() and output.resolve(strict=False) == output and output.is_relative_to(run/"evidence")
         and output != Path(original["output_directory"])
         and data["new_output_directory"] == str(output/"M4/plans/trace")
         and data["original_socket_root"] == str(Path(original["socket_root"])/"M4")
         and value["socket_root"] == original["socket_root"], "RETAINED_OUTPUT_SOCKET_CONTEXT")
    pins = [value["original_scenario"],value["retained_input"]]
    for name in ("manifest","reference_plan","concurrent_plan","original_trace","original_events","original_result",
                 "original_finalizer_result","original_root_cleanup","original_root_exit","original_runner_cleanup",
                 "original_signed_input_closure","terminal_ledger","original_capacity_gate","historical_runtime",
                 "new_auxiliary_role","source_applicability"):
        retained_pin(data[name],1024**3 if name == "new_auxiliary_role" else 128*1024**2)
        pins.append(data[name])
    prior = retained_document(data["original_result"])
    census = prior.get("monetary_census",{})
    need(prior.get("attempt_id") == value["network_attempt_id"] and prior.get("status") == "FAIL"
         and prior.get("cleanup") == "STOPPED_REAPED" and prior.get("manifest_sha256") == value["manifest_sha256"]
         and census.get("status") == "PASS" and census.get("unique_effects") == 203
         and census.get("unknown_monetary_outcomes") == 0
         and census.get("partitions") == dict(measured=122,readiness=10,release_control=65,warmup=6),
         "RETAINED_PRIOR203_REQUIRED")
    final = retained_document(data["original_finalizer_result"])
    need(final.get("status") == "FAIL" and final.get("source_closure") == "MATCH"
         and final.get("signed_replay",{}).get("status") == "PASS"
         and final["signed_replay"].get("validators") == 9 and final["signed_replay"].get("height") == 509
         and final.get("monetary_census",{}).get("unique_effects") == 203
         and final["monetary_census"].get("unknown_monetary_outcomes") == 0
         and final.get("healthy_m5_independent_verification",{}).get("status") == "PASS"
         and final["healthy_m5_independent_verification"].get("payments") == 16
         and final["healthy_m5_independent_verification"].get("dependent_edges") == 14,
         "RETAINED_PRIOR_FINALIZER_REQUIRED")
    retained_prior_receipts(data)
    signed = retained_document(data["original_signed_input_closure"])
    need(signed.get("status") == "PASS" and signed.get("before_after_equal") is True
         and signed.get("validators") == 9 and signed.get("height") == 509, "RETAINED_PRIOR_SIGNED_CLOSURE")
    roster = cells(original)
    need(type(data["original_cells"]) is list and [r.get("cell") for r in data["original_cells"]] == [c["id"] for c in roster],
         "RETAINED_ORIGINAL_CELL_ROSTER")
    old_rows = {}
    for cell,row in zip(roster,data["original_cells"]):
        need(set(row) == {"cell","reference_plan","concurrent_plan","trace","observations","summary","producer"},
             "RETAINED_CELL_BINDING")
        for name in ("reference_plan","trace","observations","summary","producer"):
            retained_pin(row[name],1024**3 if name == "producer" else 128*1024**2);pins.append(row[name])
        if row["concurrent_plan"] is not None:
            retained_pin(row["concurrent_plan"]);pins.append(row["concurrent_plan"])
        trace = retained_document(row["trace"])
        observations = validate_trace(cell,trace,row["reference_plan"]["sha256"],
            row["concurrent_plan"]["sha256"] if row["concurrent_plan"] else None,value["manifest_sha256"],row["producer"]["sha256"])
        need(retained_document(row["observations"]) == observations, "RETAINED_OLD_PROJECTION_CHANGED")
        old_rows[cell["id"]] = observations
        if cell["cell"] != "M4":
            need(trace_completed(trace), "RETAINED_OTHER_CELL_INCOMPLETE")
        else:
            need(row["trace"] == data["original_trace"] and row["reference_plan"] == data["reference_plan"]
                 and row["concurrent_plan"] == data["concurrent_plan"], "RETAINED_M4_ORIGINAL_BINDINGS")
    old_m4 = old_rows["M4"]
    need(len(old_m4) == 1001 and completed(old_m4[0],retained_document(data["original_trace"])["execution_safety_end_ns"]),
         "RETAINED_ORIGINAL_WARMUP_REQUIRED")
    retained_held_ids(old_m4)
    # This stream is bounded and parsed without projecting any private linkage.
    events = []
    for line in retained_pin(data["original_events"]).read_bytes().splitlines():
        need(len(line) <= 1024**2, "RETAINED_EVENT_FRAME_BOUND")
        events.append(json.loads(line,object_pairs_hook=b.pairs))
    need(len(events) <= 200000 and not any(e.get("index") in range(1,1001) and e.get("stage") in
        {"user_action","request_retained","released","actual_dispatch_observed","validator_admission_observed"} for e in events),
        "RETAINED_ORIGINAL_OFFER_EVENT")
    barriers = [e for e in events if e.get("stage") == "all_genuine_proofs_held_before_offer"]
    clock = data["historical_preparation_clock"]
    need(set(clock) == {"epoch","held_barrier_ns","age_phase_started_ns","binding"}
         and clock["epoch"] == "OLD_M4_DRIVER_OFFSET_EPOCH" and len(barriers) == 1
         and barriers[0].get("detail",{}).get("count") == 1000
         and type(clock["held_barrier_ns"]) is int and 0 < clock["held_barrier_ns"] <= clock["age_phase_started_ns"],
         "RETAINED_PREPARATION_CLOCK")
    retained_pin(clock["binding"]);pins.append(clock["binding"])
    retained_selection(data)
    reference = retained_document(data["reference_plan"])
    configs = sorted({a[k] for a in reference["actions"] for k in ("sender_config","recipient_config")})
    need(len(reference["actions"]) == 1001 and type(data["entries"]) is list
         and [r.get("action_index") for r in data["entries"]] == list(range(1,101)), "RETAINED_HELD_POPULATION")
    entry_keys = {"action_index","slot_index","client_state_directory","client_context","closed_anchor","closed_anchor_file",
        "command_sha256","prepare_request_sha256","original_action_request","retained_prepare_request","sender_config","recipient_config"}
    commands,requests = set(),set()
    for entry in data["entries"]:
        need(set(entry) == entry_keys, "RETAINED_HELD_ENTRY_SCHEMA")
        index,slot = entry["action_index"],entry["slot_index"]
        action = reference["actions"][index]
        need(type(slot) is int and 0 <= slot < len(configs) and configs[slot] == action["sender_config"]
             and entry["sender_config"]["path"] == action["sender_config"]
             and entry["recipient_config"]["path"] == action["recipient_config"]
             and entry["original_action_request"]["path"] == action["request_file"], "RETAINED_ACTION_SLOT")
        state = Path(data["original_trace"]["path"]).parent/"clients"/str(slot)
        need(entry["client_state_directory"] == str(state) and entry["client_context"]["path"] == str(state/"context.json")
             and Path(entry["retained_prepare_request"]["path"]).parent == state,
             "RETAINED_ORIGINAL_CLIENT_PATH")
        for name in ("client_context","closed_anchor_file","original_action_request","retained_prepare_request","sender_config","recipient_config"):
            retained_pin(entry[name]);pins.append(entry[name])
        context = retained_document(entry["client_context"])
        socket = Path(data["original_socket_root"])/f"w{slot}.sock"
        need(context.get("owner_uid") == os.getuid() and context.get("socket_path_sha256_hex") == hashlib.sha256(os.fsencode(socket)).hexdigest(),
             "RETAINED_CLIENT_SOCKET_CONTEXT")
        need(not socket.exists() and not Path(str(socket)+".control").exists(), "RETAINED_SOCKET_STILL_LIVE")
        anchor_doc = retained_document(entry["closed_anchor_file"])
        anchor = entry["closed_anchor"]
        need(anchor_doc.get("successful_stop") is True and anchor_doc.get("snapshot_scope") == "PRE_STOP"
             and anchor_doc.get("anchor") == anchor and anchor.get("index") == index and anchor.get("slot_index") == slot
             and anchor.get("config_path") == action["sender_config"] and anchor.get("config_sha256") == entry["sender_config"]["sha256"]
             and 0 < anchor.get("snapshot_ns",0) < anchor.get("stop_ns",0) <= clock["held_barrier_ns"], "RETAINED_CLOSED_ANCHOR")
        for key,seen in (("command_sha256",commands),("prepare_request_sha256",requests)):
            need(HEX.fullmatch(entry[key] or "") and entry[key] not in seen, "RETAINED_DUPLICATE_COMMAND_REQUEST")
            seen.add(entry[key])
        matches = [e for e in events if e.get("index") == index and e.get("stage") == "prepare_request_retained"]
        need(len(matches) == 1 and matches[0].get("detail",{}).get("command_sha256") == entry["command_sha256"]
             and matches[0]["detail"].get("request_sha256") == entry["prepare_request_sha256"], "RETAINED_PREPARE_EVENT_BINDING")
    if completing:
        need(data["bounds"] == completion_module().driver_bounds(), "M4_C_DRIVER_BOUND")
    if observation:
        need(data["bounds"] == observation_module().driver_bounds(), "M4_B_DRIVER_BOUND")
    else:
        retained_bounds(data["bounds"], value["deadlines"]["workload_seconds"])
    old_capture_path = Path(original["output_directory"])/"signed-replay.json"
    need(signed.get("input_files_sha256",{}).get(str(old_capture_path.relative_to(run))) == digest(old_capture_path),
         "RETAINED_OLD_CAPTURE_CLOSURE")
    old_capture = read(old_capture_path)
    need(old_capture.get("status") == "PASS" and old_capture.get("validators") == 9
         and old_capture.get("height") == 509 and int(old_capture["verified"]["burned_atomic"]) == 203,
         "RETAINED_OLD_CAPTURE_SCOPE")
    pins.append(dict(path=str(old_capture_path),sha256=digest(old_capture_path)))
    prior_stage = retained_prior_stage(data,old_m4,pins)
    if observation:
        need(prior_stage is not None and prior_stage["resumed_indices"] == [1], "M4_B_ORIGINAL_PRIOR_OFFER_REQUIRED")
    grant_baseline = retained_grant_baseline(value,data,pins)
    return dict(header=value,original=original,input=data,pins=pins,old_rows=old_rows,prior=prior,old_capture=old_capture,prior_stage=prior_stage,
                grant_baseline=grant_baseline)


def retained_grant_baseline(value,data,pins):
    """Keep financial lineage fixed while preserving one failed B admission debit.

    Only the source-bound, pre-native episode-budget refusal is supported. This
    does not skip a native observation or rearm any historical invocation.
    """
    if selected_completion(value):
        return completion_module().baseline(sys.modules[__name__], value, data, pins)
    if observation_module().delivery(value):
        return observation_module().delivery_baseline(sys.modules[__name__], value, data, pins)
    baseline = retained_document(data["terminal_ledger"])
    if "grant_terminal_ledger" not in value:
        need("grant_prior_admission_review" not in value,"M4_B_GRANT_ADMISSION_PAIR")
        return baseline
    need(value.get("execution_phase") == "observe_prior_action1" and "grant_prior_admission_review" in value,
         "M4_B_GRANT_ADMISSION_PAIR")
    def document(pin):
        result=retained_document(pin);pins.append(pin);return result
    ledger=document(value["grant_terminal_ledger"])
    need(len(baseline.get("attempts",[])) == 40 and len(ledger.get("attempts",[])) == 41,"M4_B_ONE_FAILED_ADMISSION_ONLY")
    row=ledger["attempts"][-1]
    retained_ledger_prefix(dict(value,attempt_id=row.get("attempt_id")),ledger,baseline)
    need(row.get("attempt_id") == "B1-N9-11-M4-B-ACTION1-cont01" and type(row.get("end")) is str
         and row.get("outcome") == "BLOCKED_M4_B" and row.get("execution_phase") == "observe_prior_action1"
         and row.get("actual_native_debit") == dict(fresh=0,retained=1) and row.get("budget_consumed") is True
         and row.get("new_authorized_payments") == row.get("new_offered_payments") == 0
         and row.get("previously_offered_payments") == 1 and row.get("automatic_continuation_allowed") is False
         and row.get("state_identity") == {k:value[k] for k in ("run_directory","run_id","manifest_sha256")},
         "M4_B_FAILED_ADMISSION_ROW")
    failure=document(row["root_episode"])
    need(failure == dict(status="BLOCKED_M4_B",failure_code="M4_B_EPISODE_PREREQUISITE_SHORTFALL",
                        started_ledger_exists=True,grant_invocation_exists=True),"M4_B_PRE_NATIVE_REFUSAL_REQUIRED")
    review=document(value["grant_prior_admission_review"])
    need(review.get("schema") == "cec-m4-b-distinct-launch-review-v1" and review.get("kind") == "charged"
         and review.get("status") == "PASS" and review.get("findings") == [],"M4_B_FAILED_ADMISSION_REVIEW")
    evidence=review["evidence_pins"]; directory=Path(row["root_episode"]["path"]).parent
    def reviewed(path):
        need(str(path) in evidence,"M4_B_FAILED_ADMISSION_PIN_REQUIRED")
        return document(dict(path=str(path),sha256=evidence[str(path)]))
    prior_path=Path(row["prospective_plan"]["path"])
    prior_header=reviewed(prior_path)
    need(evidence[str(prior_path)] == row["prospective_plan"]["plan_sha256"]
         and prior_header.get("attempt_id") == row["attempt_id"]
         and prior_header.get("execution_phase") == "observe_prior_action1"
         and "grant_terminal_ledger" not in prior_header
         and prior_header.get("original_scenario") == value["original_scenario"]
         and prior_header.get("source_binding",{}).get("source_head") == review.get("source_head"),
         "M4_B_FAILED_ADMISSION_SCENARIO")
    prior_input=document(prior_header["retained_input"])
    need(all(prior_input.get(k) == data[k] for k in ("terminal_ledger","manifest","original_trace","original_events",
        "reference_plan","concurrent_plan","entries","selected_action_indices","original_socket_root")),
        "M4_B_FINANCIAL_LINEAGE_CHANGED")
    preflight=reviewed(directory/"native-preflight.charged-r01.json")
    started=reviewed(directory/"attempt-ledger.started.action1-r01.json")
    expected_row={k:v for k,v in row.items() if k != "root_episode"}
    expected_row.update(end=None,outcome="CONTINUATION_DECLARED")
    need(started["attempts"] == baseline["attempts"]+[expected_row]
         and started["supplemental_grant"] == ledger["supplemental_grant"]
         and preflight.get("status") == "PASS_CHARGED_STATIC_NATIVE_NOT_STARTED"
         and preflight.get("network_started") is False
         and preflight.get("scenario") == dict(path=str(prior_path),sha256=evidence[str(prior_path)])
         and preflight.get("absolute_episode_end_monotonic") == preflight.get("episode_origin_monotonic",0)+3600
         and int(preflight["absolute_episode_end_monotonic"]*10**9) == row.get("absolute_episode_end_monotonic_ns"),
         "M4_B_FAILED_ADMISSION_CLOCK_LEDGER")
    launcher=directory/"root-b-episode-r01.py"
    need(str(launcher) in evidence,"M4_B_FAILED_ADMISSION_LAUNCHER")
    retained_pin(dict(path=str(launcher),sha256=evidence[str(launcher)]));pins.append(dict(path=str(launcher),sha256=evidence[str(launcher)]))
    invocation=document(preflight["grant_invocation"])
    need(all(invocation.get(k) == row.get(k) for k in ("attempt_id","kind","network_attempt_id","state_identity","prospective_plan","budget_consumed"))
         and preflight["episode_origin_monotonic"] <= invocation["monotonic_ns"]/10**9 < preflight["absolute_episode_end_monotonic"],
         "M4_B_FAILED_ADMISSION_INVOCATION")
    need(not any(p.exists() or p.is_symlink() for p in (directory/"native-invocation-r01.json",directory/"root-owner",
                Path(prior_header["output_directory"]))),"M4_B_PRIOR_NATIVE_ACTIVITY_PRESENT")
    return ledger


def retained_prior_stage(data, old_m4, pins):
    """Only the demonstrated one prior Release/99 unoffered shape is supported."""
    ledger = retained_document(data["terminal_ledger"])
    attempts = ledger.get("attempts",[])
    need(type(attempts) is list, "RETAINED_PRIOR_LEDGER")
    row = next((r for r in reversed(attempts) if r.get("network_attempt_id") == data["network_attempt_id"]),None)
    if row is None: return None
    if row.get("attempt_id") == data["network_attempt_id"] or row.get("controller_native_started") is not True:
        need(row.get("driver_trace") is None and not any(r.get("network_attempt_id") == data["network_attempt_id"]
             and r.get("controller_native_started") is True and type(r.get("driver_trace")) is dict for r in attempts),
             "RETAINED_PRIOR_UNSUPPORTED_NATIVE_STATE")
        return None
    need(row.get("kind") == "retained_continuation" and type(row.get("attempt_id")) is str
         and row["attempt_id"] != data["attempt_id"] and type(row.get("end")) is str
         and row.get("retained_stage_payment_count") == row.get("selected_stage_population") == 100
         and row.get("driver_failure_code") == "RETAINED_TRANSACTION_CHANGED"
         and row.get("failure_code") == "COMPLETE_BOUNDED_FINAL_EVENT_JOURNAL"
         and row.get("full_m4_status") == "INCOMPLETE"
         and row.get("state_identity") == dict(run_directory=data["run_directory"],run_id=data["run_id"],manifest_sha256=data["manifest"]["sha256"]),
         "RETAINED_PRIOR_UNSUPPORTED_NATIVE_STATE")
    def document(pin):
        value = retained_document(pin);pins.append(pin);return value
    trace_pin = row["driver_trace"]
    path = retained_pin(trace_pin)
    need(path.is_relative_to(Path(data["run_directory"])/"evidence") and trace_pin != data["original_trace"], "RETAINED_PRIOR_TRACE_SCOPE")
    trace = document(trace_pin);rows = trace.get("observations");binding = trace.get("binding",{})
    need(trace.get("schema") == "cec-llwr-runtime-healthy-trace-v1" and trace.get("cell") == "M4" and trace.get("arm") == "B1" and trace.get("status") == "FAIL"
         and trace.get("run_error") == "RETAINED_TRANSACTION_CHANGED"
         and binding.get("retained_mode") is True and binding.get("retained_stage_payments") == 100
         and binding.get("selected_action_indices") == data["selected_action_indices"]
         and binding.get("manifest_sha256") == data["manifest"]["sha256"]
         and binding.get("reference_plan_sha256") == data["reference_plan"]["sha256"]
         and binding.get("concurrent_plan_sha256") == data["concurrent_plan"]["sha256"]
         and binding.get("original_trace") == data["original_trace"] and binding.get("original_events") == data["original_events"]
         and binding.get("clock") == "shared-process-monotonic-offsets"
         and type(rows) is list and len(rows) == 100, "RETAINED_PRIOR_ROWS")
    for index,r in enumerate(rows,1):
        need(r.get("index") == index and r.get("sample") == "measured"
             and r.get("tx_id_hex") == old_m4[index]["tx_id_hex"] == r.get("original_retained_tx_id_hex")
             and r.get("constructed") is True and r.get("new_proof_constructed") is False
             and r.get("construction_origin") == "ORIGINAL_RETAINED_PROOF"
             and all(r.get(k) is False for k in ("authenticated_final","checkpointed","spendable")), "RETAINED_PRIOR_ROWS")
        if index == 1:
            need(r.get("status") == "UNKNOWN" and r.get("offered") is True
                 and type(r.get("started_ns")) is int and type(r.get("deadline_ns")) is int
                 and r["deadline_ns"] > r["started_ns"] and type(r.get("offsets_ns",{}).get("request_retained")) is int,
                 "RETAINED_PRIOR_ROWS")
        else:
            need(r.get("status") == "NOT_DISPATCHED" and r.get("offered") is False and (r.get("dispatched") is None or r.get("dispatched") is False)
                 and r.get("started_ns") is None and r.get("offsets_ns",{}).get("request_retained") is None
                 and r.get("offsets_ns",{}).get("actual_dispatch_observed") is None, "RETAINED_PRIOR_ROWS")
    need(document(row["selected_stage_population_evidence"]) == rows, "RETAINED_PRIOR_PROJECTION")
    controller = document(row["controller_accounting"]);finalizer = document(row["independent_finalizer_accounting"])
    root = document(row["outer_root_exit_confirmation"]);runner = document(row["terminal_runner"])
    need(controller.get("attempt_id") == row["attempt_id"] and controller.get("manifest_sha256") == data["manifest"]["sha256"]
         and controller.get("failure_code") == "COMPLETE_BOUNDED_FINAL_EVENT_JOURNAL"
         and controller.get("native_started") is True and controller.get("cleanup") == "STOPPED_REAPED"
         and finalizer.get("status") == "FAIL" and finalizer.get("failure_code") == "NATIVE_RETAINED_CELL_BINDING"
         and root.get("schema") == "cec-llwr-healthy-root-exit-v1" and root.get("exit_code") == 1
         and root.get("exit_status") == "OBSERVED" and root.get("root_deadline_expired") is False and root.get("within_envelope") is True
         and runner.get("schema") == "cec-llwr-native-watchdog-receipt-v2" and runner.get("status") == "FAIL"
         and runner.get("owned_remaining") == 0 and runner.get("census_complete") is True,
         "RETAINED_PRIOR_CLOSED_RECEIPTS")
    retained_closed_receipt(root,"RETAINED_PRIOR_CLOSED_RECEIPTS")
    need(type(runner.get("phases")) is dict and set(runner["phases"]) == {"workload","finalization"}, "RETAINED_PRIOR_CLOSED_RECEIPTS")
    for phase in runner["phases"].values(): retained_closed_receipt(phase,"RETAINED_PRIOR_CLOSED_RECEIPTS")
    diagnostic = document(row["diagnosis"]);ack = diagnostic.get("first_release",{});evidence = diagnostic.get("evidence_pins",{})
    need(diagnostic.get("status") == "PASS_READ_ONLY_CAUSAL_DIAGNOSIS" and evidence.get("trace") == trace_pin
         and evidence.get("original_trace") == data["original_trace"] and ack.get("matched_journal_count") == 1
         and ack.get("request_type") == "release" and ack.get("response_schema") == "cec-wallet-runtime-ipc-v1"
         and ack.get("response_status") == "observed" and ack.get("response_progress") == "released"
         and ack.get("response_error_none") is True and ack.get("response_transaction_id_null") is True
         and all(ack.get(k) is True for k in ("command_matches_original_and_event","request_sha_matches_event",
             "receipt_request_sha_matches_event","local_request_association_equal","response_command_equal","journal_before_after_bytes_equal")),
         "RETAINED_PRIOR_ACK_RECORD")
    old_input = document(evidence["typed_input"])
    need(old_input.get("attempt_id") == row["attempt_id"] and old_input.get("network_attempt_id") == data["network_attempt_id"]
         and all(old_input.get(k) == data[k] for k in ("manifest","original_trace","original_events","selected_action_indices","entries"))
         and binding.get("retained_input_sha256") == evidence["typed_input"]["sha256"], "RETAINED_PRIOR_INPUT")
    events_pin = evidence["events"];event_path = retained_pin(events_pin);pins.append(events_pin)
    need(event_path == path.parent/"events.jsonl", "RETAINED_PRIOR_EVENT_SCOPE")
    raw = event_path.read_bytes()
    need(raw.endswith(b"\n"), "RETAINED_PRIOR_EVENT_PIN")
    # Known pinned legacy age frame was complete but larger than256KiB. The live
    # journal's256KiB contract remains unchanged; this is historical input only.
    lines = raw.splitlines();need(len(lines) <= 200000 and all(len(line)+1 <= 1024**2 for line in lines), "RETAINED_PRIOR_EVENT_BOUND")
    events = [json.loads(line,object_pairs_hook=b.pairs) for line in lines]
    need(all(e.get("schema") == "cec-llwr-runtime-event-v1" and (len(line)+1 <= 256*1024
             or e.get("stage") == "m4_public_age_verified" and e.get("detail",{}).get("anchor_population") == 100
                and e["detail"].get("status") == "PASS_NATIVE_ANCESTRY_AGE_ONLY") for line,e in zip(lines,events))
         and sum(len(line)+1 > 256*1024 for line in lines) <= 1, "RETAINED_PRIOR_EVENT_BOUND")
    need(all(e.get("index") == 1 for e in events if e.get("stage") in ("user_action","request_retained")), "RETAINED_PRIOR_OFFER_EVENTS")
    offers = [e for e in events if e.get("index") == 1 and e.get("stage") == "user_action"]
    releases = [e for e in events if e.get("index") == 1 and e.get("stage") == "request_retained"]
    need(len(offers) == len(releases) == 1 and offers[0].get("offset_ns") == rows[0]["started_ns"]
         and releases[0].get("offset_ns") == rows[0]["offsets_ns"]["request_retained"]
         and releases[0].get("detail",{}).get("command_sha256") == data["entries"][0]["command_sha256"]
         and HEX.fullmatch(releases[0]["detail"].get("request_sha256", "") or ""), "RETAINED_PRIOR_OFFER_EVENTS")
    prior_offer = dict(index=1,trace=trace_pin,clock=binding["clock"],started_ns=rows[0]["started_ns"],deadline_ns=rows[0]["deadline_ns"],
                       command_sha256=releases[0]["detail"]["command_sha256"],request_sha256=releases[0]["detail"]["request_sha256"])
    return dict(schema="cec-llwr-retained-prior-offer-v1",attempt_id=row["attempt_id"],trace=trace_pin,events=events_pin,
                typed_input=evidence["typed_input"],ack_evidence=row["diagnosis"],original_clock=binding["clock"],
                resumed_indices=[1],newly_offered_indices=list(range(2,101)),prior_offers=[prior_offer])


def retained_closed_receipt(receipt,code):
    cleanup = receipt.get("cleanup",{})
    need(receipt.get("resources_closed") is True and type(cleanup) is dict
         and type(cleanup.get("remaining_owned")) is int and cleanup["remaining_owned"] == 0
         and cleanup.get("census_complete") is True and cleanup.get("errors") == [],code)


def retained_prior_receipts(data):
    root = retained_document(data["original_root_cleanup"])
    need(root.get("schema") == "cec-llwr-healthy-root-exit-v1"
         and type(root.get("exit_code")) is int and root["exit_code"] == 1
         and root.get("exit_status") == "OBSERVED" and root.get("root_deadline_expired") is False
         and root.get("within_envelope") is True, "RETAINED_PRIOR_ROOT_EXIT")
    retained_closed_receipt(root,"RETAINED_PRIOR_ROOT_CLEANUP_UNKNOWN")
    outer = retained_document(data["original_root_exit"])
    need(outer.get("schema") == "cec-llwr-native-outer-exit-v1"
         and type(outer.get("actual_outer_exit")) is int and outer["actual_outer_exit"] == 0
         and outer.get("root_exit_confirmation_sha256") == data["original_root_cleanup"]["sha256"],
         "RETAINED_PRIOR_EXTERNAL_EXIT")
    runner = retained_document(data["original_runner_cleanup"])
    phases = runner.get("phases")
    need(runner.get("schema") == "cec-llwr-native-watchdog-receipt-v2" and runner.get("status") == "FAIL"
         and type(runner.get("owned_remaining")) is int and runner["owned_remaining"] == 0
         and runner.get("census_complete") is True and type(phases) is dict
         and set(phases) == {"workload","finalization"}, "RETAINED_PRIOR_RUNNER_CLEANUP_UNKNOWN")
    for phase in ("workload","finalization"):
        need(type(phases[phase]) is dict,"RETAINED_PRIOR_RUNNER_PHASE_UNKNOWN")
        retained_closed_receipt(phases[phase],"RETAINED_PRIOR_RUNNER_PHASE_UNKNOWN")
    errors = runner.get("finalization_errors")
    need(type(errors) is list and "FINAL_RESULT_REQUIRED" in errors
         and all(type(code) is str and SAFE.fullmatch(code) for code in errors), "RETAINED_PRIOR_FAILED_RESULT_REQUIRED")
    # FINAL_RESULT_REQUIRED records the historical native FAIL. The phase and
    # root cleanup receipts above independently establish closed resources.


def retained_selection(data):
    need(type(data.get("stage_payment_count")) is int and data["stage_payment_count"] == 100
         and data.get("selected_action_indices") == list(range(1,101))
         and all(type(i) is int for i in data["selected_action_indices"]), "RETAINED_STAGE100_SELECTION")
    return 100


def retained_bounds(bounds, workload_seconds):
    keys = {"reopen_seconds","age_seconds","release_seconds","join_seconds","driver_max_seconds"}
    need(type(bounds) is dict and set(bounds) == keys
         and all(type(bounds[k]) is int and bounds[k] > 0 for k in keys)
         and bounds["driver_max_seconds"] == sum(bounds[k] for k in keys-{"driver_max_seconds"})
         and bounds["driver_max_seconds"] < workload_seconds-450-35, "RETAINED_DRIVER_BOUND")
    return bounds["driver_max_seconds"]


def retained_observed(contract, measured):
    """Transient combined view; original traces and clocks are never rewritten."""
    retained_selection(contract["input"])
    need(type(measured) is list and len(measured) == 100
         and [r.get("index") for r in measured] == list(range(1,101))
         and all(r.get("sample") == "measured" for r in measured), "RETAINED_NEW100_ROWS")
    retained_id_partition(contract,measured)
    original_m4 = contract["old_rows"]["M4"]
    selected = [dict(row,tx_id_hex=original_m4[row["index"]]["tx_id_hex"]) if row.get("tx_id_hex") is None else row
                for row in measured]
    observed = []
    for cell in cells(contract["original"]):
        old = contract["old_rows"][cell["id"]]
        rows = [old[0],*selected,*old[101:]] if cell["cell"] == "M4" else old
        observed.append((cell,rows))
    return observed


def retained_held_ids(old_m4):
    need(type(old_m4) is list and len(old_m4) == 1001, "RETAINED_HELD_ID_POPULATION")
    held = old_m4[1:]
    need(all(row.get("constructed") is True and row.get("offered") is False and row.get("dispatched") is False
             and row.get("status") == "NOT_DISPATCHED" and type(row.get("tx_id_hex")) is str
             and HEX.fullmatch(row["tx_id_hex"])
             and all(row.get(key) is False for key in ("authenticated_final","checkpointed","spendable")) for row in held),
         "RETAINED_ZERO_ORIGINAL_OFFERS")
    ids = [row["tx_id_hex"] for row in held]
    need(len(set(ids)) == 1000, "RETAINED_UNIQUE_HELD_IDS")
    return ids


def retained_id_partition(contract,measured):
    retained_selection(contract["input"])
    old_m4 = contract["old_rows"]["M4"]
    held = retained_held_ids(old_m4)
    prior_rows = [row for cell,rows in contract["old_rows"].items() for row in (rows[:1] if cell == "M4" else rows)]
    prior_ids = {row["tx_id_hex"] for row in prior_rows if row.get("tx_id_hex")}
    need(len(prior_ids) == 203 and not prior_ids & set(held), "RETAINED_PRIOR_FINANCIAL_ID_POPULATION")
    need(type(measured) is list and len(measured) == 100
         and [row.get("index") for row in measured] == list(range(1,101)), "RETAINED_NEW100_ROWS")
    for index,row in enumerate(measured,1):
        tx = row.get("tx_id_hex")
        need(tx is None or tx == old_m4[index]["tx_id_hex"], "RETAINED_SELECTED_HELD_ID_CHANGED")
        need(not any(row.get(key) is True for key in ("constructed","authenticated_final","checkpointed","spendable"))
             or tx == old_m4[index]["tx_id_hex"], "RETAINED_SELECTED_HELD_ID_REQUIRED")
    return prior_ids,set(held[:100]),set(held[100:])


def retained_effects(contract, measured, native_ids):
    prior_ids,selected_ids,unselected_ids = retained_id_partition(contract,measured)
    need(prior_ids <= set(native_ids), "RETAINED_PRIOR_EFFECTS_MISSING")
    delta = set(native_ids)-prior_ids
    need(not unselected_ids & set(native_ids) and delta <= selected_ids and len(delta) <= 100,
         "RETAINED_STAGE_DELTA_ASSOCIATION")
    need(all(native_ids[tx] <= 509 for tx in prior_ids) and all(native_ids[tx] > 509 for tx in delta),
         "RETAINED_H509_EFFECT_BOUNDARY")
    extra = {}
    if selected_completion(contract["input"]):
        tx = contract["old_rows"]["M4"][1]["tx_id_hex"]
        need(native_ids.get(tx) == 655, "M4_C_COMPLETED_EFFECT_CHANGED")
        extra = dict(completed_before_c_effects=1,remaining99_effects=len(delta-{tx}),
            unselected900_effects=0,cumulative_selected_effects=len(delta),baseline_height=656,baseline_effects=204,
            new_since_b2_effects=sum(h > 656 for h in native_ids.values()))
    return dict(**extra,prior_effects=203,new_m4_effects=len(delta),expected_stage_effects=303,
                prior_financial_ids=203,prior_held_ids=1000,unselected_held_ids=900,
                original_status="FAIL",full_m4_status="INCOMPLETE",out_of_stage_payments=900)


def validate_retained_trace(contract, trace, executable_sha):
    data,value = contract["input"],contract["header"]
    retained_selection(data)
    cell = next(c for c in cells(contract["original"]) if c["cell"] == "M4")
    rows = trace.get("observations")
    need(type(rows) is list and len(rows) == 100 and [r.get("index") for r in rows] == list(range(1,101)), "RETAINED_TRACE_POPULATION")
    retained_id_partition(contract,rows)
    need(all(row.get("tx_id_hex") == contract["old_rows"]["M4"][row["index"]]["tx_id_hex"]
             and row.get("original_retained_tx_id_hex") == row["tx_id_hex"]
             and row.get("constructed") is True and row.get("construction_origin") == "ORIGINAL_RETAINED_PROOF"
             and row.get("new_proof_constructed") is False
             and row.get("offsets_ns",{}).get("proof_held") is None
             and row.get("offset_intervals_ns",{}).get("constructed_durable") is None for row in rows),
         "RETAINED_ORIGINAL_PROOF_PROVENANCE")
    binding = trace.get("binding",{})
    need(binding.get("retained_mode") is True and binding.get("retained_input_sha256") == value["retained_input"]["sha256"]
         and binding.get("original_trace") == data["original_trace"] and binding.get("original_events") == data["original_events"]
         and binding.get("retained_stage_payments") == 100 and binding.get("selected_action_indices") == list(range(1,101))
         and binding.get("warmup_status") == "NOT_RUN_IN_CONTINUATION" and binding.get("out_of_stage") == 900
         and binding.get("historical_preparation_clock") == data["historical_preparation_clock"],
         "RETAINED_TRACE_LINEAGE")
    prior_stage = contract.get("prior_stage")
    need(binding.get("prior_stage") == prior_stage or selected_completion(data) and binding.get("prior_stage") is None, "RETAINED_PRIOR_STAGE_LINEAGE")
    completing = selected_completion(data)
    if completing:
        completion_module().validate_carry(sys.modules[__name__],contract,trace)
    if prior_stage is not None and not completing:
        row = rows[0]
        need(binding.get("new_offer_population") == 99 and binding.get("prior_offer_observation_population") == 1
             and row.get("prior_offer") == prior_stage["prior_offers"][0]
             and row.get("offered") is False and row.get("started_ns") is None and row.get("deadline_ns") is None
             and row.get("timely") is not True and row.get("status") != "PASS"
             and all(row.get("offsets_ns",{}).get(k) is None for k in ("user_action","request_retained","effective_action_deadline")),
             "RETAINED_RESUMED_OFFER_OR_CLOCK")
        age = trace.get("release_capacity_observation",{}).get("public_age",{})
        need(age.get("new_driver_held_count") == 99 and age.get("new_driver_previously_released_count") == 1
             and type(age.get("new_driver_original_recheck_completed_ns")) is int
             and age.get("new_driver_live_held_barrier_ns") is None, "RETAINED_RESUMED_AGE_SCOPE")
        need(trace.get("release_capacity_observation",{}).get("original_proofs_rechecked") == 100
             and trace["release_capacity_observation"].get("held_count") == 99
             and trace["release_capacity_observation"].get("previously_released_count") == 1, "RETAINED_RESUMED_RECHECK_SCOPE")
        if row.get("spendable") is True:
            start,end,duration = (row.get(k) for k in ("resumed_observation_started_ns","resumed_observation_finished_ns","resumed_observation_duration_ns"))
            need(row.get("status") == "LATE" and type(start) is int and type(end) is int and type(duration) is int
                 and 0 <= start <= end == row.get("finished_ns") and duration == end-start,
                 "RETAINED_RESUMED_OBSERVATION_CLOCK")
    selected = dict(cell,actions=cell["actions"][1:101],retained_stage_payments=100,retained_resumed_payments=1 if prior_stage else 0)
    if completing:
        selected.update(retained_completed_payments=1,retained_age_population=99,
            retained_resumed_payments=1+len(completion_module().prior_offers(sys.modules[__name__],data)))
    normalized = dict(trace,observations=[dict(row,index=i) for i,row in enumerate(rows)])
    validate_trace(selected,normalized,data["reference_plan"]["sha256"],data["concurrent_plan"]["sha256"],value["manifest_sha256"],executable_sha)
    return rows


def retained_recorded_prefix(contract,run):
    capture = contract["old_capture"]
    root = Path(run)/capture["evidence"]
    need(root.is_relative_to(Path(run)/"evidence") and root.resolve(strict=False) == root,
         "RETAINED_RECORDED_CAPTURE_SCOPE")
    closure = retained_document(contract["input"]["original_signed_input_closure"])
    expected = [root/"result.json"] + [root/f"v{node:03}"/f"{kind}-{h}.json"
        for node in range(9) for h in range(1,capture["height"]+1) for kind in ("block","commit")]
    pins = closure.get("input_files_sha256",{})
    result = {}
    for path in expected:
        digest = pins.get(str(path.relative_to(run)))
        need(type(digest) is str and HEX.fullmatch(digest), "RETAINED_RECORDED_CAPTURE_PIN_REQUIRED")
        result[str(path)] = digest
    return result


def retained_authentication(contract, run, S, logs, deadline, overall_deadline=None):
    pilot = load("scripts/cec-llwr-two-payment-pilot.py","llwr_m4_prefix")
    image = run.manifest["binaries"]["generator"]
    generator = dict(path=run.binary("generator"),sha256=image["sha256"])
    sources = {str(ROOT/name): digest(ROOT/name) for name in ("scripts/cec_llwr_prefix.py",
        "scripts/cec-llwr-two-payment-pilot.py","scripts/cec-llwr-owned-supervisor.py")}
    recorded = retained_recorded_prefix(contract,run.path)
    session = pilot.prefix_session(run,generator,S,logs,deadline,sources,recorded_pins=recorded,overall_deadline=overall_deadline)
    session.authenticate(contract["old_capture"])
    return pilot,session


def retained_stage_outcome(result):
    passed = result.get("retained_stage_status") == "PASS" and not any(result.get(k) for k in
        ("failure_code","census_failure_code","cleanup_details"))
    result.update(observation_outcome(result))
    result.update(status="PARTIAL" if passed else "FAIL",retained_status="COMPLETE" if passed else "INCOMPLETE",
        retained_stage_status="PASS" if passed else "FAIL",stage_payment_count=100,full_m4_status="INCOMPLETE",
        completion_status="INCOMPLETE",retained_stage_completion="COMPLETE" if passed else "INCOMPLETE",
        execution_status="COMPLETE" if passed else result["execution_status"],out_of_stage_payments=900,owner_decision_required=True,
        automatic_continuation_allowed=False)


def retained_ledger_prefix(value,ledger,snapshot):
    old = snapshot.get("attempts")
    current = ledger.get("attempts")
    need(type(old) is list and type(current) is list and len(current) == len(old)+1
         and current[:-1] == old and all(row.get("end") is not None for row in old)
         and current[-1].get("attempt_id") == value["attempt_id"]
         and current[-1].get("kind") == "retained_continuation"
         and current[-1].get("network_attempt_id") == value["network_attempt_id"], "RETAINED_TERMINAL_LEDGER_PREFIX_CHANGED")
    for field in ("schema","goal","budget","authorization_extension"):
        need(ledger.get(field) == snapshot.get(field), "RETAINED_TERMINAL_LEDGER_BASELINE_CHANGED")
    before,after = snapshot.get("supplemental_grant"),ledger.get("supplemental_grant")
    counters = {"fresh_initializations_consumed","retained_continuations_consumed","fresh_initializations_remaining",
                "retained_continuations_remaining","lifetime_fresh_initializations_consumed","lifetime_retained_continuations_consumed"}
    need(type(before) is dict and type(after) is dict
         and {k:v for k,v in before.items() if k not in counters} == {k:v for k,v in after.items() if k not in counters}
         and all(type(before.get(k)) is int and type(after.get(k)) is int for k in counters),
         "RETAINED_TERMINAL_GRANT_BASELINE_CHANGED")
    for key in counters:
        delta = 1 if key in ("retained_continuations_consumed","lifetime_retained_continuations_consumed") else -1 if key == "retained_continuations_remaining" else 0
        need(after[key] == before[key]+delta, "RETAINED_TERMINAL_GRANT_ACCOUNTING_CHANGED")


def retained_lab(value, runtime):
    """Load the original driver whose bytes the original generator authenticates."""
    run = Path(value["run_directory"])
    manifest = retained_document(dict(path=str(run / "manifest.json"),sha256=value["manifest_sha256"]))
    entry = manifest.get("binaries",{}).get("driver")
    role = runtime.get("roles",{}).get("driver")
    need(type(entry) is dict and type(role) is dict and type(entry.get("file")) is str
         and entry.get("sha256") == role.get("sha256"), "RETAINED_ORIGINAL_DRIVER_ROLE")
    path = run / entry["file"]
    need(path.parent == run / "bin" and not Path(entry["file"]).is_absolute()
         and ".." not in Path(entry["file"]).parts, "RETAINED_ORIGINAL_DRIVER_PATH")
    retained_pin(dict(path=str(path),sha256=role["sha256"]))
    # Frozen drivers resolve their repository through this existing environment
    # interface. Keep that context local to import and restore the caller's value.
    previous = os.environ.get("CEC_LAB_REPOSITORY")
    try:
        os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
        lab = load(path,"llwr_retained_original_lab")
    finally:
        if previous is None:
            os.environ.pop("CEC_LAB_REPOSITORY",None)
        else:
            os.environ["CEC_LAB_REPOSITORY"] = previous
    need(lab.ROOT == ROOT, "RETAINED_ORIGINAL_DRIVER_ROOT")
    return lab


def retained_preflight(args, charged=False, inner=False):
    value = read(private(args.plan))
    contract = retained_closure(value)
    G = load("scripts/cec_llwr_healthy_grant.py","llwr_retained_grant")
    ledger = read(private(args.attempt_ledger))
    G.validate(value,ledger,digest(args.plan),charged=charged,root=ROOT)
    if charged:
        need(G.validate(value,ledger,digest(args.plan),charged=True,root=ROOT)["invocation_recorded"], "RETAINED_INVOCATION_JOURNAL_REQUIRED")
        retained_ledger_prefix(value,ledger,contract["grant_baseline"])
    else:
        need(digest(args.attempt_ledger) == value.get("grant_terminal_ledger",contract["input"]["terminal_ledger"])["sha256"], "RETAINED_TERMINAL_LEDGER_CHANGED")
    store = load("scripts/cec_artifacts.py","llwr_retained_artifacts").Store(ROOT/".local/artifact-store")
    runtime,auxiliary = (store.select(value[name])[1] for name in ("runtime_build","auxiliary_build"))
    if "execution_phase" in value and (selected_completion(value) or observation_module().selected(value)):
        descriptor_receipt = read(private(args.descriptor_preflight))
        b.check_descriptor_preflight(contract["original"],descriptor_receipt)
        descriptor_role_binding(descriptor_receipt,store.select(contract["original"]["auxiliary_build"])[1])
    need(auxiliary["roles"][ROLE]["sha256"] == contract["input"]["new_auxiliary_role"]["sha256"], "RETAINED_NEW_DRIVER_ROLE")
    provenance(auxiliary,value["source_binding"]["compiled_source_sha256"])
    lab = retained_lab(value,runtime)
    run = lab.Run(Path(value["run_directory"]))
    need(run.manifest_hash == value["manifest_sha256"] and not any(run.check_process(r) for r in run.processes()), "RETAINED_ORIGINAL_RUN_NOT_CLOSED")
    for role,pin in runtime["roles"].items():
        need(run.manifest["binaries"].get(role,{}).get("sha256") == pin["sha256"], "RETAINED_ORIGINAL_ROLE_CHANGED")
    replay_images(run.path,run.manifest,runtime)
    # Public compiled-artifact query only: prove the selected original driver's
    # profile binding before any debit or runtime launch, preserving its gate.
    try:
        run.require_active_profile()
    except lab.LabError:
        raise Refused("RETAINED_ORIGINAL_PROFILE_REFUSED") from None
    finalizer = load("scripts/cec-llwr-native-finalizer.py","llwr_m4_applicability")
    S = load("scripts/cec-llwr-owned-supervisor.py","llwr_m4_applicability_pins")
    sources = runtime["provenance"].get("source_manifest",runtime["provenance"].get("source_files_sha256"))
    need(type(sources) is dict, "RETAINED_RUNTIME_SOURCE_CLOSURE")
    finalizer.replay_applicability(dict(recipe="healthy_b1",retained_m4=True,run_directory=str(run.path),
        runtime_build=value["runtime_build"],historical_runtime=contract["input"]["historical_runtime"],
        replay_applicability=contract["input"]["source_applicability"]),S,runtime,sources,run.manifest_hash)
    if not inner:
        need(not Path(value["output_directory"]).exists(), "RETAINED_OUTPUT_ALREADY_USED")
        load("scripts/cec-contention-recovery.py","llwr_retained_host").host_preflight()
        load("scripts/cec-nsr.py","llwr_retained_quiet").require_formal_quiet(store,[runtime,auxiliary])
    effective = dict(contract["original"],attempt_id=value["attempt_id"],attempt_kind=value["attempt_kind"],
        output_directory=value["output_directory"],auxiliary_build=value["auxiliary_build"],source_binding=value["source_binding"],
        resource_policy=value["resource_policy"],cpu_envelope=value["cpu_envelope"],_retained_stage_mode=RETAINED_MODE)
    if selected_completion(value):
        effective.update(execution_phase=value["execution_phase"],deadlines=value["deadlines"],
                         _retained_stage_mode=COMPLETION_MODE)
    elif "execution_phase" in value and observation_module().selected(value):
        effective.update(execution_phase=value["execution_phase"],deadlines=value["deadlines"],
                         _retained_stage_mode=observation_module().mode(value))
    return effective,store,runtime,auxiliary,run,contract


def profile_controller(value, run, store, auxiliary, args, S, retained=None):
    """One prospectively declared healthy episode with absolute phase reserves."""
    enforce_declared_cpu_envelope(value)
    output = Path(value["output_directory"])
    value = dict(value,_scenario_plan_sha256=digest(args.plan))
    deadlines = value["deadlines"]
    origin = time.monotonic()
    end = getattr(args,"absolute_deadline",None) or origin+deadlines["whole_seconds"]
    need(math.isfinite(end) and origin < end <= origin+deadlines["whole_seconds"], "HEALTHY_ABSOLUTE_EPISODE_BOUND")
    workload_end = end-FINAL_VERIFY-FINAL_CENSUS-CLEANUP-FINAL_PUBLICATION
    verification_end = end-FINAL_CENSUS-CLEANUP-FINAL_PUBLICATION
    census_end = end-CLEANUP-FINAL_PUBLICATION
    cleanup_end = end-FINAL_PUBLICATION
    result = dict(schema="cec-llwr-runtime-healthy-result-v1",arm="B1",status="RUNNING",planned=1122,
        readiness_payments=10,warmups=6,pilot_payments=0,measurement_profile=HEALTHY_PROFILE,
        attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),manifest_sha256=run.manifest_hash,
        cells=[],cleanup="PENDING",commands=[],absolute_deadline_monotonic=end)
    release = declared_release_profile(value)
    if release:
        result.update(m4_release_profile=release,resource_policy=value["resource_policy"],
                      m4_preparation_resources=value["m4_preparation_resources"],initializer_proof_threads=value["initializer_proof_threads"],
                      release_control_actions=65,release_resource_scope=value["release_resource_scope"])
    observing = declared_timing_policy(value) is not None
    if observing:
        result.update(timing_policy=TIMING_POLICY, completion_observation_durations=completion_observation_durations(),
                      target_status="RUNNING", completion_status="INCOMPLETE", execution_status="FAILED",
                      configured_internal_workload_seconds=deadlines["workload_seconds"],
                      controller_origin_monotonic_ns=int(origin*10**9),
                      actual_controller_end_monotonic_ns=int(end*10**9),
                      actual_inner_workload_end_monotonic_ns=int(workload_end*10**9),
                      actual_verification_end_monotonic_ns=int(verification_end*10**9),
                      actual_census_end_monotonic_ns=int(census_end*10**9),
                      actual_cleanup_end_monotonic_ns=int(cleanup_end*10**9))
    if declared_cpu_envelope(value) is not None:
        result["cpu_envelope"] = value["cpu_envelope"]
    completing = retained is not None and selected_completion(retained["input"])
    capacity_passed = release is None or retained is not None
    if retained is None:
        atomic(run.path / "LLWR-B1-HEALTHY-PHASE.json",dict(attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),phase="MEASUREMENT_STARTED"))
    else:
        result.update(planned=100,warmups=0,readiness_payments=0,release_control_actions=0,
                      retained_mode=RETAINED_MODE,original_status="FAIL",original_result=retained["input"]["original_result"],
                      retained_input=retained["header"]["retained_input"],retained_status="RUNNING",fresh_debit=0,retained_debit=1,
                      new_offer_population=99 if retained.get("prior_stage") else 100,
                      prior_offer_observation_population=1 if retained.get("prior_stage") else 0)
        if completing:
            result.update(retained_mode=COMPLETION_MODE,completed_before_c_count=1,
                new_offer_population=99,prior_offer_observation_population=0,
                completion_observation_durations=completion_module().durations())
        atomic(output / "prepared.json",dict(status="PREPARED",retained_release_only=True,
            plan_sha256=digest(args.plan),manifest_sha256=run.manifest_hash))
    atomic(output / "result.json",result)
    images = output / "bin"
    images.mkdir(mode=0o700)
    pin = auxiliary["roles"][ROLE]
    executable = images / ROLE
    store.materialize(pin["sha256"],executable,pin["bytes"])
    owner = None
    initial_auth = None
    sampler = ScopedSamples(run)
    saved = {sig:signal.getsignal(sig) for sig in (signal.SIGALRM,signal.SIGTERM,signal.SIGINT)}
    def interrupted(_number,_frame):
        raise Refused("HEALTHY_ABSOLUTE_PHASE_DEADLINE")
    def arm(deadline):
        need(time.monotonic() < deadline, "HEALTHY_ABSOLUTE_PHASE_DEADLINE")
        signal.setitimer(signal.ITIMER_REAL,deadline-time.monotonic())
    for sig in saved:
        signal.signal(sig,interrupted)
    failed = False
    try:
        arm(min(origin+(600 if completing else 450),workload_end))
        owner = S.Owner()
        sampler.start()
        if completing:
            atomic(output/"state-before.json",observation_module().state_inventory(sys.modules[__name__],retained,selected_indices=range(2,101)))
        result["timer_readbacks"] = load("scripts/cec-nsr.py","llwr_profile_timers").check_timers(run,expected_manifest_resources(value))
        run.start()
        result["native_started"] = True
        result["startup_elapsed_ns"] = int((time.monotonic()-origin)*1e9)
        if completing:
            startup_end = min(origin+600,workload_end)
            logs=output/"before-verification";logs.mkdir(mode=0o700)
            before_live=LiveVerification(value,run,S,logs,startup_end)
            before=before_live.verified
            atomic(output/"before-signed-replay.json",before);result["before_signed_replay"]=before
            logs=output/"initial-prefix-authentication";logs.mkdir(mode=0o700)
            pilot,initial_auth=retained_authentication(retained,run,S,logs,startup_end,overall_deadline=end)
            baseline=retained_document(retained["input"]["completed_action1"]["signed_capture"])
            result["b2_to_before"]=pilot.retained_prefix(run,baseline,before,initial_auth)
            atomic(output/"b2-to-before.json",result["b2_to_before"])
        for original_cell in (cells(value) if retained is None else [c for c in cells(value) if c["cell"] == "M4"]):
            arm(workload_end)
            cell = original_cell
            need(cell["cell"] != "M4" or capacity_passed, "M4_CAPACITY_GATE_REQUIRED_BEFORE_PREPARATION")
            directory = output / cell["id"]
            plans = directory / "plans"
            reference = plans / "reference-plan.json"
            if retained is not None:
                directory.mkdir(mode=0o700);plans.mkdir(mode=0o700)
                reference = Path(retained["input"]["reference_plan"]["path"])
            concurrent = plans / "concurrent-plan.json" if cell["cell"] in ("READINESS","M3","M4",CAPACITY_CELL) else None
            if retained is not None:
                concurrent = Path(retained["input"]["concurrent_plan"]["path"])
            if cell["cell"] == "M3":
                cell,concurrent,selection = select_m3_profile(value,cell,output / "READINESS/plans/trace/trace.json",concurrent,plans)
                result["m3_phase_selection"] = selection
                atomic(output / "result.json",result,replace=True)
            status = run.status()
            need(status["ready"], "NATIVE_NETWORK_NOT_READY")
            socket_root = Path(value["socket_root"]) / cell["id"]
            if retained is None: socket_root.mkdir(mode=0o700)
            else: private(socket_root,True)
            logs = directory / "logs"
            logs.mkdir(mode=0o700)
            argv = [str(executable),"--cell",cell["cell"],"--plan",str(reference),"--socket-root",str(socket_root)]
            if concurrent is not None:
                argv += ["--concurrent-plan",str(concurrent)]
            if retained is not None:
                bound = retained["input"]["bounds"]
                seconds = bound["driver_max_seconds"]
                if completing:
                    argv += ["--delivery-authenticated-height",str(before["height"])]
                argv += ["--retained-m4-input",retained["header"]["retained_input"]["path"],
                         "--retained-m4-input-sha256",retained["header"]["retained_input"]["sha256"]]
            else:
                seconds = ((deadlines["capacity_preparation_seconds"] if cell["cell"] == CAPACITY_CELL else
                            deadlines["preparation_seconds"] if cell["cell"] == "M4" else 7200)
                           +300+cell.get("offered_interval_ms",0)/1000+600+120 if concurrent else
                           cell.get("serial_completion_seconds",len(cell["actions"])*300)+600+120)
                if observing and cell["cell"] in ("M4", CAPACITY_CELL):
                    duration = completion_observation_durations()
                    preparation = deadlines["capacity_preparation_seconds"] if cell["cell"] == CAPACITY_CELL else deadlines["preparation_seconds"]
                    release_seconds = duration["capacity_release_seconds"] if cell["cell"] == CAPACITY_CELL else duration["main_release_seconds"]
                    seconds = preparation+300+release_seconds+120
            driver_end = min(time.monotonic()+seconds,workload_end-35)
            if cell["cell"] == CAPACITY_CELL:
                driver_end = min(driver_end,time.monotonic()+deadlines["capacity_phase_seconds"])
            if observing:
                execution_end = driver_end-120
                need(execution_end > time.monotonic(), "HEALTHY_DRIVER_EXECUTION_RESERVE")
                argv += ["--execution-deadline-monotonic-ns", str(int(execution_end*10**9))]
            code = isolated_command(S,argv,logs,"driver",driver_end,workload_end,result["commands"],allow_failure=True)
            trace_path = plans / "trace/trace.json"
            trace = read(trace_path,128*1024**2)
            rows = (validate_retained_trace(retained,trace,digest(executable)) if retained is not None else
                    validate_trace(cell,trace,digest(reference),digest(concurrent) if concurrent else None,run.manifest_hash,digest(executable)))
            atomic(directory / "private-observations.json",rows)
            measured = sum(a["sample"] == "measured" for a in cell["actions"])
            complete = trace_completed(trace) if observing else trace["status"] == "PASS"
            summary = dict(id=cell["id"],status="PASS" if code == 0 and complete else "FAIL",
                **sample_populations(dict(cell,actions=cell["actions"][1:101]) if retained is not None else cell,rows,trace.get("execution_safety_end_ns") if observing else None),
                included_in_healthy=cell["cell"] not in ("READINESS",CAPACITY_CELL),driver_exit_code=code,trace_sha256=digest(trace_path),
                fixed_offer_ms=trace["binding"]["offered_interval_ms"] if retained is not None else cell.get("offered_interval_ms"),fixed_drain_limit_seconds=600,
                starting_heights=[n["health"]["height"] for n in status["nodes"]],
                ending_heights=[n["health"]["height"] for n in run.status()["nodes"]])
            if observing:
                summary.update(target_status=trace["target_status"], completion_status=trace["completion_status"],
                    execution_status=trace["execution_status"], timing_policy=TIMING_POLICY,
                    execution_deadline_monotonic_ns=int(execution_end*10**9),
                    supervised_driver_deadline_monotonic_ns=int(driver_end*10**9), shutdown_report_reserve_seconds=120)
            if retained is not None:
                summary.update(new_offer_population=99 if retained.get("prior_stage") else 100,
                    prior_offer_observation_population=1 if retained.get("prior_stage") else 0,
                    newly_offered_selected=sum(row.get("offered") is True for row in rows),
                    previously_offered_selected_observed=sum(type(row.get("resumed_observation_started_ns")) is int for row in rows),
                    prior_stage=retained.get("prior_stage"),
                    selected_completion_count=summary["measured"]["authenticated_completion_elapsed_ns"]["completed_count"],
                    current_offer_completion_latency_samples=summary["measured"]["authenticated_completion_elapsed_ns"]["sample_count"])
            if completing:
                summary.update(completed_before_c_count=1,new_offer_population=99,prior_offer_observation_population=0,
                    current_planned_offer_count=trace["binding"]["current_planned_offer_count"],
                    prior_c_offered_count=trace["binding"]["prior_c_offered_count"])
            summary["late_and_offer_events"] = event_population(trace_path.parent / "events.jsonl",trace=trace if retained is not None else None)
            atomic(directory / "summary.json",summary)
            result["cells"].append(summary)
            atomic(output / "result.json",result,replace=True)
            failed |= summary["status"] != "PASS"
            need(cell["cell"] != "READINESS" or (continuation_allowed(trace) if observing else summary["status"] == "PASS"), "READINESS_NOT_COMPLETE")
            if cell["cell"] == CAPACITY_CELL:
                gate = capacity_gate(trace)
                result["m4_capacity_gate"] = gate
                atomic(output / "m4-capacity-gate.json",dict(gate=gate,control_trace_sha256=digest(trace_path)))
                need(trace.get("release_capacity_gate") == gate and
                     (control_continuation_allowed(trace) if observing else gate["status"] == "PASS" and summary["status"] == "PASS"),
                     "M4_PREPARED_RELEASE_CAPACITY_REFUSED")
                capacity_passed = True
            need(continuation_allowed(trace) if observing else trace.get("run_error") is None, "PRODUCER_INFRASTRUCTURE_FAILURE")
    except BaseException as error:
        result["status"] = "FAIL"
        result["failure_code"] = str(error) if isinstance(error,Refused) and SAFE.fullmatch(str(error)) else "HEALTHY_INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
    authentication = None
    try:
        arm(verification_end)
        if retained is None: retain_unfinished(result,output)
        logs = output / "final-verification"
        logs.mkdir(mode=0o700)
        live = LiveVerification(value,run,S,logs,verification_end)
        verified = live.verified
        atomic(output / "signed-replay.json",verified)
        if retained is not None:
            logs = output / "retained-prefix-authentication"; logs.mkdir(mode=0o700)
            if completing and initial_auth is not None:
                authentication=initial_auth
                authentication.set_phase_deadline(verification_end)
            else:
                pilot,authentication = retained_authentication(retained,run,S,logs,verification_end)
            result["authenticated_retained_prefix"] = pilot.retained_prefix(run,retained["old_capture"],verified,authentication)
            atomic(output / "authenticated-retained-prefix.json",result["authenticated_retained_prefix"])
            if completing:
                result["b2_to_final"]=pilot.retained_prefix(run,baseline,verified,authentication)
                result["before_to_final"]=pilot.retained_prefix(run,before,verified,authentication)
        arm(census_end)
        result["monetary_census"] = census_files(value,verified,live=live,retained=retained,authentication=authentication)
        result["signed_replay"] = {key:verified[key] for key in ("status","validators","height")}
        result["status"] = ("PASS" if "failure_code" not in result and not failed and all(r["status"] == "PASS" for r in result["cells"]) and result["monetary_census"]["unique_effects"] == shape(value)["expected_full_effects"]
            and (not observing or result["monetary_census"].get("unknown_monetary_outcomes") == 0
                 and result["monetary_census"].get("partitions") == result["monetary_census"].get("planned_partitions")
                     == dict(measured=1122,warmup=6,readiness=10,release_control=65)) else "FAIL")
        if observing:
            result.update(observation_outcome(result))
            if retained is not None:
                census = result["monetary_census"]
                result["retained_stage_status"] = "PASS" if "failure_code" not in result and not failed and census["unique_effects"] == 303 and census["new_m4_effects"] == 100 and census["unknown_monetary_outcomes"] == 0 and census["partitions"] == dict(measured=222,warmup=6,readiness=10,release_control=65) else "FAIL"
                retained_stage_outcome(result)
    except BaseException as error:
        result["status"] = "FAIL"
        result["census_status"] = "NOT_COMPLETED"
        result["census_failure_code"] = str(error) if isinstance(error,Refused) and SAFE.fullmatch(str(error)) else "HEALTHY_SIGNED_CENSUS_FAILURE"
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        errors = []
        try:
            arm(cleanup_end-5)
            common = load("scripts/cec-contention-recovery.py","llwr_profile_native_cleanup")
            errors.extend(stop_owned(run,common,cleanup_end-5))
        except BaseException:
            errors.append("HEALTHY_NATIVE_CLEANUP_FAILED")
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
            if owner is not None:
                try:
                    arm(cleanup_end)
                    closure = S.cleanup(owner,None,cleanup_end)
                    result["controller_cleanup"] = closure
                    errors.extend(closure["errors"])
                    need(closure["remaining_owned"] == 0 and closure["census_complete"] is True,
                         "HEALTHY_CONTROLLER_CLEANUP_UNKNOWN")
                except BaseException:
                    errors.append("HEALTHY_CONTROLLER_CLEANUP_FAILED")
                finally:
                    try:
                        owner.close()
                    except BaseException:
                        errors.append("HEALTHY_CONTROLLER_CLOSE_FAILED")
                    finally:
                        signal.setitimer(signal.ITIMER_REAL,0)
            if sampler.thread.ident is not None:
                try:
                    sampler.close(output / "resource-samples.json")
                except BaseException:
                    errors.append("HEALTHY_RESOURCE_SAMPLER_CLOSURE_FAILED")
        result["cleanup_details"] = errors
        result["cleanup"] = "STOPPED_REAPED" if not errors else "FAILED"
        if errors:
            result["status"] = "FAIL"
        try:
            arm(end)
            if retained is None: retain_unfinished(result,output)
            if completing:
                atomic(output/"state-after.json",observation_module().state_inventory(sys.modules[__name__],retained,selected_indices=range(2,101)))
            if observing:
                result.update(observation_outcome(result))
            atomic(output / "result.json",result,replace=True)
            atomic(output / "raw-evidence-sha256.json",k.raw_evidence_hashes(
                output, maximum_files=shape(value)["evidence_budgets"]["raw_files"]))
            result["raw_evidence_index_sha256"] = digest(output / "raw-evidence-sha256.json")
            atomic(output / "result.json",result,replace=True)
            if retained is not None:
                retained_stage_outcome(result)
                atomic(output / "result.json",result,replace=True)
            atomic(output / "aggregate.json",export_result(result))
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
            for sig,handler in saved.items():
                signal.signal(sig,handler)
    return dict(status=result["status"],planned=100 if retained is not None else 1122,cleanup=result["cleanup"],attempt_id=value["attempt_id"])


def export_result(result):
    """Construct the public allowlist; never recursively copy private trace data."""
    safe_cells = []
    for row in result["cells"]:
        safe = {key:row[key] for key in ("id","status","included_in_healthy")}
        if result.get("retained_mode") in (RETAINED_MODE, COMPLETION_MODE):
            new_population, prior_population = row.get("new_offer_population",100), row.get("prior_offer_observation_population",0)
            current_population = row.get("current_planned_offer_count") if result.get("retained_mode") == COMPLETION_MODE else new_population
            need(type(new_population) is int and type(prior_population) is int
                 and (new_population,prior_population) in (((99,0),) if result.get("retained_mode") == COMPLETION_MODE else ((100,0),(99,1)))
                 and type(current_population) is int and 0 <= current_population <= new_population
                 and row["id"] == "M4" and row.get("fixed_offer_ms") == current_population*250,
                 "RETAINED_STAGE100_EXPORT_WINDOW")
            safe.update(fixed_offer_ms=row["fixed_offer_ms"],new_offer_population=new_population,
                        prior_offer_observation_population=prior_population)
            if result.get("retained_mode") == COMPLETION_MODE:
                need(row.get("prior_c_offered_count") == 99-current_population,"M4_C_CURRENT_OFFER_POPULATION")
                safe.update(current_planned_offer_count=current_population,prior_c_offered_count=row["prior_c_offered_count"])
            if prior_population:
                need(type(row.get("prior_stage")) is dict and row["prior_stage"].get("schema") == "cec-llwr-retained-prior-offer-v1"
                     and row["prior_stage"].get("resumed_indices") == [1]
                     and row["prior_stage"].get("newly_offered_indices") == list(range(2,101)), "RETAINED_STAGE100_EXPORT_SCOPE")
            resume_maximum = 99 if result.get("retained_mode") == COMPLETION_MODE else prior_population
            for key,maximum in (("newly_offered_selected",current_population),("previously_offered_selected_observed",resume_maximum),
                                ("selected_completion_count",100),("current_offer_completion_latency_samples",current_population)):
                if key in row:
                    need(type(row[key]) is int and 0 <= row[key] <= maximum,"RETAINED_STAGE100_EXPORT_COUNT")
                    safe[key]=row[key]
        for key in ("target_status", "completion_status", "execution_status", "timing_policy"):
            if key in row: safe[key] = row[key]
        if "late_and_offer_events" in row: safe["late_and_offer_events"] = row["late_and_offer_events"]
        for sample in (("control","control_warmup") if row["id"] == CAPACITY_CELL else ("measured","warmup")):
            p = row[sample]
            safe[sample] = {key:p[key] for key in ("planned","terminal_partition","lifecycle_counts_overlap","lifecycle",
                "timely_spendable","late_spendable","timely_elapsed_ns","stage_intervals","unavailable_work_counters","unavailable_work_reason")}
        for sample in (("control","control_warmup") if row["id"] == CAPACITY_CELL else ("measured","warmup")):
            if "authenticated_completion_elapsed_ns" in row[sample]:
                stats = row[sample]["authenticated_completion_elapsed_ns"]
                counts = ("sample_count", "completed_count", "latency_unavailable_completed_count", "incomplete_count", "unresolved_count", "censored_count", "failed_count")
                quantiles = ("p50", "p95", "p99", "maximum")
                need(type(stats.get("samples")) is list and all(type(n) is int and n >= 0 for n in stats["samples"])
                     and all(type(stats.get(key)) is int and stats[key] >= 0 for key in counts)
                     and all(stats.get(key) is None or type(stats[key]) is int and stats[key] >= 0 for key in quantiles), "SAFE_COMPLETION_LATENCY_EXPORT")
                safe[sample]["authenticated_completion_elapsed_ns"] = {key:stats[key] for key in ("samples", *counts, *quantiles)}
                safe[sample]["authenticated_completion_elapsed_ns"].update(quantile_method="nearest_rank",
                    scope="actual_user_action_to_authenticated_owned_completion_including_LATE; driver_monotonic_offsets; no_throughput_bound")
        safe_cells.append(safe)
    output = dict(schema="cec-llwr-runtime-healthy-aggregate-v1",arm="B1",status=result["status"],planned=1122,
        warmups=result.get("warmups",5),pilot_payments=result.get("pilot_payments",2),cleanup=result["cleanup"],cells=safe_cells,
        timing_policy="Late/native census never promotes timely completion; source stage clocks retained as bounds")
    if result.get("timing_policy") == TIMING_POLICY:
        output.update(timing_policy=TIMING_POLICY, completion_observation_durations=result["completion_observation_durations"],
            target_status=result["target_status"], completion_status=result["completion_status"], execution_status=result["execution_status"])
    if "monetary_census" in result:
        output["monetary_census"] = {key:result["monetary_census"][key] for key in
            ("status","scope","expected_full_effects","unique_effects","partitions","planned_partitions","known_producer_ids",
             "unknown_monetary_outcomes","issued_atomic","burned_atomic","conserved_unburned_atomic","spent_count","tree_size",
             "genesis_slot_count","ordinary_added_slots","timely_results_unchanged")}
        if "signed_header_interval_ns" in result["monetary_census"]:
            output["monetary_census"]["signed_header_interval_ns"] = result["monetary_census"]["signed_header_interval_ns"]
    if "signed_replay" in result: output["signed_replay"] = result["signed_replay"]
    if healthy_profile(result):
        output.update(measurement_profile=HEALTHY_PROFILE,readiness_payments=10)
        selection = result.get("m3_phase_selection")
        if selection:
            output["m3_phase_selection"] = {key:selection[key] for key in ("policy","admission_to_spendability_samples",
                "maximum_service_ns","arrival_interval_ms","offered_interval_ms","action_seconds","drain_seconds",
                "amended","comparison","clock_scope")}
        if result.get("m4_release_profile"):
            output.update(m4_release_profile=result["m4_release_profile"],release_control_actions=65,
                          release_resource_scope=result["release_resource_scope"])
            if "m4_capacity_gate" in result: output["m4_capacity_gate"] = result["m4_capacity_gate"]
    if result.get("retained_mode") in (RETAINED_MODE, COMPLETION_MODE):
        if "monetary_census" in result:
            output["monetary_census"].update({key:result["monetary_census"][key] for key in
                ("prior_financial_ids","prior_held_ids","unselected_held_ids")})
        output.update(retained_mode=result["retained_mode"],original_status="FAIL",retained_status=result.get("retained_status","INCOMPLETE"),
                      fresh_debit=0,retained_debit=1,scope="RETAINED_M4_STAGE100_AND_COMBINED_ACCOUNTING_ONLY",
                      planned=100,warmups=0,readiness_payments=0,release_control_actions=0,
                      original_measured_planned=1122,original_m4_payments=1000,
                      retained_stage_status=result.get("retained_stage_status","FAIL"),stage_payment_count=100,
                      full_m4_status="INCOMPLETE",out_of_stage_payments=900,
                      owner_decision_required=True,automatic_continuation_allowed=False)
    if "failure_code" in result: output["failure_code"] = result["failure_code"] if SAFE.fullmatch(result["failure_code"]) else "SAFE_UNCLASSIFIED_FAILURE"
    return output


def execute(args):
    if read(args.plan).get("schema") == RETAINED_SCHEMA:
        value,_,_,_,run,_ = retained_preflight(args,charged=True)
        Path(value["output_directory"]).mkdir(mode=0o700)
        return execute_profile(args,value,run)
    value, _, _, _, run = preflight(args,initialized=True,prepared=True)
    if healthy_profile(value):
        return execute_profile(args,value,run)
    common = load("scripts/cec-contention-recovery.py","llwr_healthy_outer")
    need(ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0) == 0,"OUTER_SUBREAPER_REQUIRED")
    need(not k.owned_descendants(),"OUTER_NO_PREEXISTING_CHILDREN")
    evidence = run.path / "evidence"
    paths = {name:evidence / (value["attempt_id"] + "-healthy-supervisor." + suffix) for name,suffix in
             (("stdout","stdout"),("stderr","stderr"),("time","resources"),("receipt","json"))}
    need(all(not p.exists() for p in paths.values()),"SUPERVISOR_ONCE_REQUIRED")
    # Charge occurred BEFORE initialization; this marker is measurement, not a
    # second initializer/continuation charge. Parent terminalizes the same row.
    atomic(evidence / (value["attempt_id"] + "-healthy-invoked.json"),dict(schema="cec-llwr-b1-measurement-invoked-v1",
        attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),started_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
        fresh_budget_precharged=True,additional_initializer_count=0))
    parent = Path("/proc/self/ns/net").stat()
    argv = ["/usr/bin/time","-v","-o",str(paths["time"]),"/usr/bin/unshare","--user","--map-current-user","--keep-caps","--net",
        sys.executable,"-B",str(Path(__file__).resolve()),"_inner","--plan",str(args.plan.absolute()),
        "--attempt-ledger",str(args.attempt_ledger.absolute()),"--descriptor-preflight",str(args.descriptor_preflight.absolute()),
        "--parent-netns",f"{parent.st_dev}:{parent.st_ino}"]
    env = {key:val for key,val in os.environ.items() if key in {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR","LD_LIBRARY_PATH"}}
    env.update(CEC_LAB_REPOSITORY=str(ROOT),CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"),RAYON_NUM_THREADS="2",GOMAXPROCS="1")
    receipt = dict(schema="cec-llwr-b1-healthy-supervisor-v1",attempt_id=value["attempt_id"],status="RUNNING",cleanup="PENDING",
        plan_sha256=digest(args.plan),whole_deadline_seconds=WHOLE,cleanup_grace_seconds=CLEANUP)
    child = None
    def interrupted(_n,_f): raise Refused("OUTER_INTERRUPTED")
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    try:
        with paths["stdout"].open("xb") as out,paths["stderr"].open("xb") as err:
            child = subprocess.Popen(argv,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
            child.wait(timeout=WHOLE)
            receipt.update(exit_code=child.returncode,status="PASS" if child.returncode == 0 else "FAIL")
    except BaseException:
        receipt["status"] = "FAIL";receipt["failure_code"] = "OUTER_EXECUTION_OR_DEADLINE_FAILED"
    finally:
        signal.signal(signal.SIGTERM,signal.SIG_IGN);signal.signal(signal.SIGINT,signal.SIG_IGN)
        signal.signal(signal.SIGALRM,interrupted);signal.alarm(CLEANUP-15)
        failures = []
        cleanup_deadline = time.monotonic()+CLEANUP-15
        try:
            if child is not None: common.stop_group(child,100)
        except BaseException: failures.append("DRIVER_GROUP_STOP_FAILED")
        try:
            failures += stop_owned(run,common,cleanup_deadline)
        except BaseException: failures.append("NATIVE_STOP_FAILED")
        try:
            receipt["adopted_descendants_reaped"] = k.kill_owned_descendants()
        except BaseException: failures.append("OWNED_DESCENDANTS_REMAIN")
        finally: signal.alarm(0)
        receipt["cleanup"] = "VERIFIED_STOPPED_REAPED" if not failures else "FAILED"
        receipt["cleanup_failure_codes"] = failures
        if failures: receipt["status"] = "FAIL"
        for name in ("stdout","stderr","time"):
            receipt[name + "_sha256"] = digest(paths[name]) if paths[name].exists() else None
        result_path = Path(value["output_directory"]) / "result.json"
        receipt["result_sha256"] = digest(result_path) if result_path.exists() else None
        receipt["resource_scope"] = "time(1) inclusive CPU and maximum child RSS; not aggregate memory peak"
        atomic(paths["receipt"],receipt)
    return {key:receipt[key] for key in ("status","cleanup","attempt_id")}


def execute_profile(args, value, run):
    """Maintained root supervision; no renewed whole timer or second debit."""
    enforce_declared_cpu_envelope(value)
    invoked = run.path / "evidence" / (value["attempt_id"] + "-healthy-invoked.json")
    atomic(invoked,dict(schema="cec-llwr-b1-measurement-invoked-v1",attempt_id=value["attempt_id"],
        plan_sha256=digest(args.plan),started_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
        fresh_budget_precharged=value.get("attempt_kind","fresh_initialization") == "fresh_initialization",
        retained_budget_precharged=value.get("attempt_kind") == "retained_continuation",
        additional_initializer_count=0,authorization_id=HEALTHY_PROFILE))
    parent = Path("/proc/self/ns/net").stat()
    origin = time.monotonic()
    final = origin+value["deadlines"]["whole_seconds"]
    deadline = final-CLEANUP-FINAL_PUBLICATION
    argv = ["/usr/bin/unshare","--user","--map-current-user","--keep-caps","--net",sys.executable,"-B",
        str(Path(__file__).resolve()),"_inner","--plan",str(args.plan.absolute()),
        "--attempt-ledger",str(args.attempt_ledger.absolute()),"--descriptor-preflight",str(args.descriptor_preflight.absolute()),
        "--parent-netns",f"{parent.st_dev}:{parent.st_ino}","--absolute-deadline",str(deadline)]
    logs = run.path / "evidence" / (value["attempt_id"] + "-healthy-supervisor")
    logs.mkdir(mode=0o700)
    S = load("scripts/cec-llwr-owned-supervisor.py","llwr_healthy_root_supervisor")
    receipt = S.supervise(argv,runtime_environment(),ROOT,logs,deadline-origin,CLEANUP,
        publication_seconds=FINAL_PUBLICATION,whole_deadline=deadline,final_deadline=final)
    safe = {key:receipt.get(key) for key in ("failure","primary_failure","cleanup_failure","finalization_failure",
        "exit_code","elapsed_seconds","cleanup","resources_closed","whole_deadline_monotonic",
        "cleanup_deadline_monotonic","publication_deadline_monotonic")}
    safe.update(schema="cec-llwr-b1-healthy-supervisor-v1",attempt_id=value["attempt_id"],
        plan_sha256=digest(args.plan),measurement_profile=HEALTHY_PROFILE)
    atomic(logs / "receipt.json",safe)
    path = Path(value["output_directory"]) / "result.json"
    result = read(path) if path.exists() else {}
    clean = receipt["resources_closed"] is True and receipt["cleanup"]["remaining_owned"] == 0 and receipt["cleanup"]["census_complete"] is True
    retained = value.get("_retained_stage_mode") in (RETAINED_MODE, OBSERVATION_MODE, DELIVERY_MODE, COMPLETION_MODE)
    expected_status = "PARTIAL" if retained else "PASS"
    passed = receipt["failure"] is None and receipt["exit_code"] == 0 and clean and result.get("status") == expected_status and result.get("cleanup") == "STOPPED_REAPED"
    if value.get("_retained_stage_mode") == COMPLETION_MODE:
        passed = passed and completion_module().controller_success(result)
    return dict(status=expected_status if passed else "FAIL",cleanup="VERIFIED_STOPPED_REAPED" if clean else "FAILED",attempt_id=value["attempt_id"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command",required=True)
    item = sub.add_parser("plan")
    for name in ("run-dir","output-dir","socket-root","output-plan"):
        item.add_argument("--"+name,type=Path,required=True)
    for name in ("runtime-build","auxiliary-build","attempt-id"):
        item.add_argument("--"+name,required=True)
    item.add_argument("--measurement-profile",choices=(HEALTHY_PROFILE,))
    item.add_argument("--resource-config",type=Path,help="Resolve this resource policy once for a new healthy declaration")
    item.add_argument("--initializer-proof-threads",type=int,help="Lower new healthy initializer width within the policy ceiling")
    item.add_argument("--m4-preparation-cpu-threads",type=int,
        help="Lower new healthy M4 CPU planning budget within the policy ceiling; legacy plans retain four workers")
    item.add_argument("--timing-policy", choices=(TIMING_POLICY,"legacy-strict"),
        help="New modern healthy V3 declarations default to completion observation; legacy-strict explicitly retains strict timing. Existing stored plans are never inferred or rewritten.")
    item.add_argument("--m4-release-profile",nargs="?",const="auto",
        choices=("auto","issuer12-capacity64","issuer14-capacity64","issuer13-capacity64-v3"),
        help="Opt into64 prepared controls+warmup; explicit issuer13-capacity64-v3 selects the action600/CPU30 revision; auto retains14 at32 or12 at28")
    item.add_argument("--authorization-grant",type=Path)
    item.add_argument("--allowance-reference",type=Path)
    for command in ("preflight","prepare","execute","_inner"):
        item = sub.add_parser(command)
        for name in ("plan","attempt-ledger","descriptor-preflight"):
            item.add_argument("--"+name,type=Path,required=True)
        if command == "preflight": item.add_argument("--prepared",action="store_true")
        if command == "_inner":
            item.add_argument("--parent-netns",required=True)
            item.add_argument("--absolute-deadline",type=float)
    item = sub.add_parser("_census")
    item.add_argument("--plan",type=Path,required=True);item.add_argument("--verified",type=Path,required=True)
    args = parser.parse_args();os.umask(0o077)
    if args.command == "plan":
        value = declaration(args);private(args.output_plan.parent,True);atomic(args.output_plan,value)
        result = dict(status="NOT_RUN",plan_sha256=digest(args.output_plan),network_plan_sha256=value["network_plan_sha256"],measured=1122,native_started=False)
    elif args.command == "preflight":
        if read(args.plan).get("schema") == RETAINED_SCHEMA:
            retained_preflight(args,charged=False)
        else:
            preflight(args,prepared=args.prepared,initialized=args.prepared)
        result = dict(status="NOT_RUN",preflight="PASS",execution_authorized=False,native_started=False)
    elif args.command == "prepare": result = prepare(args)
    elif args.command == "execute": result = execute(args)
    elif args.command == "_inner":
        need(re.fullmatch(r"[0-9]+:[0-9]+",args.parent_netns),"PARENT_NETNS_REQUIRED");result = inner(args)
    else:
        value = read(args.plan);need(value["source_binding"] == source_binding(),"CENSUS_SOURCE_CHANGED")
        value["_scenario_plan_sha256"] = digest(args.plan)
        result = census_files(value,read(args.verified))
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 1 if result.get("status") == "FAIL" or result.get("cleanup") == "FAILED" else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Refused,OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps(dict(status="BLOCKED",failure_code="CANDIDATE_PREFLIGHT_OR_EVIDENCE_REFUSED")),file=sys.stderr)
        raise SystemExit(1)
