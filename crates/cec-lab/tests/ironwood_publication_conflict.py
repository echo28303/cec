#!/usr/bin/env python3
"""One fresh Ironwood preseeded-conflict publication experiment.

The unchanged publication harness supplies observation, start, stop and signed
replay. This adapter binds its new genuine fixture and qualified runtime, plus
the reviewed native-sync ownership seam. Importing this file has no CEC import,
child, socket or private-run side effect. Only main accepts a reviewed input.
This is not a live Reserve partition or an automatic receipt/SubmitPayment test.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import sys
import time
import types
import uuid

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[3]))).resolve()
SUPPORT = ROOT.parent / "cec-support"
Q = SUPPORT / "evidence/ironwood-migration/qualification-01"
LOCAL = ROOT / ".local"
PREFIX = "crates/cec-lab/tests/"
SELF = PREFIX + "ironwood_publication_conflict.py"
UTILITY = PREFIX + "ironwood_native_sync.py"
FIXTURE = "crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs"
HELPER_SHA = "e8f5168aae3c403dbcf3b192db6a1ff3e776b35b833aae55402e13d077f8a720"
RUNTIME_COMMIT = "c61952eca6a9b56c08c7769df664a8367a33ad12"
# Only generic bounded IO/ownership helpers are used from the held historical
# sync module. Its old experiment main/profile/build checks are not invoked.
# This experiment has one explicit current runtime and profile, no fallback.
BINARIES = {
    "node": "4b05eab5122004c6dc4381a48cdd8bec14571ce9057aed27b146a99ae623e0ea",
    "wallet": "32f1525e03e20a85cff960f5cf9b634e28d6c0c8dc53744492063ba93b0a1f3e",
    "generator": "2da0c9219af22246c2e1b83321b81bfb2e2bf0f44bf44bf05845ee7ef7d032ef",
    "engine": "7208bc199d77a540652ae511eb7bb3d416b9bc3c9e495fd672f6fca6c8ae078c",
    "engine_guard": "ccd6952ddffccb2799f82ff2fea4c289349db2d4a0a1217725351fe97bce6e4a",
    "helper": "3b3219ad0ceb314f2bb0823cfaf0000aebfae57c2621e084727bed252fb2cf79",
}
SOURCE_PINS = {
    UTILITY: "3ea93ac9d6524e13e9c51a719084d27720fd4b3cd3578bcf9a28fc1ca94caabe",
    PREFIX + "publication_availability.py": "10bb587e5924850ff0be8c474386c502f797772779828e089fbb8f81edf725cb",
    PREFIX + "cold_backup.py": "8f797eaeed98895c945c2214356028f3811a932a43355b0c7fd6f0c0e4f3ecbf",
    PREFIX + "native_history_faults.py": "fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c",
    PREFIX + "mode_replay.py": "3b7d0613445fb4f04bd6664da091603153ef875a0fe07a0d606b9eea0076ff2b",
    "scripts/cec-lab": "e85598e6d068c0de0758925863594b0c381badb94f25a8a1186e3eb127c0dd04",
    "scripts/cec-ram-only.py": "02e195c7c7c73809277ff6ebbda04a5ac59ef3b06a69301e4788292575f06228",
    FIXTURE: "89ce2a8837c64c7dd0197153da29b471d50a502c2486326caa98d577101ca97f",
}
BUILD_PINS = {
    "runtime": ("namespace-build-freeze-11.json", "410eb020db3f65815e8bc65607656590abfffcfb3729fb3ac42c8b17b85ea30d"),
    "fixture": ("publication-current-fixture-build-freeze-02.json", "5ece27e7317c1967f8cb432f0263c038b552f0821d5762926393bba41486cef7"),
}
PROFILE = {
    "schema": "cec-lab-profile-identity-v1", "profile_name": "CEC-IRONWOOD-V3",
    "profile_id_hex": "376223da6e86cc20289a02c369b8cbb1c3078fc95cf71d8a937a3da29b1e7abb",
    "driver_sha256": SOURCE_PINS["scripts/cec-lab"],
    "artifact_sha256": {
        "Cargo.lock": "5893c9e049e3442332616ead725a868ad06c71280d8ec4ee209f393a5d537a46",
        "crypto-lock.json": "3d71d19f5c5e885a3720ec182ddea6b7b660f498140165afe5e1ed6910d8e5ef",
        "crypto-profile.json": "769f988852b66031d1bc13ae65692cb43b3e5bb56781b67ad9824e765bdee1ee",
        "verification-key.bin": "c271fb29e25d3a16290593e93e3d8a5bb2c167ae4e0d087f4691429fb0a2f387",
    },
}
INITIALIZATION = {"path": str(Q / "publication-conflict-initializer-closeout-04.json"),
                  "sha256": "e5a50c2c1e9d05c336ef949c0ae8a0770486b563a899b935953cca1fb08e4bf8"}
STAGES = (("seed", 120), ("native_start", 195), ("observe", 60),
          ("verify_artifacts", 30), ("signed_replay", 90),
          ("normal_stop", 45), ("stopped_inspection", 60))
OPERATORS = ["v000", "v001", "v002", "v003"]
MAX_JSON = 4 * 1024**2
WORK_SECONDS, WHOLE_SECONDS = 535, 600
WANTED = ["Id", "InvocationID", "MainPID", "ControlGroup", "RuntimeMaxUSec", "TimeoutStopUSec",
          "KillMode", "SendSIGKILL", "MemoryMax", "TasksMax", "ActiveState", "CPUAffinity"]
COMMON_FIELDS = {
    "schema", "status", "action", "run_id", "manifest_sha256", "config_hash_hex",
    "tx_id_hex", "payment_sha256", "payment_bytes", "conflicting_tx_id_hex",
    "conflicting_payment_sha256", "conflicting_payment_bytes", "exactly_one_overlapping_nullifier",
    "real_input_overlap_seed_evidence", "rc_sha256", "rc_bytes", "pre_state_sha256",
    "operator_signer_indexes", "root_hex", "tree_size", "no_receipt_constructed", "scope",
}


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def hex_id(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def bootstrap(started):
    """Load only exact public utility bytes before any run/child is touched."""
    path = ROOT / UTILITY
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and 0 < before.st_size <= MAX_JSON, "UTILITY_SOURCE_BOUND")
        blocks, total, digest = [], 0, hashlib.sha256()
        while total < before.st_size:
            need(time.monotonic() < started + WORK_SECONDS, "ORIGINAL_WORK_DEADLINE")
            block = os.read(fd, min(65536, before.st_size - total))
            need(block, "UTILITY_SOURCE_CHANGED")
            total += len(block)
            digest.update(block)
            blocks.append(block)
        fields = lambda m: (m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns, m.st_ctime_ns,
                            m.st_mode, m.st_uid, m.st_nlink)
        need(fields(before) == fields(os.fstat(fd)) == fields(path.stat(follow_symlinks=False))
             and not os.read(fd, 1) and digest.hexdigest() == SOURCE_PINS[UTILITY], "UTILITY_SOURCE_PIN")
    finally:
        os.close(fd)
    need(time.monotonic() < started + WORK_SECONDS, "ORIGINAL_WORK_DEADLINE")
    module = types.ModuleType("publication_reviewed_sync_utilities")
    module.__file__ = str(path)
    exec(compile(b"".join(blocks), str(path), "exec"), module.__dict__)
    need(time.monotonic() < started + WORK_SECONDS, "ORIGINAL_WORK_DEADLINE")
    return module, total


def validate_input(value, utilities):
    fields = {"schema", "mode", "run", "run_id", "manifest_sha256", "sentinel_sha256", "config_hash_hex",
              "controller", "unit", "seed_input", "source_sha256", "profile_identity", "build_records",
              "initialization", "cpus"}
    need(type(value) is dict and set(value) == fields
         and value["schema"] == "cec-ironwood-publication-conflict-input-v1", "STRICT_REVIEWED_INPUT_SCHEMA")
    need(value["mode"] == "cec" and hex_id(value["run_id"], 32)
         and all(hex_id(value[k]) for k in ("manifest_sha256", "sentinel_sha256", "config_hash_hex")),
         "EXACT_PUBLICATION_CONTEXT")
    need(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == {*SOURCE_PINS, SELF}
         and all(value["source_sha256"][k] == v for k, v in SOURCE_PINS.items())
         and hex_id(value["source_sha256"][SELF]) and value["profile_identity"] == PROFILE,
         "EXACT_QUALIFIED_SOURCE_PROFILE")
    expected = {k: {"path": str(Q / name), "sha256": sha} for k, (name, sha) in BUILD_PINS.items()}
    need(value["build_records"] == expected, "FIXED_ACTUAL_BUILD_RECORDS")
    need(value["initialization"] == INITIALIZATION, "FIXED_ACTUAL_INITIALIZATION_RECORD")
    need(type(value["unit"]) is str
         and re.fullmatch(r"cec-publication-conflict-[a-z0-9][a-z0-9-]{0,63}\.service", value["unit"]),
         "DEDICATED_PUBLICATION_SERVICE_NAME")
    cpus = value["cpus"]
    need(type(cpus) is list and len(cpus) == 12 and all(type(x) is int and 0 <= x < 4096 for x in cpus)
         and cpus == sorted(set(cpus)), "EXACT_TWELVE_CPU_ALLOCATION")
    for name in ("run", "controller", "seed_input"):
        need(type(value[name]) is str, "PRIVATE_PATH_STRING")
        path = Path(value[name])
        need(path.is_absolute() and path.is_relative_to(LOCAL) and ".." not in path.parts,
             "EXACT_PRIVATE_PATH")
    run, directory = Path(value["run"]), Path(value["controller"])
    need(run.parent == LOCAL / "runs" and directory != LOCAL
         and not directory.is_relative_to(run) and not run.is_relative_to(directory), "DISJOINT_FRESH_CONTROLLER")
    return value


def reviewed_builds(value, utilities, budget):
    builds = {k: utilities.public_json(Path(v["path"]), v["sha256"], budget)
              for k, v in value["build_records"].items()}
    runtime, fixture = builds["runtime"], builds["fixture"]
    need(runtime["schema"] == "cec-ironwood-smoke-build-freeze-v1"
         and runtime["source_commit"] == RUNTIME_COMMIT
         and runtime["driver_sha256"] == SOURCE_PINS["scripts/cec-lab"], "QUALIFIED_RUNTIME_FREEZE")
    for name, role in (("cec-node", "node"), ("cec-wallet", "wallet"), ("cec-lab", "generator")):
        need(runtime["binary_files"][name]["sha256"] == BINARIES[role], "QUALIFIED_RUNTIME_IMAGE")
    need(fixture["schema"] == "cec-ironwood-publication-conflict-helper-build-v2"
         and fixture["status"] == "BUILD_AND_SEVEN_COMPONENT_TESTS_PASS_NATIVE_NOT_RUN"
         and fixture["source_checkpoint"] == fixture["production_runtime_checkpoint"] == RUNTIME_COMMIT
         and fixture["candidate_lock_sha256"] == utilities.CANDIDATE
         and fixture["source"] == {"path": str(ROOT / FIXTURE), "sha256": SOURCE_PINS[FIXTURE]}
         and fixture["binary"]["sha256"] == HELPER_SHA and fixture["binary"]["bytes"] == 509698040
         and fixture["qualified_runtime_source_reference"] == value["build_records"]["runtime"]
         and set(fixture["commands"]) == {"format", "check", "clippy", "tests", "build"},
         "EXACT_PUBLICATION_HELPER_BUILD")
    for item in fixture["commands"].values():
        record = utilities.public_json(Path(item["record"]["path"]), item["record"]["sha256"], budget)
        utilities.consume(Path(item["log"]["path"]), 16 * 1024**2, budget,
                          expected=item["log"]["sha256"], contents=False)
        need(item["exit_code"] == record["exit_code"] == 0 and record["timed_out"] is False
             and record["log_sha256"] == item["log"]["sha256"] and item["launcher_and_cgroup_absent"] is True,
             "SUCCESSFUL_ACTUAL_HELPER_BUILD_COMMAND")
    closure = fixture["rust_public_source_and_artifact_closure"]
    need(type(closure) is dict and closure.get(FIXTURE) == SOURCE_PINS[FIXTURE], "HELPER_SOURCE_CLOSURE")
    for relative, expected in closure.items():
        need(type(relative) is str and not Path(relative).is_absolute() and ".." not in Path(relative).parts
             and hex_id(expected), "PUBLIC_SOURCE_CLOSURE_PATH")
        utilities.consume(ROOT / relative, MAX_JSON, budget, expected=expected, contents=False)
    candidate = utilities.public_json(SUPPORT / "evidence/p6-native-storage/candidate-01/candidate-lock.json",
                                      utilities.CANDIDATE, budget)
    need(all(candidate["source_sha256"][k] == sha for k, sha in utilities.PRODUCTION.items()),
         "EXACT_TWELVE_NATIVE_PRODUCTION_SOURCES")
    for name, expected in utilities.PRODUCTION.items():
        utilities.consume(ROOT / "tools/engine-guard" / name, MAX_JSON, budget, expected=expected, contents=False)
    for name, sha in PROFILE["artifact_sha256"].items():
        path = ROOT / name if name == "Cargo.lock" else ROOT / "artifacts" / name
        utilities.consume(path, MAX_JSON, budget, expected=sha, contents=False)
    return builds


def validate_initialization(value, record, utilities):
    need(record.get("schema") == "cec-ironwood-publication-conflict-initializer-closeout-v1"
         and record.get("status") == "INITIALIZED_CLOSED_NATIVE_CASE_NOT_RUN"
         and record.get("runtime_started") is False and record.get("empty_process_history") is True
         and record.get("launcher_absent") is True and record.get("cgroup_absent") is True
         and record.get("zero_swap_before_after") is True, "TERMINAL_FRESH_INITIALIZATION")
    # The actual retained initializer receipt has no mode label. Its manifest
    # pin, the strict input and the verified fixture descriptor bind CEC mode.
    for name in ("run", "run_id", "manifest_sha256", "sentinel_sha256", "config_hash_hex"):
        need(record.get(name) == value[name], "INITIALIZATION_CONTEXT")
    need(record.get("profile_id_hex") == PROFILE["profile_id_hex"]
         and record.get("unit_properties") == {"MainPID": "0", "ControlGroup": "", "LoadState": "not-found",
                                               "ActiveState": "inactive", "SubState": "dead"},
         "INITIALIZER_ABSENCE_AND_PROFILE")
    need(type(record.get("public_files_sha256")) is dict and record["public_files_sha256"],
         "INITIALIZER_PUBLIC_FILE_BINDINGS")


def validate_run(value, run, utilities):
    m = run.manifest
    need(run.manifest_hash == value["manifest_sha256"] and m["run_id"] == value["run_id"]
         and m["sentinel_sha256"] == value["sentinel_sha256"] and m["config_hash_hex"] == value["config_hash_hex"]
         and m["mode"] == "cec" and m["profile_id_hex"] == PROFILE["profile_id_hex"]
         and m["guarded_engine"]["candidate_lock_sha256"] == utilities.CANDIDATE,
         "EXACT_FRESH_RUN_CONTEXT")
    need([v["operator_id"] for v in m["validators"]] == OPERATORS
         and not m.get("native_peer_proxies") and not m.get("network_namespace"), "EXACT_DIRECT_N4_ROSTER")
    for name, expected in {**BINARIES, "driver": SOURCE_PINS["scripts/cec-lab"]}.items():
        need(m["binaries"][name]["sha256"] == expected, "FROZEN_QUALIFIED_RUNTIME_REQUIRED")
    need(all(type(m["resources"][k]) is int and m["resources"][k] == 1 for k in
             ("proof_workers", "node_proof_threads", "engine_workers", "verification_workers", "collector_workers"))
         and m["resources"]["checkpoint_interval_ms"] == 5000, "ONE_WORKER_FIVE_SECOND_CHECKPOINT_PLAN")
    need(not run.processes() and not any((run.path / n).exists() or (run.path / n).is_symlink() for n in
         ("LOCAL-APP-TEST.json", "NATIVE-SYNC-TEST.json", "PUBLICATION-AVAILABILITY-TEST.json",
          "PUBLICATION-CONFLICT-TEST.json")), "NEVER_STARTED_UNMARKED_RUN")
    need(all(run.native_preflight(v)["height"] == 0 for v in m["validators"]), "PRISTINE_NATIVE_HISTORY")


def validate_seed(value):
    need(type(value) is dict and set(value) == {"sender", "recipient", "amount", "conflicting_amount"}
         and value["sender"] == "alice" and value["recipient"] == "recipient"
         and type(value["amount"]) is int and value["amount"] == 40
         and type(value["conflicting_amount"]) is int and value["conflicting_amount"] == 150,
         "EXACT_PRIVATE_TWO_NOTE_SEED_INPUT")
    return value


def validate_disk_floor(free_bytes):
    need(type(free_bytes) is int and free_bytes >= 100 * 1024**3, "FREE_DISK_FLOOR")


def bounded_text(path, limit=16384):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    need(len(raw) <= limit, "PUBLIC_SYSTEM_READ_BOUND")
    return raw.decode("ascii", "strict").strip()


def validate_service(properties, kernel, pid, unit, group, affinity, expected_cpus):
    need(properties.get("Id") == unit and properties.get("MainPID") == str(pid)
         and properties.get("ActiveState") == "active" and properties.get("ControlGroup") == group
         and group.startswith("/user.slice/") and group.endswith("/" + unit)
         and ".." not in Path(group).parts and re.fullmatch("[0-9a-f]{32}", properties.get("InvocationID", "")),
         "DEDICATED_SERVICE_IDENTITY")
    need(properties.get("RuntimeMaxUSec", "").replace(" ", "") == "9min"
         and properties.get("TimeoutStopUSec", "").replace(" ", "") == "1min"
         and properties.get("KillMode") == "mixed" and properties.get("SendSIGKILL") == "yes",
         "WHOLE_EXPERIMENT_WATCHDOG_REQUIRED")
    quota = kernel["cpu_max"].split()
    need(len(quota) == 2 and all(re.fullmatch("[0-9]+", v) for v in quota)
         and int(quota[1]) > 0 and int(quota[0]) == 12 * int(quota[1])
         and kernel["memory_max"] == properties.get("MemoryMax") == str(32 * 1024**3)
         and kernel["pids_max"] == properties.get("TasksMax") == "256"
         and affinity == expected_cpus and len(affinity) == 12, "EFFECTIVE_KERNEL_RESOURCE_LIMITS_REQUIRED")


def validate_headroom(meminfo, physical):
    available = re.findall(r"^MemAvailable:\s+([0-9]+) kB$", meminfo, re.MULTILINE)
    need(len(meminfo) <= 16384 and len(available) == 1
         and 48 * 1024**3 <= int(available[0]) * 1024 and 48 * 1024**3 <= physical,
         "CEC_AVAILABLE_RAM_HEADROOM")
    return {"memory_max_bytes": 32 * 1024**3, "required_host_headroom_bytes": 16 * 1024**3,
            "physical_bytes": physical, "available_bytes_before": int(available[0]) * 1024}


def validate_credentials(status):
    keys = ("CapInh", "CapPrm", "CapEff", "CapAmb", "NoNewPrivs")
    fields = {}
    for line in status.splitlines():
        key, separator, value = line.partition(":")
        if separator and key in keys:
            need(key not in fields, "DUPLICATE_PROCESS_CREDENTIAL_FIELD")
            fields[key] = value.strip()
    need(set(fields) == set(keys) and fields["NoNewPrivs"] == "1"
         and all(re.fullmatch("[0-9a-fA-F]{16}", fields[k]) and int(fields[k], 16) == 0 for k in keys[:-1]),
         "UNPRIVILEGED_NO_NEW_PRIVILEGES_REQUIRED")
    return fields


def swap_snapshot(service, guard):
    group = service["properties"]["ControlGroup"]
    need(bounded_text(Path("/proc/self/cgroup")) == "0::" + group, "CEC_RAM_SERVICE_CGROUP_CHANGED")
    return guard.zero_swap_snapshot(group)


def service_limits(value, capture, guard, budget):
    observed = capture.run(["systemctl", "--user", "show", value["unit"], "--property=" + ",".join(WANTED)],
                           capture_output=True, text=True, timeout=5, check=False)
    need(observed.returncode == 0 and len(observed.stdout) <= 16384, "SERVICE_PROPERTIES_UNAVAILABLE")
    properties = {}
    for line in observed.stdout.splitlines():
        key, separator, content = line.partition("=")
        need(separator and key in WANTED and key not in properties, "EXACT_SERVICE_PROPERTIES")
        properties[key] = content
    need(set(properties) == set(WANTED), "EXACT_SERVICE_PROPERTIES")
    self_group = bounded_text(Path("/proc/self/cgroup"))
    need(self_group.startswith("0::/") and "\n" not in self_group, "UNIFIED_OWNED_SERVICE_CGROUP")
    group = Path("/sys/fs/cgroup") / self_group[3:].lstrip("/")
    need(group.resolve(strict=True) == group, "CGROUP_CANONICAL_PATH")
    kernel = {key: bounded_text(group / name, 256) for key, name in
              (("cpu_max", "cpu.max"), ("memory_max", "memory.max"), ("pids_max", "pids.max"))}
    affinity = sorted(os.sched_getaffinity(0))
    validate_service(properties, kernel, os.getpid(), value["unit"], self_group[3:], affinity, value["cpus"])
    credentials = validate_credentials(bounded_text(Path("/proc/self/status")))
    observed = capture.run(["systemctl", "--user", "show", value["unit"], "-p", "MemorySwapMax"],
                           capture_output=True, text=True, timeout=5, check=False)
    need(observed.returncode == 0 and observed.stdout.strip() == "MemorySwapMax=0", "CEC_MEMORY_SWAP_MAX_REQUIRED")
    service = {"properties": {**properties, "MemorySwapMax": "0"}, "kernel": kernel,
               "cpu_affinity": affinity, "credentials": credentials,
               "terminal_cgroup_absence": "REQUIRED_EXTERNAL_CLOSEOUT_NOT_INFERRED"}
    service["ram_only"] = {"guard_source_sha256": SOURCE_PINS["scripts/cec-ram-only.py"],
        "headroom": validate_headroom(bounded_text(Path("/proc/meminfo")),
                                      os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")),
        "before": swap_snapshot(service, guard), "after_cleanup": None, "after_cleanup_status": "NOT_RUN"}
    budget.remaining()
    return service


def fixture_job(action, run, directory, seed, pre_state):
    need(action in ("seed", "verify", "inspect"), "FIXTURE_ACTION")
    job = {"schema": "cec-publication-conflict-fixture-v0", "run": str(run.path),
           "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash, "action": action,
           "output": str(directory / (action + "-result.json")), "artifact_directory": str(directory)}
    if action == "seed":
        need(pre_state is None, "SEED_MUST_BE_FIRST")
        job.update(validate_seed(seed))
    else:
        need(hex_id(pre_state), "SEEDED_STATE_PIN_REQUIRED")
        job["expected_pre_state_sha256"] = pre_state
    return job


def validate_live_rows(rows, value):
    fields = {"operator", "signer_index", "payment_sha256", "rc_sha256", "publish_vote_sha256",
              "publish_vote_bytes", "strict_own_publish_signature"}
    need(type(rows) is list and len(rows) == 4, "EXACT_FOUR_VERIFIED_LIVE_ARTIFACTS")
    for operator, row in zip(OPERATORS, rows):
        need(type(row) is dict and set(row) == fields and row["operator"] == operator
             and type(row["signer_index"]) is int and row["signer_index"] == value["operator_signer_indexes"][operator]
             and row["payment_sha256"] == value["payment_sha256"] and row["rc_sha256"] == value["rc_sha256"]
             and hex_id(row["publish_vote_sha256"]) and type(row["publish_vote_bytes"]) is int
             and 0 < row["publish_vote_bytes"] <= 65536 and row["strict_own_publish_signature"] == "PASS",
             "STRICT_OWN_PUBLISH_SIGNATURE_RESULT")


def validate_fixture_result(value, action, run, pre_hash, prior):
    extra = {
        "seed": {"seed_reserve_operators", "seed_conflicting_reserve_operator", "seed_publisher",
                 "wallet_input_locks_and_exact_payments_persisted", "conflicting_nonoverlap_reservation_retained", "native_engine_started"},
        "verify": {"validators", "native_T_and_U_proofs_rc_and_all_four_own_votes_verified"},
        "inspect": {"validators", "verified_live_artifacts", "genesis_monetary_state_exact", "physical_database_open_metadata_may_change"},
    }
    need(action in extra and type(value) is dict and set(value) == COMMON_FIELDS | extra[action], "EXACT_FIXTURE_RESULT_SCHEMA")
    need(value["schema"] == "cec-publication-conflict-fixture-result-v0" and value["status"] == "PASS"
         and value["action"] == action and value["run_id"] == run.manifest["run_id"]
         and value["manifest_sha256"] == run.manifest_hash and value["config_hash_hex"] == run.manifest["config_hash_hex"]
         and value["pre_state_sha256"] == pre_hash, "FIXTURE_RESULT_CONTEXT")
    need(all(hex_id(value[k]) for k in ("tx_id_hex", "payment_sha256", "conflicting_tx_id_hex",
         "conflicting_payment_sha256", "rc_sha256", "pre_state_sha256", "root_hex"))
         and value["tx_id_hex"] != value["conflicting_tx_id_hex"]
         and value["payment_sha256"] != value["conflicting_payment_sha256"]
         and all(type(value[k]) is int and 0 < value[k] <= 65536 for k in
                 ("payment_bytes", "conflicting_payment_bytes", "rc_bytes")), "DISTINCT_GENUINE_T_U_CONTEXT")
    indexes = value["operator_signer_indexes"]
    need(type(indexes) is dict and set(indexes) == set(OPERATORS)
         and all(type(x) is int for x in indexes.values()) and sorted(indexes.values()) == [0, 1, 2, 3]
         and type(value["tree_size"]) is int and value["tree_size"] == 2
         and all(value[k] is True for k in ("exactly_one_overlapping_nullifier", "real_input_overlap_seed_evidence", "no_receipt_constructed"))
         and value["scope"] == "preseeded_partial_conflict_publication", "REAL_INPUT_OVERLAP_AND_SCOPE_REQUIRED")
    if action == "seed":
        need(prior is None and value["seed_reserve_operators"] == OPERATORS[:3]
             and value["seed_conflicting_reserve_operator"] == "v003" and value["seed_publisher"] == "v000"
             and value["native_engine_started"] is False and value["wallet_input_locks_and_exact_payments_persisted"] is True
             and value["conflicting_nonoverlap_reservation_retained"] is True, "EXACT_OFFLINE_SEEDED_PARTIAL_CONFLICT")
    else:
        need(prior is not None and all(value[k] == prior[k] for k in COMMON_FIELDS - {"action"}), "SEEDED_RESULT_CHANGED")
        if action == "verify":
            need(value["native_T_and_U_proofs_rc_and_all_four_own_votes_verified"] is True, "GENUINE_NATIVE_VERIFICATION_REQUIRED")
            validate_live_rows(value["validators"], value)
        else:
            need(value["genesis_monetary_state_exact"] is True
                 and value["physical_database_open_metadata_may_change"] is True, "STOPPED_MONETARY_INSPECTION_REQUIRED")
            validate_live_rows(value["verified_live_artifacts"], value)
            rows = value["validators"]
            need(type(rows) is list and len(rows) == 4, "EXACT_FOUR_INSPECTED_VALIDATORS")
            booleans = {"original_complete_reserve_history_and_vote_records_unchanged",
                "original_signed_reserve_vote_unchanged", "own_publication_retained", "exact_T_certified_ownership",
                "no_receipt", "no_checkpoint_entry", "continuity_unchanged"}
            for operator, row in zip(OPERATORS, rows):
                need(type(row) is dict and set(row) == booleans | {"operator", "signer_index", "reserve_count", "height",
                     "conflicting_partial_operator", "u_nonoverlap_reservation_retained"}
                     and row["operator"] == operator and type(row["signer_index"]) is int
                     and row["signer_index"] == indexes[operator] and type(row["reserve_count"]) is int and row["reserve_count"] == 1
                     and type(row["height"]) is int and row["height"] >= 0 and all(row[k] is True for k in booleans)
                     and row["conflicting_partial_operator"] is (operator == "v003")
                     and row["u_nonoverlap_reservation_retained"] is (True if operator == "v003" else None),
                     "COMPLETE_ORIGINAL_RESERVATION_HISTORY_AND_U_ONLY_INPUT_REQUIRED")
    return value


# Collector-loss is a separately tagged fixture contract. These pure helpers
# deliberately do not alter the frozen v0 experiment's source/build authority.
COLLECTOR_SCHEMA = "cec-publication-collector-loss-fixture-v1"
COLLECTOR_RESULT = "cec-publication-collector-loss-fixture-result-v1"
COLLECTOR_SURVIVORS = ["v000", "v002", "v003"]
COLLECTOR_COMMON = (COMMON_FIELDS - {"root_hex", "tree_size", "no_receipt_constructed"}) | {
    "victim", "replacement", "survivors", "fixture_constructed_receipt", "payment_request_sha256"}
COLLECTOR_SEED_FIELDS = {"seed_reserve_operators", "seed_conflicting_reserve_operator", "seed_publisher",
    "wallet_input_locks_and_exact_payments_persisted", "conflicting_nonoverlap_reservation_retained", "native_engine_started"}
COLLECTOR_RECEIPT_FIELDS = {"receipt_sha256", "receipt_bytes", "pc_sha256", "strict_survivor_pc"}


def collector_fixture_job(action, run, directory, seed, pre_state, *, phase=None, signed_height=None):
    need(action in ("seed", "verify-survivors", "verify-receipt", "inspect-takeover"), "COLLECTOR_ACTION")
    need((phase in ("before-loss", "after-loss") if action == "verify-survivors" else phase is None)
         and (type(signed_height) is int and 1 <= signed_height <= 4096
              if action == "inspect-takeover" else signed_height is None), "COLLECTOR_ACTION_PARAMETERS")
    suffix = action + ("-" + phase if phase is not None else "")
    value = {"schema": COLLECTOR_SCHEMA, "run": str(run.path), "run_id": run.manifest["run_id"],
        "manifest_sha256": run.manifest_hash, "action": action, "artifact_directory": str(directory),
        "output": str(directory / (suffix + "-result.json")), "phase": phase, "signed_height": signed_height}
    if action == "seed":
        need(pre_state is None, "COLLECTOR_SEED_FIRST")
        value.update(validate_seed(seed))
    else:
        need(seed is None and hex_id(pre_state), "COLLECTOR_READONLY_PARAMETERS")
        value["expected_pre_state_sha256"] = pre_state
    return value


def validate_collector_rows(rows, value):
    fields = {"operator", "signer_index", "payment_sha256", "rc_sha256", "publish_vote_sha256",
              "publish_vote_bytes", "strict_own_publish_signature"}
    need(type(rows) is list and len(rows) == 3, "COLLECTOR_THREE_SURVIVORS")
    for operator, row in zip(COLLECTOR_SURVIVORS, rows):
        need(type(row) is dict and set(row) == fields and row["operator"] == operator
             and type(row["signer_index"]) is int and row["signer_index"] == value["operator_signer_indexes"][operator]
             and row["payment_sha256"] == value["payment_sha256"] and row["rc_sha256"] == value["rc_sha256"]
             and hex_id(row["publish_vote_sha256"]) and type(row["publish_vote_bytes"]) is int
             and row["publish_vote_bytes"] == 101 and row["strict_own_publish_signature"] == "PASS",
             "COLLECTOR_STRICT_SURVIVOR_VOTE")


def validate_collector_fixture_result(value, action, run, pre_hash, prior, *, phase=None, signed_height=None):
    extra = {
        "seed": COLLECTOR_SEED_FIELDS,
        "verify-survivors": {"survivor_artifacts", "phase", "receipt_absent_operators"},
        "verify-receipt": {"survivor_artifacts", "recipient_decryption"} | COLLECTOR_RECEIPT_FIELDS,
        "inspect-takeover": {"survivor_artifacts", "validators", "signed_height", "signed_state_hash_hex", "native_tip_hex",
            "root_hex", "tree_size", "checkpoint_height", "issued_atomic", "burned_atomic", "no_U_receipt_or_checkpoint",
            "four_genuine_signed_replays", "physical_database_open_metadata_may_change"} | COLLECTOR_RECEIPT_FIELDS,
    }
    need(action in extra and type(value) is dict and set(value) == COLLECTOR_COMMON | extra[action], "COLLECTOR_RESULT_SCHEMA")
    need(value["schema"] == COLLECTOR_RESULT and value["status"] == "PASS" and value["action"] == action
         and value["run_id"] == run.manifest["run_id"] and value["manifest_sha256"] == run.manifest_hash
         and value["config_hash_hex"] == run.manifest["config_hash_hex"] and value["pre_state_sha256"] == pre_hash,
         "COLLECTOR_RESULT_CONTEXT")
    need(value["scope"] == "admitted_collector_loss_survivor_takeover" and value["victim"] == "v001"
         and value["replacement"] == "v002" and value["survivors"] == COLLECTOR_SURVIVORS
         and value["fixture_constructed_receipt"] is False and value["exactly_one_overlapping_nullifier"] is True
         and value["real_input_overlap_seed_evidence"] is True, "COLLECTOR_EXACT_SCOPE")
    hashes = ("tx_id_hex", "payment_sha256", "conflicting_tx_id_hex", "conflicting_payment_sha256",
              "rc_sha256", "pre_state_sha256", "payment_request_sha256")
    need(all(hex_id(value[k]) for k in hashes) and value["tx_id_hex"] != value["conflicting_tx_id_hex"]
         and value["payment_sha256"] != value["conflicting_payment_sha256"]
         and all(type(value[k]) is int and 0 < value[k] <= 65536
                 for k in ("payment_bytes", "conflicting_payment_bytes", "rc_bytes")), "COLLECTOR_GENUINE_T_U")
    indexes = value["operator_signer_indexes"]
    need(type(indexes) is dict and set(indexes) == set(OPERATORS)
         and all(type(v) is int for v in indexes.values()) and sorted(indexes.values()) == [0, 1, 2, 3], "COLLECTOR_OPERATOR_MAP")
    need((phase in ("before-loss", "after-loss") if action == "verify-survivors" else phase is None)
         and (type(signed_height) is int and 1 <= signed_height <= 4096
              if action == "inspect-takeover" else signed_height is None), "COLLECTOR_RESULT_PARAMETERS")
    if action == "seed":
        need(prior is None and value["seed_reserve_operators"] == OPERATORS[:3]
             and value["seed_conflicting_reserve_operator"] == "v003" and value["seed_publisher"] == "v000"
             and value["native_engine_started"] is False and value["wallet_input_locks_and_exact_payments_persisted"] is True
             and value["conflicting_nonoverlap_reservation_retained"] is True, "COLLECTOR_OFFLINE_SEED")
    else:
        need(type(prior) is dict and set(prior) == COLLECTOR_COMMON | COLLECTOR_SEED_FIELDS
             and prior["action"] == "seed" and all(value[k] == prior[k] for k in COLLECTOR_COMMON - {"action"}),
             "COLLECTOR_SEEDED_RESULT_CHANGED")
        validate_collector_rows(value["survivor_artifacts"], value)
        if action == "verify-survivors":
            need(value["phase"] == phase and value["receipt_absent_operators"] ==
                 (OPERATORS if phase == "before-loss" else COLLECTOR_SURVIVORS), "COLLECTOR_EXACT_ABSENCE_PHASE")
        else:
            need(hex_id(value["receipt_sha256"]) and hex_id(value["pc_sha256"])
                 and type(value["receipt_bytes"]) is int and 0 < value["receipt_bytes"] <= 65536
                 and value["strict_survivor_pc"] is True, "COLLECTOR_GENUINE_RECEIPT")
            if action == "verify-receipt":
                need(value["recipient_decryption"] == "SEPARATE_WALLET_ORACLE_REQUIRED", "COLLECTOR_SEPARATE_RECIPIENT_ORACLE")
            else:
                need(type(value["signed_height"]) is int and value["signed_height"] == signed_height
                     and type(value["checkpoint_height"]) is int and 1 <= value["checkpoint_height"] <= signed_height
                     and all(hex_id(value[k]) for k in ("signed_state_hash_hex", "native_tip_hex", "root_hex"))
                     and type(value["tree_size"]) is int and value["tree_size"] == 4
                     and value["issued_atomic"] == "200" and value["burned_atomic"] == "1"
                     and all(value[k] is True for k in ("no_U_receipt_or_checkpoint", "four_genuine_signed_replays",
                         "physical_database_open_metadata_may_change")), "COLLECTOR_SIGNED_MONETARY_JOIN")
                rows = value["validators"]
                flags = {"original_reserve_history_and_signature_unchanged", "continuity_unchanged"}
                fields = flags | {"operator", "signer_index", "height", "reserve_count", "checkpoint_height", "checkpoint_index",
                                  "own_publish_vote_present", "u_only_reservation_retained"}
                need(type(rows) is list and len(rows) == 4, "COLLECTOR_ALL_FOUR_STOPPED")
                for operator, row in zip(OPERATORS, rows):
                    need(type(row) is dict and set(row) == fields and row["operator"] == operator
                         and type(row["signer_index"]) is int and row["signer_index"] == indexes[operator]
                         and type(row["height"]) is int and row["height"] >= signed_height
                         and type(row["reserve_count"]) is int and row["reserve_count"] == 1
                         and type(row["checkpoint_height"]) is int and row["checkpoint_height"] == value["checkpoint_height"]
                         and type(row["checkpoint_index"]) is int and row["checkpoint_index"] == 0
                         and all(row[k] is True for k in flags) and type(row["own_publish_vote_present"]) is bool
                         and (operator == "v001" or row["own_publish_vote_present"])
                         and row["u_only_reservation_retained"] is (True if operator == "v003" else None), "COLLECTOR_STOPPED_HISTORY")
    return value


def experiment_class(base, utilities, budget):
    class Experiment(base.Experiment):
        def stage(self, *args):
            try:
                return super().stage(*args)
            finally:
                left = budget.work_until - budget.clock()
                if left > 0:
                    signal.setitimer(signal.ITIMER_REAL, left)

        def fixture(self, action):
            job = fixture_job(action, self.run, self.directory, self.seed_input, self.pre_state_sha256)
            path = self.directory / (action + "-job.json")
            self.cold.write_new(path, self.cold.encoded(job))
            self.command([str(self.helper), "--input", str(path)], self.directory / (action + "-helper.log"), 120)
            value = utilities.parse(utilities.consume(Path(job["output"]), 1024**2, budget, private=True)[0])
            _, pre_hash, _ = utilities.consume(self.directory / "pre-state.json", 1024**2, budget, private=True, contents=False)
            prior = getattr(self, "seeded_result", None)
            validate_fixture_result(value, action, self.run, pre_hash, prior)
            if action == "seed":
                self.seeded_result = value
                self.pre_state_sha256 = pre_hash
            else:
                need(pre_hash == self.pre_state_sha256, "SEEDED_STATE_PIN_CHANGED")
            return value
    return Experiment


def execute_case(experiment, result):
    # Same sequence, limits, original methods and final signed-ledger conjunction.
    stage = experiment.stage
    result["seed"] = stage("seed", 120, lambda: experiment.fixture("seed"))
    result["start"] = stage("native_start", 195, experiment.start)
    result["observation"] = stage("observe", 60, lambda: experiment.observe(result["seed"]["tx_id_hex"]))
    result["artifact_verification"] = stage("verify_artifacts", 30, lambda: experiment.fixture("verify"))
    result["signed_replay"] = stage("signed_replay", 90, experiment.run.verify)
    replay = result["signed_replay"]
    need(replay["status"] == "PASS" and replay["validators"] == 4, "FULL_SIGNED_N4_REPLAY")
    result["stop"] = stage("normal_stop", 45, experiment.stop)
    result["inspection"] = stage("stopped_inspection", 60, lambda: experiment.fixture("inspect"))
    need(replay["verified"]["root_hex"] == result["inspection"]["root_hex"]
         and replay["verified"]["tree_size"] == result["inspection"]["tree_size"], "SIGNED_HISTORY_AND_STOPPED_EMPTY_LEDGER")


def record_swap_after_cleanup(result, service, guard, errors):
    try:
        service["ram_only"]["after_cleanup"] = swap_snapshot(service, guard)
        service["ram_only"]["after_cleanup_status"] = "PASS"
    except BaseException as error:
        service["ram_only"]["after_cleanup_status"] = "FAIL"
        service["ram_only"]["after_cleanup_error_type"] = type(error).__name__
        result["status"] = "FAIL"
        errors.append("CEC_ZERO_SWAP_AFTER_CLEANUP_FAILED")


def main():
    started = time.monotonic()
    os.umask(0o077)
    sys.dont_write_bytecode = True
    os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
    need(not signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection(
         (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)), "CONTROLLER_SIGNALS_MUST_BE_UNBLOCKED")
    def early_signal(_number, _frame):
        raise Failure("PREFLIGHT_INTERRUPTED")
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(number, early_signal)
    signal.setitimer(signal.ITIMER_REAL, WORK_SECONDS)
    utilities, bootstrap_bytes = bootstrap(started)
    budget, signals = utilities.Budget(), utilities.Signals()
    budget.started, budget.work_until, budget.phase_until = started, started + WORK_SECONDS, started + WORK_SECONDS
    budget.read_bytes = bootstrap_bytes
    for number in utilities.CRITICAL:
        signal.signal(number, signals)
    budget.arm_work()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--input-sha256", required=True)
    args = parser.parse_args()
    images = utilities.Images(budget)
    directory = run = experiment = capture = service = guard = cold = commands = None
    value = None
    result = {"schema": "cec-ironwood-publication-conflict-result-v1", "status": "FAIL", "stages": [],
              "cleanup_errors": [], "native_execution": "NOT_RUN",
              "scope": "preseeded partial conflict; ordinary publication gossip; no live Reserve partition or receipt submission"}
    with ExitStack() as stack:
        try:
            need(hex_id(args.input_sha256), "REVIEWED_INPUT_HASH")
            value = validate_input(utilities.parse(utilities.consume(args.input, MAX_JSON, budget, expected=args.input_sha256)[0]), utilities)
            for relative, sha in value["source_sha256"].items():
                utilities.consume(ROOT / relative, MAX_JSON, budget, expected=sha, contents=False)
            need(sorted(os.sched_getaffinity(0)) == value["cpus"], "EXACT_REVIEWED_CPU_AFFINITY")
            builds = reviewed_builds(value, utilities, budget)
            ref = value["initialization"]
            initialized = utilities.public_json(Path(ref["path"]), ref["sha256"], budget)
            validate_initialization(value, initialized, utilities)
            path, proposed = Path(value["run"]), Path(value["controller"])
            for private in (path, proposed.parent):
                os.close(utilities.open_directory(private, True))
            need(not proposed.exists() and not proposed.is_symlink(), "CONTROLLER_MUST_BE_NEW")
            validate_disk_floor(shutil.disk_usage(path).free)
            load = lambda name, relative: utilities.module_from(name, ROOT / relative, SOURCE_PINS[relative], budget)
            cold = load("conflict_cold", PREFIX + "cold_backup.py")
            ownership = load("conflict_daemons", PREFIX + "native_history_faults.py")
            commands = load("conflict_helpers", PREFIX + "mode_replay.py")
            base = load("conflict_original_publication", PREFIX + "publication_availability.py")
            guard = load("conflict_ram_observer", "scripts/cec-ram-only.py")
            lab = utilities.module_from("conflict_frozen_driver", path / "bin/cec-lab-driver.py", SOURCE_PINS["scripts/cec-lab"], budget)
            run = lab.Run(path)
            run.lab = lab
            validate_run(value, run, utilities)
            utilities.consume(path / "RUN-SENTINEL.json", MAX_JSON, budget, private=True,
                              expected=value["sentinel_sha256"], contents=False)
            for relative, sha in initialized["public_files_sha256"].items():
                need(type(relative) is str and not Path(relative).is_absolute() and ".." not in Path(relative).parts
                     and hex_id(sha), "INITIALIZATION_PUBLIC_FILE_SCOPE")
                utilities.consume(path / relative, MAX_JSON, budget, private=True, expected=sha, contents=False)
            seed = validate_seed(utilities.parse(utilities.consume(Path(value["seed_input"]), 65536, budget, private=True)[0]))
            proposed.mkdir(mode=0o700)
            directory = proposed
            cold.write_new(directory / "operation.lock", b"")
            stack.enter_context(cold.file_lock(directory / "operation.lock"))
            result.update(run_id=value["run_id"], manifest_sha256=value["manifest_sha256"], input_sha256=args.input_sha256,
                          source_sha256=value["source_sha256"], profile_identity=PROFILE,
                          build_records=value["build_records"], initialization=value["initialization"],
                          candidate_lock_sha256=utilities.CANDIDATE, fixture_binary_sha256=HELPER_SHA)
            capture = utilities.capture_class(commands, cold, directory, signals, budget, images, value["unit"], Path(run.binary("generator")))
            lab.subprocess = utilities.RunFacade(lab.subprocess, capture)
            service = service_limits(value, capture, guard, budget)
            result["service_enforcement"] = service
            result["bounds"] = {"work_seconds": 535, "whole_seconds": 600, "cleanup_allowance_seconds": 65,
                "service_runtime_seconds": 540, "service_stop_seconds": 60, "stages": list(STAGES),
                "cpu_workers": 12, "memory_bytes": 32 * 1024**3, "required_host_headroom_bytes": 16 * 1024**3,
                "swap_bytes": 0, "pids_max": 256, "api_requests": base.MAX_CALLS, "api_response_bytes_each": base.MAX_RESPONSE,
                "steady_node_and_engine_workers": 8, "helper_rayon_threads": 1, "nested_native_observer_go_threads": 2,
                "adapter_total_read_bytes": utilities.MAX_READ, "adapter_read_budget_excludes_original_validators": True,
                "signed_replay_max_height": 4096, "signed_replay_bytes_per_validator": 256 * 1024**2,
                "max_owned_helpers": 64, "max_capture_helpers": 64, "no_performance_claim": True}
            for role, sha in BINARIES.items():
                images.add(Path(run.binary(role)), sha)
            helper = Path(builds["fixture"]["binary"]["path"])
            images.add(helper, HELPER_SHA)
            run.require_reference_signing()  # Real compiled query and unchanged active-profile/guard policy.
            marker = {"schema": "cec-publication-conflict-test-v0", "run_id": value["run_id"], "manifest_sha256": run.manifest_hash}
            with run.lock():
                validate_run(value, run, utilities)
                cold.write_new(path / "PUBLICATION-CONFLICT-TEST.json", utilities.encoded(marker))
            cold.write_new(directory / "CONTROLLER-SENTINEL.json", utilities.encoded({**marker,
                "canonical_path": str(directory), "source_sha256": value["source_sha256"][SELF],
                "input_sha256": args.input_sha256, "controller_id": uuid.uuid4().hex}))
            owned, helpers = utilities.owned_classes(ownership, commands, signals, budget, images)
            experiment = experiment_class(base, utilities, budget)(run, directory, helper, cold,
                types.SimpleNamespace(OwnedProcesses=owned), types.SimpleNamespace(Commands=helpers), budget, seed)
            result["native_execution"] = "STARTED_FINITE_CASE"
            execute_case(experiment, result)
            budget.phase_until = budget.work_until
            lab.Run(path)
            cold.stopped(run)
            images.final()
            final_sources = {**builds["fixture"]["rust_public_source_and_artifact_closure"], **value["source_sha256"],
                             **{"tools/engine-guard/" + k: v for k, v in utilities.PRODUCTION.items()}}
            for relative, sha in final_sources.items():
                utilities.consume(ROOT / relative, MAX_JSON, budget, expected=sha, contents=False)
            for ref in value["build_records"].values():
                utilities.consume(Path(ref["path"]), MAX_JSON, budget, expected=ref["sha256"], contents=False)
            budget.remaining()
            result["status"] = "PASS"
        except BaseException as error:
            result.update(status="FAIL", error=utilities.bounded_error(error))
        finally:
            signals.cleaning = True
            budget.begin_cleanup()
            errors = result["cleanup_errors"]
            actions = []
            if experiment is not None:
                actions.extend((experiment.owned.cleanup, experiment.commands.cleanup))
            if capture is not None:
                actions.append(capture.cleanup)
            for action in actions:
                try:
                    budget.cleanup_remaining()
                    action()
                    budget.cleanup_remaining()
                except BaseException as error:
                    errors.append(utilities.bounded_error(error))
            rows = []
            if experiment is not None:
                result.update(stages=experiment.stages, processes=experiment.owned.records,
                    helper_processes=experiment.commands.rows, artifact_calls=experiment.api_count,
                    artifact_response_bytes=experiment.api_bytes,
                    all_recorded_direct_children_reaped=all(p.returncode is not None for p, _ in experiment.owned.children),
                    all_helper_groups_stopped=all(p.returncode is not None for p, _ in experiment.commands.children))
                rows.extend(experiment.owned.records + experiment.commands.rows)
            result["capture_children"] = capture.rows if capture is not None else []
            result["all_capture_groups_stopped"] = capture is None or all(p.returncode is not None for p, _ in capture.children)
            rows.extend(result["capture_children"])
            try:
                need(all(type(r.get("pid")) is int and r.get("start_ticks") and r.get("boot_id") for r in rows),
                     "COMPLETE_RETAINED_CHILD_IDENTITIES")
                result["active_owned_processes"] = sum(not commands.absent(r) for r in rows)
                need(result["active_owned_processes"] == 0, "OWNED_PROCESSES_REMAIN")
                if run is not None:
                    cold.stopped(run)
                if service is not None:
                    utilities.self_only(service)
                budget.cleanup_remaining()
            except BaseException as error:
                errors.append(utilities.bounded_error(error))
            try:
                images.close()
            except BaseException as error:
                errors.append(utilities.bounded_error(error))
            if service is not None:
                record_swap_after_cleanup(result, service, guard, errors)
            result["termination_signals"] = signals.received
            result["coalesced_termination_signals"] = signals.coalesced
            result["duration_seconds"] = time.monotonic() - started
            result["terminal_external_unit_cgroup_absence"] = "REQUIRED_CALLER_CLOSEOUT_NOT_INFERRED"
            if errors or signals.received or not result["all_capture_groups_stopped"] or result["duration_seconds"] > WHOLE_SECONDS:
                result["status"] = "FAIL"
            if directory is not None:
                cold.write_new(directory / "result.json", utilities.encoded(result))
    print(json.dumps({"status": result["status"], "run_id": value["run_id"] if value else None,
                      "result": str(directory / "result.json") if directory else None, "error": result.get("error")}))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status": "FAIL", "phase": "preflight", "error": type(error).__name__}), file=sys.stderr)
        raise SystemExit(1)
