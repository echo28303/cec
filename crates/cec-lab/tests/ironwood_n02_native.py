#!/usr/bin/env python3
"""Strict N02 native-orchestration component contract.

This test-support module does not create a run, namespace, socket, child, or
wallet request. It binds reviewed run, launch, and driver objects to one
run-owned schedule and supplies strict lifecycle/result checks.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path


SOURCE_ROOT = Path(__file__).resolve().parents[3]
ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(SOURCE_ROOT))).resolve()
SELF = "crates/cec-lab/tests/ironwood_n02_native.py"
HELPER_SOURCE = "crates/cec-node/examples/n02_malformed_pressure.rs"
HELPER_SOURCE_SHA256 = "7087bf509212217714b5e80232ae48fc37f1a8a560baf37d49a78dbe3e18bbcb"
PLAN_SCHEMA = "cec-n02-malformed-pressure-plan-v1"
RESULT_SCHEMA = "cec-n02-malformed-pressure-result-v2"
CONTRACT_SCHEMA = "cec-ironwood-n02-native-contract-v2"
ROLE = "n02-test-only-raw-transport"
SENDER, TARGET = "v003", "v001"
CASES = (
    "oversize_prefix", "short_declared_payload", "u32_max_prefix",
    "truncated_prefix", "truncated_payload", "trailing_byte",
    "unsupported_version", "unsupported_type", "wrong_network", "wrong_config",
)
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")
RUN_ID = re.compile(r"[0-9a-f]{32}")
PEER_ID = re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,96}")
UNIT = re.compile(r"cec-bench-concurrent-[a-z0-9][a-z0-9-]{0,47}\.service")
RUN_NAME = re.compile(r"ironwood-n4-cec-n02-[0-9]{2}")
MAX_PRESSURE_BYTES = 32 * 1024 * 1024
POSITIVE_PREPARATION_SCHEMA = "cec-ironwood-n02-positive-preparation-v1"
POSITIVE_SNAPSHOT_SCHEMA = "cec-ironwood-n02-positive-snapshot-v1"
POSITIVE_PAYMENT_SCHEMA = "cec-ironwood-n02-valid-payment-lifecycle-v1"
POSITIVE_CHILD_SCHEMA = "cec-ironwood-n02-owned-child-v1"
POSITIVE_STOP_SCHEMA = "cec-ironwood-n02-owned-child-stop-v1"
POSITIVE_CLOSE_SCHEMA = "cec-ironwood-n02-driver-close-v1"
POSITIVE_RESULT_SCHEMA = "cec-ironwood-n02-positive-controller-result-v1"
NANOSECONDS = 1_000_000_000
WHOLE_CONTROLLER_NS = 300 * NANOSECONDS
PREPARE_NS = 30 * NANOSECONDS
START_NS = 150 * NANOSECONDS
OBSERVE_NS = 10 * NANOSECONDS
PAYMENT_NS = 90 * NANOSECONDS
SHUTDOWN_NS = 15 * NANOSECONDS
REPLAY_NS = 120 * NANOSECONDS


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def exact(value, fields, code):
    need(type(value) is dict and set(value) == set(fields), code)
    return value


def hex64(value):
    return type(value) is str and HEX64.fullmatch(value) is not None


def peer(value):
    return type(value) is str and PEER_ID.fullmatch(value) is not None


def below(path, parent):
    return path.is_absolute() and ".." not in path.parts and path.is_relative_to(parent)


def validate_contract(value):
    exact(value, ("schema", "run", "run_id", "manifest_sha256", "sentinel_sha256",
        "config_hash_hex", "profile_id_hex", "sources", "binaries", "helper", "sender",
        "target", "context", "limits", "resources"), "N02_CONTRACT_SCHEMA")
    need(value["schema"] == CONTRACT_SCHEMA and RUN_ID.fullmatch(value["run_id"]),
         "N02_CONTRACT_IDENTITY")
    need(all(hex64(value[k]) for k in ("manifest_sha256", "sentinel_sha256",
        "config_hash_hex", "profile_id_hex")), "N02_CONTRACT_HASH")
    run = Path(value["run"])
    need(below(run, ROOT / ".local" / "runs") and run.parent == ROOT / ".local" / "runs"
         and RUN_NAME.fullmatch(run.name), "N02_RUN_PATH")

    sources = exact(value["sources"], (SELF, HELPER_SOURCE, "scripts/cec-lab",
        "scripts/cec-net-exec.py"), "N02_SOURCE_CENSUS")
    need(all(hex64(v) for v in sources.values())
         and sources[HELPER_SOURCE] == HELPER_SOURCE_SHA256, "N02_SOURCE_PIN")
    binaries = exact(value["binaries"], ("helper", "node", "wallet", "generator",
        "engine", "engine_guard"), "N02_BINARY_CENSUS")
    need(all(hex64(v) for v in binaries.values()), "N02_BINARY_PIN")

    helper = exact(value["helper"], ("binary", "plan", "plan_sha256", "result",
        "transport_key", "unit"), "N02_HELPER_CONTRACT")
    paths = {k: Path(helper[k]) for k in ("binary", "plan", "result", "transport_key")}
    need(paths["binary"] == run / "bin" / "n02_malformed_pressure"
         and paths["plan"] == run / "evidence" / "native-n02" / "plan.json"
         and paths["result"] == run / "evidence" / "native-n02" / "result.json"
         and paths["transport_key"] == run / "validators" / SENDER / "transport-key.bin"
         and hex64(helper["plan_sha256"]) and UNIT.fullmatch(helper["unit"]),
         "N02_HELPER_PATH_OR_UNIT")

    sender = exact(value["sender"], ("operator_id", "peer_id"), "N02_SENDER_SCHEMA")
    target = exact(value["target"], ("operator_id", "peer_id", "engine_node_id", "address",
        "expected_netns_inode", "expected_userns_inode", "host_netns_inode",
        "host_userns_inode"), "N02_TARGET_SCHEMA")
    need(sender["operator_id"] == SENDER and target["operator_id"] == TARGET
         and peer(sender["peer_id"]) and peer(target["peer_id"])
         and type(target["engine_node_id"]) is str and HEX40.fullmatch(target["engine_node_id"])
         and sender["peer_id"] != target["peer_id"], "N02_FIXED_ROLES")
    address = target["address"]
    matched = (re.fullmatch(r"/ip4/172\.28\.99\.[2-5]/tcp/([1-9][0-9]{0,4})", address)
               if type(address) is str else None)
    need(matched is not None and int(matched[1]) <= 65535
         and all(type(target[k]) is int and not isinstance(target[k], bool) and target[k] > 0
                 for k in ("expected_netns_inode", "expected_userns_inode",
                           "host_netns_inode", "host_userns_inode"))
         and target["expected_netns_inode"] != target["host_netns_inode"]
         and target["expected_userns_inode"] != target["host_userns_inode"],
         "N02_ISOLATED_TARGET")
    context = exact(value["context"], ("network_hex", "config_hex", "profile_hex"),
                    "N02_CONTEXT_SCHEMA")
    need(all(hex64(v) for v in context.values())
         and context["config_hex"] == value["config_hash_hex"]
         and context["profile_hex"] == value["profile_id_hex"], "N02_CONTEXT_BINDING")

    limits = exact(value["limits"], ("max_frame", "max_inflight", "max_per_peer",
        "request_timeout_ms", "overall_deadline_ms", "drain_timeout_ms", "hold_ms"),
        "N02_LIMIT_SCHEMA")
    need(all(type(v) is int and not isinstance(v, bool) for v in limits.values())
         and 83 <= limits["max_frame"] <= 16 * 1024 * 1024
         and 1 <= limits["max_per_peer"] <= limits["max_inflight"]
         and 100 <= limits["request_timeout_ms"] <= 120_000
         and 1 <= limits["drain_timeout_ms"] <= 10_000
         and limits["request_timeout_ms"] <= limits["hold_ms"] <= 120_000
         and limits["overall_deadline_ms"] <= 300_000, "N02_LIMIT_VALUES")
    count = min(4, limits["max_per_peer"])
    minimum = limits["request_timeout_ms"] * (len(CASES) + 2) + limits["drain_timeout_ms"]
    need(count >= 1 and count * limits["max_frame"] <= MAX_PRESSURE_BYTES
         and limits["overall_deadline_ms"] >= minimum, "N02_PRESSURE_BOUND")

    resources = exact(value["resources"], ("cpus", "memory_max_bytes",
        "memory_swap_max_bytes"), "N02_RESOURCE_SCHEMA")
    cpus, memory = resources["cpus"], resources["memory_max_bytes"]
    need(type(cpus) is list and 1 <= len(cpus) <= 12
         and all(type(cpu) is int and 0 <= cpu < 4096 for cpu in cpus)
         and cpus == sorted(set(cpus))
         and type(memory) is int and 1024**3 <= memory <= 32 * 1024**3
         and type(resources["memory_swap_max_bytes"]) is int
         and resources["memory_swap_max_bytes"] == 0, "N02_RESOURCE_BOUND")
    return value


def helper_plan(contract):
    validate_contract(contract)
    limits, target = contract["limits"], contract["target"]
    return {
        "schema": PLAN_SCHEMA, "run_id": contract["run_id"], "role": ROLE,
        "sender_peer_id": contract["sender"]["peer_id"],
        "target_peer_id": target["peer_id"],
        "target": {"scope": "isolated_cec_lab_v1", "address": target["address"],
            "expected_netns_inode": target["expected_netns_inode"],
            "expected_userns_inode": target["expected_userns_inode"],
            "host_netns_inode": target["host_netns_inode"],
            "host_userns_inode": target["host_userns_inode"]},
        "context": dict(contract["context"]), "max_frame": limits["max_frame"],
        "named_cases": list(CASES), "request_timeout_ms": limits["request_timeout_ms"],
        "overall_deadline_ms": limits["overall_deadline_ms"],
        "drain_timeout_ms": limits["drain_timeout_ms"],
        "incomplete_prefix": {"count": min(4, limits["max_per_peer"]),
                              "hold_ms": limits["hold_ms"]},
    }


def helper_argv(contract):
    validate_contract(contract)
    helper = contract["helper"]
    return [helper["binary"], "--plan", helper["plan"], "--expected-plan-sha256",
            helper["plan_sha256"], "--transport-key-file", helper["transport_key"],
            "--output", helper["result"]]


def validate_launch_handshake(row, contract):
    validate_contract(contract)
    exact(row, ("status", "pid", "start_ticks", "net_inode", "user_inode", "image"),
          "N02_LAUNCH_HANDSHAKE_SCHEMA")
    image = exact(row["image"], ("device", "inode", "sha256"), "N02_LAUNCH_IMAGE_SCHEMA")
    need(row["status"] == "READY_TO_EXEC" and type(row["pid"]) is int and row["pid"] > 1
         and type(row["start_ticks"]) is int and row["start_ticks"] > 0
         and row["net_inode"] == contract["target"]["expected_netns_inode"]
         and row["user_inode"] == contract["target"]["expected_userns_inode"]
         and image["sha256"] == contract["binaries"]["helper"]
         and all(type(image[k]) is int and image[k] > 0 for k in ("device", "inode")),
         "N02_LAUNCH_HANDSHAKE_BINDING")
    return row


def validate_run_binding(contract, run, generated):
    validate_contract(contract)
    manifest = run.manifest
    need(run.manifest_hash == contract["manifest_sha256"]
         and manifest.get("run_id") == contract["run_id"]
         and manifest.get("sentinel_sha256") == contract["sentinel_sha256"]
         and manifest.get("config_hash_hex") == contract["config_hash_hex"]
         and manifest.get("profile_id_hex") == contract["profile_id_hex"]
         and manifest.get("mode") == "cec", "N02_RUN_IDENTITY")
    validators = manifest.get("validators")
    need(type(validators) is list and [v.get("operator_id") for v in validators]
         == ["v000", "v001", "v002", "v003"], "N02_N4_ROSTER")
    public = generated.get("validators") if type(generated) is dict else None
    need(type(public) is list and len(public) == 4, "N02_GENERATED_ROSTER")
    by_name = {row.get("operator_id"): row for row in public if type(row) is dict}
    need(set(by_name) == {"v000", "v001", "v002", "v003"}
         and by_name[SENDER].get("libp2p_peer_id") == contract["sender"]["peer_id"]
         and by_name[TARGET].get("libp2p_peer_id") == contract["target"]["peer_id"]
         and by_name[TARGET].get("engine_node_id") == contract["target"]["engine_node_id"],
         "N02_TRANSPORT_PEER_BINDING")
    return True


def stop_sender(run):
    """Use only retained Run records and methods; caller owns the real lease."""
    with run.lock():
        records = run.processes()
        engine, node = (run.latest(records, SENDER, kind) for kind in ("engine", "node"))
        need(engine is not None and node is not None and run.check_process(engine)
             and run.check_process(node), "N02_SENDER_NOT_LIVE")
        run.terminate(engine)
        run.terminate(node)
        need(not run.check_process(engine) and not run.check_process(node), "N02_SENDER_STOP_FAILED")
        run.guard_stopped(engine)
        run.save_processes(records)
        need(engine.get("native_signing_state_after_stop") is not None,
             "N02_SENDER_GUARD_UNCONFIRMED")
        return {"engine": engine, "node": node,
                "native_signing_state_after_stop": engine["native_signing_state_after_stop"]}


def restart_sender(run, stopped):
    need(type(stopped) is dict and stopped.get("native_signing_state_after_stop") is not None,
         "N02_RESTART_WITHOUT_STOPPED_STATE")
    status = run.start()
    need(status.get("ready") is True, "N02_RESTART_NOT_READY")
    records = run.processes()
    engine = run.latest(records, SENDER, "engine")
    need(engine is not None and run.check_process(engine)
         and engine.get("native_signing_state_before") == stopped["native_signing_state_after_stop"],
         "N02_RESTART_HISTORY_MISMATCH")
    return status


def validate_survivors(status, contract):
    validate_contract(contract)
    exact(status, ("schema", "run_id", "config_hash_hex", "ready", "nodes"),
          "N02_STATUS_SCHEMA")
    need(status["schema"] == "cec-lab-status-v0"
         and status["run_id"] == contract["run_id"]
         and status["config_hash_hex"] == contract["config_hash_hex"]
         and status["ready"] is False, "N02_STOPPED_STATUS_BINDING")
    rows = {row.get("operator_id"): row for row in status["nodes"] if type(row) is dict}
    need(set(rows) == {"v000", "v001", "v002", "v003"}, "N02_STATUS_ROSTER")
    need(all(rows[name].get("processes") == {"node": True, "engine": True}
             and type(rows[name].get("health")) is dict
             and rows[name]["health"].get("ready") is True
             and rows[name]["health"].get("signing_halted") is False
             for name in ("v000", "v001", "v002")), "N02_SURVIVOR_NOT_READY")
    need(rows[SENDER].get("processes") == {"node": False, "engine": False},
         "N02_SENDER_STILL_LIVE")
    return True


def validate_helper_result(report, contract):
    plan = helper_plan(contract)
    exact(report, ("schema", "plan_sha256", "run_id", "role", "target_scope",
        "sender_peer_id", "target_peer_id", "status", "error_code", "clock", "counts",
        "outcomes"), "N02_RESULT_SCHEMA")
    need(report["schema"] == RESULT_SCHEMA and report["plan_sha256"] == contract["helper"]["plan_sha256"]
         and report["run_id"] == contract["run_id"] and report["role"] == ROLE
         and report["target_scope"] == "isolated_cec_lab_v1"
         and report["sender_peer_id"] == contract["sender"]["peer_id"]
         and report["target_peer_id"] == contract["target"]["peer_id"], "N02_RESULT_IDENTITY")
    need(report["status"] in ("completed", "completed_with_failures", "cancelled", "incomplete_error")
         and ((report["status"] == "incomplete_error") == (type(report["error_code"]) is str)),
         "N02_RESULT_STATUS")
    need(report["clock"] == {"kind": "monotonic_elapsed", "unit": "nanoseconds",
                              "origin": "helper_execution_start"}, "N02_RESULT_CLOCK")
    expected = [f"named:{case}" for case in CASES] + [f"incomplete:{i:02}"
               for i in range(plan["incomplete_prefix"]["count"])]
    outcomes = report["outcomes"]
    need(type(outcomes) is list and [row.get("request_identity") for row in outcomes] == expected,
         "N02_RESULT_OUTCOME_CENSUS")
    terminals = {"completed", "refused", "timed_out", "cancelled"}
    for index, row in enumerate(outcomes):
        exact(row, ("request_identity", "case", "offered", "written", "terminal", "code",
            "sender_offer_elapsed_ns", "local_write_flush_elapsed_ns",
            "sender_terminal_elapsed_ns"), "N02_RESULT_OUTCOME_SCHEMA")
        need(type(row["offered"]) is bool and type(row["written"]) is bool
             and row["terminal"] in terminals and type(row["code"]) is str
             and type(row["sender_terminal_elapsed_ns"]) is int
             and not isinstance(row["sender_terminal_elapsed_ns"], bool)
             and row["sender_terminal_elapsed_ns"] >= 0, "N02_RESULT_OUTCOME_VALUE")
        expected_case = CASES[index] if index < len(CASES) else "incomplete_prefix"
        offered_time = row["sender_offer_elapsed_ns"]
        flush_time = row["local_write_flush_elapsed_ns"]
        need(row["case"] == expected_case
             and row["offered"] == (type(offered_time) is int and not isinstance(offered_time, bool))
             and row["written"] == (type(flush_time) is int and not isinstance(flush_time, bool))
             and (not row["written"] or row["offered"] and offered_time <= flush_time
                  <= row["sender_terminal_elapsed_ns"]),
             "N02_RESULT_OUTCOME_BINDING")
    counts = exact(report["counts"], ("planned", "offered", "written", "completed",
        "refused", "timed_out", "cancelled"), "N02_RESULT_COUNTS")
    observed = {"planned": len(outcomes), "offered": sum(r["offered"] for r in outcomes),
        "written": sum(r["written"] for r in outcomes),
        **{name: sum(r["terminal"] == name for r in outcomes)
           for name in ("completed", "refused", "timed_out", "cancelled")}}
    need(counts == observed and sum(counts[k] for k in terminals) == counts["planned"],
         "N02_RESULT_COUNT_MISMATCH")
    return report


def pressure_window(report, contract, spawn_before_ns, spawn_after_ns):
    validate_helper_result(report, contract)
    need(all(type(v) is int and not isinstance(v, bool) and v >= 0
             for v in (spawn_before_ns, spawn_after_ns)) and spawn_before_ns <= spawn_after_ns,
         "N02_SPAWN_BRACKET")
    rows = [r for r in report["outcomes"] if r["case"] == "incomplete_prefix" and r["written"]]
    need(rows, "N02_NO_PRESSURE_WRITE")
    first_flush = min(r["local_write_flush_elapsed_ns"] for r in rows)
    first_terminal = min(r["sender_terminal_elapsed_ns"] for r in rows)
    latest_start = spawn_after_ns + first_flush
    earliest_end = spawn_before_ns + first_terminal
    need(latest_start < earliest_end, "N02_PRESSURE_WINDOW_AMBIGUOUS")
    return {"latest_possible_pressure_start_ns": latest_start,
            "earliest_possible_pressure_terminal_ns": earliest_end}


def require_milestone_overlap(window, before_ns, after_ns):
    need(type(before_ns) is int and type(after_ns) is int and before_ns <= after_ns,
         "N02_MILESTONE_BRACKET")
    need(before_ns > window["latest_possible_pressure_start_ns"]
         and after_ns < window["earliest_possible_pressure_terminal_ns"],
         "N02_MILESTONE_NOT_PROVEN_DURING_PRESSURE")
    return True


def validate_receiver_metrics(value, contract):
    validate_contract(contract)
    need(type(value) is dict and type(value.get("transport")) is dict
         and type(value.get("storage")) is dict, "N02_METRICS_SCHEMA")
    context = value["storage"].get("context")
    exact(context, ("run_id", "mode", "network_id_hex", "config_hash_hex", "profile_id_hex",
        "transport_peer_id", "native_engine_node_id"), "N02_METRICS_CONTEXT_SCHEMA")
    need(context == {"run_id": contract["run_id"], "mode": "cec",
        "network_id_hex": contract["context"]["network_hex"],
        "config_hash_hex": contract["config_hash_hex"],
        "profile_id_hex": contract["profile_id_hex"],
        "transport_peer_id": contract["target"]["peer_id"],
        "native_engine_node_id": contract["target"]["engine_node_id"]},
        "N02_METRICS_CONTEXT_BINDING")
    transport = value["transport"]
    exact(transport, ("logical_frame_bytes_sent", "logical_frame_bytes_received", "rejected",
        "scope"), "N02_TRANSPORT_METRICS_SCHEMA")
    need(all(type(transport[k]) is int and not isinstance(transport[k], bool) and transport[k] >= 0
             for k in ("logical_frame_bytes_sent", "logical_frame_bytes_received", "rejected"))
         and transport["scope"] == "CEC frame attempts; excludes native engine,TCP,Noise,Yamux",
         "N02_TRANSPORT_METRICS_VALUE")
    return value


def _methods(owner, names, code):
    need(owner is not None, code)
    for name in names:
        method = getattr(owner, name, None)
        need(callable(method) and getattr(method, "__self__", owner) is owner, code)
    return owner


def _now(clock):
    value = clock()
    need(type(value) is int and not isinstance(value, bool) and value >= 0,
         "N02_CLOCK_INVALID")
    return value


def _deadline(clock, whole_deadline, allowance, code):
    current = _now(clock)
    need(current < whole_deadline, code)
    return min(whole_deadline, current + allowance)


def _cleanup_deadline(clock):
    return _now(clock) + SHUTDOWN_NS


def validate_fresh_preparation(value, contract):
    exact(value, ("schema", "run_id", "manifest_sha256", "sentinel_sha256",
        "config_hash_hex", "profile_id_hex", "sources", "binaries", "launch"),
        "N02_POSITIVE_PREPARATION_SCHEMA")
    need(value["schema"] == POSITIVE_PREPARATION_SCHEMA
         and value["run_id"] == contract["run_id"]
         and value["manifest_sha256"] == contract["manifest_sha256"]
         and value["sentinel_sha256"] == contract["sentinel_sha256"]
         and value["config_hash_hex"] == contract["config_hash_hex"]
         and value["profile_id_hex"] == contract["profile_id_hex"]
         and value["sources"] == contract["sources"]
         and value["binaries"] == contract["binaries"],
         "N02_POSITIVE_PREPARATION_BINDING")
    launch = exact(value["launch"], ("kind", "net_inode", "user_inode"),
                   "N02_POSITIVE_LAUNCH_SCHEMA")
    need(launch == {"kind": "existing_namespace_launch",
                    "net_inode": contract["target"]["expected_netns_inode"],
                    "user_inode": contract["target"]["expected_userns_inode"]},
         "N02_POSITIVE_LAUNCH_BINDING")
    return value


def validate_existing_launch(launch, contract):
    expected = exact(getattr(launch, "expected", None),
        ("net_inode", "user_inode", "executable_sha256", "argv"),
        "N02_EXISTING_LAUNCH_SCHEMA")
    need(expected["net_inode"] == contract["target"]["expected_netns_inode"]
         and expected["user_inode"] == contract["target"]["expected_userns_inode"]
         and expected["executable_sha256"] == contract["binaries"]["helper"]
         and expected["argv"] == helper_argv(contract), "N02_EXISTING_LAUNCH_BINDING")
    return launch


def validate_full_status(status, contract):
    validate_contract(contract)
    exact(status, ("schema", "run_id", "config_hash_hex", "ready", "nodes"),
          "N02_STATUS_SCHEMA")
    need(status["schema"] == "cec-lab-status-v0"
         and status["run_id"] == contract["run_id"]
         and status["config_hash_hex"] == contract["config_hash_hex"]
         and status["ready"] is True, "N02_READY_STATUS_BINDING")
    rows = {row.get("operator_id"): row for row in status["nodes"] if type(row) is dict}
    need(set(rows) == {"v000", "v001", "v002", "v003"}
         and all(rows[name].get("processes") == {"node": True, "engine": True}
                 and type(rows[name].get("health")) is dict
                 and rows[name]["health"].get("ready") is True
                 and rows[name]["health"].get("signing_halted") is False
                 for name in rows), "N02_READY_ROSTER")
    return status


def validate_positive_snapshot(value, contract, phase):
    exact(value, ("schema", "phase", "run_id", "config_hash_hex", "profile_id_hex",
        "status", "receiver_metrics", "queues", "resources"),
        "N02_POSITIVE_SNAPSHOT_SCHEMA")
    need(value["schema"] == POSITIVE_SNAPSHOT_SCHEMA and value["phase"] == phase
         and value["run_id"] == contract["run_id"]
         and value["config_hash_hex"] == contract["config_hash_hex"]
         and value["profile_id_hex"] == contract["profile_id_hex"],
         "N02_POSITIVE_SNAPSHOT_BINDING")
    validate_survivors(value["status"], contract)
    validate_receiver_metrics(value["receiver_metrics"], contract)
    queues = exact(value["queues"], ("pending", "per_peer", "verification"),
                   "N02_POSITIVE_QUEUE_SCHEMA")
    need(all(type(item) is int and not isinstance(item, bool) and item >= 0
             for item in queues.values())
         and queues["pending"] <= contract["limits"]["max_inflight"]
         and queues["per_peer"] <= contract["limits"]["max_per_peer"]
         and queues["verification"] <= contract["limits"]["max_inflight"],
         "N02_POSITIVE_QUEUE_BOUND")
    resources = exact(value["resources"], ("rss_bytes", "fd_count", "threads",
        "sockets", "cgroup_memory_current_bytes"), "N02_POSITIVE_RESOURCE_SCHEMA")
    need(all(type(item) is int and not isinstance(item, bool) and item >= 0
             for item in resources.values())
         and resources["rss_bytes"] <= contract["resources"]["memory_max_bytes"]
         and resources["cgroup_memory_current_bytes"]
             <= contract["resources"]["memory_max_bytes"],
         "N02_POSITIVE_RESOURCE_BOUND")
    return value


def validate_positive_payment(value, contract):
    exact(value, ("schema", "run_id", "config_hash_hex", "profile_id_hex",
        "validation", "ordinary_payment", "payment_tx_id_hex", "respend_tx_id_hex",
        "payment_committed_height", "recipient_verified_height",
        "respend_committed_height", "received_output_respended",
        "during_observations"), "N02_POSITIVE_PAYMENT_SCHEMA")
    heights = (value["payment_committed_height"], value["recipient_verified_height"],
               value["respend_committed_height"])
    need(value["schema"] == POSITIVE_PAYMENT_SCHEMA
         and value["run_id"] == contract["run_id"]
         and value["config_hash_hex"] == contract["config_hash_hex"]
         and value["profile_id_hex"] == contract["profile_id_hex"]
         and value["validation"] == "VALID" and value["ordinary_payment"] is True
         and all(hex64(value[name]) for name in ("payment_tx_id_hex", "respend_tx_id_hex"))
         and value["payment_tx_id_hex"] != value["respend_tx_id_hex"]
         and all(type(height) is int and not isinstance(height, bool) and height > 0
                 for height in heights)
         and heights[0] <= heights[1] < heights[2]
         and value["received_output_respended"] is True
         and value["during_observations"] == 1,
         "N02_POSITIVE_PAYMENT_BINDING")
    return value


def validate_owned_start(value, contract):
    exact(value, ("child", "handshake", "ownership"), "N02_POSITIVE_START_SCHEMA")
    handshake = validate_launch_handshake(value["handshake"], contract)
    ownership = exact(value["ownership"], ("schema", "pid", "start_ticks", "retained"),
                      "N02_POSITIVE_CHILD_SCHEMA")
    need(ownership == {"schema": POSITIVE_CHILD_SCHEMA, "pid": handshake["pid"],
                       "start_ticks": handshake["start_ticks"], "retained": True}
         and getattr(value["child"], "pid", None) == handshake["pid"],
         "N02_POSITIVE_CHILD_BINDING")
    return value


def validate_owned_stop(value, started):
    exact(value, ("schema", "pid", "start_ticks", "exit_code", "drained",
        "descendants_remaining"), "N02_POSITIVE_STOP_SCHEMA")
    ownership = started["ownership"]
    need(value == {"schema": POSITIVE_STOP_SCHEMA, "pid": ownership["pid"],
                   "start_ticks": ownership["start_ticks"], "exit_code": 0,
                   "drained": True, "descendants_remaining": 0},
         "N02_POSITIVE_STOP_BINDING")
    return value


def validate_driver_close(value):
    exact(value, ("schema", "owned_children_remaining"),
          "N02_POSITIVE_CLOSE_SCHEMA")
    need(value == {"schema": POSITIVE_CLOSE_SCHEMA, "owned_children_remaining": 0},
         "N02_POSITIVE_CLOSE_BINDING")
    return value


def validate_replay(value):
    need(type(value) is dict and value.get("status") == "PASS"
         and value.get("validators") == 4
         and type(value.get("height")) is int and not isinstance(value["height"], bool)
         and value["height"] > 0 and type(value.get("verified")) is dict
         and type(value.get("commands")) is list and len(value["commands"]) == 4
         and type(value.get("evidence")) is str and value["evidence"],
         "N02_SIGNED_REPLAY_INVALID")
    return value


def validate_run_stop(value, contract):
    need(type(value) is dict and value.get("status") == "STOPPED"
         and value.get("run_id") == contract["run_id"]
         and value.get("history_preserved") is True
         and type(value.get("process_records")) is int
         and not isinstance(value["process_records"], bool), "N02_RUN_STOP_INVALID")
    return value


def _remember(primary, error):
    if primary is None:
        return error
    if error is not primary:
        primary.cec_secondary_errors = (*getattr(primary, "cec_secondary_errors", ()), error)[:8]
    return primary


class PositiveNativeController:
    """Benign join for reviewed native inputs; it never creates or injects traffic.

    ``run`` is an already instantiated fresh ``cec-lab Run``. ``launch`` is an
    already prepared namespace launch. ``driver`` is the separately reviewed
    VALID wallet/lifecycle adapter that retains and stops its own child. Missing
    native artifacts therefore remain explicit constructor inputs.
    """

    def __init__(self, contract, run, generated, launch, driver, *, clock=time.monotonic_ns):
        validate_contract(contract)
        need(callable(clock), "N02_CLOCK_REQUIRED")
        _methods(run, ("processes", "start", "status", "stop", "verify", "lock",
                       "latest", "check_process", "terminate", "guard_stopped",
                       "save_processes"), "N02_RUN_INTERFACE")
        _methods(launch, ("wait_exec", "close"), "N02_LAUNCH_INTERFACE")
        _methods(driver, ("prepare", "start", "snapshot", "drive_valid", "stop", "close"),
                 "N02_POSITIVE_DRIVER_INTERFACE")
        validate_run_binding(contract, run, generated)
        validate_existing_launch(launch, contract)
        need(Path(run.path) == Path(contract["run"]), "N02_RUN_PATH_BINDING")
        self.contract, self.run, self.generated = contract, run, generated
        self.launch, self.driver, self.clock = launch, driver, clock

    def execute(self):
        started_at = _now(self.clock)
        whole_deadline = started_at + WHOLE_CONTROLLER_NS
        run_started = sender_stopped = sender_restarted = child_stopped = False
        launch_closed = driver_closed = run_stopped = False
        child = retained = started = stopped = None
        snapshots, payment, replay, final_status = [], None, None, None
        primary = None
        try:
            need(self.run.processes() == [], "N02_FRESH_RUN_REQUIRED")
            preparation = self.driver.prepare(self.run, self.launch, self.contract,
                _deadline(self.clock, whole_deadline, PREPARE_NS, "N02_PREPARE_DEADLINE"))
            validate_fresh_preparation(preparation, self.contract)
            status = self.run.start()
            run_started = True
            validate_full_status(status, self.contract)
            stopped_sender = stop_sender(self.run)
            sender_stopped = True
            validate_survivors(self.run.status(), self.contract)
            retained = self.driver.start(self.run, self.launch,
                _deadline(self.clock, whole_deadline, START_NS, "N02_START_DEADLINE"))
            exact(retained, ("child", "ownership"), "N02_POSITIVE_RETAIN_SCHEMA")
            handshake = self.launch.wait_exec(retained["child"], timeout=10)
            started = {**retained, "handshake": handshake}
            validate_owned_start(started, self.contract)
            child = started["child"]

            def observe_during():
                need(len(snapshots) == 1, "N02_DURING_OBSERVATION_ORDER")
                row = self.driver.snapshot(self.run, child, "during",
                    _deadline(self.clock, whole_deadline, OBSERVE_NS,
                              "N02_OBSERVE_DEADLINE"))
                snapshots.append(validate_positive_snapshot(row, self.contract, "during"))
                return row

            before = self.driver.snapshot(self.run, child, "before",
                _deadline(self.clock, whole_deadline, OBSERVE_NS, "N02_OBSERVE_DEADLINE"))
            snapshots.append(validate_positive_snapshot(before, self.contract, "before"))
            payment = self.driver.drive_valid(self.run, child, observe_during,
                _deadline(self.clock, whole_deadline, PAYMENT_NS, "N02_PAYMENT_DEADLINE"))
            validate_positive_payment(payment, self.contract)
            need([row["phase"] for row in snapshots] == ["before", "during"],
                 "N02_DURING_OBSERVATION_MISSING")
            after = self.driver.snapshot(self.run, child, "after",
                _deadline(self.clock, whole_deadline, OBSERVE_NS, "N02_OBSERVE_DEADLINE"))
            snapshots.append(validate_positive_snapshot(after, self.contract, "after"))
            stopped = self.driver.stop(child,
                _deadline(self.clock, whole_deadline, SHUTDOWN_NS, "N02_SHUTDOWN_DEADLINE"))
            validate_owned_stop(stopped, started)
            child_stopped = True
            validate_driver_close(self.driver.close(_cleanup_deadline(self.clock)))
            driver_closed = True
            self.launch.close()
            launch_closed = True
            restart_status = restart_sender(self.run, stopped_sender)
            validate_full_status(restart_status, self.contract)
            sender_restarted = True
            replay_deadline = _deadline(self.clock, whole_deadline, REPLAY_NS,
                                        "N02_REPLAY_DEADLINE")
            replay = self.run.verify()
            validate_replay(replay)
            need(_now(self.clock) <= replay_deadline, "N02_REPLAY_DEADLINE")
            final_status = self.run.stop()
            validate_run_stop(final_status, self.contract)
            run_stopped = True
        except BaseException as error:
            primary = error
        finally:
            owned = started if started is not None else retained
            if owned is not None and not child_stopped:
                try:
                    stopped = self.driver.stop(owned["child"], _cleanup_deadline(self.clock))
                    validate_owned_stop(stopped, owned)
                    child_stopped = True
                except BaseException as error:
                    primary = _remember(primary, error)
            if not driver_closed:
                try:
                    close = self.driver.close(_cleanup_deadline(self.clock))
                    validate_driver_close(close)
                    driver_closed = True
                except BaseException as error:
                    primary = _remember(primary, error)
            if not launch_closed:
                try:
                    self.launch.close()
                    launch_closed = True
                except BaseException as error:
                    primary = _remember(primary, error)
            if sender_stopped and not sender_restarted:
                try:
                    validate_full_status(restart_sender(self.run, stopped_sender), self.contract)
                    sender_restarted = True
                except BaseException as error:
                    primary = _remember(primary, error)
            if run_started and not run_stopped:
                try:
                    validate_run_stop(self.run.stop(), self.contract)
                    run_stopped = True
                except BaseException as error:
                    primary = _remember(primary, error)
        if primary is not None:
            raise primary
        need(driver_closed and launch_closed and child_stopped and sender_restarted and run_stopped,
             "N02_POSITIVE_CLOSEOUT_INCOMPLETE")
        return {"schema": POSITIVE_RESULT_SCHEMA, "status": "PASS",
                "run_id": self.contract["run_id"], "snapshots": snapshots,
                "payment": payment, "owned_child_stop": stopped,
                "restart_ready": True, "signed_replay": replay,
                "run_stop": final_status,
                "mixed_traffic_native_acceptance": "NOT_RUN"}
