#!/usr/bin/env python3
"""Public component fixtures for the N02 orchestration contract; no I/O."""
from __future__ import annotations

import copy
import contextlib
import importlib.util
from pathlib import Path
import types
import unittest


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("ironwood_n02_native_component",
    ROOT / "crates/cec-lab/tests/ironwood_n02_native.py")
N = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(N)


def contract():
    run = ROOT / ".local/runs/ironwood-n4-cec-n02-99"
    peer_a = "12D3KooW" + "A" * 44
    peer_b = "12D3KooW" + "B" * 44
    return {"schema": N.CONTRACT_SCHEMA, "run": str(run), "run_id": "1" * 32,
        "manifest_sha256": "2" * 64, "sentinel_sha256": "3" * 64,
        "config_hash_hex": "4" * 64, "profile_id_hex": "5" * 64,
        "sources": {N.SELF: "6" * 64, N.HELPER_SOURCE: N.HELPER_SOURCE_SHA256,
                    N.PROOF_SOURCE: N.PROOF_SOURCE_SHA256,
                    "scripts/cec-lab": "7" * 64, "scripts/cec-net-exec.py": "8" * 64},
        "binaries": {name: str(i) * 64 for i, name in enumerate(
            ("helper", "node", "wallet", "generator", "engine", "engine_guard",
             "proof_generator"), 1)},
        "helper": {"binary": str(run / "bin/n02_malformed_pressure"),
            "plan": str(run / "evidence/native-n02/plan.json"), "plan_sha256": "9" * 64,
            "result": str(run / "evidence/native-n02/result.json"),
            "transport_key": str(run / "validators/v003/transport-key.bin"),
            "unit": "cec-bench-concurrent-n02-component.service"},
        "sender": {"operator_id": "v003", "peer_id": peer_a},
        "target": {"operator_id": "v001", "peer_id": peer_b,
            "engine_node_id": "e" * 40,
            "address": "/ip4/172.28.99.4/tcp/22001", "expected_netns_inode": 10,
            "expected_userns_inode": 11, "host_netns_inode": 20, "host_userns_inode": 21},
        "context": {"network_hex": "a" * 64, "config_hex": "4" * 64,
                    "profile_hex": "5" * 64},
        "invalid_proof": {"generator": str(run / "bin/a4_malformed_proof"),
            "payment": str(run / "evidence/native-n02/invalid-proof.bin"),
            "payment_sha256": "c" * 64,
            "report": str(run / "evidence/native-n02/invalid-proof.json"),
            "report_sha256": "d" * 64, "accepted_root_hex": "b" * 64,
            "fee_atomic": 1, "attempts": N.PROOF_ATTEMPTS,
            "max_inflight": N.PROOF_MAX_INFLIGHT},
        "limits": {"max_frame": 65536, "max_inflight": 32, "max_per_peer": 4,
            "request_timeout_ms": 1000, "overall_deadline_ms": 120000,
            "drain_timeout_ms": 1000, "hold_ms": 5000},
        "resources": {"cpus": list(range(12)), "memory_max_bytes": 32 * 1024**3,
                      "memory_swap_max_bytes": 0}}


def report(value=None):
    value = contract() if value is None else value
    plan = N.helper_plan(value)
    timing, now = {}, 0

    def group(identities):
        nonlocal now
        for offset, identity in enumerate(identities):
            timing[identity] = (now + offset, now + offset + 1, now + 8)
        now += 10

    for case in N.CASES:
        group([f"named:{case}"])
    count = plan["incomplete_prefix"]["count"]
    for round_index in range(N.PRESSURE_ROUNDS):
        group([f"incomplete:{round_index * count + offset:02}" for offset in range(count)])
        if round_index in N.PROOF_ROUNDS:
            batch = N.PROOF_ROUNDS.index(round_index)
            group([f"invalid-proof:{batch * N.PROOF_MAX_INFLIGHT + offset:02}"
                   for offset in range(N.PROOF_MAX_INFLIGHT)])
    rows = []
    identities = ([(f"named:{case}", case) for case in N.CASES]
        + [(f"invalid-proof:{i:02}", "invalid_proof") for i in range(N.PROOF_ATTEMPTS)] + [
        (f"incomplete:{i:02}", "incomplete_prefix")
        for i in range(plan["incomplete_prefix"]["count"] * plan["incomplete_prefix"]["rounds"])])
    for i, (identity, case) in enumerate(identities):
        offered, flushed, terminal = timing[identity]
        rows.append({"request_identity": identity, "case": case, "offered": True,
            "written": True, "terminal": "completed" if case == "invalid_proof" else "timed_out",
            "code": "INVALID_PROOF" if case == "invalid_proof" else "REQUEST_TIMEOUT",
            "sender_offer_elapsed_ns": offered, "local_write_flush_elapsed_ns": flushed,
            "sender_terminal_elapsed_ns": terminal})
    return {"schema": N.RESULT_SCHEMA, "plan_sha256": value["helper"]["plan_sha256"],
        "run_id": value["run_id"], "role": N.ROLE, "target_scope": "isolated_cec_lab_v1",
        "sender_peer_id": value["sender"]["peer_id"], "target_peer_id": value["target"]["peer_id"],
        "status": "completed", "error_code": None,
        "clock": {"kind": "monotonic_elapsed", "unit": "nanoseconds",
                  "origin": "helper_execution_start"},
        "counts": {"planned": len(rows), "offered": len(rows), "written": len(rows),
                   "completed": N.PROOF_ATTEMPTS, "refused": 0,
                   "timed_out": len(rows) - N.PROOF_ATTEMPTS, "cancelled": 0},
        "outcomes": rows}


def admission(value):
    return {"schema": "cec-network-admission-v1", "scope": "public component",
        "queued_bytes": 0, "queued_bytes_peak": value["limits"]["max_frame"] + 4,
        "queued_bytes_limit": N.MAX_PRESSURE_BYTES,
        "byte_budget_refused": 0, "active_read_streams": 0, "read_streams_peak": 1,
        "read_streams_limit": 4, "admitted_requests": 0, "admitted_requests_peak": 1,
        "admitted_requests_limit": value["limits"]["max_inflight"],
        "per_peer_requests_peak": 1, "per_peer_requests_limit": value["limits"]["max_per_peer"]}


def work_pool():
    return {"schema": "cec-node-verification-work-pool-v1",
        "scope": ("bounded blocking proof and durable work submitted by this node; active, "
                  "active_peak, and available are sampled independently; excludes the writer "
                  "verification gate"),
        "active": 0, "active_peak": 1, "available": 1, "limit": 1,
        "admission_refused": 0}


class FakeRun:
    def __init__(self, value):
        self.path = Path(value["run"])
        self.manifest_hash = value["manifest_sha256"]
        self.manifest = {"run_id": value["run_id"], "sentinel_sha256": value["sentinel_sha256"],
            "config_hash_hex": value["config_hash_hex"], "profile_id_hex": value["profile_id_hex"],
            "mode": "cec", "validators": [{"operator_id": f"v00{i}"} for i in range(4)]}
        self.rows = [{"operator": "v003", "kind": kind, "terminal": None} for kind in ("engine", "node")]
        self.saved = 0
        self.started = False

    def processes(self): return self.rows
    def latest(self, rows, operator, kind): return next(r for r in reversed(rows) if r["operator"] == operator and r["kind"] == kind)
    def check_process(self, row): return row["terminal"] is None
    def terminate(self, row): row["terminal"] = "STOPPED"
    def guard_stopped(self, row): row["native_signing_state_after_stop"] = {"height": 9, "state_sha256": "a" * 64}
    def save_processes(self, rows): self.saved += 1
    def lock(self): return contextlib.nullcontext()
    def start(self):
        self.started = True
        state = self.rows[0]["native_signing_state_after_stop"]
        self.rows += [{"operator": "v003", "kind": "engine", "terminal": None,
                       "native_signing_state_before": state},
                      {"operator": "v003", "kind": "node", "terminal": None}]
        return {"ready": True}


def generated(value):
    return {"validators": [{"operator_id": f"v00{i}", "libp2p_peer_id":
        value["sender"]["peer_id"] if i == 3 else value["target"]["peer_id"] if i == 1
        else "12D3KooW" + chr(67 + i) * 44,
        "engine_node_id": value["target"]["engine_node_id"] if i == 1 else str(i + 1) * 40}
        for i in range(4)]}


class FakeFreshRun(FakeRun):
    def __init__(self, value, events):
        super().__init__(value)
        self.rows = []
        self.events = events
        self.stopped = False

    def start(self):
        self.events.append("run.start")
        for i in range(4):
            operator = f"v00{i}"
            for kind in ("engine", "node"):
                current = self.latest(self.rows, operator, kind) if any(
                    row["operator"] == operator and row["kind"] == kind for row in self.rows) else None
                if current is None or not self.check_process(current):
                    row = {"operator": operator, "kind": kind, "terminal": None}
                    if kind == "engine" and current is not None:
                        row["native_signing_state_before"] = current["native_signing_state_after_stop"]
                    self.rows.append(row)
        return self.status()

    def status(self):
        nodes = []
        for i in range(4):
            operator = f"v00{i}"
            active = {kind: any(row["operator"] == operator and row["kind"] == kind
                                and self.check_process(row) for row in self.rows)
                      for kind in ("node", "engine")}
            nodes.append({"operator_id": operator, "processes": active,
                "health": {"ready": True, "signing_halted": False, "height": 3}
                if all(active.values()) else None})
        return {"schema": "cec-lab-status-v0", "run_id": self.manifest["run_id"],
                "config_hash_hex": self.manifest["config_hash_hex"],
                "ready": all(row["health"] is not None for row in nodes), "nodes": nodes}

    def verify(self):
        self.events.append("run.verify")
        return {"status": "PASS", "height": 3, "validators": 4,
                "verified": {"state_hash_hex": "a" * 64},
                "commands": [{"exit_code": 0} for _ in range(4)],
                "evidence": "evidence/public-synthetic-replay"}

    def stop(self):
        self.events.append("run.stop")
        for row in self.rows:
            if self.check_process(row):
                self.terminate(row)
        self.stopped = True
        return {"status": "STOPPED", "run_id": self.manifest["run_id"],
                "process_records": len(self.rows), "history_preserved": True}


class FakeLaunch:
    def __init__(self, value, events):
        self.events, self.closed = events, False
        self.handshake_change = None
        self.expected = {"net_inode": value["target"]["expected_netns_inode"],
            "user_inode": value["target"]["expected_userns_inode"],
            "executable_sha256": value["binaries"]["helper"],
            "argv": N.helper_argv(value)}

    def wait_exec(self, _child, timeout=10):
        self.events.append(("launch.wait_exec", timeout))
        value = {"status": "READY_TO_EXEC", "pid": _child.pid,
            "start_ticks": 99, "net_inode": self.expected["net_inode"],
            "user_inode": self.expected["user_inode"],
            "image": {"device": 2, "inode": 3,
                      "sha256": self.expected["executable_sha256"]}}
        if self.handshake_change:
            self.handshake_change(value)
        return value

    def close(self):
        self.events.append("launch.close")
        self.closed = True


class FakePositiveDriver:
    def __init__(self, value, events):
        self.value, self.events = value, events
        self.preparation_change = None
        self.snapshot_change = None
        self.payment_change = None
        self.skip_during = False
        self.child = types.SimpleNamespace(pid=1234, returncode=None)

    def prepare(self, _run, _launch, _contract, _deadline):
        self.events.append("driver.prepare")
        value = {"schema": N.POSITIVE_PREPARATION_SCHEMA,
            "run_id": self.value["run_id"],
            "manifest_sha256": self.value["manifest_sha256"],
            "sentinel_sha256": self.value["sentinel_sha256"],
            "config_hash_hex": self.value["config_hash_hex"],
            "profile_id_hex": self.value["profile_id_hex"],
            "sources": copy.deepcopy(self.value["sources"]),
            "binaries": copy.deepcopy(self.value["binaries"]),
            "launch": {"kind": "existing_namespace_launch",
                "net_inode": self.value["target"]["expected_netns_inode"],
                "user_inode": self.value["target"]["expected_userns_inode"]}}
        if self.preparation_change:
            self.preparation_change(value)
        return value

    def start(self, _run, _launch, _deadline):
        self.events.append("driver.start")
        return {"child": self.child, "ownership": {"schema": N.POSITIVE_CHILD_SCHEMA,
                "pid": self.child.pid, "start_ticks": 99, "retained": True}}

    def snapshot(self, run, _child, phase, _deadline):
        self.events.append("driver.snapshot." + phase)
        value = {"schema": N.POSITIVE_SNAPSHOT_SCHEMA, "phase": phase,
            "run_id": self.value["run_id"], "config_hash_hex": self.value["config_hash_hex"],
            "profile_id_hex": self.value["profile_id_hex"], "status": run.status(),
            "receiver_metrics": {"transport": {"logical_frame_bytes_sent": 1,
                "logical_frame_bytes_received": 2, "rejected": 0,
                "scope": "CEC frame attempts; excludes native engine,TCP,Noise,Yamux"},
                "network_admission": admission(self.value),
                "verification_work_pool": work_pool(),
                "storage": {"context": {"run_id": self.value["run_id"], "mode": "cec",
                    "network_id_hex": self.value["context"]["network_hex"],
                    "config_hash_hex": self.value["config_hash_hex"],
                    "profile_id_hex": self.value["profile_id_hex"],
                    "transport_peer_id": self.value["target"]["peer_id"],
                    "native_engine_node_id": self.value["target"]["engine_node_id"]}}},
            "queues": {"pending": 0, "per_peer": 0, "verification": 0},
            "proof_pool": {"active": 0, "queued": 0},
            "node_work_pool": work_pool(),
            "resources": {"rss_bytes": 1024, "fd_count": 4, "threads": 2,
                          "sockets": 1, "cgroup_memory_current_bytes": 2048}}
        if self.snapshot_change:
            self.snapshot_change(value, phase)
        return value

    def drive_valid(self, _run, _child, observe, _deadline):
        self.events.append("driver.drive.begin")
        if not self.skip_during:
            observe()
        self.events.append("driver.drive.end")
        value = {"schema": N.POSITIVE_PAYMENT_SCHEMA, "run_id": self.value["run_id"],
            "config_hash_hex": self.value["config_hash_hex"],
            "profile_id_hex": self.value["profile_id_hex"], "validation": "VALID",
            "ordinary_payment": True, "payment_tx_id_hex": "a" * 64,
            "respend_tx_id_hex": "b" * 64, "payment_committed_height": 2,
            "recipient_verified_height": 2, "respend_committed_height": 3,
            "received_output_respended": True, "during_observations": 1,
            "event_offsets_ns": {"payment_submit": 200,
                "recipient_verified": 400, "respend_submit": 600}}
        if self.payment_change:
            self.payment_change(value)
        return value

    def mixed_evidence(self):
        return {"helper_report": report(self.value), "helper_origin_before_ns": 10000,
            "helper_origin_after_ns": 10001, "payment_before_ns": 10200,
            "payment_after_ns": 10720,
            "honest_network_events": {
                "payment_submit": {"minimum_ns": 10300, "maximum_ns": 10301},
                "recipient_verified": {"minimum_ns": 10500, "maximum_ns": 10501},
                "respend_submit": {"minimum_ns": 10700, "maximum_ns": 10701}},
            "proof_live_binding": {"height": 1,
                "accepted_root_hex": self.value["invalid_proof"]["accepted_root_hex"],
                "network_id_hex": self.value["context"]["network_hex"],
                "config_hash_hex": self.value["config_hash_hex"],
                "profile_id_hex": self.value["profile_id_hex"],
                "classification": "INVALID_PROOF",
                "payment_sha256": self.value["invalid_proof"]["payment_sha256"]}}

    def stop(self, child, _deadline):
        self.events.append("driver.stop")
        child.returncode = 0
        return {"schema": N.POSITIVE_STOP_SCHEMA, "pid": child.pid, "start_ticks": 99,
                "exit_code": 0, "drained": True, "descendants_remaining": 0}

    def close(self, _deadline):
        self.events.append("driver.close")
        return {"schema": N.POSITIVE_CLOSE_SCHEMA, "owned_children_remaining": 0}


class N02OrchestrationComponent(unittest.TestCase):
    def test_v2_uses_one_bounded_declared_service_budget(self):
        value = contract()
        self.assertIs(N.validate_contract(value), value)
        self.assertEqual(value["resources"]["cpus"], list(range(12)))
        changes = [lambda v: v["resources"].update(cpus=[]),
            lambda v: v["resources"].update(cpus=[0, 0]),
            lambda v: v["resources"].update(cpus=list(range(13))),
            lambda v: v["resources"].update(cpus=[True]),
            lambda v: v["resources"].update(memory_max_bytes=True),
            lambda v: v["resources"].update(memory_max_bytes=33 * 1024**3),
            lambda v: v["resources"].update(memory_swap_max_bytes=1)]
        for change in changes:
            with self.subTest(change=changes.index(change)):
                altered = copy.deepcopy(value)
                change(altered)
                with self.assertRaises(N.Failure):
                    N.validate_contract(altered)

    def test_old_helper_service_contract_is_not_the_active_runtime(self):
        value = contract()
        value["schema"] = "cec-ironwood-n02-native-contract-v1"
        with self.assertRaises(N.Failure):
            N.validate_contract(value)
        value = contract()
        value["helper"]["unit"] = "cec-ironwood-n02-component.service"
        with self.assertRaises(N.Failure):
            N.validate_contract(value)

    def test_exact_contract_builds_only_fixed_helper_plan_and_argv(self):
        value = contract()
        self.assertIs(N.validate_contract(value), value)
        plan = N.helper_plan(value)
        self.assertEqual(plan["named_cases"], list(N.CASES))
        self.assertEqual(plan["incomplete_prefix"], {"count": 4, "hold_ms": 5000, "rounds": 64})
        self.assertEqual(N.helper_argv(value), [value["helper"]["binary"], "--plan",
            value["helper"]["plan"], "--expected-plan-sha256", value["helper"]["plan_sha256"],
            "--transport-key-file", value["helper"]["transport_key"], "--output",
            value["helper"]["result"]])

    def test_general_target_sender_and_path_changes_fail_closed(self):
        changes = [lambda v: v["sender"].update(operator_id="v002"),
            lambda v: v["target"].update(operator_id="v000"),
            lambda v: v["target"].update(address="/ip4/127.0.0.1/tcp/1"),
            lambda v: v["helper"].update(result=str(ROOT / "result.json"))]
        for change in changes:
            value = contract(); change(value)
            with self.assertRaises(N.Failure): N.validate_contract(value)

    def test_helper_source_resource_and_pressure_bounds_are_exact(self):
        changes = [lambda v: v["sources"].update({N.HELPER_SOURCE: "0" * 64}),
            lambda v: v["resources"].update(cpus=[4096]),
            lambda v: v["limits"].update(max_frame=16 * 1024 * 1024, max_per_peer=4),
            lambda v: v["limits"].update(overall_deadline_ms=1000)]
        for change in changes:
            value = contract(); change(value)
            with self.assertRaises(N.Failure): N.validate_contract(value)

        value = contract()
        value["limits"]["overall_deadline_ms"] = 91_999
        with self.assertRaisesRegex(N.Failure, "N02_PRESSURE_BOUND"):
            N.validate_contract(value)

    def test_run_and_transport_peer_binding(self):
        value, run = contract(), None
        run = FakeRun(value)
        generated = {"validators": [{"operator_id": f"v00{i}", "libp2p_peer_id":
            value["sender"]["peer_id"] if i == 3 else value["target"]["peer_id"] if i == 1
            else "12D3KooW" + chr(67 + i) * 44,
            "engine_node_id": value["target"]["engine_node_id"] if i == 1 else str(i + 1) * 40}
            for i in range(4)]}
        self.assertTrue(N.validate_run_binding(value, run, generated))
        generated["validators"][1]["libp2p_peer_id"] = "12D3KooW" + "Z" * 44
        with self.assertRaises(N.Failure): N.validate_run_binding(value, run, generated)

    def test_owned_sender_stop_uses_engine_then_node_and_persists_guard(self):
        run = FakeRun(contract())
        stopped = N.stop_sender(run)
        self.assertEqual([r["terminal"] for r in run.rows], ["STOPPED", "STOPPED"])
        self.assertEqual(stopped["native_signing_state_after_stop"]["height"], 9)
        self.assertEqual(run.saved, 1)

    def test_restart_uses_retained_stopped_signing_state(self):
        run = FakeRun(contract())
        stopped = N.stop_sender(run)
        self.assertTrue(N.restart_sender(run, stopped)["ready"])
        self.assertTrue(run.started)

    def test_sender_stop_refuses_missing_or_already_stopped_record(self):
        run = FakeRun(contract()); run.rows[0]["terminal"] = "EARLY_EXIT"
        with self.assertRaisesRegex(N.Failure, "N02_SENDER_NOT_LIVE"): N.stop_sender(run)

    def test_survivor_census_requires_three_ready_and_sender_absent(self):
        value = contract()
        nodes = [{"operator_id": f"v00{i}", "processes": {"node": i != 3, "engine": i != 3},
                  "health": None if i == 3 else {"ready": True, "signing_halted": False}}
                 for i in range(4)]
        status = {"schema": "cec-lab-status-v0", "run_id": value["run_id"],
                  "config_hash_hex": value["config_hash_hex"], "ready": False, "nodes": nodes}
        self.assertTrue(N.validate_survivors(status, value))
        nodes[1]["health"]["ready"] = False
        with self.assertRaises(N.Failure): N.validate_survivors(status, value)

    def test_survivor_status_rejects_each_immutable_identity_mismatch(self):
        value = contract()
        nodes = [{"operator_id": f"v00{i}", "processes": {"node": i != 3, "engine": i != 3},
                  "health": None if i == 3 else {"ready": True, "signing_halted": False}}
                 for i in range(4)]
        valid = {"schema": "cec-lab-status-v0", "run_id": value["run_id"],
                 "config_hash_hex": value["config_hash_hex"], "ready": False, "nodes": nodes}
        changes = [("schema", "cec-lab-status-v1"), ("run_id", "f" * 32),
                   ("config_hash_hex", "f" * 64), ("ready", True)]
        for field, replacement in changes:
            status = copy.deepcopy(valid)
            status[field] = replacement
            with self.subTest(field=field), self.assertRaisesRegex(
                    N.Failure, "^N02_STOPPED_STATUS_BINDING$"):
                N.validate_survivors(status, value)

    def test_result_census_and_status_are_recomputed(self):
        value, actual = contract(), report()
        self.assertIs(N.validate_helper_result(actual, value), actual)
        actual["counts"]["written"] -= 1
        with self.assertRaisesRegex(N.Failure, "N02_RESULT_COUNT_MISMATCH"):
            N.validate_helper_result(actual, value)

    def test_namespace_launch_handshake_binds_image_and_namespaces(self):
        value = contract()
        row = {"status": "READY_TO_EXEC", "pid": 1234, "start_ticks": 99,
            "net_inode": 10, "user_inode": 11,
            "image": {"device": 2, "inode": 3, "sha256": value["binaries"]["helper"]}}
        self.assertIs(N.validate_launch_handshake(row, value), row)
        row["net_inode"] = 20
        with self.assertRaises(N.Failure): N.validate_launch_handshake(row, value)

    def test_result_requires_exact_identity_order_and_complete_outcomes(self):
        value, actual = contract(), report()
        actual["outcomes"].reverse()
        with self.assertRaisesRegex(N.Failure, "N02_RESULT_OUTCOME_CENSUS"):
            N.validate_helper_result(actual, value)

    def test_incomplete_status_requires_explicit_error(self):
        value, actual = contract(), report()
        actual["status"] = "incomplete_error"
        with self.assertRaisesRegex(N.Failure, "N02_RESULT_STATUS"):
            N.validate_helper_result(actual, value)
        actual["error_code"] = "SENDER_SHUTDOWN_UNCONFIRMED"
        self.assertIs(N.validate_helper_result(actual, value), actual)

    def test_conservative_pressure_window_and_milestone_overlap(self):
        value, actual = contract(), report()
        window = N.pressure_window(actual, value, 10_000, 10_100)
        self.assertTrue(N.require_milestone_overlap(window,
            window["latest_possible_pressure_start_ns"] + 1,
            window["earliest_possible_pressure_terminal_ns"] - 1))
        with self.assertRaises(N.Failure):
            N.require_milestone_overlap(window, window["latest_possible_pressure_start_ns"],
                                        window["earliest_possible_pressure_terminal_ns"] - 1)

    def test_no_written_pressure_or_ambiguous_window_fails(self):
        value, actual = contract(), report()
        for row in actual["outcomes"]:
            if row["case"] == "incomplete_prefix":
                row["written"] = False; row["local_write_flush_elapsed_ns"] = None
        actual["counts"]["written"] -= 4 * N.PRESSURE_ROUNDS
        with self.assertRaisesRegex(N.Failure, "N02_NO_PRESSURE_WRITE"):
            N.pressure_window(actual, value, 0, 1)

    def test_observed_schedule_rejects_cross_group_overlap(self):
        value, actual = contract(), report()
        wave = next(row for row in actual["outcomes"]
                    if row["request_identity"] == "incomplete:00")
        proof = next(row for row in actual["outcomes"]
                     if row["request_identity"] == "invalid-proof:00")
        proof["sender_offer_elapsed_ns"] = wave["sender_terminal_elapsed_ns"] - 1
        proof["local_write_flush_elapsed_ns"] = wave["sender_terminal_elapsed_ns"]
        with self.assertRaisesRegex(N.Failure, "N02_MALFORMED_SCHEDULE_OVERLAP"):
            N.proof_window(actual, value, 0, 1)

    def test_trace_derived_honest_events_are_wholly_inside_both_load_windows(self):
        value, actual = contract(), report()
        pressure = N.pressure_window(actual, value, 10_000, 10_001)
        proof = N.proof_window(actual, value, 10_000, 10_001)
        payment = {"event_offsets_ns": {"payment_submit": 200,
            "recipient_verified": 400, "respend_submit": 600}}
        events = {"payment_submit": {"minimum_ns": 10_300, "maximum_ns": 10_301},
            "recipient_verified": {"minimum_ns": 10_500, "maximum_ns": 10_501},
            "respend_submit": {"minimum_ns": 10_700, "maximum_ns": 10_701}}
        self.assertIs(N.require_honest_event_windows(
            events, payment, pressure, proof), events)
        events["respend_submit"]["maximum_ns"] = proof[
            "earliest_possible_proof_terminal_ns"]
        with self.assertRaisesRegex(
                N.Failure, "N02_HONEST_EVENT_NOT_PROVEN_DURING_MIXED_LOAD"):
            N.require_honest_event_windows(events, payment, pressure, proof)

    def test_receiver_metrics_are_bound_to_fixed_receiver_context(self):
        value = contract()
        metrics = {"network_admission": admission(value), "verification_work_pool": work_pool(),
            "transport": {"logical_frame_bytes_sent": 1,
            "logical_frame_bytes_received": 2, "rejected": 3,
            "scope": "CEC frame attempts; excludes native engine,TCP,Noise,Yamux"},
            "storage": {"context": {"run_id": value["run_id"], "mode": "cec",
                "network_id_hex": value["context"]["network_hex"],
                "config_hash_hex": value["config_hash_hex"],
                "profile_id_hex": value["profile_id_hex"],
                "transport_peer_id": value["target"]["peer_id"],
                "native_engine_node_id": value["target"]["engine_node_id"]}}}
        self.assertIs(N.validate_receiver_metrics(metrics, value), metrics)
        metrics["network_admission"].update(active_read_streams=1, read_streams_peak=0)
        metrics["verification_work_pool"].update(active=1, active_peak=0)
        self.assertIs(N.validate_receiver_metrics(metrics, value), metrics)
        metrics["storage"]["context"]["transport_peer_id"] = value["sender"]["peer_id"]
        with self.assertRaises(N.Failure): N.validate_receiver_metrics(metrics, value)

    def positive_fixture(self):
        value, events = contract(), []
        run = FakeFreshRun(value, events)
        launch = FakeLaunch(value, events)
        driver = FakePositiveDriver(value, events)
        controller = N.PositiveNativeController(value, run, generated(value), launch, driver)
        return value, events, run, launch, driver, controller

    def test_positive_controller_joins_fresh_run_valid_payment_restart_replay_and_closeout(self):
        value, events, run, launch, _driver, controller = self.positive_fixture()
        result = controller.execute()
        self.assertEqual(result["schema"], N.POSITIVE_RESULT_SCHEMA)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["run_id"], value["run_id"])
        self.assertEqual([row["phase"] for row in result["snapshots"]],
                         ["before", "during", "after"])
        self.assertEqual(result["payment"]["validation"], "VALID")
        self.assertTrue(result["payment"]["received_output_respended"])
        self.assertEqual(result["signed_replay"]["validators"], 4)
        self.assertEqual(result["mixed_traffic_native_acceptance"], "PASS")
        self.assertTrue(run.stopped and launch.closed)
        self.assertLess(events.index("driver.start"), events.index(("launch.wait_exec", 10)))
        self.assertLess(events.index(("launch.wait_exec", 10)),
                        events.index("driver.snapshot.before"))
        self.assertLess(events.index("driver.stop"), events.index("driver.close"))
        self.assertLess(events.index("driver.close"), events.index("launch.close"))
        self.assertLess(events.index("launch.close"), events.index("run.verify"))
        self.assertLess(events.index("run.verify"), events.index("run.stop"))

    def test_positive_controller_refuses_nonfresh_run_before_preparation(self):
        _value, events, run, launch, _driver, controller = self.positive_fixture()
        run.rows.append({"operator": "v000", "kind": "node", "terminal": "STOPPED"})
        with self.assertRaisesRegex(N.Failure, "^N02_FRESH_RUN_REQUIRED$"):
            controller.execute()
        self.assertEqual(events, ["driver.close", "launch.close"])
        self.assertFalse(run.stopped)
        self.assertTrue(launch.closed)

    def test_positive_controller_refuses_mismatched_existing_launch_handle(self):
        value, events = contract(), []
        run, launch = FakeFreshRun(value, events), FakeLaunch(value, events)
        launch.expected["executable_sha256"] = "f" * 64
        with self.assertRaisesRegex(N.Failure, "^N02_EXISTING_LAUNCH_BINDING$"):
            N.PositiveNativeController(value, run, generated(value), launch,
                                       FakePositiveDriver(value, events))

    def test_positive_controller_refuses_unbound_frozen_preparation(self):
        _value, events, run, launch, driver, controller = self.positive_fixture()
        driver.preparation_change = lambda value: value.update(manifest_sha256="f" * 64)
        with self.assertRaisesRegex(N.Failure, "^N02_POSITIVE_PREPARATION_BINDING$"):
            controller.execute()
        self.assertEqual(events, ["driver.prepare", "driver.close", "launch.close"])
        self.assertFalse(run.stopped)

    def test_positive_controller_handshake_failure_still_stops_retained_child(self):
        _value, events, run, launch, _driver, controller = self.positive_fixture()
        launch.handshake_change = lambda value: value["image"].update(sha256="f" * 64)
        with self.assertRaisesRegex(N.Failure, "^N02_LAUNCH_HANDSHAKE_BINDING$"):
            controller.execute()
        self.assertIn("driver.stop", events)
        self.assertTrue(run.stopped and launch.closed)

    def test_positive_controller_failure_still_stops_child_restarts_sender_and_stops_run(self):
        _value, events, run, launch, driver, controller = self.positive_fixture()
        def change(snapshot, phase):
            if phase == "during":
                snapshot["queues"]["pending"] = 33
        driver.snapshot_change = change
        with self.assertRaisesRegex(N.Failure, "^N02_POSITIVE_QUEUE_BOUND$"):
            controller.execute()
        self.assertTrue(run.stopped and launch.closed)
        self.assertIn("driver.stop", events)
        self.assertLess(events.index("driver.stop"), events.index("driver.close"))
        self.assertLess(events.index("launch.close"), events.index("run.stop"))
        self.assertEqual(events.count("run.start"), 2)

    def test_positive_controller_requires_callback_during_valid_payment(self):
        _value, events, run, _launch, driver, controller = self.positive_fixture()
        driver.skip_during = True
        with self.assertRaisesRegex(N.Failure, "^N02_DURING_OBSERVATION_MISSING$"):
            controller.execute()
        self.assertTrue(run.stopped)
        self.assertNotIn("driver.snapshot.during", events)
        self.assertIn("driver.stop", events)

    def test_positive_controller_rejects_nonvalid_or_nonrespent_payment(self):
        _value, _events, run, _launch, driver, controller = self.positive_fixture()
        driver.payment_change = lambda value: value.update(
            validation="UNKNOWN", received_output_respended=False)
        with self.assertRaisesRegex(N.Failure, "^N02_POSITIVE_PAYMENT_BINDING$"):
            controller.execute()
        self.assertTrue(run.stopped)


if __name__ == "__main__":
    unittest.main()
