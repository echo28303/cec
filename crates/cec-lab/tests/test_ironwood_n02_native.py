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
                    "scripts/cec-lab": "7" * 64, "scripts/cec-net-exec.py": "8" * 64},
        "binaries": {name: str(i) * 64 for i, name in enumerate(
            ("helper", "node", "wallet", "generator", "engine", "engine_guard"), 1)},
        "helper": {"binary": str(run / "bin/n02_malformed_pressure"),
            "plan": str(run / "evidence/native-n02/plan.json"), "plan_sha256": "9" * 64,
            "result": str(run / "evidence/native-n02/result.json"),
            "transport_key": str(run / "validators/v003/transport-key.bin"),
            "unit": "cec-ironwood-n02-component.service"},
        "sender": {"operator_id": "v003", "peer_id": peer_a},
        "target": {"operator_id": "v001", "peer_id": peer_b,
            "engine_node_id": "e" * 40,
            "address": "/ip4/172.28.99.4/tcp/22001", "expected_netns_inode": 10,
            "expected_userns_inode": 11, "host_netns_inode": 20, "host_userns_inode": 21},
        "context": {"network_hex": "a" * 64, "config_hex": "4" * 64,
                    "profile_hex": "5" * 64},
        "limits": {"max_frame": 65536, "max_inflight": 32, "max_per_peer": 4,
            "request_timeout_ms": 1000, "overall_deadline_ms": 15000,
            "drain_timeout_ms": 1000, "hold_ms": 5000},
        "resources": {"cpus": [16, 17, 18, 19], "memory_max_bytes": 16 * 1024**3,
                      "memory_swap_max_bytes": 0}}


def report(value=None):
    value = contract() if value is None else value
    plan = N.helper_plan(value)
    rows = []
    identities = [(f"named:{case}", case) for case in N.CASES] + [
        (f"incomplete:{i:02}", "incomplete_prefix")
        for i in range(plan["incomplete_prefix"]["count"])]
    for i, (identity, case) in enumerate(identities):
        rows.append({"request_identity": identity, "case": case, "offered": True,
            "written": True, "terminal": "timed_out", "code": "REQUEST_TIMEOUT",
            "sender_offer_elapsed_ns": i * 10, "local_write_flush_elapsed_ns": i * 10 + 1,
            "sender_terminal_elapsed_ns": 1000 + i * 10})
    return {"schema": N.RESULT_SCHEMA, "plan_sha256": value["helper"]["plan_sha256"],
        "run_id": value["run_id"], "role": N.ROLE, "target_scope": "isolated_cec_lab_v1",
        "sender_peer_id": value["sender"]["peer_id"], "target_peer_id": value["target"]["peer_id"],
        "status": "completed", "error_code": None,
        "clock": {"kind": "monotonic_elapsed", "unit": "nanoseconds",
                  "origin": "helper_execution_start"},
        "counts": {"planned": len(rows), "offered": len(rows), "written": len(rows),
                   "completed": 0, "refused": 0, "timed_out": len(rows), "cancelled": 0},
        "outcomes": rows}


class FakeRun:
    def __init__(self, value):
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


class N02OrchestrationComponent(unittest.TestCase):
    def test_exact_contract_builds_only_fixed_helper_plan_and_argv(self):
        value = contract()
        self.assertIs(N.validate_contract(value), value)
        plan = N.helper_plan(value)
        self.assertEqual(plan["named_cases"], list(N.CASES))
        self.assertEqual(plan["incomplete_prefix"], {"count": 4, "hold_ms": 5000})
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
            lambda v: v["resources"].update(cpus=[12, 13, 14, 15]),
            lambda v: v["limits"].update(max_frame=16 * 1024 * 1024, max_per_peer=4),
            lambda v: v["limits"].update(overall_deadline_ms=1000)]
        for change in changes:
            value = contract(); change(value)
            with self.assertRaises(N.Failure): N.validate_contract(value)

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
        actual["counts"]["written"] -= 4
        with self.assertRaisesRegex(N.Failure, "N02_NO_PRESSURE_WRITE"):
            N.pressure_window(actual, value, 0, 1)

    def test_receiver_metrics_are_bound_to_fixed_receiver_context(self):
        value = contract()
        metrics = {"transport": {"logical_frame_bytes_sent": 1,
            "logical_frame_bytes_received": 2, "rejected": 3,
            "scope": "CEC frame attempts; excludes native engine,TCP,Noise,Yamux"},
            "storage": {"context": {"run_id": value["run_id"], "mode": "cec",
                "network_id_hex": value["context"]["network_hex"],
                "config_hash_hex": value["config_hash_hex"],
                "profile_id_hex": value["profile_id_hex"],
                "transport_peer_id": value["target"]["peer_id"],
                "native_engine_node_id": value["target"]["engine_node_id"]}}}
        self.assertIs(N.validate_receiver_metrics(metrics, value), metrics)
        metrics["storage"]["context"]["transport_peer_id"] = value["sender"]["peer_id"]
        with self.assertRaises(N.Failure): N.validate_receiver_metrics(metrics, value)


if __name__ == "__main__":
    unittest.main()
