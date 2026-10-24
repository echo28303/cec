#!/usr/bin/env python3
"""Component capacity boundaries; synthetic contracts are not native throughput."""
import checkpoint_fixture as CF
import copy
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import subprocess

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("nsr_lab_driver", str(ROOT / "scripts/cec-lab"))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)


class CapacityTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((ROOT / "crates/cec-lab/examples/local-plan.json").read_text())

    def test_fresh_defaults_and_timers(self):
        report = lab.capacity_report(self.plan)
        self.assertEqual(report["profile"], "CEC-NSR-v1.0")
        self.assertEqual(report["max_checkpoint_bytes"], 16777216)
        self.assertEqual(report["max_checkpoint_transactions"], 1024)
        self.assertEqual(report["native_block_max_bytes"], 33554432)
        self.assertEqual(report["checkpoint_interval_ms"], 15000)
        self.assertEqual(report["native_commit_interval_ms"], 15000)
        self.assertEqual(report["max_transaction_bytes"], 10000)
        self.assertEqual(report["max_frame_bytes"], 65536)

    def test_boundaries_and_integer_fail_closed(self):
        for field in ("max_checkpoint_bytes", "max_checkpoint_transactions"):
            plan = copy.deepcopy(self.plan)
            plan["consensus_limits"][field] += 1
            with self.assertRaises(lab.LabError):
                lab.capacity_report(plan)
        for value in (True, 0, -1, 1 << 64):
            plan = copy.deepcopy(self.plan)
            plan["consensus_limits"]["max_checkpoint_bytes"] = value
            with self.assertRaises(lab.LabError):
                lab.capacity_report(plan)
        self.plan["local"]["native_block_max_bytes"] = 262144
        with self.assertRaisesRegex(lab.LabError, "NATIVE_DATA_CAPACITY"):
            lab.capacity_report(self.plan)

    def test_actual_native_data_disagreement_and_frame_boundary(self):
        needed = 16777216 + 6 * 1024
        contract = {"schema": "cec-native-genesis-contract-v0", "max_data_bytes": needed,
                    "request_init_chain_proto_hex": "00"}
        report = lab.capacity_report(self.plan, contract=contract)
        self.assertEqual(report["native_max_data_bytes"], needed)
        self.assertEqual(report["required_application_frame_bytes"], needed + 1048576)
        contract["max_data_bytes"] = needed - 1
        with self.assertRaises(lab.LabError):
            lab.capacity_report(self.plan, contract=contract)
        contract["max_data_bytes"] = 32 * 1024 * 1024 - 1000
        report = lab.capacity_report(self.plan, contract=contract)
        self.assertGreater(report["required_application_frame_bytes"], 32 * 1024 * 1024)
        contract["request_init_chain_proto_hex"] = "00" * (63 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(lab.LabError, "APPLICATION_FRAME_CAPACITY"):
            lab.capacity_report(self.plan, contract=contract)

    def test_selected_roster_certificate_and_inventory(self):
        self.plan["validator_count"] = 9
        generated = {"capacity": {"initializer_proof_threads_requested": 8,
            "initializer_proof_threads_actual": 8, "certificate_max_bytes": 619, "payment_bytes": 9257,
            "genesis_bundle_bytes": 9142, "app_state_bytes": 10,
            "genesis_allocation_count": 1000, "wallet_count": 2000,
            "max_allocations": 2048, "max_wallets": 2048}}
        report = lab.capacity_report(self.plan, generated)
        self.assertEqual(report["maximum_admitted_entry_bytes"], 11254)
        self.assertEqual(report["maximum_valid_entry_bytes"], 10511)
        self.assertEqual(report["minimum_valid_entry_bytes"], 10255)
        self.assertEqual(report["wallet_count"], 2000)
        for value in (None, True, 2, 9, "8"):
            generated["capacity"]["initializer_proof_threads_actual"] = value
            with self.subTest(value=value), self.assertRaisesRegex(
                    lab.LabError, "GENERATED_INITIALIZER_PROOF_POOL_MISMATCH"):
                lab.capacity_report(self.plan, generated)
        generated["capacity"]["initializer_proof_threads_actual"] = 8
        generated["capacity"]["genesis_allocation_count"] = 2049
        with self.assertRaises(lab.LabError):
            lab.capacity_report(self.plan, generated)
        generated["capacity"]["genesis_allocation_count"] = 1000
        generated["capacity"]["certificate_max_bytes"] -= 1
        with self.assertRaisesRegex(lab.LabError, "CERTIFICATE_SIZE"):
            lab.capacity_report(self.plan, generated)

    def test_complete_1000_pair_plan_survives_reader(self):
        self.plan["wallets"] = [{"name": f"S{index:04}", "allocations_atomic": ["100"]}
                                for index in range(1000)] + [
                               {"name": f"R{index:04}", "allocations_atomic": []}
                                for index in range(1000)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            path.write_bytes(lab.encoded(self.plan))
            observed = lab.read_json(path)
            self.assertEqual(len(observed["wallets"]), 2000)
            self.assertEqual(sum(len(w["allocations_atomic"]) for w in observed["wallets"]), 1000)
            path.write_bytes(b" " * (lab.MAX_LOCAL_PLAN + 1))
            with self.assertRaisesRegex(lab.LabError, "JSON_INPUT_LIMIT"):
                lab.read_json(path)

    def test_generation_deadline_uses_complete_inventory_and_stays_finite(self):
        self.assertEqual(lab.generation_deadline_seconds(self.plan), 900)
        self.plan["wallets"] = [{"name": "sender", "allocations_atomic": ["100"] * 1000},
                                {"name": "recipient", "allocations_atomic": []}]
        self.assertEqual(lab.generation_deadline_seconds(self.plan), 6002)
        self.plan["wallets"] = [{"name": f"W{index}", "allocations_atomic": ["100"]}
                               for index in range(2048)]
        self.assertEqual(lab.generation_deadline_seconds(self.plan), 14336)
        self.assertLessEqual(lab.generation_deadline_seconds(self.plan), 18000)
        self.plan["wallets"][0]["allocations_atomic"].append("100")
        with self.assertRaisesRegex(lab.LabError, "GENERATION_ALLOCATION_BOUND"):
            lab.generation_deadline_seconds(self.plan)
        self.plan["wallets"][0]["allocations_atomic"].pop()
        self.plan["wallets"].append({"name": "one-over", "allocations_atomic": []})
        with self.assertRaisesRegex(lab.LabError, "GENERATION_WALLET_BOUND"):
            lab.generation_deadline_seconds(self.plan)

    def test_initializer_threads_defaults_and_finite_exact_integer_bounds(self):
        self.assertEqual(lab.initializer_proof_threads(self.plan), 8)
        self.plan["local"].pop("initializer_proof_threads")
        self.assertEqual(lab.initializer_proof_threads(self.plan), 8)
        for value in (1, 2, 4, 8, 16, 32):
            self.plan["local"]["initializer_proof_threads"] = value
            self.assertEqual(lab.capacity_report(self.plan)["initialization_thread_opportunity"], value)
        for value in (True, False, 0, -1, 33, 1.0, "8", None, 1 << 64):
            self.plan["local"]["initializer_proof_threads"] = value
            with self.subTest(value=value), self.assertRaisesRegex(
                    lab.LabError, "INITIALIZER_PROOF_THREADS_BOUND"):
                lab.capacity_report(self.plan)

    def test_non_overlapping_phase_worker_budget(self):
        self.plan["validator_count"] = 1
        self.plan["local"]["aggregate_worker_budget"] = 8
        report = lab.capacity_report(self.plan)
        self.assertEqual(report["aggregate_workers"], 6)
        self.assertEqual(report["initialization_thread_opportunity"], 8)
        self.assertEqual(report["peak_phase_thread_opportunity"], 8)
        self.plan["local"]["aggregate_worker_budget"] = 7
        with self.assertRaisesRegex(lab.LabError, "AGGREGATE_WORKER_BUDGET"):
            lab.capacity_report(self.plan)

    def test_generation_only_worker_routing_and_selected_environment_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            request, log = Path(temporary) / "request.json", Path(temporary) / "generator.log"
            fake = subprocess.CompletedProcess([], 0, b"synthetic", b"")
            with mock.patch.object(lab.subprocess, "run", return_value=fake) as run:
                result = lab.generation_command("synthetic-generator", request, log, self.plan)
                invocation = run.call_args
                self.assertEqual(invocation.args[0], ["synthetic-generator", "__generate", str(request)])
                self.assertEqual(invocation.kwargs["timeout"], 900)
                self.assertEqual(invocation.kwargs["env"]["RAYON_NUM_THREADS"], "8")
                self.assertEqual(result["configured_environment"], dict(RAYON_NUM_THREADS="8", GOMAXPROCS="8"))
                self.plan["local"]["initializer_proof_threads"] = 32
                wider = lab.generation_command("synthetic-generator", request, Path(temporary) / "generator-wide.log", self.plan)
                self.assertEqual(run.call_args.kwargs["env"]["RAYON_NUM_THREADS"], "32")
                self.assertEqual(wider["configured_environment"], dict(RAYON_NUM_THREADS="32", GOMAXPROCS="32"))
                runtime = lab.command(["synthetic-generator", "__validate"], Path(temporary) / "runtime.log", 120)
                self.assertEqual(runtime["configured_environment"], dict(RAYON_NUM_THREADS="2", GOMAXPROCS="2"))
                self.assertEqual(self.plan["local"]["proof_workers"], 2)
                self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_current_checkpoint_reader_uses_exact_binary_bounds(self):
        self.assertEqual(lab.MAX_RESPONSE, CF.cp.MAX_BODY)
        self.assertEqual(CF.cp.HEADER_BYTES, 32)
        self.assertEqual(CF.cp.RECORD_BYTES, 120)
        self.assertLessEqual(32 + 120 + CF.cp.MAX_BLOCK + CF.cp.MAX_COMMIT, lab.MAX_RESPONSE)

    def test_declared_worker_budget_exact_and_one_over(self):
        self.plan["validator_count"] = 9
        self.plan["local"]["aggregate_worker_budget"] = 38
        self.assertEqual(lab.capacity_report(self.plan)["aggregate_workers"], 38)
        self.plan["local"]["proof_workers"] = 3
        with self.assertRaisesRegex(lab.LabError, "AGGREGATE_WORKER_BUDGET"):
            lab.capacity_report(self.plan)


if __name__ == "__main__":
    unittest.main()
