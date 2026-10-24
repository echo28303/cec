"""Build-free LLWR plan/binding regressions. No wallets or native networks opened."""
from __future__ import annotations

import copy
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("llwr_benchmark_subject", str(ROOT / "scripts/cec_llwr_support.py"))
spec = importlib.util.spec_from_loader(loader.name, loader)
B = importlib.util.module_from_spec(spec)
loader.exec_module(B)


def load_common(name):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / "scripts/cec-contention-recovery.py"))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class LlwrBenchmarkTests(unittest.TestCase):
    def test_exact_separated_population_and_fixed_m4_windows(self):
        cells = B.healthy_cells()
        measured = {name: sum(row["sample"] == "measured" for c in cells if c["cell"] == name
                              for row in c["actions"]) for name in ("M1", "M2", "M3", "M4", "M5")}
        self.assertEqual(measured, dict(M1=3, M2=3, M3=100, M4=1000, M5=16))
        self.assertEqual(sum(measured.values()), 1122)
        wallets = [set(r[role] for c in cells if c["cell"] == name for r in c["actions"]
                       for role in ("sender", "recipient")) for name in measured]
        for index, names in enumerate(wallets):
            self.assertFalse(any(names & prior for prior in wallets[:index]))
        m4 = next(c for c in cells if c["cell"] == "M4")
        schedule = B.concurrent_plan(m4, Path("/public-synthetic/reference.json"))
        self.assertEqual((schedule["measured_actions"], schedule["arrival_interval_ms"],
                          schedule["offered_interval_ms"], schedule["drain_seconds"]), (1000, 250, 250000, 600))
        self.assertEqual(schedule["kind"], "consensus_only")

    def test_one_n9_population_respects_maintained_bounds_and_fees(self):
        plan = B.network_plan()
        names = [r["name"] for r in plan["wallets"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertLess(len(names), 2048)
        self.assertEqual(plan["validator_count"], 9)
        self.assertEqual(plan["local"]["checkpoint_interval_ms"], 15000)
        self.assertEqual(plan["local"]["native_block_max_bytes"], 33554432)
        self.assertNotIn("recovery_contract", plan)
        self.assertEqual(plan["consensus_limits"]["max_frame_bytes"], 65536)
        funding = {r["name"]: r["allocations_atomic"] for r in plan["wallets"]}
        self.assertTrue(all(funding[f"m2-s{i}"] == ["101", "101"] for i in range(3)))
        self.assertEqual(funding["m4-r"], [])
        self.assertEqual(funding["pilot-w0"], ["101"])
        self.assertEqual(funding["m5-c0-w0"], ["101"])
        self.assertEqual(funding["m5-c0-w1"], [])

    def test_dependent_chains_have_exact_14_edges_and_fee_progression(self):
        cell = next(c for c in B.healthy_cells() if c["cell"] == "M5")
        self.assertEqual(sum(r["depends_on"] is not None for r in cell["actions"]), 14)
        for chain in range(2):
            rows = cell["actions"][chain * 8:(chain + 1) * 8]
            self.assertEqual([r["amount"] for r in rows], list(range(100, 92, -1)))
            self.assertIsNone(rows[0]["depends_on"])
            for row in rows[1:]:
                self.assertEqual(cell["actions"][row["depends_on"]]["recipient"], row["sender"])

    def test_duplicate_independent_sender_rejects(self):
        cells = B.healthy_cells()
        cells[1]["actions"][0]["sender"] = cells[0]["actions"][0]["sender"]
        with self.assertRaisesRegex(B.Refused, "DUPLICATE_FUNDED_SENDER"):
            B.network_plan(cells)

    def test_pack_spec_changes_refuse_without_echoing_values(self):
        spec = B.read(B.PACK / "benchmark-plan.json")
        B.validate_spec(spec)
        cases = []
        for field, changed in (("healthy_unique_payments_per_arm", 1123), ("cells", [])):
            value = copy.deepcopy(spec)
            value[field] = changed
            cases.append(value)
        value = copy.deepcopy(spec)
        value["cells"][3]["offers_per_second"] = "PRIVATE_CANARY"
        cases.append(value)
        for value in cases:
            with self.assertRaises(B.Refused) as caught:
                B.validate_spec(value)
            self.assertNotIn("PRIVATE_CANARY", str(caught.exception))


    def test_descriptor_receipt_scope_plan_source_and_real_result_requirements(self):
        # Structural receipt binding only; actual descriptor validation is the Rust fixture.
        network = B.network_plan()
        declared = dict(network_plan=network, descriptor_preflight=dict(
            schema="cec-llwr-descriptor-preflight-v1",
            network_plan_sha256=B.hashlib.sha256(B.encoded(network)).hexdigest(),
            fixture_source_sha256=B.digest(ROOT / "crates/cec-lab/examples/llwr_descriptor_preflight.rs"),
            required_scope="OFFLINE_COMPONENT_DESCRIPTOR_ADMISSION_NOT_NATIVE_INITIALIZATION"))
        binding = declared["descriptor_preflight"]
        receipt = dict(schema=binding["schema"], scope=binding["required_scope"], status="PASS",
            plan_sha256=binding["network_plan_sha256"], fixture_source_sha256=binding["fixture_source_sha256"],
            executable_sha256="a" * 64, validators=9, quorum=7, healthy_v0_descriptor="PASS",
            previous_v2_64k_descriptor="REJECTED_INVALID_DESCRIPTOR", normalized_recovery_contract_absent=True,
            native_initialized=False, keys_persisted=False)
        B.check_descriptor_preflight(declared, receipt)
        for key, bad in (("plan_sha256", "b" * 64), ("fixture_source_sha256", "b" * 64),
                         ("status", "FAIL"), ("scope", "NATIVE"), ("quorum", 6),
                         ("previous_v2_64k_descriptor", "PASS"), ("native_initialized", True)):
            value = dict(receipt)
            value[key] = bad
            with self.subTest(key=key), self.assertRaises(B.Refused):
                B.check_descriptor_preflight(declared, value)

    def test_reference_binds_actual_address_provider_and_preserves_dependencies(self):
        with tempfile.TemporaryDirectory() as name:
            output = Path(name)
            provider = Mock(return_value="PUBLIC_SYNTHETIC_ADDRESS")
            reference = B.reference_plan(B.pilot_cell(), Path("/public-synthetic/run"), "a" * 32,
                                         "b" * 64, output, provider)
            self.assertEqual(provider.call_count, 2)
            self.assertEqual(reference["actions"][1]["depends_on"], 0)
            self.assertEqual(B.read(output / "requests/0001.json")["amount"], 99)
            self.assertEqual((output / "requests/0001.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual(reference["serial_completion_seconds"], 600)
            self.assertEqual(reference["drain_seconds"], 600)

    def test_shared_bulk_recipient_called_once_plus_separate_warmup(self):
        with tempfile.TemporaryDirectory() as name:
            cell = next(c for c in B.healthy_cells() if c["cell"] == "M3")
            provider = Mock(return_value="PUBLIC_SYNTHETIC_ADDRESS")
            reference = B.reference_plan(cell, Path("/public-synthetic/run"), "a" * 32,
                                         "b" * 64, Path(name), provider)
            self.assertEqual(provider.call_count, 2)
            self.assertEqual(len(reference["actions"]), 101)
            self.assertEqual(len({r["recipient_config"] for r in reference["actions"][1:]}), 1)


    def test_bad_run_binding_rejects_before_request_creation(self):
        with tempfile.TemporaryDirectory() as name:
            provider = Mock()
            with self.assertRaisesRegex(B.Refused, "RUN_BINDING_REQUIRED"):
                B.reference_plan(B.pilot_cell(), Path("/public-synthetic/run"), "bad", "b" * 64,
                                 Path(name), provider)
            provider.assert_not_called()
            self.assertEqual(list(Path(name).iterdir()), [])

    def test_duplicate_json_nonfinite_symlink_and_overwrite_refuse(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            path = directory / "value.json"
            path.write_text('{"field":1,"field":2}')
            with self.assertRaisesRegex(B.Refused, "DUPLICATE_JSON_FIELD"):
                B.read(path)
            path.write_text('{"field":NaN}')
            with self.assertRaisesRegex(B.Refused, "NONFINITE_JSON"):
                B.read(path)
            link = directory / "link.json"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                B.read(link)
            with self.assertRaises(FileExistsError):
                B.write_new(path, dict(changed=True))


    def test_supervised_small_process_retains_exact_exit_and_cleanup(self):
        with tempfile.TemporaryDirectory() as name:
            common = load_common( "llwr_lifecycle_test")
            records = []
            value = B.supervised_command(common,
                ["/usr/bin/python3", "-c", 'print(\'{"status":"PUBLIC_SYNTHETIC"}\')'],
                Path(name), "public-synthetic", 5, records, parse_json=True)
            self.assertEqual(value, dict(status="PUBLIC_SYNTHETIC"))
            self.assertEqual(records[0]["exit_code"], 0)
            self.assertEqual(records[0]["cleanup"], "REAPED_OWNED_GROUP")
            self.assertFalse(records[0]["timed_out"])
            self.assertTrue((Path(name) / "public-synthetic.time").exists())

    def test_invalid_supervision_deadline_refuses_before_spawn(self):
        common = Mock()
        with patch.object(B.subprocess, "Popen") as spawn:
            for seconds in (0, True, 18001):
                with self.assertRaisesRegex(B.Refused, "LLWR_COMMAND_BOUND"):
                    B.supervised_command(common, ["UNEXECUTED"], Path("/unexecuted"), "public", seconds, [])
        spawn.assert_not_called()

    def test_network_namespace_uses_live_interfaces_despite_host_sysfs_view(self):
        with patch.object(B.socket, "if_nameindex", return_value=[(1, "lo")]), \
                patch.object(B.Path, "iterdir", return_value=[Path("/sys/class/net/host-eth0")]) as sysfs:
            B.require_isolated_namespace((-1, -1))
            sysfs.assert_not_called()
        with patch.object(B.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
            with self.assertRaisesRegex(B.Refused, "ISOLATED_LOOPBACK_NAMESPACE_REQUIRED"):
                B.require_isolated_namespace((-1, -1))
        current = Path("/proc/self/ns/net").stat()
        with patch.object(B.socket, "if_nameindex", return_value=[(1, "lo")]):
            with self.assertRaisesRegex(B.Refused, "ISOLATED_LOOPBACK_NAMESPACE_REQUIRED"):
                B.require_isolated_namespace((current.st_dev, current.st_ino))

    def test_supervised_nonzero_keeps_failure_without_fabricating_json(self):
        with tempfile.TemporaryDirectory() as name:
            common = load_common( "llwr_lifecycle_failure_test")
            records = []
            value = B.supervised_command(common,
                ["/usr/bin/python3", "-c", "raise SystemExit(7)"],
                Path(name), "public-failure", 5, records, allow_failure=True)
            self.assertEqual(value, 7)
            self.assertEqual(records[0]["exit_code"], 7)
            self.assertEqual(records[0]["cleanup"], "REAPED_OWNED_GROUP")

    def test_plain_driver_stdout_returns_zero_without_json_decoding(self):
        with tempfile.TemporaryDirectory() as name:
            common = load_common( "llwr_plain_stdout_test")
            value = B.supervised_command(common,
                ["/usr/bin/python3", "-c", 'print("END_TO_END_PASS")'],
                Path(name), "public-driver", 5, [])
            self.assertEqual(value, 0)








if __name__ == "__main__":
    unittest.main()
