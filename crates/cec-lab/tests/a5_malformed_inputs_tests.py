#!/usr/bin/env python3
"""Public fixed-input checks; no namespace, proof generation, or native run."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
PATH = ROOT / "scripts/cec-a5-w06-malformed-inputs.py"
SPEC = importlib.util.spec_from_file_location("w06_inputs", PATH)
M = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(M)


class Inputs(unittest.TestCase):
    def test_readiness_is_exact_and_separate_from_historical_population(self):
        value = M.validate(M.workload("readiness"), "readiness")
        self.assertEqual(value["malformed"]["attempts"], 64)
        self.assertEqual(value["malformed"]["categories"], {
            "invalid_envelope": 16, "over_bound_frame": 16,
            "truncated_interrupted": 16, "malformed_proof": 16})
        self.assertEqual(value["malformed"]["offered_duration_ms"], 10_000)
        self.assertEqual(value["malformed"]["rate_per_second"], 6.4)
        self.assertEqual(value["honest"]["measured_actions"], 2)
        self.assertEqual([row["scheduled_offset_ms"] for row in value["actions"]], [None, 0, 5000])
        self.assertEqual(value["boundaries"]["drain_seconds"], 120)
        self.assertIn("before measured arrivals", value["boundaries"]["release_barrier"])
        self.assertIn("EXCLUDED", value["purpose"])

    def test_future_measured_population_is_closed_and_finite(self):
        value = M.validate(M.workload("measured"), "measured")
        self.assertEqual(value["malformed"]["attempts"], 640)
        self.assertEqual(set(value["malformed"]["categories"].values()), {160})
        self.assertEqual(value["malformed"]["offered_duration_ms"], 100_000)
        self.assertEqual(value["honest"]["measured_actions"], 60)
        self.assertEqual(value["actions"][-1]["scheduled_offset_ms"], 118_000)
        self.assertEqual(value["boundaries"]["outer_timeout_seconds"], 1250)
        self.assertIn("NOT_AUTHORIZED", value["purpose"])
        declaration = M.declaration("measured", "a" * 64,
            {mode: {"path": f"{mode}.json", "sha256": "b" * 64}
             for mode in ("cec", "bft-control")})
        self.assertEqual(len(declaration["runs"]), 8)
        self.assertEqual({row["kind"] for row in declaration["runs"]},
                         {"real_wallet", "consensus_only"})
        self.assertEqual(declaration["attempt_budget"]["fresh_identities"], 8)

    def test_initializer_uses_disjoint_real_notes_in_both_modes(self):
        for purpose, count in (("readiness", 3), ("measured", 61)):
            for mode in ("cec", "bft-control"):
                value = M.initializer(purpose, mode)
                funded = [row for row in value["wallets"] if row["allocations_atomic"]]
                self.assertEqual(len(funded), count)
                self.assertEqual(len(value["wallets"]), count + 2)
                self.assertEqual(sum(int(amount) for row in funded for amount in row["allocations_atomic"]),
                                 count * 100)
                self.assertEqual({row["name"] for row in value["wallets"] if not row["allocations_atomic"]},
                                 {"r00", "r-measured"})

    def test_create_only_outputs_are_private_and_population_rules_are_explicit(self):
        parent = Path(tempfile.mkdtemp(prefix="w06-inputs-", dir=ROOT / ".local"))
        self.addCleanup(shutil.rmtree, parent)
        output = parent / "readiness"
        result = M.generate("readiness", output)
        self.assertEqual(result["attempt_budget"]["maximum_fresh_initializations"], 4)
        self.assertIn("Never pool", result["population_rule"])
        self.assertEqual(os.stat(output).st_mode & 0o777, 0o700)
        self.assertTrue(all(os.stat(path).st_mode & 0o777 == 0o600 for path in output.iterdir()))
        before = {path.name: path.read_bytes() for path in output.iterdir()}
        with self.assertRaisesRegex(M.Refused, "FRESH_ABSOLUTE_OUTPUT"):
            M.generate("readiness", output)
        self.assertEqual(before, {path.name: path.read_bytes() for path in output.iterdir()})
        declaration = json.loads((output / "DECLARATION.json").read_text())
        self.assertEqual([(row["mode"], row["repetition"]) for row in declaration["runs"]],
                         [("cec", 1), ("bft-control", 1)])
        self.assertTrue(all(row["kind"] == "consensus_only" for row in declaration["runs"]))


if __name__ == "__main__": unittest.main()
