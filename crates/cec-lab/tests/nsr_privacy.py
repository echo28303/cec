#!/usr/bin/env python3
"""Public NSR health privacy boundary fixtures; no wallets or native runs."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "nsr_privacy_health", ROOT / "crates/cec-lab/tests/a4_successor_privacy_native.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def complete():
    return {
        "schema": "cec-local-payment-backlog-v2",
        "scope": "local_retained_cec_payments",
        "state": "complete",
        "observation": "durable_aggregate",
        "pending_total": 1000,
        "final_total": 3,
        "retained_total": 1003,
        "scanned_keys": 0,
        "unavailable_reason": None,
    }


class NsrPrivacy(unittest.TestCase):
    def test_large_exact_population_and_zero_are_available_observations(self):
        self.assertTrue(MODULE.complete_payment_backlog(complete()))
        value = complete()
        for field in ("pending_total", "final_total", "retained_total"):
            value[field] = 0
        self.assertTrue(MODULE.complete_payment_backlog(value))

    def test_rejects_unknown_fields_null_counts_negative_and_bool(self):
        for field, changed in (
            ("pending_total", None),
            ("pending_total", -1),
            ("pending_total", True),
            ("retained_total", 2**64),
            ("scanned_keys", False),
            ("scanned_keys", 64),
            ("observation", "prefix_scan"),
            ("scope", "wallet_balances"),
            ("seed", "public-fixture-only"),
        ):
            value = complete()
            value[field] = changed
            with self.subTest(field=field, changed=changed), self.assertRaises(MODULE.Failure):
                MODULE.complete_payment_backlog(value)

    def test_censored_observation_never_becomes_zero_or_complete(self):
        for state, reason in (
            ("unavailable", "STORE_INTEGRITY_FAILURE"),
            ("unavailable", "STORAGE_FAILURE"),
            ("unavailable", "SIGNING_HALTED"),
            ("not_applicable", "BFT_CONTROL_NO_CEC_FAST_PATH"),
        ):
            value = complete()
            value.update(state=state, unavailable_reason=reason)
            for field in ("pending_total", "final_total", "retained_total"):
                value[field] = None
            with self.subTest(state=state, reason=reason), self.assertRaises(MODULE.Failure):
                MODULE.complete_payment_backlog(value)

    def test_inconsistent_population_and_schema_alias_are_refused(self):
        value = complete()
        value["retained_total"] = 1002
        with self.assertRaises(MODULE.Failure):
            MODULE.complete_payment_backlog(value)
        value = complete()
        value["schema"] = "cec-local-payment-backlog-v3"
        with self.assertRaises(MODULE.Failure):
            MODULE.complete_payment_backlog(value)

    def test_legacy_parser_preserves_explicit_v1_surface(self):
        value = {
            "schema": "cec-local-payment-backlog-v1",
            "scope": "local_retained_cec_payments",
            "state": "complete",
            "pending_total": 1,
            "final_total": 0,
            "pending_observed": 1,
            "final_observed": 0,
            "examined": 1,
            "limit": 64,
            "unavailable_reason": None,
        }
        self.assertTrue(MODULE.complete_payment_backlog(value))
        changed = copy.deepcopy(value)
        changed["unavailable_reason"] = "STORAGE_FAILURE"
        with self.assertRaises(MODULE.Failure):
            MODULE.complete_payment_backlog(changed)


if __name__ == "__main__":
    unittest.main()
