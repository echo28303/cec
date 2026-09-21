"""Public status-forwarding fixtures, not native payment or CLI acceptance.

Execute the real Run.status/latest and main parser/dispatch/JSON output. Replace
only private run loading/locking, retained process observations and public HTTP.
No wallet, database, process, socket or run directory is created or inspected.
Writer census arithmetic and node JSON construction belong to their own tests.
"""
import contextlib
import copy
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("cec_status_backlog_subject", str(ROOT / "scripts/cec-lab"))
spec = importlib.util.spec_from_loader(loader.name, loader)
LAB = importlib.util.module_from_spec(spec)
with mock.patch.dict(os.environ, {"CEC_LAB_REPOSITORY": str(ROOT)}):
    loader.exec_module(LAB)


def census(state="complete", *, pending=2, final=1, examined=7, reason=None):
    unavailable = state in ("unavailable", "not_applicable")
    return {
        "schema": "cec-local-payment-backlog-v1",
        "scope": "local_retained_cec_payments",
        "state": state,
        "pending_total": pending if state == "complete" else None,
        "final_total": final if state == "complete" else None,
        "pending_observed": None if unavailable else pending,
        "final_observed": None if unavailable else final,
        "examined": None if state == "unavailable" else (0 if state == "not_applicable" else examined),
        "limit": 64,
        "unavailable_reason": reason,
    }


class StatusBacklog(unittest.TestCase):
    def setUp(self):
        # Deliberately stop before private constructor authentication. These
        # public inputs exercise status, not manifest acceptance or provenance.
        self.run = object.__new__(LAB.Run)
        self.run.path = Path("/public-fixture-only/no-run-exists")
        self.run.manifest = {
            "run_id": "PUBLIC-FIXTURE-RUN",
            "config_hash_hex": "c" * 64,
            "profile_id_hex": "f" * 64,
            "mode": "cec",
            "validators": [{"operator_id": name, "api_address": f"127.0.0.1:{41000 + index}"}
                           for index, name in enumerate(["v3", "v1", "v4", "v2"])],
        }
        self.records = [{"operator": operator["operator_id"], "kind": kind, "fixture_active": True}
                        for operator in self.run.manifest["validators"] for kind in ["node", "engine"]]
        self.health = {}
        for index, operator in enumerate(self.run.manifest["validators"]):
            self.health[operator["api_address"]] = {
                "ready": True, "height": index + 10, "durable_sequence": index + 20,
                "config_hash_hex": self.run.manifest["config_hash_hex"],
                "profile_id_hex": self.run.manifest["profile_id_hex"],
                "signing_halted": False, "backlog": index,
                "payment_backlog": census(pending=index + 2, final=3 - index),
            }
        self.processes = self.enterContext(mock.patch.object(self.run, "processes", return_value=self.records))
        self.process_active = self.enterContext(mock.patch.object(
            self.run, "check_process", side_effect=lambda record: record["fixture_active"]))
        self.request = self.enterContext(mock.patch.object(self.run, "public_request", side_effect=self.respond))

    def respond(self, address, body, *, timeout):
        self.assertEqual(body, {"operation": "get_health"})
        self.assertEqual(timeout, 2)
        value = self.health[address]
        if isinstance(value, Exception):
            raise value
        return copy.deepcopy(value)

    def assert_no_network_total(self, status):
        self.assertEqual(set(status), {"schema", "run_id", "config_hash_hex", "ready", "nodes"})
        self.assertEqual(status["schema"], "cec-lab-status-v0")
        self.assertEqual(status["run_id"], self.run.manifest["run_id"])
        self.assertEqual(status["config_hash_hex"], self.run.manifest["config_hash_hex"])
        self.assertEqual([row["operator_id"] for row in status["nodes"]],
                         [row["operator_id"] for row in self.run.manifest["validators"]])

    def test_distinct_per_node_health_and_collector_count_forwarded_exactly(self):
        before = copy.deepcopy(self.health)
        status = self.run.status()
        self.assertTrue(status["ready"])
        self.assert_no_network_total(status)
        for operator, row in zip(self.run.manifest["validators"], status["nodes"]):
            self.assertEqual(set(row), {"operator_id", "processes", "health"})
            self.assertEqual(row["processes"], {"node": True, "engine": True})
            self.assertEqual(row["health"], self.health[operator["api_address"]])
        self.assertEqual(self.request.call_args_list, [mock.call(
            row["api_address"], {"operation": "get_health"}, timeout=2)
            for row in self.run.manifest["validators"]])
        self.assertEqual(self.health, before)

    def test_pending_final_and_checkpointed_observations_remain_distinct(self):
        address = self.run.manifest["validators"][0]["api_address"]
        # These are independent supplied public observations, not a fabricated
        # payment lifecycle. No receipt or checkpoint validity is asserted here.
        for pending, final, height, sequence in [(1, 0, 10, 21), (0, 1, 10, 22), (0, 0, 11, 23)]:
            with self.subTest(pending=pending, final=final, height=height):
                self.health[address].update(payment_backlog=census(pending=pending, final=final, examined=1),
                                            height=height, durable_sequence=sequence, backlog=0)
                status = self.run.status()
                self.assert_no_network_total(status)
                self.assertEqual(status["nodes"][0]["health"], self.health[address])
                self.assertEqual(status["nodes"][0]["health"]["backlog"], 0)

    def test_truncated_zero_prefix_keeps_unknown_totals(self):
        for index, value in enumerate(self.health.values()):
            value["payment_backlog"] = census("truncated", pending=index, final=0, examined=64)
        status = self.run.status()
        self.assert_no_network_total(status)
        for index, row in enumerate(status["nodes"]):
            actual = row["health"]["payment_backlog"]
            self.assertEqual(actual, census("truncated", pending=index, final=0, examined=64))
            self.assertIsNone(actual["pending_total"])
            self.assertIsNone(actual["final_total"])

    def test_unavailable_census_preserves_nulls_reason_and_other_health(self):
        reasons = ["SIGNING_HALTED", "STORAGE_FAILURE", "STORE_INTEGRITY_FAILURE", "SIGNING_HALTED"]
        for value, reason in zip(self.health.values(), reasons):
            value.update(payment_backlog=census("unavailable", reason=reason), signing_halted=reason == "SIGNING_HALTED")
        status = self.run.status()
        self.assertFalse(status["ready"])
        self.assert_no_network_total(status)
        for operator, row in zip(self.run.manifest["validators"], status["nodes"]):
            self.assertEqual(row["health"], self.health[operator["api_address"]])
            for key in ["pending_total", "final_total", "pending_observed", "final_observed", "examined"]:
                self.assertIsNone(row["health"]["payment_backlog"][key])

    def test_stopped_or_missing_process_health_is_unknown_without_request(self):
        # Latest terminal engine observation must win over an older live one.
        self.records.append({"operator": "v3", "kind": "engine", "fixture_active": False})
        self.records[:] = [record for record in self.records if not (record["operator"] == "v1" and record["kind"] == "node")]
        status = self.run.status()
        self.assertFalse(status["ready"])
        self.assert_no_network_total(status)
        self.assertEqual(status["nodes"][0], {"operator_id": "v3", "processes": {"node": True, "engine": False}, "health": None})
        self.assertEqual(status["nodes"][1], {"operator_id": "v1", "processes": {"node": False, "engine": True}, "health": None})
        self.assertEqual(self.request.call_args_list, [mock.call(
            row["api_address"], {"operation": "get_health"}, timeout=2)
            for row in self.run.manifest["validators"][2:]])

    def test_unreachable_node_keeps_unknown_health_and_bounded_error(self):
        address = self.run.manifest["validators"][0]["api_address"]
        self.health[address] = TimeoutError("PUBLIC FIXTURE DETAIL MUST NOT BECOME HEALTH")
        status = self.run.status()
        self.assertFalse(status["ready"])
        self.assert_no_network_total(status)
        self.assertEqual(status["nodes"][0], {"operator_id": "v3", "processes": {"node": True, "engine": True},
                                              "health": None, "health_error": "TimeoutError"})
        self.assertEqual(self.request.call_count, 4)
        self.assertNotIn("PUBLIC FIXTURE DETAIL", json.dumps(status))

    def test_bft_not_applicable_does_not_invent_native_pending_total(self):
        self.run.manifest["mode"] = "bft-control"
        expected = census("not_applicable", reason="BFT_CONTROL_NO_CEC_FAST_PATH")
        for value in self.health.values():
            value["payment_backlog"] = copy.deepcopy(expected)
        status = self.run.status()
        self.assert_no_network_total(status)
        for index, row in enumerate(status["nodes"]):
            self.assertEqual(row["health"]["payment_backlog"], expected)
            self.assertEqual(row["health"]["backlog"], index)

    def test_actual_status_dispatch_serializes_each_availability_state(self):
        for state in ["complete", "truncated", "unavailable", "not_applicable", "stopped", "unreachable"]:
            with self.subTest(state=state):
                self.run.manifest["mode"] = "bft-control" if state == "not_applicable" else "cec"
                for record in self.records:
                    record["fixture_active"] = state != "stopped"
                for value in self.health.values():
                    value["payment_backlog"] = census(
                        state if state not in ("stopped", "unreachable") else "complete",
                        examined=64 if state == "truncated" else 7,
                        reason={"unavailable": "STORAGE_FAILURE", "not_applicable": "BFT_CONTROL_NO_CEC_FAST_PATH"}.get(state))
                address = self.run.manifest["validators"][0]["api_address"]
                if state == "unreachable":
                    self.health[address] = OSError("PUBLIC FIXTURE UNREACHABLE")
                expected = self.run.status()
                self.request.reset_mock()
                stdout, stderr = io.StringIO(), io.StringIO()
                previous_umask = os.umask(0o077)
                try:
                    with mock.patch.object(LAB, "Run", return_value=self.run) as construct, \
                            mock.patch.object(self.run, "lock", return_value=contextlib.nullcontext()) as lock, \
                            mock.patch.object(sys, "argv", ["cec-lab", "status", "--run-dir", str(self.run.path)]), \
                            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        exit_code = LAB.main()
                finally:
                    os.umask(previous_umask)
                self.assertEqual(exit_code, 0)
                self.assertEqual(stderr.getvalue(), "")
                self.assertEqual(len(stdout.getvalue().splitlines()), 1)
                self.assertEqual(json.loads(stdout.getvalue()), expected)
                self.assert_no_network_total(json.loads(stdout.getvalue()))
                construct.assert_called_once_with(self.run.path)
                lock.assert_called_once_with(False)
                self.assertEqual(self.request.call_count, 0 if state == "stopped" else 4)


if __name__ == "__main__":
    unittest.main()
