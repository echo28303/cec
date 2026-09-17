#!/usr/bin/env python3
"""Bounded public synthetic oracle/deadline tests; no process or network."""
import base64
import importlib.util
import os
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("publication_tested", HERE / "publication_availability.py")
tested = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tested)
TX = "ab" * 32


def success(kind="payment", tx=TX, raw=b"public-synthetic-artifact"):
    return {"ok": True, "code": None,
            "data": {"tx_id_hex": tx, "kind": kind, "artifact_b64": base64.b64encode(raw).decode()}}


class Tests(unittest.TestCase):
    def setUp(self):
        self.no_process = patch("subprocess.Popen", side_effect=AssertionError("NO_PROCESS_IN_PURE_TEST"))
        self.no_process.start()
        self.no_network = patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("NO_NETWORK_IN_PURE_TEST"))
        self.no_network.start()

    def tearDown(self):
        self.no_network.stop()
        self.no_process.stop()

    def test_exact_artifact_and_expected_absence(self):
        self.assertEqual(tested.artifact_response(success(), TX, "payment"), b"public-synthetic-artifact")
        self.assertIsNone(tested.artifact_response({"ok": False, "code": "NOT_FOUND", "data": None}, TX, "receipt"))

    def test_wrong_id_kind_or_false_success_rejected(self):
        for value in [success(tx="cd"*32), success(kind="receipt"), {"ok": 1, "data": {}},
                      {"ok": True, "code": "NOT_FOUND", "data": {}}, [], None]:
            with self.subTest(value=value), self.assertRaises(tested.PublicationFailure):
                tested.artifact_response(value, TX, "payment")

    def test_unexpected_remote_errors_fail_instead_of_polling(self):
        for code in ["BUSY", "UNAVAILABLE", "STORAGE_FAILURE", "NOT_READY"]:
            with self.subTest(code=code), self.assertRaises(tested.PublicationFailure):
                tested.artifact_response({"ok": False, "code": code, "data": None}, TX, "payment")
        with self.assertRaises(tested.PublicationFailure):
            tested.artifact_response({"ok": False, "code": "NOT_FOUND", "data": {}}, TX, "payment")

    def test_noncanonical_invalid_empty_or_oversized_base64(self):
        for text in ["aR==", "aQ==\n", "@bad", "", "A" * (tested.MAX_RESPONSE+1)]:
            value = success()
            value["data"]["artifact_b64"] = text
            with self.subTest(text=text[:10]), self.assertRaises(tested.PublicationFailure):
                tested.artifact_response(value, TX, "payment")

    def test_absolute_work_deadline_cannot_be_extended_by_new_phase(self):
        now = [10.0]
        budget = tested.Budget(lambda: now[0])
        budget.enter(120)
        self.assertEqual(budget.remaining(), 120)
        now[0] = 130.0
        with self.assertRaisesRegex(tested.PublicationFailure, "PHASE_DEADLINE"):
            budget.remaining()
        now[0] = 480.0
        with self.assertRaisesRegex(tested.PublicationFailure, "INSUFFICIENT"):
            budget.enter(90)
        budget.enter(60)
        self.assertEqual(budget.work_until, 545)

    def test_phase_size_and_exact_deadline_rejected(self):
        now = [1.0]
        budget = tested.Budget(lambda: now[0])
        for seconds in [0, -1, 196]:
            with self.assertRaises(tested.PublicationFailure):
                budget.enter(seconds)
        budget.enter(60)
        now[0] = 61.0
        with self.assertRaises(tested.PublicationFailure):
            budget.remaining()

    def observer(self, directory, behavior):
        from types import SimpleNamespace
        experiment = object.__new__(tested.Experiment)
        experiment.run = SimpleNamespace(manifest={"validators": [{"operator_id": f"v{i:03}"} for i in range(4)]})
        experiment.directory = directory
        experiment.budget = SimpleNamespace(remaining=lambda: 1.0)
        experiment.cold = SimpleNamespace(write_new=lambda path, raw: path.write_bytes(raw))
        experiment.api_count = 0
        experiment.api_bytes = 0
        experiment.call_log = []

        def call(operator, tx, kind):
            experiment.api_count += 1
            experiment.call_log.append((operator["operator_id"], tx, kind))
            return behavior(experiment.api_count, operator["operator_id"], kind)

        experiment.call_artifact = call
        return experiment

    def scratch(self):
        root = tested.ROOT / ".local"
        root.mkdir(mode=0o700, exist_ok=True)
        return tempfile.TemporaryDirectory(prefix="publication-public-unit-", dir=root)

    def test_complete_observation_requires_all_twelve_artifacts_and_four_absences(self):
        with self.scratch() as temporary:
            e = self.observer(Path(temporary), lambda _i, node, kind: None if kind == "receipt" else f"{node}/{kind}".encode())
            result = e.observe(TX)
            self.assertEqual((result["artifacts"], result["calls"], result["rounds"]), (12, 16, 1))
            self.assertTrue(result["receipt_absent_on_all_four"])
            self.assertEqual({kind for _, _, kind in e.call_log}, set(tested.KINDS))
            self.assertEqual(len(list(Path(temporary).glob("api-*.bin"))), 12)

    def test_even_one_receipt_invalidates_pre_pc_oracle(self):
        with self.scratch() as temporary:
            e = self.observer(Path(temporary), lambda _i, _node, _kind: b"public-fixed-artifact")
            with self.assertRaisesRegex(tested.PublicationFailure, "UNEXPECTED_COMPLETE_RECEIPT"):
                e.observe(TX)
            self.assertEqual(e.api_count, 4)

    def test_changed_retained_artifact_cannot_be_hidden_by_retry(self):
        with self.scratch() as temporary:
            def behavior(index, node, kind):
                if kind == "receipt" or (index <= 16 and node == "v003"):
                    return None
                return b"original" if index <= 16 else b"changed"
            e = self.observer(Path(temporary), behavior)
            with patch.object(tested.time, "sleep"), self.assertRaisesRegex(tested.PublicationFailure, "RETAINED_ARTIFACT_CHANGED"):
                e.observe(TX)
            self.assertEqual((Path(temporary) / "api-v000-payment.bin").read_bytes(), b"original")

    def test_retained_artifact_disappearance_is_not_accumulated_into_success(self):
        with self.scratch() as temporary:
            def behavior(index, node, kind):
                if kind == "receipt" or (index <= 16 and node == "v003") or index == 17:
                    return None
                return b"fixed-public-artifact"
            e = self.observer(Path(temporary), behavior)
            with patch.object(tested.time, "sleep"), self.assertRaisesRegex(tested.PublicationFailure, "DISAPPEARED"):
                e.observe(TX)
            self.assertEqual(e.api_count, 17)

    def test_malformed_raw_http_response_is_retained_before_decoding(self):
        from types import SimpleNamespace
        with self.scratch() as temporary:
            e = self.observer(Path(temporary), lambda *_: None)
            raw = b'{"ok": invalid-public-synthetic-json'
            e.run.lab = SimpleNamespace(OPENER=SimpleNamespace(open=lambda *_args, **_kwargs: io.BytesIO(raw)))
            e.cold.encoded = lambda value: json.dumps(value).encode()
            e.cold.pairs = dict
            with self.assertRaises(json.JSONDecodeError):
                tested.Experiment.call_artifact(e, {"operator_id": "v000", "api_address": "127.0.0.1:1"}, TX, "payment")
            self.assertEqual((Path(temporary) / "api-response-0001.raw").read_bytes(), raw)

    def test_missing_artifacts_hit_original_finite_poll_bound(self):
        with self.scratch() as temporary:
            e = self.observer(Path(temporary), lambda _i, _node, _kind: None)
            with patch.object(tested.time, "sleep"), self.assertRaisesRegex(tested.PublicationFailure, "POLL_LIMIT"):
                e.observe(TX)
            self.assertEqual(e.api_count, tested.MAX_CALLS)

    def test_request_count_limit_precedes_network(self):
        e = object.__new__(tested.Experiment)
        e.api_count = tested.MAX_CALLS
        with self.assertRaisesRegex(tested.PublicationFailure, "REQUEST_COUNT_BOUND"):
            e.call_artifact({}, TX, "payment")

    def test_helper_worker_mismatch_precedes_process(self):
        e = object.__new__(tested.Experiment)
        with self.assertRaisesRegex(tested.PublicationFailure, "ONE_HELPER_RAYON"):
            e.command(["/unused"], Path("unused"), 30, workers=2)

    def test_foreign_process_record_refuses_before_any_stop(self):
        from contextlib import nullcontext
        from types import SimpleNamespace
        e = object.__new__(tested.Experiment)
        rows = [{"boot_id": "public-test-boot", "pid": 100+i, "start_ticks": "1"} for i in range(8)]
        cleanup = Mock()
        e.owned = SimpleNamespace(children=[(SimpleNamespace(poll=lambda: None), row) for row in rows], cleanup=cleanup)
        e.run = SimpleNamespace(lock=nullcontext, check_process=lambda _row: True,
                                processes=lambda: rows + [{"boot_id": "public-test-boot", "pid": 999, "start_ticks": "2"}])
        with self.assertRaisesRegex(tested.PublicationFailure, "EXACT_OWNED_N4"):
            e.stop()
        cleanup.assert_not_called()
        e.run.processes = lambda: rows
        e.require_exact_owned_live_records()

    def test_requested_properties_do_not_replace_effective_kernel_limits(self):
        unit = "cec-publication-network-public-unit.service"
        group = "/user.slice/public/" + unit
        props = {"Id": unit, "MainPID": "7", "ActiveState": "active", "ControlGroup": group,
                 "RuntimeMaxUSec": "9min", "TimeoutStopUSec": "40s", "KillMode": "mixed", "SendSIGKILL": "yes"}
        kernel = {"cpu_max": "1200000 100000", "memory_max": str(32*1024**3), "pids_max": "256"}
        tested.validate_service(props, kernel, 7, unit, group, list(range(12)))
        for field, wrong in [("cpu_max", "max 100000"), ("cpu_max", "1300000 100000"),
                             ("memory_max", "max"), ("pids_max", "max")]:
            with self.subTest(field=field, wrong=wrong), self.assertRaises(tested.PublicationFailure):
                tested.validate_service(props, {**kernel, field: wrong}, 7, unit, group, list(range(12)))
        for field, wrong in [("MainPID", "8"), ("RuntimeMaxUSec", "infinity"),
                             ("TimeoutStopUSec", "90s"), ("KillMode", "process"), ("SendSIGKILL", "no")]:
            with self.subTest(field=field), self.assertRaises(tested.PublicationFailure):
                tested.validate_service({**props, field: wrong}, kernel, 7, unit, group, list(range(12)))


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
