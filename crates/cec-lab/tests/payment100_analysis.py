"""Missing evidence, observation population and privacy boundaries."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("cec_payment100_analysis", ROOT / "scripts/cec_payment100_analysis.py")
ANALYSIS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ANALYSIS)


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def event(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def process(pid, role, now, user, validator=None, registered=True):
    return {"identity": {"pid": pid, "start_ticks": 17}, "role": role, "validator": validator,
            "registered": registered, "monotonic_ns": now, "user_ticks": user, "system_ticks": 2,
            "waited_child_user_ticks": 3, "waited_child_system_ticks": 1,
            "minor_faults": 8, "major_faults": 0, "voluntary_context_switches": 10,
            "nonvoluntary_context_switches": 3, "rss_bytes": pid * 1024,
            "rss_highwater_bytes": pid * 2048, "threads": 2,
            "io": {"rchar": user, "wchar": 5, "read_bytes": 1024, "write_bytes": 2048}}


class Stages(unittest.TestCase):
    def test_out_of_order_missing_and_invalid_span(self):
        rows = [{"stage": "native_proof_complete", "ts_ns": 90},
                {"stage": "native_proof_started", "ts_ns": 30},
                {"stage": "wallet_unlock_open", "phase": "end", "duration_ns": 7}]
        stages = ANALYSIS.stage_spans(rows)
        self.assertEqual(stages["native_proof"], 60)
        self.assertEqual(stages["wallet_unlock_open"], 7)
        self.assertIsNone(stages["native_authorization"])
        self.assertIsNone(ANALYSIS.stage_spans([{"stage": "native_proof_started", "ts_ns": 9},
                                              {"stage": "native_proof_complete", "ts_ns": 1}])["native_proof"])

    def test_decryption_classes_are_exclusive(self):
        rows = [{"stage": "note_trial_decrypt", "duration_ns": duration, "matches": match, "duplicates": duplicate}
                for duration, match, duplicate in ((8, 1, 0), (9, 1, 1), (11, 0, 0), (None, 0, 0))]
        groups = ANALYSIS.decryption(rows)
        self.assertEqual(groups["matched_new"]["observed_duration_ns"], 8)
        self.assertEqual(groups["matched_duplicate"]["observed_duration_ns"], 9)
        self.assertEqual(groups["missed"]["attempts"], 2)
        self.assertEqual(groups["missed"]["missing_durations"], 1)

    def test_quorum_uses_real_vote_field_not_reply_count(self):
        context = {"sample": 1, "validator_index": 0, "stage": "RESERVE", "attempt": 1, "quorum": 3}
        rows = [dict(context, origin="COLLECTOR", outcome="STARTED", ts_ns=10, verified_votes=0)]
        rows.extend(dict(context, origin="REMOTE", outcome="SUCCESS", peer_index=i, ts_ns=20 + i, verified_votes=1) for i in range(4))
        partial = ANALYSIS.collector_spans(rows)[0]
        self.assertEqual(partial["first_response_ns"], 10)
        self.assertIsNone(partial["quorum_ns"])
        rows.append(dict(context, origin="COLLECTOR", outcome="SUCCESS", ts_ns=50, verified_votes=3))
        self.assertEqual(ANALYSIS.collector_spans(list(reversed(rows)))[0]["quorum_ns"], 40)

    def test_header_nanoseconds_and_clock_boundaries(self):
        self.assertEqual(ANALYSIS.header_time_ns("1970-01-01T00:00:01.123456789Z"), 1_123_456_789)
        self.assertEqual(ANALYSIS.header_time_ns("1970-01-01T00:00:01Z"), 1_000_000_000)
        self.assertIsNone(ANALYSIS.header_time_ns("not a timestamp"))

    def test_header_genesis_boundary_excluded_from_steady_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            put(base / "network-verification.json", {"height": 3, "evidence": "evidence/verify"})
            put(base / "network/engine-genesis.json", {"genesis_time": "1970-01-01T00:00:01Z"})
            for height, second in ((1, 1), (2, 115), (3, 130)):
                put(base / f"network/evidence/verify/operator/block-{height}.json",
                    {"block": {"header": {"height": str(height), "time": f"1970-01-01T00:{second // 60:02}:{second % 60:02}Z"}, "data": {"txs": None}}})
            result = ANALYSIS.native_headers(base, {"validators": [{"operator_id": "operator"}]})
            self.assertTrue(result["height_one_time_equals_genesis_time"])
            self.assertEqual(result["genesis_boundary_interval_ns"], 114_000_000_000)
            self.assertEqual(result["header_intervals_ns"]["n"], 2)
            self.assertEqual(result["steady_header_intervals_ns"]["n"], 1)
            self.assertEqual(result["steady_header_intervals_ns"]["median_ns"], 15_000_000_000)

    def test_coordinator_queue_and_sink_tail_coverage(self):
        rows = [{"sample": 1, "attempt": 1, "stage": "receiver_worker_start", "ts_ns": 30},
                {"sample": 1, "attempt": 1, "stage": "receiver_processing_scheduled", "ts_ns": 20, "due_ns": 17}]
        result = ANALYSIS.coordinator_spans(rows)[0]
        self.assertEqual(result["scheduler_delay_ns"], 3)
        self.assertEqual(result["worker_queue_ns"], 10)
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            put(base / "analysis-staging/bench-sink-metrics-during.json", {"nodes": [
                {"validator_index": 0, "available": True, "sink": {"enabled": True, "complete": True,
                    "last_sequence": 3, "events_written": 3, "event_failures": 0, "write_failures": 0, "lock_losses": 0}}]})
            unchanged = {0: {"last_sequence": 3, "event_count": 3, "sequence_contiguous": True}}
            self.assertTrue(ANALYSIS.sink_coverage(base, unchanged)["validators"][0]["authenticated_check_covers_final_file_tail"])
            later = {0: {"last_sequence": 4, "event_count": 4, "sequence_contiguous": True}}
            self.assertFalse(ANALYSIS.sink_coverage(base, later)["validators"][0]["authenticated_check_covers_final_file_tail"])


class Integrated(unittest.TestCase):
    def fixture(self, base):
        private = "PRIVATE_MAPPING_NEVER_EXPORTED_1234"
        manifest = {"validators": [{"operator_id": private}]}
        put(base / "network/manifest.json", manifest)
        ledger = [{"sample": 1, "tx_id_hex": private, "sender_address": private,
                   "receiver_address": private, "worker_start_ns": 120, "spendable": True,
                   "receipt_verified": True, "admission_reported": True,
                   "spendable_observed_ns": 280, "receipt_observed_ns": 240,
                   "checkpoint_height_verified": 1},
                  {"sample": 2, "worker_start_ns": None, "spendable": False, "receipt_verified": False}]
        put(base / "private-ledger.json", ledger)
        batch = {"offered_ns": 100, "end_ns": 400,
                 "before": {"sample_index": 0}, "after": {"sample_index": 1}}
        put(base / "batch.json", batch)
        snapshots = []
        for now, user in ((100, 10), (400, 20)):
            snapshots.append({"monotonic_ns": now, "processes": [process(1, "benchmark", now, user),
                process(2, "validator", now, user, private), process(3, "verifier", now, user, private, False)],
                "simultaneous_sum_rss_bytes": 6 * 1024, "process_count": 3, "thread_count": 6,
                "network": {"lo_tx_bytes": user * 100, "lo_rx_bytes": user * 100}})
        # A larger postrun sample must not contaminate measured memory peaks.
        snapshots.append(dict(snapshots[-1], monotonic_ns=500, simultaneous_sum_rss_bytes=10_000_000))
        put(base / "resources.json", {"samples": snapshots, "ticks_per_second": 100})
        commands = []
        for role, start, end, is_spendable in (("sender", 120, 180, False),
                                              ("receiver", 220, 250, False), ("receiver", 260, 280, True)):
            directory = base / "commands" / f"{role}-{start}"
            rows = [{"stage": "process_resource_usage", "waited_children_user_cpu_ns": 2,
                     "waited_children_system_cpu_ns": 1, "io": {"rchar": 7, "read_bytes": 11}}]
            if role == "sender":
                rows += [{"stage": "native_proof_started", "ts_ns": 130},
                         {"stage": "native_proof_complete", "ts_ns": 150},
                         {"stage": "submit_request_complete", "ts_ns": 170}]
            else:
                rows += [{"stage": "recipient_verification_complete", "ts_ns": end - 1},
                         {"stage": "note_trial_decrypt", "ts_ns": start + 2, "duration_ns": 5,
                          "matches": 1, "duplicates": 0, "tx_id_hex": private}]
            event(directory / "wallet.jsonl", rows)
            commands.append({"role": role, "sample": 1, "start_ns": start, "end_ns": end,
                             "exit_code": 0, "timed_out": False, "directory": str(directory),
                             "inclusive_user_cpu_ns": 8, "inclusive_system_cpu_ns": 3,
                             "max_rss_bytes": 4096, "minor_faults": 4, "major_faults": 0,
                             "voluntary_context_switches": 2, "involuntary_context_switches": 1,
                             "value": {"receipt_independently_verified": role == "receiver",
                                       "received_spendable": is_spendable, "tx_id_hex": private}})
        put(base / "commands.json", commands)
        event(base / "node-events" / (private + ".jsonl"), [
            {"tx_id_hex": private, "monotonic_ns": 200, "stage": "RECEIPT_RETENTION", "outcome": "SUCCESS"}])
        return private

    def test_analysis_populations_resources_and_privacy(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            private = self.fixture(base)
            result = ANALYSIS.analyze(base)
            self.assertNotIn(private, json.dumps(result))
            self.assertNotIn(str(base), json.dumps(result))
            self.assertNotIn('"pid"', json.dumps(result))
            self.assertEqual(result["receiver_decrypt_event_population"]["matched_new"]["attempts"], 2)
            self.assertEqual(result["receiver_payment_populations"]["first_new_match_duration_ns_receipt_verified_population"]["n"], 1)
            sample = result["samples"][0]
            self.assertEqual(sample["first_independently_receipt_verified_command_ns"], 30)
            self.assertEqual(sample["first_spendable_command_ns"], 20)
            self.assertEqual(sample["all_receiver_attempts_observed_elapsed_ns"], 50)
            self.assertEqual(sample["all_receiver_attempts_inclusive_cli_cpu_ns"], 22)
            self.assertEqual(result["measured_resources"]["sampled_peak_simultaneous_sum_rss_bytes"], 6 * 1024)
            self.assertEqual(result["completion_and_background_windows"]["measured_end_after_last_spendable_ns"], 120)
            self.assertEqual(result["native_headers"]["classification"], "unavailable")
            helper = next(p for p in result["measured_resources"]["processes"] if p["role"] == "verifier")
            self.assertFalse(helper["cpu_additive"])
            benchmark = next(p for p in result["measured_resources"]["processes"] if p["role"] == "benchmark")
            self.assertFalse(benchmark["waited_children_cpu_additive"])
            ANALYSIS.write_analysis(base)
            self.assertEqual((base / "postrun-analysis-staging/analysis.json").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                ANALYSIS.write_analysis(base)

    def test_incomplete_run_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "POSTRUN_INPUTS_MISSING"):
                ANALYSIS.analyze(Path(temp))

    def test_zero_completed_payments_and_disjoint_sidecar(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            self.fixture(base)
            ledger = json.loads((base / "private-ledger.json").read_text())
            for row in ledger:
                row.update(spendable=False, receipt_verified=False, admission_reported=False)
                row.pop("spendable_observed_ns", None)
            put(base / "private-ledger.json", ledger)
            put(base / "commands/metrics-sink-drain/command.json", {"start_ns": 300, "end_ns": 350,
                "inclusive_user_cpu_ns": 17, "inclusive_system_cpu_ns": 3})
            result = ANALYSIS.analyze(base)
            self.assertEqual(result["milestones"]["spendable_observed"]["completed"], 0)
            self.assertEqual(result["milestones"]["spendable_observed"]["finite_batch_completed_per_second"], 0)
            self.assertIsNone(result["milestones"]["spendable_observed"]["completed_through_last_event_per_second"])
            self.assertEqual(result["completion_window_resources"]["classification"], "unavailable")
            self.assertEqual(result["measured_cpu_accounting"]["sidecar_commands"][0]["inclusive_user_cpu_ns"], 17)
            self.assertIn("0.000000", ANALYSIS.render_report(result))
            result["milestones"]["spendable_observed"]["finite_batch_completed_per_second"] = None
            self.assertIn("| spendable_observed | 0 | 2 | null |", ANALYSIS.render_report(result))


if __name__ == "__main__":
    unittest.main()
