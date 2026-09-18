#!/usr/bin/env python3
"""Synthetic diagnostic-boundary tests; no CEC process, socket or private run.

Execute only in the reviewed RAM-only component wrapper. These tests import
hash-pinned public source and use in-memory responses and an artificial clock.
They provide no native propagation, cryptographic or acceptance-gate evidence.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
DIAGNOSTIC_SHA = "de9619c2b1fc50f3896330b5ea2f3b3e5366384f740ed794c0166202d9464452"


def load(name, relative, expected):
    path = ROOT / relative
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise RuntimeError("PUBLIC_COMPONENT_SOURCE_PIN")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


D = load("publication_diagnostic_component", "crates/cec-lab/tests/ironwood_publication_conflict_diagnostic.py", DIAGNOSTIC_SHA)
A = load("publication_diagnostic_original_adapter", D.ADAPTER, D.ADAPTER_SHA)
B = load("publication_diagnostic_original_oracle", D.ORIGINAL, D.ORIGINAL_SHA)
CONTEXT = {"run_id": "1" * 32, "mode": "cec", "config_hash_hex": "2" * 64, "profile_id_hex": "3" * 64}
OPERATORS = [{"operator_id": f"v{i:03}", "api_address": f"127.0.0.1:{31000 + i}",
              "engine_node_id": str(i) * 40} for i in range(4)]
TX = "4" * 64


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def envelope(data):
    return {"ok": True, "code": None, "data": data}


def health():
    return envelope({**{k: 0 for k in D.HEALTH_INTS}, "ready": True, "signing_halted": False,
                     "state_hash_hex": "5" * 64, "config_hash_hex": CONTEXT["config_hash_hex"],
                     "profile_id_hex": CONTEXT["profile_id_hex"]})


def metrics(operator):
    return envelope({**{k: 0 for k in D.COUNTERS}, **{k: {"samples": 0, "p50_us": None,
        "p95_us": None, "p99_us": None} for k in D.PHASES},
        "transport": {"logical_frame_bytes_sent": 17, "logical_frame_bytes_received": 19,
                      "rejected": 0, "scope": D.TRANSPORT_SCOPE},
        "storage": {"context": {**CONTEXT, "native_engine_node_id": operator["engine_node_id"]}}})


def artifact(kind, present=True):
    if not present:
        return {"ok": False, "code": "NOT_FOUND", "data": None}
    raw = ("synthetic-" + kind).encode()
    return envelope({"tx_id_hex": TX, "kind": kind, "artifact_b64": base64.b64encode(raw).decode()})


class Clock:
    def __init__(self):
        self.value = 100.0
        self.sleeps = []

    def __call__(self):
        return self.value

    def sleep(self, seconds):
        if seconds < 0:
            raise AssertionError("NEGATIVE_SYNTHETIC_SLEEP")
        self.sleeps.append(seconds)
        self.value += seconds


class Cold:
    class BackupFailure(Exception):
        pass

    def __init__(self):
        self.files = {}
        self.reads = []

    encoded = staticmethod(encoded)
    pairs = staticmethod(D.pairs)

    def write_new(self, path, raw):
        if path.name in self.files:
            raise AssertionError("SYNTHETIC_WRITE_WOULD_REPLACE_EVIDENCE")
        self.files[path.name] = raw

    def read(self, path, maximum):
        self.reads.append((path, maximum))
        if maximum != 64 or path.name != "metrics-token":
            raise AssertionError("UNEXPECTED_SYNTHETIC_PRIVATE_READ")
        return b"a" * 64


class Response:
    def __init__(self, raw):
        self.raw = raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, maximum):
        return self.raw[:maximum]


class Opener:
    def __init__(self, clock, *, early_complete=False, receipt=False):
        self.clock = clock
        self.early_complete, self.receipt = early_complete, receipt
        self.artifact_calls = 0
        self.requests = []
        self.override = None

    def open(self, request, timeout):
        body = json.loads(request.data)
        operator = next(v for v in OPERATORS if v["api_address"] in request.full_url)
        self.clock.value += 0.001
        self.requests.append({"body": body, "timeout": timeout, "authorization": request.get_header("Authorization")})
        if self.override is not None:
            raw = self.override(body, operator)
            if raw is not None:
                return Response(raw)
        operation = body["operation"]
        if operation == "get_health":
            value = health()
        elif operation == "get_metrics":
            value = metrics(operator)
        elif operation == "get_artifact":
            self.artifact_calls += 1
            kind = body["kind"]
            present = self.receipt if kind == "receipt" else self.early_complete or self.artifact_calls > 480 or kind == "payment"
            value = artifact(kind, present)
        else:
            raise AssertionError("DIAGNOSTIC_ATTEMPTED_MUTATING_OPERATION")
        return Response(encoded(value))


def experiment(*, early_complete=False, receipt=False, remaining=60):
    clock = Clock()
    def left():
        value = budget.phase_until - clock()
        if value <= 0:
            raise RuntimeError("SYNTHETIC_ORIGINAL_PHASE_DEADLINE")
        return value
    budget = types.SimpleNamespace(clock=clock, work_until=635.0, phase_until=clock() + remaining, remaining=left)
    parent = A.experiment_class(B, types.SimpleNamespace(), budget)
    cls = D.diagnostic_class(parent, B)
    value = cls.__new__(cls)
    value.budget, value.cold = budget, Cold()
    value.directory = Path("/synthetic-publication-diagnostic-only")
    opener = Opener(clock, early_complete=early_complete, receipt=receipt)
    value.run = types.SimpleNamespace(path=Path("/synthetic-run-only"), manifest_hash="6" * 64,
        manifest={**CONTEXT, "validators": OPERATORS}, lab=types.SimpleNamespace(OPENER=opener))
    value.api_count = value.api_bytes = 0
    return value, clock, opener


class DiagnosticBoundaries(unittest.TestCase):
    def test_configure_keeps_original_main_case_stages_and_pins(self):
        module = load("diagnostic_configure_only", D.ADAPTER, D.ADAPTER_SHA)
        functions = {k: getattr(module, k) for k in ("main", "execute_case", "validate_run", "service_limits", "validate_disk_floor")}
        sources = module.SOURCE_PINS.copy()
        stages = module.STAGES
        configured = D.configure(module)
        self.assertIs(configured, module)
        self.assertEqual(module.SELF, D.SELF)
        self.assertEqual(module.SOURCE_PINS, {**sources, D.ADAPTER: D.ADAPTER_SHA})
        self.assertEqual(module.INITIALIZATION, D.INITIALIZATION)
        self.assertEqual(module.STAGES, stages)
        self.assertEqual((module.WORK_SECONDS, module.WHOLE_SECONDS), (535, 600))
        for key, function in functions.items():
            self.assertIs(getattr(module, key), function)
        with self.assertRaisesRegex(D.Failure, "EXACT_ORIGINAL_DIAGNOSTIC_SEAM"):
            D.configure(module)

    def test_wrapper_clock_can_only_move_initial_start_earlier(self):
        clock = Clock()
        clock.value = 104
        anchored = D.AnchoredClock(100, clock)
        self.assertEqual(anchored.monotonic(), 100)
        self.assertEqual(anchored.monotonic(), 104)
        clock.value = 111
        self.assertEqual(anchored.monotonic(), 111)

    def test_inherited_start_stop_and_artifact_oracle_are_unchanged(self):
        value, _, _ = experiment()
        for name in ("start", "stop", "request", "call_artifact", "spawn", "command", "require_exact_owned_live_records"):
            self.assertIs(getattr(type(value), name), getattr(B.Experiment, name))

    def test_original_480_failure_survives_all_twelve_later_complete_rounds(self):
        value, clock, opener = experiment()
        deadline = value.budget.phase_until
        with patch.object(D.time, "sleep", clock.sleep), self.assertRaisesRegex(B.PublicationFailure, "PUBLICATION_PROPAGATION_POLL_LIMIT"):
            value.observe(TX)
        report = value.diagnostic
        self.assertEqual(value.api_count, 480)
        self.assertEqual(report["original"]["artifact_calls"], 480)
        self.assertEqual(report["original"]["status"], "FAIL")
        self.assertTrue(report["original_failure_preserved"])
        self.assertEqual(report["downstream_case_result"], "ORIGINAL_FAILURE_REMAINS_FAIL")
        self.assertEqual(report["counts"]["attempts"], 304)
        self.assertEqual(report["counts"]["http_attempts"], 304)
        self.assertEqual(report["counts"]["artifact_attempts"], 192)
        self.assertEqual(report["counts"]["metadata_attempts"], 112)
        self.assertEqual(len(report["later_rounds"]), 12)
        self.assertTrue(all(r["status"] == "OBSERVED" and r["observed_nonreceipt_present"] == 12
                            and not r["receipt_present"] for r in report["later_rounds"]))
        self.assertEqual(value.budget.phase_until, deadline)
        self.assertLess(clock(), deadline)
        self.assertEqual(len([n for n in value.cold.files if n.startswith("api-response-")]), 960)
        self.assertIn("api-response-0480.raw", value.cold.files)
        self.assertNotIn("api-response-0481.raw", value.cold.files)
        self.assertEqual(opener.artifact_calls, 672)
        self.assertTrue(report["original_artifact_counters_unchanged"])

    def test_actual_original_success_has_only_before_after_metadata(self):
        value, clock, opener = experiment(early_complete=True)
        with patch.object(D.time, "sleep", clock.sleep):
            result = value.observe(TX)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["calls"], value.api_count)
        self.assertEqual(value.api_count, 16)
        self.assertEqual(value.diagnostic["counts"]["attempts"], 16)
        self.assertEqual(value.diagnostic["counts"]["artifact_attempts"], 0)
        self.assertEqual(value.diagnostic["later_rounds"], [])
        self.assertFalse(value.diagnostic["original_failure_preserved"])
        self.assertEqual(opener.artifact_calls, 16)

    def test_later_slots_are_clipped_without_renewing_phase_deadline(self):
        value, clock, _ = experiment(remaining=15)
        deadline = value.budget.phase_until
        with patch.object(D.time, "sleep", clock.sleep), self.assertRaises(B.PublicationFailure):
            value.observe(TX)
        rows = value.diagnostic["later_rounds"]
        self.assertEqual(len(rows), 12)
        self.assertGreater(sum(r["status"] == "OBSERVED" for r in rows), 0)
        self.assertGreater(sum(r["status"] == "NOT_RUN" for r in rows), 0)
        self.assertLess(value.diagnostic["counts"]["artifact_attempts"], 192)
        self.assertEqual(value.budget.phase_until, deadline)
        self.assertLess(clock(), deadline)

    def test_original_unexpected_receipt_skips_post_failure_diagnostics(self):
        value, clock, _ = experiment(receipt=True)
        with patch.object(D.time, "sleep", clock.sleep), self.assertRaisesRegex(B.PublicationFailure, "UNEXPECTED_COMPLETE_RECEIPT"):
            value.observe(TX)
        self.assertEqual(value.api_count, 4)
        self.assertEqual(value.diagnostic["counts"]["attempts"], 8)
        self.assertEqual(value.diagnostic["later_rounds"], [])
        self.assertEqual(value.diagnostic["later_skip_reason"], "NON_POLL_LIMIT_FAILURE_REQUIRES_IMMEDIATE_CLEANUP")

    def test_metrics_tokens_go_only_to_authenticated_requests_not_evidence(self):
        value, clock, opener = experiment(early_complete=True)
        with patch.object(D.time, "sleep", clock.sleep):
            value.observe(TX)
        for row in opener.requests:
            expected = "Bearer " + "a" * 64 if row["body"]["operation"] == "get_metrics" else None
            self.assertEqual(row["authorization"], expected)
        self.assertEqual(len(value.cold.reads), 8)
        self.assertTrue(all(bound == 64 and path.name == "metrics-token" for path, bound in value.cold.reads))
        for raw in value.cold.files.values():
            self.assertNotIn(b"a" * 64, raw)
            self.assertNotIn(b"Bearer", raw)
            self.assertNotIn(b"Authorization", raw)

    def test_arbitrary_response_fields_are_not_retained(self):
        value, clock, opener = experiment(early_complete=True)
        def extra(body, _operator):
            if body["operation"] == "get_health":
                response = health()
                response["data"]["untrusted_text"] = "TOKEN_ECHO_SENTINEL"
                return encoded(response)
            return None
        opener.override = extra
        with patch.object(D.time, "sleep", clock.sleep):
            value.observe(TX)
        self.assertTrue(all(b"TOKEN_ECHO_SENTINEL" not in raw for raw in value.cold.files.values()))

    def test_oversized_diagnostic_response_is_bounded_and_counted_unavailable(self):
        value, clock, opener = experiment(early_complete=True)
        opener.override = lambda body, _operator: b"x" * 70000 if body["operation"] == "get_health" else None
        with patch.object(D.time, "sleep", clock.sleep):
            value.observe(TX)
        rows = [r for r in value.diagnostic["requests"] if r["operation"] == "get_health"]
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(r["outcome"] == "UNAVAILABLE" and r["response_bytes"] == 65537
                            and r["error_code"] == "DIAGNOSTIC_RESPONSE_BYTES_BOUND" for r in rows))
        self.assertEqual(value.api_count, 16)

    def test_signal_before_original_has_no_artifact_calls_and_is_not_swallowed(self):
        value, clock, opener = experiment()
        def interrupted(_body, _operator):
            raise KeyboardInterrupt()
        opener.override = interrupted
        with patch.object(D.time, "sleep", clock.sleep), self.assertRaises(KeyboardInterrupt):
            value.observe(TX)
        self.assertEqual(value.api_count, 0)
        self.assertEqual(value.diagnostic["original"]["status"], "NOT_RUN")
        self.assertEqual(value.diagnostic["counts"]["attempts"], 1)
        self.assertIn("diagnostic-observation.json", value.cold.files)

    def test_health_and_metrics_require_typed_matching_context(self):
        self.assertTrue(D.health_projection(health(), CONTEXT)["ready"])
        self.assertEqual(D.metrics_projection(metrics(OPERATORS[0]), CONTEXT, OPERATORS[0])["transport"]["logical_frame_bytes_sent"], 17)
        for field, bad in (("config_hash_hex", "f" * 64), ("ready", 1), ("height", True), ("height", -1)):
            value = health()
            value["data"][field] = bad
            with self.assertRaises(D.Failure):
                D.health_projection(value, CONTEXT)
        for change in (lambda d: d["storage"]["context"].update(mode="bft-control"),
                       lambda d: d["storage"]["context"].update(native_engine_node_id="f" * 40),
                       lambda d: d["transport"].update(logical_frame_bytes_sent=True),
                       lambda d: d["transport"].update(scope="physical network bytes"),
                       lambda d: d["verify"].update(samples=1025),
                       lambda d: d["verify"].update(samples=1)):
            value = metrics(OPERATORS[0])
            change(value["data"])
            with self.assertRaises(D.Failure):
                D.metrics_projection(value, CONTEXT, OPERATORS[0])

    def test_duplicate_json_keys_and_wrong_envelopes_are_rejected(self):
        with self.assertRaisesRegex(D.Failure, "DIAGNOSTIC_DUPLICATE_JSON_FIELD"):
            json.loads('{"ok":true,"ok":false}', object_pairs_hook=D.pairs)
        value = health()
        value["extra"] = None
        with self.assertRaises(D.Failure):
            D.health_projection(value, CONTEXT)

    def test_diagnostics_never_request_a_mutating_operation(self):
        value, clock, opener = experiment()
        with patch.object(D.time, "sleep", clock.sleep), self.assertRaises(B.PublicationFailure):
            value.observe(TX)
        self.assertEqual({r["body"]["operation"] for r in opener.requests}, {"get_health", "get_metrics", "get_artifact"})
        self.assertTrue(all(r["timeout"] <= 2 for r in opener.requests))
        self.assertEqual(value.diagnostic["bounds"]["max_diagnostic_calls"], 304)
        self.assertEqual(value.diagnostic["bounds"]["later_offsets_seconds"], list(range(2, 25, 2)))


if __name__ == "__main__":
    unittest.main()
