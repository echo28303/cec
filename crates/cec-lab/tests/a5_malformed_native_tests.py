#!/usr/bin/env python3
"""Fixed W06 controller contracts; no proof generation or native execution."""
import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "crates/cec-lab/tests/a5_malformed_native.py"
INPUTS = ROOT / "scripts/cec-a5-w06-malformed-inputs.py"
READINESS_SCHEMA = json.loads((ROOT / "crates/cec-lab/tests/fixtures/a5-w06-readiness.schema.json").read_text())
MEASURED_SCHEMA = json.loads((ROOT / "crates/cec-lab/tests/fixtures/a5-w06-measured.schema.json").read_text())
BENCH = ROOT / "scripts/cec-bench-concurrent.py"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


M = load(MODULE, "w06_native")
I = load(INPUTS, "w06_inputs_native_tests")


def result(mode="cec", measured=False, kind="consensus_only"):
    h = "a" * 64
    count, honest, duration, interval = ((160, 60, 100_000, 2_000)
        if measured else (16, 2, 10_000, 5_000))
    start, end = 100, 100_000_000_000
    bracket_count = honest - 1 if measured else honest
    brackets = [{"action": index,
        "lower_ns": (start + index * 10 if not measured or index <= 2 else end + index * 10),
        "upper_ns": (start + index * 10 + 1 if not measured or index <= 2 else end + index * 10 + 1),
        "inside_pressure": index <= 2 if measured else True} for index in range(1, bracket_count + 1)]
    return {"schema": M.MEASURED_RESULT if measured else M.RESULT, "state": "PASS",
        "purpose": M.MEASURED_SCOPE if measured else M.SCOPE, "case": "W06", "mode": mode,
        "kind": kind, "run_id": "b" * 32, "manifest_sha256": h,
        "population": "w06-successor-measured-v1-fresh-population" if measured else "w06-successor-readiness-v1",
        "honest": {"warmup_actions": 1, "measured_actions": honest,
            "scheduled_offsets_ms": list(range(0, honest * interval, interval)), "max_outstanding": 2,
            **({"completed_actions": 58, "submitted_unresolved_actions": 1,
                "not_dispatched_actions": 1, "completed_actions_independently_finalized": True}
               if measured else {"actual_independent_finality": True}),
            "driver_trace_sha256": h},
        "malformed": {"planned": count * 4, "offered": count * 4, "written": count * 4,
            "categories": {name: count for name in M.CATEGORIES}, "max_outstanding": 4,
            "offered_duration_ms": duration, "helper_report_sha256": h,
            "proof_entrypoint": ("production_cec_noise_tcp_yamux_fixed_request_type_1" if mode == "cec"
                else "native_comet_broadcast_tx_sync_check_tx"),
            "proof_classification": ("exact_fixed_response_type_10_invalid_proof" if mode == "cec"
                else "generator_native_crypto_invalid_proof_and_check_tx_code_1"),
            "framing_entrypoint": "production_cec_noise_tcp_yamux_fixed_request_transport"},
        "timing": {"pressure_marker_lower_ns": 1, "pressure_marker_observed_ns": start,
            "pressure_last_offer_lower_ns": end, "honest_submit_started_brackets": brackets},
        "replay": {"height": 3, "status": "VERIFIED_SIGNED_FULL_REPLAY"},
        "source": {"authority_sha256": h, "proof_report_sha256": h,
            "helper_plan_sha256": h, "honest_plan_sha256": h},
        "architecture": ("exact production proof frontend and comparable fixed transport pressure; "
            + M.TAIL_SAMPLING_SCOPE)}


def helper_result(mode="cec", measured=False):
    count, duration = ((160, 100_000) if measured else (16, 10_000))
    outcomes = []
    for category, (identity, case) in enumerate((("invalid-envelope", "invalid_envelope"),
            ("over-bound-frame", "over_bound_frame"),
            ("truncated-interrupted", "truncated_interrupted"),
            ("malformed-proof", "malformed_proof"))):
        for index in range(count):
            proof = category == 3
            outcomes.append({"request_identity": f"{identity}:{index:03}", "case": case,
                "offered": True, "written": True, "terminal": "completed" if proof else "refused",
                "code": "INVALID_PROOF" if proof else "CONNECTION_CLOSED",
                "sender_offer_elapsed_ns": index * 3,
                "local_write_flush_elapsed_ns": index * 3 + 1,
                "sender_terminal_elapsed_ns": index * 3 + 2})
    return {"schema": M.MEASURED_HELPER_RESULT if measured else M.HELPER_RESULT,
        "plan_sha256": "a" * 64, "run_id": "b" * 32,
        "role": "n02-test-only-raw-transport", "target_scope": "isolated_cec_lab_v1",
        "sender_peer_id": "sender", "target_peer_id": "target", "status": "completed",
        "error_code": None, "clock": {"kind": "monotonic_elapsed", "unit": "nanoseconds",
            "origin": "helper_execution_start"},
        "counts": {"planned": count * 4, "offered": count * 4, "written": count * 4,
            "completed": count, "refused": count * 3, "timed_out": 0, "cancelled": 0},
        "outcomes": outcomes, "w06": {"mode": mode, "seed": 20_260_930,
            "offered_duration_ms": duration, "max_malformed_outstanding": 4,
            "proof_entrypoint": ("production_cec_noise_tcp_yamux_fixed_request_type_1" if mode == "cec"
                else "native_comet_broadcast_tx_sync_check_tx"),
            "proof_rejection": ("exact_fixed_response_type_10_invalid_proof" if mode == "cec" else
                "check_tx_code_1_and_generator_native_crypto_invalid_proof"),
            "framing_scope": "production_cec_noise_tcp_yamux_fixed_request_transport",
            "categories": {name: count for name in M.CATEGORIES}}}


def honest_driver_result(count=2, completed=2):
    h = "a" * 64
    counts = dict.fromkeys(M.DRIVER_COUNT_FIELDS, 0)
    counts.update(offers_recorded=count, final=completed, checkpointed=completed,
                  spendable=completed)
    roles = {name: h for name in ("scheduler", "issuer", "history", "recipient")}
    return {"state": "PASS", "all_measured_complete": completed == count,
        "trace_sha256": h, "summary_sha256": h, "journal_sha256": roles,
        "journal_records": {name: 1 for name in roles}, "counts": counts,
        "v3": {"reference_sha256": h, "setup_sha256": h, "resources_sha256": h,
            "periodic_samples": 1, "producer_recipient_counts": {},
            "w06": {"release_sha256": h, "release": {"ready_sha256": h}}}}


class Contract(unittest.TestCase):
    def test_readiness_is_held_consensus_only_and_measured_dual_kind(self):
        ready = I.workload("readiness")
        self.assertIs(M.workload(ready), ready)
        self.assertEqual(ready["honest"]["ordinary_driver"],
                         "cec-wallet concurrent_load; actual independently verified finality")
        projected = M.honest_workload(ready)
        self.assertEqual(projected["kind"], "consensus_only")
        self.assertEqual(projected["schedule"], {"arrival_interval_ms": 5000,
            "offered_interval_ms": 10000, "drain_seconds": 120})
        self.assertEqual([(row["sample"], row["sender"], row["recipient"])
            for row in projected["actions"]], [("warmup", "s00", "r00"),
                ("measured", "s01", "r-measured"), ("measured", "s02", "r-measured")])
        with self.assertRaisesRegex(M.Failure, "W06_HONEST_KIND"):
            M.honest_workload(ready, "real_wallet")
        measured = I.workload("measured")
        with self.assertRaisesRegex(M.Failure, "W06_MEASURED_EXECUTION_NOT_AUTHORIZED"):
            M.workload(measured)
        for kind in ("real_wallet", "consensus_only"):
            projected = M.honest_workload(measured, kind, allow_measured=True)
            self.assertEqual(projected["schedule"], {"arrival_interval_ms": 2000,
                "offered_interval_ms": 120000, "drain_seconds": 120})
            self.assertEqual(len(projected["actions"]), 61)

    def test_result_modes_require_exact_proof_stage_and_actual_submit_overlap(self):
        for mode in ("cec", "bft-control"):
            value = result(mode)
            self.assertIs(M.validate_result(value), value)
            changed = copy.deepcopy(value)
            changed["malformed"]["proof_entrypoint"] = "native_comet_broadcast_tx_sync_check_tx"
            if mode == "cec":
                with self.assertRaisesRegex(M.Failure, "W06_RESULT_MALFORMED"):
                    M.validate_result(changed)
        changed = result()
        changed["timing"]["honest_submit_started_brackets"][1]["inside_pressure"] = False
        with self.assertRaisesRegex(M.Failure, "W06_RESULT_SUBMIT_BRACKETS"):
            M.validate_result(changed)

    def test_measured_result_is_closed_for_both_kinds_and_requires_two_network_overlaps(self):
        for kind in ("real_wallet", "consensus_only"):
            value = result("bft-control", True, kind)
            self.assertIs(M.validate_result(value, purpose="measured"), value)
        changed = result("cec", True)
        changed["timing"]["honest_submit_started_brackets"][1]["inside_pressure"] = False
        changed["timing"]["honest_submit_started_brackets"][1]["lower_ns"] = changed["timing"]["pressure_last_offer_lower_ns"] + 1
        changed["timing"]["honest_submit_started_brackets"][1]["upper_ns"] = changed["timing"]["pressure_last_offer_lower_ns"] + 2
        with self.assertRaisesRegex(M.Failure, "W06_ACTUAL_NETWORK_OVERLAP"):
            M.validate_result(changed, purpose="measured")
        changed = result("cec", True)
        changed["honest"]["not_dispatched_actions"] = 2
        with self.assertRaisesRegex(M.Failure, "W06_RESULT_HONEST_CENSUS"):
            M.validate_result(changed, purpose="measured")

    def test_retained_helper_report_is_revalidated_for_export(self):
        for measured in (False, True):
            for mode in ("cec", "bft-control"):
                value = helper_result(mode, measured)
                self.assertIs(M.validate_helper_report(value, mode=mode,
                    purpose="measured" if measured else "readiness", plan_sha256="a" * 64,
                    run_id="b" * 32), value)
        changed = helper_result()
        changed["outcomes"][-1]["code"] = "UNEXPECTED_RESPONSE"
        with self.assertRaisesRegex(M.Failure, "W06_HELPER_OUTCOME"):
            M.validate_helper_report(changed, mode="cec", purpose="readiness",
                plan_sha256="a" * 64, run_id="b" * 32)

    def test_stopped_consumer_matches_actual_validate_trace_projection(self):
        tree = ast.parse(BENCH.read_text())
        producer = next(node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "validate_trace")
        assignment = next(node for node in ast.walk(producer)
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
                and target.id == "result" for target in node.targets)
            and isinstance(node.value, ast.Dict)
            and any(isinstance(key, ast.Constant) and key.value == "all_measured_complete"
                    for key in node.value.keys))
        fields = {key.value for key in assignment.value.keys if isinstance(key, ast.Constant)}
        self.assertEqual(fields, M.DRIVER_RESULT_FIELDS - {"v3"})
        self.assertTrue(any(isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                and target.value.id == "result" and isinstance(target.slice, ast.Constant)
                and target.slice.value == "v3" for target in node.targets)
            for node in ast.walk(producer)))
        counts = next(value for key, value in zip(assignment.value.keys, assignment.value.values)
            if isinstance(key, ast.Constant) and key.value == "counts")
        producer_counts = {item.value for item in counts.generators[0].iter.elts}
        self.assertEqual(producer_counts, M.DRIVER_COUNT_FIELDS)
        value = honest_driver_result()
        self.assertIs(M.validate_honest_driver_result(value, measured_actions=2,
            completed_actions=2, setup_sha256="a" * 64, ready_sha256="a" * 64,
            trace_sha256="a" * 64), value)
        changed = copy.deepcopy(value)
        changed["warmup_actions"] = 1
        with self.assertRaisesRegex(M.Failure, "W06_HONEST_FINALITY"):
            M.validate_honest_driver_result(changed, measured_actions=2,
                completed_actions=2, setup_sha256="a" * 64, ready_sha256="a" * 64,
                trace_sha256="a" * 64)
        changed = honest_driver_result()
        changed["v3"]["w06"]["release"]["ready_sha256"] = "b" * 64
        with self.assertRaisesRegex(M.Failure, "W06_HONEST_FINALITY"):
            M.validate_honest_driver_result(changed, measured_actions=2,
                completed_actions=2, setup_sha256="a" * 64, ready_sha256="a" * 64,
                trace_sha256="a" * 64)

    def test_marker_reader_uses_path_bytes_without_path_flush(self):
        with tempfile.TemporaryDirectory(prefix="w06-marker-", dir=ROOT / ".local") as tmp:
            path = Path(tmp) / "stdout"
            path.write_bytes(b"W06_PRESSURE_STARTED seed=20260930 elapsed_ns=17\n")
            execution = M.W06DriverExecution.__new__(M.W06DriverExecution)
            execution.stdout = path
            execution.run = object()
            execution.held = types.SimpleNamespace(assert_held=lambda _run: None)
            execution.helper = types.SimpleNamespace(poll=lambda: None)
            observed, elapsed = execution._wait_marker(M.time.monotonic_ns() + 1_000_000_000)
            self.assertGreater(observed, 0)
            self.assertEqual(elapsed, 17)

    def test_retain_driver_observes_warmup_then_pressure_marker_before_release(self):
        events = []
        with tempfile.TemporaryDirectory(prefix="w06-release-order-", dir=ROOT / ".local") as tmp:
            directory = Path(tmp)
            (directory / "private/w06").mkdir(parents=True)
            (directory / "driver/setup").mkdir(parents=True)
            (directory / "driver/setup/trace.json").write_text("{}")
            helper_plan = directory / "private/w06/pressure-plan.json"
            helper_plan.write_text("{}")
            helper = types.SimpleNamespace(pid=os.getpid(), poll=lambda: None)
            class Context:
                def __enter__(self):
                    events.append("helper_started")
                    return helper
                def __exit__(self, *_args):
                    events.append("helper_closed")
            class Launch:
                def owned_child(self, *_args, **_kwargs):
                    return Context()
            execution = M.W06DriverExecution.__new__(M.W06DriverExecution)
            execution.S = types.SimpleNamespace(PLAN={"work_deadline_ns": M.time.monotonic_ns() + 10 * M.NS})
            execution.B = types.SimpleNamespace(sha=lambda path: M.sha_bytes(Path(path).read_bytes()))
            execution.common = object()
            execution.run = types.SimpleNamespace(accounting=None)
            execution.directory = directory
            execution.paths = {"malformed_helper": Path("/bin/true")}
            execution.helper_plan, execution.helper_plan_pin = helper_plan, execution.B.sha(helper_plan)
            execution.output = directory / "private/w06/pressure-result.json"
            execution.transport, execution.launch = directory / "transport-key.bin", Launch()
            execution.transport.write_bytes(b"key")
            execution.measured = False
            execution.context = execution.helper = execution.stdout = execution.stderr = None
            execution.stdout_handle = execution.stderr_handle = None
            execution.driver = None
            execution._wait_ready = lambda _deadline: (events.append("warmup_ready") or ({}, "a" * 64))
            execution._wait_marker = lambda _deadline: (events.append("pressure_marker") or (123, 17))
            def release(_ready, _ready_sha):
                self.assertEqual(execution.marker_observed_ns, 123)
                events.append("driver_release")
            execution._release_driver = release
            child = types.SimpleNamespace(pid=os.getpid(), returncode=None)
            execution.retain_driver(child, {"pid": child.pid}, 1)
            self.assertEqual(events, ["warmup_ready", "helper_started", "pressure_marker", "driver_release"])
            execution._close_helper()

    def test_normal_close_waits_for_natural_helper_terminal(self):
        events = []
        execution = M.W06DriverExecution.__new__(M.W06DriverExecution)
        execution.measured = False
        execution.marker_lower_ns = M.time.monotonic_ns()
        execution.S = types.SimpleNamespace(PLAN={"work_deadline_ns":
            execution.marker_lower_ns + 10 * M.NS})
        execution.run = object()
        execution.held = types.SimpleNamespace(assert_held=lambda run: events.append(("held", run)))
        codes = iter((None, 0))
        execution.helper = types.SimpleNamespace(pid=os.getpid())
        execution._helper_exit_code = lambda: next(codes)
        execution._wait_helper_terminal()
        self.assertEqual([name for name, _run in events], ["held", "held"])
        source = MODULE.read_text()
        start = source.index("    def after_driver(")
        end = source.index("    def cancel(", start)
        body = source[start:end]
        self.assertLess(body.index("self._wait_helper_terminal()"), body.index("self._close_helper()"))
        execution.marker_lower_ns = M.time.monotonic_ns()
        execution.S.PLAN["work_deadline_ns"] = execution.marker_lower_ns + 10 * M.NS
        execution._helper_exit_code = lambda: 7
        with self.assertRaisesRegex(M.Failure, "W06_HELPER_EXIT"):
            execution._wait_helper_terminal()

    def test_helper_exit_probe_preserves_pid_until_launcher_reap(self):
        child = subprocess.Popen(["/bin/true"])
        try:
            execution = M.W06DriverExecution.__new__(M.W06DriverExecution)
            execution.helper = child
            deadline = M.time.monotonic_ns() + M.NS
            code = None
            while code is None and M.time.monotonic_ns() < deadline:
                code = execution._helper_exit_code()
            self.assertEqual(code, 0)
            self.assertIsNone(child.returncode)
            self.assertEqual(child.wait(timeout=1), 0)
        finally:
            if child.returncode is None:
                child.kill()
                child.wait(timeout=1)
        source = MODULE.read_text()
        self.assertNotIn(".poll()", source)
        self.assertIn("os.WNOWAIT", source)

    def test_submit_overlap_uses_conservative_clock_brackets(self):
        execution = M.W06DriverExecution.__new__(M.W06DriverExecution)
        execution.measured = False
        execution.honest_count = 2
        execution.marker_observed_ns = 1050
        trace = {"clock_bridge": {"rust_relative_marker_ns": 100,
            "monotonic_before_ns": 1000, "monotonic_after_ns": 1100},
            "actions": [{"http": {"0": {"started_ns": 200}}},
                        {"http": {"0": {"started_ns": 250}}}]}
        brackets = execution._submit_brackets(trace, 1300)
        self.assertEqual([(row["lower_ns"], row["upper_ns"]) for row in brackets],
                         [(1100, 1200), (1150, 1250)])
        self.assertTrue(all(row["inside_pressure"] for row in brackets))
        with self.assertRaisesRegex(M.Failure, "W06_ACTUAL_NETWORK_OVERLAP"):
            execution._submit_brackets(trace, 1249)
        execution.measured = True
        trace["actions"].append({"http": {}})
        brackets = execution._submit_brackets(trace, 1300)
        self.assertEqual([row["action"] for row in brackets], [1, 2])

    def test_schemas_and_role_bind_actual_concurrent_driver(self):
        self.assertEqual(READINESS_SCHEMA["properties"]["kind"]["const"], "consensus_only")
        self.assertEqual(MEASURED_SCHEMA["properties"]["kind"]["enum"], ["real_wallet", "consensus_only"])
        self.assertEqual(MEASURED_SCHEMA["properties"]["timing"]["properties"]
                         ["honest_submit_started_brackets"]["minItems"], 2)
        self.assertTrue({"completed_actions", "submitted_unresolved_actions", "not_dispatched_actions",
                         "completed_actions_independently_finalized"}
                        <= set(MEASURED_SCHEMA["properties"]["honest"]["required"]))
        self.assertEqual(M.ROLES, {"malformed_helper": M.HELPER_SOURCE,
            "proof_generator": M.PROOF_SOURCE, "honest_driver": M.HONEST_SOURCE,
            "controller_source": M.SOURCE})
        self.assertEqual(M.HONEST_SOURCE, "crates/cec-wallet/examples/concurrent_load.rs")
        source = MODULE.read_text()
        self.assertNotIn("examples/end_to_end.rs", source)
        self.assertNotIn("argparse", source)
        self.assertNotIn("shell=True", source)

    def test_driver_role_cannot_bind_reference_end_to_end_or_other_image(self):
        with tempfile.TemporaryDirectory(prefix="w06-driver-role-", dir=ROOT / ".local") as tmp:
            image = Path(tmp) / "driver"
            image.write_bytes(b"fixed concurrent driver image")
            source_map = {M.HONEST_SOURCE: "a" * 64}
            driver = {"binaries": {"driver": {"path": str(image), "sha256": "b" * 64}}}
            record = {"sha256": "b" * 64}
            self.assertEqual(M.driver_role_binding(record, driver, dict(source_map), source_map,
                                                   image.resolve()), image.resolve())
            with self.assertRaisesRegex(M.Failure, "W06_DRIVER_FREEZE_ROLE_BINDING"):
                M.driver_role_binding({"sha256": "c" * 64}, driver, dict(source_map), source_map,
                                      image.resolve())


if __name__ == "__main__":
    unittest.main()
