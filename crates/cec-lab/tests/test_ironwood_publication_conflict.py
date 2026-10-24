#!/usr/bin/env python3
"""Fixed source/parser tests; no CEC binary, child, socket or private run.

Run only in the separately allocated RAM-only component wrapper. Synthetic
responses exercise the adapter's assertions; they are not native evidence.
"""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import signal
import sys
import types
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
CONTROLLER_SHA = "1c8cca6274a31eb0705a6dff7b6dd671ab797590fa6d22a82a3be4b928d9e734"


def load(name, path, expected):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise RuntimeError("PUBLIC_COMPONENT_SOURCE_PIN")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


C = load("publication_conflict_component", ROOT / "crates/cec-lab/tests/ironwood_publication_conflict.py", CONTROLLER_SHA)
S = load("publication_ownership_component", ROOT / C.UTILITY, C.SOURCE_PINS[C.UTILITY])
B = load("publication_original_component", ROOT / C.PREFIX / "publication_availability.py",
         C.SOURCE_PINS[C.PREFIX + "publication_availability.py"])


def reviewed_input():
    return {"schema": "cec-ironwood-publication-conflict-input-v1", "mode": "cec",
        "run": str(C.LOCAL / "runs/public-component-only"), "run_id": "0" * 32,
        "manifest_sha256": "1" * 64, "sentinel_sha256": "2" * 64, "config_hash_hex": "3" * 64,
        "controller": str(C.LOCAL / "public-component-controller/new"),
        "unit": "cec-publication-conflict-component-only.service",
        "seed_input": str(C.LOCAL / "public-component-input/seed.json"),
        "source_sha256": {**C.SOURCE_PINS, C.SELF: CONTROLLER_SHA}, "profile_identity": copy.deepcopy(C.PROFILE),
        "build_records": {k: {"path": str(C.Q / name), "sha256": sha} for k, (name, sha) in C.BUILD_PINS.items()},
        "initialization": copy.deepcopy(C.INITIALIZATION), "cpus": list(range(8, 20))}


def run_context():
    v = reviewed_input()
    return types.SimpleNamespace(path=Path(v["run"]), manifest_hash=v["manifest_sha256"],
        manifest={"run_id": v["run_id"], "config_hash_hex": v["config_hash_hex"]})


def seed_parameters():
    return {"sender": "alice", "recipient": "recipient", "amount": 40, "conflicting_amount": 150}


def seed_result():
    run = run_context()
    return {"schema": "cec-publication-conflict-fixture-result-v0", "status": "PASS", "action": "seed",
        "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash,
        "config_hash_hex": run.manifest["config_hash_hex"], "tx_id_hex": "4" * 64,
        "payment_sha256": "5" * 64, "payment_bytes": 3200, "conflicting_tx_id_hex": "6" * 64,
        "conflicting_payment_sha256": "7" * 64, "conflicting_payment_bytes": 3200,
        "exactly_one_overlapping_nullifier": True, "real_input_overlap_seed_evidence": True,
        "rc_sha256": "8" * 64, "rc_bytes": 256, "pre_state_sha256": "9" * 64,
        "operator_signer_indexes": dict(zip(C.OPERATORS, (3, 1, 0, 2))),
        "root_hex": "a" * 64, "tree_size": 2, "no_receipt_constructed": True,
        "scope": "preseeded_partial_conflict_publication", "seed_reserve_operators": C.OPERATORS[:3],
        "seed_conflicting_reserve_operator": "v003", "seed_publisher": "v000",
        "wallet_input_locks_and_exact_payments_persisted": True,
        "conflicting_nonoverlap_reservation_retained": True, "native_engine_started": False}


def live_rows(value):
    return [{"operator": op, "signer_index": value["operator_signer_indexes"][op],
        "payment_sha256": value["payment_sha256"], "rc_sha256": value["rc_sha256"],
        "publish_vote_sha256": str(i) * 64, "publish_vote_bytes": 174,
        "strict_own_publish_signature": "PASS"} for i, op in enumerate(C.OPERATORS)]


def later_result(action):
    prior = seed_result()
    value = {k: copy.deepcopy(prior[k]) for k in C.COMMON_FIELDS}
    value["action"] = action
    if action == "verify":
        value.update(validators=live_rows(value), native_T_and_U_proofs_rc_and_all_four_own_votes_verified=True)
    else:
        value.update(validators=[{"operator": op, "signer_index": value["operator_signer_indexes"][op],
            "reserve_count": 1, "height": 3, "original_complete_reserve_history_and_vote_records_unchanged": True,
            "original_signed_reserve_vote_unchanged": True, "own_publication_retained": True,
            "exact_T_certified_ownership": True, "conflicting_partial_operator": op == "v003",
            "u_nonoverlap_reservation_retained": True if op == "v003" else None,
            "no_receipt": True, "no_checkpoint_entry": True, "continuity_unchanged": True} for op in C.OPERATORS],
            verified_live_artifacts=live_rows(value), genesis_monetary_state_exact=True,
            physical_database_open_metadata_may_change=True)
    return value


def service_projection():
    unit = reviewed_input()["unit"]
    group = "/user.slice/user-1000.slice/user@1000.service/app.slice/" + unit
    properties = {"Id": unit, "InvocationID": "a" * 32, "MainPID": "1234", "ActiveState": "active",
        "ControlGroup": group, "RuntimeMaxUSec": "9min", "TimeoutStopUSec": "1min", "KillMode": "mixed",
        "SendSIGKILL": "yes", "MemoryMax": str(32 * 1024**3), "TasksMax": "256"}
    kernel = {"cpu_max": "1200000 100000", "memory_max": str(32 * 1024**3), "pids_max": "256"}
    return properties, kernel, unit, group


class FixedPublicationBoundaries(unittest.TestCase):
    def check_result(self, value, action):
        return C.validate_fixture_result(value, action, run_context(), "9" * 64,
                                         None if action == "seed" else seed_result())

    def test_exact_input_accepts_qualified_bindings(self):
        value = reviewed_input()
        self.assertIs(C.validate_input(value, S), value)

    def test_retained_sync_runtime_is_not_an_active_profile_fallback(self):
        self.assertNotEqual(C.PROFILE["driver_sha256"], S.PROFILE["driver_sha256"])
        self.assertEqual(C.PROFILE["profile_id_hex"], S.PROFILE["profile_id_hex"])
        value = reviewed_input()
        value["profile_identity"] = copy.deepcopy(S.PROFILE)
        with self.assertRaisesRegex(C.Failure, "EXACT_QUALIFIED_SOURCE_PROFILE"):
            C.validate_input(value, S)

    def test_current_reproduction_binds_both_runtime_and_rebuilt_fixture(self):
        value = reviewed_input()
        runtime = {"schema": "cec-ironwood-smoke-build-freeze-v1", "source_commit": C.RUNTIME_COMMIT,
                   "driver_sha256": C.SOURCE_PINS["scripts/cec-lab"],
                   "binary_files": {name: {"sha256": C.BINARIES[role]} for name, role in
                                    (("cec-node", "node"), ("cec-wallet", "wallet"), ("cec-lab", "generator"))}}
        fixture = {"schema": "cec-ironwood-publication-conflict-helper-build-v2",
                   "status": "BUILD_AND_SEVEN_COMPONENT_TESTS_PASS_NATIVE_NOT_RUN",
                   "source_checkpoint": C.RUNTIME_COMMIT, "production_runtime_checkpoint": C.RUNTIME_COMMIT,
                   "candidate_lock_sha256": S.CANDIDATE,
                   "source": {"path": str(C.ROOT / C.FIXTURE), "sha256": C.SOURCE_PINS[C.FIXTURE]},
                   "binary": {"sha256": C.HELPER_SHA, "bytes": 509698040},
                   "qualified_runtime_source_reference": value["build_records"]["runtime"],
                   "rust_public_source_and_artifact_closure": {C.FIXTURE: C.SOURCE_PINS[C.FIXTURE]},
                   "commands": {kind: {"record": {"path": str(C.Q / ("synthetic-" + kind + ".json")), "sha256": "1" * 64},
                                       "log": {"path": str(C.Q / ("synthetic-" + kind + ".log")), "sha256": "2" * 64},
                                       "exit_code": 0, "launcher_and_cgroup_absent": True}
                                for kind in ("format", "check", "clippy", "tests", "build")}}

        def validate(r, f):
            def public(path, _expected, _budget):
                if str(path) == value["build_records"]["runtime"]["path"]:
                    return r
                if str(path) == value["build_records"]["fixture"]["path"]:
                    return f
                if path.name.startswith("synthetic-"):
                    return {"exit_code": 0, "timed_out": False, "log_sha256": "2" * 64}
                if path.name == "candidate-lock.json":
                    return {"source_sha256": S.PRODUCTION.copy()}
                raise AssertionError("UNEXPECTED_SYNTHETIC_PUBLIC_READ")
            with patch.object(S, "public_json", side_effect=public), patch.object(S, "consume"):
                return C.reviewed_builds(value, S, object())

        # The unmutated fixture must satisfy the entire parser first, so these
        # negatives cannot pass merely because another required field is absent.
        self.assertEqual(validate(runtime, fixture), {"runtime": runtime, "fixture": fixture})
        for mutate in (lambda r, f: r.update(source_commit="b438dc44cf7774141451b499d3b65281484616aa"),
                       lambda r, f: r["binary_files"]["cec-node"].update(sha256=S.BINARIES["node"]),
                       lambda r, f: f.update(schema="cec-ironwood-publication-conflict-helper-build-v1"),
                       lambda r, f: f.update(source_checkpoint="b438dc44cf7774141451b499d3b65281484616aa"),
                       lambda r, f: f["binary"].update(sha256="a8621f6a3269ac3b80abab7f58fb8f0ef714b6d3f8a41038240e528dbc7bae17")):
            r, f = copy.deepcopy(runtime), copy.deepcopy(fixture)
            mutate(r, f)
            with self.assertRaisesRegex(C.Failure, "QUALIFIED_RUNTIME_FREEZE|QUALIFIED_RUNTIME_IMAGE|EXACT_PUBLICATION_HELPER_BUILD"):
                validate(r, f)

    def test_input_refuses_profile_driver_build_and_initialization_changes(self):
        for change in (lambda v: v.update(mode="bft-control"),
                       lambda v: v["profile_identity"].update(profile_name="CEC-ORCHARD-FIXED-V2"),
                       lambda v: v["source_sha256"].update({"scripts/cec-lab": "0" * 64}),
                       lambda v: v["build_records"]["fixture"].update(sha256="0" * 64),
                       lambda v: v["initialization"].update(sha256="0" * 64),
                       lambda v: v.update(test_bypass=True)):
            value = reviewed_input()
            change(value)
            with self.assertRaises(C.Failure):
                C.validate_input(value, S)

    def test_input_refuses_nonowned_paths_wrong_unit_and_cpu_budget(self):
        for change in (lambda v: v.update(controller=v["run"] + "/nested"),
                       lambda v: v.update(run="/tmp/other-run"),
                       lambda v: v.update(seed_input=str(C.LOCAL / "../escape")),
                       lambda v: v.update(unit="cec-ram-component.service"),
                       lambda v: v.update(cpus=list(range(11))),
                       lambda v: v.update(cpus=[8] * 12),
                       lambda v: v.update(cpus=[True, *range(1, 12)])):
            value = reviewed_input()
            change(value)
            with self.assertRaises(C.Failure):
                C.validate_input(value, S)

    def test_initialization_requires_exact_absence_and_context(self):
        value = reviewed_input()
        receipt = {k: value[k] for k in ("run", "run_id", "manifest_sha256", "sentinel_sha256", "config_hash_hex")}
        receipt.update(schema="cec-ironwood-publication-conflict-initializer-closeout-v1",
            status="INITIALIZED_CLOSED_NATIVE_CASE_NOT_RUN", runtime_started=False, empty_process_history=True,
            launcher_absent=True, cgroup_absent=True, zero_swap_before_after=True,
            profile_id_hex=C.PROFILE["profile_id_hex"], public_files_sha256={"manifest.json": value["manifest_sha256"]},
            unit_properties={"MainPID": "0", "ControlGroup": "", "LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead"})
        C.validate_initialization(value, receipt, S)
        for name, bad in (("run_id", "e" * 32), ("empty_process_history", False), ("runtime_started", True),
                          ("zero_swap_before_after", False), ("launcher_absent", False), ("public_files_sha256", {})):
            with self.assertRaises(C.Failure):
                C.validate_initialization(value, {**receipt, name: bad}, S)

    def test_exact_seed_input_and_supported_job_contract(self):
        directory = C.LOCAL / "public-component-only/no-files-created"
        seed = C.fixture_job("seed", run_context(), directory, seed_parameters(), None)
        self.assertEqual(seed["schema"], "cec-publication-conflict-fixture-v0")
        self.assertEqual(seed["conflicting_amount"], 150)
        self.assertNotIn("expected_pre_state_sha256", seed)
        for action in ("verify", "inspect"):
            job = C.fixture_job(action, run_context(), directory, seed_parameters(), "9" * 64)
            self.assertEqual(job["expected_pre_state_sha256"], "9" * 64)
            self.assertNotIn("amount", job)
            self.assertNotIn("sender", job)
        for action, pre in (("submit", None), ("seed", "9" * 64), ("verify", None)):
            with self.assertRaises(C.Failure):
                C.fixture_job(action, run_context(), directory, seed_parameters(), pre)

    def test_seed_amount_and_sender_changes_are_not_a_fixture_bypass(self):
        for field, bad in (("amount", True), ("amount", 150), ("conflicting_amount", 40),
                           ("sender", "other"), ("recipient", "alice")):
            with self.assertRaises(C.Failure):
                C.validate_seed({**seed_parameters(), field: bad})
        with self.assertRaises(C.Failure):
            C.validate_seed({**seed_parameters(), "skip_proof": True})

    def test_original_disk_floor_accepts_exact_boundary_and_refuses_one_byte_below(self):
        C.validate_disk_floor(100 * 1024**3)
        C.validate_disk_floor(100 * 1024**3 + 1)
        for free in (100 * 1024**3 - 1, 0, True):
            with self.assertRaisesRegex(C.Failure, "FREE_DISK_FLOOR"):
                C.validate_disk_floor(free)

    def test_seed_requires_real_overlap_wallet_lock_and_exact_preseed(self):
        self.check_result(seed_result(), "seed")
        for field, bad in (("real_input_overlap_seed_evidence", False), ("exactly_one_overlapping_nullifier", False),
                           ("conflicting_nonoverlap_reservation_retained", False), ("native_engine_started", True),
                           ("seed_conflicting_reserve_operator", "v000"), ("seed_publisher", "v001"),
                           ("wallet_input_locks_and_exact_payments_persisted", False), ("no_receipt_constructed", False),
                           ("seed_reserve_operators", C.OPERATORS), ("tree_size", 3)):
            with self.assertRaises(C.Failure):
                self.check_result({**seed_result(), field: bad}, "seed")

    def test_fixture_rejects_context_relabeling_unknown_fields_and_equal_payments(self):
        for field, bad in (("manifest_sha256", "0" * 64), ("pre_state_sha256", "0" * 64),
                           ("config_hash_hex", "0" * 64), ("tx_id_hex", "6" * 64),
                           ("payment_sha256", "7" * 64), ("scope", "live_reserve_partition"),
                           ("payment_bytes", True), ("payment_bytes", 65537), ("extra", True)):
            with self.assertRaises(C.Failure):
                self.check_result({**seed_result(), field: bad}, "seed")

    def test_verify_requires_exact_seed_native_proofs_and_four_own_votes(self):
        self.check_result(later_result("verify"), "verify")
        for change in (lambda v: v.update(native_T_and_U_proofs_rc_and_all_four_own_votes_verified=False),
                       lambda v: v.update(payment_sha256="d" * 64),
                       lambda v: v["validators"].pop(),
                       lambda v: v["validators"][3].update(operator="v002"),
                       lambda v: v["validators"][3].update(signer_index=3),
                       lambda v: v["validators"][3].update(strict_own_publish_signature="SKIP")):
            value = later_result("verify")
            change(value)
            with self.assertRaises(C.Failure):
                self.check_result(value, "verify")

    def test_inspect_requires_complete_old_vote_maps_and_unshared_U_reservation(self):
        self.check_result(later_result("inspect"), "inspect")
        for field in ("original_complete_reserve_history_and_vote_records_unchanged", "original_signed_reserve_vote_unchanged",
                      "exact_T_certified_ownership", "u_nonoverlap_reservation_retained", "no_receipt", "continuity_unchanged"):
            value = later_result("inspect")
            value["validators"][3][field] = False
            with self.assertRaises(C.Failure):
                self.check_result(value, "inspect")
        value = later_result("inspect")
        value["validators"][0]["u_nonoverlap_reservation_retained"] = True
        with self.assertRaises(C.Failure):
            self.check_result(value, "inspect")
        with self.assertRaises(C.Failure):
            self.check_result({**later_result("inspect"), "genesis_monetary_state_exact": False}, "inspect")

    def test_live_observation_start_stop_request_bodies_are_inherited(self):
        cls = C.experiment_class(B, S, S.Budget())
        for name in ("observe", "start", "stop", "request", "call_artifact", "spawn", "command", "require_exact_owned_live_records"):
            self.assertIs(getattr(cls, name), getattr(B.Experiment, name))
        self.assertEqual({k for k, v in cls.__dict__.items() if callable(v)}, {"stage", "fixture"})

    def test_original_observation_requires_12_artifacts_and_no_receipt(self):
        saved, calls = [], []
        def response(op, tx, kind):
            calls.append((op["operator_id"], kind))
            return None if kind == "receipt" else (op["operator_id"] + kind).encode()
        experiment = types.SimpleNamespace(run=types.SimpleNamespace(manifest={"validators": [{"operator_id": op} for op in C.OPERATORS]}),
            call_artifact=response, cold=types.SimpleNamespace(write_new=lambda p, b: saved.append((p, b))),
            directory=Path("/synthetic-only"), budget=types.SimpleNamespace(remaining=lambda: 10), api_count=16, api_bytes=200)
        result = B.Experiment.observe(experiment, "a" * 64)
        self.assertEqual((result["artifacts"], len(saved), len(calls)), (12, 12, 16))
        self.assertTrue(result["receipt_absent_on_all_four"])
        experiment.call_artifact = lambda *args: b"unexpected-receipt"
        with self.assertRaisesRegex(B.PublicationFailure, "UNEXPECTED_COMPLETE_RECEIPT"):
            B.Experiment.observe(experiment, "a" * 64)

    def test_original_artifact_busy_or_wrong_transaction_still_fails(self):
        self.assertIsNone(B.artifact_response({"ok": False, "code": "NOT_FOUND", "data": None}, "a" * 64, "payment"))
        for value in ({"ok": False, "code": "BUSY", "data": None},
                      {"ok": True, "code": None, "data": {"tx_id_hex": "b" * 64, "kind": "payment", "artifact_b64": "YQ=="}}):
            with self.assertRaises(B.PublicationFailure):
                B.artifact_response(value, "a" * 64, "payment")

    def test_seven_original_phase_limits_and_full_signed_join(self):
        class Scenario:
            def __init__(self, wrong_root=False):
                self.calls = []
                self.run = types.SimpleNamespace(verify=lambda: {"status": "PASS", "validators": 4,
                    "verified": {"root_hex": "b" if wrong_root else "a", "tree_size": 2}})
            def stage(self, name, seconds, operation):
                self.calls.append((name, seconds))
                return operation()
            def fixture(self, action):
                return {"tx_id_hex": "a" * 64, "root_hex": "a", "tree_size": 2}
            def start(self):
                return {"ready": True}
            def stop(self):
                return {"status": "STOPPED"}
            def observe(self, tx):
                return {"status": "PASS", "tx": tx}
        scenario, result = Scenario(), {}
        C.execute_case(scenario, result)
        self.assertEqual(tuple(scenario.calls), C.STAGES)
        self.assertEqual(len(result), 7)
        with self.assertRaisesRegex(C.Failure, "SIGNED_HISTORY_AND_STOPPED_EMPTY_LEDGER"):
            C.execute_case(Scenario(True), {})

    def test_original_work_clock_cannot_be_renewed_by_later_phase(self):
        now = [100.0]
        budget = S.Budget(lambda: now[0])
        now[0] = 440.0
        budget.enter(195)
        self.assertEqual(budget.work_until, 635.0)
        now[0] = 635.0
        with self.assertRaises(S.Failure):
            budget.remaining()
        with self.assertRaises(S.Failure):
            budget.enter(1)
        self.assertEqual(budget.work_until, 635.0)

    def test_stage_timer_rearms_only_original_work_deadline(self):
        class Base:
            class Experiment:
                def stage(self, *args):
                    raise ValueError("synthetic phase failure")
        budget = types.SimpleNamespace(work_until=535, clock=lambda: 200)
        cls = C.experiment_class(Base, S, budget)
        with patch.object(C.signal, "setitimer") as timer:
            with self.assertRaises(ValueError):
                cls().stage("phase", 30, lambda: None)
            timer.assert_called_once_with(signal.ITIMER_REAL, 335)

    def test_service_requires_exact_identity_and_540_plus_60_mixed_watchdog(self):
        props, kernel, unit, group = service_projection()
        C.validate_service(props, kernel, 1234, unit, group, list(range(8, 20)), list(range(8, 20)))
        for key, bad in (("MainPID", "9999"), ("ControlGroup", "/other"), ("KillMode", "control-group"),
                         ("TimeoutStopUSec", "10s"), ("RuntimeMaxUSec", "10min"), ("ActiveState", "inactive"),
                         ("InvocationID", "not-a-session"), ("MemoryMax", "max")):
            with self.assertRaises(C.Failure):
                C.validate_service({**props, key: bad}, kernel, 1234, unit, group, list(range(8, 20)), list(range(8, 20)))

    def test_service_refuses_wrong_effective_quota_memory_tasks_or_affinity(self):
        props, kernel, unit, group = service_projection()
        for key, bad in (("cpu_max", "max 100000"), ("cpu_max", "1300000 100000"),
                         ("memory_max", str(64 * 1024**3)), ("pids_max", "512")):
            with self.assertRaises(C.Failure):
                C.validate_service(props, {**kernel, key: bad}, 1234, unit, group, list(range(8, 20)), list(range(8, 20)))
        with self.assertRaises(C.Failure):
            C.validate_service(props, kernel, 1234, unit, group, list(range(12)), list(range(8, 20)))

    def test_ram_headroom_and_credentials_are_actual_boundaries(self):
        C.validate_headroom("MemAvailable: 50331648 kB", 64 * 1024**3)
        for text in ("MemAvailable: 50331647 kB", "MemAvailable: 50331648 kB\nMemAvailable: 50331648 kB", "MemFree: 99999999 kB"):
            with self.assertRaises(C.Failure):
                C.validate_headroom(text, 64 * 1024**3)
        status = "\n".join([k + ": 0000000000000000" for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")] + ["NoNewPrivs: 1"])
        C.validate_credentials(status)
        for bad in (status.replace("NoNewPrivs: 1", "NoNewPrivs: 0"),
                    status.replace("CapEff: 0000000000000000", "CapEff: 0000000000000001"), status + "\nCapEff: 0"):
            with self.assertRaises(C.Failure):
                C.validate_credentials(bad)

    def test_after_cleanup_swap_failure_preserves_original_failure(self):
        result, errors = {"status": "FAIL", "error": "ORIGINAL_FAILURE"}, []
        service = {"ram_only": {"before": {"max_bytes": 0, "current_bytes": 0}, "after_cleanup_status": "NOT_RUN"}}
        with patch.object(C, "swap_snapshot", side_effect=ValueError("synthetic missing kernel observation")):
            C.record_swap_after_cleanup(result, service, None, errors)
        self.assertEqual(result, {"status": "FAIL", "error": "ORIGINAL_FAILURE"})
        self.assertEqual(service["ram_only"]["after_cleanup_status"], "FAIL")
        self.assertEqual(errors, ["CEC_ZERO_SWAP_AFTER_CLEANUP_FAILED"])
        with patch.object(C, "swap_snapshot", return_value={"max_bytes": 0, "current_bytes": 0}):
            C.record_swap_after_cleanup(result, service, None, [])
        self.assertEqual(service["ram_only"]["after_cleanup_status"], "PASS")
        self.assertEqual(result["status"], "FAIL")


def collector_seed_result():
    value = seed_result()
    for key in ("root_hex", "tree_size", "no_receipt_constructed"):
        del value[key]
    value.update(schema=C.COLLECTOR_RESULT, scope="admitted_collector_loss_survivor_takeover", victim="v001",
        replacement="v002", survivors=C.COLLECTOR_SURVIVORS[:], fixture_constructed_receipt=False,
        payment_request_sha256="b" * 64)
    return value


def collector_result(action, phase=None):
    value = {k: copy.deepcopy(v) for k, v in collector_seed_result().items() if k in C.COLLECTOR_COMMON}
    value["action"] = action
    value["survivor_artifacts"] = [row for row in live_rows(value) if row["operator"] in C.COLLECTOR_SURVIVORS]
    for row in value["survivor_artifacts"]:
        row["publish_vote_bytes"] = 101
    if action == "verify-survivors":
        value.update(phase=phase, receipt_absent_operators=(C.OPERATORS[:] if phase == "before-loss" else C.COLLECTOR_SURVIVORS[:]))
    else:
        value.update(receipt_sha256="c" * 64, receipt_bytes=3800, pc_sha256="d" * 64, strict_survivor_pc=True)
        if action == "verify-receipt":
            value["recipient_decryption"] = "SEPARATE_WALLET_ORACLE_REQUIRED"
        else:
            value.update(signed_height=9, checkpoint_height=7, signed_state_hash_hex="e" * 64, native_tip_hex="f" * 64,
                root_hex="a" * 64, tree_size=4, issued_atomic="200", burned_atomic="1", no_U_receipt_or_checkpoint=True,
                four_genuine_signed_replays=True, physical_database_open_metadata_may_change=True,
                validators=[{"operator": op, "signer_index": value["operator_signer_indexes"][op], "height": 10,
                    "reserve_count": 1, "checkpoint_height": 7, "checkpoint_index": 0,
                    "original_reserve_history_and_signature_unchanged": True, "continuity_unchanged": True,
                    "own_publish_vote_present": op != "v001", "u_only_reservation_retained": True if op == "v003" else None}
                    for op in C.OPERATORS])
    return value


class CollectorLossFixtureContract(unittest.TestCase):
    def validate(self, value, *, phase=None):
        action = value["action"]
        return C.validate_collector_fixture_result(value, action, run_context(), "9" * 64,
            None if action == "seed" else collector_seed_result(), phase=phase,
            signed_height=9 if action == "inspect-takeover" else None)

    def test_separate_tagged_seed_and_live_and_stopped_actions(self):
        self.validate(collector_seed_result())
        for action, phase in (("verify-survivors", "before-loss"), ("verify-survivors", "after-loss"),
                              ("verify-receipt", None), ("inspect-takeover", None)):
            value = collector_result(action, phase)
            self.assertIs(self.validate(value, phase=phase), value)

    def test_job_phase_height_seed_parameters_are_disjoint(self):
        directory = C.LOCAL / "public-collector-component"
        paths = set()
        for action, phase, height in (("seed", None, None), ("verify-survivors", "before-loss", None),
                ("verify-survivors", "after-loss", None), ("verify-receipt", None, None), ("inspect-takeover", None, 9)):
            job = C.collector_fixture_job(action, run_context(), directory,
                seed_parameters() if action == "seed" else None, None if action == "seed" else "9" * 64,
                phase=phase, signed_height=height)
            self.assertEqual(job["schema"], C.COLLECTOR_SCHEMA)
            self.assertNotIn(job["output"], paths)
            paths.add(job["output"])
        for action, phase, height in (("verify", None, None), ("verify-survivors", None, None),
                ("verify-receipt", "after-loss", None), ("inspect-takeover", None, True),
                ("inspect-takeover", None, 0), ("inspect-takeover", None, 4097)):
            with self.assertRaises(C.Failure):
                C.collector_fixture_job(action, run_context(), directory, None, "9" * 64, phase=phase, signed_height=height)

    def test_original_v0_or_four_vote_result_cannot_be_relabelled(self):
        with self.assertRaises(C.Failure):
            self.validate(seed_result())
        value = collector_result("verify-survivors", "before-loss")
        value["survivor_artifacts"] = live_rows(value)
        with self.assertRaises(C.Failure):
            self.validate(value, phase="before-loss")
        with self.assertRaises(C.Failure):
            C.validate_fixture_result(collector_seed_result(), "seed", run_context(), "9" * 64, None)

    def test_request_and_common_context_are_immutable_and_unknown_fields_fail(self):
        for key, replacement in (("payment_request_sha256", "0" * 64), ("pre_state_sha256", "0" * 64),
                ("victim", "v000"), ("replacement", "v003"), ("fixture_constructed_receipt", True),
                ("payment_bytes", True), ("secret", "MUST_NOT_BE_ACCEPTED")):
            value = collector_result("verify-receipt")
            value[key] = replacement
            with self.assertRaises(C.Failure):
                self.validate(value)

    def test_survivor_identity_signature_and_exact_phase_census(self):
        mutations = (("operator", "v001"), ("signer_index", 2), ("publish_vote_bytes", 174),
                     ("strict_own_publish_signature", "FAIL"), ("payment_sha256", "0" * 64))
        for key, replacement in mutations:
            value = collector_result("verify-survivors", "before-loss")
            value["survivor_artifacts"][0][key] = replacement
            with self.assertRaises(C.Failure):
                self.validate(value, phase="before-loss")
        for absent in (C.COLLECTOR_SURVIVORS, C.OPERATORS + ["v004"], list(reversed(C.OPERATORS))):
            value = collector_result("verify-survivors", "before-loss")
            value["receipt_absent_operators"] = absent
            with self.assertRaises(C.Failure):
                self.validate(value, phase="before-loss")

    def test_receipt_requires_strict_pc_and_separate_wallet_oracle(self):
        for key, replacement in (("strict_survivor_pc", False), ("receipt_bytes", 65537),
                                 ("pc_sha256", None), ("recipient_decryption", "PASS")):
            value = collector_result("verify-receipt")
            value[key] = replacement
            with self.assertRaises(C.Failure):
                self.validate(value)

    def test_actual_prefix_and_checkpoint_height_must_join_all_four_stopped(self):
        for key, replacement in (("signed_height", 10), ("checkpoint_height", 10), ("tree_size", 2),
                                 ("issued_atomic", "201"), ("burned_atomic", "0"), ("four_genuine_signed_replays", False)):
            value = collector_result("inspect-takeover")
            value[key] = replacement
            with self.assertRaises(C.Failure):
                self.validate(value)
        for key, replacement in (("height", 8), ("reserve_count", 0), ("checkpoint_height", 8),
                ("checkpoint_index", 1), ("original_reserve_history_and_signature_unchanged", False),
                ("own_publish_vote_present", False), ("u_only_reservation_retained", None), ("continuity_unchanged", False)):
            value = collector_result("inspect-takeover")
            value["validators"][3][key] = replacement
            with self.assertRaises(C.Failure):
                self.validate(value)
        value = collector_result("inspect-takeover")
        value["validators"].pop(1)
        with self.assertRaises(C.Failure):
            self.validate(value)

    def test_victim_may_learn_checkpoint_without_own_publish_but_survivors_may_not(self):
        value = collector_result("inspect-takeover")
        self.validate(value)
        value["validators"][1]["own_publish_vote_present"] = True
        self.validate(value)
        value["validators"][0]["own_publish_vote_present"] = False
        with self.assertRaises(C.Failure):
            self.validate(value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
