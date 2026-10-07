#!/usr/bin/env python3
"""Structural offline census regressions; no native/crypto acceptance claim.

The synthetic population uses the maintained accounting fixture constructors
and the actual action_population reducer. It models one real financial warmup
plus 100/1000 preparation placeholders with no transaction IDs. No retained
wallet, baseline output, helper, signing history or process is modified.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
import tempfile
from pathlib import Path
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


CENSUS = module("llwr_offline_census_structural", ROOT / "scripts/cec-llwr-baseline-census.py")
FIXTURE = module("llwr_census_accounting_fixture", ROOT / "crates/cec-lab/tests/nsr_accounting.py")


def population(count):
    cell = dict(cell="M3" if count == 100 else "M4", role="nsr_concurrent",
        actions=[dict(sample="warmup")] + [dict(sample="measured") for _ in range(count)])
    trace = FIXTURE.concurrent([FIXTURE.action(index) for index in range(1, count + 1)])
    warm = dict(sample="warmup", outcome="PASS", tx_id_hex=f"{count + 1:064x}",
        checkpoint=dict(height=8), offsets_ns=dict(final_verified=50,
            checkpoint_inclusion_verified=60, target_notes_spendable=70))
    setup = dict(actions=[warm] + [dict(sample="measured", outcome="PREPARED_NOT_SUBMITTED",
        tx_id_hex=None, offsets_ns={}, checkpoint=None) for _ in range(count)])
    return cell, trace, setup


def reader(trace, setup):
    def read(path, *_):
        if str(path).endswith("/setup/trace.json"):
            return copy.deepcopy(setup)
        if str(path).endswith("/plans/trace/trace.json"):
            return copy.deepcopy(trace)
        raise AssertionError("unexpected structural census input")
    return read


def collected(cell, trace, setup):
    with patch.object(CENSUS, "read", side_effect=reader(trace, setup)):
        return CENSUS.collect_rows(cell, Path("/structural-only"), FIXTURE.nsr)


def frame(value):
    return len(value).to_bytes(4, "little") + value


def ordinary_entry(payment=None, reserve=b"public reserve fixture", publish=b"public publish fixture"):
    # Public artificial bytes exercise framing/hash projection only. They are
    # not a valid payment proof or certificates and never reach native replay.
    if payment is None:
        payment = bytes(range(114)) + b"\x01" + b"public structural hash fixture"
    return frame(frame(payment) + frame(reserve) + frame(publish))


def write_json(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    os.chmod(path, 0o600)


def captured_data_fixture(directory):
    """Artificial captured data for accounting only; no native seal is minted."""
    run = directory / "run"
    evidence = run / "evidence" / "signed-data-only"
    output = directory / "output"
    output.mkdir(mode=0o700)
    validators = [dict(operator_id=f"v{i:03}") for i in range(9)]
    write_json(run / "manifest.json", dict(validators=validators))
    write_json(run / "generated-public.json", dict(tree_size=1, issued_atomic="112514"))
    entry = ordinary_entry()
    tip = "1" * 64
    for validator in validators:
        operator = evidence / validator["operator_id"]
        write_json(operator / "block-1.json", dict(result=dict(block_id=dict(hash=tip),
            block=dict(header=dict(height="1"), data=dict(txs=[base64.b64encode(entry).decode()])))))
        write_json(operator / "commit-1.json", dict(structural_fixture_only=True))
    state = dict(issued_atomic="112514", burned_atomic="1", spent_count=3, tree_size=3, native_tip_hex=tip)
    verified = dict(status="PASS", validators=9, height=1,
        evidence=str(evidence.relative_to(run)), verified=state, structural_fixture_only=True)
    value = dict(run_directory=str(run), prior_result=str(directory / "prior" / "result.json"))
    declared = dict(pilot=dict(id="pilot", cell="PILOT"), healthy_cells=[dict(id="M3", cell="M3")],
        funded_atomic=112514, network_plan=dict(wallets=[dict(allocations_atomic=["112514"])]))
    return value, declared, verified, output, CENSUS.native_entry_id(entry)


def source_closure_fixture(directory):
    """Public DATA pins for the real closure helper, never a replay capability."""
    value, declared, verified, output, tx = captured_data_fixture(directory)
    run = Path(value["run_directory"])
    evidence = run / verified["evidence"]
    traces = directory / "continuation"
    traces.mkdir(mode=0o700)
    plan_path = directory / "continuation-plan.json"
    original_plan = directory / "original-plan.json"
    verified_path = traces / "final-verification" / "signed.stdout"
    prior = Path(value["prior_result"]).parent
    declared["pilot"]["role"] = "serial"
    declared["healthy_cells"][0]["role"] = "nsr_concurrent"
    write_json(original_plan, declared)
    write_json(Path(value["prior_result"]), dict(structural_fixture_only=True))
    prior_trace = prior / "pilot" / "plans/trace/trace.json"
    write_json(prior_trace, dict(structural_fixture_only=True))
    write_json(prior / "M3" / "plans/trace/trace.json", dict(structural_fixture_only=True))
    write_json(prior / "M3" / "plans/trace/setup/trace.json", dict(structural_fixture_only=True))
    commands = []
    for validator in CENSUS.read(run / "manifest.json")["validators"]:
        log = evidence / (validator["operator_id"] + "-observer.log")
        write_json(log, verified["verified"])
        commands.append(dict(exit_code=0, log_sha256=CENSUS.digest(log)))
    verified["commands"] = commands
    write_json(evidence / "result.json", verified)
    write_json(verified_path, verified)
    stderr = traces / "final-verification" / "signed.stderr"
    write_json(stderr, dict(structural_fixture_only=True))
    index_path = traces / "raw-evidence-sha256.json"
    write_json(index_path, {str(path.relative_to(traces)): CENSUS.digest(path)
        for path in (verified_path, stderr)})
    value.update(original_plan=str(original_plan), original_plan_sha256=CENSUS.digest(original_plan),
        manifest_sha256=CENSUS.digest(run / "manifest.json"),
        prior_evidence_sha256={str(prior_trace): CENSUS.digest(prior_trace)},
        output_directory=str(traces), continuation_harness_sha256=CENSUS.digest(CENSUS.frozen.__file__),
        runtime_build={}, auxiliary_build={})
    write_json(traces / "result.json", dict(signed_replay=verified, cleanup="STOPPED_REAPED",
        status="FAIL", prior_result_sha256=CENSUS.digest(value["prior_result"]),
        raw_evidence_index_sha256=CENSUS.digest(index_path),
        commands=[dict(label="signed-verify", exit_code=0, stdout_sha256=CENSUS.digest(verified_path))]))
    write_json(plan_path, value)
    return value, declared, verified, traces, plan_path, verified_path, output, tx


class BaselineCensusStructuralTests(unittest.TestCase):
    def test_one_financial_warmup_and_all_preparation_placeholders_stay_separate(self):
        for count in (100, 1000):
            with self.subTest(count=count):
                cell, trace, setup = population(count)
                original_trace, original_setup = copy.deepcopy(trace), copy.deepcopy(setup)
                rows = collected(cell, trace, setup)
                self.assertEqual(len(rows), count + 1)
                self.assertEqual(sum(row["sample"] == "measured" for row in rows), count)
                self.assertEqual(sum(row["sample"] == "warmup" for row in rows), 1)
                self.assertEqual(len({row["tx_id_hex"] for row in rows}), count + 1)
                self.assertEqual(rows[-1]["tx_id_hex"], setup["actions"][0]["tx_id_hex"])
                self.assertTrue(all(row["timely_complete"] for row in rows))
                self.assertEqual(trace, original_trace)
                self.assertEqual(setup, original_setup)
                # Preserve the exact original failure: its one-row assumption
                # rejects the actual producer's count+1 setup shape.
                with patch.object(CENSUS.frozen, "read", side_effect=reader(trace, setup)):
                    with self.assertRaisesRegex(CENSUS.b.Refused, "BULK_SETUP_TRACE_REQUIRED"):
                        CENSUS.frozen.collect_rows(cell, Path("/structural-only"), FIXTURE.nsr)

    def test_setup_count_and_warmup_partition_are_strict(self):
        cell, trace, original = population(100)
        for mutate in (
            lambda setup: setup["actions"].pop(),
            lambda setup: setup["actions"].append(copy.deepcopy(setup["actions"][-1])),
            lambda setup: setup["actions"][1].update(sample="warmup"),
            lambda setup: setup["actions"][1].update(sample="other"),
        ):
            setup = copy.deepcopy(original)
            mutate(setup)
            with self.assertRaisesRegex(CENSUS.b.Refused, "BULK_SETUP_PARTITIONS_REQUIRED"):
                collected(cell, trace, setup)

    def test_preparation_placeholder_cannot_hide_a_second_financial_effect(self):
        cell, trace, setup = population(1000)
        setup["actions"][17]["tx_id_hex"] = "f" * 64
        with self.assertRaisesRegex(CENSUS.b.Refused, "BULK_SETUP_PARTITIONS_REQUIRED"):
            collected(cell, trace, setup)

    def test_late_or_missing_warm_milestone_is_not_promoted(self):
        for outcome, milestone in (("FAILED", 70), ("PASS", None), ("PASS", True)):
            cell, trace, setup = population(100)
            setup["actions"][0]["outcome"] = outcome
            setup["actions"][0]["offsets_ns"]["target_notes_spendable"] = milestone
            rows = collected(cell, trace, setup)
            self.assertEqual(len(rows), 101)
            self.assertEqual(rows[-1]["terminal"], outcome)
            self.assertFalse(rows[-1]["timely_complete"])
            self.assertIsNotNone(rows[-1]["tx_id_hex"])

    def test_dispatched_or_uncertain_missing_ids_remain_unknown_not_zero(self):
        with tempfile.TemporaryDirectory(prefix="cec-census-structural-") as raw:
            directory = Path(raw)
            value, declared, verified, output, tx = captured_data_fixture(directory)
            def rows(cell, *_):
                if cell["id"] == "pilot":
                    return [dict(tx_id_hex=tx, sample="pilot", timely_complete=True,
                        checkpoint_height=1, terminal="COMPLETED", dispatched=True)]
                return [dict(tx_id_hex=None, sample="measured", timely_complete=False,
                    checkpoint_height=None, terminal="UNKNOWN", dispatched=dispatch)
                    for dispatch in (True, None, False)]
            with patch.object(CENSUS, "collect_rows", side_effect=rows):
                result = CENSUS.census(value, declared, verified, output, directory / "traces")
            self.assertEqual(result["unique_effects"], 1)
            self.assertEqual(result["known_trace_ids"], 1)
            self.assertEqual(result["unknown_monetary_outcomes"], 2,
                "unknown-ID dispatched/uncertain rows cannot be discarded before census classification")

    def test_source_closure_covers_all_nine_copies_traces_and_prior_pins(self):
        with tempfile.TemporaryDirectory(prefix="cec-census-closure-") as raw:
            value, declared, verified, traces, plan, signed, _, _ = source_closure_fixture(Path(raw))
            inputs = CENSUS.source_inputs(value, declared, verified, traces, plan, signed)
            run = Path(value["run_directory"])
            evidence = run / verified["evidence"]
            required = {plan, signed, Path(value["original_plan"]), Path(value["prior_result"]),
                run / "manifest.json", run / "generated-public.json", evidence / "result.json",
                traces / "result.json", traces / "raw-evidence-sha256.json",
                traces / "final-verification/signed.stderr"}
            prior = Path(value["prior_result"]).parent
            required.update(prior / cell / "plans/trace/trace.json" for cell in ("pilot", "M3"))
            required.add(prior / "M3/plans/trace/setup/trace.json")
            for index in range(9):
                operator = f"v{index:03}"
                required.add(evidence / (operator + "-observer.log"))
                required.update(evidence / operator / f"{kind}-1.json" for kind in ("block", "commit"))
            self.assertEqual(set(inputs), {str(path) for path in required})
            self.assertTrue(all(CENSUS.digest(path) == inputs[str(path)] for path in required))
            CENSUS.check_source_inputs(inputs)
            # Even the ninth copy, unused for JSON monetary projection, belongs
            # to the captured evidence closure and cannot change during census.
            changed = evidence / "v008/commit-1.json"
            changed.write_text('{"changed_during_accounting":true}', encoding="utf-8")
            with self.assertRaisesRegex(CENSUS.b.Refused, "ACCOUNTING_INPUT_CHANGED"):
                CENSUS.check_source_inputs(inputs)

    def test_source_closure_refuses_prior_trace_or_verifier_log_pin_mismatch(self):
        for kind, expected in (("prior", "PRIOR_TRACE_INPUT_PIN"), ("log", "SIGNED_REPLAY_LOG_INPUT_PIN")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="cec-census-pin-") as raw:
                value, declared, verified, traces, plan, signed, _, _ = source_closure_fixture(Path(raw))
                if kind == "prior":
                    changed = Path(next(iter(value["prior_evidence_sha256"])))
                else:
                    changed = Path(value["run_directory"]) / verified["evidence"] / "v008-observer.log"
                changed.write_text('{"changed_before_accounting":true}', encoding="utf-8")
                with self.assertRaisesRegex(CENSUS.b.Refused, expected):
                    CENSUS.source_inputs(value, declared, verified, traces, plan, signed)

    def test_main_binds_exact_input_mapping_in_result_and_source_binding(self):
        # Exercise the real ignored-local/owner-only output guard as well.
        with tempfile.TemporaryDirectory(prefix="cec-census-binding-", dir=ROOT / ".local") as raw:
            value, declared, verified, traces, plan, signed, existing_output, tx = source_closure_fixture(Path(raw))
            output = existing_output.parent / "fresh-result"
            def rows(cell, *_):
                if cell["id"] == "pilot":
                    return [dict(tx_id_hex=tx, sample="pilot", timely_complete=True,
                        checkpoint_height=1, terminal="COMPLETED", dispatched=True)]
                return []
            with patch.object(CENSUS, "collect_rows", side_effect=rows), \
                 patch.object(CENSUS.sys, "argv", ["structural-census", "--plan", str(plan),
                    "--verified", str(signed), "--output", str(output)]), redirect_stdout(io.StringIO()):
                self.assertEqual(CENSUS.main(), 0)
            inputs_path = output / "source-inputs-sha256.json"
            result, binding = CENSUS.read(output / "result.json"), CENSUS.read(output / "source-binding.json")
            expected = CENSUS.source_inputs(value, declared, verified, traces, plan, signed)
            self.assertEqual(CENSUS.read(inputs_path), expected)
            self.assertEqual(result["source_inputs_sha256"], CENSUS.digest(inputs_path))
            self.assertEqual(binding["source_inputs_sha256"], CENSUS.digest(inputs_path))
            self.assertFalse(result["native_started"])
            self.assertEqual(result["original_continuation_status"], "FAIL")

    def test_tx_id_projects_payment_domain_not_outer_raw_hash_or_certificates(self):
        entry = ordinary_entry()
        expected = "eedf225b9e2ebd183474cd0a5cba0f276a8c26a90a1359a96ae6bacced9dfcbb"
        self.assertEqual(CENSUS.native_entry_id(entry), expected)
        self.assertNotEqual(expected, hashlib.sha256(entry).hexdigest())
        self.assertEqual(CENSUS.native_entry_id(ordinary_entry(reserve=b"changed public certificate")), expected)
        changed = bytes(range(114)) + b"\x01" + b"different public structural payment"
        self.assertNotEqual(CENSUS.native_entry_id(ordinary_entry(payment=changed)), expected)

    def test_projection_refuses_trailing_truncated_or_nonordinary_framing(self):
        entry = ordinary_entry()
        for malformed in (entry + b"\x00", entry[:-1], b"\xff\xff\xff\xff",
            frame(frame(b"short") + frame(b"r") + frame(b"p")),
            ordinary_entry(payment=bytes(114) + b"\x02"),
            ordinary_entry(payment=bytes(114) + b"\x03")):
            with self.assertRaises(CENSUS.b.Refused):
                CENSUS.native_entry_id(malformed)


if __name__ == "__main__":
    unittest.main()
