#!/usr/bin/env python3
"""Offline accounting of retained B0 evidence; never starts native processes.

The original failed collector remains immutable. The fixed collector separates
one financial setup warmup from N preparation placeholders without claiming
those placeholders are payments. Original timing outcomes remain unchanged.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("llwr_frozen_baseline_continuation_census", ROOT / "scripts/cec-llwr-baseline-continuation.py")
frozen = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = frozen
spec.loader.exec_module(frozen)
b, need, read, digest = frozen.b, frozen.need, frozen.read, frozen.digest

def framed(raw, offset, maximum):
    need(offset + 4 <= len(raw), "NATIVE_RECEIPT_FRAMING")
    count = int.from_bytes(raw[offset:offset + 4], "little")
    offset += 4
    need(count <= maximum and offset + count <= len(raw), "NATIVE_RECEIPT_BOUND")
    return raw[offset:offset + count], offset + count


def native_entry_id(raw):
    # Projection of genuine v0 Ledger::entry_id only AFTER full signed replay.
    receipt, end = framed(raw, 0, b.LIMITS["max_checkpoint_bytes"])
    need(end == len(raw), "NATIVE_ENTRY_TRAILING_BYTES")
    payment, end = framed(receipt, 0, b.LIMITS["max_transaction_bytes"])
    need(len(payment) >= 115 and payment[114] == 1, "ONLY_ORDINARY_V0_PAYMENT_EFFECTS")
    for _ in range(2):
        _, end = framed(receipt, end, 65536)
    need(end == len(receipt), "NATIVE_RECEIPT_TRAILING_BYTES")
    domain = b"CEC\0" + (5).to_bytes(2, "little") + b"TX-ID" + (1).to_bytes(2, "little")
    return hashlib.sha256(domain + len(payment).to_bytes(8, "little") + payment).hexdigest()


def source_inputs(value, declared, verified, traces, plan_path, verified_path):
    """Pin the exact retained inputs before accounting, including all nine copies.

    These hashes close the accounting read, rather than creating a new replay
    capability or replacing the retained genuine signed verifier results.
    """
    run = Path(value["run_directory"])
    manifest = read(run / "manifest.json")
    need(len(manifest["validators"]) == 9, "NINE_NATIVE_INPUT_COPIES_REQUIRED")
    paths = {Path(plan_path), Path(verified_path), Path(value["original_plan"]),
             Path(value["prior_result"]), traces / "result.json", run / "manifest.json",
             run / "generated-public.json"}
    need(digest(value["original_plan"]) == value["original_plan_sha256"], "ORIGINAL_PLAN_INPUT_PIN")
    need(digest(run / "manifest.json") == value["manifest_sha256"], "ORIGINAL_MANIFEST_INPUT_PIN")
    for name, expected in value["prior_evidence_sha256"].items():
        path = Path(name)
        need(digest(path) == expected, "PRIOR_TRACE_INPUT_PIN")
        paths.add(path)
    original = read(traces / "result.json")
    need(digest(value["prior_result"]) == original["prior_result_sha256"], "PRIOR_RESULT_INPUT_PIN")
    index_path = traces / "raw-evidence-sha256.json"
    need(digest(index_path) == original["raw_evidence_index_sha256"], "CONTINUATION_INPUT_INDEX_PIN")
    paths.add(index_path)
    for relative, expected in read(index_path).items():
        path = traces / relative
        need(path.resolve(strict=True) == path and path.is_relative_to(traces), "INPUT_INDEX_PATH_BOUND")
        need(digest(path) == expected, "CONTINUATION_TRACE_INPUT_PIN")
        paths.add(path)
    evidence = run / verified["evidence"]
    need(evidence.resolve(strict=True) == evidence and evidence.is_relative_to(run / "evidence"),
         "SIGNED_REPLAY_EVIDENCE_REQUIRED")
    need(read(evidence / "result.json") == verified, "SIGNED_REPLAY_RESULT_INPUT_PIN")
    paths.add(evidence / "result.json")
    for validator, command in zip(manifest["validators"], verified["commands"], strict=True):
        operator = validator["operator_id"]
        log = evidence / (operator + "-observer.log")
        need(command["exit_code"] == 0 and digest(log) == command["log_sha256"]
             and read(log) == verified["verified"], "SIGNED_REPLAY_LOG_INPUT_PIN")
        paths.add(log)
        for height in range(1, verified["height"] + 1):
            for kind in ("block", "commit"):
                paths.add(evidence / operator / f"{kind}-{height}.json")
    prior = Path(value["prior_result"]).parent
    for cell in [declared["pilot"]] + declared["healthy_cells"]:
        directory = traces / cell["id"] if cell["id"] in ("M4", "M5") else prior / cell["id"]
        paths.add(directory / "plans/trace/trace.json")
        if cell["role"] == "nsr_concurrent":
            paths.add(directory / "plans/trace/setup/trace.json")
    return {str(path): digest(path) for path in sorted(paths)}


def check_source_inputs(inputs):
    for name, expected in inputs.items():
        need(digest(name) == expected, "ACCOUNTING_INPUT_CHANGED")


def collect_rows(cell, directory, accounting):
    trace = read(directory / "plans/trace/trace.json", 1024**3)
    if cell["cell"] == "M2":
        need(trace.get("schema") == "cec-llwr-baseline-warm-trace-v1"
             and len(trace.get("observations", [])) == 6, "PRIOR_WARM_TRACE_REQUIRED")
        return [dict(tx_id_hex=row.get("tx_id_hex"), sample=row["sample"], timely_complete=row.get("status") == "PASS"
                     and all(row.get(k) is True for k in ("dispatched", "authenticated_final", "checkpointed", "spendable")),
                     checkpoint_height=row.get("checkpoint_height"), terminal=row.get("status"))
                for row in trace["observations"]]
    expected = sum(row["sample"] == "measured" for row in cell["actions"])
    population = accounting.action_population(trace, expected)
    rows = [dict(row, sample="pilot" if cell["cell"] == "PILOT" else "measured")
            for row in population["actions"]]
    rows += [dict(row, sample="warmup") for row in population["excluded_warmup"]]
    if cell["role"] == "nsr_concurrent":
        setup = read(directory / "plans/trace/setup/trace.json")["actions"]
        warmups = [row for row in setup if row.get("sample") == "warmup"]
        need(len(setup) == expected + 1 and len(warmups) == 1
             and all(row.get("sample") in ("warmup", "measured") for row in setup)
             and all(row.get("tx_id_hex") is None for row in setup if row.get("sample") == "measured"),
             "BULK_SETUP_PARTITIONS_REQUIRED")
        warm = warmups[0]
        rows.append(dict(tx_id_hex=warm.get("tx_id_hex"), sample="warmup",
            timely_complete=warm.get("outcome") == "PASS" and all(type(warm.get("offsets_ns", {}).get(k)) is int
                for k in ("final_verified", "checkpoint_inclusion_verified", "target_notes_spendable")),
            checkpoint_height=warm.get("checkpoint", {}).get("height"), terminal=warm.get("outcome")))
    return rows


def census(value, declared, verified, output, traces):
    need(verified.get("status") == "PASS" and verified.get("validators") == 9,
         "ALL_NINE_SIGNED_REPLAYS_REQUIRED")
    run = Path(value["run_directory"])
    height = verified["height"]
    need(type(height) is int and 1 <= height <= 4096, "PINNED_FULL_REPLAY_HEIGHT_BOUND")
    evidence = run / verified["evidence"]
    need(evidence.resolve(strict=True) == evidence and evidence.is_relative_to(run / "evidence"),
         "SIGNED_REPLAY_EVIDENCE_REQUIRED")
    manifest = read(run / "manifest.json")
    blocks_dir = evidence / manifest["validators"][0]["operator_id"]
    native_ids, raw_hashes, block_hashes, total_bytes = {}, [], {}, 0
    for number in range(1, height + 1):
        path = blocks_dir / f"block-{number}.json"
        info = path.lstat(); total_bytes += info.st_size
        need(total_bytes <= 1024**3, "NATIVE_HISTORY_BYTE_BOUND")
        envelope = read(path, 48 * 1024**2)
        need(envelope.get("error") is None, "SIGNED_BLOCK_RPC_ERROR")
        block = envelope.get("result", envelope)
        need(int(block["block"]["header"]["height"]) == number, "SIGNED_BLOCK_SEQUENCE")
        block_hashes[number] = block["block_id"]["hash"].lower()
        entries = block["block"]["data"].get("txs") or []
        need(len(entries) <= 1024, "SIGNED_BLOCK_ENTRY_BOUND")
        for text in entries:
            need(type(text) is str and len(text) <= 2 * b.LIMITS["max_checkpoint_bytes"], "SIGNED_ENTRY_BOUND")
            raw = base64.b64decode(text, validate=True)
            tx = native_entry_id(raw)
            need(tx not in native_ids, "DUPLICATE_NATIVE_MONETARY_ID")
            native_ids[tx] = number
            raw_hashes.append(hashlib.sha256(raw).hexdigest())
    need(block_hashes[height] == verified["verified"]["native_tip_hex"].lower(), "SIGNED_CENSUS_HEAD_PIN")
    accounting = b.load_module("scripts/cec-nsr-accounting.py", "llwr_continuation_accounting_census")
    known, completed, native_partitions, unknown, accounted = {}, set(), Counter(), [], []
    prior = Path(value["prior_result"]).parent
    for cell in [declared["pilot"]] + declared["healthy_cells"]:
        directory = traces / cell["id"] if cell["id"] in ("M4", "M5") else prior / cell["id"]
        for row in collect_rows(cell, directory, accounting):
            tx = row.get("tx_id_hex")
            if tx is None:
                need(not row["timely_complete"], "COMPLETE_WITHOUT_PAYMENT_ID")
                if row.get("dispatched") is not False:
                    unknown.append(None)
                accounted.append(dict(cell=cell["id"], sample=row["sample"], tx_id_hex=None,
                    original_terminal=row["terminal"], timely_complete=False,
                    native_height=None, monetary_at_captured_head="NOT_DISPATCHED" if row.get("dispatched") is False else "UNKNOWN_WITHOUT_PAYMENT_ID"))
                continue
            need(type(tx) is str and b.HEX.fullmatch(tx) and tx not in known, "UNIQUE_TRACE_MONETARY_ID")
            known[tx] = row["sample"]
            included = tx in native_ids
            if row["timely_complete"]:
                need(included, "STRICT_COMPLETE_MISSING_FROM_SIGNED_LEDGER")
                # Warm adapter exposes checkpointed=true without numeric height.
                if cell["cell"] != "M2":
                    need(type(row["checkpoint_height"]) is int
                         and native_ids[tx] == row["checkpoint_height"], "STRICT_CHECKPOINT_INCLUSION_MISMATCH")
                completed.add(tx)
            if included:
                native_partitions[row["sample"]] += 1
            elif row.get("dispatched") is not False and not row["timely_complete"]:
                unknown.append(tx)
            accounted.append(dict(cell=cell["id"], sample=row["sample"], tx_id_hex=tx,
                original_terminal=row["terminal"], timely_complete=row["timely_complete"],
                native_height=native_ids.get(tx), monetary_at_captured_head="COMMITTED" if included else "NOT_PRESENT_AT_CAPTURED_HEAD"))
    need(set(native_ids) <= set(known), "UNACCOUNTED_NATIVE_EFFECT")
    generated = read(run / "generated-public.json")
    state = verified["verified"]
    funded = sum(int(x) for wallet in declared["network_plan"]["wallets"] for x in wallet["allocations_atomic"])
    effects = len(native_ids); slots = generated["tree_size"] + 2 * effects
    need(funded == declared["funded_atomic"] == int(generated["issued_atomic"]) == 112514
         and int(state["issued_atomic"]) == funded and int(state["burned_atomic"]) == effects
         and int(state["spent_count"]) == slots and int(state["tree_size"]) == slots,
         "SIGNED_CENSUS_FEE_CONSERVATION")
    b.write_new(output / "monetary-actions.json", accounted)
    b.write_new(output / "native-entry-hashes.json", raw_hashes)
    return dict(status="PASS", scoped_claim="ALL_ACTUAL_EFFECTS_AT_CAPTURED_SIGNED_HEAD_ACCOUNTED",
        height=height, unique_effects=effects, native_entries=effects, partitions=dict(native_partitions),
        issued_atomic=str(funded), burned_atomic=str(effects), conserved_unburned_atomic=str(funded-effects),
        spent_count=slots, tree_size=slots, genesis_slot_count=generated["tree_size"], ordinary_added_slots=2*effects,
        known_trace_ids=len(known), timely_completed_trace_ids=len(completed),
        unknown_monetary_outcomes=len(unknown), unknown_definition="Dispatched/uncertain original actions absent at captured head; not permission to retry.",
        original_measured_denominator=1122, original_m3_outcome="FAIL_RETAINED",
        unique_id_set_sha256=hashlib.sha256(b.encoded(sorted(native_ids))).hexdigest(),
        actions_sha256=digest(output / "monetary-actions.json"), entry_hashes_sha256=digest(output / "native-entry-hashes.json"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--verified", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    value = read(args.plan)
    need(value["continuation_harness_sha256"] == digest(frozen.__file__), "FROZEN_CENSUS_HELPER_CHANGED")
    traces = b.private_directory(Path(value["output_directory"]))
    original = read(traces / "result.json")
    verified = read(args.verified)
    need(original["signed_replay"] == verified and original["cleanup"] == "STOPPED_REAPED", "RETAINED_SIGNED_REPLAY_AND_CLEANUP_REQUIRED")
    command = [row for row in original["commands"] if row["label"] == "signed-verify"]
    need(len(command) == 1 and command[0]["exit_code"] == 0 and command[0]["stdout_sha256"] == digest(args.verified), "SIGNED_REPLAY_OUTPUT_PIN_REQUIRED")
    need(args.output.is_absolute() and not args.output.exists(), "FRESH_PRIVATE_ACCOUNTING_DIRECTORY_REQUIRED")
    output = b.private_directory(args.output, create=True)
    declared = read(value["original_plan"])
    inputs = source_inputs(value, declared, verified, traces, args.plan, args.verified)
    result = census(value, declared, verified, output, traces)
    check_source_inputs(inputs)
    b.write_new(output / "source-inputs-sha256.json", inputs)
    result["source_inputs_sha256"] = digest(output / "source-inputs-sha256.json")
    result.update(schema="cec-llwr-offline-baseline-census-v1", native_started=False,
        original_continuation_status=original["status"], original_census_failure_retained=True)
    b.write_new(output / "source-binding.json", dict(
        schema="cec-llwr-offline-census-binding-v1", collector_sha256=digest(__file__),
        original_helper_sha256=digest(frozen.__file__), plan_sha256=digest(args.plan),
        original_result_sha256=digest(traces / "result.json"), signed_replay_sha256=digest(args.verified),
        source_inputs_sha256=result["source_inputs_sha256"],
        runtime_build=value["runtime_build"], auxiliary_build=value["auxiliary_build"],
        original_timing_outcomes_unchanged=True, output_scope="READ_ONLY_NATIVE_HISTORY_AND_TRACES_NEW_ACCOUNTING_ARTIFACTS"))
    b.write_new(output / "result.json", result)
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except b.Refused as error:
        print(json.dumps(dict(status="FAIL", failure_code=frozen.safe_code(str(error))), sort_keys=True), file=sys.stderr)
        raise SystemExit(1)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        print('{"status":"FAIL","failure_code":"OFFLINE_BASELINE_CENSUS_REFUSED"}', file=sys.stderr)
        raise SystemExit(1)
