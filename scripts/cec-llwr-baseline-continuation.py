#!/usr/bin/env python3
"""Continue ONLY untouched M4/M5 on one failed, stopped B0 n9.

Plan/preflight never launch native processes or open wallet state. Execution is
one prospectively charged retained continuation; identities, genesis, signing
history and every wallet remain the original run. The frozen baseline harness
supplies preparation, genuine drivers, artifact binding and command cleanup.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import ctypes
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "scripts/cec-llwr-benchmark.py"
ORIGINAL_SHA256 = "b2e2923a9a014a4da1975697337270c317aaf8f0c15a99b5532d890faaf44256"
WHOLE_SECONDS, CLEANUP_SECONDS = 43200, 150
SAFE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")


def baseline():
    with ORIGINAL.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != ORIGINAL_SHA256:
        raise RuntimeError("FROZEN_BASELINE_HARNESS_CHANGED")
    spec = importlib.util.spec_from_file_location("llwr_frozen_baseline", ORIGINAL)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


b = baseline()
need, read, digest = b.need, b.read, b.digest


def safe_code(value):
    return value if type(value) is str and SAFE_CODE.fullmatch(value) else "UNCLASSIFIED_SAFE_FAILURE"


def private_file(path):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "CANONICAL_INPUT_REQUIRED")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
         and info.st_mode & 0o077 == 0, "PRIVATE_INPUT_REQUIRED")
    return path


def prior_evidence(prior, result):
    """Bind only named evidence; never walk wallet/key/signing directories."""
    files = [prior / "result.json"]
    for cell in result["cells"]:
        directory = prior / cell["id"]
        trace = directory / "plans/trace/trace.json"
        need(digest(trace) == cell["trace_sha256"], "PRIOR_TRACE_CHANGED")
        files += [trace, directory / "population.json", directory / "summary.json"]
        for extra in ("drain.json", "metrics.json", "setup/trace.json"):
            path = trace.parent / extra
            if path.exists():
                files.append(path)
    return {str(private_file(path)): digest(path) for path in files}


def validate_prior(run, prior, result, receipt, declared):
    need(result.get("schema") == "cec-llwr-healthy-result-v1"
         and result.get("arm") == "B0" and result.get("attempt_id") == "B0-N9-02"
         and result.get("status") == "FAIL" and result.get("failure_code") == "CELL_PAYMENTS_INCOMPLETE"
         and result.get("cleanup") == "STOPPED_REAPED" and result.get("planned") == 1122,
         "RETAINED_M3_FAILURE_REQUIRED")
    rows = result.get("cells", [])
    need([row.get("id") for row in rows] == ["pilot", "M1-1", "M1-2", "M1-3", "M2", "M3"]
         and all(row.get("status") == "PASS" for row in rows[:-1]), "PRIOR_PHASE_BOUNDARY")
    m3 = rows[-1]
    need(m3.get("status") == "FAIL" and m3.get("planned") == 100
         and m3.get("completed_unique") == 54
         and m3.get("terminal_populations") == dict(BACKLOG=0, COMPLETED=54, FAILED=0,
             INTERRUPTED_UNKNOWN=0, INVALID_EVIDENCE=0, LATE=0, NOT_DISPATCHED=38,
             REJECTED=4, TIMED_OUT=4, UNKNOWN=0), "M3_DENOMINATOR_RETAINED")
    need(receipt.get("schema") == "cec-llwr-b0-n9-supervisor-v1"
         and receipt.get("attempt_id") == result["attempt_id"] and receipt.get("scope") == "outer"
         and receipt.get("status") == "FAIL" and receipt.get("cleanup") == "VERIFIED_STOPPED_REAPED"
         and receipt.get("verified_live_daemon_pids_before_fallback") == [], "PRIOR_SUPERVISOR_REAP_REQUIRED")
    phase = read(run / "LLWR-HEALTHY-PHASE.json")
    need(phase.get("attempt_id") == result["attempt_id"] and phase.get("phase") == "MEASUREMENT_STARTED"
         and phase.get("plan_sha256") == result["plan_sha256"], "ORIGINAL_PHASE_IDENTITY")
    need(prior == run / "evidence/llwr-healthy"
         and not any((prior / name).exists() for name in ("M4", "M5")), "ONLY_UNTOUCHED_CELLS")
    for name in ("input-plan.json", "normalized-plan.json"):
        need(read(run / name) == declared["network_plan"], "RETAINED_NETWORK_PLAN_CHANGED")
    need(digest(run / "manifest.json") == result["manifest_sha256"], "RETAINED_MANIFEST_CHANGED")
    records = read(run / "processes.json", 16 * 1024**2)
    need(records.get("run_id") == read(run / "manifest.json")["run_id"]
         and records.get("manifest_sha256") == result["manifest_sha256"]
         and type(records.get("processes")) is list and len(records["processes"]) == 18
         and all(row.get("terminal") and row.get("controller_reaped") is True
                 for row in records["processes"]), "ORIGINAL_PROCESSES_NOT_REAPED")


def plan(args):
    original_plan = private_file(args.original_plan)
    declared = read(original_plan)
    run = b.private_directory(args.run_dir)
    prior_path, supervisor = private_file(args.prior_result), private_file(args.prior_supervisor)
    prior, receipt = read(prior_path), read(supervisor)
    need(digest(original_plan) == prior.get("plan_sha256")
         and declared.get("source_binding", {}).get("harness_sha256") == ORIGINAL_SHA256,
         "ORIGINAL_PLAN_BINDING")
    validate_prior(run, prior_path.parent, prior, receipt, declared)
    need(re.fullmatch(r"B0-N9-02-C[0-9]{2}", args.attempt_id or ""), "CONTINUATION_ID_REQUIRED")
    output = args.output_dir.absolute()
    need(output.parent.resolve(strict=True) == run / "evidence" and not output.exists()
         and output.name.startswith("llwr-continuation-"), "NEW_RUN_LOCAL_EVIDENCE_REQUIRED")
    value = dict(schema="cec-llwr-baseline-continuation-plan-v1", goal="CEC-LLWR-v1.0", phase="G0",
        status="NOT_RUN", attempt_id=args.attempt_id, kind="retained_continuation",
        prior_attempt_id=prior["attempt_id"], prior_phase="MEASUREMENT_STARTED", only_cells=["M4", "M5"],
        run_directory=str(run), output_directory=str(output), original_plan=str(original_plan),
        original_plan_sha256=digest(original_plan), prior_result=str(prior_path), prior_supervisor=str(supervisor),
        prior_evidence_sha256=prior_evidence(prior_path.parent, prior),
        prior_supervisor_sha256=digest(supervisor), prior_processes_sha256=digest(run / "processes.json"),
        original_phase_sha256=digest(run / "LLWR-HEALTHY-PHASE.json"),
        descriptor_preflight=str(private_file(args.descriptor_preflight)),
        descriptor_preflight_sha256=digest(args.descriptor_preflight), manifest_sha256=prior["manifest_sha256"],
        runtime_build=prior["runtime_build"], auxiliary_build=prior["auxiliary_build"],
        source_binding=declared["source_binding"], frozen_harness_sha256=ORIGINAL_SHA256,
        continuation_harness_sha256=digest(__file__), original_measured_denominator=1122,
        continuation_measured_denominator=1016, continuation_warmups=1,
        m3_retained=dict(status="FAIL", planned=100, completed=54, rejected=4, timed_out=4, not_dispatched=38),
        deadlines=dict(whole_seconds=WHOLE_SECONDS, cleanup_grace_seconds=CLEANUP_SECONDS,
                       original_cells=declared["deadlines"]),
        preservation="No init, re-genesis, wallet reset, replacement identity, M3 repeat, pilot or M2 repeat.",
        final_census="All actual prior/new native effects; original timing outcomes never upgraded by later replay.")
    return value


def check_ledger(value, ledger, plan_hash, executing, invoked=False):
    b.validate_ledger(ledger)  # separate fresh<=12 and retained<=16, unique IDs, current G0.
    rows = ledger["attempts"]
    prior = next((row for row in rows if row["attempt_id"] == value["prior_attempt_id"]), None)
    need(prior is not None and prior.get("kind") == "fresh_initialization"
         and prior.get("outcome") == "FAIL" and prior.get("end") is not None
         and prior.get("state_identity", {}).get("run_directory") == value["run_directory"],
         "PRIOR_LEDGER_FAILURE_MUST_BE_TERMINAL")
    matches = [row for row in rows if row["attempt_id"] == value["attempt_id"]]
    if executing or matches:
        need(len(matches) == 1, "PROSPECTIVE_CONTINUATION_REQUIRED")
        row = matches[0]
        need(row.get("kind") == "retained_continuation" and row.get("prior_attempt_id") == value["prior_attempt_id"]
             and row.get("prior_phase") == value["prior_phase"]
             and row.get("state_identity", {}).get("run_directory") == value["run_directory"]
             and row.get("prospective_plan", {}).get("plan_sha256") == plan_hash
             and row.get("prospective_plan", {}).get("only_cells") == ["M4", "M5"]
             and row.get("outcome") == ("CONTINUATION_INVOKED" if invoked else "NOT_RUN")
             and row.get("end") is None, "CONTINUATION_LEDGER_BINDING")


def ledger_update(args, value, nsr, *, receipt=None, receipt_path=None):
    """The root-authorized ledger transition is durable before native restart."""
    lock_path = args.attempt_ledger.with_suffix(args.attempt_ledger.suffix + ".continuation.lock")
    descriptor = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ledger = read(args.attempt_ledger)
        check_ledger(value, ledger, digest(args.plan), True, invoked=receipt is not None)
        row = next(row for row in ledger["attempts"] if row["attempt_id"] == value["attempt_id"])
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if receipt is None:
            row.update(outcome="CONTINUATION_INVOKED", start_utc=now,
                       continuation_invoked_monotonic_ns=time.monotonic_ns())
            ledger["budget"]["retained_continuations_consumed"] = sum(
                r.get("kind") == "retained_continuation" and r.get("outcome") != "NOT_RUN"
                for r in ledger["attempts"])
        else:
            result_path = Path(value["output_directory"]) / "result.json"
            observed = read(result_path).get("status") if result_path.exists() else "FAIL"
            row.update(outcome=observed if receipt["status"] == "OBSERVED" else "FAIL", end=now,
                cleanup_result=receipt["cleanup"], baseline_healthy_status="FAIL_RETAINED_M3",
                supervisor_receipt_sha256=digest(receipt_path), supervisor_receipt=str(receipt_path),
                continuation_result_sha256=digest(result_path) if result_path.exists() else None)
        nsr.write(args.attempt_ledger, ledger, replace=True)
    finally:
        os.close(descriptor)


def preflight(args, executing=False):
    value = read(private_file(args.plan))
    need(value.get("schema") == "cec-llwr-baseline-continuation-plan-v1"
         and value.get("continuation_harness_sha256") == digest(__file__)
         and value.get("frozen_harness_sha256") == ORIGINAL_SHA256, "CONTINUATION_SOURCE_CHANGED")
    regenerated = plan(argparse.Namespace(original_plan=Path(value["original_plan"]),
        run_dir=Path(value["run_directory"]), prior_result=Path(value["prior_result"]),
        prior_supervisor=Path(value["prior_supervisor"]), output_dir=Path(value["output_directory"]),
        descriptor_preflight=Path(value["descriptor_preflight"]), attempt_id=value["attempt_id"]))
    need(value == regenerated, "PROSPECTIVE_CONTINUATION_CHANGED")
    need(not (Path(value["run_directory"]) / "LLWR-CONTINUATION-M4-M5.json").exists(),
         "CONTINUATION_ALREADY_STARTED")
    if args.attempt_ledger.exists():
        check_ledger(value, read(args.attempt_ledger), digest(args.plan), executing,
                     invoked=getattr(args, "command", None) == "_inner")
    else:
        need(not executing, "LEDGER_REQUIRED_BEFORE_CONTINUATION")
    original_args = argparse.Namespace(plan=Path(value["original_plan"]),
        descriptor_preflight=Path(value["descriptor_preflight"]), runtime_build=value["runtime_build"],
        auxiliary_build=value["auxiliary_build"])
    declared, store, runtime, auxiliary, nsr, host = b.execution_preflight(original_args)
    lab = b.load_module("scripts/cec-lab", "llwr_continuation_lab")
    run = lab.Run(Path(value["run_directory"]))
    need(not any(run.check_process(row) for row in run.processes()), "RETAINED_PROCESS_STILL_LIVE")
    need(run.manifest["mode"] == "cec" and run.manifest["resources"] == b.RESOURCES,
         "RETAINED_RUN_SETTINGS_CHANGED")
    for role, pin in runtime["roles"].items():
        need(run.manifest["binaries"].get(role, {}).get("sha256") == pin["sha256"], "RETAINED_ROLE_CHANGED")
    return value, declared, store, auxiliary, nsr, host, run


def diagnosis(prior_directory):
    trace = read(prior_directory / "M3/plans/trace/trace.json", 1024**3)
    outcomes = Counter(safe_code(row.get("outcome")) for row in trace["actions"])
    errors = Counter(safe_code(row["failure_code"]) for row in trace["actions"] if row.get("failure_code"))
    command_errors = Counter(safe_code(command["error_code"]) for row in trace["actions"]
                             for command in row.get("commands", []) if command.get("error_code"))
    return dict(status="FAIL", planned=100, outcomes=dict(outcomes), fixed_failure_codes=dict(errors),
                fixed_command_codes=dict(command_errors), trace_sha256=digest(prior_directory / "M3/plans/trace/trace.json"),
                cause="NOT_ESTABLISHED_BY_COUNTS_ONLY", private_payloads_exported=False)


def raw_evidence_hashes(output, maximum_files=65536):
    """Hash this new evidence tree only; content remains in private storage."""
    # All maintained future callers share this finite allowance. Explicit lower
    # limits remain possible; the byte and regular-file guards are unchanged.
    need(type(maximum_files) is int and 1 <= maximum_files <= 65536,
         "RAW_EVIDENCE_FILE_LIMIT")
    hashes, total = {}, 0
    for directory, dirs, files in os.walk(output, followlinks=False):
        for name in dirs:
            need(not (Path(directory) / name).is_symlink(), "EVIDENCE_SYMLINK_REFUSED")
        for name in files:
            path = Path(directory) / name
            relative = str(path.relative_to(output))
            if relative in ("result.json", "raw-evidence-sha256.json") or relative.startswith("bin/"):
                continue
            info = path.lstat(); total += info.st_size
            need(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                 and len(hashes) < maximum_files and total <= 4 * 1024**3, "RAW_EVIDENCE_BOUND")
            hashes[relative] = digest(path)
    return hashes


def owned_descendants():
    """This outer subreaper started with no children; never enumerate host jobs."""
    records, pending, seen = [], [os.getpid()], set()
    while pending:
        parent = pending.pop()
        try:
            raw = Path(f"/proc/{parent}/task/{parent}/children").read_text()
        except FileNotFoundError:
            continue
        need(len(raw) <= 16384, "OWNED_CHILD_LIST_BOUND")
        for value in raw.split():
            pid = int(value)
            if pid in seen:
                continue
            seen.add(pid); need(len(seen) <= 1024, "OWNED_DESCENDANT_BOUND")
            try:
                path = Path(f"/proc/{pid}")
                fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
                need(path.stat().st_uid == os.getuid() and int(fields[1]) == parent,
                     "OWNED_DESCENDANT_IDENTITY_CHANGED")
                records.append((pid, fields[19])); pending.append(pid)
            except FileNotFoundError:
                continue
    return records


def kill_owned_descendants():
    records = owned_descendants()
    for pid, ticks in reversed(records):
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            need(fields[19] == ticks, "OWNED_PID_REUSED")
            if fields[0] != "Z":
                os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except FileNotFoundError:
            pass
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            waited, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if not waited:
            time.sleep(0.01)
    need(not owned_descendants(), "OWNED_DESCENDANT_REMAINS")
    return len(records)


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
        need(len(setup) == 1 and setup[0].get("sample") == "warmup", "BULK_SETUP_TRACE_REQUIRED")
        warm = setup[0]
        rows.append(dict(tx_id_hex=warm.get("tx_id_hex"), sample="warmup",
            timely_complete=warm.get("outcome") == "PASS" and all(type(warm.get("offsets_ns", {}).get(k)) is int
                for k in ("final_verified", "checkpoint_inclusion_verified", "target_notes_spendable")),
            checkpoint_height=warm.get("checkpoint", {}).get("height"), terminal=warm.get("outcome")))
    return rows


def census(value, declared, verified, output):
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
        directory = output / cell["id"] if cell["id"] in ("M4", "M5") else prior / cell["id"]
        for row in collect_rows(cell, directory, accounting):
            tx = row.get("tx_id_hex")
            if tx is None:
                need(not row["timely_complete"], "COMPLETE_WITHOUT_PAYMENT_ID")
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


def inner(args):
    value, declared, store, auxiliary, nsr, host, run = preflight(args, executing=True)
    b.require_isolated_namespace(tuple(int(x) for x in args.parent_netns.split(":")))
    need(subprocess.run(["ip", "link", "set", "lo", "up"], stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode == 0,
         "LOOPBACK_SETUP_FAILED")
    common = b.load_module("scripts/cec-contention-recovery.py", "llwr_continuation_lifecycle")
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(36, 1, 0, 0, 0) == 0, "CHILD_SUBREAPER_REQUIRED")
    net = b.load_module("scripts/cec-net-exec.py", "llwr_continuation_net")
    net.drop_namespace_capabilities(libc)
    output = b.private_directory(Path(value["output_directory"]), create=True)
    b.write_new(run.path / "LLWR-CONTINUATION-M4-M5.json", dict(schema="cec-llwr-retained-phase-once-v1",
        attempt_id=value["attempt_id"], prior_attempt_id=value["prior_attempt_id"], plan_sha256=digest(args.plan),
        phase="CONTINUATION_STARTED", only_cells=["M4", "M5"]))
    images = {}; image_dir = output / "bin"; image_dir.mkdir(mode=0o700)
    for role in ("nsr_sequential", "nsr_concurrent"):
        pin = auxiliary["roles"][role]; images[role] = image_dir / role
        store.materialize(pin["sha256"], images[role], pin["bytes"])
    result = dict(schema="cec-llwr-baseline-continuation-result-v1", status="RUNNING",
        attempt_id=value["attempt_id"], prior_attempt_id=value["prior_attempt_id"],
        original_measured_denominator=1122, planned=1016, excluded_warmup_actions=1,
        baseline_healthy_status="FAIL_RETAINED_M3", prior_result_sha256=digest(value["prior_result"]),
        m3_diagnosis=diagnosis(Path(value["prior_result"]).parent), source_binding=value["source_binding"],
        runtime_build=value["runtime_build"], auxiliary_build=value["auxiliary_build"],
        manifest_sha256=value["manifest_sha256"], plan_sha256=digest(args.plan), cells=[], commands=[],
        host=host, cleanup="PENDING")
    nsr.write(output / "result.json", result)
    commands = result["commands"]
    def interrupted(_number, _frame):
        raise b.Refused("CONTINUATION_SUPERVISOR_INTERRUPTED")
    signal.signal(signal.SIGINT, interrupted); signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted); signal.alarm(WHOLE_SECONDS)
    try:
        result["timer_readbacks"] = nsr.check_timers(run)
        run.start()
        accounting = b.load_module("scripts/cec-nsr-accounting.py", "llwr_continuation_accounting")
        for cell in [row for row in declared["healthy_cells"] if row["id"] in ("M4", "M5")]:
            directory = output / cell["id"]; directory.mkdir(mode=0o700)
            status = run.status(); need(status["ready"], "NETWORK_NOT_READY")
            start = [node["health"]["height"] for node in status["nodes"]]
            preparation = argparse.Namespace(run_dir=run.path, manifest_sha256=run.manifest_hash,
                run_id=run.manifest["run_id"], plan=Path(value["original_plan"]), cell=cell["id"], output_dir=directory / "plans")
            b.prepare_cell(preparation)
            selected = preparation.output_dir / ("concurrent-plan.json" if cell["role"] == "nsr_concurrent" else "reference-plan.json")
            logs = directory / "logs"; logs.mkdir(mode=0o700)
            seconds = 8470 if cell["id"] == "M4" else 5520
            code = b.supervised_command(common, [str(images[cell["role"]]), "--plan", str(selected)],
                logs, "driver", seconds, commands, allow_failure=True)
            trace_path = preparation.output_dir / "trace/trace.json"
            trace = read(trace_path, 1024**3)
            drain_path = trace_path.parent / "drain.json"
            expected = 1000 if cell["id"] == "M4" else 16
            population = accounting.action_population(trace, expected,
                drain=read(drain_path, 128 * 1024**2) if drain_path.exists() else None, trace_sha256=digest(trace_path))
            b.write_new(directory / "population.json", population)
            summary = dict(id=cell["id"], planned=expected, status="PASS" if code == 0 and population["completed_unique"] == expected else "FAIL",
                driver_exit_code=code, completed_unique=population["completed_unique"], terminal_populations=population["terminal_populations"],
                trace_sha256=digest(trace_path), population_sha256=digest(directory / "population.json"),
                driver_sha256=digest(images[cell["role"]]), start_heights=start,
                end_heights=[node["health"]["height"] for node in run.status()["nodes"]],
                fixed_offer_seconds=250 if cell["id"] == "M4" else None, fixed_drain_seconds=600,
                runtime_retained=False, source_applicability="Frozen genuine production Wallet preparation/drivers; M4 dispatch bypasses measured wallet runtime.")
            b.write_new(directory / "summary.json", summary); result["cells"].append(summary)
            nsr.write(output / "result.json", result, replace=True)
            # A valid observed cell FAIL never prevents the other untouched cell.
        logs = output / "final-verification"; logs.mkdir(mode=0o700)
        result["signed_replay"] = b.supervised_command(common,
            [sys.executable, "-B", str(ROOT / "scripts/cec-lab"), "verify", "--run-dir", str(run.path)],
            logs, "signed-verify", 1800, commands, parse_json=True)
        result["monetary_census"] = b.supervised_command(common,
            [sys.executable, "-B", str(Path(__file__).resolve()), "_census", "--plan", str(args.plan),
             "--verified", str(logs / "signed-verify.stdout")], logs, "native-census", 1200, commands, parse_json=True)
        result["status"] = "CONTINUATION_OBSERVED" if all(r["status"] == "PASS" for r in result["cells"]) else "CONTINUATION_CELLS_FAILED"
    except BaseException as error:
        result["status"] = "FAIL"
        result["failure_code"] = safe_code(str(error)) if isinstance(error, (b.Refused, common.Refused, nsr.Refused)) else "CONTINUATION_INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
    finally:
        signal.alarm(CLEANUP_SECONDS)
        try:
            run.stop(); common.reap_daemons(run)
            need(not any(run.check_process(row) for row in run.processes()), "OWNED_PROCESS_REMAINS")
            result["cleanup"] = "STOPPED_REAPED"
        except BaseException:
            result["cleanup"] = "FAILED"; result["status"] = "FAIL"
        finally:
            signal.alarm(0)
        try:
            hashes = raw_evidence_hashes(output)
            b.write_new(output / "raw-evidence-sha256.json", hashes)
            result["raw_evidence_index_sha256"] = digest(output / "raw-evidence-sha256.json")
        except BaseException:
            result["status"] = "FAIL"; result["failure_code"] = "RAW_EVIDENCE_INDEX_FAILED"
        nsr.write(output / "result.json", result, replace=True)
    return dict(status=result["status"], baseline_healthy_status="FAIL_RETAINED_M3", planned=1016, cleanup=result["cleanup"])


def execute(args):
    value, _, _, _, nsr, _, run = preflight(args, executing=True)
    common = b.load_module("scripts/cec-contention-recovery.py", "llwr_continuation_outer")
    need(ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0, "OUTER_SUBREAPER_REQUIRED")
    need(not owned_descendants(), "OUTER_MUST_BEGIN_WITHOUT_CHILDREN")
    parent = Path("/proc/self/ns/net").stat()
    evidence = run.path / "evidence"
    stdout = evidence / (value["attempt_id"] + "-supervisor.stdout")
    stderr = evidence / (value["attempt_id"] + "-supervisor.stderr")
    timing = evidence / (value["attempt_id"] + "-supervisor.resources")
    receipt_path = evidence / (value["attempt_id"] + "-supervisor-receipt.json")
    for path in (stdout, stderr, timing, receipt_path):
        need(not path.exists(), "CONTINUATION_SUPERVISOR_ALREADY_STARTED")
    receipt = dict(schema="cec-llwr-continuation-supervisor-v1", attempt_id=value["attempt_id"],
        status="RUNNING", cleanup="PENDING", whole_deadline_seconds=WHOLE_SECONDS,
        cleanup_grace_seconds=CLEANUP_SECONDS, plan_sha256=digest(args.plan), supervisor_sha256=digest(__file__))
    argv = ["/usr/bin/time", "-v", "-o", str(timing), "unshare", "--user", "--map-current-user", "--keep-caps", "--net", sys.executable, "-B",
            str(Path(__file__).resolve()), "_inner", "--plan", str(args.plan.absolute()),
            "--attempt-ledger", str(args.attempt_ledger.absolute()), "--parent-netns", f"{parent.st_dev}:{parent.st_ino}"]
    def interrupted(_number, _frame):
        raise b.Refused("OUTER_SUPERVISOR_INTERRUPTED")
    signal.signal(signal.SIGINT, interrupted); signal.signal(signal.SIGTERM, interrupted)
    environment = {key: val for key, val in os.environ.items() if key in
        {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "LD_LIBRARY_PATH"}}
    environment.update(CEC_LAB_REPOSITORY=str(ROOT), CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"),
                       RAYON_NUM_THREADS="2", GOMAXPROCS="1")
    child = None
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            ledger_update(args, value, nsr)
            child = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                     env=environment, start_new_session=True)
            receipt.update(pid=child.pid, started_monotonic_ns=time.monotonic_ns())
            child.wait(timeout=WHOLE_SECONDS)
            receipt.update(exit_code=child.returncode, status="OBSERVED" if child.returncode == 0 else "FAIL")
    except BaseException:
        receipt["status"] = "FAIL"; receipt["failure_code"] = "OUTER_DEADLINE_OR_EXECUTION_FAILURE"
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN); signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGALRM, interrupted); signal.alarm(CLEANUP_SECONDS - 10)
        try:
            if child is not None:
                common.stop_group(child, 110)
            # Host-side exact retained process records permit fallback without API access.
            run.stop(); common.reap_daemons(run)
            need(not any(run.check_process(row) for row in run.processes()), "OWNED_PROCESS_REMAINS")
            receipt["cleanup"] = "VERIFIED_STOPPED_REAPED"
        except BaseException:
            receipt["cleanup"] = "FAILED"; receipt["status"] = "FAIL"
        finally:
            signal.alarm(0)
            try:
                receipt["fallback_owned_descendants_reaped"] = kill_owned_descendants()
            except BaseException:
                receipt["cleanup"] = "FAILED"; receipt["status"] = "FAIL"
        result_path = Path(value["output_directory"]) / "result.json"
        receipt.update(finished_monotonic_ns=time.monotonic_ns(),
            stdout_sha256=digest(stdout) if stdout.exists() else None, stderr_sha256=digest(stderr) if stderr.exists() else None,
            result_sha256=digest(result_path) if result_path.exists() else None,
            resource_time_sha256=digest(timing) if timing.exists() else None,
            resource_scope="time(1) inclusive CPU and maximum child RSS; not aggregate peak memory")
        b.write_new(receipt_path, receipt)
        ledger_update(args, value, nsr, receipt=receipt, receipt_path=receipt_path)
    return {key: receipt[key] for key in ("status", "cleanup", "attempt_id")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    planning = commands.add_parser("plan")
    for name in ("original-plan", "run-dir", "prior-result", "prior-supervisor", "output-dir", "descriptor-preflight", "plan-out"):
        planning.add_argument("--" + name, required=True, type=Path)
    planning.add_argument("--attempt-id", required=True)
    for name in ("preflight", "execute", "_inner"):
        item = commands.add_parser(name)
        item.add_argument("--plan", required=True, type=Path)
        item.add_argument("--attempt-ledger", required=True, type=Path)
        if name == "_inner":
            item.add_argument("--parent-netns", required=True)
    item = commands.add_parser("_census")
    item.add_argument("--plan", required=True, type=Path)
    item.add_argument("--verified", required=True, type=Path)
    args = parser.parse_args(); os.umask(0o077)
    if args.command == "plan":
        value = plan(args)
        b.private_directory(args.plan_out.absolute().parent)
        b.write_new(args.plan_out, value)
        result = dict(status="NOT_RUN", plan_sha256=digest(args.plan_out), planned=1016, native_started=False)
    elif args.command == "preflight":
        value, *_ = preflight(args)
        result = dict(status="NOT_RUN", preflight="PASS", execution_authorized=False, native_started=False,
                      attempt_id=value["attempt_id"], planned=1016)
    elif args.command == "execute":
        result = execute(args)
    elif args.command == "_inner":
        need(re.fullmatch(r"[0-9]+:[0-9]+", args.parent_netns), "PARENT_NAMESPACE_REQUIRED")
        result = inner(args)
    else:
        value = read(args.plan)
        need(value["continuation_harness_sha256"] == digest(__file__), "CENSUS_SOURCE_CHANGED")
        result = census(value, read(value["original_plan"]), read(args.verified), Path(value["output_directory"]))
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 1 if result.get("status") == "FAIL" or result.get("cleanup") == "FAILED" else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (b.Refused, OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        print(json.dumps(dict(status="BLOCKED", failure_code="CONTINUATION_PREFLIGHT_OR_EVIDENCE_REFUSED")), file=sys.stderr)
        raise SystemExit(1)
