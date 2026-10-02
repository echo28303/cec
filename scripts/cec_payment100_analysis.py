#!/usr/bin/env python3
"""Bounded post-run analysis; creates private staging, never publishes evidence.

Only numeric sample/validator indices and fixed labels leave the private inputs.
Stage elapsed spans overlap: they are not additive CPU or transit measurements.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re

from cec_payment100_stats import counter_delta, interval_cpu, summarize_ns

SECOND = 1_000_000_000
FILE_LIMIT = 512 * 1024 * 1024
ROLES = {"validator", "native", "benchmark", "operator", "wallet", "verifier"}
POINT_SPANS = {
    "wallet_open": ("wallet_open_started", "wallet_open_complete"),
    "bootstrap": ("bootstrap_started", "bootstrap_complete"),
    "verified_history_sync": ("verified_history_sync_started", "verified_history_sync_complete"),
    "native_unsigned_build_and_encryption": ("native_unsigned_started", "native_unsigned_complete"),
    "native_proof": ("native_proof_started", "native_proof_complete"),
    "native_authorization": ("native_authorization_started", "native_authorization_complete"),
    "native_build": ("native_build_started", "native_build_complete"),
    "local_payment_verification": ("wallet_local_verification_started", "wallet_local_verification_complete"),
    "journal_sync": ("wallet_journal_sync_started", "wallet_journal_sync_complete"),
    "payment_preparation": ("wallet_prepare_started", "wallet_prepare_complete"),
    "submit_rpc": ("submit_request_started", "submit_request_complete"),
    "receipt_fetch_rpc": ("receipt_fetch_started", "receipt_fetch_complete"),
    "recipient_verification": ("recipient_verification_started", "recipient_verification_complete"),
}
DURATION_STAGES = (
    "wallet_unlock_open", "crypto_genesis_initialization", "history_download",
    "history_native_verification_ledger_replay", "wallet_scan",
    "wallet_scan_witness_reconstruction", "wallet_scan_persistence",
    "receipt_decode_verify", "sender_selection_witnesses", "history_read_busy",
    "history_read_backoff",
)
COUNTERS = ("minor_faults", "major_faults", "voluntary_context_switches",
            "nonvoluntary_context_switches")
IO_COUNTERS = ("rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes", "cancelled_write_bytes")


def number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def read_json(path):
    path = Path(path)
    if path.stat().st_size > FILE_LIMIT:
        raise ValueError("ANALYSIS_INPUT_LIMIT")
    return json.loads(path.read_bytes())


def events(path):
    path = Path(path)
    if not path.exists():
        return []
    if path.stat().st_size > FILE_LIMIT:
        raise ValueError("ANALYSIS_INPUT_LIMIT")
    result = []
    with path.open("rb") as stream:
        for line in stream:
            if len(line) > 1024 * 1024:
                raise ValueError("ANALYSIS_EVENT_LIMIT")
            if line.strip():
                row = json.loads(line)
                if isinstance(row, dict):
                    result.append(row)
    return result


def at(rows, stage):
    values = [number(row.get("ts_ns")) for row in rows if row.get("stage") == stage]
    return min((value for value in values if value is not None), default=None)


def span(first, last):
    return counter_delta(number(first), number(last))


def stage_spans(rows):
    result = {name: span(at(rows, start), at(rows, end))
              for name, (start, end) in POINT_SPANS.items()}
    for stage in DURATION_STAGES:
        values = [number(row.get("duration_ns")) for row in rows
                  if row.get("stage") == stage and row.get("phase") == "end"]
        known = [value for value in values if value is not None]
        result[stage] = sum(known) if known and len(known) == len(values) else None
    return result


def decryption(rows):
    """Exclusive observed attempt classes; duplicates are not counted twice."""
    groups = {name: [] for name in ("matched_new", "matched_duplicate", "missed", "unclassified")}
    for row in rows:
        if row.get("stage") != "note_trial_decrypt":
            continue
        match, duplicate = number(row.get("matches")), number(row.get("duplicates"))
        if match == 1 and duplicate == 0:
            group = "matched_new"
        elif match == 1 and duplicate == 1:
            group = "matched_duplicate"
        elif match == 0 and duplicate == 0:
            group = "missed"
        else:
            group = "unclassified"
        groups[group].append(number(row.get("duration_ns")))
    return {name: {"attempts": len(values), "observed_duration_ns": sum(value for value in values if value is not None),
                   "missing_durations": sum(value is None for value in values),
                   "duration_summary": summarize_ns(values)} for name, values in groups.items()}


def collector_spans(rows):
    """Use collector's real attempt/quorum fields, never infer votes from replies."""
    grouped = defaultdict(list)
    for row in rows:
        if row.get("stage") in {"RESERVE", "PUBLISH"}:
            grouped[(row["sample"], row["validator_index"], row["stage"], number(row.get("attempt")))].append(row)
    output = []
    for (sample, validator, stage, attempt), group in sorted(grouped.items(), key=lambda item: str(item[0])):
        starts = [number(row.get("ts_ns")) for row in group
                  if row.get("origin") == "COLLECTOR" and row.get("outcome") == "STARTED"]
        started = min((value for value in starts if value is not None), default=None)
        replies = [row for row in group if number(row.get("peer_index")) is not None]
        first = min((number(row.get("ts_ns")) for row in replies if number(row.get("ts_ns")) is not None), default=None)
        success = min((number(row.get("ts_ns")) for row in replies
                       if row.get("outcome") == "SUCCESS" and number(row.get("ts_ns")) is not None), default=None)
        quorum_rows = [row for row in group if row.get("origin") == "COLLECTOR"
                       and row.get("outcome") == "SUCCESS" and number(row.get("quorum")) is not None
                       and number(row.get("verified_votes")) is not None
                       and row["verified_votes"] >= row["quorum"]]
        quorum = min((number(row.get("ts_ns")) for row in quorum_rows if number(row.get("ts_ns")) is not None), default=None)
        output.append({"sample": sample, "validator_index": validator, "phase": stage.lower(), "attempt": attempt,
                       "first_response_ns": span(started, first), "first_successful_response_ns": span(started, success),
                       "quorum_ns": span(started, quorum), "response_count": len(replies),
                       "successful_response_count": sum(row.get("outcome") == "SUCCESS" for row in replies),
                       "observed_quorum": quorum is not None})
    return output


def coordinator_spans(rows):
    grouped = defaultdict(dict)
    for row in rows:
        sample, attempt = number(row.get("sample")), number(row.get("attempt"))
        if sample is None or not 1 <= sample <= 100 or attempt is None:
            continue
        stage = row.get("stage")
        if stage in {"receiver_poll_started", "receiver_poll_finished"}:
            grouped[(sample, "poll", attempt)][stage] = row
        elif stage in {"receiver_processing_scheduled", "receiver_worker_start"}:
            grouped[(sample, "receiver", attempt)][stage] = row
    output = []
    for (sample, operation, attempt), stages in sorted(grouped.items()):
        if operation == "poll":
            start, end = stages.get("receiver_poll_started", {}), stages.get("receiver_poll_finished", {})
            output.append({"sample": sample, "operation": operation, "attempt": attempt,
                           "scheduler_delay_ns": span(start.get("scheduled_ns"), start.get("ts_ns")),
                           "worker_queue_ns": None, "rpc_elapsed_ns": span(start.get("ts_ns"), end.get("ts_ns"))})
        else:
            scheduled, start = stages.get("receiver_processing_scheduled", {}), stages.get("receiver_worker_start", {})
            output.append({"sample": sample, "operation": operation, "attempt": attempt,
                           "scheduler_delay_ns": span(scheduled.get("due_ns"), scheduled.get("ts_ns")),
                           "worker_queue_ns": span(scheduled.get("ts_ns"), start.get("ts_ns")), "rpc_elapsed_ns": None})
    return output


def sink_coverage(base, final_counts):
    path = base / "analysis-staging/bench-sink-metrics-during.json"
    if not path.exists():
        return {"classification": "unavailable", "reason": "authenticated_sink_observation_missing", "validators": []}
    observed = read_json(path)
    output = []
    for row in observed.get("nodes", []):
        validator = number(row.get("validator_index"))
        if validator is None:
            continue
        sink, final = row.get("sink") or {}, final_counts.get(validator, {})
        last, written = number(sink.get("last_sequence")), number(sink.get("events_written"))
        unchanged = last is not None and last == final.get("last_sequence")
        complete = (row.get("available") is True and sink.get("enabled") is True and sink.get("complete") is True
                    and unchanged and written == final.get("event_count") and final.get("sequence_contiguous") is True)
        output.append({"validator_index": validator, "authenticated_observation_available": row.get("available") is True,
                       "sink_complete_at_observation": sink.get("complete") is True, "observed_last_sequence": last,
                       "observed_events_written": written, "final_file_last_sequence": final.get("last_sequence"),
                       "final_file_event_count": final.get("event_count"), "final_sequence_contiguous": final.get("sequence_contiguous"),
                       "tail_unchanged_since_observation": unchanged, "authenticated_check_covers_final_file_tail": complete,
                       "event_failures": number(sink.get("event_failures")), "write_failures": number(sink.get("write_failures")),
                       "lock_losses": number(sink.get("lock_losses"))})
    return {"classification": "authenticated_observation_compared_with_final_file_tail", "validators": output,
            "scope": "only an unchanged final sequence and contiguous matching event count allows the earlier authenticated complete-sink check to cover the final tail; later tail completeness is otherwise unknown"}


def identity(row):
    value = row.get("identity", {})
    return value.get("pid"), value.get("start_ticks")


def measured_resources(resources, batch, validators):
    first_index, last_index = batch["before"]["sample_index"], batch["after"]["sample_index"]
    selected = resources["samples"][first_index:last_index + 1]
    if not selected or first_index > last_index:
        raise ValueError("ANALYSIS_MEASURED_MARKS")
    before = {identity(row): row for row in selected[0]["processes"]}
    after = {identity(row): row for row in selected[-1]["processes"]}
    observed = defaultdict(list)
    for sample in selected:
        for row in sample["processes"]:
            observed[identity(row)].append(row)
    processes = []
    for index, (key, rows) in enumerate(sorted(observed.items()), 1):
        row = rows[-1]
        role = row.get("role") if row.get("role") in ROLES else "unclassified"
        registered_root = bool(row.get("registered")) and role in {"validator", "native", "benchmark", "operator"}
        start, end = before.get(key), after.get(key)
        cpu = interval_cpu(start, end, resources["ticks_per_second"]) if start and end else {
            "available": False, "reason": "missing_measured_endpoint"}
        delta = {name: counter_delta((start or {}).get(name), (end or {}).get(name)) for name in COUNTERS}
        io = {name: counter_delta(((start or {}).get("io") or {}).get(name),
                                  ((end or {}).get("io") or {}).get(name)) for name in IO_COUNTERS}
        processes.append({"process_index": index, "role": role,
                          "validator_index": validators.get(row.get("validator")),
                          "registered_long_lived_root": registered_root,
                          "cpu": cpu, "cpu_additive": registered_root,
                          "waited_children_cpu_additive": registered_root and role in {"validator", "native"},
                          "proc_io_delta": io, "own_faults_and_leader_context_delta": delta,
                          "sampled_peak_rss_bytes": max(r["rss_bytes"] for r in rows),
                          "lifetime_rss_highwater_bytes": max((r["rss_highwater_bytes"] for r in rows
                                                               if r.get("rss_highwater_bytes") is not None), default=None),
                          "sampled_peak_threads": max(r["threads"] for r in rows),
                          "samples_observed": len(rows)})
    groups = []
    for role, validator in sorted({(p["role"], p["validator_index"]) for p in processes}, key=str):
        members = [p for p in processes if p["role"] == role and p["validator_index"] == validator]
        roots = [p for p in members if p["registered_long_lived_root"]]
        group = {"role": role, "validator_index": validator, "observed_process_count": len(members),
                 "waited_children_cpu_additive": role in {"validator", "native"},
                 "root_endpoint_missing_count": sum(not p["cpu"].get("available") for p in roots)}
        for field in ("user_ns", "system_ns", "waited_child_user_ns", "waited_child_system_ns"):
            values = [p["cpu"].get(field) for p in roots]
            group[field] = sum(values) if values and all(v is not None for v in values) else None
        for label, counter_names in (("root_proc_io_delta", IO_COUNTERS),
                                     ("root_own_faults_and_leader_context_delta", COUNTERS)):
            group[label] = {}
            for name in counter_names:
                values = [p["proc_io_delta" if label.startswith("root_proc") else "own_faults_and_leader_context_delta"][name] for p in roots]
                group[label][name] = sum(values) if values and all(v is not None for v in values) else None
        simultaneous = []
        for sample in selected:
            matching = [r for r in sample["processes"] if r.get("role") == role
                        and validators.get(r.get("validator")) == validator]
            simultaneous.append(sum(r["rss_bytes"] for r in matching))
        group["sampled_peak_simultaneous_sum_rss_bytes"] = max(simultaneous)
        groups.append(group)
    return {"measured_snapshot_count": len(selected), "mark_wall_ns": span(selected[0]["monotonic_ns"], selected[-1]["monotonic_ns"]),
            "sampled_peak_simultaneous_sum_rss_bytes": max(s["simultaneous_sum_rss_bytes"] for s in selected),
            "sampled_peak_process_count": max(s["process_count"] for s in selected),
            "sampled_peak_thread_count": max(s["thread_count"] for s in selected),
            "roles_and_validators": groups, "processes": processes,
            "network_delta": {name: counter_delta(selected[0]["network"].get(name), selected[-1]["network"].get(name))
                              for name in selected[0]["network"]}}


def cpu_accounting(measured, cli, sidecars, expected_roots):
    roots = [p for p in measured["processes"] if p["registered_long_lived_root"]]
    terms = []
    for root in roots:
        fields = ["user_ns", "system_ns"] + (["waited_child_user_ns", "waited_child_system_ns"] if root["waited_children_cpu_additive"] else [])
        terms.extend(root["cpu"].get(field) for field in fields)
    terms.extend(c[field] for c in cli for field in ("inclusive_user_cpu_ns", "inclusive_system_cpu_ns"))
    terms.extend(c[field] for c in sidecars if c["fully_within_measured_batch"] for field in ("inclusive_user_cpu_ns", "inclusive_system_cpu_ns"))
    complete = bool(roots) and len(roots) == expected_roots and all(value is not None for value in terms)
    return {"expected_long_lived_root_count": expected_roots, "observed_long_lived_root_count": len(roots),
            "missing_expected_root_count": max(0, expected_roots - len(roots)),
            "complete_observed_accounting": complete, "total_cpu_ns": sum(terms) if complete else None,
            "known_observed_cpu_ns": sum(value for value in terms if value is not None),
            "unknown_cpu_terms": sum(value is None for value in terms), "wallet_command_count": len(cli),
            "sidecar_commands": sidecars,
            "scope": "root own CPU plus native/validator waited-helper CPU plus exact wallet inclusive CPU plus declared disjoint sidecar CPU; benchmark waited-child CPU and sampled descendant CPU excluded; long-lived counters have tick granularity and no per-transaction allocation"}


def header_time_ns(value):
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z", value)
    if not match:
        return None
    try:
        seconds = int(datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
        return seconds * SECOND + int((match[2] or "").ljust(9, "0"))
    except ValueError:
        return None


def native_headers(base, manifest):
    verification_path = base / "network-verification.json"
    if not verification_path.exists():
        return {"classification": "unavailable", "reason": "verified_postrun_history_missing", "headers": []}
    verification = read_json(verification_path)
    history = (base / "network" / verification["evidence"] / manifest["validators"][0]["operator_id"]).resolve()
    if not history.is_relative_to((base / "network" / "evidence").resolve()):
        raise ValueError("ANALYSIS_HISTORY_SCOPE")
    output = []
    height = number(verification.get("height"))
    if height is None or not 1 <= height <= 4096:
        raise ValueError("ANALYSIS_HISTORY_BOUND")
    for wanted in range(1, height + 1):
        path = history / f"block-{wanted}.json"
        if not path.exists():
            continue
        raw = read_json(path)
        block = raw.get("block") or raw.get("result", {}).get("block") or raw
        header = block.get("header", {})
        try:
            actual_height = int(header.get("height", -1))
        except (TypeError, ValueError):
            actual_height = -1
        if actual_height != wanted:
            continue
        native_txs = block.get("data", {}).get("txs")
        output.append({"height": wanted, "header_wall_time_ns": header_time_ns(header.get("time")),
                       "native_payload_entry_count": len(native_txs) if isinstance(native_txs, list) else 0 if native_txs is None and "data" in block else None})
    by_height = {row["height"]: row for row in output}
    interval_rows = [{"from_height": wanted, "to_height": wanted + 1,
                      "interval_ns": span(by_height.get(wanted, {}).get("header_wall_time_ns"),
                                          by_height.get(wanted + 1, {}).get("header_wall_time_ns")),
                      "classification": "genesis_boundary" if wanted == 1 else "consecutive_post_genesis_headers"}
                     for wanted in range(1, height)]
    genesis_path = base / "network/engine-genesis.json"
    genesis = read_json(genesis_path) if genesis_path.exists() else {}
    genesis_time = header_time_ns(genesis.get("genesis_time"))
    return {"classification": "observed_public_header_wall_clock", "headers": output,
            "header_interval_rows": interval_rows,
            "header_intervals_ns": summarize_ns(row["interval_ns"] for row in interval_rows),
            "steady_header_intervals_ns": summarize_ns(row["interval_ns"] for row in interval_rows if row["from_height"] >= 2),
            "genesis_boundary_interval_ns": interval_rows[0]["interval_ns"] if interval_rows else None,
            "height_one_time_equals_genesis_time": by_height[1]["header_wall_time_ns"] == genesis_time if 1 in by_height and genesis_time is not None else None,
            "verified_history_height": height,
            "missing_header_count": height - len(output),
            "scope": "postrun verified native headers; includes preparation and postrun; height1-to2 is the genesis boundary and can include setup-to-first-commit time, excluded from steady intervals; header wall clock cannot be subtracted from monotonic intent clocks; payload entries are not inferred payment counts"}


def preparation_and_postrun(base, resources, batch, commands, validators):
    first_rows = {}
    for sample in resources["samples"]:
        for row in sample["processes"]:
            first_rows.setdefault(identity(row), row)
    first_worker = next((row for row in first_rows.values() if row.get("registered")
                         and row.get("role") in {"benchmark", "operator"}), None)
    ticks = resources["ticks_per_second"]
    initial = {"own_user_cpu_ns_since_worker_birth": None, "own_system_cpu_ns_since_worker_birth": None,
               "waited_lab_generator_helpers_user_cpu_ns_since_worker_birth": None,
               "waited_lab_generator_helpers_system_cpu_ns_since_worker_birth": None}
    if first_worker:
        for output, field in (("own_user_cpu_ns_since_worker_birth", "user_ticks"),
                              ("own_system_cpu_ns_since_worker_birth", "system_ticks"),
                              ("waited_lab_generator_helpers_user_cpu_ns_since_worker_birth", "waited_child_user_ticks"),
                              ("waited_lab_generator_helpers_system_cpu_ns_since_worker_birth", "waited_child_system_ticks")):
            value = number(first_worker.get(field))
            initial[output] = value * SECOND // ticks if value is not None else None
    measured_start = {identity(row): row for row in resources["samples"][batch["before"]["sample_index"]]["processes"]}
    startup = []
    for key, last in measured_start.items():
        first = first_rows.get(key)
        if first and last.get("registered") and last.get("role") in {"validator", "native"}:
            startup.append({"role": last["role"], "validator_index": validators.get(last.get("validator")),
                            "cpu": interval_cpu(first, last, ticks)})
    cli = []
    for period, selected in (("preparation", [c for c in commands if number(c.get("start_ns")) is not None and c["start_ns"] < batch["offered_ns"]]),
                             ("postrun", [c for c in commands if number(c.get("start_ns")) is not None and c["start_ns"] >= batch["end_ns"]])):
        cli.append({"period": period, "command_count": len(selected),
                    "inclusive_user_cpu_ns": sum(c["inclusive_user_cpu_ns"] for c in selected) if selected and all(number(c.get("inclusive_user_cpu_ns")) is not None for c in selected) else None,
                    "inclusive_system_cpu_ns": sum(c["inclusive_system_cpu_ns"] for c in selected) if selected and all(number(c.get("inclusive_system_cpu_ns")) is not None for c in selected) else None})
    builds = []
    for name in ("build", "build-privacy"):
        path = base / "commands" / name / "command.json"
        if path.exists():
            row = read_json(path)
            builds.append({"role": name, "elapsed_ns": span(row.get("start_ns"), row.get("end_ns")),
                           "inclusive_user_cpu_ns": number(row.get("inclusive_user_cpu_ns")),
                           "inclusive_system_cpu_ns": number(row.get("inclusive_system_cpu_ns"))})
    phases = read_json(base / "preparation.json") if (base / "preparation.json").exists() else {}
    phase_spans = {name: span((phases.get(name) or {}).get("start_ns"), (phases.get(name) or {}).get("end_ns"))
                   for name in ("build", "genesis_and_identity_setup", "network_startup",
                                "initial_synchronization_and_address_issuance", "postrun_verification")}
    cleanup = read_json(base / "cleanup.json") if (base / "cleanup.json").exists() else {}
    phase_spans["cleanup"] = span(cleanup.get("start_ns"), cleanup.get("end_ns"))
    return {"worker_first_observation": initial, "startup_and_preparation_sync_roots": startup,
            "commands_by_period": cli, "build_commands": builds, "phase_elapsed_ns": phase_spans,
            "unattributed_cpu": {"wallet_creation": None, "genesis_proof_generation": None,
                                 "cleanup": None, "export_and_privacy_scan": None},
            "scope": "worker first observation is cumulative since worker birth, after lab initialization; waited children recover lab/generator/helpers aggregate without a subrole split. Subsequent preparation/postrun CLI wait4 totals are separate; never add worker waited-child deltas covering those commands. Root startup counters start at first available sample and may miss initial lifetime. Build CPU belongs to parent commands when recorded. Postrun native verification helper CPU outside Commands, cleanup and export lack complete separate attribution"}


def analyze(base):
    base = Path(base).resolve(strict=True)
    required = ("batch.json", "resources.json", "commands.json", "private-ledger.json", "network/manifest.json")
    if not all((base / name).is_file() for name in required):
        raise ValueError("ANALYSIS_POSTRUN_INPUTS_MISSING")
    batch, resources, commands, ledger, manifest = [read_json(base / name) for name in required]
    offered, ended = number(batch.get("offered_ns")), number(batch.get("end_ns"))
    wall = span(offered, ended)
    if wall is None or wall == 0:
        raise ValueError("ANALYSIS_MEASURED_INTERVAL")
    sample_ids = [number(p.get("sample")) for p in ledger]
    if any(sample is None or not 1 <= sample <= 100 for sample in sample_ids) or len(set(sample_ids)) != len(sample_ids):
        raise ValueError("ANALYSIS_SAMPLE_ROSTER")
    validators = {row["operator_id"]: i for i, row in enumerate(manifest["validators"])}
    transaction_samples = {p["tx_id_hex"]: p["sample"] for p in ledger if p.get("tx_id_hex")}
    node_rows = []
    final_node_counts = {}
    for path in sorted((base / "node-events").glob("*.jsonl")):
        validator = validators.get(path.stem)
        if validator is None:
            continue
        all_rows = events(path)
        sequences = [number(row.get("sequence")) for row in all_rows]
        final_node_counts[validator] = {"event_count": len(all_rows),
                                        "last_sequence": max((value for value in sequences if value is not None), default=None),
                                        "sequence_contiguous": sequences == list(range(1, len(sequences) + 1))}
        for row in all_rows:
            sample = transaction_samples.get(row.get("tx_id_hex"))
            when = number(row.get("monotonic_ns"))
            if sample is not None and when is not None and offered <= when <= ended:
                node_rows.append({key: row.get(key) for key in
                                  ("stage", "origin", "outcome", "peer_index", "verified_votes", "quorum", "attempt")}
                                 | {"sample": sample, "validator_index": validator, "ts_ns": when})
    measured_commands = [c for c in commands if c.get("role") in {"sender", "receiver"}
                         and number(c.get("start_ns")) is not None and offered <= c["start_ns"] <= ended
                         and c.get("sample") in sample_ids]
    command_output = []
    command_events = defaultdict(list)
    for i, command in enumerate(measured_commands, 1):
        path = Path(command["directory"]).resolve()
        if not path.is_relative_to(base / "commands"):
            raise ValueError("ANALYSIS_COMMAND_SCOPE")
        rows = events(path / "wallet.jsonl")
        command_events[(command["sample"], command["role"])].extend(rows)
        stages = stage_spans(rows)
        stages["command_elapsed"] = span(command.get("start_ns"), command.get("end_ns"))
        stages["spawn_to_process_entry"] = span(command.get("start_ns"), at(rows, "command_process_entry"))
        usage = next((row for row in reversed(rows) if row.get("stage") == "process_resource_usage"), {})
        child_user, child_system = number(usage.get("waited_children_user_cpu_ns")), number(usage.get("waited_children_system_cpu_ns"))
        inclusive_user, inclusive_system = number(command.get("inclusive_user_cpu_ns")), number(command.get("inclusive_system_cpu_ns"))
        split_valid = child_user is not None and child_system is not None and inclusive_user is not None and inclusive_system is not None and child_user <= inclusive_user and child_system <= inclusive_system
        command_output.append({"command_index": i, "sample": command["sample"], "role": command["role"],
                               "exit_code": command.get("exit_code") if isinstance(command.get("exit_code"), int) and not isinstance(command.get("exit_code"), bool) else None,
                               "timed_out": command.get("timed_out") is True,
                               "receipt_independently_verified": command.get("exit_code") == 0 and (command.get("value") or {}).get("receipt_independently_verified") is True,
                               "received_spendable": command.get("exit_code") == 0 and (command.get("value") or {}).get("received_spendable") is True,
                               "command_start_ns": number(command.get("start_ns")), "command_end_ns": number(command.get("end_ns")),
                               "stages_ns": stages, "inclusive_user_cpu_ns": inclusive_user, "inclusive_system_cpu_ns": inclusive_system,
                               "own_user_cpu_ns": inclusive_user - child_user if split_valid else None,
                               "own_system_cpu_ns": inclusive_system - child_system if split_valid else None,
                               "waited_children_user_cpu_ns": child_user if split_valid else None,
                               "waited_children_system_cpu_ns": child_system if split_valid else None,
                               "wait4_max_rss_bytes": number(command.get("max_rss_bytes")),
                               "wait4_inclusive_counters": {name: number(command.get(name if name != "nonvoluntary_context_switches" else "involuntary_context_switches")) for name in COUNTERS},
                               "final_proc_io": {name: number((usage.get("io") or {}).get(name)) for name in IO_COUNTERS},
                               "decryption": decryption(rows)})
    sample_output = []
    for payment in ledger:
        sample = payment["sample"]
        sender_rows = command_events[(sample, "sender")]
        receiver_rows = command_events[(sample, "receiver")]
        receipt = min((r["ts_ns"] for r in node_rows if r["sample"] == sample
                       and r["stage"] == "RECEIPT_RETENTION" and r["outcome"] == "SUCCESS"), default=None)
        timestamps = {"proof_ready": at(sender_rows, "native_proof_complete"),
                      "admitted": at(sender_rows, "submit_request_complete") if payment.get("admission_reported") is True else None,
                      "receipt_retained": receipt, "receipt_verified": at(receiver_rows, "recipient_verification_complete"),
                      "spendable_observed": number(payment.get("spendable_observed_ns")) if payment.get("spendable") is True else None}
        timestamps = {key: value if value is not None and offered <= value <= ended else None for key, value in timestamps.items()}
        receiver_commands = [c for c in command_output if c["sample"] == sample and c["role"] == "receiver"]
        receiver_commands.sort(key=lambda c: c["command_start_ns"] or 0)
        verified_command = next((c for c in receiver_commands if c["receipt_independently_verified"]), None)
        spendable_command = next((c for c in receiver_commands if c["received_spendable"]), None)
        new_matches = sorted((row for row in receiver_rows if row.get("stage") == "note_trial_decrypt"
                              and row.get("matches") == 1 and row.get("duplicates") == 0
                              and number(row.get("ts_ns")) is not None), key=lambda row: row["ts_ns"])
        first_new_match = new_matches[0] if new_matches and payment.get("receipt_verified") is True else None
        receiver_totals = {}
        for stage in list(POINT_SPANS) + list(DURATION_STAGES) + ["command_elapsed"]:
            values = [c["stages_ns"].get(stage) for c in receiver_commands]
            known = [v for v in values if v is not None]
            receiver_totals[stage] = {"observed_total_ns": sum(known) if known else None,
                                      "observed_commands": len(known), "missing_commands": len(values) - len(known)}
        sample_output.append({"sample": sample, "queue_to_sender_worker_ns": span(offered, payment.get("worker_start_ns")),
                              "sender_stages_ns": stage_spans(sender_rows), "receiver_observed_stage_totals": receiver_totals,
                              "receiver_decryption": decryption(receiver_rows), "milestones_ns": timestamps,
                              "first_new_match_duration_ns_receipt_verified_population": number(first_new_match.get("duration_ns")) if first_new_match else None,
                              "first_independently_receipt_verified_command_ns": verified_command["stages_ns"]["command_elapsed"] if verified_command else None,
                              "first_spendable_command_ns": spendable_command["stages_ns"]["command_elapsed"] if spendable_command else None,
                              "all_receiver_attempts_observed_elapsed_ns": sum(c["stages_ns"]["command_elapsed"] for c in receiver_commands) if receiver_commands and all(c["stages_ns"]["command_elapsed"] is not None for c in receiver_commands) else None,
                              "all_receiver_attempts_inclusive_cli_cpu_ns": sum(c["inclusive_user_cpu_ns"] + c["inclusive_system_cpu_ns"] for c in receiver_commands) if receiver_commands and all(c["inclusive_user_cpu_ns"] is not None and c["inclusive_system_cpu_ns"] is not None for c in receiver_commands) else None,
                              "intent_to_milestones_ns": {key: span(offered, value) for key, value in timestamps.items()},
                              "receipt_poll_observation_delay_ns": span(receipt, payment.get("receipt_observed_ns")),
                              "checkpoint_height_verified": number(payment.get("checkpoint_height_verified"))})
    milestone_summary = {}
    for name in ("proof_ready", "admitted", "receipt_retained", "receipt_verified", "spendable_observed"):
        times = sorted(row["milestones_ns"][name] for row in sample_output if row["milestones_ns"][name] is not None)
        milestone_summary[name] = {"completed": len(times), "missing": len(ledger) - len(times),
                                   "latency_ns": summarize_ns(row["intent_to_milestones_ns"][name] for row in sample_output),
                                   "milestones_ns": {str(n): times[n - 1] - offered if len(times) >= n else None for n in (1, 50, 95, 100)},
                                   "finite_batch_completed_per_second": len(times) * SECOND / wall,
                                   "completed_through_last_event_per_second": len(times) * SECOND / (times[-1] - offered) if times and times[-1] > offered else None}
    collector = collector_spans(node_rows)
    coordinator = coordinator_spans(read_json(base / "coordinator-events.json")) if (base / "coordinator-events.json").exists() else []
    command_summary = {}
    for role in ("sender", "receiver"):
        selected = [c for c in command_output if c["role"] == role]
        command_summary[role] = {"command_count": len(selected),
                                 "stages_ns": {stage: summarize_ns(c["stages_ns"].get(stage) for c in selected)
                                               for stage in list(POINT_SPANS) + list(DURATION_STAGES) + ["command_elapsed", "spawn_to_process_entry"]},
                                 "cpu_split_unavailable_commands": sum(c["own_user_cpu_ns"] is None for c in selected),
                                 "inclusive_user_cpu_ns": sum(c["inclusive_user_cpu_ns"] for c in selected) if all(c["inclusive_user_cpu_ns"] is not None for c in selected) else None,
                                 "inclusive_system_cpu_ns": sum(c["inclusive_system_cpu_ns"] for c in selected) if all(c["inclusive_system_cpu_ns"] is not None for c in selected) else None,
                                 "wait4_inclusive_counters": {name: sum(c["wait4_inclusive_counters"][name] for c in selected) if all(c["wait4_inclusive_counters"][name] is not None for c in selected) else None for name in COUNTERS},
                                 "max_wait4_rss_bytes": max((c["wait4_max_rss_bytes"] for c in selected if c["wait4_max_rss_bytes"] is not None), default=None)}
        for field in ("own_user_cpu_ns", "own_system_cpu_ns", "waited_children_user_cpu_ns", "waited_children_system_cpu_ns"):
            command_summary[role][field] = sum(c[field] for c in selected) if selected and all(c[field] is not None for c in selected) else None
        command_summary[role]["final_proc_io_observed_totals"] = {name: sum(c["final_proc_io"][name] for c in selected) if selected and all(c["final_proc_io"][name] is not None for c in selected) else None for name in IO_COUNTERS}
    sidecars = []
    path = base / "commands/metrics-sink-drain/command.json"
    if path.exists():
        sidecar = read_json(path)
        fully_measured = number(sidecar.get("start_ns")) is not None and number(sidecar.get("end_ns")) is not None and offered <= sidecar["start_ns"] <= sidecar["end_ns"] <= ended
        sidecars.append({"role": "benchmark_tooling_authenticated_sink_sidecar", "fully_within_measured_batch": fully_measured,
                         "start_ns": number(sidecar.get("start_ns")), "end_ns": number(sidecar.get("end_ns")),
                         "elapsed_ns": span(sidecar.get("start_ns"), sidecar.get("end_ns")),
                         "inclusive_user_cpu_ns": number(sidecar.get("inclusive_user_cpu_ns")),
                         "inclusive_system_cpu_ns": number(sidecar.get("inclusive_system_cpu_ns")),
                         "scope": "declared disjoint externally launched sidecar; absent from worker Commands and worker own CPU; exact wait4 includes its helpers"})
    measured = measured_resources(resources, batch, validators)
    first_worker = min((number(p.get("worker_start_ns")) for p in ledger if number(p.get("worker_start_ns")) is not None), default=None)
    last_completion = max((s["milestones_ns"]["spendable_observed"] for s in sample_output if s["milestones_ns"]["spendable_observed"] is not None), default=None)
    completion_wall = span(first_worker, last_completion)
    completion_resources = {"classification": "unavailable", "reason": "no_observed_completion"}
    if completion_wall:
        before_indices = [i for i, s in enumerate(resources["samples"]) if s["monotonic_ns"] <= first_worker]
        after_indices = [i for i, s in enumerate(resources["samples"]) if s["monotonic_ns"] >= last_completion]
        if before_indices and after_indices:
            first_index, last_index = max(before_indices), min(after_indices)
            start, end = resources["samples"][first_index]["monotonic_ns"], resources["samples"][last_index]["monotonic_ns"]
            selected_cli = [c for c in command_output if c["command_start_ns"] is not None and c["command_end_ns"] is not None
                            and start <= c["command_start_ns"] <= c["command_end_ns"] <= end]
            crossing_cli = [c for c in command_output if c["command_start_ns"] is not None and c["command_end_ns"] is not None
                            and c["command_start_ns"] < end and c["command_end_ns"] > start and c not in selected_cli]
            selected_sidecars = [dict(c, fully_within_measured_batch=True) for c in sidecars if c["start_ns"] is not None and c["end_ns"] is not None and start <= c["start_ns"] <= c["end_ns"] <= end]
            window = measured_resources(resources, {"before": {"sample_index": first_index}, "after": {"sample_index": last_index}}, validators)
            completion_resources = {"classification": "sampled_conditional_completion_window", "actual_start_ns": start, "actual_end_ns": end,
                                    "start_before_first_worker_ns": first_worker - start, "end_after_last_spendable_ns": end - last_completion,
                                    "resources": window, "cpu": cpu_accounting(window, selected_cli, selected_sidecars, len(validators) * 2 + 1),
                                    "crossing_wallet_command_count": len(crossing_cli),
                                    "scope": "closest existing snapshots bracketing first sender worker through last observed spendable; exact CLI totals require fully contained commands; crossing command CPU is unavailable for this window; no baseline subtraction; full measured batch remains primary"}
            if crossing_cli:
                completion_resources["cpu"].update(complete_observed_accounting=False, total_cpu_ns=None,
                                                     unknown_crossing_wallet_command_count=len(crossing_cli))
    return {"schema": "cec-payment100-analysis-v1", "sample_count": len(ledger), "measured_batch_ns": wall,
            "samples": sample_output, "commands": command_output, "command_roles": command_summary,
            "measured_cpu_accounting": cpu_accounting(measured, command_output, sidecars, len(validators) * 2 + 1),
            "completion_window_resources": completion_resources,
            "receiver_payment_populations": {field: summarize_ns(s[field] for s in sample_output) for field in
                                             ("first_new_match_duration_ns_receipt_verified_population", "first_independently_receipt_verified_command_ns", "first_spendable_command_ns", "all_receiver_attempts_observed_elapsed_ns")},
            "receiver_decrypt_event_population": decryption([row for (sample, role), rows in command_events.items() if role == "receiver" for row in rows]),
            "completion_and_background_windows": {"first_sender_worker_to_last_spendable_ns": completion_wall,
                                                   "measured_end_after_last_spendable_ns": span(last_completion, ended),
                                                   "completed_per_second_first_worker_to_last_spendable": milestone_summary["spendable_observed"]["completed"] * SECOND / completion_wall if completion_wall else None,
                                                   "scope": "observed completion window is conditional on completions; full measured wall and all resource totals retain unresolved-work drain and background activity; no baseline subtraction"},
            "queue_to_sender_worker_ns": summarize_ns(s["queue_to_sender_worker_ns"] for s in sample_output),
            "milestones": milestone_summary, "collector_attempts": collector,
            "coordinator_attempts": coordinator,
            "coordinator_summary": {operation: {field: summarize_ns(row[field] for row in coordinator if row["operation"] == operation)
                                                 for field in ("scheduler_delay_ns", "worker_queue_ns", "rpc_elapsed_ns")}
                                    for operation in ("poll", "receiver")},
            "collector_summary": {phase: {field: summarize_ns(row[field] for row in collector if row["phase"] == phase)
                                             for field in ("first_response_ns", "first_successful_response_ns", "quorum_ns")}
                                  for phase in ("reserve", "publish")},
            "measured_resources": measured,
            "node_event_sink_coverage": sink_coverage(base, final_node_counts),
            "preparation_and_postrun": preparation_and_postrun(base, resources, batch, commands, validators),
            "native_headers": native_headers(base, manifest),
            "coverage": {
                "direct_elapsed": "stage endpoint and decrypt-attempt clocks; common CLOCK_MONOTONIC; observed milestones include scheduling/observation delay",
                "combined": "unsigned build includes encryption; history-native-verification-and-ledger-replay interleaves verification/replay; bootstrap and whole command spans include multiple operations",
                "collector": "per collector/phase/attempt first response and genuine quorum completion; unanswered peers and later dropped futures are not inferred",
                "cpu": "exact CLI wait4 inclusive totals; split uses final waited-child observation; roots use measured-mark own and waited-child tick deltas; sampled descendant CPU is nonadditive diagnostic only",
                "unavailable": "stage-level and per-transaction CPU; native-finality monotonic creation time; pure transit; physical-device I/O; private/PSS memory; unsampled peaks",
                "io": "rchar/wchar are logical character counters; read_bytes/write_bytes are kernel storage-accounting bytes, affected by cache/writeback and cancellations, not physical device traffic; process I/O may include waited children, so child I/O is never added to parent totals",
                "memory": "simultaneous RSS sums are sampled and may repeatedly count shared pages; VmHWM is lifetime, not a measured-window peak; wait4 max RSS is a per-command accounting peak and is not summed",
                "context_switches": "long-lived /proc status counters describe the leader task, not all worker threads; wait4 CLI counters include accounted children",
                "overlap": "nested stage spans overlap and must not be summed into a total; all receiver retries are retained; decrypt duplicate status is within a command only",
                "rates": "finite workload rates conditional on reached milestones; no maximum-capacity estimate; header wall timestamps are never mixed with monotonic clocks",
            }}


def render_report(result):
    lines = ["# Payment100 supplementary analysis", "",
             f"{result['sample_count']} offered samples; measured batch {result['measured_batch_ns'] / SECOND:.3f} seconds.", "",
             "Elapsed stages overlap. CPU, stage elapsed time, native header wall time and storage counters describe different boundaries.", "",
             "| Role / elapsed stage | n | missing | median s | p95 s | max s |", "|---|---:|---:|---:|---:|---:|"]
    for role, summary in result["command_roles"].items():
        for stage, values in summary["stages_ns"].items():
            if values["n"]:
                fmt = lambda value: "null" if value is None else f"{value / SECOND:.6f}"
                lines.append(f"| {role} / {stage} | {values['n']} | {values['missing']} | " + " | ".join(fmt(values[key]) for key in ("median_ns", "p95_ns", "max_ns")) + " |")
    lines += ["", "| Milestone | completed | missing | finite batch completions/s |", "|---|---:|---:|---:|"]
    for name, values in result["milestones"].items():
        rate = values["finite_batch_completed_per_second"]
        lines.append(f"| {name} | {values['completed']} | {values['missing']} | " + ("null" if rate is None else f"{rate:.6f}") + " |")
    fmt_seconds = lambda value: "null" if value is None else f"{value / SECOND:.6f}"
    lines += ["", "| Receiver payment population | n | missing | median s | p95 s |", "|---|---:|---:|---:|---:|"]
    for name, values in result["receiver_payment_populations"].items():
        lines.append(f"| {name} | {values['n']} | {values['missing']} | {fmt_seconds(values['median_ns'])} | {fmt_seconds(values['p95_ns'])} |")
    lines += ["", "| Receiver decrypt event class | events | duration missing | observed total s | median s |", "|---|---:|---:|---:|---:|"]
    for name, values in result["receiver_decrypt_event_population"].items():
        lines.append(f"| {name} | {values['attempts']} | {values['missing_durations']} | {fmt_seconds(values['observed_duration_ns'])} | {fmt_seconds(values['duration_summary']['median_ns'])} |")
    lines += ["", "Event counts include repeated new matches across commands; the payment population selects its first new match among independently receipt-verified payments.", "",
              "| Collector phase / elapsed span | n | missing | median s | p95 s |", "|---|---:|---:|---:|---:|"]
    for phase, spans in result["collector_summary"].items():
        for name, values in spans.items():
            lines.append(f"| {phase} / {name} | {values['n']} | {values['missing']} | {fmt_seconds(values['median_ns'])} | {fmt_seconds(values['p95_ns'])} |")
    cpu = result["measured_cpu_accounting"]
    lines += ["", f"Full measured CPU: {fmt_seconds(cpu['total_cpu_ns'])} CPU seconds; known observed accounting: {fmt_seconds(cpu['known_observed_cpu_ns'])} CPU seconds. Disjoint authenticated sink sidecar CPU is included when fully inside the measured batch.", "",
              "| Long-lived role / validator index | own user CPU s | own system CPU s | waited child user CPU s | waited child system CPU s | sampled sum RSS peak bytes |",
              "|---|---:|---:|---:|---:|---:|"]
    for group in result["measured_resources"]["roles_and_validators"]:
        if group["user_ns"] is not None or group["system_ns"] is not None:
            label = group["role"] + (f" / {group['validator_index']}" if group["validator_index"] is not None else "")
            lines.append("| " + label + " | " + " | ".join(fmt_seconds(group[field]) for field in ("user_ns", "system_ns", "waited_child_user_ns", "waited_child_system_ns")) + f" | {group['sampled_peak_simultaneous_sum_rss_bytes']} |")
    lines += ["", "Benchmark waited-child counters are an overlapping diagnostic and are excluded from the measured CPU sum. Wallet wait4 inclusive totals are separate from root own CPU.", ""]
    headers = result["native_headers"]
    if "steady_header_intervals_ns" in headers:
        steady = headers["steady_header_intervals_ns"]
        lines += [f"Native height 1-to-2 genesis boundary: {fmt_seconds(headers['genesis_boundary_interval_ns'])} seconds; steady post-genesis header intervals n={steady['n']}, median {fmt_seconds(steady['median_ns'])} seconds, p95 {fmt_seconds(steady['p95_ns'])} seconds. The genesis boundary includes setup time when height one equals genesis time.", ""]
    windows = result["completion_and_background_windows"]
    lines += [f"First sender worker through last observed spendable: {fmt_seconds(windows['first_sender_worker_to_last_spendable_ns'])} seconds. Measured background/drain after last spendable: {fmt_seconds(windows['measured_end_after_last_spendable_ns'])} seconds. Full batch totals retain both windows.", ""]
    lines += ["", f"Measured sampled simultaneous RSS sum peak: {result['measured_resources']['sampled_peak_simultaneous_sum_rss_bytes']} bytes.", "",
              "The JSON includes per-sample queue and stage spans, every measured sender/receiver command, exclusive receiver decrypt classes, per-collector attempt response/quorum spans, measured role/validator counters and public native header intervals.", ""]
    for text in result["coverage"].values():
        lines.extend([text[0].upper() + text[1:] + ".", ""])
    return "\n".join(lines)


def write_analysis(base):
    result = analyze(base)
    destination = Path(base).resolve() / "postrun-analysis-staging"
    destination.mkdir(mode=0o700, exist_ok=False)
    for name, text in (("analysis.json", json.dumps(result, indent=2, allow_nan=False) + "\n"),
                       ("ANALYSIS.md", render_report(result))):
        path = destination / name
        with path.open("x") as stream:
            stream.write(text)
        path.chmod(0o600)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = write_analysis(args.base)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        print("ANALYSIS_INPUT_OR_STAGING_ERROR")
        return 1
    print(json.dumps({"status": "ANALYSIS_STAGED_PRIVATE", "samples": result["sample_count"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
