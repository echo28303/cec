#!/usr/bin/env python3
"""Bounded NSR scalar projections and stopped-run wallet scan preparation.

Candidates are local, private and unapproved until the exact retained wallet
scanner succeeds. This helper never runs a scanner, changes signing state or
copies raw diagnostics into an export.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import stat

FILE_LIMIT = 256 * 1024**2
TOTAL_LIMIT = 1024**3
SNAPSHOT_FILE_LIMIT = 4 * 1024**3
SNAPSHOT_TOTAL_LIMIT = 64 * 1024**3
SNAPSHOT_COUNT_LIMIT = 65536
NUMBER_LIMIT = 2**128
BOOLEAN_FIELDS = {"enabled", "ready", "complete", "signing_halted", "endpoints_complete",
                  "timed_out", "initial_anchor", "statistics_available"}
MARKS = ("pending_journal_complete", "admission_reported", "rc_strictly_verified",
         "pc_strictly_verified", "native_recipient_verified", "final_verified",
         "checkpoint_inclusion_verified", "target_notes_spendable",
         "dependent_input_consumption_verified")
CLOCKS = ("scheduled_ns", "offered_ns", "dequeued_ns", "deadline_ns", "finished_ns")
TERMINALS = {"COMPLETED", "UNKNOWN", "PASS", "FAIL", "RUNNING", "LOCAL_REJECTED",
             "INVALID_EVIDENCE", "ACTION_FAILED", "INTERRUPTED_UNKNOWN", "POLL_LIMIT",
             "TIMED_OUT", "PREPARED_NOT_SUBMITTED", "NOT_DISPATCHED_BEFORE_DEADLINE"}
ERRORS = {"OWNED_ROLE_CENSUS", "PROCESS_COUNTER_UNAVAILABLE", "METRIC_ENDPOINT_UNAVAILABLE",
          "PROCESS_UNAVAILABLE", "GENERATION_CHANGED", "METRICS_UNAVAILABLE"}
FAILURES = ERRORS | {"PIPELINE_CLEANUP_FAILED", "METRIC_RESOURCE_SAMPLING_FAILED",
    "PIPELINE_SETUP_OR_BARRIER_FAILED", "PREOFFER_IDENTITY", "PREOFFER_COUNTERS_INCOMPLETE",
    "PIPELINE_EXECUTION_FAILED", "FINAL_COUNTERS_INCOMPLETE", "FINAL_ENDPOINT_BEFORE_LAST_CHECKPOINT",
    "ORDINARY_PAYMENTS_INCOMPLETE", "OWNED_NATIVE_SURVIVOR", "OWNED_RUN_INTERRUPTED",
    "MEMORY_HEADROOM", "PERIODIC_METRICS_INCOMPLETE", "METRIC_CHILD_NOT_REAPED",
    "NETWORK_READINESS_TIMEOUT", "NODE_STARTUP_FAILED", "ABCI_STARTUP_TIMEOUT",
    "MANAGED_PROCESS_EXITED_DURING_START", "ValueError", "OSError", "FileNotFoundError",
    "TimeoutExpired", "LabError", "Refused", "RuntimeError"}
VERIFIER = ("requests", "parses", "cold_reparses", "input_copies", "state_rechecks",
    "proof_checks", "authorization_checks", "proof_ns", "authorization_ns", "hits", "misses",
    "joins", "priority_fallbacks", "evictions", "queue_waits", "queue_wait_ns", "busy", "active",
    "queued", "consensus_waiting", "max_concurrency", "cache_items", "cache_bytes",
    "inflight_bytes", "retained_bytes", "fallback_bytes", "waiter_bytes", "retained_limit",
    "inflight", "waiters")
CALLS = ("check_tx_new", "check_tx_recheck", "prepare_proposal", "process_proposal",
         "finalize_block", "commit", "snapshot", "query")
CANDIDATE_CACHE_FIELDS = {"live_caches", "retained_count", "charged_bytes", "count_peak",
    "charged_bytes_peak", "count_limit_per_cache", "byte_limit_per_cache", "hits", "misses",
    "capacity_evictions", "obsolete_parent_removals", "clear_removals", "drop_removals",
    "overcharge_refusals", "charge_overflow_refusals"}
CANDIDATE_CACHE_SCOPE = "process aggregate across live candidate caches; limits are per cache; atomic fields sampled independently; charged bytes are conservative accounting, not RSS"
WRITER_COUNTERS = ("snapshot_calls", "persist_state_clone_calls", "ledger_keys_visited",
                  "ledger_records_emitted", "durable_records_emitted", "stage_calls", "commit_calls")
WRITER_SPANS = ("writer_lock_wait", "writer_lock_hold", "record_generation", "guard_prepare",
                "database_write", "guard_commit")
STORAGE_COUNTERS = ("compact_file_read_bytes", "compact_file_write_bytes", "flush_file_write_bytes",
                   "compaction_cpu_us", "timed_compaction_runs", "compaction_run_us",
                   "timed_flush_runs", "flush_run_us")
CF_FIELDS = ("compaction_pending", "mem_table_flush_pending", "immutable_memtables",
             "estimated_pending_compaction_bytes", "background_errors")
CF_NAMES = ("default", "meta", "tx", "reserve_history", "reserve_votes", "certified_owner",
            "rc", "publish_votes", "receipts", "checkpoint_spends", "checkpoint_tx",
            "commitments", "tree_state", "checkpoint_blocks", "prepared", "outbox", "evidence")
STORAGE_REASONS = {None, "STATISTICS_DISABLED", "UNSUPPORTED_PROPERTY", "PROPERTY_READ_FAILED"}
NSR_PARTITIONS = {"COMPLETED", "TIMED_OUT", "REJECTED", "NOT_DISPATCHED", "LATE",
                  "INVALID_EVIDENCE", "FAILED", "INTERRUPTED_UNKNOWN", "BACKLOG", "UNKNOWN"}
NSR_POPULATION_SCALARS = {
    "planned", "known_distinct_ids", "completed_unique", "late_completed_unique", "dependent_actions",
    "late_completion_unknown", "completed_within_offered_window", "completed_during_drain",
    "right_censored", "excluded_warmup_count", "http_attempts", "exact_retry_attempts",
    "offered", "offered_false", "offered_unknown", "dispatched", "dispatched_false", "dispatched_unknown",
    "admitted", "admitted_false", "admitted_unknown", "arrival_start_ns", "arrival_window_end_ns",
    "global_drain_deadline_ns", "serial_measurement_finished_ns", "serial_observed_interval_ns",
    "drain_inclusive_interval_ns", "drain_inclusive_completed_per_second",
}
NSR_RECEIPT_LATENCIES = {"receipt_to_checkpoint", "recipient_final_to_checkpoint",
                       "dispatch_to_first_authenticated_receipt", "first_authenticated_receipt_to_checkpoint",
                       "prior_witness_to_dependent_authenticated_receipt"}
NSR_LATENCIES = {"final_verified", "checkpoint_inclusion_verified", "target_notes_spendable",
                 *NSR_RECEIPT_LATENCIES, "native_finality_to_witness",
                 "prior_witness_to_dependent_dispatch", "prior_witness_to_dependent_consumption_verified",
                 "prior_witness_to_dependent_checkpoint", "prior_witness_to_dependent_spendable"}
NSR_DEPENDENT_LATENCIES = {"prior_witness_to_dependent_dispatch", "prior_witness_to_dependent_consumption_verified",
    "prior_witness_to_dependent_authenticated_receipt", "prior_witness_to_dependent_checkpoint", "prior_witness_to_dependent_spendable"}
NSR_LATENCY_COUNTS = {"denominator", "samples", "censored", "clock_missing", "observation_order"}
NSR_LATENESS = {"schedule_to_offer", "schedule_to_first_http_dispatch"}
NSR_LATENESS_COUNTS = {"denominator", "samples", "missing", "observation_order", "not_applicable"}
NSR_LATENESS_QUANTILES = ("min_ns", "median_ns", "p95_ns", "p99_ns", "max_ns")
NSR_DRAIN_NUMBERS = {"declared_seconds", "measurement_finished_ns", "started_ns", "cutoff_ns", "finished_ns",
    "observation_interval_ns", "actual_elapsed_ns", "overrun_ns", "planned", "submitted",
    "excluded_not_submitted", "invalid_original", "pending_at_start", "unresolved_at_cutoff",
    "remaining_population", "first_observed_drained_ns"}
NSR_DRAIN_STATES = {"COLLECTION_COMPLETE", "INCOMPLETE", "RUNNING", "NOT_RECORDED", "NOT_APPLICABLE"}
NSR_DRAIN_STATUSES = {None, "DRAINED_AT_START", "DRAINED_WITHIN_BOUND", "UNRESOLVED_AT_CUTOFF",
    "OBSERVATION_FAILED", "EMPTY_SUBMITTED_POPULATION", "OBSERVING"}
NSR_DRAIN_REASONS = {None, "DRAIN_NOT_RECORDED", "GLOBAL_WINDOW_IN_TRACE", "DRAIN_CAPTURE_INCOMPLETE"}


class Refused(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def number(value):
    if value is None or type(value) is bool:
        return value
    if type(value) is str and re.fullmatch(r"[0-9]{1,39}", value):
        value = int(value)
    need(type(value) is int and 0 <= value < NUMBER_LIMIT, "NSR_EXPORT_SCALAR")
    return value


def numbers(value, fields):
    need(type(value) is dict, "NSR_EXPORT_OBJECT")
    result = {}
    for field in fields:
        item = value.get(field)
        if field == "exit_code" and item is not None:
            need(type(item) is int and -128 <= item <= 255, "NSR_EXPORT_EXIT_CODE")
            result[field] = item
        else:
            need(type(item) is not bool or field in BOOLEAN_FIELDS, "NSR_EXPORT_COUNTER_TYPE")
            result[field] = number(item)
    return result


def enum(value, allowed):
    need(value is None or type(value) is str and value in allowed, "NSR_EXPORT_ENUM")
    return value


def public_hash(value, length=64):
    need(value is None or type(value) is str and re.fullmatch(f"[0-9a-f]{{{length}}}", value), "NSR_EXPORT_PUBLIC_HASH")
    return value


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def directory(path):
    path = Path(path)
    meta = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(meta.st_mode)
         and meta.st_uid == os.getuid() and meta.st_mode & 0o077 == 0, "NSR_EXPORT_DIRECTORY")
    return path


def identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_nlink,
            meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def file_record(path, maximum=FILE_LIMIT, *, contents=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "NSR_EXPORT_FILE_PATH")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink == 1
             and before.st_mode & 0o077 == 0 and before.st_size <= maximum, "NSR_EXPORT_FILE")
        digest = hashlib.sha256()
        chunks = [] if contents else None
        total = 0
        while chunk := stream.read(1024**2):
            total += len(chunk)
            need(total <= maximum, "NSR_EXPORT_FILE_BOUND")
            digest.update(chunk)
            if contents:
                chunks.append(chunk)
        need(total == before.st_size and identity(before) == identity(os.fstat(stream.fileno()))
             == identity(path.lstat()), "NSR_EXPORT_FILE_CHANGED")
    record = {"bytes": total, "sha256": digest.hexdigest(), "identity": list(identity(before))}
    return (record, b"".join(chunks)) if contents else record


def read_json(path, maximum=4 * 1024**2):
    _, raw = file_record(path, maximum, contents=True)
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, "NSR_EXPORT_DUPLICATE_JSON")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, "NSR_EXPORT_JSON_NUMBER"))


def write_new(path, value, maximum=FILE_LIMIT):
    path = Path(path)
    directory(path.parent)
    raw = encoded(value)
    need(len(raw) <= maximum, "NSR_EXPORT_OUTPUT_BOUND")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def storage_metric(value):
    need(type(value) is dict and set(value) == {"value", "unavailable_reason"}, "NSR_EXPORT_STORAGE")
    reason = enum(value["unavailable_reason"], STORAGE_REASONS)
    need(type(value["value"]) is not bool, "NSR_EXPORT_STORAGE_SCALAR")
    projected = number(value["value"])
    need((projected is None) == (reason is not None), "NSR_EXPORT_STORAGE_AVAILABILITY")
    return {"value": projected, "unavailable_reason": reason}


def candidate_cache_projection(value):
    if value is None:
        return None
    need(type(value) is dict and set(value) == CANDIDATE_CACHE_FIELDS | {"scope"}
         and value["scope"] == CANDIDATE_CACHE_SCOPE
         and all(type(value[field]) is int and 0 <= value[field] < 2**64
                 for field in CANDIDATE_CACHE_FIELDS), "NSR_EXPORT_CANDIDATE_CACHE")
    # Independent atomics can race. Do not invent a transactional relationship
    # between live gauges, peaks, removals or per-cache limits.
    return {**{field: value[field] for field in CANDIDATE_CACHE_FIELDS}, "scope": CANDIDATE_CACHE_SCOPE}


def metric_projection(value):
    if value is None:
        return None
    need(type(value) is dict, "NSR_EXPORT_METRICS")
    result = numbers(value, ("submitted", "rejected", "collector_completed", "collector_unresolved"))
    for phase in ("reserve", "publish", "collector", "verify"):
        result[phase] = numbers(value.get(phase, {}), ("samples", "p50_us", "p95_us", "p99_us"))
    for key, fields in {
        "transport": ("logical_frame_bytes_sent", "logical_frame_bytes_received", "rejected"),
        "network_admission": ("queued_bytes", "queued_bytes_peak", "queued_bytes_limit", "byte_budget_refused",
            "active_read_streams", "read_streams_peak", "read_streams_limit", "admitted_requests",
            "admitted_requests_peak", "admitted_requests_limit", "per_peer_requests_peak", "per_peer_requests_limit"),
        "verification_work_pool": ("active", "active_peak", "available", "limit", "admission_refused"),
        "verification": VERIFIER,
        "certificates": ("strict_signature_calls", "strict_signature_ns", "positive_hits", "misses",
                         "evictions", "items", "bytes", "item_limit", "byte_limit"),
    }.items():
        result[key] = None if key not in value else numbers(value[key], fields)
    abci = value.get("abci")
    result["abci"] = None if abci is None else {
        **numbers(abci, ("enabled", "candidate_hits", "candidate_misses", "state_rechecks")),
        "calls": {name: numbers(abci.get("calls", {}).get(name, {}), ("count", "total_ns", "max_ns")) for name in CALLS},
        "prepare_proposal_native_limit": numbers(abci.get("prepare_proposal_native_limit", {}), ("observations", "min_bytes", "max_bytes")),
        "candidate_cache": candidate_cache_projection(abci.get("candidate_cache")),
    }
    writer = value.get("writer")
    result["writer"] = None if writer is None else {
        "enabled": number(writer.get("enabled")), "counters": numbers(writer.get("counters", {}), WRITER_COUNTERS),
        "timings": {name: numbers(writer.get("timings", {}).get(name, {}), ("calls", "total_ns")) for name in WRITER_SPANS},
    }
    storage = value.get("storage")
    result["storage"] = None
    if storage is not None:
        epoch = storage.get("db_open_epoch_hex")
        need(epoch is None or type(epoch) is str and re.fullmatch("[0-9a-f]{32}", epoch), "NSR_EXPORT_STORAGE_EPOCH")
        families = storage.get("column_families", [])
        need(type(families) is list and len(families) <= len(CF_NAMES)
             and all(type(row) is dict and type(row.get("name")) is str for row in families)
             and len({row.get("name") for row in families}) == len(families), "NSR_EXPORT_STORAGE_CENSUS")
        result["storage"] = {**numbers(storage, ("sample_started_ns", "sample_finished_ns", "statistics_available")),
            "db_open_epoch_hex": epoch,
            "counters": {name: storage_metric(storage["counters"][name]) if name in storage.get("counters", {}) else None for name in STORAGE_COUNTERS},
            "db_gauges": {name: storage_metric(storage["db_gauges"][name]) if name in storage.get("db_gauges", {}) else None for name in ("running_compactions", "running_flushes")},
            "column_families": [{"name": enum(row.get("name"), set(CF_NAMES)),
                **{name: storage_metric(row[name]) if name in row else None for name in CF_FIELDS}} for row in families]}
    return result


def population_projection(value, accounting=None):
    if value is None:
        return {"available": False, "unavailable_reason": "POPULATION_NOT_CAPTURED"}
    if accounting is not None:
        # The caller supplies its exact retained accounting role. That module's
        # typed constructor owns the current census; this closed schema check
        # protects export boundaries without silently dropping new populations.
        result = accounting.public_population(value)
        need(type(result) is dict and result.get("schema") == "cec-nsr-public-population-v1"
             and set(result) == NSR_POPULATION_SCALARS | {"schema", "terminal_populations", "latency", "lateness", "quantile_method", "scheduling", "drain"},
             "NSR_EXPORT_ACCOUNTING_SCHEMA")
        need(result["scheduling"] in {"INDEPENDENT_OPEN_LOOP", "SERIAL_CLOSED_LOOP"}, "NSR_EXPORT_ACCOUNTING_SCHEDULING")
        drain = result["drain"]
        need(type(drain) is dict and set(drain) == NSR_DRAIN_NUMBERS | {"available", "state", "population_status", "missing_reason"}
             and type(drain["available"]) is bool and drain["state"] in NSR_DRAIN_STATES
             and drain["population_status"] in NSR_DRAIN_STATUSES and drain["missing_reason"] in NSR_DRAIN_REASONS
             and all(drain[name] is None or type(drain[name]) is int and 0 <= drain[name] < 2**64
                     for name in NSR_DRAIN_NUMBERS), "NSR_EXPORT_ACCOUNTING_DRAIN")
        for field in NSR_POPULATION_SCALARS:
            item = result[field]
            if field == "drain_inclusive_completed_per_second":
                need(item is None or type(item) in (int, float) and math.isfinite(item) and 0 <= item < NUMBER_LIMIT,
                     "NSR_EXPORT_ACCOUNTING_RATE")
            else:
                need(item is None or type(item) is int and 0 <= item < NUMBER_LIMIT,
                     "NSR_EXPORT_ACCOUNTING_SCALAR")
        terminals = result["terminal_populations"]
        need(type(terminals) is dict and set(terminals) == NSR_PARTITIONS
             and all(type(count) is int and 0 <= count <= 1000 for count in terminals.values())
             and type(result["planned"]) is int and 1 <= result["planned"] <= 1000
             and sum(terminals.values()) == result["planned"]
             and result["completed_unique"] == terminals["COMPLETED"]
             and type(result["dependent_actions"]) is int and 0 <= result["dependent_actions"] <= result["planned"],
             "NSR_EXPORT_ACCOUNTING_PARTITION")
        latency = result["latency"]
        need(type(latency) is dict and set(latency) == NSR_LATENCIES
             and result["quantile_method"] == "nearest_rank", "NSR_EXPORT_ACCOUNTING_LATENCY")
        for name, quantile in latency.items():
            quantiles = ("median_ns", "p95_ns", "p99_ns")
            need(type(quantile) is dict and set(quantile) == NSR_LATENCY_COUNTS | set(quantiles) | {"missing_reason"}
                 and all(type(quantile[field]) is int and 0 <= quantile[field] < 2**64
                         for field in NSR_LATENCY_COUNTS)
                 and all(quantile[field] is None or type(quantile[field]) is int and 0 <= quantile[field] < 2**64
                         for field in quantiles)
                 and quantile["missing_reason"] in (None, "NO_OBSERVED_SAMPLES", "BFT_CONTROL_NO_CEC_RECEIPT", "NO_DEPENDENT_ACTIONS"),
                 "NSR_EXPORT_ACCOUNTING_LATENCY")
            reason = quantile["missing_reason"]
            if reason in {"NO_DEPENDENT_ACTIONS", "BFT_CONTROL_NO_CEC_RECEIPT"}:
                need((name in NSR_DEPENDENT_LATENCIES and result["dependent_actions"] == 0
                      if reason == "NO_DEPENDENT_ACTIONS" else name in NSR_RECEIPT_LATENCIES)
                     and all(quantile[field] == 0 for field in NSR_LATENCY_COUNTS)
                     and all(quantile[field] is None for field in quantiles),
                     "NSR_EXPORT_ACCOUNTING_NOT_APPLICABLE_LATENCY")
            else:
                need(quantile["denominator"] == (result["dependent_actions"] if name in NSR_DEPENDENT_LATENCIES else result["planned"]),
                     "NSR_EXPORT_ACCOUNTING_LATENCY_POPULATION")
                need((quantile["samples"] > 0 and reason is None
                      and all(quantile[field] is not None for field in quantiles)
                      and quantile["median_ns"] <= quantile["p95_ns"] <= quantile["p99_ns"])
                     or (quantile["samples"] == 0 and reason == "NO_OBSERVED_SAMPLES"
                         and all(quantile[field] is None for field in quantiles)),
                     "NSR_EXPORT_ACCOUNTING_LATENCY_QUANTILES")
            need(quantile["samples"] + quantile["censored"] == quantile["denominator"]
                 and quantile["clock_missing"] + quantile["observation_order"] <= quantile["censored"],
                 "NSR_EXPORT_ACCOUNTING_LATENCY_POPULATION")
        need(latency["recipient_final_to_checkpoint"] == latency["receipt_to_checkpoint"],
             "NSR_EXPORT_ACCOUNTING_RECEIPT_ALIAS")
        need(len({latency[name]["missing_reason"] == "BFT_CONTROL_NO_CEC_RECEIPT"
                  for name in NSR_RECEIPT_LATENCIES}) == 1,
             "NSR_EXPORT_ACCOUNTING_RECEIPT_APPLICABILITY")
        lateness = result["lateness"]
        need(type(lateness) is dict and set(lateness) == NSR_LATENESS, "NSR_EXPORT_ACCOUNTING_LATENESS")
        for quantile in lateness.values():
            need(type(quantile) is dict
                 and set(quantile) == NSR_LATENESS_COUNTS | set(NSR_LATENESS_QUANTILES) | {"missing_reason"}
                 and all(type(quantile[field]) is int and 0 <= quantile[field] < 2**64
                         for field in NSR_LATENESS_COUNTS)
                 and all(quantile[field] is None or type(quantile[field]) is int and 0 <= quantile[field] < 2**64
                         for field in NSR_LATENESS_QUANTILES), "NSR_EXPORT_ACCOUNTING_LATENESS")
            need(quantile["denominator"] == result["planned"]
                 and sum(quantile[field] for field in NSR_LATENESS_COUNTS - {"denominator"}) == quantile["denominator"],
                 "NSR_EXPORT_ACCOUNTING_LATENESS_POPULATION")
            if result["scheduling"] == "SERIAL_CLOSED_LOOP":
                need(quantile["not_applicable"] == result["planned"]
                     and quantile["missing_reason"] == "SERIAL_NO_INDEPENDENT_SCHEDULE"
                     and all(quantile[field] is None for field in NSR_LATENESS_QUANTILES),
                     "NSR_EXPORT_ACCOUNTING_LATENESS_NOT_APPLICABLE")
            else:
                values = [quantile[field] for field in NSR_LATENESS_QUANTILES]
                need(quantile["not_applicable"] == 0
                     and ((quantile["samples"] > 0 and quantile["missing_reason"] is None
                           and all(value is not None for value in values) and values == sorted(values))
                          or (quantile["samples"] == 0 and quantile["missing_reason"] == "NO_OBSERVED_SAMPLES"
                              and all(value is None for value in values))),
                     "NSR_EXPORT_ACCOUNTING_LATENESS_QUANTILES")
        return result
    need(value.get("schema") != "cec-nsr-population-v1", "NSR_EXPORT_ACCOUNTING_PIN_REQUIRED")
    result = numbers(value, ("planned", "known_distinct_ids", "completed_unique"))
    need(all(type(item) is int for item in result.values())
         and 0 <= result["completed_unique"] <= result["known_distinct_ids"] <= result["planned"] <= 2048,
         "NSR_EXPORT_POPULATION_COUNTS")
    outcomes = value.get("terminal_populations", {})
    need(type(outcomes) is dict and set(outcomes) <= TERMINALS, "NSR_EXPORT_TERMINALS")
    result["terminal_populations"] = numbers(outcomes, sorted(outcomes))
    need(all(type(item) is int for item in result["terminal_populations"].values()), "NSR_EXPORT_TERMINAL_COUNT")
    actions = value.get("actions")
    need(type(actions) is list and len(actions) <= 2048, "NSR_EXPORT_ACTION_BOUND")
    result["actions"] = []
    for index, row in enumerate(actions):
        need(row.get("index") == index and row.get("terminal") in TERMINALS, "NSR_EXPORT_ACTION_ORDER")
        result["actions"].append({"index": index, "terminal": row["terminal"], **numbers(row, CLOCKS),
            "marks": numbers(row.get("marks", {}), MARKS), "http_attempt_count": number(row.get("http_attempt_count"))})
    need(result["planned"] == len(actions) and sum(result["terminal_populations"].values()) == len(actions)
         and result["completed_unique"] == result["terminal_populations"].get("COMPLETED", 0), "NSR_EXPORT_POPULATION_PARTITION")
    result["available"] = True
    return result


RESOURCE_ROLES = {"nsr_worker", "node", "engine", "wallet_driver"}
DISK_CATEGORIES = {"run", "wallets", "keyrings", "validator_state", "public_history", "measurement_evidence"}
DISK_ENTRY_LIMIT = 100000
RESOURCE_ERRORS = {"PERMISSION_UNAVAILABLE", "PROCESS_OR_PATH_DISAPPEARED", "METADATA_UNAVAILABLE",
    "PROCESS_NOT_LIVE", "BOOT_GENERATION_CHANGED", "ROOT_OWNER_CHANGED", "ROOT_GENERATION_CHANGED",
    "ROOT_NAMESPACE_CHANGED", "PROCESS_CENSUS_BOUND", "OWNED_PROCESS_COUNT_BOUND",
    "DESCENDANT_NAMESPACE_CHANGED", "PROCESS_GENERATION_OR_ANCESTRY_CHANGED",
    "PROCESS_NAMESPACE_CHANGED", "PROCESS_OWNER_CHANGED", "SAME_UID_PROCESS_CENSUS_METADATA_UNAVAILABLE"}
PSS_ERRORS = {"PERMISSION_UNAVAILABLE", "PROCESS_OR_PATH_DISAPPEARED", "METADATA_UNAVAILABLE",
              "SMAPS_RECORD_BOUND", "SMAPS_PSS_INVALID", "SMAPS_PSS_UNAVAILABLE"}
DISK_ERRORS = {"PERMISSION_UNAVAILABLE", "PROCESS_OR_PATH_DISAPPEARED", "METADATA_UNAVAILABLE",
    "DISK_PATH_ESCAPE", "DISK_SYMLINK_REJECTED", "DISK_SPECIAL_FILE_REJECTED", "DISK_SCAN_ENTRY_BOUND",
    "DISK_OPEN_DIRECTORY_BOUND", "DISK_DIRECTORY_QUEUE_BOUND", "DISK_DIRECTORY_GENERATION_CHANGED"}
OWNED_SCOPE = "instantaneous generation-checked same-UID root and descendant census; cross-UID processes excluded; own CPU only; RSS double-counts shared pages; PSS apportions pages with outside processes; neither is an exact physical peak; new/exited or reparented processes between samples may be missed"
DISK_SCOPE = "metadata-only run-contained scan; apparent bytes and allocated st_blocks*512 are distinct; unique device/inode totals include directories; category totals overlap and must not be added; inodes can also have links outside the run, so allocated totals are not exclusive incremental disk use; live writes can change sizes during the bracket; size differences are not IO or bandwidth"


def exact(value, fields, code):
    need(type(value) is dict and set(value) == set(fields), code)


def count(value, code, limit=NUMBER_LIMIT):
    need(type(value) is int and 0 <= value < limit, code)
    return value


def resource_bracket(value, code):
    start = count(value["started_ns"], code)
    finish = count(value["finished_ns"], code)
    need(start <= finish and type(value["complete"]) is bool, code)
    return {"started_ns": start, "finished_ns": finish, "complete": value["complete"]}


def owned_resource_projection(value):
    if value is None:
        return None
    code = "NSR_EXPORT_OWNED_RESOURCES"
    exact(value, {"schema", "started_ns", "finished_ns", "complete", "group_memory_available", "errors",
        "processes", "by_role", "process_count", "census_entries_observed", "census_uid",
        "other_uid_entries_omitted", "inaccessible_same_uid_process_count", "inaccessible_same_uid_pids",
        "clock_ticks_per_second", "partial_observed_cpu_ticks", "partial_observed_rss_bytes",
        "aggregate_cpu_ticks", "aggregate_rss_bytes", "aggregate_pss_bytes", "scope"}, code)
    need(value["schema"] == "cec-nsr-owned-resource-sample-v1" and value["scope"] == OWNED_SCOPE, code)
    result = {"schema": "cec-nsr-public-owned-resource-sample-v1", **resource_bracket(value, code), "scope": OWNED_SCOPE}
    errors = value["errors"]
    need(type(errors) is list and len(errors) <= 32 and all(type(x) is str and x in RESOURCE_ERRORS for x in errors), code)
    rows = value["processes"]
    need(type(rows) is list and len(rows) <= 512 and type(value["by_role"]) is dict
         and 1 <= len(value["by_role"]) <= len(RESOURCE_ROLES) and set(value["by_role"]) <= RESOURCE_ROLES, code)
    seen = set()
    for row in rows:
        exact(row, {"role", "is_root", "pid", "parent_pid", "start_ticks", "user_ticks", "system_ticks",
            "threads", "rss_pages", "rss_bytes", "pss_bytes", "pss_unavailable_reason"}, code)
        need(type(row["role"]) is str and row["role"] in value["by_role"] and type(row["is_root"]) is bool, code)
        for key in ("pid", "parent_pid", "start_ticks", "user_ticks", "system_ticks", "threads", "rss_pages", "rss_bytes"):
            count(row[key], code)
        need(row["pid"] > 0 and row["pid"] not in seen, code)
        seen.add(row["pid"])
        if row["pss_bytes"] is None:
            need(type(row["pss_unavailable_reason"]) is str and row["pss_unavailable_reason"] in PSS_ERRORS, code)
        else:
            count(row["pss_bytes"], code)
            need(row["pss_unavailable_reason"] is None, code)
    count(value["census_uid"], code)
    inaccessible = value["inaccessible_same_uid_pids"]
    need(type(inaccessible) is list and len(inaccessible) <= 512
         and all(type(x) is int and x > 0 for x in inaccessible) and len(set(inaccessible)) == len(inaccessible), code)
    unseen = count(value["inaccessible_same_uid_process_count"], code, 65538)
    need(len(inaccessible) == min(unseen, 512), code)
    census = value["census_entries_observed"]
    if census is not None:
        count(census, code, 65538)
    omitted = count(value["other_uid_entries_omitted"], code, 65538)
    need(census is None or omitted + unseen <= census, code)
    complete = value["complete"]
    need(not complete or bool(rows) and not errors and unseen == 0 and census is not None, code)
    need(complete or bool(errors), code)
    cpu = sum(row["user_ticks"] + row["system_ticks"] for row in rows)
    rss = sum(row["rss_bytes"] for row in rows)
    pss_ok = complete and all(row["pss_bytes"] is not None for row in rows)
    need(type(value["group_memory_available"]) is bool and value["group_memory_available"] == pss_ok
         and value["process_count"] == len(rows) and type(value["process_count"]) is int, code)
    expected = {"partial_observed_cpu_ticks": cpu, "partial_observed_rss_bytes": rss,
        "aggregate_cpu_ticks": cpu if complete else None, "aggregate_rss_bytes": rss if complete else None,
        "aggregate_pss_bytes": sum(row["pss_bytes"] for row in rows) if pss_ok else None}
    need(all(value[key] == item and (item is None or type(value[key]) is int) for key, item in expected.items()), code)
    ticks = count(value["clock_ticks_per_second"], code)
    need(ticks > 0, code)
    result.update(expected, errors=list(errors), process_count=len(rows), group_memory_available=pss_ok,
        census_entries_observed=census, other_uid_entries_omitted=omitted,
        inaccessible_same_uid_process_count=unseen, clock_ticks_per_second=ticks, by_role={})
    for role, observed in value["by_role"].items():
        exact(observed, {"process_count", "complete", "cpu_ticks", "rss_bytes", "pss_bytes", "pss_available"}, code)
        selected = [row for row in rows if row["role"] == role]
        role_pss = complete and bool(selected) and all(row["pss_bytes"] is not None for row in selected)
        expected_role = dict(process_count=len(selected), complete=complete,
            cpu_ticks=sum(row["user_ticks"]+row["system_ticks"] for row in selected) if complete else None,
            rss_bytes=sum(row["rss_bytes"] for row in selected) if complete else None,
            pss_bytes=sum(row["pss_bytes"] for row in selected) if role_pss else None, pss_available=role_pss)
        need(observed == expected_role and all(type(observed[k]) is bool for k in ("complete", "pss_available"))
             and all(observed[k] is None or type(observed[k]) is int for k in ("process_count", "cpu_ticks", "rss_bytes", "pss_bytes")), code)
        reasons = {}
        for row in selected:
            if row["pss_unavailable_reason"] is not None:
                reason = row["pss_unavailable_reason"]
                reasons[reason] = reasons.get(reason, 0) + 1
        result["by_role"][role] = {**expected_role, "pss_unavailable_reason_counts": reasons}
    return result


def disk_resource_projection(value):
    if value is None:
        return None
    code = "NSR_EXPORT_DISK_RESOURCES"
    exact(value, {"schema", "started_ns", "finished_ns", "complete", "errors", "visited_entries",
        "metadata_directory_queue_peak", "configured_directory_fd_budget", "traversal_descriptor_ceiling",
        "areas", "aggregate", "scope"}, code)
    need(value["schema"] == "cec-nsr-disk-resource-sample-v1" and value["scope"] == DISK_SCOPE
         and type(value["areas"]) is dict and 1 <= len(value["areas"]) <= len(DISK_CATEGORIES)
         and set(value["areas"]) <= DISK_CATEGORIES, code)
    result = {"schema": "cec-nsr-public-disk-resource-sample-v1", **resource_bracket(value, code), "scope": DISK_SCOPE,
        "visited_entries": count(value["visited_entries"], code, DISK_ENTRY_LIMIT + len(value["areas"]) + 1), "areas": {}}
    queue_peak = count(value["metadata_directory_queue_peak"], code, 100001)
    fd_budget = count(value["configured_directory_fd_budget"], code, 129)
    ceiling = count(value["traversal_descriptor_ceiling"], code, 4)
    need(1 <= queue_peak <= max(1, result["visited_entries"]) and 3 <= fd_budget <= 128
         and ceiling == 3 and ceiling <= fd_budget, code)
    # These are bounded metadata-queue and configured traversal limits. They
    # describe the walker; they are not measured process-wide FD peaks.
    result.update(metadata_directory_queue_peak=queue_peak,
        configured_directory_fd_budget=fd_budget, traversal_descriptor_ceiling=ceiling)
    errors = value["errors"]
    need(type(errors) is list and len(errors) <= len(DISK_CATEGORIES), code)
    for error in errors:
        exact(error, {"category", "code"}, code)
        need(type(error["category"]) is str and error["category"] in value["areas"]
             and type(error["code"]) is str and error["code"] in DISK_ERRORS, code)
    need(len({error["category"] for error in errors}) == len(errors)
         and value["complete"] == (not errors), code)
    # The helper increments its global entry census before checking the hard
    # limit, and still attempts later areas. Each over-limit category can add
    # one observed entry; every such excess must have a matching bound error.
    bound_errors = sum(error["code"] == "DISK_SCAN_ENTRY_BOUND" for error in errors)
    need(result["visited_entries"] <= DISK_ENTRY_LIMIT + bound_errors, code)
    result["errors"] = [dict(error) for error in errors]
    for category, totals in list(value["areas"].items()) + [(None, value["aggregate"])]:
        exact(totals, {"complete", "unique_inodes", "inode_types", "multiple_link_inodes", "apparent_bytes", "allocated_bytes",
            "partial_observed_apparent_bytes", "partial_observed_allocated_bytes"}, code)
        expected_complete = value["complete"] if category is None else not any(error["category"] == category for error in errors)
        need(type(totals["complete"]) is bool and totals["complete"] == expected_complete, code)
        for key in ("unique_inodes", "multiple_link_inodes", "partial_observed_apparent_bytes", "partial_observed_allocated_bytes"):
            count(totals[key], code)
        exact(totals["inode_types"], {"regular_files", "directories", "sockets"}, code)
        need(sum(count(x, code) for x in totals["inode_types"].values()) == totals["unique_inodes"]
             and totals["multiple_link_inodes"] <= totals["inode_types"]["regular_files"], code)
        for name in ("apparent_bytes", "allocated_bytes"):
            need(totals[name] == (totals["partial_observed_"+name] if expected_complete else None)
                 and (totals[name] is None or type(totals[name]) is int), code)
        projected = {**totals, "inode_types": dict(totals["inode_types"])}
        if category is None:
            result["aggregate"] = projected
        else:
            result["areas"][category] = projected
    sizes = [row["unique_inodes"] for row in result["areas"].values()]
    need(max(sizes) <= result["aggregate"]["unique_inodes"] <= sum(sizes), code)
    return result


def resources_projection(value):
    if value is None:
        return None
    exact(value, {"owned_resources", "disk_resources"}, "NSR_EXPORT_RESOURCES")
    return {"owned_resources": owned_resource_projection(value["owned_resources"]),
            "disk_resources": disk_resource_projection(value["disk_resources"])}


def pressure_projection(result, population, accounting):
    value = result.get("pressure_accounting")
    discovery = result.get("pressure_discovery", False)
    cell = result.get("formal_cell")
    need(type(discovery) is bool and (not discovery or result.get("stage") == "discovery"
         and result.get("population") == "PP"), "NSR_EXPORT_PRESSURE_GATE")
    enum(cell, {"F1", "F2", "F3", "F4", "F5", "F6"})
    if value is None:
        need(not (result.get("status") == "PASS" and (cell == "F5" or discovery)), "NSR_EXPORT_PRESSURE_VALIDATOR_REQUIRED")
        return None
    need((cell == "F5" or discovery) and result.get("population") == "PP"
         and accounting is not None and callable(getattr(accounting, "public_pressure_accounting", None)), "NSR_EXPORT_PRESSURE_GATE")
    # Validate aggregate input keys too: an unexpected identity/path must be
    # refused rather than silently disappear through the writer's allowlist.
    exact(value, {"schema", "status", "mode", "planned", "original_completed_unique", "original_right_censored",
        "original_terminal_populations", "census", "current", "pressure_observed", "backlog", "windows",
        "postcutoff_observed_actions", "actions", "source"}, "NSR_EXPORT_PRESSURE")
    need(type(value["actions"]) is list and type(value["planned"]) is int
         and 1 <= value["planned"] <= 1000 and len(value["actions"]) == value["planned"], "NSR_EXPORT_PRESSURE")
    exact(value["source"], {"original_trace_sha256", "run_manifest_sha256", "plan_sha256", "clock_bridge"}, "NSR_EXPORT_PRESSURE")
    for field in ("original_trace_sha256", "run_manifest_sha256", "plan_sha256"):
        need(type(value["source"][field]) is str and re.fullmatch("[0-9a-f]{64}", value["source"][field]), "NSR_EXPORT_PRESSURE")
    exact(value["census"], {"offered", "offered_false", "offered_unknown", "dispatched", "not_dispatched",
        "dispatch_unknown", "admitted", "rejected", "admission_unknown", "http_attempts", "exact_retry_attempts"}, "NSR_EXPORT_PRESSURE")
    exact(value["current"], {"receipt", "checkpoint", "spendability", "remaining"}, "NSR_EXPORT_PRESSURE")
    exact(value["backlog"], {"scope", "nodes", "clock", "boundary_samples_excluded", "drain_end_scope"}, "NSR_EXPORT_PRESSURE")
    need(value["backlog"]["clock"] == "host-monotonic-nanoseconds"
         and value["backlog"]["drain_end_scope"] == "last wholly observed sample before fixed cutoff; postdrain is separate", "NSR_EXPORT_PRESSURE")
    count(value["backlog"]["boundary_samples_excluded"], "NSR_EXPORT_PRESSURE", 1025)
    need(type(value["backlog"]["nodes"]) is list and len(value["backlog"]["nodes"]) <= 32, "NSR_EXPORT_PRESSURE")
    for node in value["backlog"]["nodes"]:
        exact(node, {"operator_index", "sample_count", "generation_count", "baseline", "offer_peak", "offer_end",
            "drain_end", "postdrain", "growth", "first_observed_quiet_ns", "drained_within_bound"}, "NSR_EXPORT_PRESSURE")
    prospective = value["schema"] == "cec-nsr-pressure-experiment-accounting-v2"
    if prospective:
        need(callable(getattr(accounting, "public_pressure_experiment_accounting", None)),
            "NSR_EXPORT_PRESSURE_GATE")
        projected = accounting.public_pressure_experiment_accounting(value)
    else:
        projected = accounting.public_pressure_accounting(value)
    exact(projected, {"schema", "status", "mode", "planned", "original_completed_unique", "original_right_censored",
        "original_terminal_populations", "census", "current", "pressure_observed", "backlog", "windows", "postcutoff_observed_actions"}, "NSR_EXPORT_PRESSURE")
    # Match the immutable timed census; post-cutoff successes never replace it.
    original = population_projection(population, accounting=accounting)
    need(projected["schema"] == ("cec-nsr-public-pressure-experiment-accounting-v2" if prospective
        else "cec-nsr-public-pressure-accounting-v1") and projected["status"] == "PASS"
         and projected["mode"] == result.get("mode")
         and projected["planned"] == result.get("planned") == original.get("planned")
         and projected["original_completed_unique"] == result.get("completed_unique") == original.get("completed_unique")
         and projected["original_right_censored"] == original.get("right_censored")
         and projected["original_terminal_populations"] == original.get("terminal_populations"), "NSR_EXPORT_PRESSURE_CENSUS")
    census_names = {"offered": "offered", "offered_false": "offered_false", "offered_unknown": "offered_unknown",
        "dispatched": "dispatched", "not_dispatched": "dispatched_false", "dispatch_unknown": "dispatched_unknown",
        "admitted": "admitted", "rejected": "admitted_false", "admission_unknown": "admitted_unknown",
        "http_attempts": "http_attempts", "exact_retry_attempts": "exact_retry_attempts"}
    need(all(projected["census"][key] == original[source] for key, source in census_names.items()), "NSR_EXPORT_PRESSURE_CENSUS")
    need(original["scheduling"] == "INDEPENDENT_OPEN_LOOP"
         and type(original["arrival_start_ns"]) is int and type(original["arrival_window_end_ns"]) is int
         and type(original["global_drain_deadline_ns"]) is int
         and original["arrival_window_end_ns"] - original["arrival_start_ns"] == 120*10**9
         and original["global_drain_deadline_ns"] - original["arrival_start_ns"] == 360*10**9
         and all((original["latency"][key]["missing_reason"] == "BFT_CONTROL_NO_CEC_RECEIPT")
                 == (projected["mode"] == "bft-control") for key in NSR_RECEIPT_LATENCIES), "NSR_EXPORT_PRESSURE_CENSUS")
    return projected


def pressure_classification_projection(result, population, accounting):
    """Only scalars; private action/epoch associations never leave this path."""
    census = result.get("pressure_accounting")
    value = result.get("pressure_classification")
    if census is None or census.get("schema") != "cec-nsr-pressure-experiment-accounting-v2":
        need(value is None, "NSR_EXPORT_PRESSURE_CLASSIFICATION_WITHOUT_V2")
        return None
    code = "NSR_EXPORT_PRESSURE_CLASSIFICATION"
    exact(value, {"schema", "declaration_sha256", "classification", "pressure_observed", "trend_scope",
        "sustained_epoch_evidence", "trend_phase_coverage_complete", "admission_attempts",
        "admission_distinct_actions", "admission_attempt_count", "planned", "generator_complete",
        "mandatory_census_complete", "fixed_drain_reconciled"}, code)
    policy = result.get("pressure_policy")
    exact(policy, {"schema", "declaration", "helpers"}, code)
    exact(policy["declaration"], {"path", "sha256"}, code)
    exact(policy["helpers"], {"nsr_harness", "nsr_accounting", "nsr_export"}, code)
    need(policy["schema"] == "cec-nsr-prospective-pressure-policy-binding-v4"
        and type(policy["declaration"]["path"]) is str
        and all(public_hash(value) is not None for value in policy["helpers"].values())
        and value["schema"] == "cec-nsr-pressure-classification-v3"
        and value["declaration_sha256"] == policy["declaration"]["sha256"]
            == accounting.PRESSURE_DECLARATION_SHA256
        and value["planned"] == census["planned"] == population["planned"], code)
    need(policy["helpers"]["nsr_export"] == hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        and policy["helpers"]["nsr_accounting"] == hashlib.sha256(Path(accounting.__file__).read_bytes()).hexdigest(), code)
    classification = enum(value["classification"], {"PRESSURE", "STABLE_AT_TESTED_RATE",
        "GENERATOR_LIMITED", "INCOMPLETE", "NOT_ESTABLISHED"})
    need(classification is not None,code)
    expected = True if classification == "PRESSURE" else False if classification == "STABLE_AT_TESTED_RATE" else None
    need(value["pressure_observed"] is expected and value["trend_scope"] ==
        "sampled checkpoint-epoch lower envelope; no absolute continuity claim", code)
    flags = ("trend_phase_coverage_complete", "generator_complete", "mandatory_census_complete", "fixed_drain_reconciled")
    need(all(type(value[key]) is bool for key in flags), code)
    attempts = value["admission_attempts"]
    need(type(attempts) is list and len(attempts) == count(value["admission_attempt_count"],code,3001),code)
    ids, attempt_ids = set(), set()
    originals = population.get("actions")
    need(type(originals) is list and len(originals) == value["planned"],code)
    offer_start=count(population.get("arrival_start_ns"),code)
    offer_end=count(population.get("arrival_window_end_ns"),code)
    for row in attempts:
        exact(row, {"action_index", "attempt", "code", "started_ns", "finished_ns", "eventual_admitted"}, code)
        count(row["action_index"],code,value["planned"]);count(row["attempt"],code,3)
        need(row["code"] in ("BUSY", "CAPACITY_EXHAUSTED") and (row["eventual_admitted"] is None or type(row["eventual_admitted"]) is bool)
            and count(row["started_ns"],code) <= count(row["finished_ns"],code),code)
        original=originals[row["action_index"]]
        need(type(original) is dict and original.get("index") == row["action_index"]
            and type(original.get("attempts")) is list
            and row["eventual_admitted"] is original.get("admitted")
            and offer_start <= row["started_ns"] <= row["finished_ns"] <= offer_end,code)
        matches=[attempt for attempt in original["attempts"] if attempt.get("attempt") == row["attempt"]]
        need(len(matches) == 1 and matches[0].get("admitted") is False
            and all(matches[0].get(key) == row[key] for key in ("code","started_ns","finished_ns")),code)
        identity=(row["action_index"],row["attempt"])
        need(identity not in attempt_ids,code)
        attempt_ids.add(identity);ids.add(row["action_index"])
    need(len(ids) == count(value["admission_distinct_actions"],code,1001),code)
    epochs = value["sustained_epoch_evidence"]
    need(type(epochs) is list and len(epochs) <= 9216,code)
    # Validate recorded witness semantics without claiming to reauthenticate
    # the original private metrics here. The source-bound classifier and V3
    # builder still own recomputation from raw queue pins and transition data.
    bridge=census["source"]["clock_bridge"]
    host_start=count(bridge["host_upper_ns"],code)
    host_end=count(bridge["host_lower_ns"],code)+120*10**9
    backlog=census["backlog"]["nodes"]
    for witness in epochs:
        exact(witness,{"operator_index","queue","baseline","epochs","previous_height","following_height"},code)
        operator=count(witness["operator_index"],code,len(backlog))
        queue=witness["queue"]
        need(queue in accounting.PRESSURE_QUEUES and backlog[operator]["operator_index"] == operator
            and backlog[operator]["baseline"][queue] is not None
            and witness["baseline"] == backlog[operator]["baseline"][queue],code)
        previous=count(witness["previous_height"],code,2**64)
        need(count(witness["following_height"],code,2**64) == previous+5,code)
        groups=witness["epochs"]
        need(type(groups) is list and len(groups) == 4,code)
        minima=[];previous_sample=None
        for offset,epoch in enumerate(groups,1):
            exact(epoch,{"height","lower_envelope","samples"},code)
            need(count(epoch["height"],code,2**64) == previous+offset,code)
            minimum=count(epoch["lower_envelope"],code)
            need(minimum <= backlog[operator]["offer_peak"][queue],code)
            minima.append(minimum)
            samples=epoch["samples"]
            need(type(samples) is list and 3 <= len(samples) <= 1024,code)
            for sample in samples:
                exact(sample,{"started_ns","finished_ns"},code)
                start=count(sample["started_ns"],code);finish=count(sample["finished_ns"],code)
                need(host_start <= start <= finish <= host_end,code)
                need(previous_sample is None or previous_sample["finished_ns"] <= start
                    and finish-previous_sample["started_ns"] <= 5*10**9,code)
                previous_sample=sample
            need(samples[-1]["started_ns"]-samples[0]["finished_ns"] >= 8*10**9,code)
        need(all(after > before for before,after in zip(minima,minima[1:]))
            and minima[-1] > witness["baseline"],code)
    interval=count(result.get("pressure_generator_interval_ns"),code,2**64)
    need(interval > 0 and all(type(row.get("clocks")) is dict
        and row["clocks"].get("scheduled_ns") == offer_start+index*interval
        for index,row in enumerate(originals)),code)
    # Same available V3 expressions, independently reconstructed from the
    # original population/census. Interval is the preserved trace bound,
    # checked against scheduled clocks; it is not a measured-capacity claim.
    generator=(population["offered"] == population["dispatched"] == population["planned"]
        and population["known_distinct_ids"] == population["planned"]
        and all(timing["samples"] == population["planned"] and timing["missing"] == 0
            and timing["observation_order"] == 0 and type(timing["max_ns"]) is int
            and timing["max_ns"] <= interval for timing in population["lateness"].values()))
    complete=(population["admitted_unknown"] == 0 and census["current"]["remaining"]["unknown"] == 0)
    drained=all(all(base is None or node["drain_end"][queue] <= base
        and node["postdrain"][queue] <= base for queue,base in node["baseline"].items())
        for node in backlog)
    reconciled=(value["trend_phase_coverage_complete"] and census["original_completed_unique"] == population["admitted"]
        and population["right_censored"] == 0 and drained)
    need(value["generator_complete"] is generator and value["mandatory_census_complete"] is complete
        and value["fixed_drain_reconciled"] is reconciled,code)
    expected_classification=("GENERATOR_LIMITED" if not generator else "INCOMPLETE" if not complete
        else "PRESSURE" if attempts or epochs else "STABLE_AT_TESTED_RATE" if reconciled else "NOT_ESTABLISHED")
    need(classification == expected_classification,code)
    need(classification != "PRESSURE" or value["generator_complete"] and value["mandatory_census_complete"]
        and (attempts or epochs),code)
    need(classification != "STABLE_AT_TESTED_RATE" or value["generator_complete"]
        and value["mandatory_census_complete"] and value["fixed_drain_reconciled"]
        and value["trend_phase_coverage_complete"] and not attempts and not epochs,code)
    return dict(schema="cec-nsr-public-pressure-classification-v3", classification=classification,
        pressure_observed=expected, declaration_sha256=public_hash(value["declaration_sha256"]),
        helper_sha256={key:public_hash(sha) for key,sha in policy["helpers"].items()},
        trend_scope=value["trend_scope"], sustained_epoch_witnesses=len(epochs),
        admission_distinct_actions=value["admission_distinct_actions"], admission_attempt_count=len(attempts),
        planned=value["planned"], **{key:value[key] for key in flags})


def native_mempool_projection(value):
    if value is None:
        return None
    code = "NSR_EXPORT_NATIVE_MEMPOOL"
    modern = type(value) is dict and "acquisition" in value
    exact(value, {"state", "count", "height_bracket", "acquisition"} if modern else {"state", "count"}, code)
    if modern:
        acquisition = value["acquisition"]
        exact(acquisition, {"started_ns", "finished_ns", "before", "after", "response_semantics"}, code)
        start=count(acquisition["started_ns"],code);finish=count(acquisition["finished_ns"],code)
        need(start <= finish and acquisition["response_semantics"] ==
            "non-atomic count bracketed by native status RPCs", code)
        for status in (acquisition["before"], acquisition["after"]):
            exact(status,{"started_ns","finished_ns","height","block_hash","node_id","chain_id"},code)
            count(status["height"],code)
            need(type(status["block_hash"]) is str and (re.fullmatch(r"[0-9A-F]{64}",status["block_hash"])
                or status["height"] == 0 and status["block_hash"] == "")
                and type(status["node_id"]) is str and re.fullmatch(r"[0-9a-f]{40}",status["node_id"])
                and type(status["chain_id"]) is str and 0 < len(status["chain_id"]) <= 128,code)
            need(count(status["started_ns"],code) <= count(status["finished_ns"],code),code)
        before,after=acquisition["before"],acquisition["after"]
        need(before["finished_ns"] <= start <= finish <= after["started_ns"]
            and before["node_id"] == after["node_id"] and before["chain_id"] == after["chain_id"],code)
        bracket=value["height_bracket"]
        if bracket is not None:
            exact(bracket,{"before","after"},code)
            need(type(bracket["before"]) is int and type(bracket["after"]) is int
                and bracket["before"] == bracket["after"] == before["height"] == after["height"]
                and before["block_hash"] == after["block_hash"],code)
    need(type(value["state"]) is str and value["state"] in {"AVAILABLE", "UNKNOWN"}, code)
    if value["state"] == "AVAILABLE":
        count(value["count"], code, 1000001)
    else:
        need(value["count"] is None, code)
    return {"state": value["state"], "count": value["count"]}


def endpoint_projection(endpoint):
    # Auxiliary generations retain their own endpoints; do not silently discard
    # the final counters before loss or the baseline after original-state rejoin.
    phases = {"startup", "preoffer", "postdrain", "final", "cleanup_boundary", "failure_final", "periodic",
              "post_loss_final", "restart_baseline", "restart_final", "declared_validator_outage",
              "collector_loss_before_stop", "collector_loss_after_rejoin",
              "preoffer_before_attack", "post_duplicate_final"}
    need(type(endpoint) is dict and endpoint.get("phase") in phases, "NSR_EXPORT_PHASE")
    nodes = endpoint.get("nodes")
    need(type(nodes) is list and len(nodes) <= 32, "NSR_EXPORT_NODE_BOUND")
    result = {"phase": endpoint["phase"], **numbers(endpoint, ("started_ns", "finished_ns", "complete")), "nodes": []}
    result["owned_resources"] = owned_resource_projection(endpoint.get("owned_resources"))
    result["disk_resources"] = disk_resource_projection(endpoint.get("disk_resources"))
    host = endpoint.get("host", {})
    result["host"] = {**numbers(host, ("cpu_affinity_count", "free_disk_bytes", "disk_free_bytes")),
        "memory_bytes": numbers(host.get("memory_bytes", {}), ("MemAvailable", "MemTotal", "SwapTotal", "SwapFree"))}
    result["loopback"] = None if endpoint.get("loopback") is None else {
        **numbers(endpoint["loopback"], ("received_bytes", "received_packets", "sent_bytes", "sent_packets")),
        "scope": "owned network namespace loopback; includes native consensus, CEC, HTTP and instrumentation; TX and RX are not summed"}
    for index, row in enumerate(nodes):
        need(row.get("operator_index") == index, "NSR_EXPORT_OPERATOR_ORDER")
        generation = row.get("generation")
        public_generation = None
        if generation is not None:
            boot = generation.get("boot_id")
            need(type(boot) is str and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot), "NSR_EXPORT_GENERATION")
            public_generation = {**numbers(generation, ("pid", "start_ticks")), "boot_id_sha256": hashlib.sha256(boot.encode()).hexdigest()}
        errors = row.get("errors", [])
        need(type(errors) is list and len(errors) <= 32 and all(type(error) is str and error in ERRORS for error in errors), "NSR_EXPORT_ENDPOINT_ERRORS")
        processes = row.get("processes", [])
        need(type(processes) is list and len(processes) <= 2, "NSR_EXPORT_PROCESS_BOUND")
        public_processes = []
        for process in processes:
            kind = enum(process.get("kind"), {"node", "engine"})
            counters = process.get("counters")
            public_counters = None
            if counters is not None:
                public_counters = numbers(counters, ("pid", "start_ticks", "user_ticks", "system_ticks", "threads", "rss_bytes"))
                io = counters.get("io")
                reason = enum(counters.get("io_unavailable_reason"), {"KERNEL_PROCESS_IO_UNAVAILABLE"})
                if io is None:
                    public_counters.update(io=None, io_unavailable_reason=reason or "PROCESS_IO_NOT_CAPTURED")
                else:
                    need(reason is None, "NSR_EXPORT_PROCESS_IO_AVAILABILITY")
                    projected_io = numbers(io, ("rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes", "cancelled_write_bytes"))
                    public_counters.update(io=projected_io,
                        io_unavailable_reason="PROCESS_IO_INCOMPLETE" if any(value is None for value in projected_io.values()) else None)
            public_processes.append({"kind": kind, "counters": public_counters})
        health = row.get("health")
        public_health = None if health is None else numbers(health, ("height", "reserve_count", "reserve_budget", "durable_sequence", "backlog", "verification_active", "verification_queued", "ready", "signing_halted"))
        if health is not None:
            backlog = health.get("payment_backlog")
            public_health["payment_backlog"] = None if backlog is None else {
                **numbers(backlog, ("pending_total", "final_total", "retained_total", "scanned_keys", "pending_observed", "final_observed", "examined", "limit")),
                "state": enum(backlog.get("state"), {"complete", "unavailable", "not_applicable", "truncated"}),
                "unavailable_reason": enum(backlog.get("unavailable_reason"), {"SIGNING_HALTED", "STORAGE_FAILURE", "STORE_INTEGRITY_FAILURE", "BFT_CONTROL_NO_CEC_FAST_PATH"})}
        result["nodes"].append({"operator_index": index, "generation": public_generation,
            "metrics": metric_projection(row.get("metrics")), "health": public_health,
            "native_mempool": native_mempool_projection(row.get("native_mempool")),
            "processes": public_processes, "errors": list(errors)})
    result["reported_complete"] = result["complete"]
    result["complete"] = result["complete"] is True and bool(nodes) and all(
        row["generation"] is not None and row["metrics"] is not None and row["health"] is not None
        and (row["native_mempool"] is None or row["native_mempool"]["state"] == "AVAILABLE")
        and not row["errors"] and {item["kind"] for item in row["processes"]} == {"node", "engine"}
        and all(item["counters"] is not None for item in row["processes"]) for row in result["nodes"])
    result["verifier_accounting"] = "verification is one shared verifier per process; aliases are not summed"
    return result


def occupancy_projection(row):
    result = numbers(row, ("height", "transactions", "encoded_transaction_bytes", "header_interval_ns",
                           "initial_anchor", "cec_payload_bytes", "native_data_bytes"))
    # Data's pinned protobuf size is measured separately. RPC block JSON does
    # not supply the entire protobuf Block's encoded size.
    result.update(native_block_bytes=None,
                  native_block_bytes_unavailable_reason="NATIVE_PROTOBUF_BLOCK_SIZE_NOT_MEASURED")
    return result


def prepare_export(run, result, population, metrics, blocks, evidence, *, candidate_directory=None, accounting=None):
    evidence = directory(evidence)
    candidate = Path(candidate_directory) if candidate_directory is not None else evidence / "public-candidate"
    need(candidate.parent == evidence and not candidate.exists(), "NSR_EXPORT_FRESH_CANDIDATE")
    candidate.mkdir(mode=0o700)
    directory(candidate)
    need(result.get("status") in {"PASS", "FAIL"}, "NSR_EXPORT_TERMINAL_RESULT")
    failure = result.get("failure_code")
    reviewed_failure = failure is None or type(failure) is str and failure in FAILURES
    public_result = {"schema": "cec-nsr-public-result-v1", "status": result["status"],
        **numbers(result, ("planned", "completed_unique", "initialization_elapsed_ns", "verified_height",
            "largest_native_checkpoint_count", "endpoints_complete", "owned_survivors",
            "driver_preoffer_cpu_ns", "driver_whole_cpu_ns", "driver_processing_cpu_ns")),
        "stage": enum(result.get("stage"), {"pilot", "reliability", "capacity", "discovery", "formal", "repair"}),
        "mode": enum(result.get("mode"), {"cec", "bft-control"}),
        "population": enum(result.get("population"), {"E2E", "PP", "CHAIN"}),
        "cleanup": enum(result.get("cleanup"), {"STOPPED", "FAIL", "NATIVE_NOT_STARTED", "NOT_RUN"}),
        "verified_replay": enum(result.get("verified_replay"), {"PASS", "FAIL", "NOT_RUN"}),
        "counter_status": enum(result.get("counter_status"), {"PASS", "INCOMPLETE", "NOT_RUN"}),
        "failure_code": failure if reviewed_failure else None,
        "failure_code_reviewed": reviewed_failure,
        "privacy_status": "CANDIDATE_NOT_SCANNED"}
    public_result["formal_cell"] = enum(result.get("formal_cell"), {"F1", "F2", "F3", "F4", "F5", "F6"})
    public_result["pressure_discovery"] = result.get("pressure_discovery", False)
    public_result["pressure_accounting"] = pressure_projection(result, population, accounting)
    public_result["pressure_classification"] = pressure_classification_projection(result, population, accounting)
    public_result["resources"] = resources_projection(result.get("resources"))
    value = result.get("value_checks")
    public_result["value_checks"] = None
    if type(value) is dict:
        public_result["value_checks"] = {"status": enum(value.get("status"), {"PASS", "FAIL"}),
            **numbers(value, ("committed_unique_entries", "spent_count", "tree_size"))}
        for field in ("issued_atomic", "burned_atomic"):
            text = value.get(field)
            need(type(text) is str and re.fullmatch(r"0|[1-9][0-9]{0,38}", text), "NSR_EXPORT_VALUE_AMOUNT")
            public_result["value_checks"][field] = text
    public_result["pipeline_command"] = None if result.get("pipeline_command") is None else numbers(result["pipeline_command"],
        ("exit_code", "timed_out", "started_ns", "finished_ns", "inclusive_user_cpu_ns", "inclusive_system_cpu_ns", "max_rss_bytes"))
    attempt = result.get("attempt_id")
    need(attempt is None or type(attempt) is str and re.fullmatch(r"NSR-(?:0[1-9]|[1-5][0-9]|6[0-4])", attempt), "NSR_EXPORT_ATTEMPT_ID")
    public_result["attempt_id"] = attempt
    public_result["source_head"] = public_hash(result.get("source_head"), 40)
    for field in ("plan_sha256", "artifact_build", "auxiliary_build", "campaign_plan_sha256"):
        public_result[field] = public_hash(result.get(field))
    timers = result.get("timers")
    need(timers is None or type(timers) is list and len(timers) <= 32, "NSR_EXPORT_TIMER_BOUND")
    public_result["timers"] = None
    if timers is not None:
        public_result["timers"] = []
        for index, row in enumerate(timers):
            need(row.get("timeout_commit") == "15000ms" and row.get("empty_interval") == "15000ms"
                 and type(row.get("mempool_recheck")) is bool, "NSR_EXPORT_TIMER_READBACK")
            public_result["timers"].append({"operator_index": index, "timeout_commit_ms": 15000,
                "empty_interval_ms": 15000, "mempool_recheck": row["mempool_recheck"],
                "native_block_bytes": number(row.get("native_block_bytes"))})
    endpoints = metrics.endpoints if hasattr(metrics, "endpoints") else metrics
    need(endpoints is None or type(endpoints) is list and len(endpoints) <= 512, "NSR_EXPORT_ENDPOINT_BOUND")
    block_rows = [] if blocks is None else blocks
    if type(block_rows) is tuple:
        block_rows = block_rows[0]
    need(type(block_rows) is list and len(block_rows) <= 65536, "NSR_EXPORT_BLOCK_BOUND")
    projections = {"result.json": public_result, "population.json": population_projection(population, accounting=accounting),
        "metrics.json": {"schema": "cec-nsr-public-endpoints-v1", "available": endpoints is not None,
            "endpoints": [] if endpoints is None else [endpoint_projection(row) for row in endpoints]},
        "occupancy.json": {"schema": "cec-nsr-public-occupancy-v1", "available": blocks is not None,
            "blocks": [occupancy_projection(row) for row in block_rows],
            "byte_definition": "encoded_transaction_bytes sums decoded native transaction bytes; cec_payload_bytes sums encoded CEC checkpoint entries; native_data_bytes is pinned protobuf Data repeated-bytes field framing plus raw transactions; full protobuf Block size is not measured"}}
    for name, value in projections.items():
        write_new(candidate / name, value)
    bindings = [{"file": name, **{key: value for key, value in file_record(candidate / name).items() if key != "identity"}} for name in sorted(projections)]
    need(sum(row["bytes"] for row in bindings) <= TOTAL_LIMIT, "NSR_EXPORT_TOTAL_BOUND")
    return {"schema": "cec-nsr-export-candidate-v1", "status": "CANDIDATE_NOT_SCANNED",
            "candidate_directory": str(candidate), "candidate_files": bindings,
            "omissions": ["raw diagnostics, identities, private paths, wallet associations and transaction links remain local"]}


def stopped(run, require_stopped=None):
    need(not any(run.check_process(row) for row in run.processes()), "NSR_SCAN_NATIVE_MUST_BE_STOPPED")
    need(require_stopped is not None, "NSR_SCAN_DRIVER_STOP_GUARD_REQUIRED")
    need(require_stopped() is True, "NSR_SCAN_DRIVER_MUST_BE_STOPPED")


def history_snapshot(run, *, require_stopped=None):
    stopped(run, require_stopped)
    root = directory(run.path)
    rows = []
    total = visited = 0
    for name in ("wallets", "keyrings", "validators", "native-signing-guards"):
        top = directory(root / name)
        for at, children, files in os.walk(top, followlinks=False):
            visited += len(children) + len(files)
            need(visited <= 262144 and len(Path(at).relative_to(top).parts) <= 16, "NSR_SNAPSHOT_ENTRY_BOUND")
            for child in children:
                need(not (Path(at) / child).is_symlink(), "NSR_SNAPSHOT_SYMLINK")
            for filename in sorted(files):
                path = Path(at) / filename
                record = file_record(path, SNAPSHOT_FILE_LIMIT)
                total += record["bytes"]
                need(total <= SNAPSHOT_TOTAL_LIMIT and len(rows) < SNAPSHOT_COUNT_LIMIT, "NSR_SNAPSHOT_TOTAL_BOUND")
                rows.append({"file": str(path.relative_to(root)), **record})
    stopped(run, require_stopped)
    rows.sort(key=lambda row: row["file"])
    need(rows, "NSR_SNAPSHOT_EMPTY")
    return {"schema": "cec-nsr-private-history-fingerprint-v1", "files": rows, "bytes": total,
            "scope": "complete wallets, keyrings, validators and native signing guards; raw content remains local"}


def verify_unchanged(run, snapshot, *, require_stopped=None):
    current = history_snapshot(run, require_stopped=require_stopped)
    need(current == snapshot, "NSR_SCAN_PRIVATE_HISTORY_CHANGED")
    return {"status": "PASS", "files": len(current["files"]), "bytes": current["bytes"],
            "before_sha256": hashlib.sha256(encoded(snapshot)).hexdigest(),
            "after_sha256": hashlib.sha256(encoded(current)).hexdigest()}


def prepare_scan(run, verified, candidate_directory, evidence, *, requests_directory=None, require_stopped=None):
    stopped(run, require_stopped)
    root, evidence, candidate = directory(run.path), directory(evidence), directory(candidate_directory)
    need(evidence.is_relative_to(root) and candidate.parent == evidence, "NSR_SCAN_SCOPE")
    need({path.name for path in candidate.iterdir()} == {"result.json", "population.json", "metrics.json", "occupancy.json"}, "NSR_SCAN_CANDIDATE_CENSUS")
    candidate_records = [file_record(path) for path in candidate.iterdir()]
    need(sum(row["bytes"] for row in candidate_records) <= TOTAL_LIMIT, "NSR_SCAN_CANDIDATE_BOUND")
    need(type(verified) is dict and verified.get("status") == "PASS"
         and type(verified.get("height")) is int and 1 <= verified["height"] <= 65536
         and type(verified.get("evidence")) is str, "NSR_SCAN_VERIFIED_REPLAY_REQUIRED")
    relative = Path(verified["evidence"])
    need(not relative.is_absolute() and ".." not in relative.parts and len(relative.parts) <= 8, "NSR_SCAN_HISTORY_SCOPE")
    validators = run.manifest.get("validators")
    need(type(validators) is list and validators, "NSR_SCAN_VALIDATOR_ROSTER")
    operator = validators[0].get("operator_id")
    need(type(operator) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", operator), "NSR_SCAN_OPERATOR")
    history = directory(root / relative / operator)
    roster = read_json(root / "generated-public.json").get("wallet_names")
    need(type(roster) is list and 1 <= len(roster) <= 2048
         and all(type(name) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) for name in roster)
         and len(set(roster)) == len(roster), "NSR_SCAN_WALLET_ROSTER")
    values = set(roster)
    values.add(str(root))
    wallets = []
    for name in roster:
        wallet, keyring = directory(root / "wallets" / name), directory(root / "keyrings" / name)
        wallets.append({"wallet_dir": str(wallet), "keyring_dir": str(keyring)})
        config = read_json(root / "wallet-configs" / (name + ".json"))
        need(config.get("wallet_dir") == str(wallet) and config.get("keyring_dir") == str(keyring), "NSR_SCAN_WALLET_CONFIG")
        for value in config.values():
            if type(value) is str and value.startswith(str(root) + "/"):
                values.add(value)
    requests = directory(requests_directory if requests_directory is not None else evidence / "requests")
    need(requests.is_relative_to(root), "NSR_SCAN_REQUEST_SCOPE")
    paths = sorted(requests.iterdir())
    need(len(paths) <= 4096, "NSR_SCAN_REQUEST_BOUND")
    for path in paths:
        request = read_json(path, 65536)
        need(type(request) is dict and type(request.get("address")) is str
             and 8 <= len(request["address"]) <= 8192, "NSR_SCAN_REQUEST_ADDRESS")
        values.add(request["address"])
        values.add(str(path))
    # Authentication tokens are identifying strings, unlike ordinary numeric
    # amounts which would falsely match public counters throughout a candidate.
    for row in validators:
        name = row.get("operator_id")
        need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name), "NSR_SCAN_OPERATOR")
        _, token = file_record(root / "validators" / name / "metrics-token", 4096, contents=True)
        value = token.decode("ascii").strip()
        need(8 <= len(value) <= 4096, "NSR_SCAN_TOKEN")
        values.add(value)
    need(len(values) <= 65536 and all(1 <= len(value.encode()) <= 8192 for value in values), "NSR_SCAN_PRIVATE_VALUE_BOUND")
    snapshot = history_snapshot(run, require_stopped=require_stopped)
    plan_path, values_path = evidence / "privacy-plan.json", evidence / "privacy-values.json"
    output_file, snapshot_path = evidence / "privacy-result.json", evidence / "private-history-before.json"
    need(not output_file.exists(), "NSR_SCAN_FRESH_OUTPUT")
    write_new(values_path, {"values": sorted(values)}, 16 * 1024**2)
    write_new(snapshot_path, snapshot, 32 * 1024**2)
    write_new(plan_path, {"schema": "cec-nsr-privacy-plan-v1", "run_directory": str(root),
        "history_directory": str(history), "history_height": verified["height"],
        "candidate_directory": str(candidate), "output_file": str(output_file),
        "private_values_file": str(values_path), "expected_wallet_count": len(roster), "smoke": False,
        "wallets": wallets}, 1024**2)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    return {"schema": "cec-nsr-privacy-preparation-v1", "status": "SCANNER_NOT_RUN",
        "plan_path": str(plan_path), "values_path": str(values_path), "output_file": str(output_file),
        "snapshot_path": str(snapshot_path), "snapshot": snapshot, "required_nofile": len(roster) + 64,
        "nofile_soft": soft, "nofile_hard": hard, "wallet_count": len(roster),
        "coverage_limitations": ["historical input witnesses require scanner complete derivation from actual journals and signed replay",
            "uncommitted outputs have no committed witness", "numeric private amounts are excluded from value matching"]}
