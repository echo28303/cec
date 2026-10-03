#!/usr/bin/env python3
"""Source-shaped NSR accounting; this module does not verify cryptography.

Only independently verified driver milestones count. Original outcomes and
clocks are immutable; subsequent replay never upgrades the timed population.
Detailed rows are private. public_population reconstructs scalar allowlists.
"""
from __future__ import annotations

import math
import re

HEX = re.compile(r"[0-9a-f]{64}")
STORAGE_EPOCH = re.compile(r"[0-9a-f]{32}")
U64 = 2**64 - 1
MAX_ACTIONS = 1000
MARKS = ("pending_journal_complete", "admission_reported", "rc_strictly_verified",
    "pc_strictly_verified", "native_recipient_verified", "final_verified",
    "checkpoint_inclusion_verified", "target_notes_spendable",
    "dependent_input_consumption_verified")
REQUIRED = ("final_verified", "checkpoint_inclusion_verified", "target_notes_spendable")
# Historical receipt_to_checkpoint starts at independently recipient-verified
# final_verified. Keep it unchanged; pc_strictly_verified is the first strict
# authenticated receipt observation and has its own explicitly named metrics.
RECEIPT_LATENCIES = ("receipt_to_checkpoint", "recipient_final_to_checkpoint",
    "dispatch_to_first_authenticated_receipt", "first_authenticated_receipt_to_checkpoint",
    "prior_witness_to_dependent_authenticated_receipt")
LATENCIES = (*REQUIRED, *RECEIPT_LATENCIES, "native_finality_to_witness")
DEPENDENT_LATENCIES = ("prior_witness_to_dependent_dispatch", "prior_witness_to_dependent_consumption_verified",
    "prior_witness_to_dependent_authenticated_receipt", "prior_witness_to_dependent_checkpoint",
    "prior_witness_to_dependent_spendable")
LATENCIES += tuple(name for name in DEPENDENT_LATENCIES if name not in LATENCIES)
LATENESS = ("schedule_to_offer", "schedule_to_first_http_dispatch")
LATENESS_COUNTS = ("denominator", "samples", "missing", "observation_order", "not_applicable")
LATENESS_QUANTILES = ("min_ns", "max_ns", "median_ns", "p95_ns", "p99_ns")
PARTITIONS = ("COMPLETED", "TIMED_OUT", "REJECTED", "NOT_DISPATCHED", "LATE",
    "INVALID_EVIDENCE", "FAILED", "INTERRUPTED_UNKNOWN", "BACKLOG", "UNKNOWN")
OUTCOMES = {"PASS", "TIMED_OUT", "POLL_LIMIT", "LOCAL_REJECTED", "CLIENT_QUEUE_FULL",
    "NOT_DISPATCHED_BEFORE_DEADLINE", "PREPARED_NOT_SUBMITTED", "NOT_STARTED", "RUNNING",
    "INVALID_EVIDENCE", "ACTION_FAILED", "INTERRUPTED_UNKNOWN", "FAILED", "DEPENDENCY_UNREACHED"}


class Refused(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def clock(value):
    need(value is None or type(value) is int and 0 <= value <= U64, "CLOCK_BOUND")
    return value


def _duration(begin, finish):
    if begin is None or finish is None:
        return dict(ns=None, reason="CLOCK_MISSING")
    if finish < begin:
        return dict(ns=None, reason="OBSERVATION_ORDER")
    return dict(ns=finish-begin, reason=None)


def _quantiles(values, censored):
    values = sorted(values)
    def rank(percent):
        return values[math.ceil(len(values)*percent/100)-1] if values else None
    return dict(samples=len(values), censored=censored, median_ns=rank(50),
        p95_ns=rank(95), p99_ns=rank(99), method="nearest_rank",
        missing_reason=None if values else "NO_OBSERVED_SAMPLES")


def _lateness(details, concurrent):
    result = {}
    for name, finish in zip(LATENESS, ("offered_ns", "dispatch_ns")):
        observations = [_duration(row["clocks"]["scheduled_ns"], row["clocks"][finish])
            for row in details] if concurrent else []
        samples = [value["ns"] for value in observations if value["ns"] is not None]
        quantile = _quantiles(samples, 0)
        result[name] = dict(denominator=len(details), samples=len(samples),
            missing=sum(value["reason"] == "CLOCK_MISSING" for value in observations),
            observation_order=sum(value["reason"] == "OBSERVATION_ORDER" for value in observations),
            not_applicable=0 if concurrent else len(details),
            min_ns=min(samples) if samples else None, max_ns=max(samples) if samples else None,
            **{key:quantile[key] for key in ("median_ns", "p95_ns", "p99_ns")},
            missing_reason=quantile["missing_reason"] if concurrent else "SERIAL_NO_INDEPENDENT_SCHEDULE")
    return result


def _http(row, concurrent):
    """Actual dispatch clocks, never wallet journal/intention clocks."""
    attempts = []
    if concurrent:
        raw = row.get("http")
        need(raw is None or isinstance(raw, dict), "HTTP_SHAPE")
        if raw is None:
            return attempts, None, None
        need(len(raw) <= 3, "HTTP_ATTEMPT_BOUND")
        for key, value in raw.items():
            need(isinstance(value, dict) and key in ("0", "1", "2")
                and type(value.get("attempt")) is int and str(value["attempt"]) == key,
                "HTTP_ATTEMPT_IDENTITY")
            started = clock(value.get("started_ns")); finished = clock(value.get("finished_ns"))
            need(started is not None and (finished is None or started <= finished), "HTTP_CLOCK")
            need(type(value.get("admitted")) is bool and value.get("invalid_evidence") is False,
                "HTTP_EVIDENCE")
            need(not value["admitted"] or finished is not None, "ADMISSION_CLOCK")
            code = value.get("code")
            need(code in (None, "BUSY", "UNAVAILABLE", "NOT_READY", "ALREADY_CHECKPOINTED",
                "CAPACITY_EXHAUSTED"), "HTTP_REJECTION_CLASS")
            attempts.append(dict(attempt=value["attempt"], started_ns=started,
                finished_ns=finished, admitted=value["admitted"], code=code))
        attempts.sort(key=lambda value:value["attempt"])
        intents = row.get("direct_http_intents")
        need(intents is None or isinstance(intents, dict), "HTTP_INTENT_SHAPE")
        for value in (intents or {}).values():
            clock(value)
        in_flight = row.get("command_in_flight")
        need(in_flight is None or type(in_flight) is bool, "COMMAND_FLIGHT_SHAPE")
        settled = intents == {} and in_flight is False
        dispatched = True if attempts else False if settled else None
        admitted = True if any(v["admitted"] for v in attempts) else (
            False if attempts and settled and all(v["finished_ns"] is not None and v["code"] is not None
                for v in attempts) else None)
    else:
        commands = row.get("commands")
        need(commands is None or isinstance(commands, list) and len(commands) <= 16384, "COMMAND_SHAPE")
        if commands is None:
            return attempts, None, None
        retry_index = 0
        sends = 0
        for value in commands:
            need(isinstance(value, dict), "COMMAND_SHAPE")
            if value.get("command") not in ("send", "retry"):
                continue
            if value["command"] == "send":
                sends += 1
                need(sends <= 1, "INITIAL_SUBMISSION_COUNT")
                attempt_index = 0
            else:
                retry_index += 1
                need(retry_index <= 2, "HTTP_ATTEMPT_BOUND")
                attempt_index = retry_index
            offsets = value.get("offsets_ns")
            need(isinstance(offsets, dict), "COMMAND_CLOCKS")
            start = clock(offsets.get("submit_request_started"))
            finish = clock(offsets.get("submit_request_complete"))
            need(start is None or finish is None or start <= finish, "HTTP_CLOCK")
            if start is not None:
                attempts.append(dict(attempt=attempt_index, started_ns=start,
                    finished_ns=finish, admitted=None, code=None))
        need(len(attempts) <= 3, "HTTP_ATTEMPT_BOUND")
        in_flight = row.get("in_flight_command")
        dispatched = True if attempts else False if "in_flight_command" in row and in_flight is None else None
        admitted = None
    return attempts, dispatched, admitted


DRAIN_NUMBERS = ("declared_seconds", "measurement_finished_ns", "started_ns", "cutoff_ns", "finished_ns",
    "observation_interval_ns", "actual_elapsed_ns", "overrun_ns", "planned", "submitted",
    "excluded_not_submitted", "invalid_original", "pending_at_start", "unresolved_at_cutoff",
    "remaining_population", "first_observed_drained_ns")
DRAIN_STATES = ("COLLECTION_COMPLETE", "INCOMPLETE", "RUNNING", "NOT_RECORDED", "NOT_APPLICABLE")
DRAIN_STATUSES = (None, "DRAINED_AT_START", "DRAINED_WITHIN_BOUND", "UNRESOLVED_AT_CUTOFF",
    "OBSERVATION_FAILED", "EMPTY_SUBMITTED_POPULATION", "OBSERVING")
DRAIN_REASONS = (None, "DRAIN_NOT_RECORDED", "GLOBAL_WINDOW_IN_TRACE", "DRAIN_CAPTURE_INCOMPLETE")
DRAIN_DISPOSITIONS = ("COMPLETE_BEFORE_DRAIN", "COMPLETE_DURING_DRAIN", "PENDING", "NOT_SUBMITTED",
    "INVALID_ORIGINAL_EVIDENCE", "OBSERVATION_FAILED")


def _drain_count(value, nullable=False):
    need(nullable and value is None or type(value) is int and 0 <= value <= MAX_ACTIONS+1, "DRAIN_COUNT")
    return value


def _serial_drain(trace, details, drain, trace_sha256, concurrent):
    result = {name:None for name in DRAIN_NUMBERS}
    result.update(available=False,state="NOT_APPLICABLE" if concurrent else "NOT_RECORDED",
        population_status=None,missing_reason="GLOBAL_WINDOW_IN_TRACE" if concurrent else "DRAIN_NOT_RECORDED")
    if drain is None:
        bounds = trace.get("bounds")
        declared = bounds.get("declared_drain_seconds") if isinstance(bounds,dict) else None
        need(declared is None or type(declared) is int and 1 <= declared <= 900, "DRAIN_DECLARED_BOUND")
        result["declared_seconds"] = declared
        return result
    need(not concurrent and isinstance(drain,dict) and drain.get("schema") == "cec-wallet-end-to-end-drain-v2",
        "DRAIN_SCHEMA")
    bounds = trace.get("bounds")
    need(isinstance(bounds,dict) and bounds.get("plan_schema") == "cec-wallet-end-to-end-plan-v4"
        and isinstance(bounds.get("plan_sha256"),str) and HEX.fullmatch(bounds["plan_sha256"])
        and drain.get("original_plan_sha256") == bounds["plan_sha256"], "DRAIN_PLAN_BINDING")
    need(isinstance(trace_sha256,str) and HEX.fullmatch(trace_sha256)
        and drain.get("original_trace_sha256") == trace_sha256, "DRAIN_ORIGINAL_TRACE_BINDING")
    need(trace.get("state") in ("PASS","INCOMPLETE")
        and drain.get("original_trace_state") == trace["state"], "DRAIN_ORIGINAL_STATE")
    for name in ("run_id","run_manifest_sha256","mode","clock"):
        need(trace.get(name) is not None and drain.get(name) == trace[name], "DRAIN_RUN_BINDING")
    seconds = drain.get("dispatch_bound_seconds")
    need(type(seconds) is int and 1 <= seconds <= 900 and seconds == bounds.get("declared_drain_seconds")
        and bounds.get("drain_max_seconds") == 900, "DRAIN_DECLARED_BOUND")
    start = clock(drain.get("started_ns")); cutoff = clock(drain.get("cutoff_ns"))
    finish = clock(drain.get("finished_ns")); measurement = clock(drain.get("measurement_finished_ns"))
    measured_details = [value for value,row in zip(details,trace["actions"]) if row["sample"] == "measured"]
    expected_finish = max((value["clocks"]["finished_ns"] for value in measured_details
        if value["clocks"]["finished_ns"] is not None),default=None)
    need(start is not None and cutoff is not None and measurement is not None
        and measurement == expected_finish and measurement <= start
        and cutoff-start == seconds*1_000_000_000 and (finish is None or finish >= cutoff), "DRAIN_CLOCK")
    state = drain.get("state")
    need(state in ("RUNNING","COLLECTION_COMPLETE","INCOMPLETE")
        and (state == "RUNNING" or finish is not None), "DRAIN_STATE")
    overrun = clock(drain.get("overrun_ns"))
    need(overrun is None if finish is None else overrun == finish-cutoff, "DRAIN_OVERRUN")
    rows = drain.get("actions")
    need(isinstance(rows,list) and len(rows) == len(details), "DRAIN_ACTION_POPULATION")
    for index,(row,original,detail) in enumerate(zip(rows,trace["actions"],details)):
        need(isinstance(row,dict) and type(row.get("index")) is int and row["index"] == index
            and row.get("sample") == original["sample"] and row.get("tx_id_hex") == original.get("tx_id_hex")
            and row.get("original_outcome") == original["outcome"]
            and row.get("original_deadline_ns") == original.get("deadline_ns"), "DRAIN_ACTION_IDENTITY")
        submitted = detail["tx_id_hex"] is not None and detail["dispatched"] is True
        need(type(row.get("submitted")) is bool and row["submitted"] == submitted
            and row.get("disposition") in DRAIN_DISPOSITIONS, "DRAIN_SUBMISSION_CENSUS")
        resolved = clock(row.get("resolved_at_ns"))
        if row["disposition"] == "COMPLETE_DURING_DRAIN":
            need(resolved is not None and start <= resolved <= cutoff, "DRAIN_RESOLUTION_CLOCK")
    populations = drain.get("populations")
    need(isinstance(populations,list) and len(populations) == 2
        and all(isinstance(value,dict) for value in populations)
        and [value.get("sample") for value in populations] == ["warmup","measured"], "DRAIN_POPULATION_SCOPE")
    for population in populations:
        sample = population["sample"]
        selected = [(row,detail,original) for row,detail,original in zip(rows,details,trace["actions"])
            if row["sample"] == sample]
        reported = {key:_drain_count(population.get(key),key == "unresolved_at_cutoff") for key in
            ("planned","submitted","excluded_not_submitted","invalid_original","pending_at_start","unresolved_at_cutoff")}
        submitted = sum(row["submitted"] for row,_,_ in selected)
        pending = sum(row["submitted"] and original["outcome"] != "INVALID_EVIDENCE"
            and not(detail["marks"]["checkpoint_inclusion_verified"] is not None and detail["marks"]["target_notes_spendable"] is not None)
            for row,detail,original in selected)
        unresolved = sum(row["submitted"] and row["disposition"] not in ("COMPLETE_BEFORE_DRAIN","COMPLETE_DURING_DRAIN")
            for row,_,_ in selected)
        need(reported["planned"] == len(selected) and reported["submitted"] == submitted
            and reported["excluded_not_submitted"] == len(selected)-submitted
            and reported["pending_at_start"] == pending
            and reported["invalid_original"] == sum(original["outcome"] == "INVALID_EVIDENCE" for _,_,original in selected)
            and (reported["unresolved_at_cutoff"] is None and state == "RUNNING" or reported["unresolved_at_cutoff"] == unresolved),
            "DRAIN_COUNT_RECONCILIATION")
        observed = clock(population.get("first_observed_drained_ns"))
        need(population.get("started_ns") == start and population.get("disposition") in DRAIN_STATUSES
            and (observed is None or start <= observed <= cutoff), "DRAIN_POPULATION_CLOCK")
        if population["disposition"] == "DRAINED_AT_START":
            need(observed == start and pending == 0 and reported["unresolved_at_cutoff"] in (None,0), "DRAINED_AT_START_CENSUS")
        if population["disposition"] == "DRAINED_WITHIN_BOUND":
            resolved = [start if row["disposition"] == "COMPLETE_BEFORE_DRAIN" else row.get("resolved_at_ns")
                for row,_,_ in selected if row["submitted"]]
            need(submitted > 0 and pending > 0 and reported["unresolved_at_cutoff"] == 0
                and observed is not None and start <= observed <= cutoff
                and all(value is not None and value <= observed for value in resolved),
                "DRAINED_WITHIN_BOUND_CENSUS")
    top_pending = _drain_count(drain.get("pending_at_start"))
    top_unresolved = _drain_count(drain.get("unresolved_at_cutoff"),True)
    need(top_pending == sum(value["pending_at_start"] for value in populations)
        and (top_unresolved is None and state == "RUNNING" or top_unresolved == sum(
            row["disposition"] in ("PENDING","OBSERVATION_FAILED","INVALID_ORIGINAL_EVIDENCE") for row in rows)),
        "DRAIN_TOTAL_RECONCILIATION")
    population = populations[1]
    result.update(available=True,state=state,population_status=population["disposition"],
        missing_reason="DRAIN_CAPTURE_INCOMPLETE" if state == "RUNNING" else None,
        declared_seconds=seconds,measurement_finished_ns=measurement,started_ns=start,cutoff_ns=cutoff,
        finished_ns=finish,observation_interval_ns=cutoff-start,actual_elapsed_ns=finish-start if finish is not None else None,
        overrun_ns=overrun,first_observed_drained_ns=population["first_observed_drained_ns"],
        **{key:population[key] for key in ("planned","submitted","excluded_not_submitted","invalid_original",
            "pending_at_start","unresolved_at_cutoff")},remaining_population=population["unresolved_at_cutoff"])
    return result


def _public_drain(value):
    need(isinstance(value,dict) and set(value) == set(DRAIN_NUMBERS) | {
        "available","state","population_status","missing_reason"}, "PUBLIC_DRAIN_FIELDS")
    need(type(value["available"]) is bool and value["state"] in DRAIN_STATES
        and value["population_status"] in DRAIN_STATUSES and value["missing_reason"] in DRAIN_REASONS,
        "PUBLIC_DRAIN_CLASS")
    result = {key:value[key] for key in ("available","state","population_status","missing_reason")}
    for name in DRAIN_NUMBERS:
        result[name] = clock(value[name])
    if result["population_status"] == "DRAINED_WITHIN_BOUND":
        need(result["available"] and result["unresolved_at_cutoff"] == 0
            and result["remaining_population"] == 0
            and result["submitted"] is not None and result["submitted"] > 0
            and result["pending_at_start"] is not None and result["pending_at_start"] > 0
            and None not in (result["started_ns"], result["cutoff_ns"], result["first_observed_drained_ns"])
            and result["started_ns"] <= result["first_observed_drained_ns"] <= result["cutoff_ns"],
            "PUBLIC_DRAINED_WITHIN_BOUND_CENSUS")
    return result


def action_population(trace, expected, drain=None, trace_sha256=None):
    """Return private details and exact counts from maintained NSR traces.

    expected counts measured actions. Explicit standalone warmup stays excluded.
    This intentionally ignores summary counts, replay/drain overlays and PASS
    labels as substitutes for authenticated, timely per-action observations.
    """
    drain_record = drain
    need(isinstance(trace, dict) and type(expected) is int and 1 <= expected <= MAX_ACTIONS,
        "ACTION_POPULATION_BOUND")
    concurrent = trace.get("schema") == "cec-concurrent-load-trace-v5"
    need(concurrent or trace.get("schema") == "cec-wallet-end-to-end-trace-v2", "NSR_TRACE_SCHEMA")
    need(trace.get("clock") == "single-process-Instant-origin-nanoseconds", "TRACE_CLOCK")
    need(trace.get("mode") in ("cec", "bft-control", "bft"), "TRACE_MODE")
    cec_receipt = trace["mode"] == "cec"
    rows = trace.get("actions")
    need(isinstance(rows, list) and len(rows) <= MAX_ACTIONS+1 and all(isinstance(v,dict) for v in rows),
        "ACTION_SHAPE")
    arrival = clock(trace.get("arrival_start_ns"))
    arrival_end = clock(trace.get("arrival_window_end_ns"))
    drain = clock(trace.get("global_drain_deadline_ns"))
    if concurrent:
        need(all(value is not None for value in (arrival,arrival_end,drain))
            and arrival <= arrival_end <= drain, "GLOBAL_WINDOW")
        need(isinstance(trace.get("bounds"),dict) and trace["bounds"].get("measured_actions") == expected,
            "DECLARED_ACTION_COUNT")
    elif any(value is not None for value in (arrival,arrival_end,drain)):
        need(drain is not None and (arrival is None or arrival <= drain)
            and (arrival_end is None or arrival_end <= drain), "GLOBAL_WINDOW")
    serial = trace.get("bounds", {}).get("serial_measurement") if not concurrent else None
    if serial is not None:
        need(isinstance(serial,dict) and serial.get("schema") == "cec-nsr-serial-measurement-v1",
            "SERIAL_MEASUREMENT_SCHEMA")
        epoch, stop, seconds = (serial.get(key) for key in ("epoch_ns","completion_cutoff_ns","completion_bound_seconds"))
        bridge, generation = serial.get("clock_bridge"), serial.get("generation")
        need(type(epoch) is int and type(stop) is int and type(seconds) is int and 0 <= epoch < stop <= U64
            and 1 <= seconds <= 600000 and stop-epoch == seconds*10**9
            and arrival == epoch and arrival_end == stop and drain == stop,
            "SERIAL_MEASUREMENT_BOUND")
        need(isinstance(bridge,dict) and trace.get("clock_bridge") == bridge
            and bridge.get("clock_name") == "CLOCK_MONOTONIC"
            and bridge.get("rust_relative_marker_ns") == epoch
            and all(type(bridge.get(key)) is int for key in ("monotonic_before_ns","monotonic_after_ns","bracket_width_ns","time_namespace_inode"))
            and epoch <= bridge["monotonic_before_ns"] <= bridge["monotonic_after_ns"] <= U64
            and bridge["bracket_width_ns"] == bridge["monotonic_after_ns"]-bridge["monotonic_before_ns"]
            and bridge["time_namespace_inode"] > 0 and isinstance(bridge.get("boot_id"),str)
            and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",bridge["boot_id"])
            and isinstance(generation,dict) and generation.get("boot_id") == bridge["boot_id"]
            and all(type(generation.get(key)) is int and generation[key] > 0 for key in ("pid","start_ticks")),
            "SERIAL_MEASUREMENT_BRIDGE")
    serial_finished = None
    if serial is not None:
        limits = trace["bounds"].get("action_deadlines_seconds")
        serial_finished = serial.get("measurement_finished_ns")
        need(isinstance(limits,list) and len(limits) == len(rows)
            and all(type(value) is int and 1 <= value <= 600 for value in limits)
            and seconds <= sum(limits) and type(serial_finished) is int
            and epoch <= serial_finished <= U64, "SERIAL_MEASUREMENT_PLAN_AND_END")
    measured = []
    excluded = []
    for source_index, row in enumerate(rows):
        if concurrent:
            need(type(row.get("index")) is int and row["index"] == source_index+1, "ACTION_INDEX")
        else:
            need(row.get("sample") in ("warmup", "measured"), "ACTION_SAMPLE")
        (excluded if not concurrent and row["sample"] == "warmup" else measured).append((source_index,row))
    need(len(measured) == expected, "ACTION_POPULATION_COUNT")
    known = [row.get("tx_id_hex") for row in rows if row.get("tx_id_hex") is not None]
    need(all(isinstance(tx,str) and HEX.fullmatch(tx) for tx in known) and len(set(known)) == len(known),
        "UNIQUE_LOGICAL_PAYMENTS")
    all_details = []
    for source_index, row in enumerate(rows):
        outcome = row.get("outcome")
        need(outcome in OUTCOMES, "TERMINAL_CLASS")
        marks = row.get("marks" if concurrent else "offsets_ns")
        need(isinstance(marks, dict), "ACTION_MARKS")
        marks = {name:clock(marks.get(name)) for name in MARKS}
        if serial is not None:
            need(all(value is None or value <= serial_finished for value in marks.values()), "SERIAL_OBSERVATION_END")
        deadline = clock(row.get("deadline_ns"))
        start = clock(row.get("scheduled_ns" if concurrent else "started_ns"))
        finish = clock(row.get("finished_ns"))
        if serial is not None:
            need((start is None) == (deadline is None)
                and (finish is None or start is not None and start <= finish <= serial_finished),
                "SERIAL_ACTION_END")
        if concurrent:
            need(deadline is not None and start is not None and arrival <= start < arrival_end
                and start <= deadline, "ACTION_WINDOW")
        elif deadline is not None and start is not None:
            need(start <= deadline, "ACTION_WINDOW")
            if serial is not None:
                action_end = start + limits[source_index]*10**9
                need(action_end <= U64 and arrival <= start < drain
                    and deadline == min(action_end,drain), "SERIAL_ACTION_WINDOW")
        cutoff = min(value for value in (deadline,drain) if value is not None) if deadline is not None else None
        checkpoint = row.get("checkpoint")
        need(checkpoint is None or isinstance(checkpoint,dict), "CHECKPOINT_EVIDENCE")
        checkpoint_height = clock(checkpoint.get("height")) if isinstance(checkpoint,dict) else None
        need(checkpoint_height is None or checkpoint_height > 0, "CHECKPOINT_HEIGHT")
        offered = clock(row.get("offered_ns")) if concurrent else None
        need(offered is None or start is None or offered >= start, "OFFER_CLOCK")
        attempts, dispatched, admitted = _http(row,concurrent)
        dispatch = min((v["started_ns"] for v in attempts), default=None)
        need(dispatch is None or offered is None or dispatch >= offered, "DISPATCH_CLOCK")
        if marks["admission_reported"] is not None:
            admitted = True
        if dispatch is not None:
            need(all(marks[name] is None or marks[name] >= dispatch for name in REQUIRED), "MILESTONE_BEFORE_DISPATCH")
        depends = row.get("depends_on") if not concurrent else None
        need(depends is None or type(depends) is int and 0 <= depends < source_index, "DEPENDENCY_INDEX")
        required = REQUIRED + (("dependent_input_consumption_verified",) if depends is not None else ())
        missing = [name for name in required if marks[name] is None]
        complete_at = max((marks[name] for name in required), default=None) if not missing else None
        dependency_ready = True
        if depends is not None:
            prior = all_details[depends]
            consumption = marks["dependent_input_consumption_verified"]
            prior_witness = prior["marks"]["target_notes_spendable"]
            need(consumption is None or dispatch is None or consumption >= dispatch,
                "DEPENDENT_CONSUMPTION_BEFORE_DISPATCH")
            need(consumption is None or prior_witness is None or consumption >= prior_witness,
                "DEPENDENT_CONSUMPTION_BEFORE_WITNESS")
            need(checkpoint_height is None or prior["checkpoint_height"] is None
                or checkpoint_height > prior["checkpoint_height"], "DEPENDENT_CHECKPOINT_NOT_LATER")
            dependency_ready = prior["timely_complete"] and dispatch is not None and (
                prior_witness <= dispatch) and prior["checkpoint_height"] is not None
        timely = bool(not missing and cutoff is not None and complete_at <= cutoff
            and row.get("tx_id_hex") is not None and checkpoint_height is not None
            and dispatched is True and dependency_ready)
        original_success = outcome == "PASS"
        completed = timely and original_success
        late = complete_at > cutoff if complete_at is not None and cutoff is not None else None
        if outcome == "INVALID_EVIDENCE":
            terminal = "INVALID_EVIDENCE"
        elif outcome == "TIMED_OUT":
            terminal = "TIMED_OUT"
        elif outcome in ("LOCAL_REJECTED","CLIENT_QUEUE_FULL"):
            terminal = "REJECTED"
        elif completed:
            terminal = "COMPLETED"
        elif outcome in ("NOT_DISPATCHED_BEFORE_DEADLINE","PREPARED_NOT_SUBMITTED","NOT_STARTED","DEPENDENCY_UNREACHED") and dispatched is False:
            terminal = "NOT_DISPATCHED"
        elif late:
            terminal = "LATE"
        elif outcome in ("ACTION_FAILED","FAILED"):
            terminal = "FAILED"
        elif outcome == "INTERRUPTED_UNKNOWN":
            terminal = "INTERRUPTED_UNKNOWN"
        elif dispatched is True and cutoff is not None:
            terminal = "BACKLOG"
        else:
            terminal = "UNKNOWN"
        reason = (None if completed else "ORIGINAL_TERMINAL_NOT_SUCCESS" if not original_success else
            "REQUIRED_MILESTONE_MISSING" if missing else "DEADLINE_MISSING" if cutoff is None else
            "AFTER_CUTOFF" if late else "TRANSACTION_ID_MISSING" if row.get("tx_id_hex") is None else
            "CHECKPOINT_EVIDENCE_MISSING" if checkpoint_height is None else
            "DISPATCH_UNAVAILABLE" if dispatched is not True else "DEPENDENCY_UNAVAILABLE")
        clocks = dict(scheduled_ns=start if concurrent else None, eligibility_ns=start,
            offered_ns=offered, dispatch_ns=dispatch, deadline_ns=deadline, effective_cutoff_ns=cutoff,
            finished_ns=finish, completion_observed_ns=complete_at)
        latencies = {name:_duration(dispatch,marks[name]) if completed else dict(ns=None,reason=reason)
            for name in REQUIRED}
        latencies["receipt_to_checkpoint"] = (_duration(marks["final_verified"],marks["checkpoint_inclusion_verified"])
            if completed else dict(ns=None,reason=reason)) if cec_receipt else dict(
                ns=None,reason="BFT_CONTROL_NO_CEC_RECEIPT",applicability="NOT_APPLICABLE")
        latencies["recipient_final_to_checkpoint"] = dict(latencies["receipt_to_checkpoint"])
        for name,begin,end in (("dispatch_to_first_authenticated_receipt",dispatch,marks["pc_strictly_verified"]),
                ("first_authenticated_receipt_to_checkpoint",marks["pc_strictly_verified"],marks["checkpoint_inclusion_verified"])):
            latencies[name] = (_duration(begin,end) if completed else dict(ns=None,reason=reason)) if cec_receipt else dict(
                ns=None,reason="BFT_CONTROL_NO_CEC_RECEIPT",applicability="NOT_APPLICABLE")
        latencies["native_finality_to_witness"] = _duration(marks["checkpoint_inclusion_verified"],
            marks["target_notes_spendable"]) if completed else dict(ns=None,reason=reason)
        prior_witness = all_details[depends]["marks"]["target_notes_spendable"] if depends is not None else None
        dependent_clocks = dict(prior_witness_ready_ns=prior_witness,
            dependent_dispatch_ns=dispatch if depends is not None else None,
            dependent_consumption_verified_ns=marks["dependent_input_consumption_verified"] if depends is not None else None)
        for name, end in zip(DEPENDENT_LATENCIES,(dependent_clocks["dependent_dispatch_ns"],
                dependent_clocks["dependent_consumption_verified_ns"], marks["pc_strictly_verified"],
                marks["checkpoint_inclusion_verified"], marks["target_notes_spendable"])):
            latencies[name] = (_duration(prior_witness,end) if completed else dict(ns=None,reason=reason)) if depends is not None else dict(
                ns=None,reason="NO_DEPENDENT_ACTIONS",applicability="NOT_APPLICABLE")
            if name == "prior_witness_to_dependent_authenticated_receipt" and not cec_receipt:
                latencies[name] = dict(ns=None,reason="BFT_CONTROL_NO_CEC_RECEIPT",applicability="NOT_APPLICABLE")
        all_details.append(dict(index=source_index, tx_id_hex=row.get("tx_id_hex"), original_outcome=outcome,
            terminal=terminal, completion_missing_reason=reason, timely_complete=completed,
            late_complete=late, right_censored=not completed and dispatched is not False,
            depends_on=depends, dependency_ready=dependency_ready, offered=True if offered is not None else None,
            dispatched=dispatched, admitted=admitted, marks=marks, clocks=clocks, checkpoint_height=checkpoint_height,
            clock_missing_reasons={name:"NOT_RECORDED" if value is None else None for name,value in clocks.items()},
            dependency_clocks=dependent_clocks,
            attempts=attempts,
            http_attempt_count=len(attempts), exact_retry_count=sum(v["attempt"] > 0 for v in attempts),
            latencies=latencies))
    details = [all_details[index] for index,_ in measured]
    terminals = {name:sum(row["terminal"] == name for row in details) for name in PARTITIONS}
    need(sum(terminals.values()) == expected, "TERMINAL_PARTITION")
    counts = dict(planned=expected, known_distinct_ids=sum(row["tx_id_hex"] is not None for row in details),
        completed_unique=terminals["COMPLETED"], late_completed_unique=sum(row["late_complete"] is True for row in details),
        late_completion_unknown=sum(row["late_complete"] is None for row in details),
        right_censored=sum(row["right_censored"] for row in details),
        excluded_warmup_count=len(excluded), http_attempts=sum(row["http_attempt_count"] for row in details),
        exact_retry_attempts=sum(row["exact_retry_count"] for row in details))
    counts["dependent_actions"] = sum(row["depends_on"] is not None for row in details)
    counts["completed_within_offered_window"] = sum(row["timely_complete"] and row["clocks"]["completion_observed_ns"] <= arrival_end
        for row in details) if concurrent and arrival_end is not None else None
    counts["completed_during_drain"] = sum(row["timely_complete"] and arrival_end < row["clocks"]["completion_observed_ns"] <= drain
        for row in details) if concurrent and arrival_end is not None and drain is not None else None
    for name in ("offered","dispatched","admitted"):
        counts[name] = sum(row[name] is True for row in details)
        counts[name+"_false"] = sum(row[name] is False for row in details)
        counts[name+"_unknown"] = sum(row[name] is None for row in details)
    latency = {}
    for name in LATENCIES:
        selected = [row for row in details if row["depends_on"] is not None] if name in DEPENDENT_LATENCIES else details
        samples = [row["latencies"][name]["ns"] for row in selected if row["latencies"][name]["ns"] is not None]
        latency[name] = _quantiles(samples,len(selected)-len(samples))
        latency[name].update(denominator=len(selected),
            clock_missing=sum(row["latencies"][name].get("reason") == "CLOCK_MISSING" for row in selected),
            observation_order=sum(row["latencies"][name].get("reason") == "OBSERVATION_ORDER" for row in selected))
        if name in DEPENDENT_LATENCIES and not selected:
            latency[name].update(missing_reason="NO_DEPENDENT_ACTIONS",applicability="NOT_APPLICABLE")
        if name in RECEIPT_LATENCIES and not cec_receipt:
            latency[name].update(denominator=0,censored=0,missing_reason="BFT_CONTROL_NO_CEC_RECEIPT",
                applicability="NOT_APPLICABLE")
    interval = drain-arrival if concurrent and drain is not None and arrival is not None and drain > arrival else None
    serial_drain = _serial_drain(trace,all_details,drain_record,trace_sha256,concurrent)
    return dict(schema="cec-nsr-population-v1", **counts, terminal_populations=terminals,
        scheduling="INDEPENDENT_OPEN_LOOP" if concurrent else "SERIAL_CLOSED_LOOP", drain=serial_drain,
        arrival_start_ns=arrival, arrival_window_end_ns=arrival_end, global_drain_deadline_ns=drain,
        serial_measurement_finished_ns=serial_finished,
        serial_observed_interval_ns=serial_finished-arrival if serial_finished is not None else None,
        drain_inclusive_interval_ns=interval,
        drain_inclusive_completed_per_second=counts["completed_unique"]*1e9/interval if interval else None,
        latency=latency, lateness=_lateness(details, concurrent), actions=details,
        excluded_warmup=[all_details[index] for index,_ in excluded],
        scope="original measured driver observations; later replay cannot upgrade outcomes")


PUBLIC_SCALARS = ("planned", "known_distinct_ids", "completed_unique", "late_completed_unique",
    "dependent_actions",
    "late_completion_unknown", "completed_within_offered_window", "completed_during_drain",
    "right_censored", "excluded_warmup_count", "http_attempts", "exact_retry_attempts",
    "offered", "offered_false", "offered_unknown", "dispatched", "dispatched_false", "dispatched_unknown",
    "admitted", "admitted_false", "admitted_unknown", "arrival_start_ns", "arrival_window_end_ns",
    "global_drain_deadline_ns", "serial_measurement_finished_ns", "serial_observed_interval_ns",
    "drain_inclusive_interval_ns", "drain_inclusive_completed_per_second")


def public_population(population):
    """No transaction IDs, action aliases, paths or arbitrary trace strings."""
    need(population.get("schema") == "cec-nsr-population-v1", "POPULATION_SCHEMA")
    result = dict(schema="cec-nsr-public-population-v1")
    need(population.get("scheduling") in ("INDEPENDENT_OPEN_LOOP","SERIAL_CLOSED_LOOP"), "PUBLIC_SCHEDULING")
    result["scheduling"] = population["scheduling"]
    result["drain"] = _public_drain(population["drain"])
    for key in PUBLIC_SCALARS:
        value = population.get(key)
        need(value is None or type(value) in (int,float) and math.isfinite(value) and value >= 0,
            "PUBLIC_SCALAR")
        result[key] = value
    result["terminal_populations"] = {}
    for name in PARTITIONS:
        value = population["terminal_populations"][name]
        need(type(value) is int and 0 <= value <= MAX_ACTIONS, "PUBLIC_TERMINAL_COUNT")
        result["terminal_populations"][name] = value
    need(sum(result["terminal_populations"].values()) == result["planned"], "PUBLIC_TERMINAL_PARTITION")
    result["latency"] = {}
    for name in LATENCIES:
        quantile = {}
        for key in ("denominator","samples","censored","clock_missing","observation_order","median_ns","p95_ns","p99_ns"):
            value = population["latency"][name][key]
            need((key in ("median_ns","p95_ns","p99_ns") and value is None)
                or type(value) is int and 0 <= value <= U64, "PUBLIC_LATENCY")
            quantile[key] = value
        reason = population["latency"][name].get("missing_reason")
        need(reason in (None,"NO_OBSERVED_SAMPLES","BFT_CONTROL_NO_CEC_RECEIPT","NO_DEPENDENT_ACTIONS")
            and (reason != "BFT_CONTROL_NO_CEC_RECEIPT" or name in RECEIPT_LATENCIES)
            and (reason != "NO_DEPENDENT_ACTIONS" or name in DEPENDENT_LATENCIES), "PUBLIC_LATENCY_REASON")
        if reason in ("BFT_CONTROL_NO_CEC_RECEIPT","NO_DEPENDENT_ACTIONS"):
            need(quantile["denominator"] == 0 and quantile["samples"] == 0 and quantile["censored"] == 0
                and all(quantile[key] is None for key in ("median_ns","p95_ns","p99_ns")),
                "PUBLIC_NOT_APPLICABLE_LATENCY")
        need(quantile["samples"] + quantile["censored"] == quantile["denominator"]
            and quantile["denominator"] == (0 if reason == "BFT_CONTROL_NO_CEC_RECEIPT" else
                result["dependent_actions"] if name in DEPENDENT_LATENCIES else result["planned"])
            and quantile["clock_missing"] + quantile["observation_order"] <= quantile["censored"],
            "PUBLIC_LATENCY_POPULATION")
        quantile["missing_reason"] = reason
        result["latency"][name] = quantile
    result["lateness"] = {}
    for name in LATENESS:
        value = population["lateness"][name]
        projected = {}
        for key in (*LATENESS_COUNTS, *LATENESS_QUANTILES):
            item = value.get(key)
            need((key in LATENESS_QUANTILES and item is None) or type(item) is int and 0 <= item <= U64,
                "PUBLIC_LATENESS_VALUE")
            projected[key] = item
        need(projected["denominator"] == result["planned"] and sum(projected[key] for key in LATENESS_COUNTS[1:])
            == projected["denominator"], "PUBLIC_LATENESS_POPULATION")
        reason = value.get("missing_reason")
        need(reason in (None,"NO_OBSERVED_SAMPLES","SERIAL_NO_INDEPENDENT_SCHEDULE"), "PUBLIC_LATENESS_REASON")
        need((result["scheduling"] == "SERIAL_CLOSED_LOOP") == (reason == "SERIAL_NO_INDEPENDENT_SCHEDULE"),
            "PUBLIC_LATENESS_SCHEDULING")
        need((projected["samples"] > 0 and reason is None and projected["not_applicable"] == 0
                and all(projected[key] is not None for key in LATENESS_QUANTILES))
            or (projected["samples"] == 0 and reason is not None
                and (projected["not_applicable"] == result["planned"] if reason == "SERIAL_NO_INDEPENDENT_SCHEDULE"
                    else projected["not_applicable"] == 0)
                and all(projected[key] is None for key in LATENESS_QUANTILES)),
            "PUBLIC_LATENESS_REASON")
        projected["missing_reason"] = reason
        result["lateness"][name] = projected
    result["quantile_method"] = "nearest_rank"
    return result


VERIFIER_COUNTERS = ("requests", "parses", "cold_reparses", "input_copies", "state_rechecks",
    "proof_checks", "authorization_checks", "proof_ns", "authorization_ns", "hits", "misses", "joins",
    "priority_fallbacks", "evictions", "queue_waits", "queue_wait_ns", "busy")
CALLBACKS = ("check_tx_new", "check_tx_recheck", "prepare_proposal", "process_proposal",
    "finalize_block", "commit", "snapshot", "query")
DEFAULT_COUNTERS = tuple("verification."+name for name in VERIFIER_COUNTERS)
COUNTERS = set(DEFAULT_COUNTERS) | {
    "submitted", "rejected", "collector_completed", "collector_unresolved",
    "certificates.strict_signature_calls", "abci.candidate_hits", "abci.candidate_misses", "abci.state_rechecks",
    "transport.logical_frame_bytes_sent", "transport.logical_frame_bytes_received", "transport.rejected",
    "network_admission.byte_budget_refused", "verification_work_pool.admission_refused"}
COUNTERS.update("certificates."+name for name in ("strict_signature_ns","positive_hits","misses","evictions"))
COUNTERS.update("abci.calls."+name+"."+field for name in CALLBACKS for field in ("count","total_ns"))
COUNTERS.update("storage.counters."+name for name in ("compact_file_read_bytes", "compact_file_write_bytes",
    "flush_file_write_bytes", "compaction_cpu_us", "timed_compaction_runs", "compaction_run_us",
    "timed_flush_runs", "flush_run_us"))


def _counter(value, selector):
    for key in selector.split("."):
        if not isinstance(value,dict) or key not in value:
            return None
        value = value[key]
    if selector.startswith("storage.counters.") and isinstance(value,dict):
        if value.get("unavailable_reason") is not None:
            return None
        value = value.get("value")
    if type(value) is int and 0 <= value < 2**128:
        return value
    if isinstance(value,str) and re.fullmatch(r"[0-9]{1,39}",value) and int(value) < 2**128:
        return int(value)
    return None


def _generation(value):
    if not isinstance(value,dict) or set(value) != {"boot_id","pid","start_ticks"}:
        return None
    if not isinstance(value["boot_id"],str) or not re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",value["boot_id"]):
        return None
    if not all(type(value[key]) is int and 0 < value[key] <= U64 for key in ("pid","start_ticks")):
        return None
    return dict(value)


def _process_generations(row):
    values = row.get("processes")
    if not isinstance(values,list) or len(values) != 2:
        return None
    result = {}
    for value in values:
        if not isinstance(value,dict) or value.get("kind") not in ("node","engine") or value["kind"] in result:
            return None
        counters = value.get("counters")
        if not isinstance(counters,dict) or not all(type(counters.get(key)) is int and 0 < counters[key] <= U64 for key in ("pid","start_ticks")):
            return None
        result[value["kind"]] = {key:counters[key] for key in ("pid","start_ticks")}
    return result


def endpoint_counter_deltas(baseline, final, selectors=DEFAULT_COUNTERS,
        last_checkpoint_height=0, expected_nodes=9):
    """Subtract only declared cumulative counters within identical generations.

    Gauges/maxima are excluded. Storage additionally requires the original DB
    open epoch and available statistics. All-nine completeness is mandatory;
    partial sums remain separate and never substitute missing nodes with zero.
    Current source exposes the shared verifier under 'verification'. Alias
    requests canonicalize to it once; absent owner data is unavailable.
    """
    need(expected_nodes == 9 and type(last_checkpoint_height) is int and last_checkpoint_height >= 0,
        "ENDPOINT_SCOPE")
    need(isinstance(selectors,(tuple,list)) and 1 <= len(selectors) <= 128, "COUNTER_SELECTORS")
    canonical = []
    for selector in selectors:
        need(isinstance(selector,str), "COUNTER_SELECTOR")
        pieces = selector.split(".")
        if pieces[0] in ("verification_service","admission_verification"):
            pieces[0] = "verification"
        selector = ".".join(pieces)
        need(selector in COUNTERS, "COUNTER_SELECTOR")
        if selector not in canonical:
            canonical.append(selector)
    endpoints = []
    for endpoint in (baseline,final):
        need(isinstance(endpoint,dict) and isinstance(endpoint.get("nodes"),list)
            and len(endpoint["nodes"]) == expected_nodes, "ENDPOINT_ROSTER")
        mapping = {}
        for row in endpoint["nodes"]:
            need(isinstance(row,dict) and type(row.get("operator_index")) is int
                and 0 <= row["operator_index"] < expected_nodes and row["operator_index"] not in mapping,
                "ENDPOINT_OPERATOR")
            mapping[row["operator_index"]] = row
        endpoints.append(mapping)
    start_before = clock(baseline.get("started_ns")); end_before = clock(baseline.get("finished_ns"))
    start_after = clock(final.get("started_ns")); end_after = clock(final.get("finished_ns"))
    endpoint_clock_reason = ("ENDPOINT_CLOCK_MISSING" if None in (start_before,end_before,start_after,end_after) else
        "ENDPOINT_CLOCK_ORDER" if not start_before <= end_before <= start_after <= end_after else None)
    rows = []
    for index in range(expected_nodes):
        before,after = (mapping[index] for mapping in endpoints)
        old = _generation(before.get("generation")); new = _generation(after.get("generation"))
        health = after.get("health")
        height = health.get("height") if isinstance(health,dict) else None
        old_processes = _process_generations(before); new_processes = _process_generations(after)
        reason = ("GENERATION_MISSING" if old is None or new is None else
            "GENERATION_CHANGED" if old != new else
            "PROCESS_GENERATION_MISSING" if old_processes is None or new_processes is None else
            "PROCESS_GENERATION_CHANGED" if old_processes != new_processes else
            "PROCESS_GENERATION_DISAGREEMENT" if any(new_processes["node"][key] != new[key] for key in ("pid","start_ticks")) else
            "ENDPOINT_UNAVAILABLE" if not isinstance(before.get("metrics"),dict) or not isinstance(after.get("metrics"),dict) else
            "FINAL_HEIGHT_UNAVAILABLE" if type(height) is not int else
            "FINAL_HEIGHT_NOT_COVERED" if height < last_checkpoint_height else None)
        if endpoint_clock_reason is not None:
            reason = endpoint_clock_reason
        deltas = {}
        for selector in canonical:
            unavailable = reason
            if selector.startswith("storage.") and unavailable is None:
                start_storage = before["metrics"].get("storage",{})
                end_storage = after["metrics"].get("storage",{})
                if not isinstance(start_storage,dict) or not isinstance(end_storage,dict):
                    unavailable = "STORAGE_METRICS_UNAVAILABLE"
                elif start_storage.get("statistics_available") is not True or end_storage.get("statistics_available") is not True:
                    unavailable = "STORAGE_STATISTICS_UNAVAILABLE"
                elif not isinstance(start_storage.get("db_open_epoch_hex"),str) or not STORAGE_EPOCH.fullmatch(start_storage["db_open_epoch_hex"]) or start_storage.get("db_open_epoch_hex") != end_storage.get("db_open_epoch_hex"):
                    unavailable = "STORAGE_EPOCH_CHANGED"
            left = _counter(before.get("metrics"),selector)
            right = _counter(after.get("metrics"),selector)
            if unavailable is None:
                unavailable = "COUNTER_MISSING" if left is None or right is None else "COUNTER_RESET" if right < left else None
            deltas[selector] = dict(delta=right-left if unavailable is None else None,
                missing_reason=unavailable)
        rows.append(dict(operator_index=index, baseline_generation=old, final_generation=new,
            final_height=height, endpoint_missing_reason=reason, counters=deltas,
            complete=all(value["delta"] is not None for value in deltas.values())))
    aggregate = {}
    for selector in canonical:
        available = [row["counters"][selector]["delta"] for row in rows if row["counters"][selector]["delta"] is not None]
        aggregate[selector] = dict(delta=sum(available) if len(available) == expected_nodes else None,
            available_nodes=len(available), partial_observed_sum=sum(available) if available else None,
            missing_reason=None if len(available) == expected_nodes else "INCOMPLETE_NODE_POPULATION")
    return dict(schema="cec-nsr-counter-deltas-v1", complete=all(row["complete"] for row in rows),
        last_checkpoint_height=last_checkpoint_height, expected_nodes=expected_nodes,
        verifier_owner="verification", aliases_summed=False, aggregate=aggregate, nodes=rows)


PRESSURE_STAGES = ("receipt", "checkpoint", "spendability")
PRESSURE_STATES = ("PRESENT", "ABSENT", "UNKNOWN", "NOT_APPLICABLE")
PRESSURE_REASONS = (None, "QUERY_UNAVAILABLE", "QUERY_FAILED", "PAYMENT_ID_UNAVAILABLE",
    "NOT_DISPATCHED", "BFT_CONTROL_NO_CEC_RECEIPT")
PRESSURE_QUEUES = ("collector", "verification_queued", "pending", "final", "native_mempool")
PRESSURE_REMAINING = ("complete", "remaining", "unknown", "not_dispatched")
MAX_PRESSURE_SAMPLES = 1024
SECOND = 1_000_000_000


def _digest(value, code):
    need(isinstance(value, str) and HEX.fullmatch(value) is not None, code)
    return value


def _pressure_queues(row, mode):
    health = row.get("health")
    need(isinstance(health, dict), "PRESSURE_HEALTH_MISSING")
    result = {"collector": clock(health.get("backlog")),
        "verification_queued": clock(health.get("verification_queued"))}
    need(all(value is not None for value in result.values()), "PRESSURE_QUEUE_MISSING")
    backlog = health.get("payment_backlog")
    need(isinstance(backlog, dict) and backlog.get("schema") == "cec-local-payment-backlog-v2"
        and backlog.get("scope") == "local_retained_cec_payments"
        and backlog.get("observation") == "durable_aggregate", "PRESSURE_BACKLOG_SCHEMA")
    if mode == "cec":
        need(backlog.get("state") == "complete" and backlog.get("unavailable_reason") is None,
            "PRESSURE_BACKLOG_UNAVAILABLE")
        pending = clock(backlog.get("pending_total")); final = clock(backlog.get("final_total"))
        retained = clock(backlog.get("retained_total"))
        need(pending is not None and final is not None and retained is not None
            and pending+final <= retained, "PRESSURE_BACKLOG_CENSUS")
        result.update(pending=pending, final=final)
    else:
        need(backlog.get("state") == "not_applicable"
            and backlog.get("unavailable_reason") == "BFT_CONTROL_NO_CEC_FAST_PATH"
            and all(backlog.get(key) is None for key in ("pending_total", "final_total", "retained_total")),
            "PRESSURE_BFT_BACKLOG_APPLICABILITY")
        result.update(pending=None, final=None)
    # Optional genuine native mempool RPC observation, never a substitute CEC gauge.
    mempool = row.get("native_mempool")
    if mempool is None:
        result["native_mempool"] = None
    else:
        need(isinstance(mempool, dict) and mempool.get("state") == "AVAILABLE", "PRESSURE_MEMPOOL_MISSING")
        result["native_mempool"] = clock(mempool.get("count"))
        need(result["native_mempool"] is not None, "PRESSURE_MEMPOOL_MISSING")
    return result


def _pressure_backlog(samples, bridge, mode, expected_nodes):
    need(isinstance(samples, list) and 5 <= len(samples) <= MAX_PRESSURE_SAMPLES,
        "PRESSURE_SAMPLE_BOUND")
    need(isinstance(bridge, dict) and bridge.get("schema") == "cec-nsr-clock-bridge-v1",
        "PRESSURE_CLOCK_BRIDGE")
    _digest(bridge.get("evidence_sha256"), "PRESSURE_CLOCK_BRIDGE_EVIDENCE")
    lower = clock(bridge.get("host_lower_ns")); upper = clock(bridge.get("host_upper_ns"))
    need(lower is not None and upper is not None and lower <= upper
        and upper-lower <= 60*SECOND and upper+360*SECOND <= U64, "PRESSURE_CLOCK_BRIDGE")
    classified = {name: [] for name in ("baseline", "offer", "drain", "postdrain")}
    previous = None
    for sample in samples:
        need(isinstance(sample, dict) and sample.get("complete") is True, "PRESSURE_SAMPLE_INCOMPLETE")
        start = clock(sample.get("started_ns")); finish = clock(sample.get("finished_ns"))
        need(start is not None and finish is not None and start <= finish
            and (previous is None or previous <= start), "PRESSURE_SAMPLE_CLOCK")
        previous = finish
        rows = sample.get("nodes")
        need(isinstance(rows, list) and len(rows) == expected_nodes, "PRESSURE_NODE_CENSUS")
        nodes = {}
        for row in rows:
            need(isinstance(row, dict) and type(row.get("operator_index")) is int
                and 0 <= row["operator_index"] < expected_nodes and row["operator_index"] not in nodes,
                "PRESSURE_OPERATOR")
            generation = _generation(row.get("generation"))
            need(generation is not None and row.get("errors") == [], "PRESSURE_SAMPLE_INCOMPLETE")
            nodes[row["operator_index"]] = dict(generation=generation, queues=_pressure_queues(row, mode))
        # A sample must lie wholly inside a phase. Ambiguous boundary samples
        # stay unclassified; the supplied bridge is independently established.
        phase = ("baseline" if finish <= lower else
            "offer" if upper <= start and finish <= lower+120*SECOND else
            "drain" if upper+120*SECOND <= start and finish <= lower+360*SECOND else
            "postdrain" if upper+360*SECOND <= start else None)
        if phase is not None:
            classified[phase].append(dict(started_ns=start, finished_ns=finish, nodes=nodes))
    need(classified["baseline"] and len(classified["offer"]) >= 2
        and classified["drain"] and classified["postdrain"], "PRESSURE_PHASE_SAMPLES_MISSING")
    baseline = classified["baseline"][-1]
    selected = [baseline, *classified["offer"], *classified["drain"], classified["postdrain"][0]]
    result = []
    for index in range(expected_nodes):
        initial = baseline["nodes"][index]
        need(all(sample["nodes"][index]["generation"] == initial["generation"] for sample in selected),
            "PRESSURE_GENERATION_CHANGED")
        need(all({key for key, value in sample["nodes"][index]["queues"].items() if value is None}
            == {key for key, value in initial["queues"].items() if value is None} for sample in selected),
            "PRESSURE_QUEUE_APPLICABILITY_CHANGED")
        base = initial["queues"]
        peak = {key: None if base[key] is None else max(sample["nodes"][index]["queues"][key]
            for sample in classified["offer"]) for key in PRESSURE_QUEUES}
        growth = {key: None if base[key] is None else max(0, peak[key]-base[key]) for key in PRESSURE_QUEUES}
        quiet = next((sample["finished_ns"] for sample in classified["drain"]
            if all(value is None or sample["nodes"][index]["queues"][key] <= value
                for key, value in base.items())), None)
        result.append(dict(operator_index=index, sample_count=len(selected), generation_count=1,
            baseline=dict(base), offer_peak=peak, offer_end=dict(classified["offer"][-1]["nodes"][index]["queues"]),
            drain_end=dict(classified["drain"][-1]["nodes"][index]["queues"]),
            postdrain=dict(classified["postdrain"][0]["nodes"][index]["queues"]),
            growth=growth, first_observed_quiet_ns=quiet, drained_within_bound=True if quiet is not None else None))
    return dict(scope="local_node_queues", nodes=result,
        clock="host-monotonic-nanoseconds", boundary_samples_excluded=len(samples)-sum(map(len, classified.values())),
        drain_end_scope="last wholly observed sample before fixed cutoff; postdrain is separate")


def _pressure_accounting(population, evidence, metric_samples, *, original_trace_sha256,
        run_manifest_sha256, plan_sha256, clock_bridge, expected_nodes=9, require_growth=True):
    """Validate a genuine PP pressure census, without authenticating crypto here.

    The maintained caller must independently verify the signed replay, exact
    receipts, recipient scans, safety oracle and driver/host clock bridge. Input
    evidence hashes identify those private observations; a caller-supplied PASS
    or hash alone is not cryptographic proof. UNKNOWN is an explicit completed
    bounded observation, never a substitute for an omitted query. Later state
    does not modify original timely outcomes, deadlines or throughput.
    """
    need(isinstance(population, dict), "PRESSURE_POPULATION_SCHEMA")
    public = public_population(population)
    for name in ("planned", "completed_unique", "right_censored", "offered", "offered_false", "offered_unknown",
            "dispatched", "dispatched_false", "dispatched_unknown", "admitted", "admitted_false", "admitted_unknown"):
        _drain_count(public[name])
    need(type(public["http_attempts"]) is int and type(public["exact_retry_attempts"]) is int,
        "PRESSURE_ORIGINAL_CENSUS")
    need(type(expected_nodes) is int and 1 <= expected_nodes <= 32, "PRESSURE_NODE_BOUND")
    need(isinstance(evidence, dict) and evidence.get("schema") == "cec-nsr-post-cutoff-observations-v1"
        and evidence.get("population") == "PP" and evidence.get("mode") in ("cec", "bft-control"),
        "PRESSURE_EVIDENCE_SCHEMA")
    mode = evidence["mode"]
    for key, expected in (("original_trace_sha256", original_trace_sha256),
            ("run_manifest_sha256", run_manifest_sha256), ("plan_sha256", plan_sha256)):
        need(evidence.get(key) == _digest(expected, "PRESSURE_SOURCE_BINDING"), "PRESSURE_SOURCE_BINDING")
    safety = evidence.get("safety_oracle")
    need(evidence.get("completed") is True and type(evidence.get("planned")) is int
        and evidence["planned"] == public["planned"]
        and isinstance(safety, dict) and safety.get("status") == "PASS",
        "PRESSURE_ORACLE_INCOMPLETE")
    _digest(safety.get("evidence_sha256"), "PRESSURE_ORACLE_EVIDENCE")
    need((mode == "bft-control") == (public["latency"]["receipt_to_checkpoint"]["missing_reason"]
        == "BFT_CONTROL_NO_CEC_RECEIPT"), "PRESSURE_ORIGINAL_MODE_BINDING")
    need(public["scheduling"] == "INDEPENDENT_OPEN_LOOP" and public["planned"] > 0
        and public["arrival_window_end_ns"]-public["arrival_start_ns"] == 120*SECOND
        and public["global_drain_deadline_ns"]-public["arrival_window_end_ns"] == 240*SECOND,
        "PRESSURE_DECLARED_WINDOWS")
    bridge = clock_bridge
    need(isinstance(bridge, dict) and type(bridge.get("driver_origin_ns")) is int
        and bridge["driver_origin_ns"] == public["arrival_start_ns"],
        "PRESSURE_CLOCK_BRIDGE_ORIGIN")
    backlog = _pressure_backlog(metric_samples, bridge, mode, expected_nodes)
    need(not require_growth or any(value is not None and value > 0
        for node in backlog["nodes"] for value in node["growth"].values()),
        "PRESSURE_NO_OBSERVED_BACKLOG_GROWTH")
    rows = evidence.get("observations")
    details = population.get("actions")
    need(isinstance(rows, list) and isinstance(details, list) and len(rows) == len(details) == public["planned"],
        "PRESSURE_ACTION_CENSUS")
    need(all(isinstance(row, dict) and type(row.get("index")) is int and row["index"] == index
        and row.get("terminal") in PARTITIONS and type(row.get("timely_complete")) is bool
        and type(row.get("right_censored")) is bool
        and all(row.get(key) is None or type(row[key]) is bool for key in ("offered", "dispatched", "admitted"))
        and type(row.get("http_attempt_count")) is int and 0 <= row["http_attempt_count"] <= 3
        and type(row.get("exact_retry_count")) is int and 0 <= row["exact_retry_count"] <= 2
        and row["exact_retry_count"] <= row["http_attempt_count"] for index, row in enumerate(details)),
        "PRESSURE_ORIGINAL_CENSUS")
    for name in ("offered", "dispatched", "admitted"):
        need(all(sum(row[name] is state for row in details) == public[name+suffix]
            for state, suffix in ((True, ""), (False, "_false"), (None, "_unknown"))),
            "PRESSURE_ORIGINAL_CENSUS")
    need(all(sum(row["terminal"] == terminal for row in details) == public["terminal_populations"][terminal]
        for terminal in PARTITIONS)
        and sum(row["timely_complete"] for row in details) == public["completed_unique"]
        and sum(row["right_censored"] for row in details) == public["right_censored"]
        and sum(row["http_attempt_count"] for row in details) == public["http_attempts"]
        and sum(row["exact_retry_count"] for row in details) == public["exact_retry_attempts"],
        "PRESSURE_ORIGINAL_CENSUS")
    stage_counts = {name: {state.lower(): 0 for state in PRESSURE_STATES} for name in PRESSURE_STAGES}
    remaining = {name: 0 for name in PRESSURE_REMAINING}
    private = []
    postcutoff = bridge["host_upper_ns"]+360*SECOND
    started = clock(evidence.get("started_ns")); deadline = clock(evidence.get("deadline_ns"))
    finished = clock(evidence.get("finished_ns")); seconds = evidence.get("deadline_seconds")
    need(type(seconds) is int and 1 <= seconds <= 900 and started is not None and deadline is not None
        and finished is not None and postcutoff <= started <= finished <= deadline
        and deadline-started == seconds*SECOND, "PRESSURE_RECONCILIATION_BOUND")
    for row, original in zip(rows, details):
        need(isinstance(row, dict) and type(row.get("index")) is int and row["index"] == original["index"]
            and row.get("tx_id_hex") == original["tx_id_hex"]
            and row.get("original_outcome") == original["original_outcome"]
            and clock(row.get("effective_cutoff_ns")) == original["clocks"]["effective_cutoff_ns"],
            "PRESSURE_ORIGINAL_ACTION_BINDING")
        states = {}
        for stage in PRESSURE_STAGES:
            value = row.get(stage)
            need(isinstance(value, dict) and value.get("state") in PRESSURE_STATES,
                "PRESSURE_STAGE_MISSING")
            state = value["state"]; observed = clock(value.get("observed_ns"))
            need(observed is not None and started <= observed <= finished, "PRESSURE_POSTCUTOFF_OBSERVATION")
            _digest(value.get("evidence_sha256"), "PRESSURE_STAGE_EVIDENCE")
            reason = value.get("reason")
            need(reason in PRESSURE_REASONS, "PRESSURE_STAGE_REASON")
            applicable = not (mode == "bft-control" and stage == "receipt")
            need((state != "NOT_APPLICABLE") == applicable, "PRESSURE_STAGE_APPLICABILITY")
            need((state == "UNKNOWN" and reason in ("QUERY_UNAVAILABLE", "QUERY_FAILED", "PAYMENT_ID_UNAVAILABLE"))
                or (state == "NOT_APPLICABLE" and reason == "BFT_CONTROL_NO_CEC_RECEIPT")
                or (state in ("PRESENT", "ABSENT") and reason in (None, "NOT_DISPATCHED")),
                "PRESSURE_STAGE_REASON")
            need(reason != "NOT_DISPATCHED" or state == "ABSENT" and original["dispatched"] is False,
                "PRESSURE_NOT_DISPATCHED_EVIDENCE")
            need(original["tx_id_hex"] is not None or state == "NOT_APPLICABLE"
                or state == "UNKNOWN" and reason == "PAYMENT_ID_UNAVAILABLE", "PRESSURE_UNKNOWN_PAYMENT_ID")
            need(reason != "PAYMENT_ID_UNAVAILABLE" or original["tx_id_hex"] is None,
                "PRESSURE_UNKNOWN_PAYMENT_ID")
            if stage == "checkpoint" and state == "PRESENT":
                height = clock(value.get("height"))
                need(height is not None and height > 0
                    and (original["checkpoint_height"] is None or height == original["checkpoint_height"]),
                    "PRESSURE_CHECKPOINT_HEIGHT")
            if state == "PRESENT":
                need(original["dispatched"] is not False, "PRESSURE_PRESENT_NOT_DISPATCHED")
            states[stage] = state
            stage_counts[stage][state.lower()] += 1
        need(states["spendability"] != "PRESENT" or states["checkpoint"] == "PRESENT",
            "PRESSURE_WITNESS_WITHOUT_CHECKPOINT")
        need(mode != "cec" or states["checkpoint"] != "PRESENT" or states["receipt"] != "ABSENT",
            "PRESSURE_CHECKPOINT_WITHOUT_RECEIPT")
        need(not original["timely_complete"] or states["checkpoint"] == states["spendability"] == "PRESENT",
            "PRESSURE_ORIGINAL_SUCCESS_CONTRADICTION")
        disposition = ("not_dispatched" if original["dispatched"] is False else
            "complete" if states["spendability"] == "PRESENT" else
            "remaining" if states["checkpoint"] == "ABSENT" or states["spendability"] == "ABSENT" else "unknown")
        remaining[disposition] += 1
        private.append(dict(row, original_terminal=original["terminal"], original_timely_complete=original["timely_complete"],
            current_disposition=disposition))
    census = {name: public[name] for name in ("offered", "offered_false", "offered_unknown", "dispatched",
        "admitted", "http_attempts", "exact_retry_attempts")}
    census.update(not_dispatched=public["dispatched_false"], dispatch_unknown=public["dispatched_unknown"],
        rejected=public["admitted_false"], admission_unknown=public["admitted_unknown"])
    return dict(schema=("cec-nsr-pressure-accounting-v1" if require_growth else
        "cec-nsr-pressure-experiment-accounting-v2"), status="PASS", mode=mode, planned=public["planned"],
        original_completed_unique=public["completed_unique"], original_right_censored=public["right_censored"],
        original_terminal_populations=dict(public["terminal_populations"]), census=census,
        current=dict(**stage_counts, remaining=remaining), pressure_observed=True if require_growth else None, backlog=backlog,
        windows=dict(offered_seconds=120, drain_seconds=240), postcutoff_observed_actions=len(private),
        actions=private, source=dict(original_trace_sha256=original_trace_sha256,
            run_manifest_sha256=run_manifest_sha256, plan_sha256=plan_sha256, clock_bridge=dict(bridge)))


def _public_pressure_accounting(value, *, require_growth=True):
    """Scalar allowlist only; caller still owns independent safety verification."""
    need(isinstance(value, dict) and value.get("schema") == ("cec-nsr-pressure-accounting-v1" if require_growth else
            "cec-nsr-pressure-experiment-accounting-v2")
        and value.get("status") == "PASS" and value.get("mode") in ("cec", "bft-control")
        and value.get("pressure_observed") is (True if require_growth else None), "PUBLIC_PRESSURE_SCHEMA")
    result = dict(schema=("cec-nsr-public-pressure-accounting-v1" if require_growth else
        "cec-nsr-public-pressure-experiment-accounting-v2"), status="PASS", mode=value["mode"],
        pressure_observed=True if require_growth else None)
    for key in ("planned", "original_completed_unique", "original_right_censored", "postcutoff_observed_actions"):
        result[key] = _drain_count(value.get(key))
    planned = result["planned"]
    need(0 < planned <= MAX_ACTIONS and result["postcutoff_observed_actions"] == planned,
        "PUBLIC_PRESSURE_POPULATION")
    terminal = value.get("original_terminal_populations")
    need(isinstance(terminal, dict) and set(terminal) == set(PARTITIONS), "PUBLIC_PRESSURE_TERMINALS")
    result["original_terminal_populations"] = {key: _drain_count(terminal[key]) for key in PARTITIONS}
    need(sum(result["original_terminal_populations"].values()) == planned
        and result["original_terminal_populations"]["COMPLETED"] == result["original_completed_unique"]
        and result["original_right_censored"] <= planned, "PUBLIC_PRESSURE_POPULATION")
    names = ("offered", "offered_false", "offered_unknown", "dispatched", "not_dispatched", "dispatch_unknown",
        "admitted", "rejected", "admission_unknown", "http_attempts", "exact_retry_attempts")
    need(isinstance(value.get("census"), dict), "PUBLIC_PRESSURE_CENSUS")
    result["census"] = {key: clock(value["census"].get(key)) for key in names}
    need(all(item is not None for item in result["census"].values())
        and all(sum(result["census"][key] for key in group) == planned for group in
            (("offered", "offered_false", "offered_unknown"), ("dispatched", "not_dispatched", "dispatch_unknown"),
             ("admitted", "rejected", "admission_unknown")))
        and result["census"]["http_attempts"] <= 3*planned
        and result["census"]["exact_retry_attempts"] <= 2*planned
        and result["census"]["exact_retry_attempts"] <= result["census"]["http_attempts"], "PUBLIC_PRESSURE_CENSUS")
    current = value.get("current")
    need(isinstance(current, dict), "PUBLIC_PRESSURE_CURRENT")
    result["current"] = {}
    for stage in (*PRESSURE_STAGES, "remaining"):
        names = tuple(state.lower() for state in PRESSURE_STATES) if stage != "remaining" else PRESSURE_REMAINING
        need(isinstance(current.get(stage), dict) and set(current[stage]) == set(names), "PUBLIC_PRESSURE_CURRENT")
        result["current"][stage] = {key: _drain_count(current[stage][key]) for key in names}
        need(sum(result["current"][stage].values()) == planned, "PUBLIC_PRESSURE_CURRENT")
    need(result["current"]["receipt"]["not_applicable"] == (planned if value["mode"] == "bft-control" else 0)
        and all(result["current"][key]["not_applicable"] == 0 for key in ("checkpoint", "spendability")),
        "PUBLIC_PRESSURE_APPLICABILITY")
    need(result["current"]["remaining"]["complete"] == result["current"]["spendability"]["present"]
        and result["current"]["remaining"]["complete"] >= result["original_completed_unique"]
        and result["current"]["checkpoint"]["present"] >= result["current"]["spendability"]["present"]
        and result["current"]["remaining"]["not_dispatched"] == result["census"]["not_dispatched"],
        "PUBLIC_PRESSURE_CURRENT_CONTRADICTION")
    need(value.get("windows") == dict(offered_seconds=120, drain_seconds=240), "PUBLIC_PRESSURE_WINDOWS")
    result["windows"] = dict(offered_seconds=120, drain_seconds=240)
    backlog = value.get("backlog")
    need(isinstance(backlog, dict) and backlog.get("scope") == "local_node_queues"
        and isinstance(backlog.get("nodes"), list) and 1 <= len(backlog["nodes"]) <= 32,
        "PUBLIC_PRESSURE_BACKLOG")
    result["backlog"] = dict(scope="local_node_queues", nodes=[])
    need(isinstance(value.get("source"), dict), "PUBLIC_PRESSURE_CLOCK_BRIDGE")
    bridge = value["source"].get("clock_bridge")
    need(isinstance(bridge, dict), "PUBLIC_PRESSURE_CLOCK_BRIDGE")
    lower = clock(bridge.get("host_lower_ns")); upper = clock(bridge.get("host_upper_ns"))
    need(lower is not None and upper is not None and lower <= upper, "PUBLIC_PRESSURE_CLOCK_BRIDGE")
    for index, node in enumerate(backlog["nodes"]):
        need(isinstance(node, dict) and node.get("operator_index") == index
            and type(node.get("sample_count")) is int and 5 <= node["sample_count"] <= MAX_PRESSURE_SAMPLES
            and node.get("generation_count") == 1, "PUBLIC_PRESSURE_BACKLOG")
        projected = {key: node[key] for key in ("operator_index", "sample_count", "generation_count")}
        for key in ("baseline", "offer_peak", "offer_end", "drain_end", "postdrain", "growth"):
            need(isinstance(node.get(key), dict) and set(node[key]) == set(PRESSURE_QUEUES), "PUBLIC_PRESSURE_QUEUES")
            projected[key] = {queue: clock(node[key][queue]) for queue in PRESSURE_QUEUES}
        for queue in PRESSURE_QUEUES:
            base = projected["baseline"][queue]; peak = projected["offer_peak"][queue]
            need(all((projected[key][queue] is None) == (base is None) for key in
                ("offer_peak", "offer_end", "drain_end", "postdrain", "growth"))
                and (base is None or projected["growth"][queue] == max(0, peak-base)
                    and peak >= projected["offer_end"][queue]), "PUBLIC_PRESSURE_GROWTH")
        need(all(projected["baseline"][queue] is not None for queue in ("collector", "verification_queued"))
            and all((projected["baseline"][queue] is None) == (value["mode"] == "bft-control")
                for queue in ("pending", "final")), "PUBLIC_PRESSURE_QUEUE_APPLICABILITY")
        quiet = clock(node.get("first_observed_quiet_ns"))
        need(node.get("drained_within_bound") is (True if quiet is not None else None),
            "PUBLIC_PRESSURE_DRAIN")
        need(quiet is None or upper+120*SECOND <= quiet <= lower+360*SECOND, "PUBLIC_PRESSURE_DRAIN_WINDOW")
        projected.update(first_observed_quiet_ns=quiet, drained_within_bound=node["drained_within_bound"])
        result["backlog"]["nodes"].append(projected)
    need(not require_growth or any(item is not None and item > 0
        for node in result["backlog"]["nodes"] for item in node["growth"].values()),
        "PUBLIC_PRESSURE_NO_GROWTH")
    return result


# Versioned prospective policy: v1 remains byte-compatible in behavior. A v2
# experiment census says NOTHING about positive pressure. The classifier below
# independently observes original trace and queues; hashes are bindings, not
# cryptographic authentication. Maintained native safety/replay/funding/proof
# qualification remains mandatory at the caller.
PRESSURE_DECLARATION_SHA256 = "ce674bb915be66f7405316f1e0084af50b13eb9173a6668394ce59e5488e2ef5"
PRESSURE_EPOCHS = 4
PRESSURE_EPOCH_MIN_SAMPLES = 3
PRESSURE_EPOCH_MIN_SPAN_NS = 8 * SECOND
# Additional conservative phase-coverage guard, declared prospectively in v3.
PRESSURE_SAMPLE_MAX_GAP_NS = 5 * SECOND


def pressure_accounting(population, evidence, metric_samples, **kwargs):
    return _pressure_accounting(population, evidence, metric_samples, **kwargs)


def pressure_experiment_accounting(population, evidence, metric_samples, **kwargs):
    return _pressure_accounting(population, evidence, metric_samples,
        require_growth=False, **kwargs)


def public_pressure_accounting(value):
    return _public_pressure_accounting(value)


def public_pressure_experiment_accounting(value):
    return _public_pressure_accounting(value, require_growth=False)


def _sustained_pressure(metric_samples, bridge, mode, expected_nodes):
    """Consecutive fully enclosed epochs; never peaks or retained history.

    Health height and health queues are from one endpoint response. The outer
    sample bracket conservatively encloses every node acquisition. Native
    mempool is eligible only when independently bracketed by the SAME health
    height before and after its RPC; legacy unbracketed mempool stays in census
    but cannot establish sustained trend. Constant-height first/last groups are
    incomplete epochs. All selected epoch samples and both adjacent transition
    witnesses must be wholly within offer, consecutive, and <=5s apart; epochs
    need >=3 samples, >=8s span. Missing height/coverage is NOT_ESTABLISHED.
    """
    offer = [sample for sample in metric_samples
        if bridge["host_upper_ns"] <= sample["started_ns"]
        and sample["finished_ns"] <= bridge["host_lower_ns"] + 120*SECOND]
    evidence = []
    covered = set()
    for operator in range(expected_nodes):
        groups = []
        available = True
        for sample in offer:
            row = next(row for row in sample["nodes"] if row["operator_index"] == operator)
            height = row["health"].get("height")
            if type(height) is not int or not 0 <= height <= U64:
                available = False; break
            value = dict(height=height, started_ns=sample["started_ns"],
                finished_ns=sample["finished_ns"], queues=_pressure_queues(row, mode),
                mempool_bracket=row.get("native_mempool", {}).get("height_bracket")
                    if isinstance(row.get("native_mempool"), dict) else None)
            if groups and height < groups[-1][0]["height"]:
                available = False; break
            if not groups or height != groups[-1][0]["height"]:
                groups.append([])
            groups[-1].append(value)
        if not available:
            continue
        # Windows include predecessor and successor epochs as transition
        # witnesses. No fitting window thresholds after observing the result.
        for begin in range(1, len(groups)-PRESSURE_EPOCHS):
            epochs = groups[begin:begin+PRESSURE_EPOCHS]
            heights = [group[0]["height"] for group in groups[begin-1:begin+PRESSURE_EPOCHS+1]]
            if any(after != before+1 for before,after in zip(heights,heights[1:])):
                continue
            samples = [groups[begin-1][-1], *(value for group in epochs for value in group),
                groups[begin+PRESSURE_EPOCHS][0]]
            if any(after["started_ns"]-before["finished_ns"] > PRESSURE_SAMPLE_MAX_GAP_NS
                or after["finished_ns"]-before["started_ns"] > PRESSURE_SAMPLE_MAX_GAP_NS
                for before,after in zip(samples,samples[1:])):
                continue
            if any(len(group) < PRESSURE_EPOCH_MIN_SAMPLES
                or group[-1]["started_ns"]-group[0]["finished_ns"] < PRESSURE_EPOCH_MIN_SPAN_NS
                for group in epochs):
                continue
            native_observed = all(value["queues"]["native_mempool"] is not None
                and value["mempool_bracket"] == {"before":value["height"], "after":value["height"]}
                for value in samples)
            # In control mode the native queue is the unresolved-work gauge;
            # CEC-only collector/verification zeros cannot replace it.
            if mode == "cec" or native_observed:
                covered.add(operator)
            for queue in PRESSURE_QUEUES:
                if epochs[0][0]["queues"][queue] is None:
                    continue
                if queue == "native_mempool" and any(value["mempool_bracket"] !=
                    {"before":value["height"], "after":value["height"]} for value in samples):
                    continue
                minima = [min(value["queues"][queue] for value in group) for group in epochs]
                base = _pressure_queues(next(row for row in metric_samples[
                    max(index for index,sample in enumerate(metric_samples)
                        if sample["finished_ns"] <= bridge["host_lower_ns"])]["nodes"]
                    if row["operator_index"] == operator), mode)[queue]
                if not (all(after > before for before,after in zip(minima,minima[1:]))
                    and minima[-1] > base):
                    continue
                evidence.append(dict(operator_index=operator, queue=queue, baseline=base,
                    epochs=[dict(height=group[0]["height"], lower_envelope=minimum,
                        samples=[{key:value[key] for key in ("started_ns","finished_ns")}
                            for value in group]) for group,minimum in zip(epochs,minima)],
                    previous_height=heights[0], following_height=heights[-1]))
                break
    return dict(evidence=evidence, phase_coverage_complete=len(covered) == expected_nodes)


def classify_pressure_experiment(value, trace, metric_samples, *, declaration_sha256):
    """Private original evidence classifier. Root must adopt before discovery."""
    need(declaration_sha256 == PRESSURE_DECLARATION_SHA256, "PRESSURE_DECLARATION_BINDING")
    public = public_pressure_experiment_accounting(value)
    population = action_population(trace, public["planned"],
        trace_sha256=value["source"]["original_trace_sha256"])
    need(public["original_completed_unique"] == population["completed_unique"]
        and public["original_terminal_populations"] == population["terminal_populations"],
        "PRESSURE_CLASSIFIER_ORIGINAL_POPULATION")
    names = {"offered":"offered", "offered_false":"offered_false", "offered_unknown":"offered_unknown",
        "dispatched":"dispatched", "not_dispatched":"dispatched_false", "dispatch_unknown":"dispatched_unknown",
        "admitted":"admitted", "rejected":"admitted_false", "admission_unknown":"admitted_unknown",
        "http_attempts":"http_attempts", "exact_retry_attempts":"exact_retry_attempts"}
    need(all(public["census"][key] == population[source] for key,source in names.items())
        and public["original_right_censored"] == population["right_censored"],
        "PRESSURE_CLASSIFIER_ORIGINAL_POPULATION")
    bridge = value["source"]["clock_bridge"]
    need(bridge.get("driver_origin_ns") == population["arrival_start_ns"]
        and population["arrival_window_end_ns"]-population["arrival_start_ns"] == 120*SECOND
        and population["global_drain_deadline_ns"]-population["arrival_window_end_ns"] == 240*SECOND,
        "PRESSURE_CLASSIFIER_FIXED_WINDOWS")
    need(value["backlog"] == _pressure_backlog(metric_samples, bridge, value["mode"],
        len(public["backlog"]["nodes"])), "PRESSURE_CLASSIFIER_ORIGINAL_QUEUES")
    need(trace.get("schema") == "cec-concurrent-load-trace-v5" and trace.get("kind") == "consensus_only"
        and trace.get("mode") == value["mode"], "PRESSURE_CLASSIFIER_TRACE_KIND")
    interval = trace.get("bounds", {}).get("spacing_ns")
    need(type(interval) is int and interval > 0, "PRESSURE_CLASSIFIER_INTERVAL")
    generator_complete = (population["offered"] == population["dispatched"] == population["planned"]
        and population["known_distinct_ids"] == population["planned"]
        and all(timing["samples"] == population["planned"] and timing["missing"] == 0
            and timing["observation_order"] == 0 and type(timing["max_ns"]) is int
            and timing["max_ns"] <= interval for timing in population["lateness"].values()))
    attempts = []
    for action in population["actions"]:
        for attempt in action["attempts"]:
            start,finish = attempt["started_ns"],attempt["finished_ns"]
            if (attempt["admitted"] is False and attempt["code"] in ("BUSY", "CAPACITY_EXHAUSTED")
                and start is not None and finish is not None
                and population["arrival_start_ns"] <= start <= finish <= population["arrival_window_end_ns"]):
                attempts.append(dict(action_index=action["index"], attempt=attempt["attempt"],
                    code=attempt["code"], started_ns=start, finished_ns=finish,
                    eventual_admitted=action["admitted"]))
    trend = _sustained_pressure(metric_samples, bridge, value["mode"],len(public["backlog"]["nodes"]))
    drained = all(all(base is None or node["drain_end"][queue] <= base
        and node["postdrain"][queue] <= base for queue,base in node["baseline"].items())
        for node in value["backlog"]["nodes"])
    complete = (population["admitted_unknown"] == 0
        and public["current"]["remaining"]["unknown"] == 0)
    reconciled = (trend["phase_coverage_complete"]
        and public["original_completed_unique"] == population["admitted"]
        and population["right_censored"] == 0 and drained)
    classification = ("GENERATOR_LIMITED" if not generator_complete else
        "INCOMPLETE" if not complete else "PRESSURE" if attempts or trend["evidence"] else
        "STABLE_AT_TESTED_RATE" if reconciled else "NOT_ESTABLISHED")
    return dict(schema="cec-nsr-pressure-classification-v3", declaration_sha256=declaration_sha256,
        classification=classification, pressure_observed=True if classification == "PRESSURE" else
            False if classification == "STABLE_AT_TESTED_RATE" else None,
        trend_scope="sampled checkpoint-epoch lower envelope; no absolute continuity claim",
        sustained_epoch_evidence=trend["evidence"], trend_phase_coverage_complete=trend["phase_coverage_complete"],
        admission_attempts=attempts,
        admission_distinct_actions=len({row["action_index"] for row in attempts}),
        admission_attempt_count=len(attempts), planned=population["planned"],
        generator_complete=generator_complete, mandatory_census_complete=complete,
        fixed_drain_reconciled=reconciled)
