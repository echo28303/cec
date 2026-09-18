#!/usr/bin/env python3
"""Fresh-run, read-only diagnostics around the unchanged publication oracle.

The original 30 rounds, 480 artifact requests, original response filenames and
failure remain authoritative. Extra GETs use separate counters and files and
can never turn an original failure into a pass. No production module changes.
Importing this module reads no CEC source, private state, or network endpoint.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import types
import urllib.error
import urllib.request

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[3]))).resolve()
PREFIX = "crates/cec-lab/tests/"
SELF = PREFIX + "ironwood_publication_conflict_diagnostic.py"
ADAPTER = PREFIX + "ironwood_publication_conflict.py"
ADAPTER_SHA = "2015901f42a26960aca6b66aee43b7e9ee1ef827389de06d0d62a050c2bc94b8"
ORIGINAL = PREFIX + "publication_availability.py"
ORIGINAL_SHA = "10bb587e5924850ff0be8c474386c502f797772779828e089fbb8f81edf725cb"
INITIALIZATION = {
    "path": str(ROOT.parent / "cec-support/evidence/ironwood-migration/qualification-01/publication-conflict-initializer-closeout-04.json"),
    "sha256": "e5a50c2c1e9d05c336ef949c0ae8a0770486b563a899b935953cca1fb08e4bf8",
}
MAX_SOURCE = 1024 * 1024
MAX_RESPONSE = 65536
LATER_OFFSETS = tuple(range(2, 25, 2))
MAX_ARTIFACT_CALLS = 12 * 16
MAX_METADATA_CALLS = (2 + 12) * 8
MAX_DIAGNOSTIC_CALLS = MAX_ARTIFACT_CALLS + MAX_METADATA_CALLS
REQUEST_TIMEOUT = 1.0
RETENTION_RESERVE = 1.0
MIN_REQUEST_REMAINING = 1.25
LATE_START_ALLOWANCE = 0.25
TRANSPORT_SCOPE = "CEC frame attempts; excludes native engine,TCP,Noise,Yamux"
KINDS = ("payment", "reservation_certificate", "publish_vote", "receipt")
COUNTERS = ("submitted", "rejected", "collector_completed", "collector_unresolved")
PHASES = ("reserve", "publish", "collector", "verify")
HEALTH_INTS = ("height", "reserve_count", "reserve_budget", "durable_sequence", "backlog",
               "verification_active", "verification_queued")


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def hex_id(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def unsigned(value):
    return type(value) is int and 0 <= value <= (1 << 64) - 1


def pairs(items):
    value = {}
    for key, entry in items:
        need(key not in value, "DIAGNOSTIC_DUPLICATE_JSON_FIELD")
        value[key] = entry
    return value


def error_code(error):
    # Never retain exception arguments, HTTP headers, tokens, paths or URLs.
    if isinstance(error, Failure) and len(error.args) == 1 and type(error.args[0]) is str:
        code = error.args[0]
        if re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", code):
            return code
    return type(error).__name__


def success_data(value):
    need(type(value) is dict and set(value) == {"ok", "code", "data"}
         and value["ok"] is True and value["code"] is None and type(value["data"]) is dict,
         "DIAGNOSTIC_API_SUCCESS_ENVELOPE")
    return value["data"]


def health_projection(value, context):
    data = success_data(value)
    need(data.get("config_hash_hex") == context["config_hash_hex"]
         and data.get("profile_id_hex") == context["profile_id_hex"]
         and hex_id(data.get("state_hash_hex")), "DIAGNOSTIC_HEALTH_CONTEXT")
    need(all(type(data.get(k)) is bool for k in ("ready", "signing_halted"))
         and all(unsigned(data.get(k)) for k in HEALTH_INTS), "DIAGNOSTIC_HEALTH_TYPES")
    return {k: data[k] for k in (*HEALTH_INTS, "ready", "signing_halted", "state_hash_hex",
                               "config_hash_hex", "profile_id_hex")}


def metrics_projection(value, context, operator):
    data = success_data(value)
    storage = data.get("storage")
    need(type(storage) is dict and type(storage.get("context")) is dict,
         "DIAGNOSTIC_METRICS_CONTEXT")
    observed = storage["context"]
    need(all(observed.get(k) == context[k] for k in
             ("run_id", "mode", "config_hash_hex", "profile_id_hex"))
         and observed.get("native_engine_node_id") == operator["engine_node_id"],
         "DIAGNOSTIC_METRICS_CONTEXT")
    transport = data.get("transport")
    need(type(transport) is dict and set(transport) == {
        "logical_frame_bytes_sent", "logical_frame_bytes_received", "rejected", "scope"}
         and transport["scope"] == TRANSPORT_SCOPE and all(unsigned(transport[k]) for k in
             ("logical_frame_bytes_sent", "logical_frame_bytes_received", "rejected")),
         "DIAGNOSTIC_TRANSPORT_COUNTERS")
    need(all(unsigned(data.get(k)) for k in COUNTERS), "DIAGNOSTIC_AGGREGATE_COUNTERS")
    summaries = {}
    for phase in PHASES:
        row = data.get(phase)
        need(type(row) is dict and set(row) == {"samples", "p50_us", "p95_us", "p99_us"}
             and unsigned(row["samples"]) and row["samples"] <= 1024,
             "DIAGNOSTIC_PHASE_SUMMARY")
        values = [row[k] for k in ("p50_us", "p95_us", "p99_us")]
        need(all(v is None for v in values) if row["samples"] == 0 else
             all(unsigned(v) for v in values) and values == sorted(values),
             "DIAGNOSTIC_PHASE_SUMMARY")
        summaries[phase] = row.copy()
    return {**{k: data[k] for k in COUNTERS}, **summaries, "transport": transport.copy(),
            "context": {k: observed[k] for k in
                        ("run_id", "mode", "config_hash_hex", "profile_id_hex", "native_engine_node_id")}}


class AnchoredClock:
    """Charge wrapper source loading to the original controller work clock."""
    def __init__(self, started, clock=time.monotonic):
        self.started, self.clock, self.first = started, clock, True

    def monotonic(self):
        if self.first:
            self.first = False
            return self.started
        return self.clock()


def diagnostic_class(parent, base):
    class Experiment(parent):
        def _left(self):
            return self.diagnostic_until - self.budget.clock()

        def _available(self):
            return self._left() >= MIN_REQUEST_REMAINING

        def _offset(self):
            return self.budget.clock() - self.diagnostic_started

        def _get(self, operator, operation, phase, *, tx=None, kind=None):
            """Only read endpoints; never shares the original artifact counter."""
            need(operation in ("get_health", "get_metrics", "get_artifact"), "DIAGNOSTIC_READ_ONLY_OPERATION")
            need(self._available(), "DIAGNOSTIC_RETENTION_RESERVE")
            counts = self.diagnostic["counts"]
            need(counts["attempts"] < MAX_DIAGNOSTIC_CALLS, "DIAGNOSTIC_REQUEST_COUNT_BOUND")
            category = "artifact_attempts" if operation == "get_artifact" else "metadata_attempts"
            cap = MAX_ARTIFACT_CALLS if operation == "get_artifact" else MAX_METADATA_CALLS
            need(counts[category] < cap, "DIAGNOSTIC_CATEGORY_COUNT_BOUND")
            name = operator["operator_id"]
            need(name in ("v000", "v001", "v002", "v003"), "DIAGNOSTIC_OPERATOR")
            host, port = operator["api_address"].rsplit(":", 1)
            need(host == "127.0.0.1" and port.isascii() and port.isdigit() and 0 < int(port) < 65536,
                 "DIAGNOSTIC_LOOPBACK_ONLY")
            query = {"operation": operation}
            if operation == "get_artifact":
                need(hex_id(tx) and kind in KINDS, "DIAGNOSTIC_ARTIFACT_QUERY")
                query.update(tx_id_hex=tx, kind=kind)
            else:
                need(tx is None and kind is None, "DIAGNOSTIC_METADATA_QUERY")
            counts["attempts"] += 1
            counts[category] += 1
            index = counts["attempts"]
            row = {"index": index, "phase": phase, "operator": name, "operation": operation,
                   "kind": kind, "started_offset_seconds": self._offset(), "http_attempted": False,
                   "response_bytes": 0, "response_sha256": None, "outcome": "UNAVAILABLE"}
            try:
                headers = {"Content-Type": "application/json"}
                if operation == "get_metrics":
                    # The reviewed owner-only, no-follow bounded reader checks
                    # the existing exact run path. Token bytes are never logged.
                    token = self.cold.read(self.run.path / "validators" / name / "metrics-token", 64)
                    need(len(token) == 64 and all(c in b"0123456789abcdef" for c in token),
                         "DIAGNOSTIC_METRICS_TOKEN_ENCODING")
                    headers["Authorization"] = "Bearer " + token.decode("ascii")
                    del token
                request = urllib.request.Request("http://" + operator["api_address"] + "/v0", method="POST",
                    data=self.cold.encoded(query), headers=headers)
                timeout = min(REQUEST_TIMEOUT, self._left() - RETENTION_RESERVE)
                need(timeout > 0, "DIAGNOSTIC_RETENTION_RESERVE")
                row["http_attempted"] = True
                counts["http_attempts"] += 1
                with self.run.lab.OPENER.open(request, timeout=timeout) as response:
                    raw = response.read(MAX_RESPONSE + 1)
                row.update(response_bytes=len(raw), response_sha256=hashlib.sha256(raw).hexdigest())
                counts["response_bytes"] += len(raw)
                counts["responses"] += 1
                need(len(raw) <= MAX_RESPONSE, "DIAGNOSTIC_RESPONSE_BYTES_BOUND")
                value = json.loads(raw, object_pairs_hook=pairs)
                if operation == "get_health":
                    projection = health_projection(value, self.diagnostic["context"])
                elif operation == "get_metrics":
                    projection = metrics_projection(value, self.diagnostic["context"], operator)
                else:
                    artifact = base.artifact_response(value, tx, kind)
                    projection = {"present": artifact is not None,
                                  "bytes": len(artifact) if artifact is not None else None,
                                  "sha256": hashlib.sha256(artifact).hexdigest() if artifact is not None else None}
                row.update(outcome="OBSERVED", observation=projection)
            except urllib.error.HTTPError as error:
                row.update(error_type="HTTPError", http_status=error.code)
                error.close()
            except (OSError, ValueError, Failure, base.PublicationFailure, self.cold.BackupFailure) as error:
                row.update(error_type=type(error).__name__, error_code=error_code(error))
            finally:
                row["finished_offset_seconds"] = self._offset()
                # The file contains only typed public projections and hashes,
                # never arbitrary API strings, headers or raw metrics bodies.
                self.cold.write_new(self.directory / f"diagnostic-response-{index:04}.json", self.cold.encoded(row))
                self.diagnostic["requests"].append(row)
            return row

        def _metadata(self, phase):
            sample = {"phase": phase, "started_offset_seconds": self._offset(), "requests": [], "complete": False}
            self.diagnostic["metadata_samples"].append(sample)
            for operator in self.run.manifest["validators"]:
                for operation in ("get_health", "get_metrics"):
                    if not self._available():
                        sample["stop_reason"] = "ORIGINAL_DEADLINE_RETENTION_RESERVE"
                        sample["finished_offset_seconds"] = self._offset()
                        return False
                    row = self._get(operator, operation, phase)
                    sample["requests"].append(row["index"])
            sample.update(complete=True, finished_offset_seconds=self._offset())
            return True

        def _later(self, tx, original_finished):
            for number, offset in enumerate(LATER_OFFSETS, 1):
                due = original_finished + offset
                row = {"round": number, "target_offset_after_original_seconds": offset,
                       "status": "NOT_RUN", "artifact_requests": [], "observed_nonreceipt_present": 0,
                       "receipt_present": False}
                self.diagnostic["later_rounds"].append(row)
                now = self.budget.clock()
                if due + MIN_REQUEST_REMAINING > self.diagnostic_until or not self._available():
                    row["reason"] = "ORIGINAL_DEADLINE_RETENTION_RESERVE"
                    continue
                if now > due + LATE_START_ALLOWANCE:
                    row["reason"] = "MISSED_FIXED_DIAGNOSTIC_SLOT"
                    continue
                if now < due:
                    time.sleep(due - now)
                if not self._available():
                    row["reason"] = "ORIGINAL_DEADLINE_RETENTION_RESERVE"
                    continue
                row.update(status="PARTIAL", started_offset_seconds=self._offset())
                phase = f"later-{number:02}"
                for operator in self.run.manifest["validators"]:
                    for kind in KINDS:
                        if not self._available():
                            row["reason"] = "ORIGINAL_DEADLINE_RETENTION_RESERVE"
                            break
                        response = self._get(operator, "get_artifact", phase, tx=tx, kind=kind)
                        row["artifact_requests"].append(response["index"])
                        present = response.get("observation", {}).get("present") is True
                        if kind == "receipt":
                            row["receipt_present"] |= present
                        elif present:
                            row["observed_nonreceipt_present"] += 1
                    if not self._available():
                        break
                metadata_complete = self._metadata(phase)
                row["finished_offset_seconds"] = self._offset()
                if len(row["artifact_requests"]) == 16 and metadata_complete:
                    row["status"] = "OBSERVED"

        def observe(self, tx):
            # Capture the deadline once. No enter(), reset, extension or new
            # timer exists in the diagnostic path; the base stage alarm stays.
            self.diagnostic_started = self.budget.clock()
            self.diagnostic_until = min(self.budget.work_until, self.budget.phase_until)
            self.diagnostic = {
                "schema": "cec-ironwood-publication-propagation-diagnostic-v1",
                "scope": "DIAGNOSTIC_ONLY_NO_GATE_PASS",
                "context": {k: self.run.manifest[k] for k in
                            ("run_id", "mode", "config_hash_hex", "profile_id_hex")},
                "manifest_sha256": self.run.manifest_hash,
                "adapter_sha256": ADAPTER_SHA, "original_harness_sha256": ORIGINAL_SHA,
                "original": {"status": "NOT_RUN"}, "requests": [], "metadata_samples": [], "later_rounds": [],
                "counts": {k: 0 for k in ("attempts", "http_attempts", "responses", "response_bytes",
                                          "artifact_attempts", "metadata_attempts")},
                "bounds": {"original_stage_seconds": 60, "original_artifact_calls": 480,
                           "remaining_at_entry_seconds": self._left(), "max_later_artifact_calls": MAX_ARTIFACT_CALLS,
                           "max_metadata_calls": MAX_METADATA_CALLS, "max_diagnostic_calls": MAX_DIAGNOSTIC_CALLS,
                           "response_bytes_each": MAX_RESPONSE, "request_timeout_seconds": REQUEST_TIMEOUT,
                           "retention_reserve_seconds": RETENTION_RESERVE, "later_offsets_seconds": list(LATER_OFFSETS),
                           "late_start_allowance_seconds": LATE_START_ALLOWANCE},
                "limitations": [
                    "A fresh diagnostic run cannot change the earlier run's result.",
                    "Before/after metadata requests add observation overhead within the original 60-second phase.",
                    "Later availability cannot satisfy the original 30-round oracle and is not proof/signature verification.",
                    "Transport counts are cumulative aggregate CEC frame attempts, not per-peer delivery, connectivity or physical network bytes.",
                    "Samples are sequential, not simultaneous, and metrics may include unrelated CEC control messages.",
                    "No receipt construction, payment submission, Reserve request, mutation or contention unlocking is performed.",
                ],
            }
            original_error = diagnostic_error = save_error = None
            outcome = None
            before = (self.api_count, self.api_bytes)
            after = before
            try:
                self._metadata("before-original")
                self.diagnostic["original"].update(status="RUNNING", started_offset_seconds=self._offset(),
                                                    artifact_calls_before=before[0], response_bytes_before=before[1])
                try:
                    outcome = super().observe(tx)
                except BaseException as error:
                    original_error = error
                original_finished = self.budget.clock()
                after = (self.api_count, self.api_bytes)
                original = self.diagnostic["original"]
                original.update(status="FAIL" if original_error is not None else "PASS",
                    finished_offset_seconds=self._offset(), artifact_calls_after=after[0],
                    response_bytes_after=after[1], artifact_calls=after[0] - before[0],
                    response_bytes=after[1] - before[1], result=outcome)
                if original_error is not None:
                    original["error_type"] = type(original_error).__name__
                    original["error_code"] = ("PUBLICATION_PROPAGATION_POLL_LIMIT"
                        if type(original_error) is base.PublicationFailure
                        and original_error.args == ("PUBLICATION_PROPAGATION_POLL_LIMIT",) else error_code(original_error))
                ordinary_outcome = original_error is None or (
                    type(original_error) is base.PublicationFailure
                    and original_error.args == ("PUBLICATION_PROPAGATION_POLL_LIMIT",))
                if ordinary_outcome:
                    self._metadata("after-original")
                    if original_error is not None:
                        self._later(tx, original_finished)
                else:
                    self.diagnostic["later_skip_reason"] = "NON_POLL_LIMIT_FAILURE_REQUIRES_IMMEDIATE_CLEANUP"
                need((self.api_count, self.api_bytes) == after, "ORIGINAL_ARTIFACT_COUNTERS_CHANGED_BY_DIAGNOSTIC")
            except BaseException as error:
                diagnostic_error = error
                self.diagnostic["diagnostic_error_type"] = type(error).__name__
                self.diagnostic["diagnostic_error_code"] = error_code(error)
            finally:
                self.diagnostic.update(finished_offset_seconds=self._offset(),
                    original_artifact_counters_after_diagnostics={"calls": self.api_count, "response_bytes": self.api_bytes},
                    original_artifact_counters_unchanged=(self.api_count, self.api_bytes) == after,
                    original_failure_preserved=original_error is not None,
                    downstream_case_result="ORIGINAL_FAILURE_REMAINS_FAIL" if original_error is not None else
                        "ORIGINAL_CASE_CONTINUES" if outcome is not None and diagnostic_error is None else "NOT_RUN_OR_INTERRUPTED")
                try:
                    self.cold.write_new(self.directory / "diagnostic-observation.json", self.cold.encoded(self.diagnostic))
                except BaseException as error:
                    save_error = error
            if original_error is not None:
                raise original_error
            if diagnostic_error is not None:
                raise diagnostic_error
            if save_error is not None:
                raise save_error
            return outcome
    return Experiment


def configure(adapter, *, started=None):
    """Pure seam configuration of an already hash-verified adapter module.

    Source preparation can call this without opening private files or creating
    children. main() below supplies the exact pinned source bytes itself.
    """
    need(adapter.SELF == ADAPTER and adapter.SOURCE_PINS[ORIGINAL] == ORIGINAL_SHA
         and adapter.WORK_SECONDS == 535 and adapter.WHOLE_SECONDS == 600,
         "EXACT_ORIGINAL_DIAGNOSTIC_SEAM")
    factory = adapter.experiment_class
    adapter.SELF = SELF
    adapter.SOURCE_PINS = {**adapter.SOURCE_PINS, ADAPTER: ADAPTER_SHA}
    adapter.INITIALIZATION = INITIALIZATION.copy()
    adapter.experiment_class = lambda base, utilities, budget: diagnostic_class(factory(base, utilities, budget), base)
    if started is not None:
        adapter.time = AnchoredClock(started)
    return adapter


def load_adapter(started):
    path = ROOT / ADAPTER
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= MAX_SOURCE,
             "DIAGNOSTIC_ADAPTER_SOURCE_BOUND")
        blocks, total = [], 0
        while total < before.st_size:
            need(time.monotonic() < started + 535, "DIAGNOSTIC_ORIGINAL_WORK_DEADLINE")
            block = os.read(fd, min(65536, before.st_size - total))
            need(block, "DIAGNOSTIC_ADAPTER_SOURCE_CHANGED")
            total += len(block)
            blocks.append(block)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode, s.st_uid, s.st_nlink)
        raw = b"".join(blocks)
        need(not os.read(fd, 1) and identity(before) == identity(os.fstat(fd)) == identity(path.stat(follow_symlinks=False))
             and hashlib.sha256(raw).hexdigest() == ADAPTER_SHA, "DIAGNOSTIC_ADAPTER_SOURCE_PIN")
    finally:
        os.close(fd)
    module = types.ModuleType("reviewed_ironwood_publication_diagnostic_adapter")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    need(time.monotonic() < started + 535, "DIAGNOSTIC_ORIGINAL_WORK_DEADLINE")
    return module


def main():
    started = time.monotonic()
    os.umask(0o077)
    sys.dont_write_bytecode = True
    need(not signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection(
        (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)), "DIAGNOSTIC_SIGNALS_MUST_BE_UNBLOCKED")
    def interrupted(_number, _frame):
        raise Failure("DIAGNOSTIC_PREFLIGHT_INTERRUPTED")
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(number, interrupted)
    signal.setitimer(signal.ITIMER_REAL, 535)
    adapter = configure(load_adapter(started), started=started)
    # Original main, all seven stage caps, cleanup and evidence remain intact.
    return adapter.main()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status": "FAIL", "phase": "diagnostic_preflight", "error": type(error).__name__}), file=sys.stderr)
        raise SystemExit(1)
