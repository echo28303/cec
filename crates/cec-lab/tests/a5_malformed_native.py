#!/usr/bin/env python3
"""Closed W06 mixed-load adapter for the existing native namespace supervisor.

The ordinary concurrent wallet driver owns the warmup and independently funded
honest actions. This adapter starts the source-bound malformed helper only after
the driver's fsynced warmup and any genuine proof pregeneration, authenticates
the pressure marker, then releases the driver's held arrival window. It has no
standalone native-init entrypoint. Future measured execution additionally needs
an explicit next-goal measured authority record.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time


SOURCE = "crates/cec-lab/tests/a5_malformed_native.py"
HELPER_SOURCE = "crates/cec-node/examples/n02_malformed_pressure.rs"
PROOF_SOURCE = "crates/cec-crypto/examples/a4_malformed_proof.rs"
HONEST_SOURCE = "crates/cec-wallet/examples/concurrent_load.rs"
READINESS = "cec-a5-w06-readiness-workload-v2"
MEASURED = "cec-a5-w06-measured-workload-v1"
PLAN = "cec-w06-malformed-pressure-plan-v2"
MEASURED_PLAN = "cec-w06-malformed-pressure-plan-v3"
HELPER_RESULT = "cec-w06-malformed-pressure-result-v4"
MEASURED_HELPER_RESULT = "cec-w06-malformed-pressure-result-v5"
RESULT = "cec-a5-w06-readiness-result-v1"
MEASURED_RESULT = "cec-a5-w06-measured-result-v1"
AUTHORITY = "cec-a5-w06-readiness-authority-v1"
MEASURED_AUTHORITY = "cec-a5-w06-measured-authority-v1"
OWNER_MEASURED_AUTHORITY = "cec-a5-w06-owner-measured-authority-v1"
OWNER_MEASURED_STATE = "REVIEWED_OPERATIONAL_MEASUREMENT_ONLY"
OWNER_PREPARER = "scripts/cec-namespace-benchmark-prepare.py"
OWNER_BINDING_V1 = "cec-owner-direct-measurement-operational-binding-v1"
OWNER_BINDING_V2 = "cec-owner-direct-measurement-operational-binding-v2"
OWNER_BINDING_CHANGED_V1 = {OWNER_PREPARER, "scripts/ironwood-concurrent-namespace.py",
    SOURCE, "crates/cec-lab/tests/a5_conflict_native.py"}
OWNER_BINDING_CHANGED_V2 = OWNER_BINDING_CHANGED_V1 | {"scripts/cec-ram-only.py",
    "scripts/cec-bench-concurrent.py", "scripts/cec-concurrent-export.py",
    "scripts/cec-n02-positive-inputs.py", "crates/cec-lab/tests/ironwood_n02_native.py",
    "crates/cec-lab/tests/ironwood_n02_positive_adapter.py",
    "crates/cec-lab/tests/test_n02_positive_inputs.py",
    "crates/cec-lab/tests/test_positive_coordinator_integration.py"}
OWNER_SOURCE_VIEW_FIELDS = {"canonical_repo", "state_directory", "source_checkout",
    "source_checkout_identity", "state_directory_identity"}
ORIGINAL_MEASURED_AUTHORITY = {
    "path": ("/media/echo/WD4TB1/privacy_coin/cec-support/evidence/"
        "native-validation-successor-a4-a5-20260930-candidate-01/canonical/"
        "w06-authorities/MEASURED-AUTHORITY.json"),
    "sha256": "d7a24939c08be8c442b3b0ac36bee02d085995e9b972335b046fe299f4033cca",
}
SCOPE = "READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION"
MEASURED_SCOPE = "A5_MEASURED_POPULATION"
BARRIER = "cec-w06-driver-barrier-v1"
TAIL_SAMPLING_SCOPE = ("resource sampling stops at honest driver terminal; later helper tail is "
    "network-accounted but not resource-sampled")
DRIVER_RESULT_FIELDS = {"state", "all_measured_complete", "trace_sha256", "summary_sha256",
    "journal_sha256", "journal_records", "counts", "v3"}
DRIVER_COUNT_FIELDS = {"offers_recorded", "enqueues_recorded", "issuer_dequeues_recorded",
    "known_logical_submissions", "known_http_attempts", "known_retry_attempts", "reserved",
    "pc_observed", "final", "checkpointed", "spendable", "invalid_evidence",
    "locally_rejected", "timed_out", "stalled_poll_limit", "known_unresolved_submitted"}
DRIVER_V3_FIELDS = {"reference_sha256", "setup_sha256", "resources_sha256", "periodic_samples",
    "producer_recipient_counts", "w06"}
ROLES = {
    "malformed_helper": HELPER_SOURCE,
    "proof_generator": PROOF_SOURCE,
    "honest_driver": HONEST_SOURCE,
    "controller_source": SOURCE,
}
CATEGORIES = {
    "invalid_envelope": 16,
    "over_bound_frame": 16,
    "truncated_interrupted": 16,
    "malformed_proof": 16,
}
MEASURED_CATEGORIES = {name: 160 for name in CATEGORIES}
CASES = [
    "oversize_prefix", "short_declared_payload", "u32_max_prefix",
    "truncated_prefix", "truncated_payload", "trailing_byte",
    "unsupported_version", "unsupported_type", "wrong_network", "wrong_config",
]
NS = 10**9
MAX_JSON = 16 * 1024**2


class Failure(Exception):
    """Fixed, secret-safe W06 stage failure."""


def need(value, code):
    if not value:
        raise Failure(code)


def digest(value, size=64):
    return type(value) is str and re.fullmatch(f"[0-9a-f]{{{size}}}", value) is not None


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha_bytes(value):
    return hashlib.sha256(value).hexdigest()


def stable(path, maximum=MAX_JSON, private=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "W06_CANONICAL_INPUT")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                info.st_mtime_ns, info.st_ctime_ns, info.st_size)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink == 1
             and before.st_mode & (0o077 if private else 0o022) == 0
             and 0 < before.st_size <= maximum, "W06_STABLE_INPUT")
        raw = stream.read(maximum + 1)
        need(len(raw) == before.st_size and identity(before) == identity(os.fstat(stream.fileno()))
             == identity(path.lstat()), "W06_INPUT_CHANGED")
        return raw


def document(path, maximum=MAX_JSON, private=True):
    return json.loads(stable(path, maximum, private))


def workload(value, *, allow_measured=False):
    need(type(value) is dict and set(value) == {"schema", "purpose", "population", "seed", "honest",
        "malformed", "boundaries", "actions", "rationale"}
        and value.get("schema") in (READINESS, MEASURED), "W06_WORKLOAD_SCHEMA")
    measured = value["schema"] == MEASURED
    need(not measured or allow_measured, "W06_MEASURED_EXECUTION_NOT_AUTHORIZED")
    count, duration, honest, interval, outer = ((160, 100_000, 60, 2_000, 1250)
        if measured else (16, 10_000, 2, 5_000, 600))
    need(value.get("purpose") == ("FUTURE_MEASURED_POPULATION_NOT_AUTHORIZED_IN_THIS_GOAL"
        if measured else SCOPE) and value.get("seed") == 20_260_930, "W06_PURPOSE")
    malformed = value.get("malformed")
    need(type(malformed) is dict and malformed.get("attempts") == count * 4
         and malformed.get("offered_duration_ms") == duration
         and malformed.get("rate_per_second") == 6.4
         and malformed.get("max_outstanding") == 4
         and malformed.get("categories") == {key: count for key in CATEGORIES}
         and malformed.get("proof_entrypoint") == ("cec uses production CEC Noise/TCP/Yamux fixed request type 1 and "
             "requires exact response type 10 INVALID_PROOF; bft-control uses native Comet "
             "broadcast_tx_sync -> ABCI CheckTx")
         and "Noise/TCP/Yamux" in malformed.get("framing_entrypoint", ""), "W06_MALFORMED_WORKLOAD")
    honest_value, boundaries, actions = value.get("honest"), value.get("boundaries"), value.get("actions")
    need(type(honest_value) is dict and honest_value.get("warmup_actions") == 1
         and honest_value.get("measured_actions") == honest
         and honest_value.get("arrival_interval_ms") == interval
         and honest_value.get("max_outstanding") == 2
         and honest_value.get("layout") ==
             "unique_sender_genesis_notes_shared_measured_recipient_disjoint_warmup"
         and honest_value.get("ordinary_driver") ==
             "cec-wallet concurrent_load; actual independently verified finality"
         and type(actions) is list and len(actions) == honest + 1, "W06_HONEST_WORKLOAD")
    need(boundaries == {"warmup_disjoint": True,
        "release_barrier": "after warmup and any genuine proof pregeneration; before measured arrivals",
        "drain_seconds": 120,
        "outer_timeout_seconds": outer, "not_dispatched_before_deadline_is_censored": True},
        "W06_BOUNDARIES")
    for index, action in enumerate(actions):
        need(action == {"index": index, "sample": "warmup" if index == 0 else "measured",
            "sender": f"s{index:02}", "recipient": "r00" if index == 0 else "r-measured", "amount": 40,
            "scheduled_offset_ms": None if index == 0 else (index - 1) * interval},
            "W06_ACTIONS")
    return value


def honest_workload(value, kind="consensus_only", *, allow_measured=False):
    value = workload(value, allow_measured=allow_measured)
    measured = value["schema"] == MEASURED
    need(kind in ("real_wallet", "consensus_only") and (measured or kind == "consensus_only"),
         "W06_HONEST_KIND")
    count = value["honest"]["measured_actions"]
    interval = value["honest"]["arrival_interval_ms"]
    return {"schema": "cec-a5-w06-honest-workload-v1",
        "kind": kind,
        "actions": [{"sample": row["sample"], "sender": row["sender"],
            "recipient": row["recipient"], "amount": row["amount"], "depends_on": None}
            for row in value["actions"]],
        "schedule": {"arrival_interval_ms": interval, "offered_interval_ms": count * interval,
            "drain_seconds": 120},
        "layout": "unique_senders_shared_measured_recipient-v1"}


def validate_result(value, *, purpose="readiness"):
    need(purpose in ("readiness", "measured"), "W06_RESULT_PURPOSE")
    measured = purpose == "measured"
    count, honest_count, duration, interval = ((160, 60, 100_000, 2_000)
        if measured else (16, 2, 10_000, 5_000))
    result_schema = MEASURED_RESULT if measured else RESULT
    result_scope = MEASURED_SCOPE if measured else SCOPE
    population = "w06-successor-measured-v1-fresh-population" if measured else "w06-successor-readiness-v1"
    need(type(value) is dict and set(value) == {"schema", "state", "purpose", "case", "mode", "kind",
        "run_id", "manifest_sha256", "population", "honest", "malformed", "timing", "replay", "source",
        "architecture"} and value["schema"] == result_schema and value["state"] == "PASS"
        and value["purpose"] == result_scope and value["case"] == "W06"
        and value["mode"] in ("cec", "bft-control")
        and value["kind"] in (("real_wallet", "consensus_only") if measured else ("consensus_only",))
        and digest(value["run_id"], 32) and digest(value["manifest_sha256"])
        and value["population"] == population, "W06_RESULT_FIELDS")
    honest = value["honest"]
    expected_honest = {"warmup_actions": 1, "measured_actions": honest_count,
        "scheduled_offsets_ms": list(range(0, honest_count * interval, interval)), "max_outstanding": 2,
        "driver_trace_sha256": honest.get("driver_trace_sha256")}
    if measured:
        expected_honest.update({"completed_actions": honest.get("completed_actions"),
            "submitted_unresolved_actions": honest.get("submitted_unresolved_actions"),
            "not_dispatched_actions": honest.get("not_dispatched_actions"),
            "completed_actions_independently_finalized": True})
        need(all(type(honest.get(name)) is int and honest[name] >= 0 for name in
                 ("completed_actions", "submitted_unresolved_actions", "not_dispatched_actions"))
             and honest["completed_actions"] + honest["submitted_unresolved_actions"]
                 + honest["not_dispatched_actions"] == honest_count, "W06_RESULT_HONEST_CENSUS")
    else:
        expected_honest["actual_independent_finality"] = True
    need(honest == expected_honest and digest(honest["driver_trace_sha256"]), "W06_RESULT_HONEST")
    malformed = value["malformed"]
    proof_entrypoint = ("production_cec_noise_tcp_yamux_fixed_request_type_1" if value["mode"] == "cec"
        else "native_comet_broadcast_tx_sync_check_tx")
    proof_classification = ("exact_fixed_response_type_10_invalid_proof" if value["mode"] == "cec"
        else "generator_native_crypto_invalid_proof_and_check_tx_code_1")
    need(malformed == {"planned": count * 4, "offered": count * 4, "written": count * 4,
        "categories": {name: count for name in CATEGORIES},
        "max_outstanding": 4, "offered_duration_ms": duration,
        "helper_report_sha256": malformed.get("helper_report_sha256"),
        "proof_entrypoint": proof_entrypoint,
        "proof_classification": proof_classification,
        "framing_entrypoint": "production_cec_noise_tcp_yamux_fixed_request_transport"}
        and digest(malformed["helper_report_sha256"]), "W06_RESULT_MALFORMED")
    timing = value["timing"]
    need(type(timing) is dict and set(timing) == {"pressure_marker_lower_ns", "pressure_marker_observed_ns",
        "pressure_last_offer_lower_ns", "honest_submit_started_brackets"}
        and all(type(timing[name]) is int and timing[name] >= 0 for name in timing if name != "honest_submit_started_brackets")
        and timing["pressure_marker_lower_ns"] <= timing["pressure_marker_observed_ns"]
        <= timing["pressure_last_offer_lower_ns"],
        "W06_RESULT_TIMING")
    brackets = timing["honest_submit_started_brackets"]
    need(type(brackets) is list and (2 <= len(brackets) <= honest_count if measured else len(brackets) == honest_count),
         "W06_RESULT_SUBMIT_BRACKETS")
    need(not measured or len(brackets) == honest["completed_actions"]
         + honest["submitted_unresolved_actions"], "W06_RESULT_HONEST_CENSUS")
    overlap = 0
    previous = 0
    for row in brackets:
        need(type(row) is dict and set(row) == {"action", "lower_ns", "upper_ns", "inside_pressure"}
             and type(row["action"]) is int and previous < row["action"] <= honest_count
             and type(row["lower_ns"]) is int and type(row["upper_ns"]) is int
             and 0 <= row["lower_ns"] <= row["upper_ns"]
             and row["inside_pressure"] is (timing["pressure_marker_observed_ns"] <= row["lower_ns"]
                 and row["upper_ns"] <= timing["pressure_last_offer_lower_ns"]),
             "W06_RESULT_SUBMIT_BRACKETS")
        previous = row["action"]
        overlap += row["inside_pressure"]
    need(overlap >= 2 and (measured or overlap == 2), "W06_ACTUAL_NETWORK_OVERLAP")
    need(type(value["replay"]) is dict and value["replay"].get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
         and type(value["replay"].get("height")) is int and 1 <= value["replay"]["height"] <= 4096,
         "W06_RESULT_REPLAY")
    need(type(value["source"]) is dict and set(value["source"]) == {"authority_sha256",
        "proof_report_sha256", "helper_plan_sha256", "honest_plan_sha256"}
        and all(digest(pin) for pin in value["source"].values())
        and type(value["architecture"]) is str and 32 <= len(value["architecture"]) <= 256
        and TAIL_SAMPLING_SCOPE in value["architecture"],
        "W06_RESULT_SOURCE")
    return value


def validate_helper_report(value, *, mode, purpose, plan_sha256, run_id=None):
    """Revalidate the retained helper census for stopped-run collection."""
    need(purpose in ("readiness", "measured") and mode in ("cec", "bft-control")
         and digest(plan_sha256), "W06_HELPER_CONTEXT")
    measured = purpose == "measured"
    count, duration = ((160, 100_000) if measured else (16, 10_000))
    fields = {"schema", "plan_sha256", "run_id", "role", "target_scope", "sender_peer_id",
        "target_peer_id", "status", "error_code", "clock", "counts", "outcomes", "w06"}
    need(type(value) is dict and set(value) == fields
         and value["schema"] == (MEASURED_HELPER_RESULT if measured else HELPER_RESULT)
         and value["plan_sha256"] == plan_sha256 and digest(value["run_id"], 32)
         and (run_id is None or value["run_id"] == run_id)
         and value["role"] == "n02-test-only-raw-transport"
         and value["target_scope"] == "isolated_cec_lab_v1"
         and all(type(value[name]) is str and value[name] for name in ("sender_peer_id", "target_peer_id"))
         and value["status"] == "completed" and value["error_code"] is None
         and value["clock"] == {"kind": "monotonic_elapsed", "unit": "nanoseconds",
                                "origin": "helper_execution_start"}, "W06_HELPER_FIELDS")
    counts = value["counts"]
    need(type(counts) is dict and set(counts) == {"planned", "offered", "written", "completed",
        "refused", "timed_out", "cancelled"}
        and counts == {"planned": count * 4, "offered": count * 4, "written": count * 4,
            "completed": count, "refused": counts.get("refused"),
            "timed_out": counts.get("timed_out"), "cancelled": 0}
        and type(counts["refused"]) is int and type(counts["timed_out"]) is int
        and counts["refused"] + counts["timed_out"] == count * 3, "W06_HELPER_COUNTS")
    proof_entrypoint = ("production_cec_noise_tcp_yamux_fixed_request_type_1" if mode == "cec"
        else "native_comet_broadcast_tx_sync_check_tx")
    proof_rejection = ("exact_fixed_response_type_10_invalid_proof" if mode == "cec" else
        "check_tx_code_1_and_generator_native_crypto_invalid_proof")
    need(value["w06"] == {"mode": mode, "seed": 20_260_930,
        "offered_duration_ms": duration, "max_malformed_outstanding": 4,
        "proof_entrypoint": proof_entrypoint, "proof_rejection": proof_rejection,
        "framing_scope": "production_cec_noise_tcp_yamux_fixed_request_transport",
        "categories": {name: count for name in CATEGORIES}}, "W06_HELPER_PROFILE")
    outcomes = value["outcomes"]
    cases = (("invalid-envelope", "invalid_envelope"), ("over-bound-frame", "over_bound_frame"),
             ("truncated-interrupted", "truncated_interrupted"),
             ("malformed-proof", "malformed_proof"))
    terminal_codes = {"DIAL_REFUSED", "CONNECTION_CLOSED", "PROTOCOL_REFUSED",
                      "STREAM_IO_REFUSED", "REQUEST_TIMEOUT"}
    outcome_fields = {"request_identity", "case", "offered", "written", "terminal", "code",
        "sender_offer_elapsed_ns", "local_write_flush_elapsed_ns", "sender_terminal_elapsed_ns"}
    need(type(outcomes) is list and len(outcomes) == count * 4, "W06_HELPER_OUTCOMES")
    for category, (identity_prefix, case) in enumerate(cases):
        for index in range(count):
            row = outcomes[category * count + index]
            proof = category == 3
            need(type(row) is dict and set(row) == outcome_fields
                 and row["request_identity"] == f"{identity_prefix}:{index:03}"
                 and row["case"] == case and row["offered"] is True and row["written"] is True
                 and row["terminal"] == ("completed" if proof else row["terminal"])
                 and row["code"] == ("INVALID_PROOF" if proof else row["code"])
                 and (proof or row["terminal"] in ("refused", "timed_out") and row["code"] in terminal_codes)
                 and all(type(row[name]) is int and row[name] >= 0 for name in
                         ("sender_offer_elapsed_ns", "local_write_flush_elapsed_ns", "sender_terminal_elapsed_ns"))
                 and row["sender_offer_elapsed_ns"] <= row["local_write_flush_elapsed_ns"]
                 <= row["sender_terminal_elapsed_ns"], "W06_HELPER_OUTCOME")
    return value


def validate_honest_driver_result(value, *, measured_actions, completed_actions,
                                  setup_sha256, ready_sha256, trace_sha256):
    """Join the exact result returned by cec-bench-concurrent.validate_trace."""
    need(type(value) is dict and set(value) == DRIVER_RESULT_FIELDS
         and value.get("state") == "PASS" and type(value.get("all_measured_complete")) is bool
         and value["all_measured_complete"] is (completed_actions == measured_actions)
         and value.get("trace_sha256") == trace_sha256 and digest(trace_sha256)
         and digest(value.get("summary_sha256")),
         "W06_HONEST_FINALITY")
    counts = value.get("counts")
    need(type(counts) is dict and set(counts) == DRIVER_COUNT_FIELDS
         and all(type(item) is int and item >= 0 for item in counts.values())
         and counts["offers_recorded"] == measured_actions, "W06_HONEST_FINALITY")
    roles = {"scheduler", "issuer", "history", "recipient"}
    need(type(value.get("journal_sha256")) is dict and set(value["journal_sha256"]) == roles
         and all(digest(item) for item in value["journal_sha256"].values())
         and type(value.get("journal_records")) is dict and set(value["journal_records"]) == roles
         and all(type(item) is int and item > 0 for item in value["journal_records"].values()),
         "W06_HONEST_FINALITY")
    v3 = value.get("v3")
    need(type(v3) is dict and set(v3) == DRIVER_V3_FIELDS
         and v3.get("setup_sha256") == setup_sha256 and digest(setup_sha256)
         and all(digest(v3.get(name)) for name in ("reference_sha256", "resources_sha256"))
         and type(v3.get("periodic_samples")) is int and v3["periodic_samples"] >= 0
         and type(v3.get("producer_recipient_counts")) is dict, "W06_HONEST_FINALITY")
    release = v3.get("w06")
    need(type(release) is dict and set(release) == {"release_sha256", "release"}
         and digest(release.get("release_sha256")) and type(release.get("release")) is dict
         and release["release"].get("ready_sha256") == ready_sha256 and digest(ready_sha256),
         "W06_HONEST_FINALITY")
    return value


def authority_record(reference, B):
    need(type(reference) is dict and set(reference) == {"path", "sha256"}
         and digest(reference["sha256"]), "W06_EVIDENCE_REFERENCE")
    path = B.canonical(Path(reference["path"]), B.SUPPORT / "evidence")
    need(B.sha(path) == reference["sha256"], "W06_EVIDENCE_CHANGED")
    return B.read_json(path)


def shared_image(path, expected, size, root, source_map):
    """Only source-authenticated canonical Store objects may share native roles."""
    import types
    helper = "scripts/cec_artifacts.py"
    helper_pin = source_map.get(helper)
    need(digest(helper_pin), "W06_ARTIFACT_HELPER_SOURCE_PIN")
    source_path = root / helper
    raw = stable(source_path, 1024**2, False)
    need(sha_bytes(raw) == helper_pin, "W06_ARTIFACT_HELPER_SOURCE_CHANGED")
    module = types.ModuleType("cec_w06_role_artifacts")
    module.__file__ = str(source_path)
    exec(compile(raw, str(source_path), "exec"), module.__dict__)
    store = module.Store(root=os.environ.get("CEC_ARTIFACT_STORE",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store"), create=False)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    def version(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and stat.S_IMODE(before.st_mode) == 0o500 and before.st_size == size,
             "W06_SHARED_IMAGE_METADATA")
        obj = store.verify(expected, size=size)
        need(os.path.samestat(before, obj.lstat()), "W06_SHARED_IMAGE_BINDING")
        hashed = hashlib.sha256(); remaining = size
        while remaining:
            chunk = os.read(fd, min(1024**2, remaining))
            need(bool(chunk), "W06_SHARED_IMAGE_TRUNCATED")
            hashed.update(chunk); remaining -= len(chunk)
        need(hashed.hexdigest() == expected and version(before) == version(os.fstat(fd))
             == version(path.lstat()) == version(obj.lstat())
             and path.resolve(strict=True) == path, "W06_SHARED_IMAGE_CHANGED")
    finally:
        os.close(fd)


def image(record, root, source_map, source, *, executable):
    need(type(record) is dict and set(record) == {"path", "sha256", "bytes", "source"}
         and record["source"] == source and digest(record["sha256"])
         and type(record["bytes"]) is int and 1 <= record["bytes"] <= 1024**3,
         "W06_ROLE_FIELDS")
    path = Path(record["path"])
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_relative_to(root / ".local")
         and path.is_file() and path.stat().st_uid == os.getuid()
         and (path.stat().st_nlink == 1 or executable)
         and path.stat().st_mode & 0o022 == 0 and path.stat().st_size == record["bytes"]
         and (not executable or path.stat().st_mode & 0o111 != 0)
         and source_map.get(source) == sha_bytes(stable(root / source, MAX_JSON, False)),
         "W06_QUALIFIED_ROLE_CHANGED")
    if path.stat().st_nlink == 1:
        need(sha_bytes(stable(path, 1024**3, False)) == record["sha256"], "W06_QUALIFIED_ROLE_CHANGED")
    else:
        shared_image(path, record["sha256"], record["bytes"], root, source_map)
    return path


def driver_role_binding(record, resolved, driver_sources, source_map, path):
    need(type(record) is dict and type(resolved) is dict and type(driver_sources) is dict
         and driver_sources.get(HONEST_SOURCE) == source_map.get(HONEST_SOURCE)
         and record.get("sha256") == resolved.get("binaries", {}).get("driver", {}).get("sha256")
         and path == Path(resolved["binaries"]["driver"]["path"]).resolve(strict=True),
         "W06_DRIVER_FREEZE_ROLE_BINDING")
    return path


def historical_image(record, root, source_map, source, *, executable):
    """Authenticate a source08 image without consulting the changed source09 tree."""
    need(type(record) is dict and set(record) == {"path", "sha256", "bytes", "source"}
         and record["source"] == source and digest(record["sha256"])
         and digest(source_map.get(source))
         and type(record["bytes"]) is int and 1 <= record["bytes"] <= 1024**3,
         "W06_HISTORICAL_ROLE_FIELDS")
    path = Path(record["path"])
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_relative_to(root / ".local")
         and path.is_file() and path.stat().st_uid == os.getuid() and path.stat().st_nlink == 1
         and path.stat().st_mode & 0o022 == 0 and path.stat().st_size == record["bytes"]
         and (not executable or path.stat().st_mode & 0o111 != 0)
         and sha_bytes(stable(path, 1024**3, False)) == record["sha256"],
         "W06_HISTORICAL_ROLE_CHANGED")
    return path


def historical_measured_authority(value, historical_source_map, B):
    """Re-authenticate the immutable source08 authority as historical evidence only."""
    fields = {"schema", "state", "source_commit", "source_sha256", "build_freeze",
        "driver_freeze", "network_freeze", "roles", "qualification", "independent_review"}
    need(type(value) is dict and set(value) == fields
         and value.get("schema") == MEASURED_AUTHORITY
         and value.get("state") == "REVIEWED_COMPONENT_PASS_MEASURED_EXECUTION_AUTHORIZED"
         and digest(value.get("source_commit"), 40)
         and value.get("source_sha256") == historical_source_map,
         "W06_HISTORICAL_AUTHORITY_SCHEMA")
    source_map = value["source_sha256"]
    need(type(source_map) is dict and set(ROLES.values()) <= set(source_map)
         and all(type(name) is str and not Path(name).is_absolute() and ".." not in Path(name).parts
                 and digest(pin) for name, pin in source_map.items()),
         "W06_HISTORICAL_FULL_SOURCE_BINDING")
    for name in ("build_freeze", "driver_freeze", "network_freeze"):
        need(type(value[name]) is dict and set(value[name]) == {"path", "sha256"}
             and digest(value[name]["sha256"]), "W06_HISTORICAL_FREEZE_REFERENCE")
    build = authority_record(value["build_freeze"], B)
    driver, driver_sources, _ = B.resolve_driver_freeze(Path(value["driver_freeze"]["path"]),
                                                        value["driver_freeze"]["sha256"])
    network = authority_record(value["network_freeze"], B)
    need(build.get("source_commit") == driver.get("git_head") == value["source_commit"]
         and build.get("source_files") == network.get("source_sha256") == source_map,
         "W06_HISTORICAL_SOURCE_AND_BUILD_JOIN")
    need(type(value["roles"]) is dict and set(value["roles"]) == set(ROLES),
         "W06_HISTORICAL_EXACT_ROLES")
    paths = {role: historical_image(value["roles"][role], B.ROOT, source_map, source,
        executable=role != "controller_source") for role, source in ROLES.items()}
    driver_role_binding(value["roles"]["honest_driver"], driver, driver_sources, source_map,
                        paths["honest_driver"])
    bindings = {key: value[key] for key in ("source_commit", "source_sha256", "build_freeze",
        "driver_freeze", "network_freeze")}
    bindings["role_sha256"] = {key: row["sha256"] for key, row in value["roles"].items()}
    qualification = authority_record(value["qualification"], B)
    qualification_fields = {"schema", "state", "scope", "commands", *bindings.keys()}
    need(type(qualification) is dict and set(qualification) == qualification_fields
         and qualification.get("schema") == "cec-a5-w06-measured-component-qualification-v1"
         and qualification.get("state") == "PASS" and qualification.get("scope") == MEASURED_SCOPE
         and all(qualification.get(key) == expected for key, expected in bindings.items()),
         "W06_HISTORICAL_QUALIFICATION_BINDINGS")
    B.pinned_evidence(qualification.get("commands"))
    review = authority_record(value["independent_review"], B)
    review_fields = {"schema", "state", "scope", "findings", "qualification", "review_evidence",
        *bindings.keys()}
    need(type(review) is dict and set(review) == review_fields
         and review.get("schema") == "cec-a5-w06-measured-independent-review-v1"
         and review.get("state") == "ACCEPT" and review.get("scope") == MEASURED_SCOPE
         and review.get("findings") == [] and review.get("qualification") == value["qualification"]
         and all(review.get(key) == expected for key, expected in bindings.items()),
         "W06_HISTORICAL_INDEPENDENT_REVIEW_BINDINGS")
    evidence = review.get("review_evidence")
    need(type(evidence) is dict and set(evidence) == {"path", "sha256"} and digest(evidence["sha256"]),
         "W06_HISTORICAL_REVIEW_REFERENCE")
    review_path = B.canonical(Path(evidence["path"]), B.SUPPORT / "evidence")
    need(B.sha(review_path) == evidence["sha256"] and review_path.stat().st_size <= 1024**2,
         "W06_HISTORICAL_REVIEW_EVIDENCE_CHANGED")
    return paths


def owner_measurement_binding(value, B, binding_reference):
    """Load the shared binding validator only after authenticating its source09 bytes."""
    need(value.get("operational_measurement_binding") == binding_reference,
         "W06_OWNER_BINDING_REFERENCE")
    raw = stable(B.ROOT / OWNER_PREPARER, MAX_JSON, False)
    need(sha_bytes(raw) == value["source_sha256"].get(OWNER_PREPARER),
         "W06_OWNER_PREPARER_SOURCE")
    spec = importlib.util.spec_from_file_location("cec_w06_owner_preparer", B.ROOT / OWNER_PREPARER)
    need(spec is not None, "W06_OWNER_PREPARER_SPEC")
    preparer = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(B.ROOT / OWNER_PREPARER), "exec"), preparer.__dict__)
    try:
        binding = preparer.owner_measurement_binding(binding_reference, value["source_sha256"],
                                                       value["source_commit"])
    except preparer.Refused as error:
        code = str(error)
        raise Failure(code if re.fullmatch(r"[A-Z][A-Z0-9_]{1,79}", code)
                      else "W06_OWNER_MEASUREMENT_REFUSED") from error
    base_fields = {"schema", "state", "source_commit", "source_tree", "source_sha256", "changed_paths",
        "current_operational_tests", "requirements_promoted", "owner_authority", "parent_campaign",
        "historical_route", "historical_adoption", "historical_qualification", "failed_slot_01",
        "original_typed_authorities", "compiled_base", "operational_source_archive", "publisher",
        "operational_output", "historical_source_sha256"}
    schema = binding.get("schema") if type(binding) is dict else None
    fields = base_fields | ({"operational_source_view"} if schema == OWNER_BINDING_V2 else set())
    changed = OWNER_BINDING_CHANGED_V2 if schema == OWNER_BINDING_V2 else OWNER_BINDING_CHANGED_V1
    need(type(binding) is dict and set(binding) == fields
         and schema in {OWNER_BINDING_V1, OWNER_BINDING_V2}
         and binding.get("state") == OWNER_MEASURED_STATE
         and binding.get("source_commit") == value["source_commit"]
         and binding.get("source_sha256") == value["source_sha256"]
         and binding.get("current_operational_tests") in {
             "NOT_RUN_OWNER_STOP_TESTING", "NOT_RUN_AT_BINDING_CREATION"}
         and binding.get("requirements_promoted") == []
         and binding.get("changed_paths") == sorted(changed)
         and (schema != OWNER_BINDING_V2
              or type(binding.get("operational_source_view")) is dict
              and set(binding["operational_source_view"]) in (
                  OWNER_SOURCE_VIEW_FIELDS,
                  OWNER_SOURCE_VIEW_FIELDS | {"system_tool_origins"}))
         and binding.get("original_typed_authorities", {}).get("w06") == ORIGINAL_MEASURED_AUTHORITY,
         "W06_OWNER_BINDING_FIELDS")
    return binding


def validate_owner_measured_authority(value, plan, freezes, B, run=None, *, binding_reference):
    """Validate the source09 owner lane while retaining source08 reviews as historical evidence."""
    fields = {"schema", "state", "source_commit", "source_sha256", "build_freeze",
        "driver_freeze", "network_freeze", "roles", "qualification", "independent_review",
        "operational_measurement_binding"}
    need(type(value) is dict and set(value) == fields
         and value.get("schema") == OWNER_MEASURED_AUTHORITY
         and value.get("state") == OWNER_MEASURED_STATE
         and digest(value.get("source_commit"), 40), "W06_OWNER_AUTHORITY_SCHEMA")
    source_map = value["source_sha256"]
    need(type(source_map) is dict and set(ROLES.values()) | {OWNER_PREPARER} <= set(source_map)
         and all(type(name) is str and not Path(name).is_absolute() and ".." not in Path(name).parts
                 and digest(pin) for name, pin in source_map.items())
         and source_map == freezes["source_sha256"], "W06_OWNER_FULL_SOURCE_BINDING")
    binding = owner_measurement_binding(value, B, binding_reference)
    original_reference = binding["original_typed_authorities"]["w06"]
    original = authority_record(original_reference, B)
    need(value["qualification"] == original.get("qualification")
         and value["independent_review"] == original.get("independent_review"),
         "W06_OWNER_HISTORICAL_REVIEW_JOIN")
    historical_measured_authority(original, binding["historical_source_sha256"], B)
    for name in ("build_freeze", "driver_freeze", "network_freeze"):
        need(type(value[name]) is dict and set(value[name]) == {"path", "sha256"}
             and digest(value[name]["sha256"]), "W06_OWNER_FREEZE_REFERENCE")
    need(value["build_freeze"] == plan["input"]["build_freeze"]
         and value["driver_freeze"]["sha256"] == freezes["driver_freeze_sha256"]
         and value["network_freeze"]["sha256"] == freezes["network_freeze_sha256"],
         "W06_OWNER_FREEZE_BINDING")
    build = authority_record(value["build_freeze"], B)
    driver, driver_sources, _ = B.resolve_driver_freeze(Path(value["driver_freeze"]["path"]),
                                                        value["driver_freeze"]["sha256"])
    network = authority_record(value["network_freeze"], B)
    need(build.get("source_commit") == driver.get("git_head") == value["source_commit"]
         and build.get("source_files") == network.get("source_sha256") == source_map,
         "W06_OWNER_SOURCE_COMMIT_AND_BUILD_JOIN")
    need(type(value["roles"]) is dict and set(value["roles"]) == set(ROLES),
         "W06_OWNER_EXACT_ROLES")
    for role in set(ROLES) - {"controller_source"}:
        need(value["roles"][role] == original["roles"][role],
             "W06_OWNER_UNCHANGED_COMPILED_ROLES")
    paths = {role: image(value["roles"][role], B.ROOT, source_map, source,
        executable=role != "controller_source") for role, source in ROLES.items()}
    controller = value["roles"]["controller_source"]
    need(controller["sha256"] == source_map[SOURCE]
         and stat.S_IMODE(paths["controller_source"].stat().st_mode) == 0o400,
         "W06_OWNER_CONTROLLER_IMMUTABLE_COPY")
    driver_role_binding(value["roles"]["honest_driver"], driver, driver_sources, source_map,
                        paths["honest_driver"])
    if run is not None:
        need(run.manifest["code_commit"] == value["source_commit"],
             "W06_OWNER_RUN_SOURCE_COMMIT_JOIN")
    return paths


def validate_authority(value, plan, freezes, B, run=None, *, purpose="readiness"):
    need(purpose in ("readiness", "measured"), "W06_AUTHORITY_PURPOSE")
    measured = purpose == "measured"
    expected_schema = MEASURED_AUTHORITY if measured else AUTHORITY
    expected_state = ("REVIEWED_COMPONENT_PASS_MEASURED_EXECUTION_AUTHORIZED" if measured else
        "REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN")
    expected_scope = MEASURED_SCOPE if measured else SCOPE
    qualification_schema = ("cec-a5-w06-measured-component-qualification-v1" if measured else
        "cec-a5-w06-readiness-component-qualification-v1")
    review_schema = ("cec-a5-w06-measured-independent-review-v1" if measured else
        "cec-a5-w06-readiness-independent-review-v1")
    fields = {"schema", "state", "source_commit", "source_sha256", "build_freeze",
        "driver_freeze", "network_freeze", "roles", "qualification", "independent_review"}
    need(type(value) is dict and set(value) == fields and value["schema"] == expected_schema
         and value["state"] == expected_state
         and digest(value["source_commit"], 40), "W06_AUTHORITY_SCHEMA")
    source_map = value["source_sha256"]
    need(type(source_map) is dict and set(ROLES.values()) <= set(source_map)
         and all(type(name) is str and not Path(name).is_absolute() and ".." not in Path(name).parts
                 and digest(pin) for name, pin in source_map.items())
         and source_map == freezes["source_sha256"], "W06_FULL_SOURCE_BINDING")
    for name in ("build_freeze", "driver_freeze", "network_freeze"):
        need(type(value[name]) is dict and set(value[name]) == {"path", "sha256"}
             and digest(value[name]["sha256"]), "W06_FREEZE_REFERENCE")
    need(value["build_freeze"] == plan["input"]["build_freeze"]
         and value["driver_freeze"]["sha256"] == freezes["driver_freeze_sha256"]
         and value["network_freeze"]["sha256"] == freezes["network_freeze_sha256"],
         "W06_FREEZE_BINDING")
    build = authority_record(value["build_freeze"], B)
    driver, driver_sources, _ = B.resolve_driver_freeze(Path(value["driver_freeze"]["path"]),
                                                        value["driver_freeze"]["sha256"])
    network = authority_record(value["network_freeze"], B)
    need(build.get("source_commit") == driver.get("git_head") == value["source_commit"]
         and build.get("source_files") == network.get("source_sha256") == source_map,
         "W06_SOURCE_COMMIT_AND_BUILD_JOIN")
    need(type(value["roles"]) is dict and set(value["roles"]) == set(ROLES), "W06_EXACT_ROLES")
    paths = {role: image(value["roles"][role], B.ROOT, source_map, source,
        executable=role != "controller_source") for role, source in ROLES.items()}
    driver_role_binding(value["roles"]["honest_driver"], driver, driver_sources, source_map,
                        paths["honest_driver"])
    bindings = {key: value[key] for key in ("source_commit", "source_sha256", "build_freeze",
        "driver_freeze", "network_freeze")}
    bindings["role_sha256"] = {key: row["sha256"] for key, row in value["roles"].items()}
    qualification = authority_record(value["qualification"], B)
    qualification_fields = {"schema", "state", "scope", "commands", *bindings.keys()}
    need(type(qualification) is dict and set(qualification) == qualification_fields
         and qualification.get("schema") == qualification_schema and qualification.get("state") == "PASS"
         and qualification.get("scope") == expected_scope
         and all(qualification.get(key) == expected for key, expected in bindings.items()),
         "W06_QUALIFICATION_BINDINGS")
    B.pinned_evidence(qualification.get("commands"))
    review = authority_record(value["independent_review"], B)
    review_fields = {"schema", "state", "scope", "findings", "qualification", "review_evidence",
        *bindings.keys()}
    need(type(review) is dict and set(review) == review_fields and review.get("schema") == review_schema
         and review.get("state") == "ACCEPT" and review.get("scope") == expected_scope
         and review.get("findings") == [] and review.get("qualification") == value["qualification"]
         and all(review.get(key) == expected for key, expected in bindings.items()),
         "W06_INDEPENDENT_REVIEW_BINDINGS")
    evidence = review.get("review_evidence")
    need(type(evidence) is dict and set(evidence) == {"path", "sha256"} and digest(evidence["sha256"]),
         "W06_REVIEW_REFERENCE")
    review_path = B.canonical(Path(evidence["path"]), B.SUPPORT / "evidence")
    need(B.sha(review_path) == evidence["sha256"] and review_path.stat().st_size <= 1024**2,
         "W06_REVIEW_EVIDENCE_CHANGED")
    if run is not None:
        need(run.manifest["code_commit"] == value["source_commit"], "W06_RUN_SOURCE_COMMIT_JOIN")
    return paths


def release_barrier(B, run, purpose):
    need(purpose in ("readiness", "measured"), "W06_BARRIER_PURPOSE")
    pid = os.getpid()
    raw = Path(f"/proc/{pid}/stat").read_text()
    start_ticks = int(raw.rsplit(") ", 1)[1].split()[19])
    path = run.path / "w06.sock"
    need(path.is_absolute() and path.is_relative_to(run.path) and len(os.fsencode(path)) < 108
         and not os.path.lexists(path) and start_ticks > 0, "W06_FRESH_BARRIER")
    return {"schema": BARRIER, "socket_path": str(path), "supervisor_pid": pid,
        "supervisor_start_ticks": start_ticks,
        "supervisor_executable_sha256": B.sha(Path(f"/proc/{pid}/exe")),
        "hold_timeout_seconds": 300 if purpose == "measured" else 180}


def prepare_honest(common, lab, run, directory, value, *, kind, purpose, barrier):
    """Create the exact existing concurrent-driver plan without broadening its schemas."""
    selected = honest_workload(value, kind, allow_measured=purpose == "measured")
    measured = purpose == "measured"
    count = 60 if measured else 2
    interval = 2000 if measured else 5000
    need(barrier == release_barrier_snapshot(barrier, run, measured), "W06_BARRIER_BINDING")
    private = directory / "private"
    lab.new_directory(private)
    actions = []
    for index, action in enumerate(selected["actions"]):
        sender = run.path / "wallet-configs" / f'{action["sender"]}.json'
        recipient = run.path / "wallet-configs" / f'{action["recipient"]}.json'
        need(all(str(path.relative_to(run.path)) in run.manifest["immutable_files_sha256"]
                 for path in (sender, recipient)), "W06_UNPINNED_WALLET_CONFIG")
        stdout, stderr = private / f"address-{index}.stdout", private / f"address-{index}.stderr"
        code = common.command_record(lab, [run.binary("wallet"), "address", "--config", str(recipient)],
                                     stdout, stderr, 120)
        need(code == 0, "W06_REQUEST_ADDRESS")
        address = json.loads(stable(stdout.resolve(strict=True), 65536, True)).get("address")
        need(type(address) is str and address, "W06_REQUEST_ADDRESS")
        request = private / f"request-{index}.json"
        lab.write_new(request, lab.encoded({"address": address, "amount": 40}))
        actions.append({"sample": action["sample"], "sender_config": str(sender),
            "recipient_config": str(recipient), "request_file": str(request),
            "deadline_seconds": 120, "depends_on": None})
    reference = {"schema": "cec-wallet-end-to-end-plan-v3", "run_directory": str(run.path),
        "run_id": run.manifest["run_id"], "run_manifest_sha256": run.manifest_hash,
        "output_directory": str(directory / "driver"), "poll_interval_ms": 1000,
        "max_polls_per_action": 120, "artifact_timeout_ms": 2000, "max_exact_retries": 2,
        "drain_seconds": 120, "actions": actions}
    reference_path = private / "reference-plan.json"
    lab.write_new(reference_path, lab.encoded(reference))
    plan = {"schema": "cec-concurrent-load-plan-v3", "reference_plan_file": str(reference_path),
        "kind": kind, "measured_actions": count, "arrival_interval_ms": interval,
        "offered_interval_ms": count * interval, "drain_seconds": 120, "artifact_poll_interval_ms": 1000,
        "history_poll_interval_ms": 1000, "observer_roles": 2, "retry_rounds": 2,
        "w07_barrier": dict(barrier)}
    plan_path = private / "concurrent-plan.json"
    lab.write_new(plan_path, lab.encoded(plan))
    return plan_path, {"wrapper_sha256": sha_bytes(stable(plan_path.resolve(strict=True), 65536, True)),
        "reference_sha256": sha_bytes(stable(reference_path.resolve(strict=True), 65536, True))}


def release_barrier_snapshot(value, run, measured):
    fields = {"schema", "socket_path", "supervisor_pid", "supervisor_start_ticks",
        "supervisor_executable_sha256", "hold_timeout_seconds"}
    path = Path(value.get("socket_path", "")) if type(value) is dict else Path()
    need(type(value) is dict and set(value) == fields and value.get("schema") == BARRIER
         and path.is_absolute() and path == run.path / "w06.sock" and len(os.fsencode(path)) < 108
         and type(value.get("supervisor_pid")) is int and value["supervisor_pid"] > 1
         and type(value.get("supervisor_start_ticks")) is int and value["supervisor_start_ticks"] > 0
         and digest(value.get("supervisor_executable_sha256"))
         and value.get("hold_timeout_seconds") == (300 if measured else 180), "W06_BARRIER_PLAN")
    return value


def generate_proof(S, B, lab, run, directory, paths, authority_value):
    generated_path = run.path / "generated-public.json"
    need(run.manifest["immutable_files_sha256"].get("generated-public.json") == B.sha(generated_path),
         "W06_GENERATED_PUBLIC_CHANGED")
    generated = B.read_json(generated_path, private=True)
    proof_dir = directory / "private" / "w06"
    lab.new_directory(proof_dir)
    payment, report = proof_dir / "malformed-payment.bin", proof_dir / "malformed-proof.json"
    role = authority_value["roles"]["proof_generator"]
    argv = [str(paths["proof_generator"]), "--network-id-hex", generated["network_id_hex"],
        "--config-hash-hex", generated["config_hash_hex"], "--profile-id-hex", generated["profile_id_hex"],
        "--accepted-root-hex", generated["genesis_root_hex"], "--fee-atomic", "1",
        "--output", str(payment), "--report", str(report)]
    S.command("w06-genuine-malformed-proof", argv, role["sha256"], S.remaining(180), 65536, workers=2)
    value = document(report.resolve(strict=True), 65536, True)
    need(value == {"schema": "cec-a4-malformed-proof-v1", "status": "PASS",
        "classification": "INVALID_PROOF", "payment_bytes": payment.stat().st_size,
        "payment_sha256": B.sha(payment), "network_id_hex": generated["network_id_hex"],
        "config_hash_hex": generated["config_hash_hex"], "profile_id_hex": generated["profile_id_hex"],
        "accepted_root_hex": generated["genesis_root_hex"], "fee_atomic": 1,
        "private_material_persisted": False}, "W06_PROOF_BINDING")
    return generated, payment, report


class W06DriverExecution:
    """Closed supervisor hook; JSON cannot supply an executable or namespace."""
    def __init__(self, *, S, B, common, lab, run, held, directory, workload_value,
                 authority_value, paths, generated, payment, proof_report, plan_hash,
                 purpose, kind, barrier):
        workload(workload_value, allow_measured=purpose == "measured")
        honest_workload(workload_value, kind, allow_measured=purpose == "measured")
        self.S, self.B, self.common, self.lab, self.run, self.held = S, B, common, lab, run, held
        self.directory, self.authority, self.paths = Path(directory), authority_value, paths
        self.generated, self.payment, self.proof_report = generated, Path(payment), Path(proof_report)
        self.plan_hash, self.purpose, self.kind, self.barrier = plan_hash, purpose, kind, barrier
        self.measured = purpose == "measured"
        self.count, self.honest_count = ((160, 60) if self.measured else (16, 2))
        self.duration_ms, self.interval_ms = ((100_000, 2_000) if self.measured else (10_000, 5_000))
        self.launch = self.helper_plan = self.output = None
        self.context = self.helper = self.stdout = self.stderr = None
        self.stdout_handle = self.stderr_handle = None
        self.driver = None
        self.marker_observed_ns = self.marker_lower_ns = self.marker_elapsed_ns = None
        self.release_start_ns = None
        self.ready_sha256 = self.setup_sha256 = None
        self.finished = self.cancelled = False

    def configure_live(self, *, route_plan, launch, target="v001", sender="v003"):
        need(self.launch is None and target == "v001" and sender == "v003", "W06_LIVE_CONFIGURATION")
        context = route_plan.get("context") if type(route_plan) is dict else None
        need(type(context) is dict and context.get("run_id") == self.run.manifest["run_id"]
             and context.get("manifest_sha256") == self.run.manifest_hash
             and context.get("mode") == self.run.manifest["mode"]
             and context.get("generated_public_sha256") == self.B.sha(self.run.path / "generated-public.json"),
             "W06_ROUTE_CONTEXT")
        roster = {row["operator_id"]: row for row in route_plan.get("roster", [])}
        participants = {row["role"]: row for row in route_plan.get("participants", [])}
        routes = [row for row in route_plan.get("routes", []) if row == {**row}
            and row.get("direction") == "ingress" and row.get("namespace") == target
            and row.get("service") == "cec_peer" and row.get("target_operator") == target]
        need(set(roster) == {"v000", "v001", "v002", "v003"} and len(routes) == 1
             and participants.get(target, {}).get("address") == routes[0]["listen"].rsplit(":", 1)[0],
             "W06_ROUTE_TARGET")
        listen, port = routes[0]["listen"].rsplit(":", 1)
        need(re.fullmatch(r"172\.28\.99\.[2-5]", listen) and port.isdigit() and 1 <= int(port) <= 65535,
             "W06_ROUTE_TARGET")
        target_row, sender_row = roster[target], roster[sender]
        need(type(getattr(launch, "target", None)) is dict and launch.target.get("net", 0) > 0
             and launch.target.get("user", 0) > 0 and launch.parent_namespaces.get("net", 0) > 0
             and launch.target["net"] != launch.parent_namespaces["net"], "W06_RETAINED_NAMESPACE")
        transport = self.run.path / "validators" / sender / "transport-key.bin"
        relative = str(transport.relative_to(self.run.path))
        need(relative == f"validators/{sender}/transport-key.bin"
             and 1 <= len(stable(transport.resolve(strict=True), 4096, True)) <= 4096,
             "W06_TRANSPORT_KEY_PIN")
        self.output = self.directory / "private" / "w06" / "pressure-result.json"
        plan = {"schema": MEASURED_PLAN if self.measured else PLAN,
            "run_id": self.run.manifest["run_id"], "role": "n02-test-only-raw-transport",
            "sender_peer_id": sender_row["cec_peer_id"], "target_peer_id": target_row["cec_peer_id"],
            "target": {"scope": "isolated_cec_lab_v1", "address": f"/ip4/{listen}/tcp/{port}",
                "expected_netns_inode": launch.target["net"], "expected_userns_inode": launch.target["user"],
                "host_netns_inode": os.stat("/proc/1/ns/net").st_ino,
                "host_userns_inode": os.stat("/proc/1/ns/user").st_ino},
            "context": {"network_hex": self.generated["network_id_hex"],
                "config_hex": self.generated["config_hash_hex"], "profile_hex": self.generated["profile_id_hex"]},
            "max_frame": 65536, "named_cases": list(CASES), "request_timeout_ms": 500,
            "overall_deadline_ms": 180_000 if self.measured else 30_000,
            "drain_timeout_ms": 5000, "incomplete_prefix": {"count": 4, "hold_ms": 500, "rounds": 4},
            "invalid_proof": {"path": str(self.payment), "sha256": self.B.sha(self.payment),
                "accepted_root_hex": self.generated["genesis_root_hex"], "fee_atomic": 1,
                "attempts": self.count, "max_inflight": 4},
            "w06": {"mode": self.run.manifest["mode"], "seed": 20_260_930,
                "offered_duration_ms": self.duration_ms, "max_malformed_outstanding": 4,
                "engine_rpc_address": target_row["native_rpc"], "engine_node_id": target_row["engine_node_id"],
                "chain_id": self.generated["chain_id"],
                "categories": {name: self.count for name in CATEGORIES}}}
        self.helper_plan = self.directory / "private" / "w06" / "pressure-plan.json"
        self.lab.write_new(self.helper_plan, self.lab.encoded(plan))
        self.helper_plan_pin = self.B.sha(self.helper_plan)
        self.transport, self.launch = transport, launch
        return {"status": "READY", "helper_plan_sha256": self.helper_plan_pin}

    def before_driver(self):
        need(self.launch is not None and not self.cancelled and not self.finished, "W06_NOT_CONFIGURED")
        self.held.assert_held(self.run)
        need(self.B.sha(self.helper_plan) == self.helper_plan_pin
             and self.B.sha(self.payment) == document(self.proof_report, 65536, True)["payment_sha256"],
             "W06_PRESTART_BINDING")
        return {"status": "READY"}

    def _wait_ready(self, deadline_ns):
        path = self.directory / "driver" / "warmup-terminal.json"
        while time.monotonic_ns() < deadline_ns:
            self.held.assert_held(self.run)
            try:
                value = document(path.resolve(strict=True), 4 * 1024**2, True)
                prepared = self.honest_count if self.kind == "consensus_only" else 0
                need(value.get("schema") == "cec-w06-driver-ready-v1" and value.get("state") == "HELD"
                     and value.get("run_id") == self.run.manifest["run_id"]
                     and value.get("run_manifest_sha256") == self.run.manifest_hash
                     and value.get("concurrent_plan_sha256") == self.plan_hash
                     and value.get("kind") == self.kind and value.get("mode") == self.run.manifest["mode"]
                     and value.get("warmup_outcome") == "PASS" and value.get("prepared_count") == prepared
                     and value.get("measured_admissions") == 0 and type(value.get("driver")) is dict
                     and type(value.get("clock_bridge")) is dict, "W06_HELD_READY")
                return value, self.B.sha(path)
            except (FileNotFoundError, json.JSONDecodeError):
                pass
            time.sleep(0.005)
        raise Failure("W06_WARMUP_DEADLINE")

    def _wait_marker(self, deadline_ns):
        pattern = re.compile(rb"W06_PRESSURE_STARTED seed=20260930 elapsed_ns=([0-9]+)$")
        while time.monotonic_ns() < deadline_ns:
            self.held.assert_held(self.run)
            raw = self.stdout.read_bytes()
            need(len(raw) <= 65536, "W06_HELPER_STDOUT_BOUND")
            matches = [pattern.fullmatch(line) for line in raw.splitlines()]
            matches = [match for match in matches if match is not None]
            if matches:
                need(len(matches) == 1, "W06_PRESSURE_MARKER")
                return time.monotonic_ns(), int(matches[0].group(1))
            need(self._helper_exit_code() is None, "W06_HELPER_EARLY_EXIT")
            time.sleep(0.002)
        raise Failure("W06_PRESSURE_START_DEADLINE")

    def _release_driver(self, ready, ready_sha):
        path = Path(self.barrier["socket_path"])
        info = path.lstat()
        need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o600, "W06_BARRIER_SOCKET")
        stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            stream.settimeout(5)
            stream.connect(str(path))
            peer = struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            driver = ready["driver"]
            need(peer == (driver.get("pid"), driver.get("uid"), os.getegid()), "W06_BARRIER_PEER")
            raw = bytearray()
            while b"\n" not in raw:
                block = stream.recv(4097 - len(raw))
                need(block and len(raw) + len(block) <= 4096, "W06_READY_NOTICE_BOUND")
                raw.extend(block)
            need(raw.endswith(b"\n") and raw.count(b"\n") == 1
                 and json.loads(raw) == {"schema": "cec-w06-driver-ready-notice-v1",
                    "ready_sha256": ready_sha}, "W06_READY_NOTICE")
            need(self.B.sha(self.directory / "driver" / "warmup-terminal.json") == ready_sha,
                 "W06_READY_CHANGED")
            self.release_start_ns = time.monotonic_ns() + 100_000_000
            command = {"schema": BARRIER, "command": "release", "ready_sha256": ready_sha,
                "start_monotonic_ns": self.release_start_ns}
            stream.sendall(encoded(command))
            stream.shutdown(socket.SHUT_WR)
        finally:
            stream.close()

    def retain_driver(self, child, process, started_ns):
        need(self.driver is None and child.returncode is None and process.get("pid") == child.pid
             and type(started_ns) is int, "W06_DRIVER_IDENTITY")
        self.driver = child
        ready, ready_sha = self._wait_ready(min(self.S.PLAN["work_deadline_ns"],
            time.monotonic_ns() + (300 if self.measured else 180) * NS))
        self.ready_sha256 = ready_sha
        self.setup_sha256 = self.B.sha(self.directory / "driver" / "setup" / "trace.json")
        self.stdout = self.directory / "private" / "w06" / "helper.stdout"
        self.stderr = self.directory / "private" / "w06" / "helper.stderr"
        self.stdout_handle, self.stderr_handle = self.stdout.open("xb"), self.stderr.open("xb")
        argv = [str(self.paths["malformed_helper"]), "--plan", str(self.helper_plan),
            "--plan-sha256", self.helper_plan_pin, "--transport-key", str(self.transport),
            "--output", str(self.output)]
        self.marker_lower_ns = time.monotonic_ns()
        self.context = self.launch.owned_child(self.common, argv, self.stdout_handle, self.stderr_handle,
            deadline_ns=min(self.S.PLAN["work_deadline_ns"],
                time.monotonic_ns() + (300 if self.measured else 180) * NS))
        try:
            self.helper = self.context.__enter__()
            if getattr(self.run, "accounting", None) is not None:
                self.run.accounting.tag(self.helper, "driver")
            self.marker_observed_ns, self.marker_elapsed_ns = self._wait_marker(time.monotonic_ns() + 5 * NS)
            self._release_driver(ready, ready_sha)
        except BaseException:
            self.cancel()
            raise

    def _close_helper(self):
        primary = None
        if self.context is not None:
            context, self.context = self.context, None
            try:
                context.__exit__(None, None, None)
            except BaseException as error:
                primary = error
        for name in ("stdout_handle", "stderr_handle"):
            stream, setattr_target = getattr(self, name), name
            setattr(self, setattr_target, None)
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except BaseException as error:
                if primary is None:
                    primary = error
        if primary is not None:
            raise primary

    def _helper_exit_code(self):
        """Inspect a retained child without reaping its PID/session leader."""
        need(self.helper is not None and type(getattr(self.helper, "pid", None)) is int,
             "W06_HELPER_IDENTITY")
        try:
            state = os.waitid(os.P_PID, self.helper.pid,
                os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError as error:
            raise Failure("W06_HELPER_OWNERSHIP") from error
        if state is None:
            return None
        return state.si_status if state.si_code == os.CLD_EXITED else -state.si_status

    def _wait_helper_terminal(self):
        need(self.helper is not None and self.marker_lower_ns is not None, "W06_HELPER_IDENTITY")
        deadline_ns = min(self.S.PLAN["work_deadline_ns"], self.marker_lower_ns
            + (190 if self.measured else 40) * NS)
        while time.monotonic_ns() < deadline_ns:
            self.held.assert_held(self.run)
            code = self._helper_exit_code()
            if code is not None:
                need(code == 0, "W06_HELPER_EXIT")
                return
            time.sleep(0.01)
        raise Failure("W06_HELPER_TERMINAL_DEADLINE")

    def resource_children(self):
        if self.helper is None or self._helper_exit_code() is not None:
            return []
        return [self.helper]

    def _submit_brackets(self, trace, pressure_last_offer_lower):
        bridge = trace["clock_bridge"]
        brackets = []
        for index, action in enumerate(trace["actions"], 1):
            attempts = action.get("http")
            need(type(attempts) is dict, "W06_HONEST_NETWORK_MILESTONE")
            if not attempts:
                need(self.measured, "W06_HONEST_NETWORK_MILESTONE")
                continue
            started = [row.get("started_ns") for row in attempts.values() if type(row) is dict]
            need(started and all(type(value) is int and value >= 0 for value in started),
                 "W06_HONEST_NETWORK_MILESTONE")
            relative = min(started)
            delta = relative - bridge["rust_relative_marker_ns"]
            need(delta >= 0, "W06_HONEST_NETWORK_CLOCK")
            lower = bridge["monotonic_before_ns"] + delta
            upper = bridge["monotonic_after_ns"] + delta
            brackets.append({"action": index, "lower_ns": lower, "upper_ns": upper,
                "inside_pressure": self.marker_observed_ns <= lower
                    and upper <= pressure_last_offer_lower})
        need(len(brackets) >= 2 and sum(row["inside_pressure"] for row in brackets) >= 2
             and (self.measured or len(brackets) == self.honest_count
                  and all(row["inside_pressure"] for row in brackets)),
             "W06_ACTUAL_NETWORK_OVERLAP")
        return brackets

    def after_driver(self, child, started_ns, finished_ns):
        need(child is self.driver and child.returncode == 0 and type(started_ns) is int
             and started_ns <= finished_ns and self.helper is not None, "W06_DRIVER_TERMINAL")
        self._wait_helper_terminal()
        self._close_helper()
        need(self.stderr.stat().st_size == 0 and self.stdout.stat().st_size <= 65536,
             "W06_HELPER_LOGS")
        report = document(self.output.resolve(strict=True), 8 * 1024**2, True)
        validate_helper_report(report, mode=self.run.manifest["mode"], purpose=self.purpose,
            plan_sha256=self.helper_plan_pin, run_id=self.run.manifest["run_id"])
        outcomes = report.get("outcomes")
        last_offer = max(row["sender_offer_elapsed_ns"] for row in outcomes)
        need(type(last_offer) is int and last_offer >= self.marker_elapsed_ns, "W06_PRESSURE_CLOCK")
        pressure_last_offer_lower = self.marker_lower_ns + last_offer
        trace = document((self.directory / "driver" / "trace.json").resolve(strict=True), MAX_JSON, True)
        bridge = trace.get("clock_bridge")
        need(trace.get("schema") == "cec-concurrent-load-trace-v3" and trace.get("state") == "PASS"
             and trace.get("kind") == self.kind and trace.get("bounds", {}).get("measured_actions") == self.honest_count
             and trace.get("bounds", {}).get("spacing_ns") == self.interval_ms * 1_000_000
             and type(bridge) is dict and self.marker_lower_ns <= self.marker_observed_ns <= self.release_start_ns,
             "W06_HONEST_TRACE")
        brackets = self._submit_brackets(trace, pressure_last_offer_lower)
        completed = sum(action.get("outcome") == "PASS" for action in trace["actions"])
        not_dispatched = sum(not action.get("http") for action in trace["actions"])
        submitted_unresolved = self.honest_count - completed - not_dispatched
        need(0 <= submitted_unresolved <= self.honest_count
             and (self.measured or (completed, submitted_unresolved, not_dispatched) == (2, 0, 0)),
             "W06_HONEST_CENSUS")
        self.live = {"helper_report_sha256": self.B.sha(self.output),
            "pressure_marker_lower_ns": self.marker_lower_ns,
            "pressure_marker_observed_ns": self.marker_observed_ns,
            "pressure_last_offer_lower_ns": pressure_last_offer_lower,
            "honest_submit_started_brackets": brackets,
            "honest_census": {"completed_actions": completed,
                "submitted_unresolved_actions": submitted_unresolved,
                "not_dispatched_actions": not_dispatched},
            "honest_trace_sha256": self.B.sha(self.directory / "driver" / "trace.json")}
        self.finished = True
        return {"status": "COMPLETE"}

    def cancel(self):
        if self.cancelled:
            return
        self.cancelled = True
        if self.context is not None:
            self._close_helper()

    def after_stopped(self, replay, driver_result):
        need(self.finished and not self.cancelled and type(replay) is dict
             and replay.get("status") == "PASS" and replay.get("validators") == 4
             and replay.get("verified", {}).get("status") == "VERIFIED_SIGNED_FULL_REPLAY",
             "W06_SIGNED_REPLAY")
        validate_honest_driver_result(driver_result, measured_actions=self.honest_count,
            completed_actions=self.live["honest_census"]["completed_actions"],
            setup_sha256=self.setup_sha256, ready_sha256=self.ready_sha256,
            trace_sha256=self.live["honest_trace_sha256"])
        need(self.measured or driver_result["all_measured_complete"] is True,
             "W06_HONEST_FINALITY")
        mode = self.run.manifest["mode"]
        proof_entrypoint = ("production_cec_noise_tcp_yamux_fixed_request_type_1" if mode == "cec"
            else "native_comet_broadcast_tx_sync_check_tx")
        proof_classification = ("exact_fixed_response_type_10_invalid_proof" if mode == "cec"
            else "generator_native_crypto_invalid_proof_and_check_tx_code_1")
        result = {"schema": MEASURED_RESULT if self.measured else RESULT, "state": "PASS",
            "purpose": MEASURED_SCOPE if self.measured else SCOPE, "case": "W06", "mode": mode,
            "kind": self.kind, "run_id": self.run.manifest["run_id"],
            "manifest_sha256": self.run.manifest_hash,
            "population": ("w06-successor-measured-v1-fresh-population" if self.measured else
                "w06-successor-readiness-v1"),
            "honest": {"warmup_actions": 1, "measured_actions": self.honest_count,
                "scheduled_offsets_ms": list(range(0, self.honest_count * self.interval_ms, self.interval_ms)),
                "max_outstanding": 2,
                **({**self.live["honest_census"], "completed_actions_independently_finalized": True}
                   if self.measured else {"actual_independent_finality": True}),
                "driver_trace_sha256": self.live["honest_trace_sha256"]},
            "malformed": {"planned": self.count * 4, "offered": self.count * 4,
                "written": self.count * 4, "categories": {name: self.count for name in CATEGORIES},
                "max_outstanding": 4, "offered_duration_ms": self.duration_ms,
                "helper_report_sha256": self.live["helper_report_sha256"],
                "proof_entrypoint": proof_entrypoint, "proof_classification": proof_classification,
                "framing_entrypoint": "production_cec_noise_tcp_yamux_fixed_request_transport"},
            "timing": {key: self.live[key] for key in ("pressure_marker_lower_ns",
                "pressure_marker_observed_ns", "pressure_last_offer_lower_ns",
                "honest_submit_started_brackets")},
            "replay": {"height": replay["height"], "status": "VERIFIED_SIGNED_FULL_REPLAY"},
            "source": {"authority_sha256": sha_bytes(encoded(self.authority)),
                "proof_report_sha256": self.B.sha(self.proof_report),
                "helper_plan_sha256": self.helper_plan_pin, "honest_plan_sha256": self.plan_hash},
            "architecture": ("CEC production fixed-request proof rejection plus CEC transport framing pressure"
                if mode == "cec" else
                "BFT-control native CheckTx proof rejection plus comparable CEC transport framing pressure")
                + "; " + TAIL_SAMPLING_SCOPE}
        validate_result(result, purpose=self.purpose)
        path = self.directory / "w06-result.json"
        self.lab.write_new(path, self.lab.encoded(result))
        return result

def prepare(*, S, B, common, lab, run, held, directory, workload_value, freezes, authority_value,
            purpose="readiness", kind="consensus_only", operational_binding_reference=None):
    need(purpose in ("readiness", "measured"), "W06_PREPARE_PURPOSE")
    workload(workload_value, allow_measured=purpose == "measured")
    honest_workload(workload_value, kind, allow_measured=purpose == "measured")
    if authority_value.get("schema") == OWNER_MEASURED_AUTHORITY:
        need(purpose == "measured" and operational_binding_reference is not None,
             "W06_OWNER_PREPARE_BINDING")
        paths = validate_owner_measured_authority(authority_value, S.PLAN, freezes, B, run,
            binding_reference=operational_binding_reference)
    else:
        need(operational_binding_reference is None, "W06_UNEXPECTED_OWNER_BINDING")
        paths = validate_authority(authority_value, S.PLAN, freezes, B, run, purpose=purpose)
    barrier = release_barrier(B, run, purpose)
    plan, hashes = prepare_honest(common, lab, run, Path(directory), workload_value,
        kind=kind, purpose=purpose, barrier=barrier)
    generated, payment, proof_report = generate_proof(S, B, lab, run, Path(directory), paths, authority_value)
    execution = W06DriverExecution(S=S, B=B, common=common, lab=lab, run=run, held=held,
        directory=directory, workload_value=workload_value, authority_value=authority_value,
        paths=paths, generated=generated, payment=payment, proof_report=proof_report,
        plan_hash=hashes["wrapper_sha256"], purpose=purpose, kind=kind, barrier=barrier)
    hashes.update({"malformed_payment_sha256": B.sha(payment), "proof_report_sha256": B.sha(proof_report)})
    return plan, hashes, paths["honest_driver"], execution
