#!/usr/bin/env python3
"""Finite NSR API admission pressure, with private evidence and explicit scopes.

Importing this module never starts processes, creates state, or contacts a node.
The NSR owner owns fresh identities, honest dispatch, native lifecycle and final
acceptance. This adapter does not reuse Source21 authority or unlock inputs.
HTTP cases exercise production API admission, not libp2p frame decoding.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import threading
import time

SCHEMA = "cec-nsr-reliability-plan-v1"
CASES = ("malformed_json", "duplicate_key", "unsupported_operation",
         "oversized_declaration", "truncated_body", "slow_header",
         "invalid_authorization", "invalid_proof")
REJECTION_CODES = frozenset(("MALFORMED", "INVALID_AUTHORIZATION", "INVALID_PROOF"))
PRESSURE_CODES = frozenset(("BUSY", "UNAVAILABLE", "NOT_READY"))
MAX_PAYMENT_BYTES = 10000  # unchanged individual-payment envelope
MAX_REQUEST_BYTES = 16384
MAX_RESPONSE_BYTES = 32768
NS = 10**9


class Failure(Exception):
    """Fixed secret-safe stage codes; never contain responses or private bytes."""


def need(value, code):
    if not value:
        raise Failure(code)


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode()


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "NSR_RELIABILITY_DUPLICATE_JSON")
        result[key] = value
    return result


def document(raw):
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: need(False, "NSR_RELIABILITY_JSON_NUMBER"))
    except Failure:
        raise
    except Exception:
        raise Failure("NSR_RELIABILITY_JSON") from None


def default_plan(api_body_limit_bytes=2*65536+1024):
    return dict(schema=SCHEMA, target_indices=[0, 1], cases=list(CASES),
                rounds=8, workers=4, wave_interval_ms=250,
                request_timeout_ms=2000, slow_hold_ms=500,
                phase_seconds=90, drain_seconds=35,
                max_sent_bytes=8*1024**2, max_request_bytes=MAX_REQUEST_BYTES,
                api_body_limit_bytes=api_body_limit_bytes)


def validate_plan(plan):
    fields = set(default_plan())
    need(type(plan) is dict and set(plan) == fields and plan["schema"] == SCHEMA,
         "NSR_RELIABILITY_PLAN_SCHEMA")
    targets, cases = plan["target_indices"], plan["cases"]
    need(type(targets) is list and 1 <= len(targets) <= 9
         and all(integer(x, 0, 8) for x in targets)
         and targets == sorted(set(targets)), "NSR_RELIABILITY_TARGETS")
    need(type(cases) is list and cases and len(cases) <= len(CASES)
         and all(type(x) is str and x in CASES for x in cases)
         and len(set(cases)) == len(cases), "NSR_RELIABILITY_CASES")
    bounds = {"rounds": (1, 128), "workers": (1, 16),
              "wave_interval_ms": (0, 10000), "request_timeout_ms": (100, 5000),
              "slow_hold_ms": (1, 2000), "phase_seconds": (1, 600),
              "drain_seconds": (1, 60), "max_sent_bytes": (1024, 64*1024**2),
              "max_request_bytes": (1024, MAX_REQUEST_BYTES),
              "api_body_limit_bytes": (1024, 1024**2)}
    need(all(integer(plan[key], *bound) for key, bound in bounds.items()),
         "NSR_RELIABILITY_PLAN_BOUND")
    need(plan["slow_hold_ms"] < plan["request_timeout_ms"],
         "NSR_RELIABILITY_SLOW_BOUND")
    count = plan["rounds"]*len(cases)
    need(count <= 1024 and count*plan["max_request_bytes"] <= plan["max_sent_bytes"],
         "NSR_RELIABILITY_AGGREGATE_BYTES")
    # All queued tasks are one finite wave; no executor-wide unbounded queue.
    waves_ms = plan["rounds"]*((len(cases)+plan["workers"]-1)//plan["workers"]
                              *plan["request_timeout_ms"] + plan["wave_interval_ms"])
    need(waves_ms <= plan["phase_seconds"]*1000, "NSR_RELIABILITY_PHASE_BOUND")
    return {"planned_attempts": count, "max_active_connections": plan["workers"],
            "max_queued_actions": max(0, len(cases)-plan["workers"]),
            "max_retained_response_bytes": plan["workers"]*MAX_RESPONSE_BYTES,
            "max_planned_request_bytes": count*plan["max_request_bytes"]}


def address(value):
    match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", value) if type(value) is str else None
    need(match is not None and int(match[1]) <= 65535, "NSR_RELIABILITY_LOOPBACK")
    return ("127.0.0.1", int(match[1]))


def admission_contract(run):
    """Bind the actual current server formula to immutable runtime inputs."""
    def pinned(relative):
        need(type(relative) is str and not Path(relative).is_absolute()
             and ".." not in Path(relative).parts, "NSR_RELIABILITY_RUNTIME_PATH")
        path = Path(run.path)/relative
        need(path.resolve(strict=True) == path and path.stat().st_size <= 1024**2,
             "NSR_RELIABILITY_RUNTIME_BOUND")
        raw = path.read_bytes()
        need(run.manifest.get("immutable_files_sha256", {}).get(relative)
             == hashlib.sha256(raw).hexdigest(), "NSR_RELIABILITY_RUNTIME_INPUT_PIN")
        return document(raw)
    descriptor = pinned("network-descriptor.json")
    frame = descriptor.get("consensus_limits", {}).get("max_frame_bytes")
    need(integer(frame, 1, 1048576), "NSR_RELIABILITY_ACTUAL_FRAME_BOUND")
    body = 2*frame+1024  # crates/cec-node/src/runtime.rs production serve budget
    need(body <= 1024**2, "NSR_RELIABILITY_ACTUAL_BODY_BOUND")
    nodes = []
    for row in run.manifest["validators"]:
        config = pinned(row["node_config"])
        need(config.get("schema") == "cec-node-config-v1"
             and config.get("api_address") == row["api_address"]
             and config.get("config_hash_hex") == run.manifest["config_hash_hex"]
             and integer(config.get("max_pending"), 1, 4096),
             "NSR_RELIABILITY_RUNTIME_CONFIG")
        nodes.append(dict(operator_id=row["operator_id"],
                          max_connections=min(config["max_pending"], 32)))
    return dict(max_frame_bytes=frame, api_body_limit_bytes=body,
                production_body_formula="2 * descriptor.max_frame_bytes + 1024", nodes=nodes)


def transaction_id(payment):
    # cec-core wire::hash("TX-ID", &[payment]), explicitly length framed.
    tag = b"TX-ID"
    return hashlib.sha256(b"CEC\0"+struct.pack("<H", len(tag))+tag
                          +struct.pack("<H", 1)+struct.pack("<Q", len(payment))+payment).hexdigest()


def payment_body(payment):
    return encoded({"operation": "submit_payment",
                    "payment_b64": base64.b64encode(payment).decode("ascii")})


def prepare_cases(plan, honest_payment, invalid_proof=None):
    validate_plan(plan)
    need(type(honest_payment) is bytes and 193 <= len(honest_payment) <= MAX_PAYMENT_BYTES,
         "NSR_RELIABILITY_HONEST_BYTES")
    auth = bytearray(honest_payment)
    auth[-1] ^= 1  # exact body retained; corrupt binding authorization only
    rejected = {"invalid_authorization": transaction_id(bytes(auth))}
    bodies = {"malformed_json": b"{", "duplicate_key": b'{"operation":"get_health","operation":"get_health"}',
              "unsupported_operation": b'{"operation":"nsr_invalid_operation"}',
              "invalid_authorization": payment_body(bytes(auth))}
    if "invalid_proof" in plan["cases"]:
        need(type(invalid_proof) is dict and set(invalid_proof) == {"payment", "report", "qualified_role"},
             "NSR_RELIABILITY_PROOF_INPUT")
        payment, report, role = (invalid_proof[k] for k in ("payment", "report", "qualified_role"))
        need(type(payment) is bytes and len(payment) == len(honest_payment)
             and type(report) is dict and type(role) is dict
             and set(role) == {"sha256", "source_sha256", "bundle_id"}
             and all(type(v) is str and re.fullmatch("[0-9a-f]{64}", v) for v in role.values()),
             "NSR_RELIABILITY_PROOF_ROLE")
        need(report.get("schema") == "cec-a4-malformed-proof-v1"
             and report.get("status") == "PASS" and report.get("classification") == "INVALID_PROOF"
             and report.get("payment_sha256") == hashlib.sha256(payment).hexdigest()
             and report.get("payment_bytes") == len(payment)
             and report.get("private_material_persisted") is False,
             "NSR_RELIABILITY_PROOF_REPORT")
        # Bind the entire production CEC header (version, profile, network,
        # configuration, flags and fee), plus the eligible anchor in the body.
        need(payment[:115] == honest_payment[:115]
             and payment[124:156] == honest_payment[124:156]
             and report.get("accepted_root_hex") == payment[124:156].hex(),
             "NSR_RELIABILITY_PROOF_CONTEXT")
        bodies["invalid_proof"] = payment_body(payment)
        rejected["invalid_proof"] = transaction_id(payment)
    need(all(len(b) + 256 <= plan["max_request_bytes"] for b in bodies.values()),
         "NSR_RELIABILITY_REQUEST_BOUND")
    return bodies, rejected


def packet(case, bodies, plan):
    body = bodies.get(case, b"")
    declared = len(body)
    suffix, half_close = b"", False
    if case == "oversized_declaration":
        declared = plan["api_body_limit_bytes"] + 1
        half_close = True
    elif case == "truncated_body":
        declared, body, half_close = 128, b'{"operation":', True
    elif case == "slow_header":
        return b"POST /v0 HTTP/1.1\r\nHost: 127.0.0.1\r\n", b"\r\n", True
    head = ("POST /v0 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            "Connection: close\r\nContent-Length: %d\r\n\r\n" % declared).encode("ascii")
    return head+body, suffix, half_close


def response_class(raw):
    if not raw:
        return {"classification": "CONNECTION_CLOSED", "processed": None}
    try:
        head, body = raw.split(b"\r\n\r\n", 1)
        status = int(head.split(b"\r\n", 1)[0].split(b" ")[1])
        # Hyper json_response uses Content-Length, never infer processing from
        # a truncated response or chunked framing not understood here.
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            key, value = line.split(b":", 1)
            key = key.strip().lower()
            if key in headers:
                return {"classification": "RESPONSE_UNPARSED", "processed": None}
            headers[key] = value.strip()
        if b"transfer-encoding" in headers or int(headers.get(b"content-length", b"-1")) != len(body):
            return {"classification": "RESPONSE_UNPARSED", "processed": None}
        value = document(body)
        if set(value) == {"ok", "code", "data"} and value["ok"] is False and value["data"] is None:
            code = value["code"]
            if code in REJECTION_CODES:
                return {"classification": code, "processed": True, "http_status": status}
            if code in PRESSURE_CODES:
                return {"classification": code, "processed": True, "http_status": status}
        if type(value) is dict and value.get("ok") is True:
            return {"classification": "UNEXPECTED_ACCEPTANCE", "processed": True, "http_status": status}
    except Exception:
        pass
    return {"classification": "RESPONSE_UNPARSED", "processed": None}


def inject(target, case, bodies, plan, deadline_ns, started, active, transport=None):
    first, suffix, half_close = packet(case, bodies, plan)
    row = {"case": case, "attempted": False, "connected": False,
           "sent_bytes": 0, "received_bytes": 0, "processed": None,
           "classification": "NOT_DISPATCHED", "start_ns": time.monotonic_ns()}
    if row["start_ns"] >= deadline_ns:
        return row
    with active["lock"]:
        active["current"] += 1
        active["peak"] = max(active["peak"], active["current"])
    sock = None
    try:
        row["attempted"] = True
        timeout = min(plan["request_timeout_ms"]/1000,
                      max(0.001, (deadline_ns-time.monotonic_ns())/NS))
        sock = (transport or socket.create_connection)(target, timeout=timeout)
        row["connected"] = True
        sock.settimeout(timeout)
        # Count actual successfully written bytes even on interrupted sends.
        view = memoryview(first)
        while view:
            count = sock.send(view)
            need(count > 0, "NSR_RELIABILITY_SOCKET_WRITE")
            row["sent_bytes"] += count
            view = view[count:]
        row["first_written_ns"] = time.monotonic_ns()
        if started is not None:
            started.set()
        if case == "slow_header":
            time.sleep(min(plan["slow_hold_ms"]/1000,
                           max(0, (deadline_ns-time.monotonic_ns())/NS)))
        if suffix:
            count = sock.send(suffix)
            row["sent_bytes"] += count
            need(count == len(suffix), "NSR_RELIABILITY_SOCKET_WRITE")
        if half_close:
            sock.shutdown(socket.SHUT_WR)
        response = bytearray()
        while len(response) <= MAX_RESPONSE_BYTES:
            sock.settimeout(min(timeout, max(0.001, (deadline_ns-time.monotonic_ns())/NS)))
            block = sock.recv(min(4096, MAX_RESPONSE_BYTES+1-len(response)))
            if not block:
                break
            response.extend(block)
        row["received_bytes"] = len(response)
        if len(response) > MAX_RESPONSE_BYTES:
            row.update(classification="RESPONSE_BOUND", processed=None)
        else:
            row.update(response_class(bytes(response)))
    except (TimeoutError, socket.timeout):
        row.update(classification="TIMEOUT", processed=None)
    except (OSError, Failure):
        row.update(classification="TRANSPORT_FAILURE", processed=None)
    except Exception:
        row.update(classification="ATTACKER_INTERNAL_ERROR", processed=None)
    finally:
        if sock is not None:
            sock.close()
        row["finish_ns"] = time.monotonic_ns()
        with active["lock"]:
            active["current"] -= 1
    return row


def write_private(path, value):
    path = Path(path)
    need(path.parent.is_dir() and path.parent.resolve() == path.parent
         and not path.exists(), "NSR_RELIABILITY_EVIDENCE_PATH")
    raw = encoded(value)
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return hashlib.sha256(raw).hexdigest()


def run_phase(lab, run, plan, prepared_honest_payment, *, evidence_directory,
              invalid_proof=None, attack_started=None, sample=None):
    """Blocking finite pressure phase; root runs it alongside honest dispatch.

    `attack_started` is set after actual socket bytes are written, not at plan
    creation. `sample` may collect bounded production metrics; missing samples
    remain unknown. This function never submits the valid honest bytes.
    """
    bounds = validate_plan(plan)
    contract = admission_contract(run)
    need(plan["api_body_limit_bytes"] == contract["api_body_limit_bytes"],
         "NSR_RELIABILITY_DECLARED_BODY_LIMIT_MISMATCH")
    bodies, rejected = prepare_cases(plan, prepared_honest_payment, invalid_proof)
    roster = run.manifest["validators"]
    need(len(roster) == 9 and all(index < len(roster) for index in plan["target_indices"]),
         "NSR_RELIABILITY_NINE_VALIDATORS")
    targets = [address(roster[index]["api_address"]) for index in plan["target_indices"]]
    directory = Path(evidence_directory)
    need(directory.is_absolute() and directory.resolve() == directory
         and directory.is_relative_to(Path(run.path).resolve()) and directory.is_dir(),
         "NSR_RELIABILITY_PRIVATE_SCOPE")
    started_ns = time.monotonic_ns()
    result = {"schema": "cec-nsr-reliability-phase-v1", "status": "RUNNING",
              "scope": "HTTP_API_ADMISSION_ONLY_NATIVE_ACCEPTANCE_NOT_ESTABLISHED",
              "plan": plan, "bounds": bounds, "admission_contract": contract, "started_ns": started_ns,
              "attempts": [], "samples": [], "rejected_tx_ids": rejected,
              "honest_progress": "ROOT_ORACLE_NOT_RUN", "private_history": "STOPPED_ORACLE_NOT_RUN",
              "peer_frame_pressure": "NOT_RUN", "duplicates": "REPEATED_INVALID_BYTES_ONLY"}
    active = {"lock": threading.Lock(), "current": 0, "peak": 0}
    deadline_ns = started_ns+plan["phase_seconds"]*NS
    failure = None
    try:
        if sample is not None:
            result["samples"].append(sample("before_attack"))
        with ThreadPoolExecutor(max_workers=plan["workers"], thread_name_prefix="cec-nsr-pressure") as executor:
            for wave in range(plan["rounds"]):
                if time.monotonic_ns() >= deadline_ns:
                    break
                futures = []
                for index, case in enumerate(plan["cases"]):
                    target = targets[(wave+index) % len(targets)]
                    futures.append(executor.submit(inject, target, case, bodies, plan,
                                                   deadline_ns, attack_started, active))
                # At most one wave in memory; no hidden abandoned futures.
                for index, future in enumerate(futures):
                    row = future.result()
                    row.update(wave=wave, target_index=plan["target_indices"][(wave+index)%len(targets)])
                    result["attempts"].append(row)
                if sample is not None:
                    result["samples"].append(sample("wave_%03d" % wave))
                time.sleep(min(plan["wave_interval_ms"]/1000,
                               max(0, (deadline_ns-time.monotonic_ns())/NS)))
        result["status"] = "EXECUTED_REQUIRES_ROOT_SAFETY_AND_HONEST_ORACLES"
    except Exception:
        failure = Failure("NSR_RELIABILITY_PHASE_INCOMPLETE")
        result["status"] = "INCOMPLETE_RETAINED"
    finally:
        rows = result["attempts"]
        result["census"] = {"planned": bounds["planned_attempts"], "recorded": len(rows),
                            "attempted": sum(row["attempted"] for row in rows),
                            "connected": sum(row["connected"] for row in rows),
                            "dispatched": sum(row["sent_bytes"] > 0 for row in rows),
                            "processed_observed": sum(row["processed"] is True for row in rows),
                            "processed_unknown": sum(row["processed"] is None for row in rows),
                            "not_scheduled": bounds["planned_attempts"]-len(rows),
                            "sent_bytes": sum(row["sent_bytes"] for row in rows),
                            "received_bytes": sum(row["received_bytes"] for row in rows),
                            "active_peak": active["peak"], "active_after": active["current"]}
        result["classification_counts"] = {code: sum(row["classification"] == code for row in rows)
                                           for code in sorted({row["classification"] for row in rows})}
        result["finished_ns"] = time.monotonic_ns()
        result["evidence_sha256"] = write_private(directory/"reliability-phase.json", result)
    if failure is not None:
        raise failure
    need(result["census"]["active_after"] == 0
         and result["census"]["active_peak"] <= plan["workers"]
         and result["census"]["sent_bytes"] <= plan["max_sent_bytes"],
         "NSR_RELIABILITY_ATTACKER_BOUND")
    need(result["classification_counts"].get("UNEXPECTED_ACCEPTANCE", 0) == 0,
         "NSR_RELIABILITY_INVALID_ACCEPTED")
    return result


def assert_stopped_invalid(result, stopped_oracle):
    """Require an independent durable/native audit, not API absence inference.

    Root must derive this object from authenticated replay and all nine actual
    durable private writers. A supplied assertion does not itself run that audit.
    """
    expected = sorted(result["rejected_tx_ids"].values())
    need(type(stopped_oracle) is dict and set(stopped_oracle) == {
        "schema", "validators", "tx_ids", "signed_replay_verified", "receipts_absent",
        "checkpoint_entries_absent", "private_authorizations_absent"},
        "NSR_RELIABILITY_STOPPED_ORACLE_SCHEMA")
    need(stopped_oracle["schema"] == "cec-nsr-invalid-stopped-oracle-v1"
         and stopped_oracle["validators"] == 9 and stopped_oracle["tx_ids"] == expected
         and all(stopped_oracle[key] is True for key in (
             "signed_replay_verified", "receipts_absent", "checkpoint_entries_absent",
             "private_authorizations_absent")), "NSR_RELIABILITY_STOPPED_SAFETY")
    return {"status": "PASS_INDEPENDENT_STOPPED_ORACLE", "invalid_ids": len(expected),
            "whole_n02_acceptance": "ROOT_HONEST_COLD_PROGRESS_AND_PRODUCTION_BOUNDS_REQUIRED"}


def check_rejection_classes(result):
    """Check observed semantic refusals without treating pressure as proof work.

    Slow/truncated connections may close without an API response. Their remote
    processing remains unknown. Required native/default server bounds are a
    separate root oracle; these are only the adapter's finite injection bounds.
    """
    need(type(result) is dict and result.get("status") ==
         "EXECUTED_REQUIRES_ROOT_SAFETY_AND_HONEST_ORACLES",
         "NSR_RELIABILITY_INCOMPLETE_PHASE")
    rows = result["attempts"]
    need(result["census"]["not_scheduled"] == 0
         and result["census"]["attempted"] == result["census"]["planned"]
         and not any(row["classification"] in ("UNEXPECTED_ACCEPTANCE", "ATTACKER_INTERNAL_ERROR", "RESPONSE_BOUND")
                     for row in rows), "NSR_RELIABILITY_INJECTION_INCOMPLETE")
    expected = {"malformed_json": "MALFORMED", "duplicate_key": "MALFORMED",
                "unsupported_operation": "MALFORMED",
                "oversized_declaration": "MALFORMED",
                "invalid_authorization": "INVALID_AUTHORIZATION", "invalid_proof": "INVALID_PROOF"}
    checked = {}
    for case in result["plan"]["cases"]:
        if case not in expected:
            continue
        selected = [row for row in rows if row["case"] == case]
        # A BUSY outcome remains admission pressure; it cannot demonstrate the
        # invalid proof or authorization was actually checked and rejected.
        count = sum(row["classification"] == expected[case] and row["processed"] is True
                    for row in selected)
        need(count > 0, "NSR_RELIABILITY_REQUIRED_REJECTION_NOT_OBSERVED")
        need(all(row["classification"] in (expected[case], "BUSY", "UNAVAILABLE", "NOT_READY",
                                              "TIMEOUT", "CONNECTION_CLOSED", "TRANSPORT_FAILURE",
                                              "RESPONSE_UNPARSED") for row in selected),
             "NSR_RELIABILITY_WRONG_REJECTION_CLASS")
        checked[case] = count
    return {"status": "PASS_API_REJECTION_CLASSES_ONLY", "processed_rejections": checked,
            "declared_oversize_scope": "ACTUAL_LIMIT_PLUS_ONE_AND_OBSERVED_MALFORMED_NOT_ALLOCATION_PROOF",
            "n02_native_acceptance": "NOT_ESTABLISHED", "peer_frame_pressure": "NOT_RUN"}


def lifecycle_hook(kind, callback, declaration):
    """Invoke a root-owned qualified lifecycle hook, without another initializer.

    Hooks retain complete original state. Their callback result remains separate
    from this HTTP admission evidence; no generic hook fabricates fault success.
    """
    need(kind in ("collector_interruption", "retained_conflict", "original_state_restart")
         and callable(callback) and type(declaration) is dict,
         "NSR_RELIABILITY_LIFECYCLE_HOOK")
    need(declaration.get("fresh_initializers") == 0
         and declaration.get("preserve_original_state") is True
         and declaration.get("automatic_unlock") is False,
         "NSR_RELIABILITY_LIFECYCLE_AUTHORITY")
    try:
        result = callback(declaration)
    except Exception:
        raise Failure("NSR_RELIABILITY_LIFECYCLE_INCOMPLETE") from None
    need(type(result) is dict and result.get("kind") == kind
         and result.get("status") in ("PASS", "FAIL", "BLOCKED", "NOT_RUN"),
         "NSR_RELIABILITY_LIFECYCLE_RESULT")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate-plan", type=Path, required=True)
    args = parser.parse_args()
    need(args.validate_plan.stat().st_size <= 65536, "NSR_RELIABILITY_PLAN_FILE_BOUND")
    bounds = validate_plan(document(args.validate_plan.read_bytes()))
    print(json.dumps({"status": "PASS_PLAN_ONLY_NATIVE_NOT_RUN", "bounds": bounds}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("CEC_NSR_RELIABILITY_REFUSED_PRIVATE_DETAILS_SUPPRESSED") from None
