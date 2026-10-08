#!/usr/bin/env python3
"""Finite supplemental LLWR authority; no network, wallet or artifact operations.

The terminal original/cont03 ledger stays immutable. New debits are appended to
it and counted separately. An independent, exclusive invocation journal prevents
an old ledger snapshot from replenishing this grant. Call claim_invocation before
initializing or restarting a network, and never remove its retained receipts.
"""
from __future__ import annotations

from collections import Counter
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

AUTHORIZATION_ID = "LLWR-HEALTHY-M1M5-COMPLETION"
GOAL = "CEC-LLWR-v1.0"
SCHEMA = "cec-llwr-supplemental-grant-v1"
REFERENCE_SHA256 = "859084a64e0fb92d606ee6be22c92e2235ee35ca4a13429af34c4ad64c0078c4"
REFERENCE_RELATIVE = ".local/llwr-v1.0-20261005/two-payment-pilot-cont03-20261008-01/attempt-ledger.final.json"
GRANT_RELATIVE = ".local/llwr-v1.0-20261005/grants/LLWR-HEALTHY-M1M5-COMPLETION"
KINDS = ("fresh_initialization", "retained_continuation")
HEX = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}")


class Refused(RuntimeError):
    """Fixed, secret-safe refusal class."""


def need(condition, code):
    if not condition:
        raise Refused(code)


def private(path, directory=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "GRANT_CANONICAL_PRIVATE_PATH")
    info = path.lstat()
    need((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "GRANT_OWNER_PRIVATE_PATH")
    return path


def pairs(items):
    output = {}
    for key, value in items:
        need(key not in output, "GRANT_DUPLICATE_JSON_KEY")
        output[key] = value
    return output


def read(path):
    with os.fdopen(os.open(private(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_size <= 4 * 1024**2, "GRANT_BOUNDED_REGULAR_INPUT")
        raw = stream.read(4 * 1024**2 + 1)
    need(len(raw) <= 4 * 1024**2, "GRANT_INPUT_BOUND")
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("GRANT_NONFINITE_JSON")))


def checked_pin(pin):
    need(type(pin) is dict and set(pin) == {"path", "sha256"}
         and type(pin["sha256"]) is str and HEX.fullmatch(pin["sha256"]), "GRANT_PIN_SCHEMA")
    path = private(pin["path"])
    with path.open("rb") as stream:
        need(hashlib.file_digest(stream, "sha256").hexdigest() == pin["sha256"], "GRANT_PIN_CHANGED")
    return path


def authority(value, root):
    expected = dict(path=str(Path(root) / REFERENCE_RELATIVE), sha256=REFERENCE_SHA256)
    need(value.get("allowance_reference") == expected, "GRANT_TERMINAL_REFERENCE")
    need(type(value.get("authorization_grant")) is dict
         and value["authorization_grant"].get("path") == str(Path(root) / GRANT_RELATIVE / "authorization.json"),
         "GRANT_CANONICAL_AUTHORIZATION")
    reference = read(checked_pin(expected))
    authorization = read(checked_pin(value.get("authorization_grant")))
    directory = private(authorization.get("invocation_directory", ""), True)
    need(directory == Path(root) / GRANT_RELATIVE / "invocations"
         and not directory.is_relative_to(Path(value["run_directory"])),
         "GRANT_INDEPENDENT_INVOCATION_DIRECTORY")
    expected_authorization = dict(schema=SCHEMA, authorization_id=AUTHORIZATION_ID, goal=GOAL,
        scope="HEALTHY_NATIVE_M1_M5", terminal_ledger=expected,
        additional_fresh_initializations=8, additional_retained_continuations=24,
        starting_lifetime_fresh_initializations_consumed=12,
        starting_lifetime_retained_continuations_consumed=17, invocation_directory=str(directory))
    need(authorization == expected_authorization, "GRANT_EXACT_OWNER_AUTHORIZATION")
    return reference, authorization


def journal(authorization):
    directory = private(authorization["invocation_directory"], True)
    paths = [path for path in directory.iterdir() if path.name != ".lock"]
    need(len(paths) <= 32, "GRANT_INVOCATION_BOUND")
    records = {}
    for path in paths:
        need(path.suffix == ".json" and IDENTIFIER.fullmatch(path.stem), "GRANT_INVOCATION_ENTRY")
        record = read(path)
        need(type(record) is dict and record.get("schema") == "cec-llwr-grant-invocation-v1"
             and record.get("authorization_id") == AUTHORIZATION_ID
             and record.get("attempt_id") == path.stem
             and record.get("kind") in KINDS
             and record.get("budget_consumed") is True, "GRANT_INVOCATION_RECORD")
        records[path.stem] = record
    return records


def accounting(authorization, pin, rows):
    counts = Counter(row["kind"] for row in rows)
    return dict(**authorization, authorization_pin=pin,
        fresh_initializations_consumed=counts[KINDS[0]], retained_continuations_consumed=counts[KINDS[1]],
        fresh_initializations_remaining=8-counts[KINDS[0]], retained_continuations_remaining=24-counts[KINDS[1]],
        lifetime_fresh_initializations_consumed=12+counts[KINDS[0]],
        lifetime_retained_continuations_consumed=17+counts[KINDS[1]])


def validate(value, ledger, plan_sha, *, charged=False, root):
    """Read-only guard used by the real launcher before and after a native debit."""
    reference, authorization = authority(value, root)
    need(type(plan_sha) is str and HEX.fullmatch(plan_sha), "GRANT_PLAN_HASH")
    for item in (reference, ledger):
        need(item.get("schema") == "cec-llwr-run-ledger-v1" and item.get("goal") == GOAL,
             "GRANT_LEDGER_GOAL")
        rows = item.get("attempts")
        need(type(rows) is list and len(rows) <= 61 and all(type(row) is dict for row in rows), "GRANT_FINITE_LEDGER")
        ids = [row.get("attempt_id") for row in rows]
        need(all(type(x) is str and IDENTIFIER.fullmatch(x) for x in ids) and len(set(ids)) == len(ids),
             "GRANT_DUPLICATE_ATTEMPT")
    original = reference["attempts"]
    budget = dict(fresh_initializations_consumed=12, fresh_initializations_limit=12,
                  max_fresh_network_initializations=12, max_retained_network_continuations=16,
                  retained_continuations_consumed=16, retained_continuations_limit=16)
    counts = Counter(row.get("kind") for row in original if row.get("budget_consumed", True))
    need(len(original) == 29 and counts == dict(fresh_initialization=12, retained_continuation=17)
         and reference.get("budget") == ledger.get("budget") == budget,
         "GRANT_STARTING_LIFETIME_AND_ORIGINAL_BUDGET")
    extension = reference.get("authorization_extension", {})
    need(extension.get("authorization_id") == "LLWR-CONT03-20261008" and extension.get("remaining") == 0
         and extension.get("retained_continuations_consumed") == 1
         and extension.get("lifetime_retained_continuations_consumed") == 17
         and ledger.get("authorization_extension") == extension
         and original[-1].get("attempt_id") == "B1-N9-03-PILOT-cont03"
         and all(row.get("end") is not None for row in original), "GRANT_PRIOR_EXTENSION_CLOSED")
    need(ledger["attempts"][:29] == original, "GRANT_HISTORICAL_ROWS_CHANGED")
    rows = ledger["attempts"][29:]
    for row in rows:
        need(row.get("authorization_id") == AUTHORIZATION_ID and row.get("kind") in KINDS
             and row.get("budget_consumed") is True and row.get("start") is not None,
             "GRANT_EXACT_DEBIT_ROW")
    counters = Counter(row["kind"] for row in rows)
    need(counters[KINDS[0]] <= 8 and counters[KINDS[1]] <= 24, "GRANT_EXHAUSTED")
    need(ledger.get("supplemental_grant") == accounting(authorization, value["authorization_grant"], rows),
         "GRANT_SEPARATE_ACCOUNTING")
    attempt = value.get("attempt_id")
    kind = value.get("attempt_kind")
    network = value.get("network_attempt_id")
    need(type(attempt) is str and IDENTIFIER.fullmatch(attempt) and kind in KINDS
         and type(network) is str and IDENTIFIER.fullmatch(network), "GRANT_ATTEMPT_IDENTITY")
    need(attempt not in {row["attempt_id"] for row in original}, "GRANT_HISTORICAL_ATTEMPT_REUSE")
    matching = [row for row in rows if row["attempt_id"] == attempt]
    state = {key:value[key] for key in ("run_directory",)}
    if kind == "retained_continuation":
        state.update({key:value[key] for key in ("run_id", "manifest_sha256")})
        origins = [row for row in ledger["attempts"] if row["attempt_id"] == network]
        need(len(origins) == 1 and origins[0].get("kind") == "fresh_initialization"
             and origins[0].get("end") is not None
             and all(origins[0].get("state_identity", {}).get(k) == v for k,v in state.items()),
             "GRANT_ORIGINAL_RETAINED_NETWORK")
    else:
        need(attempt == network and not any(row.get("network_attempt_id") == network for row in original),
             "GRANT_FRESH_NETWORK_ID")
    if charged:
        need(len(matching) == 1, "GRANT_PRECHARGED_ROW_REQUIRED")
        row = matching[0]
        expected_outcome = "INITIALIZER_INVOKED" if kind == KINDS[0] else "CONTINUATION_DECLARED"
        need(row.get("end") is None and row.get("outcome") == expected_outcome
             and row.get("kind") == kind and row.get("network_attempt_id") == network
             and type(row.get("state_identity")) is dict
             and (row["state_identity"] == state if kind == KINDS[1]
                  else all(row["state_identity"].get(k) == v for k,v in state.items()))
             and row.get("prospective_plan", {}).get("plan_sha256") == plan_sha,
             "GRANT_EXACT_ACTIVE_ATTEMPT")
        if kind == KINDS[0]:
            need(row.get("prospective_plan", {}).get("network_plan_sha256") == value.get("network_plan_sha256")
                 and HEX.fullmatch(value.get("network_plan_sha256", "")), "GRANT_FRESH_NETWORK_PLAN")
    else:
        need(not matching, "GRANT_CLOSED_OR_DECLARED_ATTEMPT_REUSE")
        need(counters[kind] < (8 if kind == KINDS[0] else 24), "GRANT_EXHAUSTED")
    records = journal(authorization)
    by_id = {row["attempt_id"]:row for row in rows}
    for identifier, record in records.items():
        row = by_id.get(identifier)
        need(row is not None and all(record.get(k) == row.get(k) for k in
             ("kind", "network_attempt_id", "prospective_plan"))
             and type(record.get("state_identity")) is dict
             and all(row.get("state_identity", {}).get(k) == v for k,v in record["state_identity"].items()),
             "GRANT_LEDGER_REARMED_OR_INVOCATION_CHANGED")
    need(all(row["attempt_id"] in records for row in rows if row["attempt_id"] != attempt),
         "GRANT_PRIOR_INVOCATION_REQUIRED")
    need(all(row.get("end") is not None for row in rows if row["attempt_id"] != attempt),
         "GRANT_PRIOR_ATTEMPT_NOT_CLOSED")
    return dict(fresh_initializations=counters[KINDS[0]], retained_continuations=counters[KINDS[1]],
                lifetime_fresh_initializations=12+counters[KINDS[0]], lifetime_retained_continuations=17+counters[KINDS[1]],
                execution_authorized=charged, planned_row_present=bool(matching), invocation_recorded=attempt in records)


def claim_invocation(value, ledger, plan_sha, *, root):
    """Exclusive durable debit receipt. Native operations must follow this call."""
    _, authorization = authority(value, root)
    directory = private(authorization["invocation_directory"], True)
    lock = directory / ".lock"
    with os.fdopen(os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "rb+") as stream:
        private(lock)
        fcntl.flock(stream, fcntl.LOCK_EX)
        return _claim_locked(value, ledger, plan_sha, root=root, directory=directory)


def _claim_locked(value, ledger, plan_sha, *, root, directory):
    result = validate(value, ledger, plan_sha, charged=True, root=root)
    row = next(row for row in ledger["attempts"] if row["attempt_id"] == value["attempt_id"])
    record = dict(schema="cec-llwr-grant-invocation-v1", authorization_id=AUTHORIZATION_ID,
                  **{key:row[key] for key in ("attempt_id", "kind", "network_attempt_id", "state_identity", "prospective_plan", "budget_consumed")},
                  utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), monotonic_ns=time.monotonic_ns())
    path = directory / (value["attempt_id"] + ".json")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise Refused("GRANT_DUPLICATE_INVOCATION") from None
    # A failed/incomplete receipt remains a consumed refusal, never a refund.
    with os.fdopen(fd, "wb") as stream:
        stream.write((json.dumps(record, sort_keys=True, allow_nan=False) + "\n").encode())
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return result
