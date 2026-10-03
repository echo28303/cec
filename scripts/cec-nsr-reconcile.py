#!/usr/bin/env python3
"""Private bounded post-cutoff wallet observations; never revise timed outcomes.

The caller owns the live isolated run and supplies the maintained all-nine
signed replay result, immutable wallet image and transaction-id helper. This
module does not start services, submit payments, retry payments or reset state.
All query records remain private. Production CLI receive performs independent
signed synchronization, exact receipt verification and exact-target witnesses.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

SCHEMA = "cec-nsr-post-cutoff-observations-v1"
HEX = re.compile(r"[0-9a-f]{64}")
STAGES = ("receipt", "checkpoint", "spendability")
REASONS = {None, "QUERY_UNAVAILABLE", "QUERY_FAILED", "PAYMENT_ID_UNAVAILABLE",
           "NOT_DISPATCHED", "BFT_CONTROL_NO_CEC_RECEIPT"}
NS = 10**9


class Refused(ValueError):
    """Fixed codes only; private response bytes are never exception messages."""


def need(value, code):
    if not value:
        raise Refused(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def read_bytes(path, maximum=64*1024**2, *, private=True):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "RECONCILE_CANONICAL_FILE")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and (not private or before.st_mode & 0o077 == 0)
             and before.st_size <= maximum, "RECONCILE_PRIVATE_FILE")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum+1)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(len(raw) == before.st_size and len(raw) <= maximum
             and all(getattr(before, key) == getattr(after, key) for key in fields)
             and os.path.samestat(after, path.lstat()), "RECONCILE_FILE_CHANGED")
        return raw
    finally:
        os.close(fd)


def read(path, maximum=64*1024**2):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, "RECONCILE_DUPLICATE_JSON")
            result[key] = value
        return result
    return json.loads(read_bytes(path, maximum), object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, "RECONCILE_NONFINITE_JSON"))


def write(path, value):
    raw = encoded(value)
    need(len(raw) <= 64*1024**2, "RECONCILE_OUTPUT_BOUND")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw); stream.flush(); os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return hashlib.sha256(raw).hexdigest()


def stage(state, at, evidence_sha256, *, reason=None, height=None):
    value = dict(state=state, observed_ns=at, evidence_sha256=evidence_sha256, reason=reason)
    if height is not None:
        value["height"] = height
    return value


def validate_stage(value, kind, *, missing_id=False):
    need(type(value) is dict and set(value) == {"state", "observed_ns", "evidence_sha256", "reason"}
         | ({"height"} if kind == "checkpoint" and value.get("state") == "PRESENT" else set()),
         "RECONCILE_STAGE_FIELDS")
    need(value["state"] in ("PRESENT", "ABSENT", "UNKNOWN", "NOT_APPLICABLE")
         and type(value["observed_ns"]) is int and value["observed_ns"] >= 0
         and type(value["evidence_sha256"]) is str and HEX.fullmatch(value["evidence_sha256"])
         and value["reason"] in REASONS, "RECONCILE_STAGE_CLASS")
    need(value["state"] not in ("PRESENT", "ABSENT") or value["reason"] is None,
         "RECONCILE_KNOWN_REASON")
    need(value["state"] != "UNKNOWN" or value["reason"] in REASONS-{None, "BFT_CONTROL_NO_CEC_RECEIPT"},
         "RECONCILE_UNKNOWN_REASON")
    need(value["state"] != "NOT_APPLICABLE" or kind == "receipt"
         and value["reason"] == "BFT_CONTROL_NO_CEC_RECEIPT", "RECONCILE_NOT_APPLICABLE")
    need(not missing_id or value["state"] in ("UNKNOWN", "NOT_APPLICABLE"), "RECONCILE_ID_UNAVAILABLE")
    if kind == "checkpoint" and value["state"] == "PRESENT":
        need(type(value["height"]) is int and value["height"] > 0, "RECONCILE_CHECKPOINT_HEIGHT")
    return value


def collect(population, *, mode, original_trace_sha256, run_manifest_sha256, plan_sha256,
            safety_evidence_sha256, query, clock=time.monotonic_ns, deadline_seconds=240):
    """Pure orchestration contract; query(index,row,deadline_ns) performs observations.

    Every planned action remains present, including missing IDs and original
    censored outcomes. Deadline exhaustion yields a real bounded local deadline
    check, not fabricated negative receipt/checkpoint/spendability observations.
    """
    rows = population.get("actions")
    need(mode in ("cec", "bft-control") and type(rows) is list
         and 1 <= len(rows) <= 1000 and population.get("planned") == len(rows), "RECONCILE_POPULATION")
    need(type(deadline_seconds) is int and 1 <= deadline_seconds <= 900, "RECONCILE_DEADLINE")
    for value in (original_trace_sha256, run_manifest_sha256, plan_sha256, safety_evidence_sha256):
        need(type(value) is str and HEX.fullmatch(value), "RECONCILE_BINDING")
    started = clock(); deadline = started+deadline_seconds*NS
    observations = []
    for index, row in enumerate(rows):
        need(row.get("index") == index and type(row.get("original_outcome")) is str
             and type(row.get("clocks")) is dict, "RECONCILE_ORIGINAL_ROW")
        tx = row.get("tx_id_hex")
        need(tx is None or type(tx) is str and HEX.fullmatch(tx), "RECONCILE_PAYMENT_ID")
        cutoff = row["clocks"].get("effective_cutoff_ns")
        need(cutoff is None or type(cutoff) is int and cutoff >= 0, "RECONCILE_CUTOFF")
        values = query(index, row, deadline)
        need(type(values) is dict and set(values) == set(STAGES), "RECONCILE_QUERY_FIELDS")
        for kind in STAGES:
            validate_stage(values[kind], kind, missing_id=tx is None)
            need(values[kind]["observed_ns"] >= started, "RECONCILE_OBSERVATION_CLOCK")
        need(mode != "bft-control" or values["receipt"]["state"] == "NOT_APPLICABLE",
             "RECONCILE_CONTROL_RECEIPT")
        need(mode != "cec" or values["receipt"]["state"] != "NOT_APPLICABLE",
             "RECONCILE_CEC_RECEIPT")
        observations.append(dict(index=index, tx_id_hex=tx, original_outcome=row["original_outcome"],
            effective_cutoff_ns=cutoff, **values))
    finished = clock()
    need(started <= finished <= deadline
         and all(value[kind]["observed_ns"] <= finished for value in observations for kind in STAGES),
         "RECONCILE_COMPLETION_BOUND")
    return dict(schema=SCHEMA, completed=True, mode=mode, population="PP", planned=len(rows),
        original_trace_sha256=original_trace_sha256, run_manifest_sha256=run_manifest_sha256,
        plan_sha256=plan_sha256, started_ns=started, deadline_ns=deadline,
        finished_ns=finished, deadline_seconds=deadline_seconds,
        safety_oracle=dict(status="PASS", evidence_sha256=safety_evidence_sha256), observations=observations)



def reconcile(run, *, plan, population, trace_sha256, plan_sha256, reference, verified,
              commands, evidence, deadline_seconds=240, reliability=None):
    """One original-recipient batch after driver exit and all-nine signed replay.

    Caller supplies exact private ordinary population/trace/reference, maintained
    run.verify() output and Commands supervisor. The prospectively declared plan
    field post_query_deadline_seconds is independent of the fixed measured drain.
    observe-payments is an opt-in production-wallet path: one signed snapshot,
    genuine exact receipt verification and exact received_spendability calls.
    """
    need(plan.get("population") == "PP" and plan.get("mode") == run.manifest.get("mode")
         and plan.get("post_query_deadline_seconds") == deadline_seconds
         and type(deadline_seconds) is int and 1 <= deadline_seconds <= 900,
         "RECONCILE_PREDECLARED_PLAN")
    need(verified.get("status") == "PASS" and verified.get("validators") == 9
         and len(run.manifest.get("validators", [])) == 9, "RECONCILE_SIGNED_REPLAY_REQUIRED")
    root = Path(run.path); directory = Path(evidence)
    need(directory.is_absolute() and directory.is_relative_to(root)
         and not directory.exists() and directory.parent.resolve(strict=True) == directory.parent,
         "RECONCILE_NEW_PRIVATE_DIRECTORY")
    directory.mkdir(mode=0o700)
    replay_dir = root/verified["evidence"]
    need(replay_dir.resolve(strict=True) == replay_dir and replay_dir.is_relative_to(root), "RECONCILE_REPLAY_PATH")
    replay_raw = read_bytes(replay_dir/"result.json", 4*1024**2)
    need(json.loads(replay_raw) == verified, "RECONCILE_REPLAY_BINDING")
    replay_hash = hashlib.sha256(replay_raw).hexdigest()
    actions = [row for row in reference.get("actions", []) if row.get("sample") == "measured"]
    rows = population.get("actions")
    need(type(rows) is list and 1 <= len(rows) <= 1000 and len(actions) == len(rows)
         and population.get("planned") == len(rows)
         and reference.get("run_manifest_sha256") == run.manifest_hash
         and reference.get("run_id") == run.manifest["run_id"], "RECONCILE_REFERENCE_BINDING")
    mode = plan["mode"]
    wallet_path = Path(run.binary("wallet"))
    need(wallet_path.is_relative_to(root), "RECONCILE_WALLET_IMAGE_SCOPE")
    wallet_hash = hashlib.sha256(read_bytes(wallet_path, 512*1024**2, private=False)).hexdigest()
    need(wallet_hash == run.manifest["binaries"]["wallet"]["sha256"], "RECONCILE_WALLET_IMAGE_PIN")
    targets = []; configs = set(); request_bindings = []
    for index, (action, row) in enumerate(zip(actions, rows)):
        need(row.get("index") == index, "RECONCILE_ORIGINAL_INDEX")
        tx = row.get("tx_id_hex")
        need(tx is None or type(tx) is str and HEX.fullmatch(tx), "RECONCILE_PAYMENT_ID")
        config_path = Path(action["recipient_config"]); request_path = Path(action["request_file"])
        need(config_path.is_relative_to(root) and request_path.is_relative_to(root), "RECONCILE_ORIGINAL_TARGET")
        configs.add(config_path)
        config_hash = hashlib.sha256(read_bytes(config_path, 1024**2)).hexdigest()
        need(run.manifest["immutable_files_sha256"].get(str(config_path.relative_to(root))) == config_hash,
             "RECONCILE_CONFIG_PIN")
        request_raw = read_bytes(request_path, 4096); request = json.loads(request_raw)
        need(type(request) is dict and set(request) == {"address", "amount"}
             and type(request["address"]) is str and type(request["amount"]) is int,
             "RECONCILE_EXACT_REQUEST")
        request_bindings.append(dict(index=index, request_sha256=hashlib.sha256(request_raw).hexdigest()))
        if tx is not None:
            targets.append(dict(index=index, tx_id_hex=tx, **request))
    need(len(configs) == 1 and len({row["tx_id_hex"] for row in targets}) == len(targets),
         "RECONCILE_SHARED_ORIGINAL_RECIPIENT")
    # Leave bounded supervisor reaping and private record serialization inside
    # the predeclared header deadline. No measured drain is extended.
    wallet_seconds = max(1, deadline_seconds-30)
    job = dict(schema="cec-wallet-observe-payments-job-v1", deadline_seconds=wallet_seconds, targets=targets)
    job_path = directory/"wallet-job.json"; output_path = directory/"wallet-output.json"
    job_hash = write(job_path, job)
    prerequisites = dict(schema="cec-nsr-reconcile-prerequisites-v1",
        source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        wallet_sha256=wallet_hash,
        replay_sha256=replay_hash, trace_sha256=trace_sha256, plan_sha256=plan_sha256,
        population_sha256=digest(population), reference_sha256=digest(reference),
        request_bindings=request_bindings, planned=len(rows), deadline_seconds=deadline_seconds,
        job_sha256=job_hash)
    write(directory/"prerequisites.json", prerequisites)
    started = time.monotonic_ns(); deadline = started+deadline_seconds*NS
    command = None; output = None; output_hash = None; by_index = {}
    if targets:
        environment = {"CEC_BENCH_EVENTS":str(directory/"wallet-events.jsonl"),
                       "CEC_BENCH_SAMPLE":"001", "CEC_BENCH_ROLE":"receiver"}
        try:
            command = commands.run("post-query-wallet-batch", [str(run.binary("wallet")), "observe-payments",
                "--config", str(next(iter(configs))), "--job", str(job_path), "--job-sha256", job_hash,
                "--output", str(output_path)], wallet_seconds, environment)
            if command.get("exit_code") == 0 and command.get("timed_out") is False:
                output_raw = read_bytes(output_path, 4*1024**2)
                output = json.loads(output_raw); output_hash = hashlib.sha256(output_raw).hexdigest()
                by_index = validate_batch(output, targets, job_hash, started, mode,
                    minimum_height=verified["height"], deadline_seconds=wallet_seconds,
                    command_started_ns=command.get("started_ns"),
                    command_finished_ns=command.get("finished_ns"))
        except (OSError, ValueError, KeyError):
            # A failed/partial query is genuine unknown evidence. No result
            # defaults become zeros or successes, and no second command runs.
            output = None; by_index = {}
    batch_at = time.monotonic_ns()
    batch_record = dict(query="genuine_original_wallet_batch", started_ns=started, finished_ns=batch_at,
        deadline_ns=deadline, job_sha256=job_hash, output_sha256=output_hash, command=command)
    batch_hash = write(directory/"batch-query.json", batch_record)

    query_records = []
    def query(index, row, _deadline):
        observed = by_index.get(index)
        reason = ("PAYMENT_ID_UNAVAILABLE" if row["tx_id_hex"] is None else
                  "QUERY_UNAVAILABLE" if command is not None and command.get("timed_out") is True else "QUERY_FAILED")
        values = {}
        for kind in STAGES:
            raw = observed[kind] if observed is not None else None
            at = raw["observed_ns"] if raw is not None else time.monotonic_ns()
            # The record binds each target to actual immutable job/output and
            # the supervised command. Missing IDs get an actual local lookup.
            record = dict(query="batch_target_observation" if raw is not None else "bounded_target_lookup",
                index=index, tx_id_hex=row["tx_id_hex"], kind=kind, observed_ns=at,
                batch_query_sha256=batch_hash, output_sha256=output_hash,
                result=raw, reason=None if raw is not None else reason)
            # Preserve exact record bytes in one private container instead of
            # thousands of synchronous tiny files on the evidence disk.
            hashed = digest(record)
            query_records.append(record)
            if raw is not None:
                values[kind] = stage(raw["state"], at, hashed, reason=raw["reason"], height=raw.get("height"))
            elif mode == "bft-control" and kind == "receipt":
                values[kind] = stage("NOT_APPLICABLE", at, hashed, reason="BFT_CONTROL_NO_CEC_RECEIPT")
            else:
                values[kind] = stage("UNKNOWN", at, hashed, reason=reason)
        return values

    # collect's origin precedes the real batch observations. Its clock callback
    # first returns the actual batch start, then the real finishing observation.
    first_clock = True
    def clock():
        nonlocal first_clock
        if first_clock:
            first_clock = False
            return started
        return time.monotonic_ns()
    result = collect(population, mode=mode, original_trace_sha256=trace_sha256,
        run_manifest_sha256=run.manifest_hash, plan_sha256=plan_sha256, safety_evidence_sha256=replay_hash,
        query=query, clock=clock, deadline_seconds=deadline_seconds)
    write(directory/"queries.json", dict(schema="cec-nsr-post-cutoff-queries-v1", records=query_records))
    need(time.monotonic_ns() <= deadline, "RECONCILE_SERIALIZATION_DEADLINE")
    write(directory/"observations.json", result)
    return result


def validate_batch(output, targets, job_sha256, started_ns, mode, *, minimum_height,
                   deadline_seconds, command_started_ns, command_finished_ns):
    """Refuse target omission/substitution, stale snapshot and forged time aliases."""
    need(type(output) is dict and output.get("schema") == "cec-wallet-observe-payments-result-v1"
         and output.get("job_sha256") == job_sha256 and output.get("completed") is True
         and type(output.get("snapshot")) is dict, "RECONCILE_BATCH_HEADER")
    batch_started = output.get("started_ns"); batch_finished = output.get("finished_ns")
    need(output.get("clock") == "CLOCK_MONOTONIC"
         and type(output.get("deadline_seconds")) is int
         and type(deadline_seconds) is int and 1 <= deadline_seconds <= 900
         and output["deadline_seconds"] == deadline_seconds,
         "RECONCILE_BATCH_CLOCK_HEADER")
    need(all(type(value) is int and value > 0 for value in
             (started_ns, command_started_ns, command_finished_ns, batch_started, batch_finished))
         and started_ns <= command_started_ns <= batch_started <= batch_finished <= command_finished_ns
         and batch_finished-batch_started <= deadline_seconds*NS,
         "RECONCILE_BATCH_TIME_BOUND")
    snapshot = output["snapshot"]
    need(type(snapshot.get("height")) is int and snapshot["height"] >= minimum_height
         and all(type(snapshot.get(key)) is str and HEX.fullmatch(snapshot[key])
                 for key in ("state_hash_hex", "native_tip_hex")), "RECONCILE_BATCH_VERIFIED_SNAPSHOT")
    rows = output.get("targets")
    need(type(rows) is list and len(rows) == len(targets), "RECONCILE_BATCH_CENSUS")
    result = {}
    for target, row in zip(targets, rows):
        need(type(row) is dict and set(row) == {"index", "tx_id_hex", *STAGES}
             and row["index"] == target["index"] and row["tx_id_hex"] == target["tx_id_hex"]
             and row["index"] not in result, "RECONCILE_BATCH_TARGET")
        for kind in STAGES:
            raw = row[kind]
            need(type(raw) is dict, "RECONCILE_BATCH_STAGE")
            validate_stage({**raw, "evidence_sha256":job_sha256}, kind)
            need(batch_started <= raw["observed_ns"] <= batch_finished, "RECONCILE_BATCH_CLOCK")
        need(mode != "bft-control" or row["receipt"]["state"] == "NOT_APPLICABLE",
             "RECONCILE_BATCH_CONTROL_RECEIPT")
        need(mode != "cec" or row["receipt"]["state"] != "NOT_APPLICABLE", "RECONCILE_BATCH_CEC_RECEIPT")
        need(row["checkpoint"]["state"] != "PRESENT"
             or row["checkpoint"]["height"] <= snapshot["height"], "RECONCILE_BATCH_CHECKPOINT_HEIGHT")
        need(row["spendability"]["state"] != "PRESENT" or row["checkpoint"]["state"] == "PRESENT",
             "RECONCILE_BATCH_WITNESS_WITHOUT_CHECKPOINT")
        need(mode != "cec" or row["checkpoint"]["state"] != "PRESENT"
             or row["receipt"]["state"] != "ABSENT", "RECONCILE_BATCH_RECEIPT_CONTRADICTION")
        result[row["index"]] = row
    return result
