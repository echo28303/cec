#!/usr/bin/env python3
"""Stopped R4 derivative/error scan; explicit local wallet output stays private.

Uses the unchanged qualified nsr_privacy role and canonical canary producer.
It does not initialize/restart a network or invoke wallet commands. A successful
derivative scan never establishes raw local wallet stdout secret coverage.
"""
import argparse
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import sys
import time

sys.dont_write_bytecode = True
HEX = re.compile(r"[0-9a-f]{64}\Z")
FILE_LIMIT = 1024**2
TOTAL_LIMIT = 64 * 1024**2
SURFACE_LIMIT = 256
ROW_LIMIT = 256
EXTRA_LIMIT = 64 * 1024**2
SOURCES = (
    "scripts/cec-nsr-recovery-privacy.py", "scripts/cec-nsr-recovery.py",
    "scripts/cec-nsr.py", "scripts/cec-nsr-export.py", "scripts/cec-lab",
    "scripts/cec_artifacts.py", "crates/cec-wallet/examples/payment100_privacy.rs",
    "crates/cec-lab/examples/a4_successor_wallet_recovery.rs",
    "crates/cec-wallet/src/lib.rs", "crates/cec-wallet/src/secret_store.rs",
    "crates/cec-wallet/src/cli.rs",
)
PLAN_KEYS = {"schema", "run_directory", "continuation_directory", "output_directory",
    "original_manifest_sha256", "source_manifest", "auxiliary_build",
    "runtime_provenance", "binding", "continuation_result", "final_capture",
    "original_candidates", "request_directory", "surfaces", "scanner_seconds"}
FOUR = {"result.json", "population.json", "metrics.json", "occupancy.json"}
GENUINE_COUNT_FIELDS = (
    "seed_count", "wrapping_identity_count", "derived_spending_key_count",
    "derived_viewing_key_count", "wallet_name_count", "first_external_address_count",
    "note_rseed_count", "complete_committed_witness_count", "wallet_transaction_id_count",
    "uncommitted_journal_payment_count", "uncommitted_note_rseed_count", "journal_plaintext_bytes",
    "historical_input_witness_count", "historical_input_anchor_count", "historical_anchor_count",
    "trial_decrypt_action_count",
)
BALANCES = {"sender-before", "sender-after", "recipient-before", "recipient-after"}


class Refused(RuntimeError):
    pass


@contextlib.contextmanager
def cancellation_scope():
    previous = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
    def interrupted(_number, _frame):
        # The first cancellation starts cleanup; later signals cannot interrupt
        # scanner settlement and the original-state byte checks.
        for number in previous:
            signal.signal(number, signal.SIG_IGN)
        raise Refused("R4_PRIVACY_INTERRUPTED")
    try:
        for number in previous:
            signal.signal(number, interrupted)
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def need(ok, code):
    if not ok:
        raise Refused(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("ascii")


def private(path, directory=False):
    path = Path(path)
    meta = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and meta.st_uid == os.getuid() and meta.st_mode & 0o077 == 0
         and (stat.S_ISDIR(meta.st_mode) if directory else
              stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1), "R4_PRIVACY_PRIVATE_PATH")
    return path


def identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_nlink,
            meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def read_bytes(path, maximum=FILE_LIMIT):
    path = private(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(before.st_size <= maximum, "R4_PRIVACY_INPUT_BOUND")
        raw = stream.read(maximum + 1)
        need(len(raw) == before.st_size <= maximum and identity(before)
             == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
             "R4_PRIVACY_INPUT_CHANGED")
    return raw


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(rows):
        value = {}
        for key, item in rows:
            need(key not in value, "R4_PRIVACY_DUPLICATE_KEY")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, "R4_PRIVACY_NONFINITE"))


def write_bytes(path, raw):
    path = Path(path)
    private(path.parent, True)
    need(len(raw) <= TOTAL_LIMIT, "R4_PRIVACY_OUTPUT_BOUND")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, value):
    write_bytes(path, encoded(value))


def directory(path):
    Path(path).mkdir(mode=0o700)
    return private(path, True)


def scoped(path, root):
    path = private(path)
    need(path != root and path.is_relative_to(root), "R4_PRIVACY_SCOPE")
    return path


def pinned(row, root, maximum=FILE_LIMIT):
    need(type(row) is dict and set(row) == {"path", "sha256", "bytes"}
         and type(row["sha256"]) is str and HEX.fullmatch(row["sha256"])
         and type(row["bytes"]) is int and 0 <= row["bytes"] <= maximum,
         "R4_PRIVACY_FILE_PIN")
    path = scoped(row["path"], root)
    raw = read_bytes(path, maximum)
    need(len(raw) == row["bytes"] and digest(raw) == row["sha256"], "R4_PRIVACY_FILE_CHANGED")
    return path, raw


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module; loader.exec_module(module)
    return module


def sources(repository, manifest):
    need(type(manifest) is dict and set(manifest) == set(SOURCES), "R4_PRIVACY_SOURCE_CENSUS")
    for name, expected in manifest.items():
        path = repository / name
        need(type(expected) is str and HEX.fullmatch(expected)
             and path.resolve(strict=True) == path and path.is_file()
             and path.stat().st_size <= 4 * 1024**2
             and digest(path.read_bytes()) == expected, "R4_PRIVACY_SOURCE_CHANGED")


def extra_snapshot(exporter, continuation):
    """Exactly the backup archive and complete restored wallet/keyring maps."""
    backup = private(continuation / "backup", True)
    rows = []; visited = 0
    for name in ("secret-backup.age", "restored-wallet", "restored-keyring"):
        top = backup / name
        if name == "secret-backup.age":
            paths = [private(top)]
        else:
            private(top, True); paths = []
            for at, children, filenames in os.walk(top, followlinks=False):
                visited += len(children) + len(filenames)
                need(visited <= 4096, "R4_PRIVACY_EXTRA_ENTRY_BOUND")
                need(len(Path(at).relative_to(top).parts) <= 8, "R4_PRIVACY_EXTRA_DEPTH")
                for child in children:
                    private(Path(at) / child, True)
                need(len(paths) + len(filenames) <= ROW_LIMIT, "R4_PRIVACY_EXTRA_ROWS")
                paths.extend(Path(at) / name for name in filenames)
            need(paths, "R4_PRIVACY_EXTRA_EMPTY")
        for path in sorted(paths):
            record = exporter.file_record(path, EXTRA_LIMIT)
            rows.append({"file": str(path.relative_to(continuation)), **record})
            need(len(rows) <= ROW_LIMIT and sum(row["bytes"] for row in rows) <= EXTRA_LIMIT,
                 "R4_PRIVACY_EXTRA_BOUND")
    return rows


def supplementary_values(exporter, continuation, values):
    """Actual wrapping identity never leaves the owner-only private-values file."""
    need(type(values) is dict and set(values) == {"values"} and type(values["values"]) is list,
         "R4_PRIVACY_VALUES_SCHEMA")
    identity_path = continuation / "backup/restored-keyring/identity.txt"
    _, raw = exporter.file_record(identity_path, 256, contents=True)
    text = raw.decode("ascii")
    need(re.fullmatch(r"AGE-SECRET-KEY-1[0-9A-Z]{40,100}", text) is not None,
         "R4_PRIVACY_WRAPPING_FORMAT")
    result = set(values["values"])
    result.add(text)
    for name in ("backup", "backup/restored-wallet", "backup/restored-keyring", "backup/secret-backup.age"):
        result.add(str(continuation / name))
    need(len(result) <= 65536 and all(type(item) is str and 1 <= len(item.encode()) <= 8192
                                    for item in result), "R4_PRIVACY_VALUES_BOUND")
    return {"values": sorted(result)}


def local_diagnostic_values(run_path, values):
    """Authorize exactly the generic original root only for local diagnostics.

    The full public profile stays byte-exact; cryptographic material is derived
    by the same immutable scanner in both jobs. No wallet/config/request/token,
    wrapping identity or descendant path is excluded here.
    """
    need(type(values) is dict and set(values) == {"values"}
         and type(values["values"]) is list and values["values"]
         and all(type(item) is str and 1 <= len(item.encode()) <= 8192 for item in values["values"])
         and values["values"] == sorted(set(values["values"])), "R4_PRIVACY_PROFILE_VALUES")
    context = str(private(run_path, True))
    need(values["values"].count(context) == 1, "R4_PRIVACY_EXACT_LOCAL_CONTEXT")
    local = [item for item in values["values"] if item != context]
    need(len(values["values"]) - len(local) == 1
         and set(local) == set(values["values"]) - {context}, "R4_PRIVACY_EXACT_LOCAL_CONTEXT")
    return {"values": local}


def supplementary_pattern_count(values):
    # Exact unchanged Rust add() expansion: raw plus four encodings >=32 bytes.
    return sum(5 if len(item.encode()) >= 32 else 1 for item in values["values"])


def summary(value):
    """Closed scalar projection; no IDs, paths, balances or wallet pair links."""
    need(value.get("schema") == "cec-nsr-original-state-recovery-v1"
         and value.get("status") == "CAPTURED_RECOVERY_PRIVACY_NOT_RUN"
         and value.get("cleanup") == "STOPPED_OWNED_CHILDREN_REAPED"
         and value.get("native_initializers") == 0 and type(value["native_initializers"]) is int
         and value.get("privacy_status") == "NOT_RUN"
         and value.get("original_measurement_and_manifest_unchanged") is True
         and value.get("private_history_reset") is False
         and value.get("original_measurement_relabelled") is False
         and value.get("original_recipient_spendability") == "CHECKPOINTED"
         and value.get("restored_wallet_spendability") == "GUARDED_NOT_UNLOCKED",
         "R4_PRIVACY_CONTINUATION_RESULT")
    stages = value.get("stages")
    need(type(stages) is dict, "R4_PRIVACY_STAGES")
    replay, backup = stages.get("nine-signed-replays"), stages.get("fresh-guarded-backup-rescan")
    need(type(replay) is dict and replay.get("status") == "PASS"
         and type(replay.get("validators")) is int and replay["validators"] == 9
         and type(replay.get("exact_inclusions")) is int and replay["exact_inclusions"] == 1
         and type(replay.get("height")) is int and 1 <= replay["height"] <= 4096
         and replay.get("value_fee_conservation") is True, "R4_PRIVACY_REPLAY")
    guards = ("fresh_wallet_directory", "full_history_from_trusted_genesis",
              "checkpointed_payment_independently_owned", "owned_values_match", "seed_recovery_guard_preserved")
    need(type(backup) is dict and backup.get("schema") == "cec-a4-successor-wallet-backup-rescan-v1"
         and backup.get("outcome") == "PASS" and backup.get("verified_height") == replay["height"]
         and backup.get("backup_mode") == "0600" and backup.get("backup_plaintext_exported") is False
         and all(backup.get(name) is True for name in guards), "R4_PRIVACY_BACKUP")
    return {"schema": "cec-nsr-r4-public-continuation-summary-v1",
            "status": "CAPTURED_RECOVERY_PRIVACY_NOT_RUN", "privacy_status": "NOT_RUN",
            "native_initializers": 0, "validators": 9, "verified_height": replay["height"],
            "exact_inclusions": 1, "value_fee_conservation": True,
            "original_recipient_spendability": "CHECKPOINTED",
            "restored_wallet_spendability": "GUARDED_NOT_UNLOCKED",
            "seed_recovery_guard_preserved": True, "backup_plaintext_exported": False}


def routine_shape(label, raw, tx, stages):
    """Local field-shape audit only. It is explicitly not a secret-pattern scan."""
    lines = raw.splitlines()
    need(1 <= len(lines) <= 2, "R4_PRIVACY_ROUTINE_ROWS")
    values = [decode(line) for line in lines]
    need(all(type(value) is dict for value in values), "R4_PRIVACY_ROUTINE_OBJECT")
    if label in BALANCES:
        need(len(values) == 1 and set(values[0]) == {"height", "balances_atomic", "pending_tx_ids"}
             and values[0]["pending_tx_ids"] == []
             and type(values[0]["balances_atomic"]) is dict
             and set(values[0]["balances_atomic"]) == {"SPENDABLE", "FINAL_NOT_YET_SPENDABLE", "PENDING", "GUARDED_SEED_RECOVERY"}
             and all(type(amount) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", amount)
                     and int(amount) <= 2**64-1 for amount in values[0]["balances_atomic"].values())
             and type(values[0]["height"]) is int and 1 <= values[0]["height"] <= 4096
             and values[0]["balances_atomic"] == stages[label]["balances_atomic"]
             and values[0]["height"] == stages[label]["verified_height"], "R4_PRIVACY_STATUS_SHAPE")
    elif re.fullmatch(r"receive-[1-9][0-9]{0,2}", label):
        value = values[0]
        need(len(values) == 1 and set(value) == {"tx_id_hex", "state", "receipt_independently_verified",
             "checkpoint_height_verified"} and value["tx_id_hex"] == tx
             and value["state"] in {"CHECKPOINTED", "FINAL_NOT_YET_SPENDABLE"}
             and value["receipt_independently_verified"] is True
             and type(value["checkpoint_height_verified"]) is int
             and 1 <= value["checkpoint_height_verified"] <= 4096, "R4_PRIVACY_RECEIVE_SHAPE")
    elif label == "held-sender":
        admitted_fields = {"schema", "tx_id_hex", "state", "admission_reported", "retry_exact_bytes",
                           "owned_sender_pid", "awaiting_explicit_disconnect"}
        need(len(values) == 2 and set(values[0]) == admitted_fields
             and values[0]["schema"] == "cec-a4-successor-sender-admitted-v1"
             and values[0]["tx_id_hex"] == tx and values[0]["state"] == "PENDING_UNKNOWN"
             and values[0]["admission_reported"] is True
             and values[0]["retry_exact_bytes"] is True
             and values[0]["awaiting_explicit_disconnect"] is True
             and type(values[0]["owned_sender_pid"]) is int and values[0]["owned_sender_pid"] > 0
             and values[0] == stages["sender-admitted"] and values[1] == {
            "schema": "cec-a4-successor-sender-disconnected-v1", "tx_id_hex": tx, "outcome": "NORMAL_EXIT"},
             "R4_PRIVACY_SENDER_SHAPE")
    elif label == "backup-rescan":
        backup_fields = {"schema", "outcome", "tx_id_hex", "fresh_wallet_directory", "full_history_from_trusted_genesis",
            "verified_height", "checkpointed_payment_independently_owned", "owned_values_match", "seed_recovery_guard_preserved",
            "backup_sha256", "backup_mode", "backup_plaintext_exported", "scope"}
        need(len(values) == 1 and set(values[0]) == backup_fields and values[0]["tx_id_hex"] == tx
             and type(values[0]["backup_sha256"]) is str and HEX.fullmatch(values[0]["backup_sha256"])
             and values[0]["scope"] == "actual encrypted secret backup; complete authenticated checkpoint replay; fresh production wallet scan"
             and values[0] == stages["fresh-guarded-backup-rescan"],
             "R4_PRIVACY_BACKUP_SHAPE")
    else:
        need(False, "R4_PRIVACY_ROUTINE_ROLE")
    return {"field_shape": "PASS", "secret_pattern_coverage": "NOT_RUN",
            "method": "PINNED_SOURCE_CLOSED_SCHEMA_EXISTING_AUTHORIZED_FIELDS",
            "classification": "LOCAL_ONLY_EXPLICIT_WALLET_OUTPUT"}


def surfaces(plan_rows, run, continuation, result):
    need(type(plan_rows) is list and 1 <= len(plan_rows) <= SURFACE_LIMIT,
         "R4_PRIVACY_SURFACE_BOUND")
    paths, strict, audits, total = set(), [], [], 0
    admitted = result["stages"]["sender-admitted"]
    tx = admitted.get("tx_id_hex")
    need(type(tx) is str and HEX.fullmatch(tx), "R4_PRIVACY_TRANSACTION_BINDING")
    for index, row in enumerate(plan_rows):
        need(type(row) is dict and set(row) == {"file", "kind"}
             and row["kind"] in {"strict", "routine"}, "R4_PRIVACY_SURFACE_SCHEMA")
        path, raw = pinned(row["file"], run)
        need(path not in paths, "R4_PRIVACY_SURFACE_DUPLICATE"); paths.add(path)
        total += len(raw); need(total <= TOTAL_LIMIT, "R4_PRIVACY_SURFACE_TOTAL")
        command_root = continuation / "commands"
        if row["kind"] == "routine":
            need(path.parent.parent == command_root and path.name == "stdout", "R4_PRIVACY_ROUTINE_SCOPE")
            audit = routine_shape(path.parent.name, raw, tx, result["stages"])
            audits.append({"file": str(path.relative_to(run)), "sha256": digest(raw), "bytes": len(raw), **audit})
        else:
            # A caller cannot disguise known wallet stdout as an ordinary diagnostic.
            if path.parent.parent == command_root and path.name == "stdout":
                label = path.parent.name
                need(label not in BALANCES | {"held-sender", "backup-rescan"}
                     and not label.startswith("receive-"), "R4_PRIVACY_RAW_WALLET_NOT_EXPORT")
            strict.append((f"surface-{index:03d}.txt", raw))
    commands = private(continuation / "commands", True)
    children = list(commands.iterdir())
    need(len(children) <= SURFACE_LIMIT, "R4_PRIVACY_COMMAND_CENSUS_BOUND")
    required = set()
    for child in children:
        private(child, True)
        for name in ("stdout", "stderr"):
            required.add(private(child / name))
    need(required <= paths and audits and strict, "R4_PRIVACY_COMMAND_SURFACE_CENSUS")
    return strict, audits


def worker(repository, plan_path):
    plan_raw = read_bytes(plan_path); plan = decode(plan_raw)
    need(type(plan) is dict and set(plan) == PLAN_KEYS
         and plan["schema"] == "cec-nsr-r4-privacy-input-v1", "R4_PRIVACY_PLAN_SCHEMA")
    need(type(plan["scanner_seconds"]) is int and 1 <= plan["scanner_seconds"] <= 7200,
         "R4_PRIVACY_FINITE_SCAN")
    sources(repository, plan["source_manifest"])
    need(Path(__file__).resolve() == repository / "scripts/cec-nsr-recovery-privacy.py",
         "R4_PRIVACY_MAINTAINED_ENTRY_POINT")
    recovery = load(repository / "scripts/cec-nsr-recovery.py", "r4_privacy_recovery")
    exporter = load(repository / "scripts/cec-nsr-export.py", "r4_privacy_export")
    nsr = load(repository / "scripts/cec-nsr.py", "r4_privacy_nsr")
    os.environ["CEC_LAB_REPOSITORY"] = str(repository)
    lab = load(repository / "scripts/cec-lab", "r4_privacy_lab")
    artifacts = load(repository / "scripts/cec_artifacts.py", "r4_privacy_artifacts")
    run_path = private(plan["run_directory"], True)
    need(run_path.is_relative_to(repository / ".local"), "R4_PRIVACY_RUN_SCOPE")
    run = recovery.continuation_run_type(lab)(run_path)
    need(run.manifest_hash == plan["original_manifest_sha256"], "R4_PRIVACY_MANIFEST_PIN")
    continuation = private(plan["continuation_directory"], True)
    need(continuation.is_relative_to(run.path / "evidence"), "R4_PRIVACY_CONTINUATION_SCOPE")
    output = Path(plan["output_directory"])
    need(output.is_absolute() and output.parent == continuation and not output.exists(), "R4_PRIVACY_FRESH_OUTPUT")
    _, provenance_raw = pinned(plan["runtime_provenance"], repository, 16 * 1024**2)
    provenance = decode(provenance_raw)
    need(provenance.get("schema") == "cec-nsr-qualified-build-v1", "R4_PRIVACY_PROVENANCE")
    store = artifacts.Store(create=False)
    need(type(plan["auxiliary_build"]) is str and HEX.fullmatch(plan["auxiliary_build"]), "R4_PRIVACY_EXACT_BUNDLE")
    _, bundle = store.select(plan["auxiliary_build"])
    pins = bundle.get("provenance", {}).get("source_manifest")
    need(type(pins) is dict and pins, "R4_PRIVACY_BUNDLE_SOURCES")
    need(len(pins) <= 2048, "R4_PRIVACY_BUNDLE_SOURCE_BOUND")
    for name, expected in pins.items():
        source = repository / name
        need(source.is_relative_to(repository) and source.resolve(strict=True) == source
             and type(expected) is str and HEX.fullmatch(expected)
             and source.stat().st_size <= 4 * 1024**2
             and digest(source.read_bytes()) == expected, "R4_PRIVACY_QUALIFIED_SOURCE_CHANGED")
    role = bundle.get("roles", {}).get("nsr_privacy")
    need(type(role) is dict and role.get("sha256") and type(role.get("bytes")) is int,
         "R4_PRIVACY_SCANNER_ROLE")
    qualified_role = provenance.get("role_producers", {}).get("auxiliary", {}).get("nsr_privacy")
    need(type(qualified_role) is dict and qualified_role.get("sha256") == role["sha256"]
         and qualified_role.get("bytes") == role["bytes"], "R4_PRIVACY_QUALIFIED_SCANNER_PIN")
    image = Path(store.verify(role["sha256"], role["bytes"]))
    need(not image.is_symlink() and image.stat().st_mode & 0o222 == 0,
         "R4_PRIVACY_IMMUTABLE_SCANNER")
    with run.continuation():
        recovery.validate_run(run, provenance)
        result_path, result_raw = pinned(plan["continuation_result"], continuation)
        need(result_path == continuation / "continuation-result.json", "R4_PRIVACY_RESULT_SCOPE")
        result = decode(result_raw); public_summary = summary(result)
        binding_path, binding_raw = pinned(plan["binding"], continuation)
        need(binding_path == continuation / "binding.json", "R4_PRIVACY_BINDING_SCOPE")
        binding = decode(binding_raw)
        need(binding.get("schema") == "cec-nsr-recovery-binding-v1"
             and binding.get("original_manifest_sha256") == run.manifest_hash
             and binding.get("adapter_source_sha256") == plan["source_manifest"]["scripts/cec-nsr-recovery.py"]
             and binding.get("runtime_provenance_sha256") == digest(provenance_raw), "R4_PRIVACY_ADAPTER_BINDING")
        need(type(binding.get("helper_build")) is str and HEX.fullmatch(binding["helper_build"]),
             "R4_PRIVACY_RECOVERY_HELPER_BUILD")
        _, helper_bundle = store.select(binding["helper_build"])
        need(set(helper_bundle["roles"]) == {"nsr_recovery"}
             and helper_bundle.get("provenance", {}).get("qualification", {}).get("status") == "PASS"
             and helper_bundle["roles"]["nsr_recovery"]["sha256"] == binding.get("helper_sha256"),
             "R4_PRIVACY_RECOVERY_HELPER_PIN")
        recovery.source_match(repository, helper_bundle["provenance"].get("source_manifest"),
                              recovery.HELPER_SOURCES)
        capture_path, capture_raw = pinned(plan["final_capture"], continuation)
        need(capture_path == continuation / "final-capture.json", "R4_PRIVACY_FINAL_CAPTURE_SCOPE")
        capture = decode(capture_raw)
        need(capture == result["stages"]["final-capture"] and capture["height"] == public_summary["verified_height"],
             "R4_PRIVACY_CAPTURE_BINDING")
        verified = {"status": "PASS", "height": capture["height"],
                    "evidence": str((continuation / "final").relative_to(run.path))}
        for operator, row in zip(run.manifest["validators"], capture["rows"]):
            need(row["operator"] == operator["operator_id"]
                 and Path(row["directory"]) == continuation / "final" / operator["operator_id"],
                 "R4_PRIVACY_CAPTURE_SCOPE")
        need(len(capture["rows"]) == len(run.manifest["validators"]) == 9, "R4_PRIVACY_CAPTURE_CENSUS")
        strict, audits = surfaces(plan["surfaces"], run.path, continuation, result)
        directory(output)
        commands = nsr.Commands(output / "commands", repository)
        def stopped():
            recovery.stopped(run)
            need(not commands.active, "R4_PRIVACY_SCANNER_ACTIVE")
            return True
        before = exporter.history_snapshot(run, require_stopped=stopped)
        extra_before = extra_snapshot(exporter, continuation)
        write(output / "additional-history-before.json", extra_before)
        candidate = directory(output / "canonical-producer-candidate")
        need(type(plan["original_candidates"]) is dict and set(plan["original_candidates"]) == FOUR,
             "R4_PRIVACY_ORIGINAL_CANDIDATE_CENSUS")
        for name, row in plan["original_candidates"].items():
            _, raw = pinned(row, run.path)
            write_bytes(candidate / name, raw)
        prepared = exporter.prepare_scan(run, verified, candidate, output,
            requests_directory=private(plan["request_directory"], True), require_stopped=stopped)
        need(prepared["snapshot"] == before, "R4_PRIVACY_HISTORY_CHANGED_DURING_SETUP")
        scan_plan = decode(read_bytes(prepared["plan_path"]))
        values = decode(read_bytes(prepared["values_path"], 16 * 1024**2))
        supplemented = supplementary_values(exporter, continuation, values)
        value_path = output / "recovery-private-values.json"
        write(value_path, supplemented)
        try:
            local_values = local_diagnostic_values(run.path, supplemented)
        except BaseException:
            # A profile refusal never starts a scanner, but still proves that
            # read-only setup preserved both complete stopped-state censuses.
            exporter.verify_unchanged(run, before, require_stopped=stopped)
            need(extra_snapshot(exporter, continuation) == extra_before,
                 "R4_PRIVACY_ADDITIONAL_HISTORY_CHANGED")
            raise
        local_value_path = output / "raw-local-private-values.json"
        write(local_value_path, local_values)
        values_pins = {value_path: digest(read_bytes(value_path, 16 * 1024**2)),
                       local_value_path: digest(read_bytes(local_value_path, 16 * 1024**2))}
        local_candidate = directory(output / "recovery-scan-candidate")
        public_candidate = directory(output / "public-candidate")
        write(public_candidate / "continuation-summary.json", public_summary)
        public_summary_pin = {"file": "continuation-summary.json", **{key: value for key, value in
            exporter.file_record(public_candidate / "continuation-summary.json").items() if key != "identity"}}
        for name, raw in strict:
            write_bytes(local_candidate / name, raw)
        candidate_pins = [{"file": path.name, **{key: value for key, value in
            exporter.file_record(path).items() if key != "identity"}}
            for path in sorted(local_candidate.iterdir())]
        jobs = []
        for name, candidate_directory, values_file, pins, profile in (
                ("raw-local", local_candidate, local_value_path, candidate_pins, "LOCAL_ONLY_RAW_DIAGNOSTICS"),
                ("public-summary", public_candidate, value_path, [public_summary_pin], "STRICT_PORTABLE_SUMMARY")):
            job_plan = dict(scan_plan, candidate_directory=str(candidate_directory),
                private_values_file=str(values_file), output_file=str(output / (name + "-scan-result.json")))
            job_path = output / (name + "-scan-plan.json"); write(job_path, job_plan)
            jobs.append({"name": name, "profile": profile, "plan": job_plan,
                "plan_path": job_path, "plan_sha256": digest(read_bytes(job_path)),
                "expected_candidate_pins": pins,
                "extra_value_count": len(local_values["values"] if name == "raw-local" else supplemented["values"]),
                "extra_pattern_count": supplementary_pattern_count(local_values if name == "raw-local" else supplemented),
                "status": "NOT_RUN", "result": None, "result_sha256": None})
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        requested = max(soft, prepared["required_nofile"])
        need(requested <= hard, "R4_PRIVACY_FD_HARD_LIMIT")
        old_soft = soft
        command = None; scan_value = None; failure = None
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (requested, hard))
            scanner_deadline = time.monotonic() + plan["scanner_seconds"]
            for job in jobs:
                job["status"] = "FAIL_RETAINED"
                remaining = scanner_deadline - time.monotonic()
                need(remaining > 0, "R4_PRIVACY_SCAN_PHASE_DEADLINE")
                command = commands.run("recovery-privacy-" + job["name"],
                    [str(image), str(job["plan_path"])], remaining)
                need(command["exit_code"] == 0 and not command["timed_out"], "R4_PRIVACY_SCANNER_FAILED")
                scan_raw = read_bytes(job["plan"]["output_file"], 4 * 1024**2)
                scan_value = decode(scan_raw)
                need(scan_value.get("schema") == "cec-nsr-privacy-result-v1" and scan_value.get("status") == "PASS"
                     and scan_value.get("candidate_files") == job["expected_candidate_pins"]
                     and scan_value.get("wallet_count") == job["plan"]["expected_wallet_count"]
                     and scan_value.get("history_height") == job["plan"]["history_height"]
                     and scan_value.get("private_histories_unchanged") is True
                     and type(scan_value.get("positive_scan_material_probe_count")) is int
                     and scan_value["positive_scan_material_probe_count"] > job["extra_pattern_count"]
                     and scan_value.get("extra_private_value_count") == job["extra_value_count"]
                     and scan_value.get("scanned_files") == len(job["expected_candidate_pins"])
                     and scan_value.get("scanned_bytes") == sum(pin["bytes"] for pin in job["expected_candidate_pins"])
                     and all(type(scan_value.get(field)) is int and scan_value[field] >= 0
                             for field in GENUINE_COUNT_FIELDS)
                     and scan_value.get("pattern_count") == scan_value["positive_scan_material_probe_count"],
                     "R4_PRIVACY_SCANNER_ASSERTIONS")
                job["result"] = scan_value; job["result_sha256"] = digest(scan_raw); job["status"] = "PASS"
            raw_count = jobs[0]["result"]["positive_scan_material_probe_count"]
            public_count = jobs[1]["result"]["positive_scan_material_probe_count"]
            need(public_count - raw_count == supplementary_pattern_count(supplemented)
                 - supplementary_pattern_count(local_values)
                 and all(jobs[0]["result"][field] == jobs[1]["result"][field]
                         for field in GENUINE_COUNT_FIELDS), "R4_PRIVACY_PROFILE_PROBE_EQUIVALENCE")
        except Refused as error:
            failure = "R4_PRIVACY_INTERRUPTED" if str(error) == "R4_PRIVACY_INTERRUPTED" else "R4_PRIVACY_SCANNER_FAILED_OR_INCOMPLETE"
        except Exception:
            failure = "R4_PRIVACY_SCANNER_FAILED_OR_INCOMPLETE"
        finally:
            # Commands.run normally settles its handle. Also cover cancellation
            # after launch registration but before the caller receives the handle.
            cleanup_failed = False
            for handle in list(commands.active):
                try:
                    commands.finish(handle, timed_out=True)
                except BaseException:
                    cleanup_failed = True
            resource.setrlimit(resource.RLIMIT_NOFILE, (old_soft, hard))
            need(not cleanup_failed and not commands.active, "R4_PRIVACY_SCANNER_OWNERSHIP_UNRESOLVED")
            unchanged = exporter.verify_unchanged(run, before, require_stopped=stopped)
            need(extra_snapshot(exporter, continuation) == extra_before, "R4_PRIVACY_ADDITIONAL_HISTORY_CHANGED")
            for value_file, pin in values_pins.items():
                need(digest(read_bytes(value_file, 16 * 1024**2)) == pin, "R4_PRIVACY_VALUES_CHANGED")
            need(decode(read_bytes(local_value_path, 16 * 1024**2)) == local_diagnostic_values(run.path,
                 decode(read_bytes(value_path, 16 * 1024**2))), "R4_PRIVACY_EXACT_LOCAL_CONTEXT")
            for job in jobs:
                need(digest(read_bytes(job["plan_path"])) == job["plan_sha256"], "R4_PRIVACY_PLAN_CHANGED")
                if job["result"] is not None:
                    result_raw = read_bytes(job["plan"]["output_file"], 4 * 1024**2)
                    need(digest(result_raw) == job["result_sha256"] and decode(result_raw) == job["result"],
                         "R4_PRIVACY_RESULT_CHANGED")
            sources(repository, plan["source_manifest"])
            need(digest(read_bytes(plan_path)) == digest(plan_raw), "R4_PRIVACY_PLAN_CHANGED")
            for row in [plan["continuation_result"], plan["binding"], plan["final_capture"]]:
                pinned(row, continuation)
            for row in plan["surfaces"]:
                pinned(row["file"], run.path)
            for row in plan["original_candidates"].values():
                pinned(row, run.path)
            pinned(plan["runtime_provenance"], repository, 16 * 1024**2)
            need(candidate_pins == [{"file": path.name, **{key: value for key, value in
                exporter.file_record(path).items() if key != "identity"}}
                for path in sorted(local_candidate.iterdir())], "R4_PRIVACY_CANDIDATE_CHANGED")
            need([public_summary_pin] == [{"file": path.name, **{key: value for key, value in
                exporter.file_record(path).items() if key != "identity"}}
                for path in sorted(public_candidate.iterdir())],
                "R4_PRIVACY_PUBLIC_SUMMARY_CHANGED")
        record = {"schema": "cec-nsr-r4-output-privacy-result-v1", "classification": "LOCAL_ONLY",
            "portable_public_export": False,
            "status": "FAIL_RETAINED" if failure else "SCOPED_R4_PRIVACY_CAPTURED_ROOT_REVIEW_PENDING",
            "privacy_status": "FAIL" if failure else "NOT_RUN", "native_initializers": 0,
            "strict_candidate_status": "FAIL" if failure else "PASS", "failure_code": failure,
            "routine_output_secret_pattern_coverage": "NOT_RUN", "routine_field_shape_reviews": audits,
            "input_surface_counts": {"total": len(plan["surfaces"]),
                "raw_diagnostics": len(strict), "routine_field_reviews": len(audits)},
            "plan_sha256": digest(plan_raw), "input_source_manifest": plan["source_manifest"],
            "scanner": {"auxiliary_build": plan["auxiliary_build"], **role},
            "scan_profiles": [{"name": job["name"], "profile": job["profile"], "status": job["status"],
                "plan_sha256": job["plan_sha256"],
                "values_sha256": values_pins[Path(job["plan"]["private_values_file"])],
                "result_sha256": job["result_sha256"],
                "candidate_files": None if job["result"] is None else job["result"]["candidate_files"],
                "positive_scan_material_probe_count": None if job["result"] is None else job["result"]["positive_scan_material_probe_count"],
                "genuine_wallet_derived_positive_probe_count": None if job["result"] is None else
                    job["result"]["positive_scan_material_probe_count"] - job["extra_pattern_count"],
                "genuine_material_counts": None if job["result"] is None else
                    {field: job["result"][field] for field in GENUINE_COUNT_FIELDS},
                "extra_private_value_count": job["extra_value_count"],
                "expected_candidate_count": len(job["expected_candidate_pins"])} for job in jobs],
            "scanner_phase_budget_seconds": plan["scanner_seconds"],
            "scanner_deadline_scope": "ONE_SHARED_MONOTONIC_DEADLINE_BOTH_JOBS",
            "local_operational_context": {"authorized_kind": "EXACT_GENERIC_ORIGINAL_RUN_ROOT",
                "excluded_extra_value_count": 1, "excluded_extra_pattern_count":
                    supplementary_pattern_count(supplemented) - supplementary_pattern_count(local_values),
                "all_other_extra_values_unchanged": True, "genuine_wallet_derived_patterns": "UNCHANGED",
                "raw_diagnostics_classification": "LOCAL_ONLY", "portable_public_context_exclusion_count": 0},
            "allowlisted_public_candidate_files": [public_summary_pin],
            "canonical_history": unchanged, "additional_history_sha256": digest(encoded(extra_before)),
            "additional_history_unchanged": True,
            "limitations": ["Actual explicit wallet stdout was checked against the current source's closed interface and existing authorized fields; it was not normalized or secret-pattern scanned.",
                "Raw secret-pattern NOT_RUN is a methodology disclosure. It does not add a mandatory raw-export scanner gate for authorized local transaction-ID/backup-hash responses.",
                "Raw diagnostic bytes are scanned with all genuine wallet-derived material and all other canaries; only exact generic original-run-root context is allowed in LOCAL_ONLY diagnostic output.",
                "The public scalar summary is separately scanned with the original full profile, including forbidden original-run-root context. No raw diagnostic is a portable export candidate.",
                "Restored seed-derived canaries reuse the complete original roster; additional wrapping identity uses unchanged extra-values encodings.",
                "Root must reconcile actual data and literal R6 oracle scope before full R4/output-privacy acceptance. Original continuation result is unchanged."]}
        write(output / "result.json", record)
        return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--plan", required=True)
    args = parser.parse_args(); os.umask(0o077)
    try:
        repository = Path(args.repository)
        need(repository.is_absolute() and repository.resolve(strict=True) == repository,
             "R4_PRIVACY_REPOSITORY")
        with cancellation_scope():
            value = worker(repository, private(args.plan))
        print(json.dumps({name: value[name] for name in ("status", "privacy_status", "strict_candidate_status")}))
        return 1 if value["status"] == "FAIL_RETAINED" else 0
    except (Exception, KeyboardInterrupt):
        print(json.dumps({"status": "FAIL_RETAINED", "code": "R4_PRIVACY_REFUSED_OR_INCOMPLETE"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
