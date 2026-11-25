#!/usr/bin/env python3
"""Check private S12 desktop evidence against the selected native installation."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess


SOURCE = Path(__file__).resolve()
SPEC = importlib.util.spec_from_file_location(
    "local_signer", SOURCE.with_name("w21-s11-local-signer.py"),
)
signer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(signer)
s10, s01, a8 = signer.s10, signer.s01, signer.a8
need, read, save, digest = signer.need, signer.read, signer.save, signer.digest
MANAGED = signer.MANAGED
PRIVATE_STATE = (
    "guard/journal.bin",
    "writer/identity/cec-continuity.bin",
    "writer/identity/cec-signing-key.bin",
    "engine/config/priv_validator_key.json",
    "engine/data/priv_validator_state.json",
    "engine/config/config.toml",
)
CUT_IDS = {"signer_public_key", "block_hash", "app_hash", "journal_tip"}
CUT_COUNTERS = {
    "owner_generation", "control_epoch", "committed_height", "private_height",
    "private_round", "private_step", "journal_sequence",
}
RECEIPT_COUNTERS = {
    "drain_durable_sequence", "final_durable_sequence",
    "private_height", "private_journal_sequence",
}
RECEIPT_BARRIERS = {
    "financial_drained", "native_exited", "application_joined",
    "endpoints_closed", "locks_released",
}


def private_directory(path):
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
         and info.st_uid == os.getuid(), "S12_AUDIT_PRIVATE_DIRECTORY")


def exact_id(value):
    if isinstance(value, list):
        need(len(value) == 32 and all(type(byte) is int and 0 <= byte < 256 for byte in value),
             "S12_AUDIT_INVALID_ID")
        value = bytes(value).hex()
    need(isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value), "S12_AUDIT_INVALID_ID")
    return value.lower()


def exact_counter(value):
    if isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        value = int(value)
    need(type(value) is int and 0 <= value < 2**64, "S12_AUDIT_INVALID_COUNTER")
    return value


def writer_review(value):
    cut = {name: exact_counter(value[name]) for name in ("height", "durable_sequence", "lifecycle_epoch")}
    cut["state"] = exact_id(value["state"])
    cut["incarnation"] = value["incarnation"]
    need(isinstance(cut["incarnation"], str) and re.fullmatch(r"[0-9a-f]{32}", cut["incarnation"]),
         "S12_AUDIT_INVALID_WRITER_INCARNATION")
    return cut


def stop_record(value):
    source = value["cut"]
    cut = {field: exact_id(source[field]) for field in CUT_IDS}
    cut.update({field: exact_counter(source[field]) for field in CUT_COUNTERS})
    cut["incarnation"] = source["incarnation"]
    need(isinstance(cut["incarnation"], str) and cut["incarnation"], "S12_AUDIT_MISSING_INCARNATION")
    if source.get("writer") is not None:
        cut["writer"] = writer_review(source["writer"])
    source = value["receipt"]
    receipt = {field: exact_counter(source[field]) for field in RECEIPT_COUNTERS}
    receipt["private_journal_sha256"] = exact_id(source["private_journal_sha256"])
    for field in RECEIPT_BARRIERS | {"financial_duties_clear"}:
        need(type(source[field]) is bool, "S12_AUDIT_INVALID_RECEIPT_BARRIER")
        receipt[field] = source[field]
    need(all(receipt[field] for field in RECEIPT_BARRIERS), "S12_AUDIT_STOP_BARRIER_INCOMPLETE")
    return {"original": exact_id(value["original"]), "cut": cut, "receipt": receipt}


@contextmanager
def stopped_locks(home):
    paths = {
        "guard/owner.lock": False,
        "engine/config/priv_validator_key.json": False,
        "writer/identity/cec-continuity.bin": False,
        "writer/db/LOCK": True,
        **{f"engine/data/{name}.db/LOCK": True for name in ("blockstore", "state", "evidence", "tx_index")},
    }
    with ExitStack() as locks:
        for relative, posix in paths.items():
            path = home / relative
            flags = os.O_CLOEXEC | os.O_NOFOLLOW | (os.O_RDWR if posix else os.O_RDONLY)
            fd = os.open(path, flags)
            locks.callback(os.close, fd)
            info = os.fstat(fd)
            need(os.path.samestat(info, path.lstat()) and info.st_mode == 0o100600
                 and info.st_uid == os.getuid() and info.st_nlink == 1, "S12_AUDIT_EXACT_LOCK_FILE")
            acquire = fcntl.lockf if posix else fcntl.flock
            acquire(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield list(paths)


def private_cut(home):
    rows, journal = a8.b01.s11.journal(home / PRIVATE_STATE[0])
    commits = [(row, json.loads(bytes.fromhex(row["data"]["native_state_hex"])))
               for row in rows if row["kind"] == "COMMIT"]
    file_pv = read(home / PRIVATE_STATE[4])
    need(commits and commits[-1][1] == file_pv, "S12_AUDIT_FINAL_FILEPV_COMMIT")
    return rows, journal, commits, file_pv


def writer_events(home, generation):
    path = home / f"s10-node-{generation}.stdout"
    rows = a8.b07.events(path)
    barriers = []
    for name in ("SERVICE_QUIESCING", "FINANCIAL_DRAIN_BARRIER", "APPLICATION_STOPPED"):
        matches = [(index, row) for index, row in enumerate(rows) if row.get("event") == name]
        need(len(matches) == 1, "S12_AUDIT_EXACT_ORDERED_WRITER_BARRIERS")
        barriers.append(matches[0])
    return path, barriers


def writer_barriers(path, barriers, receipt):
    (quiesce_index, _), (drain_index, drain), (final_index, final) = barriers
    need(quiesce_index < drain_index < final_index
         and drain["abci_available"] is True and drain["api_available"] is False
         and final["abci_joined"] is True and final["application_signing_barrier"] is True
         and drain["active_collectors"] == drain["active_workers"] == 0
         and final["active_collectors"] == final["active_workers"] == final["pending_payments"] == 0
         and drain["signing_halted"] is final["signing_halted"] is False
         and drain["durable_sequence"] == receipt["drain_durable_sequence"]
         and final["durable_sequence"] == receipt["final_durable_sequence"] >= drain["durable_sequence"]
         and receipt["financial_duties_clear"] is (final["reserve_count"] == 0),
         "S12_AUDIT_STOP_BARRIERS_OR_DURABLE_SEQUENCE")
    return {"event_ordinals": [quiesce_index, drain_index, final_index],
            "retained_reservations": final["reserve_count"], "pending_payments": final["pending_payments"],
            "log_sha256": digest(path)}


def store_digest(domain, *parts):
    # cec-store/src/codec.rs uses the literal domain, then lengths and fields.
    return hashlib.sha256(domain + b"".join(struct.pack("<Q", len(part)) + part for part in parts)).digest()


def changed_writer_head(records):
    # Address exactly the maintained tree_state/head row. Other private
    # financial rows are never interpreted or included in evidence output.
    cursor = 5
    head = None
    count = int.from_bytes(records[1:5], "little")
    need(records[:1] == b"\x01" and count <= (len(records) - 5) // 9, "S12_AUDIT_WRITER_RECORD_LAYOUT")
    for _ in range(count):
        family = records[cursor]
        key_start = cursor + 5
        key_end = key_start + int.from_bytes(records[cursor + 1:key_start], "little")
        value = key_end + 4
        cursor = value + int.from_bytes(records[key_end:value], "little")
        need(cursor <= len(records), "S12_AUDIT_WRITER_RECORD_LENGTH")
        if family == 11 and records[key_start:key_end] == b"head":
            row = records[value:cursor]
            need(head is None and len(row) == 241 and row[0] == 4, "S12_AUDIT_WRITER_HEAD_LAYOUT")
            head = {"height": int.from_bytes(row[1:9], "little"), "state": row[9:41].hex()}
    need(cursor == len(records), "S12_AUDIT_WRITER_RECORD_TAIL")
    return head


def checked_writer_journal(path, writer_id, reviewed_sequence):
    # Mirror the published durable frames without opening the writer or RocksDB.
    # Each successor must be selected by the previous exact guard frame.
    first = path
    header = b"CEC-CONTINUITY1\0"
    identity = None
    sequence = 0
    fingerprint = bytes(32)
    last_head = reviewed = pending = None
    segments = {}
    while True:
        info = s10.file_identity(path)
        need(info[2:5] == [0o100600, os.getuid(), 1], "S12_AUDIT_PRIVATE_WRITER_JOURNAL_FILE")
        next_path = None
        with path.open("rb") as stream:
            if identity is None:
                initial = frame(stream, 80)
                identity = initial[16:]
                need(initial[:16] == header and identity[:32].hex() == writer_id,
                     "S12_AUDIT_SELECTED_WRITER_JOURNAL_IDENTITY")
            else:
                need(frame(stream, len(header)) == header, "S12_AUDIT_WRITER_SEGMENT_HEADER")
            while length := stream.read(4):
                size = int.from_bytes(length, "little")
                need(len(length) == 4 and 9 <= size <= 64 * 1024 * 1024 + 128,
                     "S12_AUDIT_WRITER_FRAME_LENGTH")
                body = frame(stream, size)
                need(frame(stream, 32) == store_digest(b"CEC-GUARD-FRAME-1", body),
                     "S12_AUDIT_WRITER_FRAME_CHECKSUM")
                kind, position = body[0], int.from_bytes(body[1:9], "little")
                if kind == 1:
                    raw = body[77:]
                    need(pending is None and position == sequence + 1 and body[9:41] == fingerprint
                         and int.from_bytes(body[73:77], "little") == len(raw)
                         and body[41:73] == store_digest(b"CEC-GUARD-EVENT-1", body[1:9], fingerprint, raw),
                         "S12_AUDIT_WRITER_PREPARE_CROSSED_OR_UNCHECKED")
                    pending = (body[41:73], changed_writer_head(raw))
                elif kind == 2:
                    need(pending is not None and position == sequence + 1 and body[9:] == pending[0],
                         "S12_AUDIT_WRITER_COMMIT_WITHOUT_EXACT_PREPARE")
                    sequence = position
                    fingerprint, head = pending
                    last_head = head or last_head
                    if sequence == reviewed_sequence:
                        reviewed = last_head
                    pending = None
                elif kind == 3:
                    selection = body[1:289]
                    generation = int.from_bytes(selection[240:248], "little")
                    need(pending is None and len(body) == 329 and not stream.read(1)
                         and generation == len(segments) + 1
                         and body[289:] == struct.pack("<Q", sequence) + fingerprint,
                         "S12_AUDIT_WRITER_SEGMENT_PREDECESSOR")
                    next_path = first.with_name(f"cec-continuity-segment-{generation:020}.bin")
                    header = b"CEC-RETAINED-1\0\0" + identity + body[1:]
                    break
                else:
                    raise ValueError("S12_AUDIT_UNKNOWN_WRITER_FRAME")
        segments[path.name] = {"identity": info, "sha256": digest(path)}
        if next_path is None:
            break
        path = next_path
    need(reviewed is not None and pending is None and last_head is not None,
         "S12_AUDIT_WRITER_REVIEWED_HEAD_OR_DURABLE_FINAL_MISSING")
    return {"reviewed": reviewed, "durable_sequence": sequence, "last_head": last_head, "segments": segments}


def sealed_stop_files(custody, original):
    private_directory(custody)
    files = {}
    for kind in ("intent", "completion"):
        sealed = custody / f"s12-stop-{original}.{kind}.bin"
        identity = s10.file_identity(sealed)
        need(identity[2:5] == [0o100600, os.getuid(), 1] and identity[5] > 0,
             "S12_AUDIT_EXACT_SEALED_ORIGINAL_FILES")
        files[kind] = {"sha256": digest(sealed), "identity": identity}
    need(files["intent"]["identity"][6] <= files["completion"]["identity"][6],
         "S12_AUDIT_ORIGINAL_COMPLETION_PRECEDES_INTENT")
    return files


def projected_origin(record, *, network, installation):
    response = record["response"]
    value = response["original"]
    need(response["approved"] is True and value["status"] == "stopped", "S12_AUDIT_EXPECTED_COMPLETED_NATIVE_STOP")
    cut = {
        "signer_public_key": exact_id(value["signerPublicKey"]),
        "committed_height": exact_counter(value["reviewedHeight"]),
        "block_hash": exact_id(value["reviewedBlock"]), "app_hash": exact_id(value["reviewedState"]),
        "private_height": exact_counter(value["privateHeight"]),
        "journal_sequence": exact_counter(value["privateJournalSequence"]),
        "owner_generation": exact_counter(value["ownerGeneration"]),
        "control_epoch": exact_counter(value["controlEpoch"]),
    }
    original = exact_id(value["id"])
    review = record["native_review"]
    expected = (f"Network {network}", f"Installation {installation}", f"Signer {cut['signer_public_key']}",
                f"Original {original}", f"Owner generation {cut['owner_generation']} and control epoch {cut['control_epoch']}",
                f"Committed height {cut['committed_height']}", f"Block {cut['block_hash']}", f"State {cut['app_hash']}")
    need(all(line in review.splitlines() for line in expected), "S12_AUDIT_GTK_REVIEW_DIFFERS_FROM_STOP_ORIGINAL")
    hrs = re.search(r"(?m)^Private height ([0-9]+), round ([0-9]+), step ([0-9]+), journal sequence ([0-9]+)$", review)
    tip = re.search(r"(?m)^Journal tip ([0-9a-f]{64})$", review)
    incarnation = re.search(r"(?m)^Guard incarnation ([0-9a-f]{64})$", review)
    current = record["health"]["health"]["signer"]["current"]
    need(hrs and tip and incarnation and current
         and incarnation[1] == current["incarnation"]
         and exact_counter(current["owner_generation"]) == cut["owner_generation"]
         and exact_counter(hrs[1]) == cut["private_height"] and exact_counter(hrs[4]) == cut["journal_sequence"],
         "S12_AUDIT_STOP_GTK_PRIVATE_CUT")
    cut.update(private_round=exact_counter(hrs[2]), private_step=exact_counter(hrs[3]),
               journal_tip=tip[1], incarnation=incarnation[1])
    writer_height = re.search(r"(?m)^Writer height ([0-9]+)$", review)
    writer_state = re.search(r"(?m)^Writer state ([0-9a-f]{64})$", review)
    writer_sequence = re.search(r"(?m)^Writer durable sequence ([0-9]+)$", review)
    writer_epoch = re.search(r"(?m)^Writer incarnation ([0-9a-f]+) and lifecycle epoch ([0-9]+)$", review)
    need(writer_height and writer_state and writer_sequence and writer_epoch, "S12_AUDIT_GTK_WRITER_REVIEW_OMITTED")
    cut["writer"] = writer_review({"height": writer_height[1], "state": writer_state[1],
                                   "durable_sequence": writer_sequence[1], "incarnation": writer_epoch[1],
                                   "lifecycle_epoch": writer_epoch[2]})
    receipt = {"final_durable_sequence": exact_counter(value["finalDurableSequence"]),
               "financial_duties_clear": value["financialDutiesClear"],
               "financial_drained": value["financialDrained"], "native_exited": value["nativeExited"],
               "application_joined": value["applicationJoined"], "endpoints_closed": value["endpointsClosed"],
               "locks_released": value["locksReleased"]}
    return {"original": original, "cut": cut, "receipt": receipt}


def stopped(root, custody, record, *, projected=False):
    selection = read(root / "s12-operator.json")
    home = root / f"v{MANAGED}"
    nodes = read(root / "network.json")["nodes"]
    need(selection["schema"] == "cec-s12-local-operator-selection-v1", "S12_AUDIT_OPERATOR_SCHEMA")
    if projected:
        permit = read(root / "authorization.json")
        record = projected_origin(record, network=permit["network_id_hex"],
                                  installation=digest(root / "s12-operator.json"))
    with stopped_locks(home) as locks:
        endpoints = s10.endpoints_for(nodes[MANAGED])
        s10.expect_endpoints_closed(endpoints)
        rows, journal, commits, file_pv = private_cut(home)
        receipt_height = exact_counter(file_pv["height"])
        path, barriers = writer_events(home, exact_counter(record["cut"]["owner_generation"]))
        if projected:
            record["receipt"].update(drain_durable_sequence=barriers[1][1]["durable_sequence"],
                                     private_height=receipt_height, private_journal_sequence=len(rows),
                                     private_journal_sha256=hashlib.sha256(journal).hexdigest())
        evidence = stop_record(record)
        cut, receipt = evidence["cut"], evidence["receipt"]
        need(cut["signer_public_key"] == selection["signer_public_key_hex"] == nodes[MANAGED]["public_key_hex"],
             "S12_AUDIT_STOP_CROSSED_SIGNER")
        sequence = cut["journal_sequence"]
        need(0 < sequence <= len(rows) and receipt["private_journal_sequence"] == len(rows)
             and receipt["private_height"] == receipt_height >= cut["private_height"]
             and receipt["private_journal_sha256"] == hashlib.sha256(journal).hexdigest(),
             "S12_AUDIT_STOP_RECEIPT_JOURNAL_MISMATCH")
        committed = next((state for row, state in reversed(commits) if row["sequence"] <= sequence), None)
        tip = rows[sequence]["previous"] if sequence < len(rows) else journal[-32:].hex()
        need(committed is not None and tip == cut["journal_tip"]
             and (exact_counter(committed["height"]), committed["round"], committed["step"])
             == (cut["private_height"], cut["private_round"], cut["private_step"]),
             "S12_AUDIT_REVIEWED_PRIVATE_CUT_NOT_IN_STOPPED_JOURNAL")
        state = {name: {"sha256": digest(home / name), "identity": s10.file_identity(home / name)}
                 for name in PRIVATE_STATE}
        need(state[PRIVATE_STATE[0]]["sha256"] == receipt["private_journal_sha256"]
             and state[PRIVATE_STATE[3]]["sha256"] == selection["signer_key_file_sha256_hex"],
             "S12_AUDIT_SELECTED_CUSTODY_CHANGED")
        writer = writer_barriers(path, barriers, receipt)
        if "writer" in cut:
            review = cut["writer"]
            writer_id = read(root / "public.json")["nodes"][MANAGED]["financial_public_key_hex"]
            history = checked_writer_journal(home / PRIVATE_STATE[1], writer_id, review["durable_sequence"])
            need(review["height"] == cut["committed_height"] and review["state"] == cut["app_hash"]
                 and history["reviewed"] == {field: review[field] for field in ("height", "state")}
                 and history["durable_sequence"] == receipt["final_durable_sequence"]
                 and receipt["drain_durable_sequence"] >= review["durable_sequence"],
                 "S12_AUDIT_STOP_REVIEWED_WRITER_CUT_OR_DURABLE_BARRIERS")
            writer["history"] = history
        evidence.update({"result": "PASS", "fixture_permit_sha256": selection["authorization_sha256_hex"],
                         "private_state": state, "writer": writer,
                         "sealed_stop": sealed_stop_files(custody, evidence["original"]),
                         "checked_locks": locks, "closed_endpoints": len(endpoints)})
    return evidence


def frame(data, count):
    raw = data.read(count)
    need(len(raw) == count, "S12_AUDIT_TRUNCATED_FRAME")
    return raw


def observed_blocks(output, through):
    with output.open("rb") as data:
        for index in range(through + 2):
            header = frame(data, 16)
            size = int.from_bytes(header[12:], "big")
            kind = 1 if index == 0 else 3 if index == through + 1 else 2
            need(header[:8] == b"CECOBS2\0" and header[8] == kind and header[9:12] == b"\0" * 3
                 and 0 < size <= (64 * 1024 * 1024 if kind == 2 else 128 * 1024),
                 "S12_AUDIT_OBSERVER_FRAME_HEADER")
            if kind != 2:
                metadata = json.loads(frame(data, size))
                if kind == 3:
                    need(metadata == {"schema": "cec-native-observer-complete-v2", "verified_height": through}
                         and not data.read(1), "S12_AUDIT_OBSERVER_CLOSURE_INCOMPLETE")
                continue
            end = data.tell() + size
            metadata_size = int.from_bytes(frame(data, 4), "big")
            need(0 < metadata_size <= min(size - 8, 128 * 1024), "S12_AUDIT_OBSERVER_METADATA_SIZE")
            meta = json.loads(frame(data, metadata_size))
            count = int.from_bytes(frame(data, 4), "big")
            need(count <= (end - data.tell()) // 4, "S12_AUDIT_OBSERVER_ENTRY_COUNT")
            entries = []
            for _ in range(count):
                length = int.from_bytes(frame(data, 4), "big")
                need(0 < length <= end - data.tell(), "S12_AUDIT_OBSERVER_ENTRY_LENGTH")
                entries.append(frame(data, length))
            need(data.tell() == end and meta["schema"] == "cec-native-observer-block-v2"
                 and meta["height"] == index and meta["commits_verified"] == (1 if index == 1 else 2),
                 "S12_AUDIT_OBSERVER_BLOCK_SEQUENCE")
            yield meta, entries


def signed_history(root, output, through):
    prepare = read(root / "prepared.json")
    permit_path = root / "authorization.json"
    permit = read(permit_path)
    config = read(root / "network.json")
    genesis = root / "engine-genesis.json"
    need(permit["local_profile_hex"] == s01.PROFILE and config["block_interval_ms"] == 12_000
         and config["epoch_blocks"] == 5 and permit["run_id"] == config["run_id"]
         and digest(permit_path) == prepare["permit_sha256"]
         and digest(genesis) == prepare["genesis_sha256"] == permit["engine_genesis_sha256_hex"],
         "S12_AUDIT_SIGNED_HISTORY_SELECTION")
    lock = read(SOURCE.parents[1] / "artifacts/abci-observer-dpos-s01-lock.json")
    image = root / "bin/helper"
    with image.open("rb") as observer, output.open("xb") as stream:
        fd = observer.fileno()
        binary_sha = hashlib.file_digest(observer, "sha256").hexdigest()
        need(binary_sha == lock["binary_sha256"] == permit["native_artifacts"]["observer_sha256_hex"],
             "S12_AUDIT_PINNED_SIGNED_OBSERVER")
        subprocess.run([f"/proc/self/fd/{fd}", "--cec-dpos-s01-candidate", "--stream-v2", "--participation-v1",
                        "--genesis", genesis, "--genesis-sha256", prepare["genesis_sha256"],
                        "--height", str(through), "--blocks", root / "history"],
                       pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.DEVNULL,
                       check=True)
        stream.flush()
        os.fsync(stream.fileno())
    return permit, binary_sha


def domain_hash(domain, *parts):
    return hashlib.sha256(b"".join(struct.pack("<Q", len(part)) + part for part in (domain, *parts))).digest()


def candidate_metadata(candidate, permit):
    # This audit accepts exactly the zero-monetary S01 Metadata shape. The
    # shared ledger independently evaluates all certificates and protocol rules.
    version = candidate[:4]
    context_end = 5 + 4 * 32
    funding_end = context_end + 32 + 2 + 8
    need(version in (b"NAM2", b"NAM3") and candidate[4] == 10
         and candidate[context_end + 32:funding_end] == bytes(10), "S12_AUDIT_METADATA_FUNDING_OR_FACTS")
    offset = funding_end
    if version == b"NAM3":
        policy = candidate[offset]
        need(policy in (0, 1), "S12_AUDIT_METADATA_ADMISSION_POLICY")
        offset += 1 + 8 * policy
    size = int.from_bytes(candidate[offset:offset + 4], "little")
    body_end = offset + 4 + size
    request = candidate[offset + 4:body_end]
    need(len(candidate) == body_end + 4 + 64 and candidate[body_end:body_end + 4] == bytes(4),
         "S12_AUDIT_METADATA_PROOF_OR_SIGNATURE_SHAPE")
    keys = [request[8 + index * 32:8 + (index + 1) * 32].hex() for index in range(8)]
    sequence_offset = 8 + 8 * 32
    name_offset = sequence_offset + 8 + 1 + 4
    metadata_size = int.from_bytes(request[name_offset - 4:name_offset], "little")
    need(len(request) >= name_offset and request[:8] == b"CECLIVE2" and request[sequence_offset + 8] == 2
         and len(request) == name_offset + metadata_size
         and keys[:4] == [permit[field] for field in ("network_id_hex", "genesis_artifact_hex",
                                                      "config_hash_hex", "proof_profile_id_hex")]
         and keys[5] == domain_hash(b"NAM/context", candidate[5:context_end]).hex(),
         "S12_AUDIT_EXACT_METADATA_CONTEXT")
    return {"candidate_sha256": hashlib.sha256(candidate).hexdigest(),
            "transaction": domain_hash(b"NAM/transaction", candidate).hex(),
            "request_identity": domain_hash(b"CEC/DPoS/live-control-request/v1", request).hex(),
            "pool": keys[6], "request_id": keys[7],
            "sequence": int.from_bytes(request[sequence_offset:sequence_offset + 8], "little"),
            "metadata": request[name_offset:].decode("utf-8"), "fee": 0,
            "nullifiers": 0, "outputs": 0, "proof_bytes": 0}


def verify_metadata(receipt, ledger, observed, permit):
    candidate_sha = exact_id(receipt["candidate_sha256"])
    height = exact_counter(receipt["accepted_height"])
    checks = [(meta, entries) for meta, entries in observed if entries]
    selected = []
    for meta, entries in checks:
        for index, entry in enumerate(entries):
            need(len(entry) >= 4 and int.from_bytes(entry[:4], "little") == len(entry) - 4,
                 "S12_AUDIT_CLOSED_CHAIN_ENTRY_FRAME")
            fields = s01.journey.receipt_fields(entry[4:])
            if fields and fields[1] and fields[2] and hashlib.sha256(fields[0]).hexdigest() == candidate_sha:
                selected.append((meta["height"], index, fields[0]))
    need(len(selected) == 1 and selected[0][0] == height, "S12_AUDIT_EXACTLY_ONE_METADATA_ENTRY")
    # The existing signed-history census recognizes only the selected original
    # and the profile's exact periodic retained-segment checkpoint.
    facts = candidate_metadata(selected[0][2], permit)
    for field in ("candidate_sha256", "transaction", "pool", "request_id"):
        need(facts[field] == exact_id(receipt[field]), "S12_AUDIT_WRONG_ORIGINAL_IDENTITY")
    if "request_identity" in receipt:
        need(facts["request_identity"] == exact_id(receipt["request_identity"]), "S12_AUDIT_WRONG_REQUEST_IDENTITY")
    for field in ("fee", "sequence"):
        need(facts[field] == exact_counter(receipt[field]), "S12_AUDIT_WRONG_APPROVED_EXACT_AMOUNT_OR_SEQUENCE")
    for field in ("transaction", "request_id", "pool", "sequence", "candidate_sha256", "metadata"):
        need(facts[field] == ledger[field], "S12_AUDIT_LEDGER_EFFECT_DIFFERS_FROM_SIGNED_CANDIDATE")
    need(ledger["schema"] == "cec-s12-gui-public-ledger-audit-v1"
         and ledger["engine_genesis_sha256"] == permit["engine_genesis_sha256_hex"]
         and facts["metadata"] == receipt["metadata"]
         and ledger["administrator"] == exact_id(receipt["original_administrator"])
         and ledger["accepted_height"] == height == exact_counter(receipt["effective_height"])
         and ledger["payment_index"] == exact_counter(receipt.get("payment_index", ledger["payment_index"]))
         and ledger["accepted_operation"] == exact_counter(receipt.get("accepted_operation", ledger["accepted_operation"]))
         and ledger["commission_unchanged"] is True
         and ledger["spent_before"] == ledger["spent_after"]
         and ledger["note_count_before"] == ledger["note_count_after"]
         and exact_counter(ledger["residual_fee_atoms"]) == 0
         and ledger["fee_atoms_before"] == ledger["fee_atoms_after"], "S12_AUDIT_METADATA_EFFECT_OR_ACCOUNTING")
    at_effect, successor = observed[height - 1][0], observed[height][0]
    need(ledger["block_hash"] == at_effect["block_hash_hex"]
         and ledger["state_hash"] == successor["header_app_hash_hex"]
         and ledger["anchor_height"] == height + 1 == successor["height"]
         and ledger["anchor_hash"] == successor["block_hash_hex"], "S12_AUDIT_EFFECT_NOT_BOUND_BY_SIGNED_SUCCESSOR")
    if "observed_height" in receipt:
        review, observation, anchor = (receipt[f"{name}_height"] for name in ("reviewed", "observed", "anchor"))
        need(0 < review < height <= observation < anchor <= len(observed)
             and anchor == observation + 1 and receipt["reviewed_block"] == observed[review - 1][0]["block_hash_hex"]
             and receipt["observed_block"] == observed[observation - 1][0]["block_hash_hex"]
             and receipt["anchor_block"] == observed[anchor - 1][0]["block_hash_hex"]
             and receipt["previous_metadata"] == ledger["previous_metadata"], "S12_AUDIT_GUI_METADATA_CUTS_NOT_SIGNED")
    return {**facts, "accepted_height": height, "block_entry_index": selected[0][1], "anchor": ledger["anchor_hash"],
            "administrator": ledger["administrator"], "independent_ledger": ledger}


def metadata_projection(marker):
    if "effective" not in marker:
        return marker
    approved, effective = marker["response"], marker["effective"]
    need(approved["approved"] is True and effective["status"] == "effective", "S12_AUDIT_METADATA_UNAPPROVED_OR_UNCONFIRMED")
    original = approved["original"]
    for field in ("id", "feeAtoms", "metadata", "administrator", "candidateSha256", "transaction",
                  "reviewedHeight", "reviewedBlock", "previousMetadata"):
        need(original[field] == effective[field], "S12_AUDIT_METADATA_REPLACEMENT_OR_CHANGED_TERMS")
    return {"candidate_sha256": exact_id(effective["candidateSha256"]), "transaction": exact_id(effective["transaction"]),
            "pool": exact_id(effective["id"]["pool"]), "request_id": exact_id(effective["id"]["request"]),
            "sequence": exact_counter(effective["id"]["sequence"]), "fee": exact_counter(effective["feeAtoms"]),
            "metadata": effective["metadata"], "previous_metadata": effective["previousMetadata"],
            "original_administrator": exact_id(effective["administrator"]),
            "effective_height": exact_counter(effective["effectiveHeight"]),
            "accepted_height": exact_counter(effective["effectiveHeight"]),
            "reviewed_height": exact_counter(effective["reviewedHeight"]),
            "reviewed_block": exact_id(effective["reviewedBlock"]),
            "observed_height": exact_counter(effective["observedHeight"]),
            "observed_block": exact_id(effective["observedBlock"]),
            "anchor_height": exact_counter(effective["signedSuccessorHeight"]),
            "anchor_block": exact_id(effective["signedSuccessorBlock"])}


def selected_duty(observed, height, signer_id):
    need(0 < height < len(observed), "S12_AUDIT_MISSING_SIGNED_DUTY_SUCCESSOR")
    at_height, next_height = observed[height - 1][0], observed[height][0]
    duty = next_height["canonical_participation"]
    matches = [slot for slot in duty["slots"] if slot["consensus_hex"] == signer_id]
    need(duty["duty_height"] == height and duty["block_hash_hex"] == at_height["block_hash_hex"]
         and len(matches) == 1, "S12_AUDIT_EXACT_DUTY_SLOT")
    return {**matches[0], "slot": matches[0]["slot"].lower(),
            "duty_height": height, "signed_successor": next_height["block_hash_hex"]}


def verify_reviewed_cut(observed, stop):
    cut = stop["cut"]
    height = cut["committed_height"]
    need(0 < height < len(observed)
         and observed[height - 1][0]["block_hash_hex"] == cut["block_hash"]
         and observed[height][0]["header_app_hash_hex"] == cut["app_hash"],
         "S12_AUDIT_REVIEWED_STOP_CUT_NOT_SIGNED")
    if "writer" in cut:
        for record in (cut["writer"], stop["writer"]["history"]["last_head"]):
            height = record["height"]
            need(0 < height < len(observed) and record["state"] == observed[height][0]["header_app_hash_hex"],
                 "S12_AUDIT_REVIEWED_OR_FINAL_WRITER_STATE_NOT_SIGNED")


def signed_resume(root, observed, first, last, absent_height):
    home = root / f"v{MANAGED}"
    first_stop, last_stop = first["receipt"], last["receipt"]
    signer_id = first["cut"]["signer_public_key"]
    verify_reviewed_cut(observed, first)
    verify_reviewed_cut(observed, last)
    absent = selected_duty(observed, absent_height, signer_id)
    need(first["original"] != last["original"]
         and first["cut"]["owner_generation"] < last["cut"]["owner_generation"]
         and first["cut"]["incarnation"] != last["cut"]["incarnation"]
         and signer_id == last["cut"]["signer_public_key"]
         and first_stop["private_height"] < absent_height < last_stop["private_height"]
         and absent["slot"] == "absent", "S12_AUDIT_STOPPED_DUTY_OR_RESUME_CUSTODY")
    need(first["cut"]["writer"]["incarnation"] != last["cut"]["writer"]["incarnation"],
         "S12_AUDIT_RESUME_WRITER_REUSED_INCARNATION")
    for name in (PRIVATE_STATE[2], PRIVATE_STATE[3], PRIVATE_STATE[5]):
        need(first["private_state"][name] == last["private_state"][name], "S12_AUDIT_RESUME_CHANGED_CUSTODY")
    prefix_sizes = {}
    for relative in PRIVATE_STATE[:2]:
        first_state = first["private_state"][relative]
        prefix_size = first_state["identity"][5]
        need(s01.journey.prefix_hash(home / relative, prefix_size) == first_state["sha256"],
             "S12_AUDIT_RESUME_CHANGED_PRIVATE_PREFIX")
        prefix_sizes[relative] = prefix_size
    for name, segment in first["writer"]["history"]["segments"].items():
        need(name in last["writer"]["history"]["segments"] and re.fullmatch(r"cec-continuity(?:-segment-[0-9]{20})?\.bin", name),
             "S12_AUDIT_RESUME_WRITER_SEGMENT_MISSING")
        need(s01.journey.prefix_hash((home / PRIVATE_STATE[1]).with_name(name), segment["identity"][5]) == segment["sha256"],
             "S12_AUDIT_RESUME_WRITER_SEGMENT_PREFIX_CHANGED")
    rows, _, commits, _ = private_cut(home)
    signatures = {}
    for row, state in commits:
        height = exact_counter(state["height"])
        if (row["sequence"] <= first_stop["private_journal_sequence"] or state["step"] != 3
                or row["data"]["intent_sequence"] <= first_stop["private_journal_sequence"]):
            continue
        if height <= absent_height or height >= len(observed):
            continue
        need(rows[row["data"]["intent_sequence"] - 1]["kind"] == "PREPARE", "S12_AUDIT_RESUME_UNJOINED_INTENT")
        signatures[height, state["round"], state["signature"]] = row["sequence"]
    address = hashlib.sha256(bytes.fromhex(signer_id)).hexdigest()[:40].upper()
    for height in range(absent_height + 1, min(last_stop["private_height"], len(observed) - 1) + 1):
        if selected_duty(observed, height, signer_id)["slot"] != "commit":
            continue
        path = root / f"history/commit-{height}.json"
        meta = observed[height - 1][0]
        need(digest(path) == meta["commit_file_sha256"], "S12_AUDIT_RESUME_COMMIT_BYTES_CHANGED")
        block = read(path)["result"]["signed_header"]["commit"]
        for slot in block["signatures"]:
            if slot["block_id_flag"] == 2 and slot["validator_address"] == address:
                key = (height, exact_counter(block["round"]), slot["signature"])
                if key in signatures:
                    return {"stopped_duty": absent, "resumed_duty": selected_duty(observed, height, signer_id),
                            "checked_private_prefix_bytes": prefix_sizes,
                            "resumed_journal_sequence": signatures[key],
                            "resumed_signature_sha256": hashlib.sha256(
                                base64.b64decode(slot["signature"], validate=True)).hexdigest()}
    raise ValueError("S12_AUDIT_NO_RESUMED_SIGNED_PRECOMMIT_MATCHED_DURABLE_JOURNAL")


def network_census(root, endpoints):
    s10.expect_endpoints_closed(endpoints)
    namespace = Path("/proc/self/ns/net").stat().st_ino
    paths = {"fixture": root}
    wallet = root.parent.parent / "s12" / root.name
    if wallet.is_dir():
        private_directory(wallet)
        paths["wallet"] = wallet
    prefixes = tuple(str(path) + os.sep for path in paths.values())
    with Path("/proc/net/unix").open() as table:
        active = [field[-1] for line in table if len(field := line.split(maxsplit=7)) == 8
                  and field[-1].rstrip().startswith(prefixes)]
    need(not active, "S12_AUDIT_ACTIVE_OWNED_UNIX_SOCKET")
    retained = []
    for scope, base in paths.items():
        for directory, _, names in os.walk(base):
            for name in names:
                path = Path(directory) / name
                if stat.S_ISSOCK(path.lstat().st_mode):
                    retained.append(str(Path(scope) / path.relative_to(base)))
    return {"net_namespace_inode": namespace, "closed_loopback_endpoints": len(endpoints),
            "active_owned_unix_sockets": 0, "audited_socket_roots": list(paths),
            "retained_unbound_socket_paths": sorted(retained)}


def process_identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return int(fields[19])


def desktop_closed(warm, cold, first, last):
    held = warm["checks"]["held_completed_stop"]
    observed = cold["checks"]["cold_stop_original"]
    warm_closed, cold_closed = (journey["closed"] for journey in (warm, cold))
    for journey, closed in ((warm, warm_closed), (cold, cold_closed)):
        need(journey["result"] == "PASS" and closed == [entry["identity"] for entry in journey["processes"]],
             "S12_AUDIT_DESKTOP_APP_OR_EXCLUDED_WINDOW_NOT_JOINED")
    first_gui = warm["checks"]["initial_stop"]["response"]["original"]
    final_gui = held["response"]["original"]
    need(held["renderer_received_response"] is False and observed["issued_stop_calls"] == 0
         and first_gui == observed["initial"] and first_gui["id"] == first["original"]
         and final_gui == observed["original"] and final_gui["id"] == last["original"],
         "S12_AUDIT_ACTUAL_HELD_REPLY_OR_COLD_READBACK_MISMATCH")
    warm_app, cold_app = held["app"], observed["app"]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    need(warm_app == observed["prior_app"] and warm_app == warm["host_app"] and cold_app == cold["host_app"]
         and warm_app["boot"] == cold_app["boot"] == boot
         and warm_app["executable_sha256"] == cold_app["executable_sha256"]
         and warm_app["start_ticks"] < cold_app["start_ticks"], "S12_AUDIT_COLD_PROCESS_OR_IMAGE_BINDING")
    for app in (warm_app, cold_app):
        need(process_identity(app["pid"]) != app["start_ticks"], "S12_AUDIT_OLD_OR_COLD_APP_REMAINS_ACTIVE")
    return {"warm": warm_app, "cold": cold_app, "joined_windows": len(warm_closed) + len(cold_closed),
            "cold_stop_commands": 0, "held_reply": True}


def fixture_closed(root, ready_path, endpoints_path):
    ready = read(ready_path)
    fixture_output = ready_path.parent
    results = read(fixture_output / "result.json")
    groups = read(fixture_output / "cleanup.json")
    endpoints = read(endpoints_path)
    original_net = int(re.fullmatch(r"net:\[([0-9]+)\]", ready["net_namespace"])[1])
    endpoint_count = sum(len(s10.endpoints_for(node)) for node in read(root / "network.json")["nodes"])
    need(root == Path(ready["operator_root"]) and results["status"] == "PASS"
         and endpoint_count == results["selected_endpoints_closed"] == endpoints["closed_loopback_endpoints"]
         and endpoints["net_namespace_inode"] == original_net and endpoints["active_owned_unix_sockets"] == 0
         and groups and all(row["group_empty"] and not row["forced"] for row in groups),
         "S12_AUDIT_EXACT_FIXTURE_CLEANUP")
    need(process_identity(ready["pid"]) != ready["start_ticks"], "S12_AUDIT_FIXTURE_CONTROLLER_REMAINS_ACTIVE")
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            namespace = (proc / "ns/net").stat().st_ino
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        need(namespace != original_net, "S12_AUDIT_FIXTURE_NETWORK_STILL_HAS_PROCESSES")
    return {"controller_groups_joined": len(groups), "live_processes_in_owned_namespace": 0, **endpoints}


def verify_live_health(health_record, observed, admin_pool, managed, signer_id):
    # Trust renewal and current local facts have distinct lifetimes. The
    # independently bracketed ordinary health read supplies the live sample.
    view = health_record["observed"]
    health, pool = view["health"], view["registered_pool"]
    ready = health["chain"]["observed"]
    signer = health["signer"]["current"]
    writer = health["financial"]
    resources = health["resources"]
    registry = pool["cut"]
    height = exact_counter(ready["height"])
    writer_height = exact_counter(writer["writer_height"])
    state_height = exact_counter(registry["height"])
    anchor_height = exact_counter(registry["successor_height"])
    need(0 < min(height, writer_height, state_height) and max(height, writer_height) < len(observed)
         and anchor_height == state_height + 1 <= len(observed)
         and anchor_height >= health_record["least_independent_height"]
         and ready["block"] == observed[height - 1][0]["block_hash_hex"]
         and ready["state"] == observed[height][0]["header_app_hash_hex"]
         and signer["committed_height"] == ready["height"]
         and signer["block"] == ready["block"] and signer["state"] == ready["state"]
         and health["signer"]["public_key"] == signer_id
         and health["signer"]["state"] == "signing_ready" and writer["ready"] is True
         and writer["signing_halted"] is False
         and writer["writer_state"] == observed[writer_height][0]["header_app_hash_hex"]
         and health["registry"]["managed_pool"] == managed["pool_hex"]
         and view["pool"] == admin_pool["pool_hex"] and pool["original_administrator"] == admin_pool["operator_hex"]
         and pool["original_consensus"] == admin_pool["native_public_key_hex"] != signer_id
         and registry["block"] == observed[state_height - 1][0]["block_hash_hex"]
         and registry["state"] == observed[state_height][0]["header_app_hash_hex"]
         and registry["successor_block"] == observed[state_height][0]["block_hash_hex"]
         and exact_counter(resources["available_bytes"]) >= exact_counter(resources["minimum_available_bytes"])
         and exact_counter(resources["available_inodes"]) >= exact_counter(resources["minimum_available_inodes"]),
         "S12_AUDIT_LIVE_ROLE_CUT_OR_RESOURCE_OBSERVATION")
    evidence = {role: health[role]["evidence"] for role in ("node", "chain", "signer", "financial", "registry", "resources")}
    need(all(row["source"] and exact_counter(row["age_ms"]) <= exact_counter(row["fresh_for_ms"])
             for row in evidence.values()), "S12_AUDIT_LIVE_OBSERVATION_SOURCE_OR_FRESHNESS")
    participation = health["registry"]["participation"]
    duty = selected_duty(observed, exact_counter(participation["duty_height"]), signer_id)
    need(participation["observation_only"] is True and participation["slot"] == duty["slot"]
         and participation["successor_block"] == duty["signed_successor"]
         and exact_counter(participation["voting_power"]) == duty["power"], "S12_AUDIT_LIVE_DUTY_OBSERVATION")
    summary = {"node_height": height, "writer_height": writer_height, "registry_height": state_height,
               "sources": {role: {"source": row["source"], "age_ms": row["age_ms"]} for role, row in evidence.items()},
               "duty": duty, "available_bytes": resources["available_bytes"],
               "available_inodes": resources["available_inodes"]}
    return {**summary, "managed_pool": managed["pool_hex"], "metadata_target_pool": admin_pool["pool_hex"]}


def verify_passive_health(record, observed):
    cut, bracket = record["same_cut"], record["independent"]
    before = bracket["before"]
    height = exact_counter(cut["height"])
    need(bracket["result"] == "PASS" and bracket["same_wallet_scope"] is True
         and bracket["effective_metadata_marker_absent"] is True
         and bracket["same_application_cut"] == cut and before == bracket["after"]
         and before["joined_journal_read"] is True and before["tail"] == cut["signer_journal_tip"]
         and before["writer"]["durable_sequence"] == exact_counter(cut["writer_durable_sequence"])
         and before["writer"]["height"] == height and 0 < height < len(observed)
         and cut["block"] == observed[height - 1][0]["block_hash_hex"]
         and cut["state"] == before["writer"]["state_hash_hex"] == observed[height][0]["header_app_hash_hex"],
         "S12_AUDIT_PASSIVE_HEALTH_CHANGED_WRITER_OR_SIGNER_JOURNAL")
    return {"height": height, "writer_sequence": before["writer"]["durable_sequence"],
            "journal_sequence": exact_counter(cut["signer_journal_sequence"]), "unchanged": True}


def signed_audit(args):
    first, last, cold = (read(path) for path in (args.first_stop, args.last_stop, args.cold_stop))
    originals = read(args.cold_originals)
    need(last == cold and stop_record(first) == stop_record(originals["first"])
         and stop_record(last) == stop_record(originals["last"]),
         "S12_AUDIT_COLD_CHANGED_ORIGINAL_OR_PRIVATE_STATE")
    stream = args.output.with_suffix(".signed.bin")
    permit, observer_sha = signed_history(args.root, stream, args.height)
    permit_sha = digest(args.root / "authorization.json")
    need(first["fixture_permit_sha256"] == last["fixture_permit_sha256"] == permit_sha,
         "S12_AUDIT_STOP_AND_SIGNED_HISTORY_PERMIT_MISMATCH")
    observed = list(observed_blocks(stream, args.height))
    metadata = verify_metadata(metadata_projection(read(args.metadata)), read(args.ledger), observed, permit)
    pools = read(args.root / "public.json")["nodes"]
    admin_pool = next(pool for pool in pools if pool["pool_hex"] == metadata["pool"])
    managed = pools[MANAGED]
    signer_id = first["cut"]["signer_public_key"]
    need(admin_pool["pool_hex"] != managed["pool_hex"]
         and admin_pool["operator_hex"] == metadata["administrator"]
         and managed["native_public_key_hex"] == signer_id == permit["nodes"][MANAGED]["comet_public_key_hex"]
         and managed["financial_public_key_hex"] not in (signer_id, metadata["administrator"]),
         "S12_AUDIT_ADMINISTRATOR_MANAGED_SIGNER_WRITER_BINDINGS")
    for pool in (admin_pool, managed):
        stable_pool_id = domain_hash(b"NAM/DPoS/stable-pool/v1", bytes.fromhex(permit["network_id_hex"]),
                                    bytes.fromhex(pool["operator_hex"])).hex()
        need(pool["pool_hex"] == stable_pool_id, "S12_AUDIT_STABLE_ORIGINAL_POOL_ID")
    for block, _ in observed:
        need(digest(args.root / "history" / f"block-{block['height']}.json") == block["block_file_sha256"],
             "S12_AUDIT_CENSUS_INPUT_DIFFERS_FROM_SIGNED_OBSERVER")
    accounting = signer.check_financial_history(args.root, args.height, expected_payment=metadata["candidate_sha256"])
    need(accounting["included_payment_height"] == metadata["accepted_height"], "S12_AUDIT_SIGNED_AND_RETAINED_ENTRY_CENSUS")
    continuity = signed_resume(args.root, observed, first, last, args.absent_height)
    warm_journey, cold_journey = read(args.warm_journey), read(args.cold_journey)
    desktops = desktop_closed(warm_journey, cold_journey, first, last)
    need(cold_journey["checks"]["cold_stop_original"]["prior_receipt_sha256"] == digest(args.warm_journey),
         "S12_AUDIT_COLD_SELECTED_DIFFERENT_WARM_RECEIPT")
    live_health = verify_live_health(warm_journey["checks"]["health"], observed, admin_pool, managed, signer_id)
    passive_health = verify_passive_health(warm_journey["checks"]["passive_health_same_cut"], observed)
    cold_cut = cold_journey["checks"]["independent_stopped_history"]
    final_duty = selected_duty(observed, cold_cut["absent_at"], last["cut"]["signer_public_key"])
    pin = args.fixture_ready.parent / f"independent-header-{cold_cut['header_height']}.json"
    need(last["receipt"]["private_height"] < cold_cut["absent_at"]
         and cold_cut["header_height"] == cold_cut["absent_at"] + 1
         and digest(pin) == cold_cut["pin_sha256"] and read(pin)["header_hash"] == final_duty["signed_successor"]
         and final_duty["slot"] == "absent",
         "S12_AUDIT_FINAL_STOPPED_DUTY_NOT_AUTHENTICATED")
    cleanup = fixture_closed(args.root, args.fixture_ready, args.endpoints)
    return {"schema": "cec-s12-gui-signed-audit-v1", "status": "PASS", "permit_sha256": permit_sha,
            "observer_sha256": observer_sha, "signed_replay_sha256": digest(stream),
            "last_signed_height": args.height, "milestones": {
                str(height): observed[height - 1][0]["block_hash_hex"] for height in (1, 5, 10)},
            "metadata": metadata, "accounting": accounting, "continuity": continuity,
            "first_stop_original": first["original"], "final_stop_original": last["original"],
            "desktop_processes": desktops, "fixture_cleanup": cleanup, "final_stopped_duty": final_duty,
            "live_health": live_health, "passive_health": passive_health}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stops = commands.add_parser("stopped", help="check one stopped native original in the live fixture namespace")
    stops.add_argument("--stop", type=Path, required=True)
    stops.add_argument("--compare", type=Path)
    stops.add_argument("--custody", type=Path, required=True)
    stops.add_argument("--projected", action="store_true")
    stops.add_argument("--cold-last", action="store_true", help="take the last record from the cold native reader output")
    stops.add_argument("--net-namespace-inode", type=int, required=True)
    endpoints = commands.add_parser("endpoints", help="inspect the original private fixture network after its peers stop")
    endpoints.add_argument("--net-namespace-inode", type=int, required=True)
    signed = commands.add_parser("signed", help="verify retained signed evidence through the final Stop successor")
    signed.add_argument("--height", type=int, required=True)
    signed.add_argument("--absent-height", type=int, required=True)
    for field in ("metadata", "ledger", "first-stop", "last-stop", "cold-stop", "cold-originals",
                  "warm-journey", "cold-journey", "fixture-ready", "endpoints"):
        signed.add_argument("--" + field, type=Path, required=True)
    prepare = commands.add_parser("prepare", help="bind read-only native audit requests to actual GUI originals")
    for field in ("metadata", "first-stop", "last-stop", "output"):
        prepare.add_argument("--" + field, type=Path, required=True)
    for command in (stops, endpoints, signed):
        command.add_argument("--root", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        private_directory(args.output)
        metadata = metadata_projection(read(args.metadata))
        fields = ("accepted_height", "pool", "transaction")
        save(args.output / "audit-public-request.json", {field: metadata[field] for field in fields})
        save(args.output / "audit-stop-originals-request.json",
             {"first": exact_id(read(args.first_stop)["original"]), "last": exact_id(read(args.last_stop)["original"])})
        return
    args.root = args.root.resolve(strict=True)
    private_directory(args.root)
    private_directory(args.output.parent)
    if args.command in {"stopped", "endpoints"}:
        need(Path("/proc/self/ns/net").stat().st_ino == args.net_namespace_inode, "S12_AUDIT_CROSSED_NET_NAMESPACE")
    if args.command == "stopped":
        record = read(args.stop)
        need(not (args.cold_last and args.projected), "S12_AUDIT_CONFLICTING_STOP_FORMS")
        result = stopped(args.root, args.custody, record["last"] if args.cold_last else record, projected=args.projected)
        if args.compare:
            need(result == read(args.compare), "S12_AUDIT_STOP_OR_PRIVATE_STATE_CHANGED_ACROSS_COLD_READ")
    elif args.command == "endpoints":
        nodes = read(args.root / "network.json")["nodes"]
        result = network_census(args.root, [endpoint for node in nodes for endpoint in s10.endpoints_for(node)])
    else:
        need(args.height >= 11, "S12_AUDIT_MISSING_PROGRESSIVE_EPOCHS")
        result = signed_audit(args)
    save(args.output, result)
    print(args.output)


if __name__ == "__main__":
    main()
