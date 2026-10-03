#!/usr/bin/env python3
"""Prospective NSR native pressure and complete-original-state restart hooks.

No import-time execution. Root supplies authenticated immutable roles, owns
the nine-validator run, cold honest wallet offers, metrics, replay and scans.
The peer helper's actual flushed-prefix marker gates honest release together
with an actual HTTP write. Historical Source21 authority is never consumed.
"""
from __future__ import annotations

import hashlib
import base64
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import threading
import time

NS = 10**9
SOURCES = {"n02_pressure": "crates/cec-node/examples/n02_malformed_pressure.rs",
           "a4_malformed_proof": "crates/cec-crypto/examples/a4_malformed_proof.rs",
           "nsr_reliability_fixture": "crates/cec-lab/examples/nsr_reliability_fixture.rs"}
PEER_CASES = ["oversize_prefix", "short_declared_payload", "u32_max_prefix",
              "truncated_prefix", "truncated_payload", "trailing_byte",
              "unsupported_version", "unsupported_type", "wrong_network", "wrong_config"]
HEX = re.compile("[0-9a-f]{64}")
PEER = re.compile("[1-9A-HJ-NP-Za-km-z]{32,96}")


class Failure(Exception):
    """Fixed codes only. Private response bytes and errors never escape."""


def need(value, code):
    if not value:
        raise Failure(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()


def digest(path, maximum=2*1024**3):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path,
         "NSR_FAULT_FILE_PATH")
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and before.st_size <= maximum, "NSR_FAULT_FILE_BOUND")
        hashed, count = hashlib.sha256(), 0
        while True:
            chunk = os.read(fd, 1024**2)
            if not chunk:
                break
            count += len(chunk)
            need(count <= maximum, "NSR_FAULT_FILE_BOUND")
            hashed.update(chunk)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(count == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields)
             and os.path.samestat(after, path.lstat()), "NSR_FAULT_FILE_CHANGED")
        return hashed.hexdigest()
    finally:
        os.close(fd)


def read_json(path, maximum=1024**2):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "NSR_FAULT_DUPLICATE_JSON")
            result[key] = value
        return result
    try:
        return json.loads(read_bytes(path, maximum), object_pairs_hook=pairs,
                          parse_constant=lambda _: need(False, "NSR_FAULT_JSON_NUMBER"))
    except Failure:
        raise
    except Exception:
        raise Failure("NSR_FAULT_JSON") from None


def read_bytes(path, maximum, *, private=False):
    """Held, finite read; a pathname stat never authorizes an unbounded read."""
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "NSR_FAULT_FILE_PATH")
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and before.st_size <= maximum and (not private or before.st_mode & 0o077 == 0),
             "NSR_FAULT_READ_BOUND")
        chunks, count = [], 0
        while True:
            chunk = os.read(fd, min(65536, maximum+1-count))
            if not chunk:
                break
            count += len(chunk); chunks.append(chunk)
            need(count <= maximum, "NSR_FAULT_READ_BOUND")
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(count == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields)
             and os.path.samestat(after, path.lstat()), "NSR_FAULT_FILE_CHANGED")
        return b"".join(chunks)
    finally:
        os.close(fd)


def write(path, value):
    path = Path(path)
    need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
         "NSR_FAULT_EVIDENCE_PATH")
    raw = encoded(value)
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return hashlib.sha256(raw).hexdigest()


def pinned_json(run, relative, maximum=1024**2):
    need(type(relative) is str and not Path(relative).is_absolute()
         and ".." not in Path(relative).parts, "NSR_FAULT_RUNTIME_INPUT_PATH")
    path = Path(run.path)/relative
    need(run.manifest.get("immutable_files_sha256", {}).get(relative) == digest(path, maximum),
         "NSR_FAULT_RUNTIME_INPUT_PIN")
    return read_json(path, maximum)


def image_fd(repository, store, images, role):
    row = images.get(role)
    need(type(row) is dict and {"path", "sha256", "bytes", "source_sha256"} <= row.keys()
         and role in SOURCES and type(row["sha256"]) is str and HEX.fullmatch(row["sha256"])
         and type(row["source_sha256"]) is str and HEX.fullmatch(row["source_sha256"])
         and type(row["bytes"]) is int and 1 <= row["bytes"] <= 2*1024**3,
         "NSR_FAULT_QUALIFIED_ROLE")
    source = Path(repository)/SOURCES[role]
    need(digest(source, 1024**2) == row["source_sha256"], "NSR_FAULT_SOURCE_BINDING")
    if role == "nsr_reliability_fixture":
        # The compiled test role has modules; a main-file hash alone cannot
        # bind its adversarial setup and independent private audit code.
        census = row.get("source_files_sha256")
        need(type(census) is dict and SOURCES[role] in census
             and census[SOURCES[role]] == row["source_sha256"],
             "NSR_FAULT_FIXTURE_MODULE_CENSUS_REQUIRED")
        actual = list((Path(repository)/"crates/cec-lab/examples").glob("nsr_reliability_fixture*.rs"))
        module_directory = Path(repository)/"crates/cec-lab/examples/nsr_reliability_fixture"
        if module_directory.exists():
            actual += list(module_directory.rglob("*.rs"))
        need(len(actual) <= 16 and all(str(path.relative_to(repository)) in census for path in actual),
             "NSR_FAULT_FIXTURE_MODULE_CENSUS_REQUIRED")
        for name, pin in census.items():
            need(type(name) is str and not Path(name).is_absolute() and ".." not in Path(name).parts
                 and type(pin) is str and HEX.fullmatch(pin)
                 and digest(Path(repository)/name, 4*1024**2) == pin,
                 "NSR_FAULT_FIXTURE_MODULE_SOURCE_CHANGED")
    image, obj = Path(row["path"]), store.verify(row["sha256"], row["bytes"])
    need(image.is_absolute() and image.resolve(strict=True) == image,
         "NSR_FAULT_IMAGE_PATH")
    fd = os.open(image, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_IMODE(info.st_mode) == 0o500 and info.st_uid == os.getuid()
             and info.st_size == row["bytes"] and os.path.samestat(info, obj.stat()),
             "NSR_FAULT_IMMUTABLE_IMAGE")
        return fd
    except Exception:
        os.close(fd)
        raise


def context(run, payment, *, mode="cec"):
    manifest = run.manifest
    need(mode in ("cec", "bft-control") and manifest.get("mode") == mode,
         "NSR_FAULT_PAYMENT_MODE_BINDING")
    need(type(payment) is bytes and 193 <= len(payment) <= 10000,
         "NSR_FAULT_PAYMENT_BOUND")
    need(len(manifest["validators"]) == 9 and all(
        manifest[k] == payment[a:b].hex() for k, a, b in (
            ("network_id_hex", 2, 34), ("config_hash_hex", 34, 66), ("profile_id_hex", 66, 98))),
        "NSR_FAULT_PAYMENT_CONTEXT")
    fee = int.from_bytes(payment[106:114], "little")
    need(1 <= fee <= 2**63-1, "NSR_FAULT_FEE")
    return dict(network_hex=manifest["network_id_hex"], config_hex=manifest["config_hash_hex"],
                profile_hex=manifest["profile_id_hex"], anchor_hex=payment[124:156].hex(), fee=fee)


def default_plan(reliability):
    http = reliability.default_plan()
    # Two HTTP connections plus two peer prefix streams: aggregate four.
    http.update(workers=2, rounds=40, request_timeout_ms=1250, slow_hold_ms=1000,
                wave_interval_ms=0, phase_seconds=600, max_sent_bytes=16*1024**2,
                api_body_limit_bytes=2*65536+1024)
    return dict(schema="cec-nsr-pressure-plan-v1", http=http, sender_index=8,
                target_index=0, max_frame=65536, peer_streams=2, peer_rounds=64,
                peer_request_timeout_ms=1500, peer_hold_ms=2000,
                peer_deadline_ms=180000, peer_drain_ms=1000,
                max_aggregate_attack_connections=4, generator_seconds=180,
                finish_seconds=610)


def validate_plan(plan, reliability):
    need(type(plan) is dict and set(plan) == set(default_plan(reliability))
         and plan["schema"] == "cec-nsr-pressure-plan-v1", "NSR_FAULT_PLAN_SCHEMA")
    reliability.validate_plan(plan["http"])
    limits = {"sender_index": (0, 8), "target_index": (0, 8), "max_frame": (83, 65536),
              "peer_streams": (1, 2), "peer_rounds": (1, 64),
              "peer_request_timeout_ms": (100, 2000), "peer_hold_ms": (100, 2000),
              "peer_deadline_ms": (1000, 180000), "peer_drain_ms": (1, 10000),
              "max_aggregate_attack_connections": (1, 4), "generator_seconds": (1, 180),
              "finish_seconds": (1, 610)}
    need(all(type(plan[k]) is int and lo <= plan[k] <= hi for k, (lo, hi) in limits.items()),
         "NSR_FAULT_PLAN_BOUND")
    need(plan["sender_index"] != plan["target_index"]
         and plan["peer_hold_ms"] >= plan["peer_request_timeout_ms"]
         and plan["http"]["workers"]+plan["peer_streams"] <= plan["max_aggregate_attack_connections"],
         "NSR_FAULT_AGGREGATE_BOUND")
    need(plan["peer_rounds"] == 64, "NSR_FAULT_FOUR_PROOF_BATCH_SCHEDULE_REQUIRED")
    minimum = plan["peer_request_timeout_ms"]*(10+plan["peer_rounds"]+17+1)+plan["peer_drain_ms"]
    need(minimum <= plan["peer_deadline_ms"]
         and plan["peer_deadline_ms"]+plan["peer_drain_ms"] < plan["finish_seconds"]*1000
         and plan["http"]["phase_seconds"] < plan["finish_seconds"], "NSR_FAULT_PHASE_BOUND")
    return {"max_attack_connections": plan["max_aggregate_attack_connections"],
            "peer_planned": 10+plan["peer_rounds"]*plan["peer_streams"]+17,
            "peer_retained_frame_budget": plan["max_frame"]*plan["peer_streams"]}


def peer_plan(run, pressure, binding, *, invalid_proof=None, semantic_inputs=None):
    roster = run.manifest["validators"]
    sender, target = roster[pressure["sender_index"]], roster[pressure["target_index"]]
    public = pinned_json(run, "generated-public.json")
    descriptor = pinned_json(run, "network-descriptor.json")
    frame = descriptor.get("consensus_limits", {}).get("max_frame_bytes")
    need(type(frame) is int and pressure["max_frame"] == frame
         and pressure["http"]["api_body_limit_bytes"] == 2*frame+1024,
         "NSR_FAULT_ACTUAL_ADMISSION_SIZE_BINDING")
    rows = public.get("validators")
    need(type(rows) is list and len(rows) == 9, "NSR_FAULT_PUBLIC_ROSTER")
    selected_peers = []
    for original in (sender, target):
        matches = [v for v in rows if v.get("operator_id") == original["operator_id"]]
        need(len(matches) == 1 and type(matches[0].get("libp2p_peer_id")) is str
             and PEER.fullmatch(matches[0]["libp2p_peer_id"])
             and matches[0].get("api_listen_address") == original["api_address"],
             "NSR_FAULT_ALLOWLIST_JOIN")
        if "libp2p_peer_id" in original:
            need(matches[0]["libp2p_peer_id"] == original["libp2p_peer_id"], "NSR_FAULT_ALLOWLIST_JOIN")
        selected_peers.append(matches[0])
    sender_public, target_public = selected_peers
    need(sender_public["libp2p_peer_id"] != target_public["libp2p_peer_id"], "NSR_FAULT_ALLOWED_PEER_IDENTITY")
    target_config = pinned_json(run, target["node_config"])
    need(any(route.get("peer_id") == sender_public["libp2p_peer_id"]
             and route.get("address") == sender_public["listen_multiaddress"]
             for route in target_config.get("routes", [])), "NSR_FAULT_TARGET_ALLOWLIST")
    selected = next(v for v in rows if v["operator_id"] == target["operator_id"])
    listen = selected["listen_multiaddress"]
    need(re.fullmatch(r"/ip4/127\.0\.0\.1/tcp/[1-9][0-9]{0,4}", listen)
         and int(listen.rsplit("/", 1)[1]) <= 65535, "NSR_FAULT_PEER_LOOPBACK")
    # Fresh generator's exact approved peer allowlist; no invented attacker key.
    need(type(invalid_proof) is dict and set(invalid_proof) == {
        "path", "sha256", "accepted_root_hex", "fee_atomic", "attempts", "max_inflight"}
        and invalid_proof["accepted_root_hex"] == binding.get("anchor_hex")
        and invalid_proof["fee_atomic"] == binding.get("fee")
        and invalid_proof["attempts"] == 16 and invalid_proof["max_inflight"] == 4,
        "NSR_FAULT_PEER_GENUINE_PROOF_REQUIRED")
    need(type(semantic_inputs) is dict and "honest_payment" in semantic_inputs
         and set(semantic_inputs) <= {"honest_payment", "invalid_receipt", "valid_duplicate"},
         "NSR_FAULT_PEER_HONEST_SEMANTIC_INPUT_REQUIRED")
    for packet in (invalid_proof, semantic_inputs["honest_payment"]):
        need(type(packet) is dict and type(packet.get("path")) is str
             and type(packet.get("sha256")) is str and HEX.fullmatch(packet["sha256"])
             and digest(Path(packet["path"]), 10000) == packet["sha256"],
             "NSR_FAULT_PEER_SEMANTIC_INPUT_PIN")
        read_bytes(Path(packet["path"]), 10000, private=True)
    if "invalid_receipt" in semantic_inputs:
        receipt = semantic_inputs["invalid_receipt"]
        need(type(receipt) is dict and set(receipt) == {"path", "sha256"}
             and digest(Path(receipt["path"]), 65536-83) == receipt["sha256"],
             "NSR_FAULT_RECEIPT_PIN")
        read_bytes(Path(receipt["path"]), 65536-83, private=True)
    if "valid_duplicate" in semantic_inputs:
        duplicate = semantic_inputs["valid_duplicate"]
        roster_keys = [row.get("cec_public_key_hex") for row in descriptor.get("roster", [])]
        need(type(duplicate) is dict and set(duplicate) == {
            "payment", "public_keys_hex", "target_signer_index"}
             and duplicate["public_keys_hex"] == roster_keys and len(roster_keys) == 9
             and all(type(key) is str and HEX.fullmatch(key) for key in roster_keys)
             and len(set(roster_keys)) == 9 and type(duplicate["target_signer_index"]) is int
             and 0 <= duplicate["target_signer_index"] < 9
             and target_public.get("cec_public_key_hex") == roster_keys[duplicate["target_signer_index"]],
             "NSR_FAULT_DUPLICATE_ACTUAL_ROSTER")
        packet = duplicate["payment"]
        need(type(packet) is dict and set(packet) == {"path", "sha256"}
             and digest(Path(packet["path"]), 10000) == packet["sha256"]
             and packet["sha256"] != semantic_inputs["honest_payment"]["sha256"],
             "NSR_FAULT_DUPLICATE_DISTINCT_PIN")
        read_bytes(Path(packet["path"]), 10000, private=True)
    plan = dict(schema="cec-nsr-peer-pressure-plan-v1", run_id=run.manifest["run_id"],
                role="n02-test-only-raw-transport", sender_peer_id=sender_public["libp2p_peer_id"],
                target_peer_id=target_public["libp2p_peer_id"], target=dict(scope="loopback_fixture", address=listen),
                context={k: binding[k] for k in ("network_hex", "config_hex", "profile_hex")},
                max_frame=pressure["max_frame"], named_cases=PEER_CASES,
                request_timeout_ms=pressure["peer_request_timeout_ms"],
                overall_deadline_ms=pressure["peer_deadline_ms"], drain_timeout_ms=pressure["peer_drain_ms"],
                incomplete_prefix=dict(count=pressure["peer_streams"], hold_ms=pressure["peer_hold_ms"],
                                       rounds=pressure["peer_rounds"]),
                invalid_proof=invalid_proof, semantic_inputs=semantic_inputs)
    key = Path(run.path)/"validators"/sender["operator_id"]/"transport-key.bin"
    need(key.is_file() and not key.is_symlink() and key.stat().st_mode & 0o077 == 0,
         "NSR_FAULT_PRIVATE_TRANSPORT_KEY")
    return plan, key


def terminate_owned(child):
    if child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass  # raced with owned exit; retain wait/reaping below
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
    else:
        child.wait()
    need(child.returncode is not None, "NSR_FAULT_CHILD_NOT_REAPED")


def spawn(image, arguments, directory, label, commands, *, pipe=False):
    record = dict(role=label, argument_flags=[v for v in arguments if v.startswith("--")],
                  started_ns=time.monotonic_ns(), exit_code=None, reaped=False)
    commands.append(record)
    out, err = directory/(label+".stdout"), directory/(label+".stderr")
    stdout = None if pipe else out.open("xb")
    stderr = err.open("xb")
    os.chmod(err, 0o600)
    if stdout is not None:
        os.chmod(out, 0o600)
    child = None
    try:
        child = subprocess.Popen([f"/proc/self/fd/{image}", *arguments],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if pipe else stdout,
                                 stderr=stderr, cwd=directory, pass_fds=(image,), start_new_session=True,
                                 env={**os.environ, "GOMAXPROCS": "1", "RAYON_NUM_THREADS": "1"})
        record.update(pid=child.pid, spawned_ns=time.monotonic_ns())
        return child, record
    except Exception:
        record["failure_code"] = "NSR_FAULT_EXEC_FAILED"
        if child is not None:
            terminate_owned(child)
        raise Failure("NSR_FAULT_EXEC_FAILED") from None
    finally:
        if stdout is not None:
            stdout.close()
        stderr.close()


def prepare_proof(repository, store, images, run, payment, directory, commands, timeout):
    binding = context(run, payment)
    output, report = directory/"invalid-proof.bin", directory/"invalid-proof-report.json"
    fd = image_fd(repository, store, images, "a4_malformed_proof")
    args = ["--network-id-hex", binding["network_hex"], "--config-hash-hex", binding["config_hex"],
            "--profile-id-hex", binding["profile_hex"], "--accepted-root-hex", binding["anchor_hex"],
            "--fee-atomic", str(binding["fee"]), "--output", str(output), "--report", str(report)]
    child, record = None, None
    try:
        child, record = spawn(fd, args, directory, "proof-generator", commands)
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise Failure("NSR_FAULT_PROOF_GENERATION_TIMEOUT") from None
        need(code == 0, "NSR_FAULT_PROOF_GENERATION_FAILED")
        need(output.stat().st_size <= 10000 and output.stat().st_mode & 0o077 == 0,
             "NSR_FAULT_PROOF_BYTES")
        value = read_json(report)
        need(value.get("status") == "PASS" and value.get("classification") == "INVALID_PROOF"
             and value.get("payment_sha256") == digest(output, 10000)
             and value.get("accepted_root_hex") == binding["anchor_hex"], "NSR_FAULT_PROOF_REPORT")
        row = images["a4_malformed_proof"]
        return binding, dict(payment=output.read_bytes(), report=value, qualified_role=dict(
            sha256=row["sha256"], source_sha256=row["source_sha256"], bundle_id=row["bundle_id"]))
    finally:
        os.close(fd)
        if child is not None:
            terminate_owned(child)
            record.update(exit_code=child.returncode, reaped=True, finished_ns=time.monotonic_ns())


class PressureSession:
    def __init__(self, *, lab, run, images, commands, evidence, reliability, store,
                 honest_payment, plan, sample, peer_probe_inputs=None):
        self.directory = Path(evidence)
        need(self.directory.is_absolute() and self.directory.resolve(strict=True) == self.directory
             and self.directory.is_relative_to(Path(run.path).resolve())
             and self.directory.stat().st_mode & 0o077 == 0, "NSR_FAULT_PRIVATE_EVIDENCE")
        self.lab, self.run, self.reliability = lab, run, reliability
        self.plan, self.bounds = plan, validate_plan(plan, reliability)
        self.event = self.started = threading.Event()
        self.http_started, self.peer_started, self.marker_done = threading.Event(), threading.Event(), threading.Event()
        self.result = dict(schema="cec-nsr-native-pressure-v1", status="RUNNING", bounds=self.bounds,
                           peer_scope="PRODUCTION_ALLOWLISTED_LOOPBACK_TRANSPORT_TEST_ROLE",
                           proof_scope="PRODUCTION_HTTP_AND_AUTHENTICATED_PEER_GENUINE_INVALID_PROOF",
                           peer_proof_scope="ROOT_DECODED_RESPONSE_ORACLE_REQUIRED", peer_markers=[], http=None,
                           honest_progress="ROOT_ORACLE_NOT_RUN", stopped_invalid="ROOT_ORACLE_NOT_RUN")
        self.error, self.child, self.record = None, None, None
        self.finished = False
        self.http_thread, self.marker_thread, self.gate_thread = None, None, None
        repository = Path(lab.ROOT)
        binding, invalid = prepare_proof(repository, store, images, run, honest_payment,
                                          self.directory, commands, plan["generator_seconds"])
        self.reliability.prepare_cases(plan["http"], honest_payment, invalid)
        warm_path = self.directory/"peer-honest-payment-private.bin"
        fd = os.open(warm_path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(honest_payment); stream.flush(); os.fsync(stream.fileno())
        probes = {} if peer_probe_inputs is None else peer_probe_inputs
        need(type(probes) is dict and set(probes) <= {"valid_duplicate", "invalid_receipt"},
             "NSR_FAULT_PEER_PROBE_INPUTS")
        extra = 2*int("valid_duplicate" in probes)+int("invalid_receipt" in probes)
        self.bounds["peer_planned"] += extra
        self.result["peer_probe_population"] = dict(base_hostile=155, additional_valid_duplicate=2*int("valid_duplicate" in probes),
            additional_invalid_receipt=int("invalid_receipt" in probes), total=self.bounds["peer_planned"])
        self.peer_semantic_expected = {"invalid_proof": (16, 5), "invalid_authorization": (1, 6)}
        if "invalid_receipt" in probes:
            self.peer_semantic_expected["invalid_receipt"] = (1, 17)
        self.peer_duplicate_expected = "valid_duplicate" in probes
        peer, key = peer_plan(run, plan, binding, invalid_proof=dict(
            path=str(self.directory/"invalid-proof.bin"), sha256=hashlib.sha256(invalid["payment"]).hexdigest(),
            accepted_root_hex=binding["anchor_hex"], fee_atomic=binding["fee"], attempts=16, max_inflight=4),
            semantic_inputs=dict(honest_payment=dict(path=str(warm_path),
                sha256=hashlib.sha256(honest_payment).hexdigest()), **probes))
        path, output = self.directory/"peer-plan.json", self.directory/"peer-result.json"
        pin = write(path, peer)
        self.result.update(peer_plan_sha256=pin, peer_image_sha256=images["n02_pressure"]["sha256"],
                           proof_image_sha256=images["a4_malformed_proof"]["sha256"], plan=plan)
        fd = image_fd(repository, store, images, "n02_pressure")
        try:
            self.child, self.record = spawn(fd, ["--plan", str(path), "--expected-plan-sha256", pin,
                                                 "--transport-key-file", str(key), "--output", str(output)],
                                            self.directory, "peer-pressure", commands, pipe=True)
        finally:
            os.close(fd)
        self.result["peer_launch_before_ns"] = self.record["started_ns"]
        self.result["peer_launch_after_ns"] = self.record["spawned_ns"]
        self.deadline_ns = time.monotonic_ns()+plan["finish_seconds"]*NS

        def markers():
            total = 0
            try:
                with (self.directory/"peer-pressure.stdout").open("xb") as saved:
                    os.chmod(saved.name, 0o600)
                    while True:
                        raw = self.child.stdout.readline(1025)
                        if not raw:
                            break
                        total += len(raw)
                        need(len(raw) <= 1024 and total <= 65536, "NSR_FAULT_PEER_OUTPUT_BOUND")
                        saved.write(raw); saved.flush()
                        match = re.fullmatch(rb"N02_PRESSURE_ACTIVE elapsed_ns=([0-9]{1,20})\n", raw)
                        if match:
                            self.result["peer_markers"].append(dict(elapsed_ns=int(match[1]),
                                                                  observed_ns=time.monotonic_ns()))
                            self.peer_started.set()
            except Exception:
                self.error = "NSR_FAULT_PEER_MARKER_INCOMPLETE"
            finally:
                self.child.stdout.close()
                self.marker_done.set()

        def http():
            try:
                self.result["http"] = reliability.run_phase(
                    lab, run, plan["http"], honest_payment, evidence_directory=self.directory,
                    invalid_proof=invalid, attack_started=self.http_started, sample=sample)
            except Exception:
                self.error = "NSR_FAULT_HTTP_INCOMPLETE"

        def gate():
            while time.monotonic_ns() < self.deadline_ns:
                if self.peer_started.is_set() and self.http_started.is_set():
                    self.result["release_ns"] = time.monotonic_ns()
                    self.event.set(); return
                if self.error is not None or (self.marker_done.is_set() and not self.peer_started.is_set()):
                    return
                time.sleep(0.01)
        self.marker_thread = threading.Thread(target=markers, name="cec-nsr-peer-markers")
        self.http_thread = threading.Thread(target=http, name="cec-nsr-http-pressure")
        self.gate_thread = threading.Thread(target=gate, name="cec-nsr-pressure-release")
        started_threads = []
        try:
            for thread in (self.marker_thread, self.http_thread, self.gate_thread):
                thread.start(); started_threads.append(thread)
        except Exception:
            self.error = "NSR_FAULT_THREAD_START_FAILED"
            terminate_owned(self.child)
            for thread in started_threads:
                thread.join(timeout=plan["http"]["phase_seconds"]+10)
            self.record.update(exit_code=self.child.returncode, reaped=True, finished_ns=time.monotonic_ns())
            self.result.update(status="FAIL_RETAINED", failure_code=self.error)
            write(self.directory/"native-pressure.json", self.result)
            raise Failure(self.error) from None

    def finish(self, honest_dispatch_ns=None):
        """Join/reap all attacker work, preserving failed and unknown outcomes."""
        if self.finished:
            return self.result
        failure = None
        try:
            remaining = max(0.001, (self.deadline_ns-time.monotonic_ns())/NS)
            try:
                self.child.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                raise Failure("NSR_FAULT_PEER_TIMEOUT") from None
            for thread in (self.marker_thread, self.http_thread, self.gate_thread):
                thread.join(timeout=max(0, (self.deadline_ns-time.monotonic_ns())/NS))
            need(not any(thread.is_alive() for thread in (self.marker_thread, self.http_thread, self.gate_thread)),
                 "NSR_FAULT_ATTACK_THREADS_NOT_JOINED")
            need(self.error is None and self.event.is_set() and self.child.returncode == 0,
                 "NSR_FAULT_PRESSURE_INCOMPLETE")
            peer = read_json(self.directory/"peer-result.json")
            self.result["peer"] = peer
            self.result["peer_assessment"] = assess_peer(peer, self.result["peer_plan_sha256"],
                                                        self.run.manifest["run_id"], self.bounds["peer_planned"],
                                                        require_semantic=True, expected_semantic=self.peer_semantic_expected,
                                                        require_duplicate=self.peer_duplicate_expected)
            self.result["peer_proof_scope"] = "PASS_CORRELATED_DECODED_PEER_INVALID_PROOF_AND_AUTHORIZATION"
            self.result["http_assessment"] = self.reliability.check_rejection_classes(self.result["http"])
            if honest_dispatch_ns is not None:
                self.result["overlap"] = assess_overlap(self.result, honest_dispatch_ns)
            else:
                self.result["overlap"] = "ROOT_DRIVER_DISPATCH_CLOCK_NOT_RUN"
            self.result["status"] = "PRESSURE_EXECUTED_ROOT_SAFETY_AND_PROGRESS_REQUIRED"
        except Exception as error:
            failure = error if isinstance(error, Failure) else Failure("NSR_FAULT_FINISH_INCOMPLETE")
            self.result.update(status="FAIL_RETAINED", failure_code=str(failure))
        finally:
            try:
                terminate_owned(self.child)
            except Exception:
                failure = failure or Failure("NSR_FAULT_ATTACKER_CLEANUP_INCOMPLETE")
                self.result.update(status="FAIL_RETAINED", cleanup_failure="NSR_FAULT_ATTACKER_CLEANUP_INCOMPLETE")
            self.record.update(exit_code=self.child.returncode, reaped=True, finished_ns=time.monotonic_ns())
            # HTTP tasks have individually bounded deadlines; join them even
            # when a peer fails, rather than leaving daemon attack threads.
            for thread in (self.marker_thread, self.http_thread, self.gate_thread):
                thread.join(timeout=self.plan["http"]["phase_seconds"]+10)
            self.result["owned_survivors"] = sum(thread.is_alive() for thread in (
                self.marker_thread, self.http_thread, self.gate_thread)) + int(self.child.poll() is None)
            self.result["finished_ns"] = time.monotonic_ns()
            write(self.directory/"native-pressure.json", self.result)
            self.finished = True
        need(self.result["owned_survivors"] == 0, "NSR_FAULT_OWNED_SURVIVORS")
        if failure is not None:
            raise failure
        return self.result

    def close(self):
        """Stop the owned peer helper; settle bounded HTTP work and retain it."""
        if self.finished:
            return self.result
        self.error = "NSR_FAULT_CANCELLED"
        self.result["cancelled"] = True
        terminate_owned(self.child)
        try:
            return self.finish()
        except Failure:
            return self.result


def begin_pressure(lab, run, images, commands, evidence, *, reliability, store,
                   honest_payment, plan=None, sample=None, peer_probe_inputs=None):
    return PressureSession(lab=lab, run=run, images=images, commands=commands,
                           evidence=evidence, reliability=reliability, store=store,
                           honest_payment=honest_payment, plan=plan or default_plan(reliability), sample=sample,
                           peer_probe_inputs=peer_probe_inputs)


def assess_peer(peer, pin, run_id, count, *, require_semantic=False, expected_semantic=None, require_duplicate=False):
    schema = "cec-nsr-peer-pressure-result-v1" if require_semantic else "cec-n02-malformed-pressure-result-v3"
    need(type(peer) is dict and peer.get("schema") == schema
         and peer.get("plan_sha256") == pin and peer.get("run_id") == run_id
         and peer.get("role") == "n02-test-only-raw-transport"
         and peer.get("status") == "completed" and peer.get("error_code") is None,
         "NSR_FAULT_PEER_RESULT")
    rows = peer.get("outcomes")
    need(type(rows) is list and len(rows) == count
         and len({row.get("request_identity") for row in rows}) == count,
         "NSR_FAULT_PEER_POPULATION")
    derived = dict(planned=len(rows), offered=sum(row.get("offered") is True for row in rows),
                   written=sum(row.get("written") is True for row in rows))
    for key, terminal in (("completed", "completed"), ("refused", "refused"),
                          ("timed_out", "timed_out"), ("cancelled", "cancelled")):
        derived[key] = sum(row.get("terminal") == terminal for row in rows)
    need(all(peer.get("counts", {}).get(k) == v for k, v in derived.items()),
         "NSR_FAULT_PEER_COUNTER_JOIN")
    for case in PEER_CASES:
        selected = [row for row in rows if row.get("case") == case]
        need(len(selected) == 1 and selected[0].get("offered") is True
             and selected[0].get("written") is True, "NSR_FAULT_PEER_NAMED_CASE_MISSING")
    framing = [row for row in rows if row.get("case") in (*PEER_CASES, "incomplete_prefix")]
    need(any(row.get("case") == "incomplete_prefix" and row.get("written") is True for row in framing)
         and all(row.get("terminal") in ("refused", "timed_out") for row in framing),
         "NSR_FAULT_PEER_EXPECTED_REFUSAL")
    if require_semantic:
        duplicate = [row for row in rows if row.get("case") in ("valid_duplicate_first", "valid_duplicate_repeat")]
        need(bool(duplicate) is require_duplicate, "NSR_FAULT_DUPLICATE_DECLARED_POPULATION")
        duplicate_result = assess_peer_duplicate(duplicate) if require_duplicate else "NOT_RUN"
        semantic = [row for row in rows if row.get("case") not in (*PEER_CASES, "incomplete_prefix", "valid_duplicate_first", "valid_duplicate_repeat")]
        expected = expected_semantic or {"invalid_proof": (16, 5), "invalid_authorization": (1, 6)}
        need(expected in ({"invalid_proof": (16, 5), "invalid_authorization": (1, 6)},
            {"invalid_proof": (16, 5), "invalid_authorization": (1, 6), "invalid_receipt": (1, 17)}),
            "NSR_FAULT_SEMANTIC_DECLARED_POPULATION")
        need(set(row.get("case") for row in semantic) == set(expected), "NSR_FAULT_PEER_SEMANTIC_CASES")
        def census(selected):
            observed = [row["response_observation"] for row in selected if row.get("response_observation") is not None]
            return dict(planned=len(selected), offered=sum(row.get("offered") is True for row in selected),
                flushed=sum(row.get("written") is True for row in selected), processed_decoded=len(observed),
                semantic_rejected=sum(row["semantic_rejected"] is True for row in observed),
                admission_outcomes=sum(row["admission_outcome"] is True for row in observed),
                processing_unknown=len(selected)-len(observed))
        cases = peer.get("semantic_cases")
        need(type(cases) is list and len(cases) == len(expected)
             and len({case.get("case") for case in cases}) == len(expected), "NSR_FAULT_PEER_SEMANTIC_CENSUS")
        counts = {}
        for case, (planned, error_code) in expected.items():
            selected = [row for row in semantic if row.get("case") == case]
            need(len(selected) == planned and all(row.get("offered") is True and row.get("written") is True
                 for row in selected), "NSR_FAULT_PEER_SEMANTIC_DISPATCH")
            for row in selected:
                observation = row.get("response_observation")
                if observation is None:
                    need(row.get("terminal") in ("refused", "timed_out"), "NSR_FAULT_PEER_UNKNOWN_TERMINAL")
                    continue
                need(type(observation) is dict and set(observation) == {
                    "response_type", "error_code", "semantic_rejected", "admission_outcome"}
                    and observation["response_type"] == 10 and type(observation["error_code"]) is int
                    and type(observation["semantic_rejected"]) is bool
                    and type(observation["admission_outcome"]) is bool and row.get("terminal") == "completed"
                    and ((observation["error_code"] == error_code and observation["semantic_rejected"] is True
                          and observation["admission_outcome"] is False)
                         or (observation["error_code"] in (13, 19, 20, 21)
                             and observation["semantic_rejected"] is False and observation["admission_outcome"] is True)),
                    "NSR_FAULT_PEER_DECODED_REJECTION")
            counts[case] = census(selected)
            need(counts[case]["semantic_rejected"] > 0, "NSR_FAULT_PEER_REQUIRED_REJECTION_NOT_OBSERVED")
            actual = next((value for value in cases if value.get("case") == case), None)
            need(actual is not None and all(actual.get(key) == value for key, value in counts[case].items()),
                 "NSR_FAULT_PEER_SEMANTIC_COUNTER_JOIN")
        joined = census(semantic)
        need(type(peer.get("semantic_counts")) is dict
             and all(peer["semantic_counts"].get(key) == value for key, value in joined.items()),
             "NSR_FAULT_PEER_SEMANTIC_COUNTER_JOIN")
        return dict(status="PASS_CORRELATED_PEER_REJECTIONS_AND_FRAMING_INJECTION", **derived,
                    semantic_cases=counts, semantic_counts=joined,
                    framing_remote_processed="UNKNOWN_NO_RESPONSE", peer_invalid_proofs="PASS_EXACT_INVALID_PROOF",
                    invalid_receipt=("PASS_EXACT_REJECTION_REQUIRES_PRESERVATION_ORACLE" if "invalid_receipt" in expected else "NOT_RUN"),
                    valid_duplicate_submission=duplicate_result)
    return dict(status="PASS_PEER_FRAMING_INJECTION_ONLY", **derived,
                remote_processed="UNKNOWN_NO_RESPONSE_DECODER_PROBE", peer_invalid_proofs="NOT_RUN")


def assess_overlap(result, clocks):
    need(type(clocks) is list and clocks and all(type(v) is int or type(v) is dict
         and set(v) == {"lower_ns", "upper_ns"} and type(v["lower_ns"]) is int
         and type(v["upper_ns"]) is int and 0 <= v["lower_ns"] <= v["upper_ns"] for v in clocks),
         "NSR_FAULT_HONEST_CLOCKS")
    peer = result["peer"]
    markers = result.get("peer_markers")
    need(type(markers) is list and markers, "NSR_FAULT_ACTUAL_PEER_MARKERS_REQUIRED")
    written = {row.get("local_write_flush_elapsed_ns") for row in peer["outcomes"]
               if row.get("case") == "incomplete_prefix" and row.get("written") is True}
    lower_origin = result["peer_launch_before_ns"]
    need(type(lower_origin) is int and all(
        type(marker) is dict and type(marker.get("elapsed_ns")) is int
        and type(marker.get("observed_ns")) is int and marker["elapsed_ns"] in written
        and marker["observed_ns"] >= lower_origin+marker["elapsed_ns"] for marker in markers),
        "NSR_FAULT_PEER_MARKER_BINDING")
    # Popen return does not bound helper origin: image startup, input/key
    # loading and validation happen afterward. A host observation of the
    # flushed helper marker supplies a safe upper origin bound instead.
    upper_origin = min(marker["observed_ns"]-marker["elapsed_ns"] for marker in markers)
    need(lower_origin <= upper_origin, "NSR_FAULT_PEER_ORIGIN_BOUNDS")
    intervals = []
    for row in peer["outcomes"]:
        if row.get("case") == "incomplete_prefix" and row.get("written") is True:
            start, end = row.get("local_write_flush_elapsed_ns"), row.get("sender_terminal_elapsed_ns")
            need(type(start) is int and type(end) is int and 0 <= start <= end,
                 "NSR_FAULT_PEER_CLOCKS")
            # Guaranteed inner interval across every compatible helper origin.
            intervals.append((upper_origin+start, lower_origin+end))
    http = result["http"]["attempts"]
    http_intervals = [(row["first_written_ns"], row["finish_ns"]) for row in http
                      if row.get("sent_bytes", 0) > 0 and "first_written_ns" in row]
    observations = []
    for clock in clocks:
        lower, upper = (clock, clock) if type(clock) is int else (clock["lower_ns"], clock["upper_ns"])
        observations.append(dict(dispatch_lower_ns=lower, dispatch_upper_ns=upper,
            peer_active=any(start <= lower <= upper <= end for start, end in intervals),
            http_active=any(start <= lower <= upper <= end for start, end in http_intervals)))
    need(any(row["peer_active"] and row["http_active"] for row in observations),
         "NSR_FAULT_ACTUAL_MIXED_OVERLAP_NOT_OBSERVED")
    return dict(status="PASS_CONSERVATIVE_DISPATCH_OVERLAP_ONLY", observations=observations,
                helper_origin_bounds_ns=dict(lower=lower_origin, upper=upper_origin),
                honest_cold_validity_and_completion="ROOT_ORACLE_REQUIRED")


def pressure_contract(run, *, profile="production", reference_limits=None):
    """Prospective actual runtime bounds; this function changes no configuration.

    SMALL must already be selected in the initializer's pinned node configs.
    Frame/payment envelopes and protocol timers are not changed by this helper.
    Cache/waiter constants are the current production verification-service bounds;
    qualification must bind their source, as it binds this frozen helper.
    """
    need(profile in ("production", "small"), "NSR_FAULT_RESOURCE_PROFILE")
    reference = reference_limits or dict(max_pending=1024, max_per_peer=32, verification_workers=4)
    need(type(reference) is dict and set(reference) == {"max_pending", "max_per_peer", "verification_workers"}
         and all(type(value) is int and value > 0 for value in reference.values()),
         "NSR_FAULT_REFERENCE_LIMITS")
    descriptor = pinned_json(run, "network-descriptor.json")
    frame = descriptor.get("consensus_limits", {}).get("max_frame_bytes")
    need(frame == 65536, "NSR_FAULT_UNCHANGED_FRAME_ENVELOPE")
    nodes = []
    roster = run.manifest.get("validators")
    need(type(roster) is list and len(roster) == 9, "NSR_FAULT_BOUND_ROSTER")
    for index, validator in enumerate(roster):
        config = pinned_json(run, validator["node_config"])
        pending, per_peer, workers = (config.get(key) for key in ("max_pending", "max_per_peer", "verification_workers"))
        need(config.get("schema") == "cec-node-config-v1"
             and config.get("config_hash_hex") == run.manifest.get("config_hash_hex")
             and type(pending) is int and 1 <= pending <= 1024
             and type(per_peer) is int and 1 <= per_peer <= pending
             and type(workers) is int and 1 <= workers <= 4,
             "NSR_FAULT_BOUND_RUNTIME_CONFIG")
        actual = dict(max_pending=pending, max_per_peer=per_peer, verification_workers=workers)
        if profile == "production":
            need(actual == reference, "NSR_FAULT_PRODUCTION_LIMITS_MISMATCH")
        else:
            need(all(actual[key] <= reference[key] for key in actual)
                 and any(actual[key] < reference[key] for key in actual), "NSR_FAULT_SMALL_LIMITS_NOT_SMALLER")
        routes = config.get("routes")
        need(type(routes) is list and routes and len({row.get("peer_id") for row in routes}) == len(routes),
             "NSR_FAULT_BOUND_PEER_ROSTER")
        connections = min(pending, len(routes)*2)
        read_streams = connections*min(max(per_peer//2, 1), pending//connections)
        need((pending*6+1)*(frame+4) <= 512*1024**2, "NSR_FAULT_SOURCE_FRAME_POOL_BOUND")
        nodes.append(dict(operator_index=index, **actual, read_streams_limit=read_streams,
            queued_bytes_limit=512*1024**2, waiter_limit=128,
            cache_items_limit=2048, cache_bytes_limit=64*1024**2, inflight_limit=64,
            retained_limit=64*1024**2+workers*65536+128*(65536+128)))
    return dict(schema="cec-nsr-native-pressure-contract-v1", profile=profile,
        run_id=run.manifest["run_id"], run_manifest_sha256=run.manifest_hash,
        config_hash_hex=run.manifest["config_hash_hex"], network_id_hex=run.manifest["network_id_hex"],
        profile_id_hex=run.manifest["profile_id_hex"], max_frame_bytes=frame, max_payment_bytes=10000,
        reference_limits=reference, nodes=nodes,
        verifier_observation_scope="SAMPLED_GAUGES_EXCEPT_MAX_CONCURRENCY; NO_QUEUE_OR_WAITER_HIGHWATER_EXPORT")


def assess_native_pressure(result, *, contract, baseline, final, samples):
    """Check real receiver bounds and generation-bound native counter deltas.

    Native proof counters include hostile work; they never attribute proof work
    to an individual honest payment. Queue/waiter gauge maxima remain sampled.
    Periodic admission readiness may recover within the already declared HTTP
    phase. A signing halt or an unknown/incomplete observation always refuses.
    """
    need(type(contract) is dict and contract.get("schema") == "cec-nsr-native-pressure-contract-v1"
         and type(contract.get("nodes")) is list and len(contract["nodes"]) == 9,
         "NSR_FAULT_BOUND_CONTRACT")
    need(type(result) is dict and result.get("schema") == "cec-nsr-native-pressure-v1"
         and result.get("status") == "PRESSURE_EXECUTED_ROOT_SAFETY_AND_PROGRESS_REQUIRED"
         and result.get("peer", {}).get("run_id") == contract["run_id"],
         "NSR_FAULT_BOUND_PRESSURE_IDENTITY")
    need(type(samples) is list and len(samples) <= 1024, "NSR_FAULT_BOUND_SAMPLE_CENSUS")
    plan, http = result.get("plan"), result.get("http")
    phase = plan.get("http") if type(plan) is dict else None
    need(type(phase) is dict and type(phase.get("phase_seconds")) is int
         and 1 <= phase["phase_seconds"] <= 600 and type(http) is dict
         and type(http.get("started_ns")) is int and http["started_ns"] >= 0,
         "NSR_FAULT_BOUND_READINESS_BUDGET")
    readiness_deadline = http["started_ns"]+phase["phase_seconds"]*NS
    observations = [baseline, *samples, final]
    need(all(type(value) is dict and type(value.get("started_ns")) is int
             and type(value.get("finished_ns")) is int
             and 0 <= value["started_ns"] <= value["finished_ns"]
             and type(value.get("phase")) is str for value in observations),
         "NSR_FAULT_BOUND_SAMPLE_CLOCKS")
    need(baseline["finished_ns"] <= http["started_ns"]
         and baseline["finished_ns"] <= final["started_ns"], "NSR_FAULT_BOUND_ENDPOINT_ORDER")
    observations.sort(key=lambda value: value.get("started_ns", -1))
    generations, peaks, old_peaks, heads, pending, unready = {}, {}, {}, {}, {}, []
    previous = None
    for observation_index, observation in enumerate(observations):
        need(previous is None or previous == observation
             or previous["finished_ns"] <= observation["started_ns"]
             and observation["started_ns"]-previous["finished_ns"] <= phase["phase_seconds"]*NS,
             "NSR_FAULT_BOUND_SAMPLE_CLOCK_ORDER")
        previous = observation
        need(type(observation) is dict and observation.get("complete") is True
             and type(observation.get("nodes")) is list and len(observation["nodes"]) == 9
             and all(type(row) is dict and type(row.get("operator_index")) is int
                     for row in observation["nodes"]),
             "NSR_FAULT_BOUND_ENDPOINT_INCOMPLETE")
        rows = {row.get("operator_index"): row for row in observation["nodes"]}
        need(set(rows) == set(range(9)), "NSR_FAULT_BOUND_OPERATOR_CENSUS")
        for bound in contract["nodes"]:
            index = bound["operator_index"]; row = rows[index]
            generation, metrics, health = row.get("generation"), row.get("metrics"), row.get("health")
            need(type(generation) is dict and type(metrics) is dict and type(health) is dict
                 and type(health.get("ready")) is bool and health.get("signing_halted") is False
                 and (observation is not baseline and observation is not final or health["ready"] is True)
                 and (health["ready"] is True or observation["phase"] == "periodic"),
                 "NSR_FAULT_NATIVE_UNHEALTHY_OR_UNKNOWN")
            need(set(generation) == {"boot_id", "pid", "start_ticks"}
                 and type(generation["boot_id"]) is str and generation["boot_id"]
                 and type(generation["pid"]) is int and generation["pid"] > 0
                 and type(generation["start_ticks"]) is int and generation["start_ticks"] >= 0,
                 "NSR_FAULT_BOUND_GENERATION_UNKNOWN")
            need(type(row.get("started_ns")) is int and type(row.get("finished_ns")) is int
                 and observation["started_ns"] <= row["started_ns"] <= row["finished_ns"] <= observation["finished_ns"]
                 and type(row.get("errors")) is list and not row["errors"],
                 "NSR_FAULT_BOUND_NODE_CLOCKS_OR_ERRORS")
            need(index not in generations or generations[index] == generation,
                 "NSR_FAULT_BOUND_GENERATION_CHANGED")
            generations[index] = generation
            need(all(type(health.get(key)) is int and health[key] >= 0 for key in ("height", "durable_sequence"))
                 and type(health.get("state_hash_hex")) is str and HEX.fullmatch(health["state_hash_hex"])
                 and all(health.get(key) == contract[key] for key in ("config_hash_hex", "profile_id_hex")),
                 "NSR_FAULT_BOUND_HEALTH_CONTEXT_OR_HEAD")
            head = (health["height"], health["durable_sequence"], health["state_hash_hex"])
            need(index not in heads or head[0] >= heads[index][0] and head[1] >= heads[index][1]
                 and (head[0] != heads[index][0] or head[2] == heads[index][2]),
                 "NSR_FAULT_BOUND_HEALTH_HEAD_REWIND")
            heads[index] = head
            if health["ready"] is False:
                need(http["started_ns"] <= row["started_ns"] <= row["finished_ns"] <= readiness_deadline,
                     "NSR_FAULT_BOUND_READINESS_OUTSIDE_PHASE")
                diagnostic = dict(operator_index=index, observation_index=observation_index,
                    phase=observation["phase"], observation_sha256=hashlib.sha256(encoded(observation)).hexdigest(),
                    node_row_sha256=hashlib.sha256(encoded(row)).hexdigest(),
                    started_ns=row["started_ns"], finished_ns=row["finished_ns"],
                    generation=dict(generation), ready=False, signing_halted=False,
                    height=head[0], durable_sequence=head[1], cause="UNKNOWN",
                    recovery="NOT_ESTABLISHED")
                unready.append(diagnostic); pending.setdefault(index, []).append(diagnostic)
            elif pending.get(index):
                need(row["finished_ns"] <= readiness_deadline, "NSR_FAULT_BOUND_READINESS_RECOVERY_DEADLINE")
                for diagnostic in pending.pop(index):
                    diagnostic.update(recovery="PASS_LATER_COMPLETE_SAME_GENERATION_READY_SAMPLE",
                        recovery_observation_index=observation_index,
                        recovery_observation_sha256=hashlib.sha256(encoded(observation)).hexdigest(),
                        recovery_node_row_sha256=hashlib.sha256(encoded(row)).hexdigest(),
                        recovery_started_ns=row["started_ns"], recovery_finished_ns=row["finished_ns"],
                        recovery_elapsed_upper_ns=row["finished_ns"]-diagnostic["started_ns"])
            context_row = metrics.get("storage", {}).get("context", {})
            need(all(context_row.get(key) == contract[key] for key in
                 ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex")),
                 "NSR_FAULT_BOUND_METRIC_CONTEXT")
            network, work, verification = (metrics.get(key) for key in
                ("network_admission", "verification_work_pool", "verification"))
            need(type(network) is dict and type(work) is dict and type(verification) is dict
                 and network.get("schema") == "cec-network-admission-v1"
                 and work.get("schema") == "cec-node-verification-work-pool-v1", "NSR_FAULT_BOUND_METRIC_SCHEMA")
            checks = [(network, name, limit) for name, limit in (
                ("queued_bytes", bound["queued_bytes_limit"]), ("queued_bytes_peak", bound["queued_bytes_limit"]),
                ("active_read_streams", bound["read_streams_limit"]), ("read_streams_peak", bound["read_streams_limit"]),
                ("admitted_requests", bound["max_pending"]), ("admitted_requests_peak", bound["max_pending"]),
                ("per_peer_requests_peak", bound["max_per_peer"]))]
            checks += [(work, name, bound["verification_workers"]) for name in ("active", "active_peak", "available")]
            checks += [(verification, name, limit) for name, limit in (
                ("active", bound["verification_workers"]), ("max_concurrency", bound["verification_workers"]),
                ("queued", bound["max_pending"]),
                ("waiters", bound["waiter_limit"]), ("cache_items", bound["cache_items_limit"]),
                ("cache_bytes", bound["cache_bytes_limit"]), ("inflight", bound["inflight_limit"]),
                ("retained_bytes", bound["retained_limit"]), ("waiter_bytes", bound["waiter_limit"]*(65536+128)))]
            need(all(type(owner.get(name)) is int and 0 <= owner[name] <= limit for owner, name, limit in checks),
                 "NSR_FAULT_RECEIVER_BOUND_EXCEEDED_OR_UNKNOWN")
            need(type(verification.get("consensus_waiting")) is int and verification["consensus_waiting"] >= 0,
                 "NSR_FAULT_CONSENSUS_WAITER_OBSERVATION_UNKNOWN")
            peaks["verification.consensus_waiting"] = max(peaks.get("verification.consensus_waiting", 0),
                                                           verification["consensus_waiting"])
            need(network.get("queued_bytes_limit") == bound["queued_bytes_limit"]
                 and network.get("read_streams_limit") == bound["read_streams_limit"]
                 and network.get("admitted_requests_limit") == bound["max_pending"]
                 and network.get("per_peer_requests_limit") == bound["max_per_peer"]
                 and work.get("limit") == bound["verification_workers"]
                 and verification.get("retained_limit") == bound["retained_limit"],
                 "NSR_FAULT_RECEIVER_ACTUAL_LIMIT_MISMATCH")
            current = {"network."+key: network[key] for key in
                ("queued_bytes_peak", "read_streams_peak", "admitted_requests_peak", "per_peer_requests_peak")}
            current.update({"work.active_peak":work["active_peak"], "verification.max_concurrency":verification["max_concurrency"]})
            need(index not in old_peaks or all(current[key] >= old_peaks[index][key] for key in current),
                 "NSR_FAULT_RECEIVER_HIGHWATER_REGRESSION")
            old_peaks[index] = current
            for owner, name, _ in checks:
                scope = "network" if owner is network else "work" if owner is work else "verification"
                key = scope+"."+name
                peaks[key] = max(peaks.get(key, 0), owner[name])
    need(not pending, "NSR_FAULT_BOUND_READINESS_UNRECOVERED")
    need(baseline.get("finished_ns", 0) <= final.get("started_ns", -1), "NSR_FAULT_BOUND_ENDPOINT_ORDER")
    before = {row["operator_index"]: row for row in baseline["nodes"]}
    after = {row["operator_index"]: row for row in final["nodes"]}
    deltas = {}
    for key in ("proof_checks", "authorization_checks", "misses", "cold_reparses"):
        values = []
        for index in range(9):
            start, end = (endpoint[index]["metrics"]["verification"].get(key) for endpoint in (before, after))
            need(type(start) is int and type(end) is int and 0 <= start <= end, "NSR_FAULT_VERIFIER_COUNTER_UNKNOWN_OR_REWIND")
            values.append(end-start)
        deltas[key] = sum(values)
    need(deltas["proof_checks"] > 0 and deltas["authorization_checks"] > 0 and deltas["misses"] > 0,
         "NSR_FAULT_AGGREGATE_NATIVE_WORK_NOT_OBSERVED")
    need(all(after[index]["health"].get("height", -1) > before[index]["health"].get("height", -1)
             for index in range(9)), "NSR_FAULT_CONSENSUS_PROGRESS_NOT_OBSERVED")
    need(peaks["network.read_streams_peak"] > 0 and peaks["work.active_peak"] > 0,
         "NSR_FAULT_RECEIVER_LOAD_NOT_OBSERVED")
    return dict(status="PASS_NATIVE_EXPORTED_BOUNDS_AND_SAMPLED_VERIFIER_GAUGES", profile=contract["profile"],
        observations=len(observations), observed_maxima=peaks, verifier_counter_deltas=deltas,
        counter_scope="HOSTILE_INCLUSIVE_AGGREGATE_NOT_PER_HONEST_PAYMENT", healthy_validators=9,
        readiness=dict(scope="SAMPLED_READY_AND_SIGNING_HALT_ONLY_NOT_CONTINUOUS_READINESS",
            preoffer_final_ready=True, every_sample_signing_halted=False,
            phase_seconds=phase["phase_seconds"], phase_started_ns=http["started_ns"],
            recovery_deadline_ns=readiness_deadline, unready_observations=unready,
            cause="UNKNOWN_FOR_EVERY_UNREADY_SAMPLE" if unready else "NO_UNREADY_SAMPLE_OBSERVED"),
        consensus_progress="PASS_HEIGHT_ADVANCED_WITHIN_OBSERVED_INTERVAL",
        consensus_waiter_bound="UNKNOWN_NOT_EXPORTED_OR_DIRECTLY_CONFIGURED; CALLER_BOUND_SUPPORT_REQUIRED",
        queue_waiter_between_samples="UNKNOWN_NO_EXPORTED_HIGHWATER",
        small_boundary_coverage="THIS_SMALL_CONFIG_ONLY" if contract["profile"] == "small" else "NOT_RUN_IN_THIS_PRODUCTION_RUN",
        whole_n02_acceptance="REQUIRES_HONEST_PROGRESS_STOPPED_SAFETY_AND_APPLICABLE_COMPONENT_BOUND_SUPPORT")


def assess_honest_progress(result, trace, *, expected_honest, drain_deadline_ns):
    """Join actual genuine E2E receipt verification to measured hostile windows.

    A prefix's written-to-terminal interval proves an outstanding sender stream,
    not continuous remote occupancy. Proof batches may have gaps. Checkpoint and
    witness progress may finish during the predeclared bounded drain.
    """
    need(type(trace) is dict and trace.get("schema") == "cec-concurrent-load-trace-v5"
         and trace.get("mode") == "cec" and trace.get("kind") == "real_wallet"
         and trace.get("state") == "PASS" and type(expected_honest) is int and 1 <= expected_honest <= 1000
         and type(drain_deadline_ns) is int and drain_deadline_ns > 0, "NSR_FAULT_HONEST_TRACE_CONTRACT")
    bridge = trace.get("clock_bridge", {})
    lower, upper, marker = (bridge.get(key) for key in ("monotonic_before_ns", "monotonic_after_ns", "rust_relative_marker_ns"))
    need(bridge.get("clock_name") == "CLOCK_MONOTONIC"
         and bridge.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
         and bridge.get("time_namespace_inode") == os.stat("/proc/self/ns/time").st_ino
         and all(type(value) is int and value >= 0 for value in (lower, upper, marker))
         and marker <= lower <= upper and bridge.get("bracket_width_ns") == upper-lower,
         "NSR_FAULT_HONEST_CLOCK_BRIDGE")
    def bracket(relative):
        need(type(relative) is int and relative >= 0, "NSR_FAULT_HONEST_EVENT_CLOCK")
        return dict(lower_ns=lower-marker+relative, upper_ns=upper-marker+relative)
    actions = trace.get("actions")
    need(type(actions) is list and len(actions) == expected_honest
         and len({row.get("index") for row in actions}) == expected_honest,
         "NSR_FAULT_HONEST_ACTION_CENSUS")
    dispatch = []
    for action in actions:
        http = action.get("http")
        need(type(http) is dict and 1 <= len(http) <= 3, "NSR_FAULT_HONEST_ACTUAL_DISPATCH_REQUIRED")
        for key, attempt in http.items():
            need(key in ("0", "1", "2") and attempt.get("attempt") == int(key), "NSR_FAULT_HONEST_HTTP_IDENTITY")
            dispatch.append(bracket(attempt.get("started_ns")))
    overlap = assess_overlap(result, dispatch)
    origin = overlap["helper_origin_bounds_ns"]
    rows = result["peer"]["outcomes"]
    proofs = [row for row in rows if row.get("case") == "invalid_proof" and row.get("written") is True]
    rejected = [row for row in proofs if (row.get("response_observation") or {}).get("semantic_rejected") is True]
    need(proofs and rejected, "NSR_FAULT_HONEST_PROOF_WINDOW_REQUIRED")
    start = origin["upper"]+min(row["sender_offer_elapsed_ns"] for row in proofs)
    end = origin["lower"]+max(row["sender_terminal_elapsed_ns"] for row in rejected)
    need(start < end and end <= drain_deadline_ns, "NSR_FAULT_HONEST_ATTACK_DRAIN_ORDER")
    prefixes = [(origin["upper"]+row["local_write_flush_elapsed_ns"],
                 origin["lower"]+row["sender_terminal_elapsed_ns"]) for row in rows
                if row.get("case") == "incomplete_prefix" and row.get("written") is True]
    http_windows = [(row["first_written_ns"], row["finish_ns"]) for row in result["http"]["attempts"]
                    if row.get("sent_bytes", 0) > 0 and "first_written_ns" in row]
    milestones = {key:dict(before_attack=0, during_attack=0, bounded_drain=0, clock_boundary_unknown=0) for key in
        ("pc_strictly_verified", "native_recipient_verified", "checkpoint_inclusion_verified", "target_notes_spendable")}
    recipient_verifications_under_pressure = 0
    ids = set()
    for action in actions:
        tx = action.get("tx_id_hex")
        need(type(tx) is str and HEX.fullmatch(tx) and tx not in ids and action.get("outcome") == "PASS",
             "NSR_FAULT_HONEST_DISTINCT_GENUINE_POPULATION")
        ids.add(tx)
        marks, deadline = action.get("marks"), action.get("deadline_ns")
        need(type(marks) is dict and type(deadline) is int, "NSR_FAULT_HONEST_MILESTONES")
        for name, census in milestones.items():
            event = bracket(marks.get(name))
            need(marks[name] <= deadline and event["upper_ns"] <= drain_deadline_ns,
                 "NSR_FAULT_HONEST_PROGRESS_OUTSIDE_DECLARED_DRAIN")
            if event["upper_ns"] < start:
                population = "before_attack"
            elif start <= event["lower_ns"] <= event["upper_ns"] <= end:
                population = "during_attack"
            elif event["lower_ns"] > end:
                population = "bounded_drain"
            else:
                population = "clock_boundary_unknown"
            census[population] += 1
        phases = action.get("phases")
        need(type(phases) is list, "NSR_FAULT_HONEST_NATIVE_PHASE_REQUIRED")
        native = [phase for phase in phases if phase.get("kind") == "native_receipt_verify_and_encrypted_sync"
                  and phase.get("code") == "VERIFIED"]
        need(native, "NSR_FAULT_HONEST_GENUINE_VERIFICATION_REQUIRED")
        action_dispatch = [bracket(attempt["started_ns"]) for attempt in action["http"].values()]
        dispatched_under_pressure = any(
            any(left <= event["lower_ns"] <= event["upper_ns"] <= right for left, right in prefixes)
            and any(left <= event["lower_ns"] <= event["upper_ns"] <= right for left, right in http_windows)
            for event in action_dispatch)
        for phase in native:
            begin, finish = bracket(phase.get("started_ns")), bracket(phase.get("finished_ns"))
            need(begin["upper_ns"] <= finish["upper_ns"], "NSR_FAULT_HONEST_NATIVE_PHASE_ORDER")
            if dispatched_under_pressure and start <= begin["lower_ns"] <= finish["upper_ns"] <= end and any(
                left <= begin["lower_ns"] <= finish["upper_ns"] <= right for left, right in prefixes):
                recipient_verifications_under_pressure += 1; break
    need(recipient_verifications_under_pressure > 0, "NSR_FAULT_HONEST_RECIPIENT_VERIFICATION_DURING_PRESSURE_NOT_OBSERVED")
    need(milestones["checkpoint_inclusion_verified"]["during_attack"] > 0,
         "NSR_FAULT_CONSENSUS_CHECKPOINT_DURING_ATTACK_NOT_OBSERVED")
    return dict(status="PASS_GENUINE_E2E_PROGRESS_IN_DECLARED_ATTACK_AND_DRAIN", honest_population=expected_honest,
        actual_dispatches=len(dispatch), dispatch_overlap=overlap, milestone_populations=milestones,
        genuine_receipt_verifier_phases_under_prefix_and_proof_schedule=recipient_verifications_under_pressure,
        cold_receiver_admission="UNKNOWN_REQUIRES_EXACT_COLD_VERIFICATION_AND_OFFER_CENSUS",
        proof_schedule_window_ns=dict(lower=start, upper=end), drain_deadline_ns=drain_deadline_ns,
        cold_scope="GENUINE_RECIPIENT_VERIFICATION_ONLY; DOES_NOT_ESTABLISH_RECEIVER_COLD_ADMISSION",
        pressure_scope="OUTSTANDING_WRITTEN_PREFIX_AND_FIRST_PROOF_OFFER_TO_LAST_EXACT_PROOF_REJECTION; BATCHES_MAY_HAVE_GAPS",
        dependent_respend_under_attack="NOT_RUN", stopped_invalid="SEPARATE_REQUIRED_ORACLE")


def fingerprint(run, *, deadline_seconds=120, maximum_bytes=32*1024**3):
    """Hash complete stopped durable directories; never copy or restore them."""
    need(all(not run.check_process(row) for row in run.processes()), "NSR_FAULT_FINGERPRINT_REQUIRES_STOPPED")
    root, deadline = Path(run.path).resolve(), time.monotonic_ns()+deadline_seconds*NS
    roster = run.manifest.get("validators")
    need(type(roster) is list and len(roster) == 9
         and len({v.get("operator_id") for v in roster}) == 9,
         "NSR_FAULT_DURABLE_ROSTER")
    for operator in roster:
        for kind in ("cec-data", "native-guard", "identity"):
            path = root/"validators"/operator["operator_id"]/kind
            need(path.is_dir() and not path.is_symlink() and any(path.iterdir()),
                 "NSR_FAULT_MISSING_ORIGINAL_STATE")
    result, total = {}, 0
    for name in ("validators", "wallets", "keyrings", "native-signing-guards"):
        directory = root/name
        if not directory.exists():
            continue
        need(not directory.is_symlink(), "NSR_FAULT_DURABLE_SYMLINK")
        for path in sorted(directory.rglob("*")):
            need(time.monotonic_ns() < deadline and not path.is_symlink(), "NSR_FAULT_FINGERPRINT_BOUND")
            if path.is_dir():
                continue
            info = path.stat()
            total += info.st_size
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and len(result) < 65536 and total <= maximum_bytes,
                 "NSR_FAULT_FINGERPRINT_BOUND")
            result[str(path.relative_to(root))] = dict(sha256=digest(path, 4*1024**3),
                bytes=info.st_size, mode=stat.S_IMODE(info.st_mode), inode=info.st_ino, device=info.st_dev)
    need(result and any("cec-data/" in path for path in result)
         and any("native-guard/" in path for path in result), "NSR_FAULT_COMPLETE_DURABLE_STATE_REQUIRED")
    return dict(schema="cec-nsr-stopped-durable-fingerprint-v1", run_id=run.manifest["run_id"],
                manifest_sha256=run.manifest_hash, files=result, bytes=total,
                fingerprint_sha256=hashlib.sha256(encoded(result)).hexdigest())


def compare_replay(before, after, old_prefix, new_prefix):
    need(before.get("status") == after.get("status") == "PASS"
         and before.get("validators") == after.get("validators") == 9
         and type(before.get("height")) is int and before["height"] <= after.get("height", -1)
         and old_prefix == new_prefix, "NSR_FAULT_SIGNED_PREFIX_CHANGED")
    for key in ("root_hex", "tree_size", "spent_count", "issued_atomic", "burned_atomic"):
        need(key in before["verified"] and before["verified"][key] == after["verified"].get(key),
             "NSR_FAULT_RESTART_ECONOMIC_CHANGE")
    if before["height"] == after["height"]:
        need(before["verified"]["state_hash_hex"] == after["verified"].get("state_hash_hex"),
             "NSR_FAULT_RESTART_APP_HASH_CHANGE")
    return dict(status="PASS_RETAINED_SIGNED_PREFIX_AND_ECONOMIC_STATE",
                prefix_height=before["height"], post_restart_height=after["height"],
                additional_empty_heads=after["height"]-before["height"])


def restart_original_state(lab, run, evidence, *, helpers, end_stopped=True,
                           generation_started=None, generation_finished=None,
                           stopped_before_restart=None):
    """Post-measurement restart using existing Run lifecycle and strict replay.

    Root must stop new offers and qualify helpers.recheck_prefix. DB and complete
    private/native histories are checked unchanged immediately before restart;
    signed prefix/economic equivalence comes from independent replay afterward.
    No database reset, history reconstruction or restoration is performed.
    """
    directory = Path(evidence)
    need(directory.resolve(strict=True) == directory and directory.is_relative_to(Path(run.path).resolve()),
         "NSR_FAULT_RESTART_EVIDENCE")
    result = dict(schema="cec-nsr-original-state-restart-v1", status="RUNNING", physical_power_loss="NOT_TESTED")
    failure = None
    try:
        before = run.verify()
        old_prefix = helpers.recheck_prefix(lab, run, before["height"], before)
        result["stop_before"] = run.stop()
        need(result["stop_before"].get("status") == "STOPPED", "NSR_FAULT_STOP_FAILED")
        if stopped_before_restart is not None:
            result["stopped_before_restart"] = stopped_before_restart(before)
        original = fingerprint(run)
        write(directory/"original-durable-fingerprint.json", original)
        need(fingerprint(run) == original, "NSR_FAULT_ORIGINAL_STATE_CHANGED_PRE_START")
        started = run.start()
        result["start"] = started
        need(started.get("ready") is True, "NSR_FAULT_RESTART_NOT_READY")
        if generation_started is not None:
            generation_started()
        result["generation_baseline"] = "ROOT_CALLBACK_EXECUTED" if generation_started is not None else "NOT_RUN"
        after = run.verify()
        new_prefix = helpers.recheck_prefix(lab, run, before["height"], after)
        result["equivalence"] = compare_replay(before, after, old_prefix, new_prefix)
        result.update(status="PASS_ORIGINAL_STATE_RESTART", before=before, after=after,
                      original_fingerprint_sha256=original["fingerprint_sha256"],
                      private_lock_audit="ROOT_STOPPED_PRIVATE_ORACLE_REQUIRED")
        if generation_finished is not None:
            generation_finished()
        result["generation_final"] = "ROOT_CALLBACK_EXECUTED" if generation_finished is not None else "NOT_RUN"
    except Exception as error:
        failure = error if isinstance(error, Failure) else Failure("NSR_FAULT_RESTART_INCOMPLETE")
        result.update(status="FAIL_RETAINED", failure_code=str(failure))
    finally:
        if end_stopped or failure is not None:
            try:
                result["stop_after"] = run.stop()
            except Exception:
                failure = failure or Failure("NSR_FAULT_RESTART_STOP_INCOMPLETE")
                result.update(status="FAIL_RETAINED", stop_after=dict(status="INCOMPLETE", code="NSR_FAULT_RESTART_STOP_INCOMPLETE"))
        write(directory/"original-state-restart.json", result)
    if failure is not None:
        raise failure
    return result


def unimplemented_lifecycle(kind):
    need(kind in ("collector_loss", "retained_conflict", "missing_signing_history"), "NSR_FAULT_LIFECYCLE_KIND")
    hooks = {"collector_loss": "collector_loss", "retained_conflict": "invoke_fixture",
             "missing_signing_history": "missing_native_history_refusal"}
    return dict(kind=kind, status="NOT_RUN", callable_hook=hooks[kind],
                reason="Root must qualify and execute the declared native probe; code availability is not acceptance.",
                automatic_unlock=False)


def lifecycle_directory(run, evidence):
    root, directory = Path(run.path), Path(evidence)
    need(directory.is_absolute() and directory.resolve(strict=True) == directory
         and directory.is_relative_to(root.resolve(strict=True))
         and directory.stat().st_uid == os.getuid() and directory.stat().st_mode & 0o077 == 0,
         "NSR_FAULT_PRIVATE_LIFECYCLE_DIRECTORY")
    need(run.manifest.get("mode") == "cec" and len(run.manifest.get("validators", [])) == 9,
         "NSR_FAULT_NATIVE_N9_REQUIRED")
    descriptor = pinned_json(run, "network-descriptor.json")
    roster = descriptor.get("roster")
    native = pinned_json(run, "engine-genesis.json", 64*1024**2).get("validators")
    # CEC descriptor roster is equal-weight by protocol; it has no weight
    # field. Native genesis must independently retain nine equal powers.
    need(type(roster) is list and len(roster) == 9
         and len({row.get("cec_public_key_hex") for row in roster}) == 9
         and type(native) is list and len(native) == 9
         and all(type(row.get("power")) is str and re.fullmatch(r"[1-9][0-9]{0,8}", row["power"])
                 for row in native)
         and len({row["power"] for row in native}) == 1, "NSR_FAULT_EQUAL_N9_ROSTER")
    return directory


def receipt_payment(raw, run, reliability, tx):
    """Extract exact bytes from bounded receipt framing, never certify signatures.

    The caller must independently verify the complete receipt using the genuine
    production wallet/helper before these bytes are used as a valid payment.
    """
    need(type(raw) is bytes and len(raw) <= 65536 and type(tx) is str and HEX.fullmatch(tx),
         "NSR_FAULT_RECEIPT_BOUND")
    parts, cursor = [], 0
    for maximum in (10000, 8192, 8192):
        need(cursor+4 <= len(raw), "NSR_FAULT_RECEIPT_FRAMING")
        size = struct.unpack_from("<I", raw, cursor)[0]; cursor += 4
        need(1 <= size <= maximum and cursor+size <= len(raw), "NSR_FAULT_RECEIPT_FRAMING")
        parts.append(raw[cursor:cursor+size]); cursor += size
    need(cursor == len(raw), "NSR_FAULT_RECEIPT_FRAMING")
    payment = parts[0]
    context(run, payment)
    need(reliability.transaction_id(payment) == tx, "NSR_FAULT_RECEIPT_TX_BINDING")
    return payment


def native_entry_payment(raw, run, reliability):
    """Decode exact bounded native outer framing and return full payment bytes.

    CEC entries frame a Receipt; BFT-control entries frame the payment itself.
    receipt_payment is the maintained nested framing/context/transaction reader.
    Parsing never certifies signatures or monetary validity; only an independent
    strict replay authenticating the same native bytes can provide those claims.
    """
    need(type(raw) is bytes and 5 <= len(raw) <= 16*1024**2,
         "NSR_FAULT_NATIVE_ENTRY_BOUND")
    size = struct.unpack_from("<I", raw, 0)[0]
    need(1 <= size <= 16*1024**2-4 and size+4 == len(raw),
         "NSR_FAULT_NATIVE_ENTRY_EXACT_FRAME")
    framed = raw[4:]
    mode = run.manifest.get("mode")
    if mode == "cec":
        need(4 <= len(framed) <= 65536, "NSR_FAULT_NATIVE_RECEIPT_BOUND")
        payment_size = struct.unpack_from("<I", framed, 0)[0]
        need(193 <= payment_size <= 10000 and payment_size+4 <= len(framed),
             "NSR_FAULT_NATIVE_RECEIPT_PAYMENT_BOUND")
        candidate = framed[4:4+payment_size]
        return receipt_payment(framed, run, reliability, reliability.transaction_id(candidate))
    need(mode == "bft-control", "NSR_FAULT_NATIVE_ENTRY_MODE")
    context(run, framed, mode=mode)
    return framed


def fetch_receipt(lab, run, index, tx, reliability):
    need(type(index) is int and 0 <= index < 9, "NSR_FAULT_API_INDEX")
    value = lab.request(run.manifest["validators"][index]["api_address"],
                        dict(operation="get_artifact", tx_id_hex=tx, kind="receipt"), timeout=3)
    text = value.get("artifact_b64")
    need(type(text) is str and len(text) <= 87384, "NSR_FAULT_RECEIPT_API_BOUND")
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        raise Failure("NSR_FAULT_RECEIPT_BASE64") from None
    need(base64.b64encode(raw).decode() == text, "NSR_FAULT_RECEIPT_BASE64")
    return raw, receipt_payment(raw, run, reliability, tx)


def wait_for(action, predicate, seconds, code):
    need(type(seconds) is int and 1 <= seconds <= 180, "NSR_FAULT_WAIT_BOUND")
    deadline = time.monotonic()+seconds
    while time.monotonic() < deadline:
        value = action()
        if predicate(value):
            return value
        time.sleep(0.1)
    raise Failure(code)


def wallet_config(lab, run, directory, name, index):
    need(type(name) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name)
         and type(index) is int and 0 <= index < 9, "NSR_FAULT_WALLET_ROLE")
    relative = "wallet-configs/"+name+".json"
    original = pinned_json(run, relative)
    root = Path(run.path)
    need(original.get("schema") == "cec-wallet-cli-v1"
         and original.get("wallet_dir") == str(root/"wallets"/name)
         and original.get("keyring_dir") == str(root/"keyrings"/name),
         "NSR_FAULT_GENERATED_WALLET_LAYOUT")
    value = {**original, "api_address": run.manifest["validators"][index]["api_address"]}
    path = directory/(name+"-api"+str(index)+".json")
    if path.exists():
        need(read_json(path) == value, "NSR_FAULT_WALLET_CONFIG_CHANGED")
    else:
        write(path, value)
    return path


def wallet_command(commands, run, label, config, command, *flags):
    row = commands.run(label, [str(run.binary("wallet")), command, "--config", str(config),
                               *map(str, flags)], 120)
    need(row.get("exit_code") == 0 and row.get("timed_out") is False
         and type(row.get("value")) is dict, "NSR_FAULT_WALLET_COMMAND_FAILED")
    return row["value"]


def stop_exact_validators(run, indices, *, generation_finished=None):
    """Stop at most two original owned N9 validators; Q7 and roster stay fixed.

    Caller holds the operation lease and retains returned process generations.
    A failure may leave a partial outage: call root Run.start/stop in cleanup.
    """
    need(type(indices) is list and 1 <= len(indices) <= 2
         and indices == sorted(set(indices))
         and all(type(index) is int and 0 <= index < 9 for index in indices)
         and run.manifest.get("mode") == "cec" and len(run.manifest["validators"]) == 9,
         "NSR_FAULT_BOUNDED_OUTAGE_INDICES")
    records, selected = run.processes(), []
    for index in indices:
        operator = run.manifest["validators"][index]["operator_id"]
        pair = [run.latest(records, operator, kind) for kind in ("engine", "node")]
        need(all(row is not None and run.check_process(row) for row in pair),
             "NSR_FAULT_OUTAGE_EXACT_OWNED_PROCESSES")
        selected.append((operator, pair))
    if generation_finished is not None:
        generation_finished("declared_validator_outage")
    try:
        # Stop all engines before their ABCI applications.
        for _, pair in selected:
            run.terminate(pair[0])
        for _, pair in selected:
            run.terminate(pair[1])
        for _, pair in selected:
            run.guard_stopped(pair[0])
        need(all(not run.check_process(row) for _, pair in selected for row in pair),
             "NSR_FAULT_OUTAGE_OWNED_SURVIVOR")
    finally:
        run.save_processes(records)
    return dict(schema="cec-nsr-declared-owned-outage-v1", status="STOPPED_EXACT_ORIGINAL_VALIDATORS",
                validators=9, quorum=7, survivors=9-len(indices),
                operators=[operator for operator, _ in selected],
                stopped_ns=time.monotonic_ns(), process_generations=[
                    dict(operator=operator, kind=row["kind"], pid=row["pid"],
                         start_ticks=row["start_ticks"], terminal=row["terminal"])
                    for operator, pair in selected for row in pair], automatic_unlock=False)


def original_prepared_request(run, reference, amount_atomic):
    """Private request produced with the original payment; never allocate a new receiver."""
    need(type(reference) is dict and set(reference) == {"path", "sha256"}
         and type(reference.get("path")) is str and type(reference.get("sha256")) is str
         and HEX.fullmatch(reference["sha256"]), "NSR_FAULT_PREPARED_REQUEST_REFERENCE")
    path = Path(reference["path"])
    need(path.is_absolute() and Path(run.path)/"evidence" in path.parents,
         "NSR_FAULT_PREPARED_REQUEST_PATH")
    raw = read_bytes(path, 4096, private=True)
    need(hashlib.sha256(raw).hexdigest() == reference["sha256"], "NSR_FAULT_PREPARED_REQUEST_PIN")
    def unique(items):
        result = {}
        for key, value in items:
            need(key not in result, "NSR_FAULT_PREPARED_REQUEST_FIELDS")
            result[key] = value
        return result
    try:
        request = json.loads(raw, object_pairs_hook=unique,
                             parse_constant=lambda _: need(False, "NSR_FAULT_PREPARED_REQUEST_FIELDS"))
    except Failure:
        raise
    except Exception:
        raise Failure("NSR_FAULT_PREPARED_REQUEST_FIELDS") from None
    need(type(request) is dict and set(request) == {"address", "amount"}
         and type(request.get("address")) is str and 1 <= len(request["address"]) <= 2048
         and type(request.get("amount")) is int and request["amount"] == amount_atomic,
         "NSR_FAULT_PREPARED_REQUEST_FIELDS")
    return path


def prepared_command_namespace(run, directory):
    """Bind command labels to one of the two authenticated public pipeline paths."""
    root, directory = Path(run.path), Path(directory)
    need(root.is_absolute() and root.resolve(strict=True) == root
         and directory.is_absolute() and directory.resolve(strict=True) == directory
         and directory.is_relative_to(root), "NSR_FAULT_PREPARED_COMMAND_CONTEXT")
    names = {"evidence/nsr/conflict-winner": "prepared-conflict-winner",
             "evidence/nsr/duplicate-completion": "prepared-duplicate-completion"}
    prefix = names.get(directory.relative_to(root).as_posix())
    need(prefix is not None, "NSR_FAULT_PREPARED_COMMAND_CONTEXT")
    return prefix


def prepared_failure_diagnostic(error):
    """Return only fixed classes and explicitly known NSR codes, never error text."""
    codes = {
        "NSR_FAULT_PREPARED_COMMAND_CONTEXT", "NSR_FAULT_WALLET_ROLE",
        "NSR_FAULT_GENERATED_WALLET_LAYOUT", "NSR_FAULT_WALLET_CONFIG_CHANGED",
        "NSR_FAULT_WALLET_COMMAND_FAILED", "NSR_FAULT_RUNTIME_INPUT_PATH",
        "NSR_FAULT_RUNTIME_INPUT_PIN", "NSR_FAULT_FILE_PATH", "NSR_FAULT_FILE_CHANGED",
        "NSR_FAULT_READ_BOUND", "NSR_FAULT_DUPLICATE_JSON", "NSR_FAULT_JSON_NUMBER",
        "NSR_FAULT_JSON", "NSR_FAULT_EVIDENCE_PATH", "NSR_FAULT_PREPARED_REQUEST_REFERENCE",
        "NSR_FAULT_PREPARED_REQUEST_PATH", "NSR_FAULT_PREPARED_REQUEST_PIN",
        "NSR_FAULT_PREPARED_REQUEST_FIELDS", "NSR_FAULT_PREPARED_REQUEST_CHANGED",
        "NSR_FAULT_PREPARED_PIPELINE_NOT_FRESH", "NSR_FAULT_PREPARED_PIPELINE_NOT_ADMITTED",
        "NSR_FAULT_PREPARED_PIPELINE_NO_RECEIPT", "NSR_FAULT_PREPARED_PIPELINE_EXACT_PAYMENT_CHANGED",
        "NSR_FAULT_PREPARED_PIPELINE_STRICT_RECEIPT_FAILED", "NSR_FAULT_PREPARED_PIPELINE_NOT_CHECKPOINTED",
        "NSR_FAULT_PREPARED_PIPELINE_NO_SIGNED_WITNESS", "NSR_FAULT_WAIT_BOUND",
        "NSR_FAULT_API_INDEX", "NSR_FAULT_RECEIPT_API_BOUND", "NSR_FAULT_RECEIPT_BASE64",
        "NSR_FAULT_RECEIPT_BOUND", "NSR_FAULT_RECEIPT_FRAMING", "NSR_FAULT_RECEIPT_TX_BINDING",
        "NSR_FAULT_PAYMENT_MODE_BINDING", "NSR_FAULT_PAYMENT_BOUND", "NSR_FAULT_PAYMENT_CONTEXT",
        "NSR_FAULT_FEE", "NSR_FAULT_PREPARED_PIPELINE_INCOMPLETE",
    }
    if isinstance(error, Failure) and len(error.args) == 1 and type(error.args[0]) is str and error.args[0] in codes:
        return "NSR_FAILURE", error.args[0]
    for kind, label in ((FileExistsError, "FILE_EXISTS"), (FileNotFoundError, "FILE_NOT_FOUND"),
                        (PermissionError, "PERMISSION_DENIED"), (subprocess.TimeoutExpired, "SUBPROCESS_TIMEOUT"),
                        (TimeoutError, "TIMEOUT"), (OSError, "OS_ERROR"), (ValueError, "VALUE_ERROR"),
                        (KeyError, "KEY_ERROR"), (TypeError, "TYPE_ERROR")):
        if isinstance(error, kind):
            return label, "NSR_FAULT_PREPARED_PIPELINE_INCOMPLETE"
    return "UNKNOWN", "NSR_FAULT_PREPARED_PIPELINE_INCOMPLETE"


def complete_prepared_payment(lab, run, evidence, *, commands, reliability, payment,
                              recipient_wallet, amount_atomic, original_request, api_index=2, seconds=180, duplicate_rows=None, duplicate_pair=None):
    """Production full CEC pipeline for a genuine prepared auxiliary payment.

    No preformed receipt is submitted. Root authenticates genuine preparation
    and keeps this diagnostic out of ordinary measured populations. The real
    API and peers must create the RC/PC/receipt; production recipient verifies
    and decrypts it, then scans signed checkpoints into a usable witness.
    """
    directory = lifecycle_directory(run, evidence)
    context(run, payment)
    need(type(amount_atomic) is int and 1 <= amount_atomic <= 2**63-1
         and type(api_index) is int and 0 <= api_index < 9,
         "NSR_FAULT_PREPARED_PIPELINE_PLAN")
    tx = reliability.transaction_id(payment)
    duplicate = None
    need(duplicate_rows is None or duplicate_pair is None,"NSR_FAULT_DUPLICATE_ORACLE_AMBIGUOUS")
    if duplicate_pair is not None:
        need(type(duplicate_pair) is dict and set(duplicate_pair)=={"first_invocation","repeat_invocation","fields"},"NSR_FAULT_DIRECT_PAIR_FIELDS")
        duplicate=assess_direct_duplicate_pair(run=run,**duplicate_pair)
        need(duplicate["tx_id_hex"] == tx,"NSR_FAULT_PREPARED_DUPLICATE_TX")
    if duplicate_rows is not None:
        duplicate = assess_peer_duplicate(duplicate_rows)
        need(duplicate["tx_id_hex"] == tx, "NSR_FAULT_PREPARED_DUPLICATE_TX")
    api = run.manifest["validators"][api_index]["api_address"]
    result = dict(schema="cec-nsr-prepared-auxiliary-pipeline-v1", status="RUNNING",
                  scope="GENUINE_PREPARED_FULL_CEC_PIPELINE_AUXILIARY_NOT_FORMAL_TIMED_SAMPLE",
                  tx_id_hex=tx, payment_sha256=hashlib.sha256(payment).hexdigest(),
                  receipt_submitted=False, proof_preparation="ROOT_QUALIFIED_FIXTURE_REQUIRED",
                  phase="COMMAND_NAMESPACE", failure_phase=None, error_class=None)
    failure = None
    try:
        prefix = prepared_command_namespace(run, directory)
        result["command_namespace"] = prefix
        result["phase"] = "RECIPIENT_CONFIG"
        config = wallet_config(lab, run, directory, recipient_wallet, api_index)
        result["phase"] = "ORIGINAL_REQUEST"
        request = original_prepared_request(run, original_request, amount_atomic)
        def status():
            return lab.request(api, dict(operation="get_payment_status", tx_id_hex=tx), timeout=3)
        result["phase"] = "INITIAL_STATUS"
        initial = status().get("status")
        need(initial == "UNKNOWN" or duplicate is not None and initial == "PENDING_UNKNOWN",
             "NSR_FAULT_PREPARED_PIPELINE_NOT_FRESH")
        result.update(initial_api_status=initial, strict_peer_duplicate=duplicate,
                      declared_api_completion_offers=1)
        result["phase"] = "SUBMIT_PAYMENT"
        result["api_call_started_ns"] = time.monotonic_ns()
        admitted = lab.request(api, dict(operation="submit_payment", payment_b64=base64.b64encode(payment).decode()), timeout=5)
        result["api_call_finished_ns"] = time.monotonic_ns()
        need(admitted.get("tx_id_hex") == tx and admitted.get("status") == "PENDING_UNKNOWN",
             "NSR_FAULT_PREPARED_PIPELINE_NOT_ADMITTED")
        result["phase"] = "RECEIPT_WAIT"
        wait_for(status, lambda value: value.get("status") in ("FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"),
                 seconds, "NSR_FAULT_PREPARED_PIPELINE_NO_RECEIPT")
        result["phase"] = "RECEIPT_FETCH"
        raw, observed = fetch_receipt(lab, run, api_index, tx, reliability)
        need(observed == payment, "NSR_FAULT_PREPARED_PIPELINE_EXACT_PAYMENT_CHANGED")
        result["phase"] = "REQUEST_RECHECK"
        need(original_prepared_request(run, original_request, amount_atomic) == request,
             "NSR_FAULT_PREPARED_REQUEST_CHANGED")
        result["phase"] = "RECIPIENT_RECEIVE"
        received = wallet_command(commands, run, prefix+"-receive", config, "receive",
                                  "--request", request, "--tx-id", tx)
        need(received.get("receipt_independently_verified") is True,
             "NSR_FAULT_PREPARED_PIPELINE_STRICT_RECEIPT_FAILED")
        result["phase"] = "CHECKPOINT_WAIT"
        committed = wait_for(status, lambda value: value.get("status") == "CHECKPOINTED",
                             seconds, "NSR_FAULT_PREPARED_PIPELINE_NOT_CHECKPOINTED")
        result["phase"] = "SIGNED_SCAN"
        scanned = wallet_command(commands, run, prefix+"-signed-scan", config, "scan")
        need(scanned.get("state") == "INDEPENDENT_SCAN_COMPLETE",
             "NSR_FAULT_PREPARED_PIPELINE_NO_SIGNED_WITNESS")
        result.update(status="PASS_PREPARED_AUXILIARY_FULL_PIPELINE", phase="COMPLETE", checkpoint_height=committed["checkpoint_height"],
                      receipt_sha256=hashlib.sha256(raw).hexdigest(), signed_scan="INDEPENDENT_SCAN_COMPLETE",
                      exact_once="ROOT_NINE_SIGNED_REPLAY_ORACLE_REQUIRED",
                      balance_witness_respend="ROOT_RECIPIENT_VALUE_AND_RESPEND_ORACLE_REQUIRED")
    except Exception as error:
        error_class, code = prepared_failure_diagnostic(error)
        failure = Failure(code)
        result.update(status="FAIL_RETAINED", failure_phase=result["phase"],
                      error_class=error_class, failure_code=code)
    finally:
        write(directory/"prepared-auxiliary-pipeline.json", result)
    if failure is not None:
        raise failure
    return result


def write_loss_proof_bytes(path, raw, maximum):
    """Retain the exact bounded API-provided native proof JSON privately."""
    path = Path(path)
    need(type(raw) is bytes and len(raw) <= maximum and path.is_absolute()
         and path.parent.resolve(strict=True) == path.parent,
         "NSR_FAULT_LOSS_RAW_PROOF_BOUND")
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    parent = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return hashlib.sha256(raw).hexdigest()


def observe_loss_survivor_prefixes(lab, run, directory, *, helpers, reliability, payment,
                                  tx, collector_index, confirmed_stop_ns, seconds,
                                  original_records):
    """Capture bounded original-survivor prefixes after a confirmed owned stop.

    An observed committed prefix is not a global absence proof: precommit
    signatures can already form an undiscovered quorum above an observed head.
    Only the root-process monotonic clock orders observations and confirmed stop.
    Strict replay of these exact captured block/commit bytes remains pending
    an independently qualified root-owned supervised replay route.
    """
    need(type(seconds) is int and 1 <= seconds <= 180,
         "NSR_FAULT_LOSS_OBSERVATION_BOUND")
    deadline = time.monotonic()+seconds
    rows, total = [], 0
    original_pairs = {}
    for index, operator in enumerate(run.manifest["validators"]):
        if index == collector_index:
            continue
        pair = [run.latest(original_records, operator["operator_id"], kind)
                for kind in ("engine", "node")]
        need(all(row is not None and type(row.get("boot_id")) is str and row["boot_id"]
                 and type(row.get("pid")) is int and row["pid"] > 0
                 and type(row.get("start_ticks")) is str and row["start_ticks"].isdecimal()
                 for row in pair), "NSR_FAULT_LOSS_PRESTOP_SURVIVOR_GENERATIONS")
        original_pairs[index] = pair
    need(set(original_pairs) == set(range(9))-{collector_index},
         "NSR_FAULT_LOSS_PRESTOP_COMPLETE_SURVIVOR_CENSUS")
    def require_original(index):
        current_records = run.processes()
        for old in original_pairs[index]:
            current = run.latest(current_records, old["operator"], old["kind"])
            need(current is not None and run.check_process(old) and run.check_process(current)
                 and all(current.get(key) == old.get(key)
                         for key in ("operator", "kind", "pid", "start_ticks", "boot_id",
                                     "executable", "argv")),
                 "NSR_FAULT_LOSS_ORIGINAL_SURVIVOR_GENERATION_CHANGED")
    def remaining():
        value = deadline-time.monotonic()
        need(value > 0, "NSR_FAULT_LOSS_OBSERVATION_DEADLINE")
        return min(3, value)
    for index, operator in enumerate(run.manifest["validators"]):
        if index == collector_index:
            continue
        pair = original_pairs[index]
        require_original(index)
        started_ns = time.monotonic_ns()
        need(started_ns >= confirmed_stop_ns, "NSR_FAULT_LOSS_OBSERVATION_ORDER")
        write(directory/("survivor-prefix-"+str(index)+"-started.json"),
              dict(operator_index=index, started_ns=started_ns, confirmed_stop_ns=confirmed_stop_ns,
                   status="CAPTURE_STARTED_NO_SUCCESS_CLAIM"))
        head = int(helpers.rpc(operator["engine_rpc"], "status", timeout=remaining())
                   ["sync_info"]["latest_block_height"])
        need(1 <= head <= 4096, "NSR_FAULT_LOSS_OBSERVATION_HEIGHT")
        folder = directory/("survivor-prefix-"+str(index))
        folder.mkdir(mode=0o700)
        pins = {}
        for height in range(1, head+1):
            native = helpers.rpc(operator["engine_rpc"], "block",
                                 {"height":str(height)}, timeout=remaining())
            checkpoint = lab.request(operator["api_address"],
                dict(operation="get_checkpoint", height=height), timeout=remaining())
            need(checkpoint.get("height") == height,
                 "NSR_FAULT_LOSS_OBSERVATION_CHECKPOINT_HEIGHT")
            pair_raw = {}
            for role, field, bound in (("block", "block_json_b64", 48*1024**2),
                                       ("commit", "commit_json_b64", 4*1024**2)):
                text = checkpoint.get(field)
                need(type(text) is str and len(text) <= 2*bound,
                     "NSR_FAULT_LOSS_OBSERVATION_CHECKPOINT_BYTES")
                raw = base64.b64decode(text, validate=True)
                total += len(raw)
                need(len(raw) <= bound and total <= 1024**3,
                     "NSR_FAULT_LOSS_OBSERVATION_TOTAL_BYTES")
                pair_raw[role] = json.loads(raw)
                need(type(pair_raw[role]) is dict and type(pair_raw[role].get("result")) is dict,
                     "NSR_FAULT_LOSS_OBSERVATION_PROOF_SHAPE")
                filename = role+"-"+str(height)+".json"
                pins[filename] = write_loss_proof_bytes(folder/filename, raw, bound)
            observed = pair_raw["block"]["result"]
            signed = pair_raw["commit"]["result"].get("signed_header", {})
            commit = signed.get("commit", {})
            need(observed == native and native["block"]["header"]["height"] == str(height)
                 and signed.get("header") == native["block"]["header"]
                 and commit.get("height") == str(height)
                 and commit.get("block_id", {}).get("hash") == native["block_id"]["hash"],
                 "NSR_FAULT_LOSS_OBSERVATION_NATIVE_PAIR_BINDING")
            entries = native["block"]["data"].get("txs") or []
            need(type(entries) is list and len(entries) <= 1024,
                 "NSR_FAULT_LOSS_OBSERVATION_ENTRY_BOUND")
            for encoded_entry in entries:
                entry = base64.b64decode(encoded_entry, validate=True)
                observed_payment = native_entry_payment(entry, run, reliability)
                need(observed_payment != payment,
                     "NSR_FAULT_LOSS_PAYMENT_IN_OBSERVED_PREFIX")
        health = lab.request(operator["api_address"], dict(operation="get_health"), timeout=remaining())
        local = lab.request(operator["api_address"],
                            dict(operation="get_payment_status", tx_id_hex=tx), timeout=remaining())
        later_head = int(helpers.rpc(operator["engine_rpc"], "status", timeout=remaining())
                         ["sync_info"]["latest_block_height"])
        need(head == later_head and health.get("height") == head
             and health.get("ready") is True and health.get("signing_halted") is False
             and local.get("status") in ("UNKNOWN", "PENDING_UNKNOWN", "FINAL_NOT_YET_SPENDABLE"),
             "NSR_FAULT_LOSS_OBSERVATION_NOT_STABLE_EXCLUDED_PREFIX")
        require_original(index)
        rows.append(dict(operator_index=index, started_ns=started_ns, finished_ns=time.monotonic_ns(),
                         observed_height=head, local_status=local["status"],
                         evidence=str(folder.relative_to(run.path)), pins=pins,
                         original_process_generations=[dict(kind=row["kind"], pid=row["pid"],
                                                            start_ticks=row["start_ticks"], boot_id=row["boot_id"]) for row in pair]))
        write(directory/("survivor-prefix-"+str(index)+"-completed.json"), rows[-1])
    need(len(rows) == 8, "NSR_FAULT_LOSS_OBSERVATION_COMPLETE_CENSUS")
    return dict(schema="cec-nsr-loss-observed-survivor-prefixes-v1",
                status="CAPTURED_REQUIRES_QUALIFIED_SUPERVISED_STRICT_REPLAY",
                strict_replay_status="NOT_RUN_SAFE_ROUTE_REQUIRED", survivors=8, observations=rows,
                point="AFTER_CONFIRMED_STOP_EIGHT_OBSERVED_NATIVE_PREFIXES_EXCLUDE_EXACT_PAYMENT",
                global_commit_formation_order="NOT_PROVEN", simultaneous_snapshot=False,
                clock_scope="ROOT_PROCESS_MONOTONIC_ONLY", raw_private_bytes=total)


def authenticate_loss_survivor_prefixes(run, directory, loss, *, commands, reliability,
                                       payment, expected_source_bindings, seconds=1800):
    """Authenticate the exact pinned eight-prefix census via supervised genuine replay."""
    directory = lifecycle_directory(run, directory)
    need(type(seconds) is int and 1 <= seconds <= 2400
         and set(expected_source_bindings) == {"nsr_faults", "nsr_harness"}
         and digest(Path(__file__), 2*1024**2) == expected_source_bindings["nsr_faults"]
         and commands.replay_source_sha256() == expected_source_bindings["nsr_harness"],
         "NSR_FAULT_LOSS_REPLAY_SOURCE_BINDING")
    need(hashlib.sha256(payment).hexdigest() == loss.get("exact_payment_sha256")
         and reliability.transaction_id(payment) == loss.get("tx_id_hex"),
         "NSR_FAULT_LOSS_REPLAY_TARGET_BINDING")
    collector = loss.get("collector_index")
    need(type(collector) is int and 0 <= collector < 9, "NSR_FAULT_LOSS_REPLAY_COLLECTOR")
    census_path = directory/"original-survivor-census.json"
    need(digest(census_path) == loss.get("original_survivor_census_sha256"),
         "NSR_FAULT_LOSS_REPLAY_CENSUS_PIN")
    original = read_json(census_path)
    observations = loss.get("survivor_prefix_observation", {})
    need(observations.get("schema") == "cec-nsr-loss-observed-survivor-prefixes-v1"
         and observations.get("status") == "CAPTURED_REQUIRES_QUALIFIED_SUPERVISED_STRICT_REPLAY"
         and observations.get("global_commit_formation_order") == "NOT_PROVEN"
         and loss.get("global_commit_formation_order") == "NOT_PROVEN"
         and loss.get("retry_phase") == "AFTER_CHECKPOINT"
         and loss.get("point") == "STRICT_RECEIPT_THEN_STOP_WITH_OBSERVED_SURVIVOR_PREFIX_EXCLUSION"
         and loss.get("automatic_unlock") is False
         and observations.get("point") == "AFTER_CONFIRMED_STOP_EIGHT_OBSERVED_NATIVE_PREFIXES_EXCLUDE_EXACT_PAYMENT"
         and observations.get("simultaneous_snapshot") is False
         and original.get("schema") == "cec-nsr-loss-original-survivor-census-v1"
         and original.get("scope") == "BEFORE_COLLECTOR_TERMINATION"
         and type(original.get("captured_ns")) is int
         and original["captured_ns"] < loss["collector_stopped_ns"],
         "NSR_FAULT_LOSS_REPLAY_LIFECYCLE_SCOPE")
    expected_indices = set(range(9))-{collector}
    rows, seeds = observations.get("observations"), original.get("survivors")
    need(type(rows) is list and len(rows) == 8 and type(seeds) is list and len(seeds) == 8
         and all(type(row) is dict and type(row.get("operator_index")) is int for row in rows+seeds)
         and {row["operator_index"] for row in rows} == {row["operator_index"] for row in seeds} == expected_indices,
         "NSR_FAULT_LOSS_REPLAY_COMPLETE_UNIQUE_CENSUS")
    expected_genesis = run.manifest["immutable_files_sha256"].get("engine-genesis.json")
    need(type(expected_genesis) is str and HEX.fullmatch(expected_genesis)
         and digest(run.path/"engine-genesis.json", 64*1024**2) == expected_genesis,
         "NSR_FAULT_LOSS_REPLAY_GENESIS_PIN")
    roles = {role:dict(path=run.binary(role), sha256=run.manifest["binaries"][role]["sha256"])
             for role in ("generator", "helper")}
    started = time.monotonic()
    deadline, finalization_deadline = started+seconds, started+seconds+40
    # Processing cutoff remains finite; at most 10s final owned cleanup plus
    # 30s final pin/durability checks are separately declared, never hidden.
    proofs, total = [], 0
    try:
        for row in sorted(rows, key=lambda value:value["operator_index"]):
            index = row["operator_index"]
            need(type(row.get("observed_height")) is int and 1 <= row["observed_height"] <= 4096
                 and type(row.get("started_ns")) is int and type(row.get("finished_ns")) is int
                 and loss["collector_stopped_ns"] <= row["started_ns"] <= row["finished_ns"],
                 "NSR_FAULT_LOSS_REPLAY_OBSERVATION_BOUND")
            seed = next(value for value in seeds if value["operator_index"] == index)
            original_pairs = seed.get("process_generations")
            seen_pairs = row.get("original_process_generations")
            need(type(original_pairs) is list and len(original_pairs) == 2
                 and {value.get("kind") for value in original_pairs} == {"engine", "node"}
                 and all(value.get("operator") == run.manifest["validators"][index]["operator_id"]
                         for value in original_pairs)
                 and type(seen_pairs) is list and len(seen_pairs) == 2
                 and {value.get("kind") for value in seen_pairs} == {"engine", "node"}
                 and all(any(all(value.get(key) == old.get(key) for key in
                                     ("kind", "pid", "start_ticks", "boot_id"))
                             for old in original_pairs) for value in seen_pairs),
                 "NSR_FAULT_LOSS_REPLAY_ORIGINAL_GENERATION_BINDING")
            folder = lifecycle_directory(run, run.path/row["evidence"])
            need(folder == directory/("survivor-prefix-"+str(index)),
                 "NSR_FAULT_LOSS_REPLAY_PREFIX_DIRECTORY")
            files = {role+"-"+str(height)+".json" for height in range(1,row["observed_height"]+1)
                     for role in ("block", "commit")}
            need(type(row.get("pins")) is dict and set(row["pins"]) == files
                 and {path.name for path in folder.iterdir()} == files,
                 "NSR_FAULT_LOSS_REPLAY_EXACT_PROOF_FILE_CENSUS")
            def check_files():
                for name, pin in row["pins"].items():
                    need(type(pin) is str and HEX.fullmatch(pin)
                         and digest(folder/name, 48*1024**2) == pin,
                         "NSR_FAULT_LOSS_REPLAY_PROOF_PIN_CHANGED")
            check_files()
            tip = None
            for height in range(1,row["observed_height"]+1):
                block = read_json(folder/("block-"+str(height)+".json"),48*1024**2)["result"]
                commit = read_json(folder/("commit-"+str(height)+".json"),4*1024**2)["result"]["signed_header"]
                tip = block["block_id"]["hash"].lower()
                need(HEX.fullmatch(tip) and block["block"]["header"]["height"] == str(height)
                     and commit["header"] == block["block"]["header"]
                     and commit["commit"]["height"] == str(height)
                     and commit["commit"]["block_id"]["hash"].lower() == tip,
                     "NSR_FAULT_LOSS_REPLAY_PROOF_PAIR_BINDING")
                entries = block["block"]["data"].get("txs") or []
                need(type(entries) is list and len(entries) <= 1024,
                     "NSR_FAULT_LOSS_REPLAY_ENTRY_BOUND")
                for entry in entries:
                    raw = base64.b64decode(entry, validate=True); total += len(raw)
                    need(total <= 1024**3 and native_entry_payment(raw, run, reliability) != payment,
                         "NSR_FAULT_LOSS_REPLAY_TARGET_PRESENT")
            left = deadline-time.monotonic()
            need(left >= 1, "NSR_FAULT_LOSS_REPLAY_DEADLINE")
            command = commands.run_replay("loss-captured-prefix-"+str(index),
                [roles["generator"]["path"], "__replay", str(run.path), str(folder), str(row["observed_height"])],
                min(300, int(left)), roles)
            summary = command.get("value")
            need(command.get("exit_code") == 0 and command.get("timed_out") is False
                 and command.get("failure_code") is None
                 and command.get("cleanup") == "REAPED_COMPLETE_OWNED_SESSION"
                 and command.get("subreaper_restoration") == "RESTORED_PRIOR"
                 and command.get("owner_source_sha256") == expected_source_bindings["nsr_harness"]
                 and type(summary) is dict and summary.get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
                 and summary.get("height") == summary.get("verified_blocks") == row["observed_height"]
                 and summary.get("native_tip_hex") == tip
                 and summary.get("engine_genesis_sha256") == expected_genesis,
                 "NSR_FAULT_LOSS_REPLAY_AUTHENTICATION_FAILED")
            need(time.monotonic() <= finalization_deadline, "NSR_FAULT_LOSS_REPLAY_FINALIZATION_DEADLINE")
            check_files()
            need(digest(census_path) == loss["original_survivor_census_sha256"]
                 and digest(run.path/"engine-genesis.json", 64*1024**2) == expected_genesis,
                 "NSR_FAULT_LOSS_REPLAY_CONTEXT_CHANGED")
            proof = dict(operator_index=index, height=row["observed_height"], tip=tip,
                         raw_proof_pins=row["pins"], command=command)
            write(directory/("survivor-prefix-"+str(index)+"-authenticated.json"), proof)
            proofs.append(proof)
        result = dict(schema="cec-nsr-loss-captured-prefix-authentication-v1",
            status="PASS_EIGHT_STRICT_CAPTURED_PREFIXES", strict_signed_replays=8,
            manifest_sha256=run.manifest_hash, original_census_sha256=loss["original_survivor_census_sha256"],
            source_bindings=expected_source_bindings, immutable_roles=roles, proofs=proofs,
            global_commit_formation_order="NOT_PROVEN", retry_phase="AFTER_CHECKPOINT",
            processing_budget_seconds=seconds, final_cleanup_allowance_seconds=10,
            final_evidence_allowance_seconds=30)
        need(time.monotonic() <= finalization_deadline, "NSR_FAULT_LOSS_REPLAY_FINALIZATION_DEADLINE")
    except BaseException:
        write(directory/"captured-prefix-authentication-failure.json",
              dict(status="FAIL_RETAINED", completed_strict_prefixes=len(proofs),
                   failure_code="CAPTURED_PREFIX_AUTHENTICATION_INCOMPLETE",
                   global_commit_formation_order="NOT_PROVEN", retry_phase="AFTER_CHECKPOINT"))
        raise
    write(directory/"captured-prefix-authentication.json", result)
    if time.monotonic() > finalization_deadline:
        write(directory/"captured-prefix-finalization-deadline-failure.json",
              dict(status="FAIL_RETAINED", failure_code="FINAL_EVIDENCE_DEADLINE_EXCEEDED"))
        raise Failure("NSR_FAULT_LOSS_REPLAY_FINALIZATION_DEADLINE")
    return result


def collector_loss(lab, run, evidence, *, commands, reliability, helpers, sender_wallet,
                   recipient_wallet, amount_atomic, collector_index=0,
                   survivor_index=1, seconds=120, generation_finished=None,
                   generation_started=None):
    """One collector lost after a strict receipt with observed local finality.

    This bounded case needs declared unused funded sender/recipient wallets;
    it cannot consume measured wallets or an already checkpointed warmup. The
    normal wallet process exits after durable preparation/submission. One of
    N9 validators is then stopped; eight remain, above the unchanged Q7.
    Surviving original native prefixes must exclude these payment bytes after
    the confirmed stop. This does not prove global commit formation ordering.
    The same bytes retry after checkpoint through another collector; this is
    retrieval plus idempotent postcommit retry. Rejoin uses original state.
    """
    directory = lifecycle_directory(run, evidence)
    need(type(amount_atomic) is int and 1 <= amount_atomic <= 2**63-1
         and collector_index != survivor_index and sender_wallet != recipient_wallet,
         "NSR_FAULT_LOSS_PLAN")
    need(type(seconds) is int and 1 <= seconds <= 180, "NSR_FAULT_WAIT_BOUND")
    result = dict(schema="cec-nsr-collector-loss-v1", status="RUNNING", validators=9,
                  quorum=7, offline_validators=1, collector_index=collector_index,
                  client_loss="SENDER_PROCESS_EXIT_AFTER_SEND",
                  point="STRICT_RECEIPT_THEN_STOP_WITH_OBSERVED_SURVIVOR_PREFIX_EXCLUSION",
                  global_commit_formation_order="NOT_PROVEN",
                  retry_phase="AFTER_CHECKPOINT", automatic_unlock=False, checks=[])
    failure, stopped = None, False
    try:
        send_config = wallet_config(lab, run, directory, sender_wallet, collector_index)
        retry_config = wallet_config(lab, run, directory, sender_wallet, survivor_index)
        receive_config = wallet_config(lab, run, directory, recipient_wallet, survivor_index)
        address = wallet_command(commands, run, "loss-address", receive_config, "address").get("address")
        need(type(address) is str and 1 <= len(address) <= 2048, "NSR_FAULT_RECIPIENT_ADDRESS")
        request = directory/"loss-request.json"; write(request, dict(address=address, amount=amount_atomic))
        api = run.manifest["validators"]
        def status(index, tx):
            return lab.request(api[index]["api_address"], dict(operation="get_payment_status", tx_id_hex=tx), timeout=3)
        def health(index):
            return lab.request(api[index]["api_address"], dict(operation="get_health"), timeout=3)
        height = health(collector_index)["height"]
        wait_for(lambda: health(collector_index), lambda x: x.get("height", -1) > height,
                 seconds, "NSR_FAULT_LOSS_CLOCK_DID_NOT_ADVANCE")
        sent = wallet_command(commands, run, "loss-send", send_config, "send", "--request", request)
        tx = sent.get("tx_id_hex")
        need(type(tx) is str and HEX.fullmatch(tx) and sent.get("admission_reported") is True
             and sent.get("retry_exact_bytes") is True, "NSR_FAULT_LOSS_SEND_NOT_ADMITTED")
        result.update(tx_id_hex=tx, sender_exit_ns=time.monotonic_ns())
        found = wait_for(lambda: status(survivor_index, tx), lambda x: x.get("status") in
                         ("FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"), seconds,
                         "NSR_FAULT_LOSS_RECEIPT_UNAVAILABLE")
        need(found["status"] == "FINAL_NOT_YET_SPENDABLE", "NSR_FAULT_LOSS_ALREADY_CHECKPOINTED")
        raw, payment = fetch_receipt(lab, run, survivor_index, tx, reliability)
        received = wallet_command(commands, run, "loss-receive-before", receive_config, "receive",
                                  "--request", request, "--tx-id", tx)
        need(received.get("receipt_independently_verified") is True
             and received.get("state") == "FINAL_NOT_YET_SPENDABLE", "NSR_FAULT_LOSS_STRICT_RECEIPT_NOT_PRECHECKPOINT")
        result["exact_payment_sha256"] = hashlib.sha256(payment).hexdigest()
        records = run.processes()
        victim = api[collector_index]["operator_id"]
        selected = [run.latest(records, victim, kind) for kind in ("engine", "node")]
        need(all(row is not None and run.check_process(row) for row in selected),
             "NSR_FAULT_LOSS_EXACT_OWNED_PROCESSES")
        original_survivors = []
        for index, operator in enumerate(api):
            if index == collector_index:
                continue
            pair = [run.latest(records, operator["operator_id"], kind) for kind in ("engine", "node")]
            need(all(row is not None and run.check_process(row) for row in pair),
                 "NSR_FAULT_LOSS_PRESTOP_ORIGINAL_SURVIVORS")
            original_survivors.append(dict(operator_index=index, process_generations=pair))
        result["original_survivor_census_sha256"] = write(directory/"original-survivor-census.json",
            dict(schema="cec-nsr-loss-original-survivor-census-v1", captured_ns=time.monotonic_ns(),
                 scope="BEFORE_COLLECTOR_TERMINATION", survivors=original_survivors))
        if generation_finished is not None:
            generation_finished("collector_loss_before_stop")
        # Any partial termination requires root Run.start cleanup too.
        stopped = True
        try:
            for row in selected:
                run.terminate(row)
            run.guard_stopped(selected[0])
        finally:
            run.save_processes(records)
        need(all(not run.check_process(row) for row in selected), "NSR_FAULT_COLLECTOR_SURVIVOR")
        result["collector_stopped_ns"] = time.monotonic_ns()
        need(status(survivor_index, tx).get("status") == "FINAL_NOT_YET_SPENDABLE",
             "NSR_FAULT_LOSS_SURVIVOR_LOCALLY_CHECKPOINTED_AFTER_STOP")
        result["survivor_prefix_observation"] = observe_loss_survivor_prefixes(lab, run, directory,
            helpers=helpers, reliability=reliability, payment=payment, tx=tx, collector_index=collector_index,
            confirmed_stop_ns=result["collector_stopped_ns"], seconds=seconds, original_records=records)
        after_raw, after_payment = fetch_receipt(lab, run, survivor_index, tx, reliability)
        need(after_payment == payment, "NSR_FAULT_LOSS_RETRIEVED_PAYMENT_CHANGED")
        received_after = wallet_command(commands, run, "loss-receive-after", receive_config, "receive",
                                         "--request", request, "--tx-id", tx)
        need(received_after.get("receipt_independently_verified") is True,
             "NSR_FAULT_LOSS_RECEIPT_NOT_INDEPENDENTLY_VERIFIED")
        committed = wait_for(lambda: status(survivor_index, tx), lambda x: x.get("status") == "CHECKPOINTED",
                             seconds, "NSR_FAULT_LOSS_DID_NOT_CHECKPOINT")
        retry = wallet_command(commands, run, "loss-exact-retry", retry_config, "retry", "--tx-id", tx)
        need(retry.get("tx_id_hex") == tx and retry.get("admission_reported") is True
             and retry.get("retry_exact_bytes") is True, "NSR_FAULT_LOSS_EXACT_RETRY_FAILED")
        _, retry_payment = fetch_receipt(lab, run, survivor_index, tx, reliability)
        need(retry_payment == payment, "NSR_FAULT_LOSS_RETRY_PAYMENT_CHANGED")
        scanned = wallet_command(commands, run, "loss-signed-scan", receive_config, "scan")
        need(scanned.get("state") == "INDEPENDENT_SCAN_COMPLETE", "NSR_FAULT_LOSS_SIGNED_SCAN_FAILED")
        result.update(status="CAPTURED_COLLECTOR_LOSS_RETRIEVAL_POSTCHECKPOINT_RETRY_REQUIRES_PREFIX_REPLAY", checkpoint_height=committed["checkpoint_height"],
                      receipt_before_sha256=hashlib.sha256(raw).hexdigest(),
                      receipt_after_sha256=hashlib.sha256(after_raw).hexdigest(),
                      retained_conflicting_reservations="SEPARATE_STOPPED_CONFLICT_ORACLE_REQUIRED",
                      exact_once="ROOT_SIGNED_REPLAY_ORACLE_REQUIRED")
    except Exception as error:
        failure = error if isinstance(error, Failure) else Failure("NSR_FAULT_LOSS_INCOMPLETE")
        result.update(status="FAIL_RETAINED", failure_code=str(failure))
    finally:
        if stopped:
            try:
                rejoined = run.start()
                need(rejoined.get("ready") is True, "NSR_FAULT_LOSS_REJOIN_FAILED")
                result["rejoin"] = "ORIGINAL_STATE_READY"
                if generation_started is not None:
                    generation_started("collector_loss_after_rejoin")
            except Exception:
                failure = failure or Failure("NSR_FAULT_LOSS_REJOIN_FAILED")
                result.update(status="FAIL_RETAINED", rejoin="INCOMPLETE")
        write(directory/"collector-loss.json", result)
    if failure is not None:
        raise failure
    return result


def missing_native_history_refusal(lab, run, evidence, *, commands, operator_index=8):
    """Terminal selective journal loss on original stopped N9 lineage.

    Invoke after replay/privacy/restart and all other signing experiments. The
    unique latest journal is quarantined, never deleted or restored. Direct
    pinned guard startup must fail before signing; this is not a vote-WAL crash
    witness or physical-power-loss test. The run remains permanently damaged.
    """
    directory = lifecycle_directory(run, evidence)
    need(type(operator_index) is int and 0 <= operator_index < 9,
         "NSR_FAULT_REFUSAL_OPERATOR")
    operator = run.manifest["validators"][operator_index]
    result = dict(schema="cec-nsr-missing-native-history-v1", status="RUNNING", validators=9,
                  operator_id=operator["operator_id"], kind="missing_journal",
                  lineage_policy="DAMAGED_RETAINED_NEVER_RESUMED", automatic_unlock=False,
                  partial_vote_wal_witness="NOT_TESTED", physical_power_loss="NOT_TESTED")
    failure, quarantined = None, False
    try:
        need(all(not run.check_process(row) for row in run.processes()), "NSR_FAULT_REFUSAL_REQUIRES_STOPPED")
        original = fingerprint(run)
        before = run.native_preflight(operator)
        need(before.get("height", 0) > 0, "NSR_FAULT_REFUSAL_ORIGINAL_SIGNING_REQUIRED")
        target = Path(run.path)/operator["native_guard_directory"]/"journal.bin"
        relative = str(target.relative_to(run.path))
        need(relative in original["files"] and target.stat().st_nlink == 1
             and target.stat().st_mode & 0o077 == 0, "NSR_FAULT_REFUSAL_ORIGINAL_JOURNAL")
        quarantine = directory/"retained-original-native-journal-private.bin"
        need(not quarantine.exists() and not quarantine.is_symlink(), "NSR_FAULT_REFUSAL_QUARANTINE")
        os.rename(target, quarantine); quarantined = True
        for parent in (target.parent, quarantine.parent):
            fd = os.open(parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        need(digest(quarantine) == original["files"][relative]["sha256"] and not target.exists(),
             "NSR_FAULT_REFUSAL_QUARANTINE_CHANGED")
        expected = {key: value for key, value in original["files"].items() if key != relative}
        need(fingerprint(run)["files"] == expected, "NSR_FAULT_REFUSAL_SELECTIVE_LOSS_CHANGED_OTHER_STATE")
        try:
            run.native_preflight(operator)
        except FileNotFoundError:
            result["preflight_refusal"] = "REQUIRED_NATIVE_HISTORY_MISSING"
        except lab.LabError as error:
            code = str(error)
            need(code in ("NATIVE_GUARD_JOURNAL_OBSERVATION_MISSING", "NATIVE_GUARD_JOURNAL_BOUND"),
                 "NSR_FAULT_REFUSAL_WRONG_PREFLIGHT_CLASS")
            result["preflight_refusal"] = code
        else:
            raise Failure("NSR_FAULT_REFUSAL_PREFLIGHT_ACCEPTED")
        argv = run.launch_arguments(operator, "engine")
        label = "missing-native-history-refusal"
        command = commands.run(label, argv, 15, environment={"GOMAXPROCS": "1", "RAYON_NUM_THREADS": "1"})
        need(type(command.get("exit_code")) is int and command["exit_code"] != 0
             and command.get("timed_out") is False, "NSR_FAULT_REFUSAL_DIRECT_START_DID_NOT_REFUSE")
        stdout = read_bytes(Path(commands.directory)/label/"stdout", 1024**2, private=True)
        stderr = read_bytes(Path(commands.directory)/label/"stderr", 1024**2, private=True)
        need((stdout+stderr).strip() == b"native guard failed closed: guarded native provider failed",
             "NSR_FAULT_REFUSAL_WRONG_PROVIDER_CLASS")
        need(not target.exists() and digest(quarantine) == original["files"][relative]["sha256"]
             and fingerprint(run)["files"] == expected,
             "NSR_FAULT_REFUSED_HISTORY_OR_STATE_CHANGED")
        result.update(status="PASS_MISSING_NATIVE_HISTORY_REFUSAL", refusal_exit_code=command["exit_code"],
                      original_journal_sha256=original["files"][relative]["sha256"],
                      original_fingerprint_sha256=original["fingerprint_sha256"],
                      all_other_original_validator_state_unchanged=True, refused_history_unchanged=True,
                      stage_attribution="SOURCE_SUPPORTED_GUARD_OPEN_FAILURE_BEFORE_NATIVE_NODE_START")
    except Exception as error:
        failure = error if isinstance(error, Failure) else Failure("NSR_FAULT_REFUSAL_INCOMPLETE")
        result.update(status="FAIL_RETAINED", failure_code=str(failure))
    finally:
        if quarantined:
            write(Path(run.path)/"NSR-DAMAGED-LINEAGE.json", dict(
                schema="cec-nsr-damaged-lineage-v1", run_id=run.manifest["run_id"],
                manifest_sha256=run.manifest_hash, operator_id=operator["operator_id"],
                policy="NEVER_RESTORE_OR_RESUME_FOR_SIGNING", reason="MISSING_ORIGINAL_NATIVE_JOURNAL"))
        write(directory/"missing-native-history-refusal.json", result)
    if failure is not None:
        raise failure
    return result


FIXTURE_ACTIONS = ("stopped_pending_valid", "pressure_prepare", "stopped_valid", "stopped_invalid", "conflict_prepare", "conflict_seed", "conflict_audit")
FIXTURE_STATES = {"stopped_pending_valid": "PASS", "pressure_prepare": "PREPARED", "stopped_valid": "PASS", "stopped_invalid": "PASS", "conflict_prepare": "PREPARED",
                  "conflict_seed": "SEEDED", "conflict_audit": "PASS"}
FIXTURE_SUMMARY = {"schema", "state", "action", "operators_examined", "signed_replays",
                   "invalid_transactions", "cf_rows_examined", "partial_reserve_votes",
                   "genuine_payment_count", "overlap_count", "losing_nonoverlap_nullifiers",
                   "native_winner_inclusions", "native_loser_inclusions",
                   "original_validator_state_unchanged", "restart_comparison"}


def validate_fixture_summary(summary, action, fields):
    need(type(summary) is dict and set(summary) == FIXTURE_SUMMARY
         and summary["schema"] == "cec-nsr-reliability-fixture-summary-v1"
         and summary["state"] == FIXTURE_STATES[action] and summary["action"] == action,
         "NSR_FAULT_FIXTURE_SUMMARY_SCHEMA")
    for key in FIXTURE_SUMMARY-{"schema", "state", "action", "original_validator_state_unchanged", "restart_comparison"}:
        need(type(summary[key]) is int and 0 <= summary[key] <= 10**9,
             "NSR_FAULT_FIXTURE_SUMMARY_COUNT")
    need(all(type(summary[key]) is bool for key in ("original_validator_state_unchanged", "restart_comparison")),
         "NSR_FAULT_FIXTURE_SUMMARY_BOOL")
    if action == "pressure_prepare":
        need(summary["genuine_payment_count"] == 1 and all(summary[key] == 0 for key in
             ("operators_examined", "signed_replays", "invalid_transactions", "cf_rows_examined",
              "partial_reserve_votes", "overlap_count", "losing_nonoverlap_nullifiers",
              "native_winner_inclusions", "native_loser_inclusions"))
             and summary["original_validator_state_unchanged"] is False
             and summary["restart_comparison"] is False,
             "NSR_FAULT_PRESSURE_PREPARATION_SUMMARY")
    elif action == "stopped_pending_valid":
        need(summary["operators_examined"] == summary["signed_replays"] == 9
             and summary["genuine_payment_count"] == 1 and summary["cf_rows_examined"] > 0
             and summary["original_validator_state_unchanged"] is True
             and summary["restart_comparison"] is (fields.get("pending_stage")=="after_repeat")
             and all(summary[key] == 0 for key in ("invalid_transactions","partial_reserve_votes","overlap_count",
                 "losing_nonoverlap_nullifiers","native_winner_inclusions","native_loser_inclusions")),
             "NSR_FAULT_PENDING_SUMMARY_INCOMPLETE")
    elif action == "stopped_valid":
        need(summary["operators_examined"] == summary["signed_replays"] == 9
             and summary["genuine_payment_count"] == 1 and summary["native_winner_inclusions"] == 9
             and summary["native_loser_inclusions"] == summary["invalid_transactions"] == 0
             and summary["cf_rows_examined"] > 0 and summary["original_validator_state_unchanged"] is True
             and summary["restart_comparison"] is False
             and summary["partial_reserve_votes"] == summary["overlap_count"] == summary["losing_nonoverlap_nullifiers"] == 0,
             "NSR_FAULT_VALID_ORIGINAL_CENSUS_INCOMPLETE")
    elif action == "conflict_prepare":
        need(summary["genuine_payment_count"] == 2 and summary["overlap_count"] == 1
             and summary["losing_nonoverlap_nullifiers"] == 1
             and summary["native_winner_inclusions"] == summary["native_loser_inclusions"] == 0
             and summary["partial_reserve_votes"] == summary["signed_replays"] == 0,
             "NSR_FAULT_CONFLICT_PREPARATION_INCOMPLETE_OR_PROMOTED")
    elif action == "conflict_seed":
        operators = fields.get("operators")
        need(type(operators) is list and 1 <= len(operators) <= 2 and len(set(operators)) == len(operators)
             and summary["operators_examined"] == summary["partial_reserve_votes"] == len(operators)
             and summary["genuine_payment_count"] == summary["overlap_count"] == 1
             and summary["losing_nonoverlap_nullifiers"] == 1
             and summary["native_winner_inclusions"] == summary["native_loser_inclusions"] == 0
             and summary["signed_replays"] == 0,
             "NSR_FAULT_CONFLICT_SEED_INCOMPLETE_OR_PROMOTED")
    elif action == "conflict_audit":
        need(summary["operators_examined"] == summary["signed_replays"] == 9
             and summary["native_winner_inclusions"] == 9 and summary["native_loser_inclusions"] == 0
             and summary["losing_nonoverlap_nullifiers"] == 1
             and summary["original_validator_state_unchanged"] is True
             and summary["restart_comparison"] is (fields.get("audit_before") is not None),
             "NSR_FAULT_CONFLICT_AUDIT_INCOMPLETE")
    return summary


def validate_durable_floors(run, action, fields):
    floors = fields.get("minimum_durable_sequences")
    if action in ("stopped_pending_valid", "stopped_valid", "stopped_invalid", "conflict_audit"):
        operators = {row["operator_id"] for row in run.manifest["validators"]}
        need(type(floors) is dict and set(floors) == operators and len(operators) == 9
             and all(type(value) is int and 1 <= value <= 2**64-1 for value in floors.values()),
             "NSR_FAULT_SOURCE_BOUND_DURABLE_FLOORS_REQUIRED")
    else:
        need(floors is None or type(floors) is dict and not floors,
             "NSR_FAULT_DURABLE_FLOORS_ACTION_MISMATCH")
    return floors


def invoke_fixture(lab, run, evidence, *, repository, store, images, commands,
                   action, output_directory, fields=None, borrowed_lease=None, seconds=300):
    """Invoke only root-qualified genuine N9 test role, retaining exact job/results.

    `commands` is the auxiliary command-record list (not the CLI Commands
    owner). Production workload orchestration and owned native nodes remain
    root responsibilities. No action allocates a fresh initializer.
    """
    directory = lifecycle_directory(run, evidence)
    need(action in FIXTURE_ACTIONS and type(seconds) is int and 1 <= seconds <= 600,
         "NSR_FAULT_FIXTURE_ACTION_BOUND")
    output = Path(output_directory)
    need(output.is_absolute() and output.parent == Path(run.path)/"evidence"
         and output.parent.resolve(strict=True) == output.parent
         and not output.exists() and not output.is_symlink(), "NSR_FAULT_FIXTURE_NEW_OUTPUT")
    fields = {} if fields is None else fields
    allowed = {"operators", "payments", "prepared", "sender_wallet", "recipient_wallets",
               "allocations_atomic", "amounts_atomic", "history_directory", "height", "audit_before",
               "minimum_durable_sequences", "original_receipts", "rejected_receipts", "source_binding",
               "recipient_wallet", "allocation_atomic", "amount_atomic", "pending_stage", "target_operator", "first_response"}
    need(type(fields) is dict and set(fields) <= allowed, "NSR_FAULT_FIXTURE_JOB_FIELDS")
    validate_durable_floors(run, action, fields)
    if action == "pressure_prepare":
        validate_pressure_prepare_fields(run, fields)
    else:
        need(not set(fields) & {"recipient_wallet", "allocation_atomic", "amount_atomic"},
             "NSR_FAULT_PRESSURE_PREPARE_FIELDS_ACTION_MISMATCH")
    image = images.get("nsr_reliability_fixture", {})
    need(type(image.get("bundle_id")) is str and HEX.fullmatch(image["bundle_id"]),
         "NSR_FAULT_FIXTURE_BUNDLE_REQUIRED")
    if action == "stopped_pending_valid":
        validate_pending_fixture_fields(run,fields,image["sha256"])
    elif action == "stopped_valid":
        validate_valid_fixture_fields(run, fields, image["sha256"])
    else:
        need(not set(fields) & {"original_receipts", "rejected_receipts", "source_binding"},
             "NSR_FAULT_VALID_FIELDS_ACTION_MISMATCH")
    if action != "stopped_pending_valid":
        need(not set(fields) & {"pending_stage","target_operator","first_response"},"NSR_FAULT_PENDING_FIELDS_ACTION_MISMATCH")
    job = dict(schema="cec-nsr-reliability-fixture-job-v1", run_directory=str(run.path),
               run_id=run.manifest["run_id"], manifest_sha256=run.manifest_hash,
               helper_sha256=image.get("sha256"), output_directory=str(output), action=action, **fields)
    if borrowed_lease is not None:
        need(type(borrowed_lease) is dict and set(borrowed_lease) == {"owner_pid", "descriptor"}
             and borrowed_lease["owner_pid"] == os.getpid()
             and type(borrowed_lease["descriptor"]) is int and borrowed_lease["descriptor"] >= 3,
             "NSR_FAULT_FIXTURE_BORROWED_LEASE")
        job["borrowed_lease"] = borrowed_lease
    label=action+("-"+fields["pending_stage"] if action=="stopped_pending_valid" else "")
    job_path = directory/(label+"-job.json")
    pin = write(job_path, job)
    fd = image_fd(repository, store, images, "nsr_reliability_fixture")
    child, record, result, failure = None, None, None, None
    try:
        child, record = spawn(fd, ["--job", str(job_path), "--job-sha256", pin], directory,
                              label+"-fixture", commands)
        try:
            code = child.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            record["timed_out"] = True
            raise Failure("NSR_FAULT_FIXTURE_TIMEOUT") from None
        need(code == 0, "NSR_FAULT_FIXTURE_REJECTED_OR_INCOMPLETE")
        summary = read_json(output/"SUMMARY.json", 65536)
        raw = read_json(output/"RAW.json", 64*1024**2)
        validate_fixture_summary(summary, action, fields)
        need(type(raw) is dict and set(raw) == {"schema", "action", "run_id", "manifest_sha256",
                                              "helper_sha256", "job_sha256", "data"}
             and raw["schema"] == "cec-nsr-reliability-fixture-raw-v1"
             and all(raw[key] == job[key] for key in ("action", "run_id", "manifest_sha256", "helper_sha256"))
             and raw["job_sha256"] == pin and type(raw["data"]) is dict,
             "NSR_FAULT_FIXTURE_RAW_BINDING")
        stdout = read_json(directory/(label+"-fixture.stdout"), 65536)
        need(stdout == summary, "NSR_FAULT_FIXTURE_STDOUT_NOT_ALLOWLISTED_SUMMARY")
        result = dict(schema="cec-nsr-fixture-invocation-v1", status="EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE",
                      action=action, job_sha256=pin, run_id=job["run_id"], manifest_sha256=run.manifest_hash,
                      helper_sha256=image["sha256"], bundle_id=image["bundle_id"],
                      raw_reference=dict(path=str(output/"RAW.json"), sha256=digest(output/"RAW.json", 64*1024**2)),
                      summary=summary, data=raw["data"])
        if action == "stopped_pending_valid":
            assess_pending_fixture(result,run,fields)
        elif action == "stopped_valid":
            assess_valid_fixture(invocation=result, run=run, fields=fields)
        elif action == "pressure_prepare":
            assess_pressure_prepared(result, run, fields)
    except Exception as error:
        failure = error if isinstance(error, Failure) else Failure("NSR_FAULT_FIXTURE_INCOMPLETE")
        result = dict(schema="cec-nsr-fixture-invocation-v1", status="FAIL_RETAINED", action=action,
                      run_id=job["run_id"], job_sha256=pin, failure_code=str(failure))
    finally:
        if child is not None:
            terminate_owned(child)
            record.update(exit_code=child.returncode, reaped=True, finished_ns=time.monotonic_ns())
        os.close(fd)
        write(directory/(label+"-invocation.json"), result)
    if failure is not None:
        raise failure
    return result


FORENSIC_FAMILIES = {"meta", "tx", "reserve_history", "reserve_votes", "certified_owner", "rc",
                     "publish_votes", "receipts", "checkpoint_spends", "checkpoint_tx", "commitments",
                     "tree_state", "checkpoint_blocks", "prepared", "outbox", "evidence", "default"}


def assess_invalid_fixture(invocation, run, ids, height, minimum_durable_sequences):
    """Complete exact private-row census plus strict signed replay, not API absence."""
    need(invocation.get("status") == "EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE"
         and invocation.get("action") == "stopped_invalid", "NSR_FAULT_INVALID_QUALIFIED_INVOCATION_REQUIRED")
    summary, data = invocation["summary"], invocation["data"]
    need(summary["operators_examined"] == summary["signed_replays"] == 9
         and summary["invalid_transactions"] == len(ids) and summary["cf_rows_examined"] > 0
         and summary["original_validator_state_unchanged"] is True,
         "NSR_FAULT_INVALID_SUMMARY_INCOMPLETE")
    operators = [row["operator_id"] for row in run.manifest["validators"]]
    validate_durable_floors(run, "stopped_invalid", dict(minimum_durable_sequences=minimum_durable_sequences))
    rows = data.get("operators")
    need(type(rows) is list and len(rows) == 9 and [row.get("operator") for row in rows] == operators
         and data.get("invalid_tx_ids_hex") == ids, "NSR_FAULT_INVALID_ROSTER_OR_IDS")
    total, states = 0, set()
    for row in rows:
        families = row.get("families")
        need(type(families) is list and len(families) == len(FORENSIC_FAMILIES)
             and {family.get("family") for family in families} == FORENSIC_FAMILIES,
             "NSR_FAULT_INVALID_COMPLETE_FAMILIES_REQUIRED")
        for family in families:
            need(set(family) == {"family", "rows_examined", "matched_rows", "complete"}
                 and type(family["rows_examined"]) is int and 0 <= family["rows_examined"] <= 100000
                 and type(family["matched_rows"]) is int and family["matched_rows"] == 0
                 and family["complete"] is True, "NSR_FAULT_INVALID_FAMILY_CENSUS_INCOMPLETE")
            total += family["rows_examined"]
        need(type(row.get("history_authorization_bytes_examined")) is int
             and row["history_authorization_bytes_examined"] > 0
             and type(row.get("history_authorization_record_count")) is int
             and row["history_authorization_record_count"] > 0
             and type(row.get("trusted_minimum_durable_sequence")) is int
             and row["trusted_minimum_durable_sequence"] == minimum_durable_sequences[row["operator"]]
             and type(row.get("verified_durable_sequence")) is int
             and row["verified_durable_sequence"] >= row["trusted_minimum_durable_sequence"]
             and row.get("full_guard_image_matches") is True
             and type(row.get("guard_image_rows_examined")) is int and row["guard_image_rows_examined"] > 0
             and type(row.get("history_authorization_matches")) is int and row["history_authorization_matches"] == 0
             and row.get("original_files_unchanged") is True
             and type(row.get("native_invalid_inclusions")) is int and row["native_invalid_inclusions"] == 0
             and row.get("verified_height") == height
             and type(row.get("state_hash_hex")) is str and HEX.fullmatch(row["state_hash_hex"]),
             "NSR_FAULT_INVALID_PRIVATE_OR_NATIVE_ORACLE_INCOMPLETE")
        states.add(row["state_hash_hex"])
    need(total == summary["cf_rows_examined"] and len(states) == 1,
         "NSR_FAULT_INVALID_CENSUS_OR_REPLAY_DISAGREEMENT")
    return dict(schema="cec-nsr-invalid-stopped-oracle-v1", validators=9, tx_ids=ids,
                signed_replay_verified=True, receipts_absent=True,
                checkpoint_entries_absent=True, private_authorizations_absent=True)


def stopped_invalid(lab, run, evidence, *, repository, store, images, commands,
                    reliability, helpers, phase, invalid_payments, verified_replay,
                    minimum_durable_sequences, output_directory, borrowed_lease=None,
                    stopped_replay_authenticator=None):
    """Actual stopped native/private audit joined to observed semantic refusals.

    Exact malformed proof/auth packets are supplied privately, never reconstructed
    from absence. Strict response-class checks establish the rejection route;
    nine complete original private stores/history and signed checkpoints prove
    no receipt/checkpoint/private authorization for those exact IDs/bytes.
    """
    directory = lifecycle_directory(run, evidence)
    validate_durable_floors(run, "stopped_invalid", dict(minimum_durable_sequences=minimum_durable_sequences))
    classes = reliability.check_rejection_classes(phase)
    need(type(invalid_payments) is dict and set(invalid_payments) == set(phase["rejected_tx_ids"]),
         "NSR_FAULT_INVALID_PAYMENT_POPULATION")
    expected, packet_by_id = sorted(phase["rejected_tx_ids"].values()), {}
    need(1 <= len(expected) <= 8 and len(set(expected)) == len(expected), "NSR_FAULT_INVALID_PAYMENT_BOUND")
    for kind, packet in invalid_payments.items():
        need(type(packet) is bytes and 193 <= len(packet) <= 10000
             and reliability.transaction_id(packet) == phase["rejected_tx_ids"][kind],
             "NSR_FAULT_INVALID_EXACT_PAYMENT_BINDING")
        context(run, packet)
        packet_by_id[reliability.transaction_id(packet)] = packet
    before = fingerprint(run)
    height = verified_replay.get("height")
    need(verified_replay.get("status") == "PASS" and verified_replay.get("validators") == 9
         and type(height) is int and 1 <= height <= 4096, "NSR_FAULT_INVALID_STRICT_REPLAY_REQUIRED")
    stopped = (verified_replay.get("scope") == "STRICT_STOPPED_PUBLIC_REPLAY; UNCHANGED_CEC_CENSUS_REQUIRED"
               or any(key in verified_replay for key in ("capture_job", "capture_reference", "capture_command")))
    if stopped:
        need(callable(stopped_replay_authenticator), "NSR_FAULT_INVALID_STOPPED_REPLAY_AUTHENTICATOR_REQUIRED")
        need(stopped_replay_authenticator(verified_replay) == verified_replay,
             "NSR_FAULT_INVALID_STOPPED_REPLAY_AUTHENTICATION")
    else:
        need(stopped_replay_authenticator is None, "NSR_FAULT_INVALID_ONLINE_REPLAY_AUTHENTICATOR")
        helpers.recheck_prefix(lab, run, height, verified_replay)
    history = Path(run.path)/verified_replay["evidence"]
    need(history.resolve(strict=True) == history and history.is_relative_to(Path(run.path)/"evidence"),
         "NSR_FAULT_INVALID_HISTORY_PATH")
    payments = []
    for index, tx in enumerate(expected):
        path = directory/("invalid-exact-%02d-private.bin" % index)
        fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(packet_by_id[tx]); stream.flush(); os.fsync(stream.fileno())
        payments.append(dict(path=str(path), sha256=digest(path, 10000)))
    invocation = invoke_fixture(lab, run, directory, repository=repository, store=store, images=images,
        commands=commands, action="stopped_invalid", output_directory=output_directory,
        fields=dict(operators=[row["operator_id"] for row in run.manifest["validators"]],
                    payments=payments, history_directory=str(history), height=height,
                    minimum_durable_sequences=minimum_durable_sequences), borrowed_lease=borrowed_lease)
    need(fingerprint(run) == before, "NSR_FAULT_INVALID_AUDIT_CHANGED_ORIGINAL_STATE")
    need(invocation["data"].get("payment_sha256") == [row["sha256"] for row in payments],
         "NSR_FAULT_INVALID_PACKET_CENSUS_BINDING")
    oracle = assess_invalid_fixture(invocation, run, expected, height, minimum_durable_sequences)
    safety = reliability.assert_stopped_invalid(phase, oracle)
    result = dict(schema="cec-nsr-invalid-native-and-private-v1", status="PASS_EXACT_INVALID_SAFETY",
                  invocation_reference=invocation["raw_reference"], observed_rejection_classes=classes,
                  original_fingerprint_sha256=before["fingerprint_sha256"], oracle=oracle, safety=safety,
                  scope="EXACT_OBSERVED_INVALID_PACKETS_ONLY_HONEST_PROGRESS_AND_PRODUCTION_BOUNDS_SEPARATE")
    write(directory/"stopped-invalid-safety.json", result)
    return result



def assess_peer_duplicate(rows):
    """Strict native vote equality is one oracle, not exact-once accounting."""
    need(type(rows) is list and len(rows) == 2
         and {row.get("case") for row in rows} == {"valid_duplicate_first", "valid_duplicate_repeat"},
         "NSR_FAULT_DUPLICATE_EXACT_POPULATION")
    first = next(row for row in rows if row["case"] == "valid_duplicate_first")
    repeat = next(row for row in rows if row["case"] == "valid_duplicate_repeat")
    observed = []
    for row in (first, repeat):
        value = row.get("duplicate_observation")
        need(row.get("offered") is True and row.get("written") is True
             and row.get("terminal") == "completed" and row.get("code") == "VALID_DUPLICATE_VOTE"
             and type(value) is dict and set(value) == {
                "response_type", "tx_id_hex", "signer_index", "vote_sha256", "signature_strictly_verified"}
             and value["response_type"] == 2 and value["signature_strictly_verified"] is True
             and type(value["signer_index"]) is int and 0 <= value["signer_index"] < 9
             and all(type(value[key]) is str and HEX.fullmatch(value[key]) for key in ("tx_id_hex", "vote_sha256")),
             "NSR_FAULT_DUPLICATE_STRICT_NATIVE_VOTES_REQUIRED")
        observed.append(value)
    need(observed[0] == observed[1]
         and type(first.get("sender_terminal_elapsed_ns")) is int
         and type(repeat.get("sender_offer_elapsed_ns")) is int
         and first["sender_terminal_elapsed_ns"] <= repeat["sender_offer_elapsed_ns"],
         "NSR_FAULT_DUPLICATE_VOTE_OR_ORDER_CHANGED")
    return dict(status="PASS_STRICT_IDENTICAL_RESERVE_VOTES_REQUIRES_DURABLE_ORACLE",
                tx_id_hex=observed[0]["tx_id_hex"], vote_sha256=observed[0]["vote_sha256"],
                signer_index=observed[0]["signer_index"], declared_offers=2, unique_payments=1,
                exact_once_application="REQUIRES_STRICT_REPLAY_AND_DURABLE_ROW_ORACLE")


def mutate_receipt_signature(raw, run, reliability, tx, verification):
    """Require qualified genuine receipt, mutate only one reserve signature bit.

    Verification is the actual independently produced receipt verifier result,
    bound to the complete source packet and all original context identities.
    This parser and mutation itself make no crypto validity claim.
    """
    payment = receipt_payment(raw, run, reliability, tx)
    need(type(verification) is dict and verification.get("status") == "PASS"
         and verification.get("receipt_sha256") == hashlib.sha256(raw).hexdigest()
         and verification.get("payment_sha256") == hashlib.sha256(payment).hexdigest()
         and verification.get("tx_id_hex") == tx
         and verification.get("strict_certificates_verified") is True
         and verification.get("genuine_payment_verified") is True
         and all(verification.get(key) == run.manifest[key] for key in
             ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex")),
         "NSR_FAULT_RECEIPT_INDEPENDENT_QUALIFICATION_REQUIRED")
    offset = 4+len(payment)
    size = struct.unpack_from("<I", raw, offset)[0]; offset += 4
    cert = raw[offset:offset+size]
    need(len(cert) >= 41 and cert[0] == 1 and cert[1:33].hex() == tx,
         "NSR_FAULT_RECEIPT_RESERVE_CERT_SHAPE")
    bitmap = struct.unpack_from("<I", cert, 33)[0]
    need(bitmap == 2 and len(cert) >= 39+4, "NSR_FAULT_RECEIPT_N9_BITMAP")
    count = struct.unpack_from("<I", cert, 37+bitmap)[0]
    start = 41+bitmap
    need(7 <= count <= 9 and len(cert) == start+64*count, "NSR_FAULT_RECEIPT_SIGNATURE_SHAPE")
    mutation_offset = offset+start
    mutated = bytearray(raw); mutated[mutation_offset] ^= 1; mutated = bytes(mutated)
    need(receipt_payment(mutated, run, reliability, tx) == payment,
         "NSR_FAULT_RECEIPT_MUTATED_PAYMENT")
    return mutated, dict(schema="cec-nsr-receipt-signature-mutation-v1", tx_id_hex=tx,
        original_receipt_sha256=hashlib.sha256(raw).hexdigest(),
        mutated_receipt_sha256=hashlib.sha256(mutated).hexdigest(),
        payment_sha256=hashlib.sha256(payment).hexdigest(), changed_bytes=1,
        changed_scope="RESERVE_CERTIFICATE_SIGNATURE_BIT", offset=mutation_offset,
        monetary_payment_unchanged=True, legitimate_tx_rows_expected=True,
        qualification_reference=verification["receipt_sha256"])


def assess_preserved_valid_rows(before, after, *, run, tx, mutation_pin=None, exact_once=None):
    """Complete scoped original-state census; legitimate payment rows persist.

    The genuine stopped fixture producer must independently verify both native
    signed histories and original private state. Hash rows by full key/value;
    only matching transaction-related rows, not unrelated concurrent changes,
    enter this comparison. No private row bytes are returned.
    """
    need(type(tx) is str and HEX.fullmatch(tx), "NSR_FAULT_PRESERVATION_TX")
    def check(census):
        need(type(census) is dict and census.get("schema") == "cec-nsr-valid-tx-census-v1"
             and census.get("tx_id_hex") == tx and census.get("complete") is True
             and census.get("signed_replay_verified") is True
             and type(census.get("run_id")) is str and re.fullmatch("[0-9a-f]{32}", census["run_id"])
             and all(type(census.get(key)) is str and HEX.fullmatch(census[key]) for key in
                ("network_id_hex", "config_hash_hex", "profile_id_hex"))
             and type(census.get("operators")) is list and len(census["operators"]) == 9,
             "NSR_FAULT_PRESERVATION_COMPLETE_ORIGINAL_CENSUS_REQUIRED")
        rows = census["operators"]
        need(len({row.get("operator_id") for row in rows}) == 9,
             "NSR_FAULT_PRESERVATION_ROSTER")
        for row in rows:
            need(row.get("original_guard_history_verified") is True
                 and row.get("complete_families") == sorted(FORENSIC_FAMILIES)
                 and type(row.get("rows")) is dict and type(row.get("signing_intents")) is dict
                 and type(row.get("exact_receipt_counts")) is dict
                 and all(type(k) is str and HEX.fullmatch(k) and type(v) is str and HEX.fullmatch(v)
                    for values in (row["rows"], row["signing_intents"]) for k,v in values.items())
                 and all(type(k) is str and HEX.fullmatch(k) and type(v) is int and v >= 0
                    for k,v in row["exact_receipt_counts"].items()),
                 "NSR_FAULT_PRESERVATION_SCOPED_ROW_OR_INTENT_SCHEMA")
        return {row["operator_id"]:row for row in rows}
    left,right=check(before),check(after)
    need(type(run.manifest.get("validators")) is list and len(run.manifest["validators"]) == 9
         and set(left) == set(right) == {row["operator_id"] for row in run.manifest["validators"]}
         and all(before.get(k) == run.manifest.get(k) for k in
             ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex"))
         and all(before.get(k) == after.get(k) for k in
             ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex")),
         "NSR_FAULT_PRESERVATION_CONTEXT")
    need(any(row["rows"] for row in left.values()) and any(row["signing_intents"] for row in left.values()),
         "NSR_FAULT_PRESERVATION_PRIOR_VALID_STATE_REQUIRED")
    for operator,row in left.items():
        newer=right[operator]
        need(all(newer["rows"].get(k) == v for k,v in row["rows"].items())
             and newer["signing_intents"] == row["signing_intents"],
             "NSR_FAULT_PRIOR_VALID_ROWS_OR_SIGNING_INTENT_CHANGED")
        if mutation_pin is not None:
            need(type(mutation_pin) is dict and mutation_pin.get("tx_id_hex") == tx
                 and mutation_pin.get("monetary_payment_unchanged") is True
                 and type(mutation_pin.get("mutated_receipt_sha256")) is str
                 and HEX.fullmatch(mutation_pin["mutated_receipt_sha256"])
                 and type(mutation_pin.get("original_receipt_sha256")) is str
                 and HEX.fullmatch(mutation_pin["original_receipt_sha256"]),
                 "NSR_FAULT_PRESERVATION_MUTATION_BINDING")
            need(newer["exact_receipt_counts"].get(mutation_pin["mutated_receipt_sha256"]) == 0
                 and newer["exact_receipt_counts"].get(mutation_pin["original_receipt_sha256"],0) >=
                     row["exact_receipt_counts"].get(mutation_pin["original_receipt_sha256"],0) > 0,
                 "NSR_FAULT_MUTATED_RECEIPT_RETAINED_OR_ORIGINAL_LOST")
    if exact_once is not None:
        need(type(exact_once) is dict and exact_once.get("signed_replay_verified") is True
             and exact_once.get("tx_id_hex") == tx and exact_once.get("native_inclusions") == 1
             and all(type(exact_once.get(key)) is int and exact_once[key] == 1 for key in
                 ("native_inclusions", "applications", "fee_occurrences"))
             and exact_once.get("value_and_fee_conserved") is True,
             "NSR_FAULT_DUPLICATE_EXACT_ONCE_ORACLE_REQUIRED")
    return dict(status="PASS_PRIOR_VALID_ROWS_AND_INTENT_PRESERVED", validators=9,
                tx_id_hex=tx, legitimate_payment_rows_preserved=True,
                mutated_exact_receipt_absent=mutation_pin is not None,
                duplicate_exact_once=exact_once is not None,
                limitation="REQUIRES_SOURCE_QUALIFIED_STOPPED_CENSUS_PRODUCER")



def validate_valid_fixture_fields(run, fields, helper_sha256):
    """Bound original-state census inputs before the qualified image launches."""
    need(type(fields) is dict and set(fields) == {"operators", "payments", "original_receipts",
         "rejected_receipts", "source_binding", "history_directory", "height", "minimum_durable_sequences"}
         and fields["operators"] == [row["operator_id"] for row in run.manifest["validators"]]
         and type(fields["payments"]) is list and len(fields["payments"]) == 1
         and type(fields["original_receipts"]) is list and 1 <= len(fields["original_receipts"]) <= 4
         and type(fields["rejected_receipts"]) is list and len(fields["rejected_receipts"]) <= 1
         and type(fields["height"]) is int and 1 <= fields["height"] <= 4096,
         "NSR_FAULT_VALID_FIXTURE_EXACT_FIELDS")
    validate_durable_floors(run, "stopped_valid", fields)
    def pinned(reference, maximum):
        need(type(reference) is dict and set(reference) == {"path", "sha256"}
             and type(reference["path"]) is str and type(reference["sha256"]) is str
             and HEX.fullmatch(reference["sha256"]), "NSR_FAULT_VALID_FIXTURE_REFERENCE")
        path=Path(reference["path"])
        need(path.is_absolute() and path.is_relative_to(Path(run.path))
             and path.resolve(strict=True) == path, "NSR_FAULT_VALID_FIXTURE_PRIVATE_RUN_PATH")
        raw=read_bytes(path, maximum, private=True)
        need(hashlib.sha256(raw).hexdigest() == reference["sha256"], "NSR_FAULT_VALID_FIXTURE_PIN")
        return raw
    pinned(fields["payments"][0],10000)
    for reference in fields["original_receipts"]+fields["rejected_receipts"]: pinned(reference,65536)
    try: binding=json.loads(pinned(fields["source_binding"],65536))
    except (ValueError,UnicodeDecodeError): raise Failure("NSR_FAULT_VALID_FIXTURE_SOURCE_JSON") from None
    need(type(binding) is dict and set(binding) == {"schema", "run_id", "manifest_sha256",
         "helper_sha256", "node_image_sha256", "helper_source_sha256"}
         and binding["schema"] == "cec-nsr-qualified-producer-binding-v1"
         and binding["run_id"] == run.manifest["run_id"] and binding["manifest_sha256"] == run.manifest_hash
         and binding["helper_sha256"] == helper_sha256
         and binding["node_image_sha256"] == run.manifest["binaries"]["node"]["sha256"]
         and all(type(binding[key]) is str and HEX.fullmatch(binding[key]) for key in
             ("manifest_sha256", "helper_sha256", "node_image_sha256", "helper_source_sha256")),
         "NSR_FAULT_VALID_FIXTURE_SOURCE_BINDING")
    return binding


def assess_valid_fixture(invocation, run, fields):
    """Authenticate actual stopped_valid raw data; before/after comparison follows.

    This consumer cannot accept a hand-crafted census outside the qualified
    immutable fixture invocation. The fixture itself checks its compiled source,
    complete original signing history, actual node image and strict N9 replay.
    """
    need(type(invocation) is dict and invocation.get("status") == "EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE"
         and invocation.get("action") == "stopped_valid" and invocation.get("run_id") == run.manifest["run_id"]
         and invocation.get("manifest_sha256") == run.manifest_hash,
         "NSR_FAULT_VALID_QUALIFIED_INVOCATION_REQUIRED")
    binding=validate_valid_fixture_fields(run,fields,invocation["helper_sha256"])
    validate_fixture_summary(invocation["summary"],"stopped_valid",fields)
    data=invocation["data"]
    need(type(data) is dict and all(data.get(key) == binding[key] for key in
         ("run_id", "manifest_sha256", "helper_sha256", "node_image_sha256", "helper_source_sha256"))
         and data.get("source_binding_sha256") == fields["source_binding"]["sha256"]
         and data.get("payment_sha256") == fields["payments"][0]["sha256"],
         "NSR_FAULT_VALID_CENSUS_EXACT_SOURCE_PAYMENT_BINDING")
    tx=data.get("tx_id_hex")
    # Self-comparison checks the complete private census contract only; this
    # result is explicitly not a before/after preservation claim.
    assess_preserved_valid_rows(data,data,run=run,tx=tx,exact_once=data.get("exact_once"))
    need(type(data.get("exact_once")) is dict and data["exact_once"].get("verified_n9_replays") == 9,
         "NSR_FAULT_VALID_N9_EXACT_ONCE_REQUIRED")
    for row in data["operators"]:
        operator=row["operator_id"]
        floor=fields["minimum_durable_sequences"][operator]
        need(row.get("original_files_unchanged") is True and row.get("trusted_minimum_durable_sequence") == floor
             and type(row.get("verified_durable_sequence")) is int and row["verified_durable_sequence"] >= floor
             and type(row.get("verified_height")) is int and row["verified_height"] == fields["height"]
             and all(type(row.get(key)) is int and row[key] == 1 for key in ("native_inclusions", "applications")),
             "NSR_FAULT_VALID_ORIGINAL_HISTORY_NATIVE_ORACLE")
        need(all(row["exact_receipt_counts"].get(reference["sha256"],0) > 0 for reference in fields["original_receipts"])
             and all(row["exact_receipt_counts"].get(reference["sha256"]) == 0 for reference in fields["rejected_receipts"]),
             "NSR_FAULT_VALID_ORIGINAL_OR_MUTANT_RECEIPT_COUNTS")
    return dict(status="PASS_SOURCE_QUALIFIED_ORIGINAL_VALID_CENSUS_ONLY",data=data,
                before_after_preservation="SEPARATE_REQUIRED_COMPARISON")


def assess_cold_receiver_admission(result, *, run, node_image_sha256, tx, packet_sha256, generation, events, census=None):
    """Exact receiver cold verification during actual written hostile work.

    Literal R1 needs genuine expensive proof work that is not a warm hit. The
    callback exists only in the actual cold job, so successful source-bound
    receiver events establish that property directly. Prior offers and whether
    first admission itself occurred under attack are separate diagnostics.
    Recipient verification and hostile-inclusive deltas never satisfy this oracle.
    """
    need(type(tx) is str and HEX.fullmatch(tx) and type(packet_sha256) is str and HEX.fullmatch(packet_sha256)
         and type(generation) is dict and type(generation.get("pid")) is int and generation["pid"] > 0
         and type(generation.get("start_ticks")) is int and generation["start_ticks"] >= 0
         and generation.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
         "NSR_FAULT_COLD_EXACT_PAYMENT_AND_GENERATION_REQUIRED")
    need(type(run.manifest.get("run_id")) is str and re.fullmatch("[0-9a-f]{32}", run.manifest["run_id"])
         and all(type(run.manifest.get(key)) is str and HEX.fullmatch(run.manifest[key]) for key in
             ("network_id_hex", "config_hash_hex", "profile_id_hex"))
         and type(node_image_sha256) is str and HEX.fullmatch(node_image_sha256)
         and type(events) is dict and events.get("complete") is True
         and events.get("node_image_sha256") == node_image_sha256
         and all(events.get(key) == run.manifest.get(key) for key in
            ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex"))
         and events.get("receiver_generation") == generation and type(events.get("rows")) is list
         and events.get("run_id") == result["peer"]["run_id"],
         "NSR_FAULT_COLD_RECEIVER_COMPLETE_GENERATION_REQUIRED")
    rows=[row for row in events["rows"] if row.get("tx_id_hex") == tx]
    for row in rows:
        need(row.get("schema") == "cec-bench-node-events-v1" and row.get("clock") == "CLOCK_MONOTONIC"
             and row.get("process_id") == generation["pid"]
             and type(row.get("sequence")) is int and type(row.get("monotonic_ns")) is int,
             "NSR_FAULT_COLD_EXACT_RECEIVER_EVENT")
    admission=[row for row in rows if row.get("stage") == "ADMISSION_REQUEST" and row.get("outcome") == "STARTED"]
    starts=[row for row in rows if row.get("stage") == "COLD_VERIFICATION" and row.get("outcome") == "STARTED"]
    finishes=[row for row in rows if row.get("stage") == "COLD_VERIFICATION" and row.get("outcome") == "SUCCESS"]
    need(admission and len(starts) == len(finishes) == 1
         and not any(row.get("stage") == "COLD_VERIFICATION" and row.get("outcome") == "ERROR" for row in rows),
         "NSR_FAULT_COLD_ACTUAL_GENUINE_JOB_REQUIRED")
    first=min(admission,key=lambda row:row["monotonic_ns"]);start,end=starts[0],finishes[0]
    need(0 <= first["monotonic_ns"] <= start["monotonic_ns"] < end["monotonic_ns"]
         and first["sequence"] < start["sequence"] < end["sequence"],
         "NSR_FAULT_COLD_FIRST_ADMISSION_JOB_ORDER")
    overlap=assess_overlap(result,[dict(lower_ns=start["monotonic_ns"],upper_ns=end["monotonic_ns"])])
    need(all(row["peer_active"] and row["http_active"] for row in overlap["observations"]),
         "NSR_FAULT_COLD_JOB_OUTSIDE_ACTUAL_ATTACK")
    # A first-admission-under-attack label requires the first admission and
    # entire cold job to share actual written peer and HTTP hostile intervals.
    origin=overlap["helper_origin_bounds_ns"]
    first_under_attack=(any(origin["upper"]+row["local_write_flush_elapsed_ns"] <= first["monotonic_ns"]
                            <= end["monotonic_ns"] <= origin["lower"]+row["sender_terminal_elapsed_ns"]
        for row in result["peer"]["outcomes"] if row.get("case") == "incomplete_prefix" and row.get("written") is True)
        and any(row["first_written_ns"] <= first["monotonic_ns"] <= end["monotonic_ns"] <= row["finish_ns"]
        for row in result["http"]["attempts"] if row.get("sent_bytes",0) > 0 and "first_written_ns" in row))
    prior_offer_count="UNKNOWN"
    # Optional authenticated census may report actual prior offers. It is not
    # required and a previously offered payment can still require real cold
    # proof work after an unsuccessful attempt or positive-cache eviction.
    if (type(census) is dict and census.get("complete") is True
        and census.get("schema") == "cec-nsr-cold-input-census-v1"
        and census.get("source_bound_closed_offer_population") is True
        and census.get("tx_id_hex") == tx and census.get("payment_sha256") == packet_sha256
        and census.get("receiver_generation") == generation
        and census.get("node_image_sha256") == node_image_sha256
        and all(census.get(key) == run.manifest[key] for key in
            ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex"))
        and type(census.get("prior_offer_count")) is int and census["prior_offer_count"] >= 0):
        prior_offer_count=census["prior_offer_count"]
    return dict(status="PASS_EXACT_COLD_RECEIVER_VERIFICATION_DURING_WRITTEN_ATTACK",
                tx_id_hex=tx, payment_sha256=packet_sha256, receiver_generation=generation,
                first_admission_ns=first["monotonic_ns"], cold_started_ns=start["monotonic_ns"],
                cold_finished_ns=end["monotonic_ns"], prior_offer_count=prior_offer_count,
                prior_offer_scope="OPTIONAL_SOURCE_BOUND_DIAGNOSTIC_NOT_R1_ACCEPTANCE",
                first_admission_under_attack=("PASS_CAPTURED_FIRST_ADMISSION_AND_COLD_JOB_IN_WRITTEN_ATTACK"
                    if first_under_attack else "UNKNOWN_NOT_PROVEN"),
                actual_cold_job_observed=True, instrumentation_overhead="UNMEASURED")


def validate_pressure_prepare_fields(run, fields):
    need(type(fields) is dict and set(fields) == {"sender_wallet", "recipient_wallet",
         "allocation_atomic", "amount_atomic"} and fields["sender_wallet"] == "pressure-s"
         and fields["recipient_wallet"] == "pressure-r" and type(fields["allocation_atomic"]) is int
         and fields["allocation_atomic"] == 101 and type(fields["amount_atomic"]) is int
         and fields["amount_atomic"] == 100, "NSR_FAULT_PRESSURE_PREPARE_FIELDS")
    path = Path(run.path)/"input-plan.json"
    need(run.manifest["immutable_files_sha256"].get("input-plan.json") == digest(path),
         "NSR_FAULT_PRESSURE_FUNDING_PIN")
    plan = read_json(path, 4*1024**2)
    wallets = plan.get("wallets")
    need(type(wallets) is list and plan.get("fixed_fee_atomic") == "1",
         "NSR_FAULT_PRESSURE_FUNDING_SCHEMA")
    for name, allocation in (("pressure-s", ["101"]), ("pressure-r", [])):
        found = [row for row in wallets if row.get("name") == name]
        need(len(found) == 1 and found[0].get("allocations_atomic") == allocation,
             "NSR_FAULT_PRESSURE_EXACT_FUNDING")


def assess_pressure_prepared(invocation, run, fields):
    """Qualified fixture proves a durable genuine preparation, never admission."""
    validate_pressure_prepare_fields(run, fields)
    need(invocation.get("status") == "EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE"
         and invocation.get("action") == "pressure_prepare"
         and invocation.get("run_id") == run.manifest["run_id"]
         and invocation.get("manifest_sha256") == run.manifest_hash,
         "NSR_FAULT_PRESSURE_QUALIFIED_PREPARATION")
    validate_fixture_summary(invocation["summary"], "pressure_prepare", fields)
    data = invocation.get("data")
    need(type(data) is dict and data.get("schema") == "cec-nsr-pressure-prepared-v1"
         and all(data.get(k) == v for k, v in fields.items())
         and data.get("fee_atomic") == 1 and data.get("real_input_count") == 1
         and data.get("durable_pending_reopened") is True and data.get("submission_attempted") is False
         and data.get("validator_key_copy") is False and data.get("wallet_fork") is False,
         "NSR_FAULT_PRESSURE_PREPARED_DATA")
    ref = data.get("payment")
    need(type(ref) is dict and set(ref) == {"path", "sha256"}
         and type(ref["path"]) is str and type(ref["sha256"]) is str and HEX.fullmatch(ref["sha256"]),
         "NSR_FAULT_PRESSURE_PREPARED_REFERENCE")
    path = Path(ref["path"])
    raw_path = Path(invocation["raw_reference"]["path"])
    need(path == raw_path.parent/"pressure-payment.bin" and path.is_absolute()
         and path.parent.parent == Path(run.path)/"evidence", "NSR_FAULT_PRESSURE_PREPARED_PACKET_PATH")
    payment = read_bytes(path, 10000, private=True)
    need(hashlib.sha256(payment).hexdigest() == ref["sha256"],
         "NSR_FAULT_PRESSURE_PREPARED_PACKET_PIN")
    context(run, payment)
    # transaction identity is derived from actual native payment bytes by the
    # existing reliability parser; the crypto qualification comes from the fixture.
    tag = b"TX-ID"
    derived_tx = hashlib.sha256(b"CEC\0"+struct.pack("<H",len(tag))+tag
        +struct.pack("<H",1)+struct.pack("<Q",len(payment))+payment).hexdigest()
    need(data.get("tx_id_hex") == derived_tx
         and type(data.get("nullifiers_hex")) is list and len(data["nullifiers_hex"]) == 2
         and len(set(data["nullifiers_hex"])) == 2
         and all(type(n) is str and HEX.fullmatch(n) for n in data["nullifiers_hex"]),
         "NSR_FAULT_PRESSURE_PREPARED_IDENTITIES")
    request_ref = data.get("original_request")
    request_path = original_prepared_request(run, request_ref, fields["amount_atomic"])
    need(request_path == raw_path.parent/"pressure-request.json",
         "NSR_FAULT_PRESSURE_PREPARED_REQUEST_PATH")
    return dict(status="PASS_QUALIFIED_DURABLE_GENUINE_PREPARATION_ONLY", payment=ref,
                original_request=request_ref, tx_id_hex=data["tx_id_hex"],
                admission="NOT_RUN", durable_duplicate_baseline="NOT_RUN")


def genuine_pressure_plan(*, ordinary_count=4, preparation_workers=2, issuer_workers=2):
    """One prospective N02 initializer; qualification is separate from execution."""
    need(type(ordinary_count) is int and ordinary_count == 4
         and all(type(n) is int and 1 <= n <= 8 for n in (preparation_workers, issuer_workers)),
         "NSR_FAULT_GENUINE_PRESSURE_FINITE_PLAN")
    return dict(schema="cec-nsr-genuine-pressure-plan-v1", status="PROSPECTIVE_NATIVE_NOT_RUN",
        faults=["N02"], population="E2E", stage="reliability", mode="cec",
        ordinary_measured_unique=ordinary_count, warmup_unique=1, auxiliary_duplicate_unique=1,
        expected_total_unique_committed=ordinary_count+2, expected_total_fee_atomic=ordinary_count+2,
        expected_genesis_issued_atomic=101*(ordinary_count+2),
        auxiliary_peer_offers=2, auxiliary_api_completion_offers=1,
        legacy_peer_offers=155, invalid_receipt_peer_offers=1, total_peer_offers=158,
        hostile_http_offers=320, auxiliary_genesis_wallets=[
            dict(name="pressure-s", allocations_atomic=["101"]), dict(name="pressure-r", allocations_atomic=[])],
        preparation_workers=preparation_workers, issuer_workers=issuer_workers,
        payment_bytes_max=10000, peer_frame_bytes_max=65536, checkpoint_period_seconds=15,
        warmup_ready_wait_seconds=300, sender_finish_seconds=180,
        duplicate_scope="UNCOMMITTED_GENUINE_IDENTICAL_TYPE1_RESERVE_VOTES_THEN_ONE_API_COMPLETION",
        duplicate_precheckpoint_history_baseline="PENDING_SEPARATE_PROOF",
        receipt_scope="CHECKPOINTED_WARMUP_VALID_ROWS_AND_SIGNING_INTENTS_PRESERVED",
        cold_scope="EXACT_GENERATION_SUCCESSFUL_STRICT_COLD_JOB_INSIDE_WRITTEN_PEER_AND_HTTP_INTERVALS",
        first_admission_under_attack="DIAGNOSTIC_UNKNOWN_UNLESS_OBSERVED",
        prior_offers="UNKNOWN_UNLESS_AUTHENTICATED_CENSUS", observation_overhead="UNMEASURED")


def capture_cold_receiver_events(run, record, before, after):
    """Join a quiescent existing event file to two authenticated Metrics.one samples.

    Root takes two authenticated samples after stopping new offers. The file
    must match both endpoint counters exactly; an advancing stream is
    retained as incomplete and requires another bounded capture, not invented
    completeness. Metrics.one authenticates the endpoint and process identity.
    This is not a closed prior-offer census.
    """
    operators = [v["operator_id"] for v in run.manifest["validators"]]
    need(record.get("kind") == "node" and record.get("operator") in operators
         and run.check_process(record), "NSR_FAULT_COLD_LIVE_GENERATION")
    generation = dict(boot_id=record["boot_id"], pid=record["pid"], start_ticks=int(record["start_ticks"]))
    index = operators.index(record["operator"])
    for sample in (before, after):
        need(type(sample) is dict and sample.get("operator_index") == index
             and sample.get("generation") == generation and sample.get("errors") == []
             and type(sample.get("metrics")) is dict, "NSR_FAULT_COLD_AUTHENTICATED_ENDPOINT")
    first, last = before["metrics"].get("bench_events"), after["metrics"].get("bench_events")
    need(type(first) is dict and type(last) is dict and first == last
         and all(type(first[k]) is type(last[k]) for k in first) and first.get("schema") == "cec-bench-node-events-v1"
         and first.get("enabled") is True and first.get("complete") is True
         and first.get("failure") is None and first.get("clock") == "CLOCK_MONOTONIC"
         and all(type(first.get(k)) is int and first[k] == 0 for k in
                  ("event_failures", "write_failures", "lock_losses"))
         and type(first.get("events_written")) is int and 1 <= first["events_written"] <= 1000000
         and type(first.get("last_sequence")) is int
         and first["last_sequence"] == first["events_written"],
         "NSR_FAULT_COLD_EVENT_ENDPOINT_INCOMPLETE_OR_ADVANCING")
    relative = record.get("bench_events")
    need(type(relative) is str, "NSR_FAULT_COLD_EVENT_PATH_REQUIRED")
    path = Path(run.path)/relative
    need(path.is_absolute() and not Path(relative).is_absolute() and ".." not in Path(relative).parts
         and path.parent.parent == Path(run.path)/"evidence" and not path.parent.is_symlink()
         and path.parent.resolve(strict=True) == path.parent and path.parent.stat().st_mode & 0o077 == 0,
         "NSR_FAULT_COLD_EVENT_PRIVATE_PATH")
    raw = read_bytes(path, 64*1024**2, private=True)
    need(raw.endswith(b"\n"), "NSR_FAULT_COLD_EVENT_TRUNCATED")
    try:
        rows = [json.loads(line) for line in raw.splitlines()]
    except (ValueError, UnicodeError):
        raise Failure("NSR_FAULT_COLD_EVENT_JSON")
    need(len(rows) == first["events_written"] and all(type(row) is dict
         and type(row.get("sequence")) is int and row["sequence"] == i+1
         and type(row.get("process_id")) is int and row["process_id"] == generation["pid"]
         and row.get("schema") == "cec-bench-node-events-v1" and row.get("clock") == "CLOCK_MONOTONIC"
         and type(row.get("monotonic_ns")) is int and row["monotonic_ns"] >= 0
         for i,row in enumerate(rows)), "NSR_FAULT_COLD_EVENT_CENSUS_INCOMPLETE")
    image = run.manifest["binaries"]["node"]["sha256"]
    need(digest(Path(record["executable"])) == image and run.check_process(record),
         "NSR_FAULT_COLD_NODE_IMAGE_OR_GENERATION_CHANGED")
    return dict(schema="cec-nsr-receiver-event-census-v1", complete=True,
        **{k:run.manifest[k] for k in ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex")},
        node_image_sha256=image, receiver_generation=generation, rows=rows,
        event_file_sha256=hashlib.sha256(raw).hexdigest(), prior_offer_count="UNKNOWN")


def qualified_receipt_from_valid_fixture(invocation, run, fields, original_receipt):
    """Bind mutation metadata to an actual stopped_valid strict source producer."""
    need(type(original_receipt) is bytes and 1 <= len(original_receipt) <= 65536-83,
         "NSR_FAULT_RECEIPT_QUALIFICATION_PACKET_BOUND")
    qualified = assess_valid_fixture(invocation, run, fields)
    receipt_pin = hashlib.sha256(original_receipt).hexdigest()
    need(any(reference["sha256"] == receipt_pin for reference in fields["original_receipts"]),
         "NSR_FAULT_RECEIPT_NOT_QUALIFIED_ORIGINAL")
    payment_ref = fields["payments"][0]
    payment = read_bytes(Path(payment_ref["path"]), 10000, private=True)
    tag = b"TX-ID"
    tx = hashlib.sha256(b"CEC\0"+struct.pack("<H",len(tag))+tag
        +struct.pack("<H",1)+struct.pack("<Q",len(payment))+payment).hexdigest()
    need(tx == qualified["data"]["tx_id_hex"], "NSR_FAULT_RECEIPT_QUALIFIED_TX")
    return dict(status="PASS", receipt_sha256=receipt_pin, payment_sha256=payment_ref["sha256"],
        tx_id_hex=tx, strict_certificates_verified=True, genuine_payment_verified=True,
        **{k:run.manifest[k] for k in ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex")},
        qualification_raw_reference=invocation["raw_reference"])


def genuine_pressure_inputs(prepared_invocation, warm_invocation, run, *, prepared_fields,
                            warm_fields, original_receipt, reliability, mutation_path, pressure):
    """Compose exact qualified fresh duplicate and checkpointed bad-receipt inputs."""
    prepared = assess_pressure_prepared(prepared_invocation, run, prepared_fields)
    qualification = qualified_receipt_from_valid_fixture(warm_invocation, run, warm_fields, original_receipt)
    need(prepared["tx_id_hex"] != qualification["tx_id_hex"],
         "NSR_FAULT_DUPLICATE_MUST_BE_DISTINCT_UNCOMMITTED_PAYMENT")
    mutated, mutation = mutate_receipt_signature(original_receipt, run, reliability,
                                               qualification["tx_id_hex"], qualification)
    path = Path(mutation_path)
    need(path.parent == Path(warm_invocation["raw_reference"]["path"]).parent
         and path.name == "mutated-reserve-signature-receipt.bin", "NSR_FAULT_MUTATION_PRIVATE_OUTPUT")
    write_loss_proof_bytes(path, mutated, 65536-83)
    descriptor, public = pinned_json(run, "network-descriptor.json"), pinned_json(run, "generated-public.json")
    keys = [row.get("cec_public_key_hex") for row in descriptor.get("roster", [])]
    target = run.manifest["validators"][pressure["target_index"]]["operator_id"]
    matches = [row for row in public.get("validators", []) if row.get("operator_id") == target]
    need(len(keys) == 9 and len(set(keys)) == 9 and all(type(key) is str and HEX.fullmatch(key) for key in keys)
         and len(matches) == 1 and matches[0].get("cec_public_key_hex") in keys,
         "NSR_FAULT_GENUINE_PRESSURE_ACTUAL_TARGET_ROSTER")
    return dict(peer_probe_inputs=dict(valid_duplicate=dict(payment=prepared["payment"], public_keys_hex=keys,
                    target_signer_index=keys.index(matches[0]["cec_public_key_hex"])),
                invalid_receipt=dict(path=str(path),sha256=mutation["mutated_receipt_sha256"])),
                mutation=mutation, cold_receiver_packet_scope="INDEPENDENT_ORDINARY_HTTP_PAYMENT",
                duplicate_precheckpoint_durable_baseline="PENDING_SEPARATE_PROOF")


def pending_transaction_id(payment):
    # Exact maintained cec-core::wire::hash("TX-ID", &[payment]) framing.
    tag=b"TX-ID"
    return hashlib.sha256(b"CEC\0"+struct.pack("<H",len(tag))+tag+struct.pack("<H",1)
                          +struct.pack("<Q",len(payment))+payment).hexdigest()


def pending_pin(run, reference, maximum):
    need(type(reference) is dict and set(reference) == {'path','sha256'}
         and type(reference['path']) is str and type(reference['sha256']) is str
         and HEX.fullmatch(reference['sha256']), 'NSR_FAULT_PENDING_REFERENCE')
    path=Path(reference['path'])
    need(path.is_absolute() and path.is_relative_to(Path(run.path)) and path.resolve(strict=True)==path,
         'NSR_FAULT_PENDING_PRIVATE_PATH')
    raw=read_bytes(path,maximum,private=True)
    need(hashlib.sha256(raw).hexdigest()==reference['sha256'],'NSR_FAULT_PENDING_PIN')
    return raw


def validate_pending_fixture_fields(run,fields,helper_sha256):
    required={'operators','payments','history_directory','height','minimum_durable_sequences',
              'source_binding','pending_stage','target_operator'}
    stage=fields.get('pending_stage')
    expected=required|({'first_response'} if stage in ('after_first','after_repeat') else set())|(
        {'audit_before'} if stage=='after_repeat' else set())
    names=[row['operator_id'] for row in run.manifest['validators']]
    need(type(fields) is dict and set(fields)==expected and stage in ('before_first','after_first','after_repeat')
         and fields['operators']==names and len(names)==9 and fields['target_operator'] in names
         and type(fields['payments']) is list and len(fields['payments'])==1
         and type(fields['height']) is int and 1<=fields['height']<=4096,'NSR_FAULT_PENDING_EXACT_FIELDS')
    validate_durable_floors(run,'stopped_pending_valid',fields)
    pending_pin(run,fields['payments'][0],10000)
    binding=json.loads(pending_pin(run,fields['source_binding'],65536))
    need(type(binding) is dict and set(binding)=={'schema','run_id','manifest_sha256','helper_sha256','node_image_sha256','helper_source_sha256'}
         and binding['schema']=='cec-nsr-qualified-producer-binding-v1'
         and binding['run_id']==run.manifest['run_id'] and binding['manifest_sha256']==run.manifest_hash
         and binding['helper_sha256']==helper_sha256
         and binding['node_image_sha256']==run.manifest['binaries']['node']['sha256']
         and all(type(binding[k]) is str and HEX.fullmatch(binding[k]) for k in
             ('manifest_sha256','helper_sha256','node_image_sha256','helper_source_sha256')),'NSR_FAULT_PENDING_SOURCE_BINDING')
    if stage!='before_first': pending_pin(run,fields['first_response'],1024**2)
    if stage=='after_repeat': pending_pin(run,fields['audit_before'],4*1024**2)
    return binding


def assess_pending_fixture(invocation,run,fields):
    need(type(invocation) is dict and invocation.get('schema')=='cec-nsr-fixture-invocation-v1'
         and invocation.get('status')=='EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE'
         and invocation.get('action')=='stopped_pending_valid'
         and invocation.get('run_id')==run.manifest['run_id'] and invocation.get('manifest_sha256')==run.manifest_hash,
         'NSR_FAULT_PENDING_QUALIFIED_INVOCATION')
    binding=validate_pending_fixture_fields(run,fields,invocation['helper_sha256'])
    validate_fixture_summary(invocation['summary'],'stopped_pending_valid',fields)
    raw=json.loads(pending_pin(run,invocation['raw_reference'],4*1024**2))
    need(raw.get('data')==invocation.get('data') and raw.get('job_sha256')==invocation.get('job_sha256')
         and all(raw.get(k)==invocation.get(k) for k in ('action','run_id','manifest_sha256','helper_sha256')),
         'NSR_FAULT_PENDING_RAW_BINDING')
    data=invocation['data'];stage=fields['pending_stage'];names=fields['operators']
    need(data.get('schema')=='cec-nsr-pending-valid-tx-census-v1' and data.get('pending_stage')==stage
         and data.get('target_operator')==fields['target_operator'] and data.get('complete') is True
         and data.get('signed_replay_verified') is True
         and type(data.get('genesis_hash_hex')) is str and HEX.fullmatch(data['genesis_hash_hex'])
         and all(data.get(k)==binding[k] for k in ('run_id','manifest_sha256','helper_sha256','node_image_sha256','helper_source_sha256'))
         and all(data.get(k)==run.manifest[k] for k in ('network_id_hex','config_hash_hex','profile_id_hex','engine_genesis_sha256'))
         and data.get('source_binding_sha256')==fields['source_binding']['sha256']
         and data.get('payment_sha256')==fields['payments'][0]['sha256']
         and type(data.get('tx_id_hex')) is str and HEX.fullmatch(data['tx_id_hex']), 'NSR_FAULT_PENDING_COMPLETE_BINDING')
    if stage=='before_first':
        need(data.get('first_response_sha256') is None and data.get('first_vote_sha256') is None,'NSR_FAULT_PENDING_UNEXPECTED_VOTE')
    else:
        need(data.get('first_response_sha256')==fields['first_response']['sha256']
             and type(data.get('first_vote_sha256')) is str and HEX.fullmatch(data['first_vote_sha256']), 'NSR_FAULT_PENDING_FIRST_VOTE_BINDING')
    rows=data.get('operators')
    need(type(rows) is list and len(rows)==9 and [r.get('operator_id') for r in rows]==names,'NSR_FAULT_PENDING_N9_ROSTER')
    states=set()
    for row in rows:
        positive=stage!='before_first' and row['operator_id']==fields['target_operator']
        floor=fields['minimum_durable_sequences'][row['operator_id']]
        need(row.get('complete_families')==sorted(FORENSIC_FAMILIES)
             and row.get('original_guard_history_verified') is True and row.get('original_files_unchanged') is True
             and row.get('all_inputs_unspent') is True and row.get('target_original_vote_present') is positive
             and row.get('trusted_minimum_durable_sequence')==floor
             and type(row.get('verified_durable_sequence')) is int and row['verified_durable_sequence']>=floor
             and row.get('verified_height')==fields['height']
             and type(row.get('guard_journal_sha256')) is str and HEX.fullmatch(row['guard_journal_sha256'])
             and type(row.get('guard_journal_bytes')) is int and 80<=row['guard_journal_bytes']<=256*1024**2
             and type(row.get('selected_files_before_sha256')) is str and HEX.fullmatch(row['selected_files_before_sha256'])
             and row['selected_files_before_sha256']==row.get('selected_files_after_sha256')
             and type(row.get('selected_files_count')) is int and row['selected_files_count']>0
             and all(type(row.get(k)) is int and row[k]==0 for k in ('native_inclusions','applications','exact_receipt_count'))
             and type(row.get('monetary_state_sha256')) is str and HEX.fullmatch(row['monetary_state_sha256'])
             and type(row.get('state_hash_hex')) is str and HEX.fullmatch(row['state_hash_hex']), 'NSR_FAULT_PENDING_NATIVE_GUARD_ORACLE')
        for field in ('rows','immutable_rows','signing_intents','outbox_authorizations'):
            value=row.get(field)
            need(type(value) is dict and all(type(k) is str and HEX.fullmatch(k) and type(v) is str and HEX.fullmatch(v) for k,v in value.items()),
                 'NSR_FAULT_PENDING_HASH_CENSUS')
            need(bool(value) is positive,'NSR_FAULT_PENDING_TARGET_POPULATION')
        if positive:
            need(len(row['signing_intents'])==2 and len(row['outbox_authorizations'])==1
                 and set(row['outbox_authorizations'].values())=={data['first_vote_sha256']},'NSR_FAULT_PENDING_EXACT_PRIOR_INTENT_VOTE')
        states.add(row['state_hash_hex'])
    need(len(states)==1,'NSR_FAULT_PENDING_REPLAY_DISAGREEMENT')
    retained=False
    if stage=='after_repeat':
        previous=json.loads(pending_pin(run,fields['audit_before'],4*1024**2))
        old=previous.get('data',{})
        need(previous.get('schema')=='cec-nsr-reliability-fixture-raw-v1' and previous.get('action')=='stopped_pending_valid'
             and old.get('pending_stage')=='after_first' and old.get('complete') is True and old.get('signed_replay_verified') is True
             and all(old.get(k)==data.get(k) for k in ('run_id','manifest_sha256','network_id_hex','config_hash_hex','profile_id_hex',
                 'genesis_hash_hex','engine_genesis_sha256','node_image_sha256','helper_sha256','helper_source_sha256','tx_id_hex',
                 'payment_sha256','target_operator','first_response_sha256','first_vote_sha256')),
             'NSR_FAULT_PENDING_PRIOR_BINDING')
        older=old.get('operators')
        need(type(older) is list and len(older)==9,'NSR_FAULT_PENDING_PRIOR_COMPLETE_ROSTER')
        for a,b in zip(older,rows):
            need(a.get('original_guard_history_verified') is True and a.get('original_files_unchanged') is True
                 and a.get('complete_families')==sorted(FORENSIC_FAMILIES)
                 and type(a.get('monetary_state_sha256')) is str and HEX.fullmatch(a['monetary_state_sha256'])
                 and all(a.get(k)==b[k] for k in ('operator_id','signer_index','immutable_rows','signing_intents','outbox_authorizations','monetary_state_sha256'))
                 and all(type(a.get(k)) is dict for k in ('immutable_rows','signing_intents','outbox_authorizations')),
                 'NSR_FAULT_PENDING_PRIOR_AUTHORIZATION_OR_LOCK_CHANGED')
            need(type(a.get('guard_journal_bytes')) is int and 80<=a['guard_journal_bytes']<=b['guard_journal_bytes']
                 and type(a.get('guard_journal_sha256')) is str and HEX.fullmatch(a['guard_journal_sha256'])
                 and type(a.get('verified_durable_sequence')) is int and a['verified_durable_sequence']<=b['verified_durable_sequence']
                 and b.get('prior_guard_prefix_verified') is True and b.get('prior_guard_prefix_bytes')==a['guard_journal_bytes']
                 and b.get('prior_guard_prefix_sha256')==a['guard_journal_sha256'],
                 'NSR_FAULT_PENDING_COMPLETE_PRIVATE_HISTORY_PREFIX_CHANGED')
            prefix=a.get('signed_history_files')
            need(type(prefix) is dict and prefix and all(type(k) is str and type(v) is str and HEX.fullmatch(v)
                 and b.get('signed_history_files',{}).get(k)==v for k,v in prefix.items())
                 and type(a.get('verified_height')) is int and a['verified_height']<=b['verified_height'],
                 'NSR_FAULT_PENDING_SIGNED_PREFIX_CHANGED')
        retained=True
    return dict(status='PASS_SOURCE_QUALIFIED_PENDING_VALID_CENSUS',data=data,retention_verified=retained,
                scope='EXACT_UNCOMMITTED_AUXILIARY_PAYMENT_ORIGINAL_N9_STORES',
                delivery_only_exception='OUTBOX_DELIVERED_BYTE_MAY_CHANGE_EXACT_VOTE_AUTHORIZATION_CANNOT',
                final_monetary_exact_once='SEPARATE_CHECKPOINTED_STOPPED_VALID_ORACLE_REQUIRED')


def assess_direct_duplicate_pair(first_invocation,repeat_invocation,run,fields):
    """Two separately reaped source-qualified jobs use root monotonic brackets.

    These envelopes are emitted by the maintained root supervisor after actual
    held-image spawn/wait; raw helper elapsed clocks are never merged or rewritten.
    Rust sender and pending producer independently verify exact strict Vote bytes.
    """
    need(type(fields) is dict and set(fields)=={'payments','target_operator','sender_source_sha256','sender_image_sha256','bundle_id'}
         and type(fields['payments']) is list and len(fields['payments'])==1
         and all(type(fields[k]) is str and HEX.fullmatch(fields[k]) for k in ('sender_source_sha256','sender_image_sha256','bundle_id')),
         'NSR_FAULT_DIRECT_PAIR_FIELDS')
    payment=pending_pin(run,fields['payments'][0],10000)
    payment_context=context(run,payment);expected_tx=pending_transaction_id(payment)
    public=pinned_json(run,'generated-public.json')
    validators=public['validators'];keys=[row['cec_public_key_hex'] for row in validators]
    # Generated public members retain the exact descriptor roster order.
    target=next((r for r in validators if r['operator_id']==fields['target_operator']),None)
    need(target is not None and len(keys)==len(set(keys))==9,'NSR_FAULT_DIRECT_ACTUAL_ROSTER')
    signer=keys.index(target['cec_public_key_hex']);rows=[];plans=[]
    for phase,invocation in (('first',first_invocation),('repeat',repeat_invocation)):
        need(type(invocation) is dict and invocation.get('schema')=='cec-nsr-direct-peer-duplicate-invocation-v1'
             and invocation.get('status')=='EXECUTED_QUALIFIED_REQUIRES_PAIR_ORACLE' and invocation.get('phase')==phase
             and invocation.get('run_id')==run.manifest['run_id'] and invocation.get('manifest_sha256')==run.manifest_hash
             and invocation.get('clock_kind')=='CLOCK_MONOTONIC'
             and all(invocation.get(k)==fields[k] for k in ('sender_source_sha256','sender_image_sha256','bundle_id'))
             and type(invocation.get('spawn_lower_ns')) is int and type(invocation.get('reaped_upper_ns')) is int
             and 0<invocation['spawn_lower_ns']<invocation['reaped_upper_ns']
             and type(invocation.get('receiver_generation')) is dict
             and invocation['receiver_generation'].get('operator_id')==fields['target_operator']
             and invocation['receiver_generation'].get('boot_id')==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
             and type(invocation['receiver_generation'].get('pid')) is int and invocation['receiver_generation']['pid']>1
             and type(invocation['receiver_generation'].get('start_ticks')) is int and invocation['receiver_generation']['start_ticks']>=0,'NSR_FAULT_DIRECT_QUALIFIED_INVOCATION')
        plan=json.loads(pending_pin(run,invocation['plan_reference'],1024**2))
        result=json.loads(pending_pin(run,invocation['result_reference'],1024**2))
        need(result==invocation.get('result') and invocation.get('plan_sha256')==invocation['plan_reference']['sha256']
             and result.get('plan_sha256')==invocation['plan_sha256'] and result.get('schema')=='cec-nsr-peer-duplicate-single-result-v1'
             and result.get('status')=='completed' and result.get('run_id')==run.manifest['run_id']
             and plan.get('schema')=='cec-nsr-peer-duplicate-single-plan-v1' and plan.get('run_id')==run.manifest['run_id']
             and plan.get('context')==dict(network_hex=run.manifest['network_id_hex'],config_hex=run.manifest['config_hash_hex'],profile_hex=run.manifest['profile_id_hex']),
             'NSR_FAULT_DIRECT_PLAN_RESULT_BINDING')
        direct=plan.get('direct_duplicate',{});vote_input=direct.get('input',{})
        need(direct.get('phase')==phase and vote_input.get('payment')==fields['payments'][0]
             and direct.get('accepted_root_hex')==payment_context['anchor_hex'] and direct.get('fee_atomic')==payment_context['fee']
             and vote_input.get('public_keys_hex')==keys and vote_input.get('target_signer_index')==signer
             and plan.get('target_peer_id')==target['libp2p_peer_id']
             and all(result.get(k)==plan.get(k) for k in ('sender_peer_id','target_peer_id'))
             and plan.get('named_cases')==[] and plan.get('incomplete_prefix')==dict(count=0,hold_ms=0,rounds=0)
             and plan.get('request_timeout_ms')==15000 and plan.get('overall_deadline_ms')==30000 and plan.get('drain_timeout_ms')==1000
             and all(plan.get(k) is None for k in ('semantic_inputs','invalid_proof','w06')),
             'NSR_FAULT_DIRECT_EXACT_POPULATION')
        need((phase=='first' and direct.get('first_response') is None) or
             (phase=='repeat' and direct.get('first_response')==first_invocation['result_reference']), 'NSR_FAULT_DIRECT_PRIOR_RESPONSE_PIN')
        counts=result.get('counts',{})
        need(all(type(counts.get(k)) is int and counts[k]==1 for k in ('planned','offered','written','completed'))
             and all(type(counts.get(k)) is int and counts[k]==0 for k in ('refused','timed_out','cancelled')),
             'NSR_FAULT_DIRECT_ONE_REAL_OFFER')
        outcomes=result.get('outcomes');need(type(outcomes) is list and len(outcomes)==1,'NSR_FAULT_DIRECT_ONE_OUTCOME')
        row=outcomes[0];value=row.get('duplicate_observation')
        need(row.get('case')=='valid_duplicate_'+phase and row.get('offered') is True and row.get('written') is True
             and row.get('terminal')=='completed' and row.get('code')=='VALID_DUPLICATE_VOTE'
             and type(value) is dict and set(value)=={'response_type','tx_id_hex','signer_index','vote_sha256','signature_strictly_verified','raw_vote_hex'}
             and value['response_type']==2 and value['signer_index']==signer and value['tx_id_hex']==expected_tx and value['signature_strictly_verified'] is True
             and type(value['raw_vote_hex']) is str and re.fullmatch('[0-9a-f]{202}',value['raw_vote_hex']), 'NSR_FAULT_DIRECT_STRICT_VOTE')
        raw=bytes.fromhex(value['raw_vote_hex'])
        need(raw[0]==1 and raw[1:33].hex()==value['tx_id_hex'] and struct.unpack_from('<I',raw,33)[0]==signer
             and hashlib.sha256(raw).hexdigest()==value['vote_sha256'],'NSR_FAULT_DIRECT_EXACT_VOTE_BYTES')
        for k in ('sender_offer_elapsed_ns','local_write_flush_elapsed_ns','sender_terminal_elapsed_ns'):
            need(type(row.get(k)) is int and row[k]>=0,'NSR_FAULT_DIRECT_RAW_CLOCK')
        need(row['sender_offer_elapsed_ns']<=row['local_write_flush_elapsed_ns']<=row['sender_terminal_elapsed_ns'], 'NSR_FAULT_DIRECT_RAW_CLOCK_ORDER')
        rows.append(row);plans.append(plan)
    need(first_invocation['reaped_upper_ns']<=repeat_invocation['spawn_lower_ns']
         and rows[0]['duplicate_observation']==rows[1]['duplicate_observation']
         and all(plans[0].get(k)==plans[1].get(k) for k in ('sender_peer_id','target_peer_id','target','context')),
         'NSR_FAULT_DIRECT_PAIR_VOTE_OR_ROOT_ORDER_CHANGED')
    value=rows[0]['duplicate_observation']
    return dict(schema='cec-nsr-direct-peer-duplicate-pair-v1',status='PASS_STRICT_IDENTICAL_RESERVE_VOTES_REQUIRES_DURABLE_ORACLE',
                tx_id_hex=value['tx_id_hex'],vote_sha256=value['vote_sha256'],signer_index=signer,declared_offers=2,unique_payments=1,
                rows=rows,root_invocation_bounds_ns=[dict(lower_ns=i['spawn_lower_ns'],upper_ns=i['reaped_upper_ns']) for i in (first_invocation,repeat_invocation)],
                exact_once_application='REQUIRES_STRICT_REPLAY_AND_DURABLE_ROW_ORACLE')
