#!/usr/bin/env python3
"""Finite, sequential API conformance over a retained, owned CEC run.

Only already committed public payments and fixed negative variants are used.
This is not a fuzzer, load generator, wallet operation, or finality oracle.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import uuid


MAX_JSON = 32 * 1024 * 1024
MAX_HISTORY_BYTES = 256 * 1024 * 1024
MAX_HEIGHT = 512
MAX_REQUESTS = 384
MAX_ARTIFACTS = 64
REQUEST_SECONDS = 5
RUN_SECONDS = 600
MINIMUM_FREE_BYTES = 100 * 1024 * 1024 * 1024
EXPECTED_RUN_ID = "b22910aa7339422c9a51958d47e5a07c"
EXPECTED_MANIFEST_SHA256 = "e5fb5ed73d50842a14cc6695ae07c9dfb2a7a3ad0af0db18af6bdb026f058f50"
KINDS = ("payment", "reservation_certificate", "publish_vote", "receipt")
STORAGE_CONTEXT_FIELDS = ("run_id", "mode", "network_id_hex", "config_hash_hex", "profile_id_hex",
                          "transport_peer_id", "native_engine_node_id")
STORAGE_FIELDS = ("schema_version", "scope", "context", "db_open_epoch_hex", "sample_started_ns",
                  "sample_finished_ns", "clock_scope", "statistics_available",
                  "configured_statistics_level", "collection_scope", "counter_scope", "counter_units",
                  "counters", "db_gauge_scope", "db_gauges", "column_family_gauge_units",
                  "column_families")
STORAGE_COUNTER_UNITS = {
    "compact_file_read_bytes": "bytes", "compact_file_write_bytes": "bytes",
    "flush_file_write_bytes": "bytes", "compaction_cpu_us": "microseconds",
    "timed_compaction_runs": "recorded_runs", "compaction_run_us": "microseconds",
    "timed_flush_runs": "recorded_runs", "flush_run_us": "microseconds",
}
STORAGE_CF_UNITS = {
    "compaction_pending": "boolean_0_or_1", "mem_table_flush_pending": "boolean_0_or_1",
    "immutable_memtables": "count",
    "estimated_pending_compaction_bytes": "bytes_level_compaction_estimate",
    "background_errors": "count",
}
STORAGE_CF_NAMES = ("default", "meta", "tx", "reserve_history", "reserve_votes", "certified_owner",
                    "rc", "publish_votes", "receipts", "checkpoint_spends", "checkpoint_tx",
                    "commitments", "tree_state", "checkpoint_blocks", "prepared", "outbox", "evidence")
DIAGNOSTIC_FIELDS = ("schema_version", "available", "context", "db_open_epoch_hex", "scope",
                     "admission_scope", "outcome_scope", "vote_scope", "attempt_scope", "capacity",
                     "last_sequence", "evicted", "sequence_exhausted", "lock_losses", "events")
DIAGNOSTIC_EVENT_FIELDS = ("sequence", "elapsed_ns", "tx_id_hex", "stage", "origin", "outcome",
                           "code", "attempt", "peer_index", "verified_votes", "quorum")


class MatrixError(Exception):
    """Only fixed, public error codes escape the harness."""


def require(condition, code):
    if not condition:
        raise MatrixError(code)


def pairs(items):
    out = {}
    for key, value in items:
        require(key not in out, "DUPLICATE_JSON_FIELD")
        out[key] = value
    return out


def decode_json(raw):
    require(len(raw) <= MAX_JSON, "JSON_SIZE_BOUND")
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(MatrixError("JSON_NUMBER")))


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def regular(path, root, *, private=False, maximum=MAX_JSON):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not path.is_symlink()
            and path.resolve(strict=True).is_relative_to(root) and info.st_size <= maximum,
            "BOUNDED_REGULAR_INPUT_REQUIRED")
    if private:
        require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                "OWNER_ONLY_INPUT_REQUIRED")
    return path


def canonical_b64(text, maximum):
    require(isinstance(text, str) and len(text) <= 4 * ((maximum + 2) // 3), "BASE64_SIZE_BOUND")
    value = base64.b64decode(text, validate=True)
    require(len(value) <= maximum and base64.b64encode(value).decode() == text, "BASE64_CANONICAL")
    return value


def id_text(value):
    require(isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value), "PUBLIC_ID_ENCODING")
    return value


def tx_id(payment):
    # Identification only. Native validity is established by production replay.
    tag = b"TX-ID"
    return sha(b"CEC\0" + struct.pack("<H", len(tag)) + tag
               + struct.pack("<H", 1) + struct.pack("<Q", len(payment)) + payment)


def fields(raw, count, maximum):
    """Read fixed-count length fields, never perform cryptographic acceptance."""
    require(len(raw) <= maximum, "PUBLIC_FRAME_BOUND")
    out, at = [], 0
    for _ in range(count):
        require(at + 4 <= len(raw), "PUBLIC_FRAME_TRUNCATED")
        length = struct.unpack_from("<I", raw, at)[0]
        at += 4
        require(length <= maximum and at + length <= len(raw), "PUBLIC_FRAME_LENGTH")
        out.append(raw[at:at + length])
        at += length
    require(at == len(raw), "PUBLIC_FRAME_TRAILING")
    return out


def load_driver(root, path):
    """Validate private context before importing any frozen Python code."""
    require(path == path.resolve(strict=True)
            and path.is_relative_to((root / ".local").resolve(strict=True)), "CEC_RUN_BOUNDARY")
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and info.st_mode & 0o077 == 0, "PRIVATE_RUN_REQUIRED")
    for name in ["RUN-SENTINEL.json", "manifest.json", "manifest.sha256", "bin/cec-lab-driver.py"]:
        regular(path / name, path, private=True, maximum=4 * 1024 * 1024)
    sentinel = decode_json((path / "RUN-SENTINEL.json").read_bytes())
    raw = (path / "manifest.json").read_bytes()
    manifest = decode_json(raw)
    require(sentinel.get("schema") == "cec-lab-run-v0"
            and sentinel.get("canonical_path") == str(path)
            and manifest.get("schema") == "cec-lab-manifest-v0"
            and manifest.get("canonical_path") == str(path)
            and manifest.get("run_id") == sentinel.get("run_id")
            and manifest.get("sentinel_sha256") == digest(path / "RUN-SENTINEL.json")
            and (path / "manifest.sha256").read_text().strip() == sha(raw), "RUN_MANIFEST_IDENTITY")
    frozen = path / "bin/cec-lab-driver.py"
    require(digest(frozen) == manifest["binaries"]["driver"]["sha256"], "FROZEN_DRIVER_HASH")
    os.environ["CEC_LAB_REPOSITORY"] = str(root)
    loader = importlib.machinery.SourceFileLoader("cec_api_matrix_frozen_driver", str(frozen))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module, module.Run(path)


class Matrix:
    def __init__(self, lab, run, report, verifier, verifier_sha):
        self.lab, self.run, self.report = lab, run, report
        self.verifier, self.verifier_sha = verifier, verifier_sha
        self.started = time.monotonic_ns()
        self.deadline = time.monotonic() + RUN_SECONDS
        self.directory = run.path / "evidence" / ("api-matrix-" + uuid.uuid4().hex)
        lab.new_directory(self.directory)
        self.checks, self.events, self.artifacts = [], [], []
        self.request_count = 0
        self.started_owned = False
        self.tokens = []
        self.result = {
            "schema": "cec-api-matrix-result-v0", "status": "RUNNING",
            "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash,
            "source_sha256": digest(Path(__file__)), "public_report_sha256": digest(report / "report.json"),
            "verifier_sha256": verifier_sha, "events": self.events, "checks": self.checks,
            "bounds": {"run_seconds": RUN_SECONDS, "request_seconds": REQUEST_SECONDS,
                       "matrix_requests": MAX_REQUESTS, "concurrent_requests": 1, "history_height": MAX_HEIGHT,
                       "history_bytes": MAX_HISTORY_BYTES, "artifact_records": MAX_ARTIFACTS,
                       "minimum_free_bytes": MINIMUM_FREE_BYTES, "native_helper_output_bytes": 65536,
                       "native_helper_seconds": 60, "native_helper_rayon_workers": 2},
            "scope": "fixed public committed-artifact API conformance; no wallet/proving/fuzz/load/partition task",
            "limitations": ["Positive dry_run VALID_NOT_RESERVED needs a fresh unspent payment and is NOT_RUN here.",
                            "The fixed proof-byte corruption is rejected first by authorization binding; isolated INVALID_PROOF API coverage is NOT_RUN.",
                            "The request count covers this matrix; the frozen driver separately performs bounded readiness, all-node verification and report calls within the whole-run deadline.",
                            "Normal empty checkpoints and operational counters may advance; no physical DB-byte equality claim.",
                            "A status response never substitutes for native proof/certificate/signed-history verification."],
        }
        self.write("plan.json", self.result)

    def checked(self, name, condition, **public):
        require(condition, name)
        self.checks.append({"name": name, "status": "PASS", **public})

    def write(self, name, value):
        self.lab.write_new(self.directory / name, encoded(value))

    def remaining(self, maximum):
        left = self.deadline - time.monotonic()
        require(left > 0, "MATRIX_DEADLINE")
        return min(maximum, left)

    def child(self, name, argv, maximum=60):
        started = time.monotonic_ns()
        deadline = time.monotonic() + self.remaining(maximum)
        # Only public inputs cross this boundary. Bound combined output while
        # reading; capture_output would only check its size after allocation.
        process = subprocess.Popen(argv, cwd=self.run.path, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                                   env={**os.environ, "RAYON_NUM_THREADS": "2", "GOMAXPROCS": "1"})
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        completed = False
        try:
            with selectors.DefaultSelector() as poller:
                poller.register(process.stdout, selectors.EVENT_READ, "stdout")
                poller.register(process.stderr, selectors.EVENT_READ, "stderr")
                while poller.get_map():
                    left = deadline - time.monotonic()
                    require(left > 0, "NATIVE_HELPER_DEADLINE")
                    for key, _ in poller.select(min(left, 0.2)):
                        raw = os.read(key.fileobj.fileno(), 8192)
                        if not raw:
                            poller.unregister(key.fileobj)
                        else:
                            require(sum(map(len, buffers.values())) + len(raw) <= 65536,
                                    "NATIVE_HELPER_OUTPUT_BOUND")
                            buffers[key.data].extend(raw)
                process.wait(timeout=max(0.001, deadline - time.monotonic()))
                completed = True
        finally:
            if not completed:
                # The session belongs solely to this Popen child and its
                # production observer child, never to the retained validators.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
            process.stdout.close()
            process.stderr.close()
            self.events.append({"name": name, "argv": argv, "exit_code": process.returncode,
                                "stdout_sha256": sha(buffers["stdout"]), "stderr_sha256": sha(buffers["stderr"]),
                                "stdout_bytes": len(buffers["stdout"]), "stderr_bytes": len(buffers["stderr"]),
                                "duration_ns": time.monotonic_ns() - started})
        require(process.returncode == 0, "NATIVE_HELPER_REJECTED")
        return decode_json(buffers["stdout"])

    def owned(self, index):
        validator = self.run.manifest["validators"][index]
        records = self.run.processes()
        for kind in ["node", "engine"]:
            record = self.run.latest(records, validator["operator_id"], kind)
            require(record is not None and self.run.check_process(record), "EXPECTED_OWNED_PROCESS_REQUIRED")
        return validator

    def _response_bytes(self, index, body, *, token=None):
        require(self.request_count < MAX_REQUESTS, "HTTP_REQUEST_COUNT_BOUND")
        validator = self.owned(index)
        host, port = validator["api_address"].rsplit(":", 1)
        require(host == "127.0.0.1" and 0 < int(port) < 65536, "LITERAL_LOOPBACK_REQUIRED")
        self.request_count += 1
        start = time.monotonic_ns()
        connection = http.client.HTTPConnection(host, int(port), timeout=self.remaining(REQUEST_SECONDS))
        headers = {"Content-Type": "application/json", "Connection": "close"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        try:
            connection.request("POST", "/v0", body=body, headers=headers)
            response = connection.getresponse()
            require(response.status == 200, "API_HTTP_STATUS")
            raw = response.read(MAX_JSON + 1)
            require(len(raw) <= MAX_JSON, "API_RESPONSE_BOUND")
        finally:
            connection.close()
        # No raw authenticated headers or responses enter evidence. An accidental
        # token echo fails locally before a content-derived artifact is exported.
        require(not any(secret in raw for secret in self.tokens), "METRICS_TOKEN_ECHO")
        return raw, response.headers, start

    def malformed_envelope_request(self, index, name, body):
        # Request schema rejection occurs before operation dispatch. This
        # dedicated negative probe has no checkpoint parser or fallback.
        raw, _headers, start = self._response_bytes(index, body)
        value = decode_json(raw)
        self.checked(name, value == {"ok": False, "code": "MALFORMED", "data": None})
        self.events.append({"name":name,"node_index":index,"request_bytes":len(body),
            "response_bytes":len(raw),"response_sha256":sha(raw),"ok":False,
            "code":"MALFORMED","duration_ns":time.monotonic_ns()-start})

    def raw_request(self, index, name, body, *, token=None):
        raw, headers, start = self._response_bytes(index, body, token=token)
        try:
            operation = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            operation = None
        if self.lab.checkpoints.is_checkpoint(operation):
            value = self.lab.checkpoints.decode(raw, operation, headers)
            self.events.append({'name': name, 'node_index': index, 'request_bytes': len(body),
                'response_bytes': len(raw), 'response_sha256': sha(raw), 'ok': value.code is None,
                'code': value.code, 'duration_ns': time.monotonic_ns() - start})
            return value
        value = decode_json(raw)
        require(isinstance(value, dict) and set(value) == {"ok", "code", "data"}
                and type(value["ok"]) is bool, "API_ENVELOPE_SHAPE")
        if value["ok"]:
            require(value["code"] is None and isinstance(value["data"], dict), "API_SUCCESS_SHAPE")
        else:
            require(isinstance(value["code"], str) and value["data"] is None, "API_ERROR_SHAPE")
        self.events.append({"name": name, "node_index": index, "request_bytes": len(body),
                            "response_bytes": len(raw), "response_sha256": sha(raw),
                            "ok": value["ok"], "code": value["code"],
                            "duration_ns": time.monotonic_ns() - start})
        return value

    def request(self, index, name, operation, *, expected_error=None, token=None, **parameters):
        value = self.raw_request(index, name, encoded({"operation": operation, **parameters}), token=token)
        if operation in ("get_checkpoint", "stream_checkpoints"):
            if expected_error is not None:
                self.checked(name, value.code == expected_error)
                return None
            page = value.require_page()
            return page.checkpoints[0] if operation == "get_checkpoint" else page
        if expected_error is None:
            self.checked(name, value["ok"])
            return value["data"]
        self.checked(name, not value["ok"] and value["code"] == expected_error)
        return None

    def prepare(self):
        require(len(self.run.manifest["validators"]) == 4 and self.run.manifest["mode"] == "cec",
                "DECLARED_N4_CEC_SCOPE")
        require(self.run.manifest["run_id"] == EXPECTED_RUN_ID
                and self.run.manifest_hash == EXPECTED_MANIFEST_SHA256, "FROZEN_RUN03_REQUIRED")
        filesystem = os.statvfs(self.run.path)
        self.checked("STARTUP_FREE_SPACE_BOUND", filesystem.f_bavail * filesystem.f_frsize >= MINIMUM_FREE_BYTES)
        summary = decode_json(regular(self.report / "report.json", self.report).read_bytes())
        require(summary.get("status") == "PASS" and summary.get("private_key_scan") == "PASS"
                and summary.get("run_id") == self.run.manifest["run_id"], "PUBLIC_REPORT_CONTEXT")
        required_files = ["manifest-public.json", "network-descriptor.json", "profile/crypto-profile.json",
                          "profile/crypto-lock.json", "profile/Cargo.lock", "generated-public.json",
                          "status.json", "verified-history/result.json"]
        source_result = regular(self.report / "verified-history/result.json", self.report)
        require(summary["files_sha256"].get("verified-history/result.json") == digest(source_result),
                "SOURCE_RESULT_HASH")
        observed = decode_json(source_result.read_bytes())
        self.height = observed["height"]
        require(type(self.height) is int and 1 <= self.height <= MAX_HEIGHT, "SOURCE_HISTORY_HEIGHT_BOUND")
        for height in range(1, self.height + 1):
            required_files.extend([f"verified-history/v000/block-{height}.json",
                                   f"verified-history/v000/commit-{height}.json"])
        total = 0
        for relative in required_files:
            file = regular(self.report / relative, self.report)
            total += file.stat().st_size
            require(total <= MAX_HISTORY_BYTES and summary["files_sha256"].get(relative) == digest(file),
                    "PUBLIC_REPORT_ARTIFACT_HASH")
        public = decode_json((self.report / "manifest-public.json").read_bytes())
        for field in ["run_id", "config_hash_hex", "profile_id_hex", "engine_genesis_sha256", "mode"]:
            require(public[field] == self.run.manifest[field], "PUBLIC_PRIVATE_MANIFEST_IDENTITY")
        self.descriptor = (self.report / "network-descriptor.json").read_bytes()
        self.profile = (self.report / "profile/crypto-profile.json").read_bytes()
        self.generated = decode_json((self.report / "generated-public.json").read_bytes())
        self.saved_status = decode_json((self.report / "status.json").read_bytes())
        descriptor = decode_json(self.descriptor)
        self.max_frame = descriptor["consensus_limits"]["max_frame_bytes"]
        self.max_payment = descriptor["consensus_limits"]["max_transaction_bytes"]
        require(self.max_frame == 65536 and 9257 <= self.max_payment <= 65536, "FROZEN_MATRIX_FRAME_SCOPE")
        self.source_state = self.child("source_signed_native_replay", [self.run.binary("generator"), "__replay",
                                      str(self.run.path), str(self.report / "verified-history/v000"), str(self.height)])
        self.checked("PUBLIC_SOURCE_INDEPENDENT_SIGNED_REPLAY", self.source_state == observed["verified"])
        self.payments = {}
        for height in range(1, self.height + 1):
            block = decode_json((self.report / f"verified-history/v000/block-{height}.json").read_bytes())
            txs = block["result"]["block"]["data"].get("txs") or []
            for entry in txs:
                receipt, = fields(canonical_b64(entry, self.max_frame), 1, self.max_frame)
                payment, rc, pc = fields(receipt, 3, self.max_frame)
                ident = tx_id(payment)
                require(ident not in self.payments and len(payment) == 9257, "PUBLIC_PAYMENT_ID_UNIQUE")
                self.payments[ident] = {"payment": payment, "reservation_certificate": rc,
                                        "publication_certificate": pc, "receipt": receipt, "height": height}
        self.checked("FOUR_PRODUCTION_VERIFIED_COMMITTED_PAYMENTS", len(self.payments) == 4)
        self.result["source_replay"] = self.source_state
        self.result["public_payment_ids"] = sorted(self.payments)
        self.write("source-context.json", {"replay": self.source_state, "payment_ids": sorted(self.payments),
                                           "required_source_files": required_files})

    def artifact_snapshot(self, phase):
        snapshot = {}
        for index in range(4):
            for ident, known in sorted(self.payments.items()):
                for kind in KINDS:
                    name = f"{phase}_ARTIFACT_{index}_{kind}_{ident[:12]}"
                    envelope = self.raw_request(index, name, encoded({"operation": "get_artifact",
                                                                    "tx_id_hex": ident, "kind": kind}))
                    key = f"{index}:{ident}:{kind}"
                    if not envelope["ok"]:
                        # Activation stores T/RC/receipt on every validator.
                        # The native verifier additionally rejects a missing
                        # local vote for any signer in an observed valid PC.
                        self.checked(name, envelope["code"] == "NOT_FOUND" and kind == "publish_vote")
                        snapshot[key] = None
                        if phase == "BEFORE":
                            self.artifacts.append({"node_index": index, "tx_id_hex": ident,
                                                   "kind": kind, "artifact_hex": None})
                        continue
                    value = envelope["data"]
                    raw = canonical_b64(value["artifact_b64"], self.max_frame)
                    self.checked(name, set(value) == {"tx_id_hex", "kind", "artifact_b64"}
                                 and value["tx_id_hex"] == ident and value["kind"] == kind and bool(raw))
                    if kind == "payment":
                        self.checked(name + "_EXACT_T", raw == known["payment"] and tx_id(raw) == ident)
                    snapshot[key] = sha(raw)
                    if phase == "BEFORE":
                        self.artifacts.append({"node_index": index, "tx_id_hex": ident,
                                               "kind": kind, "artifact_hex": raw.hex()})
        require(len(self.artifacts) <= MAX_ARTIFACTS, "NATIVE_ARTIFACT_JOB_BOUND")
        return snapshot

    def checkpoint_shape(self, value, height):
        require(value.height == height, "CHECKPOINT_API_SHAPE")
        block, commit = value.block, value.commit
        require(len(block) <= 16 * 1024 * 1024 and len(commit) <= 4 * 1024 * 1024, "CHECKPOINT_FILE_BOUND")
        b, c = decode_json(block), decode_json(commit)
        require(int(b['result']['block']['header']['height']) == height
             and int(c['result']['signed_header']['header']['height']) == height, "NATIVE_CHECKPOINT_HEIGHT")
        return block, commit

    def metrics_shape(self, metrics):
        require(type(metrics) is dict
                and set(metrics) == {"submitted", "rejected", "collector_completed", "collector_unresolved",
                                     "reserve", "publish", "collector", "verify", "timing_scope", "transport",
                                     "storage", "diagnostics", "network_admission",
                                     "verification_work_pool"},
                "AGGREGATE_METRICS_KEYS")
        for name in ["submitted", "rejected", "collector_completed", "collector_unresolved"]:
            require(type(metrics[name]) is int and 0 <= metrics[name] < 2**64, "AGGREGATE_COUNTER_BOUND")
        for phase in ["reserve", "publish", "collector", "verify"]:
            value = metrics[phase]
            require(set(value) == {"samples", "p50_us", "p95_us", "p99_us"}
                    and type(value["samples"]) is int and 0 <= value["samples"] <= 1024,
                    "AGGREGATE_METRICS_BOUND")
            values = [value[key] for key in ["p50_us", "p95_us", "p99_us"]]
            require((values == [None, None, None] if value["samples"] == 0
                     else all(type(v) is int and 0 <= v < 2**64 for v in values) and values == sorted(values)),
                    "AGGREGATE_QUANTILE_SHAPE")
        transport = metrics["transport"]
        require(set(transport) == {"logical_frame_bytes_sent", "logical_frame_bytes_received", "rejected", "scope"},
                "AGGREGATE_TRANSPORT_KEYS")
        for name in ["logical_frame_bytes_sent", "logical_frame_bytes_received", "rejected"]:
            require(type(transport[name]) is int and 0 <= transport[name] < 2**64, "AGGREGATE_TRANSPORT_BOUND")
        admission = metrics["network_admission"]
        counters = {"queued_bytes", "queued_bytes_peak", "queued_bytes_limit", "byte_budget_refused",
                    "active_read_streams", "read_streams_peak", "read_streams_limit",
                    "admitted_requests", "admitted_requests_peak", "admitted_requests_limit",
                    "per_peer_requests_peak", "per_peer_requests_limit"}
        require(type(admission) is dict and set(admission) == counters | {"schema", "scope"},
                "AGGREGATE_ADMISSION_KEYS")
        require(admission["schema"] == "cec-network-admission-v1"
                and admission["scope"] == "aggregate CEC frame allocations and codec read streams since transport start; counters sampled independently; excludes kernel/Noise/Yamux buffers and caller-owned bytes",
                "AGGREGATE_ADMISSION_SCOPE")
        require(all(type(admission[name]) is int and 0 <= admission[name] < 2**64 for name in counters),
                "AGGREGATE_ADMISSION_BOUND")
        for current, peak, limit in [("queued_bytes", "queued_bytes_peak", "queued_bytes_limit"),
                                     ("active_read_streams", "read_streams_peak", "read_streams_limit"),
                                     ("admitted_requests", "admitted_requests_peak", "admitted_requests_limit")]:
            require(admission[limit] > 0 and admission[current] <= admission[limit]
                    and admission[peak] <= admission[limit], "AGGREGATE_ADMISSION_BOUND")
        require(admission["per_peer_requests_limit"] > 0
                and admission["per_peer_requests_peak"] <= admission["per_peer_requests_limit"],
                "AGGREGATE_ADMISSION_BOUND")
        work_pool = metrics["verification_work_pool"]
        work_counters = {"active", "active_peak", "available", "limit", "admission_refused"}
        require(type(work_pool) is dict
                and set(work_pool) == work_counters | {"schema", "scope"},
                "AGGREGATE_WORK_POOL_KEYS")
        require(work_pool["schema"] == "cec-node-verification-work-pool-v1"
                and work_pool["scope"]
                    == "bounded blocking proof and durable work submitted by this node; active, active_peak, and available are sampled independently; excludes the writer verification gate",
                "AGGREGATE_WORK_POOL_SCOPE")
        require(all(type(work_pool[name]) is int and 0 <= work_pool[name] < 2**64
                    for name in work_counters)
                and work_pool["limit"] > 0
                and work_pool["active"] <= work_pool["limit"]
                and work_pool["active_peak"] <= work_pool["limit"]
                and work_pool["available"] <= work_pool["limit"],
                "AGGREGATE_WORK_POOL_BOUND")
        storage = metrics["storage"]
        require(type(storage) is dict and set(storage) == set(STORAGE_FIELDS), "AGGREGATE_STORAGE_KEYS")
        context = storage["context"]
        require(type(context) is dict and set(context) == set(STORAGE_CONTEXT_FIELDS),
                "AGGREGATE_STORAGE_CONTEXT_KEYS")
        require(self.canonical_hex(context["run_id"], 32)
                and type(context["mode"]) is str and context["mode"] in {"cec", "bft-control"}
                and all(self.canonical_hex(context[name], 64)
                        for name in ["network_id_hex", "config_hash_hex", "profile_id_hex"])
                and type(context["transport_peer_id"]) is str
                and 32 <= len(context["transport_peer_id"]) <= 96
                and all(character in "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
                        for character in context["transport_peer_id"])
                and self.canonical_hex(context["native_engine_node_id"], 40),
                "AGGREGATE_STORAGE_CONTEXT")
        require(storage["schema_version"] == "cec-storage-metrics-v1"
                and type(storage["statistics_available"]) is bool
                and storage["counter_units"] == STORAGE_COUNTER_UNITS
                and storage["column_family_gauge_units"] == STORAGE_CF_UNITS,
                "AGGREGATE_STORAGE_SCHEMA")
        epoch = storage["db_open_epoch_hex"]
        started = self.metric_decimal(storage["sample_started_ns"])
        finished = self.metric_decimal(storage["sample_finished_ns"])
        require(self.canonical_hex(epoch, 32) and started <= finished, "AGGREGATE_STORAGE_BRACKET")
        require(type(storage["counters"]) is dict
                and set(storage["counters"]) == set(STORAGE_COUNTER_UNITS), "AGGREGATE_STORAGE_COUNTER_KEYS")
        counter_values = [self.storage_metric(value, {"STATISTICS_DISABLED"})
                          for value in storage["counters"].values()]
        require((all(value is not None for value in counter_values) if storage["statistics_available"]
                 else all(value is None for value in counter_values)),
                "AGGREGATE_STORAGE_STATISTICS")
        require(type(storage["db_gauges"]) is dict
                and set(storage["db_gauges"]) == {"running_compactions", "running_flushes"},
                "AGGREGATE_STORAGE_GAUGE_KEYS")
        for value in storage["db_gauges"].values():
            self.storage_metric(value, {"UNSUPPORTED_PROPERTY", "PROPERTY_READ_FAILED"})
        families = storage["column_families"]
        require(type(families) is list and len(families) == len(STORAGE_CF_NAMES),
                "AGGREGATE_STORAGE_CF_COUNT")
        for family, expected in zip(families, STORAGE_CF_NAMES):
            require(type(family) is dict and set(family) == {"name", *STORAGE_CF_UNITS}
                    and family["name"] == expected, "AGGREGATE_STORAGE_CF_KEYS")
            for name in STORAGE_CF_UNITS:
                reasons = {"UNSUPPORTED_PROPERTY", "PROPERTY_READ_FAILED", "MISSING_COLUMN_FAMILY"}
                if name in {"compaction_pending", "mem_table_flush_pending"}:
                    reasons.add("INVALID_PROPERTY_VALUE")
                value = self.storage_metric(family[name], reasons)
                if name in {"compaction_pending", "mem_table_flush_pending"} and value is not None:
                    require(value <= 1, "AGGREGATE_STORAGE_FLAG")
        self.diagnostics_shape(metrics["diagnostics"], context, epoch)

    @staticmethod
    def canonical_hex(value, length):
        return (type(value) is str and len(value) == length
                and all(character in "0123456789abcdef" for character in value))

    @staticmethod
    def metric_decimal(value):
        require(type(value) is str and len(value) <= 20 and value.isascii() and value.isdecimal()
                and (value == "0" or not value.startswith("0")), "AGGREGATE_DECIMAL")
        parsed = int(value)
        require(parsed < 2**64, "AGGREGATE_DECIMAL_BOUND")
        return parsed

    def storage_metric(self, value, reasons):
        require(type(value) is dict and set(value) == {"value", "unavailable_reason"},
                "AGGREGATE_STORAGE_METRIC_KEYS")
        if value["value"] is None:
            require(type(value["unavailable_reason"]) is str and value["unavailable_reason"] in reasons,
                    "AGGREGATE_STORAGE_UNAVAILABLE")
            return None
        require(value["unavailable_reason"] is None, "AGGREGATE_STORAGE_VALUE_REASON")
        return self.metric_decimal(value["value"])

    def diagnostics_shape(self, diagnostics, context, epoch):
        require(type(diagnostics) is dict and diagnostics.get("schema_version") == "cec-node-diagnostics-v1"
                and type(diagnostics.get("available")) is bool, "AGGREGATE_DIAGNOSTICS_SCHEMA")
        expected = (set(DIAGNOSTIC_FIELDS) if diagnostics["available"]
                    else {"schema_version", "available", "context", "db_open_epoch_hex", "unavailable_reason"})
        require(set(diagnostics) == expected, "AGGREGATE_DIAGNOSTICS_KEYS")
        require(diagnostics["context"] == context and diagnostics["db_open_epoch_hex"] == epoch,
                "AGGREGATE_DIAGNOSTICS_CONTEXT")
        if not diagnostics["available"]:
            require(diagnostics["unavailable_reason"] == "LOCK_POISONED", "AGGREGATE_DIAGNOSTICS_UNAVAILABLE")
            return
        last = self.metric_decimal(diagnostics["last_sequence"])
        evicted = self.metric_decimal(diagnostics["evicted"])
        self.metric_decimal(diagnostics["lock_losses"])
        events = diagnostics["events"]
        require(type(diagnostics["capacity"]) is int and diagnostics["capacity"] == 128
                and type(diagnostics["sequence_exhausted"]) is bool
                and (not diagnostics["sequence_exhausted"] or last == 2**64 - 1)
                and type(events) is list and len(events) == min(last, 128)
                and evicted == max(0, last - 128), "AGGREGATE_DIAGNOSTICS_CENSUS")
        require(all(type(diagnostics[name]) is str and diagnostics[name]
                    for name in ["scope", "admission_scope", "outcome_scope", "vote_scope", "attempt_scope"]),
                "AGGREGATE_DIAGNOSTICS_SCOPE")
        previous_elapsed = 0
        for index, event in enumerate(events):
            require(type(event) is dict and set(event) == set(DIAGNOSTIC_EVENT_FIELDS),
                    "AGGREGATE_DIAGNOSTIC_EVENT_KEYS")
            sequence, elapsed = self.metric_decimal(event["sequence"]), self.metric_decimal(event["elapsed_ns"])
            require(sequence == last - len(events) + index + 1 and elapsed >= previous_elapsed,
                    "AGGREGATE_DIAGNOSTIC_EVENT_ORDER")
            previous_elapsed = elapsed
            require(event["tx_id_hex"] is None or self.canonical_hex(event["tx_id_hex"], 64),
                    "AGGREGATE_DIAGNOSTIC_TX_ID")
            require(all(type(event[name]) is str and event[name]
                        for name in ["stage", "origin", "outcome"])
                    and (event["code"] is None or type(event["code"]) is str and event["code"])
                    and all(event[name] is None or type(event[name]) is int and 0 <= event[name] <= maximum
                            for name, maximum in [("attempt", 2), ("peer_index", 3),
                                                  ("verified_votes", 4), ("quorum", 4)]),
                    "AGGREGATE_DIAGNOSTIC_EVENT_VALUE")

    def full_history(self):
        directory = self.directory / "api-history"
        self.lab.new_directory(directory)
        health = self.request(0, "FULL_HISTORY_HEAD", "get_health")
        target, next_height, size, last_metadata = health["height"], 1, 0, None
        require(self.height <= target <= MAX_HEIGHT, "API_HISTORY_HEIGHT_BOUND")
        while next_height <= target:
            limit = min(16, target - next_height + 1)
            page = self.request(0, f"PAGE_{next_height}", "stream_checkpoints",
                                from_height=next_height, limit=limit)
            require(type(page.tip_height) is int and page.tip_height >= target
                    and 0 < len(page.checkpoints) <= limit, "CHECKPOINT_PAGE_SHAPE")
            for checkpoint in page.checkpoints:
                block, commit = self.checkpoint_shape(checkpoint, next_height)
                last_metadata = checkpoint.replay
                size += len(block) + len(commit)
                require(size <= MAX_HISTORY_BYTES, "API_HISTORY_BYTE_BOUND")
                for label, raw in [("block", block), ("commit", commit)]:
                    self.lab.write_new(directory / f"{label}-{next_height}.json", raw)
                    if next_height <= self.height:
                        trusted = self.report / f"verified-history/v000/{label}-{next_height}.json"
                        old_raw = trusted.read_bytes()
                        current, previous = decode_json(raw)["result"], decode_json(old_raw)["result"]
                        if label == "block" or current == previous:
                            require(current == previous, "RETAINED_SIGNED_BLOCK_CHANGED")
                        else:
                            # Pinned CometBFT Commit (blocks.go152–160) serves
                            # SeenCommit at the tip, then the canonical commit
                            # carried by height+1. The quorum witness can gain
                            # a signature. Require exact block/header/commit
                            # identity and verify the new complete signature
                            # set through native replay below. Canonical-to-
                            # canonical changes remain a failure.
                            require(set(current) == set(previous) == {"signed_header", "canonical"}
                                    and previous["canonical"] is False and current["canonical"] is True,
                                    "UNEXPECTED_NATIVE_COMMIT_VARIANT")
                            old_header, new_header = previous["signed_header"], current["signed_header"]
                            require(set(old_header) == set(new_header) == {"header", "commit"}
                                    and old_header["header"] == new_header["header"], "RETAINED_SIGNED_HEADER_CHANGED")
                            old_commit, new_commit = old_header["commit"], new_header["commit"]
                            require(set(old_commit) == set(new_commit) == {"height", "round", "block_id", "signatures"}
                                    and all(old_commit[key] == new_commit[key] for key in ["height", "round", "block_id"]),
                                    "RETAINED_COMMIT_IDENTITY_CHANGED")
                            self.result.setdefault("native_commit_witness_transitions", []).append({
                                "height": next_height, "before_sha256": sha(old_raw), "after_sha256": sha(raw),
                                "from": "seen_commit", "to": "canonical_commit",
                                "signature_validation": "required by subsequent native full replay"})
                next_height += 1
            require(page.next_height == next_height, "CHECKPOINT_PAGE_ORDER")
        result = self.child("api_download_signed_native_replay", [self.run.binary("generator"), "__replay",
                            str(self.run.path), str(directory), str(target)])
        for field in ["issued_atomic", "burned_atomic", "spent_count", "tree_size", "root_hex"]:
            require(result[field] == self.source_state[field], "COMMITTED_PAYMENT_EFFECTS_CHANGED")
        require(result["status"] == "VERIFIED_SIGNED_FULL_REPLAY" and result["height"] == target,
                "API_HISTORY_NATIVE_VERIFICATION")
        require(last_metadata.state_hash.hex() == result["state_hash_hex"] and last_metadata.root.hex() == result["root_hex"]
                and last_metadata.tree_size == result["tree_size"] and last_metadata.engine_block_hash.hex() == result["native_tip_hex"],
                "API_METADATA_MATCHES_INDEPENDENT_REPLAY")
        self.result["final_replay"] = result
        self.checked("PAGED_HISTORY_NATIVE_VERIFIED_NO_NEW_PAYMENT_EFFECTS", True, heights=target)

    def matrix(self):
        before, before_metrics = [], []
        tokens = []
        for index in range(4):
            token_file = self.run.path / "validators" / self.run.manifest["validators"][index]["operator_id"] / "metrics-token"
            token = regular(token_file, self.run.path, private=True, maximum=64).read_text()
            require(len(token) == 64 and all(c in "0123456789abcdef" for c in token), "PRIVATE_TOKEN_FORMAT")
            raw = token.encode()
            self.tokens.extend([raw, raw.hex().encode(), base64.b64encode(raw)])
            tokens.append(token)
        for index, token in enumerate(tokens):
            network = self.request(index, f"GET_NETWORK_{index}", "get_network")
            self.checked(f"NETWORK_IDENTITY_{index}",
                         set(network) == {"network_descriptor_b64", "crypto_profile_b64", "network_id_hex",
                                          "config_hash_hex", "profile_id_hex", "genesis_hash_hex",
                                          "engine_genesis_sha256_hex", "mode"}
                         and canonical_b64(network["network_descriptor_b64"], 1024 * 1024) == self.descriptor
                         and canonical_b64(network["crypto_profile_b64"], 1024 * 1024) == self.profile
                         and network["network_id_hex"] == self.generated["network_id_hex"]
                         and network["genesis_hash_hex"] == self.generated["genesis_hash_hex"]
                         and network["config_hash_hex"] == self.run.manifest["config_hash_hex"]
                         and network["profile_id_hex"] == self.run.manifest["profile_id_hex"]
                         and network["engine_genesis_sha256_hex"] == self.run.manifest["engine_genesis_sha256"]
                         and network["mode"] == "cec")
            health = self.request(index, f"GET_HEALTH_{index}", "get_health")
            hashes = health["version_hashes"]
            saved = self.saved_status["nodes"][index]
            require(saved["operator_id"] == self.run.manifest["validators"][index]["operator_id"], "SAVED_STATUS_NODE_ORDER")
            expected_hashes = saved["health"]["version_hashes"]
            expected_hashes["cargo_lock_sha256"] = digest(self.report / "profile/Cargo.lock")
            expected_hashes["crypto_lock_sha256"] = digest(self.report / "profile/crypto-lock.json")
            expected_hashes["crypto_profile_sha256"] = sha(self.profile)
            self.checked(f"HEALTH_PROVENANCE_{index}", health["ready"] and not health["signing_halted"]
                         and set(health) == set(saved["health"])
                         and health["backlog"] == 0 and health["reserve_count"] <= health["reserve_budget"]
                         and health["reserve_count"] == saved["health"]["reserve_count"]
                         and hashes == expected_hashes and health["version"] == hashes["version"]
                         and hashes["node_binary_sha256"] == self.run.manifest["binaries"]["node"]["sha256"]
                         and health["config_hash_hex"] == self.run.manifest["config_hash_hex"]
                         and health["profile_id_hex"] == self.run.manifest["profile_id_hex"]
                         and isinstance(health["disk"], dict) and health["disk"]["status"] == "AVAILABLE"
                         and 0 <= health["disk"]["available_bytes"] <= health["disk"]["free_bytes"] <= health["disk"]["total_bytes"]
                         and health["minimum_free_disk_bytes"] == saved["health"]["minimum_free_disk_bytes"])
            before.append(health)
            metrics = self.request(index, f"AUTHENTICATED_METRICS_{index}", "get_metrics", token=token)
            self.metrics_shape(metrics)
            before_metrics.append(metrics)
            self.request(index, f"UNAUTHENTICATED_METRICS_{index}", "get_metrics", expected_error="LOCAL_AUTH_REQUIRED")
            wrong = "0" * 64 if token != "0" * 64 else "1" * 64
            self.request(index, f"WRONG_TOKEN_METRICS_{index}", "get_metrics", token=wrong,
                         expected_error="LOCAL_AUTH_REQUIRED")
        self.result["before_health"] = before
        artifacts_before = self.artifact_snapshot("BEFORE")
        require(any(key.endswith(":publish_vote") and value is not None
                    for key, value in artifacts_before.items()), "AT_LEAST_ONE_LOCAL_PUBLISH_VOTE_REQUIRED")
        for index in range(4):
            for ident, known in sorted(self.payments.items()):
                status = self.request(index, f"COMMITTED_STATUS_{index}_{ident[:12]}", "get_payment_status", tx_id_hex=ident)
                self.checked(f"STATUS_PUBLIC_EVIDENCE_{index}_{ident[:12]}",
                             set(status) == {"status", "tx_id_hex", "checkpoint_height", "receipt_b64", "last_error"}
                             and status["status"] == "CHECKPOINTED" and status["tx_id_hex"] == ident
                             and status["checkpoint_height"] == known["height"] and status["last_error"] is None
                             and sha(canonical_b64(status["receipt_b64"], self.max_frame)) == artifacts_before[f"{index}:{ident}:receipt"])
        ident = sorted(self.payments)[0]
        payment = self.payments[ident]["payment"]
        submitted = self.request(0, "EXACT_COMMITTED_RESUBMISSION", "submit_payment",
                                 payment_b64=base64.b64encode(payment).decode())
        self.checked("COMMITTED_RETRY_RETURNS_KNOWN_HEIGHT", submitted["status"] == "CHECKPOINTED"
                     and submitted["tx_id_hex"] == ident
                     and submitted["checkpoint_height"] == self.payments[ident]["height"]
                     and sha(canonical_b64(submitted["receipt_b64"], self.max_frame)) == artifacts_before[f"0:{ident}:receipt"])
        self.request(0, "DRY_RUN_COMMITTED_NATIVE_VALID_PAYMENT", "dry_run",
                     payment_b64=base64.b64encode(payment).decode(), expected_error="ALREADY_CHECKPOINTED")
        # One fixed byte mutation per named native/header field. No search,
        # random corpus, traffic amplification or alternative acceptance rule.
        for label, offset, code in [("NETWORK", 2, "WRONG_NETWORK"), ("PROFILE", 66, "WRONG_PROFILE"),
                                     ("EPOCH", 98, "WRONG_EPOCH"), ("PROOF", 1801, "INVALID_AUTHORIZATION")]:
            changed = bytearray(payment)
            changed[offset] ^= 1
            raw = base64.b64encode(changed).decode()
            self.request(0, "FIXED_" + label + "_REJECTION", "submit_payment", payment_b64=raw, expected_error=code)
            unknown = self.request(0, "FIXED_" + label + "_STATUS", "get_payment_status", tx_id_hex=tx_id(changed))
            self.checked("FIXED_" + label + "_NOT_RETAINED", unknown == {"tx_id_hex": tx_id(changed),
                         "status": "UNKNOWN", "receipt_b64": None, "checkpoint_height": None, "last_error": None})
        changed = bytearray(payment)
        changed[1801] ^= 1
        self.request(0, "DRY_RUN_INVALID_PROOF_NO_RESERVATION", "dry_run",
                     payment_b64=base64.b64encode(changed).decode(), expected_error="INVALID_AUTHORIZATION")
        malformed = [
            ("UNKNOWN_OPERATION", b'{"operation":"unused_matrix_operation"}'),
            ("UNKNOWN_FIELD", b'{"operation":"get_network","extra":true}'),
            ("DUPLICATE_OPERATION", b'{"operation":"get_network","operation":"get_health"}'),
            ("EMPTY_BODY", b""),
            ("INVALID_BASE64", b'{"operation":"submit_payment","payment_b64":"AB=="}'),
            ("PAYMENT_OVER_LIMIT", encoded({"operation": "submit_payment", "payment_b64": base64.b64encode(bytes(self.max_payment + 1)).decode()})),
            ("BODY_ONE_BYTE_OVER_LIMIT", b" " * (2 * self.max_frame + 1025)),
        ]
        for name, body in malformed:
            reply = self.raw_request(0, name, body)
            self.checked(name, not reply["ok"] and reply["code"] == "MALFORMED")
        for operation, parameters in [
                ("submit_payment", {"payment_b64": base64.b64encode(payment).decode()}),
                ("dry_run", {"payment_b64": base64.b64encode(payment).decode()}),
                ("get_payment_status", {"tx_id_hex": ident}),
                ("get_artifact", {"tx_id_hex": ident, "kind": "payment"}),
                ("get_checkpoint", {"height": self.height}),
                ("stream_checkpoints", {"from_height": 1, "limit": 1}),
                ("get_health", {}), ("get_metrics", {})]:
            self.malformed_envelope_request(0, "UNKNOWN_FIELD_" + operation,
                encoded({"operation":operation, **parameters, "extra":True}))
        self.request(0, "BAD_ARTIFACT_KIND", "get_artifact", tx_id_hex=ident, kind="unused_kind", expected_error="MALFORMED")
        self.request(0, "MALFORMED_ID", "get_payment_status", tx_id_hex="0" * 63, expected_error="MALFORMED")
        for start, limit in [(0, 1), (1, 0), (1, 17)]:
            self.request(0, f"PAGE_BOUND_{start}_{limit}", "stream_checkpoints",
                         from_height=start, limit=limit, expected_error="MALFORMED")
        self.request(0, "CHECKPOINT_ZERO", "get_checkpoint", height=0, expected_error="NOT_FOUND")
        self.request(0, "CHECKPOINT_BEYOND_DECLARED_HISTORY", "get_checkpoint", height=MAX_HEIGHT + 1, expected_error="NOT_FOUND")
        checkpoint = self.request(0, "GET_COMPLETE_CHECKPOINT", "get_checkpoint", height=self.height)
        self.checkpoint_shape(checkpoint, self.height)
        self.full_history()
        # Read the same artifacts again: signing bytes/variants must be immutable.
        artifacts_after = self.artifact_snapshot("AFTER")
        self.checked("EXACT_RETAINED_ARTIFACTS_UNCHANGED", artifacts_after == artifacts_before)
        after = [self.request(i, f"FINAL_HEALTH_{i}", "get_health") for i in range(4)]
        for index, (first, last) in enumerate(zip(before, after)):
            self.checked(f"NO_NEW_RESERVATION_OR_SIGNING_HALT_{index}",
                         first["reserve_count"] == last["reserve_count"]
                         and first["reserve_budget"] == last["reserve_budget"]
                         and not last["signing_halted"] and last["backlog"] == 0)
        self.result["after_health"] = after
        after_metrics = []
        for index, token in enumerate(tokens):
            metrics = self.request(index, f"FINAL_AUTHENTICATED_METRICS_{index}", "get_metrics", token=token)
            self.metrics_shape(metrics)
            first = before_metrics[index]
            self.checked(f"NO_NEW_COLLECTOR_OR_VOTE_METRICS_{index}",
                         all(metrics[key] == first[key] for key in ["submitted", "collector_completed", "collector_unresolved"])
                         and all(metrics[key]["samples"] == first[key]["samples"] for key in ["reserve", "publish", "collector"])
                         and metrics["rejected"] >= first["rejected"] + 2)
            after_metrics.append(metrics)
        self.result["before_metrics"], self.result["after_metrics"] = before_metrics, after_metrics
        self.result["artifact_snapshot_sha256"] = sha(encoded(artifacts_before))
        self.result["available_artifacts"] = sum(row["artifact_hex"] is not None for row in self.artifacts)
        self.write("artifact-verification-input.json", {
            "schema": "cec-api-artifact-verification-v0",
            "history_directory": str(self.report / "verified-history/v000"), "history_height": self.height,
            "artifacts": self.artifacts,
        })
        require(digest(self.verifier) == self.verifier_sha, "VERIFIER_CHANGED")
        verified = self.child("production_artifact_verification", [str(self.verifier), "--run", str(self.run.path),
                              "--input", str(self.directory / "artifact-verification-input.json")])
        self.checked("RETURNED_ARTIFACTS_PRODUCTION_CRYPTO_VERIFIED", verified.get("status") == "PASS"
                     and verified.get("verified_artifacts") == self.result["available_artifacts"]
                     and verified.get("job_sha256") == digest(self.directory / "artifact-verification-input.json")
                     and verified.get("history_height") == self.source_state["height"]
                     and verified.get("history_state_hash_hex") == self.source_state["state_hash_hex"]
                     and verified.get("native_tip_hex") == self.source_state["native_tip_hex"])
        self.result["native_artifact_verifier"] = verified

    def execute(self):
        self.prepare()
        with self.run.lock():
            require(all(not self.run.check_process(p) for p in self.run.processes()), "RUN_MUST_START_STOPPED")
        try:
            self.started_owned = True
            status = self.run.start()
            self.checked("OWNED_FROZEN_RUN_READY", status["ready"])
            with self.run.lock():
                self.matrix()
            require(all(h["height"] <= MAX_HEIGHT for h in self.result["after_health"]), "FINAL_VERIFY_HEIGHT_BOUND")
            verified = self.run.verify()
            self.checked("ALL_FOUR_FINAL_SIGNED_REPLAYS", verified["status"] == "PASS" and verified["validators"] == 4)
            for field in ["issued_atomic", "burned_atomic", "spent_count", "tree_size", "root_hex"]:
                require(verified["verified"][field] == self.source_state[field], "FINAL_ALL_NODE_PAYMENT_EFFECTS_CHANGED")
            self.result["all_nodes_verified"] = verified
        finally:
            pending_failure = sys.exc_info()[0] is not None
            signal.setitimer(signal.ITIMER_REAL, 0)
            if self.started_owned:
                try:
                    stopped = self.run.stop()
                    self.checked("OWNED_PROCESSES_STOPPED_HISTORY_RETAINED", stopped["status"] == "STOPPED"
                                 and all(not self.run.check_process(p) for p in self.run.processes()))
                    self.result["sanitized_run_report"] = self.lab.report(self.run, None)
                except Exception as error:
                    self.result["cleanup_failure"] = type(error).__name__
                    if not pending_failure:
                        raise MatrixError("OWNED_RUN_CLEANUP_OR_REPORT_FAILED") from None

    def finish(self, failure):
        self.result.update(status="FAIL" if failure else "PASS", error=failure,
                           request_count=self.request_count, duration_ns=time.monotonic_ns() - self.started)
        self.write("result.json", self.result)
        return {"status": self.result["status"], "checks_passed": len(self.checks),
                "requests": self.request_count, "evidence": str(self.directory / "result.json"), "error": failure}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--public-report", required=True, type=Path)
    parser.add_argument("--native-verifier", required=True, type=Path)
    parser.add_argument("--native-verifier-sha256", required=True)
    parser.add_argument("--execute", action="store_true", required=True,
                        help="Run the declared finite matrix after the coordinator releases resources")
    args = parser.parse_args()
    os.umask(0o077)
    def deadline(_number, _frame):
        raise MatrixError("MATRIX_DEADLINE_OR_TERMINATED")
    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGTERM, deadline)
    matrix, failure = None, None
    try:
        root = Path(__file__).resolve().parents[1]
        path = args.run_dir.absolute()
        lab, run = load_driver(root, path)
        report = args.public_report.absolute()
        require(report == report.resolve(strict=True)
                and report.is_relative_to((root.parent / "cec-support/evidence/lab").resolve(strict=True)),
                "SANITIZED_REPORT_BOUNDARY")
        verifier = args.native_verifier.absolute()
        regular(verifier, root, private=True, maximum=1024 * 1024 * 1024)
        require(verifier.is_relative_to(root / ".local") and digest(verifier) == id_text(args.native_verifier_sha256),
                "FROZEN_NATIVE_VERIFIER_REQUIRED")
        matrix = Matrix(lab, run, report, verifier, args.native_verifier_sha256)
        signal.setitimer(signal.ITIMER_REAL, RUN_SECONDS)
        matrix.execute()
    except (Exception, KeyboardInterrupt) as error:
        # Public fixed code only; never dump HTTP headers, token, wallet state,
        # child stderr or untrusted exception representation.
        failure = str(error) if isinstance(error, MatrixError) else type(error).__name__
    result = matrix.finish(failure) if matrix else {"status": "FAIL", "error": failure}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
