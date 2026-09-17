#!/usr/bin/env python3
"""Fresh n4 Ironwood local-pending backup, exact retry and guarded seed recovery.

The caller supplies one reviewed, freshly initialized run and exact build pins.
One synchronous controller-owned listener forwards genuine public preflight and
history reads but refuses the first submission before it reaches any validator.
The restored wallet retries directly to a real collector. This proves durable
local uncertainty, not an actual remote partial reservation or an unlock rule.
All wallet values, backup hashes and captured transaction bytes remain private.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import time
import types

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[3]))).resolve()
SUPPORT = ROOT.parent / "cec-support"
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
sys.dont_write_bytecode = True
SELF = "crates/cec-lab/tests/ironwood_pending_restore.py"
VERTICAL = "crates/cec-lab/tests/ironwood_vertical_smoke.py"
SOURCE_PATHS = {
    SELF, VERTICAL, "crates/cec-lab/tests/native_history_faults.py",
    "crates/cec-lab/tests/mode_replay.py", "scripts/cec-ram-only.py", "scripts/cec-lab",
    "scripts/cec-scenarios.py", "crates/cec-wallet/src/cli.rs", "crates/cec-wallet/src/lib.rs",
    "crates/cec-wallet/src/secret_store.rs", "crates/cec-wallet/src/bin/wallet.rs",
    "crates/cec-abci/src/observer.rs", "crates/cec-abci/src/native.rs",
    "crates/cec-abci/src/genesis.rs", "crates/cec-api/src/lib.rs", "crates/cec-api/src/http.rs",
}
INPUT_FIELDS = {"schema", "run", "run_id", "manifest_sha256", "sentinel_sha256", "config_hash_hex",
                "profile_identity", "source_sha256", "binary_sha256", "candidate_lock_sha256",
                "plan_sha256", "evidence_directory", "unit", "build_record"}
BALANCES = {"SPENDABLE", "FINAL_NOT_YET_SPENDABLE", "PENDING", "GUARDED_SEED_RECOVERY"}
WORK_SECONDS, CLEANUP_SECONDS = 535, 50
MAX_HEIGHT, MAX_COMMANDS, MAX_OUTPUT = 64, 40, 65536
MAX_PRIVATE_FILE, MAX_READ, MAX_COPY = 65 * 1024**2, 4 * 1024**3, 512 * 1024**2
MAX_WALLET_IMAGE = 1024**3
MAX_HEADER, MAX_HTTP_BODY, MAX_PAYMENT = 8192, 2 * 1024**2, 10000
STAGES = [("verified_fresh_genesis", 90), ("initial_native_start", 195),
          ("pending_restore_exact_retry_and_respend", 300), ("four_independent_signed_replays", 120),
          ("normal_owned_stop", 45), ("ordinary_retained_history_restart", 195),
          ("new_checkpoint_after_restart", 60), ("four_post_restart_signed_replays", 120),
          ("final_owned_stop", 45), ("immutable_identity_and_retained_history", 30)]
READ_BYTES = 0
V = None


class Failure(Exception):
    pass


class Transient(Exception):
    pass


def need(condition, code):
    if not condition:
        raise Failure(code)


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Failure("NONFINITE_JSON")))


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def hex_id(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_mode, info.st_uid, info.st_nlink)


def private_dir(path):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_CANONICAL_DIRECTORY")


def open_file(path, maximum, private=False):
    need(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_NOFOLLOW_FILE")
    parent, fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY), None
    try:
        for part in path.parts[1:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = following
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 <= info.st_size <= maximum,
             "REGULAR_FILE_BOUND")
        if private:
            need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_FILE_REQUIRED")
        return fd, info
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    finally:
        os.close(parent)


def read_file(path, maximum, clock, private=False):
    global READ_BYTES
    fd, before = open_file(path, maximum, private)
    raw = bytearray()
    try:
        need(before.st_size <= MAX_READ - READ_BYTES, "TOTAL_READ_BOUND")
        while len(raw) <= before.st_size:
            clock()
            chunk = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
            if not chunk:
                break
            READ_BYTES += len(chunk)
            raw.extend(chunk)
            need(len(raw) <= before.st_size and READ_BYTES <= MAX_READ, "FILE_GREW_OR_READ_BOUND")
        need(len(raw) == before.st_size and metadata(before) == metadata(os.fstat(fd)) == metadata(path.lstat()),
             "FILE_CHANGED_DURING_READ")
        return bytes(raw)
    finally:
        os.close(fd)


def load_source(name, path, raw):
    module = types.ModuleType(name)
    module.__file__, module.__package__ = str(path), ""
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def remaining(until, clock):
    clock()
    left = until - time.monotonic()
    need(left > 0, "EXCHANGE_OR_COMMAND_DEADLINE")
    return left


def receive_http(stream, until, clock, body_limit):
    """Exact bounded Content-Length framing for the pinned native HTTP paths."""
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        stream.settimeout(remaining(until, clock))
        chunk = stream.recv(min(1024, MAX_HEADER + 4 - len(raw)))
        need(chunk, "HTTP_HEADER_EOF")
        raw.extend(chunk)
        need(len(raw) <= MAX_HEADER + 4, "HTTP_HEADER_BOUND")
    head, initial = bytes(raw).split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    fields = {}
    for line in lines[1:]:
        key, separator, value = line.partition(b":")
        key, value = key.lower(), value.strip()
        need(separator and re.fullmatch(b"[a-z0-9-]+", key) and key not in fields,
             "HTTP_HEADER_FIELD")
        fields[key] = value
    count = fields.get(b"content-length", b"")
    need(b"transfer-encoding" not in fields and re.fullmatch(b"0|[1-9][0-9]{0,8}", count)
         and 0 < int(count) <= body_limit and len(initial) <= int(count), "HTTP_BODY_FRAME")
    body = bytearray(initial)
    while len(body) < int(count):
        stream.settimeout(remaining(until, clock))
        chunk = stream.recv(min(65536, int(count) - len(body)))
        need(chunk, "HTTP_BODY_EOF")
        body.extend(chunk)
    remaining(until, clock)
    return lines[0], fields, bytes(body)


def actual_request(address, payload, clock, until=None):
    host, encoded_port = address.rsplit(":", 1)
    need(host == "127.0.0.1" and encoded_port.isdecimal() and 0 < int(encoded_port) < 65536,
         "PINNED_LOOPBACK_UPSTREAM")
    until = min(time.monotonic() + 5, until if until is not None else time.monotonic() + clock())
    body = encode(payload)
    need(len(body) <= 32768, "HTTP_REQUEST_BOUND")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        stream.settimeout(remaining(until, clock))
        stream.connect((host, int(encoded_port)))
        wire = (f"POST /v0 HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
        stream.settimeout(remaining(until, clock))
        stream.sendall(wire)
        status_line, _, raw = receive_http(stream, until, clock, MAX_HTTP_BODY)
    need(status_line.split(b" ", 2)[:2] == [b"HTTP/1.1", b"200"], "UPSTREAM_HTTP_STATUS")
    value = parse(raw)
    need(type(value) is dict and set(value) == {"ok", "code", "data"}, "UPSTREAM_API_SCHEMA")
    if value["ok"] is False and value["data"] is None and value["code"] in {
            "BUSY", "NOT_READY", "UNAVAILABLE", "NOT_FOUND"}:
        raise Transient("BOUNDED_UPSTREAM_NOT_AVAILABLE")
    need(value["ok"] is True and value["code"] is None and type(value["data"]) is dict,
         "UPSTREAM_API_RESPONSE")
    remaining(until, clock)
    return value["data"]


class FirstSubmissionGate:
    """One parent-owned listener; no worker thread, daemon or injected payment."""
    def __init__(self, scenario):
        self.scenario = scenario
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind(("127.0.0.1", 0))
            self.listener.listen(1)
            self.listener.setblocking(False)
            self.address = "127.0.0.1:" + str(self.listener.getsockname()[1])
            self.identity = metadata(os.fstat(self.listener.fileno()))
        except BaseException:
            self.listener.close()
            raise
        self.requests, self.response_bytes, self.network_seen = 0, 0, False
        self.height, self.next_height, self.captured = None, 1, None
        self.forwarded_submissions = 0

    def close(self):
        self.listener.close()

    def poll(self, command_until):
        scenario = self.scenario
        clock = scenario.budget.remaining
        need(metadata(os.fstat(self.listener.fileno())) == self.identity
             and self.listener.getsockname() == ("127.0.0.1", int(self.address.split(":")[1])),
             "OWNED_LISTENER_IDENTITY")
        ready, _, _ = select.select([self.listener], [], [], min(0.04, remaining(command_until, clock)))
        if not ready:
            return
        with self.listener.accept()[0] as stream:
            need(stream.getpeername()[0] == "127.0.0.1", "LOOPBACK_WALLET_PEER")
            until = min(command_until, time.monotonic() + 5)
            line, headers, raw = receive_http(stream, until, clock, 32768)
            need(line == b"POST /v0 HTTP/1.1" and headers.get(b"host") == self.address.encode()
                 and headers.get(b"content-type") == b"application/json"
                 and b"authorization" not in headers, "WALLET_NATIVE_HTTP_REQUEST")
            request = parse(raw)
            need(type(request) is dict and type(request.get("operation")) is str, "GATE_REQUEST_SCHEMA")
            self.requests += 1
            need(self.requests <= MAX_HEIGHT + 2 and self.captured is None, "ONE_SUBMISSION_GATE_BOUND")
            operation = request["operation"]
            if operation == "get_network":
                need(set(request) == {"operation"} and not self.network_seen and self.requests == 1,
                     "GATE_SINGLE_NATIVE_NETWORK_PREFLIGHT")
                data = scenario.request(0, operation, until=until)
                scenario.check_network(data)
                self.network_seen = True
                response = {"ok": True, "code": None, "data": data}
            elif operation == "stream_checkpoints":
                need(self.network_seen and set(request) == {"operation", "from_height", "limit"}
                     and type(request["from_height"]) is int and request["from_height"] == self.next_height
                     and type(request["limit"]) is int and request["limit"] == 1, "GATE_ORDERED_NATIVE_HISTORY")
                data = scenario.request(0, operation, until=until, from_height=self.next_height, limit=1)
                tip = data.get("tip_height")
                need(type(tip) is int and 1 <= tip <= MAX_HEIGHT, "GATE_SIGNED_HISTORY_REQUIRED")
                if self.height is None:
                    self.height = tip
                need(tip >= self.height and self.next_height <= self.height
                     and data.get("next_height") == self.next_height + 1
                     and type(data.get("checkpoints")) is list and len(data["checkpoints"]) == 1
                     and data["checkpoints"][0].get("height") == self.next_height, "GATE_COMPLETE_NATIVE_HISTORY")
                self.next_height += 1
                response = {"ok": True, "code": None, "data": data}
            elif operation == "submit_payment":
                need(set(request) == {"operation", "payment_b64"} and self.height is not None
                     and self.next_height == self.height + 1, "GATE_SUBMIT_AFTER_VERIFIED_HISTORY_INPUT")
                value = request["payment_b64"]
                need(type(value) is str and len(value) <= 4 * ((MAX_PAYMENT + 2) // 3), "PAYMENT_ENCODING_BOUND")
                payment = base64.b64decode(value, validate=True)
                need(0 < len(payment) <= MAX_PAYMENT and base64.b64encode(payment).decode() == value,
                     "CANONICAL_PAYMENT_ENCODING")
                scenario.write(scenario.private / "first-payment.bin", payment)
                self.captured = payment
                # No call to request/actual_request exists on this branch.
                response = {"ok": False, "code": "UNAVAILABLE", "data": None}
            else:
                raise Failure("GATE_OPERATION_NOT_ALLOWLISTED")
            output = encode(response)
            self.response_bytes += len(output)
            need(len(output) <= MAX_HTTP_BODY and self.response_bytes <= 64 * 1024**2,
                 "GATE_RESPONSE_BOUND")
            stream.settimeout(remaining(until, clock))
            stream.sendall((f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(output)}\r\n"
                            "Connection: close\r\n\r\n").encode() + output)
            remaining(until, clock)


class WalletCommands:
    def __init__(self, scenario):
        global READ_BYTES
        self.scenario, self.children, self.rows = scenario, [], []
        path = Path(scenario.run.binary("wallet"))
        self.image, info = open_file(path, MAX_WALLET_IMAGE, True)
        self.path, self.image_identity = path, metadata(info)
        try:
            need(stat.S_IMODE(info.st_mode) == 0o500, "FROZEN_PRIVATE_WALLET_IMAGE")
            need(info.st_size <= MAX_READ - READ_BYTES, "TOTAL_READ_BOUND")
            hashed, count = hashlib.sha256(), 0
            while count <= info.st_size:
                scenario.budget.remaining()
                block = os.read(self.image, min(65536, info.st_size + 1 - count))
                if not block:
                    break
                count += len(block)
                READ_BYTES += len(block)
                need(count <= info.st_size and READ_BYTES <= MAX_READ, "FILE_GREW_OR_READ_BOUND")
                hashed.update(block)
            scenario.budget.remaining()
            need(count == info.st_size and hashed.hexdigest() == scenario.run.manifest["binaries"]["wallet"]["sha256"]
                 and metadata(os.fstat(self.image)) == self.image_identity == metadata(path.lstat()), "WALLET_BINARY_PIN")
        except BaseException:
            os.close(self.image)
            raise

    def members(self, leader):
        ids = V.read_small_kernel(self.scenario.group / "cgroup.procs", 65536).split()
        need(len(ids) <= 256, "UNIT_TASK_BOUND")
        result = []
        for pid in ids:
            try:
                fields = V.read_small_kernel(Path(f"/proc/{pid}/stat")).rsplit(")", 1)[1].split()
            except FileNotFoundError:
                continue
            if fields[2] == fields[3] == str(leader):
                result.append(int(pid))
        return result

    @staticmethod
    def finished(child):
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

    def call(self, label, argv, expected="ok", gate=None):
        clock = self.scenario.budget.remaining
        need(len(self.children) < MAX_COMMANDS and re.fullmatch("[a-z0-9-]{1,64}", label)
             and argv[0] in {"address", "scan", "status", "send", "retry", "receive", "export", "restore"}
             and expected in {"ok", "unavailable", "insufficient"}, "WALLET_COMMAND_BOUND")
        need(metadata(os.fstat(self.image)) == self.image_identity == metadata(self.path.lstat()), "HELD_WALLET_CHANGED")
        started = time.monotonic()
        until = min(started + 90, started + clock())
        output, errors = (self.scenario.private / (label + suffix) for suffix in [".stdout", ".stderr"])
        row = {"name": label, "pid": None, "start_ticks": None,
               "boot_id": V.read_small_kernel(Path("/proc/sys/kernel/random/boot_id")),
               "exit_code": None, "terminal": None}
        with output.open("xb") as stdout, errors.open("xb") as stderr:
            critical = {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
            need(len(os.listdir("/proc/self/task")) == 1, "SINGLE_THREADED_WALLET_CONTROLLER")
            previous = signal.pthread_sigmask(signal.SIG_BLOCK, critical)
            try:
                need(not previous.intersection(critical), "ORIGINAL_CRITICAL_SIGNALS_UNBLOCKED")
                child = subprocess.Popen([str(self.path), *map(str, argv)], executable=f"/proc/self/fd/{self.image}",
                    pass_fds=(self.image,), cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                    start_new_session=True, preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous),
                    env={**os.environ, "RAYON_NUM_THREADS": "1", "GOMAXPROCS": "1"})
                self.children.append((child, row))
                row["pid"] = child.pid
                self.rows.append(row)
                fields = V.read_small_kernel(Path(f"/proc/{child.pid}/stat")).rsplit(")", 1)[1].split()
                row["start_ticks"] = fields[19]
                need(fields[2] == fields[3] == str(child.pid), "OWNED_WALLET_SESSION")
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            while not self.finished(child):
                remaining(until, clock)
                need(output.stat().st_size <= MAX_OUTPUT and errors.stat().st_size <= MAX_OUTPUT,
                     "PRIVATE_WALLET_LOG_BOUND")
                if gate is None:
                    time.sleep(min(0.04, remaining(until, clock)))
                else:
                    gate.poll(until)
            remaining(until, clock)
            need(not [pid for pid in self.members(child.pid) if pid != child.pid], "WALLET_NATIVE_HELPER_REMAINS")
            row.update(exit_code=child.wait(timeout=min(1, remaining(until, clock))), terminal="OWNED_CHILD_REAPED")
        out = read_file(output, MAX_OUTPUT, clock, True)
        err = read_file(errors, MAX_OUTPUT, clock, True)
        if expected == "insufficient":
            need(row["exit_code"] == 1 and not out and err.strip() == b"INSUFFICIENT_SPENDABLE_NOTES",
                 "EXACT_LOCKED_OR_GUARDED_SPEND_REFUSAL")
            value = None
        else:
            need(row["exit_code"] == (1 if expected == "unavailable" else 0) and not err.strip(),
                 "WALLET_EXACT_NORMAL_EXIT")
            value = parse(out)
            need(type(value) is dict, "WALLET_JSON_OBJECT")
        remaining(until, clock)
        row["duration_seconds"] = time.monotonic() - started
        return value

    def cleanup(self):
        failures = []
        for child, row in reversed(self.children):
            try:
                if child.returncode is not None:
                    need(not self.members(child.pid), "REAPED_WALLET_GROUP_REMAINS")
                    continue
                if row["start_ticks"] is not None:
                    need(not V.identity_absent(row), "WALLET_CLEANUP_IDENTITY_CHANGED")
                for number, seconds in [(signal.SIGTERM, 3), (signal.SIGKILL, 2)]:
                    if self.finished(child) and not [p for p in self.members(child.pid) if p != child.pid]:
                        break
                    os.killpg(child.pid, number)
                    row["termination_signal"] = number
                    until = time.monotonic() + min(seconds, self.scenario.budget.cleanup_remaining())
                    while time.monotonic() < until:
                        if self.finished(child) and not [p for p in self.members(child.pid) if p != child.pid]:
                            break
                        time.sleep(0.04)
                need(not [p for p in self.members(child.pid) if p != child.pid], "WALLET_GROUP_CLEANUP_INCOMPLETE")
                row.update(exit_code=child.wait(timeout=min(1, self.scenario.budget.cleanup_remaining())),
                           terminal="OWNED_CHILD_REAPED_AFTER_FAILURE")
                if row["start_ticks"] is not None:
                    need(V.identity_absent(row), "WALLET_IDENTITY_STILL_PRESENT")
            except BaseException:
                failures.append("WALLET_OWNED_CLEANUP_INCOMPLETE")
        return failures


class Scenario:
    def __init__(self, experiment, group):
        self.experiment, self.run, self.budget = experiment, experiment.run, experiment.budget
        self.group, self.private = group, experiment.directory / "private"
        self.configs, self.checks, self.requests, self.copied = {}, [], 0, 0
        self.wallets, self.gate, self.original_lock, self.original_snapshot = None, None, None, None
        self.original_config = None
        self.request_until = None
        self.captured, self.height, self.first_tx = None, None, None
        self.api = [row["api_address"] for row in self.run.manifest["validators"]]
        for name, index in [("alice", 0), ("recipient", 1), ("bob", 2)]:
            value = parse(read_file(self.run.path / "wallet-configs" / (name + ".json"), 65536,
                                    self.budget.remaining, True))
            expected = {
                "schema": "cec-wallet-cli-v1", "wallet_dir": str(self.run.path / "wallets" / name),
                "keyring_dir": str(self.run.path / "keyrings" / name),
                "history_cache": str(self.run.path / "public-history" / name),
                "engine_genesis_file": str(self.run.path / "engine-genesis.json"),
                "expected_engine_sha256": self.run.manifest["engine_genesis_sha256"],
                "expected_config_hash": self.run.manifest["config_hash_hex"],
                "native_observer": self.run.binary("helper"),
                "proof_threads": 1,
            }
            for field, filename in [("crypto_profile", "crypto-profile.json"), ("crypto_lock", "crypto-lock.json"),
                                    ("verification_key", "verification-key.bin"), ("cargo_lock", "Cargo.lock")]:
                expected[field] = str(self.run.path / "profile" / filename)
            need(type(value) is dict and set(value) == set(expected) | {"api_address"}
                 and all(value[key] == wanted for key, wanted in expected.items())
                 and value["api_address"] in self.api, "WALLET_FRESH_RUN_CONFIG_JOIN")
            value["api_address"] = self.api[index]
            self.configs[name] = self.save_config(name, value)
            if name == "alice":
                self.original_config = dict(value)
        self.wallets = WalletCommands(self)

    def write(self, path, raw):
        need(path.is_relative_to(self.private) and len(raw) <= MAX_PRIVATE_FILE
             and len(raw) <= MAX_COPY - self.copied, "PRIVATE_NEW_FILE_BOUND")
        private_dir(path.parent)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        self.copied += len(raw)
        V.sync_directory(path.parent)

    def save_config(self, name, value):
        path = self.private / (name + "-config.json")
        self.write(path, encode(value))
        return path

    def checked(self, code, condition=True):
        need(condition and code not in self.checks and len(self.checks) < 64, code)
        self.checks.append(code)

    def wallet(self, name, command, *args, expected="ok", offline=None, config=None, gate=None):
        argv = [command, "--config", str(config if config is not None else self.configs[name]), *map(str, args)]
        if offline is not None:
            need(command in {"scan", "status"} and type(offline) is int and 1 <= offline <= MAX_HEIGHT,
                 "BOUNDED_OFFLINE_HISTORY")
            argv.extend(["--offline-height", str(offline)])
        return self.wallets.call(f"{len(self.wallets.rows):02}-{name}-{command}", argv, expected, gate)

    def restore(self, name, *args):
        return self.wallets.call(f"{len(self.wallets.rows):02}-restore-{name}", ["restore", *map(str, args)])

    def status(self, name, offline=None):
        value = self.wallet(name, "status", offline=offline)
        need(set(value) == {"height", "balances_atomic", "pending_tx_ids"}
             and type(value["height"]) is int and 1 <= value["height"] <= MAX_HEIGHT
             and (offline is None or value["height"] == offline)
             and type(value["balances_atomic"]) is dict and set(value["balances_atomic"]) == BALANCES
             and type(value["pending_tx_ids"]) is list and len(value["pending_tx_ids"]) <= 2
             and all(hex_id(tx) for tx in value["pending_tx_ids"])
             and len(set(value["pending_tx_ids"])) == len(value["pending_tx_ids"]), "PRIVATE_STATUS_SCHEMA")
        for text in value["balances_atomic"].values():
            need(type(text) is str and re.fullmatch("0|[1-9][0-9]{0,38}", text)
                 and int(text) <= 2**128 - 1, "CANONICAL_PRIVATE_BALANCE")
        return value

    @staticmethod
    def balances(value, **expected):
        return {key: int(text) for key, text in value["balances_atomic"].items()} == {
            key: expected.get(key, 0) for key in BALANCES}

    def scan(self, name, offline=None):
        value = self.wallet(name, "scan", offline=offline)
        need(set(value) == {"state", "height"} and value["state"] == "INDEPENDENT_SCAN_COMPLETE"
             and type(value["height"]) is int and 1 <= value["height"] <= MAX_HEIGHT
             and (offline is None or value["height"] == offline), "INDEPENDENT_NATIVE_SCAN_REQUIRED")

    def request(self, index, operation, until=None, **parameters):
        need(type(index) is int and 0 <= index < 4 and operation in {
            "get_network", "stream_checkpoints", "get_health", "get_payment_status", "get_artifact"},
            "FIXED_READ_ONLY_VALIDATOR_API")
        self.requests += 1
        need(self.requests <= 4096, "SCENARIO_HTTP_COUNT")
        self.experiment.live()
        if self.request_until is not None:
            until = min(until, self.request_until) if until is not None else self.request_until
        return actual_request(self.api[index], {"operation": operation, **parameters}, self.budget.remaining, until)

    def check_network(self, value):
        manifest = self.run.manifest
        need(value.get("mode") == "cec" and value.get("config_hash_hex") == manifest["config_hash_hex"]
             and value.get("profile_id_hex") == manifest["profile_id_hex"]
             and value.get("engine_genesis_sha256_hex") == manifest["engine_genesis_sha256"],
             "REAL_UPSTREAM_NETWORK_IDENTITY")
        # The unchanged wallet also checks network/genesis hashes, exact descriptor
        # and profile bytes, then verifies every native signature and CEC transition.

    def wait(self, action, predicate, code, seconds=90):
        until = min(time.monotonic() + seconds, time.monotonic() + self.budget.remaining())
        previous, self.request_until = self.request_until, until
        try:
            while time.monotonic() < until:
                try:
                    value = action()
                    remaining(until, self.budget.remaining)
                    if predicate(value):
                        return value
                except (Transient, OSError):
                    self.budget.remaining()
                time.sleep(min(0.05, remaining(until, self.budget.remaining)))
            raise Failure(code)
        finally:
            self.request_until = previous

    def payment_status(self, index, tx):
        value = self.request(index, "get_payment_status", tx_id_hex=tx)
        need(value.get("tx_id_hex") == tx and value.get("status") in {
            "UNKNOWN", "PENDING_UNKNOWN", "FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"}, "PAYMENT_STATUS_IDENTITY")
        return value

    @staticmethod
    def submission(value, admitted):
        need(set(value) == {"tx_id_hex", "state", "admission_reported", "code", "retry_exact_bytes"}
             and hex_id(value["tx_id_hex"]) and value["state"] == "PENDING_UNKNOWN"
             and value["admission_reported"] is admitted and value["retry_exact_bytes"] is True
             and value["code"] == (None if admitted else "UNAVAILABLE"), "EXACT_SUBMISSION_OUTCOME")
        return value["tx_id_hex"]

    def payment_request(self, name, amount, label):
        value = self.wallet(name, "address")
        need(set(value) == {"address"} and type(value["address"]) is str and len(value["address"]) <= 512,
             "PRIVATE_RECEIVER_ADDRESS")
        path = self.private / (label + "-request.json")
        self.write(path, encode({"address": value["address"], "amount": amount}))
        return path

    def fingerprint(self, path, clock=None):
        raw = read_file(path, MAX_PRIVATE_FILE, clock or self.budget.remaining, True)
        return metadata(path.lstat()), digest(raw)

    def copy_keyring(self, source, destination):
        private_dir(source)
        expected = {"identity.txt", "current-head", "writer.lock"}
        with os.scandir(source) as entries:
            names = []
            for entry in entries:
                need(len(names) < 4, "KEYRING_FILE_BOUND")
                names.append(entry.name)
        need(set(names) == expected and len(names) == len(expected), "COMPLETE_CURRENT_KEYRING")
        destination.mkdir(mode=0o700)
        for name in sorted(expected):
            raw = read_file(source / name, MAX_PRIVATE_FILE, self.budget.remaining, True)
            self.write(destination / name, raw)
            need(read_file(destination / name, MAX_PRIVATE_FILE, self.budget.remaining, True) == raw,
                 "KEYRING_COPY_CHANGED")

    def retain_original(self):
        path = self.run.path / "keyrings/alice/writer.lock"
        fd, info = open_file(path, 0, True)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            need(metadata(info) == metadata(path.lstat()), "ORIGINAL_WRITER_LOCK_CHANGED")
            self.original_lock = (fd, path, metadata(info))
        except BaseException:
            os.close(fd)
            raise
        paths = [self.run.path / "wallets/alice/wallet.age"] + [
            self.run.path / "keyrings/alice" / name for name in ["identity.txt", "current-head", "writer.lock"]]
        self.original_snapshot = {path: self.fingerprint(path) for path in paths}

    def preserve_original(self, clock):
        if self.original_snapshot is None:
            return False
        need(all(self.fingerprint(path, clock) == wanted for path, wanted in self.original_snapshot.items()),
             "PENDING_SOURCE_WALLET_OR_COMPLETE_KEYRING_CHANGED")
        fd, path, info = self.original_lock
        need(metadata(os.fstat(fd)) == info == metadata(path.lstat()), "ORIGINAL_WRITER_LOCK_REPLACED")
        return True

    def restored_config(self, name, api_index):
        cache = self.private / (name + "-history")
        cache.mkdir(mode=0o700)
        for height in range(1, self.height + 1):
            for kind in ["block", "commit"]:
                filename = f"{kind}-{height}.json"
                raw = read_file(Path(self.original_config["history_cache"]) / filename,
                                16 * 1024**2, self.budget.remaining, True)
                self.write(cache / filename, raw)
        value = dict(self.original_config)
        value.update(wallet_dir=str(self.private / (name + "-wallet")),
                     keyring_dir=str(self.private / (name + "-keyring")), history_cache=str(cache),
                     api_address=self.api[api_index])
        self.configs[name] = self.save_config(name, value)

    def exercise(self):
        first = self.payment_request("recipient", 40, "first")
        second = self.payment_request("bob", 17, "second")
        self.checked("FRESH_FUNDED_AND_TWO_UNFUNDED_WALLETS", self.balances(self.status("alice"), SPENDABLE=100)
                     and self.balances(self.status("recipient")) and self.balances(self.status("bob")))
        self.gate = FirstSubmissionGate(self)
        gated_config = dict(self.original_config)
        gated_config["api_address"] = self.gate.address
        gated_path = self.save_config("alice-first-refused-submit", gated_config)
        try:
            sent = self.wallet("alice", "send", "--request", first, expected="unavailable",
                               config=gated_path, gate=self.gate)
            self.first_tx = self.submission(sent, False)
            need(self.gate.captured is not None and self.gate.forwarded_submissions == 0
                 and self.gate.height is not None, "FIRST_SUBMIT_CAPTURED_AND_NEVER_FORWARDED")
            self.captured, self.height = self.gate.captured, self.gate.height
            self.checked("GENUINE_LOCAL_PENDING_AFTER_REFUSED_FIRST_SUBMISSION")
        finally:
            self.gate.close()
        pending = self.status("alice", offline=self.height)
        self.checked("ORIGINAL_PENDING_INPUTS_AND_OPERATION_DURABLE",
                     self.balances(pending, PENDING=100) and pending["pending_tx_ids"] == [self.first_tx])
        for kind in ["journal", "seed"]:
            value = self.wallet("alice", "export", "--kind", kind, "--output", self.private / (kind + ".age"))
            need(value == {"state": "ENCRYPTED_BACKUP_CREATED", "kind": kind}, "ENCRYPTED_PENDING_BACKUP")
        self.retain_original()
        original_ciphertext = self.fingerprint(self.run.path / "wallets/alice/wallet.age")[1]
        original_head = self.fingerprint(self.run.path / "keyrings/alice/current-head")[1]
        need(self.fingerprint(self.private / "journal.age")[1] == original_ciphertext, "EXACT_PENDING_JOURNAL_EXPORT")
        self.copy_keyring(self.run.path / "keyrings/alice", self.private / "restored-keyring")
        self.copy_keyring(self.run.path / "keyrings/alice", self.private / "seed-source-keyring")
        source_keyring = {name: self.fingerprint(self.private / "seed-source-keyring" / name)
                          for name in ["identity.txt", "current-head", "writer.lock"]}
        value = self.restore("journal", "--kind", "journal", "--wallet-dir", self.private / "restored-wallet",
                             "--keyring-dir", self.private / "restored-keyring", "--archive", self.private / "journal.age")
        need(value == {"state": "JOURNAL_RESTORED_RESCAN_REQUIRED"}, "JOURNAL_RESTORED_STATE")
        self.restored_config("restored", 1)
        self.scan("restored", offline=self.height)
        recovered = self.status("restored", offline=self.height)
        self.checked("CURRENT_JOURNAL_EXACT_CIPHERTEXT_HEAD_PENDING_AND_BALANCES",
                     recovered == pending and self.fingerprint(self.private / "restored-wallet/wallet.age")[1] == original_ciphertext
                     and self.fingerprint(self.private / "restored-keyring/current-head")[1] == original_head)
        self.wallet("restored", "send", "--request", first, expected="insufficient")
        still_pending = self.status("restored")
        self.checked("RESTORED_PENDING_INPUTS_NOT_RESELECTABLE", self.balances(still_pending, PENDING=100)
                     and still_pending["pending_tx_ids"] == [self.first_tx])
        value = self.restore("seed", "--kind", "seed", "--wallet-dir", self.private / "seed-wallet",
                             "--keyring-dir", self.private / "seed-keyring", "--source-keyring",
                             self.private / "seed-source-keyring", "--archive", self.private / "seed.age")
        need(value == {"state": "GUARDED_SEED_RECOVERY_RESCAN_REQUIRED"}, "SEED_RECOVERY_STATE")
        self.restored_config("seed", 2)
        self.scan("seed", offline=self.height)
        seed = self.status("seed", offline=self.height)
        self.checked("SEED_SCAN_CANNOT_FREE_LOCAL_UNRESOLVED_INPUTS", self.balances(seed, GUARDED_SEED_RECOVERY=100)
                     and seed["pending_tx_ids"] == [])
        self.wallet("seed", "send", "--request", first, expected="insufficient")
        seed = self.status("seed")
        self.checked("SEED_GUARD_ENFORCED_BY_REAL_SEND", self.balances(seed, GUARDED_SEED_RECOVERY=100)
                     and seed["pending_tx_ids"] == [])
        need(all(self.fingerprint(self.private / "seed-source-keyring" / name) == wanted
                 for name, wanted in source_keyring.items()), "SEED_SOURCE_KEYRING_PRESERVED")
        # Match the original vertical scenario's genuine pre-checkpoint oracles.
        # Missing the finite observation window is FAIL, never relabeled as PASS.
        height = self.request(1, "get_health")["height"]
        self.wait(lambda: self.request(1, "get_health"), lambda row: row["height"] > height,
                  "CHECKPOINT_CLOCK_DID_NOT_ADVANCE")
        retried = self.wallet("restored", "retry", "--tx-id", self.first_tx)
        self.checked("RESTORED_RETRY_DIRECT_REAL_COLLECTOR", self.submission(retried, True) == self.first_tx)
        final = self.wait(lambda: self.payment_status(2, self.first_tx),
                          lambda row: row["status"] in {"FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"},
                          "OTHER_VALIDATOR_FINAL_RECEIPT_UNAVAILABLE")
        self.checked("OTHER_VALIDATOR_PRECHECKPOINT_RECEIPT", final["status"] == "FINAL_NOT_YET_SPENDABLE")
        artifact = self.request(1, "get_artifact", tx_id_hex=self.first_tx, kind="payment")
        need(set(artifact) == {"tx_id_hex", "kind", "artifact_b64"} and artifact["tx_id_hex"] == self.first_tx
             and artifact["kind"] == "payment" and type(artifact["artifact_b64"]) is str
             and len(artifact["artifact_b64"]) <= 4 * ((MAX_PAYMENT + 2) // 3), "RETRIED_PAYMENT_ARTIFACT_IDENTITY")
        actual = base64.b64decode(artifact["artifact_b64"], validate=True)
        self.checked("RETRIED_COLLECTOR_BYTES_EQUAL_DURABLE_FIRST_SUBMISSION",
                     actual == self.captured and base64.b64encode(actual).decode() == artifact["artifact_b64"])
        received = self.wallet("recipient", "receive", "--request", first, "--tx-id", self.first_tx)
        self.checked("RECIPIENT_NATIVE_RECEIPT_DECRYPT_AMOUNT_VERIFIED",
                     received.get("receipt_independently_verified") is True
                     and received.get("state") == "FINAL_NOT_YET_SPENDABLE" and received.get("tx_id_hex") == self.first_tx)
        self.wallet("recipient", "send", "--request", second, expected="insufficient")
        self.checked("NO_PRECHECKPOINT_RECIPIENT_RESPEND")
        first_commit = self.wait(lambda: self.payment_status(1, self.first_tx), lambda row: row["status"] == "CHECKPOINTED",
                                 "FIRST_PAYMENT_CHECKPOINT_UNAVAILABLE")
        self.scan("recipient")
        recipient, sender = self.status("recipient"), self.status("restored")
        self.checked("RECIPIENT_WITNESS_AND_SENDER_CHANGE_NATIVE_SCAN",
                     self.balances(recipient, SPENDABLE=40) and not recipient["pending_tx_ids"]
                     and self.balances(sender, SPENDABLE=59) and not sender["pending_tx_ids"])
        repeated = self.wallet("restored", "retry", "--tx-id", self.first_tx)
        self.checked("RESTORED_EXACT_RETRY_AFTER_CHECKPOINT", self.submission(repeated, True) == self.first_tx)
        spent = self.wallet("recipient", "send", "--request", second)
        second_tx = self.submission(spent, True)
        self.checked("GENUINE_RECIPIENT_RESPEND_SUBMITTED", second_tx != self.first_tx)
        self.wait(lambda: self.payment_status(2, second_tx),
                  lambda row: row["status"] in {"FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"}, "RESPEND_RECEIPT_UNAVAILABLE")
        received = self.wallet("bob", "receive", "--request", second, "--tx-id", second_tx)
        self.checked("SECOND_RECIPIENT_NATIVE_VERIFICATION", received.get("receipt_independently_verified") is True
                     and received.get("tx_id_hex") == second_tx)
        second_commit = self.wait(lambda: self.payment_status(2, second_tx), lambda row: row["status"] == "CHECKPOINTED",
                                  "RESPEND_CHECKPOINT_UNAVAILABLE")
        need(type(first_commit.get("checkpoint_height")) is int and type(second_commit.get("checkpoint_height")) is int
             and self.height < first_commit["checkpoint_height"] < second_commit["checkpoint_height"] <= MAX_HEIGHT,
             "NATIVE_PAYMENT_CHECKPOINT_ORDER")
        for name in ["restored", "recipient", "bob", "seed"]:
            self.scan(name)
        sender, recipient, bob, seed = (self.status(name) for name in ["restored", "recipient", "bob", "seed"])
        self.checked("FINAL_PRIVATE_VALUES_CHANGE_AND_SEED_GUARD",
                     self.balances(sender, SPENDABLE=59) and self.balances(recipient, SPENDABLE=22)
                     and self.balances(bob, SPENDABLE=17) and self.balances(seed, GUARDED_SEED_RECOVERY=59)
                     and all(not value["pending_tx_ids"] for value in [sender, recipient, bob, seed]))
        for index in range(4):
            included = self.wait(lambda index=index: self.payment_status(index, second_tx),
                                 lambda row: row["status"] == "CHECKPOINTED", "ALL_VALIDATORS_RESPEND_CHECKPOINT")
            need(included["checkpoint_height"] == second_commit["checkpoint_height"], "SHARED_RESPEND_CHECKPOINT_HEIGHT")
        self.checked("ALL_NODES_COMMITTED_SAME_PAYMENT_HEIGHT")
        self.checked("ORIGINAL_PENDING_COPY_RETAINED_WITHOUT_UNLOCK", self.preserve_original(self.budget.remaining))
        self.checked("EXACT_FINITE_COMMAND_CENSUS_AND_NO_INITIAL_REMOTE_SUBMISSION",
                     self.gate.forwarded_submissions == 0 and len(self.wallets.rows) == 36)

    def cleanup(self):
        failures = []
        if self.gate is not None:
            self.gate.close()
        if self.wallets is not None:
            failures.extend(self.wallets.cleanup())
        try:
            if self.original_snapshot is not None:
                self.preserve_original(self.budget.cleanup_remaining)
        except BaseException:
            failures.append("FINAL_ORIGINAL_PENDING_COPY_PRESERVATION_FAILED")
        if self.original_lock is not None:
            os.close(self.original_lock[0])
            self.original_lock = None
        if self.wallets is not None:
            os.close(self.wallets.image)
        return failures


def checked_input(path, expected, clock):
    raw = read_file(path, 65536, clock, True)
    need(hex_id(expected) and digest(raw) == expected, "REVIEWED_INPUT_HASH")
    value = parse(raw)
    need(type(value) is dict and set(value) == INPUT_FIELDS
         and value["schema"] == "cec-ironwood-pending-restore-input-v1", "PENDING_RESTORE_INPUT_SCHEMA")
    need(hex_id(value["run_id"], 32) and all(hex_id(value[key]) for key in
         ["manifest_sha256", "sentinel_sha256", "config_hash_hex", "candidate_lock_sha256", "plan_sha256"]),
         "INPUT_IDENTITIES")
    need(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == SOURCE_PATHS
         and all(hex_id(item) for item in value["source_sha256"].values()), "EXACT_SOURCE_PIN_CENSUS")
    sources = {}
    for relative in sorted(SOURCE_PATHS):
        data = read_file(ROOT / relative, 4 * 1024**2, clock)
        need(digest(data) == value["source_sha256"][relative], "CURRENT_SOURCE_PIN")
        sources[relative] = data
    need(digest(read_file(Path(__file__).absolute(), 4 * 1024**2, clock)) == value["source_sha256"][SELF],
         "EXECUTED_CONTROLLER_PIN")
    need(type(value["binary_sha256"]) is dict and set(value["binary_sha256"]) == {
         "engine", "engine_guard", "helper", "node", "wallet", "generator", "driver", "scenario"}
         and all(hex_id(item) for item in value["binary_sha256"].values()), "EXACT_BINARY_PIN_CENSUS")
    profile = value["profile_identity"]
    need(type(profile) is dict and set(profile) == {"schema", "profile_name", "profile_id_hex", "artifact_sha256", "driver_sha256"}
         and profile["schema"] == "cec-lab-profile-identity-v1" and profile["profile_name"] == "CEC-IRONWOOD-V3"
         and hex_id(profile["profile_id_hex"]) and profile["driver_sha256"] == value["source_sha256"]["scripts/cec-lab"]
         and type(profile["artifact_sha256"]) is dict and set(profile["artifact_sha256"]) == {
             "crypto-profile.json", "crypto-lock.json", "verification-key.bin", "Cargo.lock"}
         and all(hex_id(item) for item in profile["artifact_sha256"].values()), "QUALIFIED_IRONWOOD_PROFILE")
    row = value["build_record"]
    need(type(row) is dict and set(row) == {"path", "sha256"} and hex_id(row["sha256"]), "REVIEWED_BUILD_RECORD")
    build = Path(row["path"])
    need(build.is_absolute() and build.is_relative_to(SUPPORT / "evidence")
         and digest(read_file(build, 4 * 1024**2, clock)) == row["sha256"], "BUILD_RECORD_HASH")
    run, output = Path(value["run"]), Path(value["evidence_directory"])
    need(run.parent == ROOT / ".local/runs" and re.fullmatch("ironwood-n4-pending-restore-[0-9]{2}", run.name),
         "FRESH_PENDING_RUN_SCOPE")
    private_dir(run)
    need(output.parent == run / "evidence" and re.fullmatch("ironwood-pending-restore-[0-9]{2}", output.name)
         and not output.exists() and not output.is_symlink(), "FRESH_EVIDENCE_DIRECTORY")
    return value, run, output, sources


def validate_fresh(contract, path, lab, clock):
    need(digest(read_file(path / "RUN-SENTINEL.json", 65536, clock, True)) == contract["sentinel_sha256"]
         and digest(read_file(path / "manifest.json", 4 * 1024**2, clock, True)) == contract["manifest_sha256"],
         "FRESH_IMMUTABLE_RUN_INPUT")
    run = lab.Run(path)
    run.lab = lab
    need(run.manifest_hash == contract["manifest_sha256"] and run.manifest["run_id"] == contract["run_id"]
         and run.manifest["config_hash_hex"] == contract["config_hash_hex"]
         and run.manifest["profile_id_hex"] == contract["profile_identity"]["profile_id_hex"]
         and run.manifest["mode"] == "cec"
         and [row["operator_id"] for row in run.manifest["validators"]] == [f"v{i:03}" for i in range(4)]
         and {key: row["sha256"] for key, row in run.manifest["binaries"].items()} == contract["binary_sha256"]
         and run.manifest["guarded_engine"]["candidate_lock_sha256"] == contract["candidate_lock_sha256"]
         and run.manifest["driver_sha256"] == contract["source_sha256"]["scripts/cec-lab"]
         and contract["binary_sha256"]["driver"] == contract["source_sha256"]["scripts/cec-lab"]
         and contract["binary_sha256"]["scenario"] == contract["source_sha256"]["scripts/cec-scenarios.py"],
         "CURRENT_RUNTIME_AND_N4_CONTEXT")
    need(lab.profile_artifact_hashes(path / "profile", path / "profile/Cargo.lock")
         == contract["profile_identity"]["artifact_sha256"], "EXACT_PROFILE_ARTIFACTS")
    need(not run.manifest.get("native_peer_proxies") and not (path / "LOCAL-APP-TEST.json").exists()
         and not (path / "INIT-FAILED.json").exists(), "ORDINARY_FRESH_NATIVE_LINEAGE_ONLY")
    plan_raw = read_file(path / "input-plan.json", 65536, clock, True)
    need(digest(plan_raw) == contract["plan_sha256"] and encode(parse(plan_raw)) == encode(V.PLAN),
         "EXACT_FRESH_PRIVATE_PLAN")
    need(all(run.manifest["resources"].get(key) == value for key, value in V.PLAN["local"].items()),
         "EXACT_RESOURCE_CONFIGURATION")
    generated = parse(read_file(path / "generated-public.json", 4 * 1024**2, clock, True))
    need(generated.get("issued_atomic") == "100" and generated.get("wallet_names") == ["alice", "recipient", "bob"],
         "FRESH_GENESIS_ALLOCATION_FIXTURE")
    with run.lock():
        need(not run.processes(), "NEVER_STARTED_NATIVE_OWNERSHIP_LEDGER")
        initial = {node["operator_id"]: run.native_preflight(node) for node in run.manifest["validators"]}
        need(all(state["height"] == state["round"] == state["step"] == 0 for state in initial.values()),
             "PRISTINE_NATIVE_SIGNING_HISTORY")
        run.require_reference_signing()
    return run, generated, initial


def main():
    global V
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--input-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    started = time.monotonic()
    work_until = started + WORK_SECONDS
    budget = experiment = scenario = service = group = ram = None
    directory, created = None, False
    result = {"schema": "cec-ironwood-pending-restore-result-v1", "status": "RUNNING", "preflight": "RUNNING",
              "scope": "fresh n4 genuine local pending journal restoration and direct exact-byte retry; guarded seed recovery, native recipient respend and retained-history restart; no remote partial-reservation or full-gate credit",
              "error": None, "cleanup_errors": [], "external_closeout": "REQUIRED_NOT_RUN"}

    def startup_clock():
        left = work_until - time.monotonic()
        need(left > 0, "ABSOLUTE_STARTUP_DEADLINE")
        return left

    def startup_signal(_number, _frame):
        raise Failure("STARTUP_SIGNAL_OR_DEADLINE")

    for number in [signal.SIGTERM, signal.SIGINT, signal.SIGALRM]:
        signal.signal(number, startup_signal)
    signal.setitimer(signal.ITIMER_REAL, WORK_SECONDS)
    try:
        contract, path, directory, sources = checked_input(args.input.absolute(), args.input_sha256, startup_clock)
        V = load_source("ironwood_pending_vertical", ROOT / VERTICAL, sources[VERTICAL])
        budget = V.Budget()
        budget.started, budget.work_until, budget.phase_until = started, work_until, work_until
        need(V.WORK_SECONDS == WORK_SECONDS and V.CLEANUP_SECONDS == CLEANUP_SECONDS and V.MAX_HEIGHT == MAX_HEIGHT,
             "UNCHANGED_VERTICAL_LIFECYCLE_BOUNDS")
        for number in [signal.SIGTERM, signal.SIGINT, signal.SIGALRM]:
            signal.signal(number, budget.handle)
        result.update(run_id=contract["run_id"], manifest_sha256=contract["manifest_sha256"],
                      config_hash_hex=contract["config_hash_hex"], profile_id_hex=contract["profile_identity"]["profile_id_hex"],
                      input_sha256=args.input_sha256, source_sha256=contract["source_sha256"],
                      binary_sha256=contract["binary_sha256"], build_record=contract["build_record"])
        ram = load_source("ironwood_pending_ram", ROOT / "scripts/cec-ram-only.py", sources["scripts/cec-ram-only.py"])
        # The reviewed vertical service contract is reused literally: dedicated
        # MainPID, 12 CPU/32GiB/swap0, 540s RuntimeMax +60s stop, fresh headroom.
        service, group = V.service_limits(contract["unit"], ram)
        result["service"] = service
        lab = load_source("ironwood_pending_lab", ROOT / "scripts/cec-lab", sources["scripts/cec-lab"])
        run, generated, initial = validate_fresh(contract, path, lab, budget.remaining)
        private_dir(directory.parent)
        directory.mkdir(mode=0o700)
        created = True
        (directory / "private").mkdir(mode=0o700)
        ownership_path = "crates/cec-lab/tests/native_history_faults.py"
        commands_path = "crates/cec-lab/tests/mode_replay.py"
        ownership = load_source("ironwood_pending_ownership", ROOT / ownership_path, sources[ownership_path])
        commands = load_source("ironwood_pending_helpers", ROOT / commands_path, sources[commands_path])
        experiment = V.Experiment(contract, run, directory, ownership, commands, budget)
        experiment.stage_rows = [{"name": name, "status": "NOT_RUN", "limit_seconds": seconds} for name, seconds in STAGES]
        result["stages"], result["preflight"] = experiment.stage_rows, "PASS"
        with experiment.stage("verified_fresh_genesis", 90):
            log = directory / "private/verified-genesis.log"
            experiment.command([run.binary("generator"), "__validate", str(path)], log, 90)
            validation = parse(read_file(log, 65536, budget.remaining, True))
            need(validation.get("status") == "VALIDATED" and validation.get("validators") == 4
                 and validation.get("config_hash_hex") == contract["config_hash_hex"]
                 and validation.get("genesis_state_hash_hex") == generated["genesis_state_hash_hex"],
                 "GENUINE_GENESIS_VALIDATION")
        with experiment.stage("initial_native_start", 195):
            experiment.start()
        with experiment.stage("pending_restore_exact_retry_and_respend", 300):
            with run.lock():
                scenario = Scenario(experiment, group)
                scenario.exercise()
            result["pending_restore_checks"] = scenario.checks
            result["initial_submission_forwarded"] = False
            result["captured_payment_bytes_exactly_recovered_from_real_collector"] = True
            result["private_values_addresses_backup_hashes_exported"] = False
        with experiment.stage("four_independent_signed_replays", 120):
            result["before_restart"] = experiment.verify(generated)
        with experiment.stage("normal_owned_stop", 45):
            experiment.stop_owned()
            result["normal_stop_zero_exits"] = True
        restart_height = max(state["height"] for state in experiment.stopped_states.values())
        with experiment.stage("ordinary_retained_history_restart", 195):
            experiment.start(restart=True)
        with experiment.stage("new_checkpoint_after_restart", 60):
            experiment.wait_ready(above=restart_height)
        with experiment.stage("four_post_restart_signed_replays", 120):
            result["after_restart"] = experiment.verify(generated, restarted=True)
        with experiment.stage("final_owned_stop", 45):
            experiment.stop_owned()
            need(all(V.identity_absent(record) for _, record in experiment.owned.children), "ALL_NATIVE_IDENTITIES_ABSENT")
        with experiment.stage("immutable_identity_and_retained_history", 30):
            need(lab.Run(path).manifest_hash == contract["manifest_sha256"], "FINAL_IMMUTABLE_RUN")
            for name, current in experiment.stopped_states.items():
                need(current["key_sha256"] == initial[name]["key_sha256"]
                     and current["height"] >= result["after_restart"]["height"]
                     and current["private_journal"]["bytes"] > initial[name]["private_journal"]["bytes"],
                     "NATIVE_IDENTITY_AND_PRIVATE_HISTORY_RETAINED")
            for relative, wanted in contract["source_sha256"].items():
                need(digest(read_file(ROOT / relative, 4 * 1024**2, budget.remaining)) == wanted, "FINAL_SOURCE_PIN")
            need(scenario.preserve_original(budget.remaining), "FINAL_PENDING_SOURCE_PRESERVED")
        result["status"] = "PASS"
    except BaseException as error:
        result["status"] = "FAIL"
        if result["preflight"] == "RUNNING":
            result["preflight"] = "FAIL"
        result["error"] = str(error) if type(error) is Failure or (V is not None and type(error) is V.SmokeFailure) else type(error).__name__
    finally:
        if budget is not None:
            budget.begin_cleanup()
        else:
            signal.setitimer(signal.ITIMER_REAL, 0)
        if scenario is not None:
            result["wallet_commands"] = scenario.wallets.rows if scenario.wallets is not None else []
            result["pending_restore_checks"] = scenario.checks
            result["scenario_http_requests"] = scenario.requests
            try:
                result["cleanup_errors"].extend(scenario.cleanup())
                need(all(child.returncode is not None and V.identity_absent(row) for child, row in scenario.wallets.children),
                     "FINAL_WALLET_IDENTITIES_REMAIN")
                result["wallet_identity_absence"] = "PASS"
            except BaseException:
                result["cleanup_errors"].append("FINAL_WALLET_CLEANUP_OR_PRESERVATION_FAILED")
        if experiment is not None:
            try:
                experiment.commands.cleanup()
            except BaseException:
                result["cleanup_errors"].append("HELPER_CLEANUP_FAILED")
            try:
                budget.cleanup_remaining()
                experiment.stop_owned(final=True)
            except BaseException:
                result["cleanup_errors"].append("NATIVE_CLEANUP_FAILED")
                try:
                    experiment.emergency_stop()
                except BaseException:
                    result["cleanup_errors"].append("OWNED_EMERGENCY_CLEANUP_FAILED")
            result["processes"] = [V.public_process(row) for _, row in experiment.owned.children]
            result["helpers"] = [V.public_process(row) for row in experiment.commands.rows]
            result["profile_queries"] = experiment.profile_queries
            result["health_observations"] = experiment.health_rows
            try:
                need(all(child.returncode is not None and V.identity_absent(row) for child, row in experiment.owned.children)
                     and all(child.returncode is not None and V.identity_absent(row) for child, row in experiment.commands.children),
                     "FINAL_OWNED_NATIVE_OR_HELPER_IDENTITIES_REMAIN")
                result["owned_identity_absence"] = "PASS"
            except BaseException:
                result["cleanup_errors"].append("FINAL_OWNED_ABSENCE_FAILED")
        if service is not None:
            try:
                service["swap_after_cleanup"] = ram.zero_swap_snapshot(service["properties"]["ControlGroup"])
                need(service["swap_before"]["events"] == service["swap_after_cleanup"]["events"], "SWAP_EVENTS_CHANGED")
                need(V.read_small_kernel(group / "cgroup.procs").splitlines() == [str(os.getpid())],
                     "DEDICATED_SERVICE_HAS_UNEXPECTED_DESCENDANTS")
                service["self_only_after_cleanup"] = True
            except BaseException:
                result["cleanup_errors"].append("FINAL_CGROUP_OR_SWAP_FAILED")
        if result["cleanup_errors"] or (budget is not None and budget.signals):
            result["status"] = "FAIL"
        result.update(duration_seconds=time.monotonic() - started, work_bound_seconds=WORK_SECONDS,
                      cleanup_bound_seconds=CLEANUP_SECONDS, wallet_children_max=MAX_COMMANDS,
                      signals=budget.signals if budget is not None else [],
                      additional_signal_count=budget.additional_signals if budget is not None else 0)
        if created:
            try:
                V.write_new(directory / "result.json", encode(result))
            except BaseException:
                result["status"] = "FAIL"
                result["cleanup_errors"].append("RESULT_PRESERVATION_FAILED")
        print(json.dumps({"schema": result["schema"], "status": result["status"], "run_id": result.get("run_id"),
                          "error": result["error"], "cleanup_errors": result["cleanup_errors"],
                          "result": str(directory / "result.json") if created else None,
                          "external_closeout": "REQUIRED_NOT_RUN"}, sort_keys=True), flush=True)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
