#!/usr/bin/env python3
"""One fresh, guarded Ironwood ABCI crash experiment (CEC or control).

This test-only controller retains the original P3 monetary/crash/replay oracles.
The reviewed input binds actual frozen images; it is not a build attestation.
No current lab driver, old run, signing-key import, production fault option, or
native-engine suspension is used. Run each mode in its own fresh dedicated unit.
All raw logs, fixture witnesses and histories remain owner-only under .local.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import time
import types
import urllib.parse
import urllib.request

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve()
SUPPORT = ROOT.parent / "cec-support"
sys.dont_write_bytecode = True
WORK_SECONDS, CLEANUP_SECONDS = 900, 60
MAX_HEIGHT, MAX_HTTP, MAX_CHILDREN = 256, 6000, 64
MAX_JSON, MAX_LOG, MAX_BINARY = 4 * 1024**2, 64 * 1024**2, 1024**3
GUARD_DISCONNECT_MARKER = b"native guard failed closed: native sync shutdown failed"
PROFILE_FILES = {"crypto-profile.json", "crypto-lock.json", "verification-key.bin", "Cargo.lock"}
ROLES = {"engine", "guard", "helper", "node", "fixture", "crash", "generator"}
SOURCES = {
    "scripts/ironwood-abci-smoke.py", "scripts/abci-cec-smoke.py", "scripts/cec-ram-only.py",
    "scripts/cec-lab", "crates/cec-abci/src/generation.rs", "crates/cec-abci/src/cli.rs",
    "crates/cec-abci/src/application.rs", "crates/cec-abci/src/observer.rs",
    "crates/cec-abci/src/native.rs", "crates/cec-abci/src/genesis.rs",
    "crates/cec-abci/src/transport.rs", "crates/cec-abci/examples/p3_fixture.rs",
    "crates/cec-abci/examples/crash_node.rs",
}
INPUT_FIELDS = {"schema", "run", "run_id", "mode", "unit", "ports", "profile_identity",
                "source_sha256", "binaries", "artifacts", "engine_lock", "observer_lock",
                "candidate_lock", "build_record"}


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def hex_id(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def pairs(items):
    value = {}
    for key, item in items:
        need(key not in value, "DUPLICATE_JSON_FIELD")
        value[key] = item
    return value


def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Failure("NONFINITE_JSON")))


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def declared_crash_event(raw, expected_exit, check=lambda: None):
    """Test-only durable event predicate; no process or recovery operation."""
    need(expected_exit in {86, 87} and type(raw) is bytes and 0 < len(raw) <= MAX_JSON,
         "DECLARED_CRASH_EVENT_BOUND")
    rows = []
    for line in raw.splitlines():
        check()
        row = parse(line)
        need(type(row) is dict and row.get("phase") in {"AFTER_DURABLE_STAGE", "AFTER_DURABLE_COMMIT_BEFORE_REPLY"},
             "DURABLE_CRASH_EVENT_PHASE")
        stage = row["phase"] == "AFTER_DURABLE_STAGE"
        need(set(row) == ({"phase", "height", "committed_height", "state_hash", "crash"} if stage else
                          {"phase", "height", "state_hash", "crash"})
             and type(row["height"]) is int and 1 <= row["height"] <= MAX_HEIGHT
             and hex_id(row["state_hash"]) and type(row["crash"]) is bool,
             "DURABLE_CRASH_EVENT_SCHEMA")
        if stage:
            need(type(row["committed_height"]) is int and row["committed_height"] == row["height"] - 1,
                 "DURABLE_STAGE_OLD_COMMITTED_HEIGHT")
        rows.append(row)
    crashed = [row for row in rows if row["crash"]]
    need(len(crashed) == 1 and rows[-1] == crashed[0], "ONE_FINAL_DURABLE_CRASH_EVENT")
    need(crashed[0]["phase"] == ("AFTER_DURABLE_STAGE" if expected_exit == 86 else
                                "AFTER_DURABLE_COMMIT_BEFORE_REPLY"), "EXACT_DECLARED_DURABLE_CRASH_PHASE")
    return crashed[0]


def native_log_events(raw, *, declared_failure=False, check=lambda: None):
    """The sole plain line allowed is a previously declared terminal marker."""
    need(type(raw) is bytes and 0 < len(raw) <= MAX_LOG and raw.endswith(b"\n"), "NATIVE_LOG_BOUND")
    stream, events, marker = io.BytesIO(raw), [], False
    while True:
        check()
        line = stream.readline(MAX_JSON + 1)
        if not line:
            break
        need(len(line) <= MAX_JSON and line.endswith(b"\n"), "NATIVE_LOG_LINE_BOUND")
        if line == GUARD_DISCONNECT_MARKER + b"\n":
            need(declared_failure and not marker and stream.tell() == len(raw), "ONLY_FINAL_DECLARED_GUARD_MARKER")
            marker = True
            continue
        event = parse(line)
        need(type(event) is dict and type(event.get("_msg")) is str
             and event.get("level") in {"debug", "info", "error"}
             and type(event.get("ts")) is str and 0 < len(event["ts"]) <= 64, "NATIVE_LOG_EVENT_SCHEMA")
        events.append(event)
    need(marker == declared_failure, "DECLARED_GUARD_MARKER_REQUIRED")
    return events


def native_timing_events(raw, declared_hash=None, check=lambda: None):
    if declared_hash is not None:
        need(hex_id(declared_hash) and sha(raw) == declared_hash, "TIMING_DECLARED_CRASH_LOG_HASH_UNCHANGED")
    return native_log_events(raw, declared_failure=declared_hash is not None, check=check)


def native_finalize_results(events, executed, check=lambda: None):
    """Collect pinned normal execution and native handshake replay results.

    Handshaker.replayBlock passes its consensus logger to the same upstream
    BlockExecutor. A replay using a saved response is still checked against
    the original observed result when that height has already been recorded.
    """
    for event in events:
        check()
        if event.get("_msg") != "executed block":
            continue
        need(set(event) == {"ts", "level", "module", "_msg", "height", "app_hash"}
             and event["level"] == "info" and event["module"] in {"state", "consensus"}
             and type(event["height"]) is int and 1 <= event["height"] <= MAX_HEIGHT
             and type(event["app_hash"]) is str and hex_id(event["app_hash"].lower()),
             "NATIVE_FINALIZE_RESULT_SCHEMA")
        number, state_hash = event["height"], event["app_hash"].lower()
        need(number not in executed or executed[number] == state_hash, "NATIVE_FINALIZE_RESULT_UNIQUE")
        executed[number] = state_hash


def native_disconnect_outcome(raw, *, expected_exit, application_exit, engine_exit, event,
                              abci_port, rpc_port, engine_signal=None, cleanup_signal=None,
                              check=lambda: None):
    """Strict application-crash outcome, never a graceful-shutdown exemption.

    Message/field shapes come from the pinned native call sites. All unknown
    errors (including WAL/store/child close failures) remain refusals. Private
    history semantics are accepted only by the subsequent guarded startup.
    """
    need(type(expected_exit) is int and expected_exit in {86, 87}
         and type(application_exit) is int and application_exit == expected_exit, "EXACT_TEST_ONLY_CRASH_EXIT")
    need(type(engine_exit) is int and engine_exit == 1 and engine_signal is None and cleanup_signal is None,
         "UNSIGNALED_NATIVE_FAIL_CLOSED_EXIT_ONE")
    need(type(event) is dict, "DECLARED_DURABLE_EVENT_REQUIRED")
    need(declared_crash_event(encoded(event), expected_exit, check) == event, "DECLARED_DURABLE_EVENT_REQUIRED")
    need(all(type(port) is int and 1 <= port <= 65535 for port in [abci_port, rpc_port]), "CRASH_LOOPBACK_PORTS")
    events = native_log_events(raw, declared_failure=True, check=check)
    base = {"ts", "level", "_msg"}
    connections = {"consensus", "mempool", "query", "snapshot"}

    def shape(row, module, *fields):
        keys = base | set(fields) | ({"module"} if module is not None else set())
        return set(row) == keys and row.get("module") == module

    def disconnected(value):
        if value == "read message: EOF":
            return True
        if type(value) is not str:
            return False
        match = re.fullmatch(r"read message: read tcp 127\.0\.0\.1:([0-9]{1,5})->127\.0\.0\.1:"
                             + str(abci_port) + r": read: connection reset by peer", value)
        return match is not None and 1 <= int(match[1]) <= 65535

    socket_rows, proxy_rows, state_rows, consensus_rows, closed_clients = [], [], [], [], []
    closes = {}
    first_disconnect = next((index for index, row in enumerate(events)
        if row.get("level") == "error" and row.get("module") == "abci-client"
        and row["_msg"].startswith("Stopping abci.socketClient for error: ")), None)
    need(first_disconnect is not None, "ABCI_DISCONNECT_REQUIRED")
    counts = {}
    for index, row in enumerate(events):
        check()
        message, module = row["_msg"], row.get("module")
        if row["level"] == "info" and module is None and message in {
                "Stopping Node", "Closing rpc listener", "Closing blockstore", "Closing statestore", "Closing evidencestore"}:
            need(message not in closes, "UNIQUE_NATIVE_CLOSE_PHASE")
            closes[message] = index
        if row["level"] != "error":
            continue
        label = None
        if index < first_disconnect and message == "HTTP HANDLER" and shape(row, "rpc-server", "err"):
            need(row["err"] == "json: unsupported type: func() (io.ReadCloser, error)", "EXACT_PRIOR_RPC_LOG_SERIALIZATION_ERROR")
            label = "PRIOR_RPC_LOG_SERIALIZATION"
        elif message.startswith("Stopping abci.socketClient for error: ") and shape(row, "abci-client", "connection"):
            error = message.removeprefix("Stopping abci.socketClient for error: ")
            need(row["connection"] in connections and disconnected(error), "EXACT_ABCI_SOCKET_DISCONNECT")
            socket_rows.append((index, row["connection"], error))
            label = "ABCI_SOCKET_DISCONNECT"
        elif shape(row, "proxy", "err") and message in {
                conn + " connection terminated. Did the application crash? Please restart CometBFT" for conn in connections}:
            need(disconnected(row["err"]), "EXACT_PROXY_DISCONNECT")
            proxy_rows.append((index, message.split(" ", 1)[0], row["err"]))
            label = "PROXY_SELF_TERMINATION"
        elif shape(row, "state", "err") and message == ("error in proxyAppConn.FinalizeBlock" if expected_exit == 86
                                                          else "client error during proxyAppConn.CommitSync"):
            need(disconnected(row["err"]), "EXACT_CRASH_STATE_ERROR")
            state_rows.append((index, row["err"]))
            label = "DECLARED_ABCI_CALL_FAILED"
        elif message == "CONSENSUS FAILURE!!!" and shape(row, "consensus", "err", "stack"):
            need(type(row["err"]) is str and type(row["stack"]) is str and bool(row["stack"]), "NATIVE_APPLY_FAILURE_SCHEMA")
            consensus_rows.append((index, row["err"]))
            label = "DECLARED_APPLY_FAILURE"
        elif shape(row, "proxy", "error") and message in {"error while stopping " + conn + " client" for conn in connections}:
            need(row["error"] == "already stopped", "EXACT_ALREADY_STOPPED_ABCI_CLIENT")
            closed_clients.append((index, message.split(" ")[3]))
            label = "PROXY_ALREADY_STOPPED_CLIENT"
        elif message == "Error serving server" and shape(row, None, "err"):
            need("Stopping Node" in closes and index > closes["Stopping Node"]
                 and row["err"] == f"accept tcp 127.0.0.1:{rpc_port}: use of closed network connection", "EXACT_CLOSED_RPC_ACCEPT")
            label = "CLOSED_RPC_ACCEPT"
        elif message == "Stopped accept routine, as transport is closed" and shape(row, "p2p", "numPeers"):
            need("Stopping Node" in closes and index > closes["Stopping Node"]
                 and type(row["numPeers"]) is int and row["numPeers"] == 0, "EXACT_CLOSED_N1_TRANSPORT")
            label = "CLOSED_N1_TRANSPORT"
        elif message == "Error stopping pool" and shape(row, "blocksync", "err"):
            need("Stopping Node" in closes and index > closes["Stopping Node"]
                 and row["err"] == "already stopped", "EXACT_ALREADY_STOPPED_BLOCK_POOL")
            label = "ALREADY_STOPPED_BLOCK_POOL"
        need(label is not None, "UNDECLARED_NATIVE_CRASH_ERROR")
        counts[label] = counts.get(label, 0) + 1
    need(len(proxy_rows) == len(state_rows) == len(consensus_rows) == 1, "EXACT_NATIVE_CRASH_CAUSE_CENSUS")
    state_index, state_error = state_rows[0]
    consensus_index, consensus_error = consensus_rows[0]
    prefix = "failed to apply block; error " + ("" if expected_exit == 86 else "commit failed for application: ")
    need(first_disconnect <= state_index < consensus_index and consensus_error == prefix + state_error,
         "EXACT_NATIVE_APPLY_FAILURE_CAUSE")
    need(any(index < state_index and conn == "consensus" and error == state_error
             for index, conn, error in socket_rows), "CONSENSUS_SOCKET_STATE_CAUSE_JOIN")
    proxy_index, proxy_conn, proxy_error = proxy_rows[0]
    need(any(index < proxy_index and conn == proxy_conn and error == proxy_error
             for index, conn, error in socket_rows), "PROXY_SOCKET_SELF_TERMINATION_JOIN")
    names = ["Stopping Node", "Closing rpc listener", "Closing blockstore", "Closing statestore", "Closing evidencestore"]
    need(set(closes) == set(names), "ALL_NATIVE_STORE_CLOSE_PHASES_REACHED")
    order = [closes[name] for name in names]
    need(proxy_index < order[0] and order == sorted(order) and len(set(order)) == len(order)
         and all(index > order[-1] for index, _ in closed_clients), "NATIVE_CLOSE_AND_PROXY_FAILURE_ORDER")
    if closed_clients:
        need(any(conn == "consensus" for _, conn in closed_clients), "NATIVE_CLOSE_AND_PROXY_FAILURE_ORDER")
        shutdown_observation = "PROXY_ALREADY_STOPPED_CLIENT_ERRORS"
    else:
        # The pinned guard latches every unexempted Error after quiesceControl.
        # An ABCI socket error during Node.Stop therefore ends that phase before
        # stopProxyApp, so proxy already-stopped messages need not occur. This
        # bounded alternative requires the exact parsed disconnect inside the
        # observed Node.Stop close sequence; it is still a failed guard close.
        need(any(order[0] < index < order[-1] for index, _, _ in socket_rows),
             "POST_NODE_STOP_ABCI_DISCONNECT_REQUIRED")
        shutdown_observation = "ABCI_SOCKET_ERROR_DURING_NODE_STOP"
    return {"outcome": "FAIL_CLOSED_AFTER_DECLARED_ABCI_CRASH", "application_exit": application_exit,
            "engine_exit": engine_exit, "durable_event": event, "native_log_sha256": sha(raw),
            "native_log_events": len(events), "error_counts": counts, "close_event_indices": order,
            "shutdown_observation": shutdown_observation,
            "normal_shutdown": False, "guard_close_success_claimed": False,
            "native_precheck": "FRAMING_STATE_PREFIX_ONLY",
            "semantic_history_acceptance": "REQUIRES_SUBSEQUENT_GUARDED_STARTUP_AND_ORIGINAL_REPLAY"}


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def open_regular(path, maximum, *, private=False, empty=False):
    need(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_PATH_REQUIRED")
    parent, fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY), None
    try:
        for part in path.parts[1:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = following
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and (0 if empty else 1) <= info.st_size <= maximum, "REGULAR_FILE_BOUND")
        if private:
            need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_FILE_REQUIRED")
        return fd, info
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    finally:
        os.close(parent)


def consume(path, maximum, check=lambda: None, *, private=False, empty=False, destination=None):
    fd, before = open_regular(path, maximum, private=private, empty=empty)
    result, digest, length = bytearray(), hashlib.sha256(), 0
    try:
        while length <= before.st_size:
            check()
            chunk = os.read(fd, min(65536, before.st_size + 1 - length))
            if not chunk:
                break
            length += len(chunk)
            need(length <= before.st_size, "FILE_GREW_DURING_READ")
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
            elif maximum <= MAX_LOG:
                result.extend(chunk)
        need(length == before.st_size and metadata(before) == metadata(os.fstat(fd))
             == metadata(path.lstat()), "FILE_CHANGED_DURING_READ")
        return bytes(result), digest.hexdigest()
    finally:
        os.close(fd)


def read(path, maximum=MAX_JSON, check=lambda: None, **options):
    need(maximum <= MAX_LOG, "ALLOCATED_READ_BOUND")
    return consume(path, maximum, check, **options)[0]


def directory(path):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_DIRECTORY_REQUIRED")


def write_new(path, raw):
    directory(path.parent)
    need(len(raw) <= MAX_LOG, "OUTPUT_BOUND")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def save(path, value):
    temporary = path.parent / ("." + path.name + ".next")
    write_new(temporary, encoded(value))
    os.replace(temporary, path)


class Budget:
    def __init__(self):
        self.started = time.monotonic()
        self.until = self.started + WORK_SECONDS
        self.cleanup_until = None
        self.stopping = False
        self.signals = []

    def check(self):
        need(not self.stopping and self.cleanup_until is None, "WORK_STOP_REQUESTED")
        remaining = self.until - time.monotonic()
        need(remaining > 0, "ORIGINAL_900_SECOND_DEADLINE")
        return remaining

    def remaining(self):
        if self.cleanup_until is None:
            return self.check()
        remaining = self.cleanup_until - time.monotonic()
        need(remaining > 0, "OWNED_CLEANUP_DEADLINE")
        return remaining

    def signal(self, number, _frame):
        if len(self.signals) < 64:
            self.signals.append(number)
        self.stopping = True
        if self.cleanup_until is None:
            raise Failure("TERMINATION_OR_WORK_DEADLINE")

    def cleanup(self):
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.cleanup_until = min(self.started + WORK_SECONDS + CLEANUP_SECONDS,
                                 time.monotonic() + CLEANUP_SECONDS)


def kernel(path, maximum=16384):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "KERNEL_OBSERVATION_BOUND")
    return raw.decode().strip()


def load_source(name, path, raw):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def unit_limits(unit, ram):
    need(re.fullmatch(r"cec-ironwood-abci-(?:cec|control)-[a-z0-9-]{1,40}\.service", unit), "DEDICATED_UNIT")
    fields = ["Id", "MainPID", "ControlGroup", "RuntimeMaxUSec", "TimeoutStopUSec", "KillMode",
              "SendSIGKILL", "MemorySwapMax", "ActiveState", "InvocationID"]
    shown = subprocess.run(["systemctl", "--user", "show", unit, "--property=" + ",".join(fields)],
                           capture_output=True, text=True, timeout=5, check=False)
    need(shown.returncode == 0 and not shown.stderr and len(shown.stdout) <= 16384, "UNIT_READBACK")
    properties = pairs(line.split("=", 1) for line in shown.stdout.splitlines())
    group = kernel(Path("/proc/self/cgroup"))
    need(group.startswith("0::/user.slice/") and "\n" not in group and group.endswith("/" + unit)
         and properties.get("Id") == unit and properties.get("MainPID") == str(os.getpid())
         and properties.get("ControlGroup") == group[3:] and properties.get("ActiveState") == "active"
         and properties.get("RuntimeMaxUSec", "").replace(" ", "") == "15min"
         and properties.get("TimeoutStopUSec", "").replace(" ", "") == "1min"
         and properties.get("KillMode") == "mixed" and properties.get("SendSIGKILL") == "yes"
         and properties.get("MemorySwapMax") == "0", "WHOLE_TREE_900_PLUS_60_WATCHDOG")
    cgroup = Path("/sys/fs/cgroup") / group[3:].lstrip("/")
    need(cgroup.resolve(strict=True) == cgroup, "CGROUP_PATH")
    quota = kernel(cgroup / "cpu.max").split()
    need(len(quota) == 2 and all(x.isdecimal() for x in quota) and int(quota[1]) > 0
         and int(quota[0]) == 4 * int(quota[1]) and sorted(os.sched_getaffinity(0)) == [0, 1, 2, 3]
         and kernel(cgroup / "memory.max") == str(32 * 1024**3)
         and kernel(cgroup / "pids.max") == "128", "EFFECTIVE_CPU_RAM_TASK_LIMITS")
    available = re.findall(r"^MemAvailable:\s+([0-9]+) kB$", kernel(Path("/proc/meminfo")), re.MULTILINE)
    need(len(available) == 1 and int(available[0]) * 1024 >= 48 * 1024**3, "FRESH_48GIB_RAM_HEADROOM")
    disk = os.statvfs(ROOT)
    need(disk.f_bavail * disk.f_frsize >= 100 * 1024**3, "FRESH_DISK_FLOOR")
    return cgroup, {"unit": unit, "properties": properties, "cpu_affinity": [0, 1, 2, 3],
                    "memory_max_bytes": 32 * 1024**3, "tasks_max": 128,
                    "host_available_bytes": int(available[0]) * 1024,
                    "swap_before": ram.zero_swap_snapshot(group[3:]), "swap_after_cleanup": None}


def checked_input(path, expected, budget):
    raw = read(path, 65536, budget.check, private=True)
    need(hex_id(expected) and sha(raw) == expected, "REVIEWED_INPUT_HASH")
    value = parse(raw)
    need(type(value) is dict and set(value) == INPUT_FIELDS
         and value["schema"] == "cec-ironwood-abci-smoke-input-v1"
         and value["mode"] in {"cec", "bft-control"} and hex_id(value["run_id"], 32), "INPUT_SCHEMA")
    need(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == SOURCES
         and all(hex_id(x) for x in value["source_sha256"].values()), "SOURCE_PIN_CENSUS")
    sources = {}
    for relative, expected_hash in value["source_sha256"].items():
        source = read(ROOT / relative, MAX_JSON, budget.check)
        need(sha(source) == expected_hash, "SOURCE_PIN_CHANGED")
        sources[relative] = source
    need(sha(read(Path(__file__).absolute(), MAX_JSON, budget.check))
         == value["source_sha256"]["scripts/ironwood-abci-smoke.py"], "EXECUTED_CONTROLLER_PIN")
    profile = value["profile_identity"]
    need(type(profile) is dict and set(profile) == {"schema", "profile_name", "profile_id_hex", "artifact_sha256", "driver_sha256"}
         and profile["schema"] == "cec-lab-profile-identity-v1" and profile["profile_name"] == "CEC-IRONWOOD-V3"
         and hex_id(profile["profile_id_hex"]) and profile["driver_sha256"] == value["source_sha256"]["scripts/cec-lab"]
         and set(profile["artifact_sha256"]) == PROFILE_FILES
         and all(hex_id(x) for x in profile["artifact_sha256"].values()), "IRONWOOD_PROFILE_IDENTITY")
    need(type(value["binaries"]) is dict and set(value["binaries"]) == ROLES
         and type(value["artifacts"]) is dict and set(value["artifacts"]) == PROFILE_FILES, "IMAGE_ARTIFACT_CENSUS")
    blobs = {}
    for name, row in {**value["artifacts"], **{x: value[x] for x in
                       ["engine_lock", "observer_lock", "candidate_lock", "build_record"]}}.items():
        need(type(row) is dict and set(row) == {"path", "sha256"} and hex_id(row["sha256"]), "FILE_PIN_SCHEMA")
        source = Path(row["path"])
        need(source.is_absolute() and (source.is_relative_to(ROOT) or source.is_relative_to(SUPPORT / "evidence")), "FILE_PIN_SCOPE")
        data = read(source, MAX_LOG, budget.check)
        need(sha(data) == row["sha256"], "REVIEWED_FILE_PIN")
        blobs[name] = data
    need(all(value["artifacts"][name]["sha256"] == profile["artifact_sha256"][name] for name in PROFILE_FILES), "PROFILE_ARTIFACT_JOIN")
    public_profile, public_lock = parse(blobs["crypto-profile.json"]), parse(blobs["crypto-lock.json"])
    need(public_profile["profile_name"] == public_lock["profile_name"] == "CEC-IRONWOOD-V3"
         and public_lock["status"] == "VERIFIED_LOCAL"
         and public_lock["verification_key_fingerprint"]["value_hex"] == profile["artifact_sha256"]["verification-key.bin"]
         and public_lock["cargo_lock_sha256"] == profile["artifact_sha256"]["Cargo.lock"], "QUALIFIED_PROFILE_FILES")
    engine, helper, guard = (parse(blobs[name]) for name in ["engine_lock", "observer_lock", "candidate_lock"])
    need(engine["schema"] == "cec-abci-engine-lock-v0" and helper["schema"] == "cec-native-observer-build-v1"
         and helper["replay_protocol"] == "cec-native-observer-frames-v2"
         and helper["status"] == "VERIFIED_LOCAL_BUILD"
         and helper["engine_lock_sha256"] == value["engine_lock"]["sha256"]
         and helper["engine_commit"] == engine["engine"]["commit"]
         and helper["engine_go_mod_sha256"] == engine["engine"]["go_mod_sha256"]
         and helper["engine_go_sum_sha256"] == engine["engine"]["go_sum_sha256"]
         and guard["schema"] == "cec-native-engine-guard-candidate-v0" and guard["status"] == "COMPONENT_TESTS_PASS"
         and guard["original_engine_lock_sha256"] == value["engine_lock"]["sha256"]
         and guard["upstream_commit"] == engine["engine"]["commit"]
         and guard["go_mod_sha256"] == engine["engine"]["go_mod_sha256"]
         and guard["go_sum_sha256"] == engine["engine"]["go_sum_sha256"], "NATIVE_CANDIDATE_PROVENANCE")
    for role, row in value["binaries"].items():
        need(type(row) is dict and set(row) == {"path", "sha256"} and hex_id(row["sha256"]), "BINARY_PIN_SCHEMA")
        image = Path(row["path"])
        need(image.is_absolute() and image.is_relative_to(ROOT / ".local"), "FROZEN_IMAGE_PATH")
    need(value["binaries"]["engine"]["sha256"] == engine["engine"]["binary_sha256"]
         and value["binaries"]["helper"]["sha256"] == helper["binary_sha256"]
         and value["binaries"]["guard"]["sha256"] == guard["binary_sha256"], "NATIVE_BINARY_LOCK_JOIN")
    ports = value["ports"]
    need(type(ports) is dict and set(ports) == {"abci", "rpc", "p2p"}
         and all(type(x) is int and 1024 < x < 65536 for x in ports.values())
         and len(set(ports.values())) == 3, "THREE_DISTINCT_LOOPBACK_PORTS")
    run = Path(value["run"])
    label = "cec" if value["mode"] == "cec" else "control"
    need(run.is_absolute() and run.parent == ROOT / ".local/abci-ironwood"
         and re.fullmatch(label + r"-[a-z0-9-]{1,48}", run.name)
         and value["unit"].startswith("cec-ironwood-abci-" + label + "-")
         and not run.exists() and not run.is_symlink(), "NEVER_USED_RUN_PATH")
    directory(run.parent)
    return value, sources, run


def process_fields(pid):
    return kernel(Path(f"/proc/{pid}/stat"), 65536).rsplit(")", 1)[1].split()


class Child:
    """Direct Popen with an unreaped session leader and retained pidfd authority."""
    def __init__(self, owner, role, argv, output, error=None):
        self.owner, self.role, self.argv, self.output, self.error = owner, role, list(argv), output, error
        self.process = self.pidfd = None
        self.row = {"kind": role, "argv": self.argv, "pid": None, "start_ticks": None,
                    "boot_id": owner.boot, "exit_code": None, "terminal": None,
                    "log": str(output), "termination_signal": None}
        owner.budget.check()
        need(len(owner.children) < MAX_CHILDREN, "WHOLE_RUN_CHILD_BOUND")
        image = owner.images[Path(argv[0])]
        need(metadata(os.fstat(image[0])) == image[1] == metadata(Path(argv[0]).lstat()), "HELD_IMAGE_CHANGED")
        self.stdout = output.open("xb")
        self.stderr = error.open("xb") if error else self.stdout
        blocked = {signal.SIGINT, signal.SIGTERM, signal.SIGALRM}
        # The only child pre-exec operation below is mask restoration. Refuse
        # use from a threaded process: Python preexec_fn is unsafe in that case.
        need(len(os.listdir("/proc/self/task")) == 1, "SINGLE_THREADED_SPAWN_REQUIRED")
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
        try:
            need(not previous.intersection(blocked), "ORIGINAL_TERMINATION_MASK_MUST_BE_UNBLOCKED")
            self.process = subprocess.Popen(argv, executable=f"/proc/self/fd/{image[0]}", pass_fds=(image[0],),
                cwd=ROOT, stdin=subprocess.DEVNULL, stdout=self.stdout, stderr=self.stderr,
                start_new_session=True, preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous),
                env={**os.environ, "GOMAXPROCS": "1", "RAYON_NUM_THREADS": "1"})
            # Retain Popen before any fallible ownership read or unblocking signals.
            owner.children.append(self)
            self.row["pid"] = self.process.pid
            owner.records.append(self.row)
            fields = process_fields(self.pid)
            self.row["start_ticks"] = fields[19]
            need(fields[2] == fields[3] == str(self.pid), "DIRECT_CHILD_SESSION")
            self.pidfd = os.pidfd_open(self.pid)
            self.row["executable_sha256"] = image[2]
            owner.flush()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    @property
    def pid(self):
        return self.process.pid

    @property
    def returncode(self):
        return self.process.returncode

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        result = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        return None if result is None else result.si_status if result.si_code == os.CLD_EXITED else -result.si_status

    def members(self):
        ids = kernel(self.owner.cgroup / "cgroup.procs").split()
        need(len(ids) <= 128, "CGROUP_PROCESS_BOUND")
        members = []
        for value in ids:
            try:
                fields = process_fields(int(value))
            except FileNotFoundError:
                continue
            if fields[2] == fields[3] == str(self.pid):
                members.append({"pid": int(value), "start_ticks": fields[19]})
        return members

    def confirm_exit_after_executable_disappeared(self):
        # Linux can remove /proc/PID/exe between WNOWAIT's live observation and
        # stat while this unreaped child is exiting. Missing exe alone is never
        # terminal evidence: require an actual WNOWAIT result on this identity.
        until = time.monotonic() + min(0.1, self.owner.budget.remaining())
        need(self.pidfd is not None, "RETAINED_CHILD_PIDFD_REQUIRED")
        while True:
            self.owner.budget.remaining()
            fields = process_fields(self.pid)
            need(self.returncode is None and self.row["boot_id"] == self.owner.boot
                 and fields[19] == self.row["start_ticks"]
                 and fields[2] == fields[3] == str(self.pid), "RETAINED_CHILD_IDENTITY")
            if self.poll() is not None:
                self.owner.budget.remaining()
                need(time.monotonic() <= until, "CHILD_EXECUTABLE_EXIT_CONFIRMATION_TIMEOUT")
                return
            remaining = until - time.monotonic()
            need(remaining > 0, "CHILD_EXECUTABLE_DISAPPEARED_WHILE_LIVE")
            time.sleep(min(0.005, remaining))

    def check(self):
        need(self.returncode is None and self.row["boot_id"] == self.owner.boot
             and process_fields(self.pid)[19] == self.row["start_ticks"], "RETAINED_CHILD_IDENTITY")
        need(os.sched_getaffinity(self.pid) == {0, 1, 2, 3}, "CHILD_AFFINITY")
        need(kernel(Path(f"/proc/{self.pid}/cgroup")) == "0::" + self.owner.cgroup_relative, "CHILD_CGROUP")
        if self.poll() is None:
            try:
                executable = Path(f"/proc/{self.pid}/exe").stat()
            except FileNotFoundError:
                self.confirm_exit_after_executable_disappeared()
            else:
                expected = self.owner.images[Path(self.argv[0])][1]
                need((executable.st_dev, executable.st_ino) == expected[:2], "CHILD_EXECUTABLE_INODE")
        need(self.output.stat().st_size <= MAX_LOG, "CHILD_LOG_LIMIT")
        if self.error is not None:
            need(self.error.stat().st_size <= MAX_LOG, "CHILD_ERROR_LOG_LIMIT")

    def send_signal(self, number):
        self.check()
        need(number == signal.SIGTERM, "ONLY_NORMAL_WORK_SIGNAL")
        signal.pidfd_send_signal(self.pidfd, number)
        self.row["termination_signal"] = number

    def wait(self, timeout):
        if self.returncode is not None:
            need(not self.members(), "REAPED_CHILD_DESCENDANTS")
            return self.returncode
        until = time.monotonic() + min(timeout, self.owner.budget.remaining())
        while self.poll() is None:
            self.check()
            need(time.monotonic() < until, "OWNED_CHILD_TIMEOUT")
            self.owner.budget.remaining()
            time.sleep(0.05)
        need(not [x for x in self.members() if x["pid"] != self.pid], "OWNED_CHILD_LEFT_DESCENDANT")
        code = self.process.wait(timeout=1)
        self.stdout.close()
        if self.stderr is not self.stdout:
            self.stderr.close()
        self.row.update(exit_code=code, terminal="DIRECT_CHILD_REAPED")
        try:
            self.row["log_sha256"] = consume(self.output, MAX_LOG, self.owner.budget.remaining, empty=True)[1]
        finally:
            os.close(self.pidfd)
            self.pidfd = None
            self.owner.flush()
        return code

    def failure_cleanup(self):
        if self.returncode is not None:
            need(not self.members(), "REAPED_CHILD_DESCENDANTS")
            return
        # Popen retains the unreaped session leader even if metadata acquisition
        # failed. Group signals are confined to that exact newly created session.
        if self.row["start_ticks"] is not None:
            need(process_fields(self.pid)[19] == self.row["start_ticks"], "CLEANUP_RETAINED_CHILD_IDENTITY")
        for number, seconds in [(signal.SIGTERM, 8), (signal.SIGKILL, 3)]:
            if self.poll() is not None and not [x for x in self.members() if x["pid"] != self.pid]:
                break
            os.killpg(self.pid, number)
            self.row["failure_cleanup_signal"] = number
            until = time.monotonic() + min(seconds, self.owner.budget.remaining())
            while time.monotonic() < until:
                if self.poll() is not None and not [x for x in self.members() if x["pid"] != self.pid]:
                    break
                time.sleep(0.05)
        if self.pidfd is None:
            self.pidfd = os.pidfd_open(self.pid)
        self.wait(min(3, self.owner.budget.remaining()))


def experiment_class(base):
    class Experiment(base.Experiment):
        def __init__(self, contract, run, cgroup, budget):
            # Do not invoke the legacy constructor, provisioning or launch path.
            self.contract, self.run, self.cgroup, self.budget = contract, run, cgroup, budget
            self.cgroup_relative = "/" + str(cgroup.relative_to("/sys/fs/cgroup"))
            self.boot = kernel(Path("/proc/sys/kernel/random/boot_id"))
            self.engine_home, self.guard = run / "engine", run / "native-guard"
            self.genesis = self.engine_home / "config/genesis.json"
            self.evidence = run / "evidence"
            self.processes, self.records, self.commands, self.checks, self.children = [], [], [], [], []
            self.generation, self.http_count, self.http_bytes = 0, 0, 0
            self.created, self.finalized = False, False
            self.public, self.images, self.immutable = {}, {}, {}
            self.genesis_sha = self.config_sha = None
            self.expected_info, self.last_stopped_guard = None, None
            self.identity = {"schema": "cec-abci-p3-run-v0", "canonical_path": str(run),
                             "nonce": contract["run_id"], "mode": contract["mode"]}
            self.args = types.SimpleNamespace(mode=contract["mode"])
            self.abci_port, self.rpc_port, self.p2p_port = (contract["ports"][name] for name in ["abci", "rpc", "p2p"])
            self.manifest = {"schema": "cec-ironwood-abci-smoke-result-v1", "status": "RUNNING",
                "scope": "fresh guarded n1 ABCI crash/replay component; not n4/fault-tolerance acceptance",
                "run": str(run), "run_id": contract["run_id"], "mode": contract["mode"],
                "work_seconds": WORK_SECONDS, "cleanup_seconds": CLEANUP_SECONDS,
                "private_wallet_storage": "owner-only disposable P3 witness files, not operational wallet storage",
                "checks": self.checks, "commands": self.commands, "processes": self.records,
                "profile_identity": contract["profile_identity"], "reviewed_input": contract,
                "guard_history": [], "info_observations": [], "normal_exports": [], "declared_crash_outcomes": []}

        def initialize(self):
            self.run.mkdir(mode=0o700)
            self.created = True
            self.evidence.mkdir(mode=0o700)
            (self.run / "bin").mkdir(mode=0o700)
            write_new(self.run / "CEC_RUN.json", encoded(self.identity))
            self.flush()
            for role, row in self.contract["binaries"].items():
                destination = self.run / "bin" / role
                with destination.open("xb") as output:
                    _, actual = consume(Path(row["path"]), MAX_BINARY, self.budget.check,
                                        private=True, destination=output)
                    output.flush()
                    os.fsync(output.fileno())
                need(actual == row["sha256"], "FROZEN_IMAGE_HASH")
                destination.chmod(0o500)
                fd, info = open_regular(destination, MAX_BINARY, private=True)
                self.images[destination] = (fd, metadata(info), actual)
                setattr(self.args, role, destination)
            identity = parse(self.command("compiled-profile-before-entropy",
                [str(self.args.generator), "__profile_identity"], 30).stdout)
            need(identity == self.contract["profile_identity"], "COMPILED_IRONWOOD_PROFILE_BEFORE_ENTROPY")
            held = []
            try:
                for port in self.contract["ports"].values():
                    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    held.append(stream)
                    stream.bind(("127.0.0.1", port))
                    stream.listen(1)
            finally:
                for stream in held:
                    stream.close()
            self.passed("qualified compiled Ironwood profile before fresh key generation")

        def flush(self):
            if self.created and self.evidence.exists():
                if self.manifest["status"] == "PASS" and not self.finalized:
                    self.manifest["status"] = "RUNNING"
                save(self.evidence / "manifest.json", self.manifest)
                save(self.run / "processes.json", self.records)

        def checked_identity(self):
            self.budget.remaining()
            directory(self.run)
            need(parse(read(self.run / "CEC_RUN.json", private=True)) == self.identity, "RUN_SENTINEL_CHANGED")
            for path, expected in self.immutable.items():
                need(consume(path, MAX_LOG, self.budget.remaining, private=True)[1] == expected, "FROZEN_RUN_FILE_CHANGED")

        def command(self, name, argv, timeout=180, success=True):
            self.checked_identity()
            need(re.fullmatch("[a-z0-9-]{1,80}", name) and 0 < timeout <= 300, "HELPER_COMMAND_BOUND")
            started = time.monotonic()
            output, error = self.evidence / (name + ".stdout"), self.evidence / (name + ".stderr")
            child = Child(self, "helper", argv, output, error)
            code = child.wait(min(timeout, self.budget.check()))
            stdout = read(output, MAX_LOG, self.budget.check, private=True, empty=True)
            stderr = read(error, MAX_LOG, self.budget.check, private=True, empty=True)
            self.commands.append({"name": name, "argv": argv, "exit_code": code,
                "seconds": time.monotonic()-started, "timeout_seconds": timeout,
                "stdout_sha256": sha(stdout), "stderr_sha256": sha(stderr), "expected_success": success})
            self.flush()
            # CliResult main returns1 for the original observer refusal cases.
            # Signals, Rust panic101 or another abnormal exit are not rejection.
            need(code == (0 if success else 1), "HELPER_UNEXPECTED_EXIT_PRIVATE_LOG")
            return subprocess.CompletedProcess(argv, code, stdout, stderr)

        def passed(self, name, **evidence):
            self.budget.check()
            need(len(self.checks) < 64, "CHECK_CENSUS_BOUND")
            super().passed(name, **evidence)

        def guard_args(self, command):
            argv = [str(self.args.guard), command, "--home", str(self.engine_home), "--guard-dir", str(self.guard)]
            if command != "provision":
                argv += ["--run-id", self.contract["run_id"], "--cec-config-hash", self.public["config_hash"],
                         "--genesis-sha256", self.genesis_sha]
            return argv

        def prepare(self):
            provision = parse(self.command("fresh-guard-provision", self.guard_args("provision"), 30).stdout)
            need(set(provision) == {"schema", "public_key_hex", "node_id"}
                 and provision["schema"] == "cec-native-guard-provision-v0"
                 and hex_id(provision["public_key_hex"]) and hex_id(provision["node_id"], 40), "NATIVE_FRESH_PUBLIC_IDENTITIES")
            retained = {path: consume(path, MAX_JSON, self.budget.check, private=True)[1] for path in
                [self.engine_home / "config/priv_validator_key.json", self.engine_home / "config/node_key.json",
                 self.engine_home / "data/priv_validator_state.json", self.guard / "journal.bin"]}
            self.command("original-native-init", [str(self.args.engine), "init", "--home", str(self.engine_home)], 30)
            need(all(consume(path, MAX_JSON, self.budget.check, private=True)[1] == value
                     for path, value in retained.items()), "ORIGINAL_INIT_CHANGED_PROVISIONED_AUTHORITY")
            # Original init writes its new public config/genesis0644. Restrict
            # only these fresh files; provisioned key/state bytes stay exact.
            for path in [self.genesis, self.engine_home / "config/config.toml"]:
                fd, info = open_regular(path, MAX_JSON)
                try:
                    need(info.st_uid == os.getuid(), "FRESH_NATIVE_PUBLIC_FILE_OWNER")
                    os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)
            transport = self.run / "transport"
            (transport / "config").mkdir(mode=0o700, parents=True)
            self.command("separate-transport-key", [str(self.args.engine), "gen-node-key", "--home", str(transport)], 30)
            key = parse(read(transport / "config/node_key.json", private=True))
            secret = base64.b64decode(key["priv_key"]["value"], validate=True)
            need(len(secret) == 64, "TRANSPORT_KEY_LENGTH")
            transport_public = secret[32:]
            peer = base.transport_peer_id(transport_public)
            del key, secret
            genesis = parse(read(self.genesis, private=True))
            need(len(genesis["validators"]) == 1, "ONE_NATIVE_VALIDATOR")
            native_public = base64.b64decode(genesis["validators"][0]["pub_key"]["value"], validate=True)
            need(native_public.hex() == provision["public_key_hex"] and transport_public != native_public,
                 "NATIVE_TRANSPORT_IDENTITY_BINDING")
            self.command("genuine-fixture", [str(self.args.fixture), "generate", str(self.run),
                native_public.hex(), peer, self.args.mode], 300)
            self.public = parse(read(self.run / "fixture-public.json", private=True))
            descriptor = parse(read(self.run / "network-descriptor.json", private=True))
            need(descriptor["mode"] == self.args.mode and descriptor["profile_id_hex"]
                 == self.contract["profile_identity"]["profile_id_hex"] and len(descriptor["roster"]) == 1
                 and descriptor["roster"][0]["comet_public_key_hex"] == native_public.hex()
                 and descriptor["roster"][0]["transport_peer_id"] == peer
                 and descriptor["roster"][0]["cec_public_key_hex"] not in {native_public.hex(), transport_public.hex()},
                 "GENUINE_FIXTURE_CONTEXT_AND_SEPARATE_KEYS")
            for name in PROFILE_FILES:
                path = self.run / "profile" / name
                actual = consume(path, MAX_LOG, self.budget.check, private=True)[1]
                need(actual == self.contract["profile_identity"]["artifact_sha256"][name], "FIXTURE_EMBEDDED_PROFILE_JOIN")
                self.immutable[path] = actual
            genesis.update(chain_id=self.public["chain_id"], initial_height="1",
                           app_state=parse(read(self.run / "app-state.json", private=True)))
            genesis["consensus_params"]["block"].update(max_bytes="262144", max_gas="-1")
            genesis["consensus_params"]["evidence"]["max_bytes"] = "8192"
            genesis["consensus_params"].setdefault("abci", {})["vote_extensions_enable_height"] = "0"
            genesis["consensus_params"].setdefault("version", {})["app"] = "0"
            save(self.genesis, genesis)
            config = self.engine_home / "config/config.toml"
            # CEC changes app_hash at each height; native proof blocks bypass the
            # empty-block interval. Bound commit cadence itself before guard bind.
            configured = base.configure(read(config, private=True).decode(), {
                ("", "proxy_app"): f'"tcp://127.0.0.1:{self.abci_port}"',
                ("", "moniker"): '"cec-ironwood-p3"', ("", "log_level"): '"info"',
                ("", "log_format"): '"json"', ("", "priv_validator_laddr"): '""',
                ("rpc", "laddr"): f'"tcp://127.0.0.1:{self.rpc_port}"', ("rpc", "pprof_laddr"): '""',
                ("rpc", "grpc_laddr"): '""', ("p2p", "laddr"): f'"tcp://127.0.0.1:{self.p2p_port}"',
                ("p2p", "external_address"): '""', ("p2p", "seeds"): '""', ("p2p", "persistent_peers"): '""',
                ("p2p", "pex"): "false", ("p2p", "max_num_inbound_peers"): "0", ("p2p", "max_num_outbound_peers"): "0",
                ("consensus", "create_empty_blocks"): "true", ("consensus", "create_empty_blocks_interval"): '"5s"',
                ("consensus", "timeout_commit"): '"5s"', ("instrumentation", "prometheus"): "false"})
            config.write_text(configured)
            with config.open("rb") as stream:
                os.fsync(stream.fileno())
            self.genesis_sha, self.config_sha = (consume(path, MAX_JSON, self.budget.check, private=True)[1]
                                                 for path in [self.genesis, config])
            binding = parse(self.command("fresh-guard-bind", self.guard_args("bind"), 30).stdout)
            need(binding == {"schema": "cec-native-guard-bind-v0", "status": "BOUND", "run_id": self.contract["run_id"]}, "GUARD_BIND_RESULT")
            for path in [self.genesis, config, self.engine_home / "config/priv_validator_key.json",
                         self.engine_home / "config/node_key.json", self.run / "network-descriptor.json",
                         self.run / "genesis-metadata.json", self.run / "genesis-bundles.bin",
                         self.run / "fixture-public.json", self.run / "app-state.json"]:
                self.immutable[path] = consume(path, MAX_LOG, self.budget.check, private=True)[1]
                # The native guard requires existing native key files0600.
                path.chmod(0o600 if path.name in {"priv_validator_key.json", "node_key.json"} else 0o400)
            for path in self.immutable:
                if path.parent == self.run / "profile":
                    path.chmod(0o400)
            self.manifest.update(chain_id=self.public["chain_id"], config_hash=self.public["config_hash"],
                                 genesis_sha256=self.genesis_sha, native_config_sha256=self.config_sha,
                                 native_public=provision, cec_public_key_hex=descriptor["roster"][0]["cec_public_key_hex"])
            self.guard_snapshot("fresh-bound")
            self.passed("fresh genuine genesis, separate keys, key possession and durable votes", config_hash=self.public["config_hash"])

        def guard_snapshot(self, name):
            need(not any(c.role == "engine" and c.returncode is None for c in self.children), "GUARD_READ_ONLY_WHILE_STOPPED")
            raw = read(self.guard / "journal.bin", MAX_LOG, self.budget.remaining, private=True)
            offset, sequence, tip, pending, last_state = 0, 0, "00" * 32, None, None
            while offset < len(raw):
                self.budget.remaining()
                need(sequence < 16384 and offset + 4 <= len(raw), "COMPLETE_NATIVE_JOURNAL_BOUND")
                size = int.from_bytes(raw[offset:offset+4], "big")
                need(0 < size <= MAX_JSON and offset + size + 36 <= len(raw), "COMPLETE_NATIVE_JOURNAL_FRAME")
                body, checksum = raw[offset+4:offset+4+size], raw[offset+4+size:offset+36+size]
                row = parse(body)
                need(sha(body) == checksum.hex() and set(row) == {"sequence", "previous", "kind", "data"}
                     and row["sequence"] == sequence + 1 and row["previous"] == tip, "NATIVE_JOURNAL_HASH_CHAIN")
                kind, data = row["kind"], row["data"]
                if sequence == 0:
                    need(kind == "CREATE" and data["home"] == str(self.engine_home)
                         and data["guard_directory"] == str(self.guard), "NATIVE_CREATE_IDENTITY")
                    last_state = bytes.fromhex(data["initial_state_hex"])
                elif sequence == 1:
                    need(kind == "BIND" and data["run_id"] == self.contract["run_id"]
                         and data["genesis_sha256"] == self.genesis_sha and data["native_config_sha256"] == self.config_sha
                         and data["cec_config_hash"] == self.public["config_hash"], "NATIVE_BIND_CONTEXT")
                elif kind == "PREPARE":
                    need(pending is None and data["previous_state_sha256"] == sha(last_state), "NATIVE_INTENT_PREVIOUS_STATE")
                    pending = row["sequence"]
                elif kind in {"COMMIT", "REJECT"}:
                    need(pending is not None and data["intent_sequence"] == pending, "NATIVE_INTENT_RESULT")
                    if kind == "COMMIT":
                        last_state = bytes.fromhex(data["native_state_hex"])
                    else:
                        need(data["state_sha256"] == sha(last_state), "NATIVE_REJECT_PRESERVES_STATE")
                    pending = None
                else:
                    raise Failure("UNEXPECTED_NATIVE_JOURNAL_RECORD")
                sequence, tip, offset = row["sequence"], checksum.hex(), offset + size + 36
            need(sequence >= 2 and pending is None, "NO_INCOMPLETE_NATIVE_SIGNING_INTENT")
            native_state = read(self.engine_home / "data/priv_validator_state.json", MAX_JSON, self.budget.remaining, private=True)
            need(native_state == last_state, "RETAINED_NATIVE_STATE_EQUALS_COMPLETE_JOURNAL")
            if self.last_stopped_guard:
                old = self.last_stopped_guard
                need(len(raw) >= old["bytes"] and sha(raw[:old["bytes"]]) == old["sha256"], "NATIVE_HISTORY_PREFIX_IMMUTABLE")
            result = {"name": name, "bytes": len(raw), "sha256": sha(raw), "sequence": sequence,
                      "state_sha256": sha(native_state), "native_height": parse(native_state)["height"],
                      "scope": "complete framing/state/prefix check; native semantic verification occurs on guarded startup"}
            self.last_stopped_guard = result
            self.manifest["guard_history"].append(result)
            self.flush()
            return result

        def start(self, kind, crash=None):
            self.checked_identity()
            need(kind in {"application", "engine"}, "DAEMON_KIND")
            if kind == "engine":
                self.guard_snapshot("before-native-start-" + str(self.generation))
                argv = self.guard_args("start")
            else:
                argv = [str(self.args.crash if crash else self.args.node)]
                if crash:
                    need(crash[0] in {"stage", "commit"} and hex_id(crash[1]), "TEST_ONLY_CRASH_ENTRY")
                    argv += ["--crash-after-" + crash[0] + "-entry-sha256", crash[1], "--events",
                             str(self.evidence / f"crash-events-{self.generation}.jsonl")]
                argv += self.node_args()
            child = Child(self, kind, argv, self.evidence / f"{kind}-{self.generation}.log")
            child.row.update(generation=self.generation, expected_exit=(86 if crash[0] == "stage" else 87) if crash else None)
            self.processes.append((child, child.row, child.stdout))
            self.flush()
            return child

        def start_pair(self, crash=None):
            self.generation += 1
            need(self.generation <= 6 and not self.processes, "FINITE_NATIVE_GENERATIONS")
            app = self.start("application", crash)
            until = time.monotonic() + min(90, self.budget.check())
            while True:
                need(app.poll() is None, "APPLICATION_STARTUP_EXIT")
                try:
                    info = self.info()
                    break
                except (ConnectionRefusedError, ConnectionResetError):
                    need(time.monotonic() < until, "APPLICATION_STARTUP_DEADLINE")
                    time.sleep(0.1)
            if self.expected_info is not None:
                need(info == self.expected_info, "INFO_RESTART_EXPOSES_EXACT_COMMITTED_HEAD")
            self.manifest["info_observations"].append({"generation": self.generation, "before_native_handshake": info})
            self.start("engine")
            return app

        def healthy(self):
            self.budget.check()
            for child, _, _ in self.processes:
                need(child.poll() is None, "UNEXPECTED_DAEMON_EXIT")
                child.check()

        def rpc(self, method, **parameters):
            self.budget.check()
            self.http_count += 1
            need(self.http_count <= MAX_HTTP and method in {"status", "abci_query", "broadcast_tx_sync", "block", "commit"}, "FIXED_RPC_BOUND")
            url = f"http://127.0.0.1:{self.rpc_port}/{method}"
            if parameters:
                url += "?" + urllib.parse.urlencode(parameters)
            # Disable environment proxy routing; native RPC is fixed loopback.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(url, timeout=min(2, self.budget.check())) as response:
                raw = response.read(MAX_JSON + 1)
            need(len(raw) <= MAX_JSON, "RPC_RESPONSE_BOUND")
            self.http_bytes += len(raw)
            need(self.http_bytes <= 64 * 1024**2, "WHOLE_RUN_RPC_BYTE_BOUND")
            value = parse(raw)
            need(type(value) is dict and "error" not in value and "result" in value, "NATIVE_RPC_ERROR")
            result = value["result"]
            if method == "status":
                need(result["node_info"]["network"] == self.public["chain_id"]
                     and result["node_info"]["id"] == self.manifest["native_public"]["node_id"]
                     and 0 <= int(result["sync_info"]["latest_block_height"]) <= MAX_HEIGHT, "RPC_NATIVE_IDENTITY_HEIGHT")
            return result

        def state(self):
            value = super().state()
            need(type(value) is dict and set(value) == {"config_hash", "height", "state_hash", "root", "tree_size",
                    "spent_count", "issued_atomic", "burned_atomic"}
                 and value["config_hash"] == self.public["config_hash"]
                 and all(type(value[key]) is int and value[key] >= 0 for key in ["height", "tree_size", "spent_count"])
                 and value["height"] <= MAX_HEIGHT and hex_id(value["state_hash"]) and hex_id(value["root"])
                 and value["issued_atomic"] == "200" and value["burned_atomic"] in {"0", "1", "2", "3"},
                 "EXACT_LIVE_COMMITTED_STATE_SCHEMA")
            return value

        def info(self):
            until = time.monotonic() + min(2, self.budget.check())
            def varint(stream):
                result = 0
                for index in range(10):
                    byte = stream.read(1)
                    need(len(byte) == 1, "INFO_VARINT_EOF")
                    result |= (byte[0] & 127) << (7 * index)
                    if byte[0] < 128:
                        return result
                raise Failure("INFO_VARINT_LIMIT")
            def fields(raw):
                stream, result = io.BytesIO(raw), {}
                while stream.tell() < len(raw):
                    key = varint(stream)
                    need(key >> 3 not in result and key > 0, "INFO_DUPLICATE_FIELD")
                    if key & 7 == 0:
                        value = varint(stream)
                    else:
                        need(key & 7 == 2, "INFO_WIRE_TYPE")
                        length = varint(stream)
                        need(length <= 65536, "INFO_FIELD_BOUND")
                        value = stream.read(length)
                        need(len(value) == length, "INFO_FIELD_EOF")
                    result[key >> 3] = value
                return result
            with socket.create_connection(("127.0.0.1", self.abci_port), timeout=min(2, self.budget.check())) as stream:
                stream.sendall(b"\x02\x1a\x00")
                class Reader:
                    def read(_, size):
                        chunks = bytearray()
                        while len(chunks) < size:
                            remaining = until - time.monotonic()
                            need(remaining > 0, "INFO_ABSOLUTE_DEADLINE")
                            stream.settimeout(remaining)
                            part = stream.recv(size-len(chunks))
                            if not part:
                                break
                            chunks.extend(part)
                        return bytes(chunks)
                reader = Reader()
                length = varint(reader)
                need(0 < length <= 65536, "INFO_FRAME_BOUND")
                raw = reader.read(length)
                need(len(raw) == length, "INFO_FRAME_EOF")
                response = fields(raw)
                need(set(response) == {4}, "EXACT_INFO_RESPONSE_VARIANT")
                value = fields(response[4])
                height, state_hash = value.get(4, 0), value.get(5, b"")
                need(type(height) is int and 0 <= height <= MAX_HEIGHT and len(state_hash) == 32, "INFO_COMMITTED_IDENTITY")
                return {"height": height, "state_hash": state_hash.hex()}

        def direct_info_height(self):
            return self.info()["height"]

        def stop_engine(self):
            active = [c for c, _, _ in self.processes if c.role == "engine"]
            need(len(active) == 1, "EXACT_ONE_OWNED_ENGINE")
            engine = active[0]
            need(engine.poll() is None, "ENGINE_MUST_BE_LIVE_BEFORE_NORMAL_STOP")
            engine.send_signal(signal.SIGTERM)
            need(engine.wait(20) == 0, "NORMAL_GUARDED_ENGINE_EXIT_ZERO")
            self.guard_snapshot("after-native-stop-" + str(self.generation))

        def stop_declared_crash(self, app, engine):
            # A deliberate ABCI process crash makes the unchanged native proxy
            # self-terminate. This branch is neither graceful shutdown nor an
            # exemption to the production guard's fail-closed policy.
            expected = app.row["expected_exit"]
            need((self.generation, expected) in {(3, 86), (5, 87)}
                 and app.row["generation"] == engine.row["generation"] == self.generation,
                 "EXACT_DECLARED_CRASH_GENERATION")
            kind, filename = ("stage", "entry-2.bin") if expected == 86 else ("commit", "entry-3.bin")
            entry_sha = consume(self.run / filename, MAX_JSON, self.budget.check, private=True)[1]
            event_path = self.evidence / f"crash-events-{self.generation}.jsonl"
            need(app.argv == [str(self.args.crash), "--crash-after-" + kind + "-entry-sha256", entry_sha,
                              "--events", str(event_path), *self.node_args()]
                 and engine.argv == self.guard_args("start")
                 and app.row["termination_signal"] is None and app.row.get("failure_cleanup_signal") is None,
                 "EXACT_CRASH_CHILD_ENTRY_AND_CONTEXT")
            app_code = app.wait(10)
            need(app_code == expected, "EXACT_TEST_ONLY_CRASH_EXIT")
            event = declared_crash_event(read(event_path, MAX_JSON, self.budget.check, private=True),
                                         expected, self.budget.check)
            until = time.monotonic() + min(20, self.budget.check())
            code = engine.wait(max(0.001, until - time.monotonic()))
            self.budget.check()
            need(time.monotonic() < until, "DECLARED_NATIVE_EXIT_DEADLINE")
            raw = read(engine.output, MAX_LOG, self.budget.check, private=True)
            outcome = native_disconnect_outcome(raw, expected_exit=expected, application_exit=app_code,
                engine_exit=code, event=event, abci_port=self.abci_port, rpc_port=self.rpc_port,
                engine_signal=engine.row["termination_signal"], cleanup_signal=engine.row.get("failure_cleanup_signal"),
                check=self.budget.check)
            self.budget.check()
            need(time.monotonic() < until, "DECLARED_NATIVE_EXIT_DEADLINE")
            need(outcome["native_log_sha256"] == engine.row["log_sha256"], "REAPED_CRASH_LOG_UNCHANGED")
            self.guard_snapshot("after-declared-native-crash-" + str(self.generation))
            outcome.update(generation=self.generation, native_log=engine.output.name,
                           cec_inspection="REQUIRES_STOPPED_RECOVERY_INSPECT_AND_DURABLE_EVENT_JOIN")
            self.manifest["declared_crash_outcomes"].append(outcome)

        def stop(self):
            if not self.processes:
                return
            self.checked_identity()
            engine = next(c for c, _, _ in self.processes if c.role == "engine")
            app = next(c for c, _, _ in self.processes if c.role == "application")
            expected = app.row["expected_exit"]
            if expected is None:
                if engine.returncode is None:
                    self.stop_engine()
                else:
                    need(engine.returncode == 0 and engine.row["termination_signal"] == signal.SIGTERM,
                         "NORMAL_ENGINE_ALREADY_REAPED_AFTER_SIGTERM_ZERO")
                need(app.poll() is None, "APPLICATION_MUST_REMAIN_ALIVE_THROUGH_ENGINE_STOP")
                self.expected_info = self.info()
                app.send_signal(signal.SIGTERM)
                # The existing blocking ABCI binary has no signal handler. This
                # is observed SIGTERM (-15), never mislabeled as an exit0.
                need(app.wait(10) == -signal.SIGTERM, "ABCI_APPLICATION_EXPECTED_SIGTERM")
            else:
                self.stop_declared_crash(app, engine)
            self.processes.clear()
            self.flush()

        def inspect(self, name):
            value = super().inspect(name)
            need(value["signing_halted"] is False and 0 <= value["height"] <= MAX_HEIGHT, "STOPPED_CEC_HEAD_NOT_HALTED")
            self.expected_info = {key: value[key] for key in ["height", "state_hash"]}
            if name in {"after-stage-crash", "after-commit-crash"}:
                expected = 86 if name == "after-stage-crash" else 87
                event = declared_crash_event(read(self.evidence / f"crash-events-{self.generation}.jsonl",
                    MAX_JSON, self.budget.check, private=True), expected, self.budget.check)
                outcome = next(row for row in self.manifest["declared_crash_outcomes"] if row["generation"] == self.generation)
                need(event == outcome["durable_event"], "DURABLE_CRASH_EVENT_UNCHANGED")
                if name == "after-stage-crash":
                    need(event["phase"] == "AFTER_DURABLE_STAGE" and event["committed_height"] == value["height"]
                         and event["height"] == value["prepared"]["height"]
                         and event["state_hash"] == value["prepared"]["state_hash"], "DURABLE_STAGE_INFO_TIMING")
                else:
                    need(event["phase"] == "AFTER_DURABLE_COMMIT_BEFORE_REPLY" and event["height"] == value["height"]
                         and event["state_hash"] == value["state_hash"] and value["prepared"] is None, "DURABLE_COMMIT_INFO_TIMING")
                self.manifest["info_observations"].append({"stopped_after": name, "durable_event": event,
                                                           "committed_info": self.expected_info})
                outcome["cec_inspection"] = "STOPPED_RECOVERY_INSPECT_DURABLE_EVENT_JOIN_PASSED"
            return value

        def frozen_export(self, name):
            # No native pause/kill and no capture retry. A head race is a retained
            # FAIL. Five-second commit spacing is declared before the guard bind.
            self.wait_height(1)
            before = self.state()
            height = int(self.rpc("status")["sync_info"]["latest_block_height"])
            need(before["height"] == height and 1 <= height <= MAX_HEIGHT, "EXPORT_INITIAL_HEAD_ALIGNMENT")
            folder = self.evidence / name
            folder.mkdir(mode=0o700)
            for current in range(1, height + 1):
                self.healthy()
                base.write_json(folder / f"block-{current}.json", self.rpc("block", height=str(current)))
                base.write_json(folder / f"commit-{current}.json", self.rpc("commit", height=str(current)))
            need(self.info() == {"height": height, "state_hash": before["state_hash"]}, "EXPORT_INFO_BEFORE_NORMAL_STOP")
            self.stop_engine()
            after = self.info()
            need(after == {"height": height, "state_hash": before["state_hash"]}, "EXPORT_STOPPED_INFO_EXACT_EQUALITY")
            self.stop()
            head = self.inspect(name + "-head")
            need(head["height"] == height and head["state_hash"] == before["state_hash"]
                 and head["root"] == before["root"] and head["tree_size"] == before["tree_size"]
                 and head["prepared"] is None, "STOPPED_EXPORT_INSPECT_EXACT_EQUALITY")
            self.manifest["normal_exports"].append({"name": name, "height": height, "info_before": after,
                                                   "state_before": before, "stopped_head": head,
                                                   "engine_signal": "SIGTERM", "engine_exit_code": 0})
            self.flush()
            return folder, head

        def replay(self, name, blocks, height, **options):
            need(1 <= height <= MAX_HEIGHT, "REPLAY_HEIGHT_BOUND")
            result = super().replay(name, blocks, height, **options)
            if result is not None:
                exported = next(row for row in self.manifest["normal_exports"] if row["name"] == blocks.name)
                expected = exported["state_before"]
                need(all(result[field] == expected[field] for field in
                    ["height", "state_hash", "root", "tree_size", "spent_count", "issued_atomic", "burned_atomic"])
                    and result["verified_blocks"] == height, "FULL_SIGNED_REPLAY_MONETARY_EQUALITY")
            return result

        def timing(self):
            replay = parse(read(self.evidence / "final-observer.json", private=True))
            height = replay["height"]
            transcript = self.command("native-final-transcript", [str(self.args.helper), "--genesis", str(self.genesis),
                "--genesis-sha256", self.genesis_sha, "--blocks", str(self.evidence / "final-blocks"), "--height", str(height)], 120)
            rows = [parse(line) for line in transcript.stdout.splitlines()]
            need(len(rows) == height + 2 and rows[-1]["verified_height"] == height, "NATIVE_FINAL_TRANSCRIPT_COMPLETE")
            executed = {0: self.public["genesis_state_hash"]}
            log_hashes = {}
            for path in sorted(self.evidence.glob("engine-*.log")):
                raw = read(path, MAX_LOG, self.budget.check, private=True)
                log_hashes[path.name] = sha(raw)
                declared = [row for row in self.manifest["declared_crash_outcomes"] if row["native_log"] == path.name]
                need(len(declared) <= 1 and (not declared or declared[0]["native_log_sha256"] == sha(raw)),
                     "TIMING_DECLARED_CRASH_LOG_HASH_UNCHANGED")
                # Only an exact final marker on an already-validated, unchanged
                # crash log can be skipped; every h-1 comparison stays intact.
                native_finalize_results(native_timing_events(raw,
                    declared[0]["native_log_sha256"] if declared else None, self.budget.check), executed,
                    self.budget.check)
            need(set(range(height + 1)).issubset(executed), "NATIVE_FINALIZE_CENSUS_COMPLETE")
            timing = []
            for block in rows[1:-1]:
                number = block["height"]
                need(executed[number - 1] == block["header_app_hash_hex"], "SIGNED_HEADER_PREVIOUS_HEIGHT_HASH_TIMING")
                timing.append({"header_height": number, "application_result_height": number - 1,
                               "state_hash": executed[number - 1]})
            need(executed[height] == replay["state_hash"], "FINAL_NATIVE_RESULT_EQUALS_RUST_REPLAY")
            write_new(self.evidence / "app-hash-timing.json", encoded({"comparisons": timing, "log_sha256": log_hashes}))
            self.passed("native signed header h carries exact prior FinalizeBlock result h-1", comparisons=len(timing))

        def final_identity(self):
            self.checked_identity()
            for path, (_, _, expected) in self.images.items():
                need(consume(path, MAX_BINARY, self.budget.remaining, private=True)[1] == expected, "FINAL_FROZEN_IMAGE_HASH")
            self.guard_snapshot("final-stopped")
            need(not self.processes and all(c.returncode is not None for c in self.children), "ALL_DIRECT_CHILDREN_REAPED")
            need(kernel(self.cgroup / "cgroup.procs").split() == [str(os.getpid())], "ONLY_CONTROLLER_REMAINS_IN_UNIT")
            outcomes = self.manifest["declared_crash_outcomes"]
            need(len(outcomes) == 2 and {row["generation"] for row in outcomes} == {3, 5}, "BOTH_DECLARED_CRASH_RECOVERIES_REQUIRED")
            for outcome in outcomes:
                restarted = [row for row in self.records if row["kind"] == "engine"
                             and row.get("generation") == outcome["generation"] + 1]
                need(len(restarted) == 1 and restarted[0]["exit_code"] == 0
                     and restarted[0]["termination_signal"] == signal.SIGTERM
                     and outcome["cec_inspection"] == "STOPPED_RECOVERY_INSPECT_DURABLE_EVENT_JOIN_PASSED",
                     "STRICT_GUARDED_RESTART_AND_RECOVERY_REQUIRED")
                # Reached only after unchanged base.execute, both full signed
                # monetary replays and the additional native h-1 checks passed.
                outcome["semantic_history_acceptance"] = "PASSED_AT_SUBSEQUENT_GUARDED_STARTUP_AND_ORIGINAL_REPLAY"

    return Experiment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--input-sha256", required=True)
    arguments = parser.parse_args()
    need(sys.flags.optimize == 0, "LEGACY_ASSERTIONS_MUST_BE_ENABLED")
    os.umask(0o077)
    budget, experiment, resources, ram = Budget(), None, None, None
    for number in [signal.SIGTERM, signal.SIGINT, signal.SIGALRM]:
        signal.signal(number, budget.signal)
    signal.setitimer(signal.ITIMER_REAL, WORK_SECONDS)
    failure, cleanup_errors = None, []
    try:
        contract, sources, run = checked_input(arguments.input.absolute(), arguments.input_sha256, budget)
        ram = load_source("ironwood_abci_ram", ROOT / "scripts/cec-ram-only.py", sources["scripts/cec-ram-only.py"])
        cgroup, resources = unit_limits(contract["unit"], ram)
        base = load_source("ironwood_abci_original", ROOT / "scripts/abci-cec-smoke.py", sources["scripts/abci-cec-smoke.py"])
        experiment = experiment_class(base)(contract, run, cgroup, budget)
        experiment.initialize()
        base.Experiment.execute(experiment)
        # The original PASS is provisional until added guard/timing/cleanup checks.
        experiment.manifest["status"] = "RUNNING"
        experiment.timing()
        # Cover the additional native transcript/timing files as well as the
        # original harness's earlier canary census; no raw evidence is exported.
        experiment.secret_scan()
        experiment.final_identity()
    except BaseException as error:
        failure = str(error) if type(error) is Failure else type(error).__name__
    finally:
        budget.cleanup()
        if experiment is not None and experiment.created:
            experiment.manifest["status"] = "RUNNING" if failure is None else "FAIL"
            for child in sorted(experiment.children, key=lambda c: c.role != "engine"):
                try:
                    child.failure_cleanup()
                except BaseException:
                    cleanup_errors.append("OWNED_CHILD_CLEANUP_INCOMPLETE")
            try:
                need(kernel(experiment.cgroup / "cgroup.procs").split() == [str(os.getpid())], "UNEXPECTED_DESCENDANT_AFTER_CLEANUP")
                resources["swap_after_cleanup"] = ram.zero_swap_snapshot(experiment.cgroup_relative)
                need(resources["swap_before"]["events"] == resources["swap_after_cleanup"]["events"], "SWAP_EVENTS_CHANGED")
            except BaseException:
                cleanup_errors.append("AFTER_CLEANUP_RESOURCE_READBACK_FAILED")
            for fd, _, _ in experiment.images.values():
                os.close(fd)
            status = "PASS" if failure is None and not cleanup_errors and not budget.signals else "FAIL"
            experiment.finalized = True
            experiment.manifest.update(status=status, failure=failure, cleanup_errors=cleanup_errors,
                resources=resources, duration_seconds=time.monotonic()-budget.started, received_signals=budget.signals,
                http_requests=experiment.http_count, http_response_bytes=experiment.http_bytes,
                external_closeout="required separately after controller/unit termination")
            experiment.flush()
            print(json.dumps({"status": status, "run": str(experiment.run), "mode": experiment.args.mode,
                              "result": str(experiment.evidence / "manifest.json"), "failure": failure,
                              "cleanup_errors": cleanup_errors}), flush=True)
        else:
            status = "FAIL"
            print(json.dumps({"status": status, "failure": failure, "before_run_creation": True}), flush=True)
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
