#!/usr/bin/env python3
"""Qualified Ironwood adapter for the unchanged five native-history cases.

This file never provisions or chooses a signer. The caller supplies one fresh
run and a reviewed input. Original case bodies, WAL witness and mutation oracles
are loaded from exact reviewed bytes. Historical source and runs stay untouched.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import types

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[3]))).resolve()
SUPPORT = ROOT.parent / "cec-support"
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
sys.dont_write_bytecode = True
SELF = "crates/cec-lab/tests/ironwood_native_history.py"
BASE = "crates/cec-lab/tests/native_history_faults.py"
AUDIT = "tools/engine-guard/ironwood_native_history_audit_test.go"
CANDIDATE = "0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1"
LAUNCHER = "ccd6952ddffccb2799f82ff2fea4c289349db2d4a0a1217725351fe97bce6e4a"
ENGINE_LOCK = "e2baac2cf25f770403d8f7808b877fd1809cd3f9efa146680126a0320b88a097"
UPSTREAM = "94d77f9f51a72e2b7d832798859f6222f08028f8"
GO_MOD = "de45a74f02eda50d5285a0a297993212586dc47f343482f5a3be49260062d6f6"
GO_SUM = "fcb08779131fa9ea99ad9e418585f67f3592a9b530ae53b0585b48bfb728f81a"
GO_BIN = "30969f97169d7f43fe6a085873d75613adc21e30818a8c61d95bd27275df4624"
AUDIT_SOURCE = "70c195270e06efee21ced06560f8589b8b00d623bc48deb06ec49b34e6f2b68d"
# Root fills only after the exact twelve-source build/vet/frame test is reviewed.
# No caller input, environment or CLI switch can supply this missing authority.
AUDITOR_BINARY_SHA256 = "4a7b006f852c2a2078db20920f58a5a39440e9e97601e0465126fe7186cf92c9"
SOURCE_PINS = {
    BASE: "fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c",
    AUDIT: AUDIT_SOURCE,
    "scripts/cec-lab": "34c465fd660e4bab2040861c2dc61267f210bfc29de7a3ed48dacca60c9ffe12",
    "scripts/cec-ram-only.py": "02e195c7c7c73809277ff6ebbda04a5ac59ef3b06a69301e4788292575f06228",
}
PRODUCTION = {
    "files.go": "bc30b56944e69e5aa868137f6cd6fd1064624eb2e5b33345c48acf9fa663a9a9",
    "journal.go": "20f9506f6838053d482bffc2c00cd8c4a49a3825563bfac3fdd2be0074258998",
    "guard.go": "c6034988650057b1c51ecb08bb6ebc29a5c16c90d33e748d0a402a6be92644a8",
    "provider.go": "3b764232d7be69f632ca524941465cb25228f4f1eb02e0a5424ef9c77ae70066",
    "main.go": "8ebf9cfac0e2aac9b9887661cb8fb38246f0e6786317e87fec18d92b3ed900c0",
    "sync_protocol.go": "a0f3acd6a47b9e272b1e522ccf0a5c224db113765adc98d630167b3e6440239d",
    "sync_control.go": "0a5c773a9d4ec08db4a0b4788614b8ddf08dfa84633f5357807cf327c259938c",
    "sync_socket.go": "a3486d89b05f50a222508f93e990b72fcc11ee3e0c13c0a015f025edb00e0171",
    "sync_lifecycle.go": "17f2605059267ba161aa046d9229dcc3c7607ccae52688586c68e946eb1532fd",
    "sync_native.go": "efc91fb7458077ca985da4fe5ce4a0e1904edcdb5de32acc9648b7553c5d7c3c",
    "native_storage.go": "9584a8106117b665259dd2f84d240604ceb88c897f6e63e47c9d65bddaeec82c",
    "native_storage_protocol.go": "25984e6695041d97e502511e2d84f04fc8b14569bb79b127b16182751f51e29a",
}
CASES = ("crash", "missing-state", "stale-state", "missing-journal", "stale-journal")
WORK_SECONDS, CLEANUP_SECONDS, OUTER_SECONDS = 300, 90, 480
MAX_JSON, MAX_IMAGE = 4 * 1024**2, 1024**3


class Failure(Exception):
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


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def hex_id(value, length=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns,
            meta.st_mode, meta.st_uid, meta.st_nlink)


def open_file(path, maximum, private=False):
    need(path.is_absolute() and path.resolve(strict=True) == path, "CANONICAL_SOURCE_OR_INPUT")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        meta = os.fstat(descriptor)
        need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and 0 <= meta.st_size <= maximum
             and meta.st_uid == os.getuid() and (not private or meta.st_mode & 0o077 == 0),
             "REGULAR_OWNED_BOUNDED_FILE")
        return descriptor, meta
    except BaseException:
        os.close(descriptor)
        raise


def read_file(path, maximum, clock, private=False):
    fd, meta = open_file(path, maximum, private)
    try:
        output = bytearray()
        while len(output) <= meta.st_size:
            clock()
            block = os.read(fd, min(65536, meta.st_size + 1 - len(output)))
            if not block:
                break
            output.extend(block)
            need(len(output) <= meta.st_size, "READ_FILE_GREW")
        need(len(output) == meta.st_size and identity(meta) == identity(os.fstat(fd)) == identity(path.lstat()),
             "READ_FILE_IDENTITY_CHANGED")
        return bytes(output)
    finally:
        os.close(fd)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def image_hash(fd, meta, path, clock):
    total, hashed = 0, hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while total <= meta.st_size:
        clock()
        block = os.read(fd, min(65536, meta.st_size + 1 - total))
        if not block:
            break
        total += len(block)
        need(total <= meta.st_size, "IMAGE_GREW")
        hashed.update(block)
    clock()
    need(total == meta.st_size and identity(meta) == identity(os.fstat(fd)) == identity(path.lstat()),
         "HELD_IMAGE_CHANGED")
    return hashed.hexdigest()


def load_source(name, path, raw):
    module = types.ModuleType(name)
    module.__file__, module.__package__ = str(path), ""
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


class Budget:
    def __init__(self):
        self.started = time.monotonic()
        self.deadline = self.started + WORK_SECONDS
        self.cleanup_deadline = None
        self.signals = []
        self.additional_signals = 0

    def remaining(self):
        need(self.cleanup_deadline is None and not self.signals, "WORK_STOP_REQUESTED")
        left = self.deadline - time.monotonic()
        need(left > 0, "ORIGINAL_CASE_DEADLINE")
        return left

    def interrupted(self, number, _frame):
        if len(self.signals) < 32:
            self.signals.append(number)
        else:
            self.additional_signals += 1
        if self.cleanup_deadline is None:
            raise Failure("BOUNDED_CASE_INTERRUPTED")

    def begin_cleanup(self):
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.cleanup_deadline = min(self.started + WORK_SECONDS + CLEANUP_SECONDS,
                                    time.monotonic() + CLEANUP_SECONDS)

    def cleanup_remaining(self):
        left = self.cleanup_deadline - time.monotonic()
        need(left > 0, "OWNED_CLEANUP_DEADLINE")
        return left


def kernel(path, maximum=65536):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "KERNEL_METADATA_BOUND")
    return raw.decode().strip()


def service_limits(unit, ram):
    need(type(unit) is str and re.fullmatch("cec-ironwood-history-[a-z0-9-]{1,48}\\.service", unit),
         "DEDICATED_HISTORY_UNIT")
    fields = ["Id", "MainPID", "ControlGroup", "ActiveState", "InvocationID", "RuntimeMaxUSec",
              "TimeoutStopUSec", "KillMode", "SendSIGKILL", "MemorySwapMax"]
    result = subprocess.run(["systemctl", "--user", "show", unit, "--property=" + ",".join(fields)],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=False)
    need(result.returncode == 0 and not result.stderr and len(result.stdout) <= 16384, "UNIT_PROPERTIES")
    props = pairs(line.split("=", 1) for line in result.stdout.decode().splitlines())
    actual = kernel(Path("/proc/self/cgroup"))
    need(actual.startswith("0::/user.slice/") and "\n" not in actual and actual.endswith("/" + unit)
         and props.get("Id") == unit and props.get("MainPID") == str(os.getpid())
         and props.get("ControlGroup") == actual[3:] and props.get("ActiveState") == "active"
         and props.get("RuntimeMaxUSec", "").replace(" ", "") == "7min"
         and props.get("TimeoutStopUSec", "").replace(" ", "") == "45s"
         and props.get("KillMode") == "mixed" and props.get("SendSIGKILL") == "yes"
         and props.get("MemorySwapMax") == "0", "WHOLE_TREE_WATCHDOG")
    group = Path("/sys/fs/cgroup") / actual[3:].lstrip("/")
    need(group.resolve(strict=True) == group, "CGROUP_PATH")
    cpu = kernel(group / "cpu.max").split()
    need(len(cpu) == 2 and all(re.fullmatch("[0-9]+", x) for x in cpu)
         and int(cpu[1]) > 0 and int(cpu[0]) == 4 * int(cpu[1])
         and sorted(os.sched_getaffinity(0)) == [4, 5, 6, 7]
         and kernel(group / "memory.max") == str(32 * 1024**3)
         and kernel(group / "pids.max") == "256", "EFFECTIVE_CPU_RAM_TASK_LIMITS")
    available = re.findall(r"^MemAvailable:\s+([0-9]+) kB$", kernel(Path("/proc/meminfo")), re.MULTILINE)
    need(len(available) == 1 and int(available[0]) * 1024 >= 48 * 1024**3, "FRESH_RAM_HEADROOM")
    return {"properties": props, "swap_before": ram.zero_swap_snapshot(actual[3:]),
            "swap_after_cleanup": None, "host_available_bytes": int(available[0]) * 1024}, group


def command_record(row, kind, build, budget):
    need(type(row) is dict and set(row) == {"record", "sha256"} and hex_id(row["sha256"]), "BUILD_RECORD_REFERENCE")
    path = Path(row["record"])
    need(path.is_relative_to(SUPPORT / "evidence"), "PUBLIC_BUILD_RECORD_SCOPE")
    raw = read_file(path, MAX_JSON, budget.remaining)
    need(sha(raw) == row["sha256"], "SUCCESSFUL_BUILD_RECORD_HASH")
    value = parse(raw)
    need(type(value) is dict and value.get("schema") == "cec-ironwood-native-history-command-v1"
         and value.get("kind") == kind and type(value.get("exit_code")) is int and value["exit_code"] == 0
         and value.get("status") == "TERMINAL" and type(value.get("duration_seconds")) in {int, float}
         and 0 <= value["duration_seconds"] <= 180 and value.get("timeout_seconds") == 180
         and value.get("ram_only") is True, "ACTUAL_SUCCESSFUL_COMMAND_REQUIRED")
    frozen = Path(build["frozen_source_directory"])
    files = [str(frozen / name) for name in PRODUCTION] + [str(frozen / Path(AUDIT).name)]
    go = str(ROOT / ".local/toolchains/go1.27.1/go/bin/go")
    binary = build["binary"]["path"]
    expected = {
        "compile": [go, "test", "-c", "-mod=readonly", "-p", "2", "-trimpath", "-buildvcs=false", "-o", binary, *files],
        "vet": [go, "vet", "-mod=readonly", "-p", "2", *files],
        "frame-test": [binary, "-test.run", "^TestNativeHistoryFrameBounds$", "-test.count=1", "-test.parallel=1", "-test.timeout=25s", "-test.v"],
    }[kind]
    need(value.get("argv") == expected and value.get("cwd") == str(SUPPORT / "upstream/cometbft-v0.38.26-cec-reference"),
         "EXACT_BUILD_COMMAND_SOURCE_CLOSURE")
    for field in ["stdout", "stderr", "ram_evidence"]:
        item = value.get(field)
        need(type(item) is dict and set(item) == {"path", "sha256"} and hex_id(item["sha256"]), "COMMAND_EVIDENCE_FIELDS")
        evidence = Path(item["path"])
        need(evidence.is_relative_to(SUPPORT / "evidence"), "PUBLIC_COMMAND_EVIDENCE_SCOPE")
        data = read_file(evidence, 4 * 1024**2, budget.remaining)
        need(sha(data) == item["sha256"], "COMMAND_EVIDENCE_HASH")
        if field == "stderr":
            need(not data.strip(), "BUILD_UNEXPECTED_STDERR")
        if kind == "frame-test" and field == "stdout":
            need(b"--- PASS: TestNativeHistoryFrameBounds" in data and data.rstrip().endswith(b"PASS")
                 and b"--- FAIL:" not in data and b"--- SKIP:" not in data, "ACTUAL_FRAME_TEST_NOT_SKIPPED")
        if field == "ram_evidence":
            ram = parse(data)
            need(type(ram) is dict and ram.get("status") == "PASS"
                 and type(ram.get("exit_code")) is int and ram["exit_code"] == 0
                 and ram.get("memory_swap_max") == "0" and ram.get("swap_before") == ram.get("swap_after") == 0
                 and ram.get("unit_absent") is True and ram.get("cgroup_absent") is True,
                 "REVIEWED_BUILD_ZERO_SWAP_CLOSEOUT")
    return {"kind": kind, "path": str(path), "sha256": row["sha256"]}


def checked_build(reference, candidate, budget):
    need(hex_id(AUDITOR_BINARY_SHA256), "ACTUAL_AUDITOR_BINARY_NOT_YET_QUALIFIED")
    need(type(reference) is dict and set(reference) == {"path", "sha256"}
         and hex_id(reference["sha256"]), "AUDITOR_BUILD_REFERENCE")
    path = Path(reference["path"])
    need(path.is_relative_to(SUPPORT / "evidence"), "AUDITOR_BUILD_PUBLIC_PATH")
    raw = read_file(path, MAX_JSON, budget.remaining)
    need(sha(raw) == reference["sha256"], "AUDITOR_BUILD_RECORD_HASH")
    build = parse(raw)
    need(build.get("schema") == "cec-ironwood-native-history-auditor-build-v1"
         and build.get("candidate_lock_sha256") == CANDIDATE and build.get("launcher_binary_sha256") == LAUNCHER
         and build.get("original_engine_lock_sha256") == ENGINE_LOCK
         and build.get("production_sources_sha256") == PRODUCTION and build.get("audit_source_sha256") == AUDIT_SOURCE
         and all(build.get(field) == candidate[field] for field in ["upstream_commit", "go_mod_sha256", "go_sum_sha256", "go_toolchain"]),
         "EXACT_QUALIFIED_AUDITOR_BUILD_CONTEXT")
    frozen = Path(build["frozen_source_directory"])
    need(frozen.is_relative_to(ROOT / ".local") and frozen.resolve(strict=True) == frozen, "FROZEN_SOURCE_PATH")
    for name, expected in {**PRODUCTION, Path(AUDIT).name: AUDIT_SOURCE}.items():
        need(sha(read_file(frozen / name, MAX_JSON, budget.remaining, True)) == expected, "FROZEN_BUILD_SOURCE_HASH")
    row = build["binary"]
    need(type(row) is dict and set(row) == {"path", "sha256", "bytes"} and row["sha256"] == AUDITOR_BINARY_SHA256
         and type(row["bytes"]) is int and 0 < row["bytes"] <= MAX_IMAGE, "ACTUAL_AUDITOR_IMAGE_PIN")
    binary = Path(row["path"])
    need(binary.is_relative_to(ROOT / ".local"), "AUDITOR_IMAGE_SCOPE")
    fd, meta = open_file(binary, MAX_IMAGE, True)
    try:
        need(stat.S_IMODE(meta.st_mode) == 0o500 and meta.st_size == row["bytes"]
             and image_hash(fd, meta, binary, budget.remaining) == AUDITOR_BINARY_SHA256, "AUDITOR_IMAGE_IDENTITY")
    finally:
        os.close(fd)
    records = build.get("commands")
    need(type(records) is dict and set(records) == {"compile", "vet", "frame-test"}, "THREE_ACTUAL_BUILD_COMMANDS")
    for name in records:
        command_record(records[name], name, build, budget)
    return {**build, "binary": str(binary), "binary_sha256": AUDITOR_BINARY_SHA256}


def final_pins(run, contract, budget):
    """Read only immutable inputs after stop; never inspect/repair CEC stores."""
    clock = budget.cleanup_remaining
    for name, expected in contract["source_sha256"].items():
        need(sha(read_file(ROOT / name, MAX_JSON, clock)) == expected, "FINAL_SOURCE_CHANGED")
    for name, expected in PRODUCTION.items():
        need(sha(read_file(ROOT / "tools/engine-guard" / name, MAX_JSON, clock)) == expected,
             "FINAL_PRODUCTION_SOURCE_CHANGED")
    need(sha(read_file(SUPPORT / "evidence/p6-native-storage/candidate-01/candidate-lock.json", MAX_JSON, clock)) == CANDIDATE
         and sha(read_file(ROOT / "artifacts/abci-engine-lock.json", MAX_JSON, clock)) == ENGINE_LOCK,
         "FINAL_NATIVE_CONTEXT_CHANGED")
    for name, expected in [("manifest.json", contract["manifest_sha256"]),
                           ("RUN-SENTINEL.json", contract["sentinel_sha256"])]:
        need(sha(read_file(run.path / name, MAX_JSON, clock, True)) == expected, "FINAL_RUN_CONTEXT_CHANGED")
    for name, expected in run.manifest["immutable_files_sha256"].items():
        path = run.lab.immutable_file(run.path, name)
        need(sha(read_file(path, 64 * 1024**2, clock, True)) == expected, "FINAL_IMMUTABLE_INPUT_CHANGED")
    for row in run.manifest["binaries"].values():
        path = run.lab.immutable_file(run.path, row["file"])
        fd, meta = open_file(path, MAX_IMAGE, True)
        try:
            need(image_hash(fd, meta, path, clock) == row["sha256"], "FINAL_RUN_BINARY_CHANGED")
        finally:
            os.close(fd)
    clock()
    return True


class AuditChildren:
    def __init__(self, budget, group):
        self.budget, self.group = budget, group
        self.children, self.rows = [], []

    def run(self, argv, log, env):
        need(len(self.children) < 2 and env.get("GOMAXPROCS") == "2", "TWO_SEQUENTIAL_STOPPED_AUDITS_ONLY")
        path = Path(argv[0])
        fd, meta = open_file(path, MAX_IMAGE, True)
        try:
            need(image_hash(fd, meta, path, self.budget.remaining) == AUDITOR_BINARY_SHA256, "HELD_AUDITOR_PIN")
            until = min(self.budget.deadline, time.monotonic() + 30)
            row = {"pid": None, "start_ticks": None, "boot_id": kernel(Path("/proc/sys/kernel/random/boot_id")),
                   "executable": str(path), "argv": list(argv), "exit_code": None, "terminal": None}
            with log.open("xb") as output:
                need(len(os.listdir("/proc/self/task")) == 1, "SINGLE_THREADED_CONTROLLER")
                critical = {signal.SIGINT, signal.SIGTERM, signal.SIGALRM}
                previous = signal.pthread_sigmask(signal.SIG_BLOCK, critical)
                try:
                    need(not previous.intersection(critical), "ORIGINAL_SIGNALS_UNBLOCKED")
                    self.budget.remaining()
                    child = subprocess.Popen(argv, executable=f"/proc/self/fd/{fd}", pass_fds=(fd,), cwd=ROOT,
                        stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, env=env, start_new_session=True,
                        preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous))
                    self.children.append((child, row))
                    row["pid"] = child.pid
                    self.rows.append(row)
                    fields = kernel(Path(f"/proc/{child.pid}/stat")).rsplit(")", 1)[1].split()
                    row["start_ticks"] = fields[19]
                    need(fields[2] == fields[3] == str(child.pid), "OWNED_AUDITOR_SESSION")
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous)
                while os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                    self.budget.remaining()
                    need(time.monotonic() < until and log.stat().st_size <= 1024**2, "AUDITOR_TIME_OR_OUTPUT_BOUND")
                    time.sleep(min(0.04, max(0, until - time.monotonic())))
                self.budget.remaining()
                need(time.monotonic() < until and log.stat().st_size <= 1024**2, "AUDITOR_TIME_OR_OUTPUT_BOUND")
                row.update(exit_code=child.wait(timeout=1), terminal="OWNED_AUDITOR_REAPED")
                need(row["exit_code"] == 0, "OFFLINE_NATIVE_WAL_AUDIT_FAILED")
        finally:
            os.close(fd)

    def cleanup(self):
        failures = []
        for child, row in reversed(self.children):
            try:
                self.budget.cleanup_remaining()
                if child.returncode is None:
                    child.terminate()
                    try:
                        child.wait(timeout=min(3, self.budget.cleanup_remaining()))
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=min(2, self.budget.cleanup_remaining()))
                    row.update(exit_code=child.returncode, terminal="OWNED_AUDITOR_REAPED_AFTER_FAILURE")
            except BaseException:
                failures.append("AUDITOR_CLEANUP_INCOMPLETE")
        return failures


def retained_owned_processes(run, base, budget):
    """Defer signals only across original daemon Popen and retained ownership.

    Profile queries/preflight remain outside the masked interval. The facade is
    local to the loaded historical module; the shared subprocess module and
    original spawn/case/mutation code objects are never modified.
    """
    class SignalSafeOwned(base.OwnedProcesses):
        def spawn(self, *args, **kwargs):
            original = base.subprocess
            previous = None
            critical = {signal.SIGINT, signal.SIGTERM, signal.SIGALRM}

            class SpawnOnly:
                def __getattr__(self, name):
                    return getattr(original, name)

                def Popen(self, *values, **options):
                    nonlocal previous
                    budget.remaining()
                    need(previous is None and "preexec_fn" not in options,
                         "ONE_ORIGINAL_DAEMON_SPAWN")
                    need(len(os.listdir("/proc/self/task")) == 1, "SINGLE_THREADED_CONTROLLER")
                    previous = signal.pthread_sigmask(signal.SIG_BLOCK, critical)
                    need(not previous.intersection(critical), "ORIGINAL_SIGNALS_UNBLOCKED")
                    budget.remaining()
                    return original.Popen(*values, **options,
                        preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous))

            try:
                base.subprocess = SpawnOnly()
                item = super().spawn(*args, **kwargs)
                need(previous is not None and any(child is item[0] and row is item[1]
                     for child, row in self.children), "ORIGINAL_DAEMON_OWNERSHIP_RETAINED")
                budget.remaining()
                return item
            finally:
                # If original spawn failed after Popen, its unchanged emergency
                # handler has run while signals remained deferred. Otherwise
                # ownership is already retained before a pending signal fires.
                base.subprocess = original
                if previous is not None:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    return SignalSafeOwned(run)


def absent(row):
    need(type(row.get("pid")) is int and row["pid"] > 0 and type(row.get("start_ticks")) is str
         and re.fullmatch("[1-9][0-9]*", row["start_ticks"])
         and type(row.get("boot_id")) is str and re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", row["boot_id"]),
         "PROCESS_RECORD_FORMAT")
    if row["boot_id"] != kernel(Path("/proc/sys/kernel/random/boot_id")):
        return True
    try:
        return kernel(Path(f"/proc/{row['pid']}/stat")).rsplit(")", 1)[1].split()[19] != row["start_ticks"]
    except FileNotFoundError:
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--input-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    budget = Budget()
    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGALRM]:
        signal.signal(number, budget.interrupted)
    signal.setitimer(signal.ITIMER_REAL, budget.remaining())
    base = lab = ram = run = owned = audit_children = service = group = directory = None
    result = {"schema": "cec-ironwood-native-history-result-v1", "status": "FAIL", "error": None,
              "cleanup_errors": [], "external_closeout": "REQUIRED_NOT_RUN"}
    try:
        raw = read_file(args.input.absolute(), MAX_JSON, budget.remaining, True)
        need(hex_id(args.input_sha256) and sha(raw) == args.input_sha256, "REVIEWED_INPUT_HASH")
        contract = parse(raw)
        need(type(contract) is dict and set(contract) == {"schema", "case", "run", "run_id", "manifest_sha256", "sentinel_sha256",
             "profile_identity", "binary_sha256", "source_sha256", "auditor_build", "unit"}
             and contract["schema"] == "cec-ironwood-native-history-input-v1" and contract["case"] in CASES
             and hex_id(contract["run_id"], 32) and hex_id(contract["manifest_sha256"]) and hex_id(contract["sentinel_sha256"]),
             "IRONWOOD_HISTORY_INPUT_SCHEMA")
        need(type(contract["source_sha256"]) is dict and set(contract["source_sha256"]) == set(SOURCE_PINS) | {SELF}
             and all(contract["source_sha256"][name] == expected for name, expected in SOURCE_PINS.items()), "EXACT_SOURCE_PIN_SET")
        sources = {}
        for name, expected in contract["source_sha256"].items():
            sources[name] = read_file(ROOT / name, MAX_JSON, budget.remaining)
            need(hex_id(expected) and sha(sources[name]) == expected, "CURRENT_SOURCE_PIN")
        need(sha(read_file(Path(__file__).absolute(), MAX_JSON, budget.remaining)) == contract["source_sha256"][SELF], "EXECUTED_ADAPTER_PIN")
        candidate_path = SUPPORT / "evidence/p6-native-storage/candidate-01/candidate-lock.json"
        candidate_raw = read_file(candidate_path, MAX_JSON, budget.remaining)
        need(sha(candidate_raw) == CANDIDATE, "PUBLIC_CANDIDATE_LOCK_PIN")
        candidate = parse(candidate_raw)
        need(candidate["binary_sha256"] == LAUNCHER and candidate["original_engine_lock_sha256"] == ENGINE_LOCK
             and candidate["upstream_commit"] == UPSTREAM and candidate["go_mod_sha256"] == GO_MOD
             and candidate["go_sum_sha256"] == GO_SUM and candidate["go_toolchain"]["bin_go_sha256"] == GO_BIN,
             "CURRENT_NATIVE_CONTEXT")
        need(sha(read_file(ROOT / "artifacts/abci-engine-lock.json", MAX_JSON, budget.remaining)) == ENGINE_LOCK, "ORIGINAL_ENGINE_LOCK_PIN")
        for name, expected in PRODUCTION.items():
            need(candidate["source_sha256"][name] == expected
                 and sha(read_file(ROOT / "tools/engine-guard" / name, MAX_JSON, budget.remaining)) == expected,
                 "TWELVE_PRODUCTION_SOURCE_CLOSURE")
        ram = load_source("ironwood_history_ram", ROOT / "scripts/cec-ram-only.py", sources["scripts/cec-ram-only.py"])
        service, group = service_limits(contract["unit"], ram)
        result["service"] = service
        build = checked_build(contract["auditor_build"], candidate, budget)
        lab = load_source("ironwood_history_lab", ROOT / "scripts/cec-lab", sources["scripts/cec-lab"])
        base = load_source("ironwood_history_original", ROOT / BASE, sources[BASE])
        base.CANDIDATE, base.AUDIT_SOURCE, base.AUDIT_BINARY = CANDIDATE, AUDIT_SOURCE, AUDITOR_BINARY_SHA256
        path = Path(contract["run"])
        need(path.parent == ROOT / ".local/runs" and re.fullmatch("ironwood-n4-history-" + contract["case"] + "-[0-9]{2}", path.name),
             "FRESH_CASE_RUN_PATH")
        need(sha(read_file(path / "RUN-SENTINEL.json", MAX_JSON, budget.remaining, True)) == contract["sentinel_sha256"]
             and sha(read_file(path / "manifest.json", MAX_JSON, budget.remaining, True)) == contract["manifest_sha256"], "FRESH_RUN_PINS")
        run = lab.Run(path)
        run.lab = lab
        need(run.manifest["run_id"] == contract["run_id"] and run.manifest_hash == contract["manifest_sha256"]
             and run.manifest["mode"] == "cec" and [row["operator_id"] for row in run.manifest["validators"]] == [f"v{i:03}" for i in range(4)]
             and run.manifest["guarded_engine"]["candidate_lock_sha256"] == CANDIDATE
             and run.manifest["guarded_engine"]["launcher_binary_sha256"] == LAUNCHER
             and {name: row["sha256"] for name, row in run.manifest["binaries"].items()} == contract["binary_sha256"], "FRESH_QUALIFIED_N4_CEC_CONTEXT")
        need(not run.manifest.get("native_peer_proxies") and not (path / "INIT-FAILED.json").exists()
             and not (path / "LOCAL-APP-TEST.json").exists() and not (path / "NATIVE-HISTORY-TEST.json").exists(), "UNUSED_ORDINARY_LINEAGE")
        need(all(run.manifest["resources"][name] == 1 for name in ["engine_workers", "node_proof_threads", "verification_workers", "proof_workers"]),
             "FOUR_STEADY_WORKERS")
        profile = contract["profile_identity"]
        need(type(profile) is dict and profile.get("profile_name") == "CEC-IRONWOOD-V3"
             and profile.get("driver_sha256") == SOURCE_PINS["scripts/cec-lab"], "CURRENT_IRONWOOD_PROFILE")
        query = lab.reference_profile_identity
        profile_rows = []

        def bound_profile(*values, **options):
            budget.remaining()
            value, row, raw = query(*values, **options)
            need(value == profile and len(profile_rows) < 16, "ACTUAL_EMBEDDED_PROFILE_BINDING")
            profile_rows.append(row)
            budget.remaining()
            return value, row, raw

        lab.reference_profile_identity = bound_profile
        audit_children = AuditChildren(budget, group)
        original_refusal = base.direct_refusal

        def exact_refusal(*values):
            result = original_refusal(*values)
            need(result["exit_code"] == 1, "REFUSAL_MUST_BE_NORMAL_EXIT_ONE")
            budget.remaining()
            return result

        base.direct_refusal = exact_refusal

        def bounded_audit(active_run, active_build, evidence, label):
            # The unchanged caller holds operation.lock; do not acquire a second
            # flock in this child. Native owner/key locks still live in Go.
            need(all(not active_run.check_process(row) for row in active_run.processes()), "AUDIT_WRITERS_MUST_BE_STOPPED")
            job, output = evidence / (label + "-audit-job-private.json"), evidence / (label + "-audit.json")
            lab.write_new(job, lab.encoded({"schema": "cec-native-history-audit-job-v0", "run": str(active_run.path),
                "run_id": active_run.manifest["run_id"], "manifest_sha256": active_run.manifest_hash,
                "sender": "v000", "receiver": "v001", "output": str(output)}))
            env = {**os.environ, "CEC_NATIVE_HISTORY_JOB": str(job), "GOMAXPROCS": "2"}
            audit_children.run([active_build["binary"], "-test.run", "^TestNativeHistoryAudit$", "-test.timeout", "25s", "-test.v"],
                               evidence / (label + "-audit-private.log"), env)
            value = lab.read_json(output)
            need(value["status"] == "PASS" and value["run_id"] == active_run.manifest["run_id"]
                 and value["manifest_sha256"] == active_run.manifest_hash and value["committed_heights"] == [0, 0]
                 and value["witness"]["signature_and_exact_guard_result_verified"] is True, "OFFLINE_AUDIT_CONTEXT")
            budget.remaining()
            return value

        base.audit = bounded_audit
        # Configuration/build seams only; run_case and all native witness,
        # mutation, no-repair, restart and never-started-validator bodies remain
        # the exact original code objects loaded from the pinned public source.
        with run.lock():
            need(not run.processes(), "FRESH_EMPTY_PROCESS_HISTORY_REQUIRED")
            initial = [run.native_preflight(row) for row in run.manifest["validators"]]
            need(all(row["height"] == row["round"] == row["step"] == 0 for row in initial), "FRESH_PRISTINE_HRS")
            run.require_reference_signing()
            directory = path / "evidence" / ("native-history-" + contract["case"])
            lab.new_directory(directory)
            lab.write_new(path / "NATIVE-HISTORY-TEST.json", lab.encoded({"schema": "cec-native-history-lineage-v0",
                "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash, "case": contract["case"],
                "policy": "dedicated test lineage; no recovery/reset; damaged histories never resume"}))
            owned = retained_owned_processes(run, base, budget)
            result.update(case=contract["case"], run_id=contract["run_id"], manifest_sha256=contract["manifest_sha256"],
                          profile_id_hex=profile["profile_id_hex"], input_sha256=args.input_sha256,
                          source_sha256=contract["source_sha256"], candidate_lock_sha256=CANDIDATE,
                          auditor_binary_sha256=AUDITOR_BINARY_SHA256, scope=base.SCOPE,
                          bounds={"work_seconds": WORK_SECONDS, "cleanup_seconds": CLEANUP_SECONDS,
                                  "outer_seconds": OUTER_SECONDS, "active_workers": 4, "offline_auditor_workers": 2})
            try:
                base.run_case(run, build, contract["case"], directory, owned, result)
                budget.remaining()
                result["status"] = "PASS"
            finally:
                budget.begin_cleanup()
                try:
                    result["cleanup_errors"].extend(audit_children.cleanup())
                    budget.cleanup_remaining()
                    owned.cleanup()
                    budget.cleanup_remaining()
                    need(all(child.returncode is not None and absent(row) for child, row in owned.children), "OWNED_NATIVE_IDENTITIES_REMAIN")
                    need(all(child.returncode is not None and absent(row) for child, row in audit_children.children), "OWNED_AUDITOR_IDENTITIES_REMAIN")
                    result["all_owned_processes_reaped"] = True
                    result["immutable_inputs_unchanged_after_stop"] = final_pins(run, contract, budget)
                except BaseException:
                    result["cleanup_errors"].append("OWNED_CLEANUP_INCOMPLETE")
                result["profile_queries"] = profile_rows
                result["profile_query_scope"] = "bounded synchronous exit-0 queries; driver records no child PID; final cgroup census required"
                result["auditor_children"] = audit_children.rows
                result["process_records"] = [{key: row.get(key) for key in ["operator", "kind", "pid", "start_ticks", "boot_id",
                    "executable", "terminal", "exit_code", "termination_signal", "native_history_refusal_probe"]} for row in owned.records]
    except BaseException as error:
        result["status"] = "FAIL"
        code = str(error)
        result["error"] = code if re.fullmatch("[A-Z0-9_]{1,128}", code) else "SOURCE_BOUND_CASE_FAILURE_REDACTED"
    finally:
        if budget.cleanup_deadline is None:
            budget.begin_cleanup()
        if service is not None:
            try:
                budget.cleanup_remaining()
                service["swap_after_cleanup"] = ram.zero_swap_snapshot(service["properties"]["ControlGroup"])
                need(service["swap_before"]["events"] == service["swap_after_cleanup"]["events"], "SWAP_EVENTS_CHANGED")
                need(kernel(group / "cgroup.procs").splitlines() == [str(os.getpid())], "UNIT_CHILDREN_REMAIN")
                service["self_only_after_cleanup"] = True
            except BaseException:
                result["cleanup_errors"].append("FINAL_CGROUP_OR_SWAP_FAILED")
        if result["cleanup_errors"] or budget.signals:
            result["status"] = "FAIL"
        result.update(duration_seconds=time.monotonic() - budget.started, signals=budget.signals,
                      additional_signal_count=budget.additional_signals)
        if directory is not None:
            try:
                budget.cleanup_remaining()
                result["private_key_scan"] = base.secret_scan(run, lab.encoded(result))
                budget.cleanup_remaining()
                lab.write_new(directory / "result.json", lab.encoded(result))
            except BaseException:
                result["status"] = "FAIL"
                result["cleanup_errors"].append("RESULT_OR_PRIVATE_KEY_SCAN_FAILED")
        print(json.dumps({"schema": result["schema"], "status": result["status"], "case": result.get("case"),
                          "run_id": result.get("run_id"), "error": result["error"], "cleanup_errors": result["cleanup_errors"],
                          "result": str(directory / "result.json") if directory is not None else None,
                          "external_closeout": "REQUIRED_NOT_RUN"}, sort_keys=True), flush=True)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
