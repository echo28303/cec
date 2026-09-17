#!/usr/bin/env python3
"""One fresh Ironwood n4 vertical payment/lifecycle smoke, never a migration.

The parent reviews and hashes the public input after genuine initialization and
the new runtime freeze. No placeholder binary/profile identity is accepted here.
This controller runs only as the main process of its dedicated RAM-only service.
Wallet requests, statuses, logs and all native/private histories stay in the run.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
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
sys.dont_write_bytecode = True
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
WORK_SECONDS = 535
CLEANUP_SECONDS = 50
MAX_HEIGHT = 64
MAX_SOURCE = 4 * 1024 * 1024
MAX_JSON = 4 * 1024 * 1024
SOURCE_PATHS = (
    "crates/cec-lab/tests/ironwood_vertical_smoke.py",
    "crates/cec-lab/tests/native_history_faults.py",
    "crates/cec-lab/tests/mode_replay.py",
    "scripts/cec-ram-only.py",
    "scripts/cec-lab",
    "scripts/cec-scenarios.py",
)
BINARY_NAMES = {"engine", "engine_guard", "helper", "node", "wallet", "generator", "driver", "scenario"}
PROFILE_FILES = {"crypto-profile.json", "crypto-lock.json", "verification-key.bin", "Cargo.lock"}
INPUT_FIELDS = {"schema", "run", "run_id", "manifest_sha256", "sentinel_sha256", "config_hash_hex",
                "profile_identity", "source_sha256", "binary_sha256", "candidate_lock_sha256",
                "plan_sha256", "evidence_directory", "unit", "build_record"}
PLAN = {
    "schema": "cec-lab-plan-v0", "mode": "cec", "validator_count": 4,
    "wallets": [{"name": "alice", "allocations_atomic": ["100"]},
                {"name": "recipient", "allocations_atomic": []},
                {"name": "bob", "allocations_atomic": []}],
    "fixed_fee_atomic": "1",
    "consensus_limits": {"max_transaction_bytes": 10000, "max_frame_bytes": 65536,
                         "max_checkpoint_bytes": 65536, "max_checkpoint_transactions": 16},
    "local": {"checkpoint_interval_ms": 15000, "proof_workers": 1, "verification_workers": 1,
              "node_proof_threads": 1, "collector_workers": 1, "max_pending": 32,
              "max_per_peer": 4, "request_timeout_ms": 2000, "engine_workers": 1},
}
VERTICAL_CHECKS = ["FAULT_TOLERANT_N4_ROSTER", "CEC_MODE"] + [
    f"NODE_{index}_READY_WITH_PROVENANCE" for index in range(4)
] + ["RECIPIENT_INITIALLY_UNFUNDED", "SUBMISSION_IS_PENDING_ONLY",
     "OTHER_VALIDATOR_PRECHECKPOINT_RECEIPT", "RECIPIENT_NATIVE_DECRYPT_VERIFY_FINAL",
     "NO_PRECHECKPOINT_RESPEND", "SIGNED_HISTORY_WITNESS_SPENDABLE",
     "ORIGINAL_EXACT_RETRY_AFTER_CHECKPOINT", "GENUINE_RECIPIENT_RESPEND_SUBMITTED",
     "SECOND_RECIPIENT_NATIVE_VERIFICATION", "ALL_NODES_COMMITTED_SAME_PAYMENT_HEIGHT"]
STAGES = [("verified_fresh_genesis", 90), ("initial_native_start", 195),
          ("unchanged_vertical_scenario", 300), ("four_independent_signed_replays", 120),
          ("normal_owned_stop", 45), ("ordinary_retained_history_restart", 195),
          ("new_checkpoint_after_restart", 60), ("four_post_restart_signed_replays", 120),
          ("final_owned_stop", 45), ("immutable_identity_and_retained_history", 30)]


class SmokeFailure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise SmokeFailure(code)


def pairs(items):
    out = {}
    for key, value in items:
        require(key not in out, "DUPLICATE_JSON_FIELD")
        out[key] = value
    return out


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def is_hex(value, length=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def private(path, directory=False):
    info = path.lstat()
    require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
            "PRIVATE_REGULAR_PATH_REQUIRED")


def read_file(path, maximum, *, owner_private=False, check_time=lambda: None):
    """Descriptor-relative, no-follow/nonblocking bounded regular-file read."""
    require(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_FILE_REQUIRED")
    parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    fd = None
    try:
        for part in path.parts[1:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = next_fd
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 < before.st_size <= maximum, "REGULAR_FILE_BOUND")
        if owner_private:
            require(before.st_uid == os.getuid() and before.st_mode & 0o077 == 0,
                    "PRIVATE_FILE_OWNER_OR_MODE")
        raw = bytearray()
        while len(raw) <= before.st_size:
            check_time()
            chunk = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        after, named = os.fstat(fd), os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require(len(raw) == before.st_size and
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) ==
                (named.st_dev, named.st_ino, named.st_size, named.st_mtime_ns), "FILE_CHANGED_DURING_READ")
        return bytes(raw)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def json_file(path, maximum=MAX_JSON, **options):
    return json.loads(read_file(path, maximum, **options), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(SmokeFailure("NONFINITE_JSON")))


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, raw):
    require(len(raw) <= MAX_JSON, "RESULT_BYTE_LIMIT")
    private(path.parent, True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(path.parent)


def load_source(name, path, raw):
    # Execute the already checked bytes; do not reopen a replaceable pathname.
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def identity_absent(record):
    require(type(record.get("pid")) is int and record["pid"] > 0
            and type(record.get("start_ticks")) is str
            and re.fullmatch("[1-9][0-9]*", record["start_ticks"])
            and type(record.get("boot_id")) is str
            and re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", record["boot_id"]),
            "PROCESS_IDENTITY_FORMAT")
    if record["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        return True
    try:
        fields = Path(f"/proc/{record['pid']}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[19] != record["start_ticks"]
    except FileNotFoundError:
        return True


def public_process(record):
    return {key: record.get(key) for key in ["operator", "kind", "pid", "start_ticks", "boot_id",
            "executable", "argv", "terminal", "exit_code", "termination_signal"] if key in record}


class Budget:
    def __init__(self):
        self.started = time.monotonic()
        self.work_until = self.started + WORK_SECONDS
        self.phase_until = self.work_until
        self.stopping = False
        self.cleaning = False
        self.cleanup_until = None
        self.signals = []
        self.additional_signals = 0

    def remaining(self):
        require(not self.stopping and not self.cleaning, "WORK_STOP_REQUESTED")
        remaining = min(self.work_until, self.phase_until) - time.monotonic()
        require(remaining > 0, "SMOKE_ABSOLUTE_DEADLINE")
        return remaining

    def handle(self, number, _frame):
        if len(self.signals) < 64:
            self.signals.append(number)
        else:
            self.additional_signals += 1
        self.stopping = True
        if not self.cleaning:
            raise SmokeFailure("SMOKE_SIGNAL_OR_DEADLINE")
        # Repeated termination cannot interrupt owned cleanup or final evidence.
        # The dedicated service is still bounded by its independent watchdog.

    def begin_cleanup(self):
        self.cleaning = True
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.cleanup_until = min(self.started + 595, time.monotonic() + CLEANUP_SECONDS)

    def cleanup_remaining(self):
        remaining = self.cleanup_until - time.monotonic()
        require(remaining > 0, "SMOKE_CLEANUP_DEADLINE")
        return remaining


def read_small_kernel(path, maximum=16384):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "KERNEL_OBSERVATION_BOUND")
    return raw.decode().strip()


def service_limits(unit, ram):
    require(type(unit) is str and re.fullmatch(r"cec-ironwood-vertical-[a-z0-9][a-z0-9-]{0,47}\.service", unit),
            "DEDICATED_SMOKE_UNIT")
    wanted = ["Id", "MainPID", "ControlGroup", "RuntimeMaxUSec", "TimeoutStopUSec", "KillMode",
              "SendSIGKILL", "MemorySwapMax", "ActiveState", "InvocationID"]
    shown = subprocess.run(["systemctl", "--user", "show", unit, "--property=" + ",".join(wanted)],
                           capture_output=True, text=True, timeout=5, check=False)
    require(shown.returncode == 0 and not shown.stderr and len(shown.stdout) <= 16384,
            "SMOKE_SERVICE_PROPERTIES")
    properties = pairs(line.split("=", 1) for line in shown.stdout.splitlines())
    group = read_small_kernel(Path("/proc/self/cgroup"))
    require(group.startswith("0::/user.slice/") and "\n" not in group and
            group.endswith("/" + unit) and properties.get("Id") == unit
            and properties.get("MainPID") == str(os.getpid()) and properties.get("ActiveState") == "active"
            and properties.get("ControlGroup") == group[3:]
            and properties.get("RuntimeMaxUSec", "").replace(" ", "") == "9min"
            and properties.get("TimeoutStopUSec", "").replace(" ", "") == "1min"
            and properties.get("KillMode") == "mixed" and properties.get("SendSIGKILL") == "yes"
            and properties.get("MemorySwapMax") == "0", "SMOKE_WHOLE_TREE_WATCHDOG")
    base = Path("/sys/fs/cgroup") / group[3:].lstrip("/")
    require(base.resolve(strict=True) == base, "SMOKE_CGROUP_CANONICAL_PATH")
    quota = read_small_kernel(base / "cpu.max").split()
    require(len(quota) == 2 and all(re.fullmatch("[0-9]+", value) for value in quota)
            and int(quota[1]) > 0 and int(quota[0]) == 12 * int(quota[1])
            and read_small_kernel(base / "memory.max") == str(32 * 1024**3)
            and read_small_kernel(base / "pids.max") == "256"
            and sorted(os.sched_getaffinity(0)) == list(range(12)), "SMOKE_EFFECTIVE_RESOURCE_LIMITS")
    meminfo = read_small_kernel(Path("/proc/meminfo"))
    available = re.findall(r"^MemAvailable:\s+([0-9]+) kB$", meminfo, re.MULTILINE)
    require(len(available) == 1 and int(available[0]) * 1024 >= 48 * 1024**3,
            "SMOKE_FRESH_RAM_HEADROOM")
    disk = os.statvfs(ROOT)
    require(disk.f_bavail * disk.f_frsize > 100 * 1024**3, "SMOKE_FREE_SPACE_FLOOR")
    return {"properties": properties, "cpu_affinity": list(range(12)), "memory_max_bytes": 32 * 1024**3,
            "host_available_bytes_before": int(available[0]) * 1024,
            "swap_before": ram.zero_swap_snapshot(group[3:]), "swap_after_cleanup": None,
            "external_absence_check": "required after service termination; not asserted by the live controller"}, base


def checked_input(path, expected, budget):
    require(is_hex(expected), "REVIEWED_INPUT_HASH_REQUIRED")
    raw = read_file(path, 65536, owner_private=True, check_time=budget.remaining)
    require(digest(raw) == expected, "REVIEWED_INPUT_HASH_MISMATCH")
    value = json.loads(raw, object_pairs_hook=pairs)
    require(type(value) is dict and set(value) == INPUT_FIELDS
            and value["schema"] == "cec-ironwood-vertical-smoke-input-v1", "SMOKE_INPUT_SCHEMA")
    require(is_hex(value["run_id"], 32) and all(is_hex(value[key]) for key in
            ["manifest_sha256", "sentinel_sha256", "config_hash_hex", "candidate_lock_sha256", "plan_sha256"]),
            "SMOKE_INPUT_IDENTITIES")
    require(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == set(SOURCE_PATHS)
            and all(is_hex(item) for item in value["source_sha256"].values())
            and type(value["binary_sha256"]) is dict and set(value["binary_sha256"]) == BINARY_NAMES
            and all(is_hex(item) for item in value["binary_sha256"].values()), "SMOKE_INPUT_PIN_CENSUS")
    profile = value["profile_identity"]
    require(type(profile) is dict and set(profile) == {"schema", "profile_name", "profile_id_hex", "artifact_sha256", "driver_sha256"}
            and profile["schema"] == "cec-lab-profile-identity-v1" and profile["profile_name"] == "CEC-IRONWOOD-V3"
            and is_hex(profile["profile_id_hex"]) and profile["driver_sha256"] == value["source_sha256"]["scripts/cec-lab"]
            and type(profile["artifact_sha256"]) is dict and set(profile["artifact_sha256"]) == PROFILE_FILES
            and all(is_hex(item) for item in profile["artifact_sha256"].values()), "SMOKE_QUALIFIED_PROFILE_IDENTITY")
    require(type(value["build_record"]) is dict and set(value["build_record"]) == {"path", "sha256"}
            and is_hex(value["build_record"]["sha256"]), "SMOKE_REVIEWED_BUILD_RECORD")
    build = Path(value["build_record"]["path"])
    require(build.is_absolute() and build.is_relative_to(SUPPORT / "evidence"), "SMOKE_BUILD_RECORD_PATH")
    require(digest(read_file(build, MAX_JSON, check_time=budget.remaining)) == value["build_record"]["sha256"],
            "SMOKE_BUILD_RECORD_HASH")
    run = Path(value["run"])
    require(run.is_absolute() and run.resolve(strict=True) == run and run.is_relative_to(ROOT / ".local/runs"),
            "SMOKE_PRIVATE_FRESH_RUN")
    private(run, True)
    output = Path(value["evidence_directory"])
    require(output.parent == run / "evidence" and re.fullmatch(r"ironwood-vertical-smoke-[0-9]{2}", output.name)
            and not output.exists() and not output.is_symlink(), "SMOKE_FRESH_EVIDENCE_DIRECTORY")
    sources = {}
    for relative in SOURCE_PATHS:
        data = read_file(ROOT / relative, MAX_SOURCE, check_time=budget.remaining)
        require(digest(data) == value["source_sha256"][relative], "SMOKE_REVIEWED_SOURCE_PIN")
        sources[relative] = data
    require(digest(read_file(Path(__file__).absolute(), MAX_SOURCE, check_time=budget.remaining))
            == value["source_sha256"][SOURCE_PATHS[0]], "SMOKE_EXECUTED_CONTROLLER_PIN")
    return value, run, output, sources


class Experiment:
    def __init__(self, contract, run, directory, ownership, commands, budget):
        self.contract, self.run, self.lab = contract, run, run.lab
        self.directory, self.budget = directory, budget
        self.owned = ownership.OwnedProcesses(run)
        support = types.SimpleNamespace(private=private, encoded=encoded, write_new=write_new, sync_directory=sync_directory)
        self.commands = commands.Commands(support, directory / "private")
        self.original_request = self.lab.request
        self.original_profile_query = self.lab.reference_profile_identity
        self.profile_queries = []
        self.stage_rows = [{"name": name, "status": "NOT_RUN", "limit_seconds": seconds}
                           for name, seconds in STAGES]
        self.health_rows = []
        self.http_calls = 0
        self.stopped_states = None
        self.first_replay = None
        self.scenario_result = None
        run.spawn = self.spawn
        self.lab.command = self.command
        self.lab.request = self.request
        self.lab.reference_profile_identity = self.profile_query

    @contextmanager
    def stage(self, name, seconds):
        self.budget.remaining()
        self.budget.phase_until = min(self.budget.work_until, time.monotonic() + seconds)
        row = next(item for item in self.stage_rows if item["name"] == name)
        require(row["status"] == "NOT_RUN" and row["limit_seconds"] == seconds, "SMOKE_SINGLE_PHASE_ONLY")
        row["status"] = "RUNNING"
        started = time.monotonic()
        signal.setitimer(signal.ITIMER_REAL, self.budget.remaining())
        try:
            yield
            self.budget.remaining()
            row["status"] = "PASS"
        finally:
            if row["status"] != "PASS":
                row["status"] = "FAIL"
            row["duration_seconds"] = time.monotonic() - started
            signal.setitimer(signal.ITIMER_REAL, 0)
            self.budget.phase_until = self.budget.work_until

    def profile_query(self, *args, **kwargs):
        self.budget.remaining()
        value, record, raw = self.original_profile_query(*args, **kwargs)
        require(value == self.contract["profile_identity"] and len(self.profile_queries) < 64,
                "SMOKE_COMPILED_PROFILE_QUERY_IDENTITY")
        self.profile_queries.append(record)
        self.budget.remaining()
        return value, record, raw

    def request(self, address, payload, **options):
        self.http_calls += 1
        require(self.http_calls <= 10000, "SMOKE_CONTROLLER_HTTP_COUNT")
        options["timeout"] = min(options.get("timeout", 5), self.budget.remaining())
        result = self.original_request(address, payload, **options)
        self.budget.remaining()
        return result

    def command(self, argv, log, timeout, workers=1):
        require(workers == 1 and len(self.commands.rows) < 16, "SMOKE_SEQUENTIAL_HELPER_BOUND")
        return self.commands(argv, log, min(timeout, max(1, int(self.budget.remaining()))), 1)

    def spawn(self, operator, kind, records):
        self.budget.remaining()
        require(len(self.owned.children) < 16, "SMOKE_TWO_N4_LIFECYCLES_ONLY")
        self.owned.records = records
        return self.owned.spawn(operator, kind)[1]

    def live(self):
        for process, record in self.owned.children:
            if process.returncode is not None:
                continue
            require(process.poll() is None and self.run.check_process(record), "SMOKE_OWNED_CHILD_EXITED")
            require(os.sched_getaffinity(process.pid) == os.sched_getaffinity(0), "SMOKE_CHILD_CPU_AFFINITY")
            require((self.run.path / record["log"]).stat().st_size <= 64 * 1024 * 1024, "SMOKE_NATIVE_LOG_BOUND")

    def health(self):
        self.live()
        status = self.run.status()
        require(len(status["nodes"]) == 4 and len(self.health_rows) < 512, "SMOKE_N4_HEALTH_CENSUS")
        public = []
        for node in status["nodes"]:
            value = node["health"]
            require(type(value) is dict and not node.get("health_error")
                    and value.get("config_hash_hex") == self.contract["config_hash_hex"]
                    and value.get("profile_id_hex") == self.contract["profile_identity"]["profile_id_hex"]
                    and value.get("signing_halted") is False and type(value.get("ready")) is bool
                    and type(value.get("height")) is int and 1 <= value["height"] <= MAX_HEIGHT
                    and value.get("version_hashes", {}).get("node_binary_sha256") == self.contract["binary_sha256"]["node"],
                    "SMOKE_HEALTH_IDENTITY_OR_HALT")
            public.append({"operator_id": node["operator_id"], "height": value["height"], "ready": value["ready"]})
        self.health_rows.append({"elapsed_seconds": time.monotonic() - self.budget.started, "nodes": public})
        return status

    def wait_ready(self, above=None):
        until = min(time.monotonic() + 60, self.budget.phase_until, self.budget.work_until)
        while time.monotonic() < until:
            status = self.health()
            if status["ready"] and (above is None or all(n["health"]["height"] > above for n in status["nodes"])):
                return status
            time.sleep(min(0.25, max(0, until - time.monotonic())))
        raise SmokeFailure("SMOKE_READY_OR_ADVANCEMENT_DEADLINE")

    def start(self, restart=False):
        status = self.run.start()
        require(status["ready"], "SMOKE_N4_START_READY")
        self.health()
        expected = 16 if restart else 8
        require(len(self.owned.children) == expected, "SMOKE_EXACT_CHILD_CENSUS")
        if restart:
            for operator in self.run.manifest["validators"]:
                record = self.run.latest(self.owned.records, operator["operator_id"], "engine")
                require(record["native_signing_state_before"] == self.stopped_states[operator["operator_id"]],
                        "SMOKE_RESTART_EXACT_RETAINED_NATIVE_HISTORY")

    def vertical(self):
        require(not any(self.run.path.joinpath("evidence").glob("vertical-*/result.json")),
                "SMOKE_SCENARIO_MUST_NOT_HAVE_RUN")
        # This executes the exact frozen scenario in its own retained session.
        # Wallet command arguments/assertions/retries inside it are unchanged.
        log = self.directory / "private/vertical-command.log"
        self.command([sys.executable, self.run.binary("scenario"), "--run", str(self.run.path), "--name", "vertical"],
                     log, 300, 1)
        summary = json_file(log, 65536, owner_private=True, check_time=self.budget.remaining)
        require(type(summary) is dict and set(summary) == {"status", "scenario", "evidence", "checks_passed", "error"}
                and summary["status"] == "PASS" and summary["scenario"] == "vertical"
                and summary["error"] is None and summary["checks_passed"] == len(VERTICAL_CHECKS),
                "SMOKE_UNCHANGED_VERTICAL_DID_NOT_PASS")
        path = Path(summary["evidence"])
        require(path.parent.parent == self.run.path / "evidence" and path.name == "result.json"
                and re.fullmatch("vertical-[0-9a-f]{32}", path.parent.name), "SMOKE_SCENARIO_EVIDENCE_PATH")
        raw = read_file(path, MAX_JSON, owner_private=True, check_time=self.budget.remaining)
        value = json.loads(raw, object_pairs_hook=pairs)
        require(value.get("schema") == "cec-scenario-result-v0" and value.get("status") == "PASS"
                and value.get("scenario") == "vertical" and value.get("mode") == "cec"
                and value.get("run_id") == self.contract["run_id"]
                and value.get("manifest_sha256") == self.contract["manifest_sha256"]
                and value.get("checks") == [{"name": name, "status": "PASS"} for name in VERTICAL_CHECKS]
                and "error" not in value, "SMOKE_ALL_ORIGINAL_SCENARIO_ASSERTIONS")
        self.scenario_result = {"status": "PASS", "checks": value["checks"],
                                "relative_evidence": str(path.relative_to(self.run.path)), "sha256": digest(raw)}
        return self.scenario_result

    def verify(self, generated, restarted=False):
        self.wait_ready()
        value = self.run.verify()
        verified = value["verified"]
        require(value.get("status") == "PASS" and value.get("validators") == 4
                and 1 <= value["height"] <= MAX_HEIGHT
                and verified.get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
                and verified.get("height") == value["height"]
                and verified.get("verified_blocks") == value["height"]
                and verified.get("engine_genesis_sha256") == self.run.manifest["engine_genesis_sha256"]
                and verified.get("issued_atomic") == generated["issued_atomic"]
                and verified.get("burned_atomic") == "2"
                and verified.get("tree_size") == generated["tree_size"] + 4,
                "SMOKE_SIGNED_REPLAY_TWO_PAYMENTS")
        if restarted:
            require(value["height"] > self.first_replay["height"]
                    and verified["root_hex"] == self.first_replay["root_hex"]
                    and verified["spent_count"] == self.first_replay["spent_count"],
                    "SMOKE_POST_RESTART_REPLAY_STATE")
        else:
            self.first_replay = verified
        # Totals and raw helper outputs remain private; these public fields bind
        # the complete independently verified history without wallet balances.
        return {key: verified[key] for key in ["height", "state_hash_hex", "root_hex", "tree_size",
                                                "native_tip_hex", "verified_blocks", "engine_genesis_sha256"]}

    def stop_owned(self, *, final=False):
        """Parallel signalling within each native-engine/application tier.

        Direct Popen ownership remains the emergency authority, but ordinary
        signals additionally require the exact persisted process identity.
        """
        forced = []
        with self.run.lock():
            for process, record in self.owned.children:
                if process.returncode is None and process.poll() is None:
                    require(self.run.check_process(record), "SMOKE_STOP_EXACT_PROCESS")
            for kind in ["engine", "node"]:
                selected = [(p, r) for p, r in self.owned.children if r["kind"] == kind and p.returncode is None]
                for process, record in selected:
                    if process.poll() is None:
                        fd = os.pidfd_open(process.pid)
                        try:
                            require(self.run.check_process(record), "SMOKE_STOP_IDENTITY_CHANGED")
                            signal.pidfd_send_signal(fd, signal.SIGTERM)
                            record["termination_signal"] = "SIGTERM"
                        finally:
                            os.close(fd)
                until = time.monotonic() + 10
                while any(p.poll() is None for p, _ in selected) and time.monotonic() < until:
                    if final:
                        self.budget.cleanup_remaining()
                    else:
                        self.budget.remaining()
                    time.sleep(0.05)
                for process, record in selected:
                    if process.poll() is None:
                        # Retained direct children cannot be adopted/reused.
                        process.kill()
                        record["termination_signal"] = "SIGKILL_AFTER_STOP_DEADLINE"
                        forced.append(record["pid"])
                    record["exit_code"] = process.wait(timeout=2)
                    record["terminal"] = "OWNED_CHILD_REAPED"
                    require(identity_absent(record), "SMOKE_STOPPED_IDENTITY_REMAINS")
                    if kind == "engine":
                        self.run.guard_stopped(record)
                self.run.save_processes(self.owned.records)
            require(not forced and all(p.returncode == 0 for p, _ in self.owned.children),
                    "SMOKE_NORMAL_STOP_REQUIRES_ZERO_EXITS")
            self.stopped_states = {node["operator_id"]: self.run.native_preflight(node)
                                   for node in self.run.manifest["validators"]}

    def emergency_stop(self):
        """Never consult an unrelated PID, record, port or process name."""
        active = [(p, r) for p, r in self.owned.children if p.poll() is None]
        for process, record in active:
            process.terminate()
            record["termination_signal"] = "SIGTERM_OWNED_EMERGENCY"
        until = min(time.monotonic() + 3, self.budget.cleanup_until)
        while any(p.poll() is None for p, _ in active) and time.monotonic() < until:
            time.sleep(0.05)
        for process, record in active:
            if process.poll() is None:
                process.kill()
                record["termination_signal"] = "SIGKILL_OWNED_EMERGENCY"
            record["exit_code"] = process.wait(timeout=2)
            record["terminal"] = "OWNED_CHILD_REAPED_AFTER_FAILURE"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--input-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    budget = Budget()
    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGALRM]:
        signal.signal(number, budget.handle)
    signal.setitimer(signal.ITIMER_REAL, WORK_SECONDS)
    result = {"schema": "cec-ironwood-vertical-smoke-result-v1", "status": "RUNNING",
              "scope": "fresh n4 Ironwood CEC vertical scenario, four-node signed replay before and after ordinary retained-history restart; no full gate, physical-power-loss or fault claim",
              "error": None, "cleanup_errors": [], "preflight": "RUNNING",
              "stages": [{"name": name, "status": "NOT_RUN", "limit_seconds": seconds} for name, seconds in STAGES],
              "external_closeout": "REQUIRED_NOT_RUN"}
    experiment = None
    directory = None
    directory_created = False
    service = None
    ram = None
    group = None
    contract = None
    try:
        contract, path, directory, sources = checked_input(args.input.absolute(), args.input_sha256, budget)
        result.update(run_id=contract["run_id"], manifest_sha256=contract["manifest_sha256"],
                      config_hash_hex=contract["config_hash_hex"], profile_id_hex=contract["profile_identity"]["profile_id_hex"],
                      input_sha256=args.input_sha256, source_sha256=contract["source_sha256"],
                      binary_sha256=contract["binary_sha256"], build_record=contract["build_record"])
        ram = load_source("iw_smoke_ram", ROOT / "scripts/cec-ram-only.py", sources["scripts/cec-ram-only.py"])
        service, group = service_limits(contract["unit"], ram)
        result["service"] = service
        lab = load_source("iw_smoke_lab", ROOT / "scripts/cec-lab", sources["scripts/cec-lab"])
        require(digest(read_file(path / "RUN-SENTINEL.json", 65536, owner_private=True)) == contract["sentinel_sha256"]
                and digest(read_file(path / "manifest.json", MAX_JSON, owner_private=True)) == contract["manifest_sha256"],
                "SMOKE_FROZEN_RUN_INPUT")
        run = lab.Run(path)
        run.lab = lab
        require(run.manifest_hash == contract["manifest_sha256"] and run.manifest["run_id"] == contract["run_id"]
                and run.manifest["config_hash_hex"] == contract["config_hash_hex"]
                and run.manifest["profile_id_hex"] == contract["profile_identity"]["profile_id_hex"]
                and run.manifest["mode"] == "cec"
                and [row["operator_id"] for row in run.manifest["validators"]] == [f"v{i:03}" for i in range(4)]
                and set(run.manifest["binaries"]) == BINARY_NAMES
                and {k: v["sha256"] for k, v in run.manifest["binaries"].items()} == contract["binary_sha256"]
                and run.manifest["guarded_engine"]["candidate_lock_sha256"] == contract["candidate_lock_sha256"]
                and run.manifest["driver_sha256"] == contract["source_sha256"]["scripts/cec-lab"]
                and contract["binary_sha256"]["driver"] == contract["source_sha256"]["scripts/cec-lab"]
                and contract["binary_sha256"]["scenario"] == contract["source_sha256"]["scripts/cec-scenarios.py"],
                "SMOKE_CURRENT_RUNTIME_AND_N4_IDENTITY")
        require(lab.profile_artifact_hashes(path / "profile", path / "profile/Cargo.lock")
                == contract["profile_identity"]["artifact_sha256"], "SMOKE_EXACT_PROFILE_ARTIFACTS")
        require(not run.manifest.get("native_peer_proxies") and not (path / "LOCAL-APP-TEST.json").exists()
                and not (path / "INIT-FAILED.json").exists(), "SMOKE_ORDINARY_FRESH_NATIVE_ONLY")
        plan_raw = read_file(path / "input-plan.json", 65536, owner_private=True)
        require(digest(plan_raw) == contract["plan_sha256"]
                and encoded(json.loads(plan_raw, object_pairs_hook=pairs)) == encoded(PLAN), "SMOKE_EXACT_PRIVATE_PLAN")
        require(all(run.manifest["resources"].get(key) == value for key, value in PLAN["local"].items()),
                "SMOKE_RESOURCE_CONFIGURATION")
        generated = json_file(path / "generated-public.json", owner_private=True)
        require(generated.get("issued_atomic") == "100" and generated.get("wallet_names") == ["alice", "recipient", "bob"],
                "SMOKE_GENESIS_FIXTURE")
        with run.lock():
            require(not run.processes(), "SMOKE_NEVER_STARTED_OWNERSHIP_LEDGER")
            initial = {node["operator_id"]: run.native_preflight(node) for node in run.manifest["validators"]}
            require(all(state["height"] == state["round"] == state["step"] == 0 for state in initial.values()),
                    "SMOKE_PRISTINE_NATIVE_HISTORY")
            run.require_reference_signing()
        private(directory.parent, True)
        directory.mkdir(mode=0o700)
        directory_created = True
        (directory / "private").mkdir(mode=0o700)
        ownership = load_source("iw_smoke_owned", ROOT / SOURCE_PATHS[1], sources[SOURCE_PATHS[1]])
        commands = load_source("iw_smoke_commands", ROOT / SOURCE_PATHS[2], sources[SOURCE_PATHS[2]])
        experiment = Experiment(contract, run, directory, ownership, commands, budget)
        result["stages"] = experiment.stage_rows
        result["preflight"] = "PASS"
        with experiment.stage("verified_fresh_genesis", 90):
            output = directory / "private/verified-genesis.log"
            experiment.command([run.binary("generator"), "__validate", str(path)], output, 90)
            validation = json_file(output, 65536, owner_private=True)
            require(validation.get("status") == "VALIDATED" and validation.get("validators") == 4
                    and validation.get("config_hash_hex") == contract["config_hash_hex"]
                    and validation.get("genesis_state_hash_hex") == generated["genesis_state_hash_hex"],
                    "SMOKE_GENUINE_GENESIS_VALIDATION")
        with experiment.stage("initial_native_start", 195):
            experiment.start()
        with experiment.stage("unchanged_vertical_scenario", 300):
            result["vertical"] = experiment.vertical()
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
            require(all(identity_absent(record) for _, record in experiment.owned.children), "SMOKE_ALL_NATIVE_IDENTITIES_ABSENT")
        with experiment.stage("immutable_identity_and_retained_history", 30):
            require(lab.Run(path).manifest_hash == contract["manifest_sha256"], "SMOKE_FINAL_IMMUTABLE_RUN")
            for name, current in experiment.stopped_states.items():
                require(current["key_sha256"] == initial[name]["key_sha256"]
                        and current["height"] >= result["after_restart"]["height"]
                        and current["private_journal"]["bytes"] > initial[name]["private_journal"]["bytes"],
                        "SMOKE_NATIVE_IDENTITY_AND_HISTORY_RETAINED")
            for relative, expected in contract["source_sha256"].items():
                require(digest(read_file(ROOT / relative, MAX_SOURCE, check_time=budget.remaining)) == expected,
                        "SMOKE_FINAL_SOURCE_PIN")
        result["status"] = "PASS"
    except BaseException as error:
        result["status"] = "FAIL"
        if result["preflight"] == "RUNNING":
            result["preflight"] = "FAIL"
        result["error"] = str(error) if isinstance(error, SmokeFailure) else type(error).__name__
    finally:
        budget.begin_cleanup()
        if experiment is not None:
            try:
                # Scenario owns operation.lock; its whole helper session stops
                # before acquiring that lock for any validator teardown.
                experiment.commands.cleanup()
            except BaseException:
                result["cleanup_errors"].append("SMOKE_HELPER_CLEANUP_FAILED")
            try:
                budget.cleanup_remaining()
                experiment.stop_owned(final=True)
            except BaseException:
                result["cleanup_errors"].append("SMOKE_NATIVE_CLEANUP_FAILED")
                try:
                    experiment.emergency_stop()
                except BaseException:
                    result["cleanup_errors"].append("SMOKE_OWNED_EMERGENCY_FAILED")
            result["processes"] = [public_process(row) for _, row in experiment.owned.children]
            result["helpers"] = [public_process(row) for row in experiment.commands.rows]
            result["profile_queries"] = experiment.profile_queries
            result["health_observations"] = experiment.health_rows
            try:
                require(all(p.returncode is not None and identity_absent(row) for p, row in experiment.owned.children)
                        and all(p.returncode is not None and identity_absent(row) for p, row in experiment.commands.children),
                        "SMOKE_FINAL_OWNED_IDENTITIES_REMAIN")
                result["owned_identity_absence"] = "PASS"
            except BaseException:
                result["owned_identity_absence"] = "FAIL"
                result["cleanup_errors"].append("SMOKE_FINAL_OWNED_ABSENCE_FAILED")
        if service is not None:
            try:
                service["swap_after_cleanup"] = ram.zero_swap_snapshot(service["properties"]["ControlGroup"])
                members = read_small_kernel(group / "cgroup.procs").splitlines()
                require(members == [str(os.getpid())], "SMOKE_SERVICE_HAS_UNEXPECTED_DESCENDANTS")
                service["self_only_after_cleanup"] = True
            except BaseException:
                result["cleanup_errors"].append("SMOKE_FINAL_CGROUP_OR_SWAP_FAILED")
        if result["cleanup_errors"] or budget.signals:
            result["status"] = "FAIL"
        result["signals"] = budget.signals
        result["additional_signal_count"] = budget.additional_signals
        result["duration_seconds"] = time.monotonic() - budget.started
        result["work_bound_seconds"] = WORK_SECONDS
        result["cleanup_bound_seconds"] = CLEANUP_SECONDS
        if directory_created:
            try:
                write_new(directory / "result.json", encoded(result))
            except BaseException:
                result["status"] = "FAIL"
                result["cleanup_errors"].append("SMOKE_RESULT_PRESERVATION_FAILED")
        print(json.dumps({"schema": result["schema"], "status": result["status"],
                          "run_id": result.get("run_id"), "error": result["error"],
                          "cleanup_errors": result["cleanup_errors"],
                          "result": str(directory / "result.json") if directory else None,
                          "external_closeout": "REQUIRED_NOT_RUN"}, sort_keys=True), flush=True)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
