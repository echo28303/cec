#!/usr/bin/env python3
"""Fresh guarded n4 pre-PC availability through ordinary authenticated peers.

Only the test helper seeds one genuine RC and one publisher while stopped. The
live runner issues read-only requests; it never submits a payment or a receipt.
Raw evidence and complete signing histories remain private and retained.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import time
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[3]
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
sys.dont_write_bytecode = True
DRIVER = "4b55462a253d83d660c7767a71303ed878db57ffbb69a952f5b09c11aaeee560"
OWNERSHIP = "fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c"
COLD = "8f797eaeed98895c945c2214356028f3811a932a43355b0c7fd6f0c0e4f3ecbf"
COMMANDS = "23e013b192672be5b6e57eba1cd6c047dc0f40fbeb1761a7877368266c7b7b17"
CANDIDATE = "401978c9eae149cd52ac4d6b41235198ae1a0844691798ba45f4d2a4158ee961"
MAX_RESPONSE = 65536
MAX_CALLS = 30 * 16
KINDS = ("payment", "reservation_certificate", "publish_vote", "receipt")


class PublicationFailure(Exception):
    pass


def require(value, code):
    if not value:
        raise PublicationFailure(code)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(name, path, expected):
    require(digest(path) == expected, "REVIEWED_SOURCE_PIN")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Budget:
    """Absolute work deadline includes preflight; final65s is for teardown."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.started = clock()
        self.work_until = self.started + 535
        self.phase_until = self.work_until

    def enter(self, seconds):
        require(0 < seconds <= 195 and self.work_until - self.clock() >= seconds,
                "INSUFFICIENT_REMAINING_PHASE_BUDGET")
        self.phase_until = self.clock() + seconds

    def remaining(self):
        value = min(self.phase_until, self.work_until) - self.clock()
        require(value > 0, "PUBLICATION_PHASE_DEADLINE")
        return value


def validate_service(properties, kernel, pid, unit, self_group, affinity):
    require(properties.get("Id") == unit and properties.get("MainPID") == str(pid)
            and properties.get("ActiveState") == "active"
            and properties.get("ControlGroup") == self_group
            and self_group.startswith("/user.slice/") and self_group.endswith("/" + unit),
            "DEDICATED_SERVICE_IDENTITY")
    require(properties.get("RuntimeMaxUSec", "").replace(" ", "") == "9min"
            and properties.get("TimeoutStopUSec") == "40s"
            and properties.get("KillMode") == "mixed" and properties.get("SendSIGKILL") == "yes",
            "WHOLE_EXPERIMENT_WATCHDOG_REQUIRED")
    quota = kernel["cpu_max"].split()
    require(len(quota) == 2 and all(v.isascii() and v.isdigit() for v in quota)
            and int(quota[1]) > 0 and int(quota[0]) == 12 * int(quota[1])
            and kernel["memory_max"] == str(32 * 1024**3)
            and kernel["pids_max"] == "256" and len(affinity) == 12,
            "EFFECTIVE_KERNEL_RESOURCE_LIMITS_REQUIRED")


def service_limits(unit):
    require(re.fullmatch(r"cec-publication-network-[a-z0-9][a-z0-9-]{0,63}\.service", unit) is not None,
            "DEDICATED_PUBLICATION_SERVICE_NAME")
    wanted = ["Id", "InvocationID", "MainPID", "ControlGroup", "RuntimeMaxUSec", "TimeoutStopUSec",
              "KillMode", "SendSIGKILL", "MemoryMax", "TasksMax", "ActiveState", "CPUAffinity"]
    observed = subprocess.run(["systemctl", "--user", "show", unit, "--property=" + ",".join(wanted)],
                              capture_output=True, text=True, timeout=5, check=False)
    require(observed.returncode == 0 and len(observed.stdout) <= 16384,
            "SERVICE_PROPERTIES_UNAVAILABLE")
    properties = dict(line.split("=", 1) for line in observed.stdout.splitlines())
    self_cgroup = Path("/proc/self/cgroup").read_text().strip()
    require(self_cgroup.startswith("0::/") and "\n" not in self_cgroup, "UNIFIED_OWNED_SERVICE_CGROUP")
    group_name = self_cgroup[3:]
    group = Path("/sys/fs/cgroup") / group_name.lstrip("/")
    require(group.resolve(strict=True) == group, "CGROUP_CANONICAL_PATH")
    kernel = {name: (group / filename).read_text().strip() for name, filename in
              [("cpu_max", "cpu.max"), ("memory_max", "memory.max"), ("pids_max", "pids.max")]}
    affinity = sorted(os.sched_getaffinity(0))
    validate_service(properties, kernel, os.getpid(), unit, group_name, affinity)
    return {"properties": properties, "kernel": kernel, "cpu_affinity": affinity,
            "cpuset_enforcement": "unavailable; inherited affinity plus kernel whole-service CPU quota",
            "terminal_cgroup_empty_check": "required from external service wait/closeout, not asserted by live runner"}


def artifact_response(value, tx, kind):
    """A success contains a strict matching artifact, or exact NOT_FOUND."""
    require(isinstance(value, dict), "API_ENVELOPE_MALFORMED")
    if value.get("ok") is False:
        require(value.get("code") == "NOT_FOUND" and value.get("data") is None,
                "UNEXPECTED_ARTIFACT_API_REJECTION")
        return None
    require(value.get("ok") is True and value.get("code") is None
            and isinstance(value.get("data"), dict), "API_ENVELOPE_MALFORMED")
    data = value["data"]
    require(data.get("tx_id_hex") == tx and data.get("kind") == kind
            and isinstance(data.get("artifact_b64"), str), "ARTIFACT_RESPONSE_IDENTITY")
    encoded = data["artifact_b64"]
    require(0 < len(encoded) <= MAX_RESPONSE, "ARTIFACT_BASE64_BOUND")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise PublicationFailure("ARTIFACT_BASE64_ENCODING") from None
    require(raw and len(raw) <= MAX_RESPONSE
            and base64.b64encode(raw).decode() == encoded, "ARTIFACT_BASE64_ENCODING")
    return raw


class Experiment:
    def __init__(self, run, directory, helper, cold, ownership, process_module, budget, seed_input):
        self.run, self.directory, self.helper = run, directory, helper
        self.cold, self.process_module, self.budget = cold, process_module, budget
        self.owned = ownership.OwnedProcesses(run)
        self.commands = process_module.Commands(cold, directory)
        self.api_count = 0
        self.api_bytes = 0
        self.stages = []
        self.seed_input = seed_input
        self.pre_state_sha256 = None
        self.original_request = run.lab.request
        run.spawn = self.spawn
        run.lab.command = self.command
        run.lab.request = self.request

    def spawn(self, operator, kind, records):
        self.budget.remaining()
        self.owned.records = records
        return self.owned.spawn(operator, kind)[1]

    def command(self, argv, log, timeout, workers=1):
        # The existing owned helper launcher explicitly sets Rayon1/Go1;
        # nested native replay still explicitly sets Go2 in NativeProcess.
        require(workers == 1, "ONE_HELPER_RAYON_WORKER_REQUIRED")
        return self.commands(argv, log, min(timeout, max(1, int(self.budget.remaining()))), 1)

    def request(self, address, value, **options):
        self.budget.remaining()
        options["timeout"] = min(options.get("timeout", 2), self.budget.remaining())
        result = self.original_request(address, value, **options)
        self.budget.remaining()
        return result

    def stage(self, name, seconds, operation):
        self.budget.enter(seconds)
        row = {"name": name, "limit_seconds": seconds, "status": "RUNNING"}
        self.stages.append(row)
        started = time.monotonic()
        signal.setitimer(signal.ITIMER_REAL, self.budget.remaining())
        try:
            result = operation()
            self.budget.remaining()
            row["status"] = "PASS"
            return result
        except BaseException:
            row["status"] = "FAIL"
            raise
        finally:
            row["duration_seconds"] = time.monotonic() - started
            signal.setitimer(signal.ITIMER_REAL, 0)

    def fixture(self, action):
        path = self.directory / (action + "-job.json")
        output = self.directory / (action + "-result.json")
        job = {"schema": "cec-publication-fixture-v0",
            "run": str(self.run.path), "run_id": self.run.manifest["run_id"],
            "manifest_sha256": self.run.manifest_hash, "action": action,
            "output": str(output), "artifact_directory": str(self.directory)}
        if action == "seed":
            job.update(self.seed_input)
        else:
            require(self.pre_state_sha256 is not None, "SEEDED_STATE_PIN_REQUIRED")
            job["expected_pre_state_sha256"] = self.pre_state_sha256
        self.cold.write_new(path, self.cold.encoded(job))
        self.command([str(self.helper), "--input", str(path)],
                     self.directory / (action + "-helper.log"), 120)
        value = json.loads(self.cold.read(output, 1024 * 1024), object_pairs_hook=self.cold.pairs)
        require(value.get("schema") == "cec-publication-fixture-result-v0"
                and value.get("status") == "PASS" and value.get("run_id") == self.run.manifest["run_id"]
                and value.get("manifest_sha256") == self.run.manifest_hash
                and value.get("action") == action, "FIXTURE_RESULT_CONTEXT")
        require(value.get("pre_state_sha256") == digest(self.directory / "pre-state.json"),
                "FIXTURE_PRE_STATE_PIN")
        if action == "seed":
            self.pre_state_sha256 = value["pre_state_sha256"]
        else:
            require(value["pre_state_sha256"] == self.pre_state_sha256, "SEEDED_STATE_PIN_CHANGED")
        return value

    def start(self):
        require(shutil.disk_usage(self.run.path).free >= 100 * 1024**3, "FREE_DISK_FLOOR")
        self.cold.stopped(self.run)
        result = self.run.start()
        require(result["ready"] and len(result["nodes"]) == 4, "GENUINE_N4_READINESS")
        for process, row in self.owned.children:
            require(process.poll() is None and self.run.check_process(row), "N4_PROCESS_IDENTITY")
            require(os.sched_getaffinity(process.pid) == os.sched_getaffinity(0), "DESCENDANT_AFFINITY")
        return result

    def call_artifact(self, operator, tx, kind):
        require(self.api_count < MAX_CALLS, "ARTIFACT_REQUEST_COUNT_BOUND")
        address = operator["api_address"]
        host, port = address.rsplit(":", 1)
        require(host == "127.0.0.1" and port.isascii() and port.isdigit()
                and 0 < int(port) < 65536, "LOOPBACK_API_ONLY")
        query = {"operation": "get_artifact", "tx_id_hex": tx, "kind": kind}
        request = urllib.request.Request("http://" + address + "/v0", method="POST",
            data=self.cold.encoded(query), headers={"Content-Type": "application/json"})
        self.api_count += 1
        with self.run.lab.OPENER.open(request, timeout=min(2, self.budget.remaining())) as response:
            raw = response.read(MAX_RESPONSE + 1)
        self.api_bytes += len(raw)
        # Keep even malformed/duplicate JSON or one-byte-over-bound input for
        # the private failure record; never serialize an unbounded response.
        self.cold.write_new(self.directory / f"api-response-{self.api_count:04}.raw", raw)
        require(len(raw) <= MAX_RESPONSE and self.api_bytes <= MAX_CALLS * MAX_RESPONSE,
                "ARTIFACT_RESPONSE_BYTES_BOUND")
        value = json.loads(raw, object_pairs_hook=self.cold.pairs)
        self.cold.write_new(self.directory / f"api-response-{self.api_count:04}.json",
            self.cold.encoded({"operator": operator["operator_id"], "request": query, "response": value}))
        self.budget.remaining()
        return artifact_response(value, tx, kind)

    def observe(self, tx):
        require(isinstance(tx, str) and len(tx) == 64
                and all(c in "0123456789abcdef" for c in tx), "SEEDED_TX_ID")
        artifacts = {}
        for attempt in range(30):
            for operator in self.run.manifest["validators"]:
                for kind in KINDS:
                    raw = self.call_artifact(operator, tx, kind)
                    if kind == "receipt":
                        require(raw is None, "UNEXPECTED_COMPLETE_RECEIPT")
                        continue
                    key = (operator["operator_id"], kind)
                    require(raw is not None or key not in artifacts, "RETAINED_ARTIFACT_DISAPPEARED")
                    if raw is not None:
                        if key in artifacts:
                            require(raw == artifacts[key], "RETAINED_ARTIFACT_CHANGED")
                        else:
                            artifacts[key] = raw
                            self.cold.write_new(self.directory / f"api-{key[0]}-{key[1]}.bin", raw)
            if len(artifacts) == 12:
                return {"status": "PASS", "rounds": attempt + 1, "artifacts": 12,
                        "receipt_absent_on_all_four": True,
                        "calls": self.api_count, "response_bytes": self.api_bytes}
            time.sleep(min(0.25, self.budget.remaining()))
        raise PublicationFailure("PUBLICATION_PROPAGATION_POLL_LIMIT")

    def stop(self):
        with self.run.lock():
            self.require_exact_owned_live_records()
            # The retained Popen handles, rather than arbitrary current run
            # records, are the only authority for termination. The reviewed
            # owner stops engines first and records their complete guards.
            self.owned.cleanup()
            require(all(p.returncode == 0 for p, _ in self.owned.children), "NORMAL_NATIVE_EXIT")
            self.cold.stopped(self.run)
            return {"status": "STOPPED", "history_preserved": True, "owned_only": True}

    def require_exact_owned_live_records(self):
        identity = lambda r: (r["boot_id"], r["pid"], r["start_ticks"])
        owned = {identity(row) for process, row in self.owned.children
                 if process.poll() is None and self.run.check_process(row)}
        live = {identity(row) for row in self.run.processes() if self.run.check_process(row)}
        require(live == owned and len(owned) == 8, "LIVE_RECORDS_NOT_EXACT_OWNED_N4")


def build_inputs(path, cold):
    local = (ROOT / ".local").resolve(strict=True)
    require(path.is_absolute() and path.is_relative_to(local), "PRIVATE_BUILD_MANIFEST")
    value = json.loads(cold.read(path, 1024 * 1024), object_pairs_hook=cold.pairs)
    require(value.get("schema") == "cec-publication-network-build-v0", "BUILD_SCHEMA")
    required = {"crates/cec-lab/examples/publication_fixture.rs",
                "crates/cec-lab/tests/publication_availability.py", "crates/cec-node/src/publication.rs",
                "Cargo.lock", "artifacts/crypto-lock.json"}
    require(required <= value.get("source_sha256", {}).keys(), "BUILD_SOURCE_COVERAGE")
    for relative, expected in value["source_sha256"].items():
        source = ROOT / relative
        require(source.resolve(strict=True) == source and source.is_relative_to(ROOT)
                and digest(source) == expected, "BUILD_SOURCE_CHANGED")
    require(set(value["binaries"]) == {"fixture", "node", "wallet", "generator"}, "BUILD_BINARY_SET")
    for row in value["binaries"].values():
        binary = Path(row["path"])
        cold.private(binary)
        require(binary.is_relative_to(local) and binary.stat().st_mode & 0o777 == 0o500
                and digest(binary) == row["sha256"], "FROZEN_BINARY_PIN")
    return value


def main():
    budget = Budget()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--controller", type=Path, required=True)
    parser.add_argument("--seed-input", type=Path, required=True)
    parser.add_argument("--service-unit", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    service = service_limits(args.service_unit)
    cold = load("publication_cold_utilities", ROOT / "crates/cec-lab/tests/cold_backup.py", COLD)
    ownership = load("publication_owned_processes", ROOT / "crates/cec-lab/tests/native_history_faults.py", OWNERSHIP)
    process_module = load("publication_owned_helpers", ROOT / "crates/cec-lab/tests/mode_replay.py", COMMANDS)
    build = build_inputs(args.build, cold)
    seed_input = json.loads(cold.read(args.seed_input, 65536), object_pairs_hook=cold.pairs)
    require(isinstance(seed_input, dict) and set(seed_input) == {"sender", "recipient", "amount"}
            and all(isinstance(seed_input[name], str) for name in ["sender", "recipient"])
            and type(seed_input["amount"]) is int and 0 < seed_input["amount"] < 2**63,
            "PRIVATE_SEED_INPUT_SCHEMA")
    run_path = args.run.resolve(strict=True)
    lab = load("publication_frozen_driver", run_path / "bin/cec-lab-driver.py", DRIVER)
    run = lab.Run(run_path)
    run.lab = lab
    require(run.manifest["mode"] == "cec" and len(run.manifest["validators"]) == 4
            and run.manifest["guarded_engine"]["candidate_lock_sha256"] == CANDIDATE,
            "FRESH_GUARDED_N4_CEC_REQUIRED")
    require([n["operator_id"] for n in run.manifest["validators"]] == [f"v{i:03}" for i in range(4)],
            "EXACT_N4_OPERATOR_SET")
    for name in ["node", "wallet", "generator"]:
        require(run.manifest["binaries"][name]["sha256"] == build["binaries"][name]["sha256"],
                "CURRENT_BUILD_REQUIRED")
    require(all(run.manifest["resources"][key] == 1 for key in
                ["proof_workers", "engine_workers", "node_proof_threads", "verification_workers", "collector_workers"]),
            "FINITE_ONE_WORKER_COMPONENTS")
    require(not run.processes() and not (run_path / "LOCAL-APP-TEST.json").exists(), "NEVER_STARTED_RUN")
    require(all(run.native_preflight(node)["height"] == 0 for node in run.manifest["validators"]),
            "PRISTINE_NATIVE_SIGNING_HISTORY")
    run.require_reference_signing()
    require(shutil.disk_usage(run_path).free >= 100 * 1024**3, "FREE_DISK_FLOOR")
    allowed = sorted(os.sched_getaffinity(0))
    require(len(allowed) == 12, "TWELVE_INHERITED_CPU_BUDGET")
    directory = args.controller.absolute()
    local = (ROOT / ".local").resolve(strict=True)
    require(directory.parent.resolve(strict=True) == directory.parent and directory.is_relative_to(local)
            and not directory.exists() and not directory.is_symlink()
            and not directory.is_relative_to(run_path) and not run_path.is_relative_to(directory),
            "NEW_DISJOINT_PRIVATE_CONTROLLER")
    cold.private(directory.parent, True)
    directory.mkdir(mode=0o700)
    cold.write_new(directory / "operation.lock", b"")
    marker = {"schema": "cec-publication-network-test-v0", "run_id": run.manifest["run_id"],
              "manifest_sha256": run.manifest_hash, "controller_id": uuid.uuid4().hex,
              "source_sha256": digest(Path(__file__)), "canonical_path": str(directory)}
    cold.write_new(directory / "CONTROLLER-SENTINEL.json", cold.encoded(marker))
    cold.write_new(run_path / "PUBLICATION-AVAILABILITY-TEST.json", cold.encoded(marker))
    experiment = Experiment(run, directory, Path(build["binaries"]["fixture"]["path"]),
                            cold, ownership, process_module, budget, seed_input)
    result = {"schema": "cec-publication-network-result-v0", "status": "RUNNING",
              "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash,
              "build_sha256": digest(args.build), "source_sha256": digest(Path(__file__)),
              "service_enforcement": service,
              "cpu_affinity": sorted(os.sched_getaffinity(0)), "deferred_cleanup_signals": [],
              "bounds": {"whole_seconds": 600, "teardown_reserve_seconds": 65,
                         "service_runtime_seconds": 540, "service_stop_seconds": 40,
                         "api_requests": MAX_CALLS, "api_response_bytes": MAX_RESPONSE,
                         "steady_node_and_engine_workers": 8, "helper_rayon_threads": 1,
                         "nested_native_observer_go_threads": 2, "no_performance_claim": True}}
    cleaning = False

    def interrupted(number, _frame):
        if cleaning:
            result["deferred_cleanup_signals"].append(number)
            result["status"] = "FAIL"
        else:
            raise PublicationFailure("FINITE_PUBLICATION_EXPERIMENT_INTERRUPTED")

    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGALRM]:
        signal.signal(number, interrupted)
    with cold.file_lock(directory / "operation.lock"):
        try:
            result["seed"] = experiment.stage("seed", 120, lambda: experiment.fixture("seed"))
            result["start"] = experiment.stage("native_start", 195, experiment.start)
            result["observation"] = experiment.stage("observe", 60,
                lambda: experiment.observe(result["seed"]["tx_id_hex"]))
            result["artifact_verification"] = experiment.stage("verify_artifacts", 30,
                lambda: experiment.fixture("verify"))
            result["signed_replay"] = experiment.stage("signed_replay", 90, run.verify)
            verified = result["signed_replay"]["verified"]
            require(result["signed_replay"]["status"] == "PASS"
                    and result["signed_replay"]["validators"] == 4, "FULL_SIGNED_N4_REPLAY")
            result["stop"] = experiment.stage("normal_stop", 45, experiment.stop)
            result["inspection"] = experiment.stage("stopped_inspection", 60,
                lambda: experiment.fixture("inspect"))
            # The fixture checks actual unspent roots/supply and no committed T;
            # the normal verifier binds every signed checkpoint to that state.
            require(verified["root_hex"] == result["inspection"]["root_hex"]
                    and verified["tree_size"] == result["inspection"]["tree_size"],
                    "SIGNED_HISTORY_AND_STOPPED_EMPTY_LEDGER")
            result["status"] = "PASS"
        except BaseException as error:
            result["status"] = "FAIL"
            result["error"] = str(error) if isinstance(error, PublicationFailure) else type(error).__name__
        finally:
            cleaning = True
            signal.setitimer(signal.ITIMER_REAL, 0)
            errors = []
            for cleanup in [experiment.owned.cleanup, experiment.commands.cleanup]:
                try:
                    cleanup()
                except BaseException as error:
                    errors.append(type(error).__name__)
            result["stages"] = experiment.stages
            result["processes"] = experiment.owned.records
            result["helper_processes"] = experiment.commands.rows
            result["active_owned_processes"] = sum(not process_module.absent(row)
                for row in result["processes"] + result["helper_processes"])
            result["cleanup_errors"] = errors
            result["duration_seconds"] = time.monotonic() - budget.started
            if errors or result["active_owned_processes"] or result["duration_seconds"] > 600:
                result["status"] = "FAIL"
            cold.write_new(directory / "result.json", cold.encoded(result))
    print(json.dumps({"status": result["status"], "active_owned_processes": result["active_owned_processes"]}))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status": "FAIL", "phase": "preflight", "error": type(error).__name__}), file=sys.stderr)
        raise SystemExit(1)
