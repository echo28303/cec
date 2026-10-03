#!/usr/bin/env python3
"""Paired non-native production instrumentation component calibration.

No initializer, wallet, signing state, payment, receipt, native node or engine is
created. Synthetic endpoint-server cost is included in collector CPU brackets.
All inputs/outputs remain local; the result does not claim whole-pipeline overhead.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.server
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import queue
import resource
import signal
import statistics
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
REPEATS = 5
ACTIONS = 1000
ROLES = 4
DEADLINE_SECONDS = 300
MAX_RESULT = 4 * 1024**2
MAX_CALIBRATION_RECORDS = 1000 * 4
MAX_NSR_JOURNAL = 512 * 1024**2
MAX_NSR_TRACE = 1024**3
TOKEN = "public-synthetic-calibration-token"


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def cpu_ns():
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return round((usage.ru_utime + usage.ru_stime) * 1_000_000_000)


def bracket(call):
    cpu, started = cpu_ns(), time.monotonic_ns()
    result = call()
    return result, dict(elapsed_ns=time.monotonic_ns() - started, cpu_ns=cpu_ns() - cpu)


def private_write(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
    need(len(raw) <= MAX_RESULT, "CALIBRATION_RESULT_BOUND")
    with path.open("xb") as stream:
        os.chmod(path, 0o600)
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_paths():
    return {"collector":ROOT / "scripts/cec-nsr.py",
            "http_reader":ROOT / "scripts/cec-lab",
            "calibration":Path(__file__).resolve(),
            "callbacks":ROOT / "crates/cec-abci/src/callback_metrics.rs",
            "candidate_cache":ROOT / "crates/cec-abci/src/candidate_cache.rs",
            "writer":ROOT / "crates/cec-store/src/performance.rs",
            "component_calibration":ROOT / "crates/cec-wallet/examples/nsr_instrumentation_calibration.rs"}


def source_identity(paths=None):
    return {name:digest(path) for name,path in (source_paths() if paths is None else paths).items()}


def verify_source_identity(observed, pinned):
    need(type(observed) is dict and observed == pinned, "COLLECTOR_SOURCE_IDENTITY_CHANGED")


def component_source_identity(pinned):
    return {name:pinned[source] for name,source in (
        ("callbacks", "callbacks"), ("candidate_cache", "candidate_cache"),
        ("writer", "writer"), ("calibration", "component_calibration"))}


def verify_component_source_identity(observed, pinned):
    need(type(observed) is dict and observed == component_source_identity(pinned),
         "COUNTER_SOURCE_IDENTITY_CHANGED")


def source_identity_regression():
    # No services/processes: qualify prospective pinning and every worker's set.
    import tempfile
    with tempfile.TemporaryDirectory() as temporary:
        paths = {name:Path(temporary) / name for name in source_paths()}
        for name,path in paths.items():
            path.write_text("public synthetic source " + name)
        pinned = source_identity(paths)
        verify_source_identity(source_identity(paths), pinned)
        for name in paths:
            changed_worker = dict(pinned); changed_worker[name] = "0" * 64
            try:
                verify_source_identity(changed_worker, pinned)
            except Refused as error:
                need(str(error) == "COLLECTOR_SOURCE_IDENTITY_CHANGED", "SOURCE_REGRESSION_ERROR")
            else:
                raise Refused("CHANGED_WORKER_SOURCE_ADMITTED")
        for name,path in paths.items():
            original = path.read_text()
            path.write_text(original + " changed after campaign pin")
            try:
                verify_source_identity(source_identity(paths), pinned)
            except Refused as error:
                need(str(error) == "COLLECTOR_SOURCE_IDENTITY_CHANGED", "SOURCE_REGRESSION_ERROR")
            else:
                raise Refused("CHANGED_CAMPAIGN_SOURCE_ADMITTED")
            path.write_text(original)
            verify_source_identity(source_identity(paths), pinned)
        component = component_source_identity(pinned)
        verify_component_source_identity(component, pinned)
        for name in component:
            changed_binary = dict(component); changed_binary[name] = "0" * 64
            try:
                verify_component_source_identity(changed_binary, pinned)
            except Refused as error:
                need(str(error) == "COUNTER_SOURCE_IDENTITY_CHANGED", "SOURCE_REGRESSION_ERROR")
            else:
                raise Refused("STALE_COMPONENT_DEPENDENCY_ADMITTED")
        for observed in ({name:value for name,value in component.items() if name != "candidate_cache"},
                         dict(component, extra="0" * 64)):
            try:
                verify_component_source_identity(observed, pinned)
            except Refused:
                pass
            else:
                raise Refused("NON_CLOSED_COMPONENT_SOURCE_SET_ADMITTED")
        for worker in ({name:value for name,value in pinned.items() if name != "http_reader"},
                       dict(pinned, extra="0" * 64)):
            try:
                verify_source_identity(worker, pinned)
            except Refused:
                pass
            else:
                raise Refused("NON_CLOSED_WORKER_SOURCE_SET_ADMITTED")
    print(f"PASS: all{len(paths)} prospective source pins; changed source/worker hash; stale compiled component dependency; missing/extra source fields; unchanged final set")



class Endpoint(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > 65536:
            self.send_error(400); return
        request = json.loads(self.rfile.read(int(length)))
        operation = request.get("operation")
        if operation == "get_metrics" and self.headers.get("Authorization") == "Bearer " + TOKEN:
            data = {"schema":"public-synthetic-metrics-v1", "submitted":ACTIONS,
                    "completed_unique":0, "payment_population":"no_payments_created",
                    "verification":{"proof_checks":0,"authorization_checks":0},
                    "writer":{"enabled":False}, "transport":{"logical_frame_bytes_sent":0}}
        elif operation == "get_health":
            data = {"ready":True,"height":0,"signing_halted":False,
                    "scope":"synthetic_loopback_endpoint_not_a_native_node"}
        else:
            self.send_error(403); return
        raw = json.dumps({"ok":True,"code":None,"data":data}, separators=(",", ":")).encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)


class SyntheticRun:
    """Explicit synthetic census; each retained PID is a distinct owned sleeper."""
    def __init__(self, path, validators, processes):
        self.path = path
        self.manifest = dict(validators=validators)
        self.owned = processes
        self.rows = [dict(operator=row["operator_id"], kind=kind, pid=process.pid)
                     for row, pair in zip(validators, processes)
                     for kind, process in zip(("node", "engine"), pair)]

    def processes(self):
        return list(self.rows)

    def check_process(self, row):
        return any(process.pid == row["pid"] and process.poll() is None
                   for pair in self.owned for process in pair)


def synthetic_event_work():
    events = queue.Queue(maxsize=128)
    results = []
    def produce(role):
        for action in range(ACTIONS):
            raw = json.dumps(dict(role=role, action=action, event="public_synthetic"), sort_keys=True).encode("ascii")
            events.put(raw, timeout=5)
    def consume():
        total = 0
        for _ in range(MAX_CALIBRATION_RECORDS):
            raw = events.get(timeout=5)
            for _ in range(100):
                raw = hashlib.sha256(raw).digest()
            total += len(raw)
        results.append(total)
    with concurrent.futures.ThreadPoolExecutor(max_workers=ROLES + 1) as pool:
        consumer = pool.submit(consume)
        producers = [pool.submit(produce, role) for role in range(ROLES)]
        for future in producers:
            future.result(timeout=30)
        consumer.result(timeout=30)
    need(results == [32 * MAX_CALIBRATION_RECORDS], "SYNTHETIC_EVENT_CENSUS")
    return dict(actions=ACTIONS, roles=ROLES, records=MAX_CALIBRATION_RECORDS,
                checksum_bytes=results[0], queue_capacity=128,
                scope="public synthetic work; no production journal/reducer/payment claim")


def collector_worker(path, enabled):
    pinned_sources = source_identity()
    nsr = load(ROOT / "scripts/cec-nsr.py", "nsr_calibration_metrics")
    lab = load(ROOT / "scripts/cec-lab", "nsr_calibration_lab")
    owned = []
    server = None
    server_thread = None
    started = time.monotonic_ns()
    try:
        def startup():
            nonlocal server, server_thread
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Endpoint)
            server.daemon_threads = False
            server_thread = threading.Thread(target=server.serve_forever, name="synthetic-endpoints")
            server_thread.start()
            validators = []
            (path / "validators").mkdir(mode=0o700)
            for index in range(9):
                operator = f"public-synthetic-{index}"
                directory = path / "validators" / operator
                directory.mkdir(mode=0o700)
                token_path = directory / "metrics-token"
                token_path.write_text(TOKEN); token_path.chmod(0o600)
                pair = []
                owned.append(pair)
                for _ in range(2):
                    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"],
                                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                               stderr=subprocess.DEVNULL)
                    pair.append(process)
                validators.append(dict(operator_id=operator, api_address=f"127.0.0.1:{server.server_port}"))
            return SyntheticRun(path, validators, owned)
        run, startup_bracket = bracket(startup)
        collector = nsr.Metrics(lab, run, None, path / "captures.jsonl")
        captures = []
        def capture(phase):
            if enabled:
                sample, timing = bracket(lambda: collector.capture(phase))
                need(sample["complete"] is True and len(sample["nodes"]) == 9, "SYNTHETIC_CAPTURE_COMPLETE")
                captures.append(dict(phase=phase, **timing))
        total_cpu, total_started = cpu_ns(), time.monotonic_ns()
        capture("startup")
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            work = pool.submit(synthetic_event_work)
            for tick in range(1, 4):
                due = total_started + tick * 1_000_000_000
                remaining = due - time.monotonic_ns()
                if remaining > 0:
                    time.sleep(remaining / 1_000_000_000)
                capture("periodic")
            workload = work.result(timeout=30)
        capture("final")
        elapsed_ns, process_cpu_ns = time.monotonic_ns() - total_started, cpu_ns() - total_cpu
        capture_bytes = collector.path.stat().st_size if enabled else None
        need(capture_bytes is None or capture_bytes <= 5 * MAX_RESULT, "CALIBRATION_CAPTURE_BOUND")
        need(time.monotonic_ns() - started < DEADLINE_SECONDS * 1_000_000_000, "CALIBRATION_DEADLINE")
        verify_source_identity(source_identity(), pinned_sources)
        private_write(path / "result.json", dict(
            schema="cec-nsr-collector-component-v1", status="PASS", enabled=enabled,
            scope="actual Metrics.capture against synthetic loopback endpoints and real owned sleeper proc census; CPU includes endpoint fixture; no native generations",
            native_initializers=0, validators=9, owned_processes=18, captures=captures,
            http_requests=90 if enabled else 0,
            capture_bytes=capture_bytes, snapshot_interval_ns=1_000_000_000,
            startup=startup_bracket, elapsed_ns=elapsed_ns, cpu_ns=process_cpu_ns,
            workload=workload, journal_scope="not measured by this synthetic fixture",
            completed_work_time_ns=None,
            workload_timing_scope="completed synthetic work time and capture overlap are unmeasured;3-second whole-worker elapsed is wait dominated, not causal workload slowdown",
            production_bounds=dict(role_journal_bytes=MAX_NSR_JOURNAL, trace_bytes=MAX_NSR_TRACE),
            deadline_seconds=DEADLINE_SECONDS,
            sources=pinned_sources))
    finally:
        for pair in owned:
            for process in pair:
                if process.poll() is None:
                    process.terminate()
            for process in pair:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
        if server is not None:
            server.shutdown(); server.server_close()
        if server_thread is not None:
            server_thread.join(timeout=5)
            need(not server_thread.is_alive(), "CALIBRATION_SERVER_NOT_REAPED")


def dispersion(values):
    need(len(values) == REPEATS and all(type(value) is int for value in values), "CALIBRATION_DISPERSION_POPULATION")
    return dict(values=values, minimum=min(values), median=statistics.median(values),
                maximum=max(values), population_stdev=statistics.pstdev(values))


def paired_summary(rows, section, operations):
    pairs = []
    for index in range(REPEATS):
        disabled, enabled = rows[(index, False)][section], rows[(index, True)][section]
        pairs.append(dict(elapsed_ns=enabled["elapsed_ns"] - disabled["elapsed_ns"],
                          cpu_ns=enabled["cpu_ns"] - disabled["cpu_ns"]))
    return dict(operations=operations,
                elapsed_ns=dispersion([row["elapsed_ns"] for row in pairs]),
                cpu_ns=dispersion([row["cpu_ns"] for row in pairs]),
                elapsed_increment_ns_per_operation=[row["elapsed_ns"] / operations for row in pairs],
                cpu_increment_ns_per_operation=[row["cpu_ns"] / operations for row in pairs])


def child(command, environment, timeout, code, process_group=False):
    process = subprocess.Popen(command, env=environment, start_new_session=process_group,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    successful = False
    try:
        status = process.wait(timeout=timeout)
        need(status == 0, code)
        successful = True
    finally:
        if process_group and not successful:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            if process_group:
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if process_group:
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
                process.wait(timeout=10)


def campaign(binary, output):
    pinned_sources = source_identity()
    nsr = load(ROOT / "scripts/cec-nsr.py", "nsr_calibration_helpers")
    verify_source_identity(source_identity(), pinned_sources)
    output = nsr.private_directory(output, create=True)
    private_write(output / "sources.json", pinned_sources)
    binary = Path(binary).resolve(strict=True)
    need(binary.is_file() and os.access(binary, os.X_OK), "CALIBRATION_EXECUTABLE")
    started = time.monotonic_ns()
    components, collectors = {}, {}
    for index in range(REPEATS):
        # Balanced prospective order; never repeat selectively on a failed sample.
        for enabled in ((False, True) if index % 2 == 0 else (True, False)):
            need(time.monotonic_ns() - started < DEADLINE_SECONDS * 1_000_000_000, "CALIBRATION_DEADLINE")
            verify_source_identity(source_identity(), pinned_sources)
            directory = output / f"pair-{index}-{'enabled' if enabled else 'disabled'}"
            directory.mkdir(mode=0o700)
            component_path = directory / "components.json"
            environment = os.environ.copy(); environment["CEC_P1_METRICS"] = "1" if enabled else "0"
            remaining = DEADLINE_SECONDS - (time.monotonic_ns() - started) / 1_000_000_000
            child([str(binary), str(component_path)], environment,
                  min(60, remaining), "COUNTER_CALIBRATION_FAILED")
            component = nsr.read(component_path, MAX_RESULT)
            verify_source_identity(source_identity(), pinned_sources)
            verify_component_source_identity(component.get("sources"), pinned_sources)
            need(component["schema"] == "cec-nsr-instrumentation-component-v1"
                 and component["status"] == "PASS" and component["enabled"] is enabled
                 and component["native_initializers"] == 0
                 and component["actions"] == ACTIONS and component["roles"] == ROLES
                 and component["callbacks_operations"] == 1000 * 4 * 100 * 3
                 and component["writer_operations"] == 1000 * 4 * 100 * 2,
                 "COUNTER_SOURCE_OR_POPULATION")
            components[index, enabled] = component
            collector_path = directory / "collector"
            collector_path.mkdir(mode=0o700)
            remaining = DEADLINE_SECONDS - (time.monotonic_ns() - started) / 1_000_000_000
            child([sys.executable, str(Path(__file__).resolve()), "worker", str(collector_path), str(int(enabled))],
                  environment, min(60, remaining), "COLLECTOR_CALIBRATION_FAILED", process_group=True)
            collector = nsr.read(collector_path / "result.json", MAX_RESULT)
            need(collector["schema"] == "cec-nsr-collector-component-v1"
                 and collector["status"] == "PASS" and collector["enabled"] is enabled
                 and collector["native_initializers"] == 0
                 and collector["workload"]["records"] == MAX_CALIBRATION_RECORDS
                 and len(collector["captures"]) == (5 if enabled else 0),
                 "COLLECTOR_SOURCE_OR_POPULATION")
            verify_source_identity(collector["sources"], pinned_sources)
            collectors[index, enabled] = collector
    verify_source_identity(source_identity(), pinned_sources)
    callbacks = paired_summary(components, "callbacks", 1000 * 4 * 100 * 3)
    writer = paired_summary(components, "writer", 1000 * 4 * 100 * 2)
    deadline_met = time.monotonic_ns() - started < DEADLINE_SECONDS * 1_000_000_000
    bound = deadline_met and all(value <= 20000 for row in (callbacks, writer)
                for value in row["elapsed_increment_ns_per_operation"] + row["cpu_increment_ns_per_operation"])
    captures = [row for (index, enabled), result in sorted(collectors.items()) if enabled for row in result["captures"]]
    result = dict(schema="cec-nsr-instrumentation-calibration-v1", status="PASS" if bound else "FAIL",
                  scope="paired non-native components; no whole-pipeline causal overhead, native finality or zero-overhead claim",
                  native_initializers=0, paired_repetitions=REPEATS, order="alternating_disabled_enabled",
                  actions=ACTIONS, roles=ROLES,
                  component_iterations_total=400000, component_iterations_per_thread=100000,
                  callbacks=callbacks, writer=writer,
                  collector_sources=pinned_sources, collector_sources_unchanged_at_end=True,
                  startup=paired_summary(components, "startup", 1),
                  snapshots=paired_summary(components, "snapshots", 1000),
                  collector=paired_summary({key:{"total":value} for key,value in collectors.items()}, "total", 1),
                  collector_enabled_capture_count=len(captures),
                  collector_enabled_http_requests=sum(value["http_requests"] for (index,enabled),value in collectors.items() if enabled),
                  collector_capture_elapsed_ns=[row["elapsed_ns"] for row in captures],
                  collector_capture_cpu_ns=[row["cpu_ns"] for row in captures],
                  collector_scope="descriptive complete capture cost including endpoint sampling/serialization/append/flush and startup/final fsync; endpoint server CPU included; periodic captures do not fsync",
                  completed_work_time_ns=None,
                  collector_paired_total_scope="3-second whole-worker elapsed is wait dominated; completed-work timing and capture overlap unmeasured; not causal workload slowdown",
                  native_journal_scope="use retained actual production journal brackets separately; their occupied-wall union is not causal slowdown",
                  incremental_acceptance_ns_per_operation=20000, absolute_bound_passed=bound,
                  elapsed_ns=time.monotonic_ns()-started, deadline_seconds=DEADLINE_SECONDS,
                  binary_sha256=digest(binary), collector_sha256=digest(ROOT / "scripts/cec-nsr.py"),
                  calibration_sha256=digest(Path(__file__).resolve()),
                  matched_formal_scope="all instrumentation remains included in formal timings; no subtraction",
                  cleanup="owned synthetic workers and loopback server reaped by every worker")
    verify_source_identity(source_identity(), pinned_sources)
    private_write(output / "result.json", result)
    need(bound, "COUNTER_INCREMENTAL_BOUND_FAILED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run"); run.add_argument("binary", type=Path); run.add_argument("output", type=Path)
    sub.add_parser("self-test")
    worker = sub.add_parser("worker"); worker.add_argument("output", type=Path); worker.add_argument("enabled", type=int, choices=(0, 1))
    args = parser.parse_args()
    try:
        if args.command == "run":
            campaign(args.binary, args.output)
        elif args.command == "self-test":
            source_identity_regression()
        else:
            nsr = load(ROOT / "scripts/cec-nsr.py", "nsr_calibration_private")
            def interrupted(_number, _frame):
                raise Refused("CALIBRATION_INTERRUPTED")
            signal.signal(signal.SIGTERM, interrupted)
            signal.signal(signal.SIGINT, interrupted)
            collector_worker(nsr.private_directory(args.output), bool(args.enabled))
        return 0
    except (Refused, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("NSR_INSTRUMENTATION_CALIBRATION_" + (str(error) if isinstance(error, Refused) else type(error).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
