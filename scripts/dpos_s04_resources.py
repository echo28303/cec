#!/usr/bin/env python3
"""Place one owned validator in a transient user slice and record its resources."""

import argparse
from datetime import datetime, timezone
from fractions import Fraction
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import threading
import time
from uuid import uuid4

from dpos_resource_sample import storage


CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")
MEMORY_LIMIT = 16 * 1024**3
CPU_COUNT = 8
SAMPLE_INTERVAL = 1.0
CONTROLS = ("cgroup.controllers", "cgroup.subtree_control", "cpuset.cpus.effective",
            "cpu.max", "memory.max", "memory.swap.max")
DEVICE_COUNTERS = ("read_ios", "read_merges", "read_sectors_512", "read_ms",
                   "write_ios", "write_merges", "write_sectors_512", "write_ms",
                   "in_flight", "io_ms", "weighted_io_ms")


def command(*args):
    return subprocess.check_output(args, text=True, timeout=10).strip()


def read_optional(path):
    try:
        return path.read_text().strip()
    except FileNotFoundError:
        return None


def counters(raw):
    return dict((key, int(value)) for key, value in (line.split() for line in raw.splitlines()))


def write_json(path, row):
    with open(path, "x", opener=private_file) as file:
        json.dump(row, file, sort_keys=True, indent=2)
        file.write("\n")


def private_file(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def volume(path):
    info = os.statvfs(path)
    return dict(total_bytes=info.f_blocks * info.f_frsize,
                free_bytes=info.f_bavail * info.f_frsize, total_inodes=info.f_files,
                free_inodes=info.f_favail)


def filesystem(path):
    mount, = json.loads(command("findmnt", "--json", "--target", str(path),
                                "--output", "TARGET,SOURCE,FSTYPE,MAJ:MIN"))["filesystems"]
    sys_device = Path("/sys/dev/block") / mount["maj:min"]
    device = sys_device.resolve(strict=True) if sys_device.exists() else None
    disk = device.parent if device and (device / "partition").exists() else device
    return dict(path=str(path), mount=mount, volume=volume(path),
                device=disk.name if disk else None,
                model=read_optional(disk / "device/model") if disk else None,
                rotational=read_optional(disk / "queue/rotational") if disk else None,
                dedicated_capacity_bytes=None)


def process_fields(pid):
    raw = (PROC / str(pid) / "stat").read_text()
    return raw[raw.rfind(")") + 2:].split()


def process_group_path(pid):
    raw = (PROC / str(pid) / "cgroup").read_text()
    path, = (line[3:] for line in raw.splitlines() if line.startswith("0::"))
    return path


def inode(path):
    status = path.stat()
    return status.st_dev, status.st_ino


def descendants(root_pid):
    """Include children of native threads and processes in separate sessions."""
    pending = [root_pid]
    seen = {root_pid}
    while pending:
        parent = pending.pop()
        for path in (PROC / str(parent) / "task").glob("*/children"):
            for value in (read_optional(path) or "").split():
                pid = int(value)
                if pid not in seen:
                    seen.add(pid)
                    pending.append(pid)
                    yield pid


def cpu_selection(cpus):
    allowed = os.sched_getaffinity(0)
    cores = {}
    for cpu in sorted(allowed):
        topology = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        siblings = (topology / "thread_siblings_list").read_text().strip()
        cores[cpu] = siblings
    if cpus is None:
        first_by_core = {}
        for cpu, siblings in cores.items():
            first_by_core.setdefault(siblings, cpu)
        cpus = list(first_by_core.values())[:CPU_COUNT]
    selected = sorted(set(cpus))
    if (len(selected) != CPU_COUNT or not set(selected) <= allowed
            or len({cores[cpu] for cpu in selected}) != CPU_COUNT):
        raise ValueError("eight available logical CPUs on distinct physical cores are required")
    return selected, cores


def host_memory():
    keys = {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}
    rows = (line.split() for line in (PROC / "meminfo").read_text().splitlines())
    return {parts[0][:-1]: int(parts[1]) for parts in rows if parts[0][:-1] in keys}


def environment_record(root, cpus=None):
    """Record the planned local topology before any validator execution."""
    selected, siblings = cpu_selection(cpus)
    cpuinfo = (PROC / "cpuinfo").read_text().splitlines()
    return {
        "schema": "cec-dpos-s04-validator-environment-v1",
        "class": "CONSTRAINED_PROXY", "host": platform.node(), "kernel": platform.release(),
        "os": platform.freedesktop_os_release()["PRETTY_NAME"], "machine": platform.machine(),
        "cpu_model": next(line.split(":", 1)[1].strip() for line in cpuinfo if line.startswith("model name")),
        "host_memory_kib": host_memory(), "cpu_siblings": siblings, "validator_cpus": selected,
        "cpu_selection": "inherited taskset; read back per thread", "requested_cpu_quota": CPU_COUNT,
        "requested_memory_max_bytes": MEMORY_LIMIT, "requested_swap_max_bytes": 0,
        "validator_filesystem": filesystem(Path(root).resolve(strict=True)),
        "clock": {"source": "SystemClock", "ntp_synchronized": command(
            "timedatectl", "show", "-p", "NTPSynchronized", "--value")},
        "network": "IPv4 loopback; shared host counters", "sample_interval_seconds": SAMPLE_INTERVAL,
        "placement": "Node/financial writer and Guard/native engine in validator slice; other roles outside",
        "provider": "Local A7 protected Deposit has no provider replicas or PNDR archive-verifier process.",
        "limits": "Shared CPU, disk, kernel, cache, network and fault domain; shared SSD capacity."
                  " CPU quota is a kernel control; selected CPU IDs are inherited affinity."
                  " Process samples can miss children or thread changes between observations.",
    }


class ValidatorEnvelope:
    def __init__(self, output, validator_root, cpus=None):
        self.output = Path(output).resolve(strict=True)
        self.root = Path(validator_root).resolve(strict=True)
        self.environment = environment_record(self.root, cpus)
        self.cpus = self.environment["validator_cpus"]
        self.name = "cecs04" + uuid4().hex
        self.slice = self.name + ".slice"
        self.group = None
        self.path = None
        self.roles = {}
        self.observed = {}
        self.other_observed = {}
        self.last_sample = None
        self.error = None
        self.finished = threading.Event()
        self.lock = threading.RLock()
        self.thread = None
        self.log = None
        self.disk = self.environment["validator_filesystem"]

    def __enter__(self):
        props = ("Description", "s", "CEC S04 measured validator", "CPUQuotaPerSecUSec", "t", "8000000",
                 "MemoryMax", "t", str(MEMORY_LIMIT), "MemorySwapMax", "t", "0",
                 "CPUAccounting", "b", "true", "MemoryAccounting", "b", "true",
                 "IOAccounting", "b", "true")
        try:
            command("busctl", "--user", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                    "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))",
                    self.slice, "fail", str(len(props) // 3), *props, "0")
            self.group = command("systemctl", "--user", "show", self.slice, "-p", "ControlGroup", "--value")
            self.path = CGROUP / self.group.lstrip("/")
            if not self.group.endswith("/" + self.slice) or not self.path.is_dir():
                raise RuntimeError("transient validator slice did not start")
            self.log = open(self.output / "validator-resource-samples.jsonl", "x", opener=private_file)
            controls = self.controls()
            write_json(self.output / "validator-environment.json", dict(
                self.environment, cgroup=self.group, controls=controls))
            self.sample("before-workers")
            self.thread = threading.Thread(target=self._sample_loop, name="s04-validator-resources")
            self.thread.start()
            return self
        except BaseException as error:
            try:
                self.close()
            except (RuntimeError, OSError, subprocess.SubprocessError) as cleanup_error:
                error.add_note(f"Validator slice cleanup failed: {cleanup_error}")
            raise

    def controls(self):
        groups = [self.path, *[path for path in self.path.parents if path == CGROUP or CGROUP in path.parents]]
        rows = {str(path.relative_to(CGROUP)): {key: read_optional(path / key) for key in CONTROLS}
                for path in groups}
        selected = next(iter(rows.values()))
        if (selected["cpu.max"] is None or selected["memory.max"] != str(MEMORY_LIMIT)
                or selected["memory.swap.max"] != "0"):
            raise RuntimeError("validator slice CPU, memory or swap controls are not effective")
        quota, period = selected["cpu.max"].split()
        if quota == "max" or Fraction(int(quota), int(period)) != CPU_COUNT:
            raise RuntimeError("the validator slice does not enforce eight CPU equivalents")
        quotas = []
        for row in rows.values():
            if row["cpu.max"]:
                quota, period = row["cpu.max"].split()
                if quota != "max":
                    quotas.append(Fraction(int(quota), int(period)))
            if row["memory.max"] not in (None, "max") and int(row["memory.max"]) < MEMORY_LIMIT:
                raise RuntimeError("a validator ancestor has a tighter memory cap")
        if min(quotas) != CPU_COUNT:
            raise RuntimeError("a validator ancestor has a tighter CPU quota")
        return rows

    def wrap(self, label, argv):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", label):
            raise ValueError("invalid validator worker label")
        return ["/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect",
                "--unit=" + self._scope(label), "--slice=" + self.slice,
                "--", "/usr/bin/taskset", "-c", ",".join(map(str, self.cpus)), *argv]

    def _scope(self, label):
        return self.name + "-" + label + ".scope"

    def register(self, label, process, argv):
        expected = inode(Path(argv[0]))
        expected_group = self.group + "/" + self._scope(label)
        deadline = time.monotonic() + 10
        while process.poll() is None and time.monotonic() < deadline:
            try:
                actual = inode(PROC / str(process.pid) / "exe")
                if actual == expected:
                    self.controls()
                    row = self._process(process.pid)
                    if (row is None or row["cgroup"] != expected_group or row["sid"] != process.pid
                            or row["pgid"] != process.pid or row["cpu_ids"] != self.cpus):
                        raise RuntimeError("validator launch lost its process or resource boundary")
                    with self.lock:
                        self.roles[self._scope(label)] = dict(label=label, **row)
                    self.sample(label + "-exec")
                    return
            except FileNotFoundError:
                pass
            time.sleep(0.025)
        raise RuntimeError(f"validator worker failed to exec in owned scope: {label}")

    def _process(self, pid):
        path = PROC / str(pid)
        try:
            fields = process_fields(pid)
            first = int(fields[19])
            group = process_group_path(pid)
            cpu_ids = sorted(os.sched_getaffinity(pid))
            executable = (path / "exe").readlink()
            executable_device, executable_inode = inode(path / "exe")
            io = read_optional(path / "io")
            io = counters(io.replace(":", "")) if io is not None else None
            if int(process_fields(pid)[19]) != first or fields[0] in ("Z", "X"):
                return None
        except (FileNotFoundError, ProcessLookupError):
            return None
        return dict(pid=pid, start_ticks=first, state=fields[0], ppid=int(fields[1]),
                    pgid=int(fields[2]), sid=int(fields[3]),
                    cgroup=group, cpu_ids=cpu_ids, rss_bytes=int(fields[21]) * os.sysconf("SC_PAGE_SIZE"),
                    cpu_ticks=int(fields[11]) + int(fields[12]), executable=executable.name,
                    executable_device=executable_device, executable_inode=executable_inode, io=io)

    def _pids(self):
        groups = [self.path / "cgroup.procs", *self.path.glob("*/cgroup.procs")]
        return {int(pid) for group in groups for pid in (read_optional(group) or "").split()}

    def _check_threads(self, row):
        count = 0
        for thread in (PROC / str(row["pid"]) / "task").iterdir():
            try:
                actual = sorted(os.sched_getaffinity(int(thread.name)))
                group = (thread / "cgroup").read_text().strip().removeprefix("0::")
            except (FileNotFoundError, ProcessLookupError):
                continue
            if actual != self.cpus or group != row["cgroup"]:
                raise RuntimeError("validator descendant thread left its resource boundary")
            count += 1
        return count

    @staticmethod
    def observed_counters(rows):
        return dict(cpu_ticks=sum(row["cpu_ticks"] for row in rows.values()),
                    **{key: sum(row["io"][key] for row in rows.values() if row["io"] is not None)
                       for key in ("rchar", "wchar", "read_bytes", "write_bytes")})

    def sample(self, label=None):
        with self.lock:
            if self.error is not None:
                raise RuntimeError("validator resource observer failed") from self.error
            begin = time.monotonic_ns()
            if (label is None and self.last_sample is not None
                    and begin - self.last_sample["monotonic_ns"] < SAMPLE_INTERVAL * 10**9):
                return self.last_sample
            processes = []
            for pid in sorted(self._pids()):
                row = self._process(pid)
                if row is None or not row["cgroup"].startswith(self.group + "/"):
                    continue
                row["scope"] = scope = row["cgroup"].rsplit("/", 1)[-1]
                if scope in self.roles:
                    try:
                        row["threads_checked"] = self._check_threads(row)
                        row["worker_label"] = self.roles[scope]["label"]
                    except FileNotFoundError:
                        continue
                key = pid, row["start_ticks"]
                self.observed[key] = row
                self.other_observed.pop(key, None)
                processes.append(row)
            other_processes = []
            measured_pids = {row["pid"] for row in processes if "worker_label" in row}
            for pid in (os.getpid(), *descendants(os.getpid())):
                row = self._process(pid)
                if row is not None and not row["cgroup"].startswith(self.group + "/"):
                    if row["ppid"] in measured_pids:
                        raise RuntimeError("validator child process left its resource boundary")
                    self.other_observed[(pid, row["start_ticks"])] = row
                    other_processes.append(row)
            state = {name: read_optional(self.path / name) for name in (
                "cpu.stat", "memory.current", "memory.peak", "memory.events", "memory.swap.current",
                "io.stat", "cgroup.events")}
            for name in ("cpu.stat", "memory.events", "cgroup.events"):
                if state[name] is not None:
                    state[name] = counters(state[name])
            for name in ("memory.current", "memory.peak", "memory.swap.current"):
                if state[name] is not None:
                    state[name] = int(state[name])
            device = self.disk["device"]
            device_counters = read_optional(Path(f"/sys/class/block/{device}/stat")) if device else None
            row = dict(kind="sample", phase=label, time_utc=datetime.now(timezone.utc).isoformat(),
                       monotonic_ns=begin, cgroup_counters=state, measured_processes=processes,
                       other_processes=other_processes,
                       measured_process_counters=self.observed_counters(self.observed),
                       other_process_counters=self.observed_counters(self.other_observed),
                       clock_ticks_per_second=os.sysconf("SC_CLK_TCK"),
                       host_load=os.getloadavg(), host_memory_kib=host_memory(),
                       host_device_counters=dict(zip(DEVICE_COUNTERS, map(int, device_counters.split())))
                       if device_counters else None,
                       host_loopback_bytes={key: int((Path("/sys/class/net/lo/statistics") / key).read_text())
                                            for key in ("rx_bytes", "tx_bytes")})
            row["measurement_ns"] = time.monotonic_ns() - begin
            self.log.write(json.dumps(row, sort_keys=True) + "\n")
            self.log.flush()
            self.last_sample = row
            return row

    def _sample_loop(self):
        while not self.finished.wait(SAMPLE_INTERVAL):
            try:
                self.sample()
            except Exception as error:
                self.error = error
                return

    def cut(self, label, roots=None, excluded=()):
        roots = tuple(Path(root) for root in roots) if roots is not None else (self.root,)
        begin = time.monotonic_ns()
        row = dict(label=label, roots=list(map(str, roots)), excluded=list(map(str, excluded)),
                   storage=storage(roots, excluded=excluded), volumes={str(root): volume(root) for root in roots},
                   monotonic_ns=begin)
        row["measurement_ns"] = time.monotonic_ns() - begin
        with self.lock:
            self.log.write(json.dumps(dict(kind="storage_cut", **row), sort_keys=True) + "\n")
            self.log.flush()
        return row

    def assert_stopped(self):
        row = self.sample("validator-stopped")
        if row["cgroup_counters"]["cgroup.events"]["populated"] != 0:
            raise RuntimeError("validator slice still populated after ordered stop")

    def close(self):
        self.finished.set()
        try:
            if self.thread is not None:
                self.thread.join()
            if self.log is not None:
                self.log.close()
        finally:
            command("systemctl", "--user", "stop", self.slice)
        if self.path is not None and self.path.exists():
            raise RuntimeError("transient validator slice was not removed")

    def __exit__(self, exc_type, exc, traceback):
        try:
            if exc is None:
                self.assert_stopped()
        finally:
            self.close()


def sanity_check():
    """Verify both launch PIDs, aggregate accounting, reopening and cleanup."""
    with tempfile.TemporaryDirectory(prefix="cec-s04-resources-") as directory:
        path = Path(directory)
        with ValidatorEnvelope(path, path) as envelope:
            for generation in (1, 2):
                processes = []
                try:
                    for role in ("node", "guard"):
                        label = f"{role}-{generation}"
                        argv = ["/usr/bin/sleep", "10"]
                        if role == "guard":
                            argv = ["/usr/bin/python3", "-c", "\n".join((
                                "import signal, subprocess",
                                "with subprocess.Popen(['/usr/bin/sleep', '10'], start_new_session=True) as child:",
                                "    signal.signal(signal.SIGTERM, lambda *_: child.terminate())",
                                "    child.wait()",
                            ))]
                        process = subprocess.Popen(envelope.wrap(label, argv), start_new_session=True)
                        processes.append(process)
                        envelope.register(label, process, argv)
                    for _ in range(40):
                        observed = envelope.sample("smoke-both-workers")
                        if len(observed["measured_processes"]) == 3:
                            break
                        time.sleep(0.05)
                    measured = observed["measured_processes"]
                    assert len(measured) == 3
                    native, = (row for row in measured if row["ppid"] == processes[1].pid)
                    assert native["sid"] == native["pid"] and native["worker_label"] == f"guard-{generation}"
                    if generation == 1:
                        original = observed["cgroup_counters"]["cpu.stat"]["usage_usec"]
                    else:
                        assert observed["cgroup_counters"]["cpu.stat"]["usage_usec"] > original
                finally:
                    for process in processes:
                        process.terminate()
                    for process in processes:
                        process.wait(timeout=5)
                envelope.assert_stopped()
            envelope.cut("smoke-storage")
        assert not envelope.path.exists()
    print("PASS: complete validator slice, same-PID launch, reopening and cleanup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sanity-check", action="store_true", required=True)
    parser.parse_args()
    sanity_check()
