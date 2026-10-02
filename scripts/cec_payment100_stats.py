"""Small, secret-blind measurement helpers for the payment100 benchmark.

Linux /proc counters are samples, not per-stage instrumentation. In particular,
descendant own CPU samples and a parent's waited-child CPU are overlapping views
and must never be added together. No wallet files, argv, environ, executable paths,
or memory maps are inspected.
"""

from __future__ import annotations

import base64
import math
import os
from pathlib import Path
import statistics
import threading
import time
from typing import Iterable


def summarize_ns(values: Iterable[int | None]) -> dict:
    """Nearest-rank tail quantiles; median uses the usual middle-pair mean.

    None denotes unavailable/failed observations. Invalid durations are errors,
    rather than successful samples or silently missing observations.
    """
    present = []
    missing = 0
    for value in values:
        if value is None:
            missing += 1
        elif isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("duration must be nonnegative integer nanoseconds or None")
        else:
            present.append(value)
    present.sort()
    n = len(present)
    result = {"n": n, "missing": missing}
    result.update({name: None for name in
                   ("mean_ns", "median_ns", "p90_ns", "p95_ns", "p99_ns", "max_ns")})
    if n:
        result.update(mean_ns=sum(present) / n, median_ns=statistics.median(present),
                      max_ns=present[-1])
        for pct in (90, 95, 99):
            result[f"p{pct}_ns"] = present[(pct * n + 99) // 100 - 1]
    return result


def counter_delta(start: int | None, end: int | None) -> int | None:
    """Unavailable or reset counters stay unavailable, never become zero."""
    if start is None or end is None or end < start:
        return None
    return end - start


def interval_cpu(start: dict, end: dict, ticks_per_second: int) -> dict:
    """CPU between two snapshots of the same PID/starttime identity."""
    if ticks_per_second <= 0:
        raise ValueError("ticks_per_second must be positive")
    wall_ns = counter_delta(start.get("monotonic_ns"), end.get("monotonic_ns"))
    if start.get("identity") != end.get("identity") or not start.get("identity"):
        return {"available": False, "reason": "process_identity_changed_or_missing"}
    if wall_ns is None or wall_ns == 0:
        return {"available": False, "reason": "nonpositive_or_missing_interval"}
    result = {"available": True, "wall_ns": wall_ns}
    for name in ("user_ticks", "system_ticks", "waited_child_user_ticks",
                 "waited_child_system_ticks"):
        delta = counter_delta(start.get(name), end.get(name))
        result[name] = delta
        result[name.replace("ticks", "ns")] = (
            delta * 1_000_000_000 // ticks_per_second if delta is not None else None)
    own_ticks = (result["user_ticks"] + result["system_ticks"]
                 if result["user_ticks"] is not None and result["system_ticks"] is not None
                 else None)
    result["own_cpu_percent_one_core"] = (
        own_ticks * 100_000_000_000 / ticks_per_second / wall_ns
        if own_ticks is not None else None)
    return result


def scan_private_bytes(candidate: bytes, forbidden_values: Iterable[bytes]) -> dict:
    """Search exact candidate bytes for private values and common encodings.

    Values shorter than 16 bytes are rejected: policy numbers and tiny fields do
    not identify secrets reliably. The result never includes values, offsets,
    hashes, or mapping identifiers. Call this on the exact serialized artifact.
    """
    if not isinstance(candidate, bytes):
        raise TypeError("candidate must be bytes")
    values = set()
    for value in forbidden_values:
        if not isinstance(value, bytes) or len(value) < 16:
            raise ValueError("private forbidden values must be bytes of length at least 16")
        values.add(value)
    matched_values = 0
    encodings = set()
    for value in values:
        variants = {"raw": value, "hex_lower": value.hex().encode("ascii"),
                    "hex_upper": value.hex().upper().encode("ascii"),
                    "base64": base64.b64encode(value),
                    "base64url": base64.urlsafe_b64encode(value)}
        found = False
        for encoding, encoded in variants.items():
            if encoded in candidate or (encoding.startswith("base64") and
                                        encoded.rstrip(b"=") in candidate):
                found = True
                encodings.add(encoding)
        matched_values += int(found)
    return {"passed": matched_values == 0, "scanned_values": len(values),
            "matched_values": matched_values, "matched_encodings": sorted(encodings)}


class ResourceSampler:
    """100–200ms Linux sampler with explicit process roots and network counters.

    Register long-lived roots before measuring. CPU/I/O/fault/context-switch
    deltas begin at registration, not at process birth. Short CLI processes need
    the harness's wait4 rusage; /proc sampling cannot supply their exact totals.
    """

    ROLES = {"validator", "native", "operator", "benchmark", "verifier", "wallet"}
    LIMITATIONS = [
        "stage-level CPU is unavailable: process counters do not identify protocol stages",
        "sampled RSS sums count shared pages repeatedly and are not PSS or private memory",
        "RSS/threads/process peaks are sampled lower bounds; short-lived peaks may be missed",
        "VmHWM is the process lifetime high-water mark, which may precede registration",
        "each snapshot reads processes and network sequentially rather than atomically",
        "descendant own CPU is diagnostic and overlaps parent waited-child CPU; do not add them",
        "waited-child CPU counts reaped children only and may be incomplete before shutdown",
        "process deltas stop at last live sample; exact CLI CPU comes from harness wait4",
        "loopback TX counts transport once; RX is a cross-check and must not be added to TX",
        "loopback includes framing/control/retransmission and every route in this namespace",
        "network isolation must be established by the caller; sampler cannot attest exclusivity",
    ]

    def __init__(self, interval_s: float = 0.15, *, proc_root: str | Path = "/proc",
                 clock_ns=time.monotonic_ns):
        if not math.isfinite(interval_s) or not 0.1 <= interval_s <= 0.2:
            raise ValueError("sample interval must be 0.1 to 0.2 seconds")
        self.interval_s = interval_s
        self.proc_root = Path(proc_root)
        self.clock_ns = clock_ns
        self.ticks_per_second = os.sysconf("SC_CLK_TCK")
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._roots = {}
        self._records = {}
        self._samples = []
        self._marks = []
        self._result = None

    def _process(self, pid: int, now: int) -> dict | None:
        root = self.proc_root / str(pid)
        try:
            # comm may contain spaces and ')' characters; never retain it.
            fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
            row = {"identity": {"pid": pid, "start_ticks": int(fields[19])},
                   "monotonic_ns": now, "ppid": int(fields[1]),
                   "user_ticks": int(fields[11]), "system_ticks": int(fields[12]),
                   "waited_child_user_ticks": int(fields[13]),
                   "waited_child_system_ticks": int(fields[14]),
                   "minor_faults": int(fields[7]), "major_faults": int(fields[9]),
                   "threads": int(fields[17]), "rss_bytes": int(fields[21]) * os.sysconf("SC_PAGE_SIZE")}
        except (OSError, ValueError, IndexError):
            return None
        status = {}
        try:
            for line in (root / "status").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in {"VmRSS", "VmHWM", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"}:
                    status[key] = int(value.split()[0])
        except (OSError, ValueError, IndexError):
            pass
        row["rss_bytes"] = status.get("VmRSS", row["rss_bytes"] // 1024) * 1024
        row["rss_highwater_bytes"] = status.get("VmHWM", 0) * 1024 if "VmHWM" in status else None
        row["voluntary_context_switches"] = status.get("voluntary_ctxt_switches")
        row["nonvoluntary_context_switches"] = status.get("nonvoluntary_ctxt_switches")
        row["io"] = None
        try:
            # Include only numeric accounting counters, never arbitrary /proc text.
            allowed = {"rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes", "cancelled_write_bytes"}
            row["io"] = {key: int(value.strip()) for line in (root / "io").read_text().splitlines()
                         for key, _, value in [line.partition(":")] if key in allowed}
        except (OSError, ValueError):
            pass
        return row

    def _children(self, pid: int) -> set[int]:
        children = set()
        try:
            tasks = list((self.proc_root / str(pid) / "task").iterdir())
        except OSError:
            return children
        for task in tasks:
            try:
                children.update(int(value) for value in (task / "children").read_text().split())
            except (OSError, ValueError):
                continue
        return children

    def _network(self) -> dict:
        result = {"lo_tx_bytes": None, "lo_rx_bytes": None, "tcp_retrans_segments": None,
                  "lo_tx_packets": None, "lo_rx_packets": None}
        try:
            for line in (self.proc_root / "net/dev").read_text().splitlines():
                name, sep, counters = line.partition(":")
                if sep and name.strip() == "lo":
                    fields = counters.split()
                    result.update(lo_rx_bytes=int(fields[0]), lo_rx_packets=int(fields[1]),
                                  lo_tx_bytes=int(fields[8]), lo_tx_packets=int(fields[9]))
            lines = (self.proc_root / "net/snmp").read_text().splitlines()
            for header, values in zip(lines, lines[1:]):
                if header.startswith("Tcp:") and values.startswith("Tcp:"):
                    names = header.split()[1:]
                    if "RetransSegs" in names:
                        result["tcp_retrans_segments"] = int(values.split()[1:][names.index("RetransSegs")])
        except (OSError, ValueError, IndexError):
            pass
        return result

    def register(self, pid: int, role: str, validator: int | str | None = None) -> None:
        if role not in self.ROLES or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("invalid registered process or role")
        if validator is not None and (isinstance(validator, bool) or
                                      not isinstance(validator, (int, str))):
            raise ValueError("validator label must be integer, string, or None")
        with self._lock:
            if self._result is not None:
                raise RuntimeError("sampler already finished")
            now = self.clock_ns()
            initial = self._process(pid, now)
            if initial is None:
                raise ProcessLookupError("registered process unavailable")
            key = (pid, initial["identity"]["start_ticks"])
            if pid in self._roots and self._roots[pid]["key"] != key:
                raise ValueError("registered PID identity changed")
            self._roots[pid] = {"key": key, "role": role, "validator": validator}
            self._remember(initial, role, validator, registered=True)

    def _remember(self, row: dict, role: str, validator, *, registered: bool) -> None:
        key = (row["identity"]["pid"], row["identity"]["start_ticks"])
        if key not in self._records:
            self._records[key] = {"first": row, "last": row, "role": role,
                                  "validator": validator, "registered": registered,
                                  "peak_rss_bytes": row["rss_bytes"], "peak_threads": row["threads"],
                                  "peak_rss_highwater_bytes": row["rss_highwater_bytes"]}
        record = self._records[key]
        record["last"] = row
        if registered:
            record.update(role=role, validator=validator, registered=True)
        record["peak_rss_bytes"] = max(record["peak_rss_bytes"], row["rss_bytes"])
        record["peak_threads"] = max(record["peak_threads"], row["threads"])
        if row["rss_highwater_bytes"] is not None:
            record["peak_rss_highwater_bytes"] = max(record["peak_rss_highwater_bytes"] or 0,
                                                       row["rss_highwater_bytes"])

    def snapshot(self) -> dict:
        with self._lock:
            if self._result is not None:
                raise RuntimeError("sampler already finished")
            now = self.clock_ns()
            observed = {}
            # Read registered roots first so a registered descendant keeps its role.
            queue = [(pid, meta["role"], meta["validator"], True)
                     for pid, meta in self._roots.items()]
            while queue:
                pid, role, validator, registered = queue.pop(0)
                if pid in observed:
                    continue
                row = self._process(pid, now)
                if row is None:
                    if registered:
                        self._roots.pop(pid, None)
                    continue
                if registered and (pid, row["identity"]["start_ticks"]) != self._roots[pid]["key"]:
                    continue  # PID reuse must not silently change ownership.
                row.update(role=role, validator=validator, registered=registered)
                observed[pid] = row
                self._remember(row, role, validator, registered=registered)
                child_role = "verifier" if role in {"validator", "native", "verifier", "wallet"} else "benchmark"
                queue.extend((child, child_role, validator, False) for child in sorted(self._children(pid)))
            sample = {"monotonic_ns": now, "network": self._network(),
                      "processes": list(observed.values()),
                      "simultaneous_sum_rss_bytes": sum(row["rss_bytes"] for row in observed.values()),
                      "process_count": len(observed),
                      "thread_count": sum(row["threads"] for row in observed.values())}
            sample["capture_finished_monotonic_ns"] = self.clock_ns()
            self._samples.append(sample)
            return sample

    def mark(self, label: str) -> dict:
        if not isinstance(label, str) or not label or len(label) > 100:
            raise ValueError("mark label must be a short nonempty string")
        with self._lock:
            sample = self.snapshot()
            mark = {"label": label, "sample_index": len(self._samples) - 1,
                    "monotonic_ns": sample["monotonic_ns"], "network": sample["network"]}
            self._marks.append(mark)
            return mark

    def start(self):
        with self._lock:
            if self._thread is not None or self._result is not None:
                raise RuntimeError("sampler already started or finished")
            self.snapshot()
            self._thread = threading.Thread(target=self._run, name="cec-resource-sampler", daemon=True)
            self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.wait(self.interval_s):
            self.snapshot()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_exc):
        self.finish()

    def finish(self) -> dict:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        with self._lock:
            if self._result is not None:
                return self._result
            self.snapshot()
            processes = []
            scalar_counters = ("user_ticks", "system_ticks", "waited_child_user_ticks",
                               "waited_child_system_ticks", "minor_faults", "major_faults",
                               "voluntary_context_switches", "nonvoluntary_context_switches")
            for record in self._records.values():
                first, last = record["first"], record["last"]
                processes.append({"identity": first["identity"], "role": record["role"],
                                  "validator": record["validator"], "registered": record["registered"],
                                  "first_monotonic_ns": first["monotonic_ns"],
                                  "last_monotonic_ns": last["monotonic_ns"],
                                  "delta": {key: counter_delta(first.get(key), last.get(key))
                                            for key in scalar_counters},
                                  "io_delta": {key: counter_delta((first["io"] or {}).get(key),
                                                                  (last["io"] or {}).get(key))
                                               for key in set(first["io"] or {}) | set(last["io"] or {})},
                                  "peak_rss_bytes": record["peak_rss_bytes"],
                                  "peak_rss_highwater_bytes": record["peak_rss_highwater_bytes"],
                                  "peak_threads": record["peak_threads"]})
            first_net, last_net = self._samples[0]["network"], self._samples[-1]["network"]
            self._result = {"sample_interval_s": self.interval_s,
                            "ticks_per_second": self.ticks_per_second,
                            "samples": self._samples, "marks": self._marks, "processes": processes,
                            "network_delta": {key: counter_delta(first_net[key], last_net[key]) for key in first_net},
                            "peak_simultaneous_sum_rss_bytes": max(s["simultaneous_sum_rss_bytes"] for s in self._samples),
                            "peak_process_count": max(s["process_count"] for s in self._samples),
                            "peak_thread_count": max(s["thread_count"] for s in self._samples),
                            "limitations": list(self.LIMITATIONS)}
            return self._result
