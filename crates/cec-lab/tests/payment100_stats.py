"""Focused deterministic regressions for payment100 measurement semantics."""

import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "cec_payment100_stats", ROOT / "scripts/cec_payment100_stats.py")
STATS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STATS)


class Quantiles(unittest.TestCase):
    def test_empty_and_missing_denominators(self):
        result = STATS.summarize_ns([None, None])
        self.assertEqual((result["n"], result["missing"]), (0, 2))
        self.assertIsNone(result["mean_ns"])
        self.assertIsNone(result["p99_ns"])
        self.assertEqual(STATS.summarize_ns([])["missing"], 0)

    def test_nearest_rank_and_median(self):
        result = STATS.summarize_ns([None, *range(1, 101), None])
        self.assertEqual((result["n"], result["missing"]), (100, 2))
        self.assertEqual(result["mean_ns"], 50.5)
        self.assertEqual(result["median_ns"], 50.5)
        self.assertEqual([result[f"p{p}_ns"] for p in (90, 95, 99)], [90, 95, 99])
        small = STATS.summarize_ns([0, 3])
        self.assertEqual(small["median_ns"], 1.5)
        self.assertEqual(small["p90_ns"], 3)
        self.assertEqual(STATS.summarize_ns([7])["p99_ns"], 7)

    def test_invalid_successes_rejected(self):
        for value in (-1, True, 1.5, float("nan"), float("inf"), "12"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                STATS.summarize_ns([value])


class PrivacyScan(unittest.TestCase):
    def test_each_encoding_and_exact_candidate(self):
        secret = bytes(range(16))
        for encoded in (secret, secret.hex().encode(), secret.hex().upper().encode(),
                        base64.b64encode(secret), base64.urlsafe_b64encode(secret).rstrip(b"=")):
            with self.subTest(encoded=encoded):
                result = STATS.scan_private_bytes(b"prefix" + encoded + b"suffix", [secret])
                self.assertFalse(result["passed"])
                self.assertEqual(result["matched_values"], 1)
                self.assertNotIn(secret.hex(), json.dumps(result))
        self.assertTrue(STATS.scan_private_bytes(b'{"n":200}', [secret])["passed"])

    def test_minimum_length_and_duplicates(self):
        with self.assertRaises(ValueError):
            STATS.scan_private_bytes(b"safe", [b"too short"])
        result = STATS.scan_private_bytes(b"safe", [b"a" * 16, b"a" * 16])
        self.assertEqual(result["scanned_values"], 1)


class CpuIntervals(unittest.TestCase):
    def test_own_cpu_and_waited_children_are_separate(self):
        first = {"identity": {"pid": 3, "start_ticks": 17}, "monotonic_ns": 1_000_000_000,
                 "user_ticks": 10, "system_ticks": 20,
                 "waited_child_user_ticks": 30, "waited_child_system_ticks": 40}
        last = dict(first, monotonic_ns=3_000_000_000, user_ticks=160, system_ticks=70,
                    waited_child_user_ticks=430, waited_child_system_ticks=140)
        result = STATS.interval_cpu(first, last, 100)
        self.assertEqual(result["user_ns"], 1_500_000_000)
        self.assertEqual(result["system_ns"], 500_000_000)
        self.assertEqual(result["own_cpu_percent_one_core"], 100)
        self.assertEqual(result["waited_child_user_ns"], 4_000_000_000)

    def test_identity_time_and_reset_boundaries(self):
        first = {"identity": {"pid": 2, "start_ticks": 3}, "monotonic_ns": 4}
        self.assertFalse(STATS.interval_cpu(first, first, 100)["available"])
        self.assertFalse(STATS.interval_cpu(first, dict(first, identity={"pid": 2, "start_ticks": 5}), 100)["available"])
        self.assertIsNone(STATS.counter_delta(None, 5))
        self.assertIsNone(STATS.counter_delta(5, 4))
        self.assertEqual(STATS.counter_delta(5, 5), 0)


class FakeProc:
    def __init__(self, root):
        self.root = root
        (root / "net").mkdir()
        self.network(100)

    def network(self, tx, retrans=0):
        (self.root / "net/dev").write_text(
            f"lo: {tx} 2 0 0 0 0 0 0 {tx} 2 0 0 0 0 0 0\n")
        (self.root / "net/snmp").write_text(
            f"Tcp: ActiveOpens RetransSegs\nTcp: 3 {retrans}\n")

    def process(self, pid, *, ppid=0, start=100, user=10, system=3, child_user=0,
                child_system=0, rss_kib=40, hwm_kib=80, threads=1, children=()):
        path = self.root / str(pid)
        (path / "task" / str(pid)).mkdir(parents=True, exist_ok=True)
        fields = ["0"] * 22
        for index, value in {0: "S", 1: ppid, 7: 7, 9: 2, 11: user, 12: system,
                             13: child_user, 14: child_system, 17: threads, 19: start,
                             21: rss_kib * 1024 // 4096}.items():
            fields[index] = str(value)
        (path / "stat").write_text(f"{pid} (private name with ) chars) " + " ".join(fields))
        (path / "status").write_text(
            f"Name:\tPRIVATE_DO_NOT_EXPORT\nVmRSS:\t{rss_kib} kB\nVmHWM:\t{hwm_kib} kB\n"
            "voluntary_ctxt_switches:\t12\nnonvoluntary_ctxt_switches:\t3\n")
        (path / "io").write_text("rchar: 7\nread_bytes: 2048\nwrite_bytes: 4096\n")
        (path / "task" / str(pid) / "children").write_text(" ".join(map(str, children)))


class Sampler(unittest.TestCase):
    def test_cumulative_cpu_memory_network_and_sanitization(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proc = FakeProc(root)
            proc.process(11, children=[12])
            proc.process(12, ppid=11, start=101, user=4, system=1, rss_kib=20)
            now = iter(range(1_000_000_000, 10_000_000_000, 1_000_000_000))
            sampler = STATS.ResourceSampler(proc_root=root, clock_ns=lambda: next(now))
            sampler.register(11, "validator", validator=0)
            sampler.mark("start")
            proc.process(11, user=30, system=9, child_user=50, child_system=7, rss_kib=50)
            # A child vanished between samples. Its waited CPU remains measurable
            # at the parent, independently of its partial sampled own counters.
            (root / "12/stat").unlink()
            proc.network(350, 4)
            sampler.mark("end")
            result = sampler.finish()
            parent = next(p for p in result["processes"] if p["registered"])
            self.assertEqual(parent["delta"]["user_ticks"], 20)
            self.assertEqual(parent["delta"]["waited_child_user_ticks"], 50)
            self.assertEqual(parent["delta"]["waited_child_system_ticks"], 7)
            child = next(p for p in result["processes"] if not p["registered"])
            self.assertEqual(child["role"], "verifier")
            self.assertEqual(child["delta"]["user_ticks"], 0)
            self.assertEqual(result["peak_simultaneous_sum_rss_bytes"], 60 * 1024)
            self.assertEqual(result["peak_process_count"], 2)
            self.assertEqual(result["network_delta"]["lo_tx_bytes"], 250)
            self.assertEqual(result["network_delta"]["lo_rx_bytes"], 250)
            self.assertEqual(result["network_delta"]["tcp_retrans_segments"], 4)
            serialized = json.dumps(result)
            self.assertNotIn("PRIVATE_DO_NOT_EXPORT", serialized)
            self.assertNotIn("private name", serialized)
            self.assertIs(sampler.finish(), result)

    def test_pid_reuse_and_unavailable_counters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proc = FakeProc(root)
            proc.process(11, start=1)
            sampler = STATS.ResourceSampler(proc_root=root)
            sampler.register(11, "native")
            sampler.snapshot()
            proc.process(11, start=2, user=999)
            (root / "net/snmp").unlink()
            result = sampler.finish()
            self.assertEqual(result["processes"][0]["delta"]["user_ticks"], 0)
            self.assertEqual(result["samples"][-1]["process_count"], 0)
            self.assertIsNone(result["network_delta"]["tcp_retrans_segments"])

    def test_registered_child_retains_role(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proc = FakeProc(root)
            proc.process(1, children=[2])
            proc.process(2, ppid=1)
            sampler = STATS.ResourceSampler(proc_root=root)
            sampler.register(1, "operator")
            sampler.register(2, "native", validator=4)
            sample = sampler.snapshot()
            self.assertEqual(next(p for p in sample["processes"] if p["identity"]["pid"] == 2)["role"], "native")
            sampler.finish()

    def test_bad_interval(self):
        for interval in (0, 0.09, 0.21, float("nan"), float("inf")):
            with self.subTest(interval=interval), self.assertRaises(ValueError):
                STATS.ResourceSampler(interval_s=interval)


if __name__ == "__main__":
    unittest.main()
