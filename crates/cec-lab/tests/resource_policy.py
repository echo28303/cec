#!/usr/bin/env python3
"""Resource resolution regressions with synthetic quotas; no native workloads."""
import hashlib
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
import cec_resource_policy as policy


class ResourcePolicy(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cpu = mock.patch.object(policy, "detect_cpu_limits", return_value={
            "available_cpu_threads": 64, "affinity_count": 64, "affinity": list(range(64)),
            "quota_cpu_threads": None,
            "cgroups": [dict(path="/synthetic/cgroup", cpu_max=None, root_unconstrained=True)]})
        self.cpu.start()
        self.addCleanup(self.cpu.stop)
        self.env = mock.patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def config(self, **updates):
        value = dict(policy.BUILTIN)
        value.update(updates)
        path = self.root / "policy.json"
        path.write_text(json.dumps(value) + "\n")
        return path

    def test_single_read_snapshot_pins_exact_bytes_and_lower_overrides(self):
        path = self.config(max_cpu_threads=32, cargo_jobs=32)
        before = path.read_bytes()
        selected = policy.load_policy(path)
        path.write_text("malformed later edit")
        self.assertEqual(selected["config_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(selected["config_path"], str(path.resolve()))
        self.assertEqual(policy.select_threads(selected, "cargo_jobs", 3), 3)
        self.assertEqual(policy.select_threads(selected, "cargo_jobs"), 32)
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_THREAD_BUDGET"):
            policy.select_threads(selected, "cargo_jobs", 33)

    def test_missing_implicit_only_uses_builtins(self):
        selected = policy.load_policy(support=self.root)
        self.assertEqual(selected["source"], "builtin_absent")
        self.assertIsNone(selected["config_sha256"])
        self.assertEqual(selected["effective_cpu_threads"], 8)
        self.assertEqual(selected["ceilings"]["initializer_proof_threads"], 8)
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CONFIG_MISSING"):
            policy.load_policy(self.root / "missing.json")
        with mock.patch.dict(os.environ, {"CEC_RESOURCE_CONFIG": str(self.root / "missing.json")}):
            with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CONFIG_MISSING"):
                policy.load_policy(support=self.root)

    def test_config_path_precedes_env_and_support_precedes_default(self):
        path = self.config()
        with mock.patch.dict(os.environ, {"CEC_RESOURCE_CONFIG": str(self.root / "missing.json")}):
            self.assertEqual(policy.load_policy(path)["source"], "config")
        directory = self.root / "config"
        directory.mkdir()
        (directory / "resource-policy.json").write_bytes(path.read_bytes())
        with mock.patch.object(policy, "_default_support", side_effect=AssertionError("must not resolve")):
            self.assertEqual(policy.load_policy(support=self.root)["source"], "config")

    def test_worktree_default_uses_common_main_checkout_not_parent(self):
        main = self.root / "main" / "cec"
        common = main / ".git"
        common.mkdir(parents=True)
        with mock.patch.object(policy.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout=str(common) + "\n")):
            selected = policy.load_policy()
        self.assertEqual(selected["config_path"], str(main.parent / "cec-support/config/resource-policy.json"))

    def test_unknown_fields_types_ranges_duplicates_and_malformed_refuse(self):
        for changes in ({"native_authorized": True}, {"schema_version": True},
                        {"cargo_jobs": True}, {"cargo_jobs": 0}, {"max_cpu_threads": 33},
                        {"cargo_jobs": 9}, {"schema_version": 2}):
            with self.subTest(changes=changes):
                with self.assertRaises(policy.ResourcePolicyError):
                    policy.load_policy(self.config(**changes))
        path = self.root / "policy.json"
        for raw in (b'{"cargo_jobs":1,"cargo_jobs":2}', b'{', b'[]', b'\xff', b'x' * 16385):
            path.write_bytes(raw)
            with self.assertRaises(policy.ResourcePolicyError):
                policy.load_policy(path)

    def test_nonregular_config_refuses_without_blocking(self):
        path = self.root / "fifo"
        os.mkfifo(path)
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CONFIG_REGULAR_FILE_REQUIRED"):
            policy.load_policy(path)

    def test_detected_cpu_limit_clips_every_ceiling(self):
        with mock.patch.object(policy, "detect_cpu_limits", return_value={"available_cpu_threads": 3}):
            selected = policy.load_policy(self.config())
        self.assertEqual(selected["effective_cpu_threads"], 3)
        self.assertLessEqual(max(selected["ceilings"].values()), 3)

    def test_stored_snapshot_validates_without_rereading_and_rejects_tampering(self):
        path = self.config()
        selected = policy.load_policy(path)
        path.unlink()
        with mock.patch.object(policy, "detect_cpu_limits", side_effect=AssertionError("no reroll")):
            self.assertIs(policy.validate_snapshot(selected), selected)
        for key, value in (("effective_cpu_threads", 9), ("config_sha256", None),
                           ("config_path", "relative.json"), ("source", "unknown")):
            changed = copy.deepcopy(selected)
            changed[key] = value
            with self.subTest(key=key):
                with self.assertRaises(policy.ResourcePolicyError):
                    policy.validate_snapshot(changed)
        changed = copy.deepcopy(selected)
        changed["ceilings"]["cargo_jobs"] = 32
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_SNAPSHOT_CEILINGS"):
            policy.validate_snapshot(changed)
        changed = copy.deepcopy(selected)
        changed.update(source="builtin_absent", config_sha256=None)
        changed["configured"]["cargo_jobs"] = 4
        changed["ceilings"]["cargo_jobs"] = 4
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_SNAPSHOT_BUILTIN"):
            policy.validate_snapshot(changed)
        for changes in ({"affinity": [1]}, {"quota_cpu_threads": 4},
                        {"cgroups": [dict(path="/fake", cpu_max="bad")]}):
            changed = copy.deepcopy(selected)
            changed["cpu_detection"].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises(policy.ResourcePolicyError):
                    policy.validate_snapshot(changed)


class CpuLimits(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.proc = root / "proc"
        (self.proc / "self").mkdir(parents=True)
        self.mount = root / "cgroup"
        self.leaf = self.mount / "parent/leaf"
        self.leaf.mkdir(parents=True)
        (self.proc / "self/cgroup").write_text("0::/parent/leaf\n")
        (self.proc / "self/mountinfo").write_text(f"1 0 0:1 / {self.mount} rw - cgroup2 cgroup2 rw\n")
        (self.mount / "cgroup.controllers").write_text("cpu memory pids\n")
        (self.mount / "parent/cpu.max").write_text("3200000 100000\n")
        (self.leaf / "cpu.max").write_text("max 100000\n")
        self.affinity = mock.patch.object(policy.os, "sched_getaffinity", return_value=set(range(64)))
        self.affinity.start()
        self.addCleanup(self.affinity.stop)

    def test_parent_quota_and_affinity_both_limit_leaf(self):
        facts = policy.detect_cpu_limits(self.proc)
        self.assertEqual(facts["available_cpu_threads"], 32)
        self.assertEqual(len(facts["cgroups"]), 3)
        self.assertTrue(facts["cgroups"][-1]["root_unconstrained"])
        with mock.patch.object(policy.os, "sched_getaffinity", return_value={1, 2, 3}):
            self.assertEqual(policy.detect_cpu_limits(self.proc)["available_cpu_threads"], 3)

    def test_fractional_quota_records_minimum_runnable_worker(self):
        (self.leaf / "cpu.max").write_text("50000 100000\n")
        facts = policy.detect_cpu_limits(self.proc)
        self.assertEqual(facts["available_cpu_threads"], 1)
        self.assertEqual(facts["cgroups"][0]["quota_cpu_floor"], 0)
        self.assertTrue(facts["cgroups"][0]["fractional_quota_one_worker_minimum"])

    def test_missing_unreadable_or_malformed_quota_never_defaults(self):
        path = self.leaf / "cpu.max"
        path.unlink()
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CGROUP_CPU_MAX_MISSING"):
            policy.detect_cpu_limits(self.proc)
        for raw in ("max 0", "-2 100000", "100000", "max bad"):
            path.write_text(raw)
            with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CGROUP_CPU_MAX_INVALID"):
                policy.detect_cpu_limits(self.proc)
        read = Path.read_text
        def blocked(path, *args, **kwargs):
            if path == self.leaf / "cpu.max":
                raise PermissionError()
            return read(path, *args, **kwargs)
        with mock.patch.object(Path, "read_text", blocked):
            with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CPU_DETECTION_UNAVAILABLE"):
                policy.detect_cpu_limits(self.proc)

    def test_hidden_ancestors_and_missing_controller_refuse(self):
        (self.mount / "cgroup.controllers").write_text("memory pids\n")
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CGROUP_CPU_CONTROLLER_UNAVAILABLE"):
            policy.detect_cpu_limits(self.proc)
        (self.proc / "self/mountinfo").write_text(f"1 0 0:1 /parent {self.mount} rw - cgroup2 cgroup2 rw\n")
        with self.assertRaisesRegex(policy.ResourcePolicyError, "RESOURCE_CGROUP_ANCESTORS_UNAVAILABLE"):
            policy.detect_cpu_limits(self.proc)


if __name__ == "__main__":
    unittest.main()
