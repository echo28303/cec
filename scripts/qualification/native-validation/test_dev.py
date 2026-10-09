#!/usr/bin/env python3
"""Fail-early and ownership regressions for the development entry point."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("cec_dev", ROOT / "scripts/cec-dev.py")
DEV = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEV)


def setUpModule():
    # A fresh linked checkout has no ignored runtime root. Tests create only
    # their private scratch directory and never require a populated toolchain.
    (ROOT / ".local").mkdir(mode=0o700, exist_ok=True)


class DevelopmentResourceSettings(unittest.TestCase):
    def policy(self, effective=32, rayon=4, tests=4):
        return {"effective_cpu_threads": effective, "ceilings": {
            "cargo_jobs": min(32, effective), "rayon_threads": min(rayon, effective),
            "test_workers": min(tests, effective)}}

    def test_defaults_and_explicit_lower_limits_account_for_helper_overlap(self):
        selected = DEV.thread_settings(self.policy())
        self.assertEqual(selected["aggregate_test_cpu_threads"], 24)
        selected = DEV.thread_settings(self.policy(), jobs=8, rayon=2, test_threads=2)
        self.assertEqual(selected["aggregate_test_cpu_threads"], 8)

    def test_future_launch_rereads_raised_policy_and_replaces_old_environment(self):
        # Exercise maintained command construction and receipts; child commands
        # are intercepted so this is a launcher contract, not a native test.
        with tempfile.TemporaryDirectory(dir=ROOT / ".local", prefix="dev-policy-") as tmp:
            path = Path(tmp)
            config = path / "policy.json"
            (path / "target").mkdir()
            (path / "target/CACHEDIR.TAG").write_bytes(b"Signature: 8a477f597d28d172789f06886806bc55")
            launches = []
            def child(argv, root, output, label, limit, env):
                launches.append((list(argv), dict(env)))
                return {"result": "PASS"}
            def doctor(root, support, args):
                return {"result": "PASS", "problems": [],
                        "resource_policy": DEV.load_policy(config)}
            cpu = {"affinity": list(range(32)), "affinity_count": 32,
                   "available_cpu_threads": 32, "quota_cpu_threads": None,
                   "cgroups": [{"path": "/public/component/cgroup", "cpu_max": None,
                                "root_unconstrained": True}]}
            with mock.patch.object(DEV, "doctor", side_effect=doctor), \
                 mock.patch.object(DEV, "bounded_command", side_effect=child), \
                 mock.patch.object(DEV, "python_for", return_value=Path(sys.executable)), \
                 mock.patch("cec_resource_policy.detect_cpu_limits", return_value=cpu), \
                 mock.patch("cec_resource_policy._complete_root_cpus", return_value=list(range(32))), \
                 mock.patch.object(DEV, "apply_cpu_envelope") as apply, \
                 mock.patch.dict(os.environ, {"CARGO_BUILD_JOBS": "8", "RAYON_NUM_THREADS": "2"}):
                # Both raising and lowering the file must replace settings from
                # the previous launch, including a stale larger environment.
                for ceiling, workers in ((8, 1), (32, 4), (30, 4)):
                    config.write_text(json.dumps(dict(schema_version=1,
                        max_cpu_threads=ceiling, cargo_jobs=ceiling,
                        initializer_proof_threads=ceiling, llwr_preparation_cpu_threads=ceiling,
                        test_workers=4, rayon_threads=4)))
                    args = SimpleNamespace(case="w08", jobs=None, rayon=None, test_threads=None,
                        output=path / f"run-{ceiling}", target_dir=path / "target", schema_python=None)
                    launches.clear()
                    apply.reset_mock()
                    self.assertEqual(DEV.checks(ROOT, ROOT.parent / "cec-support", args), 0)
                    self.assertEqual(len(launches), 5)
                    for argv, env in launches:
                        self.assertEqual(env["CARGO_BUILD_JOBS"], str(ceiling))
                        self.assertEqual(env["RAYON_NUM_THREADS"], "4")
                        if argv[:2] == ["cargo", "test"]:
                            self.assertIn(f"--test-threads={workers}", argv)
                    receipt = json.loads((args.output / "RESULT.json").read_text())
                    self.assertEqual(receipt["settings"]["cargo_jobs"], ceiling)
                    self.assertEqual(receipt["resource_policy"]["configured"]["max_cpu_threads"], ceiling)
                    self.assertEqual(receipt["resource_policy"]["cpu_detection"], cpu)
                    self.assertEqual(receipt["cpu_envelope"]["selected_cpus"], list(range(ceiling)))
                    apply.assert_called_once_with(receipt["cpu_envelope"], receipt["resource_policy"])
                    os.environ["CARGO_BUILD_JOBS"] = str(ceiling)

    def test_nested_budget_refuses_individually_valid_oversubscription(self):
        with self.assertRaisesRegex(DEV.Refused, "NESTED_THREAD_BUDGET"):
            DEV.thread_settings(self.policy(effective=8), rayon=4, test_threads=2)
        with self.assertRaisesRegex(DEV.ResourcePolicyError, "RESOURCE_THREAD_BUDGET"):
            DEV.thread_settings(self.policy(), jobs=33)

    def test_low_cpu_limits_reduce_defaults_and_refuse_unfit_native_helpers(self):
        selected = DEV.thread_settings(self.policy(effective=8))
        self.assertEqual(selected["test_threads"], 1)
        self.assertEqual(selected["aggregate_test_cpu_threads"], 6)
        selected = DEV.thread_settings(self.policy(effective=3))
        self.assertEqual(selected["rayon_threads"], 1)
        self.assertEqual(selected["test_threads"], 1)
        self.assertEqual(selected["aggregate_test_cpu_threads"], 3)
        with self.assertRaises(DEV.ResourcePolicyError):
            DEV.thread_settings(self.policy(effective=2))


class DevelopmentEntry(unittest.TestCase):
    def test_wrong_checkout_refuses_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/cec-dev.py"),
                                     "--checkout", tmp, "doctor"], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 2)
            self.assertIn("WRONG_CHECKOUT_SCRIPT", result.stderr)
            self.assertEqual(list(path.iterdir()), [])

    def test_absent_fixture_refuses_without_creating_output_or_touching_history(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".local", prefix="dev-refusal-") as tmp:
            path = Path(tmp)
            retained = path / "retained-history"
            retained.write_bytes(b"retained-state-must-not-be-opened-by-a-wallet")
            before = (retained.read_bytes(), retained.stat().st_mtime_ns)
            output = path / "never-created"
            args = SimpleNamespace(case="w07", fixture=None, schema_python=None,
                output=output, target_dir=ROOT / ".local/cargo-caches/dev-refusal/target")
            # Exercise real doctor/check refusal ordering while intercepting
            # tool/version/namespace probes; no installed venv or compiler is
            # required for this missing-fixture regression.
            with mock.patch.object(DEV, "identity", return_value={}), \
                 mock.patch.object(DEV, "resource_snapshot", return_value={}), \
                 mock.patch.object(DEV, "python_for", return_value=Path(sys.executable)), \
                 mock.patch.object(DEV, "capture", return_value=""):
                with self.assertRaisesRegex(DEV.Refused, "W07_PUBLIC_SNAPSHOT_FIXTURE_MISSING"):
                    DEV.checks(ROOT, ROOT.parent / "cec-support", args)
            self.assertFalse(output.exists())
            self.assertEqual((retained.read_bytes(), retained.stat().st_mtime_ns), before)

    def test_existing_output_and_symlink_refused(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".local", prefix="dev-boundary-") as tmp:
            path = Path(tmp)
            with self.assertRaisesRegex(DEV.Refused, "OUTPUT_ALREADY_CONSUMED"):
                DEV.private_output(ROOT, path)
            linked = path / "alias"
            linked.symlink_to(path, target_is_directory=True)
            with self.assertRaisesRegex(DEV.Refused, "OUTPUT_PRIVATE_SCOPE"):
                DEV.private_output(ROOT, linked / "output")
            self.assertFalse((path / "output").exists())

    def test_wrong_cache_refuses_before_creating_output(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".local", prefix="dev-cache-") as tmp:
            output = Path(tmp) / "never-created"
            result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/cec-dev.py"),
                                     "check", "w08", "--target-dir", str(ROOT / ".local/runs/retained/target"),
                                     "--output", str(output)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertIn("TARGET_PRIVATE_SCOPE", result.stderr)
            self.assertFalse(output.exists())
            for target in (output / "target", ROOT / ".local/unknown/target"):
                with self.assertRaises(DEV.Refused):
                    DEV.target_path(ROOT, target, output)

    def test_doctor_capture_stops_excessive_output(self):
        with self.assertRaisesRegex(DEV.Refused, "COMMAND_PREREQUISITE_OUTPUT_LIMIT"):
            DEV.capture([sys.executable, "-c", "import os; os.write(1, b'x' * 131072)"], ROOT)

    def test_fixture_capture_retains_only_fixed_error_classes(self):
        with self.assertRaisesRegex(DEV.Refused, "^W07_SNAPSHOT_SOURCE_LOCK_MISMATCH$"):
            DEV.capture([sys.executable, "-c",
                "import sys;sys.stderr.write('W07_SNAPSHOT_SOURCE_LOCK_MISMATCH\\n');sys.exit(2)"],
                ROOT, code="W07_PUBLIC_SNAPSHOT_FIXTURE_INVALID", failure_pattern=r"W07_[A-Z0-9_]+")
        with self.assertRaisesRegex(DEV.Refused, "^W07_PUBLIC_SNAPSHOT_FIXTURE_INVALID$"):
            DEV.capture([sys.executable, "-c",
                "import sys;sys.stderr.write('unrestricted diagnostic\\n');sys.exit(2)"],
                ROOT, code="W07_PUBLIC_SNAPSHOT_FIXTURE_INVALID", failure_pattern=r"W07_[A-Z0-9_]+")

    def test_fixture_check_preserves_alias_for_validator_refusal(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".local", prefix="dev-fixture-alias-") as tmp:
            path = Path(tmp)
            fixture = path / "fixture.json"
            fixture.write_bytes(b"{}")
            alias = path / "alias.json"
            alias.symlink_to(fixture)
            with mock.patch.object(DEV, "capture", side_effect=DEV.Refused("W07_SNAPSHOT_FIXTURE_PATH")) as run:
                with self.assertRaisesRegex(DEV.Refused, "W07_SNAPSHOT_FIXTURE_PATH"):
                    DEV.fixture_check(ROOT, alias)
            self.assertEqual(run.call_args.args[0][-1], str(alias))

    def test_invalid_target_refuses_before_tool_or_fixture_preflight(self):
        args = SimpleNamespace(output=ROOT / ".local/preflight-never-created",
                               target_dir=ROOT / ".local/runs/retained/target")
        with mock.patch.object(DEV, "doctor") as doctor:
            with self.assertRaisesRegex(DEV.Refused, "TARGET_PRIVATE_SCOPE"):
                DEV.checks(ROOT, ROOT.parent / "cec-support", args)
            doctor.assert_not_called()
        self.assertFalse(args.output.exists())

    def test_cache_tag_reads_bounded_regular_file_without_following_links(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.local', prefix='dev-tag-') as tmp:
            path = Path(tmp)
            target = path / 'target'; target.mkdir()
            tag = target / 'CACHEDIR.TAG'
            tag.write_bytes(b'Signature: 8a477f597d28d172789f06886806bc55')
            with tag.open('ab') as stream:
                stream.truncate(1024**3)
            self.assertEqual(DEV.target_path(ROOT, target, path / 'output'), target)
            tag.unlink(); tag.symlink_to(path / 'other-tag')
            (path / 'other-tag').write_bytes(b'Signature: 8a477f597d28d172789f06886806bc55')
            with self.assertRaisesRegex(DEV.Refused, 'TARGET_CARGO_CACHE_REQUIRED'):
                DEV.target_path(ROOT, target, path / 'output')

    def test_timeout_terminates_owned_process_group(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".local", prefix="dev-timeout-") as tmp:
            output = Path(tmp)
            code = (
                "import os,pathlib,subprocess,sys,time; "
                "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']); "
                "pathlib.Path(sys.argv[1]).write_text(str(p.pid)); time.sleep(60)"
            )
            row = DEV.bounded_command([sys.executable, "-c", code, str(output / "pid")],
                                      ROOT, output, "timeout", 0.5, os.environ.copy())
            self.assertEqual(row["result"], "FAIL")
            self.assertTrue(row["timed_out_or_interrupted"])
            pid = int((output / "pid").read_text())
            for _ in range(100):
                stat = Path(f"/proc/{pid}/stat")
                if not stat.exists():
                    break
                time.sleep(0.01)
            else:
                self.fail("owned child remains running after timeout")
            receipt = json.loads((output / "timeout.json").read_text())
            self.assertNotEqual(receipt["exit_code"], 0)


if __name__ == "__main__":
    unittest.main()
