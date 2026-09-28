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

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("cec_dev", ROOT / "scripts/cec-dev.py")
DEV = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEV)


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
            result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/cec-dev.py"),
                                     "check", "w07", "--target-dir", str(path / "unused-target"),
                                     "--output", str(output)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertIn("W07_PUBLIC_SNAPSHOT_FIXTURE_MISSING", result.stderr)
            self.assertFalse(output.exists())
            self.assertFalse((path / "unused-target").exists())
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
