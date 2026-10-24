"""Exercise actual frozen helper loading without starting a run or service."""
import importlib.machinery
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def driver(path):
    module = types.ModuleType("checkpoint_driver_fixture")
    module.__file__ = str(path)
    with patch.dict(os.environ, {"CEC_LAB_REPOSITORY": str(ROOT)}):
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


class FrozenCheckpointHelper(unittest.TestCase):
    def test_actual_freezer_copies_pinned_helper_once_and_frozen_driver_uses_it(self):
        live = driver(ROOT / "scripts/cec-lab")
        with tempfile.TemporaryDirectory(prefix="cec-checkpoint-public-") as name:
            run = Path(name); (run / "bin").mkdir()
            image = run / "bin/cec-lab-driver.py"
            image.write_bytes((ROOT / "scripts/cec-lab").read_bytes())
            live.freeze_checkpoint_helper(run)
            helper = run / "bin/cec_checkpoints.py"
            self.assertEqual(helper.stat().st_mode & 0o777, 0o400)
            self.assertEqual(live.digest(helper), live.CHECKPOINT_HELPER_SHA256)
            poison = types.SimpleNamespace(MEDIA_TYPE="untrusted cached module")
            with patch.dict(sys.modules, {"cec_checkpoints": poison, "cec_lab_checkpoints": poison}):
                frozen = driver(image)
            self.assertEqual(frozen.checkpoints.__file__, str(helper))
            self.assertEqual(frozen.checkpoints.MEDIA_TYPE, live.checkpoints.MEDIA_TYPE)
            with self.assertRaises(FileExistsError): live.freeze_checkpoint_helper(run)
            helper.chmod(0o600); helper.write_bytes(b"raise AssertionError('must never execute')")
            with self.assertRaisesRegex(ValueError, "CHECKPOINT_HELPER_PIN"): driver(image)
            helper.unlink()
            with self.assertRaises(FileNotFoundError): driver(image)
            helper.symlink_to(ROOT / "scripts/cec_checkpoints.py")
            with self.assertRaisesRegex(ValueError, "CHECKPOINT_HELPER_FILE"): driver(image)


if __name__ == "__main__":
    unittest.main()
