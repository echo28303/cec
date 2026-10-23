"""Public corpus migration checks; no runtime, private inputs, or fuzz campaign."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("cec-fuzz-suite.py")
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("cec_fuzz_suite", SCRIPT)
SUBJECT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUBJECT)


class PublicCorpusMigrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-public-fuzz-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "artifacts").symlink_to(SUBJECT.ROOT / "artifacts", target_is_directory=True)
        self.public = root / "fuzz/public-corpus"
        patcher = mock.patch.multiple(SUBJECT, ROOT=root, PUBLIC=self.public)
        patcher.start()
        self.addCleanup(patcher.stop)

    def snapshot(self):
        return {p.relative_to(self.public): p.read_bytes()
                for p in self.public.rglob("*") if p.is_file()}

    def test_refresh_preserves_regressions_and_is_repeatable(self):
        SUBJECT.prepare()
        manifest = json.loads((self.public / "manifest.json").read_bytes())
        for entry in [*manifest["sources"], *manifest["seeds"].values()]:
            path = (SUBJECT.ROOT / entry["path"] if entry in manifest["sources"]
                    else self.public / Path(entry["path"]).relative_to("fuzz/public-corpus"))
            self.assertEqual(len(path.read_bytes()), entry["bytes"])
            self.assertEqual(SUBJECT.sha(path.read_bytes()), entry["sha256"])
        genesis = json.loads((self.public / "genesis_input_validator/public-seed").read_bytes())
        self.assertEqual(bytes.fromhex(genesis["crypto_profile_descriptor_hex"]),
                         (SUBJECT.ROOT / "artifacts/crypto-profile.json").read_bytes())

        expected = self.snapshot()
        stale = self.public / "genesis_input_validator/public-seed"
        stale.write_bytes(b"stale-profile")
        extra = self.public / "genesis_input_validator/regression"
        extra.write_bytes(b"retained-regression")
        SUBJECT.prepare(refresh=True)
        self.assertEqual(extra.read_bytes(), b"retained-regression")
        self.assertEqual(stale.read_bytes(), expected[stale.relative_to(self.public)])
        refreshed = self.snapshot()
        SUBJECT.prepare()
        self.assertEqual(self.snapshot(), refreshed)

    def test_conflict_does_not_partially_create_or_replace_outputs(self):
        stale = self.public / "genesis_input_validator/public-seed"
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b"stale-profile")
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, "PUBLIC_SEED_CONFLICT"):
            SUBJECT.prepare()
        self.assertEqual(self.snapshot(), before)

    def test_refresh_validates_bounds_before_any_writes(self):
        SUBJECT.prepare()
        before = self.snapshot()
        bounds = {**SUBJECT.TARGETS, "wallet_artifact_decoder": 1}
        with mock.patch.object(SUBJECT, "TARGETS", bounds):
            with self.assertRaisesRegex(RuntimeError, "PUBLIC_SEED_EXCEEDS_BOUND"):
                SUBJECT.prepare(refresh=True)
        self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
