#!/usr/bin/env python3
"""Prospective evidence file limits; public empty fixtures, no native calls."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from contextlib import ExitStack
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("llwr_raw_bound_candidate",
    ROOT / "scripts/cec-llwr-benchmark-candidate.py")
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)


class RawEvidenceBound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="llwr-public-evidence-bound-")
        cls.output = Path(cls.temp.name)
        # Separate regular directory entries exercise the actual walker and
        # file-count guard. Empty public content avoids expensive fixture I/O.
        first = cls.output / "file-00000"
        first.write_bytes(b"")
        for index in range(1, 21203):
            os.link(first, cls.output / f"file-{index:05}")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_healthy_declared_limit_hashes_observed_21203_file_footprint(self):
        declared = C.shape(C.HEALTHY_PROFILE)
        self.assertEqual(declared["evidence_budgets"]["raw_files"], 65536)
        self.assertEqual(declared["evidence_budgets"]["raw_bytes"], 4 * 1024**3)
        hashes = C.k.raw_evidence_hashes(self.output,
            maximum_files=declared["evidence_budgets"]["raw_files"])
        self.assertEqual(len(hashes), 21203)
        self.assertEqual(set(hashes.values()), {hashlib.sha256(b"").hexdigest()})

    def test_all_future_defaults_hash_observed_21203_actual_files(self):
        self.assertEqual(C.shape()["evidence_budgets"]["raw_files"], 65536)
        self.assertEqual(len(C.k.raw_evidence_hashes(self.output)), 21203)
        with self.assertRaisesRegex(C.k.Refused, "RAW_EVIDENCE_BOUND"):
            C.k.raw_evidence_hashes(self.output, maximum_files=20000)

    def test_explicit_healthy_bound_is_finite_and_lower_override_refuses(self):
        with tempfile.TemporaryDirectory(prefix="llwr-public-new-bound-") as directory:
            output = Path(directory)
            first = output / "file-00000"
            first.write_bytes(b"")
            for index in range(1, 65537):
                path = output / f"file-{index:05}"
                if index % 20000 == 0:
                    # Keep each inode below common filesystem link ceilings.
                    path.write_bytes(b"")
                    first = path
                else:
                    os.link(first, path)
            with self.assertRaisesRegex(C.k.Refused, "RAW_EVIDENCE_BOUND"):
                C.k.raw_evidence_hashes(output, maximum_files=65536)
        with self.assertRaisesRegex(C.k.Refused, "RAW_EVIDENCE_BOUND"):
            C.k.raw_evidence_hashes(self.output, maximum_files=21202)

    def test_invalid_limit_never_becomes_unbounded(self):
        for limit in (True, 0, -1, 65537, None):
            with self.subTest(limit=limit):
                with self.assertRaisesRegex(C.k.Refused, "RAW_EVIDENCE_FILE_LIMIT"):
                    C.k.raw_evidence_hashes(self.output, maximum_files=limit)

    def test_symlink_nonregular_and_four_gib_byte_guards_remain(self):
        with tempfile.TemporaryDirectory(prefix="llwr-public-type-bound-") as directory:
            output = Path(directory)
            target = output / "target"
            target.mkdir()
            alias = output / "alias"
            alias.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(C.k.Refused, "EVIDENCE_SYMLINK_REFUSED"):
                C.k.raw_evidence_hashes(output, maximum_files=65536)
            alias.unlink()
            (output / "link").symlink_to(target / "missing")
            with self.assertRaisesRegex(C.k.Refused, "RAW_EVIDENCE_BOUND"):
                C.k.raw_evidence_hashes(output, maximum_files=65536)
            (output / "link").unlink()
            os.mkfifo(output / "fifo")
            with self.assertRaisesRegex(C.k.Refused, "RAW_EVIDENCE_BOUND"):
                C.k.raw_evidence_hashes(output, maximum_files=65536)
            (output / "fifo").unlink()
            with (output / "sparse-public-bound").open("wb") as stream:
                stream.truncate(4 * 1024**3 + 1)
            with self.assertRaisesRegex(C.k.Refused, "RAW_EVIDENCE_BOUND"):
                C.k.raw_evidence_hashes(output, maximum_files=65536)

    def test_new_helper_pin_binds_prospective_source_inventory(self):
        relative = "scripts/cec_llwr_support.py"
        self.assertIn(relative, C.HELPERS)
        binding = C.source_binding()
        self.assertEqual(binding["helper_sha256"][relative], C.digest(ROOT / relative))
        self.assertNotIn("frozen_helpers_sha256", binding)


class ControllerEvidencePublication(unittest.TestCase):
    def publish_failed_mock_episode(self, healthy):
        """Run actual finalizers; native/setup/verification operations are stubs."""
        with tempfile.TemporaryDirectory(prefix="llwr-public-controller-index-") as directory:
            root = Path(directory)
            output, run_path = root / "output", root / "run"
            output.mkdir(); run_path.mkdir()
            (output / "public-fixture.txt").write_text("public component evidence")
            plan = root / "plan.json"
            plan.write_text('{"public_fixture_only":true}')
            profile = C.HEALTHY_PROFILE if healthy else None
            value = dict(output_directory=str(output), attempt_id="PUBLIC-COMPONENT",
                         socket_root=str(root / "ipc"), deadlines=C.shape(profile)["deadlines"])
            if healthy:
                value["measurement_profile"] = profile
            run = MagicMock(path=run_path, manifest_hash="1" * 64)
            # Stop before any real producer loop, preserving the failure status
            # while the actual evidence publication and aggregate paths execute.
            run.start.side_effect = RuntimeError("MOCKED_WORKLOAD_STOP")
            store = MagicMock()
            auxiliary = {"roles": {C.ROLE: {"sha256": "2" * 64, "bytes": 0}}}
            args = SimpleNamespace(plan=plan, parent_netns="1:2")
            nsr = SimpleNamespace(write=C.atomic, check_timers=lambda *_: {})
            modules = {
                "scripts/cec-nsr.py": nsr,
                "scripts/cec-contention-recovery.py": SimpleNamespace(),
                "scripts/cec-net-exec.py": MagicMock(),
            }
            supervisor = MagicMock()
            supervisor.cleanup.return_value = dict(errors=[], remaining_owned=0, census_complete=True)
            sampler = MagicMock()
            sampler.thread.ident = None
            with ExitStack() as stack:
                stack.enter_context(patch.object(C, "load", side_effect=lambda path, _name: modules[path]))
                stack.enter_context(patch.object(C, "stop_owned", return_value=[]))
                stack.enter_context(patch.object(C, "retain_unfinished"))
                stack.enter_context(patch.object(C.signal, "signal"))
                stack.enter_context(patch.object(C.signal, "alarm"))
                stack.enter_context(patch.object(C.signal, "setitimer"))
                # Verification refusal prevents any synthetic native/census
                # success claim; it must still allow failed-episode publication.
                stack.enter_context(patch.object(C, "LiveVerification",
                    side_effect=RuntimeError("MOCKED_VERIFICATION_STOP")))
                stack.enter_context(patch.object(C, "ScopedSamples", return_value=sampler))
                spy = stack.enter_context(patch.object(C.k, "raw_evidence_hashes", wraps=C.k.raw_evidence_hashes))
                if healthy:
                    result = C.profile_controller(value, run, store, auxiliary, args, supervisor)
                else:
                    stack.enter_context(patch.object(C, "preflight",
                        return_value=(value, store, None, auxiliary, run)))
                    stack.enter_context(patch.object(C.b, "require_isolated_namespace"))
                    stack.enter_context(patch.object(C.subprocess, "run", return_value=SimpleNamespace(returncode=0)))
                    libc = MagicMock(); libc.prctl.return_value = 0
                    stack.enter_context(patch.object(C.ctypes, "CDLL", return_value=libc))
                    stack.enter_context(patch.object(C.b, "supervised_command",
                        side_effect=RuntimeError("MOCKED_VERIFICATION_STOP")))
                    result = C.inner(args)
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["cleanup"], "STOPPED_REAPED")
                spy.assert_called_once_with(output, maximum_files=65536)
            index = output / "raw-evidence-sha256.json"
            final = json.loads((output / "result.json").read_text())
            aggregate = json.loads((output / "aggregate.json").read_text())
            self.assertEqual(final["raw_evidence_index_sha256"], C.digest(index))
            self.assertIn("public-fixture.txt", json.loads(index.read_text()))
            self.assertEqual(aggregate["status"], "FAIL")
            self.assertEqual(final["census_status"], "NOT_COMPLETED")

    def test_strict_current_controller_publishes_actual_index_and_failed_aggregate(self):
        self.publish_failed_mock_episode(False)

    def test_healthy_controller_publishes_actual_index_and_failed_aggregate(self):
        self.publish_failed_mock_episode(True)


if __name__ == "__main__":
    unittest.main()
