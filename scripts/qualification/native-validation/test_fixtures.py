"""Fast, inert tests for the public W07 fixture setup helpers."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
SOURCE = Path(__file__).with_name("fixtures.py")
SPEC = importlib.util.spec_from_file_location("cec_native_validation_fixtures", SOURCE)
assert SPEC is not None and SPEC.loader is not None
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class PublicInputTests(unittest.TestCase):
    def test_tracked_public_bundle_matches_its_strict_manifest(self):
        manifest = M._manifest()
        self.assertEqual(manifest["schema"], M.INPUT_SCHEMA)
        self.assertEqual(manifest["history_heights"], [5, 6, 7])
        self.assertEqual(manifest["checkpoint_heights"], list(range(1, 8)))
        self.assertNotIn("native-observer", str(M.INPUTS))
        self.assertEqual(len(manifest["files"]), 19)

    def test_history_transactions_and_evidence_are_bound_to_reviewed_public_set(self):
        path = M.PUBLIC_PATHS["history/block-1.json"]
        value = M._json(path, M.MAX_INPUT_BYTES, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
        M._check_public_history_block(value, 1)
        changed = json.loads(json.dumps(value))
        changed["result"]["block"]["data"]["txs"] = ["synthetic-payload"]
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_INPUTS_HISTORY_TX_SET"):
            M._check_public_history_block(changed, 1)
        warmup_path = M.PUBLIC_PATHS["history/block-5.json"]
        warmup = M._json(warmup_path, M.MAX_INPUT_BYTES, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
        M._check_public_history_block(warmup, 5)
        changed = json.loads(json.dumps(warmup))
        changed["result"]["block"]["data"]["txs"] = []
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_INPUTS_HISTORY_TX_SET"):
            M._check_public_history_block(changed, 5)
        changed = json.loads(json.dumps(warmup))
        changed["result"]["block"]["data"]["txs"] = ["not-base64!"]
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_INPUTS_HISTORY_TX_ENCODING"):
            M._check_public_history_block(changed, 5)
        changed = json.loads(json.dumps(warmup))
        changed["result"]["block"]["evidence"]["evidence"] = [{}]
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_INPUTS_HISTORY_TX_SET"):
            M._check_public_history_block(changed, 5)

    def test_unknown_genesis_fields_are_rejected(self):
        value = M._json(M.PUBLIC_PATHS["engine-genesis.json"], M.MAX_INPUT_BYTES,
                        "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
        changed = dict(value)
        changed["wallet_state"] = "synthetic"
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA"):
            M._check_public_genesis(changed)


class DescriptorTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="w07-fixture-test-", dir=ROOT / ".local")
        self.directory = Path(self.scratch.name)
        self.observer = self.directory / "observer-image"
        self.observer.write_bytes(b"inert-public-test-image\n")
        self.observer.chmod(0o500)
        self.output = self.directory / "generated" / "fixture.json"

    def tearDown(self):
        self.scratch.cleanup()

    def test_explicit_observer_generates_private_descriptor_under_local(self):
        output = M.create_snapshot_descriptor(str(self.observer), str(self.output))
        self.assertEqual(output, self.output)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        descriptor = M.validate_descriptor(str(output))
        self.assertEqual(descriptor["schema"], M.FIXTURE_SCHEMA)
        self.assertEqual(descriptor["history_heights"], [5, 6, 7])
        self.assertEqual([item["height"] for item in descriptor["checkpoints"]], list(range(1, 8)))
        self.assertEqual(descriptor["native_observer"], str(self.observer.resolve()))

    def test_existing_output_is_never_overwritten_with_different_content(self):
        M.create_snapshot_descriptor(str(self.observer), str(self.output))
        second = self.directory / "second-observer-image"
        second.write_bytes(b"another-inert-image\n")
        second.chmod(0o500)
        before = self.output.read_bytes()
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_FIXTURE_OUTPUT_EXISTS"):
            M.create_snapshot_descriptor(str(second), str(self.output))
        self.assertEqual(self.output.read_bytes(), before)

    def test_non_executable_observer_is_rejected(self):
        self.observer.chmod(0o600)
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_OBSERVER_EXECUTABLE"):
            M.create_snapshot_descriptor(str(self.observer), str(self.output))

    def test_output_outside_local_is_rejected_without_writing(self):
        output = ROOT / "scripts/qualification/native-validation/fixture.json"
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_FIXTURE_OUTPUT"):
            M.create_snapshot_descriptor(str(self.observer), str(output))
        self.assertFalse(output.exists())

    def test_generated_descriptor_must_have_exact_schema_and_pinned_inputs(self):
        M.create_snapshot_descriptor(str(self.observer), str(self.output))
        value = json.loads(self.output.read_bytes())
        value["private_key"] = "synthetic"
        self.output.write_text(json.dumps(value))
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_FIXTURE_SCHEMA"):
            M.validate_descriptor(str(self.output))

    def test_descriptor_outside_local_is_rejected(self):
        M.create_snapshot_descriptor(str(self.observer), str(self.output))
        with tempfile.TemporaryDirectory(prefix="w07-fixture-external-") as tmp:
            external = Path(tmp) / "fixture.json"
            external.write_bytes(self.output.read_bytes())
            external.chmod(0o600)
            with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_FIXTURE_PATH"):
                M.validate_descriptor(str(external))

    def test_descriptor_symlink_is_rejected(self):
        M.create_snapshot_descriptor(str(self.observer), str(self.output))
        alias = self.directory / "fixture-alias.json"
        alias.symlink_to(self.output)
        with self.assertRaisesRegex(M.FixtureError, "W07_SNAPSHOT_FIXTURE_PATH"):
            M.validate_descriptor(str(alias))


class BarrierCommandTests(unittest.TestCase):
    def test_real_process_command_uses_bounded_owned_service_and_parent_mode(self):
        with patch.object(M.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"):
            command = M.barrier_command()
        self.assertEqual(command[0], "/usr/bin/systemd-run")
        self.assertEqual(command[1:6], ["--user", "--wait", "--pipe", "--collect", "--quiet"])
        unit = next(value.removeprefix("--unit=") for value in command if value.startswith("--unit="))
        self.assertRegex(unit, r"cec-ram-w07-barrier-[0-9a-f]{12}\.service")
        self.assertIn("--property=RuntimeMaxSec=120", command)
        self.assertIn("--property=TimeoutStopSec=10", command)
        self.assertIn("--property=KillMode=control-group", command)
        self.assertIn("--property=TasksMax=64", command)
        boundary = command.index("--")
        self.assertEqual(command[boundary + 1:boundary + 6],
                         ["/usr/bin/unshare", "--user", "--net", "--map-current-user", "--keep-caps"])
        self.assertEqual(command[-3:], ["-B", str(ROOT / "crates/cec-lab/tests/w07_barrier_peer_runtime.py"), "--parent"])

    def test_missing_user_service_launcher_is_a_named_early_failure(self):
        def locate(name):
            return None if name == "systemd-run" else f"/usr/bin/{name}"

        with patch.object(M.shutil, "which", side_effect=locate):
            with self.assertRaisesRegex(M.FixtureError, "W07_BARRIER_SYSTEMD_RUN_MISSING"):
                M.barrier_command()

    def test_missing_unshare_is_a_named_early_failure(self):
        def locate(name):
            return None if name == "unshare" else f"/usr/bin/{name}"

        with patch.object(M.shutil, "which", side_effect=locate):
            with self.assertRaisesRegex(M.FixtureError, "W07_BARRIER_UNSHARE_MISSING"):
                M.barrier_command()

    def test_missing_runtime_python_is_a_named_early_failure(self):
        def locate(name):
            return None if name == "python3" else f"/usr/bin/{name}"

        with patch.object(M.shutil, "which", side_effect=locate):
            with self.assertRaisesRegex(M.FixtureError, "W07_BARRIER_PYTHON_MISSING"):
                M.barrier_command()

    def test_missing_local_runtime_root_is_a_named_early_failure(self):
        with tempfile.TemporaryDirectory(prefix="w07-barrier-root-") as tmp:
            with patch.object(M, "ROOT", Path(tmp)):
                with self.assertRaisesRegex(M.FixtureError, "W07_BARRIER_LOCAL_REQUIRED"):
                    M.barrier_command()


if __name__ == "__main__":
    unittest.main()
