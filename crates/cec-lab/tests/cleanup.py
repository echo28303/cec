#!/usr/bin/env python3
"""Fixed public fixture tests for the destructive one-run cleanup boundary.

These are filesystem/ownership tests, not native, cryptographic or consensus
tests. Every tree is freshly created under this checkout's ignored .local.
Failures and private synthetic retention directories are intentionally kept.
"""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import struct
import sys
import unittest
from unittest import mock
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "scripts/cec-lab-cleanup.py"
spec = importlib.util.spec_from_file_location("cec_cleanup_fixture_subject", SOURCE)
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)
PUBLIC = b"PUBLIC-SYNTHETIC-NOT-A-KEY-OR-DATABASE"


def write(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("wb") as stream:
        stream.write(raw)
    path.chmod(0o600)


def data(path, value):
    write(path, subject.encoded(value))


def journal(extra=False):
    body1 = b"\x01" + struct.pack("<Q", 1) + b"PUBLIC-SYNTHETIC-INITIAL-IMAGE"
    body2 = b"\x02" + struct.pack("<Q", 1) + b"PUBLIC-SYNTHETIC-COMMIT"
    frames = [body1, body2]
    if extra:
        frames.append(b"\x01" + struct.pack("<Q", 2) + b"PUBLIC-SYNTHETIC-EXTRA")
    return b"CEC-CONTINUITY1\0" + b"P" * 64 + b"".join(
        struct.pack("<I", len(body)) + body
        + hashlib.sha256(b"CEC-GUARD-FRAME-1" + len(body).to_bytes(8, "little") + body).digest()
        for body in frames)


class Fixture:
    def __init__(self, repository):
        self.repository = repository
        self.path = repository / ".local/runs/disposable"
        self.path.mkdir(mode=0o700, parents=True)
        self.run_id = uuid.uuid4().hex
        self.config = "c" * 64
        self.profile = "e" * 64
        self.rows = []
        self.files = {
            "bin/cec-lab-driver.py": PUBLIC + b" FROZEN DRIVER",
            "bin/cec-node": PUBLIC + b" NODE",
            "bin/cec-engine-guard": PUBLIC + b" GUARDED ENGINE",
            "bin/cometbft": PUBLIC + b" ORIGINAL ENGINE",
            "engine-guard-candidate.json": subject.encoded({"public_synthetic": True}),
            "original-engine-lock.json": subject.encoded({"public_synthetic": True}),
            "network-descriptor.json": subject.encoded({"public_synthetic": True}),
            "engine-genesis.json": subject.encoded({"public_synthetic": True}),
            "operation.lock": b"",
            "validators/v000/identity/cec-signing-key.bin": PUBLIC,
            "validators/v000/identity/cec-continuity.bin": journal(),
            "validators/v000/cec-data/LOG": PUBLIC,
            "validators/v000/native-guard/owner.lock": b"",
            "validators/v000/native-guard/journal.bin": PUBLIC,
            "validators/v000/comet-home/config/priv_validator_key.json": PUBLIC,
            "validators/v000/comet-home/config/node_key.json": PUBLIC,
            "validators/v000/comet-home/data/priv_validator_state.json": subject.encoded({"height": "0", "round": 0, "step": 0}),
            "wallets/alice/encrypted-wallet.age": PUBLIC,
            "keyrings/alice/writer.lock": b"",
            "keyrings/alice/wrapping-identity": PUBLIC,
            "logs/command.log": b"PUBLIC SYNTHETIC PRIVATE RETENTION CANARY\n",
            "evidence/result.json": subject.encoded({"status": "PASS", "public_synthetic": True}),
        }
        self.member = {"operator_id": "v000", "node_config": "validators/v000/node.json",
                       "engine_home": "validators/v000/comet-home", "native_guard_directory": "validators/v000/native-guard"}
        self.files["validators/v000/node.json"] = subject.encoded({
            "schema": "cec-node-config-v1", "config_hash_hex": self.config,
            "database": str(self.path / "validators/v000/cec-data"),
            "identity": str(self.path / "validators/v000/identity")})
        self.files["generated-public.json"] = subject.encoded({
            "schema": "cec-lab-generated-v0", "config_hash_hex": self.config,
            "profile_id_hex": self.profile, "mode": "cec", "validators": [{"operator_id": "v000"}]})
        self.files["RUN-SENTINEL.json"] = subject.encoded({
            "schema": "cec-lab-run-v0", "run_id": self.run_id, "canonical_path": str(self.path)})
        for name, raw in self.files.items():
            write(self.path / name, raw)
        self.binaries = {key: {"file": name, "sha256": subject.sha(self.files[name])} for key, name in [
            ("driver", "bin/cec-lab-driver.py"), ("node", "bin/cec-node"),
            ("engine_guard", "bin/cec-engine-guard"), ("engine", "bin/cometbft")]}
        guarded = {"schema": "cec-lab-guarded-engine-v0",
                   "launcher_binary_sha256": self.binaries["engine_guard"]["sha256"],
                   "original_engine_binary_sha256": self.binaries["engine"]["sha256"],
                   "candidate_lock_file": "engine-guard-candidate.json",
                   "candidate_lock_sha256": subject.sha(self.files["engine-guard-candidate.json"]),
                   "original_engine_lock_file": "original-engine-lock.json",
                   "original_engine_lock_sha256": subject.sha(self.files["original-engine-lock.json"])}
        data(self.path / "guarded-engine-provenance.json", guarded)
        immutable = [name for name in self.files if name.endswith(".json") and not name.startswith(("evidence/", "validators/v000/comet-home/data/"))]
        immutable += ["guarded-engine-provenance.json"]
        self.manifest = {"schema": "cec-lab-manifest-v0", "run_id": self.run_id,
                         "canonical_path": str(self.path), "config_hash_hex": self.config,
                         "profile_id_hex": self.profile, "mode": "cec",
                         "engine_genesis_sha256": subject.sha(self.files["engine-genesis.json"]),
                         "sentinel_sha256": subject.sha(self.files["RUN-SENTINEL.json"]),
                         "driver_sha256": self.binaries["driver"]["sha256"], "binaries": self.binaries,
                         "validators": [self.member], "commands": [{"exit_code": 0, "scope": "PUBLIC SYNTHETIC"}],
                         "immutable_files_sha256": {name: subject.sha((self.path / name).read_bytes()) for name in immutable},
                         "native_signing_guard_version": 1, "guarded_engine": guarded}
        self.refresh()

    def refresh(self):
        raw = subject.encoded(self.manifest)
        digest = subject.sha(raw)
        write(self.path / "manifest.json", raw)
        write(self.path / "manifest.sha256", (digest + "\n").encode())
        data(self.path / "processes.json", {"run_id": self.run_id, "manifest_sha256": digest, "processes": self.rows})
        state = {"height": 0, "round": 0, "step": 0,
                 "key_sha256": subject.sha((self.path / "validators/v000/comet-home/config/priv_validator_key.json").read_bytes()),
                 "state_sha256": subject.sha((self.path / "validators/v000/comet-home/data/priv_validator_state.json").read_bytes()),
                 "private_journal": {"sha256": subject.sha(PUBLIC), "bytes": len(PUBLIC)}}
        data(self.path / "native-signing-guards/v000.json", {
            "schema": "cec-native-signing-guard-v0", "run_id": self.run_id, "manifest_sha256": digest,
            "operator_id": "v000", "state": state, "engine_may_have_signed": False,
            "event": "fresh_native_identity" if not self.rows else "observed_stopped_state"})
        self.confirm = {"run_id": self.run_id, "config_hash": self.config, "manifest_sha256": digest,
                        "driver_sha256": self.manifest["driver_sha256"]}

    @property
    def control(self):
        return self.repository / ".local/run-cleanup" / self.run_id

    def cleanup(self):
        return subject.cleanup(self.repository, self.path, self.confirm)

    def historical_process(self):
        self.rows = [{"operator": "v000", "kind": "node", "pid": 12345, "start_ticks": "7",
                      "boot_id": "00000000-0000-0000-0000-000000000001",
                      "executable": str(self.path / "bin/cec-node"),
                      "argv": [str(self.path / "bin/cec-node"), "--config", str(self.path / "validators/v000/node.json")],
                      "terminal": "STOPPED_EXIT_UNOBSERVED"}]
        self.refresh()


class FilesystemTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.base = ROOT / ".local" / ("cleanup-public-unit-" + uuid.uuid4().hex)
        self.base.mkdir(mode=0o700, parents=True)
        data(self.base / "PUBLIC-SYNTHETIC-ONLY.json", {"schema": "cec-cleanup-public-fixture-v0",
              "no_native_signing_identity": True, "retained_fixture": True})
        self.fixture = Fixture(self.base / "repository")
        self.foreign = self.base / "unrelated" / "keep"
        write(self.foreign, PUBLIC + b" UNRELATED")
        self.signal_patches = [mock.patch("os.kill", side_effect=AssertionError("CLEANUP_MUST_NOT_SIGNAL")),
                               mock.patch.object(signal, "pidfd_send_signal", side_effect=AssertionError("CLEANUP_MUST_NOT_SIGNAL"))]
        for patch in self.signal_patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_pristine_without_public_export_retires_all_keys_and_history(self):
        result = self.fixture.cleanup()
        self.assertEqual(result["status"], "REMOVED")
        self.assertTrue(result["recorded_never_started"])
        self.assertTrue(result["keys_and_signing_history_retired_together"])
        self.assertTrue(result["fresh_identity_and_keys_required"])
        self.assertFalse(self.fixture.path.exists())
        self.assertFalse((self.fixture.control / "retired-run").exists())
        self.assertEqual((self.fixture.control / "preserved/logs/command.log").read_bytes(),
                         b"PUBLIC SYNTHETIC PRIVATE RETENTION CANARY\n")
        for private_root in ("validators", "wallets", "keyrings", "bin"):
            self.assertFalse((self.fixture.control / "preserved" / private_root).exists())
        summary = (self.fixture.control / "summary.public.json").read_bytes()
        self.assertNotIn(b"CANARY", summary)
        self.assertNotIn(str(self.fixture.path).encode(), summary)
        self.assertEqual(self.foreign.read_bytes(), PUBLIC + b" UNRELATED")

    def test_stopped_previous_boot_run_preserves_record_and_does_not_signal(self):
        self.fixture.historical_process()
        result = self.fixture.cleanup()
        self.assertFalse(result["recorded_never_started"])
        archived = json.loads((self.fixture.control / "preserved/processes.json").read_bytes())
        self.assertEqual(archived["processes"], self.fixture.rows)

    def test_control_mode_uses_real_generator_spelling(self):
        self.fixture.manifest["mode"] = "bft-control"
        generated = json.loads((self.fixture.path / "generated-public.json").read_bytes())
        generated["mode"] = "bft-control"
        data(self.fixture.path / "generated-public.json", generated)
        self.fixture.manifest["immutable_files_sha256"]["generated-public.json"] = subject.sha(
            (self.fixture.path / "generated-public.json").read_bytes())
        self.fixture.refresh()
        self.assertEqual(self.fixture.cleanup()["status"], "REMOVED")

    def test_actual_cli_requires_explicit_scope_and_deletion_flag(self):
        argv = [str(SOURCE), "--repository", str(self.fixture.repository),
                "--run-dir", str(self.fixture.path), "--confirm-run-id", self.fixture.run_id,
                "--confirm-config-hash", self.fixture.config,
                "--confirm-manifest-sha256", self.fixture.confirm["manifest_sha256"],
                "--confirm-driver-sha256", self.fixture.confirm["driver_sha256"]]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as refused:
                subject.main()
            self.assertEqual(refused.exception.code, 2)
        self.assertTrue(self.fixture.path.exists())
        handlers = {value: signal.getsignal(value) for value in (signal.SIGINT, signal.SIGTERM)}
        output = io.StringIO()
        try:
            with mock.patch.object(sys, "argv", argv + ["--delete-selected-run"]), mock.patch.object(sys, "stdout", output):
                self.assertEqual(subject.main(), 0)
        finally:
            for value, handler in handlers.items():
                signal.signal(value, handler)
        self.assertEqual(json.loads(output.getvalue())["status"], "REMOVED")
        self.assertNotIn(str(self.fixture.path), output.getvalue())
        self.assertNotIn("CANARY", output.getvalue())

    def test_each_confirmation_mismatch_refuses_without_deletion(self):
        original = self.fixture.confirm.copy()
        for key in original:
            with self.subTest(key=key):
                self.fixture.confirm = {**original, key: "f" * len(original[key])}
                with self.assertRaises(subject.Refused):
                    self.fixture.cleanup()
                self.assertTrue(self.fixture.path.is_dir())
                self.assertFalse(self.fixture.control.exists())

    def test_parent_nested_and_dotdot_scope_refused(self):
        values = [self.fixture.path.parent, self.fixture.path.parent.parent,
                  str(self.fixture.path) + "/../disposable", self.fixture.path / "nested"]
        for value in values:
            with self.subTest(path=str(value)), self.assertRaises(subject.Refused):
                subject.cleanup(self.fixture.repository, value, self.fixture.confirm)
        self.assertTrue(self.fixture.path.exists())

    def test_run_symlink_refused_without_following_target(self):
        kept = self.fixture.path.with_name("kept-original")
        self.fixture.path.rename(kept)
        self.fixture.path.symlink_to(kept, target_is_directory=True)
        with self.assertRaises(subject.Refused):
            self.fixture.cleanup()
        self.assertTrue((kept / "manifest.json").is_file())

    def test_repository_ancestor_symlink_is_not_canonical_authority(self):
        alias = self.base / "repository-alias"
        alias.symlink_to(self.fixture.repository, target_is_directory=True)
        with self.assertRaises(subject.Refused):
            subject.cleanup(alias, alias / ".local/runs/disposable", self.fixture.confirm)
        self.assertTrue((self.fixture.path / "manifest.json").is_file())

    def test_nested_symlink_fifo_and_hardlink_are_refused(self):
        for kind in ("symlink", "fifo", "hardlink"):
            with self.subTest(kind=kind):
                fixture = Fixture(self.base / ("special-" + kind))
                target = fixture.path / "logs/special"
                if kind == "symlink":
                    target.symlink_to(self.foreign)
                elif kind == "fifo":
                    os.mkfifo(target, 0o600)
                else:
                    os.link(self.foreign, target)
                with self.assertRaises(subject.Refused):
                    fixture.cleanup()
                self.assertTrue(fixture.path.exists())
                self.assertEqual(self.foreign.read_bytes(), PUBLIC + b" UNRELATED")

    def test_owner_permissions_immutable_and_source_tampering_refused(self):
        for change in ("permissions", "immutable", "source"):
            with self.subTest(change=change):
                fixture = Fixture(self.base / ("tamper-" + change))
                if change == "permissions":
                    (fixture.path / "logs/command.log").chmod(0o640)
                else:
                    name = "network-descriptor.json" if change == "immutable" else "bin/cec-lab-driver.py"
                    write(fixture.path / name, PUBLIC + b" CHANGED")
                with self.assertRaises(subject.Refused):
                    fixture.cleanup()
                self.assertTrue(fixture.path.exists())

    def test_operation_native_and_wallet_locks_refuse_actual_contending_flock(self):
        import fcntl
        for name in ("operation.lock", "validators/v000/identity/cec-continuity.bin",
                     "validators/v000/native-guard/owner.lock", "keyrings/alice/writer.lock"):
            with self.subTest(lock=name):
                with (self.fixture.path / name).open("rb") as stream:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(subject.Refused):
                        self.fixture.cleanup()
                self.assertTrue(self.fixture.path.exists())

    def test_missing_wallet_lock_and_changed_stopped_native_history_refused(self):
        for name in ("keyrings/alice/writer.lock", "validators/v000/native-guard/journal.bin"):
            with self.subTest(name=name):
                fixture = Fixture(self.base / ("missing-" + uuid.uuid4().hex))
                (fixture.path / name).unlink()
                with self.assertRaises(subject.Refused):
                    fixture.cleanup()
                self.assertTrue(fixture.path.exists())

    def test_operation_lock_replaced_after_acquisition_refuses(self):
        original = subject.lock_file
        def replaced(root, name, stack):
            result = original(root, name, stack)
            if name == "keyrings/alice/writer.lock":
                path = self.fixture.path / "operation.lock"
                path.rename(self.fixture.path / "old-operation.lock")
                write(path, b"")
            return result
        with mock.patch.object(subject, "lock_file", side_effect=replaced):
            with self.assertRaisesRegex(subject.Refused, "LOCK_FILE_REPLACED"):
                self.fixture.cleanup()
        self.assertTrue(self.fixture.path.exists())

    def test_noninitial_cec_journal_cannot_claim_never_started(self):
        write(self.fixture.path / "validators/v000/identity/cec-continuity.bin", journal(extra=True))
        with self.assertRaisesRegex(subject.Refused, "CEC_INITIAL_HISTORY"):
            self.fixture.cleanup()
        self.assertTrue(self.fixture.path.exists())

    def test_failed_or_unfinished_evidence_retains_entire_run(self):
        for status in ("FAIL", "RUNNING", "STALLED"):
            with self.subTest(status=status):
                fixture = Fixture(self.base / ("outcome-" + status))
                data(fixture.path / "evidence/result.json", {"status": status})
                with self.assertRaisesRegex(subject.Refused, "FAILED_OR_UNFINISHED_EVIDENCE_RETAINED"):
                    fixture.cleanup()
                self.assertTrue((fixture.path / "validators/v000/identity/cec-signing-key.bin").exists())
                self.assertFalse(fixture.control.exists())

    def test_nested_failure_and_nonzero_command_keep_complete_evidence(self):
        for value in ({"status": "PASS", "attempts": [{"status": "FAIL"}]},
                      {"status": "PASS", "attempts": [{"exit_code": 1}]},
                      {"state": {"terminal": "OWNED_CHILD_REAPED_AFTER_FAILURE"}}):
            with self.subTest(value=value):
                data(self.fixture.path / "evidence/result.json", value)
                with self.assertRaisesRegex(subject.Refused, "FAILED_OR_UNFINISHED_EVIDENCE_RETAINED"):
                    self.fixture.cleanup()
                self.assertTrue((self.fixture.path / "validators/v000/cec-data/LOG").is_file())
                self.assertFalse(self.fixture.control.exists())

    def test_failed_initialization_and_forced_process_are_retained(self):
        self.fixture.manifest["commands"][0]["exit_code"] = 1
        self.fixture.refresh()
        with self.assertRaisesRegex(subject.Refused, "FAILED_INITIALIZATION_RETAINED"):
            self.fixture.cleanup()
        other = Fixture(self.base / "forced")
        other.historical_process()
        other.rows[0]["termination_signal"] = "SIGKILL_AFTER_10_SECONDS"
        other.refresh()
        with self.assertRaisesRegex(subject.Refused, "FORCED_PROCESS_RETAINED"):
            other.cleanup()

    def test_wrong_process_context_refused_even_if_old_terminal(self):
        self.fixture.historical_process()
        self.fixture.rows[0]["argv"][-1] = str(self.foreign)
        self.fixture.refresh()
        with self.assertRaisesRegex(subject.Refused, "PROCESS_ARGUMENT_CONTEXT"):
            self.fixture.cleanup()

    def test_unknown_or_failed_terminal_record_is_retained(self):
        self.fixture.historical_process()
        for terminal in ("OWNED_CHILD_REAPED_AFTER_FAILURE", "AMBIGUOUS_CUSTOM_OUTCOME"):
            with self.subTest(terminal=terminal):
                self.fixture.rows[0]["terminal"] = terminal
                self.fixture.refresh()
                with self.assertRaisesRegex(subject.Refused, "UNKNOWN_PROCESS_OUTCOME_RETAINED"):
                    self.fixture.cleanup()
                self.assertTrue(self.fixture.path.exists())

    def test_exact_prior_retirement_is_not_overwritten(self):
        self.fixture.control.mkdir(mode=0o700, parents=True)
        write(self.fixture.control / "previous-evidence", PUBLIC)
        with self.assertRaises(subject.Refused):
            self.fixture.cleanup()
        self.assertEqual((self.fixture.control / "previous-evidence").read_bytes(), PUBLIC)
        self.assertTrue(self.fixture.path.exists())

    def test_bounded_preservation_and_tree_counts_refuse_before_retirement(self):
        for name, limit in (("MAX_RETAIN", 8), ("MAX_FILES", 3), ("MAX_BYTES", 32), ("MAX_FILE", 8)):
            with self.subTest(bound=name), mock.patch.object(subject, name, limit):
                with self.assertRaises(subject.Refused):
                    self.fixture.cleanup()
                self.assertTrue(self.fixture.path.exists())

    def test_growing_file_read_is_finite_and_refused(self):
        path = self.fixture.path / "logs/growing"
        write(path, b"a")
        original = os.read
        changed = False
        def growing(fd, count):
            nonlocal changed
            if not changed:
                with path.open("ab") as stream:
                    stream.write(b"b")
                changed = True
            return original(fd, count)
        fd = subject.open_absolute_directory(self.fixture.path)
        try:
            with mock.patch.object(subject.os, "read", side_effect=growing):
                with self.assertRaisesRegex(subject.Refused, "FILE_CHANGED"):
                    subject.read_file(fd, "logs/growing", 8, subject.Budget())
        finally:
            os.close(fd)
        self.assertTrue(changed)
        self.assertEqual(path.stat().st_size, 2)

    def test_inventory_binds_initial_size_before_charging_bytes(self):
        directory = self.base / "single-public-inventory"
        directory.mkdir(mode=0o700)
        path = directory / "payload"
        write(path, b"a")
        original = subject.hash_file
        calls = 0
        def grown(root, name, budget, expected=None):
            nonlocal calls
            calls += 1
            self.assertEqual(name, "payload")
            with path.open("ab") as stream:
                stream.write(b"b")
            return original(root, name, budget, expected=expected)
        descriptor = subject.open_absolute_directory(directory)
        try:
            with mock.patch.object(subject, "MAX_BYTES", 1), mock.patch.object(subject, "hash_file", side_effect=grown):
                with self.assertRaisesRegex(subject.Refused, "FILE_REPLACED"):
                    subject.inventory(descriptor, subject.Budget())
        finally:
            os.close(descriptor)
        self.assertEqual(calls, 1)
        self.assertEqual(path.read_bytes(), b"ab")
        self.assertTrue(self.fixture.path.exists())

    def test_root_path_swap_before_retirement_never_deletes_replacement(self):
        original = subject.unchanged
        count = 0
        kept = self.fixture.path.with_name("kept-original")
        def changed(root, expected, budget):
            nonlocal count
            original(root, expected, budget)
            count += 1
            if count == 2:
                self.fixture.path.rename(kept)
                self.fixture.path.mkdir(mode=0o700)
                write(self.fixture.path / "unrelated", PUBLIC)
        with mock.patch.object(subject, "unchanged", side_effect=changed):
            with self.assertRaisesRegex(subject.Refused, "RUN_PATH_REPLACED"):
                self.fixture.cleanup()
        self.assertEqual((self.fixture.path / "unrelated").read_bytes(), PUBLIC)
        self.assertTrue((kept / "validators/v000/identity/cec-signing-key.bin").exists())

    def test_quarantine_replacement_is_refused_before_unlink(self):
        original = subject.rename_noreplace
        def replaced(source, source_name, target, target_name):
            original(source, source_name, target, target_name)
            os.rename("retired-run", "retained-original", src_dir_fd=target, dst_dir_fd=target)
            os.mkdir("retired-run", 0o700, dir_fd=target)
        with mock.patch.object(subject, "rename_noreplace", side_effect=replaced):
            with self.assertRaisesRegex(subject.Refused, "RETIRED_PATH_REPLACED"):
                self.fixture.cleanup()
        self.assertTrue((self.fixture.control / "retained-original/validators/v000/identity/cec-signing-key.bin").exists())
        self.assertTrue((self.fixture.control / "retired-run").is_dir())
        self.assertEqual(json.loads((self.fixture.control / "failure.public.json").read_bytes())["status"], "INCOMPLETE_RETIRED")

    def test_nested_ancestor_replacement_refuses_even_with_moved_original_file(self):
        original = subject.remove_inventory
        def replaced(root, expected, budget, scope_check):
            os.rename("wallets", "old-wallets", src_dir_fd=root, dst_dir_fd=root)
            os.mkdir("wallets", 0o700, dir_fd=root)
            os.mkdir("wallets/alice", 0o700, dir_fd=root)
            os.rename("old-wallets/alice/encrypted-wallet.age", "wallets/alice/encrypted-wallet.age",
                      src_dir_fd=root, dst_dir_fd=root)
            return original(root, expected, budget, scope_check)
        with mock.patch.object(subject, "remove_inventory", side_effect=replaced):
            with self.assertRaisesRegex(subject.Refused, "DELETE_ANCESTOR_CHANGED"):
                self.fixture.cleanup()
        self.assertEqual((self.fixture.control / "retired-run/wallets/alice/encrypted-wallet.age").read_bytes(), PUBLIC)
        self.assertTrue((self.fixture.control / "intent.private.json").is_file())
        self.assertFalse((self.fixture.control / "summary.public.json").exists())

    def test_unlink_failure_retains_intent_archive_and_partial_quarantine(self):
        original = os.unlink
        calls = 0
        def failing(name, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("PUBLIC SYNTHETIC IO FAILURE")
            return original(name, **kwargs)
        with mock.patch.object(subject.os, "unlink", side_effect=failing):
            with self.assertRaises(subject.Refused):
                self.fixture.cleanup()
        self.assertFalse(self.fixture.path.exists())
        self.assertTrue((self.fixture.control / "retired-run").is_dir())
        self.assertTrue((self.fixture.control / "intent.private.json").is_file())
        self.assertTrue((self.fixture.control / "preserved/logs/command.log").is_file())
        self.assertFalse((self.fixture.control / "summary.public.json").exists())
        self.assertEqual(json.loads((self.fixture.control / "failure.public.json").read_bytes())["status"], "INCOMPLETE_RETIRED")

    def test_preservation_failure_does_not_remove_run(self):
        original = subject.write_new
        def failing(root, name, raw):
            if name == "inventory.private.json":
                raise OSError("PUBLIC SYNTHETIC EVIDENCE FAILURE")
            return original(root, name, raw)
        with mock.patch.object(subject, "write_new", side_effect=failing):
            with self.assertRaises(subject.Refused):
                self.fixture.cleanup()
        self.assertTrue(self.fixture.path.exists())
        self.assertTrue((self.fixture.control / "failure.public.json").exists())

    def test_deadline_before_mutation_refuses_and_keeps_run(self):
        with mock.patch.object(subject.Budget, "check", side_effect=subject.Refused("CLEANUP_DEADLINE")):
            with self.assertRaisesRegex(subject.Refused, "CLEANUP_DEADLINE"):
                self.fixture.cleanup()
        self.assertTrue(self.fixture.path.exists())

    def test_mount_replacement_is_not_a_same_device_exception(self):
        original = subject.mount_id
        def changed(fd):
            path = os.readlink(f"/proc/self/fd/{fd}")
            value = original(fd)
            return value + 1 if path.endswith("/validators") else value
        with mock.patch.object(subject, "mount_id", side_effect=changed):
            with self.assertRaisesRegex(subject.Refused, "MOUNT_BOUNDARY"):
                self.fixture.cleanup()
        self.assertTrue(self.fixture.path.exists())


class ProcessMetadataTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.proc = ROOT / ".local" / ("cleanup-proc-public-unit-" + uuid.uuid4().hex)
        self.proc.mkdir(mode=0o700, parents=True)
        self.boot = "00000000-0000-0000-0000-000000000123"
        write(self.proc / "sys/kernel/random/boot_id", (self.boot + "\n").encode())
        self.row = {"pid": 12345, "start_ticks": "9", "boot_id": self.boot, "terminal": "STOPPED"}

    def stat(self, pid, ticks, group=None, session=None, state="S"):
        fields = [state, "1", str(group or pid), str(session or pid)] + ["0"] * 15 + [str(ticks)] + ["0"] * 4
        write(self.proc / str(pid) / "stat", (f"{pid} (PUBLIC SYNTHETIC PROCESS) " + " ".join(fields)).encode())

    def test_false_terminal_flag_and_zombie_are_not_kernel_absence(self):
        for state in ("S", "Z"):
            with self.subTest(state=state):
                self.stat(12345, 9, state=state)
                with self.assertRaisesRegex(subject.Refused, "RECORDED_PROCESS_SURVIVES"):
                    subject.check_stopped([self.row], subject.Budget(), proc=self.proc)

    def test_pid_reuse_refuses_without_signaling_unrelated_process(self):
        self.stat(12345, 10)
        with self.assertRaisesRegex(subject.Refused, "RECORDED_PID_REUSED"):
            subject.check_stopped([self.row], subject.Budget(), proc=self.proc)

    def test_absent_leader_with_session_survivor_refused(self):
        self.stat(23456, 10, group=12345)
        with self.assertRaisesRegex(subject.Refused, "RECORDED_SESSION_SURVIVOR"):
            subject.check_stopped([self.row], subject.Budget(), proc=self.proc)

    def test_unrelated_process_and_previous_boot_do_not_grant_signal_authority(self):
        self.stat(23456, 10)
        subject.check_stopped([self.row], subject.Budget(), proc=self.proc)
        self.stat(12345, 9)
        row = {**self.row, "boot_id": "00000000-0000-0000-0000-000000000999"}
        subject.check_stopped([row], subject.Budget(), proc=self.proc)

    def test_missing_or_noncanonical_process_identity_refused(self):
        for change in ({"pid": True}, {"start_ticks": "09"}, {"boot_id": "wrong"}):
            with self.subTest(change=change), self.assertRaises(subject.Refused):
                subject.check_stopped([{**self.row, **change}], subject.Budget(), proc=self.proc)


if __name__ == "__main__":
    unittest.main()
