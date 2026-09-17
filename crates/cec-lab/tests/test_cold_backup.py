#!/usr/bin/env python3
"""Pure copy/lock/refusal tests with explicitly public synthetic file contents.

No engine, wallet, signer, database library or payment proof runs here. Retained
owner-only test trees are not valid CEC/native identities and must never launch.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import types
import unittest
from unittest import mock
import uuid

sys.dont_write_bytecode = True
SOURCE = Path(__file__).with_name("cold_backup.py")
spec = importlib.util.spec_from_file_location("cold_copy_unit_subject", SOURCE)
cold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cold)
ROOT = Path(__file__).resolve().parents[3]


def make_cec(pending=False):
    rows = []
    for key, value in [(b"reserve_count", (0).to_bytes(8, "little")),
                       (b"reserve_budget", (100).to_bytes(8, "little")), (b"signing_halted", b"\x00")]:
        rows.append(b"\x00" + struct.pack("<I", len(key)) + key + struct.pack("<I", len(value)) + value)
    records = b"\x01" + struct.pack("<I", len(rows)) + b"".join(rows)
    h = cold.domain(b"CEC-GUARD-EVENT-1", [struct.pack("<Q", 1), bytes(32), records])
    bodies = [b"\x01" + struct.pack("<Q", 1) + bytes(32) + h + struct.pack("<I", len(records)) + records]
    if not pending:
        bodies.append(b"\x02" + struct.pack("<Q", 1) + h)
    return b"CEC-CONTINUITY1\0" + b"PUBLIC-SYNTHETIC-NOT-A-KEY-".ljust(64, b"!") + b"".join(
        struct.pack("<I", len(body)) + body + cold.domain(b"CEC-GUARD-FRAME-1", [body]) for body in bodies)


class FakeRun:
    def __init__(self, path):
        self.path, self.manifest_hash = path, "a"*64
        self.rows = []
        self.manifest = {"run_id": "b"*32, "config_hash_hex": "c"*64, "engine_genesis_sha256": "d"*64,
            "validators": [{"operator_id": "v000", "engine_home": "validators/v000/comet-home",
                            "native_guard_directory": "validators/v000/native-guard"}]}
    def processes(self):
        return list(self.rows)


class ColdCopyTest(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.base = ROOT / ".local" / ("cold-copy-public-unit-" + uuid.uuid4().hex)
        self.base.mkdir(mode=0o700)
        cold.write_new(self.base / "PUBLIC-SYNTHETIC-TEST.json", cold.encoded({
            "schema": "cec-copy-unit-public-synthetic-v0", "no_native_or_cec_signing_identity": True}))
        path = self.base / "run"
        path.mkdir(mode=0o700)
        self.run = FakeRun(path)
        for relative in ["validators/v000/identity", "validators/v000/cec-data", "validators/v000/native-guard",
                         "validators/v000/comet-home/config", "validators/v000/comet-home/data", "keyrings/alice"]:
            (path / relative).mkdir(mode=0o700, parents=True, exist_ok=True)
        files = {"operation.lock": b"", "keyrings/alice/writer.lock": b"",
                 "validators/v000/identity/cec-continuity.bin": make_cec(),
                 "validators/v000/identity/cec-signing-key.bin": b"PUBLIC SYNTHETIC NON-KEY",
                 "validators/v000/cec-data/WAL": b"PUBLIC SYNTHETIC NON-DATABASE",
                 "validators/v000/native-guard/owner.lock": b"",
                 "validators/v000/comet-home/config/priv_validator_key.json": b"PUBLIC SYNTHETIC NON-KEY",
                 "validators/v000/comet-home/config/node_key.json": b"PUBLIC SYNTHETIC NON-KEY 2",
                 "validators/v000/comet-home/config/config.toml": b"PUBLIC SYNTHETIC NON-CONFIG",
                 "validators/v000/comet-home/data/priv_validator_state.json": b'{"height":"0","round":0,"step":0}\n'}
        for relative, raw in files.items():
            cold.write_new(path / relative, raw)
        self.native = path / "validators/v000/native-guard/journal.bin"
        self.cec = path / "validators/v000/identity/cec-continuity.bin"
        self.native_frames = []
        home, guard = path / "validators/v000/comet-home", path / "validators/v000/native-guard"
        self.append_native("CREATE", {"home": str(home), "guard_directory": str(guard),
            "key_sha256": cold.sha(files["validators/v000/comet-home/config/priv_validator_key.json"]),
            "node_key_sha256": cold.sha(files["validators/v000/comet-home/config/node_key.json"]),
            "initial_state_hex": files["validators/v000/comet-home/data/priv_validator_state.json"].hex()})
        self.append_native("BIND", {"run_id": self.run.manifest["run_id"], "cec_config_hash": "c"*64,
            "genesis_sha256": "d"*64, "native_config_sha256": cold.sha(files["validators/v000/comet-home/config/config.toml"])})
        cold.write_new(self.native, b"".join(self.native_frames))
        self.forbid_child = mock.patch("subprocess.Popen", side_effect=AssertionError("PURE_COPY_TEST_MUST_NOT_SPAWN"))
        self.forbid_child.start()
        self.addCleanup(self.forbid_child.stop)

    def append_native(self, kind, data):
        previous = self.native_frames[-1][-32:].hex() if self.native_frames else "00"*32
        raw = cold.encoded({"sequence": len(self.native_frames)+1, "previous": previous, "kind": kind, "data": data})
        self.native_frames.append(struct.pack(">I", len(raw)) + raw + hashlib.sha256(raw).digest())

    def transaction(self, name="control"):
        return cold.ColdTransaction(self.run, self.base / name, cold.CopyBudget())

    def test_copy_restore_keeps_exact_bytes_modes_and_locks_new_inodes(self):
        original_inode = self.cec.stat().st_ino
        with self.transaction() as transaction:
            transaction.capture()
            result = transaction.restore()
            self.assertEqual(result["status"], "RESTORED_EXACT_ORIGINAL_PATH")
            self.assertEqual(cold.inventory(self.run.path), transaction.expected)
            self.assertNotEqual(original_inode, self.cec.stat().st_ino)
            self.assertTrue((transaction.control / "quarantined-original").is_dir())
            with self.assertRaises(BlockingIOError), cold.file_lock(self.cec):
                self.fail("new copied writer inode was not locked")
        with cold.file_lock(self.cec):
            pass

    def test_missing_changed_and_coherent_old_images_refused_before_launch(self):
        with self.transaction() as transaction:
            transaction.capture()
            work = transaction.control / "negative-work"
            cold.copy_tree(transaction.backup, work, transaction.expected, transaction.budget)
            target = work / "validators/v000/identity/cec-continuity.bin"
            retained = transaction.control / "retained-current-continuity"
            os.rename(target, retained)
            with self.assertRaisesRegex(cold.BackupFailure, "BACKUP_INVENTORY_MISMATCH"):
                transaction.validate(work, self.run.path)
            cold.write_new(target, make_cec(pending=True))
            with self.assertRaisesRegex(cold.BackupFailure, "BACKUP_INVENTORY_MISMATCH"):
                transaction.validate(work, self.run.path)
            # This gate compares the trusted complete image. It does not ask a
            # local native signer to distinguish two coherently rolled-back files.
            (work / "validators/v000/cec-data/WAL").write_bytes(b"PUBLIC OLD DB")
            with self.assertRaisesRegex(cold.BackupFailure, "BACKUP_INVENTORY_MISMATCH"):
                transaction.validate(work, self.run.path)

    def test_changed_source_after_snapshot_is_never_restored(self):
        with self.transaction() as transaction:
            transaction.capture()
            (self.run.path / "validators/v000/cec-data/WAL").write_bytes(b"PUBLIC INTERVENING CHANGE")
            with self.assertRaisesRegex(cold.BackupFailure, "SIGNING_OR_CHANGE_AFTER_SNAPSHOT"):
                transaction.restore()
            self.assertTrue(self.run.path.exists())
            self.assertFalse((transaction.control / "quarantined-original").exists())

    def test_second_restore_rename_failure_preserves_every_image_without_fallback(self):
        with self.transaction() as transaction:
            transaction.capture()
            real_rename = os.rename
            stage = transaction.control / "restore-staging"
            quarantine = transaction.control / "quarantined-original"

            def fail_second(old, new):
                if Path(old) == stage and Path(new) == self.run.path:
                    raise OSError("PUBLIC_SYNTHETIC_SECOND_RENAME_FAILURE")
                return real_rename(old, new)

            with mock.patch.object(cold.os, "rename", side_effect=fail_second), self.assertRaisesRegex(OSError, "SECOND_RENAME_FAILURE"):
                transaction.restore()
            self.assertFalse(self.run.path.exists())
            for retained in [quarantine, transaction.backup, stage]:
                self.assertEqual(cold.inventory(retained), transaction.expected)
            self.assertTrue((transaction.control / "restore-intent.json").is_file())
            self.assertFalse((transaction.control / "restore-complete.json").exists())

    def test_relocation_and_independent_inventory_tamper_refused(self):
        with self.transaction() as transaction:
            transaction.capture()
            with self.assertRaisesRegex(cold.BackupFailure, "RELOCATION_REFUSED"):
                transaction.validate(transaction.backup, self.base / "another-path")
            (transaction.control / "trusted-inventory.json").write_bytes(b"PUBLIC MODIFIED INVENTORY")
            with self.assertRaisesRegex(cold.BackupFailure, "EXTERNAL_INVENTORY_CHANGED"):
                transaction.validate(transaction.backup, self.run.path)

    def test_live_identity_refuses_before_history_copy(self):
        fields = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
        self.run.rows = [{"pid": os.getpid(), "start_ticks": fields[19], "terminal": "FALSE_TERMINAL_FLAG",
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}]
        with self.assertRaisesRegex(cold.BackupFailure, "LIVE_COPY_REFUSED"), self.transaction():
            self.fail("live copy entered")
        self.assertFalse((self.base / "control/latest-backup").exists())

    def test_pending_or_partial_cec_intent_is_not_eligible(self):
        self.cec.write_bytes(make_cec(pending=True))
        with self.assertRaisesRegex(cold.BackupFailure, "CEC_INCOMPLETE_INTENT_NO_RECOVERY"), self.transaction("pending"):
            self.fail("pending CEC accepted")
        self.cec.write_bytes(make_cec()[:-1])
        before = self.cec.read_bytes()
        with self.assertRaisesRegex(cold.BackupFailure, "PRIVATE_FRAME_TRUNCATED"), self.transaction("truncated"):
            self.fail("partial CEC frame accepted")
        self.assertEqual(before, self.cec.read_bytes())

    def test_pending_native_intent_is_not_eligible(self):
        state = self.run.path / "validators/v000/comet-home/data/priv_validator_state.json"
        self.append_native("PREPARE", {"previous_state_sha256": cold.sha(state.read_bytes())})
        self.native.write_bytes(b"".join(self.native_frames))
        before = self.native.read_bytes()
        with self.assertRaisesRegex(cold.BackupFailure, "NATIVE_INCOMPLETE_INTENT_NO_RECOVERY"), self.transaction():
            self.fail("pending native intent accepted")
        self.assertEqual(before, self.native.read_bytes())

    def test_symlink_hardlink_and_fifo_are_never_inventory_files(self):
        target = self.run.path / "forbidden"
        target.symlink_to(self.cec)
        with self.assertRaises(cold.BackupFailure):
            cold.inventory(self.run.path)
        target.rename(self.base / "retained-symlink")
        os.link(self.cec, target)
        with self.assertRaises(cold.BackupFailure):
            cold.inventory(self.run.path)
        # Retain this public hard-linked fixture in its own separate directory.
        target.rename(self.base / "retained-hardlink")
        os.mkfifo(target, 0o600)
        with self.assertRaises(cold.BackupFailure):
            cold.read(target, 1024)

    def test_copy_limit_and_space_reserve_fail_before_destination_creation(self):
        budget = cold.CopyBudget()
        expected = cold.inventory(self.run.path)
        fake = types.SimpleNamespace(f_bavail=0, f_frsize=4096)
        with mock.patch.object(cold.os, "statvfs", return_value=fake), self.assertRaisesRegex(cold.BackupFailure, "COPY_SPACE_RESERVE"):
            cold.copy_tree(self.run.path, self.base / "no-space", expected, budget)
        self.assertEqual(budget.bytes, 0)
        self.assertFalse((self.base / "no-space").exists())
        budget.bytes = cold.MAX_COPY_BYTES
        with self.assertRaisesRegex(cold.BackupFailure, "TOTAL_COPY_BYTE_BOUND"):
            cold.copy_tree(self.run.path, self.base / "over-budget", expected, budget)
        self.assertFalse((self.base / "over-budget").exists())

    def test_growing_file_stops_at_original_size_plus_one(self):
        target = self.run.path / "validators/v000/cec-data/WAL"
        original = target.stat()
        real_fdopen = os.fdopen
        requested = []

        class GrowingReader:
            def __init__(self, stream):
                self.stream = stream
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return self.stream.__exit__(*args)
            def fileno(self):
                return self.stream.fileno()
            def read(self, size):
                requested.append(size)
                # Deterministic continuous growth if the caller incorrectly
                # reads until EOF. The corrected inventory rejects on read one.
                with target.open("ab", buffering=0) as growing:
                    growing.write(b"PUBLIC-SYNTHETIC-GROWTH" * 4096)
                return self.stream.read(size)

        def fdopen(fd, *args, **kwargs):
            metadata = os.fstat(fd)
            stream = real_fdopen(fd, *args, **kwargs)
            return GrowingReader(stream) if (metadata.st_dev, metadata.st_ino) == (original.st_dev, original.st_ino) else stream

        with mock.patch.object(cold.os, "fdopen", side_effect=fdopen), self.assertRaisesRegex(cold.BackupFailure, "SNAPSHOT_FILE_GREW"):
            cold.inventory(self.run.path)
        self.assertEqual(requested, [original.st_size + 1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
