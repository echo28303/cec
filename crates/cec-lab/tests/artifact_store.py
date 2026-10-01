#!/usr/bin/env python3
"""Public synthetic fixtures for immutable executable storage and migration.

No native network, wallet state, compiler or real process census is needed.
All payloads and manifests live in fresh owner-private temporary directories.
"""
import concurrent.futures
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("cec_artifact_fixture_subject", ROOT / "scripts/cec_artifacts.py")
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)
PUBLIC = b"#!/bin/sh\n# PUBLIC SYNTHETIC EXECUTABLE\nexit 0\n"
IDLE = {"active_pids": [], "unreadable_pids": []}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private_file(path, raw, mode=0o600):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(mode)
    return path


class ArtifactStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cec-artifact-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.base.chmod(0o700)
        self.store = subject.Store(root=self.base / "store", free_margin=0)

    def test_verify_expired_deadline_refuses_before_object_hash(self):
        pin=self.store.import_file(self.executable('deadline'))
        with mock.patch.object(subject.time,'monotonic',return_value=2), \
                mock.patch.object(subject.hashlib,'file_digest',side_effect=AssertionError('must not hash')):
            with self.assertRaisesRegex(subject.Refused,'EXECUTABLE_DEADLINE'):
                self.store.verify(pin,deadline=1)
        self.store.verify(pin) # omitted deadline retains the existing behavior

    def test_verify_deadline_expires_during_bounded_hash(self):
        image=self.executable('deadline-large',b'\x7fELF'+b'p'*(2*1024**2))
        pin=self.store.import_file(image)
        before=set(os.listdir('/proc/self/fd'))
        with mock.patch.object(subject.time,'monotonic',side_effect=[0,0,2]), \
                mock.patch.object(subject.hashlib,'file_digest',side_effect=AssertionError('deadline path must be bounded')):
            with self.assertRaisesRegex(subject.Refused,'EXECUTABLE_DEADLINE'):
                self.store.verify(pin,size=image.stat().st_size,deadline=1)
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def executable(self, name, raw=PUBLIC):
        return private_file(self.base / "sources" / name, raw, 0o700)

    def destination(self, name):
        directory = self.base / "run-bin"
        directory.mkdir(mode=0o700, exist_ok=True)
        return directory / name

    def assert_refused(self, code, operation, *args, **kwargs):
        with self.assertRaisesRegex(subject.Refused, "^" + code + "$"):
            operation(*args, **kwargs)

    def fixture_run(self, name="run", payloads=None):
        payloads = {"node": PUBLIC} if payloads is None else payloads
        run = self.base / "runs" / name
        run.mkdir(mode=0o700, parents=True)
        sentinel = {"canonical_path": str(run), "run_id": name}
        private_file(run / "RUN-SENTINEL.json", subject.encoded(sentinel))
        private_file(run / "operation.lock", b"")
        private_file(run / "wallets/private-canary", b"PUBLIC PRIVATE-STATE RETENTION CANARY")
        manifest = {
            "schema": "cec-lab-manifest-v0", "run_id": name,
            "sentinel_sha256": sha(subject.encoded(sentinel)), "binaries": {},
        }
        for role, raw in payloads.items():
            private_file(run / "bin" / role, raw, 0o500)
            manifest["binaries"][role] = {"file": "bin/" + role, "sha256": sha(raw)}
        raw = subject.encoded(manifest)
        private_file(run / "manifest.json", raw)
        private_file(run / "manifest.sha256", (sha(raw) + "\n").encode())
        return run

    def plan(self, runs):
        output = self.base / "migration-plan.json"
        result = subject.make_plan(runs, output, self.store)
        self.assertEqual(result["skipped"], 0)
        return output

    def apply_idle(self, plan, **kwargs):
        with mock.patch.object(subject, "process_references", return_value=IDLE):
            return subject.apply_plan(plan, self.store, **kwargs)

    def test_identical_payloads_share_one_object_and_materialized_inode(self):
        first = self.executable("first")
        second = self.executable("second")
        digest = self.store.import_file(first)
        self.assertEqual(self.store.import_file(second), digest)
        left = self.store.materialize(digest, self.destination("left"))
        right = self.store.materialize(digest, self.destination("right"))
        obj = self.store.verify(digest)
        self.assertTrue(os.path.samefile(obj, left))
        self.assertTrue(os.path.samefile(left, right))
        self.assertFalse(os.path.samefile(first, obj))
        self.assertFalse(os.path.samefile(second, obj))
        self.assertEqual(stat.S_IMODE(obj.stat().st_mode), 0o500)
        self.assertEqual(obj.stat().st_nlink, 3)
        report = subject.inspect_store(self.store)
        self.assertEqual(report["unique_payload_bytes"], len(PUBLIC))
        self.assertEqual(report["shared_references"], 2)

    def test_different_payloads_remain_distinct(self):
        a = self.store.import_file(self.executable("a"))
        b = self.store.import_file(self.executable("b", PUBLIC + b"# changed\n"))
        self.assertNotEqual(a, b)
        self.assertFalse(os.path.samefile(self.store.verify(a), self.store.verify(b)))
        self.assertEqual(len(subject.inspect_store(self.store)["objects"]), 2)

    def test_exact_build_roles_and_selector_changes_preserve_materialized_run(self):
        node = self.executable("node")
        wallet = self.executable("wallet", PUBLIC + b"# wallet\n")
        provenance = {"source": "PUBLIC-SYNTHETIC", "revision": "one"}
        first = self.store.publish_build({"node": node, "wallet": wallet}, provenance, "dev-current")
        selected, manifest = self.store.select(first)
        self.assertEqual(selected, first)
        self.assertEqual(set(manifest["roles"]), {"node", "wallet"})
        self.assertEqual(manifest["roles"]["node"], {"sha256": sha(PUBLIC), "bytes": len(PUBLIC)})
        frozen = self.store.materialize(manifest["roles"]["node"]["sha256"], self.destination("node"))
        node.write_bytes(PUBLIC + b"# rebuilt\n")
        second = self.store.publish_build({"node": node, "wallet": wallet}, provenance, "dev-current")
        self.assertNotEqual(first, second)
        self.assertEqual(self.store.select("dev-current")[0], second)
        self.assertEqual(self.store.select(first)[1], manifest)
        self.assertEqual(frozen.read_bytes(), PUBLIC)
        self.assertTrue(os.path.samefile(frozen, self.store.object(sha(PUBLIC))))

    def test_mutable_source_rebuild_is_independent_even_after_unlink(self):
        source = self.executable("build-output")
        old = self.store.import_file(source)
        frozen = self.store.materialize(old, self.destination("binary"))
        source.write_bytes(PUBLIC + b"# in-place rebuild\n")
        self.assertEqual(self.store.verify(old).read_bytes(), PUBLIC)
        new = self.store.import_file(source)
        self.assertNotEqual(new, old)
        source.unlink()
        self.executable("build-output", PUBLIC + b"# replacement inode\n")
        self.assertEqual(frozen.read_bytes(), PUBLIC)
        self.assertEqual(self.store.verify(new).read_bytes(), PUBLIC + b"# in-place rebuild\n")

    def test_concurrent_publication_deduplicates_and_selector_is_complete(self):
        sources = [self.executable("parallel-" + str(i)) for i in range(8)]
        barrier = threading.Barrier(len(sources))
        def publish(source):
            barrier.wait(timeout=10)
            return self.store.publish_build({"node": source}, {"source": "public"}, "dev-current")
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(sources)) as workers:
            results = list(workers.map(publish, sources))
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(self.store.select("dev-current")[0], results[0])
        self.assertEqual(len(list((self.store.root / "objects/sha256").iterdir())), 1)
        self.assertEqual(len(list((self.store.root / "builds").iterdir())), 1)

    def test_concurrent_distinct_builds_keep_each_exact_role_set(self):
        pairs = [
            {"node": self.executable("node-" + str(i), PUBLIC + str(i).encode()),
             "wallet": self.executable("wallet-" + str(i), PUBLIC + b"wallet-" + str(i).encode())}
            for i in range(4)
        ]
        barrier = threading.Barrier(len(pairs))
        def publish(item):
            index, roles = item
            barrier.wait(timeout=10)
            return self.store.publish_build(roles, {"revision": index}, "dev-current")
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(pairs)) as workers:
            results = list(workers.map(publish, enumerate(pairs)))
        self.assertEqual(len(set(results)), len(pairs))
        for index, build_id in enumerate(results):
            _, manifest = self.store.select(build_id)
            self.assertEqual(manifest["provenance"], {"revision": index})
            for role, source in pairs[index].items():
                self.assertEqual(manifest["roles"][role]["sha256"], sha(source.read_bytes()))
        current, manifest = self.store.select("dev-current")
        self.assertIn(current, results)
        self.assertEqual(manifest, self.store.select(current)[1])
        self.assertEqual(len(subject.inspect_store(self.store)["objects"]), 8)

    def test_source_mutation_during_initial_read_is_rejected(self):
        source = self.executable("mutating-read")
        original = subject.hashlib.file_digest
        def changed(stream, algorithm):
            digest = original(stream, algorithm)
            source.write_bytes(PUBLIC + b"# changed during read\n")
            return digest
        with mock.patch.object(subject.hashlib, "file_digest", side_effect=changed):
            self.assert_refused("SOURCE_CHANGED_DURING_READ", self.store.import_file, source)
        self.assertEqual(list((self.store.root / "objects/sha256").iterdir()), [])

    def test_same_bytes_mutation_during_import_is_rejected_and_temp_removed(self):
        source = self.executable("mutating-copy")
        original_fsync = subject.os.fsync
        mutated = False
        def changed(fd):
            nonlocal mutated
            if not mutated:
                mutated = True
                source.write_bytes(PUBLIC)
            return original_fsync(fd)
        with mock.patch.object(subject.os, "fsync", side_effect=changed):
            self.assert_refused("SOURCE_CHANGED_DURING_IMPORT", self.store.import_file, source)
        self.assertTrue(mutated)
        self.assertEqual(list((self.store.root / "objects/sha256").iterdir()), [])

    def test_expected_hash_and_length_are_enforced(self):
        source = self.executable("exact")
        self.assert_refused("EXECUTABLE_HASH_MISMATCH", self.store.import_file, source, "0" * 64)
        digest = self.store.import_file(source)
        self.assert_refused("OBJECT_LENGTH", self.store.materialize, digest, self.destination("wrong-size"), len(PUBLIC) + 1)
        self.assertFalse(self.destination("wrong-size").exists())

    def test_corrupt_or_missing_object_fails_selection_and_never_reimports(self):
        source = self.executable("node")
        build = self.store.publish_build({"node": source}, {"source": "public"})
        obj = self.store.object(sha(PUBLIC))
        obj.chmod(0o700)
        obj.write_bytes(PUBLIC + b"# corrupt\n")
        obj.chmod(0o500)
        self.assert_refused("EXECUTABLE_HASH_MISMATCH", self.store.select, build)
        self.assert_refused("EXECUTABLE_HASH_MISMATCH", self.store.import_file, source)
        self.assert_refused("EXECUTABLE_HASH_MISMATCH", self.store.materialize, sha(PUBLIC), self.destination("bad"))
        obj.unlink()
        with self.assertRaises(FileNotFoundError):
            self.store.select(build)

    def test_build_manifest_corruption_and_duplicate_json_are_rejected(self):
        build = self.store.publish_build({"node": self.executable("node")}, {})
        path = self.store.root / "builds" / (build + ".json")
        manifest = subject.read_json(path)
        manifest["provenance"] = {"tampered": True}
        path.chmod(0o600)
        private_file(path, subject.encoded(manifest), 0o400)
        self.assert_refused("BUILD_MANIFEST_CORRUPT", self.store.select, build)
        private_file(self.base / "duplicate.json", b'{"schema":1,"schema":2}\n')
        self.assert_refused("DUPLICATE_JSON_FIELD", subject.read_json, self.base / "duplicate.json")

    def test_symlink_sources_store_roots_and_destinations_are_rejected(self):
        source = self.executable("real")
        alias = self.base / "alias"
        alias.symlink_to(source)
        self.assert_refused("SYMLINK_OR_NONCANONICAL_PATH", self.store.import_file, alias)
        store_alias = self.base / "store-alias"
        store_alias.symlink_to(self.store.root, target_is_directory=True)
        self.assert_refused("SYMLINK_OR_NONCANONICAL_PATH", subject.Store, store_alias, 0)
        digest = self.store.import_file(source)
        destination = self.destination("alias")
        destination.symlink_to(source)
        self.assert_refused("SYMLINK_OR_NONCANONICAL_PATH", self.store.materialize, digest, destination)
        self.assertEqual(source.read_bytes(), PUBLIC)

    def test_store_source_object_and_destination_modes_are_checked(self):
        invalid_root = self.base / "public-store"
        invalid_root.mkdir(mode=0o755)
        invalid_root.chmod(0o755)
        self.assert_refused("PRIVATE_STORE_REQUIRED", subject.Store, invalid_root, 0)
        source = self.executable("modes")
        for mode in (0o702, 0o777, 0o666):
            source.chmod(mode)
            self.assert_refused("EXECUTABLE_METADATA", self.store.import_file, source)
        source.chmod(0o700)
        digest = self.store.import_file(source)
        obj = self.store.object(digest)
        obj.chmod(0o700)
        self.assert_refused("READONLY_EXECUTABLE_REQUIRED", self.store.verify, digest)
        obj.chmod(0o500)
        directory = self.destination("unused").parent
        directory.chmod(0o777)
        self.assert_refused("DESTINATION_PARENT", self.store.materialize, digest, directory / "unsafe")

    def test_compiler_and_module_source_modes_are_imported_as_readonly_objects(self):
        for name, mode, raw in (("compiler", 0o775, PUBLIC), ("module.py", 0o664, b"# PUBLIC SYNTHETIC MODULE\nVALUE = 1\n")):
            with self.subTest(mode=oct(mode)):
                source = private_file(self.base / "sources" / name, raw, mode)
                digest = self.store.import_file(source)
                obj = self.store.verify(digest)
                self.assertEqual(obj.read_bytes(), raw)
                self.assertEqual(stat.S_IMODE(obj.stat().st_mode), 0o500)
                self.assertEqual(stat.S_IMODE(source.stat().st_mode), mode)
                self.assertFalse(os.path.samefile(source, obj))

    def test_invalid_names_and_digests_cannot_escape_store(self):
        source = self.executable("node")
        for digest in ("../outside", "F" * 64, "f" * 63):
            self.assert_refused("OBJECT_DIGEST", self.store.object, digest)
        self.assert_refused("ROLE_NAME", self.store.publish_build, {"../node": source}, {})
        self.assert_refused("SELECTOR_NAME", self.store.publish_build, {"node": source}, {}, "../outside")
        self.assert_refused("SELECTOR_NAME", self.store.select, "../outside")

    def test_unsupported_hardlink_filesystem_fails_without_copy_fallback(self):
        digest = self.store.import_file(self.executable("node"))
        destination = self.destination("cross-device")
        with mock.patch.object(subject.os, "link", side_effect=OSError(errno.EXDEV, "synthetic")):
            self.assert_refused("HARDLINK_FILESYSTEM_UNSUPPORTED", self.store.materialize, digest, destination)
        self.assertFalse(destination.exists())
        self.assertEqual(self.store.verify(digest).stat().st_nlink, 1)

    def test_materialization_never_overwrites_existing_destination(self):
        digest = self.store.import_file(self.executable("node"))
        destination = private_file(self.destination("existing"), b"PUBLIC EXISTING CANARY")
        with self.assertRaises(FileExistsError):
            self.store.materialize(digest, destination)
        self.assertEqual(destination.read_bytes(), b"PUBLIC EXISTING CANARY")

    def test_migration_is_bounded_resumable_idempotent_and_preserves_evidence(self):
        run = self.fixture_run(payloads={"node": PUBLIC, "wallet": PUBLIC + b"# wallet\n"})
        protected = [run / name for name in ("manifest.json", "manifest.sha256", "RUN-SENTINEL.json", "wallets/private-canary")]
        before = {path: path.read_bytes() for path in protected}
        plan = self.plan([self.base / "runs", run])
        self.assertEqual(len(subject.read_json(plan)["candidates"]), 2)
        first = self.apply_idle(plan, limit=1)
        self.assertEqual((first["migrated"], first["skipped"]), (1, 0))
        resumed = self.apply_idle(plan)
        self.assertEqual((resumed["migrated"], resumed["already_shared"], resumed["skipped"]), (1, 1, 0))
        repeated = self.apply_idle(plan)
        self.assertEqual((repeated["migrated"], repeated["already_shared"], repeated["skipped"]), (0, 2, 0))
        for path, raw in before.items():
            self.assertEqual(path.read_bytes(), raw)
        for role, row in subject.read_json(run / "manifest.json")["binaries"].items():
            self.assertTrue(os.path.samefile(run / row["file"], self.store.verify(row["sha256"])))
        events = [json.loads(line) for line in Path(first["journal"]).read_bytes().splitlines()]
        self.assertEqual([event["stage"] for event in events], ["prepared", "replaced", "prepared", "replaced"])
        self.assertEqual(stat.S_IMODE(Path(first["journal"]).stat().st_mode), 0o600)

    def test_interruption_after_replace_resumes_by_verifying_shared_inode(self):
        run = self.fixture_run()
        plan = self.plan([run])
        original_fsync = subject.fsync_dir
        def interrupted(directory):
            if directory == run / "bin" and os.path.samefile(run / "bin/node", self.store.object(sha(PUBLIC))):
                raise KeyboardInterrupt("synthetic interruption after replace")
            return original_fsync(directory)
        with mock.patch.object(subject, "process_references", return_value=IDLE), mock.patch.object(subject, "fsync_dir", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                subject.apply_plan(plan, self.store)
        self.assertTrue(os.path.samefile(run / "bin/node", self.store.verify(sha(PUBLIC))))
        resumed = self.apply_idle(plan)
        self.assertEqual((resumed["migrated"], resumed["already_shared"], resumed["skipped"]), (0, 1, 0))
        events = [json.loads(line) for line in Path(resumed["journal"]).read_bytes().splitlines()]
        self.assertEqual([event["stage"] for event in events], ["prepared"])
        self.assertEqual(list((run / "bin").glob(".artifact-*")), [])

    def test_interruption_before_replace_retains_original_and_resumes(self):
        run = self.fixture_run()
        plan = self.plan([run])
        before = (run / "bin/node").stat().st_ino
        with mock.patch.object(subject, "process_references", return_value=IDLE), mock.patch.object(subject.os, "replace", side_effect=KeyboardInterrupt("synthetic before replace")):
            with self.assertRaises(KeyboardInterrupt):
                subject.apply_plan(plan, self.store)
        self.assertEqual((run / "bin/node").stat().st_ino, before)
        self.assertEqual(list((run / "bin").glob(".artifact-*")), [])
        resumed = self.apply_idle(plan)
        self.assertEqual((resumed["migrated"], resumed["skipped"]), (1, 0))

    def test_active_or_unreadable_run_is_skipped_without_import(self):
        run = self.fixture_run()
        plan = self.plan([run])
        before = (run / "bin/node").stat().st_ino
        for references, reason in (({"active_pids": [123], "unreadable_pids": []}, "ACTIVE_RUN_OR_EXECUTABLE"), ({"active_pids": [], "unreadable_pids": [123]}, "PROCESS_VISIBILITY_INCOMPLETE")):
            with self.subTest(reason=reason), mock.patch.object(subject, "process_references", return_value=references):
                result = subject.apply_plan(plan, self.store)
                self.assertEqual((result["migrated"], result["skipped"]), (0, 1))
                self.assertEqual(result["failures"][0]["reason"], reason)
                self.assertEqual((run / "bin/node").stat().st_ino, before)
                self.assertEqual(list((self.store.root / "objects/sha256").iterdir()), [])

    def test_run_becoming_active_after_preparation_keeps_original(self):
        run = self.fixture_run()
        plan = self.plan([run])
        before = (run / "bin/node").stat().st_ino
        with mock.patch.object(subject, "process_references", side_effect=[IDLE, {"active_pids": [123], "unreadable_pids": []}]):
            result = subject.apply_plan(plan, self.store)
        self.assertEqual(result["failures"][0]["reason"], "RUN_BECAME_ACTIVE_OR_UNKNOWN")
        self.assertEqual((run / "bin/node").stat().st_ino, before)
        self.assertEqual(list((run / "bin").glob(".artifact-*")), [])

    def test_changed_manifest_or_replaced_candidate_is_not_migrated(self):
        for change in ("manifest", "binary"):
            with self.subTest(change=change):
                run = self.fixture_run(change)
                plan_path = self.base / (change + "-plan.json")
                subject.make_plan([run], plan_path, self.store)
                if change == "manifest":
                    private_file(run / "manifest.json", (run / "manifest.json").read_bytes() + b"\n")
                    reason = "MANIFEST_CHANGED"
                else:
                    (run / "bin/node").unlink()
                    private_file(run / "bin/node", PUBLIC, 0o500)
                    reason = "CANDIDATE_IDENTITY_CHANGED"
                result = self.apply_idle(plan_path)
                self.assertEqual(result["failures"][0]["reason"], reason)
                self.assertEqual(result["migrated"], 0)

    def test_tampered_plan_binding_is_skipped_with_manifest_and_originals_preserved(self):
        for field in ("role", "path", "sha256"):
            with self.subTest(field=field):
                run = self.fixture_run("tampered-" + field, {"node": PUBLIC, "wallet": PUBLIC + b"# wallet\n"})
                plan_path = self.base / (field + "-plan.json")
                subject.make_plan([run], plan_path, self.store)
                plan = subject.read_json(plan_path)
                plan["candidates"] = [next(row for row in plan["candidates"] if row["role"] == "node")]
                row = plan["candidates"][0]
                if field == "role":
                    row["role"] = "missing-role"
                elif field == "path":
                    row["path"] = str(run / "bin/wallet")
                else:
                    row["sha256"] = sha(PUBLIC + b"# wallet\n")
                plan_path.chmod(0o600)
                private_file(plan_path, subject.encoded(plan), 0o400)
                before = {path: (path.read_bytes(), path.stat().st_ino) for path in (run / "bin/node", run / "bin/wallet", run / "manifest.json", run / "manifest.sha256")}
                result = self.apply_idle(plan_path)
                self.assertEqual((result["migrated"], result["skipped"]), (0, 1))
                self.assertIn(result["failures"][0]["reason"], ("PLAN_MANIFEST_BINDING", "KeyError"))
                for path, state in before.items():
                    self.assertEqual((path.read_bytes(), path.stat().st_ino), state)
                self.assertEqual(list((self.store.root / "objects/sha256").iterdir()), [])

    def test_run_sentinel_mutation_after_plan_is_skipped(self):
        run = self.fixture_run()
        plan = self.plan([run])
        private_file(run / "RUN-SENTINEL.json", subject.encoded({"canonical_path": str(run), "run_id": "changed"}))
        before = (run / "bin/node").stat().st_ino
        result = self.apply_idle(plan)
        self.assertEqual((result["migrated"], result["skipped"]), (0, 1))
        self.assertEqual(result["failures"][0]["reason"], "RUN_SENTINEL_CONTEXT")
        self.assertEqual((run / "bin/node").stat().st_ino, before)
        self.assertEqual(list((self.store.root / "objects/sha256").iterdir()), [])

    def test_mmap_through_foreign_hardlink_is_detected_without_open_file_descriptor(self):
        run = self.fixture_run()
        binary = run / "bin/node"
        alias = self.base / "foreign-alias"
        os.link(binary, alias)
        # libc mmap retains no duplicate file descriptor after os.close(fd),
        # leaving only the kernel mapping as evidence of this foreign alias.
        program = """import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
fd = os.open(sys.argv[1], os.O_RDONLY)
length = os.fstat(fd).st_size
address = libc.mmap(None, length, 1, 2, fd, 0)
os.close(fd)
if address == ctypes.c_void_p(-1).value:
    raise OSError(ctypes.get_errno(), 'synthetic mmap failed')
print('READY', flush=True)
sys.stdin.readline()
libc.munmap(address, length)
"""
        child = subprocess.Popen([sys.executable, "-c", program, str(alias)], cwd=self.base, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(select.select([child.stdout], [], [], 5)[0], "fixture child did not become ready")
            self.assertEqual(child.stdout.readline(), "READY\n")
            proc = Path("/proc") / str(child.pid)
            self.assertIn(str(alias), (proc / "maps").read_text())
            self.assertNotIn(str(binary), (proc / "maps").read_text())
            for entry in (proc / "fd").iterdir():
                self.assertNotEqual(entry.readlink(), alias)
            original_iterdir = Path.iterdir
            def bounded_scan(path):
                return iter([proc]) if path == Path("/proc") else original_iterdir(path)
            info = binary.stat()
            with mock.patch.object(Path, "iterdir", bounded_scan):
                result = subject._process_references(run, [(info.st_dev, info.st_ino)], os.getuid())
            self.assertEqual(result, {"active_pids": [child.pid], "unreadable_pids": []})
        finally:
            if child.poll() is None:
                try:
                    child.communicate("\n", timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.communicate(timeout=5)
            else:
                child.communicate(timeout=5)
        self.assertEqual(child.returncode, 0)

    def test_malformed_manifest_paths_are_skipped_without_inventorying_private_state(self):
        for index, invalid in enumerate(("", "/outside", "../wallets/private-canary", "bin/../wallets/private-canary")):
            with self.subTest(path=invalid):
                run = self.fixture_run("malformed-" + str(index))
                manifest = subject.read_json(run / "manifest.json")
                manifest["binaries"]["node"]["file"] = invalid
                raw = subject.encoded(manifest)
                private_file(run / "manifest.json", raw)
                private_file(run / "manifest.sha256", (sha(raw) + "\n").encode())
                candidates, skipped, references = subject.discover([run])
                self.assertEqual(candidates, [])
                self.assertEqual(references, [])
                self.assertEqual(len(skipped), 1)
                self.assertEqual(skipped[0]["reason"], "BINARY_PATH")
                self.assertEqual((run / "wallets/private-canary").read_bytes(), b"PUBLIC PRIVATE-STATE RETENTION CANARY")

    def test_advisory_cache_budget_counts_hardlinks_once_without_deleting(self):
        cache = self.base / "cache"
        payload = private_file(cache / "one", PUBLIC)
        os.link(payload, cache / "two")
        with mock.patch.dict(os.environ, {"CEC_CACHE_BUDGET_BYTES": "0"}):
            report = subject.cached_storage([cache, cache])
        self.assertEqual(report["allocated_unique_inode_bytes"], payload.stat().st_blocks * 512)
        self.assertEqual(report["roots"][0]["files"], 1)
        self.assertTrue(report["over_advisory_budget"])
        self.assertFalse(report["collection_enabled"])
        self.assertTrue((cache / "two").exists())

    def test_inspect_protects_builds_and_reports_incomplete_process_visibility(self):
        digest = self.store.import_file(self.executable("node"))
        self.store.publish_build({"node": self.executable("same")}, {}, "dev-current")
        with mock.patch.object(subject, "process_references", return_value={"active_pids": [123], "unreadable_pids": [456]}) as census:
            report = subject.inspect_store(self.store)
        self.assertEqual(report["protected_builds"], 1)
        self.assertEqual(report["selectors"], 1)
        self.assertEqual(report["build_pinned_digests"], [digest])
        self.assertIsNone(report["active_processes"])
        self.assertEqual(report["observed_active_processes"], 1)
        self.assertFalse(report["process_visibility_complete"])
        obj = self.store.object(digest).stat()
        self.assertIn((obj.st_dev, obj.st_ino), census.call_args.args[1])
        self.assertIsNone(report["caches"]["allocated_unique_inode_bytes"])

    def test_inspect_protects_malformed_build_with_missing_payload_and_null_size(self):
        malformed = {"schema": "cec-artifact-build-v1", "roles": {"node": {"sha256": "f" * 64, "bytes": None}}, "provenance": {}}
        build_id = sha(subject.encoded(malformed))
        subject.write_json(self.store.root / "builds" / (build_id + ".json"), malformed)
        subject.write_json(self.store.root / "refs" / "dev-current.json", {"build_id": build_id})
        with mock.patch.object(subject, "process_references", return_value=IDLE):
            report = subject.inspect_store(self.store)
        self.assertTrue(report["unknown_build_references"])
        self.assertEqual(report["protected_builds"], 0)
        self.assertEqual(report["selectors"], 0)
        self.assertTrue((self.store.root / "builds" / (build_id + ".json")).exists())

    def test_readonly_cli_missing_store_does_not_create_directories(self):
        missing = self.base / "missing-store"
        result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/cec_artifacts.py"),
                                 "--store", str(missing), "inspect"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(missing.exists())

    def test_gc_retains_unreferenced_history_and_protected_roots(self):
        unreferenced = self.store.import_file(self.executable("historical", PUBLIC + b"# historic\n"))
        self.store.publish_build({"node": self.executable("node")}, {}, "dev-current")
        run = self.fixture_run()
        protected = self.base / "support-candidate"
        private_file(protected / "manifest.json", subject.encoded({"schema": "public-synthetic-other-v1"}))
        with mock.patch.object(subject, "process_references", return_value=IDLE):
            result = subject.gc_dry_run(self.store, [run, protected])
        self.assertFalse(result["collection_enabled"])
        self.assertFalse(result["scope_complete"])
        self.assertTrue(result["unknown_references"])
        self.assertEqual(result["eligible_for_deletion"], [])
        self.assertEqual(result["retained_objects"], 2)
        self.assertEqual(result["explicit_pinned_digests"], 1)
        self.assertTrue(self.store.verify(unreferenced).exists())
        self.assertTrue((protected / "manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
