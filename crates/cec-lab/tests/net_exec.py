"""Bounded exec-adapter boundary tests; no namespace entry or native launch."""
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('cec_net_exec', ROOT / 'scripts/cec-net-exec.py')
adapter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adapter)


class Boundaries(unittest.TestCase):
    def prepared_ack(self):
        net = os.open('/proc/self/ns/net', os.O_RDONLY)
        user = os.open('/proc/self/ns/user', os.O_RDONLY)
        try:
            launch = adapter.NamespaceLaunch(net, user, ['/unused'], 'a' * 64, '/unused')
        finally:
            os.close(net)
            os.close(user)
        self.addCleanup(launch.close)
        row = {'status': 'READY_TO_EXEC', 'pid': 424242, 'start_ticks': 123,
               'net_inode': launch.expected['net_inode'], 'user_inode': launch.expected['user_inode'],
               'image': {'device': 1, 'inode': 2, 'sha256': 'a' * 64}}
        os.write(launch.writer, adapter.json.dumps(row).encode() + b'\n')
        return launch, types.SimpleNamespace(pid=row['pid']), row

    def identity_patches(self, commands, *, image_inode=2):
        import contextlib
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(adapter, 'process_identity', return_value={
            'pid': 424242, 'start_ticks': 123, 'parent_pid': os.getpid(), 'state': 'R'}))
        stack.enter_context(mock.patch.object(adapter.os, 'stat', return_value=types.SimpleNamespace(st_dev=1, st_ino=image_inode)))
        stack.enter_context(mock.patch.object(adapter.os, 'readlink', return_value='/unused'))
        command_mock = stack.enter_context(mock.patch.object(adapter, 'small', side_effect=commands))
        return stack, command_mock

    def test_namespace_descriptor_type_and_inode_are_kernel_checked(self):
        fd = os.open('/proc/self/ns/net', os.O_RDONLY)
        try:
            actual = adapter.namespace_identity(fd, 'net')
            self.assertEqual(actual, os.fstat(fd).st_ino)
            with self.assertRaises(adapter.ExecFailure):
                adapter.namespace_identity(fd, 'user')
            with self.assertRaises(adapter.ExecFailure):
                adapter.namespace_identity(fd, 'net', actual + 1)
        finally:
            os.close(fd)

    def test_second_duplicate_failure_closes_first_owned_descriptor(self):
        net = os.open('/proc/self/ns/net', os.O_RDONLY)
        owned = os.dup(net)
        try:
            with mock.patch.object(adapter.os, 'dup', side_effect=[owned, OSError('fixture')]):
                with self.assertRaises(OSError):
                    adapter.NamespaceLaunch(net, net, ['/unused'], 'a' * 64, '/unused')
            with self.assertRaises(OSError):
                os.fstat(owned)
        finally:
            os.close(net)
            try:
                os.close(owned)
            except OSError:
                pass

    def test_wrong_namespace_during_preparation_closes_all_new_descriptors(self):
        net = os.open('/proc/self/ns/net', os.O_RDONLY)
        original = set(os.listdir('/proc/self/fd'))
        try:
            # The second retained descriptor is required to be a user ns.
            with self.assertRaises(adapter.ExecFailure):
                adapter.NamespaceLaunch(net, net, ['/unused'], 'a' * 64, '/unused')
            self.assertEqual(set(os.listdir('/proc/self/fd')), original)
        finally:
            os.close(net)

    def test_non_elf_and_mutable_images_refuse_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'image'
            value = b'public fixture, never an executable\n'
            path.write_bytes(value)
            digest = hashlib.sha256(value).hexdigest()
            path.chmod(0o500)
            with self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_NATIVE_ELF_REQUIRED$'):
                adapter.verified_executable(path, digest, time.monotonic() + 1)
            path.chmod(0o700)
            with self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_EXECUTABLE_FILE$'):
                adapter.verified_executable(path, digest, time.monotonic() + 1)

    def test_symlink_and_wrong_hash_cannot_select_another_image(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'image'
            # ELF prefix is intentionally insufficient: this test reads bytes
            # only. No mock image is supplied to exec or a native experiment.
            value = b'\x7fELFpublic non-executable fixture\n'
            path.write_bytes(value)
            path.chmod(0o500)
            link = Path(directory) / 'alias'
            link.symlink_to(path)
            digest = hashlib.sha256(value).hexdigest()
            with self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_EXECUTABLE_PATH$'):
                adapter.verified_executable(link, digest, time.monotonic() + 1)
            with self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_EXECUTABLE_CHANGED$'):
                adapter.verified_executable(path, 'a' * 64, time.monotonic() + 1)

    def test_waiting_for_missing_exec_ack_has_a_deadline_and_keeps_child_ownership_external(self):
        net = os.open('/proc/self/ns/net', os.O_RDONLY)
        user = os.open('/proc/self/ns/user', os.O_RDONLY)
        launch = adapter.NamespaceLaunch(net, user, ['/unused'], 'a' * 64, '/unused')
        retained_writer = os.dup(launch.writer)
        child = mock.Mock()
        try:
            with self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_HANDSHAKE_DEADLINE$'):
                launch.wait_exec(child, timeout=0.02)
            self.assertEqual(child.mock_calls, [])
            with self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_HANDSHAKE_ONCE$'):
                launch.wait_exec(child, timeout=0.02)
        finally:
            launch.close()
            os.close(retained_writer)
            os.close(net)
            os.close(user)

    def test_early_eof_and_error_after_ready_never_count_as_successful_exec(self):
        for raw in (b'', b'{"status":"READY_TO_EXEC"}\n{"error":"NAMESPACE_EXEC_PRECHECK_FAILED"}\n'):
            net = os.open('/proc/self/ns/net', os.O_RDONLY)
            user = os.open('/proc/self/ns/user', os.O_RDONLY)
            launch = adapter.NamespaceLaunch(net, user, ['/unused'], 'a' * 64, '/unused')
            try:
                if raw:
                    os.write(launch.writer, raw)
                with self.assertRaises(adapter.ExecFailure):
                    launch.wait_exec(mock.Mock(), timeout=0.1)
            finally:
                launch.close()
                os.close(net)
                os.close(user)

    def test_cloexec_eof_then_empty_argv_waits_for_exact_identity(self):
        launch, child, expected = self.prepared_ack()
        stack, reads = self.identity_patches([b'', b'/unused\0'])
        with stack:
            self.assertEqual(launch.wait_exec(child, timeout=1), expected)
            self.assertEqual(reads.call_count, 2)

    def test_persistent_empty_argv_uses_original_deadline(self):
        launch, child, _ = self.prepared_ack()
        stack, reads = self.identity_patches(lambda *_: b'')
        with stack, self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_HANDSHAKE_DEADLINE$'):
            launch.wait_exec(child, timeout=0.02)
        self.assertGreater(reads.call_count, 0)

    def test_different_image_or_nonempty_argv_is_not_retried(self):
        for wrong_image in (True, False):
            launch, child, _ = self.prepared_ack()
            stack, reads = self.identity_patches([b'/different\0'], image_inode=99 if wrong_image else 2)
            with stack, self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_EXEC_IMAGE_MISMATCH$'):
                launch.wait_exec(child, timeout=1)
            self.assertEqual(reads.call_count, 0 if wrong_image else 1)

    def test_exact_identity_observed_after_deadline_does_not_pass(self):
        launch, child, _ = self.prepared_ack()
        stack, _ = self.identity_patches([b'/unused\0'])
        with stack, mock.patch.object(adapter.time, 'monotonic', side_effect=[0, 0, 0, 2]):
            with self.assertRaisesRegex(adapter.ExecFailure, '^NAMESPACE_HANDSHAKE_DEADLINE$'):
                launch.wait_exec(child, timeout=1)





class SharedExecutableBoundaries(unittest.TestCase):
    def test_real_store_alias_reaches_held_fd_and_rogue_same_bytes_refuse(self):
        spec=importlib.util.spec_from_file_location('net_exec_real_store',ROOT/'scripts/cec_artifacts.py')
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'cargo';source.write_bytes(b'\x7fELFpublic synthetic executable');source.chmod(0o700)
            store=helper.Store(root/'store',free_margin=0);pin=store.import_file(source)
            alias=root/'image';store.materialize(pin,alias)
            with mock.patch.dict(os.environ,{'CEC_ARTIFACT_STORE':str(store.root)}):
                fd,row=adapter.verified_executable(alias,pin,time.monotonic()+5)
                try:
                    self.assertTrue(os.path.samestat(os.fstat(fd),store.verify(pin).stat()))
                    self.assertEqual(row['sha256'],pin)
                finally:os.close(fd)
                rogue=root/'rogue';rogue.write_bytes(source.read_bytes());rogue.chmod(0o500);os.link(rogue,root/'rogue-alias')
                with self.assertRaisesRegex(adapter.ExecFailure,'NAMESPACE_SHARED_EXECUTABLE_BINDING'):
                    adapter.verified_executable(rogue,pin,time.monotonic()+5)
                link=root/'symlink';link.symlink_to(alias)
                with self.assertRaises(adapter.ExecFailure):adapter.verified_executable(link,pin,time.monotonic()+5)
                alias.chmod(0o700)
                with self.assertRaisesRegex(adapter.ExecFailure,'NAMESPACE_EXECUTABLE_FILE'):
                    adapter.verified_executable(alias,pin,time.monotonic()+5)

    def test_store_alias_mutation_closes_owned_executable_fd(self):
        spec=importlib.util.spec_from_file_location('net_exec_mutation_store',ROOT/'scripts/cec_artifacts.py')
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'cargo';source.write_bytes(b'\x7fELFpublic mutation fixture');source.chmod(0o700)
            store=helper.Store(root/'store',free_margin=0);pin=store.import_file(source);alias=root/'image';store.materialize(pin,alias)
            original_read=os.read;owned=[]
            def mutate(fd,maximum):
                value=original_read(fd,maximum)
                if value and os.path.samestat(os.fstat(fd),alias.stat()):
                    owned.append(fd);alias.chmod(0o700);alias.write_bytes(b'x'*len(source.read_bytes()));alias.chmod(0o500)
                return value
            with mock.patch.dict(os.environ,{'CEC_ARTIFACT_STORE':str(store.root)}),mock.patch.object(adapter.os,'read',side_effect=mutate):
                with self.assertRaisesRegex(adapter.ExecFailure,'NAMESPACE_EXECUTABLE_CHANGED'):
                    adapter.verified_executable(alias,pin,time.monotonic()+5)
            self.assertTrue(owned)
            for fd in set(owned):
                with self.assertRaises(OSError):os.fstat(fd)


class SharedExecutableDeadlineAndCapture(unittest.TestCase):
    def test_expired_alias_refuses_before_loading_artifact_helper(self):
        spec=importlib.util.spec_from_file_location('expired_store',ROOT/'scripts/cec_artifacts.py')
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);source=root/'cargo';source.write_bytes(b'\x7fELFpublic expired alias');source.chmod(0o700)
            store=helper.Store(root/'store',free_margin=0);pin=store.import_file(source);alias=root/'image';store.materialize(pin,alias)
            with mock.patch.object(adapter,'artifact_store',side_effect=AssertionError('must not load helper')):
                with self.assertRaisesRegex(adapter.ExecFailure,'NAMESPACE_EXEC_DEADLINE'):
                    adapter.verified_executable(alias,pin,time.monotonic()-1)

    def test_deadline_expires_during_real_shared_object_hash_and_closes_fd(self):
        spec=importlib.util.spec_from_file_location('deadline_store',ROOT/'scripts/cec_artifacts.py')
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);source=root/'cargo';source.write_bytes(b'\x7fELF'+b'p'*(2*1024**2));source.chmod(0o700)
            store=helper.Store(root/'store',free_margin=0);pin=store.import_file(source);alias=root/'image';store.materialize(pin,alias)
            before=set(os.listdir('/proc/self/fd'))
            with mock.patch.dict(os.environ,{'CEC_ARTIFACT_STORE':str(store.root)}), \
                    mock.patch.object(adapter.time,'monotonic',side_effect=[0,0,0,11]):
                with self.assertRaisesRegex(Exception,'EXECUTABLE_DEADLINE'):
                    adapter.verified_executable(alias,pin,10)
            self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def test_frozen_single_link_source_sibling_authenticates_shared_executable(self):
        import shutil
        spec=importlib.util.spec_from_file_location('capture_store',ROOT/'scripts/cec_artifacts.py')
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);capture=root/'evidence'/'source';capture.mkdir(parents=True,mode=0o700)
            for leaf in ('cec-net-exec.py','cec_artifacts.py'):
                shutil.copyfile(ROOT/'scripts'/leaf,capture/leaf);(capture/leaf).chmod(0o500)
                self.assertEqual((capture/leaf).stat().st_nlink,1)
            spec=importlib.util.spec_from_file_location('retained_capture_exec',capture/'cec-net-exec.py')
            captured=importlib.util.module_from_spec(spec);spec.loader.exec_module(captured)
            source=root/'cargo';source.write_bytes(b'\x7fELFpublic frozen capture image');source.chmod(0o700)
            store=helper.Store(root/'store',free_margin=0);pin=store.import_file(source);alias=root/'image';store.materialize(pin,alias)
            with mock.patch.dict(os.environ,{'CEC_ARTIFACT_STORE':str(store.root)}):
                fd,_=captured.verified_executable(alias,pin,time.monotonic()+5)
                try:self.assertTrue(os.path.samestat(os.fstat(fd),store.verify(pin).stat()))
                finally:os.close(fd)
            self.assertEqual((capture/'cec_artifacts.py').stat().st_nlink,1)


if __name__ == '__main__':
    unittest.main()
