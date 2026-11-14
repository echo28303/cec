"""Tiny real executable-byte checks; no retained binaries, services or databases."""
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('artifact_reuse_subject', SCRIPTS/'cec_artifacts.py')
artifacts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifacts)


def lab_subject():
    tree = ast.parse((SCRIPTS/'cec-lab').read_text())
    names = {'LabError', 'require', 'digest', 'immutable_file', 's08_execution_image',
             's08_checked_execution_image', 's08_verify_execution_image', 'validate_owner_worker_files'}
    body = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))
            and node.name in names]
    assert {node.name for node in body} == names
    run = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Run')
    init = next(node for node in run.body if isinstance(node, ast.FunctionDef) and node.name == '__init__')
    # Exercise the maintained constructor's actual binary-validation loop.
    loops = [node for node in init.body if isinstance(node, ast.For)
             and ast.unparse(node.iter) == "self.manifest['binaries'].values()"]
    assert len(loops) == 1
    wrapper = ast.parse('def manifest_binaries(self):\n    pass').body[0]
    wrapper.body = loops
    body.append(wrapper)
    namespace = dict(Path=Path, os=os, stat=stat, sys=sys, hashlib=hashlib)
    exec(compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])),
                 str(SCRIPTS/'cec-lab'), 'exec'), namespace)
    return types.SimpleNamespace(**namespace)


class ImmutableArtifactReuseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='cec-artifact-reuse-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        old = getattr(sys, '_cec_s08_checked_executables', None)
        sys._cec_s08_checked_executables = {}
        def restore():
            if old is None:del sys._cec_s08_checked_executables
            else:sys._cec_s08_checked_executables = old
        self.addCleanup(restore)
        self.store = artifacts.Store(self.root/'artifacts', free_margin=0)
        self.lab = lab_subject()
        self.data = [b'qualified-worker-bytes\n'*32, b'qualified-native-bytes\n'*24]
        self.digests = [hashlib.sha256(data).hexdigest() for data in self.data]
        for digest, data in zip(self.digests, self.data):
            path = self.store.object(digest)
            path.write_bytes(data)
            path.chmod(0o500)
        self.native = self.root/'native'
        (self.native/'bin').mkdir(parents=True)
        self.aliases = []
        for i, digest in enumerate(self.digests):
            alias = self.native/'bin'/f'frozen-{i}'
            os.link(self.store.object(digest), alias)
            self.aliases.append(alias)
        self.builds = [self.build({'provider': 0, 'current_discovery': 0, 'helper': 1}),
                       self.build({'wallet': 1, 'wallet_test': 1}),
                       self.build({'verifier': 0, 'supplemental_verifier': 0})]
        binaries = {name: dict(file=str(path.relative_to(self.native)), sha256=self.digests[i])
                    for name, i, path in [('node', 1, self.aliases[1]),
                                         ('helper', 0, self.aliases[0]),
                                         ('generator', 1, self.aliases[1])]}
        self.run = types.SimpleNamespace(path=self.native, manifest=dict(binaries=binaries), _swaps_s08=True)
        roles = {'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier', 'current_discovery', 'escrow'}
        self.binding = dict(workers={name: dict(path=str(self.aliases[0]), sha256_hex=self.digests[0],
            abi='pndr-s04-escrow-stdio-v1' if name == 'escrow' else 'fixture-stdio-v1') for name in roles})
        self.hashed = []
        real_digest = hashlib.file_digest
        def counted(stream, algorithm):
            self.hashed.append((str(stream.name), os.fstat(stream.fileno()).st_size))
            return real_digest(stream, algorithm)
        patch = mock.patch.object(hashlib, 'file_digest', counted)
        patch.start()
        self.addCleanup(patch.stop)

    def build(self, roles):
        value = dict(schema='cec-artifact-build-v1', roles={role: dict(sha256=self.digests[i],
            bytes=len(self.data[i])) for role, i in roles.items()}, provenance=dict(context='tiny-isolated'))
        raw = artifacts.encoded(value)
        digest = hashlib.sha256(raw).hexdigest()
        (self.store.root/'builds'/f'{digest}.json').write_bytes(raw)
        return digest

    def check_lab(self):
        self.lab.manifest_binaries(self.run)
        self.lab.validate_owner_worker_files(self.binding, swaps_s08=True)

    def test_three_builds_aliases_manifest_and_worker_checks_read_each_inode_once(self):
        for build in self.builds:self.store.select(build)
        self.check_lab()
        self.check_lab()
        for build in self.builds:self.store.select(build)
        self.assertEqual(len(self.hashed), 2)
        self.assertEqual(sum(size for _, size in self.hashed), sum(map(len, self.data)))

    def test_lab_first_receipts_are_reused_by_store_without_dropping_build_checks(self):
        self.check_lab()
        for build in self.builds:self.store.select(build)
        self.assertEqual(len(self.hashed), 2)
        path = self.store.root/'builds'/f'{self.builds[0]}.json'
        value = json.loads(path.read_bytes());value['provenance']['context'] = 'crossed'
        path.write_bytes(artifacts.encoded(value))
        with self.assertRaisesRegex(artifacts.Refused, 'BUILD_MANIFEST_CORRUPT'):
            self.store.select(self.builds[0])
        self.assertEqual(len(self.hashed), 2)

    def test_equal_bytes_in_a_different_inode_still_require_their_own_read(self):
        self.store.verify(self.digests[0])
        copy = self.root/'separate-copy'
        copy.write_bytes(self.data[0]);copy.chmod(0o500)
        self.lab.s08_verify_execution_image(copy, self.digests[0])
        self.assertEqual(len(self.hashed), 2)
        self.assertEqual(sum(size for _, size in self.hashed), 2*len(self.data[0]))

    def test_changed_bytes_with_restored_mtime_are_rehashed_and_refused(self):
        path = self.store.verify(self.digests[0]);old = path.stat()
        path.chmod(0o700);path.write_bytes(b'X'+self.data[0][1:])
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns));path.chmod(0o500)
        with self.assertRaisesRegex(artifacts.Refused, 'EXECUTABLE_HASH_MISMATCH'):
            self.store.verify(self.digests[0])
        self.assertEqual(len(self.hashed), 2)
        with self.assertRaisesRegex(self.lab.LabError, 'S08_EXECUTION_IMAGE_CHANGED'):
            self.lab.s08_verify_execution_image(path, self.digests[0])

    def test_wrong_digest_same_inode_size_deadline_and_writable_metadata_refuse(self):
        path = self.store.verify(self.digests[0])
        crossed = 'a'*64
        os.link(path, self.store.object(crossed))
        with self.assertRaisesRegex(artifacts.Refused, 'EXECUTABLE_HASH_MISMATCH'):
            self.store.verify(crossed)
        with self.assertRaisesRegex(artifacts.Refused, 'OBJECT_LENGTH'):
            self.store.verify(self.digests[0], len(self.data[0])+1)
        with self.assertRaisesRegex(artifacts.Refused, 'EXECUTABLE_DEADLINE'):
            self.store.verify(self.digests[0], deadline=time.monotonic()-1)
        path.chmod(0o700)
        with self.assertRaisesRegex(artifacts.Refused, 'READONLY_EXECUTABLE_REQUIRED'):
            self.store.verify(self.digests[0])

    def test_replaced_file_is_revalidated_and_symlinks_are_never_cached(self):
        path = self.store.verify(self.digests[0])
        path.unlink();path.write_bytes(self.data[0]);path.chmod(0o500)
        self.store.verify(self.digests[0])
        self.assertEqual(len(self.hashed), 2)
        path.unlink();path.symlink_to(self.aliases[0])
        with self.assertRaisesRegex(artifacts.Refused, 'SYMLINK_OR_NONCANONICAL_PATH'):
            self.store.verify(self.digests[0])


if __name__ == '__main__':unittest.main()
