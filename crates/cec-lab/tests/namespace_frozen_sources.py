"""Load actual reviewed helpers from a frozen sibling directory.

Public source files only. No native process, network, keys or run data. The
canonical data repository deliberately has unusable helper copies, so success
cannot come from silently using its mutable scripts during a frozen run.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
NAMES = ('cec-bench-concurrent.py', 'cec-bench-storage.py', 'cec-bench-network.py',
         'cec-net-routing.py', 'cec-storage-metrics.py',
         'cec-native-storage-metrics.py', 'cec-ram-only.py')


def module(path):
    spec = importlib.util.spec_from_file_location('cec_public_frozen_source', path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class FrozenSources(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='frozen-source-public-', dir=ROOT / '.local')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.source = self.base / 'retained/source'
        self.data = self.base / 'canonical-data'
        self.source.mkdir(parents=True, mode=0o700)
        (self.data / 'scripts').mkdir(parents=True, mode=0o700)
        for name in NAMES:
            (self.source / name).write_bytes((ROOT / 'scripts' / name).read_bytes())
            (self.data / 'scripts' / name).write_text("raise RuntimeError('MUTABLE_CHECKOUT_USED')\n")
        with patch.dict(os.environ, {'CEC_LAB_REPOSITORY': str(self.data)}):
            self.supervisor = module(self.source / NAMES[0])
        self.storage = self.supervisor.load_storage_sampler()
        self.network = self.supervisor.load_network_accounting()

    def test_distinct_data_root_and_frozen_sibling_dependencies(self):
        self.assertEqual(self.supervisor.ROOT, self.data)
        self.assertEqual(self.supervisor.SOURCE_DIRECTORY, self.source)
        self.assertEqual(Path(self.storage.__file__), self.source / 'cec-bench-storage.py')
        self.assertEqual(Path(self.supervisor.load_ram_only().__file__), self.source / 'cec-ram-only.py')
        network = self.network
        self.assertEqual(Path(network.__file__), self.source / 'cec-bench-network.py')
        self.assertEqual(network.ROUTING_PATH, self.source / 'cec-net-routing.py')
        self.assertEqual(Path(network._routing().__file__), network.ROUTING_PATH)
        for loader, name in ((self.storage.load_projection, 'cec-storage-metrics.py'),
                             (self.storage.load_native_projection, 'cec-native-storage-metrics.py')):
            self.assertEqual(Path(loader().__file__), self.source / name)

    def targets(self):
        network = self.network
        return ((self.supervisor.load_ram_only, 'cec-ram-only.py'),
                (self.supervisor.load_storage_sampler, 'cec-bench-storage.py'),
                (self.supervisor.load_network_accounting, 'cec-bench-network.py'),
                (self.storage.load_projection, 'cec-storage-metrics.py'),
                (self.storage.load_native_projection, 'cec-native-storage-metrics.py'),
                (network._routing, 'cec-net-routing.py'))

    def test_missing_frozen_dependency_never_uses_checkout_copy(self):
        for loader, name in self.targets():
            with self.subTest(name=name):
                path = self.source / name
                raw = path.read_bytes()
                path.unlink()
                try:
                    with self.assertRaises(FileNotFoundError):
                        loader()
                finally:
                    path.write_bytes(raw)

    def test_modified_frozen_dependency_is_rejected_before_execution(self):
        for loader, name in self.targets():
            with self.subTest(name=name):
                path = self.source / name
                raw = path.read_bytes()
                path.write_bytes(raw + b'\n# Unreviewed public fixture change.\n')
                try:
                    with self.assertRaises((self.supervisor.Failure, self.storage.Invalid,
                                            self.network.NetworkFailure)) as caught:
                        loader()
                    self.assertNotIsInstance(caught.exception, RuntimeError)
                    self.assertRegex(str(caught.exception), 'CHANGED|HASH|ROUTING')
                finally:
                    path.write_bytes(raw)

    def test_symlinked_frozen_dependency_is_rejected(self):
        for loader, name in self.targets():
            with self.subTest(name=name):
                path = self.source / name
                raw = path.read_bytes()
                path.unlink()
                path.symlink_to(ROOT / 'scripts' / name)
                try:
                    with self.assertRaises(OSError):
                        loader()
                finally:
                    path.unlink()
                    path.write_bytes(raw)

    def test_projection_compiles_the_same_authenticated_bytes_after_replacement(self):
        for loader, name in ((self.storage.load_projection, 'cec-storage-metrics.py'),
                             (self.storage.load_native_projection, 'cec-native-storage-metrics.py')):
            with self.subTest(name=name):
                path = self.source / name
                raw = path.read_bytes()
                reader = self.storage.owned_file
                def replace_after_read(source, maximum):
                    held = reader(source, maximum)
                    replacement = self.source / 'replacement.py'
                    replacement.write_text("raise RuntimeError('REOPENED_SOURCE')\n")
                    replacement.replace(source)
                    return held
                try:
                    with patch.object(self.storage, 'owned_file', replace_after_read):
                        self.assertEqual(Path(loader().__file__), path)
                    self.assertNotEqual(hashlib.sha256(path.read_bytes()).digest(), hashlib.sha256(raw).digest())
                finally:
                    path.write_bytes(raw)


if __name__ == '__main__':
    unittest.main(verbosity=2)
