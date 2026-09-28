"""Public real-source bootstrap joins; no native processes or private inputs."""
import importlib.util
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class PinnedBootstrap(unittest.TestCase):
    def test_preparer_loads_current_initializer_through_actual_source_guards(self):
        preparer = module('w07_actual_preparer', 'scripts/cec-namespace-benchmark-prepare.py')
        controller = ROOT / 'scripts/ironwood-concurrent-namespace.py'
        reads = preparer.Reads()
        self.addCleanup(reads.close)
        coordinator, contract = preparer.load_runtime(reads, {
            'controller_sha256': hashlib.sha256(controller.read_bytes()).hexdigest()})
        self.assertEqual(contract.kind, 'concurrent')
        lab = coordinator.S.mod('lab')
        self.assertEqual(lab.__file__, str(ROOT / 'scripts/cec-lab'))
        actual = hashlib.sha256((ROOT / 'scripts/cec-lab').read_bytes()).hexdigest()
        self.assertEqual(coordinator.B.LAB_SHA, actual)
        self.assertEqual(coordinator.S.PINS['cec-lab'], actual)
        reads.recheck()
        # A stale pin must still fail the real loader before source execution.
        with patch.dict(coordinator.S.PINS, {'cec-lab': '0' * 64}):
            with self.assertRaisesRegex(coordinator.S.Failure, 'REVIEWED_SOURCE_CHANGED'):
                coordinator.S.load_modules(ROOT / 'scripts')

    def test_coordinator_accepts_complete_real_concurrent_source_contract(self):
        coordinator = module('w07_real_coordinator', 'scripts/ironwood-concurrent-namespace.py')
        contract = coordinator.bootstrap()
        self.assertEqual(contract.kind, 'concurrent')
        self.assertEqual(set(contract.extra_sources), set(coordinator.PINS) | {coordinator.SELF.name})
        adapter = 'cec-benchmark-outage.py'
        self.assertEqual(contract.extra_sources[adapter], coordinator.PINS[adapter])
        loaded_adapter = coordinator.load(adapter, coordinator.PINS[adapter])
        self.assertEqual(loaded_adapter.VICTIMS, ('v003-engine', 'v003-node'))

    def test_exporter_and_coordinator_pin_same_actual_supervisor(self):
        coordinator = module('w07_export_coordinator', 'scripts/ironwood-concurrent-namespace.py')
        exporter = module('w07_real_exporter', 'scripts/cec-concurrent-export.py')
        self.assertEqual(exporter.PINS['supervisor'],
                         ('scripts/cec-bench-concurrent.py', coordinator.PINS['cec-bench-concurrent.py']))
        self.assertEqual(len(exporter.MODULES), len(exporter.PINS))
        self.assertEqual(exporter.S.__file__, str(ROOT / 'scripts/cec-bench-concurrent.py'))


if __name__ == '__main__':
    unittest.main()
