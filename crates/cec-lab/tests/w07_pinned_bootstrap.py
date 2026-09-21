"""Public real-source bootstrap joins; no native processes or private inputs."""
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class PinnedBootstrap(unittest.TestCase):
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
