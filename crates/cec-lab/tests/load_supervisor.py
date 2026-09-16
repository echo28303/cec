"""Bounded supervisor input/integrity checks, not network acceptance tests."""
import copy
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('cec_load_supervisor_test', ROOT / 'scripts/cec-bench-load.py')
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)
common = load.lifecycle()


def workload():
    return {'schema': 'cec-closed-loop-workload-v0', 'actions': [
        {'sample': 'warmup' if i == 0 else 'measured', 'sender': f'source{i}',
         'recipient': f'recipient{i}', 'amount': 40, 'depends_on': None}
        for i in range(13)]}


class LoadSupervisorTests(unittest.TestCase):
    def test_selected_independent_population_is_valid(self):
        value = workload()
        original = copy.deepcopy(value)
        load.validate_workload(common, value)
        self.assertEqual(value, original)
        self.assertEqual(common.MAX_SECONDS, 1000)

    def test_shared_wallet_and_dependent_inputs_reject_before_preparation(self):
        cases = []
        value = workload()
        value['actions'][12]['sender'] = value['actions'][0]['recipient']
        cases.append((value, 'DISTINCT_PRIVATE_WALLETS_REQUIRED'))
        value = workload()
        value['actions'][1]['depends_on'] = 0
        cases.append((value, 'INDEPENDENT_WORKLOAD_REQUIRED'))
        for value, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(common.Failure, code):
                load.validate_workload(common, value)

    def test_bounds_reject_without_echoing_private_shaped_fields(self):
        public_canary = 'PUBLIC_SYNTHETIC_AMOUNT_ADDRESS_CANARY'
        cases = []
        for amount in [True, 0, -1, 2**63, public_canary]:
            value = workload()
            value['actions'][1]['amount'] = amount
            cases.append(value)
        value = workload()
        value['actions'].append(copy.deepcopy(value['actions'][1]))
        cases.append(value)
        value = workload()
        value['actions'][3]['sample'] = 'warmup'
        cases.append(value)
        value = workload()
        value['actions'][1]['unselected_private_field'] = public_canary
        cases.append(value)
        for value in cases:
            with self.assertRaises(common.Failure) as result:
                load.validate_workload(common, value)
            self.assertNotIn(public_canary, str(result.exception))
            self.assertIn(str(result.exception), ['FINITE_WORKLOAD_SHAPE', 'INDEPENDENT_WORKLOAD_REQUIRED'])

    def test_changed_lifecycle_is_refused_before_any_import_side_effect(self):
        os.umask(0o077)
        fixture = ROOT / '.local' / ('load-supervisor-integrity-' + uuid.uuid4().hex)
        fixture.mkdir(mode=0o700)
        (fixture / 'scripts').mkdir(mode=0o700)
        marker = fixture / 'UNREVIEWED_EXECUTED'
        (fixture / 'RUN-SENTINEL.json').write_text(
            '{"schema":"cec-public-synthetic-test-v1","scope":"no runtime keys"}\n')
        (fixture / 'scripts/cec-bench-closed-loop.py').write_text(
            'from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
        with patch.object(load, 'ROOT', fixture):
            with self.assertRaisesRegex(ValueError, 'REVIEWED_LIFECYCLE_CHANGED'):
                load.lifecycle()
        self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()
