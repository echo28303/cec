"""S08 finite admission and source-selection seams; no identities or network."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('w03_s08', Path(__file__).with_name('wallet-w03-s08.py'))
s08 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s08)


class S08Bounds(unittest.TestCase):
    def test_one_closed_root_and_no_second_attempt(self):
        self.assertEqual(s08.preflight(s08.ROOTS[0])['live_seconds'], 7200)
        for root in (s08.PARENT / 'r2', s08.PARENT.parent / 'w03-s07/r1', Path('/tmp/w03-s08/r1')):
            with self.subTest(root=root), self.assertRaises(RuntimeError):
                s08.preflight(root)
        lab = s08.base.module('w03_s08_test_lab', s08.C / 'scripts/cec-lab')
        self.assertTrue(lab.dpos_s06_run_path(s08.ROOTS[0] / 'native'))
        self.assertFalse(lab.dpos_s06_run_path(s08.PARENT / 'r2/native'))

    def test_expiry_and_boot_change_never_renew_parent(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(s08, 'PARENT', Path(directory)):
            with self.assertRaises(RuntimeError):
                s08.original_deadline(now=10**9, boot='boot')
            first = s08.original_deadline(create=True, now=10**9, boot='boot')
            path = Path(directory) / 'live-deadline.json'
            original = path.read_bytes()
            for now, boot in ((7201 * 10**9, 'boot'), (2 * 10**9, 'other'), (0, 'boot')):
                with self.subTest(now=now, boot=boot), self.assertRaises(RuntimeError):
                    s08.original_deadline(create=True, now=now, boot=boot)
            self.assertEqual(s08.original_deadline(now=7202 * 10**9, boot='boot', require_live=False), first)
            self.assertEqual(path.read_bytes(), original)

    def test_cleanup_reserve_refuses_even_with_unexpired_parent(self):
        end = 10000 * 10**9
        with patch.object(s08, 'original_deadline', return_value={'deadline_monotonic_ns': end}):
            with patch.object(s08.time, 'monotonic_ns', return_value=end - 601 * 10**9):
                self.assertEqual(s08.admission_deadline(), end - 600 * 10**9)
            with patch.object(s08.time, 'monotonic_ns', return_value=end - 600 * 10**9):
                with self.assertRaisesRegex(RuntimeError, 'CLEANUP_RESERVE'):
                    s08.admission_deadline()

    def test_exact_clock_and_fee_plan(self):
        plan = dict(schema='cec-dpos-s06-reviewed-plan-v2',
                    clock=dict(trust_seconds=3000, evidence_seconds=3600, unbonding_seconds=4200),
                    checkpoint_interval_ms=12000, maximum_height=4096, controller_seconds=7200,
                    offered_fee_atoms=1, resource_policy={}, optional_selection={},
                    history_address='127.0.0.1:40043', work_budget_seconds=3000)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'plan.json'
            s08.save(path, plan)
            self.assertEqual(s08.check_plan(path), plan)
            for field, value in (('work_budget_seconds', 3001), ('offered_fee_atoms', 2),
                                 ('clock', dict(trust_seconds=1500, evidence_seconds=1800, unbonding_seconds=2100)),
                                 ('controller_seconds', 10800), ('checkpoint_interval_ms', 1000)):
                changed = Path(directory) / (field + '.json')
                s08.save(changed, {**plan, field: value})
                with self.subTest(field=field), self.assertRaises(RuntimeError):
                    s08.check_plan(changed)

    def test_forecast_uses_original_remaining_budget_and_preserves_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'captures').mkdir()
            with patch.object(s08, 'original_deadline', return_value={'deadline_monotonic_ns': 10000 * 10**9}):
                with patch.object(s08.time, 'monotonic_ns', return_value=5000 * 10**9):
                    s08.forecast(root, 'payment', 1800)
                with patch.object(s08.time, 'monotonic_ns', return_value=7600 * 10**9):
                    with self.assertRaisesRegex(RuntimeError, 'REMAINING_ORIGINAL_BUDGET'):
                        s08.forecast(root, 'payment', 1800)
            rows = [s08.read(path) for path in root.glob('forecast-*.json')]
            self.assertEqual(sorted(row['admitted'] for row in rows), [False, True])

    def test_zero_test_profile_result_is_not_evidence(self):
        class Result:
            returncode, stdout, stderr = 0, b'running 0 tests\n0 passed; 0 failed\n', b''
        with tempfile.TemporaryDirectory() as directory, patch.object(s08.subprocess, 'run', return_value=Result()):
            with self.assertRaisesRegex(RuntimeError, 'NONZERO'):
                s08.compiled_preflight(Path('/not-executed'), Path(directory) / 'proof')
            self.assertFalse((Path(directory) / 'proof/preflight.json').exists())


if __name__ == '__main__':
    unittest.main()
