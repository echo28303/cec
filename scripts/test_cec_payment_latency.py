#!/usr/bin/env python3
"""Offline checks for censored/ambiguous latency evidence; no native execution."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('latency', Path(__file__).with_name('cec-bench-payment-latency.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Evidence(unittest.TestCase):
    def test_missing_samples_are_not_zero_or_replaced(self):
        summary = m.stats([4, None, 8], 30)
        self.assertEqual((summary['n'], summary['missing'], summary['min_ns'], summary['mean_ns']), (2, 28, 4, 6))
        self.assertIsNone(m.stats([None])['median_ns'])
        self.assertIsNone(m.duration(9, 8))

    def test_overlap_is_unavailable_but_later_check_survives(self):
        rows = [dict(stage='COLD_VERIFICATION', monotonic_ns=i, outcome=state)
                for i, state in enumerate(['STARTED','STARTED','SUCCESS','SUCCESS','STARTED','SUCCESS'])]
        spans, missing = m.paired_spans(rows, 'COLD_VERIFICATION')
        self.assertEqual(spans, [dict(duration_ns=1, outcome='SUCCESS')])
        self.assertEqual(missing, 2)

    def test_error_and_incomplete_checks_retained(self):
        rows = [dict(stage='VERIFICATION', monotonic_ns=i, outcome=state)
                for i, state in enumerate(['STARTED','ERROR','STARTED'])]
        spans, missing = m.paired_spans(rows, 'VERIFICATION')
        self.assertEqual(spans, [dict(duration_ns=1, outcome='ERROR')])
        self.assertEqual(missing, 1)

    def test_worker_exec_identity_is_narrow(self):
        import sys
        base = Path('/synthetic/private-run')
        worker = [sys.executable, '-B', str(Path(m.__file__).resolve()), '--worker', str(base)]
        record = dict(argv=['unshare','--user','--map-current-user','--keep-caps','--net', *worker],
                      executable='/usr/bin/unshare')
        exe = str(Path(sys.executable).resolve())
        self.assertTrue(m.command_identity_matches(record, worker, exe, base))
        self.assertFalse(m.command_identity_matches(record, [*worker[:-1], '/different-run'], exe, base))
        self.assertFalse(m.command_identity_matches(record, worker, '/different-python', base))


if __name__ == '__main__':
    unittest.main()
