"""Controller evidence regression; no native/Core/provider services."""
import importlib.util
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('s18_controller',
    Path(__file__).with_name('swaps-s18.py'))
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)


class TimingEvents(unittest.TestCase):
    def test_successive_and_failed_phases_preserve_prior_evidence(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-timing-') as name:
            root = Path(name)
            original = b'original stopped-run timing evidence'
            (root / 'phase-timings.json').write_bytes(original)
            journey = controller.Journey.__new__(controller.Journey)
            journey.timings = []
            with patch.object(controller, 'ROOT', root):
                self.assertEqual(journey.timed('first', lambda: 7), 7)
                self.assertEqual(journey.timed('second', lambda: 8), 8)
                def failure():
                    raise ValueError('original phase failure')
                with self.assertRaisesRegex(ValueError, 'original phase failure'):
                    journey.timed('failed', failure)
            events = [json.loads(row) for row in (root / 'phase-timings.jsonl').read_bytes().splitlines()]
            self.assertEqual([(r['name'], r['result']) for r in events],
                [('first', 'PASS'), ('second', 'PASS'), ('failed', 'FAIL')])
            self.assertEqual(events, journey.timings)
            self.assertTrue(all(r['ended_monotonic_ns'] >= r['started_monotonic_ns'] for r in events))
            self.assertEqual((root / 'phase-timings.json').read_bytes(), original)
            self.assertEqual(stat.S_IMODE((root / 'phase-timings.jsonl').stat().st_mode), 0o600)

    def test_symlink_cannot_redirect_timing_appends(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-timing-') as name:
            root = Path(name)
            target = root / 'retained'
            target.write_bytes(b'unchanged')
            (root / 'phase-timings.jsonl').symlink_to(target)
            journey = controller.Journey.__new__(controller.Journey)
            journey.timings = []
            with patch.object(controller, 'ROOT', root), self.assertRaises(OSError):
                journey.timed('refuse-alias', lambda: None)
            self.assertEqual(target.read_bytes(), b'unchanged')


if __name__ == '__main__':
    unittest.main()
