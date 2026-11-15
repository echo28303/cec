"""Controller evidence regression; no native/Core/provider services."""
import importlib.util
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import time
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


class ContinuationBindings(unittest.TestCase):
    def test_correction_binds_original_and_refuses_role_source_or_exposure_changes(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-continuation-') as name:
            directory = Path(name)
            source = directory / 'source'; source.mkdir()
            root = directory / 'r1'; root.mkdir()
            folder = root / 'continuations'; folder.mkdir()
            (source / 'scripts').mkdir(); (source / 'crates').mkdir()
            (source / 'scripts/swaps-s18.py').write_bytes(b'corrected controller')
            stable = source / 'crates/unchanged.rs'; stable.write_bytes(b'unchanged role')
            row = lambda raw: dict(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
            old = {'scripts/swaps-s18.py': row(b'old controller'),
                   'crates/unchanged.rs': row(stable.read_bytes())}
            parent = dict(boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                work_deadline_monotonic_ns=time.monotonic_ns() + 600_000_000_000,
                source=dict(source_files=old, cargo_locks={}))
            (root / 'controller-parent.json').write_text(json.dumps(parent))
            digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
            (folder / 'authorization.json').write_text(json.dumps(dict(maximum_continuations=5,
                root=str(root), parent_sha256=digest(root / 'controller-parent.json'))))
            (root / 'cleanup.json').write_text(json.dumps(dict(native_stop_complete=True, owner_stop_errors=[])))
            selected = dict(schema='cec-swaps-s18-controller-continuation-v1', root=str(root), sequence=1,
                stage='native-start-only', parent_sha256=digest(root / 'controller-parent.json'),
                authorization_sha256=digest(folder / 'authorization.json'),
                retained={'controller-parent.json':digest(root / 'controller-parent.json')},
                previous_cleanup='cleanup.json', corrected_source=dict(source_head='a'*40,
                    source_tree='b'*40, support_head='c'*40,
                    patch_sha256=hashlib.sha256(b'patch').hexdigest(), source_files={
                        **old,'scripts/swaps-s18.py':row((source / 'scripts/swaps-s18.py').read_bytes())}))
            path = folder / 'selection.json'; path.write_text(json.dumps(selected))
            def git(argv, cwd=None, **options):
                value = (b'patch' if argv[1] == 'diff' else
                    (('b'*40 if argv[-1] == 'HEAD^{tree}' else 'a'*40) if cwd == source else 'c'*40) + '\n')
                return value if options.get('text') else value.encode() if isinstance(value, str) else value
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'C', source), \
                    patch.object(controller.subprocess, 'check_output', side_effect=git), \
                    patch.object(controller, 'continuation_artifact'):
                self.assertEqual(controller.continuation_binding(path, digest(path)), selected)
                for sequence in (True, 1.1, 0, 6):
                    with self.subTest(sequence=sequence):
                        changed = {**selected, 'sequence': sequence}
                        path.write_text(json.dumps(changed))
                        with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_CONTINUATION_AUTHORITY'):
                            controller.continuation_binding(path, digest(path))
                path.write_text(json.dumps(selected))
                (folder / 'use-0001.json').write_bytes(b'consumed')
                with self.assertRaisesRegex(RuntimeError, 'NEXT_UNUSED_CONTINUATION_ONLY'):
                    controller.continuation_binding(path, digest(path))
                path.write_text(json.dumps({**selected, 'sequence': 2}))
                with self.assertRaisesRegex(RuntimeError, 'IMMEDIATE_PREVIOUS_CLEANUP'):
                    controller.continuation_binding(path, digest(path))
                path.write_text(json.dumps(selected))
                for sequence in range(2, 6):
                    (folder / f'use-{sequence:04}.json').write_bytes(b'consumed')
                with self.assertRaisesRegex(RuntimeError, 'NEXT_UNUSED_CONTINUATION_ONLY'):
                    controller.continuation_binding(path, digest(path))
                self.assertEqual(controller.continuation_binding(path, digest(path), admission=False), selected)
                for marker in folder.glob('use-*.json'):
                    marker.unlink()
                stable.write_bytes(b'changed role')
                with self.assertRaisesRegex(RuntimeError, 'BOUND_CONTROLLER_CHANGE'):
                    controller.continuation_binding(path, digest(path))
                stable.write_bytes(b'unchanged role')
                (root / 'held-fund.json').write_bytes(b'original financial exposure')
                with self.assertRaisesRegex(RuntimeError, 'NO_FINANCIAL_REPLACEMENT'):
                    controller.continuation_binding(path, digest(path))
                self.assertEqual(controller.continuation_binding(path, digest(path), admission=False), selected)

    def test_consumed_slots_cannot_have_gaps_or_fractional_names(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-slots-') as name:
            folder = Path(name)
            for marker in ('use-0002.json', 'use-01.1.json'):
                path = folder / marker
                path.write_bytes(b'consumed')
                with self.subTest(marker=marker), self.assertRaisesRegex(RuntimeError, 'FIVE_CONTINUATIONS_ONLY'):
                    controller.continuation_uses(folder)
                path.unlink()

    def test_empty_s18_mountpoints_do_not_create_funding_custody(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-clock-') as name:
            root = Path(name)
            for leaf in ('p', 'q', 'r', 'validator3', 'service-inputs', 'public-contacts'):
                (root / leaf).mkdir(mode=0o700)
            with patch.object(controller.base, 'SWAPS_S18_ROOTS', (root,)):
                controller.base.require_pre_provider_enrollment(root)
                (root / 'q/retained').write_bytes(b'provider state')
                with self.assertRaisesRegex(RuntimeError, 'MOUNTPOINT_NOT_EMPTY'):
                    controller.base.require_pre_provider_enrollment(root)


if __name__ == '__main__':
    unittest.main()
