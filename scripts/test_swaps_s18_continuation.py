"""Bounded renewal fixtures only; no services, signing state or original r1 reads."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('s18_continuation',
    Path(__file__).with_name('swaps_s18_continuation.py'))
renewal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renewal)


class Renewal(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='cec-s18-renewal-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'r1'
        self.root.mkdir(mode=0o700)
        self.folder = self.root / 'continuations'
        self.folder.mkdir(mode=0o700)
        self.root_patch = patch.object(renewal, 'ROOT', self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.now = 100_000_000_000
        self.time_patch = patch.object(renewal.time, 'monotonic_ns', side_effect=lambda: self.now)
        self.time_patch.start()
        self.addCleanup(self.time_patch.stop)
        self.parent = dict(schema='cec-swaps-s18-parent-v1', started_monotonic_ns=1,
            deadline_monotonic_ns=1 + renewal.BUDGET_NS,
            work_deadline_monotonic_ns=1 + renewal.BUDGET_NS - renewal.CLEANUP_NS,
            budget_seconds=28800, cleanup_reserve_seconds=1800)
        self.put(self.root / 'controller-parent.json', self.parent)
        self.old = dict(schema='cec-swaps-s18-owner-continuation-authorization-v1',
            root=str(self.root), parent_sha256=self.sha(self.root / 'controller-parent.json'),
            maximum_continuations=5, authority='Original owner message retained verbatim')
        self.put(self.folder / 'authorization.json', self.old)
        for n in range(1, 6):
            self.use(n)
        self.put(self.root / 'cleanup-continuation-05.json',
                 dict(native_stop_complete=True, owner_stop_errors=[]))

    @staticmethod
    def put(path, value):
        path.write_bytes(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
        path.chmod(0o600)

    @staticmethod
    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def use(self, sequence, selection=None):
        self.put(self.folder / f'use-{sequence:04}.json', dict(
            schema='cec-swaps-s18-continuation-use-v1', sequence=sequence,
            selection_sha256=self.sha(selection) if selection else '11' * 32,
            parent_sha256=self.sha(self.root / 'controller-parent.json'),
            selection=str(selection) if selection else str(self.folder / 'placeholder.json')))

    def select(self, sequence, **fields):
        path = self.folder / f'selection-{sequence}.json'
        self.put(path, dict(schema='cec-swaps-s18-controller-continuation-v1', root=str(self.root),
            sequence=sequence, parent_sha256=self.sha(self.root / 'controller-parent.json'),
            authorization_sha256=self.sha(self.folder / ('authorization.json' if sequence <= 5
                                                        else 'authorization-0002.json' if sequence <= 10
                                                        else 'authorization-0003.json')), **fields))
        return path

    def test_explicit_grant_six_ten_and_eleven_refusal(self):
        old = (self.folder / 'authorization.json').read_bytes()
        prefix = {p.name: p.read_bytes() for p in self.folder.glob('use-*.json')}
        grant = renewal.record_authorization(self.root)
        self.assertEqual(grant['authority_messages'],
            ['I authorize 5 more continuations.', 'Start a new deadline.'])
        self.assertEqual(grant, renewal.authorization(self.root, 6))
        self.assertEqual(grant, renewal.authorization(self.root, 10))
        self.assertEqual(renewal.authorization(self.root, 5), self.old)
        with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_TEN_USES_REQUIRED'):
            renewal.authorization(self.root, 11)
        with self.assertRaises(FileExistsError):
            renewal.record_authorization(self.root)
        self.assertEqual((self.folder / 'authorization.json').read_bytes(), old)
        self.assertEqual({p.name: p.read_bytes() for p in self.folder.glob('use-*.json')}, prefix)

    def test_original_slots_keep_the_original_parent_projection(self):
        selection = self.select(5)
        self.now = self.parent['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.window(self.root, selection), self.parent)
        with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_WINDOW_IMMUTABLE'):
            renewal.window(self.root, selection, activate=True)
        self.assertFalse((self.folder / 'window-0002.json').exists())

    def test_no_implicit_grant_and_fractional_or_boolean_refusal(self):
        with self.assertRaises(FileNotFoundError):
            renewal.authorization(self.root, 6)
        for value in (False, True, 1.5, 6.0, 0, 21):
            with self.subTest(sequence=value), self.assertRaisesRegex(RuntimeError, 'SEQUENCE'):
                renewal.authorization(self.root, value)
        self.assertEqual(len(renewal.uses(self.root)), 5)
        self.use(6)
        with self.assertRaisesRegex(RuntimeError, 'WITHOUT_RENEWAL'):
            renewal.uses(self.root)

    def test_gaps_wrong_marker_and_exhaustion(self):
        renewal.record_authorization(self.root)
        sixth = self.folder / 'use-0006.json'
        self.use(7)
        with self.assertRaisesRegex(RuntimeError, 'CONTIGUOUS_USES'):
            renewal.uses(self.root)
        (self.folder / 'use-0007.json').unlink()
        for n in range(6, 11):
            self.use(n)
        self.assertEqual(len(renewal.uses(self.root)), 10)
        wrong = json.loads(sixth.read_bytes()); wrong['sequence'] = 6.5
        self.put(sixth, wrong)
        with self.assertRaisesRegex(RuntimeError, 'BOUND_USE'):
            renewal.uses(self.root)
        self.use(6)
        self.use(11)
        with self.assertRaisesRegex(RuntimeError, 'WITHOUT_THIRD_AUTHORIZATION'):
            renewal.uses(self.root)

    def test_previous_authorization_cleanup_parent_and_prefix_are_bound(self):
        renewal.record_authorization(self.root)
        for path in (self.folder / 'authorization.json', self.root / 'cleanup-continuation-05.json',
                     self.root / 'controller-parent.json', self.folder / 'use-0003.json'):
            original = path.read_bytes()
            changed = json.loads(original); changed['changed'] = True
            self.put(path, changed)
            with self.subTest(path=path.name), self.assertRaisesRegex(RuntimeError, 'AUTHORIZATION'):
                renewal.authorization(self.root, 6)
            path.write_bytes(original)
        path = self.folder / 'authorization-0002.json'
        changed = json.loads(path.read_bytes()); changed['parent_sha256'] = '22' * 32
        self.put(path, changed)
        with self.assertRaisesRegex(RuntimeError, 'BOUND_AUTHORIZATION'):
            renewal.authorization(self.root, 6)

    def test_window_activates_once_after_use_six_and_later_slots_reuse(self):
        renewal.record_authorization(self.root)
        selection = self.select(6)
        self.assertIsNone(renewal.window(self.root, selection))
        self.assertFalse((self.folder / 'window-0002.json').exists())
        with self.assertRaisesRegex(RuntimeError, 'START_ONLY_AT_SIX'):
            renewal.window(self.root, selection, activate=True)
        self.use(6, selection)
        with self.assertRaisesRegex(RuntimeError, 'MISSING_STARTED_WINDOW'):
            renewal.window(self.root, selection)
        window = renewal.window(self.root, selection, activate=True)
        path = self.folder / 'window-0002.json'
        original = path.read_bytes()
        self.assertEqual(set(window), renewal.WINDOW_FIELDS)
        self.assertEqual(window['deadline_monotonic_ns'], self.now + renewal.BUDGET_NS)
        self.assertEqual(window['work_deadline_monotonic_ns'], self.now + renewal.BUDGET_NS - renewal.CLEANUP_NS)
        self.now += 999 * 10**9
        self.assertEqual(renewal.window(self.root, selection, activate=True), window)
        for n in range(7, 11):
            later = self.select(n)
            self.assertEqual(renewal.window(self.root, later), window)
            self.use(n, later)
        self.assertEqual(path.read_bytes(), original)

    def test_crossed_selection_and_missing_later_window_refuse(self):
        renewal.record_authorization(self.root)
        sixth = self.select(6)
        with self.assertRaisesRegex(RuntimeError, 'MISSING_STARTED_WINDOW'):
            renewal.window(self.root, self.select(7))
        self.use(6)
        with self.assertRaisesRegex(RuntimeError, 'FIRST_SELECTION_USE'):
            renewal.window(self.root, sixth, activate=True)
        self.use(6, sixth)
        renewal.window(self.root, sixth, activate=True)
        wrong = json.loads(sixth.read_bytes()); wrong['changed'] = True
        self.put(sixth, wrong)
        with self.assertRaisesRegex(RuntimeError, 'BOUND_WINDOW'):
            renewal.window(self.root, sixth)
        wrong['parent_sha256'] = '22' * 32
        self.put(sixth, wrong)
        with self.assertRaisesRegex(RuntimeError, 'SELECTION_BINDING'):
            renewal.window(self.root, sixth)

    def test_deadline_boundaries_allow_only_read_only_expiry_validation(self):
        renewal.record_authorization(self.root)
        selection = self.select(6); self.use(6, selection)
        window = renewal.window(self.root, selection, activate=True)
        # Controller admission is strictly now < work; validating the immutable
        # record itself remains available at and beyond both deadlines.
        for offset, can_admit in ((-1, True), (0, False), (1, False)):
            self.now = window['work_deadline_monotonic_ns'] + offset
            checked = renewal.window(self.root, selection)
            self.assertEqual(self.now < checked['work_deadline_monotonic_ns'], can_admit)
        self.now = window['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.window(self.root, selection), window)
        path = self.folder / 'window-0002.json'
        wrong = dict(window); wrong['deadline_monotonic_ns'] += 1
        self.put(path, wrong)
        with self.assertRaisesRegex(RuntimeError, 'WINDOW_DEADLINES'):
            renewal.window(self.root, selection)

    def test_private_file_aliases_are_refused(self):
        renewal.record_authorization(self.root)
        path = self.folder / 'authorization-0002.json'
        target = self.folder / 'retained.json'
        path.rename(target); path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, 'CANONICAL_FILE'):
            renewal.authorization(self.root, 6)


    def grant3(self):
        renewal.record_authorization(self.root)
        sixth = self.select(6); self.use(6, sixth)
        renewal.window(self.root, sixth, activate=True)
        for n in range(7, 11):
            selection = self.select(n); self.use(n, selection)
            self.put(self.root / f'cleanup-continuation-{n:02}.json',
                     dict(native_stop_complete=True, owner_stop_errors=[]))
        # The real grant was recorded after use9 and before use10. Preserve that
        # immutable captured prefix rather than silently rewriting it to ten.
        value = dict(schema='cec-swaps-s18-owner-renewal-v2', root=str(self.root),
            parent_sha256=self.sha(self.root / 'controller-parent.json'),
            previous_authorization_sha256=self.sha(self.folder / 'authorization-0002.json'),
            previous_cleanup_sha256=self.sha(self.root / 'cleanup-continuation-09.json'),
            used_prefix={p.name:self.sha(p) for p in sorted(self.folder.glob('use-*.json'))[:9]},
            first_sequence=11, maximum_continuations=20, additional_continuations=10,
            additional_deadline_resets=2, maximum_operational_window_sequence=4,
            budget_seconds=28800, cleanup_reserve_seconds=1800,
            current_operational_window_sha256=self.sha(self.folder / 'window-0002.json'),
            deadline_reset_used=False, recorded_monotonic_ns=self.now,
            authority_messages=renewal.AUTHORITY_MESSAGES_3)
        self.put(self.folder / 'authorization-0003.json', value)
        return value

    def complete(self, sequence, selection):
        self.use(sequence, selection)
        self.put(self.root / f'cleanup-continuation-{sequence:02}.json',
                 dict(native_stop_complete=True, owner_stop_errors=[]))

    def test_third_grant_eleven_twenty_and_unchanged_archival_inputs(self):
        grant = self.grant3()
        paths = [self.root / 'controller-parent.json', *self.folder.glob('authorization*.json'),
                 *self.folder.glob('use-*.json'), self.folder / 'window-0002.json']
        before = {p:p.read_bytes() for p in paths}
        self.assertEqual(renewal.authorization(self.root, 11), grant)
        self.assertEqual(renewal.authorization(self.root, 20), grant)
        with self.assertRaisesRegex(RuntimeError, 'SEQUENCE'):
            renewal.authorization(self.root, 21)
        for n in range(11, 21):
            fields = renewal.reset_selection(self.root, n)
            self.assertIs(fields['reset_deadline'], False)
            selected = self.select(n, **fields)
            original = renewal.window(self.root, selected)
            self.assertEqual(original['maximum_continuations'], 10)
            self.assertEqual(fields['operational_window_sha256'], self.sha(self.folder / 'window-0002.json'))
            self.complete(n, selected)
            self.assertEqual(renewal.window(self.root, selected, activate=True), original)
        self.assertEqual(len(renewal.uses(self.root)), 20)
        self.assertEqual({p:p.read_bytes() for p in paths}, before)
        self.use(21)
        with self.assertRaisesRegex(RuntimeError, 'CONTIGUOUS_USES'):
            renewal.uses(self.root)

    def test_two_explicit_resets_and_no_retry_renewal(self):
        self.grant3()
        original = (self.folder / 'window-0002.json').read_bytes()
        fields = renewal.reset_selection(self.root, 11, reset=True)
        selection = self.select(11, **fields)
        self.assertIsNone(renewal.window(self.root, selection))
        with self.assertRaisesRegex(RuntimeError, 'RESET_CONSUMED_USE'):
            renewal.window(self.root, selection, activate=True)
        self.complete(11, selection)
        first = renewal.window(self.root, selection, activate=True)
        first_bytes = (self.folder / 'window-0003.json').read_bytes()
        invalid = json.loads(selection.read_bytes()); invalid['operational_window_sha256'] = '22' * 32
        self.put(selection, invalid)
        with self.assertRaisesRegex(RuntimeError, 'RESET_NO_FUTURE_WINDOW_HASH'):
            renewal.window(self.root, selection)
        invalid.pop('operational_window_sha256'); self.put(selection, invalid)
        self.now += 999 * 10**9
        self.assertEqual(renewal.window(self.root, selection, activate=True), first)
        retry = self.select(12, **renewal.reset_selection(self.root, 12))
        self.complete(12, retry)
        self.assertEqual(renewal.window(self.root, retry, activate=True), first)
        invalid = json.loads(retry.read_bytes()); invalid['operational_window_sha256'] = '22' * 32
        self.put(retry, invalid)
        with self.assertRaisesRegex(RuntimeError, 'SELECTED_WINDOW_SHA256'):
            renewal.window(self.root, retry)
        invalid['operational_window_sha256'] = self.sha(self.folder / 'window-0003.json')
        self.put(retry, invalid)
        # Restore the consumed selection's exact bytes before later window validation.
        self.use(12, retry)
        selection = self.select(13, **renewal.reset_selection(self.root, 13, reset=True))
        self.complete(13, selection)
        second = renewal.window(self.root, selection, activate=True)
        self.assertGreater(second['started_monotonic_ns'], first['started_monotonic_ns'])
        self.assertEqual(second['first_sequence'], 13)
        self.assertEqual(renewal.window(self.root, retry), first)
        with self.assertRaisesRegex(RuntimeError, 'CURRENT_WINDOW_ONLY'):
            renewal.window(self.root, retry, activate=True)
        with self.assertRaisesRegex(RuntimeError, 'TWO_DEADLINE_RESETS_ONLY'):
            renewal.reset_selection(self.root, 14, reset=True)
        self.assertEqual((self.folder / 'window-0003.json').read_bytes(), first_bytes)
        self.assertEqual((self.folder / 'window-0002.json').read_bytes(), original)

    def test_expired_window_reuse_does_not_reset_and_readonly_stays_available(self):
        self.grant3()
        fields = renewal.reset_selection(self.root, 11)
        selection = self.select(11, **fields)
        old = renewal.window(self.root, selection)
        self.now = old['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.window(self.root, selection), old)
        self.assertFalse(self.now < old['work_deadline_monotonic_ns'])
        self.assertFalse((self.folder / 'window-0003.json').exists())
        # An explicit reset is prospective even after expiry. Only its own
        # consumed selection starts the new window, never an observation.
        reset = self.select(11, **renewal.reset_selection(self.root, 11, reset=True))
        self.assertIsNone(renewal.window(self.root, reset))
        self.complete(11, reset)
        fresh = renewal.window(self.root, reset, activate=True)
        self.assertTrue(self.now < fresh['work_deadline_monotonic_ns'])
        self.now = fresh['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.window(self.root, reset), fresh)

    def test_reset_type_gap_alias_and_crossed_context_refusals(self):
        self.grant3()
        for value in (1, 0, 'true', None):
            with self.subTest(reset=value), self.assertRaisesRegex(RuntimeError, 'RESET_BOOLEAN'):
                renewal.reset_selection(self.root, 11, reset=value)
        with self.assertRaisesRegex(RuntimeError, 'NEXT_UNUSED_SEQUENCE'):
            renewal.reset_selection(self.root, 12, reset=True)
        selection = self.select(11, **renewal.reset_selection(self.root, 11, reset=True))
        changed = json.loads(selection.read_bytes()); changed['operational_window'] = str(self.folder / 'window-0004.json')
        self.put(selection, changed)
        with self.assertRaisesRegex(RuntimeError, 'NEXT_RESET_ONLY'):
            renewal.window(self.root, selection)
        changed['operational_window'] = str(self.folder / 'window-0003.json')
        changed['previous_operational_window_sha256'] = '22' * 32
        self.put(selection, changed)
        with self.assertRaisesRegex(RuntimeError, 'NEXT_RESET_ONLY'):
            renewal.window(self.root, selection)
        selection = self.select(11, **renewal.reset_selection(self.root, 11, reset=True))
        self.complete(11, selection)
        renewal.window(self.root, selection, activate=True)
        later = self.select(12, reset_deadline=False, operational_window=str(self.folder / 'window-0002.json'))
        with self.assertRaisesRegex(RuntimeError, 'CURRENT_WINDOW_ONLY'):
            renewal.window(self.root, later)
        target = self.folder / 'window-0003.json'
        original = self.folder / 'window-original.json'
        target.rename(original); target.symlink_to(original)
        with self.assertRaisesRegex(RuntimeError, 'CANONICAL_FILE'):
            renewal.window(self.root, selection)

    def test_third_grant_crossed_hashes_and_prefix_refuse(self):
        self.grant3()
        path = self.folder / 'authorization-0003.json'
        original = path.read_bytes()
        for field in ('parent_sha256', 'previous_authorization_sha256', 'previous_cleanup_sha256',
                      'current_operational_window_sha256'):
            changed = json.loads(original); changed[field] = '22' * 32
            self.put(path, changed)
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, 'BOUND_THIRD_AUTHORIZATION'):
                renewal.authorization(self.root, 11)
        changed = json.loads(original); changed['additional_deadline_resets'] = True
        self.put(path, changed)
        with self.assertRaisesRegex(RuntimeError, 'THIRD_AUTHORIZATION_LIMITS'):
            renewal.authorization(self.root, 11)
        self.put(path, json.loads(original))
        (self.folder / 'use-0009.json').unlink()
        with self.assertRaisesRegex(RuntimeError, 'CONTIGUOUS_USES'):
            renewal.uses(self.root)


if __name__ == '__main__':
    unittest.main()
