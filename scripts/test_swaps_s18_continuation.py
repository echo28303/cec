"""Bounded renewal fixtures only; no services, signing state or original r1 reads."""
import hashlib
import importlib.util
import json
import os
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


class SameFundedPrimary(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='cec-s18-primary-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'r2'
        self.root.mkdir(mode=0o700)
        self.directory = self.root.parent / 'fresh-attempts'
        self.directory.mkdir(mode=0o700)
        self.selections = self.root / 'primary-continuations'
        self.selections.mkdir(mode=0o700)
        self.start = 1_000_000_000
        self.now = self.start + 1_000_000
        self.patch('ROOT', self.root)
        timer = patch.object(renewal.time, 'monotonic_ns', side_effect=lambda: self.now)
        timer.start(); self.addCleanup(timer.stop)
        self.original = dict(schema='cec-swaps-s18-fresh-attempt-authorization-v1',
            authority_message=renewal.PRIMARY_MESSAGE, root_parent=str(self.root.parent),
            attempt_roots=[str(self.root.parent / f'r{n}') for n in range(2, 7)],
            maximum_attempts=5, budget_seconds=28800, cleanup_reserve_seconds=1800,
            preserved_root=str(self.root.parent / 'r1'))
        self.put(self.directory / 'authorization-0001.json', self.original)
        self.old_pin = self.sha(self.directory / 'authorization-0001.json')
        self.patch('PRIMARY_ORIGINAL_AUTHORIZATION_SHA256', self.old_pin)
        self.window = dict(schema='cec-swaps-s18-fresh-window-v1',
            authorization_sha256=self.old_pin,
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            started_monotonic_ns=self.start, deadline_monotonic_ns=self.start + renewal.BUDGET_NS,
            work_deadline_monotonic_ns=self.start + renewal.BUDGET_NS - renewal.CLEANUP_NS,
            budget_seconds=28800, cleanup_reserve_seconds=1800)
        self.put(self.directory / 'window-0001.json', self.window)
        self.parent = dict(self.window, schema='cec-swaps-s18-parent-v1')
        self.put(self.root / 'controller-parent.json', self.parent)
        self.put(self.directory / 'use-0001.json',
            dict(schema='cec-swaps-s18-fresh-attempt-use-v1', ordinal=1, root=str(self.root),
                 authorization_sha256=self.old_pin, window_sha256=self.sha(self.directory / 'window-0001.json'),
                 admitted_monotonic_ns=self.now))
        self.cleanup(1)
        self.grant = dict(schema='cec-swaps-s18-same-funded-primary-authorization-v1',
            root=str(self.root), authority_message=renewal.PRIMARY_MESSAGE,
            allowed_stage='funded-before-source-denial', first_sequence=2, maximum_attempts=5,
            used_prefix=[1], original_authorization_sha256=self.old_pin,
            original_parent_sha256=self.sha(self.root / 'controller-parent.json'),
            native_fund_transaction='11' * 32, bitcoin_fund_transaction='22' * 32,
            window_sha256=self.sha(self.directory / 'window-0001.json'),
            first_use_sha256=self.sha(self.directory / 'use-0001.json'),
            initial_cleanup_sha256=self.sha(self.root / 'cleanup.json'))
        self.pin_grant()

    def patch(self, name, value):
        selected = patch.object(renewal, name, value)
        selected.start(); self.addCleanup(selected.stop)

    put = staticmethod(Renewal.put)
    sha = staticmethod(Renewal.sha)

    def pin_grant(self):
        self.put(self.directory / 'primary-0001.json', self.grant)
        renewal.PRIMARY_AUTHORIZATION_SHA256 = self.sha(self.directory / 'primary-0001.json')
        if not hasattr(self, 'pin_saved'):
            self.pin_saved = True
            self.addCleanup(setattr, renewal, 'PRIMARY_AUTHORIZATION_SHA256',
                            '0cfce20bf571d722d2c26d4c21e3cbd799b317b6c7fa3dc3444d9e19cbe13c2c')

    def cleanup(self, sequence):
        path = self.root / ('cleanup.json' if sequence == 1 else f'cleanup-primary-{sequence:02}.json')
        report = 'retained-services.json' if sequence == 1 else f'retained-services-{sequence}.json'
        (self.root / report).write_bytes(b'bounded inventory bytes; deliberately not JSON')
        (self.root / report).chmod(0o600)
        self.put(path, dict(native_stop_complete=True, owner_stop_errors=[],
            owned_children=[dict(actual_exit=0, actual_signal=None)], retained_services=report))

    def selection(self, sequence):
        path = self.selections / f'selection-{sequence}.json'
        self.put(path, dict(sequence=sequence, original_fund='11' * 32))
        return path

    def admit(self, sequence):
        path = self.selection(sequence)
        return renewal.primary_admit(self.root, path, self.sha(path))

    def test_four_same_primary_uses_share_original_window_and_retained_cuts(self):
        immutable = {p: p.read_bytes() for p in [self.directory / 'authorization-0001.json',
            self.directory / 'window-0001.json', self.directory / 'use-0001.json',
            self.root / 'controller-parent.json']}
        self.assertEqual(renewal.primary_context(self.root)['sequence'], 2)
        for sequence in range(2, 6):
            before = renewal.primary_context(self.root)
            self.assertEqual(before['sequence'], sequence)
            self.assertEqual(before['service_retention']['sequence'], 0 if sequence == 2 else sequence - 1)
            current = self.admit(sequence)
            self.assertEqual(current['sequence'], sequence)
            self.assertEqual(current['used_count'], sequence)
            self.assertEqual(current['previous_cleanup'],
                'cleanup.json' if sequence == 2 else f'cleanup-primary-{sequence - 1:02}.json')
            self.cleanup(sequence)
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.primary_context(self.root)
        self.now = self.window['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.primary_context(self.root, admission=False)['sequence'], 5)
        self.assertEqual({p: p.read_bytes() for p in immutable}, immutable)
        self.assertFalse((self.root / 'continuations').exists())

    def test_authority_parent_window_and_first_use_pins_are_immutable(self):
        for path in (self.directory / 'primary-0001.json', self.directory / 'authorization-0001.json',
                     self.directory / 'window-0001.json', self.directory / 'use-0001.json',
                     self.root / 'controller-parent.json', self.root / 'cleanup.json'):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b' ')
                with self.assertRaises(RuntimeError):
                    renewal.primary_context(self.root)
                path.write_bytes(original)

    def test_revised_grant_still_refuses_wrong_scope_stage_limits_and_fund(self):
        for field, value in [('root', str(self.root.parent / 'r3')), ('first_sequence', 3),
                             ('maximum_attempts', 6), ('allowed_stage', 'after-loss'),
                             ('native_fund_transaction', 'x' * 64), ('used_prefix', [1, 2])]:
            with self.subTest(field=field):
                old = self.grant[field]
                self.grant[field] = value; self.pin_grant()
                with self.assertRaisesRegex(RuntimeError, 'PRIMARY_AUTHORIZATION_CONTEXT'):
                    renewal.primary_context(self.root)
                self.grant[field] = old; self.pin_grant()

    def test_unhealthy_cleanup_stale_retention_gap_and_expiry_refuse(self):
        self.admit(2); self.cleanup(2)
        path = self.root / 'cleanup-primary-02.json'
        original = json.loads(path.read_bytes())
        for field, value in [('native_stop_complete', False), ('owner_stop_errors', ['unfinished']),
                             ('owned_children', [dict(actual_exit=None, actual_signal=None)]),
                             ('retained_services', 'retained-services.json')]:
            with self.subTest(field=field):
                changed = dict(original, **{field: value}); self.put(path, changed)
                with self.assertRaises(RuntimeError): renewal.primary_context(self.root)
        self.put(path, original)
        pending = self.root / 'retention-pending.json'; pending.write_bytes(b'{}')
        with self.assertRaisesRegex(RuntimeError, 'PREVIOUS_SIGNERS_STOPPED'):
            renewal.primary_context(self.root)
        pending.unlink()
        use = self.directory / 'use-0002.json'; use.rename(self.directory / 'use-0003.json')
        with self.assertRaisesRegex(RuntimeError, 'CONTIGUOUS_USES'): renewal.primary_context(self.root)
        (self.directory / 'use-0003.json').rename(use)
        self.now = self.window['work_deadline_monotonic_ns']
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'): renewal.primary_context(self.root)
        self.assertEqual(renewal.primary_context(self.root, admission=False)['sequence'], 2)

    def test_selection_pins_scope_and_bounded_hash_only_inventory(self):
        path = self.selection(2)
        with self.assertRaisesRegex(RuntimeError, 'SELECTION_SHA256'):
            renewal.primary_admit(self.root, path, '00' * 32)
        outside = self.root / 'selection.json'; self.put(outside, {})
        with self.assertRaisesRegex(RuntimeError, 'SELECTION_PATH'):
            renewal.primary_admit(self.root, outside, self.sha(outside))
        report = self.root / 'retained-services.json'
        report.write_bytes(b'x' * (2 * 1024 * 1024 + 1))
        context = renewal.primary_context(self.root)
        self.assertEqual(context['service_retention']['sha256'], self.sha(report))
        self.admit(2)
        path.write_bytes(b'changed selection')
        with self.assertRaisesRegex(RuntimeError, 'SELECTION_SHA256'):
            renewal.primary_context(self.root, admission=False)

    def test_retention_metadata_refuses_links_public_modes_and_oversized_report(self):
        report = self.root / 'retained-services.json'
        report.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, 'PRIVATE_FILE'):
            renewal.primary_context(self.root)
        report.chmod(0o600)
        original = self.root / 'original-inventory'
        report.rename(original); report.symlink_to(original)
        with self.assertRaisesRegex(RuntimeError, 'CANONICAL_PATH'):
            renewal.primary_context(self.root)
        report.unlink(); original.rename(report)
        with report.open('wb') as stream:
            stream.truncate(renewal.PRIMARY_RETENTION_REPORT_BYTES + 1)
        with self.assertRaisesRegex(RuntimeError, 'PRIVATE_FILE'):
            renewal.primary_context(self.root)


class CapturedRecovery(unittest.TestCase):
    def setUp(self):
        self.base = SameFundedPrimary()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.root, self.directory = self.base.root, self.base.directory
        for sequence in range(2, 5):
            self.base.admit(sequence)
            self.base.cleanup(sequence)
        context = renewal.primary_context(self.root)
        retained = {}
        names = ['original-owner-offline.json', 'recovery-view/prepared.json',
                 'cleanup-primary-04.json', 'retained-services-4.json']
        names += [f'checkpoints/captured-{n}' for n in range(54)]
        for name in names:
            path = self.root / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not path.exists():
                path.write_bytes(b'opaque retained capture DATA')
                path.chmod(0o600)
            retained[name] = self.base.sha(path)
        self.master = self.root / 'restored/master'
        self.master.mkdir(mode=0o700, parents=True)
        for n in range(21):
            path = self.master / f'record-{n}'
            path.write_bytes(b'encrypted owning record')
            path.chmod(0o600)
        inventory = {str(path.relative_to(self.root)): renewal._primary_master_metadata(path)
                     for path in [self.master, *sorted(self.master.iterdir())]}
        self.grant = dict(schema='cec-swaps-s18-captured-recovery-authorization-v1',
            root=str(self.root), authority_message=renewal.PRIMARY_MESSAGE,
            allowed_stage='captured-inactive-recovery', first_sequence=5, last_sequence=5,
            maximum_combined_attempts=5,
            original_authorization_sha256=renewal.PRIMARY_ORIGINAL_AUTHORIZATION_SHA256,
            primary_authorization_sha256=renewal.PRIMARY_AUTHORIZATION_SHA256,
            original_parent_sha256=context['authorization']['original_parent_sha256'],
            window_sha256=context['window_sha256'], used_prefix=context['used_prefix'],
            previous_cleanup=context['previous_cleanup'],
            previous_cleanup_sha256=context['previous_cleanup_sha256'],
            service_retention=context['service_retention'],
            native_fund_transaction=context['authorization']['native_fund_transaction'],
            bitcoin_fund_transaction=context['authorization']['bitcoin_fund_transaction'],
            original_owner_offline_sha256=retained['original-owner-offline.json'],
            recovery_view_prepared_sha256=retained['recovery-view/prepared.json'],
            retained_files_sha256=retained, restored_master_inventory=inventory,
            recorded_monotonic_ns=self.base.now,
            constraints={name: True for name in ('no_catalog_recover_redispatch',
                'no_credential_replacement', 'no_deadline_reset', 'no_fund_redispatch',
                'no_history_reset', 'no_recapture', 'no_reimport', 'no_source_bob_open',
                'no_terms_fee_or_clock_changes', 'reconcile_original_native_restore_through_owning_api',
                'reopen_original_catalog_through_owning_api')})
        previous = self.directory / 'primary-0002.json'
        self.base.put(previous, self.grant)
        self.base.patch('PREVIOUS_RECOVERY_AUTHORIZATION_SHA256', self.base.sha(previous))
        self.grant = json.loads(json.dumps(self.grant))
        del self.grant['constraints']['no_source_bob_open']
        self.grant['constraints'].update(no_source_bob_financial_actor_open=True,
            bounded_stale_source_refusal_only_after_real_fence=True)
        self.grant.update(previous_recovery_authorization_sha256=renewal.PREVIOUS_RECOVERY_AUTHORIZATION_SHA256,
            scope_correction=renewal.RECOVERY_SCOPE_CORRECTION,
            recorded_monotonic_ns=self.base.now + 1)
        self.original_recovery_pin = renewal.RECOVERY_AUTHORIZATION_SHA256
        self.addCleanup(setattr, renewal, 'RECOVERY_AUTHORIZATION_SHA256', self.original_recovery_pin)
        self.pin_grant()

    def pin_grant(self):
        path = self.directory / 'primary-0003.json'
        self.base.put(path, self.grant)
        renewal.RECOVERY_AUTHORIZATION_SHA256 = self.base.sha(path)

    def selection(self, **fields):
        path = self.base.selections / 'recovery-selection-5.json'
        value = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=5,
            root=str(self.root), stage='captured-inactive-recovery',
            recovery_authorization_sha256=renewal.RECOVERY_AUTHORIZATION_SHA256)
        self.base.put(path, dict(value, **fields))
        return path

    def test_final_use_preserves_old_grants_and_allows_owning_activation_changes(self):
        originals = {path: path.read_bytes() for path in
            [self.directory / 'authorization-0001.json', self.directory / 'primary-0001.json',
             self.directory / 'primary-0002.json',
             self.directory / 'window-0001.json', *sorted(self.directory.glob('use-*.json'))]}
        original_open = renewal.os.open
        def without_master_body(path, *args, **kwargs):
            self.assertFalse(Path(path).is_relative_to(self.master), 'master body must not be opened')
            return original_open(path, *args, **kwargs)
        with patch.object(renewal.os, 'open', side_effect=without_master_body):
            context = renewal.recovery_context(self.root)
        self.assertEqual(context['sequence'], 5)
        self.assertEqual(context['service_retention']['sequence'], 4)
        selection = self.selection()
        current = renewal.primary_admit(self.root, selection, self.base.sha(selection))
        self.assertEqual(current['sequence'], 5)
        used = json.loads((self.directory / 'use-0005.json').read_bytes())
        self.assertEqual(used['stage'], 'captured-inactive-recovery')
        self.assertEqual(used['recovery_authorization_sha256'], renewal.RECOVERY_AUTHORIZATION_SHA256)
        (self.master / 'record-0').write_bytes(b'owning activation advanced encrypted progress')
        self.base.now = self.base.window['deadline_monotonic_ns'] + 1
        with patch.object(renewal, '_primary_master_metadata', side_effect=AssertionError('no final lstat audit')):
            self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 5)
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.recovery_context(self.root)
        self.assertEqual({path: path.read_bytes() for path in originals}, originals)

    def test_changed_pins_prior_cleanup_capture_and_master_refuse_admission(self):
        paths = [self.directory / 'primary-0003.json', self.directory / 'primary-0002.json',
            self.directory / 'primary-0001.json',
            self.directory / 'authorization-0001.json', self.directory / 'window-0001.json',
            self.directory / 'use-0002.json', self.root / 'cleanup-primary-04.json',
            self.root / 'retained-services-4.json', self.root / 'checkpoints/captured-0']
        for path in paths:
            with self.subTest(path=path.name):
                original = path.read_bytes(); path.write_bytes(original + b' ')
                with self.assertRaises(RuntimeError): renewal.recovery_context(self.root)
                path.write_bytes(original)
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            # Restoring file contents cannot restore ctime: the next owning
            # metadata snapshot must still reject this changed stopped master.
            (self.master / 'record-0').write_bytes(b'changed')
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0005.json').exists())

    def test_recovery_scope_and_original_effect_constraints_remain_exact(self):
        for field, value in [('first_sequence', 4), ('last_sequence', 6),
                ('maximum_combined_attempts', 6), ('native_fund_transaction', '33' * 32),
                ('allowed_stage', 'fresh-recovery'), ('used_prefix', {})]:
            with self.subTest(field=field):
                old = self.grant[field]; self.grant[field] = value; self.pin_grant()
                with self.assertRaises(RuntimeError):
                    renewal.recovery_context(self.root)
                self.grant[field] = old; self.pin_grant()
        for field in ('no_source_bob_financial_actor_open',
                      'bounded_stale_source_refusal_only_after_real_fence', 'no_catalog_recover_redispatch'):
            with self.subTest(constraint=field):
                self.grant['constraints'][field] = False; self.pin_grant()
                with self.assertRaisesRegex(RuntimeError, 'RECOVERY_CONSTRAINTS'):
                    renewal.recovery_context(self.root)
                self.grant['constraints'][field] = True; self.pin_grant()

    def test_recovery_selection_binding_and_exact_master_path(self):
        for fields in ({'sequence': 4}, {'stage': 'funded-before-source-denial'},
                       {'recovery_authorization_sha256': '00' * 32}):
            selection = self.selection(**fields)
            with self.assertRaisesRegex(RuntimeError, 'RECOVERY_SELECTION_BINDING'):
                renewal.primary_admit(self.root, selection, self.base.sha(selection))
        inventory = self.grant['restored_master_inventory']
        inventory['controller-parent.json'] = inventory.pop('restored/master/record-0')
        self.pin_grant()
        with self.assertRaisesRegex(RuntimeError, 'SCOPE_CORRECTION_CONTEXT'):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0005.json').exists())

    def test_owner_metadata_normalizes_exact_kernel_map(self):
        selected = self.root / 'uid-map'
        selected.write_text('         0       1000          1\n')
        self.assertEqual(renewal._primary_mapped_id(0, selected), 1000)
        with self.assertRaisesRegex(RuntimeError, 'OWNER_MAP'):
            renewal._primary_mapped_id(1, selected)


class AdditionalRecovery(unittest.TestCase):
    def setUp(self):
        self.captured = CapturedRecovery()
        self.captured.setUp()
        self.addCleanup(self.captured.doCleanups)
        self.base = self.captured.base
        self.root, self.directory = self.base.root, self.base.directory
        selection = self.captured.selection()
        renewal.primary_admit(self.root, selection, self.base.sha(selection))
        self.base.cleanup(5)
        context = renewal.primary_context(self.root, admission=False)
        previous = self.captured.grant
        self.grant = {name: previous[name] for name in ('root', 'allowed_stage',
            'native_fund_transaction', 'bitcoin_fund_transaction', 'original_authorization_sha256',
            'primary_authorization_sha256', 'original_parent_sha256', 'window_sha256',
            'retained_files_sha256', 'restored_master_inventory', 'original_owner_offline_sha256',
            'recovery_view_prepared_sha256', 'constraints')}
        self.grant.update(schema='cec-swaps-s18-additional-recovery-authorization-v1',
            authority_message='I authorize 5 more attempts.', first_sequence=6, additional_attempts=5,
            maximum_combined_attempts=10, deadline_renewed=False,
            previous_recovery_authorization_sha256=renewal.RECOVERY_AUTHORIZATION_SHA256,
            used_prefix=context['used_prefix'], initial_cleanup='cleanup-primary-05.json',
            initial_cleanup_sha256=self.base.sha(self.root / 'cleanup-primary-05.json'),
            initial_service_retention=dict(sequence=5, report='retained-services-5.json',
                sha256=self.base.sha(self.root / 'retained-services-5.json')))
        self.pin = renewal.ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256
        self.addCleanup(setattr, renewal, 'ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256', self.pin)
        self.pin_grant()

    def pin_grant(self):
        path = self.directory / 'primary-0004.json'
        self.base.put(path, self.grant)
        renewal.ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256 = self.base.sha(path)

    def selection(self, sequence, recovery=True):
        path = self.base.selections / f'additional-selection-{sequence}.json'
        value = dict(schema=('cec-swaps-s18-recovery-continuation-v1' if recovery
            else 'cec-swaps-s18-funded-continuation-v1'), root=str(self.root), sequence=sequence,
            stage='captured-inactive-recovery',
            recovery_authorization_sha256=renewal.ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256)
        if sequence in (7, 8, 9, 10):
            context = renewal.recovery_context(self.root)
            value['stopped_recovery_cut'] = context['stopped_recovery_cut']
            value['service_retention'] = context['service_retention']
        if sequence >= 8:
            operational = renewal.primary_operational_window(self.root)
            value.update(operational_window=str(self.root / 'primary-continuations/window-0002.json'),
                operational_authorization=str(self.root / 'primary-continuations/authorization-window-0002.json'),
                operational_authorization_sha256=renewal.PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256,
                reset_operational_window=operational is None)
            if operational is not None:
                value['operational_window_sha256'] = operational['sha256']
        self.base.put(path, value)
        return path

    def admit(self, sequence):
        path = self.selection(sequence)
        if sequence == 8:
            renewal.activate_operational_window(self.root, path, self.base.sha(path))
        return renewal.primary_admit(self.root, path, self.base.sha(path))

    def stopped_cut(self, progressed=False):
        if progressed:
            (self.captured.master / 'record-0').write_bytes(b'original owning restore progressed')
        bob = self.root / 'restored/bob'
        bob.mkdir(mode=0o700)
        for name in ('custody-v1', 'engine-genesis.json', 'recovered-owner-pending',
                     'recovered-owner-pending.authority-lock'):
            path = bob / name; path.write_bytes(b'opaque exact original partial restore')
            path.chmod(0o600)
        context = renewal.primary_context(self.root)
        inventory = {name: renewal._primary_master_metadata(self.root / name)
                     for name in self.grant['restored_master_inventory']}
        inventory.update({str(path.relative_to(self.root)): renewal._primary_master_metadata(path)
                          for path in (bob, *sorted(bob.iterdir()))})
        self.cut = dict(schema='cec-swaps-s18-stopped-recovery-cut-v1', root=str(self.root),
            authorization_sha256=renewal.ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256,
            completed_sequence=6, next_sequence=7, maximum_combined_attempts=10,
            parent_sha256=self.grant['original_parent_sha256'], window_sha256=context['window_sha256'],
            used_prefix=context['used_prefix'], previous_cleanup=context['previous_cleanup'],
            previous_cleanup_sha256=context['previous_cleanup_sha256'],
            service_retention=context['service_retention'], deadline_renewed=False,
            financial_claims_started=False, native_fence_outcome='OWNING_API_MUST_RECONCILE',
            native_restore_operation='PRESERVE_ORIGINAL_PENDING_AND_CUSTODY',
            observed_failure='COORDINATOR_OWN_RECEIVE_ENROLLMENT/WALLET_IO_ERROR',
            native_fund_transaction=self.grant['native_fund_transaction'],
            bitcoin_fund_transaction=self.grant['bitcoin_fund_transaction'],
            constraints=self.grant['constraints'], retained_files_sha256=self.grant['retained_files_sha256'],
            destination_inventory=inventory)
        self.base.patch('STOPPED_RECOVERY_CUT_SHA256', renewal.STOPPED_RECOVERY_CUT_SHA256)
        self.pin_cut()

    def pin_cut(self):
        path = self.directory / 'recovery-cut-0006.json'
        self.base.put(path, self.cut)
        renewal.STOPPED_RECOVERY_CUT_SHA256 = self.base.sha(path)

    def inactive_cut(self):
        used = renewal._read(self.directory / 'use-0007.json')
        selected = renewal._read(Path(used['selection']))
        cleanup = self.root / 'cleanup-primary-07.json'
        self.base.put(cleanup, dict(native_stop_complete=True, owner_stop_errors=[], service_state_active=False,
            owned_children=[dict(label='s18-restore-retained-services', actual_exit=101, actual_signal=None)]))
        self.inactive = dict(self.cut, schema='cec-swaps-s18-inactive-restore-cut-v1', completed_sequence=7,
            next_sequence=8, previous_cleanup=cleanup.name, previous_cleanup_sha256=self.base.sha(cleanup),
            service_state_active=False, previous_stopped_cut=selected['stopped_recovery_cut'],
            failed_selection=dict(path=used['selection'], sha256=used['selection_sha256']),
            observed_failure='CURRENT_PROFILE/Run::load before phase dispatch',
            used_prefix={path.name: self.base.sha(path) for path in sorted(self.directory.glob('use-*.json'))})
        self.base.patch('INACTIVE_RESTORE_CUT_SHA256', renewal.INACTIVE_RESTORE_CUT_SHA256)
        self.pin_inactive_cut()

    def pin_inactive_cut(self):
        path = self.directory / 'recovery-cut-0007.json'
        self.base.put(path, self.inactive)
        renewal.INACTIVE_RESTORE_CUT_SHA256 = self.base.sha(path)

    def rebind_cut(self):
        bob = self.root / 'restored/bob'
        info = bob.lstat()
        os.utime(bob, ns=(info.st_atime_ns, info.st_mtime_ns + 1000))
        cleanup_path = self.root / 'cleanup-primary-08.json'
        cleanup = renewal._read(cleanup_path)
        self.base.put(cleanup_path, dict(cleanup, service_state_active=True))
        context = renewal.primary_context(self.root)
        used = renewal._read(self.directory / 'use-0008.json')
        self.rebind = dict(self.inactive, schema='cec-swaps-s18-rebind-restore-cut-v1', completed_sequence=8,
            next_sequence=9, previous_cleanup=context['previous_cleanup'],
            previous_cleanup_sha256=context['previous_cleanup_sha256'],
            service_retention=context['service_retention'], used_prefix=context['used_prefix'],
            operational_window_sha256=context['operational_window']['sha256'],
            previous_recovery_cut=dict(path=str(self.directory / 'recovery-cut-0007.json'),
                                      sha256=renewal.INACTIVE_RESTORE_CUT_SHA256),
            failed_selection=dict(path=used['selection'], sha256=used['selection_sha256']),
            observed_failure='COORDINATOR_REBIND/RECOVERY_NOT_AUTHORIZED_OR_GUARDED',
            directory_metadata_delta=['restored/bob'],
            destination_inventory={name: renewal._primary_master_metadata(self.root / name)
                                   for name in self.inactive['destination_inventory']})
        for name in ('service_state_active', 'previous_stopped_cut'):
            self.rebind.pop(name)
        self.base.patch('REBIND_RESTORE_CUT_SHA256', renewal.REBIND_RESTORE_CUT_SHA256)
        self.pin_rebind_cut()

    def pin_rebind_cut(self):
        path = self.directory / 'recovery-cut-0008.json'
        self.base.put(path, self.rebind)
        renewal.REBIND_RESTORE_CUT_SHA256 = self.base.sha(path)

    def prearchive_cut(self):
        bob = self.root / 'restored/bob'
        (bob / 'history-cache').mkdir(mode=0o700)
        (bob / 'reconstruction').mkdir(mode=0o700)
        marker = bob / 'reconstruction/custody-v1'
        marker.write_bytes(b'opaque original custody marker'); marker.chmod(0o600)
        cleanup_path = self.root / 'cleanup-primary-09.json'
        cleanup = renewal._read(cleanup_path)
        self.base.put(cleanup_path, dict(cleanup, service_state_active=True))
        context = renewal.primary_context(self.root)
        used = renewal._read(self.directory / 'use-0009.json')
        added = ['restored/bob/history-cache', 'restored/bob/reconstruction',
                 'restored/bob/reconstruction/custody-v1']
        self.prearchive = dict(self.rebind, schema='cec-swaps-s18-prearchive-restore-cut-v1',
            completed_sequence=9, next_sequence=10, previous_cleanup=context['previous_cleanup'],
            previous_cleanup_sha256=context['previous_cleanup_sha256'],
            service_retention=context['service_retention'], used_prefix=context['used_prefix'],
            previous_recovery_cut=dict(path=str(self.directory / 'recovery-cut-0008.json'),
                                      sha256=renewal.REBIND_RESTORE_CUT_SHA256),
            failed_selection=dict(path=used['selection'], sha256=used['selection_sha256']),
            observed_failure='ARCHIVE_SELECTED_RECOVERY/RECOVERY_NOT_AUTHORIZED_OR_GUARDED before archive worker',
            new_prearchive_paths=added,
            destination_inventory={name: renewal._primary_master_metadata(self.root / name)
                                   for name in list(self.rebind['destination_inventory']) + added})
        self.base.patch('PREARCHIVE_RESTORE_CUT_SHA256', renewal.PREARCHIVE_RESTORE_CUT_SHA256)
        self.pin_prearchive_cut()

    def pin_prearchive_cut(self):
        path = self.directory / 'recovery-cut-0009.json'
        self.base.put(path, self.prearchive)
        renewal.PREARCHIVE_RESTORE_CUT_SHA256 = self.base.sha(path)

    def approve_window(self):
        self.approval = dict(schema='cec-swaps-s18-primary-operational-reset-authorization-v1', root=str(self.root),
            authority_answer='Start a new operational window',
            authority_question=('The original window now has less time left than the required 4h50 full-tail reserve. '
                'May I start a new eight-hour operational window for the remaining three attempts, retaining the '
                '30-minute cleanup reserve and all original payments, terms, fees and service limits?'),
            attempt_authorization_sha256=renewal.ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256,
            parent_sha256=self.grant['original_parent_sha256'], previous_window_sha256=self.grant['window_sha256'],
            used_prefix=self.inactive['used_prefix'], first_sequence=8, maximum_combined_attempts=10,
            remaining_attempts=3, budget_seconds=28800, cleanup_reserve_seconds=1800,
            native_clock_origin_unchanged=True, no_new_funds_or_credentials=True,
            original_grants_and_parent_unchanged=True, terms_fees_service_limits_unchanged=True,
            supersedes_only='no_deadline_reset_for_operational_stop')
        self.base.patch('PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256', renewal.PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256)
        self.pin_approval()

    def pin_approval(self):
        path = self.base.selections / 'authorization-window-0002.json'
        self.base.put(path, self.approval)
        renewal.PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256 = self.base.sha(path)

    def test_six_through_ten_reuse_original_window_and_preserve_consumed_prefix(self):
        paths = [self.directory / name for name in ('authorization-0001.json', 'primary-0001.json',
            'primary-0002.json', 'primary-0003.json', 'window-0001.json')]
        paths += sorted(self.directory.glob('use-*.json'))
        old = {path: path.read_bytes() for path in paths}
        fifth = renewal.recovery_context(self.root, admission=False)
        self.assertEqual(fifth['sequence'], 5)
        self.assertEqual(fifth['recovery_authorization_sha256'], renewal.RECOVERY_AUTHORIZATION_SHA256)
        for sequence in range(6, 11):
            context = renewal.recovery_context(self.root)
            self.assertEqual(context['sequence'], sequence)
            self.assertEqual(context['maximum_combined_attempts'], 10)
            self.assertEqual(context['previous_cleanup'], f'cleanup-primary-{sequence - 1:02}.json')
            source = 6 if sequence == 8 else sequence - 1
            self.assertEqual(context['service_retention']['sequence'], source)
            self.assertEqual(context['service_retention']['sha256'],
                self.base.sha(self.root / f'retained-services-{source}.json'))
            result = self.admit(sequence)
            self.assertEqual(result['sequence'], sequence)
            self.assertEqual(result['recovery_authorization_sha256'],
                             renewal.ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256)
            self.base.cleanup(sequence)
            if sequence == 6:
                self.stopped_cut()
            elif sequence == 7:
                self.inactive_cut(); self.approve_window()
            elif sequence == 8:
                self.rebind_cut()
            elif sequence == 9:
                self.prearchive_cut()
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.primary_context(self.root)
        self.base.now = self.base.window['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 10)
        self.assertEqual({path: path.read_bytes() for path in paths}, old)

    def test_old_five_limit_and_no_general_funded_extension(self):
        path = self.directory / 'primary-0004.json'
        original = path.read_bytes(); path.unlink()
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.primary_context(self.root)
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 5)
        path.write_bytes(original); path.chmod(0o600)
        selected = self.selection(6, recovery=False)
        with self.assertRaisesRegex(RuntimeError, 'ADDITIONAL_RECOVERY_SELECTION_ONLY'):
            renewal.primary_admit(self.root, selected, self.base.sha(selected))
        self.assertFalse((self.directory / 'use-0006.json').exists())

    def test_new_grant_does_not_change_effects_window_limits_or_original_prefix(self):
        for name, value in [('first_sequence', 5), ('maximum_combined_attempts', 11),
                            ('additional_attempts', 6), ('deadline_renewed', True),
                            ('window_sha256', '00' * 32), ('native_fund_transaction', '44' * 32),
                            ('used_prefix', {})]:
            with self.subTest(name=name):
                old = self.grant[name]; self.grant[name] = value; self.pin_grant()
                with self.assertRaisesRegex(RuntimeError, 'ADDITIONAL_RECOVERY_ORIGINAL_CONTEXT'):
                    renewal.recovery_context(self.root)
                self.grant[name] = old; self.pin_grant()
        for path in (self.directory / 'primary-0004.json', self.directory / 'use-0005.json',
                     self.root / 'cleanup-primary-05.json', self.root / 'retained-services-5.json'):
            with self.subTest(path=path.name):
                old = path.read_bytes(); path.write_bytes(old + b' ')
                with self.assertRaises(RuntimeError): renewal.recovery_context(self.root)
                path.write_bytes(old)

    def test_latest_retention_is_required_and_changed_master_refuses_next_admission(self):
        self.admit(6); self.base.cleanup(6)
        self.stopped_cut()
        path = self.root / 'cleanup-primary-06.json'
        original = json.loads(path.read_bytes())
        self.base.put(path, dict(original, retained_services='retained-services-5.json'))
        with self.assertRaisesRegex(RuntimeError, 'IMMEDIATE_RETENTION_CUT'):
            renewal.recovery_context(self.root)
        self.base.put(path, original)
        (self.captured.master / 'record-0').write_bytes(b'owning activation changed destination progress')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.recovery_context(self.root)
        # Current read-only evidence never asserts an unchanged destination.
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 6)
        self.assertFalse((self.directory / 'use-0007.json').exists())


class StoppedRecoveryCut(unittest.TestCase):
    def setUp(self):
        self.additional = AdditionalRecovery()
        self.additional.setUp()
        self.addCleanup(self.additional.doCleanups)
        self.additional.admit(6); self.additional.base.cleanup(6)
        self.additional.stopped_cut(progressed=True)
        self.root, self.directory = self.additional.root, self.additional.directory

    def test_exact_partial_cut_binds_use_seven_and_skips_metadata_after_activation(self):
        old_use = (self.directory / 'use-0006.json').read_bytes()
        context = renewal.recovery_context(self.root)
        self.assertEqual(context['sequence'], 7)
        self.assertEqual(context['service_retention']['sequence'], 6)
        self.assertEqual(context['stopped_recovery_cut']['sha256'], renewal.STOPPED_RECOVERY_CUT_SHA256)
        selected = self.additional.selection(7)
        value = json.loads(selected.read_bytes()); value.pop('stopped_recovery_cut')
        self.additional.base.put(selected, value)
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_RECOVERY_SELECTION_CUT'):
            renewal.primary_admit(self.root, selected, self.additional.base.sha(selected))
        self.additional.admit(7)
        used = json.loads((self.directory / 'use-0007.json').read_bytes())
        self.assertEqual(used['stopped_recovery_cut_sha256'], renewal.STOPPED_RECOVERY_CUT_SHA256)
        self.additional.base.cleanup(7)
        # A later attempt needs its own exact immutable successor cut.
        with self.assertRaises(FileNotFoundError):
            renewal.recovery_context(self.root)
        (self.root / 'restored/bob/recovered-owner-pending').write_bytes(b'owning SDK progressed')
        self.additional.base.now = self.additional.base.window['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 7)
        self.assertEqual((self.directory / 'use-0006.json').read_bytes(), old_use)

    def test_cut_pin_and_master_or_bob_mutation_refuse_without_new_use(self):
        cut_path = self.directory / 'recovery-cut-0006.json'
        original = cut_path.read_bytes(); cut_path.write_bytes(original + b' ')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_RECOVERY_CUT_SHA256'):
            renewal.recovery_context(self.root)
        cut_path.write_bytes(original)
        (self.root / 'restored/master/record-0').write_bytes(b'changed partial custody')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0007.json').exists())

    def test_bob_custody_mutation_refuses_without_new_use(self):
        (self.root / 'restored/bob/custody-v1').write_bytes(b'changed original Bob custody')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0007.json').exists())

    def test_cut_cannot_change_original_operation_uncertainty_limits_or_prefix(self):
        for name, value in [('next_sequence', 8), ('maximum_combined_attempts', 11),
                ('financial_claims_started', True), ('deadline_renewed', True),
                ('native_fence_outcome', 'NO_FENCE'), ('native_restore_operation', 'RECREATE_PENDING'),
                ('native_fund_transaction', '44' * 32), ('used_prefix', {})]:
            with self.subTest(name=name):
                old = self.additional.cut[name]
                self.additional.cut[name] = value; self.additional.pin_cut()
                with self.assertRaisesRegex(RuntimeError, 'STOPPED_RECOVERY_ORIGINAL_CONTEXT'):
                    renewal.recovery_context(self.root)
                self.additional.cut[name] = old; self.additional.pin_cut()


class InactiveRecoveryWindow(unittest.TestCase):
    def setUp(self):
        self.additional = AdditionalRecovery()
        self.additional.setUp()
        self.addCleanup(self.additional.doCleanups)
        self.additional.admit(6); self.additional.base.cleanup(6)
        self.additional.stopped_cut()
        self.additional.admit(7)
        self.additional.inactive_cut(); self.additional.approve_window()
        self.base = self.additional.base
        self.root, self.directory = self.additional.root, self.additional.directory

    def activate(self):
        selected = self.additional.selection(8)
        return selected, renewal.activate_operational_window(self.root, selected, self.base.sha(selected))

    def test_expired_original_allows_only_approved_prospective_selection_eight(self):
        self.base.now = self.base.window['deadline_monotonic_ns'] + 1
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.recovery_context(self.root)
        context = renewal.recovery_selection_context(self.root)
        self.assertEqual(context['sequence'], 8)
        self.assertEqual(context['service_retention']['sequence'], 6)
        self.assertIsNone(context['operational_window'])
        self.assertIsNone(renewal.primary_operational_window(self.root))
        self.assertFalse((self.directory / 'use-0008.json').exists())
        approval = self.base.selections / 'authorization-window-0002.json'
        original = approval.read_bytes(); approval.write_bytes(original + b' ')
        with self.assertRaisesRegex(RuntimeError, 'OPERATIONAL_AUTHORIZATION_SHA256'):
            renewal.recovery_selection_context(self.root)
        approval.write_bytes(original)
        (self.root / 'restored/bob/custody-v1').write_bytes(b'changed original partial state')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.recovery_selection_context(self.root)
        self.assertFalse((self.base.selections / 'window-0002.json').exists())

    def test_prospective_selection_never_skips_active_window_cutoff(self):
        _, operational = self.activate()
        self.base.now = operational['window']['work_deadline_monotonic_ns']
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.recovery_selection_context(self.root)

    def test_source_six_and_new_window_preserve_old_truth_and_combined_ten_cap(self):
        original_paths = sorted(self.directory.iterdir()) + [self.root / 'controller-parent.json']
        original = {path: path.read_bytes() for path in original_paths}
        context = renewal.recovery_context(self.root)
        self.assertEqual(context['previous_cleanup'], 'cleanup-primary-07.json')
        self.assertEqual(context['service_retention']['sequence'], 6)
        self.assertIsNone(context['operational_window'])
        self.assertIsNone(renewal.primary_operational_window(self.root))
        selected = self.additional.selection(8)
        self.base.now = self.base.window['deadline_monotonic_ns'] + 1
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.recovery_context(self.root)
        operational = renewal.activate_operational_window(self.root, selected, self.base.sha(selected))
        self.assertEqual(operational['window']['first_selection_sha256'], self.base.sha(selected))
        self.assertEqual(operational['window']['started_monotonic_ns'], self.base.now)
        self.assertEqual(operational['window']['work_deadline_monotonic_ns'],
                         self.base.now + renewal.BUDGET_NS - renewal.CLEANUP_NS)
        renewal.primary_admit(self.root, selected, self.base.sha(selected))
        used = renewal._read(self.directory / 'use-0008.json')
        self.assertEqual(used['operational_window_sha256'], operational['sha256'])
        self.assertEqual(used['stopped_recovery_cut_sha256'], renewal.INACTIVE_RESTORE_CUT_SHA256)
        self.base.cleanup(8)
        self.additional.rebind_cut()
        for sequence in (9, 10):
            self.additional.admit(sequence); self.base.cleanup(sequence)
            if sequence == 9:
                self.additional.prearchive_cut()
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.primary_context(self.root)
        self.base.now = operational['window']['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 10)
        self.assertEqual({path: path.read_bytes() for path in original_paths}, original)
        self.assertFalse((self.root / 'continuations').exists())

    def test_window_starts_once_and_reselection_keeps_first_anchor(self):
        selected, operational = self.activate()
        path = Path(operational['path']); original = path.read_bytes()
        self.base.now += 50 * 10**9
        self.assertEqual(renewal.activate_operational_window(self.root, selected, self.base.sha(selected)), operational)
        self.assertEqual(path.read_bytes(), original)
        other = self.base.selections / 'reselected-eight.json'
        value = dict(renewal._read(selected), selected_again=True)
        self.base.put(other, value)
        with self.assertRaisesRegex(RuntimeError, 'FIRST_SELECTION'):
            renewal.activate_operational_window(self.root, other, self.base.sha(other))
        value.update(reset_operational_window=False, operational_window_sha256=operational['sha256'])
        self.base.put(other, value)
        renewal.primary_admit(self.root, other, self.base.sha(other))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(renewal.primary_operational_window(self.root)['window']['first_selection_sha256'],
                         self.base.sha(selected))
        self.base.cleanup(8)
        self.additional.rebind_cut()
        with self.assertRaises(RuntimeError):
            renewal.activate_operational_window(self.root, other, self.base.sha(other))

    def test_cut_cannot_select_different_source_or_active_failed_stage(self):
        for name, value in [('service_state_active', True),
                ('service_retention', dict(sequence=5, report='retained-services-5.json', sha256='00' * 32)),
                ('previous_stopped_cut', dict(path='wrong', sha256='00' * 32)),
                ('failed_selection', dict(path='wrong', sha256='00' * 32)),
                ('financial_claims_started', True), ('used_prefix', {})]:
            with self.subTest(name=name):
                old = self.additional.inactive[name]
                self.additional.inactive[name] = value; self.additional.pin_inactive_cut()
                with self.assertRaisesRegex(RuntimeError, 'INACTIVE_RESTORE_EXACT_CONTEXT'):
                    renewal.recovery_context(self.root)
                self.additional.inactive[name] = old; self.additional.pin_inactive_cut()
        self.assertFalse((self.directory / 'use-0008.json').exists())

    def test_changed_bob_refuses_before_window_activation(self):
        selected = self.additional.selection(8)
        (self.root / 'restored/bob/recovered-owner-pending').write_bytes(b'changed pending op')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.activate_operational_window(self.root, selected, self.base.sha(selected))
        self.assertIsNone(renewal.primary_operational_window(self.root))
        self.assertFalse((self.directory / 'use-0008.json').exists())

    def test_operational_approval_cannot_expand_scope_or_attempts(self):
        for name, value in [('remaining_attempts', 4), ('maximum_combined_attempts', 11),
                ('first_sequence', 7), ('budget_seconds', 28801), ('cleanup_reserve_seconds', 0),
                ('supersedes_only', 'all_deadlines'), ('native_clock_origin_unchanged', False),
                ('used_prefix', {})]:
            with self.subTest(name=name):
                old = self.additional.approval[name]
                self.additional.approval[name] = value; self.additional.pin_approval()
                selected = self.additional.selection(8)
                with self.assertRaisesRegex(RuntimeError, 'OPERATIONAL_AUTHORIZATION_CONTEXT'):
                    renewal.activate_operational_window(self.root, selected, self.base.sha(selected))
                self.additional.approval[name] = old; self.additional.pin_approval()
        self.assertIsNone(renewal.primary_operational_window(self.root))

    def test_consumed_window_cannot_be_replaced_with_consistent_later_deadline(self):
        selected, operational = self.activate()
        renewal.primary_admit(self.root, selected, self.base.sha(selected))
        self.base.now += 60 * 10**9
        window = dict(operational['window'])
        for name in ('started_monotonic_ns', 'work_deadline_monotonic_ns', 'deadline_monotonic_ns'):
            window[name] += 60 * 10**9
        self.base.put(Path(operational['path']), window)
        with self.assertRaisesRegex(RuntimeError, 'CONSUMED_OPERATIONAL_WINDOW'):
            renewal.recovery_context(self.root, admission=False)


class RebindRecoveryCut(unittest.TestCase):
    def setUp(self):
        self.additional = AdditionalRecovery()
        self.additional.setUp()
        self.addCleanup(self.additional.doCleanups)
        self.base = self.additional.base
        self.root, self.directory = self.additional.root, self.additional.directory
        self.additional.admit(6); self.base.cleanup(6)
        self.additional.stopped_cut(progressed=True)
        self.additional.admit(7)
        self.additional.inactive_cut(); self.additional.approve_window()
        self.additional.admit(8); self.base.cleanup(8)
        self.additional.rebind_cut()

    def test_exact_rebind_cut_binds_nine_and_readonly_allows_owning_progress(self):
        old = {path: path.read_bytes() for path in sorted(self.directory.glob('use-*.json'))}
        context = renewal.recovery_context(self.root)
        self.assertEqual(context['sequence'], 9)
        self.assertEqual(context['previous_cleanup'], 'cleanup-primary-08.json')
        self.assertEqual(context['service_retention']['sequence'], 8)
        self.assertEqual(context['stopped_recovery_cut']['sha256'], renewal.REBIND_RESTORE_CUT_SHA256)
        selected = self.additional.selection(9)
        value = renewal._read(selected); value.pop('stopped_recovery_cut')
        self.base.put(selected, value)
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_RECOVERY_SELECTION_CUT'):
            renewal.primary_admit(self.root, selected, self.base.sha(selected))
        self.additional.admit(9)
        used = renewal._read(self.directory / 'use-0009.json')
        self.assertEqual(used['stopped_recovery_cut_sha256'], renewal.REBIND_RESTORE_CUT_SHA256)
        self.assertEqual(used['operational_window_sha256'], context['operational_window']['sha256'])
        (self.root / 'restored/bob/recovered-owner-pending').write_bytes(b'owning API reconciled original')
        self.base.now = context['operational_window']['window']['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 9)
        self.assertEqual({path: path.read_bytes() for path in old}, old)

    def test_ten_requires_its_exact_successor_cut_after_nine(self):
        self.additional.admit(9); self.base.cleanup(9)
        with self.assertRaises(FileNotFoundError):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0010.json').exists())

    def test_cut_cannot_rollback_source_change_window_or_resolve_unknown(self):
        for name, value in [('service_retention', self.additional.inactive['service_retention']),
                ('operational_window_sha256', '00' * 32), ('used_prefix', {}),
                ('native_fence_outcome', 'NOT_STARTED'), ('native_restore_operation', 'REPLACE_ORIGINAL'),
                ('financial_claims_started', True), ('deadline_renewed', True),
                ('native_fund_transaction', '55' * 32)]:
            with self.subTest(name=name):
                old = self.additional.rebind[name]
                self.additional.rebind[name] = value; self.additional.pin_rebind_cut()
                with self.assertRaisesRegex(RuntimeError, 'REBIND_RESTORE_EXACT_CONTEXT'):
                    renewal.recovery_context(self.root)
                self.additional.rebind[name] = old; self.additional.pin_rebind_cut()
        self.assertFalse((self.directory / 'use-0009.json').exists())

    def test_only_bob_directory_timestamps_may_differ_from_previous_cut(self):
        original = self.additional.rebind['destination_inventory']
        for name, field in [('restored/bob', 'inode'), ('restored/bob/custody-v1', 'size'),
                            ('restored/master/record-0', 'mtime_ns')]:
            with self.subTest(name=name, field=field):
                inventory = json.loads(json.dumps(original)); inventory[name][field] += 1
                self.additional.rebind['destination_inventory'] = inventory; self.additional.pin_rebind_cut()
                with self.assertRaisesRegex(RuntimeError, 'REBIND_RESTORE_EXACT_DESTINATIONS'):
                    renewal.recovery_context(self.root)
                self.additional.rebind['destination_inventory'] = original; self.additional.pin_rebind_cut()

    def test_current_bob_mutation_and_inactive_cleanup_refuse_nine(self):
        cleanup_path = self.root / 'cleanup-primary-08.json'
        cleanup = renewal._read(cleanup_path)
        self.base.put(cleanup_path, dict(cleanup, service_state_active=False))
        self.additional.rebind['previous_cleanup_sha256'] = self.base.sha(cleanup_path)
        self.additional.pin_rebind_cut()
        with self.assertRaisesRegex(RuntimeError, 'REBIND_RESTORE_EXACT_CONTEXT'):
            renewal.recovery_context(self.root)
        self.base.put(cleanup_path, cleanup)
        self.additional.rebind['previous_cleanup_sha256'] = self.base.sha(cleanup_path)
        self.additional.pin_rebind_cut()
        (self.root / 'restored/bob/custody-v1').write_bytes(b'changed custody')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0009.json').exists())


class PrearchiveRecoveryCut(unittest.TestCase):
    def setUp(self):
        self.rebind_fixture = RebindRecoveryCut()
        self.rebind_fixture.setUp()
        self.addCleanup(self.rebind_fixture.doCleanups)
        self.additional = self.rebind_fixture.additional
        self.base = self.additional.base
        self.root, self.directory = self.additional.root, self.additional.directory
        self.additional.admit(9); self.base.cleanup(9)
        self.additional.prearchive_cut()

    def test_final_use_binds_exact_thirty_metadata_and_keeps_ten_cap(self):
        old = {path: path.read_bytes() for path in sorted(self.directory.glob('use-*.json'))}
        context = renewal.recovery_context(self.root)
        self.assertEqual(context['sequence'], 10)
        self.assertEqual(context['service_retention']['sequence'], 9)
        self.assertEqual(context['stopped_recovery_cut']['sha256'], renewal.PREARCHIVE_RESTORE_CUT_SHA256)
        selected = self.additional.selection(10)
        value = renewal._read(selected); value.pop('stopped_recovery_cut')
        self.base.put(selected, value)
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_RECOVERY_SELECTION_CUT'):
            renewal.primary_admit(self.root, selected, self.base.sha(selected))
        self.additional.admit(10)
        used = renewal._read(self.directory / 'use-0010.json')
        self.assertEqual(used['stopped_recovery_cut_sha256'], renewal.PREARCHIVE_RESTORE_CUT_SHA256)
        self.assertEqual(used['operational_window_sha256'], context['operational_window']['sha256'])
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.primary_context(self.root)
        (self.root / 'restored/bob/reconstruction/custody-v1').write_bytes(b'owning native progress')
        self.base.now = context['operational_window']['window']['deadline_monotonic_ns'] + 1
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 10)
        self.assertEqual({path: path.read_bytes() for path in old}, old)
        self.assertFalse((self.directory / 'use-0011.json').exists())

    def test_cut_cannot_add_paths_or_change_existing_metadata_beyond_bob_directory(self):
        original = self.additional.prearchive['destination_inventory']
        for name, field in [('restored/bob', 'inode'), ('restored/bob', 'nlink'),
                ('restored/bob/recovered-owner-pending', 'mtime_ns'),
                ('restored/bob/history-cache', 'nlink'), ('restored/bob/reconstruction/custody-v1', 'mode')]:
            with self.subTest(name=name, field=field):
                changed = json.loads(json.dumps(original)); changed[name][field] += 1
                self.additional.prearchive['destination_inventory'] = changed; self.additional.pin_prearchive_cut()
                with self.assertRaisesRegex(RuntimeError, 'PREARCHIVE_RESTORE_EXACT_DESTINATIONS'):
                    renewal.recovery_context(self.root)
                self.additional.prearchive['destination_inventory'] = original; self.additional.pin_prearchive_cut()
        changed = dict(original, **{'restored/bob/extra': original['restored/bob/custody-v1']})
        self.additional.prearchive['destination_inventory'] = changed; self.additional.pin_prearchive_cut()
        with self.assertRaisesRegex(RuntimeError, 'PREARCHIVE_RESTORE_EXACT_DESTINATIONS'):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0010.json').exists())

    def test_cut_cannot_reset_window_rollback_source_or_replace_unknown_original(self):
        for name, value in [('service_retention', self.additional.rebind['service_retention']),
                ('maximum_combined_attempts', 11), ('next_sequence', 11), ('deadline_renewed', True),
                ('financial_claims_started', True), ('operational_window_sha256', '11' * 32),
                ('native_fence_outcome', 'NO_FENCE'), ('native_restore_operation', 'NEW_RESTORE'),
                ('used_prefix', {}), ('native_fund_transaction', '33' * 32)]:
            with self.subTest(name=name):
                old = self.additional.prearchive[name]
                self.additional.prearchive[name] = value; self.additional.pin_prearchive_cut()
                with self.assertRaisesRegex(RuntimeError, 'PREARCHIVE_RESTORE_EXACT_CONTEXT'):
                    renewal.recovery_context(self.root)
                self.additional.prearchive[name] = old; self.additional.pin_prearchive_cut()
        self.assertFalse((self.directory / 'use-0010.json').exists())

    def test_new_prearchive_directory_mutation_refuses_before_last_use(self):
        (self.root / 'restored/bob/history-cache/unapproved-page').write_bytes(b'inert fixture mutation')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0010.json').exists())

    def test_original_pending_mutation_refuses_before_last_use(self):
        (self.root / 'restored/bob/recovered-owner-pending').write_bytes(b'replaced original intent')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.recovery_context(self.root)
        self.assertFalse((self.directory / 'use-0010.json').exists())


class PostFenceContinuations(unittest.TestCase):
    def setUp(self):
        self.previous = PrearchiveRecoveryCut()
        self.previous.setUp()
        self.addCleanup(self.previous.doCleanups)
        self.additional = self.previous.additional
        self.base = self.additional.base
        self.root, self.directory = self.additional.root, self.additional.directory
        self.additional.admit(10); self.cleanup(10)
        for name, mode in (('readonly-page', 0o400), ('public-page', 0o444)):
            path = self.root / 'restored/bob/history-cache' / name
            path.write_bytes(b'inert retained public DATA'); path.chmod(mode)
        os.link(self.root / 'restored/bob/history-cache/readonly-page',
                self.root / 'restored/bob/history-cache/readonly-page-retained-link')
        previous = self.additional.grant
        self.grant = {k: previous[k] for k in ('root', 'allowed_stage', 'native_fund_transaction',
            'bitcoin_fund_transaction', 'original_authorization_sha256', 'primary_authorization_sha256',
            'original_parent_sha256', 'window_sha256', 'retained_files_sha256', 'restored_master_inventory',
            'original_owner_offline_sha256', 'recovery_view_prepared_sha256', 'constraints')}
        inventory = self.inventory()
        self.grant.update(schema='cec-swaps-s18-post-fence-continuation-authorization-v1',
            authority_message='I authorize 10 more attempts and 2 deadline resets.',
            first_sequence=11, additional_attempts=10, maximum_combined_attempts=20,
            additional_deadline_resets=2, maximum_operational_window_sequence=4,
            budget_seconds=28800, cleanup_reserve_seconds=1800, financial_claims_started=False,
            retained_phase='verified-fence-history-publication-pending',
            native_fence_outcome='VERIFIED_RETAINED_OWNING_API_MUST_RECONCILE',
            native_restore_operation='PRESERVE_ORIGINAL_PENDING_CUSTODY_FENCE_AND_PUBLICATION',
            previous_recovery_authorization_sha256=renewal.ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256,
            used_prefix={p.name: self.base.sha(p) for p in sorted(self.directory.glob('use-*.json'))},
            previous_cleanup='cleanup-primary-10.json',
            previous_cleanup_sha256=self.base.sha(self.root / 'cleanup-primary-10.json'),
            service_retention=dict(sequence=10, report='retained-services-10.json',
                sha256=self.base.sha(self.root / 'retained-services-10.json')),
            current_operational_window=dict(path=str(self.base.selections / 'window-0002.json'),
                sha256=self.base.sha(self.base.selections / 'window-0002.json')),
            restored_destination_inventory=inventory, recorded_monotonic_ns=self.base.now,
            additional_constraints={k: True for k in ('no_new_payment_or_credential', 'no_second_fence',
                'operational_resets_only', 'original_clock_origin_terms_fees_services_limits_unchanged',
                'owning_locked_reconciliation_required', 'preserve_uncertain_history_publication')})
        self.base.patch('POST_FENCE_INITIAL_METADATA_ENTRIES', len(inventory))
        self.base.patch('POST_FENCE_AUTHORIZATION_SHA256', renewal.POST_FENCE_AUTHORIZATION_SHA256)
        self.pin_grant()

    def inventory(self):
        result = {}
        for base in ('restored/master', 'restored/bob'):
            selected = self.root / base
            for path in [selected, *sorted(selected.rglob('*'))]:
                result[str(path.relative_to(self.root))] = renewal._primary_master_metadata(path)
        return result

    def pin_grant(self):
        path = self.directory / 'primary-0005.json'
        self.base.put(path, self.grant)
        renewal.POST_FENCE_AUTHORIZATION_SHA256 = self.base.sha(path)

    def cleanup(self, sequence):
        self.base.cleanup(sequence)
        path = self.root / f'cleanup-primary-{sequence:02}.json'
        value = renewal._read(path); value['service_state_active'] = True
        self.base.put(path, value)

    def inactive_cleanup(self, sequence):
        self.base.put(self.root / f'cleanup-primary-{sequence:02}.json', dict(native_stop_complete=True,
            owner_stop_errors=[], service_state_active=False,
            owned_children=[dict(label='s18-restore-retained-services', actual_exit=101, actual_signal=None),
                            dict(label='s18-public-history', actual_exit=0, actual_signal=None)]))

    def selection(self, reset=False):
        renewal.prepare_post_fence_cut(self.root, reset=reset)
        context = renewal.recovery_selection_context(self.root, reset=reset)
        value = dict(schema='cec-swaps-s18-recovery-continuation-v1', root=str(self.root),
            sequence=context['sequence'], stage='captured-inactive-recovery',
            recovery_authorization_sha256=renewal.POST_FENCE_AUTHORIZATION_SHA256,
            post_fence_authorization=str(self.directory / 'primary-0005.json'),
            post_fence_authorization_sha256=renewal.POST_FENCE_AUTHORIZATION_SHA256,
            stopped_recovery_cut=context['stopped_recovery_cut'],
            service_retention=context['service_retention'], **renewal.primary_reset_selection(self.root, reset=reset))
        path = self.base.selections / f"post-fence-selection-{context['sequence']}.json"
        self.base.put(path, value)
        return path

    def admit(self, reset=False):
        selected = self.selection(reset=reset)
        if reset:
            renewal.activate_operational_window(self.root, selected, self.base.sha(selected))
        return renewal.primary_admit(self.root, selected, self.base.sha(selected))

    def test_ten_new_uses_reuse_window_two_and_preserve_first_ten(self):
        old = {p: p.read_bytes() for p in sorted(self.directory.iterdir())}
        for sequence in range(11, 21):
            result = self.admit()
            self.assertEqual(result['sequence'], sequence)
            self.assertEqual(result['maximum_combined_attempts'], 20)
            self.assertEqual(result['operational_window']['path'], str(self.base.selections / 'window-0002.json'))
            used = renewal._read(self.directory / f'use-{sequence:04}.json')
            self.assertEqual(used['operational_window'], result['operational_window']['path'])
            self.cleanup(sequence)
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.primary_context(self.root)
        self.assertEqual({p: p.read_bytes() for p in old}, old)
        self.base.now += 2 * renewal.BUDGET_NS
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 20)

    def test_two_optional_resets_keep_historical_per_use_windows(self):
        self.admit(); self.cleanup(11)
        old_window = renewal.primary_operational_window(self.root)
        self.base.now = old_window['window']['work_deadline_monotonic_ns'] + 1
        with self.assertRaisesRegex(RuntimeError, 'WORK_CUTOFF_OR_LIMIT'):
            renewal.recovery_selection_context(self.root)
        self.admit(reset=True); self.cleanup(12)
        self.assertEqual(renewal.primary_operational_window(self.root)['path'], str(self.base.selections / 'window-0003.json'))
        self.assertEqual(renewal.primary_operational_window(self.root, old_window['path']), old_window)
        self.base.now += renewal.BUDGET_NS
        self.admit(reset=True); self.cleanup(13)
        self.assertEqual(renewal.primary_operational_window(self.root)['path'], str(self.base.selections / 'window-0004.json'))
        with self.assertRaisesRegex(RuntimeError, 'TWO_OPTIONAL_RESETS_ONLY'):
            renewal.primary_reset_selection(self.root, reset=True)
        self.admit(); self.cleanup(14)
        for sequence, number in ((11, 2), (12, 3), (13, 4), (14, 4)):
            used = renewal._read(self.directory / f'use-{sequence:04}.json')
            self.assertEqual(used['operational_window'], str(self.base.selections / f'window-{number:04}.json'))

    def test_new_grant_bound_large_reader_and_exact_scope(self):
        self.grant['metadata_fixture_padding'] = 'x' * 262144
        self.pin_grant()
        self.assertEqual(renewal.recovery_context(self.root)['sequence'], 11)
        for name, value in [('additional_attempts', 11), ('maximum_combined_attempts', 21),
                ('additional_deadline_resets', 3), ('maximum_operational_window_sequence', 5),
                ('native_restore_operation', 'NEW_FENCE'), ('used_prefix', {})]:
            with self.subTest(name=name):
                old = self.grant[name]; self.grant[name] = value; self.pin_grant()
                with self.assertRaisesRegex(RuntimeError, 'POST_FENCE_AUTHORIZATION_CONTEXT'):
                    renewal.recovery_context(self.root)
                self.grant[name] = old; self.pin_grant()

    def test_current_cut_is_idempotent_and_changed_stopped_state_refuses(self):
        self.admit(); self.cleanup(11)
        cut = renewal.prepare_post_fence_cut(self.root)
        self.assertEqual(renewal.prepare_post_fence_cut(self.root), cut)
        path = Path(cut['path']); before = path.read_bytes()
        value = renewal._primary_manifest(path)
        self.base.put(path, dict(value, used_prefix={}))
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_CUT_CONTEXT'):
            renewal.recovery_selection_context(self.root)
        path.write_bytes(before)
        inventory = dict(value['restored_destination_inventory'])
        inventory['restored/source-bob'] = inventory['restored/bob']
        self.base.put(path, dict(value, restored_destination_inventory=inventory))
        with self.assertRaisesRegex(RuntimeError, 'DESTINATION_PATH'):
            renewal.recovery_selection_context(self.root)
        path.write_bytes(before)
        (self.root / 'restored/bob/recovered-owner-pending').write_bytes(b'changed original operation')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.prepare_post_fence_cut(self.root)
        self.assertEqual(path.read_bytes(), before)
        self.assertFalse((self.directory / 'use-0012.json').exists())

    def test_reset_alias_strict_boolean_and_changed_first_anchor_refuse_before_window(self):
        for value in (1, None, 'true'):
            with self.assertRaisesRegex(RuntimeError, 'RESET_BOOLEAN'):
                renewal.primary_reset_selection(self.root, reset=value)
        selected = self.selection(reset=True)
        data = renewal._read(selected)
        self.base.put(selected, dict(data, operational_window=str(self.base.selections) + '/./window-0003.json'))
        with self.assertRaisesRegex(RuntimeError, 'OPERATIONAL_SELECTION'):
            renewal.activate_operational_window(self.root, selected, self.base.sha(selected))
        self.assertFalse((self.base.selections / 'window-0003.json').exists())
        self.base.put(selected, data)
        window = renewal.activate_operational_window(self.root, selected, self.base.sha(selected))
        before = Path(window['path']).read_bytes()
        other = self.base.selections / 'reset-reselection.json'
        self.base.put(other, dict(data, changed_selection=True))
        with self.assertRaisesRegex(RuntimeError, 'FIRST_SELECTION'):
            renewal.activate_operational_window(self.root, other, self.base.sha(other))
        self.assertEqual(Path(window['path']).read_bytes(), before)

    def test_inactive_setup_carries_only_immediate_selected_source_with_unchanged_inventory(self):
        self.admit(); self.inactive_cleanup(11)
        context = renewal.primary_context(self.root)
        self.assertEqual(context['service_retention']['sequence'], 10)
        self.assertEqual(context['inactive_service_carry']['previous_sequence'], 11)
        cut = renewal.prepare_post_fence_cut(self.root)
        value = renewal._primary_manifest(Path(cut['path']))
        self.assertEqual(value['restored_destination_inventory'], self.grant['restored_destination_inventory'])
        self.assertEqual(value['inactive_service_carry'], context['inactive_service_carry'])
        self.admit(); self.inactive_cleanup(12)
        context = renewal.primary_context(self.root)
        self.assertEqual(context['service_retention']['sequence'], 10)
        self.assertEqual(context['inactive_service_carry']['previous_sequence'], 12)
        self.admit()
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 13)
        self.assertFalse((self.root / 'retained-services-11.json').exists())
        self.assertFalse((self.root / 'retained-services-12.json').exists())
        (self.root / 'restored/bob/recovered-owner-pending').write_bytes(b'owning resumed progress')
        self.assertEqual(renewal.recovery_context(self.root, admission=False)['sequence'], 13)

    def test_inactive_setup_cannot_snapshot_new_progress_or_choose_an_archive(self):
        self.admit(); self.inactive_cleanup(11)
        (self.root / 'restored/bob/recovered-owner-pending').write_bytes(b'changed original private state')
        with self.assertRaisesRegex(RuntimeError, 'STOPPED_MASTER_METADATA'):
            renewal.prepare_post_fence_cut(self.root)
        self.assertFalse((self.base.selections / 'stopped-cut-0011.json').exists())
        self.assertFalse((self.directory / 'use-0012.json').exists())

    def test_inactive_carry_rejects_crossed_selection_and_non_setup_children(self):
        self.admit(); self.inactive_cleanup(11)
        cleanup_path = self.root / 'cleanup-primary-11.json'
        cleanup = renewal._read(cleanup_path)
        crossed = dict(cleanup, owned_children=[dict(label='financial-owner', actual_exit=0, actual_signal=None)])
        self.base.put(cleanup_path, crossed)
        with self.assertRaisesRegex(RuntimeError, 'INACTIVE_CARRY_CONTEXT'):
            renewal.primary_context(self.root)
        self.base.put(cleanup_path, cleanup)
        used = renewal._read(self.directory / 'use-0011.json')
        path = Path(used['selection']); original = path.read_bytes()
        path.write_bytes(original + b' ')
        with self.assertRaisesRegex(RuntimeError, 'SELECTION_SHA256'):
            renewal.primary_context(self.root)
        path.write_bytes(original)
        self.assertFalse((self.directory / 'use-0012.json').exists())


class TerminalStartup18(unittest.TestCase):
    def setUp(self):
        self.post = PostFenceContinuations()
        self.post.setUp(); self.addCleanup(self.post.doCleanups)
        self.root, self.base, self.directory = self.post.root, self.post.base, self.post.directory
        for n in range(11, 19):
            self.post.admit(); self.post.cleanup(n)
        self.use_path = self.directory / 'use-0018.json'
        self.used = renewal._read(self.use_path)
        self.selection = Path(self.used['selection'])
        selected = renewal._read(self.selection)
        artifacts = self.root.parent / 'artifacts'; artifacts.mkdir(mode=0o700)
        raw = b'inert executable identity fixture; never executed'
        digest = hashlib.sha256(raw).hexdigest()
        binary = artifacts / digest; binary.write_bytes(raw); binary.chmod(0o500)
        role = dict(bytes=len(raw), sha256=digest)
        source_name = 'crates/cec-wallet/src/swaps_s18_recovered_resident.rs'
        source_pin = dict(bytes=8951, sha256='346ab351525bb40e9fe34b4509311222cd172440116f9e608693ca466976974f')
        host = artifacts / 'host.json'; controller = artifacts / 'controller.json'
        self.base.put(host, dict(roles=dict(wallet_test=role), provenance=dict(
            parent_sha256=self.post.grant['original_parent_sha256'],
            compiled_changed_source={source_name: source_pin}, source_files={source_name: source_pin})))
        self.base.put(controller, dict(roles=dict(wallet_test=role)))
        selected.update(host_build=self.base.sha(host), controller_build=self.base.sha(controller),
                        corrected_source=dict(source_files={source_name: source_pin}))
        self.base.put(self.selection, selected)
        self.used['selection_sha256'] = self.base.sha(self.selection); self.base.put(self.use_path, self.used)
        self.folder = self.root / 'captures/s18-resident-bob-07'; self.folder.mkdir(parents=True, mode=0o700)
        self.base.put(self.folder / 'process.json', dict(label='s18-resident-bob', capture='s18-resident-bob-07',
            pid=777, start_ticks='12345', boot_id=self.base.parent['boot_id'], argv=[str(binary),
            'nam_payments_native::swaps_s18::native_swaps_s18_phase', '--ignored', '--exact', '--nocapture', '--test-threads=1']))
        self.base.put(self.folder / 'wait.json', dict(actual_exit=101, timed_out=False, completed_without_native_ready=True))
        for name, raw in [('stdout', b'\nrunning 1 test\ntest nam_payments_native::swaps_s18::native_swaps_s18_phase ... FAILED\ntest result: FAILED. 0 passed; 1 failed;\n'),
                          ('stderr', b'SWAPS_S18_PHASE_FAIL class=S18_FRESH_RECOVERED_START_PREVIEW\n')]:
            p = self.folder / name; p.write_bytes(raw); p.chmod(0o600)
        self.cleanup_path = self.root / 'cleanup-primary-18.json'
        self.cleanup = renewal._read(self.cleanup_path)
        self.cleanup.update(owner_stop_errors=['OWNER_1_RuntimeError'],
            operational_window_sha256=self.used['operational_window_sha256'], owned_children=[
                dict(label=f'owned-{n}', pid=1000+n, actual_exit=0, actual_signal=None) for n in range(10)] +
                [dict(label='s18-resident-bob', pid=777, actual_exit=101, actual_signal=None)])
        self.base.put(self.cleanup_path, self.cleanup)
        bi=binary.stat()
        self.resolution = dict(schema='cec-swaps-s18-terminal-startup-resolution-v1', root=str(self.root), sequence=18,
            reconciled_error='OWNER_1_RuntimeError', terminal_stage='S18_FRESH_RECOVERED_START_PREVIEW',
            cleanup=dict(path=str(self.cleanup_path), sha256=self.base.sha(self.cleanup_path)),
            use=dict(path=str(self.use_path), sha256=self.base.sha(self.use_path)),
            selection=dict(path=str(self.selection), sha256=self.base.sha(self.selection)),
            parent_sha256=self.post.grant['original_parent_sha256'],
            operational_window=dict(path=self.used['operational_window'], sha256=self.used['operational_window_sha256']),
            service_retention=dict(sequence=18, report='retained-services-18.json',
                sha256=self.base.sha(self.root / 'retained-services-18.json')),
            capture=dict(path=str(self.folder), **{n+'_sha256':self.base.sha(self.folder / n)
                for n in ('process.json','wait.json','stdout','stderr')}),
            host_build=dict(path=str(host),sha256=self.base.sha(host)),
            controller_build=dict(path=str(controller),sha256=self.base.sha(controller)),
            wallet_test=dict(path=str(binary), sha256=digest, bytes=bi.st_size,device=bi.st_dev,inode=bi.st_ino,
                mode=0o500,uid=renewal._primary_mapped_id(bi.st_uid,'/proc/self/uid_map'),nlink=bi.st_nlink,
                mtime_ns=bi.st_mtime_ns,ctime_ns=bi.st_ctime_ns),
            compiled_source=dict(path=source_name,**source_pin,preview_start=3312,preview_propagation=3471,recovered_start_call=3766))
        self.path = self.base.selections / 'terminal-startup-0018.json'
        self.base.patch('TERMINAL_STARTUP_18_SHA256', renewal.TERMINAL_STARTUP_18_SHA256)
        self.pin()

    def pin(self):
        self.base.put(self.path,self.resolution)
        renewal.TERMINAL_STARTUP_18_SHA256=self.base.sha(self.path)

    def test_exact_terminal_preview_failure_allows_nineteen_without_rewriting_cleanup(self):
        before=self.cleanup_path.read_bytes()
        context=renewal.primary_context(self.root)
        self.assertEqual(context['sequence'],19)
        selected=self.post.selection(); value=renewal._read(selected)
        with self.assertRaisesRegex(RuntimeError,'SELECTED_RECONCILIATION'):
            renewal.primary_admit(self.root,selected,self.base.sha(selected))
        value['terminal_startup_reconciliation']=context['terminal_startup_reconciliation']
        self.base.put(selected,value)
        renewal.primary_admit(self.root,selected,self.base.sha(selected))
        self.assertEqual(self.cleanup_path.read_bytes(),before)
        self.assertEqual(renewal._read(self.directory/'use-0019.json')['terminal_startup_reconciliation_sha256'],
                         renewal.TERMINAL_STARTUP_18_SHA256)

    def test_changed_capture_hash_and_wrong_capture_refuse(self):
        p=self.folder/'stderr'; old=p.read_bytes();p.write_bytes(old+b'changed')
        with self.assertRaisesRegex(RuntimeError,'EXACT_CONTEXT'):renewal.primary_context(self.root)
        p.write_bytes(old)
        self.resolution['capture']['path']=str(self.folder.parent/'s18-resident-bob-08');self.pin()
        with self.assertRaisesRegex(RuntimeError,'EXACT_CONTEXT'):renewal.primary_context(self.root)

    def test_unknown_cleanup_error_is_not_reconciled(self):
        self.cleanup['owner_stop_errors'].append('UNKNOWN_SIGNING_OR_STOP')
        self.base.put(self.cleanup_path,self.cleanup)
        self.resolution['cleanup']['sha256']=self.base.sha(self.cleanup_path);self.pin()
        with self.assertRaisesRegex(RuntimeError,'EXACT_CONTEXT'):renewal.primary_context(self.root)

    def test_late_start_failure_or_timeout_cannot_use_preview_resolution(self):
        p=self.folder/'stderr';old=p.read_bytes()
        p.write_bytes(b'SWAPS_S18_PHASE_FAIL class=S18_CURRENT_RECOVERED_RESIDENT_START\n')
        self.resolution['capture']['stderr_sha256']=self.base.sha(p);self.pin()
        with self.assertRaisesRegex(RuntimeError,'BEFORE_ACTOR_START'):renewal.primary_context(self.root)
        p.write_bytes(old);self.resolution['capture']['stderr_sha256']=self.base.sha(p)
        wait=renewal._read(self.folder/'wait.json');wait['timed_out']=True
        self.base.put(self.folder/'wait.json',wait)
        self.resolution['capture']['wait.json_sha256']=self.base.sha(self.folder/'wait.json');self.pin()
        with self.assertRaisesRegex(RuntimeError,'BEFORE_ACTOR_START'):renewal.primary_context(self.root)


class TerminalStartup19(unittest.TestCase):
    def setUp(self):
        self.previous=TerminalStartup18();self.previous.setUp();self.addCleanup(self.previous.doCleanups)
        self.post,self.base,self.root,self.directory=self.previous.post,self.previous.base,self.previous.root,self.previous.directory
        context=renewal.primary_context(self.root)
        path=self.post.selection();selected=renewal._read(path);old_selected=renewal._read(self.previous.selection)
        selected.update(terminal_startup_reconciliation=context['terminal_startup_reconciliation'],
            **{n:old_selected[n] for n in ('host_build','controller_build','corrected_source')})
        self.base.put(path,selected);renewal.primary_admit(self.root,path,self.base.sha(path));self.post.cleanup(19)
        self.use=self.directory/'use-0019.json';used=renewal._read(self.use)
        self.folder=self.root/'captures/s18-resident-bob-08';self.folder.mkdir(mode=0o700)
        process=renewal._read(self.previous.folder/'process.json');process.update(capture='s18-resident-bob-08',pid=778)
        self.base.put(self.folder/'process.json',process)
        self.base.put(self.folder/'wait.json',renewal._read(self.previous.folder/'wait.json'))
        for n in ('stdout','stderr'):
            raw=(self.previous.folder/n).read_bytes()
            if n=='stderr':raw=b'S23_HISTORY_STAGE stage=S18_START_PREVIEW_CHECKPOINT class=NETWORK\n'+raw
            q=self.folder/n;q.write_bytes(raw);q.chmod(0o600)
        self.cleanup_path=self.root/'cleanup-primary-19.json';cleanup=renewal._read(self.cleanup_path)
        cleanup.update(owner_stop_errors=['OWNER_1_RuntimeError'],operational_window_sha256=used['operational_window_sha256'],
            owned_children=[dict(v,pid=778) if v['label']=='s18-resident-bob' else v for v in self.previous.cleanup['owned_children']])
        self.base.put(self.cleanup_path,cleanup)
        self.resolution=dict(self.previous.resolution,sequence=19,
            cleanup=dict(path=str(self.cleanup_path),sha256=self.base.sha(self.cleanup_path)),
            use=dict(path=str(self.use),sha256=self.base.sha(self.use)),
            selection=dict(path=str(path),sha256=self.base.sha(path)),
            service_retention=dict(sequence=19,report='retained-services-19.json',sha256=self.base.sha(self.root/'retained-services-19.json')),
            capture=dict(path=str(self.folder),**{n+'_sha256':self.base.sha(self.folder/n) for n in ('process.json','wait.json','stdout','stderr')}))
        self.path=self.base.selections/'terminal-startup-0019.json'
        self.base.patch('TERMINAL_STARTUP_19_SHA256',renewal.TERMINAL_STARTUP_19_SHA256);self.pin()

    def pin(self):
        self.base.put(self.path,self.resolution);renewal.TERMINAL_STARTUP_19_SHA256=self.base.sha(self.path)

    def test_exact_checkpoint_network_preview_refusal_allows_twenty_preserving_both_cleanups(self):
        old={p:p.read_bytes() for p in (self.previous.cleanup_path,self.cleanup_path)}
        context=renewal.primary_context(self.root);self.assertEqual(context['sequence'],20)
        self.assertEqual(context['terminal_startup_reconciliation']['path'],str(self.path))
        selected=self.post.selection();value=renewal._read(selected)
        value['terminal_startup_reconciliation']=context['terminal_startup_reconciliation'];self.base.put(selected,value)
        renewal.primary_admit(self.root,selected,self.base.sha(selected))
        self.assertEqual(renewal._read(self.directory/'use-0020.json')['terminal_startup_reconciliation_sha256'],renewal.TERMINAL_STARTUP_19_SHA256)
        self.assertEqual({p:p.read_bytes() for p in old},old)
        with self.assertRaisesRegex(RuntimeError,'WORK_CUTOFF_OR_LIMIT'):renewal.primary_context(self.root)

    def test_other_checkpoint_class_or_native_ready_completion_refuses(self):
        p=self.folder/'stderr';original=p.read_bytes();p.write_bytes(original.replace(b'class=NETWORK',b'class=UNKNOWN'))
        self.resolution['capture']['stderr_sha256']=self.base.sha(p);self.pin()
        with self.assertRaisesRegex(RuntimeError,'BEFORE_ACTOR_START'):renewal.primary_context(self.root)
        p.write_bytes(original);self.resolution['capture']['stderr_sha256']=self.base.sha(p)
        wait=renewal._read(self.folder/'wait.json');wait['completed_without_native_ready']=False
        self.base.put(self.folder/'wait.json',wait);self.resolution['capture']['wait.json_sha256']=self.base.sha(self.folder/'wait.json');self.pin()
        with self.assertRaisesRegex(RuntimeError,'BEFORE_ACTOR_START'):renewal.primary_context(self.root)

    def test_eighteen_resolution_cannot_resolve_nineteen(self):
        self.resolution['sequence']=18;self.pin()
        with self.assertRaisesRegex(RuntimeError,'EXACT_CONTEXT'):renewal.primary_context(self.root)
        self.assertFalse((self.directory/'use-0020.json').exists())


class R3GrantSeparation(unittest.TestCase):
    def test_r3_selection_cannot_read_or_reinterpret_r2_continuation_grants(self):
        with patch.dict(os.environ,{'CEC_SWAPS_S18_ROOT':str(renewal.roots.R3)}):
            spec=importlib.util.spec_from_file_location('s18_r3_continuation',Path(__file__).with_name('swaps_s18_continuation.py'))
            selected=importlib.util.module_from_spec(spec);spec.loader.exec_module(selected)
        self.assertEqual(selected.ROOT,renewal.roots.R3)
        with patch.object(selected,'_read') as read:
            with self.assertRaisesRegex(RuntimeError,'R2_CONTINUATION_ONLY'):selected.primary_context(selected.ROOT)
            with self.assertRaisesRegex(RuntimeError,'R2_CONTINUATION_ONLY'):selected.recovery_selection_context(selected.ROOT)
            with self.assertRaisesRegex(RuntimeError,'R2_CONTINUATION_ONLY'):selected.primary_operational_window(selected.ROOT)
            read.assert_not_called()


if __name__ == '__main__':
    unittest.main()
