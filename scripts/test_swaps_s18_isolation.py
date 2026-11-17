"""Inert mount/descriptor/clock checks; no S18 runtime or financial actor."""
import importlib.util
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from unittest.mock import patch
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location('s18_isolation', Path(__file__).with_name('swaps_s18_isolation.py'))
isolation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(isolation)


class RecoveryViewChecks(unittest.TestCase):
    def test_fee_assemble_drops_core_descriptor_env_only_for_non_core_child(self):
        selected = importlib.util.spec_from_file_location('s18_fee_assemble_capture',
            Path(__file__).with_name('nam-payments.py'))
        shared = importlib.util.module_from_spec(selected)
        selected.loader.exec_module(shared)
        with tempfile.TemporaryDirectory(prefix='s18-fee-env-') as temporary:
            root = Path(temporary)
            generator = root / 'inert-assemble'
            generator.write_text('#!' + sys.executable + '\n' + '''import json,os,sys
from pathlib import Path
assert sys.argv[1]=='__p5_assemble'
assert all(name not in os.environ for name in ('CEC_SWAPS_S18_CORE_CMDLINE_FD',
 'CEC_SWAPS_S18_CORE_STAT_FD','CEC_SWAPS_S18_CORE_EXE_FD'))
assert os.environ['RAYON_NUM_THREADS']=='4'
assert json.loads(Path(sys.argv[-2]).read_text())['operation']=='manifest'
Path(sys.argv[-1]).write_text(json.dumps(dict(status='inert-assembled',
 root=os.environ['CEC_SWAPS_S18_ROOT'],unchanged=os.environ['S18_INERT_UNRELATED'])))
''')
            generator.chmod(0o700)
            descriptors = []
            capture = shared.Capture(root / 'captures')
            capture.deadline_ns = time.monotonic_ns() + 5 * 10**9
            journey = shared.Journey.__new__(shared.Journey)
            journey.capture, journey.native_directory, journey.fee_height = capture, root / 'native', 7
            journey.run = SimpleNamespace(binary=lambda role: generator)
            try:
                for name, flags in (('cmdline', os.O_RDONLY), ('stat', os.O_RDONLY), ('exe', os.O_PATH)):
                    descriptors.append(os.open('/proc/self/' + name, flags | os.O_NOFOLLOW | os.O_CLOEXEC))
                identities = [(os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in descriptors]
                core = dict(zip(isolation.CORE_FDS, map(str, descriptors)))
                with patch.object(shared, 'ROOT', root), patch.object(shared, 'SWAPS_S18_ROOTS', (root,)), \
                        patch.dict(os.environ, {**core, 'CEC_SWAPS_S18_ROOT': str(root), 'S18_INERT_UNRELATED': 'retained'}), \
                        patch.object(capture, 'spawn', wraps=capture.spawn) as spawn:
                    self.assertEqual(journey.fee_assemble(dict(operation='manifest', reports_hex=[])),
                        dict(status='inert-assembled', root=str(root), unchanged='retained'))
                    self.assertEqual(spawn.call_args.args[3], ())
                    self.assertTrue(all(os.environ[name] == core[name] for name in isolation.CORE_FDS))
                    self.assertEqual([(os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in descriptors], identities)
                    for supplied in ((), tuple(reversed(descriptors))):
                        with self.subTest(supplied=supplied), self.assertRaisesRegex(RuntimeError,
                                'S18_EXACT_CORE_KERNEL_DESCRIPTORS'):
                            capture.call('must-refuse-core-env', [sys.executable, '-c', 'pass'],
                                dict(os.environ), timeout=1, inherited_fds=supplied)
                    self.assertEqual(spawn.call_count, 1)
            finally:
                capture.stop()
                for fd in descriptors:
                    os.close(fd)

    def standing_fixture(self, root):
        prelaunch = dict(path=str(root / 'prelaunch-selection-0001.json'), sha256='c' * 64)
        context = dict(authorization_path=str(root.parent / 'authority/standing-0001.json'),
            authorization_sha256=isolation.STANDING_AUTHORITY_SHA256,
            parent=dict(root=str(root), prelaunch_selection=prelaunch),
            window=dict(root=str(root), sequence=1, prelaunch_selection_sha256=prelaunch['sha256']),
            window_path=str(root / 'operational-windows/window-0001.json'), window_sha256='a' * 64,
            last_use=dict(root=str(root), ordinal=21, prelaunch_selection=prelaunch),
            last_use_path=str(root / 'live-uses/use-0021.json'), last_use_sha256='b' * 64,
            prelaunch=dict(root=str(root)),
            prepared=dict(files_sha256={name: 'd' * 64 for name in
                ('artifact-bindings.json', 'offline-validation.json', 'reviewed-plan.json')}))
        context.update(active_window=context['window'],active_window_path=context['window_path'],
            active_window_sha256=context['window_sha256'],active_window_chain=[
                dict(path=context['window_path'],sha256=context['window_sha256'])])
        return context

    def test_standing_reset_projects_exact_public_chain_without_original_context_replacement(self):
        root=isolation.R3;context=self.standing_fixture(root)
        chain=context['active_window_chain']+[
            dict(path=str(root/f'operational-windows/window-{n:04}.json'),sha256=str(n)*64) for n in (2,3)]
        context.update(active_window=dict(sequence=3),active_window_path=chain[-1]['path'],
            active_window_sha256=chain[-1]['sha256'],active_window_chain=chain)
        with patch.object(isolation,'ROOT',root),patch.object(isolation,'_standing_authority_reader',return_value=context), \
                patch.object(Path,'read_bytes',side_effect=AssertionError('duplicate body read')):
            metadata=isolation.standing_authority_metadata(root)
            self.assertEqual(metadata[-2:],('operational-windows/window-0002.json','operational-windows/window-0003.json'))
            self.assertEqual(metadata.count('operational-windows/window-0001.json'),1)
            self.assertIn('live-uses/use-0021.json',metadata)
            for changed in (str(isolation.R2/'operational-windows/window-0002.json'),str(root/'w/q/private')):
                context['active_window_chain'][1]=dict(path=changed,sha256='2'*64)
                with self.assertRaisesRegex(RuntimeError,'ACTIVE_WINDOW_REFERENCE'):
                    isolation.standing_authority_metadata(root)

    def test_standing_authority_projects_only_seven_exact_read_only_files(self):
        with tempfile.TemporaryDirectory(prefix='s18-standing-view-') as temporary:
            root = Path(temporary) / 'r3'
            isolation.directory(root)
            context = self.standing_fixture(root)
            expected = (str(root.parent / 'authority/standing-0001.json'),
                'operational-windows/window-0001.json', 'live-uses/use-0021.json',
                'prelaunch-selection-0001.json', 'artifact-bindings.json',
                'offline-validation.json', 'reviewed-plan.json')
            with patch.object(isolation, 'ROOT', root), patch.object(isolation, 'R3', root), \
                    patch.object(isolation, '_standing_authority_reader', return_value=context) as reader:
                selected = isolation.standing_authority_metadata(root)
                self.assertEqual(selected, expected)
                reader.assert_called_once_with(root)
                view = isolation.RecoveryView.__new__(isolation.RecoveryView)
                view.root, view.public_root, view.bindings = root, root / 'view-public', []
                raw = b'{"inert":"public metadata"}'
                for name in selected:
                    source = root / name
                    isolation.directory(source.parent)
                    source.write_bytes(raw)
                    source.chmod(0o600)
                with patch.object(isolation, 'STANDING_AUTHORITY_SHA256', hashlib.sha256(raw).hexdigest()):
                    for name in selected:
                        view.add(name, 'file')
                self.assertEqual(view.bindings, [(name, 'file', False) for name in selected])
                self.assertFalse(any('w/q' in name or name.endswith('/authority') for name in selected))

    def test_standing_metadata_refuses_crossed_paths_pins_and_context_without_body_reads(self):
        root = isolation.R3
        base = self.standing_fixture(root)
        changes = (
            ('authorization_path', str(root.parent / 'fresh-attempts/primary-0005.json')),
            ('authorization_sha256', '0' * 64),
            ('window_path', str(isolation.R2 / 'operational-windows/window-0001.json')),
            ('last_use_path', str(root / 'live-uses/use-0022.json')),
        )
        contexts = []
        for name, value in changes:
            contexts.append({**copy.deepcopy(base), name: value})
        wrong_root = copy.deepcopy(base)
        wrong_root['parent']['root'] = str(isolation.R2)
        contexts.append(wrong_root)
        private = copy.deepcopy(base)
        private['parent']['prelaunch_selection']['path'] = str(root / 'w/q/private')
        contexts.append(private)
        alias = copy.deepcopy(base)
        alias['parent']['prelaunch_selection']['path'] = str(root) + '/./prelaunch-selection-0001.json'
        contexts.append(alias)
        with patch.object(isolation, 'ROOT', root), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('unexpected body read')):
            for context in contexts:
                with patch.object(isolation, '_standing_authority_reader', return_value=context), \
                        self.assertRaises(RuntimeError):
                    isolation.standing_authority_metadata(root)
            with patch.object(isolation, '_standing_authority_reader', side_effect=AssertionError('R3 authority used by R2')):
                self.assertEqual(isolation.standing_authority_metadata(isolation.R2), ())

    def test_accepted_operation_projects_only_consumed_selection_use_and_provider_plan(self):
        with tempfile.TemporaryDirectory(prefix='s18-accepted-operation-') as temporary:
            root = Path(temporary)
            plan = root / 'provider-plan'
            plan.write_bytes(b'inert checked provider metadata')
            selected = dict(schema='cec-swaps-s18-r3-funded-continuation-v1', root=str(root), sequence=27,
                stage='accepted-native-claim-uncertain-before-payout', parent_sha256='a' * 64,
                window_sha256='b' * 64, authorization_sha256=isolation.STANDING_AUTHORITY_SHA256,
                retained={'provider-plan': hashlib.sha256(plan.read_bytes()).hexdigest()})
            raw = json.dumps(selected).encode()
            pin = hashlib.sha256(raw).hexdigest()
            path = root / f'live-continuations/selection-0027-{pin[:16]}.json'
            isolation.directory(path.parent)
            path.write_bytes(raw)
            used_path = root / 'live-uses/use-0027.json'
            isolation.directory(used_path.parent)
            used = dict(schema='cec-swaps-s18-r3-funded-use-v1', root=str(root), ordinal=27,
                selection=dict(path=str(path), sha256=pin), parent_sha256=selected['parent_sha256'],
                window_sha256=selected['window_sha256'], authorization_sha256=selected['authorization_sha256'])
            used_path.write_text(json.dumps(used))
            with patch.multiple(isolation, ROOT=root, R3=root), patch.dict(os.environ,
                    {'CEC_SWAPS_S18_OPERATION_SELECTION': str(path), 'CEC_SWAPS_S18_OPERATION_SELECTION_SHA256': pin}):
                self.assertEqual(isolation.accepted_operation_metadata(root, selected),
                    (str(path.relative_to(root)), 'live-uses/use-0027.json', 'provider-plan'))
                used['selection']['sha256'] = '0' * 64
                used_path.write_text(json.dumps(used))
                with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_ACCEPTED_OPERATION_USE'):
                    isolation.accepted_operation_metadata(root, selected)
                used['selection']['sha256'] = pin
                used['scheduling_window'] = dict(path=str(root/'operational-windows/window-0002.json'),sha256='f'*64)
                used_path.write_text(json.dumps(used))
                with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_OPERATION_SCHEDULING_USE'):
                    isolation.accepted_operation_metadata(root, selected)
                used.pop('scheduling_window')
                used_path.write_text(json.dumps(used))
                plan.write_bytes(b'changed plan')
                with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_ACCEPTED_PROVIDER_PLAN'):
                    isolation.accepted_operation_metadata(root, selected)

    def test_accepted_operation_missing_provider_plan_pin_refuses_before_metadata_reads(self):
        root = isolation.R3
        selected = dict(schema='cec-swaps-s18-r3-funded-continuation-v1', root=str(root), sequence=28,
            stage='accepted-native-claim-uncertain-before-payout', retained={})
        with patch.object(isolation, 'ROOT', root), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('metadata body read before missing-pin refusal')):
            with self.assertRaisesRegex(RuntimeError, '^S18_VIEW_ACCEPTED_PROVIDER_PLAN_PIN$'):
                isolation.accepted_operation_metadata(root, selected)

    def continuation_fixture(self, root):
        isolation.directory(root / 'recovery-view/public-root')
        records = {
            'original-owner-offline.json': dict(schema='cec-swaps-s18-device-loss-v1', root=str(root)),
            'recovery-view/prepared.json': dict(schema='cec-swaps-s18-recovery-view-v1',
                root=str(root), public_root=str(root / 'recovery-view/public-root')),
        }
        selection = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=5,
            stage='captured-inactive-recovery', root=str(root))
        for (relative, value), field in zip(records.items(),
                ('original_owner_offline_sha256', 'recovery_view_prepared_sha256')):
            raw = json.dumps(value).encode()
            (root / relative).write_bytes(raw)
            selection[field] = hashlib.sha256(raw).hexdigest()
        return selection

    def test_r3_funded_reopen_selects_new_view_and_projects_pinned_original_completion(self):
        with tempfile.TemporaryDirectory(prefix='s18-restored-view-') as temporary:
            root = Path(temporary)
            selected = {**self.continuation_fixture(root),
                'schema': 'cec-swaps-s18-r3-funded-continuation-v1', 'sequence': 22,
                'stage': 'restored-ready-before-claims'}
            original = root / 'recovery-view/public-root/native-activation-complete.json'
            raw = json.dumps(dict(schema='cec-swaps-s18-native-activation-v1',
                disk_reopened=True, writer_generation=2, actors_started=0)).encode()
            original.write_bytes(raw)
            selected['retained'] = {str(original.relative_to(root)): hashlib.sha256(raw).hexdigest()}
            with patch.object(isolation, 'ROOT', root), patch.object(isolation, 'R3', root):
                target = isolation.selected_view_directory(root, selected)
                self.assertEqual(target, root / 'recovery-view-live-0022')
                self.assertEqual(isolation.completed_activation_projection(root, selected),
                    ((str(original), 'native-activation-complete.json', hashlib.sha256(raw).hexdigest()),))
                successor = {**selected, 'sequence': 23}
                next_view = isolation.selected_view_directory(root, successor)
                self.assertEqual(next_view, root / 'recovery-view-live-0023')
                self.assertEqual(isolation.completed_activation_projection(root, successor),
                                 isolation.completed_activation_projection(root, selected))
                for sequence in (24, 1001):
                    current = {**selected, 'sequence': sequence}
                    self.assertEqual(isolation.selected_view_directory(root, current),
                                     root / f'recovery-view-live-{sequence:04}')
                    self.assertEqual(isolation.completed_activation_projection(root, current),
                                     isolation.completed_activation_projection(root, selected))
                claimed = {**selected, 'sequence': 25, 'stage': 'bitcoin-claim-confirmed-before-native-claim'}
                self.assertEqual(isolation.selected_view_directory(root, claimed), root / 'recovery-view-live-0025')
                self.assertEqual(isolation.completed_activation_projection(root, claimed),
                                 isolation.completed_activation_projection(root, selected))
                with self.assertRaises(RuntimeError):
                    isolation.selected_view_directory(root, {**claimed, 'sequence': 24})
                denied = {**selected, 'sequence': 26, 'stage': 'public-secret-observed-manual-denial-before-native-review'}
                self.assertEqual(isolation.selected_view_directory(root, denied), root / 'recovery-view-live-0026')
                self.assertEqual(isolation.completed_activation_projection(root, denied),
                                 isolation.completed_activation_projection(root, selected))
                with self.assertRaises(RuntimeError):
                    isolation.selected_view_directory(root, {**denied, 'sequence': 25})
                accepted = {**selected, 'sequence': 27, 'stage': 'accepted-native-claim-uncertain-before-payout'}
                self.assertEqual(isolation.selected_view_directory(root, accepted), root / 'recovery-view-live-0027')
                self.assertEqual(isolation.completed_activation_projection(root, accepted),
                                 isolation.completed_activation_projection(root, selected))
                with self.assertRaises(RuntimeError):
                    isolation.selected_view_directory(root, {**accepted, 'sequence': 26})
                for changed in (dict(sequence=21), dict(sequence=True), dict(sequence=24.0), dict(sequence='24'),
                        dict(stage='captured-inactive-recovery'), dict(root=str(isolation.R2))):
                    with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                        isolation.selected_view_directory(root, {**selected, **changed})
                isolation.directory(target)
                (target / 'retained').write_bytes(b'preserve')
                with patch.object(isolation, 'standing_authority_metadata', return_value=()), \
                        patch.object(isolation, 'namespace_context', return_value=({}, False)), \
                        self.assertRaisesRegex(RuntimeError, 'S18_VIEW_NEVER_REPLACE_RETAINED_VIEW'):
                    isolation.RecoveryView(root, continuation_selection=selected)
                self.assertEqual(original.read_bytes(), raw)
                self.assertEqual((target / 'retained').read_bytes(), b'preserve')
                self.assertFalse(next_view.exists())
                isolation.directory(next_view)
                (next_view / 'retained').write_bytes(b'preserve-next')
                with patch.object(isolation, 'standing_authority_metadata', return_value=()), \
                        patch.object(isolation, 'namespace_context', return_value=({}, False)), \
                        self.assertRaisesRegex(RuntimeError, 'S18_VIEW_NEVER_REPLACE_RETAINED_VIEW'):
                    isolation.RecoveryView(root, continuation_selection=successor)
                self.assertEqual((target / 'retained').read_bytes(), b'preserve')
                self.assertEqual((next_view / 'retained').read_bytes(), b'preserve-next')
                with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_ORIGINAL_ACTIVATION_CHANGED'):
                    isolation.completed_activation_projection(root, {**selected, 'retained': {
                        str(original.relative_to(root)): '0' * 64}})

    def test_exact_fifth_recovery_view_preserves_old_view_and_no_clobber(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-selector-') as temporary:
            root = Path(temporary)
            selection = self.continuation_fixture(root)
            original = (root / 'recovery-view/prepared.json').read_bytes()
            with patch.object(isolation, 'ROOT', root), patch.object(isolation, 'R2', root):
                self.assertEqual(isolation.selected_view_directory(root), root / 'recovery-view')
                selected = isolation.selected_view_directory(root, selection)
                self.assertEqual(selected, root / 'recovery-view-primary-05')
                self.assertFalse(selected.exists())
                isolation.directory(selected)
                (selected / 'retained').write_bytes(b'keep')
                with patch.object(isolation, 'namespace_context', return_value=({}, False)):
                    for choice in (None, selection):
                        with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_NEVER_REPLACE_RETAINED_VIEW'):
                            isolation.RecoveryView(root, continuation_selection=choice)
            self.assertEqual((root / 'recovery-view/prepared.json').read_bytes(), original)
            self.assertEqual((selected / 'retained').read_bytes(), b'keep')

    def test_recovery_view_continuation_refuses_other_scope_or_changed_public_pin(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-refusals-') as temporary:
            root = Path(temporary)
            selection = self.continuation_fixture(root)
            with patch.object(isolation, 'ROOT', root), patch.object(isolation, 'R2', root):
                for field, value in (('sequence', 4), ('sequence', True),
                        ('stage', 'funded-resume'), ('schema', 'other'), ('root', str(root / 'other')),
                        ('original_owner_offline_sha256', '0' * 64),
                        ('recovery_view_prepared_sha256', 'A' * 64)):
                    with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                        isolation.selected_view_directory(root, {**selection, field: value})
                (root / 'recovery-view/prepared.json').write_bytes(b'changed')
                with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_CONTINUATION_RECORD_CHANGED'):
                    isolation.selected_view_directory(root, selection)

    def test_recovery_view_slots_are_bounded_at_twenty(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-slots-') as temporary:
            root = Path(temporary)
            selection = self.continuation_fixture(root)
            with patch.object(isolation, 'ROOT', root), patch.object(isolation, 'R2', root):
                for sequence in range(5, 21):
                    self.assertEqual(isolation.selected_view_directory(root,
                        {**selection, 'sequence': sequence}), root / f'recovery-view-primary-{sequence:02}')
                for sequence in (4, 21, True, 20.0, '20'):
                    with self.subTest(sequence=sequence), self.assertRaisesRegex(RuntimeError,
                            'S18_VIEW_EXACT_RECOVERY_CONTINUATION'):
                        isolation.selected_view_directory(root, {**selection, 'sequence': sequence})

    def test_tenth_recovery_view_cannot_overwrite_any_retained_view(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-tenth-') as temporary:
            root = Path(temporary)
            selection = {**self.continuation_fixture(root), 'sequence': 10}
            for sequence in range(5, 11):
                path = root / f'recovery-view-primary-{sequence:02}'
                isolation.directory(path)
                (path / 'retained').write_bytes(bytes([sequence]))
            with patch.object(isolation, 'ROOT', root), patch.object(isolation, 'R2', root), \
                    patch.object(isolation, 'namespace_context', return_value=({}, False)), \
                    self.assertRaisesRegex(RuntimeError, 'S18_VIEW_NEVER_REPLACE_RETAINED_VIEW'):
                isolation.RecoveryView(root, continuation_selection=selection)
            for sequence in range(5, 11):
                self.assertEqual((root / f'recovery-view-primary-{sequence:02}/retained').read_bytes(),
                                 bytes([sequence]))

    def test_primary_window_metadata_is_exact_and_only_for_approved_slots(self):
        root = isolation.ROOT
        window = root / 'primary-continuations/window-0002.json'
        authorization = root / 'primary-continuations/authorization-window-0002.json'
        selected = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=8,
            operational_window=str(window), operational_authorization=str(authorization),
            operational_authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256,
            reset_operational_window=True)
        active = dict(path=str(window), sha256='a' * 64,
            window=dict(authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256))
        with patch.object(isolation, '_primary_window_reader', return_value=active) as reader:
            self.assertEqual(isolation.primary_window_metadata(root, None), ())
            self.assertEqual(isolation.primary_window_metadata(root, dict(sequence=7)), ())
            self.assertEqual(isolation.primary_window_metadata(root, selected),
                ('primary-continuations/authorization-window-0002.json',
                 'primary-continuations/window-0002.json'))
            for sequence in (9, 10):
                current = {**selected, 'sequence': sequence, 'reset_operational_window': False,
                           'operational_window_sha256': active['sha256']}
                self.assertEqual(len(isolation.primary_window_metadata(root, current)), 2)
            for sequence in (11, 20):
                current = {**selected, 'sequence': sequence, 'reset_operational_window': False,
                           'operational_window_sha256': active['sha256']}
                self.assertEqual(isolation.primary_window_metadata(root, current),
                    ('primary-continuations/authorization-window-0002.json',
                     'primary-continuations/window-0002.json',
                     str(root.parent / 'fresh-attempts/primary-0005.json')))
            self.assertEqual(reader.call_count, 5)

    def test_primary_window_metadata_refuses_reset_cycles_changed_pins_and_other_paths(self):
        root = isolation.ROOT
        window = root / 'primary-continuations/window-0002.json'
        selected = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=8,
            operational_window=str(window),
            operational_authorization=str(root / 'primary-continuations/authorization-window-0002.json'),
            operational_authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256,
            reset_operational_window=True)
        active = dict(path=str(window), sha256='a' * 64,
            window=dict(authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256))
        with patch.object(isolation, '_primary_window_reader', return_value=active):
            for changed in (dict(sequence=7), dict(sequence=21), dict(reset_operational_window=1),
                    dict(operational_window=str(root / 'continuations/window-0002.json')),
                    dict(operational_authorization_sha256='0' * 64),
                    dict(operational_window_sha256=active['sha256']),
                    dict(sequence=9, reset_operational_window=False, operational_window_sha256='0' * 64)):
                with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                    isolation.primary_window_metadata(root, {**selected, **changed})
        with patch.object(isolation, '_primary_window_reader', return_value=None), self.assertRaises(RuntimeError):
            isolation.primary_window_metadata(root, selected)

    def test_optional_primary_resets_select_only_windows_three_and_four(self):
        root = isolation.ROOT
        grant = root.parent / 'fresh-attempts/primary-0005.json'
        for number in (3, 4):
            window = root / f'primary-continuations/window-{number:04}.json'
            selected = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=11,
                operational_window=str(window), operational_authorization=str(grant),
                operational_authorization_sha256=isolation.PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256,
                reset_operational_window=True, previous_operational_window_sha256='b' * 64)
            active = dict(path=str(window), sha256='a' * 64,
                window=dict(authorization_sha256=isolation.PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256))
            with patch.object(isolation, '_primary_window_reader', return_value=active) as reader:
                self.assertEqual(isolation.primary_window_metadata(root, selected),
                    (str(grant), f'primary-continuations/window-{number:04}.json'))
                reader.assert_called_once_with(root, window)
                for changed in (dict(sequence=10), dict(previous_operational_window_sha256=None),
                        dict(operational_window_sha256=active['sha256']),
                        dict(operational_window=str(root / 'primary-continuations/window-0005.json'))):
                    with self.subTest(number=number, changed=changed), self.assertRaises(RuntimeError):
                        isolation.primary_window_metadata(root, {**selected, **changed})

    def test_external_primary_grant_mount_is_one_exact_pinned_read_only_file(self):
        with tempfile.TemporaryDirectory(prefix='s18-external-grant-') as temporary:
            root = Path(temporary) / 'r2'
            isolation.directory(root)
            grant = root.parent / 'fresh-attempts/primary-0005.json'
            isolation.directory(grant.parent)
            # The approved metadata includes retained public inventory pins and
            # exceeds 64 KiB; match the native reader's bounded 2 MiB contract.
            raw = b'inert public authorization' + b'x' * (128 * 1024)
            grant.write_bytes(raw)
            view = isolation.RecoveryView.__new__(isolation.RecoveryView)
            view.root, view.bindings = root, []
            with patch.object(isolation, 'R2', root), \
                    patch.object(isolation, 'PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256', hashlib.sha256(raw).hexdigest()):
                view.add(str(grant), 'file')
                self.assertEqual(view.bindings, [(str(grant), 'file', False)])
                for path, kind, writable in ((str(grant), 'file', True),
                        (str(grant.parent), 'directory', False),
                        (str(grant.with_name('other.json')), 'file', False)):
                    with self.assertRaises(RuntimeError):
                        view.add(path, kind, writable)
            with patch.object(isolation, 'R2', root), \
                    self.assertRaisesRegex(RuntimeError, 'S18_VIEW_EXTERNAL_PRIMARY_GRANT_PIN'):
                view.add(str(grant), 'file')

    def test_r3_fresh_view_selection_refuses_r2_continuation_authority(self):
        selected = importlib.util.spec_from_file_location('s18_isolation_r3', isolation.__file__)
        view = importlib.util.module_from_spec(selected)
        with patch.dict(os.environ, {'CEC_SWAPS_S18_ROOT': str(isolation.R3)}):
            selected.loader.exec_module(view)
        self.assertEqual(view.ROOT, isolation.R3)
        self.assertEqual(view.selected_view_directory(view.ROOT), view.ROOT / 'recovery-view')
        sentinel = object()
        with patch.object(view, 'RecoveryView', return_value=sentinel) as constructor:
            self.assertIs(view.prepare(view.R3), sentinel)
            constructor.assert_called_once_with(view.R3, None, None)
            with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_EXACT_ROOT'):
                view.prepare(view.R2)
        recovery = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=5,
            stage='captured-inactive-recovery', root=str(view.R3))
        with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_EXACT_RECOVERY_CONTINUATION'):
            view.selected_view_directory(view.R3, recovery)
        external = view.RecoveryView.__new__(view.RecoveryView)
        external.root, external.bindings = view.R3, []
        with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_EXACT_EXTERNAL_PRIMARY_GRANT'):
            external.add(str(view.R3.parent / 'fresh-attempts/primary-0005.json'), 'file')
        primary = dict(recovery, sequence=11, operational_window=str(view.R3 / 'primary-continuations/window-0002.json'))
        with patch.object(view, '_primary_window_reader', side_effect=AssertionError('R2 authority read')):
            with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_EXACT_PRIMARY_WINDOW_SELECTION'):
                view.primary_window_metadata(view.R3, primary)

    def test_r3_final_inputs_refuse_cross_root_receipts_snapshots_and_replay(self):
        selected = importlib.util.spec_from_file_location('s18_final_r3',
            Path(isolation.__file__).with_name('swaps_s18_final.py'))
        final = importlib.util.module_from_spec(selected)
        with patch.dict(os.environ, {'CEC_SWAPS_S18_ROOT': str(isolation.R3)}), \
                patch.object(sys, 'path', [str(Path(isolation.__file__).parent), *sys.path]):
            selected.loader.exec_module(final)
        self.assertEqual(final.ROOT, isolation.R3)
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('cross-root read')):
            for path in (final.R2 / 'receipt-verification.json', final.R2 / 'history/commit-1.json',
                    final.R2 / 's18-initial-reopened-owner-0-snapshot.json',
                    final.R2.parent / 'fresh-attempts/primary-0005.json'):
                with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, 'S18_FINAL_EXACT_INPUT_PATH'):
                    final.Inputs().read(path)
            with self.assertRaisesRegex(RuntimeError, 'S18_FINAL_EXACT_INPUT_PATH'):
                final._snapshot(final.Inputs(), [final.R2 / 'snapshot.json'] * 3, 'initial')
            journey = SimpleNamespace(native_directory=final.R2 / 'native', residents={})
            with self.assertRaisesRegex(RuntimeError, 'S18_FINAL_STOPPED_EXACT_JOURNEY'):
                final.verify(journey)
        with self.assertRaisesRegex(RuntimeError, 'S18_FINAL_R2_CONTINUATION_SCOPE'):
            final._uses_renewal_window(dict(schema='cec-swaps-s18-controller-continuation-v1', sequence=11))

    def test_shared_s18_clock_uses_in_place_updates(self):
        selected = importlib.util.spec_from_file_location('s18_shared_clock', Path(__file__).with_name('nam-payments.py'))
        shared = importlib.util.module_from_spec(selected)
        selected.loader.exec_module(shared)
        development = isolation.ROOT.parent / 'development'
        development.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='isolation-clock-', dir=development) as temporary:
            root = Path(temporary)
            (root / 'limits.json').write_text(json.dumps(dict(funded_seconds=604800)))
            journey = shared.Journey.__new__(shared.Journey)
            journey.stop_clock = threading.Event()
            journey.clock_error = None
            observed = []
            original = os.pwrite
            def write(descriptor, raw, offset):
                observed.append((os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino))
                return original(descriptor, raw, offset)
            with patch.object(shared, 'ROOT', root), patch.object(shared, 'SWAPS_S18_ROOTS', (root,)), \
                    patch.object(os, 'pwrite', write), patch.object(os, 'replace', side_effect=AssertionError('clock inode replaced')):
                try:
                    journey.clock()
                    self.assertGreaterEqual(len(observed), 1)
                    info = (root / 'clock').stat()
                    self.assertEqual(set(observed), {(info.st_dev, info.st_ino)})
                    self.assertEqual(info.st_size, 8)
                finally:
                    journey.stop_clock.set()
                    journey.clock_thread.join(timeout=2)
            self.assertFalse(journey.clock_thread.is_alive())

    def test_recovery_ipc_requires_private_empty_tmpfs(self):
        with tempfile.TemporaryDirectory(prefix='s18-ipc-', dir='/dev/shm') as temporary:
            root = Path(temporary)
            path = root / 'ipc'
            isolation.directory(path)
            identity = isolation.recovery_ipc_identity(root, empty=True)
            (path / 'unexpected').write_bytes(b'inert')
            self.assertEqual(isolation.recovery_ipc_identity(root), identity)
            with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_RECOVERY_IPC_INITIAL_EMPTY'):
                isolation.recovery_ipc_identity(root, empty=True)
            path.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_PRIVATE_RECOVERY_IPC'):
                isolation.recovery_ipc_identity(root)
            path.chmod(0o700)
            with patch.object(isolation.subprocess, 'check_output', return_value=b'ef53'), \
                    self.assertRaisesRegex(RuntimeError, 'S18_VIEW_RECOVERY_IPC_TMPFS'):
                isolation.recovery_ipc_identity(root)

    def test_recovery_ipc_socket_is_shared_across_actual_view_mount(self):
        # Same outer/selected user namespaces and actual view wrapper as the
        # controller; only one inert tmpfs directory and an echo socket exist.
        socket_bytes = len(os.fsencode(isolation.ROOT / 'ipc/bob.sock'))
        self.assertEqual(socket_bytes, 102)
        self.assertLess(socket_bytes, 108)
        code = r'''
import hashlib,importlib.util,json,os,select,socket,subprocess,sys,tempfile
from pathlib import Path
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path)
 value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
isolation=load('s18_ipc_view',sys.argv[1])
namespace=load('s18_ipc_namespace',sys.argv[2])
execution=namespace.SharedNamespace()
try:
 with tempfile.TemporaryDirectory(prefix='s18-ipc-view-') as temporary:
  base=Path(temporary);padding=len(os.fsencode(isolation.ROOT))-len(os.fsencode(base))-1
  assert padding>0
  root=base/('r'*padding);isolation.directory(root/'ipc')
  assert len(os.fsencode(root/'ipc/bob.sock'))==len(os.fsencode(isolation.ROOT/'ipc/bob.sock'))==102
  (root/'clock').write_bytes(bytes(8))
  view=isolation.RecoveryView.__new__(isolation.RecoveryView)
  view.root=root;view.namespace,view.same_userns=isolation.namespace_context()
  view.execution_namespace=execution;view.closed=False;view.bindings=[]
  view.directory=root/'recovery-view-live-0022';isolation.directory(view.directory)
  view.public_root=Path(sys.argv[3])/'public-root'
  isolation.directory(view.public_root/'q')
  assert subprocess.check_output(['/usr/bin/stat','-f','-c','%t',str(view.public_root)]).strip()!=b'1021994'
  info=(root/'clock').stat();view.clock_identity=(info.st_dev,info.st_ino)
  view.recovery_ipc_identity=isolation.recovery_ipc_identity(root,empty=True)
  view.add('ipc','directory',writable=True)
  isolation.directory(root/'public-contacts/p')
  cipher=root/'public-contacts/p/receive-key.cipher';cipher.write_bytes(b'inert-selected-cipher');cipher.chmod(0o600)
  view.add('public-contacts/p/receive-key.cipher','file')
  isolation.directory(root/'w/q');(root/'w/q/private-source').write_bytes(b'excluded-inert-source')
  activation=root/'recovery-view/public-root/native-activation-complete.json'
  isolation.directory(activation.parent)
  activation_raw=json.dumps(dict(schema='cec-swaps-s18-native-activation-v1',disk_reopened=True,
   writer_generation=2,actors_started=0)).encode()
  activation.write_bytes(activation_raw);activation.chmod(0o600)
  view.projections=((str(activation),'native-activation-complete.json',hashlib.sha256(activation_raw).hexdigest()),)
  with socket.socket(socket.AF_UNIX) as server:
   server.bind(str(root/'ipc/bob.sock'));server.listen(1);server.settimeout(3)
   child=r"""import json,os,socket,subprocess,sys
from pathlib import Path
root=Path(sys.argv[1]);identity=tuple(map(int,sys.argv[2:4]))
info=(root/'ipc').stat();assert (info.st_dev,info.st_ino)==identity
assert info.st_mode&0o777==0o700
assert subprocess.check_output(['/usr/bin/stat','-f','-c','%t',str(root/'ipc')]).strip()==b'1021994'
contact=root/'public-contacts/p/receive-key.cipher'
assert contact.read_bytes()==b'inert-selected-cipher'
assert contact.parent.stat().st_mode&0o777==0o700
assert subprocess.check_output(['/usr/bin/stat','-f','-c','%t',str(contact.parent)]).strip()==b'1021994'
try:contact.write_bytes(b'refused')
except OSError:pass
else:raise AssertionError('cipher is not read-only')
assert not (root/'w/q').exists()
activation=root/'native-activation-complete.json'
assert json.loads(activation.read_bytes())==dict(schema='cec-swaps-s18-native-activation-v1',
 disk_reopened=True,writer_generation=2,actors_started=0)
assert not (root/'recovery-view').exists()
try:activation.write_bytes(b'refused')
except OSError:pass
else:raise AssertionError('original activation projection is not read-only')
status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert os.geteuid()==1000 and int(status['NoNewPrivs'])==1
assert all(int(status[name],16)==0 for name in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb'))
with socket.socket(socket.AF_UNIX) as channel:
 channel.settimeout(3);channel.connect(str(root/'ipc/bob.sock'))
 channel.sendall(b'shared-tmpfs');assert channel.recv(32)==b'exact-socket'
print(json.dumps(dict(status='PASS',same_tmpfs_inode=True,caps_zero=True,cipher_parent_tmpfs=True)))
"""
   process=subprocess.Popen(view.wrapper([sys.executable,'-B','-c',child,str(root),*map(str,view.recovery_ipc_identity)]),
    pass_fds=(execution.descriptor,),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   try:
    with server.accept()[0] as channel:
     channel.settimeout(3);assert channel.recv(32)==b'shared-tmpfs';channel.sendall(b'exact-socket')
    stdout,stderr=process.communicate(timeout=5)
    assert process.returncode==0,stderr
    assert json.loads(stdout)==dict(status='PASS',same_tmpfs_inode=True,caps_zero=True,cipher_parent_tmpfs=True)
    assert cipher.read_bytes()==b'inert-selected-cipher'
    assert activation.read_bytes()==activation_raw
   finally:
    if process.poll() is None:process.kill();process.communicate(timeout=3)
  print(json.dumps(dict(status='PASS',actual_view_wrapper=True,shared_tmpfs_socket=True,cipher_parent_tmpfs=True)))
finally:execution.close()
'''
        with tempfile.TemporaryDirectory(prefix='s18-contact-view-', dir=isolation.C) as physical:
            command = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--bind', physical, physical,
                '--unshare-user', '--uid', '0', '--gid', '0', '--unshare-pid', '--unshare-net',
                '--die-with-parent', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
                '--cap-drop', 'ALL', '--cap-add', 'CAP_SYS_ADMIN', '--cap-add', 'CAP_SETPCAP',
                '--cap-add', 'CAP_SETFCAP', sys.executable, '-B', '-c', code,
                str(Path(isolation.__file__).resolve()),
                str(Path(isolation.__file__).with_name('swaps_s18_namespace.py').resolve()), physical]
            completed = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout),
            dict(status='PASS', actual_view_wrapper=True, shared_tmpfs_socket=True, cipher_parent_tmpfs=True))

    def test_saved_view_denies_originals_proc_and_fds_and_keeps_clock_live(self):
        development = isolation.ROOT.parent / 'development'
        development.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.assertFalse(isolation.ROOT.exists())
        with tempfile.TemporaryDirectory(prefix='isolation-inert-', dir='/dev/shm') as temporary:
            root = Path(temporary) / 'shadow-root'
            isolation.directory(root)
            for relative in isolation.PUBLIC_FILES:
                target = root / relative
                isolation.directory(target.parent)
                target.write_bytes(b'inert-public')
                target.chmod(0o600)
            isolation.directory(root / 'ipc')
            for relative in ('history', 'recovery-inputs', 'checkpoints'):
                isolation.directory(root / relative)
                (root / relative / 'saved').write_bytes(b'inert-saved-material')
            bundle = b'PNDRS08B\x02\x00\x20' + b'a' * 32
            for owner in ('p', 'q', 'r'):
                target = root / 'public-contacts' / owner
                isolation.directory(target)
                for name in ('receive-bundle', 'change-bundle', 'receive-key.cipher', 'change-key.cipher'):
                    (target / name).write_bytes(bundle)
            route_digest = hashlib.sha256((root / 'public-contacts/p/receive-key.cipher').read_bytes()).hexdigest()
            self.assertNotEqual(route_digest, bundle[11:43].hex())
            enrollment = root / 'q/routes' / route_digest / 'enrollment'
            isolation.directory(enrollment.parent)
            enrollment.write_bytes(b'inert-route')
            originals = list(isolation.DENIED) + ['q/sa/key', 'q/sa/database',
                'q/ra/key', 'q/ra/database', 'q/rb/key', 'q/rb/database',
                'core/data/regtest/wallets/private']
            for relative in originals:
                target = root / relative
                isolation.directory(target.parent)
                if relative in isolation.DENIED and not relative.endswith('.json'):
                    isolation.directory(target)
                    (target / 'private-source').write_bytes(b'inert-private-source')
                else:
                    target.write_bytes(b'inert-private-source')
                    target.chmod(0o600)
            (root / 'clock').write_bytes((1).to_bytes(8, 'big'))
            sources = []
            source_fd = os.open(root / 'w/q', os.O_RDONLY)
            try:
                for relative in isolation.PUBLIC_SOCKETS:
                    target = root / relative
                    isolation.directory(target.parent)
                    descriptor = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        channel = socket.socket(socket.AF_UNIX)
                        channel.bind(f'/proc/self/fd/{descriptor}/{target.name}')
                        sources.append(channel)
                    finally:
                        os.close(descriptor)
                view = isolation.RecoveryView(root)
                self.assertEqual(view.alice_digest, route_digest)
                code = '''import json,os,time,subprocess
from pathlib import Path
root=Path(os.environ['S18_INERT_ROOT'])
for name in json.loads(os.environ['S18_INERT_DENIED']):
 assert not (root/name).exists(),name
for process in Path('/proc').iterdir():
 if not process.name.isdigit():continue
 for name in json.loads(os.environ['S18_INERT_DENIED']):
  assert not (process/'root'/str(root/name).lstrip('/')).exists(),name
 try:entries=list((process/'fd').iterdir())
 except (FileNotFoundError,PermissionError):continue
 for entry in entries:
  try:target=os.readlink(entry)
  except FileNotFoundError:continue
  assert not any(target.startswith(str(root/name)) for name in json.loads(os.environ['S18_INERT_DENIED'])),target
assert os.geteuid()==int(os.environ['S18_INERT_UID'])
assert os.readlink('/proc/self/ns/pid')!=os.environ['S18_INERT_PARENT_PIDNS']
parent=Path('/proc',os.environ['S18_INERT_PARENT_PID'])
assert not parent.exists() or os.readlink(parent/'ns/pid')!=os.environ['S18_INERT_PARENT_PIDNS']
status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert all(int(status[name],16)==0 for name in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
assert int(status['NoNewPrivs'])==1
assert (root/'recovery-inputs/saved').read_bytes()==b'inert-saved-material'
assert (root/'checkpoints/saved').read_bytes()==b'inert-saved-material'
assert (root/'public-contacts/p/receive-bundle').read_bytes().startswith(b'PNDRS08B\\x02')
for name in ('q/c.sock','q/sa/m.sock','q/sb/m.sock','q/ra/m.sock','q/rb/m.sock'):assert (root/name).is_socket()
for name in ('q/own-receive-enrollment','q/own-receive-original','q/sender-original','q/ra/config','q/rb/config'):
 assert (root/name).read_bytes()==b'inert-public'
assert subprocess.check_output(['stat','-f','-c','%t',str(root/'q')]).strip()==b'1021994'
assert (root/'q/routes'/os.environ['S18_INERT_ROUTE']/'enrollment').read_bytes()==b'inert-route'
for name in ('runtime.json','controller-parent.json','recovery-inputs/saved','core/data/bitcoin.conf',
             'q/own-receive-enrollment','q/own-receive-original','q/sender-original','q/ra/config','q/rb/config'):
 try:(root/name).write_bytes(b'refused')
 except OSError:pass
 else:raise AssertionError('readonly '+name)
(root/'recovery-results/ready').write_text('ready')
end=time.monotonic()+5
while int.from_bytes((root/'clock').read_bytes(),'big')!=2:
 assert time.monotonic()<end,'clock did not advance'
 time.sleep(.01)
(root/'q/current-scratch').write_text('private guest scratch')
(root/'recovery-inputs/native-check/check').write_text('allowed scratch')
print(json.dumps(dict(status='PASS',private_pid=True,source_denied=True,clock_advanced=True)))
'''
                environment = {**os.environ, 'S18_INERT_ROOT': str(root), 'S18_INERT_DENIED': json.dumps(originals),
                    'S18_INERT_UID': str(os.geteuid()), 'S18_INERT_PARENT_PID': str(os.getpid()),
                    'S18_INERT_PARENT_PIDNS': os.readlink('/proc/self/ns/pid'), 'S18_INERT_ROUTE': route_digest}
                process = subprocess.Popen(view.wrapper([sys.executable, '-c', code]), env=environment,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, pass_fds=(source_fd,),
                    start_new_session=True, cwd=root / 'w/q')
                try:
                    end = time.monotonic() + 5
                    while not (root / 'recovery-results/ready').exists() and process.poll() is None:
                        self.assertLess(time.monotonic(), end)
                        time.sleep(.01)
                    with (root / 'clock').open('r+b', buffering=0) as stream:
                        self.assertEqual(os.pwrite(stream.fileno(), (2).to_bytes(8, 'big'), 0), 8)
                        os.fsync(stream.fileno())
                    stdout, stderr = process.communicate(timeout=10)
                    self.assertEqual(process.returncode, 0, stderr)
                    self.assertEqual(json.loads(stdout)['status'], 'PASS')
                    self.assertFalse((root / 'q/current-scratch').exists())
                    self.assertFalse((view.public_root / 'q/current-scratch').exists())
                    selected = importlib.util.spec_from_file_location('s18_shared_capture', Path(__file__).with_name('nam-payments.py'))
                    shared = importlib.util.module_from_spec(selected)
                    selected.loader.exec_module(shared)
                    capture = shared.Capture(root / 'captures')
                    capture.deadline_ns = time.monotonic_ns() + 5 * 10**9
                    callbacks = []
                    probe = '''import os,socket,struct
s=socket.socket(fileno=int(os.environ['CEC_NAM_NATIVE_READY_FD']))
pid,uid,gid=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
assert pid==0 and uid==os.geteuid()
assert os.environ['CEC_NAM_NATIVE_READY_LAUNCHER']=='bwrap-private-pid'
n=bytes.fromhex(os.environ['CEC_NAM_NATIVE_READY_NONCE'])
s.sendall(b'R'+n+bytes([1]));reply=b''
while len(reply)<34:reply+=s.recv(34-len(reply))
assert reply==b'G'+n+bytes([1])
s.close()
'''
                    env = {**environment, 'CEC_SWAPS_S18_ROOT': str(root), 'CEC_NAM_NATIVE_READY_NONCE': 'ab' * 32}
                    try:
                        with patch.object(shared, 'ROOT', root), patch.object(shared, 'SWAPS_S18_ROOTS', (root,)):
                            capture.call('inert-private-pid-ready', view.wrapper([sys.executable, '-c', probe]),
                                env, timeout=5, native_ready=callbacks.append,
                                native_ready_deadline_ns=capture.deadline_ns)
                        self.assertEqual(callbacks, [capture.deadline_ns / 1e9])
                        if view.same_userns:
                            shim = Path(isolation.__file__).with_name('swaps_s18_cap_drop.py')
                            analogue = subprocess.Popen([sys.executable, '-B', str(shim), '--', '/usr/bin/sleep', '15'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                            descriptors = []
                            try:
                                end = time.monotonic() + 2
                                while os.readlink(f'/proc/{analogue.pid}/exe') != '/usr/bin/sleep':
                                    self.assertLess(time.monotonic(), end)
                                    self.assertIsNone(analogue.poll())
                                    time.sleep(.01)
                                for kind in ('cmdline', 'stat', 'exe'):
                                    flags = os.O_PATH if kind == 'exe' else os.O_RDONLY
                                    descriptors.append(os.open(f'/proc/{analogue.pid}/{kind}', flags | os.O_NOFOLLOW | os.O_CLOEXEC))
                                core_env = {**env, **dict(zip(isolation.CORE_FDS, map(str, descriptors)))}
                                core_probe = '''import os
from pathlib import Path
cmd=int(os.environ['CEC_SWAPS_S18_CORE_CMDLINE_FD'])
st=int(os.environ['CEC_SWAPS_S18_CORE_STAT_FD'])
exe=int(os.environ['CEC_SWAPS_S18_CORE_EXE_FD'])
assert os.pread(cmd,4096,0).startswith(b'/usr/bin/sleep\\0')
assert b'(sleep)' in os.pread(st,4096,0)
assert os.readlink('',dir_fd=exe)=='/usr/bin/sleep'
assert os.readlink('/proc/self/ns/user')==os.environ['CEC_SWAPS_S18_SAME_USERNS']
status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert all(int(status[name],16)==0 for name in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
assert int(status['NoNewPrivs'])==1
'''
                                with patch.object(shared, 'ROOT', root), patch.object(shared, 'SWAPS_S18_ROOTS', (root,)):
                                    capture.call('inert-current-kernel-files', view.wrapper([sys.executable, '-c', core_probe]),
                                        core_env, timeout=5, inherited_fds=tuple(descriptors))
                                    with self.assertRaisesRegex(RuntimeError, 'S18_EXACT_CORE_KERNEL_DESCRIPTORS'):
                                        capture.call('inert-crossed-fds', view.wrapper([sys.executable, '-c', 'pass']),
                                            core_env, timeout=5, inherited_fds=tuple(reversed(descriptors)))
                            finally:
                                for descriptor in descriptors:
                                    os.close(descriptor)
                                analogue.terminate()
                                analogue.communicate(timeout=5)
                    finally:
                        rows = capture.stop()
                    report = view.cleanup(rows)
                    self.assertTrue(report.is_file())
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
            finally:
                os.close(source_fd)
                for source in sources:
                    source.close()
        self.assertFalse(isolation.ROOT.exists())


if __name__ == '__main__':
    unittest.main()
