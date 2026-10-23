"""Pure successor session selectors; no private state, processes or Tor."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
import sys
from unittest.mock import patch

import cec_s23_gated_tor as gate


class ReadSessionTests(unittest.TestCase):
    def test_exact_cold23_uses_new_outer_pin_without_reinterpreting_cold22(self):
        original = copy.deepcopy(gate.PROFILES)
        for index, stage, generation, mapping in ((21, 'cold', '08', 9),
                (22, 'cold', '09', 9), (23, 'cold', '10', 12),
                (23, 'receive-accounting', '09', 9), (24, 'cold', '09', 9)):
            profile = gate.recovery_profile(gate.RECOVERY_SESSIONS /
                f'storage-recovery-{index:04}/tor-selection.json', stage)
            self.assertEqual(profile['runtime_config'], gate.ORIGINAL /
                f'control/runtime-gated-storage-recovery-{generation}.json')
            self.assertEqual(profile['runtime_selection'], gate.ORIGINAL /
                f'control/native-runtime-gated-storage-recovery-{generation}.json')
            self.assertEqual(profile['mapping_generation'], mapping)
            self.assertEqual(profile['service_mapping_generation'], 8)
            if index >= 22:
                self.assertEqual(profile['backends_file'], gate.ORIGINAL /
                    f'control/tor-backends-gated-storage-recovery-{generation}.json')
            if stage == 'cold':
                self.assertEqual(profile['seconds'], original['cold21']['seconds'])
                self.assertEqual(profile['ports'], list(range(81, 87)))
                record = dict(profile, config_generation=3)
                record.update(state=str(profile['state']), backends_file=str(profile['backends_file']))
                gate.arguments(record, record['seconds'], False, record['control_name'],
                    mapping, 3, record['state'], record['backends_file'])
                with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_ARGUMENTS'):
                    gate.arguments(record, record['seconds'], False, record['control_name'],
                        9 if mapping == 10 else 10, 3, record['state'], record['backends_file'])
        self.assertEqual(gate.PROFILES, original)

    def test_recovery_runtime_preserves_consumed_prefix_and_separates_private_resume(self):
        for index, generation in ((1, '01'), (2, '01'), (3, '01'), (4, '03'), (5, '03'), (6, '04'), (7, '04'), (9, '04'), (10, '05'), (11, '05'), (12, '06'), (13, '06'), (14, '06'), (15, '06')):
            path = gate.RECOVERY_SESSIONS / f'storage-recovery-{index:04}' / 'tor-selection.json'
            profile = gate.recovery_profile(path, 'completion')
            self.assertEqual(profile['runtime_config'], gate.ORIGINAL /
                f'control/runtime-gated-storage-recovery-{generation}.json')
            self.assertEqual(profile['runtime_selection'], gate.ORIGINAL /
                f'control/native-runtime-gated-storage-recovery-{generation}.json')
            self.assertEqual(profile['workload_seconds'], gate.PROFILES['completion19']['workload_seconds'])

        # Inert selectors prove attempt IDs do not become continuation debits.
        for index, stage, logical, actual, limits in (
                (14, 'receive-accounting', 20, 23, [7200, 8460, 8500]),
                (15, 'cold', 21, 24, [10800, 12060, 12100])):
            profile = gate.recovery_profile(gate.RECOVERY_SESSIONS /
                f'storage-recovery-{index:04}/tor-selection.json', stage)
            bindings = {key:'11'*32 for key in ('runtime_config_sha256',
                'runtime_selection_sha256','execution_sources_sha256','candidate_sha256')}
            event = {'stage':stage,'phase':stage,'attempt_id':profile['attempt_id'],
                'attempt_index':index,'result':None,'result_sha256':None,
                'admission':{'phase_limits_seconds':limits,'continuation_index':logical,
                             'actual_continuation_debit':actual}}
            value = {'schema':'cec-pndr-s23-gated-authority-v3','bindings':bindings,
                'retained_continuations':{'debited':logical},'actual_continuations':{'debited':actual}}
            selector = SimpleNamespace(SCHEMA_V3=value['schema'],RECOVERY_LIMITS={stage:limits},
                                       active_recovery_attempt=lambda _:event)
            record = dict(bindings,phase=profile['phase'],stage=stage,
                attempt_id=profile['attempt_id'],attempt_index=index,debit_index=logical)
            self.assertEqual(profile['debit_index'],logical)
            self.assertEqual(profile['workload_seconds'],limits[0])
            self.assertEqual(profile['outer_capture_seconds'],limits[2])
            self.assertEqual(gate.active_recovery_authority(value,record,selector),event)
            value['actual_continuations']['debited'] = index
            with self.assertRaises(RuntimeError):
                gate.active_recovery_authority(value,record,selector)

    def test_exact_successor_paths_preserve_historical_profile(self):
        historical = copy.deepcopy(gate.PROFILES['observer'])
        for index in (2, 3, 99, 100):
            path = gate.READ_SESSIONS / f'read-session-{index:02}' / 'tor-selection.json'
            profile = gate.read_session_profile(path)
            self.assertEqual(profile['session_index'], index)
            self.assertEqual(profile['control_name'], f'gated-observe-{index:02}')
            self.assertEqual(profile['state'], historical['state'])
            self.assertEqual(profile['root'], gate.ORIGINAL)
        self.assertEqual(gate.PROFILES['observer'], historical)
        for relative in ('read-session-01/tor-selection.json',
                         'read-session-002/tor-selection.json',
                         'read-session-02/other.json',
                         'other/read-session-02/tor-selection.json',
                         'read-session-02/../read-session-02/tor-selection.json'):
            with self.subTest(path=relative), self.assertRaises(RuntimeError):
                gate.read_session_profile(gate.READ_SESSIONS / relative)

    def fixture(self):
        admission = {'session_index': 2, 'phase_limits_seconds': [1800, 600]}
        event = {'admission': admission, 'result': None, 'result_sha256': None}
        bindings = {name: str(index) * 64 for index, name in enumerate(
            ('runtime_config_sha256', 'runtime_selection_sha256', 'execution_sources_sha256'), 1)}
        value = {'schema': 'cec-pndr-s23-gated-authority-v2', 'state': 'RUNNING',
                 'execution_authorized': True, 'phase': 'provider-observation',
                 'events': [{'historical': 'failed-preserved'}, event], 'bindings': bindings,
                 'provider_observation_sessions_reserved': 2}
        record = {'session_index': 2, **bindings}
        selector = SimpleNamespace(validate=lambda value: None,
            read_event=lambda value, index: value['events'][-1])
        return value, record, selector

    def test_active_read_is_exact_and_has_unchanged_limits(self):
        value, record, selector = self.fixture()
        self.assertEqual(gate.active_authority(value, record, selector,
                         'provider-observation', read=True), value['events'][-1])
        mutations = ({'state': 'STOPPED'}, {'execution_authorized': False},
                     {'provider_observation_sessions_reserved': 3},
                     {'phase': 'completion'})
        for changed in mutations:
            with self.subTest(change=changed), self.assertRaises(RuntimeError):
                gate.active_authority(value | changed, record, selector,
                                      'provider-observation', read=True)
        for key, bad in (('session_index', 3), ('phase_limits_seconds', [1801, 600])):
            changed = copy.deepcopy(value)
            changed['events'][-1]['admission'][key] = bad
            with self.assertRaises(RuntimeError):
                gate.active_authority(changed, record, selector, 'provider-observation', read=True)
        changed = copy.deepcopy(value)
        changed['events'][-1]['result'] = {'status': 'PASS'}
        with self.assertRaises(RuntimeError):
            gate.active_authority(changed, record, selector, 'provider-observation', read=True)

    def test_full_validator_failure_is_not_bypassed(self):
        value, record, selector = self.fixture()
        def refuse(value):
            raise ValueError('synthetic invalid authority')
        selector.validate = refuse
        with self.assertRaises(ValueError):
            gate.active_authority(value, record, selector, 'provider-observation', read=True)

    def test_real_v2_ledger_selects_read_and_financial_after_extra_failed_read(self):
        support = gate.AUTHORITY_SELECTOR.parent
        sys.path.insert(0, str(support))
        import gated_completion_authority as authority
        from test_gated_completion_authority import startup_fixture, startup_admission, startup_result, recovery
        value, _, _, _ = startup_fixture()
        running = authority.reserve_read(authority.encoded(value), authority.encoded(startup_admission(value)))
        record = dict(running['bindings'], session_index=2)
        gate.active_authority(running, record, authority, 'provider-observation', read=True)
        failed = authority.finish(authority.encoded(running),
                                  authority.encoded(startup_result(running, 'FAIL')))
        bindings = dict(failed['bindings'], execution_sources_sha256='59' * 32)
        admission = startup_admission(failed, bindings=bindings,
                    repair=recovery(authority.read_event(failed, 2), 2))
        running = authority.reserve_read(authority.encoded(failed), authority.encoded(admission))
        record = dict(running['bindings'], session_index=3)
        gate.active_authority(running, record, authority, 'provider-observation', read=True)
        value = authority.finish(authority.encoded(running), authority.encoded(startup_result(running)))
        financial = authority.reserve(authority.encoded(value), 'completion',
                                      authority.encoded(startup_admission(value)))
        record = dict(financial['bindings'], phase='completion19',
                      schema='cec-pndr-s23-gated-tor-selection-v2')
        gate.financial_authority(financial, record, selector=authority)
        self.assertEqual(financial['retained_continuations']['debited'], 19)
        self.assertGreater(len(financial['events']), 19 - 16)

    def test_selection_admits_pinned_v2_read_and_rejects_wrong_session(self):
        from test_cec_tor_service import GatedSelectionTests
        fixture = GatedSelectionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        sys.path.insert(0, str(gate.AUTHORITY_SELECTOR.parent))
        import gated_completion_authority as authority
        from test_gated_completion_authority import startup_fixture, startup_admission
        value, old, report, kwargs = startup_fixture()
        record = fixture.records['observer'] | {
            'schema': 'cec-pndr-s23-gated-tor-selection-v2', 'session_index': 2,
            'control_name': 'gated-observe-02', 'authority_file': str(fixture.base / 'authority.json'),
            'authority_selector_file': str(gate.AUTHORITY_SELECTOR),
            'authority_selector_sha256': fixture.digest(gate.AUTHORITY_SELECTOR),
            'execution_sources_sha256': value['bindings']['execution_sources_sha256']}
        kwargs['bindings'].update({key: record[key] for key in
                    ('runtime_config_sha256', 'runtime_selection_sha256')})
        value = authority.startup_successor(authority.encoded(old), authority.encoded(report), **kwargs)
        value = authority.reserve_read(authority.encoded(value), authority.encoded(startup_admission(value)))
        fixture.write(Path(record['authority_file']), value)
        sessions = fixture.base / 'sessions'
        selection = sessions / 'read-session-02/tor-selection.json'
        selection.parent.mkdir(parents=True, mode=0o700)
        fixture.write(selection, record)
        with patch.object(gate, 'READ_SESSIONS', sessions), \
             patch.object(gate, 'AUTHORITY', Path(record['authority_file'])):
            self.assertEqual(gate.admit(selection, fixture.digest(selection)), record)
            # Pre-debit validation accepts the pure prospective reservation;
            # ordinary admission still checks the actual stopped/live file.
            stale = dict(value, state='STOPPED', execution_authorized=False)
            fixture.write(Path(record['authority_file']), stale)
            before = Path(record['authority_file']).read_bytes()
            with self.assertRaises(ValueError):
                gate.admit(selection, fixture.digest(selection))
            self.assertEqual(gate.admit(selection, fixture.digest(selection),
                                       prospective_authority=value), record)
            self.assertEqual(Path(record['authority_file']).read_bytes(), before)
            with self.assertRaisesRegex(RuntimeError, 'PROSPECTIVE_HOST_ONLY'):
                gate.admit(selection, fixture.digest(selection), inside=True,
                           prospective_authority=value)
            fixture.write(selection, record | {'session_index': 3})
            with self.assertRaises(RuntimeError):
                gate.admit(selection, fixture.digest(selection), prospective_authority=value)


class RecoverySessionTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(gate.AUTHORITY_SELECTOR.parent))
        import gated_completion_authority as authority
        import test_gated_completion_authority as fixtures
        self.authority, self.fixtures = authority, fixtures

    def advance(self, value):
        g, f = self.authority, self.fixtures
        running = g.reserve_recovery(g.encoded(value), value['stage'], g.encoded(f.storage_admission(value)))
        return g.finish_recovery(g.encoded(running), g.encoded(f.storage_result(running)))

    def test_attempt_paths_are_canonical_and_preserve_old_profiles(self):
        old = copy.deepcopy(gate.PROFILES)
        for stage in ('recovery-observation', 'completion', 'receive-accounting', 'cold'):
            read = stage == 'recovery-observation'
            profile = gate.recovery_profile(gate.RECOVERY_SESSIONS /
                'storage-recovery-0002/tor-selection.json', stage, 3 if read else None)
            self.assertEqual(profile['attempt_id'], 'storage-recovery-0002')
            self.assertEqual(profile['control_name'], 'gated-recovery-0002')
            self.assertEqual(profile['state'], old['observer']['state'])
            self.assertEqual(profile['runtime_config'], gate.ORIGINAL /
                             'control/runtime-gated-storage-recovery-01.json')
            self.assertEqual(profile.get('ports', [81, 83]), [81, 83] if read else list(range(81, 87)))
        for index, generation in ((3,'01'),(5,'03'),(6,'04'),(9,'04'),(11,'05'),(12,'06'),(13,'06')):
            profile = gate.recovery_profile(gate.RECOVERY_SESSIONS /
                f'storage-recovery-{index:04}/tor-selection.json', 'recovery-observation', 5)
            self.assertEqual(profile['runtime_config'], gate.ORIGINAL /
                f'control/runtime-gated-storage-recovery-{generation}.json')
            self.assertEqual(profile['runtime_selection'], gate.ORIGINAL /
                f'control/native-runtime-gated-storage-recovery-{generation}.json')
        self.assertEqual(gate.PROFILES, old)
        for name in ('storage-recovery-0000', 'storage-recovery-1', 'storage-recovery-00001',
                     'other/storage-recovery-0001', 'storage-recovery-0001/../storage-recovery-0001'):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                gate.recovery_profile(gate.RECOVERY_SESSIONS / name / 'tor-selection.json',
                                      'recovery-observation', 3)
        with self.assertRaises(RuntimeError):
            gate.recovery_profile(gate.RECOVERY_SESSIONS /
                'storage-recovery-0001/tor-selection.json', 'storage-audit', 3)

    def test_real_v3_attempts_gate_read_and_financial_without_reactivating_read2(self):
        g, f = self.authority, self.fixtures
        value, old, _, _ = f.storage_fixture()
        historical = g.encoded(g.reservation_snapshot(old, 'provider-observation', 2))
        for stage in g.RECOVERY_STAGES:
            running = g.reserve_recovery(g.encoded(value), stage, g.encoded(f.storage_admission(value)))
            event = running['attempts'][-1]
            if stage != 'storage-audit':
                profile = gate.recovery_profile(gate.RECOVERY_SESSIONS / event['attempt_id'] /
                    'tor-selection.json', stage, event['read_session_index'])
                record = dict(running['bindings'], **{key: profile[key] for key in
                    ('phase', 'stage', 'attempt_id', 'attempt_index')},
                    schema='cec-pndr-s23-gated-tor-selection-v3')
                if stage == 'recovery-observation':
                    record['session_index'] = event['read_session_index']
                else:
                    record['debit_index'] = profile['debit_index']
                self.assertEqual(gate.active_recovery_authority(running, record, g), event)
                for change in ({'attempt_index': 99}, {'attempt_id': 'storage-recovery-0099'},
                               {'stage': 'cold' if stage != 'cold' else 'completion'}):
                    with self.subTest(stage=stage, change=change), self.assertRaises(RuntimeError):
                        gate.active_recovery_authority(running, record | change, g)
                if stage == 'recovery-observation':
                    with self.assertRaises(RuntimeError):
                        gate.active_recovery_authority(running, record | {'session_index': 2}, g)
                    with self.assertRaises((ValueError, RuntimeError)):
                        gate.active_authority(running, record, g, 'provider-observation', read=True)
                else:
                    gate.financial_authority(running, record, selector=g)
            value = g.finish_recovery(g.encoded(running), g.encoded(f.storage_result(running)))
        self.assertEqual(g.encoded(g.reservation_snapshot(value, 'provider-observation', 2)), historical)
        with self.assertRaises(ValueError):
            gate.active_recovery_authority(value, record, g)

    def test_recovery_selection_admits_only_exact_live_attempt_and_read_ports(self):
        from test_cec_tor_service import GatedSelectionTests
        fixture = GatedSelectionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        g, f = self.authority, self.fixtures
        _, _, args, kwargs = f.storage_fixture()
        record = fixture.records['observer'] | {
            'schema': 'cec-pndr-s23-gated-tor-selection-v3', 'stage': 'recovery-observation',
            'attempt_index': 2, 'attempt_id': 'storage-recovery-0002', 'session_index': 3,
            'control_name': 'gated-recovery-0002',
            'authority_file': str(fixture.base / 'authority.json'),
            'authority_selector_file': str(gate.AUTHORITY_SELECTOR),
            'authority_selector_sha256': fixture.digest(gate.AUTHORITY_SELECTOR),
            'execution_sources_sha256': kwargs['bindings']['execution_sources_sha256']}
        runtime = json.loads(Path(record['runtime_config']).read_bytes())
        origin = json.loads(Path(record['runtime_selection']).read_bytes())
        runtime_path = fixture.original / 'control/runtime-gated-storage-recovery-01.json'
        origin_path = runtime_path.with_name('native-runtime-gated-storage-recovery-01.json')
        origin_path.parent.mkdir(mode=0o700)
        fixture.write(origin_path, origin | {
            'reviewed_selection_file': 'runtime-selection-review-gated-storage-recovery-01.json'})
        fixture.write(runtime_path, runtime | {'runtime_selection': str(origin_path),
                                               'runtime_selection_sha256': fixture.digest(origin_path)})
        record.update(runtime_config=str(runtime_path), runtime_selection=str(origin_path),
                      runtime_config_sha256=fixture.digest(runtime_path),
                      runtime_selection_sha256=fixture.digest(origin_path))
        kwargs['bindings'].update({name: record[name] for name in
                                  ('runtime_config_sha256', 'runtime_selection_sha256')})
        value = self.advance(g.storage_recovery_successor(*args, **kwargs))
        value = g.reserve_recovery(g.encoded(value), value['stage'], g.encoded(f.storage_admission(value)))
        fixture.write(Path(record['authority_file']), value)
        sessions = fixture.base / 'recovery'
        selection = sessions / 'storage-recovery-0002/tor-selection.json'
        selection.parent.mkdir(parents=True, mode=0o700)
        fixture.write(selection, record)
        with patch.object(gate, 'RECOVERY_SESSIONS', sessions), \
             patch.object(gate, 'AUTHORITY', Path(record['authority_file'])):
            self.assertEqual(gate.admit(selection, fixture.digest(selection)), record)
            self.assertNotIn('authority_sha256', record)
            for change in ({'session_index': 2}, {'attempt_index': 3},
                           {'ports': list(range(81, 87))},
                           {'authority_sha256': '0' * 64},
                           {'schema': 'cec-pndr-s23-gated-tor-selection-v2'}):
                fixture.write(selection, record | change)
                with self.subTest(change=change), self.assertRaises(RuntimeError):
                    gate.admit(selection, fixture.digest(selection))
            fixture.write(selection, record)
            stopped = g.finish_recovery(g.encoded(value), g.encoded(f.storage_result(value, 'FAIL')))
            fixture.write(Path(record['authority_file']), stopped)
            with self.assertRaises(ValueError):
                gate.admit(selection, fixture.digest(selection))
            self.assertEqual(gate.admit(selection, fixture.digest(selection),
                                       prospective_authority=value), record)

    def test_actual_recovery_runtime_review_admission_uses_exact_profile_generation(self):
        from test_cec_tor_service import GatedSelectionTests
        fixture = GatedSelectionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        g, f = self.authority, self.fixtures
        template = fixture.records['observer']
        runtime = json.loads(Path(template['runtime_config']).read_bytes())
        origin = json.loads(Path(template['runtime_selection']).read_bytes())
        (fixture.original / 'control').mkdir(mode=0o700)
        sessions = fixture.base / 'recovery'
        cases = ((7, '04', f.terminal_retention_storage_fixture()[2:]),
                 (11, '05', f.completed_tail_storage_fixture()[1:]))
        for index, generation, (args, kwargs) in cases:
            runtime_path = fixture.original / f'control/runtime-gated-storage-recovery-{generation}.json'
            origin_path = runtime_path.with_name(f'native-runtime-gated-storage-recovery-{generation}.json')
            selection = sessions / f'storage-recovery-{index:04}/tor-selection.json'
            selection.parent.mkdir(parents=True, mode=0o700)
            authority_path = fixture.base / f'authority-{index}.json'
            for reviewed in (generation, '05' if generation == '04' else '04'):
                with self.subTest(attempt=index, runtime=generation, review=reviewed):
                    fixture.write(origin_path, origin | {'reviewed_selection_file':
                        f'runtime-selection-review-gated-storage-recovery-{reviewed}.json'})
                    fixture.write(runtime_path, runtime | {'runtime_selection': str(origin_path),
                        'runtime_selection_sha256': fixture.digest(origin_path)})
                    record = template | {
                        'schema': 'cec-pndr-s23-gated-tor-selection-v3',
                        'stage': 'recovery-observation', 'attempt_index': index,
                        'attempt_id': f'storage-recovery-{index:04}',
                        'control_name': f'gated-recovery-{index:04}',
                        'runtime_config': str(runtime_path), 'runtime_selection': str(origin_path),
                        'runtime_config_sha256': fixture.digest(runtime_path),
                        'runtime_selection_sha256': fixture.digest(origin_path),
                        'authority_file': str(authority_path),
                        'authority_selector_file': str(gate.AUTHORITY_SELECTOR),
                        'authority_selector_sha256': fixture.digest(gate.AUTHORITY_SELECTOR),
                        'execution_sources_sha256': kwargs['bindings']['execution_sources_sha256']}
                    bound = copy.deepcopy(kwargs)
                    bound['bindings'].update({name: record[name] for name in
                        ('runtime_config_sha256', 'runtime_selection_sha256')})
                    value = self.advance(g.storage_recovery_successor(*args, **bound))
                    value = g.reserve_recovery(g.encoded(value), value['stage'],
                                               g.encoded(f.storage_admission(value)))
                    event = value['attempts'][-1]
                    self.assertEqual(event['attempt_index'], index)
                    record['session_index'] = event['read_session_index']
                    fixture.write(authority_path, value)
                    fixture.write(selection, record)
                    with patch.object(gate, 'RECOVERY_SESSIONS', sessions), \
                         patch.object(gate, 'AUTHORITY', authority_path):
                        if reviewed == generation:
                            self.assertEqual(gate.admit(selection, fixture.digest(selection)), record)
                        else:
                            with self.assertRaisesRegex(RuntimeError, '^TOR_GATED_RUNTIME$'):
                                gate.admit(selection, fixture.digest(selection))


if __name__ == '__main__':
    unittest.main()
