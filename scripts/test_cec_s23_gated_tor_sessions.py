"""Pure successor session selectors; no private state, processes or Tor."""
import copy
from pathlib import Path
from types import SimpleNamespace
import unittest
import sys
from unittest.mock import patch

import cec_s23_gated_tor as gate


class ReadSessionTests(unittest.TestCase):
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


if __name__ == '__main__':
    unittest.main()
