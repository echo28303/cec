"""Bounded public structural fixtures; never native benchmark or secret evidence.

No process/service, HTTP, wallet, proof, Cargo or real-key read is performed.
The retained helper's actual-pattern reader is replaced only in this test file
with declared public test bytes. Temporary files remain within ignored .local.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


X = module('cec_concurrent_export_tests', 'scripts/cec-concurrent-export.py')
F = module('cec_concurrent_public_clock_fixtures', 'crates/cec-lab/tests/load_summary.py')
HASH, NS = 'a' * 64, 10**9
CANARY = b'PUBLIC_SYNTHETIC_PATTERN_FOR_COMPONENT_TEST_ONLY_123456789'


class ConcurrentExport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='concurrent-export-public-test-', dir=ROOT / '.local')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.put('RUN-SENTINEL.json', {'schema': 'cec-public-export-component-fixture-v1', 'runtime_secrets': False})

    def put(self, relative, value):
        path = self.base / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw = value if isinstance(value, bytes) else X.encode(value)
        path.write_bytes(raw)
        path.chmod(0o600)
        return path

    def expect(self, code, function, *args):
        with self.assertRaisesRegex((X.Failure, X.S.Failure, X.E.Failure), '^' + code + '$'):
            function(*args)

    def sample(self, cpu=1000000):
        return {'cpu.stat': f'usage_usec {cpu}\nuser_usec {cpu}\nsystem_usec 0\nnr_throttled 0',
            'memory.current': '4096', 'memory.peak': '8192', 'pids.current': '1',
            'memory.events': 'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0',
            'io.stat': '8:0 rbytes=8192 wbytes=4096 rios=2 wios=1 dbytes=0 dios=0'}

    def fixture(self, mode='cec', kind='real_wallet'):
        run_dir = self.base / ('run-' + mode + '-' + kind)
        directory = run_dir / 'evidence/concurrent-public'
        start, finish = 10 * NS, 190 * NS
        journals = {role: [] for role in X.ROLES}
        def emit(role, at, event):
            journals[role].append({'role': role, 'sequence': len(journals[role]) + 1, 'recorded_ns': at, 'event': event})
        history_phase = {'role': 'history', 'kind': 'history_height_hint', 'started_ns': start + 1,
            'finished_ns': start + 2, 'code': 'RESPONSE'}
        emit('history', start + 2, {'event': 'phase', 'index': None, **{key: value for key, value in history_phase.items() if key != 'role'}})
        emit('history', start + 3, {'event': 'history', 'height': 2, 'state_hash': HASH, 'native_tip': HASH, 'verified_ns': start + 3})
        actions = []
        for index in range(1, 13):
            at = start + (index - 1) * 5 * NS
            tx = f'{index + 100:064x}'
            command = F.command('send', at + 10, tx)
            http = {'attempt': 0, 'started_ns': at + 47, 'finished_ns': at + 50,
                'admitted': True, 'code': None, 'invalid_evidence': False}
            marks = {'admission_reported': at + 50, 'checkpoint_inclusion_verified': at + 63,
                'target_notes_spendable': at + 64, 'native_recipient_verified': at + (62 if mode == 'cec' else 64),
                'final_verified': at + (62 if mode == 'cec' else 63)}
            if mode == 'cec':
                marks.update(rc_strictly_verified=at + 60, pc_strictly_verified=at + 61)
            if kind == 'real_wallet':
                marks['pending_journal_complete'] = at + 44
            checkpoint = {'height': 2, 'entry_index': index - 1, 'verified_tip_height': 2,
                'native_block_hash_hex': HASH, 'state_hash_hex': HASH, 'block_file_sha256': HASH,
                'commit_file_sha256': HASH, 'shared_history_verified_ns': start + 3}
            phase = {'role': 'recipient', 'kind': 'exact_target_request_and_witness',
                'started_ns': at + 63, 'finished_ns': at + 64, 'code': 'SPENDABLE'}
            artifacts = {name: {'bytes': 100, 'sha256': HASH} for name in X.ARTIFACTS} if mode == 'cec' else {}
            action = {'index': index, 'scheduled_ns': at, 'deadline_ns': at + 120 * NS,
                'offered_ns': at, 'enqueue_bracket': [at, at + 1, True], 'dequeued_ns': at + 2,
                'command_in_flight': False, 'commands': [command] if kind == 'real_wallet' else [],
                'tx_id_hex': tx, 'prepared': {'bytes': 9000, 'sha256': HASH, 'readback_complete_ns': at + 52},
                'http': {'0': http}, 'direct_http_intents': {}, 'observation_queue_intent_ns': at + 53,
                'observation_enqueue_bracket': [at + 53, at + 54, True], 'observation_dequeued_ns': at + 55,
                'observer_turns': [{'poll': 1, 'due_ns': at + 54, 'started_ns': at + 56, 'due_lag_ns': 2,
                    'active_actions': 1, 'shared_height': 2}], 'next_observer_due_ns': None, 'marks': marks,
                'phases': [phase], 'artifacts': artifacts, 'checkpoint': checkpoint, 'outcome': 'PASS',
                'failure_code': None, 'finished_ns': at + 66, 'outcome_observations': [
                    {'role': 'recipient', 'outcome': 'PASS', 'code': None, 'recorded_ns': at + 66}]}
            emit('scheduler', at, {'event': 'offered', 'index': index, 'scheduled_ns': at})
            emit('scheduler', at + 1, {'event': 'enqueued', 'index': index, 'started_ns': at, 'finished_ns': at + 1, 'accepted': True})
            emit('issuer', at + 2, {'event': 'dequeued', 'index': index})
            if kind == 'real_wallet':
                emit('issuer', at + 10, {'event': 'command_started', 'index': index})
                emit('issuer', at + 51, {'event': 'command_finished', 'index': index, 'timings': command, 'http': http, 'tx': tx})
            else:
                emit('issuer', at + 47, {'event': 'http_intent', 'index': index, 'attempt': 0})
                emit('issuer', at + 50, {'event': 'http_finished', 'index': index, 'observation': http})
            emit('issuer', at + 52, {'event': 'prepared', 'index': index, 'tx': tx, 'bytes': 9000, 'sha256': HASH})
            emit('issuer', at + 53, {'event': 'observation_queue_intent', 'index': index})
            emit('issuer', at + 54, {'event': 'observation_enqueued', 'index': index, 'started_ns': at + 53, 'finished_ns': at + 54, 'accepted': True})
            emit('recipient', at + 55, {'event': 'observation_dequeued', 'index': index})
            emit('recipient', at + 56, {'event': 'observer_turn', 'index': index, **{key: value for key, value in action['observer_turns'][0].items() if key != 'due_lag_ns'}})
            for name, clock in sorted(marks.items(), key=lambda item: item[1]):
                if name not in {'admission_reported', 'pending_journal_complete'}:
                    emit('recipient', clock, {'event': 'mark', 'index': index, 'kind': name, 'at_ns': clock})
            emit('recipient', at + 64, {'event': 'phase', 'index': index, **{key: value for key, value in phase.items() if key != 'role'}})
            emit('recipient', at + 64, {'event': 'checkpoint', 'index': index, 'evidence': checkpoint})
            for name, artifact in artifacts.items():
                emit('recipient', at + 65, {'event': 'artifact', 'index': index, 'kind': name, **artifact})
            emit('recipient', at + 66, {'event': 'outcome', 'index': index, 'outcome': 'PASS', 'code': None})
            actions.append(action)
        for role in X.ROLES:
            emit(role, finish - 2, {'event': 'complete'})
        deliveries = [{key: value for key, value in row.items() if key != 'event'} |
            {'persisted_ns': row['recorded_ns'] + 1, 'reducer_received_ns': row['recorded_ns'] + 2}
            for rows in journals.values() for row in rows]
        deliveries.sort(key=lambda row: row['reducer_received_ns'])
        provenance = {'executing_binary_sha256': HASH, 'embedded_source_sha256': {name: HASH for name in X.H.SOURCE_NAMES},
            'compiler_and_features': 'recorded_by_external_locked_build_manifest',
            **{'concurrent_' + name + '_sha256': HASH for name in ['module', 'records', 'workers', 'entry', 'plan_schema']}}
        trace = {'schema': 'cec-concurrent-load-trace-v1', 'state': 'PASS', 'clock': 'single-process-Instant-origin-nanoseconds',
            'run_id': 'public-run', 'run_manifest_sha256': HASH, 'mode': mode, 'kind': kind, 'plan_sha256': HASH,
            'provenance': provenance, 'bounds': {}, 'arrival_start_ns': start, 'arrival_window_end_ns': start + 60 * NS,
            'global_drain_deadline_ns': start + 180 * NS, 'finished_ns': finish,
            'role_sequences': {role: len(rows) for role, rows in journals.items()},
            'role_recorded_ns': {role: rows[-1]['recorded_ns'] for role, rows in journals.items()}, 'completed_roles': list(X.ROLES),
            'actions': actions, 'history': [{'height': 2, 'state_hash_hex': HASH, 'native_tip_hex': HASH, 'verified_ns': start + 3}],
            'role_phases': [history_phase], 'failures': [], 'journal_event_count': len(deliveries), 'journal_deliveries': deliveries}
        summary = {'schema': 'cec-concurrent-load-summary-v1', 'state': 'PASS', 'kind': kind, 'planned': 12, 'warmup': 1,
            'submission_event_census_complete': True, 'offers_recorded': 12, 'enqueues_recorded': 12,
            'issuer_dequeues_recorded': 12, 'known_logical_submissions': 12, 'known_http_attempts': 12, 'known_retry_attempts': 0,
            'reserved': 12 if mode == 'cec' else 0, 'pc_observed': 12 if mode == 'cec' else 0,
            'final': 12, 'checkpointed': 12, 'spendable': 12, 'invalid_evidence': 0, 'locally_rejected': 0,
            'timed_out': 0, 'stalled_poll_limit': 0, 'known_unresolved_submitted': 0}
        for name, value in [('trace.json', trace), ('summary.json', summary)]:
            self.put(directory / 'driver' / name, value)
        for role, rows in journals.items():
            self.put(directory / 'driver' / (role + '.jsonl'), b''.join(X.encode(row).replace(b'\n', b'') + b'\n' for row in rows))
        setup_actions = [F.action(0, mode, fallback=mode == 'bft-control')]
        for _ in range(12):
            setup_actions.append({'sample': 'measured', 'depends_on': None, 'started_ns': None, 'deadline_ns': None,
                'finished_ns': None, 'outcome': 'NOT_STARTED', 'failure_code': None, 'tx_id_hex': None,
                'attempted': False, 'exact_retries': 0, 'poll_count': 0, 'in_flight_command': None,
                'offsets_ns': dict.fromkeys(X.H.OBS), 'commands': [], 'polls': [], 'artifact_sha256': {},
                'artifact_bytes': dict.fromkeys(['payment', 'reserve_certificate', 'publish_certificate', 'receipt']), 'checkpoint': None})
        setup = {'schema': 'cec-concurrent-load-setup-v1', 'state': 'PASS', 'clock': trace['clock'], 'run_id': trace['run_id'],
            'run_manifest_sha256': HASH, 'mode': mode, 'provenance': {key: provenance[key] for key in
                ['executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features']},
            'bounds': {'warmup': 1, 'measured': 12, 'setup_is_measured': False}, 'setup_commands': [],
            'initial_empty_wallet_checks': list(range(13)), 'actions': setup_actions, 'summary': None}
        if kind == 'consensus_only':
            for item in actions:
                clocks = F.command('send', 2000000 + item['index'] * 1000, item['tx_id_hex'])['offsets_ns']
                setup['setup_commands'].append({'kind': 'genuine_pregeneration', 'action': item['index'],
                    'scope': 'native proof and durable bytes before arrivals, consensus-only preparation',
                    'timings': {'schema': 'cec-wallet-preparation-timings-v1', 'clock': 'shared-process-monotonic-offsets',
                        'tx_id_hex': item['tx_id_hex'], 'offsets_ns': {key: clocks[key] for key in X.L.WALLET_STAGES}}})
        self.put(directory / 'driver/setup/trace.json', setup)
        manifest = {'run_id': 'public-run', 'mode': mode, 'config_hash_hex': HASH, 'profile_id_hex': HASH,
            'engine_genesis_sha256': HASH, 'code_commit': 'c' * 40, 'dirty_tree': ['PUBLIC_FIXTURE'],
            'resources': dict(X.L.RESOURCES), 'validators': [{'operator_id': f'v{i:03}' } for i in range(4)]}
        run = SimpleNamespace(path=run_dir, manifest=manifest, manifest_hash=HASH, processes=lambda: [], check_process=lambda _: False)
        storage = [{'operator_id': member['operator_id'], 'role': role, 'files': 1, 'file_length_bytes': 100,
            'allocated_bytes': 4096, 'status': 'OBSERVED', 'scope': 'public synthetic fixture'}
            for member in manifest['validators'] for role in ['cec_database', 'native_database']]
        resources = {'schema': 'cec-concurrent-resource-observations-v2', 'cgroup_io_mode': 'required', 'run_id': run.manifest['run_id'], 'scope': 'PUBLIC',
            'process_observations': [], 'node_metric_observations': [], 'clock_ticks_per_second': 100,
            'storage_before': storage, 'limitations': []}
        self.put(directory / 'resources.json', resources)
        supervisor = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS', 'kind': kind, 'cgroup_io_mode': 'required', 'plans': {'wrapper_sha256': HASH},
            'resource_contract_before': {'sample': self.sample(), 'cgroup_io': {'mode': 'required', 'status': 'OBSERVED',
                'reason': None, 'parent_available': True, 'parent_enabled': True, 'io_stat_exists': True}}, 'dedicated_cgroup_after': self.sample(2000000),
            'storage_after_stop': storage, 'workload_sha256': HASH}
        supervisor['driver'] = X.S.validate_trace(directory, run.manifest['run_id'], HASH, mode, kind, HASH, provenance)
        self.put(directory / 'result.json', supervisor)
        freezes = {'expected_trace_provenance': provenance, 'driver_sha256': HASH, 'profile': {
            name: HASH for name in ['Cargo.lock', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json', 'artifacts/verification-key.bin']}}
        return run, directory, supervisor, freezes, trace, setup, resources

    def bundle(self, fixture):
        run, directory, supervisor, freezes, *_ = fixture
        return X.candidate_bundle(run, directory, supervisor, freezes, {'run_manifest': HASH})

    def test_both_modes_and_classes_keep_full_journals_and_original_schema(self):
        for mode in ['cec', 'bft-control']:
            for kind in ['real_wallet', 'consensus_only']:
                with self.subTest(mode=mode, kind=kind):
                    fixture = self.fixture(mode, kind)
                    bundle = self.bundle(fixture)
                    self.assertEqual(set(bundle), X.PAYLOADS)
                    result, detail = [X.H.parse(bundle[name]) for name in ['benchmark-result.json', 'companion.json']]
                    X.H.validate_original(result)
                    self.assertEqual(result['counts']['attempted'], 12)
                    self.assertEqual(result['counts']['final'], 12)
                    self.assertEqual(result['measurement_seconds'], 180)
                    self.assertEqual(detail['consensus_only_preparation_count'], 12 if kind == 'consensus_only' else 0)
                    self.assertEqual(detail['latencies']['native_proof']['samples'], 12 if kind == 'real_wallet' else 0)
                    self.assertIsNone(result['resources']['wire_bytes'])
                    self.assertEqual(result['latencies']['receiver_verification']['samples'], 0)
                    for role in X.ROLES:
                        original = (fixture[1] / 'driver' / (role + '.jsonl')).read_bytes().splitlines()
                        projected = bundle[role + '.jsonl'].splitlines()
                        self.assertEqual(len(original), len(projected))
                        self.assertEqual([X.H.parse(row)['event']['event'] for row in original],
                                         [X.H.parse(row)['event']['event'] for row in projected])
                    self.assertEqual(X.H.parse(bundle['trace.json'])['schema'], 'cec-concurrent-sanitized-trace-v1')

    def test_unknown_private_fields_and_free_diagnostic_text_never_project(self):
        row = self.fixture()[4]['actions'][0]
        row['private_request'] = 'PUBLIC_TEST_DISALLOWED_DATA'
        self.expect('OBJECT_FIELDS', X.action, row, 'cec')
        timing = F.command('send', 10, HASH)
        timing['error_code'] = 'PUBLIC_TEST_DISCARDED_DIAGNOSTIC'
        projected = X.command(timing)
        self.assertTrue(projected['error_recorded'])
        self.assertNotIn('PUBLIC_TEST_DISCARDED_DIAGNOSTIC', json.dumps(projected))
        self.assertNotIn('error_code', projected)

    def test_unknown_role_clock_member_is_rejected_before_projection(self):
        fixture = self.fixture()
        run, directory, supervisor, freezes, trace, *_ = fixture
        trace['role_recorded_ns']['unexpected'] = 'PUBLIC_TEST_DISALLOWED_ROLE_CLOCK_DATA'
        self.put(directory / 'driver/trace.json', trace)
        # The frozen supervisor checks the required clocks, but accepts an
        # additional map member. Keep all of its integrity/census checks active
        # so this specifically exercises the new export allowlist boundary.
        supervisor['driver'] = X.S.validate_trace(directory, run.manifest['run_id'], HASH,
            trace['mode'], trace['kind'], HASH, freezes['expected_trace_provenance'])
        self.expect('OBJECT_FIELDS', self.bundle, fixture)

    def test_control_finality_cannot_use_later_recipient_completion(self):
        row = self.fixture('bft-control')[4]['actions'][0]
        row['marks']['final_verified'] = row['marks']['target_notes_spendable']
        self.expect('CONTROL_FINALITY_AT_INCLUSION', X.action, row, 'bft-control')

    def test_late_and_negative_lag_clocks_remain_censored_not_zero(self):
        fixture = self.fixture()
        trace = copy.deepcopy(fixture[4])
        row = trace['actions'][0]
        row['marks']['target_notes_spendable'] = row['deadline_ns'] + 1
        row['marks']['checkpoint_inclusion_verified'] = row['deadline_ns'] + 1
        row['outcome'] = 'TIMED_OUT'
        row['http']['1'] = {**row['http']['0'], 'attempt': 1, 'started_ns': row['deadline_ns'] + 1, 'finished_ns': row['deadline_ns'] + 2}
        row['marks']['final_verified'] = row['marks']['native_recipient_verified'] = row['marks']['pc_strictly_verified'] + 5
        safe = X.action(row, 'cec')
        self.assertEqual(set(safe['censored_marks']), {'target_notes_spendable', 'checkpoint_inclusion_verified'})
        trace['actions'][1]['marks']['final_verified'] = trace['actions'][1]['marks']['checkpoint_inclusion_verified'] + 1
        resources = X.resource_projection(fixture[6], fixture[2], fixture[0].manifest)
        result, detail = X.aggregate(trace, {'consensus_only_preparation': []}, resources, fixture[0].manifest)
        self.assertEqual(result['counts']['checkpointed'], 11)
        self.assertEqual(detail['drain']['unresolved'], 1)
        self.assertIsNone(detail['drain']['observed_ns'])
        self.assertEqual(detail['latencies']['final_to_checkpoint']['samples'], 10)
        self.assertEqual(detail['arrivals']['exact_retries'], 1)
        self.assertEqual(detail['arrivals']['http_finished_after_action_cutoff'], 1)
        self.assertEqual(detail['finite_completion_rates_per_second']['checkpointed'], 11 / 180)

    def test_raw_quantiles_and_shared_invocations_are_distinct(self):
        fixture = self.fixture()
        resources = X.resource_projection(fixture[6], fixture[2], fixture[0].manifest)
        _, detail = X.aggregate(fixture[4], {'consensus_only_preparation': []}, resources, fixture[0].manifest)
        self.assertEqual(detail['latencies']['native_proof'], X.H.quantiles([10] * 12))
        self.assertEqual(detail['shared_phase_invocations']['history_height_hint']['samples'], 1)
        self.assertEqual(detail['observer_phase_invocations']['exact_target_request_and_witness']['samples'], 12)
        self.assertIsNone(detail['sustained_throughput'])

    def test_missing_post_cgroup_values_are_unknown_without_zero_inference(self):
        fixture = self.fixture()
        supervisor = copy.deepcopy(fixture[2])
        supervisor['dedicated_cgroup_after'] = {key: None for key in self.sample()}
        value = X.resource_projection(fixture[6], supervisor, fixture[0].manifest)
        self.assertIsNone(value['whole_service_cpu_seconds_delta'])
        self.assertIsNone(value['whole_service_after']['device_io'])
        self.assertIsNone(value['exact_simultaneous_peak_rss_bytes'])

    def test_missing_pregeneration_or_mixed_mode_setup_is_rejected(self):
        fixture = self.fixture(kind='consensus_only')
        setup = copy.deepcopy(fixture[5]); setup['setup_commands'].pop()
        self.expect('PREGENERATION_POPULATION', X.setup_projection, setup, fixture[4])
        setup = copy.deepcopy(fixture[5]); setup['mode'] = 'bft-control'
        self.expect('SETUP_CONTEXT', X.setup_projection, setup, fixture[4])

    def test_changed_driver_trace_and_private_candidate_bytes_are_rejected(self):
        fixture = self.fixture()
        trace = copy.deepcopy(fixture[4]); trace['actions'][0]['offered_ns'] += 1
        self.put(fixture[1] / 'driver/trace.json', trace)
        self.expect('TRACE_JOURNAL_CENSUS_MISMATCH', self.bundle, fixture)

    def test_complete_censored_collection_projects_without_invented_completion(self):
        fixture = self.fixture()
        directory, supervisor, trace = fixture[1], fixture[2], fixture[4]
        row = trace['actions'][-1]; deadline = row['deadline_ns']
        row['marks'].update(checkpoint_inclusion_verified=deadline + 1, target_notes_spendable=deadline + 2)
        row['outcome'], row['finished_ns'] = 'TIMED_OUT', deadline + 3
        row['outcome_observations'][0].update(outcome='TIMED_OUT', recorded_ns=deadline + 3)
        row['phases'][0].update(started_ns=deadline + 1, finished_ns=deadline + 2)
        path = directory / 'driver/recipient.jsonl'
        records = [X.H.parse(raw) for raw in path.read_bytes().splitlines()]
        for record in records:
            event = record['event']
            if event.get('index') != 12:
                continue
            if event['event'] == 'mark' and event['kind'] in ['checkpoint_inclusion_verified', 'target_notes_spendable']:
                record['recorded_ns'] = event['at_ns'] = row['marks'][event['kind']]
            elif event['event'] == 'phase':
                event.update(started_ns=deadline + 1, finished_ns=deadline + 2)
                record['recorded_ns'] = deadline + 2
            elif event['event'] == 'checkpoint':
                record['recorded_ns'] = deadline + 2
            elif event['event'] == 'outcome':
                event['outcome'] = 'TIMED_OUT'; record['recorded_ns'] = deadline + 3
        records.sort(key=lambda item: item['recorded_ns'])
        trace['journal_deliveries'] = [item for item in trace['journal_deliveries'] if item['role'] != 'recipient']
        for sequence, record in enumerate(records, 1):
            record['sequence'] = sequence
            trace['journal_deliveries'].append({key: value for key, value in record.items() if key != 'event'} |
                {'persisted_ns': record['recorded_ns'] + 1, 'reducer_received_ns': record['recorded_ns'] + 2})
        trace['journal_deliveries'].sort(key=lambda item: item['reducer_received_ns'])
        self.put(path, b''.join(X.encode(item).replace(b'\n', b'') + b'\n' for item in records))
        self.put(directory / 'driver/trace.json', trace)
        summary_path = directory / 'driver/summary.json'; summary = X.S.read_json(summary_path, private=True)
        summary.update(checkpointed=11, spendable=11, timed_out=1, known_unresolved_submitted=1)
        self.put(summary_path, summary)
        supervisor['driver'] = X.S.validate_trace(directory, fixture[0].manifest['run_id'], HASH, 'cec', 'real_wallet', HASH, trace['provenance'])
        self.put(directory / 'result.json', supervisor)
        bundle = self.bundle(fixture)
        result, detail = [X.H.parse(bundle[name]) for name in ['benchmark-result.json', 'companion.json']]
        self.assertEqual(result['counts']['timed_out'], 1)
        self.assertEqual(result['counts']['checkpointed'], 11)
        self.assertFalse(detail['all_targets_completed'])
        self.assertIsNone(detail['drain']['observed_ns'])
        self.assertEqual(X.H.parse(bundle['trace.json'])['actions'][-1]['marks']['target_notes_spendable'], deadline + 2)

    def test_stopped_context_rejects_inflight_failed_mixed_or_changed_closeout(self):
        manifest = {'run_id': 'public', 'mode': 'cec'}
        supervisor = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS', 'driver_exit_code': 0,
            'run_id': 'public', 'manifest_sha256': HASH, 'mode': 'cec', 'cgroup_io_mode': 'required'}
        closeout = {'schema': 'cec-concurrent-closeout-v1', 'status': 'PASS', 'supervisor_result_status': 'PASS',
            'run_id': 'public', 'cgroup_io_mode': 'required', 'result_sha256': HASH}
        X.stopped_context(supervisor, closeout, manifest, HASH, HASH)
        for key, value in [('status', 'RUNNING'), ('status', 'FAIL'), ('driver_exit_code', False), ('mode', 'bft-control')]:
            changed = {**supervisor, key: value}
            self.expect('COMPLETE_COLLECTION_REQUIRED', X.stopped_context, changed, closeout, manifest, HASH, HASH)
        for key, value in [('result_sha256', 'b' * 64), ('supervisor_result_status', 'FAIL'), ('cgroup_io_mode', 'unavailable')]:
            changed = {**closeout, key: value}
            self.expect('STOPPED_CLOSEOUT_REQUIRED', X.stopped_context, supervisor, changed, manifest, HASH, HASH)

    def test_resource_mode_and_sampled_process_io_keep_endpoint_scope(self):
        fixture = self.fixture()
        resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        mode = {'mode': 'unavailable', 'status': 'UNAVAILABLE', 'reason': 'IO_CONTROLLER_NOT_DELEGATED_AND_IO_STAT_ABSENT',
            'parent_available': False, 'parent_enabled': False, 'io_stat_exists': False}
        resources['cgroup_io_mode'] = supervisor['cgroup_io_mode'] = 'unavailable'
        supervisor['resource_contract_before']['cgroup_io'] = mode
        supervisor['resource_contract_before']['sample']['io.stat'] = supervisor['dedicated_cgroup_after']['io.stat'] = None
        process = {'pid': 777, 'start_ticks': 100, 'cpu_ticks': 1, 'rss_bytes': 4096, 'lifetime_hwm_bytes': 8192,
            'io': dict.fromkeys(X.H.IO_NAMES, 100), 'threads': 1, 'state': 'S'}
        sample = {'elapsed_ns': 1, 'sample_finished_elapsed_ns': 2, 'nodes': [], 'driver_processes': [],
            'supervisor_process': process, 'affinity_observations': [], 'cgroup_io': mode,
            'service_sample': supervisor['resource_contract_before']['sample']}
        resources['process_observations'] = [sample]
        one = X.resource_projection(resources, supervisor, fixture[0].manifest)
        self.assertIsNone(one['whole_service_before']['device_io'])
        self.assertIsNone(one['process_io_endpoint_deltas'][0]['delta'])
        last = copy.deepcopy(sample); last.update(elapsed_ns=10, sample_finished_elapsed_ns=12)
        last['supervisor_process']['io'] = dict.fromkeys(X.H.IO_NAMES, 150)
        resources['process_observations'].append(last)
        two = X.resource_projection(resources, supervisor, fixture[0].manifest)
        self.assertEqual(two['process_io_endpoint_deltas'][0]['delta'], dict.fromkeys(X.H.IO_NAMES, 50))
        self.assertEqual(two['process_io_endpoint_deltas'][0]['last']['sample_finished_ns'], 12)
        self.assertIsNone(two['physical_wire_bytes'])
        self.assertIn('not', two['scope'])
        resources['process_observations'][1]['supervisor_process']['io']['write_bytes'] = 99
        self.expect('PROCESS_IO_REGRESSION', X.resource_projection, resources, supervisor, fixture[0].manifest)
        wrong = dict(mode); wrong['io_stat_exists'] = True
        self.expect('CGROUP_IO_DECLARATION', X.io_declaration, wrong, 'unavailable')

    def lifecycle(self):
        fixture = self.fixture()
        run, directory, supervisor, *_ = fixture
        support = self.base / 'synthetic-support'
        base = support / 'evidence/lab' / run.manifest['run_id'] / 'baseline'
        replay = {'status': 'PASS', 'height': 2, 'validators': 4, 'commands': [],
            'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 2, 'scope': 'PUBLIC_STRUCTURAL_FIXTURE_NO_CRYPTO'}}
        self.put(base / 'public.json', {'scope': 'PUBLIC_STRUCTURAL_FIXTURE'})
        for member in run.manifest['validators']:
            operator = member['operator_id']
            for height in [1, 2]:
                for kind in ['block', 'commit']:
                    self.put(base / f'verified-history/{operator}/{kind}-{height}.json', {'synthetic_public_structure_only': True})
            log = self.put(base / f'verified-history/{operator}-observer.log', replay['verified'])
            replay['commands'].append({'exit_code': 0, 'log_sha256': X.S.sha(log)})
        self.put(base / 'verified-history/result.json', replay)
        core_files = {str(path.relative_to(base)): X.S.sha(path) for path in base.rglob('*') if path.is_file()}
        self.put(base / 'report.json', {'status': 'PASS', 'private_key_scan': 'PASS', 'run_id': run.manifest['run_id'],
            'output': str(base), 'files_sha256': core_files})
        supervisor['verified_replay'] = replay
        self.put(directory / 'result.json', supervisor)
        bundle = self.bundle(fixture)
        candidate = directory / 'candidate-summary-public'
        X.write_candidate(candidate, bundle)
        lab = SimpleNamespace(new_directory=lambda path: path.mkdir(mode=0o700),
            write_new=lambda path, raw: self.put(path, raw), atomic_json=lambda path, value: self.put(path, value))
        return support, lab, run, directory, candidate, bundle, base

    def run_combine(self, context):
        support, lab, run, directory, candidate, bundle, base = context
        with patch.object(X, 'SUPPORT', support), \
             patch.object(X.E.helper, 'actual_patterns', return_value=X.E.helper.patterns_for([CANARY])):
            return X.combine(lab, run, directory, candidate, bundle, base)

    def files(self, directory):
        return {str(path.relative_to(directory)): X.S.sha(path) for path in directory.rglob('*') if path.is_file()}

    def test_synthetic_combine_is_exact_scanned_set_and_preserves_originals(self):
        context = self.lifecycle()
        _, _, _, _, candidate, _, base = context
        originals = (self.files(candidate), self.files(base))
        result = self.run_combine(context)
        destination = Path(result['output'])
        self.assertEqual(result['wallet_derived_scan'], 'NOT_RUN_FOR_THIS_EXPORT')
        self.assertEqual(result['required_wallet_scan_groups'], [13, 13])
        self.assertEqual(len(result['files_sha256']), len(originals[1]) - 1 + 12)
        for name, expected in result['files_sha256'].items():
            self.assertEqual(X.S.sha(destination / name), expected)
        self.assertEqual(X.E.helper.read_json(destination / 'report.json'), result)
        self.assertEqual((self.files(candidate), self.files(base)), originals)
        self.assertEqual(result['replay_binding'], 'EXACT_SUPERVISOR_REPLAY_AND_COMPLETE_HISTORY_ALLOWLIST')

    def test_changed_candidate_or_unknown_file_rejects_before_staging(self):
        for change in ['hash', 'extra']:
            context = self.lifecycle()
            candidate, base = context[4], context[6]
            if change == 'hash':
                (candidate / 'companion.json').write_bytes(b'PUBLIC_CHANGED')
            else:
                self.put(candidate / 'unexpected.txt', b'PUBLIC_DISALLOWED')
            self.expect('CANDIDATE_PROJECTION_CHANGED' if change == 'hash' else 'CANDIDATE_DIRECTORY_ALLOWLIST', self.run_combine, context)
            self.assertEqual(list(base.parent.iterdir()), [base])
            self.assertFalse(list((context[2].path / 'evidence').glob('concurrent-export-staging-*')))
            # Each case uses its own positively identified synthetic tree.
            self.tmp.cleanup(); self.setUp()

    def test_stale_same_run_missing_block_or_observer_hash_rejects_before_staging(self):
        for change in ['stale', 'missing_block', 'observer']:
            context = self.lifecycle(); base = context[6]
            report = X.E.helper.read_json(base / 'report.json')
            if change == 'stale':
                path = base / 'verified-history/result.json'
                value = X.E.helper.read_json(path); value['height'] = 1
                self.put(path, value); report['files_sha256']['verified-history/result.json'] = X.S.sha(path)
            elif change == 'missing_block':
                del report['files_sha256']['verified-history/v000/block-2.json']
            else:
                report['files_sha256']['verified-history/v000-observer.log'] = 'b' * 64
            self.put(base / 'report.json', report)
            self.expect({'stale': 'BASE_SUPERVISOR_REPLAY_MISMATCH', 'missing_block': 'BASE_REPLAY_COVERAGE',
                         'observer': 'REPLAY_OBSERVER_LOG'}[change], self.run_combine, context)
            self.assertEqual(list(base.parent.iterdir()), [base])
            self.assertFalse(list((context[2].path / 'evidence').glob('concurrent-export-staging-*')))
            self.tmp.cleanup(); self.setUp()

    def test_public_synthetic_pattern_rejection_retains_private_failure_only(self):
        context = self.lifecycle()
        support, lab, run, directory, candidate, bundle, base = context
        altered = dict(bundle); altered['experiment-report.md'] += CANARY
        replacement = directory / 'candidate-summary-injected'
        X.write_candidate(replacement, altered)
        injected = (support, lab, run, directory, replacement, altered, base)
        originals = (self.files(replacement), self.files(base))
        self.expect('PRIVATE_EXPORT_SCAN_FAILED', self.run_combine, injected)
        self.assertEqual(list(base.parent.iterdir()), [base])
        stages = list((run.path / 'evidence').glob('concurrent-export-staging-*'))
        self.assertEqual(len(stages), 1)
        self.assertEqual(X.E.helper.read_json(stages[0] / 'EXPORT-FAILED.json'), {'status': 'FAIL', 'retained_privately': True})
        self.assertEqual((self.files(replacement), self.files(base)), originals)

    def test_post_placement_payload_or_report_mismatch_rolls_back_and_marks_fail(self):
        for filename, error in [('companion.json', 'EXPORTED_HASH_CHANGED'), ('report.json', 'EXPORTED_REPORT_CHANGED')]:
            context = self.lifecycle(); run, candidate, base = context[2], context[4], context[6]
            originals = (self.files(candidate), self.files(base))
            actual = X.S.sha
            def changed(path):
                if path.name == filename and path.is_relative_to(base.parent) and not path.is_relative_to(base):
                    return '0' * 64
                return actual(path)
            with patch.object(X.S, 'sha', side_effect=changed):
                self.expect(error, self.run_combine, context)
            self.assertEqual(list(base.parent.iterdir()), [base])
            stages = list((run.path / 'evidence').glob('concurrent-export-staging-*'))
            self.assertEqual(len(stages), 1)
            self.assertEqual(X.E.helper.read_json(stages[0] / 'report.json')['status'], 'FAIL')
            self.assertEqual((self.files(candidate), self.files(base)), originals)
            self.tmp.cleanup(); self.setUp()


if __name__ == '__main__':
    unittest.main()
