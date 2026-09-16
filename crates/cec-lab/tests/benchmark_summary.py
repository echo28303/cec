"""Finite, synthetic aggregation tests. No native, process, network or fuzz run.

All hashes, clocks and artifacts below are explicit public test placeholders.
They test accounting/validation only and are never benchmark measurements.
"""
import copy
import importlib.machinery
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader('cec_benchmark_summary_test', str(ROOT / 'scripts/cec-benchmark-summary.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
summary = importlib.util.module_from_spec(spec)
loader.exec_module(summary)
HASH = 'a' * 64
RUN = 'b' * 32


def command(name, base, tx=None):
    values = dict.fromkeys(summary.COMMAND_STAGES)
    if name == 'send':
        order = {'command_started': 0, 'wallet_open_started': 1, 'wallet_open_complete': 2,
                 'bootstrap_started': 3, 'bootstrap_complete': 5, 'verified_history_sync_started': 6,
                 'verified_history_sync_complete': 8, 'wallet_prepare_started': 10,
                 'wallet_inputs_and_witnesses_ready': 11, 'native_build_started': 12,
                 'native_unsigned_started': 13, 'native_unsigned_complete': 14,
                 'native_proof_started': 15, 'native_proof_complete': 25,
                 'native_authorization_started': 26, 'native_authorization_complete': 27,
                 'native_build_complete': 28, 'wallet_native_build_returned': 29,
                 'wallet_local_verification_started': 30, 'wallet_local_verification_complete': 32,
                 'wallet_journal_sync_started': 33, 'wallet_journal_sync_complete': 34,
                 'wallet_pending_inputs_installed': 35, 'wallet_prepare_complete': 36,
                 'submit_request_started': 37, 'submit_request_complete': 40, 'command_finished': 41}
    elif name == 'receive':
        order = {'command_started': 42, 'bootstrap_started': 43, 'bootstrap_complete': 46,
                 'verified_history_sync_started': 47, 'verified_history_sync_complete': 49,
                 'wallet_open_started': 50, 'wallet_open_complete': 51,
                 'recipient_verification_started': 54, 'recipient_verification_complete': 60,
                 'command_finished': 61}
    else:
        order = {'command_started': 62, 'command_finished': 70}
    values.update({key: base + offset for key, offset in order.items()})
    return {'schema': 'cec-wallet-command-timings-v1', 'clock': 'shared-process-monotonic-offsets',
            'command': name, 'succeeded': True, 'error_code': None, 'tx_id_hex': tx, 'offsets_ns': values}


def action(index, sample='measured', dependency=None, mode='cec'):
    base = index * 1000
    tx = f'{index + 1:064x}'
    times = dict.fromkeys(summary.OBS)
    times.update({key: base + offset for key, offset in {
        'pending_journal_complete': 34, 'admission_reported': 40,
        'native_recipient_verified': 60, 'final_verified': 60,
        'checkpoint_inclusion_verified': 80, 'target_notes_spendable': 90}.items()})
    sizes = {'payment': 9257, 'reserve_certificate': None, 'publish_certificate': None, 'receipt': None}
    if mode == 'cec':
        times.update(rc_strictly_verified=base + 41, pc_strictly_verified=base + 42)
        sizes.update(reserve_certificate=234, publish_certificate=234, receipt=9737)
    if dependency is not None:
        times['dependent_input_consumption_verified'] = base + 41
    return {'sample': sample, 'depends_on': dependency, 'started_ns': base, 'deadline_ns': base + 10**9,
            'finished_ns': base + 100, 'outcome': 'PASS', 'failure_code': None, 'tx_id_hex': tx,
            'attempted': True, 'exact_retries': 0, 'poll_count': 1, 'in_flight_command': None,
            'offsets_ns': times, 'commands': [command('send', base, tx), command('receive', base, tx), command('scan', base)],
            'polls': [], 'artifact_sha256': {key: HASH for key, value in sizes.items() if value is not None},
            'artifact_bytes': sizes, 'checkpoint': {'height': 1, 'entry_index': index, 'verified_tip_height': 1,
                 'native_block_hash_hex': HASH, 'block_file_sha256': HASH, 'commit_file_sha256': HASH, 'state_hash_hex': HASH}}


def refresh(trace):
    trace['summary'] = {'scope': 'bounded_closed_loop_wallet_driver_only',
                        'warmup': summary.rust_summary(trace['actions'], 'warmup'),
                        'measured': summary.rust_summary(trace['actions'], 'measured')}


def fixture(mode='cec'):
    resources = dict(zip(summary.RESOURCE_NAMES, (15000, 2, 1, 1, 1, 32, 4, 2000, 1)))
    manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': RUN, 'config_hash_hex': HASH,
                'profile_id_hex': HASH, 'engine_genesis_sha256': HASH, 'mode': mode,
                'resources': resources, 'validators': [{'operator_id': f'v{i:03}'} for i in range(4)], 'code_commit': 'c' * 40}
    sources = {name: HASH for name in summary.SOURCE_NAMES}
    build_sources = {}
    for name in sources:
        full = ('crates/cec-wallet/' + name if name.startswith('examples/') else
                'artifacts/' + name if name in {'crypto-profile.json', 'crypto-lock.json'} else
                'crates/' + name if name.startswith('cec-') else name)
        build_sources[full] = HASH
    build = {'schema': 'cec-e2e-frozen-build-manifest-v1', 'binary_sha256': HASH, 'source_sha256': build_sources}
    trace = {'schema': 'cec-wallet-end-to-end-trace-v1', 'state': 'PASS',
             'clock': 'single-process-Instant-origin-nanoseconds', 'run_id': RUN, 'run_manifest_sha256': HASH, 'mode': mode,
             'provenance': {'executing_binary_sha256': HASH, 'embedded_source_sha256': sources,
                            'compiler_and_features': 'recorded_by_external_locked_build_manifest'},
             'bounds': {'poll_interval_ms': 250, 'max_polls_per_action': 120, 'artifact_timeout_ms': 2000,
                        'max_exact_retries': 1, 'action_deadlines_seconds': [1, 1, 1],
                        'max_history_height': 4096, 'max_history_bytes': 256 * 1024**2,
                        'production_cli_http_timeout_seconds': 90,
                        'deadline_semantics': 'dispatch-and-observation-boundary; in-flight durable commands finish; late events remain censored',
                        'declared_resources': {key: resources[key] for key in summary.TRACE_RESOURCE_NAMES},
                        'status_is_finality': False, 'single_writer_workload_required': True,
                        'extra_signed_replay_for_target_eligibility': True},
             'setup_commands': [], 'initial_empty_wallet_checks': [2],
             'actions': [action(0, 'warmup', mode=mode), action(1, mode=mode), action(2, dependency=1, mode=mode)], 'summary': None}
    refresh(trace)
    supervisor = {'schema': 'cec-closed-loop-supervisor-v0', 'status': 'PASS', 'run_id': RUN, 'mode': mode,
                  'manifest_sha256': HASH, 'driver_sha256': HASH, 'supervisor_sha256': HASH, 'workload_sha256': HASH,
                  'validated_resource_settings': resources, 'planned_actions': 3, 'warmup_actions': 1, 'measured_actions': 2,
                  'driver_exit_code': 0, 'driver_state': 'PASS', 'stopped': {'status': 'STOPPED', 'run_id': RUN,
                  'history_preserved': True, 'process_records': 8}, 'verified_replay': {'status': 'PASS', 'height': 1, 'validators': 4,
                  'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 1, 'state_hash_hex': HASH,
                               'root_hex': HASH, 'native_tip_hex': HASH, 'tree_size': 12, 'spent_count': 6, 'verified_blocks': 1}}}
    storage = [{'operator_id': member['operator_id'], 'role': role, 'files': 1, 'file_length_bytes': 100,
                'allocated_bytes': 4096, 'status': 'OBSERVED', 'scope': 'synthetic public storage observation'}
               for member in manifest['validators'] for role in ('cec_database', 'native_database')]
    observations = {'schema': 'cec-closed-loop-resource-observations-v0', 'run_id': RUN, 'scope': 'synthetic public test',
                    'clock_ticks_per_second': 100, 'nominal_sample_period_seconds': 1, 'process_observations': [],
                    'node_metric_observations': [], 'storage_before': storage, 'dedicated_cgroup': None, 'limitations': []}
    return manifest, HASH, supervisor, trace, observations, build


class BenchmarkSummary(unittest.TestCase):
    def test_resource_projection_matches_frozen_rust_trace_schema(self):
        source = (ROOT / 'crates/cec-wallet/examples/end_to_end.rs').read_text()
        body = source.split('fn safe_resources(', 1)[1].split('\n}', 1)[0]
        emitted = re.findall(r'"([a-z_]+)"', body)
        self.assertEqual(emitted[:-1], list(summary.TRACE_RESOURCE_NAMES))
        self.assertEqual(emitted[-1], 'resources')

    def test_measured_and_warmup_populations_are_separate(self):
        schema, detail = summary.aggregate(*fixture())
        summary.validate_original(schema)
        self.assertEqual(schema['counts']['attempted'], 2)
        self.assertEqual(detail['populations']['warmup']['counts']['attempted'], 1)
        self.assertEqual(schema['latencies']['proof']['samples'], 2)
        self.assertEqual(schema['latencies']['proof']['median_ms'], 10 / 1e6)
        self.assertEqual(schema['latencies']['dependent_respend']['samples'], 1)
        self.assertEqual(schema['latencies']['dependent_respend']['median_ms'], 1000 / 1e6)
        self.assertEqual(schema['measurement_seconds'], 1100 / 1e9)

    def test_nearest_rank_quantiles_and_empty_samples(self):
        self.assertEqual(summary.quantiles([50, 10, 30, 40, 20]),
                         {'samples': 5, 'median_ns': 30, 'p95_ns': 50, 'p99_ns': 50, 'raw_ns': [10, 20, 30, 40, 50]})
        self.assertEqual(summary.schema_latency(summary.quantiles([])),
                         {'samples': 0, 'median_ms': None, 'p95_ms': None, 'p99_ms': None})

    def test_control_has_no_reservation_or_publication(self):
        schema, detail = summary.aggregate(*fixture('bft-control'))
        summary.validate_original(schema)
        self.assertEqual(schema['counts']['reserved'], 0)
        self.assertEqual(schema['latencies']['publication']['samples'], 0)
        self.assertEqual(detail['populations']['measured']['counts']['final'], 2)
        values = fixture('bft-control')
        values[3]['actions'][1]['offsets_ns']['rc_strictly_verified'] = 1041
        with self.assertRaises(summary.Invalid):
            summary.aggregate(*values)

    def test_pass_requires_native_and_input_consumption_evidence(self):
        for key in ('final_verified', 'target_notes_spendable', 'dependent_input_consumption_verified'):
            with self.subTest(stage=key):
                values = fixture()
                values[3]['actions'][2]['offsets_ns'][key] = None
                with self.assertRaises(summary.Invalid):
                    summary.aggregate(*values)

    def test_context_build_and_recorded_summary_disagreement_reject(self):
        values = fixture()
        values[3]['run_manifest_sha256'] = 'd' * 64
        with self.assertRaises(summary.Invalid):
            summary.aggregate(*values)
        values = fixture()
        values[5]['source_sha256']['Cargo.lock'] = 'd' * 64
        with self.assertRaises(summary.Invalid):
            summary.aggregate(*values)
        values = fixture()
        values[3]['summary']['measured']['attempted'] = 99
        with self.assertRaises(summary.Invalid):
            summary.aggregate(*values)

    def test_fixed_encoding_unknown_field_and_boolean_timestamp_reject(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":1e999}', b'{"x":1234567890123456789012}'):
            with self.subTest(raw=raw), self.assertRaises(summary.Invalid):
                summary.parse(raw)
        for change in ('unknown', 'boolean'):
            values = fixture()
            if change == 'unknown':
                values[3]['actions'][1]['offsets_ns']['unknown'] = 1
            else:
                values[3]['actions'][1]['started_ns'] = True
            with self.assertRaises(summary.Invalid):
                summary.aggregate(*values)

    def test_late_native_events_are_retained_and_censored(self):
        values = fixture()
        supervisor, trace = values[2:4]
        item = trace['actions'][2]
        late = item['deadline_ns'] + 1
        receive = item['commands'][1]['offsets_ns']
        receive['recipient_verification_complete'] = late + 1
        receive['command_finished'] = late + 2
        scan = item['commands'][2]['offsets_ns']
        scan['command_started'], scan['command_finished'] = late + 3, late + 4
        item['offsets_ns'].update(native_recipient_verified=late + 1, final_verified=late + 1,
                                  checkpoint_inclusion_verified=late + 5, target_notes_spendable=late + 6)
        item.update(finished_ns=late + 7, outcome='TIMED_OUT', failure_code='OBSERVATION_DEADLINE')
        trace['state'] = 'INCOMPLETE'
        supervisor.update(status='FAIL', driver_state='INCOMPLETE', driver_exit_code=1)
        refresh(trace)
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['status'], 'FAIL')
        self.assertEqual(schema['counts']['final'], 1)
        self.assertEqual(schema['counts']['timed_out'], 1)
        self.assertEqual(detail['populations']['measured']['counts']['still_pending'], 1)
        self.assertEqual(schema['latencies']['proof']['samples'], 2)
        self.assertEqual(schema['latencies']['dependent_respend']['samples'], 0)
        self.assertIn('target_notes_spendable', detail['actions'][2]['censored_stages'])
        self.assertEqual(detail['actions'][2]['offsets_ns']['target_notes_spendable'], late + 6)

    def test_abrupt_in_flight_command_does_not_invent_completion_or_timeout(self):
        values = fixture()
        item = values[3]['actions'][2]
        item.update(finished_ns=None, outcome='RUNNING', in_flight_command='send', commands=[], tx_id_hex=None,
                    checkpoint=None, artifact_sha256={}, artifact_bytes=dict.fromkeys(item['artifact_bytes']),
                    offsets_ns=dict.fromkeys(summary.OBS))
        values[3].update(state='RUNNING', summary=None)
        values[2].update(status='FAIL', driver_exit_code=-9)
        values[2].pop('driver_state')
        schema, detail = summary.aggregate(*values)
        self.assertIsNone(schema['measurement_seconds'])
        self.assertEqual(schema['counts']['timed_out'], 0)
        self.assertEqual(detail['populations']['measured']['counts']['in_flight_unknown'], 1)
        self.assertEqual(detail['populations']['measured']['counts']['interrupted_actions'], 1)

    def test_missing_trace_is_unknown_failed_evidence(self):
        values = list(fixture())
        values[2].update(status='FAIL', driver_exit_code=1)
        values[3] = None
        schema, detail = summary.aggregate(*values)
        summary.validate_original(schema)
        self.assertEqual(schema['status'], 'FAIL')
        self.assertIsNone(schema['counts']['attempted'])
        self.assertTrue(detail['trace_missing'])
        self.assertEqual(schema['latencies']['proof']['samples'], 0)

    def test_missing_trace_still_requires_matching_recorded_build(self):
        values = list(fixture())
        values[2].update(status='FAIL', driver_exit_code=1)
        values[3] = None
        values[5]['binary_sha256'] = 'd' * 64
        with self.assertRaisesRegex(summary.Invalid, 'DRIVER_BUILD_IDENTITY'):
            summary.aggregate(*values)

    def test_cgroup_memory_is_not_exact_rss_or_measured_interval_cpu(self):
        values = fixture()
        before = {'unit': 'cec-bench-public-test.service', 'scope': 'synthetic', 'cpu.stat': 'usage_usec 10',
                  'memory.peak': '10000', 'memory.current': '5000', 'memory.events': 'oom 0', 'io.stat': '', 'pids.current': '3'}
        after = {**before, 'cpu.stat': 'usage_usec 1100', 'memory.peak': '20000'}
        values[2].update(dedicated_cgroup_before=before, dedicated_cgroup_after=after)
        schema, detail = summary.aggregate(*values)
        self.assertTrue(all(value is None for value in schema['resources'].values()))
        self.assertEqual(detail['resources']['dedicated_service_cpu_seconds_delta'], .00109)
        self.assertEqual(detail['resources']['dedicated_service_after']['accounted_memory_peak_bytes'], 20000)
        self.assertIsNone(detail['resources']['exact_simultaneous_peak_rss_bytes'])
        self.assertIn('driver execution', detail['resources']['process_observation_scope'])
        self.assertIn('before request preparation and startup', detail['resources']['dedicated_service_cpu_delta_scope'])
        self.assertIn('after final replay, owned-process teardown and stopped-storage scan',
                      detail['resources']['dedicated_service_cpu_delta_scope'])
        self.assertIn('lifetime memory', detail['resources']['dedicated_service_memory_scope'])

    def test_disappearing_storage_bytes_stay_unavailable(self):
        values = fixture()
        row = values[4]['storage_before'][0]
        row.update(status='UNAVAILABLE_DURING_SCAN', file_length_bytes=None, allocated_bytes=None)
        _, detail = summary.aggregate(*values)
        self.assertIsNone(detail['resources']['storage_before'][0]['allocated_bytes'])

    def test_diagnostics_and_private_paths_do_not_propagate(self):
        values = fixture()
        canary = 'PUBLIC_SYNTHETIC_PRIVATE_PATH_CANARY'
        values[2].update(status='FAIL', failure_code=canary, arbitrary_path='/private/' + canary)
        values[3]['actions'][2].update(outcome='FAILED', failure_code=canary)
        values[3]['actions'][2]['commands'][0]['error_code'] = canary
        values[3]['state'] = 'INCOMPLETE'
        refresh(values[3])
        schema, detail = summary.aggregate(*values)
        self.assertNotIn(canary.encode(), summary.encode(schema) + summary.encode(detail))
        self.assertTrue(detail['actions'][2]['failure_recorded'])

    def test_earlier_checkpoint_observation_is_not_zero_lag(self):
        values = fixture()
        values[3]['actions'][2]['offsets_ns']['checkpoint_inclusion_verified'] = 2050
        refresh(values[3])
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['latencies']['checkpoint_lag']['samples'], 1)
        self.assertEqual(detail['populations']['measured']['counts']['checkpoint_observed_before_final'], 1)
        self.assertEqual(detail['actions'][2]['offsets_ns']['checkpoint_inclusion_verified'], 2050)

    def test_cleanup_failure_cannot_become_a_successful_benchmark(self):
        values = fixture()
        values[2].update(status='FAIL', cleanup_error='OSError')
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['status'], 'FAIL')
        self.assertEqual(schema['counts']['final'], 2)
        self.assertTrue(detail['supervisor']['cleanup_error_recorded'])

    def test_later_action_cannot_follow_an_unfinished_prefix(self):
        values = fixture()
        values[2]['status'] = 'FAIL'
        values[3].update(state='RUNNING', summary=None)
        values[3]['actions'][0].update(finished_ns=None, outcome='RUNNING')
        with self.assertRaisesRegex(summary.Invalid, 'ACTION_AFTER_UNFINISHED_PREFIX'):
            summary.aggregate(*values)

    def test_cgroup_delta_requires_one_service_identity(self):
        values = fixture()
        before = {'unit': 'cec-bench-public-one.service', 'scope': 'synthetic', 'cpu.stat': 'usage_usec 10',
                  'memory.peak': None, 'memory.current': None, 'memory.events': None, 'io.stat': None, 'pids.current': None}
        values[2].update(dedicated_cgroup_before=before, dedicated_cgroup_after={**before, 'unit': 'cec-bench-public-two.service'})
        with self.assertRaisesRegex(summary.Invalid, 'CGROUP_IDENTITY_CHANGED'):
            summary.aggregate(*values)


if __name__ == '__main__':
    unittest.main(verbosity=2)
