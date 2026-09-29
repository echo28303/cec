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
    base = index * 1000 + 100
    tx = f'{index + 1:064x}'
    times = dict.fromkeys(summary.OBS)
    times.update({key: base + offset for key, offset in {
        'pending_journal_complete': 34, 'admission_reported': 40,
        'native_recipient_verified': 80, 'final_verified': 80,
        'checkpoint_inclusion_verified': 100, 'target_notes_spendable': 110}.items()})
    sizes = {'payment': 9257, 'reserve_certificate': None, 'publish_certificate': None, 'receipt': None}
    if mode == 'cec':
        times.update(rc_strictly_verified=base + 41, pc_strictly_verified=base + 42)
        sizes.update(reserve_certificate=234, publish_certificate=234, receipt=9737)
    if dependency is not None:
        times['dependent_input_consumption_verified'] = base + 51
        if mode == 'cec':
            times.update(rc_strictly_verified=base + 52, pc_strictly_verified=base + 53)
    return {'sample': sample, 'depends_on': dependency, 'started_ns': base - 20, 'deadline_ns': base - 20 + 10**9,
            'finished_ns': base + 120, 'outcome': 'PASS', 'failure_code': None, 'tx_id_hex': tx,
            'attempted': True, 'exact_retries': 0, 'poll_count': 1, 'in_flight_command': None,
            'offsets_ns': times, 'commands': ([command('scan', base - 82)] if dependency is not None else [])
                + [command('send', base, tx)]
                + ([command('scan', base - 20)] if dependency is not None else [])
                + [command('receive', base + 20, tx), command('scan', base + 20)],
            'polls': [], 'artifact_sha256': {key: HASH for key, value in sizes.items() if value is not None},
            'artifact_bytes': sizes, 'checkpoint': {'height': index + 1, 'entry_index': 0, 'verified_tip_height': index + 1,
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
             'setup_commands': [command('status', -62)], 'initial_empty_wallet_checks': [2],
             'actions': [action(0, 'warmup', mode=mode), action(1, mode=mode), action(2, dependency=1, mode=mode)], 'summary': None}
    refresh(trace)
    supervisor = {'schema': 'cec-closed-loop-supervisor-v0', 'status': 'PASS', 'run_id': RUN, 'mode': mode,
                  'manifest_sha256': HASH, 'driver_sha256': HASH, 'supervisor_sha256': HASH, 'workload_sha256': HASH,
                  'validated_resource_settings': resources, 'planned_actions': 3, 'warmup_actions': 1, 'measured_actions': 2,
                  'driver_exit_code': 0, 'driver_state': 'PASS', 'stopped': {'status': 'STOPPED', 'run_id': RUN,
                  'history_preserved': True, 'process_records': 8}, 'verified_replay': {'status': 'PASS', 'height': 3, 'validators': 4,
                  'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 3, 'state_hash_hex': HASH,
                               'root_hex': HASH, 'native_tip_hex': HASH, 'tree_size': 12, 'spent_count': 6, 'verified_blocks': 3}}}
    storage = [{'operator_id': member['operator_id'], 'role': role, 'files': 1, 'file_length_bytes': 100,
                'allocated_bytes': 4096, 'status': 'OBSERVED', 'scope': 'synthetic public storage observation'}
               for member in manifest['validators'] for role in ('cec_database', 'native_database')]
    observations = {'schema': 'cec-closed-loop-resource-observations-v0', 'run_id': RUN, 'scope': 'synthetic public test',
                    'clock_ticks_per_second': 100, 'nominal_sample_period_seconds': 1, 'process_observations': [],
                    'node_metric_observations': [], 'storage_before': storage, 'dedicated_cgroup': None, 'limitations': []}
    return manifest, HASH, supervisor, trace, observations, build


def bft_fallback_fixture(index=1):
    """Public synthetic observe_once: absent receive, scan, inclusion, target check."""
    values = fixture('bft-control')
    item = values[3]['actions'][index]
    receive = summary.first_command(item, 'receive')
    receive.update(succeeded=False, error_code='INVALID_RECEIPT')
    receive['offsets_ns']['recipient_verification_complete'] = None
    item['offsets_ns']['final_verified'] = item['offsets_ns']['checkpoint_inclusion_verified']
    item['offsets_ns']['native_recipient_verified'] = item['offsets_ns']['target_notes_spendable']
    refresh(values[3])
    return values


def history_retry_command(count=1, terminal=False):
    value = command('send', 100, HASH)
    value['offsets_ns'] = {key: offset * 100 if offset is not None else None
                           for key, offset in value['offsets_ns'].items()}
    value['schema'] = 'cec-wallet-command-timings-v2'
    busy = [{'attempt': i + 1, 'from_height': 4, 'started_ns': 10610 + 20 * i,
             'finished_ns': 10620 + 20 * i, 'retry_started_ns': 10630 + 20 * i,
             'code': 'BUSY'} for i in range(count)]
    value['history_read_retry'] = {'schema': 'cec-wallet-history-read-retry-v1',
                                  'request': 'stream_checkpoints', 'page_limit': 1,
                                  'deadline_ns': 20000, 'retry_limit': 8, 'busy': busy}
    if terminal:
        busy[-1]['retry_started_ns'] = None
        value.update(succeeded=False, error_code='BUSY' if count == 9 else 'HISTORY_SYNC_DEADLINE_REACHED',
                     tx_id_hex=None)
        value['offsets_ns'] = {key: offset if offset is not None and offset <= 10600 else None
                               for key, offset in value['offsets_ns'].items()}
        value['offsets_ns']['command_finished'] = busy[-1]['finished_ns']
    return value


class HistoryReadRetryEvidence(unittest.TestCase):
    def test_v1_unchanged_and_v2_busy_success_preserved(self):
        original = command('send', 100, HASH)
        self.assertIs(summary.validate_command(original), original)
        for count in (0, 1, 8):
            with self.subTest(count=count):
                value = history_retry_command(count)
                saved = copy.deepcopy(value)
                self.assertIs(summary.validate_command(value), value)
                self.assertEqual(value, saved)

    def test_scan_success_later_page_and_pre_history_failure(self):
        value = history_retry_command(2)
        value['command'] = 'scan'
        value['history_read_retry']['busy'][1]['from_height'] = 5
        summary.validate_command(value)
        value = history_retry_command(0)
        value.update(succeeded=False, error_code='HISTORY_SYNC_DEADLINE_REACHED', tx_id_hex=None)
        value['offsets_ns'] = dict.fromkeys(summary.COMMAND_STAGES)
        value['offsets_ns'].update(command_started=20, command_finished=30)
        value['history_read_retry']['deadline_ns'] = 10
        summary.validate_command(value)

    def test_budget_exhaustion_retains_ninth_busy_without_retry(self):
        value = history_retry_command(9, terminal=True)
        summary.validate_command(value)
        self.assertEqual(len(value['history_read_retry']['busy']), 9)
        self.assertEqual(sum(row['retry_started_ns'] is not None
                             for row in value['history_read_retry']['busy']), 8)

    def test_late_busy_response_is_retained_without_inventing_retry(self):
        value = history_retry_command(1, terminal=True)
        value['history_read_retry']['deadline_ns'] = 10615
        summary.validate_command(value)
        value['error_code'] = 'HISTORY_SYNC_DEADLINE_REACHED'
        summary.validate_command(value)
        for error in ('BUSY', 'INVALID_WALLET_COMMAND', 'UNAVAILABLE'):
            value['error_code'] = error
            with self.assertRaisesRegex(summary.Invalid, '^HISTORY_BUSY_TERMINAL_CODE$'):
                summary.validate_command(value)

    def test_retry_cap_must_fit_the_owning_action(self):
        values = fixture()
        item = values[3]['actions'][1]
        cmd = summary.first_command(item, 'send')
        cmd.update(schema='cec-wallet-command-timings-v2', history_read_retry={
            'schema': 'cec-wallet-history-read-retry-v1', 'request': 'stream_checkpoints',
            'page_limit': 1, 'deadline_ns': item['deadline_ns'], 'retry_limit': 8, 'busy': []})
        summary.aggregate(*values)
        cmd['history_read_retry']['deadline_ns'] += 1
        with self.assertRaisesRegex(summary.Invalid, '^HISTORY_RETRY_ACTION_DEADLINE$'):
            summary.aggregate(*values)

    def test_schema_and_private_field_injection_rejected(self):
        mutations = (
            lambda v: v.update(schema='cec-wallet-command-timings-v1'),
            lambda v: v.update(command='retry'),
            lambda v: v.update(command='receive'),
            lambda v: v['history_read_retry'].update(wallet_secret='private'),
            lambda v: v['history_read_retry'].update(request='submit_transaction'),
            lambda v: v['history_read_retry'].update(page_limit=True),
            lambda v: v['history_read_retry'].update(page_limit=2),
            lambda v: v['history_read_retry'].update(retry_limit=9),
            lambda v: v['history_read_retry'].update(deadline_ns=True),
            lambda v: v['history_read_retry']['busy'][0].update(raw_response='private'),
            lambda v: v['history_read_retry']['busy'][0].update(code='UNAVAILABLE'),
            lambda v: v['history_read_retry']['busy'][0].update(from_height=0),
            lambda v: v['history_read_retry']['busy'][0].update(from_height=4097),
            lambda v: v['history_read_retry']['busy'][0].update(attempt=True),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                value = history_retry_command()
                mutate(value)
                with self.assertRaises(summary.Invalid):
                    summary.validate_command(value)

    def test_impossible_retry_clocks_order_and_terminal_success_rejected(self):
        mutations = (
            lambda v: v['history_read_retry']['busy'][0].update(started_ns=10599),
            lambda v: v['history_read_retry']['busy'][0].update(finished_ns=10801),
            lambda v: v['history_read_retry']['busy'][0].update(retry_started_ns=10619),
            lambda v: v['history_read_retry'].update(deadline_ns=10630),
            lambda v: v['history_read_retry']['busy'][0].update(retry_started_ns=None),
            lambda v: v['history_read_retry']['busy'][1].update(attempt=3),
            lambda v: v['history_read_retry']['busy'][1].update(from_height=3),
            lambda v: v['history_read_retry']['busy'][1].update(started_ns=10629),
            lambda v: v['offsets_ns'].update(verified_history_sync_started=None),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                value = history_retry_command(2)
                mutate(value)
                with self.assertRaises(summary.Invalid):
                    summary.validate_command(value)
        for count in (9, 10):
            with self.subTest(nonterminal_count=count):
                with self.assertRaises(summary.Invalid):
                    summary.validate_command(history_retry_command(count))


class BenchmarkSummary(unittest.TestCase):
    def test_bft_replay_fallback_without_successful_receive(self):
        values = bft_fallback_fixture()
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['counts']['final'], 2)
        self.assertEqual(detail['actions'][1]['offsets_ns']['final_verified'], 1200)
        self.assertEqual(detail['actions'][1]['offsets_ns']['native_recipient_verified'], 1210)
        self.assertEqual(schema['latencies']['receiver_verification']['samples'], 1)

    def test_dependent_pass_requires_initial_empty_check(self):
        values = fixture()
        values[3]['initial_empty_wallet_checks'] = []
        values[3]['setup_commands'] = []
        with self.assertRaisesRegex(summary.Invalid, 'DEPENDENT_INITIAL_EMPTY_CHECK'):
            summary.aggregate(*values)

    def test_dependent_pass_requires_later_checkpoint(self):
        values = fixture()
        values[3]['actions'][2]['checkpoint']['height'] = 2
        with self.assertRaisesRegex(summary.Invalid, 'DEPENDENT_CHECKPOINT_ORDER'):
            summary.aggregate(*values)

    def test_dependent_consumption_requires_post_send_scan(self):
        values = fixture()
        del values[3]['actions'][2]['commands'][2]
        with self.assertRaisesRegex(summary.Invalid, 'DEPENDENT_CONSUMPTION_ORDER'):
            summary.aggregate(*values)

    def test_bft_receive_first_preserves_first_observation(self):
        values = fixture('bft-control')
        item = values[3]['actions'][1]
        schema, detail = summary.aggregate(*values)
        self.assertEqual(item['offsets_ns']['final_verified'], 1180)
        self.assertEqual(detail['actions'][1]['offsets_ns']['native_recipient_verified'], 1180)
        self.assertEqual(schema['latencies']['receiver_verification']['samples'], 2)
        for stage, late in (('final_verified', 1200), ('native_recipient_verified', 1210)):
            with self.subTest(stage=stage):
                changed = copy.deepcopy(values)
                changed[3]['actions'][1]['offsets_ns'][stage] = late
                refresh(changed[3])
                with self.assertRaises(summary.Invalid):
                    summary.aggregate(*changed)

    def test_bft_checkpoint_then_successful_receive_then_target(self):
        values = bft_fallback_fixture(2)
        item = values[3]['actions'][2]
        item['commands'] += [command('receive', 2200, item['tx_id_hex']), command('scan', 2200)]
        item['offsets_ns'].update(native_recipient_verified=2260, target_notes_spendable=2290)
        item['finished_ns'] = 2300
        refresh(values[3])
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['counts']['final'], 2)
        self.assertEqual(detail['actions'][2]['offsets_ns']['final_verified'], 2200)
        self.assertEqual(detail['actions'][2]['offsets_ns']['native_recipient_verified'], 2260)
        item['offsets_ns']['final_verified'] = 2260
        refresh(values[3])
        with self.assertRaisesRegex(summary.Invalid, 'CONTROL_FINAL_CLOCK'):
            summary.aggregate(*values)

    def test_bft_checkpoint_only_is_final_but_not_recipient_or_pass(self):
        values = bft_fallback_fixture(2)
        item = values[3]['actions'][2]
        item['offsets_ns'].update(native_recipient_verified=None, target_notes_spendable=None)
        item.update(outcome='POLL_LIMIT', failure_code='OBSERVATION_POLL_LIMIT')
        values[3]['state'] = 'INCOMPLETE'
        values[2].update(status='FAIL', driver_state='INCOMPLETE', driver_exit_code=1)
        refresh(values[3])
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['counts']['final'], 2)
        self.assertEqual(detail['populations']['measured']['counts']['spendable'], 1)
        self.assertEqual(schema['latencies']['receiver_verification']['samples'], 1)
        item.update(outcome='PASS', failure_code=None)
        refresh(values[3])
        with self.assertRaisesRegex(summary.Invalid, 'PASS_WITHOUT_NATIVE_MILESTONES'):
            summary.aggregate(*values)

    def test_receive_verified_without_extra_checkpoint_is_incomplete(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                values = fixture(mode)
                item = values[3]['actions'][2]
                item.update(checkpoint=None, outcome='POLL_LIMIT', failure_code='OBSERVATION_POLL_LIMIT')
                item['offsets_ns'].update(checkpoint_inclusion_verified=None, target_notes_spendable=None)
                values[3]['state'] = 'INCOMPLETE'
                values[2].update(status='FAIL', driver_state='INCOMPLETE', driver_exit_code=1)
                refresh(values[3])
                schema, _ = summary.aggregate(*values)
                self.assertEqual(schema['counts']['final'], 2)
                self.assertEqual(schema['counts']['checkpointed'], 1)

    def test_bft_fallback_deadline_censoring_and_inclusive_boundary(self):
        for delta in (0, 1):
            with self.subTest(delta=delta):
                values = bft_fallback_fixture(2)
                item = values[3]['actions'][2]
                at = item['deadline_ns'] + delta
                item['commands'][-1] = command('scan', at - 71)
                item['offsets_ns'].update(checkpoint_inclusion_verified=at, final_verified=at,
                                          target_notes_spendable=at, native_recipient_verified=at)
                item['finished_ns'] = at + 1
                if delta:
                    item.update(outcome='TIMED_OUT', failure_code='OBSERVATION_DEADLINE')
                    values[3]['state'] = 'INCOMPLETE'
                    values[2].update(status='FAIL', driver_state='INCOMPLETE', driver_exit_code=1)
                refresh(values[3])
                schema, detail = summary.aggregate(*values)
                self.assertEqual(schema['counts']['final'], 2 - delta)
                self.assertEqual(schema['latencies']['dependent_respend']['samples'], 1 - delta)
                self.assertEqual(schema['latencies']['receiver_verification']['samples'], 1)
                self.assertEqual('final_verified' in detail['actions'][2]['censored_stages'], bool(delta))
                self.assertEqual(detail['actions'][2]['offsets_ns']['final_verified'], at)

    def test_bft_missing_provenance_and_invalid_chronology_reject(self):
        for mutation in ('checkpoint', 'target', 'receive', 'scan', 'scan_failed', 'during_scan',
                         'target_before_checkpoint', 'final_at_admission', 'recipient_at_inclusion',
                         'receive_failed_fatal', 'absent_before_history', 'absent_before_recipient',
                         'absent_with_completion'):
            with self.subTest(mutation=mutation):
                values = bft_fallback_fixture()
                item = values[3]['actions'][1]
                times = item['offsets_ns']
                receive = summary.first_command(item, 'receive')
                if mutation == 'checkpoint':
                    item['checkpoint'] = None
                elif mutation == 'target':
                    times['target_notes_spendable'] = None
                elif mutation == 'receive':
                    item['commands'].remove(receive)
                elif mutation == 'scan':
                    item['commands'].pop()
                elif mutation == 'scan_failed':
                    item['commands'][-1]['succeeded'] = False
                elif mutation == 'during_scan':
                    times.update(checkpoint_inclusion_verified=1185, final_verified=1185)
                elif mutation == 'target_before_checkpoint':
                    times.update(target_notes_spendable=1199, native_recipient_verified=1199)
                elif mutation == 'final_at_admission':
                    times['final_verified'] = times['admission_reported']
                elif mutation == 'recipient_at_inclusion':
                    times['native_recipient_verified'] = times['checkpoint_inclusion_verified']
                elif mutation == 'receive_failed_fatal':
                    receive['error_code'] = 'RECIPIENT_OR_AMOUNT_MISMATCH'
                elif mutation == 'absent_before_history':
                    receive['offsets_ns']['verified_history_sync_complete'] = None
                elif mutation == 'absent_before_recipient':
                    receive['offsets_ns']['recipient_verification_started'] = None
                else:
                    receive['offsets_ns']['recipient_verification_complete'] = 1180
                refresh(values[3])
                with self.assertRaises(summary.Invalid):
                    summary.aggregate(*values)

    def test_bft_fatal_earlier_receive_cannot_be_hidden_by_later_success(self):
        values = fixture('bft-control')
        item = values[3]['actions'][1]
        earlier = command('receive', 1100, item['tx_id_hex'])
        earlier.update(succeeded=False, error_code='RECIPIENT_OR_AMOUNT_MISMATCH')
        earlier['offsets_ns']['recipient_verification_complete'] = None
        item['commands'].insert(1, earlier)
        with self.assertRaisesRegex(summary.Invalid, 'CONTROL_RECEIVE_PROVENANCE'):
            summary.aggregate(*values)

    def test_bft_absent_receive_requires_history_before_recipient_stage(self):
        values = bft_fallback_fixture()
        receive = summary.first_command(values[3]['actions'][1], 'receive')
        receive['offsets_ns']['verified_history_sync_complete'] = 1175
        with self.assertRaisesRegex(summary.Invalid, 'CONTROL_RECEIVE_PROVENANCE'):
            summary.aggregate(*values)

    def test_bft_cannot_receive_again_after_target_verification(self):
        values = bft_fallback_fixture(2)
        item = values[3]['actions'][2]
        item['commands'].append(command('receive', 2200, item['tx_id_hex']))
        item['finished_ns'] = 2300
        refresh(values[3])
        with self.assertRaisesRegex(summary.Invalid, 'RECEIVE_AFTER_VERIFICATION'):
            summary.aggregate(*values)

    def test_bft_dependent_consumption_precedes_receive_dispatch(self):
        values = fixture('bft-control')
        values[3]['actions'][2]['offsets_ns']['dependent_input_consumption_verified'] = 2165
        refresh(values[3])
        with self.assertRaisesRegex(summary.Invalid, 'DEPENDENT_CONSUMPTION_ORDER'):
            summary.aggregate(*values)

    def test_retryable_receive_failure_can_precede_bft_replay(self):
        for code in ('UNAVAILABLE', 'BUSY', 'NOT_FOUND', 'NOT_READY'):
            with self.subTest(code=code):
                values = bft_fallback_fixture()
                receive = summary.first_command(values[3]['actions'][1], 'receive')
                receive['error_code'] = code
                receive['offsets_ns']['recipient_verification_started'] = None
                summary.aggregate(*values)

    def test_bft_rejects_every_cec_evidence_channel(self):
        for name in ('rc_strictly_verified', 'pc_strictly_verified', 'poll',
                     'reserve_certificate', 'publish_certificate', 'receipt'):
            with self.subTest(name=name):
                values = bft_fallback_fixture()
                item = values[3]['actions'][1]
                if name in summary.OBS:
                    item['offsets_ns'][name] = 1142
                elif name == 'poll':
                    item['polls'] = [{'kind': 'receipt', 'started_ns': 1141,
                                     'finished_ns': 1142, 'result': 'RESPONSE'}]
                else:
                    item['artifact_bytes'][name] = 234
                    item['artifact_sha256'][name] = HASH
                refresh(values[3])
                with self.assertRaisesRegex(summary.Invalid, 'CONTROL_FAST_PATH_EVIDENCE'):
                    summary.aggregate(*values)

    def test_cec_cannot_use_replay_as_recipient_or_finality(self):
        for mutation in ('fallback', 'no_pc', 'no_receive', 'failed_receive', 'late_pc'):
            with self.subTest(mutation=mutation):
                values = fixture()
                item = values[3]['actions'][1]
                if mutation == 'fallback':
                    item['offsets_ns'].update(final_verified=1200, native_recipient_verified=1210)
                elif mutation == 'no_pc':
                    item['offsets_ns']['pc_strictly_verified'] = None
                elif mutation == 'no_receive':
                    item['commands'].pop(1)
                elif mutation == 'failed_receive':
                    item['commands'][1]['succeeded'] = False
                else:
                    item['offsets_ns']['pc_strictly_verified'] = 1181
                refresh(values[3])
                with self.assertRaises(summary.Invalid):
                    summary.aggregate(*values)

    def test_bft_fallback_keeps_context_and_summary_binding(self):
        for mutation in ('run', 'mode', 'source', 'binary', 'compiler', 'profile', 'summary'):
            with self.subTest(mutation=mutation):
                values = bft_fallback_fixture()
                trace = values[3]
                if mutation == 'run':
                    trace['run_id'] = 'd' * 32
                elif mutation == 'mode':
                    trace['mode'] = 'cec'
                elif mutation == 'source':
                    trace['provenance']['embedded_source_sha256']['cec-wallet/src/lib.rs'] = 'd' * 64
                elif mutation == 'binary':
                    trace['provenance']['executing_binary_sha256'] = 'd' * 64
                elif mutation == 'compiler':
                    trace['provenance']['compiler_and_features'] = 'unbound'
                elif mutation == 'profile':
                    trace['provenance']['embedded_source_sha256']['crypto-profile.json'] = 'd' * 64
                else:
                    trace['summary']['measured']['final'] = 0
                with self.assertRaises(summary.Invalid):
                    summary.aggregate(*values)

    def test_setup_empty_check_fields_commands_and_order(self):
        for mutation in ('independent_index', 'duplicate', 'boolean', 'unhashable', 'missing_command',
                         'failed_command', 'extra_command', 'late_command'):
            with self.subTest(mutation=mutation):
                values = fixture()
                trace = values[3]
                if mutation == 'independent_index':
                    trace['initial_empty_wallet_checks'] = [1]
                elif mutation == 'duplicate':
                    trace['initial_empty_wallet_checks'] = [2, 2]
                elif mutation == 'boolean':
                    trace['initial_empty_wallet_checks'] = [True]
                elif mutation == 'unhashable':
                    trace['initial_empty_wallet_checks'] = [[]]
                elif mutation == 'missing_command':
                    trace['setup_commands'] = []
                elif mutation == 'failed_command':
                    trace['setup_commands'][0]['succeeded'] = False
                elif mutation == 'extra_command':
                    trace['setup_commands'].append(command('status', 0))
                else:
                    trace['setup_commands'][0] = command('status', 0)
                    trace['setup_commands'][0]['offsets_ns']['command_finished'] = 81
                with self.assertRaises(summary.Invalid):
                    summary.aggregate(*values)

    def test_setup_interruption_before_empty_check_is_not_false_pass(self):
        for state in ('SETUP', 'SETUP_FAILED'):
            with self.subTest(state=state):
                values = fixture()
                trace = values[3]
                trace.update(state=state, summary=None, initial_empty_wallet_checks=[])
                for item in trace['actions']:
                    item.update(started_ns=None, deadline_ns=None, finished_ns=None, outcome='NOT_STARTED',
                                attempted=False, tx_id_hex=None, commands=[], polls=[], checkpoint=None,
                                offsets_ns=dict.fromkeys(summary.OBS), artifact_sha256={},
                                artifact_bytes=dict.fromkeys(item['artifact_bytes']))
                values[2].update(status='FAIL', driver_state=state, driver_exit_code=1)
                schema, _ = summary.aggregate(*values)
                self.assertEqual(schema['status'], 'FAIL')
                self.assertEqual(schema['counts']['attempted'], 0)

    def test_initial_empty_check_deduplicates_reused_sender_wallet(self):
        # Public trace omits wallet paths. A->B, B->C (exact spend/no change),
        # D->B, B->E can reuse B with only one initial check. B never has
        # two prior receipts available together; the native driver checks this.
        values = fixture()
        trace = values[3]
        trace['actions'] = [action(0, 'warmup'), action(1, dependency=0),
                            action(2), action(3, dependency=2)]
        trace['initial_empty_wallet_checks'] = [1]
        trace['bounds']['action_deadlines_seconds'].append(1)
        values[2].update(planned_actions=4, measured_actions=3)
        values[2]['verified_replay']['height'] = 4
        values[2]['verified_replay']['verified'].update(height=4, verified_blocks=4)
        refresh(trace)
        summary.aggregate(*values)
        trace['initial_empty_wallet_checks'] = [3]
        with self.assertRaisesRegex(summary.Invalid, 'DEPENDENT_INITIAL_EMPTY_CHECK'):
            summary.aggregate(*values)

    def test_dependent_consumption_requires_preparation_and_scan_chronology(self):
        for mutation in ('pre_scan', 'pre_scan_failed', 'post_scan_failed', 'before_scan', 'after_final',
                         'journal', 'submit', 'payment', 'prior_not_pass', 'checkpoint_before_parent'):
            with self.subTest(mutation=mutation):
                values = fixture()
                item = values[3]['actions'][2]
                if mutation == 'pre_scan':
                    item['commands'].pop(0)
                elif mutation == 'pre_scan_failed':
                    item['commands'][0]['succeeded'] = False
                elif mutation == 'post_scan_failed':
                    item['commands'][2]['succeeded'] = False
                elif mutation == 'before_scan':
                    item['offsets_ns']['dependent_input_consumption_verified'] = 2149
                elif mutation == 'after_final':
                    item['offsets_ns']['dependent_input_consumption_verified'] = 2181
                elif mutation == 'journal':
                    item['offsets_ns']['pending_journal_complete'] = None
                elif mutation == 'submit':
                    item['commands'][1]['offsets_ns']['submit_request_complete'] = None
                    item['offsets_ns']['admission_reported'] = None
                elif mutation == 'payment':
                    item['artifact_bytes']['payment'] = None
                    del item['artifact_sha256']['payment']
                elif mutation == 'prior_not_pass':
                    values[3]['actions'][1].update(outcome='FAILED', failure_code='PUBLIC_TEST_FAILURE')
                else:
                    item['checkpoint']['height'] = 1
                refresh(values[3])
                with self.assertRaises(summary.Invalid):
                    summary.aggregate(*values)

    def test_dependent_durable_send_does_not_require_admission(self):
        values = fixture()
        item = values[3]['actions'][2]
        item['commands'][1].update(succeeded=False, error_code='UNAVAILABLE')
        item['offsets_ns']['admission_reported'] = None
        refresh(values[3])
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['latencies']['dependent_respend']['samples'], 1)
        self.assertEqual(detail['populations']['measured']['counts']['admission_reported'], 1)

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
        self.assertEqual(schema['measurement_seconds'], 1140 / 1e9)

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
        receive = summary.first_command(item, 'receive')['offsets_ns']
        receive['recipient_verification_complete'] = late + 1
        receive['command_finished'] = late + 2
        scan = item['commands'][-1]['offsets_ns']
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
        item = values[3]['actions'][2]
        item['commands'].insert(3, command('scan', 2090))
        item['offsets_ns']['checkpoint_inclusion_verified'] = 2161
        refresh(values[3])
        schema, detail = summary.aggregate(*values)
        self.assertEqual(schema['latencies']['checkpoint_lag']['samples'], 1)
        self.assertEqual(detail['populations']['measured']['counts']['checkpoint_observed_before_final'], 1)
        self.assertEqual(detail['actions'][2]['offsets_ns']['checkpoint_inclusion_verified'], 2161)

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
