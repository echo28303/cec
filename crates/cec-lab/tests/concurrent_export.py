"""Bounded public structural fixtures; never native benchmark or secret evidence.

The test methods launch no child/service, HTTP, wallet, proof or Cargo work and
read no real keys. The outer test command requires a verified RAM-only unit.
The retained helper's actual-pattern reader is replaced only in this test file
with declared public test bytes. Temporary files remain within ignored .local.
"""
import contextlib
import copy
import importlib.util
import io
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
T = module('cec_concurrent_public_storage_fixtures', 'crates/cec-lab/tests/storage_metrics.py')
HASH, NS = 'a' * 64, 10**9
RUN_ID, BOOT = 'a' * 32, '01234567-89ab-cdef-0123-456789abcdef'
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
        with self.assertRaisesRegex((X.Failure, X.S.Failure, X.E.Failure, X.M.Invalid, X.N.Invalid, X.C.Invalid), '^' + code + '$'):
            function(*args)

    def test_schema_validator_preflight_uses_real_draft_2020_validator(self):
        validator = X.require_schema_validator()
        self.assertEqual(validator.__name__, 'Draft202012Validator')
        fixture = self.fixture(mode='cec', kind='real_wallet', bounded=(1, 100, 2))
        bundle = self.bundle(fixture)
        X.H.validate_original(X.H.parse(bundle['benchmark-result.json']))

    def test_command_v1_projection_remains_unchanged(self):
        raw = F.command('scan', 100, 'c' * 64)
        projected = X.command(raw)
        self.assertEqual(projected['schema'], 'cec-sanitized-wallet-command-timings-v1')
        self.assertNotIn('history_read_retry', projected)

    def test_v2_history_retry_survives_action_projection_without_raw_diagnostics(self):
        raw = F.command('send', 100, 'c' * 64)
        raw.update(schema='cec-wallet-command-timings-v2', succeeded=False,
            error_code='UNTRUSTED_PRIVATE_DIAGNOSTIC_SENTINEL', history_read_retry={
                'schema': 'cec-wallet-history-read-retry-v1', 'request': 'stream_checkpoints',
                'page_limit': 1, 'deadline_ns': 150, 'retry_limit': 8,
                'busy': [{'attempt': 1, 'from_height': 7, 'started_ns': 106, 'finished_ns': 107,
                    'retry_started_ns': 108, 'code': 'BUSY'}],
            })
        row = {'sample': 1, 'depends_on': [], 'started_ns': 100, 'deadline_ns': 200,
            'finished_ns': 150, 'outcome': 'FAILED', 'tx_id_hex': 'c' * 64,
            'attempted': True, 'exact_retries': 0, 'poll_count': 0, 'in_flight_command': None,
            'offsets_ns': {}, 'artifact_sha256': None, 'artifact_bytes': None, 'checkpoint': None,
            'failure_code': 'SYNTHETIC_FAILURE', 'commands': [raw], 'polls': []}
        # Exercise the real nested validator and the action projection path.
        projected = X.safe_actions([row])[0]['commands'][0]
        self.assertEqual(projected['schema'], 'cec-sanitized-wallet-command-timings-v2')
        self.assertEqual(projected['history_read_retry'], raw['history_read_retry'])
        self.assertEqual(projected['failure_diagnostic']['classification'], 'REDACTED_UNRECOGNIZED')
        self.assertNotIn('error_code', projected)
        self.assertNotIn('UNTRUSTED_PRIVATE_DIAGNOSTIC_SENTINEL', X.encode(projected).decode('ascii'))
        raw['history_read_retry']['deadline_ns'] = row['deadline_ns'] + 1
        self.expect('HISTORY_RETRY_ACTION_DEADLINE', X.safe_actions, [row])

    def test_w08_nested_scan_retry_cap_and_fixed_deadline_diagnostic(self):
        scan = F.command('scan', 100, None)
        scan.update(schema='cec-wallet-command-timings-v2', succeeded=False,
            error_code='HISTORY_SYNC_DEADLINE_REACHED', history_read_retry={
                'schema': 'cec-wallet-history-read-retry-v1', 'request': 'stream_checkpoints',
                'page_limit': 1, 'deadline_ns': 150, 'retry_limit': 8, 'busy': []})
        value = {'schema': 'cec-w08-native-preparation-observation-v1', 'action': 1,
                 'scope': 'genuine wallet preparation and signed scan, not a CLI send or HTTP submission',
                 'started_ns': 100, 'finished_ns': 180, 'scan': scan,
                 'offsets_ns': dict.fromkeys(X.L.WALLET_STAGES), 'tx_id_hex': None,
                 'error': 'W08_SIGNED_SCAN'}
        projected = X.w08_preparation(value, deadline=150)
        self.assertEqual(projected['scan']['history_read_retry'], scan['history_read_retry'])
        self.assertEqual(projected['scan']['failure_diagnostic']['classification'], 'VERIFIED_FIXED_CODE')
        self.assertEqual(projected['scan']['failure_diagnostic']['error_code'], 'HISTORY_SYNC_DEADLINE_REACHED')
        row = {'sample': 'measured', 'depends_on': None, 'started_ns': 100, 'deadline_ns': 150,
               'finished_ns': 180, 'outcome': 'FAILED', 'tx_id_hex': None,
               'attempted': True, 'exact_retries': 0, 'poll_count': 0, 'in_flight_command': None,
               'offsets_ns': {}, 'artifact_sha256': {}, 'artifact_bytes': {}, 'checkpoint': None,
               'failure_code': 'W08_SIGNED_SCAN', 'commands': [value], 'polls': []}
        exported = X.safe_actions([row], w08=True)[0]['commands'][0]
        self.assertEqual(exported['scan']['history_read_retry'], scan['history_read_retry'])
        row['deadline_ns'] = 149
        with self.assertRaisesRegex(X.Failure, '^HISTORY_RETRY_ACTION_DEADLINE$'):
            X.safe_actions([row], w08=True)
        with self.assertRaisesRegex(X.Failure, '^HISTORY_RETRY_ACTION_DEADLINE$'):
            X.w08_preparation(value, deadline=149)

    def test_missing_schema_validator_fails_before_run_or_candidate_work(self):
        run_dir = self.base / 'missing-run'
        candidate = run_dir / 'evidence/concurrent-missing-run/candidate-summary-public'
        argv = ['cec-concurrent-export.py', 'prepare', '--run-dir', str(run_dir),
            '--driver-freeze', str(self.base / 'driver-freeze.json'),
            '--network-freeze', str(self.base / 'network-freeze.json'),
            '--name', 'missing-run', '--candidate-name', 'public', '--execution', 'concurrent']
        stderr = io.StringIO()
        with patch.dict(X.sys.modules, {'jsonschema': None}), \
             patch.object(X.sys, 'argv', argv), \
             patch.object(X.S, 'load_lifecycle', side_effect=AssertionError('run read reached')) as load_lifecycle, \
             patch.object(X.S, 'load_reviewed_run', side_effect=AssertionError('run read reached')) as load_run, \
             patch.object(X, 'write_candidate', side_effect=AssertionError('candidate write reached')) as write_candidate, \
             patch.object(X, 'combine', side_effect=AssertionError('combine reached')) as combine, \
             contextlib.redirect_stderr(stderr):
            result = X.cli_main()
        self.assertEqual(result, 1)
        self.assertEqual(stderr.getvalue(), X.SCHEMA_VALIDATOR_UNAVAILABLE + '\n')
        load_lifecycle.assert_not_called()
        load_run.assert_not_called()
        write_candidate.assert_not_called()
        combine.assert_not_called()
        self.assertFalse(candidate.exists())
        self.assertEqual(sorted(path.name for path in self.base.iterdir()), ['RUN-SENTINEL.json'])

    def test_other_cli_refusals_keep_the_generic_private_marker(self):
        argv = ['cec-concurrent-export.py', 'prepare', '--run-dir', str(self.base / 'run'),
            '--driver-freeze', str(self.base / 'driver-freeze.json'),
            '--network-freeze', str(self.base / 'network-freeze.json'),
            '--name', 'public-run', '--candidate-name', 'public', '--execution', 'concurrent']
        stderr = io.StringIO()
        old_umask = os.umask(0o077)
        try:
            with patch.object(X.sys, 'argv', argv), \
                 patch.object(X.S, 'load_lifecycle', side_effect=X.S.Failure('SYNTHETIC_PRIVATE_REFUSAL')) as load_lifecycle, \
                 contextlib.redirect_stderr(stderr):
                result = X.cli_main()
        finally:
            os.umask(old_umask)
        self.assertEqual(result, 1)
        self.assertEqual(stderr.getvalue(), X.PRIVATE_FAILURE + '\n')
        self.assertNotIn('SYNTHETIC_PRIVATE_REFUSAL', stderr.getvalue())
        load_lifecycle.assert_called_once_with()

    def sample(self, cpu=1000000):
        return {'cpu.stat': f'usage_usec {cpu}\nuser_usec {cpu}\nsystem_usec 0\nnr_throttled 0',
            'memory.current': '4096', 'memory.peak': '8192', 'pids.current': '1',
            'memory.events': 'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0',
            'io.stat': '8:0 rbytes=8192 wbytes=4096 rios=2 wios=1 dbytes=0 dios=0'}

    def accounting(self):
        # Public structural counters. This is not a kernel or native run.
        direct = []
        for index, (role, validator) in enumerate([(role, i) for role in ['node', 'engine'] for i in range(4)] + [('driver', None)]):
            direct.append({'index': index, 'pid': 700 + index, 'start_ticks': 100 + index,
                'role': role, 'validator_index': validator, 'phase': 'driver' if role == 'driver' else 'startup',
                'launch_started_ns': 200 + index * 10, 'launch_observed_ns': 201 + index * 10,
                'terminal_observed_ns': (5000 if role == 'driver' else 9500) + index * 10,
                'wait_finished_ns': (5001 if role == 'driver' else 9501) + index * 10,
                'terminal': 'WAIT4_REAPED', 'exit_code': 0, 'io_at_exit': None,
                'io_at_exit_unavailable_reason': 'TERMINAL_PROC_IO_PERMISSION_DENIED',
                'rusage': {'user_cpu_usec': index + 1, 'system_cpu_usec': 1, 'input_512b_units': 0, 'output_512b_units': 8}})
        direct[-1].update(launch_started_ns=400, launch_observed_ns=401)
        direct.append({'index': 9, 'pid': 709, 'start_ticks': 109, 'role': 'supervisor_child',
            'validator_index': None, 'phase': 'replay', 'launch_started_ns': 7000, 'launch_observed_ns': 7001,
            'terminal_observed_ns': 9000, 'wait_finished_ns': 9001, 'terminal': 'WAIT4_REAPED', 'exit_code': 0,
            'io_at_exit': None, 'io_at_exit_unavailable_reason': 'TERMINAL_PROC_IO_PERMISSION_DENIED',
            'rusage': dict.fromkeys(X.S.USAGE_NAMES, 0)})
        summed = {key: sum(row['rusage'][key] for row in direct) for key in X.S.USAGE_NAMES}
        own = {'user_cpu_usec': 10, 'system_cpu_usec': 20, 'input_512b_units': 0, 'output_512b_units': 4}
        io = dict.fromkeys(X.H.IO_NAMES, 0); io.update(rchar=5000, wchar=2000, syscr=30, syscw=30, write_bytes=38912)
        before = {'started_ns': 100, 'finished_ns': 110, 'self': dict.fromkeys(X.S.USAGE_NAMES, 0),
            'children': dict.fromkeys(X.S.USAGE_NAMES, 0), 'self_and_waited_children_io': dict.fromkeys(X.H.IO_NAMES, 0)}
        after = {'started_ns': 10000, 'finished_ns': 10010, 'self': dict(own), 'children': dict(summed), 'self_and_waited_children_io': dict(io)}
        return {'schema': 'cec-lifecycle-task-io-v1', 'complete': True, 'reason_codes': [],
            'clock': 'supervisor-monotonic-nanoseconds', 'before': before, 'after': after,
            'accounted_deltas': {'self': dict(own), 'children': dict(summed), 'self_and_waited_children_io': dict(io)},
            'whole_execution_rusage': {key: own[key] + summed[key] for key in X.S.USAGE_NAMES}, 'whole_execution_io': dict(io),
            'direct_children': direct, 'adopted_children': [], 'remaining_direct_children': [], 'wait4_sum': dict(summed),
            'subreaper_enabled': True, 'input_output_unit_bytes': 512, 'cpu_sum_rounding_allowance_usec': 10,
            'capabilities': {'kernel_release': '7.0.0-31-generic', 'kernel_config_sha256': HASH,
                'task_io_header_sha256': X.S.TASK_IO_HEADER_SHA, 'python_subprocess_sha256': X.S.SUBPROCESS_SHA,
                'python_executable_sha256': X.S.PYTHON_EXECUTABLE_SHA, 'gnu_time_sha256': X.S.GNU_TIME_SHA,
                'task_io_accounting_enabled': True}, 'coverage': {'known_child_wait4_census_complete': True,
                'final_parent_counters_observed': True, 'terminal_branch_proc_io_complete': False},
            'scope': X.S.LIFECYCLE_SCOPE, 'semantics': X.S.LIFECYCLE_SEMANTICS}

    def fixture(self, mode='cec', kind='real_wallet', bounded=None, constructing_v3=False):
        run_dir = self.base / ('run-' + mode + '-' + kind)
        directory = run_dir / 'evidence/concurrent-public'
        count, interval_ms, drain_seconds = (12, 5000, 120) if bounded is None else bounded
        version = 'v1' if bounded is None else 'v2'
        spacing = interval_ms * 1000000
        start = 10 * NS
        window_end = start + count * spacing
        finish = window_end + drain_seconds * NS
        collected = finish + (0 if bounded is None else 10)
        plan = {'schema': 'cec-concurrent-load-plan-' + version,
            'reference_plan_file': str(directory / 'private/reference-plan.json'), 'kind': kind,
            'measured_actions': count, 'arrival_interval_ms': interval_ms, 'drain_seconds': drain_seconds,
            'artifact_poll_interval_ms': 1000, 'history_poll_interval_ms': 1000, 'observer_roles': 2, 'retry_rounds': 2}
        plan_hash = X.S.sha(self.put(directory / 'private/concurrent-plan.json', plan))
        journals = {role: [] for role in X.ROLES}
        def emit(role, at, event):
            journals[role].append({'role': role, 'sequence': len(journals[role]) + 1, 'recorded_ns': at, 'event': event})
        history_phase = {'role': 'history', 'kind': 'history_height_hint', 'started_ns': start + 1,
            'finished_ns': start + 2, 'code': 'RESPONSE'}
        emit('history', start + 2, {'event': 'phase', 'index': None, **{key: value for key, value in history_phase.items() if key != 'role'}})
        emit('history', start + 3, {'event': 'history', 'height': 2, 'state_hash': HASH, 'native_tip': HASH, 'verified_ns': start + 3})
        actions = []
        for index in range(1, count + 1):
            at = start + (index - 1) * spacing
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
            action = {'index': index, 'scheduled_ns': at, 'deadline_ns': min(at + 120 * NS, finish),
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
            emit(role, collected - 2, {'event': 'complete'})
        deliveries = [{key: value for key, value in row.items() if key != 'event'} |
            {'persisted_ns': row['recorded_ns'] + 1, 'reducer_received_ns': row['recorded_ns'] + 2}
            for rows in journals.values() for row in rows]
        deliveries.sort(key=lambda row: row['reducer_received_ns'])
        provenance = {'executing_binary_sha256': HASH, 'embedded_source_sha256': {name: HASH for name in X.H.SOURCE_NAMES},
            'compiler_and_features': 'recorded_by_external_locked_build_manifest',
            **{'concurrent_' + name + '_sha256': HASH for name in ['module', 'records', 'workers', 'entry', 'plan_schema']}}
        trace = {'schema': 'cec-concurrent-load-trace-' + version, 'state': 'PASS', 'clock': 'single-process-Instant-origin-nanoseconds',
            'run_id': RUN_ID, 'run_manifest_sha256': HASH, 'mode': mode, 'kind': kind, 'plan_sha256': plan_hash,
            'provenance': provenance, 'bounds': {'calibration_only': version == 'v1', 'measured_actions': count,
                'spacing_ns': spacing, 'per_action_limit_ns': 120 * NS, 'drain_limit_ns': drain_seconds * NS,
                'arrival_queue': count, 'observation_queue': count + 1,
                'issuer_census_grace_ns': 0 if bounded is None else 120 * NS,
                'issuer_census_deadline_ns': finish + (0 if bounded is None else 120 * NS)},
            'arrival_start_ns': start, 'arrival_window_end_ns': window_end,
            'global_drain_deadline_ns': finish, 'finished_ns': collected,
            'role_sequences': {role: len(rows) for role, rows in journals.items()},
            'role_recorded_ns': {role: rows[-1]['recorded_ns'] for role, rows in journals.items()}, 'completed_roles': list(X.ROLES),
            'actions': actions, 'history': [{'height': 2, 'state_hash_hex': HASH, 'native_tip_hex': HASH, 'verified_ns': start + 3}],
            'role_phases': [history_phase], 'failures': [], 'journal_event_count': len(deliveries), 'journal_deliveries': deliveries}
        summary = {'schema': 'cec-concurrent-load-summary-' + version, 'state': 'PASS', 'kind': kind, 'planned': count, 'warmup': 1,
            'submission_event_census_complete': True, 'offers_recorded': count, 'enqueues_recorded': count,
            'issuer_dequeues_recorded': count, 'known_logical_submissions': count, 'known_http_attempts': count, 'known_retry_attempts': 0,
            'reserved': count if mode == 'cec' else 0, 'pc_observed': count if mode == 'cec' else 0,
            'final': count, 'checkpointed': count, 'spendable': count, 'invalid_evidence': 0, 'locally_rejected': 0,
            'timed_out': 0, 'stalled_poll_limit': 0, 'known_unresolved_submitted': 0}
        for name, value in [('trace.json', trace), ('summary.json', summary)]:
            self.put(directory / 'driver' / name, value)
        for role, rows in journals.items():
            self.put(directory / 'driver' / (role + '.jsonl'), b''.join(X.encode(row).replace(b'\n', b'') + b'\n' for row in rows))
        setup_actions = [F.action(0, mode, fallback=mode == 'bft-control')]
        for _ in range(count):
            setup_actions.append({'sample': 'measured', 'depends_on': None, 'started_ns': None, 'deadline_ns': None,
                'finished_ns': None, 'outcome': 'NOT_STARTED', 'failure_code': None, 'tx_id_hex': None,
                'attempted': False, 'exact_retries': 0, 'poll_count': 0, 'in_flight_command': None,
                'offsets_ns': dict.fromkeys(X.H.OBS), 'commands': [], 'polls': [], 'artifact_sha256': {},
                'artifact_bytes': dict.fromkeys(['payment', 'reserve_certificate', 'publish_certificate', 'receipt']), 'checkpoint': None})
        setup = {'schema': 'cec-concurrent-load-setup-v1', 'state': 'PASS', 'clock': trace['clock'], 'run_id': trace['run_id'],
            'run_manifest_sha256': HASH, 'mode': mode, 'provenance': {key: provenance[key] for key in
                ['executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features']},
            'bounds': {'warmup': 1, 'measured': count, 'setup_is_measured': False}, 'setup_commands': [],
            'initial_empty_wallet_checks': list(range(count + 1)), 'actions': setup_actions, 'summary': None}
        if kind == 'consensus_only':
            for item in actions:
                clocks = F.command('send', 2000000 + item['index'] * 1000, item['tx_id_hex'])['offsets_ns']
                setup['setup_commands'].append({'kind': 'genuine_pregeneration', 'action': item['index'],
                    'scope': 'native proof and durable bytes before arrivals, consensus-only preparation',
                    'timings': {'schema': 'cec-wallet-preparation-timings-v1', 'clock': 'shared-process-monotonic-offsets',
                        'tx_id_hex': item['tx_id_hex'], 'offsets_ns': {key: clocks[key] for key in X.L.WALLET_STAGES}}})
        self.put(directory / 'driver/setup/trace.json', setup)
        manifest = {'run_id': RUN_ID, 'mode': mode, 'config_hash_hex': HASH, 'profile_id_hex': HASH,
            'engine_genesis_sha256': HASH, 'code_commit': 'c' * 40, 'dirty_tree': ['PUBLIC_FIXTURE'],
            'resources': dict(X.L.RESOURCES), 'validators': [{'operator_id': f'v{i:03}', 'engine_node_id': f'{i+1:040x}'} for i in range(4)]}
        run = SimpleNamespace(path=run_dir, manifest=manifest, manifest_hash=HASH, processes=lambda: [], check_process=lambda _: False)
        run.binary = lambda name: str(run_dir / 'bin/cec-engine-guard')
        run.launch_arguments = lambda member, kind: [run.binary(kind), 'start', '--home',
            str(run_dir / 'validators' / member['operator_id'] / 'comet-home')]
        storage = [{'operator_id': member['operator_id'], 'role': role, 'files': 1, 'file_length_bytes': 100,
            'allocated_bytes': 4096, 'status': 'OBSERVED', 'scope': 'public synthetic fixture'}
            for member in manifest['validators'] for role in ['cec_database', 'native_database']]
        resources = {'schema': 'cec-concurrent-resource-observations-v5', 'cgroup_io_mode': 'required', 'run_id': run.manifest['run_id'], 'scope': 'PUBLIC',
            'lifecycle_task_io': self.accounting(),
            'process_observations': [], 'node_metric_observations': [], 'clock_ticks_per_second': 100,
            'storage_before': storage, 'limitations': []}
        supervisor = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS', 'driver_exit_code': 0,
            'kind': kind, 'cgroup_io_mode': 'required', 'plans': {'wrapper_sha256': plan_hash},
            'lifecycle_task_io': self.accounting(),
            'resource_contract_before': {'properties': {'MainPID': '777', 'MemorySwapMax': '0'}, 'swap': self.swap(),
                'sample': self.sample(), 'cgroup_io': {'mode': 'required', 'status': 'OBSERVED',
                'reason': None, 'parent_available': True, 'parent_enabled': True, 'io_stat_exists': True}}, 'dedicated_cgroup_after': self.sample(2000000),
            'storage_after_stop': storage, 'workload_sha256': HASH}
        supervisor['owned_network_children'] = [{'pid': row['pid'], 'start_ticks': str(row['start_ticks']), 'kind': row['role'],
            'terminal': 'OWNED_CHILD_REAPED', 'exit_code': row['exit_code']} for row in supervisor['lifecycle_task_io']['direct_children'][:8]]
        driver_row = next(row for row in supervisor['lifecycle_task_io']['direct_children'] if row['role'] == 'driver')
        self.put(directory / 'process.json', {'state': 'TERMINAL', 'pid': driver_row['pid'], 'start_ticks': driver_row['start_ticks'],
            'boot_id': BOOT, 'exit_code': 0, 'cleanup': {'live_members_after': [], 'errors': []}})
        self.add_storage_fixture(run, directory, supervisor, resources, count)
        self.add_native_fixture(run, directory, resources)
        self.put(directory / 'resources.json', resources)
        # The v3 constructor supplies its final shared-owner records before validation.
        # No driver result is exposed until readiness_fixture validates that actual v3 trace.
        supervisor['driver'] = (None if constructing_v3 else
            X.S.validate_trace(directory, run.manifest['run_id'], HASH, mode, kind, plan_hash, provenance))
        self.put(directory / 'result.json', supervisor)
        freezes = {'expected_trace_provenance': provenance, 'driver_sha256': HASH, 'profile': {
            name: HASH for name in ['Cargo.lock', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json', 'artifacts/verification-key.bin']}}
        return run, directory, supervisor, freezes, trace, setup, resources

    def swap(self):
        return {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0, 'events': {'high': 0, 'max': 0, 'fail': 0}}

    def readiness_fixture(self, mode='cec', count=2, interval_ms=500, kind='consensus_only'):
        """Actual v3 collector input; public structural data, no native claim."""
        fixture = self.fixture(mode=mode, kind=kind, bounded=(count, interval_ms, 120), constructing_v3=True)
        run, directory, supervisor, freezes, trace, setup, resources = fixture
        wrapper = X.S.read_json(directory / 'private/concurrent-plan.json', private=True)
        wrapper.update(schema='cec-concurrent-load-plan-v3', offered_interval_ms=count * interval_ms)
        plan_hash = X.S.sha(self.put(directory / 'private/concurrent-plan.json', wrapper))
        reference_actions = []
        for index in range(count + 1):
            sender = self.put(run.path / f'wallet-configs/s{index:02}.json', {'public': True})
            recipient = self.put(run.path / 'wallet-configs' / ('r00.json' if index == 0 else 'r-measured.json'), {'public': True})
            request = self.put(directory / f'private/request-{index}.json', {'address': f'PUBLIC-{index}', 'amount': 40})
            reference_actions.append({'sample': 'warmup' if index == 0 else 'measured',
                'sender_config': str(sender), 'recipient_config': str(recipient), 'request_file': str(request),
                'deadline_seconds': 120, 'depends_on': None})
        self.put(directory / 'private/reference-plan.json', {'schema': 'cec-wallet-end-to-end-plan-v3',
            'run_directory': str(run.path), 'run_id': RUN_ID, 'run_manifest_sha256': HASH,
            'output_directory': str(directory / 'driver'), 'poll_interval_ms': 1000,
            'max_polls_per_action': 120, 'artifact_timeout_ms': 2000, 'max_exact_retries': 2,
            'drain_seconds': 120, 'actions': reference_actions})
        setup['schema'] = 'cec-concurrent-load-setup-v2'
        del setup['initial_empty_wallet_checks']
        setup['recipient_empty_checks'] = [{'phase': 'before_warmup', 'representative_index': 0},
            {'phase': 'before_warmup', 'representative_index': 1}, {'phase': 'after_warmup', 'representative_index': 1}]
        self.put(directory / 'driver/setup/trace.json', setup)
        records = {role: [json.loads(raw) for raw in (directory / f'driver/{role}.jsonl').read_text().splitlines()]
            for role in X.ROLES}
        for action in trace['actions']:
            for role in X.ROLES:
                for row in records[role]:
                    event = row['event']
                    if event.get('index') == action['index'] and event['event'] in {
                            'observation_queue_intent', 'observation_enqueued', 'observation_dequeued'}:
                        event['tx_id_hex'] = action['tx_id_hex']
            if mode == 'cec':
                for phase_kind in ('strict_receipt_certificates_and_exact_bytes', 'native_receipt_verify_and_encrypted_sync'):
                    phase = {'role': 'recipient', 'kind': phase_kind, 'started_ns': action['scheduled_ns'] + 61,
                        'finished_ns': action['scheduled_ns'] + 62, 'code': 'VERIFIED'}
                    action['phases'].append(phase)
                    records['recipient'].append({'role': 'recipient', 'sequence': 0, 'recorded_ns': phase['finished_ns'],
                        'event': {'event': 'phase', 'index': action['index'],
                            **{key: value for key, value in phase.items() if key != 'role'}}})
        start = trace['arrival_start_ns']
        records['recipient'].extend([
            {'role': 'recipient', 'sequence': 0, 'recorded_ns': start - 10,
                'event': {'event': 'recipient_owner_opened', 'owner': 0, 'representative_index': 1}},
            {'role': 'recipient', 'sequence': 0, 'recorded_ns': start - 9,
                'event': {'event': 'recipient_snapshot_applied', 'owner': 0, 'height': 1, 'verified_ns': start - 20}},
            {'role': 'recipient', 'sequence': 0, 'recorded_ns': trace['finished_ns'] - 3,
                'event': {'event': 'recipient_owner_closed', 'owner': 0, 'activated_indices': list(range(1, count + 1)),
                    'receipts_retained': list(range(1, count + 1)) if mode == 'cec' else []}}])
        deliveries = []
        for role, rows in records.items():
            rows.sort(key=lambda row: row['recorded_ns'])
            for sequence, row in enumerate(rows, 1):
                row['sequence'] = sequence
                deliveries.append({key: value for key, value in row.items() if key != 'event'} |
                    {'persisted_ns': row['recorded_ns'] + 1, 'reducer_received_ns': row['recorded_ns'] + 2})
            self.put(directory / f'driver/{role}.jsonl', b''.join(X.encode(row).replace(b'\n', b'') + b'\n' for row in rows))
        deliveries.sort(key=lambda row: row['reducer_received_ns'])
        census = {name: list(range(1, count + 1)) for name in ('assigned_indices', 'task_received_indices', 'activated_indices', 'task_received_activated_terminal')}
        census.update(scheduler_rejected=[], issuer_terminal_without_task=[], task_received_late_nonactivated=[])
        trace.update(schema='cec-concurrent-load-trace-v3', plan_sha256=plan_hash,
            producer_recipient_census=census, journal_deliveries=deliveries, journal_event_count=len(deliveries),
            role_sequences={role: len(rows) for role, rows in records.items()},
            role_recorded_ns={role: rows[-1]['recorded_ns'] for role, rows in records.items()},
            clock_bridge={'clock_name': 'CLOCK_MONOTONIC', 'boot_id': BOOT, 'time_namespace_inode': 91,
                'rust_relative_marker_ns': 100, 'monotonic_before_ns': 2*NS + 100,
                'monotonic_after_ns': 2*NS + 102, 'bracket_width_ns': 2})
        trace['bounds'].update(observer_roles=2, issuer_roles=1, arrival_roles=1, reducer_roles=1,
            rayon_threads=2, history_helpers_from_history_role=1, native_helper_go_threads=2,
            whole_descendant_cpu_enforcement='public fixture', max_polls_per_action=120, max_history_polls=240,
            artifact_poll_interval_ms=1000, history_poll_interval_ms=1000, max_retained_snapshots=2,
            event_queue=4 * count, role_journal_max_bytes=4*1024**2, event_max_bytes=65536, trace_max_bytes=8*1024**2,
            history_max_height=1000, history_max_bytes=1024, status_is_finality=False,
            capacity_or_steady_state_claim=False, artifact_timeout_ms=2000, initial_shared_history={'height': 1})
        summary = X.S.read_json(directory / 'driver/summary.json', private=True)
        summary.update(schema='cec-concurrent-load-summary-v3', producer_recipient_census=census)
        self.put(directory / 'driver/trace.json', trace); self.put(directory / 'driver/summary.json', summary)
        generated = X.S.read_json(run.path / 'generated-public.json', private=True)
        generated['wallet_names'] = [f's{i:02}' for i in range(count + 1)] + ['r00', 'r-measured']
        run.manifest['immutable_files_sha256']['generated-public.json'] = X.S.sha(self.put(run.path / 'generated-public.json', generated))
        supervisor.update(manifest_sha256=HASH, freezes=copy.deepcopy(freezes))
        binding = {'run_id': RUN_ID, 'mode': mode, 'manifest_sha256': HASH,
            'generated_public_sha256': run.manifest['immutable_files_sha256']['generated-public.json'],
            'config_sha256': HASH, 'profile_id_hex': HASH, 'engine_genesis_sha256': HASH, 'freeze_sha256': X.A.digest(freezes)}
        resources.update(schema='cec-concurrent-resource-observations-v8', boot_id=BOOT,
            time_namespace_inode=91, monotonic_origin_ns=2*NS,
            network_accounting=X.A.incomplete(binding, 'NETWORK_ACCOUNTING_REQUEST_ABSENT'))
        resources['node_metric_observations'][1].update(sequence=1, scheduled_elapsed_ns=resources['node_metric_observations'][1]['elapsed_ns'])
        for sample in resources['node_metric_observations']:
            for row in sample['nodes']:
                storage = row['metrics']['storage']
                row['metrics']['diagnostics'] = {'schema_version': X.C.DIAGNOSTIC_FIXED['schema_version'],
                    'available': False, 'context': copy.deepcopy(storage['context']),
                    'db_open_epoch_hex': storage['db_open_epoch_hex'], 'unavailable_reason': 'LOCK_POISONED'}
        self.put(directory / 'resources.json', resources)
        supervisor['plans']['wrapper_sha256'] = plan_hash
        supervisor['driver'] = X.S.validate_trace(directory, RUN_ID, HASH, mode, kind, plan_hash, freezes['expected_trace_provenance'])
        self.put(directory / 'result.json', supervisor)
        return fixture

    def add_storage_fixture(self, run, directory, supervisor, resources, population=12):
        # An explicit second, supervisor-only clock. The Rust fixture clocks
        # are intentionally different and never mapped onto these timestamps.
        for lifecycle in (supervisor['lifecycle_task_io'], resources['lifecycle_task_io']):
            for endpoint in ('before', 'after'):
                for name in ('started_ns', 'finished_ns'):
                    lifecycle[endpoint][name] *= 10000000
            for row in lifecycle['direct_children']:
                for name in ('launch_started_ns', 'launch_observed_ns', 'terminal_observed_ns', 'wait_finished_ns'):
                    row[name] *= 10000000
        generated = {'schema': 'cec-lab-generated-v0', 'mode': run.manifest['mode'], 'network_id_hex': 'b' * 64,
            'config_hash_hex': HASH, 'profile_id_hex': HASH,
            'wallet_names': [f'public-wallet-{i}' for i in range(2 * (population + 1))], 'validators': [
                {'operator_id': f'v{i:03}', 'libp2p_peer_id': T.context(i)['transport_peer_id']} for i in range(4)]}
        path = self.put(run.path / 'generated-public.json', generated)
        run.manifest['immutable_files_sha256'] = {'generated-public.json': X.S.sha(path)}
        contexts = X.storage_contexts(run.manifest, generated)
        primary = supervisor['lifecycle_task_io']['direct_children'][:8]
        history = [{'operator': f"v{row['validator_index']:03}", 'kind': row['role'], 'pid': row['pid'],
            'start_ticks': str(row['start_ticks']), 'boot_id': BOOT} for row in primary]
        self.put(run.path / 'processes.json', {'run_id': RUN_ID, 'manifest_sha256': HASH, 'processes': history})
        owners = [{'pid': str(row['pid']), 'start_ticks': row['start_ticks'], 'boot_id': BOOT} for row in history[:4]]
        clock = {'process': {'pid': '777', 'start_ticks': '100', 'boot_id': BOOT}, 'origin_monotonic_ns': str(2 * NS)}
        def process(pid, ticks):
            return {'pid': pid, 'start_ticks': ticks, 'cpu_ticks': 1, 'rss_bytes': 4096, 'lifetime_hwm_bytes': 8192,
                'io': dict.fromkeys(X.H.IO_NAMES, 0), 'threads': 1, 'state': 'S'}
        resources['process_observations'] = [{'elapsed_ns': 7 * NS, 'sample_finished_elapsed_ns': 7 * NS + 1,
            'nodes': [dict(process(row['pid'], int(row['start_ticks'])), operator_id=row['operator'], kind=row['kind'],
                recorded_primary=True) for row in history], 'driver_processes': [],
            'supervisor_process': process(777, 100), 'affinity_observations': [], 'swap': self.swap(),
            'cgroup_io': copy.deepcopy(supervisor['resource_contract_before']['cgroup_io']),
            'service_sample': copy.deepcopy(supervisor['resource_contract_before']['sample'])}]
        sweeps, rounds = [], []
        for phase, start, counter, native in [('before_driver', NS, 10, 1000),
                ('periodic', 7 * NS, 15, 1500), ('after_driver', 49100000000, 25, 2000)]:
            end = start + 200000000
            endpoints, metrics = [], []
            for index in range(4):
                storage = T.storage(index, counter, native)
                storage['context'] = copy.deepcopy(contexts[index])
                endpoints.append({'schema': 'cec-storage-endpoint-v1', 'clock': copy.deepcopy(clock),
                    'request_started_ns': str(start + index * 1000000),
                    'request_finished_ns': str(start + (index + 1) * 1000000),
                    'process_before': copy.deepcopy(owners[index]), 'process_after': copy.deepcopy(owners[index]),
                    'storage': storage, 'unavailable_reason': None})
                health = dict.fromkeys(('height', 'reserve_count', 'reserve_budget', 'durable_sequence', 'backlog',
                    'verification_active', 'verification_queued'), 0)
                health.update(ready=False, signing_halted=False, config_hash_hex=HASH, profile_id_hex=HASH)
                metrics.append({'operator_id': f'v{index:03}', 'health': health, 'health_unavailable_reason': None,
                    'metrics_unavailable_reason': None, 'metrics': dict.fromkeys(
                        ('submitted', 'rejected', 'collector_completed', 'collector_unresolved'), 0) | {
                        'transport': dict.fromkeys(('logical_frame_bytes_sent', 'logical_frame_bytes_received', 'rejected'), 0),
                        'storage': copy.deepcopy(storage)}})
            sweeps.append({'phase': phase, 'started_ns': str(start), 'finished_ns': str(end), 'endpoints': endpoints})
            rounds.append({'elapsed_ns': start, 'sample_finished_elapsed_ns': end, 'nodes': metrics})
        resources['node_metric_observations'] = rounds
        resources['storage_observations'] = {'schema': 'cec-benchmark-storage-observations-v1', 'clock': clock,
            'scope': X.STORAGE_SCOPE, 'members': [{'validator_index': str(index), 'validator_id': f'v{index:03}',
                'expected_context': contexts[index], 'expected_process': owners[index]} for index in range(4)],
            'samples': sweeps, 'driver_started_ns': '1900000000', 'driver_finished_ns': '49000000000', 'failure_codes': []}

    def storage_inputs(self, fixture):
        run, directory, *_ = fixture
        return {'generated_public': X.S.read_json(run.path / 'generated-public.json', private=True),
            'process_history': X.S.read_json(run.path / 'processes.json', private=True)['processes'],
            'driver_process': X.S.read_json(directory / 'process.json', private=True),
            'native_configs': [X.C.native_config(run.manifest, run.path, row['operator_id']) for row in run.manifest['validators']],
            'engine_launch_arguments': [run.launch_arguments(row, 'engine') for row in run.manifest['validators']]}

    def add_native_fixture(self, run, directory, resources):
        # Distinct public engine identities and native-image clocks. These
        # typed fixtures perform no socket, native or process operation.
        path = run.path / 'processes.json'
        history = X.S.read_json(path, private=True)
        engines = [row for row in history['processes'] if row['kind'] == 'engine']
        members = []
        run.manifest['immutable_files_sha256']['engine-genesis.json'] = HASH
        for index, (member, engine) in enumerate(zip(run.manifest['validators'], engines)):
            config_path = f"validators/{member['operator_id']}/comet-home/config/config.toml"
            config = self.put(run.path / config_path,
                b'db_backend = "goleveldb"\ndb_dir = "data"\n[tx_index]\nindexer = "kv"\n')
            digest = X.S.sha(config)
            run.manifest['immutable_files_sha256'][config_path] = digest
            engine.update(executable=run.binary('engine_guard'), argv=run.launch_arguments(member, 'engine'))
            owner = {name: str(engine[name]) for name in ('pid', 'start_ticks', 'boot_id')}
            members.append({'validator_index': str(index), 'validator_id': member['operator_id'],
                'expected_context': {'run_id': RUN_ID, 'cec_config_hash': HASH, 'genesis_sha256': HASH,
                                     'node_id': member['engine_node_id']},
                'expected_process': owner, 'index_enabled': True, 'native_config_sha256': digest})
        self.put(path, history)
        cec = resources['storage_observations']
        clock = copy.deepcopy(cec['clock'])
        sweeps = []
        for boundary, cec_sweep in enumerate([cec['samples'][0], cec['samples'][-1]]):
            start = int(cec_sweep['finished_ns']) + 1000000
            wrappers = []
            for index, member in enumerate(members):
                first = int(clock['origin_monotonic_ns']) + start + index * 1000000
                request_id = f'{boundary * 4 + index + 1:032x}'
                native_start = 100 + boundary * 200
                databases = [{'role': role, 'enabled': True, 'open_epoch': f'{index * 4 + role_index + 1:064x}',
                    'open_started_ns': '10', 'open_finished_ns': '20',
                    'sample_started_ns': str(native_start + role_index * 15 + 1),
                    'sample_finished_ns': str(native_start + role_index * 15 + 10),
                    'status': 'OBSERVED', 'unavailable_reason': None,
                    'compaction_counts': dict.fromkeys(X.N.COUNTS, '7' if boundary else '3'),
                    'levels': [{'level': '0', 'compaction_read_bytes': '105' if boundary else '100',
                        'compaction_write_bytes': '127' if boundary else '120',
                        'compaction_duration_ns': '141' if boundary else '130'}]}
                    for role_index, role in enumerate(X.N.ROLES)]
                response = {'schema': 'cec-native-storage-response-v1', **member['expected_context'],
                    'request_id': request_id, 'outcome': 'SNAPSHOT', 'code': 'OK',
                    'snapshot': {'schema': 'cec-native-storage-snapshot-v1',
                        'process': {**member['expected_process'], 'image_epoch': f'{index + 1:064x}'},
                        'clock': X.N.NATIVE_CLOCK, 'scope': X.N.NATIVE_SCOPE, 'sample_started_ns': str(native_start),
                        'sample_finished_ns': str(native_start + 100), 'databases': databases}}
                endpoint = {'schema': 'cec-native-storage-endpoint-v1', 'context': member['expected_context'],
                    'expected_process': member['expected_process'], 'request_id': request_id,
                    'observer_process': clock['process'], 'request_started_ns': str(first),
                    'request_deadline_ns': str(first + X.N.DEADLINE_NS), 'request_finished_ns': str(first + 500000),
                    **{name: copy.deepcopy(member['expected_process']) for name in ('process_before', 'process_after', 'peer_process')},
                    'response': response, 'unavailable_reason': None}
                wrappers.append({'endpoint': copy.deepcopy(endpoint), 'unavailable_reason': None})
            sweeps.append({'phase': cec_sweep['phase'], 'started_ns': str(start),
                'finished_ns': str(start + 4000000), 'endpoints': wrappers})
        resources['native_storage_observations'] = {'schema': 'cec-benchmark-native-storage-observations-v1',
            'clock': clock, 'scope': X.NATIVE_STORAGE_SCOPE, 'members': members, 'samples': sweeps,
            'driver_started_ns': cec['driver_started_ns'], 'driver_finished_ns': cec['driver_finished_ns'], 'failure_codes': []}

    def project(self, fixture, resources=None, supervisor=None):
        return X.resource_projection(fixture[6] if resources is None else resources,
            fixture[2] if supervisor is None else supervisor, fixture[0].manifest,
            storage_inputs=self.storage_inputs(fixture))

    def bundle(self, fixture, collection_hashes=None):
        run, directory, supervisor, freezes, *_ = fixture
        return X.candidate_bundle(run, directory, supervisor, freezes, {'run_manifest': HASH, **(collection_hashes or {})})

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
                    self.assertEqual(X.H.parse(bundle['trace.json'])['schema'], 'cec-concurrent-sanitized-trace-v2')
                    self.assertEqual(X.H.parse(bundle['setup.json'])['schema'], 'cec-concurrent-sanitized-setup-v2')

    def test_unknown_private_fields_and_free_diagnostic_text_never_project(self):
        row = self.fixture()[4]['actions'][0]
        row['private_request'] = 'PUBLIC_TEST_DISALLOWED_DATA'
        self.expect('OBJECT_FIELDS', X.action, row, 'cec')
        timing = F.command('send', 10, HASH)
        timing['succeeded'] = False
        timing['error_code'] = 'PUBLIC_TEST_DISCARDED_DIAGNOSTIC'
        projected = X.command(timing)
        self.assertTrue(projected['error_recorded'])
        self.assertNotIn('PUBLIC_TEST_DISCARDED_DIAGNOSTIC', json.dumps(projected))
        self.assertEqual(projected['failure_diagnostic']['classification'], 'REDACTED_UNRECOGNIZED')
        self.assertIsNone(projected['failure_diagnostic']['error_code'])

    def test_bounded_arrivals_keep_population_windows_and_complete_wallet_scan_groups(self):
        for mode, kind, count in [('cec', 'real_wallet', 3), ('bft-control', 'consensus_only', 15),
                                 ('cec', 'consensus_only', 1)]:
            with self.subTest(mode=mode, kind=kind, count=count):
                fixture = self.fixture(mode, kind, bounded=(count, 100, 2))
                bundle = self.bundle(fixture)
                result, detail, identity, trace = [X.H.parse(bundle[name]) for name in
                    ['benchmark-result.json', 'companion.json', 'identity.json', 'trace.json']]
                X.H.validate_original(result)
                self.assertEqual(detail['schema'], 'cec-concurrent-experiment-summary-v2')
                self.assertEqual(identity['schema'], 'cec-concurrent-experiment-identity-v2')
                self.assertEqual(identity['required_wallet_scan_groups'], [count + 1, count + 1])
                self.assertEqual(trace['source_schema'], 'cec-concurrent-load-trace-v2')
                self.assertEqual(len(trace['actions']), count)
                self.assertEqual(detail['planned'], count)
                setup = X.H.parse(bundle['setup.json'])
                self.assertEqual(setup['unstarted_measured_count'], count)
                self.assertEqual(setup['initial_empty_recipient_count'], count + 1)
                self.assertEqual(detail['arrivals']['offered'], count)
                self.assertEqual(detail['arrivals']['actual_never_submitted'], 0)
                self.assertEqual(result['counts']['final'], count)
                self.assertEqual(detail['intervals']['scheduled_seconds'], count / 10)
                self.assertEqual(result['measurement_seconds'], count / 10 + 2)
                self.assertEqual(detail['census_closeout']['observed_after_eligible_end_ns'], 10)
                self.assertEqual(detail['census_closeout']['actual_driver_finish_ns'], trace['finished_ns'])
                self.assertEqual(detail['census_closeout']['issuer_wait_deadline_ns'], trace['global_drain_deadline_ns'] + 120 * NS)
                self.assertTrue(all(row['deadline_ns'] == trace['global_drain_deadline_ns'] for row in trace['actions']))
                self.assertEqual(detail['consensus_only_preparation_count'], count if kind == 'consensus_only' else 0)
                self.assertNotIn('Excluded finite calibration', bundle['experiment-report.md'].decode())

    def test_wallet_scan_roster_must_cover_the_entire_declared_population(self):
        fixture = self.fixture(bounded=(3, 100, 2))
        run = fixture[0]
        path = run.path / 'generated-public.json'
        original = X.S.read_json(path, private=True)
        for roster in [original['wallet_names'][:-1], original['wallet_names'] + ['unexpected'],
                       original['wallet_names'][:-1] + [original['wallet_names'][0]]]:
            changed = dict(original, wallet_names=roster)
            self.put(path, changed)
            run.manifest['immutable_files_sha256']['generated-public.json'] = X.S.sha(path)
            self.expect('COMPLETE_WALLET_SCAN_ROSTER', self.bundle, fixture)
        for invalid in [0, 16, True]:
            self.expect('WALLET_SCAN_POPULATION', X.wallet_scan_groups, invalid)

    def v3_projection_fixture(self):
        start = 2 * NS
        actions = []
        for index in range(1, 61):
            scheduled = start + (index - 1) * NS // 2
            tx = f'{index:064x}'
            attempt = {'attempt': 0, 'started_ns': scheduled + 1, 'finished_ns': scheduled + 2,
                'admitted': True, 'code': None, 'invalid_evidence': False}
            actions.append({'index': index, 'scheduled_ns': scheduled, 'deadline_ns': start + 150 * NS,
                'offered_ns': scheduled, 'enqueue_bracket': [scheduled, scheduled + 1, True],
                'dequeued_ns': scheduled + 2, 'http': {'0': attempt},
                'marks': {'admission_reported': scheduled + 2,
                    'checkpoint_inclusion_verified': scheduled + 3,
                    'target_notes_spendable': scheduled + 4},
                'outcome': 'PASS', 'prepared': {'bytes': 1, 'sha256': HASH,
                    'readback_complete_ns': scheduled}, 'tx_id_hex': tx})
        census = {'assigned_indices': list(range(1, 61)), 'scheduler_rejected': [],
            'issuer_terminal_without_task': [], 'task_received_indices': list(range(1, 61)),
            'task_received_late_nonactivated': [], 'activated_indices': list(range(1, 61)),
            'task_received_activated_terminal': list(range(1, 61))}
        trace = {'source_schema': 'cec-concurrent-load-trace-v3', 'arrival_start_ns': start,
            'arrival_window_end_ns': start + 30 * NS, 'global_drain_deadline_ns': start + 150 * NS,
            'clock_bridge': {'clock_name': 'CLOCK_MONOTONIC', 'boot_id': BOOT,
                'time_namespace_inode': 91, 'rust_relative_marker_ns': NS,
                'monotonic_before_ns': 10 * NS, 'monotonic_after_ns': 10 * NS + 100,
                'bracket_width_ns': 100}, 'producer_recipient_census': census, 'actions': actions}
        def nodes(saturated=True, zero=False, diagnostics=None):
            result = []
            for validator in range(4):
                health = {'backlog': 0 if zero else 5 if saturated else 0,
                    'verification_active': 0 if zero else 1 if saturated else 0,
                    'verification_queued': 0 if zero else 4 if saturated else 0,
                    'reserve_count': 0, 'reserve_budget': 0, 'height': 3,
                    'durable_sequence': 1, 'ready': True, 'signing_halted': False}
                metric = {'diagnostics': diagnostics} if diagnostics is not None and validator == 0 else {}
                result.append({'validator_index': validator, 'health': health, 'metrics': metric,
                    'health_unavailable_reason': None, 'metrics_unavailable_reason': None})
            return result
        samples = []
        for sequence, (elapsed, finished) in enumerate([(7 * NS, 7 * NS + NS // 10),
                (121 * NS // 10, 122 * NS // 10), (172 * NS // 10, 173 * NS // 10)], 1):
            samples.append({'sequence': sequence, 'scheduled_elapsed_ns': elapsed,
                'elapsed_ns': elapsed, 'sample_finished_elapsed_ns': finished, 'nodes': nodes()})
        resources = {'clock_name': 'CLOCK_MONOTONIC', 'boot_id': BOOT,
            'time_namespace_inode': 91, 'monotonic_origin_ns': 10 * NS,
            'node_metric_samples': samples,
            'node_diagnostic_history': {'complete_recording_established': True}}
        manifest = {'workload_sha256': HASH,
            'resources': {'verification_workers': 1, 'max_pending': 4, 'collector_workers': 1}}
        return trace, resources, manifest, nodes

    def test_v3_census_owner_events_and_actual_wallet_groups_are_exact(self):
        trace, _, _, _ = self.v3_projection_fixture()
        self.assertEqual(X.recipient_census(trace['producer_recipient_census'], 60),
            trace['producer_recipient_census'])
        changed = copy.deepcopy(trace['producer_recipient_census'])
        changed['scheduler_rejected'] = [1]
        self.expect('RECIPIENT_CENSUS_PARTITION', X.recipient_census, changed, 60)
        opened = {'role': 'recipient', 'sequence': 1, 'recorded_ns': 1,
            'event': {'event': 'recipient_owner_opened', 'owner': 0, 'representative_index': 1}}
        closed = {'role': 'recipient', 'sequence': 2, 'recorded_ns': 2,
            'event': {'event': 'recipient_owner_closed', 'owner': 0,
                'activated_indices': [1, 2], 'receipts_retained': [1]}}
        self.assertEqual(X.journal_record(opened, 60, version=3)['event']['owner'], 0)
        self.assertEqual(X.journal_record(closed, 60, version=3)['event']['receipts_retained'], [1])
        roster = [*(f's{i:02}' for i in range(61)), 'r00', 'r-measured']
        self.assertEqual(X.w05_wallet_scan_groups(roster), [16, 16, 16, 15])
        self.expect('W05_WALLET_SCAN_ROSTER', X.w05_wallet_scan_groups, roster[:-1] + ['s00'])

    def test_v3_journal_transactions_and_retained_receipts_join_actions(self):
        tx = '1' * 64
        census = {'assigned_indices': [1], 'scheduler_rejected': [],
            'issuer_terminal_without_task': [], 'task_received_indices': [1],
            'task_received_late_nonactivated': [], 'activated_indices': [1],
            'task_received_activated_terminal': [1]}
        action = {'index': 1, 'tx_id_hex': tx, 'prepared': {'bytes': 1},
            'marks': {'native_recipient_verified': 9},
            'artifacts': {name: {'bytes': 1} for name in
                {'receipt', 'receipt_reserve_certificate', 'receipt_publish_certificate'}},
            'phases': [{'kind': name, 'code': 'VERIFIED'} for name in
                {'strict_receipt_certificates_and_exact_bytes',
                 'native_receipt_verify_and_encrypted_sync'}]}
        trace = {'source_schema': 'cec-concurrent-load-trace-v3', 'mode': 'cec',
            'producer_recipient_census': census, 'actions': [action]}
        def record(role, sequence, event):
            return X.journal_record({'role': role, 'sequence': sequence,
                'recorded_ns': sequence, 'event': event}, 1, version=3)
        journals = {role: [] for role in X.ROLES}
        journals['issuer'] = [
            record('issuer', 1, {'event': 'prepared', 'index': 1, 'tx': tx,
                'bytes': 1, 'sha256': HASH}),
            record('issuer', 2, {'event': 'observation_queue_intent', 'index': 1,
                'tx_id_hex': tx}),
            record('issuer', 3, {'event': 'observation_enqueued', 'index': 1,
                'started_ns': 2, 'finished_ns': 3, 'accepted': True, 'tx_id_hex': tx})]
        journals['recipient'] = [
            record('recipient', 1, {'event': 'observation_dequeued', 'index': 1,
                'tx_id_hex': tx}),
            record('recipient', 2, {'event': 'recipient_owner_closed', 'owner': 0,
                'activated_indices': [1], 'receipts_retained': [1]})]
        X.v3_journal_consistency(trace, journals)
        changed = copy.deepcopy(journals)
        changed['recipient'][0]['event']['tx_id_hex'] = '2' * 64
        self.expect('V3_OBSERVATION_TRANSACTION_BINDING', X.v3_journal_consistency, trace, changed)
        changed = copy.deepcopy(trace)
        del changed['actions'][0]['artifacts']['receipt']
        self.expect('V3_RECEIPT_EVIDENCE_BINDING', X.v3_journal_consistency, changed, journals)
        control = copy.deepcopy(trace); control['mode'] = 'bft-control'
        control['actions'][0].update(marks={}, artifacts={}, phases=[])
        control_journals = copy.deepcopy(journals)
        control_journals['recipient'][1]['event']['receipts_retained'] = []
        X.v3_journal_consistency(control, control_journals)
        control['actions'][0]['artifacts']['receipt'] = {'bytes': 1}
        self.expect('V3_RECEIPT_EVIDENCE_BINDING', X.v3_journal_consistency,
            control, control_journals)

    def test_v3_interval_populations_partition_censored_and_late_responses(self):
        trace, _, _, _ = self.v3_projection_fixture()
        trace['actions'][0]['http']['0'].update(finished_ns=None, admitted=False, code='BUSY')
        trace['actions'][0]['marks'].pop('admission_reported')
        trace['actions'][1]['http']['0']['finished_ns'] = trace['arrival_window_end_ns'] + 1
        trace['actions'][1]['marks']['admission_reported'] = trace['arrival_window_end_ns'] + 1
        trace['actions'][2]['marks'].pop('checkpoint_inclusion_verified')
        value = X.interval_populations(trace)
        self.assertEqual(value['schema'], 'cec-w05-interval-populations-v1')
        self.assertEqual(value['populations']['scheduled']['rate'],
            {'numerator': 60, 'denominator_ns': 30 * NS})
        self.assertEqual(value['populations']['initial_admitted']['count'], 58)
        self.assertEqual(value['populations']['initial_admitted']['excluded']['not_admitted'], 1)
        self.assertEqual(value['populations']['initial_admitted']['excluded']['at_or_after_interval'], 1)
        self.assertEqual(value['initial_attempt_response_cohort']['censored'], 1)
        self.assertEqual(value['initial_attempt_response_cohort']['completed_after_interval'], 1)
        self.assertEqual(value['populations']['checkpointed']['excluded']['missing_boundary'], 1)

    def test_v3_censored_http_cannot_claim_admission(self):
        value = {'attempt': 0, 'started_ns': 1, 'finished_ns': None, 'admitted': True,
            'code': None, 'invalid_evidence': False}
        self.expect('HTTP_COMPLETION_REQUIRED', lambda: X.http(value, incomplete=True))

    def test_v3_common_clock_saturation_and_boundary_ambiguity_are_distinct(self):
        trace, resources, manifest, nodes = self.v3_projection_fixture()
        observed = X.saturation_classification(trace, resources, manifest)
        self.assertEqual(observed['status'], 'SUSTAINED_SATURATION_OBSERVED')
        self.assertEqual(observed['sustained_evidence']['periodic_sequences'], [1, 2, 3])
        incomplete = copy.deepcopy(resources)
        for sample in incomplete['node_metric_samples']:
            sample['nodes'] = nodes(saturated=False)
        incomplete['node_metric_samples'][1]['nodes'][2]['health'] = None
        self.assertEqual(X.saturation_classification(trace, incomplete, manifest)['status'], 'INDETERMINATE')
        ambiguous = copy.deepcopy(resources)
        mapped = X.mapped_interval(X.common_clock(trace, resources),
            trace['arrival_start_ns'] + 5 * NS, trace['arrival_start_ns'] + 25 * NS)
        ambiguous['node_metric_samples'][0]['elapsed_ns'] = (
            mapped['possible_start_ns'] - ambiguous['monotonic_origin_ns'])
        value = X.saturation_classification(trace, ambiguous, manifest)
        self.assertEqual(value['status'], 'INDETERMINATE')
        self.assertGreater(value['boundary_ambiguous_sample_count'], 0)

    def test_v3_pressure_requires_tx_join_and_drain_endpoints_stay_separate(self):
        trace, resources, _, nodes = self.v3_projection_fixture()
        busy = trace['actions'][0]
        busy['http']['0'].update(admitted=False, code='BUSY')
        event = {'sequence': '1', 'elapsed_ns': '1', 'tx_id_hex': busy['tx_id_hex'],
            'stage': 'ADMISSION', 'origin': 'PAYMENT_QUEUE', 'outcome': 'ERROR', 'code': 'BUSY',
            'attempt': None, 'peer_index': None, 'verified_votes': None, 'quorum': None}
        diagnostics = {'available': True, 'db_open_epoch_hex': HASH, 'events': [event]}
        resources['node_metric_samples'][0]['nodes'] = nodes(diagnostics=diagnostics)
        pressure = X.pressure_classification(trace, resources)
        self.assertEqual(pressure['status'], 'ADMISSION_PRESSURE_OBSERVED')
        self.assertEqual(pressure['attributed_initial_busy'][0]['action_index'], 1)
        resources['node_metric_samples'][0]['nodes'][0]['metrics']['diagnostics']['events'][0]['tx_id_hex'] = 'f' * 64
        self.assertEqual(X.pressure_classification(trace, resources)['status'], 'ADMISSION_PRESSURE_NOT_OBSERVED')
        quiet = copy.deepcopy(resources)
        quiet['node_metric_samples'] += [
            {'sequence': 4, 'scheduled_elapsed_ns': 223 * NS // 10, 'elapsed_ns': 32 * NS,
             'sample_finished_elapsed_ns': 33 * NS, 'nodes': nodes(zero=True)},
            {'sequence': 5, 'scheduled_elapsed_ns': 38 * NS, 'elapsed_ns': 38 * NS,
             'sample_finished_elapsed_ns': 39 * NS, 'nodes': nodes(zero=True)}]
        drain = X.drain_classification(trace, quiet)
        self.assertFalse(drain['client_dispatch_zero']['censored'])
        self.assertFalse(drain['node_quiet_two_complete_samples']['censored'])
        self.assertFalse(drain['known_logical_submissions_checkpointed']['censored'])
        self.assertFalse(drain['known_logical_submissions_spendable']['censored'])

    def test_calibration_cannot_be_relabelled_as_a_versioned_experiment(self):
        fixture = self.fixture()
        bundle = self.bundle(fixture)
        self.assertEqual(X.H.parse(bundle['identity.json'])['schema'], 'cec-concurrent-calibration-identity-v1')
        self.assertEqual(X.H.parse(bundle['companion.json'])['schema'], 'cec-concurrent-calibration-summary-v1')
        fixture[4]['schema'] = 'cec-concurrent-load-trace-v2'
        self.put(fixture[1] / 'driver/trace.json', fixture[4])
        self.expect('CONCURRENT_TRACE_IDENTITY', self.bundle, fixture)

    def test_unknown_role_clock_member_is_rejected_before_projection(self):
        fixture = self.fixture()
        run, directory, supervisor, freezes, trace, *_ = fixture
        trace['role_recorded_ns']['unexpected'] = 'PUBLIC_TEST_DISALLOWED_ROLE_CLOCK_DATA'
        self.put(directory / 'driver/trace.json', trace)
        # The frozen supervisor checks the required clocks, but accepts an
        # additional map member. Keep all of its integrity/census checks active
        # so this specifically exercises the new export allowlist boundary.
        supervisor['driver'] = X.S.validate_trace(directory, run.manifest['run_id'], HASH,
            trace['mode'], trace['kind'], trace['plan_sha256'], freezes['expected_trace_provenance'])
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
        resources = self.project(fixture)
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
        resources = self.project(fixture)
        _, detail = X.aggregate(fixture[4], {'consensus_only_preparation': []}, resources, fixture[0].manifest)
        self.assertEqual(detail['latencies']['native_proof'], X.H.quantiles([10] * 12))
        self.assertEqual(detail['shared_phase_invocations']['history_height_hint']['samples'], 1)
        self.assertEqual(detail['observer_phase_invocations']['exact_target_request_and_witness']['samples'], 12)
        self.assertIsNone(detail['sustained_throughput'])

    def test_missing_post_cgroup_values_are_unknown_without_zero_inference(self):
        fixture = self.fixture()
        supervisor = copy.deepcopy(fixture[2])
        supervisor['dedicated_cgroup_after'] = {key: None for key in self.sample()}
        value = self.project(fixture, supervisor=supervisor)
        self.assertIsNone(value['whole_service_cpu_seconds_delta'])
        self.assertIsNone(value['whole_service_after']['device_io'])
        self.assertIsNone(value['exact_simultaneous_peak_rss_bytes'])

    def test_lifecycle_parent_total_and_disjoint_branch_scopes_are_not_added_twice(self):
        fixture = self.fixture()
        value = self.project(fixture)
        accounting = value['lifecycle_task_io']; scopes = value['task_io_scopes']
        self.assertTrue(accounting['complete'])
        self.assertFalse(accounting['coverage']['terminal_branch_proc_io_complete'])
        self.assertEqual(accounting['whole_execution_io']['write_bytes'], 38912)
        self.assertEqual(scopes['whole_network_rusage']['output_512b_units'], 64)
        self.assertEqual(scopes['driver_branch_rusage']['output_512b_units'], 8)
        self.assertEqual(sum(row['node_rusage']['output_512b_units'] + row['engine_rusage']['output_512b_units']
            for row in scopes['per_validator']), 64)
        self.assertEqual(accounting['whole_execution_rusage']['output_512b_units'], 76)
        self.assertTrue(all(row['io_at_exit'] is None for row in accounting['direct_children']))

    def test_lifecycle_unknown_private_members_and_codes_never_project(self):
        for where in ['top', 'before', 'after', 'row', 'usage', 'capabilities', 'coverage', 'reason', 'scope']:
            value = self.accounting()
            if where in ['top', 'before', 'after', 'capabilities', 'coverage']:
                target = value if where == 'top' else value[where]
                target['private_canary'] = CANARY.decode()
            elif where in ['row', 'usage']:
                target = value['direct_children'][0]
                (target if where == 'row' else target['rusage'])['private_canary'] = CANARY.decode()
            elif where == 'reason':
                value['reason_codes'].append(CANARY.decode())
            else:
                value['scope'] = CANARY.decode()
            with self.subTest(where=where), self.assertRaises(X.Failure) as error:
                X.lifecycle_projection(value)
            self.assertNotIn(CANARY.decode(), str(error.exception))

    def test_lifecycle_mutated_counters_units_terminals_and_double_counted_total_reject(self):
        cases = [
            (lambda value: value.update(input_output_unit_bytes=4096), 'LIFECYCLE_ACCOUNTING_SCHEMA'),
            (lambda value: value['accounted_deltas']['children'].update(output_512b_units=73), 'ACCOUNTING_DELTA_MISMATCH'),
            (lambda value: value['wait4_sum'].update(output_512b_units=73), 'ACCOUNTING_WAIT4_SUM'),
            (lambda value: value['whole_execution_io'].update(write_bytes=77777), 'ACCOUNTING_WHOLE_EXECUTION_TOTAL'),
            (lambda value: value['whole_execution_rusage'].update(output_512b_units=148), 'ACCOUNTING_WHOLE_EXECUTION_TOTAL'),
            (lambda value: value['direct_children'][0].update(exit_code=None), 'ACCOUNTING_WAIT4_TERMINAL'),
            (lambda value: value['direct_children'][0].update(terminal='LIVE'), 'ACCOUNTING_UNREAPED_VALUES'),
            (lambda value: value['direct_children'][0].update(wait_finished_ns=99), 'ACCOUNTING_WAIT4_TERMINAL'),
            (lambda value: value['coverage'].update(terminal_branch_proc_io_complete=True), 'ACCOUNTING_COVERAGE_MISMATCH'),
            (lambda value: value['capabilities'].update(gnu_time_sha256='0' * 64), 'ACCOUNTING_CAPABILITY_PIN'),
        ]
        for mutate, error in cases:
            value = copy.deepcopy(self.accounting()); mutate(value)
            with self.subTest(error=error):
                self.expect(error, X.lifecycle_projection, value)

    def test_lifecycle_incomplete_orphan_final_snapshot_and_partial_intervals_remain_null(self):
        value = self.accounting()
        value['after'] = None
        value['complete'] = False
        value['reason_codes'] = ['ACCOUNTING_FINAL_COUNTERS_UNAVAILABLE', 'ACCOUNTING_WAIT_TOTAL_MISMATCH']
        value['accounted_deltas'] = dict.fromkeys(value['accounted_deltas'])
        value['whole_execution_io'] = value['whole_execution_rusage'] = None
        value['coverage']['final_parent_counters_observed'] = False
        projected = X.lifecycle_projection(value)
        self.assertIsNone(projected['whole_execution_io'])
        self.assertIsNone(projected['after'])
        self.assertIsNotNone(projected['direct_children'][0]['rusage'])
        value['whole_execution_io'] = dict.fromkeys(X.H.IO_NAMES, 0)
        self.expect('ACCOUNTING_INCOMPLETE_TOTAL_MUST_BE_NULL', X.lifecycle_projection, value)
        value = self.accounting()
        row = value['direct_children'].pop()
        value['adopted_children'] = [{key: item for key, item in row.items() if key not in
            {'index', 'role', 'validator_index', 'phase', 'launch_started_ns', 'launch_observed_ns'}} |
            {'first_observed_ns': row['launch_observed_ns']}]
        value.update(complete=False, reason_codes=['ACCOUNTING_UNKNOWN_ADOPTED_CHILD'], whole_execution_io=None, whole_execution_rusage=None)
        value['coverage']['known_child_wait4_census_complete'] = False
        projected = X.lifecycle_projection(value)
        self.assertFalse(projected['complete'])
        self.assertEqual(len(projected['adopted_children']), 1)
        value.update(complete=True, reason_codes=[])
        self.expect('ACCOUNTING_ORPHAN_REASON', X.lifecycle_projection, value)

    def test_lifecycle_resource_binding_and_primary_handle_identity_are_required(self):
        fixture = self.fixture(); resource, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        supervisor['lifecycle_task_io']['whole_execution_io']['write_bytes'] += 1
        self.expect('ACCOUNTING_RESULT_RESOURCE_MISMATCH', self.project, fixture, resource, supervisor)
        supervisor = copy.deepcopy(fixture[2]); supervisor['owned_network_children'][0]['start_ticks'] = '999'
        self.expect('ACCOUNTING_PRIMARY_HANDLE_BINDING', self.project, fixture, resource, supervisor)
        supervisor = copy.deepcopy(fixture[2]); supervisor['owned_network_children'][0]['exit_code'] = False
        self.expect('ACCOUNTING_HANDLE_TERMINAL', self.project, fixture, resource, supervisor)
        value = self.accounting(); value['direct_children'][0].update(role='supervisor_child', validator_index=None)
        projected = X.lifecycle_projection(value)
        self.expect('ACCOUNTING_PRIMARY_BRANCH_CENSUS', X.task_io_scopes, projected, fixture[2])
        resource['schema'] = 'cec-concurrent-resource-observations-v2'
        self.expect('RESOURCE_CONTEXT', self.project, fixture, resource)

    def test_driver_branch_exit_must_match_successful_supervisor_result(self):
        fixture = self.fixture()
        value = copy.deepcopy(fixture[6]['lifecycle_task_io'])
        next(row for row in value['direct_children'] if row['role'] == 'driver')['exit_code'] = 7
        projected = X.lifecycle_projection(value)
        self.expect('ACCOUNTING_DRIVER_EXIT_BINDING', X.task_io_scopes, projected, fixture[2])

    def test_retained_driver_pid_start_and_cleanup_must_match_accounting(self):
        fixture = self.fixture()
        path = fixture[1] / 'process.json'; original = X.S.read_json(path, private=True)
        for change in ['pid', 'start_ticks', 'exit_code', 'state', 'cleanup']:
            value = copy.deepcopy(original)
            if change in ['pid', 'start_ticks', 'exit_code']:
                value[change] += 1
            elif change == 'state':
                value['state'] = 'RUNNING'
            else:
                value['cleanup']['live_members_after'] = [999]
            self.put(path, value)
            with self.subTest(change=change):
                self.expect('ACCOUNTING_DRIVER_PROCESS_BINDING', self.bundle, fixture)

    def test_missing_pregeneration_or_mixed_mode_setup_is_rejected(self):
        fixture = self.fixture(kind='consensus_only')
        setup = copy.deepcopy(fixture[5]); setup['setup_commands'].pop()
        self.expect('PREGENERATION_POPULATION', X.setup_projection, setup, fixture[4])
        setup = copy.deepcopy(fixture[5]); setup['mode'] = 'bft-control'
        self.expect('SETUP_CONTEXT', X.setup_projection, setup, fixture[4])

    def test_full_w05_pregeneration_exports_all_scans_and_all_genuine_preparations(self):
        # Native W05 emits one history command plus one preparation per action,
        # in addition to the three shared-recipient checks. Exercise the full
        # original population, independently of the smaller readiness pilot.
        fixture = self.fixture(kind='consensus_only', bounded=(2, 500, 120))
        trace, setup = copy.deepcopy(fixture[4]), copy.deepcopy(fixture[5])
        prototype = copy.deepcopy(trace['actions'][0])
        trace['actions'] = [{**prototype, 'tx_id_hex': f'{index:064x}'} for index in range(1, 61)]
        setup['bounds']['measured'] = 60
        setup['actions'] = setup['actions'][:1] + [copy.deepcopy(setup['actions'][1]) for _ in range(60)]
        preparations = []
        for index, action in enumerate(trace['actions'], 1):
            timing = F.command('send', 2000000 + index * 1000, action['tx_id_hex'])['offsets_ns']
            preparations.append({'kind':'genuine_pregeneration', 'action':index,
                'scope':'native proof and durable bytes before arrivals, consensus-only preparation',
                'timings': {'schema':'cec-wallet-preparation-timings-v1', 'clock':'shared-process-monotonic-offsets',
                    'tx_id_hex':action['tx_id_hex'],
                    'offsets_ns':{key:timing[key] for key in X.L.WALLET_STAGES}}})
        setup['setup_commands'] = preparations
        setup['schema'] = 'cec-concurrent-load-setup-v2'
        del setup['initial_empty_wallet_checks']
        setup['recipient_empty_checks'] = [
            {'phase': 'before_warmup', 'representative_index': 0},
            {'phase': 'before_warmup', 'representative_index': 1},
            {'phase': 'after_warmup', 'representative_index': 1}]
        scans = [F.command('scan', 1000 + index * 100, None) for index in range(60)]
        checks = [F.command('status', 100, None) for _ in range(3)]
        setup['setup_commands'] = checks + [item for pair in zip(scans, setup['setup_commands'], strict=True)
                                            for item in pair]
        self.assertEqual(len(setup['setup_commands']), 123)
        projected = X.setup_projection_v3(setup, trace)
        self.assertEqual(len(projected['setup_commands']), 63)
        self.assertEqual(len(projected['consensus_only_preparation']), 60)
        setup['setup_commands'].extend(checks * 13)
        with self.assertRaises(X.Failure):
            X.setup_projection_v3(setup, trace)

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
        supervisor['driver'] = X.S.validate_trace(directory, fixture[0].manifest['run_id'], HASH, 'cec', 'real_wallet', trace['plan_sha256'], trace['provenance'])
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
            'run_id': 'public', 'manifest_sha256': HASH, 'mode': 'cec', 'cgroup_io_mode': 'required',
            'lifecycle_task_io': {'complete': True}}
        closeout = {'schema': 'cec-concurrent-closeout-v1', 'status': 'PASS', 'supervisor_result_status': 'PASS',
            'run_id': 'public', 'cgroup_io_mode': 'required', 'result_sha256': HASH, 'lifecycle_accounting_complete': True,
            'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING'}
        X.stopped_context(supervisor, closeout, manifest, HASH, HASH)
        for key, value in [('status', 'RUNNING'), ('status', 'FAIL'), ('driver_exit_code', False), ('mode', 'bft-control'),
                           ('lifecycle_task_io', {'complete': False})]:
            changed = {**supervisor, key: value}
            self.expect('COMPLETE_COLLECTION_REQUIRED', X.stopped_context, changed, closeout, manifest, HASH, HASH)
        for key, value in [('result_sha256', 'b' * 64), ('supervisor_result_status', 'FAIL'), ('cgroup_io_mode', 'unavailable'),
                           ('lifecycle_accounting_complete', False),
                           ('resource_accounting_disposition', 'PRESERVED_UNAUGMENTED_AFTER_BOUND_FAILURE')]:
            changed = {**closeout, key: value}
            self.expect('STOPPED_CLOSEOUT_REQUIRED', X.stopped_context, supervisor, changed, manifest, HASH, HASH)

    def test_cli_resolves_compiled_parent_before_projecting_reused_driver(self):
        # The reuse descriptor has no top-level binaries. Exercise the real CLI
        # up to its shared freeze validator, with no process or service access.
        run, directory, supervisor, freezes, *_ = self.fixture(bounded=(3, 10, 5))
        run.lock = lambda _: contextlib.nullcontext()
        descriptor = self.put('driver-reuse.json', {'schema': 'cec-concurrent-driver-reuse-v1'})
        network = self.put('network.json', {'schema': 'PUBLIC_NETWORK_FIXTURE'})
        compiled_path = self.base / 'PUBLIC_COMPILED_DRIVER_NEVER_EXECUTED'
        freezes.update(driver_freeze_sha256=X.S.sha(descriptor), network_freeze_sha256=X.S.sha(network))
        supervisor.update(run_id=RUN_ID, manifest_sha256=HASH, mode='cec', freezes=freezes)
        supervisor['resource_contract_before']['unit'] = 'cec-public-nonexistent.service'
        self.put(directory / 'result.json', supervisor)
        self.put(directory / 'closeout.json', {'schema': 'cec-concurrent-closeout-v1', 'status': 'PASS',
            'supervisor_result_status': 'PASS', 'run_id': RUN_ID, 'cgroup_io_mode': 'required',
            'lifecycle_accounting_complete': True, 'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING',
            'result_sha256': X.S.sha(directory / 'result.json')})
        args = SimpleNamespace(action='prepare', run_dir=run.path, driver_freeze=descriptor,
            network_freeze=network, name='public', candidate_name='public', base_report=None, execution='concurrent',
            recovery_authority=None, privacy_authority=None)

        def validated(received, same_run, schema):
            self.assertIs(received, args)
            self.assertIs(same_run, run)
            self.assertEqual(schema, 'cec-concurrent-load-plan-v2')
            self.assertEqual(received.driver, compiled_path)
            for field in ('driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256'):
                self.assertEqual(getattr(received, field), freezes[field])
            raise X.Failure('PUBLIC_STOP_AFTER_SHARED_FREEZE_VALIDATION')

        with patch.object(X.argparse.ArgumentParser, 'parse_args', return_value=args), \
             patch.object(X.S, 'load_lifecycle', return_value=None), \
             patch.object(X.S, 'load_reviewed_run', return_value=(None, run)), \
             patch.object(X.S, 'systemd_properties', return_value={}), \
             patch.object(X.S, 'stopped_unit'), \
             patch.object(X.S, 'resolve_driver_freeze', return_value=(
                 {'binaries': {'driver': {'path': str(compiled_path)}}}, {}, {})) as resolver, \
             patch.object(X.S, 'load_freezes', side_effect=validated) as validator:
            previous_umask = os.umask(0o077)
            try:
                self.expect('PUBLIC_STOP_AFTER_SHARED_FREEZE_VALIDATION', X.main)
                resolver.assert_called_once_with(descriptor, freezes['driver_freeze_sha256'])
                validator.assert_called_once()
                resolver.reset_mock(); validator.reset_mock()
                resolver.side_effect = X.S.Failure('DRIVER_REUSE_PARENT_CHANGED')
                self.expect('DRIVER_REUSE_PARENT_CHANGED', X.main)
                validator.assert_not_called()
            finally:
                os.umask(previous_umask)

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
        sample = {'elapsed_ns': 7 * NS + 1, 'sample_finished_elapsed_ns': 7 * NS + 2, 'nodes': [], 'driver_processes': [],
            'supervisor_process': process, 'affinity_observations': [], 'cgroup_io': mode,
            'service_sample': supervisor['resource_contract_before']['sample'], 'swap': self.swap()}
        resources['process_observations'] = [sample]
        one = self.project(fixture, resources, supervisor)
        self.assertIsNone(one['whole_service_before']['device_io'])
        self.assertIsNone(one['process_io_endpoint_deltas'][0]['delta'])
        last = copy.deepcopy(sample); last.update(elapsed_ns=7 * NS + 10, sample_finished_elapsed_ns=7 * NS + 12)
        last['supervisor_process']['io'] = dict.fromkeys(X.H.IO_NAMES, 150)
        resources['process_observations'].append(last)
        two = self.project(fixture, resources, supervisor)
        self.assertEqual(two['process_io_endpoint_deltas'][0]['delta'], dict.fromkeys(X.H.IO_NAMES, 50))
        self.assertEqual(two['process_io_endpoint_deltas'][0]['last']['sample_finished_ns'], 7 * NS + 12)
        self.assertIsNone(two['physical_wire_bytes'])
        self.assertEqual(two['network_accounting']['failure_codes'],
                         ['HISTORICAL_SCHEMA_NETWORK_ACCOUNTING_NOT_RECORDED'])
        self.assertIn('not', two['scope'])
        resources['process_observations'][1]['supervisor_process']['io']['write_bytes'] = 99
        self.expect('PROCESS_IO_REGRESSION', self.project, fixture, resources, supervisor)
        wrong = dict(mode); wrong['io_stat_exists'] = True
        self.expect('CGROUP_IO_DECLARATION', X.io_declaration, wrong, 'unavailable')

    def storage_row(self, resources, sweep=-1, member=0):
        return (resources['storage_observations']['samples'][sweep]['endpoints'][member],
                resources['node_metric_observations'][sweep]['nodes'][member])

    def unavailable_storage(self, resources, member=0, reason='REQUEST_TIMEOUT', sweep=-1):
        endpoint, metric = self.storage_row(resources, sweep, member)
        endpoint['storage'] = None
        endpoint['unavailable_reason'] = reason if reason in X.M.REQUEST_REASONS else 'REQUEST_UNAVAILABLE'
        if reason == 'PROCESS_UNOBSERVED':
            endpoint['process_after'] = None
        elif reason == 'PROCESS_CHANGED':
            endpoint['process_after']['start_ticks'] = '999'
        metric['metrics'] = None
        metric['metrics_unavailable_reason'] = reason

    def shift_sweep(self, resources, index, start):
        sweep = resources['storage_observations']['samples'][index]
        delta = start - int(sweep['started_ns'])
        for key in ('started_ns', 'finished_ns'):
            sweep[key] = str(int(sweep[key]) + delta)
        for endpoint in sweep['endpoints']:
            for key in ('request_started_ns', 'request_finished_ns'):
                endpoint[key] = str(int(endpoint[key]) + delta)
        metric = resources['node_metric_observations'][index]
        for key in ('elapsed_ns', 'sample_finished_elapsed_ns'):
            metric[key] += delta

    def test_storage_exact_raw_sweeps_and_recomputed_four_member_totals(self):
        fixture = self.fixture()
        result = self.project(fixture)
        self.assertEqual(result['schema'], 'cec-concurrent-sanitized-resources-v7')
        self.assertEqual(result['storage_observations'], fixture[6]['storage_observations'])
        aggregate = result['compaction_activity']['cec_rocksdb']['aggregate']
        self.assertTrue(aggregate['all_counter_totals_available'])
        self.assertEqual(aggregate['required_member_count'], '4')
        for counter in aggregate['counters'].values():
            self.assertEqual(counter['whole_network_total'], T.available(60))
            self.assertEqual(counter['observed_member_count'], '4')
        self.assertNotIn('db_gauges', aggregate)
        for member in aggregate['members']:
            gauges = member['interval']['terminal_gauges']
            self.assertEqual(len(gauges['column_families']), 17)
            self.assertEqual(gauges['db_gauges']['running_compactions'], T.available(0))

    def test_persisted_resource_v8_storage_joins_exact_periodic_metric_fields(self):
        fixture = self.fixture()
        run, directory, supervisor, freezes = fixture[:4]
        resources = copy.deepcopy(fixture[6])
        supervisor['manifest_sha256'], supervisor['freezes'] = run.manifest_hash, copy.deepcopy(freezes)
        manifest = run.manifest
        binding = {'run_id': manifest['run_id'], 'mode': manifest['mode'],
            'manifest_sha256': run.manifest_hash,
            'generated_public_sha256': manifest['immutable_files_sha256']['generated-public.json'],
            'config_sha256': manifest['config_hash_hex'], 'profile_id_hex': manifest['profile_id_hex'],
            'engine_genesis_sha256': manifest['engine_genesis_sha256'], 'freeze_sha256': X.A.digest(freezes)}
        resources.update(schema='cec-concurrent-resource-observations-v8', boot_id=BOOT,
            time_namespace_inode=91, monotonic_origin_ns=2*NS,
            network_accounting=X.A.incomplete(binding, 'NETWORK_ACCOUNTING_REQUEST_ABSENT'))
        for sample in resources['node_metric_observations']:
            for row in sample['nodes']:
                storage = row['metrics']['storage']
                row['metrics']['diagnostics'] = {'schema_version': X.C.DIAGNOSTIC_FIXED['schema_version'],
                    'available': False, 'context': copy.deepcopy(storage['context']),
                    'db_open_epoch_hex': storage['db_open_epoch_hex'], 'unavailable_reason': 'LOCK_POISONED'}
        periodic = resources['node_metric_observations'][1]
        periodic.update(sequence=1, scheduled_elapsed_ns=periodic['elapsed_ns'])
        path = directory / 'resources.json'
        def project(value):
            self.put(path, value)
            return self.project(fixture, X.S.read_json(path, X.S.MAX_RESOURCE_JSON, True), supervisor)
        result = project(resources)
        observed = result['node_metric_samples'][1]
        self.assertEqual(observed['sequence'], 1)
        self.assertEqual(observed['scheduled_elapsed_ns'], periodic['scheduled_elapsed_ns'])
        self.assertEqual(result['storage_observations'], resources['storage_observations'])
        for field in ('sequence', 'scheduled_elapsed_ns'):
            missing = copy.deepcopy(resources); del missing['node_metric_observations'][1][field]
            with self.subTest(missing=field): self.expect('OBJECT_FIELDS', project, missing)
        cases = [('sequence', 2, 'METRIC_PERIODIC_CADENCE'),
                 ('sequence', True, 'BOUNDED_INTEGER'),
                 ('scheduled_elapsed_ns', periodic['elapsed_ns']+1, 'METRIC_PERIODIC_CADENCE'),
                 ('scheduled_elapsed_ns', '7000000000', 'BOUNDED_INTEGER'),
                 ('unexpected', 1, 'OBJECT_FIELDS')]
        for field, value, code in cases:
            changed = copy.deepcopy(resources); changed['node_metric_observations'][1][field] = value
            with self.subTest(field=field, value=value): self.expect(code, project, changed)
        legacy = copy.deepcopy(resources)
        legacy['schema'] = 'cec-concurrent-resource-observations-v7'
        for field in ('boot_id', 'time_namespace_inode', 'monotonic_origin_ns'): del legacy[field]
        self.expect('OBJECT_FIELDS', project, legacy)
        boundary = copy.deepcopy(resources)
        boundary['node_metric_observations'][0].update(sequence=1, scheduled_elapsed_ns=NS)
        self.expect('OBJECT_FIELDS', project, boundary)

    def test_v6_network_accounting_is_sanitized_and_context_bound(self):
        fixture = self.fixture()
        resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        manifest = fixture[0].manifest
        supervisor['manifest_sha256'] = fixture[0].manifest_hash
        supervisor['freezes'] = copy.deepcopy(fixture[3])
        binding = {'run_id': manifest['run_id'], 'mode': manifest['mode'],
            'manifest_sha256': fixture[0].manifest_hash,
            'generated_public_sha256': manifest['immutable_files_sha256']['generated-public.json'],
            'config_sha256': manifest['config_hash_hex'], 'profile_id_hex': manifest['profile_id_hex'],
            'engine_genesis_sha256': manifest['engine_genesis_sha256'],
            'freeze_sha256': X.A.digest(supervisor['freezes'])}
        resources['schema'] = 'cec-concurrent-resource-observations-v6'
        resources['network_accounting'] = X.A.incomplete(binding, 'NETWORK_ACCOUNTING_REQUEST_ABSENT')
        result = self.project(fixture, resources, supervisor)
        self.assertEqual(result['network_accounting']['status'], 'INCOMPLETE')
        self.assertIsNone(result['network_accounting']['whole_participant_veth'])
        for field in ('generated_public_sha256', 'freeze_sha256'):
            with self.subTest(field=field):
                changed = copy.deepcopy(resources)
                changed['network_accounting']['binding'][field] = 'd' * 64
                self.expect('NETWORK_ACCOUNTING_EXPORT_ARTIFACT_BINDING', self.project, fixture, changed, supervisor)
        resources['network_accounting']['binding']['profile_id_hex'] = 'd' * 64
        self.expect('NETWORK_ACCOUNTING_EXPORT_CONTEXT', self.project, fixture, resources, supervisor)

    def test_network_counter_window_and_boot_are_bound_to_recorded_driver(self):
        fixture = self.fixture()
        resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        manifest = fixture[0].manifest
        supervisor['manifest_sha256'], supervisor['freezes'] = fixture[0].manifest_hash, copy.deepcopy(fixture[3])
        binding = {'run_id': manifest['run_id'], 'mode': manifest['mode'],
            'manifest_sha256': fixture[0].manifest_hash,
            'generated_public_sha256': manifest['immutable_files_sha256']['generated-public.json'],
            'config_sha256': manifest['config_hash_hex'], 'profile_id_hex': manifest['profile_id_hex'],
            'engine_genesis_sha256': manifest['engine_genesis_sha256'],
            'freeze_sha256': X.A.digest(supervisor['freezes'])}
        public = module('cec_export_network_public_fixture', 'crates/cec-lab/tests/net_routing.py')
        _, roster, limits = public.inputs()
        plan = X.A.ROUTING.build_route_plan({name: binding[name] for name in X.A.ROUTING.CONTEXT_KEYS}, roster, limits)
        before, after = public.snapshots(plan)
        for rows, start in ((before, NS), (after, 52 * NS)):
            for row in rows.values():
                row['clock']['boot_id'] = BOOT
                row['start_ns'], row['end_ns'] = start, start + 100
        interval = X.A.ROUTING.project_interval(plan, before, after)
        binding['route_plan_sha256'] = X.A.digest(plan)
        network = X.A.incomplete(binding, 'CONTROLLER_COLLECTION_FAILED',
            request_sha256='c' * 64, route_plan_sha256=binding['route_plan_sha256'])
        network.update(status='COMPLETE', failure_codes=[], interface_interval=interval,
            collection_boundaries_ns={'driver_started_ns': 3900000000, 'driver_finished_ns': 51 * NS})
        for name in ('whole_participant_veth', 'whole_validator_veth', 'client_veth'):
            network[name] = copy.deepcopy(interval[name])
        resources.update(schema='cec-concurrent-resource-observations-v6', network_accounting=network)
        self.assertEqual(self.project(fixture, resources, supervisor)['network_accounting']['status'], 'COMPLETE')
        for mutation in ('window', 'boot'):
            changed = copy.deepcopy(resources)
            value = changed['network_accounting']
            if mutation == 'window':
                for key in value['collection_boundaries_ns']:
                    value['collection_boundaries_ns'][key] += 1
                for row in value['interface_interval']['participant_intervals_ns'].values():
                    for key in ('before', 'after'):
                        row[key] = [number + 1 for number in row[key]]
            else:
                value['interface_interval']['clock']['boot_id'] = '12345678-1234-1234-1234-123456789abc'
            with self.subTest(mutation=mutation):
                self.expect('NETWORK_ACCOUNTING_DRIVER_CLOCK_BINDING', self.project, fixture, changed, supervisor)

    def test_unavailable_health_and_ready_false_do_not_suppress_metrics(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        row = resources['node_metric_observations'][1]['nodes'][0]
        row.update(health=None, health_unavailable_reason='REQUEST_UNAVAILABLE')
        result = self.project(fixture, resources)
        self.assertIsNone(result['node_metric_samples'][1]['nodes'][0]['health'])
        self.assertIsNotNone(result['node_metric_samples'][1]['nodes'][0]['metrics']['storage'])
        self.assertFalse(result['node_metric_samples'][0]['nodes'][0]['health']['ready'])
        self.assertTrue(result['compaction_activity']['cec_rocksdb']['aggregate']['all_counter_totals_available'])

    def test_each_request_and_process_unavailability_preserves_missing_member(self):
        fixture = self.fixture()
        for reason in sorted(X.METRIC_REASONS):
            resources = copy.deepcopy(fixture[6]); self.unavailable_storage(resources, reason=reason)
            with self.subTest(reason=reason):
                result = self.project(fixture, resources)
                aggregate = result['compaction_activity']['cec_rocksdb']['aggregate']
                value = aggregate['counters']['compact_file_write_bytes']
                self.assertEqual(value['whole_network_total'], T.missing('INCOMPLETE_MEMBER_COVERAGE'))
                self.assertEqual(value['observed_subtotal'], T.available(45))
                self.assertEqual(value['observed_member_count'], '3')
                self.assertEqual(value['missing_contributions'], [
                    {'validator_index': '0', 'unavailable_reason': 'AFTER_ENDPOINT_UNAVAILABLE'}])
                self.assertIsNone(aggregate['members'][0]['interval']['terminal_gauges'])
                self.assertEqual(result['node_metric_samples'][-1]['nodes'][0]['metrics_unavailable_reason'], reason)

    def test_not_attempted_request_and_unobserved_process_reasons_remain_distinct(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        self.unavailable_storage(resources, reason='REQUEST_NOT_ATTEMPTED')
        endpoint, metric = self.storage_row(resources)
        endpoint['process_before'] = endpoint['process_after'] = None
        result = self.project(fixture, resources)
        observed = result['compaction_activity']['cec_rocksdb']['aggregate']['members'][0]['interval']['after']
        self.assertEqual(observed['request_unavailable_reason'], 'REQUEST_NOT_ATTEMPTED')
        self.assertEqual(observed['unavailable_reason'], 'PROCESS_UNOBSERVED')
        self.assertEqual(result['node_metric_samples'][-1]['nodes'][0]['metrics_unavailable_reason'], 'REQUEST_NOT_ATTEMPTED')
        metric['metrics_unavailable_reason'] = 'API_BUSY'
        self.expect('STORAGE_RESPONSE_UNAVAILABLE_MISMATCH', self.project, fixture, resources)

    def test_all_failed_zero_endpoints_remain_null_not_zero_network_activity(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        for index in range(4):
            self.unavailable_storage(resources, index)
        aggregate = self.project(fixture, resources)['compaction_activity']['cec_rocksdb']['aggregate']
        for value in aggregate['counters'].values():
            self.assertEqual(value['observed_member_count'], '0')
            self.assertEqual(value['observed_subtotal'], T.missing('NO_OBSERVED_CONTRIBUTORS'))
            self.assertIsNone(value['contributor_request_envelope'])

    def test_reopen_and_decreasing_counter_are_null_with_retained_terminal_gauges(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        endpoint, metric = self.storage_row(resources, member=0)
        endpoint['storage']['db_open_epoch_hex'] = 'f' * 32
        endpoint['storage']['db_gauges']['running_compactions'] = T.available(1)
        metric['metrics']['storage'] = copy.deepcopy(endpoint['storage'])
        endpoint, metric = self.storage_row(resources, member=1)
        endpoint['storage']['counters']['compact_file_write_bytes'] = T.available(9)
        metric['metrics']['storage'] = copy.deepcopy(endpoint['storage'])
        aggregate = self.project(fixture, resources)['compaction_activity']['cec_rocksdb']['aggregate']
        first, second = [row['interval'] for row in aggregate['members'][:2]]
        self.assertEqual(first['interval_unavailable_reason'], 'DB_REOPENED')
        self.assertEqual(first['terminal_gauges']['db_gauges']['running_compactions'], T.available(1))
        self.assertEqual(second['counters']['compact_file_write_bytes'], T.missing('COUNTER_DECREASE'))
        self.assertEqual(aggregate['counters']['compact_file_write_bytes']['observed_member_count'], '2')
        self.assertEqual(aggregate['counters']['flush_file_write_bytes']['observed_member_count'], '3')

    def test_periodic_cadence_is_from_actual_previous_finish_without_catchup(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        # All four requests and ordinary metric brackets move together. Only
        # the declared no-catch-up cadence is violated by this mutation.
        self.shift_sweep(resources, 1, 6200000000 - 1)
        self.expect('STORAGE_PERIODIC_CADENCE', self.project, fixture, resources)
        self.shift_sweep(resources, 1, 6200000000)
        self.expect('NATIVE_STORAGE_COMBINED_PERIODIC_CADENCE', self.project, fixture, resources)
        combined_end = int(resources['native_storage_observations']['samples'][0]['finished_ns'])
        self.shift_sweep(resources, 1, combined_end + X.C.PERIOD_NS)
        self.project(fixture, resources)

    def test_storage_members_bind_generated_ids_and_exact_retained_processes(self):
        fixture = self.fixture()
        cases = [('validator_index', '1', 'STORAGE_DECLARED_MEMBER_BINDING'),
                 ('validator_id', 'v003', 'STORAGE_DECLARED_MEMBER_BINDING'),
                 ('expected_context', T.context(0), 'STORAGE_DECLARED_CONTEXT_BINDING'),
                 ('expected_process', T.owner(0), 'STORAGE_DECLARED_PROCESS_BINDING')]
        for name, value, code in cases:
            resources = copy.deepcopy(fixture[6])
            resources['storage_observations']['members'][0][name] = value
            with self.subTest(field=name):
                self.expect(code, self.project, fixture, resources)

    def test_process_history_owner_mismatch_and_duplicate_node_census_reject(self):
        fixture = self.fixture(); path = fixture[0].path / 'processes.json'
        original = X.S.read_json(path, private=True)
        for mutation in ['ticks', 'operator', 'duplicate', 'boot']:
            value = copy.deepcopy(original)
            if mutation == 'ticks':
                value['processes'][0]['start_ticks'] = '999'
            elif mutation == 'operator':
                value['processes'][0]['operator'] = 'v003'
            elif mutation == 'duplicate':
                value['processes'].append(copy.deepcopy(value['processes'][0]))
            else:
                value['processes'][0]['boot_id'] = '00000000-0000-0000-0000-000000000000'
            self.put(path, value)
            with self.subTest(mutation=mutation):
                self.expect('STORAGE_NODE_PROCESS_CENSUS' if mutation in ['operator', 'duplicate']
                            else 'STORAGE_NODE_PROCESS_BINDING', self.project, fixture)
        self.put(path, original)

    def test_service_main_pid_process_samples_and_storage_clock_are_bound(self):
        fixture = self.fixture()
        for mutation, code in [('service', 'STORAGE_SUPERVISOR_PROCESS_BINDING'),
                ('clock', 'STORAGE_CLOCK_PROCESS_BINDING'), ('sample', 'STORAGE_SUPERVISOR_PROCESS_BINDING'),
                ('node', 'STORAGE_SAMPLED_NODE_BINDING')]:
            resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
            if mutation == 'service':
                supervisor['resource_contract_before']['properties']['MainPID'] = '778'
            elif mutation == 'clock':
                resources['storage_observations']['clock']['process']['pid'] = '778'
            elif mutation == 'sample':
                resources['process_observations'][0]['supervisor_process']['pid'] = 778
            else:
                resources['process_observations'][0]['nodes'][0]['start_ticks'] = 999
            with self.subTest(mutation=mutation):
                self.expect(code, self.project, fixture, resources, supervisor)

    def test_exact_same_response_and_availability_reason_are_required(self):
        fixture = self.fixture()
        cases = [('different_storage', 'STORAGE_RESPONSE_DATASET_MISMATCH'),
                 ('missing_metrics', 'STORAGE_RESPONSE_UNAVAILABLE_MISMATCH'),
                 ('missing_reason', 'METRIC_AVAILABILITY_REASON'),
                 ('unknown_reason', 'METRIC_AVAILABILITY_REASON'),
                 ('body_and_reason', 'METRIC_AVAILABILITY_REASON')]
        for mutation, code in cases:
            resources = copy.deepcopy(fixture[6]); endpoint, row = self.storage_row(resources)
            if mutation == 'different_storage':
                row['metrics']['storage']['counters']['flush_file_write_bytes'] = T.available(27)
            elif mutation == 'missing_metrics':
                row.update(metrics=None, metrics_unavailable_reason='REQUEST_TIMEOUT')
            elif mutation in ['missing_reason', 'unknown_reason']:
                row.update(health=None, health_unavailable_reason=None if mutation == 'missing_reason' else CANARY.decode())
            else:
                row['metrics_unavailable_reason'] = 'REQUEST_UNAVAILABLE'
            with self.subTest(mutation=mutation):
                self.expect(code, self.project, fixture, resources)

    def test_unknown_storage_mapping_members_and_strings_cannot_enter_public_projection(self):
        fixture = self.fixture()
        paths = [(), ('clock',), ('clock', 'process'), ('members', 0), ('samples', 1),
                 ('samples', 1, 'endpoints', 0), ('samples', 1, 'endpoints', 0, 'storage'),
                 ('samples', 1, 'endpoints', 0, 'storage', 'counters', 'flush_run_us')]
        for path in paths:
            resources = copy.deepcopy(fixture[6]); target = resources['storage_observations']
            for part in path:
                target = target[part]
            target['private_unknown'] = CANARY.decode()
            with self.subTest(path=path), self.assertRaises((X.Failure, X.M.Invalid)) as failure:
                self.project(fixture, resources)
            self.assertNotIn(CANARY.decode(), str(failure.exception))
        bundle = self.bundle(fixture)
        self.assertTrue(all(CANARY not in value for value in bundle.values()))

    def test_storage_metric_round_census_clock_member_order_and_extra_fields_reject(self):
        fixture = self.fixture()
        for mutation, code in [('missing', 'STORAGE_METRIC_ROUND_CENSUS'), ('clock', 'STORAGE_METRIC_ROUND_CLOCK'),
                ('order', 'STORAGE_METRIC_MEMBER_ORDER'), ('row_extra', 'OBJECT_FIELDS'), ('row_missing', 'STORAGE_ENDPOINT_CENSUS')]:
            resources = copy.deepcopy(fixture[6]); rounds = resources['node_metric_observations']
            if mutation == 'missing':
                rounds.pop()
            elif mutation == 'clock':
                rounds[0]['elapsed_ns'] += 1
            elif mutation == 'order':
                rounds[0]['nodes'].reverse()
            elif mutation == 'row_extra':
                rounds[0]['nodes'][0]['unknown'] = CANARY.decode()
            else:
                rounds[0]['nodes'].pop()
            with self.subTest(mutation=mutation):
                self.expect(code, self.project, fixture, resources)

    def test_projected_health_metric_and_transport_shapes_reject_extra_members(self):
        fixture = self.fixture()
        for path in [('health',), ('metrics',), ('metrics', 'transport')]:
            resources = copy.deepcopy(fixture[6]); target = resources['node_metric_observations'][0]['nodes'][0]
            for name in path:
                target = target[name]
            target['unrecognized'] = CANARY.decode()
            with self.subTest(path=path):
                self.expect('OBJECT_FIELDS', self.project, fixture, resources)

    def test_storage_driver_phase_census_and_fixed_collection_failure_reject(self):
        fixture = self.fixture()
        for mutation in ['before', 'after', 'start', 'finish', 'failure']:
            resources = copy.deepcopy(fixture[6]); value = resources['storage_observations']
            if mutation in ['before', 'after']:
                value['samples'][0 if mutation == 'before' else -1]['phase'] = 'periodic'
            elif mutation in ['start', 'finish']:
                value['driver_started_ns' if mutation == 'start' else 'driver_finished_ns'] = None
                if mutation == 'start':
                    value['driver_finished_ns'] = None
            else:
                value['failure_codes'] = ['STORAGE_COLLECTION_INVALID']
            with self.subTest(mutation=mutation):
                self.expect('STORAGE_COMPLETE_DRIVER_CENSUS', self.project, fixture, resources)
        for codes in [['STORAGE_FINAL_COLLECTION_INVALID'],
                      ['STORAGE_COLLECTION_INVALID', 'STORAGE_FINAL_COLLECTION_INVALID']]:
            resources = copy.deepcopy(fixture[6]); resources['storage_observations']['failure_codes'] = codes
            self.expect('STORAGE_COMPLETE_DRIVER_CENSUS', self.project, fixture, resources)
        resources['storage_observations']['failure_codes'] = ['STORAGE_COLLECTION_INVALID'] * 2
        self.expect('STORAGE_DUPLICATE_FAILURE_CODE', self.project, fixture, resources)

    def test_storage_absolute_origin_driver_and_replay_containment_reject_forgery(self):
        fixture = self.fixture()
        for mutation, code in [('origin', 'STORAGE_ORIGIN_LIFECYCLE_BINDING'),
                ('start', 'STORAGE_DRIVER_START_BINDING'), ('finish', 'STORAGE_DRIVER_FINISH_BINDING'),
                ('before', 'STORAGE_BEFORE_DRIVER_BINDING'), ('after', 'STORAGE_AFTER_DRIVER_BINDING'),
                ('replay', 'STORAGE_REPLAY_BOUND_REQUIRED')]:
            resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
            value = resources['storage_observations']
            if mutation == 'origin':
                value['clock']['origin_monotonic_ns'] = '0'
            elif mutation == 'start':
                value['driver_started_ns'] = str(3 * NS)
            elif mutation == 'finish':
                value['driver_finished_ns'] = str(48 * NS)
            elif mutation == 'before':
                self.shift_sweep(resources, 0, 18 * NS // 10)
            elif mutation == 'after':
                self.shift_sweep(resources, -1, 48 * NS)
            else:
                for obj in (resources, supervisor):
                    obj['lifecycle_task_io']['direct_children'][-1]['phase'] = 'teardown'
            with self.subTest(mutation=mutation):
                self.expect(code, self.project, fixture, resources, supervisor)

    def test_storage_sample_count_and_duration_caps_are_finite(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        resources['storage_observations']['samples'] *= 69
        self.expect('LIST_BOUND', self.project, fixture, resources)
        resources = copy.deepcopy(fixture[6])
        resources['storage_observations']['samples'][1]['finished_ns'] = str(38 * NS)
        self.expect('STORAGE_SWEEP_CLOCK_OR_BOUND', self.project, fixture, resources)

    def test_storage_driver_grace_and_checked_absolute_addition_have_distinct_bounds(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        resources['storage_observations']['driver_finished_ns'] = str(1045 * NS + 1)
        self.expect('STORAGE_DRIVER_BUDGET', self.project, fixture, resources)
        resources['storage_observations']['driver_finished_ns'] = str(X.M.U64_MAX)
        self.expect('STORAGE_ABSOLUTE_CLOCK_OVERFLOW', self.project, fixture, resources)
        resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        # Move only the replay start later, retaining the same completed child.
        # This isolates the32s final collection grace from the replay gate.
        for obj in (resources, supervisor):
            replay = obj['lifecycle_task_io']['direct_children'][-1]
            replay.update(launch_started_ns=85 * NS, launch_observed_ns=85 * NS + 1)
        self.shift_sweep(resources, -1, 81 * NS)
        self.expect('STORAGE_AFTER_DRIVER_BINDING', self.project, fixture, resources, supervisor)

    def test_storage_request_order_and_node_lifetime_are_checked(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        endpoint = resources['storage_observations']['samples'][0]['endpoints'][1]
        endpoint['request_started_ns'] = str(NS)
        self.expect('STORAGE_REQUEST_SWEEP_BINDING', self.project, fixture, resources)
        resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        for obj in (resources, supervisor):
            obj['lifecycle_task_io']['direct_children'][0].update(terminal_observed_ns=40 * NS, wait_finished_ns=40 * NS + 1)
        self.expect('STORAGE_REQUEST_NODE_LIFETIME', self.project, fixture, resources, supervisor)

    def test_generated_and_process_history_hashes_are_bound_in_candidate(self):
        fixture = self.fixture(); result = X.H.parse(self.bundle(fixture)['identity.json'])
        for name, path in [('generated_public', fixture[0].path / 'generated-public.json'),
                ('process_history', fixture[0].path / 'processes.json'), ('driver_process', fixture[1] / 'process.json')]:
            self.assertEqual(result['input_sha256'][name], X.S.sha(path))
        path = fixture[0].path / 'generated-public.json'
        original = X.S.read_json(path, private=True); value = copy.deepcopy(original)
        value['validators'][0]['libp2p_peer_id'] = T.context(1)['transport_peer_id']
        self.put(path, value)
        self.expect('STORAGE_GENERATED_FILE_CHANGED', self.bundle, fixture)
        self.put(path, original)
        path = fixture[0].path / 'processes.json'; value = X.S.read_json(path, private=True)
        value['manifest_sha256'] = '0' * 64
        self.put(path, value)
        self.expect('STORAGE_PROCESS_HISTORY_CONTEXT', self.bundle, fixture)

    def test_storage_generated_readback_change_refuses_candidate_before_projection(self):
        fixture = self.fixture(); path = fixture[0].path / 'generated-public.json'
        original, reads = X.storage_input, []
        def changed(candidate, maximum):
            value, digest = original(candidate, maximum)
            if Path(candidate) == path:
                reads.append(candidate)
                if len(reads) == 1:
                    self.put(path, value | {'public_fixture_readback_change': True})
            return value, digest
        with patch.object(X, 'storage_input', side_effect=changed):
            self.expect('STORAGE_INPUT_READBACK_CHANGED', self.bundle, fixture)
        self.assertEqual(len(reads), 2)

    def test_new_storage_identity_inputs_never_use_unbounded_path_hashing(self):
        fixture = self.fixture()
        paths = {fixture[0].path / name for name in ('generated-public.json', 'processes.json')}
        paths.add(fixture[1] / 'process.json')
        paths.update(fixture[0].path / f'validators/v{index:03}/comet-home/config/config.toml' for index in range(4))
        original = X.S.sha
        def bounded_only(path):
            if Path(path) in paths:
                raise AssertionError('UNBOUNDED_STORAGE_IDENTITY_HASH')
            return original(path)
        with patch.object(X.S, 'sha', side_effect=bounded_only):
            bundle = self.bundle(fixture)
        self.assertEqual(set(bundle), X.PAYLOADS)

    def test_storage_input_hash_and_decode_share_capped_bytes_after_metadata_growth(self):
        path = self.put('bounded-identity.json', {'public': 'fixture'})
        raw = path.read_bytes()
        value, digest = X.storage_input(path, len(raw))
        self.assertEqual(value, {'public': 'fixture'})
        self.assertEqual(digest, X.sha(raw))
        self.expect('STORAGE_INPUT_BOUND', X.storage_input, path, len(raw) - 1)
        original = os.fstat
        def stale_size(fd):
            info = original(fd)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid, st_size=0)
        with patch.object(X.os, 'fstat', side_effect=stale_size):
            self.expect('STORAGE_INPUT_BOUND', X.storage_input, path, len(raw) - 1)

    def test_storage_input_refuses_symlink_fifo_and_nonprivate_files_without_blocking(self):
        path = self.put('public-identity.json', {'public': True})
        symlink = self.base / 'identity-link'; symlink.symlink_to(path)
        self.expect('STORAGE_INPUT_READ', X.storage_input, symlink, 1024)
        fifo = self.base / 'identity-fifo'; os.mkfifo(fifo, 0o600)
        self.expect('STORAGE_INPUT_PRIVATE_REGULAR_FILE', X.storage_input, fifo, 1024)
        path.chmod(0o644)
        self.expect('STORAGE_INPUT_PRIVATE_REGULAR_FILE', X.storage_input, path, 1024)

    def test_canonical_storage_clocks_are_not_coerced_or_arbitrary_strings(self):
        fixture = self.fixture()
        for value in [True, 1, '01', '-1', CANARY.decode(), str(1 << 64)]:
            resources = copy.deepcopy(fixture[6])
            resources['storage_observations']['samples'][0]['started_ns'] = value
            with self.subTest(value_type=type(value).__name__), self.assertRaises(X.M.Invalid) as failure:
                self.project(fixture, resources)
            self.assertNotIn(CANARY.decode(), str(failure.exception))

    def native_endpoint(self, resources, boundary=-1, member=0):
        return resources['native_storage_observations']['samples'][boundary]['endpoints'][member]['endpoint']

    def native_activity(self, fixture, resources=None, supervisor=None):
        return self.project(fixture, resources, supervisor)['compaction_activity']['native_goleveldb']

    def native_unavailable(self, resources, member=0, reason='REQUEST_TIMEOUT'):
        endpoint = self.native_endpoint(resources, member=member)
        endpoint.update(response=None, unavailable_reason=reason)

    def late_replay(self, resources, supervisor):
        for value in (resources, supervisor):
            row = value['lifecycle_task_io']['direct_children'][-1]
            row.update(launch_started_ns=89 * NS, launch_observed_ns=89 * NS + 1)

    def test_native_v5_keeps_sixteen_intervals_and_separate_recomputed_counts(self):
        fixture = self.fixture(); result = self.project(fixture)
        self.assertEqual(result['native_storage_observations'], fixture[6]['native_storage_observations'])
        activity = result['compaction_activity']
        self.assertEqual(set(activity), {'schema', 'cec_rocksdb', 'native_goleveldb'})
        self.assertEqual(activity['schema'], 'cec-concurrent-compaction-activity-v2')
        native = activity['native_goleveldb']
        self.assertEqual(sum(len(row['interval']['databases']) for row in native['members']), 16)
        self.assertIsNone(native['unconditional_compaction_byte_total'])
        for role in native['database_role_totals']:
            for count in role['compaction_counts'].values():
                self.assertEqual(count['whole_network_total'], {'value': '16', 'unavailable_reason': None})
                self.assertEqual(count['observed_member_count'], '4')
                self.assertEqual(count['missing_members'], [])
        resources = copy.deepcopy(fixture[6]); resources['schema'] = 'cec-concurrent-resource-observations-v4'
        self.expect('RESOURCE_CONTEXT', self.project, fixture, resources)

    def test_native_unavailable_and_busy_are_partial_not_zero_or_failed_money(self):
        fixture = self.fixture()
        for reason in ('REQUEST_TIMEOUT', 'REQUEST_UNAVAILABLE', 'GUARD_DIRECTORY_UNAVAILABLE', 'SOCKET_UNAVAILABLE', 'busy'):
            resources = copy.deepcopy(fixture[6]); endpoint = self.native_endpoint(resources)
            if reason == 'busy':
                endpoint['response'].update(outcome='BUSY', code='STORAGE_OBSERVER_OCCUPIED', snapshot=None)
            else:
                self.native_unavailable(resources, reason=reason)
            with self.subTest(reason=reason):
                native = self.native_activity(fixture, resources)
                count = native['database_role_totals'][0]['compaction_counts']['memory_compactions']
                self.assertEqual(count['whole_network_total'], X.N.missing('INCOMPLETE_MEMBER_COVERAGE'))
                self.assertEqual(count['observed_subtotal'], {'value': '12', 'unavailable_reason': None})
                self.assertEqual(count['observed_member_count'], '3')
                self.assertEqual(count['missing_members'][0]['validator_index'], '0')
        resources = copy.deepcopy(fixture[6])
        for index in range(4):
            self.native_unavailable(resources, member=index)
        count = self.native_activity(fixture, resources)['database_role_totals'][0]['compaction_counts']['memory_compactions']
        self.assertEqual(count['observed_subtotal'], X.N.missing('NO_OBSERVED_CONTRIBUTORS'))

    def test_native_uint32_sources_use_checked_u64_totals_without_wrapping(self):
        fixture = self.fixture(); resources = copy.deepcopy(fixture[6])
        for index in range(4):
            for boundary, count in ((0, '0'), (-1, str(X.N.U32))):
                database = self.native_endpoint(resources, boundary=boundary, member=index)['response']['snapshot']['databases'][0]
                database['compaction_counts']['memory_compactions'] = count
        count = self.native_activity(fixture, resources)['database_role_totals'][0]['compaction_counts']['memory_compactions']
        self.assertEqual(count['whole_network_total']['value'], str(4 * X.N.U32))
        self.assertEqual(count['source_counter_type'], 'uint32')
        self.assertEqual(count['total_encoding'], 'checked_u64_decimal')
        self.native_endpoint(resources)['response']['snapshot']['databases'][0]['compaction_counts']['memory_compactions'] = str(X.N.U32 + 1)
        with self.assertRaises(X.N.Invalid): self.project(fixture, resources)

    def test_native_invalid_reason_peer_or_refusal_cannot_hide_behind_empty_failure_list(self):
        fixture = self.fixture()
        for reason in sorted(X.NATIVE_INVALID_REASONS) + ['refused', 'wrong_observed_owner']:
            resources = copy.deepcopy(fixture[6]); endpoint = self.native_endpoint(resources)
            if reason == 'refused':
                endpoint['response'].update(outcome='REFUSED', code='IDENTITY_MISMATCH', snapshot=None)
            elif reason == 'wrong_observed_owner':
                self.native_unavailable(resources)
                endpoint['process_after']['pid'] = '1234'
            else:
                self.native_unavailable(resources, reason=reason)
            with self.subTest(reason=reason):
                self.expect('NATIVE_STORAGE_INVALID_EVIDENCE', self.project, fixture, resources)
        for reason in ('ATTEMPTED_NATIVE_EVIDENCE_INVALID', 'NOT_ATTEMPTED_AFTER_COLLECTION_FAILURE'):
            resources = copy.deepcopy(fixture[6])
            resources['native_storage_observations']['samples'][-1]['endpoints'][0] = {'endpoint': None, 'unavailable_reason': reason}
            self.expect('NATIVE_STORAGE_SKIPPED_FAILURE_WITHOUT_FAILURE', self.project, fixture, resources)

    def test_native_exact_failure_phase_and_endpoint_census_refuse(self):
        fixture = self.fixture()
        for codes in ([X.NATIVE_FAILURE_CODES[0]], [X.NATIVE_FAILURE_CODES[1]], list(X.NATIVE_FAILURE_CODES)):
            resources = copy.deepcopy(fixture[6]); resources['native_storage_observations']['failure_codes'] = codes
            self.expect('NATIVE_STORAGE_COMPLETE_COLLECTION', self.project, fixture, resources)
        resources = copy.deepcopy(fixture[6]); resources['native_storage_observations']['failure_codes'] = [X.NATIVE_FAILURE_CODES[0]] * 2
        self.expect('NATIVE_STORAGE_DUPLICATE_FAILURE_CODE', self.project, fixture, resources)
        for mutation, code in [('periodic', 'NATIVE_STORAGE_PHASE_CENSUS'), ('missing', 'NATIVE_STORAGE_COMPLETE_COLLECTION'),
                ('extra', 'LIST_BOUND'), ('member', 'NATIVE_STORAGE_ENDPOINT_CENSUS')]:
            resources = copy.deepcopy(fixture[6]); samples = resources['native_storage_observations']['samples']
            if mutation == 'periodic': samples[0]['phase'] = 'periodic'
            elif mutation == 'missing': samples.pop()
            elif mutation == 'extra': samples.append(copy.deepcopy(samples[-1]))
            else: samples[-1]['endpoints'].pop()
            with self.subTest(mutation=mutation): self.expect(code, self.project, fixture, resources)

    def test_native_unknown_fields_and_untrusted_strings_never_enter_projection(self):
        fixture = self.fixture()
        paths = [(), ('clock',), ('members', 0), ('samples', 0), ('samples', 0, 'endpoints', 0),
            ('samples', 0, 'endpoints', 0, 'endpoint'),
            ('samples', 0, 'endpoints', 0, 'endpoint', 'response', 'snapshot', 'databases', 0)]
        for path in paths:
            resources = copy.deepcopy(fixture[6]); target = resources['native_storage_observations']
            for key in path: target = target[key]
            target['PRIVATE_PATH'] = CANARY.decode()
            with self.subTest(path=path):
                with self.assertRaises((X.Failure, X.M.Invalid, X.N.Invalid)):
                    self.project(fixture, resources)
        result = X.encode(self.project(fixture))
        self.assertNotIn(CANARY, result)
        self.assertNotIn(str(fixture[0].path).encode(), result)

    def test_native_members_require_engine_process_context_config_and_real_boolean(self):
        fixture = self.fixture()
        cases = [('validator_id', 'v003', 'NATIVE_STORAGE_DECLARED_MEMBER_BINDING'),
            ('native_config_sha256', 'f' * 64, 'NATIVE_STORAGE_CONFIG_HASH_BINDING'),
            ('index_enabled', 1, 'NATIVE_STORAGE_INDEXER_BINDING')]
        for field, value, code in cases:
            resources = copy.deepcopy(fixture[6]); resources['native_storage_observations']['members'][0][field] = value
            self.expect(code, self.project, fixture, resources)
        for field, code in [('expected_context', 'NATIVE_STORAGE_DECLARED_CONTEXT_BINDING'),
                ('expected_process', 'NATIVE_STORAGE_DECLARED_PROCESS_BINDING')]:
            resources = copy.deepcopy(fixture[6]); member = resources['native_storage_observations']['members'][0]
            if field == 'expected_context': member[field]['node_id'] = 'f' * 40
            else: member[field] = copy.deepcopy(resources['storage_observations']['members'][0]['expected_process'])
            self.expect(code, self.project, fixture, resources)

    def test_native_retained_engine_argv_history_handle_and_lifetime_joins(self):
        for mutation, code in [('argv', 'NATIVE_STORAGE_ENGINE_IMAGE_ARGUMENTS'), ('executable', 'NATIVE_STORAGE_ENGINE_IMAGE_ARGUMENTS'),
                ('duplicate', 'STORAGE_ENGINE_PROCESS_CENSUS'), ('owner', 'STORAGE_ENGINE_PROCESS_BINDING')]:
            fixture = self.fixture(); path = fixture[0].path / 'processes.json'; history = X.S.read_json(path, private=True)
            engine = next(row for row in history['processes'] if row['kind'] == 'engine')
            if mutation == 'duplicate': history['processes'].append(copy.deepcopy(engine))
            elif mutation == 'owner': engine['pid'] += 100
            elif mutation == 'argv': engine['argv'][-1] = '/public/wrong-home'
            else: engine['executable'] = '/public/wrong-image'
            self.put(path, history)
            with self.subTest(mutation=mutation): self.expect(code, self.project, fixture)
        fixture = self.fixture(); supervisor = copy.deepcopy(fixture[2])
        supervisor['owned_network_children'][4]['pid'] += 100
        self.expect('ACCOUNTING_PRIMARY_HANDLE_BINDING', self.project, fixture, fixture[6], supervisor)
        resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        for value in (resources, supervisor):
            value['lifecycle_task_io']['direct_children'][4].update(terminal_observed_ns=40 * NS, wait_finished_ns=40 * NS + 1)
        self.expect('NATIVE_STORAGE_REQUEST_ENGINE_LIFETIME', self.project, fixture, resources, supervisor)

    def test_native_clock_origin_markers_observer_and_request_identity_are_bound(self):
        fixture = self.fixture()
        for mutation, code in [('origin', 'NATIVE_STORAGE_COMMON_CLOCK_OR_MARKERS'), ('marker', 'NATIVE_STORAGE_COMMON_CLOCK_OR_MARKERS'),
                ('observer', 'NATIVE_STORAGE_REQUEST_OBSERVER_BINDING'), ('request', 'NATIVE_STORAGE_DUPLICATE_REQUEST_ID')]:
            resources = copy.deepcopy(fixture[6]); value = resources['native_storage_observations']; endpoint = self.native_endpoint(resources)
            if mutation == 'origin': value['clock']['origin_monotonic_ns'] = str(3 * NS)
            elif mutation == 'marker': value['driver_started_ns'] = '1900000001'
            elif mutation == 'observer': endpoint['observer_process']['pid'] = '1234'
            else:
                request_id = self.native_endpoint(resources, boundary=0)['request_id']
                endpoint['request_id'] = endpoint['response']['request_id'] = request_id
            with self.subTest(mutation=mutation): self.expect(code, self.project, fixture, resources)

    def test_native_combined_deadline_and_periodic_cadence_are_not_separate_budgets(self):
        fixture = self.fixture()
        resources = copy.deepcopy(fixture[6])
        resources['native_storage_observations']['samples'][-1]['finished_ns'] = str(79100000001)
        self.expect('NATIVE_STORAGE_COMMON_SWEEP_BOUND', self.project, fixture, resources)
        resources = copy.deepcopy(fixture[6]); self.shift_sweep(resources, 1, 6200000000)
        self.expect('NATIVE_STORAGE_COMBINED_PERIODIC_CADENCE', self.project, fixture, resources)
        resources = copy.deepcopy(fixture[6])
        resources['native_storage_observations']['samples'][0]['started_ns'] = str(NS)
        self.expect('NATIVE_STORAGE_COMMON_SWEEP_BOUND', self.project, fixture, resources)

    def test_native_full_two_second_slot_and_request_order_are_required(self):
        fixture = self.fixture(); resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        self.late_replay(resources, supervisor)
        sweep = resources['native_storage_observations']['samples'][-1]
        sweep['finished_ns'] = '79100000000'
        endpoint = self.native_endpoint(resources, member=3)
        endpoint.update(request_started_ns='80100000000', request_finished_ns='80600000000', request_deadline_ns='82100000000')
        self.expect('NATIVE_STORAGE_REQUEST_SWEEP_BOUND', self.project, fixture, resources, supervisor)
        resources = copy.deepcopy(fixture[6]); endpoint = self.native_endpoint(resources, member=1)
        first = self.native_endpoint(resources)
        for key in ('request_started_ns', 'request_deadline_ns', 'request_finished_ns'): endpoint[key] = first[key]
        self.expect('NATIVE_STORAGE_REQUEST_SWEEP_BOUND', self.project, fixture, resources)

    def test_native_unattempted_budget_is_honest_null_and_cannot_precede_attempt(self):
        fixture = self.fixture(); resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        self.late_replay(resources, supervisor)
        sweep = resources['native_storage_observations']['samples'][-1]
        sweep['endpoints'] = [{'endpoint': None, 'unavailable_reason': 'COLLECTION_BUDGET_EXHAUSTED'} for _ in range(4)]
        self.expect('NATIVE_STORAGE_FALSE_BUDGET_SKIP', self.project, fixture, resources, supervisor)
        sweep['finished_ns'] = '78100000000'
        count = self.native_activity(fixture, resources, supervisor)['database_role_totals'][0]['compaction_counts']['memory_compactions']
        self.assertEqual(count['observed_subtotal'], X.N.missing('NO_OBSERVED_CONTRIBUTORS'))
        sweep['endpoints'][3] = copy.deepcopy(fixture[6]['native_storage_observations']['samples'][-1]['endpoints'][3])
        self.expect('NATIVE_STORAGE_ENDPOINT_AFTER_SKIP', self.project, fixture, resources, supervisor)

    def test_native_image_reopen_and_level_changes_do_not_fabricate_global_bytes(self):
        fixture = self.fixture()
        for mutation, reason in [('image', 'PROCESS_IMAGE_CHANGED'), ('open', 'DATABASE_REOPENED'),
                ('levels', 'LEVEL_CENSUS_CHANGED'), ('empty', 'NO_RETURNED_LEVEL_COVERAGE'),
                ('decrease', 'COUNTER_DECREASE_OR_WRAP')]:
            resources = copy.deepcopy(fixture[6]); snapshot = self.native_endpoint(resources)['response']['snapshot']
            database = snapshot['databases'][0]
            if mutation == 'image': snapshot['process']['image_epoch'] = 'f' * 64
            elif mutation == 'open': database['open_epoch'] = 'f' * 64
            elif mutation == 'levels': database['levels'].append({**database['levels'][0], 'level': '1'})
            elif mutation == 'empty':
                database['levels'] = []
                self.native_endpoint(resources, boundary=0)['response']['snapshot']['databases'][0]['levels'] = []
            else: database['compaction_counts']['memory_compactions'] = '2'
            native = self.native_activity(fixture, resources); row = native['members'][0]['interval']['databases'][0]
            with self.subTest(mutation=mutation):
                if mutation in ('levels', 'empty'): self.assertEqual(row['levels_unavailable_reason'], reason)
                else: self.assertEqual(row['compaction_counts']['memory_compactions']['unavailable_reason'], reason)
                self.assertIsNone(native['unconditional_compaction_byte_total'])
                if mutation in ('levels', 'empty'):
                    self.assertEqual(row['compaction_counts']['memory_compactions']['value'], '4')

    def test_native_disabled_indexer_is_manifest_bound_and_never_zero_filled(self):
        fixture = self.fixture(); run = fixture[0]; resources = copy.deepcopy(fixture[6])
        relative = 'validators/v000/comet-home/config/config.toml'
        path = self.put(run.path / relative, b'db_backend = "goleveldb"\ndb_dir = "data"\n[tx_index]\nindexer = "null"\n')
        digest = X.S.sha(path); run.manifest['immutable_files_sha256'][relative] = digest
        resources['native_storage_observations']['members'][0].update(index_enabled=False, native_config_sha256=digest)
        for boundary in (0, -1):
            row = self.native_endpoint(resources, boundary=boundary)['response']['snapshot']['databases'][3]
            row.update(enabled=False, status='UNAVAILABLE', unavailable_reason='INDEXER_DISABLED',
                open_epoch=None, open_started_ns=None, open_finished_ns=None,
                sample_started_ns=None, sample_finished_ns=None, compaction_counts=None, levels=None)
        native = self.native_activity(fixture, resources)
        count = native['database_role_totals'][3]['compaction_counts']['memory_compactions']
        self.assertEqual(count['observed_member_count'], '3')
        self.assertEqual(count['missing_members'], [{'validator_index': '0', 'unavailable_reason': 'INDEXER_DISABLED'}])
        self.assertIsNone(count['whole_network_total']['value'])

    def test_native_config_digests_are_exported_without_paths_and_final_readback_is_bounded(self):
        fixture = self.fixture(); bundle = self.bundle(fixture)
        identity = X.H.parse(bundle['identity.json'])
        self.assertEqual(identity['helper_sha256']['native_storage'], X.PINS['native_storage'][1])
        for index in range(4):
            name = f'v{index:03}'
            path = fixture[0].path / f'validators/{name}/comet-home/config/config.toml'
            self.assertEqual(identity['input_sha256']['native_config/' + name], X.S.sha(path))
        original, calls = X.C.native_config, []
        def changed(manifest, run_path, name):
            value = original(manifest, run_path, name)
            if name == 'v000':
                calls.append(name)
                if len(calls) == 2: value['digest'] = 'f' * 64
            return value
        with patch.object(X.C, 'native_config', side_effect=changed):
            self.expect('NATIVE_STORAGE_CONFIG_READBACK_CHANGED', self.bundle, fixture)
        self.assertEqual(len(calls), 2)
        path = fixture[0].path / 'validators/v000/comet-home/config/config.toml'
        self.put(path, b'db_backend = "goleveldb"\ndb_dir = "data"\n[tx_index]\nindexer = "null"\n')
        self.expect('NATIVE_STORAGE_CONFIG_HASH', self.bundle, fixture)

    def test_ram_only_property_and_each_kernel_snapshot_are_mandatory(self):
        fixture = self.fixture()
        for location in ['property', 'before', 'sample']:
            resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
            if location == 'property':
                supervisor['resource_contract_before']['properties']['MemorySwapMax'] = 'infinity'
            else:
                target = supervisor['resource_contract_before']['swap'] if location == 'before' else resources['process_observations'][0]['swap']
                target['current_bytes'] = 1
            with self.subTest(location=location):
                self.expect('RAM_ONLY_SERVICE_PROPERTY' if location == 'property' else 'RAM_ONLY_SWAP_CONTRACT',
                    self.project, fixture, resources, supervisor)
        resources = copy.deepcopy(fixture[6]); del resources['process_observations'][0]['swap']
        self.expect('OBJECT_FIELDS', self.project, fixture, resources)

    def test_swap_denial_events_and_missing_peak_are_not_swap_usage_or_fake_poststop_zero(self):
        fixture = self.fixture(); resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        supervisor['resource_contract_before']['swap'].update(peak_bytes=None, events={'high': 0, 'max': 7, 'fail': 2})
        resources['process_observations'][0]['swap'].update(peak_bytes=None, events={'high': 0, 'max': 8, 'fail': 3})
        result = self.project(fixture, resources, supervisor)
        self.assertIsNone(result['ram_only']['before']['peak_bytes'])
        self.assertEqual(result['process_samples'][0]['swap']['events']['max'], 8)
        self.assertIsNone(result['ram_only']['after_stop'])
        self.assertEqual(result['ram_only']['after_stop_unavailable_reason'], 'NOT_RECORDED_AFTER_STOP')
        for mutate in ['peak', 'max', 'bool', 'extra', 'event']:
            value = self.swap()
            if mutate == 'extra':
                value['unknown'] = CANARY.decode()
            elif mutate == 'event':
                value['events']['fail'] = 1 << 64
            else:
                value[{'peak': 'peak_bytes', 'max': 'max_bytes', 'bool': 'current_bytes'}[mutate]] = False if mutate == 'bool' else 1
            with self.subTest(mutate=mutate), self.assertRaises(X.Failure):
                X.swap_projection(value)

    def lifecycle(self, fixture=None):
        fixture = self.fixture() if fixture is None else fixture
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
        supervisor.update(run_id=run.manifest['run_id'], manifest_sha256=run.manifest_hash, mode=run.manifest['mode'])
        self.put(directory / 'result.json', supervisor)
        self.put(directory / 'closeout.json', {'schema': 'cec-concurrent-closeout-v1', 'status': 'PASS',
            'supervisor_result_status': 'PASS', 'run_id': run.manifest['run_id'], 'cgroup_io_mode': 'required',
            'lifecycle_accounting_complete': True, 'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING',
            'result_sha256': X.S.sha(directory / 'result.json')})
        collection_hashes = {'supervisor_result': X.S.sha(directory / 'result.json'),
                             'closeout': X.S.sha(directory / 'closeout.json')}
        if supervisor.get('w06_purpose'):
            with self.w06_authority_boundary(): bundle = self.bundle(fixture, collection_hashes)
        else:
            bundle = self.bundle(fixture, collection_hashes)
        candidate = directory / 'candidate-summary-public'
        X.write_candidate(candidate, bundle, execution='w06' if 'w06.json' in bundle else 'concurrent')
        lab = SimpleNamespace(new_directory=lambda path: path.mkdir(mode=0o700),
            write_new=lambda path, raw: self.put(path, raw), atomic_json=lambda path, value: self.put(path, value))
        return support, lab, run, directory, candidate, bundle, base

    @contextlib.contextmanager
    def w06_authority_boundary(self):
        """Only qualified native image/authority execution is mocked in public component data."""
        original = X.frozen_contract
        def contract(relative, freezes):
            value = original(relative, freezes)
            if relative == 'crates/cec-lab/tests/a5_malformed_native.py':
                value.validate_authority = lambda authority, plan, pins, supervisor, run, purpose: X.require(
                    authority['source_sha256'] == pins['source_sha256']
                    and authority['source_commit'] == run.manifest['code_commit'], 'FIXTURE_AUTHORITY_SOURCE_JOIN')
            return value
        with patch.object(X, 'frozen_contract', side_effect=contract): yield

    def w06_fixture(self, mode='cec', measured=False, kind='consensus_only'):
        count, interval = (60, 2000) if measured else (2, 5000)
        fixture = self.readiness_fixture(mode, count=count, interval_ms=interval, kind=kind)
        run, directory, supervisor, freezes, trace, setup, resources = fixture
        controller = 'crates/cec-lab/tests/a5_malformed_native.py'
        freezes['source_sha256'] = {controller: X.S.sha(ROOT / controller)}
        freezes.update(driver_freeze_sha256=HASH, network_freeze_sha256=HASH)
        public = module('w06_public_controller_fixtures', 'crates/cec-lab/tests/a5_malformed_native_tests.py')
        builder = module('w06_public_workload_fixtures', 'scripts/cec-a5-w06-malformed-inputs.py')
        wrapper = X.S.read_json(directory / 'private/concurrent-plan.json', private=True)
        wrapper['w07_barrier'] = {'schema': 'cec-w06-driver-barrier-v1', 'socket_path': '/public-component-w06.sock',
            'supervisor_pid': 777, 'supervisor_start_ticks': 100, 'supervisor_executable_sha256': HASH, 'hold_timeout_seconds': 300 if measured else 180}
        wrapper_hash = X.S.sha(self.put(directory / 'private/concurrent-plan.json', wrapper))
        bridge = trace['clock_bridge']; mono = trace['arrival_start_ns'] - bridge['rust_relative_marker_ns'] + bridge['monotonic_before_ns']
        process = X.S.read_json(directory / 'process.json', private=True)
        ready = {'schema': 'cec-w06-driver-ready-v1', 'state': 'HELD', 'run_id': RUN_ID,
            'run_manifest_sha256': HASH, 'concurrent_plan_sha256': wrapper_hash, 'kind': kind, 'mode': mode,
            'warmup_outcome': 'PASS', 'measured_admissions': 0, 'prepared_count': count if kind == 'consensus_only' else 0,
            'setup_trace_sha256': X.S.sha(directory / 'driver/setup/trace.json'), 'clock_bridge': bridge,
            'driver': {'pid': process['pid'], 'start_ticks': process['start_ticks'], 'executable_sha256': freezes['driver_sha256']}}
        ready_hash = X.S.sha(self.put(directory / 'driver/warmup-terminal.json', ready))
        mapping = lambda at, bound: bridge['rust_relative_marker_ns'] + at - bridge[bound]
        end, cutoff = mono + count * interval * 1_000_000, mono + count * interval * 1_000_000 + 120*NS
        release = {'schema': 'cec-w06-driver-release-v1', 'ready_sha256': ready_hash,
            'start_monotonic_ns': mono, 'arrival_end_monotonic_ns': end, 'cutoff_monotonic_ns': cutoff,
            'received_monotonic_ns': mono, 'received_relative_ns': trace['arrival_start_ns'], 'release_lag_ns': 0,
            'mapped_start_earliest_ns': mapping(mono, 'monotonic_after_ns'),
            'mapped_start_latest_ns': mapping(mono, 'monotonic_before_ns'),
            'mapped_arrival_end_earliest_ns': mapping(end, 'monotonic_after_ns'),
            'mapped_cutoff_earliest_ns': mapping(cutoff, 'monotonic_after_ns'), 'clock_bracket_width_ns': 2}
        self.put(directory / 'driver/w06-release.json', release)
        trace.update(plan_sha256=wrapper_hash, w06_release=release,
            arrival_window_end_ns=release['mapped_arrival_end_earliest_ns'],
            global_drain_deadline_ns=release['mapped_cutoff_earliest_ns'])
        trace['bounds']['issuer_census_deadline_ns'] = trace['global_drain_deadline_ns'] + 120*NS
        for row in trace['actions']: row['deadline_ns'] = min(row['scheduled_ns'] + 120*NS, trace['global_drain_deadline_ns'])
        trace_hash = X.S.sha(self.put(directory / 'driver/trace.json', trace))
        summary = X.S.read_json(directory / 'driver/summary.json', private=True)
        summary['w06_release'] = release; self.put(directory / 'driver/summary.json', summary)
        generated = X.S.read_json(run.path / 'generated-public.json', private=True)
        generated.update(wallet_names=['r00', 'r-measured'] + [f's{i:02}' for i in range(count + 1)], genesis_root_hex=HASH)
        run.manifest['immutable_files_sha256']['generated-public.json'] = X.S.sha(self.put(run.path / 'generated-public.json', generated))
        authority = {'source_sha256': freezes['source_sha256'], 'source_commit': run.manifest['code_commit'], 'build_freeze': {'path': 'PUBLIC', 'sha256': HASH}}
        support = self.base / 'synthetic-support'; authority_path = support / 'evidence/w06-authority.json'
        authority_hash = X.S.sha(self.put(authority_path, authority))
        payment = b'PUBLIC_STRUCTURAL_MALFORMED_PAYMENT_NOT_NATIVE_PROOF'
        payment_path = self.put(directory / 'private/w06/malformed-payment.bin', payment)
        proof = {'schema': 'cec-a4-malformed-proof-v1', 'status': 'PASS', 'classification': 'INVALID_PROOF',
            'payment_bytes': len(payment), 'payment_sha256': X.S.sha(payment_path),
            **{name: generated[name] for name in ('network_id_hex', 'config_hash_hex', 'profile_id_hex')},
            'accepted_root_hex': generated['genesis_root_hex'], 'fee_atomic': 1, 'private_material_persisted': False}
        proof_hash = X.S.sha(self.put(directory / 'private/w06/malformed-proof.json', proof))
        helper_plan = {'schema': public.M.MEASURED_PLAN if measured else public.M.PLAN, 'run_id': RUN_ID, 'invalid_proof': {'path': str(payment_path),
            'sha256': X.S.sha(payment_path), 'accepted_root_hex': HASH, 'fee_atomic': 1, 'attempts': 160 if measured else 16, 'max_inflight': 4}}
        plan_hash = X.S.sha(self.put(directory / 'private/w06/pressure-plan.json', helper_plan))
        helper = public.helper_result(mode, measured); helper.update(run_id=RUN_ID, plan_sha256=plan_hash)
        for row in helper['outcomes']:
            at = int(row['request_identity'].rsplit(':', 1)[1]) * 625_000_000
            row.update(sender_offer_elapsed_ns=at, local_write_flush_elapsed_ns=at + 1, sender_terminal_elapsed_ns=at + 2)
        helper_hash = X.S.sha(self.put(directory / 'private/w06/pressure-result.json', helper))
        value = public.result(mode, measured, kind); value.update(run_id=RUN_ID)
        if measured: value['honest'].update(completed_actions=60, submitted_unresolved_actions=0, not_dispatched_actions=0)
        value['source'].update(authority_sha256=X.sha(public.M.encoded(authority)), proof_report_sha256=proof_hash,
            helper_plan_sha256=plan_hash, honest_plan_sha256=wrapper_hash)
        value['honest']['driver_trace_sha256'] = trace_hash
        value['malformed']['helper_report_sha256'] = helper_hash; value['replay']['height'] = 2
        value['timing'].update(pressure_marker_lower_ns=10*NS, pressure_marker_observed_ns=10*NS,
            pressure_last_offer_lower_ns=10*NS + max(row['sender_offer_elapsed_ns'] for row in helper['outcomes']))
        value['timing']['honest_submit_started_brackets'] = public.M.W06DriverExecution._submit_brackets(
            SimpleNamespace(measured=measured, honest_count=count, marker_observed_ns=10*NS), trace,
            value['timing']['pressure_last_offer_lower_ns'])
        self.put(directory / 'w06-result.json', value)
        workload_path = self.put(self.base / 'retained-w06-workload.json', builder.workload('measured' if measured else 'readiness'))
        supervisor.update(w06_purpose=public.M.MEASURED_SCOPE if measured else public.M.SCOPE, w06_authority={'path': str(authority_path), 'sha256': authority_hash},
            workload_sha256=X.S.sha(workload_path), freezes=freezes, cleanup_failure_codes=[])
        supervisor['plans']['wrapper_sha256'] = wrapper_hash
        supervisor['honest_driver'] = X.S.validate_trace(directory, RUN_ID, HASH, mode, kind, wrapper_hash, freezes['expected_trace_provenance'])
        supervisor['driver'] = value
        self.put(run.path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json',
            {'schema': 'cec-ironwood-w06-successor-namespace-benchmark-v1', 'workload_id': 'W06', 'run_id': RUN_ID,
             'manifest_sha256': HASH, 'name': 'public', 'kind': kind, 'w06_authority': supervisor['w06_authority'],
             'workload': str(workload_path), 'workload_sha256': supervisor['workload_sha256']})
        # Actual resource binding joins the newly authenticated generated roster/freeze.
        resources['network_accounting']['binding']['generated_public_sha256'] = run.manifest['immutable_files_sha256']['generated-public.json']
        resources['network_accounting']['binding']['freeze_sha256'] = X.A.digest(freezes)
        self.put(directory / 'resources.json', resources)
        supervisor['honest_driver'] = X.S.validate_trace(directory, RUN_ID, HASH, mode, kind, wrapper_hash, freezes['expected_trace_provenance'])
        return fixture

    def test_w06_actual_typed_candidate_prepare_combine_both_modes(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                if mode == 'bft-control': self.tmp.cleanup(); self.setUp()
                with patch.object(X, 'SUPPORT', self.base / 'synthetic-support'), self.w06_authority_boundary():
                    context = self.lifecycle(self.w06_fixture(mode))
                    bundle = context[5]
                    identity = X.H.parse(bundle['identity.json']); companion = X.H.parse(bundle['companion.json'])
                    self.assertEqual(identity['schema'], 'cec-a5-w06-readiness-identity-v1')
                    self.assertEqual(identity['required_wallet_scan_groups'], [5])
                    self.assertIs(identity['performance_population'], False)
                    self.assertAlmostEqual(companion['scheduled_seconds'], 10, places=6)
                    self.assertEqual(companion['malformed']['planned'], 64)
                    self.assertEqual(companion['counts']['final'], 2)
                    self.assertIsNone(companion['finite_completion_rates_per_second'])
                    self.assertEqual(set(bundle), X.W06_PAYLOADS)
                    self.assertEqual(X.S.read_json(context[4] / 'files-sha256.json')['schema'], 'cec-private-w06-files-v1')
                    output = self.run_combine(context, execution='w06')
                    self.assertEqual(output['required_wallet_scan_groups'], [5])

    def test_w06_actual_stopped_closeout_does_not_request_w07_generations(self):
        fixture = self.w06_fixture()
        run, directory, supervisor, freezes, _, _, resources = fixture
        support = self.base / 'synthetic-support'
        driver = self.put(support / 'evidence/driver.json', {'public': 'fixed driver descriptor fixture'})
        network = self.put(support / 'evidence/network.json', {'public': 'fixed network descriptor fixture'})
        freezes.update(driver_freeze_sha256=X.S.sha(driver), network_freeze_sha256=X.S.sha(network))
        supervisor.update(run_id=RUN_ID, manifest_sha256=HASH, mode='cec')
        supervisor['resource_contract_before']['unit'] = 'cec-bench-concurrent-public.service'
        self.put(directory / 'result.json', supervisor)
        args = SimpleNamespace(run_dir=run.path, name='public', cgroup_io_mode='required',
            driver_sha256=freezes['driver_sha256'], driver_freeze=driver, network_freeze=network,
            driver_freeze_sha256=freezes['driver_freeze_sha256'], network_freeze_sha256=freezes['network_freeze_sha256'])
        lab = SimpleNamespace(write_new=self.put, encoded=X.encode)
        with patch.object(X.S, 'SUPPORT', support), patch.object(X.S, 'load_reviewed_run', return_value=(lab, run)), \
             patch.object(X.S, 'systemd_properties', return_value={}), patch.object(X.S, 'stopped_unit', return_value={}), \
             patch.object(X.S, 'same_identity_alive', return_value=False), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(X.S.verify_stopped(None, args), 0)
        self.assertEqual(X.S.read_json(directory / 'closeout.json')['resource_accounting_disposition'], 'MATCHING_LIFECYCLE_ACCOUNTING')
        self.assertFalse((directory / 'w07-generations.json').exists())

    def test_w06_private_helper_and_typed_source_drift_refused(self):
        for filename in ('private/w06/pressure-result.json', 'private/w06/malformed-proof.json', 'w06-result.json'):
            with self.subTest(filename=filename):
                self.tmp.cleanup(); self.setUp()
                with patch.object(X, 'SUPPORT', self.base / 'synthetic-support'), self.w06_authority_boundary():
                    context = self.lifecycle(self.w06_fixture())
                    value = X.S.read_json(context[3] / filename, private=True); value['schema'] = 'WRONG_TYPED_SOURCE'
                    self.put(context[3] / filename, value)
                    with self.assertRaises((X.Failure, X.S.Failure)): self.run_combine(context, execution='w06')

    def test_w06_population_scope_requires_actual_producer_value_and_native_join(self):
        for value, code in [('readiness', 'W06_TYPED_PURPOSE'),
                            ('A5_MEASURED_POPULATION', 'W06_TYPED_PURPOSE_JOIN')]:
            with self.subTest(value=value):
                self.tmp.cleanup(); self.setUp()
                with patch.object(X, 'SUPPORT', self.base / 'synthetic-support'), self.w06_authority_boundary():
                    fixture = self.w06_fixture()
                    fixture[2]['w06_purpose'] = value
                    self.expect(code, self.bundle, fixture)

    def test_w06_full_measured_trace_requires_authenticated_future_plan_before_candidate(self):
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                with self.subTest(mode=mode, kind=kind):
                    self.tmp.cleanup(); self.setUp()
                    with patch.object(X, 'SUPPORT', self.base / 'synthetic-support'), self.w06_authority_boundary():
                        fixture = self.w06_fixture(mode, measured=True, kind=kind)
                        fixture[2]['verified_replay'] = {'status': 'PASS', 'validators': 4, 'height': 2,
                            'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 2}}
                        self.expect('W06_MEASURED_PREPARATION_REQUIRED', self.bundle, fixture)

    def test_w06_measured_censoring_uses_actual120s_window_and_nullable_clocks(self):
        fixture = self.readiness_fixture(count=60, interval_ms=2000)
        run, _, _, _, trace, setup, resources = fixture
        safe = copy.deepcopy(trace)
        safe['actions'] = [X.action(row, 'cec', 60, version=3) for row in trace['actions']]
        pending, unstarted = safe['actions'][-2:]
        pending.update(outcome='TIMED_OUT', marks={}, prepared=None)
        pending['http']['0']['finished_ns'] = None
        unstarted.update(outcome='NOT_DISPATCHED_BEFORE_DEADLINE', marks={}, http={}, prepared=None, offered_ns=None)
        public = module('w06_measured_censoring_contract', 'crates/cec-lab/tests/a5_malformed_native_tests.py')
        native = public.result(measured=True)
        result, companion = X.w06_aggregate(safe, X.setup_projection(setup, trace),
            self.project(fixture), run.manifest, native)
        X.H.validate_original(result)
        self.assertEqual(companion['scheduled_seconds'], 120)
        self.assertEqual((companion['planned'], companion['counts']['attempted'], companion['counts']['timed_out']), (60, 59, 1))
        self.assertIsNone(pending['http']['0']['finished_ns'])
        self.assertEqual(companion['malformed']['planned'], 640)
        self.assertEqual(companion['honest_census']['not_dispatched_actions'], 1)
        self.assertIsNone(companion['finite_completion_rates_per_second'])
        self.assertIsNone(companion['sustained_throughput'])
        self.assertIn('a later helper tail is unsampled', ' '.join(result['limitations']))
        self.assertIn(b'a later helper tail is unsampled', X.w06_report(result, companion))

    def test_w06_actual_canary_scan_retains_failed_private_staging(self):
        with patch.object(X, 'SUPPORT', self.base / 'synthetic-support'), self.w06_authority_boundary():
            context = self.lifecycle(self.w06_fixture())
            altered = dict(context[5]); altered['experiment-report.md'] += CANARY
            replacement = context[3] / 'candidate-w06-canary'
            X.write_candidate(replacement, altered, execution='w06')
            injected = (*context[:4], replacement, altered, context[6])
            with self.assertRaisesRegex(X.E.Failure, '^PRIVATE_EXPORT_SCAN_FAILED$'):
                self.run_combine(injected, execution='w06')
            stages = list((context[2].path / 'evidence').glob('w06-export-staging-*'))
            self.assertEqual(len(stages), 1)
            self.assertEqual(X.S.read_json(stages[0] / 'EXPORT-FAILED.json')['retained_privately'], True)

    def measured_binding_fixture(self, mode, case):
        tests = module('cec_actual_measured_export_fixtures', 'scripts/qualification/native-validation/test_export.py')
        fixture = tests.ExportContractTests(); fixture.setUp()
        support, args = fixture.checked_measured_fixture(self.base / ('measured-'+case+'-'+mode), mode, case)
        run, candidate, _, _, driver_ref, network_ref, route, _, _ = args
        source = 'scripts/qualification/native-validation/export.py'
        route['source_sha256'][source] = X.S.sha(ROOT / source)
        route_pin = X.S.sha(self.put(support / 'route.json', route))
        path = support / 'a5-measured-successor-plan-20260930/order-01/preparation-plan.json'
        plan = X.S.read_json(path, private=True); plan['references']['freeze_route']['sha256'] = route_pin
        adoption_path = support / 'adoption.json'; adoption = X.S.read_json(adoption_path)
        adoption['route']['sha256'] = route_pin
        review_path = support / 'review.json'; review = X.S.read_json(review_path); review['route']['sha256'] = route_pin
        adoption['independent_artifact_review']['sha256'] = X.S.sha(self.put(review_path, review))
        plan['references']['freeze_adoption']['sha256'] = X.S.sha(self.put(adoption_path, adoption))
        plan_pin = X.S.sha(self.put(path, plan))
        benchmark_path = run.path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json'
        benchmark = X.S.read_json(benchmark_path, private=True)
        benchmark.update(source_commit=run.manifest['code_commit'], workload_id=case, purpose='A5_MEASURED_POPULATION',
            performance_population=True, measured_preparation_plan={'path': str(path), 'sha256': plan_pin})
        self.put(benchmark_path, benchmark)
        run.manifest['dirty_tree'] = []
        # The current clean manifest bytes, not an assumed False alias, are retained.
        run.manifest_hash = X.S.sha(self.put(run.path / 'manifest.json', run.manifest))
        plan['manifest_sha256'] = run.manifest_hash
        benchmark['manifest_sha256'] = run.manifest_hash
        benchmark['measured_preparation_plan']['sha256'] = X.S.sha(self.put(path, plan))
        self.put(benchmark_path, benchmark)
        identity = X.H.parse((candidate / 'identity.json').read_bytes())
        identity['input_sha256']['run_manifest'] = run.manifest_hash
        supervisor = X.S.read_json(candidate.parent / 'result.json', private=True)
        freezes = {'source_sha256': route['source_sha256'], 'driver_freeze_sha256': driver_ref[1],
            'network_freeze_sha256': network_ref[1]}
        return support.parent, run, candidate.parent, supervisor, freezes, identity, benchmark_path

    def test_future_measured_aliases_authenticate_actual_plan_inputs_and_publisher_review(self):
        for case in ('W01', 'W02', 'W03-W04', 'W05', 'W06', 'W07', 'W08', 'W09'):
            for mode in ('cec', 'bft-control'):
                with self.subTest(case=case, mode=mode):
                    support, run, directory, supervisor, freezes, identity, _ = self.measured_binding_fixture(mode, case)
                    identity.pop('purpose'); identity.pop('performance_population')
                    inputs = X.ExportInputs()
                    with patch.object(X, 'SUPPORT', support):
                        base = X.attach_measured_context(run, directory, supervisor, freezes, identity, inputs)
                    self.assertEqual(base.name, 'core-export')
                    self.assertEqual(identity['purpose'], 'A5_MEASURED_POPULATION')
                    self.assertTrue(identity['performance_population'])
                    self.assertIn('measured_preparation_plan', identity['input_sha256'])
                    inputs.check()

    def test_future_measured_wrong_purpose_actual_initializer_and_plan_drift_refuse(self):
        for field, value in (('purpose', 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'), ('source_commit', 'f'*40),
                             ('performance_population', False)):
            self.tmp.cleanup(); self.setUp()
            support, run, directory, supervisor, freezes, identity, path = self.measured_binding_fixture('cec', 'W02')
            benchmark = X.S.read_json(path, private=True); benchmark[field] = value; self.put(path, benchmark)
            with patch.object(X, 'SUPPORT', support), self.assertRaisesRegex(X.Failure, '^MEASURED_BENCHMARK_POPULATION$'):
                X.attach_measured_context(run, directory, supervisor, freezes, identity, X.ExportInputs())
        self.tmp.cleanup(); self.setUp()
        support, run, directory, supervisor, freezes, identity, _ = self.measured_binding_fixture('cec', 'W05')
        inputs = X.ExportInputs()
        with patch.object(X, 'SUPPORT', support): X.attach_measured_context(run, directory, supervisor, freezes, identity, inputs)
        self.put(run.path / 'wallet-configs/s60.json', {'wrong': 'public fixture source'})
        self.expect('EXPORT_INPUT_CHANGED', inputs.check)

    def run_combine(self, context, *, execution='concurrent', recovery_authority=None):
        support, lab, run, directory, candidate, bundle, base = context
        with patch.object(X, 'SUPPORT', support), \
             patch.object(X.E.helper, 'actual_patterns', return_value=X.E.helper.patterns_for([CANARY])):
            return X.combine(lab, run, directory, candidate, bundle, base, execution=execution,
                recovery_authority=recovery_authority)

    def recovery_lifecycle(self):
        """Typed stopped recovery and public replay structure; no driver trace."""
        run_path = self.base / 'run-recovery'
        directory = run_path / 'evidence/concurrent-a4-recovery-01'
        manifest = {'run_id': RUN_ID, 'mode': 'cec', 'config_hash_hex': HASH, 'profile_id_hex': HASH,
            'engine_genesis_sha256': HASH, 'code_commit': 'c'*40, 'dirty_tree': [],
            'validators': [{'operator_id': f'v{i:03}'} for i in range(4)]}
        run = SimpleNamespace(path=run_path, manifest=manifest, manifest_hash=HASH,
            processes=lambda: [], check_process=lambda _: False)
        generated_hash = X.S.sha(self.put(run_path/'generated-public.json', {'wallet_names': ['s00', 'r00', 's01', 'r01']}))
        manifest['immutable_files_sha256'] = {'generated-public.json': generated_hash}
        source_map = {name: X.S.sha(ROOT/name) for name in
            ('scripts/cec-a4-recovery-inputs.py', 'crates/cec-lab/tests/a4_successor_recovery_native.py')}
        freezes = {'source_sha256': source_map, 'driver_freeze_sha256': HASH,
            'network_freeze_sha256': HASH, 'profile': {'public-profile': HASH}}
        case = X.recovery_builder(freezes)
        authority = {'schema': 'cec-a4-successor-recovery-authority-v1',
            'state': 'REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN', 'source_commit': manifest['code_commit'],
            'source_sha256': source_map, 'driver_freeze': {'sha256': HASH}, 'network_freeze': {'sha256': HASH}}
        authority_hash = X.S.sha(self.put('public-structural-authority.json', authority))
        child = {'exit_code': 0, 'reaped': True, 'identity_absent': True}
        def receive(at):
            return {'observed_ns': at, 'child': dict(child), 'receipt_fetched_from_validator': True,
                'native_proof_and_receipt_verified': True, 'result': {'tx_id_hex': HASH,
                    'receipt_independently_verified': True, 'checkpoint_height_verified': 1}}
        backup = {'verified_height': 2, 'tx_id_hex': HASH, 'outcome': 'PASS', 'backup_mode': '0600',
            'backup_plaintext_exported': False, **dict.fromkeys(('fresh_wallet_directory',
                'full_history_from_trusted_genesis', 'checkpointed_payment_independently_owned',
                'owned_values_match', 'seed_recovery_guard_preserved'), True)}
        native = {'schema': 'cec-a4-successor-recovery-native-result-v1', 'status': 'PASS', 'tx_id_hex': HASH,
            'stages': {'actual_sender_pending_unknown': {'state': 'PENDING_UNKNOWN', 'tx_id_hex': HASH,
                'admission_reported': True, 'retry_exact_bytes': True}, 'publication_before_disconnect': receive(10),
                'sender_after_publication_closed': {'observed_ns': 20, 'child': dict(child)},
                'receipt_after_sender_disappearance': receive(30), 'fresh_encrypted_secret_backup_rescan': backup}}
        native_hash = X.S.sha(self.put(directory/'a4-recovery/result.json', native))
        workload_hash = X.S.sha(self.put(run_path/'evidence/a4-recovery-inputs/workload.json', case.workload()))
        support = self.base / 'synthetic-support'
        base = support / 'evidence/lab' / RUN_ID / 'baseline'
        replay = {'status': 'PASS', 'height': 2, 'validators': 4, 'commands': [],
            'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 2, 'scope': 'PUBLIC_STRUCTURAL_FIXTURE_NO_CRYPTO'}}
        for member in manifest['validators']:
            operator = member['operator_id']
            for height in (1, 2):
                for kind in ('block', 'commit'):
                    self.put(base/f'verified-history/{operator}/{kind}-{height}.json', {'public_structure_only': True})
            log = self.put(base/f'verified-history/{operator}-observer.log', replay['verified'])
            replay['commands'].append({'exit_code': 0, 'log_sha256': X.S.sha(log)})
        self.put(base/'verified-history/result.json', replay)
        core_files = {str(path.relative_to(base)): X.S.sha(path) for path in base.rglob('*') if path.is_file()}
        self.put(base/'report.json', {'status': 'PASS', 'private_key_scan': 'PASS', 'run_id': RUN_ID,
            'output': str(base), 'files_sha256': core_files})
        supervisor = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS', 'driver_exit_code': 0,
            'run_id': RUN_ID, 'manifest_sha256': HASH, 'mode': 'cec', 'kind': 'real_wallet',
            'cgroup_io_mode': 'required', 'lifecycle_task_io': self.accounting(), 'cleanup_failure_codes': [],
            'stopped': {'status': 'STOPPED', 'history_preserved': True, 'process_records': 8},
            'performance_population': False, 'measured_actions': 0, 'a4_recovery': native, 'verified_replay': replay, 'workload_sha256': workload_hash, 'freezes': freezes}
        result_hash = X.S.sha(self.put(directory/'result.json', supervisor))
        closeout_hash = X.S.sha(self.put(directory/'closeout.json', {'schema': 'cec-concurrent-closeout-v1',
            'status': 'PASS', 'supervisor_result_status': 'PASS', 'run_id': RUN_ID, 'cgroup_io_mode': 'required',
            'lifecycle_accounting_complete': True, 'resource_accounting_disposition': 'RECOVERY_LIFECYCLE_ONLY_NO_RESOURCE_MEASUREMENT',
            'recovery_native_result_sha256': native_hash,
            'result_sha256': result_hash}))
        hashes = {'run_manifest': HASH, 'supervisor_result': result_hash, 'closeout': closeout_hash,
            'driver_freeze': HASH, 'network_freeze': HASH, 'recovery_native_result': native_hash,
            'workload': workload_hash, 'recovery_authority': authority_hash}
        identity = {'schema': 'cec-a4-recovery-identity-v1', 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
            **{key: manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
            'kind': 'real_wallet', 'source_tree_dirty': False, 'source_commit': manifest['code_commit'],
            'source_sha256': source_map, 'input_sha256': hashes, 'exporter_sha256': source_map[case.SELF],
            'workload_sha256': workload_hash, 'profile': freezes['profile'], 'performance_population': False,
            'required_wallet_scan_groups': [4, 1],
            'wallet_scan_grouping': 'all4 original wallets, then independently restored wallet and keyring'}
        public = case.projection(native, replay); public['run_id'] = RUN_ID
        stopped = {key: replay[key] for key in ('status', 'validators', 'height')}
        stopped.update(schema='cec-a4-recovery-stopped-replay-v1', run_id=RUN_ID, mode='cec', verified_signed_full_replay=True)
        bundle = {'identity.json': X.encode(identity), 'recovery.json': X.encode(public), 'stopped-replay.json': X.encode(stopped),
            'companion.json': X.encode({'schema': 'cec-a4-recovery-companion-v1', 'status': 'PASS_PRIVACY_SCANS_PENDING',
                'run_id': RUN_ID, 'required_wallet_scan_groups': [4, 1], 'performance_population': False}),
            'experiment-report.md': b'PUBLIC_RECOVERY_COMPONENT_NO_NATIVE_ACCEPTANCE'}
        candidate = directory / 'candidate-summary-a4-recovery'
        self.recovery_candidate(candidate, bundle)
        lab = SimpleNamespace(new_directory=lambda path: path.mkdir(mode=0o700),
            write_new=lambda path, raw: self.put(path, raw), atomic_json=lambda path, value: self.put(path, value))
        return (support, lab, run, directory, candidate, bundle, base), (authority, authority_hash)

    def recovery_candidate(self, path, bundle):
        for name, raw in bundle.items(): self.put(path/name, raw)
        self.put(path/'files-sha256.json', {'schema': 'cec-private-a4-recovery-files-v1',
            'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
            'files_sha256': {name: X.sha(raw) for name, raw in bundle.items()}})

    def test_recovery_actual_core_combine_has_exact_five_payloads_and_separate_wallet_groups(self):
        context, authority = self.recovery_lifecycle()
        freezes = X.S.read_json(context[3]/'result.json', private=True)['freezes']
        self.assertEqual(X.S.validate_workload(X.recovery_builder(freezes).workload())['schema'],
                         'cec-concurrent-load-plan-v2')
        originals = self.files(context[4]), self.files(context[6])
        result = self.run_combine(context, execution='recovery', recovery_authority=authority)
        self.assertEqual(result['required_wallet_scan_groups'], [4, 1])
        self.assertEqual(result['wallet_derived_scan'], 'NOT_RUN_FOR_THIS_EXPORT')
        destination = Path(result['output'])
        selected = {Path(name).name for name in result['files_sha256'] if name.startswith('benchmarks/')}
        self.assertEqual(selected, X.RECOVERY_PAYLOADS | {'files-sha256.json'})
        self.assertEqual((self.files(context[4]), self.files(context[6])), originals)
        for name, expected in result['files_sha256'].items(): self.assertEqual(X.S.sha(destination/name), expected)

    def test_recovery_canary_blocks_placement_and_retains_failed_private_staging(self):
        context, authority = self.recovery_lifecycle()
        support, lab, run, directory, candidate, bundle, base = context
        altered = dict(bundle); altered['experiment-report.md'] += CANARY
        self.recovery_candidate(candidate, altered)
        with self.assertRaisesRegex((X.Failure, X.E.Failure), '^PRIVATE_EXPORT_SCAN_FAILED$'):
            self.run_combine((support, lab, run, directory, candidate, altered, base), execution='recovery', recovery_authority=authority)
        self.assertEqual(list(base.parent.iterdir()), [base])
        stages = list((run.path/'evidence').glob('recovery-export-staging-*'))
        self.assertEqual(len(stages), 1)
        self.assertEqual(X.E.helper.read_json(stages[0]/'EXPORT-FAILED.json'), {'status': 'FAIL', 'retained_privately': True})

    def test_recovery_wrong_native_type_source_and_authority_are_rejected_before_staging(self):
        context, authority = self.recovery_lifecycle()
        with self.assertRaisesRegex(X.Failure, '^RECOVERY_REVIEWED_AUTHORITY_REQUIRED$'):
            self.run_combine(context, execution='recovery')
        changed = copy.deepcopy(authority[0]); changed['source_commit'] = 'd'*40
        with self.assertRaisesRegex(X.Failure, '^RECOVERY_QUALIFIED_SOURCE_BINDING$'):
            self.run_combine(context, execution='recovery', recovery_authority=(changed, authority[1]))
        with self.assertRaises(X.S.Failure):
            X.recovery_builder({'source_sha256': {'scripts/cec-a4-recovery-inputs.py': '0'*64}})
        supervisor = X.S.read_json(context[3]/'result.json', private=True)
        supervisor['a4_recovery']['schema'] = 'cec-a4-unrelated-native-result-v1'
        native_hash = X.S.sha(self.put(context[3]/'a4-recovery/result.json', supervisor['a4_recovery']))
        result_hash = X.S.sha(self.put(context[3]/'result.json', supervisor))
        closeout = X.S.read_json(context[3]/'closeout.json', private=True); closeout['result_sha256'] = result_hash
        closeout['recovery_native_result_sha256'] = native_hash
        self.put(context[3]/'closeout.json', closeout)
        with self.assertRaisesRegex(X.Failure, '^RECOVERY_TYPED_STOPPED_CONTEXT$'):
            self.run_combine(context, execution='recovery', recovery_authority=authority)
        self.assertFalse(list((context[2].path/'evidence').glob('recovery-export-staging-*')))

    def test_recovery_cli_is_combine_only_and_selects_actual_placeholder_v2_freeze(self):
        context, authority = self.recovery_lifecycle()
        run, directory, base = context[2], context[3], context[6]
        run.lock = lambda _: contextlib.nullcontext()
        supervisor = X.S.read_json(directory/'result.json', private=True)
        supervisor['freezes']['driver_sha256'] = HASH
        supervisor['resource_contract_before'] = {'unit': 'cec-public-recovery-nonexistent.service'}
        descriptor = self.put('public-recovery-driver-freeze.json', {'public': True})
        network = self.put('public-recovery-network-freeze.json', {'public': True})
        result_hash = X.S.sha(self.put(directory/'result.json', supervisor))
        closeout = X.S.read_json(directory/'closeout.json', private=True); closeout['result_sha256'] = result_hash
        self.put(directory/'closeout.json', closeout)
        args = SimpleNamespace(action='combine', run_dir=run.path, driver_freeze=descriptor,
            network_freeze=network, name='a4-recovery-01', candidate_name='a4-recovery', base_report=base,
            execution='recovery', recovery_authority=self.base/'public-structural-authority.json', privacy_authority=None)
        def checked(received, same_run, schema):
            self.assertIs(received, args); self.assertIs(same_run, run)
            self.assertEqual(schema, 'cec-concurrent-load-plan-v2')
            raise X.Failure('PUBLIC_STOP_AT_RECOVERY_SHARED_FREEZE_VALIDATION')
        with patch.object(X.argparse.ArgumentParser, 'parse_args', return_value=args), \
             patch.object(X.S, 'load_lifecycle', return_value=None), \
             patch.object(X.S, 'load_reviewed_run', return_value=(None, run)), \
             patch.object(X.S, 'systemd_properties', return_value={}), patch.object(X.S, 'stopped_unit'), \
             patch.object(X.S, 'resolve_driver_freeze', return_value=({'binaries': {'driver': {'path': str(self.base/'PUBLIC_NEVER_EXECUTED')}}}, {}, {})), \
             patch.object(X.S, 'load_freezes', side_effect=checked) as loader:
            previous_umask = os.umask(0o077)
            try:
                self.expect('PUBLIC_STOP_AT_RECOVERY_SHARED_FREEZE_VALIDATION', X.main)
                loader.assert_called_once()
                args.action = 'prepare'; loader.reset_mock()
                self.expect('RECOVERY_COMBINE_ONLY', X.main)
                loader.assert_not_called()
            finally: os.umask(previous_umask)

    def test_readiness_actual_candidate_and_secret_export_preserve_exact_population(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                if mode == 'bft-control':
                    self.tmp.cleanup(); self.setUp()
                fixture = self.readiness_fixture(mode)
                context = self.lifecycle(fixture)
                bundle = context[5]
                identity, companion, setup = [X.H.parse(bundle[name]) for name in ('identity.json', 'companion.json', 'setup.json')]
                self.assertEqual(identity['schema'], 'cec-w05-readiness-identity-v1')
                self.assertEqual(identity['required_wallet_scan_groups'], [5])
                scanner = module('cec_readiness_wallet_groups', 'scripts/qualification/native-validation/export.py')
                roster = X.S.read_json(fixture[0].path / 'generated-public.json', private=True)['wallet_names']
                self.assertEqual(scanner.public_wallet_groups(identity, roster, X), [('all', roster)])
                self.assertIs(identity['performance_population'], False)
                self.assertEqual(companion['schema'], 'cec-w05-readiness-summary-v1')
                self.assertEqual((companion['planned'], companion['warmup'], companion['counts']['attempted']), (2, 1, 2))
                self.assertIsNone(companion['finite_completion_rates_per_second'])
                self.assertIsNone(companion['sustained_throughput'])
                self.assertEqual(len(setup['consensus_only_preparation']), 2)
                self.assertEqual(len({row['tx_id_hex'] for row in setup['consensus_only_preparation']}), 2)
                self.assertIn(b'excluded', bundle['experiment-report.md'].lower())
                result = self.run_combine(context)
                self.assertEqual(result['required_wallet_scan_groups'], [5])
                self.assertEqual(result['wallet_derived_scan'], 'NOT_RUN_FOR_THIS_EXPORT')
                destination = Path(result['output'])
                for name, digest in result['files_sha256'].items():
                    self.assertEqual(X.S.sha(destination / name), digest)
                self.assertNotIn(CANARY, b''.join(path.read_bytes() for path in destination.rglob('*') if path.is_file()))

    def test_readiness_poststop_accounting_changes_do_not_rebind_sampled_trace(self):
        fixture = self.readiness_fixture()
        run, directory, supervisor, freezes, _, _, resources = fixture
        args = (directory, RUN_ID, HASH, 'cec', 'consensus_only', supervisor['plans']['wrapper_sha256'], freezes['expected_trace_provenance'])
        before = X.S.validate_trace(*args)
        without = copy.deepcopy(resources); del without['lifecycle_task_io']
        self.put(directory / 'resources.json', without)
        self.assertEqual(X.S.validate_trace(*args), before)
        incomplete = copy.deepcopy(resources); incomplete['lifecycle_task_io']['complete'] = False
        self.put(directory / 'resources.json', incomplete)
        self.expect('RESOURCE_V3_LIFECYCLE_INCOMPLETE', X.S.validate_trace, *args)
        changed = copy.deepcopy(resources); changed['lifecycle_task_io']['direct_children'][0]['exit_code'] = 1
        self.put(directory / 'resources.json', changed)
        self.expect('ACCOUNTING_RESULT_RESOURCE_MISMATCH', self.bundle, fixture)

    def test_readiness_actual_secret_canary_blocks_public_export_and_retains_failure(self):
        context = self.lifecycle(self.readiness_fixture())
        support, lab, run, directory, candidate, bundle, base = context
        altered = dict(bundle); altered['experiment-report.md'] += CANARY
        replacement = directory / 'candidate-readiness-injected'
        X.write_candidate(replacement, altered)
        originals = (self.files(replacement), self.files(base))
        injected = (support, lab, run, directory, replacement, altered, base)
        self.expect('PRIVATE_EXPORT_SCAN_FAILED', self.run_combine, injected)
        self.assertEqual(list(base.parent.iterdir()), [base])
        stages = list((run.path / 'evidence').glob('concurrent-export-staging-*'))
        self.assertEqual(len(stages), 1)
        self.assertEqual(X.E.helper.read_json(stages[0] / 'EXPORT-FAILED.json'), {'status': 'FAIL', 'retained_privately': True})
        self.assertEqual((self.files(replacement), self.files(base)), originals)

    def test_readiness_rejects_changed_wallet_roster_and_interval(self):
        fixture = self.readiness_fixture()
        run = fixture[0]
        generated = X.S.read_json(run.path / 'generated-public.json', private=True)
        generated['wallet_names'][-1] = 'r01'
        run.manifest['immutable_files_sha256']['generated-public.json'] = X.S.sha(self.put(run.path / 'generated-public.json', generated))
        self.expect('W05_READINESS_WALLET_SCAN_ROSTER', self.bundle, fixture)
        fixture = self.readiness_fixture('bft-control')
        trace = copy.deepcopy(fixture[4]); trace['arrival_window_end_ns'] += 1
        with self.assertRaisesRegex(X.Failure, '^W05_READINESS_INTERVAL_CONTRACT$'):
            X.aggregate(trace, {}, {}, fixture[0].manifest, readiness=True)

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
