"""Focused regression checks for source-bound W07/W08 smoke gates."""
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('native_validation_smokes', HERE / 'smokes.py')
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def write_json(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(encoded(value))
    return path


def w08_join_fixture(root):
    run = root / 'run'
    evidence = run / 'evidence' / 'concurrent-test'
    driver_dir = evidence / 'driver'
    setup_path = driver_dir / 'setup/trace.json'
    reference_path = driver_dir / 'private/reference-plan.json'
    trace_path = driver_dir / 'trace.json'
    summary_path = driver_dir / 'summary.json'
    run_id, manifest_sha, node_sha = 'a' * 32, 'b' * 64, 'c' * 64
    actions = []
    for index in range(7):
        actions.append({'sample': 'warmup' if index == 0 else 'measured',
            'sender_config': str(run / f'wallet-configs/s{index:02}.json'),
            'recipient_config': str(run / f'wallet-configs/r{index:02}.json'),
            'request_file': str(evidence / f'driver/private/request-{index}.json'),
            'deadline_seconds': 120, 'depends_on': None})
    reference = {'schema': 'cec-wallet-end-to-end-plan-v1', 'run_directory': str(run),
        'run_id': run_id, 'run_manifest_sha256': manifest_sha,
        'output_directory': str(driver_dir), 'poll_interval_ms': 1000,
        'max_polls_per_action': 120, 'artifact_timeout_ms': 2000,
        'max_exact_retries': 2, 'actions': actions}
    setup = {'schema': 'cec-concurrent-load-setup-v1', 'state': 'PASS',
        'run_id': run_id, 'run_manifest_sha256': manifest_sha, 'mode': 'cec',
        'bounds': {'warmup': 1, 'measured': 6, 'setup_is_measured': False},
        'initial_empty_wallet_checks': list(range(7)), 'actions': [{'outcome': 'PASS'}]}
    write_json(reference_path, reference)
    write_json(setup_path, setup)
    ready_rows, events = [], []
    for action in range(1, 7):
        txid = f'{action:064x}'
        ready_ns = 1_000_000_000 * action
        target_ns = ready_ns + 30_000_000_000
        ready = {'schema': 'cec-w08-node-ready-action-v1', 'context_sha256': node_sha,
            'action': action, 'tx_id_hex': txid, 'ready_mono_ns': ready_ns,
            'target_mono_ns': target_ns, 'deadline_mono_ns': target_ns + 90_000_000_000}
        ready_rows.append({'kind': 'ready_observed', 'ready': ready, 'sha256': 'd' * 64})
        events.append({'schema': 'cec-w08-node-event-v1', 'context_sha256': node_sha,
            'action': action, 'tx_id_hex': txid, 'kind': 'RELEASE_REQUEST',
            'sequence': len(events), 'monotonic_ns': target_ns, 'invocation_mono_ns': None,
            'phase_attempt': None, 'peer_index': None, 'local': None, 'code': None,
            'action_phase': 'released', 'reference_sha256': None, 'slot_occupancy': 0,
            'ready_waiting': 0, 'held': 0})
        invocation = target_ns + 1
        for kind in ('PUBLISH_CALL', 'PUBLISH_RESULT'):
            events.append({'schema': 'cec-w08-node-event-v1', 'context_sha256': node_sha,
                'action': action, 'tx_id_hex': txid, 'kind': kind,
                'sequence': len(events), 'monotonic_ns': invocation + 1,
                'invocation_mono_ns': invocation, 'phase_attempt': 0,
                'peer_index': 0, 'local': False, 'code': None,
                'action_phase': 'dispatching', 'reference_sha256': None,
                'slot_occupancy': 0, 'ready_waiting': 0, 'held': 0})
    observations = ready_rows + [{'kind': 'node', 'event': event, 'sha256': 'e' * 64}
        for event in events]
    census = {'assigned_indices': 6}
    node_context = {'schema': 'cec-w08-driver-context-v1', 'node_context_sha256': node_sha,
        'slot_capacity': 3, 'hold_ns': 30_000_000_000, 'max_attempts': 3,
        'slot_occupancy_is_actual_work_stopped': False,
        'dispatch_boundary': 'ordinary request invocation, not first wire byte'}
    trace = {'schema': 'cec-concurrent-load-trace-v4', 'state': 'PASS',
        'run_id': run_id, 'run_manifest_sha256': manifest_sha, 'mode': 'cec',
        'kind': 'real_wallet', 'w08_context': node_context,
        'w08_observations': observations, 'producer_recipient_census': census}
    summary = {'w08_context': node_context, 'w08_observations': observations,
        'producer_recipient_census': census}
    write_json(trace_path, trace)
    write_json(summary_path, summary)
    driver = {'w08': {'reference_sha256': S.file_sha(reference_path),
        'setup_sha256': S.file_sha(setup_path), 'node_context_sha256': node_sha,
        'node_events_observed': len(events), 'producer_recipient_counts': census}}
    return {'context': {'run': run}, 'result': {'run_id': run_id}, 'evidence': evidence,
        'driver': driver, 'trace': trace, 'summary': summary,
        'trace_path': trace_path, 'summary_path': summary_path}


def w07_recovery_join_fixture(evidence):
    """Public fixture mirrors W07Coordinator's root-level dispatch output."""
    evidence = Path(evidence)
    driver_dir = evidence / 'driver'
    run_id, mode = 'a' * 32, 'cec'
    start, cutoff = 1_000_000_000, 151_000_000_000
    names = ('STOP_INTENT', 'PROCESS_STOPPED', 'PROCESS_STOPPED',
        'MEASUREMENT_READY', 'MEASURED_EVIDENCE_CLOSED', 'RESTART_INTENT',
        'PROCESS_RESTARTED', 'PROCESS_RESTARTED', 'RESTART_READY')
    events, generation_events = [], []
    for sequence, name in enumerate(names):
        at_ns = (100 + sequence if sequence < 3 else start if sequence == 3
                 else cutoff if sequence == 4 else cutoff + sequence - 4)
        event = {'sequence': sequence, 'event': name, 'run_id': run_id,
            'mode': mode, 'at_ns': at_ns}
        if sequence == 3:
            event.update(start_ns=start, cutoff_ns=cutoff)
        elif sequence == 4:
            event['cutoff_ns'] = cutoff
        elif sequence >= 5:
            event['excluded_from_measurement'] = True
        event_path = write_json(evidence / f'w07-fault-event-{sequence:02d}.json', event)
        events.append(event)
        generation_events.append({'event': event, 'sha256': S.file_sha(event_path)})
    fault = {'schema': 'cec-w07-fault-events-v1', 'status': 'COLLECTION_COMPLETE',
        'run_id': run_id, 'mode': mode, 'measurement_start_ns': start,
        'measurement_cutoff_ns': cutoff, 'events': events}
    write_json(evidence / 'fault-events.json', fault)
    write_json(evidence / 'w07-generations.json', {
        'schema': 'cec-w07-generations-v1', 'run_id': run_id, 'mode': mode,
        'measurement_start_ns': start, 'measurement_cutoff_ns': cutoff,
        'events': generation_events, 'generations': [{} for _ in range(10)]})
    ready_path = write_json(driver_dir / 'warmup-terminal.json',
        {'run_id': run_id, 'mode': mode})
    release = {'schema': 'cec-w07-driver-release-v1',
        'start_monotonic_ns': start, 'arrival_end_monotonic_ns': start + 30_000_000_000,
        'cutoff_monotonic_ns': cutoff}
    release_path = write_json(driver_dir / 'w07-release.json', release)
    write_json(driver_dir / 'trace.json', {'w07_release': release})
    write_json(driver_dir / 'summary.json', {'w07_release': release})
    # The producer creates this record at the evidence root, alongside generations.
    dispatch_path = write_json(evidence / 'w07-dispatch.json', {
        'schema': 'cec-w07-dispatch-v1', 'run_id': run_id, 'mode': mode,
        'ready_sha256': S.file_sha(ready_path)})
    driver = {'v3': {'w07': {
        'ready_sha256': S.file_sha(ready_path),
        'release_sha256': S.file_sha(release_path),
        'dispatch_sha256': S.file_sha(dispatch_path), 'release': release}}}
    result = {'run_id': run_id, 'mode': mode, 'w07_fault_events': fault}
    return {'evidence': evidence, 'trace': {'w07_release': release},
        'driver': driver, 'result': result}


class SmokeGateTests(unittest.TestCase):
    def test_terminal_result_retains_verified_source_map_digests(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            write_json(output / 'ATTEMPT.json', {'case': 'W07'})
            source_map = {'Cargo.lock': 'a' * 64}
            producer_digest = hashlib.sha256((json.dumps(source_map, sort_keys=True,
                indent=2) + '\n').encode()).hexdigest()
            self.assertNotEqual(producer_digest, S.sha(S.encode(source_map)))
            context = {'case': 'W07', 'run_name': 'fixture', 'output': output,
                'route': {'source_commit': '1' * 40, 'source_tree': '2' * 40,
                    'source_map_sha256': producer_digest},
                'source_snapshot': {'operational_map_sha256': producer_digest},
                'source_map': source_map, 'producer_sha256': '3' * 64,
                'producer': SimpleNamespace(ROUTE=Path('/support/ROUTE.json'),
                    ROUTE_SHA256='4' * 64),
                'descriptor': {key: None for key in
                    ('publication', 'runtime', 'network', 'driver', 'w08_node_build')},
                'workload_ref': {}, 'initializer_ref': {}}
            result = S.terminal_result(context, {'functional_status': 'NOT_RUN'})
            self.assertEqual(result['source']['source_map_sha256'], producer_digest)
            self.assertEqual(result['source']['operational_map_sha256'], producer_digest)

    @staticmethod
    def setup_record(case):
        return {'state': 'PASS', 'bounds': {'warmup': 1, 'measured': 6,
                'setup_is_measured': False},
            **({'schema': 'cec-concurrent-load-setup-v2',
                'recipient_empty_checks': ([{'phase': 'before_warmup', 'representative_index': i}
                    for i in range(7)] + [{'phase': 'after_warmup', 'representative_index': i}
                    for i in range(1, 7)])} if case == 'W07' else
               {'schema': 'cec-concurrent-load-setup-v1',
                'initial_empty_wallet_checks': list(range(7))})}

    def test_w07_contract_is_thirteen_checks_across_warmup(self):
        self.assertEqual(S.recipient_setup_contract('W07', self.setup_record('W07')),
                         {'before_warmup': 7, 'after_warmup': 6, 'total': 13})
        invalid = self.setup_record('W07')
        invalid['recipient_empty_checks'] = invalid['recipient_empty_checks'][:7]
        with self.assertRaisesRegex(S.Refused, 'W07_RECIPIENT_CHECK_CONTRACT'):
            S.recipient_setup_contract('W07', invalid)

    def test_w07_recovery_join_uses_root_dispatch_and_checks_its_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = w07_recovery_join_fixture(Path(tmp) / 'evidence')
            evidence = fixture['evidence']
            joined = S.validate_w07_recovery_join({}, fixture['result'], evidence,
                fixture['trace'], fixture['driver'])
            self.assertTrue(joined['joined'])
            dispatch_path = evidence / 'w07-dispatch.json'
            self.assertTrue(dispatch_path.is_file())
            self.assertFalse((evidence / 'driver/w07-dispatch.json').exists())
            self.assertEqual(joined['dispatch_sha256'], S.file_sha(dispatch_path))
            bad_w07 = {**fixture['driver']['v3']['w07'], 'dispatch_sha256': '0' * 64}
            bad_driver = {'v3': {'w07': bad_w07}}
            with self.assertRaisesRegex(S.Refused, '^PINNED_FILE_HASH$'):
                S.validate_w07_recovery_join({}, fixture['result'], evidence,
                    fixture['trace'], bad_driver)

    def test_w08_contract_requires_all_seven_legacy_wallet_checks(self):
        self.assertEqual(S.recipient_setup_contract('W08', self.setup_record('W08')),
                         {'legacy_initial': 7, 'phased': 0, 'total': 7})
        for bad in (2, 1):
            invalid = self.setup_record('W08')
            invalid['initial_empty_wallet_checks'] = list(range(bad))
            with self.assertRaisesRegex(S.Refused, 'W08_RECIPIENT_CHECK_CONTRACT'):
                S.recipient_setup_contract('W08', invalid)
        invalid = self.setup_record('W08')
        invalid['initial_empty_wallet_checks'].remove(4)
        with self.assertRaisesRegex(S.Refused, 'W08_RECIPIENT_CHECK_CONTRACT'):
            S.recipient_setup_contract('W08', invalid)

    def test_w08_hold_release_join_accepts_complete_joined_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = w08_join_fixture(Path(tmp))
            joined = S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                fixture['evidence'], fixture['driver'])
            self.assertTrue(joined['joined'])
            self.assertEqual(joined['ready_actions'], [1, 2, 3, 4, 5, 6])
            self.assertEqual(joined['expected_recipient_checks'], 7)

    def test_w08_hold_release_join_rejects_publication_before_hold_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = w08_join_fixture(Path(tmp))
            trace = fixture['trace']
            observations = trace['w08_observations']
            for row in observations:
                if row.get('kind') == 'node' and row['event'].get('kind') == 'PUBLISH_CALL':
                    row['event']['invocation_mono_ns'] -= 30_000_000_000
                    row['event']['monotonic_ns'] = row['event']['invocation_mono_ns'] + 1
                    break
            fixture['summary']['w08_observations'] = observations
            write_json(fixture['trace_path'], trace)
            write_json(fixture['summary_path'], fixture['summary'])
            with self.assertRaisesRegex(S.Refused, 'W08_PUBLICATION_AFTER_HOLD'):
                S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                    fixture['evidence'], fixture['driver'])

    def test_functional_gate_does_not_pass_stale_two_one_w08_check_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / 'run'
            setup = {'schema': 'cec-concurrent-load-setup-v1', 'state': 'PASS',
                'bounds': {'warmup': 1, 'measured': 6, 'setup_is_measured': False},
                'initial_empty_wallet_checks': [0, 1], 'actions': [{'outcome': 'PASS'}]}
            write_json(run / 'evidence/concurrent-test/driver/setup/trace.json', setup)
            result_path = root / 'native-result.json'
            result_path.write_bytes(b'{"status":"PASS"}\n')
            context = {'run_name': 'test', 'run': run, 'case': 'W08',
                'workload': {'actions': [{}] * 7}}
            counts = {name: 0 for name in S.ACTION_COUNTS}
            for name in ('offers_recorded', 'known_logical_submissions', 'final', 'checkpointed', 'spendable'):
                counts[name] = 6
            result = {'status': 'PASS', 'driver_exit_code': 0,
                'driver': {'counts': counts, 'all_measured_complete': True,
                           'trace_sha256': 'f' * 64},
                'verified_replay': {'status': 'PASS', 'validators': 4,
                    'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY'}}}
            functional = S.inspect_functional_evidence(context, result, result_path)
            self.assertFalse(functional['recipient_empty_checks_match_contract'])
            self.assertFalse(functional['functional_oracle_joined'])
            self.assertNotEqual(functional['functional_status'], 'PASS_NATIVE_PRE_EXPORT')

    def test_preflight_has_no_initializer_or_native_dispatch_call(self):
        module = ast.parse((HERE / 'smokes.py').read_text())
        preflight = next(node for node in module.body if isinstance(node, ast.FunctionDef)
                         and node.name == 'preflight')
        called = {node.func.id for node in ast.walk(preflight)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse({'run_private', 'initializer_command', 'check_initialized_run'} & called)

    def test_preparer_keeps_only_its_required_scoped_guard_and_marker_is_create_only(self):
        module = ast.parse((HERE / 'smokes.py').read_text())
        run_case = next(node for node in module.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'run_case')
        source = ast.get_source_segment((HERE / 'smokes.py').read_text(), run_case)
        self.assertIn("prep_argv = wrapper(context['run_name'] + '-prepare', 4, '20-23')", source)
        self.assertIn("'python3', '-I', '-B', str(R / 'scripts/cec-namespace-benchmark-prepare.py')", source)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = root / '.local'
            local.mkdir(mode=0o700)
            attempts = local / 'attempts'
            context = {'case': 'W07', 'run_name': 'fixture',
                'output': root / 'support-evidence/smoke',
                'attempt_marker': attempts / 'W07-attempt-1.json',
                'route': {'source_commit': '1' * 40, 'source_tree': '2' * 40},
                'adoption_sha256': '3' * 64,
                'descriptor': {'publication': {'path': '/support/evidence/PUBLICATION.json',
                    'sha256': '4' * 64}},
                'workload_ref': {'path': '/support/evidence/workload.json', 'sha256': '5' * 64},
                'initializer_ref': {'path': '/support/evidence/initializer.json', 'sha256': '6' * 64}}
            with patch.object(S, 'ATTEMPT_DIR', attempts), \
                 patch.object(S, 'ATTEMPT_NUMBER', 1), \
                 patch.object(S, 'ROUTE_PATH', Path('/support/evidence/ROUTE.json')), \
                 patch.object(S, 'ROUTE_SHA256', '7' * 64), \
                 patch.object(S, 'ADOPTION', Path('/support/evidence/ADOPTION.json')):
                S.consume_attempt(context)
                marker_path = attempts / 'W07-attempt-1.json'
                marker = S.read_json(marker_path)
                self.assertTrue(marker['attempt_consumed_before_initialization'])
                self.assertEqual(marker['attempt_number'], 1)
                with self.assertRaisesRegex(S.Refused, 'CREATE_ONLY_OUTPUT'):
                    S.consume_attempt(context)

    def test_attempt_budget_rejects_misnamed_or_duplicate_slot_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / '.local').mkdir(mode=0o700)
            attempts = root / '.local/attempts'
            attempts.mkdir(mode=0o700)
            marker = {'schema': 'cec-native-validation-attempt-marker-v1',
                'case': 'W07', 'attempt_number': 2,
                'attempt_consumed_before_initialization': True}
            write_json(attempts / 'W07-attempt-1.json', marker)
            with patch.object(S, 'R', root), patch.object(S, 'ATTEMPT_DIR', attempts), \
                 patch.object(S, 'ATTEMPT_NUMBER', 1):
                with self.assertRaisesRegex(S.Refused, 'ATTEMPT_MARKER_NUMBER'):
                    S.validate_attempt_budget('W07')

    def test_namespace_probe_reports_unavailable_required_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / 'unshare'
            helper.write_text('#!/bin/sh\nexit 1\n')
            helper.chmod(0o700)
            with self.assertRaisesRegex(S.Refused, 'USER_NETWORK_NAMESPACE_UNAVAILABLE'):
                S.namespace_probe(helper, hashlib.sha256(helper.read_bytes()).hexdigest())

    def test_private_runner_caps_raw_output_and_reaps_timeout_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_dir = root / '.local/logs'
            log_dir.mkdir(mode=0o700, parents=True)
            pid_file = root / 'child.pid'
            code = ('import os,time; open(' + repr(str(pid_file)) + ',"w").write(str(os.getpid())+":"+'
                    'open("/proc/self/stat").read().rsplit(")",1)[1].split()[19]); '
                    'print("started", flush=True); time.sleep(15)')
            with patch.object(S, 'R', root), patch.object(S, 'MAX_PRIVATE_LOG_BYTES', 1024):
                outcome = S.run_private('bounded', [sys.executable, '-c', code], 1, log_dir)
            self.assertTrue(outcome['timed_out'])
            self.assertFalse(outcome['output_limit_exceeded'])
            pid, ticks = map(int, pid_file.read_text().split(':'))
            self.assertTrue(S.identity_absent(pid, ticks))
            pid_file.unlink()
            code = 'import sys,time; sys.stdout.write("x"*8192); sys.stdout.flush(); time.sleep(15)'
            with patch.object(S, 'R', root), patch.object(S, 'MAX_PRIVATE_LOG_BYTES', 1024), \
                 patch.object(S, '_stop_owned_service_status', return_value={
                     'status': 'FAILED', 'failure_code': 'OWNED_SERVICE_STOP_FAILED'}):
                outcome = S.run_private('capped', [sys.executable, '-c', code], 10, log_dir)
            self.assertTrue(outcome['output_limit_exceeded'])
            self.assertFalse(outcome['timed_out'])
            self.assertEqual(outcome['owned_service_cleanup']['status'], 'FAILED')
            self.assertEqual((log_dir / 'capped.raw.log').stat().st_size, 1024)
            self.assertEqual(outcome['raw_log_sha256'], hashlib.sha256(
                (log_dir / 'capped.raw.log').read_bytes()).hexdigest())

    def test_command_pass_predicate_rejects_exit_zero_with_log_overflow(self):
        self.assertFalse(S.command_passed({'exit_code': 0, 'timed_out': False,
                                          'output_limit_exceeded': True}))
        self.assertTrue(S.command_passed({'exit_code': 0, 'timed_out': False,
                                         'output_limit_exceeded': False}))

    def test_native_command_failure_blocks_functional_pass_but_preserves_oracle(self):
        evidence = {'functional_status': 'PASS_NATIVE_PRE_EXPORT',
            'collection_status': 'PASS', 'action_counts': {'final': 6}}
        combined = S.combine_native_functional(evidence, 'FAIL')
        self.assertEqual(combined['functional_status'], 'FAIL_NATIVE_COMMAND')
        self.assertEqual(combined['functional_oracle_status'], 'PASS_NATIVE_PRE_EXPORT')
        self.assertEqual(combined['collection_status'], 'PASS')
        self.assertEqual(combined['action_counts'], {'final': 6})
        self.assertFalse(combined['native_command_pass'])
        self.assertFalse(S.native_smoke_succeeded('FAIL', combined['functional_status'], 'PASS'))
        self.assertTrue(S.native_smoke_succeeded('PASS', 'PASS_NATIVE_PRE_EXPORT', 'PASS'))

    def test_initialized_manifest_native_result_and_trace_share_exact_run_anchor(self):
        manifest = {'run_id': 'a' * 32, 'mode': 'cec'}
        manifest_hash = 'b' * 64
        result = {'run_id': manifest['run_id'], 'manifest_sha256': manifest_hash,
            'mode': 'cec', 'kind': 'real_wallet'}
        trace = {'run_id': manifest['run_id'], 'run_manifest_sha256': manifest_hash,
            'mode': 'cec', 'kind': 'real_wallet'}
        self.assertTrue(S.native_run_trace_identity_join(result, manifest, manifest_hash, trace))
        mutations = (
            ('result', {'run_id': 'c' * 32}),
            ('result', {'manifest_sha256': 'd' * 64}),
            ('result', {'mode': 'bft-control'}),
            ('result', {'kind': 'consensus_only'}),
            ('trace', {'run_id': 'e' * 32}),
            ('trace', {'run_manifest_sha256': 'f' * 64}),
            ('trace', {'mode': 'bft-control'}),
            ('trace', {'kind': 'consensus_only'}),
        )
        for target, mutation in mutations:
            with self.subTest(target=target, mutation=mutation):
                changed_result = {**result, **(mutation if target == 'result' else {})}
                changed_trace = {**trace, **(mutation if target == 'trace' else {})}
                self.assertFalse(S.native_run_trace_identity_join(
                    changed_result, manifest, manifest_hash, changed_trace))

    def test_private_runner_sigterm_reaps_child_and_stops_owned_wrapper_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_dir = root / '.local/logs'
            log_dir.mkdir(mode=0o700, parents=True)
            pid_file = root / 'child.pid'
            stopped_file = root / 'stopped-unit.txt'
            runner_code = f'''import importlib.util, pathlib, sys
spec=importlib.util.spec_from_file_location("smoke_child", {str(HERE / 'smokes.py')!r})
S=importlib.util.module_from_spec(spec); spec.loader.exec_module(S)
S.R=pathlib.Path({str(root)!r})
code="import os,time; open({str(pid_file)!r}, 'w').write(str(os.getpid())+':'+open('/proc/self/stat').read().rsplit(')',1)[1].split()[19]); print('started', flush=True); time.sleep(60)"
real_popen=S.subprocess.Popen
def fake_popen(command, *args, **kwargs):
 return real_popen([sys.executable, '-c', code], *args, **kwargs)
def fake_run(command, **kwargs):
 if command[2] == 'list-units':
  return type('R', (), {{'returncode': 0, 'stdout': b'cec-ram-test-init-1234abcd.service loaded active running test\\n'}})()
 if command[2] == 'show':
  return type('R', (), {{'returncode': 0, 'stdout': b'loaded\\n'}})()
 if command[2] == 'stop':
  pathlib.Path({str(stopped_file)!r}).write_text(command[3])
  return type('R', (), {{'returncode': 0, 'stdout': b''}})()
 raise RuntimeError('unexpected systemctl command')
S.subprocess.Popen=fake_popen
S.subprocess.run=fake_run
command=['python3','-B','scripts/cec-ram-only.py','--label','test-init','--timeout','600','--memory-gib','4','--cpus','0-3','--','true']
try:
 S.run_private('cancel', command, 60, pathlib.Path({str(log_dir)!r}))
except S.Refused as error:
 sys.exit(0 if str(error) == 'COMMAND_CANCELLED' and error.cleanup['service']['status'] == 'STOPPED' else 3)
sys.exit(4)
'''
            runner = subprocess.Popen([sys.executable, '-I', '-c', runner_code],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            deadline = time.monotonic() + 5
            while not pid_file.exists() and runner.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pid_file.exists(), 'runner child did not start')
            child_pid, child_ticks = map(int, pid_file.read_text().split(':'))
            os.kill(runner.pid, signal.SIGTERM)
            _, stderr = runner.communicate(timeout=10)
            self.assertEqual(runner.returncode, 0, stderr.decode('utf-8', 'replace'))
            self.assertTrue(S.identity_absent(child_pid, child_ticks))
            self.assertEqual(stopped_file.read_text(), 'cec-ram-test-init-1234abcd.service')
            command = ['python3', '-B', 'scripts/cec-ram-only.py', '--label', 'test-init',
                       '--timeout', '600', '--memory-gib', '4', '--cpus', '0-3', '--', 'true']
            listed = SimpleNamespace(returncode=0,
                stdout=b'cec-ram-test-init-1234abcd.service loaded active running test\n')
            state = SimpleNamespace(returncode=0, stdout=b'loaded\n')
            stopped = SimpleNamespace(returncode=0, stdout=b'')
            with patch.object(S.subprocess, 'run', side_effect=[listed, state, stopped]) as run:
                result = S._stop_owned_service(command)
            self.assertEqual(result, {'status': 'STOPPED', 'unit': 'cec-ram-test-init-1234abcd.service'})
            self.assertEqual(run.call_args_list[-1].args[0], ['systemctl', '--user', 'stop',
                'cec-ram-test-init-1234abcd.service'])

    def test_empty_owned_identity_census_never_proves_physical_cleanup(self):
        result = {'cleanup_failure_codes': [], 'namespace_lease_released': True,
            'namespace_census': {'identities': []},
            'resource_contract_before': {'swap': S.ZERO}, 'swap_after': S.ZERO}
        with patch.object(S, 'service_readback', return_value={'available': True,
                'main_pid_zero': True, 'load_state': 'not-found'}):
            closed = S.closeout(result, 'unused.service')
        self.assertEqual(closed['status'], 'FAIL_OR_INCOMPLETE')
        self.assertFalse(closed['owned_identities_absent'])


if __name__ == '__main__':
    unittest.main()
