"""Focused regression checks for source-bound W07/W08 smoke gates."""
import ast
import copy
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
    reference_path = evidence / 'private/reference-plan.json'
    trace_path = driver_dir / 'trace.json'
    summary_path = driver_dir / 'summary.json'
    run_id, manifest_sha, node_sha = 'a' * 32, 'b' * 64, 'c' * 64
    actions = []
    for index in range(7):
        actions.append({'sample': 'warmup' if index == 0 else 'measured',
            'sender_config': str(run / f'wallet-configs/s{index:02}.json'),
            'recipient_config': str(run / f'wallet-configs/r{index:02}.json'),
            'request_file': str(evidence / f'private/request-{index}.json'),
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


def w07_closeout_fixture(root, recovery=None):
    """Public serialized evidence; no native/crypto/privacy execution is claimed."""
    root = Path(root)
    support = root / 'cec-support'
    run = root / '.local/runs/nv-w07-fixture'
    evidence = run / 'evidence/concurrent-nv-w07-fixture'
    if recovery is None:
        recovery = w07_recovery_join_fixture(evidence)
    else:
        evidence = recovery['evidence']
        run = evidence.parent.parent
    name = run.name
    output = support / 'evidence/fixture'
    output.mkdir(parents=True, exist_ok=True)
    route_path = write_json(output / 'ROUTE.json', {'public_fixture': True})
    route = {'source_commit': '1' * 40, 'source_tree': '2' * 40, 'source_map_sha256': '3' * 64,
        'source_sha256': {'crates/cec-wallet/src/privacy_scan_tests.rs': 'a' * 64,
                          'scripts/cec-dev.py': 'b' * 64,
                          'scripts/qualification/native-validation/export.py': S.file_sha(HERE / 'export.py'),
                          'scripts/qualification/native-validation/physical.py': S.file_sha(HERE / 'physical.py')}}
    route_ref = S.ref(route_path)
    images = {role: {'sha256': '4' * 64} for role in
              ('node', 'wallet', 'generator', 'engine', 'helper', 'engine_guard', 'driver')}
    network = write_json(output / 'network-build-freeze.json', {'binaries': images})
    driver_descriptor = write_json(output / 'concurrent-driver-freeze.json', {'public_fixture': True})
    runtime = write_json(output / 'runtime-build-freeze.json', {'public_fixture': True})
    publication = write_json(output / 'PUBLICATION.json', {'descriptors': {
        'network-build-freeze.json': S.ref(network),
        'concurrent-driver-freeze.json': S.ref(driver_descriptor),
        'runtime-build-freeze.json': S.ref(runtime)}})
    generated = write_json(run / 'generated-public.json', {'network_id_hex': '5' * 64,
        'mode': 'cec', 'config_hash_hex': '6' * 64, 'profile_id_hex': '7' * 64,
        'wallet_names': [f'{role}{index:02}' for role in ('s', 'r') for index in range(7)]})
    run_id = recovery['result']['run_id']
    manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': run_id, 'mode': 'cec',
        'canonical_path': str(run), 'code_commit': route['source_commit'],
        'validators': [{'operator_id': f'v{i:03}'} for i in range(4)],
        'network_id_hex': '5' * 64, 'config_hash_hex': '6' * 64, 'profile_id_hex': '7' * 64,
        'immutable_files_sha256': {'generated-public.json': S.file_sha(generated)}, 'binaries': images}
    manifest_path = write_json(run / 'manifest.json', manifest)
    manifest_sha = S.file_sha(manifest_path)
    trace_path = evidence / 'driver/trace.json'
    trace = S.read_json(trace_path)
    trace.update(run_id=run_id, run_manifest_sha256=manifest_sha, mode='cec', kind='real_wallet')
    write_json(trace_path, trace)
    setup = SmokeGateTests.setup_record('W07')
    setup['actions'] = [{'outcome': 'PASS'}]
    write_json(evidence / 'driver/setup/trace.json', setup)
    counts = {key: 6 for key in S.ACTION_COUNTS}
    counts.update({key: 0 for key in ('known_retry_attempts', 'invalid_evidence', 'locally_rejected',
                                    'timed_out', 'stalled_poll_limit', 'known_unresolved_submitted')})
    driver = recovery['driver']
    driver.update(counts=counts, all_measured_complete=True, trace_sha256=S.file_sha(trace_path))
    native = {**recovery['result'], 'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS',
        'manifest_sha256': manifest_sha, 'driver': driver, 'driver_exit_code': 0,
        'kind': 'real_wallet', 'lifecycle_task_io': {'complete': True}, 'cleanup_failure_codes': [],
        'cgroup_io_mode': 'unavailable', 'verified_replay': {'status': 'PASS', 'validators': 4,
            'height': 18, 'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 18}}}
    native_path = write_json(evidence / 'result.json', native)
    workload = S.read_json(S.W07_WORKLOAD, S.EXPECTED_INPUTS['W07']['workload'][1])
    context = {'case': 'W07', 'run': run, 'run_name': name, 'workload': workload}
    functional = {'schema': 'cec-current-source-native-smoke-result-v1', 'case': 'W07',
        'stage_status': {'initializer': 'PASS', 'preparation': 'PASS', 'native': 'PASS'},
        'functional_status': 'PASS_NATIVE_PRE_EXPORT', 'collection_status': 'PASS',
        'run_id': run_id, 'run_name': name, 'private_run': str(run), 'manifest_sha256': manifest_sha,
        'source': {'commit': route['source_commit'], 'tree': route['source_tree'], 'route': route_ref,
            'source_map_sha256': route['source_map_sha256'], 'operational_map_sha256': route['source_map_sha256']},
        'descriptors': {'publication': S.ref(publication), 'network': S.ref(network),
            'driver': S.ref(driver_descriptor), 'runtime': S.ref(runtime)},
        'functional': S.combine_native_functional(S.inspect_functional_evidence(
            context, native, native_path, manifest, manifest_sha), 'PASS')}
    functional_path = write_json(output / 'RESULT.json', functional)
    stopped = {'schema': 'cec-concurrent-closeout-v1', 'status': 'PASS',
        'supervisor_result_status': 'PASS', 'run_id': run_id, 'result_sha256': S.file_sha(native_path),
        'lifecycle_accounting_complete': True, 'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING',
        'cgroup_io_mode': 'unavailable'}
    write_json(evidence / 'closeout.json', stopped)
    privacy = {'schema': 'cec-native-validation-wallet-privacy-export-v1', 'status': 'PASS',
        'run_id': run_id, 'run_manifest_sha256': manifest_sha, 'mode': 'cec', **route,
        'route_sha256': route_ref['sha256'], 'driver_freeze_sha256': S.file_sha(driver_descriptor),
        'network_freeze_sha256': S.file_sha(network),
        'nonwallet_scan': {'status': 'PASS', 'private_key_scan': 'PASS',
            'wallet_derived_scan_at_combine': 'NOT_RUN_FOR_THIS_EXPORT'},
        'wallet_histories_unchanged': True, 'private_values_exported': False,
        'signed_replay': {'status': 'PASS', 'validators': 4, 'height': 18,
            'verification': 'VERIFIED_SIGNED_FULL_REPLAY'},
        'wallet_derived_scan': {'status': 'PASS', 'required_group_sizes': [14],
            'groups': [{'group': 'all', 'wallet_count': 14, 'status': 'PASS', 'exit_code': 0,
                'timed_out_or_interrupted': False, 'output_limit_exceeded': False,
                'scanner_result': {'wallet_histories_unchanged': True}}]}}
    image_path = root / '.local/native-validation-wallet-scanners/fixture/scanner'
    image_path.parent.mkdir(parents=True)
    image_path.write_bytes(b'public fixture, never executed')
    entry = 'privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan'
    scanner = {**route, 'schema': 'cec-native-validation-wallet-scanner-freeze-v1',
        'status': 'QUALIFIED_PUBLIC_WALLET_TEST_IMAGE_ACTUAL_SCAN_NOT_RUN', 'route': route_ref,
        'source_sha256': {name: route['source_sha256'][name] for name in
                         ('crates/cec-wallet/src/privacy_scan_tests.rs', 'scripts/cec-dev.py')},
        'image': {**S.ref(image_path), 'bytes': image_path.stat().st_size},
        'cargo': {'fresh': True}, 'qualification_graph': {
            'schema': 'cec-w07-w08-combined-qualification-v1', 'stage_count': 19,
            'scanner_is_graph_stage': False},
        'test_evidence': {'scanner_entry': entry, 'scanner_entry_state': 'IGNORED_NOT_RUN',
            'runner': {'path': str(root / 'scripts/cec-dev.py'), 'sha256': 'b' * 64,
                'entrypoint': 'bounded_command', 'record_schema': 'cec-dev-bounded-command-record-v1'},
            'result': 'PASS', 'exit_code': 0, 'timed_out_or_interrupted': False,
            'output_limit_exceeded': False,
            'public_test_result': {'passed': 174, 'failed': 0, 'ignored': 13}}}
    scanner_path = write_json(output / 'wallet-scanner.json', scanner)
    privacy['wallet_scanner'] = {
        'descriptor': {**S.ref(scanner_path), 'bytes': scanner_path.stat().st_size},
        'descriptor_sha256': S.file_sha(scanner_path), 'image_sha256': S.file_sha(image_path),
        'cargo_fresh': True, 'scan_entry': entry, 'bounded_runner_source_sha256': 'b' * 64}
    privacy.update(dict.fromkeys(('core_report_sha256', 'candidate_manifest_sha256',
        'candidate_identity_sha256', 'combined_export_report_sha256'), 'c' * 64))
    export_dir = support / 'evidence/lab' / run_id / 'combined-fixture'
    export_report = write_json(export_dir / 'report.json', {'schema': 'public-export-fixture'})
    privacy['combined_export_report_sha256'] = S.file_sha(export_report)
    history = {'verified-history/result.json': 'd' * 64}
    for row in manifest['validators']:
        operator = row['operator_id']
        history[f'verified-history/{operator}-observer.log'] = 'd' * 64
        for height in range(1, 19):
            for kind in ('block', 'commit'):
                history[f'verified-history/{operator}/{kind}-{height}.json'] = 'd' * 64
    privacy['signed_replay'].update(verified_history_file_count=len(history),
        verified_history_files_sha256=history, verified_history_map_sha256=S.sha(
            (json.dumps(history, sort_keys=True, indent=2) + '\n').encode()))
    group = privacy['wallet_derived_scan']['groups'][0]
    group.update(dict.fromkeys(('plan_sha256', 'result_sha256',
        'command_record_sha256', 'command_log_sha256'), 'e' * 64))
    group.update(result_bytes=1200, command_log_bytes=300)
    group['scanner_result'].update(scanned_files=len(history) + 10, scanned_bytes=40000,
        matched=False, history_kind='native_signed_history', verified_height=18)
    scanner_result = {'schema': 'cec-wallet-privacy-scan-result-v1', 'status': 'PASS',
        'run_id': run_id, 'export_report_sha256': privacy['combined_export_report_sha256'],
        **group['scanner_result'], 'failed_public_file_index': None, 'unique_matchers': 70,
        'coverage_counts': {'wallet_zip32_seed': 14, 'native_spending_key': 14,
            'native_full_viewing_key': 14, 'native_incoming_viewing_key': 28}}
    result_path = write_json(output / 'all.json', scanner_result)
    group.update(result_sha256=S.file_sha(result_path), result_bytes=result_path.stat().st_size)
    log_path = output / 'wallet-scan-command-all.log'
    log_path.write_bytes(b'public fixture scanner PASS\n')
    command_path = write_json(output / 'wallet-scan-command-all.json', {
        'command': [str(image_path), '--ignored', '--exact', entry, '--test-threads=1'],
        'cwd': str(root), 'timeout_seconds': 600, 'result': 'PASS', 'exit_code': 0,
        'timed_out_or_interrupted': False, 'output_limit_exceeded': False,
        'output_limit_bytes': 64 * 1024**2, 'log': str(log_path)})
    group.update(command_record_sha256=S.file_sha(command_path),
        command_log_sha256=S.file_sha(log_path), command_log_bytes=log_path.stat().st_size)
    plan_path = write_json(evidence / 'privacy-scan-fixture/all-plan.json', {
        'schema': 'cec-wallet-privacy-scan-plan-v1', 'run_directory': str(run),
        'run_manifest_sha256': manifest_sha, 'export_directory': str(export_dir),
        'export_report_sha256': privacy['combined_export_report_sha256'],
        'history': {'kind': 'signed', 'height': 18,
            'directory': str(export_dir / 'verified-history/v000')},
        'output_file': str(result_path),
        'wallets': [{'wallet_directory': str(run / 'wallets' / name),
            'keyring_directory': str(run / 'keyrings' / name)}
            for name in S.read_json(generated)['wallet_names']]})
    group.update(plan={**S.ref(plan_path), 'bytes': plan_path.stat().st_size},
        plan_sha256=S.file_sha(plan_path))
    privacy_path = write_json(output / 'wallet-privacy-export.json', privacy)
    checks = ('full_launch_terminal_census_join current_identities_absent original_census_closed '
        'cleanup_rows_complete waited_children_terminal wait4_census_complete remaining_direct_children_empty '
        'no_unexpected_adopted_children native_daemons_zero_exit_joined barrier_peer_zero_exit_joined '
        'forwarders_closed namespace_fds_closed namespace_lease_released native_stopped_history_preserved '
        'daemon_handles_terminal all_three_services_closed exact_cgroup_absent zero_swap_before_after').split()
    physical_path = write_json(output / 'PHYSICAL-CLEANUP.json', {
        'schema': 'cec-native-validation-physical-cleanup-v1', 'case': 'W07', 'status': 'PASS',
        'source_commit': route['source_commit'], 'run_name': name, 'runner_result': S.ref(functional_path),
        'native_result': S.ref(native_path), 'signing_history_preserved': True,
        'readback_source': {'path': str(root / 'scripts/qualification/native-validation/physical.py'),
            'sha256': route['source_sha256']['scripts/qualification/native-validation/physical.py']},
        'lifecycle_accounting_complete': True, 'checks': dict.fromkeys(checks, True)})
    closeout = {'schema': 'cec-native-validation-smoke-closeout-v1', 'case': 'W07', 'state': 'PASS',
        'source_commit': route['source_commit'], 'source_tree': route['source_tree'],
        'route': route_ref, 'publication': S.ref(publication), 'run_id': run_id, 'run_name': name,
        **dict.fromkeys(('functional_status', 'collection_status', 'replay_status',
                         'export_status', 'physical_cleanup_status'), 'PASS'),
        'evidence': {'functional': S.ref(functional_path), 'collection': S.ref(native_path),
            'replay': S.ref(native_path), 'export': S.ref(privacy_path), 'physical_cleanup': S.ref(physical_path)}}
    closeout_path = write_json(output / 'CLOSEOUT.json', closeout)
    return {'root': root, 'support': support, 'run': run, 'evidence': evidence, 'route': route,
        'route_path': route_path, 'route_sha256': route_ref['sha256'], 'publication': S.ref(publication),
        'closeout': closeout, 'closeout_path': closeout_path, 'native': native,
        'functional': functional, 'privacy': privacy, 'context': context}


class SmokeGateTests(unittest.TestCase):
    def test_cases_select_separate_hash_pinned_initializer_sources(self):
        w07, _, w07_ref, _ = S.validate_input_case('W07')
        w08, workload, w08_ref, _ = S.validate_input_case('W08')
        self.assertEqual(w07['local']['collector_workers'], 1)
        self.assertEqual(w08['local']['collector_workers'], 3)
        self.assertNotEqual(w07_ref['path'], w08_ref['path'])
        self.assertEqual(w07_ref['sha256'],
            '3c61505cdfe2d152fb1e435a8f60c9ae5cf9f5d3d9e0cda264eb697536616ccd')
        self.assertEqual(Path(w08_ref['path']).read_bytes(), S.W08_INIT.read_bytes())
        self.assertEqual(Path(w08_ref['path']).stat().st_mode & 0o777, 0o400)
        ordinary = copy.deepcopy(w08)
        ordinary['local']['collector_workers'] = 1
        self.assertEqual(ordinary, w07)
        self.assertEqual(workload['release_policy']['slot_capacity'], 3)
        self.assertEqual(workload['release_policy']['hold_ms'], 30000)
        self.assertEqual(workload['release_policy']['action_cutoff_seconds'], 120)
        images = {role: {'path': '/public/' + role} for role in
                  ('generator', 'node', 'wallet', 'engine', 'helper')}
        context = {'descriptor': {'network_descriptor': {'binaries': images}},
            'run_name': 'public-w08', 'run': Path('/public/run'),
            'initializer_ref': w08_ref, 'guard_candidate': {'path': '/public/guard.json'}}
        argv = S.initializer_command(context, Path('/public/receipt.json'))
        self.assertEqual(argv[argv.index('--input') + 1], w08_ref['path'])

    def test_smoke_input_contract_rejects_wrong_collector_count(self):
        real_reader = S.read_json
        for case, wrong in (('W07', 3), ('W08', 1), ('W08', True)):
            selected = S.EXPECTED_INPUTS[case]['initializer'][0]
            def wrong_initializer(path, *args, **kwargs):
                value = real_reader(path, *args, **kwargs)
                if path == selected:
                    value['local']['collector_workers'] = wrong
                return value
            # The real public byte/source joins run first; this isolates the
            # independent fixed resource contract after its pinned reader.
            with self.subTest(case=case, wrong=wrong), \
                 patch.object(S, 'read_json', side_effect=wrong_initializer), \
                 self.assertRaisesRegex(S.Refused, '^CEC_INITIALIZER_COLLECTOR_WORKERS$'):
                S.validate_input_case(case)

    def check_closeout(self, fixture):
        with patch.multiple(S, R=fixture['root'], S=fixture['support'],
                ROUTE_PATH=fixture['route_path'], ROUTE_SHA256=fixture['route_sha256'],
                W07_CLOSEOUT=fixture['closeout_path'],
                W07_CLOSEOUT_SHA256=S.file_sha(fixture['closeout_path'])):
            return S.validate_w07_closeout(fixture['route'], fixture['publication'])

    def test_w07_closeout_reads_complete_semantic_evidence_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = w07_closeout_fixture(Path(tmp))
            self.assertEqual(self.check_closeout(fixture)['state'], 'PASS')

    def test_functional_reader_retains_specific_missing_dispatch_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = w07_closeout_fixture(Path(tmp))
            (fixture['evidence'] / 'w07-dispatch.json').unlink()
            manifest_path = fixture['run'] / 'manifest.json'
            result = S.inspect_functional_evidence(fixture['context'], fixture['native'],
                fixture['evidence'] / 'result.json', S.read_json(manifest_path), S.file_sha(manifest_path))
            self.assertEqual(result['w07'], {'joined': False, 'failure_code': 'PINNED_FILE_MISSING'})
            self.assertNotEqual(result['functional_status'], 'PASS_NATIVE_PRE_EXPORT')

    def test_w07_closeout_rejects_hash_valid_but_failed_or_unrelated_results(self):
        cases = (('functional', 'functional_status', 'NOT_ESTABLISHED'),
                 ('functional', 'case', 'W08'),
                 ('export', 'status', 'FAIL'),
                 ('export', 'run_id', 'b' * 32),
                 ('export', 'source_commit', '9' * 40),
                 ('physical_cleanup', 'status', 'FAIL'),
                 ('physical_cleanup', 'readback_source', {'path': '/unrelated/physical.py', 'sha256': '0' * 64}),
                 ('physical_cleanup', 'source_commit', '9' * 40))
        for name, field, value in cases:
            with self.subTest(name=name, field=field), tempfile.TemporaryDirectory() as tmp:
                fixture = w07_closeout_fixture(Path(tmp))
                closeout = fixture['closeout']
                path = Path(closeout['evidence'][name]['path'])
                document = S.read_json(path)
                document[field] = value
                write_json(path, document)
                closeout['evidence'][name] = S.ref(path)
                write_json(fixture['closeout_path'], closeout)
                with self.assertRaises(S.Refused):
                    self.check_closeout(fixture)

    def test_w07_closeout_rejects_missing_stopped_check_and_changed_source_or_artifact(self):
        for case in ('stopped', 'source', 'artifact', 'replay-ref', 'aliased-refs', 'privacy-group'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                fixture = w07_closeout_fixture(Path(tmp))
                closeout = fixture['closeout']
                if case == 'stopped':
                    (fixture['evidence'] / 'closeout.json').unlink()
                elif case == 'source':
                    fixture['route']['source_map_sha256'] = '0' * 64
                elif case == 'artifact':
                    network_path = Path(fixture['functional']['descriptors']['network']['path'])
                    write_json(network_path, {'binaries': {}})
                elif case == 'replay-ref':
                    closeout['evidence']['replay'] = closeout['evidence']['functional']
                elif case == 'aliased-refs':
                    closeout['evidence'] = dict.fromkeys(closeout['evidence'], closeout['evidence']['functional'])
                else:
                    path = Path(closeout['evidence']['export']['path'])
                    privacy = S.read_json(path)
                    privacy['wallet_derived_scan']['groups'] = []
                    write_json(path, privacy)
                    closeout['evidence']['export'] = S.ref(path)
                write_json(fixture['closeout_path'], closeout)
                with self.assertRaises(S.Refused):
                    self.check_closeout(fixture)

    def test_w07_closeout_rechecks_failed_collection_and_replay_despite_pass_attestation(self):
        for case in ('collection', 'replay'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                fixture = w07_closeout_fixture(Path(tmp))
                refs = fixture['closeout']['evidence']
                native_path = Path(refs['collection']['path'])
                native = S.read_json(native_path)
                if case == 'collection':
                    native['status'] = 'FAIL'
                else:
                    native['verified_replay']['status'] = 'FAIL'
                write_json(native_path, native)
                refs['collection'] = refs['replay'] = S.ref(native_path)
                functional_path = Path(refs['functional']['path'])
                functional = S.read_json(functional_path)
                functional['functional']['native_result'] = S.ref(native_path)
                write_json(functional_path, functional)
                refs['functional'] = S.ref(functional_path)
                write_json(fixture['closeout_path'], fixture['closeout'])
                code = ('W07_CLOSEOUT_COLLECTION_RESULT' if case == 'collection'
                        else 'W07_CLOSEOUT_FUNCTIONAL_RECHECK')
                with self.assertRaisesRegex(S.Refused, '^' + code + '$'):
                    self.check_closeout(fixture)

    def test_w07_closeout_requires_scanner_provenance_and_complete_results(self):
        for case in ('missing-scanner', 'wrong-runner-source', 'changed-image', 'missing-group-hash',
                     'no-scanned-bytes', 'positive-match', 'wrong-height', 'changed-history-map',
                     'wrong-key-coverage', 'failed-command', 'changed-log', 'wrong-plan-wallets'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                fixture = w07_closeout_fixture(Path(tmp))
                privacy = fixture['privacy']
                scanner = privacy['wallet_scanner']
                group = privacy['wallet_derived_scan']['groups'][0]
                if case == 'missing-scanner':
                    del privacy['wallet_scanner']
                elif case == 'wrong-runner-source':
                    scanner['bounded_runner_source_sha256'] = '0' * 64
                elif case == 'changed-image':
                    descriptor = S.read_json(Path(scanner['descriptor']['path']))
                    Path(descriptor['image']['path']).write_bytes(b'changed image')
                elif case == 'missing-group-hash':
                    del group['result_sha256']
                elif case == 'no-scanned-bytes':
                    group['scanner_result']['scanned_bytes'] = 0
                elif case == 'positive-match':
                    group['scanner_result']['matched'] = True
                elif case == 'wrong-height':
                    group['scanner_result']['verified_height'] = 17
                elif case == 'wrong-key-coverage':
                    path = Path(fixture['closeout']['evidence']['export']['path']).parent / 'all.json'
                    result = S.read_json(path)
                    result['coverage_counts']['native_spending_key'] = 13
                    write_json(path, result)
                    group.update(result_sha256=S.file_sha(path), result_bytes=path.stat().st_size)
                elif case == 'failed-command':
                    path = Path(fixture['closeout']['evidence']['export']['path']).parent / 'wallet-scan-command-all.json'
                    command = S.read_json(path)
                    command['result'] = 'FAIL'
                    write_json(path, command)
                    group['command_record_sha256'] = S.file_sha(path)
                elif case == 'changed-log':
                    path = Path(fixture['closeout']['evidence']['export']['path']).parent / 'wallet-scan-command-all.log'
                    path.write_bytes(b'changed fixture log')
                elif case == 'wrong-plan-wallets':
                    path = Path(group['plan']['path'])
                    plan = S.read_json(path)
                    plan['wallets'][0] = plan['wallets'][1]
                    write_json(path, plan)
                    group.update(plan={**S.ref(path), 'bytes': path.stat().st_size},
                        plan_sha256=S.file_sha(path))
                else:
                    privacy['signed_replay']['verified_history_files_sha256'][
                        'verified-history/result.json'] = '0' * 64
                path = Path(fixture['closeout']['evidence']['export']['path'])
                write_json(path, privacy)
                fixture['closeout']['evidence']['export'] = S.ref(path)
                write_json(fixture['closeout_path'], fixture['closeout'])
                with self.assertRaises(S.Refused):
                    self.check_closeout(fixture)

    def test_missing_truncated_and_unreadable_evidence_preserve_safe_failure_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'public.json'
            for reader in (S.read_json, S.file_sha):
                with self.assertRaisesRegex(S.Refused, '^PINNED_FILE_MISSING$'):
                    reader(path)
            path.write_bytes(b'{"schema":')
            with self.assertRaisesRegex(S.Refused, '^PINNED_JSON_INVALID$'):
                S.read_json(path)
            with patch.object(S.os, 'open', side_effect=PermissionError('private detail')):
                with self.assertRaisesRegex(S.Refused, '^PINNED_FILE_OPEN_FAILED$'):
                    S.read_json(path)
            with self.assertRaisesRegex(S.Refused, '^PINNED_FILE_HASH$'):
                S.read_json(path, '0' * 64)
            path.write_bytes(b'{"schema":1,"schema":2}')
            with self.assertRaisesRegex(S.Refused, '^DUPLICATE_JSON_KEY$'):
                S.read_json(path)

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

    def test_w08_hold_release_uses_canonical_preparation_paths_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = w08_join_fixture(Path(tmp))
            evidence = fixture['evidence']
            reference = evidence / 'private/reference-plan.json'
            legacy = evidence / 'driver/private/reference-plan.json'
            original = reference.read_bytes()
            write_json(legacy, {'decoy': True})
            joined = S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                evidence, fixture['driver'])
            self.assertTrue(joined['joined'])
            self.assertEqual(joined['reference_sha256'], S.file_sha(reference))
            reference.unlink()
            with self.assertRaisesRegex(S.Refused, '^PINNED_FILE_MISSING$'):
                S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                    evidence, fixture['driver'])
            reference.write_bytes(original)
            changed = json.loads(original)
            changed['actions'][1]['request_file'] = str(evidence / 'driver/private/request-1.json')
            write_json(reference, changed)
            fixture['driver']['w08']['reference_sha256'] = S.file_sha(reference)
            with self.assertRaisesRegex(S.Refused, '^W08_INDEPENDENT_WALLET_REFERENCE$'):
                S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                    evidence, fixture['driver'])
            reference.write_bytes(original)
            with self.assertRaisesRegex(S.Refused, '^W08_TRACE_SUMMARY_REFERENCE_JOIN$'):
                S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                    evidence, fixture['driver'])

    def test_w08_hold_release_join_rejects_out_of_order_or_duplicate_release(self):
        for case in ('inverted', 'duplicate'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                fixture = w08_join_fixture(Path(tmp))
                observations = fixture['trace']['w08_observations']
                if case == 'inverted':
                    for row in observations[:2]:
                        ready = row['ready']
                        ready['ready_mono_ns'] = (3 - ready['action']) * 1_000_000_000
                        ready['target_mono_ns'] = ready['ready_mono_ns'] + 30_000_000_000
                        ready['deadline_mono_ns'] = ready['target_mono_ns'] + 90_000_000_000
                    groups = [observations[6 + index * 3:9 + index * 3] for index in range(6)]
                    groups[0], groups[1] = groups[1], groups[0]
                    observations[6:] = [row for group in groups for row in group]
                    for index, row in enumerate(observations[6:]):
                        event = row['event']
                        event['sequence'] = index
                        target = observations[event['action'] - 1]['ready']['target_mono_ns']
                        event['monotonic_ns'] = target if event['kind'] == 'RELEASE_REQUEST' else target + 2
                        if event['kind'] != 'RELEASE_REQUEST':
                            event['invocation_mono_ns'] = target + 1
                else:
                    repeated = copy.deepcopy(observations[6])
                    repeated['event']['sequence'] = len(observations)
                    observations.append(repeated)
                fixture['summary']['w08_observations'] = observations
                fixture['driver']['w08']['node_events_observed'] = len(observations) - 6
                write_json(fixture['trace_path'], fixture['trace'])
                write_json(fixture['summary_path'], fixture['summary'])
                with self.assertRaisesRegex(S.Refused, '^W08_RELEASE_ACTION_ORDER$'):
                    S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                        fixture['evidence'], fixture['driver'])

    def test_w08_warmup_publications_keep_identity_and_pairing_without_measured_hold(self):
        for invalid, code in ((None, None), ('unknown', 'W08_PUBLICATION_ACTION'),
                ('boolean', 'W08_PUBLICATION_ACTION'), ('txid', 'W08_PUBLICATION_CONTEXT'),
                ('pair', 'W08_PUBLICATION_RESULT_JOIN'),
                ('missing', 'W08_PUBLICATION_CALL_RESULT_SET')):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                fixture = w08_join_fixture(Path(tmp))
                setup_path = fixture['evidence'] / 'driver/setup/trace.json'
                setup = json.loads(setup_path.read_bytes())
                setup['actions'][0]['tx_id_hex'] = 'f' * 64
                write_json(setup_path, setup)
                fixture['driver']['w08']['setup_sha256'] = S.file_sha(setup_path)
                observations = fixture['trace']['w08_observations']
                warmup = copy.deepcopy(observations[7:9])
                for row in warmup:
                    row['event'].update(action=0, tx_id_hex='f' * 64,
                        invocation_mono_ns=1, monotonic_ns=2)
                if invalid == 'unknown': warmup[0]['event']['action'] = 7
                elif invalid == 'boolean': warmup[0]['event']['action'] = False
                elif invalid == 'txid': warmup[0]['event']['tx_id_hex'] = 'e' * 64
                elif invalid == 'pair': warmup[1]['event']['phase_attempt'] = 1
                elif invalid == 'missing': warmup.pop()
                observations[6:6] = warmup
                for sequence, row in enumerate(observations[6:]):
                    row['event']['sequence'] = sequence
                fixture['summary']['w08_observations'] = observations
                fixture['driver']['w08']['node_events_observed'] = len(observations) - 6
                write_json(fixture['trace_path'], fixture['trace'])
                write_json(fixture['summary_path'], fixture['summary'])
                args = (fixture['context'], fixture['result'], fixture['evidence'], fixture['driver'])
                if code is None:
                    joined = S.validate_w08_hold_release_join(*args)
                    self.assertEqual(joined['publication_actions'], [1, 2, 3, 4, 5, 6])
                else:
                    with self.assertRaisesRegex(S.Refused, '^' + code + '$'):
                        S.validate_w08_hold_release_join(*args)

    def test_w08_publication_must_follow_its_actual_release_not_only_hold_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = w08_join_fixture(Path(tmp))
            observations = fixture['trace']['w08_observations']
            observations[6]['event']['monotonic_ns'] += 10
            write_json(fixture['trace_path'], fixture['trace'])
            write_json(fixture['summary_path'], fixture['summary'])
            with self.assertRaisesRegex(S.Refused, '^W08_PUBLICATION_AFTER_RELEASE$'):
                S.validate_w08_hold_release_join(fixture['context'], fixture['result'],
                    fixture['evidence'], fixture['driver'])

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
            with patch.object(S, 'R', root), patch.object(S, 'ATTEMPT_DIR', attempts), \
                 patch.object(S, 'ATTEMPT_NUMBER', 1), \
                 patch.object(S, 'ROUTE_PATH', Path('/support/evidence/ROUTE.json')), \
                 patch.object(S, 'ROUTE_SHA256', '7' * 64), \
                 patch.object(S, 'ADOPTION', Path('/support/evidence/ADOPTION.json')):
                S.consume_attempt(context)
                marker_path = attempts / 'W07-attempt-1.json'
                marker = S.read_json(marker_path)
                self.assertTrue(marker['attempt_consumed_before_initialization'])
                self.assertEqual(marker['attempt_number'], 1)
                with self.assertRaisesRegex(S.Refused, 'NATIVE_ATTEMPT_SLOT_CONSUMED'):
                    S.consume_attempt(context)

    def test_explicit_case_budget_survives_candidate_changes_and_stops_at_ceiling(self):
        for case, limit in (('W07', 6), ('W08', 4)):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / '.local').mkdir(mode=0o700)
                attempts = root / '.local/attempts'
                attempts.mkdir(mode=0o700)
                with patch.object(S, 'R', root), patch.object(S, 'ATTEMPT_DIR', attempts), \
                     patch.object(S, 'ATTEMPT_LIMIT', limit):
                    for number in range(1, limit + 1):
                        with patch.object(S, 'ATTEMPT_NUMBER', number):
                            path = S.validate_attempt_budget(case)
                            self.assertFalse(path.exists())  # Preflight consumes nothing.
                            write_json(path, {'schema': 'cec-native-validation-attempt-marker-v1',
                                'case': case, 'attempt_number': number, 'attempt_limit': limit,
                                'source_commit': f'{number:040x}',
                                'attempt_consumed_before_initialization': True})
                            with self.assertRaisesRegex(S.Refused, 'NATIVE_ATTEMPT_SLOT_CONSUMED'):
                                S.validate_attempt_budget(case)
                    with patch.object(S, 'ATTEMPT_NUMBER', limit + 1):
                        with self.assertRaisesRegex(S.Refused, 'NATIVE_ATTEMPT_BUDGET_EXHAUSTED'):
                            S.validate_attempt_budget(case)

    def test_budget_cannot_expand_existing_or_historical_task(self):
        for recorded_limit in (None, 2):
            with self.subTest(recorded_limit=recorded_limit), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / '.local').mkdir(mode=0o700)
                attempts = root / '.local/attempts'
                attempts.mkdir(mode=0o700)
                marker = {'schema': 'cec-native-validation-attempt-marker-v1', 'case': 'W07',
                    'attempt_number': 1, 'attempt_consumed_before_initialization': True}
                if recorded_limit is not None:
                    marker['attempt_limit'] = recorded_limit
                write_json(attempts / 'W07-attempt-1.json', marker)
                with patch.object(S, 'R', root), patch.object(S, 'ATTEMPT_DIR', attempts), \
                     patch.object(S, 'ATTEMPT_NUMBER', 2), patch.object(S, 'ATTEMPT_LIMIT', 6):
                    with self.assertRaisesRegex(S.Refused, 'NATIVE_ATTEMPT_LIMIT_CHANGED'):
                        S.validate_attempt_budget('W07')

    def test_budget_refuses_skipped_slots_and_out_of_scope_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / '.local').mkdir(mode=0o700)
            attempts = root / '.local/attempts'
            with patch.object(S, 'R', root), patch.object(S, 'ATTEMPT_DIR', attempts), \
                 patch.object(S, 'ATTEMPT_NUMBER', 2), patch.object(S, 'ATTEMPT_LIMIT', 6):
                with self.assertRaisesRegex(S.Refused, 'NATIVE_ATTEMPT_SEQUENCE'):
                    S.validate_attempt_budget('W07')
                for invalid in (0, -1, True, 7):
                    with patch.object(S, 'ATTEMPT_LIMIT', invalid):
                        with self.assertRaisesRegex(S.Refused, 'NATIVE_ATTEMPT_LIMIT_INVALID'):
                            S.validate_attempt_budget('W07')
                with self.assertRaisesRegex(S.Refused, 'NATIVE_ATTEMPT_LIMIT_INVALID'):
                    S.validate_attempt_budget('W08')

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
