#!/usr/bin/env python3
"""Test-support projection/export for stopped concurrent calibration evidence.

Preparation reads recorded evidence only and creates a private candidate. Combine
adds the exact same-run signed-history core export, scans actual non-wallet key
patterns in private staging, then atomically places a new local bundle. Neither
command executes native crypto, changes wallet state, or contacts the network.
Wallet-derived scans remain separate. No historical exporter is modified.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT.parent / 'cec-support'
PINS = {
    'supervisor': ('scripts/cec-bench-concurrent.py', 'd415dafcebc3cd1ac282b7ec26e03a771870c143853dff1cbd642b1a45a0b1a4'),
    'summary': ('scripts/cec-benchmark-summary.py', '25b4881d39f14103999d31c638b686c659a634e5772a0b157c7955d2c719b721'),
    'load_summary': ('scripts/cec-load-summary.py', 'd7c01d802162b91bd981f0c9cfefe46346c5a5a06dd07efb0a7b512784269f4c'),
    'load_export': ('scripts/cec-load-export.py', 'cfb7cf9b66ff0b223fb31dad055954f9af6a839eb067d6ea7fccc89933542c36'),
}
TEMPLATE_SHA = '21ebcb29004d5ab4b5c88fe2718849888d64e7cbe420191df41087d1f19049f6'


def module(name):
    relative, wanted = PINS[name]
    path = ROOT / relative
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != wanted:
        raise ValueError('REVIEWED_EXPORT_DEPENDENCY_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_concurrent_export_' + name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


S, H, L, E = [module(name) for name in PINS]
require, Failure = H.require, H.Invalid
keys, integer, boolean, digest_value, sequence = H.keys, H.integer, H.boolean, H.digest_value, H.sequence
encode, sha = H.encode, H.sha
ROLES = ('scheduler', 'issuer', 'history', 'recipient')
PAYLOADS = {'benchmark-result.json', 'companion.json', 'identity.json', 'experiment-report.md',
            'trace.json', 'setup.json', 'resources.json', *(role + '.jsonl' for role in ROLES)}
MAX_TOTAL = 512 * 1024**2
MAX_FILE = 64 * 1024**2
OUTCOMES = L.OUTCOMES | {'CLIENT_QUEUE_FULL'}
PHASES = {'history_height_hint', 'shared_cli_history_refresh', 'shared_native_replay', 'history_snapshot_handoff',
    'reservation_certificate', 'receipt', 'strict_reservation_certificate',
    'strict_receipt_certificates_and_exact_bytes', 'recipient_shared_snapshot_apply', 'receipt_anchor_preflight',
    'native_receipt_verify_and_encrypted_sync', 'exact_target_request_and_witness', 'observer_turn'}
PHASE_CODES = {'RESPONSE', 'UNAVAILABLE', 'RETURNED', 'FAILED', 'VERIFIED', 'ACKNOWLEDGED',
    'WAITING_VERIFIED_ANCHOR', 'SPENDABLE', 'NOT_SPENDABLE', 'COMPLETE', 'PENDING'}
ARTIFACTS = {'reserve_certificate', 'receipt_reserve_certificate', 'receipt_publish_certificate', 'receipt'}
LIMITATIONS = [
    'Excluded finite calibration: one warmup, twelve scheduled arrivals at five-second spacing, individual120s cutoffs. Not steady-state, capacity, a mode comparison or A5.',
    'PASS means complete bounded evidence collection, not that all twelve actions succeeded. Late clocks are retained and censored; no timeout unlocks an input.',
    'Actual recorded HTTP calls, logical submissions, API admission, strict RC/PC, native recipient verification, signed inclusion and exact target readiness are distinct.',
    'Control finality is the recorded independent signed inclusion, before recipient persistence/witness work. No node metric or height hint is finality.',
    'Warmup and genuine proof pregeneration are separate from measured actions. Consensus-only setup proving never becomes measured real-wallet proving.',
    'Raw nearest-rank transaction quantiles are descriptive; for twelve samples p95 and p99 are the maximum. Repeated observer turns are not independent payment samples.',
    'Recipient primitive is unavailable as a matched per-payment native-verification interval; shared-history and explicit per-target phase durations remain separate raw observations.',
    'One Rust monotonic origin covers command, role and delivery clocks. Supervisor resource clocks have another origin and are never subtracted from Rust clocks.',
    'CPU is whole dedicated service before preparation through after replay/teardown, including setup/warmup. Sampled RSS is not an exact simultaneous peak.',
    'Lifecycle task I/O has its own wait census and interval. Per-node/network 512-byte rusage units, final parent task byte counters, device-layer cgroup IO and retained file sizes are distinct. Physical network bytes, SSD writes, per-note physical writes and compaction remain unmeasured.',
    'The JSON tool binds existing native verification and full signed replay; it does not execute a verifier. Failed/incomplete collections unsupported by this first projector are refused and retained privately.',
    'Candidate preparation performs no secret scan. Combined export scans node/native/transport/metrics/wrapping patterns only; both disjoint13-wallet actual-derived scans remain mandatory and separate.',
]


def code(value):
    require(value is None or isinstance(value, str) and re.fullmatch('[A-Z][A-Z0-9_]{0,95}', value), 'FIXED_CODE_REQUIRED')
    return value


def label(value, choices):
    require(type(value) is str and value in choices, 'ENUM_LABEL')
    return value


def command(value):
    H.validate_command(value)
    # Arbitrary error text never propagates. The complete record remains in the
    # private original; occurrence, outcome and fixed role failure codes remain.
    return {key: value[key] for key in ('schema', 'clock', 'command', 'succeeded', 'tx_id_hex', 'offsets_ns')} | {
        'error_recorded': value['error_code'] is not None}


def bracket(value):
    if value is not None:
        require(type(value) is list and len(value) == 3, 'QUEUE_BRACKET')
        require(integer(value[0]) <= integer(value[1]), 'QUEUE_CLOCK')
        boolean(value[2])
    return value


def http(value):
    keys(value, ('attempt', 'started_ns', 'finished_ns', 'admitted', 'code', 'invalid_evidence'))
    integer(value['attempt'], 2)
    require(integer(value['started_ns']) <= integer(value['finished_ns']), 'HTTP_CLOCK')
    boolean(value['admitted']); boolean(value['invalid_evidence'])
    require(value['code'] is None or value['code'] in H.API_CODES, 'HTTP_FIXED_CODE')
    return dict(value)


def checkpoint(value, shared=True):
    if value is None:
        return None
    fields = ['height', 'entry_index', 'verified_tip_height', 'native_block_hash_hex',
              'state_hash_hex', 'block_file_sha256', 'commit_file_sha256']
    if shared:
        fields.append('shared_history_verified_ns')
    keys(value, fields)
    require(1 <= integer(value['height'], 4096) <= integer(value['verified_tip_height'], 4096), 'CHECKPOINT_HEIGHT')
    integer(value['entry_index'], 2**32 - 1)
    if shared:
        integer(value['shared_history_verified_ns'])
    for key in fields:
        if key.endswith(('_hex', '_sha256')):
            digest_value(value[key])
    return dict(value)


def artifact(value, prepared=False):
    keys(value, ('bytes', 'sha256', 'readback_complete_ns') if prepared else ('bytes', 'sha256'))
    require(1 <= integer(value['bytes'], 16 * 1024**2), 'ARTIFACT_SIZE')
    digest_value(value['sha256'])
    if prepared:
        integer(value['readback_complete_ns'])
    return dict(value)


def phase(value):
    keys(value, ('role', 'kind', 'started_ns', 'finished_ns', 'code'))
    label(value['role'], {'history', 'recipient'}); label(value['kind'], PHASES); label(value['code'], PHASE_CODES)
    require(integer(value['started_ns']) <= integer(value['finished_ns']), 'PHASE_CLOCK')
    return dict(value)


def action(value, mode):
    keys(value, ('index', 'scheduled_ns', 'deadline_ns', 'offered_ns', 'enqueue_bracket', 'dequeued_ns',
        'command_in_flight', 'commands', 'tx_id_hex', 'prepared', 'http', 'direct_http_intents',
        'observation_queue_intent_ns', 'observation_enqueue_bracket', 'observation_dequeued_ns',
        'observer_turns', 'next_observer_due_ns', 'marks', 'phases', 'artifacts', 'checkpoint',
        'outcome', 'failure_code', 'finished_ns', 'outcome_observations'))
    result = {}
    for key in ('index', 'scheduled_ns', 'deadline_ns', 'offered_ns', 'dequeued_ns',
                'observation_queue_intent_ns', 'observation_dequeued_ns', 'next_observer_due_ns', 'finished_ns'):
        result[key] = integer(value[key], nullable=key not in {'index', 'scheduled_ns', 'deadline_ns'})
    result.update(command_in_flight=boolean(value['command_in_flight']), tx_id_hex=digest_value(value['tx_id_hex'], nullable=True),
        enqueue_bracket=bracket(value['enqueue_bracket']), observation_enqueue_bracket=bracket(value['observation_enqueue_bracket']),
        commands=[command(item) for item in sequence(value['commands'], 1)],
        prepared=None if value['prepared'] is None else artifact(value['prepared'], True),
        outcome=label(value['outcome'], OUTCOMES), failure_code=code(value['failure_code']),
        checkpoint=checkpoint(value['checkpoint']), phases=[phase(item) for item in sequence(value['phases'], 2048)])
    keys(value['http'], (), ('0', '1', '2')); keys(value['direct_http_intents'], (), ('0', '1', '2'))
    result['http'] = {key: http(item) for key, item in value['http'].items()}
    result['direct_http_intents'] = {key: integer(item) for key, item in value['direct_http_intents'].items()}
    keys(value['marks'], (), H.OBS)
    result['marks'] = {key: integer(item) for key, item in value['marks'].items()}
    keys(value['artifacts'], (), ARTIFACTS)
    result['artifacts'] = {key: artifact(item) for key, item in value['artifacts'].items()}
    result['observer_turns'] = []
    for turn in sequence(value['observer_turns'], 120):
        keys(turn, ('poll', 'due_ns', 'started_ns', 'due_lag_ns', 'active_actions', 'shared_height'))
        row = {key: integer(item) for key, item in turn.items()}
        require(1 <= row['poll'] <= 120 and 1 <= row['active_actions'] <= 12 and 1 <= row['shared_height'] <= 4096
                and row['started_ns'] - row['due_ns'] == row['due_lag_ns'], 'OBSERVER_TURN')
        result['observer_turns'].append(row)
    result['outcome_observations'] = []
    for outcome in sequence(value['outcome_observations'], 8):
        keys(outcome, ('role', 'outcome', 'code', 'recorded_ns'))
        result['outcome_observations'].append({'role': label(outcome['role'], {'issuer', 'recipient'}),
            'outcome': label(outcome['outcome'], OUTCOMES), 'code': code(outcome['code']), 'recorded_ns': integer(outcome['recorded_ns'])})
    marks = result['marks']
    if mode == 'bft-control' and 'final_verified' in marks:
        require(marks['final_verified'] == marks.get('checkpoint_inclusion_verified'), 'CONTROL_FINALITY_AT_INCLUSION')
    if mode == 'cec' and 'final_verified' in marks:
        require(marks['final_verified'] == marks.get('native_recipient_verified')
                and marks.get('pc_strictly_verified', H.U64) <= marks['final_verified'], 'CEC_NATIVE_FINALITY')
    result['censored_marks'] = [key for key, at in marks.items() if at > value['deadline_ns']]
    return result


def journal_record(value):
    keys(value, ('role', 'sequence', 'recorded_ns', 'event'))
    role = label(value['role'], ROLES)
    event = value['event']; kind = event.get('event')
    fields = {
        'offered': ('index', 'scheduled_ns'), 'enqueued': ('index', 'started_ns', 'finished_ns', 'accepted'),
        'dequeued': ('index',), 'command_started': ('index',),
        'command_finished': ('index', 'timings', 'http', 'tx'), 'prepared': ('index', 'tx', 'bytes', 'sha256'),
        'http_intent': ('index', 'attempt'), 'http_not_dispatched': ('index', 'attempt'),
        'http_finished': ('index', 'observation'), 'observation_queue_intent': ('index',),
        'observation_enqueued': ('index', 'started_ns', 'finished_ns', 'accepted'), 'observation_dequeued': ('index',),
        'observer_turn': ('index', 'poll', 'due_ns', 'started_ns', 'active_actions', 'shared_height'),
        'observer_next_due': ('index', 'due_ns'), 'phase': ('index', 'kind', 'started_ns', 'finished_ns', 'code'),
        'artifact': ('index', 'kind', 'bytes', 'sha256'), 'mark': ('index', 'kind', 'at_ns'),
        'checkpoint': ('index', 'evidence'), 'history': ('height', 'state_hash', 'native_tip', 'verified_ns'),
        'outcome': ('index', 'outcome', 'code'), 'complete': (), 'failed': ('index', 'code')}
    require(kind in fields, 'ROLE_EVENT_SCHEMA'); keys(event, ('event', *fields[kind]))
    out = {'event': kind}
    for key, item in event.items():
        if key == 'event':
            continue
        if key == 'index':
            out[key] = integer(item, 12, nullable=kind in {'phase', 'failed'})
        elif key in {'tx', 'sha256', 'state_hash', 'native_tip'}:
            out[key] = digest_value(item, nullable=key == 'tx' and kind == 'command_finished')
        elif key == 'code':
            out[key] = code(item)
        elif key == 'kind':
            out[key] = label(item, PHASES if kind == 'phase' else ARTIFACTS if kind == 'artifact' else H.OBS)
        elif key == 'outcome':
            out[key] = label(item, OUTCOMES)
        elif key == 'accepted':
            out[key] = boolean(item)
        elif key == 'timings':
            out[key] = command(item)
        elif key in {'http', 'observation'}:
            out[key] = None if item is None and key == 'http' else http(item)
        elif key == 'evidence':
            out[key] = checkpoint(item)
        else:
            out[key] = integer(item)
    return {'role': role, 'sequence': integer(value['sequence']), 'recorded_ns': integer(value['recorded_ns']), 'event': out}


def setup_projection(value, trace):
    keys(value, ('schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance', 'bounds',
                 'setup_commands', 'initial_empty_wallet_checks', 'actions', 'summary'))
    require(value['schema'] == 'cec-concurrent-load-setup-v1' and value['state'] == 'PASS'
            and value['initial_empty_wallet_checks'] == list(range(13)), 'COMPLETE_SETUP_REQUIRED')
    for key in ('clock', 'run_id', 'run_manifest_sha256', 'mode'):
        require(value[key] == trace[key], 'SETUP_CONTEXT')
    require(value['bounds'] == {'warmup': 1, 'measured': 12, 'setup_is_measured': False}
            and value['summary'] is None, 'SETUP_SCOPE')
    require(value['provenance'] == {key: trace['provenance'][key] for key in
        ('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features')}, 'SETUP_BUILD_IDENTITY')
    actions = sequence(value['actions'], 13)
    require(len(actions) == 13 and actions[0]['outcome'] == 'PASS', 'WARMUP_REQUIRED')
    for index, item in enumerate(actions):
        L.action_check(item, index, trace['mode'], trace['kind'])
        require(index == 0 or item['outcome'] == 'NOT_STARTED', 'SETUP_MEASURED_ACTION')
    rows, prepared = [], []
    for item in sequence(value['setup_commands'], 40):
        if item.get('kind') == 'genuine_pregeneration':
            keys(item, ('kind', 'action', 'timings', 'scope'))
            require(trace['kind'] == 'consensus_only' and item['scope'] == 'native proof and durable bytes before arrivals, consensus-only preparation', 'PREGENERATION_CLASS')
            index = integer(item['action'], 12)
            require(index == len(prepared) + 1, 'PREGENERATION_POPULATION')
            timing = keys(item['timings'], ('schema', 'clock', 'tx_id_hex', 'offsets_ns'))
            require(timing['schema'] == 'cec-wallet-preparation-timings-v1' and timing['clock'] == 'shared-process-monotonic-offsets'
                    and digest_value(timing['tx_id_hex']) == trace['actions'][index - 1]['tx_id_hex'], 'PREGENERATION_IDENTITY')
            offsets = H.offsets(timing['offsets_ns'], L.WALLET_STAGES)
            require(all(at is not None and at < trace['arrival_start_ns'] for at in offsets.values()), 'PREGENERATION_BEFORE_ARRIVALS')
            for first, last in H.PRIMITIVES.values():
                require(offsets[first] <= offsets[last], 'PREGENERATION_CLOCK')
            prepared.append({'index': index, 'tx_id_hex': timing['tx_id_hex'], 'offsets_ns': offsets})
        else:
            rows.append(command(item))
    require(len(prepared) == (12 if trace['kind'] == 'consensus_only' else 0), 'PREGENERATION_POPULATION')
    return {'schema': 'cec-concurrent-sanitized-setup-v1', 'clock': value['clock'], 'warmup_actions': H.safe_actions(actions[:1]),
        'unstarted_measured_count': 12, 'initial_empty_recipient_count': 13, 'setup_commands': rows,
        'consensus_only_preparation': prepared, 'scope': 'Excluded from measured arrivals; no addresses, amounts or request/config paths.'}


def table(raw, allowed):
    require(type(raw) is str and len(raw) <= 65536, 'KERNEL_COUNTER_BOUND')
    result = {}
    for line in raw.splitlines():
        parts = line.split()
        require(len(parts) == 2 and parts[0] in allowed and parts[0] not in result
                and re.fullmatch('[0-9]{1,20}', parts[1]), 'KERNEL_COUNTER_FIELDS')
        result[parts[0]] = integer(int(parts[1]))
    return result


def io_declaration(value, mode):
    keys(value, ('mode', 'status', 'reason', 'parent_available', 'parent_enabled', 'io_stat_exists'))
    require(mode in {'required', 'unavailable'} and value['mode'] == mode, 'CGROUP_IO_DECLARATION')
    for key in ('parent_available', 'parent_enabled', 'io_stat_exists'):
        boolean(value[key])
    if mode == 'required':
        require(value['status'] == 'OBSERVED' and value['reason'] is None
            and value['parent_available'] and value['parent_enabled'] and value['io_stat_exists'], 'CGROUP_IO_DECLARATION')
    else:
        require(value['status'] == 'UNAVAILABLE' and value['reason'] == 'IO_CONTROLLER_NOT_DELEGATED_AND_IO_STAT_ABSENT'
            and not (value['parent_available'] and value['parent_enabled']) and not value['io_stat_exists'], 'CGROUP_IO_DECLARATION')
    return dict(value)


def service_sample(value, nullable=False, io_unavailable=False):
    keys(value, ('cpu.stat', 'memory.current', 'memory.peak', 'memory.events', 'io.stat', 'pids.current'))
    result = {'cpu': None if nullable and value['cpu.stat'] is None else table(value['cpu.stat'], {'usage_usec', 'user_usec', 'system_usec', 'nice_usec',
        'nr_periods', 'nr_throttled', 'throttled_usec', 'nr_bursts', 'burst_usec', 'core_sched.force_idle_usec'}),
        'memory_events': None if nullable and value['memory.events'] is None else table(value['memory.events'], {'low', 'high', 'max', 'oom', 'oom_kill', 'oom_group_kill', 'sock_throttled'})}
    for key in ('memory.current', 'memory.peak', 'pids.current'):
        if nullable and value[key] is None:
            result[key] = None
            continue
        require(type(value[key]) is str and re.fullmatch('[0-9]{1,20}', value[key]), 'KERNEL_COUNTER_NUMBER')
        result[key] = integer(int(value[key]))
    require(not io_unavailable or value['io.stat'] is None, 'UNAVAILABLE_IO_MUST_BE_NULL')
    if (nullable or io_unavailable) and value['io.stat'] is None:
        result['device_io'] = None
        return result
    require(type(value['io.stat']) is str and len(value['io.stat']) <= 65536, 'KERNEL_IO_BOUND')
    result['device_io'] = []
    for line in value['io.stat'].splitlines():
        items = line.split()
        require(items and re.fullmatch('[0-9]{1,10}:[0-9]{1,10}', items[0]), 'DEVICE_ID')
        row = {'device': items[0]}
        for item in items[1:]:
            pair = item.split('=')
            require(len(pair) == 2 and pair[0] in {'rbytes', 'wbytes', 'rios', 'wios', 'dbytes', 'dios'}
                    and pair[0] not in row and re.fullmatch('[0-9]{1,20}', pair[1]), 'DEVICE_IO_FIELD')
            row[pair[0]] = integer(int(pair[1]))
        result['device_io'].append(row)
    return result


ACCOUNTING_REASONS = {
    'ACCOUNTING_START_IDENTITY_INCOMPLETE', 'ACCOUNTING_EXIT_OBSERVATION_INCOMPLETE',
    'ACCOUNTING_CHILD_REAP_MISSING', 'ACCOUNTING_UNKNOWN_ADOPTED_CHILD',
    'ACCOUNTING_ORPHAN_IDENTITY_INCOMPLETE', 'ACCOUNTING_UNOBSERVED_PID_REUSE',
    'ACCOUNTING_ORPHAN_EXIT_OBSERVATION_INCOMPLETE', 'ACCOUNTING_ORPHAN_REAP_INCOMPLETE',
    'ACCOUNTING_SPAWN_FAILURE_UNOBSERVED', 'ACCOUNTING_OWNED_CHILD_STILL_LIVE',
    'ACCOUNTING_FINAL_CENSUS_UNAVAILABLE', 'ACCOUNTING_CHILD_CENSUS_INCOMPLETE',
    'ACCOUNTING_FINAL_COUNTERS_UNAVAILABLE', 'ACCOUNTING_COUNTER_REGRESSION',
    'ACCOUNTING_WAIT_TOTAL_MISMATCH', 'ACCOUNTING_TERMINAL_CENSUS_INCOMPLETE',
    'ACCOUNTING_PRIMARY_ROLE_CENSUS_INCOMPLETE',
}


def lifecycle_projection(value):
    """Recompute the wait census and deltas; never sum proc parent + children."""
    keys(value, ('schema', 'complete', 'reason_codes', 'clock', 'before', 'after', 'accounted_deltas',
        'whole_execution_rusage', 'whole_execution_io', 'direct_children', 'adopted_children',
        'remaining_direct_children', 'wait4_sum', 'subreaper_enabled', 'input_output_unit_bytes',
        'capabilities', 'coverage', 'cpu_sum_rounding_allowance_usec', 'scope', 'semantics'))
    require(value['schema'] == 'cec-lifecycle-task-io-v1'
        and value['clock'] == 'supervisor-monotonic-nanoseconds'
        and value['subreaper_enabled'] is True and type(value['input_output_unit_bytes']) is int
        and value['input_output_unit_bytes'] == 512 and value['scope'] == S.LIFECYCLE_SCOPE
        and value['semantics'] == S.LIFECYCLE_SEMANTICS, 'LIFECYCLE_ACCOUNTING_SCHEMA')
    complete = boolean(value['complete'])
    reasons = [label(item, ACCOUNTING_REASONS) for item in sequence(value['reason_codes'], len(ACCOUNTING_REASONS))]
    require(reasons == sorted(set(reasons)) and complete == (not reasons), 'ACCOUNTING_COMPLETENESS_REASONS')
    def counters(row, fields):
        keys(row, fields)
        return {name: integer(row[name]) for name in fields}
    def snapshot(row):
        keys(row, ('started_ns', 'finished_ns', 'self', 'children', 'self_and_waited_children_io'))
        start, end = integer(row['started_ns']), integer(row['finished_ns'])
        require(start <= end, 'ACCOUNTING_SNAPSHOT_CLOCK')
        return {'started_ns': start, 'finished_ns': end, 'self': counters(row['self'], S.USAGE_NAMES),
            'children': counters(row['children'], S.USAGE_NAMES),
            'self_and_waited_children_io': counters(row['self_and_waited_children_io'], H.IO_NAMES)}
    before = snapshot(value['before'])
    after = None if value['after'] is None else snapshot(value['after'])
    require(after is None or before['finished_ns'] <= after['started_ns'], 'ACCOUNTING_SNAPSHOT_ORDER')
    expected_deltas = {}
    for scope in ('self', 'children', 'self_and_waited_children_io'):
        expected_deltas[scope] = None if after is None or any(after[scope][name] < before[scope][name] for name in before[scope]) else {
            name: after[scope][name] - before[scope][name] for name in before[scope]}
    keys(value['accounted_deltas'], expected_deltas)
    deltas = {scope: None if row is None else counters(row, H.IO_NAMES if scope == 'self_and_waited_children_io' else S.USAGE_NAMES)
              for scope, row in value['accounted_deltas'].items()}
    require(deltas == expected_deltas, 'ACCOUNTING_DELTA_MISMATCH')
    if after is None:
        require('ACCOUNTING_FINAL_COUNTERS_UNAVAILABLE' in reasons, 'ACCOUNTING_FINAL_COUNTER_REASON')
    elif any(row is None for row in deltas.values()):
        require('ACCOUNTING_COUNTER_REGRESSION' in reasons, 'ACCOUNTING_COUNTER_REGRESSION_REASON')
    rows, seen = {}, set()
    for group, maximum in [('direct_children', S.MAX_ACCOUNTED_CHILDREN), ('adopted_children', S.TASKS)]:
        rows[group] = []
        for index, row in enumerate(sequence(value[group], maximum)):
            fields = ('pid', 'start_ticks', 'terminal', 'exit_code', 'rusage', 'io_at_exit', 'io_at_exit_unavailable_reason',
                      'terminal_observed_ns', 'wait_finished_ns')
            keys(row, fields + (('index', 'role', 'validator_index', 'phase', 'launch_started_ns', 'launch_observed_ns')
                                if group == 'direct_children' else ('first_observed_ns',)))
            pid = integer(row['pid'], 2**31 - 1)
            ticks = integer(row['start_ticks'], nullable=True)
            require(pid > 0 and (pid, ticks) not in seen, 'ACCOUNTING_DUPLICATE_IDENTITY'); seen.add((pid, ticks))
            projected = {'pid': pid, 'start_ticks': ticks, 'terminal': label(row['terminal'], {'LIVE', 'WAIT4_REAPED', 'MISSING_WAIT'}),
                'exit_code': row['exit_code'], 'rusage': None if row['rusage'] is None else counters(row['rusage'], S.USAGE_NAMES),
                'io_at_exit': None if row['io_at_exit'] is None else counters(row['io_at_exit'], H.IO_NAMES),
                'io_at_exit_unavailable_reason': row['io_at_exit_unavailable_reason'],
                'terminal_observed_ns': integer(row['terminal_observed_ns'], nullable=True),
                'wait_finished_ns': integer(row['wait_finished_ns'], nullable=True)}
            require((projected['io_at_exit'] is not None and projected['io_at_exit_unavailable_reason'] is None) or
                (projected['io_at_exit'] is None and projected['io_at_exit_unavailable_reason'] in
                    {'NOT_OBSERVED', 'TERMINAL_PROC_IO_PERMISSION_DENIED'}), 'ACCOUNTING_TERMINAL_IO_REASON')
            if group == 'direct_children':
                require(type(row['index']) is int and row['index'] == index, 'ACCOUNTING_ROW_ORDER')
                role = label(row['role'], {'node', 'engine', 'driver', 'supervisor_child'})
                validator = integer(row['validator_index'], 3, nullable=True)
                require((role in {'node', 'engine'}) == (validator is not None), 'ACCOUNTING_ROLE_SCOPE')
                start, observed = integer(row['launch_started_ns']), integer(row['launch_observed_ns'])
                require(before['finished_ns'] <= start <= observed, 'ACCOUNTING_LAUNCH_CLOCK')
                projected.update(index=index, role=role, validator_index=validator,
                    phase=label(row['phase'], {'preflight', 'prepare', 'startup', 'driver', 'replay', 'teardown'}),
                    launch_started_ns=start, launch_observed_ns=observed)
            else:
                observed = integer(row['first_observed_ns'])
                require(before['finished_ns'] <= observed, 'ACCOUNTING_ADOPTION_CLOCK')
                projected['first_observed_ns'] = observed
            terminal, waited = projected['terminal_observed_ns'], projected['wait_finished_ns']
            require(terminal is None or observed <= terminal, 'ACCOUNTING_TERMINAL_CLOCK')
            if projected['terminal'] == 'WAIT4_REAPED':
                require(terminal is not None and waited is not None and terminal <= waited
                    and type(projected['exit_code']) is int and -128 <= projected['exit_code'] <= 255
                    and projected['rusage'] is not None, 'ACCOUNTING_WAIT4_TERMINAL')
            else:
                require(waited is None and projected['exit_code'] is None and projected['rusage'] is None, 'ACCOUNTING_UNREAPED_VALUES')
            require(after is None or max(item for item in (observed, terminal, waited) if item is not None) <= after['started_ns'],
                    'ACCOUNTING_ROW_AFTER_FINAL_SNAPSHOT')
            rows[group].append(projected)
    direct, adopted = rows['direct_children'], rows['adopted_children']
    remaining = None if value['remaining_direct_children'] is None else [integer(item, 2**31 - 1)
        for item in sequence(value['remaining_direct_children'], S.TASKS)]
    require(remaining is None or remaining == sorted(set(remaining)) and all(remaining), 'ACCOUNTING_REMAINING_CENSUS')
    if remaining is None:
        require('ACCOUNTING_FINAL_CENSUS_UNAVAILABLE' in reasons, 'ACCOUNTING_CENSUS_REASON')
    if adopted:
        require('ACCOUNTING_UNKNOWN_ADOPTED_CHILD' in reasons, 'ACCOUNTING_ORPHAN_REASON')
    if remaining:
        require('ACCOUNTING_CHILD_CENSUS_INCOMPLETE' in reasons, 'ACCOUNTING_LIVE_REASON')
    waited_rows = [row for row in direct + adopted if row['rusage'] is not None]
    summed = {name: sum(row['rusage'][name] for row in waited_rows) for name in S.USAGE_NAMES}
    require(counters(value['wait4_sum'], S.USAGE_NAMES) == summed
            and integer(value['cpu_sum_rounding_allowance_usec'], S.MAX_ACCOUNTED_CHILDREN + S.TASKS) == len(waited_rows),
            'ACCOUNTING_WAIT4_SUM')
    reconciles = deltas['children'] is not None and all(deltas['children'][key] == summed[key] for key in
        ('input_512b_units', 'output_512b_units')) and all(0 <= deltas['children'][key] - summed[key] <= len(waited_rows)
        for key in ('user_cpu_usec', 'system_cpu_usec'))
    require(reconciles or 'ACCOUNTING_WAIT_TOTAL_MISMATCH' in reasons, 'ACCOUNTING_WAIT_TOTALS_UNRECONCILED')
    coverage = {'known_child_wait4_census_complete': not adopted and remaining == [] and all(
            row['terminal'] == 'WAIT4_REAPED' and row['start_ticks'] is not None and row['rusage'] is not None for row in direct)
            and 'ACCOUNTING_SPAWN_FAILURE_UNOBSERVED' not in reasons,
        'final_parent_counters_observed': after is not None,
        'terminal_branch_proc_io_complete': all(row['io_at_exit'] is not None for row in direct + adopted)}
    keys(value['coverage'], coverage)
    require({key: boolean(item) for key, item in value['coverage'].items()} == coverage, 'ACCOUNTING_COVERAGE_MISMATCH')
    whole_usage = None if value['whole_execution_rusage'] is None else counters(value['whole_execution_rusage'], S.USAGE_NAMES)
    whole_io = None if value['whole_execution_io'] is None else counters(value['whole_execution_io'], H.IO_NAMES)
    if complete:
        require(reconciles and all(item is not None for item in deltas.values())
            and coverage['known_child_wait4_census_complete'] and coverage['final_parent_counters_observed']
            and all(row['io_at_exit_unavailable_reason'] != 'NOT_OBSERVED' for row in direct), 'ACCOUNTING_FALSE_COMPLETE')
        require(whole_usage == {key: deltas['self'][key] + deltas['children'][key] for key in S.USAGE_NAMES}
                and whole_io == deltas['self_and_waited_children_io'], 'ACCOUNTING_WHOLE_EXECUTION_TOTAL')
    else:
        require(whole_usage is None and whole_io is None, 'ACCOUNTING_INCOMPLETE_TOTAL_MUST_BE_NULL')
    cap = value['capabilities']
    keys(cap, ('kernel_release', 'kernel_config_sha256', 'task_io_header_sha256', 'python_subprocess_sha256',
               'python_executable_sha256', 'gnu_time_sha256', 'task_io_accounting_enabled'))
    require(type(cap['kernel_release']) is str and re.fullmatch('[0-9][A-Za-z0-9.+_-]{0,95}', cap['kernel_release'])
            and cap['task_io_accounting_enabled'] is True, 'ACCOUNTING_KERNEL_CAPABILITY')
    for name, wanted in [('task_io_header_sha256', S.TASK_IO_HEADER_SHA), ('python_subprocess_sha256', S.SUBPROCESS_SHA),
                         ('python_executable_sha256', S.PYTHON_EXECUTABLE_SHA), ('gnu_time_sha256', S.GNU_TIME_SHA)]:
        require(digest_value(cap[name]) == wanted, 'ACCOUNTING_CAPABILITY_PIN')
    capabilities = {'kernel_release': cap['kernel_release'], 'task_io_accounting_enabled': True,
        **{name: digest_value(cap[name]) for name in cap if name.endswith('_sha256')}}
    return {'schema': 'cec-lifecycle-task-io-v1', 'complete': complete, 'reason_codes': reasons,
        'clock': 'supervisor-monotonic-nanoseconds', 'before': before, 'after': after, 'accounted_deltas': deltas,
        'whole_execution_rusage': whole_usage, 'whole_execution_io': whole_io, **rows,
        'remaining_direct_children': remaining, 'wait4_sum': summed, 'subreaper_enabled': True,
        'input_output_unit_bytes': 512, 'capabilities': capabilities, 'coverage': coverage,
        'cpu_sum_rounding_allowance_usec': len(waited_rows), 'scope': S.LIFECYCLE_SCOPE, 'semantics': S.LIFECYCLE_SEMANTICS}


def task_io_scopes(lifecycle, supervisor):
    rows = lifecycle['direct_children']
    primary = [(row['role'], row['validator_index']) for row in rows if row['role'] != 'supervisor_child']
    expected = [(kind, index) for kind in ('node', 'engine') for index in range(4)] + [('driver', None)]
    primary_complete = sorted(primary, key=str) == sorted(expected, key=str)
    if supervisor['status'] == 'PASS':
        require(primary_complete, 'ACCOUNTING_PRIMARY_BRANCH_CENSUS')
        driver = next(row for row in rows if row['role'] == 'driver')
        require(type(supervisor['driver_exit_code']) is int
                and supervisor['driver_exit_code'] == driver['exit_code'] == 0, 'ACCOUNTING_DRIVER_EXIT_BINDING')
        held = sequence(supervisor['owned_network_children'], 8)
        network = [row for row in rows if row['role'] in {'node', 'engine'}]
        def held_identity(row):
            keys(row, ('pid', 'start_ticks', 'kind', 'terminal', 'exit_code'))
            ticks = row['start_ticks']
            if type(ticks) is str:
                require(re.fullmatch('(0|[1-9][0-9]{0,19})', ticks), 'ACCOUNTING_HANDLE_START_ENCODING')
                ticks = int(ticks)
            require(type(row['exit_code']) is int and -128 <= row['exit_code'] <= 255
                    and row['terminal'] in {'OWNED_CHILD_REAPED', 'OWNED_CHILD_REAPED_AFTER_FAILURE'},
                    'ACCOUNTING_HANDLE_TERMINAL')
            return integer(row['pid']), integer(ticks), row['exit_code'], label(row['kind'], {'node', 'engine'})
        require(len(held) == 8 and sorted((row['pid'], row['start_ticks'], row['exit_code'], row['role']) for row in network)
                == sorted(held_identity(row) for row in held),
                'ACCOUNTING_PRIMARY_HANDLE_BINDING')
    def total(selected):
        return {name: sum(row['rusage'][name] for row in selected) for name in S.USAGE_NAMES}
    usable = lifecycle['complete'] and primary_complete
    return {'schema': 'cec-task-io-scope-totals-v1', 'complete': usable, 'input_output_unit_bytes': 512,
        'whole_network_rusage': total([row for row in rows if row['role'] in {'node', 'engine'}]) if usable else None,
        'driver_branch_rusage': total([row for row in rows if row['role'] == 'driver']) if usable else None,
        'per_validator': [{'validator_index': index,
            'node_rusage': total([row for row in rows if row['role'] == 'node' and row['validator_index'] == index]) if usable else None,
            'engine_rusage': total([row for row in rows if row['role'] == 'engine' and row['validator_index'] == index]) if usable else None}
            for index in range(4)],
        'scope': 'Whole network is the eight disjoint node/engine lifetime branches, including waited helpers. Driver branch includes its time wrapper and waited observers. Whole execution additionally includes supervisor and setup/replay tools. These scopes overlap; never add network or driver subtotals to whole execution.',
        'semantics': 'Raw rusage input/output units approximate 512 task-accounted bytes each. They are not physical device or SSD writes, and are not a measured-payment interval.'}


def resource_projection(value, supervisor, manifest):
    keys(value, ('schema', 'run_id', 'scope', 'cgroup_io_mode', 'process_observations', 'node_metric_observations',
                 'clock_ticks_per_second', 'storage_before', 'limitations', 'lifecycle_task_io'))
    require(value['schema'] == 'cec-concurrent-resource-observations-v3' and value['run_id'] == manifest['run_id']
        and value['cgroup_io_mode'] == supervisor['cgroup_io_mode'], 'RESOURCE_CONTEXT')
    lifecycle = lifecycle_projection(value['lifecycle_task_io'])
    require(value['lifecycle_task_io'] == supervisor['lifecycle_task_io'], 'ACCOUNTING_RESULT_RESOURCE_MISMATCH')
    require(supervisor['status'] != 'PASS' or lifecycle['complete'], 'SUCCESS_REQUIRES_COMPLETE_TASK_ACCOUNTING')
    scopes = task_io_scopes(lifecycle, supervisor)
    io_mode = value['cgroup_io_mode']
    io_before = io_declaration(supervisor['resource_contract_before']['cgroup_io'], io_mode)
    members = [item['operator_id'] for item in manifest['validators']]
    samples = []
    def proc(item, node=False):
        keys(item, ('pid', 'start_ticks', 'cpu_ticks', 'rss_bytes', 'lifetime_hwm_bytes', 'io', 'threads', 'state'),
            ('operator_id', 'kind', 'recorded_primary') if node else ())
        row = {key: integer(item[key], nullable=key in {'rss_bytes', 'lifetime_hwm_bytes'}) for key in
               ('pid', 'start_ticks', 'cpu_ticks', 'rss_bytes', 'lifetime_hwm_bytes', 'threads')}
        label(item['state'], set('RSDZTWtXxKWPIN'))
        row['state'] = item['state']; keys(item['io'], H.IO_NAMES)
        row['io'] = {key: integer(item['io'][key]) for key in H.IO_NAMES}
        if node:
            require(item['operator_id'] in members, 'PROCESS_ROSTER')
            row.update(validator_index=members.index(item['operator_id']), kind=label(item['kind'], {'node', 'engine'}),
                recorded_primary=boolean(item['recorded_primary']))
        return row
    previous = 0
    for sample in sequence(value['process_observations'], 1008):
        keys(sample, ('elapsed_ns', 'nodes', 'driver_processes', 'supervisor_process', 'affinity_observations', 'cgroup_io',
                     'service_sample', 'sample_finished_elapsed_ns'))
        begin, end = integer(sample['elapsed_ns']), integer(sample['sample_finished_elapsed_ns'])
        require(previous <= begin <= end, 'RESOURCE_SAMPLE_CLOCK'); previous = begin
        row = {'elapsed_ns': begin, 'sample_finished_elapsed_ns': end,
            'nodes': [proc(item, True) for item in sequence(sample['nodes'], 256)],
            'driver_processes': [proc(item) for item in sequence(sample['driver_processes'], 256)],
            'supervisor_process': proc(sample['supervisor_process']),
            'cgroup_io': io_declaration(sample['cgroup_io'], io_mode),
            'service_sample': service_sample(sample['service_sample'], io_unavailable=io_mode == 'unavailable'),
            'affinity_observations': []}
        for item in sequence(sample['affinity_observations'], 256):
            keys(item, ('pid', 'start_ticks', 'threads'))
            threads = []
            for thread in sequence(item['threads'], 256):
                keys(thread, ('tid', 'allowed'))
                cpus = [integer(cpu, 31) for cpu in sequence(thread['allowed'], 12)]
                require(cpus and len(set(cpus)) == len(cpus), 'AFFINITY_CPUS')
                threads.append({'tid': integer(thread['tid']), 'allowed': cpus})
            row['affinity_observations'].append({'pid': integer(item['pid']), 'start_ticks': integer(item['start_ticks']), 'threads': threads})
        samples.append(row)
    metrics = []
    for sample in sequence(value['node_metric_observations'], 1008):
        keys(sample, ('elapsed_ns', 'nodes', 'sample_finished_elapsed_ns'))
        require(integer(sample['elapsed_ns']) <= integer(sample['sample_finished_elapsed_ns']), 'METRIC_SAMPLE_CLOCK')
        rows, seen = [], set()
        for item in sequence(sample['nodes'], 4):
            keys(item, ('operator_id', 'health', 'metrics'))
            require(item['operator_id'] in members and item['operator_id'] not in seen, 'METRIC_ROSTER')
            seen.add(item['operator_id'])
            row = {'validator_index': members.index(item['operator_id']), 'health': None, 'metrics': None}
            if item['health'] is not None:
                health = item['health']
                require(health['config_hash_hex'] == manifest['config_hash_hex'] and health['profile_id_hex'] == manifest['profile_id_hex'], 'METRIC_CONTEXT')
                row['health'] = {key: integer(health[key]) for key in ('height', 'reserve_count', 'reserve_budget',
                    'durable_sequence', 'backlog', 'verification_active', 'verification_queued')}
                row['health'].update({key: boolean(health[key]) for key in ('ready', 'signing_halted')})
            if item['metrics'] is not None:
                require(row['health'] is not None, 'METRIC_AUTHENTICATION_CONTEXT')
                metric = item['metrics']
                row['metrics'] = {key: integer(metric[key]) for key in ('submitted', 'rejected', 'collector_completed', 'collector_unresolved')}
                row['metrics']['logical_frame_attempts'] = {key: integer(metric['transport'][key]) for key in
                    ('logical_frame_bytes_sent', 'logical_frame_bytes_received', 'rejected')}
            rows.append(row)
        require(len(rows) == 4, 'METRIC_POPULATION')
        metrics.append({'elapsed_ns': sample['elapsed_ns'], 'sample_finished_elapsed_ns': sample['sample_finished_elapsed_ns'], 'nodes': rows})
    before = service_sample(supervisor['resource_contract_before']['sample'], io_unavailable=io_mode == 'unavailable')
    after = supervisor.get('dedicated_cgroup_after')
    after = None if after is None else service_sample({key: after[key] for key in
        ('cpu.stat', 'memory.current', 'memory.peak', 'memory.events', 'io.stat', 'pids.current')},
        nullable=True, io_unavailable=io_mode == 'unavailable')
    cpu = None
    if after is not None and after['cpu'] is not None and 'usage_usec' in before['cpu'] and 'usage_usec' in after['cpu']:
        require(after['cpu']['usage_usec'] >= before['cpu']['usage_usec'], 'CGROUP_CPU_REGRESSION')
        cpu = (after['cpu']['usage_usec'] - before['cpu']['usage_usec']) / 1e6
    endpoints = {}
    for sample in samples:
        process_rows = [('network', row) for row in sample['nodes']] + [('driver', row) for row in sample['driver_processes']] + [('supervisor', sample['supervisor_process'])]
        for group, row in process_rows:
            key = (row['pid'], row['start_ticks'])
            scope = {'group': group, 'kind': row.get('kind'), 'validator_index': row.get('validator_index')}
            observation = {'sample_started_ns': sample['elapsed_ns'], 'sample_finished_ns': sample['sample_finished_elapsed_ns'], 'counters': row['io']}
            if key not in endpoints:
                endpoints[key] = {'pid': row['pid'], 'start_ticks': row['start_ticks'], **scope,
                    'sample_count': 1, 'first': observation, 'last': observation, 'delta': None}
            else:
                endpoint = endpoints[key]
                require(all(endpoint[name] == item for name, item in scope.items()), 'PROCESS_SCOPE_CHANGED')
                require(all(row['io'][name] >= endpoint['last']['counters'][name] for name in H.IO_NAMES), 'PROCESS_IO_REGRESSION')
                endpoint['last'] = observation; endpoint['sample_count'] += 1
                endpoint['delta'] = {name: row['io'][name] - endpoint['first']['counters'][name] for name in H.IO_NAMES}
    return {'schema': 'cec-concurrent-sanitized-resources-v3', 'clock_ticks_per_second': integer(value['clock_ticks_per_second'], 1000000),
        'lifecycle_task_io': lifecycle,
        'task_io_scopes': scopes,
        'cgroup_io': io_before, 'process_io_endpoint_deltas': list(endpoints.values()),
        'process_io_scope': 'Per observed PID/start identity between actual sampled endpoint brackets only; one sample has null delta. Missing startup/exit intervals and unobserved short-lived children prevent complete device or whole-network write attribution. No sum is represented as total network writes.',
        'process_samples': samples, 'node_metric_samples': metrics, 'whole_service_before': before, 'whole_service_after': after,
        'whole_service_cpu_seconds_delta': cpu, 'storage_before': H.storage(value['storage_before'], members),
        'storage_after_stop': H.storage(supervisor.get('storage_after_stop'), members),
        'scope': 'Separate supervisor origin; complete driver including setup/warmup. Whole-service and lifecycle task counters also include startup/replay/teardown. Lifecycle excludes initialization and final telemetry/export writes. File blocks, kernel task writes and device IO are not per-note physical writes.',
        'exact_simultaneous_peak_rss_bytes': None, 'physical_wire_bytes': None, 'compaction_activity': None}


def aggregate(trace, setup, resources, manifest):
    rows = trace['actions']; start = trace['arrival_start_ns']; end = min(trace['finished_ns'], trace['global_drain_deadline_ns'])
    require(end > start, 'MEASUREMENT_INTERVAL')
    def timely(row, mark):
        return mark in row['marks'] and row['marks'][mark] <= row['deadline_ns']
    submitted = [row for row in rows if row['http']]
    metrics = {name: [] for name in [*H.PRIMITIVES, *H.SUBMIT_FINISH, 'final_to_checkpoint', 'final_to_target_spendable']}
    due = []
    phase_metrics = {name: [] for name in PHASES}
    for row in rows:
        clock = row['commands'][0]['offsets_ns'] if row['commands'] else {}
        first = min((item['started_ns'] for item in row['http'].values()), default=None)
        pairs = {name: (clock.get(a), clock.get(b)) for name, (a, b) in H.PRIMITIVES.items()}
        pairs.update({name: (first, row['marks'].get(last)) for name, last in H.SUBMIT_FINISH.items()})
        pairs.update({name: (row['marks'].get('final_verified'), row['marks'].get(last)) for name, last in
            [('final_to_checkpoint', 'checkpoint_inclusion_verified'), ('final_to_target_spendable', 'target_notes_spendable')]})
        for name, (a, b) in pairs.items():
            # A checkpoint can already have been observed before a later CEC
            # receipt. Its lag is unavailable, not a clamped fabricated zero.
            if a is not None and b is not None and a <= b <= row['deadline_ns']:
                metrics[name].append(b - a)
        due += [turn['due_lag_ns'] for turn in row['observer_turns']]
        for item in row['phases']:
            if item['finished_ns'] <= row['deadline_ns']:
                phase_metrics[item['kind']].append(item['finished_ns'] - item['started_ns'])
    shared_phase_metrics = {name: [] for name in PHASES}
    for item in trace['role_phases']:
        if start <= item['started_ns'] <= item['finished_ns'] <= end:
            shared_phase_metrics[item['kind']].append(item['finished_ns'] - item['started_ns'])
    quantiles = {name: H.quantiles(values) for name, values in metrics.items()}
    count = lambda mark: sum(timely(row, mark) for row in rows)
    pending = sum(not timely(row, 'checkpoint_inclusion_verified') for row in submitted)
    final_inclusions = [row['marks']['checkpoint_inclusion_verified'] for row in submitted if timely(row, 'checkpoint_inclusion_verified')]
    counts = {'attempted': len(submitted), 'admitted': count('admission_reported'), 'reserved': count('rc_strictly_verified'),
        'final': count('final_verified'), 'receiver_verified': count('native_recipient_verified'),
        'checkpointed': count('checkpoint_inclusion_verified'), 'respendable': count('target_notes_spendable'),
        'rejected': sum(row['outcome'] == 'LOCAL_REJECTED' for row in rows),
        'stalled': sum(row['outcome'] == 'POLL_LIMIT' for row in rows), 'timed_out': sum(row['outcome'] == 'TIMED_OUT' for row in rows)}
    latencies = {'proof': 'native_proof', 'reservation': 'submit_to_rc', 'publication': 'submit_to_pc', 'checkpoint_lag': 'final_to_checkpoint'}
    result = {'schema_version': 'cec-benchmark-result-v0', 'status': 'PASS', 'run_id': manifest['run_id'], 'mode': manifest['mode'],
        'config_hash_hex': manifest['config_hash_hex'], 'code_commit': manifest.get('code_commit'), 'measurement_seconds': (end-start)/1e9,
        'counts': counts, 'latencies': {name: H.schema_latency(quantiles[source]) for name, source in latencies.items()},
        'resources': {'cpu_seconds': resources['whole_service_cpu_seconds_delta'], 'peak_rss_bytes': None,
            'wire_bytes': None, 'logical_retained_bytes': None, 'physical_storage_bytes': None},
        'limitations': LIMITATIONS, 'evidence_paths': sorted(PAYLOADS - {'benchmark-result.json'})}
    for name in ['receiver_verification', 'dependent_respend']:
        result['latencies'][name] = H.schema_latency(H.quantiles([]))
    observations = []
    for row in rows:
        observations.append((row['offered_ns'], 1))
        if row['dequeued_ns'] is not None:
            observations.append((row['dequeued_ns'], -1))
    backlog, series = 0, []
    for at in sorted({at for at, _ in observations}):
        backlog += sum(change for stamp, change in observations if stamp == at)
        require(backlog >= 0, 'CLIENT_BACKLOG_ORDER')
        series.append({'at_ns': at, 'offered_not_dequeued': backlog})
    companion = {'schema': 'cec-concurrent-calibration-summary-v1', 'status': 'PASS', 'kind': trace['kind'],
        **{key: manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'planned': 12, 'warmup': 1,
        'counts': counts, 'all_targets_completed': all(row['outcome'] == 'PASS' for row in rows),
        'submission_event_census_complete': True, 'outcomes': {name: sum(row['outcome'] == name for row in rows) for name in sorted(OUTCOMES)},
        'intervals': {'arrival_start_ns': start, 'scheduled_window_end_ns': trace['arrival_window_end_ns'], 'scheduled_seconds': 60,
            'eligible_observation_end_ns': end, 'eligible_observation_seconds': (end-start)/1e9,
            'actual_first_http_ns': min((h['started_ns'] for row in rows for h in row['http'].values()), default=None),
            'actual_last_http_ns': max((h['started_ns'] for row in rows for h in row['http'].values()), default=None)},
        'arrivals': {'offered': len(rows), 'offered_within_scheduled_window': sum(row['offered_ns'] < trace['arrival_window_end_ns'] for row in rows),
            'accepted_enqueues': sum(row['enqueue_bracket'][2] for row in rows), 'issuer_dequeued': sum(row['dequeued_ns'] is not None for row in rows),
            'logical_http_submissions': len(submitted), 'http_attempts': sum(len(row['http']) for row in rows),
            'exact_retries': sum(int(attempt) > 0 for row in rows for attempt in row['http']),
            'http_started_after_action_cutoff': sum(h['started_ns'] > row['deadline_ns'] for row in rows for h in row['http'].values()),
            'http_finished_after_action_cutoff': sum(h['finished_ns'] > row['deadline_ns'] for row in rows for h in row['http'].values()),
            'actual_never_submitted': 12-len(submitted), 'prepared_never_submitted': sum(row['prepared'] is not None and not row['http'] for row in rows)},
        'drain': {'selected_population': 'known logical submissions without timely verified inclusion; not all network work',
            'unresolved': pending, 'censored': pending != 0, 'empty_submitted_population': not submitted,
            'observed_ns': None if pending else max(0, max(final_inclusions, default=trace['arrival_window_end_ns']) - trace['arrival_window_end_ns'])},
        'finite_completion_rates_per_second': {key: counts[key]/((end-start)/1e9) for key in ('final', 'checkpointed', 'respendable')},
        'client_backlog_observations': series, 'latencies': quantiles,
        'observer_due_lag': H.quantiles(due), 'observer_phase_invocations': {name: H.quantiles(values) for name, values in phase_metrics.items()},
        'shared_phase_invocations': {name: H.quantiles(values) for name, values in shared_phase_metrics.items()},
        'warmup_scope': 'setup.json contains separate actual warmup clocks; excluded from every measured quantile/count above',
        'consensus_only_preparation_count': len(setup['consensus_only_preparation']),
        'sustained_throughput': None, 'limitations': LIMITATIONS}
    return result, companion


def report(result, companion):
    return ('# CEC-v0 experiment report\n\nStatus: PASS (evidence collection only)\n\n'
        '## Identity and reproducibility\n\nRun `' + result['run_id'] + '`, mode `' + result['mode'] + '`, class `' + companion['kind'] + '`. '
        'Exact input/build/profile/source hashes are in identity.json. Workload values and paths remain private.\n\n'
        '## Question and hypothesis\n\nExcluded calibration of concurrent native observations during twelve finite five-second arrivals; no superiority or capacity target.\n\n'
        '## Execution\n\nOne warmup precedes the Rust arrival origin. Each action has its own120s deadline. Raw four-role events, command offsets, delivery waits, censoring and separate supervisor resource clocks are retained.\n\n'
        '## Outcomes\n\nOriginal-schema counters and quantiles are in benchmark-result.json; raw populations, denominator definitions, pending/drain counts and observer lag are in companion.json and trace.json. '
        'resources.json records the complete exact-PID wait census, whole-execution kernel task I/O and disjoint node/engine branch rusage units. Unavailable zombie proc details are null with a fixed reason; these are not physical device writes. '
        'PASS does not imply every target completed. Twelve-sample p95/p99 are descriptive maxima.\n\n'
        '## Correctness and privacy checks\n\nThe frozen real driver performed monetary/certificate/target checks. Identity binds the exact successful four-node signed replay and stopped closeout. '
        'This projection performs no native verification. Private candidate: actual non-wallet and both13-wallet scans remain separate requirements.\n\n'
        '## Interpretation\n\nFinite calibration only. No steady-state throughput, formal comparison, physical network cost, per-note disk-write or A5 conclusion. '
        'Shared observation phases are not a matched recipient-verification primitive. All explicit limitations remain in the result and companion.\n\n'
        '## Artifacts\n\nThe exact11 payload files are hashed in files-sha256.json. Sanitized journals retain every recorded role event; free CLI diagnostic text is represented only by occurrence. '
        'No wallet key, request, address, amount, memo, plaintext note or private witness is selected. Originals and earlier candidates remain unchanged.\n').encode('ascii')


def candidate_bundle(run, directory, supervisor, freezes, hashes):
    trace_path = directory / 'driver/trace.json'
    trace = S.read_json(trace_path, private=True)
    checked = S.validate_trace(directory, run.manifest['run_id'], run.manifest_hash, run.manifest['mode'],
        supervisor['kind'], supervisor['plans']['wrapper_sha256'], freezes['expected_trace_provenance'])
    require(checked == supervisor['driver'], 'SUPERVISOR_DRIVER_READBACK_CHANGED')
    safe_trace = {key: trace[key] for key in ('schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'kind', 'plan_sha256',
        'provenance', 'arrival_start_ns', 'arrival_window_end_ns', 'global_drain_deadline_ns', 'finished_ns',
        'role_sequences', 'completed_roles', 'journal_event_count', 'journal_deliveries')}
    keys(trace['role_recorded_ns'], ROLES)
    safe_trace['role_recorded_ns'] = {role: integer(trace['role_recorded_ns'][role]) for role in ROLES}
    safe_trace['schema'] = 'cec-concurrent-sanitized-trace-v1'
    safe_trace['source_schema'] = trace['schema']
    safe_trace['actions'] = [action(row, trace['mode']) for row in trace['actions']]
    safe_trace['role_phases'] = [phase(item) for item in sequence(trace['role_phases'], 2048)]
    safe_trace['history'] = []
    for item in sequence(trace['history'], 240):
        keys(item, ('height', 'state_hash_hex', 'native_tip_hex', 'verified_ns'))
        safe_trace['history'].append({'height': integer(item['height'], 4096), 'verified_ns': integer(item['verified_ns']),
            'state_hash_hex': digest_value(item['state_hash_hex']), 'native_tip_hex': digest_value(item['native_tip_hex'])})
    safe_trace['scope'] = 'Sanitized complete collection. Original bounds/input JSON retained privately and bound by digest; raw outcomes/clocks are not rewritten.'
    setup_path = directory / 'driver/setup/trace.json'
    resource_path = directory / 'resources.json'
    setup = setup_projection(S.read_json(setup_path, private=True), trace)
    resources = resource_projection(S.read_json(resource_path, S.MAX_RESOURCE_JSON, True), supervisor, run.manifest)
    process_path = directory / 'process.json'
    process = S.read_json(process_path, private=True)
    driver = next(row for row in resources['lifecycle_task_io']['direct_children'] if row['role'] == 'driver')
    require(process['state'] == 'TERMINAL' and type(process['exit_code']) is int
            and process['exit_code'] == driver['exit_code'] == supervisor['driver_exit_code']
            and integer(process['pid']) == driver['pid'] and integer(process['start_ticks']) == driver['start_ticks']
            and process['cleanup']['live_members_after'] == [] and process['cleanup']['errors'] == [],
            'ACCOUNTING_DRIVER_PROCESS_BINDING')
    result, companion = aggregate(safe_trace, setup, resources, run.manifest)
    H.validate_original(result)
    template = ROOT.parent / 'CEC-v0-Specification-Pack/templates/experiment-report.md'
    require(S.sha(template) == TEMPLATE_SHA, 'ORIGINAL_TEMPLATE_CHANGED')
    hashes.update(driver_trace=S.sha(trace_path), driver_summary=S.sha(directory / 'driver/summary.json'),
                  setup_trace=S.sha(setup_path), resources=S.sha(resource_path), driver_process=S.sha(process_path))
    bundle = {'benchmark-result.json': encode(result), 'companion.json': encode(companion), 'trace.json': encode(safe_trace),
        'setup.json': encode(setup), 'resources.json': encode(resources), 'experiment-report.md': report(result, companion)}
    for role in ROLES:
        path = directory / ('driver/' + role + '.jsonl')
        hashes['journal/' + role] = S.sha(path)
        rows = [journal_record(H.parse(raw)) for raw in path.read_bytes().splitlines()]
        require(len(rows) == checked['journal_records'][role], 'SANITIZED_JOURNAL_CENSUS')
        bundle[role + '.jsonl'] = b''.join(json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n' for row in rows)
    identity = {'schema': 'cec-concurrent-calibration-identity-v1', 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
        **{key: run.manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'kind': trace['kind'], 'input_sha256': hashes, 'exporter_sha256': S.sha(Path(__file__)),
        'helper_sha256': {name: digest for name, (_, digest) in PINS.items()},
        'profile': freezes['profile'], 'driver_binary_sha256': freezes['driver_sha256'],
        'cgroup_io': resources['cgroup_io'],
        'expected_trace_provenance': freezes['expected_trace_provenance'], 'validated_resource_settings': run.manifest['resources'],
        'workload_sha256': supervisor['workload_sha256'], 'original_schema_sha256': H.SCHEMA_SHA,
        'original_template_sha256': TEMPLATE_SHA, 'source_tree_dirty': bool(run.manifest.get('dirty_tree')),
        'required_wallet_scan_groups': [13, 13]}
    bundle['identity.json'] = encode(identity)
    require(set(bundle) == PAYLOADS and all(len(raw) <= MAX_FILE for raw in bundle.values())
            and sum(map(len, bundle.values())) <= MAX_TOTAL, 'CANDIDATE_OUTPUT_BOUND')
    return bundle


def write_candidate(path, bundle):
    path.mkdir(mode=0o700)
    for name, raw in bundle.items():
        H.write_new(path / name, raw)
    H.write_new(path / 'files-sha256.json', encode({'schema': 'cec-private-concurrent-files-v1',
        'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'files_sha256': {name: sha(raw) for name, raw in bundle.items()}}))
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def combine(lab, run, directory, candidate, bundle, base):
    helper = E.helper
    base = S.canonical(base, SUPPORT / 'evidence/lab')
    core = helper.read_json(helper.source_file(base, 'report.json'))
    require(core['status'] == core['private_key_scan'] == 'PASS' and core['run_id'] == run.manifest['run_id']
        and core['output'] == str(base) and base.parent == SUPPORT / 'evidence/lab' / run.manifest['run_id'], 'BASE_CONTEXT')
    table_path = helper.source_file(candidate, 'files-sha256.json')
    require({path.name for path in candidate.iterdir()} == PAYLOADS | {'files-sha256.json'}, 'CANDIDATE_DIRECTORY_ALLOWLIST')
    table = helper.read_json(table_path)
    keys(table, ('schema', 'privacy_export_status', 'files_sha256'))
    require(table['schema'] == 'cec-private-concurrent-files-v1' and table['privacy_export_status'] == 'NOT_SCANNED_PRIVATE_STAGING'
        and set(table['files_sha256']) == PAYLOADS, 'CANDIDATE_ALLOWLIST')
    for name in PAYLOADS:
        source = helper.source_file(candidate, name)
        require(S.sha(source) == table['files_sha256'][name] == sha(bundle[name]), 'CANDIDATE_PROJECTION_CHANGED')
    require(type(core['files_sha256']) is dict and 1 <= len(core['files_sha256']) <= 4096
        and not any(name.startswith('benchmarks/') for name in core['files_sha256']), 'CORE_ALLOWLIST')
    supervisor = S.read_json(directory / 'result.json', private=True)
    replay_scope = E.validate_replay_bundle(base, core['files_sha256'], supervisor, run.manifest)
    prefix = 'benchmarks/' + directory.name + '/'
    files = {name: (helper.source_file(base, name), value) for name, value in core['files_sha256'].items()}
    files.update({prefix + name: (helper.source_file(candidate, name), expected) for name, expected in table['files_sha256'].items()})
    files[prefix + 'files-sha256.json'] = (table_path, S.sha(table_path))
    require(len(files) <= 4096 and sum(path.stat().st_size for path, _ in files.values()) <= MAX_TOTAL, 'COMBINED_BOUND')
    stage = run.path / 'evidence' / ('concurrent-export-staging-' + uuid.uuid4().hex)
    lab.new_directory(stage)
    destination, reserved = None, False
    try:
        patterns = helper.actual_patterns(lab, run)
        hashes, total = {}, 0
        for name, (source, expected) in sorted(files.items()):
            require(S.sha(source) == digest_value(expected), 'SOURCE_HASH_CHANGED')
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(source, target)
            require(S.sha(target) == expected, 'COPY_HASH_CHANGED')
            total += helper.scan(target, patterns)
            require(total <= MAX_TOTAL, 'COMBINED_SCAN_BOUND')
            hashes[name] = expected
        destination = SUPPORT / 'evidence/lab' / run.manifest['run_id'] / (
            time.strftime('%Y%m%dT%H%M%S', time.gmtime()) + '-concurrent-' + uuid.uuid4().hex[:8])
        result = {'status': 'PASS', 'run_id': run.manifest['run_id'], 'private_key_scan': 'PASS', 'files_sha256': hashes,
            'scope': 'Scanned core plus excluded concurrent calibration; no A4/A5 verdict.', 'replay_binding': replay_scope,
            'source_core_report_sha256': S.sha(base / 'report.json'), 'source_candidate_manifest_sha256': S.sha(table_path),
            'scanner_sha256': S.sha(Path(__file__)), 'bytes_scanned': total, 'matcher_count': len(patterns),
            'scan_scope': 'files_sha256 payload bytes counted; report separately scanned before placement',
            'wallet_derived_scan': 'NOT_RUN_FOR_THIS_EXPORT', 'required_wallet_scan_groups': [13, 13], 'output': str(destination)}
        report_raw = encode(result)
        lab.write_new(stage / 'report.json', report_raw)
        require(helper.scan(stage / 'report.json', patterns) + total <= MAX_TOTAL, 'COMBINED_SCAN_BOUND')
        require(not any(run.check_process(record) for record in run.processes()), 'RUN_RESTARTED_DURING_EXPORT')
        destination.parent.mkdir(parents=True, exist_ok=True)
        lab.new_directory(destination)
        reserved = True
        os.rename(stage, destination)
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        for name, expected in hashes.items():
            require(S.sha(destination / name) == expected, 'EXPORTED_HASH_CHANGED')
        require(S.sha(destination / 'report.json') == sha(report_raw)
            and helper.read_json(destination / 'report.json') == result, 'EXPORTED_REPORT_CHANGED')
        return result
    except BaseException:
        if reserved and destination.exists() and not stage.exists():
            os.rename(destination, stage)
        elif reserved and destination.exists() and stage.exists():
            destination.rmdir()  # Only our positively reserved, still-empty directory.
        if stage.exists():
            if (stage / 'report.json').exists():
                failed = helper.read_json(stage / 'report.json'); failed['status'] = 'FAIL'
                lab.atomic_json(stage / 'report.json', failed)
            lab.atomic_json(stage / 'EXPORT-FAILED.json', {'status': 'FAIL', 'retained_privately': True})
        raise


def stopped_context(supervisor, closeout, manifest, manifest_hash, result_hash):
    require(supervisor['schema'] == 'cec-concurrent-supervisor-v1' and supervisor['status'] == 'PASS'
        and type(supervisor['driver_exit_code']) is int and supervisor['driver_exit_code'] == 0
        and supervisor['run_id'] == manifest['run_id'] and supervisor['manifest_sha256'] == manifest_hash
        and supervisor['mode'] == manifest['mode'] and supervisor['cgroup_io_mode'] in {'required', 'unavailable'}
        and supervisor.get('lifecycle_task_io', {}).get('complete') is True,
        'COMPLETE_COLLECTION_REQUIRED')
    require(closeout['schema'] == 'cec-concurrent-closeout-v1' and closeout['status'] == 'PASS'
        and closeout['supervisor_result_status'] == 'PASS' and closeout['run_id'] == manifest['run_id']
        and closeout['cgroup_io_mode'] == supervisor['cgroup_io_mode']
        and closeout.get('lifecycle_accounting_complete') is True
        and closeout.get('resource_accounting_disposition') == 'MATCHING_LIFECYCLE_ACCOUNTING'
        and closeout['result_sha256'] == result_hash, 'STOPPED_CLOSEOUT_REQUIRED')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'combine'])
    for name in ('run-dir', 'driver-freeze', 'network-freeze'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('name', 'candidate-name'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--base-report', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    for name in (args.name, args.candidate_name):
        require(re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', name), 'BOUNDED_NAME')
    lab, run = S.load_reviewed_run(S.load_lifecycle(), args.run_dir)
    directory = S.canonical(run.path / 'evidence' / ('concurrent-' + args.name), run.path)
    with run.lock(False):
        require(not any(run.check_process(record) for record in run.processes()), 'RUN_NOT_STOPPED')
        supervisor = S.read_json(directory / 'result.json', private=True)
        closeout = S.read_json(directory / 'closeout.json', private=True)
        stopped_context(supervisor, closeout, run.manifest, run.manifest_hash, S.sha(directory / 'result.json'))
        before = supervisor['resource_contract_before']
        S.stopped_unit(S.systemd_properties(before['unit'], ['Id', 'LoadState', 'ActiveState', 'MainPID', 'InvocationID']), before)
        driver = S.read_json(S.canonical(args.driver_freeze, SUPPORT / 'evidence'))
        args.driver = Path(driver['binaries']['driver']['path'])
        for field in ('driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256'):
            setattr(args, field, supervisor['freezes'][field])
        _, freezes = S.load_freezes(args, run)
        require(freezes == supervisor['freezes'] and supervisor['supervisor_sha256'] == PINS['supervisor'][1]
            and supervisor['validated_resource_settings'] == run.manifest['resources'], 'FROZEN_SUPERVISOR_CONTEXT')
        replay = supervisor['verified_replay']
        require(replay['status'] == 'PASS' and replay['validators'] == 4 and 1 <= integer(replay['height'], 4096)
            and replay['verified']['status'] == 'VERIFIED_SIGNED_FULL_REPLAY', 'COMPLETE_REPLAY_REQUIRED')
        for filename, field in [('reference-plan.json', 'reference_sha256'), ('concurrent-plan.json', 'wrapper_sha256')]:
            plan = S.canonical(directory / 'private' / filename, run.path, True)
            require(S.sha(plan) == digest_value(supervisor['plans'][field]), 'PRIVATE_PLAN_CHANGED')
        hashes = {'run_manifest': run.manifest_hash, 'supervisor_result': S.sha(directory / 'result.json'),
            'closeout': S.sha(directory / 'closeout.json'), 'driver_freeze': args.driver_freeze_sha256,
            'network_freeze': args.network_freeze_sha256, 'private_reference_plan': supervisor['plans']['reference_sha256'],
            'private_wrapper_plan': supervisor['plans']['wrapper_sha256']}
        bundle = candidate_bundle(run, directory, supervisor, freezes, hashes)
        candidate = directory / ('candidate-summary-' + args.candidate_name)
        if args.action == 'prepare':
            require(args.base_report is None, 'PREPARE_HAS_NO_PUBLIC_EXPORT')
            write_candidate(candidate, bundle)
            output = {'status': 'PRIVATE_CANDIDATE_WRITTEN', 'run_id': run.manifest['run_id'], 'files': 12,
                      'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}
        else:
            require(args.base_report is not None, 'BASE_REPORT_REQUIRED')
            S.canonical(candidate, run.path)
            result = combine(lab, run, directory, candidate, bundle, args.base_report)
            output = {key: result[key] for key in ('status', 'run_id', 'output', 'private_key_scan', 'wallet_derived_scan')}
    print(json.dumps(output, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        print('CONCURRENT_EXPORT_FAILED_PRIVATE_DETAILS_SUPPRESSED', file=sys.stderr)
        raise SystemExit(1)
