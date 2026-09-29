#!/usr/bin/env python3
"""Project one recorded finite-load experiment into owner-only candidate files.

No native verification, HTTP, process control, wallet/secret reads or publication.
The separate closed-loop summarizer is unchanged; only pinned pure helpers are used.
"""
from __future__ import annotations

import argparse
import collections
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
HELPER_SHA = '42c41187a686ff386f8ec8470247a7507310e29d478a55b73a2480b21eaada6f'
LIFECYCLE_SHA = 'c8af24d756896f0e5fde2ac1d36eb6ef9127d8d6ddba0e1871e908c3f3f2c5c8'
PLAN_SHA = '625ddbe6ab5763ed7e65de4a0b64009a8c6f48523b531d480aa6e86b982e2e42'
PLAN_REVISION_SHA = '29530799a95d444ae5296d9299dc59a5829b1627f95a20fe54ffeb4847643779'
WORKLOAD_FREEZE_SHA = '9fc1b48dfa141ef44d371ed667392f0a0f781574efc41ea0d781f16b685068b3'
WORKLOAD_SHA = '61afb333d4a5baa5918ea50228d6403bc9278d0959b868bc9ac16d1ddb0059dc'
TEMPLATE_SHA = '21ebcb29004d5ab4b5c88fe2718849888d64e7cbe420191df41087d1f19049f6'


def helpers():
    path = ROOT / 'scripts/cec-benchmark-summary.py'
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != HELPER_SHA:
        raise ValueError('PINNED_HELPER_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_load_summary_helpers', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


H = helpers()
Invalid, require, keys = H.Invalid, H.require, H.keys
integer, boolean, digest_value, sequence = H.integer, H.boolean, H.digest_value, H.sequence
parse, encode, sha, quantiles = H.parse, H.encode, H.sha, H.quantiles
NS = 10**9
RESOURCES = dict(checkpoint_interval_ms=15000, proof_workers=2, verification_workers=1,
                 node_proof_threads=1, collector_workers=1, max_pending=4, max_per_peer=4,
                 request_timeout_ms=2000, engine_workers=1)
SCHEDULE_FIELDS = ('schema', 'kind', 'measured_actions', 'arrival_interval_ms', 'drain_seconds', 'retry_rounds')
STATES = {'SETUP', 'SETUP_FAILED', 'RUNNING', 'PASS', 'FAIL'}
OUTCOMES = H.OUTCOMES | {'ACTION_FAILED', 'INTERRUPTED_UNKNOWN', 'NOT_DISPATCHED_BEFORE_DEADLINE', 'PREPARED_NOT_SUBMITTED'}
SUBMISSION_CODES = H.API_CODES | {'OBSERVATION_DEADLINE'}
WALLET_STAGES = tuple(name for name in H.COMMAND_STAGES if name.startswith(('wallet_', 'native_'))
                      and name not in {'wallet_open_started', 'wallet_open_complete'})
MILESTONES = dict(admission_reported='admission_reported', reserved='rc_strictly_verified',
                  pc_observed='pc_strictly_verified', final='final_verified',
                  receiver_verified='native_recipient_verified', checkpointed='checkpoint_inclusion_verified',
                  spendable='target_notes_spendable')
LATENCY_MAP = dict(proof='native_proof', reservation='submit_to_rc', publication='submit_to_pc',
                   receiver_verification='receiver_native_verification', checkpoint_lag='final_to_checkpoint',
                   dependent_respend='dependent_final_to_final')
LIMITATIONS = [
    'One finite three-second scheduled burst and bounded drain; PASS means observation completed, not every action succeeded or A5 passed.',
    'Real-wallet and pre-generated genuine consensus-only classes remain separate; preparation before arrivals is excluded from consensus-only measured proof samples.',
    'All payment clocks use one Rust Instant. Supervisor resource clocks and their broader intervals are separate.',
    'The single native client performs receipt/certificate/recipient/signed-target observations after submission processing in both modes; latencies include observer scheduling delay.',
    'Control finality can be marked by independent signed inclusion; target readiness also verifies the request. A fallback without a primitive start has no recipient primitive duration.',
    'CLI receiver primitive excludes control signed-history synchronization and is not a matched complete-verification cost.',
    'Scheduled demand, actual offers/enqueue brackets, client starts, durable preparation, logical submissions and HTTP/retry attempts are distinct.',
    'Late milestones remain raw and censored. No admission response establishes money validity or finality; no timeout unlocks wallet inputs.',
    'Rates have explicit scheduled/eligible-observation denominators; no closed-loop rate formula or sustained-capacity conclusion is substituted.',
    'Nearest-rank raw samples are retained; with twelve completions p95 and p99 are the observed maximum, not reliable population tails.',
    'Drain selects actually submitted IDs lacking timely signed inclusion. Never-submitted preparation and unstarted demand remain separate.',
    'Sampled RSS, cgroup lifetime accounting, logical frame attempts and file lengths are not exact simultaneous memory, physical wire bytes or device writes.',
    'Native validity/replay is recorded by the pinned driver/supervisor, not independently re-executed by this JSON projection.',
    'Candidate only. Actual run-secret scans, stopped-process export checks and public publication remain separate.',
]


def same(left, right):
    """JSON equality preserving bool/integer/null types, unlike Python ==."""
    return encode(left) == encode(right)


def schedule_check(value):
    keys(value, SCHEDULE_FIELDS)
    require(value['schema'] == 'cec-finite-arrival-plan-v1' and value['kind'] in {'real_wallet', 'consensus_only'}, 'SCHEDULE_SCHEMA')
    require(all(type(value[k]) is int for k in ('measured_actions', 'arrival_interval_ms', 'drain_seconds', 'retry_rounds')), 'SCHEDULE_NUMBER')
    require((value['measured_actions'], value['arrival_interval_ms'], value['drain_seconds'], value['retry_rounds']) == (12, 250, 120, 2), 'PREDECLARED_SCHEDULE')


def source_name(name):
    return ('crates/cec-wallet/' + name if name.startswith('examples/') else
            'artifacts/' + name if name in {'crypto-profile.json', 'crypto-lock.json'} else
            'crates/' + name if name.startswith('cec-') else name)


def context(manifest, manifest_hash, supervisor, build, schedule):
    require(manifest['schema'] == 'cec-lab-manifest-v0' and supervisor['schema'] == 'cec-load-supervisor-v1', 'CONTEXT_SCHEMA')
    digest_value(manifest['run_id'], 32)
    digest_value(manifest_hash)
    for key in ('config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256'):
        digest_value(manifest[key])
    require(manifest['mode'] in {'cec', 'bft-control'} and supervisor['mode'] == manifest['mode']
            and supervisor['run_id'] == manifest['run_id'] and supervisor['manifest_sha256'] == manifest_hash, 'CONTEXT_IDENTITY')
    require(supervisor['status'] in {'PASS', 'FAIL'}, 'SUPERVISOR_NOT_TERMINAL')
    require(build['schema'] == 'cec-finite-load-frozen-build-v1', 'BUILD_SCHEMA')
    require(digest_value(supervisor['driver_sha256']) == digest_value(build['binaries']['driver']['sha256']), 'DRIVER_BUILD_IDENTITY')
    require(digest_value(supervisor['supervisor_sha256']) == build['source_sha256']['scripts/cec-bench-load.py'], 'SUPERVISOR_BUILD_IDENTITY')
    require(supervisor['lifecycle_helper_sha256'] == LIFECYCLE_SHA
            == build['source_sha256']['scripts/cec-bench-closed-loop.py'], 'LIFECYCLE_BUILD_IDENTITY')
    for name in ('node', 'wallet', 'generator', 'engine', 'helper'):
        require(digest_value(manifest['binaries'][name]['sha256']) == digest_value(build['binaries'][name]['sha256']), 'RUN_BINARY_IDENTITY')
    members = sequence(manifest['validators'], 4)
    require(len(members) == 4 and len({v['operator_id'] for v in members}) == 4, 'ROSTER')
    require(all(type(v['operator_id']) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', v['operator_id']) for v in members), 'ROSTER')
    require(same(manifest['resources'], RESOURCES) and same(supervisor['validated_resource_settings'], RESOURCES), 'RESOURCE_IDENTITY')
    require(all(type(v) is int for v in manifest['resources'].values()), 'RESOURCE_NUMBER')
    require(supervisor['planned_actions'] == 13 and supervisor['warmup_actions'] == 1 and supervisor['measured_actions'] == 12, 'POPULATION')
    for key in ('planned_actions', 'warmup_actions', 'measured_actions'):
        integer(supervisor[key], 16)
    require(digest_value(supervisor['workload_sha256']) == WORKLOAD_SHA, 'PREDECLARED_WORKLOAD')
    require(supervisor['kind'] in {'real_wallet', 'consensus_only'}, 'EXPERIMENT_CLASS')
    if schedule is not None:
        schedule_check(schedule)
        require(schedule['kind'] == supervisor['kind'], 'SCHEDULE_CLASS')
    elif supervisor['status'] == 'PASS':
        raise Invalid('MISSING_SCHEDULE')
    for key in ('Cargo.lock', 'artifacts/crypto-profile.json', 'artifacts/crypto-lock.json', 'artifacts/verification-key.bin'):
        digest_value(build['source_sha256'][key])
    for name in ('Cargo.lock', 'crypto-profile.json', 'crypto-lock.json', 'crypto-provenance.json'):
        source = name if name == 'Cargo.lock' else 'artifacts/'+name
        require(digest_value(build['profile'][name]) == build['source_sha256'][source], 'BUILD_PROFILE_MAPPING')


def trace_check(trace, manifest, manifest_hash, supervisor, build):
    keys(trace, ('schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance', 'bounds',
                 'setup_commands', 'initial_empty_wallet_checks', 'actions', 'summary'))
    require(trace['schema'] == 'cec-wallet-load-trace-v1' and trace['clock'] == 'single-process-Instant-origin-nanoseconds', 'LOAD_TRACE_SCHEMA')
    require(trace['state'] in STATES and trace['run_id'] == manifest['run_id']
            and trace['run_manifest_sha256'] == manifest_hash and trace['mode'] == manifest['mode'], 'TRACE_CONTEXT')
    p = keys(trace['provenance'], ('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features', 'load_module_sha256', 'load_entry_sha256'))
    require(p['executing_binary_sha256'] == supervisor['driver_sha256'], 'TRACE_BINARY_IDENTITY')
    keys(p['embedded_source_sha256'], H.SOURCE_NAMES)
    for name, value in p['embedded_source_sha256'].items():
        require(digest_value(value) == build['source_sha256'].get(source_name(name)), 'EMBEDDED_SOURCE_IDENTITY')
    for key, path in [('load_module_sha256', 'crates/cec-wallet/examples/load_driver/mod.rs'),
                      ('load_entry_sha256', 'crates/cec-wallet/examples/open_loop.rs')]:
        require(digest_value(p[key]) == build['source_sha256'][path], 'LOAD_SOURCE_IDENTITY')
    require(p['compiler_and_features'] == 'recorded_by_external_locked_build_manifest', 'PROVENANCE_SCHEMA')
    b = keys(trace['bounds'], ('kind', 'measured_actions', 'arrival_interval_ms', 'drain_seconds', 'client_queue_slots',
        'wallet_client_workers', 'library_proof_threads', 'retry_rounds', 'poll_interval_ms', 'max_polls_per_action',
        'artifact_timeout_ms', 'declared_resources', 'max_history_height', 'max_history_bytes',
        'production_cli_http_timeout_seconds', 'deadline_semantics', 'observation_schedule', 'scope'))
    expected = dict(kind=supervisor['kind'], measured_actions=12, arrival_interval_ms=250, drain_seconds=120,
                    client_queue_slots=12, wallet_client_workers=1, library_proof_threads=2, retry_rounds=2,
                    poll_interval_ms=250, max_polls_per_action=120, artifact_timeout_ms=2000,
                    max_history_height=4096, max_history_bytes=256*1024**2, production_cli_http_timeout_seconds=90)
    for name, value in expected.items():
        require(type(b[name]) is type(value) and b[name] == value, 'DRIVER_BOUND')
    require(same(b['declared_resources'], {k: RESOURCES[k] for k in H.TRACE_RESOURCE_NAMES}), 'TRACE_RESOURCE_IDENTITY')
    require(b['deadline_semantics'] == 'dispatch and observation boundary; late completion remains censored; no wallet unlock', 'DEADLINE_SEMANTICS')
    require(b['observation_schedule'] == 'all strict certificates, recipient and eligibility observations serialized in drain; no observation work between first submissions in either mode', 'OBSERVER_SCHEDULE')
    for cmd in sequence(trace['setup_commands'], 64):
        H.validate_command(cmd)
        require(cmd['command'] in {'scan', 'status'}, 'SETUP_COMMAND')
    empty = sequence(trace['initial_empty_wallet_checks'], 13)
    require(empty == list(range(len(empty))), 'INITIAL_EMPTY_POPULATION')
    actions = sequence(trace['actions'], 13)
    require(len(actions) == 13, 'ACTION_POPULATION')
    seen_tx = set()
    for index, action in enumerate(actions):
        action_check(action, index, manifest['mode'], supervisor['kind'])
        tx = action['tx_id_hex']
        if tx is not None:
            require(tx not in seen_tx, 'DUPLICATE_TRANSACTION')
            seen_tx.add(tx)
    if trace['state'] == 'PASS':
        require(empty == list(range(13)) and actions[0]['outcome'] == 'PASS', 'WARMUP_SETUP_INCOMPLETE')
        require(trace['summary'] == {'scope': 'finite arrival experiment; see load.json counts and censoring; no closed-loop throughput formula'}, 'LOAD_SUMMARY_SCHEMA')
    elif trace['summary'] is not None:
        require(trace['summary'] == {'scope': 'finite arrival experiment; see load.json counts and censoring; no closed-loop throughput formula'}, 'LOAD_SUMMARY_SCHEMA')
    return actions


def action_check(action, index, mode, kind):
    keys(action, ('sample', 'depends_on', 'started_ns', 'deadline_ns', 'finished_ns', 'outcome', 'failure_code',
                 'tx_id_hex', 'attempted', 'exact_retries', 'poll_count', 'in_flight_command', 'offsets_ns',
                 'commands', 'polls', 'artifact_sha256', 'artifact_bytes', 'checkpoint'))
    require(action['sample'] == ('warmup' if index == 0 else 'measured') and action['depends_on'] is None, 'ACTION_CLASS')
    require(action['outcome'] in OUTCOMES, 'ACTION_OUTCOME')
    boolean(action['attempted']); H.diagnostic(action['failure_code'])
    digest_value(action['tx_id_hex'], nullable=True)
    integer(action['exact_retries'], 2); integer(action['poll_count'], 120)
    require(action['in_flight_command'] in {None, 'send', 'retry', 'receive', 'scan', 'submit_prepared'}, 'IN_FLIGHT_COMMAND')
    start, deadline, finish = [integer(action[k], nullable=True) for k in ('started_ns', 'deadline_ns', 'finished_ns')]
    values = H.offsets(action['offsets_ns'], H.OBS)
    require(values['dependent_input_consumption_verified'] is None, 'NO_DEPENDENT_WORKLOAD')
    if start is not None:
        require(deadline is not None and (finish is None or finish >= start), 'ACTION_CLOCK')
        if index == 0:
            require(start < deadline <= start + 120*NS, 'WARMUP_DEADLINE')
    else:
        require(finish is None and not action['commands'] and not action['polls'] and not action['attempted'], 'UNSTARTED_ACTION')
    require(all(v is None or start is not None and v >= start and (finish is None or v <= finish) for v in values.values()), 'ACTION_STAGE_INTERVAL')
    commands = [H.validate_command(v) for v in sequence(action['commands'], 400)]
    previous = start
    for cmd in commands:
        H.validate_command_deadline(cmd, deadline)
        times = cmd['offsets_ns']
        require(previous is not None and times['command_started'] >= previous
                and (finish is None or times['command_finished'] <= finish), 'COMMAND_ACTION_INTERVAL')
        previous = times['command_finished']
        if cmd['tx_id_hex'] is not None:
            require(cmd['tx_id_hex'] == action['tx_id_hex'], 'COMMAND_TRANSACTION')
    send = [cmd for cmd in commands if cmd['command'] == 'send']
    require(len(send) <= 1 and (kind != 'consensus_only' or index == 0 or not send), 'SEND_POPULATION')
    if values['pending_journal_complete'] is not None:
        require(len(send) == 1 and values['pending_journal_complete'] == send[0]['offsets_ns']['wallet_journal_sync_complete'], 'JOURNAL_CLOCK')
    if send and send[0]['offsets_ns']['submit_request_started'] is not None:
        sync = send[0]['offsets_ns']['wallet_journal_sync_complete']
        require(sync is not None and sync <= send[0]['offsets_ns']['submit_request_started'], 'DURABLE_BEFORE_SUBMIT')
    for poll in sequence(action['polls'], 240):
        keys(poll, ('kind', 'started_ns', 'finished_ns', 'result'))
        require(poll['kind'] in {'reservation_certificate', 'receipt'} and poll['result'] in H.API_CODES, 'POLL_LABEL')
        require(start is not None and start <= integer(poll['started_ns']) <= integer(poll['finished_ns'])
                and (finish is None or poll['finished_ns'] <= finish), 'POLL_CLOCK')
    sizes = keys(action['artifact_bytes'], ('payment', 'reserve_certificate', 'publish_certificate', 'receipt'))
    hashes = keys(action['artifact_sha256'], (), sizes)
    for name, size in sizes.items():
        integer(size, 16*1024**2, nullable=True)
        require(size is None or size > 0, 'EMPTY_NATIVE_ARTIFACT')
        require((name in hashes) == (size is not None), 'ARTIFACT_PAIR')
        if name in hashes:
            digest_value(hashes[name])
    checkpoint = action['checkpoint']
    require((checkpoint is not None) == (values['checkpoint_inclusion_verified'] is not None), 'CHECKPOINT_PAIR')
    if checkpoint is not None:
        keys(checkpoint, ('height', 'entry_index', 'verified_tip_height', 'native_block_hash_hex', 'block_file_sha256', 'commit_file_sha256', 'state_hash_hex'))
        require(1 <= integer(checkpoint['height'], 4096) <= integer(checkpoint['verified_tip_height'], 4096), 'CHECKPOINT_HEIGHT')
        integer(checkpoint['entry_index'], 2**32-1)
        for key in ('native_block_hash_hex', 'block_file_sha256', 'commit_file_sha256', 'state_hash_hex'):
            digest_value(checkpoint[key])
    final, recipient, inclusion, spendable = [values[k] for k in ('final_verified', 'native_recipient_verified', 'checkpoint_inclusion_verified', 'target_notes_spendable')]
    receive_marks = [c['offsets_ns']['recipient_verification_complete'] for c in commands if c['command'] == 'receive' and c['succeeded']]
    receive_marks = [v for v in receive_marks if v is not None]
    if spendable is not None:
        require(inclusion is not None and inclusion <= spendable, 'TARGET_WITNESS_ORDER')
    if mode == 'bft-control':
        require(values['rc_strictly_verified'] is None and values['pc_strictly_verified'] is None and not action['polls']
                and all(sizes[k] is None for k in sizes if k != 'payment'), 'CONTROL_CEC_EVIDENCE')
        if final is not None:
            require(final in receive_marks or inclusion is not None and final == inclusion, 'CONTROL_FINALITY_CLOCK')
        if recipient is not None:
            require(recipient in receive_marks or spendable is not None and recipient == spendable, 'CONTROL_RECIPIENT_CLOCK')
        if inclusion is not None:
            require(final is not None and final <= inclusion, 'DELAYED_CONTROL_FINALITY')
        if spendable is not None:
            require(recipient is not None and recipient <= spendable, 'CONTROL_TARGET_RECIPIENT')
    else:
        rc, pc = values['rc_strictly_verified'], values['pc_strictly_verified']
        require(final == recipient, 'CEC_FINAL_RECIPIENT')
        if rc is not None:
            require(sizes['reserve_certificate'] is not None, 'RC_ARTIFACT')
        if pc is not None:
            require(rc is not None and rc <= pc and sizes['receipt'] is not None and sizes['publish_certificate'] is not None, 'PC_ARTIFACT')
        if final is not None:
            require(final in receive_marks and pc is not None and pc <= final, 'CEC_NATIVE_FINALITY')
    if final is not None or recipient is not None or inclusion is not None:
        require(action['tx_id_hex'] is not None and sizes['payment'] is not None, 'NATIVE_PAYMENT_REQUIRED')
    if action['outcome'] == 'PASS':
        require(finish is not None and action['attempted'] and action['failure_code'] is None and action['in_flight_command'] is None
                and all(H.timely(action, k) for k in ('final_verified', 'native_recipient_verified', 'checkpoint_inclusion_verified', 'target_notes_spendable')), 'FALSE_ACTION_PASS')


def arrivals_check(raw, count, start, spacing):
    require(len(raw) <= 65536, 'ARRIVAL_LOG_BOUND')
    offered, dispositions, safe, ended, clock = {}, {}, [], None, start
    lines = [line for line in raw.split(b'\n') if line]
    require(len(lines) <= 2*count + 1, 'ARRIVAL_LOG_COUNT')
    for line in lines:
        require(len(line) <= 1024 and ended is None, 'ARRIVAL_LINE_BOUND')
        value = parse(line)
        event = value['event']
        if event == 'ARRIVALS_ENDED':
            keys(value, ('event', 'observed_ns'))
            ended = integer(value['observed_ns'])
            require(len(offered) == len(dispositions) == count and ended >= clock, 'ARRIVAL_END')
            safe.append(value)
            continue
        if event == 'OFFERED':
            keys(value, ('event', 'arrival'))
            arrival = keys(value['arrival'], ('index', 'scheduled_ns', 'offered_ns'))
            index = integer(arrival['index'], count)
            expected = start + (index-1)*spacing
            require(index == len(offered)+1 and len(offered) == len(dispositions)
                    and integer(arrival['scheduled_ns']) == expected and integer(arrival['offered_ns']) >= max(clock, expected), 'ARRIVAL_ORDER')
            offered[index] = arrival
            clock = arrival['offered_ns']
            safe.append(value)
        else:
            require(event in {'ENQUEUED', 'CLIENT_QUEUE_FULL', 'CLIENT_STOPPED'}, 'ARRIVAL_EVENT')
            keys(value, ('event', 'index', 'enqueue_started_ns', 'enqueue_finished_ns', 'scope'))
            index = integer(value['index'], count)
            first, last = integer(value['enqueue_started_ns']), integer(value['enqueue_finished_ns'])
            require(index == len(offered) and index not in dispositions and index in offered
                    and clock <= first <= last, 'ENQUEUE_ORDER')
            dispositions[index] = value
            clock = last
            safe.append({k: value[k] for k in ('event', 'index', 'enqueue_started_ns', 'enqueue_finished_ns')})
    end = start + count*spacing
    actual = [v['offered_ns'] for v in offered.values()]
    enqueued = [v for v in dispositions.values() if v['event'] == 'ENQUEUED']
    census = dict(scheduled=count, actually_offered=len(offered), enqueued=len(enqueued),
                  client_queue_full=sum(v['event'] == 'CLIENT_QUEUE_FULL' for v in dispositions.values()),
                  client_stopped=sum(v['event'] == 'CLIENT_STOPPED' for v in dispositions.values()),
                  enqueue_disposition_unknown=len(offered)-len(dispositions),
                  first_actual_offer_ns=min(actual) if actual else None, last_actual_offer_ns=max(actual) if actual else None,
                  actual_offer_span_ns=max(actual)-min(actual) if actual else None,
                  max_offer_lateness_ns=max((v['offered_ns']-v['scheduled_ns'] for v in offered.values()), default=None),
                  offered_within_scheduled_window=sum(t < end for t in actual),
                  offered_at_or_after_window_end=sum(t >= end for t in actual),
                  enqueue_bracket_started_at_or_after_window_end=sum(v['enqueue_started_ns'] >= end for v in enqueued),
                  enqueue_bracket_straddled_window_end=sum(v['enqueue_started_ns'] < end <= v['enqueue_finished_ns'] for v in enqueued),
                  arrivals_ended_ns=ended, complete=ended is not None,
                  scope='actual scheduled/offered/enqueue observations; raw enqueue brackets do not claim a single exact dispatch instant')
    return census, safe, offered, dispositions


def submission_check(value, actions, direct=False):
    common = ('index', 'started_ns', 'finished_ns', 'admission_reported', 'code')
    if 'cutoff_observed_ns' in value:
        keys(value, common + ('cutoff_observed_ns', 'scope'))
        require(value['started_ns'] is None and value['finished_ns'] is None and value['admission_reported'] is False
                and value['code'] == 'OBSERVATION_DEADLINE', 'DISPATCH_CUTOFF')
        integer(value['cutoff_observed_ns'])
    elif direct:
        keys(value, common + ('invalid_evidence', 'tx_id_hex', 'scope'))
        digest_value(value['tx_id_hex'])
        boolean(value['invalid_evidence'])
    else:
        keys(value, common + ('invalid_evidence', 'command_succeeded'))
        boolean(value['invalid_evidence']); boolean(value['command_succeeded'])
    index = integer(value['index'], 12)
    require(index > 0, 'SUBMISSION_INDEX')
    action = actions[index]
    if 'cutoff_observed_ns' in value:
        require(action['deadline_ns'] is not None and value['cutoff_observed_ns'] >= action['deadline_ns'], 'EARLY_CUTOFF')
    first, last = integer(value['started_ns'], nullable=True), integer(value['finished_ns'], nullable=True)
    require((first is None) == (last is None), 'HTTP_PAIR')
    require(not direct or 'cutoff_observed_ns' in value or first is not None, 'MISSING_DIRECT_HTTP_CLOCK')
    if first is not None:
        require(action['started_ns'] is not None and action['started_ns'] <= first <= last
                and (action['finished_ns'] is None or last <= action['finished_ns']), 'SUBMISSION_CLOCK')
        require(action['attempted'], 'HTTP_WITHOUT_ATTEMPT')
    boolean(value['admission_reported'])
    require(not value['admission_reported'] or first is not None and value['code'] is None and not value.get('invalid_evidence'), 'ADMISSION_RESPONSE')
    require(value['code'] is None or value['code'] in SUBMISSION_CODES, 'SUBMISSION_CODE')
    if 'tx_id_hex' in value:
        require(value['tx_id_hex'] == action['tx_id_hex'], 'RETRY_TRANSACTION_CHANGED')
    if not direct and 'command_succeeded' in value:
        send = [c for c in action['commands'] if c['command'] == 'send']
        require(len(send) == 1, 'SEND_EVENT_COMMAND')
        c = send[0]
        require(first == c['offsets_ns']['submit_request_started'] and last == c['offsets_ns']['submit_request_complete']
                and value['command_succeeded'] == c['succeeded'] and value['code'] == c['error_code'], 'SEND_EVENT_DISAGREEMENT')
    return {key: value[key] for key in ('index', 'started_ns', 'finished_ns', 'admission_reported', 'code',
                                       'invalid_evidence', 'command_succeeded', 'tx_id_hex', 'cutoff_observed_ns') if key in value}


def event_counts(actions, firsts, retries):
    events = firsts + [row['submission'] for row in retries]
    actual = [e for e in events if e['started_ns'] is not None]
    submitted = {e['index'] for e in actual}
    selected = actions[1:]
    result = dict(planned=len(selected), logical_client_actions_attempted=sum(a['attempted'] for a in selected),
        wallet_send_commands=sum(c['command'] == 'send' for a in selected for c in a['commands']),
        logical_payments_actually_submitted=len(submitted), http_submit_attempts=len(actual),
        http_retry_attempts=sum(r['submission']['started_ns'] is not None for r in retries),
        submission_response_codes=dict(collections.Counter(e['code'] for e in events if e['code'] is not None)),
        payment_prepared=sum('payment' in a['artifact_sha256'] for a in selected),
        native_id_without_durable_readback=sum(a['tx_id_hex'] is not None and 'payment' not in a['artifact_sha256'] for a in selected),
        admission_reported=sum(H.timely(a, 'admission_reported') for a in selected),
        strict_rc=sum(H.timely(a, 'rc_strictly_verified') for a in selected),
        strict_pc=sum(H.timely(a, 'pc_strictly_verified') for a in selected),
        final=sum(H.timely(a, 'final_verified') for a in selected), checkpointed=sum(H.timely(a, 'checkpoint_inclusion_verified') for a in selected),
        spendable=sum(H.timely(a, 'target_notes_spendable') for a in selected),
        uncompleted_prepared=sum('payment' in a['artifact_sha256'] and not H.timely(a, 'checkpoint_inclusion_verified') for a in selected),
        locally_rejected=sum(a['outcome'] == 'LOCAL_REJECTED' for a in selected),
        invalid_evidence=sum(a['outcome'] == 'INVALID_EVIDENCE' for a in selected),
        other_action_failures=sum(a['outcome'] == 'ACTION_FAILED' for a in selected),
        interrupted_unknown=sum(a['outcome'] == 'INTERRUPTED_UNKNOWN' for a in selected),
        stalled=sum(a['outcome'] == 'POLL_LIMIT' for a in selected), timed_out=sum(a['outcome'] == 'TIMED_OUT' for a in selected),
        no_client_attempt=sum(not a['attempted'] for a in selected), not_actually_submitted=len(selected)-len(submitted),
        scope='invalid_evidence identifies rejected verification, not proof that an honest node caused it')
    return result, submitted


def drain_counts(actions, submitted, end):
    unresolved = sum(not H.timely(actions[i], 'checkpoint_inclusion_verified') for i in submitted)
    marks = [actions[i]['offsets_ns']['checkpoint_inclusion_verified'] for i in submitted
             if actions[i]['offsets_ns']['checkpoint_inclusion_verified'] is not None]
    return dict(selected_backlog='actually submitted logical payments without timely independently verified checkpoint inclusion',
        actually_submitted=len(submitted), unresolved_submitted=unresolved,
        prepared_not_submitted=sum('payment' in a['artifact_sha256'] and i not in submitted for i, a in enumerate(actions) if i),
        observed_drain_ns=None if unresolved else max(0, max(marks, default=end)-end),
        drain_is_censored=unresolved != 0,
        scope='local rejections and never-submitted prepared bytes are reported separately; no wallet lock is released')


def preparation_check(value, trace, kind, arrival_start):
    if value is None:
        require(kind != 'consensus_only' or arrival_start is None, 'MISSING_PREGENERATION')
        return None
    require(kind == 'consensus_only', 'UNEXPECTED_PREGENERATION')
    keys(value, ('schema', 'records', 'started_ns', 'deadline_ns', 'latest_completed_ns', 'distinct_native_nullifiers_verified', 'scope'))
    require(value['schema'] == 'cec-load-preparation-v1', 'PREPARATION_SCHEMA')
    started, deadline, finished = [integer(value[k]) for k in ('started_ns', 'deadline_ns', 'latest_completed_ns')]
    require(deadline == started + 300*NS and started <= finished, 'PREPARATION_INTERVAL')
    if arrival_start is not None:
        require(finished <= deadline and finished < arrival_start, 'PREGENERATION_BEFORE_ARRIVALS')
    rows, previous, samples = [], started, {k: [] for k in H.PRIMITIVES}
    for row in sequence(value['records'], 12):
        keys(row, ('index', 'preparation', 'scope'))
        index = integer(row['index'], 12)
        require(index == len(rows)+1, 'PREPARATION_INDEX')
        p = keys(row['preparation'], ('schema', 'clock', 'tx_id_hex', 'offsets_ns'))
        require(p['schema'] == 'cec-wallet-preparation-timings-v1' and p['clock'] == 'shared-process-monotonic-offsets', 'PREPARATION_CLOCK')
        require(digest_value(p['tx_id_hex']) == trace['actions'][index]['tx_id_hex']
                and 'payment' in trace['actions'][index]['artifact_sha256'], 'PREPARATION_DURABLE_IDENTITY')
        clocks = H.offsets(p['offsets_ns'], WALLET_STAGES)
        require(all(t is not None and previous <= t <= finished for t in clocks.values()), 'PREPARATION_TIMING')
        require(clocks['wallet_prepare_started'] <= min(clocks.values()) and max(clocks.values()) <= clocks['wallet_prepare_complete'], 'PREPARATION_ORDER')
        previous = clocks['wallet_prepare_complete']
        for name, (a, b) in H.PRIMITIVES.items():
            require(clocks[a] <= clocks[b], 'PREPARATION_STAGE_ORDER')
            samples[name].append(clocks[b]-clocks[a])
        rows.append({'index': index, 'tx_id_hex': p['tx_id_hex'], 'offsets_ns': clocks})
    require(integer(value['distinct_native_nullifiers_verified'], 24) == 2*len(rows), 'DISTINCT_NATIVE_INPUT_COUNT')
    if arrival_start is not None:
        require(len(rows) == 12, 'PREGENERATION_POPULATION')
    return {'started_ns': started, 'deadline_ns': deadline, 'latest_completed_ns': finished,
            'completed_after_preparation_deadline': finished > deadline, 'records': rows,
            'distinct_native_nullifiers_verified': value['distinct_native_nullifiers_verified'],
            'latencies': {k: quantiles(v) for k, v in samples.items()},
            'scope': 'genuine native preparation before arrivals; separate from consensus-only measured proof and submission intervals'}


def load_check(load, actions, supervisor, schedule, arrivals_raw):
    required = ('schema', 'state', 'kind', 'run_id', 'schedule_sha256', 'arrival_start_ns', 'arrival_window_end_ns',
                'drain_deadline_ns', 'arrivals', 'submissions', 'backlog_observations', 'retry_submissions', 'limitations')
    optional = ('scheduler_outcome', 'actual_arrivals', 'submission_processing_end_ns', 'finished_ns', 'all_measured_complete',
                'drain', 'counts', 'failure_code', 'failure_observed_ns', 'arrival_census_failure')
    keys(load, required, optional)
    require(load['schema'] == 'cec-finite-arrival-events-v1' and load['state'] in {'RUNNING', 'FAIL', 'OBSERVATION_COMPLETE'}, 'LOAD_SCHEMA')
    require(load['kind'] == supervisor['kind'] and load['run_id'] == supervisor['run_id']
            and digest_value(load['schedule_sha256']) == supervisor['schedule_sha256'], 'LOAD_CONTEXT')
    require(schedule is not None, 'MISSING_SCHEDULE')
    start, end, deadline = [integer(load[k]) for k in ('arrival_start_ns', 'arrival_window_end_ns', 'drain_deadline_ns')]
    require(end == start + 3*NS and deadline == end + 120*NS, 'LOAD_INTERVAL')
    require(all(a['deadline_ns'] == deadline for a in actions[1:]), 'COMMON_CUTOFF')
    require(actions[0]['outcome'] == 'PASS' and actions[0]['finished_ns'] < start, 'WARMUP_BEFORE_ARRIVALS')
    arrival_info = arrivals_check(arrivals_raw, 12, start, 250_000_000) if arrivals_raw is not None else None
    if 'actual_arrivals' in load:
        require(arrival_info is not None and same(load['actual_arrivals'], arrival_info[0]), 'ARRIVAL_CENSUS_DISAGREEMENT')
    dequeue, seen = [], set()
    for row in sequence(load['arrivals'], 12):
        keys(row, ('arrival', 'dequeued_ns'))
        a = keys(row['arrival'], ('index', 'scheduled_ns', 'offered_ns'))
        index = integer(a['index'], 12)
        require(arrival_info is not None and index not in seen and index in arrival_info[3]
                and arrival_info[3][index]['event'] == 'ENQUEUED' and a == arrival_info[2][index], 'DEQUEUED_ARRIVAL_IDENTITY')
        require(integer(row['dequeued_ns']) >= a['offered_ns'] and actions[index]['started_ns'] == a['offered_ns'], 'DEQUEUE_CLOCK')
        require(row['dequeued_ns'] >= arrival_info[3][index]['enqueue_started_ns'], 'DEQUEUE_BEFORE_ENQUEUE')
        require(not dequeue or index > dequeue[-1]['arrival']['index'] and row['dequeued_ns'] >= dequeue[-1]['dequeued_ns'], 'DEQUEUE_ORDER')
        seen.add(index); dequeue.append(row)
    # A trace save can precede the latest load save on failure. Do not invent a
    # complete event census when a recorded command has not reached this journal.
    firsts, retries, first_seen, retry_seen = [], [], set(), set()
    for event in sequence(load['submissions'], 12):
        safe = submission_check(event, actions, supervisor['kind'] == 'consensus_only')
        require(safe['index'] not in first_seen and safe['index'] in seen, 'FIRST_SUBMISSION_POPULATION')
        require(not firsts or safe['index'] > firsts[-1]['index'], 'FIRST_SUBMISSION_ORDER')
        dequeued_at = next(r['dequeued_ns'] for r in dequeue if r['arrival']['index'] == safe['index'])
        require(safe['started_ns'] is None or safe['started_ns'] >= dequeued_at, 'SUBMIT_BEFORE_DEQUEUE')
        first_seen.add(safe['index']); firsts.append(safe)
    last_round = 0
    for row in sequence(load['retry_submissions'], 24):
        keys(row, ('round', 'submission'))
        number = integer(row['round'], 1)
        event = submission_check(row['submission'], actions, True)
        identity = (number, event['index'])
        require(identity not in retry_seen and number >= last_round and 'payment' in actions[event['index']]['artifact_sha256'], 'RETRY_POPULATION')
        retry_seen.add(identity); last_round = number
        retries.append({'round': number, 'submission': event})
    events = firsts + [r['submission'] for r in retries]
    for i, action in enumerate(actions[1:], 1):
        expected_retries = sum(r['submission']['index'] == i and r['submission']['started_ns'] is not None for r in retries)
        require(action['exact_retries'] == expected_retries, 'EXACT_RETRY_COUNT')
        admitted = [e['finished_ns'] for e in events if e['index'] == i and e['admission_reported']]
        if action['offsets_ns']['admission_reported'] is not None:
            observed = action['offsets_ns']['admission_reported']
            command_observed = any(c['command'] == 'send' and c['succeeded']
                                   and c['offsets_ns']['submit_request_complete'] == observed for c in action['commands'])
            require(admitted and observed == min(admitted)
                    or load['state'] != 'OBSERVATION_COMPLETE' and not admitted and command_observed, 'ADMISSION_CLOCK')
    recorded, submitted = event_counts(actions, firsts, retries)
    if 'counts' in load:
        require(same(load['counts'], recorded), 'LOAD_COUNT_DISAGREEMENT')
    drain = drain_counts(actions, submitted, end)
    if 'drain' in load:
        require(same(load['drain'], drain), 'DRAIN_CENSUS_DISAGREEMENT')
    terminal = load.get('finished_ns') if load['state'] == 'OBSERVATION_COMPLETE' else load.get('failure_observed_ns')
    integer(terminal, nullable=True)
    if terminal is not None:
        require(terminal >= start, 'TERMINAL_CLOCK')
    phase_end = integer(load.get('submission_processing_end_ns'), nullable=True)
    if phase_end is not None:
        require(phase_end >= start and (terminal is None or phase_end <= terminal), 'SUBMISSION_PHASE_CLOCK')
        require(all(e['finished_ns'] is None or e['finished_ns'] <= phase_end for e in firsts), 'FIRST_SUBMISSION_PHASE')
        require(all(r['submission']['started_ns'] is None or r['submission']['started_ns'] >= phase_end for r in retries), 'RETRY_PHASE')
    if terminal is not None:
        require(all(a['finished_ns'] is None or a['finished_ns'] <= terminal for a in actions[1:]), 'ACTION_AFTER_TERMINAL')
        require(all(e['finished_ns'] is None or e['finished_ns'] <= terminal for e in events), 'HTTP_AFTER_TERMINAL')
        require(arrival_info is None or arrival_info[0]['arrivals_ended_ns'] is None
                or arrival_info[0]['arrivals_ended_ns'] <= terminal, 'ARRIVALS_AFTER_TERMINAL')
    backlog = []
    previous = start
    for row in sequence(load['backlog_observations'], 1453):
        if 'scheduled_arrivals_due' in row:
            keys(row, ('observed_ns', 'scheduled_arrivals_due', 'client_dequeued', 'scope'))
            due = integer(row['scheduled_arrivals_due'], 12)
            count = integer(row['client_dequeued'], 12)
            require(due >= count, 'PLANNED_CLIENT_BACKLOG')
            safe = {'scheduled_arrivals_due': due, 'client_dequeued': count, 'planned_due_minus_dequeued': due-count}
        else:
            keys(row, ('observed_ns', 'prepared_without_verified_completion', 'scope'))
            safe = {'prepared_without_verified_completion': integer(row['prepared_without_verified_completion'], 12)}
        observed = integer(row['observed_ns'])
        require(observed >= previous and (terminal is None or observed <= terminal), 'BACKLOG_CLOCK')
        previous = observed; backlog.append({'observed_ns': observed, **safe})
    complete = load.get('all_measured_complete')
    if complete is not None:
        boolean(complete)
        require(complete == all(a['outcome'] == 'PASS' for a in actions[1:]), 'ALL_COMPLETED_ACCOUNTING')
    if load['state'] == 'OBSERVATION_COMPLETE':
        require(terminal is not None and phase_end is not None and arrival_info is not None and arrival_info[0]['complete']
                and 'counts' in load and 'drain' in load and complete is not None, 'INCOMPLETE_OBSERVATION_RECORD')
        require(not any(k in load for k in ('failure_code', 'failure_observed_ns', 'arrival_census_failure')), 'FALSE_OBSERVATION_COMPLETE')
        require(not any(a['outcome'] in {'RUNNING', 'NOT_STARTED', 'INVALID_EVIDENCE', 'ACTION_FAILED', 'INTERRUPTED_UNKNOWN'} for a in actions[1:]), 'INVALID_COMPLETE_ACTIONS')
    if 'scheduler_outcome' in load:
        keys(load['scheduler_outcome'], ('completed', 'failure_code'))
        boolean(load['scheduler_outcome']['completed']); H.diagnostic(load['scheduler_outcome']['failure_code'])
        if load['state'] == 'OBSERVATION_COMPLETE':
            require(load['scheduler_outcome']['completed'] and load['scheduler_outcome']['failure_code'] is None, 'SCHEDULER_INCOMPLETE')
    command_requests = [(i, c['offsets_ns']['submit_request_started']) for i, a in enumerate(actions) if i
                        for c in a['commands'] if c['command'] == 'send' and c['offsets_ns']['submit_request_started'] is not None]
    saved_requests = {(e['index'], e['started_ns']) for e in firsts if e['started_ns'] is not None}
    unmatched = [{'index': i, 'submit_request_started_ns': at} for i, at in command_requests if (i, at) not in saved_requests]
    if load['state'] == 'OBSERVATION_COMPLETE':
        require(not unmatched, 'MISSING_COMPLETED_HTTP_EVENT')
        require(all(i in submitted for i, a in enumerate(actions) if i and a['outcome'] == 'PASS'), 'PASS_WITHOUT_ACTUAL_SUBMISSION')
    return {'state': load['state'], 'arrival_start_ns': start, 'arrival_window_end_ns': end,
            'drain_deadline_ns': deadline, 'terminal_observed_ns': terminal,
            'eligible_observation_end_ns': min(terminal, deadline) if terminal is not None else None,
            'submission_processing_end_ns': phase_end, 'all_measured_complete': complete,
            'failure_recorded': 'failure_code' in load, 'arrival_census_failure_recorded': 'arrival_census_failure' in load,
            'scheduler_completed': load.get('scheduler_outcome', {}).get('completed'),
            'actual_arrivals': arrival_info[0] if arrival_info else None, 'arrival_records': arrival_info[1] if arrival_info else None,
            'dequeued_arrivals': dequeue, 'first_submissions': firsts, 'retry_submissions': retries,
            'recorded_driver_counts': recorded, 'recorded_driver_drain': drain,
            'backlog_observations': backlog,
            'submission_event_census_complete': load['state'] == 'OBSERVATION_COMPLETE',
            'completed_send_commands_without_saved_load_event': unmatched,
            'submission_count_scope': 'saved completed event census; interrupted in-flight attempts and unmatched command records remain explicitly unknown'}, submitted


def timings(actions, firsts=None):
    raw = {key: [] for key in (*H.PRIMITIVES, *H.SUBMIT_FINISH, 'receiver_native_verification',
                               'rc_to_pc', 'final_to_checkpoint', 'final_to_target_spendable', 'dependent_final_to_final')}
    by_index = {e['index']: e['started_ns'] for e in firsts or [] if e['started_ns'] is not None}
    primitive_missing = 0
    for index, action in actions:
        send = next((c for c in action['commands'] if c['command'] == 'send'), None)
        clock = send['offsets_ns'] if send else {}
        submitted = by_index.get(index, clock.get('submit_request_started'))
        values = action['offsets_ns']
        pairs = {name: (clock.get(start), clock.get(end)) for name, (start, end) in H.PRIMITIVES.items()}
        pairs.update({name: (submitted, values[end]) for name, end in H.SUBMIT_FINISH.items()})
        receive = next((c for c in action['commands'] if c['command'] == 'receive' and c['succeeded']
                        and c['offsets_ns']['recipient_verification_complete'] == values['native_recipient_verified']), None)
        if values['native_recipient_verified'] is not None and receive is None:
            primitive_missing += 1
        pairs.update(receiver_native_verification=(receive['offsets_ns']['recipient_verification_started'] if receive else None,
                                                   values['native_recipient_verified']),
                     rc_to_pc=(values['rc_strictly_verified'], values['pc_strictly_verified']),
                     final_to_checkpoint=(values['final_verified'], values['checkpoint_inclusion_verified']),
                     final_to_target_spendable=(values['final_verified'], values['target_notes_spendable']))
        for name, (start, finish) in pairs.items():
            if start is None or finish is None or action['deadline_ns'] is None or finish > action['deadline_ns']:
                continue
            if finish < start:
                require(name in {'final_to_checkpoint', 'final_to_target_spendable'}, 'NEGATIVE_LATENCY')
                continue
            raw[name].append(finish-start)
    return {'latencies': {name: quantiles(values) for name, values in raw.items()},
            'recipient_verified_without_recorded_primitive_start': primitive_missing}


def population(actions, sample, detail=None):
    selected = [(i, a) for i, a in enumerate(actions) if a['sample'] == sample]
    total = {'planned': len(selected), 'attempted': sum(a['attempted'] for _, a in selected)}
    total.update({name: sum(H.timely(a, stage) for _, a in selected) for name, stage in MILESTONES.items()})
    for name, outcome in [('locally_rejected', 'LOCAL_REJECTED'), ('invalid', 'INVALID_EVIDENCE'), ('stalled', 'POLL_LIMIT'),
                          ('timed_out', 'TIMED_OUT'), ('other_action_failures', 'ACTION_FAILED'), ('interrupted_unknown', 'INTERRUPTED_UNKNOWN'),
                          ('passed', 'PASS'), ('not_dispatched_before_deadline', 'NOT_DISPATCHED_BEFORE_DEADLINE')]:
        total[name] = sum(a['outcome'] == outcome for _, a in selected)
    total.update(not_attempted=sum(not a['attempted'] for _, a in selected),
                 in_flight_unknown=sum(a['in_flight_command'] is not None for _, a in selected),
                 unfinished_action_clocks=sum(a['started_ns'] is not None and a['finished_ns'] is None for _, a in selected),
                 late_observed_stages=sum(sum(t is not None and a['deadline_ns'] is not None and t > a['deadline_ns']
                                               for t in a['offsets_ns'].values()) for _, a in selected))
    result = {'counts': total,
              'count_scope': 'recorded action flags and native observations; false attempted/no-client-attempt flags do not exclude unrecorded in-flight work after interruption',
              'trace_action_census_complete': detail['submission_event_census_complete'] if detail and sample == 'measured' else None,
              **timings(selected, detail['first_submissions'] if detail and sample == 'measured' else None)}
    if sample == 'warmup':
        action = selected[0][1] if selected else None
        result['action_interval_ns'] = (action['finished_ns']-action['started_ns'] if action and action['started_ns'] is not None and action['finished_ns'] is not None else None)
    return result


def load_rates(actions, detail, submitted):
    if detail is None:
        return None
    start, end, stop, deadline = [detail[k] for k in ('arrival_start_ns', 'arrival_window_end_ns', 'eligible_observation_end_ns', 'drain_deadline_ns')]
    measured = actions[1:]
    census_complete = detail.get('submission_event_census_complete') is True
    actual = [e for e in detail['first_submissions'] if e['started_ns'] is not None]
    submit_times = [e['started_ns'] for e in actual]
    span = max(submit_times)-min(submit_times) if submit_times else None
    population = {}
    scheduled_complete = stop is not None and stop >= end
    for name, stage in MILESTONES.items():
        marks = [a['offsets_ns'][stage] for a in measured if a['offsets_ns'][stage] is not None]
        inside = sum(start <= t < end for t in marks)
        observed = sum(start <= t <= stop for t in marks) if stop is not None else None
        population[name] = {'during_scheduled_window': inside, 'per_scheduled_second': inside*NS/(end-start) if scheduled_complete else None,
                            'during_eligible_observation': observed,
                            'per_eligible_observation_second': observed*NS/(stop-start) if stop is not None and stop > start else None}
    requests = [e for e in detail['first_submissions'] + [r['submission'] for r in detail['retry_submissions']] if e['started_ns'] is not None]
    first_within = sum(start <= t < end for t in submit_times)
    observed_firsts = sum(start <= t <= stop for t in submit_times) if stop is not None else None
    drain = detail['recorded_driver_drain']
    # An incomplete journal cannot establish the actual submitted population.
    # Keep saved-event projection elsewhere; do not turn its empty set into a
    # claim that the network backlog drained or that no request was made.
    drain_bound = max(0, stop-end) if stop is not None else None
    effective_drain = {**drain, 'right_censor_observed_bound_ns': drain_bound if drain['drain_is_censored'] else None,
                      'planned_drain_bound_ns': deadline-end,
                      'timely_checkpointed_submitted': len(submitted)-drain['unresolved_submitted'],
                      'all_submitted_checkpointed': drain['unresolved_submitted'] == 0,
                      'scheduled_not_actually_submitted': 12-len(submitted), 'backlog_empty_selection': not submitted,
                      'population_status': 'COMPLETE_SAVED_SUBMISSION_CENSUS'}
    if not census_complete:
        for key in ('actually_submitted', 'unresolved_submitted', 'prepared_not_submitted', 'observed_drain_ns',
                    'drain_is_censored', 'right_censor_observed_bound_ns', 'timely_checkpointed_submitted',
                    'all_submitted_checkpointed', 'scheduled_not_actually_submitted', 'backlog_empty_selection'):
            effective_drain[key] = None
        effective_drain['population_status'] = 'UNKNOWN_SUBMISSION_POPULATION'
        effective_drain['scope'] = 'incomplete submission census; effective backlog/drain/completion are unknown; saved-event projection is retained separately'
    return {'scheduled_window_ns': end-start, 'eligible_observation_ns': stop-start if stop is not None else None,
            'scheduled_window_fully_observed': scheduled_complete,
            'submission_census_complete': census_complete,
            'eligible_observation_interval': {'start_ns': start, 'end_ns': stop,
                                            'rule': 'scheduled arrival_start through min(terminal observation, common drain deadline)'},
            'planned_arrivals': 12, 'planned_arrivals_per_second': 12*NS/(end-start),
            'completion_rates': population,
            'actual_first_submissions': len(actual) if census_complete else None,
            'recorded_first_submissions': len(actual),
            'first_submissions_within_scheduled_window': first_within,
            'first_submissions_at_or_after_window_end': sum(t >= end for t in submit_times),
            'first_submissions_after_cutoff': sum(t > deadline for t in submit_times),
            'first_submission_shortfall_during_scheduled_window': 12-first_within if census_complete else None,
            'first_submission_rate_over_scheduled_seconds': first_within*NS/(end-start) if scheduled_complete and census_complete else None,
            'first_submissions_during_eligible_observation': observed_firsts,
            'first_submission_rate_over_eligible_observation_seconds': observed_firsts*NS/(stop-start) if census_complete and stop is not None and stop > start else None,
            'actual_first_submit_span_ns': span,
            'interarrival_rate_over_first_to_last_span': (len(actual)-1)*NS/span if span and census_complete else None,
            'actual_first_submit_offsets_ns': submit_times,
            'http_attempts_after_cutoff': sum(e['started_ns'] > deadline for e in requests),
            'http_completions_after_cutoff': sum(e['finished_ns'] > deadline for e in requests),
            'late_terminal_work_ns': max(0, detail['terminal_observed_ns']-deadline) if detail['terminal_observed_ns'] is not None else None,
            'drain': effective_drain,
            'sustained_throughput': None, 'physical_wire_bytes': None,
            'scope': 'observed finite-burst rates; incomplete event census gives lower-bound recorded requests, not total population; actual intervals and client shortfall are not node capacity'}


def supervisor_safe(value, manifest):
    # Reuse the fixed resource/replay projection after admitting this version's
    # terminal FAIL state; no arbitrary diagnostics or paths enter the result.
    proxy = dict(value)
    if proxy.get('driver_state') == 'FAIL':
        proxy['driver_state'] = 'INCOMPLETE'
    result = H.supervisor_observation(proxy, manifest)
    result['schema'] = 'cec-sanitized-load-supervisor-v1'
    if value.get('driver_state') == 'FAIL':
        result['driver_state'] = 'FAIL'
    result['kind'] = value['kind']
    if value.get('all_measured_complete') is not None:
        boolean(value['all_measured_complete'])
    result['all_measured_complete'] = value.get('all_measured_complete')
    return result


def aggregate(manifest, manifest_hash, supervisor, trace, load, resources, build, schedule,
              arrivals_raw=None, preparation=None):
    context(manifest, manifest_hash, supervisor, build, schedule)
    actions = trace_check(trace, manifest, manifest_hash, supervisor, build) if trace is not None else []
    require(load is None or trace is not None, 'LOAD_WITHOUT_TRACE')
    detail, submitted = load_check(load, actions, supervisor, schedule, arrivals_raw) if load is not None else (None, set())
    pregeneration = preparation_check(preparation, trace, supervisor['kind'], detail['arrival_start_ns'] if detail else None)
    if supervisor['status'] == 'PASS':
        require(trace is not None and trace['state'] == 'PASS' and detail is not None and detail['state'] == 'OBSERVATION_COMPLETE'
                and supervisor.get('driver_exit_code') == 0 and supervisor.get('driver_state') == 'PASS' and resources is not None, 'FALSE_SUPERVISOR_PASS')
        require(supervisor.get('all_measured_complete') == detail['all_measured_complete'], 'SUPERVISOR_COMPLETION')
        require(not any(k in supervisor for k in ('failure_code', 'cleanup_error', 'evidence_error', 'termination_signal')), 'FAILED_SUPERVISOR_PASS')
        stopped = supervisor.get('stopped', {})
        require(stopped.get('status') == 'STOPPED' and stopped.get('history_preserved') is True
                and stopped.get('run_id') == manifest['run_id'], 'STOPPED_HISTORY_REQUIRED')
        replay = supervisor.get('verified_replay', {})
        require(replay.get('status') == 'PASS' and replay.get('validators') == 4, 'FULL_REPLAY_REQUIRED')
        integer(replay['height'], 4096)
        require(all(a['checkpoint'] is None or a['checkpoint']['verified_tip_height'] <= replay['height'] for a in actions), 'REPLAY_HEIGHT')
    safe_supervisor = supervisor_safe(supervisor, manifest)
    populations = {sample: population(actions, sample, detail) for sample in ('warmup', 'measured')}
    if not actions:
        for sample, pop in populations.items():
            pop['counts'] = dict.fromkeys(pop['counts'])
            pop['counts']['planned'] = supervisor[sample+'_actions']
    rates = load_rates(actions, detail, submitted)
    counts = populations['measured']['counts']
    commit = manifest.get('code_commit')
    require(commit is None or type(commit) is str and re.fullmatch('[0-9a-f]{40}', commit), 'COMMIT_ENCODING')
    mapping = dict(attempted='attempted', admitted='admission_reported', reserved='reserved', final='final',
                   receiver_verified='receiver_verified', checkpointed='checkpointed', respendable='spendable',
                   rejected='locally_rejected', stalled='stalled', timed_out='timed_out')
    summary = {'schema_version': 'cec-benchmark-result-v0', 'status': supervisor['status'], 'run_id': manifest['run_id'],
               'mode': manifest['mode'], 'config_hash_hex': manifest['config_hash_hex'], 'code_commit': commit,
               'measurement_seconds': rates['eligible_observation_ns']/NS if rates and rates['eligible_observation_ns'] is not None else None,
               'counts': {k: counts[v] for k, v in mapping.items()},
               'latencies': {k: H.schema_latency(populations['measured']['latencies'][v]) for k, v in LATENCY_MAP.items()},
               'resources': dict.fromkeys(('cpu_seconds', 'peak_rss_bytes', 'wire_bytes', 'logical_retained_bytes', 'physical_storage_bytes')),
               'limitations': LIMITATIONS, 'evidence_paths': ['companion.json', 'identity.json', 'experiment-report.md']}
    companion = {'schema': 'cec-finite-load-summary-v1', 'status': supervisor['status'], 'run_id': manifest['run_id'],
                 'mode': manifest['mode'], 'kind': supervisor['kind'],
                 **{k: manifest[k] for k in ('config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
                 'trace_missing': trace is None, 'load_missing': load is None, 'trace_state': trace['state'] if trace else None,
                 'quantile_method': 'nearest_rank', 'populations': populations,
                 'actions': H.safe_actions(actions), 'arrivals_and_load': detail, 'rates_and_drain': rates,
                 'pre_generation': pregeneration, 'supervisor': safe_supervisor,
                 'resources': H.resource_summary(resources, supervisor, manifest),
                 'driver_bounds': ({k: v for k, v in trace['bounds'].items() if k != 'scope'} if trace else None),
                 'setup_commands': [{k: c[k] for k in ('command', 'succeeded', 'tx_id_hex', 'offsets_ns')}
                                    for c in trace['setup_commands']] if trace else [],
                 'initial_empty_wallet_checks': trace['initial_empty_wallet_checks'] if trace else [],
                 'schema_latency_mapping': LATENCY_MAP, 'limitations': LIMITATIONS,
                 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}
    return summary, companion


def report(summary, companion, identity):
    rows = '\n'.join(f'| {name} | {value["samples"]} | {value["median_ms"]} | {value["p95_ms"]} | {value["p99_ms"]} |'
                     for name, value in summary['latencies'].items())
    counts = '\n'.join(f'- {key}: {value if value is not None else "unmeasured"}' for key, value in summary['counts'].items())
    return (f'# CEC-v0 experiment report\n\nStatus: {summary["status"]} for finite observation; A5 remains unmet.\n\n'
        '## Identity and reproducibility\n\n'
        f'Run `{summary["run_id"]}`, mode `{summary["mode"]}`, class **{companion["kind"]}**. '
        f'Configuration `{summary["config_hash_hex"]}`; recorded commit `{summary["code_commit"]}`. '
        'Exact source/compiler/build/lock/profile/genesis/workload/schedule/input hashes are bound by [identity.json](identity.json). '
        'Private wallet paths, requests, quantities and source diagnostic strings are omitted. A commit does not imply a clean tree.\n\n'
        '## Question and hypothesis\n\n'
        'Observe the predeclared twelve-payment finite burst with independently scheduled arrivals, one native client and bounded admission/drain. '
        'Real wallet generation and pre-generated genuine consensus-only submission are separate classes. No target performance number is a pass condition.\n\n'
        '## Execution\n\n'
        'One warmup precedes twelve measured arrivals scheduled 250 ms apart in a three-second half-open window, followed by at most 120 seconds drain. '
        'Every payment uses genuine native money checks and reference durable wallet/ledger paths. Consensus-only preparation precedes arrivals and is retained separately. '
        f'The eligible observed interval is {summary["measurement_seconds"]} seconds, from scheduled arrival start through min(terminal observation, common cutoff). '
        'Actual offer/enqueue brackets, dequeue clocks, HTTP attempts/retries, late work and censoring are explicit in [companion.json](companion.json). '
        'Supervisor setup/preparation/resource/replay/cleanup intervals are separate. Exact invocations and workload inputs remain in private owner evidence.\n\n'
        '## Outcomes\n\n'+counts+'\n\n'
        '| Metric | Samples | Median ms | p95 ms | p99 ms |\n|---|---:|---:|---:|---:|\n'+rows+'\n\n'
        'PASS can include pending, unattempted, rejected or censored payments; inspect all raw counts. Admission is not finality. '
        'Control independent inclusion supplies finality; a completed exact target check can supply recipient verification without a recorded primitive start. '
        'That primitive remains null/unsampled, never zero. Complete intended-vs-actual rates, client/node backlog scopes and selected drain accounting are in the companion.\n\n'
        '## Correctness and privacy checks\n\n'
        'The tool checks recorded hashes, scope, native milestone/replay consistency and independent integer accounting. It executes no native verifier. '
        'Supervisor PASS requires stopped preserved history and complete recorded four-validator signed replay. '
        '**Private candidate only: actual run-secret scanning, independent review and export remain pending.**\n\n'
        '## Interpretation\n\n'+'\n'.join('- '+line for line in LIMITATIONS)+'\n\n'
        '## Artifacts\n\n'
        '[benchmark-result.json](benchmark-result.json) uses the unchanged original schema. [companion.json](companion.json) retains bounded raw clocks and separate populations. '
        '[identity.json](identity.json) binds inputs. [files-sha256.json](files-sha256.json) hashes the four candidate files. '
        'Original runs and earlier candidates are preserved.\n').encode('ascii')


def read_build(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path and path.is_relative_to((ROOT.parent/'cec-support/evidence').resolve()), 'BUILD_EVIDENCE_BOUNDARY')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_size <= H.MAX_JSON, 'BUILD_BOUND')
        raw = file.read(H.MAX_JSON+1)
    return parse(raw), sha(raw)


def write_candidate(directory, bundle):
    directory.mkdir(mode=0o700)
    for name, raw in bundle.items():
        H.write_new(directory/name, raw)
    H.write_new(directory/'files-sha256.json', encode({'schema': 'cec-private-summary-files-v0',
                 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
                 'files_sha256': {name: sha(raw) for name, raw in bundle.items()}}))
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', type=Path, required=True)
    parser.add_argument('--name', required=True)
    parser.add_argument('--candidate-name', required=True)
    parser.add_argument('--build-manifest', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    for value in (args.name, args.candidate_name):
        require(re.fullmatch('[a-z0-9][a-z0-9-]{0,63}', value), 'BOUNDED_LABEL')
    root = (ROOT/'.local').resolve(strict=True)
    run = args.run_dir.absolute()
    H.private_path(root, run, True)
    directory = run/'evidence'/('finite-load-'+args.name)
    H.private_path(run, directory, True)
    H.private_path(run, run/'operation.lock')
    hashes = {}
    def load(label, relative, optional=False, raw=False, maximum=H.MAX_JSON):
        path = run/relative
        if optional and not path.exists():
            return None
        data = H.read_private(run, path, maximum)
        hashes[label] = sha(data)
        return data if raw else parse(data)
    with (run/'operation.lock').open('rb') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        manifest = load('run_manifest', 'manifest.json')
        sentinel = load('run_sentinel', 'RUN-SENTINEL.json')
        require(H.read_private(run, run/'manifest.sha256', 65).strip().decode('ascii') == hashes['run_manifest'], 'MANIFEST_HASH')
        require(sentinel['schema'] == 'cec-lab-run-v0' and sentinel['canonical_path'] == str(run)
                and sentinel['run_id'] == manifest['run_id'] and manifest['canonical_path'] == str(run)
                and manifest['sentinel_sha256'] == hashes['run_sentinel'], 'RUN_SENTINEL')
        prefix = directory.relative_to(run)
        supervisor = load('supervisor_result', prefix/'result.json')
        trace = load('driver_trace', prefix/'driver/trace.json', True)
        events = load('driver_load', prefix/'driver/load.json', True)
        preparation = load('driver_preparation', prefix/'driver/preparation.json', True)
        arrivals = load('driver_arrivals', prefix/'driver/arrivals.jsonl', True, True, 65536)
        schedule = load('load_schedule', prefix/'private/load-schedule.json', True)
        resources = load('supervisor_resources', prefix/'resources.json', True)
        processes = load('process_records', 'processes.json')
        require(processes['run_id'] == manifest['run_id'] and processes['manifest_sha256'] == hashes['run_manifest'], 'PROCESS_CONTEXT')
        require(all(item.get('terminal') is not None for item in sequence(processes['processes'], 10000)), 'RECORDED_PROCESS_NOT_TERMINAL')
        build, hashes['driver_build_manifest'] = read_build(args.build_manifest)
        for name, expected in [('plan-02.json', PLAN_REVISION_SHA), ('workload-freeze-01.json', WORKLOAD_FREEZE_SHA)]:
            path = ROOT.parent/'cec-support/evidence/p6-load-plan'/name
            declaration, hashes['declaration/'+name] = read_build(path)
            require(hashes['declaration/'+name] == expected, 'PREDECLARATION_IDENTITY')
            if name == 'plan-02.json':
                require(declaration['current_report_sha256'] == PLAN_SHA, 'PREDECLARATION_REPORT')
            else:
                require(declaration['workload_sha256'] == WORKLOAD_SHA, 'PREDECLARATION_WORKLOAD')
        if schedule is not None:
            require(hashes['load_schedule'] == supervisor.get('schedule_sha256'), 'SCHEDULE_HASH')
        for name, source in [('Cargo.lock', 'Cargo.lock'), ('crypto-profile.json', 'artifacts/crypto-profile.json'),
                             ('crypto-lock.json', 'artifacts/crypto-lock.json'), ('verification-key.bin', 'artifacts/verification-key.bin')]:
            raw = load('profile/'+name, Path('profile')/name, raw=True)
            require(sha(raw) == build['source_sha256'][source], 'RUN_PROFILE_BUILD_IDENTITY')
            require(manifest['immutable_files_sha256']['profile/'+name] == sha(raw), 'IMMUTABLE_PROFILE_IDENTITY')
        summary, companion = aggregate(manifest, hashes['run_manifest'], supervisor, trace, events, resources,
                                       build, schedule, arrivals, preparation)
        H.validate_original(summary)
        template = ROOT.parent/'CEC-v0-Specification-Pack/templates/experiment-report.md'
        require(sha(template.read_bytes()) == TEMPLATE_SHA, 'ORIGINAL_TEMPLATE_CHANGED')
        identity = {'schema': 'cec-finite-load-identity-v1', 'input_sha256': hashes,
                    'aggregator_sha256': sha(Path(__file__).read_bytes()), 'helper_sha256': HELPER_SHA,
                    'original_schema_sha256': H.SCHEMA_SHA, 'original_template_sha256': TEMPLATE_SHA,
                    'predeclared_plan_sha256': PLAN_SHA,
                    'plan_revision_sha256': PLAN_REVISION_SHA, 'workload_freeze_sha256': WORKLOAD_FREEZE_SHA,
                    **{k: manifest[k] for k in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
                    'kind': supervisor['kind'], 'driver_binary_sha256': supervisor['driver_sha256'],
                    'supervisor_sha256': supervisor['supervisor_sha256'], 'lifecycle_helper_sha256': LIFECYCLE_SHA,
                    'workload_sha256': supervisor['workload_sha256'], 'schedule_sha256': supervisor.get('schedule_sha256'),
                    'compiler_sha256': digest_value(build['compiler_sha256']),
                    'driver_embedded_source_sha256': trace['provenance']['embedded_source_sha256'] if trace else None,
                    'load_module_sha256': trace['provenance']['load_module_sha256'] if trace else None,
                    'load_entry_sha256': trace['provenance']['load_entry_sha256'] if trace else None,
                    'validated_resource_settings': manifest['resources'], 'source_tree_dirty': bool(manifest.get('dirty_tree')),
                    'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}
        bundle = {'benchmark-result.json': encode(summary), 'companion.json': encode(companion),
                  'identity.json': encode(identity), 'experiment-report.md': report(summary, companion, identity)}
        write_candidate(directory/('candidate-summary-'+args.candidate_name), bundle)
    print(json.dumps({'status': 'CANDIDATE_WRITTEN', 'benchmark_status': summary['status'], 'run_id': manifest['run_id'],
                      'kind': supervisor['kind'], 'files': 5, 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (Invalid, OSError, ValueError, KeyError, TypeError, ImportError, RecursionError, AssertionError):
        print('CEC_LOAD_SUMMARY_REJECTED', file=sys.stderr)
        raise SystemExit(1)
