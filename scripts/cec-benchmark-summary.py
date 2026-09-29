#!/usr/bin/env python3
"""Recompute a closed-loop result into private, owner-only export staging.

Only fixed recorded JSON inputs are read. This tool performs no cryptography,
network requests, process control, secret reads or public export. Native evidence
and the final secret scan remain independent requirements.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT.parent / 'CEC-v0-Specification-Pack/schemas/benchmark-result.schema.json'
SCHEMA_SHA = 'b8aed4dfa75444e40117b8fd5e42c385b8cb6de897e3eb0be8be17f2059c66a0'
MAX_JSON = 32 * 1024 * 1024
U64 = 2**64 - 1
OBS = tuple('pending_journal_complete admission_reported rc_strictly_verified pc_strictly_verified '
            'native_recipient_verified final_verified checkpoint_inclusion_verified target_notes_spendable '
            'dependent_input_consumption_verified'.split())
COMMAND_STAGES = tuple('command_started wallet_open_started wallet_open_complete bootstrap_started bootstrap_complete '
                       'verified_history_sync_started verified_history_sync_complete submit_request_started submit_request_complete '
                       'receipt_fetch_started receipt_fetch_complete recipient_verification_started recipient_verification_complete '
                       'command_finished wallet_prepare_started wallet_inputs_and_witnesses_ready wallet_native_build_returned '
                       'wallet_local_verification_started wallet_local_verification_complete wallet_journal_sync_started '
                       'wallet_journal_sync_complete wallet_pending_inputs_installed wallet_prepare_complete '
                       'native_build_started native_unsigned_started native_unsigned_complete native_proof_started '
                       'native_proof_complete native_authorization_started native_authorization_complete native_build_complete'.split())
SOURCE_NAMES = tuple('examples/end_to_end.rs cec-wallet/src/lib.rs cec-wallet/src/cli.rs cec-wallet/src/timings.rs '
                     'cec-wallet/src/secret_store.rs cec-crypto/src/lib.rs cec-crypto/src/timings.rs cec-ledger/src/lib.rs '
                     'cec-core/src/certificate.rs cec-abci/src/genesis.rs cec-abci/src/observer.rs cec-api/src/http.rs '
                     'Cargo.lock Cargo.toml cec-wallet/Cargo.toml crypto-profile.json crypto-lock.json'.split())
RESOURCE_NAMES = tuple('checkpoint_interval_ms proof_workers verification_workers node_proof_threads collector_workers '
                       'max_pending max_per_peer request_timeout_ms engine_workers'.split())
TRACE_RESOURCE_NAMES = tuple(name for name in RESOURCE_NAMES if name not in {'checkpoint_interval_ms', 'engine_workers'})
OUTCOMES = {'NOT_STARTED', 'RUNNING', 'PASS', 'TIMED_OUT', 'POLL_LIMIT', 'LOCAL_REJECTED',
            'DEPENDENCY_UNREACHED', 'INVALID_EVIDENCE', 'FAILED'}
API_CODES = set('RESPONSE MALFORMED WRONG_NETWORK WRONG_PROFILE WRONG_EPOCH INVALID_PROOF INVALID_AUTHORIZATION '
                'INVALID_FEE DUPLICATE_NULLIFIER UNKNOWN_ANCHOR ALREADY_CHECKPOINTED RESERVATION_CONFLICT '
                'CERTIFIED_CONFLICT BUSY CAPACITY_EXHAUSTED STORAGE_FAILURE SAFETY_HALT INVALID_CERTIFICATE '
                'NOT_FOUND UNAVAILABLE NOT_READY FAST_PATH_DISABLED LOCAL_AUTH_REQUIRED'.split())
PRIMITIVES = {
    'wallet_prepare': ('wallet_prepare_started', 'wallet_prepare_complete'),
    'native_unsigned_build': ('native_unsigned_started', 'native_unsigned_complete'),
    'native_proof': ('native_proof_started', 'native_proof_complete'),
    'native_authorization': ('native_authorization_started', 'native_authorization_complete'),
}
SUBMIT_FINISH = dict(zip(('submit_to_rc', 'submit_to_pc', 'submit_to_recipient', 'submit_to_final',
                        'submit_to_checkpoint', 'submit_to_spendable'), OBS[2:8]))
IO_NAMES = tuple('rchar wchar syscr syscw read_bytes write_bytes cancelled_write_bytes'.split())
LIMITATIONS = [
    'One finite co-located closed-loop run; this result is not A5, open-loop capacity, WAN finality or a mode comparison.',
    'Warmup and measured actions are separate. Nearest-rank p95/p99 equal the maximum with five samples; tails are descriptive.',
    'Milestones are native verification completion observations, including symmetric wallet scan and extra signed replay overhead.',
    'receiver_verification is only the CLI-marked recipient stage: control signed-history synchronization precedes it, while CEC marks receive_final. This primitive is not a matched full-verification cost; submit_to_final includes the complete observed path in both modes.',
    'Publication is first-submit to strict PC; checkpoint lag is verified-finality to later verified-inclusion observation.',
    'Dependent re-spend is prior verified finality to outgoing verified finality with exact-input consumption evidence; scheduling is included.',
    'Late stages are censored; abrupt in-flight completion is unknown. Admission/collector counters are not finality.',
    'Process/cgroup clocks and resource intervals are separate from the Rust driver clock; no cross-clock subtraction is used.',
    'Exact measured-interval CPU, simultaneous peak RSS, physical wire/device IO and logical database content bytes are unmeasured here.',
    'Sampled RSS is a lower bound, cgroup memory includes setup/warmup and is not process RSS; file blocks are not device writes.',
    'Native correctness is recorded by the pinned driver and signed replay, not reverified by this JSON aggregator.',
    'Candidate artifacts require an independent run-secret scan before public export.',
]


class Invalid(Exception):
    """Fixed public error codes only; never format input values into errors."""


def require(ok, code='INVALID_RECORDED_EVIDENCE'):
    if not ok:
        raise Invalid(code)


def keys(value, required, optional=()):
    require(type(value) is dict and set(required) <= set(value) <= set(required) | set(optional), 'OBJECT_FIELDS')
    return value


def integer(value, maximum=U64, nullable=False):
    if nullable and value is None:
        return None
    require(type(value) is int and 0 <= value <= maximum, 'BOUNDED_INTEGER')
    return value


def boolean(value):
    require(type(value) is bool, 'BOOLEAN_REQUIRED')
    return value


def digest_value(value, length=64, nullable=False):
    if nullable and value is None:
        return None
    require(type(value) is str and re.fullmatch('[0-9a-f]{' + str(length) + '}', value) is not None, 'HASH_ENCODING')
    return value


def sequence(value, maximum):
    require(type(value) is list and len(value) <= maximum, 'LIST_BOUND')
    return value


def diagnostic(value):
    # Validate bounded shape; diagnostics are deliberately never exported.
    require(value is None or type(value) is str and len(value) <= 128, 'DIAGNOSTIC_BOUND')


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'DUPLICATE_FIELD')
        result[key] = value
    return result


def parse(raw):
    require(len(raw) <= MAX_JSON, 'JSON_BYTE_BOUND')
    def parse_integer(value):
        require(len(value) <= 21, 'INTEGER_ENCODING_BOUND')
        return int(value)
    def parse_float(value):
        number = float(value)
        require(math.isfinite(number), 'FINITE_NUMBER_REQUIRED')
        return number
    def constant(_):
        raise Invalid('FINITE_NUMBER_REQUIRED')
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_int=parse_integer,
                          parse_float=parse_float, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise Invalid('JSON_ENCODING') from error


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private_path(root, path, directory=False):
    require(path.is_absolute() and path == path.absolute() and path.is_relative_to(root), 'PRIVATE_RUN_BOUNDARY')
    require(path.resolve(strict=True) == path, 'CANONICAL_PATH_REQUIRED')
    for candidate in [root, *list(path.parents)[:len(path.relative_to(root).parts)-1], path]:
        info = candidate.lstat()
        require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0 and not stat.S_ISLNK(info.st_mode),
                'PRIVATE_OWNER_ONLY_REQUIRED')
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), 'REGULAR_INPUT_REQUIRED')


def read_private(root, path, maximum=MAX_JSON):
    private_path(root, path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
                and info.st_size <= maximum, 'PRIVATE_INPUT_BOUND')
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, 'PRIVATE_INPUT_BOUND')
    return raw


def offsets(value, names):
    keys(value, names)
    for number in value.values():
        integer(number, nullable=True)
    return value


def validate_history_read_retry(command, values):
    retry = keys(command['history_read_retry'],
                 ('schema', 'request', 'page_limit', 'deadline_ns', 'retry_limit', 'busy'))
    require(retry['schema'] == 'cec-wallet-history-read-retry-v1'
            and retry['request'] == 'stream_checkpoints'
            and integer(retry['page_limit'], 1) == 1
            and integer(retry['retry_limit'], 8) == 8, 'HISTORY_RETRY_SCHEMA')
    deadline = integer(retry['deadline_ns'])
    busy = sequence(retry['busy'], 9)
    history_start = values['verified_history_sync_started']
    history_finish = values['verified_history_sync_complete']
    end = history_finish if history_finish is not None else values['command_finished']
    previous, retries = None, 0
    for ordinal, item in enumerate(busy, 1):
        keys(item, ('attempt', 'from_height', 'started_ns', 'finished_ns', 'retry_started_ns', 'code'))
        # attempt numbers count retained BUSY observations, not successful pages.
        require(integer(item['attempt'], 9) == ordinal, 'HISTORY_BUSY_ORDINAL')
        height = integer(item['from_height'], 4096)
        require(height >= 1 and item['code'] == 'BUSY', 'HISTORY_BUSY_RESPONSE')
        started, finished = integer(item['started_ns']), integer(item['finished_ns'])
        next_started = integer(item['retry_started_ns'], nullable=True)
        require(history_start is not None and history_start <= started <= finished <= end
                and started < deadline, 'HISTORY_BUSY_INTERVAL')
        if previous is not None:
            require(previous['retry_started_ns'] is not None
                    and previous['retry_started_ns'] <= started
                    and previous['from_height'] <= height, 'HISTORY_BUSY_ORDER')
        if next_started is not None:
            require(finished <= next_started <= end and next_started < deadline, 'HISTORY_RETRY_INTERVAL')
            retries += 1
        else:
            require(ordinal == len(busy) and not command['succeeded'] and history_finish is None,
                    'HISTORY_BUSY_TERMINAL')
            require(command['error_code'] in {'BUSY', 'HISTORY_SYNC_DEADLINE_REACHED'}
                    and (command['error_code'] == 'BUSY') == (ordinal == 9),
                    'HISTORY_BUSY_TERMINAL_CODE')
        previous = item
    require(retries <= 8, 'HISTORY_RETRY_LIMIT')


def validate_command(command):
    require(type(command) is dict, 'OBJECT_FIELDS')
    extended = command.get('schema') == 'cec-wallet-command-timings-v2'
    keys(command, ('schema', 'clock', 'command', 'succeeded', 'error_code', 'tx_id_hex', 'offsets_ns')
         + (('history_read_retry',) if extended else ()))
    require(command['schema'] in {'cec-wallet-command-timings-v1', 'cec-wallet-command-timings-v2'}
            and command['clock'] == 'shared-process-monotonic-offsets', 'COMMAND_CLOCK_SCHEMA')
    require(command['command'] in {'send', 'retry', 'receive', 'scan', 'status'}, 'COMMAND_LABEL')
    require(not extended or command['command'] in {'send', 'scan'}, 'HISTORY_RETRY_COMMAND')
    boolean(command['succeeded'])
    diagnostic(command['error_code'])
    digest_value(command['tx_id_hex'], nullable=True)
    values = offsets(command['offsets_ns'], COMMAND_STAGES)
    start, finish = values['command_started'], values['command_finished']
    require(start is not None and finish is not None and start <= finish, 'COMMAND_INTERVAL')
    require(all(number is None or start <= number <= finish for number in values.values()), 'COMMAND_STAGE_INTERVAL')
    for last in COMMAND_STAGES:
        first = last.replace('_complete', '_started')
        if last.endswith('_complete') and first in values and values[last] is not None:
            require(values[first] is not None and values[first] <= values[last], 'COMMAND_STAGE_ORDER')
    chain = ('native_build_started', 'native_unsigned_started', 'native_unsigned_complete',
             'native_proof_started', 'native_proof_complete', 'native_authorization_started',
             'native_authorization_complete', 'native_build_complete')
    observed = [values[key] for key in chain if values[key] is not None]
    require(observed == sorted(observed), 'NATIVE_STAGE_ORDER')
    if extended:
        validate_history_read_retry(command, values)
    return command


def validate_command_deadline(command, deadline):
    if command['schema'] == 'cec-wallet-command-timings-v2':
        require(command['history_read_retry']['deadline_ns'] <= integer(deadline),
                'HISTORY_RETRY_ACTION_DEADLINE')


def timely(action, stage):
    value, deadline = action['offsets_ns'][stage], action['deadline_ns']
    return value is not None and deadline is not None and value <= deadline


def first_command(action, name):
    return next((item for item in action['commands'] if item['command'] == name), None)


def command_time(action, name, stage):
    command = first_command(action, name)
    return command['offsets_ns'][stage] if command else None


def first_observation(*candidates):
    return min((value for value in candidates if value is not None), default=None)


def validate_replay_observation(commands, at, mode):
    # inspect_target runs after a successful scan, outside any CLI command.
    completed = [item for item in commands if item['offsets_ns']['command_finished'] <= at]
    require(completed and completed[-1]['command'] == 'scan' and completed[-1]['succeeded']
            and not any(item['offsets_ns']['command_started'] < at < item['offsets_ns']['command_finished']
                        for item in commands), 'REPLAY_SCAN_ORDER')
    if mode == 'bft-control':
        # observe_once tries receive before scanning, even when inclusion has
        # not arrived. Only these failures permit continuing to that scan.
        receives = [item for item in completed[:-1] if item['command'] == 'receive']
        require(receives, 'CONTROL_RECEIVE_REQUIRED')
        for receive in receives:
            times = receive['offsets_ns']
            require(receive['succeeded'] or receive['error_code'] in {'UNAVAILABLE', 'BUSY', 'NOT_FOUND', 'NOT_READY'}
                    or receive['error_code'] == 'INVALID_RECEIPT'
                    and times['verified_history_sync_complete'] is not None
                    and times['recipient_verification_started'] is not None
                    and times['verified_history_sync_complete'] <= times['recipient_verification_started']
                    and times['recipient_verification_complete'] is None, 'CONTROL_RECEIVE_PROVENANCE')


def validate_trace(trace, manifest, manifest_hash, supervisor, build):
    keys(trace, ('schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance',
                 'bounds', 'setup_commands', 'initial_empty_wallet_checks', 'actions', 'summary'))
    require(trace['schema'] == 'cec-wallet-end-to-end-trace-v1'
            and trace['clock'] == 'single-process-Instant-origin-nanoseconds', 'TRACE_CLOCK_SCHEMA')
    require(trace['state'] in {'SETUP', 'SETUP_FAILED', 'RUNNING', 'PASS', 'INCOMPLETE'}, 'TRACE_STATE')
    require(trace['run_id'] == manifest['run_id'] and trace['run_manifest_sha256'] == manifest_hash
            and trace['mode'] == manifest['mode'], 'TRACE_CONTEXT')
    provenance = keys(trace['provenance'], ('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features'))
    binary = digest_value(provenance['executing_binary_sha256'])
    require(binary == supervisor['driver_sha256'] == build['binary_sha256'], 'DRIVER_BUILD_IDENTITY')
    sources = keys(provenance['embedded_source_sha256'], SOURCE_NAMES)
    for name, value in sources.items():
        digest_value(value)
        full = ('crates/cec-wallet/' + name if name.startswith('examples/') else
                'artifacts/' + name if name in {'crypto-profile.json', 'crypto-lock.json'} else
                'crates/' + name if name.startswith('cec-') else name)
        require(build['source_sha256'].get(full) == value, 'EMBEDDED_SOURCE_IDENTITY')
    require(provenance['compiler_and_features'] == 'recorded_by_external_locked_build_manifest', 'PROVENANCE_SCHEMA')
    bounds = keys(trace['bounds'], ('poll_interval_ms', 'max_polls_per_action', 'artifact_timeout_ms', 'max_exact_retries',
        'action_deadlines_seconds', 'max_history_height', 'max_history_bytes', 'production_cli_http_timeout_seconds',
        'deadline_semantics', 'declared_resources', 'status_is_finality', 'single_writer_workload_required',
        'extra_signed_replay_for_target_eligibility'))
    require(100 <= integer(bounds['poll_interval_ms'], 5000), 'POLL_BOUND')
    require(1 <= integer(bounds['max_polls_per_action'], 120), 'POLL_BOUND')
    require(100 <= integer(bounds['artifact_timeout_ms'], 5000), 'API_TIMEOUT_BOUND')
    integer(bounds['max_exact_retries'], 2)
    require(bounds['max_history_height'] == 4096 and bounds['max_history_bytes'] == 256 * 1024**2
            and bounds['production_cli_http_timeout_seconds'] == 90 and bounds['status_is_finality'] is False
            and bounds['single_writer_workload_required'] is True
            and bounds['extra_signed_replay_for_target_eligibility'] is True, 'DRIVER_BOUND_IDENTITY')
    require(bounds['deadline_semantics'] == 'dispatch-and-observation-boundary; in-flight durable commands finish; late events remain censored',
            'DEADLINE_SEMANTICS')
    require(bounds['declared_resources'] == {key: manifest['resources'][key] for key in TRACE_RESOURCE_NAMES},
            'DRIVER_RESOURCE_IDENTITY')
    actions = sequence(trace['actions'], 16)
    require(actions and len(actions) == supervisor['planned_actions'], 'ACTION_COUNT')
    deadlines = sequence(bounds['action_deadlines_seconds'], 16)
    require(len(deadlines) == len(actions), 'DEADLINE_COUNT')
    for value in deadlines:
        require(integer(value, 120) >= 1, 'ACTION_DEADLINE')
    setup = [validate_command(item) for item in sequence(trace['setup_commands'], 16)]
    require(all(item['command'] == 'status' for item in setup), 'SETUP_COMMAND')
    empty = sequence(trace['initial_empty_wallet_checks'], 16)
    for index in empty:
        integer(index, len(actions) - 1)
    require(len(set(empty)) == len(empty), 'DUPLICATE_EMPTY_CHECK')
    seen_tx, measured, previous_finish = set(), False, None
    closed_action_prefix = False
    for index, action in enumerate(actions):
        keys(action, ('sample', 'depends_on', 'started_ns', 'deadline_ns', 'finished_ns', 'outcome', 'failure_code',
                     'tx_id_hex', 'attempted', 'exact_retries', 'poll_count', 'in_flight_command', 'offsets_ns',
                     'commands', 'polls', 'artifact_sha256', 'artifact_bytes', 'checkpoint'))
        require(action['sample'] in {'warmup', 'measured'} and not (measured and action['sample'] == 'warmup'), 'WARMUP_ORDER')
        measured |= action['sample'] == 'measured'
        dependency = action['depends_on']
        if dependency is not None:
            integer(dependency, max(0, index - 1))
            require(dependency < index, 'DEPENDENCY_ORDER')
        require(action['outcome'] in OUTCOMES, 'ACTION_OUTCOME')
        boolean(action['attempted'])
        diagnostic(action['failure_code'])
        tx = digest_value(action['tx_id_hex'], nullable=True)
        if tx is not None:
            require(tx not in seen_tx, 'DUPLICATE_TRANSACTION')
            seen_tx.add(tx)
        integer(action['exact_retries'], bounds['max_exact_retries'])
        integer(action['poll_count'], bounds['max_polls_per_action'])
        require(action['in_flight_command'] in {None, 'send', 'retry', 'receive', 'scan'}, 'IN_FLIGHT_COMMAND')
        values = offsets(action['offsets_ns'], OBS)
        start, deadline, finish = (integer(action[key], nullable=True) for key in ('started_ns', 'deadline_ns', 'finished_ns'))
        require(not closed_action_prefix or start is None, 'ACTION_AFTER_UNFINISHED_PREFIX')
        closed_action_prefix |= start is None or finish is None
        if start is None:
            require(deadline is None and finish is None and action['outcome'] == 'NOT_STARTED'
                    and not action['attempted'] and not action['commands'] and not action['polls']
                    and all(value is None for value in values.values()), 'UNSTARTED_ACTION')
        else:
            require(deadline == start + deadlines[index] * 10**9 and (finish is None or finish >= start), 'ACTION_INTERVAL')
            require(previous_finish is None or start >= previous_finish, 'ACTION_SEQUENCE')
            require(all(value is None or value >= start and (finish is None or value <= finish) for value in values.values()), 'ACTION_STAGE_INTERVAL')
            previous_finish = finish
        commands = [validate_command(item) for item in sequence(action['commands'], 400)]
        previous_command_finish = start
        for command in commands:
            validate_command_deadline(command, deadline)
            times = command['offsets_ns']
            require(start is not None and times['command_started'] >= previous_command_finish
                    and (finish is None or times['command_finished'] <= finish), 'COMMAND_ACTION_INTERVAL')
            previous_command_finish = times['command_finished']
            if command['tx_id_hex'] is not None:
                require(command['tx_id_hex'] == tx, 'COMMAND_TX_IDENTITY')
        require(sum(item['command'] == 'send' for item in commands) <= 1, 'MULTIPLE_SEND_COMMANDS')
        require(not commands or action['attempted'] or all(item['command'] == 'scan' for item in commands), 'ATTEMPT_ACCOUNTING')
        for poll in sequence(action['polls'], 240):
            keys(poll, ('kind', 'started_ns', 'finished_ns', 'result'))
            require(poll['kind'] in {'reservation_certificate', 'receipt'} and poll['result'] in API_CODES, 'POLL_LABEL')
            require(start is not None and start <= integer(poll['started_ns']) <= integer(poll['finished_ns'])
                    and (finish is None or poll['finished_ns'] <= finish), 'POLL_INTERVAL')
        sizes = keys(action['artifact_bytes'], ('payment', 'reserve_certificate', 'publish_certificate', 'receipt'))
        hashes = keys(action['artifact_sha256'], (), sizes)
        for name, value in sizes.items():
            integer(value, 16 * 1024**2, nullable=True)
            require((name in hashes) == (value is not None), 'ARTIFACT_IDENTITY_PAIR')
            if name in hashes:
                digest_value(hashes[name])
        if values['pending_journal_complete'] is not None:
            require(values['pending_journal_complete'] == command_time(action, 'send', 'wallet_journal_sync_complete'), 'JOURNAL_CLOCK')
        if values['admission_reported'] is not None:
            require(any(item['command'] in {'send', 'retry'} and item['offsets_ns']['submit_request_complete'] == values['admission_reported']
                        for item in commands), 'ADMISSION_CLOCK')
        received = [item['offsets_ns']['recipient_verification_complete'] for item in commands
                    if item['command'] == 'receive' and item['succeeded']]
        require(all(at is not None for at in received), 'NATIVE_RECIPIENT_CLOCK')
        receive_at = first_observation(*received)
        if trace['mode'] == 'bft-control':
            require(values['rc_strictly_verified'] is None and values['pc_strictly_verified'] is None
                    and not action['polls'] and all(sizes[key] is None for key in sizes if key != 'payment'), 'CONTROL_FAST_PATH_EVIDENCE')
            # Rust mark/get_or_insert retains the first observation. A verified
            # exact block inclusion proves control finality; the independent
            # target-note check also proves recipient verification. Neither is
            # an admission/status response, nor does inclusion prove ownership.
            require(values['final_verified'] == first_observation(receive_at, values['checkpoint_inclusion_verified']),
                    'CONTROL_FINAL_CLOCK')
            require(values['native_recipient_verified'] == first_observation(receive_at, values['target_notes_spendable']),
                    'CONTROL_RECIPIENT_CLOCK')
        else:
            require(values['native_recipient_verified'] == values['final_verified'], 'FINAL_RECIPIENT_IDENTITY')
            require(values['native_recipient_verified'] == receive_at, 'NATIVE_RECIPIENT_CLOCK')
            rc, pc = values['rc_strictly_verified'], values['pc_strictly_verified']
            if rc is not None:
                require(sizes['reserve_certificate'] is not None, 'RC_ARTIFACT_REQUIRED')
            if pc is not None:
                require(rc is not None and rc <= pc and sizes['receipt'] is not None and sizes['publish_certificate'] is not None,
                        'PC_ARTIFACT_REQUIRED')
            if values['final_verified'] is not None:
                require(pc is not None and pc <= values['final_verified'], 'CEC_FINALITY_ORDER')
        if values['native_recipient_verified'] is not None:
            require(all(item['offsets_ns']['command_started'] <= values['native_recipient_verified']
                        for item in commands if item['command'] == 'receive'), 'RECEIVE_AFTER_VERIFICATION')
        checkpoint = action['checkpoint']
        require((checkpoint is not None) == (values['checkpoint_inclusion_verified'] is not None), 'CHECKPOINT_PAIR')
        if checkpoint is not None:
            keys(checkpoint, ('height', 'entry_index', 'verified_tip_height', 'native_block_hash_hex',
                              'block_file_sha256', 'commit_file_sha256', 'state_hash_hex'))
            require(1 <= integer(checkpoint['height'], 4096) <= integer(checkpoint['verified_tip_height'], 4096), 'CHECKPOINT_HEIGHT')
            integer(checkpoint['entry_index'], 2**32 - 1)
            for key in ('native_block_hash_hex', 'block_file_sha256', 'commit_file_sha256', 'state_hash_hex'):
                digest_value(checkpoint[key])
        if values['target_notes_spendable'] is not None:
            require(checkpoint is not None and values['checkpoint_inclusion_verified'] <= values['target_notes_spendable'], 'SPENDABILITY_ORDER')
        for stage in ('checkpoint_inclusion_verified', 'target_notes_spendable'):
            if values[stage] is not None:
                validate_replay_observation(commands, values[stage], trace['mode'])
        consumed = values['dependent_input_consumption_verified']
        if consumed is not None:
            require(dependency is not None and tx is not None and actions[dependency]['outcome'] == 'PASS', 'DEPENDENT_CONSUMPTION')
            send = first_command(action, 'send')
            require(send is not None and sizes['payment'] is not None and values['pending_journal_complete'] is not None,
                    'DEPENDENT_CONSUMPTION_ORDER')
            sent = send['offsets_ns']
            scans = [item['offsets_ns'] for item in commands if item['command'] == 'scan' and item['succeeded']]
            # A durable send can report unacknowledged admission (succeeded=false).
            # Exact-input correlation still follows its completed post-send scan.
            require(sent['submit_request_complete'] is not None
                    and any(scan['command_finished'] <= sent['command_started'] for scan in scans)
                    and any(sent['command_finished'] <= scan['command_started'] <= scan['command_finished'] <= consumed
                            for scan in scans)
                    and all(consumed <= item['offsets_ns']['command_started'] for item in commands
                            if item['command'] in {'receive', 'retry'})
                    and all(consumed <= poll['started_ns'] for poll in action['polls'])
                    and all(values[stage] is None or consumed <= values[stage] for stage in OBS[2:8]),
                    'DEPENDENT_CONSUMPTION_ORDER')
            if checkpoint is not None:
                require(checkpoint['height'] > actions[dependency]['checkpoint']['height'], 'DEPENDENT_CHECKPOINT_ORDER')
        if action['outcome'] == 'PASS':
            require(finish is not None and action['attempted'] and tx is not None and action['failure_code'] is None
                    and action['in_flight_command'] is None and sizes['payment'] is not None
                    and all(timely(action, stage) for stage in ('final_verified', 'checkpoint_inclusion_verified', 'target_notes_spendable')),
                    'PASS_WITHOUT_NATIVE_MILESTONES')
            if dependency is not None:
                require(timely(action, 'dependent_input_consumption_verified'), 'DEPENDENCY_NOT_DEMONSTRATED')
    dependencies = [index for index, action in enumerate(actions) if action['depends_on'] is not None]
    setup_complete = trace['state'] not in {'SETUP', 'SETUP_FAILED'}
    # setup deduplicates by private sender wallet_dir, absent from this public
    # trace. Check the ordered declared subset and first dependency, not an
    # invented one-status-per-action rule for reused wallets.
    require(empty == sorted(empty) and all(index in dependencies for index in empty)
            and (not empty or empty[0] == dependencies[0])
            and (not setup_complete or not dependencies or bool(empty)), 'DEPENDENT_INITIAL_EMPTY_CHECK')
    require(len(empty) <= len(setup) <= len(empty) + (0 if setup_complete else 1)
            and all(item['succeeded'] for item in setup[:len(empty)]), 'DEPENDENT_SETUP_COMMANDS')
    setup_finish = 0
    for item in setup:
        require(setup_finish <= item['offsets_ns']['command_started'], 'SETUP_COMMAND_ORDER')
        setup_finish = item['offsets_ns']['command_finished']
    require(all(action['started_ns'] is None or setup_complete and action['started_ns'] >= setup_finish for action in actions),
            'SETUP_ACTION_ORDER')
    require(measured, 'NO_MEASURED_ACTION')
    require(sum(item['sample'] == 'warmup' for item in actions) == supervisor['warmup_actions']
            and sum(item['sample'] == 'measured' for item in actions) == supervisor['measured_actions'], 'SUPERVISOR_POPULATION')
    if trace['state'] == 'PASS':
        require(all(item['outcome'] == 'PASS' for item in actions), 'TRACE_FALSE_PASS')
    if trace['summary'] is not None:
        expected = {'scope': 'bounded_closed_loop_wallet_driver_only',
                    'warmup': rust_summary(actions, 'warmup'), 'measured': rust_summary(actions, 'measured')}
        require(trace['summary'] == expected, 'RUST_SUMMARY_DISAGREEMENT')
    elif trace['state'] in {'PASS', 'INCOMPLETE'}:
        raise Invalid('TERMINAL_SUMMARY_MISSING')


def quantiles(values):
    values = sorted(values)
    def rank(percent):
        return values[(len(values) * percent + 99) // 100 - 1] if values else None
    return {'samples': len(values), 'median_ns': rank(50), 'p95_ns': rank(95), 'p99_ns': rank(99), 'raw_ns': values}


def duration(action, first, last):
    if first is None or last is None or action['deadline_ns'] is None or last > action['deadline_ns']:
        return None
    require(last >= first, 'NEGATIVE_DURATION')
    return last - first


def raw_metrics(actions):
    result = {key: [] for key in (*PRIMITIVES, *SUBMIT_FINISH)}
    for action in actions:
        for label, (start, finish) in PRIMITIVES.items():
            value = duration(action, command_time(action, 'send', start), command_time(action, 'send', finish))
            if value is not None:
                result[label].append(value)
        for label, finish in SUBMIT_FINISH.items():
            value = duration(action, command_time(action, 'send', 'submit_request_started'), action['offsets_ns'][finish])
            if value is not None:
                result[label].append(value)
    return result


def counts(actions):
    count = lambda key: sum(timely(action, key) for action in actions)
    return {'planned': len(actions), 'attempted': sum(action['attempted'] for action in actions),
            'locally_rejected': sum(action['outcome'] == 'LOCAL_REJECTED' for action in actions),
            'admission_reported': count('admission_reported'), 'reserved': count('rc_strictly_verified'),
            'pc_observed': count('pc_strictly_verified'), 'final': count('final_verified'),
            'checkpointed': count('checkpoint_inclusion_verified'), 'spendable': count('target_notes_spendable'),
            'passed': sum(action['outcome'] == 'PASS' for action in actions),
            'invalid': sum(action['outcome'] == 'INVALID_EVIDENCE' for action in actions),
            'stalled': sum(action['outcome'] == 'POLL_LIMIT' for action in actions),
            'timed_out': sum(action['outcome'] == 'TIMED_OUT' for action in actions),
            'still_pending': sum(action['tx_id_hex'] is not None and not timely(action, 'checkpoint_inclusion_verified') for action in actions),
            'not_attempted': sum(not action['attempted'] for action in actions)}


def interval(actions, require_complete=False):
    starts = [action['started_ns'] for action in actions if action['started_ns'] is not None]
    ends = [action['finished_ns'] for action in actions if action['finished_ns'] is not None]
    if not starts or not ends or require_complete and any(action['started_ns'] is not None and action['finished_ns'] is None for action in actions):
        return None
    require(max(ends) >= min(starts), 'OBSERVATION_INTERVAL')
    return max(ends) - min(starts)


def rust_summary(actions, sample):
    selected = [action for action in actions if action['sample'] == sample]
    total, elapsed = counts(selected), interval(selected)
    return {**total, 'observation_interval_ns': elapsed,
            'closed_loop_checkpointed_per_second': total['checkpointed'] * 1e9 / elapsed if elapsed else None,
            'quantile_method': 'nearest_rank', 'latencies': {key: quantiles(values) for key, values in raw_metrics(selected).items()},
            'open_loop_throughput': None, 'drain_time_ns': None, 'network_bytes': None, 'backlog_growth': None}


def population(actions, sample):
    selected = [action for action in actions if action['sample'] == sample]
    raw = raw_metrics(selected)
    raw.update(receiver_native_verification=[], rc_to_pc=[], final_to_checkpoint=[], dependent_final_to_final=[],
               dependent_final_to_prepared_consumption=[], final_to_target_spendable=[])
    for action in selected:
        values = action['offsets_ns']
        recipient = next((item for item in action['commands'] if item['command'] == 'receive' and item['succeeded'] is True
                          and item['offsets_ns']['recipient_verification_complete'] == values['native_recipient_verified']), None)
        pairs_to_measure = {
            'receiver_native_verification': (recipient['offsets_ns']['recipient_verification_started'] if recipient else None,
                                            values['native_recipient_verified']),
            'rc_to_pc': (values['rc_strictly_verified'], values['pc_strictly_verified']),
            'final_to_checkpoint': (values['final_verified'], values['checkpoint_inclusion_verified']),
            'final_to_target_spendable': (values['final_verified'], values['target_notes_spendable']),
        }
        dependency = action['depends_on']
        if dependency is not None and timely(action, 'dependent_input_consumption_verified'):
            prior = actions[dependency]
            if timely(prior, 'final_verified'):
                pairs_to_measure['dependent_final_to_final'] = (prior['offsets_ns']['final_verified'], values['final_verified'])
                pairs_to_measure['dependent_final_to_prepared_consumption'] = (prior['offsets_ns']['final_verified'],
                                                                            values['dependent_input_consumption_verified'])
        for name, (first, last) in pairs_to_measure.items():
            # Independent observations can discover inclusion/spendability
            # before the final-recipient poll. Retain raw clocks and classify
            # this case; do not invent a zero/negative schema latency.
            if first is not None and last is not None and last < first:
                require(name in {'final_to_checkpoint', 'final_to_target_spendable'}, 'NEGATIVE_DURATION')
                continue
            measured = duration(action, first, last)
            if measured is not None:
                raw[name].append(measured)
    elapsed = interval(selected, require_complete=True)
    total = counts(selected)
    return {'counts': {**total, 'receiver_verified': sum(timely(action, 'native_recipient_verified') for action in selected),
                'in_flight_unknown': sum(action['in_flight_command'] is not None for action in selected),
                'interrupted_actions': sum(action['started_ns'] is not None and action['finished_ns'] is None for action in selected),
                'checkpoint_observed_before_final': sum(action['offsets_ns']['checkpoint_inclusion_verified'] is not None
                    and action['offsets_ns']['final_verified'] is not None
                    and action['offsets_ns']['checkpoint_inclusion_verified'] < action['offsets_ns']['final_verified'] for action in selected),
                'late_observed_stages': sum(sum(value is not None and action['deadline_ns'] is not None and value > action['deadline_ns']
                                               for value in action['offsets_ns'].values()) for action in selected)},
            'observation_interval_ns': elapsed,
            'closed_loop_checkpointed_per_second': total['checkpointed'] * 1e9 / elapsed if elapsed else None,
            'latencies': {name: quantiles(values) for name, values in raw.items()},
            'open_loop_throughput': None, 'drain_time_ns': None, 'backlog_growth': None}


def safe_actions(actions):
    # Explicit allowlist. Failure text, request/config paths and arbitrary labels never propagate.
    return [{key: action[key] for key in ('sample', 'depends_on', 'started_ns', 'deadline_ns', 'finished_ns', 'outcome',
              'tx_id_hex', 'attempted', 'exact_retries', 'poll_count', 'in_flight_command', 'offsets_ns', 'artifact_sha256',
              'artifact_bytes', 'checkpoint')} | {
                'failure_recorded': action['failure_code'] is not None,
                'commands': [{key: item[key] for key in ('command', 'succeeded', 'tx_id_hex', 'offsets_ns')}
                             for item in action['commands']],
                'polls': action['polls'],
                'censored_stages': [key for key, value in action['offsets_ns'].items()
                                    if value is not None and action['deadline_ns'] is not None and value > action['deadline_ns']],
            } for action in actions]


def cgroup(value):
    if value is None:
        return None
    keys(value, ('unit', 'scope', 'cpu.stat', 'memory.peak', 'memory.current', 'memory.events', 'io.stat', 'pids.current'))
    require(type(value['unit']) is str and re.fullmatch(r'cec-bench-[a-z0-9-]+\.service', value['unit']), 'DEDICATED_CGROUP')
    result = {'cpu_usage_usec': None, 'accounted_memory_peak_bytes': None, 'accounted_memory_current_bytes': None,
              'pids_current': None, 'device_io': None}
    if value['cpu.stat'] is not None:
        require(type(value['cpu.stat']) is str and len(value['cpu.stat']) <= 65536, 'CGROUP_BOUND')
        stats = pairs(line.split() for line in value['cpu.stat'].splitlines())
        if 'usage_usec' in stats:
            require(re.fullmatch('[0-9]{1,20}', stats['usage_usec']), 'CGROUP_NUMBER')
            result['cpu_usage_usec'] = integer(int(stats['usage_usec']))
    for source, target in [('memory.peak', 'accounted_memory_peak_bytes'), ('memory.current', 'accounted_memory_current_bytes'),
                           ('pids.current', 'pids_current')]:
        if value[source] is not None:
            require(type(value[source]) is str and re.fullmatch('[0-9]{1,20}', value[source]), 'CGROUP_NUMBER')
            result[target] = integer(int(value[source]))
    return result


def storage(value, members):
    if value is None:
        return None
    rows, seen = [], set()
    for item in sequence(value, 8):
        keys(item, ('operator_id', 'role', 'files', 'file_length_bytes', 'allocated_bytes', 'status', 'scope'))
        require(item['operator_id'] in members and item['role'] in {'cec_database', 'native_database'}, 'STORAGE_ROLE')
        identity = (members.index(item['operator_id']), item['role'])
        require(identity not in seen, 'DUPLICATE_STORAGE_ROLE')
        seen.add(identity)
        require(item['status'] in {'OBSERVED', 'UNAVAILABLE_DURING_SCAN'}, 'STORAGE_STATUS')
        for key in ('files', 'file_length_bytes', 'allocated_bytes'):
            integer(item[key], nullable=key != 'files')
        require(item['files'] <= 100000, 'STORAGE_BOUND')
        if item['status'] == 'UNAVAILABLE_DURING_SCAN':
            require(item['file_length_bytes'] is None and item['allocated_bytes'] is None, 'UNAVAILABLE_STORAGE_BYTES')
        rows.append({'validator_index': identity[0], **{key: item[key] for key in
                     ('role', 'files', 'file_length_bytes', 'allocated_bytes', 'status')}})
    require(len(rows) == 2 * len(members), 'STORAGE_POPULATION')
    return rows


def resource_summary(resources, supervisor, manifest):
    members = [item['operator_id'] for item in manifest['validators']]
    before, after = cgroup(supervisor.get('dedicated_cgroup_before')), cgroup(supervisor.get('dedicated_cgroup_after'))
    if before is not None and after is not None:
        require(supervisor['dedicated_cgroup_before']['unit'] == supervisor['dedicated_cgroup_after']['unit'], 'CGROUP_IDENTITY_CHANGED')
    cpu = None
    if before is not None and after is not None and before['cpu_usage_usec'] is not None and after['cpu_usage_usec'] is not None:
        require(after['cpu_usage_usec'] >= before['cpu_usage_usec'], 'CGROUP_COUNTER_REGRESSION')
        cpu = (after['cpu_usage_usec'] - before['cpu_usage_usec']) / 1e6
    result = {'scope': 'independent resource observation families; intervals are named separately and never mixed with driver clocks',
              'process_observation_scope': 'supervisor process samples around the driver execution, including driver setup/warmup; separate monotonic origin',
              'dedicated_service_cpu_delta_scope': 'same dedicated service snapshots: before request preparation and startup through after final replay, owned-process teardown and stopped-storage scan; includes driver setup/warmup/measurement and supervisor overhead',
              'dedicated_service_memory_scope': 'accounted cgroup lifetime memory peaks at each snapshot, including supervisor preflight and all service descendants; not process RSS or a measured-action interval',
              'dedicated_service_before': before, 'dedicated_service_after': after, 'dedicated_service_cpu_seconds_delta': cpu,
              'process_samples': [], 'node_metric_samples': [], 'sampled_aggregate_rss_max_bytes': None,
              'storage_after_stop': storage(supervisor.get('storage_after_stop'), members),
              'device_io': None, 'physical_wire_bytes': None, 'exact_simultaneous_peak_rss_bytes': None}
    if resources is None:
        return result
    keys(resources, ('schema', 'run_id', 'scope', 'clock_ticks_per_second', 'nominal_sample_period_seconds',
                     'process_observations', 'node_metric_observations', 'storage_before', 'dedicated_cgroup', 'limitations'),
                   ('storage_after_active',))
    require(resources['schema'] == 'cec-closed-loop-resource-observations-v0' and resources['run_id'] == manifest['run_id'], 'RESOURCE_CONTEXT')
    require(integer(resources['clock_ticks_per_second'], 1000000) >= 1, 'CPU_CLOCK')
    result['clock_ticks_per_second'] = resources['clock_ticks_per_second']
    result['storage_before'] = storage(resources['storage_before'], members)
    result['storage_after_active'] = storage(resources.get('storage_after_active'), members)
    previous = 0
    for sample in sequence(resources['process_observations'], 1008):
        keys(sample, ('elapsed_ns', 'nodes', 'driver_processes'))
        elapsed = integer(sample['elapsed_ns'])
        require(elapsed >= previous, 'RESOURCE_CLOCK_ORDER')
        previous = elapsed
        rows, total_rss, seen = [], 0, set()
        for is_node, items in ((True, sequence(sample['nodes'], 8)), (False, sequence(sample['driver_processes'], 256))):
            for item in items:
                keys(item, ('pid', 'start_ticks', 'cpu_ticks', 'rss_bytes', 'lifetime_hwm_bytes', 'io', 'threads', 'state'),
                           ('operator_id', 'kind') if is_node else ())
                for key in ('pid', 'start_ticks', 'cpu_ticks', 'rss_bytes', 'lifetime_hwm_bytes', 'threads'):
                    integer(item[key], nullable=key in {'rss_bytes', 'lifetime_hwm_bytes'})
                io = keys(item['io'], IO_NAMES)
                for value in io.values():
                    integer(value)
                row = {key: item[key] for key in ('cpu_ticks', 'rss_bytes', 'lifetime_hwm_bytes', 'io', 'threads')}
                if is_node:
                    require(item.get('operator_id') in members and item.get('kind') in {'node', 'engine'}, 'PROCESS_ROLE')
                    role = (members.index(item['operator_id']), item['kind'])
                    require(role not in seen, 'DUPLICATE_PROCESS_ROLE')
                    seen.add(role)
                    row.update(validator_index=role[0], kind=role[1])
                else:
                    row['kind'] = 'driver_process'
                rows.append(row)
                total_rss += item['rss_bytes'] or 0
        require(len(seen) == 2 * len(members), 'PROCESS_POPULATION')
        result['process_samples'].append({'elapsed_ns': elapsed, 'processes': rows, 'sampled_aggregate_rss_bytes': total_rss})
    if result['process_samples']:
        result['sampled_aggregate_rss_max_bytes'] = max(item['sampled_aggregate_rss_bytes'] for item in result['process_samples'])
    previous = 0
    for sample in sequence(resources['node_metric_observations'], 1008):
        keys(sample, ('elapsed_ns', 'nodes'))
        elapsed = integer(sample['elapsed_ns'])
        require(elapsed >= previous, 'METRICS_CLOCK_ORDER')
        previous = elapsed
        rows, seen = [], set()
        for item in sequence(sample['nodes'], 4):
            keys(item, ('operator_id', 'metrics', 'health'))
            require(item['operator_id'] in members and item['operator_id'] not in seen, 'METRIC_ROLE')
            seen.add(item['operator_id'])
            row = {'validator_index': members.index(item['operator_id']), 'health': None, 'metrics': None}
            if item['health'] is not None:
                health = item['health']
                require(health['config_hash_hex'] == manifest['config_hash_hex'] and health['profile_id_hex'] == manifest['profile_id_hex'], 'METRIC_CONTEXT')
                row['health'] = {key: integer(health[key]) for key in ('height', 'reserve_count', 'reserve_budget', 'durable_sequence',
                                'backlog', 'verification_active', 'verification_queued')}
                row['health'].update({key: boolean(health[key]) for key in ('ready', 'signing_halted')})
            if item['metrics'] is not None:
                require(item['health'] is not None, 'AUTHENTICATED_METRIC_CONTEXT_MISSING')
                metric = item['metrics']
                row['metrics'] = {key: integer(metric[key]) for key in ('submitted', 'rejected', 'collector_completed', 'collector_unresolved')}
                transport = metric['transport']
                row['metrics']['cec_frame_attempt_bytes'] = {key: integer(transport[key]) for key in
                    ('logical_frame_bytes_sent', 'logical_frame_bytes_received', 'rejected')}
            rows.append(row)
        require(len(rows) == len(members), 'METRIC_POPULATION')
        result['node_metric_samples'].append({'elapsed_ns': elapsed, 'nodes': rows})
    return result


def schema_latency(metric):
    return {'samples': metric['samples'], **{key + '_ms': metric[key + '_ns'] / 1e6 if metric[key + '_ns'] is not None else None
                                           for key in ('median', 'p95', 'p99')}}


def supervisor_observation(supervisor, manifest):
    value = {'schema': 'cec-sanitized-supervisor-v0', 'run_id': manifest['run_id'], 'mode': manifest['mode'],
             'status': supervisor['status'], 'driver_exit_code': None, 'driver_state': None,
             'failure_recorded': 'failure_code' in supervisor, 'cleanup_error_recorded': 'cleanup_error' in supervisor,
             'evidence_error_recorded': 'evidence_error' in supervisor,
             'termination_signal': None, 'stopped': None, 'verified_replay': None}
    if 'driver_exit_code' in supervisor:
        code = supervisor['driver_exit_code']
        require(type(code) is int and -255 <= code <= 255, 'DRIVER_EXIT_CODE')
        value['driver_exit_code'] = code
    if 'driver_state' in supervisor:
        require(supervisor['driver_state'] in {'SETUP', 'SETUP_FAILED', 'RUNNING', 'PASS', 'INCOMPLETE'}, 'DRIVER_STATE')
        value['driver_state'] = supervisor['driver_state']
    if 'termination_signal' in supervisor:
        require(supervisor['termination_signal'] in {2, 15}, 'TERMINATION_SIGNAL')
        value['termination_signal'] = supervisor['termination_signal']
    if 'stopped' in supervisor:
        stopped = supervisor['stopped']
        require(stopped['status'] == 'STOPPED' and stopped['run_id'] == manifest['run_id'], 'STOPPED_CONTEXT')
        value['stopped'] = {'status': 'STOPPED', 'history_preserved': boolean(stopped['history_preserved']),
                            'process_records': integer(stopped['process_records'], 10000)}
    if 'verified_replay' in supervisor:
        replay = supervisor['verified_replay']
        require(replay['status'] == 'PASS' and replay['validators'] == len(manifest['validators']), 'REPLAY_STATUS')
        verified = replay['verified']
        require(verified['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and verified['height'] == replay['height'], 'REPLAY_RESULT')
        value['verified_replay'] = {'status': 'PASS', 'height': integer(replay['height'], 4096),
                                  'validators': integer(replay['validators'], 4),
                                  **{key: digest_value(verified[key]) for key in ('state_hash_hex', 'root_hex', 'native_tip_hex')},
                                  **{key: integer(verified[key]) for key in ('tree_size', 'spent_count', 'verified_blocks')}}
    return value


def aggregate(manifest, manifest_hash, supervisor, trace, resources, build):
    require(manifest['schema'] == 'cec-lab-manifest-v0' and supervisor['schema'] == 'cec-closed-loop-supervisor-v0', 'CONTEXT_SCHEMA')
    digest_value(manifest['run_id'], 32)
    for key in ('config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256'):
        digest_value(manifest[key])
    require(manifest['mode'] in {'cec', 'bft-control'} and supervisor['mode'] == manifest['mode']
            and supervisor['run_id'] == manifest['run_id'] and supervisor['manifest_sha256'] == manifest_hash, 'SUPERVISOR_CONTEXT')
    require(supervisor['status'] in {'PASS', 'FAIL'}, 'SUPERVISOR_NOT_TERMINAL')
    digest_value(supervisor['driver_sha256'])
    digest_value(supervisor['supervisor_sha256'])
    digest_value(supervisor['workload_sha256'])
    require(build['schema'] == 'cec-e2e-frozen-build-manifest-v1', 'BUILD_SCHEMA')
    require(digest_value(build['binary_sha256']) == supervisor['driver_sha256'], 'DRIVER_BUILD_IDENTITY')
    require(len(sequence(manifest['validators'], 4)) == 4, 'N4_SCOPE')
    members = [item['operator_id'] for item in manifest['validators']]
    require(all(type(value) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', value) for value in members)
            and len(set(members)) == len(members), 'ROSTER_IDENTITIES')
    keys(manifest['resources'], RESOURCE_NAMES)
    for value in manifest['resources'].values():
        integer(value, 1000000)
    require(supervisor['validated_resource_settings'] == manifest['resources'], 'SUPERVISOR_RESOURCES')
    for key in ('planned_actions', 'warmup_actions', 'measured_actions'):
        integer(supervisor[key], 16)
    require(supervisor['planned_actions'] == supervisor['warmup_actions'] + supervisor['measured_actions']
            and supervisor['measured_actions'] > 0, 'SUPERVISOR_COUNTS')
    if trace is not None:
        validate_trace(trace, manifest, manifest_hash, supervisor, build)
    if supervisor['status'] == 'PASS':
        require(trace is not None and trace['state'] == 'PASS' and supervisor.get('driver_exit_code') == 0
                and supervisor.get('driver_state') == 'PASS' and resources is not None, 'SUPERVISOR_FALSE_PASS')
        require(not any(key in supervisor for key in ('failure_code', 'cleanup_error', 'evidence_error', 'termination_signal')), 'FAILED_SUPERVISOR_PASS')
        stopped = supervisor.get('stopped', {})
        require(stopped.get('status') == 'STOPPED' and stopped.get('run_id') == manifest['run_id']
                and stopped.get('history_preserved') is True, 'STOPPED_HISTORY_REQUIRED')
        replay = supervisor.get('verified_replay', {})
        require(replay.get('status') == 'PASS' and replay.get('validators') == 4, 'FULL_REPLAY_REQUIRED')
        integer(replay['height'], 4096)
        require(all(action['checkpoint']['verified_tip_height'] <= replay['height'] for action in trace['actions']), 'FINAL_REPLAY_HEIGHT')
    actions = trace['actions'] if trace is not None else []
    populations = {sample: population(actions, sample) for sample in ('warmup', 'measured')}
    if trace is None:
        for sample, value in populations.items():
            value['counts'] = {key: None for key in value['counts']}
            value['counts']['planned'] = supervisor[sample + '_actions']
    measured = populations['measured']
    counter_map = {'attempted': 'attempted', 'admitted': 'admission_reported', 'reserved': 'reserved', 'final': 'final',
                   'receiver_verified': 'receiver_verified', 'checkpointed': 'checkpointed', 'respendable': 'spendable',
                   'rejected': 'locally_rejected', 'stalled': 'stalled', 'timed_out': 'timed_out'}
    latency_map = {'proof': 'native_proof', 'reservation': 'submit_to_rc', 'publication': 'submit_to_pc',
                   'receiver_verification': 'receiver_native_verification', 'checkpoint_lag': 'final_to_checkpoint',
                   'dependent_respend': 'dependent_final_to_final'}
    commit = manifest.get('code_commit')
    require(commit is None or type(commit) is str and re.fullmatch('[0-9a-f]{40}', commit), 'COMMIT_IDENTITY')
    summary = {'schema_version': 'cec-benchmark-result-v0', 'status': supervisor['status'], 'run_id': manifest['run_id'],
               'mode': manifest['mode'], 'config_hash_hex': manifest['config_hash_hex'], 'code_commit': commit,
               'measurement_seconds': measured['observation_interval_ns'] / 1e9 if measured['observation_interval_ns'] is not None else None,
               'counts': {target: measured['counts'][source] for target, source in counter_map.items()},
               'latencies': {target: schema_latency(measured['latencies'][source]) for target, source in latency_map.items()},
               'resources': dict.fromkeys(('cpu_seconds', 'peak_rss_bytes', 'wire_bytes', 'logical_retained_bytes', 'physical_storage_bytes')),
               'limitations': LIMITATIONS, 'evidence_paths': ['companion.json', 'identity.json', 'experiment-report.md']}
    companion = {'schema': 'cec-closed-loop-summary-v0', 'status': supervisor['status'], 'run_id': manifest['run_id'],
                 'scope': 'recorded bounded native closed-loop slice only; not A5', 'mode': manifest['mode'],
                 'trace_missing': trace is None, 'trace_state': trace['state'] if trace else None,
                 'quantile_method': 'nearest_rank', 'populations': populations, 'actions': safe_actions(actions),
                 'resources': resource_summary(resources, supervisor, manifest), 'limitations': LIMITATIONS,
                 'schema_latency_mapping': latency_map, 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}
    companion['supervisor'] = supervisor_observation(supervisor, manifest)
    companion['driver_bounds'] = trace['bounds'] if trace else None
    companion['setup_commands'] = [{key: item[key] for key in ('command', 'succeeded', 'tx_id_hex', 'offsets_ns')}
                                   for item in trace['setup_commands']] if trace else []
    companion['initial_empty_wallet_checks'] = trace['initial_empty_wallet_checks'] if trace else []
    return summary, companion


def validate_original(summary):
    from jsonschema import Draft202012Validator
    raw = SCHEMA.read_bytes()
    require(sha(raw) == SCHEMA_SHA, 'ORIGINAL_SCHEMA_CHANGED')
    schema = parse(raw)
    Draft202012Validator.check_schema(schema)
    require(not list(Draft202012Validator(schema).iter_errors(summary)), 'ORIGINAL_SCHEMA_REJECTED')


def report(summary, companion, identity):
    counts_text = '\n'.join(f'- {name}: {value if value is not None else "unmeasured"}' for name, value in summary['counts'].items())
    timings = '\n'.join(f'| {name} | {value["samples"]} | {value["median_ms"]} | {value["p95_ms"]} | {value["p99_ms"]} |'
                        for name, value in summary['latencies'].items())
    return (f'# CEC-v0 experiment report\n\nStatus: {summary["status"]} for this bounded slice; A5 remains unmet.\n\n'
        '## Identity and reproducibility\n\n'
        f'Run ID: `{summary["run_id"]}`. Mode: `{summary["mode"]}`. Configuration: `{summary["config_hash_hex"]}`. '
        f'Code commit: `{summary["code_commit"]}`; exact source/build/input hashes are in [identity.json](identity.json). '
        'A commit does not imply a clean source tree. Machine/compiler/placement and full frozen configuration belong to the independently scanned run/build evidence.\n\n'
        '## Question and hypothesis\n\n'
        'Observe native wallet proving, independent/dependent payment finality and checkpoint-based re-spending in the predeclared closed loop. '
        'No superiority target is an acceptance condition. This single run is not a matched comparison.\n\n'
        '## Execution\n\n'
        'The production driver uses one monotonic origin, genuine proofs and reference WAL+sync. Warmup is excluded from the original-schema summary; '
        'warmup and measured populations, raw clocks, exact retries, in-flight states and censored stages remain separate in [companion.json](companion.json). '
        f'The recorded measured interval is {summary["measurement_seconds"]} seconds. Open-loop arrival rate, steady saturation and drain are unmeasured. '
        'Setup/startup and resource clocks cannot be subtracted from driver milestone clocks. Exact invocation/workload references are retained privately by the owner.\n\n'
        '## Outcomes\n\n' + counts_text + '\n\n'
        '| Metric | Samples | Median ms | p95 ms | p99 ms |\n|---|---:|---:|---:|---:|\n' + timings + '\n\n'
        'The companion retains local rejection, invalid evidence, pending, not-attempted and interrupted populations separately. '
        'Admission and node collector metrics do not establish finality. Publication means first-submit to strict PC; recipient verification is the native stage duration. '
        'Checkpoint lag includes the additional signed-inclusion observation. Dependent re-spend runs from prior finality to outgoing finality after proven input consumption.\n\n'
        '## Correctness and privacy checks\n\n'
        'The aggregator checks recorded native milestone/identity/order consistency and independently recomputes Rust summaries. '
        'It does not execute a native verifier or establish new cryptographic validity. Supervisor PASS requires recorded native replay and stopped preserved history. '
        '**Candidate only: the actual run-secret scan and public export are separate pending steps.** No private logs, requests, wallet data or process argv are copied.\n\n'
        '## Interpretation\n\n' + '\n'.join('- ' + text for text in LIMITATIONS) + '\n\n'
        '## Artifacts\n\n'
        '[benchmark-result.json](benchmark-result.json) follows the original schema. [companion.json](companion.json) contains bounded raw derived evidence; '
        '[identity.json](identity.json) contains hashes. [files-sha256.json](files-sha256.json) hashes this candidate bundle. '
        'All references are bundle-relative public artifact names, independent of the private staging location.\n').encode('ascii')


def write_new(path, raw):
    require(len(raw) <= MAX_JSON, 'OUTPUT_BOUND')
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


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
    root = (ROOT / '.local').resolve(strict=True)
    run = args.run_dir.absolute()
    private_path(root, run, True)
    directory = run / 'evidence' / ('closed-loop-' + args.name)
    private_path(run, directory, True)
    private_path(run, run / 'operation.lock')
    hashes = {}
    def load(name, relative, optional=False):
        path = run / relative
        if optional and not path.exists():
            return None
        raw = read_private(run, path)
        hashes[name] = sha(raw)
        return parse(raw)
    with (run / 'operation.lock').open('rb') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        manifest = load('run_manifest', 'manifest.json')
        sentinel = load('run_sentinel', 'RUN-SENTINEL.json')
        require(read_private(run, run / 'manifest.sha256', 65).strip().decode('ascii') == hashes['run_manifest'], 'MANIFEST_HASH')
        require(sentinel['schema'] == 'cec-lab-run-v0' and sentinel['canonical_path'] == str(run)
                and sentinel['run_id'] == manifest['run_id'] and manifest['canonical_path'] == str(run)
                and manifest['sentinel_sha256'] == hashes['run_sentinel'], 'RUN_SENTINEL')
        prefix = directory.relative_to(run)
        supervisor = load('supervisor_result', prefix / 'result.json')
        trace = load('driver_trace', prefix / 'driver/trace.json', True)
        resources = load('supervisor_resources', prefix / 'resources.json', True)
        processes = load('process_records', 'processes.json')
        require(processes['run_id'] == manifest['run_id'] and processes['manifest_sha256'] == hashes['run_manifest'], 'PROCESS_CONTEXT')
        require(all(item.get('terminal') is not None for item in sequence(processes['processes'], 10000)), 'RECORDED_PROCESS_NOT_TERMINAL')
        build_path = args.build_manifest.absolute()
        require(build_path.resolve(strict=True) == build_path and build_path.is_relative_to((ROOT.parent / 'cec-support/evidence').resolve()),
                'BUILD_EVIDENCE_BOUNDARY')
        descriptor = os.open(build_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_size <= MAX_JSON, 'BUILD_MANIFEST_BOUND')
            build_raw = stream.read(MAX_JSON + 1)
        require(len(build_raw) <= MAX_JSON, 'BUILD_MANIFEST_BOUND')
        build = parse(build_raw)
        hashes['driver_build_manifest'] = sha(build_raw)
        summary, companion = aggregate(manifest, hashes['run_manifest'], supervisor, trace, resources, build)
        validate_original(summary)
        identity = {'schema': 'cec-closed-loop-summary-identity-v0', 'input_sha256': hashes,
                    'aggregator_sha256': sha(Path(__file__).read_bytes()), 'original_schema_sha256': SCHEMA_SHA,
                    'run_id': manifest['run_id'], 'config_hash_hex': manifest['config_hash_hex'],
                    'profile_id_hex': manifest['profile_id_hex'], 'engine_genesis_sha256': manifest['engine_genesis_sha256'],
                    'driver_binary_sha256': digest_value(supervisor['driver_sha256']),
                    'supervisor_sha256': digest_value(supervisor['supervisor_sha256']),
                    'workload_sha256': digest_value(supervisor['workload_sha256']),
                    'driver_embedded_source_sha256': trace['provenance']['embedded_source_sha256'] if trace else None,
                    'validated_resource_settings': manifest['resources'],
                    'source_tree_dirty': bool(manifest.get('dirty_tree')), 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}
        bundle = {'benchmark-result.json': encode(summary), 'companion.json': encode(companion),
                  'identity.json': encode(identity), 'experiment-report.md': report(summary, companion, identity)}
        destination = directory / ('candidate-summary-' + args.candidate_name)
        destination.mkdir(mode=0o700)
        for name, raw in bundle.items():
            write_new(destination / name, raw)
        write_new(destination / 'files-sha256.json', encode({'schema': 'cec-private-summary-files-v0',
                  'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'files_sha256': {name: sha(raw) for name, raw in bundle.items()}}))
        descriptor = os.open(destination, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    print(json.dumps({'status': 'CANDIDATE_WRITTEN', 'benchmark_status': summary['status'], 'run_id': manifest['run_id'],
                      'files': 5, 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (Invalid, OSError, ValueError, KeyError, TypeError, ImportError, RecursionError):
        print('CEC_BENCHMARK_SUMMARY_REJECTED', file=sys.stderr)
        raise SystemExit(1)
