"""Bounded native GoLevelDB observation and checked per-engine intervals.

The caller supplies independently trusted run context, native process identity
and immutable indexer configuration. This module does not discover a binary pin,
verify a blockchain, infer a benchmark phase, or authenticate that caller input.
No CLI, daemon launch, reset, compaction, global socket or secret-file read exists.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time

U32 = (1 << 32) - 1
U63 = (1 << 63) - 1
U64 = (1 << 64) - 1
MAX_REQUEST = 2048
MAX_RESPONSE = 65536
MAX_LEVELS = 32
MAX_PATH_DEPTH = 32
DEADLINE_NS = 2_000_000_000
ROLES = ('blockstore', 'state', 'evidence', 'tx_index')
CONTEXT = ('run_id', 'cec_config_hash', 'genesis_sha256', 'node_id')
COUNTS = ('memory_compactions', 'level0_compactions', 'non_level0_compactions', 'seek_compactions')
LEVEL_FIELDS = ('compaction_read_bytes', 'compaction_write_bytes', 'compaction_duration_ns')
NATIVE_SCOPE = ('Native GoLevelDB DB-open accounting. Global compaction counts are native uint32 counters. '
    'Per-level bytes are completed SSTable compaction/flush file-size accounting for the returned level census; '
    'durations are native accumulated timers. Sequential samples are not atomic, physical-device I/O, or CEC measured-phase clocks.')
NATIVE_CLOCK = ('Nanoseconds since this guard process-image storage observer was constructed; '
    'compare only within the same process identity and image epoch.')
INTERVAL_SCOPE = ('Differences of two native GoLevelDB postings within one process, observer image and DB-open epoch. '
    'Per-level differences require an unchanged returned level census; no unconditional DB/global byte total. '
    'Request brackets use the observing process monotonic clock; native brackets use a separate image-relative clock. '
    'No physical-device, SSD amplification, Rust action-clock, warmup or steady-phase attribution.')
GLOBAL_REASONS = frozenset({'OBSERVER_UNAVAILABLE', 'OBSERVER_STOPPING', 'OBSERVER_CONTEXT_UNAVAILABLE',
    'PROCESS_IDENTITY_UNAVAILABLE', 'DATABASE_CONTEXT_UNAVAILABLE', 'DATABASE_ROLE_CENSUS',
    'MONOTONIC_CLOCK_UNAVAILABLE', 'REQUEST_DEADLINE_EXPIRED'})
DB_REASONS = frozenset({'INDEXER_DISABLED', 'DATABASE_NOT_OBSERVED', 'DATABASE_STATS_UNAVAILABLE',
    'DATABASE_CLOSED', 'MONOTONIC_CLOCK_UNAVAILABLE', 'NATIVE_LEVEL_BOUND', 'NATIVE_LEVEL_CENSUS',
    'NATIVE_COUNTER_INVALID', 'DUPLICATE_DATABASE_ROLE', 'DATABASE_OPEN_UNAVAILABLE',
    'UNSUPPORTED_DATABASE_BACKEND', 'DATABASE_EPOCH_UNAVAILABLE'})
READ_REASONS = frozenset({'REQUEST_TIMEOUT', 'REQUEST_UNAVAILABLE', 'GUARD_DIRECTORY_UNAVAILABLE',
    'SOCKET_UNAVAILABLE', 'SOCKET_CHANGED', 'PEER_IDENTITY_MISMATCH', 'PROCESS_UNOBSERVED',
    'PROCESS_CHANGED', 'INVALID_NATIVE_STORAGE_EVIDENCE'})


class Invalid(ValueError):
    """Only fixed reason codes; never echo source values or native exceptions."""


def require(ok, code):
    if not ok:
        raise Invalid(code)


def keys(value, names):
    require(type(value) is dict and set(value) == set(names), 'EXACT_FIELDS_REQUIRED')


def number(value, maximum=U64):
    require(type(value) is str and len(value) <= 20 and re.fullmatch(r'0|[1-9][0-9]*', value),
            'CANONICAL_DECIMAL_REQUIRED')
    result = int(value)
    require(result <= maximum, 'DECIMAL_RANGE')
    return result


def pattern(value, expression):
    require(type(value) is str and re.fullmatch(expression, value), 'IDENTIFIER_ENCODING')
    return value


def context(value):
    keys(value, CONTEXT)
    return {name: pattern(value[name], '[0-9a-f]{' + str(length) + '}')
            for name, length in zip(CONTEXT, (32, 64, 64, 40))}


def process(value, image=False):
    names = ('pid', 'start_ticks', 'boot_id') + (('image_epoch',) if image else ())
    keys(value, names)
    require(0 < number(value['pid'], (1 << 31) - 1) and number(value['start_ticks']) > 0,
            'PROCESS_IDENTITY_RANGE')
    result = {'pid': value['pid'], 'start_ticks': value['start_ticks'],
        'boot_id': pattern(value['boot_id'], r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')}
    if image:
        result['image_epoch'] = pattern(value['image_epoch'], r'[0-9a-f]{64}')
    return result


def json_object(raw, limit):
    require(type(raw) is bytes and 0 < len(raw) <= limit, 'JSON_BYTE_BOUND')
    def pairs(items):
        result = {}
        for key, item in items:
            require(key not in result, 'DUPLICATE_JSON_FIELD')
            result[key] = item
        return result
    def reject_number(_):
        raise Invalid('JSON_NUMBER_REFUSED')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
            parse_int=reject_number, parse_float=reject_number, parse_constant=reject_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        if isinstance(error, Invalid):
            raise
        raise Invalid('JSON_ENCODING') from None
    require(type(value) is dict, 'JSON_OBJECT_REQUIRED')
    return value


def request(expected_context, request_id):
    value = {'schema': 'cec-native-storage-request-v1', 'command': 'snapshot',
        **context(expected_context), 'request_id': pattern(request_id, r'[0-9a-f]{32}')}
    raw = json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    require(len(raw) <= MAX_REQUEST, 'REQUEST_BYTE_BOUND')
    return raw


def optional_ns(value):
    if value is not None:
        number(value, U63)
    return value


def database(value, role, snapshot_begin, snapshot_end, index_enabled):
    names = ('role', 'enabled', 'open_epoch', 'open_started_ns', 'open_finished_ns',
        'sample_started_ns', 'sample_finished_ns', 'status', 'unavailable_reason', 'compaction_counts', 'levels')
    keys(value, names)
    require(value['role'] == role and type(value['enabled']) is bool and
        value['enabled'] == (role != 'tx_index' or index_enabled), 'DATABASE_ROLE_OR_ENABLED')
    times = {name: optional_ns(value[name]) for name in
        ('open_started_ns', 'open_finished_ns', 'sample_started_ns', 'sample_finished_ns')}
    first, last = times['open_started_ns'], times['open_finished_ns']
    require((first is None) == (last is None), 'DATABASE_OPEN_BRACKET')
    if first is not None:
        require(number(first) <= number(last) <= snapshot_begin, 'DATABASE_OPEN_BRACKET')
    epoch = value['open_epoch']
    if epoch is not None:
        pattern(epoch, r'[0-9a-f]{64}')
        require(first is not None, 'DATABASE_OPEN_EPOCH_WITHOUT_BRACKET')
    begin, end = times['sample_started_ns'], times['sample_finished_ns']
    require(end is None or begin is not None, 'DATABASE_SAMPLE_BRACKET')
    if begin is not None:
        require(epoch is not None and snapshot_begin <= number(begin) <= snapshot_end, 'DATABASE_SAMPLE_BRACKET')
    if end is not None:
        require(number(begin) <= number(end) <= snapshot_end, 'DATABASE_SAMPLE_BRACKET')
    counts, levels = None, None
    if value['status'] == 'OBSERVED':
        require(value['enabled'] and value['unavailable_reason'] is None and epoch is not None
            and begin is not None and end is not None, 'OBSERVED_DATABASE_SHAPE')
        keys(value['compaction_counts'], COUNTS)
        counts = {}
        for name in COUNTS:
            number(value['compaction_counts'][name], U32)
            counts[name] = value['compaction_counts'][name]
        require(type(value['levels']) is list and len(value['levels']) <= MAX_LEVELS, 'LEVEL_CENSUS_BOUND')
        levels = []
        for index, row in enumerate(value['levels']):
            keys(row, ('level', *LEVEL_FIELDS))
            require(number(row['level'], MAX_LEVELS - 1) == index, 'LEVEL_ORDER')
            for name in LEVEL_FIELDS:
                number(row[name], U63)
            levels.append({name: row[name] for name in ('level', *LEVEL_FIELDS)})
    else:
        require(value['status'] == 'UNAVAILABLE' and type(value['unavailable_reason']) is str
            and value['unavailable_reason'] in DB_REASONS and value['compaction_counts'] is None
            and value['levels'] is None, 'UNAVAILABLE_DATABASE_SHAPE')
        if not value['enabled']:
            require(value['unavailable_reason'] == 'INDEXER_DISABLED' and epoch is None
                and all(v is None for v in times.values()), 'DISABLED_INDEXER_SHAPE')
        else:
            require(value['unavailable_reason'] != 'INDEXER_DISABLED', 'DISABLED_INDEXER_SHAPE')
        if value['unavailable_reason'] == 'DATABASE_NOT_OBSERVED':
            require(epoch is None and all(v is None for v in times.values()), 'UNOBSERVED_DATABASE_SHAPE')
    return {'role': role, 'enabled': value['enabled'], 'open_epoch': epoch, **times,
        'status': value['status'], 'unavailable_reason': value['unavailable_reason'],
        'compaction_counts': counts, 'levels': levels}


def snapshot(value, expected_process, index_enabled):
    require(type(index_enabled) is bool, 'INDEXER_CONFIGURATION_REQUIRED')
    keys(value, ('schema', 'process', 'clock', 'scope', 'sample_started_ns', 'sample_finished_ns', 'databases'))
    require(value['schema'] == 'cec-native-storage-snapshot-v1' and value['scope'] == NATIVE_SCOPE
        and value['clock'] == NATIVE_CLOCK, 'SNAPSHOT_SCHEMA_OR_SCOPE')
    owner = process(value['process'], image=True)
    require({k: owner[k] for k in ('pid', 'start_ticks', 'boot_id')} == process(expected_process), 'SNAPSHOT_PROCESS_MISMATCH')
    begin, end = number(value['sample_started_ns'], U63), number(value['sample_finished_ns'], U63)
    require(begin <= end, 'SNAPSHOT_CLOCK_ORDER')
    require(type(value['databases']) is list and len(value['databases']) == len(ROLES), 'DATABASE_CENSUS')
    rows = [database(row, role, begin, end, index_enabled) for role, row in zip(ROLES, value['databases'])]
    previous = begin
    for row in rows:
        if row['sample_started_ns'] is not None:
            require(number(row['sample_started_ns']) >= previous, 'DATABASE_SAMPLE_ORDER')
            previous = number(row['sample_finished_ns'] or row['sample_started_ns'])
    return {'schema': value['schema'], 'process': owner, 'clock': NATIVE_CLOCK, 'scope': NATIVE_SCOPE,
        'sample_started_ns': value['sample_started_ns'], 'sample_finished_ns': value['sample_finished_ns'], 'databases': rows}


def project_response(value, expected_context, expected_process, request_id, index_enabled):
    expected, owner = context(expected_context), process(expected_process)
    require(type(index_enabled) is bool, 'INDEXER_CONFIGURATION_REQUIRED')
    pattern(request_id, r'[0-9a-f]{32}')
    keys(value, ('schema', *CONTEXT, 'request_id', 'outcome', 'code', 'snapshot'))
    require(value['schema'] == 'cec-native-storage-response-v1', 'RESPONSE_SCHEMA')
    require(context({name: value[name] for name in CONTEXT}) == expected and
        value['request_id'] == request_id, 'RESPONSE_CONTEXT_MISMATCH')
    projected = None
    if value['outcome'] == 'SNAPSHOT':
        require(value['code'] == 'OK' and value['snapshot'] is not None, 'RESPONSE_OUTCOME')
        projected = snapshot(value['snapshot'], owner, index_enabled)
    else:
        require(value['snapshot'] is None and ((value['outcome'] == 'BUSY' and value['code'] == 'STORAGE_OBSERVER_OCCUPIED')
            or (value['outcome'] == 'REFUSED' and value['code'] == 'IDENTITY_MISMATCH')
            or (value['outcome'] == 'UNAVAILABLE' and type(value['code']) is str and value['code'] in GLOBAL_REASONS)),
            'RESPONSE_OUTCOME')
    return {'schema': value['schema'], **expected, 'request_id': request_id,
        'outcome': value['outcome'], 'code': value['code'], 'snapshot': projected}


def decode_response(raw, expected_context, expected_process, request_id, index_enabled):
    return project_response(json_object(raw, MAX_RESPONSE), expected_context, expected_process, request_id, index_enabled)


def project_endpoint(value, expected_context, expected_process, index_enabled):
    expected, owner = context(expected_context), process(expected_process)
    require(type(index_enabled) is bool, 'INDEXER_CONFIGURATION_REQUIRED')
    keys(value, ('schema', 'context', 'expected_process', 'request_id', 'observer_process',
        'request_started_ns', 'request_deadline_ns', 'request_finished_ns', 'process_before', 'process_after', 'peer_process',
        'response', 'unavailable_reason'))
    require(value['schema'] == 'cec-native-storage-endpoint-v1' and context(value['context']) == expected
        and process(value['expected_process']) == owner, 'ENDPOINT_CONTEXT')
    observer = process(value['observer_process'])
    require(observer['boot_id'] == owner['boot_id'], 'OBSERVATION_BOOT_MISMATCH')
    begin, end = number(value['request_started_ns']), number(value['request_finished_ns'])
    deadline = number(value['request_deadline_ns'])
    require(begin <= end and begin + DEADLINE_NS <= U64 and deadline == begin + DEADLINE_NS,
            'REQUEST_CLOCK_BOUND')
    request_id = pattern(value['request_id'], r'[0-9a-f]{32}')
    observed = {name: None if value[name] is None else process(value[name])
                for name in ('process_before', 'process_after', 'peer_process')}
    response = None if value['response'] is None else project_response(value['response'], expected, owner, request_id, index_enabled)
    reason = value['unavailable_reason']
    if reason is None:
        require(response is not None and all(row == owner for row in observed.values()), 'ENDPOINT_AUTHENTICATION_MISSING')
    else:
        require(type(reason) is str and reason in READ_REASONS and response is None, 'ENDPOINT_UNAVAILABLE_SHAPE')
    require(end <= deadline or (reason == 'REQUEST_TIMEOUT' and response is None), 'LATE_RESPONSE_REFUSED')
    return {'schema': value['schema'], 'context': expected, 'expected_process': owner,
        'request_id': request_id, 'observer_process': observer, 'request_started_ns': value['request_started_ns'],
        'request_deadline_ns': value['request_deadline_ns'],
        'request_finished_ns': value['request_finished_ns'], **observed, 'response': response, 'unavailable_reason': reason}


def missing(reason):
    return {'value': None, 'unavailable_reason': reason}


def difference(before, after, maximum):
    first, last = number(before, maximum), number(after, maximum)
    return missing('COUNTER_DECREASE_OR_WRAP') if last < first else {'value': str(last - first), 'unavailable_reason': None}


def interval(before, after, expected_context, expected_process, index_enabled):
    """Retain validated endpoints; never sum dynamic level censuses into totals."""
    ctx, owner = context(expected_context), process(expected_process)
    require(type(index_enabled) is bool, 'INDEXER_CONFIGURATION_REQUIRED')
    left = None if before is None else project_endpoint(before, ctx, owner, index_enabled)
    right = None if after is None else project_endpoint(after, ctx, owner, index_enabled)
    reason, a, b = None, None, None
    if left is None or right is None:
        reason = 'MISSING_BEFORE_ENDPOINT' if left is None else 'MISSING_AFTER_ENDPOINT'
    elif left['unavailable_reason'] is not None or right['unavailable_reason'] is not None:
        reason = 'BEFORE_ENDPOINT_UNAVAILABLE' if left['unavailable_reason'] is not None else 'AFTER_ENDPOINT_UNAVAILABLE'
    elif left['observer_process'] != right['observer_process']:
        reason = 'OBSERVER_PROCESS_CHANGED'
    elif number(left['request_finished_ns']) > number(right['request_started_ns']):
        reason = 'REQUEST_BRACKETS_OVERLAP'
    elif left['response']['snapshot'] is None or right['response']['snapshot'] is None:
        reason = 'BEFORE_SNAPSHOT_UNAVAILABLE' if left['response']['snapshot'] is None else 'AFTER_SNAPSHOT_UNAVAILABLE'
    else:
        a, b = left['response']['snapshot'], right['response']['snapshot']
        if a['process']['image_epoch'] != b['process']['image_epoch']:
            reason = 'PROCESS_IMAGE_CHANGED'
        elif number(a['sample_finished_ns']) > number(b['sample_started_ns']):
            reason = 'NATIVE_CLOCK_REGRESSION'
    rows = []
    for index, role in enumerate(ROLES):
        why = reason
        first, last = (None, None) if a is None or b is None else (a['databases'][index], b['databases'][index])
        if why is None:
            if not first['enabled'] or not last['enabled']:
                why = 'INDEXER_DISABLED'
            elif first['status'] != 'OBSERVED' or last['status'] != 'OBSERVED':
                why = 'BEFORE_DATABASE_UNAVAILABLE' if first['status'] != 'OBSERVED' else 'AFTER_DATABASE_UNAVAILABLE'
            elif first['open_epoch'] != last['open_epoch']:
                why = 'DATABASE_REOPENED'
            elif (first['open_started_ns'], first['open_finished_ns']) != (last['open_started_ns'], last['open_finished_ns']):
                why = 'DATABASE_OPEN_BRACKET_CHANGED'
            elif number(first['sample_finished_ns']) > number(last['sample_started_ns']):
                why = 'DATABASE_CLOCK_REGRESSION'
        counts = {name: missing(why) if why else difference(first['compaction_counts'][name], last['compaction_counts'][name], U32)
                  for name in COUNTS}
        level_reason, levels = why, None
        if level_reason is None and [r['level'] for r in first['levels']] != [r['level'] for r in last['levels']]:
            level_reason = 'LEVEL_CENSUS_CHANGED'
        if level_reason is None and not first['levels']:
            level_reason = 'NO_RETURNED_LEVEL_COVERAGE'
        if level_reason is None:
            levels = [{'level': one['level'], **{name: difference(one[name], two[name], U63) for name in LEVEL_FIELDS}}
                      for one, two in zip(first['levels'], last['levels'])]
        rows.append({'role': role, 'compaction_counts': counts, 'levels': levels,
            'database_unavailable_reason': why, 'levels_unavailable_reason': level_reason})
    return {'schema': 'cec-native-storage-interval-v1', 'scope': INTERVAL_SCOPE, 'context': ctx,
        'expected_process': owner, 'index_enabled': index_enabled, 'before': left, 'after': right,
        'interval_unavailable_reason': reason, 'count_unit': 'native_uint32_compaction_count',
        'level_units': {'compaction_read_bytes': 'completed_sstable_file_bytes',
            'compaction_write_bytes': 'completed_sstable_file_bytes', 'compaction_duration_ns': 'native_accumulated_nanoseconds'},
        'databases': rows}


def _remaining(deadline):
    remaining = deadline - time.monotonic_ns()
    require(remaining > 0, 'REQUEST_TIMEOUT')
    return remaining / 1_000_000_000


def _proc_identity(pid):
    try:
        def read(path, limit):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                raw = os.read(fd, limit + 1)
                require(len(raw) <= limit, 'PROCESS_UNOBSERVED')
                return raw.decode('ascii').strip()
            finally:
                os.close(fd)
        raw = read('/proc/' + str(pid) + '/stat', 16384)
        require(raw.split('(', 1)[0].strip() == str(pid), 'PROCESS_UNOBSERVED')
        fields = raw.rsplit(')', 1)[1].split()
        require(len(fields) >= 20 and fields[0] not in ('Z', 'X', 'x'), 'PROCESS_UNOBSERVED')
        return process({'pid': str(pid), 'start_ticks': fields[19],
            'boot_id': read('/proc/sys/kernel/random/boot_id', 128)})
    except (OSError, UnicodeError, IndexError, Invalid):
        raise Invalid('PROCESS_UNOBSERVED') from None


def _private_directory(info):
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o700, 'GUARD_DIRECTORY_UNAVAILABLE')


def _inode(info):
    return info.st_dev, info.st_ino


@contextlib.contextmanager
def _guard_home(run_directory, validator_id, expected_context, deadline):
    path = Path(run_directory)
    require(path.is_absolute() and path.anchor == '/' and str(path) == str(run_directory) and len(str(path)) <= 4096
        and '..' not in path.parts and len(path.parts) + 3 <= MAX_PATH_DEPTH
        and path.parent.name == 'runs' and path.parent.parent.name == '.local',
        'GUARD_DIRECTORY_UNAVAILABLE')
    pattern(validator_id, r'v[0-9]{3}')
    with contextlib.ExitStack() as stack:
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        held = []
        for name in (*path.parts[1:], 'validators', validator_id, 'native-guard'):
            _remaining(deadline)
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            stack.callback(os.close, child)
            held.append((fd, name, child))
            fd = child
        for _, _, opened in held[-4:]:
            _private_directory(os.fstat(opened))
        run_fd = held[-4][2]
        sentinel_fd = os.open('RUN-SENTINEL.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=run_fd)
        stack.callback(os.close, sentinel_fd)
        info = os.fstat(sentinel_fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0
            and info.st_nlink == 1 and 0 < info.st_size <= MAX_REQUEST, 'GUARD_DIRECTORY_UNAVAILABLE')
        raw = os.read(sentinel_fd, MAX_REQUEST + 1)
        require(len(raw) == info.st_size and not os.read(sentinel_fd, 1), 'GUARD_DIRECTORY_UNAVAILABLE')
        sentinel_identity = (_inode(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)
        sentinel = json_object(raw, MAX_REQUEST)
        keys(sentinel, ('schema', 'run_id', 'canonical_path', 'created_utc'))
        require(sentinel['schema'] == 'cec-lab-run-v0' and sentinel['run_id'] == expected_context['run_id']
            and sentinel['canonical_path'] == str(path) and type(sentinel['created_utc']) is str
            and len(sentinel['created_utc']) <= 32, 'GUARD_DIRECTORY_UNAVAILABLE')
        def unchanged():
            _remaining(deadline)
            for parent, name, opened in held:
                require(_inode(os.stat(name, dir_fd=parent, follow_symlinks=False)) == _inode(os.fstat(opened)),
                    'GUARD_DIRECTORY_UNAVAILABLE')
            for _, _, opened in held[-4:]:
                _private_directory(os.fstat(opened))
            for current in (os.fstat(sentinel_fd), os.stat('RUN-SENTINEL.json', dir_fd=run_fd, follow_symlinks=False)):
                require((_inode(current), current.st_size, current.st_mtime_ns, current.st_ctime_ns, current.st_mode)
                    == sentinel_identity, 'GUARD_DIRECTORY_UNAVAILABLE')
        unchanged()
        yield fd, unchanged


def _socket_identity(directory):
    info = os.stat('sync-control.sock', dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o600, 'SOCKET_UNAVAILABLE')
    return _inode(info)


def _read_exact(connection, length, deadline):
    result = bytearray()
    while len(result) < length:
        connection.settimeout(_remaining(deadline))
        chunk = connection.recv(length - len(result))
        require(bool(chunk), 'INVALID_NATIVE_STORAGE_EVIDENCE')
        result.extend(chunk)
    return bytes(result)


def read_endpoint(run_directory, validator_id, expected_context, expected_process, request_id, index_enabled):
    """One finite observation through the exact owner's fixed private socket.

    Metadata reads are bounded; like the existing supervisor, the caller must
    additionally bound its process if the kernel stalls a filesystem syscall.
    No file is modified and no socket is removed. Returned errors are fixed.
    """
    ctx, owner = context(expected_context), process(expected_process)
    require(type(index_enabled) is bool, 'INDEXER_CONFIGURATION_REQUIRED')
    raw_request = request(ctx, request_id)
    observer = _proc_identity(os.getpid())
    require(observer['boot_id'] == owner['boot_id'], 'OBSERVATION_BOOT_MISMATCH')
    started = time.monotonic_ns()
    deadline = started + DEADLINE_NS
    endpoint = {'schema': 'cec-native-storage-endpoint-v1', 'context': ctx, 'expected_process': owner,
        'request_id': request_id, 'observer_process': observer, 'request_started_ns': str(started),
        'request_deadline_ns': str(deadline), 'request_finished_ns': str(started), 'process_before': None, 'process_after': None,
        'peer_process': None, 'response': None, 'unavailable_reason': None}
    try:
        endpoint['process_before'] = _proc_identity(int(owner['pid']))
        require(endpoint['process_before'] == owner, 'PROCESS_CHANGED')
        with _guard_home(run_directory, validator_id, ctx, deadline) as (directory, unchanged):
            original_socket = _socket_identity(directory)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(_remaining(deadline))
                connection.connect('/proc/self/fd/' + str(directory) + '/sync-control.sock')
                pid, uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                require(uid == os.geteuid() and pid == int(owner['pid']), 'PEER_IDENTITY_MISMATCH')
                endpoint['peer_process'] = _proc_identity(pid)
                require(endpoint['peer_process'] == owner, 'PEER_IDENTITY_MISMATCH')
                unchanged()
                require(_socket_identity(directory) == original_socket, 'SOCKET_CHANGED')
                connection.settimeout(_remaining(deadline))
                connection.sendall(struct.pack('>I', len(raw_request)) + raw_request)
                length = struct.unpack('>I', _read_exact(connection, 4, deadline))[0]
                require(0 < length <= MAX_RESPONSE, 'INVALID_NATIVE_STORAGE_EVIDENCE')
                raw = _read_exact(connection, length, deadline)
                connection.settimeout(_remaining(deadline))
                require(connection.recv(1) == b'', 'INVALID_NATIVE_STORAGE_EVIDENCE')
                value = decode_response(raw, ctx, owner, request_id, index_enabled)
                endpoint['process_after'] = _proc_identity(int(owner['pid']))
                require(endpoint['process_after'] == owner, 'PROCESS_CHANGED')
                unchanged()
                require(_socket_identity(directory) == original_socket, 'SOCKET_CHANGED')
                _remaining(deadline)
                endpoint['response'] = value
    except (TimeoutError, socket.timeout):
        endpoint['unavailable_reason'] = 'REQUEST_TIMEOUT'
    except Invalid as error:
        endpoint['unavailable_reason'] = str(error) if str(error) in READ_REASONS else 'INVALID_NATIVE_STORAGE_EVIDENCE'
    except (OSError, ValueError, OverflowError):
        endpoint['unavailable_reason'] = 'REQUEST_UNAVAILABLE'
    endpoint['request_finished_ns'] = str(time.monotonic_ns())
    if endpoint['unavailable_reason'] is not None:
        endpoint['response'] = None
    # A late syscall/timeout is retained at its actual time, never clamped into
    # an allegedly timely interval. Only an unavailable timeout may be late.
    if number(endpoint['request_finished_ns']) - started > DEADLINE_NS:
        endpoint['response'] = None
        endpoint['unavailable_reason'] = 'REQUEST_TIMEOUT'
    return project_endpoint(endpoint, ctx, owner, index_enabled)
