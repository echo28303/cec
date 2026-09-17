"""Pure projection of CEC RocksDB telemetry; no collection, filesystem or CLI I/O.

The caller supplies trusted run/member, process and supervisor-clock identities.
This module neither discovers nor authenticates them. All u64s, including PIDs,
indices and coverage counts, are canonical decimal strings. The exact four-row
aggregate is a bounded n4 experiment helper, not a protocol roster restriction.
"""
from __future__ import annotations

import json
import re

U64_MAX = (1 << 64) - 1
MAX_STORAGE_JSON = 32768
COUNTER_UNITS = {
    'compact_file_read_bytes': 'bytes', 'compact_file_write_bytes': 'bytes',
    'flush_file_write_bytes': 'bytes', 'compaction_cpu_us': 'microseconds',
    'timed_compaction_runs': 'recorded_runs', 'compaction_run_us': 'microseconds',
    'timed_flush_runs': 'recorded_runs', 'flush_run_us': 'microseconds',
}
GAUGES = ('running_compactions', 'running_flushes')
CF_UNITS = {
    'compaction_pending': 'boolean_0_or_1', 'mem_table_flush_pending': 'boolean_0_or_1',
    'immutable_memtables': 'count', 'estimated_pending_compaction_bytes': 'bytes_level_compaction_estimate',
    'background_errors': 'count',
}
CF_NAMES = ('default', 'meta', 'tx', 'reserve_history', 'reserve_votes', 'certified_owner',
    'rc', 'publish_votes', 'receipts', 'checkpoint_spends', 'checkpoint_tx', 'commitments',
    'tree_state', 'checkpoint_blocks', 'prepared', 'outbox', 'evidence')
FIXED = {
    'schema_version': 'cec-storage-metrics-v1',
    'scope': 'CEC RocksDB only; excludes native engine database, signing journals and physical device I/O',
    'clock_scope': 'node monotonic nanoseconds from before this DB open; compare only within this epoch',
    'configured_statistics_level': 'except_detailed_timers',
    'collection_scope': 'individually read cumulative counters and gauges, not one atomic snapshot; includes open recovery, excludes future work and DB close; no statistics reset',
    'counter_scope': 'RocksDB accounting postings; timed Run phases may straddle sample boundaries and precede manifest success; excludes metadata-only trivial moves and FIFO-only deletion jobs',
    'db_gauge_scope': 'DB-global counts, observed once per snapshot; not per-column-family totals',
}
PROPERTY_REASONS = frozenset({'UNSUPPORTED_PROPERTY', 'PROPERTY_READ_FAILED'})
CF_REASONS = PROPERTY_REASONS | {'MISSING_COLUMN_FAMILY'}
REQUEST_REASONS = frozenset({'REQUEST_TIMEOUT', 'API_BUSY', 'API_STORAGE_FAILURE',
    'REQUEST_UNAVAILABLE', 'REQUEST_NOT_ATTEMPTED'})
CONTEXT_FIELDS = ('run_id', 'mode', 'network_id_hex', 'config_hash_hex', 'profile_id_hex',
    'transport_peer_id', 'native_engine_node_id')
SHARED_CONTEXT = CONTEXT_FIELDS[:5]
INTERVAL_SCOPE = ('Differences between two observed cumulative postings in one process and DB-open epoch. '
    'Supervisor request and Store-local brackets are distinct clocks. Includes any work between those '
    'endpoints; no Rust action-clock, warmup, steady-state, shutdown or physical-device attribution.')
NETWORK_SCOPE = ('Sum of four declared validators\' available counter differences over their individually '
    'retained request brackets. Endpoints are sequential, not simultaneous. Observed subtotals are '
    'partial coverage, never a replacement whole-network total. No gauge or column-family sums.')


class Invalid(ValueError):
    """Only fixed case codes; input strings and native errors are never echoed."""


def require(condition, code):
    if not condition:
        raise Invalid(code)


def keys(value, names):
    require(type(value) is dict and set(value) == set(names), 'EXACT_FIELDS_REQUIRED')


def u64(value):
    require(type(value) is str and len(value) <= 20
            and re.fullmatch(r'0|[1-9][0-9]*', value) is not None, 'CANONICAL_U64_REQUIRED')
    parsed = int(value)
    require(parsed <= U64_MAX, 'U64_RANGE')
    return parsed


def identifier(value, pattern):
    require(type(value) is str and re.fullmatch(pattern, value) is not None, 'IDENTIFIER_FORMAT')
    return value


def context(value):
    keys(value, CONTEXT_FIELDS)
    result = {'run_id': identifier(value['run_id'], r'[0-9a-f]{32}')}
    require(value['mode'] in ('cec', 'bft-control'), 'MODE')
    result['mode'] = value['mode']
    for name in ('network_id_hex', 'config_hash_hex', 'profile_id_hex'):
        result[name] = identifier(value[name], r'[0-9a-f]{64}')
    result['transport_peer_id'] = identifier(value['transport_peer_id'], r'[1-9A-HJ-NP-Za-km-z]{32,96}')
    result['native_engine_node_id'] = identifier(value['native_engine_node_id'], r'[0-9a-f]{40}')
    return result


def process(value):
    keys(value, ('pid', 'start_ticks', 'boot_id'))
    require(u64(value['pid']) > 0 and u64(value['start_ticks']) > 0, 'PROCESS_IDENTITY_RANGE')
    return {'pid': value['pid'], 'start_ticks': value['start_ticks'],
        'boot_id': identifier(value['boot_id'], r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')}


def clock(value):
    keys(value, ('process', 'origin_monotonic_ns'))
    u64(value['origin_monotonic_ns'])
    return {'process': process(value['process']), 'origin_monotonic_ns': value['origin_monotonic_ns']}


def metric(value, reasons, maximum=U64_MAX):
    keys(value, ('value', 'unavailable_reason'))
    if value['value'] is None:
        require(type(value['unavailable_reason']) is str and value['unavailable_reason'] in reasons,
                'METRIC_UNAVAILABLE_REASON')
    else:
        require(value['unavailable_reason'] is None, 'METRIC_VALUE_REASON_CONFLICT')
        require(u64(value['value']) <= maximum, 'PROPERTY_VALUE_RANGE')
    return {'value': value['value'], 'unavailable_reason': value['unavailable_reason']}


def project_storage(value, expected_context):
    """Validate the exact Node storage schema and trusted caller context."""
    expected = context(expected_context)
    keys(value, (*FIXED, 'context', 'db_open_epoch_hex', 'sample_started_ns', 'sample_finished_ns',
        'statistics_available', 'counter_units', 'counters', 'db_gauges',
        'column_family_gauge_units', 'column_families'))
    require(all(value[name] == literal for name, literal in FIXED.items()), 'STORAGE_SCHEMA_OR_SCOPE')
    observed = context(value['context'])
    require(observed == expected, 'STORAGE_CONTEXT_MISMATCH')
    epoch = identifier(value['db_open_epoch_hex'], r'[0-9a-f]{32}')
    require(u64(value['sample_started_ns']) <= u64(value['sample_finished_ns']), 'NATIVE_CLOCK_ORDER')
    require(type(value['statistics_available']) is bool, 'BOOLEAN_REQUIRED')
    for name, units in [('counter_units', COUNTER_UNITS), ('column_family_gauge_units', CF_UNITS)]:
        keys(value[name], units)
        require(value[name] == units, 'METRIC_UNITS')
    keys(value['counters'], COUNTER_UNITS)
    counters = {name: metric(value['counters'][name], {'STATISTICS_DISABLED'}) for name in COUNTER_UNITS}
    require(all((item['value'] is not None) == value['statistics_available'] for item in counters.values()),
            'STATISTICS_AVAILABILITY_MISMATCH')
    keys(value['db_gauges'], GAUGES)
    gauges = {name: metric(value['db_gauges'][name], PROPERTY_REASONS) for name in GAUGES}
    families = value['column_families']
    require(type(families) is list and len(families) == len(CF_NAMES), 'COLUMN_FAMILY_COUNT')
    projected = []
    for row, name in zip(families, CF_NAMES):
        keys(row, ('name', *CF_UNITS))
        require(row['name'] == name, 'COLUMN_FAMILY_ORDER')
        fields = {}
        for field in CF_UNITS:
            flag = field in ('compaction_pending', 'mem_table_flush_pending')
            fields[field] = metric(row[field], CF_REASONS | ({'INVALID_PROPERTY_VALUE'} if flag else set()),
                                  1 if flag else U64_MAX)
        projected.append({'name': name, **fields})
    return {**FIXED, 'context': observed, 'db_open_epoch_hex': epoch,
        'sample_started_ns': value['sample_started_ns'], 'sample_finished_ns': value['sample_finished_ns'],
        'statistics_available': value['statistics_available'], 'counter_units': dict(COUNTER_UNITS),
        'counters': counters, 'db_gauges': gauges, 'column_family_gauge_units': dict(CF_UNITS),
        'column_families': projected}


def decode_storage(raw, expected_context):
    """Optional bounded strict JSON decoder; callers may already have a dict."""
    require(type(raw) is bytes and len(raw) <= MAX_STORAGE_JSON, 'STORAGE_JSON_BOUND')
    def pairs(items):
        result = {}
        for name, value in items:
            require(name not in result, 'DUPLICATE_JSON_FIELD')
            result[name] = value
        return result
    def number(_):
        # The storage schema has booleans and decimal strings, no JSON numbers.
        raise Invalid('JSON_NUMBER')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
            parse_constant=number, parse_int=number, parse_float=number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise Invalid('STORAGE_JSON_ENCODING') from None
    return project_storage(value, expected_context)


def project_endpoint(value, expected_context, expected_process, expected_clock):
    """Preserve a bounded attempted request, including explicit failed attempts.

    A changed/missing process makes this endpoint unavailable even if its storage
    body is valid. Malformed/context-mismatched bodies are rejected, not treated
    as harmless collection failures. No health.ready predicate is involved.
    """
    expected = process(expected_process)
    expected_time = clock(expected_clock)
    keys(value, ('schema', 'clock', 'request_started_ns', 'request_finished_ns',
        'process_before', 'process_after', 'storage', 'unavailable_reason'))
    require(value['schema'] == 'cec-storage-endpoint-v1', 'ENDPOINT_SCHEMA')
    observed_clock = clock(value['clock'])
    require(observed_clock == expected_time, 'CLOCK_IDENTITY_MISMATCH')
    require(expected['boot_id'] == expected_time['process']['boot_id'], 'CLOCK_BOOT_MISMATCH')
    require(u64(value['request_started_ns']) <= u64(value['request_finished_ns']), 'REQUEST_CLOCK_ORDER')
    before = None if value['process_before'] is None else process(value['process_before'])
    after = None if value['process_after'] is None else process(value['process_after'])
    if value['storage'] is None:
        require(type(value['unavailable_reason']) is str and value['unavailable_reason'] in REQUEST_REASONS,
                'ENDPOINT_UNAVAILABLE_REASON')
        storage = None
    else:
        require(value['unavailable_reason'] is None, 'ENDPOINT_VALUE_REASON_CONFLICT')
        storage = project_storage(value['storage'], expected_context)
    # Validate caller context even for an unavailable endpoint.
    context(expected_context)
    reason = value['unavailable_reason']
    if before is None or after is None:
        reason = 'PROCESS_UNOBSERVED'
    elif before != expected or after != expected:
        reason = 'PROCESS_CHANGED'
    return {'schema': 'cec-storage-projected-endpoint-v1', 'clock': observed_clock,
        'request_started_ns': value['request_started_ns'], 'request_finished_ns': value['request_finished_ns'],
        'process_before': before, 'process_after': after, 'storage': storage,
        'request_unavailable_reason': value['unavailable_reason'],
        'status': 'OBSERVED' if reason is None else 'UNAVAILABLE', 'unavailable_reason': reason}


def unavailable(reason):
    return {'value': None, 'unavailable_reason': reason}


def request_bracket(endpoint):
    return {'started_ns': endpoint['request_started_ns'], 'finished_ns': endpoint['request_finished_ns']}


def interval(before, after, expected_context, expected_process, expected_clock):
    """Checked deltas; raw endpoints and final gauges survive failed deltas."""
    expected, owner, observer = context(expected_context), process(expected_process), clock(expected_clock)
    require(owner['boot_id'] == observer['process']['boot_id'], 'CLOCK_BOOT_MISMATCH')
    left = None if before is None else project_endpoint(before, expected, owner, observer)
    right = None if after is None else project_endpoint(after, expected, owner, observer)
    reason = None
    if left is None or right is None:
        reason = 'MISSING_BEFORE_ENDPOINT' if left is None else 'MISSING_AFTER_ENDPOINT'
    elif left['status'] != 'OBSERVED' or right['status'] != 'OBSERVED':
        reason = 'BEFORE_ENDPOINT_UNAVAILABLE' if left['status'] != 'OBSERVED' else 'AFTER_ENDPOINT_UNAVAILABLE'
    elif u64(left['request_finished_ns']) > u64(right['request_started_ns']):
        reason = 'REQUEST_BRACKETS_OVERLAP'
    elif left['storage']['db_open_epoch_hex'] != right['storage']['db_open_epoch_hex']:
        reason = 'DB_REOPENED'
    elif u64(left['storage']['sample_finished_ns']) > u64(right['storage']['sample_started_ns']):
        reason = 'NATIVE_CLOCK_REGRESSION'
    deltas = {}
    for name in COUNTER_UNITS:
        if reason is not None:
            deltas[name] = unavailable(reason)
            continue
        first, last = left['storage']['counters'][name], right['storage']['counters'][name]
        if first['value'] is None or last['value'] is None:
            deltas[name] = unavailable('COUNTER_UNAVAILABLE')
        elif u64(last['value']) < u64(first['value']):
            deltas[name] = unavailable('COUNTER_DECREASE')
        else:
            deltas[name] = {'value': str(u64(last['value']) - u64(first['value'])), 'unavailable_reason': None}
    terminal = right['storage'] if right is not None and right['status'] == 'OBSERVED' else None
    terminal_gauges = None if terminal is None else {
        'db_open_epoch_hex': terminal['db_open_epoch_hex'],
        'sample_started_ns': terminal['sample_started_ns'], 'sample_finished_ns': terminal['sample_finished_ns'],
        'db_gauges': terminal['db_gauges'], 'column_families': terminal['column_families']}
    count = sum(item['value'] is not None for item in deltas.values())
    return {'schema': 'cec-storage-counter-interval-v1', 'context': expected, 'expected_process': owner,
        'clock': observer, 'before': left, 'after': right, 'scope': INTERVAL_SCOPE,
        'request_brackets': {'before': None if left is None else request_bracket(left),
                             'after': None if right is None else request_bracket(right)},
        'counter_units': dict(COUNTER_UNITS), 'counters': deltas,
        'status': 'COMPLETE' if count == len(COUNTER_UNITS) else 'PARTIAL' if count else 'UNAVAILABLE',
        'interval_unavailable_reason': reason, 'available_counter_count': str(count),
        'terminal_gauges': terminal_gauges,
        'terminal_gauges_unavailable_reason': None if terminal_gauges is not None else 'AFTER_ENDPOINT_UNAVAILABLE'}


def envelope(brackets):
    if not brackets:
        return None
    return {'started_ns': str(min(u64(row['started_ns']) for row in brackets)),
            'finished_ns': str(max(u64(row['finished_ns']) for row in brackets))}


def aggregate_four(members, expected_clock):
    """Validate exactly four caller-declared members and recompute every delta.

    An absent member endpoint is still a required row with before/after null.
    Complete totals require all four usable contributions for that counter.
    Checked overflow is unavailable; Python's unbounded int never becomes a
    silently widened or wrapped public u64. No stored derived delta is trusted.
    """
    observer = clock(expected_clock)
    require(type(members) is list and len(members) == 4, 'FOUR_DECLARED_MEMBERS_REQUIRED')
    rows, seen_ids, seen_processes, seen_transport, seen_native = [], set(), set(), set(), set()
    shared = None
    for index, member in enumerate(members):
        keys(member, ('validator_index', 'validator_id', 'expected_context', 'expected_process', 'before', 'after'))
        require(u64(member['validator_index']) == index, 'VALIDATOR_INDEX_ORDER')
        name = identifier(member['validator_id'], r'v[0-9]{3}')
        ctx, owner = context(member['expected_context']), process(member['expected_process'])
        owner_key = (owner['pid'], owner['start_ticks'], owner['boot_id'])
        require(name not in seen_ids and owner_key not in seen_processes
                and ctx['transport_peer_id'] not in seen_transport and ctx['native_engine_node_id'] not in seen_native,
                'DUPLICATE_MEMBER_IDENTITY')
        seen_ids.add(name); seen_processes.add(owner_key)
        seen_transport.add(ctx['transport_peer_id']); seen_native.add(ctx['native_engine_node_id'])
        common = {key: ctx[key] for key in SHARED_CONTEXT}
        require(shared is None or shared == common, 'MEMBER_RUN_CONTEXT_MISMATCH')
        shared = common
        rows.append({'validator_index': str(index), 'validator_id': name,
            'interval': interval(member['before'], member['after'], ctx, owner, observer)})
    counters = {}
    for name in COUNTER_UNITS:
        contributors = [row for row in rows if row['interval']['counters'][name]['value'] is not None]
        subtotal = sum(u64(row['interval']['counters'][name]['value']) for row in contributors)
        overflow = subtotal > U64_MAX
        subtotal_value = unavailable('U64_SUM_OVERFLOW') if overflow else (
            {'value': str(subtotal), 'unavailable_reason': None} if contributors else unavailable('NO_OBSERVED_CONTRIBUTORS'))
        total = dict(subtotal_value) if len(contributors) == 4 else unavailable('INCOMPLETE_MEMBER_COVERAGE')
        counters[name] = {'whole_network_total': total, 'observed_subtotal': subtotal_value,
            'observed_member_count': str(len(contributors)), 'required_member_count': '4',
            'contributor_indices': [row['validator_index'] for row in contributors],
            'missing_contributions': [{'validator_index': row['validator_index'],
                'unavailable_reason': row['interval']['counters'][name]['unavailable_reason']}
                for row in rows if row not in contributors],
            'contributor_request_envelope': envelope([bracket for row in contributors
                for bracket in row['interval']['request_brackets'].values() if bracket is not None])}
    return {'schema': 'cec-storage-four-member-aggregate-v1', 'scope': NETWORK_SCOPE, 'context': shared,
        'clock': observer, 'required_member_count': '4', 'members': rows, 'counter_units': dict(COUNTER_UNITS),
        'counters': counters,
        'before_request_envelope': envelope([row['interval']['request_brackets']['before'] for row in rows
            if row['interval']['request_brackets']['before'] is not None]),
        'after_request_envelope': envelope([row['interval']['request_brackets']['after'] for row in rows
            if row['interval']['request_brackets']['after'] is not None]),
        'all_counter_totals_available': all(item['whole_network_total']['value'] is not None for item in counters.values())}
