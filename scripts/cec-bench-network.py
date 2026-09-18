#!/usr/bin/env python3
"""Fail-closed veth accounting seam for the concurrent benchmark.

The owned namespace controller writes a private request after its sequential
pre-workload snapshots and a private response after its sequential post-workload
snapshots.  This consumer accepts raw counters only and invokes the reviewed
route projector itself; controller-supplied totals are never accepted.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat


ROOT = Path(__file__).resolve().parents[1]
ROUTING_PATH = Path(__file__).resolve().parent / 'cec-net-routing.py'
ROUTING_SHA256 = '4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1'
MAX_INPUT = 16 * 1024**2
MAX_PROCESSES = 64
REQUEST_NAME = 'network-accounting-request.json'
RESPONSE_NAME = 'network-accounting-response.json'
CODE = re.compile(r'[A-Z][A-Z0-9_]{0,95}')
HEX = re.compile(r'[0-9a-f]{64}')
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
INTERFACE_FAILURE_CODES = frozenset({
    'INTERFACE_MISSING_ROLE', 'INTERFACE_SNAPSHOT_FIELDS', 'INTERFACE_NAMESPACE',
    'INTERFACE_CLOCK', 'INTERFACE_TIME', 'INTERFACE_SET', 'INTERFACE_ROW', 'INTERFACE_IDENTITY',
    'INTERFACE_INDEX', 'INTERFACE_INDEX_COLLISION', 'INTERFACE_KIND', 'INTERFACE_MAC',
    'INTERFACE_MTU', 'INTERFACE_PEER', 'INTERFACE_MASTER', 'INTERFACE_ALIAS',
    'INTERFACE_COUNTER_FIELDS', 'INTERFACE_COUNTER', 'INTERFACE_NAMESPACE_CHANGED',
    'INTERFACE_CLOCK_CHANGED', 'INTERFACE_INTERVAL_ORDER', 'INTERFACE_REPLACED',
    'INTERFACE_COUNTER_RESET', 'INTERFACE_VETH_PAIR_IDENTITY',
    'INTERFACE_NAMESPACE_OR_CLOCK_CENSUS',
})
# These are literal public diagnoses, not a pattern for arbitrary exception or
# controller text. Unknown details remain private and map to a fixed refusal.
PUBLIC_FAILURE_CODES = INTERFACE_FAILURE_CODES | frozenset(
    'NETWORK_ACCOUNTING_' + suffix for suffix in (
        'ENCODING CANONICAL_PATH PRIVATE_DIRECTORY PRIVATE_FILE INPUT_BOUND INPUT_CHANGED '
        'DUPLICATE_FIELD NUMBER JSON FAILURE_CODES BINDING_FIELDS RUN_CONTEXT BINDING_HASH '
        'PROCESS_BOUND PROCESS_FIELDS PROCESS_IDENTITY DUPLICATE_PROCESS PROFILE_CONTEXT '
        'BINARY_FREEZE PROCESS_ROLE REQUEST_ABSENT REQUEST_FIELDS REQUEST_STATUS CONTEXT_CHANGED '
        'OWNED_ROSTER_CHANGED EXPECTED_ROUTE_PLAN_ABSENT EXPECTED_ROUTE_PLAN_CHANGED '
        'ROUTE_PROCESS_ROSTER ROUTE_CONTEXT EXPECTED_NAMESPACES_ABSENT EXPECTED_NAMESPACE_VALUE '
        'EXPECTED_NAMESPACE_CENSUS BEFORE_FIELDS CLOCK_CONTEXT NAMESPACE_CONTEXT PROCESS_CLOCK '
        'REQUEST_INVALID RESPONSE_ABSENT REQUEST_REPLACED RESPONSE_FIELDS RESPONSE_STATUS '
        'DRIVER_CLOCK AFTER_FIELDS BEFORE_BOUNDARY AFTER_BOUNDARY INTERFACE_INCOMPLETE '
        'RESPONSE_INVALID ROUTING_INVALID'
    ).split()
) | frozenset({
    'CONTROLLER_COLLECTION_FAILED', 'CONTROLLER_COLLECTION_CANCELLED',
    'CONTROLLER_OWNERSHIP_CHANGED', 'CONTROLLER_COLLECTION_DEADLINE',
    'CONTROLLER_DRIVER_NOT_TERMINAL', 'CONTROLLER_REQUEST_CHANGED',
    'CONTROLLER_INPUT_INVALID', 'CONTROLLER_OUTPUT_FAILED',
})


class NetworkFailure(Exception):
    """Fixed public failure codes only."""


def require(condition, code):
    if not condition:
        raise NetworkFailure(code)


def encoded(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError):
        raise NetworkFailure('NETWORK_ACCOUNTING_ENCODING') from None


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def _file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _bytes(path, private):
    """One stable bounded read, without following any path component link."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'NETWORK_ACCOUNTING_CANONICAL_PATH')
    directory, fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC), None
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        parent = os.fstat(directory)
        require(parent.st_uid == os.getuid() and (not private or parent.st_mode & 0o077 == 0),
                'NETWORK_ACCOUNTING_PRIVATE_DIRECTORY')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink == 1
                and (not private or before.st_mode & 0o077 == 0), 'NETWORK_ACCOUNTING_PRIVATE_FILE')
        require(0 < before.st_size <= MAX_INPUT, 'NETWORK_ACCOUNTING_INPUT_BOUND')
        chunks, remaining = [], before.st_size
        while remaining:
            block = os.read(fd, min(remaining, 65536))
            require(block, 'NETWORK_ACCOUNTING_INPUT_CHANGED')
            chunks.append(block)
            remaining -= len(block)
        named_parent = path.parent.stat(follow_symlinks=False)
        require(not os.read(fd, 1) and _file_identity(before) == _file_identity(os.fstat(fd))
                == _file_identity(os.stat(path.name, dir_fd=directory, follow_symlinks=False))
                and (parent.st_dev, parent.st_ino) == (named_parent.st_dev, named_parent.st_ino),
                'NETWORK_ACCOUNTING_INPUT_CHANGED')
        return b''.join(chunks), _file_identity(before)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def _routing():
    raw, _ = _bytes(ROUTING_PATH, False)
    require(hashlib.sha256(raw).hexdigest() == ROUTING_SHA256, 'NETWORK_ROUTING_SOURCE_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_bench_network_routing', ROUTING_PATH)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(ROUTING_PATH), 'exec'), module.__dict__)
    return module


ROUTING = _routing()


def _pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'NETWORK_ACCOUNTING_DUPLICATE_FIELD')
        value[key] = item
    return value


def _read(path):
    raw, file_identity = _bytes(path, True)
    try:
        value = json.loads(raw, object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(NetworkFailure('NETWORK_ACCOUNTING_NUMBER')))
    except NetworkFailure:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise NetworkFailure('NETWORK_ACCOUNTING_JSON') from None
    return value, hashlib.sha256(raw).hexdigest(), file_identity


def _codes(values):
    require(type(values) is list and len(values) <= 32
            and all(type(item) is str and item in PUBLIC_FAILURE_CODES for item in values)
            and len(set(values)) == len(values), 'NETWORK_ACCOUNTING_FAILURE_CODES')
    return list(values)


def _binding(value):
    fields = {'run_id', 'mode', 'manifest_sha256', 'generated_public_sha256', 'config_sha256',
              'profile_id_hex', 'engine_genesis_sha256', 'freeze_sha256', 'route_plan_sha256'}
    require(type(value) is dict and set(value) == fields, 'NETWORK_ACCOUNTING_BINDING_FIELDS')
    require(type(value['run_id']) is str and re.fullmatch(r'[0-9a-f]{32}', value['run_id'])
            and value['mode'] in ('cec', 'bft-control'), 'NETWORK_ACCOUNTING_RUN_CONTEXT')
    require(all(type(value[name]) is str and HEX.fullmatch(value[name]) for name in fields - {'run_id', 'mode'}),
            'NETWORK_ACCOUNTING_BINDING_HASH')
    return copy.deepcopy(value)


def _processes(value):
    fields = {'operator_id', 'kind', 'pid', 'start_ticks', 'boot_id', 'executable_sha256'}
    require(type(value) is list and 1 <= len(value) <= MAX_PROCESSES, 'NETWORK_ACCOUNTING_PROCESS_BOUND')
    result, identities = [], set()
    for row in value:
        require(type(row) is dict and set(row) == fields, 'NETWORK_ACCOUNTING_PROCESS_FIELDS')
        require(type(row['operator_id']) is str and re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', row['operator_id'])
                and row['kind'] in ('node', 'engine') and type(row['pid']) is int and 1 <= row['pid'] < 2**31
                and type(row['start_ticks']) is str and re.fullmatch(r'[1-9][0-9]{0,19}', row['start_ticks'])
                and type(row['boot_id']) is str and UUID.fullmatch(row['boot_id'])
                and type(row['executable_sha256']) is str and HEX.fullmatch(row['executable_sha256']),
                'NETWORK_ACCOUNTING_PROCESS_IDENTITY')
        identity = row['pid'], row['start_ticks']
        require(identity not in identities, 'NETWORK_ACCOUNTING_DUPLICATE_PROCESS')
        identities.add(identity)
        result.append(copy.deepcopy(row))
    return result


def expected_binding(run, freezes, generated_public_sha256):
    """Build the exact public binding expected in both controller messages."""
    manifest = run.manifest
    profile = manifest.get('profile_id_hex')
    require(type(profile) is str and HEX.fullmatch(profile), 'NETWORK_ACCOUNTING_PROFILE_CONTEXT')
    return {'run_id': manifest['run_id'], 'mode': manifest['mode'], 'manifest_sha256': run.manifest_hash,
            'generated_public_sha256': generated_public_sha256, 'config_sha256': manifest['config_hash_hex'],
            'profile_id_hex': profile, 'engine_genesis_sha256': manifest['engine_genesis_sha256'],
            'freeze_sha256': digest(freezes)}


def expected_processes(records, binary_sha256):
    """Project active lab records into a stable, path-free ownership census."""
    result = []
    require(type(binary_sha256) is dict, 'NETWORK_ACCOUNTING_BINARY_FREEZE')
    for row in records:
        require(row.get('kind') in ('node', 'engine') and row.get('operator') is not None,
                'NETWORK_ACCOUNTING_PROCESS_ROLE')
        # Engine records retain the signing-history guard executable. The
        # native engine image has its own distinct freeze entry.
        name = 'engine_guard' if row['kind'] == 'engine' else 'node'
        require(type(binary_sha256.get(name)) is str and HEX.fullmatch(binary_sha256[name]),
                'NETWORK_ACCOUNTING_BINARY_FREEZE')
        result.append({'operator_id': row['operator'], 'kind': row['kind'], 'pid': row['pid'],
            'start_ticks': str(row['start_ticks']), 'boot_id': row['boot_id'],
            'executable_sha256': binary_sha256[name]})
    return sorted(result, key=lambda item: (item['operator_id'], item['kind']))


def incomplete(binding, *codes, request_sha256=None, route_plan_sha256=None):
    public_binding = copy.deepcopy(binding)
    public_binding.setdefault('route_plan_sha256', route_plan_sha256 or '0' * 64)
    return {'schema': 'cec-concurrent-network-accounting-v1', 'status': 'INCOMPLETE',
        'failure_codes': list(dict.fromkeys(codes)), 'binding': public_binding,
        'request_sha256': request_sha256, 'route_plan_sha256': route_plan_sha256,
        'collection_boundaries_ns': None, 'interface_interval': None,
        'whole_participant_veth': None, 'whole_validator_veth': None, 'client_veth': None,
        'physical_ethernet_or_wan_bytes': None, 'unique_payload_bytes': None,
        'traffic_delivery_complete': None}


def begin(private, binding_without_route, processes, expected_clock, *,
          expected_route_plan=None, expected_namespaces=None):
    """Validate the immutable pre-driver request, or retain a null result."""
    request_path = Path(private) / REQUEST_NAME
    if not request_path.exists():
        return {'result': incomplete(binding_without_route, 'NETWORK_ACCOUNTING_REQUEST_ABSENT'), 'request': None}
    try:
        request, request_sha, request_identity = _read(request_path)
        fields = {'schema', 'status', 'failure_codes', 'binding', 'route_plan',
                  'owned_process_roster', 'before'}
        require(type(request) is dict and set(request) == fields
                and request['schema'] == 'cec-concurrent-network-accounting-request-v1',
                'NETWORK_ACCOUNTING_REQUEST_FIELDS')
        codes = _codes(request['failure_codes'])
        require(request['status'] in ('READY', 'INCOMPLETE'), 'NETWORK_ACCOUNTING_REQUEST_STATUS')
        binding = _binding(request['binding'])
        route_sha = digest(request['route_plan'])
        expected = {**binding_without_route, 'route_plan_sha256': route_sha}
        require(binding == expected, 'NETWORK_ACCOUNTING_CONTEXT_CHANGED')
        roster = _processes(request['owned_process_roster'])
        require(roster == _processes(processes), 'NETWORK_ACCOUNTING_OWNED_ROSTER_CHANGED')
        require(type(expected_route_plan) is dict, 'NETWORK_ACCOUNTING_EXPECTED_ROUTE_PLAN_ABSENT')
        # The caller derives this independently from the frozen run. A route
        # manifest cannot authorize its own substituted peers or endpoints.
        context = {key: binding_without_route[key] for key in ROUTING.CONTEXT_KEYS}
        ROUTING.validate_route_plan(expected_route_plan, context, expected_route_plan['roster'])
        require(request['route_plan'] == expected_route_plan, 'NETWORK_ACCOUNTING_EXPECTED_ROUTE_PLAN_CHANGED')
        route_operators = sorted(row['operator_id'] for row in request['route_plan']['roster'])
        process_operators = sorted({row['operator_id'] for row in roster})
        require(route_operators == process_operators
                and all([row['kind'] for row in roster if row['operator_id'] == name] == ['engine', 'node']
                        for name in process_operators), 'NETWORK_ACCOUNTING_ROUTE_PROCESS_ROSTER')
        require(request['route_plan']['context'] == {key: binding[key] for key in
            ('run_id', 'manifest_sha256', 'generated_public_sha256', 'config_sha256', 'engine_genesis_sha256', 'mode')},
            'NETWORK_ACCOUNTING_ROUTE_CONTEXT')
        if request['status'] != 'READY' or codes:
            require(request['status'] == 'INCOMPLETE' and codes, 'NETWORK_ACCOUNTING_REQUEST_STATUS')
            return {'result': incomplete(binding, *codes, request_sha256=request_sha,
                                          route_plan_sha256=route_sha), 'request': None}
        # Structural validation occurs again in project_interval; doing it here
        # guarantees the baseline predates launch and is immutable by hash.
        roles = [row['role'] for row in request['route_plan']['participants']] + ['bridge']
        require(type(expected_namespaces) is dict and set(expected_namespaces) == set(roles),
                'NETWORK_ACCOUNTING_EXPECTED_NAMESPACES_ABSENT')
        for namespace in expected_namespaces.values():
            require(type(namespace) is dict and set(namespace) == {'net', 'user'}
                    and all(type(number) is int and 0 < number <= 2**64 - 1 for number in namespace.values()),
                    'NETWORK_ACCOUNTING_EXPECTED_NAMESPACE_VALUE')
        require(len({row['net'] for row in expected_namespaces.values()}) == len(roles)
                and len({row['user'] for row in expected_namespaces.values()}) == 1,
                'NETWORK_ACCOUNTING_EXPECTED_NAMESPACE_CENSUS')
        require(type(request['before']) is dict and set(request['before']) <= set(roles),
                'NETWORK_ACCOUNTING_BEFORE_FIELDS')
        require(type(expected_clock) is dict
                and all(type(row) is dict and row.get('clock') == expected_clock
                        for row in request['before'].values()), 'NETWORK_ACCOUNTING_CLOCK_CONTEXT')
        require(all(row.get('namespace') == expected_namespaces[name]
                    for name, row in request['before'].items()), 'NETWORK_ACCOUNTING_NAMESPACE_CONTEXT')
        require(all(row['boot_id'] == expected_clock.get('boot_id') for row in roster),
                'NETWORK_ACCOUNTING_PROCESS_CLOCK')
        return {'result': None, 'request': request, 'request_sha256': request_sha,
                'request_identity': request_identity, 'route_plan_sha256': route_sha,
                'expected_namespaces': copy.deepcopy(expected_namespaces),
                'expected_clock': copy.deepcopy(expected_clock)}
    except (NetworkFailure, ROUTING.RoutingFailure) as error:
        code = 'NETWORK_ACCOUNTING_ROUTING_INVALID' if isinstance(error, ROUTING.RoutingFailure) else str(error)
        if code not in PUBLIC_FAILURE_CODES:
            code = 'NETWORK_ACCOUNTING_REQUEST_INVALID'
        return {'result': incomplete(binding_without_route, code), 'request': None}
    except (OSError, KeyError, TypeError, ValueError):
        return {'result': incomplete(binding_without_route, 'NETWORK_ACCOUNTING_REQUEST_INVALID'), 'request': None}


def finish(state, private, driver_started_ns, driver_finished_ns):
    """Validate the matching post-driver response and compute raw deltas."""
    if state['request'] is None:
        return state['result']
    request = state['request']
    binding = request['binding']
    response_path = Path(private) / RESPONSE_NAME
    if not response_path.exists():
        return incomplete(binding, 'NETWORK_ACCOUNTING_RESPONSE_ABSENT',
            request_sha256=state['request_sha256'], route_plan_sha256=state['route_plan_sha256'])
    try:
        retained, request_hash, request_identity = _read(Path(private) / REQUEST_NAME)
        require(request_hash == state['request_sha256'] and request_identity == state['request_identity']
                and retained == request, 'NETWORK_ACCOUNTING_REQUEST_REPLACED')
        response, _, _ = _read(response_path)
        fields = {'schema', 'status', 'failure_codes', 'request_sha256', 'binding',
                  'owned_process_roster', 'after'}
        require(type(response) is dict and set(response) == fields
                and response['schema'] == 'cec-concurrent-network-accounting-response-v1',
                'NETWORK_ACCOUNTING_RESPONSE_FIELDS')
        codes = _codes(response['failure_codes'])
        require(response['status'] in ('COMPLETE', 'INCOMPLETE'), 'NETWORK_ACCOUNTING_RESPONSE_STATUS')
        require(response['request_sha256'] == state['request_sha256'], 'NETWORK_ACCOUNTING_REQUEST_REPLACED')
        require(_binding(response['binding']) == binding, 'NETWORK_ACCOUNTING_CONTEXT_CHANGED')
        require(_processes(response['owned_process_roster']) == _processes(request['owned_process_roster']),
                'NETWORK_ACCOUNTING_OWNED_ROSTER_CHANGED')
        if response['status'] != 'COMPLETE' or codes:
            require(response['status'] == 'INCOMPLETE' and codes, 'NETWORK_ACCOUNTING_RESPONSE_STATUS')
            return incomplete(binding, *codes, request_sha256=state['request_sha256'],
                              route_plan_sha256=state['route_plan_sha256'])
        require(type(driver_started_ns) is int and type(driver_finished_ns) is int
                and 0 <= driver_started_ns <= driver_finished_ns, 'NETWORK_ACCOUNTING_DRIVER_CLOCK')
        roles = [row['role'] for row in request['route_plan']['participants']] + ['bridge']
        require(type(response['after']) is dict and set(response['after']) <= set(roles),
                'NETWORK_ACCOUNTING_AFTER_FIELDS')
        for row in request['before'].values():
            require(type(row) is dict and type(row.get('end_ns')) is int
                    and row['end_ns'] <= driver_started_ns, 'NETWORK_ACCOUNTING_BEFORE_BOUNDARY')
        for row in response['after'].values():
            require(type(row) is dict and type(row.get('start_ns')) is int
                    and row['start_ns'] >= driver_finished_ns, 'NETWORK_ACCOUNTING_AFTER_BOUNDARY')
        require(all(row.get('namespace') == state['expected_namespaces'][name]
                    for name, row in response['after'].items()), 'NETWORK_ACCOUNTING_NAMESPACE_CONTEXT')
        require(all(row.get('clock') == state['expected_clock'] for row in response['after'].values()),
                'NETWORK_ACCOUNTING_CLOCK_CONTEXT')
        interval = ROUTING.project_interval(request['route_plan'], request['before'], response['after'])
        if not interval['complete_counter_coverage']:
            failures = ['NETWORK_ACCOUNTING_INTERFACE_INCOMPLETE']
            failures.extend(sorted(set(interval['failure_codes'].values())))
            return {**incomplete(binding, *failures, request_sha256=state['request_sha256'],
                                 route_plan_sha256=state['route_plan_sha256']),
                    'collection_boundaries_ns': {'driver_started_ns': driver_started_ns,
                        'driver_finished_ns': driver_finished_ns}, 'interface_interval': interval}
        return {'schema': 'cec-concurrent-network-accounting-v1', 'status': 'COMPLETE',
            'failure_codes': [], 'binding': copy.deepcopy(binding),
            'request_sha256': state['request_sha256'], 'route_plan_sha256': state['route_plan_sha256'],
            'collection_boundaries_ns': {'driver_started_ns': driver_started_ns,
                'driver_finished_ns': driver_finished_ns}, 'interface_interval': interval,
            'whole_participant_veth': interval['whole_participant_veth'],
            'whole_validator_veth': interval['whole_validator_veth'], 'client_veth': interval['client_veth'],
            'physical_ethernet_or_wan_bytes': None, 'unique_payload_bytes': None,
            'traffic_delivery_complete': None}
    except (NetworkFailure, ROUTING.RoutingFailure) as error:
        code = 'NETWORK_ACCOUNTING_ROUTING_INVALID' if isinstance(error, ROUTING.RoutingFailure) else str(error)
        if code not in PUBLIC_FAILURE_CODES:
            code = 'NETWORK_ACCOUNTING_RESPONSE_INVALID'
        return incomplete(binding, code, request_sha256=state['request_sha256'],
                          route_plan_sha256=state['route_plan_sha256'])
    except (OSError, KeyError, TypeError, ValueError):
        return incomplete(binding, 'NETWORK_ACCOUNTING_RESPONSE_INVALID',
            request_sha256=state['request_sha256'], route_plan_sha256=state['route_plan_sha256'])


def sanitize(value, *, expected_operators=('v000', 'v001', 'v002', 'v003')):
    """Rebuild the entire public projection from bounded, typed fields.

    Raw snapshots and the route plan are deliberately absent here. Validate the
    available joins and recompute sums; authentication of the controller, the
    external clock and the declared route roster remains the caller's job.
    """
    def keys(row, expected, code):
        require(type(row) is dict and set(row) == set(expected), code)
        return row

    def number(item, lower, upper, code):
        require(type(item) is int and lower <= item <= upper, code)
        return item

    def hash_value(item, nullable=False):
        require(nullable and item is None or type(item) is str and HEX.fullmatch(item),
                'NETWORK_ACCOUNTING_RESULT_HASH')
        return item

    require(type(expected_operators) in (list, tuple) and len(expected_operators) == 4
            and tuple(expected_operators) == ('v000', 'v001', 'v002', 'v003'),
            'NETWORK_ACCOUNTING_EXPECTED_OPERATOR_CENSUS')
    public_roles = {*expected_operators, 'client', 'bridge', 'topology'}

    def role(name):
        require(type(name) is str and name in public_roles,
                'NETWORK_ACCOUNTING_INTERVAL_ROLE')
        return name

    def counters(row, maximum=ROUTING.MAX_COUNTER):
        keys(row, ROUTING.COUNTERS, 'NETWORK_ACCOUNTING_COUNTER_FIELDS')
        return {name: number(row[name], 0, maximum, 'NETWORK_ACCOUNTING_COUNTER_VALUE')
                for name in ROUTING.COUNTERS}

    def total(observations, names):
        return {name: sum(observations[item]['veth'][name] for item in names)
                for name in ROUTING.COUNTERS}

    def asserted_total(row, expected, maximum):
        if expected is None:
            require(row is None, 'NETWORK_ACCOUNTING_NULL_TOTAL_REQUIRED')
            return None
        require(counters(row, maximum) == expected, 'NETWORK_ACCOUNTING_RECOMPUTED_TOTAL')
        return dict(expected)

    fields = {'schema', 'status', 'failure_codes', 'binding', 'request_sha256', 'route_plan_sha256',
              'collection_boundaries_ns', 'interface_interval', 'whole_participant_veth',
              'whole_validator_veth', 'client_veth', 'physical_ethernet_or_wan_bytes',
              'unique_payload_bytes', 'traffic_delivery_complete'}
    require(type(value) is dict and set(value) == fields
            and value['schema'] == 'cec-concurrent-network-accounting-v1',
            'NETWORK_ACCOUNTING_RESULT_FIELDS')
    binding = _binding(value['binding'])
    require(type(binding['mode']) is str, 'NETWORK_ACCOUNTING_RUN_CONTEXT')
    codes = _codes(value['failure_codes'])
    require(type(value['status']) is str and value['status'] in ('COMPLETE', 'INCOMPLETE')
            and value['physical_ethernet_or_wan_bytes'] is None
            and value['unique_payload_bytes'] is None and value['traffic_delivery_complete'] is None,
            'NETWORK_ACCOUNTING_RESULT_STATUS')
    complete = value['status'] == 'COMPLETE'
    request_hash = hash_value(value['request_sha256'], nullable=not complete)
    route_hash = hash_value(value['route_plan_sha256'], nullable=not complete)
    require((request_hash is None) == (route_hash is None)
            and (route_hash is None or route_hash == binding['route_plan_sha256']),
            'NETWORK_ACCOUNTING_RESULT_HASH_BINDING')
    if not complete:
        require(codes and value['whole_participant_veth'] is None
                and value['whole_validator_veth'] is None and value['client_veth'] is None,
                'NETWORK_ACCOUNTING_INCOMPLETE_TOTAL')
    else:
        require(not codes, 'NETWORK_ACCOUNTING_COMPLETE_TOTAL')

    interval = boundaries = participant_total = validator_total = client_total = None
    raw_interval = value['interface_interval']
    if raw_interval is None:
        require(not complete and value['collection_boundaries_ns'] is None,
                'NETWORK_ACCOUNTING_INTERVAL_REQUIRED')
    else:
        require(request_hash is not None and route_hash is not None,
                'NETWORK_ACCOUNTING_INTERVAL_HASH_REQUIRED')
        raw_boundaries = keys(value['collection_boundaries_ns'],
            ('driver_started_ns', 'driver_finished_ns'), 'NETWORK_ACCOUNTING_BOUNDARY_FIELDS')
        started = number(raw_boundaries['driver_started_ns'], 0, ROUTING.MAX_COUNTER,
                         'NETWORK_ACCOUNTING_DRIVER_CLOCK')
        finished = number(raw_boundaries['driver_finished_ns'], started, ROUTING.MAX_COUNTER,
                          'NETWORK_ACCOUNTING_DRIVER_CLOCK')
        boundaries = {'driver_started_ns': started, 'driver_finished_ns': finished}
        interval_fields = {'schema', 'context', 'complete_counter_coverage', 'failure_codes', 'clock',
            'participant_intervals_ns', 'observed_participants', 'observed_participant_subtotal',
            'whole_participant_veth', 'whole_validator_veth', 'client_veth',
            'bridge_pair_sequential_delta_differences', 'bridge_added_to_totals',
            'simultaneous_snapshot', 'unique_payload_bytes', 'physical_ethernet_or_wan_bytes',
            'traffic_delivery_complete', 'limitations'}
        keys(raw_interval, interval_fields, 'NETWORK_ACCOUNTING_INTERVAL_FIELDS')
        require(raw_interval['schema'] == 'cec-isolated-interface-interval-v1'
                and type(raw_interval['complete_counter_coverage']) is bool
                and raw_interval['complete_counter_coverage'] is complete,
                'NETWORK_ACCOUNTING_INTERVAL_STATUS')
        require(raw_interval['bridge_added_to_totals'] is False
                and raw_interval['simultaneous_snapshot'] is False
                and raw_interval['unique_payload_bytes'] is None
                and raw_interval['physical_ethernet_or_wan_bytes'] is None
                and raw_interval['traffic_delivery_complete'] is None,
                'NETWORK_ACCOUNTING_INTERVAL_SCOPE')
        context = keys(raw_interval['context'], ROUTING.CONTEXT_KEYS,
                       'NETWORK_ACCOUNTING_INTERVAL_CONTEXT_FIELDS')
        require(all(type(context[name]) is str and context[name] == binding[name]
                    for name in ROUTING.CONTEXT_KEYS), 'NETWORK_ACCOUNTING_INTERVAL_CONTEXT')
        context = {name: binding[name] for name in sorted(ROUTING.CONTEXT_KEYS)}
        # Exact public explanatory text from the pinned projector; never copy
        # arbitrary text from a purported result into the sanitized export.
        limitations = [
            'Kernel bytes at owned veth boundaries include protocol overhead and retransmissions.',
            'Participant reads have separate brackets; bridge differences are not a loss oracle.',
            'Local loopback and client counters are separate; bridge counters are never added.',
            'Address, route, process and namespace ownership must be verified by the runtime.']
        require(type(raw_interval['limitations']) is list
                and all(type(item) is str for item in raw_interval['limitations'])
                and raw_interval['limitations'] == limitations,
                'NETWORK_ACCOUNTING_INTERVAL_LIMITATIONS')
        error_codes = INTERFACE_FAILURE_CODES
        raw_errors = raw_interval['failure_codes']
        require(type(raw_errors) is dict and len(raw_errors) <= ROUTING.MAX_VALIDATORS + 3,
                'NETWORK_ACCOUNTING_INTERVAL_FAILURES')
        errors = {}
        for name, code in raw_errors.items():
            role(name)
            require(type(code) is str and code in error_codes
                    and (code != 'INTERFACE_NAMESPACE_OR_CLOCK_CENSUS' or name == 'topology'),
                    'NETWORK_ACCOUNTING_INTERVAL_FAILURE_CODE')
            errors[name] = code
        require(complete is (not errors), 'NETWORK_ACCOUNTING_INTERVAL_FAILURE_STATUS')
        expected_codes = [] if complete else ['NETWORK_ACCOUNTING_INTERFACE_INCOMPLETE', *sorted(set(errors.values()))]
        require(codes == expected_codes, 'NETWORK_ACCOUNTING_INTERVAL_FAILURE_JOIN')
        census_failure = errors.get('topology') == 'INTERFACE_NAMESPACE_OR_CLOCK_CENSUS'
        role_errors = {name: code for name, code in errors.items()
                       if not (name == 'topology' and census_failure)}

        raw_brackets = raw_interval['participant_intervals_ns']
        require(type(raw_brackets) is dict and len(raw_brackets) <= ROUTING.MAX_VALIDATORS + 2,
                'NETWORK_ACCOUNTING_INTERVAL_BRACKETS')
        brackets = {}
        for name, row in raw_brackets.items():
            role(name)
            keys(row, ('before', 'after'), 'NETWORK_ACCOUNTING_BRACKET_FIELDS')
            projected = {}
            for stage in ('before', 'after'):
                pair = row[stage]
                require(type(pair) is list and len(pair) == 2, 'NETWORK_ACCOUNTING_BRACKET_PAIR')
                first = number(pair[0], 0, ROUTING.MAX_COUNTER, 'NETWORK_ACCOUNTING_BRACKET_CLOCK')
                last = number(pair[1], first, ROUTING.MAX_COUNTER, 'NETWORK_ACCOUNTING_BRACKET_CLOCK')
                projected[stage] = [first, last]
            require(projected['before'][1] <= started <= finished <= projected['after'][0],
                    'NETWORK_ACCOUNTING_BRACKET_BOUNDARY')
            brackets[name] = projected
        roles = set(brackets) | set(role_errors)
        validators = roles - {'client', 'bridge'}
        require({'client', 'bridge'} <= roles and validators == set(expected_operators),
                'NETWORK_ACCOUNTING_INTERVAL_ROLE_CENSUS')
        for name, code in role_errors.items():
            if code == 'INTERFACE_VETH_PAIR_IDENTITY':
                require(name != 'bridge' and name in brackets and 'bridge' in brackets,
                        'NETWORK_ACCOUNTING_PAIR_FAILURE_BRACKET')
            else:
                require(name not in brackets, 'NETWORK_ACCOUNTING_FAILED_ROLE_BRACKET')
        require(not census_failure or len(brackets) >= 2, 'NETWORK_ACCOUNTING_TOPOLOGY_FAILURE_CENSUS')

        raw_clock = raw_interval['clock']
        clock = None
        if brackets and not census_failure:
            keys(raw_clock, ('boot_id', 'clock_name', 'time_namespace'), 'NETWORK_ACCOUNTING_CLOCK_FIELDS')
            require(type(raw_clock['boot_id']) is str and UUID.fullmatch(raw_clock['boot_id'])
                    and type(raw_clock['clock_name']) is str and raw_clock['clock_name'] == 'CLOCK_MONOTONIC',
                    'NETWORK_ACCOUNTING_CLOCK_VALUE')
            clock = {'boot_id': raw_clock['boot_id'], 'clock_name': 'CLOCK_MONOTONIC',
                     'time_namespace': number(raw_clock['time_namespace'], 1, ROUTING.MAX_COUNTER,
                                              'NETWORK_ACCOUNTING_CLOCK_VALUE')}
        else:
            require(raw_clock is None, 'NETWORK_ACCOUNTING_NULL_CLOCK_REQUIRED')

        raw_observed = raw_interval['observed_participants']
        expected_observed = set(brackets) - {'bridge'} - set(errors)
        require(type(raw_observed) is dict and set(raw_observed) == expected_observed,
                'NETWORK_ACCOUNTING_OBSERVED_ROLE_CENSUS')
        observed = {}
        for name in sorted(expected_observed):
            row = keys(raw_observed[name], ('veth', 'loopback'), 'NETWORK_ACCOUNTING_OBSERVED_FIELDS')
            observed[name] = {'veth': counters(row['veth']), 'loopback': counters(row['loopback'])}

        raw_differences = raw_interval['bridge_pair_sequential_delta_differences']
        expected_pairs = set(brackets) - {'bridge'} - set(role_errors) if 'bridge' in brackets else set()
        require(type(raw_differences) is dict and set(raw_differences) == expected_pairs,
                'NETWORK_ACCOUNTING_BRIDGE_PAIR_CENSUS')
        differences = {}
        difference_fields = ('participant_tx_minus_bridge_rx', 'participant_rx_minus_bridge_tx')
        for name in sorted(expected_pairs):
            row = keys(raw_differences[name], difference_fields, 'NETWORK_ACCOUNTING_BRIDGE_DIFFERENCE_FIELDS')
            differences[name] = {field: number(row[field], -ROUTING.MAX_COUNTER, ROUTING.MAX_COUNTER,
                                                'NETWORK_ACCOUNTING_BRIDGE_DIFFERENCE_VALUE')
                                 for field in difference_fields}
        subtotal = None if census_failure else total(observed, observed)
        expected_participant = total(observed, observed) if complete else None
        expected_validator = total(observed, validators) if complete else None
        expected_client = observed.get('client', {}).get('veth')
        maximum = (ROUTING.MAX_VALIDATORS + 1) * ROUTING.MAX_COUNTER
        subtotal = asserted_total(raw_interval['observed_participant_subtotal'], subtotal, maximum)
        nested_participant = asserted_total(raw_interval['whole_participant_veth'], expected_participant, maximum)
        nested_validator = asserted_total(raw_interval['whole_validator_veth'], expected_validator,
                                          ROUTING.MAX_VALIDATORS * ROUTING.MAX_COUNTER)
        nested_client = asserted_total(raw_interval['client_veth'], expected_client, ROUTING.MAX_COUNTER)
        if complete:
            participant_total = asserted_total(value['whole_participant_veth'], expected_participant, maximum)
            validator_total = asserted_total(value['whole_validator_veth'], expected_validator,
                                              ROUTING.MAX_VALIDATORS * ROUTING.MAX_COUNTER)
            client_total = asserted_total(value['client_veth'], expected_client, ROUTING.MAX_COUNTER)
        interval = {'schema': 'cec-isolated-interface-interval-v1', 'context': context,
            'complete_counter_coverage': complete, 'failure_codes': errors, 'clock': clock,
            'participant_intervals_ns': brackets, 'observed_participants': observed,
            'observed_participant_subtotal': subtotal, 'whole_participant_veth': nested_participant,
            'whole_validator_veth': nested_validator, 'client_veth': nested_client,
            'bridge_pair_sequential_delta_differences': differences,
            'bridge_added_to_totals': False, 'simultaneous_snapshot': False,
            'unique_payload_bytes': None, 'physical_ethernet_or_wan_bytes': None,
            'traffic_delivery_complete': None, 'limitations': limitations}
    return {'schema': 'cec-concurrent-network-accounting-v1', 'status': value['status'],
        'failure_codes': codes, 'binding': binding, 'request_sha256': request_hash,
        'route_plan_sha256': route_hash, 'collection_boundaries_ns': boundaries,
        'interface_interval': interval, 'whole_participant_veth': participant_total,
        'whole_validator_veth': validator_total, 'client_veth': client_total,
        'physical_ethernet_or_wan_bytes': None, 'unique_payload_bytes': None,
        'traffic_delivery_complete': None}
