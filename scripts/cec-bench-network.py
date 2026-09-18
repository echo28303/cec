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
from pathlib import Path
import re
import stat


ROOT = Path(__file__).resolve().parents[1]
ROUTING_PATH = ROOT / 'scripts/cec-net-routing.py'
ROUTING_SHA256 = 'e6d976a106c25c942d4cbb09b9e79dbb10ecf47e464ae29aceba816178a47fda'
MAX_INPUT = 16 * 1024**2
MAX_PROCESSES = 64
REQUEST_NAME = 'network-accounting-request.json'
RESPONSE_NAME = 'network-accounting-response.json'
CODE = re.compile(r'[A-Z][A-Z0-9_]{0,95}')
HEX = re.compile(r'[0-9a-f]{64}')
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')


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


def _routing():
    require(not ROUTING_PATH.is_symlink()
            and hashlib.sha256(ROUTING_PATH.read_bytes()).hexdigest() == ROUTING_SHA256,
            'NETWORK_ROUTING_SOURCE_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_bench_network_routing', ROUTING_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUTING = _routing()


def _pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'NETWORK_ACCOUNTING_DUPLICATE_FIELD')
        value[key] = item
    return value


def _read(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            and info.st_uid == path.parent.stat().st_uid and info.st_mode & 0o077 == 0,
            'NETWORK_ACCOUNTING_PRIVATE_FILE')
    require(info.st_size <= MAX_INPUT, 'NETWORK_ACCOUNTING_INPUT_BOUND')
    with path.open('rb') as stream:
        raw = stream.read(MAX_INPUT + 1)
    require(len(raw) <= MAX_INPUT, 'NETWORK_ACCOUNTING_INPUT_BOUND')
    try:
        value = json.loads(raw, object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(NetworkFailure('NETWORK_ACCOUNTING_NUMBER')))
    except NetworkFailure:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise NetworkFailure('NETWORK_ACCOUNTING_JSON') from None
    return value, hashlib.sha256(raw).hexdigest()


def _codes(values):
    require(type(values) is list and len(values) <= 32
            and all(type(item) is str and CODE.fullmatch(item) for item in values)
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
        name = row['kind']
        require(type(binary_sha256.get(name)) is str and HEX.fullmatch(binary_sha256[name]),
                'NETWORK_ACCOUNTING_BINARY_FREEZE')
        result.append({'operator_id': row['operator'], 'kind': name, 'pid': row['pid'],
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


def begin(private, binding_without_route, processes, expected_clock):
    """Validate the immutable pre-driver request, or retain a null result."""
    request_path = Path(private) / REQUEST_NAME
    if not request_path.exists():
        return {'result': incomplete(binding_without_route, 'NETWORK_ACCOUNTING_REQUEST_ABSENT'), 'request': None}
    try:
        request, request_sha = _read(request_path)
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
        ROUTING.validate_route_plan(request['route_plan'], request['route_plan']['context'], request['route_plan']['roster'])
        route_operators = sorted(row['operator_id'] for row in request['route_plan']['roster'])
        process_operators = sorted({row['operator_id'] for row in roster})
        require(route_operators == process_operators
                and all([row['kind'] for row in roster if row['operator_id'] == name] == ['engine', 'node']
                        for name in process_operators), 'NETWORK_ACCOUNTING_ROUTE_PROCESS_ROSTER')
        context = request['route_plan']['context']
        require(context == {key: binding[key] for key in
            ('run_id', 'manifest_sha256', 'generated_public_sha256', 'config_sha256', 'engine_genesis_sha256', 'mode')},
            'NETWORK_ACCOUNTING_ROUTE_CONTEXT')
        if request['status'] != 'READY' or codes:
            require(request['status'] == 'INCOMPLETE' and codes, 'NETWORK_ACCOUNTING_REQUEST_STATUS')
            return {'result': incomplete(binding, *codes, request_sha256=request_sha,
                                          route_plan_sha256=route_sha), 'request': None}
        # Structural validation occurs again in project_interval; doing it here
        # guarantees the baseline predates launch and is immutable by hash.
        roles = [row['role'] for row in request['route_plan']['participants']] + ['bridge']
        require(type(request['before']) is dict and set(request['before']) <= set(roles),
                'NETWORK_ACCOUNTING_BEFORE_FIELDS')
        require(type(expected_clock) is dict
                and all(type(row) is dict and row.get('clock') == expected_clock
                        for row in request['before'].values()), 'NETWORK_ACCOUNTING_CLOCK_CONTEXT')
        return {'result': None, 'request': request, 'request_sha256': request_sha,
                'route_plan_sha256': route_sha}
    except (NetworkFailure, ROUTING.RoutingFailure) as error:
        return {'result': incomplete(binding_without_route, str(error)), 'request': None}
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
        response, _ = _read(response_path)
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
        code = str(error)
        require(CODE.fullmatch(code) is not None, 'NETWORK_ACCOUNTING_FIXED_CODE')
        return incomplete(binding, code, request_sha256=state['request_sha256'],
                          route_plan_sha256=state['route_plan_sha256'])
    except (OSError, KeyError, TypeError, ValueError):
        return incomplete(binding, 'NETWORK_ACCOUNTING_RESPONSE_INVALID',
            request_sha256=state['request_sha256'], route_plan_sha256=state['route_plan_sha256'])


def sanitize(value):
    """Strict path-free projection used by the public concurrent exporter."""
    fields = {'schema', 'status', 'failure_codes', 'binding', 'request_sha256', 'route_plan_sha256',
              'collection_boundaries_ns', 'interface_interval', 'whole_participant_veth',
              'whole_validator_veth', 'client_veth', 'physical_ethernet_or_wan_bytes',
              'unique_payload_bytes', 'traffic_delivery_complete'}
    require(type(value) is dict and set(value) == fields
            and value['schema'] == 'cec-concurrent-network-accounting-v1',
            'NETWORK_ACCOUNTING_RESULT_FIELDS')
    binding = _binding(value['binding'])
    codes = _codes(value['failure_codes'])
    require(value['status'] in ('COMPLETE', 'INCOMPLETE')
            and value['physical_ethernet_or_wan_bytes'] is None
            and value['unique_payload_bytes'] is None and value['traffic_delivery_complete'] is None,
            'NETWORK_ACCOUNTING_RESULT_STATUS')
    if value['status'] == 'INCOMPLETE':
        require(codes and value['whole_participant_veth'] is None
                and value['whole_validator_veth'] is None and value['client_veth'] is None,
                'NETWORK_ACCOUNTING_INCOMPLETE_TOTAL')
    else:
        require(not codes and type(value['interface_interval']) is dict
                and value['interface_interval'].get('complete_counter_coverage') is True
                and value['whole_participant_veth'] == value['interface_interval']['whole_participant_veth']
                and value['whole_validator_veth'] == value['interface_interval']['whole_validator_veth']
                and value['client_veth'] == value['interface_interval']['client_veth'],
                'NETWORK_ACCOUNTING_COMPLETE_TOTAL')
    return copy.deepcopy({**value, 'binding': binding, 'failure_codes': codes})
