#!/usr/bin/env python3
"""Public route census and veth accounting for isolated local experiments.

This module opens no sockets and enters no namespace. The runtime must bind its
inputs to the verified run before creating the declared topology. These limits
bound the experiment adapter; they are not protocol membership constants.
"""
from __future__ import annotations

import copy
import json
import re


SERVICES = ('cec_peer', 'native_p2p', 'native_rpc', 'api', 'abci')
REMOTE_SERVICES = ('cec_peer', 'native_p2p', 'native_rpc')
CLIENT_SERVICES = ('api', 'native_rpc', 'abci')
COUNTERS = ('rx_bytes', 'tx_bytes', 'rx_packets', 'tx_packets',
            'rx_errors', 'tx_errors', 'rx_dropped', 'tx_dropped')
CONTEXT_KEYS = frozenset(('run_id', 'manifest_sha256', 'generated_public_sha256',
                          'config_sha256', 'engine_genesis_sha256', 'mode'))
ROSTER_KEYS = frozenset(('operator_id', 'engine_node_id', 'cec_peer_id', *SERVICES))
LIMIT_KEYS = frozenset(('live_pairs_per_forwarder', 'pending_bytes_per_direction',
                        'accept_attempts_per_forwarder', 'forwarded_bytes_per_forwarder'))
LINK_KEYS = frozenset(('ifindex', 'name', 'kind', 'link_type', 'mac', 'mtu',
                       'peer_ifindex', 'master', 'alias'))
MAX_VALIDATORS = 16
MAX_COUNTER = 2**64 - 1


class RoutingFailure(Exception):
    """Fixed public codes only; no payload or private material is accepted."""


def require(value, code):
    if not value:
        raise RoutingFailure(code)


def integer(value, lower, upper, code):
    require(type(value) is int and lower <= value <= upper, code)
    return value


def loopback_port(value):
    require(type(value) is str, 'ROUTE_ENDPOINT')
    match = re.fullmatch(r'127\.0\.0\.1:([1-9][0-9]{0,4})', value)
    require(match is not None, 'ROUTE_ENDPOINT')
    return integer(int(match[1]), 1, 65535, 'ROUTE_PORT')


def checked_inputs(context, roster, limits):
    require(type(context) is dict and set(context) == CONTEXT_KEYS, 'ROUTE_CONTEXT_FIELDS')
    require(type(context['run_id']) is str
            and re.fullmatch('[0-9a-f]{32}', context['run_id']), 'ROUTE_RUN_ID')
    for key in CONTEXT_KEYS - {'run_id', 'mode'}:
        require(type(context[key]) is str and re.fullmatch('[0-9a-f]{64}', context[key]),
                'ROUTE_CONTEXT_HASH')
    require(context['mode'] in ('cec', 'bft-control'), 'ROUTE_MODE')
    require(type(roster) is list and 1 <= len(roster) <= MAX_VALIDATORS, 'ROUTE_ROSTER_BOUND')
    names, native_ids, cec_ids, ports = set(), set(), set(), set()
    for row in roster:
        require(type(row) is dict and set(row) == ROSTER_KEYS, 'ROUTE_ROSTER_FIELDS')
        name = row['operator_id']
        require(type(name) is str and re.fullmatch('[a-z][a-z0-9_-]{0,31}', name)
                and name not in {'client', 'bridge'} and name not in names, 'ROUTE_OPERATOR')
        names.add(name)
        native = row['engine_node_id']
        require(type(native) is str and re.fullmatch('[0-9a-f]{40}', native)
                and native not in native_ids, 'ROUTE_NATIVE_ID')
        native_ids.add(native)
        cec = row['cec_peer_id']
        require(type(cec) is str and re.fullmatch('[1-9A-HJ-NP-Za-km-z]{8,160}', cec)
                and cec not in cec_ids, 'ROUTE_CEC_ID')
        cec_ids.add(cec)
        for service in SERVICES:
            port = loopback_port(row[service])
            require(port not in ports, 'ROUTE_PORT_COLLISION')
            ports.add(port)
    require(type(limits) is dict and set(limits) == LIMIT_KEYS, 'ROUTE_LIMIT_FIELDS')
    integer(limits['live_pairs_per_forwarder'], 1, 64, 'ROUTE_PAIR_BOUND')
    integer(limits['pending_bytes_per_direction'], 1024, 65536, 'ROUTE_BUFFER_BOUND')
    integer(limits['accept_attempts_per_forwarder'], 1, 1048576, 'ROUTE_ATTEMPT_BOUND')
    integer(limits['forwarded_bytes_per_forwarder'], 1, 64 * 1024**3, 'ROUTE_BYTE_BOUND')


def build_route_plan(context, roster, limits):
    checked_inputs(context, roster, limits)
    names = [row['operator_id'] for row in roster]
    addresses = {name: f'172.28.99.{i + 2}' for i, name in enumerate([*names, 'client'])}
    participants = [{'role': name, 'address': addresses[name], 'validator': name != 'client'}
                    for name in [*names, 'client']]
    # Locked libp2p TCP reuses its listen port for outbound sockets by binding
    # INADDR_ANY. A non-reuseport forwarder bound on another address with that
    # same port makes this bind fail before connect. Keep all application
    # endpoints unchanged and reserve separate internal CEC ingress ports.
    occupied = {loopback_port(row[service]) for row in roster for service in SERVICES}
    available = (port for port in range(32768, 65536) if port not in occupied)
    cec_ingress = {name: next(available) for name in names}
    def ingress_port(row, service):
        return cec_ingress[row['operator_id']] if service == 'cec_peer' else loopback_port(row[service])
    routes = []
    for row in roster:
        name = row['operator_id']
        for service in SERVICES:
            port = ingress_port(row, service)
            routes.append({'namespace': name, 'direction': 'ingress', 'service': service,
                           'target_operator': name, 'listen': f'{addresses[name]}:{port}',
                           'target': row[service]})
        for target in roster:
            if target['operator_id'] == name:
                continue
            for service in REMOTE_SERVICES:
                port = ingress_port(target, service)
                routes.append({'namespace': name, 'direction': 'egress', 'service': service,
                               'target_operator': target['operator_id'], 'listen': target[service],
                               'target': f"{addresses[target['operator_id']]}:{port}"})
    for row in roster:
        for service in CLIENT_SERVICES:
            port = loopback_port(row[service])
            routes.append({'namespace': 'client', 'direction': 'egress', 'service': service,
                           'target_operator': row['operator_id'], 'listen': row[service],
                           'target': f"{addresses[row['operator_id']]}:{port}"})
    require(len({(row['namespace'], row['listen']) for row in routes}) == len(routes),
            'ROUTE_LISTENER_COLLISION')
    return {'schema': 'cec-isolated-network-routes-v2', 'context': copy.deepcopy(context),
            'roster': copy.deepcopy(roster), 'participants': participants,
            'bridge': {'role': 'bridge', 'address': None}, 'routes': routes,
            'limits': copy.deepcopy(limits), 'separate_native_fault_proxy': False,
            'maximum_pending_userspace_bytes': len(participants) * 2
                * limits['live_pairs_per_forwarder'] * limits['pending_bytes_per_direction'],
            'scope': 'Owned local veth boundaries; loopback applications unchanged; no host uplink.'}


def validate_route_plan(plan, context, roster):
    require(type(plan) is dict and type(plan.get('limits')) is dict, 'ROUTE_PLAN')
    expected = build_route_plan(context, roster, plan['limits'])
    try:
        same = json.dumps(plan, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise RoutingFailure('ROUTE_PLAN_ENCODING') from None
    require(same, 'ROUTE_CENSUS_OR_CONTEXT_CHANGED')
    return expected


def checked_snapshot(value, role, roles):
    require(type(value) is dict and set(value) == {'namespace', 'clock', 'start_ns', 'end_ns', 'links'},
            'INTERFACE_SNAPSHOT_FIELDS')
    namespace = value['namespace']
    require(type(namespace) is dict and set(namespace) == {'net', 'user'}, 'INTERFACE_NAMESPACE')
    for number in namespace.values():
        integer(number, 1, MAX_COUNTER, 'INTERFACE_NAMESPACE')
    require(type(value['clock']) is dict and set(value['clock']) == {'boot_id', 'clock_name', 'time_namespace'},
            'INTERFACE_CLOCK')
    clock = value['clock']
    require(type(clock['boot_id']) is str
            and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', clock['boot_id'])
            and clock['clock_name'] == 'CLOCK_MONOTONIC', 'INTERFACE_CLOCK')
    integer(clock['time_namespace'], 1, MAX_COUNTER, 'INTERFACE_CLOCK')
    integer(value['start_ns'], 0, MAX_COUNTER, 'INTERFACE_TIME')
    integer(value['end_ns'], value['start_ns'], MAX_COUNTER, 'INTERFACE_TIME')
    links = value['links']
    expected = {'lo', 'br0', *(f'b{i}' for i in range(len(roles)))} if role == 'bridge' else {'lo', 'eth0'}
    require(type(links) is dict and set(links) == expected, 'INTERFACE_SET')
    indexes = set()
    for name, row in links.items():
        require(type(row) is dict and set(row) == {'identity', 'counters'}, 'INTERFACE_ROW')
        identity = row['identity']
        require(type(identity) is dict and set(identity) == LINK_KEYS and identity['name'] == name,
                'INTERFACE_IDENTITY')
        integer(identity['ifindex'], 1, 2**31 - 1, 'INTERFACE_INDEX')
        require(identity['ifindex'] not in indexes, 'INTERFACE_INDEX_COLLISION')
        indexes.add(identity['ifindex'])
        kind = 'loopback' if name == 'lo' else 'bridge' if name == 'br0' else 'veth'
        require(identity['kind'] == kind and identity['link_type'] == ('loopback' if name == 'lo' else 'ether'),
                'INTERFACE_KIND')
        require(type(identity['mac']) is str and re.fullmatch('[0-9a-f]{2}(?::[0-9a-f]{2}){5}', identity['mac']),
                'INTERFACE_MAC')
        integer(identity['mtu'], 68, 65536, 'INTERFACE_MTU')
        if kind == 'veth':
            integer(identity['peer_ifindex'], 1, 2**31 - 1, 'INTERFACE_PEER')
        else:
            require(identity['peer_ifindex'] is None, 'INTERFACE_PEER')
        require(identity['master'] == ('br0' if role == 'bridge' and kind == 'veth' else None),
                'INTERFACE_MASTER')
        require(identity['alias'] is None or type(identity['alias']) is str
                and re.fullmatch('[a-zA-Z0-9_-]{1,96}', identity['alias']), 'INTERFACE_ALIAS')
        require(type(row['counters']) is dict and set(row['counters']) == set(COUNTERS), 'INTERFACE_COUNTER_FIELDS')
        for counter in row['counters'].values():
            integer(counter, 0, MAX_COUNTER, 'INTERFACE_COUNTER')
    return value


def checked_delta(first, last):
    require(first['namespace'] == last['namespace'], 'INTERFACE_NAMESPACE_CHANGED')
    require(first['clock'] == last['clock'], 'INTERFACE_CLOCK_CHANGED')
    require(first['end_ns'] <= last['start_ns'], 'INTERFACE_INTERVAL_ORDER')
    values = {}
    for name, row in first['links'].items():
        final = last['links'][name]
        require(row['identity'] == final['identity'], 'INTERFACE_REPLACED')
        delta = {key: final['counters'][key] - row['counters'][key] for key in COUNTERS}
        require(all(number >= 0 for number in delta.values()), 'INTERFACE_COUNTER_RESET')
        values[name] = delta
    return values


def project_interval(plan, before, after):
    """Null complete totals on any gap; retain observed per-participant values.

    Snapshots have separate monotonic brackets. Live bridge and participant
    samples need not agree at sequential read times; their differences are
    retained instead of being labeled packet loss or made into an equality
    oracle. The caller still must prove interface addresses/routes and ownership.
    """
    validate_route_plan(plan, plan['context'], plan['roster'])
    roles = [row['role'] for row in plan['participants']]
    expected = {*roles, 'bridge'}
    require(type(before) is dict and type(after) is dict
            and set(before) <= expected and set(after) <= expected, 'INTERFACE_FOREIGN_ROLE')
    errors, intervals, deltas, valid = {}, {}, {}, {}
    for role in [*roles, 'bridge']:
        try:
            require(role in before and role in after, 'INTERFACE_MISSING_ROLE')
            first = checked_snapshot(before[role], role, roles)
            last = checked_snapshot(after[role], role, roles)
            deltas[role] = checked_delta(first, last)
            valid[role] = first, last
            intervals[role] = {'before': [first['start_ns'], first['end_ns']],
                               'after': [last['start_ns'], last['end_ns']]}
        except RoutingFailure as error:
            errors[role] = str(error)
    namespace_rows = [first['namespace'] for first, _ in valid.values()]
    clocks = [first['clock'] for first, _ in valid.values()]
    if (len({row['net'] for row in namespace_rows}) != len(namespace_rows)
            or len({row['user'] for row in namespace_rows}) > 1
            or clocks and any(clock != clocks[0] for clock in clocks)):
        errors['topology'] = 'INTERFACE_NAMESPACE_OR_CLOCK_CENSUS'
    pair_differences = {}
    if 'bridge' in valid:
        for i, role in enumerate(roles):
            if role not in valid:
                continue
            end = valid[role][0]['links']['eth0']['identity']
            bridge = valid['bridge'][0]['links'][f'b{i}']['identity']
            if end['peer_ifindex'] != bridge['ifindex'] or bridge['peer_ifindex'] != end['ifindex']:
                errors[role] = 'INTERFACE_VETH_PAIR_IDENTITY'
                continue
            pair_differences[role] = {
                'participant_tx_minus_bridge_rx': deltas[role]['eth0']['tx_bytes'] - deltas['bridge'][f'b{i}']['rx_bytes'],
                'participant_rx_minus_bridge_tx': deltas[role]['eth0']['rx_bytes'] - deltas['bridge'][f'b{i}']['tx_bytes']}
    observed = {role: {'veth': deltas[role]['eth0'], 'loopback': deltas[role]['lo']}
                for role in roles if role in valid and role not in errors}
    def total(selected):
        return {key: sum(observed[role]['veth'][key] for role in selected) for key in COUNTERS}
    complete = not errors
    return {'schema': 'cec-isolated-interface-interval-v1', 'context': copy.deepcopy(plan['context']),
            'complete_counter_coverage': complete, 'failure_codes': errors,
            'clock': copy.deepcopy(clocks[0]) if clocks and 'topology' not in errors else None,
            'participant_intervals_ns': intervals, 'observed_participants': observed,
            'observed_participant_subtotal': total(observed) if 'topology' not in errors else None,
            'whole_participant_veth': total(roles) if complete else None,
            'whole_validator_veth': total(roles[:-1]) if complete else None,
            'client_veth': observed.get('client', {}).get('veth'),
            'bridge_pair_sequential_delta_differences': pair_differences,
            'bridge_added_to_totals': False, 'simultaneous_snapshot': False,
            'unique_payload_bytes': None, 'physical_ethernet_or_wan_bytes': None,
            'traffic_delivery_complete': None,
            'limitations': ['Kernel bytes at owned veth boundaries include protocol overhead and retransmissions.',
                            'Participant reads have separate brackets; bridge differences are not a loss oracle.',
                            'Local loopback and client counters are separate; bridge counters are never added.',
                            'Address, route, process and namespace ownership must be verified by the runtime.']}
