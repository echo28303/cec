#!/usr/bin/env python3
"""Test-only R1 and collector-loss forwarding composition; no native acceptance or launch authority.

Caller contract: pass already loaded, frozen S/G/F/R modules (namespace smoke,
delivery gate, forwarder, routing), an initialized exclusive S runtime, its
validated n4 route plan and snapshots, held namespace descriptors, and exact
caller-pinned declaration bytes. The caller must independently authenticate its
run/fixture/profile and namespace ownership before entering this session. No
module discovery, new namespace/capability, payment operation or retry occurs.

Use ``with DeliverySession(S, G, F, R, raw, sha, adapter_sha, before,
net_fds, user_fd) as delivery: ...``. Entry starts five retained children; exit
stops and validates them. v000 uses the gate, all other roles the normal source.
The immutable CLOCK_MONOTONIC release is not a connection-refused injection:
selected accepted sockets close before reads/outgoing connects. Transport and
validator identities/routes stay unchanged. Ordinary node retries are external.

Any launch/body/stop failure is fatal to this *exclusive* runtime: begin_cleanup
and close_all close the complete S.OWNED census, including previously retained
nodes/holders. The original BaseException is re-raised with secondary cleanup
errors attached. Successful exit only closes these five children's descriptors;
caller retains responsibility for all other children and final cgroup closure.
CollectorLossDeliverySession uses its own strict declaration schema and retained
collector-loss-delivery-* records. It gates only v001's three outbound CEC
routes plus its one inbound CEC route. The default DeliverySession continues to
admit only R1's v000 three-outbound-route declaration. Neither session proves
collector admission, loss, native readiness or replacement; the caller does.
Read-only declaration/result checks are public fixture APIs, not native proof.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import time

SOURCES = {
    'ironwood-native-namespace-smoke.py': '5e01d1e7d27b5ee7df0526c8f45aa1bd646129544b71ed03e96a41d1a2e9d068',
    'cec-net-delivery-gate.py': '99b2904bbb580c45508df1cb6908e570895c75a2a83374c96ae9f02be7326cda',
    'cec-net-forwarder.py': '71260d5f5645c6fe4533926f85246f960e09defaad222813352ee81d597ebc9e',
    'cec-net-routing.py': '4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1',
}
ROLES = ('v000', 'v001', 'v002', 'v003', 'client')
NAME = 'cec-publication-delivery-adapter.py'
LIMIT = 256 * 1024


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def declaration(S, G, F, R, raw, expected, adapter_sha):
    """Original R1-only declaration; collector-loss declarations are refused."""
    return _declaration(S, G, F, R, raw, expected, adapter_sha, collector_loss=False)


def collector_loss_declaration(S, G, F, R, raw, expected, adapter_sha):
    """Only v001 CEC isolation, bidirectional, with no caller-selected victim."""
    return _declaration(S, G, F, R, raw, expected, adapter_sha, collector_loss=True)


def _declaration(S, G, F, R, raw, expected, adapter_sha, *, collector_loss):
    need(type(raw) is bytes and 0 < len(raw) <= LIMIT and S.hexdigest(expected)
         and sha(raw) == expected, 'DELIVERY_INPUT_PIN')
    value = S.parsed(raw, LIMIT)
    need(type(value) is dict and set(value) == {'schema', 'sources', 'runtime_plan_sha256',
         'route_plan_sha256', 'context', 'route_indices', 'clock', 'start_ns', 'ready_ns',
         'release_ns', 'end_ns', 'max_connections'}
         and value['schema'] == ('cec-collector-loss-delivery-input-v1' if collector_loss
             else 'cec-publication-delivery-input-v1'), 'DELIVERY_INPUT_FIELDS')
    need(S.hexdigest(adapter_sha) and value['sources'] == {**SOURCES, NAME: adapter_sha},
         'DELIVERY_SOURCE_PINS')
    plan = S.PLAN['routes']
    R.validate_route_plan(plan, value['context'], plan['roster'])
    need(value['context'] == plan['context'] and value['context']['mode'] == 'cec'
         and value['runtime_plan_sha256'] == S.PLAN['plan_sha256']
         and value['route_plan_sha256'] == G.digest(plan), 'DELIVERY_RUNTIME_CONTEXT')
    need([row['operator_id'] for row in plan['roster']] == list(ROLES[:-1])
         and [row['role'] for row in plan['participants']] == list(ROLES), 'DELIVERY_N4_ROSTER')
    if collector_loss:
        indexes = [i for i, row in enumerate(plan['routes']) if row['namespace'] == 'v001'
                   and row['service'] == 'cec_peer' and row['direction'] in ('egress', 'ingress')]
        egress = [plan['routes'][i] for i in indexes if plan['routes'][i]['direction'] == 'egress']
        ingress = [plan['routes'][i] for i in indexes if plan['routes'][i]['direction'] == 'ingress']
        need(type(value['route_indices']) is list and all(type(i) is int for i in value['route_indices'])
             and value['route_indices'] == indexes and len(indexes) == 4 and len(egress) == 3
             and {row['target_operator'] for row in egress} == {'v000', 'v002', 'v003'}
             and len(ingress) == 1 and ingress[0]['target_operator'] == 'v001',
             'COLLECTOR_LOSS_EXACT_FOUR_V001_CEC_ROUTES')
    else:
        indexes = [i for i, row in enumerate(plan['routes']) if row['namespace'] == 'v000'
                   and row['direction'] == 'egress' and row['service'] == 'cec_peer']
        need(type(value['route_indices']) is list and all(type(i) is int for i in value['route_indices'])
             and value['route_indices'] == indexes and len(indexes) == 3
             and {plan['routes'][i]['target_operator'] for i in indexes} == set(ROLES[1:4]),
             'DELIVERY_EXACT_THREE_V000_EGRESS_CEC_ROUTES')
    need(value['clock'] == S.PLAN['clock'] == dict(zip(
         ('boot_id', 'clock_name', 'time_namespace'), G.clock_identity())), 'DELIVERY_CLOCK')
    need(all(S.integer(value[k], 1, 2**64 - 1) for k in ('start_ns', 'ready_ns', 'release_ns', 'end_ns'))
         and value['start_ns'] <= S.now_ns() < value['ready_ns'] < value['release_ns'] < value['end_ns']
         <= S.PLAN['work_deadline_ns'] and value['end_ns'] - value['start_ns'] <= 1200 * 10**9
         and S.integer(value['max_connections'], 1, 256), 'DELIVERY_DEADLINES')
    need(G.FORWARDER_SHA256 == SOURCES['cec-net-forwarder.py']
         and G.ROUTING_SHA256 == F.ROUTING_SHA256 == SOURCES['cec-net-routing.py'], 'DELIVERY_TRANSITIVE_PINS')
    return value


def ready_record(base, input_sha, pid, routes, gate=None):
    row = {'schema': 'cec-fixed-tcp-forwarder-ready-v1', 'input_sha256': input_sha,
           'participant': base['participant'], 'pid': pid, 'namespace': base['namespace'],
           'listeners': len(routes)}
    if gate is not None:
        row.update(schema='cec-fixed-cec-delivery-gate-ready-v1', gate_state='BLOCKED',
                   gate_declaration_sha256=gate.declaration_sha256, route_indices=list(gate.route_indices),
                   release_ns=gate.release_ns, end_ns=gate.end_ns)
    return row


def validate_result(S, G, F, row, base, input_sha, routes, gate=None):
    """Closed schemas, route census, stream accounting and one-release evidence."""
    fields = {'schema', 'status', 'error', 'signal_requests', 'duration_ns', 'totals', 'peak_live_pairs',
              'peak_pending_userspace_bytes', 'kernel_socket_buffer_max', 'routes', 'all_owned_sockets_closed',
              'payload_logged', 'kernel_interface_bytes', 'scope', 'input_sha256', 'participant', 'context',
              'namespace', 'swap_before', 'swap_after', 'additional_signal_count', 'external_process_closeout'}
    if gate is not None:
        fields |= {'gate', 'forwarder_source_sha256', 'routing_source_sha256'}
    need(type(row) is dict and set(row) == fields, 'DELIVERY_RESULT_FIELDS')
    need(row['schema'] == ('cec-fixed-tcp-forwarder-result-v1' if gate is None
         else 'cec-fixed-cec-delivery-gate-result-v1') and row['status'] == 'STOPPED'
         and row['error'] is None and row['all_owned_sockets_closed'] is True
         and row['payload_logged'] is False and row['kernel_interface_bytes'] is None
         and row['input_sha256'] == input_sha and row['participant'] == base['participant']
         and row['context'] == base['plan']['context'] and row['namespace'] == base['namespace']
         and row['external_process_closeout'] == 'CALLER_REQUIRED'
         and row['scope'] == 'Forwarded application stream bytes and owned proxy sockets; not kernel TX/RX, unique traffic or delivery/finality evidence.',
         'DELIVERY_RESULT_CONTEXT')
    for key in ('signal_requests', 'duration_ns', 'peak_live_pairs', 'peak_pending_userspace_bytes', 'additional_signal_count'):
        need(S.integer(row[key], 0, 2**64 - 1), 'DELIVERY_RESULT_INTEGER')
    need(row['signal_requests'] >= 1 and row['peak_live_pairs'] <= base['plan']['limits']['live_pairs_per_forwarder'],
         'DELIVERY_STOP_OR_PAIR_BOUND')
    need(type(row['kernel_socket_buffer_max']) is dict and set(row['kernel_socket_buffer_max']) == {'send', 'receive'}
         and all(S.integer(n, 0, 1024**2) for n in row['kernel_socket_buffer_max'].values()), 'DELIVERY_SOCKET_BUFFERS')
    zero = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0, 'events': {'high': 0, 'max': 0, 'fail': 0}}
    need(S.encoded(row['swap_before']) == S.encoded(row['swap_after']) == S.encoded(zero), 'DELIVERY_SWAP')
    need(type(row['routes']) is list and len(row['routes']) == len(routes), 'DELIVERY_RESULT_ROUTE_CENSUS')
    totals = {key: 0 for key in F.COUNTERS}
    for observed, route in zip(row['routes'], routes):
        identity = {'index': route.index, 'direction': route.direction, 'service': route.service,
                    'target_operator': route.target_operator}
        need(type(observed) is dict and set(observed) == {*identity, 'counters'}
             and S.encoded({k: observed[k] for k in identity}) == S.encoded(identity), 'DELIVERY_RESULT_ROUTE_IDENTITY')
        counters = observed['counters']
        need(type(counters) is dict and set(counters) == set(totals)
             and all(S.integer(n, 0, 2**64 - 1) for n in counters.values()), 'DELIVERY_RESULT_COUNTERS')
        for key, number in counters.items():
            totals[key] += number
        need(counters['read_bytes'] == counters['forwarded_bytes'] + counters['discarded_bytes'],
             'DELIVERY_ROUTE_BYTES')
    need(type(row['totals']) is dict and set(row['totals']) == set(totals)
         and all(S.integer(n, 0, 2**64 - 1) for n in row['totals'].values())
         and row['totals'] == totals and totals['read_bytes'] == totals['forwarded_bytes'] + totals['discarded_bytes'],
         'DELIVERY_TOTAL_BYTES')
    if gate is None:
        return row
    need(row['forwarder_source_sha256'] == SOURCES['cec-net-forwarder.py']
         and row['routing_source_sha256'] == SOURCES['cec-net-routing.py'], 'DELIVERY_RESULT_SOURCE_PINS')
    g = row['gate']
    fixed = {'declaration_sha256': gate.declaration_sha256, 'plan_sha256': gate.plan_sha256,
             'context_sha256': gate.context_sha256, 'route_indices': list(gate.route_indices),
             'clock': dict(zip(('boot_id', 'clock_name', 'time_namespace'), gate.clock)),
             'start_ns': gate.start_ns, 'release_ns': gate.release_ns, 'end_ns': gate.end_ns,
             'max_connections': gate.max_connections, 'release_count': 1,
             'untracked_pairs_closed': 0, 'all_accepted_connection_identities_closed': True,
             'blocked_unread_kernel_payload_bytes': None}
    need(type(g) is dict and set(g) == {*fixed, 'actual_release_ns', 'blocked_accepts', 'blocked_live_pairs_closed',
         'connections', 'events', 'scope'}
         and S.encoded({k: g[k] for k in fixed}) == S.encoded(fixed)
         and g['scope'] == 'Selected CEC peer TCP connections are rejected without payload reads or outgoing connects until one declared release. Unread kernel bytes are unmeasured. Userspace pending bytes closed at the gate remain discarded, never delivered. Opaque stream counters are not peer delivery, physical interface bytes, certificates, finality or protocol unlocking.',
         'DELIVERY_GATE_RESULT_FIELDS')
    released = g['actual_release_ns']
    need(S.integer(released, gate.release_ns, gate.end_ns - 1)
         and type(g['events']) is list and len(g['events']) == 2
         and g['events'][0].keys() == {'event', 'observed_ns'} and g['events'][0]['event'] == 'ARMED'
         and S.integer(g['events'][0]['observed_ns'], gate.start_ns, gate.release_ns - 1)
         and g['events'][1] == {'event': 'RELEASED', 'observed_ns': released}, 'DELIVERY_RELEASE_EVENTS')
    rows = g['connections']
    need(type(rows) is list and 1 <= len(rows) <= gate.max_connections
         and len(rows) == totals['accepted'], 'DELIVERY_CONNECTION_CENSUS')
    blocked = 0
    blocked_routes = set()
    for index, connection in enumerate(rows, 1):
        need(type(connection) is dict and set(connection) == {'id', 'route_index', 'accepted_ns', 'phase', 'paired',
             'disposition', 'closed', 'closed_ns'} and S.integer(connection['id'], index, index)
             and S.integer(connection['route_index'], 0, len(base['plan']['routes']) - 1)
             and connection['route_index'] in {r.index for r in routes}
             and type(connection['paired']) is bool and connection['closed'] is True
             and S.integer(connection['accepted_ns'], gate.start_ns, gate.end_ns - 1)
             and S.integer(connection['closed_ns'], connection['accepted_ns'], gate.end_ns - 1), 'DELIVERY_CONNECTION_IDENTITY')
        need(connection['phase'] in ('BLOCKED', 'RELEASED') and type(connection['disposition']) is str
             and (connection['accepted_ns'] >= released if connection['phase'] == 'RELEASED'
                  else connection['accepted_ns'] <= released), 'DELIVERY_CONNECTION_PHASE')
        if connection['route_index'] in gate.route_indices and connection['phase'] == 'BLOCKED':
            need(connection['paired'] is False and connection['disposition'] in
                 ('GATE_BLOCKED_WITHOUT_PAYLOAD_READ', 'PEER_REJECTED'), 'DELIVERY_BLOCKED_PAYLOAD_BOUNDARY')
        if connection['disposition'] == 'GATE_BLOCKED_WITHOUT_PAYLOAD_READ':
            need(connection['route_index'] in gate.route_indices and connection['phase'] == 'BLOCKED',
                 'DELIVERY_BLOCKED_ROUTE')
            blocked += 1
            blocked_routes.add(connection['route_index'])
    need(blocked_routes == set(gate.route_indices), 'DELIVERY_EACH_ROUTE_BLOCK_REQUIRED')
    need(type(g['blocked_accepts']) is int and g['blocked_accepts'] == blocked >= 1
         and g['blocked_live_pairs_closed'] == 0, 'DELIVERY_OBSERVED_BLOCK_REQUIRED')
    return row


class DeliverySession:
    _validate_declaration = staticmethod(declaration)
    _gate_role = 'v000'
    _prefix = 'delivery'
    _release_schema = 'cec-publication-delivery-release-evidence-v1'

    def __init__(self, S, G, F, R, raw, expected, adapter_sha, before, net_fds, user_fd):
        self.S, self.G, self.F, self.R = S, G, F, R
        self.value = self._validate_declaration(S, G, F, R, raw, expected, adapter_sha)
        self.case_identity = (self.value['schema'], self._gate_role, self._prefix, self._release_schema)
        self.raw, self.input_sha = raw, expected
        self.before = S.parsed(S.encoded(before))
        self.net_fds, self.user_fd = dict(net_fds), user_fd
        self.items, self.inputs, self.ready, self.results, self.cleanup_rows = {}, {}, {}, {}, []
        self.started = self.stopped = False
        self.release_raw = self.release_evidence = None
        self.plan_raw = S.encoded(S.PLAN)
        self.source_files = {name: S.DIRECTORY / 'source' / name for name in self.value['sources']}
        need(set(before) >= set(ROLES) and set(net_fds) == set(ROLES), 'DELIVERY_ROLE_CENSUS')
        for module, name in ((S, 'ironwood-native-namespace-smoke.py'), (G, 'cec-net-delivery-gate.py'),
                             (F, 'cec-net-forwarder.py'), (R, 'cec-net-routing.py')):
            need(sha(S.read(Path(module.__file__), S.SOURCE_LIMIT, False)) == SOURCES[name], 'DELIVERY_MODULE_SOURCE')
        need(sha(S.read(Path(__file__).resolve(), S.SOURCE_LIMIT, False)) == adapter_sha, 'DELIVERY_ADAPTER_SOURCE')
        # S's frozen helpers and the gate's explicitly pinned repository imports
        # must agree. This checks fixed paths only, never discovers replacements.
        for name, expected_hash in S.PINS.items():
            need(S.PLAN['input']['source_sha256'].get(name) == expected_hash
                 and sha(S.read(S.DIRECTORY / 'source' / name, S.SOURCE_LIMIT)) == expected_hash,
                 'DELIVERY_RUNTIME_SOURCE_CLOSURE')
        self.check_unchanged()
        for role in ROLES:
            R.checked_snapshot(self.before[role], role, list(ROLES))
            S.mod('exec').namespace_identity(self.net_fds[role], 'net', self.before[role]['namespace']['net'])
            S.mod('exec').namespace_identity(user_fd, 'user', self.before[role]['namespace']['user'])

    def check_unchanged(self):
        S = self.S
        need(self.case_identity == (self.value['schema'], self._gate_role, self._prefix, self._release_schema),
             'DELIVERY_CASE_CHANGED')
        need(S.encoded(self.value) == S.encoded(S.parsed(self.raw, LIMIT))
             and sha(self.raw) == self.input_sha, 'DELIVERY_DECLARATION_CHANGED')
        need(S.encoded(S.PLAN) == self.plan_raw, 'DELIVERY_RUNTIME_CHANGED')
        for name, path in self.source_files.items():
            need(sha(S.read(path, S.SOURCE_LIMIT)) == self.value['sources'][name], 'DELIVERY_FROZEN_SOURCE_CHANGED')
        for name in ('cec-net-forwarder.py', 'cec-net-routing.py'):
            need(sha(S.read(S.REPO / 'scripts' / name, S.SOURCE_LIMIT, False)) == SOURCES[name],
                 'DELIVERY_GATE_IMPORT_SOURCE_CHANGED')
        for role, (path, raw, _, _, _) in self.inputs.items():
            need(S.read(path, LIMIT) == raw, 'DELIVERY_CHILD_INPUT_CHANGED')
        for role, raw in self.ready.items():
            need(S.read(S.DIRECTORY / (self._prefix + '-' + role + '-ready.json'), LIMIT) == raw,
                 'DELIVERY_READY_CHANGED')
        if self.release_raw is not None:
            need(S.read(S.DIRECTORY / (self._prefix + '-' + self._gate_role + '-release.json'), LIMIT) == self.release_raw,
                 'DELIVERY_RELEASE_CHANGED')
        if self.release_evidence is not None:
            need(S.read(S.DIRECTORY / (self._prefix + '-release-evidence.json'), LIMIT) == self.release_evidence,
                 'DELIVERY_RELEASE_EVIDENCE_CHANGED')
        S.remaining()

    def __enter__(self):
        try:
            self.start()
            return self
        except BaseException as error:
            self.abort(error)
            raise

    def __exit__(self, kind, error, traceback):
        if error is not None:
            self.abort(error)
            return False
        try:
            self.stop()
        except BaseException as failure:
            self.abort(failure)
            raise
        return False

    def start(self):
        S, G, F = self.S, self.G, self.F
        need(not self.started, 'DELIVERY_START_ONCE')
        self.started = True
        with S.deadline_scope(self.value['ready_ns']):
            self.check_unchanged()
            for role in ROLES:
                base = {'schema': 'cec-fixed-tcp-forwarder-input-v1', 'plan': S.PLAN['routes'], 'participant': role,
                    'namespace': self.before[role]['namespace'],
                    'links': {k: v['identity'] for k, v in self.before[role]['links'].items()},
                    'parent': {'pid': os.getpid(), 'start_ticks': S.process(os.getpid())['start_ticks'],
                               'boot_id': S.PLAN['clock']['boot_id']}, 'resources': S.PLAN['resources'],
                    'work_seconds': 1200, 'connect_milliseconds': 2000, 'drain_milliseconds': 1000}
                policy = None
                if role == self._gate_role:
                    gate = {k: self.value[k] for k in ('route_indices', 'clock', 'start_ns', 'release_ns', 'end_ns', 'max_connections', 'context')}
                    gate['plan_sha256'] = self.value['route_plan_sha256']
                    value = {'schema': 'cec-fixed-cec-delivery-gate-input-v1', 'forwarder': base,
                             'forwarder_sha256': G.digest(base), 'gate': gate}
                    raw = G.canonical(value)
                    base, routes, policy = G.input_contract(raw, sha(raw), F, self.R, S.now_ns(), G.clock_identity())
                    name = 'cec-net-delivery-gate.py'
                else:
                    raw = S.encoded(base)
                    base, routes = F.input_contract(raw, sha(raw), self.R)
                    name = 'cec-net-forwarder.py'
                path = S.DIRECTORY / (self._prefix + '-' + role + '-input.json')
                S.new_file(path, raw)
                self.inputs[role] = (path, raw, base, routes, policy)
                python = S.PLAN['input']['tool_images']['python']
                argv = [python['path'], '-I', '-B', str(self.source_files[name]), '--input', str(path), '--input-sha256', sha(raw)]
                previous = len(S.OWNED)
                item = S.start_exec(self._prefix + '-' + role, self.net_fds[role], self.user_fd, argv, python['sha256'], interactive=True)
                need(len(S.OWNED) == previous + 1 and S.OWNED[-1] is item, 'DELIVERY_RETAINED_HANDLE_CENSUS')
                self.items[role] = item
                S.owned_identity(item, True)
                row = item['line'].receive(S.remaining(10))
                self.ready[role] = S.encoded(row)
                S.new_file(S.DIRECTORY / (self._prefix + '-' + role + '-ready.json'), self.ready[role])
                need(self.ready[role] == S.encoded(ready_record(base, sha(raw), item['child'].pid, routes, policy)),
                     'DELIVERY_EXACT_READY')
                self.check_unchanged()
            need(len(self.items) == 5 and S.now_ns() < self.value['ready_ns'], 'DELIVERY_READY_DEADLINE')

    def live_children(self):
        need(tuple(self.items) == ROLES, 'DELIVERY_LIVE_CENSUS')
        for item in self.items.values():
            need(any(item is retained for retained in self.S.OWNED), 'DELIVERY_LOST_RETAINED_HANDLE')
            self.S.owned_identity(item, True)

    def await_release(self):
        """Retain one actual transition while all five forwarders stay live.

        Returns the adapter input/context join and immutable evidence hash. The
        caller must authenticate its separate observer declaration/context and
        map them explicitly; the adapter cannot authenticate native identities.
        Any failure aborts the exclusive runtime, even if called without `with`.
        """
        try:
            return self._await_release()
        except BaseException as error:
            self.abort(error)
            raise

    def _await_release(self):
        S = self.S
        need(self.started and not self.stopped and self.release_raw is None,
             'DELIVERY_RELEASE_ONCE')
        with S.deadline_scope(self.value['end_ns']):
            self.check_unchanged()
            self.live_children()
            item = self.items[self._gate_role]
            row = item['line'].receive(S.remaining(1200))
            observed = S.now_ns()
            self.release_raw = S.encoded(row)
            S.new_file(S.DIRECTORY / (self._prefix + '-' + self._gate_role + '-release.json'), self.release_raw)
            self.live_children()
            _, raw, base, _, gate = self.inputs[self._gate_role]
            fixed = {'schema': 'cec-fixed-cec-delivery-gate-release-v1',
                'input_sha256': sha(raw), 'participant': self._gate_role, 'namespace': base['namespace'],
                'context': base['plan']['context'],
                'process': {'pid': item['child'].pid, 'start_ticks': item['record']['start_ticks'],
                            'boot_id': gate.clock[0]},
                'gate_declaration_sha256': gate.declaration_sha256,
                'route_plan_sha256': gate.plan_sha256, 'context_sha256': gate.context_sha256,
                'route_indices': list(gate.route_indices), 'clock': self.value['clock'],
                'start_ns': gate.start_ns, 'scheduled_release_ns': gate.release_ns,
                'end_ns': gate.end_ns, 'release_count': 1}
            need(type(row) is dict and set(row) == {*fixed, 'actual_release_ns', 'events', 'blocked_connections'}
                 and S.encoded({k: row[k] for k in fixed}) == S.encoded(fixed),
                 'DELIVERY_RELEASE_EVENT_IDENTITY')
            released = row['actual_release_ns']
            need(S.integer(released, gate.release_ns, gate.end_ns - 1)
                 and released <= observed < gate.end_ns, 'DELIVERY_LIVE_RELEASE_TIME')
            need(type(row['events']) is list and len(row['events']) == 2
                 and type(row['events'][0]) is dict and set(row['events'][0]) == {'event', 'observed_ns'}
                 and row['events'][0]['event'] == 'ARMED'
                 and S.integer(row['events'][0]['observed_ns'], gate.start_ns, gate.release_ns - 1)
                 and S.encoded(row['events'][1]) == S.encoded({'event': 'RELEASED', 'observed_ns': released}),
                 'DELIVERY_LIVE_RELEASE_EVENTS')
            connections = row['blocked_connections']
            need(type(connections) is list and 1 <= len(connections) <= gate.max_connections,
                 'DELIVERY_LIVE_BLOCK_CENSUS')
            seen, covered = set(), set()
            for c in connections:
                need(type(c) is dict and set(c) == {'id', 'route_index', 'accepted_ns', 'phase',
                     'paired', 'disposition', 'closed', 'closed_ns'}
                     and S.integer(c['id'], 1, gate.max_connections) and c['id'] not in seen
                     and S.integer(c['route_index'], 0, len(base['plan']['routes']) - 1)
                     and c['route_index'] in gate.route_indices and c['phase'] == 'BLOCKED'
                     and c['paired'] is False and c['closed'] is True
                     and c['disposition'] in ('GATE_BLOCKED_WITHOUT_PAYLOAD_READ', 'PEER_REJECTED')
                     and S.integer(c['accepted_ns'], gate.start_ns, released)
                     and S.integer(c['closed_ns'], c['accepted_ns'], released), 'DELIVERY_LIVE_BLOCK_IDENTITY')
                seen.add(c['id'])
                if c['disposition'] == 'GATE_BLOCKED_WITHOUT_PAYLOAD_READ':
                    covered.add(c['route_index'])
            need([c['id'] for c in connections] == sorted(seen)
                 and covered == set(gate.route_indices), 'DELIVERY_LIVE_EACH_ROUTE_BLOCK_REQUIRED')
            evidence = {'schema': self._release_schema,
                'input_sha256': self.input_sha, 'sources': self.value['sources'],
                'runtime_plan_sha256': self.value['runtime_plan_sha256'],
                'route_plan_sha256': self.value['route_plan_sha256'], 'context': self.value['context'],
                'observed_ns': observed, 'gate_event': row}
            self.release_evidence = S.encoded(evidence)
            S.new_file(S.DIRECTORY / (self._prefix + '-release-evidence.json'), self.release_evidence)
            self.check_unchanged()
            return {'input_sha256': self.input_sha, 'context': S.parsed(S.encoded(self.value['context'])),
                    'scheduled_release_ns': gate.release_ns, 'actual_release_ns': released,
                    'evidence_sha256': sha(self.release_evidence)}

    def stop(self):
        S = self.S
        need(self.started and not self.stopped and tuple(self.items) == ROLES, 'DELIVERY_STOP_STATE')
        with S.deadline_scope(self.value['end_ns']):
            self.check_unchanged()
            need(S.now_ns() >= self.value['release_ns'], 'DELIVERY_STOP_BEFORE_RELEASE')
            if self.release_raw is None:
                self._await_release()
            need(self.release_evidence is not None, 'DELIVERY_RELEASE_NOT_AUTHENTICATED')
            until = time.monotonic() + S.remaining(6)
            for item in self.items.values():
                need(any(item is retained for retained in S.OWNED), 'DELIVERY_LOST_RETAINED_HANDLE')
                S.owned_identity(item, True)
            for item in self.items.values():
                S.send_signal(item, signal.SIGTERM)
            for role, item in self.items.items():
                _, raw, base, routes, policy = self.inputs[role]
                row = item['line'].receive(max(.001, until - time.monotonic()))
                self.results[role] = S.encoded(row)
                S.new_file(S.DIRECTORY / (self._prefix + '-' + role + '-result.json'), self.results[role])
                validate_result(S, self.G, self.F, row, base, sha(raw), routes, policy)
                if role == self._gate_role:
                    live = S.parsed(self.release_raw, LIMIT)
                    final = row['gate']
                    need(S.encoded(live['actual_release_ns']) == S.encoded(final['actual_release_ns'])
                         and S.encoded(live['events']) == S.encoded(final['events'])
                         and S.encoded(live['blocked_connections']) == S.encoded([
                             c for c in final['connections'] if c['route_index'] in policy.route_indices
                             and c['phase'] == 'BLOCKED']), 'DELIVERY_RELEASE_RESULT_MISMATCH')
                need(S.reap(item, until) == 0 and item['record']['identity_absent'], 'DELIVERY_TERMINAL_CHILD')
            for item in self.items.values():
                need(not item['line'].raw and not os.read(item['line'].reader, LIMIT + 1),
                     'DELIVERY_EXTRA_CONTROL_RECORD')
            self.check_unchanged()
            for role, raw in self.results.items():
                need(S.read(S.DIRECTORY / (self._prefix + '-' + role + '-result.json'), LIMIT) == raw, 'DELIVERY_RESULT_CHANGED')
            for item in self.items.values():
                for stream in (item['stdout'], item['stderr'], item['child'].stdin, item['child'].stdout):
                    if stream is not None and not stream.closed:
                        stream.close()
                if item['pidfd'] is not None:
                    fd, item['pidfd'] = item['pidfd'], None
                    os.close(fd)
            self.stopped = True
            self.census = [dict(item['record']) for item in S.OWNED]
            S.new_file(S.DIRECTORY / (self._prefix + '-census.json'), S.encoded(self.census))

    def require_post_readiness_failures(self, node_ready_ns):
        """Caller joins independently validated native gated-role readiness here.

        This check does not itself establish node readiness, process continuity,
        monetary propagation or retries. It is required, alongside those caller
        checks, before any R1 fault/recovery acceptance. The forwarding session's
        ordinary stop result only establishes the forwarding lifecycle.
        """
        need(self.release_evidence is not None and self.S.integer(node_ready_ns, self.value['start_ns'],
             self.value['release_ns'] - 1), 'DELIVERY_NODE_READINESS_BOUND')
        self.check_unchanged()
        row = self.S.parsed(self.release_raw, LIMIT)
        observed = {c['route_index'] for c in row['blocked_connections']
                    if c['disposition'] == 'GATE_BLOCKED_WITHOUT_PAYLOAD_READ'
                    and c['phase'] == 'BLOCKED' and node_ready_ns <= c['accepted_ns'] < self.value['release_ns']}
        need(observed == set(self.value['route_indices']), 'DELIVERY_POST_READINESS_EACH_ROUTE_BLOCK_REQUIRED')
        return {'scope': 'Caller-supplied readiness timestamp join only; native readiness independently required',
                'node_ready_ns': node_ready_ns, 'route_indices': sorted(observed)}

    def abort(self, primary):
        try:
            self.S.begin_cleanup()
            self.cleanup_rows = self.S.close_all()
            need(all(row.get('reaped') and row.get('identity_absent') and 'cleanup_error' not in row
                     for row in self.cleanup_rows), 'DELIVERY_ABORT_CLOSEOUT_INCOMPLETE')
        except BaseException as secondary:
            primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), secondary)[:8]


class CollectorLossDeliverySession(DeliverySession):
    """Fixed v001 ingress+egress CEC isolation; all R1 inputs are refused.

    Signature/lifecycle match DeliverySession. Five child identities and all
    retained files use collector-loss-delivery-*; release evidence has its own
    cec-collector-loss-delivery-release-evidence-v1 schema. Callers must bind
    v001 readiness and prove its admission/stop separately before fixed release.
    """
    _validate_declaration = staticmethod(collector_loss_declaration)
    _gate_role = 'v001'
    _prefix = 'collector-loss-delivery'
    _release_schema = 'cec-collector-loss-delivery-release-evidence-v1'
