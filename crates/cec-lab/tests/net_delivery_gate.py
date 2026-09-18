#!/usr/bin/env python3
"""Finite delivery-gate components using real owned public loopback sockets.

Run only under the root-reviewed cec-ram-only wrapper, <=4 CPUs/4 GiB,
service 100s / outer evidence 120s. No native programs, children, namespaces,
keys, private run files or fuzzing. Clock injection makes release deterministic;
all payload-leak assertions observe actual TCP sockets and qualified byte IO.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import selectors
import socket
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('cec_net_delivery_gate_tested', ROOT / 'scripts/cec-net-delivery-gate.py')
G = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = G
SPEC.loader.exec_module(G)
F = R = D = RESOURCES = BEFORE = None
CLOCK = ('00000000-0000-0000-0000-000000000001', 'CLOCK_MONOTONIC', 123)


def setUpModule():
    global F, R, D, RESOURCES, BEFORE
    group = Path('/proc/self/cgroup').read_text().strip()
    if not group.startswith('0::/user.slice/') or '/cec-ram-' not in group:
        raise RuntimeError('ROOT_RAM_ONLY_WRAPPER_REQUIRED')
    base = Path('/sys/fs/cgroup') / group[3:].lstrip('/')
    memory, cpus = int((base / 'memory.max').read_text()), sorted(os.sched_getaffinity(0))
    if not 1024**3 <= memory <= 4 * 1024**3 or not 1 <= len(cpus) <= 4:
        raise RuntimeError('PUBLIC_COMPONENT_RESOURCE_BOUND')
    F = G.forwarder_module()
    RESOURCES = {'cgroup': group[3:], 'cpus': cpus, 'memory_max_bytes': memory,
                 'tasks_max': int((base / 'pids.max').read_text())}
    BEFORE = F.checked_resources(RESOURCES)
    R, D = F.routing_module(), G.gate_class(F)


def tearDownModule():
    if F is not None and RESOURCES is not None:
        if F.checked_resources(RESOURCES) != BEFORE:
            raise RuntimeError('PUBLIC_COMPONENT_SWAP_OBSERVATIONS_CHANGED')
        children = Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip()
        if children:
            raise RuntimeError('PUBLIC_COMPONENT_CHILD_CENSUS')
        print(json.dumps({'schema': 'cec-live-gate-public-closeout-v1', 'pid': os.getpid(),
            'start_ticks': int(Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19]),
            'cgroup': RESOURCES['cgroup'], 'direct_children': [],
            'swap_before': BEFORE, 'swap_after': F.checked_resources(RESOURCES)}), flush=True)


def declaration():
    context = {'run_id': '11' * 16, 'manifest_sha256': '22' * 32,
               'generated_public_sha256': '33' * 32, 'config_sha256': '44' * 32,
               'engine_genesis_sha256': '55' * 32, 'mode': 'cec'}
    roster = []
    for index in range(4):
        roster.append({'operator_id': f'v{index:03}', 'engine_node_id': f'{index + 1:040x}',
            'cec_peer_id': '12D3KooW' + 'A' * 30 + str(index + 1),
            **{service: f'127.0.0.1:{22000 + index * 5 + offset}'
               for offset, service in enumerate(R.SERVICES)}})
    limits = {'live_pairs_per_forwarder': 4, 'pending_bytes_per_direction': 1024,
              'accept_attempts_per_forwarder': 128, 'forwarded_bytes_per_forwarder': 512 * 1024}
    links = {}
    for name, index in (('lo', 1), ('eth0', 2)):
        links[name] = {'ifindex': index, 'name': name, 'kind': 'loopback' if name == 'lo' else 'veth',
            'link_type': 'loopback' if name == 'lo' else 'ether',
            'mac': '00:00:00:00:00:00' if name == 'lo' else '02:ce:00:00:00:01',
            'mtu': 65536 if name == 'lo' else 1500, 'peer_ifindex': None if name == 'lo' else 7,
            'master': None, 'alias': None}
    plan = R.build_route_plan(context, roster, limits)
    base = {'schema': 'cec-fixed-tcp-forwarder-input-v1', 'plan': plan, 'participant': 'v000',
            'namespace': {'net': 456, 'user': 789}, 'links': links,
            'parent': {'pid': 1, 'start_ticks': 1, 'boot_id': CLOCK[0]},
            'resources': {'cgroup': '/user.slice/cec-public-component', 'cpus': [0],
                          'memory_max_bytes': 1024**3, 'tasks_max': 256},
            'work_seconds': 5, 'connect_milliseconds': 2000, 'drain_milliseconds': 1000}
    selected = [i for i, row in enumerate(plan['routes'])
                if row['namespace'] == 'v000' and row['direction'] == 'egress' and row['service'] == 'cec_peer']
    gate = {'route_indices': selected[:1], 'clock': dict(zip(('boot_id', 'clock_name', 'time_namespace'), CLOCK)),
            'start_ns': 10 * G.NANOSECONDS, 'release_ns': 11 * G.NANOSECONDS, 'end_ns': 15 * G.NANOSECONDS,
            'max_connections': 32, 'plan_sha256': G.digest(plan), 'context': context.copy()}
    return {'schema': 'cec-fixed-cec-delivery-gate-input-v1', 'forwarder': base,
            'forwarder_sha256': G.digest(base), 'gate': gate}


def validate(value, now=10 * G.NANOSECONDS, clock=CLOCK):
    raw = G.canonical(value)
    return G.input_contract(raw, G.digest(value), F, R, now, clock)


class Contract(unittest.TestCase):
    def test_exact_local_cec_route_and_immutable_policy(self):
        value = declaration()
        base, routes, policy = validate(value)
        self.assertEqual(base, value['forwarder'])
        self.assertEqual(policy.route_indices, tuple(value['gate']['route_indices']))
        self.assertTrue(all(row.service == 'cec_peer' for row in routes if row.index in policy.route_indices))
        value['gate']['route_indices'].clear()
        self.assertEqual(len(policy.route_indices), 1)
        with self.assertRaises(AttributeError):
            policy.release_ns = 1

    def test_missing_extra_and_wrong_schema_refuse(self):
        for change in ('missing', 'extra', 'schema', 'missing_release', 'extra_gate'):
            value = declaration()
            if change == 'missing':
                del value['forwarder_sha256']
            elif change == 'extra':
                value['target'] = 'PUBLIC_CANARY'
            elif change == 'schema':
                value['schema'] = 'PUBLIC_CANARY'
            elif change == 'missing_release':
                del value['gate']['release_ns']
            else:
                value['gate']['target'] = 'PUBLIC_CANARY'
            with self.subTest(change=change), self.assertRaises(F.ForwarderFailure):
                validate(value)

    def test_route_index_bounds_duplicates_types_and_foreign_participant_refuse(self):
        for indexes in ([], [-1], [10**6], [0, 0], [5, 0], [True], ['0'], [14], list(range(65))):
            value = declaration()
            value['gate']['route_indices'] = indexes
            with self.subTest(indexes=indexes), self.assertRaises(F.ForwarderFailure):
                validate(value)

    def test_native_rpc_api_abci_and_native_p2p_cannot_be_gated(self):
        for service in ('native_p2p', 'native_rpc', 'api', 'abci'):
            value = declaration()
            value['gate']['route_indices'] = [next(i for i, row in enumerate(value['forwarder']['plan']['routes'])
                if row['namespace'] == 'v000' and row['service'] == service)]
            with self.subTest(service=service), self.assertRaisesRegex(F.ForwarderFailure, 'GATE_ONLY_EXACT_LOCAL_CEC_PEER_ROUTES'):
                validate(value)

    def test_wrong_input_forwarder_plan_and_context_hashes_refuse(self):
        for change in ('input', 'forwarder', 'plan', 'context'):
            value = declaration()
            if change == 'forwarder':
                value['forwarder_sha256'] = '0' * 64
            elif change == 'plan':
                value['gate']['plan_sha256'] = '0' * 64
            elif change == 'context':
                value['gate']['context']['run_id'] = '66' * 16
            with self.subTest(change=change), self.assertRaises(F.ForwarderFailure):
                if change == 'input':
                    G.input_contract(G.canonical(value), '0' * 64, F, R, 10 * G.NANOSECONDS, CLOCK)
                else:
                    validate(value)

    def test_modified_destination_even_with_updated_input_hash_refuses(self):
        value = declaration()
        value['forwarder']['plan']['routes'][0]['target'] = '127.0.0.1:1'
        value['forwarder_sha256'] = G.digest(value['forwarder'])
        value['gate']['plan_sha256'] = G.digest(value['forwarder']['plan'])
        with self.assertRaisesRegex(F.ForwarderFailure, 'FIXED_ROUTE_PLAN_INVALID'):
            validate(value)

    def test_wrong_boot_clock_name_time_namespace_and_owner_boot_refuse(self):
        for key, content in (('boot_id', '00000000-0000-0000-0000-000000000002'),
                             ('clock_name', 'CLOCK_REALTIME'), ('time_namespace', 124), ('time_namespace', True)):
            value = declaration()
            value['gate']['clock'][key] = content
            with self.subTest(key=key, content=content), self.assertRaises(F.ForwarderFailure):
                validate(value)
        value = declaration()
        value['forwarder']['parent']['boot_id'] = '00000000-0000-0000-0000-000000000002'
        value['forwarder_sha256'] = G.digest(value['forwarder'])
        with self.assertRaises(F.ForwarderFailure):
            validate(value)

    def test_past_release_future_start_equal_deadline_and_extended_deadline_refuse(self):
        for key, content in (('start_ns', 10 * G.NANOSECONDS + 1), ('release_ns', 10 * G.NANOSECONDS),
                             ('release_ns', 15 * G.NANOSECONDS), ('end_ns', 16 * G.NANOSECONDS),
                             ('end_ns', True), ('release_ns', 0)):
            value = declaration()
            value['gate'][key] = content
            with self.subTest(key=key, content=content), self.assertRaises(F.ForwarderFailure):
                validate(value)

    def test_connection_census_and_json_bounds_refuse(self):
        for maximum in (0, G.MAX_CONNECTIONS + 1, True, '4'):
            value = declaration()
            value['gate']['max_connections'] = maximum
            with self.subTest(maximum=maximum), self.assertRaises(F.ForwarderFailure):
                validate(value)
        with self.assertRaises(F.ForwarderFailure):
            F.decode(b'{"schema":1,"schema":2}')
        with self.assertRaises(F.ForwarderFailure):
            F.decode(b' ' * (G.MAX_JSON + 1))


class Clock:
    def __init__(self):
        self.now = 10 * G.NANOSECONDS
        self.context = CLOCK

    def __call__(self):
        return self.now


class Harness:
    def __init__(self, maximum=32, unauthorized=False, release_event=None):
        self.sockets, self.targets, self.accepted = [], [], {0: [], 1: []}
        self.clock = Clock()
        self.routes = []
        self.gate = None
        try:
            for index, service in ((0, 'cec_peer'), (1, 'api')):
                server = self.own(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                server.bind(('127.0.0.1', 0))
                server.listen(4)
                server.setblocking(False)
                self.targets.append(server)
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
                    reserved.bind(('127.0.0.1', 0))
                    listen = reserved.getsockname()
                peers = ('127.0.0.2',) if unauthorized and index == 0 else ('127.0.0.1',)
                self.routes.append(F.Route(index, 'egress', service, f'public_fixture_{index}',
                    listen, server.getsockname(), '127.0.0.1', peers))
            limits = {'live_pairs_per_forwarder': 4, 'pending_bytes_per_direction': 1024,
                      'accept_attempts_per_forwarder': 128, 'forwarded_bytes_per_forwarder': 512 * 1024}
            policy = G.Policy((0,), CLOCK, self.clock.now, self.clock.now + G.NANOSECONDS,
                              self.clock.now + 5 * G.NANOSECONDS, maximum, '1' * 64, '2' * 64, '3' * 64)
            self.gate = D(self.routes, limits, 15.0, policy, clock_ns=self.clock, context=lambda: self.clock.context, release_event=release_event)
            self.gate.start()
        except BaseException:
            self.close()
            raise

    def own(self, stream):
        self.sockets.append(stream)
        return stream

    def client(self, index=0):
        stream = self.own(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        stream.settimeout(0.2)
        stream.connect(self.routes[index].listen)
        stream.setblocking(False)
        return stream

    def accept_targets(self):
        for index, listener in enumerate(self.targets):
            try:
                stream, peer = listener.accept()
                if peer[0] != '127.0.0.1':
                    stream.close()
                    raise AssertionError('OWNED_PUBLIC_LOOPBACK_ONLY')
                stream.setblocking(False)
                self.accepted[index].append(self.own(stream))
            except BlockingIOError:
                pass

    def pump(self, predicate, action=lambda: None):
        until = time.monotonic() + 2
        while not predicate():
            if time.monotonic() >= until:
                raise AssertionError('PUBLIC_SOCKET_FIXTURE_DEADLINE')
            action()
            self.gate.step(0.001)
            self.accept_targets()

    def release(self):
        self.clock.now = self.gate.policy.release_ns
        self.gate.step(0)

    def exchange(self, index, request=b'PUBLIC_REQUEST_0123456789', reply=b'PUBLIC_REPLY_9876543210'):
        previous = len(self.accepted[index])
        client = self.client(index)
        self.pump(lambda: len(self.accepted[index]) == previous + 1)
        server = self.accepted[index][-1]
        sent = replied = 0
        request_end = reply_end = False
        received, answer = bytearray(), bytearray()

        def action():
            nonlocal sent, replied, request_end, reply_end
            for stream, data, offset, direction in ((client, request, sent, 'request'), (server, reply, replied, 'reply')):
                if direction == 'reply' and received != request:
                    continue
                if offset < len(data):
                    try:
                        count = stream.send(data[offset:offset + 7])
                    except BlockingIOError:
                        count = 0
                    if direction == 'request':
                        sent += count
                    else:
                        replied += count
            if sent == len(request) and not request_end:
                client.shutdown(socket.SHUT_WR)
                request_end = True
            if replied == len(reply) and not reply_end:
                server.shutdown(socket.SHUT_WR)
                reply_end = True
            for stream, collected in ((server, received), (client, answer)):
                try:
                    chunk = stream.recv(1024)
                except BlockingIOError:
                    continue
                collected.extend(chunk)

        self.pump(lambda: received == request and answer == reply and not self.gate.live, action)
        return bytes(received), bytes(answer)

    def stop(self):
        self.gate.request_stop()
        self.pump(lambda: not self.gate.live)
        if self.gate.step(0) is not False:
            raise AssertionError('OWNED_FORWARDER_STOP')
        self.gate.close()
        return self.gate.result()

    def close(self):
        if self.gate is not None:
            self.gate.close()
        for stream in reversed(self.sockets):
            stream.close()


class RealSockets(unittest.TestCase):
    def fixture(self, **options):
        value = Harness(**options)
        self.addCleanup(value.close)
        return value

    def test_live_release_emits_actual_transition_once_before_new_transfer(self):
        events = []
        base = declaration()['forwarder']
        h = self.fixture(release_event=lambda gate: events.append(G.release_record(gate, 'a' * 64, base)))
        h.client().send(b'PUBLIC_BLOCKED_BEFORE_EVENT')
        h.pump(lambda: h.gate.blocked_accepts == 1)
        self.assertEqual(events, [])
        h.release()
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event['actual_release_ns'], h.gate.released_ns)
        self.assertEqual(event['process']['pid'], os.getpid())
        self.assertEqual(event['process']['start_ticks'], int(Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19]))
        self.assertEqual(event['blocked_connections'], h.gate.connections)
        self.assertEqual(h.gate.counts[0]['connected'], 0)
        snapshot = G.canonical(event)
        h.exchange(0)
        h.gate.step(0)
        final = h.stop()
        self.assertEqual(len(events), 1)
        self.assertEqual(G.canonical(event), snapshot)
        self.assertEqual(event['events'], final['gate']['events'])
        self.assertEqual(event['blocked_connections'], final['gate']['connections'][:1])

    def test_release_event_sink_failure_closes_before_new_transfer(self):
        error = G.GateFailure('PUBLIC_RELEASE_SINK_FAILURE')
        def fail(_gate):
            raise error
        h = self.fixture(release_event=fail)
        with self.assertRaises(G.GateFailure) as caught:
            h.release()
        self.assertIs(caught.exception, error)
        self.assertTrue(h.gate.closed)
        self.assertEqual(h.accepted[0], [])
        self.assertEqual(h.gate.counts[0]['connected'], 0)

    def test_selected_blocked_connection_never_connects_or_reads_payload(self):
        h = self.fixture()
        client = h.client()
        client.send(b'PUBLIC_BLOCKED_CANARY')
        h.pump(lambda: h.gate.blocked_accepts == 1)
        h.accept_targets()
        self.assertEqual(h.accepted[0], [])
        self.assertEqual(h.gate.counts[0]['connected'], 0)
        self.assertEqual(h.gate.counts[0]['read_bytes'], 0)
        self.assertEqual(h.gate.counts[0]['forwarded_bytes'], 0)
        self.assertTrue(h.gate.connections[0]['closed'])
        self.assertFalse(h.gate.connections[0]['paired'])

    def test_unaffected_api_route_exchanges_real_bytes_while_gate_closed(self):
        h = self.fixture()
        self.assertEqual(h.exchange(1), (b'PUBLIC_REQUEST_0123456789', b'PUBLIC_REPLY_9876543210'))
        self.assertIsNone(h.gate.released_ns)
        self.assertGreater(h.gate.counts[1]['forwarded_bytes'], 0)
        self.assertEqual(h.gate.counts[0]['forwarded_bytes'], 0)

    def test_one_release_allows_new_real_cec_exchange_without_reviving_blocked_client(self):
        h = self.fixture()
        old = h.client()
        old.send(b'PUBLIC_DISCARDED_IN_KERNEL')
        h.pump(lambda: h.gate.blocked_accepts == 1)
        h.release()
        self.assertEqual(h.exchange(0), (b'PUBLIC_REQUEST_0123456789', b'PUBLIC_REPLY_9876543210'))
        h.gate.step(0)
        value = h.stop()
        self.assertEqual(value['status'], 'STOPPED')
        self.assertEqual(value['gate']['release_count'], 1)
        self.assertEqual([row['event'] for row in value['gate']['events']], ['ARMED', 'RELEASED'])
        self.assertEqual(len(h.accepted[0]), 1)
        self.assertEqual(value['gate']['blocked_accepts'], 1)
        self.assertEqual(value['totals']['read_bytes'], value['totals']['forwarded_bytes'])
        self.assertEqual(value['totals']['discarded_bytes'], 0)
        self.assertIsNone(value['gate']['blocked_unread_kernel_payload_bytes'])

    def test_unauthorized_peer_is_not_relabelled_as_gate_rejection(self):
        h = self.fixture(unauthorized=True)
        h.client().send(b'PUBLIC_WRONG_PEER')
        h.pump(lambda: h.gate.totals['peer_rejected'] == 1)
        self.assertEqual(h.gate.blocked_accepts, 0)
        self.assertEqual(h.gate.connections[0]['disposition'], 'PEER_REJECTED')
        self.assertEqual(h.accepted[0], [])

    def test_stop_before_release_closes_identities_but_does_not_claim_completed_schedule(self):
        h = self.fixture()
        h.client().send(b'PUBLIC_CANCELLED')
        h.pump(lambda: h.gate.blocked_accepts == 1)
        value = h.stop()
        self.assertEqual(value['status'], 'FAIL')
        self.assertEqual(value['gate']['release_count'], 0)
        self.assertTrue(value['gate']['all_accepted_connection_identities_closed'])
        self.assertTrue(value['all_owned_sockets_closed'])

    def test_missing_clock_context_and_clock_regression_fail_closed(self):
        for change in ('context', 'backward', 'deadline'):
            with self.subTest(change=change):
                h = self.fixture()
                if change == 'context':
                    h.clock.context = (CLOCK[0], CLOCK[1], CLOCK[2] + 1)
                elif change == 'backward':
                    h.clock.now -= 1
                else:
                    h.clock.now = h.gate.policy.end_ns
                with self.assertRaises(F.ForwarderFailure):
                    h.gate.step(0)
                self.assertTrue(h.gate.closed)
                self.assertFalse(h.gate.listeners)

    def test_identity_budget_exhaustion_stops_before_unrecorded_connection(self):
        h = self.fixture(maximum=1)
        h.client().send(b'PUBLIC_LIMIT')
        with self.assertRaisesRegex(F.ForwarderFailure, 'GATE_CONNECTION_CENSUS_BOUND'):
            h.gate.step(0.01)
        self.assertEqual(len(h.gate.connections), 1)
        self.assertEqual(h.gate.totals['accepted'], 1)
        self.assertTrue(h.gate.connections[0]['closed'])
        self.assertTrue(h.gate.closed)

    def inject_live_pair(self, h, tracked=False):
        # Deliberate component fault: call the pinned base admission once,
        # bypassing the new admission hook, to test the independent live gate.
        client = h.client()
        F.Forwarder.accept(h.gate, h.routes[0])
        pair = next(iter(h.gate.live.values()))
        if tracked:
            row = {'id': 1, 'route_index': 0, 'accepted_ns': h.clock.now, 'phase': 'BLOCKED',
                   'paired': True, 'disposition': 'FORWARDING_PAIR', 'closed': False, 'closed_ns': None}
            h.gate.connections.append(row)
            h.gate.pair_ids[id(pair)] = row
        h.accept_targets()
        return client, pair

    def test_untracked_pair_cannot_bypass_identity_guard(self):
        h = self.fixture()
        client, pair = self.inject_live_pair(h)
        client.send(b'PUBLIC_LIVE_PAIR_LEAK_CANARY')
        with self.assertRaisesRegex(F.ForwarderFailure, 'GATE_PAIR_IDENTITY_MISSING'):
            h.gate.transfer(pair, 0, selectors.EVENT_READ | selectors.EVENT_WRITE)
        self.assertNotIn(id(pair), h.gate.live)
        self.assertTrue(h.gate.closed)
        self.assertEqual(h.gate.totals['read_bytes'], 0)
        self.assertEqual(h.gate.totals['forwarded_bytes'], 0)
        self.assertEqual(h.gate.untracked_closed, 1)
        h.accept_targets()
        for stream in h.accepted[0]:
            try:
                self.assertEqual(stream.recv(1024), b'')
            except (BlockingIOError, ConnectionResetError):
                pass

    def test_existing_tracked_selected_pair_cannot_bypass_transfer_gate(self):
        h = self.fixture()
        client, pair = self.inject_live_pair(h, tracked=True)
        client.send(b'PUBLIC_TRACKED_PAIR_LEAK_CANARY')
        h.gate.transfer(pair, 0, selectors.EVENT_READ | selectors.EVENT_WRITE)
        self.assertNotIn(id(pair), h.gate.live)
        self.assertEqual(h.gate.totals['read_bytes'], 0)
        self.assertEqual(h.gate.totals['forwarded_bytes'], 0)
        self.assertEqual(h.gate.blocked_live_pairs, 1)
        self.assertEqual(h.gate.untracked_closed, 0)
        self.assertTrue(h.gate.connections[0]['closed'])
        self.assertEqual(h.gate.connections[0]['disposition'], 'GATE_BLOCKED_LIVE_PAIR')
        h.accept_targets()
        for stream in h.accepted[0]:
            try:
                self.assertEqual(stream.recv(1024), b'')
            except (BlockingIOError, ConnectionResetError):
                pass

    def test_queued_selected_bytes_are_discarded_before_release_never_forwarded(self):
        h = self.fixture()
        client, pair = self.inject_live_pair(h, tracked=True)
        payload = b'PUBLIC_PENDING_BYTES'
        client.send(payload)
        until = time.monotonic() + 1
        while not pair.ends[1].pending:
            if time.monotonic() >= until:
                self.fail('PUBLIC_PENDING_FIXTURE_DEADLINE')
            # Deliberate pre-existing userspace buffer fault, actual socket read.
            F.Forwarder.transfer(h.gate, pair, 0, selectors.EVENT_READ)
        self.assertEqual(bytes(pair.ends[1].pending), payload)
        h.release()
        self.assertEqual(h.gate.totals['read_bytes'], len(payload))
        self.assertEqual(h.gate.totals['discarded_bytes'], len(payload))
        self.assertEqual(h.gate.totals['forwarded_bytes'], 0)
        self.assertFalse(h.gate.live)
        self.assertEqual(h.gate.untracked_closed, 0)
        self.assertEqual(h.gate.blocked_live_pairs, 1)
        self.assertEqual(h.gate.released_ns, h.gate.policy.release_ns)
        h.gate.request_stop()
        h.gate.close()
        value = h.gate.result()
        self.assertEqual(value['status'], 'STOPPED')
        self.assertEqual(value['totals']['read_bytes'], value['totals']['forwarded_bytes'] + value['totals']['discarded_bytes'])

    def test_closed_successful_identity_census_and_route_counters_join(self):
        h = self.fixture()
        h.client().send(b'PUBLIC_BLOCKED')
        h.pump(lambda: h.gate.blocked_accepts == 1)
        h.exchange(1)
        h.release()
        h.exchange(0)
        result = h.stop()
        rows = result['gate']['connections']
        self.assertEqual(result['status'], 'STOPPED')
        self.assertEqual([row['id'] for row in rows], [1, 2, 3])
        self.assertEqual(result['totals']['accepted'], len(rows))
        self.assertTrue(all(row['closed'] and row['closed_ns'] >= row['accepted_ns'] for row in rows))
        self.assertEqual(sum(row['paired'] for row in rows), result['totals']['closed_pairs'])
        self.assertEqual(sum(row['counters']['forwarded_bytes'] for row in result['routes']), result['totals']['forwarded_bytes'])
        self.assertTrue(result['gate']['all_accepted_connection_identities_closed'])
        # Closing the gate cannot close the independently owned fixture target.
        self.assertTrue(all(listener.fileno() >= 0 for listener in h.targets))
        direct = h.own(socket.create_connection(h.targets[1].getsockname(), timeout=0.2))
        server, peer = h.targets[1].accept()
        h.own(server).settimeout(0.2)
        self.assertEqual(peer[0], '127.0.0.1')
        direct.sendall(b'P')
        self.assertEqual(server.recv(1), b'P')


if __name__ == '__main__':
    unittest.main(verbosity=2)
