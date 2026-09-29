#!/usr/bin/env python3
"""Twenty fixed public-data component cases; never a native/namespace test.

Run only inside root's reviewed RAM wrapper: <=4 CPUs, <=4 GiB, effective
swap zero, service60s/evidence80s. No children, keys, native CEC programs or namespaces.
All TCP sockets belong to this process and bind numeric public loopback.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('cec_net_forwarder_tested', ROOT / 'scripts/cec-net-forwarder.py')
F = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = F
SPEC.loader.exec_module(F)


class RamOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        group = Path('/proc/self/cgroup').read_text().strip()
        if not group.startswith('0::/user.slice/') or '/cec-ram-' not in group:
            raise RuntimeError('ROOT_RAM_ONLY_WRAPPER_REQUIRED')
        base = Path('/sys/fs/cgroup') / group[3:].lstrip('/')
        memory = int((base / 'memory.max').read_text().strip())
        cpus = sorted(os.sched_getaffinity(0))
        if memory > 4 * 1024**3 or not 1 <= len(cpus) <= 4:
            raise RuntimeError('PUBLIC_COMPONENT_RESOURCE_BOUND')
        F.checked_resources({'cgroup': group[3:], 'cpus': cpus, 'memory_max_bytes': memory,
                             'tasks_max': int((base / 'pids.max').read_text().strip())})


def plan_inputs():
    context = {'run_id': '11' * 16, 'manifest_sha256': '22' * 32,
               'generated_public_sha256': '33' * 32, 'config_sha256': '44' * 32,
               'engine_genesis_sha256': '55' * 32, 'mode': 'cec'}
    roster = []
    for index in range(4):
        ports = 22000 + index * 5
        roster.append({'operator_id': f'v{index:03}', 'engine_node_id': f'{index + 1:040x}',
                       'cec_peer_id': '12D3KooW' + 'A' * 30 + str(index + 1),
                       **{name: f'127.0.0.1:{ports + offset}' for offset, name in enumerate(
                           ('cec_peer', 'native_p2p', 'native_rpc', 'api', 'abci'))}})
    limits = {'live_pairs_per_forwarder': 4, 'pending_bytes_per_direction': 1024,
              'accept_attempts_per_forwarder': 128, 'forwarded_bytes_per_forwarder': 512 * 1024}
    return context, roster, limits


def attr(kind, body):
    raw = struct.pack('=HH', len(body) + 4, kind) + body
    return raw + b'\0' * (-len(raw) % 4)


def topology():
    links, expected = [], {}
    for index, name in [(1, 'lo'), (2, 'eth0')]:
        mac = b'\0' * 6 if name == 'lo' else bytes.fromhex('02ce00000001')
        mtu = 65536 if name == 'lo' else 1500
        values = attr(1, mac) + attr(3, name.encode() + b'\0') + attr(4, struct.pack('=I', mtu))
        if name == 'eth0':
            values += attr(5, struct.pack('=I', 7)) + attr(18, attr(1, b'veth\0'))
        links.append(struct.pack('=BBHiII', 0, 0, 772 if name == 'lo' else 1, index,
                                 9 if name == 'lo' else 1, 0) + values)
        expected[name] = {'ifindex': index, 'name': name, 'kind': 'loopback' if name == 'lo' else 'veth',
                          'link_type': 'loopback' if name == 'lo' else 'ether',
                          'mac': ':'.join(f'{value:02x}' for value in mac), 'mtu': mtu,
                          'peer_ifindex': None if name == 'lo' else 7, 'master': None, 'alias': None}
    addresses = []
    for index, address, prefix in [(1, '127.0.0.1', 8), (2, '172.28.99.2', 24)]:
        packed = socket.inet_aton(address)
        addresses.append(struct.pack('=BBBBI', socket.AF_INET, prefix, 0, 0, index) + attr(1, packed) + attr(2, packed))
    route = struct.pack('=BBBBBBBBI', socket.AF_INET, 24, 0, 0, 254, 2, 253, 1, 0)
    route += attr(1, socket.inet_aton('172.28.99.0')) + attr(4, struct.pack('=I', 2))
    return links, addresses, [route], expected


class PlanAndKernel(RamOnly):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.routing = F.routing_module()

    def setUp(self):
        self.plan = self.routing.build_route_plan(*plan_inputs())

    def test_exact_routes_and_reverse_peer_allowlists(self):
        self.assertEqual(len(self.plan['routes']), 68)
        rows = F.participant_routes(self.plan, 'v000', self.routing)
        self.assertEqual(len(rows), 14)
        rpc = next(row for row in rows if row.direction == 'ingress' and row.service == 'native_rpc')
        self.assertEqual(rpc.allowed_peers, ('172.28.99.3', '172.28.99.4', '172.28.99.5', '172.28.99.6'))
        api = next(row for row in rows if row.direction == 'ingress' and row.service == 'api')
        self.assertEqual(api.allowed_peers, ('172.28.99.6',))
        self.assertEqual(len(F.participant_routes(self.plan, 'client', self.routing)), 12)
        self.assertTrue(all(row.source_ip == '172.28.99.2' and row.allowed_peers == ('127.0.0.1',)
                            for row in rows if row.direction == 'egress'))
        context, roster, limits = plan_inputs()
        n1 = F.participant_routes(self.routing.build_route_plan(context, roster[:1], limits), 'v000', self.routing)
        self.assertEqual(len(n1), 5)
        self.assertEqual({row.service for row in n1 if not row.allowed_peers}, {'cec_peer', 'native_p2p'})

    def test_unknown_missing_duplicate_and_body_destination_refuse(self):
        for change in ('extra', 'missing', 'target', 'body', 'duplicate'):
            with self.subTest(change=change):
                value = copy.deepcopy(self.plan)
                if change == 'extra':
                    value['canary'] = 'PUBLIC_UNEXPECTED_FIELD'
                elif change == 'missing':
                    value['routes'].pop()
                elif change == 'target':
                    value['routes'][0]['target'] = '127.0.0.1:1'
                elif change == 'body':
                    value['routes'][0]['request_target'] = 'PUBLIC_UNEXPECTED_FIELD'
                else:
                    value['routes'].append(value['routes'][0])
                with self.assertRaisesRegex(F.ForwarderFailure, '^FIXED_ROUTE_PLAN_INVALID$'):
                    F.participant_routes(value, 'v000', self.routing)

    def test_netlink_attributes_reject_duplicates_truncation_and_bad_length(self):
        valid = attr(3, b'lo\0')
        self.assertEqual(F.attributes(valid)[3], b'lo\0')
        for value in (valid + valid, valid[:-1], b'\x03\x00\x01\x00'):
            with self.subTest(length=len(value)):
                with self.assertRaises(F.ForwarderFailure):
                    F.attributes(value)

    def test_exact_typed_topology_projection(self):
        links, addresses, routes, expected = topology()
        result = F.project_topology(links, addresses, routes, expected, '172.28.99.2')
        self.assertEqual(result['links'], expected)
        self.assertEqual(result['connected_route'], '172.28.99.0/24')
        self.assertEqual(len(result['addresses']), 2)

    def test_replaced_interface_foreign_address_and_default_route_refuse(self):
        for change in ('index', 'address', 'default', 'extra_interface', 'encapsulation'):
            with self.subTest(change=change):
                links, addresses, routes, expected = topology()
                if change == 'index':
                    expected['eth0']['ifindex'] = 99
                elif change == 'address':
                    addresses[1] = addresses[1].replace(socket.inet_aton('172.28.99.2'), socket.inet_aton('192.0.2.1'))
                elif change == 'default':
                    routes.append(struct.pack('=BBBBBBBBI', socket.AF_INET, 0, 0, 0, 254, 2, 0, 1, 0)
                                  + attr(4, struct.pack('=I', 2)) + attr(5, socket.inet_aton('172.28.99.1')))
                elif change == 'extra_interface':
                    links.append(links[0])
                else:
                    routes[0] += attr(21, struct.pack('=H', 1))
                with self.assertRaises(F.ForwarderFailure):
                    F.project_topology(links, addresses, routes, expected, '172.28.99.2')

    def test_input_control_field_byte_duplicate_and_schema_bounds(self):
        value = {'schema': 'cec-fixed-tcp-forwarder-input-v1', 'plan': self.plan, 'participant': 'v000',
                 'namespace': {'net': 1, 'user': 2}, 'links': topology()[3],
                 'parent': {'pid': 1, 'start_ticks': 1, 'boot_id': '00000000-0000-0000-0000-000000000000'},
                 'resources': {'cgroup': '/user.slice/cec-public-component', 'cpus': [16, 17, 18, 19],
                               'memory_max_bytes': 4 * 1024**3, 'tasks_max': 256},
                 'work_seconds': 30, 'connect_milliseconds': 2000, 'drain_milliseconds': 1000}
        raw = json.dumps(value).encode()
        projected, routes = F.input_contract(raw, hashlib.sha256(raw).hexdigest(), self.routing)
        self.assertEqual(projected, value)
        self.assertEqual(len(routes), 14)
        value['links']['eth0']['canary'] = 'PUBLIC_UNEXPECTED_FIELD'
        raw = json.dumps(value).encode()
        with self.assertRaisesRegex(F.ForwarderFailure, '^EXPECTED_INTERFACE_IDENTITY$'):
            F.input_contract(raw, hashlib.sha256(raw).hexdigest(), self.routing)
        with self.assertRaisesRegex(F.ForwarderFailure, '^DUPLICATE_JSON_FIELD$'):
            F.decode(b'{"a":1,"a":2}')
        with self.assertRaisesRegex(F.ForwarderFailure, '^CONTROL_JSON_BOUND$'):
            F.decode(b' ' * (F.MAX_JSON + 1))
        for value in ({'schema': 'wrong'}, {'canary': 'PUBLIC_UNEXPECTED_FIELD'}):
            raw = json.dumps(value).encode()
            with self.assertRaisesRegex(F.ForwarderFailure, '^INPUT_FIELDS$'):
                F.input_contract(raw, hashlib.sha256(raw).hexdigest(), self.routing)
        with self.assertRaisesRegex(F.ForwarderFailure, '^INPUT_HASH$'):
            F.input_contract(b'{}', '0' * 64, self.routing)


class Harness:
    def __init__(self, limits=None, target_listen=True, clock=time.monotonic, work=5, drain=1):
        self.sockets, self.accepted = [], []
        self.server = self.own(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        self.server.bind(('127.0.0.1', 0))
        self.server.setblocking(False)
        if target_listen:
            self.server.listen(4)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(('127.0.0.1', 0))
            address = reservation.getsockname()
        self.route = F.Route(0, 'egress', 'api', 'public_fixture', address, self.server.getsockname(),
                             '127.0.0.1', ('127.0.0.1',))
        defaults = plan_inputs()[2]
        if limits:
            defaults.update(limits)
        self.forwarder = F.Forwarder([self.route], defaults, clock() + work, drain_seconds=drain, clock=clock)
        try:
            self.forwarder.start()
        except BaseException:
            self.close()
            raise

    def own(self, stream):
        self.sockets.append(stream)
        return stream

    def client(self, source='127.0.0.1'):
        stream = self.own(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        stream.settimeout(0.2)
        stream.bind((source, 0))
        stream.connect(self.route.listen)
        stream.setblocking(False)
        return stream

    def accept_target(self):
        try:
            stream, address = self.server.accept()
            if address[0] != '127.0.0.1':
                stream.close()
                raise AssertionError('PUBLIC_LOOPBACK_PEER_REQUIRED')
            stream.setblocking(False)
            self.accepted.append(self.own(stream))
        except BlockingIOError:
            pass

    def pump(self, predicate, action=lambda: None, seconds=2):
        until = time.monotonic() + seconds
        while not predicate():
            if time.monotonic() >= until:
                raise AssertionError('PUBLIC_SOCKET_FIXTURE_DEADLINE')
            action()
            self.forwarder.step(0.001)
            self.accept_target()

    def exchange(self, request, response, fragment=4096, on_ready=lambda _: None):
        client = self.client()
        self.pump(lambda: bool(self.accepted))
        server = self.accepted[-1]
        on_ready(self)
        sent, replied = 0, 0
        request_closed = response_closed = server_eof = client_eof = False
        received, answer = bytearray(), bytearray()

        def action():
            nonlocal sent, replied, request_closed, response_closed, server_eof, client_eof
            if sent < len(request):
                try:
                    sent += client.send(request[sent:sent + fragment])
                except BlockingIOError:
                    pass
            if sent == len(request) and not request_closed:
                client.shutdown(socket.SHUT_WR)
                request_closed = True
            if not server_eof:
                try:
                    value = server.recv(fragment)
                    if value:
                        received.extend(value)
                    else:
                        server_eof = True
                except BlockingIOError:
                    pass
            if server_eof and replied < len(response):
                try:
                    replied += server.send(response[replied:replied + fragment])
                except BlockingIOError:
                    pass
            if server_eof and replied == len(response) and not response_closed:
                server.shutdown(socket.SHUT_WR)
                response_closed = True
            if not client_eof:
                try:
                    value = client.recv(fragment)
                    if value:
                        answer.extend(value)
                    else:
                        client_eof = True
                except BlockingIOError:
                    pass
        self.pump(lambda: client_eof and not self.forwarder.live, action)
        if received != request or answer != response:
            raise AssertionError('PUBLIC_STREAM_BYTES_DIFFER')
        return client, server

    def finish(self):
        self.forwarder.request_stop()
        self.forwarder.step(0)
        self.forwarder.close()
        return self.forwarder.result()

    def close(self):
        if hasattr(self, 'forwarder'):
            self.forwarder.close()
        for stream in self.sockets:
            stream.close()


class Transport(RamOnly):
    def setUp(self):
        self.harnesses = []

    def tearDown(self):
        for fixture in self.harnesses:
            fixture.close()
            self.assertTrue(all(stream.fileno() == -1 for stream in fixture.sockets))
            self.assertTrue(fixture.forwarder.closed and not fixture.forwarder.live and not fixture.forwarder.listeners)

    def harness(self, **kwargs):
        value = Harness(**kwargs)
        self.harnesses.append(value)
        return value

    def test_real_bidirectional_bytes_and_exact_accounting(self):
        fixture = self.harness()
        fixture.exchange(b'public request' * 31, b'public response' * 29)
        row = fixture.finish()
        self.assertEqual(row['status'], 'STOPPED')
        self.assertEqual(row['totals']['completed'], 1)
        self.assertEqual(row['totals']['read_bytes'], len(b'public request' * 31) + len(b'public response' * 29))
        self.assertEqual(row['totals']['read_bytes'], row['totals']['forwarded_bytes'])
        self.assertEqual(row['totals']['discarded_bytes'], 0)

    def test_fragmented_reads_and_partial_real_socket_writes(self):
        class ShortWrites:
            def __init__(self, stream):
                self.stream = stream
            def __getattr__(self, name):
                return getattr(self.stream, name)
            def send(self, raw):
                return self.stream.send(raw[:3])
        def wrap(fixture):
            for pair in fixture.forwarder.live.values():
                for end in pair.ends:
                    end.sock = ShortWrites(end.sock)
        fixture = self.harness()
        fixture.exchange(bytes(range(251)), b'public fragmented reply' * 11, fragment=17, on_ready=wrap)
        self.assertEqual(fixture.finish()['totals']['completed'], 1)

    def test_half_close_request_keeps_reverse_response_open(self):
        fixture = self.harness()
        fixture.exchange(b'EOF-delimited public request', b'response only after request EOF')
        row = fixture.finish()
        self.assertEqual(row['totals']['stream_failed'], 0)
        self.assertEqual(row['totals']['completed'], 1)

    def test_backpressure_bounds_userspace_queues(self):
        fixture = self.harness()
        fixture.exchange(b'a' * 65536, b'b' * 32768, fragment=8192)
        row = fixture.finish()
        self.assertLessEqual(row['peak_pending_userspace_bytes'], 2 * 1024)
        self.assertGreater(row['totals']['queue_full_pauses'], 0)
        self.assertEqual(row['totals']['read_bytes'], 98304)

    def test_foreign_loopback_peer_is_rejected_before_target_connect(self):
        fixture = self.harness()
        fixture.client('127.0.0.2')
        fixture.forwarder.step(0.01)
        self.assertEqual(fixture.forwarder.totals['peer_rejected'], 1)
        self.assertFalse(fixture.forwarder.live)
        with self.assertRaises(BlockingIOError):
            fixture.server.accept()

    def test_refused_connect_then_same_fixed_route_reconnects(self):
        fixture = self.harness(target_listen=False)
        fixture.client()
        until = time.monotonic() + 1
        while fixture.forwarder.totals['connect_failed'] == 0:
            self.assertLess(time.monotonic(), until)
            fixture.forwarder.step(0.001)
        fixture.server.listen(4)
        fixture.exchange(b'retry public stream', b'fixed destination')
        row = fixture.finish()
        self.assertEqual(row['totals']['connect_failed'], 1)
        self.assertEqual(row['totals']['completed'], 1)

    def test_expired_connect_closes_only_its_retained_pair(self):
        fixture = self.harness()
        fixture.client()
        fixture.pump(lambda: bool(fixture.accepted))
        pair = next(iter(fixture.forwarder.live.values()))
        # Deterministic deadline-state injection, not an actual network timeout.
        pair.ends[1].connecting = True
        pair.connect_until = time.monotonic() - 1
        fixture.forwarder.step(0)
        self.assertEqual(fixture.forwarder.totals['connect_timeout'], 1)
        self.assertFalse(fixture.forwarder.live)
        self.assertGreaterEqual(fixture.server.fileno(), 0)

        # Also cover readiness arriving after select's original timeout. The
        # socket is real; clock advancement is a fixed synthetic edge only.
        ticks = [time.monotonic()]
        late = self.harness(clock=lambda: ticks[0])
        late.client()
        late.pump(lambda: bool(late.accepted))
        pair = next(iter(late.forwarder.live.values()))
        pair.ends[1].connecting = True
        pair.connect_until = ticks[0] + 0.01
        late.forwarder.interest(pair)
        original = late.forwarder.selector
        class LateSelect:
            def __getattr__(self, name):
                return getattr(original, name)
            def select(self, _timeout):
                ready = original.select(0)
                ticks[0] += 0.02
                return ready
        late.forwarder.selector = LateSelect()
        late.forwarder.step(0.01)
        self.assertEqual(late.forwarder.totals['connect_timeout'], 1)
        self.assertFalse(late.forwarder.live)

        # Fixed immediate-return branch: actually connect to the public
        # loopback listener, then advance only the fixture clock. This is not
        # an assertion that the OS itself took three seconds to connect.
        immediate_ticks = [time.monotonic()]
        immediate = self.harness(clock=lambda: immediate_ticks[0])
        immediate.client()
        original_socket = F.socket.socket
        class LateImmediate(original_socket):
            def connect_ex(self, address):
                self.settimeout(0.2)
                self.connect(address)
                self.setblocking(False)
                immediate_ticks[0] += 3
                return 0
        F.socket.socket = LateImmediate
        try:
            immediate.forwarder.step(0.01)
        finally:
            F.socket.socket = original_socket
        self.assertEqual(immediate.forwarder.totals['connect_timeout'], 1)
        self.assertEqual(immediate.forwarder.totals['connected'], 0)
        self.assertFalse(immediate.forwarder.live)
        self.assertGreaterEqual(immediate.server.fileno(), 0)

    def test_connection_bound_refuses_without_closing_fixture_server(self):
        fixture = self.harness(limits={'live_pairs_per_forwarder': 1})
        fixture.client()
        fixture.pump(lambda: bool(fixture.accepted))
        fixture.client()
        with self.assertRaisesRegex(F.ForwarderFailure, '^CONNECTION_BOUND$'):
            fixture.forwarder.step(0.01)
        self.assertTrue(fixture.forwarder.closed)
        self.assertGreaterEqual(fixture.server.fileno(), 0)

    def test_accept_attempt_cap_counts_eagain_and_is_finite(self):
        fixture = self.harness(limits={'accept_attempts_per_forwarder': 2})
        fixture.client()
        fixture.forwarder.step(0.01)
        self.assertEqual(fixture.forwarder.totals['accept_attempts'], 2)
        self.assertEqual(fixture.forwarder.totals['accepted'], 1)
        fixture.client()
        with self.assertRaisesRegex(F.ForwarderFailure, '^ACCEPT_BOUND$'):
            fixture.forwarder.step(0.01)
        self.assertEqual(fixture.forwarder.totals['accept_attempts'], 2)
        self.assertEqual(fixture.forwarder.totals['accepted'], 1)

    def test_total_byte_bound_never_allocates_the_declared_run_budget(self):
        fixture = self.harness(limits={'forwarded_bytes_per_forwarder': 16})
        client = fixture.client()
        fixture.pump(lambda: bool(fixture.accepted))
        client.sendall(b'public bounded bytes exceeding cap')
        with self.assertRaisesRegex(F.ForwarderFailure, '^FORWARDED_BYTE_BOUND$'):
            until = time.monotonic() + 1
            while True:
                self.assertLess(time.monotonic(), until)
                fixture.forwarder.step(0.001)
        row = fixture.forwarder.result()
        self.assertEqual(row['totals']['read_bytes'], 16)
        self.assertLessEqual(row['peak_pending_userspace_bytes'], 16)
        self.assertEqual(row['totals']['read_bytes'], row['totals']['forwarded_bytes'] + row['totals']['discarded_bytes'])

    def test_operator_stop_closes_listeners_and_drains_existing_stream(self):
        fixture = self.harness()
        def stop(fixture):
            fixture.forwarder.request_stop()
            self.assertFalse(fixture.forwarder.listeners)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as new:
                new.settimeout(0.2)
                self.assertNotEqual(new.connect_ex(fixture.route.listen), 0)
        fixture.exchange(b'public existing request', b'public final response', on_ready=stop)
        self.assertEqual(fixture.finish()['status'], 'STOPPED')

    def test_drain_and_work_deadlines_never_renew(self):
        ticks = [time.monotonic()]
        fixture = self.harness(clock=lambda: ticks[0], work=5, drain=1)
        fixture.client()
        fixture.pump(lambda: bool(fixture.accepted))
        fixture.forwarder.request_stop()
        original = fixture.forwarder.stop_until
        ticks[0] += 0.5
        fixture.forwarder.request_stop()
        self.assertEqual(fixture.forwarder.stop_until, original)
        ticks[0] += 0.6
        with self.assertRaisesRegex(F.ForwarderFailure, '^DRAIN_DEADLINE$'):
            fixture.forwarder.step(0)
        self.assertEqual(fixture.forwarder.result()['status'], 'FAIL')
        other = self.harness(clock=lambda: ticks[0], work=1)
        ticks[0] += 1
        with self.assertRaisesRegex(F.ForwarderFailure, '^WORK_DEADLINE$'):
            other.forwarder.step(0)

    def test_abrupt_close_cannot_claim_graceful_completion(self):
        fixture = self.harness()
        fixture.client()
        fixture.pump(lambda: bool(fixture.accepted))
        owned = [*fixture.forwarder.listeners.values(),
                 *(end.sock for pair in fixture.forwarder.live.values() for end in pair.ends)]
        fixture.forwarder.request_stop()
        fixture.forwarder.close()
        fixture.forwarder.close()
        row = fixture.forwarder.result()
        self.assertEqual(row['status'], 'FAIL')
        self.assertEqual(row['error'], 'ACTIVE_PAIRS_CLOSED')
        self.assertTrue(all(stream.fileno() == -1 for stream in owned))
        self.assertGreaterEqual(fixture.server.fileno(), 0)

    def test_result_allowlist_never_contains_payload_or_destinations(self):
        fixture = self.harness()
        marker = b'PUBLIC_PAYLOAD_CANARY_ONLY'
        fixture.exchange(marker, marker[::-1])
        raw = F.encoded(fixture.finish())
        self.assertNotIn(marker, raw)
        self.assertNotIn(marker[::-1], raw)
        self.assertNotIn(b'127.0.0.1', raw)
        self.assertLess(len(raw), F.MAX_OUTPUT)
        self.assertIsNone(json.loads(raw)['kernel_interface_bytes'])


class TerminalSerialization(unittest.TestCase):
    """Direct public component checks; no namespace or resource service needed."""
    def test_failed_transport_keeps_validated_binding_and_actual_counters(self):
        ticks = [1.0]
        route = F.Route(0, 'egress', 'api', 'v000', ('127.0.0.1', 22000),
                        ('127.0.0.1', 22001), '127.0.0.1', ('127.0.0.1',))
        pump = F.Forwarder([route], plan_inputs()[2], 2.0, clock=lambda: ticks[0])
        ticks[0] = 2.0
        with self.assertRaisesRegex(F.ForwarderFailure, '^WORK_DEADLINE$'):
            pump.step(0)
        binding = {'input_sha256': 'ab' * 32, 'participant': 'client',
                   'context': plan_inputs()[0], 'namespace': {'net': 1, 'user': 2}}
        raw = F.terminal_output(pump.result(), binding, None, None, 0)
        value = json.loads(raw)
        self.assertEqual(value['status'], 'FAIL')
        self.assertEqual(value['error'], 'WORK_DEADLINE')
        for key, expected in binding.items():
            self.assertEqual(value[key], expected)
        self.assertEqual(value['totals'], pump.totals)
        self.assertTrue(value['all_owned_sockets_closed'])
        self.assertIsNone(value['swap_after'])
        self.assertLessEqual(len(raw), F.MAX_OUTPUT)

    def test_unvalidated_startup_has_no_asserted_binding(self):
        value = json.loads(F.terminal_output({'schema': 'cec-fixed-tcp-forwarder-result-v1',
                                             'status': 'FAIL', 'error': 'COMMAND_ARGUMENTS'},
                                            None, None, None, 0))
        self.assertNotIn('context', value)
        self.assertNotIn('input_sha256', value)
        self.assertEqual(value['error'], 'COMMAND_ARGUMENTS')


if __name__ == '__main__':
    unittest.main(verbosity=2)
