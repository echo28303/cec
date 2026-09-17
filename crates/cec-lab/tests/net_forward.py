"""Synthetic forwarding boundary tests; no listeners, namespaces or native traffic.

Socket/selector fixtures exercise the real pump's ordering and counters. The
identity refusal test uses current namespace descriptors but cannot bind a
socket. These tests are not packet, kernel accounting or native evidence.
"""
import collections
import copy
import errno
import importlib.util
import json
import os
from pathlib import Path
import selectors
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('cec_net_forward', ROOT / 'scripts/cec-net-forward.py')
forward = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(forward)


def inputs():
    context = {'run_id': 'a' * 32, 'manifest_sha256': 'b' * 64,
               'generated_public_sha256': 'c' * 64, 'config_sha256': 'd' * 64,
               'engine_genesis_sha256': 'e' * 64, 'mode': 'cec'}
    roster = [{'operator_id': f'v{i:03}', 'engine_node_id': f'{i + 1:040x}',
               'cec_peer_id': '12D3KooW' + 'A' * 30 + str(i + 1),
               **{service: f'127.0.0.1:{22000 + i * 5 + j}'
                  for j, service in enumerate(forward.routing.SERVICES)}} for i in range(4)]
    limits = {'live_pairs_per_forwarder': 4, 'pending_bytes_per_direction': 1024,
              'accept_attempts_per_forwarder': 100, 'forwarded_bytes_per_forwarder': 4096}
    return context, roster, limits


def identity(context):
    net = os.open('/proc/self/ns/net', os.O_RDONLY)
    user = os.open('/proc/self/ns/user', os.O_RDONLY)
    try:
        ns = {'net': os.fstat(net).st_ino, 'user': os.fstat(user).st_ino}
        parent = forward.execution.process_identity(os.getppid())
        record = {'context': context, 'role': 'v000', 'namespace': ns,
                  'outer_namespace': copy.deepcopy(ns),
                  'parent': {k: parent[k] for k in ('pid', 'start_ticks')},
                  'cgroup': '/fixture/cec-ram-forward-component.service'}
        return forward.RetainedIdentity(record, net_fd=net, user_fd=user,
                                       outer_net_fd=net, outer_user_fd=user)
    finally:
        os.close(net)
        os.close(user)


class Stream:
    def __init__(self, *, connect=0, chunks=(), sends=()):
        self.connect_result, self.error = connect, 0
        self.chunks, self.sends, self.clients = map(collections.deque, (chunks, sends, ()))
        self.bound = self.destination = self.blocking = None
        self.closed, self.close_calls = False, 0
        self.sent, self.shutdowns, self.read_sizes, self.send_sizes = bytearray(), [], [], []
        self.bind_error = self.shutdown_error = self.close_error = False

    def setblocking(self, value):
        self.blocking = value

    def bind(self, address):
        self.bound = address
        if self.bind_error:
            raise OSError('synthetic bind failure, never a socket')

    def listen(self, _backlog):
        pass

    def accept(self):
        if not self.clients:
            raise BlockingIOError()
        return self.clients.popleft(), ('127.0.0.1', 12345)

    def connect_ex(self, destination):
        self.destination = destination
        return self.connect_result

    def getsockopt(self, _level, _option):
        return self.error

    def recv(self, maximum):
        self.read_sizes.append(maximum)
        if not self.chunks:
            raise BlockingIOError()
        value = self.chunks.popleft()
        if isinstance(value, BaseException):
            raise value
        if len(value) > maximum:
            self.chunks.appendleft(value[maximum:])
        return value[:maximum]

    def send(self, value):
        self.send_sizes.append(len(value))
        count = self.sends.popleft() if self.sends else len(value)
        if isinstance(count, BaseException):
            raise count
        count = min(count, len(value))
        self.sent.extend(value[:count])
        return count

    def shutdown(self, direction):
        if self.shutdown_error:
            raise OSError('synthetic shutdown')
        self.shutdowns.append(direction)

    def close(self):
        self.closed = True
        self.close_calls += 1
        if self.close_error:
            raise OSError('synthetic close')


class Selector:
    def __init__(self):
        self.keys, self.ready, self.waits, self.closed = {}, [], [], False
        self.after_select = lambda: None

    def register(self, stream, events, data):
        self.keys[stream] = types.SimpleNamespace(fileobj=stream, events=events, data=data)

    def get_key(self, stream):
        return self.keys[stream]

    def modify(self, stream, events, data):
        self.register(stream, events, data)

    def unregister(self, stream):
        return self.keys.pop(stream)

    def select(self, timeout):
        self.waits.append(timeout)
        result = [(self.keys[stream], mask) for stream, mask in self.ready]
        self.ready.clear()
        self.after_select()
        return result

    def close(self):
        self.closed = True


class Boundaries(unittest.TestCase):
    def fixture(self, *, limits=None, open_now=True, bind_failure=False):
        context, roster, values = inputs()
        values.update(limits or {})
        plan = forward.routing.build_route_plan(context, roster, values)
        held = identity(context)
        self.addCleanup(held.close)
        verify = mock.patch.object(held, 'verify')
        verify.start()
        self.addCleanup(verify.stop)
        pump = forward.Forwarder(plan, context, roster, 'v000', held,
                                 max_seconds=10, connect_timeout=1)
        self.addCleanup(pump.close)
        self.now = 100.0
        clock = mock.patch.object(forward.time, 'monotonic', side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        selector = Selector()
        selected = mock.patch.object(forward.selectors, 'DefaultSelector', return_value=selector)
        selected.start()
        self.addCleanup(selected.stop)
        allocated = []
        def factory(*_args):
            stream = Stream()
            if bind_failure and len(allocated) == 1:
                stream.bind_error = True
            allocated.append(stream)
            return stream
        creation = mock.patch.object(forward.socket, 'socket', side_effect=factory)
        create = creation.start()
        self.addCleanup(creation.stop)
        if open_now:
            pump.open()
        return pump, selector, allocated, create

    def pair(self, pump, allocated, *, route=0, connect=0, chunks=(), sends=()):
        client = Stream(chunks=chunks)
        listener = next(s for s, index in pump.listeners.items() if index == route)
        listener.clients.append(client)
        target = Stream(connect=connect, sends=sends)
        with mock.patch.object(forward.socket, 'socket', return_value=target):
            pump._accept(listener, route)
        allocated.extend((client, target))
        pair = next((p for p in pump.pairs.values() if p.sockets[0] is client), None)
        return pair, client, target

    def conservation(self, pump):
        for row in pump.snapshot()['routes']:
            counters = row['counters']
            self.assertEqual(counters['accepted'], counters['pairs_started'] + counters['accepted_without_pair'])
            self.assertEqual(counters['pairs_started'], row['live_pairs'] + counters['pairs_completed'] + counters['pairs_aborted'])
            for suffix in ('target', 'client'):
                self.assertEqual(counters['read_to_' + suffix], counters['written_to_' + suffix]
                                 + counters['discarded_to_' + suffix] + row['pending_to_' + suffix])

    def test_actual_host_namespace_refuses_before_socket_constructor(self):
        context, roster, limits = inputs()
        held = identity(context)
        pump = forward.Forwarder(forward.routing.build_route_plan(context, roster, limits),
                                 context, roster, 'v000', held, max_seconds=10, connect_timeout=1)
        with mock.patch.object(forward.socket, 'socket') as create:
            with self.assertRaisesRegex(forward.ForwardFailure, '^FORWARD_ISOLATION_REQUIRED$'):
                pump.open()
        create.assert_not_called()
        self.assertTrue(held.closed)

    def test_wrong_context_and_wildcard_plan_refuse_before_allocation(self):
        context, roster, limits = inputs()
        original = forward.routing.build_route_plan(context, roster, limits)
        for kind in ('context', 'wildcard', 'target', 'missing'):
            plan = copy.deepcopy(original)
            if kind == 'context':
                plan['context']['manifest_sha256'] = 'f' * 64
            elif kind == 'wildcard':
                plan['routes'][0]['listen'] = '0.0.0.0:22000'
            elif kind == 'target':
                plan['routes'][0]['target'] = 'example.invalid:22000'
            else:
                plan['routes'].pop()
            held = identity(context)
            try:
                with mock.patch.object(forward.socket, 'socket') as create, self.assertRaises(forward.ForwardFailure):
                    forward.Forwarder(plan, context, roster, 'v000', held, max_seconds=10, connect_timeout=1)
                create.assert_not_called()
            finally:
                held.close()

    def test_duplicate_failure_closes_only_new_fd(self):
        net = os.open('/proc/self/ns/net', os.O_RDONLY)
        owned = os.dup(net)
        try:
            with mock.patch.object(forward.os, 'dup', side_effect=[owned, OSError('synthetic')]), self.assertRaises(OSError):
                forward.RetainedIdentity({}, net_fd=net, user_fd=net, outer_net_fd=net, outer_user_fd=net)
            with self.assertRaises(OSError):
                os.fstat(owned)
            os.fstat(net)
        finally:
            os.close(net)

    def test_exact_routes_bind_once_and_never_wildcard(self):
        pump, _, streams, create = self.fixture()
        self.assertEqual(len(streams), 14)
        self.assertEqual([f'{s.bound[0]}:{s.bound[1]}' for s in streams], [r['listen'] for r in pump.routes])
        self.assertTrue(all(s.blocking is False for s in streams))
        with self.assertRaisesRegex(forward.ForwardFailure, '^FORWARD_OPEN_ONCE$'):
            pump.open()
        self.assertEqual(create.call_count, 14)

    def test_second_bind_failure_closes_all_new_resources(self):
        pump, selector, streams, _ = self.fixture(open_now=False, bind_failure=True)
        with self.assertRaisesRegex(forward.ForwardFailure, '^FORWARD_LISTENER_SETUP_REFUSED$'):
            pump.open()
        self.assertEqual(len(streams), 2)
        self.assertTrue(all(s.closed for s in streams))
        self.assertTrue(selector.closed and pump.identity.closed)
        self.assertEqual(pump.snapshot()['status'], 'FAILED')

    def test_bidirectional_partial_writes_preserve_exact_bytes(self):
        pump, _, streams, _ = self.fixture()
        pair, client, target = self.pair(pump, streams, chunks=[b'public-request'], sends=[3, BlockingIOError(), 99])
        target.chunks.append(b'public-response')
        pump._read(pair, 0)
        pump._read(pair, 1)
        pump._write(pair, 1)
        pump._write(pair, 1)
        self.assertEqual(bytes(target.sent), b'pub')
        pump._write(pair, 1)
        pump._write(pair, 0)
        self.assertEqual(bytes(target.sent), b'public-request')
        self.assertEqual(bytes(client.sent), b'public-response')
        self.conservation(pump)

    def test_backpressure_removes_read_interest_and_resumes_after_send(self):
        pump, selector, streams, _ = self.fixture()
        pair, client, _ = self.pair(pump, streams, chunks=[b'x' * 2048], sends=[4])
        pump._read(pair, 0)
        pump._interest(pair)
        self.assertEqual(len(pair.pending[0]), 1024)
        self.assertNotIn(client, selector.keys)
        pump._read(pair, 0)
        self.assertEqual(client.read_sizes, [1024])
        pump._write(pair, 1)
        pump._interest(pair)
        self.assertTrue(selector.keys[client].events & selectors.EVENT_READ)
        pump._read(pair, 0)
        self.assertEqual(client.read_sizes, [1024, 4])
        self.assertEqual(len(pair.pending[0]), 1024)
        self.conservation(pump)

    def test_eof_drains_before_half_close_and_allows_reverse_reply(self):
        pump, _, streams, _ = self.fixture()
        pair, client, target = self.pair(pump, streams, chunks=[b'abc', b''])
        pump._read(pair, 0)
        pump._read(pair, 0)
        pump._half_close(pair)
        self.assertEqual(target.shutdowns, [])
        pump._write(pair, 1)
        pump._half_close(pair)
        self.assertEqual(target.shutdowns, [forward.socket.SHUT_WR])
        self.assertFalse(pair.closed)
        target.chunks.extend([b'xyz', b''])
        pump._read(pair, 1)
        pump._read(pair, 1)
        pump._half_close(pair)
        self.assertEqual(client.shutdowns, [])
        pump._write(pair, 0)
        pump._half_close(pair)
        self.assertEqual(client.shutdowns, [forward.socket.SHUT_WR])
        self.assertTrue(pair.closed)
        self.assertEqual(pump.rows[0]['counters']['pairs_completed'], 1)
        self.conservation(pump)

    def test_eof_while_connecting_does_not_shutdown_unconnected_stream(self):
        pump, _, streams, _ = self.fixture()
        pair, _, target = self.pair(pump, streams, connect=errno.EINPROGRESS, chunks=[b''])
        pump._read(pair, 0)
        pump._half_close(pair)
        self.assertEqual(target.shutdowns, [])
        pair.connecting = False
        pump._half_close(pair)
        self.assertEqual(target.shutdowns, [forward.socket.SHUT_WR])

    def test_whole_worker_byte_cap_clamps_across_routes_and_directions(self):
        pump, _, streams, _ = self.fixture(limits={'forwarded_bytes_per_forwarder': 5})
        first, _, one = self.pair(pump, streams, chunks=[b'abc'])
        second, two, target = self.pair(pump, streams, route=1)
        target.chunks.append(b'defg')
        pump._read(first, 0)
        pump._read(second, 1)
        pump._write(first, 1)
        pump._write(second, 0)
        self.assertEqual(one.send_sizes, [3])
        self.assertEqual(two.send_sizes, [2])
        self.assertEqual(pump.written, 5)
        self.assertEqual(pump.stop_reason, 'FORWARDED_BYTE_LIMIT')
        pump.close()
        self.assertEqual(pump.snapshot()['status'], 'LIMIT_REACHED')
        self.assertEqual(pump.rows[1]['counters']['discarded_to_client'], 2)
        self.conservation(pump)

    def test_pair_cap_refuses_before_target_socket_and_closes_accepted(self):
        pump, _, streams, _ = self.fixture(limits={'live_pairs_per_forwarder': 1})
        self.pair(pump, streams)
        listener = next(iter(pump.listeners))
        extra = Stream()
        listener.clients.append(extra)
        with mock.patch.object(forward.socket, 'socket') as create:
            pump._accept(listener, 0)
        create.assert_not_called()
        self.assertTrue(extra.closed)
        self.assertEqual(len(pump.pairs), 1)
        self.assertEqual(pump.stop_reason, 'PAIR_LIMIT')
        self.conservation(pump)

    def test_accept_would_block_counts_toward_finite_attempts(self):
        pump, _, _, _ = self.fixture(limits={'accept_attempts_per_forwarder': 1})
        listener = next(iter(pump.listeners))
        pump._accept(listener, 0)
        self.assertEqual(pump.accept_attempts, 1)
        self.assertEqual(pump.stop_reason, 'ACCEPT_ATTEMPT_LIMIT')
        pump._accept(listener, 0)
        self.assertEqual(pump.accept_attempts, 1)

    def test_immediate_connect_refusal_is_counted_without_retry(self):
        pump, _, streams, _ = self.fixture()
        pair, client, target = self.pair(pump, streams, connect=errno.ECONNREFUSED)
        self.assertIsNone(pair)
        self.assertTrue(client.closed and target.closed)
        self.assertEqual(pump.rows[0]['refusals']['CONNECT_ERROR'], 1)
        self.assertEqual(pump.rows[0]['counters']['pairs_started'], 1)
        self.conservation(pump)

    def test_connect_timeout_and_late_ready_cannot_become_connected(self):
        pump, selector, streams, _ = self.fixture()
        pair, _, target = self.pair(pump, streams, connect=errno.EINPROGRESS)
        selector.ready.append((target, selectors.EVENT_WRITE))
        selector.after_select = lambda: setattr(self, 'now', pair.connect_deadline)
        pump.step()
        self.assertEqual(pump.rows[0]['refusals']['CONNECT_TIMEOUT'], 1)
        self.assertEqual(pump.rows[0]['counters']['pairs_connected'], 0)
        self.assertTrue(pair.closed)
        self.conservation(pump)

    def test_select_wait_uses_original_connect_deadline(self):
        pump, selector, streams, _ = self.fixture()
        pair, _, _ = self.pair(pump, streams, connect=errno.EINPROGRESS)
        self.now = pair.connect_deadline - 0.01
        pump.step()
        self.assertLessEqual(selector.waits[-1], 0.010001)
        self.now = pair.connect_deadline
        pump.step()
        self.assertTrue(pair.closed)

    def test_runtime_deadline_prevents_ready_io_and_closes_everything(self):
        pump, selector, streams, _ = self.fixture()
        pair, client, _ = self.pair(pump, streams, chunks=[b'never-read'])
        selector.ready.append((client, selectors.EVENT_READ))
        selector.after_select = lambda: setattr(self, 'now', pump.deadline)
        self.assertFalse(pump.step())
        self.assertEqual(client.read_sizes, [])
        self.assertTrue(all(s.closed for s in streams))
        self.assertEqual(pump.snapshot()['status'], 'LIMIT_REACHED')

    def test_changed_identity_during_loop_closes_all_without_io(self):
        pump, selector, streams, _ = self.fixture()
        self.pair(pump, streams, chunks=[b'never-read'])
        pump.identity.verify.side_effect = forward.ForwardFailure('FORWARD_NAMESPACE_CHANGED')
        with self.assertRaisesRegex(forward.ForwardFailure, '^FORWARD_NAMESPACE_CHANGED$'):
            pump.step()
        self.assertTrue(all(s.closed for s in streams))
        self.assertTrue(selector.closed)
        self.assertEqual(pump.snapshot()['status'], 'FAILED')

    def test_write_error_releases_view_before_discarding_pending(self):
        pump, _, streams, _ = self.fixture()
        pair, _, _ = self.pair(pump, streams, chunks=[b'public-bytes'], sends=[OSError('synthetic')])
        pump._read(pair, 0)
        pump._write(pair, 1)
        self.assertTrue(pair.closed)
        self.assertEqual(pump.rows[0]['refusals']['WRITE_ERROR'], 1)
        self.assertEqual(pump.rows[0]['counters']['discarded_to_target'], 12)
        self.conservation(pump)

    def test_read_and_half_close_errors_are_distinct_refusals(self):
        pump, _, streams, _ = self.fixture()
        pair, _, _ = self.pair(pump, streams, chunks=[OSError('synthetic')])
        pump._read(pair, 0)
        self.assertEqual(pump.rows[0]['refusals']['READ_ERROR'], 1)
        pair, _, target = self.pair(pump, streams, chunks=[b''])
        target.shutdown_error = True
        pump._read(pair, 0)
        pump._half_close(pair)
        self.assertEqual(pump.rows[0]['refusals']['HALF_CLOSE_ERROR'], 1)
        self.conservation(pump)

    def test_caller_stop_is_explicit_idempotent_and_payload_is_never_reported(self):
        pump, _, streams, _ = self.fixture()
        pair, _, _ = self.pair(pump, streams, chunks=[b'FIXTURE_PAYLOAD_NOT_FOR_REPORT'])
        pump._read(pair, 0)
        pump.close()
        counts = [s.close_calls for s in streams]
        pump.close()
        self.assertEqual([s.close_calls for s in streams], counts)
        result = pump.snapshot()
        self.assertEqual(result['status'], 'STOPPED_WITH_REFUSALS_OR_UNSENT')
        self.assertNotIn('FIXTURE_PAYLOAD_NOT_FOR_REPORT', json.dumps(result))
        self.assertIsNone(result['complete_transport'])
        self.assertEqual(result['owned_listeners_remaining'], 0)
        self.assertEqual(result['owned_pairs_remaining'], 0)
        self.conservation(pump)

    def test_run_stop_callback_and_failure_always_close(self):
        pump, selector, streams, _ = self.fixture(open_now=False)
        result = pump.run(lambda: True)
        self.assertEqual(result['status'], 'STOPPED')
        self.assertTrue(selector.closed and all(s.closed for s in streams))

    def test_close_error_does_not_abandon_other_owned_streams(self):
        pump, selector, streams, _ = self.fixture()
        streams[0].close_error = True
        pump.close()
        self.assertTrue(selector.closed and all(s.closed for s in streams))
        self.assertEqual(pump.snapshot()['status'], 'FAILED')
        self.assertEqual(pump.close_errors, 1)

    def test_nonfinite_and_boolean_operational_bounds_refuse(self):
        context, roster, limits = inputs()
        plan = forward.routing.build_route_plan(context, roster, limits)
        for value in (True, 0, float('nan'), float('inf'), 1801):
            held = identity(context)
            try:
                with self.assertRaises(forward.ForwardFailure):
                    forward.Forwarder(plan, context, roster, 'v000', held,
                                      max_seconds=value, connect_timeout=1)
            finally:
                held.close()


if __name__ == '__main__':
    unittest.main()
