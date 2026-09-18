#!/usr/bin/env python3
"""Public transport components: real owned pipes, HTTP/ABCI bytes and files.

These tests use the host loopback namespace with the isolation preflight
explicitly replaced by a public fixture. They do not qualify native topology,
payments or A5. PID/parent/cgroup ownership, pidfds, typed namespace descriptors,
the actual bounded parsers, pipe frames and exclusive response files are real.
Every invocation must use the external RAM-only wrapper.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from unittest.mock import Mock, patch
import importlib.util

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


R = module('client_runtime_fixtures', ROOT / 'crates/cec-lab/tests/ironwood_namespace_runtime.py')
T = module('client_transport_tested', ROOT / 'scripts/cec-bench-client-transport.py')
S = R.S
TOKEN = '0123456789abcdef' * 4  # Explicitly public synthetic token.


def role_record(role):
    owner = S.process(os.getpid())
    return {'role': role, 'namespace': S.namespaces(),
            'owner': {'pid': owner['pid'], 'start_ticks': owner['start_ticks']}}


def public_holder(directory):
    # Test-only entry. No capability, namespace, native CEC or production-policy
    # claim follows from replacing this specific isolation preflight.
    S.DIRECTORY = Path(directory)
    fixture = S.parsed(S.read(S.DIRECTORY / 'PUBLIC-TRANSPORT-FIXTURE.json'))
    S.PLAN = fixture['plan']
    S.CONTRACT = S.RuntimeContract('concurrent', extra_sources=fixture['sources'])
    B = module('public_holder_storage', S.DIRECTORY / 'source/cec-bench-storage.py')
    S.MODULES = {'cec-net-exec.py': R.E, 'cec-net-routing.py': R.F.R, 'cec-bench-storage.py': B}
    S.isolated = S.namespaces
    S.new_file(S.DIRECTORY / 'namespace-client.json', S.encoded(role_record('client')))
    handler = T.Server(S, B)
    line = S.Line(sys.stdin.fileno(), sys.stdout.fileno())
    line.send({'status': 'PUBLIC_HOLDER_READY'})
    for _ in range(16):
        message = line.receive(S.remaining(10))
        if message == {'op': 'stop'}:
            line.send({'status': 'STOPPED'})
            return 0
        line.send(handler.handle(message))
    raise AssertionError('PUBLIC_HOLDER_CALL_BOUND')


class Transport(unittest.TestCase):
    def setUp(self):
        self.fixture = R.RetainedRuntime()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.directory = self.fixture.directory
        source = self.directory / 'source'
        source.mkdir(mode=0o700)
        raw = (ROOT / 'scripts/cec-bench-storage.py').read_bytes()
        S.new_file(source / 'cec-bench-storage.py', raw)
        self.storage = module('public_client_frozen_storage', source / 'cec-bench-storage.py')
        extras = {name: 'ab' * 32 for name in S.RuntimeContract.CONCURRENT_SOURCES}
        extras['cec-bench-storage.py'] = S.sha(raw)
        S.CONTRACT = S.RuntimeContract('concurrent', extra_sources=extras)
        S.MODULES.update({'cec-bench-storage.py': self.storage, 'cec-net-routing.py': R.F.R})
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(3)
        self.addCleanup(self.listener.close)
        self.address = f'127.0.0.1:{self.listener.getsockname()[1]}'
        S.PLAN['routes'] = {'roster': [{'api': self.address, 'abci': self.address}]}
        p = patch.object(S, 'isolated', side_effect=S.namespaces)
        p.start(); self.addCleanup(p.stop)
        S.new_file(self.directory / 'namespace-bridge.json', S.encoded(role_record('bridge')))

    def server(self):
        S.new_file(self.directory / 'namespace-client.json', S.encoded(role_record('client')))
        return T.Server(S, self.storage)

    def message(self, *, info=False, operation='get_health', token=None):
        return {'op': 'client_request', 'sequence': 0, 'address': self.address,
            'body': {'operation': 'abci_info' if info else operation}, 'token': token,
            'deadline_ns': S.now_ns() + 10 * 10**9, 'info': info}

    @contextlib.contextmanager
    def holder(self):
        S.new_file(self.directory / 'PUBLIC-TRANSPORT-FIXTURE.json', S.encoded({
            'scope': 'public host-loopback fixture; no native namespace claim',
            'plan': S.PLAN, 'sources': dict(S.CONTRACT.extra_sources)}))
        item = S.retain('holder-client', ['/usr/bin/python3', '-I', '-B', str(Path(__file__).resolve()),
            '--public-holder', str(self.directory)], interactive=True)
        fds = []
        try:
            self.assertEqual(item['line'].receive(3), {'status': 'PUBLIC_HOLDER_READY'})
            item['namespace'] = S.namespaces(item['child'].pid)
            for name in ('net', 'user'):
                fds.append(os.open(f'/proc/{item["child"].pid}/ns/{name}', os.O_RDONLY | os.O_CLOEXEC))
            client = T.Client(S, item, *fds)
            yield client, item
            if not client.failed:
                item['line'].send({'op': 'stop'})
                self.assertEqual(item['line'].receive(3), {'status': 'STOPPED'})
                self.assertEqual(S.reap(item, time.monotonic() + 3), 0)
        finally:
            S.begin_cleanup()
            rows = S.close_all()
            for fd in fds:
                os.close(fd)
            self.assertTrue(all(row['reaped'] and row['identity_absent'] and 'cleanup_error' not in row for row in rows))

    @contextlib.contextmanager
    def response(self, value=None, *, raw=None, info=False, delay=0):
        if raw is None:
            body = S.encoded({'ok': True, 'code': None, 'data': value}, T.MAX_RESPONSE)
            raw = b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body
        received, errors = [], []
        def serve():
            try:
                with self.listener.accept()[0] as peer:
                    peer.settimeout(3)
                    data = bytearray()
                    while (len(data) < 3 if info else b'\r\n\r\n' not in data):
                        block = peer.recv(4096)
                        if not block:
                            break
                        data.extend(block)
                        if len(data) > 65536:
                            raise AssertionError('PUBLIC_REQUEST_BOUND')
                    received.append(bytes(data))
                    if delay:
                        time.sleep(delay)
                    peer.sendall(raw)
            except OSError as error:
                errors.append(type(error).__name__)
        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield received
        finally:
            thread.join(4)
            self.assertFalse(thread.is_alive(), 'PUBLIC_HTTP_THREAD_NOT_JOINED')
            self.assertEqual(errors, [])

    def test_owned_pipe_and_real_http_preserve_token_policy_and_sequential_results(self):
        with self.holder() as (client, item):
            with self.response({'ready': False}) as requests:
                self.assertEqual(client.request(self.address, {'operation': 'get_health'}), {'ready': False})
            self.assertNotIn(b'Authorization:', requests[0])
            with self.response({'public_counter': 23}) as requests:
                self.assertEqual(client.sample_request(self.address, 'get_metrics', token=TOKEN,
                    deadline_ns=S.now_ns() + 3 * 10**9), ({'public_counter': 23}, None))
            self.assertIn(('Authorization: Bearer ' + TOKEN).encode(), requests[0])
            self.assertEqual(client.sequence, 2)
            for path in self.directory.glob('client-response-*.json'):
                self.assertEqual(path.stat().st_mode & 0o777, 0o400)
                self.assertNotIn(TOKEN.encode(), path.read_bytes())
            self.assertNotIn(TOKEN, json.dumps(item['record']))

    def test_real_abci_info_preserves_canonical_parser_and_original_frame(self):
        with self.holder() as (client, _), self.response(raw=R.F.PUBLIC_INFO_FRAME, info=True) as requests:
            self.assertEqual(client.info(self.address, S.now_ns() + 3 * 10**9),
                             {'height': 0, 'state_hash_hex': 'aa' * 32})
            self.assertEqual(requests[0], S.INFO_REQUEST)

    def test_checkpoint_above_control_and_default_file_limits_uses_private_spool(self):
        value = {'public_fixture': 'x' * (S.RESULT_LIMIT + 256)}
        with self.holder() as (client, _), self.response(value):
            self.assertEqual(client.request(self.address, {'operation': 'get_checkpoint', 'height': 4096}, timeout=10), value)
            path = T.response_path(S, 0)
            self.assertGreater(path.stat().st_size, S.RESULT_LIMIT)
            self.assertLess(path.stat().st_size, T.MAX_RESPONSE)

    def test_actual_info_timeout_preserves_pipe_for_subsequent_canonical_response(self):
        with self.holder() as (client, _):
            with self.response(raw=b'', info=True, delay=.4):
                with self.assertRaisesRegex(S.Failure, '^INFO_REQUEST_DEADLINE$'):
                    client.info(self.address, S.now_ns() + 300_000_000)
            self.assertFalse(client.failed)
            with self.response(raw=R.F.PUBLIC_INFO_FRAME, info=True):
                self.assertEqual(client.info(self.address, S.now_ns() + 3 * 10**9)['height'], 0)
            self.assertEqual(client.sequence, 2)

    def test_expected_busy_is_data_and_does_not_poison_next_exchange(self):
        raw = b'{"ok":false,"code":"BUSY","data":null}'
        http = b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(raw)).encode() + b'\r\n\r\n' + raw
        with self.holder() as (client, _):
            with self.response(raw=http):
                self.assertEqual(client.sample_request(self.address, 'get_health', deadline_ns=S.now_ns() + 3 * 10**9),
                                 (None, 'API_BUSY'))
            with self.response({'ready': True}):
                self.assertEqual(client.request(self.address, {'operation': 'get_health'}), {'ready': True})
            self.assertFalse(client.failed)

    def test_wrong_destination_before_pipe_send_permanently_poisoned(self):
        with self.holder() as (client, item), patch.object(item['line'], 'send', wraps=item['line'].send) as send:
            with self.assertRaisesRegex(T.TransportFailure, '^CLIENT_FIXED_DESTINATION$'):
                client.request('127.0.0.1:1', {'operation': 'get_health'})
            self.assertTrue(client.failed)
            with self.assertRaisesRegex(T.TransportFailure, '^CLIENT_OWNER_OR_FAILED$'):
                client.request(self.address, {'operation': 'get_health'})
            send.assert_not_called()

    def test_corrupt_response_digest_refuses_data_and_poisons_client(self):
        with self.holder() as (client, item):
            original = item['line'].receive
            def altered(*args):
                value = original(*args)
                value['sha256'] = '00' * 32
                return value
            with patch.object(item['line'], 'receive', side_effect=altered), self.response({'ready': True}):
                with self.assertRaisesRegex(T.TransportFailure, '^CLIENT_RESPONSE_PIN$'):
                    client.request(self.address, {'operation': 'get_health'})
            self.assertTrue(client.failed)
            self.assertTrue(T.response_path(S, 0).is_file())

    def test_same_pid_record_without_retained_handle_does_not_authorize_client(self):
        with self.holder() as (client, item):
            replacement = dict(item)
            with self.assertRaisesRegex(T.TransportFailure, '^CLIENT_RETAINED_HOLDER_REQUIRED$'):
                T.Client(S, replacement, client.net_fd, client.user_fd)

    def test_foreign_thread_cannot_use_retained_pipe(self):
        with self.holder() as (client, _):
            errors = []
            def other():
                try:
                    client.request(self.address, {'operation': 'get_health'})
                except T.TransportFailure as error:
                    errors.append(str(error))
            thread = threading.Thread(target=other)
            thread.start(); thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, ['CLIENT_OWNER_OR_FAILED'])
            self.assertTrue(client.failed)

    def test_expired_deadline_refuses_before_any_control_send(self):
        with self.holder() as (client, item), patch.object(item['line'], 'send') as send:
            with self.assertRaisesRegex(S.Failure, '^ABSOLUTE_WORK_DEADLINE$'):
                client.exchange(self.address, {'operation': 'get_health'}, deadline_ns=1)
            send.assert_not_called()
            self.assertTrue(client.failed)

    def test_server_rejects_unfrozen_source_before_request(self):
        self.storage.__file__ = str(ROOT / 'scripts/cec-bench-storage.py')
        with self.assertRaisesRegex(T.TransportFailure, '^CLIENT_SOURCE_CHANGED$'):
            T.Server(S, self.storage)

    def test_server_rejects_flags_tokens_operations_and_noncanonical_sequence_before_network(self):
        server = self.server()
        cases = []
        for change in ({'sequence': True}, {'sequence': 1}, {'info': 1}, {'op': 'arbitrary'},
                       {'token': TOKEN}, {'address': 'localhost:1'}, {'unexpected': 1}):
            cases.append({**self.message(), **change})
        cases += [{**self.message(), 'body': body} for body in (
            {'operation': 'get_metrics'}, {'operation': 'submit'},
            {'operation': 'get_checkpoint', 'height': 0}, {'operation': 'get_checkpoint', 'height': 4097})]
        with patch.object(self.storage, 'request') as query, patch.object(S, 'request') as public:
            for message in cases:
                with self.subTest(message=message), self.assertRaises((S.Failure, T.TransportFailure)):
                    server.handle(message)
            query.assert_not_called(); public.assert_not_called()
        self.assertEqual(server.sequence, 0)
        self.assertEqual(list(self.directory.glob('client-response-*.json')), [])

    def test_server_info_transient_is_recoverable_but_malformed_frame_is_fatal(self):
        server = self.server()
        with patch.object(S, 'request_info', side_effect=S.Failure('INFO_CONNECTION_REFUSED')):
            reply = server.handle(self.message(info=True))
        self.assertEqual(reply['sequence'], 0)
        self.assertEqual(S.parsed(S.read(T.response_path(S, 0))), {'value': None, 'reason': 'INFO_CONNECTION_REFUSED'})
        message = {**self.message(info=True), 'sequence': 1}
        with patch.object(S, 'request_info', side_effect=S.Failure('INFO_FRAME_EOF')):
            with self.assertRaisesRegex(S.Failure, '^INFO_FRAME_EOF$'):
                server.handle(message)
        self.assertFalse(T.response_path(S, 1).exists())

    def test_server_counter_budget_and_exclusive_file_cannot_be_overridden(self):
        server = self.server()
        server.retained = T.MAX_RETAINED
        with patch.object(self.storage, 'request', return_value=({'ready': True}, None)):
            with self.assertRaisesRegex(T.TransportFailure, '^CLIENT_RETAINED_BYTE_BOUND$'):
                server.handle(self.message())
            server.retained = 0
            S.new_file(T.response_path(S, 0), b'PUBLIC_RETAINED_ORIGINAL')
            with self.assertRaises(FileExistsError):
                server.handle(self.message())
        self.assertEqual(T.response_path(S, 0).read_bytes(), b'PUBLIC_RETAINED_ORIGINAL')
        self.assertEqual(server.sequence, 0)

    def test_injected_info_reason_cannot_be_accepted_as_storage_unavailability(self):
        server = self.server()
        with patch.object(self.storage, 'request', return_value=(None, 'INFO_CONNECTION_REFUSED')):
            with self.assertRaisesRegex(T.TransportFailure, '^CLIENT_RESPONSE_SHAPE$'):
                server.handle(self.message())
        self.assertFalse(T.response_path(S, 0).exists())


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--public-holder':
        sys.exit(public_holder(sys.argv[2]))
    unittest.main(verbosity=2)
