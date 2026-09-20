"""Finite public telemetry fixtures and bounded loopback HTTP probes.

No real node, wallet, proof, DB or signing operation. Socket probes use only an
explicit public synthetic token and join their sole server thread before exit.
"""
import contextlib
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


S = module('cec_storage_sampler_tests', ROOT / 'scripts/cec-bench-storage.py')
F = module('cec_storage_public_fixtures', ROOT / 'crates/cec-lab/tests/storage_metrics.py')
TOKEN = '0123456789abcdef' * 4  # Explicitly public synthetic token, never a run secret.


def diagnostics(index=0, *, last=0, available=True):
    result = {'schema_version': S.DIAGNOSTIC_FIXED['schema_version'], 'available': available,
        'context': F.context(index), 'db_open_epoch_hex': 'e' * 32}
    if not available:
        return {**result, 'unavailable_reason': 'LOCK_POISONED'}
    events = [{'sequence': str(n), 'elapsed_ns': str(n * 100), 'tx_id_hex': 'd' * 64,
        'stage': 'ADMISSION', 'origin': 'PAYMENT_QUEUE', 'outcome': 'SUCCESS',
        'code': None, 'attempt': None, 'peer_index': None, 'verified_votes': None, 'quorum': None}
        for n in range(max(1, last - S.DIAGNOSTIC_CAPACITY + 1), last + 1)]
    return {**S.DIAGNOSTIC_FIXED, **result, 'capacity': S.DIAGNOSTIC_CAPACITY,
        'last_sequence': str(last), 'evicted': str(max(0, last - S.DIAGNOSTIC_CAPACITY)),
        'sequence_exhausted': False, 'lock_losses': '0', 'events': events}


@contextlib.contextmanager
def server(payload, *, delay=0, pieces=1, headers=None):
    received = []
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(1)
    port = listener.getsockname()[1]
    response = (headers if headers is not None else
        b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(payload)).encode() + b'\r\n\r\n') + payload
    def worker():
        try:
            with listener.accept()[0] as peer:
                peer.settimeout(1)
                raw = bytearray()
                while b'\r\n\r\n' not in raw and len(raw) <= 4096:
                    part = peer.recv(4096)
                    if not part:
                        break
                    raw.extend(part)
                received.append(bytes(raw))
                width = max(1, (len(response) + pieces - 1) // pieces)
                for begin in range(0, len(response), width):
                    if delay:
                        time.sleep(delay)
                    peer.sendall(response[begin:begin + width])
        except OSError:
            pass
    thread = threading.Thread(target=worker)
    thread.start()
    try:
        yield f'127.0.0.1:{port}', received
    finally:
        listener.close()
        thread.join(2)
        if thread.is_alive():
            raise AssertionError('PUBLIC_HTTP_THREAD_NOT_JOINED')


class HttpTests(unittest.TestCase):
    def query(self, address, operation='get_health', **kwargs):
        return S.request(address, operation, deadline_ns=time.monotonic_ns() + 2_000_000_000, **kwargs)

    def test_real_loopback_request_and_exact_success(self):
        with server(b'{"ok":true,"code":null,"data":{"ready":false}}') as (address, received):
            self.assertEqual(self.query(address, 'get_metrics', token=TOKEN), ({'ready': False}, None))
        self.assertIn(b'POST /v0 HTTP/1.1', received[0])
        self.assertIn(('Authorization: Bearer ' + TOKEN).encode(), received[0])

    def test_busy_storage_failure_and_unavailable_remain_distinct(self):
        for code, reason in [('BUSY', 'API_BUSY'), ('STORAGE_FAILURE', 'API_STORAGE_FAILURE'),
                ('UNAVAILABLE', 'REQUEST_UNAVAILABLE')]:
            with self.subTest(code=code), server(json.dumps({'ok': False, 'code': code, 'data': None}).encode()) as (address, _):
                self.assertEqual(self.query(address), (None, reason))

    def test_auth_failure_and_arbitrary_remote_errors_fail_closed(self):
        for code in ['LOCAL_AUTH_REQUIRED', F.CANARY]:
            with server(json.dumps({'ok': False, 'code': code, 'data': None}).encode()) as (address, _):
                with self.assertRaisesRegex(S.Invalid, '^STORAGE_HTTP_REJECTED$'):
                    self.query(address)

    def test_oversize_duplicate_nonfinite_and_extra_envelope_rejected(self):
        for raw in [b'{"ok":true,"ok":true,"code":null,"data":{}}',
                    b'{"ok":true,"code":null,"data":{"x":NaN}}',
                    b'{"ok":true,"code":null,"data":{},"unexpected":"PUBLIC_CANARY"}']:
            with server(raw) as (address, _), self.assertRaises(S.Invalid):
                self.query(address)
        with server(b'', headers=b'HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n') as (address, _):
            with self.assertRaisesRegex(S.Invalid, '^STORAGE_HTTP_BODY_BOUND$'):
                self.query(address)

    def test_chunked_redirect_duplicate_length_and_truncation_rejected(self):
        for header in [b'HTTP/1.1 302 Found\r\nContent-Length: 1\r\n\r\n',
                b'HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n',
                b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n',
                b'HTTP/1.1 200 OK\r\nContent-Length: 90\r\n\r\n']:
            with server(b'x', headers=header) as (address, _), self.assertRaises(S.Invalid):
                self.query(address)

    def test_whole_exchange_deadline_survives_regular_slow_fragments(self):
        raw = json.dumps({'ok': True, 'code': None, 'data': {'public': 'x' * 100}}).encode()
        with server(raw, delay=.02, pieces=10) as (address, _), patch.object(S, 'REQUEST_NS', 50_000_000):
            start = time.monotonic()
            self.assertEqual(self.query(address), (None, 'REQUEST_TIMEOUT'))
            self.assertLess(time.monotonic() - start, .5)

    def test_expired_deadline_never_connects_or_resolves_hostname(self):
        with patch.object(S.socket, 'socket') as constructor:
            self.assertEqual(S.request('127.0.0.1:12345', 'get_health', deadline_ns=0), (None, 'REQUEST_TIMEOUT'))
            constructor.return_value.__enter__.return_value.connect.assert_not_called()
        for address in ['localhost:80', '10.0.0.1:80', '127.0.0.1:65536', '127.0.0.1:080']:
            with self.assertRaises(S.Invalid):
                self.query(address)


class SamplerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cec-storage-public-fixture-', dir=ROOT / '.local')
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        (self.path / 'RUN-SENTINEL.json').write_text('{"schema":"public-synthetic-storage-fixture","secrets":false}')
        self.roster = [{'operator_id': f'v{i:03}', 'api_address': f'127.0.0.1:{10000+i}',
            'engine_node_id': F.context(i)['native_engine_node_id']} for i in range(4)]
        self.generated = {'schema': 'cec-lab-generated-v0',
            **{key: F.context()[key] for key in ('mode', 'network_id_hex', 'config_hash_hex', 'profile_id_hex')},
            'validators': [{'operator_id': f'v{i:03}', 'libp2p_peer_id': F.context(i)['transport_peer_id']} for i in range(4)]}
        source = json.dumps(self.generated).encode()
        (self.path / 'generated-public.json').write_bytes(source)
        self.records = [{'operator': f'v{i:03}', 'kind': 'node', 'pid': int(F.owner(i)['pid']),
            'start_ticks': F.owner(i)['start_ticks'], 'boot_id': F.BOOT} for i in range(4)]
        self.handles = [SimpleNamespace(pid=row['pid'], poll=lambda: None) for row in self.records]
        self.run = SimpleNamespace(path=self.path, manifest={'run_id': F.context()['run_id'],
            **{key: F.context()[key] for key in ('mode', 'config_hash_hex', 'profile_id_hex')},
            'validators': self.roster, 'immutable_files_sha256': {'generated-public.json': hashlib.sha256(source).hexdigest()}},
            owned=SimpleNamespace(children=list(zip(self.handles, self.records))),
            assert_owned_records=Mock(), check_process=Mock(return_value=True), require_service_child=Mock())
        for row in self.roster:
            path = self.path / 'validators' / row['operator_id'] / 'metrics-token'
            path.parent.mkdir(parents=True)
            path.write_text(TOKEN)
            path.chmod(0o600)
        self.live = {int(F.owner(i)['pid']): F.owner(i) for i in range(4)}
        self.live[os.getpid()] = {'pid': str(os.getpid()), 'start_ticks': '9000', 'boot_id': F.BOOT}
        observer = patch.object(S, 'process_identity', side_effect=lambda pid: self.live.get(pid))
        observer.start(); self.addCleanup(observer.stop)
        self.calls = []
        self.value, self.native = 10, 1000
        query = patch.object(S, 'request', side_effect=self.response)
        self.query = query.start(); self.addCleanup(query.stop)
        self.sampler = S.Sampler(SimpleNamespace(), self.run, time.monotonic_ns())

    def response(self, address, operation, **kwargs):
        index = int(address.rsplit(':', 1)[1]) - 10000
        self.calls.append((index, operation, kwargs.get('token')))
        if operation == 'get_network':
            return {key: F.context(index)[key] for key in ('mode', 'network_id_hex', 'config_hash_hex', 'profile_id_hex')}, None
        if operation == 'get_health':
            return {**{key: 0 for key in S.HEALTH_COUNTERS}, 'ready': False, 'signing_halted': False,
                'config_hash_hex': F.context()['config_hash_hex'], 'profile_id_hex': F.context()['profile_id_hex']}, None
        return {**{key: self.value for key in S.METRIC_COUNTERS},
            'transport': {key: self.value for key in S.TRANSPORT_COUNTERS},
            'storage': F.storage(index, self.value, self.native), 'diagnostics': diagnostics(index)}, None

    def test_ready_false_does_not_hide_authenticated_storage(self):
        row, failed = self.sampler.sample('before_driver')
        self.assertFalse(failed)
        self.assertEqual(len(row['nodes']), 4)
        for index, node in enumerate(row['nodes']):
            self.assertIs(node['health']['ready'], False)
            self.assertEqual(node['metrics']['storage'], self.sampler.value['samples'][0]['endpoints'][index]['storage'])
            self.assertEqual([op for member, op, _ in self.calls if member == index],
                ['get_network', 'get_health', 'get_metrics'])
        self.assertTrue(all(token is None for _, op, token in self.calls if op != 'get_metrics'))

    def test_health_busy_does_not_hide_valid_metrics(self):
        self.query.side_effect = lambda address, op, **kw: (None, 'API_BUSY') if op == 'get_health' else self.response(address, op, **kw)
        row, failed = self.sampler.sample('before_driver')
        self.assertFalse(failed)
        self.assertTrue(all(node['health'] is None and node['health_unavailable_reason'] == 'API_BUSY'
            and node['metrics'] is not None for node in row['nodes']))

    def test_explicit_transport_and_nonreaping_observer_preserve_real_projection(self):
        requester = Mock(side_effect=self.response)
        observer = Mock(return_value=True)
        for handle in self.handles:
            handle.poll = Mock(side_effect=AssertionError('REAPING_POLL_FORBIDDEN'))
        sampler = S.Sampler(SimpleNamespace(), self.run, time.monotonic_ns(),
            requester=requester, child_observer=observer)
        deadline = time.monotonic_ns() + S.SWEEP_NS
        row, failed = sampler.sample('before_driver', deadline_ns=deadline)
        self.assertFalse(failed)
        self.query.assert_not_called()
        self.assertEqual(requester.call_count, 12)
        self.assertTrue(all(call.kwargs['deadline_ns'] == deadline for call in requester.call_args_list))
        self.assertEqual({id(call.args[0]) for call in observer.call_args_list}, {id(h) for h in self.handles})
        self.assertTrue(all(node['metrics']['storage'] is not None for node in row['nodes']))
        self.assertNotIn(TOKEN, json.dumps(sampler.value))

    def test_explicit_observer_requires_boolean_and_keeps_failure_unavailable(self):
        self.sampler.child_observer = Mock(return_value=1)
        _, failed = self.sampler.sample('before_driver')
        self.assertTrue(failed)
        self.query.assert_not_called()
        self.sampler.child_observer = Mock(return_value=False)
        self.assertIsNone(self.sampler.observe(0))

    def test_invalid_transport_callbacks_refused_before_owned_run_access(self):
        for kwargs in ({'requester': {}}, {'child_observer': True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(S.Invalid):
                S.Sampler(None, None, 0, **kwargs)

    def test_preflight_unavailable_retains_owned_unavailable_endpoints(self):
        self.query.side_effect = lambda address, op, **kw: (None, 'REQUEST_TIMEOUT') if op == 'get_network' else self.response(address, op, **kw)
        row, failed = self.sampler.sample('before_driver')
        self.assertFalse(failed)
        self.assertFalse(any(op == 'get_metrics' for _, op, _ in self.calls))
        for index, node in enumerate(row['nodes']):
            self.assertEqual(node['metrics_unavailable_reason'], 'REQUEST_NOT_ATTEMPTED')
            self.assertEqual(self.sampler.value['samples'][0]['endpoints'][index]['process_before'], F.owner(index))

    def test_wrong_context_never_forwards_token_and_retains_failed_sweep(self):
        self.query.side_effect = lambda *a, **kw: ({'mode': 'wrong', 'network_id_hex': F.CANARY}, None)
        row, failed = self.sampler.sample('before_driver')
        self.assertTrue(failed)
        self.assertEqual(self.sampler.value['failure_codes'], ['STORAGE_COLLECTION_INVALID'])
        self.assertEqual(len(row['nodes']), 4)
        self.assertEqual(len(self.sampler.value['samples'][0]['endpoints']), 4)
        self.assertNotIn(F.CANARY, json.dumps(self.sampler.value))
        self.assertEqual(self.query.call_count, 1)

    def test_process_loss_after_response_discards_metrics(self):
        def response(address, op, **kwargs):
            value = self.response(address, op, **kwargs)
            if op == 'get_metrics':
                self.live.pop(200 + int(address.rsplit(':', 1)[1]) - 10000)
            return value
        self.query.side_effect = response
        row, failed = self.sampler.sample('before_driver')
        self.assertFalse(failed)
        self.assertTrue(all(node['metrics'] is None and node['metrics_unavailable_reason'] == 'PROCESS_UNOBSERVED'
            for node in row['nodes']))

    def test_replaced_pid_after_response_discards_metrics(self):
        def response(address, op, **kwargs):
            value = self.response(address, op, **kwargs)
            if op == 'get_metrics':
                pid = 200 + int(address.rsplit(':', 1)[1]) - 10000
                self.live[pid] = {**self.live[pid], 'start_ticks': '999999'}
            return value
        self.query.side_effect = response
        row, failed = self.sampler.sample('before_driver')
        self.assertFalse(failed)
        self.assertTrue(all(node['metrics_unavailable_reason'] == 'PROCESS_CHANGED' for node in row['nodes']))

    def test_exact_unavailable_counter_is_not_a_zero_network_total(self):
        self.sampler.sample('before_driver')
        self.value, self.native = 25, 2000
        self.query.side_effect = lambda address, op, **kw: (None, 'API_BUSY') if address.endswith(':10002') and op == 'get_metrics' else self.response(address, op, **kw)
        _, failed = self.sampler.sample('after_driver')
        self.assertFalse(failed)
        before, after = self.sampler.value['samples']
        members = [{**row, 'before': before['endpoints'][i], 'after': after['endpoints'][i]}
            for i, row in enumerate(self.sampler.value['members'])]
        aggregate = self.sampler.M.aggregate_four(members, self.sampler.clock)
        for value in aggregate['counters'].values():
            self.assertIsNone(value['whole_network_total']['value'])
            self.assertEqual(value['observed_subtotal']['value'], '45')
            self.assertEqual(value['observed_member_count'], '3')

    def test_invalid_storage_body_is_not_silently_unavailable(self):
        def response(address, op, **kwargs):
            value, reason = self.response(address, op, **kwargs)
            if op == 'get_metrics':
                value['storage']['unexpected'] = F.CANARY
            return value, reason
        self.query.side_effect = response
        row, failed = self.sampler.sample('before_driver')
        self.assertTrue(failed)
        self.assertNotIn(F.CANARY, json.dumps(self.sampler.value))
        self.assertTrue(all(node['metrics'] is None for node in row['nodes']))

    def test_caller_ownership_failure_retained_but_termination_propagates(self):
        class OwnershipError(Exception):
            pass
        class Termination(Exception):
            pass
        self.sampler.errors += (OwnershipError,)
        self.run.require_service_child.side_effect = OwnershipError('PUBLIC_UNEXPORTED_ERROR')
        _, failed = self.sampler.sample('before_driver')
        self.assertTrue(failed)
        self.assertNotIn('PUBLIC_UNEXPORTED_ERROR', json.dumps(self.sampler.value))
        self.run.require_service_child.side_effect = Termination()
        with self.assertRaises(Termination):
            self.sampler.sample('after_driver')

    def test_detached_handle_is_not_adopted(self):
        self.run.owned.children[0] = (SimpleNamespace(pid=200, poll=lambda: None), self.records[0])
        _, failed = self.sampler.sample('before_driver')
        self.assertTrue(failed)
        self.query.assert_not_called()

    def test_sample_bound_refuses_before_any_request(self):
        self.sampler.value['samples'] = [{}] * S.MAX_SAMPLES
        with self.assertRaisesRegex(S.Invalid, '^STORAGE_SAMPLE_BOUND$'):
            self.sampler.sample('periodic')
        self.query.assert_not_called()

    def test_caller_deadline_clamps_every_request_and_preserves_failure(self):
        self.query.side_effect = lambda *args, **kwargs: (None, 'REQUEST_TIMEOUT')
        row, failed = self.sampler.sample('after_driver', deadline_ns=0)
        self.assertTrue(failed)
        self.assertEqual(len(row['nodes']), 4)
        self.assertTrue(all(call.kwargs['deadline_ns'] == 0 for call in self.query.call_args_list))
        self.assertEqual(self.sampler.value['failure_codes'], ['STORAGE_COLLECTION_INVALID'])

    def test_token_fifo_symlink_and_nonprivate_files_rejected(self):
        path = self.path / 'validators/v000/metrics-token'
        path.chmod(0o644)
        with self.assertRaises(S.Invalid):
            S.token_for(self.run, 'v000')
        path.unlink(); os.mkfifo(path, 0o600)
        start = time.monotonic()
        with self.assertRaises(S.Invalid):
            S.token_for(self.run, 'v000')
        self.assertLess(time.monotonic() - start, .5)
        path.unlink(); path.symlink_to(self.path / 'validators/v001/metrics-token')
        with self.assertRaises(S.Invalid):
            S.token_for(self.run, 'v000')

    def test_generated_hash_size_and_fifo_checked_before_decode(self):
        path = self.path / 'generated-public.json'
        path.write_text('{}')
        with self.assertRaisesRegex(S.Invalid, '^STORAGE_GENERATED_HASH$'):
            S.Sampler(SimpleNamespace(), self.run, 0)
        with path.open('wb') as stream:
            stream.truncate(S.MAX_GENERATED + 1)
        with self.assertRaisesRegex(S.Invalid, '^STORAGE_GENERATED_BOUND$'):
            S.Sampler(SimpleNamespace(), self.run, 0)
        path.unlink(); os.mkfifo(path, 0o600)
        with self.assertRaisesRegex(S.Invalid, '^STORAGE_GENERATED_BOUND$'):
            S.Sampler(SimpleNamespace(), self.run, 0)


class NativeSamplerTests(unittest.TestCase):
    """Caller joins only; peers/handles and storage counters are public fixtures."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cec-native-caller-public-', dir=ROOT / '.local')
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        (self.path / 'PUBLIC-SYNTHETIC-ONLY.json').write_text('{"secrets":false,"native_processes":false}')
        self.fixture = module('cec_native_caller_public_fixture', ROOT / 'crates/cec-lab/tests/native_storage_metrics.py')
        self.image = self.path / 'bin/cec-engine-guard'
        self.image.parent.mkdir()
        self.image.write_bytes(b'PUBLIC_NONEXECUTED_IMAGE')
        self.image.chmod(0o500)
        self.now = 1_000_000_000_000
        self.origin = self.now - 1000
        self.observer = {**self.fixture.OBSERVER, 'pid': str(os.getpid())}
        self.owners = [{**self.fixture.OWNER, 'pid': str(1000 + i)} for i in range(4)]
        self.records = [{'operator': f'v{i:03}', 'kind': 'engine', 'pid': 1000 + i,
            'start_ticks': row['start_ticks'], 'boot_id': row['boot_id'],
            'executable': str(self.image), 'argv': [str(self.image), 'PUBLIC_ARGUMENT']}
            for i, row in enumerate(self.owners)]
        self.handles = [SimpleNamespace(pid=row['pid'], poll=lambda: None) for row in self.records]
        self.manifest = {'run_id': self.fixture.CTX['run_id'], 'config_hash_hex': self.fixture.CTX['cec_config_hash'],
            'engine_genesis_sha256': self.fixture.CTX['genesis_sha256'],
            'immutable_files_sha256': {'engine-genesis.json': self.fixture.CTX['genesis_sha256']},
            'binaries': {'engine_guard': {'file': 'bin/cec-engine-guard',
                'sha256': hashlib.sha256(self.image.read_bytes()).hexdigest()}},
            'validators': [{'operator_id': f'v{i:03}', 'engine_node_id': f'{i+1:040x}'} for i in range(4)]}
        for index in range(4):
            self.configuration(index, indexer='null' if index == 3 else 'kv')
        self.run = SimpleNamespace(path=self.path, manifest=self.manifest,
            binary=lambda _: str(self.image), owned=SimpleNamespace(children=list(zip(self.handles, self.records))),
            assert_owned_records=Mock(), check_process=Mock(return_value=True), require_service_child=Mock())
        identities = {int(row['pid']): row for row in self.owners}
        identities[os.getpid()] = self.observer
        for target, name, kwargs in [(S, 'process_identity', {'side_effect': identities.get}),
                (S, 'process_image', {'side_effect': lambda *_: S.file_identity(self.image.stat())}),
                (S.time, 'monotonic_ns', {'side_effect': lambda: self.now})]:
            item = patch.object(target, name, **kwargs)
            item.start(); self.addCleanup(item.stop)
        self.sampler = S.NativeSampler(SimpleNamespace(), self.run, self.origin)
        self.calls, self.duration = [], 100
        item = patch.object(self.sampler.N, 'read_endpoint', side_effect=self.response)
        self.query = item.start(); self.addCleanup(item.stop)

    def configuration(self, index, *, backend='goleveldb', directory='data', indexer='kv', extra=''):
        relative = f'validators/v{index:03}/comet-home/config/config.toml'
        path = self.path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = (f'db_backend = "{backend}"\ndb_dir = "{directory}"\n{extra}\n[tx_index]\nindexer = "{indexer}"\n').encode()
        path.write_bytes(raw)
        self.manifest['immutable_files_sha256'][relative] = hashlib.sha256(raw).hexdigest()
        return path

    def response(self, path, validator, context, owner, request_id, index_enabled):
        self.calls.append((path, validator, context, owner, request_id, index_enabled))
        value = self.fixture.endpoint(len(self.calls) > 4, index_enabled)
        start = self.now
        self.now += self.duration
        value.update(context=copy.deepcopy(context), expected_process=copy.deepcopy(owner), request_id=request_id,
            observer_process=self.observer, request_started_ns=str(start), request_finished_ns=str(self.now),
            request_deadline_ns=str(start + S.REQUEST_NS), process_before=owner, process_after=owner, peer_process=owner)
        value['response'].update(**context, request_id=request_id)
        value['response']['snapshot']['process'].update(**owner)
        return value

    def sample(self, phase='before_driver', *, deadline=None, **kwargs):
        return self.sampler.sample(phase, deadline_ns=self.now + S.SWEEP_NS if deadline is None else deadline, **kwargs)

    def test_eight_engine_requests_with_configured_indexer_and_absolute_clock(self):
        self.assertFalse(self.sample())
        self.assertFalse(self.sample('after_driver'))
        self.assertEqual(len(self.calls), 8)
        self.assertEqual(len({row[4] for row in self.calls}), 8)
        for i, row in enumerate(self.calls):
            self.assertEqual(row[0], str(self.path))
            self.assertEqual(row[1], f'v{i % 4:03}')
            self.assertEqual(row[3], self.owners[i % 4])
            self.assertIs(row[5], i % 4 != 3)
        sample = self.sampler.value['samples'][0]
        for entry in sample['endpoints']:
            endpoint = entry['endpoint']
            self.assertGreaterEqual(int(endpoint['request_started_ns']), self.origin + int(sample['started_ns']))
            self.assertLessEqual(int(endpoint['request_finished_ns']), self.origin + int(sample['finished_ns']))
        self.assertEqual(self.sampler.clock['process'], self.observer)
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_SAMPLE_BOUND$'):
            self.sample('periodic')

    def test_missing_or_substituted_engine_handle_never_becomes_node_telemetry(self):
        self.records[0]['kind'] = 'node'
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_ENGINE_HANDLE_REQUIRED$'):
            S.NativeSampler(SimpleNamespace(), self.run, self.origin)
        self.records[0]['kind'] = 'engine'
        self.run.owned.children[0] = (SimpleNamespace(pid=1000, poll=lambda: None), self.records[0])
        self.assertTrue(self.sample())
        self.query.assert_not_called()

    def test_native_explicit_observation_never_reaps_and_still_checks_process_image(self):
        observer = Mock(return_value=True)
        for handle in self.handles:
            handle.poll = Mock(side_effect=AssertionError('REAPING_POLL_FORBIDDEN'))
        sampler = S.NativeSampler(SimpleNamespace(), self.run, self.origin, child_observer=observer)
        self.assertEqual(observer.call_count, 4)
        sampler.child_observer = Mock(return_value=1)
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_CHILD_OBSERVATION$'):
            sampler.observe(0)
        sampler.child_observer = Mock(return_value=False)
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_ENGINE_NOT_OWNED$'):
            sampler.observe(0)
        sampler.child_observer = observer
        self.image.chmod(0o700)
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_PROCESS_IMAGE$'):
            sampler.observe(0)

    def test_native_noncallable_observer_refused_before_owned_run_access(self):
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_CHILD_OBSERVER_REQUIRED$'):
            S.NativeSampler(None, None, 0, child_observer={})

    def test_wrong_launch_image_refused_before_observing(self):
        self.records[0]['executable'] = '/PUBLIC_WRONG_IMAGE'
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_ENGINE_NOT_OWNED$'):
            S.NativeSampler(SimpleNamespace(), self.run, self.origin)
        self.query.assert_not_called()

    def test_hash_backend_directory_and_indexer_are_bound_to_same_config_bytes(self):
        path = self.configuration(0, extra='public_canary = "UNEXPORTED_PUBLIC_VALUE"')
        value = S.native_config(self.manifest, self.path, 'v000')
        self.assertEqual(set(value), {'digest', 'db_backend', 'db_dir', 'indexer'})
        self.assertNotIn('UNEXPORTED_PUBLIC_VALUE', json.dumps(value))
        path.write_bytes(path.read_bytes() + b'\n# changed\n')
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_CONFIG_HASH$'):
            S.native_config(self.manifest, self.path, 'v000')
        for kwargs in [{'backend': 'rocksdb'}, {'directory': '/tmp'}, {'indexer': 'other'}]:
            self.configuration(0, **kwargs)
            with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_CONFIG_UNSUPPORTED$'):
                S.NativeSampler(SimpleNamespace(), self.run, self.origin)

    def test_config_fifo_symlink_and_size_refused_without_reading(self):
        path = self.configuration(0)
        path.unlink(); os.mkfifo(path, 0o600)
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_FILE_BOUND$'):
            S.native_config(self.manifest, self.path, 'v000')
        path.unlink(); path.symlink_to(self.path / 'validators/v001/comet-home/config/config.toml')
        with self.assertRaises(OSError):
            S.native_config(self.manifest, self.path, 'v000')
        path.unlink()
        path.write_bytes(b' ' * (S.MAX_NATIVE_CONFIG + 1))
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_FILE_BOUND$'):
            S.native_config(self.manifest, self.path, 'v000')

    def test_binary_hash_permissions_and_post_read_identity_cannot_be_forged(self):
        self.manifest['binaries']['engine_guard']['sha256'] = '0' * 64
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_ENGINE_HASH$'):
            S.NativeSampler(SimpleNamespace(), self.run, self.origin)
        self.image.chmod(0o700)
        self.assertTrue(self.sample())
        self.query.assert_not_called()

    def test_endpoint_retained_if_pinned_image_changes_after_request(self):
        def response(*args):
            value = self.response(*args)
            self.image.chmod(0o700)
            return value
        self.query.side_effect = response
        self.assertTrue(self.sample())
        entries = self.sampler.value['samples'][0]['endpoints']
        self.assertIsNotNone(entries[0]['endpoint'])
        self.assertTrue(all(row['unavailable_reason'] == 'NOT_ATTEMPTED_AFTER_COLLECTION_FAILURE' for row in entries[1:]))
        self.assertEqual(self.query.call_count, 1)

    def test_budget_skips_are_null_and_fixed_two_second_slots_are_reserved(self):
        self.duration = S.REQUEST_NS
        self.assertFalse(self.sample(deadline=self.now + 3 * S.REQUEST_NS))
        self.assertEqual(self.query.call_count, 3)
        self.assertEqual(self.sampler.value['samples'][0]['endpoints'][3],
            {'endpoint': None, 'unavailable_reason': 'COLLECTION_BUDGET_EXHAUSTED'})

    def test_common_deadline_overrun_is_retained_as_failure(self):
        def response(*args):
            value = self.response(*args)
            value.update(response=None, unavailable_reason='REQUEST_TIMEOUT')
            return value
        self.duration = S.REQUEST_NS + 1
        self.query.side_effect = response
        deadline = self.now + S.REQUEST_NS
        self.assertTrue(self.sample(deadline=deadline))
        self.assertEqual(self.query.call_count, 1)
        sample = self.sampler.value['samples'][0]
        self.assertGreater(self.origin + int(sample['finished_ns']), deadline)
        self.assertEqual(sample['endpoints'][0]['endpoint']['unavailable_reason'], 'REQUEST_TIMEOUT')

    def test_request_preflight_cannot_extend_reserved_slot_despite_timely_finish(self):
        def response(*args):
            self.now += 1
            return self.response(*args)
        self.query.side_effect = response
        deadline = self.now + S.REQUEST_NS
        self.assertTrue(self.sample(deadline=deadline))
        self.assertEqual(self.query.call_count, 1)
        endpoint = self.sampler.value['samples'][0]['endpoints'][0]['endpoint']
        self.assertLess(int(endpoint['request_finished_ns']), deadline)
        self.assertGreater(int(endpoint['request_deadline_ns']), deadline)

    def test_manifest_genesis_is_joined_to_immutable_hash(self):
        self.manifest['engine_genesis_sha256'] = 'f' * 64
        with self.assertRaisesRegex(S.Invalid, '^NATIVE_STORAGE_GENESIS_BINDING$'):
            S.NativeSampler(SimpleNamespace(), self.run, self.origin)

    def test_busy_unavailable_timeout_remain_distinct_partial_observations(self):
        def response(*args):
            value = self.response(*args)
            index = len(self.calls) - 1
            if index == 0:
                value['response'].update(outcome='BUSY', code='STORAGE_OBSERVER_OCCUPIED', snapshot=None)
            elif index == 1:
                value['response'].update(outcome='UNAVAILABLE', code='OBSERVER_UNAVAILABLE', snapshot=None)
            elif index == 2:
                value.update(response=None, unavailable_reason='REQUEST_TIMEOUT')
            return value
        self.query.side_effect = response
        self.assertFalse(self.sample())
        self.assertEqual(self.query.call_count, 4)
        entries = self.sampler.value['samples'][0]['endpoints']
        self.assertEqual(entries[0]['endpoint']['response']['outcome'], 'BUSY')
        self.assertEqual(entries[1]['endpoint']['response']['outcome'], 'UNAVAILABLE')
        self.assertEqual(entries[2]['endpoint']['unavailable_reason'], 'REQUEST_TIMEOUT')

    def test_peer_or_response_identity_failure_is_not_healthy_unavailability(self):
        for reason in sorted(S.NATIVE_INVALID_REASONS) + ['REFUSED']:
            self.sampler.value['samples'] = []
            def response(*args):
                value = self.response(*args)
                if reason == 'REFUSED':
                    value['response'].update(outcome='REFUSED', code='IDENTITY_MISMATCH', snapshot=None)
                else:
                    value.update(response=None, unavailable_reason=reason)
                return value
            self.query.side_effect = response
            with self.subTest(reason=reason):
                self.assertTrue(self.sample())
                self.assertIsNotNone(self.sampler.value['samples'][0]['endpoints'][0]['endpoint'])

    def test_wrong_observer_and_malformed_body_fail_without_leaking_raw_text(self):
        def response(*args):
            value = self.response(*args)
            value['observer_process'] = {**self.observer, 'pid': '999'}
            return value
        self.query.side_effect = response
        self.assertTrue(self.sample())
        self.sampler.value['samples'] = []
        self.query.side_effect = lambda *_: {'unexpected': self.fixture.PUBLIC_CANARY}
        self.assertTrue(self.sample())
        self.assertEqual(self.sampler.value['samples'][0]['endpoints'][0],
            {'endpoint': None, 'unavailable_reason': 'ATTEMPTED_NATIVE_EVIDENCE_INVALID'})
        self.assertNotIn(self.fixture.PUBLIC_CANARY, json.dumps(self.sampler.value))

    def test_prior_failure_skips_every_read_and_termination_propagates(self):
        self.assertTrue(self.sample(prior_failed=True))
        self.query.assert_not_called()
        class Termination(Exception):
            pass
        self.run.require_service_child.side_effect = Termination()
        with self.assertRaises(Termination):
            self.sample('after_driver')


if __name__ == '__main__':
    unittest.main()
