#!/usr/bin/env python3
"""Public retained-process/raw-loopback fixtures; native R1 NOT_RUN.

Only namespace exec and own_role are substituted in parent integration fixtures.
Actual S retain/pidfd/Line/reap/close_all and raw HTTP bytes/deadlines run. Child
entry/namespace/capability authentication is not native-qualified by these tests.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import sys
import time
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[3]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value
F = load('artifact_delivery_fixture', ROOT / 'crates/cec-lab/tests/publication_delivery_adapter.py')
S = F.S
T = load('artifact_http_tested', ROOT / 'scripts/cec-publication-artifact-transport.py')
K = load('publication_controller_tested', ROOT / 'scripts/ironwood-publication-namespace.py')
BODY = b'{ "ok":false, "ok":false, "code":"NOT_FOUND", "data":null }\n'
CENSUS = []

def public_server(mode):
    with socket.socket() as server:
        server.bind(('127.0.0.1', 0));server.listen(1)
        print(json.dumps({'address': f'127.0.0.1:{server.getsockname()[1]}'}), flush=True)
        peer, _ = server.accept()
        with peer:
            peer.settimeout(2)
            raw = bytearray()
            while b'\r\n\r\n' not in raw:
                raw.extend(peer.recv(1024))
            body = b'x' * 65538 if mode == 'overflow' else BODY
            header = b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n'
            if mode == 'chunked':
                header = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n'
            if mode == 'slow':
                time.sleep(.9)
            try: peer.sendall(header + body)
            except OSError: pass

def public_child(path, expected, address, behavior):
    raw = Path(path).read_bytes();value = json.loads(raw)
    assert hashlib.sha256(raw).hexdigest() == expected
    if behavior == 'silent':
        time.sleep(5);return
    result = T.raw_http(address, value['query'], value['deadline_ns'])
    output = Path(path).parent / f"artifact-response-{value['sequence']:04}.raw"
    S.new_file(output, result, 0o400, maximum=T.MAX_BODY)
    response = {'schema': 'cec-publication-artifact-response-v1', 'sequence': value['sequence'],
        'input_sha256': expected, 'runtime_plan_sha256': value['runtime_plan_sha256'],
        'bytes': len(result), 'sha256': S.sha(result), 'deadline_ns': value['deadline_ns']}
    if behavior == 'wrong-pin':response['sha256'] = '0' * 64
    print(S.encoded(response).decode(), end='', flush=True)

class Tests(F.Adapter):
    # The ancestor fixture owns actual S lifecycle; inherited adapter tests are
    # excluded from this suite (explicit method loading below).
    def setUp(self):
        super().setUp()
        extras = {**K.PINS, K.SELF.name: S.sha((ROOT / 'scripts' / K.SELF.name).read_bytes())}
        S.CONTRACT = S.RuntimeContract('publication', extra_sources=extras)
        path = S.DIRECTORY / 'source' / T.NAME
        S.new_file(path, (ROOT / 'scripts' / T.NAME).read_bytes())
        self.module = load('artifact_frozen_' + str(time.monotonic_ns()), path)
        self.holder = S.retain('holder-client', [sys.executable, '-I', '-B', '-c', 'import time;time.sleep(15)'])
        self.holder['namespace'] = S.namespaces(self.holder['child'].pid)
        owner = S.owned_identity(self.holder, True)
        S.new_file(S.DIRECTORY / 'namespace-client.json', S.encoded({'role': 'client',
            'namespace': self.holder['namespace'], 'owner': {k: owner[k] for k in ('pid', 'start_ticks')}}))
        self.role_patch = patch.object(S, 'own_role', return_value={})
        self.role_patch.start();self.addCleanup(self.role_patch.stop)
        self.client = self.module.Client(S, self.holder, self.netfd, self.userfd, 'ab' * 32)
        self.raw_behavior = 'normal';self.endpoint = None
        self.launch_patch = patch.object(S, 'start_publication_client', side_effect=self.raw_launch)
        self.launch_patch.start();self.addCleanup(self.launch_patch.stop)
        self.addCleanup(setattr, S, 'CONTRACT', S.SMOKE_CONTRACT)

    def close_children(self):
        super().close_children()
        CENSUS.extend(dict(item['record']) for item in S.OWNED)

    def server(self, mode='normal'):
        item = S.retain('public-artifact-server', [sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                        '--public-server', mode], interactive=True)
        self.endpoint = item['line'].receive(1)['address']

    def raw_launch(self, label, holder, netfd, userfd, mode, path, expected):
        self.assertIs(holder, self.holder)
        self.assertEqual((netfd, userfd, mode), (self.netfd, self.userfd, '--artifact-request'))
        item = S.retain(label, [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--public-child',
            path, expected, self.endpoint or '127.0.0.1:9', self.raw_behavior], interactive=True)
        if self.raw_behavior == 'launch-error':raise self.original
        return item

    def call(self, body=None):
        return self.client.request('v000', body or {'operation': 'get_artifact', 'tx_id_hex': 'ab'*32, 'kind': 'payment'},
            deadline_ns=S.now_ns()+5*10**9, timeout=1, max_bytes=65537)

    def test_raw_bytes_are_not_parsed_or_reencoded(self):
        self.server()
        self.assertEqual(self.call(), BODY)
        self.assertEqual(self.client.sequence, 1)
        self.assertTrue(S.OWNED[-1]['record']['reaped'])
        self.assertIsNone(S.OWNED[-1]['pidfd'])

    def test_raw_overflow_sentinel_exactly65537(self):
        self.server('overflow')
        self.assertEqual(self.call(), b'x'*65537)

    def test_raw_chunked_response_refused(self):
        self.server('chunked')
        with self.assertRaises(S.Failure):self.call()
        self.assertTrue(self.client.failed)
        self.assertTrue(S.OWNED[-1]['record']['reaped'])

    def test_raw_wrong_query_refuses_before_child(self):
        before=len(S.OWNED)
        with self.assertRaises(self.module.Failure):self.call({'operation':'submit','tx_id_hex':'ab'*32,'kind':'payment'})
        self.assertEqual(len(S.OWNED),before)

    def test_raw_missing_reply_keeps_absolute_deadline_and_reaps(self):
        self.raw_behavior='silent';started=time.monotonic()
        with self.assertRaises(S.Failure):self.call()
        self.assertLess(time.monotonic()-started,1.05)
        self.assertTrue(S.OWNED[-1]['record']['reaped'])
        self.assertTrue(S.OWNED[-1]['record']['identity_absent'])

    def test_raw_failed_launch_retains_and_reaps_preserving_original(self):
        self.raw_behavior='launch-error';self.original=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt) as caught:self.call()
        self.assertIs(caught.exception,self.original)
        self.assertTrue(S.OWNED[-1]['record']['reaped'])

    def test_raw_changed_response_pin_refuses(self):
        self.server();self.raw_behavior='wrong-pin'
        with self.assertRaisesRegex(self.module.Failure,'ARTIFACT_RESPONSE_PIN'):self.call()
        self.assertTrue(S.OWNED[-1]['record']['reaped'])

    def test_raw_repeated_children_close_all_request_descriptors(self):
        for _ in range(8):
            self.server()
            before = len(os.listdir('/proc/self/fd'))
            self.assertEqual(self.call(), BODY)
            self.assertEqual(len(os.listdir('/proc/self/fd')), before)
        self.assertEqual(self.client.sequence, 8)

    def test_raw_call_cap_refuses_without_request(self):
        self.client.sequence=992;before=len(S.OWNED)
        with self.assertRaisesRegex(self.module.Failure,'ARTIFACT_REQUEST_CENSUS'):self.call()
        self.assertEqual(len(S.OWNED),before)

    def test_raw_frozen_source_mutation_refuses(self):
        path=Path(self.module.__file__);path.chmod(0o600);path.write_text('PUBLIC_CHANGED')
        before=len(S.OWNED)
        with self.assertRaisesRegex(self.module.Failure,'ARTIFACT_FROZEN_SOURCE'):self.call()
        self.assertEqual(len(S.OWNED),before)

    def test_raw_holder_context_mutation_refuses(self):
        path=S.DIRECTORY/'namespace-client.json';path.chmod(0o600);path.write_text('{}')
        before=len(S.OWNED)
        with self.assertRaisesRegex(self.module.Failure,'ARTIFACT_HOLDER_CHANGED'):self.call()
        self.assertEqual(len(S.OWNED),before)


def setUpModule():F.setUpModule()
def tearDownModule():
    F.tearDownModule()
    print(json.dumps({'schema':'cec-publication-artifact-test-closeout-v1','children':CENSUS,
        'pid':os.getpid(),'start_ticks':int(Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]),
        'cgroup':Path('/proc/self/cgroup').read_text().strip(),'native_runs':0}),flush=True)

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--public-server':public_server(sys.argv[2]);raise SystemExit(0)
    if len(sys.argv)==6 and sys.argv[1]=='--public-child':public_child(*sys.argv[2:]);raise SystemExit(0)
    suite=unittest.TestSuite(Tests(name) for name in unittest.defaultTestLoader.getTestCaseNames(Tests) if name.startswith('test_raw_'))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun==11 else 1)
