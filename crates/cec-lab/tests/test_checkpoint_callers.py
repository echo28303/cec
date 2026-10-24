"""Current first-party protocol boundaries with public synthetic bytes only."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import Mock, patch
import checkpoint_fixture as CF

ROOT = Path(__file__).resolve().parents[3]


def source(relative, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = source('scripts/cec-api-matrix.py', 'checkpoint_matrix_component')
P = source('crates/cec-lab/tests/a4_successor_privacy_native.py', 'checkpoint_privacy_component')
C = source('scripts/cec-contention-recovery.py', 'checkpoint_contention_component')


class CurrentCallerBoundaries(unittest.TestCase):
    def test_matrix_schema_rejection_is_separate_from_binary_operation_errors(self):
        matrix = object.__new__(M.Matrix)
        matrix.request_count = 0
        matrix.events, matrix.tokens, matrix.checks = [], [], []
        matrix.lab = types.SimpleNamespace(checkpoints=CF.cp)
        matrix.owned = lambda index: {'api_address': '127.0.0.1:12345'}
        matrix.remaining = lambda maximum: maximum
        response = Mock(status=200)
        connection = Mock()
        connection.getresponse.return_value = response
        malformed = M.encoded({'ok':False,'code':'MALFORMED','data':None})
        with patch.object(M.http.client, 'HTTPConnection', return_value=connection):
            response.read.return_value = malformed
            response.headers = [('Content-Type','application/json')]
            matrix.malformed_envelope_request(0, 'unknown-field', M.encoded({
                'operation':'get_checkpoint','height':1,'extra':True}))
            request = {'operation':'get_checkpoint','height':0}
            response.read.return_value = CF.frame(request, code='NOT_FOUND')
            response.headers = [('Content-Type',CF.cp.MEDIA_TYPE)]
            matrix.request(0,'zero-height','get_checkpoint',height=0,expected_error='NOT_FOUND')
            response.read.return_value = malformed
            with self.assertRaises(CF.cp.Malformed):
                matrix.raw_request(0,'no-fallback',M.encoded(request))
        self.assertEqual(connection.request.call_count, 3)
        self.assertEqual(connection.close.call_count, 3)
        self.assertEqual([e['code'] for e in matrix.events], ['MALFORMED','NOT_FOUND'])

    def test_contention_transport_retains_its_narrower_response_budget(self):
        request={'operation':'get_checkpoint','height':1}
        block=b'x'*(C.MAX_HTTP_RESPONSE+1-CF.cp.HEADER_BYTES-CF.cp.RECORD_BYTES)
        raw=CF.frame(request,[CF.checkpoint(1,block,b'')])
        self.assertEqual(len(raw),C.MAX_HTTP_RESPONSE+1)
        response=Mock(headers=[('Content-Type',CF.cp.MEDIA_TYPE)])
        response.read.return_value=raw
        response.__enter__=Mock(return_value=response)
        response.__exit__=Mock(return_value=False)
        with patch.object(C.OPENER,'open',return_value=response),patch.object(C,'checkpoint_helper') as helper:
            with self.assertRaisesRegex(C.Refused,'HTTP_RESPONSE_BOUND'):
                C.post('127.0.0.1:12345',request)
        helper.assert_not_called()

    def test_privacy_probe_retains_binary_and_only_projects_capture_sizes(self):
        runs = ROOT / '.local/runs'
        runs.mkdir(parents=True, exist_ok=True)
        request = {'operation':'get_checkpoint','height':2}
        record = CF.checkpoint(2,b' {"native":1}',b'{"native":2} ')
        frame = CF.frame(request,[record])
        for raw, media, accepted in [(frame,CF.cp.MEDIA_TYPE,True),
                (b'{"ok":true,"data":{}}','application/json',False)]:
            with self.subTest(accepted=accepted), tempfile.TemporaryDirectory(dir=runs) as name:
                run = Path(name)
                runtime = run / 'evidence' / ('concurrent-'+P.CASE) / 'runtime'
                runtime.mkdir(parents=True)
                context = dict(run_directory=str(run),run_id='a'*32,network_id_hex='b'*64,
                    config_hash_hex='c'*64,profile_id_hex='d'*64,height=2,
                    matrix_source_sha256=hashlib.sha256((ROOT/'scripts/cec-api-matrix.py').read_bytes()).hexdigest(),
                    checkpoint_source_sha256=hashlib.sha256((ROOT/'scripts/cec_checkpoints.py').read_bytes()).hexdigest())
                job = dict(schema='cec-a4-privacy-api-probe-v1',operation='get_checkpoint',
                    address='127.0.0.1:12345',parameters={'height':2},token=None,context=context,
                    raw_output=str(runtime/'body.raw'),summary_output=str(runtime/'summary.json'),
                    source_sha256=hashlib.sha256((ROOT/P.SELF).read_bytes()).hexdigest())
                response = Mock(status=200,headers=[('Content-Type',media)])
                response.read.return_value = raw
                connection = Mock()
                connection.getresponse.return_value = response
                with patch.object(P.http.client,'HTTPConnection',return_value=connection):
                    if accepted:
                        P.probe(job)
                        summary = json.loads(Path(job['summary_output']).read_bytes())
                        self.assertEqual(summary['data'],dict(height=2,block_bytes=len(record.block),commit_bytes=len(record.commit)))
                    else:
                        with self.assertRaises(ValueError): P.probe(job)
                        self.assertFalse(Path(job['summary_output']).exists())
                self.assertEqual(Path(job['raw_output']).read_bytes(),raw)
                connection.close.assert_called_once()
                connection.request.assert_called_once()


if __name__ == '__main__':
    unittest.main()
