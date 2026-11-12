"""Focused F1 allowance/readiness/refusal tests; no services or fixture preparation."""
import importlib.util
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from urllib.error import URLError
from unittest.mock import patch, Mock

spec = importlib.util.spec_from_file_location('b03_f1_controller_test', Path(__file__).with_name('dpos-b03-f1.py'))
f1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f1)


def varint(n):
    raw = bytearray()
    while n >= 128:
        raw.append((n & 127) | 128)
        n >>= 7
    raw.append(n)
    return bytes(raw)


def blob(field, value):
    return varint((field << 3) | 2)+varint(len(value))+value


def number(field, value):
    return varint(field << 3)+varint(value)


def response(tag, fields):
    raw = blob(tag, fields)
    return varint(len(raw))+raw


class Socket:
    def __init__(self, raw):
        self.raw, self.sent = raw, []
    def __enter__(self):
        return self
    def __exit__(self, *_):
        pass
    def settimeout(self, _):
        pass
    def sendall(self, raw):
        self.sent.append(raw)
    def recv(self, size):
        raw, self.raw = self.raw[:size], self.raw[size:]
        return raw


def app_socket(height=0, state_hash='ab'*32, info_height=None, query_height=None, info_hash=None):
    state = {'height': height, 'state_hash': state_hash, 'config_hash': 'cd'*32}
    ih = height if info_height is None else info_height
    qh = height if query_height is None else query_height
    # Real protobuf encoders omit default integer zero fields.
    info = (number(4, ih) if ih else b'')+blob(5, bytes.fromhex(info_hash or state_hash))
    query = blob(7, json.dumps(state).encode())+(number(9, qh) if qh else b'')
    return Socket(response(4, info)+response(7, query))


class F1Controller(unittest.TestCase):
    def test_exclusive_marker_partial_serialization_and_spawn_failure_consume(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'use.json'
            with patch.object(f1, 'encoded', side_effect=ValueError('partial')):
                with self.assertRaisesRegex(ValueError, 'partial'):
                    f1.exclusive_record(path, {'attempt': 1})
            self.assertTrue(path.exists())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                f1.exclusive_record(path, {'attempt': 2})
            path2 = Path(directory)/'successful-record.json'
            f1.exclusive_record(path2, {'consumed_before_spawn': True})
            with self.assertRaises(FileNotFoundError):
                f1.os.posix_spawn('/absent-b03-f1-test-executable', ['/absent-b03-f1-test-executable'], {})
            with self.assertRaises(FileExistsError):
                f1.exclusive_record(path2, {'renewed': True})

    def test_marker_is_outside_case_and_binds_both_roots_and_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            old, root = base/'old', base/'native-01'
            old.mkdir(mode=0o700)
            root.mkdir(mode=0o700)
            marker = base/'native-use.json'
            prepared = {'source_revision': '1'*40, 'profile': '2'*64, 'candidate_sha256': {'original': '3'*64}}
            (root/'prepared.json').write_text(json.dumps(prepared))
            with patch.multiple(f1, ROOT=root, OLD_ROOT=old, MARKER=marker), patch.object(f1, 'digest', return_value=f1.OLD_DRIVER_SHA256):
                bound = f1.consume_allowance(root, prepared, '4'*64, 10)
                self.assertEqual(bound['old_root']['path'], str(old))
                self.assertEqual(bound['new_root']['inode'], root.stat().st_ino)
                self.assertEqual(bound['candidate_sha256'], prepared['candidate_sha256'])
                self.assertEqual(bound['deadline_monotonic'], 910)
                self.assertEqual(bound['work_end_monotonic'], 790)
                self.assertTrue(bound['partial_or_spawn_failure_consumes'])
                with self.assertRaises(FileExistsError):
                    f1.consume_allowance(root, prepared, '4'*64, 20)
                with self.assertRaises(ValueError):
                    f1.consume_allowance(base/'replacement-name', prepared, '4'*64, 20)
            self.assertFalse(marker.is_relative_to(root))

    def test_copied_worktree_cannot_appoint_another_allowance(self):
        with patch.object(f1, 'CHECKOUT', Path('/different/worktree')):
            with self.assertRaisesRegex(ValueError, 'F1_SINGLE_WORKTREE_ALLOWANCE'):
                f1.consume_allowance(f1.ROOT, {}, '4'*64, 1)

    def test_actual_zero_height_info_and_query_required(self):
        sock = app_socket()
        with patch.object(f1.socket, 'create_connection', return_value=sock):
            state = f1.app_state('127.0.0.1:12345', time.monotonic()+2)
        self.assertEqual(state['height'], 0)
        self.assertEqual(sock.sent, [b'\x02\x1a\x00', b'\x0e\x32\x0c\x12\x0a/cec/state'])
        for sock in [app_socket(height=6, info_height=5), app_socket(height=6, query_height=5), app_socket(info_hash='aa'*32), Socket(b'')]:
            with patch.object(f1.socket, 'create_connection', return_value=sock):
                with self.assertRaises(ValueError):
                    f1.app_state('127.0.0.1:12345', time.monotonic()+2)

    def test_listening_socket_and_stale_projection_do_not_establish_readiness(self):
        state = {'height': 7, 'state_hash': 'ab'*32, 'config_hash': 'cd'*32}
        good = {'height': 7, 'app_hash_hex': 'ab'*32}
        with patch.object(f1, 'app_state', return_value=state):
            self.assertEqual(f1.checked_application('', good, 'cd'*32, state, 0), state)
            for projection, expected, context in [({'height': 6, 'app_hash_hex': 'ab'*32}, state, 'cd'*32),
                                                   (good, {'height': 6, 'state_hash': 'ab'*32}, 'cd'*32),
                                                   (good, state, 'ef'*32)]:
                with self.assertRaises(ValueError):
                    f1.checked_application('', projection, context, expected, 0)

    def test_startup_reads_projection_after_actual_response(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'projection.json'
            path.write_text(json.dumps({'height':11,'app_hash_hex':'aa'*32}))
            state={'height':15,'state_hash':'ab'*32,'config_hash':'cd'*32}
            def started(*_):
                path.write_text(json.dumps({'height':15,'app_hash_hex':'ab'*32}))
                return state
            with patch.object(f1,'app_state',side_effect=started):
                self.assertEqual(f1.checked_application('',path,'cd'*32,state,0),state)

    def test_exact_natural_refusal_does_not_accept_timeout_signal_or_setup(self):
        reason = 'B03_INELIGIBLE_IDENTITY: authenticated effective native exclusion'
        f1.exact_refusal(1, reason+'\n')
        for code, stderr in [(0, reason), (-15, reason), (124, reason), (1, 'setup failed'), (1, 'prefix\n'+reason)]:
            with self.assertRaises(ValueError):
                f1.exact_refusal(code, stderr)

    def test_retained_precommit_binds_exact_signature_block_round_and_joined_floor(self):
        public='11'*32
        address=hashlib.sha256(bytes.fromhex(public)).digest()[:20].hex()
        signature=b's'*64
        cert={'signed_header':{'header':{'chain_id':'cec-f1-test'},'commit':{'height':'7','round':1,
            'block_id':{'hash':'22'*32,'parts':{'total':1,'hash':'33'*32}},
            'signatures':[{'validator_address':address,'block_id_flag':2,'signature':base64.b64encode(signature).decode(),'timestamp':'2026-11-12T00:00:00.123456789Z'}]}}}
        signbytes=f1.canonical_precommit(cert,cert['signed_header']['commit']['signatures'][0],'cec-f1-test')
        self.assertIn(b'\x11'+(7).to_bytes(8,'little'),signbytes)
        self.assertIn(b'\x19'+(1).to_bytes(8,'little'),signbytes)
        block=blob(1,bytes.fromhex('22'*32))+blob(2,number(1,1)+blob(2,bytes.fromhex('33'*32)))
        request=number(1,2)+number(2,7)+number(3,1)+blob(4,block)+blob(6,bytes.fromhex(address))
        state={'height':'7','round':1,'step':3,'signature':base64.b64encode(signature).decode(),'signbytes':signbytes.hex().upper()}
        rows=[{'sequence':1,'kind':'CREATE','data':{'public_key':public}},
              {'sequence':2,'kind':'OPERATIONAL_AUTHORITY','data':{'key_hex':public,'floor':{'height':6},'rotation_id_hex':'44'*32}},
              {'sequence':3,'kind':'PREPARE','data':{'kind':'vote','request_hex':request.hex(),'authority_sequence':2}},
              {'sequence':4,'kind':'COMMIT','data':{'intent_sequence':3,'native_state_hex':json.dumps(state).encode().hex(),'response_hex':(request+blob(8,signature)).hex()}}]
        result=f1.retained_precommit(rows,cert,public,6,'cec-f1-test')
        self.assertEqual((result['height'],result['round'],result['authority_sequence']),(7,1,2))
        for change in ('round','block','floor','intent','chain','signature'):
            wrong=copy.deepcopy(rows); certificate=copy.deepcopy(cert);chain='cec-f1-test'
            if change=='round':certificate['signed_header']['commit']['round']=2
            if change=='block':certificate['signed_header']['commit']['block_id']['hash']='55'*32
            if change=='floor':wrong[1]['data']['floor']['height']=5
            if change=='intent':wrong[3]['data']['intent_sequence']=1
            if change=='chain':chain='different-chain'
            if change=='signature':certificate['signed_header']['commit']['signatures'][0]['signature']=base64.b64encode(b'x'*64).decode()
            with self.assertRaises(ValueError,msg=change):f1.retained_precommit(wrong,certificate,public,6,chain)

    def test_materialized_executables_match_reviewed_bytes_and_modes(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'bin').mkdir()
            path=root/'bin'/'node'
            path.write_bytes(b'reviewed-executable')
            path.chmod(0o500)
            selected={'roles':{'node':{'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'bytes':path.stat().st_size}},'provenance':{'boundary':'B03-F1'}}
            build_id=hashlib.sha256(f1.encoded(selected)).hexdigest()
            (root/'artifact-build.json').write_bytes(f1.encoded({'build_id':build_id,'build':selected}))
            self.assertEqual(f1.verify_materialized(root,build_id,selected)['node']['mode'],0o500)
            path.chmod(0o700)
            with self.assertRaises(ValueError):f1.verify_materialized(root,build_id,selected)
            path.write_bytes(b'substituted-artifact')
            path.chmod(0o500)
            with self.assertRaises(ValueError):f1.verify_materialized(root,build_id,selected)

    def test_submit_poll_fails_closed_on_application_exit_before_rpc(self):
        app=Mock();app.poll.return_value=78
        engine=Mock();engine.poll.return_value=1
        with patch.object(f1.s11,'bounded_rpc') as rpc:
            with self.assertRaises(f1.LiveActorsExited) as failure:
                f1.live_rpc([('app-1-0',app),('engine-create-1-0',engine)],{},'/status',0)
        self.assertEqual(failure.exception.actors,[{'label':'app-1-0','exit_code':78},{'label':'engine-create-1-0','exit_code':1}])
        rpc.assert_not_called()

    def test_rpc_loss_after_actor_death_reports_primary_exit_without_retry(self):
        app=Mock();app.poll.side_effect=[None,78]
        with patch.object(f1.s11,'bounded_rpc',side_effect=URLError('endpoint disappeared')) as rpc:
            with self.assertRaises(f1.LiveActorsExited) as failure:
                f1.live_rpc([('app-1-0',app)],{},'/status',0)
        self.assertEqual(failure.exception.actors,[{'label':'app-1-0','exit_code':78}])
        self.assertEqual(rpc.call_count,1)

    def test_rpc_loss_with_live_actors_is_original_failure_without_retry(self):
        app=Mock();app.poll.return_value=None
        original=URLError('connection lost')
        with patch.object(f1.s11,'bounded_rpc',side_effect=original) as rpc:
            with self.assertRaises(URLError) as failure:
                f1.live_rpc([('app-1-0',app)],{},'/block?height=1',0)
        self.assertIs(failure.exception,original)
        self.assertEqual(rpc.call_count,1)

    def test_original_driver_bytes_remain_exact(self):
        self.assertEqual(f1.digest(f1.CHECKOUT/'scripts/dpos-b03-authority-continuity.py'), f1.OLD_DRIVER_SHA256)


if __name__ == '__main__':
    unittest.main()
