#!/usr/bin/env python3
"""Twenty fixed public fixtures; no native daemon, key, ledger or fuzz corpus.

Execution requires a separately allocated RAM-only window. Local socket peers
are bounded test threads in this process; their data and retained files are
explicitly synthetic. Nothing scans or removes an existing experiment tree.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('cec_native_storage_fixture_subject', ROOT / 'scripts/cec-native-storage-metrics.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
CTX = {'run_id': '1' * 32, 'cec_config_hash': '2' * 64, 'genesis_sha256': '3' * 64, 'node_id': '4' * 40}
OWNER = {'pid': '12345', 'start_ticks': '17', 'boot_id': '00000000-0000-0000-0000-000000000001'}
OBSERVER = {**OWNER, 'pid': '12346'}
REQUEST_ID = '5' * 32
PUBLIC_CANARY = 'PUBLIC_SYNTHETIC_CANARY_NOT_PRIVATE_DATA'


def response(after=False, owner=None, index_enabled=True):
    owner = copy.deepcopy(owner or OWNER)
    offset = 200 if after else 0
    rows = []
    for index, role in enumerate(M.ROLES):
        row = {'role': role, 'enabled': True, 'open_epoch': format(index + 6, 'x') * 64,
            'open_started_ns': '10', 'open_finished_ns': '20',
            'sample_started_ns': str(110 + offset + index * 15),
            'sample_finished_ns': str(120 + offset + index * 15), 'status': 'OBSERVED',
            'unavailable_reason': None,
            'compaction_counts': dict.fromkeys(M.COUNTS, '3' if after else '1'),
            'levels': [{'level': '0', 'compaction_read_bytes': '105' if after else '100',
                'compaction_write_bytes': '127' if after else '120',
                'compaction_duration_ns': '141' if after else '130'}]}
        if role == 'tx_index' and not index_enabled:
            row.update(enabled=False, status='UNAVAILABLE', unavailable_reason='INDEXER_DISABLED',
                open_epoch=None, open_started_ns=None, open_finished_ns=None,
                sample_started_ns=None, sample_finished_ns=None, compaction_counts=None, levels=None)
        rows.append(row)
    return {'schema': 'cec-native-storage-response-v1', **CTX, 'request_id': REQUEST_ID,
        'outcome': 'SNAPSHOT', 'code': 'OK', 'snapshot': {'schema': 'cec-native-storage-snapshot-v1',
            'process': {**owner, 'image_epoch': 'a' * 64}, 'clock': M.NATIVE_CLOCK, 'scope': M.NATIVE_SCOPE,
            'sample_started_ns': str(100 + offset), 'sample_finished_ns': str(200 + offset), 'databases': rows}}


def raw(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def endpoint(after=False, index_enabled=True):
    start = 3000 if after else 1000
    return {'schema': 'cec-native-storage-endpoint-v1', 'context': dict(CTX), 'expected_process': dict(OWNER),
        'request_id': REQUEST_ID, 'observer_process': dict(OBSERVER), 'request_started_ns': str(start),
        'request_deadline_ns': str(start + M.DEADLINE_NS), 'request_finished_ns': str(start + 100),
        'process_before': dict(OWNER), 'process_after': dict(OWNER), 'peer_process': dict(OWNER),
        'response': response(after, index_enabled=index_enabled), 'unavailable_reason': None}


class LocalPeer:
    """A finite same-process Unix peer; only its own fresh socket is removed."""
    def __init__(self, reply=None, stall=False):
        os.umask(0o077)
        self.base = ROOT / '.local' / ('native-storage-public-unit-' + uuid.uuid4().hex)
        self.run = self.base / '.local/runs/synthetic'
        self.home = self.run / 'validators/v000/native-guard'
        self.home.mkdir(mode=0o700, parents=True)
        sentinel = {'schema': 'cec-lab-run-v0', 'run_id': CTX['run_id'], 'canonical_path': str(self.run),
            'created_utc': '2026-09-17T00:00:00Z'}
        (self.run / 'RUN-SENTINEL.json').write_bytes(raw(sentinel))
        (self.run / 'RUN-SENTINEL.json').chmod(0o600)
        (self.base / 'PUBLIC-SYNTHETIC-ONLY.json').write_bytes(raw({'no_native_keys_or_engine': True}))
        self.owner = M._proc_identity(os.getpid())
        self.reply = reply if reply is not None else raw(response(owner=self.owner))
        self.stall = stall
        self.stop = threading.Event()
        self.received = None
        self.failures = []
        self.directory = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.address = '/proc/self/fd/' + str(self.directory) + '/sync-control.sock'
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.address)
        os.chmod(self.address, 0o600)
        initial = os.lstat(self.address)
        self.identity = (initial.st_dev, initial.st_ino)
        self.listener.listen(1)
        self.listener.settimeout(0.05)
        self.thread = threading.Thread(target=self.serve, name='cec-public-storage-peer')

    def __enter__(self):
        self.thread.start()
        return self

    def serve(self):
        limit = time.monotonic() + 3
        try:
            while not self.stop.is_set() and time.monotonic() < limit:
                try:
                    connection, _ = self.listener.accept()
                    break
                except socket.timeout:
                    continue
            else:
                return
            with connection:
                connection.settimeout(2.5)
                def read_exact(size):
                    result = b''
                    while len(result) < size:
                        part = connection.recv(size - len(result))
                        if not part:
                            return None
                        result += part
                    return result
                header = read_exact(4)
                if header is None:
                    return
                length = struct.unpack('>I', header)[0]
                if not 0 < length <= M.MAX_REQUEST:
                    self.failures.append('REQUEST_BOUND')
                    return
                self.received = read_exact(length)
                if self.stall:
                    self.stop.wait(2.5)
                    return
                frame = self.reply if isinstance(self.reply, tuple) else (struct.pack('>I', len(self.reply)), self.reply)
                for part in frame:
                    connection.sendall(part)
        except OSError:
            if not self.stop.is_set():
                self.failures.append('PEER_IO')

    def __exit__(self, *_):
        self.stop.set()
        self.listener.close()
        self.thread.join(timeout=3)
        try:
            current = os.lstat(self.address)
            if (current.st_dev, current.st_ino) == self.identity:
                os.unlink('sync-control.sock', dir_fd=self.directory)
        except FileNotFoundError:
            pass
        os.close(self.directory)
        if self.thread.is_alive():
            raise AssertionError('BOUNDED_SYNTHETIC_PEER_DID_NOT_EXIT')

    def read(self, owner=None):
        return M.read_endpoint(self.run, 'v000', CTX, owner or self.owner, REQUEST_ID, True)


class ProjectionTests(unittest.TestCase):
    def decode(self, value, index_enabled=True):
        return M.decode_response(raw(value), CTX, OWNER, REQUEST_ID, index_enabled)

    def test_exact_request_and_response_roundtrip(self):
        request = json.loads(M.request(CTX, REQUEST_ID))
        self.assertEqual(set(request), {'schema', 'command', *M.CONTEXT, 'request_id'})
        self.assertEqual(request['command'], 'snapshot')
        self.assertLessEqual(len(M.request(CTX, REQUEST_ID)), 2048)
        value = response()
        self.assertEqual(self.decode(value), value)

    def test_maximum_canonical_native_values_and_response_bound(self):
        value = response()
        for row in value['snapshot']['databases']:
            row['compaction_counts'] = dict.fromkeys(M.COUNTS, str(M.U32))
            row['levels'] = [{'level': str(i), **dict.fromkeys(M.LEVEL_FIELDS, str(M.U63))} for i in range(32)]
        self.assertLessEqual(len(raw(value)), 65536)
        self.assertEqual(self.decode(value), value)

    def test_unknown_fields_and_canary_data_are_rejected(self):
        paths = [(), ('snapshot',), ('snapshot', 'process'), ('snapshot', 'databases', 0),
            ('snapshot', 'databases', 0, 'compaction_counts'), ('snapshot', 'databases', 0, 'levels', 0)]
        for path in paths:
            with self.subTest(path=path):
                value = response()
                target = value
                for part in path:
                    target = target[part]
                target[PUBLIC_CANARY] = PUBLIC_CANARY
                with self.assertRaises(M.Invalid) as failure:
                    self.decode(value)
                self.assertNotIn(PUBLIC_CANARY, str(failure.exception))

    def test_duplicate_encoding_and_byte_bound_rejections(self):
        good = raw(response())
        cases = [good.replace(b'"code":"OK"', b'"code":"OK","code":"OK"'), b'\xff', b'{}x',
            b'{"x":NaN}', b'{"x":1}', b'{"x":1.5}', b'[]', b' ' * (65536 + 1), b'',
            b'{"x":' + b'[' * 1100 + b']' * 1100 + b'}']
        for data in cases:
            with self.subTest(case=cases.index(data)), self.assertRaises(M.Invalid):
                M.decode_response(data, CTX, OWNER, REQUEST_ID, True)

    def test_counter_and_process_canonical_ranges(self):
        for number in ['01', '-1', '+1', '1.0', '', str(M.U32 + 1), True, 1]:
            value = response()
            value['snapshot']['databases'][0]['compaction_counts']['memory_compactions'] = number
            with self.subTest(number=number), self.assertRaises(M.Invalid):
                self.decode(value)
        for path, number in [(('databases', 0, 'levels', 0, 'compaction_read_bytes'), str(M.U63 + 1)),
            (('process', 'pid'), '0'), (('process', 'start_ticks'), '01')]:
            value = response()
            target = value['snapshot']
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = number
            with self.subTest(path=path), self.assertRaises(M.Invalid):
                self.decode(value)

    def test_snapshot_and_database_clock_brackets(self):
        for field, number in [('open_finished_ns', '101'), ('sample_started_ns', '99'),
            ('sample_finished_ns', '201'), ('sample_finished_ns', '109')]:
            value = response()
            value['snapshot']['databases'][0][field] = number
            with self.subTest(field=field, number=number), self.assertRaises(M.Invalid):
                self.decode(value)
        value = response()
        value['snapshot']['databases'][1]['sample_started_ns'] = '110'
        with self.assertRaisesRegex(M.Invalid, 'DATABASE_SAMPLE_ORDER'):
            self.decode(value)

    def test_exact_roles_level_census_and_disabled_indexer(self):
        value = response(index_enabled=False)
        self.assertEqual(self.decode(value, False), value)
        self.assertIsNone(value['snapshot']['databases'][3]['compaction_counts'])
        with self.assertRaises(M.Invalid):
            self.decode(value, True)
        unavailable = endpoint()
        unavailable.update(response=None, unavailable_reason='REQUEST_UNAVAILABLE')
        with self.assertRaisesRegex(M.Invalid, 'INDEXER_CONFIGURATION_REQUIRED'):
            M.project_endpoint(unavailable, CTX, OWNER, 'kv')
        for mutation in ['missing', 'duplicate', 'order', 'level_missing', 'level_bound']:
            value = response()
            rows = value['snapshot']['databases']
            if mutation == 'missing': rows.pop()
            if mutation == 'duplicate': rows[3] = copy.deepcopy(rows[0])
            if mutation == 'order': rows.reverse()
            if mutation == 'level_missing': rows[0]['levels'][0]['level'] = '1'
            if mutation == 'level_bound': rows[0]['levels'] *= 33
            with self.subTest(mutation=mutation), self.assertRaises(M.Invalid):
                self.decode(value)

    def test_unavailable_rows_preserve_null_and_empty_observed_is_distinct(self):
        value = response()
        row = value['snapshot']['databases'][0]
        row['levels'] = []
        self.assertEqual(self.decode(value)['snapshot']['databases'][0]['levels'], [])
        row.update(status='UNAVAILABLE', unavailable_reason='DATABASE_STATS_UNAVAILABLE', compaction_counts=None, levels=None)
        self.assertIsNone(self.decode(value)['snapshot']['databases'][0]['levels'])
        row['compaction_counts'] = dict.fromkeys(M.COUNTS, '0')
        with self.assertRaises(M.Invalid): self.decode(value)

    def test_response_outcomes_and_context_request_binding(self):
        for outcome, code in [('BUSY', 'STORAGE_OBSERVER_OCCUPIED'), ('REFUSED', 'IDENTITY_MISMATCH'),
                              ('UNAVAILABLE', 'OBSERVER_STOPPING')]:
            value = response()
            value.update(outcome=outcome, code=code, snapshot=None)
            self.assertEqual(self.decode(value), value)
        for key in [*M.CONTEXT, 'request_id', 'schema', 'code']:
            value = response()
            value[key] = PUBLIC_CANARY
            with self.subTest(key=key), self.assertRaises(M.Invalid): self.decode(value)

    def test_interval_keeps_raw_snapshots_and_exact_per_role_differences(self):
        before, after = endpoint(), endpoint(True)
        result = M.interval(before, after, CTX, OWNER, True)
        self.assertEqual(result['before'], before)
        self.assertEqual(result['after'], after)
        for row in result['databases']:
            self.assertEqual(row['compaction_counts']['memory_compactions'], {'value': '2', 'unavailable_reason': None})
            self.assertEqual([row['levels'][0][name]['value'] for name in M.LEVEL_FIELDS], ['5', '7', '11'])
        self.assertNotIn('global_total', result)

    def test_interval_missing_unavailable_observer_and_overlap(self):
        cases = [(None, endpoint(True), 'MISSING_BEFORE_ENDPOINT'), (endpoint(), None, 'MISSING_AFTER_ENDPOINT')]
        right = endpoint(True)
        right.update(response=None, unavailable_reason='PROCESS_UNOBSERVED', process_after=None)
        cases.append((endpoint(), right, 'AFTER_ENDPOINT_UNAVAILABLE'))
        right = endpoint(True)
        right.update(response=None, unavailable_reason='PROCESS_CHANGED')
        right['process_after']['start_ticks'] = '18'
        cases.append((endpoint(), right, 'AFTER_ENDPOINT_UNAVAILABLE'))
        right = endpoint(True); right['observer_process']['pid'] = '12347'
        cases.append((endpoint(), right, 'OBSERVER_PROCESS_CHANGED'))
        right = endpoint(True); right['request_started_ns'] = '1050'; right['request_deadline_ns'] = str(1050 + M.DEADLINE_NS)
        cases.append((endpoint(), right, 'REQUEST_BRACKETS_OVERLAP'))
        for before, after, reason in cases:
            result = M.interval(before, after, CTX, OWNER, True)
            self.assertEqual(result['interval_unavailable_reason'], reason)
            self.assertTrue(all(row['compaction_counts']['memory_compactions']['value'] is None for row in result['databases']))

    def test_image_open_epoch_and_missing_database_disable_deltas(self):
        after = endpoint(True)
        after['response']['snapshot']['process']['image_epoch'] = 'b' * 64
        result = M.interval(endpoint(), after, CTX, OWNER, True)
        self.assertEqual(result['interval_unavailable_reason'], 'PROCESS_IMAGE_CHANGED')
        after = endpoint(True)
        after['response']['snapshot']['databases'][0]['open_epoch'] = 'f' * 64
        self.assertEqual(M.interval(endpoint(), after, CTX, OWNER, True)['databases'][0]['database_unavailable_reason'], 'DATABASE_REOPENED')
        after = endpoint(True)
        after['response']['snapshot']['databases'][0].update(status='UNAVAILABLE', unavailable_reason='DATABASE_CLOSED', compaction_counts=None, levels=None)
        self.assertEqual(M.interval(endpoint(), after, CTX, OWNER, True)['databases'][0]['database_unavailable_reason'], 'AFTER_DATABASE_UNAVAILABLE')
        result = M.interval(endpoint(index_enabled=False), endpoint(True, index_enabled=False), CTX, OWNER, False)
        self.assertEqual(result['databases'][3]['database_unavailable_reason'], 'INDEXER_DISABLED')

    def test_changed_or_absent_returned_level_coverage_is_null(self):
        for mutation in ['grow', 'shrink', 'empty']:
            before, after = endpoint(), endpoint(True)
            first = before['response']['snapshot']['databases'][0]
            last = after['response']['snapshot']['databases'][0]
            if mutation == 'grow': last['levels'].append({**last['levels'][0], 'level': '1'})
            if mutation == 'shrink': last['levels'] = []
            if mutation == 'empty': first['levels'] = last['levels'] = []
            row = M.interval(before, after, CTX, OWNER, True)['databases'][0]
            self.assertIsNone(row['levels'])
            self.assertEqual(row['levels_unavailable_reason'], 'NO_RETURNED_LEVEL_COVERAGE' if mutation == 'empty' else 'LEVEL_CENSUS_CHANGED')
            self.assertEqual(row['compaction_counts']['memory_compactions']['value'], '2')

    def test_counter_decrease_or_wrap_is_never_negative_or_zero(self):
        before, after = endpoint(), endpoint(True)
        before['response']['snapshot']['databases'][0]['compaction_counts']['memory_compactions'] = str(M.U32)
        after['response']['snapshot']['databases'][0]['levels'][0]['compaction_read_bytes'] = '1'
        row = M.interval(before, after, CTX, OWNER, True)['databases'][0]
        self.assertEqual(row['compaction_counts']['memory_compactions'], M.missing('COUNTER_DECREASE_OR_WRAP'))
        self.assertEqual(row['levels'][0]['compaction_read_bytes'], M.missing('COUNTER_DECREASE_OR_WRAP'))
        self.assertEqual(row['levels'][0]['compaction_write_bytes']['value'], '7')

    def test_late_request_retains_actual_time_only_as_timeout(self):
        value = endpoint()
        value['request_finished_ns'] = str(int(value['request_deadline_ns']) + 1)
        with self.assertRaisesRegex(M.Invalid, 'LATE_RESPONSE_REFUSED'):
            M.project_endpoint(value, CTX, OWNER, True)
        value.update(response=None, unavailable_reason='REQUEST_TIMEOUT')
        self.assertEqual(M.project_endpoint(value, CTX, OWNER, True), value)
        self.assertIsNone(M.interval(value, endpoint(True), CTX, OWNER, True)['databases'][0]['levels'])

    def test_real_private_socket_framing_and_peer_credentials(self):
        with LocalPeer() as peer:
            refused = M.read_endpoint('//' + str(peer.run).lstrip('/'), 'v000', CTX, peer.owner, REQUEST_ID, True)
            self.assertEqual(refused['unavailable_reason'], 'GUARD_DIRECTORY_UNAVAILABLE')
            self.assertIsNone(peer.received)
            result = peer.read()
            self.assertIsNone(result['unavailable_reason'])
            self.assertEqual(result['peer_process'], peer.owner)
            self.assertEqual(peer.received, M.request(CTX, REQUEST_ID))
            self.assertNotIn(str(peer.run), json.dumps(result))
            self.assertEqual(peer.failures, [])

    def test_kernel_peer_pid_refuses_inconsistent_process_observation(self):
        with LocalPeer() as peer:
            wrong = {**peer.owner, 'pid': str(int(peer.owner['pid']) + 1000000)}
            original = M._proc_identity
            def observed(pid):
                return wrong if pid == int(wrong['pid']) else original(pid)
            with mock.patch.object(M, '_proc_identity', side_effect=observed):
                result = peer.read(wrong)
            self.assertEqual(result['unavailable_reason'], 'PEER_IDENTITY_MISMATCH')
            self.assertIsNone(result['response'])
            self.assertIsNone(peer.received)

    def test_socket_permissions_symlink_and_run_context_refuse(self):
        for mutation in ['mode', 'symlink', 'run_context']:
            with LocalPeer() as peer:
                if mutation == 'mode': os.chmod(peer.address, 0o660)
                if mutation == 'symlink':
                    os.rename('sync-control.sock', 'saved-synthetic.sock', src_dir_fd=peer.directory, dst_dir_fd=peer.directory)
                    os.symlink('saved-synthetic.sock', 'sync-control.sock', dir_fd=peer.directory)
                if mutation == 'run_context':
                    value = json.loads((peer.run / 'RUN-SENTINEL.json').read_bytes())
                    value['run_id'] = 'f' * 32
                    (peer.run / 'RUN-SENTINEL.json').write_bytes(raw(value))
                result = peer.read()
                self.assertIsNotNone(result['unavailable_reason'])
                self.assertIsNone(result['response'])
                self.assertIsNone(peer.received)

    def test_response_frame_and_schema_failures_are_bounded_redacted(self):
        malformed = [(struct.pack('>I', 65537),), (struct.pack('>I', 0),),
            (struct.pack('>I', 9), b'{}'), (struct.pack('>I', 2), b'{}', b'x'),
            (struct.pack('>I', len(PUBLIC_CANARY)), PUBLIC_CANARY.encode('ascii'))]
        for frame in malformed:
            with self.subTest(frame_kind=malformed.index(frame)), LocalPeer(reply=frame) as peer:
                result = peer.read()
                self.assertEqual(result['unavailable_reason'], 'INVALID_NATIVE_STORAGE_EVIDENCE')
                self.assertIsNone(result['response'])
                self.assertNotIn(PUBLIC_CANARY, json.dumps(result))

    def test_absolute_two_second_deadline_keeps_timeout_censored(self):
        with LocalPeer(stall=True) as peer:
            result = peer.read()
            self.assertEqual(result['unavailable_reason'], 'REQUEST_TIMEOUT')
            self.assertIsNone(result['response'])
            self.assertEqual(int(result['request_deadline_ns']) - int(result['request_started_ns']), 2_000_000_000)
            self.assertGreaterEqual(int(result['request_finished_ns']), int(result['request_started_ns']))
            self.assertEqual(M.project_endpoint(result, CTX, peer.owner, True), result)


if __name__ == '__main__':
    unittest.main()
