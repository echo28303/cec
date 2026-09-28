"""Public inert W07 relay contract fixtures; no child processes or CEC inputs."""
import importlib.util
import json
from pathlib import Path
import time
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'scripts/cec-w07-barrier-peer.py'
spec = importlib.util.spec_from_file_location('w07_barrier_peer_contract', SOURCE)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
NS = types.SimpleNamespace


def driver():
    return {'pid': 321, 'uid': __import__('os').geteuid(), 'start_ticks': 44,
            'executable_sha256': 'a' * 64, 'pid_namespace_inode': 11,
            'time_namespace_inode': 22}


def process(value=None):
    value = value or driver()
    return {'pid': value['pid'], 'start_ticks': value['start_ticks'],
            'executable_sha256': value['executable_sha256'],
            'pid_namespace_inode': value['pid_namespace_inode'],
            'time_namespace_inode': value['time_namespace_inode']}


class ByteStream:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def recv(self, maximum):
        if not self.chunks:
            return b''
        raw = self.chunks.pop(0)
        self.chunks[:0] = [raw[maximum:]] if len(raw) > maximum else []
        return raw[:maximum]


class FakeLine:
    def __init__(self, responses=(), send_error=None):
        self.responses = list(responses)
        self.sent = []
        self.send_error = send_error
        self.reader, self.writer = 7, 8

    def send(self, value):
        self.sent.append(value)
        if self.send_error is not None:
            raise self.send_error

    def receive(self, _seconds):
        return self.responses.pop(0)


class StreamOwner:
    def __init__(self, name, owner, events, fail=False):
        self.name, self.owner, self.events = name, owner, events
        self.closed, self.fail = False, fail

    def close(self):
        self.events.append((self.name, self.owner.stdin, self.owner.stdout))
        self.closed = True
        if self.fail:
            raise OSError('synthetic close failure')


def fake_state():
    now = time.monotonic_ns()
    S = NS(PLAN={'work_deadline_ns': now + 120 * 10**9,
                 'stop_deadline_ns': now + 180 * 10**9},
           CALL_DEADLINE_NS=None, now_ns=time.monotonic_ns,
           remaining=lambda seconds, cleanup=False: seconds)
    return S


class DriverIdentityContract(unittest.TestCase):
    def setUp(self):
        self.value = driver()
        self.actual = process(self.value)
        self.namespaces = {'net': 4, 'user': 5, 'pid': 11, 'time': 22}

    def validate(self, candidate):
        with patch.object(M, '_process', return_value=self.actual):
            return M._validate_driver(fake_state(), NS(), candidate, self.namespaces)

    def test_complete_live_identity_and_native_bounding_set_are_accepted(self):
        self.assertEqual(self.validate(self.value), self.actual)

    def test_wrong_pid_start_executable_pid_namespace_and_time_namespace_are_rejected(self):
        changes = [
            ('pid', 322), ('start_ticks', 45), ('executable_sha256', 'b' * 64),
            ('pid_namespace_inode', 12), ('time_namespace_inode', 23),
        ]
        for field, replacement in changes:
            with self.subTest(field=field):
                changed = dict(self.value)
                changed[field] = replacement
                with self.assertRaises(M.Failure):
                    self.validate(changed)

    def test_wrong_uid_and_incomplete_or_extra_identity_fields_are_rejected(self):
        changed = dict(self.value, uid=self.value['uid'] + 1)
        with self.assertRaisesRegex(M.Failure, 'W07_DRIVER_UID'):
            self.validate(changed)
        for changed in ({k: v for k, v in self.value.items() if k != 'start_ticks'},
                        dict(self.value, injected=True)):
            with self.assertRaises(M.Failure):
                self.validate(changed)


class CapabilityContract(unittest.TestCase):
    def status(self, **changes):
        rows = {'CapInh': '0000000000000000', 'CapPrm': '0000000000000000',
                'CapEff': '0000000000000000', 'CapAmb': '0000000000000000',
                'CapBnd': '00000000ffffffff', 'NoNewPrivs': '1'}
        rows.update(changes)
        return ''.join(f'{key}:\t{value}\n' for key, value in rows.items()).encode()

    def check(self, raw, *, require_bounding=False):
        S = NS(mod=lambda _name: NS(small=lambda _path, _maximum: raw))
        return M._capabilities(S, 321, require_bounding=require_bounding)

    def test_driver_may_keep_its_native_bounding_set_but_helper_may_not(self):
        self.check(self.status(), require_bounding=False)
        with self.assertRaisesRegex(M.Failure, 'W07_PEER_CAPABILITIES'):
            self.check(self.status(), require_bounding=True)

    def test_driver_permitted_capability_or_missing_no_new_privileges_is_rejected(self):
        for rows in (self.status(CapEff='0000000000000001'),
                     self.status(NoNewPrivs='0')):
            with self.subTest(rows=rows):
                with self.assertRaises(M.Failure):
                    self.check(rows, require_bounding=False)


class FrameAndOrderContract(unittest.TestCase):
    def test_notice_requires_one_bounded_line_with_exact_schema_and_ready_digest(self):
        S = fake_state()
        S.parsed = lambda raw, _maximum: json.loads(raw)
        valid = b'{"ready_sha256":"' + b'a' * 64 + b'","schema":"' + M.READY_NOTICE.encode() + b'"}\n'
        self.assertIsNone(M._recv_notice(ByteStream([valid]), S, 'a' * 64,
                                         S.PLAN['work_deadline_ns']))
        bad = [b'', valid[:-1], valid.replace(b'a' * 64, b'b' * 64),
               valid + b'\n',
               valid[:-2] + b',"extra":true}\n',
               b'x' * (M.MAX_NOTICE + 1)]
        for raw in bad:
            with self.subTest(length=len(raw)):
                with self.assertRaises(M.Failure):
                    M._recv_notice(ByteStream([raw]), S, 'a' * 64,
                                   S.PLAN['work_deadline_ns'])

    def test_close_frame_is_accepted_only_as_exact_phase_bound_control(self):
        self.assertTrue(M._close_request({'schema': M.CONTROL, 'op': 'close',
                                         'ready_sha256': None}, None))
        self.assertTrue(M._close_request({'schema': M.CONTROL, 'op': 'close',
                                           'ready_sha256': 'a' * 64}, 'a' * 64))
        self.assertFalse(M._close_request({'schema': M.CONTROL, 'op': 'release'}, 'a' * 64))
        for bad in ({'schema': M.CONTROL, 'op': 'close', 'ready_sha256': 'b' * 64},
                    {'schema': M.CONTROL, 'op': 'close', 'ready_sha256': 'a' * 64,
                     'extra': True}):
            with self.subTest(bad=bad), self.assertRaises(M.Failure):
                M._close_request(bad, 'a' * 64)

    def peer(self, responses):
        value = object.__new__(M.Peer)
        value.S, value.B = fake_state(), NS()
        value.deadline_ns = value.S.PLAN['work_deadline_ns']
        value.identity = {'pid': 99}
        value.namespaces = {'net': 4, 'user': 5, 'pid': 11, 'time': 22}
        value.item, value.argv, value.closed = object(), ['python'], False
        value.line = FakeLine(responses)
        value.connected, value.released = False, False
        value.driver, value.ready_sha = None, None
        value.check = lambda: dict(value.identity)
        return value

    def test_connect_release_once_and_exact_order(self):
        d = driver()
        line = FakeLine([{'schema': M.CONTROL, 'status': 'CONNECTED',
                          'peer': [d['pid'], d['uid'], __import__('os').getegid()]},
                         {'schema': M.CONTROL, 'status': 'RELEASED',
                          'sent_monotonic_ns': time.monotonic_ns() - 20,
                          'finished_monotonic_ns': time.monotonic_ns() - 10}])
        value = self.peer([])
        value.line = line
        with patch.object(M, '_validate_driver', return_value=process(d)):
            self.assertEqual(value.connect(d, 'a' * 64, 4),
                             (d['pid'], d['uid'], __import__('os').getegid()))
            command = {'schema': M.BARRIER, 'command': 'release',
                       'ready_sha256': 'a' * 64, 'start_monotonic_ns': 12345}
            timing = value.release(command, 4)
        self.assertLessEqual(timing['sent_monotonic_ns'], timing['finished_monotonic_ns'])
        self.assertEqual([row['op'] for row in line.sent], ['connect', 'release'])
        self.assertEqual(line.sent[1]['command'], command)
        with self.assertRaisesRegex(M.Failure, 'W07_PEER_CONNECT_ONCE'):
            with patch.object(M, '_validate_driver', return_value=process(d)):
                value.connect(d, 'a' * 64, 4)
        with self.assertRaisesRegex(M.Failure, 'W07_PEER_RELEASE_ORDER'):
            value.release(command, 4)

    def test_release_before_connect_and_bad_or_repeated_control_responses_fail(self):
        value = self.peer([])
        command = {'schema': M.BARRIER, 'command': 'release',
                   'ready_sha256': 'a' * 64, 'start_monotonic_ns': 12345}
        with self.assertRaisesRegex(M.Failure, 'W07_PEER_RELEASE_ORDER'):
            value.release(command, 4)
        d = driver()
        value.line = FakeLine([{'schema': M.CONTROL, 'status': 'CONNECTED', 'peer': [9, 9, 9]}])
        with patch.object(M, '_validate_driver', return_value=process(d)):
            with self.assertRaisesRegex(M.Failure, 'W07_PEER_CREDENTIALS'):
                value.connect(d, 'a' * 64, 4)
        value = self.peer([{'schema': M.CONTROL, 'status': 'CONNECTED', 'peer': [9, 9, 9],
                            'extra': True}])
        with patch.object(M, '_validate_driver', return_value=process(d)):
            with self.assertRaisesRegex(M.Failure, 'W07_PEER_CONNECT_FRAME'):
                value.connect(d, 'a' * 64, 4)


class CloseoutContract(unittest.TestCase):
    def already_reaped_peer(self, code):
        value = object.__new__(M.Peer)
        value.S = fake_state()
        value.S.reap = Mock(side_effect=AssertionError('already reaped'))
        value.item = {'child': NS(returncode=code, stdin=None, stdout=None),
                      'record': {'reaped': True, 'exit_code': code},
                      'stderr': NS(fileno=lambda: 99), 'line': None}
        value.line, value.closed, value.ready_sha = None, False, None
        return value

    def test_already_reaped_child_must_have_zero_exit_and_empty_stderr(self):
        with patch.object(M.os, 'fstat', return_value=NS(st_size=0)):
            good = self.already_reaped_peer(0)
            good.close()
            good.close()
            good.S.reap.assert_not_called()
            with self.assertRaisesRegex(M.Failure, 'W07_PEER_EXIT'):
                self.already_reaped_peer(7).close()
        with patch.object(M.os, 'fstat', return_value=NS(st_size=1)):
            with self.assertRaisesRegex(M.Failure, 'W07_PEER_STDERR'):
                self.already_reaped_peer(0).close()

    def test_reaped_record_cannot_disagree_with_observed_returncode(self):
        value = self.already_reaped_peer(0)
        value.item['record']['exit_code'] = 3
        with self.assertRaisesRegex(M.Failure, 'W07_PEER_EXIT'):
            value.close()

    def test_detaches_pipe_ownership_before_closing_and_does_not_retry(self):
        events = []
        child = NS(stdin=None, stdout=None)
        child.stdin = StreamOwner('stdin', child, events)
        child.stdout = StreamOwner('stdout', child, events, fail=True)
        line = NS(reader=7, writer=8)
        item = {'child': child, 'line': line}
        error = M._close_once(item)
        self.assertIsInstance(error, OSError)
        self.assertIsNone(item['line'])
        self.assertIsNone(line.reader)
        self.assertIsNone(line.writer)
        self.assertIsNone(child.stdin)
        self.assertIsNone(child.stdout)
        self.assertEqual(len(events), 2)
        self.assertTrue(all(stdin is None and stdout is None for _, stdin, stdout in events))
        self.assertIsNone(M._close_once(item))
        self.assertEqual(len(events), 2)

    def test_close_preserves_send_error_and_is_idempotent_after_secondary_close_errors(self):
        events = []
        child = NS(returncode=None, stdin=None, stdout=None)
        child.stdin = StreamOwner('stdin', child, events)
        child.stdout = StreamOwner('stdout', child, events, fail=True)
        item = {'child': child, 'record': {'reaped': False}, 'line': None}
        line = FakeLine(send_error=M.Failure('W07_ORIGINAL_CLOSE_SEND'))
        item['line'] = line
        S = fake_state()
        S.remaining = lambda _seconds, cleanup=False: 0.1
        def fail_reap(_item, _until):
            raise M.Failure('W07_SECONDARY_REAP')
        S.reap = fail_reap
        value = object.__new__(M.Peer)
        value.S, value.item, value.line, value.closed = S, item, line, False
        value.ready_sha = 'a' * 64
        with self.assertRaisesRegex(M.Failure, 'W07_ORIGINAL_CLOSE_SEND'):
            value.close()
        self.assertTrue(value.closed)
        self.assertEqual(len(line.sent), 1)
        self.assertEqual(len(events), 2)
        self.assertIsNone(child.stdin)
        self.assertIsNone(child.stdout)
        value.close()
        self.assertEqual(len(line.sent), 1)
        self.assertEqual(len(events), 2)


if __name__ == '__main__':
    unittest.main()
