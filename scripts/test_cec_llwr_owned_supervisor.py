"""Python-only LLWR supervisor component and isolated lifecycle regressions.

Run with CEC_SUPERVISOR_REPAIR_QUALIFY=1. No native fixtures, wallet state or
network access are used. Process fixtures require explicit qualification.
"""
import errno
import importlib.util
import json
import time
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

S = None


def load_candidate():
    spec = importlib.util.spec_from_file_location('cec_llwr_owned_supervisor',
                                                Path(__file__).with_name('cec-llwr-owned-supervisor.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_owner():
    owner = S.Owner.__new__(S.Owner)
    owner.known = {}
    owner.observed = 0
    owner.retired = 0
    owner.reaped_count = 0
    owner.reaped = []
    owner.reserve_fd = None
    return owner


def row(pid, start=1, state='S'):
    return {'pid': pid, 'start': start, 'uid': os.getuid(), 'state': state,
            'ppid': os.getpid(), 'group': pid, 'session': pid}


class MetadataLimitRegressions(unittest.TestCase):
    def test_default_read_and_pin_accept_large_complete_receipts(self):
        with tempfile.TemporaryDirectory(prefix='llwr-public-metadata-') as directory:
            path = Path(directory) / 'receipt.json'
            prefix, suffix = b'{"public_fixture":"', b'"}'
            for size in (9 * 1024**2, 16 * 1024**2):
                with self.subTest(size=size):
                    raw = prefix + b'x' * (size - len(prefix) - len(suffix)) + suffix
                    path.write_bytes(raw)
                    path.chmod(0o600)
                    value, digest = S.read_json(path, mode=0o600)
                    observed, count = S.observe(path, mode=0o600)
                    self.assertEqual((observed, count), (digest, size))
                    self.assertEqual(len(value['public_fixture']), size - len(prefix) - len(suffix))

    def test_default_read_and_pin_refuse_above_new_finite_limit(self):
        with tempfile.TemporaryDirectory(prefix='llwr-public-metadata-') as directory:
            path = Path(directory) / 'oversized.json'
            with path.open('wb') as stream:
                stream.truncate(16 * 1024**2 + 1)
            path.chmod(0o600)
            with self.assertRaisesRegex(S.Refused, '^JSON_METADATA$'):
                S.read_json(path, mode=0o600)
            with self.assertRaisesRegex(S.Refused, '^PIN_METADATA$'):
                S.observe(path, mode=0o600)

    def test_json_permission_and_duplicate_checks_remain(self):
        with tempfile.TemporaryDirectory(prefix='llwr-public-metadata-') as directory:
            path = Path(directory) / 'receipt.json'
            path.write_text('{"public_fixture":1,"public_fixture":2}')
            path.chmod(0o400)
            with self.assertRaisesRegex(S.Refused, '^JSON_MODE$'):
                S.read_json(path, mode=0o600)
            with self.assertRaisesRegex(S.Refused, '^JSON_DUPLICATE$'):
                S.read_json(path, mode=0o400)


class ProcObservationRegressions(unittest.TestCase):
    def test_vanished_task_enumeration_esrch_is_absent(self):
        with patch.object(Path, 'iterdir', side_effect=ProcessLookupError(errno.ESRCH, 'fixture')):
            self.assertEqual(S.direct_children(41), set())

    def test_vanished_task_children_esrch_preserves_other_children(self):
        tasks = [Path('/proc/41/task/41'), Path('/proc/41/task/42')]
        with patch.object(Path, 'iterdir', return_value=iter(tasks)), \
                patch.object(Path, 'read_bytes', side_effect=[ProcessLookupError(errno.ESRCH, 'fixture'), b'51 52']):
            self.assertEqual(S.direct_children(41), {51, 52})

    def test_task_census_permission_errors_still_propagate(self):
        with patch.object(Path, 'iterdir', side_effect=PermissionError(errno.EACCES, 'fixture')):
            with self.assertRaises(PermissionError):
                S.direct_children(41)
        with patch.object(Path, 'iterdir', return_value=iter([Path('/proc/41/task/41')])), \
                patch.object(Path, 'read_bytes', side_effect=PermissionError(errno.EACCES, 'fixture')):
            with self.assertRaises(PermissionError):
                S.direct_children(41)

    def test_real_disappeared_proc_inode_never_becomes_foreign_or_owned(self):
        # Retain a real lookup's inode across exit/getattr. Only the scheduling
        # seam is injected: the root UID comes from the actual kernel, not a
        # fabricated stat result. This does not prove historical causation.
        child = subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.buffer.read(1)'],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        directory = Path('/proc') / str(child.pid)
        fd = None
        try:
            before = S.proc(child.pid)
            self.assertEqual(before['ppid'], os.getpid())
            self.assertEqual(before['uid'], os.getuid())
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            actual = Path.stat
            observed = []
            def exited_lookup(path, *args, **kwargs):
                if path == directory:
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=3), 0)
                    info = os.fstat(fd)
                    observed.append(info.st_uid)
                    return info
                return actual(path, *args, **kwargs)
            owner = fake_owner()
            with patch.object(Path, 'stat', exited_lookup), \
                    patch.object(S.os, 'pidfd_open') as opened, \
                    patch.object(S.signal, 'pidfd_send_signal') as sent:
                self.assertIsNone(owner.acquire(child.pid))
                owner.send_known(signal.SIGKILL)
            self.assertEqual(observed, [0])
            opened.assert_not_called()
            sent.assert_not_called()
            self.assertFalse(owner.known)
        finally:
            if child.stdin is not None and not child.stdin.closed:
                child.stdin.close()
            child.wait(timeout=3)
            if fd is not None:
                os.close(fd)

    def test_live_wrong_owner_is_still_refused_before_pidfd_acquisition(self):
        pid = os.getpid()
        actual = Path.stat
        directory = Path('/proc') / str(pid)
        def foreign(path, *args, **kwargs):
            return (SimpleNamespace(st_uid=os.getuid() + 1) if path == directory
                    else actual(path, *args, **kwargs))
        with patch.object(Path, 'stat', foreign), patch.object(S.os, 'pidfd_open') as opened:
            with self.assertRaisesRegex(S.Refused, '^PROC_OWNER$'):
                fake_owner().acquire(pid)
        opened.assert_not_called()

    def test_real_live_foreign_owner_is_still_refused(self):
        if Path('/proc/1').stat().st_uid == os.getuid():
            self.skipTest('PID1 is not a foreign owner on this host')
        with patch.object(S.os, 'pidfd_open') as opened, \
                patch.object(S.signal, 'pidfd_send_signal') as sent:
            with self.assertRaisesRegex(S.Refused, '^PROC_OWNER$'):
                fake_owner().acquire(1)
        opened.assert_not_called()
        sent.assert_not_called()

    def test_owner_mismatch_with_unreadable_identity_never_authorizes_handle(self):
        raw = Path('/proc/self/stat').read_text()
        with patch.object(Path, 'read_text', side_effect=[raw, PermissionError]), \
                patch.object(Path, 'stat', return_value=SimpleNamespace(st_uid=os.getuid() + 1)), \
                patch.object(S.os, 'pidfd_open') as opened:
            with self.assertRaises(PermissionError):
                fake_owner().acquire(os.getpid())
        opened.assert_not_called()

    def test_pid_reuse_after_owner_mismatch_remains_refused(self):
        raw = Path('/proc/self/stat').read_text()
        fields = raw[raw.rfind(')') + 2:].split()
        fields[19] = str(int(fields[19]) + 1)
        reused = raw[:raw.rfind(')') + 2] + ' '.join(fields)
        with patch.object(Path, 'read_text', side_effect=[raw, reused]), \
                patch.object(Path, 'stat', return_value=SimpleNamespace(st_uid=os.getuid() + 1)), \
                patch.object(S.os, 'pidfd_open') as opened:
            with self.assertRaisesRegex(S.Refused, '^PROC_OWNER$'):
                fake_owner().acquire(os.getpid())
        opened.assert_not_called()


class OwnershipRegressions(unittest.TestCase):
    def test_2048_sequential_identities_do_not_accumulate_handles(self):
        owner = fake_owner()
        current = [row(41)]
        exited = set()
        opened = []
        closed = []
        def open_fd(_pid):
            fd = 100 + len(opened)
            opened.append(fd)
            return fd
        with patch.object(S, 'proc', side_effect=lambda _pid: dict(current[0])), \
                patch.object(S.os, 'pidfd_open', side_effect=open_fd), \
                patch.object(S.os, 'close', side_effect=closed.append), \
                patch.object(S.Owner, 'exited', side_effect=lambda fd: fd in exited):
            for generation in range(2048):
                current[0] = row(41, generation + 1)
                owner.acquire(41)
                self.assertEqual(len(owner.known), 1)
                exited.add(opened[-1])
                owner.retire()
                self.assertFalse(owner.known)
        self.assertEqual(owner.observed, 2048)
        self.assertEqual(owner.retired, 2048)
        self.assertEqual(closed, opened)

    def test_actual_concurrency_cap_refuses_before_fd_open(self):
        owner = fake_owner()
        owner.MAX_LIVE = 4
        with patch.object(S, 'proc', side_effect=lambda pid: row(pid)), \
                patch.object(S.os, 'pidfd_open', side_effect=lambda pid: pid + 100) as opened, \
                patch.object(S.Owner, 'exited', return_value=False):
            for pid in range(1, 5):
                owner.acquire(pid)
            with self.assertRaisesRegex(S.Refused, '^LIVE_DESCENDANT_BOUND$'):
                owner.acquire(5)
            self.assertEqual(opened.call_count, 4)
            self.assertEqual(len(owner.known), 4)

    def test_emfile_uses_one_reserved_descriptor(self):
        owner = fake_owner()
        owner.reserve_fd = 9
        with patch.object(S, 'proc', return_value=row(41)), \
                patch.object(S.os, 'pidfd_open', side_effect=[OSError(errno.EMFILE, 'private'), 10]), \
                patch.object(S.os, 'close') as closed, \
                patch.object(S.Owner, 'exited', return_value=False):
            owner.acquire(41)
            closed.assert_called_once_with(9)
            self.assertIsNone(owner.reserve_fd)
            self.assertEqual(owner.known[(41, 1)]['fd'], 10)

    def test_fd_acquisition_failure_does_not_discard_existing_handles(self):
        owner = fake_owner()
        owner.known[(40, 1)] = dict(row(40), fd=8)
        with patch.object(S, 'proc', return_value=row(41)), \
                patch.object(S.os, 'pidfd_open', side_effect=OSError(errno.ENFILE, 'private')), \
                patch.object(S.Owner, 'exited', return_value=False), \
                patch.object(S.signal, 'pidfd_send_signal') as sent:
            with self.assertRaisesRegex(S.Refused, '^PIDFD_ACQUISITION_FAILED$'):
                owner.acquire(41)
            owner.send_known(signal.SIGKILL)
            sent.assert_called_once_with(8, signal.SIGKILL)

    def test_pid_reuse_between_observation_and_acquisition_closes_without_signal(self):
        owner = fake_owner()
        with patch.object(S, 'proc', side_effect=[row(41, 1), row(41, 2)]), \
                patch.object(S.os, 'pidfd_open', return_value=10), \
                patch.object(S.os, 'close') as closed, \
                patch.object(S.signal, 'pidfd_send_signal') as sent:
            self.assertIsNone(owner.acquire(41))
            owner.send_known(signal.SIGKILL)
            closed.assert_called_once_with(10)
            sent.assert_not_called()
            self.assertFalse(owner.known)

    def test_reused_parent_cannot_authorize_unrelated_child(self):
        owner = fake_owner()
        owner.known[(40, 1)] = dict(row(40), fd=8)
        child = dict(row(41), ppid=40)
        with patch.object(S, 'proc', side_effect=[child, child, row(40, 2)]), \
                patch.object(S.os, 'pidfd_open', return_value=10), \
                patch.object(S.os, 'close') as closed, \
                patch.object(S.Owner, 'exited', return_value=False):
            self.assertIsNone(owner.acquire(41, expected_parent=40, parent_key=(40, 1)))
            closed.assert_called_once_with(10)
            self.assertNotIn((41, 1), owner.known)

    def test_unrelated_child_parent_is_refused_before_fd_open(self):
        owner = fake_owner()
        with patch.object(S, 'proc', return_value=dict(row(41), ppid=123)), \
                patch.object(S.os, 'pidfd_open') as opened:
            self.assertIsNone(owner.acquire(41, expected_parent=os.getpid()))
            opened.assert_not_called()

    def test_omitted_parent_never_authorizes_an_unrelated_same_uid_process(self):
        owner = fake_owner()
        with patch.object(S, 'proc', return_value=dict(row(41), ppid=123)), \
                patch.object(S.os, 'pidfd_open') as opened, \
                patch.object(S.signal, 'pidfd_send_signal') as sent:
            self.assertIsNone(owner.acquire(41))
            owner.send_known(signal.SIGKILL)
            opened.assert_not_called()
            sent.assert_not_called()
            self.assertFalse(owner.known)

    def test_recursive_acquisition_requires_matching_authenticated_parent_key(self):
        owner = fake_owner()
        owner.known[(40, 1)] = dict(row(40), fd=8)
        with patch.object(S, 'proc') as observed, patch.object(S.os, 'pidfd_open') as opened:
            for key in (None, (41, 1), (40, 2)):
                self.assertIsNone(owner.acquire(42, expected_parent=40, parent_key=key))
            observed.assert_not_called()
            opened.assert_not_called()

    def test_acquisition_refuses_invalid_pid_before_proc_or_pidfd(self):
        owner = fake_owner()
        with patch.object(S, 'proc') as observed, patch.object(S.os, 'pidfd_open') as opened:
            for pid in (0, -1, True, 1.5, '41'):
                with self.assertRaisesRegex(S.Refused, '^PID_IDENTITY_SHAPE$'):
                    owner.acquire(pid)
            observed.assert_not_called()
            opened.assert_not_called()

    def test_uid_change_between_observation_and_acquisition_refuses_handle(self):
        owner = fake_owner()
        again = dict(row(41), uid=os.getuid() + 1)
        with patch.object(S, 'proc', side_effect=[row(41), again]), \
                patch.object(S.os, 'pidfd_open', return_value=10), \
                patch.object(S.os, 'close') as closed:
            self.assertIsNone(owner.acquire(41))
            closed.assert_called_once_with(10)

    def test_retirement_uses_pidfd_exit_not_missing_proc(self):
        owner = fake_owner()
        owner.known[(41, 1)] = dict(row(41), fd=10)
        with patch.object(S, 'proc', side_effect=PermissionError), \
                patch.object(S.Owner, 'exited', return_value=False), \
                patch.object(S.os, 'close') as closed:
            owner.retire()
            self.assertIn((41, 1), owner.known)
            closed.assert_not_called()

    def test_pid_reuse_during_traversal_is_never_followed(self):
        owner = fake_owner()
        owner.known[(41, 1)] = dict(row(41), fd=10)
        def children(pid):
            self.assertEqual(pid, os.getpid())
            return {41}
        with patch.object(S, 'direct_children', side_effect=children), \
                patch.object(S, 'proc', side_effect=[row(41, 1), row(41, 2)]), \
                patch.object(S.Owner, 'exited', return_value=False):
            owner.sweep()

    def test_adopted_reap_preserves_direct_popen_status_and_counts_truthfully(self):
        owner = fake_owner()
        with patch.object(S, 'direct_children', return_value={41, 42, 43}), \
                patch.object(S, 'proc', side_effect=lambda pid: row(pid, state='Z')), \
                patch.object(S.os, 'waitpid', side_effect=lambda pid, _flags: (pid, 9)) as waited:
            owner.reap_adopted(41)
            self.assertEqual(owner.reaped_count, 2)
            self.assertEqual({call.args[0] for call in waited.call_args_list}, {42, 43})
            self.assertEqual(len(owner.reaped), 2)

    def test_close_attempts_every_fd_after_one_close_failure(self):
        owner = fake_owner()
        owner.known = {(41, 1): dict(row(41), fd=10), (42, 1): dict(row(42), fd=11)}
        with patch.object(S.os, 'close', side_effect=[OSError(errno.EBADF, 'private'), None]) as closed:
            with self.assertRaisesRegex(S.Refused, '^PIDFD_CLOSE_FAILED$'):
                owner.close()
            self.assertEqual([call.args[0] for call in closed.call_args_list], [10, 11])


class CleanupRegressions(unittest.TestCase):
    def test_failing_sweep_still_signals_known_and_never_reports_zero(self):
        owner = fake_owner()
        owner.known[(41, 1)] = dict(row(41), fd=10)
        order = []
        now = [0.0]
        def sweep():
            order.append('sweep')
            raise S.Refused('PIDFD_ACQUISITION_FAILED')
        def send(_sig):
            order.append('signal')
        def sleep(duration):
            now[0] += duration
        with patch.object(owner, 'sweep', side_effect=sweep), \
                patch.object(owner, 'send_known', side_effect=send), \
                patch.object(owner, 'retire'), patch.object(owner, 'reap_adopted'), \
                patch.object(S, 'direct_children', return_value={41}), \
                patch.object(S.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(S.time, 'sleep', side_effect=sleep):
            result = S.cleanup(owner, None, 0.05)
        self.assertEqual(order[:3], ['signal', 'sweep', 'signal'])
        self.assertIsNone(result['remaining_owned'])
        self.assertFalse(result['census_complete'])
        self.assertEqual(result['adopted_reaped_count'], 0)
        self.assertIn('PIDFD_ACQUISITION_FAILED', result['errors'])
        self.assertIn('CLEANUP_TIMEOUT', result['errors'])

    def test_empty_known_set_with_incomplete_census_is_not_reaped_zero(self):
        owner = fake_owner()
        now = [0.0]
        with patch.object(owner, 'sweep', side_effect=PermissionError), \
                patch.object(owner, 'send_known'), patch.object(owner, 'retire'), \
                patch.object(owner, 'reap_adopted'), \
                patch.object(S, 'direct_children', return_value=set()), \
                patch.object(S.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(S.time, 'sleep', side_effect=lambda d: now.__setitem__(0, now[0] + d)):
            result = S.cleanup(owner, None, 0.05)
        self.assertIsNone(result['remaining_owned'])
        self.assertFalse(result['census_complete'])
        self.assertIn('CLEANUP_CENSUS_FAILED', result['errors'])

    def test_recovered_census_errors_remain_failure_evidence(self):
        owner = fake_owner()
        now = [0.0]
        with patch.object(owner, 'sweep', side_effect=[S.Refused('PROC_OWNER'), 0]), \
                patch.object(owner, 'send_known'), patch.object(owner, 'retire'), \
                patch.object(owner, 'reap_adopted'), \
                patch.object(S, 'direct_children', return_value=set()), \
                patch.object(S.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(S.time, 'sleep', side_effect=lambda d: now.__setitem__(0, now[0] + d)):
            result = S.cleanup(owner, None, 0.1)
        self.assertEqual(result['remaining_owned'], 0)
        self.assertEqual(result['errors'], ['PROC_OWNER'])

    def test_nonretryable_deadline_unwinds_cleanup_and_preserves_prior_errors(self):
        owner = fake_owner()
        errors = []
        order = []
        now = [0.0]
        sweeps = [0]
        def sweep():
            sweeps[0] += 1
            order.append('sweep')
            if sweeps[0] == 1:
                raise S.Refused('PIDFD_ACQUISITION_FAILED')
            raise S.DeadlineExpired('CLEANUP_TIMEOUT')
        with patch.object(owner, 'sweep', side_effect=sweep), \
                patch.object(owner, 'send_known', side_effect=lambda _sig: order.append('signal')), \
                patch.object(owner, 'retire'), \
                patch.object(owner, 'reap_adopted', side_effect=lambda _pid: order.append('reap')), \
                patch.object(S, 'direct_children', return_value={41}), \
                patch.object(S.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(S.time, 'sleep', side_effect=lambda d: now.__setitem__(0, now[0] + d)):
            with self.assertRaisesRegex(S.DeadlineExpired, '^CLEANUP_TIMEOUT$'):
                S.cleanup(owner, None, 0.1, errors=errors)
        self.assertEqual(errors, ['PIDFD_ACQUISITION_FAILED'])
        self.assertEqual(order, ['signal', 'sweep', 'signal', 'reap', 'signal', 'sweep'])
        self.assertFalse(issubclass(S.DeadlineExpired, Exception))

    def test_supervise_refuses_existing_timer_before_owner_or_launch(self):
        with patch.object(S.signal, 'getitimer', return_value=(1.0, 0.0)), \
                patch.object(S, 'Owner') as owner, patch.object(S.subprocess, 'Popen') as child:
            with self.assertRaisesRegex(S.Refused, '^TIMER_NOT_FRESH$'):
                S.supervise([], {}, Path('/'), Path('/'), 1, 2, publication_seconds=0.5)
            owner.assert_not_called()
            child.assert_not_called()

    def test_execute_refuses_existing_timer_without_replacing_it(self):
        with patch.object(S.signal, 'getitimer', return_value=(1.0, 0.0)), \
                patch.object(S.signal, 'setitimer') as set_timer:
            with self.assertRaisesRegex(S.Refused, '^TIMER_NOT_FRESH$'):
                S.execute(Path('/unused'), Path('/unused'))
            set_timer.assert_not_called()

    def test_refused_error_class_never_includes_private_text(self):
        self.assertEqual(S.error_class(S.Refused('private /path'), 'CLEANUP_FAILED'), 'CLEANUP_FAILED')
        self.assertEqual(S.error_class(OSError('private'), 'CLEANUP_FAILED'), 'CLEANUP_FAILED')

    def test_supervisor_os_error_class_is_closed_and_secret_safe(self):
        exception = ProcessLookupError(errno.ESRCH, 'PRIVATE_SECRET_MESSAGE', '/private/secret/path')
        code = S.error_class(exception, 'SUPERVISOR_INTERRUPTED')
        self.assertEqual(code, 'SUPERVISOR_OS_PROCESS_LOOKUP_ERRNO_3')
        self.assertNotIn('PRIVATE', code)
        self.assertNotIn('/private', code)
        self.assertRegex(code, r'^[A-Z0-9_]{1,80}$')
        self.assertEqual(S.error_class(PermissionError(errno.EACCES, 'secret'),
                                      'SUPERVISOR_INTERRUPTED'),
                         'SUPERVISOR_OS_PERMISSION_ERRNO_13')

    def test_supervisor_os_errno_is_bounded_and_exact_integer(self):
        for number in (None, -1, 4096, True, 'PRIVATE_SECRET_VALUE'):
            with self.subTest(number_type=type(number).__name__):
                exception = OSError('private')
                exception.errno = number
                self.assertEqual(S.error_class(exception, 'SUPERVISOR_INTERRUPTED'),
                                 'SUPERVISOR_OS_ERROR_ERRNO_UNKNOWN')
        for number in (0, 4095):
            exception = OSError('private')
            exception.errno = number
            self.assertEqual(S.error_class(exception, 'SUPERVISOR_INTERRUPTED'),
                             'SUPERVISOR_OS_ERROR_ERRNO_' + str(number))

    def test_supervisor_error_diagnostic_does_not_widen_other_fallbacks(self):
        class PrivateOSSubclass(OSError):
            @property
            def errno(self):
                raise AssertionError('private property must not be read')
        for exception in (RuntimeError('private /path'), PrivateOSSubclass('private /path'),
                          KeyboardInterrupt('private /path')):
            self.assertEqual(S.error_class(exception, 'SUPERVISOR_INTERRUPTED'),
                             'SUPERVISOR_INTERRUPTED')
        self.assertEqual(S.error_class(ProcessLookupError(errno.ESRCH, 'private'), 'CLEANUP_FAILED'),
                         'CLEANUP_FAILED')
        self.assertEqual(S.error_class(S.Refused('OWNER_SIGNAL'), 'SUPERVISOR_INTERRUPTED'), 'OWNER_SIGNAL')
        self.assertEqual(S.error_class(S.DeadlineExpired('WHOLE_TIMEOUT'), 'SUPERVISOR_INTERRUPTED'),
                         'WHOLE_TIMEOUT')


    def test_final_deadline_requires_cleanup_and_publication_reserve(self):
        now = time.monotonic()
        with patch.object(S, 'Owner') as owner, patch.object(S.subprocess, 'Popen') as child:
            for cap in (now + 1, float('nan'), True):
                with self.assertRaisesRegex(S.Refused, '^DEADLINE_CONTRACT$'):
                    S.supervise([], {}, Path('/'), Path('/'), 1, 2,
                                publication_seconds=0.5, whole_deadline=now + 1,
                                final_deadline=cap)
            owner.assert_not_called()
            child.assert_not_called()


class IsolatedLifecycleRegressions(unittest.TestCase):
    def run_worker(self, scenario):
        completed = subprocess.run([sys.executable, __file__, '--worker', scenario],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=20, check=False,
                                   env={'PATH': '/usr/bin:/bin',
                                        'CEC_SUPERVISOR_REPAIR_QUALIFY': '1'})
        logs = os.environ.get('CEC_SUPERVISOR_TEST_LOGS')
        if logs:
            log_dir = Path(logs)
            # A caller-selected fresh directory retains worker failure evidence.
            log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            (log_dir / (scenario + '.stdout')).write_bytes(completed.stdout)
            (log_dir / (scenario + '.stderr')).write_bytes(completed.stderr)
        # Do not dump uncontrolled fixture stderr or process metadata on failure.
        self.assertEqual(completed.returncode, 0, 'ISOLATED_WORKER_FAILED')

    def test_real_thread_children_disappearance_preserves_supervision_and_census(self):
        self.run_worker('thread_children_disappearance')

    def test_escaped_setsid_and_inherited_pipes_are_reaped(self):
        self.run_worker('escaped')

    def test_primary_and_cleanup_errors_both_survive(self):
        self.run_worker('primary_cleanup')

    def test_early_failure_cannot_extend_cleanup_to_whole_deadline(self):
        self.run_worker('early_deadline')

    def test_resource_deadline_stops_later_fsync_and_closes(self):
        self.run_worker('resource_deadline')

    def test_outer_validation_uses_fixed_publication_deadline(self):
        self.run_worker('validation_deadline')


    def test_close_error_survives_later_publication_timeout_and_primary_failure(self):
        self.run_worker('close_then_deadline')

    def test_fsync_error_survives_later_publication_timeout(self):
        self.run_worker('fsync_then_deadline')

    def test_standalone_controller_sigterm_cleans_and_reaps(self):
        self.run_worker('controller_signal')

    def test_pidfd_poll_handles_descriptors_above_fd_setsize(self):
        self.run_worker('high_fd')

    def test_absolute_final_deadline_caps_all_phases(self):
        self.run_worker('absolute_final_deadline')

    def test_ordinary_resource_close_failure_never_claims_complete_closure(self):
        self.run_worker('ordinary_resource_close')

    def test_ordinary_stream_close_failure_never_claims_complete_closure(self):
        self.run_worker('ordinary_stream_close')

    def test_fsync_only_failure_retains_successful_resource_closure(self):
        self.run_worker('fsync_only')


def worker(scenario):
    # These are disposable Python children, never CEC/native processes.
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        os.chmod(out, 0o700)
        env = {'PATH': '/usr/bin:/bin'}
        if scenario == 'thread_children_disappearance':
            # Genuine short-lived threads create and reap descendants while
            # the maintained supervisor enumerates tasks. ESRCH is permitted,
            # not required; deterministic boundary tests establish that repair.
            code = """import subprocess,sys,threading,time
completed=[]
errors=[]
def target():
    try:
        child=subprocess.Popen([sys.executable,'-c','import sys; sys.stdin.buffer.read(1)'],stdin=subprocess.PIPE)
        time.sleep(.01)
        child.stdin.close()
        assert child.wait(timeout=3)==0
        completed.append(1)
    except BaseException:
        errors.append(1)
for batch in range(8):
    threads=[threading.Thread(target=target) for _ in range(2)]
    for thread in threads: thread.start()
    for thread in threads: thread.join(timeout=4)
    assert all(not thread.is_alive() for thread in threads)
assert len(completed)==16 and not errors
print('THREAD_CHILD_FIXTURE_PASS completed=16',flush=True)
"""
            result = S.supervise([sys.executable, '-c', code], env, out, out,
                                 10, 3, publication_seconds=.5)
            assert result['failure'] is None and result['exit_code'] == 0
            assert result['stdout'] == b'THREAD_CHILD_FIXTURE_PASS completed=16\n'
            assert result['cleanup']['remaining_owned'] == 0
            assert result['cleanup']['census_complete'] is True
            assert result['resources_closed'] is True
            assert not S.direct_children(os.getpid())
        elif scenario == 'escaped':
            escaped = "import os,time; os.setsid(); open('escaped-ready','w').write(str(os.getpid())+' '+str(os.getsid(0))+' '+str(os.getsid(os.getppid()))); time.sleep(60)"
            code = ("import os,subprocess,sys,time; "
                    "subprocess.Popen([sys.executable,'-c'," + repr(escaped) + "]); "
                    "end=time.monotonic()+2; "
                    "exec(\"while not os.path.exists('escaped-ready') and time.monotonic()<end: time.sleep(.01)\")")
            result = S.supervise([sys.executable, '-c', code], env, out, out, 5, 4,
                                 publication_seconds=1)
            assert result['failure'] is None
            assert result['exit_code'] == 0
            assert result['cleanup']['remaining_owned'] == 0
            assert result['cleanup']['adopted_reaped_count'] >= 1
            assert not S.direct_children(os.getpid())
            pid, sid, parent_sid = map(int, (out / 'escaped-ready').read_text().split())
            assert pid == sid and sid != parent_sid
            assert S.proc(pid) is None
        elif scenario == 'primary_cleanup':
            def fail(_child):
                raise S.Refused('OUTPUT_BOUND')
            original = S.Owner.sweep
            calls = [0]
            def sweep(owner):
                calls[0] += 1
                if calls[0] > 1:
                    raise S.Refused('PIDFD_ACQUISITION_FAILED')
                return original(owner)
            with patch.object(S.Owner, 'sweep', sweep):
                result = S.supervise([sys.executable, '-c', 'import time; time.sleep(60)'],
                                     env, out, out, 5, 2, after_spawn=fail,
                                     publication_seconds=0.5)
            assert result['primary_failure'] == 'OUTPUT_BOUND'
            assert result['cleanup_failure'] == 'PIDFD_ACQUISITION_FAILED'
            assert result['failure'] == 'OUTPUT_BOUND'
            assert result['cleanup']['remaining_owned'] is None
            assert result['exit_code'] is not None
            assert not S.direct_children(os.getpid())
        elif scenario == 'resource_deadline':
            def expired(_owner):
                raise S.DeadlineExpired('PUBLICATION_TIMEOUT')
            with patch.object(S.Owner, 'close', expired), patch.object(S.os, 'fsync') as fsync:
                result = S.supervise([sys.executable, '-c', 'pass'], env, out, out,
                                     5, 3, publication_seconds=0.5)
            assert result['finalization_failure'] == 'PUBLICATION_TIMEOUT'
            assert result['resources_closed'] is False
            assert fsync.call_count == 0
            assert result['cleanup']['remaining_owned'] == 0
            assert not S.direct_children(os.getpid())
        elif scenario == 'close_then_deadline':
            actual_selector = S.selectors.DefaultSelector
            def bad_selector():
                selector = actual_selector()
                close = selector.close
                def failing_close():
                    close()
                    raise OSError(errno.EIO, 'private')
                selector.close = failing_close
                return selector
            def expired(_owner):
                raise S.DeadlineExpired('PUBLICATION_TIMEOUT')
            def primary(_child):
                raise S.Refused('OUTPUT_BOUND')
            with patch.object(S.selectors, 'DefaultSelector', bad_selector), \
                    patch.object(S.Owner, 'close', expired), patch.object(S.os, 'fsync') as fsync:
                result = S.supervise([sys.executable, '-c', 'import time; time.sleep(60)'],
                                     env, out, out, 5, 3, after_spawn=primary,
                                     publication_seconds=0.5)
            assert result['failure'] == result['primary_failure'] == 'OUTPUT_BOUND'
            assert result['finalization_failure'] == 'RESOURCE_CLOSE_FAILED'
            assert result['finalization_errors'] == ['RESOURCE_CLOSE_FAILED', 'PUBLICATION_TIMEOUT']
            assert not result['resources_closed'] and fsync.call_count == 0
            assert result['cleanup']['remaining_owned'] == 0
            assert not S.direct_children(os.getpid())
        elif scenario == 'fsync_then_deadline':
            with patch.object(S.os, 'fsync', side_effect=[OSError(errno.EIO, 'private'),
                                                      S.DeadlineExpired('PUBLICATION_TIMEOUT')]) as fsync:
                result = S.supervise([sys.executable, '-c', 'pass'], env, out, out,
                                     5, 3, publication_seconds=0.5)
            assert result['failure'] == result['finalization_failure'] == 'FINALIZATION_FAILED'
            assert result['finalization_errors'] == ['FINALIZATION_FAILED', 'PUBLICATION_TIMEOUT']
            assert not result['resources_closed'] and fsync.call_count == 2
            assert result['cleanup']['remaining_owned'] == 0
            assert not S.direct_children(os.getpid())
        elif scenario == 'ordinary_resource_close':
            original_close = S.Owner.close
            def failing_close(owner):
                original_close(owner)
                raise OSError(errno.EIO, 'private')
            with patch.object(S.Owner, 'close', failing_close):
                result = S.supervise([sys.executable, '-c', 'pass'], env, out, out,
                                     5, 3, publication_seconds=0.5)
            assert result['failure'] == result['finalization_failure'] == 'RESOURCE_CLOSE_FAILED'
            assert result['finalization_errors'] == ['RESOURCE_CLOSE_FAILED']
            assert not result['resources_closed']
            assert result['cleanup']['remaining_owned'] == 0
            assert not S.direct_children(os.getpid())
        elif scenario == 'ordinary_stream_close':
            original_fdopen = S.os.fdopen
            class Stream:
                def __init__(self, stream):
                    self.stream = stream
                def __getattr__(self, name):
                    return getattr(self.stream, name)
                def close(self):
                    self.stream.close()
                    raise OSError(errno.EIO, 'private')
            def failing_stream(fd, *args, **kwargs):
                return Stream(original_fdopen(fd, *args, **kwargs))
            with patch.object(S.os, 'fdopen', failing_stream):
                result = S.supervise([sys.executable, '-c', 'pass'], env, out, out,
                                     5, 3, publication_seconds=0.5)
            assert result['failure'] == result['finalization_failure'] == 'RESOURCE_CLOSE_FAILED'
            assert result['finalization_errors'] == ['RESOURCE_CLOSE_FAILED']
            assert not result['resources_closed']
            assert result['cleanup']['remaining_owned'] == 0
            assert not S.direct_children(os.getpid())
        elif scenario == 'fsync_only':
            with patch.object(S.os, 'fsync', side_effect=OSError(errno.EIO, 'private')) as fsync:
                result = S.supervise([sys.executable, '-c', 'pass'], env, out, out,
                                     5, 3, publication_seconds=0.5)
            assert result['failure'] == result['finalization_failure'] == 'FINALIZATION_FAILED'
            assert result['finalization_errors'] == ['FINALIZATION_FAILED']
            assert result['resources_closed'] and fsync.call_count == 2
            assert result['cleanup']['remaining_owned'] == 0
            assert not S.direct_children(os.getpid())
        elif scenario == 'controller_signal':
            def interrupt(_child):
                os.kill(os.getpid(), signal.SIGTERM)
            saved = {sig: signal.getsignal(sig) for sig in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)}
            result = S.supervise([sys.executable, '-c', 'import time; time.sleep(60)'],
                                 env, out, out, 5, 3, after_spawn=interrupt,
                                 publication_seconds=0.5)
            assert result['failure'] == result['primary_failure'] == 'OWNER_SIGNAL'
            assert result['cleanup']['remaining_owned'] == 0
            assert result['resources_closed']
            assert saved == {sig: signal.getsignal(sig) for sig in saved}
            assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
            assert not S.direct_children(os.getpid())
        elif scenario == 'high_fd':
            import resource
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            assert hard == resource.RLIM_INFINITY or hard > 1100
            if soft <= 1100:
                resource.setrlimit(resource.RLIMIT_NOFILE, (2048 if hard == resource.RLIM_INFINITY else min(2048, hard), hard))
            held = []
            try:
                while not held or held[-1] < 1050:
                    held.append(os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC))
                result = S.supervise([sys.executable, '-c', 'pass'], env, out, out,
                                     5, 3, publication_seconds=0.5)
                assert result['failure'] is None and result['exit_code'] == 0
                assert result['cleanup']['remaining_owned'] == 0
                assert result['resources_closed']
                assert not S.direct_children(os.getpid())
            finally:
                for fd in held:
                    os.close(fd)
        elif scenario == 'absolute_final_deadline':
            started = time.monotonic()
            end = started + 0.3
            cap = end + 0.4
            result = S.supervise([sys.executable, '-c', 'import time; time.sleep(60)'],
                                 env, out, out, 1, 3, publication_seconds=0.2,
                                 whole_deadline=end, final_deadline=cap)
            assert result['failure'] == 'WHOLE_TIMEOUT'
            assert result['publication_deadline_monotonic'] <= cap
            assert result['cleanup_deadline_monotonic'] <= cap - 0.2
            assert time.monotonic() < cap + 0.15
            assert result['cleanup']['remaining_owned'] == 0
            assert not S.direct_children(os.getpid())
        elif scenario == 'validation_deadline':
            # execute uses mocked immutable metadata/fixture only; no real charge,
            # native argv, pins, or process launch is performed by this scenario.
            fixture = out / 'fixture'
            fixture.mkdir(mode=0o700)
            for name in ('discovery', 'queue'):
                (fixture / name).mkdir(mode=0o700)
            output = out / 'receipt'
            plan = {'component_id': 'synthetic', 'fixture_plan': {'path': '/synthetic', 'sha256': '0'*64},
                    'rust_build': '0'*64, 'go_build': '0'*64, 'observer_build': '0'*64}
            end = time.monotonic() + 0.08
            supervised = {'publication_deadline_monotonic': end, 'failure': None, 'exit_code': 0,
                          'stdout': b'', 'cleanup': {'remaining_owned': 0},
                          'primary_failure': None, 'cleanup_failure': None,
                          'finalization_failure': None}
            pin_checks = [0]
            def pins(_pins):
                pin_checks[0] += 1
                if pin_checks[0] == 2:
                    time.sleep(1)
            publications = []
            with patch.object(S, 'prepare', return_value=(plan, {}, {}, [], fixture, output, '0'*64, '0'*64)), \
                    patch.object(S, 'verify_pins', side_effect=pins), \
                    patch.object(S, 'supervise', return_value=supervised), \
                    patch.object(S, 'parse_pass', return_value={}), \
                    patch.object(S, 'fixture_logs'), \
                    patch.object(S, 'publish', side_effect=lambda path, _record: publications.append(path.name)):
                try:
                    S.execute(Path('/synthetic-plan'), Path('/synthetic-charge'))
                except S.DeadlineExpired as exc:
                    assert str(exc) == 'PUBLICATION_TIMEOUT'
                else:
                    raise AssertionError('DEADLINE_DID_NOT_UNWIND')
            assert publications == ['once.json', 'launch.json']
            assert time.monotonic() - end < 0.5
        elif scenario == 'early_deadline':
            def fail(_child):
                raise S.Refused('OUTPUT_BOUND')
            result = S.supervise([sys.executable, '-c', 'import time; time.sleep(60)'],
                                 env, out, out, 60, 3, after_spawn=fail,
                                 publication_seconds=0.5)
            assert result['primary_failure'] == 'OUTPUT_BOUND'
            assert result['publication_deadline_monotonic'] < result['whole_deadline_monotonic']
            assert (result['publication_deadline_monotonic']
                    - result['cleanup_deadline_monotonic']) == 0.5
            assert result['elapsed_seconds'] < 4
            assert not S.direct_children(os.getpid())
        else:
            raise AssertionError('UNKNOWN_WORKER')


if __name__ == '__main__':
    if os.environ.get('CEC_SUPERVISOR_REPAIR_QUALIFY') != '1':
        raise SystemExit('QUALIFICATION_NOT_AUTHORIZED_BY_ENVIRONMENT')
    S = load_candidate()
    if len(sys.argv) == 3 and sys.argv[1] == '--worker':
        worker(sys.argv[2])
    else:
        unittest.main()
