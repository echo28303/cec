"""Bounded real-descriptor/child closeout faults; public component evidence only.

Run with the canonical RAM-only wrapper. Each worker isolates signals/reapers.
Public launch fixtures deliberately do not attest namespace entry or native CEC.
"""
import contextlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
import importlib.util


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = load('closeout_public_fixtures', ROOT / 'crates/cec-lab/tests/concurrent_namespace_orchestration.py')
S, C = F.S, F.C
E = load('closeout_exec', ROOT / 'scripts/cec-net-exec.py')


def is_open(fd):
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


def descriptors():
    return {int(fd) for fd in os.listdir('/proc/self/fd') if is_open(int(fd))}


class Fault:
    """Inject exactly one raw-close fault, optionally consuming/reusing its FD."""
    def __init__(self, target, consume=True, reuse=False):
        self.target, self.consume, self.reuse = target, consume, reuse
        self.close, self.calls, self.replacement = os.close, [], None
        self.error = OSError('PUBLIC_CLOSE_FAILURE')

    def __call__(self, fd):
        self.calls.append(fd)
        if fd == self.target and self.calls.count(fd) == 1:
            if self.consume:
                self.close(fd)
            if self.reuse:
                replacement = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
                if replacement != fd:
                    os.dup2(replacement, fd, inheritable=False)
                    self.close(replacement)
                self.replacement = fd
            raise self.error
        self.close(fd)


def caught(call):
    try:
        call()
    except BaseException as error:
        return error
    return None


def prepared():
    net, user = os.open('/proc/self/ns/net', os.O_RDONLY), os.open('/proc/self/ns/user', os.O_RDONLY)
    try:
        return E.NamespaceLaunch(net, user, ['/unused'], 'a' * 64, E.cgroup())
    finally:
        os.close(net)
        os.close(user)


def close_case(kind, consume=True, reuse=False, alias=False, incomplete=False):
    if kind == 'adapter':
        context = prepared()
    else:
        context = S.RetainedNamespaceLaunch.__new__(S.RetainedNamespaceLaunch)
        context.fds = [os.open('/dev/null', os.O_RDONLY), *os.pipe()]
        context.children, context.closed = [], False
    original = list(context.fds)
    if alias:
        context.fds.append(original[0])
    fault = Fault(original[0], consume, reuse)
    if incomplete:
        # A real child and honest incomplete receipt: close must not call wait
        # or claim the child gone, but must release all launcher descriptors.
        child = subprocess.Popen([sys.executable, '-I', '-B', '-c', 'import time;time.sleep(5)'], start_new_session=True)
        cleanup = {'live_members_after': None, 'errors': []}
        C.cleanup_child(child, cleanup)
        cleanup['live_members_after'] = None  # Deliberately incomplete retained census.
        context.children.append({'child': child, 'cleanup': cleanup, 'cleanup_attempted': True})
    else:
        child = None
    try:
        with patch.object(os, 'close', side_effect=fault):
            first = caught(context.close)
            calls_first = list(fault.calls)
            remaining_first = [fd for fd in original[1:] if is_open(fd)]
            second = caught(context.close)
        return {'first_error': type(first).__name__ if first else None,
                'second_error': type(second).__name__ if second else None,
                'remaining_first': remaining_first, 'calls_first': calls_first,
                'target_attempts': fault.calls.count(original[0]),
                'replacement_open': fault.replacement is not None and is_open(fault.replacement),
                'detached': context.fds == [], 'original_count': len(original),
                'child_still_owned': child is None or child.returncode is not None,
                'incomplete_preserved': not incomplete or str(first) == 'NAMESPACE_LAUNCH_CHILDREN_NOT_CLOSED'}
    finally:
        if child is not None and child.returncode is None:
            C.cleanup_child(child, cleanup)


def handshake_close_case():
    value = prepared()
    original = list(value.fds)
    fault = Fault(value.net_fd, reuse=True)
    with patch.object(os, 'close', side_effect=fault):
        first = caught(lambda: value.wait_exec(None, timeout=.02))
        final = caught(value.close)
    return {'first_is_fault': first is fault.error,
            'replacement_open': is_open(fault.replacement),
            'attempts': fault.calls.count(original[0]), 'detached': value.fds == [],
            'remaining': [fd for fd in original[1:] if is_open(fd)],
            'close_failed': final is not None}


def constructor_case(kind):
    fault, opened = None, []
    real_close = os.close
    def fail_close(fd):
        nonlocal fault
        opened.append(fd)
        if fault is None:
            fault = OSError('PUBLIC_CONSTRUCTOR_CLOSE_FAILURE')
            real_close(fd)
            raise fault
        real_close(fd)
    if kind == 'adapter':
        net = os.open('/proc/self/ns/net', os.O_RDONLY)
        try:
            with patch.object(os, 'close', side_effect=fail_close):
                error = caught(lambda: E.NamespaceLaunch(net, net, ['/unused'], 'a' * 64, E.cgroup()))
        finally:
            os.close(net)
        expected = 'NAMESPACE_DESCRIPTOR_IDENTITY'
    else:
        with C.owned_child([sys.executable, '-I', '-B', '-c', 'import time;time.sleep(5)'], subprocess.DEVNULL, subprocess.DEVNULL) as holder:
            images = {'/public/python': S.PYTHON_EXECUTABLE_SHA, '/public/time': S.GNU_TIME_SHA}
            original_close = S.RetainedNamespaceLaunch.close
            def constructor_close(value):
                with patch.object(os, 'close', side_effect=fail_close):
                    return original_close(value)
            # Public source-loader fixture only; real constructor ownership checks.
            with patch.object(S, 'reviewed_source', return_value=(ROOT / 'scripts/cec-net-exec.py').read_bytes()), patch.object(S.RetainedNamespaceLaunch, 'close', constructor_close):
                error = caught(lambda: S.RetainedNamespaceLaunch(holder, service_cgroup=E.cgroup(),
                    python_image='/public/python', time_image='/public/time', executable_hashes=images))
        expected = 'NAMESPACE_LAUNCH_HOLDER_CONTEXT'
    return {'primary': str(error), 'expected': expected,
            'secondary': fault in getattr(error, 'cec_secondary_errors', ()), 'attempts': len(opened)}


def owned_case(directory, case):
    # Public same-namespace launch context: only the context/handshake is a
    # fixture. Popen, held executable, child identity, credentials, private
    # session, cleanup_child and sole accounting reaper are actual operations.
    context = S.RetainedNamespaceLaunch.__new__(S.RetainedNamespaceLaunch)
    context.fds, context.children, context.closed = [], [], False
    context.adapter, context.cgroup = E, E.cgroup()
    context.target = context.namespaces(os.getpid())
    context.affinity = frozenset(os.sched_getaffinity(0))
    context.holder = type('PublicHolder', (), {'pid': os.getpid()})()
    context.holder_identity = E.process_identity(os.getpid())
    context.boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    context.source_path = directory / 'public-fixture.py'
    context.source = b'import ctypes,time\nctypes.CDLL(None).prctl(38,1,0,0,0)\ntime.sleep(5)\n'
    context.python_image = directory / 'python'
    shutil.copyfile(Path(sys.executable).resolve(), context.python_image)
    context.python_image.chmod(0o500)
    context.images = {str(context.python_image): S.PYTHON_EXECUTABLE_SHA}
    context.net_fd = os.open('/proc/self/ns/net', os.O_RDONLY)
    context.user_fd = os.open('/proc/self/ns/user', os.O_RDONLY)
    context.fds = [context.net_fd, context.user_fd]
    context.check_holder = lambda: None  # Explicit public context, not namespace qualification.
    original_prepare, original_verified = E.NamespaceLaunch, E.verified_executable
    saved, primary = {}, RuntimeError('PUBLIC_BODY_OR_HANDSHAKE_FAILURE')
    actual_cleanup = C.cleanup_child
    def prepare(*args):
        value = original_prepare(*args)
        saved['prepared'], saved['prepared_fds'] = value, list(value.fds)
        actual_close = value.close
        def close():
            if case in ('raw-before', 'raw-reuse'):
                fault = Fault(value.fds[0], consume=case != 'raw-before', reuse=case == 'raw-reuse')
                saved['fault'] = fault
                with patch.object(os, 'close', side_effect=fault):
                    actual_close()
            else:
                actual_close()
            if case == 'close-signal':
                os.kill(os.getpid(), signal.SIGTERM)
            if case in ('body', 'handshake', 'cleanup', 'success-close', 'cancel'):
                raise OSError('PUBLIC_PREPARED_CLOSE_FAILURE')
        value.close = close
        def wait(child, timeout):
            if case == 'handshake':
                raise primary
            end = time.monotonic() + min(timeout, 2)
            while time.monotonic() < end:
                if 'NoNewPrivs:\t1' in Path(f'/proc/{child.pid}/status').read_text():
                    return {'public_fixture': True}
                time.sleep(.002)
            raise AssertionError('PUBLIC_READY_TIMEOUT')
        value.wait_exec = wait
        return value
    def verified(*args):
        value = original_verified(*args)
        saved['python_fd'] = value[0]
        return value
    def cleanup(child, receipt):
        if case == 'child-before':
            raise primary
        actual_cleanup(child, receipt)
        if case == 'cleanup':
            raise primary
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, C.request_termination)
    def body():
        with context.owned_child(C, [str(context.python_image)], subprocess.DEVNULL, subprocess.DEVNULL,
                                 deadline_ns=time.monotonic_ns() + 3 * 10**9):
            saved['yielded'] = True
            if case == 'body':
                raise primary
            if case == 'cancel':
                os.kill(os.getpid(), signal.SIGTERM)
    with S.LifecycleAccounting() as accounting:
        with patch.object(E, 'NamespaceLaunch', side_effect=prepare), patch.object(E, 'verified_executable', side_effect=verified), patch.object(C, 'cleanup_child', side_effect=cleanup):
            fault = None
            if case == 'python-close':
                real_close = os.close
                def fail_python(fd):
                    nonlocal fault
                    if fd == saved.get('python_fd'):
                        real_close(fd)
                        fault = OSError('PUBLIC_PYTHON_CLOSE_FAILURE')
                        raise fault
                    real_close(fd)
                with patch.object(os, 'close', side_effect=fail_python):
                    error = caught(body)
            else:
                error = caught(body)
        row = context.children[0]
        initial_receipt = dict(row['cleanup'])
        initial_terminal = row['child'].returncode is not None
        if case == 'child-before':
            saved['incomplete_close_error'] = str(caught(context.close))
            saved['launcher_fds_closed'] = context.fds == []
            # Exact retained handle rescue, separately observed, never promoted
            # into a successful first-pass child/census cleanup.
            actual_cleanup(row['child'], row['cleanup'])
        accounting_result = accounting.finish()
        result = {'primary_preserved': error is primary, 'error': type(error).__name__ if error else None,
            'secondary_count': len(getattr(error, 'cec_secondary_errors', ())),
            'python_closed': not is_open(saved['python_fd']),
            'prepared_closed': all(not is_open(fd) for fd in saved['prepared_fds']),
            'yielded': saved.get('yielded', False), 'children': len(context.children),
            'terminal': row['child'].returncode is not None, 'receipt': row['cleanup'],
            'initial_terminal': initial_terminal, 'initial_receipt': initial_receipt,
            'incomplete_close_error': saved.get('incomplete_close_error'),
            'launcher_fds_closed': saved.get('launcher_fds_closed'),
            'raw_attempts': saved['fault'].calls.count(saved['fault'].target) if 'fault' in saved else None,
            'replacement_open': is_open(saved['fault'].replacement) if case == 'raw-reuse' else None,
            'handshake': row['handshake'], 'accounting_rows': len(accounting.rows),
            'accounting_terminal': [r['terminal'] for r in accounting.rows],
            'cancel_pending': C.TERMINATION_REQUESTED, 'cleanup_depth': C.CLEANUP_DEPTH}
    result['close_error'] = str(caught(context.close))
    return result


def worker(case):
    before = descriptors()
    with tempfile.TemporaryDirectory(prefix='cec-public-closeout-') as temporary:
        if case == 'handshake-close':
            result = handshake_close_case()
        elif case.startswith('close:'):
            _, kind, mode = case.split(':')
            result = close_case(kind, consume=mode != 'before', reuse=mode == 'reuse',
                                alias=mode == 'reuse', incomplete=mode == 'incomplete')
        elif case.startswith('constructor:'):
            result = constructor_case(case.split(':')[1])
        else:
            result = owned_case(Path(temporary), case.split(':')[1])
        # Explicit rescue of this isolated worker's newly acquired descriptors.
        # Original failing first-pass observations above are never overwritten.
        remaining = descriptors() - before
        result['rescue_descriptors'] = sorted(remaining)
        for fd in remaining:
            os.close(fd)
        result['descriptors_restored'] = descriptors() == before
        result['remaining_children'] = sorted(S.direct_children())
        result['subreaper_restored'] = S.subreaper() == 0
        print(json.dumps(result), flush=True)


class Closeout(unittest.TestCase):
    def observe(self, case):
        process = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--worker', case],
                                 capture_output=True, timeout=20)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        result = json.loads(process.stdout)
        print('CASE_RESULT ' + json.dumps({'case': case, **result}, sort_keys=True), flush=True)
        self.assertTrue(result['descriptors_restored'] and result['subreaper_restored'])
        self.assertEqual(result['remaining_children'], [])
        return result

    def test_terminal_child_inside_active_body_does_not_close_context(self):
        context = S.RetainedNamespaceLaunch.__new__(S.RetainedNamespaceLaunch)
        context.fds, context.closed = [os.open('/dev/null', os.O_RDONLY)], False
        child = subprocess.Popen([sys.executable, '-I', '-B', '-c', 'pass'], start_new_session=True)
        child.wait(timeout=3)
        context.children = [{'child': child, 'cleanup': {'live_members_after': None, 'errors': []}}]
        descriptor = context.fds[0]
        try:
            with self.assertRaisesRegex(S.Failure, '^NAMESPACE_LAUNCH_CHILDREN_NOT_CLOSED$'):
                context.close()
            self.assertFalse(context.closed)
            self.assertTrue(is_open(descriptor))
            self.assertEqual(context.fds, [descriptor])
        finally:
            if is_open(descriptor):
                os.close(descriptor)

    def test_handshake_consumed_close_never_retries_reused_number(self):
        r = self.observe('handshake-close')
        self.assertTrue(r['first_is_fault'] and r['replacement_open'] and r['detached'] and r['close_failed'])
        self.assertEqual(r['attempts'], 1)
        self.assertEqual(r['remaining'], [])

    def test_constructor_adapter_preserves_primary(self):
        r = self.observe('constructor:adapter')
        self.assertEqual(r['primary'], r['expected'])
        self.assertTrue(r['secondary'])
        self.assertEqual(r['attempts'], 4)

    def test_constructor_retained_preserves_primary(self):
        r = self.observe('constructor:retained')
        self.assertEqual(r['primary'], r['expected'])
        self.assertTrue(r['secondary'])
        self.assertEqual(r['attempts'], 3)

    def close_check(self, kind, mode):
        r = self.observe('close:' + kind + ':' + mode)
        self.assertEqual(r['remaining_first'], [])
        self.assertTrue(r['detached'] and r['child_still_owned'] and r['incomplete_preserved'])
        self.assertEqual(len(r['calls_first']), r['original_count'])
        self.assertEqual(r['target_attempts'], 1)
        self.assertIsNotNone(r['first_error'])
        self.assertIsNotNone(r['second_error'])
        if mode == 'reuse':
            self.assertTrue(r['replacement_open'])

    def owned_check(self, case):
        r = self.observe('owned:' + case)
        self.assertTrue(r['python_closed'] and r['terminal'])
        self.assertEqual(r['prepared_closed'], case not in ('raw-before', 'raw-reuse'))
        self.assertEqual(r['receipt']['live_members_after'], [])
        self.assertEqual(r['children'], 1)
        self.assertEqual(r['accounting_rows'], 1)
        self.assertEqual(r['accounting_terminal'], ['WAIT4_REAPED'])
        self.assertEqual(r['receipt']['errors'], [])
        self.assertEqual(r['cleanup_depth'], 0)
        if case in ('body', 'handshake', 'cleanup'):
            self.assertTrue(r['primary_preserved'])
            self.assertGreaterEqual(r['secondary_count'], 1)
        if case == 'child-before':
            self.assertTrue(r['primary_preserved'] and r['launcher_fds_closed'])
            self.assertFalse(r['initial_terminal'])
            self.assertIsNone(r['initial_receipt']['live_members_after'])
            self.assertEqual(r['incomplete_close_error'], 'NAMESPACE_LAUNCH_CHILDREN_NOT_CLOSED')
        if case in ('raw-before', 'raw-reuse'):
            self.assertEqual(r['raw_attempts'], 1)
        if case == 'raw-reuse':
            self.assertTrue(r['replacement_open'])
        if case == 'handshake':
            self.assertFalse(r['yielded'])
            self.assertIsNone(r['handshake'])
        if case in ('cancel', 'close-signal'):
            self.assertEqual(r['error'], 'Termination')
            self.assertEqual(r['cancel_pending'], signal.SIGTERM)
        if case == 'success':
            self.assertIsNone(r['error'])
        else:
            self.assertIsNotNone(r['error'])
        if case not in ('success', 'close-signal'):
            self.assertNotEqual(r['close_error'], 'None')


for _kind in ('adapter', 'retained'):
    for _mode in ('after', 'before', 'reuse'):
        setattr(Closeout, 'test_close_' + _kind + '_' + _mode,
                lambda self, kind=_kind, mode=_mode: self.close_check(kind, mode))
setattr(Closeout, 'test_incomplete_child_does_not_skip_descriptors',
        lambda self: self.close_check('retained', 'incomplete'))
for _case in ('body', 'handshake', 'cleanup', 'success-close', 'cancel', 'success', 'python-close', 'close-signal', 'raw-before', 'raw-reuse', 'child-before'):
    setattr(Closeout, 'test_owned_' + _case.replace('-', '_'), lambda self, case=_case: self.owned_check(case))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--worker':
        worker(sys.argv[2])
    else:
        unittest.main(verbosity=2)
