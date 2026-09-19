#!/usr/bin/env python3
"""Public capability boundary tests; no CEC network, secrets or native gate.

Real cases use the unchanged observer and actual retained tracer in supported
current-UID user/net namespaces. Pure syscall faults are explicitly simulated.
"""
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
TRACER_PIN = '28f957c227012de0b18d1bd7fff2d396cb693ea60ed8013be68de071e84b5001'
FIELDS = ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb', 'NoNewPrivs')
# Public lifetime synchronization only, not a production former or observation
# bypass. Exactly one parent release precedes the requested completion delay.
HANDSHAKE = ('import os,select,sys,time; fd=int(sys.argv[1]); '
             'ready=select.select([fd],[],[],10)[0]; '
             'token=os.read(fd,1) if ready else b""; os.close(fd); '
             'sys.exit(125) if token!=b"R" else None; time.sleep(float(sys.argv[2]))')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('capability_boundary_runtime', ROOT/'scripts/ironwood-native-namespace-smoke.py')


def caps():
    return status_caps(Path('/proc/self/status').read_bytes())


def status_caps(raw):
    values = dict(line.split(':', 1) for line in raw.decode('ascii').splitlines() if ':' in line)
    return {k: int(values[k].strip(), 10 if k == 'NoNewPrivs' else 16) for k in FIELDS}


class FakePrctl:
    """Explicit pure fault fixture, never used in the real namespace child."""
    def __init__(self, fault=None):
        self.bits = {0, 1, 2}
        self.calls = []
        self.fault = fault

    def prctl(self, op, cap, *_):
        self.calls.append((op, cap))
        if self.fault == 'read' and op == 23:
            ctypes.set_errno(errno.EPERM)
            return -1
        if op == 23:
            if cap >= (0 if self.fault == 'unsupported' else 3) and self.fault != 'bound':
                ctypes.set_errno(errno.EINVAL)
                return -1
            return int(cap in self.bits)
        if op == 24:
            if self.fault == 'drop':
                ctypes.set_errno(errno.EPERM)
                return -1
            if self.fault != 'remains':
                self.bits.discard(cap)
            return 0
        raise AssertionError('unexpected public fixture syscall')


def pure(libc, status=b'CapBnd:\t0000000000000000\n'):
    with mock.patch.object(S, 'mod', return_value=SimpleNamespace(small=lambda *_: status)):
        S.drop_child_bounding_capabilities(libc)


def real_case(directory, strict, completed=False):
    F = load('actual_formed_capability_boundary', ROOT/'scripts/ironwood-formed-withholding.py')
    contract = F.bootstrap(hashlib.sha256(Path(F.__file__).read_bytes()).hexdigest())
    runtime = F.S
    runtime.CONTRACT = contract
    runtime.load_modules(ROOT/'scripts')
    E = runtime.mod('exec')
    context = json.loads((directory/'context.json').read_bytes())
    runtime.PLAN = {'work_deadline_ns': runtime.now_ns()+30*10**9,
                    'stop_deadline_ns': runtime.now_ns()+40*10**9,
                    'clock': runtime.clock(), 'resources': {'cgroup': E.cgroup()},
                    'host_namespaces': context['host_namespaces'], 'uid': os.getuid(), 'gid': os.getgid()}
    runtime.isolated()
    before = caps()
    rows = []
    for i, duration in enumerate(('0.02',) if completed else ('1', '0.25', '0.02') if strict else ('0.25',)):
        case = directory/str(i)
        case.mkdir(mode=0o700)
        runtime.DIRECTORY = case
        (case/'trace').mkdir(mode=0o700)
        release_read, release_write = os.pipe2(os.O_CLOEXEC)
        argv = [str(directory/'python3.12'), '-I', '-B', '-c', HANDSHAKE, str(release_read), duration]
        tracer_argv = [str(directory/'strace'), '-ff', '-q', '-a', '0', '-s', '4096', '-e', 'trace=process',
                       '-o', str(case/'trace/process'), *argv]
        tracer_fd, _ = E.verified_executable(tracer_argv[0], TRACER_PIN, time.monotonic()+5)
        image_fd, image = E.verified_executable(argv[0], context['python_sha256'], time.monotonic()+5)
        tracer = None
        descendants = None
        observed = None
        error = None
        child_caps = None
        released = False
        retained_before_exit = False
        try:
            options = {'drop_bounding_caps': True} if strict else {}
            tracer = runtime.retain('formed-former-tracer', tracer_argv, image_fd=tracer_fd,
                pass_fds=(tracer_fd, release_read), drop_caps=True, workers=1, **options)
            os.close(release_read); release_read = None
            descendants = F.ObservedDescendants(runtime, tracer)
            view = SimpleNamespace(S=runtime, tracer=tracer, descendants=descendants)
            deadline = time.monotonic()+3
            while not runtime.exit_observed(tracer) and time.monotonic() < deadline:
                descendants.scan()
                if completed:
                    # Retain the real identity, but deliberately defer the actual
                    # F observer until after ordinary exit. No success is allowed.
                    for row in descendants.handles.values():
                        try:
                            current = os.stat('/proc/'+str(row['identity']['pid'])+'/exe')
                            retained_before_exit |= ((current.st_dev, current.st_ino) ==
                                                     (image['device'], image['inode']))
                        except FileNotFoundError:
                            pass
                    if retained_before_exit: break
                    time.sleep(.002)
                    continue
                try:
                    observed = F.RetainedFormation.observe_former(view, image, argv)
                except F.Failure as exc:
                    error = str(exc)
                    assert error == 'F01_FORMER_DROPPED_CAPABILITIES'
                    break
                if observed:
                    child_caps = status_caps(E.small('/proc/'+str(observed['identity']['pid'])+'/status'))
                    break
                time.sleep(.002)
            if not strict:
                for row in descendants.handles.values():
                    pid = row['identity']['pid']
                    try:
                        current = os.stat('/proc/'+str(pid)+'/exe')
                        if (current.st_dev, current.st_ino) == (image['device'], image['inode']):
                            child_caps = status_caps(E.small('/proc/'+str(pid)+'/status'))
                    except FileNotFoundError:
                        pass
            assert (retained_before_exit if completed else observed is not None if strict else
                    error == 'F01_FORMER_DROPPED_CAPABILITIES'), 'PUBLIC_HANDSHAKE_OBSERVATION_REQUIRED'
            assert os.write(release_write, b'R') == 1
            released = True
            os.close(release_write); release_write = None
            runtime.reap(tracer, time.monotonic()+3)
            if completed:
                observed = F.RetainedFormation.observe_former(view, image, argv)
                assert observed is None, 'PUBLIC_COMPLETED_CHILD_CANNOT_BE_OBSERVED'
        finally:
            for fd in (release_read, release_write):
                if fd is not None: os.close(fd)
            failures = [] if descendants is None else descendants.close(False)
            terminal = runtime.close_all()
            os.close(image_fd)
            os.close(tracer_fd)
        rows.append({'duration': duration, 'observed': observed is not None, 'error': error,
                     'public_fixture_image': image, 'public_fixture_argv': argv,
                     'observation': observed,
                     'retained_descendant_identities': [r['identity'] for r in descendants.handles.values()],
                     'one_time_release': released, 'completed_before_observation': completed,
                     'retained_before_exit': retained_before_exit,
                     'child_capabilities': child_caps, 'descendant_close_failures': failures,
                     'descendants_absent': all(not Path('/proc', str(pid)).exists() for pid in descendants.handles),
                     'tracer': {k: tracer['record'].get(k) for k in
                                ('pid', 'start_ticks', 'reaped', 'identity_absent', 'exit_code', 'signals', 'cleanup_error')}})
    result = {'schema': 'cec-public-formed-capability-handshake-v1', 'strict': strict,
              'parent_before': before, 'parent_after': caps(), 'cases': rows,
              'all_direct_reaped_absent': all(r['reaped'] and r['identity_absent'] and not r.get('cleanup_error') for r in terminal)}
    with (directory/'result.json').open('x') as out:
        json.dump(result, out, sort_keys=True)
    print(json.dumps(result, sort_keys=True), flush=True)


class CapabilityBoundary(unittest.TestCase):
    def test_strict_flag_requires_actual_bool_before_any_launch(self):
        for value in (None, 0, 1, 'true', [], {}):
            with self.subTest(value=value), mock.patch.object(S.subprocess, 'Popen') as popen:
                with self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_FLAG'):
                    S.retain('unused', [], drop_caps=True, drop_bounding_caps=value)
                popen.assert_not_called()
                with self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_FLAG'):
                    S.child_preexec(True, drop_bounding_caps=value)

    def test_strict_requires_existing_capability_drop(self):
        for value in (False, 1, None):
            with self.subTest(value=value), self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_FLAG'):
                S.child_preexec(value, drop_bounding_caps=True)
            with self.subTest(value=value), self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_FLAG'):
                S.retain('unused', [], drop_caps=value, drop_bounding_caps=True)

    def test_default_preexec_does_not_drop_bounds(self):
        with mock.patch.object(S.os, 'getppid', return_value=os.getpid()), mock.patch.object(S.ctypes, 'CDLL') as library, mock.patch.object(S, 'mod') as module, mock.patch.object(S, 'drop_child_bounding_capabilities') as drop:
            library.return_value.prctl.return_value = 0
            S.child_preexec(True)()
            drop.assert_not_called()
            module.return_value.drop_namespace_capabilities.assert_called_once()

    def test_bounding_failure_prevents_capset_clear_and_exec(self):
        with mock.patch.object(S.os, 'getppid', return_value=os.getpid()), mock.patch.object(S.ctypes, 'CDLL') as library, mock.patch.object(S, 'mod') as module, mock.patch.object(S, 'drop_child_bounding_capabilities', side_effect=S.Failure('PUBLIC_FAULT')), mock.patch.object(S.os, '_exit', side_effect=SystemExit) as leave:
            library.return_value.prctl.return_value = 0
            with self.assertRaises(SystemExit): S.child_preexec(True, drop_bounding_caps=True)()
            leave.assert_called_once_with(125)
            module.assert_not_called()

    def test_bounding_removal_precedes_capset_clear(self):
        order = []
        with mock.patch.object(S.os, 'getppid', return_value=os.getpid()), mock.patch.object(S.ctypes, 'CDLL') as library, mock.patch.object(S, 'mod') as module, mock.patch.object(S, 'drop_child_bounding_capabilities', side_effect=lambda _: order.append('bounding')):
            library.return_value.prctl.return_value = 0
            module.return_value.drop_namespace_capabilities.side_effect = lambda _: order.append('capset')
            S.child_preexec(True, drop_bounding_caps=True)()
        self.assertEqual(order, ['bounding', 'capset'])

    def test_bounded_syscall_success_rechecks_empty_set(self):
        libc = FakePrctl()
        pure(libc)
        self.assertEqual(libc.bits, set())
        self.assertEqual(libc.calls[-3:], [(23, 0), (23, 1), (23, 2)])

    def test_read_failure_refuses(self):
        with self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_READ'): pure(FakePrctl('read'))

    def test_drop_failure_refuses(self):
        with self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_DROP'): pure(FakePrctl('drop'))

    def test_unsupported_kernel_refuses(self):
        with self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_UNSUPPORTED'): pure(FakePrctl('unsupported'))

    def test_future_bound_exhaustion_refuses(self):
        libc = FakePrctl('bound')
        with self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_LIMIT'): pure(libc)
        self.assertEqual(max(c for _, c in libc.calls), 63)

    def test_nonempty_readback_refuses(self):
        with self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_REMAINS'): pure(FakePrctl('remains'))

    def test_status_readback_mismatch_refuses(self):
        for status in (b'CapBnd:\t0000000000000001\n', b'NoNewPrivs:\t1\n'):
            with self.subTest(status=status), self.assertRaisesRegex(S.Failure, 'CHILD_CAPABILITY_BOUND_STATUS'):
                pure(FakePrctl(), status)

    def namespace_run(self, strict, completed=False):
        host_before = caps()
        with tempfile.TemporaryDirectory(prefix='cec-public-capability-') as temp:
            directory = Path(temp)
            pins = {}
            for name in ('strace', 'python3.12'):
                raw = (Path('/usr/bin')/name).read_bytes()
                pins[name] = hashlib.sha256(raw).hexdigest()
                if name == 'strace': self.assertEqual(pins[name], TRACER_PIN)
                (directory/name).write_bytes(raw)
                (directory/name).chmod(0o500)
            (directory/'context.json').write_text(json.dumps({'python_sha256': pins['python3.12'],
                'host_namespaces': {n: Path('/proc/self/ns/'+n).stat().st_ino for n in ('net', 'user')}}))
            argv = ['/usr/bin/unshare', '--user', '--net', '--map-current-user', '--keep-caps',
                    '/usr/bin/python3.12', '-I', '-B', str(Path(__file__)), '--namespace-case', str(directory), str(int(strict)), str(int(completed))]
            child = subprocess.Popen(argv)
            try: code = child.wait(timeout=45)
            finally:
                if child.poll() is None: child.kill(); child.wait(timeout=5)
            self.assertEqual(code, 0)
            self.assertFalse(Path('/proc', str(child.pid)).exists())
            result = json.loads((directory/'result.json').read_bytes())
        self.assertEqual(caps(), host_before)
        self.assertEqual(result['parent_before'], result['parent_after'])
        self.assertGreater(result['parent_before']['CapBnd'], 0)
        self.assertTrue(result['all_direct_reaped_absent'])
        for row in result['cases']:
            self.assertTrue(row['one_time_release'])
            self.assertEqual(row['descendant_close_failures'], [])
            self.assertTrue(row['descendants_absent'])
            self.assertEqual(row['tracer']['exit_code'], 0)
            self.assertEqual(row['tracer']['signals'], [])
            self.assertIsNone(row['tracer']['cleanup_error'])
            self.assertTrue(row['tracer']['reaped'] and row['tracer']['identity_absent'])
        return result

    def test_real_strict_three_duration_observations(self):
        result = self.namespace_run(True)
        self.assertEqual(len(result['cases']), 3)
        for row in result['cases']:
            self.assertTrue(row['observed'])
            self.assertIsNone(row['error'])
            self.assertEqual(row['child_capabilities'], {k: int(k == 'NoNewPrivs') for k in FIELDS})

    def test_real_default_launch_keeps_existing_bounding_contract(self):
        row = self.namespace_run(False)['cases'][0]
        self.assertFalse(row['observed'])
        self.assertEqual(row['error'], 'F01_FORMER_DROPPED_CAPABILITIES')
        self.assertGreater(row['child_capabilities']['CapBnd'], 0)
        self.assertEqual({k: row['child_capabilities'][k] for k in FIELDS if k != 'CapBnd'},
                         {k: int(k == 'NoNewPrivs') for k in FIELDS if k != 'CapBnd'})

    def test_real_completed_unobserved_child_cannot_receive_observation_success(self):
        row = self.namespace_run(True, completed=True)['cases'][0]
        self.assertTrue(row['retained_before_exit'])
        self.assertTrue(row['completed_before_observation'])
        self.assertFalse(row['observed'])
        self.assertIsNone(row['child_capabilities'])


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--namespace-case':
        real_case(Path(sys.argv[2]), bool(int(sys.argv[3])), bool(int(sys.argv[4])))
    else:
        unittest.main(verbosity=2)
