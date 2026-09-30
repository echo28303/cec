"""Finite orchestration components, never native/payment/A5 evidence.

The supervisor's eight daemon/resource/storage inputs are explicit public
fixtures. Driver leaders, helper sessions, file publication, kernel waits and
the optional namespace launch fixture are real. The latter creates only owned
user/network namespaces and runs copied Python/GNU-time images, with no sockets
or CEC binaries. All invocations require the external RAM-only wrapper.
"""
import contextlib
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


S = module('namespace_orchestration_supervisor', 'scripts/cec-bench-concurrent.py')
C = module('namespace_orchestration_common', 'scripts/cec-bench-closed-loop.py')


def bounded_exit(child, seconds=3):
    deadline = time.monotonic() + seconds
    while not C.child_exited(child):
        if time.monotonic() >= deadline:
            raise AssertionError('PUBLIC_CHILD_DEADLINE')
        time.sleep(0.01)


def fixture_holder():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x40000000) != 0:
        raise RuntimeError('PUBLIC_HOLDER_UNSHARE_REFUSED')
    print('PUBLIC_HOLDER_READY', flush=True)
    if sys.stdin.readline() != 'stop\n':
        raise RuntimeError('PUBLIC_HOLDER_STOP_FRAME')


def telemetry_fixture(path):
    """Harmless child using the actual namespace capability-drop boundary."""
    adapter = module('public_telemetry_exec', 'scripts/cec-net-exec.py')
    libc = ctypes.CDLL(None, use_errno=True)
    adapter.drop_namespace_capabilities(libc)
    # Capability dropping alone need not deny IO to this outer-namespace
    # parent. Make only this disposable child non-dumpable to exercise the
    # kernel's real proc-IO permission boundary without changing the adapter.
    if libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
        raise RuntimeError('PUBLIC_TELEMETRY_DUMPABLE_BOUNDARY')
    memory = bytearray(8 * 1024 * 1024)
    for index in range(0, len(memory), 4096):
        memory[index] = 1
    deadline = time.monotonic() + 0.08
    while time.monotonic() < deadline:
        sum(memory[:4096])
    with Path(path).open('xb') as stream:
        stream.write(b'P' * 1024 * 1024)
        stream.flush()
        os.fsync(stream.fileno())
    print('PUBLIC_TELEMETRY_READY', flush=True)
    if sys.stdin.readline() != 'stop\n':
        raise RuntimeError('PUBLIC_TELEMETRY_STOP_FRAME')


class ProcessTelemetry(unittest.TestCase):
    def test_permission_denied_io_preserves_readable_process_fields(self):
        actual = Path.read_text
        def read(path, *args, **kwargs):
            if path == Path('/proc') / str(os.getpid()) / 'io':
                raise PermissionError('PUBLIC_SYNTHETIC_PROC_IO_DENIAL')
            return actual(path, *args, **kwargs)
        baseline = C.proc_snapshot(os.getpid())
        with patch.object(Path, 'read_text', read):
            observed = C.proc_snapshot(os.getpid())
        self.assertIsNotNone(observed)
        self.assertEqual(observed['start_ticks'], baseline['start_ticks'])
        self.assertGreaterEqual(observed['cpu_ticks'], baseline['cpu_ticks'])
        self.assertGreater(observed['rss_bytes'], 0)
        self.assertGreaterEqual(observed['lifetime_hwm_bytes'], observed['rss_bytes'])
        self.assertIsNone(observed['io'])
        self.assertEqual(set(observed), set(baseline))

    def test_unreadable_identity_and_disappeared_io_remain_unavailable(self):
        actual = Path.read_text
        for name, error in [('stat', PermissionError), ('status', PermissionError), ('io', FileNotFoundError)]:
            with self.subTest(name=name):
                def read(path, *args, **kwargs):
                    if path == Path('/proc') / str(os.getpid()) / name:
                        raise error('PUBLIC_SYNTHETIC_PROC_READ_FAILURE')
                    return actual(path, *args, **kwargs)
                with patch.object(Path, 'read_text', read):
                    self.assertIsNone(C.proc_snapshot(os.getpid()))

    def test_actual_capability_drop_retains_samples_and_kernel_wait_usage(self):
        # No CEC keys, sockets, daemon or native identity. The direct parent
        # retains wait4 authority even when namespace task IO is inaccessible.
        with tempfile.TemporaryDirectory(prefix='public-telemetry-', dir=ROOT / '.local') as directory:
            target = Path(directory) / 'public-write'
            child = subprocess.Popen(['unshare', '--user', '--map-current-user', '--keep-caps',
                sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--telemetry-fixture', str(target)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                ready, _, _ = select.select([child.stdout], [], [], 5)
                self.assertTrue(ready, 'PUBLIC_TELEMETRY_READY_TIMEOUT')
                self.assertEqual(child.stdout.readline(), 'PUBLIC_TELEMETRY_READY\n')
                with self.assertRaises(PermissionError):
                    (Path('/proc') / str(child.pid) / 'io').read_text()
                observed = C.proc_snapshot(child.pid)
                self.assertIsNotNone(observed)
                self.assertGreater(observed['cpu_ticks'], 0)
                self.assertGreater(observed['rss_bytes'], 0)
                self.assertIsNone(observed['io'])
                child.stdin.write('stop\n'); child.stdin.flush()
                bounded_exit(child)
                pid, status, usage = os.wait4(child.pid, 0)
                child.returncode = os.waitstatus_to_exitcode(status)
                self.assertEqual((pid, child.returncode), (child.pid, 0))
                self.assertGreater(usage.ru_utime + usage.ru_stime, 0)
                self.assertGreater(usage.ru_oublock, 0)
                self.assertGreater(usage.ru_maxrss, 0)
                self.assertEqual(target.stat().st_size, 1024 * 1024)
            finally:
                if child.returncode is None:
                    child.kill(); child.wait(timeout=3)
                for stream in (child.stdin, child.stdout, child.stderr):
                    stream.close()


def namespace_fixture(case, directory):
    """Executed only beneath this test's exact bounded unshare child."""
    directory = Path(directory)
    original_signals = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    for number in original_signals:
        signal.signal(number, C.request_termination)
    python_image, time_image = directory / 'python-image', directory / 'time-image'
    shutil.copyfile(Path(sys.executable).resolve(), python_image)
    shutil.copyfile('/usr/bin/time', time_image)
    python_image.chmod(0o500)
    time_image.chmod(0o500)
    images = {str(python_image): S.PYTHON_EXECUTABLE_SHA, str(time_image): S.GNU_TIME_SHA}
    holder = subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--holder'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    context = None
    try:
        if not select.select([holder.stdout], [], [], 3)[0] or holder.stdout.readline() != 'PUBLIC_HOLDER_READY\n':
            raise AssertionError('PUBLIC_HOLDER_READY_REFUSED')
        context = S.RetainedNamespaceLaunch(holder, service_cgroup=S.unified_cgroup(Path('/proc/self/cgroup')),
            python_image=python_image, time_image=time_image, executable_hashes=images)
        if case == 'expired-deadline':
            with (directory / 'stdout').open('xb') as stdout, (directory / 'stderr').open('xb') as stderr:
                try:
                    with context.owned_child(C, [str(python_image)], stdout, stderr, deadline_ns=time.monotonic_ns() - 1):
                        raise AssertionError('PUBLIC_EXPIRED_LAUNCH_STARTED')
                except S.Failure as error:
                    if str(error) != 'NAMESPACE_LAUNCH_DEADLINE':
                        raise
            return {'case': case, 'refused': True, 'launched': len(context.children)}
        if case == 'signal-policy':
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            with (directory / 'stdout').open('xb') as stdout, (directory / 'stderr').open('xb') as stderr:
                try:
                    with context.owned_child(C, [str(python_image)], stdout, stderr, deadline_ns=time.monotonic_ns() + 10**9):
                        raise AssertionError('PUBLIC_UNGUARDED_SIGNAL_POLICY_ACCEPTED')
                except S.Failure as error:
                    if str(error) != 'NAMESPACE_LAUNCH_SIGNAL_POLICY':
                        raise
            return {'case': case, 'refused': True, 'launched': len(context.children)}
        if case == 'holder-exit':
            holder.stdin.write('stop\n'); holder.stdin.flush(); holder.wait(timeout=3)
            try:
                context.check_holder()
            except (S.Failure, OSError):
                return {'case': case, 'refused': True, 'launched': len(context.children)}
            raise AssertionError('PUBLIC_EXITED_HOLDER_ACCEPTED')
        if case == 'context-drift':
            original = set(os.sched_getaffinity(0))
            try:
                os.sched_setaffinity(0, {min(original)})
                try:
                    context.check_holder()
                except S.Failure as error:
                    if str(error) != 'NAMESPACE_LAUNCH_CONTEXT_CHANGED':
                        raise
                    return {'case': case, 'refused': True, 'launched': len(context.children)}
                raise AssertionError('PUBLIC_AFFINITY_DRIFT_ACCEPTED')
            finally:
                os.sched_setaffinity(0, original)
        argv = [str(time_image), '-v', '-o', str(directory / 'time.txt'), str(python_image), '-I', '-B', '-c',
                'import time; time.sleep(0.35)']
        if case == 'wrong-image':
            time_image.chmod(0o700)
        primary, secondary = RuntimeError('PUBLIC_ORIGINAL_EXCEPTION'), OSError('PUBLIC_CLEANUP_EXCEPTION')
        actual_cleanup = C.cleanup_child
        actual_popen = subprocess.Popen
        def signal_at_popen_return(*args, **kwargs):
            child = actual_popen(*args, **kwargs)
            os.kill(os.getpid(), signal.SIGTERM)
            return child
        def failing_cleanup(child, cleanup):
            actual_cleanup(child, cleanup)
            raise secondary
        seen_python, receipt = False, None
        caught = None
        with (directory / 'stdout').open('xb') as stdout, (directory / 'stderr').open('xb') as stderr:
            try:
                with patch.object(C, 'cleanup_child', side_effect=failing_cleanup) if case == 'primary-cleanup' else contextlib.nullcontext(), \
                     patch.object(S.subprocess, 'Popen', side_effect=signal_at_popen_return) if case == 'creation-signal' else contextlib.nullcontext():
                    with context.owned_child(C, argv, stdout, stderr, deadline_ns=time.monotonic_ns() + 3 * 10**9) as child:
                        if case == 'creation-signal':
                            raise AssertionError('PUBLIC_CANCELLED_LAUNCH_YIELDED')
                        receipt = child.cec_launch
                        try:
                            context.close()
                        except S.Failure as error:
                            if str(error) != 'NAMESPACE_LAUNCH_CHILDREN_NOT_CLOSED':
                                raise
                        else:
                            raise AssertionError('PUBLIC_LIVE_CONTEXT_CLOSED')
                        if case == 'primary-cleanup':
                            raise primary
                        deadline = time.monotonic() + 2
                        while not seen_python and time.monotonic() < deadline:
                            for pid in C.descendants(child.pid) - {child.pid}:
                                try:
                                    seen_python = os.readlink(f'/proc/{pid}/exe') == str(python_image)
                                except FileNotFoundError:
                                    continue
                                if seen_python:
                                    status = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
                                    if any(int(status[name].strip(), 16) for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')) or status['NoNewPrivs'].strip() != '1':
                                        raise AssertionError('PUBLIC_DESCENDANT_CAPABILITIES')
                                    break
                            if not seen_python:
                                time.sleep(0.005)
                        bounded_exit(child)
            except BaseException as error:
                caught = error
        if case == 'wrong-image':
            if caught is None or len(context.children) != 1:
                raise AssertionError('PUBLIC_WRONG_IMAGE_NOT_REFUSED')
        elif case == 'primary-cleanup':
            if caught is not primary or secondary not in getattr(primary, 'cec_secondary_errors', ()):
                raise AssertionError('PUBLIC_PRIMARY_EXCEPTION_REPLACED')
        elif case == 'creation-signal':
            if not isinstance(caught, C.Termination) or C.TERMINATION_REQUESTED != signal.SIGTERM or C.CLEANUP_DEPTH != 0:
                raise AssertionError('PUBLIC_CREATION_SIGNAL_NOT_DEFERRED')
            if len(context.children) != 1 or context.children[0]['handshake'] is not None:
                raise AssertionError('PUBLIC_CREATION_SIGNAL_OWNERSHIP')
        elif caught is not None:
            raise caught
        elif not seen_python or receipt['receipt']['image']['sha256'] != S.GNU_TIME_SHA:
            raise AssertionError('PUBLIC_TIME_PYTHON_IMAGE_CHAIN')
        row = context.children[0]
        if row['child'].returncode is None or row['cleanup']['live_members_after'] != [] or row['cleanup']['errors']:
            raise AssertionError('PUBLIC_CHILD_CLEANUP_INCOMPLETE')
        return {'case': case, 'refused': caught is not None, 'launched': 1, 'terminal': True,
                'no_live_helpers': True, 'time_python_chain': seen_python,
                'primary_preserved': caught is primary, 'source_sha256': S.NAMESPACE_EXEC_SHA}
    finally:
        if context is not None:
            context.close()
        if holder.poll() is None:
            try:
                holder.stdin.write('stop\n'); holder.stdin.flush()
                holder.wait(timeout=3)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                holder.kill(); holder.wait(timeout=3)
        for stream in (holder.stdin, holder.stdout, holder.stderr):
            stream.close()
        for number, previous in original_signals.items():
            signal.signal(number, previous)


class Orchestration(unittest.TestCase):
    def setUp(self):
        (ROOT / '.local').mkdir(exist_ok=True, mode=0o700)
        self.temporary = tempfile.TemporaryDirectory(prefix='public-namespace-orchestration-', dir=ROOT / '.local')
        self.base = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)

    def exercise(self, case, *, requested_seconds=None, storage_requester=None, child_observer=None):
        directory = self.base / case
        (directory / 'private').mkdir(parents=True, mode=0o700)
        executable = directory / 'public-not-a-native-driver'
        executable.write_bytes(b'PUBLIC_COMPONENT_FIXTURE')
        events, children, saved = [], [], {}
        original_error = RuntimeError('PUBLIC_PRIMARY_EXCEPTION')
        cancel_error = OSError('PUBLIC_CANCEL_EXCEPTION')
        cleanup_error = OSError('PUBLIC_CLEANUP_EXCEPTION')
        records = [{'pid': 9000000 + i, 'start_ticks': 100 + i, 'operator': f'v{i % 4:03}',
                    'kind': 'node' if i < 4 else 'engine'} for i in range(8)]
        group = S.unified_cgroup(Path('/proc/self/cgroup'))
        sampler_instances = []

        class Sampler:
            def __init__(self, _lab, _run, origin, **_kwargs):
                self.options = _kwargs
                self.origin = origin
                self.clock = {}
                self.value = {'driver_started_ns': None, 'driver_finished_ns': None, 'failure_codes': []}
                self.calls = []
                sampler_instances.append(self)
            def offset(self):
                return str(time.monotonic_ns() - self.origin)
            def sample(self, phase, *, deadline_ns):
                events.append('storage-' + phase)
                self.calls.append((phase, deadline_ns))
                return {'elapsed_ns': self.offset(), 'sample_finished_elapsed_ns': int(self.offset()), 'nodes': []}, False

        class NativeSampler:
            def __init__(self, *_args, **_kwargs):
                sampler_instances[0].native_options = _kwargs
                self.clock = {}
                self.value = {'samples': []}
            def sample(self, phase, **_kwargs):
                self.value['samples'].append({'finished_ns': sampler_instances[0].offset()})
                return False

        telemetry = SimpleNamespace(Sampler=Sampler, NativeSampler=NativeSampler, PERIOD_NS=5 * 10**9,
            SWEEP_NS=30 * 10**9, FINAL_GRACE_NS=32 * 10**9, SCOPE='PUBLIC_FIXTURE', NATIVE_SCOPE='PUBLIC_FIXTURE')
        private = directory / 'private'
        class Adapter:
            def expected_binding(self, *_args): return {'public_fixture': True}
            def expected_processes(self, *_args): return []
            def begin(self, *args, **kwargs):
                events.append('consumer-begin')
                request = private / 'request.json'
                if request.exists() and json.loads(request.read_text())['status'] == 'READY':
                    return {'request': {}, 'result': None}
                return {'request': None, 'result': self.incomplete({}, 'CONTROLLER_COLLECTION_CANCELLED')}
            def incomplete(self, binding, *codes, request_sha256=None, route_plan_sha256=None):
                return {'status': 'INCOMPLETE', 'binding': binding, 'failure_codes': list(codes),
                        'request_sha256': request_sha256, 'route_plan_sha256': route_plan_sha256}
            def finish(self, state, _private, started, finished):
                events.append('consumer-finish')
                if state['request'] is None:
                    return state['result']
                response = private / 'response.json'
                if response.exists() and json.loads(response.read_text())['status'] == 'COMPLETE':
                    if type(started) is not int or type(finished) is not int or not 0 <= started <= finished:
                        raise AssertionError('PUBLIC_NONABSOLUTE_MARKERS')
                    return {'status': 'COMPLETE', 'binding': {}, 'failure_codes': [],
                            'request_sha256': '1' * 64, 'route_plan_sha256': '2' * 64}
                return self.incomplete({}, 'CONTROLLER_COLLECTION_CANCELLED')

        test = self
        class Hook:
            held = None
            def before_driver(self):
                events.append('request')
                if case == 'before-fail':
                    raise original_error
                if case == 'late-before':
                    time.sleep(0.06)
                (private / 'request.json').write_text('{"status":"READY"}')
                return {'status': 'READY'}
            def retain_driver(self, child, identity, started):
                events.append('retained')
                self.held = child
                self.started = started
                test.assertIs(child, children[0])
                test.assertEqual(identity['pid'], child.pid)
                test.assertIs(type(started), int)
                if case in ('primary-cancel', 'primary-cleanup', 'primary-resource'):
                    raise original_error
            def after_driver(self, child, started, finished):
                events.append('response')
                test.assertIs(child, self.held)
                test.assertEqual(started, self.started)
                test.assertIsNotNone(child.returncode)
                test.assertEqual(child.cec_cleanup['live_members_after'], [])
                test.assertEqual(child.cec_cleanup['errors'], [])
                test.assertFalse(child.cec_cleanup['forced_termination'])
                test.assertLessEqual(started, finished)
                test.assertLessEqual(finished, time.monotonic_ns())
                if case == 'after-fail':
                    raise original_error
                (private / 'response.json').write_text('{"status":"COMPLETE"}')
                return {'status': 'COMPLETE'}
            def cancel(self):
                events.append('cancel')
                if case == 'primary-cancel':
                    raise cancel_error
                return {'status': 'INCOMPLETE'}

        actual_owned, actual_cleanup = C.owned_child, C.cleanup_child
        actual_proc, actual_descendants = C.proc_snapshot, C.descendants
        @contextlib.contextmanager
        def owned(_argv, stdout, stderr):
            events.append('launch')
            code = 'import time;time.sleep(0.04)'
            if case == 'nonzero':
                code += ';raise SystemExit(7)'
            elif case == 'deadline':
                code = 'import time;time.sleep(5)'
            elif case == 'live-helper':
                code = ('import subprocess,sys,time;from pathlib import Path;'
                        'child=subprocess.Popen([sys.executable,"-I","-B","-c","import time;time.sleep(10)"]);'
                        f'Path({str(directory / "helper.pid")!r}).write_text(str(child.pid));time.sleep(0.04)')
            with actual_owned([sys.executable, '-I', '-B', '-c', code], stdout, stderr) as child:
                children.append(child)
                yield child
            events.append('cleaned')
        def cleanup(child, receipt):
            actual_cleanup(child, receipt)
            if case == 'primary-cleanup':
                raise cleanup_error
        def proc(pid):
            if 9000000 <= pid < 9000008:
                return {'pid': pid, 'start_ticks': 100 + pid - 9000000, 'rss_bytes': 1}
            return actual_proc(pid)
        def save(path, value):
            if case == 'primary-resource' and path.name == 'resources.json':
                raise cleanup_error
            saved[path.name] = json.loads(value) if isinstance(value, bytes) else value
        lab = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(), write_new=save,
                              atomic_json=save, LabError=ValueError)
        run = SimpleNamespace(path=directory, processes=lambda: records, check_process=lambda _: True,
                              manifest={'run_id': 'PUBLIC_COMPONENT'})
        context = {'freezes': {'binary_sha256': {}}, 'generated_public_sha256': '3' * 64}
        wanted_deadline = None if requested_seconds is None else time.monotonic_ns() + int(requested_seconds * 10**9)
        error, returned = None, None
        old_subreaper = S.subreaper()
        if case == 'live-helper':
            S.subreaper(1)
        try:
            with patch.object(C, 'owned_child', side_effect=owned), patch.object(C, 'cleanup_child', side_effect=cleanup), \
                 patch.object(C, 'storage_snapshot', return_value=[]), patch.object(C, 'proc_snapshot', side_effect=proc), \
                 patch.object(C, 'descendants', side_effect=lambda pid: {pid} if pid >= 9000000 else actual_descendants(pid)), \
                 patch.object(S, 'load_storage_sampler', return_value=telemetry), \
                 patch.object(S, 'atomic_resource', side_effect=lambda lab, path, value, code: save(path, value)), \
                 patch.object(S, 'load_network_accounting', return_value=Adapter()), \
                 patch.object(S, 'DRIVER_CPUS', frozenset(os.sched_getaffinity(0))), \
                 patch.object(S, 'thread_affinities', return_value={}), \
                 patch.object(S, 'resource_contract', return_value={'relative_path': group, 'sample': {}, 'cgroup_io': {}, 'swap': {}}):
                try:
                    returned = S.supervise(C, lab, run, directory, executable, directory / 'plan', 'public.service', group,
                        network_context=None if case == 'ordinary' else context,
                        network_hook=None if case == 'ordinary' else Hook(), driver_work_deadline_ns=wanted_deadline,
                        storage_requester=storage_requester, child_observer=child_observer)
                except BaseException as caught:
                    error = caught
        finally:
            helper = directory / 'helper.pid'
            if case == 'live-helper' and helper.exists():
                pid = int(helper.read_text())
                deadline = time.monotonic() + 3
                while True:
                    result, _status = os.waitpid(pid, os.WNOHANG)
                    if result == pid:
                        break
                    if time.monotonic() >= deadline:
                        raise AssertionError('PUBLIC_HELPER_NOT_REAPED')
                    time.sleep(0.01)
            if case == 'live-helper':
                S.subreaper(old_subreaper)
        return SimpleNamespace(error=error, returned=returned, events=events, children=children, saved=saved,
            original=original_error, cleanup_error=cleanup_error, cancel_error=cancel_error,
            deadline=wanted_deadline, samplers=sampler_instances)

    def test_ready_real_terminal_response_and_independent_finish_order(self):
        result = self.exercise('success')
        self.assertIsNone(result.error)
        self.assertEqual(result.returned, 0)
        self.assertEqual(result.saved['resources.json']['network_accounting']['status'], 'COMPLETE')
        for first, second in [('request', 'consumer-begin'), ('consumer-begin', 'launch'), ('launch', 'retained'),
                              ('cleaned', 'response'), ('response', 'consumer-finish')]:
            self.assertLess(result.events.index(first), result.events.index(second))

    def test_explicit_namespace_sampler_callbacks_are_forwarded_without_native_network_override(self):
        requester, observer = (lambda *_a, **_kw: None), (lambda *_a: True)
        result = self.exercise('success', storage_requester=requester, child_observer=observer)
        self.assertIsNone(result.error)
        sampler = result.samplers[0]
        self.assertIs(sampler.options['requester'], requester)
        self.assertIs(sampler.options['child_observer'], observer)
        self.assertIs(sampler.native_options['child_observer'], observer)
        self.assertNotIn('requester', sampler.native_options)

    def test_nonzero_terminal_exit_keeps_coverage_separate_from_workload_success(self):
        result = self.exercise('nonzero')
        self.assertIsNone(result.error)
        self.assertEqual(result.returned, 7)
        self.assertEqual(result.saved['resources.json']['network_accounting']['status'], 'COMPLETE')

    def test_before_failure_never_launches_or_manufactures_markers(self):
        result = self.exercise('before-fail')
        self.assertIs(result.error, result.original)
        self.assertEqual(result.children, [])
        self.assertNotIn('launch', result.events)
        self.assertIsNone(result.samplers[0].value['driver_started_ns'])
        self.assertIsNone(result.samplers[0].value['driver_finished_ns'])
        self.assertEqual(result.saved['resources.json']['network_accounting']['status'], 'INCOMPLETE')

    def test_primary_failure_survives_failing_cancel(self):
        result = self.exercise('primary-cancel')
        self.assertIs(result.error, result.original)
        self.assertIn(result.cancel_error, result.original.cec_secondary_errors)
        self.assertIsNotNone(result.children[0].returncode)
        self.assertNotIn('response', result.events)

    def test_primary_failure_survives_real_cleanup_then_cleanup_exception(self):
        result = self.exercise('primary-cleanup')
        self.assertIs(result.error, result.original)
        self.assertIn(result.cleanup_error, result.original.cec_secondary_errors)
        self.assertEqual(result.children[0].cec_cleanup['live_members_after'], [])

    def test_primary_failure_survives_resource_evidence_error(self):
        result = self.exercise('primary-resource')
        self.assertIs(result.error, result.original)
        self.assertIn(result.cleanup_error, result.original.cec_secondary_errors)

    def test_after_failure_is_incomplete_and_original_error_propagates(self):
        result = self.exercise('after-fail')
        self.assertIs(result.error, result.original)
        self.assertEqual(result.saved['resources.json']['network_accounting']['status'], 'INCOMPLETE')
        self.assertIn('cancel', result.events)

    def test_absolute_deadline_stops_real_child_and_bounds_storage_sweep(self):
        result = self.exercise('deadline', requested_seconds=0.3)
        self.assertEqual(str(result.error), 'WHOLE_DRIVER_TIMEOUT')
        self.assertEqual(result.children[0].cec_cleanup['live_members_after'], [])
        self.assertTrue(result.children[0].cec_cleanup['forced_termination'])
        self.assertNotIn('response', result.events)
        self.assertEqual(result.saved['process.json']['work_deadline_monotonic_ns'], str(result.deadline))
        self.assertLessEqual(result.samplers[0].calls[0][1], result.deadline)

    def test_before_collection_cannot_launch_after_the_absolute_deadline(self):
        result = self.exercise('late-before', requested_seconds=0.03)
        self.assertEqual(str(result.error), 'WHOLE_DRIVER_TIMEOUT')
        self.assertEqual(result.children, [])
        self.assertIsNone(result.samplers[0].value['driver_started_ns'])

    def test_live_real_helper_is_refused_then_stopped_and_reaped(self):
        result = self.exercise('live-helper')
        self.assertEqual(str(result.error), 'DRIVER_LEFT_LIVE_HELPERS')
        self.assertTrue(result.children[0].cec_cleanup['forced_termination'])
        self.assertEqual(result.children[0].cec_cleanup['live_members_after'], [])
        self.assertNotIn('response', result.events)

    def test_default_ordinary_context_still_runs_and_has_no_new_deadline_field(self):
        result = self.exercise('ordinary')
        self.assertIsNone(result.error)
        self.assertEqual(result.returned, 0)
        self.assertNotIn('work_deadline_monotonic_ns', result.saved['process.json'])
        self.assertIsNone(result.saved['resources.json']['network_accounting'])


class NamespaceEntry(unittest.TestCase):
    setUp = Orchestration.setUp
    def run_namespace_case(self, case):
        directory = self.base / case
        directory.mkdir(mode=0o700)
        argv = ['/usr/bin/unshare', '--user', '--net', '--map-current-user', '--keep-caps',
                sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--namespace-fixture', case, str(directory)]
        with C.owned_child(argv, subprocess.PIPE, subprocess.PIPE) as child:
            bounded_exit(child, 12)
        stdout, stderr = child.communicate(timeout=1)
        self.assertEqual(child.returncode, 0, (stdout + stderr).decode(errors='replace')[-4000:])
        value = json.loads(stdout)
        self.assertEqual(value['case'], case)
        return value

    def test_qualified_exec_enters_retained_client_and_clears_time_and_python_caps(self):
        value = self.run_namespace_case('success')
        self.assertTrue(value['terminal'] and value['no_live_helpers'] and value['time_python_chain'])
        self.assertFalse(value['refused'])

    def test_mutable_image_is_refused_and_actual_entry_helper_reaped(self):
        value = self.run_namespace_case('wrong-image')
        self.assertTrue(value['refused'] and value['terminal'] and value['no_live_helpers'])

    def test_launch_primary_exception_survives_real_cleanup_and_secondary_exception(self):
        value = self.run_namespace_case('primary-cleanup')
        self.assertTrue(value['primary_preserved'] and value['terminal'] and value['no_live_helpers'])

    def test_exited_retained_holder_cannot_authorize_a_launch(self):
        value = self.run_namespace_case('holder-exit')
        self.assertTrue(value['refused'])
        self.assertEqual(value['launched'], 0)

    def test_actual_parent_context_drift_is_not_authorized_by_stored_numbers(self):
        value = self.run_namespace_case('context-drift')
        self.assertTrue(value['refused'])
        self.assertEqual(value['launched'], 0)

    def test_expired_launch_deadline_creates_no_child(self):
        value = self.run_namespace_case('expired-deadline')
        self.assertTrue(value['refused'])
        self.assertEqual(value['launched'], 0)

    def test_real_sigterm_at_popen_return_retains_then_cancels_exact_child(self):
        value = self.run_namespace_case('creation-signal')
        self.assertTrue(value['refused'] and value['terminal'] and value['no_live_helpers'])
        self.assertEqual(value['launched'], 1)
        self.assertFalse(value['time_python_chain'])

    def test_unsupported_signal_handler_policy_refuses_before_creation(self):
        value = self.run_namespace_case('signal-policy')
        self.assertTrue(value['refused'])
        self.assertEqual(value['launched'], 0)

    def test_process_record_is_not_a_retained_owner_handle(self):
        images = {str(self.base / 'python'): S.PYTHON_EXECUTABLE_SHA,
                  str(self.base / 'time'): S.GNU_TIME_SHA}
        with self.assertRaisesRegex(S.Failure, '^NAMESPACE_LAUNCH_RETAINED_HOLDER_REQUIRED$'):
            S.RetainedNamespaceLaunch(SimpleNamespace(pid=os.getpid(), returncode=None),
                service_cgroup=S.unified_cgroup(Path('/proc/self/cgroup')), python_image=self.base / 'python',
                time_image=self.base / 'time', executable_hashes=images)

    def test_live_child_in_coordinator_namespace_cannot_be_relabelled_client(self):
        images = {str(self.base / 'python'): S.PYTHON_EXECUTABLE_SHA,
                  str(self.base / 'time'): S.GNU_TIME_SHA}
        with C.owned_child([sys.executable, '-I', '-B', '-c', 'import time;time.sleep(3)'],
                          subprocess.DEVNULL, subprocess.DEVNULL) as holder:
            descriptors = set(os.listdir('/proc/self/fd'))
            with self.assertRaisesRegex(S.Failure, '^NAMESPACE_LAUNCH_HOLDER_CONTEXT$'):
                S.RetainedNamespaceLaunch(holder, service_cgroup=S.unified_cgroup(Path('/proc/self/cgroup')),
                    python_image=self.base / 'python', time_image=self.base / 'time', executable_hashes=images)
            self.assertEqual(set(os.listdir('/proc/self/fd')), descriptors)


if __name__ == '__main__':
    if sys.argv[1:] == ['--holder']:
        fixture_holder()
    elif len(sys.argv) == 3 and sys.argv[1] == '--telemetry-fixture':
        telemetry_fixture(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == '--namespace-fixture':
        print(json.dumps(namespace_fixture(sys.argv[2], sys.argv[3]), sort_keys=True))
    else:
        unittest.main()
