"""Real Python child ownership plus actual Producer/consumer, synthetic counters.

No namespaces, native CEC images, payment data, sockets or benchmark workload.
The eight validator records/topology/counters are explicitly public fixtures.
The reviewed lifecycle owns/reaps children; the hook observes only.
"""
import contextlib
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


H = module('network_hook', 'scripts/cec-bench-network-hook.py')
F = module('hook_producer_fixtures', 'crates/cec-lab/tests/concurrent_network_producer.py')
C = module('hook_lifecycle', 'scripts/cec-bench-closed-loop.py')
S = module('hook_supervisor', 'scripts/cec-bench-concurrent.py')
P, A = F.P, F.A
DIGEST = '4' * 64  # Public synthetic workload identity, not the Python leader.


class Clock:
    offset = 0

    def __call__(self):
        return time.monotonic_ns() + self.offset


class Hook(unittest.TestCase):
    def setUp(self):
        self.fixture = F.Producer()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.clock = self.fixture.timer = Clock()
        self.serial = 0
        self.children = []

    def collect(self, role, deadline):
        f = self.fixture
        f.collections.append((f.phase, role, deadline))
        row = copy.deepcopy((f.before if f.phase == 'before_driver' else f.after)[role])
        row['start_ns'] = self.clock()
        row['end_ns'] = self.clock()
        return json.dumps(row).encode()

    def make(self, **changes):
        options = dict(collect=self.collect, whole_deadline_ns=self.clock() + 20 * 10**9,
                       snapshot_budget_ns=10**9)
        options.update(changes)
        producer = self.fixture.make(**options)
        hook = H.NetworkHook(producer, whole_deadline_ns=producer.whole_deadline_ns, driver_sha256=DIGEST)
        self.addCleanup(hook.close)
        return producer, hook

    def record(self, child, deadline):
        return {'pid': child.pid, 'start_ticks': C.proc_snapshot(child.pid)['start_ticks'],
                'session': child.pid, 'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'state': 'RUNNING', 'executable_sha256': DIGEST, 'timeout_seconds': S.DRIVER_SECONDS,
                'work_deadline_monotonic_ns': str(deadline)}

    def wait_terminal(self, child):
        deadline = time.monotonic() + 3
        while not C.child_exited(child):
            self.assertLess(time.monotonic(), deadline, 'PUBLIC_FIXTURE_CHILD_TIMEOUT')
            time.sleep(0.002)

    @contextlib.contextmanager
    def child(self, exit_code=0):
        self.serial += 1
        release = self.fixture.directory / ('release-' + str(self.serial))
        code = ('import time;from pathlib import Path;'
                f'p=Path({str(release)!r});end=time.monotonic()+5\n'
                'while not p.exists() and time.monotonic()<end: time.sleep(.002)\n'
                f'raise SystemExit({exit_code})')
        with open(os.devnull, 'wb') as output:
            with C.owned_child([sys.executable, '-I', '-B', '-c', code], output, output) as child:
                self.children.append(child)
                try:
                    yield child
                finally:
                    release.touch()
                    self.wait_terminal(child)
        self.assertIsNotNone(child.returncode)
        self.assertEqual(child.cec_cleanup['live_members_after'], [])

    def retained(self, producer, hook, child):
        start = self.clock()
        hook.retain_driver(child, self.record(child, producer.whole_deadline_ns), start)
        return start

    def assert_incomplete(self, producer):
        result = producer.outcome()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertIsNone(result['whole_participant_veth'])
        return result

    def test_actual_producer_request_child_cleanup_response_and_independent_consumer(self):
        producer, hook = self.make()
        self.assertEqual(hook.before_driver()['status'], 'READY')
        request = producer.private / P.REQUEST_NAME
        original = request.read_bytes()
        state = self.fixture.begin(producer)
        self.assertIsNotNone(state['request'])
        with self.child() as child:
            start = self.retained(producer, hook, child)
            self.assertFalse((producer.private / P.RESPONSE_NAME).exists())
        finish = self.clock()
        self.assertEqual(hook.after_driver(child, start, finish)['status'], 'COMPLETE')
        result = A.finish(state, producer.private, start, finish)
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertEqual(result['whole_participant_veth']['tx_bytes'], 1500)
        self.assertEqual(result['whole_validator_veth']['tx_bytes'], 1000)
        self.assertEqual(result['client_veth']['tx_bytes'], 500)
        self.assertFalse(result['interface_interval']['bridge_added_to_totals'])
        self.assertIsNone(result['physical_ethernet_or_wan_bytes'])
        self.assertIsNone(result['unique_payload_bytes'])
        self.assertIsNone(result['traffic_delivery_complete'])
        self.assertEqual(A.sanitize(result), result)
        self.assertEqual(request.read_bytes(), original)
        self.assertEqual(request.stat().st_mode & 0o777, 0o400)
        self.assertEqual((producer.private / P.RESPONSE_NAME).stat().st_mode & 0o777, 0o400)
        self.assertEqual(len(self.fixture.collections), 12)
        hook.close()
        self.assertIsNone(hook.pidfd)
        self.assertIsNone(producer.fd)

    def test_normal_nonzero_exit_does_not_erase_workload_failure(self):
        producer, hook = self.make()
        hook.before_driver()
        state = self.fixture.begin(producer)
        with self.child(7) as child:
            start = self.retained(producer, hook, child)
        finish = self.clock()
        hook.after_driver(child, start, finish)
        self.assertEqual(A.finish(state, producer.private, start, finish)['status'], 'COMPLETE')
        self.assertEqual(child.returncode, 7)

    def test_dictionary_cannot_authorize_retention(self):
        producer, hook = self.make()
        hook.before_driver()
        with self.child() as child:
            record = self.record(child, producer.whole_deadline_ns)
            with self.assertRaisesRegex(H.HookFailure, 'RETAINED_CHILD_REQUIRED'):
                hook.retain_driver(record, record, self.clock())
        self.assert_incomplete(producer)

    def test_record_identity_and_driver_freeze_mismatches_refuse(self):
        for field, value in [('pid', 1), ('start_ticks', -1), ('session', 1),
                             ('boot_id', 'PUBLIC_WRONG_BOOT'), ('state', 'TERMINAL'),
                             ('executable_sha256', '9' * 64), ('work_deadline_monotonic_ns', '1')]:
            with self.subTest(field=field):
                producer, hook = self.make()
                hook.before_driver()
                with self.child() as child:
                    record = self.record(child, producer.whole_deadline_ns)
                    record[field] = value
                    with self.assertRaises(H.HookFailure):
                        hook.retain_driver(child, record, self.clock())
                self.assert_incomplete(producer)

    def test_retain_requires_live_waitable_direct_child(self):
        producer, hook = self.make()
        hook.before_driver()
        with self.child() as child:
            record = self.record(child, producer.whole_deadline_ns)
        with self.assertRaisesRegex(H.HookFailure, 'RETAINED_CHILD_REQUIRED'):
            hook.retain_driver(child, record, self.clock())
        self.assert_incomplete(producer)

    def test_different_child_is_refused_after_real_cleanup(self):
        producer, hook = self.make()
        hook.before_driver()
        with self.child() as child:
            start = self.retained(producer, hook, child)
        with self.child() as other:
            with self.assertRaisesRegex(H.HookFailure, 'CHILD_CHANGED'):
                hook.after_driver(other, start, self.clock())
        self.assert_incomplete(producer)

    def test_invalid_start_values_refuse_without_after_collection(self):
        for changed in (True, '100', -1, 2**64, 0, None):
            with self.subTest(value=changed):
                producer, hook = self.make()
                hook.before_driver()
                with self.child() as child:
                    with self.assertRaisesRegex(H.HookFailure, 'START_MARKER'):
                        hook.retain_driver(child, self.record(child, producer.whole_deadline_ns), changed)
                self.assert_incomplete(producer)

    def test_changed_start_invalid_future_and_regressing_finish_refuse(self):
        for case in ('start', 'boolean', 'string', 'future', 'regression', 'overflow'):
            with self.subTest(case=case):
                producer, hook = self.make()
                hook.before_driver()
                with self.child() as child:
                    start = self.retained(producer, hook, child)
                finish = self.clock()
                if case == 'start': start += 1
                elif case == 'boolean': finish = True
                elif case == 'string': finish = str(finish)
                elif case == 'future': finish += 10**9
                elif case == 'regression': finish = start - 1
                else: finish = 2**64
                with self.assertRaisesRegex(H.HookFailure, 'FINISH_MARKER'):
                    hook.after_driver(child, start, finish)
                self.assert_incomplete(producer)

    def test_live_child_unfinished_cleanup_refuses(self):
        producer, hook = self.make()
        hook.before_driver()
        with self.child() as child:
            start = self.retained(producer, hook, child)
            with self.assertRaisesRegex(H.HookFailure, 'CLEANUP_INCOMPLETE'):
                hook.after_driver(child, start, self.clock())
        self.assert_incomplete(producer)

    def test_live_helpers_forced_errors_and_replaced_receipt_refuse(self):
        for case in ('helpers', 'forced', 'errors', 'signaled', 'replaced'):
            with self.subTest(case=case):
                producer, hook = self.make()
                hook.before_driver()
                with self.child() as child:
                    start = self.retained(producer, hook, child)
                if case == 'helpers': child.cec_cleanup['live_members_after'] = [{'pid': 1}]
                elif case == 'forced': child.cec_cleanup['forced_termination'] = True
                elif case == 'errors': child.cec_cleanup['errors'] = ['PUBLIC_FIXTURE_FAILURE']
                elif case == 'signaled': child.cec_cleanup['members_signaled'] = [{'pid': 1}]
                else: child.cec_cleanup = dict(child.cec_cleanup)
                with self.assertRaisesRegex(H.HookFailure, 'CLEANUP_INCOMPLETE'):
                    hook.after_driver(child, start, self.clock())
                self.assert_incomplete(producer)

    def test_real_forced_termination_keeps_incomplete_and_reaps_child(self):
        producer, hook = self.make()
        hook.before_driver()
        with open(os.devnull, 'wb') as output:
            with C.owned_child([sys.executable, '-I', '-B', '-c', 'import time;time.sleep(5)'], output, output) as child:
                start = self.retained(producer, hook, child)
            self.assertTrue(child.cec_cleanup['forced_termination'])
            self.assertLess(child.returncode, 0)
            self.assertEqual(child.cec_cleanup['live_members_after'], [])
        with self.assertRaisesRegex(H.HookFailure, 'CLEANUP_INCOMPLETE'):
            hook.after_driver(child, start, self.clock())
        self.assert_incomplete(producer)

    def test_signal_exit_refuses_even_without_forced_cleanup_flag(self):
        producer, hook = self.make()
        hook.before_driver()
        with self.child() as child:
            start = self.retained(producer, hook, child)
            child.send_signal(signal.SIGTERM)
            self.wait_terminal(child)
        self.assertFalse(child.cec_cleanup['forced_termination'])
        self.assertLess(child.returncode, 0)
        with self.assertRaisesRegex(H.HookFailure, 'CLEANUP_INCOMPLETE'):
            hook.after_driver(child, start, self.clock())
        self.assert_incomplete(producer)

    def test_actual_orphaned_helper_requires_forced_cleanup_and_cannot_complete(self):
        producer, hook = self.make()
        hook.before_driver()
        helper_file = self.fixture.directory / 'public-helper.pid'
        release = self.fixture.directory / 'public-parent-release'
        code = ('import subprocess,sys,time;from pathlib import Path;'
                "helper=subprocess.Popen([sys.executable,'-I','-B','-c','import time;time.sleep(5)']);"
                f'Path({str(helper_file)!r}).write_text(str(helper.pid));'
                f'release=Path({str(release)!r});end=time.monotonic()+5\n'
                'while not release.exists() and time.monotonic()<end: time.sleep(.002)')
        old_subreaper = S.subreaper()
        S.subreaper(1)  # Only this disposable test process; restored below.
        try:
            with open(os.devnull, 'wb') as output:
                with C.owned_child([sys.executable, '-I', '-B', '-c', code], output, output) as child:
                    start = self.retained(producer, hook, child)
                    deadline = time.monotonic() + 3
                    while not helper_file.exists() or not helper_file.read_text():
                        self.assertLess(time.monotonic(), deadline, 'PUBLIC_HELPER_START_TIMEOUT')
                        time.sleep(.002)
                    helper_pid = int(helper_file.read_text())
                    release.touch()
                    self.wait_terminal(child)
                    # Inspect while the unreaped leader still pins this session.
                    self.assertIn(helper_pid, [row['pid'] for row in C.session_members(child.pid)])
            self.assertEqual(child.returncode, 0)
            self.assertTrue(child.cec_cleanup['forced_termination'])
            self.assertIn(helper_pid, [row['pid'] for row in child.cec_cleanup['members_signaled']])
            self.assertEqual(child.cec_cleanup['live_members_after'], [])
            with self.assertRaisesRegex(H.HookFailure, 'CLEANUP_INCOMPLETE'):
                hook.after_driver(child, start, self.clock())
            self.assert_incomplete(producer)
        finally:
            try:
                if helper_file.exists() and helper_file.read_text():
                    helper_pid = int(helper_file.read_text())
                    deadline = time.monotonic() + 3
                    while os.waitpid(helper_pid, os.WNOHANG)[0] != helper_pid:
                        self.assertLess(time.monotonic(), deadline, 'PUBLIC_HELPER_REAP_TIMEOUT')
                        time.sleep(.002)
            finally:
                S.subreaper(old_subreaper)

    def test_fake_terminal_receipt_cannot_replace_actual_pidfd_liveness(self):
        producer, hook = self.make()
        hook.before_driver()
        with self.child() as child:
            start = self.retained(producer, hook, child)
            child.returncode = 0
            child.cec_cleanup['live_members_after'] = []
            try:
                with self.assertRaisesRegex(H.HookFailure, 'CHILD_NOT_TERMINAL'):
                    hook.after_driver(child, start, self.clock())
            finally:
                child.returncode = None  # Restore real owner wait semantics.
                child.cec_cleanup['live_members_after'] = None
        self.assert_incomplete(producer)

    def test_unreaped_zombie_is_not_a_completed_cleanup(self):
        producer, hook = self.make()
        hook.before_driver()
        with self.child() as child:
            start = self.retained(producer, hook, child)
            (self.fixture.directory / ('release-' + str(self.serial))).touch()
            self.wait_terminal(child)
            child.returncode = 0
            child.cec_cleanup['live_members_after'] = []
            try:
                with self.assertRaisesRegex(H.HookFailure, 'CHILD_NOT_REAPED'):
                    hook.after_driver(child, start, self.clock())
            finally:
                child.returncode = None
                child.cec_cleanup['live_members_after'] = None
        self.assert_incomplete(producer)

    def test_expiry_and_shared_deadline_drift_prevent_collection(self):
        for case in ('expired', 'changed', 'clock'):
            with self.subTest(case=case):
                producer, hook = self.make()
                hook.before_driver()
                with self.child() as child:
                    start = self.retained(producer, hook, child)
                finish = self.clock()
                if case == 'expired': self.clock.offset += 30 * 10**9
                elif case == 'changed': producer.whole_deadline_ns += 1
                else: self.clock.offset -= 10**9
                with self.assertRaises(H.HookFailure):
                    hook.after_driver(child, start, finish)
                self.assert_incomplete(producer)
                self.clock.offset = 0

    def test_before_and_after_producer_failure_preserves_exception_and_raw_prefix(self):
        for phase in ('before_driver', 'after_driver'):
            with self.subTest(phase=phase):
                original = RuntimeError('PUBLIC_COLLECTION_FAILURE')
                def collect(role, deadline):
                    if self.fixture.phase == phase and role == 'v002':
                        raise original
                    return self.collect(role, deadline)
                producer, hook = self.make(collect=collect)
                if phase == 'before_driver':
                    with self.assertRaises(RuntimeError) as caught:
                        hook.before_driver()
                else:
                    hook.before_driver()
                    with self.child() as child:
                        start = self.retained(producer, hook, child)
                    with self.assertRaises(RuntimeError) as caught:
                        hook.after_driver(child, start, self.clock())
                self.assertIs(caught.exception, original)
                result = self.assert_incomplete(producer)
                self.assertIn('CONTROLLER_COLLECTION_FAILED', result['failure_codes'])
                name = P.REQUEST_NAME if phase == 'before_driver' else P.RESPONSE_NAME
                path = producer.private / name
                raw = path.read_bytes()
                self.assertEqual(json.loads(raw)['status'], 'INCOMPLETE')
                self.assertEqual(hook.cancel(), result)
                self.assertEqual(hook.cancel(), result)
                self.assertEqual(path.read_bytes(), raw)
                self.assertIsNone(producer.fd)

    def test_repeated_cancel_before_or_after_ready_publishes_once(self):
        for ready in (False, True):
            producer, hook = self.make()
            if ready: hook.before_driver()
            result = hook.cancel()
            images = {p.name: p.read_bytes() for p in producer.private.iterdir()}
            count = len(self.fixture.collections)
            self.assertEqual(hook.cancel(), result)
            hook.close()
            hook.close()
            self.assertEqual(hook.cancel(), result)
            self.assertEqual(count, len(self.fixture.collections))
            self.assertEqual(images, {p.name: p.read_bytes() for p in producer.private.iterdir()})

    def test_original_error_survives_cancel_and_close_failures(self):
        producer, hook = self.make()
        original = RuntimeError('PUBLIC_ORIGINAL_ERROR')
        cancellation = OSError('PUBLIC_CANCEL_ERROR')
        closing = OSError('PUBLIC_CLOSE_ERROR')
        real_cancel, real_close = producer.cancel, producer.close
        def cancel():
            real_cancel()
            raise cancellation
        def close():
            real_close()
            raise closing
        with patch.object(producer, 'cancel', side_effect=cancel) as cancelled, \
             patch.object(producer, 'close', side_effect=close) as closed:
            with self.assertRaises(RuntimeError) as caught:
                with hook:
                    raise original
            hook.close()
            self.assertIs(caught.exception, original)
            self.assertIn(cancellation, original.cec_secondary_errors)
            self.assertIn(closing, original.cec_secondary_errors)
            for _ in range(2):
                with self.assertRaises(OSError) as repeated:
                    hook.cancel()
                self.assertIs(repeated.exception, cancellation)
            self.assertEqual(cancelled.call_count, 1)
            self.assertEqual(closed.call_count, 1)
        self.assert_incomplete(producer)

    def test_internal_marker_error_survives_failing_cancel_and_close(self):
        producer, hook = self.make()
        hook.before_driver()
        cancellation, closing = OSError('PUBLIC_CANCEL'), OSError('PUBLIC_CLOSE')
        real_cancel, real_close = producer.cancel, producer.close
        def cancel():
            real_cancel()
            raise cancellation
        def close():
            real_close()
            raise closing
        with self.child() as child:
            with patch.object(producer, 'cancel', side_effect=cancel), patch.object(producer, 'close', side_effect=close):
                with self.assertRaisesRegex(H.HookFailure, 'START_MARKER') as caught:
                    hook.retain_driver(child, self.record(child, producer.whole_deadline_ns), True)
            self.assertEqual(caught.exception.cec_secondary_errors, (cancellation, closing))
        self.assert_incomplete(producer)

    def test_failed_collection_cannot_be_retried_or_request_overwritten(self):
        producer, hook = self.make()
        hook.before_driver()
        raw = (producer.private / P.REQUEST_NAME).read_bytes()
        hook.cancel()
        count = len(self.fixture.collections)
        with self.assertRaises(H.HookFailure):
            hook.before_driver()
        self.assertEqual(len(self.fixture.collections), count)
        self.assertEqual((producer.private / P.REQUEST_NAME).read_bytes(), raw)

    def test_real_supervisor_calls_actual_hook_producer_and_consumer(self):
        # Only daemon/telemetry inputs and workload selection are fixture seams.
        # Hook calls, producer I/O, consumer projection and child cleanup are real.
        f = self.fixture
        f.clock = {'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   'clock_name': 'CLOCK_MONOTONIC', 'time_namespace': os.stat('/proc/self/ns/time').st_ino}
        for snapshots in (f.before, f.after):
            for row in snapshots.values(): row['clock'] = copy.deepcopy(f.clock)
        for row in f.processes: row['boot_id'] = f.clock['boot_id']
        freezes = {'binary_sha256': {'node': '6' * 64, 'engine_guard': '8' * 64}}
        f.binding['freeze_sha256'] = A.digest(freezes)
        directory = f.directory / 'supervisor'
        directory.mkdir(mode=0o700)
        private = directory / 'private'
        private.mkdir(mode=0o700)
        producer = P.Producer(private, adapter=A, route_plan=f.plan, binding_without_route=f.binding,
            processes=f.processes, clock=f.clock, namespaces=f.namespaces, collect=self.collect,
            check_owned=f.owned, whole_deadline_ns=self.clock() + 20 * 10**9,
            snapshot_budget_ns=10**9, now_ns=self.clock)
        self.addCleanup(producer.close)
        executable = directory / 'PUBLIC_NOT_EXECUTED_NATIVE_IMAGE'
        executable.write_bytes(b'public synthetic workload freeze')
        hook = H.NetworkHook(producer, whole_deadline_ns=producer.whole_deadline_ns,
                             driver_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
        self.addCleanup(hook.close)
        records = [{'operator': r['operator_id'], 'kind': r['kind'], 'pid': r['pid'],
                    'start_ticks': r['start_ticks'], 'boot_id': r['boot_id']} for r in f.processes]
        run = SimpleNamespace(path=directory, processes=lambda: records, check_process=lambda _: True,
            manifest={'run_id': f.binding['run_id'], 'mode': f.binding['mode'],
                'profile_id_hex': f.binding['profile_id_hex'], 'config_hash_hex': f.binding['config_sha256'],
                'engine_genesis_sha256': f.binding['engine_genesis_sha256']},
            manifest_hash=f.binding['manifest_sha256'])
        samplers, saved = [], {}
        class Sampler:
            def __init__(self, _lab, _run, origin, **_kwargs):
                self.origin, self.clock = origin, {}
                self.value = {'driver_started_ns': None, 'driver_finished_ns': None, 'failure_codes': []}
                samplers.append(self)
            def offset(self): return str(time.monotonic_ns() - self.origin)
            def sample(self, phase, **_kwargs):
                return {'elapsed_ns': self.offset(), 'sample_finished_elapsed_ns': int(self.offset()), 'nodes': []}, False
        class NativeSampler:
            def __init__(self, *_args, **_kwargs):
                self.clock, self.value = {}, {'samples': []}
            def sample(self, phase, **_kwargs):
                self.value['samples'].append({'finished_ns': samplers[0].offset()})
                return False
        telemetry = SimpleNamespace(Sampler=Sampler, NativeSampler=NativeSampler, PERIOD_NS=5 * 10**9,
            SWEEP_NS=30 * 10**9, FINAL_GRACE_NS=32 * 10**9, SCOPE='PUBLIC_FIXTURE', NATIVE_SCOPE='PUBLIC_FIXTURE')
        def save(path, value):
            raw = value if isinstance(value, bytes) else json.dumps(value).encode()
            path.write_bytes(raw)
            saved[path.name] = json.loads(raw)
        def write_new(path, raw):
            # The real supervisor writes resources through an exclusive temporary
            # file followed by os.replace. Preserve that filesystem contract.
            with path.open('xb') as stream:
                stream.write(raw)
            saved[path.name] = json.loads(raw)
        lab = SimpleNamespace(encoded=lambda v: json.dumps(v).encode(), write_new=write_new,
                              atomic_json=save, LabError=ValueError)
        owned, proc, descendants = C.owned_child, C.proc_snapshot, C.descendants
        child_handles = []
        @contextlib.contextmanager
        def launch(_argv, stdout, stderr):
            with owned([sys.executable, '-I', '-B', '-c', 'import time;time.sleep(.1);raise SystemExit(7)'],
                       stdout, stderr) as child:
                child_handles.append(child)
                yield child
        def snapshot(pid):
            row = next((r for r in records if r['pid'] == pid), None)
            return {'pid': pid, 'start_ticks': int(row['start_ticks']), 'rss_bytes': 1} if row else proc(pid)
        group = S.unified_cgroup(Path('/proc/self/cgroup'))
        with patch.object(C, 'owned_child', side_effect=launch), patch.object(C, 'storage_snapshot', return_value=[]), \
             patch.object(C, 'proc_snapshot', side_effect=snapshot), \
             patch.object(C, 'descendants', side_effect=lambda pid: {pid} if pid in {r['pid'] for r in records} else descendants(pid)), \
             patch.object(S, 'load_storage_sampler', return_value=telemetry), \
             patch.object(S, 'DRIVER_CPUS', frozenset(os.sched_getaffinity(0))), \
             patch.object(S, 'thread_affinities', return_value={}), \
             patch.object(S, 'resource_contract', return_value={'relative_path': group, 'sample': {}, 'cgroup_io': {}, 'swap': {}}):
            code = S.supervise(C, lab, run, directory, executable, directory / 'PUBLIC_PLAN',
                'public.service', group, network_context={'freezes': freezes,
                    'generated_public_sha256': f.binding['generated_public_sha256'],
                    'route_plan': f.plan, 'namespaces': f.namespaces},
                network_hook=hook, driver_work_deadline_ns=producer.whole_deadline_ns)
        self.assertEqual(code, 7)
        self.assertIs(hook.child, child_handles[0])
        network = json.loads((directory / 'resources.json').read_bytes())['network_accounting']
        self.assertEqual(network['status'], 'COMPLETE')
        self.assertEqual(network['whole_participant_veth']['tx_bytes'], 1500)
        self.assertEqual(list(directory.glob('resources.json.tmp-*')), [])
        self.assertEqual(saved['process.json']['cleanup']['live_members_after'], [])
        self.assertFalse(saved['process.json']['cleanup']['forced_termination'])


if __name__ == '__main__':
    unittest.main()
