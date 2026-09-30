"""Public coordinator boundaries, not native or A5 qualification.

Real source files, descriptors, PID ownership and non-reaping observation are
exercised. Run/lease/native-image contexts in worker cases are explicitly public
fixtures. Six public namespaces are exercised without configured native routes.
No wallet, key, native daemon or benchmark is launched.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


K = module('public_coordinator_boundary', ROOT / 'scripts/ironwood-concurrent-namespace.py')


def entry_snapshot():
    fields = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()
    return {'pid': os.getpid(), 'parent': os.getppid(), 'start_ticks': int(fields[19]),
            'cgroup': Path('/proc/self/cgroup').read_text(),
            'namespaces': {name: os.stat('/proc/self/ns/' + name).st_ino for name in ('net', 'user', 'time')},
            'affinity': sorted(os.sched_getaffinity(0)), 'usage': K.B.accounting_snapshot()}


def entry_worker(directory, stage, descriptor=None):
    directory = Path(directory)
    K.bootstrap()
    if stage == 'before':
        image = directory / 'python-image'
        shutil.copyfile(Path(sys.executable).resolve(), image)
        image.chmod(0o500)
        before = entry_snapshot()
        (directory / 'before.json').write_text(json.dumps(before))
        exec_adapter = module('public_entry_exec_adapter', ROOT / 'scripts/cec-net-exec.py')
        unshare = directory / 'unshare-image'
        shutil.copyfile('/usr/bin/unshare', unshare)
        unshare.chmod(0o500)
        until = time.monotonic() + 5
        unshare_fd, _ = exec_adapter.verified_executable(unshare,
            hashlib.sha256(unshare.read_bytes()).hexdigest(), until)
        python_fd, _ = exec_adapter.verified_executable(image, K.B.PYTHON_EXECUTABLE_SHA, until)
        try:
            K.replace_with_namespace(unshare_fd, python_fd, unshare, Path(__file__).resolve(),
                                     ['--entry-after', str(directory), str(python_fd)])
        finally:
            os.close(python_fd)
            os.close(unshare_fd)
    else:
        actual = entry_snapshot()
        retained = os.fstat(descriptor)
        executing = os.stat('/proc/self/exe')
        actual['held_python_matches_exe'] = os.path.samestat(retained, executing)
        actual['python_hash'] = hashlib.sha256(Path(f'/proc/self/fd/{descriptor}').read_bytes()).hexdigest()
        actual['direct_children'] = sorted(K.B.direct_children())
        print(json.dumps(actual), flush=True)
        os.close(descriptor)


def observed_worker(directory):
    fixture = module('public_retained_observation', ROOT / 'crates/cec-lab/tests/namespace_lifecycle_accounting.py')
    join = fixture.PublicJoin(Path(directory))
    original = subprocess.Popen
    with join.A.LifecycleAccounting() as accounting, patch.object(K, 'S', join.S):
        try:
            item, release = join.child()
            item['native_record'] = {'kind': 'public-role-fixture'}
            run = SimpleNamespace(check_process=lambda record: record is item['native_record'])
            held = SimpleNamespace(assert_held=lambda value: None)
            owner = K.OwnedRun(run, held, [item], accounting)
            live = [owner.observe(item['child']) for _ in range(5)]
            release.touch()
            fixture.until(lambda: join.S.exit_observed(item))
            terminal = [owner.observe(item['child']) for _ in range(5)]
            before_reap = item['child'].returncode
            row_before = dict(accounting.rows[item['child'].cec_accounting_index])
            exited = join.S.reap(item, time.monotonic() + 3)
        finally:
            rows = join.cleanup()
            result = accounting.finish()
    return {'live': live, 'terminal': terminal, 'before_reap': before_reap,
            'row_terminal_before_reap': row_before['terminal'], 'exit': exited,
            'accounting': result['complete'], 'wait4_exit': result['direct_children'][0]['exit_code'],
            'closed': all(row['reaped'] and row['identity_absent'] for row in rows),
            'popen_restored': subprocess.Popen is original, 'remaining': sorted(join.A.direct_children()),
            'subreaper_restored': join.A.subreaper() == 0}


def counter_worker(directory):
    fixture = module('public_counter_retention', ROOT / 'crates/cec-lab/tests/namespace_lifecycle_accounting.py')
    join = fixture.PublicJoin(Path(directory))
    descriptors, holders, links = [], {}, {}
    with join.A.LifecycleAccounting() as accounting, patch.object(K, 'S', join.S):
        try:
            user_fd = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
            descriptors.append(user_fd)
            for role in join.S.ROLES:
                release = Path(directory) / ('release-' + role)
                code = ('import ctypes,time;from pathlib import Path;'
                        'assert ctypes.CDLL(None).unshare(0x40000000)==0;'
                        f'p=Path({str(release)!r});end=time.monotonic()+10\n'
                        'print("PUBLIC_READY",flush=True)\n'
                        'while not p.exists() and time.monotonic()<end:time.sleep(.002)\n'
                        'raise SystemExit(7)')
                item, _unused = join.child('holder-' + role, code)
                fixture.until(lambda: Path(item['stdout'].name).read_bytes() == b'PUBLIC_READY\n')
                holders[role] = item
                item['namespace'] = join.S.namespaces(item['child'].pid)
                fd = os.open(f'/proc/{item["child"].pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
                descriptors.append(fd)
                links[role] = fd
            counter = K.CounterOwner(None, holders, links, user_fd, {}, None, {})
            actual = counter.namespaces()
            checks = {'six_actual_namespaces': len({v['net'] for v in actual.values()}) == 6}
            first, second = join.S.ROLES[:2]
            old = holders[first]['namespace']
            holders[first]['namespace'] = {**old, 'net': old['net'] + 123456}
            try:
                counter.namespaces()
                raise AssertionError('PUBLIC_FORGED_NAMESPACE_ACCEPTED')
            except K.Refused:
                checks['forged_json_refused'] = True
            finally:
                holders[first]['namespace'] = old
            original_fd = links[first]
            links[first] = links[second]
            try:
                counter.namespaces()
                raise AssertionError('PUBLIC_FOREIGN_DESCRIPTOR_ACCEPTED')
            except join.E.ExecFailure:
                checks['wrong_actual_descriptor_refused'] = True
            finally:
                links[first] = original_fd
            (Path(directory) / ('release-' + first)).touch()
            fixture.until(lambda: join.S.exit_observed(holders[first]))
            join.S.reap(holders[first], time.monotonic() + 3)
            try:
                counter.namespaces()
                raise AssertionError('PUBLIC_REAPED_HOLDER_ACCEPTED')
            except join.S.Failure:
                checks['reaped_holder_refused'] = True
        finally:
            rows = join.cleanup()
            errors = []
            checks['namespace_fds_closed'] = K.close_descriptors(descriptors, errors) and not errors
            result = accounting.finish()
    return {**checks, 'closed_children': len(rows),
            'all_absent': all(row['reaped'] and row['identity_absent'] for row in rows),
            'accounting_complete': result['complete'], 'remaining': sorted(join.A.direct_children())}


class Boundaries(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='namespace-coordinator-public-', dir=ROOT / '.local')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def freeze(self):
        source = self.base / 'source'
        source.mkdir(mode=0o700)
        names = [*K.PINS, 'cec-net-routing.py', 'ironwood-native-namespace-smoke.py',
                 'ironwood-concurrent-namespace.py']
        for name in names:
            (source / name).write_bytes((ROOT / 'scripts' / name).read_bytes())
        return source

    def test_actual_frozen_bootstrap_joins_exact_sources_without_native_execution(self):
        source = self.freeze()
        frozen = module('public_frozen_coordinator', source / K.SELF.name)
        with patch.dict(os.environ):
            contract = frozen.bootstrap()
        self.assertEqual(contract.kind, 'concurrent')
        self.assertEqual(set(contract.extra_sources), frozen.S.RuntimeContract.CONCURRENT_SOURCES)
        self.assertEqual(contract.extra_sources[K.SELF.name],
                         hashlib.sha256((source / K.SELF.name).read_bytes()).hexdigest())
        self.assertEqual(frozen.B.SOURCE_DIRECTORY, source)
        self.assertEqual(frozen.N.ROUTING_PATH, source / 'cec-net-routing.py')
        self.assertEqual(frozen.S.OWNED, [])

    def test_modified_frozen_source_refuses_before_its_code_can_execute(self):
        source = self.freeze()
        path = source / 'cec-bench-concurrent.py'
        path.write_text("raise RuntimeError('UNREVIEWED_EXECUTION')\n")
        frozen = module('public_changed_coordinator', source / K.SELF.name)
        with patch.dict(os.environ), self.assertRaisesRegex(frozen.Refused, '^SOURCE_PIN$'):
            frozen.bootstrap()

    def test_missing_frozen_source_has_no_live_checkout_fallback(self):
        source = self.freeze()
        (source / 'cec-bench-network.py').unlink()
        frozen = module('public_missing_coordinator', source / K.SELF.name)
        with patch.dict(os.environ), self.assertRaises(FileNotFoundError):
            frozen.bootstrap()

    def test_held_bootstrap_source_rejects_linked_parent_and_replaced_file(self):
        source = self.base / 'real'
        source.mkdir()
        path = source / 'small.py'
        path.write_bytes(b'PUBLIC = 1\n')
        wanted = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(K.held_source(path, wanted), b'PUBLIC = 1\n')
        linked = self.base / 'linked'
        linked.symlink_to(source, target_is_directory=True)
        with self.assertRaises(OSError):
            K.held_source(linked / path.name, wanted)
        original_read, replaced = os.read, False
        def read_replace(fd, size):
            nonlocal replaced
            raw = original_read(fd, size)
            if raw and not replaced:
                replaced = True
                other = source / 'other.py'
                other.write_bytes(b'PUBLIC = 1\n')
                other.replace(path)
            return raw
        with patch.object(K.os, 'read', read_replace), self.assertRaisesRegex(K.Refused, '^SOURCE_CHANGED$'):
            K.held_source(path, wanted)

    def test_consumed_close_error_attempts_others_and_never_retries_reused_alias(self):
        first = os.open('/dev/null', os.O_RDONLY)
        second = os.open('/dev/null', os.O_RDONLY)
        saved_close, replacement, calls = os.close, None, []
        descriptors, errors = [first, second, second], []
        def consume_then_fail(fd):
            nonlocal replacement
            calls.append(fd)
            saved_close(fd)
            if fd == second:
                replacement = os.open('/dev/null', os.O_RDONLY)
                self.assertEqual(replacement, second)
                raise OSError('PUBLIC_CONSUMED_CLOSE')
        try:
            with patch.object(K.os, 'close', consume_then_fail):
                self.assertFalse(K.close_descriptors(descriptors, errors))
            self.assertEqual(calls, [second, first])
            self.assertEqual(errors, ['NAMESPACE_DESCRIPTOR_CLOSE_FAILED'])
            self.assertEqual(descriptors, [])
            os.fstat(replacement)
            with self.assertRaises(OSError):
                os.fstat(first)
            self.assertTrue(K.close_descriptors(descriptors, []))
            os.fstat(replacement)
        finally:
            for fd in (first, replacement):
                if fd is not None:
                    try:
                        saved_close(fd)
                    except OSError:
                        pass

    def test_real_terminal_observation_never_consumes_wait4(self):
        worker = self.base / 'worker'
        worker.mkdir(mode=0o700)
        result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                 '--observe-worker', str(worker)], capture_output=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        self.assertEqual(value, {'live': [True] * 5, 'terminal': [False] * 5, 'before_reap': None,
            'row_terminal_before_reap': 'LIVE', 'exit': 7, 'accounting': True, 'wait4_exit': 7,
            'closed': True, 'popen_restored': True, 'remaining': [], 'subreaper_restored': True})

    def test_real_namespace_exec_keeps_pid_cgroup_time_affinity_and_prior_usage(self):
        worker = self.base / 'entry'
        worker.mkdir(mode=0o700)
        with subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                               '--entry-before', str(worker)], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            stdout, stderr = child.communicate(timeout=12)
            self.assertEqual(child.returncode, 0, stderr.decode())
            after = json.loads(stdout)
            before = json.loads((worker / 'before.json').read_bytes())
            self.assertEqual(before['pid'], child.pid)
            for field in ('pid', 'parent', 'start_ticks', 'cgroup', 'affinity'):
                self.assertEqual(before[field], after[field], field)
            self.assertEqual(before['namespaces']['time'], after['namespaces']['time'])
            self.assertNotEqual(before['namespaces']['net'], after['namespaces']['net'])
            self.assertNotEqual(before['namespaces']['user'], after['namespaces']['user'])
            self.assertEqual(before['usage']['children'], after['usage']['children'])
            self.assertGreaterEqual(after['usage']['started_ns'], before['usage']['finished_ns'])
            self.assertTrue(after['held_python_matches_exe'])
            self.assertEqual(after['python_hash'], 'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f')
            self.assertEqual(after['direct_children'], [])
        self.assertFalse(Path('/proc').joinpath(str(child.pid)).exists())

    def test_counter_census_uses_actual_retained_holders_and_typed_descriptors(self):
        worker = self.base / 'counter'
        worker.mkdir(mode=0o700)
        result = subprocess.run(['/usr/bin/unshare', '--user', '--net', '--map-current-user', '--keep-caps',
                                 sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                 '--counter-worker', str(worker)], capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {'six_actual_namespaces': True,
            'forged_json_refused': True, 'wrong_actual_descriptor_refused': True,
            'reaped_holder_refused': True, 'namespace_fds_closed': True, 'closed_children': 5,
            'all_absent': True, 'accounting_complete': True, 'remaining': []})

    def test_benchmark_sidecar_cannot_change_run_or_accept_unknown_operation(self):
        with patch.dict(os.environ):
            K.bootstrap()
        run_id, digest = '1' * 32, '2' * 64
        plan = {'input': {'run_id': run_id, 'manifest_sha256': digest}}
        value = {'schema': 'cec-ironwood-namespace-benchmark-v1', 'name': 'public-case',
                 'kind': 'real_wallet', 'run_id': run_id, 'manifest_sha256': digest,
                 'cgroup_io_mode': 'unavailable',
                 'time_image': {'path': str(K.S.REPO / '.local/public-time-fixture'),
                                'sha256': K.B.GNU_TIME_SHA, 'bytes': 10}}
        for name in ('workload', 'driver', 'driver_freeze', 'network_freeze'):
            value[name], value[name + '_sha256'] = str(self.base / name), digest
        self.assertEqual(K.benchmark(K.S.encoded(value), plan), value)
        for field, wrong in (('run_id', '3' * 32), ('manifest_sha256', '3' * 64),
                             ('kind', 'unchecked'), ('cgroup_io_mode', 'auto'), ('workload', '../escape')):
            with self.subTest(field=field), self.assertRaises(K.Refused):
                K.benchmark(K.S.encoded({**value, field: wrong}), plan)
        with self.assertRaisesRegex(K.Refused, '^BENCHMARK_FIELDS$'):
            K.benchmark(K.S.encoded({**value, 'command': ['public-command']}), plan)
        changed = {**value, 'time_image': {**value['time_image'], 'path': str(K.S.REPO / '.local/../outside')}}
        with self.assertRaisesRegex(K.Refused, '^BENCHMARK_TIME_IMAGE$'):
            K.benchmark(K.S.encoded(changed), plan)
        sequential = {**value, 'schema': 'cec-ironwood-sequential-namespace-benchmark-v1',
                      'execution': 'sequential'}
        self.assertEqual(K.benchmark(K.S.encoded(sequential), plan), sequential)
        for changes in ({'kind': 'consensus_only'}, {'execution': 'concurrent'},
                        {'schema': value['schema']}, {'execution': 'unchecked'},
                        {'run_id': '3' * 32}, {'command': ['public-command']}):
            with self.subTest(sequential=changes), self.assertRaises(K.Refused):
                K.benchmark(K.S.encoded({**sequential, **changes}), plan)
        with self.assertRaises(K.Refused):
            K.benchmark(K.S.encoded({k: v for k, v in sequential.items() if k != 'execution'}), plan)

        w06 = {**value, 'schema': 'cec-ironwood-w06-successor-namespace-benchmark-v1',
               'workload_id': 'W06',
               'w06_authority': {'path': str(self.base / 'w06-authority.json'), 'sha256': digest}}
        self.assertEqual(K.benchmark(K.S.encoded(w06), plan), w06)
        for changed in ({**w06, 'workload_id': 'W09'},
                        {**w06, 'w06_authority': {'path': '../escape', 'sha256': digest}},
                        {key: item for key, item in w06.items() if key != 'w06_authority'}):
            with self.assertRaises(K.Refused):
                K.benchmark(K.S.encoded(changed), plan)

        measured = {**value, 'workload_id': 'W01', 'source_commit': '4' * 40,
                    'purpose': 'A5_MEASURED_POPULATION', 'performance_population': True,
                    'measured_preparation_plan': {'path': str(self.base / 'preparation-plan.json'),
                                                  'sha256': digest}}
        self.assertEqual(K.benchmark(K.S.encoded(measured), plan), measured)
        for field, wrong in (('purpose', 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'),
                             ('performance_population', False), ('performance_population', 1),
                             ('source_commit', '4' * 39), ('workload_id', 'unchecked'),
                             ('measured_preparation_plan', {'path': '../escape', 'sha256': digest})):
            with self.subTest(measured_field=field), self.assertRaises(K.Refused):
                K.benchmark(K.S.encoded({**measured, field: wrong}), plan)
        for field in K.MEASURED_FIELDS:
            with self.subTest(missing=field), self.assertRaises(K.Refused):
                K.benchmark(K.S.encoded({key: item for key, item in measured.items() if key != field}), plan)
        self.assertIsNone(K.validate_measured_context(value, None, None))

    def test_w06_hook_orders_pressure_before_counter_closeout_and_preserves_helper_census(self):
        events = []
        class Transport:
            def before_driver(self): events.append('counter-before'); return {'status': 'READY'}
            def retain_driver(self, *_args): events.append('counter-retain')
            def after_driver(self, *_args): events.append('counter-after'); return {'status': 'COMPLETE'}
            def cancel(self): events.append('counter-cancel')
            def close(self, _primary=None): events.append('counter-close')
        class Pressure:
            finished = True
            def before_driver(self): events.append('pressure-before'); return {'status': 'READY'}
            def retain_driver(self, *_args): events.append('pressure-retain')
            def after_driver(self, *_args): events.append('pressure-after'); return {'status': 'COMPLETE'}
            def cancel(self): events.append('pressure-cancel')
            def resource_children(self): return ['helper']
        hook = K.W06NetworkHook(Transport(), Pressure())
        self.assertEqual(hook.before_driver(), {'status': 'READY'})
        hook.retain_driver(object(), {}, 1)
        self.assertEqual(hook.resource_children(), ['helper'])
        self.assertEqual(hook.after_driver(object(), 1, 2), {'status': 'COMPLETE'})
        hook.close()
        self.assertEqual(events, ['counter-before', 'pressure-before', 'counter-retain', 'pressure-retain',
                                  'pressure-after', 'counter-after', 'counter-close'])


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--observe-worker':
        print(json.dumps(observed_worker(sys.argv[2])))
    elif len(sys.argv) == 3 and sys.argv[1] == '--entry-before':
        entry_worker(sys.argv[2], 'before')
    elif len(sys.argv) == 4 and sys.argv[1] == '--entry-after':
        entry_worker(sys.argv[2], 'after', int(sys.argv[3]))
    elif len(sys.argv) == 3 and sys.argv[1] == '--counter-worker':
        print(json.dumps(counter_worker(sys.argv[2])))
    else:
        unittest.main(verbosity=2)
