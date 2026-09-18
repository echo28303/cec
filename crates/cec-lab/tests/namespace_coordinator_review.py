"""Fixed-baseline review regressions, intentionally failing where defects remain.

Only public fixture run/image/resource contexts are substituted. Actual execute,
lease, cleanup, wait4 accounting, children and descriptors are exercised. No
native CEC image, real run state, secret, proof or benchmark is used. Run through
the canonical RAM-only recorder. Each worker prints its pre-rescue observation;
fixture rescue never changes that observation or the regression expectation.
"""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


K = load('review_coordinator', 'scripts/ironwood-concurrent-namespace.py')
F = load('review_public_join', 'crates/cec-lab/tests/namespace_lifecycle_accounting.py')


def public_run(join, directory):
    path = directory / 'public-run'
    path.mkdir(mode=0o700)
    (path / 'evidence').mkdir(mode=0o700)
    manifest = {'run_id': '1' * 32, 'mode': 'cec',
                'resources': {**join.C.EXPECTED_RESOURCES, 'max_pending': 4}, 'validators': []}
    raw = join.S.encoded(manifest)
    (path / 'manifest.json').write_bytes(raw)
    (path / 'manifest.json').chmod(0o600)
    (path / 'operation.lock').touch(mode=0o600)
    digest = join.S.sha(raw)
    join.S.PLAN.update(input={'run': str(path), 'run_id': manifest['run_id'],
                             'manifest_sha256': digest, 'mode': 'cec'}, plan_sha256='2' * 64)
    workload = directory / 'public-workload.json'
    workload.write_bytes(b'{}')
    workload.chmod(0o600)
    value = {'name': 'public-review', 'run_id': manifest['run_id'], 'manifest_sha256': digest,
             'kind': 'real_wallet', 'cgroup_io_mode': 'unavailable', 'workload': str(workload),
             'workload_sha256': join.S.sha(b'{}')}
    for name in ('driver', 'driver_freeze', 'network_freeze'):
        value[name], value[name + '_sha256'] = str(directory / ('public-' + name)), '3' * 64
    run = SimpleNamespace(path=path, manifest=manifest, manifest_hash=digest,
                          processes=lambda: [], save_processes=lambda rows: None)
    return run, value


def cleanup_worker(directory, fault):
    join = F.PublicJoin(directory)
    run, value = public_run(join, directory)
    lab = ModuleType('declared_public_run_context')
    lab.encoded = join.S.encoded
    lab.new_directory = lambda path: path.mkdir(mode=0o700)
    lab.write_new = lambda path, raw: path.write_bytes(raw)
    lab.atomic_json = lambda path, value: path.write_bytes(join.S.encoded(value))
    lab.RunContext = lambda ops: ops
    lab.Run = lambda path, context: run
    saved_mod = join.S.mod
    saved_affinity = os.sched_setaffinity
    primary = K.Refused('PUBLIC_BODY_FAILURE')
    secondary = OSError('PUBLIC_AFFINITY_FAILURE')
    retained, descriptors, close_calls = [], [], []
    outcome = {}

    def topology(holders, owned_descriptors):
        fd = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        descriptors.append(fd)
        owned_descriptors.append(fd)
        item, _ = join.child('public-cleanup-child')
        retained.append(item)
        # Deliberate topology failure after ownership is retained, before return.
        raise primary

    def affinity(pid, cpus):
        if fault == 'cleanup-affinity':
            raise secondary
        if fault == 'cleanup-signal':
            os.kill(os.getpid(), signal.SIGTERM)
        return saved_affinity(pid, cpus)

    close_all = join.S.close_all
    def close():
        close_calls.append('close_all')
        return close_all()

    original_popen = subprocess.Popen
    with contextlib.ExitStack() as patches:
        for obj, name, replacement in (
            (K, 'S', join.S), (K, 'B', join.A), (K, 'C', join.C),
            (K, 'operations', lambda held: SimpleNamespace(client=None)),
            (K, 'topology', topology),
            (join.S, 'mod', lambda name: lab if name == 'lab' else saved_mod(name)),
            (join.S, 'fresh_run', lambda run: None), (join.S, 'close_all', close),
            (join.A, 'ALL_CPUS', frozenset(os.sched_getaffinity(0))),
            (join.A, 'topology', lambda: {'scope': 'PUBLIC_RESOURCE_CONTEXT'}),
            (join.A, 'host_ram_headroom', lambda: {'scope': 'PUBLIC_RESOURCE_CONTEXT'}),
            (join.A, 'resource_contract', lambda *a, **kw: {'relative_path': join.S.PLAN['resources']['cgroup']}),
            (join.A, 'canonical', lambda path, *args: path),
            (join.A, 'validate_workload', lambda raw: {'schema': 'PUBLIC_WORKLOAD_CONTEXT'}),
            (join.A, 'load_freezes', lambda *args: (directory / 'public-unused-driver', {})),
            (join.A, 'prepare', lambda *args: (directory / 'public-unused-plan', {})),
            (join.C, 'storage_snapshot', lambda run: []),
            (os, 'sched_setaffinity', affinity),
        ):
            patches.enter_context(patch.object(obj, name, replacement))
        accounting = join.A.LifecycleAccounting()
        try:
            try:
                with accounting, join.S.driver_signal_policy(join.C):
                    outcome['execute_exit'] = K.execute(value, accounting)
            except BaseException as error:
                outcome['escaped'] = str(error)
                outcome['escaped_is_original'] = error is primary
        finally:
            outcome['pre_rescue'] = {
                'close_all_calls': len(close_calls),
                'remaining_children': sorted(join.A.direct_children()),
                'descriptors_open': [fd for fd in descriptors if Path(f'/proc/self/fd/{fd}').exists()],
                'accounting_complete': accounting.finished['complete'],
                'accounting_reasons': accounting.finished['reason_codes'],
                'terminals': [row['terminal'] for row in accounting.rows],
            }
            result_path = run.path / 'evidence/concurrent-public-review/result.json'
            outcome['persisted'] = json.loads(result_path.read_bytes())
            # Exact fixture rescue after the observed product failure. The
            # retained AccountedPopen still delegates waits to the same reaper.
            patches.enter_context(patch.object(os, 'sched_setaffinity', saved_affinity))
            rows = join.cleanup()
            for fd in descriptors:
                if Path(f'/proc/self/fd/{fd}').exists():
                    os.close(fd)
            outcome['rescue'] = {'all_absent': all(row['reaped'] and row['identity_absent'] for row in rows),
                'remaining': sorted(join.A.direct_children()), 'popen_restored': subprocess.Popen is original_popen,
                'subreaper_restored': join.A.subreaper() == 0,
                'children': [{'pid': row['pid'], 'start_ticks': row['start_ticks']} for row in rows]}
    return outcome


def lease_worker(directory):
    join = F.PublicJoin(directory)
    run, _ = public_run(join, directory)
    held = join.S.HeldRunLease(run.path, run.manifest['run_id'], run.manifest_hash,
                              join.S.PLAN['work_deadline_ns'])
    held.__enter__()
    first, second, original_close = held.fd, held.parent_fd, os.close
    body = K.Refused('PUBLIC_BODY_FAILURE')
    close_error = OSError('PUBLIC_CONSUMED_LEASE_CLOSE')
    calls, replacement = [], None
    def consume(fd):
        nonlocal replacement
        calls.append(fd)
        original_close(fd)
        if fd == first:
            replacement = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
            assert replacement == first
            raise close_error
    try:
        try:
            with patch.object(os, 'close', consume):
                held.__exit__(type(body), body, body.__traceback__)
        except BaseException as error:
            escaped = error
        else:
            escaped = None
        outcome = {'calls': list(calls), 'parent_fd': second,
            'parent_still_open': Path(f'/proc/self/fd/{second}').exists(),
            'stale_consumed_fd': held.fd == first,
            'original_preserved': escaped is None or escaped is body,
            'escaped': None if escaped is None else str(escaped)}
        held._close()
        outcome['replacement_survived_retry'] = Path(f'/proc/self/fd/{replacement}').exists()
        return outcome
    finally:
        for fd in (replacement, second):
            if fd is not None and Path(f'/proc/self/fd/{fd}').exists():
                original_close(fd)


class CoordinatorReview(unittest.TestCase):
    def worker(self, case):
        with tempfile.TemporaryDirectory(prefix='coordinator-review-public-', dir=ROOT / '.local') as tmp:
            result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                '--worker', case, tmp], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            lines = result.stdout.decode().splitlines()
            value = json.loads(lines[-1])
            print('PUBLIC_REVIEW_OBSERVATION ' + json.dumps({'case': case, 'observation': value}), flush=True)
            if 'rescue' in value:
                self.assertEqual(value['rescue']['remaining'], [])
                self.assertTrue(value['rescue']['all_absent'])
                self.assertTrue(value['rescue']['popen_restored'])
                self.assertTrue(value['rescue']['subreaper_restored'])
            return value

    def test_control_body_failure_closes_children_and_descriptors_before_finish(self):
        value = self.worker('cleanup-control')
        self.assertEqual(value['execute_exit'], 1)
        self.assertEqual(value['persisted']['failure_code'], 'PUBLIC_BODY_FAILURE')
        self.assertEqual(value['pre_rescue']['remaining_children'], [])
        self.assertEqual(value['pre_rescue']['descriptors_open'], [])
        self.assertTrue(value['pre_rescue']['accounting_complete'])

    def test_cleanup_affinity_failure_still_attempts_children_and_descriptors(self):
        value = self.worker('cleanup-affinity')
        self.assertEqual(value['pre_rescue']['remaining_children'], [], value['pre_rescue'])
        self.assertEqual(value['pre_rescue']['descriptors_open'], [])
        self.assertEqual(value['pre_rescue']['close_all_calls'], 1)

    def test_cleanup_affinity_failure_preserves_original_failure_record(self):
        value = self.worker('cleanup-affinity')
        self.assertEqual(value['persisted'].get('failure_code'), 'PUBLIC_BODY_FAILURE', value['persisted'])
        self.assertEqual(value['persisted']['status'], 'FAIL')
        self.assertTrue('escaped' not in value or value['escaped_is_original'])

    def test_real_sigterm_during_cleanup_preserves_body_and_attempts_resources(self):
        value = self.worker('cleanup-signal')
        self.assertEqual(value['execute_exit'], 1)
        self.assertEqual(value['persisted']['failure_code'], 'PUBLIC_BODY_FAILURE')
        self.assertEqual(value['persisted']['termination_signal'], signal.SIGTERM)
        self.assertEqual(value['pre_rescue']['remaining_children'], [])
        self.assertEqual(value['pre_rescue']['descriptors_open'], [])
        self.assertTrue(value['pre_rescue']['accounting_complete'])

    def test_lease_consumed_close_still_attempts_parent_without_retrying_reused_fd(self):
        value = self.worker('lease')
        self.assertFalse(value['parent_still_open'], value)
        self.assertFalse(value['stale_consumed_fd'])
        self.assertTrue(value['replacement_survived_retry'])

    def test_lease_cleanup_preserves_original_exception(self):
        value = self.worker('lease')
        self.assertTrue(value['original_preserved'], value)

    def test_actual_coordinator_terminal_projection_is_accepted_by_exporter(self):
        fixture_module = load('review_export_fixtures', 'crates/cec-lab/tests/concurrent_export.py')
        fixture = fixture_module.ConcurrentExport()
        fixture.setUp()
        try:
            data = fixture.fixture()
            fixture.project(data)  # Positive control using the existing fixture.
            rows = data[2]['lifecycle_task_io']['direct_children'][:8]
            # Complete explicit public ownership/accounting fixture. The old
            # reproduction omitted these joins because the producer did not
            # check them. The original failing source and assertions are retained
            # in f5335d4; no exporter check or positive expectation is relaxed.
            items = [{'child': SimpleNamespace(pid=row['pid'], returncode=row['exit_code'],
                                               cec_accounting_index=index),
                      'record': {'pid': row['pid'], 'start_ticks': row['start_ticks'],
                                 'exit_code': row['exit_code'], 'reaped': True, 'identity_absent': True},
                      'native_record': {'pid': row['pid'], 'kind': row['role'],
                                        'start_ticks': str(row['start_ticks']), 'exit_code': row['exit_code'],
                                        'terminal': 'EXIT_OBSERVED'}} for index, row in enumerate(rows)]
            accounting = SimpleNamespace(rows=rows, handles={i: item['child'] for i, item in enumerate(items)})
            owner = K.OwnedRun(data[0], None, items, accounting)
            with patch.object(K, 'S', SimpleNamespace(OWNED=items)):
                data[2]['owned_network_children'] = owner.observations()
            fixture.project(data)  # Must accept the coordinator's real shape.
        finally:
            fixture.doCleanups()

    def test_real_public_daemon_stop_produces_exit_observed(self):
        value = self.worker('daemon-terminal')
        self.assertEqual(value['terminal'], 'EXIT_OBSERVED')
        self.assertEqual(value['wait_terminal'], 'WAIT4_REAPED')
        self.assertEqual(value['export_terminal'], 'OWNED_CHILD_REAPED')
        self.assertEqual(value['remaining'], [])


def daemon_worker(directory):
    join = F.PublicJoin(directory)
    with join.A.LifecycleAccounting() as accounting:
        item, _ = join.child('v000-node', 'import time;time.sleep(.05)')
        item['native_record'] = {'kind': 'node', 'operator': 'v000',
            'pid': item['child'].pid, 'start_ticks': str(item['record']['start_ticks'])}
        accounting.tag(item['child'], 'node', 0)
        run = SimpleNamespace(processes=lambda: [item['native_record']], save_processes=lambda rows: None)
        # Wait for normal public child exit before non-strict stop; no signaling
        # a native process and no fabricated native-image validation.
        F.until(lambda: join.S.exit_observed(item))
        join.S.begin_cleanup()
        try:
            join.S.daemon_stop(run, [item], strict=False)
        finally:
            rows = join.cleanup()
        observed = accounting.finish()
        with patch.object(K, 'S', join.S):
            exported = K.OwnedRun(run, None, [item], accounting).observations()
    return {'terminal': item['native_record']['terminal'],
        'wait_terminal': observed['direct_children'][0]['terminal'],
        'export_terminal': exported[0]['terminal'],
        'remaining': sorted(join.A.direct_children()),
        'all_absent': all(row['identity_absent'] for row in rows)}


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--worker':
        case, directory = sys.argv[2], Path(sys.argv[3])
        value = (lease_worker(directory) if case == 'lease' else daemon_worker(directory)
                 if case == 'daemon-terminal' else cleanup_worker(directory, case))
        print(json.dumps(value))
    else:
        unittest.main(verbosity=2)
