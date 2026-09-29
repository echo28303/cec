"""Public coordinator ownership joins and late lease failure regressions.

No native image, key, network workload or private run is used. Structural
negative cases complement the real public-child export regression in the
retained independent review. Run under the canonical RAM-only recorder.
"""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('closeout_review', Path(__file__).with_name('namespace_coordinator_review.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
K = R.K


def fixture():
    child = SimpleNamespace(pid=700, returncode=0, cec_accounting_index=0)
    item = {'child': child,
            'native_record': {'pid': 700, 'start_ticks': '400', 'kind': 'node',
                              'terminal': 'EXIT_OBSERVED', 'exit_code': 0},
            'record': {'pid': 700, 'start_ticks': 400, 'reaped': True,
                       'identity_absent': True, 'exit_code': 0}}
    row = {'pid': 700, 'start_ticks': 400, 'role': 'node', 'terminal': 'WAIT4_REAPED', 'exit_code': 0}
    accounting = SimpleNamespace(rows=[row], handles={0: child})
    return item, row, accounting, K.OwnedRun(None, None, [item], accounting)


def lease_worker(directory, fault='lease'):
    original_join = R.F.PublicJoin
    events = []
    def instrumented(path):
        join = original_join(path)
        original_lease, original_finish = join.S.lease, join.A.LifecycleAccounting.finish
        @contextlib.contextmanager
        def lease(run):
            with original_lease(run) as held:
                yield held
            events.append('lease-released')
            if fault == 'lease':
                raise K.Refused('PUBLIC_LATE_LEASE_FAILURE')
        def finish(accounting):
            events.append('accounting-finished')
            if 'lease-released' not in events:
                raise AssertionError('ACCOUNTING_BEFORE_LEASE_RELEASE')
            return original_finish(accounting)
        join.S.lease = lease
        join.A.LifecycleAccounting.finish = finish
        if fault == 'swap':
            def missing_swap(*args):
                raise ValueError('PUBLIC_FINAL_SWAP_UNAVAILABLE')
            join.A.load_ram_only = lambda: SimpleNamespace(zero_swap_snapshot=missing_swap)
        return join
    with patch.object(R.F, 'PublicJoin', instrumented):
        value = R.cleanup_worker(directory, 'cleanup-control')
    value['lease_events'] = events
    return value


def forwarder_worker(directory, fault):
    """Real retained Python children carry actual producer terminal encoding."""
    group = Path('/proc/self/cgroup').read_text().strip()
    assert group.startswith('0::/') and '\n' not in group
    join = R.F.PublicJoin(directory, component_cgroup=group[3:])
    S = join.S
    spec = importlib.util.spec_from_file_location('public_forwarder_terminal', ROOT / 'scripts/test_cec_net_forwarder.py')
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    producer = fixture.F
    plan = producer.routing_module().build_route_plan(*fixture.plan_inputs())
    S.PLAN['routes'] = plan
    S.MODULES['cec-net-forwarder.py'] = producer
    namespace = S.namespaces()
    parent = {'pid': os.getpid(), 'start_ticks': S.process(os.getpid())['start_ticks'],
              'boot_id': S.PLAN['clock']['boot_id']}
    zero_swap = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
                 'events': {'high': 0, 'max': 0, 'fail': 0}}
    items, result = {}, {'status': 'FAIL', 'failure_code': 'PUBLIC_PRIMARY_BODY_FAILURE'}
    primary = join.A.Failure('PUBLIC_PRIMARY_BODY_FAILURE')
    cleanup_error = None
    try:
        with join.A.LifecycleAccounting() as accounting:
            # A failed first role must not stop signaling/draining later roles.
            for role in ('client', *S.VALIDATORS):
                source = {'schema': 'cec-fixed-tcp-forwarder-input-v1', 'plan': plan, 'participant': role,
                          'namespace': namespace, 'parent': parent, 'resources': S.PLAN['resources'],
                          'links': {}, 'work_seconds': 10, 'connect_milliseconds': 2000,
                          'drain_milliseconds': 1000}
                binding = {'input_sha256': S.sha(S.encoded(source)), 'participant': role,
                           'namespace': namespace, 'context': plan['context']}
                routes = producer.participant_routes(plan, role, producer.routing_module())
                ticks = [1.0]
                pump = producer.Forwarder(routes, plan['limits'], 2.0, clock=lambda: ticks[0])
                failed = role == 'client' and fault != 'success'
                if failed:
                    ticks[0] = 2.0
                    try:
                        pump.step(0)
                    except producer.ForwarderFailure:
                        pass
                else:
                    pump.request_stop()
                    pump.close()
                raw = producer.terminal_output(pump.result(), binding, zero_swap, None if failed else zero_swap, 0)
                if failed and fault not in ('reported', 'control'):
                    value = json.loads(raw)
                    if fault == 'foreign':
                        value['context']['run_id'] = 'ff' * 16
                    elif fault == 'counter':
                        value['totals']['read_bytes'] = 1
                    elif fault == 'missing':
                        value.pop('input_sha256')
                    elif fault == 'oversize':
                        value['scope'] = 'P' * (S.MESSAGE_LIMIT + 1)
                    raw = producer.encoded(value) if fault != 'oversize' else json.dumps(value).encode() + b'\n'
                ready = producer.encoded({'status': 'READY'})
                if failed:
                    ignore = 'import signal;signal.signal(signal.SIGTERM,signal.SIG_IGN);' if fault == 'oversize' else ''
                    code = f'import os;{ignore}os.write(1,{ready!r});os.write(1,{raw!r});raise SystemExit(1)'
                else:
                    code = ('import os,signal,time\n'
                            f'data={raw!r}\n'
                            'def stop(number,frame):\n os.write(1,data)\n raise SystemExit(0)\n'
                            'signal.signal(signal.SIGTERM,stop)\n'
                            f'os.write(1,{ready!r})\n'
                            'while True:time.sleep(.01)\n')
                item = S.retain('forwarder-' + role, [sys.executable, '-I', '-B', '-c', code], interactive=True)
                item['forwarder_input'], item['forwarder_input_sha256'] = source, binding['input_sha256']
                image = os.stat(sys.executable)
                item['record']['held_interpreter_image'] = {'device': image.st_dev, 'inode': image.st_ino}
                items[role] = item
                if fault == 'control' and failed:
                    # Readiness/control remains strict even for an authentic FAIL.
                    self_ready = item['line'].receive(2)
                    assert self_ready == {'status': 'READY'}
                    try:
                        item['line'].receive(2)
                    except S.Failure as error:
                        result['control_code'] = str(error)
                    continue
                assert item['line'].receive(2) == {'status': 'READY'}
            if fault not in ('success', 'oversize'):
                R.F.until(lambda: S.exit_observed(items['client']))
            S.begin_cleanup()
            with patch.object(K, 'S', S):
                try:
                    K.forwarders_closeout(result, items)
                except BaseException as error:
                    cleanup_error = error
                    result['cleanup_failure_code'] = str(error)
                    result['primary_preserved'] = join.A.remember_failure(primary, error) is primary
            result['retained_reaped'] = {role: item['record']['reaped'] for role, item in items.items()}
            result['terminal_exits'] = {role: item['record'].get('exit_code') for role, item in items.items()}
            result['later_roles_signaled'] = all(item['record']['signals'] for role, item in items.items() if role != 'client')
            result['cleanup_rows'] = S.close_all()
            result['accounting'] = accounting.finish()
        result['all_identities_absent'] = all(row.get('identity_absent') for row in result['cleanup_rows'])
        result['all_handles_closed'] = all(item['pidfd'] is None and all(stream is None or stream.closed
            for stream in (item['child'].stdin, item['child'].stdout, item['stderr'])) for item in items.values())
        result['cleanup_failed'] = cleanup_error is not None
        return result
    finally:
        S.begin_cleanup()
        S.close_all()


class CoordinatorCloseout(unittest.TestCase):
    def reject(self, mutate, code):
        item, row, accounting, owner = fixture()
        state = SimpleNamespace(OWNED=[item])
        mutate(item, row, accounting, state)
        with patch.object(K, 'S', state), self.assertRaisesRegex(K.Refused, '^' + code + '$'):
            owner.observations()

    def test_structural_terminal_join(self):
        item, row, accounting, owner = fixture()
        with patch.object(K, 'S', SimpleNamespace(OWNED=[item])):
            self.assertEqual(owner.observations(), [{'pid': 700, 'start_ticks': '400', 'kind': 'node',
                                                    'terminal': 'OWNED_CHILD_REAPED', 'exit_code': 0}])

    def test_unretained_child_refused(self):
        self.reject(lambda i, r, a, s: s.OWNED.clear(), 'RETAINED_NATIVE_HANDLE')

    def test_wrong_accounting_handle_refused(self):
        self.reject(lambda i, r, a, s: a.handles.update({0: object()}), 'NATIVE_ACCOUNTING_HANDLE')

    def test_wrong_start_identity_refused(self):
        self.reject(lambda i, r, a, s: r.update(start_ticks=401), 'NATIVE_ACCOUNTING_IDENTITY')

    def test_wrong_role_refused(self):
        self.reject(lambda i, r, a, s: r.update(role='engine'), 'NATIVE_ACCOUNTING_IDENTITY')

    def test_conflicting_exit_refused(self):
        self.reject(lambda i, r, a, s: r.update(exit_code=7), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_unreaped_runtime_refused(self):
        self.reject(lambda i, r, a, s: i['record'].update(reaped=False), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_missing_wait_refused(self):
        self.reject(lambda i, r, a, s: r.update(terminal='MISSING_WAIT'), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_missing_native_terminal_refused(self):
        self.reject(lambda i, r, a, s: i['native_record'].pop('terminal'), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_late_lease_failure_is_persisted_after_cleanup_without_masking_body(self):
        with tempfile.TemporaryDirectory(prefix='public-late-lease-', dir=ROOT / '.local') as directory:
            result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                     '--worker', directory], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            value = json.loads(result.stdout.splitlines()[-1])
            print('PUBLIC_LATE_LEASE_OBSERVATION ' + json.dumps(value), flush=True)
            self.assertEqual(value['execute_exit'], 1)
            persisted = value['persisted']
            self.assertEqual(persisted['status'], 'FAIL')
            self.assertEqual(persisted['failure_code'], 'PUBLIC_BODY_FAILURE')
            self.assertIn('PUBLIC_LATE_LEASE_FAILURE', persisted['cleanup_failure_codes'])
            self.assertFalse(persisted['namespace_lease_released'])
            self.assertEqual(persisted['swap_after'], {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
                                                      'events': {'high': 0, 'max': 0, 'fail': 0}})
            self.assertEqual(value['lease_events'][0], 'lease-released')
            self.assertEqual(value['pre_rescue']['remaining_children'], [])
            self.assertEqual(value['pre_rescue']['descriptors_open'], [])
            self.assertTrue(value['pre_rescue']['accounting_complete'])

    def test_missing_final_swap_evidence_stays_failed_after_other_cleanup(self):
        with tempfile.TemporaryDirectory(prefix='public-final-swap-', dir=ROOT / '.local') as directory:
            result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                     '--swap-worker', directory], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            value = json.loads(result.stdout.splitlines()[-1])
            persisted = value['persisted']
            self.assertEqual(value['execute_exit'], 1)
            self.assertEqual(persisted['status'], 'FAIL')
            self.assertEqual(persisted['failure_code'], 'PUBLIC_BODY_FAILURE')
            self.assertIn('RAM_ONLY_FINAL_OBSERVATION_FAILED', persisted['cleanup_failure_codes'])
            self.assertIsNone(persisted['swap_after'])
            self.assertEqual(value['pre_rescue']['remaining_children'], [])
            self.assertEqual(value['pre_rescue']['descriptors_open'], [])

    def terminal(self, fault):
        with tempfile.TemporaryDirectory(prefix='public-forwarder-closeout-', dir=ROOT / '.local') as directory:
            child = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                    '--forwarder-worker', directory, fault], capture_output=True, timeout=15)
            self.assertEqual(child.returncode, 0, child.stderr.decode())
            value = json.loads(child.stdout.splitlines()[-1])
            self.assertTrue(all(value['retained_reaped'].values()))
            self.assertTrue(value['all_identities_absent'])
            self.assertTrue(value['all_handles_closed'])
            self.assertTrue(value['later_roles_signaled'])
            self.assertTrue(value['accounting']['complete'])
            for role in K.S.ROLES if K.S is not None else ('v000', 'v001', 'v002', 'v003', 'client'):
                if role != 'client':
                    self.assertEqual(value['terminal_exits'][role], 0)
                    self.assertEqual(value['forwarders'][role]['status'], 'STOPPED')
            return value

    def test_authenticated_failed_terminal_survives_real_pipe_reap_and_caller(self):
        value = self.terminal('reported')
        self.assertTrue(value['cleanup_failed'])
        self.assertTrue(value['primary_preserved'])
        self.assertEqual(value['failure_code'], 'PUBLIC_PRIMARY_BODY_FAILURE')
        self.assertEqual(value['forwarders']['client']['status'], 'FAIL')
        self.assertEqual(value['forwarders']['client']['error'], 'WORK_DEADLINE')
        self.assertTrue(value['forwarders']['client']['all_owned_sockets_closed'])
        self.assertIsNone(value['forwarders']['client']['swap_after'])
        self.assertEqual(value['terminal_exits']['client'], 1)

    def test_foreign_malformed_counter_and_oversize_failure_refused_without_blocking_cleanup(self):
        for fault in ('foreign', 'missing', 'counter', 'oversize'):
            with self.subTest(fault=fault):
                value = self.terminal(fault)
                self.assertTrue(value['cleanup_failed'])
                self.assertTrue(value['primary_preserved'])
                self.assertNotIn('client', value['forwarders'])

    def test_successful_stop_is_still_strictly_joined(self):
        value = self.terminal('success')
        self.assertFalse(value['cleanup_failed'])
        self.assertEqual(value['forwarders']['client']['status'], 'STOPPED')
        self.assertEqual(value['terminal_exits']['client'], 0)

    def test_control_reader_still_refuses_failed_frame(self):
        value = self.terminal('control')
        self.assertEqual(value['control_code'], 'CHILD_CONTROL_FAILURE')
        self.assertTrue(value['cleanup_failed'])
        self.assertNotIn('client', value['forwarders'])


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--forwarder-worker':
        print(json.dumps(forwarder_worker(Path(sys.argv[2]), sys.argv[3])), flush=True)
    elif len(sys.argv) == 3 and sys.argv[1] == '--worker':
        print(json.dumps(lease_worker(Path(sys.argv[2]))), flush=True)
    elif len(sys.argv) == 3 and sys.argv[1] == '--swap-worker':
        print(json.dumps(lease_worker(Path(sys.argv[2]), 'swap')), flush=True)
    else:
        unittest.main(verbosity=2)
